//! The live run (server part): verify the signed release, render the config, start `kanidmd` in a run directory of its own, wait for `/status`,
//! record, and clean up by the own pid only.
//!
//! Called by the runner (no human step):
//! `live_run --base <dir>/live-kanidm --release-dir <dir with the assets> --key <public key file> --mirror-toml <mirror.toml>
//!  --template <config/server.toml> --service-toml <service.toml> --stamp <YYYYMMDDTHHMMSSZ> [--records <dir>]`
//!
//! Exit 0 only when every step was ok. A bad digest or signature stops before anything is unpacked or started.
#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use fs_connection_kanidm_live::{
    OwnChild, Record, RunId, RunLayout, Sums, refuse_secrets, render, service_values,
    set_bind_address, throwaway_tls, throwaway_vault, unpack_release, verify_file, verify_with_gpg,
    wait_ready,
};

type Failure = Box<dyn std::error::Error>;

const TARBALL: &str = "kanidm-1.12.1-linux-x86_64.tar.gz";

fn flag(args: &[String], name: &str) -> Result<PathBuf, Failure> {
    let at = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| format!("missing {name}"))?;
    Ok(PathBuf::from(
        args.get(at + 1)
            .ok_or_else(|| format!("{name} needs a value"))?,
    ))
}

fn write_private(path: &Path, text: &str) -> Result<(), Failure> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    Ok(())
}

fn expected_fingerprint(mirror_toml: &Path) -> Result<String, Failure> {
    let table: toml::Table = fs::read_to_string(mirror_toml)?.parse()?;
    Ok(table["signing"]["key_fingerprint"]
        .as_str()
        .ok_or("mirror.toml has no [signing] key_fingerprint")?
        .to_owned())
}

fn free_port() -> Result<u16, Failure> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

fn run(
    args: &[String],
    layout: &RunLayout,
    record: &mut Record,
    secrets: &mut Vec<String>,
    child: &mut Option<OwnChild>,
) -> Result<(), Failure> {
    let release_dir = flag(args, "--release-dir")?;
    let sums = Sums::parse(&fs::read_to_string(release_dir.join("SHA256SUMS.txt"))?)?;
    let fingerprint = expected_fingerprint(&flag(args, "--mirror-toml")?)?;
    let gnupg = layout.root.join("gnupg");
    fs::create_dir(&gnupg)?;
    fs::set_permissions(&gnupg, fs::Permissions::from_mode(0o700))?;
    for name in [TARBALL, "SHA256SUMS.txt"] {
        verify_with_gpg(
            &gnupg,
            &flag(args, "--key")?,
            &release_dir.join(name),
            &release_dir.join(format!("{name}.asc")),
            &fingerprint,
        )?;
    }
    verify_file(&release_dir, TARBALL, &sums)?;
    record.fact(
        "release-digest-checked",
        sums.digest_of(TARBALL).unwrap_or(""),
    )?;
    record.step(
        "verify-release",
        "ok",
        "signature by the primary key and the digest agree",
    )?;

    let server = unpack_release(&release_dir.join(TARBALL), &layout.release)?;
    let tls = throwaway_tls()?;
    secrets.push(tls.key_pem.clone());
    write_private(&layout.tls.join("chain.pem"), &tls.chain_pem)?;
    write_private(&layout.tls.join("ca.pem"), &tls.ca_pem)?;
    write_private(&layout.tls.join("key.pem"), &tls.key_pem)?;

    let mut service = service_values(&fs::read_to_string(flag(args, "--service-toml")?)?)?;
    service.insert("state_dir".to_owned(), layout.data.display().to_string());
    service.insert("tls_dir".to_owned(), layout.tls.display().to_string());
    let vault = throwaway_vault(&layout.tls.join("key.pem"));
    let port = free_port()?;
    let config = set_bind_address(
        &render(
            &fs::read_to_string(flag(args, "--template")?)?,
            &vault,
            &service,
        )?,
        &format!("127.0.0.1:{port}"),
    )?;
    let config_path = layout.config.join("server.toml");
    write_private(&config_path, &config)?;
    record.fact("port", &port.to_string())?;
    record.step(
        "render-config",
        "ok",
        "from the template and service.toml, paths below the run root",
    )?;

    let log = fs::File::create(layout.data.join("server.log"))?;
    let mut command = Command::new(&server);
    command
        .env_clear()
        .args(["server", "-c"])
        .arg(&config_path)
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log));
    for (key, value) in layout.child_env() {
        command.env(key, value);
    }
    let started = command.spawn()?;
    let own = OwnChild::capture(started.id(), &fs::canonicalize(&server)?)?;
    write_private(&layout.root.join("server.pid"), &own.to_text())?;
    *child = Some(own);
    wait_ready(
        &format!("https://localhost:{port}"),
        &tls.ca_pem,
        60,
        Duration::from_secs(2),
        Duration::from_millis(500),
    )?;
    record.step("start-server", "ok", "/status answered")?;
    Ok(())
}

fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().collect();
    let stamp = flag(&args, "--stamp")?;
    let id = RunId::new(&stamp.to_string_lossy(), std::process::id())?;
    let layout = RunLayout::new(&flag(&args, "--base")?, &id)?;
    let lock = layout.root.parent().ok_or("no base")?.join("run.lock");
    layout.create()?;
    write_private(&lock, &format!("{}\n", id.as_str())).map_err(
        |_| "another run holds the lock (one run at a time); a stale lock is removed by its owner",
    )?;
    let (mut record, mut secrets, mut child) = (Record::new(), Vec::new(), None);
    let result = run(&args, &layout, &mut record, &mut secrets, &mut child);
    if let Err(why) = &result {
        record.step("run", "red", &why.to_string())?;
    }
    if let Some(own) = &child {
        record.step(
            "stop-server",
            "ok",
            &format!("{:?}", own.terminate(Duration::from_secs(10))?),
        )?;
    }
    let text = record.to_toml();
    refuse_secrets(
        &text,
        &secrets.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let records = flag(&args, "--records").unwrap_or_else(|_| {
        layout
            .root
            .parent()
            .map(|p| p.join("records"))
            .unwrap_or_default()
    });
    fs::create_dir_all(&records)?;
    fs::write(records.join(format!("{}.toml", id.as_str())), &text)?;
    if result.is_err() {
        let _ = fs::copy(
            layout.data.join("server.log"),
            records.join(format!("{}.server.log", id.as_str())),
        );
    }
    if layout.contains(&layout.root) {
        fs::remove_dir_all(&layout.root)?;
    }
    fs::remove_file(&lock)?;
    result
}
