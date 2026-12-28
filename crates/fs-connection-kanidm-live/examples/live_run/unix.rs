//! The Unix body of the live run (see the example `live_run`).
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use fs_connection_kanidm_live::{
    OwnChild, Record, RunGuard, RunId, RunLayout, Sums, log_for_records, refuse_secrets, render,
    service_values, set_bind_address, stage_release, throwaway_tls, throwaway_vault,
    unpack_release, verify_file, verify_with_gpg, wait_ready,
};

type Failure = Box<dyn std::error::Error>;

const TARBALL: &str = "kanidm-1.12.1-linux-x86_64.tar.gz";
const SUMS: &str = "SHA256SUMS.txt";
const SUMS_SIGNATURE: &str = "SHA256SUMS.txt.asc";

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
    guard: &mut RunGuard,
) -> Result<(), Failure> {
    // The four release files are read ONCE from the release folder; the checks and the unpacking read only the copies in the run root.
    let staged = layout.root.join("staged");
    fs::create_dir(&staged)?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o700))?;
    let signature = format!("{TARBALL}.asc");
    stage_release(
        &flag(args, "--release-dir")?,
        &staged,
        &[TARBALL, SUMS, &signature, SUMS_SIGNATURE],
    )?;
    let release_dir = staged;
    let sums = Sums::parse(&fs::read_to_string(release_dir.join(SUMS))?)?;
    let fingerprint = expected_fingerprint(&flag(args, "--mirror-toml")?)?;
    let gnupg = layout.root.join("gnupg");
    fs::create_dir(&gnupg)?;
    fs::set_permissions(&gnupg, fs::Permissions::from_mode(0o700))?;
    for name in [TARBALL, SUMS] {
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
    let mut started = command.spawn()?;
    let own = match fs::canonicalize(&server)
        .map_err(Failure::from)
        .and_then(|program| OwnChild::capture(started.id(), &program).map_err(Failure::from))
    {
        Ok(own) => own,
        Err(why) => {
            // The child is the one this function just started: it is stopped here, since the guard does not know it yet.
            let _ = started.kill();
            return Err(why);
        }
    };
    write_private(&layout.root.join("server.pid"), &own.to_text())?;
    guard.keep_child(own);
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

pub fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().collect();
    let stamp = flag(&args, "--stamp")?;
    let id = RunId::new(&stamp.to_string_lossy(), std::process::id())?;
    let layout = RunLayout::new(&flag(&args, "--base")?, &id)?;
    let lock = layout.root.parent().ok_or("no base")?.join("run.lock");
    layout.create()?;
    if write_private(&lock, &format!("{}\n", id.as_str())).is_err() {
        let _ = fs::remove_dir_all(&layout.root);
        return Err(
            "another run holds the lock (one run at a time); a stale lock is removed by its owner"
                .into(),
        );
    }
    // From here on every way out of this function removes the run root and the lock and stops only the own child.
    let mut guard = RunGuard::new(&layout, lock);
    let (mut record, mut secrets) = (Record::new(), Vec::new());
    let result = run(&args, &layout, &mut record, &mut secrets, &mut guard);
    if let Err(why) = &result {
        record.step("run", "red", &why.to_string())?;
    }
    if let Some(own) = guard.child() {
        record.step(
            "stop-server",
            "ok",
            &format!("{:?}", own.terminate(Duration::from_secs(10))?),
        )?;
    }
    let text = record.to_toml();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    refuse_secrets(&text, &secret_refs)?;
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
        if let Ok(log) = fs::read(layout.data.join("server.log")) {
            // The server log goes into the records only after the secrets of the run were looked for in it.
            let text = log_for_records(&String::from_utf8_lossy(&log), &secret_refs);
            fs::write(records.join(format!("{}.server.log", id.as_str())), text)?;
        }
    }
    result
}
