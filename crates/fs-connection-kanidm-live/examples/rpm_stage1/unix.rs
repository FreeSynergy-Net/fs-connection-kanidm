//! The Unix body of the check of rpm files (see the example `rpm_stage1`).
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use fs_connection_kanidm_live::{
    PackageFacts, Record, RunGuard, RunId, RunLayout, Sums, parse_provides, parse_requires,
    refuse_secrets, solve, stage_release, verify_file, verify_with_gpg,
};

type Failure = Box<dyn std::error::Error>;

const SUMS: &str = "SHA256SUMS.txt";
const RPM: [&str; 2] = ["/usr/bin/rpm", "/usr/local/bin/rpm"];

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

fn private_dir(path: &Path) -> Result<(), Failure> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// The names of the entries of `dir` that are of the wanted kind, sorted. An entry that has the wanted ending but is a link, a FIFO or another
/// kind of file is NOT skipped: it is a refusal (a swapped file must turn the run red, never vanish from the set). For the folder of releases
/// (`ending` empty) every entry must be a real folder.
fn names(dir: &Path, want_dirs: bool, ending: &str) -> Result<Vec<String>, Failure> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "a name that is not text")?;
        if !name.ends_with(ending) {
            continue;
        }
        let right_kind = if want_dirs {
            kind.is_dir()
        } else {
            kind.is_file()
        };
        if kind.is_symlink() || !right_kind {
            return Err(format!(
                "{}: not a plain {} (a link or another kind of file is refused)",
                dir.join(&name).display(),
                if want_dirs { "folder" } else { "file" }
            )
            .into());
        }
        out.push(name);
    }
    out.sort();
    Ok(out)
}

fn expected_fingerprint(mirror_toml: &Path) -> Result<String, Failure> {
    let table: toml::Table = fs::read_to_string(mirror_toml)?.parse()?;
    Ok(table
        .get("signing")
        .and_then(|signing| signing.get("key_fingerprint"))
        .and_then(toml::Value::as_str)
        .ok_or("mirror.toml has no [signing] key_fingerprint")?
        .to_owned())
}

fn rpm_query(layout: &RunLayout, file: &Path, what: &str) -> Result<String, Failure> {
    let program = RPM
        .iter()
        .find(|p| Path::new(p).is_file())
        .ok_or("no rpm at an absolute path")?;
    let mut command = Command::new(program);
    command
        .env_clear()
        .args(["-qp", "--nosignature", what])
        .arg(file);
    for (key, value) in layout.child_env() {
        command.env(key, value);
    }
    let out = command.output()?;
    if !out.status.success() {
        return Err(format!("rpm {what} failed for {}", file.display()).into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run(
    args: &[String],
    layout: &RunLayout,
    record: &mut Record,
) -> Result<(usize, usize), Failure> {
    let key = flag(args, "--key")?;
    let fingerprint = expected_fingerprint(&flag(args, "--mirror-toml")?)?;
    let gnupg = layout.root.join("gnupg");
    private_dir(&gnupg)?;
    let staged_root = layout.root.join("staged");
    private_dir(&staged_root)?;
    let releases = flag(args, "--releases")?;
    let mut facts = Vec::new();
    for release in names(&releases, true, "")? {
        let staged = staged_root.join(&release);
        private_dir(&staged)?;
        let rpms = names(&releases.join(&release), false, ".rpm")?;
        let mut wanted = vec![SUMS.to_owned()];
        for rpm in &rpms {
            wanted.push(rpm.clone());
            wanted.push(format!("{rpm}.asc"));
        }
        let refs: Vec<&str> = wanted.iter().map(String::as_str).collect();
        stage_release(&releases.join(&release), &staged, &refs)?;
        let sums = Sums::parse(&fs::read_to_string(staged.join(SUMS))?)?;
        for rpm in &rpms {
            verify_file(&staged, rpm, &sums)?;
            verify_with_gpg(
                &gnupg,
                &key,
                &staged.join(rpm),
                &staged.join(format!("{rpm}.asc")),
                &fingerprint,
            )?;
            let file = staged.join(rpm);
            let name = rpm_query(layout, &file, "--queryformat=%{NAME}")?;
            facts.push(PackageFacts {
                name: name.trim().to_owned(),
                requires: parse_requires(&rpm_query(layout, &file, "--requires")?)?,
                provides: parse_provides(&rpm_query(layout, &file, "--provides")?)?,
            });
            record.step(&format!("verify-{rpm}"), "ok", "digest and signature held")?;
        }
    }
    let plan = solve(&facts)?;
    for (at, group) in plan.groups.iter().enumerate() {
        record.fact(&format!("group-{}", at + 1), &group.join(" "))?;
    }
    for (at, unmet) in plan.unmet.iter().enumerate() {
        record.fact(
            &format!("unmet-{}", at + 1),
            &format!("{} needs {}", unmet.package, unmet.requirement.name),
        )?;
    }
    let cycles = plan.groups.iter().filter(|g| g.len() > 1).count();
    let status = if plan.unmet.is_empty() && cycles == 0 {
        "ok"
    } else {
        "red"
    };
    record.step(
        "closure",
        status,
        &format!(
            "{} files, {} requirements no file answers, {cycles} cycles (one transaction each)",
            facts.len(),
            plan.unmet.len()
        ),
    )?;
    Ok((plan.unmet.len(), cycles))
}

pub fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().collect();
    let stamp = flag(&args, "--stamp")?;
    let id = RunId::new(&stamp.to_string_lossy(), std::process::id())?;
    let layout = RunLayout::new(&flag(&args, "--base")?, &id)?;
    let lock = layout.root.parent().ok_or("no base")?.join("run.lock");
    layout.create()?;
    let held = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock)
        .and_then(|mut f| f.write_all(format!("{}\n", id.as_str()).as_bytes()));
    if held.is_err() {
        let _ = fs::remove_dir_all(&layout.root);
        return Err("another run holds the lock (one run at a time)".into());
    }
    // From here on every way out removes the run root and the lock; there is no child to stop.
    let _guard = RunGuard::new(&layout, lock);
    let mut record = Record::new();
    let result = run(&args, &layout, &mut record);
    if let Err(why) = &result {
        record.step("run", "red", &why.to_string())?;
    }
    let text = record.to_toml();
    refuse_secrets(&text, &[])?;
    let records = flag(&args, "--records").unwrap_or_else(|_| {
        layout
            .root
            .parent()
            .map(|p| p.join("records"))
            .unwrap_or_default()
    });
    fs::create_dir_all(&records)?;
    fs::write(records.join(format!("{}.toml", id.as_str())), &text)?;
    let (unmet, cycles) = result?;
    if args.iter().any(|a| a == "--require-closed") && (unmet > 0 || cycles > 0) {
        return Err("the closure is not closed (see the record)".into());
    }
    Ok(())
}
