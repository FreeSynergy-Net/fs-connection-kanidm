//! The guard of a run: whatever way the run ends, the run root and the lock go, and only the own child is stopped.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use fs_connection_kanidm_live::{OwnChild, RunGuard, RunId, RunLayout, log_for_records};

fn layout(base: &std::path::Path) -> RunLayout {
    let id = RunId::new("20261228T120000Z", 4242).unwrap();
    RunLayout::new(base, &id).unwrap()
}

#[test]
fn a_dropped_guard_removes_the_run_root_and_the_lock_even_after_an_early_return() {
    fn early(layout: &RunLayout, lock: std::path::PathBuf) -> Result<(), String> {
        let _guard = RunGuard::new(layout, lock);
        std::fs::write(layout.tls.join("key.pem"), b"secret").map_err(|e| e.to_string())?;
        Err("a refusal after the start".to_owned())
    }
    let base = tempfile::tempdir().unwrap();
    let layout = layout(base.path());
    layout.create().unwrap();
    let lock = base.path().join("run.lock");
    std::fs::write(&lock, b"x").unwrap();
    assert!(early(&layout, lock.clone()).is_err());
    assert!(!layout.root.exists(), "the run root is gone with its key");
    assert!(!lock.exists(), "the lock is gone");
}

#[test]
fn a_guard_without_a_child_and_without_a_root_does_not_fail() {
    let base = tempfile::tempdir().unwrap();
    let layout = layout(base.path());
    let guard = RunGuard::new(&layout, base.path().join("no.lock"));
    assert!(guard.child().is_none());
    drop(guard);
}

#[test]
fn a_guard_stops_its_own_child_and_nothing_else() {
    let base = tempfile::tempdir().unwrap();
    let layout = layout(base.path());
    layout.create().unwrap();
    let mut other = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let mut mine = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let program = std::fs::read_link(format!("/proc/{}/exe", mine.id())).unwrap();
    let own = OwnChild::capture(mine.id(), &program).unwrap();
    let other_own = OwnChild::capture(other.id(), &program).unwrap();
    let mut guard = RunGuard::new(&layout, base.path().join("run.lock"));
    guard.keep_child(own);
    assert!(guard.child().is_some());
    drop(guard);
    mine.wait().unwrap();
    assert!(other_own.is_still(), "the other process is untouched");
    other.kill().unwrap();
    other.wait().unwrap();
}

#[test]
fn the_server_log_goes_into_the_records_only_without_a_secret_of_the_run() {
    assert_eq!(log_for_records("started\n", &["pw"]), "started\n");
    let held = log_for_records("password pw here\n", &["pw"]);
    assert!(!held.contains("pw"));
    assert!(held.contains("withheld"));
    assert_eq!(
        log_for_records("x\n", &[""]),
        "x\n",
        "an empty secret is ignored"
    );
}
