//! The run directory: a checked id, a checked base, the directories below one root, the environment of the child.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use fs_connection_kanidm_live::{LayoutError, RunId, RunLayout};

#[test]
fn a_run_id_is_a_stamp_and_a_pid() {
    assert_eq!(
        RunId::new("20261228T141500Z", 42).unwrap().as_str(),
        "20261228T141500Z-42"
    );
    for bad in [
        "",
        "2026-12-28",
        "20261228T141500",
        "20261228X141500Z",
        "2026122AT141500Z",
        "../etc/passwd",
    ] {
        assert_eq!(RunId::new(bad, 1), Err(LayoutError::BadStamp), "{bad}");
    }
}

#[test]
fn a_base_must_be_absolute_and_plain() {
    let id = RunId::new("20261228T141500Z", 1).unwrap();
    for bad in ["relative/dir", "/srv/../etc", "/srv/./x"] {
        assert_eq!(
            RunLayout::new(Path::new(bad), &id),
            Err(LayoutError::BadBase),
            "{bad}"
        );
    }
}

#[test]
fn every_directory_is_below_the_one_root_and_made_private() {
    let base = tempfile::tempdir().unwrap();
    let id = RunId::new("20261228T141500Z", 7).unwrap();
    let layout = RunLayout::new(&base.path().join("live-kanidm"), &id).unwrap();
    layout.create().unwrap();
    for dir in layout.directories() {
        assert!(layout.contains(dir), "{}", dir.display());
        assert_eq!(
            std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "{}",
            dir.display()
        );
    }
    assert!(
        !layout.contains(&base.path().join("live-kanidm").join("20261228T141500Z-70")),
        "a sibling that only starts the same is not below"
    );
    assert!(
        layout.create().is_err(),
        "one id is one run: the root exists now"
    );
}

#[test]
fn the_child_gets_only_its_own_xdg_dirs_and_a_home() {
    let id = RunId::new("20261228T141500Z", 7).unwrap();
    let layout = RunLayout::new(Path::new("/srv/x/live-kanidm"), &id).unwrap();
    let env = layout.child_env();
    let names: Vec<&str> = env.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        names,
        [
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
            "HOME"
        ]
    );
    for (_, value) in &env {
        assert!(layout.contains(Path::new(value)));
    }
}
