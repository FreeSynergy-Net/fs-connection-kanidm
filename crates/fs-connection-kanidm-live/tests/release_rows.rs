//! The digest list of a release and the check of one file.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use fs_connection_kanidm_live::{ReleaseError, Sums, verify_file};

// sha256 of the three bytes "abc"
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn a_listed_file_with_the_right_digest_passes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.tar.gz"), b"abc").unwrap();
    let sums = Sums::parse(&format!("{ABC}  a.tar.gz\n\n")).unwrap();
    assert_eq!(sums.digest_of("a.tar.gz"), Some(ABC));
    verify_file(dir.path(), "a.tar.gz", &sums).unwrap();
}

#[test]
fn a_changed_file_and_an_unlisted_file_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.tar.gz"), b"abd").unwrap();
    std::fs::write(dir.path().join("b"), b"abc").unwrap();
    let sums = Sums::parse(&format!("{ABC}  a.tar.gz\n")).unwrap();
    assert!(matches!(
        verify_file(dir.path(), "a.tar.gz", &sums),
        Err(ReleaseError::Mismatch(_))
    ));
    assert!(matches!(
        verify_file(dir.path(), "b", &sums),
        Err(ReleaseError::NotListed(_))
    ));
}

#[test]
fn a_line_that_is_not_a_digest_is_refused() {
    for bad in [
        "abc  a\n",
        &format!("{ABC} \n"),
        &format!("{ABC}  ../x\n"),
        &format!("{}  a\n", "g".repeat(64)),
    ] {
        assert!(
            matches!(Sums::parse(bad), Err(ReleaseError::BadLine(1))),
            "{bad:?}"
        );
    }
}

#[test]
fn the_release_files_are_copied_once_with_mode_0600_and_a_link_is_refused() {
    use fs_connection_kanidm_live::stage_release;
    use std::os::unix::fs::PermissionsExt as _;
    let from = tempfile::tempdir().unwrap();
    let into = tempfile::tempdir().unwrap();
    std::fs::write(from.path().join("a"), b"abc").unwrap();
    std::fs::write(from.path().join("b"), b"def").unwrap();
    stage_release(from.path(), into.path(), &["a", "b"]).unwrap();
    assert_eq!(std::fs::read(into.path().join("a")).unwrap(), b"abc");
    let mode = std::fs::metadata(into.path().join("b"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // a change of the original after the copy does not reach the copy
    std::fs::write(from.path().join("a"), b"zzz").unwrap();
    assert_eq!(std::fs::read(into.path().join("a")).unwrap(), b"abc");
    // a second copy over an existing file, a link, a missing file, a folder and a name with a slash are refused
    assert!(stage_release(from.path(), into.path(), &["a"]).is_err());
    std::os::unix::fs::symlink(from.path().join("b"), from.path().join("link")).unwrap();
    std::fs::create_dir(from.path().join("dir")).unwrap();
    for bad in ["link", "missing", "dir", "../a", "", ".."] {
        assert!(
            stage_release(from.path(), into.path(), &[bad]).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn a_link_source_is_refused_at_the_open_itself() {
    use fs_connection_kanidm_live::stage_release;
    let from = tempfile::tempdir().unwrap();
    let into = tempfile::tempdir().unwrap();
    std::fs::write(from.path().join("real"), b"abc").unwrap();
    std::os::unix::fs::symlink(from.path().join("real"), from.path().join("link")).unwrap();
    let err = stage_release(from.path(), into.path(), &["link"]).unwrap_err();
    assert!(
        matches!(&err, ReleaseError::Io(m) if m == "link: a link is refused"),
        "{err:?}"
    );
    // nothing was copied
    assert!(!into.path().join("link").exists());
}

#[test]
fn a_fifo_source_is_refused_without_blocking() {
    use fs_connection_kanidm_live::stage_release;
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    let from = tempfile::tempdir().unwrap();
    let into = tempfile::tempdir().unwrap();
    mknodat(
        CWD,
        from.path().join("pipe"),
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .unwrap();
    // an open for reading without `NONBLOCK` would wait here for a writer that never comes
    let err = stage_release(from.path(), into.path(), &["pipe"]).unwrap_err();
    assert!(
        matches!(&err, ReleaseError::Io(m) if m == "pipe: not a regular file"),
        "{err:?}"
    );
    assert!(!into.path().join("pipe").exists());
}
