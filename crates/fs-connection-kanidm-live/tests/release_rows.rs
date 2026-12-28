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
