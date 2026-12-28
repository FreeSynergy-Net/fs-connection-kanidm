//! The judgement of a signature from the status lines of gpg.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use fs_connection_kanidm_live::{SignatureRefusal, judge_signature, primary_fingerprint};

const KEY: &str = "16A4A3EE00112233445566778899AABBCCDDEEFF";
const SUBKEY: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

fn valid(primary: &str) -> String {
    format!(
        "[GNUPG:] GOODSIG 99AA key\n[GNUPG:] VALIDSIG {SUBKEY} 2026-11-13 1 0 4 0 22 10 00 {primary}\n"
    )
}

#[test]
fn a_good_signature_by_the_primary_key_or_its_subkey_passes() {
    judge_signature(&valid(KEY), KEY).unwrap();
    judge_signature(
        &valid(KEY),
        "16a4 a3ee 0011 2233 4455 6677 8899 aabb ccdd eeff",
    )
    .unwrap();
}

#[test]
fn another_primary_key_no_line_and_every_bad_kind_are_refused() {
    assert_eq!(
        judge_signature(&valid(SUBKEY), KEY),
        Err(SignatureRefusal::NotByTheKey)
    );
    assert_eq!(judge_signature("", KEY), Err(SignatureRefusal::NotByTheKey));
    assert_eq!(
        judge_signature("[GNUPG:] GOODSIG x y\n", KEY),
        Err(SignatureRefusal::NotByTheKey)
    );
    for bad in [
        "EXPKEYSIG",
        "EXPSIG",
        "REVKEYSIG",
        "BADSIG",
        "ERRSIG",
        "NO_PUBKEY",
    ] {
        let text = format!("[GNUPG:] {bad} 99AA key\n{}", valid(KEY));
        assert_eq!(
            judge_signature(&text, KEY),
            Err(SignatureRefusal::Bad(bad.to_owned())),
            "{bad}"
        );
    }
}

#[test]
fn the_primary_fingerprint_is_the_one_after_pub() {
    let colons = format!(
        "sec:u:255:22:AAAA:1:1::::scESC:\nfpr:::::::::{SUBKEY}:\npub:u:255:22:BBBB:1:1::::scESC:\nfpr:::::::::{KEY}:\nsub:u:::\nfpr:::::::::{SUBKEY}:\n"
    );
    assert_eq!(primary_fingerprint(&colons).as_deref(), Some(KEY));
    assert_eq!(primary_fingerprint("sub:u:::\n"), None);
}

#[test]
fn gpg_is_taken_from_an_absolute_place_that_exists_and_never_from_a_search() {
    use fs_connection_kanidm_live::gpg_program;
    assert_eq!(
        gpg_program(&["/nonexistent/gpg", "/bin/sh"]).unwrap(),
        "/bin/sh"
    );
    assert!(gpg_program(&["gpg", "relative/gpg", "/nonexistent/gpg"]).is_err());
    assert!(gpg_program(&[]).is_err());
}
