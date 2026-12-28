//! The record of a run and the refusal of a secret in it.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use fs_connection_kanidm_live::{Record, RecordError, refuse_secrets};

#[test]
fn a_record_is_toml_with_quoted_values() {
    let mut record = Record::new();
    record.fact("server-version", "1.12.1").unwrap();
    record
        .step("start", "ok", "port 40001\nline two \"quoted\"")
        .unwrap();
    let text = record.to_toml();
    let parsed: toml::Table = text.parse().unwrap();
    assert_eq!(parsed["facts"]["server-version"].as_str(), Some("1.12.1"));
    assert_eq!(
        parsed["step"][0]["detail"].as_str(),
        Some("port 40001\nline two \"quoted\"")
    );
}

#[test]
fn names_must_be_plain() {
    let mut record = Record::new();
    assert!(matches!(
        record.fact("a b", "x"),
        Err(RecordError::BadName(_))
    ));
    assert!(matches!(
        record.step("ok\n[evil]", "ok", ""),
        Err(RecordError::BadName(_))
    ));
    assert!(matches!(
        record.step("start", "", ""),
        Err(RecordError::BadName(_))
    ));
}

#[test]
fn a_secret_in_the_text_is_refused_and_an_empty_secret_is_ignored() {
    assert_eq!(
        refuse_secrets("token abc123 here", &["zzz", "abc123"]),
        Err(RecordError::Secret(1))
    );
    assert_eq!(refuse_secrets("clean", &["abc123", ""]), Ok(()));
}

#[test]
fn one_body_line_of_a_pem_secret_is_a_secret_too() {
    use fs_connection_kanidm_live::log_for_records;
    let pem = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH\nBG0wawIBAQQgabcdefghijklmnopqrstuvwx\n-----END PRIVATE KEY-----\n";
    let log = "line before\nBG0wawIBAQQgabcdefghijklmnopqrstuvwx\nline after\n";
    assert_eq!(refuse_secrets(log, &[pem]), Err(RecordError::Secret(0)));
    assert!(log_for_records(log, &[pem]).contains("withheld"));
    // the markers alone and a short line are no secret; an unrelated log passes
    assert_eq!(
        refuse_secrets("-----BEGIN PRIVATE KEY-----\n", &[pem]),
        Ok(())
    );
    assert_eq!(refuse_secrets("all good\n", &[pem]), Ok(()));
}
