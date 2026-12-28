//! The throwaway certificates: the shape of the three texts.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use fs_connection_kanidm_live::throwaway_tls;

#[test]
fn the_ca_the_chain_and_the_key_are_pem_and_every_run_makes_new_ones() {
    let one = throwaway_tls().unwrap();
    assert!(one.ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert_eq!(
        one.chain_pem.matches("-----BEGIN CERTIFICATE-----").count(),
        2,
        "the server certificate, then the CA"
    );
    assert!(one.chain_pem.ends_with(&one.ca_pem));
    assert!(one.key_pem.contains("PRIVATE KEY"));
    assert_ne!(one.key_pem, throwaway_tls().unwrap().key_pem);
}
