//! The rendering of the server configuration.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::Path;

use fs_connection_kanidm_live::{
    RenderError, render, service_values, set_bind_address, throwaway_vault,
};

const TEMPLATE: &str = "# TEMPLATE: ${vault:...} placeholders are replaced\n\
domain = \"${vault:fs/kanidm/domain}\"\n\
bindaddress = \"127.0.0.1:8443\"\n\
db_path = \"${service:state_dir}/kanidm.db\"\n\
tls_key = \"${vault:fs/kanidm/tls-key#file}\"\n";

fn service() -> BTreeMap<String, String> {
    service_values("[service]\nstate_dir = \"/run/x/data\"\nuser = \"kanidmd\"\n").unwrap()
}

#[test]
fn the_placeholders_are_filled_and_the_comment_is_left_alone() {
    let out = render(
        TEMPLATE,
        &throwaway_vault(Path::new("/run/x/tls/key.pem")),
        &service(),
    )
    .unwrap();
    assert!(out.starts_with("# TEMPLATE: ${vault:...} placeholders are replaced\n"));
    assert!(out.contains("domain = \"localhost\""));
    assert!(out.contains("db_path = \"/run/x/data/kanidm.db\""));
    assert!(out.contains("tls_key = \"/run/x/tls/key.pem\""));
}

#[test]
fn an_unknown_key_an_unknown_source_and_an_open_placeholder_are_errors() {
    let vault = throwaway_vault(Path::new("/k"));
    assert_eq!(
        render("a = \"${vault:nope}\"\n", &vault, &service()),
        Err(RenderError::UnknownKey("vault:nope".into()))
    );
    assert_eq!(
        render("a = \"${env:HOME}\"\n", &vault, &service()),
        Err(RenderError::UnknownSource("env".into()))
    );
    assert!(matches!(
        render("a = \"${vault:x\n", &vault, &service()),
        Err(RenderError::Unclosed(_))
    ));
}

#[test]
fn service_toml_must_hold_a_table_of_texts() {
    assert!(matches!(
        service_values("x = 1\n"),
        Err(RenderError::BadService(_))
    ));
    assert!(matches!(
        service_values("[service]\nuser = 4\n"),
        Err(RenderError::BadService(_))
    ));
    assert!(matches!(
        service_values("[[[\n"),
        Err(RenderError::BadService(_))
    ));
}

#[test]
fn the_bind_address_is_set_once_and_only_when_it_is_there_once() {
    let out = set_bind_address(TEMPLATE, "127.0.0.1:40001").unwrap();
    assert!(out.contains("bindaddress = \"127.0.0.1:40001\"\n"));
    assert!(!out.contains("8443"));
    assert_eq!(
        set_bind_address("a = 1\n", "x"),
        Err(RenderError::BindAddress(0))
    );
    assert_eq!(
        set_bind_address("bindaddress = \"a\"\nbindaddress = \"b\"\n", "x"),
        Err(RenderError::BindAddress(2))
    );
}
