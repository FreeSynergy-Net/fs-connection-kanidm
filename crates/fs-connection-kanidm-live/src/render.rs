//! The configuration of the server, rendered from the template of the service repo.
//!
//! Pattern: Template Method over lines - comment lines stay as they are; `${vault:KEY}` and `${service:KEY}` are replaced; a key that is not
//! known, or a placeholder that is not closed, is an error and never an empty text. Pure: no file, no clock, no network.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::path::Path;

/// Why a template could not be rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenderError {
    /// A placeholder has no closing brace.
    Unclosed(String),
    /// A placeholder names a source other than `vault` or `service`.
    UnknownSource(String),
    /// The key is not in the given values.
    UnknownKey(String),
    /// `service.toml` has no table `[service]` of text values.
    BadService(String),
    /// The line `bindaddress = ...` is not there exactly once.
    BindAddress(usize),
}

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unclosed(at) => write!(f, "a placeholder is not closed: {at}"),
            Self::UnknownSource(s) => write!(
                f,
                "a placeholder names the source `{s}` (only vault and service exist)"
            ),
            Self::UnknownKey(k) => write!(f, "no value for the placeholder `{k}`"),
            Self::BadService(why) => write!(f, "service.toml: {why}"),
            Self::BindAddress(n) => write!(f, "the line bindaddress is there {n} times, not once"),
        }
    }
}

impl std::error::Error for RenderError {}

/// The text values of the table `[service]` of `service.toml` (the one place for the user, the paths and the directories).
///
/// # Errors
/// [`RenderError::BadService`] when the text is not TOML, the table is missing, or a value is not a text.
pub fn service_values(service_toml: &str) -> Result<BTreeMap<String, String>, RenderError> {
    let table: toml::Table = service_toml
        .parse()
        .map_err(|e: toml::de::Error| RenderError::BadService(e.to_string()))?;
    let service = table
        .get("service")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| RenderError::BadService("no table [service]".to_owned()))?;
    service
        .iter()
        .map(|(key, value)| match value.as_str() {
            Some(text) => Ok((key.clone(), text.to_owned())),
            None => Err(RenderError::BadService(format!("`{key}` is not a text"))),
        })
        .collect()
}

/// The throwaway vault of one run: only the two non-secret values the template asks for (the domain and the path of the TLS key file).
#[must_use]
pub fn throwaway_vault(tls_key_path: &Path) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("fs/kanidm/domain".to_owned(), "localhost".to_owned()),
        (
            "fs/kanidm/tls-key#file".to_owned(),
            tls_key_path.display().to_string(),
        ),
    ])
}

/// Replaces the placeholders of `template`; a comment line (first character `#`) is kept as it is.
///
/// # Errors
/// [`RenderError`] for an unclosed placeholder, an unknown source, or an unknown key.
pub fn render(
    template: &str,
    vault: &BTreeMap<String, String>,
    service: &BTreeMap<String, String>,
) -> Result<String, RenderError> {
    let mut out = String::with_capacity(template.len());
    for line in template.split_inclusive('\n') {
        if line.trim_start().starts_with('#') {
            out.push_str(line);
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after
                .find('}')
                .ok_or_else(|| RenderError::Unclosed(rest[start..].trim_end().to_owned()))?;
            let (source, key) = after[..end]
                .split_once(':')
                .ok_or_else(|| RenderError::UnknownSource(after[..end].to_owned()))?;
            let values = match source {
                "vault" => vault,
                "service" => service,
                other => return Err(RenderError::UnknownSource(other.to_owned())),
            };
            out.push_str(
                values
                    .get(key)
                    .ok_or_else(|| RenderError::UnknownKey(format!("{source}:{key}")))?,
            );
            rest = &after[end + 1..];
        }
        out.push_str(rest);
    }
    Ok(out)
}

/// Sets the line `bindaddress = "..."` to `address` (the template names a fixed port; a run takes one from port 0).
///
/// # Errors
/// [`RenderError::BindAddress`] when the line is not there exactly once.
pub fn set_bind_address(config: &str, address: &str) -> Result<String, RenderError> {
    let is_line =
        |line: &str| line.starts_with("bindaddress") && line[11..].trim_start().starts_with('=');
    let count = config.lines().filter(|l| is_line(l)).count();
    if count != 1 {
        return Err(RenderError::BindAddress(count));
    }
    let mut out = String::with_capacity(config.len());
    for line in config.split_inclusive('\n') {
        if is_line(line) {
            let _ = writeln!(out, "bindaddress = \"{address}\"");
        } else {
            out.push_str(line);
        }
    }
    Ok(out)
}
