//! The record of a run: one TOML text that holds versions, digests and the status of each step, and no secret.
//!
//! Pattern: Builder of a text + Guard - [`refuse_secrets`] is called over the finished text with every secret the run made; a text that holds one is refused.

use std::fmt;
use std::fmt::Write as _;

/// Why a record is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// The record holds a secret value of the run (named by its position in the list, never printed).
    Secret(usize),
    /// A key or a step name is not plain (letters, digits, `-`, `_`, `.`).
    BadName(String),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secret(at) => write!(f, "the record holds the secret number {at} of the run"),
            Self::BadName(name) => write!(f, "`{name}` is not a plain name"),
        }
    }
}

impl std::error::Error for RecordError {}

fn plain(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The record of one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    facts: Vec<(String, String)>,
    steps: Vec<(String, String, String)>,
}

impl Record {
    /// An empty record.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A fact (a version, a digest that was checked, the port).
    ///
    /// # Errors
    /// [`RecordError::BadName`] when the key is not plain.
    pub fn fact(&mut self, key: &str, value: &str) -> Result<(), RecordError> {
        if !plain(key) {
            return Err(RecordError::BadName(key.to_owned()));
        }
        self.facts.push((key.to_owned(), value.to_owned()));
        Ok(())
    }

    /// A step with its status (`ok`, `red`, `skipped`) and a short detail.
    ///
    /// # Errors
    /// [`RecordError::BadName`] when the step or the status is not plain.
    pub fn step(&mut self, name: &str, status: &str, detail: &str) -> Result<(), RecordError> {
        for part in [name, status] {
            if !plain(part) {
                return Err(RecordError::BadName(part.to_owned()));
            }
        }
        self.steps
            .push((name.to_owned(), status.to_owned(), detail.to_owned()));
        Ok(())
    }

    /// The text of the record (TOML), with every value quoted.
    #[must_use]
    pub fn to_toml(&self) -> String {
        let quote = |s: &str| {
            format!(
                "\"{}\"",
                s.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            )
        };
        let mut out =
            String::from("# The record of one throwaway live run (no secret value).\n[facts]\n");
        for (key, value) in &self.facts {
            let _ = writeln!(out, "{key} = {}", quote(value));
        }
        for (name, status, detail) in &self.steps {
            let _ = write!(
                out,
                "\n[[step]]\nname = {}\nstatus = {}\ndetail = {}\n",
                quote(name),
                quote(status),
                quote(detail)
            );
        }
        out
    }
}

/// The shortest base64 body line of a PEM secret that is looked for on its own (shorter lines say nothing).
const PEM_LINE_MIN: usize = 16;

/// Whether `text` holds `secret`, or, when `secret` is a PEM block, one of its base64 body lines.
fn holds(text: &str, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    if text.contains(secret) {
        return true;
    }
    secret.contains("-----BEGIN")
        && secret
            .lines()
            .map(str::trim)
            .filter(|line| line.len() >= PEM_LINE_MIN && !line.starts_with("-----"))
            .any(|line| text.contains(line))
}

/// Refuses `text` when it holds one of the non-empty `secrets` (a PEM block also by any single body line of it).
///
/// # Errors
/// [`RecordError::Secret`] with the position of the first secret found.
pub fn refuse_secrets(text: &str, secrets: &[&str]) -> Result<(), RecordError> {
    match secrets.iter().position(|s| holds(text, s)) {
        Some(at) => Err(RecordError::Secret(at)),
        None => Ok(()),
    }
}

/// The text of the server log as it may go into the records: the log itself, or a short note when it holds one of the secrets of the run.
#[must_use]
pub fn log_for_records(log: &str, secrets: &[&str]) -> String {
    match refuse_secrets(log, secrets) {
        Ok(()) => log.to_owned(),
        Err(_) => "the server log is withheld: it holds a secret of the run\n".to_owned(),
    }
}
