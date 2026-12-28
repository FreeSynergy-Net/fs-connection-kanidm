//! The wait for the server: ask `/status` over TLS with the CA of the run, a bounded number of times.
//!
//! Pattern: Bounded retry - a count of asks, each with its own time limit; the answer decides, no fixed sleep stands for "it is ready by now".

use std::fmt;
use std::time::Duration;

/// Why the server did not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadyError {
    /// The CA text is not a certificate.
    BadCa(String),
    /// The client could not be made.
    Client(String),
    /// No answer 200 in the given number of asks (the last problem is named).
    NotReady(String),
}

impl fmt::Display for ReadyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadCa(why) => write!(f, "the CA of the run is not a certificate: {why}"),
            Self::Client(why) => write!(f, "the client could not be made: {why}"),
            Self::NotReady(last) => write!(f, "the server did not answer /status in time: {last}"),
        }
    }
}

impl std::error::Error for ReadyError {}

/// Asks `<base_url>/status` up to `asks` times (`ask_timeout` each, `between` apart) with `ca_pem` as the only trusted root.
///
/// # Errors
/// [`ReadyError`].
pub fn wait_ready(
    base_url: &str,
    ca_pem: &str,
    asks: u32,
    ask_timeout: Duration,
    between: Duration,
) -> Result<(), ReadyError> {
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes())
        .map_err(|e| ReadyError::BadCa(e.to_string()))?;
    let client = reqwest::blocking::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .timeout(ask_timeout)
        .build()
        .map_err(|e| ReadyError::Client(e.to_string()))?;
    let mut last = String::from("no ask was made");
    for ask in 0..asks {
        match client.get(format!("{base_url}/status")).send() {
            Ok(answer) if answer.status().is_success() => return Ok(()),
            Ok(answer) => last = format!("status {}", answer.status()),
            Err(e) => last = e.to_string(),
        }
        if ask + 1 < asks {
            std::thread::sleep(between);
        }
    }
    Err(ReadyError::NotReady(last))
}
