//! The throwaway certificates of a run: a CA and a server certificate for `localhost` and `127.0.0.1`, both valid for one day.
//!
//! Pattern: Factory of values - the PEM texts come back to the caller, which writes them with the mode 0600 under the run directory; nothing is kept.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};

/// Why the certificates could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsError(String);

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "throwaway certificates: {}", self.0)
    }
}

impl std::error::Error for TlsError {}

/// The PEM texts of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    /// The CA certificate (handed to the client as its only trusted root).
    pub ca_pem: String,
    /// The server certificate followed by the CA certificate (the `tls_chain` of the server).
    pub chain_pem: String,
    /// The private key of the server certificate (the `tls_key`, secret).
    pub key_pem: String,
}

fn err(e: impl fmt::Display) -> TlsError {
    TlsError(e.to_string())
}

/// Makes the CA and the server certificate.
///
/// # Errors
/// [`TlsError`] when a key or a certificate cannot be made.
pub fn throwaway_tls() -> Result<Tls, TlsError> {
    let now = time::OffsetDateTime::now_utc();
    let ca_key = KeyPair::generate().map_err(err)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "fs-live-run CA");
    ca_params.not_before = now - time::Duration::minutes(5);
    ca_params.not_after = now + time::Duration::days(1);
    let ca = ca_params.self_signed(&ca_key).map_err(err)?;

    let key = KeyPair::generate().map_err(err)?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).map_err(err)?;
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(1);
    let server = params.signed_by(&key, &ca, &ca_key).map_err(err)?;

    Ok(Tls {
        ca_pem: ca.pem(),
        chain_pem: format!("{}{}", server.pem(), ca.pem()),
        key_pem: key.serialize_pem(),
    })
}
