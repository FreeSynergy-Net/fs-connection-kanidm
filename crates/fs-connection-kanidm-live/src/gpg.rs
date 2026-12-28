//! The check of the detached OpenPGP signature of a release file, with `gpg` in a home of its own.
//!
//! Pattern: Adapter (the status lines of `gpg --status-fd=1` to a verdict) + Guard - green only with a GOODSIG and a VALIDSIG whose PRIMARY
//! fingerprint is the expected one (a signing subkey of it is fine); any bad status line, no line, or another fingerprint is red. The same rule as
//! the script `verify-mirror.sh` of the service repo, here as code with rows.

use std::fmt;
use std::path::Path;
use std::process::Command;

const BAD: [&str; 6] = [
    "EXPKEYSIG",
    "EXPSIG",
    "REVKEYSIG",
    "BADSIG",
    "ERRSIG",
    "NO_PUBKEY",
];

/// Why a signature is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureRefusal {
    /// A status line of a bad kind (named).
    Bad(String),
    /// No GOODSIG, or no VALIDSIG, or a VALIDSIG of another primary key.
    NotByTheKey,
    /// The key file does not hold the expected primary key.
    WrongKeyFile,
    /// `gpg` could not be run.
    Run(String),
}

impl fmt::Display for SignatureRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bad(kind) => write!(f, "gpg reports {kind}"),
            Self::NotByTheKey => f.write_str("no good signature by the primary key"),
            Self::WrongKeyFile => {
                f.write_str("the key file does not hold the expected primary key")
            }
            Self::Run(why) => write!(f, "gpg could not be run: {why}"),
        }
    }
}

impl std::error::Error for SignatureRefusal {}

fn normal(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase()
}

/// The verdict over the status lines of one verification.
///
/// # Errors
/// [`SignatureRefusal`] unless the lines hold a GOODSIG and every VALIDSIG names the expected primary fingerprint.
pub fn judge_signature(status: &str, expected_primary: &str) -> Result<(), SignatureRefusal> {
    let want = normal(expected_primary);
    let mut good = false;
    let mut valid = 0_usize;
    for line in status.lines().filter_map(|l| l.strip_prefix("[GNUPG:] ")) {
        let mut words = line.split_whitespace();
        match words.next() {
            Some(kind) if BAD.contains(&kind) => {
                return Err(SignatureRefusal::Bad(kind.to_owned()));
            }
            Some("GOODSIG") => good = true,
            Some("VALIDSIG") => {
                valid += 1;
                // VALIDSIG <fpr> <date> <ts> <expire> <version> <reserved> <pk-algo> <hash-algo> <class> <primary-fpr>
                if words.nth(9).map(normal).as_deref() != Some(want.as_str()) {
                    return Err(SignatureRefusal::NotByTheKey);
                }
            }
            _ => {}
        }
    }
    if good && valid > 0 {
        Ok(())
    } else {
        Err(SignatureRefusal::NotByTheKey)
    }
}

/// The primary fingerprint of the first public key in `gpg --list-keys --with-colons` output.
#[must_use]
pub fn primary_fingerprint(colons: &str) -> Option<String> {
    let mut after_pub = false;
    for line in colons.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.first().copied() {
            Some("pub") => after_pub = true,
            Some("fpr") if after_pub => return fields.get(9).map(|f| normal(f)),
            _ => {}
        }
    }
    None
}

/// The places `gpg` is taken from: absolute paths only, never a search of `PATH`.
const GPG_PLACES: [&str; 2] = ["/usr/bin/gpg", "/usr/local/bin/gpg"];

/// The first of `places` that is a regular file.
///
/// # Errors
/// [`SignatureRefusal::Run`] when none exists.
pub fn gpg_program<'a>(places: &[&'a str]) -> Result<&'a str, SignatureRefusal> {
    places
        .iter()
        .copied()
        .find(|place| Path::new(place).is_absolute() && Path::new(place).is_file())
        .ok_or_else(|| SignatureRefusal::Run("no gpg at an absolute path".to_owned()))
}

fn gpg(home: &Path, args: &[&str]) -> Result<String, SignatureRefusal> {
    let out = Command::new(gpg_program(&GPG_PLACES)?)
        .env_clear()
        .arg("--batch")
        .arg("--homedir")
        .arg(home)
        .args(args)
        .output()
        .map_err(|e| SignatureRefusal::Run(e.to_string()))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Imports `key_file` into the empty `gnupg_home` (mode 0700, made by the caller), then verifies `signature` over `file`.
///
/// # Errors
/// [`SignatureRefusal`].
pub fn verify_with_gpg(
    gnupg_home: &Path,
    key_file: &Path,
    file: &Path,
    signature: &Path,
    expected_primary: &str,
) -> Result<(), SignatureRefusal> {
    let key = key_file.to_string_lossy();
    gpg(gnupg_home, &["--import", &key])?;
    let listed = gpg(gnupg_home, &["--list-keys", "--with-colons"])?;
    if primary_fingerprint(&listed).as_deref() != Some(normal(expected_primary).as_str()) {
        return Err(SignatureRefusal::WrongKeyFile);
    }
    let status = gpg(
        gnupg_home,
        &[
            "--status-fd=1",
            "--verify",
            &signature.to_string_lossy(),
            &file.to_string_lossy(),
        ],
    )?;
    judge_signature(&status, expected_primary)
}
