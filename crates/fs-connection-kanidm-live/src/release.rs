//! The release files: the digest list, the digest of one file, and the unpacking of the tarball.
//!
//! Pattern: Value Object (the list of digests) + Guard - a file is used only after its digest equals the one in `SHA256SUMS.txt`; a name that is not
//! listed is refused. The signature of the files is checked by [`crate::verify_with_gpg`] before this list is trusted.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Why a release file is refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReleaseError {
    /// A line of the list is not `<64 hex digits>  <name>`.
    BadLine(usize),
    /// The name is not in the list.
    NotListed(String),
    /// The digest of the file differs from the list.
    Mismatch(String),
    /// A file could not be read or unpacked.
    Io(String),
    /// The unpacked release holds no `kanidmd`.
    NoServer,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLine(n) => write!(f, "line {n} of the digest list is not `<sha256>  <name>`"),
            Self::NotListed(name) => write!(f, "`{name}` is not in the digest list"),
            Self::Mismatch(name) => write!(f, "the digest of `{name}` differs from the list"),
            Self::Io(why) => write!(f, "release file: {why}"),
            Self::NoServer => f.write_str("the unpacked release holds no kanidmd"),
        }
    }
}

impl std::error::Error for ReleaseError {}

/// The digests of `SHA256SUMS.txt`: name to lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sums(BTreeMap<String, String>);

impl Sums {
    /// Reads the `sha256sum` format: `<64 hex>  <name>` (a `*` before the name is allowed); blank lines are skipped.
    ///
    /// # Errors
    /// [`ReleaseError::BadLine`] for any other line.
    pub fn parse(text: &str) -> Result<Self, ReleaseError> {
        let mut map = BTreeMap::new();
        for (at, line) in text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
        {
            let (digest, name) = line.split_once(' ').ok_or(ReleaseError::BadLine(at + 1))?;
            let name = name.trim_start_matches([' ', '*']);
            let hex = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
            if !hex || name.is_empty() || name.contains('/') {
                return Err(ReleaseError::BadLine(at + 1));
            }
            map.insert(name.to_owned(), digest.to_ascii_lowercase());
        }
        Ok(Self(map))
    }

    /// The digest of `name`, when it is listed.
    #[must_use]
    pub fn digest_of(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

/// Checks the file `dir/name` against the list.
///
/// # Errors
/// [`ReleaseError::NotListed`], [`ReleaseError::Mismatch`], or [`ReleaseError::Io`].
pub fn verify_file(dir: &Path, name: &str, sums: &Sums) -> Result<(), ReleaseError> {
    let want = sums
        .digest_of(name)
        .ok_or_else(|| ReleaseError::NotListed(name.to_owned()))?;
    let mut file =
        File::open(dir.join(name)).map_err(|e| ReleaseError::Io(format!("{name}: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|e| ReleaseError::Io(format!("{name}: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    let mut got = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(got, "{b:02x}");
    }
    if got == want {
        Ok(())
    } else {
        Err(ReleaseError::Mismatch(name.to_owned()))
    }
}

/// Unpacks the verified tarball into `into` (the tar reader refuses a path that leaves the folder) and returns the path of the `kanidmd` file.
///
/// # Errors
/// [`ReleaseError::Io`] when it cannot be unpacked, [`ReleaseError::NoServer`] when no file `kanidmd` is in it.
pub fn unpack_release(tarball: &Path, into: &Path) -> Result<PathBuf, ReleaseError> {
    let file = File::open(tarball).map_err(|e| ReleaseError::Io(e.to_string()))?;
    tar::Archive::new(flate2::read::GzDecoder::new(file))
        .unpack(into)
        .map_err(|e| ReleaseError::Io(e.to_string()))?;
    find_server(into, 0).ok_or(ReleaseError::NoServer)
}

fn find_server(dir: &Path, depth: usize) -> Option<PathBuf> {
    if depth > 4 {
        return None;
    }
    let mut folders = Vec::new();
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        let kind = entry.file_type().ok()?;
        if kind.is_file() && entry.file_name() == "kanidmd" {
            return Some(path);
        }
        if kind.is_dir() {
            folders.push(path);
        }
    }
    folders
        .into_iter()
        .find_map(|folder| find_server(&folder, depth + 1))
}
