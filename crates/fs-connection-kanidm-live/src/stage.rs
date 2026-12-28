//! The release files, copied ONCE into the run root; every later check and the unpacking read only the copies.
//!
//! Pattern: Snapshot + Guard - the four files of the release are read from `--release-dir` exactly once, by one open handle each, opened with `NOFOLLOW` (a link or a
//! file that is not a regular file is refused), and written with `O_EXCL` and mode 0600 into a folder of the run root that only this person can
//! enter. The signature, the digest and the unpacking then work on the copies, so the original cannot change between the check and the use.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags};

use crate::ReleaseError;

fn plain(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && name != "." && name != ".."
}

/// Copies each of `names` from `from` into `into` (an existing folder), refusing a link and a file that is not a regular file.
///
/// # Errors
/// [`ReleaseError::Io`] for a name that is not one plain name, a missing file, a link, a file of another kind, or a copy that fails.
pub fn stage_release(from: &Path, into: &Path, names: &[&str]) -> Result<(), ReleaseError> {
    for name in names {
        if !plain(name) {
            return Err(ReleaseError::Io(format!("`{name}` is not one plain name")));
        }
        let source = from.join(name);
        // One open, no path read twice: `NOFOLLOW` makes a link fail at the open itself (no lstat before it that a swap could slip behind); `NONBLOCK` makes the open of a FIFO return at once, so the regular-file check below refuses it instead of the open waiting for a writer.
        let fd = rustix::fs::open(
            &source,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::LOOP {
                ReleaseError::Io(format!("{name}: a link is refused"))
            } else {
                ReleaseError::Io(format!("{name}: {e}"))
            }
        })?;
        let mut reader = File::from(fd);
        let regular = reader
            .metadata()
            .map_err(|e| ReleaseError::Io(format!("{name}: {e}")))?
            .is_file();
        if !regular {
            return Err(ReleaseError::Io(format!("{name}: not a regular file")));
        }
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(into.join(name))
            .map_err(|e| ReleaseError::Io(format!("{name}: {e}")))?;
        io::copy(&mut reader, &mut writer).map_err(|e| ReleaseError::Io(format!("{name}: {e}")))?;
    }
    Ok(())
}
