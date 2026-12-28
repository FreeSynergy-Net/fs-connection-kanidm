//! The guard of a run: whatever way the run ends, the run root and the lock go and only the own child is stopped.
//!
//! Pattern: Guard (RAII) - the value is made right after the run root and the lock exist; its `Drop` stops the child that was handed to it (by
//! pid, start time and program, never by name) and removes the run root and the lock file. A `?` anywhere after the start, a refusal or a panic
//! therefore leaves no `tls/key.pem` and no lock behind. The records are written by the caller BEFORE the guard ends.

use std::path::PathBuf;
use std::time::Duration;

use crate::{OwnChild, RunLayout};

/// How long the child gets to end after SIGTERM before it is killed.
const GRACE: Duration = Duration::from_secs(10);

/// Removes the run root and the lock, and stops the own child, when it ends.
#[derive(Debug)]
pub struct RunGuard {
    root: PathBuf,
    lock: PathBuf,
    child: Option<OwnChild>,
}

impl RunGuard {
    /// The guard of the run with the layout `layout` and the lock file `lock`.
    #[must_use]
    pub fn new(layout: &RunLayout, lock: PathBuf) -> Self {
        Self {
            root: layout.root.clone(),
            lock,
            child: None,
        }
    }

    /// Hands the started child to the guard.
    pub fn keep_child(&mut self, child: OwnChild) {
        self.child = Some(child);
    }

    /// The child, while the guard holds one.
    #[must_use]
    pub fn child(&self) -> Option<&OwnChild> {
        self.child.as_ref()
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        if let Some(child) = &self.child {
            let _ = child.terminate(GRACE);
        }
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_file(&self.lock);
    }
}
