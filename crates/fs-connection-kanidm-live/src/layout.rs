//! The run directory: everything of one run lives under one root, and the child sees only these directories.
//!
//! Pattern: Value Object (a checked id, a checked root) - no path is ever built from text the caller passes without a check.

use std::ffi::OsString;
use std::fmt;
use std::fs::DirBuilder;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};

/// Why a run id or a run root is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutError {
    /// The time stamp is not 16 characters of digits, `T` and `Z` (`20261228T141500Z`).
    BadStamp,
    /// The base is not an absolute path, or has a `.` or `..` part.
    BadBase,
    /// A directory could not be made.
    Create(String),
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadStamp => f.write_str("the run time stamp is not YYYYMMDDTHHMMSSZ"),
            Self::BadBase => f.write_str(
                "the base of the run directories is not an absolute path without . or ..",
            ),
            Self::Create(why) => write!(f, "a run directory could not be made: {why}"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// The id of one run: UTC time and the pid of the runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunId(String);

impl RunId {
    /// # Errors
    /// [`LayoutError::BadStamp`] when the stamp is not `YYYYMMDDTHHMMSSZ`.
    pub fn new(utc_stamp: &str, pid: u32) -> Result<Self, LayoutError> {
        let shape = utc_stamp.len() == 16
            && utc_stamp.as_bytes()[8] == b'T'
            && utc_stamp.as_bytes()[15] == b'Z'
            && utc_stamp
                .bytes()
                .enumerate()
                .all(|(at, b)| at == 8 || at == 15 || b.is_ascii_digit());
        if shape {
            Ok(Self(format!("{utc_stamp}-{pid}")))
        } else {
            Err(LayoutError::BadStamp)
        }
    }

    /// The id as text, safe as a folder name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Every directory of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLayout {
    /// The root of the run; the only folder removed at the end.
    pub root: PathBuf,
    /// `XDG_DATA_HOME` of the child.
    pub xdg_data: PathBuf,
    /// `XDG_CONFIG_HOME` of the child.
    pub xdg_config: PathBuf,
    /// `XDG_CACHE_HOME` of the child.
    pub xdg_cache: PathBuf,
    /// `XDG_STATE_HOME` of the child.
    pub xdg_state: PathBuf,
    /// `XDG_RUNTIME_DIR` of the child.
    pub runtime: PathBuf,
    /// `HOME` of the child (never the home of a person).
    pub home: PathBuf,
    /// The database, the backups and the logs of the server.
    pub data: PathBuf,
    /// The unpacked release.
    pub release: PathBuf,
    /// The throwaway certificates.
    pub tls: PathBuf,
    /// The rendered configuration.
    pub config: PathBuf,
}

impl RunLayout {
    /// The layout below `base/<id>`.
    ///
    /// # Errors
    /// [`LayoutError::BadBase`] when `base` is not absolute or has a `.` or `..` part.
    pub fn new(base: &Path, id: &RunId) -> Result<Self, LayoutError> {
        // `Path::components` drops a `.` in the middle (`/srv/./x`) and an empty part (`/srv//x`), so the parts are read from the raw bytes.
        let plain = base.is_absolute()
            && base
                .as_os_str()
                .as_bytes()
                .split(|b| *b == b'/')
                .skip(1)
                .all(|part| !part.is_empty() && part != b"." && part != b"..");
        if !plain {
            return Err(LayoutError::BadBase);
        }
        let root = base.join(id.as_str());
        let xdg = root.join("xdg");
        Ok(Self {
            xdg_data: xdg.join("data"),
            xdg_config: xdg.join("config"),
            xdg_cache: xdg.join("cache"),
            xdg_state: xdg.join("state"),
            runtime: root.join("runtime"),
            home: root.join("home"),
            data: root.join("data"),
            release: root.join("release"),
            tls: root.join("tls"),
            config: root.join("config"),
            root,
        })
    }

    /// Every directory the run makes, in the order of making.
    #[must_use]
    pub fn directories(&self) -> Vec<&Path> {
        vec![
            &self.root,
            &self.xdg_data,
            &self.xdg_config,
            &self.xdg_cache,
            &self.xdg_state,
            &self.runtime,
            &self.home,
            &self.data,
            &self.release,
            &self.tls,
            &self.config,
        ]
        .into_iter()
        .map(PathBuf::as_path)
        .collect()
    }

    /// Makes the directories, each with the mode 0700 (the base is made too).
    ///
    /// # Errors
    /// [`LayoutError::Create`] when one cannot be made, or the root already exists (one id, one run).
    pub fn create(&self) -> Result<(), LayoutError> {
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        if let Some(parent) = self.root.parent() {
            builder
                .create(parent)
                .map_err(|e| LayoutError::Create(e.to_string()))?;
        }
        DirBuilder::new()
            .mode(0o700)
            .create(&self.root)
            .map_err(|e| LayoutError::Create(e.to_string()))?;
        for dir in self.directories().into_iter().skip(1) {
            builder
                .create(dir)
                .map_err(|e| LayoutError::Create(e.to_string()))?;
        }
        Ok(())
    }

    /// The ONLY environment of the child (the caller's environment is cleared first): the four XDG dirs, the runtime dir and a home below the root.
    #[must_use]
    pub fn child_env(&self) -> Vec<(&'static str, OsString)> {
        vec![
            ("XDG_DATA_HOME", self.xdg_data.clone().into()),
            ("XDG_CONFIG_HOME", self.xdg_config.clone().into()),
            ("XDG_CACHE_HOME", self.xdg_cache.clone().into()),
            ("XDG_STATE_HOME", self.xdg_state.clone().into()),
            ("XDG_RUNTIME_DIR", self.runtime.clone().into()),
            ("HOME", self.home.clone().into()),
        ]
    }

    /// True when `path` is the root or below it (by components, so `root-other` is not below `root`).
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        path.starts_with(&self.root)
            && path
                .components()
                .all(|c| !matches!(c, Component::ParentDir))
    }
}
