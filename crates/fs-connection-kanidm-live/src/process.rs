//! The child of the run, known by its pid, its start time and its program, and signalled only while all three still match.
//!
//! Pattern: Value Object + Guard - a pid alone is not an identity (a pid is reused); the start time of the process (field 22 of `/proc/<pid>/stat`)
//! and the program it runs (`/proc/<pid>/exe`) must equal what was captured at the start, else nothing is sent and the pid file is called stale.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};

/// Why the child could not be known or signalled.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessError {
    /// `/proc/<pid>/stat` is missing or has no start time.
    NoStat(String),
    /// The pid is not a valid pid.
    BadPid,
    /// The pid file has not the shape `<pid> <start ticks> <program>`.
    BadPidFile,
    /// The signal could not be sent.
    Signal(String),
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoStat(why) => write!(f, "stat of the process: {why}"),
            Self::BadPid => f.write_str("not a valid pid"),
            Self::BadPidFile => f.write_str("the pid file is not `<pid> <start ticks> <program>`"),
            Self::Signal(why) => write!(f, "signal: {why}"),
        }
    }
}

impl std::error::Error for ProcessError {}

/// What `/proc/<pid>/stat` says that the run needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatInfo {
    /// The state letter (`Z` is a zombie, dead for the run).
    pub state: char,
    /// Field 22: the start time in clock ticks since boot.
    pub start_ticks: u64,
}

/// Reads the text of `/proc/<pid>/stat`. The program name (field 2) may hold spaces and brackets, so the fields are counted after the LAST `)`.
///
/// # Errors
/// [`ProcessError::NoStat`] when the text has no closing bracket or too few fields.
pub fn parse_stat(text: &str) -> Result<StatInfo, ProcessError> {
    let after = text
        .rfind(')')
        .map(|at| &text[at + 1..])
        .ok_or_else(|| ProcessError::NoStat("no )".to_owned()))?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // after ")" the first field is field 3 (the state); field 22 is therefore the 20th.
    let state = fields
        .first()
        .and_then(|s| s.chars().next())
        .ok_or_else(|| ProcessError::NoStat("no state".to_owned()))?;
    let start_ticks = fields
        .get(19)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ProcessError::NoStat("no start time".to_owned()))?;
    Ok(StatInfo { state, start_ticks })
}

/// What happened to the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The pid is gone, is a zombie, or is another process now: nothing was sent.
    AlreadyGone,
    /// The child ended after SIGTERM.
    Terminated,
    /// The child had to be killed after the grace time.
    Killed,
}

/// The child of this run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnChild {
    pid: u32,
    start_ticks: u64,
    program: PathBuf,
}

impl OwnChild {
    /// The child with the pid `pid` that runs the program `program`, captured now.
    ///
    /// # Errors
    /// [`ProcessError`] when the pid does not exist.
    pub fn capture(pid: u32, program: &Path) -> Result<Self, ProcessError> {
        let info = stat_of(pid)?;
        Ok(Self {
            pid,
            start_ticks: info.start_ticks,
            program: program.to_path_buf(),
        })
    }

    /// The child from a pid file written by [`OwnChild::to_text`].
    ///
    /// # Errors
    /// [`ProcessError::BadPidFile`].
    pub fn from_text(text: &str) -> Result<Self, ProcessError> {
        let mut words = text.trim_end().splitn(3, ' ');
        let pid = words
            .next()
            .and_then(|w| w.parse().ok())
            .ok_or(ProcessError::BadPidFile)?;
        let start_ticks = words
            .next()
            .and_then(|w| w.parse().ok())
            .ok_or(ProcessError::BadPidFile)?;
        let program = words
            .next()
            .filter(|w| !w.is_empty())
            .ok_or(ProcessError::BadPidFile)?;
        Ok(Self {
            pid,
            start_ticks,
            program: PathBuf::from(program),
        })
    }

    /// The text of the pid file.
    #[must_use]
    pub fn to_text(&self) -> String {
        format!(
            "{} {} {}\n",
            self.pid,
            self.start_ticks,
            self.program.display()
        )
    }

    /// True while the pid is alive, not a zombie, started at the captured time and runs the captured program.
    #[must_use]
    pub fn is_still(&self) -> bool {
        match stat_of(self.pid) {
            Ok(info) => {
                info.state != 'Z'
                    && info.start_ticks == self.start_ticks
                    && std::fs::read_link(format!("/proc/{}/exe", self.pid))
                        .is_ok_and(|exe| exe == self.program)
            }
            Err(_) => false,
        }
    }

    /// SIGTERM, then after `grace` SIGKILL; a pid that is not this child any more is never signalled.
    ///
    /// # Errors
    /// [`ProcessError`] when a signal cannot be sent.
    pub fn terminate(&self, grace: Duration) -> Result<Outcome, ProcessError> {
        if !self.is_still() {
            return Ok(Outcome::AlreadyGone);
        }
        let pid = i32::try_from(self.pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(ProcessError::BadPid)?;
        kill_process(pid, Signal::TERM).map_err(|e| ProcessError::Signal(e.to_string()))?;
        let until = Instant::now() + grace;
        while Instant::now() < until {
            if !self.is_still() {
                return Ok(Outcome::Terminated);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !self.is_still() {
            return Ok(Outcome::Terminated);
        }
        kill_process(pid, Signal::KILL).map_err(|e| ProcessError::Signal(e.to_string()))?;
        Ok(Outcome::Killed)
    }
}

fn stat_of(pid: u32) -> Result<StatInfo, ProcessError> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| ProcessError::NoStat(e.to_string()))?;
    parse_stat(&text)
}
