//! Stage 1 of an install (nothing is installed): verify the signed rpm files of several releases and read what they require and provide.
//!
//! Called by the runner (no human step), after a step that fetched the files (one GET each, never more):
//! `rpm_stage1 --base <dir>/stage1 --releases <dir with one folder per release> --key <public key file> --mirror-toml <mirror.toml with [signing] key_fingerprint>
//!  --stamp <YYYYMMDDTHHMMSSZ> [--records <dir>] [--require-closed]`
//!
//! Exit 0 only when every digest and signature held. With `--require-closed` the exit is also red when a requirement is answered by no file
//! of the set or when the files form a cycle that needs one transaction; without it that is recorded as `red` and the run still succeeds,
//! because the aim of the first runs is to SEE the closure.

#[cfg(unix)]
#[path = "rpm_stage1/unix.rs"]
mod unix;

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    unix::main()
}

/// The run needs a Unix system (own XDG dirs, file modes): on any other system it refuses and starts nothing.
#[cfg(not(unix))]
fn main() {
    eprintln!("rpm_stage1: the check needs a Unix system; nothing was started");
    std::process::exit(2);
}
