//! The live run (server part): verify the signed release, render the config, start `kanidmd` in a run directory of its own, wait for `/status`,
//! record, and clean up by the own pid only.
//!
//! Called by the runner (no human step):
//! `live_run --base <dir>/live-kanidm --release-dir <dir with the assets> --key <public key file> --mirror-toml <mirror.toml>
//!  --template <config/server.toml> --service-toml <service.toml> --stamp <YYYYMMDDTHHMMSSZ> [--records <dir>]`
//!
//! Exit 0 only when every step was ok. A bad digest or signature stops before anything is unpacked or started.

#[cfg(unix)]
#[path = "live_run/unix.rs"]
mod unix;

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    unix::main()
}

/// The run needs a Unix system (own XDG dirs, process groups, file modes): on any other system it refuses and starts nothing.
#[cfg(not(unix))]
fn main() {
    eprintln!("live_run: the live run of Kanidm needs a Unix system; nothing was started");
    std::process::exit(2);
}
