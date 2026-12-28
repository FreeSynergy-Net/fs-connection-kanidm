//! The throwaway live run of a signed Kanidm release (server part, without the adapter).
//!
//! Pattern: Facade (declarations and re-exports only). Every part is a small pure function over values (render, layout, digest, the judgement of
//! a signature status, the reading of `/proc`), so its rows need no network and no Kanidm binary; the live part is the example `live_run`.
//! Unix only: the run starts a child and signals it by its own pid.

#![cfg(unix)]
#![deny(missing_docs)]
#![warn(clippy::pedantic)]

mod gpg;
mod layout;
mod process;
mod ready;
mod record;
mod release;
mod render;
mod tls;

pub use gpg::{SignatureRefusal, judge_signature, primary_fingerprint, verify_with_gpg};
pub use layout::{LayoutError, RunId, RunLayout};
pub use process::{Outcome, OwnChild, ProcessError, StatInfo, parse_stat};
pub use ready::{ReadyError, wait_ready};
pub use record::{Record, RecordError, refuse_secrets};
pub use release::{ReleaseError, Sums, unpack_release, verify_file};
pub use render::{RenderError, render, service_values, set_bind_address, throwaway_vault};
pub use tls::{Tls, TlsError, throwaway_tls};
