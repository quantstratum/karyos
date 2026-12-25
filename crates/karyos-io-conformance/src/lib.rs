// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of the network backend contract
//! ([`karyos_io::backend::driver::Backend`]; `quantstratum-docs:
//! karyos/adr/0145-a-driver-and-daemon-over-one-backend-type.md`;
//! karyos#1566), with public items of the other crates only.
//!
//! The user of the suite gives a [`Harness`]: it makes the backend, names
//! the addresses, says which faults it can cause, and sets the limit of every
//! wait. [`Suite::run`] runs every case; [`Suite::names`] and
//! [`Suite::run_one`] let each case have a process of its own, for a backend
//! that starts only once in a process. A case never panics: it gives an
//! [`Outcome`]. One that needs a fault which the harness cannot cause is
//! [`Outcome::NotRun`], with the fault and the reason, and never passes.
//!
//! [`cable::Cable`] is a backend in memory without any socket, over which
//! the suite tests itself.
//!
//! Internal to the Karyos workspace, unstable until R-CORE-26, and not
//! published.

pub mod cable;
mod ends;
mod harness;
mod rig;
mod suite;
mod watched;

pub use harness::{Fault, Harness};
pub use suite::{CaseResult, Outcome, Report, Suite, UnknownCase};
