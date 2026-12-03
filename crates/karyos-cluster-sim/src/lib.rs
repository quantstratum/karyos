// SPDX-License-Identifier: Apache-2.0

//! The public simulation surface of the Karyos Cluster (R-CORE-4,
//! quantstratum/karyos#748; quantstratum-docs:
//! karyos/design/public-simulation-surface.md): a deterministic, seeded,
//! single-threaded run of several nodes on skewed virtual clocks over a
//! faulty network, and a disk that crashes, reorders, tears and fails
//! flushes.
//!
//! - [`cluster`]: the scheduler, [`cluster::ClusterSim`], which ticks each
//!   [`cluster::Node`] on its own clock and delivers its messages, with
//!   crash, restart and a clock step at a step;
//! - [`net`]: the simulated network, with per-link delay, loss, reorder and
//!   duplication, and cuts, isolation, splits and heals;
//! - [`delivery`]: the shipped Cluster node on a simulated disk, and a
//!   client with a session, over the consumer's `ClusteredService`;
//! - [`disk`]: the simulated disk;
//! - [`clock`] and [`rng`]: virtual time and the run's seeded generator;
//! - [`run`]: a run of the shipped Cluster under core faults, with the
//!   consumer's service and sidecar, its history and the core's checks;
//!   with replicated guards, the guard kill through a port the consumer
//!   supplies.
//!
//! A run is a function of its seed: one generator per run, each link's
//! fault draws a function of the seed and the link, and no wall time or
//! thread. A failing run reports its seed and its last steps
//! ([`Failure`]).
//!
//! The guard kill is checked up to its delivery to the consumer's port
//! and no further (design §3.6, owner decision D67): this crate has no
//! driver, since `karyos-driver` is not published, so proving that sends
//! stop after a kill is the consumer's, with its own driver behind its
//! port ([`run::check`] states what is and is not checked).
//!
//! It is the published part of the simulator (design §3.5); the Raft
//! evaluation harness, its candidates, corpus and probe stay in the
//! unpublished `karyos-sim`, which builds on this crate.

pub mod clock;
pub mod cluster;
pub mod delivery;
pub mod disk;
mod failure;
pub mod net;
pub mod rng;
pub mod run;

pub use clock::SimClock;
pub use failure::Failure;
pub use rng::Rng;
