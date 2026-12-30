// SPDX-License-Identifier: Apache-2.0

//! Consensus module, service container, snapshots and guards.
//!
//! The planned scope is `quantstratum-docs: karyos/SPEC.md` §14
//! (karyos/design/cluster-gap-analysis.md §6). What exists:
//!
//! - **The node** ([`node`], C6): the shipped Cluster node, which drives
//!   the custom Raft core of ADR-0105 ([`consensus`], [`custom`], behind
//!   the core seam of [`driver`]) over the durable Raft log, its
//!   watermark and its term and vote store ([`log`], [`mark`],
//!   [`hard_state`], C4, over the Archive's segment store), persisting
//!   before it sends.
//! - **Around the log:** client deduplication and the replicated session
//!   table ([`dedup`], C7a), snapshots in typed sections ([`snapshot`],
//!   C8a), the service container that feeds a
//!   [`service::ClusteredService`] its committed entries ([`service`],
//!   C10), and membership, voters and learners ([`membership`]).
//! - **Guards** (C9): replicated guards ([`guards`]) and their delivery to
//!   a driver ([`guard_follower`], [`guard_delivery`]).
//! - **Clients:** the ingress session and its admission callback
//!   ([`ingress`]) and the client's failover ([`client`]).
//! - **Identity:** the durable cluster identity and the peer frame that
//!   carries it ([`cluster_identity`], [`peer_frame`], ADR-0123).
//! - **A node's directory:** the durable record of the voters and the
//!   node over a directory of its own, with a membership that never
//!   changes ([`cluster_members`], [`persistent`], ADR-0152).
//! - **Between peers:** the encoding of the messages in that frame, schema 7
//!   ([`peer_codec`], ADR-0152), and what a node of [`persistent`] writes
//!   and reads ([`output`]).
//! - **Standby and backup:** the standby cluster's follower of the
//!   primary's Cluster log ([`standby`], ADR-0120), and backups to remote
//!   storage with a rebuild from one (`backup`, behind the `backup`
//!   feature).
//!
//! No binary the workspace ships hosts a node: `karyosd` runs none. A
//! product embeds [`node::TimedNode`] in its own process;
//! `karyos-cluster-sim` runs nodes under simulation, and `karyos-ffi`'s
//! test kit (feature `test-hooks`) runs nodes in process for a Cluster
//! client's tests.
//!
//! Published on crates.io because `karyos-cluster-sim` and the facade's
//! `cluster` feature depend on it; the facade's `karyos::cluster` is the
//! Cluster's client for a product or a language binding, alpha with no
//! compatibility promise yet. It is internal to Karyos and unstable in
//! alpha, with no compatibility promise, and not supported surface. The
//! supported API, as the Karyos README lists it: the `karyos` facade,
//! `karyos-client`, `karyos-archive` and the analysis surface of
//! `karyos-trace`, and the C ABI under its own `0.y.z` rule;
//! `karyos-cluster-sim` is the public simulation surface of the Cluster.
//! Depend on the `karyos` facade rather than on this crate.

// The helpers that the tests of the crate share with those outside.
#[cfg(test)]
extern crate self as karyos_cluster;

pub mod backlog;
#[cfg(feature = "backup")]
pub mod backup;
pub mod client;
pub mod cluster_identity;
pub mod cluster_members;
pub mod consensus;
pub mod custom;
pub mod dedup;
pub mod driver;
mod file;
pub mod fixed;
pub mod guard_delivery;
pub mod guard_follower;
pub mod guards;
pub mod hard_state;
pub mod ingress;
pub mod log;
pub mod mark;
pub mod membership;
pub mod node;
mod outcomes;
pub mod output;
pub mod peer_codec;
pub mod peer_frame;
pub mod persistent;
pub mod service;
pub mod snapshot;
pub mod snapshot_stream;
pub mod standby;
pub mod timed;

pub use dedup::{DecodeError, DedupConfig, Outcome, Registered, Request, SessionTable};
pub use hard_state::HardState;
pub use log::{
    ChainProblem, Corruption, Entry, EntryAnswer, EntrySlot, LogError, Opened, RaftLog, SlotAnswer,
    stamp,
};
