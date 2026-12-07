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
//! - **Standby and backup:** the standby cluster's follower of the
//!   primary's Cluster log ([`standby`], ADR-0120), and backups to remote
//!   storage with a rebuild from one (`backup`, behind the `backup`
//!   feature).
//!
//! No binary the workspace ships hosts a node: `karyosd` runs none. A
//! product embeds [`node::ClusterNode`] in its own process;
//! `karyos-cluster-sim` runs nodes under simulation, and `karyos-ffi`'s
//! test kit (feature `test-hooks`) runs nodes in process for a Cluster
//! client's tests.
//!
//! Internal to the Karyos workspace and unstable in alpha, with no
//! compatibility promise. The supported API is the `karyos` facade,
//! `karyos-client` and `karyos-archive`, and the C ABI of `karyos-ffi`
//! under its own `0.y.z` rule.

#[cfg(feature = "backup")]
pub mod backup;
pub mod client;
pub mod cluster_identity;
pub mod consensus;
pub mod custom;
pub mod dedup;
pub mod driver;
mod file;
pub mod guard_delivery;
pub mod guard_follower;
pub mod guards;
pub mod hard_state;
pub mod ingress;
pub mod log;
pub mod mark;
pub mod membership;
pub mod node;
pub mod peer_frame;
pub mod service;
pub mod snapshot;
pub mod standby;

pub use dedup::{DecodeError, DedupConfig, Outcome, Registered, Request, SessionTable};
pub use hard_state::HardState;
pub use log::{
    ChainProblem, Corruption, Entry, EntryAnswer, EntrySlot, LogError, Opened, RaftLog, SlotAnswer,
    stamp,
};
