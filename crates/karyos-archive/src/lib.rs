// SPDX-License-Identifier: Apache-2.0

//! Recording, catalog, replay and recording groups (quantstratum-docs:
//! karyos/SPEC.md §8; karyos/design/archive-gap-analysis.md).
//!
//! What exists: the CRC-32C ([`crc32c`]); the segment store of one
//! recording ([`segment`], A2) and the catalog of an archive directory
//! ([`catalog`], A3); the recorder of a stream lane and its frame sources
//! ([`recorder`], [`source`], [`queue`], A4); the Archive's agent thread,
//! which runs the recorders, the replays and retention ([`agent`]); its
//! control messages, server and client ([`control`], [`server`],
//! [`client`], A5 and A6); the durable-prefix acknowledgement
//! ([`durable`]); recording groups: capture, the Gateway, the journal,
//! checkpoints and deterministic replay ([`group`], A7 to A9); sealing and
//! the tamper-evidence hash chain, wired into the running Archive
//! ([`integrity`], A10, karyos#961), with tiered storage; and recording
//! replication between Archives ([`replication`]).

#![forbid(unsafe_code)]

/// Counts this test binary's allocations, for the replication duty that
/// must not allocate in a steady state (`karyos_sys::alloc_count`;
/// karyos#1113).
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;

pub mod agent;
pub mod catalog;
pub mod client;
pub mod control;
pub mod crc32c;
pub mod disk;
pub mod durable;
#[cfg(test)]
mod fault;
pub mod group;
pub mod integrity;
pub mod queue;
pub mod recorder;
pub mod replication;
pub mod segment;
pub mod server;
#[cfg(test)]
mod test_wait;

pub use segment::replay;
pub mod source;
