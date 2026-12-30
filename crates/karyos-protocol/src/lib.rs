// SPDX-License-Identifier: Apache-2.0

//! Frame layouts, flyweights and channel URI parsing.
//!
//! That is the planned scope from `quantstratum-docs: karyos/SPEC.md` §14. Implemented so far: the
//! frame header, word 0, flags, frame types and trace extension encodings,
//! term length, MTU and message sizing (SPEC.md §4 and §5); and sequential
//! flyweights that append message blocks to, and scan them from, a term held
//! in a byte slice; and the client command and driver response messages of
//! the CnC structures (`cnc`); and re-exports of the bounded record journal
//! (`journal`) and the host clock (`host_clock`) of `karyos-sys`; and the
//! data-path tracing hook that `karyos-trace` implements (`trace_hook`); and
//! the trusted network control codecs and the datagram dispatcher
//! (`network`, `quantstratum-docs: karyos/design/network-control-schemas.md`);
//! and the protection seam of the wire data path (`protection`,
//! `quantstratum-docs: karyos/design/measurement-harness.md` §5.2);
//! and the persistent deficit round robin of priority lanes (`lanes`,
//! `quantstratum-docs: karyos/design/aggregate-lanes.md`); and channel URI
//! parsing (`channel`, SPEC.md §5). Concurrent shared-memory access is not
//! here: it is `karyos-sys`'s (`log_buffer`, `term_bytes`).
//!
//! Published on crates.io because `karyos-client`, `karyos-io`,
//! `karyos-driver` and `karyos-trace` depend on it. It is internal to
//! Karyos and unstable in alpha, with no compatibility promise, and not
//! supported surface. The supported API, as the Karyos README lists it: the
//! `karyos` facade, `karyos-client`, `karyos-archive` and the analysis
//! surface of `karyos-trace`, and the C ABI under its own `0.y.z` rule;
//! `karyos-cluster-sim` is the public simulation surface of the Cluster.
//! Depend on the `karyos` facade rather than on this crate.

pub mod admission;
pub mod channel;
pub mod cnc;
pub mod error;
pub mod frame;
pub mod host_clock;
pub mod journal;
pub mod lanes;
pub mod network;
pub mod protection;
pub mod realtime;
pub mod roles;
pub mod sizing;
pub mod term;
pub mod trace_hook;
pub mod versions;

pub use error::{LayoutError, ProtocolError};

/// The counting allocator, so tests can prove a call allocates nothing
/// (`karyos_sys::alloc_count`).
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;
