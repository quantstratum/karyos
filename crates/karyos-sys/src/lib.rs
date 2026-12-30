// SPDX-License-Identifier: Apache-2.0

//! Shared memory mappings, `AtomicBuffer`, rings, broadcast buffer, counters,
//! seqlock slots, TSC and NUMA placement.
//!
//! That is the planned scope from `quantstratum-docs: karyos/SPEC.md` §14. Implemented so far: the
//! term identity types, the slot descriptor and loan word encodings, and the
//! loan, revocation and reclaim handshakes of SPEC.md §4; the decision word,
//! frame types and fragment geometry (`frame`, `sizing`); atomic-only views
//! of memory (`atomic_view`), with a heap backing; and, on Linux, a
//! size-sealed `memfd` mapping viewed only as atomic words (`mmap`). Term byte
//! access exists in `term_memory` (one heap term, never reused) and in
//! `log_buffer` (one lane, with exclusive and concurrent publication,
//! loans, rotation, reclamation, cleaning and reuse), whose backing is
//! heap memory or, on Linux, a shared region a driver creates and a
//! participant in another process attaches to (`LogBuffer::attach`; the
//! regions and descriptor passing are `ipc`'s).
//!
//! The `loan` functions are raw protocol helpers over atomics. They do not
//! enforce who owns a loan word, which lane bank a slot belongs to, that a
//! scan covers every participant, or that only the driver performs driver
//! steps. The future capability types that hand out payload references must
//! enforce those properties; these helpers alone are not that capability.
//!
//! Published on crates.io because `karyos-protocol`, `karyos-client`,
//! `karyos-io`, `karyos-driver`, `karyos-archive` and the `karyos` facade
//! depend on it. It is internal to Karyos and unstable in alpha, with no
//! compatibility promise, and not supported surface. The supported API, as
//! the Karyos README lists it: the `karyos` facade, `karyos-client`,
//! `karyos-archive` and the analysis surface of `karyos-trace`, and the C
//! ABI under its own `0.y.z` rule; `karyos-cluster-sim` is the public
//! simulation surface of the Cluster. Depend on the `karyos` facade rather
//! than on this crate.
//!
//! Three items have a promise of their own, as part of the network backend
//! contract of `karyos-io`: [`log_buffer::ReadLease`],
//! [`log_buffer::LeaseCopyError`] and [`host_clock::host_monotonic_ns`]. They
//! change with a version of that contract only.

#[cfg(feature = "alloc-count")]
pub mod alloc_count;
pub mod applied_epoch;
pub mod atomic_view;
pub mod broadcast;
#[cfg(target_os = "linux")]
pub mod child;
pub mod clock_notice;
#[cfg(not(loom))]
mod cnc_store;
pub mod command_ring;
pub mod conflation;
pub mod counters;
// The typed rings over `diag_ring`; loom models `diag_ring` itself.
#[cfg(not(loom))]
pub mod diag;
pub mod diag_ring;
pub mod error;
pub mod frame;
pub mod freshness;
#[cfg(target_os = "linux")]
pub mod fs;
pub mod guard;
pub mod guard_lease;
pub mod host_clock;
pub mod load_words;
pub mod loan;
pub mod local_gap;
pub mod outcome_ring;
pub mod participant;
// Real memory with std atomics, like `term_memory`.
#[cfg(not(loom))]
#[cfg(target_os = "linux")]
pub mod ipc;
#[cfg(not(loom))]
pub mod log_buffer;
#[cfg(target_os = "linux")]
pub mod mmap;
pub mod publication;
pub mod random;
pub mod rate_limit;
pub mod rate_policy_slot;
mod retry;
pub mod schedule_ring;
#[cfg(target_os = "linux")]
pub mod secure_dir;
pub mod spawn_window;
#[cfg(target_os = "linux")]
pub mod xsk_map;
// Used only by `log_buffer`, which Loom builds leave out.
#[cfg(not(loom))]
pub mod receive;
pub mod record_journal;
pub mod registration;
pub mod sender_end;
pub mod sizing;
pub mod slot;
pub mod submission_frontier;
pub mod sync;
pub mod term;
#[cfg(not(loom))]
pub mod term_bytes;
// Real memory with std atomics; the Loom model covers `publication` instead.
#[cfg(not(loom))]
pub mod term_memory;
// The trace mirror over `diag_ring`, like the typed rings of `diag`.
#[cfg(not(loom))]
pub mod trace_mirror;
// Pause points for multi-process tests (feature `test-hooks`) and Loom models.
#[cfg(any(feature = "test-hooks", loom))]
pub mod test_pause;
// Signals to a test's own child processes, only while unreaped (feature
// `test-hooks`; karyos#1425).
#[cfg(all(unix, feature = "test-hooks", not(loom)))]
pub mod test_signal;

pub use error::{LayoutError, SysError};
