// SPDX-License-Identifier: Apache-2.0

//! Driver conductor, sender, receiver, flow control and path arbitration.
//!
//! That is the planned scope from `quantstratum-docs: karyos/SPEC.md` §14. Implemented so far: the
//! embedded driver, which owns one log buffer and its conductor per stream in
//! the application's process, admits clients and serves their commands, and
//! runs conductor duty when the application calls
//! [`EmbeddedDriver::do_work`]; on Linux, the admission server for client
//! processes (`admission`); and the network sender and receiver agents,
//! on the conductor's duty cycle or on their own threads ([`agents`],
//! [`net`]), over `karyos-io`'s backends. The media driver process is
//! `karyosd`, in `karyos-tools`.
//!
//! Internal to Karyos and unstable in alpha, with no compatibility
//! promise, and not supported surface. The supported API, as the Karyos
//! README lists it: the `karyos` facade, `karyos-client`, `karyos-archive`
//! and the analysis surface of `karyos-trace`, and the C ABI under its own
//! `0.y.z` rule; `karyos-cluster-sim` is the public simulation surface of
//! the Cluster. The crate is published for
//! consumers that run a driver in their own process from Rust, such as
//! the Python binding (karyos#1447). The public items hidden from this
//! documentation exist for the workspace's tests and are not for use, and
//! the `test-hooks` feature is never enabled outside tests.

#[cfg(target_os = "linux")]
pub mod admission;
pub mod agents;
pub mod authority;
mod backend_counters;
mod capabilities;
mod client_counters;
pub mod clock;
mod commands;
pub mod counters;
pub mod diagnostics;
pub mod embedded;
pub mod error;
mod generations;
pub mod grant_audit;
pub mod guard_ack;
pub mod guard_audit;
pub mod guard_authority;
pub mod guard_gate;
mod guard_streams;
pub mod guards;
mod ledger;
pub mod managed;
pub mod managed_store;
pub mod membership;
pub mod net;
mod network_journals;
pub mod paths;
mod positions;
mod realtime_evidence;
pub mod recording;
mod remote_generations;
pub mod remote_guard;
pub mod repair;
pub mod replay;
pub mod rtt;
pub mod schedule;
pub mod sessions;
pub(crate) mod shared_words;
pub mod signed_control;
#[cfg(target_os = "linux")]
pub mod sizing;
pub mod sm_schedule;
pub mod spin;
pub mod timed_gate;
// The H7 timing harness of `karyos-protocol`, shared rather than copied:
// that crate keeps it test-only, so it is included here by path.
#[cfg(test)]
#[allow(
    dead_code,
    reason = "the AEAD backend probes serve the encrypted class's H7 tests"
)]
#[path = "../../karyos-protocol/src/protection/timing.rs"]
mod timing;
mod trace_journals;
pub mod wire_auth;
pub mod wire_enc;
pub mod wire_keys;

#[cfg(test)]
pub(crate) mod test_ports;

/// The lib tests count allocations where a test arms the counter (the
/// trace drain path); unarmed, it is the system allocator.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;

#[cfg(target_os = "linux")]
pub use admission::{DEFAULT_MAX_TOOLS, IpcConfig, MAX_PROBES_PER_STEP};
pub use clock::{MonotonicClock, SystemClock};
pub use embedded::{
    AggregateConfig, AggregateHandle, DriverConfig, EmbeddedDriver, FIRST_INCARNATION,
    FailedReason, LocalPublication, LocalStreamConfig, NotReadyReason, Readiness, StreamConfig,
    StreamHandle, StreamState, stream_lane_bytes,
};
pub use error::{
    AuthRefusal, AuthUnsupported, DriverError, EndpointLimit, TimedNetworkUnsupported,
    WalkerUnavailable,
};
pub use generations::{GenerationInfo, Reconfiguration};
pub use guards::{
    Audit, AuditOutcome, AuditRecord, GuardHandle, GuardRate, LaneRefusal, RateAuthority,
    RateChangeError, RateScope, Requester,
};
pub use karyos_client::ConflatedSubscription;
pub use karyos_sys::log_buffer::{LossPolicy, SealReason, SealState};
