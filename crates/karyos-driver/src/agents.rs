// SPDX-License-Identifier: Apache-2.0

//! The driver's network agents (`quantstratum-docs:
//! karyos/design/driver-network-agents.md`, phase 2 of §10; decisions
//! DN-1, DN-2, DN-3, DN-8 and DN-9, coordinator ACS 15332): the sender and
//! receiver agent objects, the bounded rings that connect them to the
//! conductor, and the runner that gives them threads.
//!
//! - **Agents (DN-1).** [`SenderAgent`] and [`ReceiverAgent`] are plain
//!   structs with one duty entry point, `do_work(now) -> work count`. They
//!   own their state; the conductor reaches them only through their rings
//!   and their stop flag. This phase gives them no network work: they serve
//!   a ping, used by tests and by health checks.
//! - **Rings (DN-3).** Each agent has a command ring from the conductor and
//!   an event ring to it ([`ring`]). The conductor reserves the reply's
//!   event slot when it posts a command, so a reply never finds the ring
//!   full; the command is refused, and nothing posted, when either slot is
//!   unavailable.
//! - **Threading (DN-2, SPEC.md §3).** In [`ThreadingMode::Shared`] the
//!   caller drives [`NetworkAgents::do_work`] on its own thread, next to
//!   the conductor. [`AgentRunner`] owns the threads of the other modes:
//!   one per agent ([`ThreadingMode::Dedicated`]) or one for both
//!   ([`ThreadingMode::SharedNetwork`]). Whenever both agents share a
//!   thread the receiver runs first in each iteration. Optional core
//!   pinning in Dedicated mode (design §2.2) is not here; it comes with the
//!   standalone driver's runner configuration (phase 8).
//! - **Stop (DN-8).** Stop cannot be refused: each agent has a stop flag
//!   ([`AgentLink::request_stop`]) that it checks at the start of every
//!   cycle, whatever its rings hold. [`AgentRunner::stop`] sets both flags,
//!   joins the threads within a timeout and hands the agents back; a thread
//!   that does not stop in time is returned to the conductor
//!   ([`LateAgent`]), never detached silently.
//! - **Failure (DN-9).** An agent that returns an error or panics stops its
//!   thread; the runner reports it and still hands the agent back, so its
//!   resources can be released. The conductor treats it as fatal for the
//!   driver.

mod alone;
pub mod chain;
pub(crate) mod conflated_gate;
pub use conflated_gate::BarrierAckBound;
pub use path_health::PathCells;
pub mod control;
pub mod data;
pub(crate) mod ended;
pub mod endpoints;
pub mod images;
pub mod net_trace;
pub(crate) mod path_health;
pub mod repair;
pub mod ring;
pub mod roles;

use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use karyos_io::backend::driver::{Backend, RxBack, RxHalf, Seat, TxBack, TxHalf};
use karyos_io::backend::{BackendFailure, OpenError, QueueError, TxQueueId};
use ring::{PostError, Reservation, RingReceiver, RingSender};

use crate::embedded::StreamTerms;
use karyos_sys::counters::Counter;
use karyos_sys::term_bytes::HeapTerms;

/// Which network agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentKind {
    /// The sender agent.
    Sender,
    /// The receiver agent.
    Receiver,
}

/// The SPEC.md §3 threading modes.
///
/// A receiving host keeps the receiver's threads (the receiver agent, and
/// an encrypted endpoint's receive shards and verifiers) off the CPU that
/// serves the network interface's receive queue for the flow, and off
/// that CPU's SMT siblings, with the host's CPU affinity or interrupt
/// placement. One flow hashes to one queue; a thread sharing that queue's
/// CPU delays its receive softirq, and the NIC drops datagrams before any
/// socket sees them (its `rx_missed_errors`). At 2 000 000 datagrams a
/// second the drops of a shared CPU failed the encrypted R4 runs between
/// two hosts; kept apart, they held (karyos#650).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadingMode {
    /// Conductor, sender and receiver each on its own thread.
    Dedicated,
    /// Conductor on one thread, sender and receiver on another.
    SharedNetwork,
    /// Every agent on the caller's thread.
    Shared,
}

/// Errors of the network agents and their runner.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    /// A configuration value is outside its range.
    #[error("invalid agent configuration: {0}")]
    InvalidConfig(&'static str),
    /// The command ring or the reply slot of the event ring is full.
    #[error("the {0:?} agent's rings are full")]
    Busy(AgentKind),
    /// The agent's rings are disconnected: it stopped or failed.
    #[error("the {0:?} agent is gone")]
    Gone(AgentKind),
    /// A ring invariant broke (a held slot found the ring full, or a
    /// reservation of another ring).
    #[error("ring invariant broken for the {0:?} agent")]
    Invariant(AgentKind),
    /// A work count overflowed.
    #[error("the {0:?} agent's work count overflowed")]
    CountOverflow(AgentKind),
    /// `barrier_ack_timeout` misses a bound (SPEC.md §7.1; karyos#658).
    #[error("invalid agent configuration: {0}")]
    BarrierAckTimeout(BarrierAckBound),
    /// The runner could not start a thread.
    #[error("cannot start an agent thread: {0}")]
    Spawn(String),
    /// [`AgentRunner`] does not run [`ThreadingMode::Shared`]: the caller
    /// drives those agents.
    #[error("the Shared threading mode runs on the caller's thread")]
    SharedMode,
    /// An agent panicked; its thread stopped.
    #[error("the {0:?} agent panicked")]
    Panicked(AgentKind),
    /// `max_destinations` is outside 1 to
    /// [`MAX_MAX_DESTINATIONS`](data::MAX_MAX_DESTINATIONS) (MD-6;
    /// karyos#889).
    #[error("max_destinations {value} is outside 1 to 64")]
    MaxDestinations {
        /// The value refused.
        value: usize,
    },
    /// [`AgentConfig::registration`] refused a limit, named in the error
    /// (karyos#644).
    #[error("invalid registration configuration: {0}")]
    Registration(crate::sessions::register::RegistrationConfigError),
}

/// How an agent thread waits after an iteration without work. The driver
/// injects it; `karyos-tools` provides a backoff strategy.
pub trait IdleStrategy: Send {
    /// Called after each iteration with its work count.
    fn idle(&mut self, work: u32);

    /// Hands the strategy its loop's spin meter (`crate::spin`), before its
    /// first iteration. A strategy that spins calls
    /// [`crate::spin::SpinMeter::spin`] on each spin and
    /// [`crate::spin::SpinMeter::end_run`] when a spin run ends; one that
    /// never spins keeps the meter so its cell shows 0. The default drops
    /// it, which releases the cell.
    fn attach_spin_meter(&mut self, meter: crate::spin::SpinMeter) {
        drop(meter);
    }
}

/// The default idle strategy: yields for a few idle iterations, then
/// sleeps up to 1 ms (`quantstratum-docs: karyos/design/sockets-backend.md`
/// 5.3).
#[derive(Debug, Default)]
pub struct YieldThenSleep {
    idle: u32,
    /// Kept, never written: this strategy never spins, so its loop's spin
    /// time stays 0.
    meter: Option<crate::spin::SpinMeter>,
}

impl IdleStrategy for YieldThenSleep {
    fn idle(&mut self, work: u32) {
        if work > 0 {
            self.idle = 0;
        } else if self.idle < 64 {
            self.idle += 1;
            std::thread::yield_now();
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn attach_spin_meter(&mut self, meter: crate::spin::SpinMeter) {
        self.meter = Some(meter);
    }
}

/// Control ring entries kept for forwarded controls beyond the reserved
/// RSP_SETUP and SM slots (network-sessions.md S5 `control_queue_floor`).
const CONTROL_FLOOR: usize = 32;

/// The most bytes the receiver's path queues may allocate (64 MiB):
/// `sessions.max_paths × path_queue_datagrams × MAX_DATAGRAM`.
pub const MAX_PATH_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// How long a removed route or queue may stay closing with frames in
/// flight, from the first duty that found it so, before it counts as a
/// failed close (#838, #849; QS-COORDINATOR): a kernel backend shows no
/// progress on frames it holds until it sends them, possibly over many
/// cycles, so a cycle count would fail closes that are only slow. Past
/// this, the endpoint's standing reset frees what is left. In
/// nanoseconds of the driver clock. Its cost: each entry still in flight
/// is closed again once per sender duty for at most this long, one
/// `close_queue` per queue and one `remove_route` call each, no syscall.
pub const CLOSE_IN_FLIGHT_TIMEOUT: u64 = 1_000_000_000;

/// The one grace rule for a close still in flight, data and control alike
/// (#847): late once [`CLOSE_IN_FLIGHT_TIMEOUT`] has passed since `since`,
/// the first duty that found it in flight. A clock behind `since` counts
/// as no time elapsed (`age_ns`).
pub(crate) fn close_late(since: u64, now: u64) -> bool {
    karyos_sys::host_clock::age_ns(now, since) >= CLOSE_IN_FLIGHT_TIMEOUT
}

/// The bytes the receiver's path queues allocate for `config`; `None` past
/// `usize`.
pub(crate) fn path_queue_bytes(config: &AgentConfig) -> Option<usize> {
    usize::from(config.sessions.max_paths)
        .checked_mul(usize::from(config.path_queue_datagrams))?
        .checked_mul(usize::from(karyos_io::sockets::endpoint::MAX_DATAGRAM))
}

/// Configuration of the agents and their rings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentConfig {
    /// Entries of each agent's command ring, at least 1.
    pub command_capacity: usize,
    /// Entries of each agent's event ring, at least 1.
    pub event_capacity: usize,
    /// Entries of each session ring between the receiver and the conductor
    /// ([`chain`]), at least `3 * sessions.max_images` (network-sessions.md
    /// S1; default 192).
    pub session_command_capacity: usize,
    /// Commands an agent serves per duty cycle, at least 1.
    pub command_budget: u32,
    /// Endpoint halves each agent holds at once, at least 1: one for each receive
    /// endpoint, publication path and joined NAK control group, one for each
    /// address and interface of the multicast channels with two or more `paths`
    /// (ADR-0158), and one control endpoint for the others of an address family.
    pub max_endpoints: usize,
    /// The receiver's session table (network-sessions.md S5).
    pub sessions: crate::sessions::receive::SessionConfig,
    /// Publications the sender announces at once, at least 1: SETUP
    /// sessions, one per path of a routed publication.
    pub publications: usize,
    /// `setup_interval` in ns (default 100 ms).
    pub setup_interval: u64,
    /// `path_heartbeat_interval` in ns (redundant-paths.md RP-3; default
    /// 100 ms, at least 1): an established publication's path that
    /// submitted no DATA for this long sends a PATH_HB, so it stays live at
    /// its receivers while another path carries the stream or none does
    /// (karyos#859: a publication on one path too). It also paces the
    /// EOS repeats of a removed publication's linger
    /// (driver-network-agents.md §7).
    pub path_heartbeat_interval: u64,
    /// `sender_heartbeat_interval` in ns (default 100 ms; SPEC §6: idle
    /// senders emit heartbeats): a lane of an established publication that
    /// sent no DATA for this long sends a header-only DATA frame at its
    /// next position, and again every interval while idle, so a receiver
    /// learns of a lost tail and NAKs it. Over redundant paths each route
    /// waits on its own DATA, and no route sends one while any route holds
    /// a copy of the lane (karyos#834). At least 1
    /// and at most half of `image_liveness_timeout`, this driver's own; a
    /// remote receiver's liveness is that receiver's configuration.
    pub sender_heartbeat_interval: u64,
    /// When a routed publication's path leaves the live set
    /// (redundant-paths.md section 7, RP-8): `path_lag_limit` (100 ms),
    /// `path_skip_ratio` in percent (50) and `path_skip_min_bytes` (64 KiB).
    pub path_policy: crate::agents::data::PathPolicy,
    /// `setup_answer_rate` and its source table.
    pub answer_rate: crate::sessions::send::AnswerRate,
    /// Entries of the receiver-to-sender control ring, at least 1.
    pub control_capacity: usize,
    /// Control destinations the sender caches per endpoint, at least 1.
    pub control_routes: usize,
    /// Datagrams the receiver reads per endpoint and cycle, at least 1.
    pub rx_datagrams: u32,
    /// `path_queue_datagrams` (redundant-paths.md section 5): the datagrams
    /// each path queue of the receiver holds (default 256, the design's, at
    /// least 1). A multi-path image's datagrams wait in their path's queue
    /// between the endpoint's receive poll and the image, served round
    /// robin across paths. The queues are per local receive endpoint. The
    /// receiver allocates `sessions.max_paths × path_queue_datagrams ×
    /// MAX_DATAGRAM` (8 KiB) bytes for them, in one slab, when it first
    /// binds a later path of an image (8 MiB by default), at most
    /// [`MAX_PATH_QUEUE_BYTES`]; a single-path receiver allocates none.
    /// At least `rx_datagrams` (the defaults: 256 and 64), one poll never
    /// fills a queue, since every queue is drained after each cycle's
    /// polls; a smaller queue drops a poll's excess.
    pub path_queue_datagrams: u16,
    /// Subscribed streams and published aliases the receiver tracks, each
    /// at least 1.
    pub subscriptions: usize,
    /// `rsp_setup_rate_per_destination` (network-control-schemas.md §7.4,
    /// default 20 per second).
    pub rsp_setup_per_destination: u64,
    /// Destinations the per-destination RSP_SETUP rate tracks (default 64).
    pub rsp_setup_destinations: usize,
    /// `rsp_setup_rate` per driver (default 256 per second).
    pub rsp_setup_rate: u64,
    /// `sm_interval` in ns: an installed image's SM cadence (default 10 ms,
    /// multicast-flow-control.md MC-6).
    pub sm_interval: u64,
    /// `image_liveness_timeout` in ns: an image with no evidence from its
    /// binding for this long is retired (default 10 s, network-sessions.md
    /// S5).
    pub image_liveness_timeout: u64,
    /// Receiver bindings the sender tracks (the receivers it answered),
    /// at least 1 and at least `max_destinations` (default 64). The
    /// `control-mode=dynamic` publications of a driver together take at
    /// most this many destinations (karyos#941 item 2).
    pub receiver_bindings: usize,
    /// `idle_image_timeout` in ns: how long stationary heartbeats (an idle
    /// sender repeating its position) keep an image alive after its last
    /// fresh evidence (default 60 s, at least `image_liveness_timeout`;
    /// the trusted profile's interim, confirmed by owner item 1 on
    /// 2026-10-21; `karyosd --idle-image-timeout`, karyos#638).
    pub idle_image_timeout: u64,
    /// The RTT settings: the receiver's probes and the sender's replies
    /// (reliable-transport.md, "RTT observations"; RC-1).
    pub rtt: crate::rtt::RttConfig,
    /// The repair settings of reliable publications (reliable-transport.md;
    /// R4, R5, R7).
    pub repair: repair::RepairConfig,
    /// `max_destinations`: the most destinations of one multi-destination
    /// publication, 1 to 64 (default 16, MD-6; karyos#889). Every
    /// per-destination share of the repair tables divides by it, whatever
    /// the current count (MD-8), so each table must hold at least one
    /// entry per destination.
    pub max_destinations: usize,
    /// The driver's limits on dynamic registrations, shared by its
    /// `control-mode=dynamic` publications (design 3.2 steps 3, 5 and 6;
    /// MD-11; karyos#644): `registration_rate`, the pending and refusal
    /// tables, `registration_refusal_interval` and the pending entries'
    /// `join_timeout`. Each publication's allowlist is its own.
    pub registration: crate::sessions::register::RegistrationConfig,
    /// A multicast image's NAK timing and suppression (reliable-transport.md,
    /// "Timers, retries and suppression"; RC-2 to RC-5, RC-14), with the
    /// design defaults: `nak_delay_scale` 16, `repair_linger` and
    /// `repair_slack` 1 ms, the `group` response domain.
    pub multicast: crate::repair::loss::MulticastConfig,
    /// `unicast_retry_slack` in ns: how far past its RTT snapshot a
    /// unicast NAK's retry waits, 0 to 1 s (owner item 9). Default 0, the
    /// accepted rule; distinct from the multicast `repair_slack`, which it
    /// leaves unchanged.
    pub unicast_retry_slack: u64,
    /// `extra_nak_holes`: on a unicast reliable image, how many holes
    /// after a lane's earliest one are NAKed in the same round, 0 to 64,
    /// default 32 (karyos#650). 0 NAKs the earliest hole alone.
    pub extra_nak_holes: usize,
    /// `extra_nak_bytes`: the most bytes those NAKs name in one round of
    /// one lane, at least 32, default 256 KiB (karyos#650).
    pub extra_nak_bytes: u32,
    /// `group_nak_budget`: control group datagrams the receiver reads per
    /// cycle, at least 1 (default 64, provisional, RC-15).
    pub group_nak_budget: u32,
    /// How long [`AgentRunner::stop`] waits for the agents
    /// (`agent_stop_timeout`).
    pub stop_timeout: Duration,
    /// `barrier_ack_timeout` in ns: how long a conflated image lane's seal
    /// waits for its view's feeder before the fail-safe closes the view
    /// (conflated-network-images.md (c); default 100 ms, an owner flag).
    /// At least 10 ms and at least ten `conductor_duty_period`
    /// ([`BarrierAckBound`]); a conflated subscription of an unreliable
    /// channel also needs it below the far-window timeout less the seal
    /// deadline ([`BarrierAckBound::FarWindow`]).
    pub barrier_ack_timeout: u64,
    /// `conductor_duty_period` in ns (default 1 ms, at least 1): the
    /// longest time between two conductor duty cycles, idle sleep
    /// included, that `barrier_ack_timeout` is validated against (SPEC.md
    /// §7.1; decided 2026-10-27 by QS-COORDINATOR under owner delegation,
    /// karyos#658). karyosd bounds its idle sleep by it. A caller that
    /// drives an embedded driver's `duty_cycle` itself must call it at
    /// least this often while a conflated network view is open, or its
    /// views can close at `barrier_ack_timeout` without a loss.
    pub conductor_duty_period: u64,
    /// The receiver's encrypted verifier pool (ADR-0126):
    /// `enc_verify.verifiers` threads (0 to [`crate::wire_enc::MAX_ENC_VERIFIERS`];
    /// default 0, every encrypted datagram opened on the receiver's own
    /// thread) run the AEAD open and pairwise trailer of an encrypted
    /// subscription's domain 1 datagrams, through `enc_verify.slots`
    /// in-flight job slots (1 to [`crate::wire_enc::MAX_ENC_VERIFY_SLOTS`],
    /// default [`crate::wire_enc::DEFAULT_ENC_VERIFY_SLOTS`]; each about
    /// 2.7 KiB, allocated at the first encrypted subscription). A datagram
    /// that finds no free slot is dropped before its open and counted
    /// (`enc_verify_busy`); at least `rx_datagrams` slots keep one poll's
    /// datagrams from ever finding none.
    pub enc_verify: crate::wire_enc::EncVerifyConfig,
    /// The receiver's receive shards per encrypted endpoint (ADR-0127):
    /// `enc_shards.shards` threads (0 to [`crate::wire_enc::MAX_ENC_SHARDS`];
    /// default 0, the receiver's own receive) read each endpoint that has
    /// an encrypted subscription from duplicates of its socket, run the
    /// checks before the open of its bound domain 1 traffic and dispatch
    /// it to verifiers of their own (`enc_verify.verifiers` of them, at
    /// least one, each shard with a lane of `enc_verify.slots` slots, at
    /// most [`crate::wire_enc::ENC_SHARD_IN_FLIGHT`] jobs in flight per
    /// endpoint). Everything else reaches the receiver through a ring of
    /// `enc_shards.ring` datagrams per shard (1 to
    /// [`crate::wire_enc::MAX_ENC_SHARD_RING`], default
    /// [`crate::wire_enc::DEFAULT_ENC_SHARD_RING`], 8 KiB each).
    pub enc_shards: crate::wire_enc::EncShardConfig,
}

impl Default for AgentConfig {
    /// DN-3 and DN-8 defaults: 64 entries per ring, 16 commands per cycle,
    /// 1 s to stop.
    fn default() -> Self {
        Self {
            command_capacity: 64,
            event_capacity: 64,
            session_command_capacity: 192,
            command_budget: 16,
            max_endpoints: 16,
            sessions: crate::sessions::receive::SessionConfig::default(),
            publications: 64,
            setup_interval: 100_000_000,
            path_heartbeat_interval: 100_000_000,
            sender_heartbeat_interval: 100_000_000,
            path_policy: crate::agents::data::PathPolicy::default(),
            answer_rate: crate::sessions::send::AnswerRate::default(),
            control_capacity: 512,
            control_routes: 8,
            rx_datagrams: 64,
            path_queue_datagrams: 256,
            subscriptions: 64,
            rsp_setup_per_destination: 20,
            rsp_setup_destinations: 64,
            rsp_setup_rate: 256,
            sm_interval: 10_000_000,
            image_liveness_timeout: 10_000_000_000,
            receiver_bindings: 64,
            idle_image_timeout: 60_000_000_000,
            rtt: crate::rtt::RttConfig::default(),
            repair: repair::RepairConfig::default(),
            max_destinations: data::DEFAULT_MAX_DESTINATIONS,
            registration: crate::sessions::register::RegistrationConfig::default(),
            multicast: crate::repair::loss::MulticastConfig::default(),
            unicast_retry_slack: 0,
            extra_nak_holes: 32,
            extra_nak_bytes: 256 * 1024,
            group_nak_budget: 64,
            stop_timeout: Duration::from_secs(1),
            barrier_ack_timeout: conflated_gate::DEFAULT_BARRIER_ACK_TIMEOUT_NS,
            conductor_duty_period: conflated_gate::DEFAULT_CONDUCTOR_DUTY_PERIOD_NS,
            enc_verify: crate::wire_enc::EncVerifyConfig::default(),
            enc_shards: crate::wire_enc::EncShardConfig::default(),
        }
    }
}

impl AgentConfig {
    /// The ring capacities, checked.
    fn validate(&self) -> Result<(NonZeroUsize, NonZeroUsize, NonZeroUsize), AgentError> {
        let commands = NonZeroUsize::new(self.command_capacity).ok_or(
            AgentError::InvalidConfig("command_capacity must be at least 1"),
        )?;
        let policy = self.path_policy;
        if policy.lag_limit < 2
            || !(1..=100).contains(&policy.skip_percent)
            || policy.skip_min_bytes == 0
            || policy.backoff_initial == 0
            || policy.backoff_max < policy.backoff_initial
            || policy.backoff_max > data::MAX_PATH_BACKOFF
            || policy.backoff_reset == 0
            || policy.skew_window > crate::paths::MAX_SKEW_WINDOW
            || !(1..=data::MAX_PATH_COPY_ENTRIES).contains(&policy.copy_entries)
        {
            return Err(AgentError::InvalidConfig(
                "path_policy needs a lag limit of 2 ns or more, a skip ratio of 1 to 100 percent, a minimum of 1 byte, backoffs of 1 ns or more with the maximum at least the initial one and at most 60 s, a skew window of at most 1 s and 1 to 4096 copy entries",
            ));
        }
        if self.path_heartbeat_interval == 0 {
            return Err(AgentError::InvalidConfig(
                "path_heartbeat_interval must be at least 1",
            ));
        }
        if self.sender_heartbeat_interval == 0
            || self.sender_heartbeat_interval > self.image_liveness_timeout / 2
        {
            return Err(AgentError::InvalidConfig(
                "sender_heartbeat_interval must be at least 1 and at most half of image_liveness_timeout",
            ));
        }
        let events = NonZeroUsize::new(self.event_capacity).ok_or(AgentError::InvalidConfig(
            "event_capacity must be at least 1",
        ))?;
        if self.command_budget == 0 {
            return Err(AgentError::InvalidConfig(
                "command_budget must be at least 1",
            ));
        }
        if self.publications == 0
            || self.control_capacity == 0
            || self.control_routes == 0
            || self.rx_datagrams == 0
            || self.path_queue_datagrams == 0
            || self.subscriptions == 0
            || self.rsp_setup_per_destination == 0
            || self.rsp_setup_destinations == 0
            || self.rsp_setup_rate == 0
            || self.sm_interval == 0
            || self.image_liveness_timeout == 0
            || self.receiver_bindings == 0
        {
            return Err(AgentError::InvalidConfig(
                "a network capacity or budget is zero",
            ));
        }
        if path_queue_bytes(self).is_none_or(|bytes| bytes > MAX_PATH_QUEUE_BYTES) {
            return Err(AgentError::InvalidConfig(
                "sessions.max_paths × path_queue_datagrams × MAX_DATAGRAM must be at most 64 MiB",
            ));
        }
        self.enc_verify
            .validate()
            .map_err(AgentError::InvalidConfig)?;
        self.enc_shards
            .validate()
            .map_err(AgentError::InvalidConfig)?;
        if self.max_endpoints == 0 {
            return Err(AgentError::InvalidConfig(
                "max_endpoints must be at least 1",
            ));
        }
        // Each publication's membership follows the SM cadence and the
        // image liveness (multicast-flow-control.md MC-6).
        roles::MembershipTiming::of(self)
            .config(1, 32, 32)
            .validate()
            .map_err(|_| {
                AgentError::InvalidConfig(
                    "image_liveness_timeout below ten sm_interval, or idle_image_timeout below it",
                )
            })?;
        self.rtt
            .validate()
            .map_err(|_| AgentError::InvalidConfig("invalid RTT configuration"))?;
        // MD-6: 1 to 64 destinations, and a share of each repair table for
        // every one of them (MD-8).
        if !(1..=data::MAX_MAX_DESTINATIONS).contains(&self.max_destinations) {
            return Err(AgentError::MaxDestinations {
                value: self.max_destinations,
            });
        }
        // A dynamic publication's destinations each need a binding at the
        // sender, required ids among them (karyos#941 item 2): the table
        // holds at least one publication's worth. The sum over a driver's
        // dynamic publications is checked as each is added.
        if self.receiver_bindings < self.max_destinations {
            return Err(AgentError::InvalidConfig(
                "receiver_bindings must be at least max_destinations",
            ));
        }
        data::destination_share(&self.repair, self.max_destinations).map_err(|_| {
            AgentError::InvalidConfig(
                "a repair table holds less than one entry per destination (max_destinations)",
            )
        })?;
        self.registration
            .validate()
            .map_err(AgentError::Registration)?;
        // RTT snapshots lie between the floor and the probe timeout (the
        // RTT configuration checks `rtt_floor <= rtt_initial <=
        // rtt_probe_timeout` above).
        self.multicast
            .validate_for(self.rtt.rtt_floor, self.rtt.rtt_probe_timeout)
            .map_err(|_| AgentError::InvalidConfig("invalid multicast NAK timing"))?;
        if self.unicast_retry_slack > crate::repair::loss::MAX_UNICAST_RETRY_SLACK_NS {
            return Err(AgentError::InvalidConfig("unicast_retry_slack above 1 s"));
        }
        if self.extra_nak_holes > crate::repair::loss::MAX_EXTRA_HOLES || self.extra_nak_bytes < 32
        {
            return Err(AgentError::InvalidConfig(
                "extra_nak_holes above 64 or extra_nak_bytes below 32",
            ));
        }
        if self.group_nak_budget == 0 {
            return Err(AgentError::InvalidConfig(
                "group_nak_budget must be at least 1",
            ));
        }
        // S1: the control ring holds every pending challenge's RSP_SETUP
        // and an SM copy per path of every image (RP-7: an SM goes on each
        // live path), above a floor for forwarded controls.
        let control = self
            .sessions
            .max_images
            .checked_mul(usize::from(self.sessions.max_paths))
            .and_then(|units| units.checked_add(self.sessions.max_pending_challenges))
            .and_then(|units| units.checked_add(CONTROL_FLOOR))
            .ok_or(AgentError::InvalidConfig("max_images too large"))?;
        if self.control_capacity < control {
            return Err(AgentError::InvalidConfig(
                "control_capacity below max_pending_challenges + max_images * max_paths + 32",
            ));
        }
        if self.conductor_duty_period == 0 {
            return Err(AgentError::InvalidConfig(
                "conductor_duty_period must be at least 1",
            ));
        }
        conflated_gate::check_duty(self.barrier_ack_timeout, self.conductor_duty_period)
            .map_err(AgentError::BarrierAckTimeout)?;
        if self.idle_image_timeout < self.image_liveness_timeout {
            return Err(AgentError::InvalidConfig(
                "idle_image_timeout below image_liveness_timeout",
            ));
        }
        // S1: three units per image in flight on each session ring.
        let chains = self
            .sessions
            .max_images
            .checked_mul(3)
            .ok_or(AgentError::InvalidConfig("max_images too large"))?;
        let sessions = NonZeroUsize::new(self.session_command_capacity)
            .filter(|capacity| capacity.get() >= chains)
            .ok_or(AgentError::InvalidConfig(
                "session_command_capacity must be at least 3 * max_images",
            ))?;
        Ok((commands, events, sessions))
    }
}

/// Names an endpoint of the conductor's table: never reused within a
/// driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EndpointId(pub u32);

/// The TX half of the backend `B`.
pub(crate) type TxOf<B> = <<B as Backend>::TxSeat as Seat>::Half;
/// The RX half of the backend `B`.
pub(crate) type RxOf<B> = <<B as Backend>::RxSeat as Seat>::Half;

/// The seat of one half on its way to the agent that will hold the half, which
/// opens it on its own thread (ADR-0145 rule 4).
pub enum HalfSeat<B: Backend> {
    /// The seat of the TX half.
    Tx(B::TxSeat),
    /// The seat of the RX half.
    Rx(B::RxSeat),
}

impl<B: Backend> HalfSeat<B> {
    /// The agent that this seat is for.
    #[must_use]
    pub fn agent(&self) -> AgentKind {
        match self {
            Self::Tx(_) => AgentKind::Sender,
            Self::Rx(_) => AgentKind::Receiver,
        }
    }

    /// Opens the half on the calling thread.
    fn open(self) -> Result<Half<B>, OpenError> {
        match self {
            Self::Tx(seat) => seat.open().map(Half::Tx),
            Self::Rx(seat) => seat.open().map(Half::Rx),
        }
    }
}

impl<B: Backend> std::fmt::Debug for HalfSeat<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HalfSeat({:?})", self.agent())
    }
}

/// What a closed half gives back, for the conductor to join with that of the
/// other half.
pub enum HalfBack<B: Backend> {
    /// From the TX half.
    Tx(TxBack<B>),
    /// From the RX half.
    Rx(RxBack<B>),
}

impl<B: Backend> std::fmt::Debug for HalfBack<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tx(_) => "HalfBack(Tx)",
            Self::Rx(_) => "HalfBack(Rx)",
        })
    }
}

/// Whether only a reset of its endpoint brings `queue` back: its backend says
/// so. A queue can fault after its flush, and one whose slots are held until the
/// reset only looks full. One that is full, stale or of an endpoint that is not
/// active is not lost. The question clears a send fault, so it is not for a
/// queue whose sender still has to see one.
fn only_reset_clears<X: TxHalf>(tx: &mut X, queue: TxQueueId) -> bool {
    tx.retry_queue(queue) == Err(QueueError::NeedsReset)
}

/// One half of an endpoint: the sender agent holds TX halves, the receiver
/// agent RX halves. It opens and closes on the thread of its agent and never
/// leaves it (ADR-0145 rule 4), so it need not be `Send`.
pub enum Half<B: Backend> {
    /// The TX half.
    Tx(TxOf<B>),
    /// The RX half.
    Rx(RxOf<B>),
}

impl<B: Backend> std::fmt::Debug for Half<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Half::Tx(_) => "Half(Tx)",
            Half::Rx(_) => "Half(Rx)",
        })
    }
}

impl<B: Backend> Half<B> {
    /// Closes the half on the calling thread, which opened it.
    fn close(self) -> HalfBack<B> {
        match self {
            Half::Tx(tx) => HalfBack::Tx(B::TxSeat::close(tx)),
            Half::Rx(rx) => HalfBack::Rx(B::RxSeat::close(rx)),
        }
    }

    /// The failure that stopped this half and the epoch it is in: only a
    /// reset of the endpoint ends it.
    fn failure(&self) -> Option<(karyos_io::backend::BackendEpoch, BackendFailure)> {
        let (capabilities, failure) = match self {
            Half::Tx(tx) => (tx.capabilities(), tx.failure()),
            Half::Rx(rx) => (rx.capabilities(), rx.failure()),
        };
        failure.map(|failure| (capabilities.epoch, failure))
    }
}

/// The gate of [`AgentCommand::Block`]: armed by the test (karyos#1067).
#[cfg(test)]
pub(crate) const BLOCK_ARMED: u8 = 0;
/// The gate of [`AgentCommand::Block`]: the agent took the command and is
/// blocked.
#[cfg(test)]
pub(crate) const BLOCK_ENTERED: u8 = 1;
/// The gate of [`AgentCommand::Block`]: the test released the agent.
#[cfg(test)]
pub(crate) const BLOCK_RELEASED: u8 = 2;

/// A conductor command. Each carries the reservation of its reply.
#[derive(Debug)]
pub enum AgentCommand<B: Backend, T: StreamTerms = HeapTerms> {
    /// Answer with [`AgentEvent::Pong`] carrying `token`.
    Ping {
        /// The reply's slot.
        reply: Reservation,
        /// Echoed in the reply.
        token: u64,
    },
    /// Open `seat` and hold its half of `endpoint`: answer
    /// [`AgentEvent::Attached`], or [`AgentEvent::Refused`] for the wrong
    /// agent's seat, a full table, an endpoint already held or a seat that
    /// does not open.
    Attach {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The seat of its half for this agent.
        seat: HalfSeat<B>,
        /// The endpoint is joined to a NAK control group: the receiver takes
        /// only NAKs from it, from its first poll on (karyos#1695).
        control_group: bool,
    },
    /// Close the half of `endpoint` and hand back what it gives: answer
    /// [`AgentEvent::Detached`].
    Detach {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
    },
    /// Receiver only: challenge SETUP for `stream_id` on `endpoint` (a
    /// stream this driver subscribes to, network-control-schemas.md §6.2
    /// step 2). Answer [`AgentEvent::Configured`].
    AddSubscription {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The subscribed stream.
        stream_id: i32,
        /// The largest image term length this subscription accepts: an
        /// ANNOUNCE above it is refused before any challenge (the channel's
        /// `max_image_term_length`, or the driver default
        /// [`images::DEFAULT_MAX_IMAGE_TERM_LENGTH`]). A second
        /// subscription of the same stream on the same endpoint keeps the
        /// smaller of the two limits.
        max_term_length: u32,
        /// Whether the channel is reliable (its `reliable` URI parameter,
        /// SPEC §5, default true): its images repair losses with NAKs;
        /// otherwise the skip policy seals them. Two subscriptions of one
        /// stream on one endpoint are reliable if either is. A reliable
        /// subscription to a `reliable=false` publication is a
        /// configuration error: the sender drops its NAKs, and a loss
        /// stalls the image with counted NAK retries (`nak_retries`) until
        /// its liveness timeout. (The far-window close applies to
        /// unreliable images only, GU-6.)
        reliable: bool,
        /// Whether the endpoint receives a multicast group: its images
        /// time their NAKs by cycle (RC-2) with
        /// [`AgentConfig::multicast`].
        multicast: bool,
        /// The endpoint joined to the data group's NAK control group, and
        /// the group's address (RC-7, RC-15): its images send a copy of
        /// each NAK there and read their peers' NAKs from it. `None`
        /// without one: no peer suppression input.
        control_group: Option<(EndpointId, std::net::SocketAddr)>,
        /// The receiver identity its images name (MC-1, MC-2); `None` for
        /// an id derived from each image's slot and tag 0.
        identity: Option<crate::membership::ReceiverIdentity>,
        /// The lane of its images a conflated view reads
        /// (conflated-network-images.md (a)): the receiver gates that
        /// lane's seals through the view's barrier mailbox. `None`: no
        /// view, the seals as before.
        conflated: Option<karyos_sys::frame::Lane>,
        /// The driver's unicast control endpoint of the endpoint's address
        /// family, which sends this subscription's SOLICITs
        /// (network-control-schemas.md §6.3, plan 164), so each driver has
        /// its own `setup_answer_rate` bucket at the publisher. `None`: they
        /// leave from `endpoint`, as before.
        solicit_from: Option<EndpointId>,
        /// Set if its channel has two or more entries in `paths`: where the
        /// receiver tells of the replies on this path (ADR-0158 decision 8).
        /// `solicit_from` is then the control endpoint of this path alone, and
        /// the path sends its SMs, NAKs and RTTM REQUESTs from there, whatever its
        /// image does.
        declared_paths: Option<Arc<PathCells>>,
        /// The `control` address of a `control-mode=dynamic` subscription
        /// (`quantstratum-docs: karyos/design/multi-destination-unicast.md`
        /// 3.2; karyos#644): the receiver sends REGISTER for the stream
        /// there from `endpoint` every `setup_interval` until an image of
        /// the stream from that address is bound, with the registration
        /// state the receiver writes for the application (karyos#941 item
        /// 3). `None`: it registers nowhere, as before.
        register_at: Option<(
            std::net::SocketAddr,
            std::sync::Arc<crate::sessions::register::RegistrationStatus>,
        )>,
        /// The channel's `path-skew` in ns (karyos#1056): its images' skew
        /// window for loss detection and the skip policy, in place of the
        /// receiver's `path_skew_window`. `None` keeps that. A second
        /// subscription of the key keeps the first's (the conductor
        /// refuses another).
        path_skew: Option<u64>,
    },
    /// Receiver only: `alias` on `endpoint` is a local publication, so
    /// controls for it go to the sender (the pre-filter of DN-4). Answer
    /// [`AgentEvent::Configured`].
    AddPublishedAlias {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The publication's alias.
        alias: karyos_protocol::network::Alias,
    },
    /// Sender only: start announcing `publication` to `destination` (the
    /// channel route); `joins` are its join points until the sender reads
    /// its log (phase 5). Answer [`AgentEvent::PublicationAdded`] or
    /// [`AgentEvent::PublicationRefused`].
    AddPublication {
        /// The reply's slot.
        reply: Reservation,
        /// The publication incarnation.
        publication: crate::sessions::send::Publication,
        /// Its data path: one reader per lane, the channel destination and
        /// the lane quanta, built by the conductor ([`data::Outbound::new`]).
        outbound: Box<data::Outbound<T>>,
        /// A guarded publication's guard ([`data::Outbound::guard`]);
        /// `None` for an unguarded one.
        guard: Option<data::GuardSpec>,
        /// Its receivers' configured roles and strategy (MC-1); `None` for
        /// the `min` strategy with no required or tagged receiver.
        roles: Option<Box<crate::membership::PublicationRoles>>,
    },
    /// Bind an authenticated channel's keys and selectors, checked by the
    /// conductor at admission, ahead of the publication or subscription
    /// they key (karyos#648). Answer [`AgentEvent::Configured`]; refused
    /// for the other agent's binding, or a control budget the receiver
    /// cannot reserve.
    Authenticate {
        /// The reply's slot.
        reply: Reservation,
        /// The binding.
        binding: Box<roles::AuthBinding>,
    },
    /// An authenticated binding and the add it keys (`AddSubscription`,
    /// `AddPublishedAlias` or `AddPublication`, which carries the reply),
    /// as one command in one ring slot (karyos#648, H8 R3-5): the binding
    /// is held only with the add, and a refused binding refuses it.
    AddAuthenticated {
        /// The binding.
        binding: Box<roles::AuthBinding>,
        /// The add, answered as it would be alone.
        add: Box<AgentCommand<B, T>>,
    },
    /// An authenticated subscription's removal with the cleanup of its
    /// installation, as one command (karyos#648, H8 R3-5).
    RemoveAuthenticated {
        /// The cleanup, naming its installation.
        binding: Box<roles::AuthBinding>,
        /// The `RemoveSubscription`, answered as it would be alone.
        remove: Box<AgentCommand<B, T>>,
    },
    /// Apply the driver's key view to every live key of the role, as one
    /// change (karyos#648; ADR-0086 section 7): posted to both agents in
    /// the same conductor duty after each reload and expiry tick. Answer
    /// [`AgentEvent::Configured`].
    ApplyKeys {
        /// The reply's slot.
        reply: Reservation,
        /// The view.
        keys: Arc<crate::net::wire::KeyView>,
    },
    /// Set the agent's network trace hook, or remove it with `None`
    /// (P2.12 step 3). Journals still open close through the previous hook
    /// first. Answer [`AgentEvent::NetworkTraceSet`].
    SetNetworkTrace {
        /// The reply's slot.
        reply: Reservation,
        /// The new hook.
        hook: Option<net_trace::TraceHook>,
    },
    /// Write `journal` for its publication and lane: on the sender, the
    /// publication `alias` on `endpoint`. Answer
    /// [`AgentEvent::NetworkJournalOpened`] with the start, or
    /// [`AgentEvent::NetworkJournalRefused`] with the journal (no hook, the
    /// wrong side, no such publication or lane, or a lane already traced).
    OpenNetworkJournal {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The publication's alias.
        alias: karyos_protocol::network::Alias,
        /// The journal the conductor created.
        journal: karyos_protocol::trace_hook::NetJournal,
    },
    /// Keep `cells` for the installed image at `slot` and store its loss
    /// counts in them (M2b). No reply: the unit is released. Cells still in
    /// this command when the network closes, or for an image retired
    /// meanwhile, are dropped and left pending release, which the
    /// allocator reuses.
    AttachImageCells {
        /// The reply's slot, unused.
        reply: Reservation,
        /// The installed slot.
        slot: crate::sessions::receive::SlotRef,
        /// Its cells, in `IMAGE_CELLS` order.
        cells: AgentCells,
    },
    /// Receiver only: the conflated view of `lane` of the installed image
    /// at `slot` was recreated over `link` (karyos#658): the lane's seal
    /// gate moves to it, if the closed view's terminal cell is published.
    /// No reply: the unit is released. A command for an image retired
    /// meanwhile, another lane, or a view still open changes nothing and is
    /// counted (`relinks_refused`).
    RelinkView {
        /// The reply's slot, unused.
        reply: Reservation,
        /// The installed slot.
        slot: crate::sessions::receive::SlotRef,
        /// The conflated lane.
        lane: karyos_sys::frame::Lane,
        /// The recreated view's link.
        link: karyos_sys::freshness::FreshnessLink,
    },
    /// Receiver only: what became of the unicast control endpoint `failed`,
    /// which failed for good (ADR-0154 decisions 6 and 7), for every
    /// subscription and image on it. [`ControlNews::Lost`] is answered with
    /// [`AgentEvent::ControlPathsLost`]; the others have no reply, and the unit
    /// is released.
    ControlEndpoint {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint that failed.
        failed: EndpointId,
        /// The news.
        news: ControlNews,
    },
    /// Receiver only: the declared path of `stream_id` on `endpoint` has the control
    /// endpoint `control` from its next exchange on, or none (ADR-0158 decisions 4 and
    /// 5). It has no reply, and the unit is released.
    PathControl {
        /// The reply's slot.
        reply: Reservation,
        /// The path's receive endpoint.
        endpoint: EndpointId,
        /// The stream.
        stream_id: i32,
        /// The control endpoint; `None`: the exchanges leave from `endpoint`.
        control: Option<EndpointId>,
        /// Whether the path is lost as it is, since its receive endpoint is on another
        /// interface now. Without this a path that is bound keeps its source.
        ends: bool,
        /// Without a `control`: the path begins no exchange until it has one, instead of
        /// sending from its receive endpoint.
        waits: bool,
    },
    /// Receiver only: replace or clear the endpoint joined to the NAK control
    /// group of `(endpoint, stream_id)`, for the images that exist too, after
    /// the one before it failed for good (karyos#1695). No reply: the unit is
    /// released. A subscription that is gone gets none.
    ReplaceControlGroup {
        /// The reply's slot, unused.
        reply: Reservation,
        /// The subscription's endpoint.
        endpoint: EndpointId,
        /// The subscribed stream.
        stream_id: i32,
        /// The new endpoint and the group's address, or `None` while there is
        /// none: no copies of the NAKs and no peer suppression input.
        control_group: Option<(EndpointId, std::net::SocketAddr)>,
    },
    /// Close journal `number`, of `lane` of `publication`. Answer
    /// [`AgentEvent::NetworkJournalClosed`]. The number, not the
    /// publication and lane, names the journal, so a stale close never
    /// answers a later journal of a reinstalled identity.
    CloseNetworkJournal {
        /// The reply's slot.
        reply: Reservation,
        /// The publication.
        publication: karyos_protocol::trace_hook::PublicationIdentity,
        /// The lane.
        lane: karyos_protocol::frame::Lane,
        /// The journal number.
        number: u64,
    },
    /// Receiver only: stop subscribing `stream_id` on `endpoint`: no new
    /// image is challenged for it, and its images retire. Answer
    /// [`AgentEvent::Configured`], `accepted` when it was subscribed.
    RemoveSubscription {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The stream.
        stream_id: i32,
    },
    /// Receiver only: `alias` on `endpoint` is no longer a local
    /// publication, so the pre-filter stops admitting its controls.
    /// Answer [`AgentEvent::Configured`], `accepted` when it was there.
    RemovePublishedAlias {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The publication's alias.
        alias: karyos_protocol::network::Alias,
    },
    /// Sender only: start removing `alias` on `endpoint`
    /// (driver-network-agents.md §7): no new receiver and no SETUP, while
    /// its lanes drain to their seals, send EOS there and repair for
    /// `linger`. Answer [`AgentEvent::PublicationDraining`]; once the
    /// linger is over the sender posts
    /// [`AgentEvent::SenderSessionDrained`].
    RemovePublication {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The publication's alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration, echoed in the answer.
        registration: u64,
        /// `publication_linger` in ns.
        linger: u64,
    },
    /// Sender only: end the drained publication `alias` on `endpoint`:
    /// its queues, bindings and SETUP side go, and its data path comes back
    /// (wiring note W-d), so its readers drop on the control path. Answer
    /// [`AgentEvent::PublicationRemoved`].
    RemoveSenderSession {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The publication's alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration, echoed in the answer.
        registration: u64,
    },
    /// Sender only: add (`add`) or remove the optional destination
    /// `destination` of the multi-destination publication `alias` on
    /// `endpoint` (MD-3; karyos#630). Answer
    /// [`AgentEvent::DestinationChanged`]. An authenticated or encrypted
    /// publication refuses an addition
    /// ([`DestinationChange::ReceiverRequired`](data::DestinationChange::ReceiverRequired)).
    ChangeDestination {
        /// The reply's slot.
        reply: Reservation,
        /// The endpoint.
        endpoint: EndpointId,
        /// The publication's alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration, echoed in the answer.
        registration: u64,
        /// The destination.
        destination: std::net::SocketAddr,
        /// Add it, or remove it.
        add: bool,
    },
    /// Test only: panic in the duty cycle.
    #[cfg(test)]
    Panic,
    /// Test only: block the duty cycle. The agent moves the gate from
    /// [`BLOCK_ARMED`] to [`BLOCK_ENTERED`] when it takes the command, so a
    /// test knows it is blocked, then spins until the test stores
    /// [`BLOCK_RELEASED`] (karyos#1067).
    #[cfg(test)]
    Block(Arc<AtomicU8>),
    /// Test only, receiver: stop its half of `endpoint` with `errno`, as
    /// that answer of a receive call does (karyos#1572).
    #[cfg(test)]
    FailReceive {
        /// The endpoint.
        endpoint: EndpointId,
        /// The error.
        errno: karyos_io::sockets::ops::Errno,
    },
    /// Test only, sender: mark the publication `alias` on `endpoint` as
    /// needing an endpoint reset, as a send fault would (W4 E2).
    #[cfg(test)]
    ForceReset {
        /// The endpoint.
        endpoint: EndpointId,
        /// The publication's alias.
        alias: karyos_protocol::network::Alias,
    },
}

/// What the receiver is told of a control endpoint that failed for good
/// (ADR-0154 decision 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlNews {
    /// The driver opens it again: what leaves from it waits.
    Failed,
    /// The new endpoint works. It is at the same address, or it comes after
    /// [`ControlNews::Lost`] and then serves new images only.
    Replaced(EndpointId),
    /// It did not come back in time: the paths that send from it are lost. New
    /// images go on waiting for another endpoint.
    Lost,
    /// No other endpoint could be opened for now: new images use their receive
    /// endpoint until there is one.
    Unavailable,
}

/// An agent's event to the conductor.
#[derive(Debug)]
pub enum AgentEvent<B: Backend, T: StreamTerms = HeapTerms> {
    /// The answer to [`ControlNews::Lost`]: the paths on the control endpoint
    /// `failed` are lost.
    ControlPathsLost {
        /// The endpoint.
        failed: EndpointId,
        /// The images that end with them, having no other path.
        images: u32,
    },
    /// The reply to a ping.
    Pong {
        /// The agent.
        agent: AgentKind,
        /// The ping's token.
        token: u64,
    },
    /// The agent saw its stop flag (best effort: posted only when the ring
    /// has a free slot; the runner's join is the authority).
    Stopped {
        /// The agent.
        agent: AgentKind,
    },
    /// The agent holds the endpoint's half.
    Attached {
        /// The agent.
        agent: AgentKind,
        /// The endpoint.
        endpoint: EndpointId,
    },
    /// The agent refused the half, which comes back.
    Refused {
        /// The agent.
        agent: AgentKind,
        /// The endpoint.
        endpoint: EndpointId,
        /// Why its seat did not open; `None` when the agent could not hold
        /// the half. The agent dropped the seat.
        error: Option<OpenError>,
    },
    /// The agent closed the endpoint's half; `None` if it held none.
    Detached {
        /// The agent.
        agent: AgentKind,
        /// The endpoint.
        endpoint: EndpointId,
        /// What the half gave back.
        half: Option<HalfBack<B>>,
    },
    /// The sender announces the publication.
    PublicationAdded {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration (`Identity::registration_id`).
        registration: u64,
    },
    /// The sender started removing the publication: it drains, sends EOS
    /// and lingers ([`AgentCommand::RemovePublication`]); `found` is false
    /// when it held no such publication.
    PublicationDraining {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// The registration the command named.
        registration: u64,
        /// Whether the sender held the publication.
        found: bool,
    },
    /// Posted unsolicited, into a free slot and again each cycle until
    /// posted: the removed publication's linger is over; the conductor
    /// answers with [`AgentCommand::RemoveSenderSession`].
    SenderSessionDrained {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration.
        registration: u64,
    },
    /// Posted unsolicited, into a free slot and again each cycle until
    /// posted: the SESSION_ABORT of the publication's incarnation ended,
    /// acknowledged or, with `interrupted`, at its deadline
    /// (guards-and-abort.md, Session abort, sender step 5). The conductor
    /// retires the incarnation through its removal, which quarantines the
    /// alias.
    SenderAbortEnded {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// The exact incarnation retired: a conductor entry of another
        /// incarnation (a replacement) is not touched.
        identity: karyos_protocol::network::Identity,
        /// Whether no valid ACK arrived before the deadline.
        interrupted: bool,
        /// The receiver's per-lane delivered and unresolved ranges from
        /// the first valid ACK, when one came.
        lanes: Option<
            karyos_protocol::network::Lanes<karyos_protocol::network::authenticated::AckLane>,
        >,
    },
    /// The receiver applied a valid, authenticated SESSION_ABORT to an
    /// image: posted once, at the transition (guards-and-abort.md, Session
    /// abort, receiver).
    ReceiverAbortApplied {
        /// The endpoint it arrived on.
        endpoint: EndpointId,
        /// The image's alias.
        alias: karyos_protocol::network::Alias,
        /// The aborted incarnation.
        identity: karyos_protocol::network::Identity,
        /// Its reason; `None` for one this driver does not know (or
        /// WRITER_ABORTED, never sent), applied all the same.
        reason: Option<u16>,
        /// Per lane, the contiguous delivered prefix and unresolved
        /// range, the values its ACK carries.
        lanes: karyos_protocol::network::Lanes<karyos_protocol::network::authenticated::AckLane>,
    },
    /// The answer to [`AgentCommand::ChangeDestination`].
    DestinationChanged {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration.
        registration: u64,
        /// The destination.
        destination: std::net::SocketAddr,
        /// Whether it was an addition (karyos#859: an answer is matched to
        /// its change by both).
        add: bool,
        /// What became of it.
        outcome: data::DestinationChange,
    },
    /// A multi-destination publication removed a destination (design 4.5;
    /// MD-7, MD-12; karyos#630).
    DestinationRemoved {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration.
        registration: u64,
        /// The destination and why.
        removal: data::DestinationRemoval,
    },
    /// Posted unsolicited, once per lane, into a free slot and again each
    /// cycle until posted: the publisher of a timed lane breached its
    /// schedule ring's protocol (`quantstratum-docs:
    /// karyos/design/timed-tx.md`, section 11, TT-6), and the sender stages
    /// nothing more of the lane. The conductor seals the lane with
    /// `SealReason::ScheduleViolation` if the identity still names the live
    /// publication, and drops the event otherwise.
    ScheduleViolated {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration.
        registration: u64,
        /// The incarnation the sender serves.
        incarnation: u64,
        /// The lane.
        lane: u8,
    },
    /// Posted unsolicited, once per lane, into a free slot and again each
    /// cycle until posted: a timed lane under cancel-on-deadline missed its
    /// deadline as its sender saw it (a head past its time plus tolerance
    /// before it was exposed, or an `etf` drop; ADR-0109 point 8), and the
    /// sender sends nothing more of it. The conductor seals the lane with
    /// `SealReason::DeadlineMissed` if the identity still names the live
    /// publication's incarnation, and drops the event otherwise.
    DeadlineMissed {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration.
        registration: u64,
        /// The incarnation the sender serves.
        incarnation: u64,
        /// The lane.
        lane: u8,
    },
    /// Posted unsolicited, once per report, into a free slot and again each
    /// cycle until posted: on the `etf` route, a drop report arrived after
    /// its entry was retired as sent (ADR-0109 point 7). Nothing was
    /// resubmitted; the conductor counts it in the publication's
    /// `etf_late_drop_reports` and records one diagnostic event.
    EtfLateDropReport {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration.
        registration: u64,
        /// The lane and the report's time, in `CLOCK_TAI` nanoseconds;
        /// `None` for reports the sender could only count.
        report: Option<(u8, u64)>,
        /// The late reports it stands for: this one and those before it
        /// the sender could only count.
        count: u64,
    },
    /// The sender stopped the publication; `outbound` is its data path,
    /// `None` when it held no such publication.
    PublicationRemoved {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// The registration the command named.
        registration: u64,
        /// The data path, dropped by the conductor.
        outbound: Option<Box<data::Outbound<T>>>,
    },
    /// The agent refused the publication (the wrong agent, a full table or
    /// a duplicate alias).
    PublicationRefused {
        /// The agent.
        agent: AgentKind,
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration (`Identity::registration_id`).
        registration: u64,
    },
    /// The answer to a receiver configuration command: `accepted` is false
    /// when its table is full.
    Configured {
        /// The agent.
        agent: AgentKind,
        /// Whether the entry was added (or was already there).
        accepted: bool,
        /// The endpoint and stream of an `AddSubscription`'s answer; `None`
        /// for the other configuration commands.
        subscription: Option<(EndpointId, i32)>,
    },
    /// The agent holds the new network trace hook.
    NetworkTraceSet {
        /// The agent.
        agent: AgentKind,
        /// The hook it replaced, dropped on the control path.
        previous: Option<net_trace::TraceHook>,
        /// Journals still open that it closed through the previous hook,
        /// without facts; the conductor treats each as `Lost` (closed
        /// without a boundary). `None` if the count overflowed.
        closed: Option<u64>,
    },
    /// The agent writes the journal from `start`, its next position on the
    /// lane when the journal arrived (the start fact, trace-network.md §5).
    NetworkJournalOpened {
        /// The agent.
        agent: AgentKind,
        /// The publication.
        publication: karyos_protocol::trace_hook::PublicationIdentity,
        /// The lane.
        lane: karyos_protocol::frame::Lane,
        /// The journal number.
        number: u64,
        /// The start.
        start: u64,
    },
    /// The agent cannot write the journal, which comes back.
    NetworkJournalRefused {
        /// The agent.
        agent: AgentKind,
        /// The journal.
        journal: karyos_protocol::trace_hook::NetJournal,
    },
    /// The agent closed journal `number`; `facts` is `None` when it had
    /// no such journal.
    NetworkJournalClosed {
        /// The agent.
        agent: AgentKind,
        /// The publication.
        publication: karyos_protocol::trace_hook::PublicationIdentity,
        /// The lane.
        lane: karyos_protocol::frame::Lane,
        /// The journal number.
        number: u64,
        /// Its start and boundary.
        facts: Option<net_trace::JournalFacts>,
    },
    /// The agent does not serve this command.
    Unsupported {
        /// The agent.
        agent: AgentKind,
    },
    /// Posted unsolicited into a free slot, and again each cycle until
    /// posted (karyos#859): a publication's open was refused for an endpoint
    /// limit (`limit`, once per epoch, at the first refusal), or it opened
    /// after one (`None`). The driver shows it as
    /// `NetworkPublicationState::Limited` until it opens.
    PublicationLimit {
        /// The endpoint.
        endpoint: EndpointId,
        /// Its alias.
        alias: karyos_protocol::network::Alias,
        /// Its registration.
        registration: u64,
        /// The limit that refused it, or `None` once it opened.
        limit: Option<crate::error::EndpointLimit>,
    },
    /// The half of `endpoint` that the agent holds stopped on a failure in
    /// `epoch`, for example an error of its socket (karyos#1572). Posted
    /// unsolicited into a free slot, once per epoch. The endpoint table
    /// takes it as a standing reset request.
    HalfFailed {
        /// The agent.
        agent: AgentKind,
        /// The endpoint.
        endpoint: EndpointId,
        /// The epoch it failed in.
        epoch: karyos_io::backend::BackendEpoch,
        /// Why.
        failure: BackendFailure,
    },
    /// An agent asks for an endpoint reset: on the sender, a publication on
    /// `endpoint` needs one before it can send again
    /// (`Outbound::needs_reset`), or a route or queue it refused for its
    /// limit after a close failed in that epoch (#838); on the receiver, a
    /// route fault holds an image's NAKs (RC-6). Posted unsolicited into a
    /// free slot, and again every `RESET_REQUEST_CYCLES` cycles while the
    /// need holds; the endpoint table ignores it unless the endpoint is
    /// active, and drops it within the endpoint's interval. A standing
    /// request (the close failure's) is instead kept, tagged with its
    /// epoch, and served once in that epoch.
    ResetRequested {
        /// The endpoint.
        endpoint: EndpointId,
        /// A standing request's epoch (a close that failed in it, #838):
        /// the table keeps it, while the endpoint is not active or within
        /// its interval, and serves it once in that epoch; a new epoch drops
        /// it. The sender asks once per epoch. `None` for the others, which
        /// the table drops within its interval and their owner asks again
        /// while the need holds.
        standing: Option<karyos_io::backend::BackendEpoch>,
    },
}

/// A role's answer to a command: the reply's slot and its event, if any.
type RoleReply<B, T> = Option<(Reservation, AgentEvent<B, T>)>;

/// Test only: whether a half came into a table or left it.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HalfStep {
    Opened,
    Closed,
}

/// Test only: each half that came into an agent's table or left it, with the
/// thread that did it.
#[cfg(test)]
type HalfRecord = Arc<std::sync::Mutex<Vec<(AgentKind, HalfStep, std::thread::ThreadId)>>>;

/// Endpoint halves kept on one agent's thread (ADR-0145 rule 4).
///
/// Pre-allocated with `max_endpoints` capacity when the thread starts so
/// attach and detach do not allocate on the hot path.
#[derive(Debug)]
pub struct AgentHalves<B: Backend> {
    halves: Vec<(EndpointId, Half<B>)>,
    /// The held endpoints that are joined to a NAK control group; at most
    /// `max_endpoints` (allocated at creation).
    control_groups: Vec<EndpointId>,
    /// The held halves whose failure was reported, each until it is handed
    /// back; at most `max_endpoints` (allocated at creation).
    failures_reported: Vec<EndpointId>,
    max_endpoints: usize,
    /// Test only: records the halves that come and go, as those of an agent.
    #[cfg(test)]
    record: Option<(AgentKind, HalfRecord)>,
}

impl<B: Backend> AgentHalves<B> {
    /// Allocates storage for up to `max_endpoints` halves on this thread.
    #[must_use]
    pub fn new(max_endpoints: usize) -> Self {
        Self {
            halves: Vec::with_capacity(max_endpoints),
            control_groups: Vec::with_capacity(max_endpoints),
            failures_reported: Vec::with_capacity(max_endpoints),
            max_endpoints,
            #[cfg(test)]
            record: None,
        }
    }

    /// Test only: records `step` of one half, on the calling thread.
    #[cfg(test)]
    fn note(&self, step: HalfStep) {
        if let Some((kind, record)) = &self.record
            && let Ok(mut record) = record.lock()
        {
            record.push((*kind, step, std::thread::current().id()));
        }
    }

    /// Opens `seat`, on this thread, as the half of `agent` for `endpoint`.
    ///
    /// # Errors
    ///
    /// The error of a seat that did not open, or `None` for a seat of the
    /// other agent, a full table or an endpoint already held; such a seat is
    /// not opened. It is dropped in each case.
    fn attach(
        &mut self,
        agent: AgentKind,
        endpoint: EndpointId,
        seat: HalfSeat<B>,
        control_group: bool,
    ) -> Result<(), Option<OpenError>> {
        if seat.agent() != agent
            || self.halves.len() >= self.max_endpoints
            || self.halves.iter().any(|(held, _)| *held == endpoint)
        {
            return Err(None);
        }
        self.halves.push((endpoint, seat.open().map_err(Some)?));
        if control_group {
            self.control_groups.push(endpoint);
        }
        #[cfg(test)]
        self.note(HalfStep::Opened);
        Ok(())
    }

    /// Closes the half of `endpoint`, if it is held.
    fn detach(&mut self, endpoint: EndpointId) -> Option<HalfBack<B>> {
        self.failures_reported.retain(|held| *held != endpoint);
        self.control_groups.retain(|held| *held != endpoint);
        let index = self.halves.iter().position(|(held, _)| *held == endpoint)?;
        #[cfg(test)]
        self.note(HalfStep::Closed);
        Some(self.halves.swap_remove(index).1.close())
    }

    /// Closes every half held on this thread and hands back what each gives. A
    /// half that the caller does not take from the iterator is dropped: it
    /// closes too, but gives nothing back.
    pub fn take_halves(&mut self) -> impl Iterator<Item = (EndpointId, HalfBack<B>)> + '_ {
        self.failures_reported.clear();
        self.control_groups.clear();
        #[cfg(test)]
        for _ in &self.halves {
            self.note(HalfStep::Closed);
        }
        self.halves
            .drain(..)
            .map(|(endpoint, half)| (endpoint, half.close()))
    }

    /// Returns whether no halves are currently held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.halves.is_empty()
    }

    /// Returns how many halves are currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.halves.len()
    }

    /// Reports each held half that stopped on a failure, once: whatever call
    /// met it, the half does nothing more until its endpoint is reset
    /// (karyos#1572). A full ring leaves it for the next cycle.
    fn report_failures<T: StreamTerms>(
        &mut self,
        agent: AgentKind,
        events: &RingSender<AgentEvent<B, T>>,
    ) {
        for (endpoint, half) in &self.halves {
            let Some((epoch, failure)) = half.failure() else {
                continue;
            };
            if self.failures_reported.contains(endpoint) {
                continue;
            }
            let event = AgentEvent::HalfFailed {
                agent,
                endpoint: *endpoint,
                epoch,
                failure,
            };
            if events.try_post(event).is_ok() {
                self.failures_reported.push(*endpoint);
            }
        }
    }
}

/// Endpoint halves for both network agents when driven on one thread
/// (`ThreadingMode::Shared` or `ThreadingMode::SharedNetwork`).
#[derive(Debug)]
pub struct NetworkHalves<B: Backend> {
    /// Halves held for the sender agent.
    pub sender: AgentHalves<B>,
    /// Halves held for the receiver agent.
    pub receiver: AgentHalves<B>,
}

impl<B: Backend> NetworkHalves<B> {
    /// Pre-allocates thread-local half tables for `agents`.
    #[must_use]
    pub fn for_agents<T: StreamTerms>(agents: &NetworkAgents<B, T>) -> Self {
        Self {
            sender: agents.sender.core.new_halves(),
            receiver: agents.receiver.core.new_halves(),
        }
    }

    /// Closes every half held for both agents and hands back what each gives.
    pub fn take_halves(&mut self) -> Vec<(EndpointId, HalfBack<B>)> {
        #[allow(clippy::manual_saturating_arithmetic)]
        // Checked arithmetic rule: avoid saturating_add.
        let cap = self
            .sender
            .len()
            .checked_add(self.receiver.len())
            .unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(cap);
        out.extend(self.sender.take_halves());
        out.extend(self.receiver.take_halves());
        out
    }
}

/// What an agent has from the conductor: its rings, its stop flag and its
/// state.
#[derive(Debug)]
struct AgentCore<B: Backend, T: StreamTerms = HeapTerms> {
    kind: AgentKind,
    commands: RingReceiver<AgentCommand<B, T>>,
    events: RingSender<AgentEvent<B, T>>,
    budget: u32,
    stop: Arc<AtomicBool>,
    stopped: bool,
    /// The most halves the agent holds (`AgentConfig::max_endpoints`).
    max_endpoints: usize,
    /// Test only: records each duty cycle's agent, in call order.
    #[cfg(test)]
    calls: Option<Arc<std::sync::Mutex<Vec<AgentKind>>>>,
    /// Test only: records the halves of the tables made for the agent.
    #[cfg(test)]
    record: Option<HalfRecord>,
    /// Test only: runs when the agent is dropped.
    #[cfg(test)]
    on_drop: Option<test_backend::OnDrop>,
}

impl<B: Backend, T: StreamTerms> AgentCore<B, T> {
    /// An empty table for the agent's halves, on the calling thread.
    fn new_halves(&self) -> AgentHalves<B> {
        AgentHalves {
            #[cfg(test)]
            record: self.record.clone().map(|record| (self.kind, record)),
            ..AgentHalves::new(self.max_endpoints)
        }
    }

    /// One duty cycle: the stop flag first, then up to the budget's
    /// commands; returns how many were served.
    fn serve_commands(
        &mut self,
        halves: &mut AgentHalves<B>,
        role: &mut dyn FnMut(AgentCommand<B, T>) -> RoleReply<B, T>,
    ) -> Result<u32, AgentError> {
        #[cfg(test)]
        if let Some(calls) = &self.calls
            && let Ok(mut calls) = calls.lock()
        {
            calls.push(self.kind);
        }
        if self.stopped {
            return Ok(0);
        }
        if self.stop.load(Ordering::Acquire) {
            self.stopped = true;
            // Informational: the runner's join decides that the agent
            // stopped.
            let _ = self
                .events
                .try_post(AgentEvent::Stopped { agent: self.kind });
            return Ok(0);
        }
        let mut served = 0u32;
        while served < self.budget {
            let command = match self.commands.try_take() {
                Ok(Some(command)) => command,
                Ok(None) => break,
                // The conductor is gone: stop, there is nobody to serve.
                Err(_) => {
                    self.stopped = true;
                    break;
                }
            };
            served = served
                .checked_add(1)
                .ok_or(AgentError::CountOverflow(self.kind))?;
            match command {
                AgentCommand::Ping { reply, token } => {
                    let event = AgentEvent::Pong {
                        agent: self.kind,
                        token,
                    };
                    if self.reply(reply, event)? {
                        break;
                    }
                }
                AgentCommand::Attach {
                    reply,
                    endpoint,
                    seat,
                    control_group,
                } => {
                    let event = match halves.attach(self.kind, endpoint, seat, control_group) {
                        Ok(()) => AgentEvent::Attached {
                            agent: self.kind,
                            endpoint,
                        },
                        Err(error) => AgentEvent::Refused {
                            agent: self.kind,
                            endpoint,
                            error,
                        },
                    };
                    if self.reply(reply, event)? {
                        break;
                    }
                }
                AgentCommand::Detach { reply, endpoint } => {
                    let event = AgentEvent::Detached {
                        agent: self.kind,
                        endpoint,
                        half: halves.detach(endpoint),
                    };
                    if self.reply(reply, event)? {
                        break;
                    }
                }
                command @ (AgentCommand::AddPublication { .. }
                | AgentCommand::RemovePublication { .. }
                | AgentCommand::RemoveSenderSession { .. }
                | AgentCommand::ChangeDestination { .. }
                | AgentCommand::RemovePublishedAlias { .. }
                | AgentCommand::RemoveSubscription { .. }
                | AgentCommand::AddSubscription { .. }
                | AgentCommand::AddPublishedAlias { .. }
                | AgentCommand::Authenticate { .. }
                | AgentCommand::AddAuthenticated { .. }
                | AgentCommand::RemoveAuthenticated { .. }
                | AgentCommand::ApplyKeys { .. }
                | AgentCommand::SetNetworkTrace { .. }
                | AgentCommand::OpenNetworkJournal { .. }
                | AgentCommand::CloseNetworkJournal { .. }
                | AgentCommand::AttachImageCells { .. }
                | AgentCommand::RelinkView { .. }
                | AgentCommand::ControlEndpoint { .. }
                | AgentCommand::PathControl { .. }
                | AgentCommand::ReplaceControlGroup { .. }) => {
                    if let Some((reply, event)) = role(command)
                        && self.reply(reply, event)?
                    {
                        break;
                    }
                }
                #[cfg(test)]
                AgentCommand::Panic => {
                    #[allow(clippy::panic, reason = "test-only command")]
                    {
                        panic!("agent panic requested by a test");
                    }
                }
                #[cfg(test)]
                AgentCommand::Block(gate) => {
                    let _ = gate.compare_exchange(
                        BLOCK_ARMED,
                        BLOCK_ENTERED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                    while gate.load(Ordering::Acquire) != BLOCK_RELEASED {
                        std::thread::yield_now();
                    }
                }
                #[cfg(test)]
                AgentCommand::FailReceive { endpoint, errno } => {
                    for (held, half) in &mut halves.halves {
                        if *held == endpoint
                            && let Half::Rx(rx) = half
                        {
                            rx.shared_recv_failed(errno);
                        }
                    }
                }
                #[cfg(test)]
                command @ AgentCommand::ForceReset { .. } => {
                    let _ = role(command);
                }
            }
        }
        Ok(served)
    }

    /// Posts a reply into its reserved slot. Returns `true` when the
    /// conductor is gone: the agent stops (a half in the lost reply is
    /// dropped, which closes its descriptor).
    fn reply(&mut self, reply: Reservation, event: AgentEvent<B, T>) -> Result<bool, AgentError> {
        match self.events.post(reply, event) {
            Ok(()) => Ok(false),
            Err(PostError::Gone(_)) => {
                self.stopped = true;
                Ok(true)
            }
            Err(PostError::Full(_) | PostError::Foreign(_)) => {
                Err(AgentError::Invariant(self.kind))
            }
        }
    }

    /// Reports the halves that stopped and are not reported yet, once the
    /// agent runs no more cycles: one that ends with an error or a panic does
    /// not get to its reports (karyos#1585). A half that panics here loses
    /// only the reports.
    fn last_reports(&self, halves: &mut AgentHalves<B>) {
        let _ = guarded(self.kind, || {
            halves.report_failures(self.kind, &self.events);
            Ok(0)
        });
    }

    /// Drops the commands still unread in the command ring.
    fn drop_unread(&mut self) {
        while let Ok(Some(command)) = self.commands.try_take() {
            drop(command);
        }
    }
}

/// The sender's system counters in the CnC, in [`AgentCells`] order
/// (`quantstratum-docs: karyos/design/management-agent-gap-analysis.md`,
/// M2): controls sent and not sent, NAKs and SMs received, idle
/// heartbeats sent.
///
/// Then the driver's dynamic registrations (`quantstratum-docs:
/// karyos/design/multi-destination-unicast.md` section 7; karyos#644):
/// REGISTERs admitted, retried, answered ERR or not, dropped by reason,
/// and what registrants' first SMs did. The cells of karyos#977 come
/// last: the drops and replacements added by karyos#940 and #941, the
/// unsent replies, the bindings kept for required ids, the CHALLENGEs
/// left unanswered, then the status messages of a restarted required
/// receiver (karyos#1605), the datagrams that a device took and did not send
/// (karyos#1588), the repair queues that only a reset brings back
/// (karyos#1667), and a gauge (0 or 1) for the sticky `overflowed`
/// flag of either counter set. The two pending-table drop cells stay in place,
/// though they can no longer grow: the bounds replace an entry since
/// karyos#940 and never drop. The ids follow the order of the cells: a new
/// one moves those after it by one, the gauge and [`RECEIVER_CELLS`] too, so
/// a reader finds a cell by its label.
pub(crate) const SENDER_CELLS: [&str; 38] = [
    "network controls sent",
    "network control send failures",
    "naks received",
    "status messages received",
    "heartbeats sent",
    "registrations",
    "registration retries",
    "registration errs sent",
    "registration errs suppressed",
    "registrations dropped source",
    "registrations dropped range",
    "registrations dropped source rate",
    "registrations dropped rate",
    "registrations dropped pending",
    "registrations dropped source pending",
    "registrations dropped bound",
    "registrations dropped boot changed",
    "registrations duplicate receiver",
    "required registrations replaced",
    "registrations expired",
    "registrants joined",
    "registrants full",
    "registrants refused",
    "registrants restarted",
    "registrants moved",
    "registrants timed out",
    "registrations dropped quarantined",
    "registrations dropped required lost",
    "registrations dropped challenge rate",
    "registrations pending replaced",
    "registration source table full",
    "registration replies unsent",
    "receiver bindings reserved",
    "challenges unbound",
    "status messages refused boot changed",
    "network late send failures",
    "network repair queues lost",
    "sender counters overflowed",
];

/// A network publication's counters in the CnC, in [`AgentCells`] order
/// (`quantstratum-docs: karyos/design/management-agent-gap-analysis.md`,
/// M2b), keyed by its stream's registration: datagrams and their bytes
/// staged for sending (PAD and ABORTED records included; the bytes with the
/// envelope of a protected channel, karyos#1724), repair datagrams submitted,
/// and NAKs received. With a list of destinations the last two are sums over
/// them, those that left included (karyos#1720), and a datagram and its bytes
/// are counted as staged once, not once for each.
pub(crate) const PUBLICATION_CELLS: [&str; 19] = [
    "network frames sent",
    "network bytes sent",
    "network retransmits",
    "network naks received",
    // A gauge, not a count: the admission state's code, 0 before the
    // sender's first cycle, then 1 open, 2 not joined, 3 lost required
    // (karyos#637), or 4 once the endpoint of every path failed for good
    // (karyos#1761).
    "network admission",
    // Rate policies its guard's sender gate refused (R-CORE-21): never
    // reached while the driver validates first, so a non-zero value is a
    // broken invariant, visible to the agent.
    "network rate policies refused",
    // Status messages of an already-joined receiver arriving from another
    // destination of a manual multi-destination publication (karyos#1607).
    // Counts once for an optional destination when it binds and once per
    // message for a refused required one.
    "network duplicate receiver",
    // Its sender gate's rate limiters (R-CORE-40, karyos#741), in
    // `GuardGate::rate_cells` order, all 0 without a gate: a gauge of
    // which buckets exist (bits `guard_gate::RATE_LIMITERS_*`), a gauge of
    // the policy version applied, then per bucket (the publication's, then
    // the control reserve's) four gauges of its policy and the count of
    // its refusals.
    "network rate limiters",
    "network rate policy version",
    "network rate messages per second",
    "network rate message burst",
    "network rate bytes per second",
    "network rate byte burst",
    "network rate refusals",
    "network control rate messages per second",
    "network control rate message burst",
    "network control rate bytes per second",
    "network control rate byte burst",
    "network control rate refusals",
];

/// The first of [`PUBLICATION_CELLS`]' rate cells, `GuardGate::rate_cells`'
/// first word.
pub(crate) const PUBLICATION_RATE_CELLS: usize = 7;

/// The [`PUBLICATION_CELLS`] that are gauges of a rate policy, not counts
/// (karyos#741): which buckets exist, the version applied, and each
/// bucket's rates and bursts. A consumer of the counter region must read a
/// lower value of one as a new setting, never as a counter reset. The two
/// refusal cells stay counts.
pub(crate) const PUBLICATION_RATE_GAUGES: [&str; 10] = [
    "network rate limiters",
    "network rate policy version",
    "network rate messages per second",
    "network rate message burst",
    "network rate bytes per second",
    "network rate byte burst",
    "network control rate messages per second",
    "network control rate message burst",
    "network control rate bytes per second",
    "network control rate byte burst",
];

const _: () = assert!(
    PUBLICATION_RATE_CELLS + crate::guard_gate::RATE_CELLS == PUBLICATION_CELLS.len(),
    "the rate cells end the publication's cells"
);

/// A network image's counters in the CnC (M2b), keyed by its stream's
/// registration: NAKs sent, losses detected, losses repaired.
pub(crate) const IMAGE_CELLS: [&str; 3] =
    ["network naks sent", "network losses", "network repaired"];

/// The receiver's system counters in the CnC, in [`AgentCells`] order:
/// datagrams read, dropped by the backend and not decoded, SMs sent, and
/// images retired at their liveness timeout.
///
/// Then its dynamic subscriptions' registrations (`quantstratum-docs:
/// karyos/design/multi-destination-unicast.md` 3.2; karyos#941 item 3):
/// REGISTERs sent and not sent, and ERR REGISTRATIONs read from a
/// `control` address. Appended last, so the ids of the cells allocated
/// after the receiver's move by three; readers find cells by label. Then
/// (karyos#977) REGISTERs its per-`control` bucket held back, SETUPs
/// dropped for not coming from `control`, and a gauge (0 or 1) for its
/// counters' sticky `overflowed` flag.
///
/// Then (karyos#648) the guard alarms: marks a followed guard could not
/// persist, followed guards latched by a rollback, and challenges a guard
/// authority could not answer for an uncommitted state.
pub(crate) const RECEIVER_CELLS: [&str; 14] = [
    "datagrams received",
    "datagrams dropped by backend",
    "invalid frames received",
    "status messages sent",
    "images retired at timeout",
    "registers sent",
    "registers unsent",
    "registration refusals received",
    "registers rate limited",
    "setup not from control",
    "guard mark persist failures",
    "guard rollbacks",
    "guard authority commit failures",
    "receiver counters overflowed",
];

fn sender_values(
    counters: &roles::SenderCounters,
    registrations: &crate::sessions::register::RegistrationCounters,
) -> [u64; SENDER_CELLS.len()] {
    [
        counters.sent,
        counters.send_failures,
        counters.naks,
        counters.sm_accepted,
        counters.heartbeats_sent,
        registrations.registered,
        registrations.retried,
        registrations.refused_full,
        registrations.dropped_refusal_limited,
        registrations.dropped_source,
        registrations.dropped_not_allowed,
        registrations.dropped_source_rate,
        registrations.dropped_rate,
        registrations.dropped_pending_full,
        registrations.dropped_source_pending_full,
        registrations.dropped_bound,
        registrations.dropped_boot_changed,
        registrations.duplicate_receiver,
        registrations.required_pending_replaced,
        registrations.expired,
        counters.registrants_joined,
        counters.registrants_full,
        counters.registrants_refused,
        counters.registrants_restarted,
        counters.registrants_moved,
        counters.registrants_timed_out,
        registrations.dropped_quarantined,
        registrations.dropped_required_lost,
        registrations.dropped_challenge_rate,
        registrations.pending_replaced,
        registrations.source_rates_full,
        counters.registration_replies_unsent,
        counters.bindings_reserved,
        counters.challenges_unbound,
        counters.sm_boot_changed,
        counters.sends_failed_late,
        counters.repair_queues_lost,
        u64::from(counters.overflowed || registrations.overflowed),
    ]
}

fn receiver_values(counters: &roles::ReceiverCounters) -> [u64; RECEIVER_CELLS.len()] {
    [
        counters.datagrams,
        counters.backend_drops,
        counters.decode_errors,
        counters.sm_sent,
        counters.images_retired,
        counters.registers_sent,
        counters.registers_unsent,
        counters.registration_refusals,
        counters.registers_rate_limited,
        counters.setup_not_from_control,
        counters.guard_persist_failures,
        counters.guard_rollbacks,
        counters.authority_commit_failures,
        u64::from(counters.overflowed),
    ]
}

/// One agent's system counters in the CnC (`quantstratum-docs:
/// karyos/design/management-agent-gap-analysis.md`, M2): driver-wide
/// cells the conductor allocates when the network starts and hands to the
/// agent. The agent is each cell's only writer: at the end of every duty
/// cycle it stores its own checked count with a plain store, never a
/// shared read-modify-write, so the cells read the same in every threading
/// mode. A cell the region had no room for is `None` and is skipped. The
/// conductor takes the cells back from a stopped agent and frees them; an
/// agent that never comes back keeps its cells pending release.
#[derive(Debug, Default)]
pub struct AgentCells {
    /// The agent's idle loop's spin meter (M5), which the runner hands to
    /// the loop's idle strategy; in `SharedNetwork` mode the sender's is
    /// the one loop's.
    spin: Option<crate::spin::SpinMeter>,
    cells: Vec<Option<Counter>>,
    /// The values last stored, so an unchanged count is not stored again.
    stored: Vec<u64>,
}

impl AgentCells {
    /// Cells in the agent's label order.
    pub(crate) fn new(cells: Vec<Option<Counter>>) -> Self {
        let stored = vec![0; cells.len()];
        Self {
            spin: None,
            cells,
            stored,
        }
    }

    /// With the agent's idle loop's spin meter.
    pub(crate) fn with_spin(mut self, spin: Option<crate::spin::SpinMeter>) -> Self {
        self.spin = spin;
        self
    }

    /// Stores each count that changed into its cell.
    pub(crate) fn publish(&mut self, values: &[u64]) {
        for ((cell, stored), &value) in self.cells.iter().zip(&mut self.stored).zip(values) {
            if *stored != value {
                if let Some(cell) = cell {
                    // `set` (a swap), never a plain store: value updates
                    // must extend the reset's release sequence, or a reader
                    // could take a reused cell's old metadata with its new
                    // value (karyos-sys counters.rs:18-22).
                    cell.set(value);
                }
                *stored = value;
            }
        }
    }

    /// The values last stored, in label order.
    pub(crate) fn stored(&self) -> &[u64] {
        &self.stored
    }

    /// Hands every cell back, for the conductor to free.
    pub(crate) fn take(&mut self) -> impl Iterator<Item = Counter> + '_ {
        self.stored.clear();
        self.cells.drain(..).flatten()
    }
}

/// The authenticated state of the sender and the receiver role (tests;
/// karyos#648).
#[cfg(test)]
pub(crate) type AuthState = ((usize, usize, usize), (usize, usize, usize));

/// The authenticated state of each role (tests; karyos#648).
#[cfg(test)]
impl<B: Backend, T: StreamTerms> NetworkAgents<B, T> {
    pub(crate) fn auth_state(&self) -> AuthState {
        (
            self.sender.role.auth_state(),
            self.receiver.role.auth_state(),
        )
    }

    pub(crate) fn published_bound(&self) -> usize {
        self.receiver.role.published_bound()
    }

    pub(crate) fn solicit_from(&self) -> &[(EndpointId, i32, EndpointId)] {
        self.receiver.role.solicit_from()
    }

    pub(crate) fn registered_sessions(&self) -> (usize, usize) {
        self.sender.role.registered_sessions()
    }

    pub(crate) fn auth_image(
        &self,
    ) -> Option<(
        crate::sessions::receive::BindingKey,
        karyos_protocol::network::Identity,
        bool,
    )> {
        self.receiver.role.auth_image()
    }

    /// Hands the receiver `bytes` from `key`'s source on its endpoint at
    /// `now`, as its socket would.
    pub(crate) fn inject_received(
        &mut self,
        key: crate::sessions::receive::BindingKey,
        bytes: &[u8],
        now: u64,
    ) {
        let receiver = &mut self.receiver;
        receiver
            .role
            .inject_datagram(&receiver.sessions, key.endpoint, key.source, bytes, now);
    }

    pub(crate) fn followed_guards(&self) -> usize {
        self.receiver.role.followed_guards()
    }

    /// Whether the sender holds a session of `alias` on `endpoint`, and
    /// whether the receiver still publishes it.
    pub(crate) fn alias_held(
        &self,
        endpoint: EndpointId,
        alias: karyos_protocol::network::Alias,
    ) -> (bool, bool) {
        (
            self.sender.role.has_session(endpoint, alias),
            self.receiver.role.publishes(endpoint, alias),
        )
    }
}

/// The sender agent (`driver-network-agents.md` §3.1). This phase serves
/// conductor commands only.
#[derive(Debug)]
pub struct SenderAgent<B: Backend, T: StreamTerms = HeapTerms> {
    core: AgentCore<B, T>,
    role: roles::SenderRole<T>,
    cells: AgentCells,
}

/// The receiver agent (`driver-network-agents.md` §3.2). This phase serves
/// conductor commands only.
#[derive(Debug)]
pub struct ReceiverAgent<B: Backend, T: StreamTerms = HeapTerms> {
    core: AgentCore<B, T>,
    role: roles::ReceiverRole<T>,
    sessions: chain::SessionEnd<T>,
    cells: AgentCells,
}

impl<B: Backend, T: StreamTerms> ReceiverAgent<B, T> {
    /// Its session table, ignored controls and path counters (tests).
    #[cfg(test)]
    pub(crate) fn sessions_debug(&self) -> String {
        self.role.sessions_debug()
    }

    /// Retired images whose `StorageReclaimed` the receiver handled, still
    /// in quarantine (tests).
    #[cfg(test)]
    pub(crate) fn reclaimed_tombstones(&self) -> usize {
        self.role.reclaimed_tombstones()
    }

    /// This receiver's boot id's first word, for a failure message (tests).
    #[cfg(test)]
    pub(crate) fn boot_id_debug(&self) -> u64 {
        self.role.boot_id()[0]
    }

    /// This receiver's boot id (tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn boot_id(&self) -> [u64; 2] {
        self.role.boot_id()
    }

    /// The receive sessions' counters: SOLICITs, challenges, installs
    /// (tests).
    #[cfg(test)]
    pub(crate) fn session_counters(&self) -> crate::sessions::receive::SessionCounters {
        self.role.session_counters()
    }

    /// When the path from `source` for `alias` last had fresh evidence, and
    /// the path counters (tests).
    #[cfg(test)]
    pub(crate) fn path_state(
        &self,
        source: std::net::SocketAddr,
        alias: karyos_protocol::network::Alias,
    ) -> (Option<u64>, crate::sessions::paths::PathCounters) {
        self.role.path_state(source, alias)
    }

    /// How often each reason made the receive sessions ignore a control
    /// (tests).
    #[cfg(test)]
    pub(crate) fn ignored_controls(&self) -> crate::sessions::receive::IgnoredCounts {
        self.role.ignored_controls()
    }

    /// Whether `alias` is published on `endpoint` (tests).
    #[cfg(test)]
    pub(crate) fn is_published(
        &self,
        endpoint: EndpointId,
        alias: karyos_protocol::network::Alias,
    ) -> bool {
        self.role.is_published(endpoint, alias)
    }

    /// The configured identity of the key `(endpoint, stream_id)`
    /// (tests).
    #[cfg(test)]
    pub(crate) fn configured_identity(
        &self,
        endpoint: EndpointId,
        stream_id: i32,
    ) -> Option<crate::membership::ReceiverIdentity> {
        self.role.configured_identity(endpoint, stream_id)
    }
}

#[cfg(test)]
impl<O, T> SenderAgent<karyos_io::sockets::backend::Sockets<O>, T>
where
    O: karyos_io::sockets::ops::SocketOps + Send + 'static,
    T: StreamTerms,
{
    /// What its TX half on `endpoint` has open now (tests, karyos#859).
    pub(crate) fn tx_commitment(
        halves: &AgentHalves<karyos_io::sockets::backend::Sockets<O>>,
        endpoint: EndpointId,
    ) -> Option<karyos_io::sockets::endpoint::TxCommitment> {
        halves.halves.iter().find_map(|(held, half)| match half {
            Half::Tx(tx) if *held == endpoint => Some(tx.commitment()),
            _ => None,
        })
    }

    /// A duplicate of its TX half's socket on `endpoint` (tests): what is
    /// sent from it leaves from the endpoint's own address and port.
    pub(crate) fn tx_socket(
        halves: &AgentHalves<karyos_io::sockets::backend::Sockets<O>>,
        endpoint: EndpointId,
    ) -> Option<O> {
        halves.halves.iter().find_map(|(held, half)| match half {
            Half::Tx(tx) if *held == endpoint => tx.try_clone_socket().ok(),
            _ => None,
        })
    }
}

impl<B: Backend, T: StreamTerms> SenderAgent<B, T> {
    /// The receivers bound to `alias` on `endpoint` whose SMs arrived
    /// (tests).
    #[cfg(test)]
    pub(crate) fn confirmed_bindings(
        &self,
        endpoint: EndpointId,
        alias: karyos_protocol::network::Alias,
    ) -> usize {
        self.role.confirmed_bindings(endpoint, alias)
    }

    /// Whether the publication `alias` on `endpoint` has an established
    /// send session (tests).
    #[cfg(test)]
    pub(crate) fn session_established(
        &self,
        endpoint: EndpointId,
        alias: karyos_protocol::network::Alias,
    ) -> bool {
        self.role.session_established(endpoint, alias)
    }

    /// Drops every NAK unread from now on, as a sender that never repairs
    /// (tests).
    #[cfg(test)]
    pub(crate) fn ignore_naks(&mut self) {
        self.role.ignore_naks();
    }

    /// Lane `lane`'s sent frontier in its `index`-th publication: the
    /// highest position a submitted datagram reached, `sent_high` (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux multicast test (MC-1)")
    )]
    pub(crate) fn sent_high(&self, index: usize, lane: usize) -> Option<u64> {
        self.role.outbound(index)?.sent_high(lane)
    }

    /// The message tokens of its `index`-th publication's sender gate:
    /// `None` past its publications, `Some(None)` with no rated gate
    /// (tests).
    #[cfg(test)]
    pub(crate) fn gate_message_tokens(&self, index: usize) -> Option<Option<u64>> {
        self.role.outbound(index).map(|outbound| {
            outbound
                .guard_gate()
                .and_then(crate::guard_gate::GuardGate::message_tokens)
        })
    }

    /// Its control routes open and closing on `endpoint` (tests,
    /// karyos#859).
    #[cfg(test)]
    pub(crate) fn control_entries(&self, endpoint: EndpointId) -> usize {
        self.role.control_entries(endpoint)
    }

    /// The counters of its `index`-th publication's data path (tests).
    #[cfg(test)]
    pub(crate) fn outbound_counters(&self, index: usize) -> Option<data::OutboundCounters> {
        self.role.outbound(index).map(data::Outbound::counters)
    }

    /// Whether its `index`-th publication was admitted behind a guard
    /// gate, and how many of its incarnations that gate aborted (tests).
    #[cfg(test)]
    pub(crate) fn guard_aborts(&self, index: usize) -> Option<u64> {
        self.role
            .outbound(index)
            .and_then(data::Outbound::guard_gate)
            .map(|gate| gate.counts().aborted)
    }

    /// The clock that the gate of its `index`-th publication reads for the
    /// lease of a managed guard (the Linux end to end tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn set_guard_lease_clock(&mut self, index: usize, clock: fn() -> u64) {
        if let Some(outbound) = self.role.outbound_mut(index) {
            outbound.set_guard_lease_clock(clock);
        }
    }

    /// What the etf drop ledger of its `index`-th publication counted, on
    /// the etf route (the Linux end to end tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn etf_counts(&self, index: usize) -> Option<data::etf::EtfCounts> {
        self.role
            .outbound(index)
            .and_then(data::Outbound::etf_counts)
    }

    /// The destinations publication `index` announces to again (tests).
    #[cfg(test)]
    pub(crate) fn destinations_not_live(&self, index: usize) -> Vec<std::net::SocketAddr> {
        self.role
            .outbound(index)
            .map(|outbound| outbound.destinations_not_live().collect())
            .unwrap_or_default()
    }

    /// The lowest position of lane 0 that publication `index` can still send
    /// again (tests).
    #[cfg(test)]
    pub(crate) fn retention_floor(&self, index: usize) -> Option<u64> {
        let reader = self.role.outbound(index)?.readers().first()?;
        Some(reader.floor())
    }

    /// Where the receivers answered again that sent no SM since are
    /// (tests).
    #[cfg(test)]
    pub(crate) fn reset_bindings(&self) -> Vec<std::net::SocketAddr> {
        self.role.reset_bindings()
    }

    /// What the windows of its `index`-th publication's destinations have
    /// left on lane 0 (tests).
    #[cfg(test)]
    pub(crate) fn destination_windows(&self, index: usize) -> Vec<u64> {
        self.role
            .outbound(index)
            .map(data::Outbound::destination_windows)
            .unwrap_or_default()
    }

    /// The per-destination counters of its `index`-th publication (tests).
    #[cfg(test)]
    pub(crate) fn destination_counters(
        &self,
        index: usize,
    ) -> Vec<(std::net::SocketAddr, data::TargetCounters)> {
        self.role
            .outbound(index)
            .map(data::Outbound::destination_counters)
            .unwrap_or_default()
    }

    /// What the repair path of each destination of its `index`-th
    /// publication counted (tests).
    #[cfg(test)]
    pub(crate) fn destination_repairs(
        &self,
        index: usize,
    ) -> Vec<(std::net::SocketAddr, repair::RepairCounts)> {
        self.role
            .outbound(index)
            .map(data::Outbound::destination_catch_ups)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(address, _, _, counts)| Some((address, counts?)))
            .collect()
    }

    /// The repair jobs of its `index`-th publication's destinations,
    /// summed (tests).
    #[cfg(test)]
    pub(crate) fn fanout_job_capacity(&self, index: usize) -> usize {
        self.role
            .outbound(index)
            .map_or(0, data::Outbound::fanout_job_capacity)
    }

    /// What the timed gate of its `index`-th publication counted (tests).
    #[cfg(test)]
    pub(crate) fn outbound_timed_counts(
        &self,
        index: usize,
    ) -> Option<crate::timed_gate::TimedCounts> {
        self.role
            .outbound(index)
            .and_then(data::Outbound::timed_counts)
    }

    /// The parts of ended guard senders that it has room for (tests).
    #[cfg(test)]
    pub(crate) fn room_for_ends(&self) -> usize {
        self.role.room_for_ends()
    }

    /// Reads NAKs again after [`SenderAgent::ignore_naks`] (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux multicast test (T9)")
    )]
    pub(crate) fn heed_naks(&mut self) {
        self.role.heed_naks();
    }

    /// Drops the NAKs of receiver boot id `boot_id` unread, or none
    /// (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux multicast tests (T9)")
    )]
    pub(crate) fn ignore_naks_of(&mut self, held: Option<([u64; 2], roles::HeldRanges)>) {
        self.role.ignore_naks_of(held);
    }

    /// [`roles::SenderRole::nak_debug`] (tests).
    #[cfg(test)]
    pub(crate) fn nak_debug(&self) -> String {
        self.role.nak_debug()
    }

    /// Maximum endpoints this agent may hold.
    #[must_use]
    pub fn max_endpoints(&self) -> usize {
        self.core.max_endpoints
    }

    /// After a stop: drops the commands that the agent never read, with the
    /// seats in them ([`AgentCommand::Attach`]): no half was opened there
    /// (DN-8, ADR-0145 rule 10).
    pub(crate) fn drop_unread(&mut self) {
        self.core.drop_unread();
    }

    /// One duty cycle at `now` (driver clock, ns), then its system
    /// counters into their CnC cells; returns its work count.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invariant`] or [`AgentError::CountOverflow`].
    pub fn do_work(&mut self, halves: &mut AgentHalves<B>, now: u64) -> Result<u32, AgentError> {
        let result = self.duty(halves, now);
        self.cells.publish(&sender_values(
            &self.role.counters(),
            &self.role.registration_counters(),
        ));
        self.role.publish_stream_cells();
        result
    }

    fn duty(&mut self, halves: &mut AgentHalves<B>, now: u64) -> Result<u32, AgentError> {
        let Self { core, role, .. } = self;
        let served = core.serve_commands(halves, &mut |command| role.command(command))?;
        if core.stopped {
            return Ok(served);
        }
        let work = role.duty(&mut halves.halves, now)?;
        halves.report_failures(core.kind, &core.events);
        // A full ring drops the request; the next cycle asks again.
        let events = &core.events;
        role.request_resets(|endpoint, standing| {
            events
                .try_post(AgentEvent::ResetRequested { endpoint, standing })
                .is_ok()
        });
        // A drained publication's report; a full ring asks again next
        // cycle.
        role.report_drained(|event| events.try_post(event).is_ok());
        // An ended abort's report, likewise.
        role.report_aborts(|event| events.try_post(event).is_ok());
        // A schedule violation's report, likewise.
        role.report_violations(|event| events.try_post(event).is_ok());
        role.report_deadlines(|event| events.try_post(event).is_ok());
        role.report_etf_late(|event| events.try_post(event).is_ok());
        role.report_removals(|event| events.try_post(event).is_ok());
        role.report_limits(|event| events.try_post(event).is_ok());
        served
            .checked_add(work)
            .ok_or(AgentError::CountOverflow(AgentKind::Sender))
    }

    /// The sender's counters.
    #[must_use]
    pub fn counters(&self) -> roles::SenderCounters {
        self.role.counters()
    }

    /// The sender role (tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn role_mut(&mut self) -> &mut roles::SenderRole<T> {
        &mut self.role
    }

    /// The driver's dynamic registration counters (tests).
    #[cfg(test)]
    pub(crate) fn registration_counters(&self) -> crate::sessions::register::RegistrationCounters {
        self.role.registration_counters()
    }

    /// The pending registrations for `stream_id` (tests).
    #[cfg(test)]
    pub(crate) fn pending_registrations(&self, stream_id: i32) -> usize {
        self.role.pending_registrations(stream_id)
    }

    /// The send sessions' counters: answers and their rate drops (tests).
    #[cfg(test)]
    pub(crate) fn session_counters(&self) -> crate::sessions::send::SendCounters {
        self.role.session_counters()
    }

    /// Whether the agent stopped: its flag was set or its conductor is
    /// gone.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.core.stopped
    }
}

impl<B: Backend, T: StreamTerms> ReceiverAgent<B, T> {
    /// Drops the DATA datagrams numbered `nth` (from 0) from now on at the
    /// intake, as a lossy path would (tests).
    #[cfg(test)]
    pub(crate) fn drop_data(&mut self, nth: &[u64]) {
        self.role.drop_data(nth);
    }

    /// The samples that each image has taken, by its session (tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn samples_taken(&self) -> Vec<(i32, u64)> {
        self.role.samples_taken()
    }

    /// How many round trips each path of the first image has measured (tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn path_samples(&self) -> Vec<usize> {
        self.role.path_samples(None)
    }

    /// The receiver role (tests).
    #[cfg(test)]
    pub(crate) fn role_mut(&mut self) -> &mut roles::ReceiverRole<T> {
        &mut self.role
    }

    /// Loses the first arrival of the DATA at each first term offset of
    /// `at` (tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn drop_data_at(&mut self, at: &[u32]) {
        self.role.drop_data_at(at);
    }

    /// Shares the positions `drop_data` loses (tests).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn share_dropped(&mut self, held: roles::HeldRanges) {
        self.role.share_dropped(held);
    }

    /// Loses the receiver's DATA with a payload at or past `term_offset`
    /// of the first term, from every source or from one (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "its tests need two real paths, on Linux")
    )]
    pub(crate) fn drop_tail(&mut self, term_offset: u32, one_source: bool) {
        self.role.drop_tail(term_offset, one_source);
    }

    /// The sources whose idle heartbeat past the lost tail arrived (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "its tests need two real paths, on Linux")
    )]
    pub(crate) fn tail_heartbeat_sources(&self) -> usize {
        self.role.tail_heartbeat_sources()
    }

    /// Maximum endpoints this agent may hold.
    #[must_use]
    pub fn max_endpoints(&self) -> usize {
        self.core.max_endpoints
    }

    /// After a stop: drops the commands that the agent never read, with the
    /// seats in them ([`AgentCommand::Attach`]): no half was opened there
    /// (DN-8, ADR-0145 rule 10).
    pub(crate) fn drop_unread(&mut self) {
        self.core.drop_unread();
    }

    /// One duty cycle at `now` (driver clock, ns), then its system
    /// counters into their CnC cells; returns its work count.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invariant`] or [`AgentError::CountOverflow`].
    pub fn do_work(&mut self, halves: &mut AgentHalves<B>, now: u64) -> Result<u32, AgentError> {
        let result = self.duty(halves, now);
        self.cells.publish(&receiver_values(&self.role.counters()));
        self.role.publish_stream_cells();
        result
    }

    fn duty(&mut self, halves: &mut AgentHalves<B>, now: u64) -> Result<u32, AgentError> {
        let Self {
            core,
            role,
            sessions,
            ..
        } = self;
        let overflow = AgentError::CountOverflow(AgentKind::Receiver);
        // Session commands before conductor commands, and both before
        // queued datagrams (§3.2 step 1, S1).
        let chains = if core.stopped {
            0
        } else {
            role.serve_sessions(sessions, now)?
        };
        let served = core.serve_commands(halves, &mut |command| role.command(command))?;
        let served = served.checked_add(chains).ok_or(overflow.clone())?;
        if core.stopped {
            // ADR-0127 decision 7: the receive shards are withdrawn,
            // cancelled, drained and joined before the agent reports
            // stopped, so the agent handed back runs nothing.
            role.enc_shutdown(sessions, now);
            return Ok(served);
        }
        let work = role.duty(&mut halves.halves, &halves.control_groups, sessions, now)?;
        halves.report_failures(core.kind, &core.events);
        // A route fault asks for the endpoint's reset (RC-6); a full ring
        // drops the request and a later cycle asks again.
        let events = &core.events;
        role.request_resets(|endpoint, standing| {
            events
                .try_post(AgentEvent::ResetRequested { endpoint, standing })
                .is_ok()
        });
        // An applied abort's report; a full ring asks again next cycle.
        role.report_aborts(|event| events.try_post(event).is_ok());
        // Journals a retirement closed reach the conductor with their facts
        // (trace-network.md §4); a full ring keeps them for the next cycle.
        role.post_retired_journals(|event| match events.try_post(event) {
            Ok(()) => None,
            Err(
                ring::PostError::Gone(event)
                | ring::PostError::Foreign(event)
                | ring::PostError::Full(event),
            ) => Some(event),
        });
        served.checked_add(work).ok_or(overflow)
    }

    /// The sequence floors of its authenticated multicast images (tests).
    #[cfg(test)]
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "used by the Linux multicast end-to-end tests")
    )]
    pub(crate) fn image_floors(&self) -> Vec<crate::wire_auth::SeqFloor> {
        self.role.image_floors()
    }

    /// The receiver's counters.
    #[must_use]
    pub fn counters(&self) -> roles::ReceiverCounters {
        self.role.counters()
    }

    /// Whether the receiver's entry for `stream_id` on `endpoint` is
    /// multicast, if it has one (tests).
    #[cfg(test)]
    pub(crate) fn subscription_multicast(
        &self,
        endpoint: EndpointId,
        stream_id: i32,
    ) -> Option<bool> {
        self.role.subscription_multicast(endpoint, stream_id)
    }

    /// Whether the agent stopped: its flag was set or its conductor is
    /// gone.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.core.stopped
    }
}

/// Both network agents, driven together: the Shared mode's object, and the
/// Shared network mode's thread. The receiver runs first, so control it posts
/// leaves in the same iteration.
#[derive(Debug)]
pub struct NetworkAgents<B: Backend, T: StreamTerms = HeapTerms> {
    /// The sender agent.
    pub sender: SenderAgent<B, T>,
    /// The receiver agent.
    pub receiver: ReceiverAgent<B, T>,
}

impl<B: Backend, T: StreamTerms> NetworkAgents<B, T> {
    /// Hands each agent its CnC cells (control path, before the agents
    /// start), in [`SENDER_CELLS`] and [`RECEIVER_CELLS`] order.
    pub(crate) fn attach_cells(&mut self, sender: AgentCells, receiver: AgentCells) {
        self.sender.cells = sender;
        self.receiver.cells = receiver;
    }

    /// Makes room at the sender for the ends of `senders` guard senders (control path,
    /// before the agents start).
    ///
    /// # Errors
    ///
    /// [`AgentError::InvalidConfig`] when there is no memory for them.
    pub(crate) fn reserve_ends(&mut self, senders: usize) -> Result<(), AgentError> {
        self.sender.role.reserve_ends(senders)
    }

    /// Takes both agents' cells back (after a stop), for the conductor to
    /// free.
    pub(crate) fn take_cells(&mut self) -> Vec<Counter> {
        let mut cells: Vec<Counter> = self
            .sender
            .cells
            .take()
            .chain(self.receiver.cells.take())
            .collect();
        // The cells of the publications and images still held (M2b).
        self.sender.role.take_stream_cells(&mut cells);
        self.receiver.role.take_stream_cells(&mut cells);
        cells
    }

    /// One iteration: the receiver's duty cycle, then the sender's.
    ///
    /// # Errors
    ///
    /// The first agent error.
    pub fn do_work(&mut self, halves: &mut NetworkHalves<B>, now: u64) -> Result<u32, AgentError> {
        let received = self.receiver.do_work(&mut halves.receiver, now)?;
        let sent = self.sender.do_work(&mut halves.sender, now)?;
        received
            .checked_add(sent)
            .ok_or(AgentError::CountOverflow(AgentKind::Sender))
    }

    /// Reports the halves of both agents that stopped and are not reported
    /// yet. To call when neither runs another cycle, before the halves are
    /// taken (karyos#1585).
    pub(crate) fn last_reports(&self, halves: &mut NetworkHalves<B>) {
        self.receiver.core.last_reports(&mut halves.receiver);
        self.sender.core.last_reports(&mut halves.sender);
    }

    /// Whether both agents stopped.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.sender.is_stopped() && self.receiver.is_stopped()
    }

    /// Test only: records every duty cycle's agent into `calls`.
    #[cfg(test)]
    fn record_calls(&mut self, calls: &Arc<std::sync::Mutex<Vec<AgentKind>>>) {
        self.sender.core.calls = Some(Arc::clone(calls));
        self.receiver.core.calls = Some(Arc::clone(calls));
    }

    /// Test only: records into `record` the halves of every table made for
    /// the agents from now on.
    #[cfg(test)]
    fn record_halves(&mut self, record: &HalfRecord) {
        self.sender.core.record = Some(Arc::clone(record));
        self.receiver.core.record = Some(Arc::clone(record));
    }
}

/// The conductor's end of one agent's rings and its stop flag.
#[derive(Debug)]
pub struct AgentLink<B: Backend, T: StreamTerms = HeapTerms> {
    kind: AgentKind,
    commands: RingSender<AgentCommand<B, T>>,
    events: RingSender<AgentEvent<B, T>>,
    received: RingReceiver<AgentEvent<B, T>>,
    stop: Arc<AtomicBool>,
}

impl<B: Backend, T: StreamTerms> AgentLink<B, T> {
    /// Reserves a command slot and its reply slot, so that commands to
    /// several agents can be committed together or not at all.
    ///
    /// # Errors
    ///
    /// [`AgentError::Busy`] when either slot is missing.
    pub fn prepare(&self) -> Result<Prepared, AgentError> {
        let busy = AgentError::Busy(self.kind);
        let reply = self.events.reserve().ok_or(busy.clone())?;
        let slot = self.commands.reserve().ok_or(busy)?;
        Ok(Prepared { reply, slot })
    }

    /// Posts the command `make` builds around the reply's reservation into
    /// the prepared slot.
    ///
    /// # Errors
    ///
    /// [`AgentError::Gone`] when the agent is gone, [`AgentError::Invariant`]
    /// for a broken ring invariant.
    pub fn commit(
        &self,
        prepared: Prepared,
        make: impl FnOnce(Reservation) -> AgentCommand<B, T>,
    ) -> Result<(), AgentError> {
        self.commands
            .post(prepared.slot, make(prepared.reply))
            .map_err(|error| match error {
                PostError::Gone(_) => AgentError::Gone(self.kind),
                PostError::Full(_) | PostError::Foreign(_) => AgentError::Invariant(self.kind),
            })
    }

    /// Posts the command `make` builds around its reply's reservation.
    /// Nothing is posted when a slot is missing.
    ///
    /// # Errors
    ///
    /// [`AgentError::Busy`] when the command ring or the reply slot is
    /// full, [`AgentError::Gone`] when the agent is gone,
    /// [`AgentError::Invariant`] for a broken ring invariant.
    pub fn post(
        &self,
        make: impl FnOnce(Reservation) -> AgentCommand<B, T>,
    ) -> Result<(), AgentError> {
        let prepared = self.prepare()?;
        self.commit(prepared, make)
    }

    /// Posts a ping carrying `token`.
    ///
    /// # Errors
    ///
    /// As [`AgentLink::post`].
    pub fn ping(&self, token: u64) -> Result<(), AgentError> {
        self.post(|reply| AgentCommand::Ping { reply, token })
    }

    /// Asks the agent to stop at its next cycle. It cannot be refused: a
    /// flag, not a command.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Tests: the agent's stop flag.
    #[cfg(test)]
    pub(crate) fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// Posts `event` into the agent's event ring as the agent would
    /// (tests): returns whether the ring took it.
    #[cfg(test)]
    pub(crate) fn post_event(&self, event: AgentEvent<B, T>) -> bool {
        self.events.try_post(event).is_ok()
    }

    /// How many commands the agent has taken so far, modulo 2^64: a change shows
    /// that it works, also when the ring is full again.
    #[must_use]
    fn commands_taken(&self) -> u64 {
        self.commands.taken()
    }

    /// Takes the agent's oldest event.
    #[must_use]
    pub fn take_event(&self) -> Option<AgentEvent<B, T>> {
        self.received.try_take().ok().flatten()
    }

    /// The agent.
    #[must_use]
    pub fn kind(&self) -> AgentKind {
        self.kind
    }
}

/// A command slot and its reply slot, reserved by [`AgentLink::prepare`].
#[derive(Debug)]
pub struct Prepared {
    reply: Reservation,
    slot: Reservation,
}

/// The conductor's links to both agents.
#[derive(Debug)]
pub struct AgentLinks<B: Backend, T: StreamTerms = HeapTerms> {
    /// The sender agent's link.
    pub sender: AgentLink<B, T>,
    /// The receiver agent's link.
    pub receiver: AgentLink<B, T>,
    /// The session rings to the receiver ([`chain`]).
    pub sessions: chain::SessionLink<T>,
    /// The key fence both roles check at every authenticated use (H8
    /// R3-1): the conductor publishes each key view's number and the
    /// view's freshness deadline here, with no ring in between.
    pub key_fence: Arc<crate::wire_auth::KeyGeneration>,
    /// The controls that each endpoint could not send (ADR-0158 decision 8).
    pub(crate) send_faults: path_health::SendFaults,
}

/// Creates both agents and the conductor's links to them. Every ring is
/// allocated here; the duty cycles allocate nothing.
///
/// # Errors
///
/// [`AgentError::InvalidConfig`] for a zero capacity or budget.
pub fn network_agents<B: Backend>(
    config: AgentConfig,
) -> Result<(NetworkAgents<B>, AgentLinks<B>), AgentError> {
    network_agents_over::<B, HeapTerms>(config)
}

/// As [`network_agents`], for streams over the term backing `T`.
///
/// # Errors
///
/// As [`network_agents`].
#[expect(
    clippy::type_complexity,
    reason = "the agents and their links, as network_agents returns them"
)]
pub fn network_agents_over<B: Backend, T: StreamTerms>(
    config: AgentConfig,
) -> Result<(NetworkAgents<B, T>, AgentLinks<B, T>), AgentError> {
    let (command_capacity, event_capacity, session_command_capacity) = config.validate()?;
    let make = |kind| {
        let (commands, command_receiver) = ring::ring(command_capacity);
        let (events, event_receiver) = ring::ring(event_capacity);
        let stop = Arc::new(AtomicBool::new(false));
        let core = AgentCore {
            kind,
            commands: command_receiver,
            events: events.clone_sender(),
            budget: config.command_budget,
            stop: Arc::clone(&stop),
            stopped: false,
            max_endpoints: config.max_endpoints,
            #[cfg(test)]
            calls: None,
            #[cfg(test)]
            record: None,
            #[cfg(test)]
            on_drop: None,
        };
        let link = AgentLink {
            kind,
            commands,
            events,
            received: event_receiver,
            stop,
        };
        (core, link)
    };
    let (sender_core, sender_link) = make(AgentKind::Sender);
    let (receiver_core, receiver_link) = make(AgentKind::Receiver);
    let (sender_role, receiver_role) = roles::roles(&config)?;
    let key_fence = sender_role.key_fence();
    let send_faults = sender_role.send_faults();
    let (session_end, session_link) = chain::session_rings(session_command_capacity);
    Ok((
        NetworkAgents {
            sender: SenderAgent {
                core: sender_core,
                role: sender_role,
                cells: AgentCells::default(),
            },
            receiver: ReceiverAgent {
                core: receiver_core,
                role: receiver_role,
                sessions: session_end,
                cells: AgentCells::default(),
            },
        },
        AgentLinks {
            sender: sender_link,
            receiver: receiver_link,
            sessions: session_link,
            key_fence,
            send_faults,
        },
    ))
}

/// An agent's state as the runner publishes it.
const RUNNING: u8 = 0;
const STOPPED: u8 = 1;
const FAILED: u8 = 2;

/// What a runner thread drives.
#[derive(Debug)]
enum Work<B: Backend, T: StreamTerms = HeapTerms> {
    /// Every variant is boxed: the agents are large, and the runner builds
    /// this once, at start.
    Sender(Box<SenderAgent<B, T>>),
    Receiver(Box<ReceiverAgent<B, T>>),
    Both(Box<NetworkAgents<B, T>>),
}

/// Runs one agent's duty cycle, turning a panic into
/// [`AgentError::Panicked`] for that agent.
pub(crate) fn guarded(
    kind: AgentKind,
    cycle: impl FnOnce() -> Result<u32, AgentError>,
) -> Result<u32, AgentError> {
    catch_unwind(AssertUnwindSafe(cycle)).unwrap_or(Err(AgentError::Panicked(kind)))
}

/// Thread-local halves owned by a runner thread while it drives [`Work`].
enum WorkHalves<B: Backend> {
    Sender(AgentHalves<B>),
    Receiver(AgentHalves<B>),
    Both(NetworkHalves<B>),
}

impl<B: Backend> WorkHalves<B> {
    fn for_work<T: StreamTerms>(work: &Work<B, T>) -> Self {
        match work {
            Work::Sender(agent) => Self::Sender(agent.core.new_halves()),
            Work::Receiver(agent) => Self::Receiver(agent.core.new_halves()),
            Work::Both(agents) => Self::Both(NetworkHalves::for_agents(agents)),
        }
    }

    fn take_all(&mut self) -> Vec<(EndpointId, HalfBack<B>)> {
        match self {
            Self::Sender(halves) | Self::Receiver(halves) => halves.take_halves().collect(),
            Self::Both(halves) => halves.take_halves(),
        }
    }
}

impl<B: Backend, T: StreamTerms> Work<B, T> {
    /// The spin meter of this work's idle loop (M5).
    fn take_spin(&mut self) -> Option<crate::spin::SpinMeter> {
        match self {
            Work::Sender(agent) => agent.cells.spin.take(),
            Work::Receiver(agent) => agent.cells.spin.take(),
            Work::Both(agents) => agents.sender.cells.spin.take(),
        }
    }

    fn do_work(&mut self, halves: &mut WorkHalves<B>, now: u64) -> Result<u32, AgentError> {
        match (self, halves) {
            (Work::Sender(agent), WorkHalves::Sender(h)) => {
                guarded(AgentKind::Sender, || agent.do_work(h, now))
            }
            (Work::Receiver(agent), WorkHalves::Receiver(h)) => {
                guarded(AgentKind::Receiver, || agent.do_work(h, now))
            }
            (Work::Both(agents), WorkHalves::Both(h)) => {
                // The receiver first, as `NetworkAgents::do_work`.
                let received = guarded(AgentKind::Receiver, || {
                    agents.receiver.do_work(&mut h.receiver, now)
                })?;
                let sent = guarded(AgentKind::Sender, || {
                    agents.sender.do_work(&mut h.sender, now)
                })?;
                received
                    .checked_add(sent)
                    .ok_or(AgentError::CountOverflow(AgentKind::Sender))
            }
            _ => Err(AgentError::Invariant(AgentKind::Receiver)),
        }
    }

    /// [`NetworkAgents::last_reports`] for the agents of this thread.
    fn last_reports(&self, halves: &mut WorkHalves<B>) {
        match (self, halves) {
            (Work::Sender(agent), WorkHalves::Sender(h)) => agent.core.last_reports(h),
            (Work::Receiver(agent), WorkHalves::Receiver(h)) => agent.core.last_reports(h),
            (Work::Both(agents), WorkHalves::Both(h)) => agents.last_reports(h),
            _ => {}
        }
    }

    fn is_stopped(&self) -> bool {
        match self {
            Work::Sender(agent) => agent.is_stopped(),
            Work::Receiver(agent) => agent.is_stopped(),
            Work::Both(agents) => agents.is_stopped(),
        }
    }
}

/// A runner thread's result: its agents, the halves closed on that thread,
/// and the failure that stopped it, if any.
type RunOutput<B, T> = (
    Work<B, T>,
    Vec<(EndpointId, HalfBack<B>)>,
    Option<AgentError>,
);

/// `None` when the thread was never given work.
type ThreadResult<B, T> = Option<RunOutput<B, T>>;

/// One runner thread: the agents it drives and its state cell.
struct AgentThread<B: Backend, T: StreamTerms = HeapTerms> {
    kinds: Vec<AgentKind>,
    state: Arc<AtomicU8>,
    handle: JoinHandle<ThreadResult<B, T>>,
}

/// The threads of the Dedicated and Shared network modes (DN-2).
///
/// Dropping it without [`AgentRunner::stop`] asks the agents to stop and does
/// not wait: each thread ends after its cycle and closes its halves itself.
pub struct AgentRunner<B: Backend, T: StreamTerms = HeapTerms> {
    threads: Vec<AgentThread<B, T>>,
    stops: [Arc<AtomicBool>; 2],
    stop_timeout: Duration,
}

/// Why [`AgentRunner::start`] failed. The agents come back, unstarted.
pub struct StartError<B: Backend, T: StreamTerms = HeapTerms> {
    /// What failed.
    pub error: AgentError,
    /// The agents, as they were given ([`Stopped::into_agents`]).
    pub agents: Stopped<B, T>,
}

/// What [`AgentRunner::stop`] got back.
pub struct Stopped<B: Backend, T: StreamTerms = HeapTerms> {
    /// The sender agent, unless its thread is late or lost it.
    pub sender: Option<SenderAgent<B, T>>,
    /// The receiver agent, unless its thread is late or lost it.
    pub receiver: Option<ReceiverAgent<B, T>>,
    /// What the halves gave back that the agent threads closed (ADR-0145
    /// rule 4).
    pub halves: Vec<(EndpointId, HalfBack<B>)>,
    /// The failures that stopped threads (DN-9).
    pub failures: Vec<AgentError>,
    /// Threads still running after the timeout, for the conductor to wait
    /// on or abandon.
    pub late: Vec<LateAgent<B, T>>,
}

// `Debug` by hand: a backend need not have it.
impl<B: Backend, T: StreamTerms> std::fmt::Debug for AgentRunner<B, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentRunner")
            .field(
                "threads",
                &self
                    .threads
                    .iter()
                    .map(|thread| &thread.kinds)
                    .collect::<Vec<_>>(),
            )
            .field("stop_timeout", &self.stop_timeout)
            .finish_non_exhaustive()
    }
}

impl<B: Backend, T: StreamTerms> std::fmt::Debug for StartError<B, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartError")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<B: Backend, T: StreamTerms> std::fmt::Debug for Stopped<B, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stopped")
            .field("sender", &self.sender.is_some())
            .field("receiver", &self.receiver.is_some())
            .field("halves", &self.halves)
            .field("failures", &self.failures)
            .field("late", &self.late)
            .finish_non_exhaustive()
    }
}

impl<B: Backend, T: StreamTerms> std::fmt::Debug for LateAgent<B, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LateAgent")
            .field("kinds", &self.thread.kinds)
            .field("finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

impl<B: Backend, T: StreamTerms> Default for Stopped<B, T> {
    fn default() -> Self {
        Self {
            sender: None,
            receiver: None,
            halves: Vec::new(),
            failures: Vec::new(),
            late: Vec::new(),
        }
    }
}

impl<B: Backend, T: StreamTerms> Stopped<B, T> {
    /// Both agents, when both came back.
    #[must_use]
    pub fn into_agents(self) -> Option<NetworkAgents<B, T>> {
        Some(NetworkAgents {
            sender: self.sender?,
            receiver: self.receiver?,
        })
    }

    fn take(&mut self, work: Work<B, T>) {
        match work {
            Work::Sender(agent) => self.sender = Some(*agent),
            Work::Receiver(agent) => self.receiver = Some(*agent),
            Work::Both(agents) => {
                self.sender = Some(agents.sender);
                self.receiver = Some(agents.receiver);
            }
        }
    }

    fn absorb(&mut self, thread: AgentThread<B, T>) {
        let kind = thread.kinds.first().copied().unwrap_or(AgentKind::Receiver);
        match thread.handle.join() {
            Ok(Some((work, mut halves, failure))) => {
                self.take(work);
                self.halves.append(&mut halves);
                self.failures.extend(failure);
            }
            Ok(None) => {}
            // A panic outside a duty cycle: the agent is lost with it.
            Err(_) => self.failures.push(AgentError::Panicked(kind)),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The late agents that this thread has joined, in order.
    pub(crate) static LATE_JOINED: std::cell::RefCell<Vec<AgentKind>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// A runner thread that did not stop within the timeout.
pub struct LateAgent<B: Backend, T: StreamTerms = HeapTerms> {
    thread: AgentThread<B, T>,
}

impl<B: Backend, T: StreamTerms> LateAgent<B, T> {
    /// The agents it drives.
    #[must_use]
    pub fn kinds(&self) -> &[AgentKind] {
        &self.thread.kinds
    }

    /// Whether it has stopped since.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.handle.is_finished()
    }

    /// Waits for it to stop and takes its agents back.
    #[must_use]
    pub fn join(self) -> Stopped<B, T> {
        #[cfg(test)]
        let kinds: Vec<AgentKind> = self.kinds().to_vec();
        let mut stopped = Stopped::default();
        stopped.absorb(self.thread);
        #[cfg(test)]
        LATE_JOINED.with_borrow_mut(|joined| joined.extend(kinds));
        stopped
    }
}

impl<B: Backend, T: StreamTerms> Drop for AgentRunner<B, T> {
    fn drop(&mut self) {
        for stop in &self.stops {
            stop.store(true, Ordering::Release);
        }
    }
}

impl<B: Backend, T: StreamTerms + 'static> AgentRunner<B, T> {
    /// Starts the agents' threads in `mode`, each with an idle strategy
    /// from `idle`. Every thread is started before any agent is handed
    /// over, so a failed start leaves nothing running and returns the
    /// agents.
    ///
    /// # Errors
    ///
    /// [`StartError`] with [`AgentError::SharedMode`] for
    /// [`ThreadingMode::Shared`] (the caller drives those agents) or
    /// [`AgentError::Spawn`].
    #[expect(
        clippy::result_large_err,
        reason = "the agents come back by value, as the endpoint halves of SplitError; start is a cold control path call"
    )]
    pub fn start<I: IdleStrategy + 'static>(
        mode: ThreadingMode,
        agents: NetworkAgents<B, T>,
        config: AgentConfig,
        idle: impl Fn() -> I,
    ) -> Result<Self, StartError<B, T>> {
        let stops = [
            Arc::clone(&agents.sender.core.stop),
            Arc::clone(&agents.receiver.core.stop),
        ];
        let mut work = match mode {
            ThreadingMode::Shared => {
                return Err(StartError {
                    error: AgentError::SharedMode,
                    agents: Stopped {
                        sender: Some(agents.sender),
                        receiver: Some(agents.receiver),
                        ..Stopped::default()
                    },
                });
            }
            ThreadingMode::Dedicated => vec![
                (
                    vec![AgentKind::Receiver],
                    Work::Receiver(Box::new(agents.receiver)),
                ),
                (
                    vec![AgentKind::Sender],
                    Work::Sender(Box::new(agents.sender)),
                ),
            ],
            ThreadingMode::SharedNetwork => vec![(
                vec![AgentKind::Receiver, AgentKind::Sender],
                Work::Both(Box::new(agents)),
            )],
        };
        let mut threads = Vec::with_capacity(work.len());
        let mut handoffs = Vec::with_capacity(work.len());
        let mut failure = None;
        for (kinds, item) in &mut work {
            let state = Arc::new(AtomicU8::new(RUNNING));
            let thread_state = Arc::clone(&state);
            let mut strategy = idle();
            // The loop's spin meter (M5): its agent's, or in SharedNetwork
            // mode the sender's.
            if let Some(meter) = item.take_spin() {
                strategy.attach_spin_meter(meter);
            }
            let (handoff, waiting) = mpsc::channel::<Work<B, T>>();
            let name = match kinds.as_slice() {
                [AgentKind::Sender] => "karyos-sender",
                [AgentKind::Receiver] => "karyos-receiver",
                _ => "karyos-network",
            };
            let spawned = std::thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || {
                    // No work comes when another thread failed to start.
                    let work = waiting.recv().ok()?;
                    Some(run(work, strategy, &thread_state))
                });
            match spawned {
                Ok(handle) => {
                    threads.push(AgentThread {
                        kinds: kinds.clone(),
                        state,
                        handle,
                    });
                    handoffs.push(handoff);
                }
                Err(error) => {
                    failure = Some(AgentError::Spawn(error.to_string()));
                    break;
                }
            }
        }
        if let Some(error) = failure {
            // Release the started threads without work, and wait for them.
            drop(handoffs);
            for thread in threads {
                let _ = thread.handle.join();
            }
            let mut agents = Stopped::default();
            for (_, work) in work {
                agents.take(work);
            }
            return Err(StartError { error, agents });
        }
        for ((_, work), handoff) in work.into_iter().zip(&handoffs) {
            // The thread waits on its receiver, so the handoff succeeds.
            let _ = handoff.send(work);
        }
        Ok(Self {
            threads,
            stops,
            stop_timeout: config.stop_timeout,
        })
    }
}

impl<B: Backend, T: StreamTerms> AgentRunner<B, T> {
    /// The agents whose thread failed (an error or a panic) so far.
    #[must_use]
    pub fn failed(&self) -> Vec<AgentKind> {
        self.threads
            .iter()
            .filter(|thread| thread.state.load(Ordering::Acquire) == FAILED)
            .flat_map(|thread| thread.kinds.iter().copied())
            .collect()
    }

    /// Whether the thread of `agent` failed so far; without allocating, for every cycle.
    pub(crate) fn has_failed(&self, agent: AgentKind) -> bool {
        self.threads.iter().any(|thread| {
            thread.state.load(Ordering::Acquire) == FAILED && thread.kinds.contains(&agent)
        })
    }

    /// Stops both agents (DN-8): sets their stop flags, which no full ring
    /// can refuse, waits up to the configured timeout for their threads and
    /// hands the agents back. A thread still running is returned in
    /// [`Stopped::late`]; a `stop_timeout` too large for the clock waits
    /// without a deadline.
    #[must_use]
    pub fn stop(mut self) -> Stopped<B, T> {
        for stop in &self.stops {
            stop.store(true, Ordering::Release);
        }
        let deadline = Instant::now().checked_add(self.stop_timeout);
        while deadline.is_none_or(|deadline| Instant::now() < deadline)
            && !self
                .threads
                .iter()
                .all(|thread| thread.handle.is_finished())
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut stopped = Stopped::default();
        for thread in std::mem::take(&mut self.threads) {
            if thread.handle.is_finished() {
                stopped.absorb(thread);
            } else {
                stopped.late.push(LateAgent { thread });
            }
        }
        stopped
    }
}

/// A runner thread's loop: duty cycles until the agents stop or fail. The
/// halves that stopped are reported before the state says so, for the
/// conductor to read them once it has seen the state (karyos#1585). The
/// thread closes its halves on exit (ADR-0145 rule 4) and hands them back
/// with the agents and any failure.
fn run<B: Backend, T: StreamTerms, I: IdleStrategy>(
    mut work: Work<B, T>,
    mut idle: I,
    state: &AtomicU8,
) -> RunOutput<B, T> {
    let mut halves = WorkHalves::for_work(&work);
    loop {
        let now = karyos_sys::host_clock::host_monotonic_ns();
        match work.do_work(&mut halves, now) {
            Ok(_) if work.is_stopped() => {
                work.last_reports(&mut halves);
                state.store(STOPPED, Ordering::Release);
                return (work, halves.take_all(), None);
            }
            Ok(count) => idle.idle(count),
            Err(error) => {
                work.last_reports(&mut halves);
                state.store(FAILED, Ordering::Release);
                return (work, halves.take_all(), Some(error));
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_backend;
#[cfg(test)]
pub(crate) mod tests;
