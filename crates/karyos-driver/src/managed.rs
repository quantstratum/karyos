// SPDX-License-Identifier: Apache-2.0

//! Managed guards, the driver's side of replicated guards' delivery
//! (`quantstratum-docs: karyos/design/replicated-guards-delivery.md`
//! §§1 to 3 and 6; karyos#683, stage 2a).
//!
//! A local guard paired with a replicated guard is **managed**: its word
//! moves only through the managed commands ([`ManagedCommand`]) and the
//! driver's own latch, never through a local `Close`, `CloseAt` or
//! `Reopen` (refused `ManagedGuard`). Beside the word, its
//! [`LeaseCell`] holds the **cutoff** (host monotonic time) and the
//! **latch** with its generation; every change of the three is one
//! sequenced write, so a sender reads them together.
//!
//! This module is the rule, pure over the word and the cell; the driver
//! applies it on its control path, audits each transition and seals the
//! guarded streams of a close.
//!
//! - **Commands** (design §1, "The command contract"). Each names the
//!   local epoch it was decided on, and every one but `Close` the latch
//!   generation; a mismatch is refused [`Refusal::Stale`]. A command whose
//!   condition fails is refused [`Refusal::Condition`]. Before applying
//!   any command the driver checks the cutoff ([`ManagedGuard::expire`]):
//!   detection comes before extension.
//! - **Latch** (§3). The cutoff reached, a clock fault, or an agent's
//!   attach latches: the open word closes, the latch sets, the generation
//!   rises, the loss count rises and the recovery cutoff is cleared. A
//!   latched guard opens again only through `RecoveryCutoff` then
//!   `RecoveryReopen` under the token of its loss.
//! - **Start.** A managed guard starts closed and latched, with no cutoff
//!   (§6, Restart).
//! - **Breaches** (§4, stage 2c). Each late exposure is placed by its own
//!   `t1` and retained `W + θ` from it; `N` within one window `W`, or a
//!   fail-closed rule, disables the guard for good
//!   ([`ManagedGuard::record_breaches`]).
//! - **Outstanding close and loss report** (§7, stage 2c). Every local
//!   close keeps its senders pending until each acknowledges it; recovery
//!   does not clear them, a deregistered sender stays pending, and a
//!   restarted driver reports them unresolved ([`LossReport`]).

use std::sync::Arc;

use karyos_sys::guard::{self, GuardError};
use karyos_sys::guard_lease::{LeaseCell, LeaseState};
use karyos_sys::sync::AtomicU64;

pub use karyos_protocol::cnc::{ManagedCommand, ManagedView};

/// A route's kind of handoff to the kernel (design §4, "Which routes can
/// carry a managed guard").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffRoute {
    /// UDP sockets (`sendmmsg`): the kernel takes the batch in the call.
    Sockets,
    /// io_uring without SQPOLL, `t1` read after `io_uring_enter`.
    Uring,
    /// io_uring with SQPOLL: the kernel consumes the ring after the call.
    UringSqpoll,
    /// AF_XDP: the kernel consumes the ring after the call.
    Xdp,
}

impl HandoffRoute {
    /// Whether a managed guard may select it: only where the measured call
    /// completes the handoff.
    ///
    /// # Errors
    ///
    /// [`crate::error::DriverError::ManagedRouteUnsupported`] for io_uring
    /// with SQPOLL and AF_XDP.
    pub const fn carries_managed(self) -> Result<(), crate::error::DriverError> {
        match self {
            Self::Sockets | Self::Uring => Ok(()),
            Self::UringSqpoll | Self::Xdp => {
                Err(crate::error::DriverError::ManagedRouteUnsupported)
            }
        }
    }
}

/// Why a managed command was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It names an epoch or a generation the guard is no longer at.
    Stale,
    /// Its condition does not hold: latched or not as it needs, the cutoff
    /// past, no recovery cutoff for its token, or a grant not later than
    /// the installed one.
    Condition,
    /// The guard's word broke the encoding or its epochs are exhausted: it
    /// stays closed.
    Word,
}

/// What a managed command did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The word closed at this epoch.
    Closed(u64),
    /// The word opened at this epoch (a reopen or a recovery reopen).
    Opened(u64),
    /// The cell changed, the word did not.
    Cell,
}

/// What a latch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Latched {
    /// The epoch the word closed at, when it was open.
    pub closed: Option<u64>,
    /// The new generation.
    pub generation: u64,
    /// The new loss count.
    pub loss: u64,
}

/// A managed guard's driver-side state (see the module).
#[derive(Debug)]
pub struct ManagedGuard {
    cell: Arc<LeaseCell>,
    loss: u64,
    /// The installed recovery cutoff: token and grant.
    recovery: Option<(u64, u64)>,
    /// The host time of the last latch, for the loss report.
    latched_at: Option<u64>,
    /// The late exposures its senders reported that the driver has read.
    breaches_seen: u64,
    /// The retained breaches' `t1`, on this boot's host clock, in the
    /// order recorded (design §4: each placed by its own `t1`, retained
    /// `W + θ` from it), at most [`HISTORY_KEPT`].
    history: std::collections::VecDeque<u64>,
    /// The late exposures read, newest last, at most [`LATE_KEPT`].
    late: std::collections::VecDeque<karyos_sys::guard_lease::Breach>,
    /// Disabled after too many late exposures in the window, or by a
    /// fail-closed rule (design §4): its reopens are refused until the
    /// route is reconfigured, which no restart, attach or recovery does.
    disabled: bool,
    /// The outstanding close (design §7): one entry per sender registered
    /// at a local close, until it acknowledges it.
    outstanding: Vec<Pending>,
    /// The last recovery: its token, the recovery fence (the token's
    /// close) and the reopen fence.
    resolution: Option<Resolution>,
    /// Whether its durable state changed since it was last stored.
    dirty: bool,
    /// Pending senders not kept past [`PENDING_KEPT`]: counted, and
    /// reported, never silently lost.
    pending_dropped: u64,
}

/// The late exposures a managed guard keeps for its report.
pub const LATE_KEPT: usize = 16;

/// The retained breaches a managed guard keeps: past it, it is disabled
/// (fail closed), so no breach is ever dropped uncounted.
pub const HISTORY_KEPT: usize = 256;

/// The pending senders of a managed guard's outstanding close it keeps:
/// past it, the oldest entry is kept and the newest dropped is counted in
/// [`ManagedGuard::pending_dropped`].
pub const PENDING_KEPT: usize = 64;

/// The rules a breach is recorded under (design §4): `N`, `W` and `θ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreachRules {
    /// `N`: breaches within one window that disable the route.
    pub limit: u32,
    /// `W`, host nanoseconds.
    pub window: u64,
    /// `θ` (`guard_cutoff_slack`), host nanoseconds.
    pub slack: u64,
}

/// What recording a guard's late exposures found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Recorded {
    /// A new late exposure: the driver latches every managed guard.
    pub new: bool,
    /// The route is disabled: `N` breaches in a window, or a fail-closed
    /// rule (recorded more than `θ` after its `t1`, by an overrunning
    /// pass, or past [`HISTORY_KEPT`]).
    pub disable: bool,
}

/// A sender still pending on an outstanding close (design §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending {
    /// The sender's id ([`crate::guard_ack::GuardSenderId::get`]); of the
    /// driver that recorded it when `restored`.
    pub sender: u64,
    /// The close epoch it must apply.
    pub epoch: u64,
    /// The driver clock time of the close: its unknown interval starts
    /// here.
    pub since: u64,
    /// Deregistered before it acknowledged: it stays pending.
    pub deregistered: bool,
    /// Recorded by an earlier run of the driver: unresolved for good.
    pub restored: bool,
}

/// How a loss was resolved (design §7): the token, the recovery fence and
/// the reopen fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolution {
    /// The loss's recovery token.
    pub token: u64,
    /// The recovery fence: the epoch the word was closed at.
    pub recovery_fence: u64,
    /// The epoch the recovery reopen opened.
    pub reopen_fence: u64,
}

/// Why the managed guards' route was disabled (design §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisableCause {
    /// Breaches: `N` in one window, one recorded more than `θ` after its
    /// `t1` or by an overrunning pass, several read together, or a full
    /// history.
    Breaches,
    /// The durable state could not be stored.
    Store,
    /// A stored state could not be read.
    Unreadable,
    /// A stored state was disabled, or held more breaches than kept.
    Restored,
}

/// The managed guards' route disables, by cause.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteDisables {
    /// By breaches.
    pub breaches: u64,
    /// By a failed store.
    pub store: u64,
    /// By an unreadable state.
    pub unreadable: u64,
    /// By a restored state.
    pub restored: u64,
}

impl RouteDisables {
    /// Counts one disable for `cause`.
    pub fn note(&mut self, cause: DisableCause) {
        let count = match cause {
            DisableCause::Breaches => &mut self.breaches,
            DisableCause::Store => &mut self.store,
            DisableCause::Unreadable => &mut self.unreadable,
            DisableCause::Restored => &mut self.restored,
        };
        *count = count.saturating_add(1);
    }
}

/// The managed duty passes that overran `θ` (design §3, `cutoff_overrun`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Overruns {
    /// How many.
    pub count: u64,
    /// By how much the last one overran, host nanoseconds.
    pub last: u64,
    /// By how much the largest one overran.
    pub max: u64,
}

impl Overruns {
    /// Counts a pass that overran by `by`.
    pub fn note(&mut self, by: u64) {
        self.count = self.count.saturating_add(1);
        self.last = by;
        self.max = self.max.max(by);
    }
}

/// A pending sender in a loss report, with its unknown interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSender {
    /// The sender as recorded.
    pub pending: Pending,
    /// How long it has been pending, driver clock (0 for a clock read
    /// behind its close).
    pub interval: u64,
}

/// A managed guard's loss report (design §7): an operational record, like
/// the acknowledgement it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LossReport {
    /// The token of its loss: the installed recovery cutoff's, else the
    /// last resolved one's; `None` before any.
    pub token: Option<u64>,
    /// The word's epoch.
    pub word: u64,
    /// Whether it is latched.
    pub latched: bool,
    /// The latch generation.
    pub generation: u64,
    /// The host time of its last latch.
    pub latched_at: Option<u64>,
    /// Its outstanding close: the senders still pending.
    pub pending: Vec<PendingSender>,
    /// Pending senders not kept past [`PENDING_KEPT`].
    pub pending_dropped: u64,
    /// The late exposures read, oldest first, at most [`LATE_KEPT`].
    pub late: Vec<karyos_sys::guard_lease::Breach>,
    /// How many late exposures its senders reported.
    pub breaches: u64,
    /// The retained breaches' `t1`.
    pub retained: Vec<u64>,
    /// Whether it is disabled.
    pub disabled: bool,
    /// When its latch lifted last: the token, recovery fence and reopen
    /// fence.
    pub resolution: Option<Resolution>,
    /// The duty passes that overran `θ`, driver-wide.
    pub overruns: Overruns,
}

/// A managed guard's durable state (design §§4, 7): the disabled flag,
/// the retained breaches with the boot they were read on, and the
/// outstanding close's pending senders.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Durable {
    /// Disabled.
    pub disabled: bool,
    /// Each retained breach's boot id and `t1`.
    pub breaches: Vec<(u128, u64)>,
    /// The pending senders: sender, close epoch, driver clock time.
    pub pending: Vec<(u64, u64, u64)>,
    /// Pending senders not kept past [`PENDING_KEPT`].
    pub pending_dropped: u64,
}

impl Default for ManagedGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// Raises a count or generation, checked: at its end it keeps its value.
const fn raise(value: u64) -> u64 {
    match value.checked_add(1) {
        Some(next) => next,
        None => value,
    }
}

impl ManagedGuard {
    /// A managed guard: latched at generation 0, no cutoff.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cell: Arc::new(LeaseCell::new()),
            loss: 0,
            recovery: None,
            latched_at: None,
            breaches_seen: 0,
            history: std::collections::VecDeque::new(),
            late: std::collections::VecDeque::with_capacity(LATE_KEPT),
            disabled: false,
            outstanding: Vec::new(),
            resolution: None,
            dirty: false,
            pending_dropped: 0,
        }
    }

    /// Its lease cell, which the senders read.
    #[must_use]
    pub fn cell(&self) -> &Arc<LeaseCell> {
        &self.cell
    }

    /// The host time of its last latch.
    #[must_use]
    pub const fn latched_at(&self) -> Option<u64> {
        self.latched_at
    }

    /// Records the late exposures its senders noted in the cell since the
    /// last record (design §4), at host time `now`, in a pass that
    /// overran `θ` when `overran`, then drops the breaches past retention
    /// (`W + θ` from their `t1`), in that order.
    ///
    /// Each breach is placed by its own `t1`; the cell keeps the last
    /// one's times only, so when several were noted between two records
    /// the others' `t1` are unknown, and the route is disabled at once
    /// (fail closed): placing them anywhere could hide `N`. A `t1` that could not be read, or one ahead of
    /// `now`, is placed at `now`. The guard's count is the largest number
    /// of retained breaches in one interval `(t - W, t]`; at `N` the
    /// route is disabled, and so it is at once when a breach is recorded
    /// more than `θ` after its `t1`, by an overrunning pass, or past
    /// [`HISTORY_KEPT`] (fail closed).
    pub fn record_breaches(&mut self, now: u64, rules: BreachRules, overran: bool) -> Recorded {
        let (count, last) = self.cell.breaches();
        let new = count.saturating_sub(self.breaches_seen);
        let mut recorded = Recorded::default();
        if new > 0 {
            recorded.new = true;
            self.breaches_seen = count;
            if self.late.len() >= LATE_KEPT {
                let _ = self.late.pop_front();
            }
            self.late.push_back(last);
            let readable = last.t0 != u64::MAX && last.t1 != u64::MAX && last.t1 <= now;
            let t1 = if readable { last.t1 } else { now };
            // The note's delay past θ is not covered by the bound.
            let late_record = now.saturating_sub(t1) > rules.slack;
            if late_record || overran || new > 1 {
                recorded.disable = true;
            }
            for _ in 0..new.min(u64::from(rules.limit)) {
                if self.history.len() >= HISTORY_KEPT {
                    recorded.disable = true;
                    break;
                }
                self.history.push_back(t1);
            }
            self.dirty = true;
        }
        self.retain(now, rules);
        if self.window_count(rules.window) >= u64::from(rules.limit) {
            recorded.disable = true;
        }
        recorded
    }

    /// Drops the breaches past retention at host time `now`: `W + θ` from
    /// their `t1`.
    fn retain(&mut self, now: u64, rules: BreachRules) {
        let keep = rules.window.saturating_add(rules.slack);
        let before = self.history.len();
        self.history
            .retain(|t1| now.checked_sub(*t1).is_none_or(|age| age < keep));
        if self.history.len() != before {
            self.dirty = true;
        }
    }

    /// The largest number of retained breaches whose `t1` fall in one
    /// interval `(t - W, t]`.
    #[must_use]
    pub fn window_count(&self, window: u64) -> u64 {
        let mut times: Vec<u64> = self.history.iter().copied().collect();
        times.sort_unstable();
        let mut best = 0usize;
        let mut start = 0usize;
        for (end, t) in times.iter().enumerate() {
            while times
                .get(start)
                .is_some_and(|first| t.saturating_sub(*first) >= window)
            {
                start = start.saturating_add(1);
            }
            best = best.max(end.saturating_add(1).saturating_sub(start));
        }
        u64::try_from(best).unwrap_or(u64::MAX)
    }

    /// The retained breaches' `t1`, in the order recorded.
    #[must_use]
    pub fn history(&self) -> Vec<u64> {
        self.history.iter().copied().collect()
    }

    /// A host clock fault (design §4, "A clock it cannot compare"): every
    /// retained breach is placed at `now`, the clock read after the fault,
    /// and retained `W + θ` from it.
    pub fn rebase_history(&mut self, now: u64) {
        if self.history.is_empty() {
            return;
        }
        for t1 in &mut self.history {
            *t1 = now;
        }
        self.dirty = true;
    }

    /// Disables it (design §4): its reopens are refused for good. Only the
    /// route's disable sets it ([`crate::guards`] for every managed guard,
    /// from `EmbeddedDriver::disable_managed_route`), which also latches.
    pub(crate) fn disable(&mut self) {
        if !self.disabled {
            self.disabled = true;
            self.dirty = true;
        }
    }

    /// Whether too many late exposures, or a fail-closed rule, disabled it.
    #[must_use]
    pub const fn disabled(&self) -> bool {
        self.disabled
    }

    /// Opens or merges the outstanding close of the word's close at
    /// `epoch`, at driver clock `time`, with `senders`, those registered
    /// before it (design §7). A sender already pending keeps its earlier
    /// start and now needs the later epoch.
    pub fn open_outstanding(&mut self, epoch: u64, time: u64, senders: &[u64]) {
        for &sender in senders {
            if let Some(pending) = self
                .outstanding
                .iter_mut()
                .find(|pending| pending.sender == sender && !pending.restored)
            {
                pending.epoch = pending.epoch.max(epoch);
                continue;
            }
            if self.outstanding.len() >= PENDING_KEPT {
                self.pending_dropped = self.pending_dropped.saturating_add(1);
                self.dirty = true;
                continue;
            }
            self.outstanding.push(Pending {
                sender,
                epoch,
                since: time,
                deregistered: false,
                restored: false,
            });
        }
        self.dirty = true;
    }

    /// Resolves the senders whose acknowledgement `acked` reports the
    /// close applied with nothing in flight: `acked(sender, epoch)`.
    pub fn resolve_outstanding(&mut self, mut acked: impl FnMut(u64, u64) -> bool) {
        let before = self.outstanding.len();
        self.outstanding.retain(|pending| {
            pending.restored || pending.deregistered || !acked(pending.sender, pending.epoch)
        });
        if self.outstanding.len() != before {
            self.dirty = true;
        }
    }

    /// A sender deregistered: it stays pending, marked so.
    pub fn deregistered(&mut self, sender: u64) {
        for pending in &mut self.outstanding {
            if pending.sender == sender && !pending.restored && !pending.deregistered {
                pending.deregistered = true;
                self.dirty = true;
            }
        }
    }

    /// The senders pending on its outstanding close.
    #[must_use]
    pub fn outstanding(&self) -> &[Pending] {
        &self.outstanding
    }

    /// Pending senders not kept past [`PENDING_KEPT`].
    #[must_use]
    pub const fn pending_dropped(&self) -> u64 {
        self.pending_dropped
    }

    /// The last recovery's resolution.
    #[must_use]
    pub const fn resolution(&self) -> Option<Resolution> {
        self.resolution
    }

    /// The token of its loss: the installed recovery cutoff's, or else the
    /// last resolved one's.
    #[must_use]
    pub fn token(&self) -> Option<u64> {
        self.recovery
            .map(|(token, _)| token)
            .or(self.resolution.map(|resolution| resolution.token))
    }

    /// Its durable state, on boot `boot`, and whether it changed since the
    /// last [`ManagedGuard::stored`].
    #[must_use]
    pub fn durable(&self, boot: u128) -> (Durable, bool) {
        (
            Durable {
                disabled: self.disabled,
                breaches: self.history.iter().map(|t1| (boot, *t1)).collect(),
                pending: self
                    .outstanding
                    .iter()
                    .map(|pending| (pending.sender, pending.epoch, pending.since))
                    .collect(),
                pending_dropped: self.pending_dropped,
            },
            self.dirty,
        )
    }

    /// Its loss report with the word at `word`, at driver clock `now`.
    #[must_use]
    pub fn report(&self, word: u64, now: u64, overruns: Overruns) -> LossReport {
        let state = self.cell.state();
        let (late, breaches) = self.late();
        LossReport {
            token: self.token(),
            word,
            latched: state.latched,
            generation: state.generation,
            latched_at: self.latched_at,
            pending: self
                .outstanding
                .iter()
                .map(|pending| PendingSender {
                    pending: *pending,
                    interval: now.saturating_sub(pending.since),
                })
                .collect(),
            pending_dropped: self.pending_dropped,
            late,
            breaches,
            retained: self.history(),
            disabled: self.disabled,
            resolution: self.resolution,
            overruns,
        }
    }

    /// Its durable state was stored.
    pub fn stored(&mut self) {
        self.dirty = false;
    }

    /// Restores the durable state an earlier run stored, at start, on boot
    /// `boot` at host time `now` (design §§4, 7): each breach, placed at
    /// `now` when it was read on another boot (or `boot` is unknown, 0) or
    /// ahead of `now`; the pending senders, unresolved for good; the
    /// dropped count. Returns whether the route must be disabled: stored
    /// disabled, or more breaches than [`HISTORY_KEPT`]. It never sets the
    /// flag itself: the driver disables the route, which latches.
    #[must_use]
    pub fn restore(&mut self, durable: &Durable, boot: u128, now: u64) -> bool {
        let mut disable = durable.disabled;
        self.pending_dropped = self.pending_dropped.saturating_add(durable.pending_dropped);
        for &(at, t1) in &durable.breaches {
            if self.history.len() >= HISTORY_KEPT {
                disable = true;
                break;
            }
            let comparable = boot != 0 && at == boot && t1 <= now;
            self.history.push_back(if comparable { t1 } else { now });
        }
        for &(sender, epoch, since) in &durable.pending {
            if self.outstanding.len() >= PENDING_KEPT {
                self.pending_dropped = self.pending_dropped.saturating_add(1);
                continue;
            }
            self.outstanding.push(Pending {
                sender,
                epoch,
                since,
                deregistered: false,
                restored: true,
            });
        }
        // Stored again under this boot, so a later restart on it keeps
        // each breach where it was placed now.
        self.dirty = true;
        disable
    }

    /// The late exposures read, oldest first, at most [`LATE_KEPT`], and
    /// how many its senders reported.
    #[must_use]
    pub fn late(&self) -> (Vec<karyos_sys::guard_lease::Breach>, u64) {
        (self.late.iter().copied().collect(), self.breaches_seen)
    }

    /// Its view at host time `now`, with `word`.
    #[must_use]
    pub fn view(&self, word: &AtomicU64, now: u64) -> ManagedView {
        let state = self.cell.state();
        let epoch = guard::load(word).map_or(0, |state| state.epoch);
        ManagedView {
            word: epoch,
            latched: state.latched,
            generation: state.generation,
            loss: self.loss,
            recovery: self.recovery.map(|(token, _)| token),
            cutoff: state.cutoff,
            live: state.cutoff.is_some_and(|cutoff| now < cutoff),
        }
    }

    /// Latches at host time `now`: the open word closes, the latch sets,
    /// the generation and the loss count rise, the cutoff and the recovery
    /// cutoff are cleared. A latched guard is latched again the same way
    /// (a second loss before recovery, design §3).
    pub fn latch(&mut self, word: &AtomicU64, now: u64) -> Latched {
        self.loss = raise(self.loss);
        self.recovery = None;
        self.latched_at = Some(now);
        let loss = self.loss;
        self.cell.write(word, |word, state| {
            // A corrupt word stays as it is, read as closed.
            let closed = match guard::close(word) {
                Ok(guard::Closed::Now { epoch }) => Some(epoch),
                Ok(guard::Closed::Already { .. }) | Err(_) => None,
            };
            let generation = raise(state.generation);
            (
                LeaseState {
                    cutoff: None,
                    latched: true,
                    generation,
                },
                Latched {
                    closed,
                    generation,
                    loss,
                },
            )
        })
    }

    /// Latches if the guard is unlatched and its cutoff is reached at host
    /// time `now`, or it has none (design §3). `None` when nothing
    /// changed.
    pub fn expire(&mut self, word: &AtomicU64, now: u64) -> Option<Latched> {
        let state = self.cell.state();
        let expired = !state.latched && state.cutoff.is_none_or(|cutoff| now >= cutoff);
        expired.then(|| self.latch(word, now))
    }

    /// Applies `command` at host time `now`, after the expiry check: a
    /// cutoff reached latches first, and the command is then judged on the
    /// latched state.
    ///
    /// # Errors
    ///
    /// [`Refusal`], with nothing changed.
    pub fn apply(
        &mut self,
        word: &AtomicU64,
        command: ManagedCommand,
        now: u64,
    ) -> Result<Applied, Refusal> {
        let _ = self.expire(word, now);
        let state = self.cell.state();
        let current = guard::load(word).map_err(|_| Refusal::Word)?;
        let live = state.cutoff.is_some_and(|cutoff| now < cutoff);
        let generation_is = |generation: u64| {
            if generation == state.generation {
                Ok(())
            } else {
                Err(Refusal::Stale)
            }
        };
        let closed_at = |word: u64| {
            if !current.open && current.epoch == word {
                Ok(())
            } else {
                Err(Refusal::Stale)
            }
        };
        match command {
            ManagedCommand::Close { word: epoch } => {
                if !current.open || current.epoch != epoch {
                    return Err(Refusal::Stale);
                }
                self.cell.write(word, |word, state| {
                    let closed = guard::close_at(word, epoch).map_err(refusal);
                    (state, closed.map(Applied::Closed))
                })
            }
            ManagedCommand::ExtendCutoff { generation, until } => {
                generation_is(generation)?;
                if state.latched || !live {
                    return Err(Refusal::Condition);
                }
                self.cell.write(word, |_, state| {
                    let cutoff = state.cutoff.map_or(until, |cutoff| cutoff.max(until));
                    (
                        LeaseState {
                            cutoff: Some(cutoff),
                            ..state
                        },
                        Ok(Applied::Cell),
                    )
                })
            }
            ManagedCommand::RecoveryCutoff {
                generation,
                token,
                until,
                grant,
            } => {
                generation_is(generation)?;
                let superseded = self
                    .recovery
                    .is_some_and(|(installed, at)| installed == token && at >= grant);
                if !state.latched || superseded {
                    return Err(Refusal::Condition);
                }
                self.recovery = Some((token, grant));
                self.cell.write(word, |_, state| {
                    (
                        LeaseState {
                            cutoff: Some(until),
                            ..state
                        },
                        Ok(Applied::Cell),
                    )
                })
            }
            ManagedCommand::Reopen {
                word: epoch,
                generation,
            } => {
                closed_at(epoch)?;
                generation_is(generation)?;
                if state.latched || !live || self.disabled {
                    return Err(Refusal::Condition);
                }
                self.cell.write(word, |word, state| {
                    let opened = guard::reopen(word, epoch).map_err(refusal);
                    (state, opened.map(Applied::Opened))
                })
            }
            ManagedCommand::RecoveryReopen {
                word: epoch,
                generation,
                token,
            } => {
                closed_at(epoch)?;
                generation_is(generation)?;
                let bound = self
                    .recovery
                    .is_some_and(|(installed, _)| installed == token);
                if !state.latched || !bound || !live || self.disabled {
                    return Err(Refusal::Condition);
                }
                let opened =
                    self.cell
                        .write(word, |word, state| match guard::reopen(word, epoch) {
                            // The latch clears with the open, in one write: no
                            // state has it clear with the word closed, none open
                            // while latched.
                            Ok(epoch) => (
                                LeaseState {
                                    latched: false,
                                    ..state
                                },
                                Ok(Applied::Opened(epoch)),
                            ),
                            Err(error) => (state, Err(refusal(error))),
                        });
                if let Ok(Applied::Opened(reopened)) = opened {
                    self.recovery = None;
                    self.resolution = Some(Resolution {
                        token,
                        recovery_fence: epoch,
                        reopen_fence: reopened,
                    });
                }
                opened
            }
            ManagedCommand::Invalidate { generation } => {
                generation_is(generation)?;
                self.recovery = None;
                self.cell.write(word, |_, state| {
                    (
                        LeaseState {
                            generation: raise(state.generation),
                            ..state
                        },
                        Ok(Applied::Cell),
                    )
                })
            } // A command this driver does not know changes nothing.
            _ => Err(Refusal::Condition),
        }
    }
}

const fn refusal(error: GuardError) -> Refusal {
    match error {
        GuardError::NotClosedAt { .. } | GuardError::NotOpenAt { .. } => Refusal::Stale,
        _ => Refusal::Word,
    }
}

#[cfg(test)]
mod tests;
