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

use std::sync::Arc;

use karyos_sys::guard::{self, GuardError};
use karyos_sys::guard_lease::{LeaseCell, LeaseState};
use karyos_sys::sync::AtomicU64;

pub use karyos_protocol::cnc::{ManagedCommand, ManagedView};

/// A route's kind of handoff to the kernel (design §4, "Which routes can
/// carry a managed guard").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffRoute {
    /// UDP sockets (\`sendmmsg\`): the kernel takes the batch in the call.
    Sockets,
    /// io_uring without SQPOLL, \`t1\` read after \`io_uring_enter\`.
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
    /// [\`crate::error::DriverError::ManagedRouteUnsupported\`] for io_uring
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
    /// The host times the driver read late exposures at, within the
    /// window, at most the limit.
    breach_times: std::collections::VecDeque<u64>,
    /// The late exposures read, newest last, at most [`LATE_KEPT`].
    late: std::collections::VecDeque<karyos_sys::guard_lease::Breach>,
    /// Disabled after too many late exposures in the window (design §4):
    /// its reopens are refused until the driver is reconfigured.
    disabled: bool,
}

/// The late exposures a managed guard keeps for its report.
pub const LATE_KEPT: usize = 16;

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
            breach_times: std::collections::VecDeque::new(),
            late: std::collections::VecDeque::with_capacity(LATE_KEPT),
            disabled: false,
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

    /// Reads the late exposures its senders reported since the last read
    /// (design §4), at host time `now`: `true` when there is one, for the
    /// driver to latch. Each counts toward `limit` within `window`; at
    /// the limit the guard is disabled for good.
    pub fn take_breaches(&mut self, now: u64, (limit, window): (u32, u64)) -> bool {
        let (count, last) = self.cell.breaches();
        let new = count.saturating_sub(self.breaches_seen);
        if new == 0 {
            return false;
        }
        self.breaches_seen = count;
        if self.late.len() >= LATE_KEPT {
            let _ = self.late.pop_front();
        }
        self.late.push_back(last);
        let since = now.saturating_sub(window);
        self.breach_times.retain(|at| *at > since);
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        for _ in 0..new.min(u64::try_from(limit).unwrap_or(u64::MAX)) {
            self.breach_times.push_back(now);
        }
        if self.breach_times.len() >= limit {
            self.disabled = true;
        }
        true
    }

    /// Whether too many late exposures disabled it.
    #[must_use]
    pub const fn disabled(&self) -> bool {
        self.disabled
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
                if opened.is_ok() {
                    self.recovery = None;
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
