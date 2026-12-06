// SPDX-License-Identifier: Apache-2.0

//! What one run of the send parking probe saw, and what a reader of the
//! capability is told (design 4.1, `uring_send_parks`; karyos#1401). The
//! probe is in `ring`; nothing here makes a system call, so these rules
//! are tested on every platform.
//!
//! The probe asks one question: does a `SENDMSG` on a full socket buffer
//! park. Two outcomes answer it: the send parked, or the kernel completed
//! it with an error. Every other outcome is a probe that did not
//! conclude, and is reported as [`Reason::Inconclusive`], never as an
//! errno: an errno of 0, or the negated count of the bytes a send that
//! went out carried, read as a kernel that does not park sends.
//!
//! Two of the outcomes that do not conclude can differ on a second run,
//! so the probe is run once more for them, on a pair and a ring of its
//! own: a send that went out (the buffer was not full when it was
//! submitted), and a cancelled send whose completion did not come within
//! its wait (a stalled host). The other two cannot: a fill that does not
//! end within its bound and a ring of four entries that takes none.

use std::time::Duration;

use crate::backend::{CapabilityState, Reason};

/// How long the probe waits for a completion before it takes the send
/// as parked and cancels it.
pub(crate) const PARK_WAIT: Duration = Duration::from_millis(20);

/// How long the probe waits for the completion of the send it
/// cancelled.
pub(crate) const CANCEL_WAIT: Duration = Duration::from_millis(100);

/// Runs of the probe at most: the first, and one more where a second
/// run may conclude.
pub(crate) const TRIES: u32 = 2;

/// The longest the probe waits in all, on the control path of an open:
/// both waits, [`TRIES`] times. 240 ms.
pub(crate) const WAIT_BOUND: Duration = PARK_WAIT.saturating_add(CANCEL_WAIT).saturating_mul(TRIES);

/// `-ECANCELED`: the result of a send that was parked when its cancel
/// took it.
const CANCELED: i32 = -125;

/// What one run of the probe saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parking {
    /// No completion within [`PARK_WAIT`], and `-ECANCELED` after the
    /// cancel: the send parked.
    Parked,
    /// The send completed with `result`, before the cancel or after it:
    /// a negated errno where the kernel refused it, the bytes sent where
    /// it went out.
    Completed {
        /// The completion's result.
        result: i32,
    },
    /// A system call of the probe failed.
    Failed {
        /// Raw OS error number; 0 where the failure carried none.
        errno: i32,
    },
    /// The probe's datagrams did not fill its sender's buffer.
    NotFilled,
    /// The probe's own ring took no entry.
    NoEntry,
    /// No completion of the cancelled send within [`CANCEL_WAIT`].
    NoCompletion,
}

impl Parking {
    /// What one run saw, from its two looks at the ring: `before` is the
    /// result of the send's completion within [`PARK_WAIT`], before any
    /// cancel, and `after` that of its completion within [`CANCEL_WAIT`]
    /// of the cancel, which is looked for only where there was none
    /// before.
    pub(crate) const fn seen(before: Option<i32>, after: Option<i32>) -> Self {
        match (before, after) {
            // Completed without a cancel: it did not park.
            (Some(result), _) => Self::Completed { result },
            (None, Some(result)) => Self::after_cancel(result),
            (None, None) => Self::NoCompletion,
        }
    }

    /// What the completion of the send says once the probe has cancelled
    /// it: a parked send where the cancel took it, and otherwise the
    /// send's own completion, which came between the probe's wait and its
    /// cancel.
    const fn after_cancel(result: i32) -> Self {
        if result == CANCELED {
            Self::Parked
        } else {
            Self::Completed { result }
        }
    }

    /// The state of the capability for this outcome.
    pub(crate) const fn state(self) -> CapabilityState {
        match self {
            Self::Parked => CapabilityState::Active,
            Self::Failed { errno } if errno > 0 => {
                CapabilityState::Fallback(Reason::ProbeFailed { errno })
            }
            Self::Completed { result } => match result.checked_neg() {
                Some(errno) if errno > 0 => {
                    CapabilityState::Fallback(Reason::ProbeFailed { errno })
                }
                // The send went out, or its result is no errno.
                _ => CapabilityState::Fallback(Reason::Inconclusive),
            },
            Self::Failed { .. } | Self::NotFilled | Self::NoEntry | Self::NoCompletion => {
                CapabilityState::Fallback(Reason::Inconclusive)
            }
        }
    }

    /// Whether a second run may conclude where this one did not.
    pub(crate) const fn tried_again(self) -> bool {
        match self {
            Self::NoCompletion => true,
            Self::Completed { result } => result >= 0,
            Self::Parked | Self::Failed { .. } | Self::NotFilled | Self::NoEntry => false,
        }
    }
}

/// Runs `probe` until it concludes or cannot on another run, [`TRIES`]
/// times at most, and answers what its last run saw.
pub(crate) fn conclude(mut probe: impl FnMut() -> Parking) -> Parking {
    let mut seen = probe();
    for _ in 1..TRIES {
        if !seen.tried_again() {
            break;
        }
        seen = probe();
    }
    seen
}

#[cfg(test)]
mod tests;
