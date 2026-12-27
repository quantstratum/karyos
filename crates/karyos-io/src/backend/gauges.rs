// SPDX-License-Identifier: Apache-2.0

//! The numbers by which the driver's capability gauges name the values of a
//! [`CapabilitySnapshot`](super::driver::CapabilitySnapshot).
//!
//! They are for the driver and the tools that read its gauges. They are no part
//! of the backend contract, and a backend calls nothing here. They stand in this
//! crate because the enums are `#[non_exhaustive]` outside it: here a value
//! without a number does not build. A number is never used again for another
//! value.

use super::driver::{CopyMode, Platform, QueueAssignment};
use super::{CapabilityState, Reason};

/// The number of a platform.
#[must_use]
pub const fn platform(platform: Platform) -> u64 {
    match platform {
        Platform::Linux => 1,
        Platform::MacOs => 2,
    }
}

/// The number of a copy mode.
#[must_use]
pub const fn copy_mode(mode: CopyMode) -> u64 {
    match mode {
        CopyMode::Staged => 1,
    }
}

/// The number of a way to assign queues.
#[must_use]
pub const fn queue_assignment(assignment: QueueAssignment) -> u64 {
    match assignment {
        QueueAssignment::KernelSelected => 1,
        QueueAssignment::BackendAssigned => 2,
    }
}

/// The number of a state, and its reason when it has one.
#[must_use]
pub const fn state(state: CapabilityState) -> (u8, Option<Reason>) {
    match state {
        CapabilityState::NotRequested => (0, None),
        CapabilityState::Active => (1, None),
        CapabilityState::Fallback(reason) => (2, Some(reason)),
        CapabilityState::Unavailable(reason) => (3, Some(reason)),
    }
}

/// The number of a reason, never 0, and its detail: the OS error number, or the
/// effective value below the request, or 0.
#[must_use]
pub const fn reason(reason: Reason) -> (u8, u32) {
    match reason {
        Reason::NotBuilt => (1, 0),
        Reason::Platform => (2, 0),
        Reason::LibraryApi => (3, 0),
        Reason::Unsupported { errno } => (4, errno.unsigned_abs()),
        Reason::Denied { errno } => (5, errno.unsigned_abs()),
        Reason::ProbeFailed { errno } => (6, errno.unsigned_abs()),
        Reason::BelowRequest { effective } => (7, effective),
        Reason::Unverified => (8, 0),
        Reason::Inconclusive => (9, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers are what tools of other builds read: they do not move.
    #[test]
    fn each_value_keeps_its_number() {
        assert_eq!(platform(Platform::Linux), 1);
        assert_eq!(platform(Platform::MacOs), 2);
        assert_eq!(copy_mode(CopyMode::Staged), 1);
        assert_eq!(queue_assignment(QueueAssignment::KernelSelected), 1);
        assert_eq!(queue_assignment(QueueAssignment::BackendAssigned), 2);
        let why = Reason::Platform;
        assert_eq!(state(CapabilityState::NotRequested), (0, None));
        assert_eq!(state(CapabilityState::Active), (1, None));
        assert_eq!(state(CapabilityState::Fallback(why)), (2, Some(why)));
        assert_eq!(state(CapabilityState::Unavailable(why)), (3, Some(why)));
        for (value, number) in [
            (Reason::NotBuilt, (1, 0)),
            (Reason::Platform, (2, 0)),
            (Reason::LibraryApi, (3, 0)),
            (Reason::Unsupported { errno: 38 }, (4, 38)),
            (Reason::Denied { errno: 1 }, (5, 1)),
            (Reason::ProbeFailed { errno: 95 }, (6, 95)),
            (Reason::BelowRequest { effective: 4096 }, (7, 4096)),
            (Reason::Unverified, (8, 0)),
            (Reason::Inconclusive, (9, 0)),
        ] {
            assert_eq!(reason(value), number, "{value:?}");
        }
    }
}
