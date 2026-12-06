// SPDX-License-Identifier: Apache-2.0

//! What a reader of `uring_send_parks` is told for each outcome of the
//! probe, and when the probe is run once more (karyos#1401).

use super::*;

const INCONCLUSIVE: CapabilityState = CapabilityState::Fallback(Reason::Inconclusive);

/// What `conclude` answers over the runs of `script`, and how many of
/// them it made.
fn concluded(script: &[Parking]) -> (Parking, usize) {
    let mut runs = 0;
    let seen = conclude(|| {
        let next = script.get(runs).copied();
        runs += 1;
        next.unwrap_or(Parking::NoEntry)
    });
    (seen, runs)
}

#[test]
fn a_send_that_parks_is_the_active_capability() {
    assert_eq!(Parking::Parked.state(), CapabilityState::Active);
}

/// The kernel answered, and the answer is that it does not park the
/// send: the report is its errno, as the capability documents.
#[test]
fn a_send_the_kernel_refuses_is_reported_with_its_errno() {
    assert_eq!(
        Parking::Completed { result: -11 }.state(),
        CapabilityState::Fallback(Reason::ProbeFailed { errno: 11 })
    );
}

/// The fourth report of karyos#1401: 64 bytes sent were reported as
/// `ProbeFailed { errno: -64 }`. A send that went out says that the
/// buffer was not full, not that the kernel does not park.
#[test]
fn a_send_that_went_out_is_inconclusive_and_never_a_negated_byte_count() {
    for result in [64, 1, 0] {
        assert_eq!(
            Parking::Completed { result }.state(),
            INCONCLUSIVE,
            "{result}"
        );
    }
    // No errno is the negation of this result.
    assert_eq!(
        Parking::Completed { result: i32::MIN }.state(),
        INCONCLUSIVE
    );
}

/// The three reports of karyos#1401's body, each `ProbeFailed { errno: 0
/// }` before: none of them is an answer of the kernel.
#[test]
fn a_probe_that_could_not_set_its_condition_or_got_no_answer_is_inconclusive() {
    for seen in [Parking::NotFilled, Parking::NoEntry, Parking::NoCompletion] {
        assert_eq!(seen.state(), INCONCLUSIVE, "{seen:?}");
    }
}

/// The other half of karyos#1401's fourth report: a send that ended
/// between the probe's wait and its cancel is not a parked send, whatever
/// its result. Only `-ECANCELED` is the cancel taking a parked send.
#[test]
fn only_a_send_its_cancel_took_is_a_parked_one() {
    assert_eq!(Parking::after_cancel(-125), Parking::Parked);
    for result in [64, 0, -11, -124, -126] {
        assert_eq!(
            Parking::after_cancel(result),
            Parking::Completed { result },
            "{result}"
        );
    }
    assert_eq!(Parking::after_cancel(64).state(), INCONCLUSIVE);
    assert_eq!(
        Parking::after_cancel(-11).state(),
        CapabilityState::Fallback(Reason::ProbeFailed { errno: 11 })
    );
}

/// One run is read from its two looks at the ring, in one place. A
/// completion before the cancel is the send's own, whatever came after
/// it; without one, the completion after the cancel says whether the
/// send was parked; without either the wait was missed, karyos#1401's
/// third report, which was `ProbeFailed { errno: 0 }` and must never
/// read as a parked send.
#[test]
fn a_run_is_read_from_its_two_looks_at_the_ring() {
    assert_eq!(
        Parking::seen(Some(64), None),
        Parking::Completed { result: 64 }
    );
    assert_eq!(
        Parking::seen(Some(-11), Some(-125)),
        Parking::Completed { result: -11 }
    );
    assert_eq!(Parking::seen(None, Some(-125)), Parking::Parked);
    assert_eq!(
        Parking::seen(None, Some(64)),
        Parking::Completed { result: 64 }
    );
    assert_eq!(Parking::seen(None, None), Parking::NoCompletion);
    assert_eq!(Parking::seen(None, None).state(), INCONCLUSIVE);
}

#[test]
fn a_call_that_failed_is_reported_with_its_errno_and_without_one_as_inconclusive() {
    assert_eq!(
        Parking::Failed { errno: 1 }.state(),
        CapabilityState::Fallback(Reason::ProbeFailed { errno: 1 })
    );
    // No errno 0 leaves the probe: it was the report that could not be
    // told from a kernel that does not park.
    assert_eq!(Parking::Failed { errno: 0 }.state(), INCONCLUSIVE);
}

#[test]
fn a_missed_wait_and_a_send_that_went_out_are_tried_once_more() {
    assert_eq!(
        concluded(&[Parking::NoCompletion, Parking::Parked]),
        (Parking::Parked, 2)
    );
    assert_eq!(
        concluded(&[Parking::Completed { result: 64 }, Parking::Parked]),
        (Parking::Parked, 2)
    );
    // A send of no bytes went out too.
    assert_eq!(
        concluded(&[Parking::Completed { result: 0 }, Parking::Parked]),
        (Parking::Parked, 2)
    );
    // Once more, not until it concludes.
    assert_eq!(
        concluded(&[
            Parking::NoCompletion,
            Parking::NoCompletion,
            Parking::Parked
        ]),
        (Parking::NoCompletion, 2)
    );
    assert_eq!(
        concluded(&[
            Parking::Completed { result: 64 },
            Parking::NoCompletion,
            Parking::Parked
        ]),
        (Parking::NoCompletion, 2)
    );
}

/// An answer is not asked for twice, and neither is what a second run
/// cannot change.
#[test]
fn an_answer_and_what_a_second_run_cannot_change_are_not_tried_again() {
    for first in [
        Parking::Parked,
        Parking::Completed { result: -11 },
        Parking::Failed { errno: 1 },
        Parking::Failed { errno: 0 },
        Parking::NotFilled,
        Parking::NoEntry,
    ] {
        assert_eq!(
            concluded(&[first, Parking::Parked]),
            (first, 1),
            "{first:?}"
        );
    }
}

/// The bound of the probe's waits, as the capability's documentation
/// states it: both waits, for each of its runs.
#[test]
fn the_probe_waits_at_most_its_bound() {
    assert_eq!(TRIES, 2);
    assert_eq!(WAIT_BOUND, (PARK_WAIT + CANCEL_WAIT) * TRIES);
    assert_eq!(WAIT_BOUND, Duration::from_millis(240));
}
