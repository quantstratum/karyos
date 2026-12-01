// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A managed guard over a new word (epoch 1, closed), latched.
fn fresh() -> (AtomicU64, ManagedGuard) {
    (AtomicU64::new(guard::created()), ManagedGuard::new())
}

/// The guard recovered under `token`: a recovery cutoff at `until` from
/// grant 5, then the recovery reopen of epoch 1. Returns the open epoch.
fn recovered(word: &AtomicU64, managed: &mut ManagedGuard, token: u64, until: u64) -> u64 {
    let generation = managed.view(word, 0).generation;
    assert_eq!(
        managed.apply(
            word,
            ManagedCommand::RecoveryCutoff {
                generation,
                token,
                until,
                grant: 5,
            },
            0,
        ),
        Ok(Applied::Cell)
    );
    let epoch = managed.view(word, 0).word;
    match managed.apply(
        word,
        ManagedCommand::RecoveryReopen {
            word: epoch,
            generation,
            token,
        },
        0,
    ) {
        Ok(Applied::Opened(open)) => open,
        other => panic!("{other:?}"),
    }
}

/// karyos#683 (design §4): a managed guard is refused, typed, on a route
/// whose kernel takes the batch after the measured call.
#[test]
fn only_routes_that_bound_the_handoff_carry_a_managed_guard() {
    assert!(HandoffRoute::Sockets.carries_managed().is_ok());
    assert!(HandoffRoute::Uring.carries_managed().is_ok());
    for route in [HandoffRoute::UringSqpoll, HandoffRoute::Xdp] {
        assert!(matches!(
            route.carries_managed(),
            Err(crate::error::DriverError::ManagedRouteUnsupported)
        ));
    }
}

#[test]
fn a_managed_guard_starts_closed_and_latched_without_a_cutoff() {
    let (word, managed) = fresh();
    assert_eq!(
        managed.view(&word, 0),
        ManagedView {
            word: 1,
            latched: true,
            generation: 0,
            loss: 0,
            recovery: None,
            cutoff: None,
            live: false,
        }
    );
    let lease = managed.cell().read(&word).unwrap();
    assert!(!lease.admits(2, 0));
}

/// Design §3: a latch lifts only through a recovery cutoff bound to the
/// loss's token, then a recovery reopen under that token, in one step.
#[test]
fn recovery_needs_its_tokens_cutoff_then_a_reopen_in_one_step() {
    let (word, mut managed) = fresh();
    // Without a recovery cutoff, a recovery reopen is refused.
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryReopen {
                word: 1,
                generation: 0,
                token: 9,
            },
            0,
        ),
        Err(Refusal::Condition)
    );
    // An ordinary reopen of a latched guard is refused.
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::Reopen {
                word: 1,
                generation: 0,
            },
            0,
        ),
        Err(Refusal::Condition)
    );
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryCutoff {
                generation: 0,
                token: 9,
                until: 100,
                grant: 5,
            },
            0,
        ),
        Ok(Applied::Cell)
    );
    // Another token's reopen lifts nothing.
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryReopen {
                word: 1,
                generation: 0,
                token: 8,
            },
            0,
        ),
        Err(Refusal::Condition)
    );
    let view = managed.view(&word, 10);
    assert_eq!(
        (view.latched, view.recovery, view.cutoff),
        (true, Some(9), Some(100))
    );
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryReopen {
                word: 1,
                generation: 0,
                token: 9,
            },
            10,
        ),
        Ok(Applied::Opened(2))
    );
    let lease = managed.cell().read(&word).unwrap();
    assert!(lease.admits(2, 99) && !lease.latched);
    assert_eq!(managed.view(&word, 10).recovery, None);
}

/// The contract: a recovery cutoff needs a later grant under the same
/// token; another token starts over.
#[test]
fn a_recovery_cutoff_is_refreshed_only_from_a_later_grant() {
    let (word, mut managed) = fresh();
    let cutoff = |token, grant| ManagedCommand::RecoveryCutoff {
        generation: 0,
        token,
        until: 50 + grant,
        grant,
    };
    assert_eq!(managed.apply(&word, cutoff(9, 5), 0), Ok(Applied::Cell));
    assert_eq!(
        managed.apply(&word, cutoff(9, 5), 0),
        Err(Refusal::Condition)
    );
    assert_eq!(
        managed.apply(&word, cutoff(9, 4), 0),
        Err(Refusal::Condition)
    );
    assert_eq!(managed.apply(&word, cutoff(9, 6), 0), Ok(Applied::Cell));
    assert_eq!(managed.view(&word, 0).cutoff, Some(56));
    // Its expiry is not a new loss: the word was never open under it.
    assert_eq!(managed.expire(&word, 100), None);
    assert_eq!(managed.view(&word, 100).loss, 0);
    // A fresh token takes any grant.
    assert_eq!(managed.apply(&word, cutoff(10, 1), 100), Ok(Applied::Cell));
}

/// Design §2: detection before extension. Past the cutoff the driver
/// latches first, and the extension is refused; before it, a cutoff only
/// rises.
#[test]
fn an_extension_after_the_cutoff_is_refused_and_one_before_only_raises_it() {
    let (word, mut managed) = fresh();
    let open = recovered(&word, &mut managed, 9, 100);
    let generation = managed.view(&word, 0).generation;
    let extend = |until| ManagedCommand::ExtendCutoff { generation, until };
    assert_eq!(managed.apply(&word, extend(200), 50), Ok(Applied::Cell));
    assert_eq!(managed.apply(&word, extend(150), 60), Ok(Applied::Cell));
    assert_eq!(managed.view(&word, 60).cutoff, Some(200), "never lowered");
    assert_eq!(managed.apply(&word, extend(400), 200), Err(Refusal::Stale));
    let view = managed.view(&word, 200);
    assert!(view.latched && view.loss == 1 && view.generation == generation + 1);
    assert_eq!(view.word, open + 1, "the word closed at the cutoff");
    assert_eq!(managed.latched_at(), Some(200));
}

/// Design §3: the driver's own expiry closes the open word at the cutoff,
/// with nothing from the agent.
#[test]
fn the_cutoff_latches_and_closes_the_word_on_its_own() {
    let (word, mut managed) = fresh();
    let open = recovered(&word, &mut managed, 9, 100);
    assert_eq!(managed.expire(&word, 99), None);
    let latched = managed.expire(&word, 100).unwrap();
    assert_eq!(latched.closed, Some(open + 1));
    assert_eq!(latched.loss, 1);
    let lease = managed.cell().read(&word).unwrap();
    assert!(lease.latched && lease.cutoff.is_none());
    assert!(!lease.admits(open, 50));
    // A second expiry changes nothing.
    assert_eq!(managed.expire(&word, 1000), None);
}

/// Design §1: a command decided on an old epoch or generation is refused
/// `Stale`; `Close` names no generation, and applies while the word is
/// still at its epoch.
#[test]
fn stale_commands_are_refused_and_close_names_only_the_word() {
    let (word, mut managed) = fresh();
    let open = recovered(&word, &mut managed, 9, 100);
    let generation = managed.view(&word, 0).generation;
    assert_eq!(
        managed.apply(&word, ManagedCommand::Invalidate { generation }, 10),
        Ok(Applied::Cell)
    );
    // An extension decided before the Invalidate is stale.
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::ExtendCutoff {
                generation,
                until: 300,
            },
            10,
        ),
        Err(Refusal::Stale)
    );
    // A close of another epoch is stale; the close of this one applies,
    // whatever the generation.
    assert_eq!(
        managed.apply(&word, ManagedCommand::Close { word: open + 2 }, 10),
        Err(Refusal::Stale)
    );
    assert_eq!(
        managed.apply(&word, ManagedCommand::Close { word: open }, 10),
        Ok(Applied::Closed(open + 1))
    );
    assert_eq!(
        managed.apply(&word, ManagedCommand::Close { word: open }, 10),
        Err(Refusal::Stale),
        "a delayed close after the word moved"
    );
    // A reopen decided on the old generation is stale; on the new one it
    // opens, unlatched under a live cutoff.
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::Reopen {
                word: open + 1,
                generation,
            },
            10,
        ),
        Err(Refusal::Stale)
    );
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::Reopen {
                word: open + 1,
                generation: generation + 1,
            },
            10,
        ),
        Ok(Applied::Opened(open + 2))
    );
}

/// Design §1: `Invalidate` raises the generation without latching, and
/// clears the recovery cutoff, so a reopen decided before it is refused.
#[test]
fn an_invalidate_overtaking_a_recovery_reopen_refuses_it() {
    let (word, mut managed) = fresh();
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryCutoff {
                generation: 0,
                token: 9,
                until: 100,
                grant: 5,
            },
            0,
        ),
        Ok(Applied::Cell)
    );
    assert_eq!(
        managed.apply(&word, ManagedCommand::Invalidate { generation: 0 }, 1),
        Ok(Applied::Cell)
    );
    let view = managed.view(&word, 1);
    assert_eq!(
        (view.latched, view.generation, view.recovery),
        (true, 1, None)
    );
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryReopen {
                word: 1,
                generation: 0,
                token: 9,
            },
            2,
        ),
        Err(Refusal::Stale)
    );
    // A refused Invalidate (the generation moved) still answers.
    assert_eq!(
        managed.apply(&word, ManagedCommand::Invalidate { generation: 0 }, 3),
        Err(Refusal::Stale)
    );
}

/// Design §6: an agent's attach (or any loss) latches an open guard, and
/// a command the previous agent left in flight is refused.
#[test]
fn a_latch_refuses_the_previous_agents_commands_and_needs_a_new_token() {
    let (word, mut managed) = fresh();
    let open = recovered(&word, &mut managed, 9, 1000);
    let generation = managed.view(&word, 0).generation;
    let latched = managed.latch(&word, 5);
    assert_eq!(latched.closed, Some(open + 1));
    assert_eq!(latched.generation, generation + 1);
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::ExtendCutoff {
                generation,
                until: 2000,
            },
            6,
        ),
        Err(Refusal::Stale)
    );
    // The old token's recovery cutoff is gone with the latch.
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryReopen {
                word: open + 1,
                generation: generation + 1,
                token: 9,
            },
            6,
        ),
        Err(Refusal::Condition)
    );
    // A latch over a closed word closes nothing.
    assert_eq!(managed.latch(&word, 7).closed, None);
    assert_eq!(managed.view(&word, 7).loss, 2);
}

/// A corrupt word is never opened: every command that moves the word is
/// refused, and a latch leaves it as it is.
#[test]
fn a_corrupt_word_opens_nothing() {
    let (word, mut managed) = fresh();
    word.store(0, karyos_sys::sync::Ordering::Release);
    assert_eq!(
        managed.apply(
            &word,
            ManagedCommand::RecoveryCutoff {
                generation: 0,
                token: 9,
                until: 100,
                grant: 5,
            },
            0,
        ),
        Err(Refusal::Word)
    );
    assert_eq!(managed.latch(&word, 1).closed, None);
    assert!(
        managed
            .cell()
            .read(&word)
            .is_some_and(|lease| !lease.admits(2, 0))
    );
}

const RULES: BreachRules = BreachRules {
    limit: 3,
    window: 100,
    slack: 10,
};

/// Notes a breach with `t1` in the guard's cell.
fn note(managed: &ManagedGuard, t1: u64) {
    managed
        .cell()
        .report_breach(karyos_sys::guard_lease::Breach {
            t0: t1.saturating_sub(1),
            t1,
            cutoff: u64::MAX,
        });
}

/// karyos#683 (design §4, stage 2c): each breach is placed by its own
/// `t1`, so breaches recorded in any order count with their neighbours in
/// time, and `N` within one `W` disables; ones a window apart do not.
#[test]
fn breaches_are_counted_by_their_own_t1_in_a_sliding_window() {
    let (_, mut managed) = fresh();
    // The second is recorded after the first, its t1 earlier.
    for (t1, now) in [(1_000, 1_005), (996, 1_006)] {
        note(&managed, t1);
        let recorded = managed.record_breaches(now, RULES, false);
        assert_eq!(
            recorded,
            Recorded {
                new: true,
                disable: false
            },
            "{t1}"
        );
    }
    assert_eq!(managed.window_count(RULES.window), 2);
    // One a window after the earliest: still two in any window.
    note(&managed, 1_096);
    assert!(!managed.record_breaches(1_100, RULES, false).disable);
    assert_eq!(managed.window_count(RULES.window), 2);
    // A third within 100 of the other two: disabled.
    note(&managed, 1_095);
    assert!(managed.record_breaches(1_101, RULES, false).disable);
    assert_eq!(managed.window_count(RULES.window), 3);
    // No new breach: nothing new, the count still disables.
    assert_eq!(
        managed.record_breaches(1_096, RULES, false),
        Recorded {
            new: false,
            disable: true
        }
    );
}

/// karyos#683 (design §4, fail closed): a breach recorded more than `θ`
/// after its `t1`, or by a pass that overran `θ`, disables at once; one
/// whose `t1` is unreadable or ahead of the driver's clock is placed at the
/// driver's clock.
#[test]
fn a_late_record_or_an_overrunning_pass_disables_at_once() {
    let (_, mut managed) = fresh();
    note(&managed, 100);
    assert_eq!(
        managed.record_breaches(111, RULES, false),
        Recorded {
            new: true,
            disable: true
        },
        "recorded 11 after t1, θ is 10"
    );
    let (_, mut managed) = fresh();
    note(&managed, 100);
    assert!(managed.record_breaches(105, RULES, true).disable);
    let (_, mut managed) = fresh();
    managed
        .cell()
        .report_breach(karyos_sys::guard_lease::Breach {
            t0: u64::MAX,
            t1: u64::MAX,
            cutoff: 0,
        });
    assert!(!managed.record_breaches(500, RULES, false).disable);
    note(&managed, 900);
    assert!(!managed.record_breaches(600, RULES, false).disable);
    assert_eq!(managed.history(), [500, 600]);
}

/// karyos#683 (design §4): a breach is retained `W + θ` from its `t1`,
/// recorded before retention drops anything, and a clock fault places the
/// retained ones at the clock read after it.
#[test]
fn a_breach_is_retained_window_plus_slack_from_its_t1() {
    let (_, mut managed) = fresh();
    note(&managed, 1_000);
    let _ = managed.record_breaches(1_005, RULES, false);
    let _ = managed.record_breaches(1_109, RULES, false);
    assert_eq!(managed.history(), [1_000], "kept until 1_110");
    let _ = managed.record_breaches(1_110, RULES, false);
    assert!(managed.history().is_empty());
    note(&managed, 2_000);
    let _ = managed.record_breaches(2_005, RULES, false);
    managed.rebase_history(50);
    assert_eq!(managed.history(), [50]);
}

/// karyos#683 (design §7): a local close keeps its senders pending until
/// each acknowledges it; a later close merges, keeping the earlier start;
/// a deregistered sender stays pending; a recovery does not clear it; the
/// loss report carries each interval and the resolution.
#[test]
fn an_outstanding_close_survives_recovery_and_deregistration() {
    let (word, mut managed) = fresh();
    managed.open_outstanding(3, 100, &[1, 2]);
    managed.open_outstanding(5, 200, &[2, 3]);
    let pending: Vec<_> = managed
        .outstanding()
        .iter()
        .map(|pending| (pending.sender, pending.epoch, pending.since))
        .collect();
    assert_eq!(pending, [(1, 3, 100), (2, 5, 100), (3, 5, 200)]);
    managed.deregistered(3);
    let _ = recovered(&word, &mut managed, 9, 1_000);
    // Sender 1 acknowledged; 2 did not; 3 is gone and stays pending.
    managed.resolve_outstanding(|sender, _| sender != 2);
    let report = managed.report(2, 250, Overruns::default());
    let left: Vec<_> = report
        .pending
        .iter()
        .map(|pending| {
            (
                pending.pending.sender,
                pending.pending.deregistered,
                pending.interval,
            )
        })
        .collect();
    assert_eq!(left, [(2, false, 150), (3, true, 50)]);
    assert_eq!(
        report.resolution,
        Some(Resolution {
            token: 9,
            recovery_fence: 1,
            reopen_fence: 2,
        })
    );
    assert_eq!(report.token, Some(9));
}

/// #1322 review: two breaches noted between two records leave the first
/// one's `t1` unknown, so the route is disabled at once (fail closed).
#[test]
fn two_breaches_read_together_disable_at_once() {
    let (_, mut managed) = fresh();
    note(&managed, 1_000);
    note(&managed, 1_001);
    assert_eq!(
        managed.record_breaches(1_005, RULES, false),
        Recorded {
            new: true,
            disable: true
        }
    );
}

/// #1322 review: pending senders past [`PENDING_KEPT`] are counted and
/// reported, never silently lost.
#[test]
fn pending_senders_past_the_bound_are_counted() {
    let (_, mut managed) = fresh();
    let senders: Vec<u64> = (1..=u64::try_from(PENDING_KEPT).unwrap() + 2).collect();
    managed.open_outstanding(3, 0, &senders);
    assert_eq!(managed.outstanding().len(), PENDING_KEPT);
    assert_eq!(managed.pending_dropped(), 2);
    assert_eq!(managed.report(3, 0, Overruns::default()).pending_dropped, 2);
}
