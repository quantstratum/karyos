// SPDX-License-Identifier: Apache-2.0

// The run's operator, step by step against a guard table: what it
// proposes, when it proposes it again, and what a kill changes.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_cluster::guards::Profile;

use super::*;

const G: u64 = 9;
const OPERATOR: u64 = 1;

/// A table with its bounds logged, after `entries` from index 2 on.
fn table(entries: &[GuardEntry]) -> GuardTable {
    let bounds = GuardBounds::new(4, 2_000, 200, Profile::Durable).unwrap();
    let mut table = GuardTable::new(bounds);
    let _ = table.apply(GuardEntry::Bounds(bounds), 1, 0).unwrap();
    for (entry, index) in entries.iter().zip(2..) {
        let _ = table.apply(*entry, index, 0).unwrap();
    }
    table
}

const DEFINE: GuardEntry = GuardEntry::Define {
    guard: G,
    policy: DEFINE_POLICY,
};
const RENEW: GuardEntry = GuardEntry::Renew { issued: 0 };

fn close(operation: u64) -> GuardEntry {
    GuardEntry::Close {
        guard: G,
        operation,
        requester: OPERATOR,
        reason: 3,
    }
}

fn reopen(fence: u64, operation: u64) -> GuardEntry {
    GuardEntry::Reopen {
        guard: G,
        fence,
        operation,
        requester: OPERATOR,
        reason: REOPEN_REASON,
    }
}

/// What the operator proposes at `step` reading `table`, every proposal
/// taken, and what became of its kills.
fn step(
    operator: &mut Operator,
    step: u64,
    table: Option<&GuardTable>,
) -> (Vec<GuardEntry>, usize, usize) {
    let mut proposed = Vec::new();
    let table = table.map(Table::of);
    let acted = operator.step(step, table.as_ref(), |entry| {
        proposed.push(entry);
        true
    });
    let killed = acted
        .iter()
        .filter(|acted| matches!(acted, Acted::Killed { .. }))
        .count();
    (proposed, killed, acted.len() - killed)
}

fn proposes(operator: &mut Operator, at: u64, table: Option<&GuardTable>) -> Vec<GuardEntry> {
    step(operator, at, table).0
}

#[test]
fn the_operator_defines_a_guard_then_reopens_it_at_the_fence_the_table_shows() {
    let mut operator = Operator::new(OPERATOR, &[G]);
    // No leader, or bounds not logged yet: nothing.
    assert!(proposes(&mut operator, 1, None).is_empty());
    let bounds = GuardBounds::new(4, 2_000, 200, Profile::Durable).unwrap();
    assert!(proposes(&mut operator, 2, Some(&GuardTable::new(bounds))).is_empty());
    // Not defined: a define, and the same one again only after the wait.
    let empty = table(&[]);
    assert_eq!(proposes(&mut operator, 3, Some(&empty)), vec![DEFINE]);
    assert!(proposes(&mut operator, 4, Some(&empty)).is_empty());
    assert!(proposes(&mut operator, 2 + OPERATOR_RETRY, Some(&empty)).is_empty());
    assert_eq!(
        proposes(&mut operator, 3 + OPERATOR_RETRY, Some(&empty)),
        vec![DEFINE]
    );
    // Defined, no lease yet: a reopen would not apply, so none.
    assert!(proposes(&mut operator, 500, Some(&table(&[DEFINE]))).is_empty());
    // Under an active lease: a reopen at the table's fence, each under a
    // new operation; the same fence again only after the wait.
    let closed = table(&[DEFINE, RENEW]);
    assert_eq!(
        proposes(&mut operator, 501, Some(&closed)),
        vec![reopen(1, REOPEN_OPERATIONS)]
    );
    assert!(proposes(&mut operator, 502, Some(&closed)).is_empty());
    assert_eq!(
        proposes(&mut operator, 501 + OPERATOR_RETRY, Some(&closed)),
        vec![reopen(1, REOPEN_OPERATIONS + 1)]
    );
    // A recovery close moved the fence: a reopen at the new one, at once.
    let moved = table(&[DEFINE, RENEW, close(77)]);
    assert_eq!(
        proposes(&mut operator, 502 + OPERATOR_RETRY, Some(&moved)),
        vec![reopen(2, REOPEN_OPERATIONS + 2)]
    );
    // Open: nothing to do.
    let open = table(&[DEFINE, RENEW, close(77), reopen(2, REOPEN_OPERATIONS + 2)]);
    assert!(open.guard(G).unwrap().open());
    assert!(proposes(&mut operator, 2_000, Some(&open)).is_empty());
}

#[test]
fn an_entry_the_leader_did_not_take_is_proposed_again_on_the_next_step() {
    let mut operator = Operator::new(OPERATOR, &[G]);
    let empty = Table::of(&table(&[]));
    let mut asked = 0;
    for at in 1..=3 {
        let acted = operator.step(at, Some(&empty), |_| {
            asked += 1;
            false
        });
        assert!(acted.is_empty());
    }
    assert_eq!(asked, 3);
}

#[test]
fn a_kill_is_proposed_until_a_server_applies_it_and_the_guard_is_reopened_no_more() {
    let mut operator = Operator::new(OPERATOR, &[G]);
    let open = table(&[DEFINE, RENEW, reopen(1, REOPEN_OPERATIONS)]);
    // What the operator does not take: another guard, a reserved
    // operation or reason.
    assert!(!operator.kill(10, G + 1, 5, 3));
    assert!(!operator.kill(10, G, 0, 3));
    assert!(!operator.kill(10, G, REOPEN_OPERATIONS, 3));
    assert!(!operator.kill(10, G, 5, 0));
    assert!(operator.kill(10, G, 5, 3));
    assert!(!operator.kill(11, G, 6, 3), "killed already");
    // Its close on the leader, recorded once, and again after each wait.
    assert_eq!(step(&mut operator, 10, Some(&open)), (vec![close(5)], 1, 0));
    assert_eq!(step(&mut operator, 11, Some(&open)), (Vec::new(), 0, 0));
    assert_eq!(
        step(&mut operator, 10 + OPERATOR_RETRY, Some(&open)),
        (vec![close(5)], 0, 0)
    );
    // Another close of the guard (a recovery close) is not the kill's.
    let other = table(&[DEFINE, RENEW, reopen(1, REOPEN_OPERATIONS), close(77)]);
    operator.applied(other.guard(G).unwrap());
    assert_eq!(
        step(&mut operator, 10 + 2 * OPERATOR_RETRY, Some(&other)),
        (vec![close(5)], 0, 0)
    );
    // Applied: proposed no more, and never reopened, closed as it is
    // under an active lease.
    let killed = table(&[DEFINE, RENEW, reopen(1, REOPEN_OPERATIONS), close(5)]);
    operator.applied(killed.guard(G).unwrap());
    for at in [11 + 2 * OPERATOR_RETRY, 10 + 9 * OPERATOR_RETRY] {
        assert_eq!(step(&mut operator, at, Some(&killed)), (Vec::new(), 0, 0));
    }
}

#[test]
fn a_kill_no_leader_takes_in_time_is_skipped_and_the_guard_is_kept_open_again() {
    let mut operator = Operator::new(OPERATOR, &[G]);
    let closed = table(&[DEFINE, RENEW]);
    assert!(operator.kill(10, G, 5, 3));
    // While it waits the operator reopens nothing, leader or not: a
    // leader whose table lacks the guard cannot take the close either.
    assert_eq!(step(&mut operator, 11, None), (Vec::new(), 0, 0));
    assert_eq!(
        step(&mut operator, 12, Some(&table(&[]))),
        (Vec::new(), 0, 0)
    );
    assert_eq!(
        step(&mut operator, 9 + LEADER_WAIT, None),
        (Vec::new(), 0, 0)
    );
    assert_eq!(
        step(&mut operator, 10 + LEADER_WAIT, None),
        (Vec::new(), 0, 1)
    );
    // Skipped, the guard is the operator's to keep open again, and a
    // later kill is taken.
    assert_eq!(
        proposes(&mut operator, 11 + LEADER_WAIT, Some(&closed)),
        vec![reopen(1, REOPEN_OPERATIONS)]
    );
    assert!(operator.kill(12 + LEADER_WAIT, G, 6, 3));
}

#[test]
fn guards_the_bounds_cannot_host_are_refused() {
    let bounds = GuardBounds::new(2, 2_000, 200, Profile::Durable).unwrap();
    assert_eq!(Guards::new(vec![1, 2], NoGuards).validate(bounds), Ok(()));
    assert!(
        Guards::new(vec![1, 2, 3], NoGuards)
            .validate(bounds)
            .is_err()
    );
    assert!(Guards::new(vec![0], NoGuards).validate(bounds).is_err());
    // A guard listed twice: the operator would keep the second open
    // after the first's kill.
    let twice = Guards::new(vec![7, 7], NoGuards).validate(bounds);
    assert!(twice.is_err_and(|reason| reason.contains("guard 7 is listed twice")));
    let mut nobody = Guards::new(vec![1], NoGuards);
    nobody.operator = 0;
    assert!(nobody.validate(bounds).is_err());
    let mut short = Guards::new(vec![1], NoGuards);
    short.handoff = 2_000;
    assert!(short.validate(bounds).is_err());
}
