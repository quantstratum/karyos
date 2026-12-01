// SPDX-License-Identifier: Apache-2.0

//! The delivery loop's rules (quantstratum-docs:
//! karyos/design/replicated-guards-delivery.md §§1, 3), with a port and a
//! proposer that record what they are asked.

use super::*;
use crate::guard_follower::{FollowerConfig, recovery_token};
use crate::guards::{GuardBounds, Profile};

const G: u64 = 9;
const REQUESTER: u64 = 77;
const TIMEOUT: u64 = 10;

#[derive(Debug, Default)]
struct Port {
    attached: usize,
    next: u64,
    sent: Vec<(u64, u64, Option<ManagedCommand>)>,
    inbox: Vec<Response>,
    fail: bool,
}

impl ManagedPort for Port {
    type Error = ();

    fn attach(&mut self) -> Result<(), ()> {
        self.attached += 1;
        Ok(())
    }

    fn send(
        &mut self,
        guard: u64,
        _id: CommandId,
        command: Option<ManagedCommand>,
    ) -> Result<u64, ()> {
        if self.fail {
            return Err(());
        }
        self.next += 1;
        self.sent.push((self.next, guard, command));
        Ok(self.next)
    }

    fn poll(&mut self) -> Vec<Response> {
        std::mem::take(&mut self.inbox)
    }
}

#[derive(Debug, Default)]
struct Cluster {
    proposed: Vec<GuardEntry>,
    fail: bool,
}

impl Proposer for Cluster {
    type Error = ();

    fn propose(&mut self, entry: GuardEntry) -> Result<(), ()> {
        if self.fail {
            return Err(());
        }
        self.proposed.push(entry);
        Ok(())
    }
}

/// A started driver's guard: closed, latched, no cutoff.
fn latched() -> DriverGuard {
    DriverGuard::new(1, true, 1, 1, None, None, false)
}

/// An unlatched, closed guard under a live cutoff.
fn closed_live(word: u64, generation: u64) -> DriverGuard {
    DriverGuard::new(word, false, generation, 1, None, Some(100), true)
}

fn table() -> (GuardTable, u64) {
    let bounds = GuardBounds::new(4, 100, 25, Profile::Durable).unwrap();
    let mut t = GuardTable::new(bounds);
    t.apply(GuardEntry::Bounds(bounds), 1, 0).unwrap();
    t.apply(
        GuardEntry::Define {
            guard: G,
            policy: 1,
        },
        2,
        0,
    )
    .unwrap();
    (t, 2)
}

fn delivery() -> GuardDelivery<Port, Cluster> {
    let config = FollowerConfig::new(REQUESTER, 5, 2, 2, 2);
    let follower = GuardFollower::new(config, &[G], 100, 25).unwrap();
    let mut d = GuardDelivery::new(follower, Port::default(), Cluster::default(), &[G], TIMEOUT);
    let (t, index) = table();
    d.install(index, t);
    d
}

#[test]
fn attach_reads_every_guard_first() {
    let mut d = delivery();
    d.attach().unwrap();
    assert_eq!(d.port().attached, 1);
    assert_eq!(d.port().sent, vec![(1, G, None)]);
}

#[test]
fn a_latched_guard_proposes_its_recovery_close_once_then_retries_on_failure_and_timeout() {
    let mut d = delivery();
    d.port_mut()
        .inbox
        .push(Response::new(99, G, Outcome::Read, latched()));
    let token = recovery_token(5, 1).unwrap();
    let close = GuardEntry::Close {
        guard: G,
        operation: token,
        requester: REQUESTER,
        reason: DRIVER_LOSS_REASON,
    };
    d.proposer_mut().fail = true;
    let s = d.step(0);
    assert_eq!(s.failures, 1);
    assert!(s.proposed.is_empty());
    d.proposer_mut().fail = false;
    assert_eq!(
        d.step(1).proposed,
        vec![close],
        "a failed proposal is retried"
    );
    assert!(
        d.step(2).proposed.is_empty(),
        "not again before the timeout"
    );
    assert_eq!(
        d.step(1 + TIMEOUT).proposed,
        vec![close],
        "retried after it"
    );
}

#[test]
fn only_the_answer_to_its_own_correlation_ends_a_command_and_a_timeout_invalidates() {
    let mut d = delivery();
    // Unlatched and closed under a live cutoff, but the image is closed:
    // nothing to send. Make the image open with provenance by a reopen.
    let (mut t, _) = table();
    t.apply(GuardEntry::Renew { issued: 0 }, 3, 0).unwrap();
    for &e in t.effects() {
        d.effect(e);
    }
    t.apply(
        GuardEntry::Reopen {
            guard: G,
            fence: 1,
            operation: 1,
            requester: 1,
            reason: 1,
        },
        4,
        0,
    )
    .unwrap();
    for &e in t.effects() {
        d.effect(e);
    }
    d.port_mut()
        .inbox
        .push(Response::new(99, G, Outcome::Read, closed_live(1, 1)));
    let s = d.step(0);
    let [sent] = s.sent[..] else {
        panic!("{s:?}");
    };
    assert!(matches!(sent.command, ManagedCommand::Reopen { .. }));
    let correlation = d.port().sent.last().unwrap().0;
    // Another correlation's answer ends nothing.
    d.port_mut().inbox.push(Response::new(
        correlation + 7,
        G,
        Outcome::Refused,
        closed_live(1, 1),
    ));
    assert!(d.step(1).sent.is_empty());
    // The timeout: an `Invalidate`.
    let s = d.step(TIMEOUT);
    assert_eq!(s.timed_out, vec![sent.id]);
    assert!(matches!(
        s.sent[..],
        [Sent {
            command: ManagedCommand::Invalidate { .. },
            ..
        }]
    ));
}

#[test]
fn a_send_that_fails_is_invalidated_like_a_lost_command() {
    let mut d = delivery();
    d.port_mut().inbox.push(Response::new(
        99,
        G,
        Outcome::Read,
        DriverGuard::new(2, false, 1, 1, None, Some(100), true),
    ));
    // The word is open, the image closed: a close, whose send fails.
    d.port_mut().fail = true;
    let s = d.step(0);
    assert_eq!(s.failures, 1);
    d.port_mut().fail = false;
    let s = d.step(1);
    assert!(
        matches!(
            s.sent[..],
            [Sent {
                command: ManagedCommand::Invalidate { .. },
                ..
            }]
        ),
        "{s:?}"
    );
}

#[test]
fn an_operator_close_with_a_reserved_reason_or_a_token_operation_is_refused() {
    let ok = GuardEntry::Close {
        guard: G,
        operation: 5,
        requester: 1,
        reason: 1,
    };
    assert_eq!(check_operator_close(&ok), Ok(()));
    let reason = GuardEntry::Close {
        guard: G,
        operation: 5,
        requester: 1,
        reason: DRIVER_LOSS_REASON,
    };
    assert_eq!(
        check_operator_close(&reason),
        Err(OperatorRefusal::ReservedReason)
    );
    let token = GuardEntry::Reopen {
        guard: G,
        fence: 1,
        operation: TOKEN_BIT | 3,
        requester: 1,
        reason: 2,
    };
    assert_eq!(
        check_operator_close(&token),
        Err(OperatorRefusal::ReservedOperation)
    );
    assert_eq!(
        check_operator_close(&GuardEntry::Renew { issued: 1 }),
        Ok(())
    );
}

/// An attach times out every command still pending: its answer may never
/// come, so the follower invalidates it rather than wait for good
/// (#1321 review).
#[test]
fn an_attach_times_out_every_pending_command() {
    let mut d = delivery();
    let (mut t, _) = table();
    t.apply(GuardEntry::Renew { issued: 0 }, 3, 0).unwrap();
    for &e in t.effects() {
        d.effect(e);
    }
    t.apply(
        GuardEntry::Reopen {
            guard: G,
            fence: 1,
            operation: 1,
            requester: 1,
            reason: 1,
        },
        4,
        0,
    )
    .unwrap();
    for &e in t.effects() {
        d.effect(e);
    }
    d.port_mut()
        .inbox
        .push(Response::new(99, G, Outcome::Read, closed_live(1, 1)));
    let s = d.step(0);
    let [reopen] = s.sent[..] else {
        panic!("{s:?}");
    };
    // A new attach, the reopen unanswered: the follower invalidates it.
    d.attach().unwrap();
    let s = d.step(1);
    assert!(
        matches!(
            s.sent[..],
            [Sent {
                command: ManagedCommand::Invalidate { .. },
                ..
            }]
        ),
        "{s:?} after {reopen:?}"
    );
}

/// An initial read whose answer is lost is sent again after the timeout,
/// so no guard stays unread (#1321 review).
#[test]
fn a_lost_read_is_sent_again() {
    let mut d = delivery();
    d.attach().unwrap();
    assert_eq!(d.port().sent, vec![(1, G, None)]);
    let _ = d.step(0);
    let _ = d.step(TIMEOUT - 1);
    assert_eq!(d.port().sent.len(), 1, "not before the timeout");
    let _ = d.step(TIMEOUT);
    assert_eq!(d.port().sent, vec![(1, G, None), (2, G, None)]);
    // Its answer ends the read: nothing is sent again.
    d.port_mut()
        .inbox
        .push(Response::new(2, G, Outcome::Read, latched()));
    let _ = d.step(TIMEOUT + 1);
    let _ = d.step(3 * TIMEOUT);
    assert!(
        d.port().sent.iter().filter(|(_, _, c)| c.is_none()).count() == 2,
        "{:?}",
        d.port().sent
    );
}

/// A read that could not be sent again is retried on the next step, not
/// after another full timeout (#1321 review).
#[test]
fn a_read_that_fails_to_send_is_retried_on_the_next_step() {
    let mut d = delivery();
    d.attach().unwrap();
    let _ = d.step(0);
    d.port_mut().fail = true;
    let s = d.step(TIMEOUT);
    assert_eq!(s.failures, 1);
    d.port_mut().fail = false;
    let _ = d.step(TIMEOUT + 1);
    assert_eq!(d.port().sent, vec![(1, G, None), (2, G, None)]);
}
