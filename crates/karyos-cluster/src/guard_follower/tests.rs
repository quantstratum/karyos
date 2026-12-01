// SPDX-License-Identifier: Apache-2.0

//! The follower's rules (quantstratum-docs:
//! karyos/design/replicated-guards-delivery.md §§1-6, §9), against the
//! real table and a driver that applies managed commands as §1 states.

use super::*;
use crate::guards::{GuardBounds, Profile};

const G: u64 = 9;
const H: u64 = 10;
const REQUESTER: u64 = 77;
const LIFETIME: u64 = 100;
const RENEW: u64 = 25;
/// δ + θ + σ.
const MARGIN: u64 = 6;

fn config() -> FollowerConfig {
    FollowerConfig::new(REQUESTER, 5, 2, 2, 2)
}

/// The Cluster's log: the table, its index and log time.
struct Log {
    table: GuardTable,
    index: u64,
    time: u64,
}

impl Log {
    fn new(guards: &[u64]) -> Self {
        let bounds = GuardBounds::new(4, LIFETIME, RENEW, Profile::Durable).unwrap();
        let mut log = Self {
            table: GuardTable::new(bounds),
            index: 0,
            time: 0,
        };
        log.apply(GuardEntry::Bounds(bounds), None);
        for &guard in guards {
            log.apply(GuardEntry::Define { guard, policy: 1 }, None);
        }
        log
    }

    /// Applies `entry` at the current time; its effects go to `follower`.
    fn apply(&mut self, entry: GuardEntry, follower: Option<&mut GuardFollower>) {
        self.index += 1;
        self.table.apply(entry, self.index, self.time).unwrap();
        if let Some(f) = follower {
            for &e in self.table.effects() {
                f.effect(e);
            }
        }
    }

    fn fence(&self, guard: u64) -> u64 {
        self.table.guard(guard).unwrap().fence
    }
}

/// A driver's managed guard, applying commands as design §1 states.
#[derive(Debug, Clone, Copy)]
struct Driver {
    word: u64,
    latched: bool,
    generation: u64,
    loss: u64,
    cutoff: Option<u64>,
    recovery: Option<(u64, u64)>,
    clock: u64,
}

impl Driver {
    /// A started driver: closed and latched, with no cutoff (§6).
    fn new() -> Self {
        Self {
            word: 1,
            latched: true,
            generation: 1,
            loss: 1,
            cutoff: None,
            recovery: None,
            clock: 0,
        }
    }

    fn live(&self) -> bool {
        self.cutoff.is_some_and(|c| self.clock < c)
    }

    fn open(&self) -> bool {
        self.word.is_multiple_of(2)
    }

    fn view(&self) -> DriverGuard {
        DriverGuard::new(
            self.word,
            self.latched,
            self.generation,
            self.loss,
            self.recovery.map(|(token, _)| token),
            self.cutoff,
            self.live(),
        )
    }

    fn latch(&mut self) {
        self.latched = true;
        self.generation += 1;
        self.loss += 1;
        self.recovery = None;
        if self.open() {
            self.word += 1;
        }
    }

    fn apply(&mut self, command: ManagedCommand) -> Answer {
        let ok = match command {
            ManagedCommand::Close { word } => {
                let ok = self.word == word && self.open();
                if ok {
                    self.word += 1;
                }
                ok
            }
            ManagedCommand::ExtendCutoff { generation, until } => {
                if !self.latched && self.cutoff.is_some() && !self.live() {
                    self.latch();
                }
                let ok = generation == self.generation && !self.latched;
                if ok {
                    self.cutoff = Some(self.cutoff.map_or(until, |c| c.max(until)));
                }
                ok
            }
            ManagedCommand::RecoveryCutoff {
                generation,
                token,
                until,
                grant,
            } => {
                let ok = generation == self.generation
                    && self.latched
                    && !self.recovery.is_some_and(|(t, g)| t == token && g >= grant);
                if ok {
                    self.cutoff = Some(until);
                    self.recovery = Some((token, grant));
                }
                ok
            }
            ManagedCommand::Reopen { word, generation } => {
                let ok = self.word == word
                    && !self.open()
                    && generation == self.generation
                    && !self.latched
                    && self.live();
                if ok {
                    self.word += 1;
                }
                ok
            }
            ManagedCommand::RecoveryReopen {
                word,
                generation,
                token,
            } => {
                let ok = self.word == word
                    && !self.open()
                    && generation == self.generation
                    && self.latched
                    && self.recovery.is_some_and(|(t, _)| t == token)
                    && self.live();
                if ok {
                    self.latched = false;
                    self.word += 1;
                }
                ok
            }
            ManagedCommand::Invalidate { generation } => {
                let ok = generation == self.generation;
                if ok {
                    self.generation += 1;
                    self.recovery = None;
                }
                ok
            }
        };
        if ok { Answer::Applied } else { Answer::Refused }
    }
}

/// One follower, one log, one driver per guard.
struct Rig {
    f: GuardFollower,
    log: Log,
    drivers: Vec<(u64, Driver)>,
    proposed: Vec<GuardEntry>,
}

impl Rig {
    fn new(guards: &[u64]) -> Self {
        let mut f = GuardFollower::new(config(), guards, LIFETIME, RENEW).unwrap();
        let log = Log::new(guards);
        for &e in log.table.effects() {
            f.effect(e);
        }
        // The defines' effects: the table holds each guard closed.
        let mut rig = Self {
            f,
            log,
            drivers: guards.iter().map(|&g| (g, Driver::new())).collect(),
            proposed: Vec::new(),
        };
        let table = rig.log.table.clone();
        rig.f.install(rig.log.index, table);
        rig.observe();
        rig
    }

    fn driver(&mut self, guard: u64) -> &mut Driver {
        &mut self
            .drivers
            .iter_mut()
            .find(|(g, _)| *g == guard)
            .unwrap()
            .1
    }

    fn observe(&mut self) {
        for &(g, d) in &self.drivers {
            self.f.observe(g, d.view());
        }
    }

    fn entry(&mut self, entry: GuardEntry) {
        self.log.apply(entry, Some(&mut self.f));
    }

    fn renew(&mut self) {
        let issued = self.log.time;
        self.entry(GuardEntry::Renew { issued });
    }

    fn close(&mut self, guard: u64, operation: u64) {
        self.entry(GuardEntry::Close {
            guard,
            operation,
            requester: 1,
            reason: 1,
        });
    }

    fn reopen(&mut self, guard: u64) {
        let fence = self.log.fence(guard);
        self.entry(GuardEntry::Reopen {
            guard,
            fence,
            operation: 1000 + fence,
            requester: 1,
            reason: 2,
        });
    }

    /// One round: the follower steps; each command is applied and
    /// answered at once; each proposal is applied to the log.
    fn round(&mut self) -> Vec<Action> {
        self.observe();
        let actions = self.f.step();
        for &a in &actions {
            match a {
                Action::Send(s) => {
                    let answer = self.driver(s.guard).apply(s.command);
                    self.f.reply(s.id, answer);
                }
                Action::Propose(entry) => {
                    self.proposed.push(entry);
                    self.entry(entry);
                }
            }
        }
        self.observe();
        actions
    }

    /// Rounds until nothing more is decided.
    fn settle(&mut self) {
        for _ in 0..32 {
            if self.round().is_empty() {
                return;
            }
        }
        panic!("the follower does not settle");
    }

    fn sends(actions: &[Action]) -> Vec<ManagedCommand> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Send(s) => Some(s.command),
                Action::Propose(_) => None,
            })
            .collect()
    }
}

/// A rig whose guard `G` has recovered and is open under a live cutoff.
fn open_rig() -> Rig {
    let mut rig = Rig::new(&[G]);
    rig.settle();
    rig.renew();
    rig.reopen(G);
    rig.settle();
    let d = rig.driver(G);
    assert!(d.open() && !d.latched, "{d:?}");
    rig
}

#[test]
fn a_token_carries_the_session_and_the_loss_and_is_never_wrapped() {
    assert_eq!(recovery_token(5, 3), Ok(TOKEN_BIT | 5 << 24 | 3));
    assert_ne!(recovery_token(5, 3), recovery_token(6, 3));
    assert_eq!(
        recovery_token(SESSION_EPOCH_LIMIT, 1),
        Err(TokenError::SessionExhausted(SESSION_EPOCH_LIMIT))
    );
    assert_eq!(
        recovery_token(1, LOSS_LIMIT),
        Err(TokenError::LossesExhausted)
    );
    assert!(recovery_token(SESSION_EPOCH_LIMIT - 1, LOSS_LIMIT - 1).is_ok());
}

#[test]
fn a_lease_that_cannot_pay_the_margin_refuses_to_start() {
    let c = config();
    assert_eq!(c.cutoff(100), Some(100 - MARGIN));
    assert_eq!(c.cutoff(MARGIN - 1), None);
    assert!(GuardFollower::new(c, &[G], MARGIN + RENEW + 1, RENEW).is_ok());
    assert_eq!(
        GuardFollower::new(c, &[G], MARGIN + RENEW, RENEW).err(),
        Some(ConfigError::LifetimeTooShort {
            lifetime: MARGIN + RENEW,
            needed: MARGIN + RENEW
        })
    );
}

#[test]
fn a_started_driver_recovers_through_its_token_close_a_later_grant_and_a_reopen() {
    let mut rig = Rig::new(&[G]);
    rig.settle();
    // The token's close is proposed with this requester and the reserved
    // reason, then nothing opens without a grant after it.
    let token = recovery_token(5, 1).unwrap();
    assert_eq!(
        rig.proposed,
        vec![GuardEntry::Close {
            guard: G,
            operation: token,
            requester: REQUESTER,
            reason: DRIVER_LOSS_REASON
        }]
    );
    assert!(rig.driver(G).latched);
    rig.renew();
    let actions = rig.round();
    assert!(matches!(
        Rig::sends(&actions)[..],
        [ManagedCommand::RecoveryCutoff { token: t, until, .. }] if t == token && until == LIFETIME - MARGIN
    ));
    // Closed in the table: no reopen yet.
    rig.settle();
    assert!(rig.driver(G).latched && !rig.driver(G).open());
    rig.reopen(G);
    rig.settle();
    let d = rig.driver(G);
    assert!(d.open() && !d.latched);
}

#[test]
fn a_grant_before_the_token_close_installs_no_recovery_cutoff() {
    let mut rig = Rig::new(&[G]);
    // The grant lands before the token's close is proposed.
    rig.renew();
    rig.reopen(G);
    rig.settle();
    // The close came after the grant: no recovery cutoff, still latched.
    assert!(rig.driver(G).latched && rig.driver(G).recovery.is_none());
    rig.log.time += 1;
    rig.renew();
    rig.reopen(G);
    rig.settle();
    assert!(rig.driver(G).open());
}

#[test]
fn a_close_with_this_token_but_another_requester_or_reason_lifts_nothing() {
    let token = recovery_token(5, 1).unwrap();
    for (requester, reason) in [(REQUESTER + 1, DRIVER_LOSS_REASON), (REQUESTER, 3)] {
        let mut rig = Rig::new(&[G]);
        // Someone else's close with the same operation lands first; the
        // retry of our proposal is then a table retry, so no recovery.
        rig.observe();
        let _ = rig.f.step();
        rig.entry(GuardEntry::Close {
            guard: G,
            operation: token,
            requester,
            reason,
        });
        rig.renew();
        rig.reopen(G);
        for _ in 0..8 {
            rig.round();
        }
        assert!(rig.driver(G).latched, "{requester} {reason}");
        assert!(rig.driver(G).recovery.is_none());
    }
}

#[test]
fn a_replicated_close_and_reopen_move_the_word_by_one_each() {
    let mut rig = open_rig();
    let word = rig.driver(G).word;
    rig.close(G, 1);
    rig.settle();
    assert_eq!(rig.driver(G).word, word + 1);
    rig.reopen(G);
    rig.settle();
    assert_eq!(rig.driver(G).word, word + 2);
}

#[test]
fn a_close_is_owed_even_when_a_later_open_arrives_first() {
    let mut rig = open_rig();
    let word = rig.driver(G).word;
    // A close and a reopen are both applied before the driver acts.
    rig.close(G, 1);
    rig.reopen(G);
    rig.observe();
    let actions = rig.f.step();
    assert_eq!(Rig::sends(&actions), vec![ManagedCommand::Close { word }]);
    for a in actions {
        if let Action::Send(s) = a {
            let answer = rig.driver(G).apply(s.command);
            rig.f.reply(s.id, answer);
        }
    }
    rig.settle();
    // The word moved past the old epoch, then reopened: +2.
    assert_eq!(rig.driver(G).word, word + 2);
}

#[test]
fn a_reopen_without_a_definitive_answer_holds_every_effect() {
    let mut rig = open_rig();
    rig.close(G, 1);
    rig.settle();
    rig.reopen(G);
    rig.observe();
    let actions = rig.f.step();
    let [Action::Send(reopen)] = actions[..] else {
        panic!("{actions:?}");
    };
    assert!(matches!(reopen.command, ManagedCommand::Reopen { .. }));
    // A close applies in the log; the follower holds it behind the
    // unanswered reopen and sends nothing.
    rig.close(G, 2);
    assert!(rig.f.step().is_empty());
    // Another command's reply ends nothing.
    rig.f.reply(
        CommandId::new(reopen.id.session, reopen.id.seq + 100),
        Answer::Refused,
    );
    // Nor does a previous session's reply with the same sequence number.
    rig.f.reply(
        CommandId::new(reopen.id.session - 1, reopen.id.seq),
        Answer::Applied,
    );
    assert!(rig.f.step().is_empty());
    // The reopen times out: an `Invalidate`, still holding the close.
    rig.f.timeout(reopen.id);
    let actions = rig.f.step();
    let [Action::Send(invalidate)] = actions[..] else {
        panic!("{actions:?}");
    };
    assert!(matches!(
        invalidate.command,
        ManagedCommand::Invalidate { .. }
    ));
    let answer = rig.driver(G).apply(invalidate.command);
    assert_eq!(answer, Answer::Applied);
    // The late reopen arrives after the `Invalidate`: refused.
    assert_eq!(rig.driver(G).apply(reopen.command), Answer::Refused);
    rig.f.reply(invalidate.id, answer);
    rig.settle();
    assert!(!rig.driver(G).open());
}

#[test]
fn a_lost_invalidate_is_sent_again() {
    let mut rig = open_rig();
    rig.close(G, 1);
    rig.settle();
    rig.reopen(G);
    rig.observe();
    let [Action::Send(reopen)] = rig.f.step()[..] else {
        panic!();
    };
    rig.f.timeout(reopen.id);
    let [Action::Send(first)] = rig.f.step()[..] else {
        panic!();
    };
    rig.f.timeout(first.id);
    let [Action::Send(second)] = rig.f.step()[..] else {
        panic!();
    };
    assert!(matches!(second.command, ManagedCommand::Invalidate { .. }));
    assert_ne!(first.id, second.id);
    // A refused `Invalidate` (the generation moved) still answers.
    rig.f.reply(second.id, Answer::Refused);
    rig.settle();
}

#[test]
fn expiry_needs_a_fresh_token_and_a_stale_extension_is_refused() {
    let mut rig = open_rig();
    let first = recovery_token(5, 1).unwrap();
    // The driver latches at its cutoff on its own.
    let cutoff = rig.driver(G).cutoff.unwrap();
    let generation = rig.driver(G).generation;
    rig.driver(G).clock = cutoff;
    // An extension decided before the expiry, applied after it: the
    // driver detects first, latches, and refuses it.
    let stale = ManagedCommand::ExtendCutoff {
        generation,
        until: cutoff + 50,
    };
    assert_eq!(rig.driver(G).apply(stale), Answer::Refused);
    assert!(rig.driver(G).latched);
    rig.log.time = cutoff;
    rig.renew();
    rig.settle();
    let second = recovery_token(5, 2).unwrap();
    assert!(
        rig.proposed
            .iter()
            .any(|e| matches!(e, GuardEntry::Close { operation, .. } if *operation == second))
    );
    assert!(
        !rig.proposed
            .iter()
            .skip(1)
            .any(|e| matches!(e, GuardEntry::Close { operation, .. } if *operation == first))
    );
    // Recovery: a grant after the new close, then a reopen.
    rig.log.time += 1;
    rig.renew();
    rig.reopen(G);
    rig.settle();
    assert!(rig.driver(G).open() && !rig.driver(G).latched);
}

#[test]
fn an_install_closes_every_word_first_and_waits_for_the_close_reply() {
    let mut rig = open_rig();
    let table = rig.log.table.clone();
    rig.f.install(rig.log.index, table);
    rig.observe();
    let actions = rig.f.step();
    let [Action::Send(close)] = actions[..] else {
        panic!("{actions:?}");
    };
    assert!(matches!(close.command, ManagedCommand::Close { .. }));
    // The driver applies it; the reply is lost. The closed word alone does
    // not complete the install: no recovery close yet.
    rig.driver(G).apply(close.command);
    rig.observe();
    assert!(rig.f.step().is_empty());
    rig.f.timeout(close.id);
    let [Action::Send(invalidate)] = rig.f.step()[..] else {
        panic!();
    };
    let answer = rig.driver(G).apply(invalidate.command);
    rig.f.reply(invalidate.id, answer);
    rig.settle();
    // Unlatched and open in the table, with provenance: it reopens.
    assert!(rig.driver(G).open());
}

#[test]
fn an_install_disables_an_absent_guard_and_latched_guards_mint_fresh_tokens() {
    let mut rig = Rig::new(&[G, H]);
    rig.settle();
    let before: Vec<_> = rig.proposed.clone();
    assert_eq!(before.len(), 2);
    // A table without H.
    let mut other = Log::new(&[G]);
    other.apply(GuardEntry::Renew { issued: 0 }, None);
    rig.f.install(rig.log.index, other.table.clone());
    rig.settle();
    assert_eq!(rig.f.reports(), vec![Report::Disabled { guard: H }]);
    // G is still latched: a fresh token, not the first one.
    let fresh = recovery_token(5, 3).unwrap();
    assert!(rig.proposed.iter().any(
        |e| matches!(e, GuardEntry::Close { guard: G, operation, .. } if *operation == fresh)
    ));
}

#[test]
fn an_installed_open_that_skips_fences_reopens_and_one_below_stays_closed() {
    // Applied close at fence 1 (the define); the installed table is open at
    // fence 3 after closes the follower never saw.
    let mut rig = open_rig();
    let mut skipped = Log::new(&[G]);
    skipped.apply(GuardEntry::Renew { issued: 0 }, None);
    for op in 1..=2 {
        skipped.apply(
            GuardEntry::Close {
                guard: G,
                operation: op,
                requester: 1,
                reason: 1,
            },
            None,
        );
    }
    let fence = skipped.fence(G);
    skipped.apply(
        GuardEntry::Reopen {
            guard: G,
            fence,
            operation: 9,
            requester: 1,
            reason: 2,
        },
        None,
    );
    rig.f.install(rig.log.index, skipped.table.clone());
    rig.settle();
    assert!(
        rig.driver(G).open(),
        "an open above every applied close fence reopens"
    );

    // Now an install whose open is below the highest close fence applied.
    let mut rig = open_rig();
    for op in 1..=3 {
        rig.close(G, op);
    }
    rig.settle();
    let low = Log::new(&[G]);
    let mut low_open = low;
    low_open.apply(GuardEntry::Renew { issued: 0 }, None);
    low_open.apply(
        GuardEntry::Reopen {
            guard: G,
            fence: 1,
            operation: 9,
            requester: 1,
            reason: 2,
        },
        None,
    );
    rig.f.install(rig.log.index, low_open.table.clone());
    rig.settle();
    assert!(
        !rig.driver(G).open(),
        "an open below the applied close fence stays closed"
    );
}

#[test]
fn an_open_with_a_fence_gap_is_not_provenanced() {
    let mut rig = open_rig();
    rig.close(G, 1);
    rig.settle();
    // An effect is missed: the follower never sees the second close.
    rig.log.apply(
        GuardEntry::Close {
            guard: G,
            operation: 2,
            requester: 1,
            reason: 1,
        },
        None,
    );
    rig.reopen(G);
    rig.settle();
    assert!(!rig.driver(G).open());
}

#[test]
fn a_grant_that_ended_a_lapse_does_not_extend_an_open_word() {
    let mut rig = open_rig();
    let d = rig.driver(G);
    let old = d.cutoff.unwrap();
    // The lease lapses in the log; the follower is told of the lapse and
    // the next grant before it hears of the lapse's closes.
    rig.log.time = LIFETIME + 10;
    rig.renew();
    rig.observe();
    let actions = rig.f.step();
    // The lapse's close is owed first: no extension over the open word.
    assert!(
        Rig::sends(&actions)
            .iter()
            .all(|c| !matches!(c, ManagedCommand::ExtendCutoff { .. }))
    );
    assert_eq!(rig.driver(G).cutoff, Some(old));
}

#[test]
fn an_open_word_whose_image_loses_provenance_is_closed_and_not_extended() {
    let mut rig = open_rig();
    let word = rig.driver(G).word;
    let cutoff = rig.driver(G).cutoff;
    // A close and its reopen apply in the log; the follower misses the
    // close (a fence gap) and sees only the reopen.
    rig.log.apply(
        GuardEntry::Close {
            guard: G,
            operation: 1,
            requester: 1,
            reason: 1,
        },
        None,
    );
    rig.reopen(G);
    rig.log.time += 1;
    rig.renew();
    rig.observe();
    let actions = rig.f.step();
    assert_eq!(Rig::sends(&actions), vec![ManagedCommand::Close { word }]);
    for a in actions {
        if let Action::Send(s) = a {
            let answer = rig.driver(G).apply(s.command);
            rig.f.reply(s.id, answer);
        }
    }
    rig.settle();
    assert!(!rig.driver(G).open(), "closed until a snapshot");
    // Closed, it may be extended; it is never reopened without provenance.
    assert!(rig.driver(G).cutoff >= cutoff);
}

#[test]
fn command_ids_are_scoped_to_the_session() {
    let other = FollowerConfig::new(REQUESTER, 6, 2, 2, 2);
    // An open word the image does not hold open: each follower's first
    // command is its close.
    let ids = |actions: Vec<Action>| -> Vec<CommandId> {
        actions
            .into_iter()
            .filter_map(|x| match x {
                Action::Send(s) => Some(s.id),
                Action::Propose(_) => None,
            })
            .collect()
    };
    let mut c = GuardFollower::new(config(), &[G], LIFETIME, RENEW).unwrap();
    c.observe(G, DriverGuard::new(2, false, 1, 0, None, Some(50), true));
    let first = ids(c.step());
    let mut d = GuardFollower::new(other, &[G], LIFETIME, RENEW).unwrap();
    d.observe(G, DriverGuard::new(2, false, 1, 0, None, Some(50), true));
    let second = ids(d.step());
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    assert_eq!(first[0].seq, second[0].seq);
    assert_ne!(first[0], second[0], "same sequence, different sessions");
}

#[test]
fn an_expired_recovery_cutoff_is_refreshed_only_from_a_later_grant() {
    let mut rig = Rig::new(&[G]);
    rig.settle();
    rig.renew();
    rig.settle();
    let (token, first) = rig.driver(G).recovery.unwrap();
    // The recovery cutoff expires before the reopen: with no later grant,
    // nothing is resent (the driver would refuse an equal grant).
    let cutoff = rig.driver(G).cutoff.unwrap();
    rig.driver(G).clock = cutoff;
    rig.observe();
    assert!(Rig::sends(&rig.f.step()).is_empty());
    // A later grant refreshes it for the same token.
    rig.log.time += 1;
    rig.renew();
    rig.settle();
    let (again, second) = rig.driver(G).recovery.unwrap();
    assert_eq!(again, token);
    assert!(second > first);
    assert!(rig.driver(G).live());
}

/// A reopen's reply ends its wait, but the view still predates it: a close
/// and a reopen queued meanwhile are not delivered until the guard is read
/// again, so the open word is then closed by the replicated close (§1, a
/// re-read after every reply; #1315 review).
#[test]
fn a_reply_holds_every_effect_until_the_guard_is_read_again() {
    let mut rig = open_rig();
    rig.close(G, 50);
    rig.settle();
    let closed = rig.driver(G).word;
    assert!(!rig.driver(G).open());
    rig.reopen(G);
    let actions = rig.f.step();
    let [Action::Send(reopen)] = actions[..] else {
        panic!("{actions:?}");
    };
    assert!(matches!(reopen.command, ManagedCommand::Reopen { .. }));
    let answer = rig.driver(G).apply(reopen.command);
    assert_eq!(answer, Answer::Applied);
    // The reply, with no read after it: the follower's view is the closed
    // word.
    rig.f.reply(reopen.id, answer);
    rig.close(G, 51);
    rig.reopen(G);
    assert_eq!(rig.f.step(), vec![]);
    // Read again: the word is open, and the close applied after the reopen
    // is owed to it.
    rig.observe();
    let actions = rig.f.step();
    assert_eq!(
        Rig::sends(&actions),
        vec![ManagedCommand::Close { word: closed + 1 }]
    );
}

/// A guard an install disabled, because the snapshot predates it, is
/// served again once an effect establishes it in the replicated table
/// (§6; #1315 review).
#[test]
fn a_guard_an_install_disabled_is_served_again_after_its_effect() {
    let mut rig = Rig::new(&[G, H]);
    rig.settle();
    let mut other = Log::new(&[G]);
    other.apply(GuardEntry::Renew { issued: 0 }, None);
    rig.f.install(rig.log.index, other.table.clone());
    rig.settle();
    assert_eq!(rig.f.reports(), vec![Report::Disabled { guard: H }]);
    let before = rig.proposed.len();
    // H closes in the replicated table: its effect establishes it, and its
    // latched word gets a fresh token's recovery close.
    rig.close(H, 60);
    rig.settle();
    assert!(rig.proposed[before..].iter().any(|e| matches!(
        e,
        GuardEntry::Close { guard: H, reason, .. } if *reason == DRIVER_LOSS_REASON
    )));
}

/// A reply that names a previous session's command, with the same
/// sequence number as the reopen in flight, leaves the barrier in place:
/// a close applied meanwhile is not delivered ahead of that reopen, and
/// once the reopen's own reply arrives and the guard is read again the
/// close is sent (the I9 race; design §1; #1315 review).
#[test]
fn a_previous_sessions_reply_leaves_the_barrier_in_place() {
    let mut rig = open_rig();
    rig.close(G, 50);
    rig.settle();
    let closed = rig.driver(G).word;
    rig.reopen(G);
    let actions = rig.f.step();
    let [Action::Send(reopen)] = actions[..] else {
        panic!("{actions:?}");
    };
    assert!(matches!(reopen.command, ManagedCommand::Reopen { .. }));
    // The previous session's reply, same sequence: it ends nothing.
    let old = CommandId::new(reopen.id.session - 1, reopen.id.seq);
    rig.f.reply(old, Answer::Applied);
    rig.observe();
    rig.close(G, 51);
    assert_eq!(rig.f.step(), vec![], "the barrier holds the close");
    // The reopen applies and its own reply arrives: the close follows it.
    let answer = rig.driver(G).apply(reopen.command);
    rig.f.reply(reopen.id, answer);
    rig.observe();
    let actions = rig.f.step();
    assert_eq!(
        Rig::sends(&actions),
        vec![ManagedCommand::Close { word: closed + 1 }]
    );
}
