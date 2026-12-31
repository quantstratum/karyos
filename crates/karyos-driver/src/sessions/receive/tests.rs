// SPDX-License-Identifier: Apache-2.0

//! The receive session table (network-sessions.md "Fresh establishment",
//! S1, S5): challenge lifecycle, answers, installation, bound keys,
//! retirement and quarantine, capacity and timers.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_protocol::network::{Lanes, SetupAnnounce, SetupAnswer};

use super::*;

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;
const BOOT: [u64; 2] = [7, 8];

/// Nonces 1, 2, 3, ...; `fail` makes the next draw fail.
#[derive(Default)]
struct Counter {
    next: u64,
    fail: bool,
}

impl NonceSource for Counter {
    fn nonce(&mut self) -> Option<[u64; 2]> {
        if std::mem::take(&mut self.fail) {
            return None;
        }
        self.next += 1;
        Some([self.next, 0])
    }
}

fn key(port: u16) -> BindingKey {
    BindingKey {
        endpoint: EndpointId(1),
        source: SocketAddr::from(([10, 0, 0, 1], port)),
        alias: Alias {
            session_id: 5,
            stream_id: 6,
        },
    }
}

fn identity(incarnation: u64) -> Identity {
    Identity {
        driver_id: [1, 2],
        registration_id: 3,
        incarnation,
    }
}

fn term() -> TermParams {
    TermParams {
        term_length: 65_536,
        initial_term_id: 9,
        mtu: 1408,
    }
}

fn announce(incarnation: u64) -> SetupAnnounce {
    SetupAnnounce {
        alias: key(1).alias,
        identity: identity(incarnation),
        term: term(),
        lane_count: 2,
    }
}

fn answer(incarnation: u64, nonce: [u64; 2]) -> SetupAnswer {
    SetupAnswer {
        alias: key(1).alias,
        identity: identity(incarnation),
        term: term(),
        challenge: ChallengeBlock {
            receiver_boot_id: BOOT,
            nonce,
        },
        joins: Lanes::new(&[0, 0]).unwrap(),
    }
}

fn table(config: SessionConfig) -> ReceiveSessions {
    ReceiveSessions::new(config, BOOT).unwrap()
}

fn challenged(outcome: AnnounceOutcome) -> RspChallenge {
    match outcome {
        AnnounceOutcome::Challenge(challenge) => challenge,
        AnnounceOutcome::Dropped(reason) => panic!("dropped: {reason:?}"),
    }
}

fn accepted(outcome: AnswerOutcome) -> SlotRef {
    match outcome {
        AnswerOutcome::CreateImage { slot, .. } => slot,
        AnswerOutcome::PathBound { .. } => panic!("bound as a path"),
        AnswerOutcome::PathRenewed { .. } => panic!("renewed a path"),
        AnswerOutcome::Dropped(reason) => panic!("dropped: {reason:?}"),
    }
}

/// The happy path: announce, challenge, answer, `ImageReady`, bound.
#[test]
fn an_answered_challenge_installs_one_image() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let challenge = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    assert_eq!(challenge.challenge.receiver_boot_id, BOOT);
    assert_eq!(challenge.identity, identity(1));
    let pending = accepted(sessions.answer(
        key(1),
        &answer(1, challenge.challenge.nonce),
        10 * MS,
        || true,
    ));
    assert_eq!(
        sessions.lookup(&key(1)),
        None,
        "not bound before installation"
    );
    let ReadyOutcome::Installed(slot) = sessions.image_ready(pending, 20 * MS) else {
        panic!("not installed");
    };
    assert_eq!(
        slot.generation,
        pending.generation + 1,
        "the generation moved"
    );
    assert_eq!(sessions.lookup(&key(1)), Some(slot));
    assert!(sessions.is_active(slot));
    assert!(!sessions.is_active(pending), "the old reference is stale");
    assert_eq!(sessions.counters().installed, 1);
}

/// An identical announcement resends the same challenge without extending
/// its expiry; another one, or one after expiry, replaces it, and the old
/// nonce no longer answers.
#[test]
fn a_challenge_is_resent_replaced_and_expires() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let first = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    let again = challenged(sessions.announce(key(1), &announce(1), 900 * MS, &mut nonces));
    assert_eq!(first, again, "resent, same nonce");
    assert_eq!(sessions.counters().challenge_resends, 1);
    // The resend did not extend the expiry.
    assert_eq!(
        sessions.answer(key(1), &answer(1, first.challenge.nonce), SECOND, || true),
        AnswerOutcome::Dropped(Ignored::Expired)
    );
    // After expiry, the identical announcement gets a fresh challenge.
    let fresh = challenged(sessions.announce(key(1), &announce(1), SECOND, &mut nonces));
    assert_ne!(fresh.challenge.nonce, first.challenge.nonce);
    // Another identity replaces it too; the replaced nonce is dead.
    let other = challenged(sessions.announce(key(1), &announce(2), SECOND + MS, &mut nonces));
    assert_eq!(
        sessions.answer(
            key(1),
            &answer(2, fresh.challenge.nonce),
            SECOND + 2 * MS,
            || true
        ),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    accepted(sessions.answer(
        key(1),
        &answer(2, other.challenge.nonce),
        SECOND + 3 * MS,
        || true,
    ));
}

/// Delayed answers to two challenges of one key arrive out of order
/// (SPEC §13, "Challenge lifecycle"): the later challenge's answer comes
/// first and binds; the replaced challenge's answer, arriving after it,
/// binds nothing, while the image awaits installation and once it is
/// installed, and the key stays bound to the later identity.
#[test]
fn a_replaced_challenges_late_answer_binds_nothing_after_its_successor() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let replaced = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    let current = challenged(sessions.announce(key(1), &announce(2), MS, &mut nonces));
    assert_ne!(replaced.challenge.nonce, current.challenge.nonce);
    // The current challenge's answer first.
    let pending =
        accepted(sessions.answer(key(1), &answer(2, current.challenge.nonce), 2 * MS, || true));
    // The replaced one's, late, while the image awaits installation: the
    // key's challenge is answered already.
    assert_eq!(
        sessions.answer(key(1), &answer(1, replaced.challenge.nonce), 3 * MS, || {
            true
        }),
        AnswerOutcome::Dropped(Ignored::AlreadyAnswered)
    );
    sessions.image_ready(pending, 4 * MS);
    // And again once it is installed.
    assert_eq!(
        sessions.answer(key(1), &answer(1, replaced.challenge.nonce), 5 * MS, || {
            true
        }),
        AnswerOutcome::Dropped(Ignored::NoChallenge)
    );
    // Bound to the later identity, installed once.
    assert_eq!(
        sessions.announce(key(1), &announce(2), 6 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundSameIdentity)
    );
    assert_eq!(
        sessions.announce(key(1), &announce(1), 6 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundOtherIdentity)
    );
    assert_eq!(sessions.counters().installed, 1);
    assert_eq!(sessions.counters().challenges_replaced, 1);
}

/// Every field of the answer must match: identity, term parameters, lane
/// count, boot id, nonce and key.
#[test]
fn a_mismatched_answer_is_dropped() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let challenge = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    let nonce = challenge.challenge.nonce;
    let mut wrong_term = answer(1, nonce);
    wrong_term.term.mtu = 1400;
    let mut wrong_lanes = answer(1, nonce);
    wrong_lanes.joins = Lanes::new(&[0]).unwrap();
    let mut wrong_boot = answer(1, nonce);
    wrong_boot.challenge.receiver_boot_id = [9, 9];
    for wrong in [
        answer(2, nonce),
        answer(1, [99, 0]),
        wrong_term,
        wrong_lanes,
        wrong_boot,
    ] {
        assert_eq!(
            sessions.answer(key(1), &wrong, MS, || true),
            AnswerOutcome::Dropped(Ignored::Mismatch)
        );
    }
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), MS, || true),
        AnswerOutcome::Dropped(Ignored::NoChallenge),
        "another source key"
    );
    accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
}

/// The command chain is reserved only for a valid answer; without credit
/// the challenge stays pending. A consumed challenge cannot answer twice.
#[test]
fn an_answer_needs_the_command_chain_and_counts_once() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let mut reserved = 0;
    assert_eq!(
        sessions.answer(key(1), &answer(2, nonce), MS, || {
            reserved += 1;
            true
        }),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    assert_eq!(reserved, 0, "no reservation for an invalid answer");
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), MS, || false),
        AnswerOutcome::Dropped(Ignored::NoCommandCredit)
    );
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), 2 * MS, || true));
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), 3 * MS, || true),
        AnswerOutcome::Dropped(Ignored::AlreadyAnswered)
    );
    // An identical announcement resends; a different one waits for the
    // conductor.
    challenged(sessions.announce(key(1), &announce(1), 60 * MS, &mut nonces));
    assert_eq!(
        sessions.announce(key(1), &announce(2), 61 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::AwaitingInstallation)
    );
    // An answered challenge survives the timers past its expiry, until
    // the conductor replies; a late `ImageReady` releases it.
    assert_eq!(sessions.timers(2 * SECOND), 0);
    assert_eq!(
        sessions.image_ready(pending, 2 * SECOND),
        ReadyOutcome::Release(pending)
    );
    assert_eq!(sessions.lookup(&key(1)), None);
}

/// `ImageRefused` removes the challenge and its token.
#[test]
fn a_refused_image_removes_the_challenge() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
    sessions.image_refused(pending);
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), 2 * MS, || true),
        AnswerOutcome::Dropped(Ignored::NoChallenge)
    );
    assert_eq!(
        sessions.image_ready(pending, 3 * MS),
        ReadyOutcome::Release(pending)
    );
}

/// A bound key ignores SETUP for its identity and rejects another identity;
/// neither creates a challenge.
#[test]
fn a_bound_key_ignores_and_rejects_setups() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
    sessions.image_ready(pending, 2 * MS);
    assert_eq!(
        sessions.announce(key(1), &announce(1), 3 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundSameIdentity)
    );
    assert_eq!(
        sessions.announce(key(1), &announce(2), 3 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundOtherIdentity)
    );
    assert_eq!(sessions.counters().challenges, 1);
}

/// Retirement unbinds at once; the identity is quarantined for
/// `alias_quarantine`, under any alias; the slot stays charged until both
/// the quarantine passed and the storage was reclaimed.
#[test]
fn a_retired_identity_is_quarantined() {
    let config = SessionConfig {
        max_images: 1,
        max_pending_challenges: 1,
        max_pending_per_source: 1,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
    let ReadyOutcome::Installed(slot) = sessions.image_ready(pending, 2 * MS) else {
        panic!("not installed");
    };
    assert!(sessions.retire(slot, SECOND));
    assert_eq!(sessions.lookup(&key(1)), None);
    // The same identity from another source key, during the quarantine.
    assert_eq!(
        sessions.announce(key(2), &announce(1), 2 * SECOND, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::Quarantined)
    );
    // Another identity: the only slot is still charged by the tombstone.
    assert_eq!(
        sessions.announce(key(2), &announce(2), 2 * SECOND, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::TableFull)
    );
    // The quarantine passes, but the storage is not reclaimed yet.
    assert_eq!(sessions.timers(12 * SECOND), 0);
    sessions.storage_reclaimed(slot);
    assert_eq!(sessions.timers(12 * SECOND), 1);
    challenged(sessions.announce(key(2), &announce(1), 12 * SECOND, &mut nonces));
}

/// Pending challenges are bounded globally and per source address; the
/// table is swept for expired challenges before an announcement is
/// refused.
#[test]
fn pending_challenges_are_bounded() {
    let config = SessionConfig {
        max_images: 8,
        max_pending_challenges: 3,
        max_pending_per_source: 2,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    let from = |ip: u8, port: u16| BindingKey {
        source: SocketAddr::from(([10, 0, 0, ip], port)),
        ..key(port)
    };
    challenged(sessions.announce(from(1, 1), &announce(1), 0, &mut nonces));
    challenged(sessions.announce(from(1, 2), &announce(2), 0, &mut nonces));
    assert_eq!(
        sessions.announce(from(1, 3), &announce(3), 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::ChallengeCapacity),
        "per source"
    );
    challenged(sessions.announce(from(2, 3), &announce(3), 0, &mut nonces));
    assert_eq!(
        sessions.announce(from(3, 4), &announce(4), 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::ChallengeCapacity),
        "global"
    );
    // After the timeout, the expired challenges make room without a timer.
    challenged(sessions.announce(from(3, 4), &announce(4), SECOND, &mut nonces));
    assert_eq!(sessions.counters().challenges_expired, 3);
}

/// Timers free expired challenges up to their budget, never an answered
/// one.
#[test]
fn timers_respect_their_budget() {
    let config = SessionConfig {
        timer_actions: 2,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    for port in 1..=3 {
        let mut ann = announce(u64::from(port));
        ann.alias.session_id = i32::from(port);
        let mut key = key(port);
        key.alias.session_id = i32::from(port);
        key.source = SocketAddr::from(([10, 0, 0, u8::try_from(port).unwrap()], port));
        challenged(sessions.announce(key, &ann, 0, &mut nonces));
    }
    assert_eq!(sessions.timers(SECOND - 1), 0);
    assert_eq!(sessions.timers(SECOND), 2);
    assert_eq!(sessions.timers(SECOND), 1);
}

/// A failed nonce draw drops the announcement and creates nothing.
#[test]
fn no_nonce_no_challenge() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter {
        fail: true,
        ..Counter::default()
    };
    assert_eq!(
        sessions.announce(key(1), &announce(1), 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::NoNonce)
    );
    challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
}

/// An exhausted slot generation retires the slot for good.
#[test]
fn an_exhausted_generation_retires_the_slot() {
    let config = SessionConfig {
        max_images: 1,
        max_pending_challenges: 1,
        max_pending_per_source: 1,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    sessions.slots[0].generation = u32::MAX;
    let mut nonces = Counter::default();
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
    assert_eq!(
        sessions.image_ready(pending, 2 * MS),
        ReadyOutcome::Release(pending)
    );
    assert_eq!(sessions.counters().slots_exhausted, 1);
    assert_eq!(
        sessions.announce(key(2), &announce(2), 3 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::TableFull)
    );
}

/// S5 relations are validated, and the boot id is not zero.
#[test]
fn the_configuration_is_checked() {
    for config in [
        SessionConfig {
            max_images: 0,
            ..SessionConfig::default()
        },
        SessionConfig {
            max_pending_challenges: 65,
            ..SessionConfig::default()
        },
        SessionConfig {
            max_pending_per_source: 17,
            ..SessionConfig::default()
        },
        SessionConfig {
            setup_challenge_timeout: 0,
            ..SessionConfig::default()
        },
        SessionConfig {
            timer_actions: 0,
            ..SessionConfig::default()
        },
    ] {
        assert!(ReceiveSessions::new(config, BOOT).is_err());
    }
    assert!(ReceiveSessions::new(SessionConfig::default(), [0, 0]).is_err());
}

/// Puts a challenge for `identity(incarnation)` under `key` straight into
/// a free slot, as a race that passed the announcement checks would.
fn inject(
    sessions: &mut ReceiveSessions,
    key: BindingKey,
    incarnation: u64,
    nonce: [u64; 2],
    answered: bool,
) -> SlotRef {
    let index = sessions
        .slots
        .iter()
        .position(|slot| slot.state == State::Free)
        .unwrap();
    let slot = &mut sessions.slots[index];
    slot.state = State::Challenged {
        key,
        identity: identity(incarnation),
        term: term(),
        lane_count: 2,
        boot_id: BOOT,
        nonce,
        single: false,
        created_at: 0,
        last_sent: 0,
        answered,
        path_of: None,
        joins: answered.then(|| Lanes::new(&[0, 0]).unwrap()),
        solicited: false,
        from: None,
    };
    SlotRef {
        slot: u32::try_from(index).unwrap(),
        generation: slot.generation,
    }
}

fn other_key() -> BindingKey {
    BindingKey {
        alias: Alias {
            session_id: 50,
            stream_id: 6,
        },
        ..key(2)
    }
}

/// Installs `identity(1)` on `key(1)`.
fn install_on_key_one(sessions: &mut ReceiveSessions, nonces: &mut Counter) -> SlotRef {
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
    let ReadyOutcome::Installed(bound) = sessions.image_ready(pending, MS) else {
        panic!("not installed");
    };
    bound
}

/// Review P1 scenario A: X is active on K1; a delayed SETUP for X under K2
/// is refused at the announcement. A K2 challenge that got in before (a
/// race) still cannot install X: after K1 retires, the answer and
/// `ImageReady` both see the quarantine.
#[test]
fn an_old_challenge_cannot_bypass_the_quarantine() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let bound = install_on_key_one(&mut sessions, &mut nonces);
    let other_announce = SetupAnnounce {
        alias: other_key().alias,
        ..announce(1)
    };
    assert_eq!(
        sessions.announce(other_key(), &other_announce, 2 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    inject(&mut sessions, other_key(), 1, [77, 0], false);
    sessions.retire(bound, 3 * MS);
    let late_answer = SetupAnswer {
        alias: other_key().alias,
        ..answer(1, [77, 0])
    };
    assert_eq!(
        sessions.answer(other_key(), &late_answer, 4 * MS, || true),
        AnswerOutcome::Dropped(Ignored::Quarantined)
    );
    // Answered before the retirement, installed after it: released.
    let answered = inject(&mut sessions, key(3), 1, [78, 0], true);
    assert_eq!(
        sessions.image_ready(answered, 5 * MS),
        ReadyOutcome::Release(answered)
    );
    assert_eq!(sessions.counters().installed, 1);
}

/// Review P1 scenario B: one identity from two source ports installs one
/// image. The second key is refused at the announcement; a raced challenge
/// is refused at the answer and at `ImageReady`.
#[test]
fn one_identity_installs_one_image() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    assert_eq!(
        sessions.announce(key(2), &announce(1), 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::DuplicateIdentity)
    );

    let mut sessions = table(SessionConfig::default());
    install_on_key_one(&mut sessions, &mut nonces);
    inject(&mut sessions, key(2), 1, [79, 0], false);
    let raced_answer = SetupAnswer {
        alias: key(2).alias,
        ..answer(1, [79, 0])
    };
    assert_eq!(
        sessions.answer(key(2), &raced_answer, 2 * MS, || true),
        AnswerOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    let answered = inject(&mut sessions, key(3), 1, [80, 0], true);
    assert_eq!(
        sessions.image_ready(answered, 3 * MS),
        ReadyOutcome::Release(answered)
    );
    assert_eq!(sessions.counters().installed, 1);
}

/// The per-source bound counts an IPv4-mapped IPv6 source as its IPv4
/// address.
#[test]
fn ipv4_mapped_sources_share_a_budget() {
    let config = SessionConfig {
        max_pending_per_source: 1,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    let mapped = BindingKey {
        source: "[::ffff:10.0.0.1]:2".parse().unwrap(),
        ..key(2)
    };
    assert_eq!(
        sessions.announce(mapped, &announce(2), 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::ChallengeCapacity)
    );
}

/// A control whose alias differs from its key's is dropped.
#[test]
fn an_alias_mismatch_is_dropped() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let mut wrong = announce(1);
    wrong.alias.session_id = 99;
    assert_eq!(
        sessions.announce(key(1), &wrong, 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::AliasMismatch)
    );
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let mut wrong = answer(1, nonce);
    wrong.alias.session_id = 99;
    assert_eq!(
        sessions.answer(key(1), &wrong, MS, || true),
        AnswerOutcome::Dropped(Ignored::AliasMismatch)
    );
}

/// Conductor replies carry the installed generation; one for the
/// challenge's generation is ignored and counted.
#[test]
fn a_stale_reclaim_is_counted() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
    let ReadyOutcome::Installed(slot) = sessions.image_ready(pending, MS) else {
        panic!("not installed");
    };
    sessions.retire(slot, MS);
    sessions.storage_reclaimed(pending);
    assert_eq!(sessions.counters().stale_commands, 1);
    sessions.storage_reclaimed(slot);
    assert_eq!(sessions.timers(20 * SECOND), 1);
}

/// Review of #235, P1-3: identical announcements resend the challenge at
/// most once per `challenge_resend_interval` (50 ms).
#[test]
fn resends_are_held_off() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    let mut sent = 0;
    for step in 1..=200u64 {
        // 200 identical announcements within 25 ms.
        if let AnnounceOutcome::Challenge(_) =
            sessions.announce(key(1), &announce(1), step * 125_000, &mut nonces)
        {
            sent += 1;
        }
    }
    assert_eq!(sent, 0);
    challenged(sessions.announce(key(1), &announce(1), 50 * MS, &mut nonces));
    assert_eq!(
        sessions.announce(key(1), &announce(1), 60 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::ResendHoldoff)
    );
}

/// RP-1, hooks 2 and 3: a later path of an active image (another source,
/// the image's alias, term parameters and lane count) gets a path
/// challenge; its answer binds the path, creates no image and reserves no
/// conductor chain. The first path was bound at installation, and
/// retirement clears both.
#[test]
fn a_later_path_binds_without_an_image() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    assert_eq!(sessions.paths().live(image), 1);
    assert_eq!(sessions.paths().lookup(key(1)), Some((image, 0)));
    assert_eq!(sessions.counters().path_bind_failed, 0);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    let mut reserved = false;
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 3 * MS, || {
            reserved = true;
            true
        }),
        AnswerOutcome::PathBound { image, path: 1 }
    );
    assert!(!reserved, "a path reserves no chain");
    assert_eq!(sessions.paths().live(image), 2);
    assert_eq!(sessions.paths().lookup(key(2)), Some((image, 1)));
    assert_eq!(sessions.counters().installed, 1);
    assert_eq!(sessions.counters().paths_bound, 1);
    // The bound path's key announcing again: bound, as for the first path.
    assert_eq!(
        sessions.announce(key(2), &announce(1), 4 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundSameIdentity)
    );
    assert!(sessions.retire(image, 5 * MS));
    assert_eq!(sessions.paths().live(image), 0);
    assert_eq!(sessions.paths().lookup(key(2)), None);
}

/// Hook 1 keeps every refusal it had (ACS 15540): an identity challenged
/// or answered under another key is refused as before; so are another
/// identity on a bound path's key, an active identity with other term
/// parameters or lane count, and a full image.
#[test]
fn a_later_path_keeps_the_refusals() {
    let mut nonces = Counter::default();
    // Challenged elsewhere.
    let mut sessions = table(SessionConfig::default());
    challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    assert_eq!(
        sessions.announce(key(2), &announce(1), 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    // Answered elsewhere.
    let mut sessions = table(SessionConfig::default());
    inject(&mut sessions, key(1), 1, [90, 0], true);
    assert_eq!(
        sessions.announce(key(2), &announce(1), 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    // Another identity on a bound path's key.
    let mut sessions = table(SessionConfig::default());
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 3 * MS, || true),
        AnswerOutcome::PathBound { image, path: 1 }
    );
    assert_eq!(
        sessions.announce(key(2), &announce(2), 4 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundOtherIdentity)
    );
    // Other term parameters, or another lane count, for the active image.
    let other_term = SetupAnnounce {
        term: TermParams {
            mtu: 1200,
            ..term()
        },
        ..announce(1)
    };
    let other_lanes = SetupAnnounce {
        lane_count: 1,
        ..announce(1)
    };
    for other in [other_term, other_lanes] {
        assert_eq!(
            sessions.announce(key(3), &other, 5 * MS, &mut nonces),
            AnnounceOutcome::Dropped(Ignored::DuplicateIdentity)
        );
    }
    // A full image: `max_paths` 2, both bound.
    let mut sessions = table(SessionConfig {
        max_paths: 2,
        ..SessionConfig::default()
    });
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 3 * MS, || true),
        AnswerOutcome::PathBound { image, path: 1 }
    );
    assert_eq!(
        sessions.announce(key(3), &announce(1), 4 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::PathsFull)
    );
    assert_eq!(sessions.counters().installed, 1);
}

/// A path challenge whose image retired before its answer binds nothing:
/// the quarantine refuses it, and no image is created.
#[test]
fn a_path_answer_after_retirement_binds_nothing() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    assert!(sessions.retire(image, 3 * MS));
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 4 * MS, || true),
        AnswerOutcome::Dropped(Ignored::Quarantined)
    );
    assert_eq!(sessions.paths().lookup(key(2)), None);
    assert_eq!(sessions.counters().paths_bound, 0);
}

#[test]
fn the_path_settings_are_validated() {
    for (max_paths, timeout) in [(0, 1), (super::super::paths::MAX_PATHS + 1, 1), (4, 0)] {
        assert!(
            ReceiveSessions::new(
                SessionConfig {
                    max_paths,
                    path_liveness_timeout: timeout,
                    ..SessionConfig::default()
                },
                BOOT
            )
            .is_err()
        );
    }
}

/// An installed image whose first path cannot be bound (no recorded
/// joins: a broken invariant) is still installed, and the failure is
/// counted (s-88 review, P3).
#[test]
fn a_failed_first_binding_is_counted() {
    let mut sessions = table(SessionConfig::default());
    let pending = inject(&mut sessions, key(1), 1, [91, 0], true);
    if let Some(slot) = sessions
        .slots
        .get_mut(usize::try_from(pending.slot).unwrap())
        && let State::Challenged { joins, .. } = &mut slot.state
    {
        *joins = None;
    }
    let ReadyOutcome::Installed(image) = sessions.image_ready(pending, MS) else {
        panic!("not installed");
    };
    assert!(sessions.is_active(image));
    assert_eq!(sessions.paths().live(image), 0);
    assert_eq!(sessions.counters().path_bind_failed, 1);
}

/// #247 review P2a: a first path lost at its liveness timeout no longer
/// admits, and returns only through a fresh challenge, as a later path;
/// the image keeps its live path.
#[test]
fn a_lost_first_path_returns_through_a_path_challenge() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 3 * MS, || true),
        AnswerOutcome::PathBound { image, path: 1 }
    );
    // Only path 1 keeps fresh evidence; path 0 (key 1) is lost.
    let late = 10 * SECOND + MS;
    assert!(sessions.paths_mut().refresh(image, 1, late - 1));
    assert_eq!(sessions.timers(late), 1);
    assert_eq!(sessions.lookup(&key(1)), None, "key 1 no longer admits");
    assert_eq!(sessions.lookup(&key(2)), Some(image));
    assert!(sessions.is_active(image));
    // Key 1's SETUP gets a fresh challenge, for a later path.
    let nonce = challenged(sessions.announce(key(1), &announce(1), late, &mut nonces))
        .challenge
        .nonce;
    let mut reserved = false;
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), late + MS, || {
            reserved = true;
            true
        }),
        AnswerOutcome::PathBound { image, path: 0 }
    );
    assert!(!reserved);
    assert_eq!(sessions.lookup(&key(1)), Some(image));
    assert_eq!(sessions.counters().installed, 1);
}

/// #247 review P2b: the receive timers drive the path timers within
/// `timer_actions` in all.
#[test]
fn path_timers_are_bounded_by_timer_actions() {
    let mut sessions = table(SessionConfig {
        timer_actions: 1,
        ..SessionConfig::default()
    });
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    sessions.answer(key(2), &answer(1, nonce), 3 * MS, || true);
    assert_eq!(sessions.paths().live(image), 2);
    let late = 11 * SECOND;
    assert_eq!(sessions.timers(late), 1);
    assert_eq!(sessions.paths().live(image), 1);
    assert_eq!(sessions.timers(late), 1);
    assert_eq!(sessions.paths().live(image), 0);
    // Every path lost: the image's own liveness decides; it stays.
    assert!(sessions.is_active(image));
    assert_eq!(sessions.paths().counters().lost, 2);
}

/// #247 review P3: a path answer whose image is no longer active (retired,
/// its quarantine already passed) is refused by the image recheck, as
/// `DuplicateIdentity`, before the path bindings are asked. Reinstalling
/// the identity meanwhile is refused while the path challenge is pending.
#[test]
fn a_path_answer_for_a_gone_image_is_refused_by_the_recheck() {
    let mut sessions = table(SessionConfig {
        alias_quarantine: 1,
        setup_challenge_timeout: 100 * SECOND,
        ..SessionConfig::default()
    });
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    assert!(sessions.retire(image, 3 * MS));
    assert_eq!(
        sessions.announce(key(3), &announce(1), 4 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::DuplicateIdentity),
        "pending path challenge"
    );
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 5 * MS, || true),
        AnswerOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    assert_eq!(sessions.paths().lookup(key(2)), None);
    assert_eq!(sessions.counters().paths_bound, 0);
}

fn solicited(outcome: SolicitOutcome) -> RspSolicit {
    match outcome {
        SolicitOutcome::Solicit(solicit) => solicit,
        SolicitOutcome::Dropped(reason) => panic!("dropped: {reason:?}"),
    }
}

/// [`solicited`], with the send reported as the receiver reports it once
/// the SOLICIT is posted.
fn sent(sessions: &mut ReceiveSessions, outcome: SolicitOutcome) -> RspSolicit {
    let solicit = solicited(outcome);
    sessions.solicit_sent();
    solicit
}

/// §6.3: DATA for an unbound key sends one SOLICIT; its answer supplies
/// the identity, term parameters and lanes and installs the image.
#[test]
fn a_solicit_answer_installs_an_image() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let outcome = sessions.solicit(key(1), 0, &mut nonces);
    let solicit = sent(&mut sessions, outcome);
    assert_eq!(solicit.alias, key(1).alias);
    assert_eq!(solicit.challenge.receiver_boot_id, BOOT);
    let AnswerOutcome::CreateImage {
        slot,
        identity: answered,
        term: params,
        joins,
        ..
    } = sessions.answer(key(1), &answer(4, solicit.challenge.nonce), MS, || true)
    else {
        panic!("not accepted");
    };
    assert_eq!((answered, params, joins.count()), (identity(4), term(), 2));
    let ReadyOutcome::Installed(bound) = sessions.image_ready(slot, 2 * MS) else {
        panic!("not installed");
    };
    assert_eq!(sessions.lookup(&key(1)), Some(bound));
    assert_eq!(sessions.binding(bound), Some((key(1), identity(4))));
    let counters = sessions.counters();
    assert_eq!((counters.solicits, counters.solicits_answered), (1, 1));
    // A bound key solicits nothing.
    assert_eq!(
        sessions.solicit(key(1), 3 * MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::KeyBound)
    );
}

/// A storm of DATA for one key sends one SOLICIT per entry: further DATA
/// neither replaces it nor sends another, and after it expires the key is
/// held off for `setup_challenge_timeout`.
#[test]
fn a_data_storm_sends_one_solicit_per_entry() {
    let mut sessions = table(one_shot(SessionConfig::default()));
    let mut nonces = Counter::default();
    let outcome = sessions.solicit(key(1), 0, &mut nonces);
    let first = sent(&mut sessions, outcome);
    for at in 1..100 {
        assert_eq!(
            sessions.solicit(key(1), at * MS, &mut nonces),
            SolicitOutcome::Dropped(Ignored::EntryPending)
        );
    }
    // The entry kept its nonce: the answer still matches.
    assert_eq!(nonces.next, 1);
    // Expired and freed by the timer: held off for a second.
    sessions.timers(SECOND);
    assert_eq!(sessions.counters().solicits_expired, 1);
    assert_eq!(
        sessions.answer(key(1), &answer(1, first.challenge.nonce), SECOND, || true),
        AnswerOutcome::Dropped(Ignored::NoChallenge)
    );
    assert_eq!(
        sessions.solicit(key(1), 2 * SECOND - 1, &mut nonces),
        SolicitOutcome::Dropped(Ignored::SolicitHoldoff)
    );
    // Another key is not held off.
    let outcome = sessions.solicit(key(2), SECOND, &mut nonces);
    sent(&mut sessions, outcome);
    let outcome = sessions.solicit(key(1), 2 * SECOND, &mut nonces);
    sent(&mut sessions, outcome);
    assert_eq!(sessions.counters().solicits, 3);
}

/// A mismatched answer leaves the entry; an expired one is refused.
#[test]
fn a_solicit_answer_must_match_before_expiry() {
    let mut sessions = table(one_shot(SessionConfig::default()));
    let mut nonces = Counter::default();
    let solicit = solicited(sessions.solicit(key(1), 0, &mut nonces));
    let nonce = solicit.challenge.nonce;
    let foreign = SetupAnswer {
        challenge: ChallengeBlock {
            receiver_boot_id: [9, 9],
            nonce,
        },
        ..answer(1, nonce)
    };
    assert_eq!(
        sessions.answer(key(1), &foreign, MS, || true),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    assert_eq!(
        sessions.answer(key(1), &answer(1, [99, 0]), MS, || true),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), SECOND, || true),
        AnswerOutcome::Dropped(Ignored::Expired)
    );
    // Without a command credit the entry goes with no holdoff: the
    // publisher answers once, and the next DATA solicits again.
    let mut sessions = table(SessionConfig::default());
    let nonce = solicited(sessions.solicit(key(1), 0, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), MS, || false),
        AnswerOutcome::Dropped(Ignored::NoCommandCredit)
    );
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), 2 * MS, || true),
        AnswerOutcome::Dropped(Ignored::NoChallenge)
    );
    let nonce = solicited(sessions.solicit(key(1), 3 * MS, &mut nonces))
        .challenge
        .nonce;
    accepted(sessions.answer(key(1), &answer(1, nonce), 4 * MS, || true));
    assert_eq!(sessions.counters().solicits_withdrawn, 1);
}

/// A withdrawn solicit (never sent) leaves no entry and no holdoff.
#[test]
fn a_withdrawn_solicit_leaves_nothing() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    solicited(sessions.solicit(key(1), 0, &mut nonces));
    sessions.withdraw_solicit(&key(1));
    // Withdrawing a key with no solicit entry changes nothing.
    sessions.withdraw_solicit(&key(2));
    solicited(sessions.solicit(key(1), MS, &mut nonces));
    assert_eq!(sessions.counters().solicits_withdrawn, 1);
}

/// A solicited answer naming a quarantined identity consumes the entry,
/// binds nothing and holds the key off.
#[test]
fn a_quarantined_solicit_answer_binds_nothing() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let bound = install_on_key_one(&mut sessions, &mut nonces);
    sessions.retire(bound, 2 * MS);
    let nonce = solicited(sessions.solicit(key(2), 3 * MS, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 4 * MS, || true),
        AnswerOutcome::Dropped(Ignored::Quarantined)
    );
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 5 * MS, || true),
        AnswerOutcome::Dropped(Ignored::NoChallenge)
    );
    assert_eq!(
        sessions.solicit(key(2), 6 * MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::SolicitHoldoff)
    );
    assert_eq!(sessions.counters().installed, 1);
}

/// An announcement for a solicited key names the identity the solicit
/// lacks: it replaces the entry, and the solicit's nonce stops answering.
#[test]
fn an_announcement_replaces_a_solicit() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let solicit = solicited(sessions.solicit(key(1), 0, &mut nonces));
    let challenge = challenged(sessions.announce(key(1), &announce(1), MS, &mut nonces));
    assert_ne!(challenge.challenge.nonce, solicit.challenge.nonce);
    assert_eq!(sessions.counters().challenges_replaced, 1);
    assert_eq!(
        sessions.answer(key(1), &answer(1, solicit.challenge.nonce), 2 * MS, || true),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    accepted(sessions.answer(
        key(1),
        &answer(1, challenge.challenge.nonce),
        3 * MS,
        || true,
    ));
    // The key has an entry: DATA solicits nothing more.
    assert_eq!(
        sessions.solicit(key(1), 4 * MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::EntryPending)
    );
}

/// A solicited answer for an identity already active under another key of
/// the same alias binds a later path of that image (RP-1), as a challenged
/// later path does; another alias is another writer.
#[test]
fn a_solicit_for_an_active_identity_binds_a_path() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = solicited(sessions.solicit(key(3), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    let later = SetupAnswer {
        joins: Lanes::new(&[4096, 8192]).unwrap(),
        ..answer(1, nonce)
    };
    let AnswerOutcome::PathBound { image: bound, path } =
        sessions.answer(key(3), &later, 3 * MS, || panic!("no chain for a path"))
    else {
        panic!("not bound as a path");
    };
    assert_eq!(bound, image);
    assert_eq!(sessions.lookup(&key(3)), Some(image));
    // The joins are recorded for the path, never applied to the image.
    assert_eq!(sessions.paths().joins(image, path), Some(later.joins));
    assert_eq!(
        sessions.paths().joins(image, 0),
        Some(Lanes::new(&[0, 0]).unwrap())
    );
    assert_eq!(sessions.counters().solicits_answered, 1);
    // Bound with a binding: no holdoff, and the key is bound now.
    assert_eq!(
        sessions.solicit(key(3), 4 * MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::KeyBound)
    );
    // Other term parameters for the same identity: refused as on the
    // challenge path, consumed without a binding, held off.
    let nonce = solicited(sessions.solicit(key(4), 4 * MS, &mut nonces))
        .challenge
        .nonce;
    let mismatched = SetupAnswer {
        term: TermParams {
            term_length: 131_072,
            ..term()
        },
        ..answer(1, nonce)
    };
    assert_eq!(
        sessions.answer(key(4), &mismatched, 5 * MS, || true),
        AnswerOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    assert_eq!(
        sessions.solicit(key(4), 6 * MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::SolicitHoldoff)
    );
    let nonce = solicited(sessions.solicit(other_key(), 4 * MS, &mut nonces))
        .challenge
        .nonce;
    let other = SetupAnswer {
        alias: other_key().alias,
        ..answer(1, nonce)
    };
    assert_eq!(
        sessions.answer(other_key(), &other, 5 * MS, || true),
        AnswerOutcome::Dropped(Ignored::DuplicateIdentity)
    );
}

/// Solicits share the pending limits of challenges, and a holdoff table
/// full of unexpired keys refuses new SOLICITs until a row expires.
#[test]
fn solicits_are_bounded() {
    let config = SessionConfig {
        max_pending_challenges: 2,
        max_pending_per_source: 2,
        ..SessionConfig::default()
    };
    let mut sessions = table(one_shot(config));
    let mut nonces = Counter::default();
    solicited(sessions.solicit(key(1), 0, &mut nonces));
    solicited(sessions.solicit(key(3), 0, &mut nonces));
    assert_eq!(
        sessions.solicit(key(4), MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::ChallengeCapacity)
    );
    assert_eq!(
        sessions.announce(key(4), &announce(4), MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::ChallengeCapacity)
    );
    // Both expire at 1 s and are held off until 2 s: the table is full.
    sessions.timers(SECOND);
    assert_eq!(sessions.counters().solicits_expired, 2);
    assert_eq!(
        sessions.solicit(key(4), SECOND + SECOND / 2, &mut nonces),
        SolicitOutcome::Dropped(Ignored::HoldoffFull)
    );
    solicited(sessions.solicit(key(4), 2 * SECOND, &mut nonces));
}

/// #275 review: a solicited answer accepted and then refused at
/// `ImageReady` (the identity quarantined meanwhile) ended without a
/// binding: the key is held off.
#[test]
fn a_solicited_image_refused_at_ready_holds_off() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let bound = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = solicited(sessions.solicit(key(2), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(2), &answer(2, nonce), 3 * MS, || true));
    sessions.retire(bound, 4 * MS);
    // Late: past the challenge timeout.
    assert_eq!(
        sessions.image_ready(pending, 3 * MS + SECOND),
        ReadyOutcome::Release(pending)
    );
    assert_eq!(
        sessions.solicit(key(2), 3 * MS + SECOND, &mut nonces),
        SolicitOutcome::Dropped(Ignored::SolicitHoldoff)
    );
    // A challenged image refused at ready starts no holdoff.
    let nonce = challenged(sessions.announce(key(3), &announce(3), 5 * SECOND, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(3), &answer(3, nonce), 5 * SECOND, || true));
    assert_eq!(
        sessions.image_ready(pending, 7 * SECOND),
        ReadyOutcome::Release(pending)
    );
    solicited(sessions.solicit(key(3), 7 * SECOND, &mut nonces));
}

/// Mutants of the #275 review: a later path refused by a full path table
/// holds the key off; an identity challenged under another key, or active
/// with another lane count, is a duplicate; the per-source pending limit
/// applies to solicits.
#[test]
fn solicit_refusals_are_held_off_and_bounded() {
    let config = SessionConfig {
        max_paths: 1,
        max_pending_per_source: 2,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    install_on_key_one(&mut sessions, &mut nonces);
    // The image has its one path: a solicited later path is refused.
    let nonce = solicited(sessions.solicit(key(3), MS, &mut nonces))
        .challenge
        .nonce;
    assert!(matches!(
        sessions.answer(key(3), &answer(1, nonce), 2 * MS, || true),
        AnswerOutcome::Dropped(Ignored::PathRefused | Ignored::PathsFull)
    ));
    assert_eq!(
        sessions.solicit(key(3), 3 * MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::SolicitHoldoff)
    );
    // Another lane count for the active identity: a duplicate.
    let nonce = solicited(sessions.solicit(key(4), 3 * MS, &mut nonces))
        .challenge
        .nonce;
    let one_lane = SetupAnswer {
        joins: Lanes::new(&[0]).unwrap(),
        ..answer(1, nonce)
    };
    assert_eq!(
        sessions.answer(key(4), &one_lane, 4 * MS, || true),
        AnswerOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    // An identity challenged (not yet answered) under another key.
    challenged(sessions.announce(key(5), &announce(7), 5 * MS, &mut nonces));
    let nonce = solicited(sessions.solicit(key(6), 5 * MS, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(6), &answer(7, nonce), 6 * MS, || true),
        AnswerOutcome::Dropped(Ignored::DuplicateIdentity)
    );
    // Per source: key 5 and key 7 pend from 10.0.0.1; a third is refused.
    solicited(sessions.solicit(key(7), 7 * MS, &mut nonces));
    assert_eq!(
        sessions.solicit(key(8), 7 * MS, &mut nonces),
        SolicitOutcome::Dropped(Ignored::ChallengeCapacity)
    );
}

/// The holdoff table never grows past `max_pending_challenges` and
/// reuses expired rows.
#[test]
fn the_holdoff_table_reuses_rows_and_never_grows() {
    let config = SessionConfig {
        max_pending_challenges: 2,
        max_pending_per_source: 2,
        ..SessionConfig::default()
    };
    let mut sessions = table(one_shot(config));
    let mut nonces = Counter::default();
    let capacity = sessions.holdoffs.capacity();
    solicited(sessions.solicit(key(1), 0, &mut nonces));
    solicited(sessions.solicit(key(2), 0, &mut nonces));
    sessions.timers(SECOND);
    assert_eq!(sessions.holdoffs.len(), 2);
    // Both rows expire at 2 s; key 3 reuses one when its entry ends.
    solicited(sessions.solicit(key(3), 2 * SECOND, &mut nonces));
    sessions.timers(3 * SECOND);
    assert_eq!(sessions.holdoffs.len(), 2);
    assert_eq!(sessions.holdoffs.capacity(), capacity);
    assert_eq!(
        sessions.solicit(key(3), 3 * SECOND, &mut nonces),
        SolicitOutcome::Dropped(Ignored::SolicitHoldoff)
    );
}

/// A holdoff for a new key while every row is unexpired records nothing:
/// the table never grows past `max_pending_challenges`, and the new key
/// is not held off.
#[test]
fn a_full_holdoff_table_records_nothing() {
    let config = SessionConfig {
        max_pending_challenges: 2,
        max_pending_per_source: 2,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    let capacity = sessions.holdoffs.capacity();
    sessions.hold_off(key(1), 0);
    sessions.hold_off(key(2), 0);
    sessions.hold_off(key(3), MS);
    assert_eq!(sessions.holdoffs.len(), 2);
    assert_eq!(sessions.holdoffs.capacity(), capacity);
    assert_eq!(sessions.held_off(&key(3), MS), (false, true));
    // A held key's row is renewed in place.
    sessions.hold_off(key(1), 2 * MS);
    assert_eq!(sessions.holdoffs.len(), 2);
}

/// ACS 15956: the solicit path does not sweep (its scan is not bounded by
/// what it frees). With the pending limit reached by expired entries, DATA
/// is refused until the timer duty frees them.
#[test]
fn the_solicit_path_does_not_sweep() {
    let config = SessionConfig {
        max_pending_challenges: 2,
        max_pending_per_source: 2,
        ..SessionConfig::default()
    };
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    solicited(sessions.solicit(key(1), 0, &mut nonces));
    challenged(sessions.announce(key(2), &announce(2), 0, &mut nonces));
    // Both expired, not yet freed.
    assert_eq!(
        sessions.solicit(key(3), 2 * SECOND, &mut nonces),
        SolicitOutcome::Dropped(Ignored::ChallengeCapacity)
    );
    let counters = sessions.counters();
    assert_eq!(
        (counters.solicits_expired, counters.challenges_expired),
        (0, 0)
    );
    sessions.timers(2 * SECOND);
    solicited(sessions.solicit(key(3), 2 * SECOND, &mut nonces));
}

/// T10 (contract-traceability-phase-2.md, "Challenge lifecycle"): two live
/// challenges, on two keys of two publications, answered in reverse order.
/// Each answer is checked against its own challenge, both images install
/// with their own slots, and a copy of either answer after its install is
/// dropped and counted once, with no second image.
#[test]
fn two_live_challenges_answered_out_of_order_both_install() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let other = Identity {
        registration_id: 4,
        ..identity(1)
    };
    let first = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces));
    let second = challenged(sessions.announce(
        key(2),
        &SetupAnnounce {
            identity: other,
            ..announce(1)
        },
        MS,
        &mut nonces,
    ));
    assert_ne!(first.challenge.nonce, second.challenge.nonce);
    assert_eq!(sessions.counters().challenges, 2);
    let first_answer = answer(1, first.challenge.nonce);
    let second_answer = SetupAnswer {
        identity: other,
        ..answer(1, second.challenge.nonce)
    };
    // Crossed nonces answer neither challenge.
    assert_eq!(
        sessions.answer(key(1), &answer(1, second.challenge.nonce), 2 * MS, || true),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    // Answered in reverse order.
    let pending_second = accepted(sessions.answer(key(2), &second_answer, 3 * MS, || true));
    let pending_first = accepted(sessions.answer(key(1), &first_answer, 4 * MS, || true));
    assert_ne!(pending_first.slot, pending_second.slot);
    let ReadyOutcome::Installed(installed_second) = sessions.image_ready(pending_second, 5 * MS)
    else {
        panic!("the second did not install");
    };
    let ReadyOutcome::Installed(installed_first) = sessions.image_ready(pending_first, 6 * MS)
    else {
        panic!("the first did not install");
    };
    assert_eq!(sessions.lookup(&key(1)), Some(installed_first));
    assert_eq!(sessions.lookup(&key(2)), Some(installed_second));
    // A copy of each answer after its install: dropped, counted once each.
    let dropped = sessions.counters().dropped;
    for (key, copy) in [(key(1), &first_answer), (key(2), &second_answer)] {
        assert!(matches!(
            sessions.answer(key, copy, 7 * MS, || true),
            AnswerOutcome::Dropped(_)
        ));
    }
    assert_eq!(sessions.counters().dropped, dropped + 2);
    assert_eq!(sessions.counters().installed, 2);
    assert_eq!(sessions.counters().challenges, 2, "no new challenge");
}

/// Guarded reopen step (2), decision B: a publication's next incarnation
/// keeps its alias, so its SETUP arrives on the key the old incarnation's
/// image is bound to. While that image is bound, it is refused; once the
/// image retires, it is accepted on the same key and installs; the retired
/// old identity stays rejected for `alias_quarantine`, on that key too.
#[test]
fn a_next_incarnation_binds_its_key_once_the_old_image_retired() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let nonce = challenged(sessions.announce(key(1), &announce(1), 0, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(1, nonce), MS, || true));
    let ReadyOutcome::Installed(old) = sessions.image_ready(pending, 2 * MS) else {
        panic!("not installed");
    };
    // Incarnation 2 while incarnation 1's image is bound: refused.
    assert_eq!(
        sessions.announce(key(1), &announce(2), 3 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundOtherIdentity)
    );
    // The old image retires (its liveness ran out).
    assert!(sessions.retire(old, SECOND));
    assert_eq!(sessions.lookup(&key(1)), None);
    // Incarnation 1 stays rejected for the quarantine, on its own key.
    assert_eq!(
        sessions.announce(key(1), &announce(1), 2 * SECOND, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::Quarantined)
    );
    // Incarnation 2 is accepted on the same key and installs.
    let nonce = challenged(sessions.announce(key(1), &announce(2), 2 * SECOND, &mut nonces))
        .challenge
        .nonce;
    let pending = accepted(sessions.answer(key(1), &answer(2, nonce), 2 * SECOND + MS, || true));
    let ReadyOutcome::Installed(new) = sessions.image_ready(pending, 2 * SECOND + 2 * MS) else {
        panic!("not installed");
    };
    assert_eq!(sessions.lookup(&key(1)), Some(new));
    // And its own repeats are ignored as the bound identity.
    assert_eq!(
        sessions.announce(key(1), &announce(2), 3 * SECOND, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::BoundSameIdentity)
    );
    // Before the quarantine passes, incarnation 1 is still refused.
    assert_eq!(
        sessions.announce(key(2), &announce(1), 10 * SECOND, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::Quarantined)
    );
}

/// A solicit entry sent once and ended at `setup_challenge_timeout`, as
/// before plan 164: the tests of the entry's other rules, retries apart.
fn one_shot(config: SessionConfig) -> SessionConfig {
    SessionConfig {
        solicit_attempts: 1,
        solicit_retry_initial: config.setup_challenge_timeout,
        ..config
    }
}

/// Plan 164: an unanswered SOLICIT is due a retry after 50 ms, the wait
/// doubling (at 50, 150, 350, 750 and 1 550 ms), six SOLICITs at most;
/// the retry window, 2 s from the first, then ends the entry without a
/// binding and the key is held off.
#[test]
fn an_unanswered_solicit_is_retried_with_backoff() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let outcome = sessions.solicit(key(1), 0, &mut nonces);
    sent(&mut sessions, outcome);
    let mut due = Vec::with_capacity(4);
    let due_at = |sessions: &ReceiveSessions, due: &mut Vec<BindingKey>, at| {
        due.clear();
        sessions.due_solicits(at, due);
        !due.is_empty()
    };
    let mut at = 0;
    for wait in [50 * MS, 100 * MS, 200 * MS, 400 * MS, 800 * MS] {
        assert!(
            !due_at(&sessions, &mut due, at + wait - 1),
            "not before {wait}"
        );
        at += wait;
        assert!(due_at(&sessions, &mut due, at), "due at {at}");
        assert!(sessions.retry_solicit(&key(1)).is_some());
        sessions.solicit_retried(&key(1), at);
    }
    assert_eq!(at, 1_550 * MS);
    assert_eq!(
        sessions.counters().solicit_retries,
        5,
        "six SOLICITs in all"
    );
    // No seventh: the attempts are spent; the window ends the entry.
    assert!(!due_at(&sessions, &mut due, at + SECOND));
    sessions.timers(2 * SECOND - 1);
    assert_eq!(sessions.counters().solicits_expired, 0);
    sessions.timers(2 * SECOND);
    assert_eq!(sessions.counters().solicits_expired, 1);
    assert_eq!(
        sessions.solicit(key(1), 2 * SECOND + 1, &mut nonces),
        SolicitOutcome::Dropped(Ignored::SolicitHoldoff)
    );
}

/// Plan 164: every retry carries the entry's nonce, so an ANSWER to the
/// first SOLICIT that arrives after a retry still binds (an RTT above the
/// 50 ms first wait); a replay then finds no challenge.
#[test]
fn an_answer_to_the_first_solicit_binds_after_a_retry() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let outcome = sessions.solicit(key(1), 0, &mut nonces);
    let first = sent(&mut sessions, outcome);
    let retry = sessions.retry_solicit(&key(1)).unwrap();
    assert_eq!(retry.challenge, first.challenge, "the same nonce");
    sessions.solicit_retried(&key(1), 50 * MS);
    let late = answer(1, first.challenge.nonce);
    assert!(matches!(
        sessions.answer(key(1), &late, 200 * MS, || true),
        AnswerOutcome::CreateImage { .. }
    ));
    assert!(matches!(
        sessions.answer(key(1), &late, 210 * MS, || true),
        AnswerOutcome::Dropped(_)
    ));
}

/// Plan 164: retries the rates refuse are not attempts, but no entry
/// retries past `solicit_retry_window` (2 s) from its first SOLICIT.
#[test]
fn refused_retries_end_at_the_retry_window() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let outcome = sessions.solicit(key(1), 0, &mut nonces);
    sent(&mut sessions, outcome);
    let mut due = Vec::with_capacity(4);
    let mut at = 0;
    let mut refused = 0;
    while at < 3 * SECOND {
        at += 10 * MS;
        due.clear();
        sessions.due_solicits(at, &mut due);
        if !due.is_empty() {
            sessions.solicit_refused(&key(1), at);
            refused += 1;
        }
        sessions.timers(at);
    }
    assert!(refused > 0, "retries were due");
    assert_eq!(
        sessions.counters().solicit_retries,
        0,
        "none counted as an attempt"
    );
    assert_eq!(sessions.counters().solicit_retries_refused, refused);
    assert_eq!(
        sessions.counters().solicits_expired,
        1,
        "ended by the window"
    );
    due.clear();
    sessions.due_solicits(3 * SECOND, &mut due);
    assert!(due.is_empty());
}

/// H8 R5-04 (EST-13, BUD-4): a table at the authenticated profile's hard
/// ceilings (ADR-0086 section 6: 256 pending challenges per driver, 8 per
/// source address, one current entry per key) holds exactly 8 challenges
/// per source and 256 in all; a ninth from one source and a 257th from a
/// new source are dropped and counted, never allocated; a repeated
/// announcement of a pending key keeps its one entry, and a changed one
/// replaces it in place.
#[test]
fn an_authenticated_challenge_table_holds_the_profile_ceilings_exactly() {
    let config = SessionConfig {
        max_images: 512,
        max_pending_challenges: AUTH_MAX_PENDING_CHALLENGES,
        max_pending_per_source: AUTH_MAX_PENDING_PER_SOURCE,
        ..SessionConfig::default()
    };
    assert!(config.within_auth_ceilings());
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    let entry = |ip: u8, port: u16| {
        let key = BindingKey {
            source: SocketAddr::from(([10, 0, 1, ip], port)),
            ..key(port)
        };
        let mut ann = announce(u64::from(ip) * 100 + u64::from(port));
        ann.alias = key.alias;
        (key, ann)
    };
    let sources = u8::try_from(AUTH_MAX_PENDING_CHALLENGES / AUTH_MAX_PENDING_PER_SOURCE).unwrap();
    let per_source = u16::try_from(AUTH_MAX_PENDING_PER_SOURCE).unwrap();
    for ip in 1..=sources {
        for port in 1..=per_source {
            let (key, ann) = entry(ip, port);
            challenged(sessions.announce(key, &ann, 0, &mut nonces));
        }
        // A ninth key from the same source address.
        let (key, ann) = entry(ip, per_source + 1);
        assert_eq!(
            sessions.announce(key, &ann, 0, &mut nonces),
            AnnounceOutcome::Dropped(Ignored::ChallengeCapacity),
            "per source, source {ip}"
        );
    }
    assert_eq!(sessions.pending(None), AUTH_MAX_PENDING_CHALLENGES);
    // A 257th from a source with nothing pending.
    let (key, ann) = entry(sources + 1, 1);
    assert_eq!(
        sessions.announce(key, &ann, 0, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::ChallengeCapacity),
        "global"
    );
    // One current entry per key: a repeated announcement resends the
    // same challenge after the resend interval, a changed one replaces
    // the entry; neither takes a second one.
    let (key, ann) = entry(1, 1);
    let resend = challenged(sessions.announce(key, &ann, SECOND / 2, &mut nonces));
    let mut changed = ann;
    changed.lane_count = 1;
    let replaced = challenged(sessions.announce(key, &changed, SECOND / 2 + MS, &mut nonces));
    assert_ne!(resend.challenge.nonce, replaced.challenge.nonce);
    assert_eq!(sessions.pending(None), AUTH_MAX_PENDING_CHALLENGES);
    assert_eq!(
        sessions.pending(Some(key.source)),
        AUTH_MAX_PENDING_PER_SOURCE
    );
    assert_eq!(
        sessions
            .ignored_counts()
            .seen()
            .find(|(reason, _)| *reason == Ignored::ChallengeCapacity)
            .map(|(_, count)| count),
        Some(u64::from(sources) + 1)
    );
}

/// H8 R5-04: configurations at and above the profile ceilings: only a
/// table within both is within the authenticated ceilings (the conductor
/// refuses a protected channel otherwise; `net/wire/tests/challenge_ceilings.rs`).
#[test]
fn the_authenticated_ceilings_are_checked() {
    let at = SessionConfig {
        max_images: 1024,
        max_pending_challenges: AUTH_MAX_PENDING_CHALLENGES,
        max_pending_per_source: AUTH_MAX_PENDING_PER_SOURCE,
        ..SessionConfig::default()
    };
    assert!(at.within_auth_ceilings());
    assert!(SessionConfig::default().within_auth_ceilings());
    for above in [
        SessionConfig {
            max_pending_challenges: AUTH_MAX_PENDING_CHALLENGES + 1,
            ..at
        },
        SessionConfig {
            max_pending_per_source: AUTH_MAX_PENDING_PER_SOURCE + 1,
            ..at
        },
    ] {
        // A valid table for a trusted channel, above the ceilings.
        assert!(ReceiveSessions::new(above, BOOT).is_ok());
        assert!(!above.within_auth_ceilings(), "{above:?}");
    }
}

/// karyos#1610: when all `max_paths` places are occupied, a new address of
/// the same image evicts the longest-silent place once it has been silent
/// for `path_evict_silent` and reports it as lost; when all places are
/// live, a new address is still refused with `Ignored::PathsFull`.
#[test]
fn a_silent_path_is_evicted_on_announce_and_answer_when_full() {
    let mut sessions = table(SessionConfig {
        max_paths: 4,
        path_liveness_timeout: 10_000 * MS,
        path_evict_silent: 1_000 * MS,
        ..SessionConfig::default()
    });
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    for (k, at) in [(2, 100 * MS), (3, 200 * MS), (4, 300 * MS)] {
        let nonce = challenged(sessions.announce(key(k), &announce(1), at, &mut nonces))
            .challenge
            .nonce;
        assert!(matches!(
            sessions.answer(key(k), &answer(1, nonce), at + MS, || true),
            AnswerOutcome::PathBound { image: got, .. } if got == image
        ));
    }
    // Keep paths 1..=3 live within `path_evict_silent` while key(1) stays silent since 1 * MS.
    for k in [2, 3, 4] {
        assert!(sessions.paths_mut().path_hb(key(k), 900 * MS).is_some());
    }
    // Before 1 s has passed for key(1), a 5th address is refused with PathsFull.
    assert_eq!(
        sessions.announce(key(5), &announce(1), 950 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::PathsFull)
    );
    // Once key(1) has been silent for >= 1 s, key(5) is challenged and evicts key(1).
    let nonce = challenged(sessions.announce(key(5), &announce(1), 1_050 * MS, &mut nonces))
        .challenge
        .nonce;
    let mut lost = Vec::new();
    let outcome = sessions.answer_with(
        key(5),
        &answer(1, nonce),
        1_060 * MS,
        || true,
        |slot, path, k| lost.push((slot, path, k)),
    );
    assert_eq!(outcome, AnswerOutcome::PathBound { image, path: 0 });
    assert_eq!(lost, vec![(image, 0, key(1))]);
    assert_eq!(sessions.paths().lookup(key(1)), None);
    assert_eq!(sessions.paths().lookup(key(5)), Some((image, 0)));

    // With all 4 paths live again, a 6th address is refused with PathsFull and loses no path.
    for k in [2, 3, 4, 5] {
        assert!(sessions.paths_mut().path_hb(key(k), 1_200 * MS).is_some());
    }
    assert_eq!(
        sessions.announce(key(6), &announce(1), 1_300 * MS, &mut nonces),
        AnnounceOutcome::Dropped(Ignored::PathsFull)
    );
    assert_eq!(sessions.paths().live(image), 4);
}

/// karyos#1610: on 4 paths, moving 1 path or moving all 4 paths rebinds
/// after `path_evict_silent` while keeping the same image.
#[test]
fn four_path_one_move_and_all_move_keep_same_image() {
    let mut sessions = table(SessionConfig {
        max_paths: 4,
        path_liveness_timeout: 10_000 * MS,
        path_evict_silent: 1_000 * MS,
        ..SessionConfig::default()
    });
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    for k in 2..=4 {
        let nonce = challenged(sessions.announce(key(k), &announce(1), 10 * MS, &mut nonces))
            .challenge
            .nonce;
        assert!(matches!(
            sessions.answer(key(k), &answer(1, nonce), 11 * MS, || true),
            AnswerOutcome::PathBound { .. }
        ));
    }
    // 1 path moves: key(1) goes silent while 2, 3, 4 stay live; after 1 s, key(10) rebinds.
    for k in 2..=4 {
        assert!(sessions.paths_mut().path_hb(key(k), 900 * MS).is_some());
    }
    let nonce = challenged(sessions.announce(key(10), &announce(1), 1_050 * MS, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(10), &answer(1, nonce), 1_051 * MS, || true),
        AnswerOutcome::PathBound { image, path: 0 }
    );
    // All 4 paths move together: after 1 s of silence, 4 new addresses replace them on the same image.
    for (idx, k) in (11..=14).enumerate() {
        let nonce = challenged(sessions.announce(key(k), &announce(1), 2_100 * MS, &mut nonces))
            .challenge
            .nonce;
        let outcome = sessions.answer(key(k), &answer(1, nonce), 2_101 * MS, || true);
        assert!(
            matches!(
                outcome,
                AnswerOutcome::PathBound { image: got, path } if got == image && path < 4
            ),
            "move {idx}: {outcome:?}"
        );
        assert_eq!(sessions.paths().lookup(key(k)).map(|(i, _)| i), Some(image));
    }
    assert_eq!(sessions.counters().installed, 1);
    assert_eq!(sessions.paths().live(image), 4);
}

/// An image on `key(1)` and `key(2)`, of which only the later one had a
/// PATH_HB at `SECOND`: the first path is silent from then on.
fn with_a_silent_path(config: SessionConfig) -> (ReceiveSessions, Counter, SlotRef) {
    let mut sessions = table(config);
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    let nonce = challenged(sessions.announce(key(2), &announce(1), 2 * MS, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(
        sessions.answer(key(2), &answer(1, nonce), 3 * MS, || true),
        AnswerOutcome::PathBound { image, path: 1 }
    );
    assert!(sessions.paths_mut().path_hb(key(2), SECOND).is_some());
    (sessions, nonces, image)
}

/// karyos#1639: a SETUP from a path that has been silent for
/// `path_evict_silent` is challenged; the SETUP renews nothing, and the
/// answer renews the path in its place. A path with evidence is not
/// challenged, nor is one before its limit.
#[test]
fn only_the_answer_to_a_fresh_challenge_renews_a_silent_path() {
    let (mut sessions, mut nonces, image) = with_a_silent_path(SessionConfig::default());
    let bound = AnnounceOutcome::Dropped(Ignored::BoundSameIdentity);
    // Its last evidence was at 1 ms.
    let early = sessions.announce(key(1), &announce(1), SECOND, &mut nonces);
    assert_eq!(early, bound, "not silent for long enough");
    let at = SECOND + MS;
    let healthy = sessions.announce(key(2), &announce(1), at, &mut nonces);
    assert_eq!(healthy, bound, "a path with evidence");
    let nonce = challenged(sessions.announce(key(1), &announce(1), at, &mut nonces))
        .challenge
        .nonce;
    assert_eq!(sessions.paths().last_fresh(key(1)), Some(MS), "by a SETUP");
    let mut reserved = false;
    let answered = sessions.answer(key(1), &answer(1, nonce), at + MS, || {
        reserved = true;
        true
    });
    assert_eq!(answered, AnswerOutcome::PathRenewed { image, path: 0 });
    assert!(!reserved, "a path reserves no chain");
    assert_eq!(sessions.paths().last_fresh(key(1)), Some(at + MS));
    assert_eq!(sessions.paths().live(image), 2);
    let counters = sessions.paths().counters();
    assert_eq!((counters.bound, counters.renewed), (2, 1));
    assert_eq!(counters.lost, 0);
    // The nonce is spent, and the path is not silent any more.
    let again = sessions.answer(key(1), &answer(1, nonce), at + 2 * MS, || true);
    assert_eq!(again, AnswerOutcome::Dropped(Ignored::NoChallenge));
    let healthy = sessions.announce(key(1), &announce(1), at + 2 * MS, &mut nonces);
    assert_eq!(healthy, bound);
}

/// karyos#1639: PATH_HBs alone keep an idle path from being challenged, for
/// much longer than `path_evict_silent` and with one of them lost at times.
#[test]
fn an_idle_path_with_path_heartbeats_is_not_challenged() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let image = install_on_key_one(&mut sessions, &mut nonces);
    for tick in 1..=50 {
        let at = tick * 100 * MS;
        // Asked just before the evidence, when the path has been quiet longest.
        assert_eq!(
            sessions.announce(key(1), &announce(1), at, &mut nonces),
            AnnounceOutcome::Dropped(Ignored::BoundSameIdentity),
            "tick {tick}"
        );
        if tick % 7 != 0 {
            assert_eq!(sessions.paths_mut().path_hb(key(1), at), Some((image, 0)));
        }
    }
    assert_eq!(sessions.counters().challenges, 1, "the first one only");
}

/// karyos#1639: SETUPs without a right answer keep no silent path alive: it
/// ends at `path_liveness_timeout` as before. Another identity, other term
/// parameters or lanes get no challenge at all.
#[test]
fn a_silent_path_ends_without_a_right_answer() {
    let (mut sessions, mut nonces, image) = with_a_silent_path(SessionConfig::default());
    let at = SECOND + MS;
    let mut lanes = announce(1);
    lanes.lane_count += 1;
    let mut geometry = announce(1);
    geometry.term.term_length *= 2;
    // The publisher's driver after a restart: only its driver id differs.
    let mut restarted = announce(1);
    restarted.identity.driver_id[1] ^= 1;
    for (other, reason) in [
        (restarted, Ignored::BoundOtherIdentity),
        (announce(2), Ignored::BoundOtherIdentity),
        (lanes, Ignored::BoundSameIdentity),
        (geometry, Ignored::BoundSameIdentity),
    ] {
        let outcome = sessions.announce(key(1), &other, at, &mut nonces);
        assert_eq!(outcome, AnnounceOutcome::Dropped(reason));
    }
    let nonce = challenged(sessions.announce(key(1), &announce(1), at, &mut nonces))
        .challenge
        .nonce;
    let mut boot = answer(1, nonce);
    boot.challenge.receiver_boot_id[0] ^= 1;
    for wrong in [answer(1, [nonce[0] ^ 1, nonce[1]]), answer(2, nonce), boot] {
        let outcome = sessions.answer(key(1), &wrong, at + MS, || true);
        assert_eq!(outcome, AnswerOutcome::Dropped(Ignored::Mismatch));
    }
    let late = sessions.answer(key(1), &answer(1, nonce), at + SECOND, || true);
    assert_eq!(late, AnswerOutcome::Dropped(Ignored::Expired));
    assert_eq!(sessions.paths().last_fresh(key(1)), Some(MS));
    // A SETUP every 100 ms up to the end.
    for tick in 21..100 {
        let _ = sessions.announce(key(1), &announce(1), tick * 100 * MS, &mut nonces);
    }
    assert!(sessions.paths_mut().path_hb(key(2), 9 * SECOND).is_some());
    let _ = sessions.timers(10 * SECOND + MS);
    assert_eq!(sessions.paths().lookup(key(1)), None);
    assert_eq!(sessions.paths().live(image), 1);
    assert_eq!(sessions.paths().counters().renewed, 0);
}

/// karyos#1639: a path that ended while its challenge was out is bound by the
/// answer as any new one, not renewed.
#[test]
fn a_path_that_ended_before_its_answer_is_bound_as_a_new_one() {
    let (mut sessions, mut nonces, image) = with_a_silent_path(SessionConfig::default());
    let at = 10 * SECOND;
    let nonce = challenged(sessions.announce(key(1), &announce(1), at, &mut nonces))
        .challenge
        .nonce;
    assert!(sessions.paths_mut().path_hb(key(2), at).is_some());
    let _ = sessions.timers(at + MS);
    assert_eq!(sessions.paths().lookup(key(1)), None);
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), at + 2 * MS, || true),
        AnswerOutcome::PathBound { image, path: 0 }
    );
    let counters = sessions.paths().counters();
    assert_eq!((counters.bound, counters.renewed), (3, 0));
}

/// karyos#1639: a renewed path has the joins of its new answer, and the other
/// path keeps its own.
#[test]
fn a_renewed_path_records_its_new_joins() {
    let (mut sessions, mut nonces, image) = with_a_silent_path(SessionConfig::default());
    let at = SECOND + MS;
    let nonce = challenged(sessions.announce(key(1), &announce(1), at, &mut nonces))
        .challenge
        .nonce;
    let joins = Lanes::new(&[4096, 8192]).unwrap();
    let renewing = SetupAnswer {
        joins,
        ..answer(1, nonce)
    };
    assert_eq!(
        sessions.answer(key(1), &renewing, at + MS, || true),
        AnswerOutcome::PathRenewed { image, path: 0 }
    );
    assert_eq!(sessions.paths().joins(image, 0), Some(joins));
    assert_eq!(sessions.paths().joins(image, 1), Lanes::new(&[0, 0]).ok());
}

/// karyos#1639: once the image has retired, the answer to the challenge of
/// its silent path binds nothing: the old identity is in its quarantine.
#[test]
fn a_silent_paths_answer_after_its_image_retired_is_refused() {
    let (mut sessions, mut nonces, image) = with_a_silent_path(SessionConfig::default());
    let at = 3 * SECOND;
    let nonce = challenged(sessions.announce(key(1), &announce(1), at, &mut nonces))
        .challenge
        .nonce;
    assert!(sessions.retire(image, at + MS));
    assert_eq!(
        sessions.answer(key(1), &answer(1, nonce), at + 2 * MS, || true),
        AnswerOutcome::Dropped(Ignored::Quarantined)
    );
    assert_eq!(sessions.paths().lookup(key(1)), None);
    assert_eq!(sessions.paths().counters().renewed, 0);
}

/// karyos#1639: a renewed path needs no free place and takes nobody else's.
#[test]
fn a_silent_path_is_renewed_when_the_paths_are_full() {
    let (mut sessions, mut nonces, image) = with_a_silent_path(SessionConfig {
        max_paths: 2,
        ..SessionConfig::default()
    });
    let at = 3 * SECOND;
    let nonce = challenged(sessions.announce(key(1), &announce(1), at, &mut nonces))
        .challenge
        .nonce;
    let mut lost = 0;
    let outcome = sessions.answer_with(
        key(1),
        &answer(1, nonce),
        at + MS,
        || true,
        |_, _, _| lost += 1,
    );
    assert_eq!(outcome, AnswerOutcome::PathRenewed { image, path: 0 });
    assert_eq!(lost, 0);
    // The other one, silent too, still has its place.
    assert_eq!(sessions.paths().lookup(key(2)), Some((image, 1)));
}

/// karyos#1639: one challenge at a time for an identity, for a silent path
/// too; and an encrypted image's SETUP asks for none.
#[test]
fn a_silent_path_keeps_the_other_refusals() {
    let (mut sessions, mut nonces, _) = with_a_silent_path(SessionConfig::default());
    let at = 2 * SECOND;
    let encrypted = sessions.announce_with(
        key(1),
        &announce(1),
        at,
        &mut nonces,
        false,
        BootId::Process,
    );
    assert_eq!(
        encrypted,
        AnnounceOutcome::Dropped(Ignored::BoundSameIdentity)
    );
    let _ = challenged(sessions.announce(key(3), &announce(1), at, &mut nonces));
    let second = sessions.announce(key(1), &announce(1), at, &mut nonces);
    assert_eq!(second, AnnounceOutcome::Dropped(Ignored::DuplicateIdentity));
    // Until that one expires.
    let _ = sessions.timers(at + SECOND);
    let _ = challenged(sessions.announce(key(1), &announce(1), at + SECOND, &mut nonces));
}

/// karyos#1639: two publications of one source address have a path each. The
/// evidence of one keeps the other's from nothing, and so does its renewal.
#[test]
fn the_silence_of_a_path_is_its_own_publications() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let _ = install_on_key_one(&mut sessions, &mut nonces);
    let second = BindingKey {
        alias: other_key().alias,
        ..key(1)
    };
    let setup = SetupAnnounce {
        alias: second.alias,
        ..announce(2)
    };
    let nonce = challenged(sessions.announce(second, &setup, 0, &mut nonces))
        .challenge
        .nonce;
    let reply = SetupAnswer {
        alias: second.alias,
        ..answer(2, nonce)
    };
    let pending = accepted(sessions.answer(second, &reply, MS, || true));
    let _ = sessions.image_ready(pending, MS);
    let at = 2 * SECOND;
    assert!(sessions.paths_mut().path_hb(second, at).is_some());
    let healthy = sessions.announce(second, &setup, at, &mut nonces);
    assert_eq!(
        healthy,
        AnnounceOutcome::Dropped(Ignored::BoundSameIdentity)
    );
    let nonce = challenged(sessions.announce(key(1), &announce(1), at, &mut nonces))
        .challenge
        .nonce;
    let _ = sessions.answer(key(1), &answer(1, nonce), at + MS, || true);
    assert_eq!(sessions.paths().last_fresh(key(1)), Some(at + MS));
    assert_eq!(sessions.paths().last_fresh(second), Some(at));
}

/// An establishment with a boot id of its own: its resends repeat it, its
/// image keeps it, only an answer that names it is taken, and the next one has
/// another (karyos#1776). While the last image is quarantined, DATA asks for
/// no setup.
#[test]
fn an_establishment_keeps_its_own_boot_id() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let first = challenged(sessions.announce_with(
        key(1),
        &announce(1),
        0,
        &mut nonces,
        false,
        BootId::Window,
    ));
    let own = first.challenge.receiver_boot_id;
    assert_ne!(own, BOOT);
    let resent = challenged(sessions.announce_with(
        key(1),
        &announce(1),
        500 * MS,
        &mut nonces,
        false,
        BootId::Window,
    ));
    assert_eq!(first, resent);
    let of = |challenge: ChallengeBlock| SetupAnswer {
        challenge,
        ..answer(1, challenge.nonce)
    };
    let process = ChallengeBlock {
        receiver_boot_id: BOOT,
        ..first.challenge
    };
    assert_eq!(
        sessions.answer(key(1), &of(process), 501 * MS, || true),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    let outcome = sessions.answer(key(1), &of(first.challenge), 502 * MS, || true);
    assert!(
        matches!(outcome, AnswerOutcome::CreateImage { boot_id, .. } if boot_id == own),
        "{outcome:?}"
    );
    let ReadyOutcome::Installed(image) = sessions.image_ready(accepted(outcome), 503 * MS) else {
        panic!("not installed");
    };
    assert_eq!(
        sessions.image_pair(image),
        Some((own, first.challenge.nonce))
    );
    assert_eq!(sessions.boot_id(), BOOT, "the process keeps its own");

    let quarantine = sessions.config.alias_quarantine;
    assert!(sessions.retire(image, SECOND));
    sessions.storage_reclaimed(image);
    let drawn = nonces.next;
    assert_eq!(
        sessions.solicit_with(key(1), SECOND + quarantine - 1, &mut nonces, BootId::Window),
        SolicitOutcome::Dropped(Ignored::Quarantined)
    );
    assert_eq!(nonces.next, drawn);
    let outcome = sessions.solicit_with(key(1), SECOND + quarantine, &mut nonces, BootId::Window);
    let next = sent(&mut sessions, outcome);
    assert_ne!(next.challenge.receiver_boot_id, own);
    assert_ne!(next.challenge.receiver_boot_id, BOOT);
    assert_eq!(sessions.retry_solicit(&key(1)), Some(next));
}

fn asked(
    sessions: &mut ReceiveSessions,
    port: u16,
    now: u64,
    nonces: &mut Counter,
    own: BootId,
) -> ChallengeBlock {
    let outcome = sessions.solicit_with(key(port), now, nonces, own);
    sent(sessions, outcome).challenge
}

/// The publication's announcement keeps the boot id and the nonce of the
/// SOLICIT it answers to, on every path; the next window has others.
#[test]
fn a_window_has_one_boot_id_and_nonce() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let own = BootId::Window;
    let first = asked(&mut sessions, 1, 0, &mut nonces, own);
    assert_ne!(first.receiver_boot_id, first.nonce);
    let other = asked(&mut sessions, 2, MS, &mut nonces, own);
    assert_eq!(first, other, "another path");
    let announced =
        challenged(sessions.announce_with(key(1), &announce(1), MS, &mut nonces, false, own));
    assert_eq!(announced.challenge, first);
    let ended = 3 * SECOND;
    let next =
        challenged(sessions.announce_with(key(1), &announce(1), ended, &mut nonces, false, own));
    assert_ne!(next.challenge.receiver_boot_id, first.receiver_boot_id);
    assert_ne!(next.challenge.nonce, first.nonce);
    assert!(!sessions.holds(first.receiver_boot_id, ended));
    let late = SetupAnswer {
        challenge: first,
        ..answer(1, first.nonce)
    };
    assert_eq!(
        sessions.answer(key(1), &late, ended, || true),
        AnswerOutcome::Dropped(Ignored::Mismatch)
    );
    let reply = SetupAnswer {
        challenge: next.challenge,
        ..late
    };
    accepted(sessions.answer(key(1), &reply, ended, || true));
}

/// A given boot id stays over windows, each with a nonce of its own; the
/// announcement a SOLICIT is answered with keeps both.
#[test]
fn a_kept_boot_id_has_a_nonce_for_each_window() {
    const KEPT: [u64; 2] = [40, 41];
    let own = BootId::Kept(KEPT);
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let first = asked(&mut sessions, 1, 0, &mut nonces, own);
    let announced =
        challenged(sessions.announce_with(key(1), &announce(1), MS, &mut nonces, false, own));
    assert_eq!(announced.challenge, first);
    let next = challenged(sessions.announce_with(
        key(1),
        &announce(1),
        SECOND + MS,
        &mut nonces,
        false,
        own,
    ));
    assert_eq!(first.receiver_boot_id, KEPT);
    assert_eq!(next.challenge.receiver_boot_id, KEPT);
    assert_ne!(next.challenge.nonce, first.nonce);

    // Asked under the boot id of one publication, announced by another.
    let mut sessions = table(SessionConfig::default());
    let asked = asked(&mut sessions, 1, 0, &mut nonces, own);
    let other = challenged(sessions.announce_with(
        key(1),
        &announce(2),
        MS,
        &mut nonces,
        false,
        BootId::Fresh,
    ));
    assert_ne!(other.challenge.receiver_boot_id, KEPT);
    assert_ne!(other.challenge.nonce, asked.nonce);
}

/// An authenticated unicast image has the path it was established on. From
/// another source, or at another endpoint, the publication's announcement is
/// sent nothing and takes no place, whatever is subscribed there, and the
/// publication is asked for no setup. The image goes on.
#[test]
fn an_authenticated_unicast_image_has_one_path() {
    let unicast = [BootId::Window, BootId::Given([50, 51])];
    let multicast = [BootId::Kept([40, 41]), BootId::Fresh];
    for own in unicast {
        let mut sessions = table(SessionConfig::default());
        let mut nonces = Counter::default();
        let image = image_of(&mut sessions, &mut nonces, own);
        let drawn = nonces.next;
        for other in [key(2), at_another_endpoint()] {
            for there in unicast.into_iter().chain(multicast) {
                let outcome =
                    sessions.announce_with(other, &announce(1), 3 * MS, &mut nonces, false, there);
                assert_eq!(outcome, AnnounceOutcome::Dropped(Ignored::SinglePath));
            }
            for there in unicast {
                let outcome = sessions.solicit_with(other, 4 * MS, &mut nonces, there);
                assert_eq!(outcome, SolicitOutcome::Dropped(Ignored::SinglePath));
            }
        }
        assert_eq!(nonces.next, drawn, "{own:?}");
        assert_eq!(sessions.counters().challenges, 1);
        assert_eq!(sessions.counters().solicits, 0);
        assert_eq!(sessions.pending(None), 0);
        assert!(sessions.is_active(image));
    }
}

/// The answer to a SOLICIT that was open before the image is refused there
/// too, ends its entry and binds nothing.
#[test]
fn an_open_solicit_adds_no_path_to_an_authenticated_unicast_image() {
    for there in [BootId::Window, BootId::Kept([40, 41]), BootId::Fresh] {
        let mut sessions = table(SessionConfig::default());
        let mut nonces = Counter::default();
        let other = at_another_endpoint();
        let outcome = sessions.solicit_with(other, 0, &mut nonces, there);
        let asked = sent(&mut sessions, outcome).challenge;
        let image = image_of(&mut sessions, &mut nonces, BootId::Window);
        let reply = SetupAnswer {
            challenge: asked,
            ..answer(1, asked.nonce)
        };
        assert_eq!(
            sessions.answer(other, &reply, 3 * MS, || true),
            AnswerOutcome::Dropped(Ignored::SinglePath),
            "{there:?}"
        );
        assert_eq!(sessions.pending(None), 0);
        assert_eq!(sessions.paths().lookup(other), None);
        assert!(sessions.is_active(image));
    }
}

/// A setup of authenticated unicast adds no path to an image of another
/// profile.
#[test]
fn an_authenticated_unicast_setup_is_no_path_of_another_image() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let image = image_of(&mut sessions, &mut nonces, BootId::Fresh);
    let own = BootId::Window;
    let other = at_another_endpoint();
    let outcome = sessions.announce_with(other, &announce(1), 3 * MS, &mut nonces, false, own);
    assert_eq!(outcome, AnnounceOutcome::Dropped(Ignored::SinglePath));
    assert!(sessions.is_active(image));
}

/// A setup of authenticated unicast that nobody answered is over at its
/// timeout, before the timers free its entry; an answered one is not.
#[test]
fn a_setup_that_timed_out_holds_nothing_back() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let own = BootId::Window;
    let first =
        challenged(sessions.announce_with(key(1), &announce(1), 0, &mut nonces, false, own));
    let held = |sessions: &ReceiveSessions, now: u64| {
        let keys = sessions.one_path_keys(key(1).alias, now);
        keys.collect::<Vec<_>>()
    };
    assert_eq!(held(&sessions, SECOND - 1), [(key(1), false)]);
    assert_eq!(held(&sessions, SECOND), []);
    let reply = SetupAnswer {
        challenge: first.challenge,
        ..answer(1, first.challenge.nonce)
    };
    let pending = accepted(sessions.answer(key(1), &reply, MS, || true));
    assert_eq!(held(&sessions, SECOND), [(key(1), false)]);
    let _ = sessions.image_ready(pending, 2 * MS);
    assert_eq!(held(&sessions, SECOND), [(key(1), true)]);
}

/// The source and alias of `key(1)` at another endpoint.
fn at_another_endpoint() -> BindingKey {
    BindingKey {
        endpoint: EndpointId(2),
        ..key(1)
    }
}

/// An image of another profile takes a later path, asked for with a nonce of
/// its own, whether its publication announced itself there or was asked.
#[test]
fn an_image_of_another_profile_has_later_paths() {
    for own in [BootId::Process, BootId::Kept([40, 41]), BootId::Fresh] {
        let mut sessions = table(SessionConfig::default());
        let mut nonces = Counter::default();
        let image = image_of(&mut sessions, &mut nonces, own);
        let first = sessions.image_pair(image).unwrap();
        let announced = challenged(sessions.announce_with(
            key(2),
            &announce(1),
            3 * MS,
            &mut nonces,
            false,
            own,
        ))
        .challenge;
        let bound = |sessions: &mut ReceiveSessions, port: u16, challenge: ChallengeBlock| {
            assert_ne!(challenge.nonce, first.1, "{own:?}");
            let reply = SetupAnswer {
                challenge,
                ..answer(1, challenge.nonce)
            };
            let outcome = sessions.answer(key(port), &reply, 4 * MS, || true);
            assert!(
                matches!(outcome, AnswerOutcome::PathBound { .. }),
                "{own:?}: {outcome:?}"
            );
        };
        bound(&mut sessions, 2, announced);
        let outcome = sessions.solicit_with(key(3), 4 * MS, &mut nonces, own);
        let solicited = sent(&mut sessions, outcome).challenge;
        bound(&mut sessions, 3, solicited);
        assert_eq!(sessions.counters().paths_bound, 2);
    }
}

/// The image of `key(1)`, established with `own`.
fn image_of(sessions: &mut ReceiveSessions, nonces: &mut Counter, own: BootId) -> SlotRef {
    let first = challenged(sessions.announce_with(key(1), &announce(1), 0, nonces, false, own));
    let reply = SetupAnswer {
        challenge: first.challenge,
        ..answer(1, first.challenge.nonce)
    };
    let pending = accepted(sessions.answer(key(1), &reply, MS, || true));
    match sessions.image_ready(pending, 2 * MS) {
        ReadyOutcome::Installed(image) => image,
        other => panic!("not installed: {other:?}"),
    }
}

/// With either number missing nothing is sent and nothing is held; it is
/// counted, and an image goes on.
#[test]
fn a_window_without_random_numbers_sends_nothing() {
    /// Gives `left` numbers.
    struct Dry(u64);
    impl NonceSource for Dry {
        fn nonce(&mut self) -> Option<[u64; 2]> {
            self.0 = self.0.checked_sub(1)?;
            Some([90 + self.0, 1])
        }
    }
    let mut sessions = table(SessionConfig::default());
    let own = BootId::Window;
    for left in [0, 1] {
        let refused = sessions.solicit_with(key(1), 0, &mut Dry(left), own);
        assert_eq!(refused, SolicitOutcome::Dropped(Ignored::NoNonce));
        let refused = sessions.announce_with(key(1), &announce(1), 0, &mut Dry(left), false, own);
        assert_eq!(refused, AnnounceOutcome::Dropped(Ignored::NoNonce));
    }
    assert_eq!(sessions.draw_boot_id(&mut Dry(0)), None);
    assert_eq!(sessions.counters().no_random, 5);
    assert_eq!(sessions.timers(u64::MAX), 0, "nothing is held");
    // A registered boot id needs only its nonce, and stays.
    let given = BootId::Given([50, 51]);
    let refused = sessions.announce_with(key(1), &announce(1), 0, &mut Dry(0), false, given);
    assert_eq!(refused, AnnounceOutcome::Dropped(Ignored::NoNonce));
    let sent =
        challenged(sessions.announce_with(key(1), &announce(1), 0, &mut Dry(1), false, given));
    assert_eq!(sent.challenge.receiver_boot_id, [50, 51]);
}

/// A new boot id of the process ends the windows with one of their own, and
/// their answers find nothing; an answered one keeps its own until it is
/// installed. The windows of the process go on under the new one.
#[test]
fn a_new_process_boot_id_ends_the_other_windows() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let own = asked(&mut sessions, 1, 0, &mut nonces, BootId::Window);
    let mut trusted = key(2);
    trusted.alias.stream_id = 7;
    let outcome = sessions.solicit(trusted, 0, &mut nonces);
    let process = sent(&mut sessions, outcome).challenge;
    sessions.set_boot_id([60, 61]);
    assert!(!sessions.names(own.receiver_boot_id));
    let reply = SetupAnswer {
        challenge: own,
        ..answer(1, own.nonce)
    };
    assert_eq!(
        sessions.answer(key(1), &reply, MS, || true),
        AnswerOutcome::Dropped(Ignored::NoChallenge)
    );
    let retried = sessions.retry_solicit(&trusted).unwrap().challenge;
    assert_eq!(retried.receiver_boot_id, [60, 61]);
    assert_eq!(retried.nonce, process.nonce);
}

/// Until the publication is known an association is its endpoint, stream and
/// alias: the same alias on another endpoint has a window of its own, and so
/// has its image. A registered boot id is left for neither.
#[test]
fn an_association_is_of_its_endpoint() {
    let elsewhere = |port: u16| BindingKey {
        endpoint: EndpointId(2),
        ..key(port)
    };
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let first = asked(&mut sessions, 1, 0, &mut nonces, BootId::Window);
    let outcome = sessions.solicit_with(elsewhere(1), 0, &mut nonces, BootId::Window);
    let other = sent(&mut sessions, outcome).challenge;
    assert_ne!(first.receiver_boot_id, other.receiver_boot_id);
    assert_ne!(first.nonce, other.nonce);
    let reply = SetupAnswer {
        challenge: first,
        ..answer(1, first.nonce)
    };
    let pending = accepted(sessions.answer(key(1), &reply, MS, || true));
    let ReadyOutcome::Installed(_) = sessions.image_ready(pending, 2 * MS) else {
        panic!("not installed");
    };
    let before = sessions.pending(None);
    let outcome = sessions.solicit_with(elsewhere(2), 2 * MS, &mut nonces, BootId::Window);
    assert_eq!(outcome, SolicitOutcome::Dropped(Ignored::SinglePath));
    assert_eq!(sessions.pending(None), before);

    let mut sessions = table(SessionConfig::default());
    let first = asked(&mut sessions, 1, 0, &mut nonces, BootId::Window);
    let given = BootId::Given([50, 51]);
    let registered = asked(&mut sessions, 2, 0, &mut nonces, given);
    assert_eq!(registered.receiver_boot_id, [50, 51]);
    assert_ne!(registered.nonce, first.nonce);
    assert_eq!(asked(&mut sessions, 3, 0, &mut nonces, given), registered);
}

/// Two endpoints that registered one receiver at one publisher have one boot
/// id, and one nonce of an open window or an image. Another alias has a
/// nonce of its own.
#[test]
fn endpoints_with_one_registered_boot_id_share_a_window() {
    let given = BootId::Given([50, 51]);
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let first = asked(&mut sessions, 1, 0, &mut nonces, given);
    let mut ask = |sessions: &mut ReceiveSessions, port: u16, session_id: i32| {
        let key = BindingKey {
            endpoint: EndpointId(2),
            alias: Alias {
                session_id,
                ..key(port).alias
            },
            ..key(port)
        };
        let outcome = sessions.solicit_with(key, 2 * MS, &mut nonces, given);
        sent(sessions, outcome).challenge
    };
    assert_eq!(ask(&mut sessions, 1, 5), first);
    let other = ask(&mut sessions, 1, 7);
    assert_eq!(other.receiver_boot_id, first.receiver_boot_id);
    assert_ne!(other.nonce, first.nonce);

    let reply = SetupAnswer {
        challenge: first,
        ..answer(1, first.nonce)
    };
    let pending = accepted(sessions.answer(key(1), &reply, 3 * MS, || true));
    let ReadyOutcome::Installed(_) = sessions.image_ready(pending, 4 * MS) else {
        panic!("not installed");
    };
    assert_eq!(ask(&mut sessions, 2, 7).nonce, other.nonce);
    // The publication of the image is asked nowhere else.
    let outcome = sessions.solicit_with(key(2), 4 * MS, &mut nonces, given);
    assert_eq!(outcome, SolicitOutcome::Dropped(Ignored::SinglePath));
}

/// The entries of a removed subscription go with it, with no holdoff; those
/// of another stream or endpoint stay and are asked again.
#[test]
fn a_removed_subscription_is_not_asked_for_again() {
    let mut sessions = table(SessionConfig::default());
    let mut nonces = Counter::default();
    let elsewhere = BindingKey {
        endpoint: EndpointId(2),
        ..key(1)
    };
    let other = BindingKey {
        alias: Alias {
            stream_id: 7,
            ..key(1).alias
        },
        ..key(1)
    };
    for held in [key(1), key(2), elsewhere, other] {
        solicited(sessions.solicit(held, 0, &mut nonces));
    }
    sessions.withdraw_solicits_of(EndpointId(1), 6);
    assert_eq!(sessions.counters().solicits_withdrawn, 2);
    let mut due = Vec::with_capacity(8);
    sessions.due_solicits(SECOND, &mut due);
    assert_eq!(due, [elsewhere, other]);
    solicited(sessions.solicit(key(1), SECOND, &mut nonces));
}
