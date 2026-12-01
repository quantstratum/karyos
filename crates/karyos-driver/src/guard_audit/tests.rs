// SPDX-License-Identifier: Apache-2.0

//! The authenticated form of item 36's stale reopen rejection, epoch
//! application and bounded authority loss, and all of audit import
//! (karyos#689).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use karyos_protocol::network::Receiver;
use karyos_protocol::protection::Rejection;
use karyos_protocol::protection::signed::PROFILE_ID;

use super::*;
use crate::remote_guard::DEFAULT_LIFETIME_NS;
use crate::remote_guard::tests::Marks;

const AUTHORITY: u64 = 10;
const GUARD: u64 = 11;
const KEY: u32 = 7;
const MS: u64 = 1_000_000;
const PASSED: ProfileGate = ProfileGate::Passed {
    profile_id: PROFILE_ID,
};
const RECEIVER: Receiver = Receiver {
    receiver_boot_id: [7, 8],
    receiver_id: 66,
};

struct Counter(u64);

impl NonceSource for Counter {
    fn nonce(&mut self) -> Option<[u64; 2]> {
        self.0 += 1;
        Some([self.0, 1])
    }
}

fn signer(seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[seed; 32])
}

fn authority(gate: ProfileGate) -> ReplicatedAuthority {
    ReplicatedAuthority::new(gate, AUTHORITY, KEY, 1, signer(1))
}

fn trusted() -> Vec<TrustedAuthority> {
    vec![TrustedAuthority {
        authority_id: AUTHORITY,
        key_id: KEY,
        party_epoch: 1,
        verifier: signer(1).verifier(),
    }]
}

fn state(authority: &mut ReplicatedAuthority, epoch: u64) -> Vec<u8> {
    let mut out = [0; MAX_DATAGRAM_LEN];
    let len = authority.sign(GUARD, epoch, 1_000, &mut out).unwrap();
    out[..len].to_vec()
}

/// A driver following the guard, recovered open at `epoch` (even) at
/// time 1 ms through a signed STATUS.
fn recovered(epoch: u64, marks: &mut Marks) -> (AuthenticatedGuards, ReplicatedAuthority, Counter) {
    let mut guards = AuthenticatedGuards::new(PASSED, trusted());
    guards.follow(AUTHORITY, GUARD, 0, marks).unwrap();
    let mut authority = authority(PASSED);
    let mut nonces = Counter(0);
    confirm(&mut guards, &mut authority, &mut nonces, epoch, MS, marks).unwrap();
    (guards, authority, nonces)
}

fn confirm(
    guards: &mut AuthenticatedGuards,
    authority: &mut ReplicatedAuthority,
    nonces: &mut Counter,
    epoch: u64,
    now: u64,
    marks: &mut Marks,
) -> Result<GuardChange, AuthError> {
    let challenge = guards
        .challenge(AUTHORITY, GUARD, RECEIVER, now, nonces)
        .unwrap()
        .unwrap();
    let mut out = [0; MAX_DATAGRAM_LEN];
    let len = authority.answer(&challenge, epoch, &mut out).unwrap();
    guards.confirm(&out[..len], RECEIVER, now, marks)
}

#[test]
fn only_the_authenticated_class_passes_the_gate() {
    use karyos_protocol::channel::Security;
    assert_eq!(ProfileGate::of(&Security::Trusted), ProfileGate::Closed);
    assert_eq!(ProfileGate::default(), ProfileGate::Closed);
    let parsed = karyos_protocol::channel::ChannelConfig::parse(
        "karyos:udp?endpoint=10.0.0.5:1|security=authenticated|channel-key=3|channel-id=7|publisher-id=5|pairwise-key=9|receiver-id=77",
    )
    .unwrap();
    let karyos_protocol::channel::Media::Udp(udp) = parsed.media else {
        panic!("not udp");
    };
    assert_eq!(ProfileGate::of(&udp.security), PASSED);
    assert!(ProfileGate::of(&udp.security).passed());
}

#[test]
fn every_authenticated_path_is_refused_before_the_gate_passes() {
    let mut marks = Marks::default();
    for gate in [
        ProfileGate::Closed,
        ProfileGate::Passed {
            profile_id: PROFILE_ID.wrapping_add(1),
        },
    ] {
        assert!(!gate.passed());
        let mut out = [0; MAX_DATAGRAM_LEN];
        assert_eq!(
            authority(gate).sign(GUARD, 3, 1_000, &mut out),
            Err(AuthError::GateClosed)
        );
        let mut guards = AuthenticatedGuards::new(gate, trusted());
        assert_eq!(
            guards.follow(AUTHORITY, GUARD, 0, &marks),
            Err(AuthError::GateClosed)
        );
        assert_eq!(
            guards.challenge(AUTHORITY, GUARD, RECEIVER, 0, &mut Counter(0)),
            Err(AuthError::GateClosed)
        );
        let signed = state(&mut authority(PASSED), 3);
        assert_eq!(
            guards.apply(&signed, 0, &mut marks),
            Err(AuthError::GateClosed)
        );
        assert_eq!(
            guards.confirm(&signed, RECEIVER, 0, &mut marks),
            Err(AuthError::GateClosed)
        );
        assert_eq!(
            GuardAuditLog::import(&GuardAuditLog::default().export(), gate, &trusted()),
            Err(ImportError::GateClosed)
        );
        assert!(guards.audit().records().is_empty());
    }
}

#[test]
fn a_signed_authority_change_applies_and_an_unauthenticated_one_is_refused() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, _) = recovered(4, &mut marks);
    let captured = guards.audit().records().len();

    // Unsigned: a bare STATE body, no envelope.
    let mut bare = [0; MAX_DATAGRAM_LEN];
    let len = AuthControl::State(GuardState {
        authority_id: AUTHORITY,
        guard_id: GUARD,
        word: GuardWord::from_epoch(5).unwrap(),
        lifetime_ms: 1_000,
    })
    .encode(&mut bare)
    .unwrap();
    assert!(matches!(
        guards.apply(&bare[..len], 2 * MS, &mut marks),
        Err(AuthError::Unauthenticated(_) | AuthError::UnknownKey { .. })
    ));

    // Forged: one signature bit flipped.
    let mut forged = state(&mut authority, 5);
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        guards.apply(&forged, 2 * MS, &mut marks),
        Err(AuthError::Unauthenticated(Rejection::Tag))
    );

    // Signed by another key under the trusted key id.
    let mut impostor = ReplicatedAuthority::new(PASSED, AUTHORITY, KEY, 1, signer(2));
    assert_eq!(
        guards.apply(&state(&mut impostor, 5), 2 * MS, &mut marks),
        Err(AuthError::Unauthenticated(Rejection::Tag))
    );

    // A trusted key naming another authority.
    let mut foreign = ReplicatedAuthority::new(PASSED, AUTHORITY + 1, KEY, 1, signer(1));
    assert_eq!(
        guards.apply(&state(&mut foreign, 5), 2 * MS, &mut marks),
        Err(AuthError::Scope {
            named: AUTHORITY + 1,
            key_id: KEY
        })
    );

    // An unknown key.
    let mut unknown = ReplicatedAuthority::new(PASSED, AUTHORITY, KEY + 1, 1, signer(1));
    assert_eq!(
        guards.apply(&state(&mut unknown, 5), 2 * MS, &mut marks),
        Err(AuthError::UnknownKey { key_id: KEY + 1 })
    );

    assert_eq!(guards.guards()[0].floor(), 4);
    assert!(guards.guards()[0].is_open(2 * MS));
    assert_eq!(guards.audit().records().len(), captured);

    // The authority's own signed change applies.
    assert_eq!(
        guards.apply(&state(&mut authority, 5), 2 * MS, &mut marks),
        Ok(GuardChange::Applied(Phase::Closed))
    );
    assert_eq!(guards.guards()[0].floor(), 5);
    assert_eq!(guards.audit().records().len(), captured + 1);
}

/// Item 36, authenticated: stale reopen rejection.
#[test]
fn a_signed_stale_reopen_is_rejected() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, _) = recovered(4, &mut marks);
    let reopen = state(&mut authority, 4);
    guards
        .apply(&state(&mut authority, 5), 2 * MS, &mut marks)
        .unwrap();
    // The reopen of the old open epoch, validly signed, is stale.
    assert_eq!(
        guards.apply(&reopen, 3 * MS, &mut marks),
        Err(AuthError::Refused(GuardRefusal::Stale))
    );
    // Replaying the close itself is stale too.
    assert_eq!(
        guards.apply(&state(&mut authority, 5), 3 * MS, &mut marks),
        Err(AuthError::Refused(GuardRefusal::Stale))
    );
    assert!(!guards.guards()[0].is_open(3 * MS));
}

/// Item 36, authenticated: epoch application.
#[test]
fn a_signed_epoch_applies_only_through_a_confirmation() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, mut nonces) = recovered(4, &mut marks);
    guards
        .apply(&state(&mut authority, 5), 2 * MS, &mut marks)
        .unwrap();
    assert_eq!(
        guards.apply(&state(&mut authority, 6), 3 * MS, &mut marks),
        Ok(GuardChange::ConfirmationDue)
    );
    assert!(!guards.guards()[0].is_open(3 * MS));
    assert!(matches!(
        confirm(
            &mut guards,
            &mut authority,
            &mut nonces,
            6,
            4 * MS,
            &mut marks
        ),
        Ok(GuardChange::Applied(Phase::Open { epoch: 6, .. }))
    ));
    assert_eq!(marks.held[&GUARD], 6);
}

/// Item 36, authenticated: bounded authority loss.
#[test]
fn losing_the_authority_closes_the_guard_within_its_lifetime() {
    let mut marks = Marks::default();
    let (guards, ..) = recovered(4, &mut marks);
    let guard = &guards.guards()[0];
    assert!(guard.is_open(MS));
    // No STATUS or STATE arrives any more: the open lapses one lifetime
    // after its last confirmation.
    assert!(!guard.is_open(MS + DEFAULT_LIFETIME_NS));
    assert_eq!(guard.phase(MS + DEFAULT_LIFETIME_NS), Phase::Closed);
}

#[test]
fn captured_transitions_replay_to_the_same_history() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, mut nonces) = recovered(4, &mut marks);
    guards
        .apply(&state(&mut authority, 5), 2 * MS, &mut marks)
        .unwrap();
    guards
        .apply(&state(&mut authority, 6), 3 * MS, &mut marks)
        .unwrap();
    confirm(
        &mut guards,
        &mut authority,
        &mut nonces,
        6,
        4 * MS,
        &mut marks,
    )
    .unwrap();

    let kinds: Vec<_> = guards.audit().records().iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds,
        [
            RecordKind::Follow,
            RecordKind::Status,
            RecordKind::State,
            RecordKind::State,
            RecordKind::Status
        ]
    );
    let replayed = guards.audit().replay().unwrap();
    let live = &guards.guards()[0];
    assert_eq!(
        replayed,
        [Replayed {
            authority_id: AUTHORITY,
            guard_id: GUARD,
            claimed_start: 0,
            floor: live.floor(),
            phase: live.phase(4 * MS),
        }]
    );

    // A record whose recorded change differs does not replay.
    let mut altered = guards.audit().clone();
    altered.records[2].change = Some(GuardChange::ConfirmationDue);
    assert_eq!(altered.replay(), Err(ImportError::Mismatch { index: 2 }));
}

#[test]
fn an_imported_audit_record_is_verified_before_it_is_believed() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, _) = recovered(4, &mut marks);
    guards
        .apply(&state(&mut authority, 5), 2 * MS, &mut marks)
        .unwrap();
    let exported = guards.audit().export();

    let imported = GuardAuditLog::import(&exported, PASSED, &trusted()).unwrap();
    assert_eq!(&imported, guards.audit());
    assert_eq!(imported.replay(), guards.audit().replay());
    assert_eq!(imported.export(), exported);

    // Without the authority's key nothing is believed.
    assert_eq!(
        GuardAuditLog::import(&exported, PASSED, &[]),
        Err(ImportError::Forged {
            index: 1,
            error: AuthError::UnknownKey { key_id: KEY }
        })
    );
}

#[test]
fn a_forged_audit_record_is_rejected() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, _) = recovered(4, &mut marks);
    guards
        .apply(&state(&mut authority, 5), 2 * MS, &mut marks)
        .unwrap();
    let log = guards.audit().clone();
    let import = |log: &GuardAuditLog| GuardAuditLog::import(&log.export(), PASSED, &trusted());

    // A signature bit flipped.
    let mut forged = log.clone();
    *forged.records[2].datagram.last_mut().unwrap() ^= 1;
    assert_eq!(
        import(&forged),
        Err(ImportError::Forged {
            index: 2,
            error: AuthError::Unauthenticated(Rejection::Tag)
        })
    );

    // A STATE signed by an impostor key.
    let mut impostor = ReplicatedAuthority::new(PASSED, AUTHORITY, KEY, 1, signer(9));
    let mut forged = log.clone();
    forged.records[2].datagram = state(&mut impostor, 5);
    assert_eq!(
        import(&forged),
        Err(ImportError::Forged {
            index: 2,
            error: AuthError::Unauthenticated(Rejection::Tag)
        })
    );

    // The record claims another epoch than its signed datagram.
    let mut forged = log.clone();
    forged.records[2].epoch = 7;
    assert_eq!(import(&forged), Err(ImportError::Mismatch { index: 2 }));

    // The record claims another outcome than its replay.
    let mut forged = log.clone();
    forged.records[2].change = Some(GuardChange::ConfirmationDue);
    assert_eq!(import(&forged), Err(ImportError::Mismatch { index: 2 }));

    // Reordered: the close before the recovery that precedes it.
    let mut forged = log.clone();
    forged.records.swap(1, 2);
    let at = forged.records[1].at;
    forged.records[2].at = at;
    assert!(matches!(
        import(&forged),
        Err(ImportError::Mismatch { .. } | ImportError::OutOfOrder { .. })
    ));

    // A transition before its guard is followed.
    let mut forged = log.clone();
    forged.records.remove(0);
    assert_eq!(import(&forged), Err(ImportError::OutOfOrder { index: 0 }));

    // Time running backwards.
    let mut forged = log.clone();
    forged.records[2].at = 0;
    assert_eq!(import(&forged), Err(ImportError::OutOfOrder { index: 2 }));

    // Truncated, trailing bytes, wrong magic or version.
    let bytes = log.export();
    assert!(matches!(
        GuardAuditLog::import(&bytes[..bytes.len() - 1], PASSED, &trusted()),
        Err(ImportError::Malformed { .. })
    ));
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(matches!(
        GuardAuditLog::import(&longer, PASSED, &trusted()),
        Err(ImportError::Malformed { .. })
    ));
    let mut magic = bytes.clone();
    magic[0] ^= 1;
    assert_eq!(
        GuardAuditLog::import(&magic, PASSED, &trusted()),
        Err(ImportError::Malformed { at: 0 })
    );
    let mut version = bytes;
    version[4] ^= 1;
    assert_eq!(
        GuardAuditLog::import(&version, PASSED, &trusted()),
        Err(ImportError::Malformed { at: 0 })
    );
}

const OTHER: u64 = 20;
const OTHER_KEY: u32 = 8;

/// Review finding 1: two authorities following the same guard id keep
/// their own floors through export, import and replay.
#[test]
fn two_authorities_on_one_guard_id_replay_apart() {
    let mut trusted = trusted();
    trusted.push(TrustedAuthority {
        authority_id: OTHER,
        key_id: OTHER_KEY,
        party_epoch: 1,
        verifier: signer(2).verifier(),
    });
    let mut guards = AuthenticatedGuards::new(PASSED, trusted.clone());
    let (mut marks_a, mut marks_b) = (Marks::default(), Marks::default());
    guards.follow(AUTHORITY, GUARD, 0, &marks_a).unwrap();
    guards.follow(OTHER, GUARD, 0, &marks_b).unwrap();
    let mut a = authority(PASSED);
    let mut b = ReplicatedAuthority::new(PASSED, OTHER, OTHER_KEY, 1, signer(2));
    let mut nonces = Counter(0);
    for (id, auth, marks, epoch) in [
        (AUTHORITY, &mut a, &mut marks_a, 8),
        (OTHER, &mut b, &mut marks_b, 2),
    ] {
        let challenge = guards
            .challenge(id, GUARD, RECEIVER, MS, &mut nonces)
            .unwrap()
            .unwrap();
        let mut out = [0; MAX_DATAGRAM_LEN];
        let len = auth.answer(&challenge, epoch, &mut out).unwrap();
        guards.confirm(&out[..len], RECEIVER, MS, marks).unwrap();
    }
    let mut out = [0; MAX_DATAGRAM_LEN];
    let len = b.sign(GUARD, 3, 1_000, &mut out).unwrap();
    guards.apply(&out[..len], 2 * MS, &mut marks_b).unwrap();

    let imported = GuardAuditLog::import(&guards.audit().export(), PASSED, &trusted).unwrap();
    let replayed = imported.replay().unwrap();
    let floors: Vec<_> = replayed.iter().map(|r| (r.authority_id, r.floor)).collect();
    let live: Vec<_> = guards
        .guards()
        .iter()
        .map(|g| (g.authority_id(), g.floor()))
        .collect();
    assert_eq!(floors.len(), 2);
    for pair in &floors {
        assert!(live.contains(pair), "{pair:?} not in {live:?}");
    }
    assert_ne!(floors[0].1, floors[1].1);
}

/// Review finding 2: a transition recorded with no change is refused, and
/// the unsigned starting floor is exposed as the exporter's claim.
#[test]
fn an_import_believes_no_unsigned_outcome_and_names_the_claimed_start() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, _) = recovered(4, &mut marks);
    guards
        .apply(&state(&mut authority, 5), 2 * MS, &mut marks)
        .unwrap();
    let import = |log: &GuardAuditLog| GuardAuditLog::import(&log.export(), PASSED, &trusted());

    let mut forged = guards.audit().clone();
    forged.records[2].change = None;
    assert_eq!(import(&forged), Err(ImportError::Mismatch { index: 2 }));

    // Raising the claimed start above a signed transition cannot make it
    // read as refused: its recorded change no longer replays.
    let mut forged = guards.audit().clone();
    forged.records[0].epoch = 9;
    assert!(matches!(import(&forged), Err(ImportError::Mismatch { .. })));

    let replayed = import(guards.audit()).unwrap().replay().unwrap();
    assert_eq!(replayed[0].claimed_start, 0);
}

/// Review findings 3, 4 and 5: typed errors for a second follow and an
/// unsealable message; a clock stepping back is held, never refused.
#[test]
fn a_second_follow_and_a_seal_failure_are_named_and_a_clock_step_back_still_closes() {
    let mut marks = Marks::default();
    let (mut guards, mut authority, _) = recovered(4, &mut marks);
    assert_eq!(
        guards.follow(AUTHORITY, GUARD, 2 * MS, &marks),
        Err(AuthError::AlreadyFollowed {
            authority_id: AUTHORITY,
            guard_id: GUARD
        })
    );

    let mut out = [0; MAX_DATAGRAM_LEN];
    for lifetime in [0, u32::MAX] {
        assert_eq!(
            authority.sign(GUARD, 5, lifetime, &mut out),
            Err(AuthError::Seal)
        );
    }

    // The clock steps back from 1 ms to 0: the close still applies, at
    // the held time, and the export still imports and replays.
    let change = guards
        .apply(&state(&mut authority, 5), 0, &mut marks)
        .unwrap();
    assert_eq!(change, GuardChange::Applied(Phase::Closed));
    assert_eq!(guards.audit().records().last().unwrap().at, MS);
    assert!(!guards.guards()[0].is_open(MS));
    let imported = GuardAuditLog::import(&guards.audit().export(), PASSED, &trusted()).unwrap();
    assert_eq!(imported.replay(), guards.audit().replay());
}
