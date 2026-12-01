// SPDX-License-Identifier: Apache-2.0

//! The verified import of replicated guard decisions (karyos#649; owner
//! item 36, ADR-0076 clause 5): once the authenticated profile gate has
//! passed, the agent imports a decision only with its authority's signed
//! GUARD STATE, verified under its Cluster's keys, and refuses and
//! records an unsigned or forged one; before the gate passes, the
//! verified path is closed and the unsigned one imports as before.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::path::{Path, PathBuf};

use karyos_agent::guard_import::{
    Action, GuardAuthority, GuardDecision, ImportAnswer, ImportRefusal,
};
use karyos_agent::journal::{HISTORY_MAX, JournalRecord, Kind};
use karyos_agent::{Agent, AgentConfig};
use karyos_driver::authority::Ed25519Signer;
use karyos_driver::guard_audit::{MAX_DATAGRAM_LEN, ReplicatedAuthority};
use karyos_protocol::network::authenticated::verify::ProfileGate;
use karyos_protocol::protection::signed::PROFILE_ID;

const CLUSTER: &str = "orders";
const AUTHORITY: u64 = 10;
const KEY: u32 = 7;
const GUARD: u64 = 9;
const PASSED: ProfileGate = ProfileGate::Passed {
    profile_id: PROFILE_ID,
};

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-giv-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn signer(seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[seed; 32])
}

/// An agent journalling in `dir`, verifying `CLUSTER`'s decisions under
/// the key of seed 1, behind `gate`.
fn agent(dir: &Path, gate: ProfileGate) -> Agent {
    let mut agent = Agent::new(AgentConfig::new(Vec::new()).with_journal(dir.join("journal")));
    agent.require_verified_guard_decisions(
        gate,
        vec![GuardAuthority {
            cluster: CLUSTER.to_owned(),
            authority_id: AUTHORITY,
            key_id: KEY,
            party_epoch: 1,
            verifier: Box::new(signer(1).verifier()),
        }],
    );
    agent
}

/// The GUARD STATE for `guard` at `epoch`, signed by `authority` with the
/// key of `seed`.
fn state(authority: u64, seed: u8, guard: u64, epoch: u64) -> Vec<u8> {
    let mut signing = ReplicatedAuthority::new(PASSED, authority, KEY, 1, signer(seed));
    let mut out = [0; MAX_DATAGRAM_LEN];
    let len = signing.sign(guard, epoch, 1_000, &mut out).unwrap();
    out[..len].to_vec()
}

/// A close of `GUARD` at `epoch` (odd), operation `operation`.
fn close(operation: u64, epoch: u64, index: u64) -> GuardDecision<'static> {
    GuardDecision::new(
        CLUSTER,
        GUARD,
        Action::Close,
        operation,
        77,
        5,
        epoch,
        index,
        4,
    )
}

fn imports(agent: &mut Agent) -> Vec<JournalRecord> {
    agent
        .journal_history(None, HISTORY_MAX)
        .unwrap()
        .records
        .into_iter()
        .filter_map(|record| record.record)
        .filter(|record| {
            matches!(
                record.kind,
                Kind::GuardDecisionImported | Kind::GuardDecisionRefused
            )
        })
        .collect()
}

fn refused(answer: ImportAnswer) -> Option<ImportRefusal> {
    match answer {
        ImportAnswer::Refused { refusal, .. } => Some(refusal),
        _ => None,
    }
}

/// With the authenticated capability enabled, an unverified decision is
/// refused and recorded; a forged datagram (another key, another
/// authority, another guard or epoch, or no signature at all) is refused
/// and recorded; the authority's signed STATE imports the decision, the
/// datagram kept as its evidence.
#[test]
fn with_the_gate_passed_only_a_decision_its_authority_signed_is_imported() {
    let dir = dir("passed");
    let mut agent = agent(&dir, PASSED);
    let decision = close(301, 1, 10);
    assert_eq!(
        refused(agent.import_guard_decision(&decision)),
        Some(ImportRefusal::Unverified),
        "an unsigned decision"
    );
    let mut unsigned = state(AUTHORITY, 1, GUARD, 1);
    let last = unsigned.len() - 1;
    unsigned[last] ^= 1;
    for (name, datagram) in [
        ("another key", state(AUTHORITY, 2, GUARD, 1)),
        ("another authority", state(AUTHORITY + 1, 1, GUARD, 1)),
        ("another guard", state(AUTHORITY, 1, GUARD + 1, 1)),
        ("another epoch", state(AUTHORITY, 1, GUARD, 3)),
        ("an altered signature", unsigned),
        ("no datagram", Vec::new()),
    ] {
        assert_eq!(
            refused(agent.import_verified_guard_decision(&decision, &datagram)),
            Some(ImportRefusal::Forged),
            "{name}"
        );
    }
    let signed = state(AUTHORITY, 1, GUARD, 1);
    assert!(matches!(
        agent.import_verified_guard_decision(&decision, &signed),
        ImportAnswer::Imported { .. }
    ));
    // The same decision and STATE again is the last import: nothing new.
    assert_eq!(
        agent.import_verified_guard_decision(&decision, &signed),
        ImportAnswer::Duplicate
    );
    // The same signed STATE again under another operation id, requester
    // and a higher index: each signed epoch imports once.
    let replayed = GuardDecision::new(CLUSTER, GUARD, Action::Close, 999, 55, 6, 1, 20, 4);
    assert_eq!(
        refused(agent.import_verified_guard_decision(&replayed, &signed)),
        Some(ImportRefusal::Stale),
        "a genuine STATE reattributed"
    );
    // Another Cluster's decision has none of this Cluster's keys.
    let foreign = GuardDecision::new("other", GUARD, Action::Close, 302, 77, 5, 1, 11, 4);
    assert_eq!(
        refused(agent.import_verified_guard_decision(&foreign, &signed)),
        Some(ImportRefusal::Forged)
    );

    let records = imports(&mut agent);
    let codes: Vec<_> = records
        .iter()
        .map(|record| (record.kind, record.code))
        .collect();
    let forged = (Kind::GuardDecisionRefused, ImportRefusal::Forged.code());
    assert_eq!(
        codes,
        [
            (Kind::GuardDecisionRefused, ImportRefusal::Unverified.code()),
            forged,
            forged,
            forged,
            forged,
            forged,
            forged,
            (Kind::GuardDecisionImported, 0),
            (Kind::GuardDecisionRefused, ImportRefusal::Stale.code()),
            forged,
        ]
    );
    let imported = &records[7];
    assert_eq!(
        (imported.operation, imported.guard, imported.expected),
        (301, GUARD, 1)
    );
    assert_eq!(imported.evidence, signed, "the signed STATE is kept");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Before the authenticated profile gate passes, the verified path is
/// closed and records nothing, and an unsigned decision imports as in the
/// unauthenticated profile.
#[test]
fn before_the_gate_passes_the_verified_path_is_closed() {
    let dir = dir("closed");
    let mut agent = agent(&dir, ProfileGate::Closed);
    let decision = close(401, 1, 10);
    assert_eq!(
        agent.import_verified_guard_decision(&decision, &state(AUTHORITY, 1, GUARD, 1)),
        ImportAnswer::GateClosed
    );
    assert!(imports(&mut agent).is_empty(), "nothing recorded");
    assert!(matches!(
        agent.import_guard_decision(&decision),
        ImportAnswer::Imported { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}
