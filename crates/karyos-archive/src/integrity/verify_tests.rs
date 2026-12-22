// SPDX-License-Identifier: Apache-2.0

//! Tests of the verifier's per-range outcomes (karyos#665): one per
//! outcome, one per reason that must never become `beyond_anchor`, the
//! statements, the C-EXTRACT mapping, the separation from time evidence,
//! co-occurring outcomes and the scrub.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::num::NonZeroU64;
use std::path::Path;

use ed25519_dalek::{Signer as _, SigningKey};

use super::anchor::{Anchor, AnchorEvidence, AnchorKind, Externality};

/// Stores that hold exactly the anchors listed.
#[derive(Debug)]
struct Held<'a>(&'a [Anchor]);

impl AnchorEvidence for Held<'_> {
    fn confirms(&self, anchor: &Anchor) -> bool {
        self.0.contains(anchor)
    }
}
use super::journal::IntegrityJournal;
use super::ledger::Ledger;
use super::test_support::*;
use super::trust::*;
use super::verify::*;
use super::{SealRecord, digest};
use crate::fault::FaultDisk;

const OPERATOR: [u8; 32] = [21; 32];

/// The bytes of range `index` of recording 3.
fn range(index: u64) -> Vec<u8> {
    (index * 1_000).to_le_bytes().to_vec()
}

/// A chain: record 0 registers the archival key, records 1 to 6 seal six
/// ranges of recording 3, eight bytes each.
struct Scenario {
    journal: IntegrityJournal<FaultDisk>,
    keys: Vec<[u8; REGISTRY_ENTRY_LENGTH]>,
    heads: Vec<[u8; SIGNED_HEAD_LENGTH]>,
    anchors: Vec<Anchor>,
    trust: Option<TrustRoot>,
    written: Vec<(u64, u64)>,
}

fn registration() -> RegistryEntry {
    let key = archival_key();
    let mut entry = RegistryEntry {
        action: RegistryAction::Register,
        algorithm: Algorithm::Ed25519,
        custody: Custody::Declared,
        sequence: 0,
        key_id: key_id(&key.verifying_key().to_bytes()),
        public: key.verifying_key().to_bytes(),
        effective: 0,
        evidence: [0; 32],
        endorsement: [0; 64],
    };
    entry.endorsement = authority()
        .sign(&entry.endorsement_bytes(&ARCHIVE))
        .to_bytes();
    entry
}

impl Scenario {
    fn new() -> Self {
        let disk = FaultDisk::default();
        let mut journal = IntegrityJournal::open(disk.clone(), Path::new(DIR))
            .unwrap()
            .journal;
        let mut ledger =
            Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(disk, Path::new(DIR), KEYS_FILE).unwrap();
        KeyRegistry::new(trust())
            .append(&registration(), &mut journal, &mut ledger)
            .unwrap();
        for index in 0..6 {
            journal
                .seal_segment(3, index * 8, &range(index), false)
                .unwrap();
        }
        let mut scenario = Self {
            journal,
            keys: ledger.entries().to_vec(),
            heads: Vec::new(),
            anchors: Vec::new(),
            trust: Some(trust()),
            written: vec![(3, 48)],
        };
        scenario.sign_head();
        scenario.anchor(4);
        scenario
    }

    fn records(&mut self) -> Vec<SealRecord> {
        self.journal.records().unwrap()
    }

    /// Signs the current head.
    fn sign_head(&mut self) {
        let records = self.records();
        self.heads.push(sign(records.last().unwrap()).encode());
    }

    /// Anchors the head at `counter` with the operator.
    fn anchor(&mut self, counter: usize) {
        let records = self.records();
        let external = u64::try_from(self.anchors.len()).unwrap();
        self.anchors.push(Anchor {
            kind: AnchorKind::OperatorExport,
            location: OPERATOR,
            external_counter: external,
            receipt: [0; 32],
            signed: sign(&records[counter]),
        });
    }

    fn verify_with(&mut self, read: impl FnMut(u64, u64, u64) -> RangeBytes) -> Verification {
        let records = self.records();
        let externality = Externality {
            local_archive: ARCHIVE,
            ..Externality::default()
        };
        let evidence = Evidence {
            records: &records,
            journal_fault: None,
            journal_id: JOURNAL,
            trust: self.trust.as_ref(),
            registry: &self.keys,
            heads: &self.heads,
            anchors: &self.anchors,
            anchor_faults: 0,
            stores: &Held(&self.anchors),
            externality: &externality,
            written: &self.written,
        };
        verify(&evidence, read)
    }

    fn verify(&mut self) -> Verification {
        self.verify_with(|_, start, _| RangeBytes::Bytes(range(start / 8)))
    }
}

fn outcomes(verification: &Verification) -> Vec<Outcome> {
    verification
        .ranges
        .iter()
        .map(|range| range.outcome)
        .collect()
}

fn never_beyond_anchor(verification: &Verification) {
    assert!(
        verification
            .ranges
            .iter()
            .all(|range| range.outcome != Outcome::BeyondAnchor),
        "{verification:?}"
    );
}

#[test]
fn verified_and_beyond_anchor_are_reached_and_co_occur() {
    let verification = Scenario::new().verify();
    use Outcome::*;
    assert_eq!(
        outcomes(&verification),
        [
            Verified,
            Verified,
            Verified,
            Verified,
            BeyondAnchor,
            BeyondAnchor
        ]
    );
    assert_eq!(verification.ranges[0].reasons, []);
    assert_eq!(verification.ranges[4].reasons, [Reason::NoAnchor]);
    assert_eq!(
        verification.coverage,
        Coverage {
            records: 7,
            signed_through: Some(6),
            custody: Some(Custody::NoSeparation),
            anchored_through: Some(4),
        }
    );
}

#[test]
fn unsealed_is_reached_beside_sealed_ranges() {
    let mut scenario = Scenario::new();
    scenario.written = vec![(3, 60), (5, 10)];
    let verification = scenario.verify();
    let unsealed: Vec<_> = verification
        .ranges
        .iter()
        .filter(|range| range.outcome == Outcome::Unsealed)
        .map(|range| (range.recording, range.start, range.end))
        .collect();
    assert_eq!(unsealed, [(3, 48, 60), (5, 0, 10)]);
    assert_eq!(verification.ranges[0].outcome, Outcome::Verified);
}

#[test]
fn purged_needs_an_authenticated_purge_record_and_says_it_proves_no_absence() {
    let mut scenario = Scenario::new();
    scenario
        .journal
        .record_purge(3, 0, 16, digest(b"segment"))
        .unwrap();
    // Not yet covered by a signed head: not authenticated.
    let verification = scenario.verify();
    assert_eq!(verification.ranges[0].outcome, Outcome::Inconsistent);
    assert_eq!(
        verification.ranges[0].reasons,
        [Reason::UnauthenticatedPurge]
    );
    assert_eq!(verification.ranges[0].first_inconsistent, Some(7));
    scenario.sign_head();
    let verification = scenario.verify();
    assert_eq!(
        outcomes(&verification)[..3],
        [Outcome::Purged, Outcome::Purged, Outcome::Verified]
    );
    assert_eq!(Outcome::Purged.statement(), Some(PURGED_STATEMENT));
    assert!(PURGED_STATEMENT.contains("proves nothing about whether the payload bytes are absent"));
}

#[test]
fn an_altered_byte_is_inconsistent_with_proved_corruption_and_names_the_record() {
    let mut scenario = Scenario::new();
    let verification = scenario.verify_with(|_, start, _| {
        let mut bytes = range(start / 8);
        if start == 16 {
            bytes[0] ^= 1;
        }
        RangeBytes::Bytes(bytes)
    });
    let altered = &verification.ranges[2];
    assert_eq!(altered.outcome, Outcome::Inconsistent);
    assert_eq!(altered.reasons, [Reason::Corruption]);
    assert_eq!(altered.first_inconsistent, Some(3));
    assert_eq!(verification.ranges[1].outcome, Outcome::Verified);
}

#[test]
fn a_broken_chain_names_its_first_inconsistent_record() {
    let mut scenario = Scenario::new();
    let mut records = scenario.records();
    records.remove(3);
    let externality = Externality::default();
    let trust = trust();
    let evidence = Evidence {
        records: &records,
        journal_fault: None,
        journal_id: JOURNAL,
        trust: Some(&trust),
        registry: &scenario.keys,
        heads: &scenario.heads,
        anchors: &[],
        anchor_faults: 0,
        stores: &Held(&[]),
        externality: &externality,
        written: &[],
    };
    let verification = verify(&evidence, |_, start, _| RangeBytes::Bytes(range(start / 8)));
    let broken: Vec<_> = verification
        .ranges
        .iter()
        .filter(|range| range.first_inconsistent == Some(3))
        .map(|range| range.counter)
        .collect();
    assert_eq!(broken, [Some(4), Some(5), Some(6)]);
    never_beyond_anchor(&verification);
}

#[test]
fn missing_trust_is_untrusted_evidence_distinct_from_corruption() {
    let mut scenario = Scenario::new();
    scenario.trust = None;
    let verification = scenario.verify();
    for range in &verification.ranges {
        assert_eq!(range.outcome, Outcome::Inconsistent);
        assert!(range.reasons.contains(&Reason::UntrustedEvidence));
        assert!(!range.reasons.contains(&Reason::Corruption));
    }
    never_beyond_anchor(&verification);
}

#[test]
fn an_unknown_key_never_yields_beyond_anchor() {
    let mut scenario = Scenario::new();
    scenario.anchors.clear();
    let records = scenario.records();
    let stranger = SigningKey::from_bytes(&[33; 32]);
    let head = ChainHead {
        archive_id: ARCHIVE,
        journal_id: JOURNAL,
        counter: 6,
        digest: records[6].digest(),
    };
    scenario.heads = vec![
        SignedHead {
            head,
            key_id: key_id(&stranger.verifying_key().to_bytes()),
            custody: Custody::Declared,
            signature: stranger
                .sign(&head.signed_bytes(Custody::Declared))
                .to_bytes(),
        }
        .encode(),
    ];
    let verification = scenario.verify();
    for range in &verification.ranges {
        assert!(range.reasons.contains(&Reason::UnknownKey));
    }
    never_beyond_anchor(&verification);
}

#[test]
fn an_unknown_algorithm_never_yields_beyond_anchor() {
    let disk = FaultDisk::default();
    let mut journal = IntegrityJournal::open(disk, Path::new(DIR))
        .unwrap()
        .journal;
    let mut entry = registration().encode();
    entry[3] = 9;
    journal
        .record_key_registry(&registration().key_id, 0, &entry)
        .unwrap();
    for index in 0..6 {
        journal
            .seal_segment(3, index * 8, &range(index), false)
            .unwrap();
    }
    let records = journal.records().unwrap();
    let heads = [sign(&records[6]).encode()];
    let trust = trust();
    let externality = Externality::default();
    let verification = verify(
        &Evidence {
            records: &records,
            journal_fault: None,
            journal_id: JOURNAL,
            trust: Some(&trust),
            registry: &[entry],
            heads: &heads,
            anchors: &[],
            anchor_faults: 0,
            stores: &Held(&[]),
            externality: &externality,
            written: &[],
        },
        |_, start, _| RangeBytes::Bytes(range(start / 8)),
    );
    for range in &verification.ranges {
        assert!(range.reasons.contains(&Reason::UnknownAlgorithm));
    }
    never_beyond_anchor(&verification);
}

#[test]
fn malformed_or_missing_evidence_never_yields_beyond_anchor() {
    let mut malformed = Scenario::new();
    malformed.anchors.clear();
    malformed.heads[0][0] = 0xFF;
    let verification = malformed.verify();
    for range in &verification.ranges {
        assert!(range.reasons.contains(&Reason::MalformedEvidence));
    }
    never_beyond_anchor(&verification);
    // A registry entry that is not chained is malformed evidence too.
    let mut unchained = Scenario::new();
    unchained.keys[0][100] ^= 1;
    never_beyond_anchor(&unchained.verify());
    let mut missing = Scenario::new();
    missing.anchors.clear();
    missing.heads.clear();
    let verification = missing.verify();
    for range in &verification.ranges {
        assert_eq!(range.reasons, [Reason::MissingEvidence]);
    }
    never_beyond_anchor(&verification);
}

#[test]
fn conflicting_anchors_never_yield_beyond_anchor() {
    let mut scenario = Scenario::new();
    let records = scenario.records();
    let mut other = sign(&records[5]);
    other.head.digest = digest(b"another head");
    let key = archival_key();
    other.signature = key.sign(&other.head.signed_bytes(other.custody)).to_bytes();
    scenario.anchors.push(Anchor {
        kind: AnchorKind::ReplicaJournal,
        location: [22; 32],
        external_counter: 0,
        receipt: [0; 32],
        signed: other,
    });
    let verification = scenario.verify();
    for range in &verification.ranges {
        assert_eq!(range.outcome, Outcome::Inconsistent);
        assert!(range.reasons.contains(&Reason::ConflictingAnchors));
    }
}

#[test]
fn an_index_shortened_below_a_seal_is_inconsistent() {
    let mut scenario = Scenario::new();
    let verification = scenario.verify_with(|_, start, _| {
        if start >= 32 {
            RangeBytes::Missing
        } else {
            RangeBytes::Bytes(range(start / 8))
        }
    });
    assert_eq!(verification.ranges[3].outcome, Outcome::Verified);
    assert_eq!(verification.ranges[4].reasons, [Reason::ShortenedIndex]);
    assert_eq!(verification.ranges[4].first_inconsistent, Some(5));
}

#[test]
fn only_verified_carries_a_tamper_evidence_statement() {
    use Outcome::*;
    for outcome in [Verified, BeyondAnchor, Unsealed, Purged, Inconsistent] {
        let tamper = outcome
            .statement()
            .is_some_and(|text| text.starts_with("tamper evident"));
        assert_eq!(tamper, outcome == Verified, "{outcome:?}");
        // C-EXTRACT: unverifiable is everything but verified.
        assert_eq!(outcome.is_unverifiable(), outcome != Verified);
    }
}

#[test]
fn integrity_and_time_evidence_stay_apart() {
    let verification = Scenario::new().verify();
    assert_eq!(verification.time, TimeEvidence::NotEvaluated);
    use Outcome::*;
    for outcome in [Verified, BeyondAnchor, Unsealed, Purged, Inconsistent] {
        assert!(!["met", "not_met", "no_evidence"].contains(&outcome.name()));
    }
}

#[test]
fn a_scheduled_scrub_raises_an_event_on_a_mismatch() {
    let mut scenario = Scenario::new();
    let mut scrub = Scrub::new(NonZeroU64::new(1_000).unwrap(), 500);
    assert_eq!(scrub.poll(499, || panic!("not due")), None);
    let clean = scrub.poll(500, || scenario.verify()).unwrap();
    assert!(clean.is_empty());
    assert_eq!(scrub.next_ns(), 1_500);
    let events = scrub
        .poll(1_500, || {
            scenario.verify_with(|_, start, _| {
                let mut bytes = range(start / 8);
                if start == 8 {
                    bytes[1] ^= 1;
                }
                RangeBytes::Bytes(bytes)
            })
        })
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].at_ns, 1_500);
    assert!(matches!(
        &events[0].finding,
        ScrubFinding::Range(range) if range.counter == Some(2)
    ));
}

/// Verifies `records` in place of the scenario's chain.
fn verify_records(
    scenario: &Scenario,
    records: &[SealRecord],
    journal_fault: Option<super::Inconsistency>,
    stores: &dyn AnchorEvidence,
) -> Verification {
    let externality = Externality {
        local_archive: ARCHIVE,
        ..Externality::default()
    };
    let evidence = Evidence {
        records,
        journal_fault,
        journal_id: JOURNAL,
        trust: scenario.trust.as_ref(),
        registry: &scenario.keys,
        heads: &scenario.heads,
        anchors: &scenario.anchors,
        anchor_faults: 0,
        stores,
        externality: &externality,
        written: &scenario.written,
    };
    verify(&evidence, |_, start, _| RangeBytes::Bytes(range(start / 8)))
}

#[test]
fn a_registry_commitment_missing_from_the_ledger_verifies_nothing() {
    let mut scenario = Scenario::new();
    let key = archival_key();
    let mut revoke = RegistryEntry {
        action: RegistryAction::Retire,
        sequence: 1,
        effective: 2,
        ..registration()
    };
    revoke.endorsement = authority()
        .sign(&revoke.endorsement_bytes(&ARCHIVE))
        .to_bytes();
    // The journal commits the retirement; the ledger supplied lacks it.
    scenario
        .journal
        .record_key_registry(
            &key_id(&key.verifying_key().to_bytes()),
            1,
            &revoke.encode(),
        )
        .unwrap();
    let verification = scenario.verify();
    assert!(
        verification
            .ranges
            .iter()
            .all(|range| range.outcome != Outcome::Verified),
        "{verification:?}"
    );
    assert!(
        verification.ranges[0]
            .reasons
            .contains(&Reason::MalformedEvidence)
    );
}

#[test]
fn a_record_rejected_at_its_position_is_never_verified() {
    let mut scenario = Scenario::new();
    let mut records = scenario.records();
    // A range record after the last record whose counter repeats and whose
    // bytes are not already covered: rejected at position 7, never verified.
    let mut repeated = records[2];
    repeated.start = 48;
    repeated.end = 56;
    records.push(repeated);
    let held = scenario.anchors.clone();
    let verification = verify_records(&scenario, &records, None, &Held(&held));
    assert_eq!(verification.journal_break, Some(7));
    let last = verification.ranges.last().unwrap();
    assert_eq!(last.counter, Some(2));
    assert_eq!(last.outcome, Outcome::Inconsistent);
    assert_eq!(last.first_inconsistent, Some(7));
}

#[test]
fn a_journal_fault_no_range_reaches_is_reported_and_scrubbed() {
    let mut scenario = Scenario::new();
    let records = scenario.records();
    let fault = super::Inconsistency::CounterGap {
        expected: 7,
        found: 0,
    };
    let held = scenario.anchors.clone();
    let verification = verify_records(&scenario, &records, Some(fault), &Held(&held));
    assert_eq!(verification.journal_break, Some(7));
    let mut scrub = Scrub::new(NonZeroU64::new(1_000).unwrap(), 0);
    let events = scrub.poll(0, || verification.clone()).unwrap();
    assert_eq!(
        events[0].finding,
        ScrubFinding::Journal {
            first_inconsistent: 7
        }
    );
}

/// Stores that also prove they held every anchor before any revocation.
#[derive(Debug)]
struct Predating<'a>(&'a [Anchor]);

impl AnchorEvidence for Predating<'_> {
    fn confirms(&self, anchor: &Anchor) -> bool {
        self.0.contains(anchor)
    }

    fn held_before_revocation_of(&self, _anchor: &Anchor, _key_id: &super::Digest) -> bool {
        true
    }
}

#[test]
fn a_revoked_keys_head_needs_an_anchor_proved_to_predate_the_revocation() {
    let mut scenario = Scenario::new();
    let key = archival_key();
    let mut revoke = RegistryEntry {
        action: RegistryAction::Revoke,
        sequence: 1,
        effective: 100,
        evidence: digest(b"compromised later"),
        ..registration()
    };
    revoke.endorsement = authority()
        .sign(&revoke.endorsement_bytes(&ARCHIVE))
        .to_bytes();
    let bytes = revoke.encode();
    scenario
        .journal
        .record_key_registry(&key_id(&key.verifying_key().to_bytes()), 1, &bytes)
        .unwrap();
    scenario.keys.push(bytes);
    scenario.anchor(6);
    let records = scenario.records();
    let held = scenario.anchors.clone();
    // An anchor that merely exists today proves no ordering.
    let unproved = verify_records(&scenario, &records, None, &Held(&held));
    assert_eq!(unproved.coverage.signed_through, None);
    assert!(
        unproved
            .ranges
            .iter()
            .all(|range| range.outcome != Outcome::Verified)
    );
    let proved = verify_records(&scenario, &records, None, &Predating(&held));
    assert_eq!(proved.coverage.signed_through, Some(6));
    // The same proof counts the anchors: no contradictory verdict.
    assert_eq!(proved.coverage.anchored_through, Some(6));
    assert!(proved.evidence.is_empty(), "{proved:?}");
    assert!(
        proved
            .ranges
            .iter()
            .all(|range| range.outcome == Outcome::Verified),
        "{proved:?}"
    );
}

#[test]
fn offline_replay_refuses_a_registration_effective_before_its_commitment() {
    let mut journal = IntegrityJournal::open(FaultDisk::default(), Path::new(DIR))
        .unwrap()
        .journal;
    for index in 0..6 {
        journal
            .seal_segment(3, index * 8, &range(index), false)
            .unwrap();
    }
    // Endorsed effective at 0, first committed at counter 6.
    let entry = registration().encode();
    journal
        .record_key_registry(
            &key_id(&archival_key().verifying_key().to_bytes()),
            0,
            &entry,
        )
        .unwrap();
    let records = journal.records().unwrap();
    let heads = [sign(&records[5]).encode()];
    let trust = trust();
    let externality = Externality::default();
    let verification = verify(
        &Evidence {
            records: &records,
            journal_fault: None,
            journal_id: JOURNAL,
            trust: Some(&trust),
            registry: &[entry],
            heads: &heads,
            anchors: &[],
            anchor_faults: 0,
            stores: &Held(&[]),
            externality: &externality,
            written: &[],
        },
        |_, start, _| RangeBytes::Bytes(range(start / 8)),
    );
    assert_eq!(verification.coverage.signed_through, None);
    assert!(
        verification
            .ranges
            .iter()
            .all(|range| range.reasons.contains(&Reason::MalformedEvidence)),
        "{verification:?}"
    );
}

#[test]
fn a_malformed_anchor_entry_is_malformed_evidence_not_an_absent_anchor() {
    let scenario = Scenario::new();
    let mut scenario = scenario;
    let records = scenario.records();
    let held = scenario.anchors.clone();
    let externality = Externality {
        local_archive: ARCHIVE,
        ..Externality::default()
    };
    let evidence = Evidence {
        records: &records,
        journal_fault: None,
        journal_id: JOURNAL,
        trust: scenario.trust.as_ref(),
        registry: &scenario.keys,
        heads: &scenario.heads,
        anchors: &[],
        anchor_faults: 1,
        stores: &Held(&held),
        externality: &externality,
        written: &scenario.written,
    };
    let verification = verify(&evidence, |_, start, _| RangeBytes::Bytes(range(start / 8)));
    assert!(
        verification
            .ranges
            .iter()
            .all(|range| range.outcome == Outcome::Inconsistent
                && range.reasons.contains(&Reason::MalformedEvidence)),
        "{verification:?}"
    );
}

#[test]
fn purges_are_matched_to_every_range_they_cover() {
    let mut scenario = Scenario::new();
    let records = scenario.records();
    // Two purges of recording 3: [0, 16) then [0, 32), after the seals.
    scenario
        .journal
        .record_purge(3, 0, 16, records[1].content)
        .unwrap();
    scenario
        .journal
        .record_purge(3, 0, 32, records[3].content)
        .unwrap();
    scenario.sign_head();
    let verification = scenario.verify();
    let purged: Vec<u64> = verification
        .ranges
        .iter()
        .filter(|range| range.outcome == Outcome::Purged)
        .map(|range| range.start)
        .collect();
    assert_eq!(purged, [0, 8, 16, 24], "{verification:?}");
}

#[test]
fn an_anchor_that_fails_validation_is_reported_not_taken_for_absence() {
    let mut scenario = Scenario::new();
    let records = scenario.records();
    // The only anchor's signature is broken: invalid evidence.
    let mut anchor = scenario.anchors[0];
    anchor.signed.signature[0] ^= 1;
    scenario.anchors = vec![anchor];
    let held = scenario.anchors.clone();
    let verification = verify_records(&scenario, &records, None, &Held(&held));
    assert!(verification.evidence.contains(&Reason::MalformedEvidence));
    assert!(
        verification
            .ranges
            .iter()
            .all(|range| range.outcome == Outcome::Inconsistent),
        "{verification:?}"
    );
    // No anchor at all is the ordinary absence.
    scenario.anchors.clear();
    let verification = verify_records(&scenario, &records, None, &Held(&[]));
    assert!(verification.evidence.is_empty());
    assert!(
        verification
            .ranges
            .iter()
            .all(|range| range.outcome == Outcome::BeyondAnchor),
        "{verification:?}"
    );
}

#[test]
fn evidence_faults_are_reported_and_scrubbed_with_no_range_to_expose_them() {
    let journal = IntegrityJournal::open(FaultDisk::default(), Path::new(DIR))
        .unwrap()
        .journal;
    let _ = journal;
    let trust = trust();
    let externality = Externality::default();
    let verification = verify(
        &Evidence {
            records: &[],
            journal_fault: None,
            journal_id: JOURNAL,
            trust: Some(&trust),
            registry: &[],
            heads: &[],
            anchors: &[],
            anchor_faults: 1,
            stores: &Held(&[]),
            externality: &externality,
            written: &[],
        },
        |_, _, _| RangeBytes::Missing,
    );
    assert!(verification.ranges.is_empty());
    assert_eq!(verification.evidence, [Reason::MalformedEvidence]);
    let mut scrub = Scrub::new(NonZeroU64::new(1_000).unwrap(), 0);
    let events = scrub.poll(0, || verification.clone()).unwrap();
    assert_eq!(
        events[0].finding,
        ScrubFinding::Evidence {
            reasons: vec![Reason::MalformedEvidence]
        }
    );
}

#[test]
fn a_chain_wide_fault_qualifies_a_purged_range_too() {
    let mut scenario = Scenario::new();
    let records = scenario.records();
    scenario
        .journal
        .record_purge(3, 0, 8, records[1].content)
        .unwrap();
    scenario.sign_head();
    let records = scenario.records();
    let held = scenario.anchors.clone();
    let externality = Externality {
        local_archive: ARCHIVE,
        ..Externality::default()
    };
    let evidence = Evidence {
        records: &records,
        journal_fault: None,
        journal_id: JOURNAL,
        trust: scenario.trust.as_ref(),
        registry: &scenario.keys,
        heads: &scenario.heads,
        anchors: &held,
        anchor_faults: 1,
        stores: &Held(&held),
        externality: &externality,
        written: &scenario.written,
    };
    let verification = verify(&evidence, |_, start, _| RangeBytes::Bytes(range(start / 8)));
    let first = &verification.ranges[0];
    assert_eq!(first.outcome, Outcome::Inconsistent, "{first:?}");
    assert!(first.reasons.contains(&Reason::MalformedEvidence));
    assert!(!first.reasons.contains(&Reason::UnauthenticatedPurge));
}

/// Vector V-1 (ADR-0104): segments `[0, 16)` and `[16, 32)` of recording
/// 3 offloaded, each with a copy record and its offload record on a valid,
/// signed chain, and `[32, 48)` local. `offload_second` drops the second
/// segment's offload record.
fn tiered(offload_second: bool) -> Scenario {
    let mut scenario = Scenario::new();
    let segments: &[(u64, u64)] = if offload_second {
        &[(0, 16), (16, 32)]
    } else {
        &[(0, 16)]
    };
    for (sequence, &(start, end)) in (0u64..).zip(segments) {
        scenario
            .journal
            .append(super::SealKind::Copy, 3, sequence, sequence, [5; 32])
            .unwrap();
        scenario
            .journal
            .record_offload(3, start, end, [6; 32])
            .unwrap();
    }
    scenario.sign_head();
    scenario
}

/// Below 32 the local store holds nothing: the start was raised.
fn remote_below_32(_: u64, start: u64, _: u64) -> RangeBytes {
    if start < 32 {
        RangeBytes::Missing
    } else {
        RangeBytes::Bytes(range(start / 8))
    }
}

#[test]
fn vector_v1_offloaded_ranges_keep_their_seal_outcome_and_report_residency() {
    let mut scenario = tiered(true);
    let verification = scenario.verify_with(remote_below_32);
    let sealed: Vec<_> = verification
        .ranges
        .iter()
        .filter(|range| range.counter.is_some())
        .collect();
    assert_eq!(sealed.len(), 6, "{verification:?}");
    for range in &sealed {
        assert!(
            matches!(range.outcome, Outcome::Verified | Outcome::BeyondAnchor),
            "{range:?}"
        );
        assert!(
            !range.reasons.contains(&Reason::ShortenedIndex),
            "{range:?}"
        );
        let offloaded = matches!(range.residency, Residency::Offloaded { .. });
        assert_eq!(offloaded, range.end <= 32, "{range:?}");
    }
    // The anchor at record 4 covers ranges 0 to 3: their outcome is the
    // one their seal gives, offloaded or not.
    assert_eq!(sealed[0].outcome, Outcome::Verified);
    assert_eq!(sealed[3].outcome, Outcome::Verified);
    assert_eq!(sealed[4].residency, Residency::Local);
    assert_eq!(Residency::Local.name(), "local");
    assert_eq!(sealed[0].residency.name(), "offloaded");
}

#[test]
fn vector_v1_without_the_second_offload_record_reports_it_inconsistent() {
    let mut scenario = tiered(false);
    let verification = scenario.verify_with(remote_below_32);
    for range in verification
        .ranges
        .iter()
        .filter(|range| range.counter.is_some())
    {
        if range.end <= 16 {
            assert!(matches!(range.residency, Residency::Offloaded { .. }));
            assert_ne!(range.outcome, Outcome::Inconsistent, "{range:?}");
        } else if range.end <= 32 {
            assert_eq!(range.outcome, Outcome::Inconsistent, "{range:?}");
            assert_eq!(range.reasons, vec![Reason::ShortenedIndex]);
            assert_eq!(range.residency, Residency::Local);
        } else {
            assert_eq!(range.residency, Residency::Local);
        }
    }
}

#[test]
fn an_offload_record_no_signed_head_covers_is_missing_evidence() {
    let mut scenario = Scenario::new();
    scenario
        .journal
        .append(super::SealKind::Copy, 3, 0, 0, [5; 32])
        .unwrap();
    let offload = scenario.journal.record_offload(3, 0, 16, [6; 32]).unwrap();
    let verification = scenario.verify_with(remote_below_32);
    let first = &verification.ranges[0];
    assert_eq!(first.outcome, Outcome::Inconsistent);
    assert!(first.reasons.contains(&Reason::MissingEvidence));
    assert_eq!(first.first_inconsistent, Some(offload.counter));
}

#[test]
fn a_restore_record_makes_the_range_local_again() {
    let mut scenario = tiered(true);
    scenario.journal.record_restore(3, 16, 32, [6; 32]).unwrap();
    scenario.sign_head();
    let verification = scenario.verify_with(remote_below_32);
    let second = verification
        .ranges
        .iter()
        .find(|range| range.start == 16)
        .unwrap();
    assert_eq!(second.residency, Residency::Local);
    assert_eq!(second.outcome, Outcome::Inconsistent, "read back missing");
}

#[test]
fn truncated_tail_below_head_anchor_or_both_is_inconsistent_with_first_lost() {
    // 1) Cut below trusted head only (records 0..5, head at 6, anchor at 3).
    {
        let mut scenario = Scenario::new();
        scenario.anchors.clear();
        scenario.anchor(3);
        let mut records = scenario.records();
        records.truncate(5);
        let verification = verify_records(&scenario, &records, None, &Held(&scenario.anchors));
        let tail = verification.ranges.last().unwrap();
        assert_eq!(tail.counter, None);
        assert_eq!(tail.start, 32);
        assert_eq!(tail.end, 48);
        assert_eq!(tail.outcome, Outcome::Inconsistent);
        assert_eq!(
            tail.reasons,
            vec![Reason::Corruption, Reason::MissingEvidence]
        );
        assert_eq!(tail.first_inconsistent, Some(5));
    }
    // 2) Cut below counting anchor only (records 0..4, head at 3, anchor at 4).
    {
        let mut scenario = Scenario::new();
        scenario.heads.clear();
        let records = scenario.records();
        scenario.heads.push(sign(&records[3]).encode());
        let truncated = records[..4].to_vec();
        let verification = verify_records(&scenario, &truncated, None, &Held(&scenario.anchors));
        let tail = verification.ranges.last().unwrap();
        assert_eq!(tail.counter, None);
        assert_eq!(tail.outcome, Outcome::Inconsistent);
        assert_eq!(
            tail.reasons,
            vec![Reason::ConflictingAnchors, Reason::MissingEvidence]
        );
        assert_eq!(tail.first_inconsistent, Some(4));
    }
    // 3) Cut below both head (6) and anchor (4), and cut to no surviving seal (records 0..1).
    {
        let mut scenario = Scenario::new();
        let records = scenario.records();
        let verification = verify_records(&scenario, &records[..1], None, &Held(&scenario.anchors));
        assert_eq!(verification.ranges.len(), 1);
        let tail = &verification.ranges[0];
        assert_eq!(tail.counter, None);
        assert_eq!((tail.start, tail.end), (0, 48));
        assert_eq!(tail.outcome, Outcome::Inconsistent);
        assert_eq!(
            tail.reasons,
            vec![
                Reason::Corruption,
                Reason::ConflictingAnchors,
                Reason::MissingEvidence
            ]
        );
        assert_eq!(tail.first_inconsistent, Some(1));
    }
}

#[test]
fn rollback_rewritten_past_anchored_counter_marks_tail_inconsistent() {
    let mut scenario = Scenario::new();
    scenario.heads.clear();
    let mut records = scenario.records();
    scenario.heads.push(sign(&records[2]).encode());
    // Replace record 4 (anchored) and append a rewritten tail at 5.
    let mut alt = IntegrityJournal::open(FaultDisk::default(), Path::new(DIR))
        .unwrap()
        .journal;
    let mut ledger =
        Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(FaultDisk::default(), Path::new(DIR), KEYS_FILE)
            .unwrap();
    KeyRegistry::new(trust())
        .append(&registration(), &mut alt, &mut ledger)
        .unwrap();
    for index in 0..3 {
        alt.seal_segment(3, index * 8, &range(index), false)
            .unwrap();
    }
    alt.seal_segment(3, 24, &[99u8; 8], false).unwrap();
    let alt_records = alt.records().unwrap();
    records.truncate(4);
    records.push(alt_records[4]);
    // Make written extend past sealed range to observe tail.
    scenario.written = vec![(3, 56)];
    let verification = verify_records(&scenario, &records, None, &Held(&scenario.anchors));
    let tail = verification.ranges.last().unwrap();
    assert_eq!(tail.counter, None);
    assert_eq!(tail.outcome, Outcome::Inconsistent);
    assert!(tail.reasons.contains(&Reason::ConflictingAnchors));
    assert!(tail.reasons.contains(&Reason::MissingEvidence));
    assert_eq!(tail.first_inconsistent, Some(4));
}

#[test]
fn truncation_after_head_and_anchor_stays_unsealed() {
    let mut scenario = Scenario::new();
    scenario.written = vec![(3, 64)];
    let verification = scenario.verify();
    let tail = verification.ranges.last().unwrap();
    assert_eq!(tail.counter, None);
    assert_eq!((tail.start, tail.end), (48, 64));
    assert_eq!(tail.outcome, Outcome::Unsealed);
    assert!(tail.reasons.is_empty());
    assert_eq!(tail.first_inconsistent, None);
}

#[test]
fn record_removed_from_middle_reports_no_byte_in_two_ranges() {
    let mut scenario = Scenario::new();
    scenario.heads.clear();
    scenario.anchors.clear();
    let mut records = scenario.records();
    // Remove record 3 ([16, 24)), breaking the chain at index 3.
    records.remove(3);
    scenario.written = vec![(3, 64)];
    let verification = verify_records(&scenario, &records, None, &Held(&scenario.anchors));
    for pair in verification.ranges.windows(2) {
        assert!(
            pair[0].end <= pair[1].start,
            "overlapping ranges: {:?} and {:?}",
            pair[0],
            pair[1]
        );
    }
    let tail = verification.ranges.last().unwrap();
    assert_eq!(tail.counter, None);
    assert_eq!((tail.start, tail.end), (48, 64));
    assert_eq!(tail.outcome, Outcome::Inconsistent);
    assert_eq!(tail.reasons, vec![Reason::Corruption]);
    assert_eq!(tail.first_inconsistent, Some(3));
}

fn assert_no_overlapping_bytes(ranges: &[RangeReport]) {
    let mut by_recording: std::collections::BTreeMap<u64, Vec<(u64, u64)>> =
        std::collections::BTreeMap::new();
    for range in ranges {
        by_recording
            .entry(range.recording)
            .or_default()
            .push((range.start, range.end));
    }
    for (recording, mut intervals) in by_recording {
        intervals.sort_unstable();
        for pair in intervals.windows(2) {
            assert!(
                pair[0].1 <= pair[1].0,
                "recording {recording} has overlapping ranges: {:?} and {:?}",
                pair[0],
                pair[1]
            );
        }
    }
}

#[test]
fn duplicated_seal_record_is_not_reported_under_two_outcomes() {
    // 1) Without anchor: accepted range stays BeyondAnchor, duplicate record 7 adds no second range,
    // and journal_break names 7.
    {
        let mut scenario = Scenario::new();
        scenario.anchors.clear();
        let mut records = scenario.records();
        let duplicate = records[2];
        records.push(duplicate);
        let verification = verify_records(&scenario, &records, None, &Held(&scenario.anchors));
        assert_eq!(verification.journal_break, Some(7));
        assert_no_overlapping_bytes(&verification.ranges);
        assert_eq!(
            verification
                .ranges
                .iter()
                .filter(|r| (r.start, r.end) == (8, 16))
                .count(),
            1
        );
    }
    // 2) With anchor at record 4: no byte in two ranges, journal_break names 7.
    {
        let mut scenario = Scenario::new();
        let mut records = scenario.records();
        let duplicate = records[2];
        records.push(duplicate);
        let verification = verify_records(&scenario, &records, None, &Held(&scenario.anchors));
        assert_eq!(verification.journal_break, Some(7));
        assert_no_overlapping_bytes(&verification.ranges);
    }
}

#[test]
fn rejected_records_overlapping_accepted_or_each_other_emit_uncovered_bytes_only() {
    let mut scenario = Scenario::new();
    scenario.heads.clear();
    scenario.anchors.clear();
    let mut records = scenario.records();
    // Accepted prefix covers [0, 48).
    // Append a rejected record partially overlapping [40, 56) -> only [48, 56) emitted.
    let mut partial = records[6];
    partial.start = 40;
    partial.end = 56;
    records.push(partial);
    // Append a second rejected record overlapping the first [52, 64) -> only [56, 64) emitted.
    let mut second = records[6];
    second.start = 52;
    second.end = 64;
    records.push(second);

    let verification = verify_records(&scenario, &records, None, &Held(&scenario.anchors));
    assert_eq!(verification.journal_break, Some(7));
    assert_no_overlapping_bytes(&verification.ranges);
    let tail_ranges: Vec<(u64, u64)> = verification
        .ranges
        .iter()
        .filter(|r| r.start >= 48)
        .map(|r| (r.start, r.end))
        .collect();
    assert_eq!(tail_ranges, vec![(48, 56), (56, 64)]);
}
