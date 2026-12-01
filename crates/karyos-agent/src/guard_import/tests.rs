// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use super::{Action, Check, GuardDecision, GuardImports, ImportRefusal};
use crate::journal::{JournalRecord, Kind};

fn close(operation: u64, epoch: u64, index: u64) -> GuardDecision<'static> {
    GuardDecision::new("c1", 9, Action::Close, operation, 77, 5, epoch, index, 3)
}

fn reopen(operation: u64, epoch: u64, index: u64) -> GuardDecision<'static> {
    GuardDecision::new("c1", 9, Action::Reopen, operation, 77, 5, epoch, index, 3)
}

/// The record keeps the Cluster's operation id, and the requester and the
/// relay apart; it round-trips through the journal's layout.
#[test]
fn the_record_carries_the_clusters_operation_and_the_relay_apart() {
    let record = close(41, 3, 12).record(Kind::GuardDecisionImported, 100);
    assert_eq!(record.operation, 41);
    assert_eq!(record.operator, 77);
    assert_eq!(record.relay, 5);
    assert_eq!(record.expected, 3);
    assert_eq!(record.word, 12);
    assert_eq!(record.parameters, 3);
    assert_eq!(record.target, b"c1");
    assert_eq!(record.command, b"close");
    assert_eq!(JournalRecord::decode(&record.encode()), Some(record));
    let refused = reopen(42, 2, 13).record(Kind::GuardDecisionRefused, 101);
    assert_eq!(JournalRecord::decode(&refused.encode()), Some(refused));
}

/// A decision at or below the last import's index, or at an older epoch,
/// is stale; a later one imports; the same one again is a retry.
#[test]
fn an_older_decision_is_stale_and_the_same_one_a_retry() {
    let mut imports = GuardImports::default();
    assert_eq!(imports.check(&close(41, 3, 12)), Check::Import);
    imports.imported(&close(41, 3, 12));
    assert_eq!(imports.check(&close(41, 3, 12)), Check::Duplicate);
    assert_eq!(
        imports.check(&close(40, 1, 7)),
        Check::Refuse(ImportRefusal::Stale)
    );
    assert_eq!(
        imports.check(&reopen(43, 2, 15)),
        Check::Refuse(ImportRefusal::Stale),
        "an older epoch at a later index"
    );
    assert_eq!(imports.check(&reopen(43, 4, 15)), Check::Import);
    imports.imported(&reopen(43, 4, 15));
    assert_eq!(
        imports.check(&close(41, 3, 12)),
        Check::Refuse(ImportRefusal::Stale),
        "the old close, replayed after the reopen"
    );
    // Another guard, or another Cluster, has its own history.
    let other = GuardDecision::new("c2", 9, Action::Close, 41, 77, 0, 3, 12, 3);
    assert_eq!(imports.check(&other), Check::Import);
}

/// A decision whose epoch contradicts its action, or without an id, a
/// requester or a Cluster, is refused.
#[test]
fn an_inconsistent_or_malformed_decision_is_refused() {
    let imports = GuardImports::default();
    assert_eq!(
        imports.check(&close(41, 2, 12)),
        Check::Refuse(ImportRefusal::Inconsistent)
    );
    assert_eq!(
        imports.check(&reopen(41, 3, 12)),
        Check::Refuse(ImportRefusal::Inconsistent)
    );
    assert_eq!(
        imports.check(&close(0, 3, 12)),
        Check::Refuse(ImportRefusal::Malformed)
    );
    let anonymous = GuardDecision::new("c1", 9, Action::Close, 41, 0, 5, 3, 12, 3);
    assert_eq!(
        imports.check(&anonymous),
        Check::Refuse(ImportRefusal::Malformed)
    );
    let unnamed = GuardDecision::new("", 9, Action::Close, 41, 77, 5, 3, 12, 3);
    assert_eq!(
        imports.check(&unnamed),
        Check::Refuse(ImportRefusal::Malformed)
    );
}

/// The last imports are rebuilt from the journal's imported records; a
/// refused record rebuilds nothing.
#[test]
fn the_last_imports_are_rebuilt_from_the_journal() {
    let records = [
        close(41, 3, 12).record(Kind::GuardDecisionImported, 1),
        reopen(42, 2, 13).record(Kind::GuardDecisionRefused, 2),
    ];
    let imports = GuardImports::rebuild(&records);
    assert_eq!(imports.check(&close(41, 3, 12)), Check::Duplicate);
    assert_eq!(
        imports.check(&close(40, 1, 7)),
        Check::Refuse(ImportRefusal::Stale)
    );
    assert_eq!(imports.check(&reopen(42, 4, 13)), Check::Import);
}
