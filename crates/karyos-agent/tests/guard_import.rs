// SPDX-License-Identifier: Apache-2.0

//! The import of replicated guard decisions by operation id (karyos#703,
//! M13), against a real guard table that stands in for the product's
//! Cluster: each applied close and reopen reaches the agent's journal
//! with the Cluster's operation id, the requester and the relay apart; a
//! stale decision, an older close replayed after later ones, is refused
//! and recorded as refused, before and after a restart.

#![cfg(all(target_os = "linux", feature = "replicated-guards"))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::path::{Path, PathBuf};

use karyos_agent::guard_import::{Action, ImportAnswer, ImportRefusal};
use karyos_agent::journal::{HISTORY_MAX, JournalRecord, Kind};
use karyos_agent::replicated_guards::decision;
use karyos_agent::{Agent, AgentConfig};
use karyos_cluster::guards::{GuardBounds, GuardEffect, GuardEntry, GuardTable, Profile};

const CLUSTER: &str = "orders";
const GUARD: u64 = 9;
const REQUESTER: u64 = 77;
const RELAY: u64 = 5;
const LIFETIME: u64 = 2_000;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-gi-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn agent(dir: &Path) -> Agent {
    Agent::new(AgentConfig::new(Vec::new()).with_journal(dir.join("journal")))
}

/// A guard table at log index `index`, on log time = index.
struct Cluster {
    table: GuardTable,
    index: u64,
}

impl Cluster {
    fn new() -> Self {
        let bounds = GuardBounds::new(4, LIFETIME, 100, Profile::Durable).unwrap();
        let mut cluster = Self {
            table: GuardTable::new(bounds),
            index: 0,
        };
        cluster.apply(GuardEntry::Bounds(bounds));
        cluster.apply(GuardEntry::Define {
            guard: GUARD,
            policy: 1,
        });
        cluster
    }

    /// Applies `entry` at the next index; its guard effects.
    fn apply(&mut self, entry: GuardEntry) -> Vec<GuardEffect> {
        self.index += 1;
        self.table.apply(entry, self.index, self.index).unwrap();
        self.table.effects().to_vec()
    }

    fn close(&mut self, operation: u64) -> GuardEffect {
        let effects = self.apply(GuardEntry::Close {
            guard: GUARD,
            operation,
            requester: REQUESTER,
            reason: 4,
        });
        effects[0]
    }

    fn reopen(&mut self, operation: u64) -> GuardEffect {
        let fence = self.table.guard(GUARD).unwrap().fence;
        let index = self.index + 1;
        self.apply(GuardEntry::Renew { issued: index });
        let effects = self.apply(GuardEntry::Reopen {
            guard: GUARD,
            fence,
            operation,
            requester: REQUESTER,
            reason: 4,
        });
        effects[0]
    }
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

/// Each replicated close and reopen is journalled with the Cluster's
/// operation id, its epoch and log index, and the requester and the relay
/// as separate fields.
#[test]
fn a_replicated_close_and_reopen_are_journalled_by_operation_id() {
    let dir = dir("journalled");
    let mut agent = agent(&dir);
    let mut cluster = Cluster::new();
    let close = cluster.close(101);
    let reopen = cluster.reopen(102);
    for effect in [&close, &reopen] {
        let decision = decision(effect, CLUSTER, RELAY).unwrap();
        assert!(matches!(
            agent.import_guard_decision(&decision),
            ImportAnswer::Imported { .. }
        ));
        // The same decision again records nothing.
        assert_eq!(
            agent.import_guard_decision(&decision),
            ImportAnswer::Duplicate
        );
    }
    let records = imports(&mut agent);
    assert_eq!(records.len(), 2);
    for (record, (operation, action, epoch)) in records
        .iter()
        .zip([(101, Action::Close, 1), (102, Action::Reopen, 2)])
    {
        assert_eq!(record.kind, Kind::GuardDecisionImported);
        assert_eq!(record.guard, GUARD);
        assert_eq!(record.operation, operation);
        assert_eq!(record.operator, REQUESTER, "the requester");
        assert_eq!(record.relay, RELAY, "the relay, apart");
        assert_eq!(record.expected, epoch);
        assert_eq!(record.parameters, 4, "the Cluster's reason");
        assert_eq!(record.code, 0);
        assert_eq!(record.target, CLUSTER.as_bytes());
        assert_eq!(record.command, action.name().as_bytes());
    }
    assert!(
        records[0].word < records[1].word,
        "the log indices, in order"
    );
    // A definition, a lease renewal or a lapse is no operator decision.
    let mut fresh = Cluster::new();
    let index = fresh.index + 1;
    for effect in fresh.apply(GuardEntry::Renew { issued: index }) {
        assert_eq!(decision(&effect, CLUSTER, RELAY), None);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An older close that arrives after later decisions (a lagging relay's
/// replay) is refused and recorded as refused, and stays refused after a
/// restart, which rebuilds the last import from the journal.
#[test]
fn a_stale_close_is_refused_and_recorded() {
    let dir = dir("stale");
    let mut cluster = Cluster::new();
    let old = cluster.close(201);
    let reopen = cluster.reopen(202);
    let close = cluster.close(203);
    {
        let mut agent = agent(&dir);
        for effect in [&old, &reopen, &close] {
            let decision = decision(effect, CLUSTER, RELAY).unwrap();
            assert!(matches!(
                agent.import_guard_decision(&decision),
                ImportAnswer::Imported { .. }
            ));
        }
        let stale = decision(&old, CLUSTER, RELAY).unwrap();
        assert!(matches!(
            agent.import_guard_decision(&stale),
            ImportAnswer::Refused {
                refusal: ImportRefusal::Stale,
                ..
            }
        ));
        agent.stop().unwrap();
    }
    let mut agent = agent(&dir);
    let stale = decision(&old, CLUSTER, 0).unwrap();
    assert!(matches!(
        agent.import_guard_decision(&stale),
        ImportAnswer::Refused {
            refusal: ImportRefusal::Stale,
            ..
        }
    ));
    let last = decision(&close, CLUSTER, RELAY).unwrap();
    assert_eq!(agent.import_guard_decision(&last), ImportAnswer::Duplicate);
    let records = imports(&mut agent);
    let kinds: Vec<_> = records.iter().map(|record| record.kind).collect();
    assert_eq!(
        kinds,
        [
            Kind::GuardDecisionImported,
            Kind::GuardDecisionImported,
            Kind::GuardDecisionImported,
            Kind::GuardDecisionRefused,
            Kind::GuardDecisionRefused,
        ]
    );
    for refused in &records[3..] {
        assert_eq!(refused.operation, 201, "the stale decision's own id");
        assert_eq!(refused.code, ImportRefusal::Stale.code());
        assert_eq!(refused.operator, REQUESTER);
    }
    assert_eq!(records[3].relay, RELAY);
    assert_eq!(records[4].relay, 0);
    let _ = std::fs::remove_dir_all(&dir);
}
