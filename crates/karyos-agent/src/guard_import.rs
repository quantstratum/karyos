// SPDX-License-Identifier: Apache-2.0

//! The import of a Cluster's replicated guard decisions into the
//! operations journal, by operation id (karyos#703, M13; owner item 36's
//! "audit import", item 43's relayed request).
//!
//! A guard a Cluster closes or reopens through its log is not a local
//! decision: the agent's journal records the Cluster's own decision, under
//! the operation id the Cluster applied it with, never a local inference.
//!
//! - **What.** A [`GuardDecision`]: the Cluster's name, the guard, close
//!   or reopen, the operation id, the requester the Cluster's audit names,
//!   the relaying identity that delivered it to this agent, the guard's
//!   epoch after it, the log index it applied at and the Cluster's reason
//!   code. With the `replicated-guards` feature,
//!   `replicated_guards::decision` builds one from an applied guard effect;
//!   a lapse or a definition carries no operation id and is not imported.
//! - **Requester and relay apart.** The record's `operator` is the
//!   requester, its `relay` the identity that relayed the decision; a
//!   relay is never recorded as the requester (item 43).
//! - **Imported.** [`Kind::GuardDecisionImported`], durable: `guard`,
//!   `operation`, `operator` (requester), `relay`, `expected` (the epoch
//!   after it), `word` (the log index), `parameters` (the Cluster's reason
//!   code), `code` 0, `target` (the Cluster), `command` (`close` or
//!   `reopen`).
//! - **Stale.** A decision at or below the log index of the last decision
//!   imported for that guard of that Cluster, or at an older epoch, is
//!   refused and recorded as refused: [`Kind::GuardDecisionRefused`] with
//!   the same fields and [`ImportRefusal::Stale`]'s code in `code`. A
//!   decision whose epoch contradicts it (a close leaving the guard open,
//!   or a reopen leaving it closed) is refused the same way,
//!   [`ImportRefusal::Inconsistent`].
//! - **Retry.** The same operation at the same index as the last import
//!   is already recorded: it is answered [`ImportAnswer::Duplicate`] and
//!   records nothing.
//! - **Restart.** The agent rebuilds the last import of each guard from
//!   the journal at start, so a stale decision stays refused across
//!   restarts.

use std::collections::BTreeMap;

use crate::journal::{JournalRecord, Kind};

/// A replicated guard decision's action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// A close.
    Close,
    /// A reopen.
    Reopen,
}

impl Action {
    /// Its name in the record's `command`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Close => "close",
            Self::Reopen => "reopen",
        }
    }

    const fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"close" => Some(Self::Close),
            b"reopen" => Some(Self::Reopen),
            _ => None,
        }
    }
}

/// A Cluster's replicated guard decision, as the agent imports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GuardDecision<'a> {
    /// The Cluster's name.
    pub cluster: &'a str,
    /// The guard.
    pub guard: u64,
    /// Close or reopen.
    pub action: Action,
    /// The Cluster's operation id; never 0.
    pub operation: u64,
    /// The requester the Cluster's audit names; never 0.
    pub requester: u64,
    /// The identity that relayed the decision to this agent; 0 when the
    /// agent read it from the Cluster itself.
    pub relay: u64,
    /// The guard's epoch after it: odd closed, even open.
    pub epoch: u64,
    /// The log index it applied at.
    pub index: u64,
    /// The Cluster's reason code.
    pub reason: u32,
}

impl<'a> GuardDecision<'a> {
    /// A decision of `cluster` on `guard`.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "the decision's audit fields")]
    pub const fn new(
        cluster: &'a str,
        guard: u64,
        action: Action,
        operation: u64,
        requester: u64,
        relay: u64,
        epoch: u64,
        index: u64,
        reason: u32,
    ) -> Self {
        Self {
            cluster,
            guard,
            action,
            operation,
            requester,
            relay,
            epoch,
            index,
            reason,
        }
    }

    /// Its journal record of `kind` at host time `now`.
    #[must_use]
    pub fn record(&self, kind: Kind, now: u64) -> JournalRecord {
        let mut record = JournalRecord::new(kind, now);
        record.guard = self.guard;
        record.operation = self.operation;
        record.operator = self.requester;
        record.relay = self.relay;
        record.expected = self.epoch;
        record.word = self.index;
        record.parameters = u64::from(self.reason);
        record.target = self.cluster.as_bytes().to_vec();
        record.command = self.action.name().as_bytes().to_vec();
        record
    }
}

/// Why a decision was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportRefusal {
    /// At or below the last imported decision's log index for its guard,
    /// or at an older epoch.
    Stale,
    /// Its epoch contradicts its action.
    Inconsistent,
    /// An operation id or a requester of 0, or no Cluster name.
    Malformed,
}

impl ImportRefusal {
    /// Its code in the refused record's `code`.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Stale => 1,
            Self::Inconsistent => 2,
            Self::Malformed => 3,
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stale => "stale",
            Self::Inconsistent => "inconsistent",
            Self::Malformed => "malformed",
        }
    }
}

/// How the agent answered an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportAnswer {
    /// Recorded at `position` of `recording`, durable.
    Imported {
        /// The journal recording.
        recording: u64,
        /// The record's position.
        position: u64,
    },
    /// The last import of its guard already: nothing recorded.
    Duplicate,
    /// Refused, and recorded as refused at `position` of `recording`.
    Refused {
        /// Why.
        refusal: ImportRefusal,
        /// The journal recording.
        recording: u64,
        /// The refused record's position.
        position: u64,
    },
    /// No journal, or it could not make the record durable: nothing is
    /// recorded.
    JournalUnavailable,
}

/// The last decision imported per guard of each Cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Last {
    operation: u64,
    epoch: u64,
    index: u64,
}

/// What [`GuardImports::check`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// Import it.
    Import,
    /// Already imported.
    Duplicate,
    /// Refuse it.
    Refuse(ImportRefusal),
}

/// The last import of each guard of each Cluster.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GuardImports {
    last: BTreeMap<(Vec<u8>, u64), Last>,
}

impl GuardImports {
    /// Rebuilt from the journal's imported records, oldest first.
    pub(crate) fn rebuild(records: &[JournalRecord]) -> Self {
        let mut imports = Self::default();
        for record in records
            .iter()
            .filter(|record| record.kind == Kind::GuardDecisionImported)
        {
            if Action::from_name(&record.command).is_some() {
                imports.note(
                    &record.target,
                    record.guard,
                    record.operation,
                    record.expected,
                    record.word,
                );
            }
        }
        imports
    }

    /// Whether `decision` is imported, a retry, or refused.
    pub(crate) fn check(&self, decision: &GuardDecision<'_>) -> Check {
        if decision.operation == 0 || decision.requester == 0 || decision.cluster.is_empty() {
            return Check::Refuse(ImportRefusal::Malformed);
        }
        let closed = !decision.epoch.is_multiple_of(2);
        if closed != (decision.action == Action::Close) {
            return Check::Refuse(ImportRefusal::Inconsistent);
        }
        let key = (decision.cluster.as_bytes().to_vec(), decision.guard);
        match self.last.get(&key) {
            Some(last) if last.operation == decision.operation && last.index == decision.index => {
                Check::Duplicate
            }
            Some(last) if decision.index <= last.index || decision.epoch < last.epoch => {
                Check::Refuse(ImportRefusal::Stale)
            }
            _ => Check::Import,
        }
    }

    /// Notes an imported decision.
    pub(crate) fn imported(&mut self, decision: &GuardDecision<'_>) {
        self.note(
            decision.cluster.as_bytes(),
            decision.guard,
            decision.operation,
            decision.epoch,
            decision.index,
        );
    }

    fn note(&mut self, cluster: &[u8], guard: u64, operation: u64, epoch: u64, index: u64) {
        self.last.insert(
            (cluster.to_vec(), guard),
            Last {
                operation,
                epoch,
                index,
            },
        );
    }
}

#[cfg(test)]
mod tests;
