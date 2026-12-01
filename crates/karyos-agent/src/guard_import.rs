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
//!
//! # Verified decisions
//!
//! With the authenticated capability (karyos#649; owner item 36,
//! ADR-0076 clause 5), a decision is imported only with the authority's
//! signed GUARD STATE for it. The product sets the gate and the authority
//! keys of each Cluster with `Agent::require_verified_guard_decisions`
//! ([`GuardAuthority`]):
//!
//! - **Gate passed.** An unsigned decision (`Agent::import_guard_decision`)
//!   is refused [`ImportRefusal::Unverified`] and recorded as refused. A
//!   decision with its datagram (`Agent::import_verified_guard_decision`)
//!   is verified under its Cluster's keys
//!   (`karyos_protocol::network::authenticated::verify`): the datagram
//!   must be a GUARD STATE that a key of that Cluster signed, for the
//!   decision's guard and at its epoch. A datagram that does not verify,
//!   or verifies for another guard or epoch, is refused
//!   [`ImportRefusal::Forged`] and recorded as refused. One that verifies
//!   is imported as above, the signed datagram kept as the record's
//!   [`JournalRecord::evidence`], so the journal holds what the authority
//!   signed.
//! - **Gate closed.** Every verified import is answered
//!   [`ImportAnswer::GateClosed`] and records nothing, and an unsigned
//!   decision is imported as before (the unauthenticated profile).
//! - **What is signed.** Only the guard and its epoch are authenticated:
//!   the STATE signs the authority, the guard and the epoch. The operation
//!   id, the requester, the relay, the log index and the reason are the
//!   relaying party's claim until a signed GUARD message carries them
//!   (karyos#649).
//! - **One import per signed epoch.** So that a genuine STATE cannot be
//!   imported again under another operation id, requester or index, a
//!   verified decision at the epoch last imported for its guard is
//!   refused [`ImportRefusal::Stale`] unless it is the same operation (then
//!   it is the last import again, [`ImportAnswer::Duplicate`]).
//!
//! # The close's acknowledgement
//!
//! A replicated close is effective only when every driver that enforces
//! the guard is (SPEC §13, the Audited operations row). Each driver's part
//! after an imported close is a separate entry: a [`DriverCloseAck`],
//! the fields of `karyos_driver::guard_ack::DriverClose` (karyos#689), the
//! product converting one into the other, recorded with
//! `Agent::record_close_ack` as [`Kind::GuardCloseAcknowledged`], durable:
//! `guard`, `operation` (the close's), `expected` (the close's epoch),
//! `parameters` the driver, `word` the epoch it applied
//! ([`crate::journal::UNKNOWN_OUTCOME`] for none), `code` its
//! [`AckState`], `target` the Cluster, `command` the state's name, and in
//! `reason` its remaining backend work, its pending and overdue senders,
//! whether it registers none, did not answer or answered stale, and its
//! unreachable receivers ([`UnreachableReceivers`], which the state does
//! not depend on).
//! - **Matched.** It is recorded only for the close last imported for that
//!   guard of that Cluster, at its epoch: an acknowledgement of any other
//!   is answered [`AckAnswer::Unmatched`] and records nothing, so the
//!   journal never shows an acknowledgement without its close.
//! - **Derived state.** [`AckState`] is derived from the fields, never
//!   given, as `DriverClose::effective` derives it: effective only when
//!   the driver answered for that close, applied it or a later epoch,
//!   registers a sender, has none pending and no backend work left. Its
//!   overdue senders (a subset of the pending ones) and its unreachable
//!   receivers are recorded, not part of the state.
//! - **Each report.** Every report is recorded, a driver's pending part and
//!   its later effective one alike: the entries are the history.

use std::collections::BTreeMap;

use karyos_protocol::network::authenticated::verify::{
    GuardKey, ProfileGate, named_key, verify_state,
};
use karyos_protocol::protection::signed::AuthorityVerifier;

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

/// A driver's state after a replicated close, derived from its
/// [`DriverCloseAck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AckState {
    /// Effective: applied, every sender resolved, no backend work left.
    Effective,
    /// Answered for the close, and not yet effective: senders pending,
    /// work in flight, or no sender registered.
    Incomplete,
    /// No answer, or one for an older close: what it applied is unknown.
    Unknown,
}

impl AckState {
    /// Its code in the record's `code`.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Effective => 0,
            Self::Incomplete => 1,
            Self::Unknown => 2,
        }
    }

    /// Its name in the record's `command`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Effective => "effective",
            Self::Incomplete => "incomplete",
            Self::Unknown => "unknown",
        }
    }
}

/// One driver's part of a replicated close's acknowledgement: the fields
/// of `karyos_driver::guard_ack::DriverClose` (karyos#689).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DriverCloseAck {
    /// The driver.
    pub driver: u64,
    /// The close epoch every registered sender applied; `None` while one
    /// is pending, with no sender, or without an answer.
    pub applied_epoch: Option<u64>,
    /// The backend work its applied senders still have in flight.
    pub remaining_work: u64,
    /// It did not answer.
    pub unanswered: bool,
    /// Its answer was for an older close.
    pub stale: bool,
    /// Senders that have not applied the close, or could not be read.
    pub pending_senders: u64,
    /// Of those, the ones past the driver's acknowledgement timeout.
    pub overdue_senders: u64,
    /// It registers no sender.
    pub no_senders: bool,
    /// The receivers it could not reach.
    pub unreachable: UnreachableReceivers,
}

/// The receivers a driver could not reach, as `karyos_driver::guard_ack`
/// reports them: no count yet, since receiver membership is not tracked
/// (`Unreachable::NotTracked`); a count variant comes with it. Never read
/// as "none unreachable".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnreachableReceivers {
    /// The driver did not answer.
    #[default]
    Unanswered,
    /// The driver tracks no receiver membership.
    NotTracked,
}

impl UnreachableReceivers {
    /// Its name in the record's `reason`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unanswered => "unanswered",
            Self::NotTracked => "not_tracked",
        }
    }
}

impl DriverCloseAck {
    /// Driver `driver`'s part: no answer yet. Set the fields its answer
    /// gives.
    #[must_use]
    pub const fn new(driver: u64) -> Self {
        Self {
            driver,
            applied_epoch: None,
            remaining_work: 0,
            unanswered: true,
            stale: false,
            pending_senders: 0,
            overdue_senders: 0,
            no_senders: false,
            unreachable: UnreachableReceivers::Unanswered,
        }
    }

    /// Its state for the close at `epoch`.
    #[must_use]
    pub fn state(&self, epoch: u64) -> AckState {
        if self.unanswered || self.stale {
            AckState::Unknown
        } else if self.applied_epoch.is_some_and(|applied| applied >= epoch)
            && self.remaining_work == 0
            && self.pending_senders == 0
            && !self.no_senders
        {
            AckState::Effective
        } else {
            AckState::Incomplete
        }
    }

    /// Its journal record for `cluster`'s close `operation` of `guard` at
    /// `epoch`, at host time `now`.
    #[must_use]
    pub fn record(
        &self,
        cluster: &str,
        guard: u64,
        operation: u64,
        epoch: u64,
        now: u64,
    ) -> JournalRecord {
        let state = self.state(epoch);
        let mut record = JournalRecord::new(Kind::GuardCloseAcknowledged, now);
        record.guard = guard;
        record.operation = operation;
        record.expected = epoch;
        record.parameters = self.driver;
        record.word = self
            .applied_epoch
            .unwrap_or(crate::journal::UNKNOWN_OUTCOME);
        record.code = state.code();
        record.target = cluster.as_bytes().to_vec();
        record.command = state.name().as_bytes().to_vec();
        record.reason = format!(
            "remaining_work={} pending={} overdue={} no_senders={} unanswered={} stale={} unreachable={}",
            self.remaining_work,
            self.pending_senders,
            self.overdue_senders,
            u8::from(self.no_senders),
            u8::from(self.unanswered),
            u8::from(self.stale),
            self.unreachable.name(),
        )
        .into_bytes();
        record
    }
}

/// How the agent answered an acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AckAnswer {
    /// Recorded at `position` of `recording`, durable, with its state.
    Recorded {
        /// The driver's state.
        state: AckState,
        /// The journal recording.
        recording: u64,
        /// The record's position.
        position: u64,
    },
    /// Not the close last imported for its guard: nothing recorded.
    Unmatched,
    /// No journal, or it could not make the record durable: nothing is
    /// recorded.
    JournalUnavailable,
}

/// A Cluster's guard authority key: the decisions of Cluster `cluster`
/// verify under it.
pub struct GuardAuthority {
    /// The Cluster's name.
    pub cluster: String,
    /// The authority, at least 1.
    pub authority_id: u64,
    /// The authority key file.
    pub key_id: u32,
    /// The key's epoch.
    pub party_epoch: u8,
    /// Its public key.
    pub verifier: Box<dyn AuthorityVerifier + Send>,
}

impl core::fmt::Debug for GuardAuthority {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GuardAuthority")
            .field("cluster", &self.cluster)
            .field("authority_id", &self.authority_id)
            .field("key_id", &self.key_id)
            .field("party_epoch", &self.party_epoch)
            .finish_non_exhaustive()
    }
}

impl GuardAuthority {
    /// As the protocol's verification takes it.
    fn key(&self) -> GuardKey<'_> {
        GuardKey {
            authority_id: self.authority_id,
            key_id: self.key_id,
            party_epoch: self.party_epoch,
            verifier: self.verifier.as_ref(),
        }
    }
}

/// The agent's verification of replicated decisions: the gate and the
/// keys of each Cluster.
#[derive(Debug, Default)]
pub(crate) struct Verification {
    gate: ProfileGate,
    authorities: Vec<GuardAuthority>,
}

impl Verification {
    pub(crate) fn new(gate: ProfileGate, authorities: Vec<GuardAuthority>) -> Self {
        Self { gate, authorities }
    }

    /// Whether a decision must come with its signed STATE.
    pub(crate) const fn required(&self) -> bool {
        self.gate.passed()
    }

    /// Whether `datagram` is the signed STATE of `decision`, under the key
    /// of its Cluster that the datagram names.
    pub(crate) fn verifies(&self, decision: &GuardDecision<'_>, datagram: &[u8]) -> bool {
        let Some(named) = named_key(datagram) else {
            return false;
        };
        let Some(authority) = self
            .authorities
            .iter()
            .find(|authority| authority.cluster == decision.cluster && authority.key_id == named)
        else {
            return false;
        };
        verify_state(datagram, &[authority.key()]).is_ok_and(|verified| {
            let state = verified.state();
            state.guard_id == decision.guard && state.word.epoch() == decision.epoch
        })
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
    /// No signed STATE, while verified decisions are required.
    Unverified,
    /// Its datagram does not verify under its Cluster's keys, or is the
    /// STATE of another guard or epoch.
    Forged,
}

impl ImportRefusal {
    /// Its code in the refused record's `code`.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Stale => 1,
            Self::Inconsistent => 2,
            Self::Malformed => 3,
            Self::Unverified => 4,
            Self::Forged => 5,
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stale => "stale",
            Self::Inconsistent => "inconsistent",
            Self::Malformed => "malformed",
            Self::Unverified => "unverified",
            Self::Forged => "forged",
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
    /// A verified import before the authenticated profile gate passed:
    /// nothing is recorded.
    GateClosed,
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

    /// Whether `operation` at `epoch` is the close last imported for
    /// `cluster`'s `guard`.
    pub(crate) fn matches(&self, cluster: &str, guard: u64, operation: u64, epoch: u64) -> bool {
        operation != 0
            && self
                .last
                .get(&(cluster.as_bytes().to_vec(), guard))
                .is_some_and(|last| {
                    last.operation == operation && last.epoch == epoch && !epoch.is_multiple_of(2)
                })
    }

    /// As [`Self::check`], for a decision whose guard and epoch an
    /// authority signed: a different operation at the epoch last imported
    /// for its guard is refused stale, so each signed epoch imports once.
    pub(crate) fn check_verified(&self, decision: &GuardDecision<'_>) -> Check {
        let key = (decision.cluster.as_bytes().to_vec(), decision.guard);
        match self.last.get(&key) {
            Some(last) if last.epoch == decision.epoch && last.operation != decision.operation => {
                Check::Refuse(ImportRefusal::Stale)
            }
            Some(last) if last.epoch == decision.epoch => Check::Duplicate,
            _ => self.check(decision),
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
