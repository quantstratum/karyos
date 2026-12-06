// SPDX-License-Identifier: Apache-2.0

//! The operations journal of the agent's guard operations (quantstratum-docs:
//! karyos/design/management-agent-gap-analysis.md, M10 and its new owner
//! item 7, decided as item 51(7) of the 2026-10-21 owner decisions,
//! interim; not item 7 of those decisions): an Archive recording in the agent's journal directory, written
//! through the Archive's [`Recorder`] from a [`QueueSource`], and sealed by
//! the Archive's integrity journal (**Sealing**, below).
//!
//! - **One recording.** The directory's catalog holds the journal as one
//!   `required` recording on channel [`CHANNEL`]. The agent resumes the open
//!   one at start (recovering its store), or starts one when there is none.
//!   A start that died after the recording's `Started` and before its first
//!   segment existed left a recording with no store (karyos#1373): the next
//!   start completes its creation and resumes it, unless the directory
//!   shows it had a segment once ([`JournalError::Lost`]) or its
//!   integrity journal cannot say that it had none
//!   ([`JournalError::Undecided`]).
//! - **Records.** Each operation is a request record before it is sent and
//!   an outcome record after it ([`Kind`]); each is one DATA frame
//!   ([`JournalRecord::encode`]).
//! - **Failure.** An append that fails leaves the journal unavailable until
//!   the agent restarts, and counts in [`Journal::failed_appends`]; the
//!   restart is the recovery, since [`Journal::open`] recovers the store
//!   and records the unknown interval. [`Journal::failed_at`] is when it
//!   first failed, for the alert raised at once. A close
//!   goes ahead without its record (failing toward safety); a reopen needs
//!   its request durable first ([`Journal::append_durable`]) and is refused
//!   otherwise (failing closed).
//! - **Unknown interval.** At start, a request with no outcome after it, or
//!   a tail recovery cut, means an operation may have taken effect without
//!   its record: the agent appends a [`Kind::UnknownInterval`] from the last
//!   record's time to now. The latest unknown interval stays open
//!   ([`Journal::gap`]), across restarts, until an administrator
//!   acknowledges it with a [`Kind::GapAcknowledged`] record naming it.
//! - **Sealing** (A10; karyos#985). The integrity journal lives in the
//!   operations journal's own directory, in this process: each durable
//!   append seals the recording up to its durable end
//!   ([`IntegrityJournal::seal_segment`]), so `karyos-catalog verify` of
//!   the directory reports its ranges. A seal that fails stops the sealing
//!   until the agent restarts, and counts in [`Journal::failed_seals`]; the
//!   journal itself goes on, its later ranges shown unsealed.
//! - **Catalog records** (karyos#1367). The chain covers every catalog
//!   change (SPEC.md §8.4), and the directory's catalog holds the
//!   `Started` of each journal recording: [`Journal::open`] chains the
//!   `Started` it writes, as the Archive chains any catalog change, and
//!   then every record of the catalog its integrity journal lacks
//!   ([`chain_unchained`]): one a death left between the catalog and the
//!   chain, and those of a directory written before this was done
//!   ([`Journal::catalog_repair`] counts them). It is not a condition of the
//!   start: when it fails, the journal goes on unsealed, as after a failed
//!   seal, and nothing is sealed until the catalog's records are chained:
//!   at the rollover that opens the integrity journal again
//!   ([`Journal::take_rollover_repair`]), or at the next start. A
//!   recording the
//!   integrity journal contradicts is reported and its records are not
//!   chained ([`Journal::catalog_repair`]).
//! - **Verification** (karyos#702). [`Journal::verify`] runs the Archive's
//!   verifier over the directory's integrity journal and the recording, as
//!   `karyos-catalog verify` does without a trust file, and keeps each
//!   range's outcome and reasons under the verifier's own names, adjacent
//!   ranges with the same outcome and reasons merged into one. The agent
//!   holds no trust root for the journal: an intact sealed range is
//!   `inconsistent` with `untrusted_evidence` and `missing_evidence`, never
//!   `verified`, and a damaged one is `inconsistent` with `corruption` (or
//!   `shortened_index`), the range named. [`Journal::unsealed`] is true
//!   while a part of the recording has no seal.
//! - **Trust** (karyos#702). With `--journal-trust` ([`JournalTrust`]),
//!   the verification reads the directory's key registry and signed heads
//!   under that trust, as `karyos-catalog verify --trust` does: an intact
//!   range covered by a trusted head is no longer `untrusted_evidence`.
//! - **Retention** (ADR-0113). Legal holds and purges of the journal run
//!   through the Archive library's engine over this directory
//!   ([`retention`]); [`Integrity::purged`] lists each purged prefix with
//!   its purge evidence.
//! - **History** (R-CORE-14; karyos#725). [`Journal::history`] serves
//!   the durable records in pages, with a cursor a reader keeps across
//!   restarts, the retention floor, unknown intervals in place and a
//!   sequence a reader checks for gaps ([`history`]).
//! - **Encoding.** Sealing changed nothing in a record's layout
//!   ([`JournalRecord::encode`]): a journal written before it decodes as it
//!   did, and is sealed from its start at its next durable append.

pub mod history;
pub mod retention;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use karyos_archive::catalog::{
    Catalog, CatalogError, NewRecording, SourceIncarnation, StreamFormat,
};
use karyos_archive::disk::StdDisk;
use karyos_archive::integrity::anchor::{Anchor, AnchorEvidence};
use karyos_archive::integrity::catalog_chain::{CatalogRepair, chain_unchained};
use karyos_archive::integrity::journal::{IntegrityJournal, read_records};
use karyos_archive::integrity::verify::{Evidence, RangeBytes, RangeReport, verify};
use karyos_archive::integrity::{
    DecodeError, Inconsistency, SEAL_RECORD_LENGTH, SealKind, verify_chain,
};
use karyos_archive::queue::{QueueConfig, QueueError, QueueSource};
use karyos_archive::recorder::{Mode, Recorder, RecorderError};
use karyos_archive::segment::{Geometry, SegmentError, SegmentStore, SyncPolicy};
use karyos_sys::frame::{FRAME_ALIGNMENT, FrameType, HEADER_LENGTH, Lane, Word0};

use crate::retention::RangeOutcome;
pub use history::{
    HISTORY_DEFAULT, HISTORY_MAX, HistoryCursor, HistoryPage, HistoryRecord, HistoryRefusal,
};
pub use retention::{JournalPolicy, JournalRetention, JournalTrust, Purged};

/// The journal recording's channel.
pub const CHANNEL: &[u8] = b"karyos:operations-journal";
/// The journal's term length: one record never comes near it.
const TERM_LENGTH: u32 = karyos_sys::sizing::MIN_TERM_LENGTH;
/// The longest reason a record keeps, in bytes.
pub const MAX_REASON: usize = 128;
/// The record layout's version.
const VERSION: u64 = 1;
/// The fixed words of a record before its reason.
const WORDS: usize = 11;
/// The most bytes one seal reads (karyos#1071).
const SEAL_CHUNK: u64 = 1 << 20;
/// How long a verification of the journal stands before the agent runs
/// the next (karyos#702): a minute.
pub const VERIFY_PERIOD_NS: u64 = 60_000_000_000;
/// The most ranges a verification keeps, adjacent ones with the same
/// outcome and reasons merged first.
pub const MAX_INTEGRITY_RANGES: usize = 16;
/// Bytes queued at most before the recorder takes them.
const MAX_QUEUED: u64 = 1 << 20;
/// The journal's largest frame: a term.
const MTU: core::num::NonZeroU32 = match core::num::NonZeroU32::new(TERM_LENGTH) {
    Some(mtu) => mtu,
    None => core::num::NonZeroU32::MIN,
};

/// An outcome record's code when the answer never came: the operation may
/// or may not have taken effect.
pub const UNKNOWN_OUTCOME: u64 = u64::MAX;

/// What a record says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A guard close, before it is sent.
    CloseRequest,
    /// What the close did.
    CloseOutcome,
    /// A guard reopen, before it is sent.
    ReopenRequest,
    /// What the reopen did.
    ReopenOutcome,
    /// Operations may have taken effect without their records between
    /// `expected` (the last record's time) and `time`.
    UnknownInterval,
    /// An administrator acknowledged the unknown interval recorded at
    /// position `expected`.
    GapAcknowledged,
    /// The agent stopped cleanly: [`Journal::stop`] wrote it durably, last.
    /// A start whose journal does not end with it records an unknown
    /// interval.
    AgentStopped,
    /// The agent started: [`Journal::open`] writes it durably, so every run
    /// leaves a record, and one that ends without [`Kind::AgentStopped`]
    /// shows, even when nothing else was written.
    AgentStarted,
    /// A legal hold on recording `guard`, before it is sent (M12).
    HoldRequest,
    /// What the hold did.
    HoldOutcome,
    /// A hold release on recording `guard`, before it is sent.
    ReleaseRequest,
    /// What the release did.
    ReleaseOutcome,
    /// A purge of recording `guard` below position `expected`, before it
    /// is sent.
    PurgeRequest,
    /// What the purge did.
    PurgeOutcome,
    /// A seal verification of recording `guard`, before it is sent.
    VerifyRequest,
    /// What the verification reported: `code` is 0 when it answered.
    VerifyOutcome,
    /// A rate policy change of stream `guard` (its stream word) from
    /// version `expected`, before it is sent (R-CORE-21, karyos#740).
    RateRequest,
    /// What the change did: the version after it in `word`, or the
    /// refusal's code in `code` and its detail in `word`.
    RateOutcome,
    /// A caller-chosen operation id's submit that was sent (R-CORE-18,
    /// karyos#738), after its request and outcome records: the operation
    /// (`parameters`: 1 a close, 2 a reopen), the guard, the epoch it
    /// acted at in `expected`, the operator, the relay and the reason; its
    /// outcome (`code` 0 and the guard word after it in `word`, a refusal's
    /// code and detail, or [`UNKNOWN_OUTCOME`]); and, after the relay
    /// word, the driver's directory and this host's boot identity
    /// ([`JournalRecord::target`], [`JournalRecord::boot`]). The agent
    /// rebuilds its retained outcomes and caller ids from these records
    /// only.
    Submitted,
    /// A product Cluster's admin command, before it is sent (R-CORE-41,
    /// karyos#772): the operation, the operator, the relay, the reason,
    /// the parameters' digest, and after the relay word the Cluster's name
    /// ([`JournalRecord::target`]), the command's name
    /// ([`JournalRecord::command`]) and an empty evidence.
    ClusterRequest,
    /// What the admin command came to: `code` 0 for sequenced, the log
    /// index in `word`, the term in `expected` and the product's evidence
    /// in [`JournalRecord::evidence`]; the product's refusal code; or
    /// [`UNKNOWN_OUTCOME`].
    ClusterOutcome,
    /// An admin command the agent refused before sending it: its
    /// [`crate::cluster_admin::RefusalCode`] in `code`.
    ClusterRefused,
    /// A marked operation entered the two-person flow (R-CORE-20,
    /// karyos#739, ADR-0112), durable before it is answered
    /// `pending_approval`: the operation id, the requester (`operator`,
    /// `relay`), the reason, the class in `parameters` (1 a guard reopen,
    /// 2 a Cluster command), the guard and the epoch it acts at
    /// (`guard`, `expected`) and the wait in nanoseconds (`word`); after
    /// the relay word the target (the driver's directory or the Cluster's
    /// name), the command's name, this host's boot, the parameter bytes
    /// and the target's instance ([`JournalRecord::bytes`],
    /// [`JournalRecord::instance`]). It consumes the preview's token and
    /// reserves the id.
    ApprovalRequested,
    /// A distinct principal approved the pending operation (`operator`
    /// and `relay` the approver's), durable before it is dispatched.
    ApprovalGranted,
    /// The requester withdrew the pending operation.
    ApprovalWithdrawn,
    /// The operation ended without being sent, its
    /// `approval::EndCode` in `code` and its text in `reason`:
    /// its deadline passed, the agent restarted while it was pending or
    /// before its dispatch, or at approval its target had changed, its
    /// Cluster was busy, its dispatch record could not be made durable or
    /// its driver was unavailable.
    ApprovalExpired,
    /// A product service's request, before it sends its command
    /// (R-CORE-42, karyos#773; the `product` module, on Linux).
    ProductRequest,
    /// A product service's outcome, after its command's answer.
    ProductOutcome,
    /// A product's request imported after an unknown interval, by
    /// operation id: `expected` names the interval, `word` the product's
    /// own time of the original record.
    ProductRequestImported,
    /// A product's outcome imported the same way.
    ProductOutcomeImported,
    /// A Cluster's replicated guard close or reopen, imported by its
    /// operation id (karyos#703; [`crate::guard_import`] states the
    /// fields): `operator` the requester and `relay` the relaying
    /// identity, apart.
    GuardDecisionImported,
    /// A replicated guard decision the agent refused to import, stale or
    /// inconsistent, recorded as refused: its
    /// [`crate::guard_import::ImportRefusal`] code in `code`.
    GuardDecisionRefused,
    /// A driver's effective-close acknowledgement of an imported
    /// replicated close, or what it still waits on (karyos#719; SPEC §13's
    /// Audited operations row; [`crate::guard_import::DriverCloseAck`] states the
    /// fields): a separate entry per driver, after the close's own.
    GuardCloseAcknowledged,
}

impl Kind {
    const fn code(self) -> u64 {
        match self {
            Self::CloseRequest => 1,
            Self::CloseOutcome => 2,
            Self::ReopenRequest => 3,
            Self::ReopenOutcome => 4,
            Self::UnknownInterval => 5,
            Self::GapAcknowledged => 6,
            Self::AgentStopped => 7,
            Self::AgentStarted => 8,
            Self::HoldRequest => 9,
            Self::HoldOutcome => 10,
            Self::ReleaseRequest => 11,
            Self::ReleaseOutcome => 12,
            Self::PurgeRequest => 13,
            Self::PurgeOutcome => 14,
            Self::VerifyRequest => 15,
            Self::VerifyOutcome => 16,
            Self::RateRequest => 17,
            Self::RateOutcome => 18,
            Self::Submitted => 19,
            Self::ClusterRequest => 20,
            Self::ClusterOutcome => 21,
            Self::ClusterRefused => 22,
            Self::ApprovalRequested => 23,
            Self::ApprovalGranted => 24,
            Self::ApprovalWithdrawn => 25,
            Self::ApprovalExpired => 26,
            Self::ProductRequest => 27,
            Self::ProductOutcome => 28,
            Self::ProductRequestImported => 29,
            Self::ProductOutcomeImported => 30,
            Self::GuardDecisionImported => 31,
            Self::GuardDecisionRefused => 32,
            Self::GuardCloseAcknowledged => 33,
        }
    }

    /// Its name in the journal's history (R-CORE-14; karyos#725).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CloseRequest => "close_request",
            Self::CloseOutcome => "close_outcome",
            Self::ReopenRequest => "reopen_request",
            Self::ReopenOutcome => "reopen_outcome",
            Self::UnknownInterval => "unknown_interval",
            Self::GapAcknowledged => "gap_acknowledged",
            Self::AgentStopped => "agent_stopped",
            Self::AgentStarted => "agent_started",
            Self::HoldRequest => "hold_request",
            Self::HoldOutcome => "hold_outcome",
            Self::ReleaseRequest => "release_request",
            Self::ReleaseOutcome => "release_outcome",
            Self::PurgeRequest => "purge_request",
            Self::PurgeOutcome => "purge_outcome",
            Self::VerifyRequest => "verify_request",
            Self::VerifyOutcome => "verify_outcome",
            Self::RateRequest => "rate_request",
            Self::RateOutcome => "rate_outcome",
            Self::Submitted => "submitted",
            Self::ClusterRequest => "cluster_request",
            Self::ClusterOutcome => "cluster_outcome",
            Self::ClusterRefused => "cluster_refused",
            Self::ApprovalRequested => "approval_requested",
            Self::ApprovalGranted => "approval_granted",
            Self::ApprovalWithdrawn => "approval_withdrawn",
            Self::ApprovalExpired => "approval_expired",
            Self::ProductRequest => "product_request",
            Self::ProductOutcome => "product_outcome",
            Self::ProductRequestImported => "product_request_imported",
            Self::ProductOutcomeImported => "product_outcome_imported",
            Self::GuardDecisionImported => "guard_decision_imported",
            Self::GuardDecisionRefused => "guard_decision_refused",
            Self::GuardCloseAcknowledged => "guard_close_acknowledged",
        }
    }

    const fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::CloseRequest,
            2 => Self::CloseOutcome,
            3 => Self::ReopenRequest,
            4 => Self::ReopenOutcome,
            5 => Self::UnknownInterval,
            6 => Self::GapAcknowledged,
            7 => Self::AgentStopped,
            8 => Self::AgentStarted,
            9 => Self::HoldRequest,
            10 => Self::HoldOutcome,
            11 => Self::ReleaseRequest,
            12 => Self::ReleaseOutcome,
            13 => Self::PurgeRequest,
            14 => Self::PurgeOutcome,
            15 => Self::VerifyRequest,
            16 => Self::VerifyOutcome,
            17 => Self::RateRequest,
            18 => Self::RateOutcome,
            19 => Self::Submitted,
            20 => Self::ClusterRequest,
            21 => Self::ClusterOutcome,
            22 => Self::ClusterRefused,
            23 => Self::ApprovalRequested,
            24 => Self::ApprovalGranted,
            25 => Self::ApprovalWithdrawn,
            26 => Self::ApprovalExpired,
            27 => Self::ProductRequest,
            28 => Self::ProductOutcome,
            29 => Self::ProductRequestImported,
            30 => Self::ProductOutcomeImported,
            31 => Self::GuardDecisionImported,
            32 => Self::GuardDecisionRefused,
            33 => Self::GuardCloseAcknowledged,
            _ => return None,
        })
    }

    const fn is_request(self) -> bool {
        matches!(
            self,
            Self::CloseRequest
                | Self::ReopenRequest
                | Self::HoldRequest
                | Self::ReleaseRequest
                | Self::PurgeRequest
                | Self::VerifyRequest
                | Self::RateRequest
                | Self::ClusterRequest
                | Self::ProductRequest
        )
    }

    /// Whether its record is a product service's (R-CORE-42, karyos#773),
    /// which carries the Cluster fields after the relay word: the service,
    /// the command and the correlation.
    pub(crate) const fn is_product(self) -> bool {
        matches!(
            self,
            Self::ProductRequest
                | Self::ProductOutcome
                | Self::ProductRequestImported
                | Self::ProductOutcomeImported
        )
    }

    /// Whether its record carries the Cluster fields after the relay word
    /// (karyos#772).
    pub(crate) const fn is_cluster(self) -> bool {
        matches!(
            self,
            Self::ClusterRequest
                | Self::ClusterOutcome
                | Self::ClusterRefused
                | Self::GuardDecisionImported
                | Self::GuardDecisionRefused
                | Self::GuardCloseAcknowledged
        )
    }

    /// Whether its record establishes an operation id the agent rebuilds
    /// at start (karyos#738, karyos#739, karyos#772): a purge never
    /// removes one whose id is still retained.
    pub(crate) const fn establishes_id(self) -> bool {
        matches!(
            self,
            Self::ApprovalRequested | Self::Submitted | Self::ClusterRequest
        )
    }

    /// Whether it is one of the two-person flow's records (karyos#739),
    /// which carry the approval fields after the relay word.
    pub(crate) const fn is_approval(self) -> bool {
        matches!(
            self,
            Self::ApprovalRequested
                | Self::ApprovalGranted
                | Self::ApprovalWithdrawn
                | Self::ApprovalExpired
        )
    }
}

/// One journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JournalRecord {
    /// What it says.
    pub kind: Kind,
    /// Host `CLOCK_MONOTONIC` nanoseconds.
    pub time: u64,
    /// The guard id; 0 for an unknown interval or an acknowledgement.
    pub guard: u64,
    /// The epoch a reopen expects; the interval's start for an unknown
    /// interval; the acknowledged interval's position for an
    /// acknowledgement; else 0.
    pub expected: u64,
    /// The operation id.
    pub operation: u64,
    /// The operator's uid (the administrator's, for an acknowledgement).
    pub operator: u64,
    /// The command's parameters digest.
    pub parameters: u64,
    /// An outcome's control error code, 0 when it succeeded or for a
    /// request.
    pub code: u64,
    /// An outcome's guard word after it, else 0.
    pub word: u64,
    /// The operator's reason, at most [`MAX_REASON`] bytes.
    pub reason: Vec<u8>,
    /// The relay that carried the request for the operator, a remote
    /// control-plane component's configured relay id (karyos#708); 0 for
    /// a request made on the local socket, which no relay carried. The
    /// operator is then the authenticated requester, never the relay.
    pub relay: u64,
    /// A [`Kind::Submitted`] record's driver directory, or a Cluster
    /// record's Cluster name (karyos#772), as bytes; empty for every other
    /// kind.
    pub target: Vec<u8>,
    /// A [`Kind::Submitted`] record's host boot identity (Linux's
    /// `boot_id`), as bytes; empty for every other kind, or when unknown.
    pub boot: Vec<u8>,
    /// A Cluster record's command name (karyos#772); empty for every other
    /// kind.
    pub command: Vec<u8>,
    /// A [`Kind::ClusterOutcome`] record's evidence,
    /// `<algorithm>:<hex digest>`; empty when none was attached, and for
    /// every other kind.
    pub evidence: Vec<u8>,
    /// An approval record's parameter bytes, a Cluster command's
    /// (karyos#739); empty for every other kind.
    pub bytes: Vec<u8>,
    /// An approval record's target instance (karyos#739): the driver's, or
    /// the attach instance of the gateway that registered the Cluster; 0
    /// for every other kind.
    pub instance: u128,
}

impl JournalRecord {
    /// A record of `kind` at `time`, every other field zero.
    #[must_use]
    pub const fn new(kind: Kind, time: u64) -> Self {
        Self {
            kind,
            time,
            guard: 0,
            expected: 0,
            operation: 0,
            operator: 0,
            parameters: 0,
            code: 0,
            word: 0,
            reason: Vec::new(),
            relay: 0,
            target: Vec::new(),
            boot: Vec::new(),
            command: Vec::new(),
            evidence: Vec::new(),
            bytes: Vec::new(),
            instance: 0,
        }
    }

    /// The record's payload: eleven little-endian words (the layout's
    /// version, the kind, then the fields in declaration order, then the
    /// reason's length) and the reason, cut to [`MAX_REASON`] bytes; then,
    /// for a relayed request only, the relay as one more little-endian
    /// word (karyos#708). A [`Kind::Submitted`] record always has the relay
    /// word, then its target and boot, each after its length word; a
    /// Cluster record (karyos#772) the relay word, then its target, command
    /// and evidence the same way; an approval record (karyos#739) the relay
    /// word, then its target, command, boot, parameter bytes and instance
    /// (16 little-endian bytes) the same way. A record no relay carried is byte for byte what
    /// it was before relays, and a reader of the layout that stops at the
    /// reason reads either.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let reason = self.reason.get(..MAX_REASON).unwrap_or(&self.reason);
        let words = [
            VERSION,
            self.kind.code(),
            self.time,
            self.guard,
            self.expected,
            self.operation,
            self.operator,
            self.parameters,
            self.code,
            self.word,
            u64::try_from(reason.len()).unwrap_or(0),
        ];
        let mut out: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        out.extend_from_slice(reason);
        let instance = self.instance.to_le_bytes().to_vec();
        let fields: &[&Vec<u8>] = if self.kind == Kind::Submitted {
            // The relay word always, then the target and the boot, each
            // after its length word (karyos#738).
            &[&self.target, &self.boot]
        } else if self.kind.is_cluster() || self.kind.is_product() {
            &[&self.target, &self.command, &self.evidence]
        } else if self.kind.is_approval() {
            &[
                &self.target,
                &self.command,
                &self.boot,
                &self.bytes,
                &instance,
            ]
        } else {
            &[]
        };
        if !fields.is_empty() {
            out.extend_from_slice(&self.relay.to_le_bytes());
            for field in fields {
                out.extend_from_slice(&u64::try_from(field.len()).unwrap_or(0).to_le_bytes());
                out.extend_from_slice(field);
            }
        } else if self.relay != 0 {
            out.extend_from_slice(&self.relay.to_le_bytes());
        }
        out
    }

    /// The record of `payload`, if it is one of this layout.
    #[must_use]
    pub fn decode(payload: &[u8]) -> Option<Self> {
        let word = |index: usize| -> Option<u64> {
            let start = index.checked_mul(8)?;
            let bytes = payload.get(start..start.checked_add(8)?)?;
            Some(u64::from_le_bytes(bytes.try_into().ok()?))
        };
        if word(0)? != VERSION {
            return None;
        }
        let length = usize::try_from(word(10)?).ok()?;
        let start = WORDS.checked_mul(8)?;
        let end = start.checked_add(length)?;
        let reason = payload.get(start..end)?;
        let kind = Kind::from_code(word(1)?)?;
        let tail = payload.get(end..)?;
        let mut target = Vec::new();
        let mut boot = Vec::new();
        let mut command = Vec::new();
        let mut evidence = Vec::new();
        let mut bytes = Vec::new();
        let mut instance = 0;
        let relay = if kind == Kind::Submitted
            || kind.is_cluster()
            || kind.is_product()
            || kind.is_approval()
        {
            // The relay word, then the fields by length.
            let (relay, mut rest) = tail.split_first_chunk::<8>()?;
            let mut field = || -> Option<Vec<u8>> {
                let (length, after) = rest.split_first_chunk::<8>()?;
                let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
                let bytes = after.get(..length)?;
                rest = after.get(length..)?;
                Some(bytes.to_vec())
            };
            target = field()?;
            if kind == Kind::Submitted {
                boot = field()?;
            } else if kind.is_approval() {
                command = field()?;
                boot = field()?;
                bytes = field()?;
                instance = u128::from_le_bytes(field()?.try_into().ok()?);
            } else {
                command = field()?;
                evidence = field()?;
            }
            if !rest.is_empty() {
                return None;
            }
            u64::from_le_bytes(*relay)
        } else {
            // The relay word, when one follows the reason; nothing else may.
            match tail {
                [] => 0,
                tail => u64::from_le_bytes(tail.try_into().ok()?),
            }
        };
        Some(Self {
            kind,
            time: word(2)?,
            guard: word(3)?,
            expected: word(4)?,
            operation: word(5)?,
            operator: word(6)?,
            parameters: word(7)?,
            code: word(8)?,
            word: word(9)?,
            reason: reason.to_vec(),
            relay,
            target,
            boot,
            command,
            evidence,
            bytes,
            instance,
        })
    }
}

/// Why the journal records an unknown interval: an administrator tells a
/// crash from a lost operation before acknowledging it. Carried in the
/// unknown-interval record's `code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GapReason {
    /// The last record was a request with no outcome after it: the
    /// operation may have taken effect unrecorded.
    RequestWithoutOutcome,
    /// Recovery cut a torn tail: records after the cut are lost.
    TornTail,
    /// The last run did not end with [`Kind::AgentStopped`]: a crash, a
    /// kill, a signal stop (until karyos-agent catches signals, owner item
    /// 55) or a stop that could not be written. A close made while the
    /// journal was down then has no record at all.
    UncleanStop,
    /// The journal recording was stopped by another hand, and a new one
    /// begins.
    JournalReplaced,
    /// The journal could not be opened at the agent's start, so nothing
    /// of the run is recorded. The agent holds it in memory at
    /// [`UNOPENED_POSITION`] for that run, and leaves an outage marker
    /// beside the journal ([`outage_marker`]); the next start that opens
    /// the journal records it from the marker (karyos#773 review).
    JournalUnavailableAtStart,
    /// Appends were refused while the journal stayed open (a segment
    /// close that could not be made, ADR-0115): recorded at the next
    /// write, from the first refusal (karyos#773 review).
    AppendRefused,
}

/// Where the agent marks, beside the journal directory `dir`, that the
/// journal could not be opened at its start: `<dir>.unavailable`, holding
/// the start's host time. The next start that opens the journal records
/// the outage as an unknown interval and removes the marker.
#[must_use]
pub fn outage_marker(dir: &Path) -> PathBuf {
    let mut name = dir.file_name().unwrap_or_default().to_os_string();
    name.push(".unavailable");
    dir.with_file_name(name)
}

/// The position that names the unknown interval of a journal that could
/// not be opened ([`GapReason::JournalUnavailableAtStart`]): it has no
/// record, so no position in the journal.
pub const UNOPENED_POSITION: u64 = u64::MAX;

impl GapReason {
    /// The code an unknown-interval record carries.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::RequestWithoutOutcome => 1,
            Self::TornTail => 2,
            Self::UncleanStop => 3,
            Self::JournalReplaced => 4,
            Self::JournalUnavailableAtStart => 5,
            Self::AppendRefused => 6,
        }
    }

    /// Its name, as the view and the history show it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RequestWithoutOutcome => "request_without_outcome",
            Self::TornTail => "torn_tail",
            Self::UncleanStop => "unclean_stop",
            Self::JournalReplaced => "journal_replaced",
            Self::JournalUnavailableAtStart => "journal_unavailable_at_start",
            Self::AppendRefused => "append_refused",
        }
    }

    /// The reason of `code`; an unknown one reads as an unclean stop, the
    /// most general.
    #[must_use]
    pub const fn from_code(code: u64) -> Self {
        match code {
            1 => Self::RequestWithoutOutcome,
            2 => Self::TornTail,
            4 => Self::JournalReplaced,
            5 => Self::JournalUnavailableAtStart,
            6 => Self::AppendRefused,
            _ => Self::UncleanStop,
        }
    }
}

/// An unknown interval no administrator has acknowledged yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Gap {
    /// Its record's position in the journal.
    pub position: u64,
    /// Why it was recorded.
    pub reason: GapReason,
    /// The interval's start: the last record's time before it, 0 when
    /// none was readable.
    pub from: u64,
    /// The interval's end: the start of the agent that recorded it.
    pub to: u64,
}

/// Why the journal could not open or append.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JournalError {
    /// The catalog's error.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    /// The store's error.
    #[error(transparent)]
    Segment(#[from] SegmentError),
    /// The recorder's error.
    #[error(transparent)]
    Recorder(#[from] RecorderError),
    /// The queue's refusal.
    #[error(transparent)]
    Queue(#[from] QueueError),
    /// An earlier append failed: the journal stays unavailable until the
    /// agent restarts.
    #[error("the journal is unavailable")]
    Unavailable,
    /// The record was written but did not become durable.
    #[error("the journal record is not durable")]
    NotDurable,
    /// The segment the record would leave could not be closed first: its
    /// seal, the wall clock or its close entry failed (ADR-0115, point 1).
    /// Nothing was written; the next append tries the close again.
    #[error("the journal segment could not be closed")]
    NotClosed,
    /// No unknown interval is open, or another one is.
    #[error("no such unknown interval")]
    NoGap,
    /// The journal holds something that is not a frame at `position`.
    #[error("the journal is corrupt at {position}")]
    Corrupt {
        /// Where.
        position: u64,
    },
    /// The open journal recording has no segment, and its directory
    /// shows it had one: the integrity journal holds a record of it, the
    /// chain record of its catalog entry, which an open writes only once
    /// the first segment is created and synced, or a seal, a purge or a
    /// copy of it. Its creation was not cut short, its segments are gone;
    /// nothing is created in their place (karyos#1373). One with a floor
    /// record and no segment is refused by the store's recovery itself
    /// ([`SegmentError::FloorMissing`]).
    #[error(
        "journal recording {recording} has no segment left, and its directory shows it had one"
    )]
    Lost {
        /// The recording.
        recording: u64,
    },
    /// The open journal recording has no segment, and the integrity
    /// journal cannot say whether it had one: its records do not chain,
    /// so one may have been removed, or it reads up to a record that does
    /// not decode and is not its torn tail, so one may follow; and no
    /// record of the recording was read. Nothing is created
    /// (karyos#1373).
    #[error(
        "journal recording {recording} has no segment, and the integrity journal cannot say \
         whether it had one: {fault}"
    )]
    Undecided {
        /// The recording.
        recording: u64,
        /// Where the integrity journal stops chaining or being readable.
        fault: Inconsistency,
    },
}

/// The operations journal (see the module).
#[derive(Debug)]
pub struct Journal {
    recorder: Option<JournalRecorder>,
    recording: u64,
    failed_appends: u64,
    /// Host time of the first failed append.
    failed_at: Option<u64>,
    gap: Option<Gap>,
    /// The integrity journal sealing the recording; `None` once a seal
    /// failed.
    integrity: Option<IntegrityJournal<StdDisk>>,
    failed_seals: u64,
    /// What this open found between the catalog and the integrity
    /// journal (karyos#1367).
    catalog_repair: CatalogRepair,
    /// What a rollover's repair of the same did, until it is taken.
    rollover_repair: Option<CatalogRepair>,
    /// The bytes of one seal, reused.
    seal_buf: Vec<u8>,
    /// The most bytes one seal reads.
    seal_chunk: u64,
    /// The journal's directory, which a verification reads.
    dir: PathBuf,
    /// The last verification that could run.
    verification: Option<Integrity>,
    /// The retention settings (ADR-0113).
    settings: JournalRetention,
    /// The retention engine; `None` when its ledgers cannot be opened, the
    /// hold state then unreadable.
    retention: Option<retention::State>,
    /// A close entry failed: the retention ledger is poisoned until it is
    /// reopened, which the next rollover does first (ADR-0115, point 1).
    reopen_retention: bool,
    /// Host time of the first append refused while the journal stayed
    /// open, until the next write records it as an unknown interval.
    refused_since: Option<u64>,
    /// The records the open read, for tests.
    #[cfg(test)]
    pub(crate) scanned: Vec<JournalRecord>,
    /// The records the agent rebuilds its operation ids from, until taken
    /// ([`Journal::take_operations`]).
    operations: Vec<JournalRecord>,
    /// Where each record that establishes an operation id is, with that
    /// id, oldest first ([`Kind::establishes_id`]).
    id_records: Vec<(u64, u64)>,
}

/// The journal's recorder.
pub(crate) type JournalRecorder = Recorder<StdDisk, QueueSource>;

impl Journal {
    /// The [`Kind::Submitted`] and [`Kind::ClusterRequest`] records the
    /// open read, oldest first, taken once (karyos#738, karyos#772): the
    /// agent rebuilds its retained outcomes and caller ids from them. With
    /// them, the two-person flow's records and the dispatch records it
    /// follows (karyos#739): [`Kind::ReopenRequest`],
    /// [`Kind::ClusterOutcome`] and the four approval kinds. And the
    /// imported replicated guard decisions (karyos#703).
    pub fn take_operations(&mut self) -> Vec<JournalRecord> {
        std::mem::take(&mut self.operations)
    }

    /// Opens the journal in `dir` at host time `now`, creating the
    /// directory if need be: resumes its open recording, or starts one,
    /// then records an unknown interval when the last run may have lost a
    /// record.
    ///
    /// An open recording with no segment is one whose creation a death
    /// cut short, between its `Started` in the catalog and its first
    /// segment (karyos#1373): the open creates its store and resumes it,
    /// empty. A journal found empty that follows another one records the
    /// `journal_replaced` interval the start that died would have.
    ///
    /// # Errors
    ///
    /// [`JournalError`] when the directory's catalog or the recording
    /// cannot be opened, or the unknown interval cannot be recorded;
    /// [`JournalError::Lost`] for an open recording with no segment that
    /// had one once, and [`JournalError::Undecided`] for one whose
    /// integrity journal stops at a record that does not decode.
    pub fn open(dir: &Path, now: u64) -> Result<Self, JournalError> {
        Self::open_with(dir, now, JournalRetention::default())
    }

    /// [`Journal::open`] with the retention `settings` (ADR-0113): the
    /// engine is opened, the policy recorded and outstanding purges
    /// recovered before the first verification.
    ///
    /// # Errors
    ///
    /// As [`Journal::open`].
    pub fn open_with(
        dir: &Path,
        now: u64,
        settings: JournalRetention,
    ) -> Result<Self, JournalError> {
        let geometry = Geometry::with_default_length(TERM_LENGTH)?;
        Self::open_inner(dir, now, SEAL_CHUNK, geometry, settings)
    }

    /// [`Journal::open`] with seals of at most `seal_chunk` bytes.
    #[cfg(test)]
    pub(crate) fn open_chunked(
        dir: &Path,
        now: u64,
        seal_chunk: u64,
    ) -> Result<Self, JournalError> {
        let geometry = Geometry::with_default_length(TERM_LENGTH)?;
        Self::open_inner(dir, now, seal_chunk, geometry, JournalRetention::default())
    }

    /// Tests: [`Journal::open_with`] with segments of one term, so a test
    /// fills several.
    #[cfg(test)]
    pub(crate) fn open_small(
        dir: &Path,
        now: u64,
        settings: JournalRetention,
    ) -> Result<Self, JournalError> {
        let geometry = Geometry::new(TERM_LENGTH, u64::from(TERM_LENGTH))?;
        Self::open_inner(dir, now, SEAL_CHUNK, geometry, settings)
    }

    fn open_inner(
        dir: &Path,
        now: u64,
        seal_chunk: u64,
        geometry: Geometry,
        settings: JournalRetention,
    ) -> Result<Self, JournalError> {
        std::fs::create_dir_all(dir).map_err(CatalogError::Io)?;
        let mut catalog = Catalog::open(StdDisk, dir)?.catalog;
        // The record this open may append is chained below (karyos#1367).
        catalog.collect_changes();
        let mut journals = catalog
            .recordings()
            .iter()
            .rev()
            .filter(|recording| recording.channel == CHANNEL);
        let open = journals.next().map(|recording| {
            (
                recording.id,
                recording.stop.is_none(),
                recording.geometry,
                recording.start,
            )
        });
        // Whether the directory's last journal follows another one.
        let follows = journals.next().is_some();
        let (recording, store, cut, replaces) = match open {
            Some((id, true, geometry, start)) => {
                match SegmentStore::recover(StdDisk, dir, id, geometry, SyncPolicy::PerSegment) {
                    Ok(recovered) => (id, recovered.store, recovered.cut.is_some(), follows),
                    // The start that wrote its `Started` died before its
                    // first segment existed (karyos#1373): its creation is
                    // completed here, which resumes it, empty. Not when
                    // the directory shows it had a segment, or cannot say
                    // that it had none: then its segments are gone, or may
                    // be, and nothing replaces them.
                    Err(SegmentError::NotFound { .. }) => {
                        never_created(dir, id)?;
                        let store = SegmentStore::create(
                            StdDisk,
                            dir,
                            id,
                            geometry,
                            SyncPolicy::PerSegment,
                            start,
                        )?;
                        (id, store, false, follows)
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            // A stopped journal is not this agent's to resume: a new one
            // starts, and what happened between them is not known.
            stopped => {
                let id = catalog.start(new_recording(geometry, now))?;
                let store =
                    SegmentStore::create(StdDisk, dir, id, geometry, SyncPolicy::PerSegment, 0)?;
                (id, store, false, stopped.is_some())
            }
        };
        let mut store = store;
        let scan = scan(&mut store)?;
        // A journal that follows another one says so in its first record.
        // One found empty has not: the start that created it, or that
        // wrote its `Started`, died before that record was durable
        // (karyos#1373).
        let earlier = replaces && scan.last.is_none();
        let source = QueueSource::new(
            QueueConfig::new(store.geometry(), 0, 0, MAX_QUEUED),
            store.written(),
        )?;
        let buffer = usize::try_from(TERM_LENGTH).map_err(|_| QueueError::Exhausted)?;
        let recorder = Recorder::new(store, source, Mode::Required, buffer, MAX_QUEUED)?;
        // An integrity journal that cannot be opened leaves the journal
        // unsealed, counted, never unavailable.
        let mut integrity = IntegrityJournal::open(StdDisk, dir)
            .ok()
            .map(|opened| opened.journal);
        let mut failed_seals = u64::from(integrity.is_none());
        // The catalog's records are chained before anything is sealed
        // (karyos#1367): the `Started` written above, and the ones an
        // earlier start left unchained. A failure leaves the journal
        // unsealed, counted, never unavailable, with nothing sealed: a
        // rollover that opens the integrity journal again, or the next
        // start, chains what is left first.
        let mut catalog_repair = CatalogRepair::default();
        if let Some(chain) = integrity.as_mut() {
            match chain_catalog(&mut catalog, chain) {
                Some(Ok(repair)) => catalog_repair = repair,
                Some(Err(_)) => {
                    integrity = None;
                    failed_seals = failed_seals.saturating_add(1);
                }
                None => {}
            }
        }
        let mut journal = Self {
            recorder: Some(recorder),
            recording,
            failed_appends: 0,
            failed_at: None,
            gap: scan.gap,
            failed_seals,
            catalog_repair,
            rollover_repair: None,
            integrity,
            seal_buf: Vec::new(),
            seal_chunk,
            dir: dir.to_path_buf(),
            verification: None,
            settings,
            retention: None,
            reopen_retention: false,
            refused_since: None,
            #[cfg(test)]
            scanned: scan.all.clone(),
            operations: scan.operations,
            id_records: scan.id_records,
        };
        // The close times first: this start's records never land in a
        // segment already closed (ADR-0115, point 1).
        journal.open_retention();
        let last = scan.last.as_ref().map(|last| last.kind);
        let reason = if cut {
            Some(GapReason::TornTail)
        } else if earlier {
            Some(GapReason::JournalReplaced)
        } else if last.is_some_and(Kind::is_request) {
            Some(GapReason::RequestWithoutOutcome)
        } else if last.is_some_and(|kind| kind != Kind::AgentStopped) {
            Some(GapReason::UncleanStop)
        } else {
            // An empty journal, or one that ends with a clean stop.
            None
        };
        if let Some(reason) = reason {
            let mut record = JournalRecord::new(Kind::UnknownInterval, now);
            record.expected = scan.last.map_or(0, |last| last.time);
            record.code = reason.code();
            let position = journal.append_durable(&record, now)?;
            journal.gap = Some(Gap {
                position,
                reason,
                from: record.expected,
                to: now,
            });
        }
        // This run's first record: from here on, a run that does not end
        // with a clean stop is seen as one.
        let _ = journal.append_durable(&JournalRecord::new(Kind::AgentStarted, now), now)?;
        // Recovery before the first verification (ADR-0113, point 8).
        journal.recover_purges(now);
        journal.verify(now);
        Ok(journal)
    }

    /// The journal recording's id in its directory's catalog.
    #[must_use]
    pub const fn recording(&self) -> u64 {
        self.recording
    }

    /// Appends that failed since the agent started.
    #[must_use]
    pub const fn failed_appends(&self) -> u64 {
        self.failed_appends
    }

    /// Host time of the first append that failed, if one did.
    #[must_use]
    pub const fn failed_at(&self) -> Option<u64> {
        self.failed_at
    }

    /// Seals that failed (or an integrity journal that could not be
    /// opened, or the catalog's records that could not be chained at the
    /// open; karyos#1367) since the agent started: the journal's later
    /// ranges are unsealed.
    #[must_use]
    pub const fn failed_seals(&self) -> u64 {
        self.failed_seals
    }

    /// What this open found between the directory's catalog and its
    /// integrity journal (karyos#1367): the catalog records an earlier
    /// start left without a chain record, which it chained (one a death
    /// left unchained, those of a directory written before the journal
    /// chained them; not the `Started` of a journal this open started,
    /// which it chains as it writes it), and the recordings the
    /// integrity journal contradicts, whose records found unchained were
    /// left so ([`chain_unchained`]). The integrity journal is append
    /// only, so a recording named once is named at every open. All zero
    /// and empty when the integrity journal could not be opened or the
    /// chaining failed: [`Journal::failed_seals`] counts that, nothing is
    /// sealed meanwhile, and the catalog's records are chained when the
    /// integrity journal is opened again: at a rollover of this run, which
    /// reports what it did through [`Journal::take_rollover_repair`], or
    /// at the next open.
    #[must_use]
    pub const fn catalog_repair(&self) -> &CatalogRepair {
        &self.catalog_repair
    }

    /// What a rollover of this run found between the directory's catalog
    /// and its integrity journal when it opened the integrity journal
    /// again, once (karyos#1367): the catalog records it chained, late
    /// (this run's own `Started` among them when the open could not chain
    /// it), and the recordings the integrity journal contradicts, as
    /// [`Journal::catalog_repair`] gives them for the open. `None` when no
    /// rollover since the last call chained a record or found a
    /// contradicted recording. An agent logs it as it logs the open's.
    pub const fn take_rollover_repair(&mut self) -> Option<CatalogRepair> {
        self.rollover_repair.take()
    }

    /// Whether a part of the recording has no seal (karyos#702): a seal
    /// failed, or the integrity journal could not be opened; records were
    /// written past the sealed end, until the next durable append seals
    /// them; or an append failed, and that end is no longer known.
    #[must_use]
    pub fn unsealed(&self) -> bool {
        let (Some(recorder), Some(integrity)) = (self.recorder.as_ref(), self.integrity.as_ref())
        else {
            return true;
        };
        let store = recorder.store();
        self.failed_seals > 0
            || integrity
                .sealed_end(self.recording)
                .unwrap_or(store.start())
                < store.written()
    }

    /// The last verification that could run (see the module).
    #[must_use]
    pub const fn integrity(&self) -> Option<&Integrity> {
        self.verification.as_ref()
    }

    /// Verifies the journal at host time `now` when the last verification
    /// is [`VERIFY_PERIOD_NS`] old, or none ran.
    pub fn verify_if_due(&mut self, now: u64) {
        let due = self
            .verification
            .as_ref()
            .is_none_or(|last| now.saturating_sub(last.at) >= VERIFY_PERIOD_NS);
        if due {
            self.verify(now);
        }
    }

    /// Verifies the journal's recording at host time `now` with the
    /// Archive's verifier (see the module); [`Journal::integrity`] then
    /// reports it. Nothing is kept when the journal is unavailable or its
    /// integrity journal cannot be read.
    pub fn verify(&mut self, now: u64) {
        self.verification = self.verified(now);
    }

    fn verified(&mut self, now: u64) -> Option<Integrity> {
        let recorder = self.recorder.as_mut()?;
        let (records, journal_fault) = read_records(&mut StdDisk, &self.dir).ok()?;
        let id = self.recording;
        let written = recorder.store().written();
        let trust = self.settings.trust.as_ref();
        let externality = trust
            .map(|trust| trust.externality.clone())
            .unwrap_or_default();
        let (keys, heads) = retention::trust_files(&self.dir, trust);
        let (anchors, anchor_stores, anchor_faults) =
            retention::anchor_stores(&self.settings.anchors);
        let evidence = Evidence {
            records: &records,
            journal_fault,
            journal_id: trust.map_or(0, |trust| trust.journal_id),
            trust: trust.map(|trust| &trust.root),
            registry: &keys,
            heads: &heads,
            anchors: &anchors,
            anchor_faults,
            stores: &anchor_stores,
            externality: &externality,
            written: &[(id, written)],
        };
        let verification = verify(&evidence, |recording, start, end| {
            // The journal's own ranges only, within what it wrote: a seal
            // is corrupt input, checked before anything is allocated.
            let Some(length) = end
                .checked_sub(start)
                .filter(|_| recording == id && end <= written)
                .and_then(|length| usize::try_from(length).ok())
            else {
                return RangeBytes::Missing;
            };
            let mut bytes = vec![0; length];
            match recorder.read(start, &mut bytes) {
                Ok(()) => RangeBytes::Bytes(bytes),
                Err(_) => RangeBytes::Missing,
            }
        });
        let mut integrity = Integrity::of(
            now,
            verification
                .ranges
                .iter()
                .filter(|report| report.recording == id),
        );
        integrity.purged = retention::purged_of(&records, id);
        Some(integrity)
    }

    /// Whether an append failed: the journal then refuses every append.
    #[must_use]
    pub const fn unavailable(&self) -> bool {
        self.recorder.is_none()
    }

    /// The unknown interval not acknowledged yet, if any.
    #[must_use]
    pub const fn gap(&self) -> Option<Gap> {
        self.gap
    }

    /// Appends `record` at host time `now`, written to the store but not
    /// necessarily durable; returns its position.
    ///
    /// # Errors
    ///
    /// [`JournalError`]; the journal is then unavailable, and the failure
    /// counted.
    pub fn append(&mut self, record: &JournalRecord, now: u64) -> Result<u64, JournalError> {
        self.write(record, now, false)
    }

    /// Appends `record` at host time `now` and makes it durable before it
    /// returns its position.
    ///
    /// # Errors
    ///
    /// As [`Journal::append`], and [`JournalError::NotDurable`].
    pub fn append_durable(
        &mut self,
        record: &JournalRecord,
        now: u64,
    ) -> Result<u64, JournalError> {
        self.write(record, now, true)
    }

    /// Records administrator `uid`'s acknowledgement of the open unknown
    /// interval at `position`, durably, and closes it.
    ///
    /// # Errors
    ///
    /// [`JournalError::NoGap`] when that interval is not the open one, and
    /// as [`Journal::append_durable`].
    pub fn acknowledge_gap(
        &mut self,
        position: u64,
        uid: u64,
        now: u64,
    ) -> Result<(), JournalError> {
        self.acknowledge_gap_relayed(position, uid, 0, now)
    }

    /// As [`Journal::acknowledge_gap`], for administrator `operator`
    /// whose request relay `relay` carried (0 for none; karyos#708).
    ///
    /// # Errors
    ///
    /// As [`Journal::acknowledge_gap`].
    pub fn acknowledge_gap_relayed(
        &mut self,
        position: u64,
        operator: u64,
        relay: u64,
        now: u64,
    ) -> Result<(), JournalError> {
        if self.gap.map(|gap| gap.position) != Some(position) {
            return Err(JournalError::NoGap);
        }
        let mut record = JournalRecord::new(Kind::GapAcknowledged, now);
        record.expected = position;
        record.operator = operator;
        record.relay = relay;
        let _ = self.append_durable(&record, now)?;
        self.gap = None;
        Ok(())
    }

    fn write(
        &mut self,
        record: &JournalRecord,
        now: u64,
        durable: bool,
    ) -> Result<u64, JournalError> {
        if self.recorder.is_none() {
            self.count_failure(now);
            return Err(JournalError::Unavailable);
        }
        // Appends refused while the journal stayed open are an unknown
        // interval, recorded before anything else is (karyos#773 review):
        // a product told `journal unavailable` imports against it.
        if let Some(from) = self.refused_since.take() {
            let mut gap = JournalRecord::new(Kind::UnknownInterval, now);
            gap.expected = from;
            gap.code = GapReason::AppendRefused.code();
            match self.write(&gap, now, true) {
                Ok(position) => {
                    self.gap = Some(Gap {
                        position,
                        reason: GapReason::AppendRefused,
                        from,
                        to: now,
                    });
                }
                Err(error) => {
                    self.refused_since = Some(from);
                    return Err(error);
                }
            }
        }
        // A segment left is closed, its time recorded, before this record
        // is written (ADR-0115, point 1). A close that could not be made
        // writes nothing and is tried again at the next append.
        if let Err(error) = self.close_before(record, now) {
            if matches!(error, JournalError::NotClosed) {
                let _ = self.refused_since.get_or_insert(now);
            } else {
                self.recorder = None;
            }
            self.count_failure(now);
            return Err(error);
        }
        let Some(recorder) = self.recorder.as_mut() else {
            self.count_failure(now);
            return Err(JournalError::Unavailable);
        };
        let result = (|| {
            let position = recorder.store().written();
            let end = recorder.source_mut().push(&record.encode())?;
            let _ = recorder.duty(now)?;
            if recorder.store().written() < end {
                return Err(JournalError::NotDurable);
            }
            if durable && recorder.sync()? < end {
                return Err(JournalError::NotDurable);
            }
            // A padding block may precede the frame: the record is where
            // its frame starts, the end less its aligned length.
            Ok(frame_start(end, record).unwrap_or(position))
        })();
        if result.is_err() {
            self.recorder = None;
            self.count_failure(now);
        } else {
            if let Ok(position) = result
                && record.kind.establishes_id()
            {
                self.id_records.push((position, record.operation));
            }
            self.after_write();
            if durable {
                self.seal();
            }
        }
        result
    }

    /// Opens the integrity journal again after it was lost (it could not
    /// be opened, the catalog's records could not be chained, or a seal
    /// failed), for a rollover, which needs its segment sealed. The
    /// catalog's records it lacks are chained before any seal
    /// (karyos#1367), as at the open: while that fails the integrity
    /// journal stays lost and nothing is sealed. A repair that chained a
    /// record or found a contradicted recording is kept for
    /// [`Journal::take_rollover_repair`].
    fn reopen_integrity(&mut self) {
        let Ok(opened) = IntegrityJournal::open(StdDisk, &self.dir) else {
            return;
        };
        let mut integrity = opened.journal;
        let Ok(opened) = Catalog::open(StdDisk, &self.dir) else {
            return;
        };
        let mut catalog = opened.catalog;
        match chain_catalog(&mut catalog, &mut integrity) {
            Some(Ok(repair)) => {
                if repair.chained > 0 || !repair.contradicted.is_empty() {
                    // One not taken yet keeps its count; the journal is
                    // append only, so the later list holds the earlier.
                    let earlier = self
                        .rollover_repair
                        .as_ref()
                        .map_or(0, |earlier| earlier.chained);
                    self.rollover_repair = Some(CatalogRepair {
                        chained: earlier.saturating_add(repair.chained),
                        conflicting: repair.conflicting,
                        contradicted: repair.contradicted,
                    });
                }
            }
            Some(Err(())) => return,
            None => {}
        }
        self.integrity = Some(integrity);
    }

    /// Seals the recording from where its seals end to its durable end.
    fn seal(&mut self) {
        let (Some(recorder), Some(integrity)) = (self.recorder.as_mut(), self.integrity.as_mut())
        else {
            return;
        };
        let start = integrity
            .sealed_end(self.recording)
            .unwrap_or(recorder.store().start());
        let end = recorder.store().durable();
        // At most `seal_chunk` bytes at a time: a journal from before
        // sealing is sealed in pieces, never read whole (karyos#1071).
        // A seal never crosses a segment boundary, so a purge may cut at
        // any boundary sealed (ADR-0113, point 7).
        let chunk = self.seal_chunk.max(1);
        let geometry = recorder.store().geometry();
        let sealed = (|| {
            let mut from = start;
            while from < end {
                let boundary = geometry
                    .base_of(from)
                    .saturating_add(geometry.segment_length());
                let to = end.min(from.saturating_add(chunk)).min(boundary);
                let length = usize::try_from(to.saturating_sub(from)).map_err(|_| ())?;
                self.seal_buf.resize(length, 0);
                recorder.read(from, &mut self.seal_buf).map_err(|_| ())?;
                integrity
                    .seal_segment(self.recording, from, &self.seal_buf, false)
                    .map_err(|_| ())?;
                from = to;
            }
            Ok::<(), ()>(())
        })();
        if sealed.is_err() {
            self.integrity = None;
            self.failed_seals = self.failed_seals.saturating_add(1);
        }
    }

    /// Records that the journal could not be opened at an earlier start,
    /// at host time `from`, as an unknown interval up to `now`, durably
    /// (the outage marker's record; karyos#773 review).
    ///
    /// # Errors
    ///
    /// As [`Journal::append_durable`].
    pub fn record_outage(&mut self, from: u64, now: u64) -> Result<u64, JournalError> {
        let mut record = JournalRecord::new(Kind::UnknownInterval, now);
        record.expected = from;
        record.code = GapReason::JournalUnavailableAtStart.code();
        let position = self.append_durable(&record, now)?;
        self.gap = Some(Gap {
            position,
            reason: GapReason::JournalUnavailableAtStart,
            from,
            to: now,
        });
        Ok(position)
    }

    /// Records the agent's clean stop, durably, as its last record: the
    /// next start then records no unknown interval for this run. The one
    /// stop of the journal; a signal handler calls it once karyos-agent
    /// may catch signals (owner item 55).
    ///
    /// # Errors
    ///
    /// As [`Journal::append_durable`]: a journal already unavailable
    /// cannot record its stop, and the next start records the unclean
    /// stop, which is then exactly right.
    pub fn stop(&mut self, now: u64) -> Result<(), JournalError> {
        let _ = self.append_durable(&JournalRecord::new(Kind::AgentStopped, now), now)?;
        Ok(())
    }

    /// Tests: the seal buffer's capacity.
    #[cfg(test)]
    pub(crate) fn seal_capacity(&self) -> usize {
        self.seal_buf.capacity()
    }

    /// Tests: the recorder's store, to crash a purge part way.
    #[cfg(test)]
    pub(crate) fn store_mut(&mut self) -> &mut SegmentStore<StdDisk> {
        self.recorder
            .as_mut()
            .expect("an available journal")
            .store_mut()
    }

    /// Tests: the journal as an append failure leaves it.
    #[cfg(test)]
    pub(crate) fn break_recorder(&mut self) {
        self.recorder = None;
    }

    /// Tests: flips the byte at `position` of the recording's first
    /// segment on disk, as media damage would.
    #[cfg(test)]
    pub(crate) fn damage(&self, position: u64) {
        use std::io::{Read, Seek, SeekFrom, Write};

        let recorder = self.recorder.as_ref().expect("an available journal");
        let (data, _) = recorder.store().segment_paths(0);
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(data)
            .expect("the segment opens");
        let mut byte = [0u8; 1];
        file.seek(SeekFrom::Start(position)).expect("seek");
        file.read_exact(&mut byte).expect("read");
        file.seek(SeekFrom::Start(position)).expect("seek");
        file.write_all(&[byte[0] ^ 0xff]).expect("write");
        file.sync_all().expect("sync");
    }

    fn count_failure(&mut self, now: u64) {
        self.failed_at.get_or_insert(now);
        // Checked: at its end the count keeps its value.
        if let Some(next) = self.failed_appends.checked_add(1) {
            self.failed_appends = next;
        }
    }
}

/// A verification of the journal's recording (karyos#702).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Integrity {
    /// When it ran: host `CLOCK_MONOTONIC` nanoseconds.
    pub at: u64,
    /// Each range's outcome and reasons, the verifier's names, in order;
    /// adjacent ranges with the same outcome and reasons are one, and at
    /// most [`MAX_INTEGRITY_RANGES`] are kept.
    pub ranges: Vec<RangeOutcome>,
    /// Whether ranges past [`MAX_INTEGRITY_RANGES`] were left out.
    pub truncated: bool,
    /// Each purged prefix the integrity journal chains, with its purge
    /// evidence (ADR-0113, point 8); the ranges above say whether that
    /// evidence is authenticated.
    pub purged: Vec<Purged>,
}

impl Integrity {
    fn of<'a>(at: u64, reports: impl Iterator<Item = &'a RangeReport>) -> Self {
        let mut ranges: Vec<RangeOutcome> = Vec::new();
        let mut truncated = false;
        for report in reports {
            let outcome = report.outcome.name();
            let reasons: Vec<String> = report
                .reasons
                .iter()
                .map(|reason| reason.name().to_owned())
                .collect();
            if let Some(last) = ranges.last_mut()
                && last.end == report.start
                && last.outcome == outcome
                && last.reasons == reasons
            {
                last.end = report.end;
                continue;
            }
            if ranges.len() == MAX_INTEGRITY_RANGES {
                truncated = true;
                break;
            }
            ranges.push(RangeOutcome {
                start: report.start,
                end: report.end,
                outcome: outcome.to_owned(),
                reasons,
            });
        }
        Self {
            at,
            ranges,
            truncated,
            purged: Vec::new(),
        }
    }
}

/// The anchor stores a verification of the journal reads: none.
#[derive(Debug)]
struct NoAnchors;

impl AnchorEvidence for NoAnchors {
    fn confirms(&self, _anchor: &Anchor) -> bool {
        false
    }
}

/// Chains the record this open appended to `catalog`, if any, as any
/// catalog change is chained, then the records of `catalog` that
/// `integrity` lacks, and says what that repair did ([`chain_unchained`];
/// karyos#1367). `None` only in tests, for an open that leaves them
/// unchained as the code before it did.
fn chain_catalog(
    catalog: &mut Catalog<StdDisk>,
    integrity: &mut IntegrityJournal<StdDisk>,
) -> Option<Result<CatalogRepair, ()>> {
    #[cfg(test)]
    match retention::fault::catalog_chain() {
        retention::fault::CatalogChain::Runs => {}
        retention::fault::CatalogChain::Skipped => return None,
        retention::fault::CatalogChain::Fails => return Some(Err(())),
    }
    for change in catalog.take_changes() {
        if integrity
            .record_catalog_change(change.recording, change.offset, &change.bytes)
            .is_err()
        {
            return Some(Err(()));
        }
    }
    Some(chain_unchained(catalog, integrity).map_err(|_| ()))
}

/// The most recordings one line of [`catalog_report`] or
/// [`rollover_report`] lists.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the agent that logs the report is Linux only")
)]
const CONFLICTS_LISTED: usize = 32;

/// What an agent logs of [`Journal::catalog_repair`], one line each, none
/// when the open chained nothing and found no conflict (karyos#1367): a
/// warning with the records chained, and an error with the recordings the
/// integrity journal contradicts, at most [`CONFLICTS_LISTED`] of them,
/// and their records left unchained.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the agent that logs the report is Linux only")
)]
pub(crate) fn catalog_report(repair: &CatalogRepair) -> Vec<String> {
    let mut lines = Vec::new();
    if repair.chained > 0 {
        lines.push(format!(
            "warning: the operations journal chained {} catalog records that an earlier start \
             left without a chain record in its integrity journal: it stopped before chaining \
             them, its integrity work failed, or a version that did not chain them wrote them",
            repair.chained
        ));
    }
    lines.extend(conflict_line(repair));
    lines
}

/// What an agent logs of [`Journal::take_rollover_repair`], one line each
/// (karyos#1367): a warning with the records the rollover chained, and
/// the error of [`catalog_report`] with the recordings the integrity
/// journal contradicts.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the agent that logs the report is Linux only")
)]
pub(crate) fn rollover_report(repair: &CatalogRepair) -> Vec<String> {
    let mut lines = Vec::new();
    if repair.chained > 0 {
        lines.push(format!(
            "warning: the operations journal chained {} catalog records late, at a rollover: \
             when it was opened its integrity journal could not be opened or its catalog \
             could not be chained, and this run sealed nothing before the rollover",
            repair.chained
        ));
    }
    lines.extend(conflict_line(repair));
    lines
}

/// The error line of a repair that found recordings the integrity journal
/// contradicts, at most [`CONFLICTS_LISTED`] of them listed.
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "the agent that logs the report is Linux only")
)]
fn conflict_line(repair: &CatalogRepair) -> Option<String> {
    if repair.contradicted.is_empty() {
        return None;
    }
    let listed = repair
        .contradicted
        .get(..CONFLICTS_LISTED)
        .unwrap_or(&repair.contradicted);
    Some(format!(
        "error: the operations journal's catalog and its integrity journal disagree about {} \
         recordings, {listed:?}: the integrity journal chains catalog records of them that the \
         catalog does not hold; {} of their catalog records found without a chain record were \
         left unchained, and every start reports this",
        repair.contradicted.len(),
        repair.conflicting
    ))
}

/// Holds that the first segment of `recording`, which has no segment
/// and no floor record, was never created (karyos#1373), from the
/// integrity journal in `dir`: it has no record of the recording. Not
/// the chain record of its catalog entry, since [`Journal::open`] chains
/// the catalog only after the recording's store exists, its files and
/// its directory synced, and a failed recovery returns before that; and
/// not a seal, a purge, a copy, an offload or a restore of its bytes. A
/// recording whose creation a death cut short has none of them. The
/// subject of a policy or key registry record is not a recording.
///
/// The integrity journal's torn tail is not evidence, and not damage: a
/// partial record at its end, or a last whole record that fails its
/// checksum, never became a record, and [`IntegrityJournal::open`] cuts
/// it. It cannot hide a record of the recording that mattered: the
/// catalog entry is chained before anything of the recording is sealed
/// (karyos#1367), so a torn append after it has that chain record before
/// it, and a torn chain record is of a recording with no record yet.
///
/// # Errors
///
/// [`JournalError::Lost`] when such a record exists: the recording had
/// its segment, and its segments are gone. [`JournalError::Undecided`]
/// when none was read and the integrity journal's own open would refuse
/// it: the records read do not chain (a counter left out, a link that
/// does not hold), so a record of the recording may have been removed;
/// or they stop at a record that does not decode and is not the torn
/// tail, and what follows it is not known. The operating system's error
/// when the integrity journal cannot be read.
fn never_created(dir: &Path, recording: u64) -> Result<(), JournalError> {
    let (records, fault) = read_records(&mut StdDisk, dir).map_err(CatalogError::Io)?;
    let created = records.iter().any(|record| {
        record.subject == recording
            && !matches!(record.kind, SealKind::Policy | SealKind::KeyRegistry)
    });
    if created {
        return Err(JournalError::Lost { recording });
    }
    // No record of the recording in a chain that does not hold says
    // nothing: one may have been taken out of it.
    if let Err(fault) = verify_chain(&records) {
        return Err(JournalError::Undecided { recording, fault });
    }
    match fault {
        Some(Inconsistency::Malformed {
            index,
            error: DecodeError::Crc { .. },
        }) if is_last_record(dir, index)? => Ok(()),
        Some(fault) => Err(JournalError::Undecided { recording, fault }),
        None => Ok(()),
    }
}

/// Whether the whole record at `index` of the integrity journal in `dir`
/// is its last: the one [`IntegrityJournal::open`] cuts as the torn tail
/// when it fails its checksum.
fn is_last_record(dir: &Path, index: u64) -> Result<bool, JournalError> {
    let length = std::fs::metadata(IntegrityJournal::<StdDisk>::path(dir))
        .map_err(CatalogError::Io)?
        .len();
    let record = u64::try_from(SEAL_RECORD_LENGTH).map_err(|_| QueueError::Exhausted)?;
    Ok(index.checked_add(1) == length.checked_div(record))
}

/// The catalog entry of a new journal recording.
fn new_recording(geometry: Geometry, now: u64) -> NewRecording<'static> {
    NewRecording {
        stream_id: 0,
        session_id: 0,
        channel: CHANNEL,
        start: 0,
        start_time_ns: now,
        geometry,
        policy: SyncPolicy::PerSegment,
        format: StreamFormat {
            lane: Lane::ZERO,
            initial_term_id: 0,
            mtu: MTU,
            source: SourceIncarnation {
                driver: [0, 0],
                registration: 0,
                incarnation: 0,
            },
        },
        required: true,
    }
}

/// Where the frame of `record` starts, given the position after it.
fn frame_start(end: u64, record: &JournalRecord) -> Option<u64> {
    let length = u64::try_from(record.encode().len())
        .ok()?
        .checked_add(u64::from(HEADER_LENGTH))?
        .checked_next_multiple_of(u64::from(FRAME_ALIGNMENT))?;
    end.checked_sub(length)
}

/// What a scan of the journal found.
#[derive(Debug, Default)]
struct Scan {
    /// The last record.
    last: Option<JournalRecord>,
    /// The latest unknown interval, unless an acknowledgement follows it.
    gap: Option<Gap>,
    /// Every record, for tests that read a journal back.
    #[cfg(test)]
    all: Vec<JournalRecord>,
    /// The [`Kind::Submitted`] and [`Kind::ClusterRequest`] records, oldest
    /// first: the agent's retained outcomes and caller ids are rebuilt from
    /// them (karyos#738, karyos#772).
    operations: Vec<JournalRecord>,
    /// Where each record that establishes an operation id is, with that
    /// id ([`Kind::establishes_id`]).
    id_records: Vec<(u64, u64)>,
}

/// Reads every frame of `store`, oldest first.
fn scan(store: &mut SegmentStore<StdDisk>) -> Result<Scan, JournalError> {
    let mut found = Scan::default();
    let mut position = store.start();
    let mut header = [0u8; HEADER_LENGTH as usize];
    let mut payload = Vec::new();
    while position < store.written() {
        store.read(position, &mut header)?;
        let corrupt = JournalError::Corrupt { position };
        let word0 = header
            .get(..8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u64::from_le_bytes)
            .and_then(|raw| Word0::unpack(raw).ok())
            .ok_or(JournalError::Corrupt { position })?;
        let extent = if word0.frame_type_code() == FrameType::Pad.code() {
            header
                .get(24..32)
                .and_then(|bytes| bytes.try_into().ok())
                .map(i64::from_le_bytes)
                .and_then(|extent| u64::try_from(extent).ok())
                .ok_or(corrupt)?
        } else {
            let length = u32::try_from(word0.frame_length())
                .ok()
                .filter(|length| *length >= HEADER_LENGTH)
                .ok_or(JournalError::Corrupt { position })?;
            let body = usize::try_from(length.abs_diff(HEADER_LENGTH))
                .map_err(|_| JournalError::Corrupt { position })?;
            payload.resize(body, 0);
            let at = position
                .checked_add(u64::from(HEADER_LENGTH))
                .ok_or(JournalError::Corrupt { position })?;
            store.read(at, &mut payload)?;
            if let Some(record) = JournalRecord::decode(&payload) {
                match record.kind {
                    Kind::UnknownInterval => {
                        found.gap = Some(Gap {
                            position,
                            reason: GapReason::from_code(record.code),
                            from: record.expected,
                            to: record.time,
                        });
                    }
                    Kind::GapAcknowledged
                        if found.gap.map(|gap| gap.position) == Some(record.expected) =>
                    {
                        found.gap = None;
                    }
                    _ => {}
                }
                #[cfg(test)]
                found.all.push(record.clone());
                if matches!(
                    record.kind,
                    Kind::Submitted
                        | Kind::ClusterRequest
                        | Kind::ClusterOutcome
                        | Kind::ReopenRequest
                        | Kind::GuardDecisionImported
                ) || record.kind.is_approval()
                {
                    found.operations.push(record.clone());
                }
                if record.kind.establishes_id() {
                    found.id_records.push((position, record.operation));
                }
                found.last = Some(record);
            }
            u64::from(length)
                .checked_next_multiple_of(u64::from(FRAME_ALIGNMENT))
                .ok_or(JournalError::Corrupt { position })?
        };
        if extent == 0 {
            return Err(JournalError::Corrupt { position });
        }
        position = position
            .checked_add(extent)
            .ok_or(JournalError::Corrupt { position })?;
    }
    Ok(found)
}
