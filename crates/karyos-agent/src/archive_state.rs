// SPDX-License-Identifier: Apache-2.0

//! An Archive's replication, tiering, scrub, seal, anchor and policy state
//! through the agent (karyos#1768; quantstratum-docs:
//! karyos/design/agent-api-v1.md), served as `archive-state DIR`.
//!
//! # Where it comes from
//!
//! - **A gateway.** A product that runs the Archive in its own process, with
//!   the agent beside it, attaches an [`ArchiveGateway`], which reports every
//!   group it has.
//! - **The control streams.** For an Archive the agent reaches by its control
//!   streams (`--archive`), [`ArchiveState::from_catalog`] reports what those
//!   streams carry: each recording's written and durable positions, and the
//!   identity and version of its retention policy. Schema 1 carries no mode,
//!   replication, tiering, scrub, seal, anchor or purge eligibility: those
//!   groups are unavailable, `not_carried`, and the mode is `None`. The agent
//!   never reads the Archive's directory (ADR-0101).
//!
//! Every verdict is the Archive's: whether a purge is allowed, whether an
//! anchor is late, how far a replica is behind. The agent derives none.

use std::collections::BTreeMap;

use karyos_archive::integrity::retention::{PurgeMode, RetentionPolicy};
use karyos_archive::integrity::verify::{ScrubEvent, ScrubFinding};
use karyos_archive::recorder::Mode;
use karyos_archive::replication::State;

use crate::api::Catalog;
use crate::report::{Report, Rows, Unreported};

/// Which way the agent learned an Archive's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Source {
    /// An attached [`ArchiveGateway`] (`"gateway"`).
    Gateway,
    /// The Archive's control streams (`"control"`).
    Control,
}

impl Source {
    /// Its name in API v1.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::Control => "control",
        }
    }
}

/// A recording's mode and positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordingPositions {
    /// The recording.
    pub recording_id: u64,
    /// `required` or `async`; `None` when not known.
    pub mode: Option<&'static str>,
    /// The position written so far, or where it stopped.
    pub written: u64,
    /// The position on storage; `None` when not known. Never above
    /// `written`.
    pub durable: Option<u64>,
}

impl RecordingPositions {
    /// Recording `recording_id` in `mode`, written to `written` and durable
    /// to `durable`.
    #[must_use]
    pub fn new(recording_id: u64, mode: Option<Mode>, written: u64, durable: Option<u64>) -> Self {
        Self {
            recording_id,
            mode: mode.map(|mode| match mode {
                Mode::Required => "required",
                Mode::Async { .. } => "async",
            }),
            written,
            durable,
        }
    }
}

/// One replication of a recording.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordingReplication {
    /// The recording.
    pub recording_id: u64,
    /// The replica, as the Archive names it; `None` when it has no name.
    pub replica: Option<String>,
    /// `streaming`, `caught_up`, `ended`, `stopped` or `interrupted`;
    /// `None` when not known.
    pub state: Option<&'static str>,
    /// Whether the replica checked all it holds against the source's seals:
    /// `false` is an unverified replica, which counts towards nothing;
    /// `None` when not known.
    pub verified: Option<bool>,
    /// The end of the source's sealed ranges; `None` when not known.
    pub sealed_end: Option<u64>,
    /// The end of the ranges the replica verified; `None` when not known.
    pub verified_end: Option<u64>,
    /// The bytes sealed at the source and not verified at the replica, as
    /// reported; `None` when not known.
    pub lag_bytes: Option<u64>,
}

impl RecordingReplication {
    /// The replication of `recording_id` in `state`, nothing else known.
    #[must_use]
    pub fn new(recording_id: u64, state: Option<State>) -> Self {
        Self {
            recording_id,
            replica: None,
            state: state.and_then(|state| match state {
                State::Streaming => Some("streaming"),
                State::CaughtUp => Some("caught_up"),
                State::Ended => Some("ended"),
                State::Stopped => Some("stopped"),
                State::Interrupted => Some("interrupted"),
                _ => None,
            }),
            verified: None,
            sealed_end: None,
            verified_end: None,
            lag_bytes: None,
        }
    }
}

/// Where the bytes of a range are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tier {
    /// Only in the Archive's directory (`"local"`).
    Local,
    /// Only in the object store (`"offloaded"`).
    Offloaded,
    /// In both (`"both"`).
    Both,
}

impl Tier {
    /// Its name in API v1.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Offloaded => "offloaded",
            Self::Both => "both",
        }
    }
}

/// The storage tier of a range of a recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TieredRange {
    /// The recording.
    pub recording_id: u64,
    /// The range's start.
    pub start: u64,
    /// Its end, exclusive.
    pub end: u64,
    /// Where its bytes are.
    pub tier: Tier,
}

impl TieredRange {
    /// `[start, end)` of `recording_id`, in `tier`.
    #[must_use]
    pub const fn new(recording_id: u64, start: u64, end: u64, tier: Tier) -> Self {
        Self {
            recording_id,
            start,
            end,
            tier,
        }
    }
}

/// A mismatch a scrub found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScrubMismatch {
    /// `range`, `evidence` or `journal`: a range that does not match its
    /// seal, a fault of the whole chain's evidence, or a journal that does
    /// not chain.
    pub kind: &'static str,
    /// The range: recording, start and end; `None` for a fault of no range.
    pub range: Option<(u64, u64, u64)>,
    /// The first record or position that does not verify; `None` when not
    /// known.
    pub first_inconsistent: Option<u64>,
    /// The verifier's reasons, by its own names.
    pub reasons: Vec<&'static str>,
}

impl ScrubMismatch {
    /// `event` as reported; `None` for a finding this agent does not know.
    #[must_use]
    pub fn of(event: &ScrubEvent) -> Option<Self> {
        let names = |reasons: &[karyos_archive::integrity::verify::Reason]| {
            reasons.iter().map(|reason| reason.name()).collect()
        };
        match &event.finding {
            ScrubFinding::Range(range) => Some(Self {
                kind: "range",
                range: Some((range.recording, range.start, range.end)),
                first_inconsistent: range.first_inconsistent,
                reasons: names(&range.reasons),
            }),
            ScrubFinding::Evidence { reasons } => Some(Self {
                kind: "evidence",
                range: None,
                first_inconsistent: None,
                reasons: names(reasons),
            }),
            ScrubFinding::Journal { first_inconsistent } => Some(Self {
                kind: "journal",
                range: None,
                first_inconsistent: Some(*first_inconsistent),
                reasons: Vec::new(),
            }),
            _ => None,
        }
    }
}

/// The background scrub.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScrubState {
    /// When the last scrub ran, UTC nanoseconds; `None` when none has: the
    /// empty `mismatches` is then no result.
    pub last_ns: Option<u64>,
    /// When the next is due, UTC nanoseconds; `None` when not known.
    pub next_ns: Option<u64>,
    /// What the last scrub found.
    pub mismatches: Rows<ScrubMismatch>,
}

impl ScrubState {
    /// A scrub that last ran at `last_ns`, is next due at `next_ns` and
    /// found `mismatches`.
    #[must_use]
    pub const fn new(
        last_ns: Option<u64>,
        next_ns: Option<u64>,
        mismatches: Rows<ScrubMismatch>,
    ) -> Self {
        Self {
            last_ns,
            next_ns,
            mismatches,
        }
    }
}

/// How far a recording is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedRecording {
    /// The recording.
    pub recording_id: u64,
    /// The end of its sealed ranges; `None` when it has no seal.
    pub sealed_end: Option<u64>,
}

/// The seals and the external anchor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealState {
    /// How far each recording is sealed.
    pub recordings: Rows<SealedRecording>,
    /// When the last external anchor was published, UTC nanoseconds; `None`
    /// when none was or the Archive does not know.
    pub last_anchor_ns: Option<u64>,
    /// The configured anchor interval in nanoseconds; `None` for none.
    pub anchor_interval_ns: Option<u64>,
    /// Whether the Archive says that the time since the last anchor is
    /// beyond its policy; `None` when it does not say.
    pub anchor_beyond_policy: Option<bool>,
}

/// A retention policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PolicyRule {
    /// The recording class it applies to, as the Archive names it; `None`
    /// when the Archive has one policy for every recording.
    pub class: Option<String>,
    /// The policy's identity.
    pub policy: u64,
    /// Its version.
    pub version: u64,
    /// How long a range is kept after it closes, in nanoseconds; `None`
    /// when not known.
    pub retain_for_ns: Option<u64>,
    /// The verified copies a purge needs elsewhere; `None` when not known.
    pub min_copies: Option<u32>,
    /// The storage tier's code; `None` when not known.
    pub storage_tier: Option<u8>,
    /// `manual` or `after_expiry`; `None` when not known.
    pub purge: Option<&'static str>,
}

impl PolicyRule {
    /// `policy`, for the recordings of `class`.
    #[must_use]
    pub fn of(class: Option<String>, policy: &RetentionPolicy) -> Self {
        Self {
            class,
            policy: policy.policy,
            version: policy.version,
            retain_for_ns: Some(policy.retain_for_ns),
            min_copies: Some(policy.min_copies.get()),
            storage_tier: Some(policy.storage_tier),
            purge: match policy.purge {
                PurgeMode::Manual => Some("manual"),
                PurgeMode::AfterExpiry => Some("after_expiry"),
                _ => None,
            },
        }
    }

    /// Policy `policy` at `version`, its rule not known.
    #[must_use]
    pub const fn named(policy: u64, version: u64) -> Self {
        Self {
            class: None,
            policy,
            version,
            retain_for_ns: None,
            min_copies: None,
            storage_tier: None,
            purge: None,
        }
    }
}

/// Whether the Archive would purge a recording now.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PurgeEligibility {
    /// The recording.
    pub recording_id: u64,
    /// The Archive's answer; `None` when it could not decide.
    pub eligible: Option<bool>,
    /// Its reason, by its own name (`legal_hold`, `not_expired`); `None`
    /// for none.
    pub reason: Option<String>,
}

impl PurgeEligibility {
    /// Recording `recording_id`, `eligible` for `reason`.
    #[must_use]
    pub const fn new(recording_id: u64, eligible: Option<bool>, reason: Option<String>) -> Self {
        Self {
            recording_id,
            eligible,
            reason,
        }
    }
}

/// An Archive's state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArchiveState {
    /// Which way the agent learned it.
    pub source: Source,
    /// Each recording's mode and positions.
    pub recordings: Report<Rows<RecordingPositions>>,
    /// The replications.
    pub replication: Report<Rows<RecordingReplication>>,
    /// The storage tier of each range.
    pub tiering: Report<Rows<TieredRange>>,
    /// The background scrub.
    pub scrub: Report<ScrubState>,
    /// The seals and the external anchor.
    pub seals: Report<SealState>,
    /// The retention policy's rules.
    pub policy: Report<Rows<PolicyRule>>,
    /// Which recordings the Archive would purge.
    pub purge: Report<Rows<PurgeEligibility>>,
}

impl Default for ArchiveState {
    fn default() -> Self {
        Self::new()
    }
}

impl ArchiveState {
    /// The state a gateway reports, with every group not reported: the
    /// product sets the ones it has.
    #[must_use]
    pub fn new() -> Self {
        Self {
            source: Source::Gateway,
            recordings: Report::default(),
            replication: Report::default(),
            tiering: Report::default(),
            scrub: Report::default(),
            seals: Report::default(),
            policy: Report::default(),
            purge: Report::default(),
        }
    }

    /// What the control streams told of an Archive: `catalog`, its last
    /// listing, and `durable`, the durable position each recording was last
    /// answered with. `None` before the first listing.
    ///
    /// A stopped recording is durable to its stop: the close syncs first
    /// (`karyos_archive::durable::DurableState::Stopped`). One that still
    /// records is written at least as far as its durable position, which may
    /// be read after the listing.
    #[must_use]
    pub fn from_catalog(catalog: &Catalog, durable: &BTreeMap<u64, u64>) -> Option<Self> {
        let _ = catalog.listed_at?;
        let recordings = catalog
            .recordings
            .iter()
            .map(|recording| {
                let durable = if recording.recording {
                    durable.get(&recording.recording_id).copied()
                } else {
                    Some(recording.position)
                };
                let written = recording.position.max(durable.unwrap_or(0));
                RecordingPositions::new(recording.recording_id, None, written, durable)
            })
            .collect();
        let policy = match &catalog.retention {
            None => Report::Unavailable(Unreported::NotConfigured),
            Some(view) if view.read_at.is_none() || view.last_error.is_some() => {
                Report::Unavailable(Unreported::Unreadable)
            }
            Some(view) => {
                let mut named: Vec<(u64, u64)> = view
                    .recordings
                    .iter()
                    .filter_map(|recording| recording.policy)
                    .collect();
                named.sort_unstable();
                named.dedup();
                Report::Reported(Rows::new(
                    named
                        .into_iter()
                        .map(|(policy, version)| PolicyRule::named(policy, version))
                        .collect(),
                ))
            }
        };
        Some(Self {
            source: Source::Control,
            recordings: Report::Reported(Rows::new(recordings).with_left_out(catalog.left_out)),
            replication: Report::Unavailable(Unreported::NotCarried),
            tiering: Report::Unavailable(Unreported::NotCarried),
            scrub: Report::Unavailable(Unreported::NotCarried),
            seals: Report::Unavailable(Unreported::NotCarried),
            policy,
            purge: Report::Unavailable(Unreported::NotCarried),
        })
    }
}

/// How the agent reads an Archive that runs in a product's process.
pub trait ArchiveGateway: Send + core::fmt::Debug {
    /// The Archive's state now, read at every refresh of the agent; `None`
    /// when there is none to report. It must not block: it runs on the
    /// agent's polling thread.
    fn state(&mut self) -> Option<ArchiveState>;
}

/// Why an Archive's gateway could not be attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AttachArchiveError {
    /// The agent watches no driver in that directory.
    #[error("unknown driver")]
    UnknownDriver,
    /// The driver has a gateway.
    #[error("an archive is attached to that driver")]
    Duplicate,
}

/// Why an Archive's state cannot be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StateRefusal {
    /// The agent watches no driver in that directory.
    #[error("unknown driver")]
    UnknownDriver,
    /// The driver has no Archive that the agent knows of.
    #[error("no archive")]
    NoArchive,
    /// None was read yet, or its gateway reports none.
    #[error("state unavailable")]
    Unavailable,
}

#[cfg(test)]
mod tests;
