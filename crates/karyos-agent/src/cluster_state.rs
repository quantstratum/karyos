// SPDX-License-Identifier: Apache-2.0

//! A product Cluster's snapshot, standby, version and upgrade state through
//! the agent (karyos#1767; quantstratum-docs: karyos/design/agent-api-v1.md),
//! served as `cluster-state CLUSTER` beside `cluster-view`
//! ([`crate::cluster_view`]), whose answer does not change.
//!
//! # Where it comes from
//!
//! The gateway that a product attaches reports it
//! ([`ClusterGateway::state`](crate::cluster_admin::ClusterGateway::state)),
//! read at each refresh of the agent. A product on `karyos-cluster` has:
//!
//! - the snapshot from `ClusterNode::snapshots`;
//! - the active version, the pending activation and the supported version
//!   from the node's `ServiceContainer`, for its own node. A node does not
//!   know the version its peers run: their rows say `None` unless the
//!   product learns it in another way;
//! - on a standby, `Standby::verified`, `Standby::recovery_point` and
//!   `Standby::generation`.
//!
//! The evidence of a rolling upgrade is made outside the node
//! (`karyos-tools upgrade-evidence`, `karyos-replay diff`): the product
//! gives its status and digest, and the agent shows them as they are.
//!
//! # Unknown is never 0
//!
//! Each group is a [`Report`]. A recovery point the standby does not know is
//! `None`, and one it knows is never `0`: at the sealed end it is the bound of
//! the tail that nobody has measured ([`RecoveryPoint::AtSealedEnd`]).

use std::num::NonZeroU64;

use crate::cluster_view::MAX_MEMBERS;
use crate::report::Report;

/// The most upgrade evidence entries a state holds.
pub const MAX_EVIDENCE: usize = 16;
/// The longest kind or status of an evidence entry, in bytes.
pub const MAX_WORD: usize = 64;
/// The longest digest of an evidence entry, in hex digits.
pub const MAX_DIGEST: usize = 128;

/// A log position: an index and its term.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPosition {
    /// The index.
    pub index: u64,
    /// The entry's term.
    pub term: u64,
}

/// The last snapshot a node has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    /// The last entry it includes.
    pub last: LogPosition,
    /// Its length in bytes.
    pub bytes: u64,
    /// The CRC-32C of its bytes.
    pub digest: u32,
}

/// The snapshot state and the Cluster's generation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SnapshotState {
    /// The last snapshot; `None` when the node has none.
    pub latest: Option<Snapshot>,
    /// The Cluster's generation, raised by a promotion; `None` when the
    /// product does not know it.
    pub generation: Option<u64>,
}

impl SnapshotState {
    /// The last snapshot `latest`, in `generation`.
    #[must_use]
    pub const fn new(latest: Option<Snapshot>, generation: Option<u64>) -> Self {
        Self { latest, generation }
    }
}

/// How long the committed tail past the last seal may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TailBound {
    /// The source's seal interval, in its clock's units.
    Interval(u64),
    /// Bytes.
    Bytes(u64),
}

/// What a promotion of the standby would lose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoveryPoint {
    /// Bytes sealed at the source and not verified here (`"behind"`).
    Behind(NonZeroU64),
    /// Verified to the sealed end (`"at_sealed_end"`): the tail past it is
    /// not known, only its bound.
    AtSealedEnd(TailBound),
}

/// A standby's state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StandbyState {
    /// The primary's last entry that it verified; `None` before any.
    pub verified: Option<LogPosition>,
    /// The recovery point; `None` when it is not known, never 0.
    pub recovery_point: Option<RecoveryPoint>,
}

impl StandbyState {
    /// Verified up to `verified`, with `recovery_point`.
    #[must_use]
    pub const fn new(verified: Option<LogPosition>, recovery_point: Option<RecoveryPoint>) -> Self {
        Self {
            verified,
            recovery_point,
        }
    }
}

/// A service version and the schema version it admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// The service version.
    pub service: u32,
    /// The highest schema version admitted.
    pub schema: u32,
}

/// An activation in the log that has not taken effect yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingActivation {
    /// The version it activates.
    pub version: Version,
    /// The log index at which it takes effect.
    pub index: u64,
}

/// A member's versions, as far as the node knows them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberVersions {
    /// The member's id.
    pub id: u64,
    /// The version active on it; `None` when not known.
    pub active: Option<Version>,
    /// The highest service version its binary runs; `None` when not known.
    /// Two members that differ here before the activation index are a
    /// rolling upgrade under way.
    pub supported: Option<u32>,
}

impl MemberVersions {
    /// Member `id`, with `active` in force and `supported` its highest.
    #[must_use]
    pub const fn new(id: u64, active: Option<Version>, supported: Option<u32>) -> Self {
        Self {
            id,
            active,
            supported,
        }
    }
}

/// The versions of a Cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VersionState {
    /// The activation that waits for its index; `None` for none.
    pub pending: Option<PendingActivation>,
    /// The members, by id, at most [`MAX_MEMBERS`].
    pub members: Vec<MemberVersions>,
}

impl VersionState {
    /// The versions of `members` with `pending`; `None` for more than
    /// [`MAX_MEMBERS`] members or an id given twice.
    #[must_use]
    pub fn new(
        pending: Option<PendingActivation>,
        mut members: Vec<MemberVersions>,
    ) -> Option<Self> {
        members.sort_unstable_by_key(|member| member.id);
        Some(Self { pending, members }).filter(Self::fits)
    }

    /// Whether the members are in id order, each once, and within the bound.
    fn fits(&self) -> bool {
        self.members.len() <= MAX_MEMBERS
            && self.members.windows(2).all(|pair| match pair {
                [first, second] => first.id < second.id,
                _ => true,
            })
    }
}

/// One piece of a rolling upgrade's evidence, as its tool reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpgradeEvidence {
    /// What it is, for example `replay_diff` or `differential_test`.
    pub kind: String,
    /// Its status, in the words of its tool.
    pub status: String,
    /// Its digest in lowercase hex; `None` when the tool gave none.
    pub digest: Option<String>,
}

impl UpgradeEvidence {
    /// Evidence `kind` with `status` and `digest`; `None` when a word is
    /// not 1 to [`MAX_WORD`] bytes of ASCII lowercase letters, digits, `.`,
    /// `_` and `-`, or the digest is not 1 to [`MAX_DIGEST`] lowercase hex
    /// digits.
    #[must_use]
    pub fn new(kind: &str, status: &str, digest: Option<&str>) -> Option<Self> {
        Self::valid(kind, status, digest).then(|| Self {
            kind: kind.to_owned(),
            status: status.to_owned(),
            digest: digest.map(str::to_owned),
        })
    }

    fn valid(kind: &str, status: &str, digest: Option<&str>) -> bool {
        let word = |text: &str| {
            (1..=MAX_WORD).contains(&text.len())
                && text.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
                })
        };
        let hex = |text: &str| {
            (1..=MAX_DIGEST).contains(&text.len())
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        word(kind) && word(status) && digest.is_none_or(hex)
    }
}

/// The evidence of a rolling upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpgradeState {
    /// The entries, in the order reported, at most [`MAX_EVIDENCE`]. Empty
    /// means that the product has none to show, never that it passed.
    pub evidence: Vec<UpgradeEvidence>,
}

impl UpgradeState {
    /// `evidence`; `None` for more than [`MAX_EVIDENCE`] entries.
    #[must_use]
    pub fn new(evidence: Vec<UpgradeEvidence>) -> Option<Self> {
        Some(Self { evidence }).filter(Self::fits)
    }

    /// Whether every entry is one that [`UpgradeEvidence::new`] makes, and
    /// they are within the bound.
    fn fits(&self) -> bool {
        self.evidence.len() <= MAX_EVIDENCE
            && self.evidence.iter().all(|entry| {
                UpgradeEvidence::valid(&entry.kind, &entry.status, entry.digest.as_deref())
            })
    }
}

/// A node's state beyond its replication view.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClusterState {
    /// The node's id.
    pub node: u64,
    /// The highest index its service applied, to compare with an activation
    /// index; `None` before any.
    pub applied: Option<u64>,
    /// Its last snapshot and the generation.
    pub snapshot: Report<SnapshotState>,
    /// Its state as a standby.
    pub standby: Report<StandbyState>,
    /// The versions of the members.
    pub versions: Report<VersionState>,
    /// The evidence of a rolling upgrade.
    pub upgrade: Report<UpgradeState>,
}

impl ClusterState {
    /// Node `node`, applied up to `applied`, with every group not reported:
    /// the product sets the ones it has.
    #[must_use]
    pub fn new(node: u64, applied: Option<u64>) -> Self {
        Self {
            node,
            applied,
            snapshot: Report::default(),
            standby: Report::default(),
            versions: Report::default(),
            upgrade: Report::default(),
        }
    }

    /// As the agent takes it in: the product can change a group after it made
    /// it, so its bounds are checked here again. A group past them is
    /// [`Unreported::OutOfBounds`](crate::report::Unreported::OutOfBounds).
    pub(crate) fn bounded(mut self) -> Self {
        self.versions.keep_if(VersionState::fits);
        self.upgrade.keep_if(UpgradeState::fits);
        self
    }
}

#[cfg(test)]
mod tests;
