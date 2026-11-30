// SPDX-License-Identifier: Apache-2.0

//! A product Cluster's replication view through the agent (karyos#703,
//! the part independent of replicated guards; quantstratum-docs:
//! karyos/design/management-agent-gap-analysis.md:183): the node's role,
//! term and leader, its commit and applied indices and, on a leader, how
//! far each member's log is behind the commit.
//!
//! # Where it comes from
//!
//! The product attaches its Cluster with a
//! [`ClusterGateway`](crate::cluster_admin::ClusterGateway), whose
//! [`view`](crate::cluster_admin::ClusterGateway::view) reports a
//! [`ClusterView`]; a product on the custom Raft core builds it from its
//! `Core` (`id`, `role`, `term_vote`, `commit`, `membership` and, on a
//! leader, `matched` for each member) and its applied index. A gateway that reports none leaves the
//! Cluster without a view, and nothing else changes. The agent reads it
//! at every refresh, never on a request's path, and never waits for it:
//! while a command holds the gateway, the refresh keeps the last view and
//! changes no alert.
//!
//! # What it shows
//!
//! - `role`: `leader`, `follower`, `candidate` or `pre_candidate`; `term`;
//!   `leader`, the leader this node knows of (itself when it leads),
//!   `null` when none.
//! - `commit` and `applied`: the node's commit index and the highest
//!   index its state machine applied.
//! - `members`, each with `id` and `voter`, and on a leader its `matched`
//!   index (the highest index the leader knows durable on it) and its
//!   `lag`, `commit - matched` entries (0 when it holds the commit). A
//!   follower does not know its peers' progress: there both are `null`,
//!   never a guess.
//!
//! # The lag alert
//!
//! A member whose lag is at or above
//! [`AlertRules::cluster_lag_entries`] in
//! [`AlertRules::lag_refreshes`] consecutive views fires a
//! [`AlertKind::ClusterLag`] alert, its `participant` the member and its
//! `value` the lag at the last view; one view below the bound, the member
//! gone, a view without its progress (the node no longer leads) or no
//! view at all clears it. A refresh that could not read the gateway (a
//! command holds it) changes nothing.
//!
//! # Not here
//!
//! The import of replicated guard closes by operation id, and its stale
//! decision test, need replicated guards (karyos#683); snapshot and
//! leadership transfer are a product's registered admin commands
//! ([`crate::cluster_admin`]), audited as every one is, since the core
//! takes no leadership transfer of its own.

use std::collections::BTreeMap;

use crate::alerts::AlertRules;
use crate::api::{Alert, AlertKind};

/// The most members a view holds: the custom core's 5 voters and 2
/// learners.
pub const MAX_MEMBERS: usize = 7;

/// A node's role in its Cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClusterRole {
    /// It leads its term.
    Leader,
    /// It follows.
    Follower,
    /// It asks for votes.
    Candidate,
    /// It asks for pre-votes, its term unchanged.
    PreCandidate,
}

impl ClusterRole {
    /// Its name in API v1.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Leader => "leader",
            Self::Follower => "follower",
            Self::Candidate => "candidate",
            Self::PreCandidate => "pre_candidate",
        }
    }
}

/// A member of the Cluster, as the node sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberView {
    /// Its id.
    pub id: u64,
    /// Whether it votes.
    pub voter: bool,
    /// The highest index the leader knows durable on it; `None` unless
    /// the node leads.
    pub matched: Option<u64>,
}

impl MemberView {
    /// Member `id`, voting or not, with the progress a leader knows.
    #[must_use]
    pub const fn new(id: u64, voter: bool, matched: Option<u64>) -> Self {
        Self { id, voter, matched }
    }
}

/// A node's view of its Cluster's replication.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClusterView {
    /// The node's id.
    pub node: u64,
    /// Its role.
    pub role: ClusterRole,
    /// Its current term.
    pub term: u64,
    /// The leader it knows of, itself when it leads.
    pub leader: Option<u64>,
    /// Its commit index.
    pub commit: u64,
    /// The highest index its state machine applied.
    pub applied: u64,
    /// The members, by id, at most [`MAX_MEMBERS`].
    pub members: Vec<MemberView>,
}

impl ClusterView {
    /// A view; `None` for more than [`MAX_MEMBERS`] members or an id
    /// given twice. The members are kept by id.
    #[must_use]
    pub fn new(
        (node, role, term, leader): (u64, ClusterRole, u64, Option<u64>),
        (commit, applied): (u64, u64),
        mut members: Vec<MemberView>,
    ) -> Option<Self> {
        members.sort_unstable_by_key(|member| member.id);
        let unique = members.windows(2).all(|pair| match pair {
            [first, second] => first.id != second.id,
            _ => true,
        });
        (members.len() <= MAX_MEMBERS && unique).then_some(Self {
            node,
            role,
            term,
            leader,
            commit,
            applied,
            members,
        })
    }

    /// `member`'s lag behind the commit, in entries; `None` when the
    /// view does not know its progress.
    #[must_use]
    pub fn lag(&self, member: &MemberView) -> Option<u64> {
        member
            .matched
            .map(|matched| self.commit.saturating_sub(matched))
    }
}

/// A member lagging: since when it fires, and its last lag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lagging {
    views: u32,
    since: Option<u64>,
    lag: u64,
}

/// One attached Cluster's last view and lag alerts, across refreshes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterWatch {
    /// The last view and the host time it was read.
    last: Option<(ClusterView, u64)>,
    /// By member id.
    lagging: BTreeMap<u64, Lagging>,
}

impl ClusterWatch {
    /// A refresh at host time `now` that read `view` (`None`: the gateway
    /// reported none).
    pub fn update(&mut self, rules: &AlertRules, view: Option<ClusterView>, now: u64) {
        let Some(view) = view else {
            self.last = None;
            self.lagging.clear();
            return;
        };
        let mut lagging = BTreeMap::new();
        for member in &view.members {
            let Some(lag) = view
                .lag(member)
                .filter(|lag| *lag >= rules.cluster_lag_entries)
            else {
                continue;
            };
            let previous = self.lagging.get(&member.id);
            // Checked: at its end the count keeps its value.
            let views =
                previous.map_or(1, |state| state.views.checked_add(1).unwrap_or(state.views));
            let since = previous
                .and_then(|state| state.since)
                .or((views >= rules.lag_refreshes.max(1)).then_some(now));
            let _ = lagging.insert(member.id, Lagging { views, since, lag });
        }
        // A member below the bound, gone or without progress clears.
        self.lagging = lagging;
        self.last = Some((view, now));
    }

    /// The last view and the host time it was read.
    #[must_use]
    pub fn last(&self) -> Option<(&ClusterView, u64)> {
        self.last.as_ref().map(|(view, at)| (view, *at))
    }

    /// The lag alerts firing.
    #[must_use]
    pub fn firing(&self) -> Vec<Alert> {
        self.lagging
            .iter()
            .filter_map(|(&participant, state)| {
                Some(Alert {
                    kind: AlertKind::ClusterLag,
                    stream: 0,
                    lane: 0,
                    participant,
                    value: state.lag,
                    since: state.since?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
