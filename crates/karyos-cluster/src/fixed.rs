// SPDX-License-Identifier: Apache-2.0

//! The checks of a node whose membership never changes (ADR-0152 section
//! 2): every place where a configuration can come in is compared with the
//! node's own, before the core or the service has it.

use karyos_codec::{CodecError, Envelope};

use crate::Entry;
use crate::log::Admission;
use crate::membership::{MEMBERSHIP, Membership, MembershipEntry};
use crate::node::CONSENSUS_SECTION_VERSION;
use crate::snapshot::{SectionKind, SectionRead};

/// Another membership than the node's own, or one that does not decode, in
/// a log, an append or a snapshot. The ids are the core's: a server's id
/// plus one. It is terminal: the node that finds it keeps nothing of what
/// carried it, and only a new open goes on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MembershipFault {
    /// Another membership.
    #[error("index {index} holds the membership {found:?}, and this node's is {expected:?}")]
    Other {
        /// The entry's index, or the snapshot's.
        index: u64,
        /// The node's own.
        expected: Box<Membership>,
        /// The one found.
        found: Box<Membership>,
    },
    /// A configuration entry, by its envelope, that does not decode.
    #[error("the configuration entry {index} does not decode: {problem:?}")]
    Malformed {
        /// The entry's index.
        index: u64,
        /// The node's own.
        expected: Box<Membership>,
        /// Why it does not decode.
        problem: CodecError,
    },
}

/// Why a snapshot's consensus section is not one valid membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SectionProblem {
    /// There is none.
    #[error("there is none")]
    Missing,
    /// There is more than one.
    #[error("there is more than one")]
    Repeated,
    /// A version of the section that this build does not read.
    #[error("version {0} is not one this build reads")]
    Version(u64),
    /// Another length than a membership's: 0 for a node that never changed
    /// its membership and does not write it.
    #[error("{0} bytes are no membership")]
    Length(usize),
    /// Another version of the entry's schema.
    #[error("schema version {0} of the entry is not the section's")]
    Schema(u16),
    /// An entry that does not decode.
    #[error("the entry does not decode: {0:?}")]
    Entry(CodecError),
}

/// What [`check_sections`] refuses. Apart, since a transfer refuses a bad
/// section and goes on, and stops at another membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SectionFault {
    Bad(SectionProblem),
    Membership(MembershipFault),
}

fn compare(expected: Membership, index: u64, found: Membership) -> Result<(), MembershipFault> {
    if found == expected {
        Ok(())
    } else {
        Err(MembershipFault::Other {
            index,
            expected: Box::new(expected),
            found: Box::new(found),
        })
    }
}

/// Checks the payload of entry `index`: one that is no configuration entry
/// passes.
pub(crate) fn check_payload(
    expected: Membership,
    index: u64,
    payload: &[u8],
) -> Result<(), MembershipFault> {
    if !MembershipEntry::is_one(payload) {
        return Ok(());
    }
    match MembershipEntry::decode(payload) {
        Ok(entry) => compare(expected, index, entry.0),
        Err(problem) => Err(MembershipFault::Malformed {
            index,
            expected: Box::new(expected),
            problem,
        }),
    }
}

/// Checks every entry of an append, before the core has any of them.
pub(crate) fn check_entries(
    expected: Membership,
    entries: &[Entry],
) -> Result<(), MembershipFault> {
    entries
        .iter()
        .try_for_each(|entry| check_payload(expected, entry.index, &entry.payload))
}

/// Checks the consensus section of the snapshot at `index`: exactly one, of
/// this build's version, holding one `Membership` at the current schema
/// version, and that one the node's own.
pub(crate) fn check_sections(
    expected: Membership,
    index: u64,
    sections: &[SectionRead],
) -> Result<(), SectionFault> {
    let bad = |problem| Err(SectionFault::Bad(problem));
    let mut found = sections
        .iter()
        .filter(|section| section.kind == SectionKind::Consensus);
    let Some(section) = found.next() else {
        return bad(SectionProblem::Missing);
    };
    if found.next().is_some() {
        return bad(SectionProblem::Repeated);
    }
    if section.version != CONSENSUS_SECTION_VERSION {
        return bad(SectionProblem::Version(section.version));
    }
    if section.bytes.len() != MEMBERSHIP.max_length as usize {
        return bad(SectionProblem::Length(section.bytes.len()));
    }
    let membership = match MembershipEntry::decode(&section.bytes) {
        Ok(entry) => entry.0,
        Err(problem) => return bad(SectionProblem::Entry(problem)),
    };
    if let Ok(envelope) = Envelope::read(&section.bytes)
        && envelope.version != MEMBERSHIP.version
    {
        return bad(SectionProblem::Schema(envelope.version));
    }
    compare(expected, index, membership).map_err(SectionFault::Membership)
}

/// Checks a whole log as it opens: it starts at index 1 with no byte
/// removed, and holds no other membership, committed or not.
#[derive(Debug)]
pub(crate) struct WholeLog {
    expected: Membership,
    /// The first refusal.
    pub(crate) refused: Option<LogRefused>,
}

/// Why [`WholeLog`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LogRefused {
    /// The log lost its beginning.
    Purged { first_index: u64 },
    /// It holds another membership.
    Membership(MembershipFault),
}

impl WholeLog {
    pub(crate) const fn new(expected: Membership) -> Self {
        Self {
            expected,
            refused: None,
        }
    }
}

impl Admission for WholeLog {
    fn log(&mut self, first_index: u64, start: u64) -> bool {
        if first_index != 1 || start != 0 {
            self.refused = Some(LogRefused::Purged { first_index });
        }
        self.refused.is_none()
    }

    fn entry(&mut self, index: u64, payload: &[u8]) -> bool {
        if let Err(fault) = check_payload(self.expected, index, payload) {
            self.refused = Some(LogRefused::Membership(fault));
        }
        self.refused.is_none()
    }
}
