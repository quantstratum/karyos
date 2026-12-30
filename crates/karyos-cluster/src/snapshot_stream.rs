// SPDX-License-Identifier: Apache-2.0

//! A snapshot as one stream of bytes, the form in which a leader sends it
//! to another server (quantstratum-docs:
//! karyos/design/cluster-peer-codec.md section 6.1).
//!
//! - **Framing.** The sections one after the other, each behind its header
//!   of 24 bytes ([`SECTION_HEADER`]), as the snapshot store has them.
//! - **What it holds.** One section each of consensus, sessions and timers,
//!   at most one of guards, and at most [`MAX_SERVICE_PARTS`] of the
//!   service, by ascending kind and then by ascending part id. So one state
//!   has one stream. The store reads any order, and an earlier build's
//!   snapshot can have another one.
//! - **What is checked.** [`StreamReader`] checks the framing, the order,
//!   each version, and that the consensus section is one membership of ids
//!   that servers have. It reads no other payload: the restore does. It does
//!   not compare the membership with a server's own but gives it out at the
//!   end, so that a fault of the stream comes before another membership. It allocates nothing, and compares a length
//!   with what is left of the stream before it gives it out.
//! - **Refusal.** Every [`StreamError`] is one reason for the other server,
//!   [`TransferRefusal::Unreadable`](crate::peer_codec::TransferRefusal::Unreadable).
//! - **The digest** is the CRC-32C of the whole stream. It finds corruption
//!   and proves nothing about the sender.
//! - **Size.** [`largest_stream`] is the most that a node without guards
//!   writes under its configuration.

use std::ops::RangeInclusive;

use karyos_archive::crc32c::Crc32c;

use crate::dedup::DedupConfig;
use crate::fixed::{SectionProblem, section_membership};
use crate::membership::{MEMBERSHIP, Membership};
use crate::node::CONSENSUS_SECTION_VERSION;
use crate::service::{
    LARGEST_TIMERS, LARGEST_VERSION_STATE, MAX_SERVICE_PARTS, SESSIONS_SECTION_VERSION,
    SESSIONS_SECTION_VERSION_1, ServicePart, TIMERS_VERSION,
};
use crate::snapshot::{
    SECTION_HEADER, SECTION_MAGIC, Section, SectionHeader, SectionKind, header_of,
};

#[cfg(test)]
mod tests;

const MEMBERSHIP_LENGTH: usize = MEMBERSHIP.max_length as usize;
/// The core's id of a server is its own and one more, and a server's own is
/// 1 to `u32::MAX`.
const CORE_IDS: RangeInclusive<u64> = 2..=(u32::MAX as u64 + 1);
/// The kinds of which a stream has exactly one section.
const REQUIRED: [SectionKind; 3] = [
    SectionKind::Consensus,
    SectionKind::Sessions,
    SectionKind::Timers,
];

/// The rule of a snapshot's stream that some bytes break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StreamError {
    /// Fewer bytes are left than a section's header has.
    #[error("{left} bytes are left, and a section's header has {SECTION_HEADER}")]
    Header {
        /// The bytes left.
        left: u64,
    },
    /// A header without its magic.
    #[error("a section's header has another magic")]
    Magic,
    /// A kind that this build does not know.
    #[error("the section kind {0} is unknown")]
    Kind(u32),
    /// A version that this build does not read, or that it does not write,
    /// or a service part's word with a reserved bit.
    #[error("version {version:#x} of the {kind:?} section")]
    Version {
        /// The section.
        kind: SectionKind,
        /// Its version.
        version: u64,
    },
    /// A section that is not after the one before it: another order, or a
    /// second one of its kind or part id.
    #[error("the {kind:?} section of version {version:#x} is out of order")]
    Order {
        /// The section.
        kind: SectionKind,
        /// Its version.
        version: u64,
    },
    /// More service parts than a snapshot holds.
    #[error("more than {MAX_SERVICE_PARTS} service parts")]
    Parts,
    /// A section longer than what is left of the stream.
    #[error("a section of {length} bytes, and {left} are left")]
    Length {
        /// Its length.
        length: u64,
        /// The bytes left after its header.
        left: u64,
    },
    /// A section that every stream has.
    #[error("there is no {0:?} section")]
    Missing(SectionKind),
    /// The consensus section is not one membership.
    #[error("the consensus section: {0}")]
    Consensus(SectionProblem),
    /// A voter or a learner whose core id no server has: they are 2 to
    /// `u32::MAX + 1`.
    #[error("no server has the core id {0}")]
    Server(u64),
    /// More bytes came than the stream has.
    #[error("more bytes than the stream has")]
    Excess,
    /// The reader's count of the bytes does not hold: a fault of this crate.
    #[error("the count of the stream's bytes does not hold")]
    Count,
    /// The stream did not come whole.
    #[error("{left} bytes of the stream did not come")]
    Unfinished {
        /// The bytes that are missing.
        left: u64,
    },
}

/// The sections so far, and which may be next.
#[derive(Debug, Clone, Copy, Default)]
struct Rules {
    /// The kind of the last one, 0 before the first, and its part id.
    last: (u32, u16),
    parts: usize,
}

impl Rules {
    fn admit(&mut self, kind: SectionKind, version: u64) -> Result<(), StreamError> {
        let refused = StreamError::Version { kind, version };
        let (read, part) = match kind {
            SectionKind::Consensus => (version == CONSENSUS_SECTION_VERSION, 0),
            SectionKind::Sessions => (
                version == SESSIONS_SECTION_VERSION || version == SESSIONS_SECTION_VERSION_1,
                0,
            ),
            SectionKind::Timers => (version == TIMERS_VERSION, 0),
            SectionKind::Guards => (version == crate::guards::SECTION_VERSION, 0),
            SectionKind::Service => {
                let part = ServicePart::of_section(version, &[]).ok_or(refused)?;
                (true, part.id)
            }
        };
        if !read {
            return Err(refused);
        }
        let this = (kind.code(), part);
        if self.last.0 != 0 && this <= self.last {
            return Err(StreamError::Order { kind, version });
        }
        self.missing(kind.code())?;
        if kind == SectionKind::Service {
            if self.parts >= MAX_SERVICE_PARTS {
                return Err(StreamError::Parts);
            }
            self.parts = self.parts.checked_add(1).ok_or(StreamError::Parts)?;
        }
        self.last = this;
        Ok(())
    }

    /// Whether every section that belongs before kind `next` was there.
    fn missing(&self, next: u32) -> Result<(), StreamError> {
        let missing = REQUIRED
            .into_iter()
            .find(|kind| self.last.0 < kind.code() && kind.code() < next);
        missing.map_or(Ok(()), |kind| Err(StreamError::Missing(kind)))
    }

    fn end(&self) -> Result<(), StreamError> {
        self.missing(u32::MAX)
    }
}

/// What a [`StreamReader`] found next. **It is provisional:** a later byte can
/// refuse the stream, and so can its digest once it is whole
/// ([`StreamReader::finish`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamPiece<'a> {
    /// A section starts. Its bytes follow, unless it has none.
    Section(SectionHeader),
    /// The next bytes of that section, as many as came.
    Bytes(&'a [u8]),
}

/// A stream that was written, or read and complete in its structure
/// ([`StreamReader::finish`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamEnd {
    /// Its bytes.
    pub total: u64,
    /// Their CRC-32C.
    pub digest: u32,
    /// The membership of its consensus section, with the core's ids.
    pub membership: Membership,
}

/// Reads a stream that comes in pieces of any length.
///
/// What it gives out is not the snapshot until [`StreamReader::finish`]
/// returns, and its digest is the one that was announced: until then the
/// caller keeps it apart.
#[derive(Debug, Clone)]
pub struct StreamReader {
    rules: Rules,
    total: u64,
    /// The bytes of the stream still to come.
    left: u64,
    /// Those of them that are of the current section.
    section: u64,
    header: Held<SECTION_HEADER>,
    consensus: Held<MEMBERSHIP_LENGTH>,
    membership: Option<Membership>,
    crc: Crc32c,
    refused: Option<StreamError>,
}

/// The first bytes of `N` that belong together.
#[derive(Debug, Clone, Copy)]
struct Held<const N: usize> {
    bytes: [u8; N],
    length: usize,
}

impl<const N: usize> Held<N> {
    const EMPTY: Self = Self {
        bytes: [0; N],
        length: 0,
    };

    /// Takes from `input` what is missing, and returns it.
    fn take<'a>(&mut self, input: &mut &'a [u8]) -> Result<&'a [u8], StreamError> {
        let room = self.bytes.get_mut(self.length..).unwrap_or_default();
        let (taken, rest) = input.split_at(room.len().min(input.len()));
        for (to, from) in room.iter_mut().zip(taken) {
            *to = *from;
        }
        self.length = (self.length)
            .checked_add(taken.len())
            .ok_or(StreamError::Count)?;
        *input = rest;
        Ok(taken)
    }

    const fn whole(&self) -> bool {
        self.length == N
    }
}

impl StreamReader {
    /// A reader of a stream of `total` bytes.
    #[must_use]
    pub const fn new(total: u64) -> Self {
        Self {
            rules: Rules {
                last: (0, 0),
                parts: 0,
            },
            total,
            left: total,
            section: 0,
            header: Held::EMPTY,
            consensus: Held::EMPTY,
            membership: None,
            crc: Crc32c::new(),
            refused: None,
        }
    }

    /// The next piece at the start of `input`, which moves past it, or
    /// `None` once `input` is empty.
    ///
    /// # Errors
    ///
    /// The first rule that the stream breaks, in this call and in every
    /// later one.
    pub fn next<'a>(
        &mut self,
        input: &mut &'a [u8],
    ) -> Result<Option<StreamPiece<'a>>, StreamError> {
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        let next = self.advance(input);
        self.refused = next.err();
        next
    }

    fn advance<'a>(
        &mut self,
        input: &mut &'a [u8],
    ) -> Result<Option<StreamPiece<'a>>, StreamError> {
        if self.section > 0 {
            return self.payload(input);
        }
        if self.left == 0 {
            return if input.is_empty() {
                Ok(None)
            } else {
                Err(StreamError::Excess)
            };
        }
        if self.header.length == 0 && self.left < SECTION_HEADER as u64 {
            return Err(StreamError::Header { left: self.left });
        }
        let taken = self.header.take(input)?;
        self.count(taken)?;
        if !self.header.whole() {
            return Ok(None);
        }
        let header = read_header(&self.header.bytes)?;
        self.header = Held::EMPTY;
        self.rules.admit(header.kind, header.version)?;
        if header.length > self.left {
            return Err(StreamError::Length {
                length: header.length,
                left: self.left,
            });
        }
        if header.kind == SectionKind::Consensus && header.length != MEMBERSHIP_LENGTH as u64 {
            let length = usize::try_from(header.length).unwrap_or(usize::MAX);
            return Err(StreamError::Consensus(SectionProblem::Length(length)));
        }
        self.section = header.length;
        Ok(Some(StreamPiece::Section(header)))
    }

    /// Bytes of the current section.
    fn payload<'a>(
        &mut self,
        input: &mut &'a [u8],
    ) -> Result<Option<StreamPiece<'a>>, StreamError> {
        if input.is_empty() {
            return Ok(None);
        }
        let most = usize::try_from(self.section).unwrap_or(usize::MAX);
        let (mut bytes, rest) = input.split_at(most.min(input.len()));
        *input = rest;
        self.count(bytes)?;
        self.section = (self.section)
            .checked_sub(bytes.len() as u64)
            .ok_or(StreamError::Count)?;
        let piece = StreamPiece::Bytes(bytes);
        if self.membership.is_none() {
            // The consensus section, which is the first.
            let _ = self.consensus.take(&mut bytes)?;
            if self.consensus.whole() {
                self.membership = Some(membership_of(&self.consensus.bytes)?);
            }
        }
        Ok(Some(piece))
    }

    fn count(&mut self, taken: &[u8]) -> Result<(), StreamError> {
        self.crc.update(taken);
        self.left = (self.left)
            .checked_sub(taken.len() as u64)
            .ok_or(StreamError::Count)?;
        Ok(())
    }

    /// The stream's end, once every byte came: it is complete in its
    /// structure, and no more than that. The caller has still to compare the
    /// digest with the announced one and the membership with its own, and the
    /// payloads can be refused as they are restored. It allows no one to
    /// install or to publish anything.
    ///
    /// # Errors
    ///
    /// The rule that the stream broke, or [`StreamError::Unfinished`].
    pub fn finish(self) -> Result<StreamEnd, StreamError> {
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        if self.left > 0 {
            return Err(StreamError::Unfinished { left: self.left });
        }
        self.rules.end()?;
        Ok(StreamEnd {
            total: self.total,
            digest: self.crc.finish(),
            membership: self
                .membership
                .ok_or(StreamError::Missing(SectionKind::Consensus))?,
        })
    }
}

/// The membership of a consensus section, of ids that servers have.
fn membership_of(bytes: &[u8]) -> Result<Membership, StreamError> {
    let membership = section_membership(bytes).map_err(StreamError::Consensus)?;
    let mut servers = membership.voters().chain(membership.learners());
    match servers.find(|id| !CORE_IDS.contains(id)) {
        Some(id) => Err(StreamError::Server(id)),
        None => Ok(membership),
    }
}

fn read_header(bytes: &[u8; SECTION_HEADER]) -> Result<SectionHeader, StreamError> {
    // Three words of 8 bytes: the magic and the kind, the version, the length.
    let word = |at: usize| {
        let mut word = [0; 8];
        for (to, from) in word.iter_mut().zip(bytes.iter().skip(at)) {
            *to = *from;
        }
        word
    };
    let [m0, m1, m2, m3, k0, k1, k2, k3] = word(0);
    if [m0, m1, m2, m3] != SECTION_MAGIC {
        return Err(StreamError::Magic);
    }
    let code = u32::from_le_bytes([k0, k1, k2, k3]);
    Ok(SectionHeader {
        kind: SectionKind::from_code(code).ok_or(StreamError::Kind(code))?,
        version: u64::from_le_bytes(word(8)),
        length: u64::from_le_bytes(word(16)),
    })
}

/// Why [`write_stream`] wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    /// The sections break a rule of the stream.
    #[error(transparent)]
    Rule(#[from] StreamError),
    /// All of them together have more than `u64::MAX` bytes.
    #[error("the stream has more than u64::MAX bytes")]
    Length,
    /// There is no memory for the stream.
    #[error("the {bytes} bytes of the stream cannot be reserved")]
    Memory {
        /// Its bytes.
        bytes: u64,
    },
}

/// Appends the stream of `sections` to `out`, under the rules that
/// [`StreamReader`] checks, and with the sessions section at the version
/// that this build writes. The payloads of the others are the caller's. The
/// memory is reserved after every check and before the first byte is copied.
///
/// # Errors
///
/// The first rule that they break, or no room for them: `out` is as it was.
pub fn write_stream(sections: &[Section<'_>], out: &mut Vec<u8>) -> Result<StreamEnd, WriteError> {
    let membership = check(sections)?;
    let total = total(sections.iter().map(|section| section.bytes.len() as u64))?;
    reserve(out, total)?;
    let mut crc = Crc32c::new();
    for section in sections {
        let header = header_of(section.kind, section.version, section.bytes.len() as u64);
        for bytes in [&header[..], section.bytes] {
            crc.update(bytes);
            out.extend_from_slice(bytes);
        }
    }
    Ok(StreamEnd {
        total,
        digest: crc.finish(),
        membership,
    })
}

/// The rules on the sections, in the order in which a reader finds them.
fn check(sections: &[Section<'_>]) -> Result<Membership, StreamError> {
    let mut rules = Rules::default();
    let mut membership = None;
    for section in sections {
        let (kind, version) = (section.kind, section.version);
        if kind == SectionKind::Sessions && version != SESSIONS_SECTION_VERSION {
            return Err(StreamError::Version { kind, version });
        }
        rules.admit(kind, version)?;
        if kind == SectionKind::Consensus {
            membership = Some(membership_of(section.bytes)?);
        }
    }
    rules.end()?;
    membership.ok_or(StreamError::Missing(SectionKind::Consensus))
}

/// The bytes of a stream whose sections have payloads of `lengths`.
fn total(mut lengths: impl Iterator<Item = u64>) -> Result<u64, WriteError> {
    lengths
        .try_fold(0u64, |total, length| {
            total
                .checked_add(SECTION_HEADER as u64)?
                .checked_add(length)
        })
        .ok_or(WriteError::Length)
}

fn reserve(out: &mut Vec<u8>, bytes: u64) -> Result<(), WriteError> {
    let refused = WriteError::Memory { bytes };
    let more = usize::try_from(bytes).map_err(|_| refused)?;
    out.try_reserve(more).map_err(|_| refused)
}

/// The longest stream of a node without guards whose session table has the
/// bounds `sessions` and whose service writes at most `parts` parts of
/// `part_bytes` bytes in all, with the timers of the default capacity.
/// `None` when it is above `u64::MAX`.
///
/// It is the least value for the largest snapshot that a node accepts: a
/// server with less could not catch up from another one's.
#[must_use]
pub fn largest_stream(sessions: &DedupConfig, parts: usize, part_bytes: usize) -> Option<u64> {
    let parts = u64::try_from(parts).ok()?;
    let headers = parts
        .checked_add(REQUIRED.len() as u64)?
        .checked_mul(SECTION_HEADER as u64)?;
    [
        MEMBERSHIP_LENGTH as u64,
        LARGEST_VERSION_STATE,
        sessions.largest_encoded()?,
        LARGEST_TIMERS,
        u64::try_from(part_bytes).ok()?,
    ]
    .into_iter()
    .try_fold(headers, u64::checked_add)
}
