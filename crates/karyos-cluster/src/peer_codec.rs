// SPDX-License-Identifier: Apache-2.0

//! The messages between the peers of a Cluster, schema 7 version 1
//! (quantstratum-docs: karyos/design/cluster-peer-codec.md, ADR-0152
//! section 7): the core's messages, the clients' messages that a server
//! forwards with their answers, and the parts of a snapshot. Each travels
//! in the frame of [`crate::peer_frame`] over the envelope of
//! `karyos-codec`.
//!
//! - **Freeze.** Schema 7 version 1 freezes at the first release that
//!   publishes its encoder or decoder, whether or not a node in that
//!   release sends peer frames.
//! - **Decoding.** [`PeerMessage::decode`] and [`decode_frame`] check the
//!   lengths first and then the values, in the order of the note's section
//!   5. They borrow the input and allocate nothing, so a caller reserves
//!   memory only for a message that is valid whole.
//! - **Encoding.** Every encoder writes into the caller's buffer and checks
//!   the same rules. `message_length` is written last: after an error it is
//!   zero wherever it fits, and no decoder accepts that.
//! - **Unused fields.** A field that a code rules out is not in the Rust
//!   type of that code. It is written as zero and refused otherwise.
//! - **What a host checks.** Membership, that a client is no server, the
//!   conversion to the core's own ids, and everything about the state of a
//!   transfer, its checksums included.

use core::num::{NonZeroU16, NonZeroU32};

use karyos_codec::{Block, CodecError, Decoder, ENVELOPE_LENGTH, Encoder, Group, Template};
use karyos_codec::{GROUP_HEADER_LENGTH, VAR_HEADER_LENGTH};
use karyos_codec_derive::Message;

use crate::cluster_identity::ClusterId;
use crate::consensus::AppendOutcome;
use crate::peer_frame::{self, FrameProblem, PEER_HEADER_LEN};
use crate::service::{MAX_COMMAND, REQUEST};

#[cfg(test)]
mod golden;
#[cfg(test)]
mod tests;

/// Schema 7, the messages between the peers of a Cluster.
pub const SCHEMA_ID: u16 = 7;
/// The version of schema 7 that this build writes.
pub const VERSION_WRITTEN: u16 = 1;
/// The versions of schema 7 that this build reads.
pub const VERSIONS_READ: [u16; 1] = [1];

/// The most entries of an [`Append`].
pub const MAX_ENTRIES: usize = 64;
/// The longest payload of one entry: the largest schema 2 `Request`.
pub const MAX_ENTRY_PAYLOAD: usize = REQUEST.max_length as usize;
/// The longest tail: the payloads of an append, a reply, or a part.
pub const MAX_TAIL: usize = 1_048_576;
/// The largest frame: every node receives it.
pub const LARGEST_FRAME: usize = PEER_HEADER_LEN + APPEND.max_length as usize;
/// The least value for the largest frame a node sends: an append with one
/// entry of the longest payload.
pub const LEAST_LARGEST_FRAME: usize = APPEND_FRAME_HEAD + ENTRY_LENGTH + MAX_ENTRY_PAYLOAD;

/// The length of an entry's header in the group of an append.
const ENTRY_LENGTH: usize = 24;
/// An append's frame before its first entry.
const APPEND_FRAME_HEAD: usize =
    PEER_HEADER_LEN + ENVELOPE_LENGTH + APPEND.block_length as usize + GROUP_HEADER_LENGTH;

const fn template(template_id: u16, block_length: u16, after: usize) -> Template {
    Template {
        schema_id: SCHEMA_ID,
        template_id,
        version: VERSION_WRITTEN,
        block_length,
        max_length: ENVELOPE_LENGTH as u32 + block_length as u32 + after as u32,
    }
}

/// `PreVote`, template 1.
pub const PRE_VOTE: Template = template(1, 32, 0);
/// `PreVoteReply`, template 2.
pub const PRE_VOTE_REPLY: Template = template(2, 17, 0);
/// `Vote`, template 3.
pub const VOTE: Template = template(3, 24, 0);
/// `VoteReply`, template 4.
pub const VOTE_REPLY: Template = template(4, 9, 0);
/// `Append`, template 5.
pub const APPEND: Template = template(
    5,
    40,
    GROUP_HEADER_LENGTH + MAX_ENTRIES * ENTRY_LENGTH + MAX_TAIL,
);
/// `AppendReply`, template 6.
pub const APPEND_REPLY: Template = template(6, 33, 0);
/// `ForwardRegister`, template 7.
pub const FORWARD_REGISTER: Template = template(7, 24, 0);
/// `ForwardRequest`, template 8.
pub const FORWARD_REQUEST: Template = template(8, 48, VAR_HEADER_LENGTH + MAX_COMMAND);
/// `RelayRegistered`, template 9.
pub const RELAY_REGISTERED: Template = template(9, 60, 0);
/// `RelayRegisterRefused`, template 10.
pub const RELAY_REGISTER_REFUSED: Template = template(10, 33, 0);
/// `RelayAnswer`, template 11.
pub const RELAY_ANSWER: Template = template(11, 63, MAX_TAIL);
/// `RelayNotProposed`, template 12.
pub const RELAY_NOT_PROPOSED: Template = template(12, 51, 0);
/// `SnapshotPart`, template 13.
pub const SNAPSHOT_PART: Template = template(13, 56, MAX_TAIL);
/// `SnapshotStatus`, template 14.
pub const SNAPSHOT_STATUS: Template = template(14, 42, 0);

// The frozen bounds of the note's section 5.
const _: () = {
    assert!(MAX_ENTRY_PAYLOAD == 65_581);
    assert!(APPEND.max_length == 1_050_168);
    assert!(FORWARD_REQUEST.max_length == 65_597);
    assert!(RELAY_ANSWER.max_length == 1_048_651);
    assert!(SNAPSHOT_PART.max_length == 1_048_644);
    assert!(LARGEST_FRAME == 1_050_216);
    assert!(LEAST_LARGEST_FRAME == 65_709);
};

/// The length of the frame of an [`Append`] with `entries` entries and
/// `payload` bytes of payload in all, or `None` when one of them is above
/// its bound.
#[must_use]
pub const fn append_frame_length(entries: usize, payload: usize) -> Option<usize> {
    if entries > MAX_ENTRIES || payload > MAX_TAIL {
        return None;
    }
    let Some(headers) = entries.checked_mul(ENTRY_LENGTH) else {
        return None;
    };
    let Some(head) = headers.checked_add(APPEND_FRAME_HEAD) else {
        return None;
    };
    head.checked_add(payload)
}

/// A server of the Cluster as its product configures it, from 1 to
/// `u32::MAX`: the number in a frame's header. The core's own id is
/// another number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerId(NonZeroU32);

impl ServerId {
    /// The server `id`, or `None` for 0.
    #[must_use]
    pub const fn new(id: u32) -> Option<Self> {
        match NonZeroU32::new(id) {
            Some(id) => Some(Self(id)),
            None => None,
        }
    }

    /// The server `id` as the wire carries it, or `None` outside the range.
    fn from_wire(id: u64) -> Option<Self> {
        u32::try_from(id).ok().and_then(Self::new)
    }

    /// Its number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// The 16 bytes with which a server finds the client's request that an
/// answer belongs to. Their meaning is the sender's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Token(pub [u8; 16]);

const fn out_of_range(field: &'static str) -> CodecError {
    CodecError::ValueOutOfRange { field }
}

/// A term or an index: `u64::MAX` is neither.
fn bounded(field: &'static str, value: u64) -> Result<u64, CodecError> {
    if value == u64::MAX {
        Err(out_of_range(field))
    } else {
        Ok(value)
    }
}

/// A term or an index that is not 0 either.
fn positive(field: &'static str, value: u64) -> Result<u64, CodecError> {
    nonzero(field, bounded(field, value)?)
}

fn nonzero(field: &'static str, value: u64) -> Result<u64, CodecError> {
    if value == 0 {
        Err(out_of_range(field))
    } else {
        Ok(value)
    }
}

fn nonzero32(field: &'static str, value: u32) -> Result<u32, CodecError> {
    if value == 0 {
        Err(out_of_range(field))
    } else {
        Ok(value)
    }
}

/// A field that its message's code rules out.
fn unused(field: &'static str, value: u64) -> Result<(), CodecError> {
    if value == 0 {
        Ok(())
    } else {
        Err(out_of_range(field))
    }
}

/// The reply size of a session table: 1 byte to 1 MiB.
fn response_bytes(field: &'static str, value: u32) -> Result<u32, CodecError> {
    match usize::try_from(value) {
        Ok(1..=MAX_TAIL) => Ok(value),
        _ => Err(out_of_range(field)),
    }
}

/// The last entry of a log: index 0 has term 0, no other index has, and no
/// entry is of a later term than its message.
fn log_position(
    field: &'static str,
    term: u64,
    index: u64,
    index_term: u64,
) -> Result<(), CodecError> {
    if (index == 0) != (index_term == 0) || index_term > term {
        Err(out_of_range(field))
    } else {
        Ok(())
    }
}

/// The `granted` field.
mod granted {
    use super::{Block, CodecError, Encoder};

    pub(super) fn read(block: &Block<'_>, at: usize) -> Result<bool, CodecError> {
        block.bool("granted", at)
    }

    pub(super) fn write(
        encoder: &mut Encoder<'_>,
        at: usize,
        value: &bool,
    ) -> Result<(), CodecError> {
        encoder.bool(at, *value)
    }
}

/// The `token` field. Its two halves go as little endian integers of its
/// own bytes, so the bytes keep their order.
mod token {
    use super::{Block, CodecError, Encoder, Token};

    pub(super) fn read(block: &Block<'_>, at: usize) -> Result<Token, CodecError> {
        let low = block.u64(at)?;
        let high = block.u64(at.saturating_add(8))?;
        Ok(Token(
            (u128::from(low) | (u128::from(high) << 64)).to_le_bytes(),
        ))
    }

    pub(super) fn write(
        encoder: &mut Encoder<'_>,
        at: usize,
        value: &Token,
    ) -> Result<(), CodecError> {
        let (low, high) = value.0.split_at(8);
        for (at, half) in [(at, low), (at.saturating_add(8), high)] {
            let half = half.try_into().map_err(|_| CodecError::Truncated {
                needed: 8,
                available: half.len(),
            })?;
            encoder.u64(at, u64::from_le_bytes(half))?;
        }
        Ok(())
    }
}

/// Asks for a vote before the sender campaigns, template 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = PRE_VOTE, check = Self::check)]
pub struct PreVote {
    /// The term the sender would campaign in.
    #[field(offset = 0, check = positive)]
    pub term: u64,
    /// The sender's last index.
    #[field(offset = 8, check = bounded)]
    pub last_index: u64,
    /// Its term.
    #[field(offset = 16, check = bounded)]
    pub last_term: u64,
    /// The sender's round, which the replies repeat.
    #[field(offset = 24)]
    pub round: u64,
}

impl PreVote {
    fn check(&self) -> Result<(), CodecError> {
        log_position("last_term", self.term, self.last_index, self.last_term)
    }
}

/// Answers a [`PreVote`], template 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = PRE_VOTE_REPLY, check = Self::check)]
pub struct PreVoteReply {
    /// The term asked for when granted, else the voter's own.
    #[field(offset = 0, check = bounded)]
    pub term: u64,
    /// The round of the request.
    #[field(offset = 8)]
    pub round: u64,
    /// Whether the vote would be given.
    #[field(offset = 16, width = 1, with = granted)]
    pub granted: bool,
}

impl PreVoteReply {
    fn check(&self) -> Result<(), CodecError> {
        if self.granted {
            nonzero("term", self.term)?;
        }
        Ok(())
    }
}

/// Asks for a vote, template 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = VOTE, check = Self::check)]
pub struct Vote {
    /// The candidate's term.
    #[field(offset = 0, check = positive)]
    pub term: u64,
    /// Its last index.
    #[field(offset = 8, check = bounded)]
    pub last_index: u64,
    /// The term of that index.
    #[field(offset = 16, check = bounded)]
    pub last_term: u64,
}

impl Vote {
    fn check(&self) -> Result<(), CodecError> {
        log_position("last_term", self.term, self.last_index, self.last_term)
    }
}

/// Answers a [`Vote`], template 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = VOTE_REPLY)]
pub struct VoteReply {
    /// The voter's term.
    #[field(offset = 0, check = bounded)]
    pub term: u64,
    /// Whether the vote is given.
    #[field(offset = 8, width = 1, with = granted)]
    pub granted: bool,
}

/// The fixed fields of an [`Append`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendHead {
    /// The leader's term.
    pub term: u64,
    /// The index before the first entry.
    pub prev_index: u64,
    /// Its term.
    pub prev_term: u64,
    /// The leader's commit index.
    pub commit: u64,
    /// The leader's pipeline epoch for this follower, which the reply
    /// repeats.
    pub epoch: u64,
}

impl AppendHead {
    fn check(&self) -> Result<(), CodecError> {
        positive("term", self.term)?;
        bounded("prev_index", self.prev_index)?;
        bounded("prev_term", self.prev_term)?;
        bounded("commit", self.commit)?;
        log_position("prev_term", self.term, self.prev_index, self.prev_term)
    }

    /// The rules of the entries' terms and of their implicit indexes.
    fn check_entries(
        &self,
        count: usize,
        terms: impl Iterator<Item = u64>,
    ) -> Result<(), CodecError> {
        u64::try_from(count)
            .ok()
            .and_then(|count| self.prev_index.checked_add(count))
            .filter(|last| *last < u64::MAX)
            .ok_or(out_of_range("prev_index"))?;
        let mut least = self.prev_term;
        for term in terms {
            if term == 0 || term < least || term > self.term {
                return Err(out_of_range("term"));
            }
            least = term;
        }
        Ok(())
    }
}

/// One entry of an [`Append`]. Its index is implicit: the first one is
/// `prev_index + 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendEntry<'a> {
    /// The entry's term.
    pub term: u64,
    /// Its event time.
    pub event_time: u64,
    /// Its payload, which this codec does not look into. The core's own
    /// empty entry has none.
    pub payload: &'a [u8],
}

/// The entries of a decoded [`Append`], in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendEntries<'a> {
    headers: Group<'a>,
    payloads: &'a [u8],
}

impl<'a> AppendEntries<'a> {
    /// The number of entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.headers.count()
    }

    /// Whether the append is a heartbeat.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The payloads of all entries, one after the other.
    #[must_use]
    pub const fn payloads(&self) -> &'a [u8] {
        self.payloads
    }

    /// The entries in order.
    pub fn iter(&self) -> impl Iterator<Item = AppendEntry<'a>> + 'a {
        let mut rest = self.payloads;
        self.headers.iter().map_while(move |header| {
            let length = usize::try_from(header.u32(16).ok()?).ok()?;
            let (payload, after) = rest.split_at_checked(length)?;
            rest = after;
            Some(AppendEntry {
                term: header.u64(0).ok()?,
                event_time: header.u64(8).ok()?,
                payload,
            })
        })
    }
}

/// Entries for a follower, or a heartbeat when it has none, template 5.
/// [`encode_append`] encodes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Append<'a> {
    /// The fixed fields.
    pub head: AppendHead,
    /// The entries.
    pub entries: AppendEntries<'a>,
}

/// The length of one payload, or the error that names it.
fn payload_length(length: usize) -> Result<u32, CodecError> {
    u32::try_from(length)
        .ok()
        .filter(|_| length <= MAX_ENTRY_PAYLOAD)
        .ok_or(out_of_range("payload_length"))
}

impl<'a> Append<'a> {
    fn decode(block: Block<'a>, mut decoder: Decoder<'a>) -> Result<Self, CodecError> {
        let headers = decoder.group("entries", ENTRY_LENGTH as u16, MAX_ENTRIES)?;
        let payloads = decoder.tail("payloads", 0, MAX_TAIL)?;
        // Every length and their sum, before any value.
        let mut sum = 0usize;
        for header in headers.iter() {
            let length = usize::try_from(header.u32(16)?).unwrap_or(usize::MAX);
            payload_length(length)?;
            sum = sum
                .checked_add(length)
                .ok_or(out_of_range("payload_length"))?;
        }
        if sum != payloads.len() {
            return Err(out_of_range("payload_length"));
        }
        let head = AppendHead {
            term: block.u64(0)?,
            prev_index: block.u64(8)?,
            prev_term: block.u64(16)?,
            commit: block.u64(24)?,
            epoch: block.u64(32)?,
        };
        head.check()?;
        for header in headers.iter() {
            unused("reserved", header.u32(20)?.into())?;
        }
        let entries = AppendEntries { headers, payloads };
        head.check_entries(entries.len(), entries.iter().map(|entry| entry.term))?;
        Ok(Self { head, entries })
    }
}

/// Encodes an [`Append`] of `head` and `entries` into `out`; returns the
/// message's length. The entries are read once, and nothing is copied from
/// a payload before every rule and the room in `out` have been checked.
///
/// # Errors
///
/// [`CodecError::CountOverLimit`] above [`MAX_ENTRIES`] entries, where the
/// count is the first one over the limit; [`CodecError::ValueOutOfRange`]
/// for a value that the schema refuses; [`CodecError::LengthOutOfRange`]
/// for payloads above [`MAX_TAIL`] in all; and [`CodecError::Truncated`]
/// for a short `out`.
pub fn encode_append<'e>(
    head: &AppendHead,
    entries: impl IntoIterator<Item = AppendEntry<'e>>,
    out: &mut [u8],
) -> Result<usize, CodecError> {
    let mut encoder = Encoder::new(out, &APPEND)?;
    head.check()?;
    let mut headers = [[0u8; ENTRY_LENGTH]; MAX_ENTRIES];
    let mut terms = [0u64; MAX_ENTRIES];
    let mut payloads: [&[u8]; MAX_ENTRIES] = [&[]; MAX_ENTRIES];
    let mut count = 0usize;
    for entry in entries {
        let over = CodecError::CountOverLimit {
            group: "entries",
            count: count.saturating_add(1),
            max: MAX_ENTRIES,
        };
        let header = headers.get_mut(count).ok_or(over)?;
        let fields = u128::from(entry.term) | (u128::from(entry.event_time) << 64);
        // The last four bytes are `reserved` and stay zero.
        let length = payload_length(entry.payload.len())?;
        for (to, from) in header
            .iter_mut()
            .zip(fields.to_le_bytes().into_iter().chain(length.to_le_bytes()))
        {
            *to = from;
        }
        *terms.get_mut(count).ok_or(over)? = entry.term;
        *payloads.get_mut(count).ok_or(over)? = entry.payload;
        count = count.saturating_add(1);
    }
    head.check_entries(count, terms.into_iter().take(count))?;
    encoder.u64(0, head.term)?;
    encoder.u64(8, head.prev_index)?;
    encoder.u64(16, head.prev_term)?;
    encoder.u64(24, head.commit)?;
    encoder.u64(32, head.epoch)?;
    let headers = headers.get(..count).unwrap_or_default();
    encoder.group(
        "entries",
        ENTRY_LENGTH as u16,
        MAX_ENTRIES,
        headers.iter().map(|header| &header[..]),
    )?;
    encoder.tail(
        "payloads",
        0,
        MAX_TAIL,
        payloads.get(..count).unwrap_or_default(),
    )
}

/// Answers an [`Append`], template 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = APPEND_REPLY)]
pub struct AppendReply {
    /// The follower's term.
    #[field(offset = 0, check = bounded)]
    pub term: u64,
    /// The epoch of the append it answers.
    #[field(offset = 8)]
    pub epoch: u64,
    /// Whether the log matched. The wire's `index` is the last matching
    /// index, or the previous index of the append that was rejected.
    #[field(with = append_outcome, spans = [(16, 1), (17, 8), (25, 8)])]
    pub outcome: AppendOutcome,
}

mod append_outcome {
    use super::{AppendOutcome, AppendReply, Block, CodecError, Encoder, bounded, unused};

    pub(super) fn read(block: &Block<'_>) -> Result<AppendOutcome, CodecError> {
        let code = block.u8(16)?;
        let (index, hint) = (block.u64(17)?, block.u64(25)?);
        match code {
            1 => {
                unused("hint", hint)?;
                Ok(AppendOutcome::Accepted {
                    index: bounded("index", index)?,
                })
            }
            2 => Ok(AppendOutcome::Rejected {
                probe: bounded("index", index)?,
                hint: bounded("hint", hint)?,
            }),
            _ => Err(CodecError::InvalidEnum {
                field: "outcome",
                value: code.into(),
            }),
        }
    }

    pub(super) fn write(
        encoder: &mut Encoder<'_>,
        message: &AppendReply,
    ) -> Result<(), CodecError> {
        let (code, index, hint) = match message.outcome {
            AppendOutcome::Accepted { index } => (1, index, 0),
            AppendOutcome::Rejected { probe, hint } => (2, probe, hint),
        };
        encoder.u8(16, code)?;
        encoder.u64(17, bounded("index", index)?)?;
        encoder.u64(25, bounded("hint", hint)?)
    }
}

/// A client's registration, forwarded to the leader, template 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = FORWARD_REGISTER)]
pub struct ForwardRegister {
    /// The client.
    #[field(offset = 0, check = nonzero)]
    pub client: u64,
    /// The sender's token for the answer.
    #[field(offset = 8, width = 16, with = token)]
    pub token: Token,
}

/// A client's request, forwarded to the leader, template 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = FORWARD_REQUEST, check = Self::check)]
pub struct ForwardRequest<'a> {
    /// The client.
    #[field(offset = 0, check = nonzero)]
    pub client: u64,
    /// The sender's token for the answer.
    #[field(offset = 8, width = 16, with = token)]
    pub token: Token,
    /// The epoch of the client's session.
    #[field(offset = 24, check = nonzero)]
    pub epoch: u64,
    /// The request's sequence.
    #[field(offset = 32)]
    pub sequence: u64,
    /// The client's lowest sequence without an answer, at most
    /// `sequence + 1`.
    #[field(offset = 40)]
    pub lowest_unanswered: u64,
    /// The command, for the service.
    #[field(var, min = 0, max = MAX_COMMAND)]
    pub command: &'a [u8],
}

impl ForwardRequest<'_> {
    fn check(&self) -> Result<(), CodecError> {
        // At the end of the range every value is legal.
        if self.lowest_unanswered > self.sequence.saturating_add(1) {
            Err(out_of_range("lowest_unanswered"))
        } else {
            Ok(())
        }
    }
}

/// A registration that applied, template 9.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = RELAY_REGISTERED)]
pub struct RelayRegistered {
    /// The client.
    #[field(offset = 0, check = nonzero)]
    pub client: u64,
    /// The token of the request.
    #[field(offset = 8, width = 16, with = token)]
    pub token: Token,
    /// The generation of the server that answers.
    #[field(offset = 24)]
    pub generation: u64,
    /// The session's epoch.
    #[field(offset = 32, check = nonzero)]
    pub epoch: u64,
    /// How long a session lives without a request.
    #[field(offset = 40, check = nonzero)]
    pub ttl: u64,
    /// The sessions the table holds.
    #[field(offset = 48, check = nonzero32)]
    pub sessions: u32,
    /// The replies kept for each session.
    #[field(offset = 52, check = nonzero32)]
    pub window: u32,
    /// The longest reply, at most [`MAX_TAIL`].
    #[field(offset = 56, check = response_bytes)]
    pub response_bytes: u32,
}

/// Why a registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RegisterRefusal {
    /// Every session slot is live.
    SessionsFull = 1,
    /// The registration came out of log order.
    OutOfOrder = 2,
    /// Its entry is past a coordinated stop.
    PastStop = 3,
    /// Unknown: the entry may be in the log and may still apply.
    Unknown = 4,
}

mod register_refusal {
    use super::{Block, CodecError, Encoder, RegisterRefusal};

    pub(super) fn read(block: &Block<'_>, at: usize) -> Result<RegisterRefusal, CodecError> {
        match block.u8(at)? {
            1 => Ok(RegisterRefusal::SessionsFull),
            2 => Ok(RegisterRefusal::OutOfOrder),
            3 => Ok(RegisterRefusal::PastStop),
            4 => Ok(RegisterRefusal::Unknown),
            value => Err(CodecError::InvalidEnum {
                field: "reason",
                value: value.into(),
            }),
        }
    }

    pub(super) fn write(
        encoder: &mut Encoder<'_>,
        at: usize,
        value: &RegisterRefusal,
    ) -> Result<(), CodecError> {
        encoder.u8(at, *value as u8)
    }
}

/// A registration that was refused, template 10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = RELAY_REGISTER_REFUSED)]
pub struct RelayRegisterRefused {
    /// The client.
    #[field(offset = 0, check = nonzero)]
    pub client: u64,
    /// The token of the request.
    #[field(offset = 8, width = 16, with = token)]
    pub token: Token,
    /// The generation of the server that answers.
    #[field(offset = 24)]
    pub generation: u64,
    /// Why.
    #[field(offset = 32, width = 1, with = register_refusal)]
    pub reason: RegisterRefusal,
}

/// What became of a request whose entry applied, or may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerCode {
    /// It applied. The reply follows.
    Applied,
    /// It applied before. The kept reply follows.
    AppliedBefore,
    /// It is a duplicate whose reply is gone.
    ReplyGone,
    /// It applied, and the reply did not fit.
    ReplyTooLarge,
    /// The session expired.
    SessionExpired,
    /// The session's window is full.
    WindowFull,
    /// Another command has this identity.
    OtherCommand,
    /// It came out of order.
    OutOfOrder {
        /// The sequence that was expected.
        expected: u64,
    },
    /// The active version does not run it. The request stays open.
    VersionInactive {
        /// The active version of the service.
        active_service: NonZeroU32,
        /// The active version of the schema.
        active_schema: NonZeroU16,
    },
    /// Its entry is past a coordinated stop. The request stays open.
    PastStop,
    /// Unknown.
    Unknown,
}

impl AnswerCode {
    /// Whether a reply, possibly empty, belongs to it.
    #[must_use]
    pub const fn has_reply(self) -> bool {
        matches!(self, Self::Applied | Self::AppliedBefore)
    }
}

/// The active versions, both nonzero.
fn active_versions(service: u32, schema: u16) -> Result<(NonZeroU32, NonZeroU16), CodecError> {
    Ok((
        NonZeroU32::new(service).ok_or(out_of_range("active_service"))?,
        NonZeroU16::new(schema).ok_or(out_of_range("active_schema"))?,
    ))
}

mod answer_code {
    use super::{AnswerCode, Block, CodecError, Encoder, RelayAnswer, active_versions, unused};

    pub(super) fn read(block: &Block<'_>) -> Result<AnswerCode, CodecError> {
        let code = block.u8(48)?;
        let expected = block.u64(49)?;
        let (service, schema) = (block.u32(57)?, block.u16(61)?);
        let answer = match code {
            1 => AnswerCode::Applied,
            2 => AnswerCode::AppliedBefore,
            3 => AnswerCode::ReplyGone,
            4 => AnswerCode::ReplyTooLarge,
            5 => AnswerCode::SessionExpired,
            6 => AnswerCode::WindowFull,
            7 => AnswerCode::OtherCommand,
            8 => AnswerCode::OutOfOrder { expected },
            9 => {
                let (active_service, active_schema) = active_versions(service, schema)?;
                AnswerCode::VersionInactive {
                    active_service,
                    active_schema,
                }
            }
            10 => AnswerCode::PastStop,
            11 => AnswerCode::Unknown,
            _ => {
                return Err(CodecError::InvalidEnum {
                    field: "code",
                    value: code.into(),
                });
            }
        };
        if !matches!(answer, AnswerCode::OutOfOrder { .. }) {
            unused("expected", expected)?;
        }
        if !matches!(answer, AnswerCode::VersionInactive { .. }) {
            unused("active_service", service.into())?;
            unused("active_schema", schema.into())?;
        }
        Ok(answer)
    }

    pub(super) fn write(
        encoder: &mut Encoder<'_>,
        message: &RelayAnswer<'_>,
    ) -> Result<(), CodecError> {
        let code = match message.code {
            AnswerCode::Applied => 1,
            AnswerCode::AppliedBefore => 2,
            AnswerCode::ReplyGone => 3,
            AnswerCode::ReplyTooLarge => 4,
            AnswerCode::SessionExpired => 5,
            AnswerCode::WindowFull => 6,
            AnswerCode::OtherCommand => 7,
            AnswerCode::OutOfOrder { expected } => {
                encoder.u64(49, expected)?;
                8
            }
            AnswerCode::VersionInactive {
                active_service,
                active_schema,
            } => {
                encoder.u32(57, active_service.get())?;
                encoder.u16(61, active_schema.get())?;
                9
            }
            AnswerCode::PastStop => 10,
            AnswerCode::Unknown => 11,
        };
        encoder.u8(48, code)
    }
}

/// The answer to a request, template 11.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = RELAY_ANSWER, check = Self::check)]
pub struct RelayAnswer<'a> {
    /// The client.
    #[field(offset = 0, check = nonzero)]
    pub client: u64,
    /// The token of the request.
    #[field(offset = 8, width = 16, with = token)]
    pub token: Token,
    /// The generation of the server that answers.
    #[field(offset = 24)]
    pub generation: u64,
    /// The epoch of the client's session.
    #[field(offset = 32, check = nonzero)]
    pub epoch: u64,
    /// The request's sequence.
    #[field(offset = 40)]
    pub sequence: u64,
    /// What became of the request.
    #[field(with = answer_code, spans = [(48, 1), (49, 8), (57, 4), (61, 2)])]
    pub code: AnswerCode,
    /// The service's reply, empty unless the code has one.
    #[field(tail, min = 0, max = MAX_TAIL)]
    pub reply: &'a [u8],
}

impl RelayAnswer<'_> {
    fn check(&self) -> Result<(), CodecError> {
        if self.reply.is_empty() || self.code.has_reply() {
            Ok(())
        } else {
            Err(CodecError::LengthOutOfRange {
                field: "reply",
                length: self.reply.len(),
                min: 0,
                max: 0,
            })
        }
    }
}

/// Why a server appended nothing for a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotProposed {
    /// It does not lead.
    NotLeader {
        /// The leader it knows of.
        leader: Option<ServerId>,
    },
    /// It has no room now.
    Backpressure,
    /// The active version does not run the command.
    VersionInactive {
        /// The service version that the command needs, or 0 for a command
        /// that the active version does not know.
        required_service: u32,
        /// The active version of the service.
        active_service: NonZeroU32,
        /// The active version of the schema.
        active_schema: NonZeroU16,
    },
    /// The cluster is stopping.
    Stopping,
    /// The log's session bounds have not applied yet.
    BoundsPending,
}

mod not_proposed {
    use super::{
        Block, CodecError, Encoder, NotProposed, RelayNotProposed, ServerId, active_versions,
        out_of_range, unused,
    };

    pub(super) fn read(block: &Block<'_>) -> Result<NotProposed, CodecError> {
        let code = block.u8(32)?;
        let leader = block.u64(33)?;
        let (required_service, service) = (block.u32(41)?, block.u32(45)?);
        let schema = block.u16(49)?;
        let reason = match code {
            1 => NotProposed::NotLeader {
                leader: match leader {
                    0 => None,
                    id => Some(ServerId::from_wire(id).ok_or(out_of_range("leader"))?),
                },
            },
            2 => NotProposed::Backpressure,
            3 => {
                let (active_service, active_schema) = active_versions(service, schema)?;
                NotProposed::VersionInactive {
                    required_service,
                    active_service,
                    active_schema,
                }
            }
            4 => NotProposed::Stopping,
            5 => NotProposed::BoundsPending,
            _ => {
                return Err(CodecError::InvalidEnum {
                    field: "reason",
                    value: code.into(),
                });
            }
        };
        if !matches!(reason, NotProposed::NotLeader { .. }) {
            unused("leader", leader)?;
        }
        if !matches!(reason, NotProposed::VersionInactive { .. }) {
            unused("required_service", required_service.into())?;
            unused("active_service", service.into())?;
            unused("active_schema", schema.into())?;
        }
        Ok(reason)
    }

    pub(super) fn write(
        encoder: &mut Encoder<'_>,
        message: &RelayNotProposed,
    ) -> Result<(), CodecError> {
        let code = match message.reason {
            NotProposed::NotLeader { leader } => {
                encoder.u64(33, leader.map_or(0, |leader| leader.get().into()))?;
                1
            }
            NotProposed::Backpressure => 2,
            NotProposed::VersionInactive {
                required_service,
                active_service,
                active_schema,
            } => {
                encoder.u32(41, required_service)?;
                encoder.u32(45, active_service.get())?;
                encoder.u16(49, active_schema.get())?;
                3
            }
            NotProposed::Stopping => 4,
            NotProposed::BoundsPending => 5,
        };
        encoder.u8(32, code)
    }
}

/// Nothing was appended for a client, template 12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = RELAY_NOT_PROPOSED)]
pub struct RelayNotProposed {
    /// The client.
    #[field(offset = 0, check = nonzero)]
    pub client: u64,
    /// The token of the request.
    #[field(offset = 8, width = 16, with = token)]
    pub token: Token,
    /// The generation of the server that answers.
    #[field(offset = 24)]
    pub generation: u64,
    /// Why.
    #[field(with = not_proposed, spans = [(32, 1), (33, 8), (41, 4), (45, 4), (49, 2)])]
    pub reason: NotProposed,
}

/// A part of a snapshot's stream, template 13.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = SNAPSHOT_PART, check = Self::check)]
pub struct SnapshotPart<'a> {
    /// The transfer's number in this leadership.
    #[field(offset = 0, check = nonzero)]
    pub transfer: u64,
    /// The leader's term.
    #[field(offset = 8, check = positive)]
    pub term: u64,
    /// The last index the snapshot holds.
    #[field(offset = 16, check = positive)]
    pub base_index: u64,
    /// Its term.
    #[field(offset = 24, check = positive)]
    pub base_term: u64,
    /// The length of the whole stream.
    #[field(offset = 32, check = nonzero)]
    pub total: u64,
    /// Where this part starts in the stream.
    #[field(offset = 40)]
    pub offset: u64,
    /// The CRC-32C of the whole stream, which the receiver checks.
    #[field(offset = 48)]
    pub digest: u32,
    /// The CRC-32C of this part, which the receiver checks.
    #[field(offset = 52)]
    pub part_crc: u32,
    /// The part, at least one byte.
    #[field(tail, min = 1, max = MAX_TAIL)]
    pub bytes: &'a [u8],
}

impl SnapshotPart<'_> {
    fn check(&self) -> Result<(), CodecError> {
        if self.base_term > self.term {
            return Err(out_of_range("base_term"));
        }
        u64::try_from(self.bytes.len())
            .ok()
            .and_then(|length| self.offset.checked_add(length))
            .filter(|end| *end <= self.total)
            .map(|_| ())
            .ok_or(out_of_range("offset"))
    }
}

/// Why a receiver refused a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferRefusal {
    /// The snapshot is above the receiver's limit.
    AboveLimit,
    /// The metadata or the digest does not match.
    Mismatch,
    /// The base is committed at the receiver.
    NotNeeded,
    /// The receiver or its service cannot read a section.
    Unreadable,
    /// The receiver's storage failed.
    Storage,
    /// The receiver has no such transfer.
    NoTransfer {
        /// The offset of the part it answers, not 0.
        offset: u64,
    },
    /// Out of time.
    TimedOut,
    /// Another snapshot is sealed here and waits for its install.
    Busy,
}

/// A receiver's state in a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferState {
    /// It receives.
    Receiving {
        /// The bytes it has.
        next_offset: u64,
    },
    /// It has every byte, and the digest matches. This acknowledges
    /// nothing of the log.
    Complete {
        /// The bytes it has. The sender compares them with the total.
        next_offset: u64,
    },
    /// It refused the transfer.
    Refused(TransferRefusal),
}

mod transfer_state {
    use super::{
        Block, CodecError, Encoder, SnapshotStatus, TransferRefusal, TransferState, nonzero, unused,
    };

    pub(super) fn read(block: &Block<'_>) -> Result<TransferState, CodecError> {
        let next_offset = block.u64(32)?;
        let (state, reason) = (block.u8(40)?, block.u8(41)?);
        match state {
            1 | 2 => {
                unused("reason", reason.into())?;
                Ok(if state == 1 {
                    TransferState::Receiving { next_offset }
                } else {
                    TransferState::Complete { next_offset }
                })
            }
            3 => {
                let refusal = match reason {
                    1 => TransferRefusal::AboveLimit,
                    2 => TransferRefusal::Mismatch,
                    3 => TransferRefusal::NotNeeded,
                    4 => TransferRefusal::Unreadable,
                    5 => TransferRefusal::Storage,
                    6 => TransferRefusal::NoTransfer {
                        offset: nonzero("next_offset", next_offset)?,
                    },
                    7 => TransferRefusal::TimedOut,
                    8 => TransferRefusal::Busy,
                    _ => {
                        return Err(CodecError::InvalidEnum {
                            field: "reason",
                            value: reason.into(),
                        });
                    }
                };
                if !matches!(refusal, TransferRefusal::NoTransfer { .. }) {
                    unused("next_offset", next_offset)?;
                }
                Ok(TransferState::Refused(refusal))
            }
            _ => Err(CodecError::InvalidEnum {
                field: "state",
                value: state.into(),
            }),
        }
    }

    pub(super) fn write(
        encoder: &mut Encoder<'_>,
        message: &SnapshotStatus,
    ) -> Result<(), CodecError> {
        let (state, reason, next_offset) = match message.state {
            TransferState::Receiving { next_offset } => (1, 0, next_offset),
            TransferState::Complete { next_offset } => (2, 0, next_offset),
            TransferState::Refused(refusal) => match refusal {
                TransferRefusal::AboveLimit => (3, 1, 0),
                TransferRefusal::Mismatch => (3, 2, 0),
                TransferRefusal::NotNeeded => (3, 3, 0),
                TransferRefusal::Unreadable => (3, 4, 0),
                TransferRefusal::Storage => (3, 5, 0),
                TransferRefusal::NoTransfer { offset } => (3, 6, nonzero("next_offset", offset)?),
                TransferRefusal::TimedOut => (3, 7, 0),
                TransferRefusal::Busy => (3, 8, 0),
            },
        };
        encoder.u64(32, next_offset)?;
        encoder.u8(40, state)?;
        encoder.u8(41, reason)
    }
}

/// A receiver's answer to a [`SnapshotPart`], template 14.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Message)]
#[message(template = SNAPSHOT_STATUS)]
pub struct SnapshotStatus {
    /// The transfer's number.
    #[field(offset = 0)]
    pub transfer: u64,
    /// The term of the transfer.
    #[field(offset = 8, check = bounded)]
    pub term: u64,
    /// The last index the snapshot holds.
    #[field(offset = 16, check = bounded)]
    pub base_index: u64,
    /// Its term.
    #[field(offset = 24, check = bounded)]
    pub base_term: u64,
    /// The receiver's state.
    #[field(with = transfer_state, spans = [(32, 8), (40, 1), (41, 1)])]
    pub state: TransferState,
}

/// A message of schema 7, valid whole. It borrows the bytes it was decoded
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerMessage<'a> {
    /// Template 1.
    PreVote(PreVote),
    /// Template 2.
    PreVoteReply(PreVoteReply),
    /// Template 3.
    Vote(Vote),
    /// Template 4.
    VoteReply(VoteReply),
    /// Template 5.
    Append(Append<'a>),
    /// Template 6.
    AppendReply(AppendReply),
    /// Template 7.
    ForwardRegister(ForwardRegister),
    /// Template 8.
    ForwardRequest(ForwardRequest<'a>),
    /// Template 9.
    RelayRegistered(RelayRegistered),
    /// Template 10.
    RelayRegisterRefused(RelayRegisterRefused),
    /// Template 11.
    RelayAnswer(RelayAnswer<'a>),
    /// Template 12.
    RelayNotProposed(RelayNotProposed),
    /// Template 13.
    SnapshotPart(SnapshotPart<'a>),
    /// Template 14.
    SnapshotStatus(SnapshotStatus),
}

impl<'a> PeerMessage<'a> {
    /// Encodes into `out`; returns the message's length.
    ///
    /// # Errors
    ///
    /// [`CodecError::Truncated`] for a short `out`, and the error of a
    /// value or a length that the schema refuses.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, CodecError> {
        match self {
            Self::PreVote(message) => message.encode(out),
            Self::PreVoteReply(message) => message.encode(out),
            Self::Vote(message) => message.encode(out),
            Self::VoteReply(message) => message.encode(out),
            Self::Append(message) => encode_append(&message.head, message.entries.iter(), out),
            Self::AppendReply(message) => message.encode(out),
            Self::ForwardRegister(message) => message.encode(out),
            Self::ForwardRequest(message) => message.encode(out),
            Self::RelayRegistered(message) => message.encode(out),
            Self::RelayRegisterRefused(message) => message.encode(out),
            Self::RelayAnswer(message) => message.encode(out),
            Self::RelayNotProposed(message) => message.encode(out),
            Self::SnapshotPart(message) => message.encode(out),
            Self::SnapshotStatus(message) => message.encode(out),
        }
    }

    /// Decodes exactly one message of a version this build reads.
    ///
    /// # Errors
    ///
    /// The [`CodecError`] of the first check that fails, in the order of
    /// the note's section 5: the schema and version, the template, the
    /// message's length, the block's length, the group, the lengths, the
    /// values.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let envelope = karyos_codec::Envelope::read(bytes)?;
        let unsupported = CodecError::UnsupportedSchema {
            schema: envelope.schema_id,
            template: envelope.template_id,
            version: envelope.version,
        };
        if envelope.schema_id != SCHEMA_ID || !VERSIONS_READ.contains(&envelope.version) {
            return Err(unsupported);
        }
        let template = match envelope.template_id {
            1 => &PRE_VOTE,
            2 => &PRE_VOTE_REPLY,
            3 => &VOTE,
            4 => &VOTE_REPLY,
            5 => &APPEND,
            6 => &APPEND_REPLY,
            7 => &FORWARD_REGISTER,
            8 => &FORWARD_REQUEST,
            9 => &RELAY_REGISTERED,
            10 => &RELAY_REGISTER_REFUSED,
            11 => &RELAY_ANSWER,
            12 => &RELAY_NOT_PROPOSED,
            13 => &SNAPSHOT_PART,
            14 => &SNAPSHOT_STATUS,
            _ => return Err(unsupported),
        };
        // This schema checks the message's length before the block's, which
        // `Decoder::new` does the other way round.
        if usize::try_from(envelope.message_length) != Ok(bytes.len())
            || envelope.message_length > template.max_length
        {
            return Err(CodecError::MessageLength {
                declared: envelope.message_length,
                actual: bytes.len(),
            });
        }
        let (block, decoder) = Decoder::new(bytes, template)?;
        Ok(match envelope.template_id {
            1 => Self::PreVote(PreVote::decode(block, decoder)?),
            2 => Self::PreVoteReply(PreVoteReply::decode(block, decoder)?),
            3 => Self::Vote(Vote::decode(block, decoder)?),
            4 => Self::VoteReply(VoteReply::decode(block, decoder)?),
            5 => Self::Append(Append::decode(block, decoder)?),
            6 => Self::AppendReply(AppendReply::decode(block, decoder)?),
            7 => Self::ForwardRegister(ForwardRegister::decode(block, decoder)?),
            8 => Self::ForwardRequest(ForwardRequest::decode(block, decoder)?),
            9 => Self::RelayRegistered(RelayRegistered::decode(block, decoder)?),
            10 => Self::RelayRegisterRefused(RelayRegisterRefused::decode(block, decoder)?),
            11 => Self::RelayAnswer(RelayAnswer::decode(block, decoder)?),
            12 => Self::RelayNotProposed(RelayNotProposed::decode(block, decoder)?),
            13 => Self::SnapshotPart(SnapshotPart::decode(block, decoder)?),
            _ => Self::SnapshotStatus(SnapshotStatus::decode(block, decoder)?),
        })
    }
}

/// Why a frame was refused. Each one is to be dropped and counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// Shorter than the header, or longer than [`LARGEST_FRAME`].
    #[error("a frame of {length} bytes")]
    Length {
        /// Its length.
        length: usize,
    },
    /// Another magic or header version, or a reserved field that is not 0.
    #[error("not a peer frame of version 1")]
    Header,
    /// Of another cluster.
    #[error("a frame of another cluster, {received:?}, from server {}", seen.get())]
    Identity {
        /// The identity in the frame.
        received: ClusterId,
        /// The server that the transport saw, which is the one to report.
        seen: ServerId,
        /// The server that the frame claims.
        claimed: u64,
    },
    /// It claims another server than the transport saw, or no server.
    #[error("a frame from server {} claims to be from {claimed}", seen.get())]
    Sender {
        /// The server that the transport saw.
        seen: ServerId,
        /// The server that the frame claims.
        claimed: u64,
    },
    /// Its message is refused.
    #[error(transparent)]
    Message(#[from] CodecError),
}

/// Encodes the frame of `message`, from `server` of `cluster`, into `out`;
/// returns the frame's length.
///
/// # Errors
///
/// As [`PeerMessage::encode`]. `out` then holds no frame.
pub fn encode_frame(
    cluster: ClusterId,
    server: ServerId,
    message: &PeerMessage<'_>,
    out: &mut [u8],
) -> Result<usize, CodecError> {
    frame(cluster, server, out, |out| message.encode(out))
}

/// Encodes the frame of an [`Append`], as [`encode_append`] and
/// [`encode_frame`] do.
///
/// # Errors
///
/// As [`encode_append`]. `out` then holds no frame.
pub fn encode_append_frame<'e>(
    cluster: ClusterId,
    server: ServerId,
    head: &AppendHead,
    entries: impl IntoIterator<Item = AppendEntry<'e>>,
    out: &mut [u8],
) -> Result<usize, CodecError> {
    frame(cluster, server, out, |out| {
        encode_append(head, entries, out)
    })
}

/// The header, then what `message` writes after it.
fn frame(
    cluster: ClusterId,
    server: ServerId,
    out: &mut [u8],
    message: impl FnOnce(&mut [u8]) -> Result<usize, CodecError>,
) -> Result<usize, CodecError> {
    let available = out.len();
    let short = CodecError::Truncated {
        needed: PEER_HEADER_LEN,
        available,
    };
    let (header, rest) = out
        .split_first_chunk_mut::<PEER_HEADER_LEN>()
        .ok_or(short)?;
    *header = peer_frame::encode_header(cluster, server.get().into());
    message(rest)?.checked_add(PEER_HEADER_LEN).ok_or(short)
}

/// Decodes the frame that the transport received from `seen`, for a node of
/// `own`. The caller has checked that `seen` is another server of the
/// membership.
///
/// # Errors
///
/// The [`FrameError`] of the first check that fails: the length, the
/// header, the identity, the sender, then the message.
pub fn decode_frame(
    own: ClusterId,
    seen: ServerId,
    bytes: &[u8],
) -> Result<PeerMessage<'_>, FrameError> {
    let length = bytes.len();
    if length > LARGEST_FRAME {
        return Err(FrameError::Length { length });
    }
    let frame = peer_frame::decode(bytes).map_err(|problem| match problem {
        FrameProblem::Short => FrameError::Length { length },
        FrameProblem::Foreign => FrameError::Header,
    })?;
    if frame.cluster != own {
        return Err(FrameError::Identity {
            received: frame.cluster,
            seen,
            claimed: frame.node,
        });
    }
    if ServerId::from_wire(frame.node) != Some(seen) {
        return Err(FrameError::Sender {
            seen,
            claimed: frame.node,
        });
    }
    Ok(PeerMessage::decode(frame.payload)?)
}
