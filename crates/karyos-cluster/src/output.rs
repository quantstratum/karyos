// SPDX-License-Identifier: Apache-2.0

//! What a node with a directory of its own sends to the other servers: the
//! frames of schema 7 in a buffer of the caller that never grows (ADR-0152
//! section 5, karyos#1717), and what it answers its own clients.
//!
//! **Room.** Of the buffer each other server has a share of its own: one
//! largest frame, which only an append with entries takes, and
//! [`SMALL_ROOM`] for the messages without entries, which are short. More
//! than that goes to the shares, evenly. The shared room is apart, one
//! largest frame, for what is not the core's: clients' messages that go
//! through another server, and their answers. So a server that takes nothing
//! has no room of another, and a heartbeat takes none of an append's.
//!
//! **Clients.** The answers to this server's own clients have a room apart,
//! with a clear of its own, so a slow client holds up no other server. Each
//! is a message of schema 7, one of the templates 9 to 12, with the client's
//! number and its token, and without the frame's header. It is the same
//! whether this server gave it or another one did. A node that owes an
//! outcome without room keeps it.
//!
//! **No room.** The core has recorded an append as sent before anything here
//! can know that it does not fit. To the core it is a lost message, and it
//! is counted ([`Lost`]). The append then leaves as its head, which is a
//! heartbeat: the same previous index, term, commit and epoch, and no
//! entry. From there on the follower would refuse the entries of every
//! later append, since it lacks the ones before. So those go as heads too,
//! and take no room from the retransmission. That is the server's gap. It
//! ends when the core has gone back, which gives the server's pipeline a
//! new epoch, when the term changes, and when the follower says that it has
//! all of it, from a late copy. A refusal alone does not end it.
//!
//! The gap is the node's and not the buffer's: a caller may bring another
//! buffer in each call. While heads arrive, their answers keep a leader in
//! office, also one whose followers get no entry.

use karyos_codec::{CodecError, ENVELOPE_LENGTH};

use crate::Entry;
use crate::backlog::reserved;
use crate::cluster_identity::ClusterId;
use crate::consensus::{MAX_VOTERS, Message as CoreMessage};
use crate::custom::Message;
use crate::custom::{StartError, free_entries};
use crate::driver::NodeId;
use crate::node::TimedMessage;
use crate::outcomes::{Destination, RECORD, Route, Sink, Taker, Told, answer_length, length_of};
use crate::peer_codec::{
    AppendEntry, AppendHead, AppendReply, FORWARD_REQUEST, ForwardRegister, ForwardRequest,
    LEAST_LARGEST_FRAME, MAX_ENTRIES, MAX_ENTRY_PAYLOAD, MAX_TAIL, PeerMessage, PreVote,
    PreVoteReply, ServerId, Vote, VoteReply, append_frame_length, encode_append_frame,
    encode_frame,
};
use crate::peer_frame::PEER_HEADER_LEN;
use crate::service::Envelope;

/// The longest frame of a message without entries: an append's head.
const SMALL_FRAME: usize = match append_frame_length(0, 0) {
    Some(length) => length,
    None => 0,
};
/// The bytes that each server's share has for messages without entries: nine
/// of the longest.
pub const SMALL_ROOM: usize = 1_024;
/// The other servers of a node, at most.
const OTHERS: usize = MAX_VOTERS - 1;
const _: () = assert!(SMALL_FRAME == 104 && 9 * (RECORD + SMALL_FRAME) <= SMALL_ROOM);

/// The bytes of a [`NodeOutput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputSizes {
    /// For the core's frames to the other servers: their shares.
    pub peers: usize,
    /// For the clients' messages to the other servers: the shared room.
    pub shared: usize,
    /// For the answers to this server's own clients.
    pub clients: usize,
}

/// The least room for the clients' answers: the longest one of any server,
/// whose limits may be other than this one's.
pub const LEAST_CLIENTS: usize = Destination::Clients.room(answer_length(MAX_TAIL));
const _: () = assert!(LEAST_CLIENTS == 1_048_659);
// The shared room holds the longest message that a client may send.
const _: () = assert!(LEAST_LARGEST_FRAME >= PEER_HEADER_LEN + FORWARD_REQUEST.max_length as usize);

impl OutputSizes {
    /// The least that a node of `voters` servers takes which sends frames of
    /// at most `largest_frame` bytes: a share for each other server and the
    /// shared room, and [`LEAST_CLIENTS`]. `None` when it cannot be counted.
    #[must_use]
    pub const fn least(voters: usize, largest_frame: usize) -> Option<Self> {
        let Some(frame) = largest_frame.checked_add(RECORD) else {
            return None;
        };
        let Some(share) = frame.checked_add(SMALL_ROOM) else {
            return None;
        };
        match share.checked_mul(voters.saturating_sub(1)) {
            // One allocator has to hold both.
            Some(peers) if peers.checked_add(frame).is_some() => Some(Self {
                peers,
                shared: frame,
                clients: LEAST_CLIENTS,
            }),
            _ => None,
        }
    }
}

/// The memory of an output cannot be reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an output of {bytes} bytes cannot be reserved")]
pub struct OutputError {
    /// The bytes asked for.
    pub bytes: usize,
}

/// What a node's calls leave for its host to send. A call adds to it and
/// changes nothing that is there. The host sends each frame and each answer
/// once and clears it.
///
/// **Sent twice,** a frame of the consensus does no harm. What is a client's
/// is not like that: a registration that is forwarded twice can open two
/// sessions, and an answer that is passed on twice is two messages for its
/// client. A node asks for a frame again in one case only, with
/// [`ReceiveError::Full`], and then it has not taken it.
///
/// [`ReceiveError::Full`]: crate::persistent::ReceiveError::Full
#[derive(Debug)]
pub struct NodeOutput {
    /// The core's frames.
    pub(crate) peers: Part,
    /// The frames of what is a client's.
    shared: Part,
    clients: Part,
}

impl NodeOutput {
    /// An empty one of `sizes`. It never grows.
    ///
    /// # Errors
    ///
    /// [`OutputError`] without the memory.
    pub fn try_new(sizes: OutputSizes) -> Result<Self, OutputError> {
        Ok(Self {
            peers: Part::try_new(sizes.peers)?,
            shared: Part::try_new(sizes.shared)?,
            clients: Part::try_new(sizes.clients)?,
        })
    }

    /// Refuses what is a client's although there is room, or takes it again.
    #[cfg(test)]
    pub(crate) const fn close(&mut self, closed: bool) {
        self.shared.closed = closed;
        self.clients.closed = closed;
    }

    /// The frames for the other servers, each with its receiver: the core's
    /// in the order in which they were made, then the clients' in theirs. A
    /// call may add to both, so the place of a frame holds until the next
    /// call only.
    #[must_use]
    pub fn peers(&self) -> Frames<'_> {
        Frames {
            rest: self.peers.used(),
            shared: self.shared.used(),
        }
    }

    /// The answers for this server's own clients, in the order in which they
    /// were made.
    #[must_use]
    pub fn clients(&self) -> Messages<'_> {
        Messages {
            rest: self.clients.used(),
        }
    }

    /// Removes the frames for the other servers.
    pub fn clear_peers(&mut self) {
        self.peers.clear();
        self.shared.clear();
    }

    /// Removes the answers for this server's clients.
    pub fn clear_clients(&mut self) {
        self.clients.clear();
    }

    /// Its bytes.
    pub(crate) const fn sizes(&self) -> OutputSizes {
        OutputSizes {
            peers: self.peers.len(),
            shared: self.shared.len(),
            clients: self.clients.len(),
        }
    }

    /// Where a node that sends its frames as `sender` puts what is a
    /// client's.
    pub(crate) const fn answers(&mut self, sender: Sender) -> Answers<'_> {
        Answers {
            sender,
            shared: &mut self.shared,
            clients: &mut self.clients,
        }
    }
}

/// What the header of each frame of a node says.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sender {
    pub cluster: ClusterId,
    pub own: ServerId,
}

/// The clients' side of a [`NodeOutput`], for a call.
pub(crate) struct Answers<'a> {
    sender: Sender,
    shared: &'a mut Part,
    clients: &'a mut Part,
}

impl Answers<'_> {
    /// Adds the frame of `message`, which has `length` bytes, for `to`.
    /// `false`, with nothing added, when it does not go in.
    fn share(&mut self, to: NodeId, message: &PeerMessage<'_>, length: usize) -> bool {
        let Sender { cluster, own } = self.sender;
        length.checked_add(PEER_HEADER_LEN).is_some_and(|length| {
            self.shared
                .push(to, length, |out| encode_frame(cluster, own, message, out))
        })
    }

    /// Adds `message`, another server's answer to a client of this one, as it
    /// is. `false`, with nothing added, when it does not go in.
    #[must_use]
    pub(crate) fn pass(&mut self, message: &[u8]) -> bool {
        self.clients.push(0, message.len(), |out| {
            out.copy_from_slice(message);
            Ok(message.len())
        })
    }
}

impl Sink<Message> for Answers<'_> {
    /// Its core's messages are frames, and it sends no snapshot.
    fn send(&mut self, _: NodeId, _: TimedMessage) -> bool {
        false
    }

    fn fits(&self, destination: Destination, length: usize) -> bool {
        let part = match destination {
            Destination::Clients => &self.clients,
            Destination::Servers => &self.shared,
        };
        part.used
            .checked_add(destination.room(length))
            .is_some_and(|end| end <= part.len())
    }

    fn answer(&mut self, taker: Taker, told: &Told<'_>, _: &mut Vec<Vec<u8>>) -> bool {
        let length = told.length();
        told.message(taker)
            .is_some_and(|message| match taker.route {
                Route::Direct => self.clients.push(0, length, |out| message.encode(out)),
                Route::Through(server) => self.share(server, &message, length),
            })
    }

    fn forward(&mut self, leader: NodeId, taker: Taker, envelope: &Envelope<'_>) -> bool {
        let Taker { client, token, .. } = taker;
        let message = match *envelope {
            Envelope::Request { request, command } => PeerMessage::ForwardRequest(ForwardRequest {
                client,
                token,
                epoch: request.epoch,
                sequence: request.sequence,
                lowest_unanswered: request.lowest_unanswered,
                command,
            }),
            // A client sends nothing else.
            _ => PeerMessage::ForwardRegister(ForwardRegister { client, token }),
        };
        self.share(leader, &message, length_of(envelope))
    }
}

/// The frames of a [`NodeOutput`].
#[derive(Debug, Clone)]
pub struct Frames<'a> {
    rest: &'a [u8],
    /// The part after it.
    shared: &'a [u8],
}

impl<'a> Iterator for Frames<'a> {
    type Item = (ServerId, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            self.rest = std::mem::take(&mut self.shared);
        }
        let (to, frame) = next(&mut self.rest)?;
        Some((ServerId::new(to)?, frame))
    }
}

/// The answers for clients in a [`NodeOutput`]: to whom, and the message of
/// schema 7 ([`PeerMessage::decode`]).
#[derive(Debug, Clone)]
pub struct Messages<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Messages<'a> {
    type Item = (u64, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (_, message) = next(&mut self.rest)?;
        // The client is the first field of each of these templates.
        let (_, fields) = message.split_at_checked(ENVELOPE_LENGTH)?;
        let (client, _) = fields.split_first_chunk::<8>()?;
        Some((u64::from_le_bytes(*client), message))
    }
}

/// Takes the first record of `rest` and what follows it.
fn next<'a>(rest: &mut &'a [u8]) -> Option<(u32, &'a [u8])> {
    let (to, after) = rest.split_first_chunk::<4>()?;
    let (length, after) = after.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_le_bytes(*length)).ok()?;
    let (message, after) = after.split_at_checked(length)?;
    *rest = after;
    Some((u32::from_le_bytes(*to), message))
}

/// One part of an output: frames or messages, each after its record: the
/// receiving server, 0 for a client, and the length.
#[derive(Debug, Default)]
pub(crate) struct Part {
    /// All of its bytes. The first `used` are records and frames.
    bytes: Vec<u8>,
    used: usize,
    shares: [Share; OTHERS],
    /// Nothing goes in, whatever the room says.
    #[cfg(test)]
    closed: bool,
}

/// What a server's share holds.
#[derive(Debug, Clone, Copy, Default)]
struct Share {
    /// Whose it is.
    server: Option<ServerId>,
    /// The bytes of appends with entries.
    entries: usize,
    /// The bytes of the other messages.
    small: usize,
}

impl Part {
    fn try_new(size: usize) -> Result<Self, OutputError> {
        let mut bytes = reserved(size).map_err(|_| OutputError { bytes: size })?;
        bytes.resize(size, 0);
        Ok(Self {
            bytes,
            ..Self::default()
        })
    }

    pub(crate) const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Its records.
    fn used(&self) -> &[u8] {
        self.bytes.get(..self.used).unwrap_or(&[])
    }

    fn clear(&mut self) {
        self.used = 0;
        self.shares = [Share::default(); OTHERS];
    }

    /// The share of `to`, the next free one when it has none yet.
    fn share(&mut self, to: ServerId) -> Option<&mut Share> {
        let at = self
            .shares
            .iter()
            .position(|share| share.server.is_none_or(|server| server == to))?;
        let share = self.shares.get_mut(at)?;
        share.server = Some(to);
        Some(share)
    }

    /// Adds the frame of `length` bytes that `encode` writes. `false`, with
    /// nothing added, when it fails.
    fn push(
        &mut self,
        to: NodeId,
        length: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, CodecError>,
    ) -> bool {
        #[cfg(test)]
        if self.closed {
            return false;
        }
        let Some(record) = u32::try_from(length).ok() else {
            return false;
        };
        let free = self.bytes.get_mut(self.used..).unwrap_or(&mut []);
        let Some((receiver, free)) = free.split_first_chunk_mut::<4>() else {
            return false;
        };
        let Some((size, free)) = free.split_first_chunk_mut::<4>() else {
            return false;
        };
        let Some(frame) = free.get_mut(..length) else {
            return false;
        };
        if encode(frame) != Ok(length) {
            return false;
        }
        *receiver = to.to_le_bytes();
        *size = record.to_le_bytes();
        // No sum saturates: all of it is inside `bytes`, split off above.
        self.used = self.used.saturating_add(RECORD).saturating_add(length);
        true
    }
}

/// The messages to one server that had no room since the node started, or
/// that could not be encoded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lost {
    /// Appends whose entries did not leave. Each one was followed by its
    /// head, in its place.
    pub appends: u64,
    /// Messages without entries, those heads among them.
    pub messages: u64,
}

/// The entries that a server lacks because their append had no room (see the
/// module).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Gap {
    term: u64,
    epoch: u64,
    /// The last index that the core has recorded as sent.
    last: u64,
}

/// What the node keeps about one other server.
#[derive(Debug, Clone, Copy)]
struct Link {
    server: ServerId,
    gap: Option<Gap>,
    lost: Lost,
}

/// How a node encodes what its core sends. The core has it during a call,
/// with the caller's output in it, and gives both back.
#[derive(Debug)]
pub(crate) struct Wire {
    cluster: ClusterId,
    own: ServerId,
    largest_frame: usize,
    /// The other servers.
    links: Vec<Link>,
    /// The entries of the append that is being encoded, with room for the
    /// longest payload each. They stay here.
    pub(crate) row: Vec<Entry>,
    /// The caller's, during a call.
    pub(crate) out: Part,
}

impl Wire {
    /// For server `own` of `voters`, its memory reserved.
    pub(crate) fn try_new(
        cluster: ClusterId,
        own: ServerId,
        voters: impl Iterator<Item = ServerId>,
        largest_frame: usize,
    ) -> Result<Self, StartError> {
        let mut links = reserved(OTHERS).map_err(|_| StartError::Memory)?;
        links.extend(
            voters
                .filter(|&server| server != own)
                .take(OTHERS)
                .map(|server| Link {
                    server,
                    gap: None,
                    lost: Lost::default(),
                }),
        );
        Ok(Self {
            cluster,
            own,
            largest_frame,
            links,
            row: free_entries(MAX_ENTRIES, MAX_ENTRY_PAYLOAD)?,
            out: Part::default(),
        })
    }

    /// The bytes that an output needs, at least.
    pub(crate) fn least(&self) -> OutputSizes {
        const NONE: OutputSizes = OutputSizes {
            peers: usize::MAX,
            shared: usize::MAX,
            clients: usize::MAX,
        };
        OutputSizes::least(self.links.len().saturating_add(1), self.largest_frame).unwrap_or(NONE)
    }

    pub(crate) fn lost(&self, server: ServerId) -> Option<Lost> {
        self.links
            .iter()
            .find(|link| link.server == server)
            .map(|link| link.lost)
    }

    pub(crate) fn all_lost(&self) -> impl Iterator<Item = (ServerId, Lost)> + '_ {
        self.links.iter().map(|link| (link.server, link.lost))
    }

    fn link(&mut self, server: ServerId) -> Option<&mut Link> {
        self.links.iter_mut().find(|link| link.server == server)
    }

    /// One largest frame with its record.
    const fn frame_room(&self) -> usize {
        self.largest_frame.saturating_add(RECORD)
    }

    /// The bytes of each server's share.
    fn share_room(&self) -> usize {
        self.out.len().checked_div(self.links.len()).unwrap_or(0)
    }

    /// Whether an append to `to` whose frame has `length` bytes leaves with
    /// its entries: `to` has no gap, and its share has the room. A gap
    /// that `head` shows to be over ends here.
    pub(crate) fn admits(&mut self, to: ServerId, head: &AppendHead, length: usize) -> bool {
        let (share_room, frame_room) = (self.share_room(), self.frame_room());
        let Some(link) = self.link(to) else {
            return false;
        };
        link.gap = link
            .gap
            .filter(|gap| (gap.term, gap.epoch) == (head.term, head.epoch));
        if link.gap.is_some() {
            return false;
        }
        let size = length.saturating_add(RECORD);
        self.out.share(to).is_some_and(|share| {
            let entries = share.entries.saturating_add(size);
            size <= frame_room
                && entries <= share_room.saturating_sub(SMALL_ROOM)
                && entries.saturating_add(share.small) <= share_room
        })
    }

    /// Encodes an append that has room: the first `written` entries of the
    /// row, then `pending`.
    pub(crate) fn append(
        &mut self,
        to: ServerId,
        head: &AppendHead,
        (written, pending): (usize, &[Entry]),
        length: usize,
    ) -> bool {
        let entries = self
            .row
            .iter()
            .take(written)
            .chain(pending)
            .map(|entry| AppendEntry {
                term: entry.term,
                event_time: entry.event_time,
                payload: &entry.payload,
            });
        let (cluster, own) = (self.cluster, self.own);
        let sent = self.out.push(to.get(), length, |out| {
            encode_append_frame(cluster, own, head, entries, out)
        });
        if sent && let Some(share) = self.out.share(to) {
            share.entries = share.entries.saturating_add(length).saturating_add(RECORD);
        }
        sent
    }

    /// The append after `head` whose last entry is `last` did not leave: its
    /// head does, and `to` has a gap.
    pub(crate) fn lose(&mut self, to: ServerId, head: &AppendHead, last: u64) {
        if let Some(link) = self.link(to) {
            link.lost.appends = link.lost.appends.saturating_add(1);
            link.gap = Some(Gap {
                term: head.term,
                epoch: head.epoch,
                last,
            });
        }
        self.beat(to, head);
    }

    /// `from` says that its log is the leader's up to `index`, in the
    /// current `term`.
    pub(crate) fn reached(&mut self, from: ServerId, term: u64, index: u64) {
        if let Some(link) = self.link(from) {
            link.gap = link.gap.filter(|gap| gap.term != term || index < gap.last);
        }
    }

    /// Encodes an append without entries.
    fn beat(&mut self, to: ServerId, head: &AppendHead) {
        let (cluster, own) = (self.cluster, self.own);
        self.small(to, |out| {
            encode_append_frame(cluster, own, head, std::iter::empty(), out)
        });
    }

    /// Encodes a message without entries.
    pub(crate) fn send(&mut self, to: ServerId, message: &CoreMessage) {
        let message = match *message {
            CoreMessage::Append {
                term,
                prev_index,
                prev_term,
                commit,
                epoch,
                ..
            } => {
                let head = AppendHead {
                    term,
                    prev_index,
                    prev_term,
                    commit,
                    epoch,
                };
                return self.beat(to, &head);
            }
            CoreMessage::PreVote {
                term,
                last_index,
                last_term,
                round,
            } => PeerMessage::PreVote(PreVote {
                term,
                last_index,
                last_term,
                round,
            }),
            CoreMessage::PreVoteReply {
                term,
                granted,
                round,
            } => PeerMessage::PreVoteReply(PreVoteReply {
                term,
                round,
                granted,
            }),
            CoreMessage::Vote {
                term,
                last_index,
                last_term,
            } => PeerMessage::Vote(Vote {
                term,
                last_index,
                last_term,
            }),
            CoreMessage::VoteReply { term, granted } => {
                PeerMessage::VoteReply(VoteReply { term, granted })
            }
            CoreMessage::AppendReply {
                term,
                outcome,
                epoch,
            } => PeerMessage::AppendReply(AppendReply {
                term,
                epoch,
                outcome,
            }),
        };
        let (cluster, own) = (self.cluster, self.own);
        self.small(to, |out| encode_frame(cluster, own, &message, out));
    }

    /// Adds the short frame that `encode` writes, or counts it as lost.
    fn small(&mut self, to: ServerId, encode: impl FnOnce(&mut [u8]) -> Result<usize, CodecError>) {
        let mut frame = [0; SMALL_FRAME];
        let encoded = encode(&mut frame)
            .ok()
            .and_then(|length| frame.get(..length));
        if !encoded.is_some_and(|frame| self.push_small(to, frame)) {
            self.lose_message(to);
        }
    }

    fn push_small(&mut self, to: ServerId, frame: &[u8]) -> bool {
        let (share_room, frame_room) = (self.share_room(), self.frame_room());
        let size = frame.len().saturating_add(RECORD);
        let Some(share) = self.out.share(to) else {
            return false;
        };
        let small = share.small.saturating_add(size);
        if small > share_room.saturating_sub(frame_room)
            || small.saturating_add(share.entries) > share_room
        {
            return false;
        }
        share.small = small;
        self.out.push(to.get(), frame.len(), |out| {
            out.copy_from_slice(frame);
            Ok(frame.len())
        })
    }

    /// Counts a message without entries that did not leave.
    pub(crate) fn lose_message(&mut self, to: ServerId) {
        if let Some(link) = self.link(to) {
            link.lost.messages = link.lost.messages.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        reason = "test helpers, as ADR-0007 allows in tests"
    )]

    use super::*;
    use crate::node::Delivery;
    use crate::peer_codec::{LEAST_LARGEST_FRAME, RegisterRefusal, Token};

    fn server(id: u32) -> ServerId {
        ServerId::new(id).unwrap()
    }

    /// Of server 1 of three, with `more` bytes over the least output.
    fn wire(more: usize) -> Wire {
        let voters = (1..=3).map(server);
        let cluster = ClusterId([7; 32]);
        let mut wire = Wire::try_new(cluster, server(1), voters, LEAST_LARGEST_FRAME).unwrap();
        let sizes = OutputSizes {
            peers: wire.least().peers + more,
            shared: 0,
            clients: 0,
        };
        wire.out = NodeOutput::try_new(sizes).unwrap().peers;
        wire
    }

    const fn head(term: u64, epoch: u64) -> AppendHead {
        AppendHead {
            term,
            prev_index: 4,
            prev_term: 1,
            commit: 0,
            epoch,
        }
    }

    /// Whether an append of `payload` bytes in one entry leaves.
    fn append(wire: &mut Wire, to: u32, head: &AppendHead, payload: usize) -> bool {
        let length = append_frame_length(1, payload).unwrap();
        let entry = Entry {
            index: 5,
            term: 1,
            event_time: 1,
            payload: vec![7; payload],
        };
        wire.admits(server(to), head, length)
            && wire.append(server(to), head, (0, std::slice::from_ref(&entry)), length)
    }

    /// The receiver and the length of each frame.
    fn frames(wire: &Wire) -> Vec<(u32, usize)> {
        let (rest, shared) = (wire.out.used(), &[][..]);
        Frames { rest, shared }
            .map(|(to, frame)| (to.get(), frame.len()))
            .collect()
    }

    /// The gap of a server ends with another epoch or another term of what
    /// the core sends, and with a reply that covers the last index lost. An
    /// earlier index, another term's reply and another server do not end it.
    #[test]
    fn a_gap_ends_with_an_epoch_a_term_or_a_reply_that_covers_it() {
        type End = (&'static str, fn(&mut Wire), AppendHead, bool);
        let ends: [End; 7] = [
            ("nothing", |_| {}, head(3, 8), false),
            ("an epoch", |_| {}, head(3, 9), true),
            ("a term", |_| {}, head(4, 8), true),
            (
                "a reply",
                |wire| wire.reached(server(2), 3, 9),
                head(3, 8),
                true,
            ),
            (
                "an earlier",
                |wire| wire.reached(server(2), 3, 8),
                head(3, 8),
                false,
            ),
            (
                "of a term",
                |wire| wire.reached(server(2), 2, 9),
                head(3, 8),
                false,
            ),
            (
                "of another",
                |wire| wire.reached(server(3), 3, 9),
                head(3, 8),
                false,
            ),
        ];
        for (name, call, next, leaves) in ends {
            let mut wire = wire(0);
            // One before it, so that the last index counts.
            wire.lose(server(2), &head(3, 8), 7);
            wire.lose(server(2), &head(3, 8), 9);
            assert_eq!(frames(&wire), [(2, SMALL_FRAME); 2]);
            call(&mut wire);
            assert_eq!(append(&mut wire, 2, &next, 10), leaves, "{name}");
            assert!(append(&mut wire, 3, &head(3, 8), 10), "{name}");
            let lost = wire.lost(server(2)).unwrap();
            assert_eq!((lost.appends, lost.messages), (2, 0));
        }
    }

    /// With the least output each server has room for one largest append and
    /// for nine heads, whichever comes first, and none for more, also when
    /// another server took nothing.
    #[test]
    fn a_share_has_one_largest_append_and_nine_heads() {
        let longest = LEAST_LARGEST_FRAME - append_frame_length(1, 0).unwrap();
        for appends_first in [true, false] {
            let mut wire = wire(0);
            let beats = |wire: &mut Wire| {
                for _ in 0..12 {
                    wire.beat(server(2), &head(1, 1));
                }
            };
            if !appends_first {
                beats(&mut wire);
            }
            assert!(!append(&mut wire, 2, &head(1, 1), longest + 1));
            assert!(append(&mut wire, 2, &head(1, 1), longest));
            assert!(!append(&mut wire, 2, &head(1, 1), 0));
            if appends_first {
                beats(&mut wire);
            }
            assert_eq!(wire.lost(server(2)).unwrap().messages, 3);
            assert_eq!(frames(&wire).len(), 10);
            assert!(append(&mut wire, 3, &head(1, 1), longest));
            beats(&mut wire);
            for _ in 0..9 {
                wire.beat(server(3), &head(1, 1));
            }
            assert_eq!(wire.lost(server(3)).unwrap(), Lost::default());
        }
    }

    /// More bytes than the least go to the shares, evenly.
    #[test]
    fn more_bytes_are_more_room_for_each_server() {
        let short = append_frame_length(1, 100).unwrap() + RECORD;
        for (more, leaves) in [(2 * short - 1, false), (2 * short, true)] {
            let mut wire = wire(more);
            for to in [2, 3] {
                let longest = LEAST_LARGEST_FRAME - append_frame_length(1, 0).unwrap();
                assert!(append(&mut wire, to, &head(1, 1), longest));
                assert_eq!(append(&mut wire, to, &head(1, 1), 100), leaves);
                // The heads of the least output still fit, and no more once
                // the appends have the rest.
                for _ in 0..12 {
                    wire.beat(server(to), &head(1, 1));
                }
                if leaves {
                    assert_eq!(wire.lost(server(to)).unwrap().messages, 3);
                }
            }
        }
    }

    /// What has no room is not added, and says so: an answer directly and
    /// through a server, one that is passed on, and a request to the leader. A
    /// value never goes. Nothing is changed.
    #[test]
    fn what_does_not_go_in_is_refused() {
        let sizes = OutputSizes {
            peers: 0,
            shared: PEER_HEADER_LEN + RECORD,
            clients: RECORD,
        };
        let mut output = NodeOutput::try_new(sizes).unwrap();
        let sender = Sender {
            cluster: ClusterId([7; 32]),
            own: server(1),
        };
        let mut answers = output.answers(sender);
        let told = Told::NotRegistered(RegisterRefusal::Unknown);
        for route in [Route::Direct, Route::Through(2)] {
            let taker = Taker {
                route,
                client: 9,
                token: Token([1; 16]),
            };
            assert!(!answers.fits(taker.destination(), told.length()));
            assert!(!answers.answer(taker, &told, &mut Vec::new()));
            assert!(!answers.forward(2, taker, &Envelope::Register { client: 9 }));
        }
        assert!(!answers.pass(&[0; 1]));
        assert!(!answers.fits(Destination::Clients, usize::MAX));
        assert!(!answers.send(2, Delivery::Register));
        assert!(output.peers().next().is_none() && output.clients().next().is_none());
    }
}
