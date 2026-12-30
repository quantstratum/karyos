// SPDX-License-Identifier: Apache-2.0

//! What a node with a directory of its own sends to the other servers: the
//! frames of schema 7 in a buffer of the caller that never grows (ADR-0152
//! section 5, karyos#1717).
//!
//! **Room.** Of the buffer each other server has a share of its own: one
//! largest frame, which only an append with entries takes, and
//! [`SMALL_ROOM`] for the messages without entries, which are short. More
//! than that goes to the shares, evenly. One largest frame is left over,
//! the shared room for what is not the core's: clients' messages that go
//! through another server, and their answers. So a server that takes nothing
//! has no room of another, and a heartbeat takes none of an append's.
//!
//! **Clients.** The answers to this server's own clients have a room apart,
//! with a clear of its own, so a slow client holds up no other server. What
//! is a client's is still a value here ([`ClientMessage`]), and takes the
//! room that its message of schema 7 will: a later part of karyos#1717 writes
//! the bytes. A node that owes an outcome without room keeps it.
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

use karyos_codec::CodecError;

use crate::Entry;
use crate::backlog::reserved;
use crate::cluster_identity::ClusterId;
use crate::consensus::{MAX_VOTERS, Message as CoreMessage};
use crate::custom::Message;
use crate::custom::{StartError, free_entries};
use crate::driver::NodeId;
use crate::node::TimedMessage;
use crate::outcomes::{
    Destination, RECORD, Route, Sink, Taker, answer_length, length, length_of, message_of,
};
use crate::peer_codec::{
    AppendEntry, AppendHead, AppendReply, FORWARD_REQUEST, LEAST_LARGEST_FRAME, MAX_ENTRIES,
    MAX_ENTRY_PAYLOAD, MAX_TAIL, PeerMessage, PreVote, PreVoteReply, ServerId, Token, Vote,
    VoteReply, append_frame_length, encode_append_frame, encode_frame,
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
    /// For the frames to the other servers.
    pub peers: usize,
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
        let Some(frames) = frame.checked_mul(voters) else {
            return None;
        };
        let Some(small) = voters.saturating_sub(1).checked_mul(SMALL_ROOM) else {
            return None;
        };
        match frames.checked_add(small) {
            Some(peers) => Some(Self {
                peers,
                clients: LEAST_CLIENTS,
            }),
            None => None,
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
/// changes nothing that is there. The host sends the frames and clears it;
/// to send them twice does no harm.
#[derive(Debug)]
pub struct NodeOutput {
    pub(crate) peers: Part,
    /// What goes to other servers and is not the core's, in the shared room.
    shared: Values<(ServerId, ClientMessage)>,
    clients: Values<ClientMessage>,
    client_room: usize,
}

/// What a client asked, or the answer to it, on its way through this server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMessage {
    /// The client.
    pub client: u64,
    /// The token that it chose, unchanged.
    pub token: Token,
    /// The message: a registration, a request or an answer.
    pub message: TimedMessage,
}

/// Messages in a room, which each takes with the bytes it will have there.
#[derive(Debug)]
struct Values<T> {
    messages: Vec<T>,
    used: usize,
}

impl<T> Default for Values<T> {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            used: 0,
        }
    }
}

impl<T> Values<T> {
    fn push(&mut self, message: T, room: usize) {
        self.messages.push(message);
        self.used = self.used.saturating_add(room);
    }

    fn clear(&mut self) {
        self.messages.clear();
        self.used = 0;
    }
}

impl NodeOutput {
    /// An empty one of `sizes`. The frames never grow it. The clients'
    /// messages take memory of their own, within their room.
    ///
    /// # Errors
    ///
    /// [`OutputError`] without the memory.
    pub fn try_new(sizes: OutputSizes) -> Result<Self, OutputError> {
        let failed = |_| OutputError { bytes: sizes.peers };
        let mut bytes = reserved(sizes.peers).map_err(failed)?;
        bytes.resize(sizes.peers, 0);
        Ok(Self {
            peers: Part {
                bytes,
                ..Part::default()
            },
            shared: Values::default(),
            clients: Values::default(),
            client_room: sizes.clients,
        })
    }

    /// The frames for the other servers, in the order in which they were
    /// made, each with its receiver.
    #[must_use]
    pub fn peers(&self) -> Frames<'_> {
        Frames {
            rest: self.peers.bytes.get(..self.peers.used).unwrap_or(&[]),
        }
    }

    /// The clients' messages for the other servers, each with its receiver:
    /// forwarded ones, and answers to those that they forwarded.
    #[must_use]
    pub fn shared(&self) -> &[(ServerId, ClientMessage)] {
        &self.shared.messages
    }

    /// The answers for this server's own clients.
    #[must_use]
    pub fn clients(&self) -> &[ClientMessage] {
        &self.clients.messages
    }

    /// Removes the frames and the clients' messages for the other servers.
    pub fn clear_peers(&mut self) {
        self.peers.used = 0;
        self.peers.shares = [Share::default(); OTHERS];
        self.shared.clear();
    }

    /// Removes the answers for this server's clients.
    pub fn clear_clients(&mut self) {
        self.clients.clear();
    }

    /// The bytes for the answers to this server's clients.
    pub(crate) const fn client_room(&self) -> usize {
        self.client_room
    }

    /// Where a node whose shared room has `shared` bytes puts what is a
    /// client's.
    pub(crate) const fn answers(&mut self, shared: usize) -> Answers<'_> {
        Answers {
            shared: &mut self.shared,
            shared_room: shared,
            clients: &mut self.clients,
            client_room: self.client_room,
        }
    }
}

/// The clients' side of a [`NodeOutput`], for a call.
pub(crate) struct Answers<'a> {
    shared: &'a mut Values<(ServerId, ClientMessage)>,
    shared_room: usize,
    clients: &'a mut Values<ClientMessage>,
    client_room: usize,
}

impl Answers<'_> {
    fn share(&mut self, to: NodeId, message: ClientMessage, length: usize) {
        if let Some(to) = ServerId::new(to) {
            let room = Destination::Servers.room(length);
            self.shared.push((to, message), room);
        }
    }
}

impl Sink<Message> for Answers<'_> {
    /// Its core's messages are frames, and it sends no snapshot.
    fn send(&mut self, _: NodeId, _: TimedMessage) {
        debug_assert!(false, "a node with an output sent a value");
    }

    fn fits(&self, destination: Destination, length: usize) -> bool {
        let (used, room) = match destination {
            Destination::Clients => (self.clients.used, self.client_room),
            Destination::Servers => (self.shared.used, self.shared_room),
        };
        used.saturating_add(destination.room(length)) <= room
    }

    fn answer(&mut self, taker: Taker, message: TimedMessage) {
        let length = length(&message);
        debug_assert!(self.fits(taker.destination(), length), "no room asked for");
        let message = ClientMessage {
            client: taker.client,
            token: taker.token,
            message,
        };
        match taker.route {
            Route::Direct => {
                let room = Destination::Clients.room(length);
                self.clients.push(message, room);
            }
            Route::Through(server) => self.share(server, message, length),
        }
    }

    fn forward(&mut self, leader: NodeId, taker: Taker, envelope: &Envelope<'_>) {
        let message = ClientMessage {
            client: taker.client,
            token: taker.token,
            message: message_of(envelope),
        };
        self.share(leader, message, length_of(envelope));
    }
}

/// The frames of a [`NodeOutput`].
#[derive(Debug, Clone)]
pub struct Frames<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Frames<'a> {
    type Item = (ServerId, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (to, rest) = self.rest.split_first_chunk::<4>()?;
        let (length, rest) = rest.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_le_bytes(*length)).ok()?;
        let (frame, rest) = rest.split_at_checked(length)?;
        self.rest = rest;
        Some((ServerId::new(u32::from_le_bytes(*to))?, frame))
    }
}

/// One part of an output: frames, each after its record.
#[derive(Debug, Default)]
pub(crate) struct Part {
    /// All of its bytes. The first `used` are records and frames.
    bytes: Vec<u8>,
    used: usize,
    shares: [Share; OTHERS],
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
    pub(crate) const fn len(&self) -> usize {
        self.bytes.len()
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
        to: ServerId,
        length: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, CodecError>,
    ) -> bool {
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
        *receiver = to.get().to_le_bytes();
        *size = record.to_le_bytes();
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
    pub(crate) fn least(&self) -> usize {
        OutputSizes::least(self.links.len().saturating_add(1), self.largest_frame)
            .map_or(usize::MAX, |sizes| sizes.peers)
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
    pub(crate) const fn frame_room(&self) -> usize {
        self.largest_frame.saturating_add(RECORD)
    }

    /// The bytes of each server's share.
    fn share_room(&self) -> usize {
        let shares = self.out.len().saturating_sub(self.frame_room());
        shares.checked_div(self.links.len()).unwrap_or(0)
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
        let sent = self.out.push(to, length, |out| {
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
        self.out.push(to, frame.len(), |out| {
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
    use crate::peer_codec::LEAST_LARGEST_FRAME;

    const ROOM: usize = LEAST_LARGEST_FRAME + RECORD;

    fn server(id: u32) -> ServerId {
        ServerId::new(id).unwrap()
    }

    /// Of server 1 of three, with `more` bytes over the least output.
    fn wire(more: usize) -> Wire {
        let voters = (1..=3).map(server);
        let cluster = ClusterId([7; 32]);
        let mut wire = Wire::try_new(cluster, server(1), voters, LEAST_LARGEST_FRAME).unwrap();
        let sizes = OutputSizes {
            peers: wire.least() + more,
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
        let rest = wire.out.bytes.get(..wire.out.used).unwrap();
        Frames { rest }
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
    /// another server took nothing. The shared room stays free.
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
            assert!(wire.out.len() - wire.out.used >= ROOM);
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
}
