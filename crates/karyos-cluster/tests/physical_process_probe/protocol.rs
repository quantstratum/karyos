// SPDX-License-Identifier: Apache-2.0

//! Nonproduction test-local binary codec, peer-frame wrapper, and
//! authenticated bounded line framing for parent-to-child IPC (karyos#1487;
//! `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).

use std::io::BufRead;

use karyos_cluster::Entry;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::{AppendOutcome, Message as CoreMessage};
use karyos_cluster::custom::Message as CustomMessage;
use karyos_cluster::dedup::Request;
use karyos_cluster::driver::NodeId;
use karyos_cluster::node::Answer;
use karyos_cluster::peer_frame::{Admission, PeerGate, encode_header};

use super::service::{AppliedOp, EntryKind};

// Hard IPC and nonproduction codec bounds.
pub(super) const MAX_FRAME_BYTES: usize = 64 * 1024;
pub(super) const MAX_FRAMES_PER_RESPONSE: usize = 256;
pub(super) const MAX_ENTRIES_PER_APPEND: usize = 64;
pub(super) const MAX_ENTRY_PAYLOAD_BYTES: usize = 16 * 1024;
pub(super) const MAX_LINE_BYTES: usize = 256 * 1024;

const LINE_PREFIX: &str = "KPF1";

const CORE_PRE_VOTE: u8 = 0;
const CORE_PRE_VOTE_REPLY: u8 = 1;
const CORE_VOTE: u8 = 2;
const CORE_VOTE_REPLY: u8 = 3;
const CORE_APPEND: u8 = 4;
const CORE_APPEND_REPLY: u8 = 5;
const APPEND_ACCEPTED: u8 = 0;
const APPEND_REJECTED: u8 = 1;

// ============================================================================
// Nonproduction test-local binary codec (6 CoreMessage variants + IPC framing)
// ============================================================================

struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn push_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_opt_u32(&mut self, v: Option<u32>) {
        match v {
            None => self.push_bool(false),
            Some(val) => {
                self.push_bool(true);
                self.push_u32(val);
            }
        }
    }

    fn push_opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.push_bool(false),
            Some(val) => {
                self.push_bool(true);
                self.push_u64(val);
            }
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Option<()> {
        let len = u32::try_from(bytes.len()).ok()?;
        if bytes.len() > MAX_FRAME_BYTES {
            return None;
        }
        self.push_u32(len);
        self.buf.extend_from_slice(bytes);
        Some(())
    }

    fn push_str(&mut self, s: &str) -> Option<()> {
        self.push_bytes(s.as_bytes())
    }

    fn finish(self) -> Option<Vec<u8>> {
        (self.buf.len() <= MAX_FRAME_BYTES).then_some(self.buf)
    }
}

struct BinReader<'a> {
    rem: &'a [u8],
}

impl<'a> BinReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { rem: bytes }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rem.split_at_checked(count)?;
        self.rem = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn u32(&mut self) -> Option<u32> {
        <[u8; 4]>::try_from(self.take(4)?)
            .ok()
            .map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        <[u8; 8]>::try_from(self.take(8)?)
            .ok()
            .map(u64::from_le_bytes)
    }

    fn opt_u32(&mut self) -> Option<Option<u32>> {
        if self.bool()? {
            Some(Some(self.u32()?))
        } else {
            Some(None)
        }
    }

    fn opt_u64(&mut self) -> Option<Option<u64>> {
        if self.bool()? {
            Some(Some(self.u64()?))
        } else {
            Some(None)
        }
    }

    fn bytes(&mut self, max_len: usize) -> Option<Vec<u8>> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > max_len {
            return None;
        }
        Some(self.take(len)?.to_vec())
    }

    fn string(&mut self, max_len: usize) -> Option<String> {
        let raw = self.bytes(max_len)?;
        String::from_utf8(raw).ok()
    }

    fn ensure_empty(&self) -> Option<()> {
        self.rem.is_empty().then_some(())
    }
}

/// Nonproduction test-local codec for [`CustomMessage`] with a `u32` length
/// prefix and strict frame/entry bounds.
pub(super) fn encode_custom_message_framed(message: &CustomMessage) -> Option<Vec<u8>> {
    if message.entries.len() > MAX_ENTRIES_PER_APPEND {
        return None;
    }
    let mut body = BinWriter::new();
    match message.core {
        CoreMessage::PreVote {
            term,
            last_index,
            last_term,
            round,
        } => {
            body.push_u8(CORE_PRE_VOTE);
            body.push_u64(term);
            body.push_u64(last_index);
            body.push_u64(last_term);
            body.push_u64(round);
        }
        CoreMessage::PreVoteReply {
            term,
            granted,
            round,
        } => {
            body.push_u8(CORE_PRE_VOTE_REPLY);
            body.push_u64(term);
            body.push_bool(granted);
            body.push_u64(round);
        }
        CoreMessage::Vote {
            term,
            last_index,
            last_term,
        } => {
            body.push_u8(CORE_VOTE);
            body.push_u64(term);
            body.push_u64(last_index);
            body.push_u64(last_term);
        }
        CoreMessage::VoteReply { term, granted } => {
            body.push_u8(CORE_VOTE_REPLY);
            body.push_u64(term);
            body.push_bool(granted);
        }
        CoreMessage::Append {
            term,
            prev_index,
            prev_term,
            entries,
            commit,
            epoch,
        } => {
            body.push_u8(CORE_APPEND);
            body.push_u64(term);
            body.push_u64(prev_index);
            body.push_u64(prev_term);
            body.push_u64(entries);
            body.push_u64(commit);
            body.push_u64(epoch);
        }
        CoreMessage::AppendReply {
            term,
            outcome,
            epoch,
        } => {
            body.push_u8(CORE_APPEND_REPLY);
            body.push_u64(term);
            body.push_u64(epoch);
            match outcome {
                AppendOutcome::Accepted { index } => {
                    body.push_u8(APPEND_ACCEPTED);
                    body.push_u64(index);
                }
                AppendOutcome::Rejected { probe, hint } => {
                    body.push_u8(APPEND_REJECTED);
                    body.push_u64(probe);
                    body.push_u64(hint);
                }
            }
        }
    }
    let count = u32::try_from(message.entries.len()).ok()?;
    body.push_u32(count);
    for entry in &message.entries {
        if entry.payload.len() > MAX_ENTRY_PAYLOAD_BYTES {
            return None;
        }
        body.push_u64(entry.index);
        body.push_u64(entry.term);
        body.push_u64(entry.event_time);
        let payload_len = u32::try_from(entry.payload.len()).ok()?;
        body.push_u32(payload_len);
        body.buf.extend_from_slice(&entry.payload);
        if body.buf.len() > MAX_FRAME_BYTES {
            return None;
        }
    }
    let body_bytes = body.finish()?;
    let total = body_bytes.len().checked_add(4)?;
    if total > MAX_FRAME_BYTES {
        return None;
    }
    let mut framed = Vec::with_capacity(total);
    framed.extend_from_slice(&u32::try_from(body_bytes.len()).ok()?.to_le_bytes());
    framed.extend_from_slice(&body_bytes);
    Some(framed)
}

/// Decodes a length-prefixed nonproduction [`CustomMessage`] strictly.
pub(super) fn decode_custom_message_framed(bytes: &[u8]) -> Option<CustomMessage> {
    if bytes.len() > MAX_FRAME_BYTES {
        return None;
    }
    let mut outer = BinReader::new(bytes);
    let body_len = usize::try_from(outer.u32()?).ok()?;
    if body_len > MAX_FRAME_BYTES {
        return None;
    }
    let body = outer.take(body_len)?;
    outer.ensure_empty()?;

    let mut r = BinReader::new(body);
    let core = match r.u8()? {
        CORE_PRE_VOTE => CoreMessage::PreVote {
            term: r.u64()?,
            last_index: r.u64()?,
            last_term: r.u64()?,
            round: r.u64()?,
        },
        CORE_PRE_VOTE_REPLY => CoreMessage::PreVoteReply {
            term: r.u64()?,
            granted: r.bool()?,
            round: r.u64()?,
        },
        CORE_VOTE => CoreMessage::Vote {
            term: r.u64()?,
            last_index: r.u64()?,
            last_term: r.u64()?,
        },
        CORE_VOTE_REPLY => CoreMessage::VoteReply {
            term: r.u64()?,
            granted: r.bool()?,
        },
        CORE_APPEND => CoreMessage::Append {
            term: r.u64()?,
            prev_index: r.u64()?,
            prev_term: r.u64()?,
            entries: r.u64()?,
            commit: r.u64()?,
            epoch: r.u64()?,
        },
        CORE_APPEND_REPLY => {
            let term = r.u64()?;
            let epoch = r.u64()?;
            let outcome = match r.u8()? {
                APPEND_ACCEPTED => AppendOutcome::Accepted { index: r.u64()? },
                APPEND_REJECTED => AppendOutcome::Rejected {
                    probe: r.u64()?,
                    hint: r.u64()?,
                },
                _ => return None,
            };
            CoreMessage::AppendReply {
                term,
                outcome,
                epoch,
            }
        }
        _ => return None,
    };

    let count = usize::try_from(r.u32()?).ok()?;
    if count > MAX_ENTRIES_PER_APPEND || count > r.rem.len() / 28 {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let index = r.u64()?;
        let term = r.u64()?;
        let event_time = r.u64()?;
        let payload = r.bytes(MAX_ENTRY_PAYLOAD_BYTES)?;
        entries.push(Entry {
            index,
            term,
            event_time,
            payload,
        });
    }
    r.ensure_empty()?;
    Some(CustomMessage { core, entries })
}

/// Wraps a [`CustomMessage`] with the real [`karyos_cluster::peer_frame`] header.
pub(super) fn wrap_peer_frame(
    cluster: ClusterId,
    sender: NodeId,
    message: &CustomMessage,
) -> Option<Vec<u8>> {
    let header = encode_header(cluster, u64::from(sender));
    let payload = encode_custom_message_framed(message)?;
    let total = header.len().checked_add(payload.len())?;
    if total > MAX_FRAME_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    Some(out)
}

/// Passes `bytes` through the real [`PeerGate`] and decodes the inner message.
pub(super) fn admit_and_decode_peer_frame(
    gate: &mut PeerGate,
    bytes: &[u8],
) -> (Admission, Option<(NodeId, CustomMessage)>) {
    let (admission, frame_opt) = gate.admit_frame(bytes);
    let Some(frame) = frame_opt else {
        return (admission, None);
    };
    let Ok(sender) = NodeId::try_from(frame.node) else {
        return (Admission::Dropped, None);
    };
    let Some(message) = decode_custom_message_framed(frame.payload) else {
        return (Admission::Dropped, None);
    };
    (admission, Some((sender, message)))
}

// ============================================================================
// IPC types and encoding (parent <-> child over anonymous pipes)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SpawnMode {
    Fresh,
    Reopen,
}

impl SpawnMode {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Reopen => "reopen",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NodeStatus {
    pub(super) pid: u32,
    pub(super) node_id: NodeId,
    pub(super) is_up: bool,
    pub(super) halted: bool,
    pub(super) early_sends: u64,
    pub(super) term: u64,
    pub(super) leads: bool,
    pub(super) received: Option<u64>,
    pub(super) committed: Option<u64>,
    pub(super) applied: Option<u64>,
    pub(super) apply_count: u64,
    pub(super) gate_dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NodeDump {
    pub(super) status: NodeStatus,
    pub(super) history: Vec<AppliedOp>,
    pub(super) identities: Vec<(u64, u64, u64)>,
    pub(super) kinds: Vec<(u64, EntryKind)>,
    pub(super) sessions_encoded: Vec<u8>,
    pub(super) disk_manifest_hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WireAnswer {
    Applied(Vec<u8>),
    Retained(Vec<u8>),
    Duplicate,
    ReplyTooLarge,
    SessionExpired,
    WindowFull,
    PayloadMismatch,
    Unknown,
    OutOfOrder(u64),
}

impl From<&Answer> for WireAnswer {
    fn from(answer: &Answer) -> Self {
        match answer {
            Answer::Applied(b) => Self::Applied(b.clone()),
            Answer::Retained(b) => Self::Retained(b.clone()),
            Answer::Duplicate => Self::Duplicate,
            Answer::ReplyTooLarge => Self::ReplyTooLarge,
            Answer::SessionExpired => Self::SessionExpired,
            Answer::WindowFull => Self::WindowFull,
            Answer::PayloadMismatch => Self::PayloadMismatch,
            Answer::Unknown => Self::Unknown,
            // The probe activates no version and stops no cluster.
            Answer::Refused(refusal) => panic!("{refusal}"),
            Answer::OutOfOrder { expected } => Self::OutOfOrder(*expected),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WireClientReply {
    Registered {
        epoch: u64,
    },
    RegisterRefused,
    NotLeader {
        leader: Option<NodeId>,
    },
    Answer {
        request: Request,
        answer: WireAnswer,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WireOutboxItem {
    PeerFrame {
        to: NodeId,
        frame: Vec<u8>,
    },
    ClientReply {
        to: NodeId,
        reply: WireClientReply,
    },
    ForwardRegister {
        to: NodeId,
        client: NodeId,
    },
    ForwardRequest {
        to: NodeId,
        client: NodeId,
        request: Request,
        command: Vec<u8>,
    },
    Relay {
        to: NodeId,
        client: NodeId,
        reply: WireClientReply,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum IpcCommand {
    Handshake,
    Tick {
        now: u64,
    },
    DeliverPeer {
        from: NodeId,
        frame: Vec<u8>,
    },
    DeliverForwardRegister {
        from: NodeId,
        client: NodeId,
    },
    DeliverForwardRequest {
        from: NodeId,
        client: NodeId,
        request: Request,
        command: Vec<u8>,
    },
    DeliverRelay {
        from: NodeId,
        client: NodeId,
        reply: WireClientReply,
    },
    RegisterClient {
        client: NodeId,
    },
    Propose {
        client: NodeId,
        request: Request,
        payload: Vec<u8>,
    },
    Status,
    Dump,
    Shutdown,
}

impl IpcCommand {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Handshake => "handshake",
            Self::Tick { .. } => "tick",
            Self::DeliverPeer { .. } => "deliver_peer",
            Self::DeliverForwardRegister { .. } => "deliver_forward_register",
            Self::DeliverForwardRequest { .. } => "deliver_forward_request",
            Self::DeliverRelay { .. } => "deliver_relay",
            Self::RegisterClient { .. } => "register_client",
            Self::Propose { .. } => "propose",
            Self::Status => "status",
            Self::Dump => "dump",
            Self::Shutdown => "shutdown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum IpcResponse {
    HandshakeAck {
        pid: u32,
        node_id: NodeId,
        dir: String,
        mode_is_fresh: bool,
        cluster_id: [u8; 32],
        status: NodeStatus,
        pre_open_manifest_hash: u64,
    },
    Step {
        status: NodeStatus,
        outbox: Vec<WireOutboxItem>,
    },
    DeliverPeer {
        admitted: bool,
        gate_dropped: u64,
        status: NodeStatus,
        outbox: Vec<WireOutboxItem>,
    },
    Status(NodeStatus),
    Dump(NodeDump),
    ShutdownAck,
    Error(String),
}

fn write_request(w: &mut BinWriter, req: Request) {
    w.push_u64(req.client);
    w.push_u64(req.epoch);
    w.push_u64(req.sequence);
    w.push_u64(req.lowest_unanswered);
}

fn read_request(r: &mut BinReader<'_>) -> Option<Request> {
    Some(Request::new(r.u64()?, r.u64()?, r.u64()?, r.u64()?))
}

fn write_status(w: &mut BinWriter, s: &NodeStatus) {
    w.push_u32(s.pid);
    w.push_u32(s.node_id);
    w.push_bool(s.is_up);
    w.push_bool(s.halted);
    w.push_u64(s.early_sends);
    w.push_u64(s.term);
    w.push_bool(s.leads);
    w.push_opt_u64(s.received);
    w.push_opt_u64(s.committed);
    w.push_opt_u64(s.applied);
    w.push_u64(s.apply_count);
    w.push_u64(s.gate_dropped);
}

fn read_status(r: &mut BinReader<'_>) -> Option<NodeStatus> {
    Some(NodeStatus {
        pid: r.u32()?,
        node_id: r.u32()?,
        is_up: r.bool()?,
        halted: r.bool()?,
        early_sends: r.u64()?,
        term: r.u64()?,
        leads: r.bool()?,
        received: r.opt_u64()?,
        committed: r.opt_u64()?,
        applied: r.opt_u64()?,
        apply_count: r.u64()?,
        gate_dropped: r.u64()?,
    })
}

fn write_answer(w: &mut BinWriter, answer: &WireAnswer) -> Option<()> {
    match answer {
        WireAnswer::Applied(b) => {
            w.push_u8(0);
            w.push_bytes(b)?;
        }
        WireAnswer::Retained(b) => {
            w.push_u8(1);
            w.push_bytes(b)?;
        }
        WireAnswer::Duplicate => w.push_u8(2),
        WireAnswer::ReplyTooLarge => w.push_u8(3),
        WireAnswer::SessionExpired => w.push_u8(4),
        WireAnswer::WindowFull => w.push_u8(5),
        WireAnswer::PayloadMismatch => w.push_u8(6),
        WireAnswer::Unknown => w.push_u8(7),
        WireAnswer::OutOfOrder(expected) => {
            w.push_u8(8);
            w.push_u64(*expected);
        }
    }
    Some(())
}

fn read_answer(r: &mut BinReader<'_>) -> Option<WireAnswer> {
    Some(match r.u8()? {
        0 => WireAnswer::Applied(r.bytes(1024)?),
        1 => WireAnswer::Retained(r.bytes(1024)?),
        2 => WireAnswer::Duplicate,
        3 => WireAnswer::ReplyTooLarge,
        4 => WireAnswer::SessionExpired,
        5 => WireAnswer::WindowFull,
        6 => WireAnswer::PayloadMismatch,
        7 => WireAnswer::Unknown,
        8 => WireAnswer::OutOfOrder(r.u64()?),
        _ => return None,
    })
}

fn write_client_reply(w: &mut BinWriter, reply: &WireClientReply) -> Option<()> {
    match reply {
        WireClientReply::Registered { epoch } => {
            w.push_u8(0);
            w.push_u64(*epoch);
        }
        WireClientReply::RegisterRefused => {
            w.push_u8(1);
        }
        WireClientReply::NotLeader { leader } => {
            w.push_u8(2);
            w.push_opt_u32(*leader);
        }
        WireClientReply::Answer { request, answer } => {
            w.push_u8(3);
            write_request(w, *request);
            write_answer(w, answer)?;
        }
    }
    Some(())
}

fn read_client_reply(r: &mut BinReader<'_>) -> Option<WireClientReply> {
    Some(match r.u8()? {
        0 => WireClientReply::Registered { epoch: r.u64()? },
        1 => WireClientReply::RegisterRefused,
        2 => WireClientReply::NotLeader {
            leader: r.opt_u32()?,
        },
        3 => WireClientReply::Answer {
            request: read_request(r)?,
            answer: read_answer(r)?,
        },
        _ => return None,
    })
}

fn write_outbox(w: &mut BinWriter, items: &[WireOutboxItem]) -> Option<()> {
    if items.len() > MAX_FRAMES_PER_RESPONSE {
        return None;
    }
    w.push_u32(u32::try_from(items.len()).ok()?);
    for item in items {
        match item {
            WireOutboxItem::PeerFrame { to, frame } => {
                w.push_u8(0);
                w.push_u32(*to);
                w.push_bytes(frame)?;
            }
            WireOutboxItem::ClientReply { to, reply } => {
                w.push_u8(1);
                w.push_u32(*to);
                write_client_reply(w, reply)?;
            }
            WireOutboxItem::ForwardRegister { to, client } => {
                w.push_u8(2);
                w.push_u32(*to);
                w.push_u32(*client);
            }
            WireOutboxItem::ForwardRequest {
                to,
                client,
                request,
                command,
            } => {
                w.push_u8(3);
                w.push_u32(*to);
                w.push_u32(*client);
                write_request(w, *request);
                w.push_bytes(command)?;
            }
            WireOutboxItem::Relay { to, client, reply } => {
                w.push_u8(4);
                w.push_u32(*to);
                w.push_u32(*client);
                write_client_reply(w, reply)?;
            }
        }
    }
    Some(())
}

fn read_outbox(r: &mut BinReader<'_>) -> Option<Vec<WireOutboxItem>> {
    let count = usize::try_from(r.u32()?).ok()?;
    if count > MAX_FRAMES_PER_RESPONSE {
        return None;
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let item = match r.u8()? {
            0 => WireOutboxItem::PeerFrame {
                to: r.u32()?,
                frame: r.bytes(MAX_FRAME_BYTES)?,
            },
            1 => WireOutboxItem::ClientReply {
                to: r.u32()?,
                reply: read_client_reply(r)?,
            },
            2 => WireOutboxItem::ForwardRegister {
                to: r.u32()?,
                client: r.u32()?,
            },
            3 => WireOutboxItem::ForwardRequest {
                to: r.u32()?,
                client: r.u32()?,
                request: read_request(r)?,
                command: r.bytes(1024)?,
            },
            4 => WireOutboxItem::Relay {
                to: r.u32()?,
                client: r.u32()?,
                reply: read_client_reply(r)?,
            },
            _ => return None,
        };
        items.push(item);
    }
    Some(items)
}

pub(super) fn encode_command_ipc(cmd: &IpcCommand) -> Option<Vec<u8>> {
    let mut w = BinWriter::new();
    match cmd {
        IpcCommand::Handshake => w.push_u8(0),
        IpcCommand::Tick { now } => {
            w.push_u8(1);
            w.push_u64(*now);
        }
        IpcCommand::DeliverPeer { from, frame } => {
            w.push_u8(2);
            w.push_u32(*from);
            w.push_bytes(frame)?;
        }
        IpcCommand::DeliverForwardRegister { from, client } => {
            w.push_u8(3);
            w.push_u32(*from);
            w.push_u32(*client);
        }
        IpcCommand::DeliverForwardRequest {
            from,
            client,
            request,
            command,
        } => {
            w.push_u8(4);
            w.push_u32(*from);
            w.push_u32(*client);
            write_request(&mut w, *request);
            w.push_bytes(command)?;
        }
        IpcCommand::DeliverRelay {
            from,
            client,
            reply,
        } => {
            w.push_u8(5);
            w.push_u32(*from);
            w.push_u32(*client);
            write_client_reply(&mut w, reply)?;
        }
        IpcCommand::RegisterClient { client } => {
            w.push_u8(6);
            w.push_u32(*client);
        }
        IpcCommand::Propose {
            client,
            request,
            payload,
        } => {
            w.push_u8(7);
            w.push_u32(*client);
            write_request(&mut w, *request);
            w.push_bytes(payload)?;
        }
        IpcCommand::Status => w.push_u8(8),
        IpcCommand::Dump => w.push_u8(9),
        IpcCommand::Shutdown => w.push_u8(10),
    }
    w.finish()
}

pub(super) fn decode_command_ipc(bytes: &[u8]) -> Option<IpcCommand> {
    let mut r = BinReader::new(bytes);
    let cmd = match r.u8()? {
        0 => IpcCommand::Handshake,
        1 => IpcCommand::Tick { now: r.u64()? },
        2 => IpcCommand::DeliverPeer {
            from: r.u32()?,
            frame: r.bytes(MAX_FRAME_BYTES)?,
        },
        3 => IpcCommand::DeliverForwardRegister {
            from: r.u32()?,
            client: r.u32()?,
        },
        4 => IpcCommand::DeliverForwardRequest {
            from: r.u32()?,
            client: r.u32()?,
            request: read_request(&mut r)?,
            command: r.bytes(1024)?,
        },
        5 => IpcCommand::DeliverRelay {
            from: r.u32()?,
            client: r.u32()?,
            reply: read_client_reply(&mut r)?,
        },
        6 => IpcCommand::RegisterClient { client: r.u32()? },
        7 => IpcCommand::Propose {
            client: r.u32()?,
            request: read_request(&mut r)?,
            payload: r.bytes(1024)?,
        },
        8 => IpcCommand::Status,
        9 => IpcCommand::Dump,
        10 => IpcCommand::Shutdown,
        _ => return None,
    };
    r.ensure_empty()?;
    Some(cmd)
}

pub(super) fn encode_response_ipc(resp: &IpcResponse) -> Option<Vec<u8>> {
    let mut w = BinWriter::new();
    match resp {
        IpcResponse::HandshakeAck {
            pid,
            node_id,
            dir,
            mode_is_fresh,
            cluster_id,
            status,
            pre_open_manifest_hash,
        } => {
            w.push_u8(0);
            w.push_u32(*pid);
            w.push_u32(*node_id);
            w.push_str(dir)?;
            w.push_bool(*mode_is_fresh);
            w.buf.extend_from_slice(cluster_id);
            write_status(&mut w, status);
            w.push_u64(*pre_open_manifest_hash);
        }
        IpcResponse::Step { status, outbox } => {
            w.push_u8(1);
            write_status(&mut w, status);
            write_outbox(&mut w, outbox)?;
        }
        IpcResponse::DeliverPeer {
            admitted,
            gate_dropped,
            status,
            outbox,
        } => {
            w.push_u8(2);
            w.push_bool(*admitted);
            w.push_u64(*gate_dropped);
            write_status(&mut w, status);
            write_outbox(&mut w, outbox)?;
        }
        IpcResponse::Status(status) => {
            w.push_u8(3);
            write_status(&mut w, status);
        }
        IpcResponse::Dump(dump) => {
            w.push_u8(4);
            write_status(&mut w, &dump.status);
            w.push_u32(u32::try_from(dump.history.len()).ok()?);
            for op in &dump.history {
                w.push_u64(op.ordinal);
                w.push_u64(op.client);
                w.push_u64(op.op_id);
                w.push_u64(op.tag);
                w.push_u64(op.term);
                w.push_u64(op.index);
            }
            w.push_u32(u32::try_from(dump.identities.len()).ok()?);
            for &(idx, term, digest) in &dump.identities {
                w.push_u64(idx);
                w.push_u64(term);
                w.push_u64(digest);
            }
            w.push_u32(u32::try_from(dump.kinds.len()).ok()?);
            for &(idx, kind) in &dump.kinds {
                w.push_u64(idx);
                w.push_u8(kind as u8);
            }
            w.push_bytes(&dump.sessions_encoded)?;
            w.push_u64(dump.disk_manifest_hash);
        }
        IpcResponse::ShutdownAck => w.push_u8(5),
        IpcResponse::Error(msg) => {
            w.push_u8(6);
            w.push_str(msg)?;
        }
    }
    w.finish()
}

pub(super) fn decode_response_ipc(bytes: &[u8]) -> Option<IpcResponse> {
    let mut r = BinReader::new(bytes);
    let resp = match r.u8()? {
        0 => {
            let pid = r.u32()?;
            let node_id = r.u32()?;
            let dir = r.string(4096)?;
            let mode_is_fresh = r.bool()?;
            let cluster_id: [u8; 32] = r.take(32)?.try_into().ok()?;
            let status = read_status(&mut r)?;
            let pre_open_manifest_hash = r.u64()?;
            IpcResponse::HandshakeAck {
                pid,
                node_id,
                dir,
                mode_is_fresh,
                cluster_id,
                status,
                pre_open_manifest_hash,
            }
        }
        1 => IpcResponse::Step {
            status: read_status(&mut r)?,
            outbox: read_outbox(&mut r)?,
        },
        2 => IpcResponse::DeliverPeer {
            admitted: r.bool()?,
            gate_dropped: r.u64()?,
            status: read_status(&mut r)?,
            outbox: read_outbox(&mut r)?,
        },
        3 => IpcResponse::Status(read_status(&mut r)?),
        4 => {
            let status = read_status(&mut r)?;
            let count = usize::try_from(r.u32()?).ok()?;
            if count > 4096 {
                return None;
            }
            let mut history = Vec::with_capacity(count);
            for _ in 0..count {
                history.push(AppliedOp {
                    ordinal: r.u64()?,
                    client: r.u64()?,
                    op_id: r.u64()?,
                    tag: r.u64()?,
                    term: r.u64()?,
                    index: r.u64()?,
                });
            }
            let id_count = usize::try_from(r.u32()?).ok()?;
            if id_count > 4096 {
                return None;
            }
            let mut identities = Vec::with_capacity(id_count);
            for _ in 0..id_count {
                identities.push((r.u64()?, r.u64()?, r.u64()?));
            }
            let kind_count = usize::try_from(r.u32()?).ok()?;
            if kind_count > 4096 {
                return None;
            }
            let mut kinds = Vec::with_capacity(kind_count);
            for _ in 0..kind_count {
                kinds.push((r.u64()?, EntryKind::from_u8(r.u8()?)?));
            }
            let sessions_encoded = r.bytes(MAX_FRAME_BYTES)?;
            let disk_manifest_hash = r.u64()?;
            IpcResponse::Dump(NodeDump {
                status,
                history,
                identities,
                kinds,
                sessions_encoded,
                disk_manifest_hash,
            })
        }
        5 => IpcResponse::ShutdownAck,
        6 => IpcResponse::Error(r.string(4096)?),
        _ => return None,
    };
    r.ensure_empty()?;
    Some(resp)
}

// ============================================================================
// Authenticated bounded line framing (prevents libtest text corruption)
// ============================================================================

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn hex_decode(s: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(2) || raw.len() / 2 > max_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub(super) fn format_auth_line(nonce: u64, payload: &[u8]) -> String {
    format!(
        "{LINE_PREFIX}:{nonce:016x}:{}:{}\n",
        payload.len(),
        hex_encode(payload)
    )
}

/// Parses an authenticated line. Returns `None` if the line does not start with
/// `KPF1:` (e.g. libtest banner text), or `Some(Ok(bytes))` / `Some(Err(...))`
/// when it carries the protocol prefix.
pub(super) fn parse_auth_line(line: &str, expected_nonce: u64) -> Option<Result<Vec<u8>, String>> {
    let rest = line.strip_prefix("KPF1:")?;
    let mut parts = rest.splitn(3, ':');
    let Some(nonce_str) = parts.next() else {
        return Some(Err("missing nonce".to_owned()));
    };
    let Some(len_str) = parts.next() else {
        return Some(Err("missing length".to_owned()));
    };
    let Some(hex_str) = parts.next() else {
        return Some(Err("missing payload".to_owned()));
    };
    let Ok(nonce) = u64::from_str_radix(nonce_str, 16) else {
        return Some(Err("invalid nonce".to_owned()));
    };
    if nonce != expected_nonce {
        return Some(Err("nonce mismatch".to_owned()));
    }
    let Ok(declared_len) = len_str.parse::<usize>() else {
        return Some(Err(format!("invalid length {len_str:?}")));
    };
    if declared_len > MAX_FRAME_BYTES {
        return Some(Err(format!(
            "declared length {declared_len} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})"
        )));
    }
    let Some(bytes) = hex_decode(hex_str, MAX_FRAME_BYTES) else {
        return Some(Err("invalid hex payload".to_owned()));
    };
    if bytes.len() != declared_len {
        return Some(Err(format!(
            "length mismatch: declared {declared_len}, decoded {}",
            bytes.len()
        )));
    }
    Some(Ok(bytes))
}

/// Reads a single `\n`-terminated line into `out` with a strict byte bound.
/// Returns `Ok(false)` on clean EOF.
pub(super) fn read_bounded_line(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<bool, String> {
    out.clear();
    loop {
        let available = reader.fill_buf().map_err(|e| format!("read error: {e}"))?;
        if available.is_empty() {
            return Ok(!out.is_empty());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                return Err(format!("line exceeded bound {max_bytes} bytes"));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(true);
        }
        let len = available.len();
        if out.len().saturating_add(len) > max_bytes {
            return Err(format!("line exceeded bound {max_bytes} bytes"));
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}
