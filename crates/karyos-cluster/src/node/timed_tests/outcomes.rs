// SPDX-License-Identifier: Apache-2.0

//! One outcome for all that a node with an output took, whatever room its
//! caller leaves (ADR-0152 section 5, karyos#1717): server 1 of three, whose
//! others are played by the test.

#[path = "../../../tests/frames/values.rs"]
mod values;

use std::num::{NonZeroU16, NonZeroU32};

use karyos_codec::ENVELOPE_LENGTH;
use values::{ClientMessage, clients, frame_of};

use super::*;
use crate::backlog::Pressure;
use crate::cluster_identity::ClusterId;
use crate::consensus::AppendOutcome;
use crate::guards::{GuardBounds, GuardEntry};
use crate::membership::{Membership, MembershipEntry};
use crate::node::{NodeFault, SnapshotTooLarge, fnv1a};
use crate::output::{LEAST_CLIENTS, NodeOutput, OutputSizes};
use crate::peer_codec::{
    AnswerCode, AppendEntry, AppendHead, AppendReply, MAX_TAIL, NotProposed, PeerMessage,
    PreVoteReply, RegisterRefusal, RelayNotProposed, RelayRegistered, ServerId, Token, VoteReply,
    decode_frame, encode_append_frame, encode_frame,
};
use crate::peer_frame::PEER_HEADER_LEN;
use crate::persistent::{
    ClientError, Left, NotTaken, PersistentConfig, PersistentError, PersistentNode, ReceiveError,
    SNAPSHOTS_DIR,
};
use crate::service::{
    CoordinatedStop, MAX_COMMAND, RestoreRefused, ServicePart, SessionBounds, SnapshotFull,
};
use crate::snapshot::{Section, SectionKind, SnapshotStore};
use crate::snapshot_stream::write_stream;

const CLUSTER: ClusterId = ClusterId([7; 32]);
/// A client whose number is no server's anywhere.
const OWN: u64 = 1 << 40;
/// The longest reply there is, which fills the least room of the clients.
const LONGEST: usize = MAX_TAIL;
/// The room of an unknown outcome of a request.
const UNKNOWN: usize = 83;

/// Its reply has as many bytes as its command says. After a command of 6
/// bytes those of 7 need version 2, as those of 5 always do.
#[derive(Debug, Clone, Default)]
struct Echo {
    locked: bool,
    commands: usize,
    /// Of every command, in their order.
    digest: u64,
}

impl ClusteredService for Echo {
    fn on_command(
        &mut self,
        context: &mut Context<'_>,
        client: u64,
        command: &[u8],
        reply: &mut [u8],
    ) -> Option<usize> {
        self.locked |= command.len() == 6;
        self.commands += 1;
        for word in [context.index(), context.log_time(), client, fnv1a(command)] {
            self.digest = (self.digest ^ word).wrapping_mul(0x0100_0000_01b3);
        }
        let length = usize::try_from(u32::from_le_bytes(command[..4].try_into().unwrap())).unwrap();
        reply[..length].fill(9);
        Some(length)
    }

    fn required_version(&self, command: &[u8]) -> Option<u32> {
        Some(match command.len() {
            5 => 2,
            7 if self.locked => 2,
            _ => 1,
        })
    }

    fn supported_version(&self) -> u32 {
        2
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}

    fn snapshot(&self, parts: &mut ServiceSnapshot) -> Result<(), SnapshotFull> {
        let commands = self.commands as u64;
        parts.part(
            1,
            1,
            &[commands, self.digest].map(u64::to_le_bytes).concat(),
        )
    }

    fn restore(&mut self, parts: &[ServicePart<'_>]) -> Result<(), RestoreRefused> {
        let (commands, digest) = parts[0].bytes.split_at(8);
        self.commands = u64::from_le_bytes(commands.try_into().unwrap()) as usize;
        self.digest = u64::from_le_bytes(digest.try_into().unwrap());
        Ok(())
    }
}

fn server(id: NodeId) -> ServerId {
    ServerId::new(id).unwrap()
}

fn token(number: u64) -> Token {
    Token((u128::from(number) << 64 | 0xabcd).to_le_bytes())
}

/// Server 1, with the least output and room for the longest reply.
fn settings(largest_frame: usize, reply: usize) -> PersistentConfig {
    let container = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(3)
            .with_window(8)
            .with_response_bytes(u32::try_from(reply).unwrap()),
    );
    PersistentConfig {
        id: 1,
        voters: vec![1, 2, 3],
        identity: CLUSTER,
        geometry: geometry(),
        timed: TimedConfig {
            profile: SAME_HOST,
            limits: Limits::W2,
            largest_frame,
            container,
            backlog: BacklogLimits::of(&container),
        },
        snapshots: SnapshotConfig::default().with_every_entries(1 << 40),
        part_bytes: 64,
        parts: 1,
        largest_snapshot: 1 << 30,
        output: OutputSizes::least(3, largest_frame).unwrap(),
    }
}

type Echoes = PersistentNode<Echo, Faulty>;

/// What server 1 has in `output` for clients of other servers.
fn shared(output: &NodeOutput) -> Vec<(ServerId, ClientMessage)> {
    values::shared(output, CLUSTER, 1)
}

struct One {
    node: Echoes,
    output: NodeOutput,
    /// The core's frames of the output that the others have seen.
    seen: usize,
    now: u64,
    /// What each of the others has of the leader's log, by its number.
    last: [u64; 4],
    /// They say that they have no entry above this one.
    cap: u64,
    clients: Vec<ClientMessage>,
    shared: Vec<(ServerId, ClientMessage)>,
    config: PersistentConfig,
    disk: Faulty,
    root: Root,
}

impl One {
    fn new(config: PersistentConfig) -> Self {
        let (root, disk) = (Root::new(), Faulty::new());
        let node =
            PersistentNode::create((disk.clone(), &root.server(1)), Echo::default(), &config)
                .unwrap();
        Self {
            node,
            output: NodeOutput::try_new(config.output).unwrap(),
            seen: 0,
            now: 0,
            last: [0; 4],
            cap: u64::MAX,
            clients: Vec::new(),
            shared: Vec::new(),
            config,
            disk,
            root,
        }
    }

    /// A leader with a session of [`OWN`]: its epoch.
    fn leader() -> (Self, u64) {
        Self::leader_of(settings(LARGEST_FRAME, LONGEST))
    }

    fn leader_of(config: PersistentConfig) -> (Self, u64) {
        let mut one = Self::new(config);
        one.elect();
        let epoch = one.session();
        (one, epoch)
    }

    fn session(&mut self) -> u64 {
        let _ = self.node.register(OWN, token(0), &mut self.output).unwrap();
        self.run(5);
        self.clear_clients();
        let got = self.clients.pop().unwrap();
        assert_eq!((got.client, got.token), (OWN, token(0)));
        match got.message {
            Delivery::Registered { epoch } => epoch,
            other => panic!("not registered: {other:?}"),
        }
    }

    fn core(&self) -> &Custom {
        self.node.node().core().unwrap()
    }

    fn leads(&self) -> bool {
        self.core().leads()
    }

    fn last_index(&self) -> u64 {
        self.core().received().unwrap()
    }

    fn commands(&self) -> usize {
        self.node.node().container().service().commands
    }

    fn applied(&self) -> u64 {
        self.node.node().container().applied().unwrap()
    }

    fn tick(&mut self) -> Left {
        self.now += MS;
        let sample = ClockSample {
            monotonic_ns: self.now,
            event_time_ns: EPOCH + self.now,
        };
        self.node.tick(sample, &mut self.output).unwrap()
    }

    fn receive(&mut self, from: NodeId, message: &PeerMessage<'_>) {
        let mut frame = [0; 256];
        let length = encode_frame(CLUSTER, server(from), message, &mut frame).unwrap();
        let _ = self
            .node
            .receive(server(from), &frame[..length], &mut self.output)
            .unwrap();
    }

    /// What server `from` answers to `frame`.
    fn answer(&mut self, from: NodeId, frame: &[u8]) -> Option<PeerMessage<'static>> {
        Some(match decode_frame(CLUSTER, server(1), frame).unwrap() {
            PeerMessage::PreVote(asked) => PeerMessage::PreVoteReply(PreVoteReply {
                term: asked.term,
                round: asked.round,
                granted: true,
            }),
            PeerMessage::Vote(asked) => PeerMessage::VoteReply(VoteReply {
                term: asked.term,
                granted: true,
            }),
            PeerMessage::Append(append) => {
                let (head, cap) = (append.head, self.cap);
                let last = &mut self.last[from as usize];
                let outcome = if head.prev_index > *last {
                    AppendOutcome::Rejected {
                        probe: head.prev_index,
                        hint: *last,
                    }
                } else {
                    let index = (head.prev_index + append.entries.len() as u64).min(cap);
                    *last = (*last).max(index);
                    AppendOutcome::Accepted { index }
                };
                PeerMessage::AppendReply(AppendReply {
                    term: head.term,
                    epoch: head.epoch,
                    outcome,
                })
            }
            _ => return None,
        })
    }

    /// The others answer until there is nothing new. Nothing is cleared.
    fn exchange(&mut self) {
        while self.exchange_once() {}
    }

    /// The others answer what they have not seen, if there is any.
    fn exchange_once(&mut self) -> bool {
        let new = self.unseen();
        let found = !new.is_empty();
        for (to, frame) in new {
            if let Some(answer) = self.answer(to, &frame) {
                self.receive(to, &answer);
            }
        }
        found
    }

    /// The core's frames that the others have not seen, which they now have.
    fn unseen(&mut self) -> Vec<(NodeId, Vec<u8>)> {
        let new: Vec<(NodeId, Vec<u8>)> = self
            .output
            .peers()
            .filter(|(_, frame)| {
                let message = decode_frame(CLUSTER, server(1), frame).unwrap();
                values::value_of(&message).is_none()
            })
            .skip(self.seen)
            .map(|(to, frame)| (to.get(), frame.to_vec()))
            .collect();
        self.seen += new.len();
        new
    }

    /// Ticks, with the frames taken and what is the clients' left there.
    fn run(&mut self, ticks: u64) {
        for _ in 0..ticks {
            let _ = self.tick();
            self.exchange();
            if shared(&self.output).is_empty() {
                self.clear_peers();
            }
        }
    }

    fn elect(&mut self) {
        for _ in 0..5_000 {
            if self.leads() {
                self.run(5);
                return;
            }
            let _ = self.tick();
            self.exchange();
            self.clear_peers();
        }
        panic!("it does not lead");
    }

    /// Ticks until it leads and has sent its first appends: to whom, how many
    /// ticks after the call in which it began, and how often it read the disk
    /// from that call on.
    fn begins(&mut self) -> (Vec<NodeId>, usize, u64) {
        const MANY: u64 = 1 << 40;
        while !self.leads() {
            let new = self.unseen();
            self.clear_peers();
            if new.is_empty() {
                let _ = self.tick();
            }
            for (to, frame) in new {
                if let Some(answer) = self.answer(to, &frame) {
                    self.disk.left.store(MANY, Ordering::Relaxed);
                    self.receive(to, &answer);
                }
                if self.leads() {
                    break;
                }
            }
        }
        let mut ticks = 0;
        while self.output.peers().next().is_none() {
            let _ = self.tick();
            ticks += 1;
            assert!(ticks < 100);
        }
        let left = self.disk.left.swap(u64::MAX, Ordering::Relaxed);
        let told = self.output.peers().map(|(to, frame)| {
            let message = decode_frame(CLUSTER, server(1), frame).unwrap();
            assert!(matches!(message, PeerMessage::Append(_)));
            to.get()
        });
        (told.collect(), ticks, MANY - left)
    }

    /// Closed and opened again.
    fn reopened(self) -> Self {
        self.node.close().finish().unwrap();
        let at = (self.disk.clone(), &*self.root.server(1));
        let node = PersistentNode::open(at, Echo::default(), &self.config).unwrap();
        Self {
            node,
            output: NodeOutput::try_new(self.config.output).unwrap(),
            seen: 0,
            ..self
        }
    }

    fn clear_clients(&mut self) {
        self.clients.extend(clients(&self.output));
        self.output.clear_clients();
    }

    fn clear_peers(&mut self) {
        self.shared.extend(shared(&self.output));
        self.output.clear_peers();
        self.seen = 0;
    }

    fn request(&mut self, epoch: u64, sequence: u64, reply: usize) -> Result<Left, ClientError> {
        let command = u32::try_from(reply).unwrap().to_le_bytes();
        let request = Request::new(OWN, epoch, sequence, 0);
        self.node
            .request(request, token(sequence), &command, &mut self.output)
    }

    /// The same by a client of server 3.
    fn forwarded(&mut self, epoch: u64, sequence: u64, reply: usize) -> Left {
        let command = u32::try_from(reply).unwrap().to_le_bytes().to_vec();
        let request = Request::new(OWN, epoch, sequence, 0);
        let message = ClientMessage {
            client: OWN,
            token: token(sequence),
            message: Delivery::Request { request, command },
        };
        self.deliver(server(3), &message).unwrap()
    }

    fn deliver(&mut self, from: ServerId, message: &ClientMessage) -> Result<Left, ReceiveError> {
        let frame = frame_of(message, CLUSTER, from);
        self.node.receive(from, &frame, &mut self.output)
    }

    /// Server 2 leads in the next term. Its log is this one's up to `prev`,
    /// and then has `payloads`; it commits up to `commit`.
    fn deposed(&mut self, prev: u64, payloads: &[&[u8]], commit: u64) {
        let term = self.core().term() + 1;
        let prev_term = {
            let (_, log) = self.node.node().running.as_ref().unwrap();
            log.term(prev).unwrap_or(0)
        };
        let head = AppendHead {
            term,
            prev_index: prev,
            prev_term,
            commit,
            epoch: 1,
        };
        let entries = payloads.iter().map(|payload| AppendEntry {
            term,
            event_time: EPOCH + self.now,
            payload,
        });
        let mut frame = vec![0; LARGEST_FRAME];
        let length = encode_append_frame(CLUSTER, server(2), &head, entries, &mut frame).unwrap();
        let _ = self
            .node
            .receive(server(2), &frame[..length], &mut self.output)
            .unwrap();
        self.last = [prev + payloads.len() as u64; 4];
    }
}

/// The sequence of each answer, and what it says: the length of a reply, or
/// `None` for an unknown outcome. Each with its client and its token.
fn told(messages: &[ClientMessage]) -> Vec<(u64, Option<usize>)> {
    messages
        .iter()
        .map(|got| match &got.message {
            Delivery::Answer { request, answer } => {
                assert_eq!((got.client, got.token), (OWN, token(request.sequence)));
                assert_eq!(request.client, OWN);
                let reply = match answer {
                    Answer::Applied(reply) => Some(reply.len()),
                    Answer::Unknown => None,
                    other => panic!("{other:?}"),
                };
                (request.sequence, reply)
            }
            other => panic!("not an answer: {other:?}"),
        })
        .collect()
}

fn through_three(messages: &[(ServerId, ClientMessage)]) -> Vec<(u64, Option<usize>)> {
    let messages: Vec<ClientMessage> = messages
        .iter()
        .map(|(to, message)| {
            assert_eq!(*to, server(3));
            message.clone()
        })
        .collect();
    told(&messages)
}

/// An output whose room for clients has `free` bytes left.
fn filled(free: usize) -> NodeOutput {
    let (mut one, epoch) = One::leader();
    let _ = one.request(epoch, 0, LONGEST - free).unwrap();
    one.exchange();
    assert_eq!(told(&clients(&one.output)), [(0, Some(LONGEST - free))]);
    one.output.clear_peers();
    one.output
}

/// The clients' part is full and nobody clears it. The leader stays in
/// office, takes and commits requests, and changes nothing at the entry
/// whose answer has no room nor after it: it does not even read it. Each clear
/// brings what fits, and in the end all is answered once.
#[test]
fn an_answer_without_room_waits_in_the_log() {
    let (mut one, epoch) = One::leader();
    for (sequence, reply) in [(0, LONGEST), (1, LONGEST), (2, 1), (3, 0)] {
        let _ = one.request(epoch, sequence, reply).unwrap();
        one.exchange();
    }
    let applied = one.applied();
    assert_eq!((one.commands(), applied), (1, one.last_index() - 3));
    let own = one.node.node().gate.as_ref().unwrap().own();
    let waiting = Left {
        entries: 3,
        outcomes: 0,
        peers_full: false,
        clients_full: true,
    };
    one.disk.left.store(0, Ordering::Relaxed);
    let mut beats = 0;
    for _ in 0..500 {
        one.output.clear_peers();
        one.seen = 0;
        assert_eq!(one.tick(), waiting);
        beats += one.output.peers().count();
        one.exchange();
    }
    assert!(beats > 20, "{beats}");
    // Nothing was read.
    assert_eq!(one.disk.left.swap(u64::MAX, Ordering::Relaxed), 0);
    let committed = one.core().committed().unwrap();
    let _ = one.request(epoch, 4, 2).unwrap();
    one.exchange();
    assert_eq!(one.core().committed(), Some(committed + 1));
    assert!(one.leads());
    assert_eq!((one.commands(), one.applied()), (1, applied));
    assert_eq!(one.node.node().gate.as_ref().unwrap().own(), own);
    assert_eq!(one.node.node().pending.len(), 4);
    assert_eq!(one.node.left().entries, 4);

    let mut expected = vec![(0, Some(LONGEST))];
    one.clear_clients();
    assert_eq!(told(&one.clients), expected);
    // Each may have the longest reply until it has applied, so each clear
    // brings one.
    for (sequence, reply) in [(1, LONGEST), (2, 1), (3, 0), (4, 2)] {
        let left = one.tick();
        assert_eq!(left.entries, 4 - sequence);
        assert_eq!(left.clients_full, sequence < 4);
        expected.push((sequence, Some(reply)));
        one.clear_clients();
        assert_eq!(told(&one.clients), expected);
    }
    one.run(20);
    assert!(clients(&one.output).is_empty());
}

/// Two leaderships end before the first unknown outcome is handed out. A
/// request of the third has a lower index than one of those, and is answered
/// after them with what became of it.
#[test]
fn unknown_outcomes_of_two_leaderships_leave_a_later_request_alone() {
    let (mut one, epoch) = One::leader();
    let _ = one.request(epoch, 0, LONGEST).unwrap();
    one.exchange();
    // Up to here all of them have the same.
    let shared = one.last_index();
    one.cap = shared;
    for (term, sequences) in [(0, 1..=4), (1, 5..=5)] {
        for sequence in sequences {
            let _ = one.request(epoch, sequence, 0).unwrap();
        }
        assert_eq!(one.last_index(), shared + 4 - term);
        one.deposed(shared, &[&[]], shared);
        assert!(!one.leads());
        if term == 1 {
            one.cap = u64::MAX;
        }
        one.elect();
    }
    let left = one.node.left();
    assert_eq!((left.outcomes, left.clients_full), (5, true));
    assert_eq!(told(&clients(&one.output)), [(0, Some(LONGEST))]);
    let _ = one.request(epoch, 6, 3).unwrap();
    assert_eq!(one.last_index(), shared + 3);
    one.exchange();
    // It has applied nowhere: the unknown outcomes go first.
    assert_eq!(one.commands(), 1);
    one.clear_clients();
    // They go in one call, and the entry has no room for its longest answer
    // beside them.
    let waits = Left {
        entries: 1,
        outcomes: 0,
        peers_full: false,
        clients_full: true,
    };
    assert_eq!(one.tick(), waits);
    one.clear_clients();
    assert_eq!(one.tick(), Left::default());
    one.run(20);
    one.clear_clients();
    let unknown = (1..=5).map(|sequence| (sequence, None));
    let expected: Vec<_> = [(0, Some(LONGEST))]
        .into_iter()
        .chain(unknown)
        .chain([(6, Some(3))])
        .collect();
    assert_eq!(told(&one.clients), expected);
}

/// The clients' part is full, and unknown outcomes go through a server; then
/// the other way round.
#[test]
fn a_full_part_holds_up_nothing_of_the_other() {
    let (mut one, epoch) = One::leader();
    let _ = one.request(epoch, 0, LONGEST).unwrap();
    one.exchange();
    one.cap = one.last_index();
    let _ = one.request(epoch, 1, 0).unwrap();
    let _ = one.forwarded(epoch, 2, 0);
    one.deposed(one.cap, &[], one.cap);
    assert_eq!(through_three(&shared(&one.output)), [(2, None)]);
    assert_eq!(told(&clients(&one.output)), [(0, Some(LONGEST))]);
    let left = Left {
        entries: 0,
        outcomes: 1,
        peers_full: false,
        clients_full: true,
    };
    assert_eq!(one.node.left(), left);

    let (mut one, epoch) = One::leader();
    let _ = one.forwarded(epoch, 0, LONGEST);
    one.exchange();
    one.cap = one.last_index();
    // 1,517 bytes are left, and an unknown outcome takes 131.
    for sequence in 1..=12 {
        let _ = one.forwarded(epoch, sequence, 0);
    }
    let _ = one.request(epoch, 13, 0).unwrap();
    one.deposed(one.cap, &[], one.cap);
    assert_eq!(told(&clients(&one.output)), [(13, None)]);
    let mut expected = vec![(0, Some(LONGEST))];
    expected.extend((1..=11).map(|sequence| (sequence, None)));
    assert_eq!(through_three(&shared(&one.output)), expected);
    let left = Left {
        entries: 0,
        outcomes: 1,
        peers_full: true,
        clients_full: false,
    };
    assert_eq!(one.node.left(), left);
    one.clear_peers();
    assert_eq!(one.tick(), Left::default());
    assert_eq!(through_three(&shared(&one.output)), [(12, None)]);
}

/// Another server forwards requests that are refused, without end. A refusal
/// takes no room that the answer of an entry waits for: that goes after one
/// clear, in the same call. A refusal without room is counted.
#[test]
fn refusals_do_not_keep_an_answer_waiting() {
    let mut config = settings(LARGEST_FRAME, LONGEST);
    config.timed.backlog.unapplied_entries = 1;
    let (mut one, epoch) = One::leader_of(config);
    for sequence in [0, 1] {
        let _ = one.forwarded(epoch, sequence, LONGEST);
        one.exchange();
    }
    assert!(one.node.left().peers_full);
    for refused in 1..=20 {
        let _ = one.forwarded(epoch, 2, 0);
        assert_eq!(one.node.unanswered(), refused);
    }
    assert_eq!(through_three(&shared(&one.output)), [(0, Some(LONGEST))]);
    one.clear_peers();
    let left = one.forwarded(epoch, 2, 0);
    assert_eq!((left, one.node.unanswered()), (Left::default(), 21));
    assert_eq!(through_three(&shared(&one.output)), [(1, Some(LONGEST))]);
    // Nothing waits, so it is taken, and the next one is refused and told.
    one.cap = one.last_index();
    let _ = one.forwarded(epoch, 2, 0);
    let _ = one.forwarded(epoch, 3, 0);
    let (to, told) = shared(&one.output).last().unwrap().clone();
    let expected = ClientMessage {
        client: OWN,
        token: token(3),
        message: Delivery::Backpressure(Pressure::Output),
    };
    assert_eq!((to, told), (server(3), expected));
    assert_eq!(one.node.unanswered(), 21);
}

/// A leader without the session bounds in its log that took a request and a
/// registration of its own client and of server 3's: two wait in the log
/// and two for the bounds. Its output is `output`.
fn owing(output: NodeOutput) -> One {
    let mut one = One::new(settings(LARGEST_FRAME, LONGEST));
    one.cap = 1;
    one.elect();
    assert_eq!((one.applied(), one.last_index()), (1, 2));
    one.output = output;
    one.seen = 0;
    let _ = one.request(1, 1, 0).unwrap();
    let _ = one.forwarded(1, 2, 0);
    let _ = one.node.register(OWN, token(3), &mut one.output).unwrap();
    let register = ClientMessage {
        client: OWN,
        token: token(4),
        message: Delivery::Register,
    };
    let left = one.deliver(server(3), &register).unwrap();
    assert_eq!(left, Left::default());
    assert_eq!(one.node.node().held_registrations(), 2);
    one
}

/// What [`owing`] owes to its own client, but for what more it took.
fn owed(messages: &[ClientMessage], tokens: &[u64]) {
    let got: Vec<Token> = messages.iter().map(|got| got.token).collect();
    let expected: Vec<Token> = tokens.iter().map(|&number| token(number)).collect();
    assert_eq!(got, expected);
    for got in messages {
        assert_eq!(got.client, OWN);
        assert!(
            matches!(
                got.message,
                Delivery::RegisterUnknown
                    | Delivery::Answer {
                        answer: Answer::Unknown,
                        ..
                    }
            ),
            "{got:?}"
        );
    }
}

/// A write that fails, with the clients' part full: all that was taken is
/// unknown, once, the request of the call that fails too, and later calls
/// hand it out.
#[test]
fn a_node_whose_disk_fails_hands_out_what_it_owes_later() {
    let mut one = owing(filled(0));
    one.disk.full.store(true, Ordering::Relaxed);
    let left = one.request(1, 5, 0).unwrap();
    assert!(matches!(one.node.stopped(), Some(NodeFault::Storage(_))));
    assert_eq!(
        left,
        Left {
            entries: 0,
            outcomes: 3,
            peers_full: false,
            clients_full: true,
        }
    );
    let shared: Vec<ClientMessage> = shared(&one.output)
        .into_iter()
        .map(|(_, message)| message)
        .collect();
    owed(&shared, &[2, 4]);
    assert_eq!(one.tick(), left);
    assert_eq!(
        one.request(1, 6, 0),
        Err(ClientError::NotTaken(NotTaken::Down))
    );
    one.output.clear_clients();
    // Every call hands out, also one that takes nothing.
    assert_eq!(
        one.node.receive(server(2), &[], &mut one.output),
        Err(ReceiveError::Down)
    );
    assert_eq!(one.node.left(), Left::default());
    assert_eq!(one.tick(), Left::default());
    owed(&clients(&one.output), &[1, 5, 3]);
    let mut closing = one.node.close();
    one.output.clear_clients();
    assert_eq!(closing.drain(&mut one.output), Left::default());
    assert!(clients(&one.output).is_empty());
    closing.finish().unwrap();
}

/// A container that stops at an entry, with the clients' part full.
#[test]
fn a_container_that_stops_leaves_unknown_outcomes() {
    let (mut one, epoch) = One::leader();
    let _ = one.request(epoch, 0, LONGEST).unwrap();
    one.exchange();
    let last = one.last_index();
    // No message of the log.
    one.deposed(last, &[&[0xff; 24]], last);
    one.cap = last;
    one.elect();
    for sequence in [1, 2] {
        let _ = one.request(epoch, sequence, 0).unwrap();
    }
    assert_eq!(one.node.left().outcomes, 0);
    one.cap = u64::MAX;
    one.last = [last; 4];
    for _ in 0..5_000 {
        if one.node.node().halted().is_some() {
            break;
        }
        one.run(1);
    }
    assert!(one.node.node().halted().is_some(), "it does not stop");
    assert_eq!((one.node.left().outcomes, one.commands()), (2, 1));
    assert!(one.leads());
    assert_eq!(
        one.request(epoch, 3, 0),
        Err(ClientError::NotTaken(NotTaken::NotLeader { leader: None }))
    );
    one.clear_clients();
    one.run(3);
    one.clear_clients();
    let all = [(0, Some(LONGEST)), (1, None), (2, None)];
    assert_eq!(told(&one.clients), all);
    // It gives its leadership up (karyos#1748), which is no outcome of a
    // request and no fault of the node.
    one.run(1_000);
    one.clear_clients();
    assert!(!one.leads());
    assert_eq!(told(&one.clients), all);
    assert!(one.node.stopped().is_none());
}

/// A closed node gives the directory back at once and what it owes as there
/// is room, each once, also when the log does not close.
#[test]
fn a_closed_node_hands_out_what_it_owes_as_there_is_room() {
    for fails in [false, true] {
        let mut one = owing(filled(UNKNOWN));
        let _ = one.request(1, 5, 0).unwrap();
        one.disk.full.store(fails, Ordering::Relaxed);
        let mut closing = one.node.close();
        one.disk.full.store(false, Ordering::Relaxed);
        // Another node has the directory while this one still answers.
        let open = PersistentNode::open(
            (one.disk.clone(), &one.root.server(1)),
            Echo::default(),
            &one.config,
        );
        assert!(open.is_ok());
        let left = |outcomes| Left {
            entries: 0,
            outcomes,
            peers_full: false,
            clients_full: outcomes > 0,
        };
        assert_eq!(closing.drain(&mut one.output), left(2));
        assert_eq!(closing.drain(&mut one.output), left(2));
        owed(&clients(&one.output)[1..], &[1]);
        let shared: Vec<ClientMessage> = shared(&one.output)
            .into_iter()
            .map(|(_, message)| message)
            .collect();
        owed(&shared, &[2, 4]);
        one.output.clear_clients();
        one.output.clear_peers();
        for _ in 0..2 {
            assert_eq!(closing.drain(&mut one.output), left(0));
            owed(&clients(&one.output), &[5, 3]);
        }
        assert!(one.output.peers().next().is_none());
        assert_eq!(closing.finish().is_err(), fails);
    }
}

/// The session bounds are the first entry after the one that opened the term,
/// with a queue of any length. A registration waits for them, and ends.
#[test]
fn the_session_bounds_are_the_first_entry_after_the_opening_one() {
    let wide = Limits::W2.queue;
    assert!(wide > 1);
    for queue in [1, wide] {
        let mut config = settings(LARGEST_FRAME, 16);
        config.timed.limits.queue = queue;
        let mut one = One::new(config);
        // Nobody has the entry that opens the term.
        one.cap = 0;
        one.elect();
        let pending = Err(ClientError::NotTaken(NotTaken::BoundsPending));
        for sequence in 0..3 {
            assert_eq!(one.request(1, sequence, 0), pending);
            let _ = one.forwarded(1, sequence, 0);
            let (to, told) = shared(&one.output).last().unwrap().clone();
            assert_eq!((to, told.token), (server(3), token(sequence)));
            let (_, last) = one.output.peers().last().unwrap();
            assert!(matches!(
                decode_frame(CLUSTER, server(1), last),
                Ok(PeerMessage::RelayNotProposed(RelayNotProposed {
                    reason: NotProposed::BoundsPending,
                    ..
                }))
            ));
        }
        let _ = one.node.register(OWN, token(9), &mut one.output).unwrap();
        assert_eq!(one.node.node().held_registrations(), 1);
        assert_eq!((one.last_index(), one.node.left()), (1, Left::default()));
        // The call in which it applies proposes them. Requests come before
        // each message, and none gets in before.
        one.clear_peers();
        one.cap = 1;
        let mut last = None;
        let mut offered = 10;
        for _ in 0..200 {
            let mut new = one.unseen();
            if new.is_empty() {
                one.clear_peers();
                let _ = one.tick();
                new = one.unseen();
            }
            for (to, frame) in new {
                let Some(answer) = one.answer(to, &frame) else {
                    continue;
                };
                offered += 1;
                if last.is_none() {
                    assert_eq!(one.request(1, offered, 0), pending);
                } else {
                    let _ = one.request(1, offered, 0);
                }
                one.receive(to, &answer);
                if one.node.node().container().applied() == Some(1) {
                    last = last.or(Some(one.last_index()));
                }
            }
        }
        assert_eq!(last, Some(2));
        assert!(!one.node.node().container().bounds_logged());
        let (_, log) = one.node.node().running.as_ref().unwrap();
        assert_eq!(log.first_bounds(), Some(2));
        // Requests go on coming while the bounds and the registration
        // commit.
        one.cap = u64::MAX;
        for _ in 0..200 {
            for _ in 0..3 {
                offered += 1;
                let _ = one.request(1, offered, 0);
            }
            let _ = one.tick();
            one.exchange();
            one.clear_peers();
            one.clear_clients();
        }
        assert!(one.node.node().container().bounds_logged(), "{queue}");
        let registered: Vec<_> = one
            .clients
            .iter()
            .filter(|got| got.token == token(9))
            .collect();
        assert!(
            matches!(
                registered[..],
                [ClientMessage {
                    message: Delivery::Registered { .. },
                    ..
                }]
            ),
            "{registered:?}"
        );
        assert!(one.clients.len() > 1);
    }
}

/// A leader whose log has session bounds that have not applied takes what
/// comes. One whose log has other entries alone does not. Neither reads the
/// log for it, however long that is, also longer than one call applies: the
/// others get their first appends as soon.
#[test]
fn a_log_with_session_bounds_keeps_nobody_waiting() {
    let mut config = settings(LARGEST_FRAME, 16);
    config.timed.limits.queue = 2 * APPLY_ENTRIES;
    let bounds = SessionBounds::new(config.timed.container.dedup)
        .to_vec()
        .unwrap();
    let long = usize::try_from(APPLY_ENTRIES).unwrap() + 100;
    let mut late: Vec<&[u8]> = vec![&[]; long];
    late.push(&bounds);
    let taken = Ok(());
    let pending = Err(ClientError::NotTaken(NotTaken::BoundsPending));
    let mut began = Vec::new();
    for (payloads, expected) in [
        (vec![&[][..], &bounds], taken),
        (vec![&[][..], &[]], pending),
        (late, taken),
        (vec![&[]; long], pending),
    ] {
        for reopened in [false, true] {
            let mut one = One::new(config.clone());
            for (at, part) in payloads.chunks(40).enumerate() {
                one.deposed(at as u64 * 40, part, 0);
            }
            if reopened {
                one = one.reopened();
            }
            let there = payloads.len() as u64;
            assert_eq!(one.last_index(), there);
            // What opens the new term does not commit.
            one.cap = there;
            began.push(one.begins());
            assert!(!one.node.node().container().bounds_logged());
            assert_eq!(one.request(1, 0, 0).map(|_| ()), expected);
            let last = there + 1 + u64::from(expected.is_ok());
            assert_eq!(one.last_index(), last);
            // Another leader replaces all but the first entry, the bounds
            // too.
            one.deposed(1, &[&[]], 0);
            assert_eq!(one.last_index(), 2);
            one.cap = 2;
            one.elect();
            assert_eq!(one.request(1, 1, 0).map(|_| ()), pending);
        }
    }
    assert_eq!(began[0].0, [2, 3]);
    assert!(began.iter().all(|other| *other == began[0]), "{began:?}");
}

/// Three real servers over their frames. The first is no one.
struct Replicas {
    nodes: Vec<Option<(Echoes, NodeOutput)>>,
    /// Its frames and those to it are lost. No server has the number 0.
    apart: NodeId,
    /// The frames that were not taken for want of room, with their sender
    /// and their receiver.
    parked: Vec<(NodeId, NodeId, Vec<u8>)>,
    now: u64,
    root: Root,
}

impl Replicas {
    fn config(id: NodeId) -> PersistentConfig {
        let mut config = settings(LARGEST_FRAME, LONGEST);
        config.id = id;
        config.snapshots = config.snapshots.with_every_entries(1);
        config
    }

    fn new() -> Self {
        let root = Root::new();
        let nodes = (0..=3)
            .map(|id| {
                (id > 0).then(|| {
                    let config = Self::config(id);
                    let at = (Faulty::new(), &*root.server(id));
                    let node = PersistentNode::create(at, Echo::default(), &config).unwrap();
                    (node, NodeOutput::try_new(config.output).unwrap())
                })
            })
            .collect();
        Self {
            nodes,
            apart: 0,
            parked: Vec::new(),
            now: 0,
            root,
        }
    }

    fn at(&mut self, id: NodeId) -> &mut (Echoes, NodeOutput) {
        self.nodes[id as usize].as_mut().unwrap()
    }

    /// Every server ticks, and all frames arrive. No clients' part is cleared.
    fn run(&mut self, ticks: u64) {
        for _ in 0..ticks {
            self.now += MS;
            let sample = ClockSample {
                monotonic_ns: self.now,
                event_time_ns: EPOCH + self.now,
            };
            for (node, output) in self.nodes.iter_mut().flatten() {
                let _ = node.tick(sample, output).unwrap();
            }
            while self.exchange() {}
        }
    }

    fn exchange(&mut self) -> bool {
        let mut frames = Vec::new();
        for (id, server) in (0..).zip(&mut self.nodes) {
            if let Some((_, output)) = server {
                let sent = output.peers().map(|(to, frame)| (id, to, frame.to_vec()));
                frames.extend(sent);
                output.clear_peers();
            }
        }
        let some = !frames.is_empty();
        for (from, to, frame) in frames {
            let to = to.get();
            if self.apart == from || self.apart == to {
                continue;
            }
            // Lost on the way to a server that is down.
            if let Some((node, output)) = &mut self.nodes[to as usize] {
                match node.receive(server(from), &frame, output) {
                    Ok(_) => {}
                    Err(ReceiveError::Full) => self.parked.push((from, to, frame)),
                    Err(error) => panic!("{error}"),
                }
            }
        }
        some
    }

    fn leads(&self, id: NodeId) -> bool {
        let server = self.nodes[id as usize].as_ref();
        server.is_some_and(|(node, _)| node.node().core().unwrap().leads())
    }

    /// Ticks until server `to` leads: any other leader is apart from the rest
    /// until there is a new one.
    fn hand_over(&mut self, to: NodeId) {
        for _ in 0..50_000 {
            let leader = (1..=3).find(|&id| id != self.apart && self.leads(id));
            if leader == Some(to) {
                self.apart = 0;
                self.run(50);
                assert!(self.leads(to));
                return;
            }
            self.apart = leader.unwrap_or(self.apart);
            self.run(1);
        }
        panic!("{to} does not lead");
    }

    /// The leader, once it has settled.
    fn elect(&mut self) -> NodeId {
        for _ in 0..5_000 {
            self.run(1);
            if let Some(leader) = (1..=3).find(|&id| self.leads(id)) {
                self.run(50);
                return leader;
            }
        }
        panic!("none leads");
    }

    fn request(&mut self, id: NodeId, epoch: u64, sequence: u64) {
        self.request_of(id, epoch, sequence, 5);
    }

    fn request_of(&mut self, id: NodeId, epoch: u64, sequence: u64, reply: usize) {
        let request = Request::new(OWN, epoch, sequence, 0);
        let command = u32::try_from(reply).unwrap().to_le_bytes();
        let (node, output) = self.at(id);
        let _ = node
            .request(request, token(sequence), &command, output)
            .unwrap();
    }

    /// The host of server `id` takes its clients' answers, and gives the
    /// node the frame that waits for the room, if there is one: whether it was
    /// taken.
    fn clear(&mut self, id: NodeId, taken: &mut Vec<ClientMessage>) -> bool {
        let at = self.parked.iter().position(|&(_, to, _)| to == id);
        let parked = at.map(|at| self.parked.remove(at));
        let (node, output) = self.at(id);
        taken.extend(clients(output));
        output.clear_clients();
        let Some((from, _, frame)) = parked else {
            return false;
        };
        match node.receive(server(from), &frame, output) {
            Ok(_) => true,
            Err(ReceiveError::Full) => {
                self.parked.push((from, id, frame));
                false
            }
            Err(error) => panic!("{error}"),
        }
    }

    /// The entries applied, and the digest of all that a snapshot after them
    /// would hold.
    fn state(&mut self, id: NodeId) -> (u64, u64) {
        let mut parts = ServiceSnapshot::new(64, 1);
        let container = self.at(id).0.node().container();
        let composed = container.snapshot(&mut parts).unwrap();
        let mut bytes = Vec::new();
        for section in composed.sections() {
            bytes.extend_from_slice(format!("{section:?}").as_bytes());
        }
        (container.applied().unwrap(), fnv1a(&bytes))
    }

    fn base(&mut self, id: NodeId) -> u64 {
        self.at(id).0.node().base().unwrap().index
    }
}

/// Two leaders wait for room, each at another entry, while the others apply
/// on. The snapshots that they take meanwhile end where they wait. All end
/// with the same state, also a server that starts from such a snapshot.
#[test]
fn servers_that_wait_for_room_at_other_entries_end_the_same() {
    let mut all = Replicas::new();
    let first = all.elect();
    let (node, output) = all.at(first);
    let _ = node.register(OWN, token(0), output).unwrap();
    all.run(50);
    let (_, output) = all.at(first);
    let Delivery::Registered { epoch } = clients(output)[0].message else {
        panic!("{:?}", clients(output));
    };
    output.clear_clients();
    for sequence in 0..4 {
        all.request(first, epoch, sequence);
    }
    all.run(100);
    let second = first % 3 + 1;
    let (waits, ahead) = (all.state(first).0, all.state(second).0);
    assert_eq!(waits + 3, ahead);
    assert_eq!((all.base(first), all.base(second)), (waits, ahead));

    // It goes down there.
    let (node, _) = all.nodes[first as usize].take().unwrap();
    node.close().finish().unwrap();
    let second = all.elect();
    let third = 6 - first - second;
    for sequence in 4..8 {
        all.request(second, epoch, sequence);
    }
    all.run(100);
    let (later, end) = (all.state(second).0, all.state(third).0);
    assert_eq!(later + 3, end);
    assert_eq!((all.base(second), all.base(third)), (later, end));

    // The first one starts again from the snapshot of its wait.
    let config = Replicas::config(first);
    let at = (Faulty::new(), &*all.root.server(first));
    let node = PersistentNode::open(at, Echo::default(), &config).unwrap();
    assert_eq!(node.node().container().applied(), Some(waits));
    all.nodes[first as usize] = Some((node, NodeOutput::try_new(config.output).unwrap()));
    for _ in 0..8 {
        all.run(50);
        for id in 1..=3 {
            all.at(id).1.clear_clients();
        }
    }
    assert!(all.parked.is_empty());
    let states = [1, 2, 3].map(|id| all.state(id));
    assert!(states[0].0 >= end);
    assert_eq!(states, [states[0]; 3]);
    for id in 1..=3 {
        assert_eq!(all.at(id).0.node().container().service().commands, 8);
    }
}

/// Two servers without room, each with an answer of the other that waits and
/// an outcome of its own: neither needs the other's host. Each ends with two
/// clears of its own clients' part, while the other one stays full.
#[test]
fn two_full_servers_with_answers_of_each_other_both_end() {
    let mut all = Replicas::new();
    let first = all.elect();
    let second = first % 3 + 1;
    let (node, output) = all.at(first);
    let _ = node.register(OWN, token(0), output).unwrap();
    all.run(50);
    let mut got = [Vec::new(), Vec::new()];
    assert!(!all.clear(first, &mut got[0]));
    let Delivery::Registered { epoch } = got[0].remove(0).message else {
        panic!("not registered");
    };
    // Each answer fills a part. The first one leads: 0 fills its own, 1 the
    // other's, 2 is parked there, and 3 waits here.
    for (id, sequence) in [(first, 0), (second, 1), (second, 2), (first, 3)] {
        all.request_of(id, epoch, sequence, LONGEST);
        all.run(50);
    }
    // Then the second one leads: 4 is parked at the first, and 5 waits.
    all.hand_over(second);
    for (id, sequence) in [(first, 4), (second, 5)] {
        all.request_of(id, epoch, sequence, LONGEST);
        all.run(50);
    }
    let parked: Vec<_> = all.parked.iter().map(|&(from, to, _)| (from, to)).collect();
    assert_eq!(parked, [(first, second), (second, first)]);
    let left = |all: &mut Replicas| {
        [first, second].map(|id| {
            let left = all.at(id).0.left();
            (left.entries, left.outcomes, left.clients_full)
        })
    };
    // The leadership of the first one was lost before 3 applied there.
    assert_eq!(left(&mut all), [(0, 1, true), (1, 0, true)]);

    assert!(all.clear(first, &mut got[0]));
    all.run(50);
    assert!(!all.clear(first, &mut got[0]));
    all.run(50);
    assert_eq!(left(&mut all), [(0, 0, false), (1, 0, true)]);
    assert!(all.clear(second, &mut got[1]));
    all.run(50);
    assert!(!all.clear(second, &mut got[1]));
    all.run(50);
    assert_eq!(left(&mut all), [(0, 0, false); 2]);
    assert!(all.parked.is_empty());
    for (id, got) in [first, second].into_iter().zip(&mut got) {
        assert!(!all.clear(id, got));
    }
    let long = Some(LONGEST);
    assert_eq!(told(&got[0]), [(0, long), (4, long), (3, None)]);
    assert_eq!(told(&got[1]), [(1, long), (2, long), (5, long)]);
}

/// Every message of `output`: the clients', then those to other servers.
fn whole(output: &NodeOutput) -> [Vec<(u64, Vec<u8>)>; 2] {
    let own = output
        .clients()
        .map(|(client, bytes)| (client, bytes.to_vec()));
    let others = output
        .peers()
        .map(|(to, frame)| (u64::from(to.get()), frame.to_vec()));
    [own.collect(), others.collect()]
}

/// A write that fails, a periodic seal that fails and another membership each
/// stop the node. What its caller has for clients, its own and other
/// servers', stays there byte for byte, and nothing comes after it.
#[test]
fn a_node_that_stops_leaves_the_clients_bytes_as_they_were() {
    #[derive(Debug, Clone, Copy)]
    enum Stop {
        Drive,
        Seal,
        Membership,
    }
    for stop in [Stop::Drive, Stop::Seal, Stop::Membership] {
        let (mut one, epoch) = One::leader();
        let _ = one.request(epoch, 0, 100).unwrap();
        let _ = one.forwarded(epoch, 1, 200);
        one.exchange();
        // It follows, and its committed tail waits for a seal.
        let last = one.last_index();
        one.deposed(last, &[], last);
        assert_eq!(one.tick(), Left::default());
        assert_eq!(told(&clients(&one.output)), [(0, Some(100))]);
        assert_eq!(through_three(&shared(&one.output)), [(1, Some(200))]);
        let (before, extent) = (whole(&one.output), one.node.log_extent());

        match stop {
            Stop::Drive => {
                one.disk.full.store(true, Ordering::Relaxed);
                one.deposed(last, &[&[]], last);
            }
            Stop::Seal => {
                one.disk.full.store(true, Ordering::Relaxed);
                // Less than an election timeout runs in one call.
                one.now += 2_000 * MS;
                let _ = one.tick();
            }
            Stop::Membership => {
                let other = Membership::new(&[2, 3, 5], &[]).unwrap();
                one.deposed(last, &[&MembershipEntry(other).to_vec()], last);
            }
        }
        let fault = format!("{:?}", one.node.stopped());
        let expected = match stop {
            Stop::Drive => "Some(Storage(Log(Store(",
            Stop::Seal => "Some(Storage(Log(Integrity(",
            Stop::Membership => "Some(Membership(Other",
        };
        assert!(fault.starts_with(expected), "{stop:?}: {fault}");
        assert_eq!(one.node.log_extent(), extent, "{stop:?}");
        assert_eq!(whole(&one.output), before, "{stop:?}");
        assert_eq!(one.tick(), Left::default());
        assert_eq!(whole(&one.output), before, "{stop:?}");
    }
}

/// The answers of another server take turns with this server's own: after a
/// clear one of them goes first, and the next one waits, whatever the room,
/// until an outcome of this server has gone.
#[test]
fn relayed_answers_and_a_waiting_outcome_take_turns() {
    let (mut one, epoch) = One::leader();
    for sequence in [0, 1] {
        let _ = one.request(epoch, sequence, LONGEST).unwrap();
        one.exchange();
    }
    let relay = |one: &mut One, sequence| {
        let message = ClientMessage {
            client: OWN,
            token: token(sequence),
            message: Delivery::Answer {
                request: Request::new(OWN, epoch, sequence, sequence),
                answer: Answer::Applied(vec![1; 5]),
            },
        };
        one.deliver(server(2), &message)
    };
    assert_eq!(relay(&mut one, 10), Err(ReceiveError::Full));
    one.clear_clients();
    assert!(relay(&mut one, 10).unwrap().clients_full);
    for _ in 0..3 {
        assert_eq!(relay(&mut one, 11), Err(ReceiveError::Full));
    }
    assert_eq!(told(&clients(&one.output)), [(10, Some(5))]);
    one.clear_clients();
    // The outcome goes in the call that turns the answer away.
    assert_eq!(relay(&mut one, 11), Err(ReceiveError::Full));
    assert_eq!(told(&clients(&one.output)), [(1, Some(LONGEST))]);
    one.clear_clients();
    assert_eq!(relay(&mut one, 11), Ok(Left::default()));
    assert_eq!(relay(&mut one, 12), Ok(Left::default()));
    one.clear_clients();
    let expected = [
        (0, Some(LONGEST)),
        (10, Some(5)),
        (1, Some(LONGEST)),
        (11, Some(5)),
        (12, Some(5)),
    ];
    assert_eq!(told(&one.clients), expected);
}

/// Each outcome of this server gives the turn back, an entry's and an unknown
/// one, also while another one waits.
#[test]
fn an_outcome_that_goes_gives_the_turn_back() {
    let relay = |one: &mut One, sequence, reply| {
        let message = ClientMessage {
            client: OWN,
            token: token(sequence),
            message: Delivery::Answer {
                request: Request::new(OWN, 1, sequence, sequence),
                answer: Answer::Applied(vec![1; reply]),
            },
        };
        one.deliver(server(2), &message)
    };
    let (mut one, epoch) = One::leader();
    for sequence in 0..3 {
        let _ = one.request(epoch, sequence, LONGEST).unwrap();
        one.exchange();
    }
    one.clear_clients();
    assert!(relay(&mut one, 10, 5).is_ok());
    one.clear_clients();
    assert_eq!(relay(&mut one, 11, 5), Err(ReceiveError::Full));
    one.clear_clients();
    let left = relay(&mut one, 11, 5).unwrap();
    assert_eq!((left.entries, left.clients_full), (1, true));
    one.clear_clients();
    let expected = [
        (0, Some(LONGEST)),
        (10, Some(5)),
        (1, Some(LONGEST)),
        (11, Some(5)),
    ];
    assert_eq!(told(&one.clients), expected);

    let (mut one, epoch) = One::leader();
    let _ = one.request(epoch, 0, LONGEST).unwrap();
    one.exchange();
    one.cap = one.last_index();
    for sequence in [1, 2] {
        let _ = one.request(epoch, sequence, 0).unwrap();
    }
    one.deposed(one.cap, &[], one.cap);
    one.output.clear_clients();
    // One of the two has room beside it.
    let left = relay(&mut one, 10, LONGEST - UNKNOWN).unwrap();
    assert_eq!((left.outcomes, left.clients_full), (1, true));
    one.output.clear_clients();
    assert_eq!(relay(&mut one, 11, 5), Ok(Left::default()));
    assert_eq!(told(&clients(&one.output)), [(11, Some(5)), (2, None)]);
}

/// A disk that fails while an entry waits for room: its outcome is unknown,
/// and once that has gone nothing waits.
#[test]
fn a_node_that_goes_down_has_no_entry_that_waits() {
    let (mut one, epoch) = One::leader();
    for sequence in [0, 1] {
        let _ = one.request(epoch, sequence, LONGEST).unwrap();
        one.exchange();
    }
    assert_eq!(one.node.left().entries, 1);
    one.disk.full.store(true, Ordering::Relaxed);
    let left = one.request(epoch, 2, 0).unwrap();
    assert!(one.node.stopped().is_some());
    assert_eq!((left.entries, left.outcomes), (0, 2));
    assert!(left.clients_full);
    one.output.clear_clients();
    assert_eq!(one.tick(), Left::default());
    assert_eq!(told(&clients(&one.output)), [(1, None), (2, None)]);
}

/// The answer to a registration is shorter than the unknown outcome of a
/// request. With room for the first alone, it still goes second.
#[test]
fn a_shorter_answer_does_not_overtake_an_unknown_outcome() {
    let (mut one, epoch) = One::leader();
    let _ = one.request(epoch, 0, LONGEST - (UNKNOWN - 1)).unwrap();
    one.exchange();
    one.cap = one.last_index();
    let _ = one.request(epoch, 1, 0).unwrap();
    one.deposed(one.cap, &[], one.cap);
    one.cap = u64::MAX;
    one.elect();
    let _ = one.node.register(OWN, token(2), &mut one.output).unwrap();
    one.exchange();
    let left = Left {
        entries: 1,
        outcomes: 1,
        peers_full: false,
        clients_full: true,
    };
    assert_eq!(one.node.left(), left);
    assert_eq!(clients(&one.output).len(), 1);
    one.output.clear_clients();
    assert_eq!(one.tick(), Left::default());
    let [unknown, registered] = &clients(&one.output)[..] else {
        panic!("{:?}", clients(&one.output));
    };
    assert_eq!(told(std::slice::from_ref(unknown)), [(1, None)]);
    assert_eq!(registered.token, token(2));
    assert!(matches!(registered.message, Delivery::Registered { .. }));
}

/// An unknown outcome without room has a place among the open requests.
#[test]
fn an_unknown_outcome_without_room_keeps_its_place() {
    let mut config = settings(LARGEST_FRAME, LONGEST);
    config.timed.backlog.open_requests = 2;
    let (mut one, epoch) = One::leader_of(config);
    let _ = one.request(epoch, 0, LONGEST).unwrap();
    one.exchange();
    one.cap = one.last_index();
    for sequence in [1, 2] {
        let _ = one.request(epoch, sequence, 0).unwrap();
    }
    one.deposed(one.cap, &[], one.cap);
    one.cap = u64::MAX;
    one.elect();
    assert_eq!(one.node.node().pending_requests(), 2);
    let full = ClientError::NotTaken(NotTaken::Backpressure(Pressure::OpenRequests));
    assert_eq!(one.request(epoch, 3, 0), Err(full));
    one.output.clear_clients();
    assert_eq!(one.request(epoch, 3, 0), Err(full));
    assert_eq!(told(&clients(&one.output)), [(1, None), (2, None)]);
    let _ = one.request(epoch, 3, 0).unwrap();
}

/// A server that follows forwards as long as the room for it lasts, with the
/// client's number and token, and then says so. What came forwarded it
/// answers.
#[test]
fn a_follower_forwards_within_its_room() {
    let mut one = One::new(settings(LARGEST_FRAME, 16));
    one.deposed(0, &[&[]], 0);
    let command = vec![7; MAX_COMMAND];
    let request = Request::new(OWN, 1, 1, 0);
    let ask = |one: &mut One| {
        one.node
            .request(request, token(1), &command, &mut one.output)
    };
    // 65,654 bytes each, in 1,050,224.
    for _ in 0..15 {
        assert_eq!(ask(&mut one), Ok(Left::default()));
    }
    let full = ClientError::NotTaken(NotTaken::Backpressure(Pressure::Output));
    assert_eq!(ask(&mut one), Err(full));
    assert_eq!(shared(&one.output).len(), 15);
    let forwarded = ClientMessage {
        client: OWN,
        token: token(1),
        message: Delivery::Request {
            request,
            command: command.clone(),
        },
    };
    for (to, message) in shared(&one.output) {
        assert_eq!((to, &message), (server(2), &forwarded));
    }
    one.output.clear_peers();
    // What no server takes is not forwarded either.
    let longer = vec![7; MAX_COMMAND + 1];
    let malformed = Err(ClientError::NotTaken(NotTaken::Malformed));
    for (request, command) in [(request, &longer), (Request::new(OWN, 0, 1, 0), &command)] {
        let asked = one
            .node
            .request(request, token(1), command, &mut one.output);
        assert_eq!(asked, malformed);
    }
    assert!(shared(&one.output).is_empty());
    let left = one.deliver(server(3), &forwarded).unwrap();
    assert_eq!(left, Left::default());
    let answer = ClientMessage {
        client: OWN,
        token: token(1),
        message: Delivery::NotLeader { leader: Some(2) },
    };
    assert_eq!(shared(&one.output), [(server(3), answer)]);
    assert!(clients(&one.output).is_empty());
}

/// The frame of server 3 with `sent`, for a client whose number is `client`.
fn of_client(sent: &ClientMessage, client: u64) -> Vec<u8> {
    let mut frame = frame_of(sent, CLUSTER, server(3));
    let at = PEER_HEADER_LEN + ENVELOPE_LENGTH;
    frame[at..at + 8].copy_from_slice(&client.to_le_bytes());
    frame
}

/// One message of each template from 7 to 12, for [`OWN`].
fn of_each_template() -> [ClientMessage; 6] {
    let request = Request::new(OWN, 1, 1, 0);
    let command = vec![0; 4];
    let answer = Answer::Applied(vec![1]);
    [
        Delivery::Register,
        Delivery::Request { request, command },
        Delivery::Registered { epoch: 1 },
        Delivery::RegisterUnknown,
        Delivery::Answer { request, answer },
        Delivery::NotLeader { leader: Some(2) },
    ]
    .map(|message| ClientMessage {
        client: OWN,
        token: token(1),
        message,
    })
}

/// No client has the number 0 or a voter's, in any of the templates. Each
/// is refused with its type and counted.
#[test]
fn a_client_is_no_server() {
    let (mut one, _) = One::leader_of(settings(LARGEST_FRAME, 16));
    let before = one.last_index();
    let mut counted = one.node.refused();
    for client in [0, 1, 2, 3] {
        let refused = Err(ClientError::Client(client));
        assert_eq!(
            one.node.register(client, token(1), &mut one.output),
            refused
        );
        let request = Request::new(client, 1, 1, 0);
        assert_eq!(
            one.node.request(request, token(1), &[], &mut one.output),
            refused
        );
        for sent in of_each_template() {
            let frame = of_client(&sent, client);
            let got = one.node.receive(server(3), &frame, &mut one.output);
            // The schema knows of 0 already.
            if client == 0 {
                assert!(matches!(got, Err(ReceiveError::Frame(_))), "{got:?}");
                counted.malformed += 1;
            } else {
                assert_eq!(got, Err(ReceiveError::Client(client)));
                counted.clients += 1;
            }
            assert_eq!(one.node.refused(), counted);
        }
    }
    for from in [1, 4] {
        for sent in of_each_template() {
            assert_eq!(
                one.deliver(server(from), &sent),
                Err(ReceiveError::Peer(server(from)))
            );
        }
    }
    assert_eq!(one.last_index(), before);
    assert!(clients(&one.output).is_empty() && shared(&one.output).is_empty());
    let _ = one
        .node
        .register(u64::MAX, token(1), &mut one.output)
        .unwrap();
    assert_eq!(one.last_index(), before + 1);
}

/// A client reads the same bytes whether it asked the leader or another
/// server, which passes them on as they came.
#[test]
fn a_client_reads_the_same_directly_and_through_a_server() {
    let (mut one, epoch) = One::leader_of(settings(LARGEST_FRAME, 64));
    let mut through = One::new(settings(LARGEST_FRAME, 16));
    let ask = |sequence, reply: u8| {
        let request = Request::new(OWN, epoch, sequence, 0);
        Delivery::Request {
            request,
            command: vec![reply, 0, 0, 0],
        }
    };
    let _ = one.request(epoch, 0, 5).unwrap();
    one.exchange();
    let other_epoch = Delivery::Request {
        request: Request::new(OWN, epoch + 90, 1, 0),
        command: vec![0; 4],
    };
    let mut codes = Vec::new();
    // Two sessions more are the last ones.
    for (message, times) in [
        (ask(0, 5), 1),
        (ask(0, 6), 1),
        (other_epoch, 1),
        (Delivery::Register, 3),
    ] {
        let sent = ClientMessage {
            client: OWN,
            token: token(7),
            message,
        };
        let mut told = None;
        for _ in 0..times {
            one.clear_clients();
            one.clear_peers();
            let _ = match &sent.message {
                Delivery::Request { request, command } => {
                    one.node
                        .request(*request, sent.token, command, &mut one.output)
                }
                _ => one.node.register(OWN, sent.token, &mut one.output),
            }
            .unwrap();
            let _ = one.deliver(server(3), &sent).unwrap();
            one.exchange();
            let (client, direct) = one.output.clients().next().unwrap();
            assert_eq!(client, OWN);
            let relayed = one.output.peers().find(|(to, frame)| {
                let message = decode_frame(CLUSTER, server(1), frame).unwrap();
                *to == server(3) && values::value_of(&message).is_some()
            });
            let (_, frame) = relayed.unwrap();
            told = Some((direct.to_vec(), frame.to_vec()));
        }
        let (direct, frame) = told.unwrap();
        assert_eq!(direct, frame[PEER_HEADER_LEN..]);
        let message = PeerMessage::decode(&direct).unwrap();
        codes.push(match message {
            PeerMessage::RelayAnswer(answer) => Ok(answer.code),
            PeerMessage::RelayRegisterRefused(refused) => Err(refused.reason),
            other => panic!("{other:?}"),
        });
        // As if server 2 had sent it to another one.
        through.output.clear_clients();
        let mut frame = frame;
        let from = frame_of(&sent, CLUSTER, server(2));
        frame[..PEER_HEADER_LEN].copy_from_slice(&from[..PEER_HEADER_LEN]);
        let _ = through
            .node
            .receive(server(2), &frame, &mut through.output)
            .unwrap();
        let passed: Vec<_> = through.output.clients().collect();
        assert_eq!(passed, [(OWN, &direct[..])]);
    }
    assert_eq!(
        codes,
        [
            Ok(AnswerCode::AppliedBefore),
            Ok(AnswerCode::OtherCommand),
            Ok(AnswerCode::SessionExpired),
            Err(RegisterRefusal::SessionsFull),
        ]
    );
}

/// The answers of templates 9 to 12 in `output`: to its own clients, and to
/// those of server 3.
fn answers(output: &NodeOutput) -> [Vec<PeerMessage<'_>>; 2] {
    let own = output
        .clients()
        .map(|(_, message)| PeerMessage::decode(message).unwrap());
    let others = output.peers().filter_map(|(to, frame)| {
        let message = decode_frame(CLUSTER, server(1), frame).unwrap();
        values::value_of(&message)?;
        assert_eq!(to, server(3));
        Some(message)
    });
    [own.collect(), others.collect()]
}

/// A session opens under the bounds that the leader's table has.
#[test]
fn a_registration_returns_the_bounds_of_the_table() {
    let config = settings(LARGEST_FRAME, 64);
    let bounds = config.timed.container.dedup;
    let (mut one, epoch) = One::leader_of(config);
    let [register, ..] = of_each_template();
    let _ = one.node.register(OWN, token(1), &mut one.output).unwrap();
    let _ = one.deliver(server(3), &register).unwrap();
    one.exchange();
    let expected = |epoch| {
        PeerMessage::RelayRegistered(RelayRegistered {
            client: OWN,
            token: token(1),
            generation: 0,
            epoch,
            ttl: bounds.ttl,
            sessions: 3,
            window: 8,
            response_bytes: 64,
        })
    };
    assert_eq!(
        answers(&one.output),
        [vec![expected(epoch + 1)], vec![expected(epoch + 2)]]
    );
}

/// What the active version does not run and what comes after a stop: refused
/// before anything is proposed, or as it applies, and each answer says so.
#[test]
fn a_refusal_says_why_through_a_server_too() {
    let (mut one, epoch) = One::leader_of(settings(LARGEST_FRAME, 16));
    let ask = |sequence, length| {
        let request = Request::new(OWN, epoch, sequence, 0);
        let command = vec![0; length];
        ClientMessage {
            client: OWN,
            token: token(1),
            message: Delivery::Request { request, command },
        }
    };
    let not_proposed = |reason| {
        PeerMessage::RelayNotProposed(RelayNotProposed {
            client: OWN,
            token: token(1),
            generation: 0,
            reason,
        })
    };
    let (last, one_version) = (one.last_index(), NonZeroU32::MIN);
    let _ = one.deliver(server(3), &ask(0, 5)).unwrap();
    let inactive = NotProposed::VersionInactive {
        required_service: 2,
        active_service: one_version,
        active_schema: NonZeroU16::MIN,
    };
    let [own, others] = answers(&one.output);
    assert_eq!((own.len(), others), (0, vec![not_proposed(inactive)]));
    assert_eq!(one.last_index(), last);
    one.clear_peers();

    // Another leader's stop, which this one has and nobody has committed.
    let stop = CoordinatedStop::new(0, 2).to_vec().unwrap();
    one.deposed(last, &[&stop], last);
    one.cap = last;
    one.elect();
    let [register, ..] = of_each_template();
    let _ = one.node.register(OWN, token(1), &mut one.output).unwrap();
    let _ = one.request(epoch, 0, 0).unwrap();
    let _ = one.deliver(server(3), &register).unwrap();
    let _ = one.deliver(server(3), &ask(0, 4)).unwrap();
    one.cap = u64::MAX;
    one.run(30);
    let [own, others] = answers(&one.output);
    let what = |messages: &[PeerMessage<'_>]| -> Vec<_> {
        let told = messages.iter().map(|message| match message {
            PeerMessage::RelayRegisterRefused(refused) => Err(refused.reason),
            PeerMessage::RelayAnswer(answer) => Ok(answer.code),
            other => panic!("{other:?}"),
        });
        told.collect()
    };
    let past = [Err(RegisterRefusal::PastStop), Ok(AnswerCode::PastStop)];
    assert_eq!(
        (&what(&own)[..], &what(&others)[..]),
        (&past[..], &past[..])
    );
    one.clear_peers();
    let _ = one.deliver(server(3), &ask(1, 4)).unwrap();
    let [_, others] = answers(&one.output);
    assert_eq!(others, [not_proposed(NotProposed::Stopping)]);
}

/// Commands that the leader takes and that an entry before them makes too new
/// for the active version: refused as they apply, directly and through a
/// server, each with the versions.
#[test]
fn a_command_refused_as_it_applies_says_why_through_a_server_too() {
    let (mut one, epoch) = One::leader_of(settings(LARGEST_FRAME, 16));
    let request = Request::new(OWN, epoch, 1, 0);
    // Nothing commits before all are taken.
    one.cap = one.last_index();
    let lock = Request::new(OWN, epoch, 0, 0);
    let _ = one
        .node
        .request(lock, token(0), &[0; 6], &mut one.output)
        .unwrap();
    let _ = one
        .node
        .request(request, token(1), &[0; 7], &mut one.output)
        .unwrap();
    let asked = ClientMessage {
        client: OWN,
        token: token(1),
        message: Delivery::Request {
            request,
            command: vec![0; 7],
        },
    };
    let _ = one.deliver(server(3), &asked).unwrap();
    assert_eq!(answers(&one.output).map(|part| part.len()), [0, 0]);
    one.cap = u64::MAX;
    one.run(30);
    let codes = answers(&one.output).map(|part| {
        let codes = part.iter().map(|message| match message {
            PeerMessage::RelayAnswer(answer) => (answer.sequence, answer.code),
            other => panic!("{other:?}"),
        });
        codes.collect::<Vec<_>>()
    });
    let inactive = AnswerCode::VersionInactive {
        active_service: NonZeroU32::MIN,
        active_schema: NonZeroU16::MIN,
    };
    let own = vec![(0, AnswerCode::Applied), (1, inactive)];
    assert_eq!(codes, [own, vec![(1, inactive)]]);
    assert_eq!(one.commands(), 1);
}

/// An output that refuses what it had room for loses nothing: an outcome is
/// still owed, a relayed frame stays with the host, a refusal is counted and a
/// request to the leader was not taken.
#[test]
fn what_the_output_refuses_all_the_same_is_owed() {
    let (mut one, epoch) = One::leader_of(settings(LARGEST_FRAME, 16));
    one.cap = one.last_index();
    let _ = one.request(epoch, 0, 4).unwrap();
    let _ = one.forwarded(epoch, 1, 4);
    let new = ClientMessage {
        client: OWN,
        token: token(2),
        message: Delivery::Request {
            request: Request::new(OWN, epoch, 2, 0),
            command: vec![0; 5],
        },
    };
    let relayed = ClientMessage {
        client: OWN,
        token: token(10),
        message: Delivery::Answer {
            request: Request::new(OWN, epoch, 10, 10),
            answer: Answer::Applied(vec![1; 5]),
        },
    };
    one.output.close(true);
    let _ = one.deliver(server(3), &new).unwrap();
    assert_eq!(one.node.unanswered(), 1);
    assert_eq!(one.deliver(server(2), &relayed), Err(ReceiveError::Full));
    one.cap = u64::MAX;
    one.run(30);
    assert_eq!((one.commands(), one.tick().outcomes), (2, 2));
    assert_eq!(answers(&one.output).map(|part| part.len()), [0, 0]);
    one.output.close(false);
    assert_eq!(one.tick().outcomes, 0);
    let codes = answers(&one.output).map(|part| {
        let codes = part.iter().map(|message| match message {
            PeerMessage::RelayAnswer(answer) => (answer.sequence, answer.code),
            other => panic!("{other:?}"),
        });
        codes.collect::<Vec<_>>()
    });
    let unknown = AnswerCode::Unknown;
    assert_eq!(codes, [vec![(0, unknown)], vec![(1, unknown)]]);
    assert_eq!(one.deliver(server(2), &relayed), Ok(Left::default()));

    let mut one = One::new(settings(LARGEST_FRAME, 16));
    one.deposed(0, &[&[]], 0);
    one.output.close(true);
    let full = ClientError::NotTaken(NotTaken::Backpressure(Pressure::Output));
    assert_eq!(one.request(1, 1, 4), Err(full));
    one.output.close(false);
    assert_eq!(one.request(1, 1, 4), Ok(Left::default()));
}

/// A core that keeps the output of a call stops the node, with a reason. What
/// the node owes its clients comes out with another output.
#[test]
fn a_core_that_keeps_the_output_stops_the_node() {
    let (mut one, epoch) = One::leader_of(settings(LARGEST_FRAME, 16));
    one.cap = one.last_index();
    let _ = one.request(epoch, 0, 4).unwrap();
    one.clear_peers();
    one.node.keep_output(&mut one.output);
    assert!(matches!(one.node.stopped(), Some(NodeFault::Output)));
    let sample = ClockSample {
        monotonic_ns: one.now,
        event_time_ns: EPOCH + one.now,
    };
    let refused = one.node.tick(sample, &mut one.output);
    assert!(refused.is_err(), "{refused:?}");
    let first: Vec<_> = one
        .output
        .clients()
        .map(|(_, bytes)| bytes.to_vec())
        .collect();
    let mut output = NodeOutput::try_new(one.config.output).unwrap();
    let left = one.node.tick(sample, &mut output).unwrap();
    assert_eq!(left.outcomes, 0);
    let later = output.clients().map(|(_, bytes)| bytes.to_vec());
    let codes: Vec<_> = first
        .into_iter()
        .chain(later)
        .map(|bytes| match PeerMessage::decode(&bytes).unwrap() {
            PeerMessage::RelayAnswer(answer) => (answer.sequence, answer.code),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(codes, [(0, AnswerCode::Unknown)]);
}

/// The same with the clients' part full of an earlier answer, and with a
/// registration and a request of another server's client open: what is there
/// stays, and each of them is unknown once.
#[test]
fn a_core_that_keeps_a_full_output_leaves_what_it_has() {
    let mut one = owing(filled(0));
    let earlier = clients(&one.output);
    assert_eq!(told(&earlier), [(0, Some(LONGEST))]);
    one.node.keep_output(&mut one.output);
    assert!(matches!(one.node.stopped(), Some(NodeFault::Output)));
    assert_eq!(clients(&one.output), earlier);
    let through: Vec<_> = shared(&one.output);
    assert!(through.iter().all(|(to, _)| *to == server(3)));
    let mut output = NodeOutput::try_new(one.config.output).unwrap();
    let sample = ClockSample {
        monotonic_ns: one.now,
        event_time_ns: EPOCH + one.now,
    };
    let left = one.node.tick(sample, &mut output).unwrap();
    assert_eq!(left, Left::default());
    owed(&clients(&output), &[1, 3]);
    let messages: Vec<_> = through
        .into_iter()
        .chain(shared(&output))
        .map(|(_, message)| message)
        .collect();
    owed(&messages, &[2, 4]);
}

/// The guards' entries come by an append of a leader that runs them, all that
/// the default table holds. The node stops before the first one, again each
/// time it opens, and writes no section of them.
#[test]
fn a_node_that_meets_a_guard_entry_stops_before_it() {
    let bounds = GuardEntry::Bounds(GuardBounds::default()).to_vec().unwrap();
    let defines: Vec<Vec<u8>> = (1..=64)
        .map(|guard| GuardEntry::Define { guard, policy: 1 }.to_vec().unwrap())
        .collect();
    let mut config = settings(LARGEST_FRAME, 16);
    config.snapshots = config.snapshots.with_every_entries(1);
    let mut one = One::new(config.clone());
    let mut first: Vec<&[u8]> = vec![&[], &bounds];
    first.extend(defines[..62].iter().map(Vec::as_slice));
    // One that has not committed can still go.
    one.deposed(0, &first, 1);
    assert_eq!((one.applied(), one.last_index()), (1, 64));
    assert!(one.node.stopped().is_none());
    let rest: Vec<&[u8]> = defines[62..].iter().map(Vec::as_slice).collect();
    one.deposed(64, &rest, 66);
    for _ in 0..2 {
        let stopped = one.node.stopped();
        assert!(
            matches!(stopped, Some(NodeFault::Guards { index: 2 })),
            "{stopped:?}"
        );
        let node = one.node.node();
        assert_eq!(node.container().applied(), Some(1));
        assert!(!node.container().guards().bounds_logged());
        assert_eq!(node.base().map(|base| base.index), Some(1));
        one.node.close().finish().unwrap();
        let at = (one.disk.clone(), &*one.root.server(1));
        one.node = PersistentNode::open(at, Echo::default(), &config).unwrap();
        let _ = one.tick();
    }
    // One that does not decode is of the guards all the same.
    let mut malformed = defines[0].clone();
    malformed[8] = 0;
    assert!(GuardEntry::decode(&malformed).is_err());
    let mut one = One::new(config);
    one.deposed(0, &[&[], &malformed], 2);
    assert!(matches!(
        one.node.stopped(),
        Some(NodeFault::Guards { index: 2 })
    ));
}

/// A snapshot with a section of the guards is refused before the service sees
/// any of it.
#[test]
fn a_snapshot_with_guards_does_not_open() {
    let mut one = One::new(settings(LARGEST_FRAME, 16));
    one.deposed(0, &[&[], &[]], 2);
    one.node.close().finish().unwrap();
    let dir = one.root.server(1);
    let consensus = MembershipEntry(Membership::new(&[2, 3, 4], &[]).unwrap()).to_vec();
    let mut store = SnapshotStore::open(
        one.disk.clone(),
        &dir.join(SNAPSHOTS_DIR),
        one.config.geometry,
        one.config.snapshots,
    )
    .unwrap()
    .store;
    let sections = [
        Section::new(SectionKind::Consensus, 1, &consensus),
        Section::new(SectionKind::Guards, 1, &[]),
    ];
    let _ = store.write(2, 2, &sections).unwrap();
    drop(store);
    let opened = PersistentNode::open((one.disk.clone(), &dir), Echo::default(), &one.config);
    assert!(
        matches!(
            opened,
            Err(PersistentError::Node(NodeError::Guards { index: 2 }))
        ),
        "{:?}",
        opened.err()
    );
}

/// The longest answer there is fits the least part, whatever the bounds of
/// the server that passes it on. While it finds no room, the other frames of
/// the same server are taken and time goes on, and then it is given once.
#[test]
fn an_answer_that_waits_for_room_holds_up_nothing_else() {
    let mut one = One::new(settings(LARGEST_FRAME, 16));
    one.deposed(0, &[&[]], 0);
    let answer = |sequence, reply| ClientMessage {
        client: OWN,
        token: token(sequence),
        message: Delivery::Answer {
            request: Request::new(OWN, 1, sequence, sequence),
            answer: Answer::Applied(vec![1; reply]),
        },
    };
    assert_eq!(
        one.deliver(server(2), &answer(1, LONGEST)),
        Ok(Left::default())
    );
    let refused = one.node.refused();
    for at in 1..=3 {
        assert_eq!(
            one.deliver(server(2), &answer(2, 0)),
            Err(ReceiveError::Full)
        );
        one.deposed(at, &[&[]], at);
        assert_eq!(one.last_index(), at + 1);
        assert_eq!(one.tick(), Left::default());
        let [register, ..] = of_each_template();
        let _ = one.deliver(server(2), &register).unwrap();
        assert_eq!(shared(&one.output).len(), usize::try_from(at).unwrap());
    }
    assert_eq!(one.node.refused(), refused);
    assert_eq!(told(&clients(&one.output)), [(1, Some(LONGEST))]);
    // Each part has its own clear.
    one.output.clear_clients();
    assert_eq!(shared(&one.output).len(), 3);
    assert_eq!(one.deliver(server(2), &answer(2, 0)), Ok(Left::default()));
    one.output.clear_peers();
    assert!(one.output.peers().next().is_none());
    assert_eq!(told(&clients(&one.output)), [(2, Some(0))]);

    // An answer of another cluster never gets there.
    let frame = frame_of(&answer(3, 0), ClusterId([8; 32]), server(2));
    let got = one.node.receive(server(2), &frame, &mut one.output);
    assert!(matches!(got, Err(ReceiveError::Foreign { .. })), "{got:?}");
    assert_eq!(clients(&one.output).len(), 1);
}

/// The bounds that a log starts with have changed nothing: the table still
/// allows replies of `reply` bytes.
fn nothing_installed(one: &One, reply: u32) {
    let container = one.node.node().container();
    assert_eq!(container.applied(), None);
    assert!(!container.bounds_logged());
    assert_eq!(container.sessions().config().response_bytes, reply);
}

/// The longest reply that the least of the largest frames passes on, and one
/// byte more: refused in a configuration before the directory is touched, in
/// a snapshot when it opens, and in a log as the bounds apply, each time.
#[test]
fn bounds_with_a_reply_that_no_frame_holds_are_refused() {
    let most = LEAST_LARGEST_FRAME - 123;
    let (root, disk) = (Root::new(), Faulty::new());
    let dir = root.server(1);
    let longer = settings(LEAST_LARGEST_FRAME, most + 1);
    let refused = |error: &PersistentError| {
        matches!(error, PersistentError::Replies(found)
            if (found.bytes, found.most) == (most + 1, most))
    };
    let made = PersistentNode::create((disk, &dir), Echo::default(), &longer);
    assert!(made.err().is_some_and(|error| refused(&error)));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    let bounds = |reply| {
        let config = settings(LARGEST_FRAME, reply).timed.container.dedup;
        SessionBounds::new(config).to_vec().unwrap()
    };
    let small = settings(LEAST_LARGEST_FRAME, 16);
    let mut good = One::new(small.clone());
    good.deposed(0, &[&bounds(most), &[]], 2);
    assert!(good.node.stopped().is_none());
    assert_eq!(good.applied(), 2);

    let mut one = One::new(small.clone());
    one.deposed(0, &[&bounds(most + 1), &[]], 2);
    for _ in 0..2 {
        assert!(matches!(one.node.stopped(), Some(NodeFault::Replies(found))
            if (found.bytes, found.most) == (most + 1, most)));
        nothing_installed(&one, 16);
        one.node.close().finish().unwrap();
        let at = (one.disk.clone(), &*one.root.server(1));
        one.node = PersistentNode::open(at, Echo::default(), &small).unwrap();
        let _ = one.tick();
    }
    // A server with a larger frame takes them, and its snapshot has them.
    one.node.close().finish().unwrap();
    let mut large = settings(LARGEST_FRAME, 16);
    large.snapshots = large.snapshots.with_every_entries(1);
    let at = || (one.disk.clone(), one.root.server(1));
    let (disk, dir) = at();
    one.node = PersistentNode::open((disk, &dir), Echo::default(), &large).unwrap();
    let _ = one.node.tick(
        ClockSample {
            monotonic_ns: 0,
            event_time_ns: EPOCH,
        },
        &mut NodeOutput::try_new(large.output).unwrap(),
    );
    assert!(one.node.node().base().is_some());
    one.node.close().finish().unwrap();
    let opened = PersistentNode::open((one.disk.clone(), &dir), Echo::default(), &small);
    assert!(opened.err().is_some_and(|error| refused(&error)));
}

/// The largest snapshot that the bounds allow is the least limit, and one byte
/// less is refused: in a configuration before the directory is touched, in a
/// snapshot when it opens, and in a log as the bounds apply, each time.
#[test]
fn bounds_with_a_snapshot_above_the_limit_are_refused() {
    let with = |reply, limit| {
        let mut config = settings(LARGEST_FRAME, reply);
        config.largest_snapshot = limit;
        config
    };
    // 3 sessions, a window of 8, and one part of 64 bytes.
    let least = |reply: u64| 20_712 + 3 * (44 + 8 * (13 + reply)) + 24 + 64;
    let refused = |found: &SnapshotTooLarge, reply: u64| {
        (found.bytes, found.most) == (Some(least(reply)), least(reply) - 1)
    };
    let (root, disk) = (Root::new(), Faulty::new());
    let dir = root.server(1);
    let made = PersistentNode::create((disk, &dir), Echo::default(), &with(16, least(16) - 1));
    assert!(matches!(made, Err(PersistentError::LargestSnapshot(found)) if refused(&found, 16)));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    let dedup = settings(LARGEST_FRAME, 40).timed.container.dedup;
    let bounds = SessionBounds::new(dedup).to_vec().unwrap();
    let _ = One::new(with(16, least(16)));
    let mut good = One::new(with(16, least(40)));
    good.deposed(0, &[&bounds, &[]], 2);
    assert!(good.node.stopped().is_none());
    assert_eq!(good.applied(), 2);

    let small = with(16, least(40) - 1);
    // Only the first ones of a log count. Later ones change nothing.
    let own = SessionBounds::new(small.timed.container.dedup)
        .to_vec()
        .unwrap();
    let mut later = One::new(small.clone());
    later.deposed(0, &[&own, &bounds, &[]], 3);
    assert!(later.node.stopped().is_none(), "{:?}", later.node.stopped());
    assert_eq!(later.applied(), 3);

    let mut one = One::new(small.clone());
    one.deposed(0, &[&bounds, &[]], 2);
    for _ in 0..2 {
        assert!(matches!(one.node.stopped(),
            Some(NodeFault::LargestSnapshot(found)) if refused(found, 40)));
        nothing_installed(&one, 16);
        one.node.close().finish().unwrap();
        let at = (one.disk.clone(), &*one.root.server(1));
        one.node = PersistentNode::open(at, Echo::default(), &small).unwrap();
        let _ = one.tick();
    }
    // A server with room takes them, and its snapshot has them.
    one.node.close().finish().unwrap();
    let mut large = with(16, least(40));
    large.snapshots = large.snapshots.with_every_entries(1);
    let dir = one.root.server(1);
    let at = (one.disk.clone(), &*dir);
    one.node = PersistentNode::open(at, Echo::default(), &large).unwrap();
    let _ = one.tick();
    // What its store has is the stream, within the limit.
    let store = &one.node.node().snapshots.as_ref().unwrap().store;
    let info = store.latest().unwrap();
    let read = store.read(&info).unwrap();
    let sections: Vec<_> = read
        .iter()
        .map(|section| Section::new(section.kind, section.version, &section.bytes))
        .collect();
    let end = write_stream(&sections, &mut Vec::new()).unwrap();
    assert_eq!((end.total, end.digest), (info.length, info.digest));
    assert_eq!(end.membership, Membership::new(&[2, 3, 4], &[]).unwrap());
    assert!(end.total <= large.largest_snapshot);
    one.node.close().finish().unwrap();
    let opened = PersistentNode::open((one.disk.clone(), &dir), Echo::default(), &small);
    assert!(matches!(opened, Err(PersistentError::LargestSnapshot(found)) if refused(&found, 40)));
}

/// The least room for the clients is enough for the longest reply, and one
/// byte less is refused by every call that has an output.
#[test]
fn the_clients_part_has_a_least_size_too() {
    let mut config = settings(LARGEST_FRAME, 16);
    assert_eq!(config.output.clients, LEAST_CLIENTS);
    config.output.clients -= 1;
    let root = Root::new();
    let dir = root.server(1);
    let made = PersistentNode::create((Faulty::new(), &dir), Echo::default(), &config);
    assert!(matches!(made, Err(PersistentError::Output(_))));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let mut one = One::new(settings(LARGEST_FRAME, 16));
    one.output = NodeOutput::try_new(config.output).unwrap();
    assert!(matches!(one.request(1, 1, 0), Err(ClientError::Output(_))));
    let message = ClientMessage {
        client: OWN,
        token: token(1),
        message: Delivery::Register,
    };
    assert!(matches!(
        one.deliver(server(2), &message),
        Err(ReceiveError::Output(_))
    ));
}
