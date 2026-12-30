// SPDX-License-Identifier: Apache-2.0

//! What a host's leader takes while its container is behind, and what
//! becomes of it (ADR-0152 section 5, karyos#1717).

use super::*;
use crate::backlog::{BacklogError, Extent, LEAST_UNAPPLIED_BYTES, Pressure};
use crate::consensus::Message as CoreMessage;
use crate::custom::Message;
use crate::service::MAX_COMMAND;

/// The bytes of a request's frame in the log beside its command.
const HEAD: usize = LEAST_UNAPPLIED_BYTES as usize - MAX_COMMAND;

fn cluster(config: &TimedConfig) -> Cluster {
    let root = Root::new();
    let nodes = (0..3)
        .map(|id| Node::Timed(create(&root, id, config).unwrap()))
        .collect();
    Cluster::of(root, nodes, Order::AfterEachTick)
}

impl Cluster {
    /// The next request of the client's session.
    fn request(&mut self, epoch: u64, command: &[u8]) -> TimedMessage {
        let request = Request::new(
            u64::from(CLIENT),
            epoch,
            self.sequence,
            self.sequence.saturating_sub(8),
        );
        self.sequence += 1;
        Delivery::Request {
            request,
            command: command.to_vec(),
        }
    }

    /// `message` from `from` reaches `to`, and nothing else moves: what
    /// `to` answers at once, but for the messages between cores.
    fn answers(&mut self, from: NodeId, to: NodeId, message: TimedMessage) -> Vec<TimedMessage> {
        let before = self.queue.len();
        self.deliver(from, to, message);
        self.queue
            .iter()
            .skip(before)
            .filter(|(_, _, message)| !matches!(message, Delivery::Core(_)))
            .map(|(_, _, message)| message.clone())
            .collect()
    }

    /// `command` reaches `leader`, which takes it or says why not.
    fn offer(&mut self, leader: NodeId, epoch: u64, command: &[u8]) -> Option<Pressure> {
        let message = self.request(epoch, command);
        match self.answers(CLIENT, leader, message).as_slice() {
            [] => None,
            [Delivery::Backpressure(pressure)] => {
                self.sequence -= 1;
                Some(*pressure)
            }
            other => panic!("{other:?}"),
        }
    }

    /// Its own entries that wait, of a server.
    fn own(&self, id: NodeId) -> Extent {
        self.read(id).gate.as_ref().unwrap().own()
    }

    /// Only the clients' messages of the queue, which is dropped: nothing
    /// that the servers said to each other arrives.
    fn cut(&mut self) -> Vec<TimedMessage> {
        self.queue
            .drain(..)
            .filter(|(_, to, _)| *to == CLIENT)
            .map(|(_, _, message)| message)
            .collect()
    }
}

fn timer(timer: u64, deadline: u64) -> Vec<u8> {
    [timer.to_le_bytes(), deadline.to_le_bytes()].concat()
}

/// The last entry that enters and the next one, and all of it again once
/// they have applied. A refused one is in no log.
#[test]
fn a_leader_takes_as_many_entries_as_may_wait() {
    let mut config = config(SAME_HOST);
    config.backlog.unapplied_entries = 5;
    let mut cluster = cluster(&config);
    let (leader, epoch) = cluster.register();
    for round in 1..=2 {
        for _ in 0..5 {
            assert_eq!(cluster.offer(leader, epoch, b"x"), None);
        }
        for _ in 0..3 {
            assert_eq!(
                cluster.offer(leader, epoch, b"x"),
                Some(Pressure::UnappliedEntries)
            );
        }
        cluster.pump();
        assert_eq!(cluster.received.len(), 3 + 5);
        cluster.received.clear();
        cluster.run(40);
        for id in 0..3 {
            assert_eq!(cluster.service(id).commands.len(), 5 * round);
        }
    }
}

/// The bytes of the frames, to the byte. The longest request enters when
/// nothing waits, under the least limit too.
#[test]
fn a_leader_takes_as_many_bytes_as_may_wait() {
    let mut config = config(SAME_HOST);
    config.backlog.unapplied_bytes = LEAST_UNAPPLIED_BYTES;
    let mut cluster = cluster(&config);
    let (leader, epoch) = cluster.register();
    let refused = Some(Pressure::UnappliedBytes);
    assert_eq!(cluster.offer(leader, epoch, &vec![7; MAX_COMMAND]), None);
    assert_eq!(cluster.offer(leader, epoch, b""), refused);
    cluster.pump();
    cluster.run(40);
    let first = 1_000;
    let rest = MAX_COMMAND - HEAD - first;
    assert_eq!(cluster.offer(leader, epoch, &vec![7; first]), None);
    assert_eq!(cluster.offer(leader, epoch, &vec![7; rest + 1]), refused);
    assert_eq!(cluster.offer(leader, epoch, &vec![7; rest]), None);
    assert_eq!(cluster.offer(leader, epoch, b""), refused);
    cluster.pump();
    cluster.run(40);
    assert_eq!(cluster.service(leader).commands.len(), 3);
}

/// Every copy has a place, repeated or forwarded, and gives it back with its
/// answer. The refusal goes through the follower to the client.
#[test]
fn every_copy_of_a_request_has_a_place_until_it_is_answered() {
    let mut config = config(SAME_HOST);
    config.backlog.open_requests = 3;
    let mut cluster = cluster(&config);
    let (leader, epoch) = cluster.register();
    let follower = (leader + 1) % 3;
    for _ in 0..3 {
        let request = cluster.request(epoch, b"x");
        let forwarded = Delivery::Forward {
            client: CLIENT,
            message: Box::new(request.clone()),
        };
        for (from, message) in [
            (CLIENT, request.clone()),
            (CLIENT, request.clone()),
            (follower, forwarded.clone()),
        ] {
            assert!(cluster.answers(from, leader, message).is_empty());
        }
        let full = Delivery::Backpressure(Pressure::OpenRequests);
        assert_eq!(
            cluster.answers(CLIENT, leader, Delivery::Register),
            std::slice::from_ref(&full)
        );
        assert_eq!(
            cluster.answers(follower, leader, forwarded),
            [Delivery::Relay {
                client: CLIENT,
                message: Box::new(full.clone()),
            }]
        );
        cluster.pump();
        let refused = cluster.received.iter().filter(|got| **got == full).count();
        assert_eq!((refused, cluster.received.len()), (2, 5));
        cluster.received.clear();
        cluster.run(40);
    }
}

/// The core's queue is named as the reason, and not a leader that nobody
/// knows.
#[test]
fn a_full_queue_of_the_core_is_said() {
    let mut config = config(SAME_HOST);
    config.limits.queue = 2;
    let mut cluster = cluster(&config);
    let (leader, epoch) = cluster.register();
    assert_eq!(cluster.offer(leader, epoch, b"x"), None);
    assert_eq!(cluster.offer(leader, epoch, b"x"), None);
    assert_eq!(
        cluster.offer(leader, epoch, b"x"),
        Some(Pressure::Core(Limit::Queue))
    );
    cluster.pump();
    cluster.run(40);
    assert_eq!(cluster.offer(leader, epoch, b"x"), None);
}

/// A leader's own entries enter a full tail and take no place of a client:
/// the one that opens its term, the session bounds and a firing for each
/// slot. An entry of an earlier leadership counts.
#[test]
fn the_leaders_own_entries_take_no_place() {
    let mut config = config(SAME_HOST);
    config.container = config.container.with_timers(3);
    config.backlog.unapplied_entries = 1;
    let refused = Some(Pressure::UnappliedEntries);
    let mut cluster = cluster(&config);
    'elected: loop {
        for id in 0..3 {
            cluster.monotonic[id as usize] += MS;
            cluster.sample(id);
        }
        while let Some((from, to, message)) = cluster.queue.pop_front() {
            cluster.deliver(from, to, message);
            if cluster.leader().is_some() {
                break 'elected;
            }
        }
    }
    // Its first entry has reached nobody.
    let leader = cluster.leader().unwrap();
    let own = |cluster: &Cluster| cluster.own(leader).entries;
    assert_eq!(own(&cluster), 1);
    assert_eq!(cluster.offer(leader, 1, b"x"), None);
    assert_eq!(cluster.offer(leader, 1, b"x"), refused);
    let (elected, epoch) = cluster.register();
    assert_eq!((elected, own(&cluster)), (leader, 0));
    for id in 1..=3 {
        let past = timer(id, EPOCH + 1);
        assert_eq!(cluster.offer(leader, epoch, &past), None);
        assert_eq!(cluster.offer(leader, epoch, b"x"), refused);
        // Applied here, and the timer has not had a tick.
        cluster.pump();
    }
    for round in 0..3 {
        cluster.monotonic[leader as usize] += MS;
        cluster.sample(leader);
        assert_eq!(own(&cluster), 3, "{round}");
    }
    let bytes = cluster.own(leader).bytes;
    assert_eq!(cluster.offer(leader, epoch, b"x"), None);
    assert_eq!(cluster.offer(leader, epoch, b"x"), refused);
    assert_eq!(cluster.own(leader), Extent { entries: 3, bytes });
    cluster.pump();
    assert_eq!(cluster.own(leader), Extent::default());
    assert_eq!(cluster.service(leader).timers, [1, 2, 3]);
}

/// The leader of a log that all three hold and none has applied: it refuses
/// until what it inherited is below the limit, the firings of the leaders
/// before it included, and takes a request before it has applied all. That
/// one runs after everything before it.
#[test]
fn a_new_leader_refuses_until_its_tail_is_below_the_limit() {
    const ROUNDS: u64 = 12_000;
    let mut config = config(SAME_HOST);
    config.backlog.unapplied_entries = 4_096;
    let mut cluster = cluster(&config);
    let (_, epoch) = cluster.register();
    cluster.run(100);
    let mut last = 0;
    for id in 0..3 {
        cluster.nodes[id as usize].timed().shutdown().unwrap();
        last = history(&cluster.root.server(id), epoch, ROUNDS);
        cluster.nodes[id as usize] = Node::Timed(open(&cluster.root, id, &config));
    }
    cluster.queue.clear();
    for _ in 0..20 {
        if cluster.leader().is_none() {
            cluster.step(15 * MS);
        }
    }
    let leader = cluster.leader().unwrap();
    cluster.sequence = ROUNDS + 1;
    let mut refusals = 0;
    loop {
        let applied = cluster.read(leader).container().applied().unwrap();
        // The first entry of its term is its own.
        let waits = last - applied;
        match cluster.offer(leader, epoch, b"read") {
            Some(pressure) => {
                assert_eq!(pressure, Pressure::UnappliedEntries);
                assert!(waits >= 4_096, "{waits}");
                refusals += 1;
            }
            None => {
                assert!((1..4_096).contains(&waits), "{waits}");
                break;
            }
        }
        cluster.step(MS);
    }
    assert!(refusals > 3, "{refusals}");
    assert!(cluster.read(leader).behind() > 0);
    let _ = cluster.received.drain(..);
    while cluster.received.is_empty() {
        cluster.step(MS);
    }
    assert!(matches!(
        cluster.received[..],
        [Delivery::Answer {
            answer: Answer::Applied(_),
            ..
        }]
    ));
    assert_eq!(cluster.service(leader).commands.len() as u64, ROUNDS + 2);
}

/// Another server leads the next term and has all that this one had: the
/// message that says so commits it too.
fn deposed(cluster: &Cluster, leader: NodeId) -> TimedMessage {
    let (core, log) = cluster.read(leader).running.as_ref().unwrap();
    let last = log.last_index().unwrap();
    Delivery::Core(Message {
        core: CoreMessage::Append {
            term: core.term() + 1,
            prev_index: last,
            prev_term: log.term(last).unwrap(),
            entries: 0,
            commit: last,
            epoch: 1,
        },
        entries: Vec::new(),
    })
}

fn unknown(message: &TimedMessage) -> bool {
    matches!(
        message,
        Delivery::Answer {
            answer: Answer::Unknown,
            ..
        }
    )
}

/// A leader that loses its leadership says of each request and registration
/// that its outcome is unknown, once, also when the same message commits
/// them: the entries then apply and answer nobody.
#[test]
fn a_lost_leadership_is_settled_before_its_entries_apply() {
    let mut cluster = cluster(&config(SAME_HOST));
    let (leader, epoch) = cluster.register();
    assert_eq!(cluster.offer(leader, epoch, b"x"), None);
    assert!(
        cluster
            .answers(CLIENT, leader, Delivery::Register)
            .is_empty()
    );
    assert_eq!(cluster.offer(leader, epoch, b"x"), None);
    let before = cluster.service(leader).commands.len();
    let message = deposed(&cluster, leader);
    let said = cluster.answers((leader + 1) % 3, leader, message);
    assert_eq!(said.len(), 3, "{said:?}");
    assert!(unknown(&said[0]) && unknown(&said[2]), "{said:?}");
    assert_eq!(said[1], Delivery::RegisterUnknown);
    assert_eq!(cluster.service(leader).commands.len(), before + 2);
    assert_eq!(cluster.read(leader).behind(), 0);
    let _ = cluster.cut();
    for _ in 0..3 {
        cluster.sample(leader);
    }
    assert!(cluster.cut().is_empty());
}

/// A registration that waits for the session bounds has a place too. With
/// the leadership it gets its unknown outcome: it is neither proposed nor
/// forwarded.
#[test]
fn a_held_registration_has_a_place_and_an_unknown_outcome() {
    let mut config = config(SAME_HOST);
    config.backlog.open_requests = 2;
    let mut cluster = cluster(&config);
    for node in &mut cluster.nodes {
        node.timed().node.proposes_bounds = false;
    }
    let leader = cluster.elect();
    let register = || Delivery::Register;
    assert!(cluster.answers(CLIENT, leader, register()).is_empty());
    assert!(cluster.answers(CLIENT, leader, register()).is_empty());
    assert_eq!(cluster.read(leader).held_registrations(), 2);
    assert_eq!(
        cluster.answers(CLIENT, leader, register()),
        [Delivery::Backpressure(Pressure::OpenRequests)]
    );
    let last = cluster.read(leader).core().unwrap().received();
    let message = deposed(&cluster, leader);
    assert_eq!(
        cluster.answers((leader + 1) % 3, leader, message),
        [Delivery::RegisterUnknown, Delivery::RegisterUnknown]
    );
    assert_eq!(cluster.read(leader).held_registrations(), 0);
    assert_eq!(cluster.read(leader).core().unwrap().received(), last);
}

/// Held registrations are proposed in their order once the bounds applied,
/// as many as there is room for. The others keep their place and go later.
#[test]
fn held_registrations_enter_as_there_is_room() {
    let mut config = config(SAME_HOST);
    config.backlog.unapplied_entries = 2;
    let mut cluster = cluster(&config);
    for node in &mut cluster.nodes {
        node.timed().node.proposes_bounds = false;
    }
    let leader = cluster.elect();
    for _ in 0..4 {
        let register = Delivery::Register;
        assert!(cluster.answers(CLIENT, leader, register).is_empty());
    }
    cluster.nodes[leader as usize].timed().node.proposes_bounds = true;
    let mut held = Vec::new();
    for _ in 0..40 {
        cluster.step(MS);
        held.push(cluster.read(leader).held_registrations());
        let open = held.last().unwrap() + cluster.read(leader).pending.len();
        assert_eq!(open + cluster.received.len(), 4);
    }
    held.dedup();
    assert_eq!(held, [4, 2, 0]);
    assert_eq!(cluster.received.len(), 4);
}

/// Two timers and a queue of one entry. One schedules itself again as it
/// fires, always earlier than the other: the other has its turn.
#[test]
fn a_timer_that_is_always_due_starves_no_other() {
    let mut config = config(SAME_HOST);
    config.limits.queue = 1;
    config.container = config.container.with_timers(2);
    let mut cluster = cluster(&config);
    let (leader, epoch) = cluster.register();
    let due = cluster.event[leader as usize];
    assert_eq!(cluster.offer(leader, epoch, &timer(AGAIN, 1)), None);
    cluster.pump();
    cluster.run(40);
    let before = cluster.service(leader).fired.len();
    assert!(before > 3, "{before}");
    while cluster.offer(leader, epoch, &timer(1, due)).is_some() {
        cluster.pump();
    }
    cluster.pump();
    let from = cluster.service(leader).timers.len();
    cluster.run(20);
    let fired = &cluster.service(leader).timers[from..];
    assert_eq!(fired.iter().filter(|timer| **timer == 1).count(), 1);
    let at = fired.iter().position(|timer| *timer == 1).unwrap();
    assert!(at <= 2, "{fired:?}");
    assert!(fired.len() > 5, "{fired:?}");
}

/// A timer that every command schedules again, already due, has one firing
/// that waits, and its last deadline fires.
#[test]
fn a_timer_scheduled_again_has_one_firing_that_waits() {
    let mut cluster = cluster(&config(SAME_HOST));
    let (leader, epoch) = cluster.register();
    let mut most = 0;
    let mut deadline = 0;
    for _ in 0..25 {
        for _ in 0..4 {
            deadline += 1;
            assert_eq!(cluster.offer(leader, epoch, &timer(1, deadline)), None);
        }
        // The leader has a tick between any two messages, so the commands
        // apply one by one while a firing waits.
        while let Some((from, to, message)) = cluster.queue.pop_front() {
            if to != CLIENT {
                cluster.deliver(from, to, message);
            }
            cluster.sample(leader);
            most = most.max(cluster.own(leader).entries);
        }
        cluster.step(MS);
    }
    cluster.run(40);
    assert_eq!(most, 1);
    assert_eq!(cluster.own(leader).entries, 0);
    assert_eq!(cluster.read(leader).container().timer(1), None);
    let service = cluster.service(leader);
    assert_eq!(service.commands.len(), 100);
    assert!((2..=100).contains(&service.fired.len()));
}

type Refuse = fn(&mut BacklogLimits, u64);

/// Limits under which the longest request could never enter, and a table
/// that cannot be reserved: refused before anything is written.
#[test]
fn backlog_limits_that_cannot_work_are_refused() {
    let root = Root::new();
    let cases: [(Pressure, u64, Refuse); 3] = [
        (Pressure::UnappliedEntries, 1, |limits, value| {
            limits.unapplied_entries = value;
        }),
        (Pressure::UnappliedBytes, 65_617, |limits, value| {
            limits.unapplied_bytes = value;
        }),
        (Pressure::OpenRequests, 1, |limits, value| {
            limits.open_requests = usize::try_from(value).unwrap();
        }),
    ];
    let refused = |config: &TimedConfig| match create(&root, 0, config) {
        Err(NodeError::Backlog(error)) => error,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("a node"),
    };
    for (limit, least, set) in cases {
        let mut config = config(SAME_HOST);
        set(&mut config.backlog, least - 1);
        assert_eq!(refused(&config), BacklogError::Below { limit, least });
    }
    let mut most = config(SAME_HOST);
    most.backlog.open_requests = usize::MAX;
    assert_eq!(refused(&most), BacklogError::Memory);
    assert!(bytes(&root.server(0)).is_empty());
    let mut least = config(SAME_HOST);
    for (_, value, set) in cases {
        set(&mut least.backlog, value);
    }
    assert!(create(&root, 0, &least).is_ok());
}
