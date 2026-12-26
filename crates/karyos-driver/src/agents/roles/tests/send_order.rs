// SPDX-License-Identifier: Apache-2.0

//! The order in which the sender serves the publications of one endpoint
//! while its send buffer stays full (karyos#1619): each cycle the socket
//! takes a few datagrams and then answers `EAGAIN`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex};

use karyos_io::backend::InstanceId;
use karyos_io::sockets::endpoint::SocketsEndpoint;
use karyos_io::sockets::ops::SendResult;
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::network::{Alias, Datagram, classify};
use karyos_sys::log_buffer::AppendOptions;

use super::super::super::data::testing::outbound_routed;
use super::super::super::ring::ring;
use super::super::super::{AgentCommand, AgentConfig, AgentEvent, EndpointId, Half};
use super::{RECEIVER_SOURCE, RepairRig, alias, identity};
use crate::agents::test_backend::Os;
use crate::membership::{Membership, MembershipConfig, Roles};
use crate::sessions::send::Publication;

/// The aligned length of a frame of [`PAYLOAD`] bytes: 64 of them fill a
/// term, so a position is a count of datagrams.
const FRAME: u64 = 1024;
const PAYLOAD: [u8; 992] = [7; 992];

/// What the socket took: the room left in this cycle, and the session of
/// each DATA datagram, in order.
#[derive(Default)]
struct Taken {
    room: usize,
    sessions: Vec<i32>,
}

/// Records in `taken` the DATA that `socket` takes.
fn record(socket: &ScriptedSocket, taken: &Arc<Mutex<Taken>>) {
    let taken = Arc::clone(taken);
    socket.set_send_hook(Box::new(move |_, datagrams| {
        let mut taken = taken.lock().unwrap();
        // The script takes the first datagram of a call, or none.
        if let Some(left) = taken.room.checked_sub(1) {
            taken.room = left;
            if let Ok(Datagram::DataBatch(data)) = classify(datagrams[0]) {
                taken.sessions.push(data.alias().session_id);
            }
        }
    }));
}

/// Publications with data all the time on one endpoint.
struct Busy {
    rig: RepairRig,
    aliases: Vec<Alias>,
    taken: Arc<Mutex<Taken>>,
    now: u64,
    /// The publications that get no data.
    idle: Vec<usize>,
}

/// Datagrams without room still wait in its halves at the end. A half that is
/// dropped with them counts for the whole process (`tx_discarded_on_drop`),
/// where a test in another thread would take them for its own.
impl Drop for Busy {
    fn drop(&mut self) {
        std::mem::forget(std::mem::take(&mut self.rig.halves));
    }
}

impl Busy {
    fn new(publications: i32) -> Self {
        let aliases: Vec<_> = (0..publications)
            .map(|n| Alias {
                session_id: 100 + n,
                ..alias()
            })
            .collect();
        let rig = RepairRig::new(AgentConfig::default(), &aliases, 0);
        let taken = Arc::new(Mutex::new(Taken::default()));
        record(&rig.observer, &taken);
        Self {
            rig,
            aliases,
            taken,
            now: 1_000,
            idle: Vec::new(),
        }
    }

    fn sent(&self, alias: Alias) -> usize {
        let taken = self.taken.lock().unwrap();
        taken
            .sessions
            .iter()
            .filter(|s| **s == alias.session_id)
            .count()
    }

    /// One cycle in which the socket takes `room` datagrams. Every
    /// publication has more than that waiting, and its receiver has read
    /// all that was sent.
    fn cycle(&mut self, room: usize) {
        self.now += 1_000;
        for at in 0..self.aliases.len() {
            let sent = self.sent(self.aliases[at]);
            let mut status = super::sm_status([7, 8], u64::try_from(sent).unwrap() * FRAME);
            status.alias = self.aliases[at];
            self.rig.sender.status(
                EndpointId(1),
                SocketAddr::from(RECEIVER_SOURCE),
                &status,
                self.now,
            );
            if self.idle.contains(&at) {
                continue;
            }
            let log = &mut self.rig._logs[at];
            let _ = log.conductors[0].duty_cycle().unwrap();
            let waiting = u64::try_from(sent + room + 1).unwrap() * FRAME;
            for _ in 0..=2 * room {
                if log.conductors[0].head().unwrap() >= waiting {
                    break;
                }
                let _ = log.publications[0]
                    .append(&PAYLOAD, AppendOptions::default())
                    .unwrap();
            }
            assert!(
                log.conductors[0].head().unwrap() >= waiting,
                "no data waits"
            );
        }
        self.taken.lock().unwrap().room = room;
        self.rig.script(room);
        self.rig.cycle(self.now);
        assert_eq!(self.rig.observer.remaining_sends(), 0, "room left over");
    }
}

impl Busy {
    /// The least and the most datagrams that one of the publications `from`
    /// the given one sent since `mark` datagrams had left.
    fn spread(&self, mark: usize, from: usize) -> (usize, usize) {
        let taken = self.taken.lock().unwrap();
        let sent = self.aliases[from..].iter().map(|alias| {
            taken.sessions[mark..]
                .iter()
                .filter(|session| **session == alias.session_id)
                .count()
        });
        (sent.clone().min().unwrap(), sent.max().unwrap())
    }

    fn total(&self) -> usize {
        self.taken.lock().unwrap().sessions.len()
    }
}

/// karyos#1619: publications of one endpoint, all with data all the time,
/// and a socket that takes a few datagrams and is then full: all go on, and
/// none gets more than one turn more than another. A cycle without room is
/// nobody's turn: with room in every second or third cycle, a start that
/// moves with the cycle would give the room to the same publication.
#[test]
fn publications_share_a_full_send_buffer() {
    for publications in 1..=5 {
        for rooms in [&[4][..], &[4, 0], &[4, 0, 0], &[1, 0, 0, 0]] {
            let mut busy = Busy::new(publications);
            for cycle in 0..240 {
                busy.cycle(rooms[cycle % rooms.len()]);
            }
            let (least, most) = busy.spread(0, 0);
            assert!(
                least > 0 && most - least <= 4,
                "{publications} publications, room {rooms:?}: {least} to {most}"
            );
        }
    }
}

/// karyos#1619: an idle publication has no turn to give to the one behind
/// it.
#[test]
fn an_idle_publication_gives_its_turn_to_nobody() {
    let mut busy = Busy::new(4);
    busy.idle = vec![1, 2];
    for _ in 0..200 {
        busy.cycle(4);
    }
    let sent: Vec<_> = busy.aliases.iter().map(|alias| busy.sent(*alias)).collect();
    assert_eq!(sent, [400, 0, 0, 400]);
}

/// karyos#1619: the shares stay even while publications are added and
/// removed: a new one has its turn after the others, and a removal takes
/// nobody's turn for long.
#[test]
fn an_added_and_a_removed_publication_keep_the_shares_even() {
    let mut busy = Busy::new(4);
    // The last two come later.
    let mut held = busy.rig.sender.publications.split_off(2);
    let late = busy.aliases.split_off(2);
    for _ in 0..41 {
        busy.cycle(4);
    }
    let (least, most) = busy.spread(0, 0);
    assert!(least > 0 && most - least <= 4, "two: {least} to {most}");
    let mark = busy.total();
    busy.rig.sender.publications.append(&mut held);
    busy.aliases.extend(late);
    for _ in 0..80 {
        busy.cycle(4);
    }
    let (least, most) = busy.spread(mark, 0);
    assert!(least > 0 && most - least <= 8, "four: {least} to {most}");
    // As the removal does: the last one takes the place of the first.
    let mark = busy.total();
    let _ = busy.rig.sender.publications.swap_remove(0);
    let _ = busy.rig._logs.swap_remove(0);
    let _ = busy.aliases.swap_remove(0);
    for _ in 0..60 {
        busy.cycle(4);
    }
    let (least, most) = busy.spread(mark, 0);
    assert!(least > 0 && most - least <= 8, "three: {least} to {most}");
}

impl Busy {
    /// Opens the endpoint of a second path over `socket`.
    fn open_second(&mut self, socket: ScriptedSocket) {
        let id = InstanceId::new(NonZeroU32::new(2).unwrap());
        let endpoint = SocketsEndpoint::open(&super::loopback(), id, socket).unwrap();
        let (tx, _rx) = endpoint.split().unwrap();
        self.rig.halves.push((EndpointId(2), Half::tx(tx)));
    }

    /// Adds a publication over both paths, on the given endpoints.
    fn add_over_two_paths(&mut self, session_id: i32, on: [u32; 2]) {
        let source = SocketAddr::from(RECEIVER_SOURCE);
        let (replies, _keep) = ring::<AgentEvent<Os>>(NonZeroUsize::new(1).unwrap());
        let alias = Alias {
            session_id,
            ..alias()
        };
        let publication = Publication {
            alias,
            ..super::publication(EndpointId(on[0]))
        };
        let (outbound, log) = outbound_routed(
            &on.map(|endpoint| (EndpointId(endpoint), source)),
            alias,
            publication.term,
            1,
            true,
        );
        let added = self.rig.sender.command(AgentCommand::<Os>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication,
            outbound,
            guard: None,
            roles: None,
        });
        assert!(matches!(
            added,
            Some((_, AgentEvent::PublicationAdded { .. }))
        ));
        let mut answer = super::sm_answer([7, 8], 0);
        answer.alias = alias;
        self.rig
            .sender
            .bind(EndpointId(on[0]), source, &answer, None, 0);
        self.rig._logs.push(log);
        self.aliases.push(alias);
    }
}

/// karyos#1619: the same for publications over two paths. The other path's
/// buffer has no room at all, which is nobody's turn.
#[test]
fn publications_over_two_paths_share_a_full_send_buffer() {
    let mut busy = Busy::new(0);
    busy.open_second(ScriptedSocket::new());
    for session_id in 100..103 {
        busy.add_over_two_paths(session_id, [1, 2]);
    }
    for _ in 0..150 {
        busy.cycle(4);
    }
    let (least, most) = busy.spread(0, 0);
    assert!(least > 0 && most - least <= 4, "{least} to {most}");
}

/// karyos#1625: a path with room only in every second or third cycle sends all
/// that one with room in every cycle does, and stays in use.
#[test]
fn a_path_with_room_now_and_then_keeps_up() {
    for (gap, on) in [(2, [1, 2]), (2, [2, 1]), (3, [1, 2]), (3, [2, 1])] {
        let mut busy = Busy::new(0);
        let socket = ScriptedSocket::new();
        let (observer, second) = (socket.observer(), Arc::new(Mutex::new(Taken::default())));
        record(&observer, &second);
        busy.open_second(socket);
        busy.add_over_two_paths(200, on);
        let alias = busy.aliases[0];
        let mut left = 0;
        for cycle in 1..=600 {
            busy.now += 1_000;
            let sent = busy.sent(alias).max(second.lock().unwrap().sessions.len());
            let frames = |count| u64::try_from(count).unwrap() * FRAME;
            let mut status = super::sm_status([7, 8], frames(sent));
            status.alias = alias;
            let source = SocketAddr::from(RECEIVER_SOURCE);
            busy.rig
                .sender
                .status(EndpointId(on[0]), source, &status, busy.now);
            let log = &mut busy.rig._logs[0];
            let _ = log.conductors[0].duty_cycle().unwrap();
            while log.conductors[0].head().unwrap() < frames(cycle) {
                let _ = log.publications[0]
                    .append(&PAYLOAD, AppendOptions::default())
                    .unwrap();
            }
            // Just what the cycles since the last turn published. What a turn
            // left, as at the end of a term, is still there in the next cycle.
            if cycle % gap == 0 {
                busy.rig.script(gap - busy.rig.observer.remaining_sends());
            }
            busy.taken.lock().unwrap().room = busy.rig.observer.remaining_sends();
            second.lock().unwrap().room = 4;
            for _ in observer.remaining_sends()..4 {
                observer.push_send(SendResult::Sent {
                    sent: 1,
                    error: None,
                });
            }
            busy.rig.cycle(busy.now);
            left += usize::from(busy.rig.observer.remaining_sends() > 0);
        }
        let (there, all) = (busy.sent(alias), second.lock().unwrap().sessions.len());
        assert!(all >= 580 && there + 4 >= all, "{there} of {all}, {gap}");
        assert!(left <= 30, "{left} cycles with room left, {gap}");
        for path in [0, 1] {
            let state = busy.rig.sender.publications[0].route_state(path);
            assert_eq!(state, Some((false, false)), "{gap}");
        }
    }
}

/// karyos#1619, karyos#1625: a publication over two paths, one with room and
/// one whose buffer another publication fills, gets its turns on the full one
/// too, whichever of the two is served first and whichever path is the full
/// one. There it sends what it publishes, up to half of the room, and the path
/// stays in use.
#[test]
fn a_publication_keeps_its_share_of_a_path_that_another_one_fills() {
    for (two_paths_first, on, each) in [
        (false, [1, 2]),
        (true, [1, 2]),
        (false, [2, 1]),
        (true, [2, 1]),
    ]
    .into_iter()
    .flat_map(|(first, on)| [1, 2, 4].map(|each| (first, on, each)))
    {
        let mut busy = Busy::new(1);
        let socket = ScriptedSocket::new();
        let (observer, second) = (socket.observer(), Arc::new(Mutex::new(Taken::default())));
        record(&observer, &second);
        busy.open_second(socket);
        busy.add_over_two_paths(200, on);
        if two_paths_first {
            busy.rig.sender.publications.swap(0, 1);
        }
        let (one, two) = (busy.aliases[0], busy.aliases[1]);
        let (mut waited, mut longest) = (0, 0);
        for cycle in 1..=600 {
            busy.now += 1_000;
            // `each` datagrams per cycle for the two paths, and always more
            // than the room for the other publication.
            let left = second.lock().unwrap().sessions.len();
            for (at, endpoint, sent, waiting) in [
                (0, 1, busy.sent(one), busy.sent(one) + 5),
                (1, on[0], busy.sent(two).max(left), cycle * each),
            ] {
                let frames = |count| u64::try_from(count).unwrap() * FRAME;
                let mut status = super::sm_status([7, 8], frames(sent));
                status.alias = busy.aliases[at];
                let source = SocketAddr::from(RECEIVER_SOURCE);
                busy.rig
                    .sender
                    .status(EndpointId(endpoint), source, &status, busy.now);
                let log = &mut busy.rig._logs[at];
                let _ = log.conductors[0].duty_cycle().unwrap();
                while log.conductors[0].head().unwrap() < frames(waiting) {
                    let _ = log.publications[0]
                        .append(&PAYLOAD, AppendOptions::default())
                        .unwrap();
                }
            }
            busy.taken.lock().unwrap().room = 4;
            busy.rig.script(4);
            second.lock().unwrap().room = 4;
            for _ in observer.remaining_sends()..4 {
                observer.push_send(SendResult::Sent {
                    sent: 1,
                    error: None,
                });
            }
            let before = busy.sent(two);
            busy.rig.cycle(busy.now);
            waited = if busy.sent(two) == before {
                waited + 1
            } else {
                0
            };
            longest = longest.max(waited);
        }
        // Half of the room at most: 4 in every second cycle.
        let share = (600 * each).min(1200);
        let there = busy.sent(two);
        assert!(
            (share - 8..=share + 8).contains(&there),
            "{there} of {share}"
        );
        let both = &busy.rig.sender.publications[usize::from(!two_paths_first)];
        for path in [0, 1] {
            assert_eq!(both.route_state(path), Some((false, false)), "{each}");
        }
        assert!(longest <= 2, "{longest} cycles without a turn");
        // A PATH_HB of the second one's first cycle can have one place on
        // each path. At 4 a cycle the other path has no room to make good
        // for a cycle that this cost.
        let data = second.lock().unwrap().sessions.len();
        assert!((600 * each - 4..=600 * each).contains(&data), "{data}");
        let data = busy.sent(one) + busy.sent(two);
        assert!((2399..=2400).contains(&data), "{data}");
    }
}

/// karyos#1619: the same for publications with a list of destinations.
#[test]
fn publications_with_destinations_share_a_full_send_buffer() {
    let mut busy = Busy::new(3);
    for (at, outbound) in busy.rig.sender.publications.iter_mut().enumerate() {
        outbound
            .set_destinations(4, &[SocketAddr::from(RECEIVER_SOURCE)], &[], Some(true))
            .unwrap();
        outbound.attach_membership(Box::new(
            Membership::new(
                MembershipConfig::new(1, 1408, 32_768),
                identity(),
                busy.aliases[at],
                &Roles::default(),
                0,
            )
            .unwrap(),
        ));
    }
    for _ in 0..150 {
        busy.cycle(4);
    }
    let (least, most) = busy.spread(0, 0);
    assert!(least > 0 && most - least <= 4, "{least} to {most}");
}
