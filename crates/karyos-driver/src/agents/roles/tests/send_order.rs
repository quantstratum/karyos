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
use karyos_io::sockets::ops::{Errno, SendResult};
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

/// What the sockets took: the room that is left in this cycle on each path,
/// the session of each DATA datagram of the first one, in order, and the EOS
/// frames.
#[derive(Default)]
struct Taken {
    room: [usize; 2],
    sessions: Vec<i32>,
    eos: Vec<Eos>,
}

/// One EOS frame.
#[derive(Debug, Clone, Copy)]
struct Eos {
    session: i32,
    path: usize,
    to: SocketAddr,
    /// How many DATA datagrams of its session had left before it.
    after: usize,
}

/// Whether the header of the frame in `bytes` has the EOS flag.
fn eos_flag(bytes: &[u8]) -> bool {
    let word = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    karyos_protocol::frame::Word0::unpack(word)
        .unwrap()
        .flags()
        .eos()
}

/// Records in `taken` what `socket` takes on `path`.
fn record(socket: &ScriptedSocket, path: usize, taken: &Arc<Mutex<Taken>>) {
    let taken = Arc::clone(taken);
    socket.set_send_hook(Box::new(move |route, datagrams| {
        let mut taken = taken.lock().unwrap();
        // The script takes the first datagram of a call, or none.
        let Some(left) = taken.room[path].checked_sub(1) else {
            return;
        };
        taken.room[path] = left;
        match classify(datagrams[0]) {
            Ok(Datagram::DataBatch(data)) if path == 0 => {
                taken.sessions.push(data.alias().session_id);
            }
            Ok(Datagram::Heartbeat(data)) if eos_flag(data.bytes()) => {
                let session = data.alias().session_id;
                let after = taken.sessions.iter().filter(|s| **s == session).count();
                taken.eos.push(Eos {
                    session,
                    path,
                    to: route.address(),
                    after,
                });
            }
            _ => {}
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
    /// The socket of the second path, and its room in each cycle.
    other: Option<(ScriptedSocket, usize)>,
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
        record(&rig.observer, 0, &taken);
        Self {
            rig,
            aliases,
            taken,
            now: 1_000,
            idle: Vec::new(),
            other: None,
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

    /// One cycle in which the socket takes `room` datagrams, no less.
    fn cycle(&mut self, room: usize) {
        self.step(room);
        assert_eq!(self.rig.observer.remaining_sends(), 0, "room left over");
    }

    /// One cycle in which the socket takes at most `room` datagrams. Every
    /// publication has more than that waiting, and its receiver has read
    /// all that was sent.
    fn step(&mut self, room: usize) {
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
        self.serve(room);
    }

    /// The sender's part of a cycle.
    fn serve(&mut self, room: usize) {
        let mut rooms = [room, 0];
        self.rig
            .script(room.saturating_sub(self.rig.observer.remaining_sends()));
        if let Some((socket, room)) = &self.other {
            rooms[1] = *room;
            for _ in socket.remaining_sends()..*room {
                socket.push_send(SendResult::Sent {
                    sent: 1,
                    error: None,
                });
            }
        }
        self.taken.lock().unwrap().room = rooms;
        self.rig.cycle(self.now);
    }

    /// Gives the second path room until the data of the first `count`
    /// publications has left on it, and none from then on.
    fn fill_second_path(&mut self, count: usize) {
        self.idle.extend(0..count);
        for room in [8, 0] {
            self.other.as_mut().unwrap().1 = room;
            for _ in 0..40 * self.aliases.len() {
                self.step(4);
            }
        }
        assert_eq!(self.other.as_ref().unwrap().0.remaining_sends(), 0);
    }

    /// Removes the first `count` publications once their data has left.
    fn remove(&mut self, count: usize, linger: u64, interval: u64) {
        self.idle.extend(0..count);
        for _ in 0..20 * self.aliases.len() {
            self.cycle(4);
        }
        for at in 0..count {
            self.remove_drained(at, linger, interval);
        }
    }

    /// Removes publication `at`, all of whose data has left.
    fn remove_drained(&mut self, at: usize, linger: u64, interval: u64) {
        let log = &mut self.rig._logs[at];
        log.publications.clear();
        log.conductors[0].seal().unwrap();
        let _ = log.conductors[0].duty_cycle().unwrap();
        let removed = &mut self.rig.sender.publications[at];
        let reader = &removed.readers()[0];
        assert_eq!(reader.seal_position(), Some(reader.position()), "drained");
        removed.begin_removal(1, linger, interval);
    }

    /// The EOS frames of publication `at`, all of them behind its data.
    fn eos(&self, at: usize) -> Vec<Eos> {
        let session = self.aliases[at].session_id;
        let taken = self.taken.lock().unwrap();
        let eos: Vec<_> = taken
            .eos
            .iter()
            .filter(|eos| eos.session == session)
            .copied()
            .collect();
        drop(taken);
        let data = self.sent(self.aliases[at]);
        assert!(eos.iter().all(|eos| eos.after == data), "{data}: {eos:?}");
        eos
    }

    /// The removals given up with a lane drained, and with one undrained.
    fn given_up(&self) -> (u64, u64) {
        let counters = self.rig.sender.counters();
        (counters.removals_eos_unsent, counters.removals_undrained)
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

/// Publications over two paths, the second with no room yet.
fn over_two_paths(publications: i32) -> Busy {
    let mut busy = Busy::new(0);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    record(&observer, 1, &busy.taken);
    busy.other = Some((observer, 0));
    busy.open_second(socket);
    for session_id in 100..100 + publications {
        busy.add_over_two_paths(session_id, [1, 2]);
    }
    busy
}

/// karyos#1619: the same for publications over two paths. The other path's
/// buffer has no room at all, which is nobody's turn.
#[test]
fn publications_over_two_paths_share_a_full_send_buffer() {
    let mut busy = over_two_paths(3);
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
        record(&observer, 0, &second);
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
            busy.taken.lock().unwrap().room[0] = busy.rig.observer.remaining_sends();
            second.lock().unwrap().room[0] = 4;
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
        record(&observer, 0, &second);
        busy.open_second(socket);
        busy.add_over_two_paths(200, on);
        busy.rig.sender.path_heartbeat_interval = 1_000_000_000;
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
            busy.taken.lock().unwrap().room[0] = 4;
            busy.rig.script(4);
            second.lock().unwrap().room[0] = 4;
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
        // Its announcement and that PATH_HB can have one place each.
        let data = busy.sent(one) + busy.sent(two);
        assert!((2398..=2400).contains(&data), "{data}");
    }
}

/// Publications with a list of `destinations`.
fn with_destinations(publications: i32, destinations: &[SocketAddr]) -> Busy {
    let mut busy = Busy::new(publications);
    for (at, outbound) in busy.rig.sender.publications.iter_mut().enumerate() {
        outbound
            .set_destinations(4, destinations, &[], Some(true))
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
    busy
}

/// karyos#1619: the same for publications with a list of destinations.
#[test]
fn publications_with_destinations_share_a_full_send_buffer() {
    let mut busy = with_destinations(3, &[SocketAddr::from(RECEIVER_SOURCE)]);
    for _ in 0..150 {
        busy.cycle(4);
    }
    let (least, most) = busy.spread(0, 0);
    assert!(least > 0 && most - least <= 4, "{least} to {most}");
}

/// The linger and the interval of the removals here: 100 cycles and 10.
const LINGER: u64 = 100_000;
const INTERVAL: u64 = 10_000;

/// karyos#1622: a removed publication sends its EOS, and its repeats, while
/// another one fills the send buffer in every cycle.
#[test]
fn a_removed_publication_ends_its_stream_under_a_full_send_buffer() {
    for rooms in [&[4][..], &[1], &[4, 0, 0]] {
        let mut busy = Busy::new(2);
        busy.remove(1, LINGER, INTERVAL);
        for cycle in 0..100 {
            busy.cycle(rooms[cycle % rooms.len()]);
        }
        let eos = busy.eos(0).len();
        assert!((7..=10).contains(&eos), "room {rooms:?}: {eos}");
        busy.cycle(4);
        busy.cycle(4);
        busy.cycle(4);
        assert_eq!(
            busy.rig.sender.publications[0].drained_unreported(),
            Some(1)
        );
        assert_eq!(busy.given_up(), (0, 0));
    }
}

/// karyos#1622: an EOS stays behind the data of its lane that still waits
/// for room when the removal begins.
#[test]
fn an_eos_waits_for_the_data_that_still_waits_for_room() {
    let mut busy = Busy::new(2);
    for _ in 0..10 {
        busy.cycle(4);
    }
    busy.idle.push(0);
    let before = busy.sent(busy.aliases[0]);
    let log = &mut busy.rig._logs[0];
    log.publications.clear();
    log.conductors[0].seal().unwrap();
    let _ = log.conductors[0].duty_cycle().unwrap();
    busy.rig.sender.publications[0].begin_removal(1, LINGER, INTERVAL);
    for _ in 0..60 {
        busy.cycle(1);
    }
    assert!(busy.sent(busy.aliases[0]) > before, "data was left");
    assert!(!busy.eos(0).is_empty());
}

/// karyos#1622: with no room at all until its bound, a drained lane sends no
/// EOS, and is not counted as undrained.
#[test]
fn an_eos_that_found_no_room_has_its_own_counter() {
    let mut busy = Busy::new(2);
    busy.remove(1, LINGER, INTERVAL);
    for _ in 0..=101 {
        busy.cycle(0);
    }
    assert_eq!(busy.given_up(), (1, 0));
    for _ in 0..10 {
        busy.cycle(4);
    }
    assert_eq!(busy.eos(0).len(), 0);
    assert_eq!(busy.given_up(), (1, 0), "counted once");
}

/// karyos#1622: many removals at once, whose repeats alone would fill the
/// buffer in every cycle, do not stop a publication with data.
#[test]
fn many_removals_leave_room_for_the_others() {
    let one = [SocketAddr::from(RECEIVER_SOURCE)];
    let mut paths = over_two_paths(4);
    paths.fill_second_path(3);
    for mut busy in [Busy::new(4), with_destinations(4, &one), paths] {
        busy.remove(3, LINGER, 2_000);
        let mark = busy.total();
        for _ in 0..90 {
            busy.cycle(1);
        }
        for at in 0..3 {
            assert!(busy.eos(at).len() >= 10, "{at}: {:?}", busy.eos(at));
        }
        let data = busy.total() - mark;
        assert!(data >= 10, "{data} datagrams of the other one");
    }
}

/// karyos#1622: the bound of a removal runs without a TX half too.
#[test]
fn a_removal_without_its_half_ends_at_the_bound() {
    let mut busy = Busy::new(2);
    busy.remove(1, LINGER, INTERVAL);
    std::mem::forget(std::mem::take(&mut busy.rig.halves));
    for _ in 0..=101 {
        busy.now += 1_000;
        busy.rig.cycle(busy.now);
    }
    assert_eq!(busy.given_up(), (1, 0));
    assert_eq!(
        busy.rig.sender.publications[0].drained_unreported(),
        Some(1)
    );
}

/// karyos#1622: each path gets the EOS. One without room does not stop the
/// repeats on the other, and gets its own as soon as it has room.
#[test]
fn a_removed_publication_ends_its_stream_on_both_paths() {
    let mut busy = over_two_paths(2);
    busy.fill_second_path(1);
    busy.remove(1, LINGER, INTERVAL);
    for _ in 0..45 {
        busy.cycle(4);
    }
    let eos = busy.eos(0);
    assert!(eos.len() >= 4, "{eos:?}");
    assert!(eos.iter().all(|eos| eos.path == 0), "{eos:?}");
    // Between two repeats.
    busy.other.as_mut().unwrap().1 = 1;
    for _ in 0..3 {
        busy.step(4);
    }
    assert!(
        busy.eos(0).iter().any(|eos| eos.path == 1),
        "{:?}",
        busy.eos(0)
    );
    assert_eq!(busy.given_up(), (0, 0));
}

/// karyos#1622: with room for one datagram in a cycle, each destination gets
/// the EOS, not the first one again and again; without a linger too.
#[test]
fn a_removed_publication_ends_its_stream_at_each_destination() {
    let destinations = [
        SocketAddr::from(RECEIVER_SOURCE),
        SocketAddr::from(([10, 0, 0, 10], 5000)),
        SocketAddr::from(([10, 0, 0, 11], 5000)),
    ];
    // Repeats after 100 cycles, after 1, and none.
    for (linger, interval) in [(LINGER, LINGER), (LINGER, 1_000), (0, LINGER)] {
        let mut busy = with_destinations(2, &destinations);
        busy.remove(1, linger, interval);
        let drained = |busy: &Busy| {
            let removed = &busy.rig.sender.publications[0];
            removed.drained_unreported().is_some()
        };
        for _ in 0..40 {
            if !drained(&busy) {
                busy.cycle(1);
            }
        }
        assert_eq!(drained(&busy), linger == 0);
        let eos = busy.eos(0);
        let count = |to| eos.iter().filter(|eos| eos.to == to).count();
        let counts = destinations.map(count);
        let (least, most) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        assert!(
            *least > 0 && most - least <= 1,
            "{linger}, {interval}: {counts:?}"
        );
        assert_eq!(busy.given_up(), (0, 0));
    }
}

impl Busy {
    /// Gives publication `at` an open guard whose control reserve has `burst`
    /// frames.
    fn guard(&mut self, at: usize, burst: u64) {
        let word = Arc::new(karyos_client::HeapWords::zeroed(1));
        word.words()[0].store(
            karyos_sys::guard::created(),
            karyos_sys::sync::Ordering::Release,
        );
        assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
        let spec = super::super::super::data::GuardSpec {
            lease: None,
            handoff_bound: 0,
            word,
            cell: Arc::new(karyos_sys::applied_epoch::AppliedEpoch::new()),
            epoch: 2,
            empty_since: None,
            rate: None,
            reserve: Some(karyos_sys::rate_limit::Rate {
                per_second: 1,
                burst,
            }),
            policy: None,
            frontier: Default::default(),
        };
        let now = self.now;
        self.rig.sender.publications[at].guard(spec, now).unwrap();
    }

    /// Requests an abort of publication `at` that is due at once.
    fn abort(&mut self, at: usize) {
        self.abort_on(at, EndpointId(1));
    }

    /// The same for a publication that is bound on `endpoint`.
    fn abort_on(&mut self, at: usize, endpoint: EndpointId) {
        let sender = &mut self.rig.sender;
        sender.aborts.push(super::super::PendingAbort {
            endpoint,
            alias: self.aliases[at],
            identity: identity(),
            guard_id: 0,
            guard_epoch: 1,
            bytes: super::super::SealedBytes::copy(&ABORT).unwrap(),
            deadline: u64::MAX,
            first: None,
            next_at: 0,
            backoff: 10_000_000,
            generation: sender.key_generation.current(),
            ended: None,
            acked: None,
            cursor: 0,
            round_submitted: false,
            paid: false,
            missed: false,
            round_failed: false,
        });
    }
}

/// The datagram of a test's abort, which only the hook below looks at.
const ABORT: [u8; 40] = [0xAB; 40];

/// karyos#1624: while one publication fills the send buffer, the path
/// heartbeats of an idle one leave at their interval and its abort leaves
/// within a few cycles, also where there is room only in some cycles. The busy
/// one goes on.
#[test]
fn a_path_heartbeat_and_an_abort_find_room_in_a_full_send_buffer() {
    for rooms in [&[4][..], &[1], &[1, 0], &[4, 0, 0]] {
        let mut busy = Busy::new(2);
        busy.idle.push(0);
        // 24 cycles of 1 us.
        busy.rig.sender.path_heartbeat_interval = 24_000;
        busy.rig.sender.sender_heartbeat_interval = 1_000_000_000;
        for cycle in 0..48 {
            busy.cycle(rooms[cycle % rooms.len()]);
        }
        let (before, data) = (busy.rig.sender.counters(), busy.total());
        busy.abort(0);
        let mut left_at = None;
        for cycle in 0..480 {
            busy.cycle(rooms[cycle % rooms.len()]);
            if left_at.is_none() && busy.rig.sender.counters().aborts_sent > 0 {
                left_at = Some(cycle);
            }
        }
        let after = busy.rig.sender.counters();
        let beats = after.path_heartbeats_sent - before.path_heartbeats_sent;
        assert!((14..=20).contains(&beats), "{rooms:?}: {beats} heartbeats");
        assert!(left_at.is_some_and(|at| at <= 12), "{rooms:?}: {left_at:?}");
        assert_eq!(after.abort_send_failures, 0, "no room is no failed attempt");
        // All the room that the controls left.
        let room: usize = (0..480).map(|cycle| rooms[cycle % rooms.len()]).sum();
        assert_eq!(
            busy.total() - data + usize::try_from(beats).unwrap() + 1,
            room,
            "{rooms:?}"
        );
    }
}

/// karyos#1624: controls that are due all the time leave the first sends
/// their room.
#[test]
fn controls_that_are_always_due_leave_room_for_data() {
    for rooms in [&[4][..], &[1], &[1, 0], &[1, 0, 0]] {
        let mut busy = Busy::new(6);
        busy.idle.extend(0..5);
        busy.rig.sender.path_heartbeat_interval = 0;
        busy.rig.sender.sender_heartbeat_interval = 1_000_000_000;
        for at in 0..5 {
            for _ in 0..40 {
                busy.abort(at);
            }
        }
        for cycle in 0..300 {
            busy.cycle(rooms[cycle % rooms.len()]);
        }
        let room: usize = (0..300).map(|cycle| rooms[cycle % rooms.len()]).sum();
        let (data, counters) = (busy.total(), busy.rig.sender.counters());
        assert!(data * 3 >= room, "{rooms:?}: {data} of {room}");
        assert!(counters.path_heartbeats_sent * 8 >= room as u64);
        assert!(counters.aborts_sent * 8 >= room as u64);
    }
}

/// karyos#1624: an abort round that finds no room goes on where it stopped:
/// each receiver gets it once before any gets it again, and pays once from
/// the control reserve of the guard, which has just enough for one round.
#[test]
fn an_abort_round_without_room_goes_on_at_the_same_receiver() {
    for room in [1, 2, 4] {
        let mut busy = Busy::new(2);
        busy.idle.push(0);
        busy.rig.sender.path_heartbeat_interval = 1_000_000_000;
        let to = Arc::new(Mutex::new(Vec::new()));
        let (taken, aborts) = (Arc::clone(&busy.taken), Arc::clone(&to));
        busy.rig
            .observer
            .set_send_hook(Box::new(move |route, datagrams| {
                let mut taken = taken.lock().unwrap();
                let Some(left) = taken.room[0].checked_sub(1) else {
                    return;
                };
                taken.room[0] = left;
                if datagrams[0] == ABORT {
                    aborts.lock().unwrap().push(route.address());
                } else if let Ok(Datagram::DataBatch(data)) = classify(datagrams[0]) {
                    taken.sessions.push(data.alias().session_id);
                }
            }));
        let mut wanted = vec![SocketAddr::from(RECEIVER_SOURCE)];
        for port in 7001..7008 {
            let source = SocketAddr::from(([10, 0, 0, 9], port));
            let mut answer = super::sm_answer([u64::from(port), 1], 0);
            answer.alias = busy.aliases[0];
            busy.rig
                .sender
                .bind(EndpointId(1), source, &answer, None, 1_000);
            wanted.push(source);
        }
        busy.guard(0, 8);
        for _ in 0..4 {
            busy.cycle(room);
        }
        busy.abort(0);
        for _ in 0..40 {
            busy.cycle(room);
        }
        let sent_to = to;
        let mut to = sent_to.lock().unwrap().clone();
        to.sort_unstable();
        wanted.sort_unstable();
        assert_eq!(to, wanted, "room {room}");
        let counters = busy.rig.sender.counters();
        assert_eq!((counters.aborts_sent, counters.aborts_held), (1, 0));
        // The next round pays for each frame again, and the reserve is empty.
        busy.now += 10_000_000;
        for _ in 0..40 {
            busy.cycle(room);
        }
        assert_eq!(sent_to.lock().unwrap().len(), wanted.len(), "room {room}");
        assert!(busy.rig.sender.counters().aborts_held > 0);
    }
}

/// karyos#1624: repairs that take all the room are others too: a path heartbeat
/// leaves between them.
#[test]
fn a_path_heartbeat_leaves_between_repairs() {
    let mut config = AgentConfig::default();
    config.repair.budget.bytes = super::FRAME;
    let mut rig = RepairRig::new(config, &[alias()], 4);
    rig.sender.path_heartbeat_interval = 0;
    let source = SocketAddr::from(RECEIVER_SOURCE);
    rig.nak(alias(), source, 0, 4 * 1056);
    for (now, repairs, beats) in [(3, 1, 0), (4, 1, 1), (5, 2, 1), (6, 2, 2)] {
        let before = rig.sender.counters().path_heartbeats_sent;
        assert!(before <= beats);
        rig.script(1);
        rig.cycle(now);
        let counters = rig.sender.counters();
        assert_eq!(
            (counters.repairs, counters.path_heartbeats_sent),
            (repairs, beats),
            "cycle {now}"
        );
    }
}

/// karyos#1624: a repair on another endpoint is nobody's room here: where only
/// controls ask for room, they get no place before the first sends.
#[test]
fn a_repair_gives_no_place_on_another_endpoint() {
    let mut config = AgentConfig::default();
    config.repair.budget.bytes = super::FRAME;
    let rig = RepairRig::new(config, &[alias()], 4);
    let mut busy = Busy {
        rig,
        aliases: vec![alias()],
        taken: Arc::default(),
        now: 1_000,
        idle: Vec::new(),
        other: None,
    };
    let socket = ScriptedSocket::new();
    let second = socket.observer();
    busy.open_second(socket);
    busy.add_over_two_paths(200, [2, 1]);
    busy.rig.sender.path_heartbeat_interval = 0;
    busy.abort_on(1, EndpointId(2));
    let source = SocketAddr::from(RECEIVER_SOURCE);
    busy.rig.nak(alias(), source, 0, 4 * 1056);
    for _ in 0..4 {
        busy.now += 1_000;
        busy.rig.script(1);
        let tried = second.send_calls();
        busy.rig.cycle(busy.now);
        assert!(second.send_calls() > tried, "the abort found no room");
        assert!(!busy.rig.sender.short_room.has_place(EndpointId(2)));
    }
    assert!(busy.rig.sender.counters().repairs >= 2);
}

/// karyos#1624: the heartbeats of idle lanes are others too: while they take all
/// the room, path heartbeats and an abort leave between them.
#[test]
fn controls_find_room_between_the_heartbeats_of_idle_lanes() {
    for mut busy in [Busy::new(8), over_two_paths(8)] {
        busy.idle.extend(0..8);
        busy.rig.sender.sender_heartbeat_interval = 0;
        busy.rig.sender.path_heartbeat_interval = 24_000;
        busy.abort(0);
        for _ in 0..500 {
            busy.step(4);
        }
        let counters = busy.rig.sender.counters();
        assert_eq!(counters.aborts_sent, 1);
        assert!(counters.path_heartbeats_sent >= 8 * 15, "{counters:?}");
        assert!(counters.heartbeats_sent >= 1_000, "{counters:?}");
    }
}

/// Aborts of one publication on one endpoint, and the receivers they are tried
/// at.
struct Aborts {
    busy: Busy,
    tried: Arc<Mutex<Vec<u16>>>,
}

/// `aborts_sent`, `aborts_resent` and `abort_send_failures`.
type AbortCounts = (u64, u64, u64);

impl Aborts {
    /// One abort for the receivers at `ports`, whose guard has the reserve for
    /// `burst` frames.
    fn new(ports: &[u16], burst: u64) -> Self {
        let mut busy = Busy::new(1);
        busy.idle.push(0);
        busy.rig.sender.path_heartbeat_interval = 1_000_000_000_000;
        busy.rig.sender.sender_heartbeat_interval = 1_000_000_000_000;
        busy.rig.sender.bindings.clear();
        for port in ports {
            let source = SocketAddr::from(([10, 0, 0, 9], *port));
            let mut answer = super::sm_answer([u64::from(*port), 1], 0);
            answer.alias = busy.aliases[0];
            busy.rig
                .sender
                .bind(EndpointId(1), source, &answer, None, 1_000);
        }
        let tried = Arc::new(Mutex::new(Vec::new()));
        let to = Arc::clone(&tried);
        busy.rig
            .observer
            .set_send_hook(Box::new(move |route, datagrams| {
                if datagrams[0] == ABORT {
                    to.lock().unwrap().push(route.address().port());
                }
            }));
        busy.guard(0, burst);
        busy.rig.cycle(busy.now);
        busy.abort(0);
        Self { busy, tried }
    }

    /// Binds every receiver to the next incarnation of the same alias.
    fn rebind(&mut self) {
        for binding in &mut self.busy.rig.sender.bindings {
            binding.identity.incarnation += 1;
        }
    }

    /// The receivers are bound to the next incarnation, which has an abort of
    /// its own.
    fn another(&mut self) {
        self.rebind();
        self.busy.abort(0);
        let abort = self.busy.rig.sender.aborts.last_mut().unwrap();
        abort.identity.incarnation += 1;
    }

    /// One cycle `after` ns later: the ports tried, and the counters.
    fn cycle(&mut self, after: u64, results: &[Result<(), Errno>]) -> (Vec<u16>, AbortCounts) {
        for result in results {
            match result {
                Ok(()) => self.busy.rig.script(1),
                Err(error) => {
                    self.busy.rig.observer.push_send(SendResult::Error(*error));
                }
            }
        }
        self.busy.now += after;
        self.busy.rig.cycle(self.busy.now);
        assert_eq!(self.busy.rig.observer.remaining_sends(), 0);
        let counters = self.busy.rig.sender.counters();
        let counts = (
            counters.aborts_sent,
            counters.aborts_resent,
            counters.abort_send_failures,
        );
        (std::mem::take(&mut *self.tried.lock().unwrap()), counts)
    }

    fn held(&self) -> u64 {
        self.busy.rig.sender.counters().aborts_held
    }
}

/// karyos#1624: a receiver that the kernel has no buffers for holds up no
/// other one, also where it never has any. It is tried again in each duty, and
/// the next round does not wait for it. The guard has the reserve for one
/// frame to each receiver in each round, and none for a second try.
#[test]
fn a_receiver_without_buffers_holds_up_no_other_one() {
    let mut aborts = Aborts::new(&[6666, 7001, 7002], 13);
    let mut cycle = |after, results: &[_]| {
        let cycle = aborts.cycle(after, results);
        assert_eq!(aborts.held(), 0);
        cycle
    };
    let none = Err(Errno::NOBUFS);
    let all = vec![6666, 7001, 7002];
    // Nobody got it: again at once.
    assert_eq!(cycle(1_000, &[none; 3]), (all.clone(), (0, 0, 0)));
    assert_eq!(
        cycle(1_000, &[none, Ok(()), Ok(())]),
        (all.clone(), (1, 0, 0))
    );
    assert_eq!(cycle(1_000, &[none]), (vec![6666], (1, 0, 0)));
    // A full buffer in between.
    assert_eq!(cycle(1_000, &[]), (vec![6666], (1, 0, 0)));
    assert_eq!(cycle(1_000, &[none]), (vec![6666], (1, 0, 0)));
    // The next round.
    assert_eq!(
        cycle(20_000_000, &[none, Ok(()), Ok(())]),
        (all.clone(), (1, 1, 0))
    );
    assert_eq!(cycle(1_000, &[Ok(())]), (vec![6666], (1, 1, 0)));
    assert_eq!(cycle(1_000, &[]), (vec![], (1, 1, 0)));
    // One that a full buffer stops on its way.
    assert_eq!(cycle(40_000_000, &[none]), (vec![6666, 7001], (1, 1, 0)));
    assert_eq!(
        cycle(1_000, &[Ok(()), Ok(())]),
        (vec![7001, 7002], (1, 2, 0))
    );
    assert_eq!(cycle(1_000, &[Ok(())]), (vec![6666], (1, 2, 0)));
    // One that fails for another reason is a failed attempt, whoever missed
    // the one before.
    assert_eq!(
        cycle(80_000_000, &[none, Ok(()), Ok(())]),
        (all.clone(), (1, 3, 0))
    );
    let failed = Err(Errno::INTR);
    assert_eq!(cycle(160_000_000, &[failed; 3]), (all, (1, 3, 1)));
    assert_eq!(cycle(1_000, &[]), (vec![], (1, 3, 1)));
}

/// karyos#1624: where nobody got the frame, and one receiver failed for another
/// reason, the next round waits, so that one does not pay in each duty. The
/// receiver without buffers is still tried, and the schedule begins when it
/// gets the frame.
#[test]
fn a_round_that_failed_otherwise_too_waits() {
    let mut aborts = Aborts::new(&[6666, 7001], 7);
    let (none, failed) = (Err(Errno::NOBUFS), Err(Errno::INTR));
    let both = vec![6666, 7001];
    assert_eq!(
        aborts.cycle(1_000, &[none, failed]),
        (both.clone(), (0, 0, 1))
    );
    for _ in 0..8 {
        assert_eq!(aborts.cycle(1_000, &[none]), (vec![6666], (0, 0, 1)));
    }
    // The next round, which a full buffer stops on its way.
    assert_eq!(aborts.cycle(10_000_000, &[failed]), (both, (0, 0, 1)));
    assert_eq!(aborts.cycle(1_000, &[none]), (vec![7001], (0, 0, 2)));
    assert_eq!(aborts.cycle(1_000, &[Ok(())]), (vec![7001], (1, 0, 2)));
    assert_eq!(aborts.cycle(1_000, &[]), (vec![], (1, 0, 2)));
    assert_eq!(
        aborts.cycle(10_000_000, &[Ok(()), Ok(())]),
        (vec![6666, 7001], (1, 1, 2))
    );
    // A lack of buffers alone: again at once.
    for after in [20_000_000, 1_000, 1_000] {
        assert_eq!(
            aborts.cycle(after, &[none; 2]),
            (vec![6666, 7001], (1, 1, 2))
        );
    }
    assert_eq!(aborts.held(), 0);
}

/// karyos#1624: a round without receivers is a failed attempt, also where the
/// one that missed the round before is gone.
#[test]
fn a_round_without_receivers_waits() {
    let mut aborts = Aborts::new(&[6666, 7001], 2);
    assert_eq!(
        aborts.cycle(1_000, &[Err(Errno::NOBUFS), Ok(())]),
        (vec![6666, 7001], (1, 0, 0))
    );
    aborts.busy.rig.sender.bindings.clear();
    for after in [10_000_000, 1_000] {
        assert_eq!(aborts.cycle(after, &[]), (vec![], (1, 0, 1)));
    }
}

/// karyos#1751: an abort is not tried at a receiver that is bound to another
/// incarnation with the same alias, neither in its round nor at once.
#[test]
fn an_abort_goes_to_no_receiver_of_another_incarnation() {
    let mut aborts = Aborts::new(&[6666, 7001], 4);
    let none = Err(Errno::NOBUFS);
    assert_eq!(
        aborts.cycle(1_000, &[none, Ok(())]),
        (vec![6666, 7001], (1, 0, 0))
    );
    aborts.rebind();
    for (after, failed) in [(1_000, 0), (10_000_000, 1)] {
        assert_eq!(aborts.cycle(after, &[]), (vec![], (1, 0, failed)));
    }
    aborts.busy.abort(0);
    aborts.busy.rig.sender.aborts[1].identity.incarnation += 1;
    assert_eq!(
        aborts.cycle(1_000, &[Ok(()), Ok(())]),
        (vec![6666, 7001], (2, 0, 1))
    );
}

/// karyos#1751: a session that goes takes the abort of its incarnation with it,
/// counted once, whether it had ended or not. One of another incarnation or of
/// another publication stays.
#[test]
fn a_session_settles_only_its_own_abort() {
    for (ended, interrupted) in [(None, 1), (Some(true), 0), (Some(false), 0)] {
        let mut busy = Busy::new(2);
        for at in [1, 0, 0] {
            busy.abort(at);
        }
        let sender = &mut busy.rig.sender;
        let alias = busy.aliases[0];
        let held = sender.sessions.identity(EndpointId(1), alias).unwrap();
        for (abort, incarnation) in sender.aborts.iter_mut().zip([0, 1, 0]) {
            abort.identity = held;
            abort.identity.incarnation += incarnation;
        }
        sender.aborts[2].ended = ended;
        for _ in 0..2 {
            sender.settle_aborts(EndpointId(1), alias);
            assert_eq!(sender.aborts.len(), 2);
            assert_eq!(sender.counters().aborts_interrupted, interrupted);
        }
        assert_eq!(sender.aborts[0].alias, busy.aliases[1]);
        assert_eq!(sender.aborts[1].identity.incarnation, held.incarnation + 1);
    }
}

/// karyos#1624: the abort of a new incarnation pays for its frame, although an
/// older one that is gone had paid at the same receiver.
#[test]
fn a_new_incarnation_pays_for_its_own_abort() {
    let mut aborts = Aborts::new(&[7001], 1);
    let none = Err(Errno::NOBUFS);
    assert_eq!(aborts.cycle(1_000, &[none]), (vec![7001], (0, 0, 0)));
    assert_eq!(aborts.held(), 0);
    aborts.another();
    aborts.busy.rig.sender.aborts.remove(0);
    assert_eq!(aborts.cycle(1_000, &[]), (vec![], (0, 0, 0)));
    assert_eq!(aborts.held(), 1);
}

/// karyos#1624: an abort that ended, and is not reported yet, does not keep a
/// newer one from being tried again at once.
#[test]
fn an_ended_abort_keeps_no_receiver() {
    let mut aborts = Aborts::new(&[7001], 2);
    let none = Err(Errno::NOBUFS);
    assert_eq!(aborts.cycle(1_000, &[none]), (vec![7001], (0, 0, 0)));
    aborts.another();
    aborts.busy.rig.sender.aborts[0].ended = Some(true);
    for _ in 0..4 {
        assert_eq!(aborts.cycle(1_000, &[none]), (vec![7001], (0, 0, 0)));
    }
    assert_eq!(aborts.held(), 0);
}

/// karyos#1624: a path heartbeat or an abort that found no buffers has a place
/// too.
#[test]
fn a_control_without_buffers_has_a_place() {
    for abort in [false, true] {
        let mut busy = Busy::new(2);
        busy.idle.push(0);
        busy.cycle(4);
        busy.rig.sender.path_heartbeat_interval = if abort { 1_000_000_000_000 } else { 0 };
        if abort {
            busy.abort(0);
        }
        busy.rig.script(1);
        for _ in 0..8 {
            busy.rig
                .observer
                .push_send(SendResult::Error(Errno::NOBUFS));
        }
        busy.step(4);
        assert!(busy.rig.observer.remaining_sends() > 0);
        assert!(
            busy.rig.sender.short_room.has_place(EndpointId(1)),
            "{abort}"
        );
    }
}

/// karyos#1624: a round that found no room on the way counts as sent, although
/// its last frame then fails.
#[test]
fn a_round_that_waited_keeps_what_it_sent() {
    let mut busy = Busy::new(1);
    busy.idle.push(0);
    busy.rig.sender.path_heartbeat_interval = 1_000_000_000_000;
    busy.rig.sender.sender_heartbeat_interval = 1_000_000_000_000;
    let mut answer = super::sm_answer([7001, 1], 0);
    answer.alias = busy.aliases[0];
    let source = SocketAddr::from(([10, 0, 0, 9], 7001));
    busy.rig
        .sender
        .bind(EndpointId(1), source, &answer, None, 1_000);
    busy.abort(0);
    busy.rig.script(1);
    busy.rig.cycle(2_000);
    assert_eq!(busy.rig.sender.counters().aborts_sent, 0);
    busy.rig.observer.push_send(SendResult::Error(Errno::INTR));
    busy.rig.cycle(3_000);
    let counters = busy.rig.sender.counters();
    assert_eq!((counters.aborts_sent, counters.abort_send_failures), (1, 0));
}

/// karyos#1624: an abort that ended before its place came leaves none behind.
#[test]
fn an_abort_that_ended_leaves_no_place() {
    let mut busy = Busy::new(2);
    busy.idle.push(0);
    busy.rig.sender.path_heartbeat_interval = 1_000_000_000_000;
    for _ in 0..4 {
        busy.cycle(4);
    }
    busy.abort(0);
    busy.cycle(4);
    let has_place = |busy: &Busy| busy.rig.sender.short_room.has_place(EndpointId(1));
    assert!(has_place(&busy));
    busy.rig.sender.aborts.clear();
    busy.cycle(4);
    assert!(!has_place(&busy));
}

/// karyos#1624: at the start of a cycle too, heartbeats come before aborts, and
/// an abort takes only what the control budget left.
#[test]
fn an_early_abort_takes_only_what_the_control_budget_left() {
    let mut busy = Busy::new(2);
    busy.idle.push(0);
    busy.rig.sender.path_heartbeat_interval = 0;
    for _ in 0..4 {
        busy.cycle(4);
    }
    busy.rig.sender.set_control_budget(1);
    busy.abort(0);
    for _ in 0..20 {
        busy.cycle(4);
    }
    assert_eq!(busy.rig.sender.counters().aborts_sent, 0);
    busy.rig.sender.set_control_budget(2);
    for _ in 0..4 {
        busy.cycle(4);
    }
    assert_eq!(busy.rig.sender.counters().aborts_sent, 1);
}

/// karyos#1624: an abort round that ends at the start of a cycle is charged to
/// the control budget: another abort finds that much less at its end.
#[test]
fn an_early_abort_is_part_of_the_control_budget() {
    let mut busy = Busy::new(2);
    let socket = ScriptedSocket::new();
    let second = socket.observer();
    busy.open_second(socket);
    busy.add_over_two_paths(200, [2, 1]);
    busy.idle.extend([0, 2]);
    busy.rig.sender.path_heartbeat_interval = 1_000_000_000_000;
    busy.rig.sender.sender_heartbeat_interval = 1_000_000_000_000;
    for _ in 0..4 {
        busy.step(4);
    }
    busy.abort(0);
    busy.step(4);
    assert!(busy.rig.sender.short_room.has_place(EndpointId(1)));
    busy.rig.sender.set_control_budget(1);
    busy.abort_on(2, EndpointId(2));
    for _ in 0..4 {
        second.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    busy.step(4);
    assert_eq!(busy.rig.sender.counters().aborts_sent, 1);
    busy.step(4);
    assert_eq!(busy.rig.sender.counters().aborts_sent, 2);
}

/// karyos#1624: an endpoint that the agent no longer holds has no place left.
#[test]
fn an_endpoint_that_went_away_has_no_place() {
    let mut busy = Busy::new(2);
    busy.idle.push(0);
    busy.rig.sender.path_heartbeat_interval = 0;
    let has_place = |busy: &Busy| busy.rig.sender.short_room.has_place(EndpointId(1));
    while !has_place(&busy) {
        busy.cycle(4);
    }
    std::mem::forget(std::mem::take(&mut busy.rig.halves));
    busy.rig.cycle(busy.now + 1);
    assert!(!has_place(&busy));
}

/// karyos#1622: a path that never had room for the EOS is counted, once,
/// although the other path got it. One that got it, and then had no room for a
/// repeat, is not.
#[test]
fn an_eos_that_never_left_on_one_path_is_counted() {
    for (linger, before) in [(LINGER, 0), (0, 0), (LINGER, 5)] {
        let mut busy = over_two_paths(2);
        busy.fill_second_path(1);
        busy.remove(1, linger, INTERVAL);
        busy.other.as_mut().unwrap().1 = 1;
        for _ in 0..before {
            busy.step(4);
        }
        busy.other.as_mut().unwrap().1 = 0;
        for _ in 0..120 {
            busy.step(4);
        }
        assert_eq!(
            busy.rig.sender.publications[0].drained_unreported(),
            Some(1)
        );
        let eos = busy.eos(0);
        assert!(eos.iter().any(|eos| eos.path == 0), "{eos:?}");
        assert_eq!(eos.iter().any(|eos| eos.path == 1), before > 0, "{eos:?}");
        assert_eq!(busy.given_up(), (u64::from(before == 0), 0));
    }
}

/// karyos#1622: a destination whose EOS did not leave for a reason that ends
/// gets it at the next try, without a linger too. Only a full socket keeps the
/// others from being tried in the same cycle.
#[test]
fn an_eos_that_failed_for_now_is_tried_again() {
    let destinations = [9, 10, 11].map(|host| SocketAddr::from(([10, 0, 0, host], 5000)));
    for (error, tried) in [
        (Errno::AGAIN, [9, 10, 10, 11]),
        (Errno::NOBUFS, [9, 10, 11, 10]),
        (Errno::INTR, [9, 10, 11, 10]),
        (Errno::CONNREFUSED, [9, 10, 11, 10]),
    ] {
        let mut busy = with_destinations(1, &destinations);
        busy.remove_drained(0, 0, INTERVAL);
        busy.rig.script(1);
        busy.rig.observer.push_send(SendResult::Error(error));
        busy.rig.script(8);
        busy.taken.lock().unwrap().room[0] = 8;
        for _ in 0..3 {
            busy.now += 1_000;
            busy.rig.cycle(busy.now);
        }
        let to: Vec<_> = busy.eos(0).iter().map(|eos| eos.to).collect();
        let tried = tried.map(|host| SocketAddr::from(([10, 0, 0, host], 5000)));
        assert_eq!(to, tried, "{error:?}");
        assert!(
            busy.rig.sender.publications[0]
                .drained_unreported()
                .is_some()
        );
        assert_eq!(busy.given_up(), (0, 0));
    }
}

/// karyos#1622: a destination or path where every try of the EOS failed never
/// got it and is counted, once, also when the first try there found the socket
/// full. One that got it, and where a repeat failed, is not, nor is one that
/// got it after a send error that passed (karyos#1677).
#[test]
fn an_eos_that_kept_failing_is_counted() {
    let sent = SendResult::Sent {
        sent: 1,
        error: None,
    };
    let (denied, full) = (
        SendResult::Error(Errno::ACCES),
        SendResult::Error(Errno::AGAIN),
    );
    let later = SendResult::Error(Errno::NOBUFS);
    let destinations = [9, 10, 11].map(|host| SocketAddr::from(([10, 0, 0, host], 5000)));
    for (linger, interval, first, unsent, ends) in [
        (0, INTERVAL, &[sent, denied, sent][..], 0, 3),
        (0, INTERVAL, &[sent, full, denied, sent], 0, 4),
        (0, INTERVAL, &[sent, denied, full, sent], 0, 3),
        (
            0,
            INTERVAL,
            &[&[sent, denied, sent][..], &[denied; 8]].concat(),
            1,
            11,
        ),
        (
            0,
            INTERVAL,
            &[&[sent, full, denied, sent][..], &[denied; 8]].concat(),
            1,
            11,
        ),
        (1_000, 1_000, &[sent, later, sent, denied], 1, 2),
        (LINGER, INTERVAL, &[sent, denied, sent], 0, 101),
        (
            LINGER,
            INTERVAL,
            &[&[sent, denied, sent][..], &[denied; 300]].concat(),
            1,
            101,
        ),
        (
            LINGER,
            INTERVAL,
            &[sent, sent, sent, sent, denied, sent],
            0,
            101,
        ),
    ] {
        let mut busy = with_destinations(1, &destinations);
        busy.remove_drained(0, linger, interval);
        for result in first {
            busy.rig.observer.push_send(*result);
        }
        let mut cycles = 0;
        while busy.rig.sender.publications[0]
            .drained_unreported()
            .is_none()
        {
            cycles += 1;
            assert!(cycles <= 120, "{linger}, {first:?}");
            if busy.rig.observer.remaining_sends() <= 1 {
                busy.rig.script(3);
            }
            busy.now += 1_000;
            busy.rig.cycle(busy.now);
        }
        assert_eq!(busy.given_up(), (unsent, 0), "{linger}, {first:?}");
        assert_eq!(cycles, ends, "{linger}, {first:?}");
    }

    let mut busy = over_two_paths(1);
    busy.idle.push(0);
    busy.remove_drained(0, 0, INTERVAL);
    let (second, room) = busy.other.as_mut().unwrap();
    *room = 0;
    let second = second.observer();
    for _ in 0..16 {
        second.push_send(denied);
    }
    for _ in 0..12 {
        busy.step(4);
    }
    assert!(busy.eos(0).iter().any(|eos| eos.path == 0));
    assert_eq!(busy.given_up(), (1, 0));
}
