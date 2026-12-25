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

/// Publications with data all the time on one endpoint.
struct Busy {
    rig: RepairRig,
    aliases: Vec<Alias>,
    taken: Arc<Mutex<Taken>>,
    now: u64,
    /// The publications that get no data.
    idle: Vec<usize>,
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
        let record = Arc::clone(&taken);
        rig.observer.set_send_hook(Box::new(move |_, datagrams| {
            let mut taken = record.lock().unwrap();
            // The script takes the first datagram of a call, or none.
            if let Some(left) = taken.room.checked_sub(1) {
                taken.room = left;
                if let Ok(Datagram::DataBatch(data)) = classify(datagrams[0]) {
                    taken.sessions.push(data.alias().session_id);
                }
            }
        }));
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

/// karyos#1619: the same for publications over two paths. The other path's
/// buffer has no room at all, which is nobody's turn.
#[test]
fn publications_over_two_paths_share_a_full_send_buffer() {
    let source = SocketAddr::from(RECEIVER_SOURCE);
    let mut busy = Busy::new(0);
    let other = SocketsEndpoint::open(
        &super::loopback(),
        InstanceId::new(NonZeroU32::new(2).unwrap()),
        ScriptedSocket::new(),
    )
    .unwrap();
    let (tx, _rx) = other.split().unwrap();
    busy.rig.halves.push((EndpointId(2), Half::tx(tx)));
    let (replies, _keep) = ring::<AgentEvent<Os>>(NonZeroUsize::new(8).unwrap());
    for session_id in 100..103 {
        let alias = Alias {
            session_id,
            ..alias()
        };
        let publication = Publication {
            alias,
            ..super::publication(EndpointId(1))
        };
        let (outbound, log) = outbound_routed(
            &[(EndpointId(1), source), (EndpointId(2), source)],
            alias,
            publication.term,
            1,
            true,
        );
        let added = busy.rig.sender.command(AgentCommand::<Os>::AddPublication {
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
        busy.rig
            .sender
            .bind(EndpointId(1), source, &answer, None, 0);
        busy.rig._logs.push(log);
        busy.aliases.push(alias);
    }
    for _ in 0..150 {
        busy.cycle(4);
    }
    let (least, most) = busy.spread(0, 0);
    assert!(least > 0 && most - least <= 4, "{least} to {most}");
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
