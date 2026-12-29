// SPDX-License-Identifier: Apache-2.0

//! The `ClusteredService` delivery path (C10, karyos#686) on the
//! harness's reference core, on 3 and 5 servers:
//!
//! - a client registers, and its requests reach the log through the
//!   service container and their outcomes return to it;
//! - every replica applies the same entries to the same state, sessions
//!   and outcomes;
//! - a request sent twice is applied once, the second copy answered from
//!   the session table;
//! - a restarted server rebuilds its container from the log.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use karyos_archive::segment::Geometry;
use karyos_cluster::DedupConfig;
use karyos_cluster::service::ContainerConfig;
use karyos_sim::cluster::ClusterSim;
use karyos_sim::disk::{SimDisk, Survives};
use karyos_sim::harness::delivery::{
    Answer, AppendService, Delivery, DeliveryClient, DeliveryMember, DeliveryServer,
};
use karyos_sim::harness::reference::{LEADER, Message, Reference};
use karyos_sim::net::{LinkConfig, NodeId};
use karyos_sim::scenarios;

type Member = DeliveryMember<Reference, AppendService>;
type Sim = ClusterSim<Member, Delivery<Message>>;

fn config() -> ContainerConfig {
    ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(8)
            .with_window(8)
            .with_response_bytes(16),
    )
}

/// `servers` servers, then `clients`, each sending to the leader.
fn cluster(seed: u64, servers: u32, clients: Vec<Vec<Vec<u8>>>, twice: bool) -> (Sim, Vec<NodeId>) {
    let mut sim = Sim::new("delivery", seed, LinkConfig::default()).unwrap();
    for id in 0..servers {
        let server = DeliveryServer::new(
            id,
            (0..servers).collect(),
            SimDisk::new(),
            Survives::Synced,
            Geometry::new(4096, 4096).unwrap(),
            AppendService::default(),
            config(),
        )
        .unwrap();
        assert_eq!(
            sim.add_node(Member::Server(Box::new(server)), 0, 0)
                .unwrap(),
            id
        );
    }
    let ids = clients
        .into_iter()
        .zip(servers..)
        .map(|(commands, id)| {
            let client = DeliveryClient::new(id, LEADER, commands);
            let client = if twice { client.twice() } else { client };
            assert_eq!(sim.add_node(Member::Client(client), 0, 0).unwrap(), id);
            id
        })
        .collect();
    (sim, ids)
}

fn values(values: &[u64]) -> Vec<Vec<u8>> {
    values
        .iter()
        .map(|value| value.to_le_bytes().to_vec())
        .collect()
}

fn count(count: u64) -> Answer {
    Answer::Applied(count.to_le_bytes().to_vec())
}

fn server(sim: &Sim, id: NodeId) -> &DeliveryServer<Reference, AppendService> {
    sim.node(id).and_then(Member::server).unwrap()
}

fn client(sim: &Sim, id: NodeId) -> &DeliveryClient {
    sim.node(id).and_then(Member::client).unwrap()
}

/// Every server applied the same entries to the same state and sessions,
/// with the same outcomes.
fn replicas_agree(sim: &Sim, servers: u32) {
    let first = server(sim, 0);
    for id in 1..servers {
        let other = server(sim, id);
        assert_eq!(
            other.container().applied(),
            first.container().applied(),
            "{id}"
        );
        assert_eq!(
            other.container().service(),
            first.container().service(),
            "{id}"
        );
        assert_eq!(
            other.container().sessions().encode(),
            first.container().sessions().encode(),
            "{id}"
        );
        assert_eq!(other.outcomes(), first.outcomes(), "{id}");
    }
}

#[test]
fn test_delivery_a_request_reaches_the_log_and_its_outcome_returns_on_3_and_5_servers() {
    for servers in [3, 5] {
        for seed in scenarios::seeds() {
            let (mut sim, clients) = cluster(
                seed,
                servers,
                vec![values(&[10, 20, 30]), values(&[40])],
                false,
            );
            sim.run_for(600).unwrap();
            for &id in &clients {
                assert!(client(&sim, id).done(), "{servers} servers, seed {seed}");
                assert!(client(&sim, id).epoch().is_some());
            }
            // Each answer is the count after its command, in the order
            // the log applied them.
            let answers: Vec<_> = clients
                .iter()
                .flat_map(|&id| client(&sim, id).answers().to_vec())
                .collect();
            assert_eq!(answers.len(), 4);
            for (_, answer) in &answers {
                assert!(matches!(answer, Answer::Applied(_)), "{answer:?}");
            }
            let mut counts: Vec<_> = answers.into_iter().map(|(_, answer)| answer).collect();
            counts.sort_by_key(|answer| format!("{answer:?}"));
            let mut wanted: Vec<_> = (1..=4).map(count).collect();
            wanted.sort_by_key(|answer| format!("{answer:?}"));
            assert_eq!(counts, wanted, "{servers} servers, seed {seed}");
            let mut applied = server(&sim, LEADER).container().service().values.clone();
            applied.sort_unstable();
            assert_eq!(applied, [10, 20, 30, 40]);
            replicas_agree(&sim, servers);
        }
    }
}

/// karyos#686, condition 1, through the harness: the same seed gives the
/// same run, and every replica of it the same state and outcomes.
#[test]
fn test_delivery_every_replica_gives_the_same_state_and_outcomes() {
    for servers in [3, 5] {
        let run = || {
            let (mut sim, _) = cluster(3, servers, vec![values(&[1, 2]), values(&[3, 4])], false);
            sim.run_for(600).unwrap();
            replicas_agree(&sim, servers);
            let leader = server(&sim, LEADER);
            (
                leader.container().service().clone(),
                leader.container().sessions().encode(),
                leader.outcomes().to_vec(),
            )
        };
        assert_eq!(run(), run(), "{servers} servers");
    }
}

/// karyos#927: the leader writes the session bounds into the log, and
/// every replica applies them as an entry, so a restarted one reads them
/// from the log.
#[test]
fn test_delivery_the_session_bounds_are_a_log_entry_on_every_replica() {
    for servers in [3, 5] {
        for seed in scenarios::seeds() {
            let (mut sim, _) = cluster(seed, servers, vec![values(&[10])], false);
            sim.run_for(600).unwrap();
            for id in 0..servers {
                let server = server(&sim, id);
                assert!(
                    server.container().bounds_logged(),
                    "server {id}, seed {seed}"
                );
                assert!(
                    server.kinds().iter().any(|(_, kind)| *kind == "bounds"),
                    "server {id}, seed {seed}: {:?}",
                    server.kinds()
                );
                assert_eq!(server.container().sessions().config(), config().dedup);
            }
            replicas_agree(&sim, servers);
        }
    }
}

#[test]
fn test_delivery_a_request_sent_twice_is_applied_once() {
    for servers in [3, 5] {
        let (mut sim, clients) = cluster(5, servers, vec![values(&[7, 8, 9])], true);
        sim.run_for(800).unwrap();
        let id = clients[0];
        assert!(client(&sim, id).done());
        assert_eq!(
            client(&sim, id).answers(),
            [(0, count(1)), (1, count(2)), (2, count(3))]
        );
        let leader = server(&sim, LEADER);
        assert_eq!(leader.container().service().values, [7, 8, 9]);
        // Each second copy was logged and answered from the session
        // table, the command not run again.
        let retained = leader
            .outcomes()
            .iter()
            .filter(|(_, outcome)| matches!(outcome, Some(Answer::Retained(_))))
            .count();
        assert_eq!(retained, 3, "{servers} servers");
        replicas_agree(&sim, servers);
    }
}

#[test]
fn test_delivery_a_restarted_server_rebuilds_its_container_from_the_log() {
    let (mut sim, clients) = cluster(9, 3, vec![values(&[5, 6, 7])], false);
    sim.run_for(600).unwrap();
    assert!(client(&sim, clients[0]).done());
    let before = server(&sim, 2).container().service().clone();
    sim.crash(2).unwrap();
    sim.run_for(40).unwrap();
    sim.restart(2).unwrap();
    sim.run_for(400).unwrap();
    assert!(server(&sim, 2).is_up());
    assert_eq!(server(&sim, 2).container().service(), &before);
    replicas_agree(&sim, 3);
}

// Forwarding and unknown outcomes (karyos#686, part 3). The reference core
// never changes leader, so a loss of leadership is played by `Deposable`:
// the reference core, whose node can be told it no longer leads, while the
// core underneath goes on replicating. A request it took may then still
// commit, which is the case an unknown outcome is for. Its term stays the
// one its entries carry, which the node answers their clients by.

mod deposable {
    use std::cell::Cell;

    use karyos_sim::harness::core::{ConsensusCore, LogView, NotLeader, Persisted, Ready, Refused};
    use karyos_sim::harness::reference::{Message, Reference};
    use karyos_sim::net::NodeId;

    thread_local! {
        static DEPOSED: Cell<Option<NodeId>> = const { Cell::new(None) };
    }

    /// `node` stops leading, until [`restore`].
    pub fn depose(node: NodeId) {
        DEPOSED.with(|deposed| deposed.set(Some(node)));
    }

    /// The deposed node leads again.
    pub fn restore() {
        DEPOSED.with(|deposed| deposed.set(None));
    }

    fn deposed(node: NodeId) -> bool {
        DEPOSED.with(Cell::get) == Some(node)
    }

    /// The reference core, deposable.
    pub struct Deposable {
        id: NodeId,
        inner: Reference,
    }

    impl ConsensusCore for Deposable {
        type Message = Message;

        fn recover(id: NodeId, peers: &[NodeId], log: &mut LogView<'_>) -> Self {
            Self {
                id,
                inner: Reference::recover(id, peers, log),
            }
        }

        fn propose(&mut self, command: Vec<u8>, log: &mut LogView<'_>) -> Result<(), Refused> {
            if deposed(self.id) {
                // A deposed leader knows of no leader.
                return Err(NotLeader { leader: None }.into());
            }
            self.inner.propose(command, log)
        }

        fn step(&mut self, from: NodeId, message: Message, log: &mut LogView<'_>) {
            self.inner.step(from, message, log);
        }

        fn tick(&mut self, now: u64, log: &mut LogView<'_>) {
            self.inner.tick(now, log);
        }

        fn ready(&mut self, log: &mut LogView<'_>) -> Option<Ready<Message>> {
            self.inner.ready(log)
        }

        fn advance(&mut self, persisted: Persisted, log: &mut LogView<'_>) {
            self.inner.advance(persisted, log);
        }

        fn term(&self) -> u64 {
            self.inner.term()
        }

        fn leads(&self) -> bool {
            self.inner.leads() && !deposed(self.id)
        }

        fn received(&self) -> Option<u64> {
            self.inner.received()
        }

        fn committed(&self) -> Option<u64> {
            self.inner.committed()
        }
    }
}

use deposable::{Deposable, depose, restore};

type Movable = DeliveryMember<Deposable, AppendService>;
type MovableSim = ClusterSim<Movable, Delivery<Message>>;

/// `servers` deposable servers and one client sending `commands` to
/// `to`.
fn movable(
    seed: u64,
    servers: u32,
    to: NodeId,
    commands: Vec<Vec<u8>>,
    deadline: u64,
) -> (MovableSim, NodeId) {
    let mut sim = MovableSim::new("delivery", seed, LinkConfig::default()).unwrap();
    for id in 0..servers {
        let server = DeliveryServer::new(
            id,
            (0..servers).collect(),
            SimDisk::new(),
            Survives::Synced,
            Geometry::new(4096, 4096).unwrap(),
            AppendService::default(),
            config(),
        )
        .unwrap();
        assert_eq!(
            sim.add_node(Movable::Server(Box::new(server)), 0, 0)
                .unwrap(),
            id
        );
    }
    let client = DeliveryClient::new(servers, to, commands).with_deadline(deadline);
    assert_eq!(
        sim.add_node(Movable::Client(client), 0, 0).unwrap(),
        servers
    );
    (sim, servers)
}

fn movable_server(sim: &MovableSim, id: NodeId) -> &DeliveryServer<Deposable, AppendService> {
    sim.node(id).and_then(Movable::server).unwrap()
}

fn movable_client(sim: &MovableSim, id: NodeId) -> &DeliveryClient {
    sim.node(id).and_then(Movable::client).unwrap()
}

/// Steps until `until` holds, at most `steps` times.
fn run_until(sim: &mut MovableSim, steps: u64, until: impl Fn(&MovableSim) -> bool) {
    for _ in 0..steps {
        if until(sim) {
            return;
        }
        sim.step().unwrap();
    }
    panic!("not reached in {steps} steps");
}

#[test]
fn test_delivery_a_request_to_a_follower_is_forwarded_and_answered() {
    for servers in [3, 5] {
        for seed in scenarios::seeds() {
            let follower = servers - 1;
            let (mut sim, client) = movable(seed, servers, follower, values(&[4, 5]), DEADLINE_OFF);
            sim.run_for(800).unwrap();
            let client = movable_client(&sim, client);
            assert!(client.done(), "{servers} servers, seed {seed}");
            assert_eq!(client.answers(), [(0, count(1)), (1, count(2))]);
            // Forwarded, not redirected: the client never left the follower.
            assert_eq!(client.server(), follower);
            assert_eq!(client.retries(), 0);
            assert_eq!(
                movable_server(&sim, LEADER).container().service().values,
                [4, 5]
            );
        }
    }
}

/// A deadline no test reaches.
const DEADLINE_OFF: u64 = u64::MAX;

/// The number of times `value` was applied on `server`.
fn applied_times(sim: &MovableSim, server: NodeId, value: u64) -> usize {
    movable_server(sim, server)
        .container()
        .service()
        .values
        .iter()
        .filter(|applied| **applied == value)
        .count()
}

/// A leader that stops leading with a request pending answers it
/// `Unknown`, not a failure; the client retries the same epoch and
/// sequence, and once a leader takes it again the session table answers
/// it. The command runs once.
fn deposed_with_a_request_pending(servers: u32, to: NodeId) {
    for seed in scenarios::seeds() {
        let (mut sim, client) = movable(seed, servers, to, values(&[42]), DEADLINE_OFF);
        // Until the leader holds the request, uncommitted.
        run_until(&mut sim, 2000, |sim| {
            movable_server(sim, LEADER).pending_requests() > 0
        });
        depose(LEADER);
        run_until(&mut sim, 2000, |sim| {
            movable_client(sim, client).unknowns() > 0
        });
        assert!(
            movable_client(&sim, client).answers().is_empty(),
            "no guess"
        );
        sim.run_for(200).unwrap();
        restore();
        sim.run_for(1500).unwrap();
        let answered = movable_client(&sim, client);
        assert!(answered.done(), "{servers} servers, seed {seed}");
        let [(0, answer)] = answered.answers() else {
            panic!("{:?}", answered.answers());
        };
        assert!(
            matches!(answer, Answer::Applied(_) | Answer::Retained(_)),
            "{answer:?}"
        );
        assert_eq!(
            *answer.reply(),
            1u64.to_le_bytes(),
            "{servers} servers, seed {seed}"
        );
        for server in 0..servers {
            assert_eq!(
                applied_times(&sim, server, 42),
                1,
                "server {server}, seed {seed}"
            );
        }
    }
}

#[test]
fn test_delivery_a_deposed_leader_answers_unknown_and_the_retry_is_deduplicated() {
    for servers in [3, 5] {
        deposed_with_a_request_pending(servers, LEADER);
    }
}

/// karyos#686, condition 3: the leader changes while a forward is in
/// flight; the follower relays `Unknown`, the client retries through it,
/// and the command never runs twice.
#[test]
fn test_delivery_a_leader_change_with_a_forward_in_flight_never_applies_twice() {
    for servers in [3, 5] {
        deposed_with_a_request_pending(servers, servers - 1);
    }
}

#[test]
fn test_delivery_a_request_unresolved_at_its_deadline_is_unknown() {
    let (mut sim, client) = movable(1, 3, LEADER, values(&[9, 10]), 1000);
    run_until(&mut sim, 2000, |sim| {
        movable_server(sim, LEADER).pending_requests() > 0
    });
    // Deposed for good: nothing resolves the request.
    depose(LEADER);
    sim.run_for(3000).unwrap();
    let client = movable_client(&sim, client);
    assert!(client.done());
    assert_eq!(
        client.answers(),
        [(0, Answer::Unknown), (1, Answer::Unknown)]
    );
    // The first may have applied, never twice; the second never reached a
    // leader.
    assert!(applied_times(&sim, LEADER, 9) <= 1);
    assert_eq!(applied_times(&sim, LEADER, 10), 0);
    restore();
}

// Timers and configuration changes through the log (karyos#686, part 4).

use karyos_sim::harness::core::{Change, ConsensusCore};
use karyos_sim::harness::delivery::schedule;
use karyos_sim::harness::reference::decode_configuration;

/// The index of every entry of `kind` `server` applied.
fn indexes_of<C: ConsensusCore>(server: &DeliveryServer<C, AppendService>, kind: &str) -> Vec<u64> {
    server
        .kinds()
        .iter()
        .filter(|(_, applied)| *applied == kind)
        .map(|(index, _)| *index)
        .collect()
}

/// The index of every `event` the service of `server` recorded.
fn events_of<C: ConsensusCore>(server: &DeliveryServer<C, AppendService>, event: &str) -> Vec<u64> {
    server
        .container()
        .service()
        .events
        .iter()
        .filter(|(_, recorded)| recorded == event)
        .map(|(index, _)| *index)
        .collect()
}

#[test]
fn test_delivery_a_timer_fires_through_its_log_entry_on_every_replica() {
    for servers in [3, 5] {
        for seed in scenarios::seeds() {
            let mut commands = vec![schedule(1, 200)];
            commands.extend(values(&[3]));
            let (mut sim, clients) = cluster(seed, servers, vec![commands], false);
            sim.run_for(1200).unwrap();
            assert!(client(&sim, clients[0]).done());
            let leader = server(&sim, LEADER);
            let timers = indexes_of(leader, "timer");
            assert_eq!(
                timers.len(),
                1,
                "{servers} servers, seed {seed}: {timers:?}"
            );
            // Delivered at its own entry, after the request that set it.
            assert_eq!(events_of(leader, "timer 1"), timers);
            assert!(indexes_of(leader, "request")[0] < timers[0]);
            for id in 0..servers {
                assert_eq!(
                    events_of(server(&sim, id), "timer 1"),
                    timers,
                    "server {id}"
                );
            }
            replicas_agree(&sim, servers);
        }
    }
}

#[test]
fn test_delivery_a_configuration_change_is_delivered_at_its_entry_before_what_follows() {
    for servers in [3, 5] {
        let (mut sim, clients) = {
            let mut sim = Sim::new("delivery", 11, LinkConfig::default()).unwrap();
            for id in 0..servers {
                let server = DeliveryServer::new(
                    id,
                    (0..servers).collect(),
                    SimDisk::new(),
                    Survives::Synced,
                    Geometry::new(4096, 4096).unwrap(),
                    AppendService::default(),
                    config(),
                )
                .unwrap()
                .with_configurations(|payload| decode_configuration(payload).is_some());
                sim.add_node(Member::Server(Box::new(server)), 0, 0)
                    .unwrap();
            }
            let client = DeliveryClient::new(servers, LEADER, values(&[1, 2]));
            let id = sim.add_node(Member::Client(client), 0, 0).unwrap();
            (sim, vec![id])
        };
        sim.run_for(200).unwrap();
        // The operator adds a learner that is never started: the change is
        // an entry, and the service sees it when it applies.
        let _ = sim.send(
            clients[0],
            LEADER,
            Delivery::Change(Change::AddLearner(servers + 1)),
        );
        sim.run_for(800).unwrap();
        assert!(client(&sim, clients[0]).done());
        for id in 0..servers {
            let server = server(&sim, id);
            assert_eq!(server.halted(), None, "server {id}");
            let changes = indexes_of(server, "configuration");
            assert_eq!(changes.len(), 1, "server {id}: {:?}", server.kinds());
            assert_eq!(
                events_of(
                    server,
                    &format!("configuration of {} bytes", configuration_bytes(servers))
                ),
                changes,
                "server {id}"
            );
        }
        replicas_agree(&sim, servers);
    }
}

/// The reference core's configuration entry for `servers` voters and one
/// learner.
fn configuration_bytes(servers: u32) -> usize {
    karyos_sim::harness::reference::encode_configuration(
        &(0..servers).collect::<Vec<_>>(),
        &[servers + 1],
    )
    .len()
}

/// karyos#686, condition 4: a leader that comes back after losing its
/// leadership proposes the due timers again, those it proposed before
/// included; the second firing of a timer is a no-op, so the timer runs
/// once on every replica. A timer that fell due while no one led is
/// proposed by the next leader.
#[test]
fn test_delivery_a_new_leader_proposes_due_timers_again_and_a_duplicate_firing_is_a_no_op() {
    for servers in [3, 5] {
        for seed in scenarios::seeds() {
            let mut commands = vec![schedule(1, 300), schedule(2, 900)];
            commands.extend(values(&[8]));
            let (mut sim, client) = movable(seed, servers, LEADER, commands, DEADLINE_OFF);
            // Timer 1's firing proposed, then the leader is deposed and
            // restored: it proposes the firing again.
            run_until(&mut sim, 4000, |sim| {
                movable_server(sim, LEADER)
                    .kinds()
                    .iter()
                    .any(|(_, kind)| *kind == "timer")
                    || movable_server(sim, LEADER).proposed_firings() > 0
            });
            depose(LEADER);
            sim.run_for(5).unwrap();
            restore();
            // Timer 2 falls due while no one leads.
            run_until(&mut sim, 4000, |sim| movable_client(sim, client).done());
            depose(LEADER);
            sim.run_for(1200).unwrap();
            assert!(events_of(movable_server(&sim, LEADER), "timer 2").is_empty());
            restore();
            sim.run_for(800).unwrap();
            for id in 0..servers {
                let server = movable_server(&sim, id);
                assert_eq!(
                    events_of(server, "timer 1").len(),
                    1,
                    "server {id}, seed {seed}"
                );
                assert_eq!(
                    events_of(server, "timer 2").len(),
                    1,
                    "server {id}, seed {seed}"
                );
            }
            let firings = indexes_of(movable_server(&sim, LEADER), "timer").len();
            assert!(
                firings >= 3,
                "timer 1 proposed twice: {firings} firings logged"
            );
        }
    }
}

/// karyos#927 review P1: no registration applies before the session
/// bounds. With clients registering from the start, on every replica of
/// every seed the log holds the bounds entry before any registration (a
/// Register a leader takes before the bounds apply is held and proposed
/// after them), every client still registers, and the sessions run under
/// the logged bounds.
#[test]
fn test_delivery_no_registration_applies_before_the_session_bounds() {
    for servers in [3, 5] {
        for seed in scenarios::seeds() {
            let (mut sim, clients) = cluster(
                seed,
                servers,
                vec![values(&[1]), values(&[2]), values(&[3])],
                false,
            );
            sim.run_for(1200).unwrap();
            for id in 0..servers {
                let server = server(&sim, id);
                let kinds = server.kinds();
                let bounds = kinds.iter().position(|(_, kind)| *kind == "bounds");
                let first_register = kinds.iter().position(|(_, kind)| *kind == "register");
                if let Some(register) = first_register {
                    assert!(
                        bounds.is_some_and(|bounds| bounds < register),
                        "server {id}, seed {seed}: a registration before the bounds: {kinds:?}"
                    );
                }
                assert_eq!(server.container().sessions().config(), config().dedup);
            }
            for &id in &clients {
                assert!(
                    client(&sim, id).epoch().is_some(),
                    "client {id}, seed {seed} never registered"
                );
            }
            replicas_agree(&sim, servers);
        }
    }
}

/// `servers` deposable servers that never propose the session bounds, so a
/// leader holds every registration, each holding at most `held`; and
/// `clients` clients registering with the leader.
fn holding(seed: u64, servers: u32, held: usize, clients: u32) -> (MovableSim, Vec<NodeId>) {
    let mut sim = MovableSim::new("delivery", seed, LinkConfig::default()).unwrap();
    for id in 0..servers {
        let server = DeliveryServer::new(
            id,
            (0..servers).collect(),
            SimDisk::new(),
            Survives::Synced,
            Geometry::new(4096, 4096).unwrap(),
            AppendService::default(),
            config(),
        )
        .unwrap()
        .with_held_registrations(held)
        .without_bounds_proposal();
        assert_eq!(
            sim.add_node(Movable::Server(Box::new(server)), 0, 0)
                .unwrap(),
            id
        );
    }
    let ids = (servers..servers + clients)
        .inspect(|&id| {
            let client = DeliveryClient::new(id, LEADER, values(&[1]));
            assert_eq!(sim.add_node(Movable::Client(client), 0, 0).unwrap(), id);
        })
        .collect();
    (sim, ids)
}

/// karyos#927 review: a leader holds at most its configured number of
/// registrations before the bounds apply; one more is answered NotLeader
/// naming the leader, so its client retries, and none is held past the
/// bound.
#[test]
fn test_delivery_held_registrations_are_bounded() {
    for seed in scenarios::seeds() {
        let (mut sim, clients) = holding(seed, 3, 1, 3);
        run_until(&mut sim, 2000, |sim| {
            movable_server(sim, LEADER).held_registrations() == 1
        });
        sim.run_for(300).unwrap();
        assert_eq!(movable_server(&sim, LEADER).held_registrations(), 1);
        let refused = clients
            .iter()
            .filter(|&&id| movable_client(&sim, id).retries() > 0)
            .count();
        assert!(
            refused >= 2,
            "seed {seed}: the clients past the bound retry"
        );
        assert!(
            clients
                .iter()
                .all(|&id| movable_client(&sim, id).epoch().is_none()),
            "seed {seed}: no registration before the bounds"
        );
    }
}

/// karyos#927 review: a leader that loses its leadership answers every
/// registration it held, never dropping one silently.
#[test]
fn test_delivery_held_registrations_are_answered_on_leadership_loss() {
    for seed in scenarios::seeds() {
        restore();
        let (mut sim, clients) = holding(seed, 3, 4, 1);
        let client = clients[0];
        run_until(&mut sim, 2000, |sim| {
            movable_server(sim, LEADER).held_registrations() == 1
        });
        let before = movable_client(&sim, client).retries();
        depose(LEADER);
        run_until(&mut sim, 200, |sim| {
            movable_server(sim, LEADER).held_registrations() == 0
                && movable_client(sim, client).retries() > before
        });
        restore();
    }
}

// A client waits for the entry its server proposed for it, by its index
// (karyos#1722): also under a core that leads again in the same term, as
// the two of this file do, and never with another entry's outcome.

mod conformance;

use conformance::{cut_off, hand_over, received_names_each_proposal};
use karyos_cluster::Request;
use karyos_cluster::custom::Custom;
use karyos_cluster::driver::{LogView, Persisted, Ready, Refused};
use karyos_cluster::node::ClusterNode;
use karyos_cluster::service::Envelope;

type Bare<C> = ClusterNode<C, AppendService, SimDisk>;

/// Three servers and one client, their messages delivered in
/// order.
struct Direct<C: ConsensusCore = Deposable> {
    disk: SimDisk,
    nodes: Vec<Bare<C>>,
    now: u64,
    received: Vec<Delivery<C::Message>>,
}

impl<C: ConsensusCore> Direct<C> {
    const CLIENT: NodeId = 3;

    fn new() -> Self {
        let disks: Vec<_> = (0..3).map(|_| SimDisk::new()).collect();
        let nodes = (0..3)
            .zip(&disks)
            .map(|(id, disk)| {
                ClusterNode::new(
                    id,
                    vec![0, 1, 2],
                    (disk.clone(), std::path::Path::new("log")),
                    Geometry::new(4096, 4096).unwrap(),
                    AppendService::default(),
                    config(),
                )
                .unwrap()
            })
            .collect();
        Self {
            disk: disks[0].clone(),
            nodes,
            now: 0,
            received: Vec::new(),
        }
    }

    /// What server `from` sent: the client's part is received, the
    /// peers' is delivered with everything it leads to, or lost.
    fn send(&mut self, from: NodeId, out: Vec<(NodeId, Delivery<C::Message>)>, peers: bool) {
        let mut queue: std::collections::VecDeque<_> = out
            .into_iter()
            .map(|(to, message)| (from, to, message))
            .collect();
        while let Some((from, to, message)) = queue.pop_front() {
            if to == Self::CLIENT {
                self.received.push(message);
            } else if peers {
                let mut out = Vec::new();
                self.nodes[to as usize].deliver(from, message, &mut out);
                queue.extend(out.into_iter().map(|(next, message)| (to, next, message)));
            }
        }
    }

    /// A group whose client is registered, and its epoch.
    fn registered() -> (Self, u64) {
        let mut group = Self::new();
        group.run(20, true);
        group.client(Delivery::Register, true);
        group.run(20, true);
        match group.received.pop() {
            Some(Delivery::Registered { epoch }) => (group, epoch),
            other => panic!("not registered: {other:?}"),
        }
    }

    fn answers(&self) -> Vec<Answer> {
        self.received
            .iter()
            .map(|message| match message {
                Delivery::Answer { answer, .. } => answer.clone(),
                other => panic!("not an answer: {other:?}"),
            })
            .collect()
    }

    fn client(&mut self, message: Delivery<C::Message>, peers: bool) {
        let mut out = Vec::new();
        self.nodes[LEADER as usize].deliver(Self::CLIENT, message, &mut out);
        self.send(LEADER, out, peers);
    }

    fn run(&mut self, steps: u32, peers: bool) {
        for _ in 0..steps {
            self.now += 1;
            for id in 0..3 {
                let mut out = Vec::new();
                self.nodes[id as usize].tick(self.now, &mut out);
                self.send(id, out, peers);
            }
        }
    }
}

/// The client's request `sequence`, which appends `value`.
fn append<M>(epoch: u64, sequence: u64, value: u64) -> Delivery<M> {
    Delivery::Request {
        request: Request::new(3, epoch, sequence, 0),
        command: value.to_le_bytes().to_vec(),
    }
}

/// The leader takes a request, stops leading by `lose` before the entry
/// commits, leads again, and takes the retry. The first entry applies
/// first, and answers nobody: the client is answered by the entry of its
/// retry, which finds the reply kept.
fn retried_before_the_first_entry_commits(lose: impl Fn(&mut Direct), told: &[Answer]) {
    restore();
    let (mut group, epoch) = Direct::<Deposable>::registered();
    let request = append(epoch, 0, 7);
    let leader = LEADER as usize;
    group.client(request.clone(), false);
    let first = group.nodes[leader].core().unwrap().received();
    lose(&mut group);
    let core = group.nodes[leader].core().unwrap();
    assert!(core.leads());
    assert!(core.committed() < first, "the first entry is not committed");
    group.client(request, false);
    assert_eq!(group.nodes[leader].pending_requests(), 1);
    group.run(40, true);
    let mut wanted = told.to_vec();
    wanted.push(Answer::Retained(1u64.to_le_bytes().to_vec()));
    assert_eq!(group.answers(), wanted);
    for node in &group.nodes {
        assert_eq!(node.container().service().values, [7]);
        assert_eq!(node.pending_requests(), 0);
    }
}

#[test]
fn test_delivery_a_leader_restored_before_the_entry_commits_answers_the_retry_by_its_own() {
    retried_before_the_first_entry_commits(
        |group| {
            depose(LEADER);
            group.run(1, false);
            restore();
            group.run(1, false);
        },
        &[Answer::Unknown],
    );
}

/// The retry is the first call after the leadership is back.
#[test]
fn test_delivery_a_retry_right_after_the_leader_is_restored_is_answered_by_its_own() {
    retried_before_the_first_entry_commits(
        |group| {
            depose(LEADER);
            group.run(1, false);
            restore();
        },
        &[Answer::Unknown],
    );
}

#[test]
fn test_delivery_a_leader_restarted_before_the_entry_commits_answers_the_retry_by_its_own() {
    retried_before_the_first_entry_commits(
        |group| {
            let disk = group.disk.clone();
            group.nodes[LEADER as usize].crash();
            group.nodes[LEADER as usize].restart(disk);
        },
        &[],
    );
}

/// The faults of a broken core.
const OTHER_ENTRY: u8 = 0;
const OTHER_TERM: u8 = 1;
const NO_INDEX: u8 = 2;
/// No fault: it saves its hard state again with every entry, as it may.
const RESAVES: u8 = 3;

/// The reference core, broken: it writes another request's entry where it
/// took request 0, tells a term its entries do not carry, or names no
/// index.
struct Broken<const FAULT: u8>(Reference);

impl<const FAULT: u8> ConsensusCore for Broken<FAULT> {
    type Message = Message;

    fn recover(id: NodeId, peers: &[NodeId], log: &mut LogView<'_>) -> Self {
        Self(Reference::recover(id, peers, log))
    }

    fn propose(&mut self, command: Vec<u8>, log: &mut LogView<'_>) -> Result<(), Refused> {
        let command = match Envelope::decode(&command) {
            Ok(Envelope::Request { request, command }) if FAULT == OTHER_ENTRY => {
                Envelope::Request {
                    request: Request::new(request.client, request.epoch, request.sequence + 1, 0),
                    command,
                }
                .to_vec()
                .unwrap()
            }
            _ => command.clone(),
        };
        self.0.propose(command, log)
    }

    fn step(&mut self, from: NodeId, message: Message, log: &mut LogView<'_>) {
        self.0.step(from, message, log);
    }

    fn tick(&mut self, now: u64, log: &mut LogView<'_>) {
        self.0.tick(now, log);
    }

    fn ready(&mut self, log: &mut LogView<'_>) -> Option<Ready<Message>> {
        let mut ready = self.0.ready(log)?;
        if FAULT == RESAVES && !ready.entries.is_empty() {
            ready.hard_state = ready.hard_state.or_else(|| log.hard_state());
        }
        Some(ready)
    }

    fn advance(&mut self, persisted: Persisted, log: &mut LogView<'_>) {
        self.0.advance(persisted, log);
    }

    fn term(&self) -> u64 {
        self.0.term() + u64::from(FAULT == OTHER_TERM)
    }

    fn leads(&self) -> bool {
        self.0.leads()
    }

    fn received(&self) -> Option<u64> {
        self.0.received().filter(|_| FAULT != NO_INDEX)
    }

    fn committed(&self) -> Option<u64> {
        self.0.committed()
    }
}

/// A restarted leader takes a request before its first tick, and its disk
/// fails one flush of that duty, each in turn: of the entries, or of the
/// hard state after the entries are durable. The node goes down and the
/// client hears that its outcome is unknown. Restarted, the node leads the
/// same term again, and the retry is answered by its own entry: with the
/// reply kept if the first entry survived.
#[test]
fn test_delivery_a_persistence_failure_before_the_first_tick_answers_every_waiter() {
    let leader = LEADER as usize;
    let (mut survived, mut lost) = (0, 0);
    for flush in 1..200 {
        let (mut group, epoch) = Direct::<Broken<RESAVES>>::registered();
        let disk = group.disk.clone();
        group.nodes[leader].crash();
        group.nodes[leader].restart(disk.clone());
        let before = group.nodes[leader].core().unwrap().received();
        let _ = disk.clone().with_failed_syncs([flush]);
        group.client(append(epoch, 0, 7), false);
        if group.nodes[leader].core().is_some() {
            continue;
        }
        assert_eq!(group.answers(), [Answer::Unknown]);
        assert_eq!(group.nodes[leader].pending_requests(), 0);
        group.nodes[leader].restart(disk);
        let kept = group.nodes[leader].core().unwrap().received() > before;
        group.client(append(epoch, 0, 7), false);
        group.run(40, true);
        let count = 1u64.to_le_bytes().to_vec();
        let answer = if kept {
            survived += 1;
            Answer::Retained(count)
        } else {
            lost += 1;
            Answer::Applied(count)
        };
        assert_eq!(group.answers(), [Answer::Unknown, answer]);
    }
    assert!(survived > 0 && lost > 0, "{survived} survived, {lost} lost");
}

/// A leader that waits for the session bounds holds a client's registration
/// and one that a follower forwarded, takes a request, and its disk fails
/// a flush of that duty. The node goes down: each registration it held is
/// answered, once and by its own way, and the request's outcome is unknown.
#[test]
fn test_delivery_a_persistence_failure_answers_the_registrations_it_held() {
    let leader = LEADER as usize;
    let mut failed = 0;
    for flush in 1..200 {
        let mut group = Direct::<Broken<RESAVES>>::new();
        group.nodes = std::mem::take(&mut group.nodes)
            .into_iter()
            .map(Bare::without_bounds_proposal)
            .collect();
        group.run(20, true);
        group.client(Delivery::Register, true);
        let forwarded = Delivery::Forward {
            client: 4,
            message: Box::new(Delivery::Register),
        };
        let mut out = Vec::new();
        group.nodes[leader].deliver(1, forwarded, &mut out);
        assert_eq!(group.nodes[leader].held_registrations(), 2);
        assert!(group.received.is_empty());
        let _ = group.disk.clone().with_failed_syncs([flush]);
        out.clear();
        group.nodes[leader].deliver(3, append(1, 0, 7), &mut out);
        if group.nodes[leader].core().is_some() {
            continue;
        }
        failed += 1;
        assert_eq!(group.nodes[leader].held_registrations(), 0);
        assert_eq!(group.nodes[leader].pending_requests(), 0);
        let refused = Delivery::NotLeader { leader: None };
        let relayed = Delivery::Relay {
            client: 4,
            message: Box::new(refused.clone()),
        };
        let unknown = Delivery::Answer {
            request: Request::new(3, 1, 0, 0),
            answer: Answer::Unknown,
        };
        assert_eq!(out, [(3, unknown), (3, refused), (1, relayed)]);
        out.clear();
        group.nodes[leader].tick(100, &mut out);
        assert_eq!(out, []);
    }
    assert!(failed > 0, "no flush failed");
}

/// A request whose index applies as another entry gets one unknown
/// outcome as that entry applies, while its server still leads, and never
/// that entry's outcome.
fn another_entry_is_an_unknown_outcome<const FAULT: u8>() {
    let mut group = Direct::<Broken<FAULT>>::new();
    group.run(20, true);
    // The epoch is the registration's index: a broken core cannot tell it.
    let before = group.nodes[LEADER as usize].container().applied().unwrap();
    group.client(Delivery::Register, true);
    group.run(20, true);
    group.received.clear();
    group.client(append(before + 1, 0, 7), true);
    group.run(20, true);
    let leader = &group.nodes[LEADER as usize];
    assert!(leader.core().unwrap().leads());
    assert_eq!(leader.pending_requests(), 0);
    // Its entry did apply.
    assert!(leader.container().applied().unwrap() > before + 1);
    assert_eq!(group.answers(), [Answer::Unknown]);
}

#[test]
fn test_delivery_another_requests_entry_at_the_index_is_an_unknown_outcome() {
    another_entry_is_an_unknown_outcome::<OTHER_ENTRY>();
}

#[test]
fn test_delivery_an_entry_of_another_term_at_the_index_is_an_unknown_outcome() {
    another_entry_is_an_unknown_outcome::<OTHER_TERM>();
}

#[test]
fn test_delivery_a_core_that_names_no_index_gets_an_unknown_outcome() {
    another_entry_is_an_unknown_outcome::<NO_INDEX>();
}

#[test]
fn test_delivery_the_custom_core_names_the_index_of_each_proposal() {
    received_names_each_proposal::<Custom>(cut_off);
}

#[test]
fn test_delivery_the_reference_core_names_the_index_of_each_proposal() {
    received_names_each_proposal::<Reference>(hand_over);
}

#[test]
fn test_delivery_the_deposable_core_names_the_index_of_each_proposal() {
    restore();
    received_names_each_proposal::<Deposable>(|group, old| {
        depose(old);
        group.step();
        restore();
        group.elect(None)
    });
}
