// SPDX-License-Identifier: Apache-2.0

//! R-CORE-4's guard kill (quantstratum/karyos#748; C-GUARD-LOCAL of the
//! Sequencer's SPEC §19): a kill through a replicated guard (karyos#683),
//! end to end in the simulator, on the shipped node with the custom core.
//!
//! Each server hosts what a Cluster host runs: the shipped node with its
//! replicated guards ([`ClusterNode::with_guards`]), a real driver
//! ([`EmbeddedDriver`]) with one managed guard, the agent's delivery loop
//! ([`GuardDelivery`]) between the two, and a gateway that offers on a
//! publication the managed guard gates, every step whatever the guard
//! word says, so the driver alone decides what goes through. Every clock is the server's simulated one:
//! the core's, the driver's (claims and managed cutoffs alike) and the
//! loop's, so a run is a function of its seed.
//!
//! A crash takes the server's node, agent and gateway down; its driver
//! keeps its state, as the driver's own process would, and the restarted
//! agent attaches to it again. A loop's recovery close goes to every
//! server, as an agent's Cluster client would try each; an operator's
//! entry goes to the leader.
//!
//! The published surface runs the same kill with no driver
//! (`karyos_cluster_sim::run`, `Fault::GuardKill`; owner decision D67):
//! that surface has no driver and does not depend on `karyos-driver`, so
//! its check ends at the port a consumer supplies. This test is where the core proves, with its own
//! driver, that sends stop once the kill is delivered.
//!
//! [`ClusterNode::with_guards`]: karyos_cluster::node::ClusterNode::with_guards

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use karyos_archive::segment::Geometry;
use karyos_client::{ClientPublication, ClientSubscription, MessageLimit, OfferOutcome};
use karyos_cluster::DedupConfig;
use karyos_cluster::custom::Custom;
use karyos_cluster::driver::ConsensusCore;
use karyos_cluster::guard_delivery::{
    GuardDelivery, ManagedPort, Outcome, Proposer as GuardProposer, Response, check_operator_close,
};
use karyos_cluster::guard_follower::{
    CommandId, DriverGuard, FollowerConfig, GuardFollower, ManagedCommand,
};
use karyos_cluster::guards::{GuardBounds, GuardEntry, Profile};
use karyos_cluster::node::GuardChange;
use karyos_cluster::service::ContainerConfig;
use karyos_driver::{
    DriverConfig, DriverError, EmbeddedDriver, GuardHandle, MonotonicClock, StreamConfig,
    StreamHandle,
};
use karyos_protocol::cnc::{
    ManagedCommand as Wire, ManagedId, ManagedOutcome, ManagedRequest, ManagedView,
};
use karyos_sim::cluster::{ClusterSim, Node, Outbox};
use karyos_sim::disk::{SimDisk, Survives};
use karyos_sim::harness::delivery::{AppendService, Delivery, DeliveryServer};
use karyos_sim::net::{LinkConfig, NodeId};
use karyos_sim::scenarios;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{
    DEFAULT_CLAIM_DEADLINE, LogBufferConfig, LossPolicy, PublicationMode, Role,
};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

type CoreMessage = <Custom as ConsensusCore>::Message;

/// The lease a renewal grants, and the renewal interval, in ticks.
const LIFETIME: u64 = 2_000;
const RENEW: u64 = 200;
/// `δ`, `θ` and `σ`, in ticks; `θ` and `σ` are the driver's too.
const SKEW: u64 = 1;
const SLACK: u64 = 20;
const HANDOFF: u64 = 1;
/// A managed command unanswered this long is timed out.
const TIMEOUT: u64 = 300;
/// The steps every gateway sends before the kill.
const SENDING: u64 = 50;
/// The operator's requester id.
const OPERATOR: u64 = 1;
/// The most steps a run waits for what it expects.
const PATIENCE: u64 = 40_000;

thread_local! {
    /// The time of the server being stepped: its driver's host clock.
    static NOW: Cell<u64> = const { Cell::new(0) };
    /// The last event number taken ([`next_event`]).
    static EVENTS: Cell<u64> = const { Cell::new(0) };
}

/// The run's event order: each send, the pause and the kill take the
/// next number, so their order does not rest on timestamps that steps
/// share.
fn next_event() -> u64 {
    EVENTS.with(|cell| {
        let next = cell.get() + 1;
        cell.set(next);
        next
    })
}

fn host_now() -> u64 {
    NOW.with(Cell::get)
}

/// The driver's claim clock: the server's simulated time.
#[derive(Debug, Clone, Copy)]
struct ServerClock;

impl MonotonicClock for ServerClock {
    fn now(&mut self) -> u64 {
        host_now()
    }
}

/// The run's messages: the node's, and a guard entry for its core.
#[derive(Debug, Clone, PartialEq)]
enum Message {
    Node(Delivery<CoreMessage>),
    Guard(GuardEntry),
}

/// The agent's in-process port to its server's driver.
struct Port {
    driver: Rc<RefCell<EmbeddedDriver>>,
    handle: GuardHandle,
    correlation: u64,
    answers: Vec<Response>,
}

fn wire(command: Option<ManagedCommand>) -> ManagedRequest {
    let command = match command {
        None => return ManagedRequest::Read,
        Some(ManagedCommand::Close { word }) => Wire::Close { word },
        Some(ManagedCommand::ExtendCutoff { generation, until }) => {
            Wire::ExtendCutoff { generation, until }
        }
        Some(ManagedCommand::RecoveryCutoff {
            generation,
            token,
            until,
            grant,
        }) => Wire::RecoveryCutoff {
            generation,
            token,
            until,
            grant,
        },
        Some(ManagedCommand::Reopen { word, generation }) => Wire::Reopen { word, generation },
        Some(ManagedCommand::RecoveryReopen {
            word,
            generation,
            token,
        }) => Wire::RecoveryReopen {
            word,
            generation,
            token,
        },
        Some(ManagedCommand::Invalidate { generation }) => Wire::Invalidate { generation },
    };
    ManagedRequest::Command(command)
}

fn view(view: ManagedView) -> DriverGuard {
    DriverGuard::new(
        view.word,
        view.latched,
        view.generation,
        view.loss,
        view.recovery,
        view.cutoff,
        view.live,
    )
}

impl ManagedPort for Port {
    type Error = DriverError;

    fn attach(&mut self) -> Result<(), DriverError> {
        self.driver.borrow_mut().attach_managed();
        Ok(())
    }

    fn send(
        &mut self,
        guard: u64,
        id: CommandId,
        command: Option<ManagedCommand>,
    ) -> Result<u64, DriverError> {
        let id = ManagedId {
            session: id.session,
            sequence: id.seq,
        };
        let (outcome, state) =
            self.driver
                .borrow_mut()
                .managed_guard(self.handle, id, wire(command))?;
        let outcome = match outcome {
            ManagedOutcome::Read => Outcome::Read,
            ManagedOutcome::Applied => Outcome::Applied,
            _ => Outcome::Refused,
        };
        self.correlation += 1;
        self.answers
            .push(Response::new(self.correlation, guard, outcome, view(state)));
        Ok(self.correlation)
    }

    fn poll(&mut self) -> Vec<Response> {
        std::mem::take(&mut self.answers)
    }
}

/// The loop's proposals, which the server sends to every server.
#[derive(Debug, Clone, Default)]
struct Proposals(Rc<RefCell<Vec<GuardEntry>>>);

impl GuardProposer for Proposals {
    type Error = ();

    fn propose(&mut self, entry: GuardEntry) -> Result<(), ()> {
        self.0.borrow_mut().push(entry);
        Ok(())
    }
}

/// What the gateway's offer on its guarded publication returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Offered {
    /// Appended: the driver let it through.
    Accepted,
    /// The guard closed: the incarnation accepts nothing again.
    Gated,
    /// Anything else (back pressure, an admin action): nothing appended.
    Retry,
}

/// The gateway's stream: `C_m` of its guard. An IPC stream is never
/// submitted to a network backend, so each accepted message keeps its
/// reservation: `C_m` covers every offer a run accepts, and the driver's
/// gate alone stops the gateway.
const MESSAGES: u64 = 256;

/// A Cluster host: the node, its driver, the agent's loop and a gateway.
struct Server {
    id: NodeId,
    servers: Vec<NodeId>,
    node: DeliveryServer<Custom, AppendService>,
    driver: Rc<RefCell<EmbeddedDriver>>,
    handle: GuardHandle,
    agent: Option<GuardDelivery<Port, Proposals>>,
    proposals: Proposals,
    /// The agents started so far: each a new session.
    sessions: u64,
    /// The gateway's stream, guarded by the managed guard, and its reader.
    stream: StreamHandle,
    reader: ClientSubscription,
    /// The gateway's publication: taken once the guard opens, as an
    /// application takes a new one after a reopen (GC-8).
    publication: Option<ClientPublication>,
    /// The gateway offers nothing while paused.
    paused: bool,
    /// Each offer the gateway made, every unpaused step once it holds a
    /// publication, whatever the guard word says: the time, the event
    /// number and what the driver answered.
    offers: Vec<(u64, u64, Offered)>,
    /// Each change of the driver's word: the time, whether it opened and
    /// the event number.
    words: Vec<(u64, bool, u64)>,
    /// The driver's cutoff when it was last open.
    cutoff: Option<u64>,
}

impl Server {
    fn new(id: NodeId, servers: u32) -> Self {
        let config = ContainerConfig::default()
            .with_dedup(
                DedupConfig::default()
                    .with_sessions(8)
                    .with_window(8)
                    .with_response_bytes(16),
            )
            .with_guards(GuardBounds::new(4, LIFETIME, RENEW, Profile::Durable).unwrap());
        let node = DeliveryServer::new(
            id,
            (0..servers).collect(),
            SimDisk::new(),
            Survives::Synced,
            Geometry::new(4096, 4096).unwrap(),
            AppendService::default(),
            config,
        )
        .unwrap()
        .with_guards();
        let mut driver = EmbeddedDriver::with_clock(
            DriverConfig {
                managed_handoff_bound: HANDOFF,
                guard_cutoff_slack: SLACK,
                managed_breach_window: 100 * LIFETIME,
                ..DriverConfig::default()
            },
            Box::new(ServerClock),
        )
        .unwrap();
        driver.set_host_clock(host_now);
        let handle = driver.add_managed_guard("gateway").unwrap();
        let stream = driver
            .add_stream(StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                    spare_slots: 3,
                    max_subscribers: 4,
                    mtu: DEFAULT_MTU,
                    // The gateway offers 5 bytes: `C_m` of them fit half a term.
                    max_reserved: 64,
                    initial_term_id: TermId::new(7),
                    lane: Lane::ZERO,
                    session_id: 1,
                    stream_id: 2,
                    claim_deadline: DEFAULT_CLAIM_DEADLINE,
                    publication: PublicationMode::Exclusive,
                    schedule_capacity: 0,
                },
                allow_unconnected: true,
                on_required_loss: LossPolicy::Hold,
                conflation: None,
            })
            .unwrap();
        if GATED {
            driver.guard_stream(stream, handle, MESSAGES, None).unwrap();
        }
        let reader = driver.subscribe(stream, Role::Required).unwrap();
        Self {
            id,
            servers: (0..servers).collect(),
            node,
            driver: Rc::new(RefCell::new(driver)),
            handle,
            agent: None,
            proposals: Proposals::default(),
            sessions: 0,
            stream,
            reader,
            publication: None,
            paused: false,
            offers: Vec::new(),
            words: Vec::new(),
            cutoff: None,
        }
    }

    fn guard(&self) -> u64 {
        self.handle.id()
    }

    /// The driver's view of the guard.
    fn read(&self) -> ManagedView {
        let id = ManagedId {
            session: 0,
            sequence: 0,
        };
        self.driver
            .borrow_mut()
            .managed_guard(self.handle, id, ManagedRequest::Read)
            .unwrap()
            .1
    }

    fn open(&self) -> bool {
        self.driver.borrow().guard_state(self.handle).unwrap().open
    }

    /// The host's duty after the node's: the driver's, the agent's
    /// (started when there is none), the proposals sent, the gateway.
    fn serve(&mut self, now: u64, out: &mut Outbox<Message>) {
        let _ = self.driver.borrow_mut().do_work().unwrap();
        if self.agent.is_none() {
            self.sessions += 1;
            let session = u64::from(self.id) * 1_000 + self.sessions;
            let config =
                FollowerConfig::new(100 + u64::from(self.id), session, SKEW, SLACK, HANDOFF);
            let follower = GuardFollower::new(config, &[self.guard()], LIFETIME, RENEW).unwrap();
            let port = Port {
                driver: Rc::clone(&self.driver),
                handle: self.handle,
                correlation: 0,
                answers: Vec::new(),
            };
            let mut agent = GuardDelivery::new(
                follower,
                port,
                self.proposals.clone(),
                &[self.guard()],
                TIMEOUT,
            );
            agent.attach().unwrap();
            self.agent = Some(agent);
        }
        let agent = self.agent.as_mut().unwrap();
        for change in self.node.take_guard_changes() {
            match change {
                GuardChange::Install { index, table } => agent.install(index, table),
                GuardChange::Applied { effects, .. } => {
                    for effect in effects {
                        agent.effect(effect);
                    }
                }
            }
        }
        let _ = agent.step(now);
        for entry in std::mem::take(&mut *self.proposals.0.borrow_mut()) {
            let _ = self.node.propose_guard(entry);
            for &to in self.servers.iter().filter(|&&to| to != self.id) {
                out.push((to, Message::Guard(entry)));
            }
        }
        let open = self.open();
        if self.words.last().is_none_or(|&(_, was, _)| was != open) {
            self.words.push((now, open, next_event()));
        }
        if open {
            self.cutoff = self.read().cutoff;
        }
        self.offer(now, open);
        let _ = self.reader.poll(|_, _| {}, MessageLimit::new(64)).unwrap();
    }

    /// The gateway: while not paused, an offer on its guarded publication
    /// every step, the driver alone deciding whether it goes through.
    fn offer(&mut self, now: u64, open: bool) {
        if self.paused {
            return;
        }
        if self.publication.is_none() && open {
            self.publication = Some(self.driver.borrow_mut().publication(self.stream).unwrap());
        }
        let Some(publication) = self.publication.as_mut() else {
            return;
        };
        let offered = match publication.offer(b"order").unwrap() {
            OfferOutcome::Accepted { .. } => Offered::Accepted,
            OfferOutcome::Gated => Offered::Gated,
            _ => Offered::Retry,
        };
        self.offers.push((now, next_event(), offered));
    }

    fn wrap(inner: Outbox<Delivery<CoreMessage>>, out: &mut Outbox<Message>) {
        out.extend(inner.into_iter().map(|(to, m)| (to, Message::Node(m))));
    }
}

impl Node<Message> for Server {
    fn tick(&mut self, now: u64, out: &mut Outbox<Message>) {
        NOW.with(|cell| cell.set(now));
        let mut inner = Vec::new();
        self.node.tick(now, &mut inner);
        Self::wrap(inner, out);
        self.serve(now, out);
    }

    fn deliver(&mut self, from: NodeId, message: Message, now: u64, out: &mut Outbox<Message>) {
        NOW.with(|cell| cell.set(now));
        match message {
            Message::Node(message) => {
                let mut inner = Vec::new();
                self.node.deliver(from, message, now, &mut inner);
                Self::wrap(inner, out);
            }
            Message::Guard(entry) => {
                let _ = self.node.propose_guard(entry);
            }
        }
    }

    fn crash(&mut self) {
        Node::<Delivery<CoreMessage>>::crash(&mut self.node);
        self.agent = None;
    }

    fn restart(&mut self, now: u64) {
        NOW.with(|cell| cell.set(now));
        Node::<Delivery<CoreMessage>>::restart(&mut self.node, now);
    }
}

type Sim = ClusterSim<Server, Message>;

fn server(sim: &Sim, id: NodeId) -> &Server {
    sim.node(id).unwrap()
}

fn leader(sim: &Sim, servers: u32) -> Option<NodeId> {
    (0..servers).find(|&id| {
        server(sim, id)
            .node
            .core()
            .is_some_and(ConsensusCore::leads)
    })
}

/// Steps until `done`, at most [`PATIENCE`] steps.
fn until(sim: &mut Sim, what: &str, done: impl Fn(&Sim) -> bool) {
    for _ in 0..PATIENCE {
        if done(sim) {
            return;
        }
        sim.step().unwrap();
    }
    panic!("{what}: not within {PATIENCE} steps");
}

/// The operator's entry, proposed by the leader.
fn operator(sim: &mut Sim, servers: u32, entry: GuardEntry) {
    until(sim, "a leader", |sim| leader(sim, servers).is_some());
    let at = leader(sim, servers).unwrap();
    sim.node_mut(at).unwrap().node.propose_guard(entry).unwrap();
}

/// The guard's fence in `id`'s table.
fn fence(sim: &Sim, id: NodeId) -> Option<u64> {
    let server = server(sim, id);
    server
        .node
        .container()
        .guards()
        .guard(server.guard())
        .map(|guard| guard.fence)
}

/// What a run shows: per server, the gateway's offers and the word's
/// changes; the kill's time; the isolated server's cutoff before it.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    offers: Vec<Vec<(u64, u64, Offered)>>,
    words: Vec<Vec<(u64, bool, u64)>>,
    paused: usize,
    /// The event numbers of the pause and of the kill.
    pause_event: u64,
    kill_event: u64,
    isolated: usize,
    cutoff: u64,
    digest: u64,
}

/// Three servers: the guard defined, every agent recovered and the
/// operator's reopen applied, so every driver opens and every gateway
/// sends. One follower's gateway pauses, the other follower is isolated,
/// and the operator kills the guard. The paused gateway resumes after the
/// kill, then the partition heals.
fn kill(seed: u64) -> Run {
    const SERVERS: u32 = 3;
    EVENTS.with(|cell| cell.set(0));
    let mut sim = Sim::new("guard-kill", seed, LinkConfig::default()).unwrap();
    for id in 0..SERVERS {
        assert_eq!(sim.add_node(Server::new(id, SERVERS), 0, 0).unwrap(), id);
    }
    let all: Vec<NodeId> = (0..SERVERS).collect();
    until(&mut sim, "the guard bounds on every server", |sim| {
        all.iter()
            .all(|&id| server(sim, id).node.container().guards().bounds_logged())
    });
    let guard = server(&sim, 0).guard();
    assert!(all.iter().all(|&id| server(&sim, id).guard() == guard));
    operator(&mut sim, SERVERS, GuardEntry::Define { guard, policy: 1 });
    // Each agent recovers its latched driver through the Cluster: its
    // token's close, then a grant, installs a recovery cutoff.
    until(&mut sim, "every driver recovered", |sim| {
        all.iter()
            .all(|&id| server(sim, id).read().recovery.is_some())
    });
    // The operator reopens at the fence the recovery closes left; a
    // recovery close applied after it moves the fence, and refuses it, so
    // the operator reads the fence again and retries.
    let mut operation = 1_000;
    while !all.iter().all(|&id| server(&sim, id).open()) {
        operation += 1;
        assert!(operation < 1_010, "the reopen never applied");
        let at = leader(&sim, SERVERS).unwrap_or(0);
        let fence = fence(&sim, at).unwrap();
        operator(
            &mut sim,
            SERVERS,
            GuardEntry::Reopen {
                guard,
                fence,
                operation,
                requester: OPERATOR,
                reason: 2,
            },
        );
        for _ in 0..LIFETIME {
            if all.iter().all(|&id| server(&sim, id).open()) {
                break;
            }
            sim.step().unwrap();
        }
    }
    // Every gateway sends for a while before the kill.
    sim.run_for(SENDING).unwrap();
    for &id in &all {
        let accepted = accepted(&server(&sim, id).offers);
        assert!(
            accepted >= 10,
            "server {id}: {accepted} offers accepted while open"
        );
    }

    // The kill: one follower's gateway paused, the other isolated.
    let at = leader(&sim, SERVERS).unwrap();
    let followers: Vec<NodeId> = all.iter().copied().filter(|&id| id != at).collect();
    let (paused, isolated) = (followers[0], followers[1]);
    sim.node_mut(paused).unwrap().paused = true;
    let pause_event = next_event();
    sim.net_mut().isolate(isolated, &all);
    let close = GuardEntry::Close {
        guard,
        operation: 2_001,
        requester: OPERATOR,
        reason: 3,
    };
    check_operator_close(&close).unwrap();
    let kill_event = next_event();
    operator(&mut sim, SERVERS, close);
    until(&mut sim, "the connected drivers closed", |sim| {
        [at, paused].iter().all(|&id| !server(sim, id).open())
    });
    sim.node_mut(paused).unwrap().paused = false;
    // The isolated server hears nothing: its driver closes itself at its
    // cutoff, with nothing from its agent.
    until(&mut sim, "the isolated driver closed", |sim| {
        !server(sim, isolated).open()
    });
    sim.net_mut().heal();
    until(&mut sim, "the close applied everywhere", |sim| {
        let wanted = fence(sim, at);
        all.iter().all(|&id| fence(sim, id) == wanted)
            && all.iter().all(|&id| {
                let s = server(sim, id);
                !s.node
                    .container()
                    .guards()
                    .guard(guard)
                    .unwrap()
                    .epoch
                    .is_multiple_of(2)
            })
    });
    sim.run_for(2 * LIFETIME).unwrap();
    let cutoff = server(&sim, isolated).cutoff.unwrap();
    Run {
        offers: all
            .iter()
            .map(|&id| server(&sim, id).offers.clone())
            .collect(),
        words: all
            .iter()
            .map(|&id| server(&sim, id).words.clone())
            .collect(),
        paused: usize::try_from(paused).unwrap(),
        pause_event,
        kill_event,
        isolated: usize::try_from(isolated).unwrap(),
        cutoff,
        digest: sim.digest(),
    }
}

/// Whether the gateway stream is guarded: a mutant run sets it false.
const GATED: bool = true;

/// The offers the driver accepted.
fn accepted(offers: &[(u64, u64, Offered)]) -> usize {
    offers
        .iter()
        .filter(|(_, _, offered)| *offered == Offered::Accepted)
        .count()
}

/// When `id`'s word first closed after the kill: its time and event.
fn closed_after(run: &Run, id: usize) -> (u64, u64) {
    run.words[id]
        .iter()
        .find(|&&(_, open, event)| event > run.kill_event && !open)
        .map(|&(at, _, event)| (at, event))
        .unwrap()
}

/// C-GUARD-LOCAL through R-CORE-4: a kill through a replicated guard
/// closes every driver, the connected ones through the Cluster and the
/// isolated one at its own cutoff; once a driver closed, it accepts no
/// gateway's offer and gates them, the paused gateway's first offer after
/// it resumes included; nothing reopens; and the same seed gives the same
/// run.
#[test]
fn a_kill_through_a_replicated_guard_closes_every_driver_and_no_gateway_sends_after() {
    for seed in scenarios::seeds() {
        let run = kill(seed);
        for id in 0..run.words.len() {
            let (_, closed) = closed_after(&run, id);
            let offers = &run.offers[id];
            // The driver let offers through before the kill.
            assert!(
                accepted(offers) >= 10,
                "seed {seed}: server {id} accepted {} offers",
                accepted(offers)
            );
            // Once its word closed, the driver refused every offer: none
            // accepted, and the gateway, offering every step, was gated.
            assert!(
                offers
                    .iter()
                    .all(|&(_, event, offered)| event < closed || offered != Offered::Accepted),
                "seed {seed}: server {id} accepted an offer after its driver closed"
            );
            assert!(
                offers
                    .iter()
                    .any(|&(_, event, offered)| event > closed && offered == Offered::Gated),
                "seed {seed}: server {id} offered nothing that was gated after its close"
            );
            // Closed for good: nothing reopened it.
            assert!(
                !run.words[id].last().unwrap().1,
                "seed {seed}: server {id} reopened: {:?}",
                run.words[id]
            );
        }
        // The paused gateway offered nothing while paused, and its first
        // offer after it resumed was gated.
        let paused = &run.offers[run.paused];
        let (_, closed) = closed_after(&run, run.paused);
        assert!(
            paused
                .iter()
                .all(|&(_, event, _)| event < run.pause_event || event > closed),
            "seed {seed}: the paused gateway offered while paused"
        );
        let first = paused
            .iter()
            .find(|&&(_, event, _)| event > run.kill_event)
            .map(|&(_, _, offered)| offered);
        assert_eq!(
            first,
            Some(Offered::Gated),
            "seed {seed}: the paused gateway's first offer after its resume"
        );
        // The isolated server's driver closed by its cutoff plus `θ`.
        let (closed, _) = closed_after(&run, run.isolated);
        assert!(
            closed <= run.cutoff + SLACK,
            "seed {seed}: the isolated driver closed at {closed}, cutoff {}",
            run.cutoff
        );
        assert_eq!(run, kill(seed), "seed {seed}: the run did not reproduce");
    }
}
