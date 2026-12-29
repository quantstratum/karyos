// SPDX-License-Identifier: Apache-2.0

//! The fan-out of a publication to a list of destinations, measured over the
//! driver and the sockets backend on loopback (`karyos-bench fanout`;
//! `quantstratum-docs: karyos/adr/0151-a-guard-over-several-destinations.md`,
//! "Validation"; karyos#1702).
//!
//! The fan-out F2 of the wire harness ([`crate::wire`]) is another thing: one
//! multicast datagram for several receivers, sent without a driver. Here an
//! embedded driver sends one unicast copy of each datagram to each destination.
//!
//! **What runs.** The sender driver works on the calling thread, with its agents
//! ([`ThreadingMode::Shared`]). Each destination is a receiver driver of its own,
//! as a publication needs (karyos#1607), on [`Config::receiver_threads`] threads
//! of the same process. Every destination is required, so none is removed as slow
//! and the slowest one bounds the sender. A message fills one datagram.
//!
//! **What is measured.**
//!
//! - *Time for each copy*: one duty cycle of the sender driver that handed first
//!   sends to the backend, divided by their number. It holds everything that the
//!   driver does in that cycle, the system calls too. *In the backend* is the
//!   part of it inside the flushes, where the gate is asked.
//! - *First to last*: from the end of the flush that took the first copy of a
//!   datagram to the end of the one that took its last copy.
//! - *Last destination*: from the instant at which a message was due (with a
//!   rate) or offered (without one) to its delivery at the last destination.
//! - *Close*, with a guard: from the close, asked for with all queues full, to the
//!   acknowledgement that the sender applied it, and to the one that it is
//!   effective. One of each for each run.
//!
//! The times come from `probe.rs`, a backend around the sockets one, so the driver
//! is not changed for them. Its own cost is in every number and is the same for two
//! builds that are compared.
//!
//! **What a run does not say.** It decides no performance target
//! ([`LIMITS`]).

pub mod cell;
pub mod compare;
mod probe;
pub mod quiet;
mod receivers;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use karyos_client::{ClientPublication, OfferOutcome};
use karyos_driver::agents::data::{DEFAULT_MAX_DESTINATIONS, MAX_MAX_DESTINATIONS};
use karyos_driver::agents::{AgentConfig, ThreadingMode};
use karyos_driver::guard_ack::SenderAck;
use karyos_driver::net::{DefaultBackend, NetworkConfig, NetworkGuard};
use karyos_driver::{
    AggregateConfig, AggregateHandle, DriverConfig, EmbeddedDriver, GuardHandle, LossPolicy,
    StreamConfig, SystemClock,
};
use karyos_protocol::channel::{ControlMode, Destination, Interface, Security, UdpConfig};
use karyos_protocol::cnc::NetworkAdmission;
use karyos_sys::frame::Lane;
use karyos_sys::guard::Closed;
use karyos_sys::log_buffer::{DEFAULT_CLAIM_DEADLINE, LogBufferConfig, PublicationMode};
use karyos_sys::sizing::{DEFAULT_MTU, TermLength};
use karyos_sys::term::TermId;
use karyos_sys::term_bytes::HeapTerms;

use crate::env::Labels;
use crate::stats::nearest_rank;
use crate::workloads::{BenchError, error, scheduled_instant};

use self::probe::{Log, Probe};
use self::receivers::{Group, Shared};

/// What no run of this benchmark establishes, printed with each one.
pub const LIMITS: &str = "no performance target is decided: sender and receivers share one host and \
its cores, loopback is no network, and the times hold the cost of the probe; \
compare only runs of the same host and configuration";

/// The header of a frame, which a message shares its datagram with.
const HEADER: usize = 32;
/// The stream of every publication here.
const STREAM: i32 = 10;
/// Its session.
const SESSION: i32 = 3;
/// The longest wait for every destination to join.
const JOIN_LIMIT: Duration = Duration::from_secs(120);
/// The longest wait without a copy or a delivery.
const STALL_LIMIT: Duration = Duration::from_secs(60);
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The publication under test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// To a manual list of destinations, without a guard.
    Fanout,
    /// To one receiver, without a list and without a guard.
    Plain,
    /// To one receiver, without a list and with a guard. A guard with a list is
    /// refused by the driver (karyos#1702).
    Guarded,
}

impl Kind {
    /// Its name on the command line and in a record.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fanout => "fanout",
            Self::Plain => "plain",
            Self::Guarded => "guarded",
        }
    }

    /// The kind called `name`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Fanout, Self::Plain, Self::Guarded]
            .into_iter()
            .find(|kind| kind.name() == name)
    }
}

/// One run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// The publication.
    pub kind: Kind,
    /// Its destinations, 1 to 64; 1 for a kind without a list.
    pub destinations: usize,
    /// Bytes of a message. Two never fit one datagram, and one always does.
    pub message: usize,
    /// Messages measured.
    pub messages: u64,
    /// Messages before them that are not.
    pub warmup: u64,
    /// Messages due per second; `None` offers as fast as they are taken.
    pub rate: Option<u64>,
    /// Term length of the publication. It bounds the window, so a long one can
    /// overrun a socket buffer.
    pub term_length: u32,
    /// Threads that the receiver drivers share.
    pub receiver_threads: usize,
}

impl Config {
    /// `kind` to `destinations` with the defaults: 20000 messages of 1024 bytes
    /// after 2000, 2000 per second, terms of 64 KiB and at most four receiver
    /// threads.
    #[must_use]
    pub fn new(kind: Kind, destinations: usize) -> Self {
        Self {
            kind,
            destinations,
            message: 1024,
            messages: 20_000,
            warmup: 2_000,
            rate: Some(2_000),
            term_length: 64 * 1024,
            receiver_threads: destinations.clamp(1, 4),
        }
    }

    /// Refuses what the measurement does not cover.
    ///
    /// # Errors
    ///
    /// The reason.
    pub fn check(&self) -> Result<(), BenchError> {
        let refuse = |why: &str| Err(BenchError(format!("fanout: {why}")));
        if !(1..=MAX_MAX_DESTINATIONS).contains(&self.destinations) {
            return refuse("the destinations are 1 to 64");
        }
        if self.kind != Kind::Fanout && self.destinations != 1 {
            return refuse("a publication without a list has one destination");
        }
        let mtu = usize::try_from(DEFAULT_MTU).unwrap_or(usize::MAX);
        let frame = self.message.saturating_add(HEADER);
        if frame > mtu || frame.saturating_mul(2) <= mtu {
            return refuse("a message has to fill a datagram alone: 673 to 1376 bytes");
        }
        if self.messages == 0 || self.rate == Some(0) {
            return refuse("the messages and the rate are at least 1");
        }
        if self.receiver_threads == 0 || self.receiver_threads > self.destinations {
            return refuse("the receiver threads are 1 to the number of destinations");
        }
        if self.total().is_none() {
            return refuse("too many messages");
        }
        Ok(())
    }

    /// What a message reserves of its term: its frame, aligned.
    fn reserved(&self) -> u32 {
        let frame = self.message.saturating_add(HEADER);
        u32::try_from(frame)
            .ok()
            .and_then(|frame| frame.checked_next_multiple_of(32))
            .unwrap_or(u32::MAX)
    }

    /// Outcome records of a guarded lane: as many as the driver takes, which is
    /// what fits half a term. No more messages than that wait for their first
    /// submission, so without a rate a guarded publication has shorter queues than
    /// a plain one.
    fn outcomes(&self) -> u64 {
        u64::from((self.term_length / 2) / self.reserved().max(1))
    }

    /// Every message, the warm-up included.
    fn total(&self) -> Option<usize> {
        usize::try_from(self.messages.checked_add(self.warmup)?).ok()
    }

    /// The rate as a record has it.
    fn rate_label(&self) -> String {
        self.rate
            .map_or_else(|| "max".to_string(), |rate| rate.to_string())
    }
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "kind={} destinations={} message={} messages={} warmup={} rate={} term={} receiver_threads={}",
            self.kind.name(),
            self.destinations,
            self.message,
            self.messages,
            self.warmup,
            self.rate_label(),
            self.term_length,
            self.receiver_threads
        )
    }
}

/// Quantiles by nearest rank over every sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quantiles {
    /// The median.
    pub p50: u64,
    /// 99 percent.
    pub p99: u64,
    /// 99.9 percent.
    pub p999: u64,
    /// The largest.
    pub max: u64,
}

impl Quantiles {
    /// Those of `samples`; `None` without one.
    fn of(mut samples: Vec<u64>) -> Option<Self> {
        samples.sort_unstable();
        let n = u64::try_from(samples.len()).ok()?;
        let at = |num, den| {
            let rank = nearest_rank(n, num, den)?.checked_sub(1)?;
            samples.get(usize::try_from(rank).ok()?).copied()
        };
        Some(Self {
            p50: at(1, 2)?,
            p99: at(99, 100)?,
            p999: at(999, 1000)?,
            max: at(1, 1)?,
        })
    }

    fn fields(&self, name: &str, unit: &str) -> [String; 4] {
        [
            format!("\"{name}_p50_{unit}\":{}", self.p50),
            format!("\"{name}_p99_{unit}\":{}", self.p99),
            format!("\"{name}_p999_{unit}\":{}", self.p999),
            format!("\"{name}_max_{unit}\":{}", self.max),
        ]
    }
}

impl fmt::Display for Quantiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "p50 {} p99 {} p99.9 {} max {}",
            self.p50, self.p99, self.p999, self.max
        )
    }
}

/// The close at the end of a guarded run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Close {
    /// Messages accepted and not yet sent when the guard closed.
    pub queued: u64,
    /// To the acknowledgement that the sender applied it, in ns.
    pub applied: u64,
    /// To the one that it is effective, in ns.
    pub effective: u64,
    /// Copies that the backend took after the close.
    pub late: u64,
}

/// What one run gave.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// The run.
    pub config: Config,
    /// First sends handed to the backend, the warm-up included and what a close
    /// left out.
    pub copies: u64,
    /// Time for each copy, in picoseconds, one sample for each duty cycle.
    pub copy: Quantiles,
    /// The part of it in the backend, in picoseconds.
    pub backend: Quantiles,
    /// From the first to the last submission of a datagram, in ns.
    pub spread: Quantiles,
    /// To the last destination, in ns.
    pub last: Quantiles,
    /// Copies per second from the first measured one to the last. With a rate it
    /// follows from the rate.
    pub datagrams_per_second: f64,
    /// The close of a guarded run.
    pub close: Option<Close>,
    /// Why the run does not count, if it does not.
    pub faults: Vec<String>,
    /// How busy other processes kept the host meanwhile.
    pub others: Option<quiet::Busy>,
}

impl Outcome {
    /// Whether the run counts: every destination got every message once and in
    /// order without a repair, and the host is known to have been quiet.
    #[must_use]
    pub fn counts(&self) -> bool {
        self.faults.is_empty() && self.others.is_some_and(quiet::Busy::quiet)
    }

    /// The report for a reader.
    #[must_use]
    pub fn text(&self, labels: &Labels) -> String {
        let mut out = format!(
            "fanout {}\n  host {} ({} {}, {}, {} cores), {} build, commit {}, environment: {}\n",
            self.config,
            labels.host,
            labels.os,
            labels.arch,
            labels.cpu,
            labels.cores,
            labels.profile,
            labels.commit,
            labels.qualification
        );
        out.push_str(&format!("  time for each copy (ps): {}\n", self.copy));
        out.push_str(&format!("  of it in the backend (ps): {}\n", self.backend));
        out.push_str(&format!("  first to last (ns): {}\n", self.spread));
        out.push_str(&format!("  last destination (ns): {}\n", self.last));
        out.push_str(&format!(
            "  {} copies, {:.0} datagrams/s\n",
            self.copies, self.datagrams_per_second
        ));
        if let Some(close) = self.close {
            out.push_str(&format!(
                "  close with {} messages queued: applied after {} ns, effective after {} ns, {} copies after it\n",
                close.queued, close.applied, close.effective, close.late
            ));
        }
        match self.others {
            Some(busy) => out.push_str(&format!("  {busy}\n")),
            None => out.push_str("  whether the host was quiet is not known here\n"),
        }
        for fault in &self.faults {
            out.push_str(&format!("  fault: {fault}\n"));
        }
        out.push_str(if self.counts() {
            "  the run counts\n"
        } else {
            "  THE RUN DOES NOT COUNT\n"
        });
        out.push_str(&format!("  {LIMITS}\n"));
        out
    }

    /// The record, one JSON line that [`crate::report::field`] reads.
    #[must_use]
    pub fn line(&self, labels: &Labels) -> String {
        let config = &self.config;
        let mut fields = vec![
            format!("\"kind\":\"{}\"", config.kind.name()),
            format!("\"destinations\":{}", config.destinations),
            format!("\"message\":{}", config.message),
            format!("\"messages\":{}", config.messages),
            format!("\"warmup\":{}", config.warmup),
            format!("\"rate\":\"{}\"", config.rate_label()),
            format!("\"term\":{}", config.term_length),
            format!("\"receiver_threads\":{}", config.receiver_threads),
            format!("\"host\":\"{}\"", labels.host),
            format!("\"cpu\":\"{}\"", labels.cpu),
            format!("\"os\":\"{}\"", labels.os),
            format!("\"arch\":\"{}\"", labels.arch),
            format!("\"profile\":\"{}\"", labels.profile),
            format!("\"build\":\"{}\"", crate::wire::stage::BUILD),
            format!("\"commit\":\"{}\"", labels.commit),
            format!("\"environment\":\"{}\"", labels.qualification),
            format!("\"counts\":{}", self.counts()),
            "\"decides_a_target\":false".to_string(),
            format!("\"copies\":{}", self.copies),
            format!("\"datagrams_per_second\":{:.0}", self.datagrams_per_second),
        ];
        fields.extend(self.copy.fields("copy", "ps"));
        fields.extend(self.backend.fields("backend", "ps"));
        fields.extend(self.spread.fields("spread", "ns"));
        fields.extend(self.last.fields("last", "ns"));
        if let Some(close) = self.close {
            fields.push(format!("\"close_queued\":{}", close.queued));
            fields.push(format!("\"close_applied_ns\":{}", close.applied));
            fields.push(format!("\"close_effective_ns\":{}", close.effective));
            fields.push(format!("\"close_late_copies\":{}", close.late));
        }
        if let Some(busy) = self.others {
            fields.push(format!("\"others_percent_of_a_cpu\":{:.1}", busy.percent()));
        }
        let faults: Vec<String> = self.faults.iter().map(|f| crate::env::clean(f)).collect();
        fields.push(format!("\"faults\":\"{}\"", faults.join(" / ")));
        format!("{{{}}}", fields.join(","))
    }
}

/// Nanoseconds since `epoch`, the one clock of a run.
fn nanos(epoch: Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn locked(log: &Mutex<Log>) -> MutexGuard<'_, Log> {
    log.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A channel of this benchmark: reliable and trusted, on loopback.
fn channel(destination: Destination) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination,
        interface: Some(Interface::Address(LOOPBACK)),
        paths: Vec::new(),
        reliable: true,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    }
}

/// The network of either side, its agents on the thread of its driver.
fn network(max_destinations: usize) -> DriverConfig {
    DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            agents: AgentConfig {
                max_destinations,
                ..AgentConfig::default()
            },
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    }
}

fn stream(config: &Config) -> Result<AggregateConfig, BenchError> {
    Ok(AggregateConfig {
        stream: StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(config.term_length)
                    .map_err(|cause| error("term length", cause))?,
                spare_slots: 6,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: config.reserved(),
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: SESSION,
                stream_id: STREAM,
                claim_deadline: DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: true,
            on_required_loss: LossPolicy::Hold,
            conflation: None,
        },
        quanta: vec![u64::from(DEFAULT_MTU).saturating_mul(4)],
    })
}

type Driver = EmbeddedDriver<HeapTerms, Probe<DefaultBackend>>;

/// The sending side of a run.
struct Sender {
    driver: Driver,
    publication: AggregateHandle,
    guard: Option<GuardHandle>,
    log: Arc<Mutex<Log>>,
    epoch: Instant,
}

impl Sender {
    fn new(config: &Config, addresses: &[SocketAddr], epoch: Instant) -> Result<Self, BenchError> {
        let frame = config.message.saturating_add(HEADER);
        let total = config.total().unwrap_or(usize::MAX);
        let log = Arc::new(Mutex::new(Log::new(addresses, frame, total)));
        let backend = Probe::new(DefaultBackend::default(), Arc::clone(&log), epoch);
        let max = config.destinations.max(DEFAULT_MAX_DESTINATIONS);
        let mut driver =
            EmbeddedDriver::with_backend(network(max), Box::new(SystemClock::new()), backend)
                .map_err(|cause| error("sender driver", cause))?;
        let stream = stream(config)?;
        let one = addresses
            .first()
            .copied()
            .ok_or_else(|| BenchError("no destination".to_string()))?;
        let mut guard = None;
        let publication = match config.kind {
            Kind::Fanout => {
                let list = channel(Destination::MultiDestination {
                    destinations: addresses.to_vec(),
                    control: None,
                    mode: ControlMode::Manual,
                });
                driver.add_network_publication_with_destinations(stream, &list, None, addresses)
            }
            Kind::Plain => {
                driver.add_network_publication(stream, &channel(Destination::Unicast(one)))
            }
            Kind::Guarded => {
                let added = driver
                    .add_guard("fanout")
                    .map_err(|cause| error("guard", cause))?;
                let _ = driver
                    .reopen_guard(added, 1, 1)
                    .map_err(|cause| error("open guard", cause))?;
                guard = Some(added);
                let guarded = NetworkGuard {
                    guard: added,
                    messages: config.outcomes(),
                    rate: None,
                };
                let there = channel(Destination::Unicast(one));
                driver.add_guarded_network_publication(stream, &there, guarded)
            }
        }
        .map_err(|cause| error("publication", cause))?;
        Ok(Self {
            driver,
            publication,
            guard,
            log,
            epoch,
        })
    }

    fn work(&mut self) -> Result<(), BenchError> {
        self.driver
            .do_work()
            .map(|_| ())
            .map_err(|cause| error("sender duty", cause))
    }

    /// Works until every destination has joined.
    fn joined(&mut self, group: &Group) -> Result<(), BenchError> {
        let begin = Instant::now();
        loop {
            self.work()?;
            group.running()?;
            let open = self.driver.network_publication_admission(&self.publication)
                == Some(NetworkAdmission::Open);
            if open && group.ready() {
                return Ok(());
            }
            if begin.elapsed() > JOIN_LIMIT {
                return Err(BenchError(format!(
                    "{} of the destinations joined in {} s",
                    group.ready_count(),
                    JOIN_LIMIT.as_secs()
                )));
            }
            thread::yield_now();
        }
    }

    fn lane(&mut self) -> Result<ClientPublication<HeapTerms>, BenchError> {
        let stream = self
            .publication
            .lane(Lane::ZERO)
            .ok_or_else(|| BenchError("the publication has no lane".to_string()))?;
        self.driver
            .publication(stream)
            .map_err(|cause| error("lane", cause))
    }

    /// Fills every queue, closes the guard and works until that is effective.
    fn close(
        &mut self,
        lane: &mut ClientPublication<HeapTerms>,
        payload: &mut [u8],
    ) -> Result<Option<Close>, BenchError> {
        let Some(guard) = self.guard else {
            return Ok(None);
        };
        let mut queued = 0u64;
        // An index past every message, which the receivers do not count.
        while offer(lane, payload, u64::MAX)? {
            queued = queued.saturating_add(1);
        }
        let before = locked(&self.log).copies();
        let at = nanos(self.epoch);
        let closed = self
            .driver
            .close_guard(guard, 2)
            .map_err(|cause| error("close", cause))?;
        let Closed::Now { epoch } = closed else {
            return Err(BenchError("the guard was closed before".to_string()));
        };
        let begin = Instant::now();
        let mut applied = None;
        loop {
            self.work()?;
            drain(lane)?;
            let ack = self
                .driver
                .close_guard_ack(guard, epoch)
                .map_err(|cause| error("acknowledgement", cause))?;
            let since = nanos(self.epoch).saturating_sub(at);
            let all = !ack.senders.is_empty()
                && ack
                    .senders
                    .iter()
                    .all(|(_, sender)| matches!(sender, SenderAck::Applied { .. }));
            if all && applied.is_none() {
                applied = Some(since);
            }
            if let (Some(applied), Some(true)) = (applied, ack.effective()) {
                return Ok(Some(Close {
                    queued,
                    applied,
                    effective: since,
                    late: locked(&self.log).copies().saturating_sub(before),
                }));
            }
            if begin.elapsed() > STALL_LIMIT {
                return Err(BenchError("the close did not become effective".to_string()));
            }
        }
    }
}

/// Offers message `index`; `false` when it has to be offered again.
fn offer(
    lane: &mut ClientPublication<HeapTerms>,
    payload: &mut [u8],
    index: u64,
) -> Result<bool, BenchError> {
    if let Some(head) = payload.first_chunk_mut::<8>() {
        *head = index.to_le_bytes();
    }
    // A term that ends takes a second offer.
    for _ in 0..2 {
        match lane.offer(payload).map_err(|cause| error("offer", cause))? {
            OfferOutcome::Accepted { .. } => return Ok(true),
            OfferOutcome::AdminAction => {}
            OfferOutcome::BackPressured => return Ok(false),
            other => return Err(BenchError(format!("offer: {other:?}"))),
        }
    }
    Ok(false)
}

/// Takes the outcome records of a guarded lane, which bound its offers; one
/// without a guard has none.
fn drain(lane: &mut ClientPublication<HeapTerms>) -> Result<(), BenchError> {
    while lane
        .poll_outcomes(256, |_, _| {})
        .map_err(|cause| error("outcomes", cause))?
        > 0
    {}
    Ok(())
}

/// The samples taken while the messages went out.
#[derive(Default)]
struct Samples {
    copy: Vec<u64>,
    backend: Vec<u64>,
    /// When each message was due or offered.
    due: Vec<u64>,
}

fn send(
    config: &Config,
    sender: &mut Sender,
    lane: &mut ClientPublication<HeapTerms>,
    payload: &mut [u8],
    group: &Group,
) -> Result<Samples, BenchError> {
    let total = config.total().unwrap_or(usize::MAX);
    let warm = usize::try_from(config.warmup).unwrap_or(usize::MAX);
    let warm_copies = config
        .warmup
        .saturating_mul(u64::try_from(config.destinations).unwrap_or(u64::MAX));
    let mut samples = Samples {
        copy: Vec::with_capacity(total.saturating_sub(warm)),
        backend: Vec::with_capacity(total.saturating_sub(warm)),
        due: Vec::with_capacity(total),
    };
    let start = Instant::now();
    let offset = nanos(sender.epoch);
    let mut progress = (Instant::now(), 0u64, 0u64);
    while !group.finished() {
        while samples.due.len() < total {
            let index = u64::try_from(samples.due.len()).unwrap_or(u64::MAX);
            let due = match config.rate {
                Some(rate) => {
                    let due = scheduled_instant(start, index, rate)?;
                    if Instant::now() < due {
                        break;
                    }
                    let after = due.saturating_duration_since(start).as_nanos();
                    offset.saturating_add(u64::try_from(after).unwrap_or(u64::MAX))
                }
                None => nanos(sender.epoch),
            };
            if !offer(lane, payload, index)? {
                break;
            }
            samples.due.push(due);
        }
        let (copies, inside) = locked(&sender.log).totals();
        let begin = nanos(sender.epoch);
        sender.work()?;
        let took = nanos(sender.epoch).saturating_sub(begin);
        let (now, inside_now) = locked(&sender.log).totals();
        let handed = now.saturating_sub(copies);
        // A cycle that began in the warm-up is not a sample.
        if handed > 0 && copies >= warm_copies {
            let each = |ns: u64| ns.saturating_mul(1000).checked_div(handed).unwrap_or(0);
            samples.copy.push(each(took));
            samples
                .backend
                .push(each(inside_now.saturating_sub(inside)));
        }
        drain(lane)?;
        let seen = group.delivered();
        if (progress.1, progress.2) != (now, seen) {
            progress = (Instant::now(), now, seen);
        } else if progress.0.elapsed() > STALL_LIMIT {
            return Err(BenchError(format!(
                "stalled after {now} copies and {seen} deliveries"
            )));
        } else {
            group.running()?;
        }
    }
    Ok(samples)
}

/// Runs `config`.
///
/// # Errors
///
/// What stopped the run. A run that ends with something amiss is no error: its
/// [`Outcome::faults`] say so.
pub fn run(config: &Config) -> Result<Outcome, BenchError> {
    config.check()?;
    let total = config
        .total()
        .ok_or_else(|| BenchError("too many messages".to_string()))?;
    let epoch = Instant::now();
    let shared = Arc::new(Shared::default());
    let mut group = Group::start(config, total, epoch, &shared)?;
    let addresses = group.addresses()?;
    let mut sender = Sender::new(config, &addresses, epoch)?;
    sender.joined(&group)?;
    let mut lane = sender.lane()?;
    let mut payload = vec![0x5a; config.message];
    let watch = quiet::Watch::start();
    let samples = send(config, &mut sender, &mut lane, &mut payload, &group)?;
    let others = watch.and_then(quiet::Watch::stop);
    let log = locked(&sender.log).clone();
    let close = sender.close(&mut lane, &mut payload)?;
    let arrivals = group.stop()?;

    let warm = usize::try_from(config.warmup).unwrap_or(usize::MAX);
    let mut faults = log.faults(total);
    faults.extend(receivers::faults(&arrivals, total));
    if close.is_some_and(|close| close.late > 0) {
        faults.push("a copy left after the close".to_string());
    }
    let (spread, first, end) = log.spread(warm, total);
    let last: Vec<u64> = (warm..total)
        .filter_map(|index| {
            let arrived = arrivals
                .iter()
                .map(|one| one.at.get(index).copied())
                .collect::<Option<Vec<u64>>>()?;
            let due = samples.due.get(index)?;
            Some(arrived.into_iter().max()?.saturating_sub(*due))
        })
        .collect();
    let none = |what: &str| BenchError(format!("no sample of {what}"));
    let span = Duration::from_nanos(end.saturating_sub(first)).as_secs_f64();
    let measured = config
        .messages
        .saturating_mul(u64::try_from(config.destinations).unwrap_or(u64::MAX));
    #[allow(clippy::cast_precision_loss, reason = "a rate for a reader")]
    let datagrams_per_second = if span > 0.0 {
        measured as f64 / span
    } else {
        0.0
    };
    Ok(Outcome {
        config: *config,
        copies: log.copies(),
        copy: Quantiles::of(samples.copy).ok_or_else(|| none("a duty cycle"))?,
        backend: Quantiles::of(samples.backend).ok_or_else(|| none("a flush"))?,
        spread: Quantiles::of(spread).ok_or_else(|| none("a datagram"))?,
        last: Quantiles::of(last).ok_or_else(|| none("a delivery"))?,
        datagrams_per_second,
        close,
        faults,
        others,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    #[test]
    fn a_configuration_outside_the_measurement_is_refused() {
        assert!(Config::new(Kind::Fanout, 64).check().is_ok());
        for bad in [
            Config::new(Kind::Fanout, 0),
            Config::new(Kind::Fanout, 65),
            Config::new(Kind::Plain, 2),
            Config::new(Kind::Guarded, 4),
            Config {
                message: 672,
                ..Config::new(Kind::Fanout, 1)
            },
            Config {
                message: 1377,
                ..Config::new(Kind::Fanout, 1)
            },
            Config {
                messages: 0,
                ..Config::new(Kind::Fanout, 1)
            },
            Config {
                rate: Some(0),
                ..Config::new(Kind::Fanout, 1)
            },
            Config {
                receiver_threads: 3,
                ..Config::new(Kind::Fanout, 2)
            },
            Config {
                warmup: u64::MAX,
                ..Config::new(Kind::Fanout, 1)
            },
        ] {
            assert!(bad.check().is_err(), "{bad}");
        }
        for message in [673, 1376] {
            let config = Config {
                message,
                ..Config::new(Kind::Fanout, 1)
            };
            assert!(config.check().is_ok(), "{message}");
        }
    }

    /// A loss, or a host that was busy or does not say, takes a run out of a
    /// comparison, and its report and its record say so.
    #[test]
    fn a_run_with_a_fault_or_a_busy_host_does_not_count() {
        let some = Quantiles::of(vec![1]).unwrap();
        let good = Outcome {
            config: Config::new(Kind::Fanout, 1),
            copies: 1,
            copy: some,
            backend: some,
            spread: some,
            last: some,
            datagrams_per_second: 1.0,
            close: None,
            faults: Vec::new(),
            others: Some(quiet::Busy::of_percent(quiet::LIMIT_PERCENT)),
        };
        let labels = Labels::detect();
        let told = |outcome: &Outcome| {
            let line = outcome.line(&labels);
            let counts = crate::report::field(&line, "counts") == Some("true");
            assert_eq!(counts, outcome.counts(), "{line}");
            assert_eq!(!counts, outcome.text(&labels).contains("DOES NOT COUNT"));
            counts
        };
        assert!(told(&good));
        for bad in [
            Outcome {
                faults: vec!["1 repairs".to_string()],
                ..good.clone()
            },
            Outcome {
                others: None,
                ..good.clone()
            },
            Outcome {
                others: Some(quiet::Busy::of_percent(quiet::LIMIT_PERCENT + 0.1)),
                ..good
            },
        ] {
            assert!(!told(&bad), "{bad:?}");
        }
    }

    #[test]
    fn quantiles_are_by_nearest_rank() {
        assert_eq!(Quantiles::of(Vec::new()), None);
        let all = Quantiles::of((1..=1000).rev().collect()).unwrap();
        assert_eq!((all.p50, all.p99, all.p999, all.max), (500, 990, 999, 1000));
    }
}
