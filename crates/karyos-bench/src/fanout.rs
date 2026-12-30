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
//! **What runs.** The sender driver works on a thread with its agents
//! ([`ThreadingMode::Shared`]). Each destination is a receiver driver of its own,
//! as a publication needs (karyos#1607), on [`Config::receiver_threads`] threads
//! of the same process. Every destination is required, so none is removed as slow
//! and the slowest one bounds the sender. A message fills one datagram.
//!
//! **What is measured.** The interval begins when every destination has got the
//! whole warm-up, so no cycle belongs to both, and ends when every one has got the
//! last message.
//!
//! - *Time for each copy*: one duty cycle of the sender driver that handed first
//!   sends to the backend, divided by their number. It holds everything that the
//!   driver does in that cycle, the system calls too. Its quantiles are over the
//!   copies: a cycle weighs as many as it sent. *In the backend* is the part of it
//!   inside the flushes, where the gate is asked.
//! - *Sender time per copy*: all duty cycles that worked, divided by the copies.
//!   Work that moves out of the cycles that send stays in it. A cycle worked if the
//!   driver reports work or asked the backend for a flush, in vain too.
//!   The others are idle: most only poll, which depends on the rate and on the
//!   receivers, so they are not in this figure. But the driver can also work without
//!   a sign of it, for example when it reads a datagram and gets no frame for it.
//! - *Whole sender time per copy*: all duty cycles, the idle ones too, divided by
//!   the copies, so no work escapes it. It is compared at `--rate max` only, where a
//!   message waits until the last one is offered; the drain after that, until every
//!   destination has the last one, is in it too. At a pace it is mostly the time
//!   between two messages: it is recorded there and decides nothing.
//! - *First to last*: from the end of the flush that took the first copy of a
//!   datagram to the end of the one that took its last copy.
//! - *Last destination*: from the instant at which a message was due (with a
//!   rate) or offered (without one) to its delivery at the last destination.
//! - *Datagrams per second*: the copies over the time from the begin of the
//!   interval to the last submission.
//! - *Close*, with a guard: from the close, asked for with all queues full, to the
//!   acknowledgement that the sender applied it, and to the one that it is
//!   effective. One of each for each run.
//!
//! The times of the sender are those of a clock on the wall, so whatever takes its
//! processor away is in them. Its processor time and the processors that each thread
//! may run on are recorded, and [`Config::sender_cpu`] and
//! [`Config::receiver_cpus`] pin the threads. A run with all of them pinned counts if
//! others left its processors and their siblings alone, and another one if they left
//! the whole host alone (`quiet.rs`).
//!
//! The times come from `probe.rs`, a backend around the sockets one, so the driver
//! is not changed for them. Its own cost is in every number and is the same for two
//! builds that are compared.
//!
//! **What a run does not say.** It decides no performance target
//! ([`LIMITS`]).

pub mod cell;
pub mod compare;
mod place;
mod probe;
pub mod quiet;
mod receivers;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
use karyos_sys::counters::{CellRead, CountersReader};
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
use self::receivers::Group;

/// What no run of this benchmark establishes, printed with each one.
pub const LIMITS: &str = "no performance target is decided: sender and receivers share one host and \
its cores, loopback is no network, and the times hold the cost of the probe; \
compare only runs of the same host and configuration";

/// The commit that this binary was built from: the full hash, with `+changed` if the
/// sources differed from it, or `unknown`.
pub const COMMIT: &str = env!("KARYOS_BENCH_COMMIT");

/// The shortest measured interval that counts. The kernel counts the time of others
/// in ticks, of 10 ms as a rule: here one is half a percent of a processor.
pub const MIN_MEASURED: Duration = Duration::from_secs(2);

/// The most copies of a run, the warm-up included: each takes 24 bytes.
pub const MAX_COPIES: usize = 1 << 27;

/// Refuses a build that is not for timing: one that counts allocations, or has the
/// synthetic profile, whose results are for its own tests.
///
/// # Errors
///
/// The refusal.
pub fn timing_only() -> Result<(), BenchError> {
    let build = crate::wire::stage::BUILD;
    if build == compare::TIMING {
        return Ok(());
    }
    Err(BenchError(format!(
        "this is the build {build}: the fan-out is measured only in a timing build"
    )))
}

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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// The processor to keep the sender on (Linux).
    pub sender_cpu: Option<usize>,
    /// The processor to keep each receiver thread on (Linux); empty for none.
    pub receiver_cpus: Vec<usize>,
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
            sender_cpu: None,
            receiver_cpus: Vec::new(),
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
        if !self.receiver_cpus.is_empty() && self.receiver_cpus.len() != self.receiver_threads {
            return refuse("the receiver processors are one for each receiver thread");
        }
        let copies = self
            .total()
            .and_then(|total| total.checked_mul(self.destinations));
        if copies.is_none_or(|copies| copies > MAX_COPIES) {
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
    fn of(samples: impl IntoIterator<Item = u64>) -> Option<Self> {
        Self::weighted(samples.into_iter().map(|value| (value, 1)).collect())
    }

    /// Those of `samples`, each a value and how often it counts.
    fn weighted(mut samples: Vec<(u64, u64)>) -> Option<Self> {
        samples.sort_unstable();
        let n = samples
            .iter()
            .try_fold(0u64, |sum, (_, weight)| sum.checked_add(*weight))?;
        let at = |num, den| {
            let rank = nearest_rank(n, num, den)?;
            let mut seen = 0u64;
            samples.iter().find_map(|(value, weight)| {
                seen = seen.saturating_add(*weight);
                (seen >= rank).then_some(*value)
            })
        };
        Some(Self {
            p50: at(1, 2)?,
            p99: at(99, 100)?,
            p999: at(999, 1000)?,
            max: samples.last()?.0,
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

/// The duty cycles of the sender in the measured interval.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Duty {
    /// Cycles that worked, with or without a copy.
    pub worked: u64,
    /// Their time, in ns.
    pub worked_ns: u64,
    /// Idle cycles.
    pub idle: u64,
    /// Their time, in ns.
    pub idle_ns: u64,
}

/// What one run gave.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// Its identity: no two runs have the same.
    pub run: String,
    /// The run.
    pub config: Config,
    /// First sends handed to the backend, the warm-up included and what a close
    /// left out.
    pub copies: u64,
    /// The measured interval, in ns.
    pub measured_ns: u64,
    /// Time for each copy, in picoseconds, over the copies.
    pub copy: Option<Quantiles>,
    /// The part of it in the backend, in picoseconds.
    pub backend: Option<Quantiles>,
    /// Sender time per copy, in picoseconds.
    pub sender: Option<u64>,
    /// The same with the idle cycles, in picoseconds.
    pub sender_whole: Option<u64>,
    /// What they are made of.
    pub duty: Duty,
    /// Processor time of the sender in the interval, in ns.
    pub sender_cpu_ns: Option<u64>,
    /// The processors that the sender may run on.
    pub sender_cpus: String,
    /// Those of each receiver thread, with `|` between two.
    pub receiver_cpus: String,
    /// From the first to the last submission of a datagram, in ns.
    pub spread: Option<Quantiles>,
    /// To the last destination, in ns.
    pub last: Option<Quantiles>,
    /// Copies per second to the last submission. With a rate it follows from the
    /// rate.
    pub datagrams_per_second: f64,
    /// The close of a guarded run.
    pub close: Option<Close>,
    /// What went wrong in the run.
    pub faults: Vec<String>,
    /// What others used of the processors of the run, or of the host, in the interval.
    pub others: Option<quiet::Busy>,
}

impl Outcome {
    /// Whether the run counts: every destination got every message once and in
    /// order without a repair, the interval was long enough to tell, and the host
    /// is known to have been quiet in it.
    #[must_use]
    pub fn counts(&self) -> bool {
        self.rejected().is_empty()
    }

    /// Why the run does not count: its faults, and what makes its times doubtful.
    #[must_use]
    pub fn rejected(&self) -> Vec<String> {
        let mut why = self.faults.clone();
        if u128::from(self.measured_ns) < MIN_MEASURED.as_nanos() {
            why.push(format!(
                "measured for less than {} s",
                MIN_MEASURED.as_secs()
            ));
        }
        match &self.others {
            Some(busy) if busy.quiet() => {}
            Some(busy) if busy.steal_ticks > 0 => {
                why.push("a hypervisor took time of the host".to_string());
            }
            Some(_) => why.push("the host was not quiet".to_string()),
            None => why.push("whether the host was quiet is not known".to_string()),
        }
        why
    }

    /// The report for a reader.
    #[must_use]
    pub fn text(&self, labels: &Labels) -> String {
        let mut out = format!(
            "fanout {}\n  run {}, host {} ({} {}, {}, {} cores), {} build, commit {COMMIT}, environment: {}\n",
            self.config,
            self.run,
            labels.host,
            labels.os,
            labels.arch,
            labels.cpu,
            labels.cores,
            labels.profile,
            labels.qualification
        );
        for (name, quantiles) in [
            ("time for each copy (ps)", self.copy),
            ("of it in the backend (ps)", self.backend),
            ("first to last (ns)", self.spread),
            ("last destination (ns)", self.last),
        ] {
            match quantiles {
                Some(quantiles) => out.push_str(&format!("  {name}: {quantiles}\n")),
                None => out.push_str(&format!("  {name}: no sample\n")),
            }
        }
        if let Some(sender) = self.sender {
            out.push_str(&format!("  sender time per copy (ps): {sender}\n"));
        }
        if let Some(whole) = self.sender_whole {
            out.push_str(&format!("  with the idle cycles (ps): {whole}\n"));
        }
        let duty = self.duty;
        out.push_str(&format!(
            "  {} cycles worked for {} ns; {} idle ones took {} ns\n",
            duty.worked, duty.worked_ns, duty.idle, duty.idle_ns
        ));
        out.push_str(&format!(
            "  measured for {} ns: {} copies with the warm-up, {:.0} datagrams/s\n",
            self.measured_ns, self.copies, self.datagrams_per_second
        ));
        out.push_str(&format!(
            "  sender on processors {} for {} ns of processor time, receivers on {}\n",
            self.sender_cpus,
            self.sender_cpu_ns
                .map_or_else(|| "unknown".to_string(), |used| used.to_string()),
            self.receiver_cpus
        ));
        if let Some(close) = self.close {
            out.push_str(&format!(
                "  close with {} messages queued: applied after {} ns, effective after {} ns, {} copies after it\n",
                close.queued, close.applied, close.effective, close.late
            ));
        }
        if let Some(busy) = &self.others {
            out.push_str(&format!("  {busy}\n"));
        }
        let rejected = self.rejected();
        for why in &rejected {
            out.push_str(&format!("  rejected: {why}\n"));
        }
        out.push_str(if rejected.is_empty() {
            "  the run counts\n"
        } else {
            "  THE RUN DOES NOT COUNT\n"
        });
        out.push_str(&format!("  {LIMITS}\n"));
        out
    }

    /// The record of this run in the round `round` of a comparison, one JSON line that
    /// [`crate::report::field`] reads. A figure
    /// without a sample is left out. The names are those of `compare::names`, where
    /// the comparison looks for each.
    #[must_use]
    pub fn line(&self, labels: &Labels, round: u64) -> String {
        let config = &self.config;
        let number =
            |known: Option<u64>| known.map_or_else(|| "null".to_string(), |all| all.to_string());
        let mut fields = vec![
            format!("\"kind\":\"{}\"", config.kind.name()),
            format!("\"run\":\"{}\"", self.run),
            format!("\"round\":{round}"),
            format!("\"commit\":\"{COMMIT}\""),
            format!("\"destinations\":{}", config.destinations),
            format!("\"message\":{}", config.message),
            format!("\"messages\":{}", config.messages),
            format!("\"warmup\":{}", config.warmup),
            format!("\"rate\":\"{}\"", config.rate_label()),
            format!("\"term\":{}", config.term_length),
            format!("\"receiver_threads\":{}", config.receiver_threads),
            format!("\"sender_cpus\":\"{}\"", self.sender_cpus),
            format!("\"receiver_cpus\":\"{}\"", self.receiver_cpus),
            format!(
                "\"others_on\":\"{}\"",
                self.others.as_ref().map_or("unknown", |busy| &busy.on)
            ),
            format!("\"host\":\"{}\"", labels.host),
            format!("\"cpu\":\"{}\"", labels.cpu),
            format!("\"os\":\"{}\"", labels.os),
            format!("\"arch\":\"{}\"", labels.arch),
            format!("\"profile\":\"{}\"", labels.profile),
            format!("\"build\":\"{}\"", crate::wire::stage::BUILD),
            format!("\"environment\":\"{}\"", labels.qualification),
            format!("\"counts\":{}", self.counts()),
            "\"decides_a_target\":false".to_string(),
            format!("\"copies\":{}", self.copies),
            format!("\"measured_ns\":{}", self.measured_ns),
            format!("\"datagrams_per_second\":{:.0}", self.datagrams_per_second),
            format!("\"cycles_worked\":{}", self.duty.worked),
            format!("\"cycles_worked_ns\":{}", self.duty.worked_ns),
            format!("\"cycles_idle\":{}", self.duty.idle),
            format!("\"cycles_idle_ns\":{}", self.duty.idle_ns),
            format!("\"sender_cpu_ns\":{}", number(self.sender_cpu_ns)),
        ];
        for (name, unit, quantiles) in [
            ("copy", "ps", self.copy),
            ("backend", "ps", self.backend),
            ("spread", "ns", self.spread),
            ("last", "ns", self.last),
        ] {
            fields.extend(quantiles.iter().flat_map(|all| all.fields(name, unit)));
        }
        if let Some(sender) = self.sender {
            fields.push(format!("\"sender_ps_per_copy\":{sender}"));
        }
        if let Some(whole) = self.sender_whole {
            fields.push(format!("\"sender_whole_ps_per_copy\":{whole}"));
        }
        if let Some(close) = self.close {
            fields.push(format!("\"close_queued\":{}", close.queued));
            fields.push(format!("\"close_applied_ns\":{}", close.applied));
            fields.push(format!("\"close_effective_ns\":{}", close.effective));
            fields.push(format!("\"close_late_copies\":{}", close.late));
        }
        if let Some(busy) = &self.others {
            for (name, percent) in [
                ("counted", busy.counted),
                ("host", busy.host),
                ("system", busy.system),
                ("interrupts", busy.interrupts),
            ] {
                fields.push(format!("\"others_{name}_percent\":{percent:.1}"));
            }
            let [hard, soft] = busy.taken.map(number);
            fields.push(format!("\"steal_ticks\":{}", busy.steal_ticks));
            fields.push(format!("\"interrupts\":{hard}"));
            fields.push(format!("\"soft_interrupts\":{soft}"));
        }
        let rejected: Vec<String> = self
            .rejected()
            .iter()
            .map(|why| crate::env::clean(why))
            .collect();
        fields.push(format!("\"rejected\":\"{}\"", rejected.join(" / ")));
        format!("{{{}}}", fields.join(","))
    }
}

/// How a run is held, and what goes wrong in it for a test.
#[derive(Debug, Clone, Copy)]
struct Trial {
    /// The longest wait without a copy or a delivery.
    stall: Duration,
    /// The message that the first destination loses for good.
    lose: Option<u64>,
    /// The receiver thread that does not start.
    no_start: Option<usize>,
}

impl Default for Trial {
    fn default() -> Self {
        Self {
            stall: STALL_LIMIT,
            lose: None,
            no_start: None,
        }
    }
}

/// An identity that no other run has, on this host or another one of its time.
fn identity() -> String {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    format!("{now:x}-{:x}-{count:x}", std::process::id())
}

/// An empty vector with room for `count`, or an error where there is none.
fn room<T>(count: usize) -> Result<Vec<T>, BenchError> {
    let mut all = Vec::new();
    all.try_reserve_exact(count)
        .map_err(|cause| error("no memory for the samples", cause))?;
    Ok(all)
}

/// The counter `label` of the stream registered as `stream`.
fn counted(reader: &CountersReader, label: &str, stream: u64) -> Option<u64> {
    (0..reader.capacity()).find_map(|cell| match reader.read(cell) {
        CellRead::Allocated {
            metadata,
            value,
            release_pending: false,
        } if metadata.keys.stream == stream && metadata.label() == label.as_bytes() => Some(value),
        _ => None,
    })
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
    /// See [`Probe`].
    asked: Arc<AtomicU64>,
    epoch: Instant,
}

impl Sender {
    fn new(config: &Config, addresses: &[SocketAddr], epoch: Instant) -> Result<Self, BenchError> {
        let frame = config.message.saturating_add(HEADER);
        let total = config.total().unwrap_or(usize::MAX);
        let log = Arc::new(Mutex::new(Log::new(addresses, frame, total)?));
        let asked = Arc::new(AtomicU64::new(0));
        let backend = Probe::new(
            DefaultBackend::default(),
            Arc::clone(&log),
            Arc::clone(&asked),
            epoch,
        );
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
            asked,
            epoch,
        })
    }

    /// One duty cycle; gives the work that the driver reports.
    fn work(&mut self) -> Result<u32, BenchError> {
        self.driver
            .do_work()
            .map_err(|cause| error("sender duty", cause))
    }

    /// Works until every destination has joined.
    fn joined(&mut self, group: &mut Group) -> Result<(), BenchError> {
        let begin = Instant::now();
        loop {
            let _ = self.work()?;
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
            let _ = self.work()?;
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

/// The samples taken in the measured interval.
struct Samples {
    /// For each duty cycle that sent, the time for each copy, that in the backend,
    /// and the copies.
    cycles: Vec<(u64, u64, u64)>,
    duty: Duty,
    /// When each message was due or offered, those of the warm-up too.
    due: Vec<u64>,
}

impl Samples {
    /// Adds a cycle of `took` ns, `inside` of them in the backend.
    fn cycle(&mut self, took: u64, inside: u64, copies: u64, worked: bool) {
        let duty = &mut self.duty;
        let (cycles, time) = if worked || copies > 0 {
            (&mut duty.worked, &mut duty.worked_ns)
        } else {
            (&mut duty.idle, &mut duty.idle_ns)
        };
        *cycles = cycles.saturating_add(1);
        *time = time.saturating_add(took);
        let each = |ns: u64| ns.saturating_mul(1000).checked_div(copies);
        if let (Some(took), Some(inside)) = (each(took), each(inside)) {
            self.cycles.push((took, inside, copies));
        }
    }
}

/// Everything that sends.
struct Run<'a> {
    config: &'a Config,
    trial: Trial,
    sender: Sender,
    lane: ClientPublication<HeapTerms>,
    payload: Vec<u8>,
    group: Group,
    samples: Samples,
}

impl Run<'_> {
    /// Sends `messages` and works until every destination has passed the last one,
    /// with a sample for each cycle if `measure`. `false` if they stalled.
    fn phase(&mut self, messages: Range<usize>, measure: bool) -> Result<bool, BenchError> {
        let end = messages
            .end
            .checked_mul(self.config.destinations)
            .and_then(|end| u64::try_from(end).ok())
            .ok_or_else(|| BenchError("too many messages".to_string()))?;
        let start = Instant::now();
        let offset = nanos(self.sender.epoch);
        let mut progress = (start, 0u64, 0u64);
        while self.group.reached() < end {
            while self.samples.due.len() < messages.end {
                let next = self.samples.due.len();
                let due = match self.config.rate {
                    Some(rate) => {
                        let index = u64::try_from(next.saturating_sub(messages.start));
                        let due = scheduled_instant(start, index.unwrap_or(u64::MAX), rate)?;
                        if Instant::now() < due {
                            break;
                        }
                        let after = due.saturating_duration_since(start).as_nanos();
                        offset.saturating_add(u64::try_from(after).unwrap_or(u64::MAX))
                    }
                    None => nanos(self.sender.epoch),
                };
                let index = u64::try_from(next).unwrap_or(u64::MAX);
                if !offer(&mut self.lane, &mut self.payload, index)? {
                    break;
                }
                self.samples.due.push(due);
            }
            let (copies, inside) = locked(&self.sender.log).totals();
            let asked = self.sender.asked.load(Ordering::Relaxed);
            let begin = nanos(self.sender.epoch);
            let work = self.sender.work()?;
            let took = nanos(self.sender.epoch).saturating_sub(begin);
            let (now, inside_now) = locked(&self.sender.log).totals();
            if measure {
                self.samples.cycle(
                    took,
                    inside_now.saturating_sub(inside),
                    now.saturating_sub(copies),
                    work > 0 || self.sender.asked.load(Ordering::Relaxed) != asked,
                );
            }
            drain(&mut self.lane)?;
            let seen = self.group.reached();
            if (progress.1, progress.2) != (now, seen) {
                progress = (Instant::now(), now, seen);
            } else if progress.0.elapsed() > self.trial.stall {
                return Ok(false);
            } else {
                self.group.running()?;
            }
        }
        Ok(true)
    }
}

/// Runs `config`.
///
/// # Errors
///
/// What stopped the run before it could measure, or a driver that failed. A run in
/// which a message was lost is no error: its [`Outcome::faults`] say so.
pub fn run(config: &Config) -> Result<Outcome, BenchError> {
    run_trial(config, Trial::default())
}

/// On a thread of its own, which takes its pinning with it when it ends.
fn run_trial(config: &Config, trial: Trial) -> Result<Outcome, BenchError> {
    config.check()?;
    thread::scope(|scope| {
        thread::Builder::new()
            .name("fanout-tx".to_string())
            .spawn_scoped(scope, || run_here(config, trial))
            .map_err(|cause| error("sender thread", cause))?
            .join()
            .map_err(|_| BenchError("the sender thread panicked".to_string()))?
    })
}

fn run_here(config: &Config, trial: Trial) -> Result<Outcome, BenchError> {
    let total = config
        .total()
        .ok_or_else(|| BenchError("too many messages".to_string()))?;
    let warm = usize::try_from(config.warmup).unwrap_or(usize::MAX);
    let samples = Samples {
        cycles: room(total.saturating_sub(warm))?,
        duty: Duty::default(),
        due: room(total)?,
    };
    let epoch = Instant::now();
    // Before the sender is pinned: a thread starts where its parent may run.
    let mut group = Group::start(config, total, epoch, trial)?;
    let addresses = group.addresses()?;
    if let Some(cpu) = config.sender_cpu {
        place::pin(cpu)?;
    }
    let mut sender = Sender::new(config, &addresses, epoch)?;
    sender.joined(&mut group)?;
    let lane = sender.lane()?;
    let mut run = Run {
        config,
        trial,
        sender,
        lane,
        payload: vec![0x5a; config.message],
        group,
        samples,
    };

    let warmed = run.phase(0..warm, false)?;
    let watch = quiet::Watch::start(config);
    let used = place::used();
    let begin = nanos(epoch);
    let whole = warmed && run.phase(warm..total, true)?;
    let measured_ns = nanos(epoch).saturating_sub(begin);
    let sender_cpu_ns = place::used()
        .zip(used)
        .map(|(now, before)| now.saturating_sub(before));
    let others = watch.and_then(quiet::Watch::stop);

    let Run {
        mut sender,
        mut lane,
        mut payload,
        mut group,
        samples,
        ..
    } = run;
    let mut faults = Vec::new();
    if !whole {
        faults.push(format!(
            "stalled for {} ms without a copy or a delivery",
            trial.stall.as_millis()
        ));
    }
    let (copies, spread, end) = {
        let log = locked(&sender.log);
        faults.extend(log.faults(total));
        let (spread, _, end) = log.spread(warm, total);
        (log.copies(), spread, end)
    };
    let close = if whole {
        sender.close(&mut lane, &mut payload)?
    } else {
        None
    };
    if close.is_some_and(|close| close.late > 0) {
        faults.push("a copy left after the close".to_string());
    }
    let (arrivals, receiver_cpus) = group.stop()?;
    faults.extend(receivers::faults(&arrivals, total));

    let last = (warm..total).filter_map(|index| {
        let arrived = arrivals
            .iter()
            .map(|one| one.at.get(index).copied().flatten())
            .collect::<Option<Vec<u64>>>()?;
        let due = samples.due.get(index)?;
        Some(arrived.into_iter().max()?.saturating_sub(*due))
    });
    let measured = samples
        .cycles
        .iter()
        .fold(0u64, |sum, (_, _, copies)| sum.saturating_add(*copies));
    let duty = samples.duty;
    let each = |ns: u64| ns.saturating_mul(1000).checked_div(measured);
    let of = |pick: fn(&(u64, u64, u64)) -> (u64, u64)| {
        Quantiles::weighted(samples.cycles.iter().map(pick).collect())
    };
    Ok(Outcome {
        run: identity(),
        config: config.clone(),
        copies,
        measured_ns,
        copy: of(|(took, _, copies)| (*took, *copies)),
        backend: of(|(_, inside, copies)| (*inside, *copies)),
        sender: each(duty.worked_ns),
        sender_whole: each(duty.worked_ns.saturating_add(duty.idle_ns)),
        duty,
        sender_cpu_ns,
        sender_cpus: place::allowed().unwrap_or_else(|| "unknown".to_string()),
        receiver_cpus,
        spread: Quantiles::of(spread),
        last: Quantiles::of(last),
        datagrams_per_second: per_second(measured, end.saturating_sub(begin)),
        close,
        faults,
        others,
    })
}

/// `copies` in `ns`, for a second.
fn per_second(copies: u64, ns: u64) -> f64 {
    if ns == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss, reason = "a rate for a reader")]
    let rate = copies as f64 * 1e9 / ns as f64;
    rate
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
            // Fits a `usize`, and no memory.
            Config {
                messages: u64::MAX,
                warmup: 0,
                ..Config::new(Kind::Fanout, 1)
            },
            Config {
                messages: 1 << 27,
                ..Config::new(Kind::Fanout, 64)
            },
            Config {
                receiver_cpus: vec![1],
                ..Config::new(Kind::Fanout, 2)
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

    /// A loss, a short interval, or a host that was busy or does not say, takes a run
    /// out of a comparison, and its report and its record say so.
    #[test]
    fn a_run_that_cannot_be_trusted_does_not_count() {
        let some = Quantiles::of([1]);
        let quiet = |counted| {
            Some(quiet::Busy {
                on: quiet::HOST.to_string(),
                counted,
                host: counted,
                system: 0.0,
                interrupts: 50.0,
                steal_ticks: 0,
                taken: [Some(5), None],
            })
        };
        let good = Outcome {
            run: identity(),
            config: Config {
                messages: 20,
                warmup: 2,
                ..Config::new(Kind::Fanout, 1)
            },
            copies: 22,
            measured_ns: 2_000_000_000,
            copy: some,
            backend: some,
            sender: Some(2_000_000),
            sender_whole: Some(3_000_000),
            duty: Duty {
                worked: 1,
                worked_ns: 40_000,
                idle: 1,
                idle_ns: 20_000,
            },
            sender_cpu_ns: None,
            sender_cpus: "0-3,8".to_string(),
            receiver_cpus: "0-3,8".to_string(),
            spread: some,
            last: some,
            datagrams_per_second: 1.0,
            close: None,
            faults: Vec::new(),
            others: quiet(quiet::LIMIT_PERCENT),
        };
        let labels = Labels {
            host: "h".to_string(),
            cpu: "c".to_string(),
            ..Labels::detect()
        };
        let told = |outcome: &Outcome| {
            let line = outcome.line(&labels, 1);
            let field = |name| crate::report::field(&line, name);
            let counts = field("counts") == Some("true");
            assert_eq!(counts, outcome.counts(), "{line}");
            assert_eq!(counts, field("rejected") == Some(""), "{line}");
            assert_eq!(field("receiver_cpus"), Some("0-3,8"), "{line}");
            assert_eq!(!counts, outcome.text(&labels).contains("DOES NOT COUNT"));
            // The comparison reads what is written here. This binary is a build for
            // tests, and its sources may have changed.
            let line = line
                .replace(COMMIT, &"a".repeat(40))
                .replace(crate::wire::stage::BUILD, compare::TIMING);
            let read = compare::read("x", &line)
                .map(|_| ())
                .map_err(|cause| cause.0);
            assert_eq!(read, Ok(()), "{line}");
            if counts {
                // Those names and no other: the two do not drift apart.
                let mut written: Vec<String> = crate::analyze::parse_object(&line)
                    .unwrap()
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect();
                let guarded = outcome.config.kind == Kind::Guarded;
                let mut asked: Vec<&str> = compare::names(true, guarded).collect();
                written.sort_unstable();
                asked.sort_unstable();
                assert_eq!(written, asked);
            }
            counts
        };
        assert!(told(&good));
        assert!(told(&Outcome {
            config: Config {
                kind: Kind::Guarded,
                ..good.config.clone()
            },
            close: Some(Close {
                queued: 1,
                applied: 1,
                effective: 1,
                late: 0,
            }),
            ..good.clone()
        }));
        for bad in [
            Outcome {
                faults: vec!["1 repairs".to_string()],
                ..good.clone()
            },
            Outcome {
                measured_ns: 1_999_999_999,
                ..good.clone()
            },
            Outcome {
                others: None,
                ..good.clone()
            },
            Outcome {
                others: quiet(quiet::LIMIT_PERCENT + 0.1),
                ..good.clone()
            },
            Outcome {
                others: quiet(0.0).map(|busy| quiet::Busy {
                    steal_ticks: 1,
                    ..busy
                }),
                ..good
            },
        ] {
            assert!(!told(&bad), "{bad:?}");
        }
    }

    /// The case of the review: 128 of 131 copies took 200 ns, in the fewer cycles.
    #[test]
    fn a_cycle_weighs_as_many_as_it_sent() {
        let all = Quantiles::weighted(vec![(100, 1), (200, 64), (100, 1), (200, 64), (100, 1)]);
        assert_eq!(all.unwrap().p50, 200);
        assert_eq!(Quantiles::weighted(vec![(5, 0)]), None);
    }

    /// Work in a cycle that sends nothing is sender time, and idle polling is not.
    #[test]
    fn work_without_a_copy_is_sender_time() {
        let mut samples = Samples {
            cycles: Vec::new(),
            duty: Duty::default(),
            due: Vec::new(),
        };
        samples.cycle(100, 40, 2, true);
        samples.cycle(300, 0, 0, true);
        samples.cycle(5_000, 0, 0, false);
        assert_eq!(samples.cycles, [(50_000, 20_000, 2)]);
        let expected = Duty {
            worked: 2,
            worked_ns: 400,
            idle: 1,
            idle_ns: 5_000,
        };
        assert_eq!(samples.duty, expected);
    }

    #[test]
    fn a_rate_is_the_copies_of_its_interval() {
        assert!((per_second(2, 2_000_000) - 1000.0).abs() < 1e-9);
        assert!((per_second(1, 1_000_000) - 1000.0).abs() < 1e-9);
        assert!(per_second(1, 0).abs() < 1e-9);
    }

    #[test]
    fn no_two_runs_have_one_identity() {
        assert_ne!(identity(), identity());
    }

    #[test]
    fn a_size_without_memory_is_an_error() {
        assert!(room::<u64>(usize::MAX).is_err());
    }

    fn short(destinations: usize) -> Config {
        Config {
            messages: 200,
            warmup: 20,
            rate: None,
            ..Config::new(Kind::Fanout, destinations)
        }
    }

    /// A message that never arrives, in the middle or as the last one, which holds
    /// the run up: a record that says so, and no error.
    #[test]
    fn a_lost_message_leaves_a_rejected_record() {
        let labels = Labels::detect();
        for (lose, stalls) in [(100, false), (219, true), (5, false), (19, true)] {
            let trial = Trial {
                // Only a run that is to stall waits for this.
                stall: if stalls {
                    Duration::from_secs(2)
                } else {
                    STALL_LIMIT
                },
                lose: Some(lose),
                ..Trial::default()
            };
            let outcome = run_trial(&short(2), trial).unwrap();
            let faults = outcome.faults.join("\n");
            // A warm-up that stalls sends no more than itself.
            let got = if lose == 19 { 19 } else { 219 };
            let expected = format!("destination 0 got {got} of 220 messages");
            assert!(faults.contains(&expected), "{lose}: {faults}");
            assert_eq!(faults.contains("stalled"), stalls, "{lose}: {faults}");
            let line = outcome.line(&labels, 1);
            assert_eq!(crate::report::field(&line, "counts"), Some("false"));
            assert!(line.contains(&expected), "{line}");
        }
    }

    /// The other receivers run on, and the cause is told all the same.
    #[test]
    fn a_receiver_that_does_not_start_stops_the_run() {
        let trial = Trial {
            no_start: Some(1),
            ..Trial::default()
        };
        let cause = run_trial(&short(4), trial).unwrap_err();
        assert_eq!(cause.0, "a receiver that does not start");
    }

    #[test]
    fn quantiles_are_by_nearest_rank() {
        assert_eq!(Quantiles::of([]), None);
        let all = Quantiles::of((1..=1000).rev()).unwrap();
        assert_eq!((all.p50, all.p99, all.p999, all.max), (500, 990, 999, 1000));
    }
}
