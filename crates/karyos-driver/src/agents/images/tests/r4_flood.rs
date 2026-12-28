// SPDX-License-Identifier: Apache-2.0

//! H10 R4 evidence for the `encrypted` class (wire-threat-model-manifest.md
//! sections 6.1 and 7; ADR-0114): the test-level equivalent of the R4
//! load, since the bench harness has no `encrypted` profile. A real
//! encrypted publication and subscription over loopback carry valid W1
//! traffic (`L` = 32, one message per append) at R2's two rates (100 000
//! and 1 000 000 messages/s) for a fixed time in wall-clock time, while
//! datagrams forged under a wrong key (the genuine context, an invalid
//! tag) are sent at 10% or 100% of the valid rate from up to
//! [`r4_forgers`] other threads, each over a real UDP socket that shares the publisher's address and port
//! (a duplicate of its descriptor: the source a spoofing attacker
//! names), to the receiver's bound endpoint. They reach the receiver
//! through its polled transport, as an attacker's datagrams would. Each
//! run states the allocations of each agent's duties, what the receiver's
//! complete intake costs (its duty cycle: the socket read, the forged
//! datagrams verified and refused, the valid ones delivered) by the number
//! of datagrams in it and without its waits ([`Costs`], karyos#1637), what
//! was delivered and in which order, the forged datagrams sent, received and dropped by UDP, the rejection counters
//! and the state the flood left. A run that does not sustain its load is
//! refused: at least [`MIN_LOAD_PERCENT`] of the scheduled valid and
//! forged datagrams sent, at most [`MAX_DROP_PERCENT`] of the forged
//! ones lost before the receiver read them, a schedule lag within
//! [`MAX_LAG_NS`] and [`MIN_SAMPLES_PER_SECOND`] intake samples per
//! second. Ignored:
//! run explicitly in release (`cargo test --release -p karyos-driver
//! --lib r4_ -- --ignored --nocapture`); each run prints its report, and
//! writes it to `r4-<rate>-<p>.txt` in the directory `KARYOS_R4_OUT` names, when
//! set.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use karyos_io::sockets::ops::{RouteAddr, SendResult, SocketOps};

use karyos_protocol::protection::aes_gcm_siv::{Domain, EncRejection};
use karyos_sys::alloc_count::count_allocations;
use karyos_sys::log_buffer::{AppendOptions, AppendOutcome, PollOutcome, Role};

use super::*;
use crate::agents::test_backend::Os;
use crate::wire_enc::waited::{self, Waited};
use crate::wire_enc::{
    ChannelKeys, DEFAULT_ENC_VERIFY_SLOTS, EncSealer, EncVerifyConfig, MAX_SEALED,
};

/// Verifier threads by default, of the receiver's pool (ADR-0126) and of
/// its receive shards (ADR-0127); `KARYOS_R4_VERIFIERS` overrides it, 0
/// running every pool open on the receiver's own thread (the shards then
/// run one verifier).
const VERIFIERS: u16 = 4;

/// Receive shards of the encrypted endpoint by default (ADR-0127);
/// `KARYOS_R4_SHARDS` overrides it, 0 receiving on the receiver's own
/// thread.
const SHARDS: u16 = 2;

/// The receiver's verifier pool of a run: [`VERIFIERS`] threads and
/// [`DEFAULT_ENC_VERIFY_SLOTS`] slots, or `KARYOS_R4_VERIFIERS` and
/// `KARYOS_R4_SLOTS`.
fn r4_pool() -> EncVerifyConfig {
    let read = |name: &str, default: u16| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    EncVerifyConfig {
        verifiers: read("KARYOS_R4_VERIFIERS", VERIFIERS),
        slots: read("KARYOS_R4_SLOTS", DEFAULT_ENC_VERIFY_SLOTS),
    }
}

/// The receiver's receive shards per encrypted endpoint (ADR-0127):
/// `KARYOS_R4_SHARDS`, or [`SHARDS`], 0 receiving on the receiver's own
/// thread; with shards, their verifiers are the pool's count (at least
/// one), each lane of `KARYOS_R4_SLOTS` slots.
fn r4_shards() -> crate::wire_enc::EncShardConfig {
    crate::wire_enc::EncShardConfig {
        shards: std::env::var("KARYOS_R4_SHARDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(SHARDS),
        ..crate::wire_enc::EncShardConfig::default()
    }
}

/// R2's lower valid rate (manifest 6.1), messages/s.
const RATE_LOW: u64 = 100_000;
/// R2's higher valid rate (manifest 6.1), messages/s.
const RATE_HIGH: u64 = 1_000_000;
/// Seconds each run lasts.
const SECONDS: u64 = 10;
/// Distinct forged datagrams, sent in a cycle.
const POOL: u64 = 4_096;
/// Bytes added to the forged plaintext: the forged datagrams take a
/// length the valid ones do not, so the receiver's intake counts them
/// as it reads them.
const FORGED_PAD: usize = 3;
/// Forged datagrams per send call at most.
const SEND_BATCH: usize = 32;
/// Threads sending the flood by default, each on its own duplicate of the
/// publisher's socket and its share of the schedule: one loopback sender
/// alone tops out near 450 000 datagrams/s on xaskar.
const FORGERS: u64 = 4;

/// Threads sending the flood: `KARYOS_R4_FORGERS` exactly when set (at
/// least 1); otherwise one per [`PER_FORGER`] of the forged rate, at most
/// [`FORGERS`].
fn r4_forgers(forged_rate: u64) -> u64 {
    std::env::var("KARYOS_R4_FORGERS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map_or_else(
            || forged_rate.div_ceil(PER_FORGER).clamp(1, FORGERS),
            |forgers| forgers.max(1),
        )
}
/// Forged datagrams per second one sending thread is given by default.
const PER_FORGER: u64 = 300_000;
/// The share of the forged datagrams sent that UDP may lose before the
/// receiver reads them, or the run is refused as underloaded.
const MAX_DROP_PERCENT: u64 = 5;
/// Receiver duties timed at most.
const MAX_SAMPLES: usize = 1 << 24;
/// The share of the scheduled valid and forged datagrams a run must
/// send, or it is refused as underloaded.
const MIN_LOAD_PERCENT: u64 = 95;
/// The longest the valid load may fall behind its schedule: 10 ms, 1 000
/// messages at [`RATE_LOW`], 10 000 at [`RATE_HIGH`].
const MAX_LAG_NS: u64 = 10_000_000;
/// Intake intervals a run must time per second, at least (one per 1 ms on
/// average).
const MIN_SAMPLES_PER_SECOND: u64 = 1_000;

/// Nanoseconds the valid side's thread spent per phase: appends,
/// conductors, the sender duty, the control plane and subscriber.
#[derive(Debug, Default)]
struct Phases([u64; 4]);

impl Phases {
    /// Adds the time since `from` to phase `at`; returns now.
    fn lap(&mut self, at: usize, from: Instant) -> Instant {
        let now = Instant::now();
        self.0[at] += u64::try_from(now.duration_since(from).as_nanos()).unwrap();
        now
    }
}

/// One poll: the datagrams it read or, over receive shards, decided, and its
/// nanoseconds on the receiver's thread without the waits.
#[derive(Debug, Clone, Copy)]
struct Poll {
    datagrams: u32,
    cost_ns: u32,
}

/// What the polls cost by the datagrams in them (karyos#1637). The duration of
/// a poll says little: it depends on whether two datagrams meet in one poll,
/// and a poll over receive shards waits for the next datagram.
struct Costs {
    polls: Vec<Poll>,
    /// The datagrams the receiver had counted before the next poll.
    counted: u64,
    /// All polls: their duration, and the waits in it.
    total_ns: u64,
    waited: Waited,
}

impl Costs {
    /// Room for [`MAX_SAMPLES`]; the receiver counted `counted` datagrams so
    /// far.
    fn new(counted: u64) -> Self {
        Self {
            polls: Vec::with_capacity(MAX_SAMPLES),
            counted,
            total_ns: 0,
            waited: Waited::default(),
        }
    }

    /// Adds a poll of `interval` nanoseconds with the waits `waited`, after
    /// which the receiver had counted `counted` datagrams.
    fn add(&mut self, interval: u64, waited: Waited, counted: u64) {
        let datagrams = counted - self.counted;
        self.counted = counted;
        self.total_ns += interval;
        self.waited.quiet_ns += waited.quiet_ns;
        self.waited.jobs_ns += waited.jobs_ns;
        if self.polls.len() < MAX_SAMPLES {
            let cost = interval.saturating_sub(waited.quiet_ns + waited.jobs_ns);
            self.polls.push(Poll {
                datagrams: u32::try_from(datagrams).unwrap_or(u32::MAX),
                cost_ns: u32::try_from(cost).unwrap_or(u32::MAX),
            });
        }
    }

    /// Writes the median for each number of datagrams, what one more costs,
    /// what was left out, and how the polls divide.
    fn report(mut self, report: &mut String) {
        self.polls
            .sort_unstable_by_key(|poll| (poll.datagrams, poll.cost_ns));
        let _ = writeln!(
            report,
            "poll cost: nanoseconds of the receiver's thread for one whole duty cycle, by the \
             datagrams the poll read or, over receive shards, decided; without the waits below, \
             and without the work of shard and verifier threads; not comparable with the older \
             figures of the receiver intake, which are the time of a whole poll with its waits"
        );
        // The polls that had a datagram.
        let read = self.polls.partition_point(|poll| poll.datagrams == 0);
        let working = self.polls.len() - read;
        let mut medians = [None; 3];
        for polls in self.polls.chunk_by(|a, b| a.datagrams == b.datagrams) {
            let Poll { datagrams, .. } = polls[0];
            let among = if datagrams == 0 { polls.len() } else { working };
            if let Some(median) = medians.get_mut(datagrams as usize)
                && enough(polls.len(), among)
            {
                *median = Some(polls[(polls.len() - 1) / 2].cost_ns);
            }
            if datagrams <= SHOWN {
                let _ = writeln!(
                    report,
                    "poll cost, datagrams={datagrams}: {}",
                    distribution(polls, among)
                );
            }
        }
        // The polls after a stall are here, so the far tail is too.
        let more = self.polls.partition_point(|poll| poll.datagrams <= SHOWN);
        let more = &mut self.polls[more..];
        more.sort_unstable_by_key(|poll| poll.cost_ns);
        let _ = writeln!(
            report,
            "poll cost, datagrams>{SHOWN}, of any such number: {}",
            distribution(more, working)
        );
        let read = &self.polls[read..];
        let ones = read.partition_point(|poll| poll.datagrams == 1);
        let twos = read.partition_point(|poll| poll.datagrams <= 2) - ones;
        let _ = if let [_, Some(one), Some(two)] = medians {
            writeln!(
                report,
                "poll cost, one more datagram: {}ns (median of two less median of one)",
                i64::from(two) - i64::from(one)
            )
        } else {
            writeln!(
                report,
                "poll cost, one more datagram: n/a (one datagram in {} of the polls that had \
                 any, two in {}; {MIN_MEDIAN_PERCENT}% needed of each)",
                share(ones, working),
                share(twos, working)
            )
        };
        let percent = |part: u64, whole: u64| part * 100 / whole.max(1);
        let Waited { quiet_ns, jobs_ns } = self.waited;
        let _ = writeln!(
            report,
            "waits left out of the poll cost: for the shards (enc_quiet) {} ms, {}% of all poll \
             time; for jobs of verifiers (enc_settle and others) {} ms, {}%",
            quiet_ns / 1_000_000,
            percent(quiet_ns, self.total_ns),
            jobs_ns / 1_000_000,
            percent(jobs_ns, self.total_ns),
        );
        let _ = writeln!(
            report,
            "level of this run: {} datagrams in the median poll that had any (one in {} of \
             these polls, two in {}, more in {}): it depends on how the two loads meet and \
             says nothing about the cost of a build",
            read.get(read.len() / 2).map_or(0, |poll| poll.datagrams),
            share(ones, working),
            share(twos, working),
            share(working - ones - twos, working),
        );
        let _ = writeln!(
            report,
            "comparing builds: a median of the direct set-up (KARYOS_R4_SHARDS=0, \
             KARYOS_R4_VERIFIERS=0) hardly differs between runs of one build; over receive \
             shards it does, so compare builds there only by the range over many runs of each, \
             never by single runs"
        );
    }
}

/// The share of the polls with datagrams that a number of datagrams needs for a
/// median: fewer are chosen by how the two loads happened to meet, so their
/// median differs from run to run.
const MIN_MEDIAN_PERCENT: usize = 10;

/// Whether `part` of `whole` polls are enough for a median.
fn enough(part: usize, whole: usize) -> bool {
    part * 100 >= whole * MIN_MEDIAN_PERCENT
}

/// `part` of `whole` in per cent, with one decimal, cut.
fn share(part: usize, whole: usize) -> String {
    let permille = part * 1_000 / whole.max(1);
    format!("{}.{}%", permille / 10, permille % 10)
}

/// The number of `polls`, sorted by their cost, and the percentiles of it. A
/// percentile with not even one poll beyond it is not given, nor is a median
/// of too few of the polls they are `among`.
fn distribution(polls: &[Poll], among: usize) -> String {
    let mut line = format!("n={}", polls.len());
    for (label, part, of) in [
        ("p50", 1, 2),
        ("p90", 9, 10),
        ("p99", 99, 100),
        ("p99.9", 999, 1_000),
        ("p99.99", 9_999, 10_000),
    ] {
        let _ = if of == 2 && !enough(polls.len(), among) {
            write!(
                line,
                " {label}=n/a ({} of the polls)",
                share(polls.len(), among)
            )
        } else if polls.len() < of {
            write!(line, " {label}=n/a")
        } else {
            let at = (polls.len() - 1) * part / of;
            write!(line, " {label}={}ns", polls[at].cost_ns)
        };
    }
    let _ = match polls.last() {
        Some(last) => write!(line, " max={}ns", last.cost_ns),
        None => write!(line, " max=n/a"),
    };
    line
}

/// The largest number of datagrams whose polls the report shows apart.
const SHOWN: u32 = 4;

/// What a run carried: valid messages appended, forged datagrams sent and
/// received, the largest schedule lag of the valid load (the flood's
/// is reported: its shortfall is the forged load rule) and the intake
/// samples timed.
#[derive(Debug, Clone, Copy)]
struct Load {
    appended: u64,
    forged_sent: u64,
    forged_received: u64,
    late_ns: u64,
    samples: usize,
}

/// Whether a run at `rate` valid messages/s and `invalid_percent` sustained
/// its load: at least [`MIN_LOAD_PERCENT`] of the scheduled valid and
/// forged datagrams, at most [`MAX_DROP_PERCENT`] of the forged ones sent
/// lost by UDP, a schedule lag within [`MAX_LAG_NS`] and enough intake
/// samples.
fn sustained(rate: u64, invalid_percent: u64, load: Load) -> Result<(), String> {
    let Load {
        appended,
        forged_sent,
        forged_received,
        late_ns,
        samples,
    } = load;
    let valid_target = rate * SECONDS;
    let forged_target = valid_target * invalid_percent / 100;
    if appended * 100 < valid_target * MIN_LOAD_PERCENT {
        return Err(format!("underloaded: {appended} valid of {valid_target}"));
    }
    if forged_sent * 100 < forged_target * MIN_LOAD_PERCENT {
        return Err(format!(
            "underloaded: {forged_sent} forged sent of {forged_target}"
        ));
    }
    if forged_received > forged_sent {
        return Err(format!(
            "{forged_received} forged received of {forged_sent} sent"
        ));
    }
    let drops = forged_sent - forged_received;
    if drops * 100 > forged_sent * MAX_DROP_PERCENT {
        return Err(format!(
            "underloaded: {drops} of {forged_sent} forged dropped by UDP"
        ));
    }
    if late_ns > MAX_LAG_NS {
        return Err(format!("schedule lag {late_ns}ns over {MAX_LAG_NS}ns"));
    }
    if u64::try_from(samples).unwrap_or(u64::MAX) < MIN_SAMPLES_PER_SECOND * SECONDS {
        return Err(format!("{samples} intake samples"));
    }
    Ok(())
}

/// One R4 run at `rate` valid messages/s and `invalid_percent` of it
/// forged; returns the report and asserts the H10 properties.
#[allow(clippy::too_many_lines, reason = "one measured run, read top down")]
fn r4(rate: u64, invalid_percent: u64) -> String {
    let verify = r4_pool();
    let shards = r4_shards();
    let (mut rig, b) = crate::agents::roles::receive_enc::with_enc_shards(shards, verify, || {
        crate::agents::roles::receive_enc::with_enc_verifiers(verify, true, encrypted_rig)
    });
    assert_eq!(
        rig.agents.receiver.role.enc_verifiers(),
        (verify.verifiers > 0).then_some(usize::from(verify.verifiers)),
        "the pool runs"
    );
    crate::wire_enc::record_seals();
    let slot = established(&mut rig);
    let (mut image_conductor, mut subscriber) = image_subscriber(&rig, slot, 0, Role::Optional);
    let first: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 32]).collect();
    assert_eq!(enc_deliver(&mut rig, &mut subscriber, &first), first);
    // Recording stops here: nothing is recorded during the run.
    let last = crate::wire_enc::take_seals()
        .into_iter()
        .filter(|record| record.context.domain == Domain::Sender)
        .max_by_key(|record| record.seq)
        .unwrap();
    let pool = forged_pool(&last, rate);
    let forged_length = pool[0].len();
    // The forger: a duplicate of the publisher's own socket, so its
    // datagrams name the bound publication's source, sending to the
    // receiver's bound endpoint.
    let receiver_address = rig.endpoints.local_address(b).unwrap();
    let refusals = |rig: &Rig| {
        rig.agents
            .receiver
            .role
            .enc_rejections(b, alias().stream_id)
            .unwrap()
    };
    let before = refusals(&rig);
    let unmatched_before = unmatched_replies(&rig, slot);
    let undispatched_before = rig.agents.receiver.role.enc_too_old_undispatched();
    let rttm_ignored_before = rig.agents.receiver.counters().rttm_replies_ignored;
    let epochs = rig.agents.receiver.role.enc_epochs(slot);
    let challenges = rig.agents.receiver.role.posted_challenges().len();
    let committed_before = rig.agents.receiver.counters().data_committed;

    let mut costs = Costs::new(rig.agents.receiver.counters().datagrams);
    let mut out = vec![0_u8; 65_536];
    let mut allocating: Vec<(u64, u64, String)> = Vec::with_capacity(32);
    let mut message = [0_u8; 32];
    let (mut appended, mut back_pressured) = (0_u64, 0_u64);
    let (mut delivered, mut out_of_order, mut next_expected) = (0_u64, 0_u64, 0_u64);
    let (mut receiver_allocs, mut sender_allocs) = (0_u64, 0_u64);
    let (mut iterations, mut late_ns) = (0_u64, 0_u64);
    // The test-only logs reserved to their caps: what is counted is the
    // production path alone.
    rig.agents.receiver.role.reserve_test_logs();
    rig.agents.receiver.role.watch_length(forged_length);
    let base = rig.now;
    let total_ns = SECONDS * 1_000_000_000;
    let forged_rate = rate * invalid_percent / 100;
    let go = Arc::new(AtomicBool::new(false));
    // The flood, on its own thread, on its own schedule from the start
    // both loads share: forged sent, send calls refused, largest lag.
    let forgers = r4_forgers(forged_rate);
    let floods = spawn_forgers(&rig, forgers, forged_rate, &pool, receiver_address, &go);
    go.store(true, Ordering::Release);
    let start = Instant::now();
    let done = AtomicBool::new(false);
    let mut phases = Phases::default();
    {
        // The receiver duty on its own thread, as `ThreadingMode::Dedicated`
        // runs it: nothing but its duty cycle, timed, on the shared clock.
        let receiver = &mut rig.agents.receiver;
        let (done, allocating) = (&done, &mut allocating);
        let (receiver_allocs, iterations) = (&mut receiver_allocs, &mut iterations);
        let costs = &mut costs;
        let rx_halves = &mut rig.halves.receiver;
        let tx_halves = &mut rig.halves.sender;
        let receive = move || {
            while !done.load(Ordering::Acquire) {
                let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap();
                *iterations += 1;
                let now = base + elapsed;
                VIRTUAL_NOW.with(|cell| cell.set(now));
                // The receiver's complete intake: its duty cycle reads the
                // socket, where the flood and the valid load arrive,
                // verifies and refuses the forged datagrams and delivers
                // the valid ones.
                let timed = Instant::now();
                let (work, allocations) = count_allocations(|| receiver.do_work(rx_halves, now));
                let interval = u64::try_from(timed.elapsed().as_nanos()).unwrap();
                costs.add(interval, waited::take(), receiver.counters().datagrams);
                *receiver_allocs += allocations;
                if allocations > 0 && allocating.len() < allocating.capacity() {
                    allocating.push((elapsed, allocations, format!("{:?}", receiver.counters())));
                }
                let _ = work.unwrap();
            }
        };
        // The valid side on this thread: appends, conductors, the sender
        // duty, the control plane and the subscriber. A panic here sets
        // `done` while unwinding, so the receiver stops and the scope's
        // join returns.
        with_receiver(done, receive, || {
            loop {
                let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap();
                if elapsed >= total_ns {
                    break;
                }
                rig.now = base + elapsed;
                let now = rig.now;
                VIRTUAL_NOW.with(|cell| cell.set(now));
                // Valid load on its schedule; a back-pressured append retries.
                let due = elapsed * rate / 1_000_000_000;
                let timed = Instant::now();
                while appended < due {
                    message[..8].copy_from_slice(&appended.to_le_bytes());
                    match rig.log.as_mut().unwrap().publications[0]
                        .append(&message, AppendOptions::default())
                        .unwrap()
                    {
                        AppendOutcome::Appended { .. } => appended += 1,
                        _ => {
                            back_pressured += 1;
                            break;
                        }
                    }
                }
                late_ns = late_ns.max((due - appended) * 1_000_000_000 / rate);
                let timed = phases.lap(0, timed);
                if let Some(log) = rig.log.as_mut() {
                    for conductor in &mut log.conductors {
                        let _ = conductor.duty_cycle().unwrap();
                    }
                }
                // The image's own conductor cleans and rotates its terms.
                let _ = image_conductor.duty_cycle().unwrap();
                let timed = phases.lap(1, timed);
                let sender = &mut rig.agents.sender;
                let (result, allocations) = count_allocations(|| sender.do_work(tx_halves, now));
                result.unwrap();
                sender_allocs += allocations;
                let timed = phases.lap(2, timed);
                rig.endpoints.poll(&rig.links, now, |_| {}, |_| {});
                rig.images
                    .poll(&rig.links.sessions, &mut LaneSource::heap(), |_| {});
                while let PollOutcome::Message { length, .. } = subscriber.poll(&mut out).unwrap() {
                    subscriber.acknowledge();
                    let index = u64::from_le_bytes(out[..8].try_into().unwrap());
                    if length != 32 || index != next_expected {
                        out_of_order += 1;
                    }
                    next_expected = index + 1;
                    delivered += 1;
                }
                let _ = phases.lap(3, timed);
            }
        });
    }
    let (mut forged_sent, mut send_refused, mut forged_late_ns) = (0_u64, 0_u64, 0_u64);
    for flood in floods {
        let (sent, refused, late) = flood.join().unwrap();
        forged_sent += sent;
        send_refused += refused;
        forged_late_ns = forged_late_ns.max(late);
    }
    let elapsed_s = start.elapsed().as_secs_f64();
    // Drain what is in flight, without load and without flood: the
    // forged datagrams still queued at the receiver's socket included.
    let (mut quiet, mut read) = (0_u32, rig.agents.receiver.role.watched_in());
    for _ in 0..2_000 {
        let now_read = rig.agents.receiver.role.watched_in();
        quiet = if now_read == read { quiet + 1 } else { 0 };
        read = now_read;
        if delivered == appended && quiet >= 10 {
            break;
        }
        rig.round(true);
        let _ = image_conductor.duty_cycle().unwrap();
        while let PollOutcome::Message { length, .. } = subscriber.poll(&mut out).unwrap() {
            subscriber.acknowledge();
            let index = u64::from_le_bytes(out[..8].try_into().unwrap());
            if length != 32 || index != next_expected {
                out_of_order += 1;
            }
            next_expected = index + 1;
            delivered += 1;
        }
    }
    let after = refusals(&rig);
    let unmatched = unmatched_replies(&rig, slot) - unmatched_before;
    // Genuine RTTM REPLYs that gave no sample (late, duplicate or naming
    // a probe no longer pending): refused by their handler, never
    // committed (H8-38, H8-41).
    let rttm_ignored = rig.agents.receiver.counters().rttm_replies_ignored - rttm_ignored_before;
    let forged = rig.agents.receiver.role.watched_in();
    let drops = forged_sent.saturating_sub(forged);
    let new_challenges = rig.agents.receiver.role.posted_challenges().len() - challenges;
    let counters = rig.agents.receiver.counters();
    let mut report = String::new();
    let _ = writeln!(
        report,
        "R4 encrypted (W1 L=32, F1 unicast, loopback): valid {rate}/s for {SECONDS} s, \
         invalid tags at {invalid_percent}% ({} /s)",
        rate * invalid_percent / 100
    );
    let _ = writeln!(
        report,
        "forger threads: {forgers} (KARYOS_R4_FORGERS when set, otherwise one per \
         {PER_FORGER}/s up to {FORGERS})"
    );
    let _ = writeln!(report, "{}", forged_schedule(forged_rate));
    let shard_stats = rig.agents.receiver.role.enc_shard_stats(b);
    let _ = writeln!(
        report,
        "effective configuration: shards={} (KARYOS_R4_SHARDS, running {}) verifiers={} \
         (KARYOS_R4_VERIFIERS; pool {:?}, shard verifiers running {}) slots={} \
         (KARYOS_R4_SLOTS) ring={} forgers={forgers}",
        shards.shards,
        shard_stats.map_or(0, |stats| stats.shards),
        verify.verifiers,
        rig.agents.receiver.role.enc_verifiers(),
        shard_stats.map_or(0, |stats| stats.verifiers),
        verify.slots,
        shards.ring,
    );
    #[allow(clippy::cast_precision_loss, reason = "a reported rate")]
    let achieved = (
        appended as f64 / elapsed_s,
        forged_sent as f64 / elapsed_s,
        forged as f64 / elapsed_s,
    );
    let _ = writeln!(
        report,
        "achieved: valid {:.0}/s forged sent {:.0}/s received {:.0}/s over {elapsed_s:.3} s \
         (scheduled {rate}/s and {forged_rate}/s)",
        achieved.0, achieved.1, achieved.2,
    );
    let _ = writeln!(
        report,
        "valid appended={appended} back_pressured_appends={back_pressured} \
         max_schedule_lag={late_ns}ns delivered={delivered} out_of_order={out_of_order} \
         data_committed={}",
        counters.data_committed - committed_before
    );
    let _ = writeln!(
        report,
        "forged sent={forged_sent} received={forged} udp_drops={drops} \
         (refused send calls={send_refused} max_flood_lag={forged_late_ns}ns, length {forged_length}) \
         enc_tag={} enc_total={} (before: tag={} total={})",
        after.get(EncRejection::Tag) - before.get(EncRejection::Tag),
        after.total() - before.total(),
        before.get(EncRejection::Tag),
        before.total()
    );
    let _ = writeln!(report, "rejections after: {after:?}");
    let _ = writeln!(
        report,
        "too old: {} (of shard datagrams pushed out of the window between their receive and \
         their dispatch: {})",
        after.get(EncRejection::TooOld) - before.get(EncRejection::TooOld),
        rig.agents.receiver.role.enc_too_old_undispatched() - undispatched_before
    );
    let _ = writeln!(
        report,
        "genuine datagrams their handler refused (enc_inner={}): unmatched NAK_REPLYs={unmatched} \
         ignored RTTM REPLYs={rttm_ignored}",
        after.get(EncRejection::InnerRejected) - before.get(EncRejection::InnerRejected)
    );
    let _ = writeln!(
        report,
        "verifier pool (ADR-0126): verifiers={} slots={} enc_verify_busy={} in_flight_after={}",
        verify.verifiers,
        verify.slots,
        after.get(EncRejection::VerifyBusy) - before.get(EncRejection::VerifyBusy),
        rig.agents.receiver.role.enc_in_flight()
    );
    let _ = writeln!(
        report,
        "receive shards (ADR-0127): shards={} {:?}",
        shards.shards,
        rig.agents.receiver.role.enc_shard_stats(b)
    );
    let _ = writeln!(
        report,
        "allocations: receiver duties={receiver_allocs} sender duties={sender_allocs}"
    );
    let _ = writeln!(
        report,
        "state: new challenge entries={new_challenges} epochs before={epochs:?} after={:?}",
        rig.agents.receiver.role.enc_epochs(slot)
    );
    let _ = writeln!(
        report,
        "receiver duties (own thread): iterations={iterations} (refused below {} per second)",
        MIN_SAMPLES_PER_SECOND
    );
    let _ = writeln!(
        report,
        "valid side thread ms: append={} conductors={} sender={} control+subscriber={}",
        phases.0[0] / 1_000_000,
        phases.0[1] / 1_000_000,
        phases.0[2] / 1_000_000,
        phases.0[3] / 1_000_000,
    );
    for (at, allocations, counters) in &allocating {
        let _ = writeln!(
            report,
            "allocating duty at {at}ns: {allocations} ({counters})"
        );
    }
    let samples = costs.polls.len();
    costs.report(&mut report);
    // The report goes to stdout (run with --nocapture), and to a file in
    // the directory KARYOS_R4_OUT names, when set.
    let _ = std::io::Write::write_all(&mut std::io::stdout(), report.as_bytes());
    if let Some(dir) = std::env::var_os("KARYOS_R4_OUT") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("r4-{rate}-{invalid_percent}.txt")),
            &report,
        )
        .unwrap();
    }

    // The load was sustained: an underloaded run measures nothing.
    let load = Load {
        appended,
        forged_sent,
        forged_received: forged,
        late_ns,
        samples,
    };
    if let Err(why) = sustained(rate, invalid_percent, load) {
        panic!(
            "{why}
{report}"
        );
    }
    assert_eq!(receiver_allocs, 0, "{report}");
    assert_eq!(sender_allocs, 0, "{report}");
    // With shards configured, the receiver used them: they ran and
    // received the endpoint's traffic, dispatching the bound datagrams.
    if shards.shards > 0 {
        let stats = shard_stats.expect("the receiver runs receive shards");
        assert_eq!(stats.shards, usize::from(shards.shards), "{report}");
        assert!(stats.verifiers >= 1, "{report}");
        assert!(stats.received > stats.forwarded, "{report}");
    }
    // Every forged datagram read is refused for its tag, or dropped before
    // its open when no verification slot was free (ADR-0126 decision 4,
    // which drops valid datagrams too: those are repaired).
    let tags = after.get(EncRejection::Tag) - before.get(EncRejection::Tag);
    let busy = after.get(EncRejection::VerifyBusy) - before.get(EncRejection::VerifyBusy);
    assert!(tags <= forged && tags + busy >= forged, "{report}");
    // A valid datagram its handler refused is a sender's genuine ERR
    // NAK_REPLY echoing a NAK no longer outstanding: a retried NAK the
    // sender answered RANGE_UNAVAILABLE after an earlier repair had filled
    // the hole (H8-34). Each is an unmatched reply of the repair state,
    // never committed; nothing else is refused.
    let inner = after.get(EncRejection::InnerRejected) - before.get(EncRejection::InnerRejected);
    // A too-old refusal is only of a shard datagram pushed out of the
    // window between its receive and its dispatch, each attributed
    // (ADR-0127 bounds the jobs in flight): any other fails the run.
    let too_old = after.get(EncRejection::TooOld) - before.get(EncRejection::TooOld);
    let undispatched = rig.agents.receiver.role.enc_too_old_undispatched() - undispatched_before;
    assert_eq!(
        too_old, undispatched,
        "{too_old} too-old refusals, {undispatched} pushed out before their dispatch\n{report}"
    );
    // A genuine RTTM REPLY that gave no sample is refused the same way: on
    // a real link a REPLY can arrive after its probe stopped pending.
    assert!(
        inner <= unmatched + rttm_ignored,
        "{inner} > {unmatched} unmatched NAK_REPLYs + {rttm_ignored} ignored RTTM REPLYs\n{report}"
    );
    assert_eq!(
        after.total() - before.total(),
        tags + busy + inner + too_old,
        "{report}"
    );
    assert_eq!(delivered, appended, "{report}");
    assert_eq!(out_of_order, 0, "{report}");
    assert!(new_challenges <= 1, "{report}");
    assert_eq!(
        rig.agents.receiver.role.enc_epochs(slot),
        epochs,
        "{report}"
    );
    report
}

/// [`POOL`] distinct datagrams forged after `last`, the publisher's last
/// genuine seal: its context under a wrong key, with sequences ahead of
/// every genuine one of a run at `rate`, so each passes the replay
/// precheck and is refused for its tag.
fn forged_pool(last: &crate::wire_enc::SealedRecord, rate: u64) -> Arc<Vec<Vec<u8>>> {
    let forged_keys = ChannelKeys::new(&[&crate::wire_keys::parse(
        "3-1.key",
        b"format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=16\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=9999999999999999999999999999999999999999999999999999999999999999\nchannel_id=7\nstream_id=6\n",
    )
    .unwrap()])
    .unwrap();
    let mut sealer = EncSealer::new(
        &forged_keys,
        None,
        last.context,
        crate::wire_enc::monotonic_ns,
    )
    .unwrap();
    // Sequences ahead of every genuine one of the run: each forged datagram
    // passes the replay precheck and is refused for its tag.
    sealer.key().set_next_seq(last.seq + 10 * rate * SECONDS);
    (0..POOL)
        .map(|_| {
            let mut bytes = vec![0_u8; MAX_SEALED];
            bytes[..last.frames.len()].copy_from_slice(&last.frames);
            let length = sealer
                .seal(&mut bytes, last.frames.len() + FORGED_PAD)
                .unwrap();
            bytes.truncate(length);
            bytes
        })
        .collect::<Vec<_>>()
        .into()
}

/// The seed of the forged datagrams' offsets, the same in every run.
const FORGED_SEED: u64 = 0x1637;

/// The due time of forged datagram `index` within its period, in billionths of
/// it: random (SplitMix64), so that no run keeps one phase between the forged
/// and the valid load (karyos#1637).
fn forged_offset(index: u64) -> u64 {
    let mut mixed = (FORGED_SEED + index).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (mixed ^ (mixed >> 31)) % 1_000_000_000
}

/// The forged datagrams of thread `share` of `forgers` due `elapsed`
/// nanoseconds into a flood of `forged_rate` per second: one in each period, at
/// its [`forged_offset`]; the threads take the periods in turn.
fn forged_due(elapsed: u64, forged_rate: u64, forgers: u64, share: u64) -> u64 {
    let position = elapsed * forged_rate;
    let (period, within) = (position / 1_000_000_000, position % 1_000_000_000);
    let past = (period + forgers - 1 - share) / forgers;
    let current = period % forgers == share && forged_offset(period) <= within;
    past + u64::from(current)
}

/// The report's line on the schedule of the forged datagrams.
fn forged_schedule(forged_rate: u64) -> String {
    format!(
        "forged schedule: one datagram in each period of {}ns, at a random offset in it (seed \
         {FORGED_SEED:#x}); not comparable with reports without this line, whose forged \
         datagrams came at equal distances",
        1_000_000_000 / forged_rate.max(1)
    )
}

/// The flood: `forgers` threads, each on its own duplicate of the
/// publisher's socket (so its datagrams name the bound publication's
/// source) and its share of `forged_rate`, sending `pool` to
/// `receiver_address` from when `go` is set for [`SECONDS`]. Each returns
/// the forged datagrams it sent, its refused send calls and its largest
/// lag.
fn spawn_forgers(
    rig: &Rig,
    forgers: u64,
    forged_rate: u64,
    pool: &Arc<Vec<Vec<u8>>>,
    receiver_address: std::net::SocketAddr,
    go: &Arc<AtomicBool>,
) -> Vec<std::thread::JoinHandle<(u64, u64, u64)>> {
    let total_ns = SECONDS * 1_000_000_000;
    (0..forgers)
        .map(|share| {
            let go = Arc::clone(go);
            let pool = Arc::clone(pool);
            let route = RouteAddr::new(receiver_address);
            let mut forger =
                crate::agents::SenderAgent::<Os>::tx_socket(&rig.halves.sender, rig.publisher)
                    .unwrap();
            std::thread::spawn(move || {
                while !go.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                let start = Instant::now();
                let (mut sent, mut refused, mut late_ns) = (0_u64, 0_u64, 0_u64);
                let mut batch: [&[u8]; SEND_BATCH] = [&[]; SEND_BATCH];
                loop {
                    let elapsed = u64::try_from(start.elapsed().as_nanos()).unwrap();
                    if elapsed >= total_ns {
                        break;
                    }
                    // This thread's share of the datagrams due by now.
                    let due = forged_due(elapsed, forged_rate, forgers, share);
                    let behind = due.saturating_sub(sent);
                    late_ns = late_ns.max(behind * forgers * 1_000_000_000 / forged_rate.max(1));
                    if behind == 0 {
                        // Nothing due: the core goes back to the agents.
                        std::thread::yield_now();
                        continue;
                    }
                    let count = usize::try_from(behind.min(SEND_BATCH as u64)).unwrap();
                    for (at, slot) in batch[..count].iter_mut().enumerate() {
                        #[allow(clippy::cast_possible_truncation, reason = "below POOL")]
                        let index = ((share + forgers * (sent + at as u64)) % POOL) as usize;
                        *slot = &pool[index];
                    }
                    match forger.send(&route, &batch[..count]) {
                        SendResult::Sent { sent: more, .. } if more > 0 => sent += more as u64,
                        _ => refused += 1,
                    }
                }
                (sent, refused, late_ns)
            })
        })
        .collect()
}

/// The ERR NAK_REPLYs the repair state of the image at `slot` found
/// echoing no outstanding NAK.
fn unmatched_replies(rig: &Rig, slot: SlotRef) -> u64 {
    rig.agents
        .receiver
        .role
        .loss_counters(slot)
        .map_or(0, |counters| counters.replies_unmatched)
}

#[test]
#[ignore = "H10 R4 measurement: run explicitly in release"]
fn r4_encrypted_invalid_tags_at_10_percent() {
    let _ = r4(RATE_LOW, 10);
}

#[test]
#[ignore = "H10 R4 measurement: run explicitly in release"]
fn r4_encrypted_invalid_tags_at_100_percent() {
    let _ = r4(RATE_LOW, 100);
}

#[test]
#[ignore = "H10 R4 measurement: run explicitly in release"]
fn r4_encrypted_1m_invalid_tags_at_10_percent() {
    let _ = r4(RATE_HIGH, 10);
}

#[test]
#[ignore = "H10 R4 measurement: run explicitly in release"]
fn r4_encrypted_1m_invalid_tags_at_100_percent() {
    let _ = r4(RATE_HIGH, 100);
}

/// Sets the receiver's shutdown flag when dropped, also while the parent
/// side unwinds, so a scope joining a receiver that loops until the flag
/// is set cannot hang.
struct Shutdown<'a>(&'a AtomicBool);

impl Drop for Shutdown<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Runs `receive` on a scoped thread and `parent` on this one. `done` is
/// set when `parent` returns or panics, before the scope joins `receive`,
/// which must return once `done` is set; a panic of `parent` resumes after
/// the join.
fn with_receiver<R>(
    done: &AtomicBool,
    receive: impl FnOnce() + Send,
    parent: impl FnOnce() -> R,
) -> R {
    std::thread::scope(|scope| {
        let receiving = scope.spawn(receive);
        let shutdown = Shutdown(done);
        let result = parent();
        drop(shutdown);
        receiving.join().unwrap();
        result
    })
}

#[test]
fn a_parent_panic_stops_the_receiver_instead_of_hanging() {
    let (finished, outcome) = std::sync::mpsc::channel();
    // The run on its own thread: a hang fails the test after the timeout
    // instead of blocking it.
    std::thread::spawn(move || {
        let done = AtomicBool::new(false);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_receiver(
                &done,
                || {
                    while !done.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                },
                || -> u8 { panic!("injected parent panic") },
            )
        }));
        let _ = finished.send((unwound.is_err(), done.load(Ordering::Acquire)));
    });
    let (panicked, done) = outcome
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the scope hung on the receiver after a parent panic");
    assert!(panicked, "the parent panic propagates after the join");
    assert!(done, "the shutdown flag was set while unwinding");
}

/// The level of a run, the share of polls with two datagrams, moves the median
/// duration but no cost.
#[test]
fn the_cost_of_a_poll_is_the_same_on_both_levels() {
    let lines = |pairs: u64| {
        let mut costs = Costs::new(7);
        let mut counted = 7;
        for poll in 0..100 {
            // A poll waits longer when its datagram comes later.
            let waited = Waited {
                quiet_ns: poll * 50,
                jobs_ns: 10,
            };
            let datagrams = if poll < pairs { 2 } else { 1 };
            counted += datagrams;
            let cost = 1_000 + 1_100 * datagrams;
            costs.add(cost + waited.quiet_ns + waited.jobs_ns, waited, counted);
            costs.add(1_160, Waited::default(), counted);
        }
        let mut report = String::new();
        costs.report(&mut report);
        report
    };
    for (pairs, level) in [(30, 1), (70, 2)] {
        let report = lines(pairs);
        for expected in [
            "datagrams=0: n=100 p50=1160ns p90=1160ns p99=1160ns".to_owned(),
            format!("datagrams=1: n={} p50=2100ns", 100 - pairs),
            format!("datagrams=2: n={pairs} p50=3200ns"),
            "one more datagram: 1100ns".to_owned(),
            format!("level of this run: {level} datagrams"),
            format!(
                "(one in {}.0% of these polls, two in {pairs}.0%, more in 0.0%)",
                100 - pairs
            ),
        ] {
            assert!(report.contains(&expected), "{expected}\n{report}");
        }
    }
}

/// The far tail is given only where there are polls enough for it, also for the
/// polls with many datagrams, whatever their number.
#[test]
fn the_tail_of_a_cost_comes_with_enough_polls() {
    let mut costs = Costs::new(0);
    let mut counted = 0;
    let mut add = |datagrams, polls: u64| {
        for cost in (1..=polls).rev() {
            counted += datagrams;
            costs.add(cost, Waited::default(), counted);
        }
    };
    add(1, 10_000);
    add(2, 9_999);
    add(SHOWN.into(), 1);
    add(u64::from(SHOWN) + 1, 600);
    add(u64::from(SHOWN) + 90, 400);
    let mut report = String::new();
    costs.report(&mut report);
    for expected in [
        "datagrams=1: n=10000 p50=5000ns p90=9000ns p99=9900ns p99.9=9990ns p99.99=9999ns \
         max=10000ns",
        "datagrams=2: n=9999 p50=5000ns p90=8999ns p99=9899ns p99.9=9989ns p99.99=n/a max=9999ns",
        "datagrams=4: n=1 p50=n/a (0.0% of the polls) p90=n/a p99=n/a p99.9=n/a p99.99=n/a max=1ns",
        "datagrams>4, of any such number: n=1000 p50=n/a (4.7% of the polls) p90=500ns \
         p99=590ns p99.9=599ns \
         p99.99=n/a max=600ns",
        "not comparable with the older figures",
        "over receive shards it does, so compare builds there only by the range over many runs",
    ] {
        assert!(report.contains(expected), "{expected}\n{report}");
    }
}

/// A median, and the cost of one more datagram, come from one poll in ten with
/// datagrams on; polls without any do not count.
#[test]
fn a_median_needs_its_share_of_the_polls() {
    for (pairs, median, more) in [
        (100, "p50=3000ns", "one more datagram: 1000ns"),
        (
            99,
            "p50=n/a (9.9% of the polls)",
            "one more datagram: n/a (one datagram in 90.1% of the polls that had any, two in 9.9%; \
             10% needed of each)",
        ),
    ] {
        let mut costs = Costs::new(0);
        let mut counted = 0;
        for poll in 0..1_000 {
            let datagrams = if poll < pairs { 2 } else { 1 };
            counted += datagrams;
            costs.add(1_000 + 1_000 * datagrams, Waited::default(), counted);
            costs.add(1_160, Waited::default(), counted);
        }
        let mut report = String::new();
        costs.report(&mut report);
        for expected in [&format!("datagrams=2: n={pairs} {median}"), more] {
            assert!(report.contains(expected), "{expected}\n{report}");
        }
    }
}

/// Every period has its one forged datagram, whatever the number of threads,
/// so the rate and the count of a run are those of equal distances; within the
/// periods the datagrams are spread evenly.
#[test]
fn the_forged_datagrams_keep_their_rate_at_random_offsets() {
    const PERIODS: u64 = 1_000;
    const STEPS: u64 = 10;
    for (forged_rate, forgers) in [(10_000, 1), (100_000, 3), (1_000_000, 4)] {
        let step = 1_000_000_000 / forged_rate / STEPS;
        let mut early = [0_u64; STEPS as usize];
        let mut before = vec![0; usize::try_from(forgers).unwrap()];
        for at in 0..PERIODS * STEPS {
            let mut total = 0;
            for (share, before) in (0..forgers).zip(&mut before) {
                let due = forged_due(at * step, forged_rate, forgers, share);
                assert!((*before..=*before + 1).contains(&due), "never back");
                *before = due;
                total += due;
            }
            let period = at / STEPS;
            assert!((period..=period + 1).contains(&total), "one in a period");
            early[usize::try_from(at % STEPS).unwrap()] += total - period;
        }
        assert_eq!(early[0], 0, "a period starts with all before it sent");
        for (part, due) in (0..).zip(early) {
            let even = part * PERIODS / STEPS;
            assert!(due.abs_diff(even) < 60, "{part}: {due} of {even}");
        }
        let end = SECONDS * 1_000_000_000;
        let count: u64 = (0..forgers)
            .map(|share| forged_due(end, forged_rate, forgers, share))
            .sum();
        assert!(count - forged_rate * SECONDS <= 1, "{count}");
    }
}

/// A duty over receive shards that has nothing to read waits for them, and the
/// time of that wait is known.
#[test]
fn an_idle_poll_over_shards_knows_its_wait() {
    let shards = crate::wire_enc::EncShardConfig {
        shards: 1,
        ..crate::wire_enc::EncShardConfig::default()
    };
    let (mut rig, _) = crate::agents::roles::receive_enc::with_enc_shards(
        shards,
        EncVerifyConfig {
            verifiers: 1,
            slots: DEFAULT_ENC_VERIFY_SLOTS,
        },
        encrypted_rig,
    );
    let _ = established(&mut rig);
    let _ = waited::take();
    let now = rig.now;
    let (mut interval, mut waits) = (0, Waited::default());
    // The first duties may still find datagrams of the setup.
    for _ in 0..100 {
        let from = Instant::now();
        rig.agents
            .receiver
            .do_work(&mut rig.halves.receiver, now)
            .unwrap();
        interval = u64::try_from(from.elapsed().as_nanos()).unwrap();
        waits = waited::take();
        if waits.quiet_ns > 0 {
            break;
        }
    }
    assert!(waits.quiet_ns > 0, "the duty waited for the shards");
    assert!(waits.quiet_ns + waits.jobs_ns <= interval, "a part of it");
}

#[test]
fn an_underloaded_r4_run_is_refused() {
    let samples = usize::try_from(MIN_SAMPLES_PER_SECOND * SECONDS).unwrap();
    let load = |appended, forged_sent, forged_received, late_ns, samples| Load {
        appended,
        forged_sent,
        forged_received,
        late_ns,
        samples,
    };
    for rate in [RATE_LOW, RATE_HIGH] {
        let full = rate * SECONDS;
        let ok = |p, l| sustained(rate, p, l);
        assert_eq!(ok(10, load(full, full / 10, full / 10, 0, samples)), Ok(()));
        let least = full * 95 / 100;
        assert_eq!(
            ok(
                100,
                load(least, least, least * 95 / 100 + 1, MAX_LAG_NS, samples)
            ),
            Ok(())
        );
        // A stall before the first iteration: nothing sent at all.
        assert!(ok(10, load(0, 0, 0, 0, 0)).is_err());
        assert!(ok(100, load(full * 94 / 100, full, full, 0, samples)).is_err());
        assert!(
            ok(
                100,
                load(full, full * 94 / 100, full * 94 / 100, 0, samples)
            )
            .is_err()
        );
        assert!(
            ok(
                10,
                load(full, full / 10 * 94 / 100, full / 10 * 94 / 100, 0, samples)
            )
            .is_err()
        );
        // More than 5% of the forged datagrams sent lost by UDP.
        assert!(ok(100, load(full, full, full * 94 / 100, 0, samples)).is_err());
        assert!(ok(10, load(full, full / 10, full / 10 * 94 / 100, 0, samples)).is_err());
        // Received more than was sent: the count is not of the flood.
        assert!(ok(100, load(full, full, full + 1, 0, samples)).is_err());
        assert!(ok(100, load(full, full, full, MAX_LAG_NS + 1, samples)).is_err());
        assert!(ok(100, load(full, full, full, 0, samples - 1)).is_err());
    }
}

/// H10 R4 between two hosts (karyos#650): the same run, split.
mod two_host;
