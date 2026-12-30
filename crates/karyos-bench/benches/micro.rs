// SPDX-License-Identifier: Apache-2.0

//! Focused microbenchmarks for the keyed table, the trace sampling hook,
//! the term byte copies of each backing, a rate-limited send's charge with
//! and without the published policy check, an application trace point's
//! record against a driver point's, and the combined `TraceAgent` publish
//! path (producer plus collector) comparing default layout version 3
//! against opt-in layout version 5 sampling evidence.

use std::hint::black_box;
use std::io;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_main};
use karyos_protocol::frame::{Lane, TraceExtension};
use karyos_protocol::journal::Stamp;
use karyos_protocol::trace_hook::{Committed, PublicationIdentity, PublishContext, TraceHook};
use karyos_sys::conflation::{Budget, conflation};
use karyos_sys::log_buffer::{
    AppendOptions, AppendOutcome, DEFAULT_CLAIM_DEADLINE, DEFAULT_CORRUPT_RETRIES, LogBuffer,
    LogBufferConfig, NakRead, PublicationMode, ReadOrigin, ReadOutcome, Role, SenderRead,
};
use karyos_sys::sizing::{DEFAULT_MTU, TermLength};
use karyos_sys::term::TermId;
use karyos_sys::term_bytes::TermBytes;
use karyos_trace::{
    AgentCounts, ApplicationContext, ApplicationPoint, BufferedIds, Collected,
    CollectedWithSampling, Metadata, MonotonicClock, ObservedTime, ObserverId, OsRandom, Point,
    PublicationId, PublishSampling, RECORD_VERSION, RECORD_VERSION_5, RandomSource, Sampling,
    SamplingClass, SamplingEvidenceCounts, SamplingTraceCollector, TraceAgent, TraceCollector,
    TraceIds, TraceRecord, TraceWriter, Value, decode_record_with_sampling, trace_journal,
};

fn conflation_write_poll(c: &mut Criterion) {
    let mut group = c.benchmark_group("conflation write plus poll");
    for message_size in [32usize, 256, 1024] {
        let mut writer =
            conflation(1, message_size, 1024).unwrap_or_else(|_| std::process::abort());
        let mut reader = writer.reader();
        let payload = vec![0x5a; message_size];
        group.throughput(Throughput::Bytes(
            u64::try_from(message_size).unwrap_or(u64::MAX),
        ));
        group.bench_function(BenchmarkId::from_parameter(message_size), |b| {
            b.iter(|| {
                let write = writer
                    .write(0, black_box(&payload))
                    .unwrap_or_else(|_| std::process::abort());
                let poll =
                    reader.poll_changed(Budget::new(1, 3), |key, version, value, freshness| {
                        black_box((key, version, value, freshness));
                    });
                black_box((write, poll));
            });
        });
    }
    group.finish();
}

fn trace_sampling(c: &mut Criterion, name: &str, sampling: Sampling) {
    c.bench_function(name, |b| {
        b.iter_custom(|iterations| {
            let id_words = usize::try_from(iterations.saturating_mul(3))
                .unwrap_or(usize::MAX)
                .max(2);
            let ids =
                BufferedIds::new(id_words, OsRandom).unwrap_or_else(|_| std::process::abort());
            let domain = 1;
            let observer = ObserverId {
                driver: [1, 2],
                journal: domain,
            };
            let (writer, _collector) =
                trace_journal(4, 2, observer, domain).unwrap_or_else(|_| std::process::abort());
            let mut agent = TraceAgent::new(sampling, ids, MonotonicClock::new(domain), writer);
            let context = PublishContext {
                publication: PublicationIdentity {
                    driver: [1, 2],
                    registration: 1,
                    stream_id: 1,
                    session_id: 1,
                    incarnation: 1,
                },
                lane: Lane::ZERO,
            };
            let started = Instant::now();
            for _ in 0..iterations {
                black_box(agent.on_publish(None, &context));
            }
            started.elapsed()
        });
    });
}

fn trace_decisions(c: &mut Criterion) {
    trace_sampling(c, "trace hook decision off", Sampling::Off);
    trace_sampling(c, "trace hook decision all", Sampling::All);
}

/// Payload sizes of the term copies: up to one full frame at the default
/// MTU (`quantstratum-docs: karyos/design/network-shared-terms.md`, N-5).
const TERM_COPY_SIZES: [usize; 4] = [32, 256, 1024, 1376];

/// An exclusive lane of 64 KiB terms.
fn term_lane() -> LogBufferConfig {
    let term_length = TermLength::try_new(64 * 1024).unwrap_or_else(|_| std::process::abort());
    LogBufferConfig {
        term_length,
        spare_slots: 6,
        max_subscribers: 2,
        mtu: DEFAULT_MTU,
        max_reserved: term_length.get() / 8,
        initial_term_id: TermId::new(7),
        lane: Lane::ZERO,
        session_id: 1,
        stream_id: 1,
        claim_deadline: DEFAULT_CLAIM_DEADLINE,
        publication: PublicationMode::Exclusive,
        schedule_capacity: 0,
    }
}

/// `TermBytes::write_bytes` is sealed in karyos-sys, so the nearest public
/// path is timed: an exclusive append of one message, which writes its
/// payload with `write_bytes` after the header. Appends are timed in runs
/// until the publication waits; then, untimed, a sender read consumes
/// them and the conductor's duty prepares the next term. Reported only.
fn term_write<T: TermBytes>(c: &mut Criterion, backing: &str, make: fn() -> LogBuffer<T>) {
    let mut group = c.benchmark_group(format!("term write (exclusive append), {backing}"));
    for size in TERM_COPY_SIZES {
        let payload = vec![0x5a; size];
        group.throughput(Throughput::Bytes(u64::try_from(size).unwrap_or(u64::MAX)));
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter_custom(|iterations| {
                let buffer = make();
                let mut conductor = buffer.conductor().unwrap_or_else(|| std::process::abort());
                let mut reader = conductor
                    .subscribe_as(Role::Required, true, 1)
                    .ok()
                    .and_then(|subscription| {
                        SenderRead::new(subscription, DEFAULT_CORRUPT_RETRIES).ok()
                    })
                    .unwrap_or_else(|| std::process::abort());
                let mut publication = buffer
                    .publication()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| std::process::abort());
                let mut out = vec![0u8; usize::try_from(DEFAULT_MTU).unwrap_or(usize::MAX)];
                let mut elapsed = Duration::ZERO;
                let mut done = 0u64;
                let mut idle = 0u32;
                while done < iterations {
                    let before = done;
                    let started = Instant::now();
                    while done < iterations {
                        match publication.append(black_box(&payload), AppendOptions::default()) {
                            Ok(AppendOutcome::Appended { position }) => {
                                black_box(position);
                                done += 1;
                            }
                            _ => break,
                        }
                    }
                    elapsed += started.elapsed();
                    // The publication waits: the reader consumes what was
                    // appended and the conductor prepares the next term.
                    while let Ok(ReadOutcome::Copied { .. } | ReadOutcome::Canonical { .. }) =
                        reader.read_committed(reader.position(), ReadOrigin::Cursor, &mut out)
                    {
                    }
                    if let Some(boundary) = reader.boundary_at_or_below(reader.position())
                        && reader.sent(boundary).is_err()
                    {
                        std::process::abort();
                    }
                    // Sticky abort on a publication that makes no progress.
                    idle = if done > before { 0 } else { idle + 1 };
                    if idle > 1_000 || conductor.duty_cycle().is_err() {
                        std::process::abort();
                    }
                }
                elapsed
            });
        });
    }
    group.finish();
}

/// `TermBytes::read_bytes` is sealed in karyos-sys, so the nearest public
/// path is timed: a sender's NAK read of one already sent frame into a
/// datagram buffer, which validates the frame and copies it with
/// `read_bytes`. It moves nothing, so every iteration reads the same frame.
/// Reported only.
fn term_read<T: TermBytes>(c: &mut Criterion, backing: &str, make: fn() -> LogBuffer<T>) {
    let mut group = c.benchmark_group(format!("term read (sender NAK read), {backing}"));
    for size in TERM_COPY_SIZES {
        let buffer = make();
        let mut conductor = buffer.conductor().unwrap_or_else(|| std::process::abort());
        let mut reader = conductor
            .subscribe_as(Role::Required, true, 1)
            .ok()
            .and_then(|subscription| SenderRead::new(subscription, DEFAULT_CORRUPT_RETRIES).ok())
            .unwrap_or_else(|| std::process::abort());
        let mut publication = buffer
            .publication()
            .ok()
            .flatten()
            .unwrap_or_else(|| std::process::abort());
        let mut out = vec![0u8; usize::try_from(DEFAULT_MTU).unwrap_or(usize::MAX)];
        if !matches!(
            publication.append(&vec![0x5a; size], AppendOptions::default()),
            Ok(AppendOutcome::Appended { position: 0 })
        ) {
            std::process::abort();
        }
        let Ok(ReadOutcome::Copied { next, .. }) =
            reader.read_committed(0, ReadOrigin::Cursor, &mut out)
        else {
            std::process::abort();
        };
        if reader.sent(next).is_err() {
            std::process::abort();
        }
        let nak = NakRead {
            bound: next,
            loads: 64 * 1024 / 32 + 1,
        };
        group.throughput(Throughput::Bytes(u64::try_from(size).unwrap_or(u64::MAX)));
        group.bench_function(BenchmarkId::from_parameter(size), |b| {
            b.iter(|| {
                let (result, loads) = reader.read_nak(black_box(0), nak, &mut out);
                if !matches!(result, Ok(ReadOutcome::Copied { .. })) {
                    std::process::abort();
                }
                black_box(loads);
            });
        });
    }
    group.finish();
}

fn heap_lane() -> LogBuffer {
    LogBuffer::new(term_lane()).unwrap_or_else(|_| std::process::abort())
}

fn shared_lane() -> LogBuffer<karyos_sys::term_bytes::SharedTerms> {
    LogBuffer::new_shared(term_lane()).unwrap_or_else(|_| std::process::abort())
}

/// R-CORE-21 (karyos#740): one sender gate serve's rate work, a refill and
/// a datagram's charge, alone and after the published policy check the gate
/// adds to each serve (one Acquire load of an unchanged sequence word). The
/// PR states the difference against its 5% bound.
fn rate_serve(c: &mut Criterion) {
    use karyos_sys::rate_limit::{Rate, RateLimiter, RatePolicy};
    use karyos_sys::rate_policy_slot::{SLOT_WORDS, SlotRead, publish, try_read};
    use karyos_sys::sync::{AtomicU64, Ordering};

    let policy = RatePolicy {
        messages: Rate {
            per_second: u64::MAX / 4,
            burst: u64::MAX / 4,
        },
        bytes: Some(Rate {
            per_second: u64::MAX / 4,
            burst: u64::MAX / 4,
        }),
    };
    let mut group = c.benchmark_group("rate serve");
    let mut now = 0u64;
    let mut limiter = RateLimiter::new(policy, 0);
    group.bench_function("refill and charge", |b| {
        b.iter(|| {
            now = now.wrapping_add(1_000);
            limiter.refill_at(black_box(now));
            black_box(limiter.try_admit_datagram(black_box(1_200), 1))
        });
    });
    let words: Vec<AtomicU64> = (0..SLOT_WORDS).map(|_| AtomicU64::new(0)).collect();
    publish(&words, 0, 1, &policy);
    let seen = words.first().map_or(0, |word| word.load(Ordering::Relaxed));
    let view: &[AtomicU64] = &words;
    let mut limiter = RateLimiter::new(policy, 0);
    group.bench_function("policy check, refill and charge", |b| {
        b.iter(|| {
            now = now.wrapping_add(1_000);
            let sequence = words.first().map(|word| word.load(Ordering::Acquire));
            if sequence != Some(black_box(seen))
                && let SlotRead::Policy { policy, .. } = try_read(&view, 0)
            {
                limiter.set_policy(policy, now);
            }
            limiter.refill_at(black_box(now));
            black_box(limiter.try_admit_datagram(black_box(1_200), 1))
        });
    });
    group.finish();
}

fn term_copies(c: &mut Criterion) {
    term_write(c, "heap", heap_lane);
    term_write(c, "shared", shared_lane);
    term_read(c, "heap", heap_lane);
    term_read(c, "shared", shared_lane);
}

/// The cost of a `trace-export` page (R-CORE-13), from a full mirror: the
/// scan and copy of the most records a request may ask for with no byte
/// bound, then a page as served, within the 1 MiB bound, encoded.
fn trace_export_page(c: &mut Criterion) {
    use karyos_agent::api::{EXPORT_MAX, MAX_EXPORT_REPLY};
    use karyos_sys::trace_mirror::{JournalEntry, JournalKind, trace_mirror};

    let mut mirror = trace_mirror(4, 4, EXPORT_MAX, 4).unwrap_or_else(|_| std::process::abort());
    let entry = JournalEntry::open(10, 1, JournalKind::Publisher, 26, 16);
    let _ = mirror.write_entry(0, Some(&entry));
    let payload = [u64::MAX / 3; 26];
    for sequence in 0..u64::try_from(EXPORT_MAX).unwrap_or(u64::MAX) {
        let _ = mirror.append(10, sequence, &payload);
    }
    let reader = mirror.reader();
    let mut group = c.benchmark_group("trace export");
    let _ = group.bench_function("16384 records, no byte bound", |b| {
        b.iter(|| {
            black_box(karyos_agent::trace_export::export(
                &reader,
                None,
                1,
                0,
                EXPORT_MAX,
                Some(1),
                usize::MAX,
            ))
        });
    });
    let _ = group.bench_function("a page within 1 MiB, encoded", |b| {
        b.iter(|| {
            if let Ok(page) = karyos_agent::trace_export::export(
                &reader,
                None,
                1,
                0,
                EXPORT_MAX,
                Some(1),
                MAX_EXPORT_REPLY,
            ) {
                black_box(karyos_agent::json::trace_export(&page));
            }
        });
    });
    group.finish();
}

/// The cost of a `journal-history` page (R-CORE-14, karyos#725): the
/// most records a request may ask for, each with the longest reason, read
/// from the journal's segment files and encoded. A guard operation that
/// arrives behind a history request waits for this at most.
fn journal_history_page(c: &mut Criterion) {
    use karyos_agent::journal::{HISTORY_MAX, Journal, JournalRecord, Kind, MAX_REASON};

    let dir = std::env::temp_dir().join(format!("karyos-bench-history-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut journal = Journal::open(&dir, 1).unwrap_or_else(|_| std::process::abort());
    for time in 0..2 * u64::try_from(HISTORY_MAX).unwrap_or(u64::MAX) {
        let mut record = JournalRecord::new(Kind::CloseRequest, time);
        record.guard = time;
        record.reason = vec![b'r'; MAX_REASON];
        let _ = journal
            .append(&record, time)
            .unwrap_or_else(|_| std::process::abort());
    }
    let _ = journal
        .append_durable(&JournalRecord::new(Kind::CloseOutcome, 0), 0)
        .unwrap_or_else(|_| std::process::abort());
    let mut group = c.benchmark_group("journal history");
    let _ = group.bench_function("256 records, encoded", |b| {
        b.iter(|| {
            if let Ok(page) = journal.history(None, HISTORY_MAX) {
                black_box(karyos_agent::json::journal_history(&page));
            }
        });
    });
    group.finish();
    drop(journal);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An application point's record (R-CORE-1, karyos#722) against a
/// `Publish` record: each appends one record and the collector takes it
/// back, so the journal never fills and both pay the same take.
fn trace_application_point(c: &mut Criterion) {
    let observer = ObserverId {
        driver: [1, 2],
        journal: 1,
    };
    let publish = TraceRecord {
        point: Point::Publish,
        publication: PublicationId {
            driver: [1, 2],
            registration: 1,
            stream_id: 1,
            session_id: 1,
            incarnation: 1,
        },
        lane: 0,
        position: 0,
        ids: TraceIds {
            trace_id: [3, 4],
            span_id: 5,
            parent_span_id: 0,
            message_id: 6,
        },
        observed: ObservedTime::default(),
        subscriber: None,
        packet: None,
        network: None,
        root: false,
    };
    let stamp = Stamp {
        time: 0,
        clock: 1,
        epoch: 0,
    };
    let mut group = c.benchmark_group("trace record");
    group.bench_function("publish", |b| {
        let (mut writer, mut collector) =
            trace_journal(64, 2, observer, 1).unwrap_or_else(|_| std::process::abort());
        b.iter(|| {
            black_box(writer.record(black_box(&publish), stamp).ok());
            black_box(collector.take());
        });
    });
    let context = ApplicationContext {
        publication: publish.publication,
        lane: publish.lane,
        position: publish.position,
        ids: publish.ids,
        observed: publish.observed,
    };
    let point = ApplicationPoint::new(1, 7).unwrap_or_else(|_| std::process::abort());
    for (name, values) in [
        ("application, no metadata", &[][..]),
        (
            "application, four values",
            &[
                Value::U64(1),
                Value::I64(-1),
                Value::from_f64(0.5),
                Value::Tag(*b"fill\0\0\0\0"),
            ][..],
        ),
    ] {
        group.bench_function(name, |b| {
            let (writer, mut collector) =
                trace_journal(64, 2, observer, 1).unwrap_or_else(|_| std::process::abort());
            let mut writer = writer.for_client(7);
            b.iter(|| {
                let metadata = Metadata::new(black_box(values)).unwrap_or_default();
                black_box(
                    point
                        .observe(&mut writer, black_box(&context), metadata, stamp)
                        .ok(),
                );
                black_box(collector.take());
            });
        });
    }
    group.finish();
}

/// Deterministic SplitMix64 generator for benchmark trace and span ids.
/// Produces non-zero words so `Sampler::decide` never rejects a zero id and
/// both the default and opt-in `TraceAgent` receive identical inputs.
struct DeterministicRandom {
    state: u64,
}

impl DeterministicRandom {
    const SEED: u64 = 0x517c_c1b7_2722_0a95;

    const fn new() -> Self {
        Self { state: Self::SEED }
    }

    fn next_nonzero(&mut self) -> u64 {
        // Modular arithmetic is the definition of SplitMix64 (rules/global_rules.md).
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let word = z ^ (z >> 31);
        if word == 0 { 1 } else { word }
    }
}

impl RandomSource for DeterministicRandom {
    fn fill(&mut self, words: &mut [u64]) -> io::Result<()> {
        for word in words {
            *word = self.next_nonzero();
        }
        Ok(())
    }
}

const SAMPLING_BENCH_DOMAIN: u64 = 1;
const SAMPLING_BENCH_FRAME_STRIDE: u64 = 64;
const SAMPLING_BENCH_JOURNAL_CAPACITY: usize = 64;
const SAMPLING_BENCH_DROP_RANGES: usize = 4;
const SAMPLING_BENCH_CADENCE: u32 = 16;
const SAMPLING_BENCH_PENDING_DEPTH: usize = 16;
const SAMPLING_BENCH_ROOT_ID_WORDS: usize = 3;
const SAMPLING_BENCH_CHILD_ID_WORDS: usize = 1;
const SAMPLING_BENCH_OCCUPIED_ID_WORDS: usize = SAMPLING_BENCH_ROOT_ID_WORDS
    + (SAMPLING_BENCH_PENDING_DEPTH - 1) * SAMPLING_BENCH_CHILD_ID_WORDS;
const SAMPLING_BENCH_DEPTH_ONE_BATCH_CYCLES_USIZE: usize = 1024;
const SAMPLING_BENCH_DEPTH_ONE_BATCH_CYCLES: u64 = 1024;
const SAMPLING_BENCH_OCCUPIED_BATCH_CYCLES_USIZE: usize = 170;
const SAMPLING_BENCH_OCCUPIED_BATCH_CYCLES: u64 = 170;
const SAMPLING_BENCH_ID_WORDS: usize =
    SAMPLING_BENCH_DEPTH_ONE_BATCH_CYCLES_USIZE * SAMPLING_BENCH_ROOT_ID_WORDS;
const SAMPLING_BENCH_SMALL_TAIL_CYCLES: u64 = 3;

const _: () = {
    assert!(SAMPLING_BENCH_PENDING_DEPTH == 16);
    assert!(SAMPLING_BENCH_PENDING_DEPTH < SAMPLING_BENCH_JOURNAL_CAPACITY);
    assert!(SAMPLING_BENCH_OCCUPIED_ID_WORDS == 18);
    assert!(SAMPLING_BENCH_ID_WORDS == 1024 * 3);
    assert!(
        SAMPLING_BENCH_OCCUPIED_BATCH_CYCLES_USIZE * SAMPLING_BENCH_OCCUPIED_ID_WORDS
            <= SAMPLING_BENCH_ID_WORDS
    );
    assert!(
        (SAMPLING_BENCH_OCCUPIED_BATCH_CYCLES_USIZE + 1) * SAMPLING_BENCH_OCCUPIED_ID_WORDS
            > SAMPLING_BENCH_ID_WORDS
    );
    assert!(SAMPLING_BENCH_SMALL_TAIL_CYCLES > 0);
    assert!(SAMPLING_BENCH_SMALL_TAIL_CYCLES < SAMPLING_BENCH_DEPTH_ONE_BATCH_CYCLES);
    assert!(SAMPLING_BENCH_SMALL_TAIL_CYCLES < SAMPLING_BENCH_OCCUPIED_BATCH_CYCLES);
};

const SAMPLING_BENCH_OBSERVER: ObserverId = ObserverId {
    driver: [1, 2],
    journal: SAMPLING_BENCH_DOMAIN,
};

const SAMPLING_BENCH_CONTEXT: PublishContext = PublishContext {
    publication: PublicationIdentity {
        driver: [1, 2],
        registration: 3,
        stream_id: 10,
        session_id: 4,
        incarnation: 1,
    },
    lane: Lane::ZERO,
};

#[derive(Clone, Copy)]
enum PublishWorkload {
    /// Depth 1: `ops_per_cycle` root publishes per cycle (`1` selected,
    /// `ops_per_cycle - 1` unselected), each selected publish committed and
    /// drained immediately.
    DepthOne {
        policy: Sampling,
        ops_per_cycle: u32,
    },
    /// Realistic worst-case non-evicting occupied table: 1 root followed by 15
    /// chained children (all 16 pending slots occupied before commit),
    /// committed and drained in reverse order (slot 15 down to slot 0).
    OccupiedReverseCommit { policy: Sampling },
}

impl PublishWorkload {
    const fn policy(self) -> Sampling {
        match self {
            Self::DepthOne { policy, .. } | Self::OccupiedReverseCommit { policy } => policy,
        }
    }

    const fn batch_cycles(self) -> u64 {
        match self {
            Self::DepthOne { .. } => SAMPLING_BENCH_DEPTH_ONE_BATCH_CYCLES,
            Self::OccupiedReverseCommit { .. } => SAMPLING_BENCH_OCCUPIED_BATCH_CYCLES,
        }
    }

    fn expected_counts(self, cycles: u64) -> (u64, u64) {
        match self {
            Self::DepthOne {
                policy,
                ops_per_cycle,
            } => {
                let total_ops = cycles
                    .checked_mul(u64::from(ops_per_cycle))
                    .unwrap_or_else(|| std::process::abort());
                let expected_selected = match policy {
                    Sampling::All => total_ops,
                    Sampling::Sampled(n) => total_ops.div_ceil(u64::from(n.get())),
                    Sampling::Off => 0,
                };
                let expected_unselected = total_ops
                    .checked_sub(expected_selected)
                    .unwrap_or_else(|| std::process::abort());
                if expected_selected != cycles {
                    std::process::abort();
                }
                (expected_selected, expected_unselected)
            }
            Self::OccupiedReverseCommit { policy } => {
                if policy != Sampling::All {
                    std::process::abort();
                }
                let depth = u64::try_from(SAMPLING_BENCH_PENDING_DEPTH)
                    .unwrap_or_else(|_| std::process::abort());
                let expected_selected = cycles
                    .checked_mul(depth)
                    .unwrap_or_else(|| std::process::abort());
                (expected_selected, 0)
            }
        }
    }
}

#[derive(Clone, Copy)]
struct PendingPublish {
    ext: TraceExtension,
    position: u64,
    expected_trace_id: [u64; 2],
    expected_parent_span_id: u64,
    is_root: bool,
}

impl PendingPublish {
    const EMPTY: Self = Self {
        ext: TraceExtension {
            extension_flags: 0,
            trace_id: [0, 0],
            span_id: 0,
            parent_span_id: 0,
            message_id: 0,
        },
        position: 0,
        expected_trace_id: [0, 0],
        expected_parent_span_id: 0,
        is_root: false,
    };
}

trait TimedCollector {
    fn drain_one(&mut self, expected_sampling: Option<PublishSampling>) -> bool;
    fn is_empty(&mut self) -> bool;
    fn check_losses(&mut self, expected_stored: u64);
}

impl TimedCollector for TraceCollector {
    #[inline]
    fn drain_one(&mut self, _expected_sampling: Option<PublishSampling>) -> bool {
        if let Collected::Record {
            sequence,
            gap: None,
            record,
            ..
        } = self.take()
        {
            black_box((sequence, record));
            true
        } else {
            false
        }
    }

    fn is_empty(&mut self) -> bool {
        matches!(self.take(), Collected::Empty)
    }

    fn check_losses(&mut self, expected_stored: u64) {
        let losses = self.losses();
        if losses.attempted != expected_stored
            || losses.stored != expected_stored
            || !losses.ranges.is_empty()
        {
            std::process::abort();
        }
    }
}

impl TimedCollector for SamplingTraceCollector {
    #[inline]
    fn drain_one(&mut self, expected_sampling: Option<PublishSampling>) -> bool {
        if let CollectedWithSampling::Record {
            sequence,
            gap: None,
            record,
            sampling,
            words,
            ..
        } = self.take()
            && sampling == expected_sampling
        {
            black_box((sequence, record, sampling, words));
            true
        } else {
            false
        }
    }

    fn is_empty(&mut self) -> bool {
        matches!(self.take(), CollectedWithSampling::Empty)
    }

    fn check_losses(&mut self, expected_stored: u64) {
        let losses = self.losses();
        if losses.attempted != expected_stored
            || losses.stored != expected_stored
            || !losses.ranges.is_empty()
        {
            std::process::abort();
        }
    }
}

fn build_trace_agent(
    policy: Sampling,
    writer: TraceWriter,
    opt_in: bool,
) -> TraceAgent<DeterministicRandom, MonotonicClock> {
    let ids = BufferedIds::new(SAMPLING_BENCH_ID_WORDS, DeterministicRandom::new())
        .unwrap_or_else(|_| std::process::abort());
    let clock = MonotonicClock::new(SAMPLING_BENCH_DOMAIN);
    if opt_in {
        TraceAgent::new_with_sampling_evidence(policy, ids, clock, writer)
    } else {
        TraceAgent::new(policy, ids, clock, writer)
    }
}

fn expected_sampling_pair(
    policy: Sampling,
    opt_in: bool,
) -> (Option<PublishSampling>, Option<PublishSampling>) {
    if opt_in {
        let root = PublishSampling::new(policy, SamplingClass::RootSelected)
            .unwrap_or_else(|_| std::process::abort());
        let child = PublishSampling::new(policy, SamplingClass::ChildForced)
            .unwrap_or_else(|_| std::process::abort());
        (Some(root), Some(child))
    } else {
        (None, None)
    }
}

fn assert_agent_accounting(
    agent: &TraceAgent<DeterministicRandom, MonotonicClock>,
    expected_selected: u64,
    opt_in: bool,
) {
    let expected_counts = AgentCounts {
        stored: expected_selected,
        dropped: 0,
        refused: 0,
        overflowed: None,
    };
    if agent.counts() != expected_counts {
        std::process::abort();
    }
    let expected_evidence = opt_in.then_some(SamplingEvidenceCounts::default());
    if agent.sampling_evidence_counts() != expected_evidence {
        std::process::abort();
    }
}

fn publish_occupied_wave(
    agent: &mut TraceAgent<DeterministicRandom, MonotonicClock>,
    context: &PublishContext,
    pending: &mut [PendingPublish; SAMPLING_BENCH_PENDING_DEPTH],
    position: &mut u64,
) {
    let mut parent: Option<TraceExtension> = None;
    for (slot_index, slot) in pending.iter_mut().enumerate() {
        let Some(ext) = agent.on_publish(parent.as_ref(), black_box(context)) else {
            std::process::abort();
        };
        let (expected_trace_id, expected_parent_span_id, is_root) = if slot_index == 0 {
            if ext.trace_id == [0, 0] || ext.span_id == 0 || ext.parent_span_id != 0 {
                std::process::abort();
            }
            (ext.trace_id, 0, true)
        } else {
            let Some(prev) = parent else {
                std::process::abort();
            };
            if ext.trace_id != prev.trace_id
                || ext.parent_span_id != prev.span_id
                || ext.span_id == 0
                || ext.span_id == prev.span_id
            {
                std::process::abort();
            }
            (prev.trace_id, prev.span_id, false)
        };
        *slot = PendingPublish {
            ext,
            position: *position,
            expected_trace_id,
            expected_parent_span_id,
            is_root,
        };
        parent = Some(ext);
        *position = position
            .checked_add(SAMPLING_BENCH_FRAME_STRIDE)
            .unwrap_or_else(|| std::process::abort());
    }
}

fn verify_lossless_record(
    collector: &mut SamplingTraceCollector,
    entry: &PendingPublish,
    expected_sampling: Option<PublishSampling>,
    expected_version: u64,
    opt_in: bool,
) {
    let CollectedWithSampling::Record {
        gap: None,
        record,
        sampling,
        collected,
        words,
        ..
    } = collector.take()
    else {
        std::process::abort();
    };
    let Some(head) = words.first().copied() else {
        std::process::abort();
    };
    if (head & 0xFF) != expected_version {
        std::process::abort();
    }
    if !opt_in
        && words
            .get(16..22)
            .is_none_or(|tail| tail.iter().any(|word| *word != 0))
    {
        std::process::abort();
    }
    let Ok((raw_record, raw_sampling, raw_collected)) = decode_record_with_sampling(&words) else {
        std::process::abort();
    };
    if raw_record != record || raw_sampling != sampling || raw_collected != collected {
        std::process::abort();
    }
    if record.point != Point::Publish
        || record.root != entry.is_root
        || record.publication != PublicationId::from(SAMPLING_BENCH_CONTEXT.publication)
        || record.lane != SAMPLING_BENCH_CONTEXT.lane.get()
        || record.position != entry.position
        || record.ids != TraceIds::from(entry.ext)
        || record.ids.trace_id != entry.expected_trace_id
        || record.ids.parent_span_id != entry.expected_parent_span_id
        || sampling != expected_sampling
    {
        std::process::abort();
    }
    if !entry.is_root
        && (record.ids.span_id == 0 || record.ids.span_id == entry.expected_parent_span_id)
    {
        std::process::abort();
    }
}

/// Verifies out of the timed loop, via the lossless `SamplingTraceCollector`
/// raw-word control path, that the selected case emits the exact expected wire
/// layout (layout version 3 with zero tail words and no sampling declaration
/// for the default agent; layout version 5 with the exact `PublishSampling`
/// declaration for `RootSelected` and `ChildForced` on the opt-in agent),
/// preserves policy cadence and exact parent propagation across untimed
/// `maintain()` refills, stores and drains every selected publish, and leaves
/// zero drops, refusals, evictions or evidence misses. Fails closed on any
/// mismatch.
fn verify_publish_path_cycles(workload: PublishWorkload, cycles: u64, opt_in: bool) {
    let policy = workload.policy();
    let (expected_selected, expected_unselected) = workload.expected_counts(cycles);
    let (expected_root_sampling, expected_child_sampling) = expected_sampling_pair(policy, opt_in);
    let expected_version = if opt_in {
        u64::from(RECORD_VERSION_5)
    } else {
        u64::from(RECORD_VERSION)
    };

    let (writer, collector) = trace_journal(
        SAMPLING_BENCH_JOURNAL_CAPACITY,
        SAMPLING_BENCH_DROP_RANGES,
        SAMPLING_BENCH_OBSERVER,
        SAMPLING_BENCH_DOMAIN,
    )
    .unwrap_or_else(|_| std::process::abort());
    let mut collector = collector.into_sampling_collector();
    let mut agent = build_trace_agent(policy, writer, opt_in);
    let mut pending = [PendingPublish::EMPTY; SAMPLING_BENCH_PENDING_DEPTH];

    let mut selected = 0u64;
    let mut unselected = 0u64;
    let mut drained = 0u64;
    let mut position = 0u64;
    let mut remaining = cycles;

    while remaining > 0 {
        let batch_cycles = remaining.min(workload.batch_cycles());

        match workload {
            PublishWorkload::DepthOne { ops_per_cycle, .. } => {
                let batch_ops = batch_cycles
                    .checked_mul(u64::from(ops_per_cycle))
                    .unwrap_or_else(|| std::process::abort());
                for _ in 0..batch_ops {
                    if let Some(ext) = agent.on_publish(None, &SAMPLING_BENCH_CONTEXT) {
                        let entry = PendingPublish {
                            ext,
                            position,
                            expected_trace_id: ext.trace_id,
                            expected_parent_span_id: 0,
                            is_root: true,
                        };
                        let committed = Committed {
                            publication: SAMPLING_BENCH_CONTEXT.publication,
                            lane: SAMPLING_BENCH_CONTEXT.lane,
                            position,
                        };
                        position = position
                            .checked_add(SAMPLING_BENCH_FRAME_STRIDE)
                            .unwrap_or_else(|| std::process::abort());
                        agent.on_committed(&ext, &committed);
                        verify_lossless_record(
                            &mut collector,
                            &entry,
                            expected_root_sampling,
                            expected_version,
                            opt_in,
                        );
                        selected = selected
                            .checked_add(1)
                            .unwrap_or_else(|| std::process::abort());
                        drained = drained
                            .checked_add(1)
                            .unwrap_or_else(|| std::process::abort());
                    } else {
                        unselected = unselected
                            .checked_add(1)
                            .unwrap_or_else(|| std::process::abort());
                    }
                }
            }
            PublishWorkload::OccupiedReverseCommit { .. } => {
                for _ in 0..batch_cycles {
                    publish_occupied_wave(
                        &mut agent,
                        &SAMPLING_BENCH_CONTEXT,
                        &mut pending,
                        &mut position,
                    );
                    for entry in pending.iter().rev() {
                        let committed = Committed {
                            publication: SAMPLING_BENCH_CONTEXT.publication,
                            lane: SAMPLING_BENCH_CONTEXT.lane,
                            position: entry.position,
                        };
                        agent.on_committed(&entry.ext, &committed);
                        let expected_sampling = if entry.is_root {
                            expected_root_sampling
                        } else {
                            expected_child_sampling
                        };
                        verify_lossless_record(
                            &mut collector,
                            entry,
                            expected_sampling,
                            expected_version,
                            opt_in,
                        );
                        selected = selected
                            .checked_add(1)
                            .unwrap_or_else(|| std::process::abort());
                        drained = drained
                            .checked_add(1)
                            .unwrap_or_else(|| std::process::abort());
                    }
                }
            }
        }

        remaining = remaining
            .checked_sub(batch_cycles)
            .unwrap_or_else(|| std::process::abort());
        if remaining > 0 {
            agent.maintain();
        }
    }

    if selected != expected_selected
        || unselected != expected_unselected
        || drained != expected_selected
    {
        std::process::abort();
    }
    if !collector.is_empty() {
        std::process::abort();
    }
    assert_agent_accounting(&agent, expected_selected, opt_in);
    collector.check_losses(expected_selected);
}

fn verify_publish_path_format(workload: PublishWorkload, opt_in: bool) {
    // Validate both a small tail within one batch and a run that crosses a
    // batch boundary (exercising untimed `maintain()` refill and trailing tail).
    let boundary_cycles = workload
        .batch_cycles()
        .checked_add(SAMPLING_BENCH_SMALL_TAIL_CYCLES)
        .unwrap_or_else(|| std::process::abort());
    verify_publish_path_cycles(workload, SAMPLING_BENCH_SMALL_TAIL_CYCLES, opt_in);
    verify_publish_path_cycles(workload, boundary_cycles, opt_in);
}

fn run_timed_publish_path<C: TimedCollector>(
    workload: PublishWorkload,
    iterations: u64,
    opt_in: bool,
    mut agent: TraceAgent<DeterministicRandom, MonotonicClock>,
    mut collector: C,
) -> Duration {
    let policy = workload.policy();
    let (expected_selected, expected_unselected) = workload.expected_counts(iterations);
    if expected_selected
        .checked_mul(SAMPLING_BENCH_FRAME_STRIDE)
        .is_none()
    {
        std::process::abort();
    }
    let (expected_root_sampling, expected_child_sampling) = expected_sampling_pair(policy, opt_in);
    let context = SAMPLING_BENCH_CONTEXT;
    let mut pending = [PendingPublish::EMPTY; SAMPLING_BENCH_PENDING_DEPTH];

    let mut selected = 0u64;
    let mut unselected = 0u64;
    let mut drained = 0u64;
    let mut position = 0u64;
    let mut elapsed = Duration::ZERO;
    let mut remaining = iterations;

    while remaining > 0 {
        let batch_cycles = remaining.min(workload.batch_cycles());

        let started = Instant::now();
        match workload {
            PublishWorkload::DepthOne { ops_per_cycle, .. } => {
                let batch_ops = batch_cycles
                    .checked_mul(u64::from(ops_per_cycle))
                    .unwrap_or_else(|| std::process::abort());
                for _ in 0..batch_ops {
                    if let Some(ext) = agent.on_publish(None, black_box(&context)) {
                        let committed = Committed {
                            publication: context.publication,
                            lane: context.lane,
                            position,
                        };
                        agent.on_committed(black_box(&ext), black_box(&committed));
                        if collector.drain_one(expected_root_sampling)
                            && let Some(next) = drained.checked_add(1)
                        {
                            drained = next;
                        }
                        if let Some(next) = selected.checked_add(1) {
                            selected = next;
                        }
                        if let Some(next) = position.checked_add(SAMPLING_BENCH_FRAME_STRIDE) {
                            position = next;
                        }
                    } else if let Some(next) = unselected.checked_add(1) {
                        unselected = next;
                    }
                }
            }
            PublishWorkload::OccupiedReverseCommit { .. } => {
                for _ in 0..batch_cycles {
                    publish_occupied_wave(&mut agent, &context, &mut pending, &mut position);
                    for entry in pending.iter().rev() {
                        let committed = Committed {
                            publication: context.publication,
                            lane: context.lane,
                            position: entry.position,
                        };
                        agent.on_committed(black_box(&entry.ext), black_box(&committed));
                        let expected_sampling = if entry.is_root {
                            expected_root_sampling
                        } else {
                            expected_child_sampling
                        };
                        if collector.drain_one(expected_sampling)
                            && let Some(next) = drained.checked_add(1)
                        {
                            drained = next;
                        }
                        if let Some(next) = selected.checked_add(1) {
                            selected = next;
                        }
                    }
                }
            }
        }
        elapsed = elapsed
            .checked_add(started.elapsed())
            .unwrap_or_else(|| std::process::abort());

        remaining = remaining
            .checked_sub(batch_cycles)
            .unwrap_or_else(|| std::process::abort());
        if remaining > 0 {
            // Refill the fixed-size deterministic id buffer outside the timed
            // interval so working-set size stays constant across Criterion
            // sample sizes without altering cadence.
            agent.maintain();
        }
    }

    // Check all counts, terminal drain completeness and evidence accounting out
    // of the timed loop; fail closed on any drop, refusal, eviction or miss.
    if selected != expected_selected
        || unselected != expected_unselected
        || drained != expected_selected
    {
        std::process::abort();
    }
    if !collector.is_empty() {
        std::process::abort();
    }
    assert_agent_accounting(&agent, expected_selected, opt_in);
    collector.check_losses(expected_selected);

    elapsed
}

fn bench_trace_publish_path(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    name: &str,
    workload: PublishWorkload,
    opt_in: bool,
) {
    let mut verified = false;
    group.bench_function(name, move |b| {
        if !verified {
            verified = true;
            verify_publish_path_format(workload, opt_in);
        }
        b.iter_custom(|iterations| {
            let (writer, collector) = trace_journal(
                SAMPLING_BENCH_JOURNAL_CAPACITY,
                SAMPLING_BENCH_DROP_RANGES,
                SAMPLING_BENCH_OBSERVER,
                SAMPLING_BENCH_DOMAIN,
            )
            .unwrap_or_else(|_| std::process::abort());
            let agent = build_trace_agent(workload.policy(), writer, opt_in);
            if opt_in {
                run_timed_publish_path(
                    workload,
                    iterations,
                    true,
                    agent,
                    collector.into_sampling_collector(),
                )
            } else {
                run_timed_publish_path(workload, iterations, false, agent, collector)
            }
        });
    });
}

/// Combined producer plus collector publish path (`on_publish`, `on_committed`
/// with matching publication and lane identity, and collector drain) comparing
/// the default layout version 3 `TraceAgent::new` against the opt-in layout
/// version 5 `TraceAgent::new_with_sampling_evidence` under identical
/// deterministic inputs and fixed-size `BufferedIds` (karyos#1460).
///
/// Measured boundary (reported only; no arbitrary baselines subtracted):
/// - Each timed interval includes per-batch `Instant::now()` / `elapsed()`
///   timer overhead and the full producer plus collector drain work for that
///   batch.
/// - `TraceAgent::maintain()` refills the fixed-size id buffer between batches
///   outside the timed interval, which keeps working-set size constant across
///   Criterion sample sizes while leaving possible cache effects at batch
///   boundaries.
/// - The default layout version 3 cases use the legacy opaque
///   `TraceCollector::take` drain (`Collected`), whereas the opt-in layout
///   version 5 cases use the lossless `SamplingTraceCollector::take` drain via
///   `TraceCollector::into_sampling_collector` (`CollectedWithSampling`),
///   retaining `PublishSampling` and the intact raw journal words.
/// - Benchmark-specific lossless verification (small tail plus full batch and
///   tail across an untimed refill) runs once when a case is selected, never
///   during registration for unrelated Criterion filters.
fn trace_sampling_evidence_publish_path(c: &mut Criterion) {
    {
        let workload = PublishWorkload::DepthOne {
            policy: Sampling::All,
            ops_per_cycle: 1,
        };
        let mut group = c.benchmark_group(
            "trace agent publish path (producer plus collector), sampling all (per 1 publish)",
        );
        group.throughput(Throughput::Elements(1));
        bench_trace_publish_path(&mut group, "default v3", workload, false);
        bench_trace_publish_path(&mut group, "opt-in v5 sampling evidence", workload, true);
        group.finish();
    }
    {
        let cadence =
            NonZeroU32::new(SAMPLING_BENCH_CADENCE).unwrap_or_else(|| std::process::abort());
        let workload = PublishWorkload::DepthOne {
            policy: Sampling::Sampled(cadence),
            ops_per_cycle: SAMPLING_BENCH_CADENCE,
        };
        let mut group = c.benchmark_group(
            "trace agent publish path (producer plus collector), sampled 1 in 16 (per 16 publishes, 1 selected + 15 unselected)",
        );
        group.throughput(Throughput::Elements(u64::from(SAMPLING_BENCH_CADENCE)));
        bench_trace_publish_path(&mut group, "default v3", workload, false);
        bench_trace_publish_path(&mut group, "opt-in v5 sampling evidence", workload, true);
        group.finish();
    }
    {
        let workload = PublishWorkload::OccupiedReverseCommit {
            policy: Sampling::All,
        };
        let mut group = c.benchmark_group(
            "trace agent publish path (producer plus collector), occupied table 16 pending reverse commit (per 16 publishes, 1 root + 15 children)",
        );
        group.throughput(Throughput::Elements(
            u64::try_from(SAMPLING_BENCH_PENDING_DEPTH).unwrap_or_else(|_| std::process::abort()),
        ));
        bench_trace_publish_path(&mut group, "default v3", workload, false);
        bench_trace_publish_path(&mut group, "opt-in v5 sampling evidence", workload, true);
        group.finish();
    }
}

// criterion 0.7's `criterion_group!` generates an undocumented public
// function, which the workspace `missing_docs` lint would reject.
#[allow(
    missing_docs,
    reason = "criterion_group! generates an undocumented pub fn"
)]
mod group {
    use super::{
        conflation_write_poll, journal_history_page, rate_serve, term_copies,
        trace_application_point, trace_decisions, trace_export_page,
        trace_sampling_evidence_publish_path,
    };
    criterion::criterion_group!(
        benches,
        conflation_write_poll,
        trace_decisions,
        term_copies,
        trace_export_page,
        journal_history_page,
        trace_application_point,
        rate_serve,
        trace_sampling_evidence_publish_path
    );
}
use group::benches;
criterion_main!(benches);
