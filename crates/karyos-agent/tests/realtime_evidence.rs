// SPDX-License-Identifier: Apache-2.0

//! A host trace time becomes Unix time, end to end (Linux; karyos#1726,
//! quantstratum-docs: karyos/adr/0153-the-driver-measures-realtime-for-its-trace-times.md):
//! a remote client records a `Publish` with the host clock, the driver drains
//! it and measures its own clock against realtime, and a consumer that reads
//! nothing but the agent's `trace-export` and `trace-calibrations` pages
//! resolves it. The consumer never reads a clock of its own for that. The
//! realtime readings here only check the answer.

#![cfg(target_os = "linux")]
// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use karyos_agent::api::{
    AttachEndReason, CalibrationCollection, CalibrationEntry, CalibrationPage, ExportJournal,
};
use karyos_agent::{Agent, AgentConfig};
use karyos_client::ipc::{RemoteClient, attach};
use karyos_client::{ClientJournal, Outcome};
use karyos_driver::{
    DriverConfig, EmbeddedDriver, IpcConfig, LossPolicy, StreamConfig, SystemClock,
};
use karyos_protocol::cnc::StreamKey;
use karyos_protocol::journal::Stamp;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode};
use karyos_sys::record_journal::JournalLayout;
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;
use karyos_sys::term_bytes::SharedTerms;
use karyos_sys::trace_mirror::TimeNamespace;
use karyos_trace::clocks::realtime::{
    Collection, EvidencePage, JournalFacts, JournalTable, Missing, NumberedRecord,
    RealtimeEvidence, RealtimeInterval, RealtimePages, RealtimeRecord, RealtimeUnavailable,
    SourceInterval, Unbound, WriterNamespace,
};
use karyos_trace::clocks::{Calibration, ClockKey, Observation};
use karyos_trace::record::decode_record;
use karyos_trace::{
    ClockProvenance, HostMonotonicClock, ObserverId, Point, PublicationId, RECORD_WORDS,
    TraceClock, TraceIds, TraceRecord, TraceWriter, trace_writer,
};

use common::Spawned;

/// The child of the namespace test: the admission directory.
const CHILD: &str = "KARYOS_REALTIME_CHILD";
/// The child of the namespace test: the publication as
/// `driver high:driver low:stream registration:incarnation`.
const IDENTITY: &str = "KARYOS_REALTIME_IDENTITY";
/// How far the other namespace's `CLOCK_MONOTONIC` is ahead.
const AHEAD_SECONDS: u64 = 1_000_000;

/// How far apart the realtime readings around a publication may be.
const BRACKET: i128 = 5_000_000;

/// How wide the Unix interval of a publication may be. An answer that is wrong
/// by more than this and [`BRACKET`] together cannot touch the readings.
const WIDEST: i128 = 20_000_000;

const KEY: StreamKey = StreamKey {
    stream_id: 5,
    session_id: 1,
};

type IpcDriver = EmbeddedDriver<SharedTerms>;
type Answer = Result<RealtimeInterval, RealtimeUnavailable>;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn unix_ns() -> i128 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i128::try_from(since.as_nanos()).unwrap()
}

/// A driver with the stream [`KEY`], its publication's identity, and an agent
/// attached to it.
fn attached(name: &str) -> (IpcDriver, PublicationId, Agent, PathBuf) {
    let dir = std::env::temp_dir().join(format!("karyos-rt-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut driver = EmbeddedDriver::with_ipc(
        DriverConfig::default(),
        IpcConfig {
            dir: dir.clone(),
            max_pending_hellos: 4,
            hello_timeout: 5_000_000_000,
            max_outbound_per_client: 16,
            fetch_deadline: 30_000_000_000,
            max_exports_per_client: 32,
            max_fetches_per_client: 4,
            max_regions_per_fetch: 4,
            max_fetch_bytes: 1 << 30,
            max_tools: karyos_driver::DEFAULT_MAX_TOOLS,
            client_send_buffer: None,
        },
        Box::new(SystemClock::new()),
    )
    .unwrap();
    let stream = driver
        .add_stream(StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: KEY.session_id,
                stream_id: KEY.stream_id,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: false,
            on_required_loss: LossPolicy::Hold,
            conflation: None,
        })
        .unwrap();
    let publication = PublicationId::from(driver.trace_identity(stream).unwrap());
    let mut agent =
        Agent::new(AgentConfig::new(vec![dir.clone()]).with_attach_timeout(Duration::from_secs(5)));
    serve_while(&mut driver, || agent.refresh());
    (driver, publication, agent, dir)
}

/// Serves the driver while `work` runs on another thread.
fn serve_while<R: Send>(driver: &mut IpcDriver, work: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|scope| {
        let handle = scope.spawn(work);
        serve_until(driver, || handle.is_finished());
        handle.join().unwrap()
    })
}

fn serve_until(driver: &mut IpcDriver, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(30), "timed out");
        let _ = driver.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// The next completion that `of` takes.
fn completion<R>(client: &mut RemoteClient, of: impl Fn(Outcome) -> Option<R>) -> R {
    let start = Instant::now();
    let mut found = None;
    while found.is_none() {
        assert!(start.elapsed() < Duration::from_secs(10), "no answer");
        let _ = client.poll(usize::MAX, |completion| found = of(completion.outcome));
        std::thread::yield_now();
    }
    found.unwrap()
}

/// A journal of a new publication of [`KEY`], its clock declared as
/// `provenance`.
fn journal(client: &mut RemoteClient, provenance: ClockProvenance) -> ClientJournal {
    let _ = client.add_publication(KEY, false).unwrap();
    let registration = completion(client, |outcome| match outcome {
        Outcome::Fetchable(grant) => Some(grant.registration),
        _ => None,
    });
    let layout = JournalLayout {
        capacity: 16,
        payload_words: RECORD_WORDS,
        drop_ranges: 2,
    };
    let _ = client
        .trace_journal(layout, registration, provenance.word())
        .unwrap();
    let fetchable = completion(client, |outcome| match outcome {
        Outcome::FetchableJournal(journal) => Some(journal),
        _ => None,
    });
    client.take_journal(&fetchable).unwrap()
}

/// A client's trace of its own publication.
struct Publisher {
    writer: TraceWriter,
    publication: PublicationId,
    clock: HostMonotonicClock,
}

impl Publisher {
    fn new(journal: ClientJournal, publication: PublicationId) -> Self {
        let (number, raw) = journal.into_parts();
        let observer = ObserverId {
            driver: publication.driver,
            journal: number,
        };
        Self {
            writer: trace_writer(raw, observer, 1).unwrap(),
            publication,
            clock: HostMonotonicClock::new(1),
        }
    }

    /// Records the `Publish` of a message at `position` with the host clock.
    fn publish(&mut self, position: u64) {
        let observed = self.clock.now();
        let record = TraceRecord {
            point: Point::Publish,
            publication: self.publication,
            lane: 0,
            position,
            ids: TraceIds {
                trace_id: [1, position],
                span_id: 1,
                parent_span_id: 0,
                message_id: position,
            },
            observed,
            subscriber: None,
            packet: None,
            network: None,
            root: true,
        };
        let collected = Stamp {
            time: observed.time,
            clock: observed.clock,
            epoch: observed.epoch,
        };
        let _ = self.writer.record(&record, collected).unwrap();
    }
}

/// What a consumer takes from the `trace-export` page that delivers the
/// `Publish` of `publication` at `position`: its time, and the driver's facts
/// about its journal.
fn published(
    driver: &mut IpcDriver,
    agent: &Agent,
    dir: &Path,
    publication: PublicationId,
    position: u64,
) -> (SourceInterval, JournalFacts) {
    let find = || {
        let page = agent.trace_export(dir, 0, 64, None).unwrap().unwrap();
        let found = page.records.iter().find_map(|exported| {
            let (record, _) = decode_record(exported.payload[..].try_into().unwrap()).unwrap();
            (record.position == position).then_some((exported.journal, record))
        });
        found.map(|(journal, record)| (page, journal, record))
    };
    serve_until(driver, || find().is_some());
    let (page, journal, record) = find().unwrap();
    // It is the record that the client wrote, of this driver.
    assert_eq!((record.point, record.root), (Point::Publish, true));
    assert_eq!((record.publication, record.lane), (publication, 0));
    assert_eq!(record.publication.driver, halves(page.epoch));
    assert_eq!(record.ids.trace_id, [1, position]);
    assert_eq!(record.subscriber, None);
    let observer = ObserverId {
        driver: halves(page.epoch),
        journal,
    };
    let [ExportJournal::Live(entry)] = &page.journals[..] else {
        panic!("one journal in the table, got {:?}", page.journals);
    };
    assert_eq!(entry.journal, journal);
    let table = JournalTable::Live {
        provenance: ClockProvenance::from_word(entry.provenance),
        namespace: match entry.time_namespace {
            TimeNamespace::Same => WriterNamespace::Same,
            TimeNamespace::Different => WriterNamespace::Different,
            TimeNamespace::Unknown => WriterNamespace::Unknown,
        },
    };
    let time = Observation {
        clock: ClockKey {
            observer,
            domain: record.observed.clock,
            epoch: record.observed.epoch,
        },
        time: record.observed.time,
        uncertainty: record.observed.uncertainty,
    };
    (
        SourceInterval::from(&time),
        JournalFacts { observer, table },
    )
}

/// The answer that the driver's exported words give for `time`, worked out
/// here from the one segment that covers all of it, and without the resolver.
/// `None` when no segment does.
fn expected(
    agent: &Agent,
    dir: &Path,
    instance: [u64; 2],
    time: &SourceInterval,
) -> Option<RealtimeInterval> {
    let page = agent.trace_calibrations(dir, 0, 64, None).unwrap().unwrap();
    assert_eq!((page.lost.len(), page.next), (0, page.head));
    let covering: Vec<_> = page
        .records
        .iter()
        .filter_map(|entry| match entry {
            CalibrationEntry::Segment { seq, words } => Some((*seq, *words)),
            _ => None,
        })
        .filter(|(_, words)| {
            i128::from(words[16]) <= time.low && time.high <= i128::from(words[17])
        })
        .collect();
    assert!(covering.len() <= 1, "{covering:?}");
    let (sequence, words) = *covering.first()?;
    let [high, low] = instance;
    // Version 1. From the driver's own clock: journal 0, domain 1, epoch 1. To
    // its realtime clock: journal 0, domain 2, and the realtime epoch.
    assert_eq!(words[..6], [1, high, low, 0, 1, 1]);
    assert_eq!(words[6..10], [high, low, 0, 2]);
    // The driver states no drift, and refers to the segment's first nanosecond.
    assert_eq!(words[14..16], [0, 0]);
    assert_eq!(words[11], words[16]);
    let offset = words[12].cast_signed();
    let around = i128::from(words[13]);
    Some(RealtimeInterval {
        low: i64::try_from(time.low + i128::from(offset) - around).unwrap(),
        high: i64::try_from(time.high + i128::from(offset) + around).unwrap(),
        calibration: Calibration {
            from: time.clock,
            to: ClockKey {
                observer: ObserverId {
                    driver: instance,
                    journal: 0,
                },
                domain: 2,
                epoch: words[10],
            },
            reference: words[11],
            offset,
            offset_uncertainty: words[13],
            drift: 0,
            drift_uncertainty: 0,
            valid_from: words[16],
            valid_to: words[17],
        },
        sequence,
    })
}

fn halves(epoch: u128) -> [u64; 2] {
    [(epoch >> 64) as u64, epoch as u64]
}

/// The next page of at most `count` records into `pages`.
fn read(agent: &Agent, dir: &Path, pages: &mut RealtimePages, count: usize) -> CalibrationPage {
    let page = agent
        .trace_calibrations(dir, pages.cursor(), count, None)
        .unwrap()
        .unwrap();
    let records: Vec<NumberedRecord> = page
        .records
        .iter()
        .map(|entry| match entry {
            CalibrationEntry::Segment { seq, words } => NumberedRecord {
                sequence: *seq,
                record: RealtimeRecord::Segment(Calibration::decode(words).unwrap()),
            },
            CalibrationEntry::Gap {
                seq,
                first,
                last,
                reason,
            } => NumberedRecord {
                sequence: *seq,
                record: RealtimeRecord::Gap {
                    first: *first,
                    last: *last,
                    reason: *reason,
                },
            },
            other => panic!("a record of a kind that no driver writes: {other:?}"),
        })
        .collect();
    pages
        .add(&EvidencePage {
            version: page.version,
            instance: halves(page.epoch),
            from: page.from,
            next: page.next,
            head: page.head,
            covered_to: page.covered_to,
            collection: match page.collection {
                CalibrationCollection::Running => Collection::Running,
                CalibrationCollection::Ended => Collection::Ended,
                CalibrationCollection::Unsupported => Collection::Unsupported,
                CalibrationCollection::NoDetector => Collection::NoDetector,
                other => panic!("a collection that no driver states: {other:?}"),
            },
            records: &records,
        })
        .unwrap();
    page
}

fn resolve(pages: &RealtimePages, facts: &JournalFacts, time: &SourceInterval) -> Answer {
    RealtimeEvidence::new(pages.snapshot())
        .unwrap()
        .resolve(facts, time)
}

/// A publication's time and what the test knows of it.
struct Placed {
    time: SourceInterval,
    facts: JournalFacts,
    /// Realtime readings right before and after it.
    before: i128,
    after: i128,
    answer: RealtimeInterval,
}

/// Publishes until one publication is good to check: its realtime readings are
/// at most [`BRACKET`] apart, one segment covers it, and its answer is at most
/// [`WIDEST`] wide. It can also lie on the edge of two, or where a busy host
/// left the driver without a reading: the answer is then that reason, and the
/// next publication is tried.
fn place(
    driver: &mut IpcDriver,
    agent: &Agent,
    dir: &Path,
    publisher: &mut Publisher,
    pages: &mut RealtimePages,
) -> Placed {
    for position in (0..30).map(|message| 64 * message) {
        let before = unix_ns();
        publisher.publish(position);
        let after = unix_ns();
        let (time, facts) = published(driver, agent, dir, publisher.publication, position);
        assert!(before <= after, "this host's clock was set back");
        if after - before > BRACKET {
            continue;
        }
        // The driver has not stated this time yet.
        assert_eq!(
            resolve(pages, &facts, &time),
            Err(RealtimeUnavailable::Pending)
        );
        serve_until(driver, || {
            let _ = read(agent, dir, pages, 16);
            resolve(pages, &facts, &time) != Err(RealtimeUnavailable::Pending)
        });
        let answer = resolve(pages, &facts, &time);
        let expected = expected(agent, dir, publisher.publication.driver, &time);
        let Some(expected) = expected else {
            assert!(
                matches!(
                    answer,
                    Err(RealtimeUnavailable::NotValid
                        | RealtimeUnavailable::Missing(Missing::Gap(_)))
                ),
                "{answer:?} without a segment that covers {time:?}"
            );
            continue;
        };
        assert_eq!(answer, Ok(expected));
        if i128::from(expected.high) - i128::from(expected.low) > WIDEST {
            continue;
        }
        return Placed {
            time,
            facts,
            before,
            after,
            answer: expected,
        };
    }
    panic!("no publication of 30 was good to check");
}

/// A publication gets the Unix time of the moment it was made, which two
/// realtime readings enclose, by the one segment that the driver exported for
/// it. Before the driver's record of that time it is pending. The same evidence
/// gives the same answer, also with later records and after the driver has
/// gone.
#[test]
fn a_publication_is_placed_in_unix_time() {
    let _serial = serial();
    let (mut driver, publication, mut agent, dir) = attached("place");
    let instance = halves(driver.instance().unwrap());
    let (client, mut publisher) = serve_while(&mut driver, || {
        let mut client = attach(&dir, Duration::from_secs(5), 16).unwrap();
        let journal = journal(&mut client, ClockProvenance::HostMonotonic);
        (client, Publisher::new(journal, publication))
    });
    let mut pages = RealtimePages::new(instance);
    // Reads one record a page and stops short of what there is.
    let mut slow = RealtimePages::new(instance);
    let Placed {
        time,
        facts,
        before,
        after,
        answer,
    } = place(&mut driver, &agent, &dir, &mut publisher, &mut pages);
    let (low, high) = (i128::from(answer.low), i128::from(answer.high));
    // The moment is somewhere between the readings and somewhere in the answer,
    // so the two overlap. Both are narrow, so this bounds the error.
    assert!(
        low <= after && before <= high,
        "[{low}, {high}] and the readings {before} and {after}"
    );

    // A replay of the kept evidence, and more of it.
    let kept = pages.clone();
    serve_until(&mut driver, || {
        read(&agent, &dir, &mut pages, 16).head > kept.cursor() + 1
    });
    assert_eq!(resolve(&kept, &facts, &time), Ok(answer));
    assert_eq!(resolve(&pages, &facts, &time), Ok(answer));

    // The driver ends. The last page of the reader that is up to date says so.
    // The slow one has read one record when the driver has gone.
    let page = read(&agent, &dir, &mut slow, 1);
    assert_eq!(page.next, 1);
    assert!(page.head > 1);
    serve_while(&mut driver, move || drop((publisher, client)));
    drop(driver);
    let last = read(&agent, &dir, &mut pages, 16);
    assert_eq!(last.collection, CalibrationCollection::Ended);
    assert_eq!(resolve(&pages, &facts, &time), Ok(answer));
    agent.refresh();
    assert!(agent.trace_calibrations(&dir, 1, 1, None).is_err());
    let previous = agent.view().drivers[0].attachment.previous.unwrap();
    assert_eq!(halves(previous.instance), instance);
    assert_eq!(previous.reason, AttachEndReason::DriverGone);
    slow.driver_ended();
    // A time that only the unread records state.
    let unread = i128::from(last.covered_to.unwrap());
    let unread = SourceInterval {
        low: unread,
        high: unread,
        ..time
    };
    assert_eq!(
        resolve(&slow, &facts, &unread),
        Err(RealtimeUnavailable::ExportLost)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A journal whose clock the client does not call the host clock gets a
/// reason, however good the evidence is.
#[test]
fn a_clock_that_is_not_the_hosts_gets_a_reason() {
    let _serial = serial();
    let (mut driver, publication, agent, dir) = attached("opaque");
    let client = serve_while(&mut driver, || {
        let mut client = attach(&dir, Duration::from_secs(5), 16).unwrap();
        let journal = journal(&mut client, ClockProvenance::Opaque);
        Publisher::new(journal, publication).publish(0);
        client
    });
    let (time, facts) = published(&mut driver, &agent, &dir, publication, 0);
    let mut pages = RealtimePages::new(halves(driver.instance().unwrap()));
    serve_until(&mut driver, || {
        let page = read(&agent, &dir, &mut pages, 16);
        page.covered_to.map(i128::from) >= Some(time.high)
    });
    assert_eq!(
        resolve(&pages, &facts, &time),
        Err(RealtimeUnavailable::Unbound(Unbound::Provenance))
    );
    serve_while(&mut driver, move || drop(client));
    drop(driver);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `unshare` into a time namespace whose `CLOCK_MONOTONIC` is
/// [`AHEAD_SECONDS`] ahead, without a privilege of this user.
fn in_another_time_namespace() -> Command {
    let mut command = Command::new("unshare");
    let _ = command
        .args(["--user", "--map-current-user", "--time", "--fork"])
        .args(["--monotonic", &AHEAD_SECONDS.to_string()])
        .arg("--kill-child");
    command
}

/// A client in another time namespace gets a reason and never a Unix time: its
/// `CLOCK_MONOTONIC` is not the driver's. It needs a host that lets this user
/// make a time namespace. Elsewhere it says so on a `KARYOS-SKIP` line and
/// returns, unless `KARYOS_TIMENS_REQUIRED` is set, when it fails: a job of
/// `.github/workflows/ci.yml` sets it, on a machine that permits it.
#[test]
fn a_client_in_another_time_namespace_gets_a_reason() {
    let _serial = serial();
    let probe = in_another_time_namespace().arg("true").output();
    let refused = match &probe {
        Ok(output) if output.status.success() => None,
        Ok(output) => Some(String::from_utf8_lossy(&output.stderr).trim().to_owned()),
        Err(error) => Some(error.to_string()),
    };
    if let Some(refused) = refused {
        assert!(
            std::env::var_os("KARYOS_TIMENS_REQUIRED").is_none(),
            "KARYOS_TIMENS_REQUIRED is set and this user cannot make a time namespace: {refused}"
        );
        // One write, on standard error directly: libtest keeps what a passing
        // test prints to itself.
        let line = format!(
            "KARYOS-SKIP host: {}: this user cannot make a time namespace here: {refused}\n",
            std::thread::current().name().unwrap_or("?")
        );
        let _ = std::io::stderr().write_all(line.as_bytes());
        return;
    }
    let (mut driver, publication, agent, dir) = attached("namespace");
    let identity = format!(
        "{}:{}:{}:{}",
        publication.driver[0],
        publication.driver[1],
        publication.registration,
        publication.incarnation
    );
    let mut child = Spawned(
        in_another_time_namespace()
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "child_publishes_and_exits", "--nocapture"])
            .env(CHILD, &dir)
            .env(IDENTITY, identity)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut status = None;
    serve_until(&mut driver, || {
        status = child.try_wait().unwrap();
        status.is_some()
    });
    assert!(status.unwrap().success());
    let (time, facts) = published(&mut driver, &agent, &dir, publication, 0);
    // The other clock is really another one.
    let here = i128::from(HostMonotonicClock::new(1).now().time);
    let ahead = i128::from(AHEAD_SECONDS) * 1_000_000_000;
    assert!(time.low > here + ahead / 2, "{} and {here}", time.low);
    let mut pages = RealtimePages::new(halves(driver.instance().unwrap()));
    serve_until(&mut driver, || read(&agent, &dir, &mut pages, 16).next > 0);
    assert_eq!(
        resolve(&pages, &facts, &time),
        Err(RealtimeUnavailable::Unbound(Unbound::OtherNamespace))
    );
    drop(driver);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs only as the child of
/// `a_client_in_another_time_namespace_gets_a_reason`: one `Publish` with this
/// namespace's clock.
#[test]
fn child_publishes_and_exits() {
    let Some(dir) = std::env::var_os(CHILD) else {
        return;
    };
    let words: Vec<u64> = std::env::var(IDENTITY)
        .unwrap()
        .split(':')
        .map(|word| word.parse().unwrap())
        .collect();
    let publication = PublicationId {
        driver: [words[0], words[1]],
        registration: words[2],
        stream_id: KEY.stream_id,
        session_id: KEY.session_id,
        incarnation: words[3],
    };
    let mut client = attach(Path::new(&dir), Duration::from_secs(5), 16).unwrap();
    let journal = journal(&mut client, ClockProvenance::HostMonotonic);
    Publisher::new(journal, publication).publish(0);
}
