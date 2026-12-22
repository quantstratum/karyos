// SPDX-License-Identifier: Apache-2.0

// The agent on the real disk: recordings start, end at the seal or a stop,
// are stopped in the catalog, and a restarted agent lists them.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::*;
use crate::catalog::StopReason;
use crate::disk::StdDisk;
use crate::recorder::{Frames, SourceError};

/// A recording stopped as recovered, sealed by the start that finds it
/// (ADR-0132; karyos#1391).
mod recovered;
/// A trace recording's time evidence (ADR-0117).
mod trace;
/// Catalog records a death left out of the integrity journal (karyos#1365).
mod unchained;

/// A source of `chunks` from `position`, sealed after them when `seal`,
/// revoked after them when `fail`.
#[derive(Default)]
struct Chunks {
    position: u64,
    chunks: VecDeque<Vec<u8>>,
    seal: bool,
    fail: bool,
    /// Reads nothing until set.
    gate: Option<Arc<AtomicBool>>,
    /// Set once every chunk was read.
    drained: Arc<AtomicBool>,
}

/// Waits until `flag` is set, at most five seconds.
fn wait(flag: &AtomicBool) {
    for _ in 0..5000 {
        if flag.load(Ordering::Acquire) {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("the source was not drained");
}

impl FrameSource for Chunks {
    fn position(&self) -> u64 {
        self.position
    }

    fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
        if self
            .gate
            .as_ref()
            .is_some_and(|gate| !gate.load(Ordering::Acquire))
        {
            return Ok(Frames::Pending);
        }
        let Some(chunk) = self.chunks.pop_front() else {
            self.drained.store(true, Ordering::Release);
            if self.fail {
                return Err(SourceError::Revoked);
            }
            return Ok(if self.seal {
                Frames::Sealed { at: self.position }
            } else {
                Frames::Pending
            });
        };
        let position = self.position;
        out[..chunk.len()].copy_from_slice(&chunk);
        self.position += chunk.len() as u64;
        Ok(Frames::Copied {
            position,
            len: chunk.len(),
            next: self.position,
        })
    }

    fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
        Ok(())
    }

    fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
        self.position = to;
        Ok(to)
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "karyos-archive-agent-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}

/// Releases the immutable attribute of the file at `path`, where the
/// local copy took it, so that the test may move or remove the file
/// (karyos#1434).
fn release_file(path: &std::path::Path) {
    #[cfg(target_os = "linux")]
    crate::integrity::copies::ImmutabilityBackend::release(
        &mut crate::integrity::copies::ImmutableAttribute,
        path,
    )
    .unwrap();
    #[cfg(not(target_os = "linux"))]
    let _ = path;
}

/// Releases the immutable attribute of each file in `dir`, as a purge or
/// a reconcile does before it changes them, where the test changes them
/// itself (karyos#1434).
fn release_dir(dir: &std::path::Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        release_file(&entry.unwrap().path());
    }
}

/// Puts the immutable attribute back on each of recording `id`'s data
/// files left in `dir`, where its local copy record says the attribute
/// applies: a purge releases a file only right before it removes it, so
/// the files a purge a crash cut short kept are still immutable
/// (karyos#1434).
fn enforce_kept(dir: &Path, id: u64) {
    #[cfg(target_os = "linux")]
    {
        use crate::integrity::copies::{
            CopyCatalog, Enforcement, ImmutabilityBackend as _, ImmutableAttribute,
        };
        let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
        let copies = CopyCatalog::open(StdDisk, dir, &mut journal).unwrap();
        let Some(retain_until_ns) = copies
            .current()
            .unwrap()
            .iter()
            .find(|copy| {
                copy.recording == id && copy.enforcement == Enforcement::ImmutableAttribute
            })
            .map(|copy| copy.retain_until_ns)
        else {
            return;
        };
        drop(copies);
        drop(journal);
        let prefix = format!("{id:016x}-");
        let mut kept = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !(name.starts_with(&prefix) && name.ends_with(".seg")) {
                continue;
            }
            assert_eq!(
                ImmutableAttribute.enforce(&path, retain_until_ns).unwrap(),
                Enforcement::ImmutableAttribute,
                "{name}"
            );
            kept += 1;
        }
        assert!(kept > 0, "the purge kept no data file of {id}");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (dir, id);
}

/// Removes a test's `dir`, first releasing the immutable attribute of each
/// of its files, which the local copy may have taken: no immutable file
/// is left on a persistent runner (karyos#1407).
fn remove_released(dir: &std::path::Path) {
    release_dir(dir);
    std::fs::remove_dir_all(dir).unwrap();
}

fn format() -> crate::catalog::StreamFormat {
    crate::catalog::StreamFormat {
        lane: karyos_sys::frame::Lane::ZERO,
        initial_term_id: 0,
        mtu: core::num::NonZeroU32::new(1408).unwrap(),
        source: crate::catalog::SourceIncarnation {
            driver: [1, 2],
            registration: 3,
            incarnation: 1,
        },
    }
}

fn start(source: Chunks) -> StartRecording {
    StartRecording {
        stream_id: 10,
        session_id: 3,
        channel: b"karyos:ipc".to_vec(),
        geometry: Geometry::new(4096, 8192).unwrap(),
        policy: SyncPolicy::PerSegment,
        mode: Mode::Required,
        format: format(),
        source: Box::new(source),
        origin: RecordedFrom::Local,
    }
}

/// A recording ends at its seal and is stopped in the catalog; another is
/// stopped by command; a restarted agent lists both, stopped.
#[test]
fn recordings_end_and_survive_a_restart() {
    let dir = temp_dir("restart");
    let config = AgentConfig {
        idle: Duration::from_millis(1),
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    let sealed = agent
        .start(start(Chunks {
            position: 0,
            chunks: vec![vec![1u8; 3000], vec![2u8; 3000], vec![3u8; 3000]].into(),
            seal: true,
            fail: false,
            gate: None,
            drained: Arc::default(),
        }))
        .unwrap();
    let event = agent.event(Duration::from_secs(5)).unwrap();
    assert_eq!(
        event,
        Event::Ended {
            id: sealed,
            ended: Ended {
                position: 9000,
                reason: StopReason::Normal,
                incomplete: false
            }
        }
    );
    let drained = Arc::new(AtomicBool::new(false));
    let open = agent
        .start(start(Chunks {
            position: 64,
            chunks: vec![vec![4u8; 100]].into(),
            seal: false,
            fail: false,
            gate: None,
            drained: Arc::clone(&drained),
        }))
        .unwrap();
    assert_ne!(open, sealed);
    // Once its source is drained, its duty recorded the chunk; the stop is
    // served before the next duty.
    wait(&drained);
    let ended = agent.stop(open).unwrap();
    assert_eq!(ended.position, 164);
    assert_eq!(ended.reason, StopReason::Stopped);
    assert!(matches!(
        agent.stop(open),
        Err(AgentError::NotRecording { .. })
    ));
    agent.shutdown().unwrap();

    let restarted = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    let recordings = restarted.recordings().unwrap();
    assert_eq!(recordings.len(), 2);
    assert_eq!(recordings[0].stop.unwrap().position, 9000);
    assert_eq!(recordings[1].start, 64);
    assert_eq!(recordings[1].stop.unwrap().position, 164);
    assert_eq!(recordings[0].stop.unwrap().reason, StopReason::Normal);
    assert_eq!(recordings[1].stop.unwrap().reason, StopReason::Stopped);
    restarted.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Shutting down stops what still records, at its written position.
#[test]
fn a_shutdown_stops_what_records() {
    let dir = temp_dir("shutdown");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let drained = Arc::new(AtomicBool::new(false));
    let id = agent
        .start(start(Chunks {
            position: 0,
            chunks: vec![vec![9u8; 500]].into(),
            seal: false,
            fail: false,
            gate: None,
            drained: Arc::clone(&drained),
        }))
        .unwrap();
    wait(&drained);
    agent.shutdown().unwrap();
    let restarted = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let recording = restarted.recordings().unwrap().pop().unwrap();
    assert_eq!(recording.id, id);
    assert_eq!(recording.stop.unwrap().position, 500);
    assert_eq!(recording.stop.unwrap().reason, StopReason::Shutdown);
    drop(restarted);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// #341 review P2: a source that fails ends its recording, closed and
/// stopped with a typed reason, and the other recordings go on.
#[test]
fn a_failed_source_is_stopped_and_the_others_record_on() {
    let dir = temp_dir("failed-source");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    // Both read from the same duty on, so the failure meets the other
    // recording mid-flight.
    let gate = Arc::new(AtomicBool::new(false));
    let failing = agent
        .start(start(Chunks {
            chunks: vec![vec![5u8; 700]].into(),
            fail: true,
            gate: Some(Arc::clone(&gate)),
            ..Chunks::default()
        }))
        .unwrap();
    let sealed = agent
        .start(start(Chunks {
            chunks: (0..8).map(|i| vec![i; 900]).collect(),
            seal: true,
            gate: Some(Arc::clone(&gate)),
            ..Chunks::default()
        }))
        .unwrap();
    gate.store(true, Ordering::Release);
    let mut events = Vec::new();
    while events.len() < 2 {
        events.push(agent.event(Duration::from_secs(5)).unwrap());
    }
    assert!(events.contains(&Event::Ended {
        id: failing,
        ended: Ended {
            position: 700,
            reason: StopReason::Failed(crate::catalog::FailKind::Source),
            incomplete: false,
        }
    }));
    assert!(events.contains(&Event::Ended {
        id: sealed,
        ended: Ended {
            position: 7200,
            reason: StopReason::Normal,
            incomplete: false,
        }
    }));
    let recordings = agent.recordings().unwrap();
    assert_eq!(
        recordings[0].stop.map(|stop| stop.reason),
        Some(StopReason::Failed(crate::catalog::FailKind::Source))
    );
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A source that holds its second chunk until `gate` is set.
struct Gated {
    position: u64,
    chunks: VecDeque<Vec<u8>>,
    gate: Arc<AtomicBool>,
    waiting: Arc<AtomicBool>,
}

impl FrameSource for Gated {
    fn position(&self) -> u64 {
        self.position
    }

    fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
        let held = self.chunks.len() == 1 && !self.gate.load(Ordering::Acquire);
        let chunk = match self.chunks.front() {
            Some(_) if held => None,
            Some(_) => self.chunks.pop_front(),
            None => None,
        };
        let Some(chunk) = chunk else {
            self.waiting.store(true, Ordering::Release);
            return Ok(Frames::Pending);
        };
        let position = self.position;
        out[..chunk.len()].copy_from_slice(&chunk);
        self.position += chunk.len() as u64;
        Ok(Frames::Copied {
            position,
            len: chunk.len(),
            next: self.position,
        })
    }

    fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
        Ok(())
    }

    fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
        self.position = to;
        Ok(to)
    }
}

/// #341 review P2: a store that fails leaves its recording open for the
/// next start to settle, says so with a typed event, and refuses a stop
/// as failed; the restart stops it at what its segments hold.
#[test]
fn a_failed_store_is_left_to_settle() {
    let dir = temp_dir("failed-store");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let gate = Arc::new(AtomicBool::new(false));
    let waiting = Arc::new(AtomicBool::new(false));
    let id = agent
        .start(StartRecording {
            source: Box::new(Gated {
                position: 0,
                // A whole first segment, then a write that must roll.
                chunks: vec![vec![6u8; 8192], vec![7u8; 100]].into(),
                gate: Arc::clone(&gate),
                waiting: Arc::clone(&waiting),
            }),
            ..start(Chunks::default())
        })
        .unwrap();
    wait(&waiting);
    // The next segment cannot be created where the directory was.
    let moved = dir.with_extension("moved");
    std::fs::rename(&dir, &moved).unwrap();
    gate.store(true, Ordering::Release);
    let event = agent.event(Duration::from_secs(5)).unwrap();
    std::fs::rename(&moved, &dir).unwrap();
    // The whole first segment was written before the roll failed.
    assert_eq!(
        event,
        Event::Failed {
            id,
            failure: Failure::Store,
            position: 8192,
        }
    );
    assert!(matches!(
        agent.stop(id),
        Err(AgentError::RecordingFailed { id: failed }) if failed == id
    ));
    assert!(agent.recordings().unwrap()[0].stop.is_none());
    agent.shutdown().unwrap();
    let restarted = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let stop = restarted.recordings().unwrap()[0].stop.unwrap();
    assert_eq!((stop.position, stop.reason), (8192, StopReason::Recovered));
    restarted.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A source that panics on its first read, taking the agent's thread with
/// it.
struct Panics;

impl FrameSource for Panics {
    fn position(&self) -> u64 {
        0
    }

    fn read(&mut self, _out: &mut [u8]) -> Result<Frames, SourceError> {
        panic!("the source panics on the agent's thread");
    }

    fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
        Ok(())
    }

    fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
        Ok(to)
    }
}

/// A command to an agent whose thread is gone returns `Gone` at once: the
/// blocking send and the reply both see the closed channel.
#[test]
fn a_command_to_a_dead_agent_is_gone() {
    let dir = temp_dir("dead");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    // The start is answered before the first duty, which panics.
    let _ = agent.start(StartRecording {
        source: Box::new(Panics),
        ..start(Chunks::default())
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match agent.recordings() {
            Err(AgentError::Gone) => break,
            Ok(_) => assert!(std::time::Instant::now() < deadline, "the agent never died"),
            Err(error) => panic!("{error:?}"),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(matches!(agent.stop(1), Err(AgentError::Gone)));
    assert!(matches!(agent.shutdown(), Err(AgentError::Gone)));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A command stop whose close fails (a no-sync segment it cannot reopen)
/// returns the error, leaves the recording to settle, and a second stop
/// is refused as failed.
#[test]
fn a_failed_stop_is_remembered() {
    let dir = temp_dir("failed-stop");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let drained = Arc::new(AtomicBool::new(false));
    let id = agent
        .start(StartRecording {
            policy: SyncPolicy::None,
            ..start(Chunks {
                // A whole first segment finished unsynced, then a roll.
                chunks: vec![vec![1u8; 8192], vec![2u8; 100]].into(),
                drained: Arc::clone(&drained),
                ..Chunks::default()
            })
        })
        .unwrap();
    wait(&drained);
    let moved = dir.with_extension("moved");
    std::fs::rename(&dir, &moved).unwrap();
    let first = agent.stop(id);
    std::fs::rename(&moved, &dir).unwrap();
    assert!(first.is_err(), "{first:?}");
    assert!(matches!(
        agent.stop(id),
        Err(AgentError::RecordingFailed { id: failed }) if failed == id
    ));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Frames of 96 bytes each (a multiple of the 32-byte alignment), with
/// their length in their first word and `fill` after it.
fn frames(count: usize, fill: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    for _ in 0..count {
        let mut frame = vec![fill; 96];
        frame[..4].copy_from_slice(&96i32.to_le_bytes());
        bytes.extend_from_slice(&frame);
    }
    bytes
}

/// What a sink saw, shared with the test.
#[derive(Default)]
struct Seen {
    bytes: Vec<u8>,
    calls: usize,
    finished: Option<(u64, bool)>,
}

/// A sink that refuses its first `refuse` steps for lack of room, then
/// takes them while `open` is set; closed when `closed` is.
struct Sink {
    seen: Arc<std::sync::Mutex<Seen>>,
    refuse: usize,
    open: Arc<AtomicBool>,
    closed: bool,
}

impl Sink {
    fn new(seen: &Arc<std::sync::Mutex<Seen>>) -> Self {
        Self {
            seen: Arc::clone(seen),
            refuse: 0,
            open: Arc::new(AtomicBool::new(true)),
            closed: false,
        }
    }

    fn take(&mut self, position: u64, bytes: &[u8]) -> Result<bool, SinkClosed> {
        if self.closed {
            return Err(SinkClosed);
        }
        let mut seen = self.seen.lock().unwrap();
        seen.calls += 1;
        if self.refuse > 0 || !self.open.load(Ordering::Acquire) {
            self.refuse = self.refuse.saturating_sub(1);
            return Ok(false);
        }
        assert_eq!(position, seen.bytes.len() as u64);
        seen.bytes.extend_from_slice(bytes);
        Ok(true)
    }
}

impl ReplaySink for Sink {
    fn frames(&mut self, position: u64, bytes: &[u8]) -> Result<bool, SinkClosed> {
        self.take(position, bytes)
    }

    fn fill(&mut self, position: u64, record: &[u8], _extent: u32) -> Result<bool, SinkClosed> {
        self.take(position, record)
    }

    fn gap(&mut self, _from: u64, _to: u64) -> Result<bool, SinkClosed> {
        panic!("no gap was recorded");
    }

    fn finish(&mut self, end: u64, complete: bool) {
        self.seen.lock().unwrap().finished = Some((end, complete));
    }
}

/// A recording of three chunks of two frames each, ended at its seal.
fn sealed_recording(agent: &ArchiveHandle) -> (u64, Vec<u8>) {
    let chunks: Vec<Vec<u8>> = (1..=3).map(|fill| frames(2, fill)).collect();
    let all = chunks.concat();
    let id = agent
        .start(start(Chunks {
            chunks: chunks.into(),
            seal: true,
            ..Chunks::default()
        }))
        .unwrap();
    assert!(matches!(
        agent.event(Duration::from_secs(5)).unwrap(),
        Event::Ended { .. }
    ));
    (id, all)
}

/// The next replay that ended, waiting up to five seconds.
fn replay_ended(agent: &ArchiveHandle) -> ReplayEnded {
    for _ in 0..5000 {
        if let Some(ended) = agent.try_replay_ended() {
            return ended;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("no replay ended");
}

fn replay_of(recording_id: u64, to: u64, sink: Sink) -> StartReplay {
    replay_of_sink(recording_id, to, Box::new(sink))
}

fn replay_of_sink(recording_id: u64, to: u64, sink: Box<dyn ReplaySink + Send>) -> StartReplay {
    StartReplay {
        recording_id,
        from: 0,
        to,
        rate: Rate::Full,
        sink,
    }
}

/// A recording replays into its sink byte for byte, in order, and the
/// replay ends complete; a sink without room is given the same step again.
#[test]
fn a_recording_replays_into_its_sink() {
    let dir = temp_dir("replay");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let (recording, all) = sealed_recording(&agent);
    let end = all.len() as u64;
    assert_eq!(agent.describe(recording).unwrap().end, end);
    for refuse in [0, 3] {
        let seen = Arc::default();
        let id = agent
            .replay(replay_of(
                recording,
                end,
                Sink {
                    refuse,
                    ..Sink::new(&seen)
                },
            ))
            .unwrap();
        assert_eq!(
            replay_ended(&agent),
            ReplayEnded {
                id,
                position: end,
                outcome: ReplayOutcome::Complete
            }
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.bytes, all, "refusing {refuse}");
        assert_eq!(seen.finished, Some((end, true)));
        assert!(seen.calls > refuse);
    }
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A sink whose target waits for its first reader: not ready until the
/// test opens it.
struct Unjoined {
    sink: Sink,
    joined: Arc<AtomicBool>,
}

impl ReplaySink for Unjoined {
    fn frames(&mut self, position: u64, bytes: &[u8]) -> Result<bool, SinkClosed> {
        self.sink.frames(position, bytes)
    }

    fn fill(&mut self, position: u64, record: &[u8], extent: u32) -> Result<bool, SinkClosed> {
        self.sink.fill(position, record, extent)
    }

    fn gap(&mut self, from: u64, to: u64) -> Result<bool, SinkClosed> {
        self.sink.gap(from, to)
    }

    fn finish(&mut self, end: u64, complete: bool) {
        self.sink.finish(end, complete);
    }

    fn ready(&mut self) -> bool {
        self.joined.load(Ordering::Acquire)
    }
}

/// A replay steps nothing into a sink that is not ready (H2b): one that
/// becomes ready within the attach deadline replays everything from its
/// first position, and one that never does ends `NoSubscriber` at the
/// deadline, finished incomplete where it began, its sink never written.
#[test]
fn a_replay_waits_for_its_target_until_the_attach_deadline() {
    let dir = temp_dir("replay-attach");
    let config = AgentConfig {
        attach_deadline: Duration::from_millis(200),
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    let (recording, all) = sealed_recording(&agent);
    let end = all.len() as u64;

    // Joined within the deadline: everything, from the first position.
    let seen = Arc::default();
    let joined = Arc::new(AtomicBool::new(false));
    let id = agent
        .replay(replay_of_sink(
            recording,
            end,
            Box::new(Unjoined {
                sink: Sink::new(&seen),
                joined: Arc::clone(&joined),
            }),
        ))
        .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(seen.lock().unwrap().calls, 0, "nothing before the reader");
    joined.store(true, Ordering::Release);
    assert_eq!(
        replay_ended(&agent),
        ReplayEnded {
            id,
            position: end,
            outcome: ReplayOutcome::Complete
        }
    );
    assert_eq!(seen.lock().unwrap().bytes, all);

    // Never joined: unattended at the deadline, nothing written.
    let seen = Arc::default();
    let started = std::time::Instant::now();
    let id = agent
        .replay(replay_of_sink(
            recording,
            end,
            Box::new(Unjoined {
                sink: Sink::new(&seen),
                joined: Arc::new(AtomicBool::new(false)),
            }),
        ))
        .unwrap();
    assert_eq!(
        replay_ended(&agent),
        ReplayEnded {
            id,
            position: 0,
            outcome: ReplayOutcome::NoSubscriber
        }
    );
    assert!(started.elapsed() >= Duration::from_millis(200));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.calls, 0);
    assert!(seen.bytes.is_empty());
    assert_eq!(seen.finished, Some((0, false)));
    drop(seen);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A stopped replay finishes its sink incomplete where it is and reports
/// no event; a closed sink fails its replay.
#[test]
fn a_replay_stops_by_command_or_when_its_sink_closes() {
    let dir = temp_dir("replay-stop");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let (recording, all) = sealed_recording(&agent);
    let end = all.len() as u64;
    let seen = Arc::default();
    let sink = Sink::new(&seen);
    sink.open.store(false, Ordering::Release);
    let id = agent.replay(replay_of(recording, end, sink)).unwrap();
    // Asked at least once, refused.
    for _ in 0..5000 {
        if seen.lock().unwrap().calls > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(agent.stop_replay(id).unwrap(), 0);
    assert_eq!(seen.lock().unwrap().finished, Some((0, false)));
    assert!(matches!(
        agent.stop_replay(id),
        Err(AgentError::Unknown { .. })
    ));
    assert_eq!(agent.try_event(), None);
    assert_eq!(agent.try_replay_ended(), None);

    let seen = Arc::default();
    let closed = Sink {
        closed: true,
        ..Sink::new(&seen)
    };
    let id = agent.replay(replay_of(recording, end, closed)).unwrap();
    assert_eq!(
        replay_ended(&agent),
        ReplayEnded {
            id,
            position: 0,
            outcome: ReplayOutcome::Failed
        }
    );
    assert_eq!(seen.lock().unwrap().finished, Some((0, false)));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A replay of an unknown recording or an unreadable range is refused, its
/// sink finished incomplete; an open recording ends at its written
/// position; a shutdown finishes the replays that run.
#[test]
fn replays_are_refused_described_and_shut_down() {
    let dir = temp_dir("replay-refused");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let (recording, all) = sealed_recording(&agent);
    let end = all.len() as u64;
    let seen = Arc::default();
    assert!(matches!(
        agent.replay(replay_of(recording + 1, end, Sink::new(&seen))),
        Err(AgentError::Unknown { .. })
    ));
    assert_eq!(seen.lock().unwrap().finished, Some((0, false)));
    let seen = Arc::default();
    assert!(matches!(
        agent.replay(StartReplay {
            from: 32,
            ..replay_of(recording, end, Sink::new(&seen))
        }),
        Err(AgentError::Replay(ReplayError::NotAFrameBoundary { .. }))
    ));
    assert_eq!(seen.lock().unwrap().finished, Some((32, false)));
    assert!(matches!(
        agent.describe(recording + 1),
        Err(AgentError::Unknown { .. })
    ));

    let drained = Arc::new(AtomicBool::new(false));
    let open = agent
        .start(start(Chunks {
            position: 0,
            chunks: vec![frames(1, 7)].into(),
            drained: Arc::clone(&drained),
            ..Chunks::default()
        }))
        .unwrap();
    wait(&drained);
    let described = agent.describe(open).unwrap();
    assert_eq!(described.end, 96);
    assert_eq!(described.recording.stop, None);

    let seen = Arc::default();
    let sink = Sink::new(&seen);
    sink.open.store(false, Ordering::Release);
    agent.replay(replay_of(recording, end, sink)).unwrap();
    agent.shutdown().unwrap();
    assert_eq!(seen.lock().unwrap().finished, Some((0, false)));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A posted command's answer, waiting up to five seconds.
fn answer<T>(posted: Result<Posted<T>, AgentError>) -> Result<T, AgentError> {
    let posted = posted.unwrap();
    for _ in 0..5000 {
        if let Some(answer) = posted.try_answer() {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("no answer");
}

/// #387 review P2: recordings and replays at once are capped. A start or a
/// replay past the cap is refused, typed and counted, and a refused
/// replay's sink is finished; a prepared replay counts.
#[test]
fn recordings_and_replays_are_capped() {
    let dir = temp_dir("caps");
    let config = AgentConfig {
        max_recordings: 1,
        max_replays: 1,
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    // Ended: no longer counted.
    let (recording, all) = sealed_recording(&agent);
    let end = all.len() as u64;
    let open = agent.start(start(Chunks::default())).unwrap();
    assert!(matches!(
        agent.start(start(Chunks::default())),
        Err(AgentError::Full {
            what: "recordings",
            max: 1
        })
    ));
    assert_eq!(agent.refused(), 1);
    // A replay that waits for room holds the one slot.
    let seen = Arc::default();
    let sink = Sink::new(&seen);
    sink.open.store(false, Ordering::Release);
    let running = agent.replay(replay_of(recording, end, sink)).unwrap();
    let refused = Arc::default();
    assert!(matches!(
        agent.replay(replay_of(recording, end, Sink::new(&refused))),
        Err(AgentError::Full {
            what: "replays",
            max: 1
        })
    ));
    assert_eq!(refused.lock().unwrap().finished, Some((0, false)));
    agent.stop_replay(running).unwrap();
    let prepare = PrepareReplay {
        recording_id: recording,
        position: 0,
        length: u64::MAX,
        rate: Rate::Full,
    };
    answer(agent.post_prepare_replay(prepare)).unwrap();
    assert!(matches!(
        answer(agent.post_prepare_replay(prepare)),
        Err(AgentError::Full { .. })
    ));
    assert_eq!(agent.refused(), 3);
    agent.stop(open).unwrap();
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// #387 review P2: a replay is prepared before any target exists. Its range
/// is checked against the recording's start, its end and its index; a
/// prepared replay runs once its sink is attached, and is dropped when
/// stopped, after which a sink attached to it is finished.
#[test]
fn a_replay_is_prepared_then_attached() {
    let dir = temp_dir("prepare");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let (recording, all) = sealed_recording(&agent);
    let end = all.len() as u64;
    let prepare = |recording_id, position, length| PrepareReplay {
        recording_id,
        position,
        length,
        rate: Rate::Full,
    };
    for (position, length) in [(32, 96), (0, end + 96), (end, u64::MAX), (0, 0)] {
        let refused = answer(agent.post_prepare_replay(prepare(recording, position, length)));
        assert!(
            matches!(
                refused,
                Err(AgentError::Replay(
                    ReplayError::NotAFrameBoundary { .. } | ReplayError::OutOfRange { .. }
                ))
            ),
            "{position}, {length}: {refused:?}"
        );
    }
    assert!(matches!(
        answer(agent.post_prepare_replay(prepare(recording + 1, 0, 96))),
        Err(AgentError::Unknown { .. })
    ));
    // A recording that starts at 192 has nothing below it.
    let later = agent
        .start(start(Chunks {
            position: 192,
            chunks: vec![frames(1, 9)].into(),
            seal: true,
            ..Chunks::default()
        }))
        .unwrap();
    assert!(matches!(
        agent.event(Duration::from_secs(5)).unwrap(),
        Event::Ended { .. }
    ));
    assert!(matches!(
        answer(agent.post_prepare_replay(prepare(later, 96, 192))),
        Err(AgentError::Replay(ReplayError::OutOfRange { .. }))
    ));
    let prepared = answer(agent.post_prepare_replay(prepare(recording, 0, u64::MAX))).unwrap();
    assert_eq!(
        (prepared.recording.id, prepared.from, prepared.to),
        (recording, 0, end)
    );
    let seen = Arc::default();
    let id = answer(agent.post_attach_replay(prepared.replay_id, 0, Box::new(Sink::new(&seen))))
        .unwrap();
    assert_eq!(id, prepared.replay_id);
    assert_eq!(
        replay_ended(&agent),
        ReplayEnded {
            id,
            position: end,
            outcome: ReplayOutcome::Complete
        }
    );
    assert_eq!(seen.lock().unwrap().bytes, all);
    let prepared = answer(agent.post_prepare_replay(prepare(recording, 192, 192))).unwrap();
    assert_eq!(prepared.to, 384);
    assert_eq!(
        answer(agent.post_stop_replay(prepared.replay_id)).unwrap(),
        192
    );
    let seen = Arc::default();
    assert!(matches!(
        answer(agent.post_attach_replay(prepared.replay_id, 192, Box::new(Sink::new(&seen)))),
        Err(AgentError::Unknown { .. })
    ));
    assert_eq!(seen.lock().unwrap().finished, Some((192, false)));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A sink that logs its tag for each step it takes, once `open`.
struct Tagged {
    tag: char,
    log: Arc<std::sync::Mutex<Vec<char>>>,
    open: Arc<AtomicBool>,
}

impl Tagged {
    fn take(&mut self) -> Result<bool, SinkClosed> {
        if !self.open.load(Ordering::Acquire) {
            return Ok(false);
        }
        self.log.lock().unwrap().push(self.tag);
        Ok(true)
    }
}

impl ReplaySink for Tagged {
    fn frames(&mut self, _position: u64, _bytes: &[u8]) -> Result<bool, SinkClosed> {
        self.take()
    }

    fn fill(&mut self, _position: u64, _record: &[u8], _extent: u32) -> Result<bool, SinkClosed> {
        self.take()
    }

    fn gap(&mut self, _from: u64, _to: u64) -> Result<bool, SinkClosed> {
        self.take()
    }

    fn finish(&mut self, _end: u64, _complete: bool) {}
}

/// #387 review P2: the replays share one budget per cycle, in turn. With
/// room for one step a cycle, two replays alternate, step for step.
#[test]
fn replays_share_a_budget_in_turn() {
    let dir = temp_dir("share");
    let config = AgentConfig {
        replay_budget: 1,
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    let (recording, all) = sealed_recording(&agent);
    let end = all.len() as u64;
    let log = Arc::default();
    let open = Arc::new(AtomicBool::new(false));
    for tag in ['a', 'b'] {
        agent
            .replay(StartReplay {
                recording_id: recording,
                from: 0,
                to: end,
                rate: Rate::Full,
                sink: Box::new(Tagged {
                    tag,
                    log: Arc::clone(&log),
                    open: Arc::clone(&open),
                }),
            })
            .unwrap();
    }
    open.store(true, Ordering::Release);
    replay_ended(&agent);
    replay_ended(&agent);
    let log = log.lock().unwrap();
    // Three entries each, taken one a cycle, by turns while both have one
    // left. The cycle the sinks open in may give the second replay the
    // first step and its turn next, so the turns are counted from the
    // second step.
    assert_eq!(log.len(), 6);
    let both = ['a', 'b']
        .iter()
        .map(|tag| log.iter().rposition(|taken| taken == tag).unwrap())
        .min()
        .unwrap();
    assert!(
        log[1..=both].windows(2).all(|pair| pair[0] != pair[1]),
        "{log:?}"
    );
    drop(log);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// #387 review P3: a recording whose store cannot be created is stopped
/// empty at its start, never left open; the next one records.
#[test]
fn a_recording_whose_store_cannot_be_created_stops_empty() {
    let dir = temp_dir("store-create");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    // Recording 1's first segment name is taken.
    let taken = dir.join(format!("{:016x}-{:016x}.seg", 1, 0));
    std::fs::create_dir(&taken).unwrap();
    assert!(matches!(
        agent.start(start(Chunks::default())),
        Err(AgentError::Segment(_))
    ));
    let stop = agent.recordings().unwrap()[0].stop.unwrap();
    assert_eq!((stop.position, stop.reason), (0, StopReason::Empty));
    assert!(matches!(
        agent.stop(1),
        Err(AgentError::NotRecording { id: 1 })
    ));
    std::fs::remove_dir(&taken).unwrap();
    assert_eq!(agent.start(start(Chunks::default())).unwrap(), 2);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1373: an Archive whose process died between a recording's
/// `Started` and its first segment starts again. Whatever the death left
/// of the segment's files (the data file is created first, then the
/// index, then the index's header is written, and each file's directory
/// entry may or may not have survived), the start stops the recording
/// empty at its start, removes its files, and the next recording
/// records. The Archive never resumes a recording, so, unlike the
/// operations journal of `karyos-agent` before that issue's fix, such a
/// death never kept an Archive from starting.
#[test]
fn a_recording_whose_start_died_before_its_first_segment_is_stopped_empty() {
    use crate::catalog::{Catalog, NewRecording};

    let geometry = Geometry::new(4096, 8192).unwrap();
    // The header a store of recording 1 writes.
    let scratch = temp_dir("unfinished-header");
    let store =
        SegmentStore::create(StdDisk, &scratch, 1, geometry, SyncPolicy::PerSegment, 0).unwrap();
    drop(store);
    let header = std::fs::read(scratch.join(format!("{:016x}-{:016x}.idx", 1, 0))).unwrap();
    std::fs::remove_dir_all(&scratch).unwrap();
    assert!(header.len() > 8);
    let torn = &header[..header.len() / 2];
    let states: [(&str, bool, Option<&[u8]>); 7] = [
        ("nothing", false, None),
        ("data", true, None),
        ("index-empty", false, Some(&[])),
        ("index-torn", false, Some(torn)),
        ("index-whole", false, Some(&header)),
        ("both-empty", true, Some(&[])),
        ("both-torn", true, Some(torn)),
    ];
    for (name, data, index) in states {
        let dir = temp_dir(&format!("unfinished-{name}"));
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let id = catalog
            .start(NewRecording {
                stream_id: 10,
                session_id: 3,
                channel: b"karyos:ipc",
                start: 0,
                start_time_ns: 0,
                geometry,
                policy: SyncPolicy::PerSegment,
                format: format(),
                required: false,
            })
            .unwrap();
        assert_eq!(id, 1);
        drop(catalog);
        if data {
            std::fs::write(dir.join(format!("{id:016x}-{:016x}.seg", 0)), []).unwrap();
        }
        if let Some(bytes) = index {
            std::fs::write(dir.join(format!("{id:016x}-{:016x}.idx", 0)), bytes).unwrap();
        }

        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default())
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let recordings = agent.recordings().unwrap();
        assert_eq!(recordings.len(), 1, "{name}");
        let stop = recordings[0].stop.unwrap();
        assert_eq!(
            (stop.position, stop.reason),
            (0, StopReason::Empty),
            "{name}"
        );
        let prefix = format!("{id:016x}-");
        let left = std::fs::read_dir(&dir)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&prefix)
            })
            .count();
        assert_eq!(left, 0, "{name}");
        assert_eq!(agent.start(start(Chunks::default())).unwrap(), 2, "{name}");
        agent.shutdown().unwrap();
        // With sealing too: a recording that never sealed a byte has
        // nothing missing, at this start or the next (karyos#1376).
        for run in 0..2 {
            let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing())
                .unwrap_or_else(|error| panic!("{name} {run}: {error}"));
            assert_eq!(agent.event(Duration::from_millis(50)), None, "{name}");
            assert_eq!(agent.shortened_indexes(), 0, "{name} {run}");
            assert_eq!(agent.sealed_ranges_missing_at_start(), [], "{name} {run}");
            agent.shutdown().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// #387 re-check P3-1: a prepared replay whose sink never comes, its
/// attach or stop lost, is dropped after the timeout: its slot is free
/// again, and a late attach finds it gone and finishes its sink.
#[test]
fn a_prepared_replay_never_attached_expires() {
    let dir = temp_dir("expire");
    let timeout = Duration::from_millis(200);
    let config = AgentConfig {
        max_replays: 1,
        prepared_timeout: timeout,
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    let (recording, _) = sealed_recording(&agent);
    let prepare = PrepareReplay {
        recording_id: recording,
        position: 0,
        length: u64::MAX,
        rate: Rate::Full,
    };
    // Read before the lost replay is posted, so before the agent stamps
    // it on its own monotonic clock (the same `Instant` clock): its
    // expiry, at least the timeout after that stamp, is then at least the
    // timeout after this, however late the test thread runs.
    let begun = std::time::Instant::now();
    let lost = answer(agent.post_prepare_replay(prepare)).unwrap();
    // Refused while the lost one holds the slot, then taken once it
    // expired: at most five seconds. A test thread late by the whole
    // timeout may find it expired at its first attempt already: the bound
    // below holds either way (#1244 review).
    let again = loop {
        match answer(agent.post_prepare_replay(prepare)) {
            Ok(again) => break again,
            Err(AgentError::Full { .. }) => {
                assert!(begun.elapsed() < Duration::from_secs(5), "never expired");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("{error:?}"),
        }
    };
    assert!(begun.elapsed() >= timeout);
    assert_ne!(again.replay_id, lost.replay_id);
    let seen = Arc::default();
    assert!(matches!(
        answer(agent.post_attach_replay(lost.replay_id, 0, Box::new(Sink::new(&seen)))),
        Err(AgentError::Unknown { .. })
    ));
    assert_eq!(seen.lock().unwrap().finished, Some((0, false)));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

mod groups {
    //! A7d-1c: recording groups the agent captures, their references
    //! covered by the recordings it keeps, settled when a recording ends,
    //! and recovered after a restart.

    use super::*;
    use crate::group::capture::{CaptureConfig, GroupState, Refusal};
    use crate::group::journal::{JournalConfig, MIN_SEGMENT_LENGTH};
    use crate::group::record::{
        Capture, EndOutcome, EventEnd, GroupRecord, MAX_RECORD, MessageEvent, Payload,
    };

    const GROUP: u64 = 5;

    fn chunks(bytes: usize, seal: bool, drained: &Arc<AtomicBool>) -> Chunks {
        Chunks {
            position: 0,
            chunks: vec![vec![7u8; bytes]].into(),
            seal,
            fail: false,
            gate: None,
            drained: Arc::clone(drained),
        }
    }

    /// A `required` recording's word names it and its start while it
    /// records, and is cleared once it stops; an `async` recording has
    /// none, nor does a stream not recorded, nor another lane of the
    /// recorded stream: recordings are per lane.
    #[test]
    fn a_required_recording_has_a_word_until_it_stops() {
        use karyos_sys::frame::Lane;
        let lane1 = Lane::try_new(1).unwrap();
        let dir = temp_dir("group-word");
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        let word = agent.recording_word(10, 3, Lane::ZERO).unwrap().unwrap();
        assert_eq!(word.read(), Some((recording, 0)));
        assert!(agent.recording_word(10, 4, Lane::ZERO).unwrap().is_none());
        assert!(agent.recording_word(10, 3, lane1).unwrap().is_none());
        // Lane 1 of the same stream and session, recorded on its own.
        let second = Arc::new(AtomicBool::new(false));
        let mut on_lane1 = start(chunks(3000, false, &second));
        on_lane1.format.lane = lane1;
        let lane1_recording = agent.start(on_lane1).unwrap();
        let lane1_word = agent.recording_word(10, 3, lane1).unwrap().unwrap();
        assert_eq!(lane1_word.read(), Some((lane1_recording, 0)));
        assert_eq!(
            agent
                .recording_word(10, 3, Lane::ZERO)
                .unwrap()
                .unwrap()
                .read(),
            Some((recording, 0))
        );
        agent.stop(recording).unwrap();
        assert_eq!(word.read(), None);
        assert!(agent.recording_word(10, 3, Lane::ZERO).unwrap().is_none());
        assert_eq!(lane1_word.read(), Some((lane1_recording, 0)));
        agent.stop(lane1_recording).unwrap();
        let other = Arc::new(AtomicBool::new(false));
        let _ = agent
            .start(StartRecording {
                mode: Mode::Async {
                    on_lap: crate::recorder::OnLap::Resume,
                },
                ..start(chunks(3000, false, &other))
            })
            .unwrap();
        assert!(agent.recording_word(10, 3, Lane::ZERO).unwrap().is_none());
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#490: a host recording its own network publication beside
    /// that publication's loopback image has two `required` recordings of
    /// one stream, session and lane, with the same channel and format. The
    /// local stream's word answers, whichever started first; with only the
    /// image's recording, its word answers.
    #[test]
    fn a_local_recording_answers_its_key_before_an_image() {
        use karyos_sys::frame::Lane;
        let dir = temp_dir("group-word-origin");
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let image = agent
            .start(start(chunks(3000, false, &drained)).with_origin(RecordedFrom::Image))
            .unwrap();
        let word = agent.recording_word(10, 3, Lane::ZERO).unwrap().unwrap();
        assert_eq!(word.read(), Some((image, 0)), "only the image's");
        let second = Arc::new(AtomicBool::new(false));
        let local = agent.start(start(chunks(3000, false, &second))).unwrap();
        let word = agent.recording_word(10, 3, Lane::ZERO).unwrap().unwrap();
        assert_eq!(word.read(), Some((local, 0)), "the local stream's first");
        agent.stop(local).unwrap();
        let word = agent.recording_word(10, 3, Lane::ZERO).unwrap().unwrap();
        assert_eq!(word.read(), Some((image, 0)), "the image's again");
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn start_group(dir: &Path, capture: Option<Capture>) -> StartGroup {
        StartGroup {
            group_id: GROUP,
            dir: dir.to_path_buf(),
            new: capture.map(|capture| NewGroup {
                first_group_seq: 1,
                inline_threshold: 4096,
                capture,
                manifest: b"m".to_vec(),
            }),
            journal: JournalConfig {
                segment_length: MIN_SEGMENT_LENGTH,
                policy: SyncPolicy::Every { interval_ns: 0 },
            },
            capture: CaptureConfig {
                ring_capacity: 1 << 16,
                max_event: 4096,
                in_flight: 64,
            },
            checkpoints: None,
            time_evidence: None,
        }
    }

    /// Event `seq`: a message naming `recording`'s frames `[0, 64)`.
    fn referencing(seq: u64, recording: u64) -> Vec<u8> {
        let mut out = vec![0u8; MAX_RECORD];
        let mut bytes = Vec::new();
        for record in [
            GroupRecord::Message(MessageEvent {
                group_seq: seq,
                logical_time: seq,
                incarnation: 1,
                position: 0,
                extent: 64,
                stream_id: 10,
                session_id: 3,
                lane: karyos_sys::frame::Lane::ZERO,
                reserved_value: 0,
                end_of_stream: false,
                extension: None,
                payload: Payload::Reference {
                    recording_id: recording,
                    length: 10,
                },
                image: 0,
            }),
            GroupRecord::End(EventEnd {
                group_seq: seq,
                observations: 0,
                outcome: EndOutcome::Complete,
            }),
        ] {
            let length = record.encode(&mut out).unwrap();
            bytes.extend_from_slice(&out[..length]);
        }
        bytes
    }

    fn groups_dir(dir: &Path) -> PathBuf {
        let groups = dir.join("groups");
        std::fs::create_dir(&groups).unwrap();
        groups
    }

    /// A group refers to a `required` recording's frames: complete once
    /// written, durable once the recording's stop made them durable; and a
    /// restarted agent recovers the group with the reference covered by
    /// the stopped recording the catalog keeps as `required`.
    #[test]
    fn a_covered_reference_survives_a_restart() {
        let dir = temp_dir("group-restart");
        let groups = groups_dir(&dir);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        sender.admit().unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        let waiter = sender.waiter();
        // The recording's frames are written, not durable yet: the event
        // is complete, not durable.
        for _ in 0..5000 {
            if sender.view().complete_recording_seq() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            (sender.view().snapshot(), sender.state()),
            ((1, 1, 0), GroupState::Running)
        );
        // The stop closes the store, durable to 3000, which covers it.
        assert_eq!(agent.stop(recording).unwrap().position, 3000);
        assert_eq!(waiter.wait_durable(1, Duration::from_secs(5)), Ok(1));
        agent.shutdown().unwrap();
        assert_eq!(sender.state(), GroupState::Ended);
        let restarted = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        assert!(restarted.recordings().unwrap()[0].required);
        let recovered = restarted.start_group(start_group(&groups, None)).unwrap();
        assert_eq!(recovered.view().snapshot(), (1, 1, 1));
        restarted.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1088: with sealing on, a group's journal is sealed in the
    /// integrity journal of its directory, and its sealed bytes verify.
    #[test]
    fn a_group_journal_is_sealed_in_its_directory() {
        use crate::group::journal::GroupJournal;
        use crate::integrity::journal::read_records;
        use crate::integrity::{SealKind, verify_chain, verify_range};
        let dir = temp_dir("group-sealed");
        let groups = groups_dir(&dir);
        let config = AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        sender.admit().unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        let waiter = sender.waiter();
        assert_eq!(agent.stop(recording).unwrap().position, 3000);
        assert_eq!(waiter.wait_durable(1, Duration::from_secs(5)), Ok(1));
        // A duty after the event's durability seals it.
        std::thread::sleep(Duration::from_millis(50));
        agent.shutdown().unwrap();

        let (records, fault) = read_records(&mut StdDisk, &groups).unwrap();
        assert_eq!(fault, None);
        verify_chain(&records).unwrap();
        let ranges: Vec<_> = records
            .iter()
            .filter(|record| record.kind == SealKind::OpenSegment && record.subject == GROUP)
            .collect();
        assert!(!ranges.is_empty(), "the group journal is sealed");
        assert_eq!(ranges[0].start, 0);
        let mut journal =
            GroupJournal::recover(StdDisk, &groups, GROUP, start_group(&groups, None).journal)
                .unwrap()
                .journal;
        for range in ranges {
            let mut bytes = vec![0u8; usize::try_from(range.end - range.start).unwrap()];
            journal.read_bytes(range.start, &mut bytes).unwrap();
            verify_range(range, &bytes).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The calibrations of clock `[1, 0, 2, 3, 4]` into a UTC-traceable
    /// clock over `[0, 100]`, its UTC reference, and the producer's later
    /// records: a snapshot proving coverage of times up to 100.
    fn calibrations() -> crate::integrity::time_producer::Snapshot {
        use karyos_trace::clocks::utc::{Scale, Source, SyncState, UtcReference};
        use karyos_trace::clocks::{Calibration, ClockKey};
        use karyos_trace::journal::ObserverId;
        let key = |[low, high, journal, domain, epoch]: [u64; 5]| ClockKey {
            observer: ObserverId {
                driver: [low, high],
                journal,
            },
            domain,
            epoch,
        };
        let calibration = |valid_from, valid_to| {
            Calibration {
                from: key([1, 0, 2, 3, 4]),
                to: key([9, 0, 9, 9, 9]),
                reference: valid_from,
                offset: 10,
                offset_uncertainty: 2,
                drift: 0,
                drift_uncertainty: 0,
                valid_from,
                valid_to,
            }
            .encode()
            .unwrap()
        };
        let reference = |valid_from, valid_to| {
            UtcReference {
                clock: key([9, 0, 9, 9, 9]),
                source: Source::Gnss,
                sync_state: SyncState::Synchronised,
                bound: 100,
                valid_from,
                valid_to,
                tick_fs: 1_000_000,
                scale: Scale::Tai,
                origin: 0,
                origin_scale_ns: 2_000_000_000_000_000_000,
                leap_table: 69,
                transform_uncertainty_ns: 0,
            }
            .encode()
            .unwrap()
        };
        crate::integrity::time_producer::Snapshot::new(
            &[
                calibration(0, 100),
                reference(0, 1999),
                calibration(1000, 2000),
                reference(2000, 3000),
            ],
            true,
        )
    }

    /// karyos#1137: a group started with a declared event clock, in a
    /// directory whose host made `time-evidence/`, gets its time evidence
    /// entries as its journal is sealed: in the group's own store, naming
    /// the group, covering its journal from the session's start, bounded
    /// through the calibration source's records.
    #[test]
    fn a_sealed_group_range_gets_its_time_evidence() {
        use crate::agent::GroupTimeEvidence;
        use crate::integrity::time_evidence::{DIR, NO_BOUND, read_sealed};
        use crate::integrity::time_producer::EventClock;
        let dir = temp_dir("group-time-evidence");
        let groups = groups_dir(&dir);
        std::fs::create_dir(groups.join(DIR)).unwrap();
        let config = AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        agent
            .set_calibration_source(Box::new(calibrations()))
            .unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        let clock = EventClock {
            clock: [1, 0, 2, 3, 4],
            granularity: 1,
        };
        let mut sender = agent
            .start_group(
                start_group(&groups, Some(Capture::Strict))
                    .with_time_evidence(GroupTimeEvidence::new(clock, Duration::from_secs(5))),
            )
            .unwrap();
        sender.admit().unwrap();
        // Its `logical_time` is its sequence, 1.
        sender.send(&referencing(1, recording), 1).unwrap();
        let waiter = sender.waiter();
        assert_eq!(agent.stop(recording).unwrap().position, 3000);
        assert_eq!(waiter.wait_durable(1, Duration::from_secs(5)), Ok(1));
        let mut entries = Vec::new();
        for _ in 0..5000 {
            entries = read_sealed(StdDisk, &groups).unwrap();
            if !entries.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        agent.shutdown().unwrap();
        assert!(!entries.is_empty(), "no entry produced");
        for entry in &entries {
            assert_eq!(entry.recording, GROUP);
            assert_eq!(entry.clock, [1, 0, 2, 3, 4]);
            assert_eq!((entry.min_time, entry.max_time), (1, 1));
            assert_ne!(entry.bound_min_ns, NO_BOUND);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Runs `group` (id `id`) in `groups` with the declared clock: one
    /// referencing event, durable, sealed; returns its sender.
    fn evidence_event(
        agent: &ArchiveHandle,
        groups: &Path,
        id: u64,
        evidence: Option<crate::agent::GroupTimeEvidence>,
        new: bool,
    ) {
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        let mut group = start_group(groups, new.then_some(Capture::Strict));
        group.group_id = id;
        group.time_evidence = evidence;
        let mut sender = agent.start_group(group).unwrap();
        sender.admit().unwrap();
        let seq = sender.view().snapshot().0 + 1;
        sender.send(&referencing(seq, recording), seq).unwrap();
        let waiter = sender.waiter();
        agent.stop(recording).unwrap();
        assert_eq!(waiter.wait_durable(seq, Duration::from_secs(5)), Ok(seq));
    }

    fn sealing_config() -> AgentConfig {
        AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        }
    }

    fn declared(wait: Duration) -> crate::agent::GroupTimeEvidence {
        crate::agent::GroupTimeEvidence::new(
            crate::integrity::time_producer::EventClock {
                clock: [1, 0, 2, 3, 4],
                granularity: 1,
            },
            wait,
        )
    }

    /// #1171 review: two groups with time evidence in one directory share
    /// its store's one writer, and each gets its entries.
    #[test]
    fn two_groups_in_one_directory_share_its_store() {
        use crate::integrity::time_evidence::{DIR, read_sealed};
        let dir = temp_dir("group-evidence-shared");
        let groups = groups_dir(&dir);
        std::fs::create_dir(groups.join(DIR)).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing_config()).unwrap();
        agent
            .set_calibration_source(Box::new(calibrations()))
            .unwrap();
        evidence_event(
            &agent,
            &groups,
            GROUP,
            Some(declared(Duration::from_secs(5))),
            true,
        );
        evidence_event(
            &agent,
            &groups,
            GROUP + 1,
            Some(declared(Duration::from_secs(5))),
            true,
        );
        agent.shutdown().unwrap();
        let entries = read_sealed(StdDisk, &groups).unwrap();
        for id in [GROUP, GROUP + 1] {
            assert!(
                entries.iter().any(|entry| entry.recording == id),
                "{id}: {entries:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #1171 review: records sealed without entries (here: captured with
    /// no declaration) are not skipped by a later session: it resumes at
    /// the group's last entry, or the journal's start, and gives the
    /// earlier session's records the zero identity. And a close produces
    /// a pending batch without waiting more: with no calibration source
    /// and a long wait, the entries are there once the agent shuts down.
    #[test]
    fn a_later_session_covers_earlier_records_and_a_close_finishes() {
        use crate::integrity::time_evidence::{DIR, NO_BOUND, read_sealed};
        let dir = temp_dir("group-evidence-resume");
        let groups = groups_dir(&dir);
        std::fs::create_dir(groups.join(DIR)).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing_config()).unwrap();
        evidence_event(&agent, &groups, GROUP, None, true);
        agent.shutdown().unwrap();
        assert!(read_sealed(StdDisk, &groups).unwrap().is_empty());
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing_config()).unwrap();
        evidence_event(
            &agent,
            &groups,
            GROUP,
            Some(declared(Duration::from_secs(3600))),
            false,
        );
        agent.shutdown().unwrap();
        let entries = read_sealed(StdDisk, &groups).unwrap();
        assert!(entries.len() >= 2, "{entries:?}");
        // The earlier session's event: zero identity, the sentinel.
        assert_eq!(entries[0].clock, [0; 5]);
        assert_eq!(entries[0].bound_min_ns, NO_BOUND);
        // The tiling has no hole: each entry starts where the last ended.
        for pair in entries.windows(2) {
            assert_eq!(pair[0].end, pair[1].start, "{entries:?}");
        }
        // This session's event: the declared clock, no calibrations.
        let last = entries.last().unwrap();
        assert_eq!(last.clock, [1, 0, 2, 3, 4]);
        assert_eq!(last.bound_min_ns, NO_BOUND);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #1171 review: the zero identity is refused before any file is
    /// made, sealing or not, so a retry with a valid clock starts.
    #[test]
    fn a_zero_clock_is_refused_before_any_file_is_made() {
        let dir = temp_dir("group-zero-first");
        let groups = groups_dir(&dir);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let zero = crate::agent::GroupTimeEvidence::new(
            crate::integrity::time_producer::EventClock {
                clock: [0; 5],
                granularity: 1,
            },
            Duration::ZERO,
        );
        assert!(matches!(
            agent.start_group(start_group(&groups, Some(Capture::Strict)).with_time_evidence(zero)),
            Err(AgentError::ZeroEventClock)
        ));
        assert!(
            std::fs::read_dir(&groups).unwrap().next().is_none(),
            "no file made"
        );
        agent
            .start_group(
                start_group(&groups, Some(Capture::Strict))
                    .with_time_evidence(declared(Duration::ZERO)),
            )
            .unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1137 (ADR-0098 item 2): a signing Archive signs and anchors
    /// a group store's journal with its own signer, under the group
    /// declaration's journal identity; a group declaring none, or one of
    /// the Archive's own, is refused.
    #[test]
    fn a_signing_archive_signs_a_group_store() {
        use crate::agent::{ArchiveSigning, GroupTimeEvidence};
        use crate::integrity::journal::IntegrityJournal;
        use crate::integrity::ledger::{Ledger, read_entries};
        use crate::integrity::signing::{BacklogPolicy, SigningConfig};
        use crate::integrity::test_key::TestKey;
        use crate::integrity::time_evidence::{DIR, entries_dir, read_sealed};
        use crate::integrity::time_producer::EventClock;
        use crate::integrity::trust::{
            Algorithm, Custody, HEADS_FILE, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH,
            RegistryAction, RegistryEntry, SIGNED_HEAD_LENGTH, TrustRoot, key_id,
        };
        let dir = temp_dir("group-signed-evidence");
        let groups = groups_dir(&dir);
        std::fs::create_dir(groups.join(DIR)).unwrap();
        let archive = [7u8; 32];
        let authority = TestKey::from_seed([1; 32]);
        let archival = TestKey::from_seed([9; 32]);
        let trust = TrustRoot {
            archive_id: archive,
            authorities: vec![authority.public()],
        };
        // The operator registers the archival key in each journal it signs.
        for journal_dir in [dir.clone(), entries_dir(&groups)] {
            let mut journal = IntegrityJournal::open(StdDisk, &journal_dir)
                .unwrap()
                .journal;
            let mut keys =
                Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &journal_dir, KEYS_FILE).unwrap();
            let mut entry = RegistryEntry {
                action: RegistryAction::Register,
                algorithm: Algorithm::Ed25519,
                custody: Custody::Declared,
                sequence: 0,
                key_id: key_id(&archival.public()),
                public: archival.public(),
                effective: 0,
                evidence: [0; 32],
                endorsement: [0; 64],
            };
            entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
            KeyRegistry::new(trust.clone())
                .append(&entry, &mut journal, &mut keys)
                .unwrap();
        }
        let signing = ArchiveSigning {
            trust,
            journal_id: 1,
            time_evidence_journal_id: None,
            config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
            signer: Box::new(archival),
        };
        let config = AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn_signing(StdDisk, &dir, config, signing).unwrap();
        agent
            .set_calibration_source(Box::new(calibrations()))
            .unwrap();
        let clock = EventClock {
            clock: [1, 0, 2, 3, 4],
            granularity: 1,
        };
        let declared = GroupTimeEvidence::new(clock, Duration::from_secs(5));
        let started = |evidence: GroupTimeEvidence| {
            agent.start_group(
                start_group(&groups, Some(Capture::Strict)).with_time_evidence(evidence),
            )
        };
        assert!(matches!(
            started(declared),
            Err(AgentError::NoTimeEvidenceJournal)
        ));
        assert!(matches!(
            started(declared.with_journal_id(1)),
            Err(AgentError::SharedJournalId)
        ));
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        let mut sender = started(declared.with_journal_id(3)).unwrap();
        sender.admit().unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        let waiter = sender.waiter();
        assert_eq!(agent.stop(recording).unwrap().position, 3000);
        assert_eq!(waiter.wait_durable(1, Duration::from_secs(5)), Ok(1));
        // Another group of the directory under another identity: refused.
        let mut other = start_group(&groups, Some(Capture::Strict))
            .with_time_evidence(declared.with_journal_id(4));
        other.group_id = GROUP + 1;
        assert!(matches!(
            agent.start_group(other),
            Err(AgentError::GroupStoreJournalId {
                signed: 3,
                declared: 4
            })
        ));
        let store = entries_dir(&groups);
        let mut signed = Vec::new();
        for _ in 0..5000 {
            signed = read_entries::<_, SIGNED_HEAD_LENGTH>(&mut StdDisk, &store, HEADS_FILE)
                .unwrap_or_default();
            if !signed.is_empty() && !read_sealed(StdDisk, &groups).unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // #1172 review P1: stopping the group with its store's signing in
        // flight never stalls the shared signer: the directory's signing
        // lives on, so the Archive's own heads keep being signed.
        let own = |dir: &Path| {
            read_entries::<_, SIGNED_HEAD_LENGTH>(&mut StdDisk, dir, HEADS_FILE)
                .unwrap_or_default()
                .len()
        };
        agent.stop_group(GROUP).unwrap();
        let before = own(&dir);
        let drained = Arc::new(AtomicBool::new(false));
        let later = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        agent.stop(later).unwrap();
        let mut after = before;
        for _ in 0..10_000 {
            after = own(&dir);
            if after > before {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        agent.shutdown().unwrap();
        assert!(after > before, "the Archive's heads are still signed");
        assert!(!signed.is_empty(), "the group store's head is signed");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1137: the all zero clock identity is reserved; declaring it
    /// is refused.
    #[test]
    fn a_zero_event_clock_is_refused() {
        use crate::agent::GroupTimeEvidence;
        use crate::integrity::time_evidence::DIR;
        use crate::integrity::time_producer::EventClock;
        let dir = temp_dir("group-zero-clock");
        let groups = groups_dir(&dir);
        std::fs::create_dir(groups.join(DIR)).unwrap();
        let config = AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let zero = EventClock {
            clock: [0; 5],
            granularity: 1,
        };
        assert!(matches!(
            agent.start_group(
                start_group(&groups, Some(Capture::Strict))
                    .with_time_evidence(GroupTimeEvidence::new(zero, Duration::ZERO)),
            ),
            Err(AgentError::ZeroEventClock)
        ));
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1140: the Archive's own directory reached by a relative
    /// path, a `..` detour or a link is still the Archive's directory, and
    /// refused; a directory that does not resolve is refused, typed; and a
    /// group's own directory reached through a detour still starts.
    #[test]
    fn the_archives_directory_by_any_path_is_refused_when_sealing() {
        let dir = temp_dir("group-canonical");
        let config = AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let groups = groups_dir(&dir);
        // A relative path from the process's current directory.
        let cwd = std::env::current_dir().unwrap();
        let mut relative = PathBuf::new();
        for _ in cwd.components().skip(1) {
            relative.push("..");
        }
        relative.push(dir.strip_prefix("/").unwrap());
        // A detour through the group directory.
        let detour = groups.join("..");
        let link = dir.with_file_name(format!(
            "{}-link",
            dir.file_name().unwrap().to_string_lossy()
        ));
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        for spelled in [relative, detour, link.clone()] {
            match agent.start_group(start_group(&spelled, Some(Capture::Strict))) {
                Err(AgentError::GroupInArchiveDirectory { dir: named }) => {
                    assert_eq!(named, spelled);
                }
                other => panic!("{spelled:?}: {other:?}"),
            }
        }
        let missing = dir.join("no-such-directory");
        match agent.start_group(start_group(&missing, Some(Capture::Strict))) {
            Err(AgentError::GroupDirectoryUnresolved { dir: named, kind }) => {
                assert_eq!(named, missing);
                assert_eq!(kind, std::io::ErrorKind::NotFound);
            }
            other => panic!("{other:?}"),
        }
        // The group's own directory, through a detour, is not refused.
        let own = groups.join("..").join("groups");
        assert!(
            agent
                .start_group(start_group(&own, Some(Capture::Strict)))
                .is_ok()
        );
        agent.shutdown().unwrap();
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1149: with sealing on, the Archive's own directory moved
    /// while it runs refuses a group start, naming that directory, and
    /// leaves no journal in the group's directory.
    #[test]
    fn a_group_is_refused_when_the_archives_directory_does_not_resolve() {
        let dir = temp_dir("group-own-unresolved");
        let config = AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let groups = temp_dir("group-own-unresolved-groups");
        let moved = dir.with_file_name(format!(
            "{}-moved",
            dir.file_name().unwrap().to_string_lossy()
        ));
        std::fs::rename(&dir, &moved).unwrap();
        match agent.start_group(start_group(&groups, Some(Capture::Strict))) {
            Err(error @ AgentError::GroupDirectoryUnresolved { .. }) => {
                // The text does not call the Archive's directory the
                // group's.
                assert!(
                    error.to_string().contains("or the Archive's own"),
                    "{error}"
                );
                let AgentError::GroupDirectoryUnresolved { dir: named, kind } = error else {
                    unreachable!()
                };
                assert_eq!(named, dir);
                assert_eq!(kind, std::io::ErrorKind::NotFound);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read_dir(&groups).unwrap().count(), 0);
        std::fs::rename(&moved, &dir).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&groups).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1112: with sealing on, a group whose journal directory is the
    /// Archive's own is refused at its start, naming the directory, and
    /// leaves no journal behind; with sealing off it starts.
    #[test]
    fn a_group_journal_in_the_archives_directory_is_refused_when_sealing() {
        let dir = temp_dir("group-in-archive");
        let config = AgentConfig {
            seal_interval: Some(Duration::from_millis(1)),
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let before = std::fs::read_dir(&dir).unwrap().count();
        match agent.start_group(start_group(&dir, Some(Capture::Strict))) {
            Err(AgentError::GroupInArchiveDirectory { dir: named }) => assert_eq!(named, dir),
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), before);
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let dir = temp_dir("group-in-archive-unsealed");
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        assert!(
            agent
                .start_group(start_group(&dir, Some(Capture::Strict)))
                .is_ok()
        );
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1148: a shutdown releases the integrity journal lock of a
    /// sealed group's directory before it returns: opened at once, many
    /// times over, it is never `Locked` (no child process runs here).
    #[test]
    fn a_shutdown_releases_the_group_integrity_journal_lock() {
        use crate::integrity::journal::IntegrityJournal;
        for round in 0..100 {
            let dir = temp_dir(&format!("group-lock-{round}"));
            let groups = groups_dir(&dir);
            let config = AgentConfig {
                seal_interval: Some(Duration::from_millis(1)),
                ..AgentConfig::default()
            };
            let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
            let _sender = agent
                .start_group(start_group(&groups, Some(Capture::Strict)))
                .unwrap();
            // Wait, bounded, until the agent holds the group directory's
            // integrity journal (its first open is lazy, at a duty): only
            // then does the open after shutdown test the lock's release.
            // The test never opens it before: an open of its own would
            // take the lock and make the agent's open fail. The agent
            // creates the file and locks it at once, so once the file
            // exists a single open must see `Locked`. Under load the
            // file can exist a moment before its lock: wait, by deadline,
            // for the agent's first record, which it writes only holding
            // the lock.
            let journal_file = groups.join(crate::integrity::journal::JOURNAL_FILE);
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            while std::fs::metadata(&journal_file).map_or(0, |metadata| metadata.len()) == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "round {round}: the agent never sealed into the journal"
                );
                std::thread::sleep(Duration::from_micros(200));
            }
            match IntegrityJournal::open(StdDisk, &groups) {
                Err(crate::integrity::journal::IntegrityError::Locked) => {}
                other => panic!("round {round}: the agent does not hold the lock: {other:?}"),
            }
            agent.shutdown().unwrap();
            if let Err(error) = IntegrityJournal::open(StdDisk, &groups) {
                panic!("round {round}: {error:?}");
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A reference its recording stops short of: a strict group ends, a
    /// best-effort one marks it and goes on.
    #[test]
    fn a_recording_that_stops_short_settles_its_references() {
        for capture in [Capture::Strict, Capture::BestEffort] {
            let dir = temp_dir("group-short");
            let groups = groups_dir(&dir);
            let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
            let drained = Arc::new(AtomicBool::new(false));
            let recording = agent.start(start(chunks(32, false, &drained))).unwrap();
            wait(&drained);
            let mut sender = agent
                .start_group(start_group(&groups, Some(capture)))
                .unwrap();
            sender.send(&referencing(1, recording), 1).unwrap();
            let waiter = sender.waiter();
            assert_eq!(agent.stop(recording).unwrap().position, 32);
            match capture {
                Capture::Strict => {
                    assert!(matches!(
                        waiter.wait_durable(1, Duration::from_secs(5)),
                        Err(crate::group::capture::WaitError::Stopped {
                            state: GroupState::Ended,
                            ..
                        })
                    ));
                    assert_eq!(sender.admit(), Err(Refusal::Ended));
                }
                Capture::BestEffort => {
                    assert_eq!(waiter.wait_durable(1, Duration::from_secs(5)), Ok(1));
                    assert_eq!(sender.state(), GroupState::Running);
                }
            }
            agent.shutdown().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// An `async` recording vouches for nothing: the catalog keeps it as
    /// `async`, a reference to it never completes while it records, and
    /// its stop marks the reference unavailable whatever it wrote.
    #[test]
    fn an_async_recording_covers_no_reference() {
        let dir = temp_dir("group-async");
        let groups = groups_dir(&dir);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent
            .start(StartRecording {
                mode: Mode::Async {
                    on_lap: crate::recorder::OnLap::Resume,
                },
                ..start(chunks(3000, false, &drained))
            })
            .unwrap();
        wait(&drained);
        assert!(!agent.recordings().unwrap()[0].required);
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::BestEffort)))
            .unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        for _ in 0..5000 {
            if sender.view().delivered_seq() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // Drained, and never complete: the recording vouches for nothing.
        for _ in 0..200 {
            assert_eq!(sender.view().snapshot(), (1, 0, 0));
            std::thread::sleep(Duration::from_millis(1));
        }
        agent.stop(recording).unwrap();
        assert_eq!(
            sender.waiter().wait_durable(1, Duration::from_secs(5)),
            Ok(1)
        );
        agent.shutdown().unwrap();
        // Marked, not covered: after a restart the event still completes,
        // though the recording vouches for nothing.
        let restarted = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let recovered = restarted.start_group(start_group(&groups, None)).unwrap();
        assert_eq!(recovered.view().snapshot(), (1, 1, 1));
        restarted.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A reference sent after its `async` recording ended is marked
    /// unavailable, whatever the recording wrote: it vouches for nothing.
    #[test]
    fn a_late_reference_to_an_ended_async_recording_is_marked() {
        let dir = temp_dir("group-late-async");
        let groups = groups_dir(&dir);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent
            .start(StartRecording {
                mode: Mode::Async {
                    on_lap: crate::recorder::OnLap::Resume,
                },
                ..start(chunks(3000, false, &drained))
            })
            .unwrap();
        wait(&drained);
        agent.stop(recording).unwrap();
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::BestEffort)))
            .unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        assert_eq!(
            sender.waiter().wait_durable(1, Duration::from_secs(5)),
            Ok(1)
        );
        agent.shutdown().unwrap();
        let restarted = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let recovered = restarted.start_group(start_group(&groups, None)).unwrap();
        assert_eq!(recovered.view().snapshot(), (1, 1, 1), "marked");
        restarted.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The operating system's files, failing every write and sync to a
    /// recording's segments once `fail` is set; group journals, in their
    /// own directory, and the catalog keep working.
    #[derive(Debug, Clone)]
    struct Failing {
        fail: Arc<AtomicBool>,
    }

    #[derive(Debug)]
    struct FailingFile {
        file: std::fs::File,
        segment: bool,
    }

    impl Failing {
        fn check(&self, file: &FailingFile) -> std::io::Result<()> {
            if file.segment && self.fail.load(Ordering::Acquire) {
                Err(std::io::Error::other("failing"))
            } else {
                Ok(())
            }
        }
    }

    fn segment(path: &Path) -> bool {
        path.extension().is_some_and(|extension| extension == "seg")
            && !path.components().any(|part| part.as_os_str() == "groups")
    }

    impl Disk for Failing {
        type File = FailingFile;

        fn create(&mut self, path: &Path) -> std::io::Result<FailingFile> {
            Ok(FailingFile {
                file: StdDisk.create(path)?,
                segment: segment(path),
            })
        }

        fn open(&mut self, path: &Path) -> std::io::Result<FailingFile> {
            Ok(FailingFile {
                file: StdDisk.open(path)?,
                segment: segment(path),
            })
        }

        fn open_read(&mut self, path: &Path) -> std::io::Result<FailingFile> {
            Ok(FailingFile {
                file: StdDisk.open_read(path)?,
                segment: segment(path),
            })
        }

        fn write_at(
            &mut self,
            file: &FailingFile,
            offset: u64,
            bytes: &[u8],
        ) -> std::io::Result<()> {
            self.check(file)?;
            StdDisk.write_at(&file.file, offset, bytes)
        }

        fn read_at(
            &mut self,
            file: &FailingFile,
            offset: u64,
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            StdDisk.read_at(&file.file, offset, buf)
        }

        fn len(&mut self, file: &FailingFile) -> std::io::Result<u64> {
            StdDisk.len(&file.file)
        }

        fn set_len(&mut self, file: &FailingFile, len: u64) -> std::io::Result<()> {
            self.check(file)?;
            StdDisk.set_len(&file.file, len)
        }

        fn sync(&mut self, file: &FailingFile) -> std::io::Result<()> {
            self.check(file)?;
            StdDisk.sync(&file.file)
        }

        fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
            StdDisk.sync_dir(dir)
        }

        fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
            StdDisk.list(dir)
        }

        fn remove(&mut self, path: &Path) -> std::io::Result<()> {
            StdDisk.remove(path)
        }

        fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
            StdDisk.rename(from, to)
        }
    }

    /// A stop whose close fails leaves no stop in the catalog: the agent
    /// settles the groups' references by what was durable before it, here
    /// nothing, so a strict group ends.
    #[test]
    fn a_failed_stop_settles_by_what_was_durable() {
        let dir = temp_dir("group-failed-stop");
        let groups = groups_dir(&dir);
        let fail = Arc::new(AtomicBool::new(false));
        let disk = Failing {
            fail: Arc::clone(&fail),
        };
        let agent = ArchiveHandle::spawn(disk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        for _ in 0..5000 {
            if sender.view().complete_recording_seq() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.view().complete_recording_seq(), 1);
        fail.store(true, Ordering::Release);
        assert!(agent.stop(recording).is_err());
        assert!(matches!(
            sender.waiter().wait_durable(1, Duration::from_secs(5)),
            Err(crate::group::capture::WaitError::Stopped {
                state: GroupState::Ended,
                ..
            })
        ));
        drop(agent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A recording whose store fails at its stop is not sealed to its
    /// end, and the Archive says so: one count and one event, with where
    /// its seals end, what it had written and the store as the reason
    /// (karyos#1380). That is for the run alone: the stop that failed
    /// left no stop in the catalog, so the next start settles the
    /// recording as recovered and seals what its index vouches for, here
    /// the whole of it (ADR-0132; karyos#1391; found by the review of
    /// karyos#1403, whose texts said a failed store stops the sealing
    /// for good).
    #[test]
    fn sealing_that_stops_at_a_failed_store_is_reported() {
        use crate::integrity::sealer::{SealingStop, SealingStopped};

        let dir = temp_dir("sealing-stopped-failed-store");
        let fail = Arc::new(AtomicBool::new(false));
        let disk = Failing {
            fail: Arc::clone(&fail),
        };
        let agent = ArchiveHandle::spawn(disk, &dir, sealing()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        // Per segment: nothing of it is durable, so nothing is sealed.
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        assert_eq!(agent.sealing_stopped(), 0);
        fail.store(true, Ordering::Release);
        assert!(agent.stop(recording).is_err());
        for _ in 0..5000 {
            if agent.sealing_stopped() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let stopped = SealingStopped::new(recording, 0, 3000, SealingStop::Unreadable);
        assert_eq!(agent.sealing_stopped(), 1);
        assert_eq!(agent.sealing_stops(), [stopped]);
        let mut events = Vec::new();
        for _ in 0..5000 {
            match agent.try_event() {
                Some(Event::SealingStopped(event)) => {
                    events.push(event);
                    break;
                }
                Some(_) => {}
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        assert_eq!(events, [stopped]);
        drop(agent);
        the_next_start_seals_it_whole(&dir, recording, 3000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The other way a store fails: while the recording goes on, at a
    /// write. The Archive reports the recording unsealed from where its
    /// seals end to what it had written, with the store as the reason,
    /// and the recording leaves the active ones without a stop in the
    /// catalog. So the next start settles it as recovered and seals what
    /// its index vouches for, the write that passed (ADR-0132;
    /// karyos#1391).
    #[test]
    fn sealing_that_stops_at_a_store_that_fails_while_it_records_is_sealed_by_the_next_start() {
        use crate::integrity::sealer::{SealingStop, SealingStopped};

        let dir = temp_dir("sealing-stopped-store-fails-recording");
        let fail = Arc::new(AtomicBool::new(false));
        let disk = Failing {
            fail: Arc::clone(&fail),
        };
        let agent = ArchiveHandle::spawn(disk, &dir, sealing()).unwrap();
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let first = frames(10, 1);
        // Per segment: nothing of it is durable, so nothing is sealed.
        let recording = agent
            .start(StartRecording {
                source: Box::new(Released {
                    position: 0,
                    chunks: vec![first.clone(), frames(10, 2)].into(),
                    released: Arc::clone(&released),
                    read: 0,
                }),
                ..start(Chunks::default())
            })
            .unwrap();
        // The first write is in its file; the second one fails.
        let segment = dir.join(format!("{recording:016x}-{:016x}.seg", 0));
        for _ in 0..5000 {
            if std::fs::read(&segment).is_ok_and(|bytes| bytes.starts_with(&first)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(agent.sealing_stopped(), 0);
        fail.store(true, Ordering::Release);
        released.store(2, Ordering::Release);
        for _ in 0..5000 {
            if agent.sealing_stopped() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let stopped = SealingStopped::new(recording, 0, 960, SealingStop::Unreadable);
        assert_eq!(agent.sealing_stops(), [stopped]);
        drop(agent);
        the_next_start_seals_it_whole(&dir, recording, 960);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The start after a run whose store failed for `recording`, on a
    /// store that works: the run left the recording no stop, so this
    /// start settles it as recovered at `end` and seals it from its
    /// start, of which nothing was sealed, in one closing seal; it lists
    /// no recording unsealed past a loss.
    fn the_next_start_seals_it_whole(dir: &Path, recording: u64, end: u64) {
        use crate::integrity::SealKind;

        let agent = ArchiveHandle::spawn(StdDisk, dir, sealing()).unwrap();
        let sealed = agent.sealed_at_recovery();
        assert_eq!(
            (sealed.recordings, sealed.seals, sealed.bytes, sealed.unread),
            (1, 1, end, 0)
        );
        assert!(agent.sealing_stopped_at_start().is_empty());
        assert_eq!(agent.sealing_stopped(), 0);
        agent.shutdown().unwrap();
        let catalog = crate::catalog::Catalog::open(StdDisk, dir).unwrap().catalog;
        let stops: Vec<(StopReason, u64)> = catalog
            .recordings()
            .iter()
            .filter(|listed| listed.id == recording)
            .filter_map(|listed| listed.stop)
            .map(|stop| (stop.reason, stop.position))
            .collect();
        assert_eq!(stops, [(StopReason::Recovered, end)]);
        drop(catalog);
        let (records, inconsistency) =
            crate::integrity::journal::read_records(&mut crate::disk::ReadOnly(StdDisk), dir)
                .unwrap();
        assert!(inconsistency.is_none(), "{inconsistency:?}");
        let seals: Vec<(SealKind, u64, u64)> = records
            .iter()
            .filter(|record| {
                record.subject == recording
                    && matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment)
            })
            .map(|record| (record.kind, record.start, record.end))
            .collect();
        assert_eq!(seals, [(SealKind::ClosedSegment, 0, end)]);
    }

    /// A recording whose store fails while it records leaves no stop in
    /// the catalog: the agent settles the groups' references by what was
    /// durable before, here nothing, so a strict group ends.
    #[test]
    fn a_store_failure_settles_by_what_was_durable() {
        let dir = temp_dir("group-store-failure");
        let groups = groups_dir(&dir);
        let fail = Arc::new(AtomicBool::new(false));
        let disk = Failing {
            fail: Arc::clone(&fail),
        };
        let agent = ArchiveHandle::spawn(disk, &dir, AgentConfig::default()).unwrap();
        let gate = Arc::new(AtomicBool::new(false));
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent
            .start(start(Chunks {
                gate: Some(Arc::clone(&gate)),
                ..chunks(3000, false, &drained)
            }))
            .unwrap();
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        for _ in 0..5000 {
            if sender.view().delivered_seq() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // The recording's first write fails.
        fail.store(true, Ordering::Release);
        gate.store(true, Ordering::Release);
        assert!(matches!(
            sender.waiter().wait_durable(1, Duration::from_secs(5)),
            Err(crate::group::capture::WaitError::Stopped {
                state: GroupState::Ended,
                ..
            })
        ));
        drop(agent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A source that hands out its chunks as they are released.
    struct Released {
        position: u64,
        chunks: VecDeque<Vec<u8>>,
        released: Arc<std::sync::atomic::AtomicUsize>,
        read: usize,
    }

    impl FrameSource for Released {
        fn position(&self) -> u64 {
            self.position
        }

        fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
            if self.read >= self.released.load(Ordering::Acquire) {
                return Ok(Frames::Pending);
            }
            let Some(chunk) = self.chunks.pop_front() else {
                return Ok(Frames::Pending);
            };
            self.read += 1;
            let position = self.position;
            out[..chunk.len()].copy_from_slice(&chunk);
            self.position += chunk.len() as u64;
            Ok(Frames::Copied {
                position,
                len: chunk.len(),
                next: self.position,
            })
        }

        fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
            Ok(())
        }

        fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
            self.position = to;
            Ok(to)
        }
    }

    /// An `async` recording whose store fails vouches for nothing, even
    /// with its frames durable past a reference: a strict group ends.
    #[test]
    fn an_async_store_failure_covers_no_reference() {
        let dir = temp_dir("group-async-failure");
        let groups = groups_dir(&dir);
        let fail = Arc::new(AtomicBool::new(false));
        let disk = Failing {
            fail: Arc::clone(&fail),
        };
        let agent = ArchiveHandle::spawn(disk, &dir, AgentConfig::default()).unwrap();
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let recording = agent
            .start(StartRecording {
                mode: Mode::Async {
                    on_lap: crate::recorder::OnLap::Resume,
                },
                policy: SyncPolicy::Every { interval_ns: 0 },
                source: Box::new(Released {
                    position: 0,
                    chunks: vec![vec![7u8; 3000], vec![8u8; 3000]].into(),
                    released: Arc::clone(&released),
                    read: 0,
                }),
                ..start(chunks(0, false, &Arc::default()))
            })
            .unwrap();
        // The first chunk is durable.
        for _ in 0..5000 {
            if agent.describe(recording).unwrap().end == 3000 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(agent.describe(recording).unwrap().end, 3000);
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        for _ in 0..5000 {
            if sender.view().delivered_seq() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // The second chunk's write fails.
        fail.store(true, Ordering::Release);
        released.store(2, Ordering::Release);
        assert!(matches!(
            sender.waiter().wait_durable(1, Duration::from_secs(5)),
            Err(crate::group::capture::WaitError::Stopped {
                state: GroupState::Ended,
                ..
            })
        ));
        drop(agent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A group is captured once, within the agent's bound, and stopped by
    /// id: its journal closed and its sender then refusing.
    #[test]
    fn groups_start_once_and_stop_by_id() {
        let dir = temp_dir("group-commands");
        let groups = groups_dir(&dir);
        let config = AgentConfig {
            max_groups: 1,
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        assert!(matches!(
            agent.start_group(start_group(&groups, Some(Capture::Strict))),
            Err(AgentError::Full { what: "groups", .. })
        ));
        assert_eq!(agent.refused(), 1);
        assert!(matches!(
            agent.stop_group(GROUP + 1),
            Err(AgentError::Unknown { .. })
        ));
        agent.stop_group(GROUP).unwrap();
        assert_eq!(sender.admit(), Err(Refusal::Ended));
        let config = AgentConfig::default();
        drop(agent);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let _first = agent.start_group(start_group(&groups, None)).unwrap();
        assert!(matches!(
            agent.start_group(start_group(&groups, None)),
            Err(AgentError::GroupCaptured { id: GROUP })
        ));
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Settings that cannot work are refused before the journal exists,
    /// so a retry with the same new group starts it.
    #[test]
    fn a_refused_group_start_leaves_no_journal() {
        let dir = temp_dir("group-refused");
        let groups = groups_dir(&dir);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut refused = start_group(&groups, Some(Capture::Strict));
        refused.capture.in_flight = 0;
        assert!(matches!(
            agent.start_group(refused),
            Err(AgentError::Capture(CaptureError::InFlight))
        ));
        let mut unsynced = start_group(&groups, Some(Capture::Strict));
        unsynced.journal.policy = SyncPolicy::None;
        assert!(matches!(
            agent.start_group(unsynced),
            Err(AgentError::Capture(CaptureError::NoSync))
        ));
        agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A reference drained after its recording failed, past the frames
    /// durable at the failure: marked in best effort, and a strict group
    /// ends.
    #[test]
    fn a_late_uncovered_reference_to_a_failed_recording_is_settled() {
        for capture in [Capture::BestEffort, Capture::Strict] {
            let dir = temp_dir("probe-late-uncovered");
            let groups = groups_dir(&dir);
            let fail = Arc::new(AtomicBool::new(false));
            let (agent, recording, released) = failing_required(&dir, &fail);
            let mut sender = agent
                .start_group(start_group(&groups, Some(capture)))
                .unwrap();
            fail.store(true, Ordering::Release);
            released.store(2, Ordering::Release);
            let event = agent.event(Duration::from_secs(5));
            assert!(matches!(event, Some(Event::Failed { .. })), "{event:?}");
            let mut out = vec![0u8; MAX_RECORD];
            let mut bytes = Vec::new();
            for record in [
                GroupRecord::Message(MessageEvent {
                    group_seq: 1,
                    logical_time: 1,
                    incarnation: 1,
                    position: 3000,
                    extent: 64,
                    stream_id: 10,
                    session_id: 3,
                    lane: karyos_sys::frame::Lane::ZERO,
                    reserved_value: 0,
                    end_of_stream: false,
                    extension: None,
                    payload: Payload::Reference {
                        recording_id: recording,
                        length: 10,
                    },
                    image: 0,
                }),
                GroupRecord::End(EventEnd {
                    group_seq: 1,
                    observations: 0,
                    outcome: EndOutcome::Complete,
                }),
            ] {
                let length = record.encode(&mut out).unwrap();
                bytes.extend_from_slice(&out[..length]);
            }
            sender.send(&bytes, 1).unwrap();
            let result = sender.waiter().wait_durable(1, Duration::from_secs(3));
            match capture {
                Capture::BestEffort => assert_eq!(result, Ok(1)),
                Capture::Strict => assert!(matches!(
                    result,
                    Err(crate::group::capture::WaitError::Stopped {
                        state: GroupState::Ended,
                        ..
                    })
                )),
            }
            drop(agent);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// `stop_group` returns promptly while a best-effort sender, past its
    /// in-flight bound, keeps sending: the sender is refused as closing.
    #[test]
    #[allow(clippy::too_many_lines, reason = "one scenario")]
    fn stop_group_refuses_a_live_sender() {
        let dir = temp_dir("probe-live-sender");
        let groups = groups_dir(&dir);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
        wait(&drained);
        agent.stop(recording).unwrap();
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::BestEffort)))
            .unwrap();
        // Event 1 ends incomplete: the best-effort prefixes stop, and the
        // in-flight bound no longer holds the sender back.
        let mut first = referencing(1, recording);
        let mut out = vec![0u8; MAX_RECORD];
        let end = GroupRecord::End(EventEnd {
            group_seq: 1,
            observations: 0,
            outcome: EndOutcome::Incomplete,
        });
        let length = end.encode(&mut out).unwrap();
        let complete_len = {
            let complete = GroupRecord::End(EventEnd {
                group_seq: 1,
                observations: 0,
                outcome: EndOutcome::Complete,
            });
            complete.encode(&mut vec![0u8; MAX_RECORD]).unwrap()
        };
        first.truncate(first.len() - complete_len);
        first.extend_from_slice(&out[..length]);
        sender.admit().unwrap();
        sender.send(&first, 1).unwrap();
        let halt = Arc::new(AtomicBool::new(false));
        let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let producer = {
            let halt = Arc::clone(&halt);
            let sent = Arc::clone(&sent);
            std::thread::spawn(move || {
                let mut seq = 2u64;
                while !halt.load(Ordering::Acquire) {
                    match sender.admit() {
                        Ok(()) => {
                            if let Err(refusal) = sender.send(&referencing(seq, recording), seq) {
                                return Some(refusal);
                            }
                            sent.store(seq, Ordering::Release);
                            seq += 1;
                        }
                        Err(refusal @ (Refusal::Ended | Refusal::Failed | Refusal::Closing)) => {
                            return Some(refusal);
                        }
                        Err(_) => std::thread::yield_now(),
                    }
                }
                None
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        let fired = Arc::new(AtomicBool::new(false));
        let watchdog = {
            let halt = Arc::clone(&halt);
            let fired = Arc::clone(&fired);
            std::thread::spawn(move || {
                // Stops the sender if the stop hangs; ends early once it
                // returned.
                for _ in 0..1500 {
                    if halt.load(Ordering::Acquire) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if !halt.swap(true, Ordering::AcqRel) {
                    fired.store(true, Ordering::Release);
                }
            })
        };
        let begun = std::time::Instant::now();
        let result = agent.stop_group(GROUP);
        let took = begun.elapsed();
        // The closed group refuses the sender, which then stops on its own.
        let state = producer.join().unwrap();
        halt.store(true, Ordering::Release);
        watchdog.join().unwrap();
        result.unwrap();
        assert!(!fired.load(Ordering::Acquire), "took {took:?}");
        assert!(took < Duration::from_secs(5), "took {took:?}");
        assert!(sent.load(Ordering::Acquire) > 1);
        // Refused as closing, or as ended once the close was done.
        assert!(
            matches!(state, Some(Refusal::Closing | Refusal::Ended)),
            "{state:?}"
        );
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Failures arrive one after another, more than the recording cap,
    /// while a group runs: each failed entry is dropped, when a start needs
    /// its slot, once the group has read its ring empty after the failure,
    /// so the cap's slots come back. A reference sent after the latest
    /// failure settles by its durable frames; one to a reclaimed entry is
    /// settled as uncovered, never left waiting.
    #[test]
    fn failed_entries_last_until_the_groups_have_read_past_them() {
        let dir = temp_dir("group-many-failures");
        let groups = groups_dir(&dir);
        let fail = Arc::new(AtomicBool::new(false));
        let disk = Failing {
            fail: Arc::clone(&fail),
        };
        let config = AgentConfig {
            max_recordings: 2,
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(disk, &dir, config).unwrap();
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::BestEffort)))
            .unwrap();
        let mut first = None;
        let mut last = 0;
        for round in 0..6 {
            fail.store(false, Ordering::Release);
            let released = Arc::new(std::sync::atomic::AtomicUsize::new(1));
            // A start can meet the slot of the previous failure until the
            // group has read past it: retried, never refused for good.
            let mut started = None;
            for _ in 0..5000 {
                match agent.start(StartRecording {
                    policy: SyncPolicy::Every { interval_ns: 0 },
                    source: Box::new(Released {
                        position: 0,
                        chunks: vec![vec![7u8; 3000], vec![8u8; 3000]].into(),
                        released: Arc::clone(&released),
                        read: 0,
                    }),
                    ..start(chunks(0, false, &Arc::default()))
                }) {
                    Ok(id) => {
                        started = Some(id);
                        break;
                    }
                    Err(AgentError::Full { .. }) => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("{error:?}"),
                }
            }
            last = started.unwrap_or_else(|| panic!("round {round}: refused for good"));
            first.get_or_insert(last);
            for _ in 0..5000 {
                if agent.describe(last).unwrap().end == 3000 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            fail.store(true, Ordering::Release);
            released.store(2, Ordering::Release);
            let event = agent.event(Duration::from_secs(5));
            assert!(matches!(event, Some(Event::Failed { .. })), "{event:?}");
        }
        // The latest failure's entry is kept: its durable frames cover.
        sender.send(&referencing(1, last), 1).unwrap();
        assert_eq!(
            sender.waiter().wait_durable(1, Duration::from_secs(5)),
            Ok(1)
        );
        // The first one's was reclaimed: a reference that raced it covers
        // nothing, and is marked rather than left waiting.
        sender.send(&referencing(2, first.unwrap()), 2).unwrap();
        assert_eq!(
            sender.waiter().wait_durable(2, Duration::from_secs(5)),
            Ok(2)
        );
        assert_eq!(sender.state(), GroupState::Running);
        drop(agent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn failing_required(
        dir: &Path,
        fail: &Arc<AtomicBool>,
    ) -> (ArchiveHandle, u64, Arc<std::sync::atomic::AtomicUsize>) {
        let disk = Failing {
            fail: Arc::clone(fail),
        };
        let agent = ArchiveHandle::spawn(disk, dir, AgentConfig::default()).unwrap();
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let recording = agent
            .start(StartRecording {
                policy: SyncPolicy::Every { interval_ns: 0 },
                source: Box::new(Released {
                    position: 0,
                    chunks: vec![vec![7u8; 3000], vec![8u8; 3000]].into(),
                    released: Arc::clone(&released),
                    read: 0,
                }),
                ..start(chunks(0, false, &Arc::default()))
            })
            .unwrap();
        for _ in 0..5000 {
            if agent.describe(recording).unwrap().end == 3000 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        (agent, recording, released)
    }

    /// A reference drained after its `required` recording failed is
    /// settled by the frames durable at the failure: covered, in each mode.
    #[test]
    fn a_late_reference_to_a_failed_recording_is_settled() {
        for capture in [Capture::BestEffort, Capture::Strict] {
            let dir = temp_dir("probe-late-failed");
            let groups = groups_dir(&dir);
            let fail = Arc::new(AtomicBool::new(false));
            let (agent, recording, released) = failing_required(&dir, &fail);
            let mut sender = agent
                .start_group(start_group(&groups, Some(capture)))
                .unwrap();
            fail.store(true, Ordering::Release);
            released.store(2, Ordering::Release);
            let event = agent.event(Duration::from_secs(5));
            assert!(matches!(event, Some(Event::Failed { .. })), "{event:?}");
            // Sent before the failure was known, drained after it.
            sender.send(&referencing(1, recording), 1).unwrap();
            let result = sender.waiter().wait_durable(1, Duration::from_secs(5));
            assert_eq!(result, Ok(1), "{capture:?}");
            assert_eq!(sender.view().snapshot(), (1, 1, 1), "{capture:?}");
            assert_eq!(sender.state(), GroupState::Running, "{capture:?}");
            drop(agent);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// After a restart, a stopped `async` recording still vouches for
    /// nothing: a strict group that referred to it stays ended.
    #[test]
    fn a_stopped_async_recording_covers_nothing_after_a_restart() {
        let dir = temp_dir("probe-async-restart");
        let groups = groups_dir(&dir);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let drained = Arc::new(AtomicBool::new(false));
        let recording = agent
            .start(StartRecording {
                mode: Mode::Async {
                    on_lap: crate::recorder::OnLap::Resume,
                },
                ..start(chunks(3000, false, &drained))
            })
            .unwrap();
        wait(&drained);
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        agent.stop(recording).unwrap();
        let live = sender.waiter().wait_durable(1, Duration::from_secs(5));
        assert!(
            matches!(
                live,
                Err(crate::group::capture::WaitError::Stopped {
                    state: GroupState::Ended,
                    ..
                })
            ),
            "{live:?}"
        );
        agent.shutdown().unwrap();
        let restarted = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let recovered = restarted.start_group(start_group(&groups, None)).unwrap();
        let again = recovered.waiter().wait_durable(1, Duration::from_secs(2));
        assert!(
            matches!(
                again,
                Err(crate::group::capture::WaitError::Stopped {
                    state: GroupState::Ended,
                    ..
                })
            ),
            "{again:?}"
        );
        restarted.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A `required` recording fails with a waiting reference its durable
    /// frames cover: settled covered, and the strict group runs on.
    #[test]
    fn a_failed_required_recording_covers_by_its_durable_frames() {
        let dir = temp_dir("probe-failed-covers");
        let groups = groups_dir(&dir);
        let fail = Arc::new(AtomicBool::new(false));
        let (agent, recording, released) = failing_required(&dir, &fail);
        let mut start = start_group(&groups, Some(Capture::Strict));
        start.journal.policy = SyncPolicy::PerSegment;
        let mut sender = agent.start_group(start).unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        for _ in 0..5000 {
            if sender.view().complete_recording_seq() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.view().snapshot(), (1, 1, 0));
        fail.store(true, Ordering::Release);
        released.store(2, Ordering::Release);
        let event = agent.event(Duration::from_secs(5));
        assert!(matches!(event, Some(Event::Failed { .. })), "{event:?}");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(sender.state(), GroupState::Running);
        assert_eq!(sender.view().complete_recording_seq(), 1);
        drop(agent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A store failure with frames written and not durable settles by the
    /// durable ones, none here: a strict group ends.
    #[test]
    fn a_store_failure_settles_by_durable_not_written() {
        let dir = temp_dir("probe-written");
        let groups = groups_dir(&dir);
        let fail = Arc::new(AtomicBool::new(false));
        let disk = Failing {
            fail: Arc::clone(&fail),
        };
        let agent = ArchiveHandle::spawn(disk, &dir, AgentConfig::default()).unwrap();
        let released = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let recording = agent
            .start(StartRecording {
                source: Box::new(Released {
                    position: 0,
                    chunks: vec![vec![7u8; 3000], vec![8u8; 3000]].into(),
                    released: Arc::clone(&released),
                    read: 0,
                }),
                ..start(chunks(0, false, &Arc::default()))
            })
            .unwrap();
        let mut sender = agent
            .start_group(start_group(&groups, Some(Capture::Strict)))
            .unwrap();
        sender.send(&referencing(1, recording), 1).unwrap();
        for _ in 0..5000 {
            if sender.view().complete_recording_seq() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.view().snapshot(), (1, 1, 0));
        fail.store(true, Ordering::Release);
        released.store(2, Ordering::Release);
        let event = agent.event(Duration::from_secs(5));
        assert!(matches!(event, Some(Event::Failed { .. })), "{event:?}");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(sender.state(), GroupState::Ended);
        drop(agent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An event sent right before `stop_group` is drained into the journal
    /// before it closes.
    #[test]
    fn stop_group_drains_the_ring() {
        for _ in 0..20 {
            let dir = temp_dir("probe-stop-group");
            let groups = groups_dir(&dir);
            let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
            let drained = Arc::new(AtomicBool::new(false));
            let recording = agent.start(start(chunks(3000, false, &drained))).unwrap();
            wait(&drained);
            agent.stop(recording).unwrap();
            let mut sender = agent
                .start_group(start_group(&groups, Some(Capture::Strict)))
                .unwrap();
            sender.admit().unwrap();
            sender.send(&referencing(1, recording), 1).unwrap();
            agent.stop_group(GROUP).unwrap();
            agent.shutdown().unwrap();
            let restarted = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
            let recovered = restarted.start_group(start_group(&groups, None)).unwrap();
            assert_eq!(recovered.view().snapshot(), (1, 1, 1));
            restarted.shutdown().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}

mod checkpoints {
    //! A9-3: a group's checkpoints through the agent: written in chunks
    //! under the cycle's byte budget, recorded, read back after a restart,
    //! and a range they open waking the waiters on events it let go.

    use super::*;
    use crate::group::capture::{CaptureConfig, GroupState, WaitError};
    use crate::group::checkpoint::{LastCheckpoint, recorded_end, store_dir};
    use crate::group::journal::{JournalConfig, MIN_SEGMENT_LENGTH};
    use crate::group::record::{
        Capture, EndOutcome, EventEnd, GapMarker, GapReason, GroupRecord, MAX_RECORD, TimerEvent,
    };

    const GROUP: u64 = 6;

    fn journal_config(policy: SyncPolicy) -> JournalConfig {
        JournalConfig {
            segment_length: MIN_SEGMENT_LENGTH,
            policy,
        }
    }

    fn start(
        dir: &Path,
        capture: Option<Capture>,
        policy: SyncPolicy,
        in_flight: usize,
    ) -> StartGroup {
        StartGroup {
            group_id: GROUP,
            dir: dir.join("groups"),
            new: capture.map(|capture| NewGroup {
                first_group_seq: 1,
                inline_threshold: 4096,
                capture,
                manifest: b"m".to_vec(),
            }),
            journal: journal_config(policy),
            capture: CaptureConfig {
                ring_capacity: 1 << 16,
                max_event: 4096,
                in_flight,
            },
            checkpoints: Some(GroupCheckpoints {
                max_checkpoint: 300_000,
                reopen_hold: None,
            }),
            time_evidence: None,
        }
    }

    fn dirs(name: &str) -> PathBuf {
        let dir = temp_dir(name);
        std::fs::create_dir(dir.join("groups")).unwrap();
        std::fs::create_dir(store_dir(&dir.join("groups"))).unwrap();
        dir
    }

    fn encode(records: &[GroupRecord<'_>]) -> Vec<u8> {
        let mut out = vec![0u8; MAX_RECORD];
        let mut bytes = Vec::new();
        for record in records {
            let length = record.encode(&mut out).unwrap();
            bytes.extend_from_slice(&out[..length]);
        }
        bytes
    }

    fn event(seq: u64) -> Vec<u8> {
        encode(&[
            GroupRecord::Timer(TimerEvent {
                group_seq: seq,
                logical_time: seq,
                timer_id: seq,
            }),
            GroupRecord::End(EventEnd {
                group_seq: seq,
                observations: 0,
                outcome: EndOutcome::Complete,
            }),
        ])
    }

    fn gap(seq: u64) -> Vec<u8> {
        encode(&[GroupRecord::Gap(GapMarker {
            from_seq: seq,
            to_seq: seq,
            reason: GapReason::RingFull,
        })])
    }

    /// Polls `handle` until its last checkpoint ended.
    fn ended(handle: &mut crate::group::checkpoint::CheckpointHandle) -> LastCheckpoint {
        // Bounded by a deadline, not a count of polls: a loaded host
        // stretches each 1 ms sleep (karyos#1067).
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        while std::time::Instant::now() < deadline {
            handle.poll();
            if let Some(last) = handle.last_checkpoint() {
                return last;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("the checkpoint never ended");
    }

    /// A 200 kB checkpoint through the handle, written 16 kB a cycle: it
    /// is recorded once whole, the buffer comes back, and after a restart
    /// the group and its store recover, the bytes read back exactly.
    #[test]
    fn a_checkpoint_through_the_handle_is_recorded_and_survives_a_restart() {
        let dir = dirs("checkpoint-restart");
        let config = AgentConfig {
            checkpoint_budget: 16 * 1024,
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let mut sender = agent
            .start_group(start(&dir, Some(Capture::Strict), policy, 64))
            .unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        assert!(sender.take_checkpoints().is_none(), "taken once");
        for seq in 1..=2 {
            sender.admit().unwrap();
            sender.send(&event(seq), seq).unwrap();
        }
        let snapshot: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        handle
            .checkpoint(2, 7, |buffer| {
                buffer[..snapshot.len()].copy_from_slice(&snapshot);
                snapshot.len()
            })
            .unwrap();
        let LastCheckpoint::Recorded(record) = ended(&mut handle) else {
            panic!("not recorded: {:?}", handle.last_checkpoint());
        };
        assert_eq!(
            (record.group_seq, record.checkpoint_id, record.length),
            (2, 1, 200_000)
        );
        assert_eq!(handle.stats().recorded, 1);
        // The buffer is back: another checkpoint is taken.
        sender.admit().unwrap();
        sender.send(&event(3), 3).unwrap();
        handle
            .checkpoint(3, 7, |buffer| {
                buffer[0] = 3;
                1
            })
            .unwrap();
        assert!(matches!(ended(&mut handle), LastCheckpoint::Recorded(_)));
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let restarted = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let mut recovered = restarted
            .start_group(start(&dir, None, policy, 64))
            .unwrap();
        assert_eq!(recovered.state(), GroupState::Running);
        assert!(recovered.take_checkpoints().is_some());
        restarted.stop_group(GROUP).unwrap();
        restarted.shutdown().unwrap();
        // The bytes, read back from the recovered store.
        let mut journal =
            GroupJournal::recover(StdDisk, &dir.join("groups"), GROUP, journal_config(policy))
                .unwrap()
                .journal;
        let end = recorded_end(&mut journal).unwrap();
        let mut store = CheckpointStore::recover(
            StdDisk,
            &store_dir(&dir.join("groups")),
            GROUP,
            journal_config(policy),
            end,
        )
        .unwrap();
        let mut bytes = vec![0u8; 200_000];
        store.read(record.position, &mut bytes).unwrap();
        assert_eq!(bytes, snapshot);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A best-effort group: event 1, then a gap at 2. A
    /// waiter on event 2 hears at once when the checkpoint at 2 opens a
    /// range: Stopped, never durable, not at its deadline. The range then
    /// takes events again, the in-flight bound back.
    #[test]
    fn a_range_opened_through_the_agent_wakes_a_waiter_and_lifts_the_stop() {
        let dir = dirs("checkpoint-range");
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut sender = agent
            .start_group(start(
                &dir,
                Some(Capture::BestEffort),
                SyncPolicy::Every { interval_ns: 0 },
                8,
            ))
            .unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        sender.room().unwrap();
        sender.send(&gap(2), 2).unwrap();
        let waiter = sender.waiter();
        let waiting = std::thread::spawn(move || {
            let begun = Instant::now();
            (
                waiter.wait_durable(2, Duration::from_secs(20)),
                begun.elapsed(),
            )
        });
        std::thread::sleep(Duration::from_millis(50));
        handle
            .checkpoint(2, 7, |buffer| {
                buffer[..5].copy_from_slice(b"state");
                5
            })
            .unwrap();
        assert!(matches!(ended(&mut handle), LastCheckpoint::Recorded(_)));
        let (woke, after) = waiting.join().unwrap();
        assert!(matches!(woke, Err(WaitError::Stopped { .. })), "{woke:?}");
        assert!(after < Duration::from_secs(10), "{after:?}");
        sender.admit().unwrap();
        sender.send(&event(3), 3).unwrap();
        // The new range's events become durable, its checkpoint held.
        assert_eq!(
            sender.waiter().wait_durable(3, Duration::from_secs(10)),
            Ok(3)
        );
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        assert_ne!(sender.state(), GroupState::Failed);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn start_with(dir: &Path, capture: Option<Capture>, policy: SyncPolicy) -> StartGroup {
        start(dir, capture, policy, 64)
    }

    /// Waits until `sender` admits an event.
    fn admitted(sender: &crate::group::capture::CaptureSender) {
        for _ in 0..10_000 {
            if sender.admit().is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("never admitted");
    }

    /// #426 re-check P1 and h4: with room for 2 events in flight, 6 end
    /// while a checkpoint reopening the range is written 1 byte a cycle.
    /// The reopening window holds them, configured (8) or by default
    /// (four times `in_flight`): the range opens over them, durable to 8,
    /// and a restart recovers it so, its recovery sized to the same hold.
    #[test]
    fn the_reopen_hold_spans_a_chunked_write_and_a_restart() {
        for (name, hold) in [("configured", Some(8)), ("default", None)] {
            let dir = dirs(&format!("checkpoint-hold-{name}"));
            let policy = SyncPolicy::Every { interval_ns: 0 };
            let started = |dir: &Path, capture: Option<Capture>| StartGroup {
                checkpoints: Some(GroupCheckpoints {
                    max_checkpoint: 300_000,
                    reopen_hold: hold,
                }),
                ..start(dir, capture, policy, 2)
            };
            let slow = AgentConfig {
                checkpoint_budget: 1,
                ..AgentConfig::default()
            };
            let agent = ArchiveHandle::spawn(StdDisk, &dir, slow).unwrap();
            let mut sender = agent
                .start_group(started(&dir, Some(Capture::BestEffort)))
                .unwrap();
            let mut handle = sender.take_checkpoints().unwrap();
            sender.admit().unwrap();
            sender.send(&event(1), 1).unwrap();
            sender.room().unwrap();
            sender.send(&gap(2), 2).unwrap();
            handle
                .checkpoint(2, 7, |buffer| {
                    buffer[..20_000].fill(5);
                    20_000
                })
                .unwrap();
            for seq in 3..=8 {
                admitted(&sender);
                sender.send(&event(seq), seq).unwrap();
            }
            handle.poll();
            assert!(
                handle.last_checkpoint().is_none(),
                "{name}: the events must end while the checkpoint is written"
            );
            assert!(matches!(ended(&mut handle), LastCheckpoint::Recorded(_)));
            assert_eq!(
                sender.waiter().wait_durable(8, Duration::from_secs(10)),
                Ok(8),
                "{name}"
            );
            agent.stop_group(GROUP).unwrap();
            agent.shutdown().unwrap();
            let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
            let recovered = agent.start_group(started(&dir, None)).unwrap();
            assert_eq!(recovered.view().durable_group_seq(), 8, "{name}: recovered");
            agent.stop_group(GROUP).unwrap();
            agent.shutdown().unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Every path under `dir`, files and directories, relative to it.
    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(at) = stack.pop() {
            for entry in std::fs::read_dir(&at).unwrap() {
                let path = entry.unwrap().path();
                out.push(path.strip_prefix(dir).unwrap().to_path_buf());
                if path.is_dir() {
                    stack.push(path);
                }
            }
        }
        out
    }

    /// A group whose checkpoints keep `hold` events, `in_flight` events
    /// in flight.
    fn holding(
        dir: &Path,
        capture: Option<Capture>,
        in_flight: usize,
        hold: Option<usize>,
    ) -> StartGroup {
        StartGroup {
            checkpoints: Some(GroupCheckpoints {
                max_checkpoint: 300_000,
                reopen_hold: hold,
            }),
            ..start(
                dir,
                capture,
                SyncPolicy::Every { interval_ns: 0 },
                in_flight,
            )
        }
    }

    /// The shrink scenario of the #426 re-check: a best-effort group with
    /// room for 2 in flight and a hold of 8; event 1, gap 2, a checkpoint
    /// at 2 written 1 byte a cycle while events 3 to 8 end. The range
    /// opens over them: durable to 8. Returns the directory.
    fn reopened_over_six(name: &str) -> PathBuf {
        let dir = dirs(name);
        let slow = AgentConfig {
            checkpoint_budget: 1,
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, slow).unwrap();
        let mut sender = agent
            .start_group(holding(&dir, Some(Capture::BestEffort), 2, Some(8)))
            .unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        sender.room().unwrap();
        sender.send(&gap(2), 2).unwrap();
        handle
            .checkpoint(2, 7, |buffer| {
                buffer[..20_000].fill(5);
                20_000
            })
            .unwrap();
        for seq in 3..=8 {
            admitted(&sender);
            sender.send(&event(seq), seq).unwrap();
        }
        assert!(matches!(ended(&mut handle), LastCheckpoint::Recorded(_)));
        assert_eq!(
            sender.waiter().wait_durable(8, Duration::from_secs(10)),
            Ok(8)
        );
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        dir
    }

    /// Every file under `dir` with its length.
    fn files(dir: &Path) -> Vec<(PathBuf, u64)> {
        let mut files: Vec<_> = walk(dir)
            .into_iter()
            .map(|path| {
                let length = std::fs::metadata(dir.join(&path)).unwrap().len();
                (path, length)
            })
            .collect();
        files.sort();
        files
    }

    /// A9-5: the reopen hold is the journal header's, fixed per group. A
    /// restart with the same settings, with no hold named, or with a
    /// lower `in_flight` recovers the range at 8; one naming a smaller or
    /// larger hold, or an `in_flight` above the recorded hold, is
    /// refused, typed, and writes nothing.
    #[test]
    fn a_restart_takes_the_recorded_hold() {
        let dir = reopened_over_six("checkpoint-hold-recorded");
        let refused = |start: StartGroup, what: &str| {
            let before = files(&dir);
            let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
            assert!(
                matches!(agent.start_group(start), Err(AgentError::CheckpointConfig)),
                "{what}"
            );
            agent.shutdown().unwrap();
            assert_eq!(files(&dir), before, "{what}: something was written");
        };
        refused(holding(&dir, None, 2, Some(4)), "a smaller hold");
        refused(holding(&dir, None, 2, Some(16)), "a larger hold");
        refused(holding(&dir, None, 9, None), "in_flight above the hold");
        refused(
            StartGroup {
                checkpoints: None,
                ..holding(&dir, None, 2, None)
            },
            "checkpoints off",
        );
        for (what, start) in [
            ("the same settings", holding(&dir, None, 2, Some(8))),
            ("no hold named", holding(&dir, None, 2, None)),
            ("a lower in_flight", holding(&dir, None, 1, None)),
            // The effective window, max(4, 8), is the recorded 8.
            ("a hold below in_flight", holding(&dir, None, 8, Some(4))),
        ] {
            let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
            let recovered = agent.start_group(start).unwrap();
            assert_eq!(recovered.view().durable_group_seq(), 8, "{what}");
            agent.stop_group(GROUP).unwrap();
            agent.shutdown().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #437 review P3: a journal whose header was never written. A restart
    /// is refused, typed, before the store is touched; started as new, the
    /// group writes its header into it and runs.
    #[test]
    fn a_headerless_journal_is_started_as_new() {
        let dir = dirs("checkpoint-headerless");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let config = journal_config(policy);
        let geometry =
            crate::segment::Geometry::new(config.segment_length, u64::from(config.segment_length))
                .unwrap();
        let store = crate::segment::SegmentStore::create(
            StdDisk,
            &dir.join("groups"),
            GROUP,
            geometry,
            policy,
            0,
        )
        .unwrap();
        drop(store);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let before = files(&dir);
        assert!(matches!(
            agent.start_group(start_with(&dir, None, policy)),
            Err(AgentError::NoHeader { id: GROUP })
        ));
        assert_eq!(files(&dir), before, "the store was touched");
        let mut sender = agent
            .start_group(start_with(&dir, Some(Capture::Strict), policy))
            .unwrap();
        assert_eq!(sender.state(), GroupState::Running);
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        assert_eq!(
            sender.waiter().wait_durable(1, Duration::from_secs(10)),
            Ok(1)
        );
        agent.stop_group(GROUP).unwrap();
        // Its header now there, starting it as new again is refused.
        assert!(
            agent
                .start_group(start_with(&dir, Some(Capture::Strict), policy))
                .is_err()
        );
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A journal of group `GROUP` in `dir` whose header was never written.
    fn headerless(dir: &Path, policy: SyncPolicy) {
        let config = journal_config(policy);
        let geometry =
            crate::segment::Geometry::new(config.segment_length, u64::from(config.segment_length))
                .unwrap();
        drop(
            crate::segment::SegmentStore::create(
                StdDisk,
                &dir.join("groups"),
                GROUP,
                geometry,
                policy,
                0,
            )
            .unwrap(),
        );
    }

    /// #437 re-check t1: the crash after the journal and the store were
    /// made, before the header: started as new, the empty store is opened
    /// as a restart opens one, and the group runs; restarted, it recovers.
    #[test]
    fn a_takeover_opens_the_store_the_crash_left() {
        let dir = dirs("checkpoint-takeover-store");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        headerless(&dir, policy);
        drop(
            crate::group::checkpoint::CheckpointStore::create(
                StdDisk,
                &store_dir(&dir.join("groups")),
                GROUP,
                journal_config(policy),
            )
            .unwrap(),
        );
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut sender = agent
            .start_group(start_with(&dir, Some(Capture::Strict), policy))
            .unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        assert_eq!(
            sender.waiter().wait_durable(1, Duration::from_secs(10)),
            Ok(1)
        );
        agent.stop_group(GROUP).unwrap();
        let restarted = agent.start_group(start_with(&dir, None, policy)).unwrap();
        assert_eq!(restarted.view().durable_group_seq(), 1);
        agent.stop_group(GROUP).unwrap();
        // Mtake: a journal with its header is not taken over.
        assert!(matches!(
            agent.start_group(start_with(&dir, Some(Capture::Strict), policy)),
            Err(AgentError::Journal(JournalError::Segment(
                SegmentError::Exists { .. }
            )))
        ));
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #437 re-check Morder: the header is written only once the store is
    /// open. A takeover whose store cannot be opened leaves the journal
    /// as it was, headerless, and fails.
    #[test]
    fn a_takeover_whose_store_fails_writes_no_header() {
        let dir = dirs("checkpoint-takeover-store-fails");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        headerless(&dir, policy);
        // The store's directory is a file: the store cannot be opened.
        let stores = store_dir(&dir.join("groups"));
        std::fs::remove_dir_all(&stores).unwrap();
        std::fs::write(&stores, b"not a directory").unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let before = files(&dir);
        assert!(
            agent
                .start_group(start_with(&dir, Some(Capture::Strict), policy))
                .is_err()
        );
        assert_eq!(files(&dir), before, "the journal changed");
        agent.shutdown().unwrap();
        let plan =
            GroupJournal::verify(StdDisk, &dir.join("groups"), GROUP, journal_config(policy))
                .unwrap();
        assert_eq!(
            plan.kept.map(|kept| kept.written),
            Some(0),
            "still headerless"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #437 re-check t2: a journal durable to 8 whose header is damaged:
    /// recovery cuts it all. Neither a restart nor a new start takes it;
    /// both are refused as a cut header, and nothing is written.
    #[test]
    fn a_cut_header_is_refused_both_ways() {
        let dir = reopened_over_six("checkpoint-header-cut");
        let segment = walk(&dir)
            .into_iter()
            .find(|path| path.extension().is_some_and(|ext| ext == "seg"))
            .unwrap();
        let path = dir.join(segment);
        let mut bytes = std::fs::read(&path).unwrap();
        // Inside the header record, past its frame: its checksum fails.
        bytes[40] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        // Every refusal, the first too, leaves the journal byte for byte
        // as it was: nothing is cut, and the operator may copy it.
        let before = std::fs::read(&path).unwrap();
        let tree = files(&dir);
        for start in [
            holding(&dir, None, 2, Some(8)),
            holding(&dir, Some(Capture::BestEffort), 2, Some(8)),
            holding(&dir, None, 2, Some(8)),
        ] {
            let refused = agent.start_group(start);
            assert!(
                matches!(refused, Err(AgentError::HeaderCut { id: GROUP, .. })),
                "{refused:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), before, "the journal changed");
            assert_eq!(files(&dir), tree, "a refusal wrote");
        }
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #437 re-check: a crash while the header was written tears that one
    /// write, with nothing after it. A restart finds no header (typed);
    /// a new start takes the journal over, as never written.
    #[test]
    fn a_torn_header_alone_is_taken_over() {
        let dir = dirs("checkpoint-torn-header");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let header = crate::group::record::JournalHeader {
            group_id: GROUP,
            first_group_seq: 1,
            inline_threshold: 4096,
            contract_version: crate::group::record::CONTRACT_VERSION,
            clock: crate::group::record::Clock::HostMonotonic,
            capture: Capture::Strict,
            reopen_hold: 0,
            manifest: b"m",
        };
        let journal = GroupJournal::create(
            StdDisk,
            &dir.join("groups"),
            &header,
            journal_config(policy),
        )
        .unwrap();
        let _ = journal.close().unwrap();
        let segment = walk(&dir)
            .into_iter()
            .find(|path| path.extension().is_some_and(|ext| ext == "seg"))
            .unwrap();
        let path = dir.join(segment);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[20] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        assert!(matches!(
            agent.start_group(start_with(&dir, None, policy)),
            Err(AgentError::NoHeader { id: GROUP })
        ));
        let sender = agent
            .start_group(start_with(&dir, Some(Capture::Strict), policy))
            .unwrap();
        assert_eq!(sender.state(), GroupState::Running);
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #437 review M6: a hold below `in_flight` is recorded as `in_flight`.
    #[test]
    fn a_hold_below_in_flight_is_recorded_as_in_flight() {
        let dir = dirs("checkpoint-hold-recorded-in-flight");
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let sender = agent
            .start_group(holding(&dir, Some(Capture::Strict), 4, Some(1)))
            .unwrap();
        drop(sender);
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let mut journal =
            GroupJournal::recover(StdDisk, &dir.join("groups"), GROUP, journal_config(policy))
                .unwrap()
                .journal;
        assert_eq!(journal.reopen_hold().unwrap(), Some(4));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #437 review P3: the default hold is computed only when the group is
    /// made: a restart naming no hold, with an `in_flight` whose default
    /// would pass the cap, takes the recorded hold.
    #[test]
    fn a_restart_computes_no_default_hold() {
        let dir = dirs("checkpoint-hold-no-default");
        let in_flight = MAX_REOPEN_HOLD / 4 + 1;
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let sender = agent
            .start_group(holding(
                &dir,
                Some(Capture::Strict),
                in_flight,
                Some(MAX_REOPEN_HOLD),
            ))
            .unwrap();
        drop(sender);
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let recovered = agent
            .start_group(holding(&dir, None, in_flight, None))
            .unwrap();
        assert_eq!(recovered.state(), GroupState::Running);
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A9-5: a group made without checkpoints records a hold of 0, and a
    /// restart with checkpoints is refused, typed.
    #[test]
    fn checkpoints_cannot_be_turned_on_at_a_restart() {
        let dir = dirs("checkpoint-hold-off-on");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let without = StartGroup {
            checkpoints: None,
            ..start_with(&dir, Some(Capture::Strict), policy)
        };
        let mut sender = agent.start_group(without).unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        assert!(matches!(
            agent.start_group(start_with(&dir, None, policy)),
            Err(AgentError::CheckpointConfig)
        ));
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 re-check P2 (pre-existing): an `in_flight` above
    /// `MAX_IN_FLIGHT` is refused, typed, and the agent keeps running.
    #[test]
    fn a_huge_in_flight_is_refused_and_the_agent_survives() {
        let dir = dirs("checkpoint-huge-in-flight");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        for in_flight in [1 << 60, crate::group::capture::MAX_IN_FLIGHT + 1] {
            let huge = StartGroup {
                checkpoints: None,
                ..start(&dir, Some(Capture::Strict), policy, in_flight)
            };
            assert!(
                matches!(
                    agent.start_group(huge),
                    Err(AgentError::Capture(
                        crate::group::capture::CaptureError::InFlight
                    ))
                ),
                "{in_flight}"
            );
        }
        let sender = agent
            .start_group(start_with(&dir, Some(Capture::Strict), policy))
            .unwrap();
        assert_eq!(sender.state(), GroupState::Running);
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 re-check P2: a reopen hold too large to allocate is refused,
    /// typed, before the journal exists; the agent keeps running and
    /// starts the group with a hold it can take.
    #[test]
    fn an_oversized_reopen_hold_is_refused_and_the_agent_survives() {
        let dir = dirs("checkpoint-hold-oversized");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        // The host made `groups/` and its stores' directory (`dirs`); a
        // refused start leaves the tree as it was.
        let tree = |dir: &Path| {
            let mut names: Vec<_> = walk(dir);
            names.sort();
            names
        };
        let before = tree(&dir);
        for hold in [usize::MAX, MAX_REOPEN_HOLD + 1] {
            let start = StartGroup {
                checkpoints: Some(GroupCheckpoints {
                    max_checkpoint: 64,
                    reopen_hold: Some(hold),
                }),
                ..start_with(&dir, Some(Capture::BestEffort), policy)
            };
            assert!(
                matches!(agent.start_group(start), Err(AgentError::CheckpointConfig)),
                "{hold}"
            );
        }
        assert_eq!(tree(&dir), before, "a refused start made something");
        let start = StartGroup {
            checkpoints: Some(GroupCheckpoints {
                max_checkpoint: 64,
                reopen_hold: Some(MAX_REOPEN_HOLD),
            }),
            ..start_with(&dir, Some(Capture::BestEffort), policy)
        };
        let sender = agent.start_group(start).unwrap();
        assert_eq!(sender.state(), GroupState::Running);
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 re-check f: a best-effort group whose missing store held the
    /// checkpoint that reopened its range (event 1, gap 2, checkpoint 2,
    /// event 3) starts with that range lost: durable stays at 1, and the
    /// next checkpoint goes past the lost bytes and reopens it.
    #[test]
    fn a_missing_store_loses_a_best_effort_reopening() {
        let dir = dirs("checkpoint-missing-best-effort");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut sender = agent
            .start_group(start_with(&dir, Some(Capture::BestEffort), policy))
            .unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        sender.room().unwrap();
        sender.send(&gap(2), 2).unwrap();
        handle
            .checkpoint(2, 7, |buffer| {
                buffer[..5].copy_from_slice(b"state");
                5
            })
            .unwrap();
        let LastCheckpoint::Recorded(record) = ended(&mut handle) else {
            panic!("not recorded");
        };
        sender.admit().unwrap();
        sender.send(&event(3), 3).unwrap();
        assert_eq!(
            sender.waiter().wait_durable(3, Duration::from_secs(10)),
            Ok(3)
        );
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let stores = store_dir(&dir.join("groups"));
        std::fs::remove_dir_all(&stores).unwrap();
        std::fs::create_dir(&stores).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut recovered = agent.start_group(start_with(&dir, None, policy)).unwrap();
        assert_eq!(recovered.state(), GroupState::Running);
        assert_eq!(recovered.view().durable_group_seq(), 1, "the range is lost");
        let mut handle = recovered.take_checkpoints().unwrap();
        handle
            .checkpoint(3, 7, |buffer| {
                buffer[..5].copy_from_slice(b"after");
                5
            })
            .unwrap();
        let LastCheckpoint::Recorded(next) = ended(&mut handle) else {
            panic!("not recorded: {:?}", handle.last_checkpoint());
        };
        assert_eq!(next.position, record.end().unwrap());
        for _ in 0..5000 {
            if recovered.view().durable_group_seq() >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(recovered.view().durable_group_seq(), 3, "reopened at 3");
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 review P1, with recovery's coverage (mutant g): a restart
    /// whose journal ends at a gap, then the checkpoint that reopens the
    /// range. The sender counts the gap's events as sent, so it admits
    /// events again; and a second restart recovers the range the
    /// checkpoint opened, its store answering the coverage.
    #[test]
    fn a_restart_at_a_gap_reopens_through_a_checkpoint() {
        let dir = dirs("checkpoint-gap-restart");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut sender = agent
            .start_group(start_with(&dir, Some(Capture::BestEffort), policy))
            .unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        sender.room().unwrap();
        sender.send(&gap(2), 2).unwrap();
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut sender = agent.start_group(start(&dir, None, policy, 2)).unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        handle
            .checkpoint(2, 7, |buffer| {
                buffer[..5].copy_from_slice(b"state");
                5
            })
            .unwrap();
        assert!(matches!(ended(&mut handle), LastCheckpoint::Recorded(_)));
        // The range is open at 2, durable: the gap's events were sent.
        for _ in 0..5000 {
            if sender.view().durable_group_seq() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.view().durable_group_seq(), 2);
        // Ten events through an in-flight bound of 2: admitted as the
        // earlier ones become durable.
        for seq in 3..=12 {
            admitted(&sender);
            sender.send(&event(seq), seq).unwrap();
        }
        assert_eq!(
            sender.waiter().wait_durable(12, Duration::from_secs(10)),
            Ok(12)
        );
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let recovered = agent.start_group(start(&dir, None, policy, 2)).unwrap();
        assert_eq!(
            recovered.view().durable_group_seq(),
            12,
            "the range recovered"
        );
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 review P2 and P3: a checkpoint after the group stopped is
    /// refused, typed, its buffer kept; one being written at the stop
    /// comes back the same way. Written 1 byte a cycle, a 200 kB one is
    /// still being written once taken (mutant a: the cycle's budget).
    #[test]
    fn a_checkpoint_at_or_after_the_stop_is_refused_with_its_buffer() {
        let dir = dirs("checkpoint-stop");
        let config = AgentConfig {
            checkpoint_budget: 1,
            ..AgentConfig::default()
        };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let mut sender = agent
            .start_group(start_with(&dir, Some(Capture::Strict), policy))
            .unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        // The journal holds event 1: the write begins once taken.
        for _ in 0..5000 {
            if sender.view().complete_recording_seq() >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        handle
            .checkpoint(1, 7, |buffer| {
                buffer[..200_000].fill(3);
                200_000
            })
            .unwrap();
        for _ in 0..5000 {
            if !handle.pending() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!handle.pending(), "taken");
        agent.stop_group(GROUP).unwrap();
        assert_eq!(
            ended(&mut handle),
            LastCheckpoint::Failed { group_seq: 1 },
            "still being written at the stop"
        );
        assert!(matches!(
            handle.checkpoint(1, 7, |_| 1),
            Err(crate::group::checkpoint::CheckpointError::Stopped)
        ));
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 review P3: a group that ends answers what it holds, typed, and
    /// refuses what comes after.
    #[test]
    fn an_ended_group_refuses_its_checkpoints() {
        let dir = dirs("checkpoint-ended");
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let mut sender = agent
            .start_group(start_with(&dir, Some(Capture::Strict), policy))
            .unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        sender.admit().unwrap();
        sender
            .send(
                &encode(&[
                    GroupRecord::Timer(TimerEvent {
                        group_seq: 1,
                        logical_time: 1,
                        timer_id: 1,
                    }),
                    GroupRecord::End(EventEnd {
                        group_seq: 1,
                        observations: 0,
                        outcome: EndOutcome::Incomplete,
                    }),
                ]),
                1,
            )
            .unwrap();
        for _ in 0..5000 {
            if sender.state() == GroupState::Ended {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.state(), GroupState::Ended);
        let mut refused = false;
        for _ in 0..5000 {
            if matches!(
                handle.checkpoint(1, 7, |_| 1),
                Err(crate::group::checkpoint::CheckpointError::Stopped)
            ) {
                refused = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(refused, "{:?}", handle.last_checkpoint());
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 review P3: checkpoints of size 0, or an agent writing 0 bytes a
    /// cycle, are refused before anything is made; the store's directory
    /// is never the journals'.
    #[test]
    fn checkpoint_settings_that_cannot_work_are_refused() {
        let dir = dirs("checkpoint-config");
        assert_ne!(store_dir(&dir.join("groups")), dir.join("groups"));
        let agent = ArchiveHandle::spawn(
            StdDisk,
            &dir,
            AgentConfig {
                checkpoint_budget: 0,
                ..AgentConfig::default()
            },
        )
        .unwrap();
        let policy = SyncPolicy::Every { interval_ns: 0 };
        assert!(matches!(
            agent.start_group(start_with(&dir, Some(Capture::Strict), policy)),
            Err(AgentError::CheckpointConfig)
        ));
        agent.shutdown().unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut zero = start_with(&dir, Some(Capture::Strict), policy);
        zero.checkpoints.as_mut().unwrap().max_checkpoint = 0;
        assert!(matches!(
            agent.start_group(zero),
            Err(AgentError::CheckpointConfig)
        ));
        assert!(
            std::fs::read_dir(dir.join("groups"))
                .unwrap()
                .all(|entry| { entry.unwrap().file_type().unwrap().is_dir() }),
            "no journal made"
        );
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// #426 review P3 (A9 section 2): a store gone while the journal's
    /// records name checkpoints: the group starts, those ranges lost.
    #[test]
    fn a_missing_store_marks_its_checkpoints_lost() {
        let dir = dirs("checkpoint-missing");
        let policy = SyncPolicy::Every { interval_ns: 0 };
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut sender = agent
            .start_group(start_with(&dir, Some(Capture::Strict), policy))
            .unwrap();
        let mut handle = sender.take_checkpoints().unwrap();
        sender.admit().unwrap();
        sender.send(&event(1), 1).unwrap();
        handle
            .checkpoint(1, 7, |buffer| {
                buffer[..5].copy_from_slice(b"state");
                5
            })
            .unwrap();
        let LastCheckpoint::Recorded(record) = ended(&mut handle) else {
            panic!("not recorded");
        };
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let stores = store_dir(&dir.join("groups"));
        std::fs::remove_dir_all(&stores).unwrap();
        std::fs::create_dir(&stores).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        let mut recovered = agent.start_group(start_with(&dir, None, policy)).unwrap();
        assert_eq!(recovered.state(), GroupState::Running);
        // The next checkpoint goes past the lost range, never reusing it.
        let mut handle = recovered.take_checkpoints().unwrap();
        recovered.admit().unwrap();
        recovered.send(&event(2), 2).unwrap();
        handle
            .checkpoint(2, 7, |buffer| {
                buffer[..5].copy_from_slice(b"after");
                5
            })
            .unwrap();
        let LastCheckpoint::Recorded(next) = ended(&mut handle) else {
            panic!("not recorded: {:?}", handle.last_checkpoint());
        };
        assert_eq!(next.position, record.end().unwrap());
        agent.stop_group(GROUP).unwrap();
        agent.shutdown().unwrap();
        let mut journal =
            GroupJournal::recover(StdDisk, &dir.join("groups"), GROUP, journal_config(policy))
                .unwrap()
                .journal;
        let end = recorded_end(&mut journal).unwrap();
        let store =
            CheckpointStore::recover(StdDisk, &stores, GROUP, journal_config(policy), end).unwrap();
        assert_eq!(
            store.holds(record.position, record.end().unwrap()),
            crate::group::prefix::CheckpointHeld::Lost
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A source of one chunk, then fenced at a cutover where it ends.
struct FencedAfter {
    position: u64,
    chunk: Option<Vec<u8>>,
}

impl FrameSource for FencedAfter {
    fn position(&self) -> u64 {
        self.position
    }

    fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
        let Some(chunk) = self.chunk.take() else {
            return Ok(Frames::Fenced { at: self.position });
        };
        let position = self.position;
        out[..chunk.len()].copy_from_slice(&chunk);
        self.position += chunk.len() as u64;
        Ok(Frames::Copied {
            position,
            len: chunk.len(),
            next: self.position,
        })
    }

    fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
        Ok(())
    }

    fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
        self.position = to;
        Ok(to)
    }
}

/// Gap 6: a recording fenced at a cutover ends there, incomplete, and the
/// agent counts it, so the cause is known without a format change.
#[test]
fn a_fenced_recording_is_counted() {
    let dir = temp_dir("fenced");
    let config = AgentConfig {
        idle: Duration::from_millis(1),
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    assert_eq!(agent.fenced_recordings(), 0);
    let fenced = agent
        .start(StartRecording {
            source: Box::new(FencedAfter {
                position: 0,
                chunk: Some(vec![5u8; 3000]),
            }),
            ..start(Chunks::default())
        })
        .unwrap();
    let event = agent.event(Duration::from_secs(5)).unwrap();
    assert_eq!(
        event,
        Event::Ended {
            id: fenced,
            ended: Ended {
                position: 3000,
                reason: StopReason::Lapped,
                incomplete: true
            }
        }
    );
    assert_eq!(agent.fenced_recordings(), 1);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With a `seal_interval`, the running agent seals every byte of a
/// recording, its last range closing, and chains the catalog's start and
/// stop, without the test calling the integrity APIs (A10; karyos#961).
#[test]
fn a_recording_is_sealed_and_its_catalog_changes_chained() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::{SealKind, verify_chain, verify_range};

    let dir = temp_dir("sealed");
    let config = AgentConfig {
        idle: Duration::from_millis(1),
        seal_interval: Some(Duration::from_millis(1)),
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    let (id, all) = sealed_recording(&agent);
    agent.shutdown().unwrap();

    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let records = journal.records().unwrap();
    assert!(verify_chain(records.iter()).is_ok());
    let ranges: Vec<_> = records
        .iter()
        .filter(|record| record.kind.is_range() && record.subject == id)
        .collect();
    assert!(!ranges.is_empty());
    assert_eq!(ranges.first().unwrap().start, 0);
    let last = ranges.last().unwrap();
    assert_eq!(last.end, all.len() as u64);
    assert_eq!(last.kind, SealKind::ClosedSegment);
    for range in &ranges {
        let bytes = &all[range.start as usize..range.end as usize];
        assert!(verify_range(range, bytes).is_ok());
    }
    let catalog: Vec<_> = records
        .iter()
        .filter(|record| record.kind == SealKind::Catalog && record.subject == id)
        .collect();
    assert_eq!(catalog.len(), 2, "the start and the stop");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1088 (SPEC §8.4, "Sealing and tamper evidence"): a journal recorded as an Archive recording,
/// such as a sequencer's admission journal, is sealed and verified like
/// any recording, with no step of its own. Its producer, the Sequencer,
/// lives in the commercial karyos-sequencer repository (SPEC §20.5,
/// ADR-0064); here an admission-journal-shaped recording, one entry per
/// frame, is recorded into a sealing Archive. Its ranges are sealed in the
/// chain and verify clean, and a byte of an entry changed on disk no
/// longer matches its seal.
#[test]
fn an_admission_journal_recorded_into_the_archive_is_sealed_and_verified() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::{SealKind, verify_chain, verify_range};

    const MARKER: &[u8] = b"admission entry ";
    // One admission entry per 96-byte frame: a marker and its sequence.
    let entry = |sequence: u8| {
        let mut frame = vec![0u8; 96];
        frame[..4].copy_from_slice(&96i32.to_le_bytes());
        frame[32..32 + MARKER.len()].copy_from_slice(MARKER);
        frame[32 + MARKER.len()] = sequence;
        frame
    };
    let chunks: Vec<Vec<u8>> = (0..3u8)
        .map(|chunk| [entry(2 * chunk), entry(2 * chunk + 1)].concat())
        .collect();
    let all = chunks.concat();
    let dir = temp_dir("admission-journal");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let id = agent
        .start(start(Chunks {
            chunks: chunks.into(),
            seal: true,
            ..Chunks::default()
        }))
        .unwrap();
    assert!(matches!(
        agent.event(Duration::from_secs(5)).unwrap(),
        Event::Ended { .. }
    ));
    agent.shutdown().unwrap();
    // Its ranges are sealed in the Archive's chain, the last closing, and
    // each matches the entries recorded.
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let records = journal.records().unwrap();
    drop(journal);
    assert!(verify_chain(records.iter()).is_ok());
    let ranges: Vec<_> = records
        .iter()
        .filter(|record| record.kind.is_range() && record.subject == id)
        .collect();
    assert_eq!(ranges.first().unwrap().start, 0);
    let last = ranges.last().unwrap();
    assert_eq!(
        (last.end, last.kind),
        (all.len() as u64, SealKind::ClosedSegment)
    );
    for range in &ranges {
        let bytes = &all[range.start as usize..range.end as usize];
        assert!(verify_range(range, bytes).is_ok());
    }
    // One byte of one entry changed in the segment file: what the Archive
    // now holds no longer matches its seals.
    let segment = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "seg"))
        .unwrap();
    let mut file = std::fs::read(&segment).unwrap();
    let at = file
        .windows(MARKER.len())
        .position(|window| window == MARKER)
        .unwrap();
    file[at] ^= 0xFF;
    std::fs::write(&segment, &file).unwrap();
    // What the Archive now holds of the recording, read from its segment
    // file as stored: replay and recovery refuse the changed frame, so the
    // seal is checked against the stored bytes themselves. The recording
    // starts in the file where its first recorded bytes do.
    let base = file
        .windows(32)
        .position(|window| window == &all[..32])
        .unwrap();
    let held = file[base..base + all.len()].to_vec();
    // The stored bytes are the whole recording and differ from what was
    // recorded in exactly the one byte changed, so the check below sees the
    // change, not a short or empty read (Codex review of #1170).
    let changed = all
        .windows(MARKER.len())
        .position(|window| window == MARKER)
        .unwrap();
    let mut expected = all.clone();
    expected[changed] ^= 0xFF;
    assert_eq!(held.len(), all.len(), "the whole recording is read");
    assert_eq!(held, expected, "only the changed byte differs");
    // The sealed range holding it rejects the stored bytes; every other
    // range still matches.
    for range in &ranges {
        let bytes = &held[range.start as usize..range.end as usize];
        let holds_change = (range.start as usize..range.end as usize).contains(&changed);
        assert_eq!(
            verify_range(range, bytes).is_err(),
            holds_change,
            "range [{}, {})",
            range.start,
            range.end
        );
    }
    assert!(
        ranges
            .iter()
            .any(|range| (range.start as usize..range.end as usize).contains(&changed)),
        "a sealed range covers the changed byte"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without a `seal_interval` the agent keeps no integrity journal.
#[test]
fn without_a_seal_interval_nothing_is_sealed() {
    let dir = temp_dir("unsealed");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    let _ = sealed_recording(&agent);
    agent.shutdown().unwrap();
    assert!(!crate::integrity::journal::IntegrityJournal::<StdDisk>::path(&dir).exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The seals and catalog changes of `id` in the archive at `dir`: whether
/// its sealed ranges cover `[0, end)` closing, each matching `bytes`, and
/// how many catalog changes are chained for it.
fn sealed_and_chained(dir: &std::path::Path, id: u64, bytes: &[u8]) -> (bool, usize) {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::{SealKind, verify_chain, verify_range};

    let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
    let records = journal.records().unwrap();
    assert!(verify_chain(records.iter()).is_ok());
    let ranges: Vec<_> = records
        .iter()
        .filter(|record| record.kind.is_range() && record.subject == id)
        .collect();
    let covered = ranges.first().is_some_and(|first| first.start == 0)
        && ranges.last().is_some_and(|last| {
            last.end == bytes.len() as u64 && last.kind == SealKind::ClosedSegment
        })
        && ranges.iter().all(|range| {
            verify_range(range, &bytes[range.start as usize..range.end as usize]).is_ok()
        });
    let chained = records
        .iter()
        .filter(|record| record.kind == SealKind::Catalog && record.subject == id)
        .count();
    (covered, chained)
}

fn sealing() -> AgentConfig {
    AgentConfig {
        idle: Duration::from_millis(1),
        seal_interval: Some(Duration::from_millis(1)),
        ..AgentConfig::default()
    }
}

/// A shutdown seals each active recording's last range under its own id
/// and chains its stop before the reply (karyos#961).
#[test]
fn a_shutdown_seals_and_chains_every_active_recording() {
    let dir = temp_dir("sealed-shutdown");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let mut recordings = Vec::new();
    for fill in 1..=2u8 {
        let drained = Arc::new(AtomicBool::new(false));
        let bytes = frames(3, fill);
        let id = agent
            .start(start(Chunks {
                chunks: vec![bytes.clone()].into(),
                drained: Arc::clone(&drained),
                ..Chunks::default()
            }))
            .unwrap();
        wait(&drained);
        recordings.push((id, bytes));
    }
    agent.shutdown().unwrap();
    for (id, bytes) in recordings {
        assert_eq!(sealed_and_chained(&dir, id, &bytes), (true, 2), "{id}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recording whose source failed, its store whole, has its last range
/// sealed like any other stop.
#[test]
fn a_failed_source_still_seals_its_last_range() {
    let dir = temp_dir("sealed-failed-source");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let bytes = frames(2, 7);
    let id = agent
        .start(start(Chunks {
            chunks: vec![bytes.clone()].into(),
            fail: true,
            ..Chunks::default()
        }))
        .unwrap();
    assert!(matches!(
        agent.event(Duration::from_secs(5)).unwrap(),
        Event::Ended { .. }
    ));
    agent.shutdown().unwrap();
    assert_eq!(sealed_and_chained(&dir, id, &bytes), (true, 2));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recording a crash left open, its writes sealed: written by hand, two
/// 4 KiB writes, both sealed. The agent's thread needs a `Send` disk, so
/// this is a real directory; the `FaultDisk` injection is in
/// `integrity::damage`'s tests. Returns the directory and the recording.
fn crashed_sealed_recording(name: &str) -> (PathBuf, u64) {
    crashed_sealed(name, 2, false)
}

/// [`crashed_sealed_recording`] with `writes` writes, in segments of two,
/// `required` or not.
fn crashed_sealed(name: &str, writes: u8, required: bool) -> (PathBuf, u64) {
    let root = temp_dir(name);
    let id = crashed_in(&root, writes, required);
    (root, id)
}

/// [`crashed_sealed`] in `dir`, after the recordings it holds.
fn crashed_in(dir: &Path, writes: u8, required: bool) -> u64 {
    use crate::catalog::{Catalog, NewRecording};
    use crate::integrity::journal::IntegrityJournal;

    let disk = StdDisk;
    let mut catalog = Catalog::open(disk, dir).unwrap().catalog;
    let geometry = Geometry::new(4096, 8192).unwrap();
    let id = catalog
        .start(NewRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: format(),
            required,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(disk, dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let mut journal = IntegrityJournal::open(disk, dir).unwrap().journal;
    for index in 0..writes {
        let bytes = vec![index + 1; 4096];
        let at = u64::from(index) * 4096;
        store.append(at, &bytes).unwrap();
        journal.seal_segment(id, at, &bytes, false).unwrap();
    }
    store.sync().unwrap();
    // The crash: the store and the catalog are left as they are.
    id
}

/// An index shortened by media damage below its seals is reported at a
/// restart with the lost range, and counted (karyos#671).
#[test]
fn an_index_shortened_below_its_seals_is_reported_at_restart() {
    use crate::disk::Disk as _;
    use crate::integrity::damage::ShortenedIndex;

    let (dir, id) = crashed_sealed_recording("shortened");
    let mut disk = StdDisk;
    // The damage, written by the test: the index loses its second entry.
    let index = dir.join(format!("{id:016x}-{:016x}.idx", 0));
    let file = disk.open(&index).unwrap();
    let length = disk.len(&file).unwrap();
    disk.set_len(&file, length - 32).unwrap();

    let config = AgentConfig {
        idle: Duration::from_millis(1),
        seal_interval: Some(Duration::from_millis(1)),
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    assert_eq!(
        agent.event(Duration::from_secs(5)),
        Some(Event::IndexShortened(ShortenedIndex {
            recording: id,
            written: 4096,
            sealed_end: 8192,
            counter: 1,
        }))
    );
    assert_eq!(agent.shortened_indexes(), 1);
    // Kept whole after start, whatever the event queue dropped (karyos#671
    // review).
    assert_eq!(
        agent.shortened_index_reports(),
        [ShortenedIndex {
            recording: id,
            written: 4096,
            sealed_end: 8192,
            counter: 1,
        }]
    );
    // And in the start's whole report, at this start and the next: its
    // segment's files are both there, so the stop alone shows it
    // (karyos#1376).
    let missing = [crate::integrity::damage::MissingSealed {
        recording: id,
        start: 4096,
        end: 8192,
        counter: 1,
    }];
    assert_eq!(agent.sealed_ranges_missing_at_start(), missing);
    agent.shutdown().unwrap();
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.event(Duration::from_millis(100)), None);
    assert_eq!(agent.shortened_indexes(), 0);
    assert_eq!(agent.sealed_ranges_missing_at_start(), missing);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recovered recording whose seals end at or below its written end is
/// not reported: an unindexed tail above the last seal stays an
/// unacknowledged write.
#[test]
fn a_recovered_recording_within_its_seals_is_not_reported() {
    let (dir, _) = crashed_sealed_recording("within-seals");
    let config = AgentConfig {
        idle: Duration::from_millis(1),
        seal_interval: Some(Duration::from_millis(1)),
        ..AgentConfig::default()
    };
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    assert_eq!(agent.event(Duration::from_millis(200)), None);
    assert_eq!(agent.shortened_indexes(), 0);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Removes the segment of `recording` at `base` from `dir`: both files.
fn remove_segment(dir: &Path, recording: u64, base: u64) {
    std::fs::remove_file(dir.join(format!("{recording:016x}-{base:016x}.seg"))).unwrap();
    std::fs::remove_file(dir.join(format!("{recording:016x}-{base:016x}.idx"))).unwrap();
}

/// A signing configuration for the archive `dir`; with `register`, its
/// archival key is registered in the directory first, as an operator does
/// once before the Archive runs (as in
/// `a_signing_agent_records_trusted_heads_covering_the_chain`).
fn registered_signing(dir: &Path, register: bool) -> ArchiveSigning {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::ledger::Ledger;
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::trust::{
        Algorithm, Custody, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH, RegistryAction,
        RegistryEntry, TrustRoot, key_id,
    };

    let archive = [7u8; 32];
    let authority = TestKey::from_seed([1; 32]);
    let archival = TestKey::from_seed([9; 32]);
    let trust = TrustRoot {
        archive_id: archive,
        authorities: vec![authority.public()],
    };
    if register {
        let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
        let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, dir, KEYS_FILE).unwrap();
        // Effective from the journal's next record: the directory already
        // holds seals.
        let effective = journal.records().unwrap().len() as u64;
        let mut entry = RegistryEntry {
            action: RegistryAction::Register,
            algorithm: Algorithm::Ed25519,
            custody: Custody::Declared,
            sequence: 0,
            key_id: key_id(&archival.public()),
            public: archival.public(),
            effective,
            evidence: [0; 32],
            endorsement: [0; 64],
        };
        entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
        KeyRegistry::new(trust.clone())
            .append(&entry, &mut journal, &mut keys)
            .unwrap();
    }
    ArchiveSigning {
        trust,
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(archival),
    }
}

/// karyos#1376: sealed bytes of a recording a crash left open that are
/// gone from the directory are reported by the start, and by every start
/// after it, whichever segment went: all of them (the recording is
/// stopped empty), the last, the first (its end shows nothing) or a
/// middle one. The start goes on and records. A recording held whole
/// reports nothing. The same with a `required` recording and with head
/// signing on.
#[test]
fn sealed_bytes_gone_from_the_directory_are_reported_at_every_start() {
    use crate::integrity::damage::{MissingSealed, ShortenedIndex};

    /// What a case expects: the stop, the shortened index of the event,
    /// and the missing range, as `(start, end, counter)`.
    type Expected = (
        (u64, StopReason),
        Option<(u64, u64, u64)>,
        Option<(u64, u64, u64)>,
    );
    // Writes of 4096 sealed one by one, counters from 0, in segments of
    // 8192.
    let cases: [(&str, u8, &[u64], Expected); 6] = [
        (
            "all",
            4,
            &[0, 8192],
            (
                (0, StopReason::Empty),
                Some((0, 16384, 0)),
                Some((0, 16384, 0)),
            ),
        ),
        (
            "only",
            2,
            &[0],
            (
                (0, StopReason::Empty),
                Some((0, 8192, 0)),
                Some((0, 8192, 0)),
            ),
        ),
        (
            "last",
            4,
            &[8192],
            (
                (8192, StopReason::Recovered),
                Some((8192, 16384, 2)),
                Some((8192, 16384, 2)),
            ),
        ),
        (
            "first",
            4,
            &[0],
            ((16384, StopReason::Recovered), None, Some((0, 8192, 0))),
        ),
        (
            "middle",
            6,
            &[8192],
            (
                (8192, StopReason::Recovered),
                Some((8192, 24576, 2)),
                Some((8192, 24576, 2)),
            ),
        ),
        ("none", 4, &[], ((16384, StopReason::Recovered), None, None)),
    ];
    for (required, signed) in [(false, false), (true, false), (false, true)] {
        for (name, writes, removed, (stop, shortened, missing)) in cases {
            let label = format!("{name} required={required} signed={signed}");
            let (dir, id) = crashed_sealed(
                &format!("missing-{name}-{required}-{signed}"),
                writes,
                required,
            );
            for &base in removed {
                remove_segment(&dir, id, base);
            }
            let shortened = shortened.map(|(written, sealed_end, counter)| ShortenedIndex {
                recording: id,
                written,
                sealed_end,
                counter,
            });
            let missing: Vec<MissingSealed> = missing
                .map(|(start, end, counter)| MissingSealed {
                    recording: id,
                    start,
                    end,
                    counter,
                })
                .into_iter()
                .collect();
            for run in 0..3 {
                let spawned = if signed {
                    // The key is registered once; a later start finds it.
                    let signing = registered_signing(&dir, run == 0);
                    ArchiveHandle::spawn_signing(StdDisk, &dir, sealing(), signing)
                } else {
                    ArchiveHandle::spawn(StdDisk, &dir, sealing())
                };
                let agent = spawned.unwrap_or_else(|error| panic!("{label} {run}: {error}"));
                // The event and its count: at the start that settles.
                let settling = if run == 0 { shortened } else { None };
                let wait = Duration::from_millis(if settling.is_some() { 5_000 } else { 100 });
                assert_eq!(
                    agent.event(wait),
                    settling.map(Event::IndexShortened),
                    "{label} {run}"
                );
                assert_eq!(
                    agent.shortened_index_reports(),
                    settling.into_iter().collect::<Vec<_>>(),
                    "{label} {run}"
                );
                assert_eq!(
                    agent.shortened_indexes(),
                    u64::from(settling.is_some()),
                    "{label} {run}"
                );
                // The whole report: at every start.
                assert_eq!(
                    agent.sealed_ranges_missing_at_start(),
                    missing,
                    "{label} {run}"
                );
                assert_eq!(agent.recordings_in_conflict_at_start(), [], "{label} {run}");
                let recordings = agent.recordings().unwrap();
                let first = recordings[0].stop.unwrap();
                assert_eq!((first.position, first.reason), stop, "{label} {run}");
                // The start is not refused, and the Archive records.
                let next = agent.start(start(Chunks::default())).unwrap();
                assert_eq!(next, id + 1 + run, "{label} {run}");
                agent.shutdown().unwrap();
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}

/// karyos#1376: a range a purge record covers is not expected in the
/// directory, so a purged recording is not reported; and its segments
/// that are gone above the purge are, by the listing alone: the start
/// opens no store, so the floor's own segment being gone, which a store
/// refuses to open ([`crate::segment::SegmentError::FloorMissing`]), does
/// not keep the Archive from starting.
#[test]
fn a_purged_recording_reports_only_what_is_gone_above_its_purge() {
    use crate::catalog::Catalog;
    use crate::integrity::damage::MissingSealed;
    use crate::integrity::journal::IntegrityJournal;

    let (dir, id) = crashed_sealed("missing-purged", 6, false);
    // The recording stopped, then purged below its second segment, as the
    // agent's purge leaves it: the purge record, the floor, the files.
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(id, 24576, 0, StopReason::Recovered, false)
        .unwrap();
    drop(catalog);
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment)
        .unwrap()
        .store;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    journal.record_purge(id, 0, 8192, [7; 32]).unwrap();
    assert_eq!(store.purge_before(8192).unwrap(), 8192);
    drop(store);
    drop(journal);
    assert!(!dir.join(format!("{id:016x}-{:016x}.seg", 0)).exists());

    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.sealed_ranges_missing_at_start(), []);
    agent.shutdown().unwrap();

    // The last segment gone, then the floor's own.
    for (base, missing) in [(16384, (16384, 24576, 4)), (8192, (8192, 24576, 2))] {
        remove_segment(&dir, id, base);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(
            agent.sealed_ranges_missing_at_start(),
            [MissingSealed {
                recording: id,
                start: missing.0,
                end: missing.1,
                counter: missing.2,
            }]
        );
        agent.start(start(Chunks::default())).unwrap();
        agent.shutdown().unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1376: a purge a crash cut after its deletion and before its
/// purge record, which this start cannot reconcile (it has no copy
/// catalog), leaves its intent outstanding: the segments it removed are
/// not reported as missing, and what is gone above it is.
#[test]
fn a_purge_still_to_reconcile_is_not_reported_as_missing() {
    use crate::catalog::Catalog;
    use crate::integrity::damage::MissingSealed;

    let (dir, id) = crashed_sealed("missing-purging", 6, false);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(id, 24576, 0, StopReason::Recovered, false)
        .unwrap();
    drop(catalog);
    journal_intent(&dir, 1, id, 8192);
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment)
        .unwrap()
        .store;
    assert_eq!(store.purge_before(8192).unwrap(), 8192);
    drop(store);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.sealed_ranges_missing_at_start(), []);
    agent.shutdown().unwrap();
    let purges = IntegrityJournal::open(StdDisk, &dir)
        .unwrap()
        .journal
        .records()
        .unwrap()
        .iter()
        .filter(|record| record.kind == crate::integrity::SealKind::Purge)
        .count();
    assert_eq!(purges, 0, "the purge is still to reconcile");

    remove_segment(&dir, id, 16384);
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(
        agent.sealed_ranges_missing_at_start(),
        [MissingSealed {
            recording: id,
            start: 16384,
            end: 24576,
            counter: 4,
        }]
    );
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1384: a recording a crash left open whose store refuses to
/// recover no longer ends the start (it did at karyos#1376). Two such
/// stores: one whose floor record names a segment that is gone (the
/// agent's purge never gives an open recording a floor, since it asks for
/// a stop with a close time, so the state is made by hand), and one that
/// has lost one file of a segment's two, whichever segment and whichever
/// file. Each start, the first and the next, starts; the recording is
/// named with the store's own error, stays open with no stop, is not
/// recording (a stop of it is refused), and is not read by the report of
/// missing sealed ranges, which reads stopped recordings; its files are
/// left byte for byte as they were.
#[test]
fn an_open_recording_whose_store_refuses_recovery_is_left_open() {
    let (dir, id) = crashed_sealed("unrecovered-floor-open", 4, false);
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment)
        .unwrap()
        .store;
    assert_eq!(store.purge_before(8192).unwrap(), 8192);
    drop(store);
    remove_segment(&dir, id, 8192);
    let error = left_open(&dir, id, "floor");
    assert_eq!(
        error,
        SegmentError::FloorMissing { floor: 8192 }.to_string()
    );
    std::fs::remove_dir_all(&dir).unwrap();

    for base in [0, 8192, 16384] {
        for extension in ["seg", "idx"] {
            let what = format!("{base} {extension}");
            let (dir, id) = crashed_sealed(
                &format!("unrecovered-half-open-{base}-{extension}"),
                6,
                false,
            );
            std::fs::remove_file(dir.join(format!("{id:016x}-{base:016x}.{extension}"))).unwrap();
            let _ = left_open(&dir, id, &what);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}

/// The files of `id` in `dir` (its segments and its floor record), by
/// name, with their bytes, or the error that reading them gave.
fn recording_files(dir: &Path, id: u64) -> Vec<(String, Vec<u8>)> {
    let prefix = format!("{id:016x}");
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path())
                    .unwrap_or_else(|error| format!("unreadable: {error}").into_bytes()),
            )
        })
        .collect();
    files.sort();
    files
}

/// Starts an agent on `dir` twice; at each start the recording `id`, left
/// open by a crash, does not recover: the agent starts, names it alone
/// with its store's recovery error, which it returns, leaves it open and
/// not recording, does not report its sealed ranges, and changes none of
/// its files (karyos#1384).
fn left_open(dir: &Path, id: u64, what: &str) -> String {
    let recording = crate::catalog::list(StdDisk, dir)
        .unwrap()
        .recordings
        .into_iter()
        .find(|recording| recording.id == id)
        .unwrap();
    let before = recording_files(dir, id);
    let error = SegmentStore::recover(StdDisk, dir, id, recording.geometry, recording.policy)
        .unwrap_err()
        .to_string();
    for run in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, dir, sealing())
            .unwrap_or_else(|error| panic!("{what} {run}: {error:?}"));
        assert_eq!(
            agent.recordings_unrecovered_at_start(),
            [Unrecovered::new(
                id,
                UnrecoveredCause::Settle,
                error.clone()
            )],
            "{what} {run}"
        );
        let listed = agent.recordings().unwrap();
        let open = listed.iter().find(|recording| recording.id == id).unwrap();
        assert!(open.stop.is_none(), "{what} {run}: {open:?}");
        assert!(
            matches!(agent.stop(id), Err(AgentError::NotRecording { id: at }) if at == id),
            "{what} {run}"
        );
        assert_eq!(agent.sealed_ranges_missing_at_start(), [], "{what} {run}");
        agent.shutdown().unwrap();
        assert_eq!(recording_files(dir, id), before, "{what} {run}");
    }
    error
}

/// karyos#1376: a stopped recording is not recovered at a start, so one
/// that has lost one file of a segment's two is reported and the start
/// goes on: a segment is held when both its files are listed.
#[test]
fn a_stopped_recording_with_one_file_of_a_segment_gone_is_reported() {
    use crate::catalog::Catalog;
    use crate::integrity::damage::MissingSealed;

    let (dir, id) = crashed_sealed("missing-half-stopped", 6, false);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(id, 24576, 0, StopReason::Recovered, false)
        .unwrap();
    drop(catalog);
    let missing = |start, end, counter| MissingSealed {
        recording: id,
        start,
        end,
        counter,
    };
    std::fs::remove_file(dir.join(format!("{id:016x}-{:016x}.seg", 0))).unwrap();
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(
        agent.sealed_ranges_missing_at_start(),
        [missing(0, 8192, 0)]
    );
    agent.shutdown().unwrap();
    std::fs::remove_file(dir.join(format!("{id:016x}-{:016x}.idx", 16384))).unwrap();
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(
        agent.sealed_ranges_missing_at_start(),
        [missing(0, 8192, 0), missing(16384, 24576, 4)]
    );
    assert_eq!(agent.start(start(Chunks::default())).unwrap(), id + 1);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1376 review: a recording that stopped whole and loses a segment
/// afterwards is reported at every start, whichever segment went. Its
/// stop is above its seals and its first segment is listed, so only the
/// walk over each segment of its sealed range finds what is gone.
#[test]
fn a_recording_stopped_whole_reports_a_segment_that_goes_afterwards() {
    use crate::catalog::Catalog;
    use crate::integrity::damage::MissingSealed;

    /// A case: its name, the segments removed, and the ranges reported
    /// with the counter of each one's first seal record.
    type Case = (&'static str, &'static [u64], &'static [(u64, u64, u64)]);
    let cases: [Case; 3] = [
        ("middle", &[8192], &[(8192, 16384, 2)]),
        ("last", &[16384], &[(16384, 24576, 4)]),
        ("both", &[8192, 16384], &[(8192, 24576, 2)]),
    ];
    for (name, removed, reported) in cases {
        let (dir, id) = crashed_sealed(&format!("missing-later-{name}"), 6, false);
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        catalog
            .stop(id, 24576, 0, StopReason::Recovered, false)
            .unwrap();
        drop(catalog);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.sealed_ranges_missing_at_start(), [], "{name}");
        agent.shutdown().unwrap();

        for base in removed {
            remove_segment(&dir, id, *base);
        }
        let expected: Vec<MissingSealed> = reported
            .iter()
            .map(|&(start, end, counter)| MissingSealed {
                recording: id,
                start,
                end,
                counter,
            })
            .collect();
        for run in 0..2 {
            let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
            assert_eq!(
                agent.sealed_ranges_missing_at_start(),
                expected,
                "{name} {run}"
            );
            assert_eq!(agent.event(Duration::from_millis(50)), None, "{name} {run}");
            assert_eq!(agent.shortened_indexes(), 0, "{name} {run}");
            agent.shutdown().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// karyos#1376 review: the settle's check of a recording stopped empty
/// counts segment seals only, as the start's report does. A Cluster log
/// seal under the recording's number, whose subject may be a seal epoch,
/// is not a loss of a recording that never wrote a byte: the start says
/// nothing, as it does for the recording alone. The seal is written by
/// hand.
#[test]
fn a_cluster_log_seal_under_an_empty_recordings_number_is_not_its_loss() {
    use crate::catalog::{Catalog, NewRecording};
    use crate::integrity::journal::IntegrityJournal;

    let dir = temp_dir("empty-cluster-seal");
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry: Geometry::new(4096, 8192).unwrap(),
            policy: SyncPolicy::PerSegment,
            format: format(),
            required: false,
        })
        .unwrap();
    drop(catalog);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let sealed = journal
        .seal_cluster_log(id, 0, &[1; 8], 8)
        .unwrap()
        .unwrap();
    assert_eq!((sealed.subject, sealed.start, sealed.end), (id, 0, 8));
    drop(journal);
    for run in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        let stop = agent.recordings().unwrap()[0].stop.unwrap();
        assert_eq!(
            (stop.position, stop.reason),
            (0, StopReason::Empty),
            "{run}"
        );
        assert_eq!(agent.event(Duration::from_millis(50)), None, "{run}");
        assert_eq!(agent.shortened_indexes(), 0, "{run}");
        assert_eq!(agent.shortened_index_reports(), [], "{run}");
        assert_eq!(agent.sealed_ranges_missing_at_start(), [], "{run}");
        agent.shutdown().unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#671 review P2: the damage check runs before a recording's stop
/// is written, so a check that fails ends the settle with the recording
/// still open, and a later start checks it again.
#[test]
fn a_failed_damage_check_leaves_the_recording_open() {
    use crate::catalog::{Catalog, CatalogError};

    let (dir, id) = crashed_sealed_recording("check-fails");
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let failed = catalog.settle_checked(0, |_, _, _| Err(CatalogError::IdsExhausted));
    assert!(matches!(failed, Err(CatalogError::IdsExhausted)));
    drop(catalog);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut checked = Vec::new();
    let settled = catalog
        .settle_checked(0, |recording, _, _| {
            checked.push(recording);
            Ok::<_, CatalogError>(())
        })
        .unwrap();
    assert_eq!(checked, [id], "the recording was still open");
    assert_eq!(settled.settled.len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// With a signer, the running agent signs the integrity journal's heads
/// on its control path and records them in `heads.kyh`, trusted under the
/// registry, the last one covering the chain's last record (karyos#966).
#[test]
fn a_signing_agent_records_trusted_heads_covering_the_chain() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::ledger::{Ledger, read_entries};
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::trust::{
        Algorithm, Custody, HEADS_FILE, HeadVerdict, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH,
        RegistryAction, RegistryEntry, SIGNED_HEAD_LENGTH, SignedHead, TrustRoot, key_id,
    };

    let dir = temp_dir("signing");
    let archive = [7u8; 32];
    let authority = TestKey::from_seed([1; 32]);
    let archival = TestKey::from_seed([9; 32]);
    let trust = TrustRoot {
        archive_id: archive,
        authorities: vec![authority.public()],
    };
    // The operator registers the archival key before the Archive runs.
    {
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE).unwrap();
        let mut entry = RegistryEntry {
            action: RegistryAction::Register,
            algorithm: Algorithm::Ed25519,
            custody: Custody::Declared,
            sequence: 0,
            key_id: key_id(&archival.public()),
            public: archival.public(),
            effective: 0,
            evidence: [0; 32],
            endorsement: [0; 64],
        };
        entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
        KeyRegistry::new(trust.clone())
            .append(&entry, &mut journal, &mut keys)
            .unwrap();
    }
    let signing = ArchiveSigning {
        trust: trust.clone(),
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(archival),
    };
    let agent = ArchiveHandle::spawn_signing(StdDisk, &dir, sealing(), signing).unwrap();
    let _ = sealed_recording(&agent);
    // Two signing polls, a second apart, after the recording sealed.
    std::thread::sleep(Duration::from_millis(2_500));
    // The polls published their status (karyos#1031): read incrementally,
    // the last seal is covered and nothing is overdue.
    let lag = agent.signing_lag().unwrap();
    assert!(!lag.alarm, "{lag:?}");
    agent.shutdown().unwrap();

    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let records = journal.records().unwrap();
    let mut disk = StdDisk;
    let keys: Vec<[u8; REGISTRY_ENTRY_LENGTH]> = read_entries(&mut disk, &dir, KEYS_FILE).unwrap();
    let registry = KeyRegistry::replay(trust, &records, &keys).unwrap().0;
    let heads: Vec<[u8; SIGNED_HEAD_LENGTH]> = read_entries(&mut disk, &dir, HEADS_FILE).unwrap();
    assert!(!heads.is_empty(), "no head was signed");
    let last = SignedHead::decode(heads.last().unwrap()).unwrap();
    assert!(matches!(
        registry.verify(&last, None),
        HeadVerdict::Trusted { .. }
    ));
    let sealed = records
        .iter()
        .filter(|record| record.kind.is_range())
        .map(|record| record.counter)
        .max()
        .unwrap();
    assert!(last.head.counter >= sealed, "the last seal is covered");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// ADR-0142 (karyos#1505): the control path answers a recording that lost
/// every seal `inconsistent`, with the reasons and the record named. The
/// journal is cut while the Archive is stopped, back to the record that
/// registers its signer's key; the signed heads the Archive keeps still
/// name what it held. The agent gathers no anchors, so `corruption` and
/// `missing_evidence` are the reasons. The next start chains its own
/// records after the cut, so the record named is the first one a head
/// contradicts, which the test reads from the same files.
#[test]
fn a_recording_that_lost_every_seal_is_answered_inconsistent() {
    use crate::control::{IntegrityOutcome, REASON_NAMES};
    use crate::integrity::SEAL_RECORD_LENGTH;
    use crate::integrity::journal::{IntegrityJournal, JOURNAL_FILE, read_records};
    use crate::integrity::ledger::{Ledger, read_entries};
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::trust::{
        Algorithm, Custody, HEADS_FILE, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH,
        RegistryAction, RegistryEntry, SIGNED_HEAD_LENGTH, SignedHead, TrustRoot, key_id,
    };

    let dir = temp_dir("lost-seals");
    let archive = [7u8; 32];
    let authority = TestKey::from_seed([1; 32]);
    let archival = TestKey::from_seed([9; 32]);
    let trust = TrustRoot {
        archive_id: archive,
        authorities: vec![authority.public()],
    };
    {
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE).unwrap();
        let mut entry = RegistryEntry {
            action: RegistryAction::Register,
            algorithm: Algorithm::Ed25519,
            custody: Custody::Declared,
            sequence: 0,
            key_id: key_id(&archival.public()),
            public: archival.public(),
            effective: 0,
            evidence: [0; 32],
            endorsement: [0; 64],
        };
        entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
        KeyRegistry::new(trust.clone())
            .append(&entry, &mut journal, &mut keys)
            .unwrap();
    }
    let signing = || ArchiveSigning {
        trust: trust.clone(),
        journal_id: 1,
        time_evidence_journal_id: None,
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(TestKey::from_seed([9; 32])),
    };
    let agent = ArchiveHandle::spawn_signing(StdDisk, &dir, sealing(), signing()).unwrap();
    let (id, all) = sealed_recording(&agent);
    let heads = || -> Vec<SignedHead> {
        let heads: Vec<[u8; SIGNED_HEAD_LENGTH]> =
            read_entries(&mut StdDisk, &dir, HEADS_FILE).unwrap();
        heads
            .iter()
            .map(|head| SignedHead::decode(head).unwrap())
            .collect()
    };
    let sealed = || {
        let (records, _) = read_records(&mut StdDisk, &dir).unwrap();
        records
            .iter()
            .filter(|record| record.kind.is_range() && record.subject == id)
            .map(|record| record.counter)
            .max()
    };
    // A head that covers the recording's last seal, signed by a poll.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !sealed().is_some_and(|last| heads().iter().any(|head| head.head.counter >= last)) {
        assert!(std::time::Instant::now() < deadline, "no head was signed");
        std::thread::sleep(Duration::from_millis(20));
    }
    let intact = answer(agent.post_verify(id)).unwrap().unwrap();
    agent.shutdown().unwrap();
    assert!(
        intact
            .iter()
            .all(|range| range.outcome == IntegrityOutcome::BeyondAnchor),
        "{intact:?}"
    );

    let journal = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join(JOURNAL_FILE))
        .unwrap();
    journal
        .set_len(u64::try_from(SEAL_RECORD_LENGTH).unwrap())
        .unwrap();
    drop(journal);
    let agent = ArchiveHandle::spawn_signing(StdDisk, &dir, sealing(), signing()).unwrap();
    let answered = answer(agent.post_verify(id)).unwrap().unwrap();
    assert_eq!(sealed(), None, "the start sealed the recording again");
    let (records, _) = read_records(&mut StdDisk, &dir).unwrap();
    let end = u64::try_from(records.len()).unwrap();
    let first = heads()
        .iter()
        .map(|head| head.head)
        .filter_map(
            |head| match records.get(usize::try_from(head.counter).unwrap()) {
                Some(record) if record.digest() == head.digest => None,
                Some(_) => Some(head.counter),
                None => Some(end),
            },
        )
        .min()
        .unwrap();
    let [range] = answered.as_slice() else {
        panic!("{answered:?}");
    };
    assert_eq!(
        (range.recording_id, range.start, range.end),
        (id, 0, u64::try_from(all.len()).unwrap())
    );
    assert_eq!(range.outcome, IntegrityOutcome::Inconsistent, "{range:?}");
    let reasons: Vec<&str> = REASON_NAMES
        .into_iter()
        .enumerate()
        .filter(|(bit, _)| range.reasons & (1 << bit) != 0)
        .map(|(_, name)| name)
        .collect();
    assert_eq!(reasons, ["missing_evidence", "corruption"]);
    assert_eq!(range.first_inconsistent, first);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Signing without sealing is refused at spawn.
#[test]
fn signing_without_a_seal_interval_is_refused() {
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::trust::TrustRoot;

    let dir = temp_dir("signing-unsealed");
    let signing = ArchiveSigning {
        trust: TrustRoot {
            archive_id: [7; 32],
            authorities: Vec::new(),
        },
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(1), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(TestKey::from_seed([9; 32])),
    };
    assert!(matches!(
        ArchiveHandle::spawn_signing(StdDisk, &dir, AgentConfig::default(), signing),
        Err(AgentError::SigningWithoutSealing)
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1138 review P2: a time evidence journal given the integrity
/// journal's identity is refused, so one chain's head never stands for
/// the other's.
#[test]
fn signing_refuses_a_time_evidence_journal_sharing_the_journal_id() {
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::trust::TrustRoot;

    let dir = temp_dir("signing-shared-journal");
    let signing = ArchiveSigning {
        trust: TrustRoot {
            archive_id: [7; 32],
            authorities: Vec::new(),
        },
        journal_id: 1,
        time_evidence_journal_id: Some(1),
        config: SigningConfig::new(Some(1), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(TestKey::from_seed([9; 32])),
    };
    assert!(matches!(
        ArchiveHandle::spawn_signing(StdDisk, &dir, sealing(), signing),
        Err(AgentError::SharedJournalId)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1138: head signing with no time evidence journal id refuses
/// an entry with a clear error, never guessing an id.
#[test]
fn signing_without_a_time_evidence_journal_id_refuses_an_entry() {
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::time::{Source, SyncState};
    use crate::integrity::time_evidence::{Entry, entries_dir};

    let dir = temp_dir("signing-no-time-journal");
    std::fs::create_dir_all(entries_dir(&dir)).unwrap();
    let (trust, key) = registered_archival(&dir);
    let signing = ArchiveSigning {
        trust,
        journal_id: 1,
        time_evidence_journal_id: None,
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(key),
    };
    let agent = ArchiveHandle::spawn_signing(StdDisk, &dir, sealing(), signing).unwrap();
    let entry = Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [1, 0, 2, 3, 4],
        recording: 1,
        start: 0,
        end: 0,
        min_time: 0,
        max_time: 0,
        granularity: 1,
        bound_min_ns: u64::MAX,
        bound_max_ns: u64::MAX,
        calibration: [0; 32],
        utc_reference: [0; 32],
        tick_fs: 1,
    };
    let refused = agent.record_time_evidence(entry);
    assert!(
        matches!(refused, Err(AgentError::NoTimeEvidenceJournal)),
        "{refused:?}"
    );
    assert!(
        AgentError::NoTimeEvidenceJournal
            .to_string()
            .contains("time-journal")
    );
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The operator's registered archival key in `dir`'s registry, for the
/// signing duty tests: the trust root and the key.
fn registered_archival(
    dir: &Path,
) -> (
    crate::integrity::trust::TrustRoot,
    crate::integrity::test_key::TestKey,
) {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::ledger::Ledger;
    use crate::integrity::test_key::TestKey;
    use crate::integrity::trust::{
        Algorithm, Custody, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH, RegistryAction,
        RegistryEntry, TrustRoot, key_id,
    };

    let archive = [7u8; 32];
    let authority = TestKey::from_seed([1; 32]);
    let archival = TestKey::from_seed([9; 32]);
    let trust = TrustRoot {
        archive_id: archive,
        authorities: vec![authority.public()],
    };
    let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
    let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, dir, KEYS_FILE).unwrap();
    let mut entry = RegistryEntry {
        action: RegistryAction::Register,
        algorithm: Algorithm::Ed25519,
        custody: Custody::Declared,
        sequence: 0,
        key_id: key_id(&archival.public()),
        public: archival.public(),
        effective: 0,
        evidence: [0; 32],
        endorsement: [0; 64],
    };
    entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
    KeyRegistry::new(trust.clone())
        .append(&entry, &mut journal, &mut keys)
        .unwrap();
    (trust, archival)
}

/// A signer that answers a head only on its `asks`-th request for that
/// same head, and only while `open`: a remote signer slower than sealing.
struct SlowSigner {
    key: crate::integrity::test_key::TestKey,
    asks: u32,
    open: std::sync::Arc<std::sync::atomic::AtomicBool>,
    seen: std::collections::HashMap<u64, u32>,
}

impl crate::integrity::signing::HeadSigner for SlowSigner {
    fn key_id(&self) -> crate::integrity::Digest {
        self.key.key_id()
    }

    fn custody(&self) -> crate::integrity::trust::Custody {
        self.key.custody()
    }

    fn sign(
        &mut self,
        head: &crate::integrity::trust::ChainHead,
    ) -> Result<[u8; crate::integrity::trust::SIGNATURE_LENGTH], SignerUnavailable> {
        if !self.open.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(SignerUnavailable);
        }
        let asked = self.seen.entry(head.counter).or_insert(0);
        *asked += 1;
        if *asked < self.asks {
            return Err(SignerUnavailable);
        }
        self.key.sign(head)
    }
}

/// A signer with one request in flight, as the operator's signing
/// program: asked for another head than the one in flight, it retires
/// that request and starts anew; a request is answered on its `asks`-th
/// ask in a row (karyos#1138 review P1).
struct InFlightSigner {
    key: crate::integrity::test_key::TestKey,
    asks: u32,
    in_flight: Option<(crate::integrity::trust::ChainHead, u32)>,
    retired: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl crate::integrity::signing::HeadSigner for InFlightSigner {
    fn key_id(&self) -> crate::integrity::Digest {
        self.key.key_id()
    }

    fn custody(&self) -> crate::integrity::trust::Custody {
        self.key.custody()
    }

    fn sign(
        &mut self,
        head: &crate::integrity::trust::ChainHead,
    ) -> Result<[u8; crate::integrity::trust::SIGNATURE_LENGTH], SignerUnavailable> {
        let asked = match self.in_flight.take() {
            Some((flying, asked)) if flying == *head => asked + 1,
            Some(_) => {
                let _ = self
                    .retired
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                1
            }
            None => 1,
        };
        if asked < self.asks {
            self.in_flight = Some((*head, asked));
            return Err(SignerUnavailable);
        }
        self.key.sign(head)
    }
}

/// karyos#1138 review P1: with heads pending in both the integrity
/// journal and the time evidence journal, a shared signer that retires
/// its in-flight request on another head still signs both: the journal
/// that asked keeps the signer until its head is signed.
#[test]
fn a_shared_signer_completes_one_journal_before_the_other() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};

    let main = temp_dir("signing-shared-main");
    let other = temp_dir("signing-shared-other");
    let (trust, key) = registered_archival(&main);
    let _ = registered_archival(&other);
    let retired = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let signer = SignerSlot::shared(Box::new(InFlightSigner {
        key,
        asks: 2,
        in_flight: None,
        retired: std::sync::Arc::clone(&retired),
    }));
    let config = SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap();
    let mut journals = [
        IntegrityJournal::open(StdDisk, &main).unwrap().journal,
        IntegrityJournal::open(StdDisk, &other).unwrap().journal,
    ];
    let [first, second] = &mut journals;
    let mut signings = [
        Signing::open_shared(
            StdDisk,
            &main,
            (trust.clone(), 1, config),
            Arc::clone(&signer),
            first,
            Arc::default(),
        )
        .unwrap(),
        Signing::open_shared(
            StdDisk,
            &other,
            (trust, 2, config),
            Arc::clone(&signer),
            second,
            Arc::default(),
        )
        .unwrap(),
    ];
    for journal in &mut journals {
        let _ = journal.record_policy_version(1, 1, b"pending").unwrap();
    }
    for poll in 1..=8u64 {
        for (signing, journal) in signings.iter_mut().zip(journals.iter_mut()) {
            signing.duty(journal, poll * SIGNING_POLL).unwrap();
        }
    }
    assert!(!signed_counters(&main).is_empty(), "the integrity journal");
    assert!(!signed_counters(&other).is_empty(), "the time evidence one");
    assert_eq!(retired.load(std::sync::atomic::Ordering::Relaxed), 0);
    std::fs::remove_dir_all(&main).unwrap();
    std::fs::remove_dir_all(&other).unwrap();
}

/// karyos#1138 review: a poisoned signer lock is refused with
/// [`AgentError::SignerPoisoned`], never skipped silently; nothing is
/// signed.
#[test]
fn a_poisoned_signer_is_refused() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};

    let dir = temp_dir("signing-poisoned");
    let (trust, key) = registered_archival(&dir);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let setup = ArchiveSigning {
        trust,
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(key),
    };
    let mut signing = Signing::open(StdDisk, &dir, setup, &mut journal, Arc::default()).unwrap();
    let shared = Arc::clone(&signing.signer);
    let poisoner = std::thread::spawn(move || {
        let _held = shared.lock().unwrap();
        panic!("poisons the signer's lock");
    });
    assert!(poisoner.join().is_err());
    let _ = journal.record_policy_version(1, 1, b"pending").unwrap();
    assert!(matches!(
        signing.duty(&mut journal, SIGNING_POLL),
        Err(AgentError::SignerPoisoned)
    ));
    assert!(signed_counters(&dir).is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The counters of the heads `dir`'s `heads.kyh` records.
fn signed_counters(dir: &Path) -> Vec<u64> {
    use crate::integrity::ledger::read_entries;
    use crate::integrity::trust::{HEADS_FILE, SIGNED_HEAD_LENGTH, SignedHead};
    let mut disk = StdDisk;
    let heads: Vec<[u8; SIGNED_HEAD_LENGTH]> = read_entries(&mut disk, dir, HEADS_FILE).unwrap();
    heads
        .iter()
        .map(|head| SignedHead::decode(head).unwrap().head.counter)
        .collect()
}

/// karyos#966 review P1: with the journal's head advancing at every poll
/// and a signer that needs several asks for one head, the head given to
/// the signer is kept until it is signed, so coverage progresses; the
/// newer heads wait behind it and coalesce into the latest.
#[test]
fn a_slow_signer_still_signs_while_heads_advance() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};

    let dir = temp_dir("signing-slow");
    let (trust, key) = registered_archival(&dir);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let setup = ArchiveSigning {
        trust,
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(SlowSigner {
            key,
            asks: 3,
            open: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            seen: std::collections::HashMap::new(),
        }),
    };
    let mut signing = Signing::open(StdDisk, &dir, setup, &mut journal, Arc::default()).unwrap();
    for poll in 1..=12u64 {
        let _ = journal
            .record_policy_version(1, poll, &poll.to_le_bytes())
            .unwrap();
        signing.duty(&mut journal, poll * SIGNING_POLL).unwrap();
    }
    let signed = signed_counters(&dir);
    assert!(signed.len() >= 2, "coverage progressed: {signed:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1095: signing past many records keeps only the uncovered tail
/// cached, never the whole journal; coverage still reaches the last head.
#[test]
fn the_signing_cache_holds_only_the_uncovered_tail() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};

    let dir = temp_dir("signing-tail");
    let (trust, key) = registered_archival(&dir);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let setup = ArchiveSigning {
        trust,
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(SlowSigner {
            key,
            asks: 0,
            open: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            seen: std::collections::HashMap::new(),
        }),
    };
    let mut signing = Signing::open(StdDisk, &dir, setup, &mut journal, Arc::default()).unwrap();
    let polls = 200u64;
    for poll in 1..=polls {
        let _ = journal
            .record_policy_version(1, poll, &poll.to_le_bytes())
            .unwrap();
        signing.duty(&mut journal, poll * SIGNING_POLL).unwrap();
    }
    let (base, cached) = signing.cached();
    let chained = journal.records().unwrap().len();
    assert!(cached <= 2, "{cached} cached of {chained}");
    assert_eq!(
        base + u64::try_from(cached).unwrap(),
        u64::try_from(chained).unwrap()
    );
    let signed = signed_counters(&dir);
    assert_eq!(
        signed.last().copied(),
        Some(u64::try_from(chained).unwrap() - 1),
        "{signed:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#966 review P2: a head the backlog refused is offered again at
/// the next duty, so the final seal is signed once the signer recovers,
/// without another seal arriving.
#[test]
fn a_refused_head_is_offered_again() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};

    let dir = temp_dir("signing-refused");
    let (trust, key) = registered_archival(&dir);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let setup = ArchiveSigning {
        trust,
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(
            Some(60_000_000_000),
            BacklogPolicy::Refuse {
                capacity: std::num::NonZeroUsize::MIN,
            },
        )
        .unwrap(),
        signer: Box::new(SlowSigner {
            key,
            asks: 1,
            open: std::sync::Arc::clone(&open),
            seen: std::collections::HashMap::new(),
        }),
    };
    let mut signing = Signing::open(StdDisk, &dir, setup, &mut journal, Arc::default()).unwrap();
    // The first head queues; the final one is refused, the backlog full.
    let _ = journal.record_policy_version(1, 1, b"first").unwrap();
    signing.duty(&mut journal, SIGNING_POLL).unwrap();
    let last = journal.record_policy_version(1, 2, b"final").unwrap();
    signing.duty(&mut journal, 2 * SIGNING_POLL).unwrap();
    // The signer recovers; no seal arrives after.
    open.store(true, std::sync::atomic::Ordering::Relaxed);
    signing.duty(&mut journal, 3 * SIGNING_POLL).unwrap();
    signing.duty(&mut journal, 4 * SIGNING_POLL).unwrap();
    let signed = signed_counters(&dir);
    assert_eq!(signed.last(), Some(&last.counter), "{signed:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A signer that refuses, as unavailable, every head before `effective`,
/// as an operator's signer may for a key not yet in force.
struct EffectiveSigner {
    key: crate::integrity::test_key::TestKey,
    effective: u64,
}

impl crate::integrity::signing::HeadSigner for EffectiveSigner {
    fn key_id(&self) -> crate::integrity::Digest {
        self.key.key_id()
    }

    fn custody(&self) -> crate::integrity::trust::Custody {
        self.key.custody()
    }

    fn sign(
        &mut self,
        head: &crate::integrity::trust::ChainHead,
    ) -> Result<[u8; crate::integrity::trust::SIGNATURE_LENGTH], SignerUnavailable> {
        if head.counter < self.effective {
            return Err(SignerUnavailable);
        }
        self.key.sign(head)
    }
}

/// karyos#966 review P1: a head before the key's effective counter is
/// never offered, so it cannot pin the backlog under either policy, even
/// when the signer refuses it as unavailable (no `KeyNotYetValid` verdict
/// ever comes back); the first eligible head is signed.
#[test]
fn a_head_before_the_keys_validity_never_pins_the_backlog() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::ledger::Ledger;
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::trust::{
        Algorithm, Custody, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH, RegistryAction,
        RegistryEntry, TrustRoot, key_id,
    };

    for (name, policy) in [
        ("coalesce", BacklogPolicy::Coalesce),
        (
            "refuse",
            BacklogPolicy::Refuse {
                capacity: std::num::NonZeroUsize::MIN,
            },
        ),
    ] {
        let dir = temp_dir(&format!("signing-not-yet-valid-{name}"));
        let archive = [7u8; 32];
        let authority = TestKey::from_seed([1; 32]);
        let archival = TestKey::from_seed([9; 32]);
        let trust = TrustRoot {
            archive_id: archive,
            authorities: vec![authority.public()],
        };
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        let effective = 8;
        {
            let mut keys =
                Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE).unwrap();
            let mut entry = RegistryEntry {
                action: RegistryAction::Register,
                algorithm: Algorithm::Ed25519,
                custody: Custody::Declared,
                sequence: 0,
                key_id: key_id(&archival.public()),
                public: archival.public(),
                effective,
                evidence: [0; 32],
                endorsement: [0; 64],
            };
            entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
            KeyRegistry::new(trust.clone())
                .append(&entry, &mut journal, &mut keys)
                .unwrap();
        }
        let setup = ArchiveSigning {
            trust,
            journal_id: 1,
            time_evidence_journal_id: Some(2),
            config: SigningConfig::new(Some(60_000_000_000), policy).unwrap(),
            signer: Box::new(EffectiveSigner {
                key: archival,
                effective,
            }),
        };
        let mut signing =
            Signing::open(StdDisk, &dir, setup, &mut journal, Arc::default()).unwrap();
        let mut poll = 1u64;
        // Heads before the key's validity: none is signed or held.
        while journal.records().unwrap().last().unwrap().counter < effective - 1 {
            let _ = journal
                .record_policy_version(1, poll, &poll.to_le_bytes())
                .unwrap();
            signing.duty(&mut journal, poll * SIGNING_POLL).unwrap();
            poll += 1;
        }
        assert!(signed_counters(&dir).is_empty(), "{name}");
        // Seals pass the effective counter; the first eligible head goes.
        for _ in 0..3 {
            let _ = journal
                .record_policy_version(1, poll, &poll.to_le_bytes())
                .unwrap();
            signing.duty(&mut journal, poll * SIGNING_POLL).unwrap();
            poll += 1;
        }
        signing.duty(&mut journal, poll * SIGNING_POLL).unwrap();
        let signed = signed_counters(&dir);
        assert!(
            signed.last().is_some_and(|&counter| counter >= effective),
            "{name}: {signed:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// karyos#1024: with a copy location, a recording that closes sealed is
/// recorded as a verified local copy over its whole range, with the
/// enforcement that applies (none here: no immutable attribute without
/// `CAP_LINUX_IMMUTABLE`, and none off Linux) and its seals' digest.
#[test]
fn a_closed_sealed_recording_is_recorded_as_a_local_copy() {
    use crate::integrity::copies::{CopyCatalog, CopyState, Enforcement};
    let dir = temp_dir("local-copy");
    let location = [5u8; 32];
    let agent =
        ArchiveHandle::spawn(StdDisk, &dir, sealing().with_copy_location(Some(location))).unwrap();
    let (id, all) = sealed_recording(&agent);
    agent.shutdown().unwrap();

    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let records = journal.records().unwrap();
    let copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
    let current = copies.current().unwrap();
    assert_eq!(current.len(), 1, "{current:?}");
    let copy = current[0];
    let end = u64::try_from(all.len()).unwrap();
    assert_eq!(
        (
            copy.recording,
            copy.start,
            copy.end,
            copy.location,
            copy.state
        ),
        (id, 0, end, location, CopyState::Verified)
    );
    assert_eq!(
        copy.digest,
        crate::integrity::retention::seals_digest(&records, id, 0, end)
    );
    // No test host grants the attribute: never a protection not there.
    assert!(matches!(
        copy.enforcement,
        Enforcement::Unsupported | Enforcement::ImmutableAttribute
    ));
    assert_eq!(copies.verified_copies(id, 0, end).unwrap(), 1);
    remove_released(&dir);
}

/// Without a copy location, nothing is recorded as a copy.
#[test]
fn without_a_copy_location_no_copy_is_recorded() {
    use crate::integrity::copies::CopyCatalog;
    let dir = temp_dir("no-local-copy");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let _ = sealed_recording(&agent);
    agent.shutdown().unwrap();
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
    assert!(copies.current().unwrap().is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1024 review: a local copy records the immutable attribute only
/// over a non-empty file list that every file took; an empty list (as an
/// unreadable one becomes) or one refused file records none.
#[test]
fn a_local_copy_claims_the_attribute_only_when_every_file_took_it() {
    use crate::integrity::copies::{Enforcement, ImmutabilityBackend};
    use std::path::{Path, PathBuf};

    struct Takes(Vec<bool>);
    impl ImmutabilityBackend for Takes {
        fn enforce(&mut self, _path: &Path, _until: u64) -> std::io::Result<Enforcement> {
            Ok(if self.0.pop().unwrap_or(false) {
                Enforcement::ImmutableAttribute
            } else {
                Enforcement::Unsupported
            })
        }
    }
    let files = [PathBuf::from("a"), PathBuf::from("b")];
    assert_eq!(
        super::local_enforcement(&mut Takes(vec![true, true]), &[]),
        Enforcement::Unsupported
    );
    assert_eq!(
        super::local_enforcement(&mut Takes(vec![true, true]), &files),
        Enforcement::ImmutableAttribute
    );
    assert_eq!(
        super::local_enforcement(&mut Takes(vec![true, false]), &files),
        Enforcement::Unsupported
    );
}

/// A disk whose reads on the verification worker's thread wait while its
/// gate is shut (karyos#1111): every other thread reads at once.
#[derive(Clone)]
struct GatedVerify(Arc<AtomicBool>);

impl GatedVerify {
    fn wait(&self) {
        let on_worker = std::thread::current().name() == Some(super::retention::VERIFY_THREAD);
        while on_worker && self.0.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Disk for GatedVerify {
    type File = std::fs::File;

    fn create(&mut self, path: &Path) -> std::io::Result<Self::File> {
        StdDisk.create(path)
    }

    fn create_new(&mut self, path: &Path) -> std::io::Result<Self::File> {
        StdDisk.create_new(path)
    }

    fn open(&mut self, path: &Path) -> std::io::Result<Self::File> {
        StdDisk.open(path)
    }

    fn open_read(&mut self, path: &Path) -> std::io::Result<Self::File> {
        StdDisk.open_read(path)
    }

    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        StdDisk.write_at(file, offset, bytes)
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.wait();
        StdDisk.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> std::io::Result<u64> {
        StdDisk.len(file)
    }

    fn set_len(&mut self, file: &Self::File, len: u64) -> std::io::Result<()> {
        StdDisk.set_len(file, len)
    }

    fn sync(&mut self, file: &Self::File) -> std::io::Result<()> {
        StdDisk.sync(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> std::io::Result<()> {
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        StdDisk.rename(from, to)
    }

    fn lock(&mut self, file: &Self::File) -> std::io::Result<()> {
        StdDisk.lock(file)
    }
}

/// karyos#1111: a verification runs off the agent's thread. While its
/// worker's reads are held, a replay of the same recording runs to its
/// end and a second verification is refused to retry; once released, the
/// verification answers the recording's sealed ranges.
#[test]
fn a_verification_never_holds_a_replay() {
    let dir = temp_dir("verify-worker");
    let gate = Arc::new(AtomicBool::new(true));
    let agent = ArchiveHandle::spawn(GatedVerify(Arc::clone(&gate)), &dir, sealing()).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    let verify = agent.post_verify(id).unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
    let replay = agent.replay(replay_of(id, end, Sink::new(&seen))).unwrap();
    assert_eq!(
        replay_ended(&agent),
        ReplayEnded {
            id: replay,
            position: end,
            outcome: ReplayOutcome::Complete
        }
    );
    assert_eq!(seen.lock().unwrap().bytes, all);
    assert!(verify.try_answer().is_none(), "the verification is held");
    let second = agent.post_verify(id).unwrap();
    let mut refused = None;
    for _ in 0..5000 {
        refused = second.try_answer();
        if refused.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(matches!(
        refused,
        Some(Ok(Err(crate::server::RetentionAnswer::Error(_))))
    ));
    gate.store(false, Ordering::Release);
    let mut verified = None;
    for _ in 0..5000 {
        verified = verify.try_answer();
        if verified.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let ranges = verified.unwrap().unwrap().unwrap();
    assert!(!ranges.is_empty());
    assert_eq!(ranges.first().unwrap().start, 0);
    assert_eq!(ranges.last().unwrap().end, end);
}

/// karyos#1128: a running Archive with `time-evidence/` takes an entry
/// once its range is sealed, refuses one past the seals, and signs the
/// entries' journal with its own signer.
#[test]
fn a_running_archive_records_and_signs_time_evidence() {
    use crate::integrity::journal::IntegrityJournal;
    use crate::integrity::ledger::{Ledger, read_entries};
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::time::{Source, SyncState};
    use crate::integrity::time_evidence::{Entry, entries_dir, read_sealed};
    use crate::integrity::trust::{
        Algorithm, Custody, HEADS_FILE, HeadVerdict, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH,
        RegistryAction, RegistryEntry, SIGNED_HEAD_LENGTH, SignedHead, TrustRoot, key_id,
    };

    let dir = temp_dir("time-evidence");
    let entries = entries_dir(&dir);
    std::fs::create_dir_all(&entries).unwrap();
    let archive = [7u8; 32];
    let authority = TestKey::from_seed([1; 32]);
    let archival = TestKey::from_seed([9; 32]);
    let trust = TrustRoot {
        archive_id: archive,
        authorities: vec![authority.public()],
    };
    // The operator registers the archival key in both journals.
    for journal_dir in [&dir, &entries] {
        let mut journal = IntegrityJournal::open(StdDisk, journal_dir)
            .unwrap()
            .journal;
        let mut keys =
            Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, journal_dir, KEYS_FILE).unwrap();
        let mut entry = RegistryEntry {
            action: RegistryAction::Register,
            algorithm: Algorithm::Ed25519,
            custody: Custody::Declared,
            sequence: 0,
            key_id: key_id(&archival.public()),
            public: archival.public(),
            effective: 0,
            evidence: [0; 32],
            endorsement: [0; 64],
        };
        entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
        KeyRegistry::new(trust.clone())
            .append(&entry, &mut journal, &mut keys)
            .unwrap();
    }
    let signing = ArchiveSigning {
        trust: trust.clone(),
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(archival),
    };
    let agent = ArchiveHandle::spawn_signing(StdDisk, &dir, sealing(), signing).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    let entry = Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [1, 0, 2, 3, 4],
        recording: id,
        start: 0,
        end,
        min_time: 1000,
        max_time: 2000,
        granularity: 1,
        bound_min_ns: 150,
        bound_max_ns: 160,
        calibration: [0xAA; 32],
        utc_reference: [0xBB; 32],
        tick_fs: 1_000_000,
    };
    assert_eq!(agent.record_time_evidence(entry).unwrap(), 0);
    let past = Entry {
        start: end,
        end: end + 64,
        ..entry
    };
    assert!(matches!(
        agent.record_time_evidence(past),
        Err(AgentError::TimeEvidenceUnsealed { sealed, .. }) if sealed == end
    ));
    // karyos#1138 review P2: a recording this Archive never sealed is
    // refused, never read as sealed to zero, even for an empty range.
    let unknown = Entry {
        recording: id + 1000,
        start: 0,
        end: 0,
        ..entry
    };
    assert!(matches!(
        agent.record_time_evidence(unknown),
        Err(AgentError::TimeEvidenceNoSeal { recording }) if recording == id + 1000
    ));
    // Two signing polls, a second apart.
    std::thread::sleep(Duration::from_millis(2_500));
    agent.shutdown().unwrap();

    assert_eq!(read_sealed(StdDisk, &dir).unwrap(), [entry]);
    let mut journal = IntegrityJournal::open(StdDisk, &entries).unwrap().journal;
    let records = journal.records().unwrap();
    let mut disk = StdDisk;
    let keys: Vec<[u8; REGISTRY_ENTRY_LENGTH]> =
        read_entries(&mut disk, &entries, KEYS_FILE).unwrap();
    let registry = KeyRegistry::replay(trust, &records, &keys).unwrap().0;
    let heads: Vec<[u8; SIGNED_HEAD_LENGTH]> =
        read_entries(&mut disk, &entries, HEADS_FILE).unwrap();
    assert!(!heads.is_empty(), "the entries' journal is signed");
    let last = SignedHead::decode(heads.last().unwrap()).unwrap();
    assert!(matches!(
        registry.verify(&last, None),
        HeadVerdict::Trusted { .. }
    ));
    assert_eq!(last.head.counter, records.last().unwrap().counter);
    // karyos#1138 review P2: the entries' journal is signed as its own
    // journal, never as the integrity journal.
    assert_eq!(last.head.journal_id, 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without `time-evidence/`, an entry is refused.
#[test]
fn an_archive_without_time_evidence_refuses_an_entry() {
    use crate::integrity::time::{Source, SyncState};
    use crate::integrity::time_evidence::Entry;
    let dir = temp_dir("no-time-evidence");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let entry = Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [1, 0, 2, 3, 4],
        recording: 1,
        start: 0,
        end: 0,
        min_time: 0,
        max_time: 0,
        granularity: 1,
        bound_min_ns: u64::MAX,
        bound_max_ns: u64::MAX,
        calibration: [0; 32],
        utc_reference: [0; 32],
        tick_fs: 1,
    };
    assert!(matches!(
        agent.record_time_evidence(entry),
        Err(AgentError::NoTimeEvidence)
    ));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1138 review P2: an entry is admitted only when its whole
/// `[start, end)` lies within the sealed `[first, end)` of its recording,
/// a nonzero first included.
#[test]
fn time_evidence_needs_its_whole_range_sealed() {
    use crate::integrity::time::{Source, SyncState};
    use crate::integrity::time_evidence::Entry;
    let entry = |start: u64, end: u64| Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [1, 0, 2, 3, 4],
        recording: 3,
        start,
        end,
        min_time: 0,
        max_time: 0,
        granularity: 1,
        bound_min_ns: 150,
        bound_max_ns: 160,
        calibration: [0; 32],
        utc_reference: [0xBB; 32],
        tick_fs: 1,
    };
    let sealed = Some((100, 200));
    assert!(super::admit_time_evidence(sealed, &entry(100, 200)).is_ok());
    assert!(super::admit_time_evidence(sealed, &entry(150, 150)).is_ok());
    for (start, end) in [(50, 150), (0, 0), (0, 200), (150, 201), (150, 100)] {
        assert!(
            matches!(
                super::admit_time_evidence(sealed, &entry(start, end)),
                Err(AgentError::TimeEvidenceUnsealed {
                    first: 100,
                    sealed: 200,
                    ..
                })
            ),
            "[{start}, {end})"
        );
    }
    assert!(matches!(
        super::admit_time_evidence(None, &entry(0, 0)),
        Err(AgentError::TimeEvidenceNoSeal { recording: 3 })
    ));
}

/// karyos#1135: the "verification runs" guard is cleared before the
/// answer is sent, so a second verification posted the moment the first
/// answers is never refused as busy. Repeated, since the refusal it pins
/// was a race.
#[test]
fn a_verification_retried_on_its_answer_is_not_refused() {
    let dir = temp_dir("verify-retry");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let (id, _) = sealed_recording(&agent);
    let answered = |verify: &Posted<retention::Verified>| {
        for _ in 0..10_000 {
            if let Some(answer) = verify.try_answer() {
                return answer;
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        panic!("no answer");
    };
    let mut verify = agent.post_verify(id).unwrap();
    for round in 0..50 {
        let answer = answered(&verify);
        assert!(matches!(answer, Ok(Ok(_))), "round {round}: {answer:?}");
        // At once, on the answer: never "a verification runs".
        verify = agent.post_verify(id).unwrap();
    }
    assert!(matches!(answered(&verify), Ok(Ok(_))));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1113: the agent serves a replica's on demand request for a
/// stopped, sealed recording: its bytes in order, each range's seal after
/// its bytes, then a caught up status; an unknown recording is refused
/// with code 2.
#[test]
fn a_stopped_recording_replicates_on_demand() {
    use crate::replication::transport::{Outgoing, Refusal};
    use crate::replication::{MAX_CHUNK, Mode, ReplicateRecording, State};
    let dir = temp_dir("replicate");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let (id, all) = sealed_recording(&agent);
    let request = |recording_id| ReplicateRecording {
        correlation_id: 7,
        recording_id,
        from: 0,
        until: u64::MAX,
        mode: Mode::OnDemand,
    };
    let unknown = answer(agent.post_replicate(request(id + 100), MAX_CHUNK));
    assert!(matches!(
        unknown,
        Err(AgentError::ReplicationRefused(Refusal::UnknownRecording))
    ));
    let messages = answer(agent.post_replicate(request(id), 100)).unwrap();
    let mut bytes = Vec::new();
    let mut sealed_to = 0;
    let mut last = None;
    while let Ok(message) = messages.recv_timeout(Duration::from_secs(5)) {
        match message {
            Outgoing::Bytes {
                start,
                bytes: chunk,
            } => {
                assert!(chunk.len() <= 100, "{}", chunk.len());
                assert_eq!(start, u64::try_from(bytes.len()).unwrap());
                bytes.extend_from_slice(&chunk);
            }
            Outgoing::Seal(seal) => {
                assert_eq!(seal.end, u64::try_from(bytes.len()).unwrap());
                sealed_to = seal.end;
            }
            Outgoing::Status(status) => last = Some(status),
        }
    }
    assert_eq!(bytes, all);
    assert_eq!(sealed_to, u64::try_from(all.len()).unwrap());
    let last = last.unwrap();
    assert!(matches!(last.state, State::CaughtUp | State::Ended));
    assert_eq!(last.sealed_end, sealed_to);
    agent.shutdown().unwrap();
}

/// ADR-0102 decision 3: a stop drops the replication's pending output,
/// its last status is `stopped`, and the agent's own answer says when
/// the request is gone, whatever the channel holds.
#[test]
fn a_stopped_replication_drops_its_output_and_reports_itself_gone() {
    use crate::replication::transport::Outgoing;
    use crate::replication::{ReplicateRecording, State, StopReplication};
    let dir = temp_dir("replicate-stop");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    // A recording that keeps recording: its replication never ends on
    // its own.
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(4));
    let id = agent
        .start(StartRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc".to_vec(),
            geometry: Geometry::new(4096, 8192).unwrap(),
            policy: SyncPolicy::Every {
                interval_ns: 1_000_000,
            },
            mode: Mode::Required,
            format: format(),
            source: Box::new(Paced {
                position: 0,
                next: 0,
                released: Arc::clone(&released),
            }),
            origin: RecordedFrom::Local,
        })
        .unwrap();
    let request = ReplicateRecording {
        correlation_id: 9,
        recording_id: id,
        from: 0,
        until: u64::MAX,
        mode: crate::replication::Mode::Continuous,
    };
    assert!(!answer(agent.post_replication_active(9)).unwrap());
    let messages = answer(agent.post_replicate(request, 1)).unwrap();
    assert!(answer(agent.post_replication_active(9)).unwrap());
    assert!(!answer(agent.post_replication_active(10)).unwrap());
    answer(agent.post_stop_replication(StopReplication {
        correlation_id: 9,
        recording_id: id,
    }))
    .unwrap();
    let mut last = None;
    while let Ok(message) = messages.recv_timeout(Duration::from_secs(5)) {
        if let Outgoing::Status(status) = message {
            last = Some(status.state);
        }
    }
    assert_eq!(last, Some(State::Stopped));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while answer(agent.post_replication_active(9)).unwrap() {
        assert!(std::time::Instant::now() < deadline, "still active");
        std::thread::sleep(Duration::from_millis(5));
    }
    agent.shutdown().unwrap();
}

/// A source of one frame per release: it reads the next frame only once
/// the test released it.
struct Paced {
    position: u64,
    next: usize,
    released: Arc<std::sync::atomic::AtomicUsize>,
}

impl FrameSource for Paced {
    fn position(&self) -> u64 {
        self.position
    }

    fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
        if self.next >= self.released.load(Ordering::Acquire) {
            return Ok(Frames::Pending);
        }
        let frame = frames(1, u8::try_from(self.next % 200 + 1).unwrap());
        let position = self.position;
        out[..frame.len()].copy_from_slice(&frame);
        self.position += frame.len() as u64;
        self.next += 1;
        Ok(Frames::Copied {
            position,
            len: frame.len(),
            next: self.position,
        })
    }

    fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
        Ok(())
    }

    fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
        self.position = to;
        Ok(to)
    }
}

/// karyos#1113 (#996: a steady recording cycle allocates nothing more
/// with replication enabled): once a continuous replication of an active
/// recording runs, its duties, the sender's polls included, allocate and
/// free nothing while frames are recorded, sealed and sent; the chunk
/// buffers the consumer drops go back to the sender. Only the
/// replication duty is counted, on the agent's thread: recording itself
/// is outside it.
#[test]
fn a_steady_continuous_replication_allocates_nothing() {
    use crate::replication::ReplicateRecording;
    use crate::replication::transport::Outgoing;
    const FRAME: u64 = 96;
    let dir = temp_dir("replicate-steady");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let id = agent
        .start(StartRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc".to_vec(),
            geometry: Geometry::new(4096, 8192).unwrap(),
            policy: SyncPolicy::Every {
                interval_ns: 1_000_000,
            },
            mode: Mode::Required,
            format: format(),
            source: Box::new(Paced {
                position: 0,
                next: 0,
                released: Arc::clone(&released),
            }),
            origin: RecordedFrom::Local,
        })
        .unwrap();
    let messages = answer(agent.post_replicate(
        ReplicateRecording {
            correlation_id: 7,
            recording_id: id,
            from: 0,
            until: u64::MAX,
            mode: crate::replication::Mode::Continuous,
        },
        32,
    ))
    .unwrap();
    let mut received = 0u64;
    let mut sealed = 0u64;
    // Releases one frame and takes the messages until its range's seal;
    // each chunk is dropped right away, back to the sender.
    let mut cycle = |frame: usize| {
        released.store(frame, Ordering::Release);
        let end = u64::try_from(frame).unwrap() * FRAME;
        while sealed < end {
            // karyos#1434: which of the two ended the wait, and how far
            // the replication got. A status is due every second, so a
            // timeout means the agent ran no replication duty for 5 s;
            // a disconnection comes at once, when it drops the stream.
            let message = match messages.recv_timeout(Duration::from_secs(5)) {
                Ok(message) => message,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
                    "no replication message for 5 s at frame {frame} \
                     (received {received}, sealed {sealed})"
                ),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!(
                    "the replication ended at frame {frame} \
                     (received {received}, sealed {sealed})"
                ),
            };
            match message {
                Outgoing::Bytes { start, bytes } => {
                    assert_eq!(start, received);
                    assert!(bytes.len() <= 32);
                    received += bytes.len() as u64;
                }
                Outgoing::Seal(seal) => {
                    assert_eq!(seal.start, sealed);
                    assert_eq!(seal.end, received);
                    sealed = seal.end;
                }
                Outgoing::Status(status) => {
                    assert_eq!(status.state, crate::replication::State::Streaming);
                }
            }
        }
    };
    // Warm up past a status (one a second), so every buffer has grown.
    let warm = std::time::Instant::now();
    let mut frame = 0;
    while frame < 10 || warm.elapsed() < Duration::from_millis(1500) {
        frame += 1;
        cycle(frame);
        std::thread::sleep(Duration::from_millis(50));
    }
    let before = agent.replication_allocations();
    // The counter counts: the first chunks' buffers were allocated.
    assert!(before > 0);
    let steady = std::time::Instant::now();
    for _ in 0..30 {
        frame += 1;
        cycle(frame);
        std::thread::sleep(Duration::from_millis(50));
    }
    // Idle duties past the last seal, and past a status.
    std::thread::sleep(Duration::from_millis(100));
    assert!(steady.elapsed() > Duration::from_secs(1));
    assert_eq!(sealed, u64::try_from(frame).unwrap() * FRAME);
    assert_eq!(agent.replication_allocations() - before, 0);
    agent.shutdown().unwrap();
}

/// The answer to a posted retention command, waiting up to five seconds.
fn answered<T>(posted: Result<Posted<T>, AgentError>) -> T {
    let posted = posted.unwrap();
    for _ in 0..5000 {
        if let Some(answer) = posted.try_answer() {
            return answer.unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("no answer");
}

/// karyos#1093: with a retention policy, a purge runs through the
/// retention engine against the recording's store: refused `legal_hold`
/// under a hold, `not_expired` before its retention ran (a backdated
/// segment time included: ADR-0093), `no_close_time` while it records, and
/// `below_min_copies` without a verified copy elsewhere; with one, and the
/// retention run, the recording is purged.
#[test]
fn a_configured_policy_purges_through_the_engine() {
    use crate::integrity::copies::{CopyCatalog, CopyRecord, CopyState, Enforcement};
    use crate::integrity::retention::{PurgeMode, RetentionPolicy};
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-policy");
    let location = [5u8; 32];
    let policy = |retain_for_ns| RetentionPolicy {
        policy: 1,
        version: 1,
        retain_for_ns,
        min_copies: std::num::NonZeroU32::MIN,
        storage_tier: 0,
        purge: PurgeMode::Manual,
    };
    let config = |retain_for_ns| {
        sealing()
            .with_copy_location(Some(location))
            .with_retention_policy(Some(policy(retain_for_ns)))
    };
    let refused = |reason: &str| RetentionAnswer::Refused(reason.to_owned());
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config(3_600_000_000_000)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    assert_eq!(answered(agent.post_hold(id)), RetentionAnswer::Done);
    assert_eq!(
        answered(agent.post_purge(id, end, 1, 9)),
        refused("legal_hold")
    );
    assert_eq!(answered(agent.post_release(id)), RetentionAnswer::Done);
    assert_eq!(
        answered(agent.post_purge(id, end, 2, 9)),
        refused("not_expired")
    );
    // ADR-0093: a backdated segment time never makes a purge early; the
    // recorded close time stands.
    let old = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1);
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        // A segment file the attribute holds cannot be backdated at all.
        if path.extension().is_some_and(|extension| extension == "seg")
            && crate::disk::Disk::immutable(&mut StdDisk, &path).unwrap() != Some(true)
        {
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
    }
    assert_eq!(
        answered(agent.post_purge(id, end, 5, 9)),
        refused("not_expired")
    );
    // A recording that still records has no close time.
    let drained = Arc::new(AtomicBool::new(false));
    let live = agent
        .start(start(Chunks {
            chunks: vec![frames(1, 9)].into(),
            drained: Arc::clone(&drained),
            ..Chunks::default()
        }))
        .unwrap();
    wait(&drained);
    assert_eq!(
        answered(agent.post_purge(live, 96, 6, 9)),
        refused("no_close_time")
    );
    agent.shutdown().unwrap();

    let agent = ArchiveHandle::spawn(StdDisk, &dir, config(0)).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, end, 3, 9)),
        refused("below_min_copies")
    );
    agent.shutdown().unwrap();

    // A verified copy elsewhere, as a replica's verification records it.
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let records = journal.records().unwrap();
    let mut copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
    copies
        .record(
            CopyRecord {
                sequence: 0,
                recording: id,
                start: 0,
                end,
                location: [6u8; 32],
                digest: crate::integrity::retention::seals_digest(&records, id, 0, end),
                retain_until_ns: 0,
                state: CopyState::Verified,
                enforcement: Enforcement::Unsupported,
                profile: crate::integrity::copies::ArrivalProfile::Local,
            },
            &mut journal,
        )
        .unwrap();
    drop(copies);
    drop(journal);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, config(0)).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, end, 4, 9)),
        RetentionAnswer::Done
    );
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// karyos#1093: a retention policy needs the copy catalog.
#[test]
fn a_policy_without_a_copy_location_is_refused() {
    let dir = temp_dir("policy-no-copies");
    let policy = crate::integrity::retention::RetentionPolicy {
        policy: 1,
        version: 1,
        retain_for_ns: 0,
        min_copies: std::num::NonZeroU32::MIN,
        storage_tier: 0,
        purge: crate::integrity::retention::PurgeMode::Manual,
    };
    let spawned =
        ArchiveHandle::spawn(StdDisk, &dir, sealing().with_retention_policy(Some(policy)));
    assert!(matches!(spawned, Err(AgentError::PolicyWithoutCopies)));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1124 review: a purge of a recording a verification reads is
/// refused `verification_running`, so the worker never reads files being
/// deleted; once the verification answers, the purge goes to the engine.
#[test]
fn a_purge_waits_for_the_verification_of_its_recording() {
    use crate::integrity::retention::{PurgeMode, RetentionPolicy};
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-while-verifying");
    let gate = Arc::new(AtomicBool::new(true));
    let policy = RetentionPolicy {
        policy: 1,
        version: 1,
        retain_for_ns: 3_600_000_000_000,
        min_copies: std::num::NonZeroU32::MIN,
        storage_tier: 0,
        purge: PurgeMode::Manual,
    };
    let config = sealing()
        .with_copy_location(Some([5u8; 32]))
        .with_retention_policy(Some(policy));
    let agent = ArchiveHandle::spawn(GatedVerify(Arc::clone(&gate)), &dir, config).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    let verify = agent.post_verify(id).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, end, 1, 9)),
        RetentionAnswer::Refused(super::retention::VERIFICATION_RUNNING.to_owned())
    );
    gate.store(false, Ordering::Release);
    for _ in 0..5000 {
        if verify.try_answer().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // The flag clears just after the answer is sent.
    let mut answer = RetentionAnswer::Done;
    for request in 2..5000 {
        answer = answered(agent.post_purge(id, end, request, 9));
        if answer != RetentionAnswer::Refused(super::retention::VERIFICATION_RUNNING.to_owned()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(answer, RetentionAnswer::Refused("not_expired".to_owned()));
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// A disk that counts modification time reads and, while `immutable` is
/// set, refuses to open a segment data file for writing, as the immutable
/// attribute a local copy sets does (karyos#1121 review).
#[derive(Clone, Default)]
struct Probe {
    immutable: Arc<AtomicBool>,
    /// While set, a segment data file cannot be opened at all.
    unreadable: Arc<AtomicBool>,
    modified: Arc<std::sync::atomic::AtomicU64>,
}

impl Disk for Probe {
    type File = std::fs::File;

    fn modified(&mut self, path: &Path) -> std::io::Result<u64> {
        self.modified.fetch_add(1, Ordering::AcqRel);
        StdDisk.modified(path)
    }

    fn create(&mut self, path: &Path) -> std::io::Result<Self::File> {
        StdDisk.create(path)
    }

    fn create_new(&mut self, path: &Path) -> std::io::Result<Self::File> {
        StdDisk.create_new(path)
    }

    fn open(&mut self, path: &Path) -> std::io::Result<Self::File> {
        if self.immutable.load(Ordering::Acquire)
            && path.extension().is_some_and(|extension| extension == "seg")
        {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        StdDisk.open(path)
    }

    fn open_read(&mut self, path: &Path) -> std::io::Result<Self::File> {
        if self.unreadable.load(Ordering::Acquire)
            && path.extension().is_some_and(|extension| extension == "seg")
        {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        StdDisk.open_read(path)
    }

    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        StdDisk.write_at(file, offset, bytes)
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        StdDisk.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> std::io::Result<u64> {
        StdDisk.len(file)
    }

    fn set_len(&mut self, file: &Self::File, len: u64) -> std::io::Result<()> {
        StdDisk.set_len(file, len)
    }

    fn sync(&mut self, file: &Self::File) -> std::io::Result<()> {
        StdDisk.sync(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> std::io::Result<()> {
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        StdDisk.rename(from, to)
    }

    fn lock(&mut self, file: &Self::File) -> std::io::Result<()> {
        StdDisk.lock(file)
    }
}

/// A purge policy of `retain_for_ns` with one copy required, and the
/// sealing config that carries it with a copy location.
fn purge_config(retain_for_ns: u64) -> AgentConfig {
    use crate::integrity::retention::{PurgeMode, RetentionPolicy};
    sealing()
        .with_copy_location(Some([5u8; 32]))
        .with_retention_policy(Some(RetentionPolicy {
            policy: 1,
            version: 1,
            retain_for_ns,
            min_copies: std::num::NonZeroU32::MIN,
            storage_tier: 0,
            purge: PurgeMode::Manual,
        }))
}

/// Records a verified copy of `[0, end)` of `id` at another location.
fn record_elsewhere(dir: &Path, id: u64, end: u64) {
    use crate::integrity::copies::{CopyCatalog, CopyRecord, CopyState, Enforcement};
    let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
    let records = journal.records().unwrap();
    let mut copies = CopyCatalog::open(StdDisk, dir, &mut journal).unwrap();
    copies
        .record(
            CopyRecord {
                sequence: 0,
                recording: id,
                start: 0,
                end,
                location: [6u8; 32],
                digest: crate::integrity::retention::seals_digest(&records, id, 0, end),
                retain_until_ns: 0,
                state: CopyState::Verified,
                enforcement: Enforcement::Unsupported,
                profile: crate::integrity::copies::ArrivalProfile::Local,
            },
            &mut journal,
        )
        .unwrap();
}

/// The segment data files in `dir`, each with its length.
fn segment_lengths(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut files: Vec<(PathBuf, u64)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "seg"))
        .map(|path| {
            let length = std::fs::metadata(&path).unwrap().len();
            (path, length)
        })
        .collect();
    files.sort();
    files
}

/// karyos#1121 review: segments a local copy made immutable cannot be
/// opened for writing, so a purge validates against a read-only view of
/// the stopped store and still reaches the engine, which purges.
#[test]
fn a_purge_opens_immutable_segments_read_only() {
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-immutable");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    agent.shutdown().unwrap();
    record_elsewhere(&dir, id, end);
    let probe = Probe::default();
    let agent = ArchiveHandle::spawn(probe.clone(), &dir, purge_config(0)).unwrap();
    probe.immutable.store(true, Ordering::Release);
    assert_eq!(
        answered(agent.post_purge(id, end, 1, 9)),
        RetentionAnswer::Done
    );
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// karyos#1121 review: a purge refused under a legal hold changes no
/// file, even of a recording whose tail recovery would cut: the refusal
/// path never runs a destructive recovery.
#[test]
fn a_refused_purge_never_cuts_a_damaged_tail() {
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-damaged-hold");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    // Bytes past the last indexed write: recovery would cut them.
    let (last, _) = segment_lengths(&dir).pop().unwrap();
    let length = std::fs::metadata(&last).unwrap().len();
    // Where the sealed close set the attribute, the damage needs its
    // release first (karyos#1407).
    #[cfg(target_os = "linux")]
    crate::integrity::copies::ImmutabilityBackend::release(
        &mut crate::integrity::copies::ImmutableAttribute,
        &last,
    )
    .unwrap();
    std::fs::File::options()
        .write(true)
        .open(&last)
        .unwrap()
        .set_len(length + 64)
        .unwrap();
    let before = segment_lengths(&dir);
    assert_eq!(answered(agent.post_hold(id)), RetentionAnswer::Done);
    assert_eq!(
        answered(agent.post_purge(id, end, 1, 9)),
        RetentionAnswer::Refused("legal_hold".to_owned())
    );
    assert_eq!(segment_lengths(&dir), before);
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// karyos#1121 review: a cutoff past the recording's written end is
/// refused `not_a_write_start` before any segment file is listed, however
/// far past it lies.
#[test]
fn a_cutoff_past_the_written_end_lists_no_file() {
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-past-end");
    let probe = Probe::default();
    let agent = ArchiveHandle::spawn(probe.clone(), &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    // A thousand segments of the test geometry past the end.
    let past = end + 1000 * 8192;
    for (request, before) in [(1, end + 1), (2, past), (3, u64::MAX)] {
        let read = probe.modified.load(Ordering::Acquire);
        assert_eq!(
            answered(agent.post_purge(id, before, request, 9)),
            RetentionAnswer::Refused("not_a_write_start".to_owned())
        );
        assert_eq!(probe.modified.load(Ordering::Acquire), read, "{before}");
    }
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// Journals a purge intent of `id` before `before`, as a purge does right
/// before its deletion, from start 0.
fn journal_intent(dir: &Path, request: u64, id: u64, before: u64) {
    use crate::integrity::retention::{
        OPERATION_LENGTH, OPERATIONS_FILE, Operation, OperationsJournal, PurgeSource,
    };
    let mut operations =
        Ledger::<StdDisk, OPERATION_LENGTH>::open(StdDisk, dir, OPERATIONS_FILE).unwrap();
    OperationsJournal::append(
        &mut operations,
        &Operation::PurgeIntent {
            id: request,
            recording: id,
            before,
            operator: 9,
            closed_ns: 1,
            source: PurgeSource::Operator,
            from: 0,
        },
    )
    .unwrap();
}

/// karyos#1121 review: a crash after a purge advanced the store's floor
/// but before its integrity purge record leaves the intent outstanding.
/// The next start reconciles it before serving any request: the purge
/// record is written and the intent completes, so its id is free again.
#[test]
fn a_start_records_a_purge_a_crash_left_unrecorded() {
    use crate::integrity::SealKind;
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-crash-recorded");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    agent.shutdown().unwrap();
    // A verified copy elsewhere: recovery rechecks the copies even when
    // the floor already reached the cutoff (ADR-0113 point 8).
    record_elsewhere(&dir, id, end);
    journal_intent(&dir, 1, id, end);
    // The fixture opens every segment for writing, through recovery,
    // so it releases them all; once done, the attribute goes back on
    // the segments the purge kept, as the purge the crash cut short
    // leaves them.
    release_dir(&dir);
    let recording = Catalog::open(StdDisk, &dir)
        .unwrap()
        .catalog
        .get(id)
        .cloned()
        .unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, recording.geometry, recording.policy)
        .unwrap()
        .store;
    assert_eq!(store.purge_before(end).unwrap(), end);
    drop(store);
    enforce_kept(&dir, id);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let answer = answered(agent.post_purge(id, end, 1, 9));
    assert_ne!(answer, RetentionAnswer::Refused("duplicate_id".to_owned()));
    agent.shutdown().unwrap();
    let records = IntegrityJournal::open(StdDisk, &dir)
        .unwrap()
        .journal
        .records()
        .unwrap();
    assert!(records.iter().any(|record| record.kind == SealKind::Purge
        && record.subject == id
        && record.start == 0
        && record.end == end));
    remove_released(&dir);
}

/// A stopped recording of six sealed 4 KiB writes in segments of 8 KiB,
/// its written end, 24576, a segment boundary, with a verified copy
/// elsewhere (karyos#1398).
fn stopped_on_a_boundary(name: &str) -> (PathBuf, u64) {
    let (dir, id) = crashed_sealed(name, 6, false);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(id, 24576, 0, StopReason::Recovered, false)
        .unwrap();
    drop(catalog);
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    agent.shutdown().unwrap();
    record_elsewhere(&dir, id, 24576);
    (dir, id)
}

/// The purge records of `id` in the integrity journal of `dir`.
fn purge_records(dir: &Path, id: u64) -> Vec<(u64, u64)> {
    IntegrityJournal::open(StdDisk, dir)
        .unwrap()
        .journal
        .records()
        .unwrap()
        .iter()
        .filter(|record| record.kind == crate::integrity::SealKind::Purge && record.subject == id)
        .map(|record| (record.start, record.end))
        .collect()
}

/// The bases of `id`'s segments in `dir`.
fn segment_bases(dir: &Path, id: u64) -> Vec<u64> {
    let prefix = format!("{id:016x}-");
    let mut bases: Vec<u64> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().ok()?;
            let hex = name.strip_prefix(&prefix)?.strip_suffix(".seg")?;
            u64::from_str_radix(hex, 16).ok()
        })
        .collect();
    bases.sort_unstable();
    bases
}

/// karyos#1398: a stopped recording purged through the control path to
/// its written end on a segment boundary is purged whole: answered done
/// (refused `not_a_write_start` at main), its purge record covers it, the
/// only segment left is the end's, empty. The next start reconciles
/// nothing and reports no sealed range missing.
#[test]
fn a_purge_to_a_stopped_recordings_end_on_a_boundary_is_done() {
    use crate::server::RetentionAnswer;

    let (dir, id) = stopped_on_a_boundary("purge-to-end");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, 24576, 1, 9)),
        RetentionAnswer::Done
    );
    agent.shutdown().unwrap();
    assert_eq!(purge_records(&dir, id), [(0, 24576)]);
    assert_eq!(segment_bases(&dir, id), [24576]);
    assert_eq!(
        std::fs::metadata(dir.join(format!("{id:016x}-{:016x}.seg", 24576)))
            .unwrap()
            .len(),
        0
    );

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.sealed_ranges_missing_at_start(), []);
    agent.shutdown().unwrap();
    assert_eq!(purge_records(&dir, id), [(0, 24576)]);
    remove_released(&dir);
}

/// karyos#1398: a crash after the store's purge to the written end on a
/// segment boundary and before its purge record leaves the intent
/// outstanding; the next start reconciles it from the store as it
/// recovered (the end's segment created, the floor there): the purge
/// record is written and nothing is reported missing.
#[test]
fn a_start_records_a_purge_to_the_end_a_crash_left_unrecorded() {
    let (dir, id) = stopped_on_a_boundary("purge-to-end-crash");
    journal_intent(&dir, 1, id, 24576);
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment)
        .unwrap()
        .store;
    assert_eq!(store.purge_before(24576).unwrap(), 24576);
    drop(store);
    assert!(purge_records(&dir, id).is_empty());

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.sealed_ranges_missing_at_start(), []);
    agent.shutdown().unwrap();
    assert_eq!(purge_records(&dir, id), [(0, 24576)]);
    assert_eq!(segment_bases(&dir, id), [24576]);
    remove_released(&dir);
}

/// karyos#1121 review: an intent a crash left before its deletion is
/// rechecked at the next start against the holds now in force: under a
/// hold it is cancelled and nothing is deleted, so a retry of its id is
/// answered `legal_hold`, never `duplicate_id`.
#[test]
fn a_start_cancels_an_unfinished_purge_under_a_hold() {
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-crash-held");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    assert_eq!(answered(agent.post_hold(id)), RetentionAnswer::Done);
    agent.shutdown().unwrap();
    journal_intent(&dir, 7, id, end);
    let before = segment_lengths(&dir);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, end, 7, 9)),
        RetentionAnswer::Refused("legal_hold".to_owned())
    );
    assert_eq!(segment_lengths(&dir), before);
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// karyos#1121 review: a held recording whose segment files cannot be
/// opened is answered `legal_hold`, never the store's error: holds are
/// checked before the store is opened.
#[test]
fn a_held_purge_is_refused_before_the_store_opens() {
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-held-unreadable");
    let probe = Probe::default();
    let agent = ArchiveHandle::spawn(probe.clone(), &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    assert_eq!(answered(agent.post_hold(id)), RetentionAnswer::Done);
    probe.unreadable.store(true, Ordering::Release);
    assert_eq!(
        answered(agent.post_purge(id, end, 1, 9)),
        RetentionAnswer::Refused("legal_hold".to_owned())
    );
    probe.unreadable.store(false, Ordering::Release);
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// karyos#1121 review: a purge a crash left before its deletion is
/// rechecked at the next start against the segments' modification times
/// as they are now, not the close time its intent saved (ADR-0093,
/// decision 3): segments written within the retention keep it unexpired,
/// so the intent is cancelled and nothing is deleted.
#[test]
fn a_resumed_purge_rechecks_the_segment_times() {
    use crate::server::RetentionAnswer;

    let dir = temp_dir("purge-crash-mtime");
    let hour = 3_600_000_000_000;
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(hour)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    agent.shutdown().unwrap();
    record_elsewhere(&dir, id, end);
    // The intent saved a close time long past.
    journal_intent(&dir, 3, id, end);
    let before = segment_lengths(&dir);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(hour)).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, end, 3, 9)),
        RetentionAnswer::Refused("not_expired".to_owned())
    );
    assert_eq!(segment_lengths(&dir), before);
    assert!(
        !dir.join(format!("{id:016x}.floor")).exists(),
        "the floor never moved"
    );
    agent.shutdown().unwrap();
    remove_released(&dir);
}

/// karyos#1122: an intent a crash left before its deletion, still
/// authorised, expired and copied elsewhere at the next start, is
/// completed by that start alone, before any request: the floor moves past
/// the cutoff, the integrity journal gets its purge record of `[0, end)`
/// and the operations journal its `PurgeDone`. The recording is made
/// without a local copy, so no segment is immutable on any host.
#[test]
fn a_start_completes_an_unfinished_purge_that_passes_its_recheck() {
    use crate::integrity::SealKind;
    use crate::integrity::retention::{OPERATION_LENGTH, OPERATIONS_FILE, Operation};

    let dir = temp_dir("purge-crash-unfinished");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    agent.shutdown().unwrap();
    record_elsewhere(&dir, id, end);
    journal_intent(&dir, 4, id, end);
    assert!(!dir.join(format!("{id:016x}.floor")).exists());

    ArchiveHandle::spawn(StdDisk, &dir, purge_config(0))
        .unwrap()
        .shutdown()
        .unwrap();
    assert!(
        dir.join(format!("{id:016x}.floor")).exists(),
        "the floor moved"
    );
    let records = IntegrityJournal::open(StdDisk, &dir)
        .unwrap()
        .journal
        .records()
        .unwrap();
    let purges: Vec<(u64, u64)> = records
        .iter()
        .filter(|record| record.kind == SealKind::Purge && record.subject == id)
        .map(|record| (record.start, record.end))
        .collect();
    assert_eq!(purges, [(0, end)]);
    let operations =
        Ledger::<StdDisk, OPERATION_LENGTH>::open(StdDisk, &dir, OPERATIONS_FILE).unwrap();
    assert!(
        operations
            .entries()
            .iter()
            .any(|entry| Operation::decode(entry) == Some(Operation::PurgeDone { id: 4 })),
        "the intent is done"
    );
    drop(operations);
    remove_released(&dir);
}

/// karyos#1121 review: a crash inside a purge's removal, after its floor
/// moved, leaves segments below the floor. The next start removes them
/// before it records the purge done.
#[test]
fn a_start_removes_the_segments_a_crash_left_below_the_floor() {
    let dir = temp_dir("purge-crash-left");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    // Four writes of 2880 bytes: two segments of the test geometry.
    let chunks: Vec<Vec<u8>> = (1..=4).map(|fill| frames(30, fill)).collect();
    let id = agent
        .start(start(Chunks {
            chunks: chunks.into(),
            seal: true,
            ..Chunks::default()
        }))
        .unwrap();
    assert!(matches!(
        agent.event(Duration::from_secs(5)).unwrap(),
        Event::Ended { .. }
    ));
    agent.shutdown().unwrap();
    let cutoff = 3 * 2880;
    let first = segment_lengths(&dir).first().unwrap().0.clone();
    let index = first.with_extension("idx");
    let (data_bytes, index_bytes) = (
        std::fs::read(&first).unwrap(),
        std::fs::read(&index).unwrap(),
    );
    // A verified copy elsewhere: recovery rechecks the copies even when
    // the floor already reached the cutoff (ADR-0113 point 8).
    record_elsewhere(&dir, id, cutoff);
    journal_intent(&dir, 1, id, cutoff);
    // The fixture opens every segment for writing, through recovery,
    // so it releases them all; once done, the attribute goes back on
    // the segments the purge kept, as the purge the crash cut short
    // leaves them.
    release_dir(&dir);
    let recording = Catalog::open(StdDisk, &dir)
        .unwrap()
        .catalog
        .get(id)
        .cloned()
        .unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, recording.geometry, recording.policy)
        .unwrap()
        .store;
    assert_eq!(store.purge_before(cutoff).unwrap(), cutoff);
    drop(store);
    enforce_kept(&dir, id);
    // The crash cut the removal short: the first segment is still there.
    assert!(!first.exists());
    std::fs::write(&first, data_bytes).unwrap();
    std::fs::write(&index, index_bytes).unwrap();

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    agent.shutdown().unwrap();
    assert!(!first.exists(), "the data file left below the floor");
    assert!(!index.exists(), "the index file left below the floor");
    remove_released(&dir);
}

/// karyos#1123: the configured retention policy is chained at start when
/// its terms changed. The first start records version 1; a restart with
/// the same options records nothing; a changed option records version 2,
/// whatever version the configuration names.
#[test]
fn a_start_chains_the_configured_policy_when_it_changes() {
    use crate::integrity::SealKind;
    use crate::integrity::retention::PolicyBook;

    let dir = temp_dir("policy-chain");
    let versions = |dir: &Path| -> Vec<u64> {
        let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
        let records = journal.records().unwrap();
        let book = PolicyBook::open(StdDisk, dir, &mut journal).unwrap();
        assert!(book.current(1).is_some());
        records
            .iter()
            .filter(|record| record.kind == SealKind::Policy && record.subject == 1)
            .map(|record| record.start)
            .collect()
    };
    for _ in 0..2 {
        ArchiveHandle::spawn(StdDisk, &dir, purge_config(0))
            .unwrap()
            .shutdown()
            .unwrap();
        assert_eq!(versions(&dir), [1]);
    }
    ArchiveHandle::spawn(StdDisk, &dir, purge_config(60))
        .unwrap()
        .shutdown()
        .unwrap();
    assert_eq!(versions(&dir), [1, 2]);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let book = PolicyBook::open(StdDisk, &dir, &mut journal).unwrap();
    assert_eq!(book.current(1).unwrap().retain_for_ns, 60);
    drop(book);
    drop(journal);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1123 review: a crash between a purge's floor advance and its
/// seal, then a restart with changed terms. The start reconciles the purge
/// first, under the version in force when it was asked, and chains the
/// new version only after: the purge record precedes version 2 in the
/// chain, so version 1 governs the deletion.
#[test]
fn a_recovered_purge_is_chained_before_a_new_policy_version() {
    use crate::integrity::SealKind;

    let dir = temp_dir("policy-after-recovery");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    agent.shutdown().unwrap();
    // A verified copy elsewhere: recovery rechecks the copies even when
    // the floor already reached the cutoff (ADR-0113 point 8).
    record_elsewhere(&dir, id, end);
    journal_intent(&dir, 1, id, end);
    // The fixture opens every segment for writing, through recovery,
    // so it releases them all; once done, the attribute goes back on
    // the segments the purge kept, as the purge the crash cut short
    // leaves them.
    release_dir(&dir);
    let recording = Catalog::open(StdDisk, &dir)
        .unwrap()
        .catalog
        .get(id)
        .cloned()
        .unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, recording.geometry, recording.policy)
        .unwrap()
        .store;
    assert_eq!(store.purge_before(end).unwrap(), end);
    drop(store);
    enforce_kept(&dir, id);

    ArchiveHandle::spawn(StdDisk, &dir, purge_config(60))
        .unwrap()
        .shutdown()
        .unwrap();
    let records = IntegrityJournal::open(StdDisk, &dir)
        .unwrap()
        .journal
        .records()
        .unwrap();
    let position = |found: &dyn Fn(&crate::integrity::SealRecord) -> bool| {
        records.iter().position(found).unwrap()
    };
    let purge = position(&|record| record.kind == SealKind::Purge && record.subject == id);
    let first = position(&|record| record.kind == SealKind::Policy && record.start == 1);
    let second = position(&|record| record.kind == SealKind::Policy && record.start == 2);
    assert!(first < purge && purge < second, "{first} {purge} {second}");
    remove_released(&dir);
}

/// karyos#1143: on a host whose process holds `CAP_LINUX_IMMUTABLE`, a
/// running Archive's sealed segments take the immutable attribute: they
/// cannot be opened for writing or removed, the store still opens them
/// for reading, and a purge releases each before it deletes it. Ignored
/// by default: run it with `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE
/// scripts/linux-test.sh -p karyos-archive --lib -- --ignored
/// immutable_segments`. It fails, rather than skips, without the
/// capability, and also where the temporary directory's filesystem does
/// not support the immutable flag (`FS_IOC_SETFLAGS`, as ext4, xfs and
/// btrfs do; tmpfs does not): the runner must provide both.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs CAP_LINUX_IMMUTABLE: scripts/linux-test.sh with KARYOS_LINUX_CAPS=LINUX_IMMUTABLE"]
fn immutable_segments_are_released_only_by_a_purge() {
    use crate::integrity::copies::{CopyCatalog, CopyRecord, CopyState, Enforcement};
    use crate::server::RetentionAnswer;

    // Releases whatever is still immutable and removes the directory,
    // whether the test passes or fails, so a persistent runner keeps no
    // immutable files.
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(entries) = std::fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let _ = crate::integrity::copies::ImmutableAttribute.release(&entry.path());
                }
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let dir = temp_dir("purge-immutable");
    let _cleanup = Cleanup(dir.clone());
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    // Four writes of 2880 bytes: two segments of the test geometry.
    let chunks: Vec<Vec<u8>> = (1..=4).map(|fill| frames(30, fill)).collect();
    let all = chunks.concat();
    let id = agent
        .start(start(Chunks {
            chunks: chunks.into(),
            seal: true,
            ..Chunks::default()
        }))
        .unwrap();
    assert!(matches!(
        agent.event(Duration::from_secs(5)).unwrap(),
        Event::Ended { .. }
    ));
    let end = u64::try_from(all.len()).unwrap();
    agent.shutdown().unwrap();
    let segments = segment_lengths(&dir);
    assert!(segments.len() >= 2, "{segments:?}");

    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let records = journal.records().unwrap();
    // The cutoff: the recording's end, its one closing seal's end. The
    // store keeps its last segment, which holds the end; the purge removes
    // every segment wholly below it.
    let cutoff = end;
    let mut copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
    assert!(
        copies
            .current()
            .unwrap()
            .iter()
            .any(|copy| copy.recording == id && copy.enforcement == Enforcement::ImmutableAttribute),
        "the local copy is not immutable: the process needs CAP_LINUX_IMMUTABLE and {} on a filesystem with the immutable flag (ext4, xfs, btrfs; not tmpfs)",
        dir.display()
    );
    for (path, _) in &segments {
        let written = std::fs::OpenOptions::new().write(true).open(path);
        assert!(written.is_err(), "{} opened for writing", path.display());
        assert!(
            std::fs::remove_file(path).is_err(),
            "{} removed",
            path.display()
        );
    }
    let recording = Catalog::open(StdDisk, &dir)
        .unwrap()
        .catalog
        .get(id)
        .cloned()
        .unwrap();
    let mut store = SegmentStore::open_verified(
        crate::disk::ReadOnly(StdDisk),
        &dir,
        id,
        recording.geometry,
        SyncPolicy::None,
    )
    .unwrap();
    let mut read = vec![0u8; all.len()];
    store.read(0, &mut read).unwrap();
    assert_eq!(read, all);
    drop(store);
    copies
        .record(
            CopyRecord {
                sequence: 0,
                recording: id,
                start: 0,
                end,
                location: [6u8; 32],
                digest: crate::integrity::retention::seals_digest(&records, id, 0, end),
                retain_until_ns: 0,
                state: CopyState::Verified,
                enforcement: Enforcement::Unsupported,
                profile: crate::integrity::copies::ArrivalProfile::Local,
            },
            &mut journal,
        )
        .unwrap();
    drop(copies);
    drop(journal);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, cutoff, 1, 9)),
        RetentionAnswer::Done
    );
    agent.shutdown().unwrap();
    let (first, _) = &segments[0];
    assert!(!first.exists(), "{} left after the purge", first.display());
    // The segment holding the cutoff stays, still immutable.
    let (last, _) = &segments[segments.len() - 1];
    assert!(last.exists());
    assert!(std::fs::OpenOptions::new().write(true).open(last).is_err());
}

/// A clean shutdown waits, within `shutdown_signing_wait`, for the last
/// heads of the integrity journal and of the entries' journal to be
/// signed: the final range's records, the stop's catalog record among
/// them, are covered when the agent has stopped.
#[test]
fn a_clean_shutdown_signs_the_last_heads() {
    use crate::integrity::journal::{IntegrityJournal, read_records};
    use crate::integrity::ledger::{Ledger, read_entries};
    use crate::integrity::signing::{BacklogPolicy, SigningConfig};
    use crate::integrity::test_key::TestKey;
    use crate::integrity::time::{Source, SyncState};
    use crate::integrity::time_evidence::{Entry, entries_dir};
    use crate::integrity::trust::{
        Algorithm, Custody, HEADS_FILE, KEYS_FILE, KeyRegistry, REGISTRY_ENTRY_LENGTH,
        RegistryAction, RegistryEntry, SIGNED_HEAD_LENGTH, SignedHead, TrustRoot, key_id,
    };

    let dir = temp_dir("shutdown-signs");
    let entries = entries_dir(&dir);
    std::fs::create_dir_all(&entries).unwrap();
    let archive = [7u8; 32];
    let authority = TestKey::from_seed([1; 32]);
    let archival = TestKey::from_seed([9; 32]);
    let trust = TrustRoot {
        archive_id: archive,
        authorities: vec![authority.public()],
    };
    for journal_dir in [&dir, &entries] {
        let mut journal = IntegrityJournal::open(StdDisk, journal_dir)
            .unwrap()
            .journal;
        let mut keys =
            Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, journal_dir, KEYS_FILE).unwrap();
        let mut entry = RegistryEntry {
            action: RegistryAction::Register,
            algorithm: Algorithm::Ed25519,
            custody: Custody::Declared,
            sequence: 0,
            key_id: key_id(&archival.public()),
            public: archival.public(),
            effective: 0,
            evidence: [0; 32],
            endorsement: [0; 64],
        };
        entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&archive));
        KeyRegistry::new(trust.clone())
            .append(&entry, &mut journal, &mut keys)
            .unwrap();
    }
    let signing = ArchiveSigning {
        trust,
        journal_id: 1,
        time_evidence_journal_id: Some(2),
        config: SigningConfig::new(Some(60_000_000_000), BacklogPolicy::Coalesce).unwrap(),
        signer: Box::new(archival),
    };
    let config = sealing().with_shutdown_signing_wait(Duration::from_secs(20));
    let agent = ArchiveHandle::spawn_signing(StdDisk, &dir, config, signing).unwrap();
    let (id, all) = sealed_recording(&agent);
    let entry = Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [1, 0, 2, 3, 4],
        recording: id,
        start: 0,
        end: u64::try_from(all.len()).unwrap(),
        min_time: 1000,
        max_time: 2000,
        granularity: 1,
        bound_min_ns: 150,
        bound_max_ns: 160,
        calibration: [0xAA; 32],
        utc_reference: [0xBB; 32],
        tick_fs: 1_000_000,
    };
    agent.record_time_evidence(entry).unwrap();
    // At once: nothing waited for the signer before the shutdown.
    agent.shutdown().unwrap();
    for journal_dir in [&dir, &entries] {
        let (records, _) = read_records(&mut StdDisk, journal_dir).unwrap();
        let heads: Vec<[u8; SIGNED_HEAD_LENGTH]> =
            read_entries(&mut StdDisk, journal_dir, HEADS_FILE).unwrap();
        let head = SignedHead::decode(heads.last().unwrap()).unwrap();
        assert_eq!(
            head.head.counter,
            records.last().unwrap().counter,
            "{}",
            journal_dir.display()
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1384: two recordings a crash left open whose stores do not
/// recover, around one that does. The first has lost the index of its
/// first segment, the third has a floor record that is not whole. The
/// start settles the second, `Recovered` at its end, names the first and
/// the third, and leaves them open; the next start does the same. Once
/// each is repaired (the index put back, the stray floor record taken
/// away), the next start settles both `Recovered` at their ends, names
/// none and reports nothing missing.
#[test]
fn two_open_recordings_that_do_not_recover_around_one_that_does() {
    let dir = temp_dir("unrecovered-around");
    let first = crashed_in(&dir, 4, false);
    let healthy = crashed_in(&dir, 2, false);
    let third = crashed_in(&dir, 3, false);
    let aside = dir.with_extension("aside");
    std::fs::create_dir_all(&aside).unwrap();
    let index = format!("{first:016x}-{:016x}.idx", 0);
    std::fs::rename(dir.join(&index), aside.join(&index)).unwrap();
    let floor = dir.join(format!("{third:016x}.floor"));
    std::fs::write(&floor, [1u8, 2, 3]).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let error = |id| {
        SegmentStore::recover(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment)
            .unwrap_err()
            .to_string()
    };
    let expected = [
        Unrecovered::new(first, UnrecoveredCause::Settle, error(first)),
        Unrecovered::new(third, UnrecoveredCause::Settle, error(third)),
    ];
    let stop = |agent: &ArchiveHandle, id| {
        agent
            .recordings()
            .unwrap()
            .into_iter()
            .find(|recording| recording.id == id)
            .unwrap()
            .stop
            .map(|stop| (stop.reason, stop.position))
    };
    for run in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.recordings_unrecovered_at_start(), expected, "{run}");
        assert_eq!(
            stop(&agent, healthy),
            Some((StopReason::Recovered, 8192)),
            "{run}"
        );
        assert_eq!(stop(&agent, first), None, "{run}");
        assert_eq!(stop(&agent, third), None, "{run}");
        agent.shutdown().unwrap();
    }
    std::fs::rename(aside.join(&index), dir.join(&index)).unwrap();
    std::fs::remove_file(&floor).unwrap();
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.recordings_unrecovered_at_start(), []);
    assert_eq!(stop(&agent, first), Some((StopReason::Recovered, 16384)));
    assert_eq!(stop(&agent, healthy), Some((StopReason::Recovered, 8192)));
    assert_eq!(stop(&agent, third), Some((StopReason::Recovered, 12288)));
    assert_eq!(agent.sealed_ranges_missing_at_start(), []);
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&aside).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1384: a recording a crash left open with an index the process
/// may not read (`EACCES`) is left open and named, with the operating
/// system's error; with the permission given back, the next start settles
/// it `Recovered` at its end. A process that permissions do not bind
/// (root in a container) cannot be denied this way, and the test ends
/// there.
#[test]
fn an_unreadable_index_leaves_its_recording_open_until_it_is_readable() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, id) = crashed_sealed("unrecovered-unreadable", 4, false);
    let index = dir.join(format!("{id:016x}-{:016x}.idx", 8192));
    std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&index).is_ok() {
        std::fs::remove_dir_all(&dir).unwrap();
        return;
    }
    let error = left_open(&dir, id, "unreadable");
    assert!(error.contains("Permission denied"), "{error}");
    std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o644)).unwrap();
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.recordings_unrecovered_at_start(), []);
    let stop = agent.recordings().unwrap()[0].stop.unwrap();
    assert_eq!((stop.reason, stop.position), (StopReason::Recovered, 16384));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1384, the operator's other way out: a recording left open
/// because its store does not recover, its files moved aside whole (out
/// of the archive directory). The next start finds no segment of it and
/// stops it `Empty` at its start, names nothing, and from then on reports
/// what it sealed as missing (karyos#1376), which is then true. The
/// files moved aside are left where they were put.
#[test]
fn an_open_recording_moved_aside_stops_empty_and_its_seals_are_reported_missing() {
    use crate::integrity::damage::MissingSealed;
    let (dir, id) = crashed_sealed("unrecovered-aside", 4, false);
    std::fs::remove_file(dir.join(format!("{id:016x}-{:016x}.idx", 8192))).unwrap();
    let _ = left_open(&dir, id, "aside");
    let aside = dir.with_extension("aside");
    std::fs::create_dir_all(&aside).unwrap();
    let moved = recording_files(&dir, id);
    for (name, _) in &moved {
        std::fs::rename(dir.join(name), aside.join(name)).unwrap();
    }
    for run in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.recordings_unrecovered_at_start(), [], "{run}");
        let stop = agent.recordings().unwrap()[0].stop.unwrap();
        assert_eq!(
            (stop.reason, stop.position),
            (StopReason::Empty, 0),
            "{run}"
        );
        assert_eq!(
            agent.sealed_ranges_missing_at_start(),
            [MissingSealed {
                recording: id,
                start: 0,
                end: 16384,
                counter: 0,
            }],
            "{run}"
        );
        agent.shutdown().unwrap();
    }
    for (name, bytes) in &moved {
        assert_eq!(&std::fs::read(aside.join(name)).unwrap(), bytes, "{name}");
    }
    std::fs::remove_dir_all(&aside).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1384: the stream of a recording left open because its store
/// does not recover is free: a new recording of the same stream starts,
/// records and ends beside it, and the one left open stays open.
#[test]
fn a_new_recording_of_the_stream_of_one_left_open_records() {
    let (dir, id) = crashed_sealed("unrecovered-stream", 4, false);
    std::fs::remove_file(dir.join(format!("{id:016x}-{:016x}.idx", 0))).unwrap();
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.recordings_unrecovered_at_start().len(), 1);
    let (new, all) = sealed_recording(&agent);
    assert_ne!(new, id);
    let listed = agent.recordings().unwrap();
    let old = listed.iter().find(|recording| recording.id == id).unwrap();
    let recorded = listed.iter().find(|recording| recording.id == new).unwrap();
    assert_eq!(old.stream_id, recorded.stream_id);
    assert!(old.stop.is_none());
    assert_eq!(
        recorded.stop.map(|stop| stop.position),
        Some(u64::try_from(all.len()).unwrap())
    );
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A stopped recording of two segments, sealed, and a verified copy of
/// it elsewhere, in a new directory with a purge policy (karyos#1389):
/// the directory, the recording, its end.
/// Its first write fills the first segment exactly and is sealed before
/// the second is read, so a seal ends where the segment does, as an
/// offload of it needs.
fn two_segments_copied(name: &str) -> (PathBuf, u64, u64) {
    let (dir, id, end) = two_segments_recorded(name);
    record_elsewhere(&dir, id, end);
    (dir, id, end)
}

/// [`two_segments_copied`] without the copy elsewhere, whatever the
/// enforcement of its local copy.
fn two_segments_recorded(name: &str) -> (PathBuf, u64, u64) {
    let dir = temp_dir(name);
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    // 84 frames of 96 and one of 128: 8192 bytes.
    let mut first = frames(84, 1);
    let mut last = vec![1u8; 128];
    last[..4].copy_from_slice(&128i32.to_le_bytes());
    first.extend_from_slice(&last);
    assert_eq!(first.len(), 8192);
    let chunks: Vec<Vec<u8>> = vec![first, frames(43, 2)];
    let end = u64::try_from(chunks.iter().map(Vec::len).sum::<usize>()).unwrap();
    let gate = Arc::new(AtomicBool::new(false));
    let waiting = Arc::new(AtomicBool::new(false));
    let id = agent
        .start(StartRecording {
            source: Box::new(Gated {
                position: 0,
                chunks: chunks.into(),
                gate: Arc::clone(&gate),
                waiting: Arc::clone(&waiting),
            }),
            // Durable, so sealed, without the next write's roll.
            policy: SyncPolicy::Every {
                interval_ns: 1_000_000,
            },
            ..start(Chunks::default())
        })
        .unwrap();
    wait(&waiting);
    // Read without the journal's lock, which the agent holds.
    let sealed_first = || {
        crate::integrity::journal::read_records(&mut StdDisk, &dir)
            .unwrap()
            .0
            .iter()
            .any(|record| record.kind.is_range() && record.subject == id && record.end == 8192)
    };
    for _ in 0..5000 {
        if sealed_first() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(sealed_first(), "no seal ends at 8192");
    // The second write, read once the gate opens; the source then waits
    // again, with nothing left.
    waiting.store(false, Ordering::Release);
    gate.store(true, Ordering::Release);
    wait(&waiting);
    let _ = agent.stop(id).unwrap();
    agent.shutdown().unwrap();
    let recorded = crate::catalog::list(StdDisk, &dir).unwrap().recordings;
    assert_eq!(recorded[0].stop.map(|stop| stop.position), Some(end));
    assert!(dir.join(format!("{id:016x}-{:016x}.seg", 8192)).exists());
    (dir, id, end)
}

/// karyos#1389, the crash state S1 of an offload: its offload record of
/// the first segment is chained, and nothing after it ran (the local copy
/// still counts, the floor is not raised, the files are there). The start
/// cannot reconcile it: one file of the recording's last segment is gone.
/// The start goes on and names it `offload reconcile`, with the store's
/// error. The file is then put back while the agent runs. In that run a
/// purge of the offloaded segment is refused `offloaded`, from the
/// offload record, since the floor does not show it, and a replay, a
/// replication and a verification of the recording fail with the store's
/// "failed earlier" error. Without the refusal the purge goes through and
/// chains a purge record over the offloaded range. The next start
/// reconciles it and names nothing: the floor is raised, so the purge is
/// refused `offloaded` as for any offload, and the replay from the floor
/// is served.
#[test]
fn an_offload_a_start_could_not_reconcile_is_refused_until_one_does() {
    use crate::integrity::SealKind;
    use crate::replication::{MAX_CHUNK, Mode, ReplicateRecording};
    use crate::server::RetentionAnswer;

    let (dir, id, end) = two_segments_copied("offload-pending");
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let _ = journal.record_offload(id, 0, 8192, [3u8; 32]).unwrap();
    drop(journal);
    let index = format!("{id:016x}-{:016x}.idx", 8192);
    let aside = dir.with_extension("aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::rename(dir.join(&index), aside.join(&index)).unwrap();
    // The start's reconcile opens the store as `open_stopped` does
    // (karyos#1407), on the files as the attribute left them.
    let error = AgentError::from(
        SegmentStore::open_stopped(
            StdDisk,
            &dir,
            id,
            Geometry::new(4096, 8192).unwrap(),
            SyncPolicy::PerSegment,
        )
        .err()
        .unwrap(),
    )
    .to_string();
    let failed = SegmentError::Failed.to_string();

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(
        agent.recordings_unrecovered_at_start(),
        [Unrecovered::new(
            id,
            UnrecoveredCause::OffloadReconcile,
            error
        )]
    );
    // The repair, while the agent runs.
    std::fs::rename(aside.join(&index), dir.join(&index)).unwrap();
    assert_eq!(
        answered(agent.post_purge(id, 8192, 1, 9)),
        RetentionAnswer::Refused("offloaded".to_owned())
    );
    let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
    let replay = agent.replay(replay_of(id, end, Sink::new(&seen)));
    assert!(
        matches!(
            replay,
            Err(AgentError::Replay(crate::replay::ReplayError::Segment(
                SegmentError::Failed
            )))
        ),
        "{replay:?}"
    );
    let replicate = answer(agent.post_replicate(
        ReplicateRecording {
            correlation_id: 7,
            recording_id: id,
            from: 0,
            until: u64::MAX,
            mode: Mode::OnDemand,
        },
        MAX_CHUNK,
    ));
    assert!(
        matches!(replicate, Err(AgentError::Segment(SegmentError::Failed))),
        "{:?}",
        replicate.err()
    );
    let verified = answer(agent.post_verify(id));
    assert!(
        matches!(&verified, Ok(Err(RetentionAnswer::Error(why))) if *why == failed),
        "{verified:?}"
    );
    agent.shutdown().unwrap();
    let records = IntegrityJournal::open(StdDisk, &dir)
        .unwrap()
        .journal
        .records()
        .unwrap();
    assert!(
        !records
            .iter()
            .any(|record| record.kind == SealKind::Purge && record.subject == id),
        "a purge record over the offloaded range"
    );

    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.recordings_unrecovered_at_start(), []);
    assert_eq!(
        answered(agent.post_purge(id, 8192, 2, 9)),
        RetentionAnswer::Refused("offloaded".to_owned())
    );
    assert!(!dir.join(format!("{id:016x}-{:016x}.seg", 0)).exists());
    // The sink checks positions from 0: the offloaded bytes stand in.
    let above = Arc::new(std::sync::Mutex::new(Seen::default()));
    above.lock().unwrap().bytes = vec![0; 8192];
    let served = agent.replay(StartReplay {
        from: 8192,
        ..replay_of(id, end, Sink::new(&above))
    });
    assert!(served.is_ok(), "{served:?}");
    agent.shutdown().unwrap();
    remove_released(&aside);
    remove_released(&dir);
}

/// karyos#1389: a purge intent a crash left outstanding, of a recording
/// whose store does not open (one file of its segment gone). The start
/// reconciles what it can, names the recording `purge reconcile` with the
/// store's error, and leaves the intent outstanding: no purge record is
/// chained, at this start or the next. With every file of the recording
/// moved aside the start names it all the same, with no segment found:
/// moving the files aside is no way out. With the files put back, the
/// next start reconciles the intent, names nothing, and the purge record
/// is chained.
#[test]
fn a_purge_intent_whose_store_does_not_open_is_named_and_stays_outstanding() {
    use crate::integrity::SealKind;

    let dir = temp_dir("purge-intent-unopened");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let (id, all) = sealed_recording(&agent);
    let end = u64::try_from(all.len()).unwrap();
    agent.shutdown().unwrap();
    record_elsewhere(&dir, id, end);
    journal_intent(&dir, 1, id, end);
    let index = format!("{id:016x}-{:016x}.idx", 0);
    let aside = dir.with_extension("aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::rename(dir.join(&index), aside.join(&index)).unwrap();
    let error = SegmentStore::open_verified(
        StdDisk,
        &dir,
        id,
        Geometry::new(4096, 8192).unwrap(),
        SyncPolicy::None,
    )
    .unwrap_err()
    .to_string();
    let purged = |dir: &Path| {
        IntegrityJournal::open(StdDisk, dir)
            .unwrap()
            .journal
            .records()
            .unwrap()
            .iter()
            .any(|record| record.kind == SealKind::Purge && record.subject == id)
    };
    for run in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
        assert_eq!(
            agent.recordings_unrecovered_at_start(),
            [Unrecovered::new(
                id,
                UnrecoveredCause::PurgeReconcile,
                error.clone()
            )],
            "{run}"
        );
        agent.shutdown().unwrap();
        assert!(!purged(&dir), "{run}");
    }
    let rest = recording_files(&dir, id);
    for (name, _) in &rest {
        release_file(&dir.join(name));
        std::fs::rename(dir.join(name), aside.join(name)).unwrap();
    }
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(
        agent.recordings_unrecovered_at_start(),
        [Unrecovered::new(
            id,
            UnrecoveredCause::PurgeReconcile,
            SegmentError::NotFound { recording: id }.to_string()
        )]
    );
    agent.shutdown().unwrap();
    assert!(!purged(&dir));
    for (name, _) in &rest {
        std::fs::rename(aside.join(name), dir.join(name)).unwrap();
    }
    std::fs::rename(aside.join(&index), dir.join(&index)).unwrap();
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.recordings_unrecovered_at_start(), []);
    agent.shutdown().unwrap();
    assert!(purged(&dir));
    remove_released(&aside);
    remove_released(&dir);
}

/// karyos#1389: an offloaded recording whose offload record is chained and
/// whose files are then moved aside, whole. Its reconcile finds no segment
/// and fails, so the start names it `offload reconcile` at every start and
/// refuses a purge of it `offloaded`: moving the files aside is no way out
/// for this cause, and a local copy record with no file behind it is not
/// left to count. With the files put back, the next start reconciles it
/// and names nothing.
#[test]
fn an_offloaded_recording_moved_aside_stays_named_until_its_files_are_back() {
    use crate::server::RetentionAnswer;

    let (dir, id, _) = two_segments_copied("offload-aside");
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let _ = journal.record_offload(id, 0, 8192, [3u8; 32]).unwrap();
    drop(journal);
    let aside = dir.with_extension("aside");
    std::fs::create_dir_all(&aside).unwrap();
    let files = recording_files(&dir, id);
    for (name, _) in &files {
        release_file(&dir.join(name));
        std::fs::rename(dir.join(name), aside.join(name)).unwrap();
    }
    for run in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
        assert_eq!(
            agent.recordings_unrecovered_at_start(),
            [Unrecovered::new(
                id,
                UnrecoveredCause::OffloadReconcile,
                SegmentError::NotFound { recording: id }.to_string()
            )],
            "{run}"
        );
        assert_eq!(
            answered(agent.post_purge(id, 8192, 1 + run, 9)),
            RetentionAnswer::Refused("offloaded".to_owned()),
            "{run}"
        );
        agent.shutdown().unwrap();
    }
    for (name, _) in &files {
        std::fs::rename(aside.join(name), dir.join(name)).unwrap();
    }
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.recordings_unrecovered_at_start(), []);
    agent.shutdown().unwrap();
    assert!(!dir.join(format!("{id:016x}-{:016x}.seg", 0)).exists());
    remove_released(&aside);
    remove_released(&dir);
}

/// karyos#1384 review: a recording the settle left open is named with its
/// store's error, and, once its recovery had begun changing its files,
/// with that too: they then hold what a crash at that point leaves.
#[test]
fn an_unsettled_recording_says_whether_its_recovery_had_begun_changing_its_files() {
    let unsettled = |changed| crate::catalog::Unsettled {
        id: 3,
        error: SegmentError::Failed,
        changed,
    };
    assert_eq!(
        Unrecovered::unsettled(unsettled(false)),
        Unrecovered::new(
            3,
            UnrecoveredCause::Settle,
            SegmentError::Failed.to_string()
        )
    );
    let changed = Unrecovered::unsettled(unsettled(true));
    assert_eq!(
        (changed.recording, changed.cause),
        (3, UnrecoveredCause::Settle)
    );
    assert!(
        changed
            .error
            .starts_with(&format!("{} (", SegmentError::Failed)),
        "{}",
        changed.error
    );
    assert!(
        changed.error.contains("had begun changing its files"),
        "{}",
        changed.error
    );
}

/// karyos#1389 review: the immutable attribute a failed offload reconcile
/// released is put back only on the files that had it and are still
/// there; a file it could not be put back on is named in the error.
#[test]
fn a_failed_offload_reconcile_names_each_file_it_could_not_put_back() {
    let dir = temp_dir("put-back");
    std::fs::create_dir_all(&dir).unwrap();
    let (kept, refused, gone) = (dir.join("a.seg"), dir.join("b.seg"), dir.join("c.seg"));
    std::fs::write(&kept, b"a").unwrap();
    std::fs::write(&refused, b"b").unwrap();
    let mut asked = Vec::new();
    let not_back = put_back(&[kept.clone(), refused.clone(), gone], |path| {
        asked.push(path.to_path_buf());
        if path == refused.as_path() {
            Err(std::io::Error::other("refused"))
        } else {
            Ok(())
        }
    });
    // A file no longer there is not asked for.
    assert_eq!(asked, [kept, refused.clone()]);
    assert_eq!(not_back, [(refused.clone(), "refused".to_owned())]);
    assert_eq!(
        with_not_put_back("the store failed".to_owned(), &not_back),
        format!(
            "the store failed; the immutable attribute of {} could not be put back: refused",
            refused.display()
        )
    );
    assert_eq!(with_not_put_back("e".to_owned(), &[]), "e");
    // A file that cannot be looked up, other than one no longer there, is
    // named, not taken as gone: here its parent is a file.
    let unknown = dir.join("a.seg").join("d.seg");
    let mut set = false;
    let not_back = put_back(std::slice::from_ref(&unknown), |_| {
        set = true;
        Ok(())
    });
    assert!(!set);
    assert_eq!(not_back.len(), 1, "{not_back:?}");
    assert_eq!(not_back[0].0, unknown);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1389 review (the automated reviewer's P2): the snapshot of the
/// files below the floor that have the immutable attribute. A file no
/// longer there has none; a file whose attribute cannot be read stops the
/// snapshot with its error, and the reconcile then releases nothing.
#[test]
fn the_immutable_snapshot_stops_on_an_attribute_it_cannot_read() {
    let paths = [
        PathBuf::from("a.seg"),
        PathBuf::from("b.seg"),
        PathBuf::from("c.seg"),
        PathBuf::from("d.seg"),
    ];
    let read = |path: &Path| match path.to_str() {
        Some("a.seg") => Ok(Some(true)),
        Some("b.seg") => Ok(Some(false)),
        Some("c.seg") => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        _ => Ok(None),
    };
    assert_eq!(held_of(&paths, read), Ok(vec![PathBuf::from("a.seg")]));
    let failing = |path: &Path| {
        if path == Path::new("b.seg") {
            Err(std::io::Error::other("flags unreadable"))
        } else {
            Ok(Some(true))
        }
    };
    assert_eq!(
        held_of(&paths, failing),
        Err((PathBuf::from("b.seg"), "flags unreadable".to_owned()))
    );
}

/// karyos#1389 review: an offloaded recording whose offload reconcile
/// fails at start (one file of its segment above the floor gone), whose
/// segment file below the floor had the immutable attribute, or did not.
/// The start releases the attributes below the floor before the reconcile
/// and, when the reconcile fails, puts each back on the files that had it.
/// The second start reconciles it with the segment above the floor still
/// immutable (karyos#1407). Run with `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE scripts/linux-test.sh -p
/// karyos-archive --lib -- --ignored failed_offload_reconcile_puts`; it
/// fails, rather than skips, without the capability or on a file system
/// with no immutable flag, as `immutable_segments_are_released_only_by_a_purge`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs CAP_LINUX_IMMUTABLE: scripts/linux-test.sh with KARYOS_LINUX_CAPS=LINUX_IMMUTABLE"]
fn a_failed_offload_reconcile_puts_the_immutable_attribute_back() {
    use crate::integrity::copies::{CopyCatalog, Enforcement, ImmutableAttribute};

    // Releases whatever is still immutable and removes the directories,
    // whether the test passes or fails.
    struct Cleanup(Vec<PathBuf>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for dir in &self.0 {
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let _ = ImmutableAttribute.release(&entry.path());
                    }
                }
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
    let immutable = |path: &Path| karyos_sys::fs::is_immutable(path).unwrap() == Some(true);

    for had in [true, false] {
        let (dir, id, end) = two_segments_recorded(&format!("offload-immutable-{had}"));
        let aside = dir.with_extension("aside");
        let _cleanup = Cleanup(vec![dir.clone(), aside.clone()]);
        {
            let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
            let copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
            assert!(
                copies
                    .current()
                    .unwrap()
                    .iter()
                    .any(|copy| copy.recording == id
                        && copy.enforcement == Enforcement::ImmutableAttribute),
                "the local copy is not immutable: the process needs CAP_LINUX_IMMUTABLE and {} on a filesystem with the immutable flag",
                dir.display()
            );
        }
        record_elsewhere(&dir, id, end);
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        let _ = journal.record_offload(id, 0, 8192, [3u8; 32]).unwrap();
        drop(journal);
        let below = dir.join(format!("{id:016x}-{:016x}.seg", 0));
        let above = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
        assert!(immutable(&below) && immutable(&above), "{had}");
        if !had {
            ImmutableAttribute.release(&below).unwrap();
        }
        // The store does not open: the index above the floor is aside.
        let index = format!("{id:016x}-{:016x}.idx", 8192);
        std::fs::create_dir_all(&aside).unwrap();
        std::fs::rename(dir.join(&index), aside.join(&index)).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
        let named = agent.recordings_unrecovered_at_start();
        agent.shutdown().unwrap();
        assert_eq!(named.len(), 1, "{had}: {named:?}");
        assert_eq!(
            (named[0].recording, named[0].cause),
            (id, UnrecoveredCause::OffloadReconcile),
            "{had}"
        );
        assert!(
            !named[0].error.contains("could not be put back"),
            "{had}: {named:?}"
        );
        // Condition 2, the put-back never takes the attribute from a file
        // nor gives it to one that did not have it: the file below the
        // floor has it again exactly when it had it before the start.
        assert_eq!(immutable(&below), had, "{had}: below the floor");
        // The file above the floor is not released at all.
        assert!(immutable(&above), "{had}: above the floor");
        // Condition 1, the put-back never turns a recording that would
        // have reconciled into one that does not: with the index back, the
        // next start, finding the attribute put back below the floor,
        // reconciles it, the segment above the floor still immutable
        // (karyos#1407).
        std::fs::rename(aside.join(&index), dir.join(&index)).unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
        assert_eq!(agent.recordings_unrecovered_at_start(), [], "{had}");
        agent.shutdown().unwrap();
        assert!(!below.exists(), "{had}: the offloaded segment is removed");
        assert!(
            immutable(&above),
            "{had}: above the floor, after the reconcile"
        );
    }
}

/// karyos#1407: the two states of an offloaded recording in which every
/// start failed where its segment files were immutable (an offload record
/// chained and nothing else; the offload completed). Every segment file
/// refuses to open for writing ([`crate::fault::Immutable`], on every
/// host): the start reconciles the first, the next start finds the
/// second, and neither names the recording.
#[test]
fn an_offloaded_recording_whose_segments_refuse_writing_is_reconciled_at_start() {
    use crate::fault::{Immutable, Reads};
    let (dir, id, end) = two_segments_recorded("offload-sealed");
    record_elsewhere(&dir, id, end);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let _ = journal.record_offload(id, 0, 8192, [3u8; 32]).unwrap();
    drop(journal);
    let below = dir.join(format!("{id:016x}-{:016x}.seg", 0));
    let above = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
    let sealed = Immutable {
        disk: StdDisk,
        reads: Reads::Set,
        refused_removal: None,
    };
    for state in [
        "an offload record and nothing else",
        "the offload completed",
    ] {
        let agent = ArchiveHandle::spawn(sealed.clone(), &dir, purge_config(0)).unwrap();
        let named = agent.recordings_unrecovered_at_start();
        agent.shutdown().unwrap();
        assert_eq!(named, [], "{state}");
        assert!(!below.exists(), "{state}: the offloaded segment is removed");
        assert!(above.exists(), "{state}: the segment above the floor stays");
    }
    // Under the capability the real segment above the floor took the
    // attribute at its sealed close.
    remove_released(&dir);
}

/// karyos#1407, the same two states with the attribute itself: an
/// offloaded recording whose segment files took the immutable attribute
/// at its close starts, and the segment above the floor keeps the
/// attribute. Run with `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE
/// scripts/linux-test.sh -p karyos-archive --lib -- --ignored immutable`;
/// it fails, rather than skips, without the capability or on a file
/// system with no immutable flag, as
/// `immutable_segments_are_released_only_by_a_purge`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs CAP_LINUX_IMMUTABLE: scripts/linux-test.sh with KARYOS_LINUX_CAPS=LINUX_IMMUTABLE"]
fn an_offloaded_recording_starts_where_its_segments_are_immutable() {
    let (dir, id, end) = two_segments_recorded("offload-immutable-start");
    let _cleanup = ImmutableCleanup(vec![dir.clone()]);
    assert_immutable_copy(&dir, id);
    record_elsewhere(&dir, id, end);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let _ = journal.record_offload(id, 0, 8192, [3u8; 32]).unwrap();
    drop(journal);
    let below = dir.join(format!("{id:016x}-{:016x}.seg", 0));
    let above = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
    assert_eq!(StdDisk.immutable(&above).unwrap(), Some(true));
    for state in [
        "an offload record and nothing else",
        "the offload completed",
    ] {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
        let named = agent.recordings_unrecovered_at_start();
        agent.shutdown().unwrap();
        assert_eq!(named, [], "{state}");
        assert!(!below.exists(), "{state}: the offloaded segment is removed");
        assert_eq!(
            StdDisk.immutable(&above).unwrap(),
            Some(true),
            "{state}: above the floor"
        );
    }
}

/// karyos#1407 condition 4, at the start: an offloaded recording whose
/// segment above the floor needs a recovery write (bytes past its last
/// write) and is immutable is named at the start with what was read of
/// the attribute, and every segment file keeps its attribute: the one
/// above the floor is never released, the one below has it put back
/// (karyos#1389). With the attribute cleared, the next start reconciles
/// it: the operator's way out. Run as
/// `an_offloaded_recording_starts_where_its_segments_are_immutable`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs CAP_LINUX_IMMUTABLE: scripts/linux-test.sh with KARYOS_LINUX_CAPS=LINUX_IMMUTABLE"]
fn a_recovery_write_on_immutable_segments_is_named_at_start_and_keeps_the_attribute() {
    use crate::integrity::copies::{Enforcement, ImmutabilityBackend as _, ImmutableAttribute};
    let (dir, id, end) = two_segments_recorded("offload-immutable-damaged");
    let _cleanup = ImmutableCleanup(vec![dir.clone()]);
    assert_immutable_copy(&dir, id);
    record_elsewhere(&dir, id, end);
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let _ = journal.record_offload(id, 0, 8192, [3u8; 32]).unwrap();
    drop(journal);
    let below = dir.join(format!("{id:016x}-{:016x}.seg", 0));
    let above = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
    // Bytes past the last write, put there with the attribute off and
    // then set again: the recovery would shorten the file.
    ImmutableAttribute.release(&above).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&above)
        .unwrap();
    std::io::Write::write_all(&mut file, &[9u8; 8]).unwrap();
    drop(file);
    let length = std::fs::metadata(&above).unwrap().len();
    assert_eq!(
        ImmutableAttribute.enforce(&above, 0).unwrap(),
        Enforcement::ImmutableAttribute
    );
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    let named = agent.recordings_unrecovered_at_start();
    agent.shutdown().unwrap();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(
        (named[0].recording, named[0].cause),
        (id, UnrecoveredCause::OffloadReconcile)
    );
    let error = &named[0].error;
    assert!(
        error.contains(&format!(
            "recording {id} needs a recovery write, which was refused"
        )),
        "{error}"
    );
    assert!(
        error.contains(&format!(
            "the immutable attribute is set on {}; nothing was changed",
            above.display()
        )),
        "{error}"
    );
    for path in [&below, &above] {
        assert_eq!(
            StdDisk.immutable(path).unwrap(),
            Some(true),
            "{}",
            path.display()
        );
    }
    assert_eq!(
        std::fs::metadata(&above).unwrap().len(),
        length,
        "nothing cut"
    );
    // The operator's way out: the attribute cleared on the segment files
    // (`chattr -i`), the next start recovers and reconciles the recording.
    for path in [&below, &above] {
        ImmutableAttribute.release(path).unwrap();
    }
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.recordings_unrecovered_at_start(), []);
    agent.shutdown().unwrap();
    assert!(!below.exists(), "the offloaded segment is removed");
    assert!(
        std::fs::metadata(&above).unwrap().len() < length,
        "the bytes past the last write are cut"
    );
}

/// Asserts that recording `id`'s local copy in `dir` took the immutable
/// attribute: the process needs `CAP_LINUX_IMMUTABLE` and `dir` a file
/// system with the flag.
#[cfg(target_os = "linux")]
fn assert_immutable_copy(dir: &Path, id: u64) {
    use crate::integrity::copies::{CopyCatalog, Enforcement};
    let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
    let copies = CopyCatalog::open(StdDisk, dir, &mut journal).unwrap();
    assert!(
        copies
            .current()
            .unwrap()
            .iter()
            .any(|copy| copy.recording == id && copy.enforcement == Enforcement::ImmutableAttribute),
        "the local copy is not immutable: the process needs CAP_LINUX_IMMUTABLE and {} on a filesystem with the immutable flag",
        dir.display()
    );
}

/// Releases whatever is still immutable in each directory and removes it,
/// whether the test passes or fails, so a persistent runner keeps no
/// immutable files.
#[cfg(target_os = "linux")]
struct ImmutableCleanup(Vec<PathBuf>);

#[cfg(target_os = "linux")]
impl Drop for ImmutableCleanup {
    fn drop(&mut self) {
        for dir in &self.0 {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let _ = crate::integrity::copies::ImmutableAttribute.release(&entry.path());
                }
            }
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The sealing of a recording that stops short of its end is reported
/// (karyos#1380).
mod sealing_stops {
    use super::*;
    use crate::disk::ReadOnly;
    use crate::integrity::SealKind;
    use crate::integrity::journal::read_records;
    use crate::integrity::sealer::{SealingStop, SealingStopped};
    use crate::recorder::OnLap;

    /// What the recording loses.
    const LOSS: (u64, u64) = (960, 1920);

    /// Where it ends.
    const END: u64 = 4800;

    /// A source that gives 960 bytes of frames, waits for `gate`, reports
    /// the next 960 bytes lost, and gives 2,880 bytes more.
    struct Lossy {
        position: u64,
        step: u8,
        gate: Arc<AtomicBool>,
        drained: Arc<AtomicBool>,
    }

    impl FrameSource for Lossy {
        fn position(&self) -> u64 {
            self.position
        }

        fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
            match self.step {
                0 | 2 | 3 | 4 => {
                    let chunk = frames(10, self.step + 1);
                    let position = self.position;
                    out[..chunk.len()].copy_from_slice(&chunk);
                    self.position += chunk.len() as u64;
                    self.step += 1;
                    Ok(Frames::Copied {
                        position,
                        len: chunk.len(),
                        next: self.position,
                    })
                }
                1 => {
                    if !self.gate.load(Ordering::Acquire) {
                        return Ok(Frames::Pending);
                    }
                    self.step = 2;
                    Ok(Frames::Lost {
                        from: self.position,
                        to: self.position + (LOSS.1 - LOSS.0),
                    })
                }
                _ => {
                    self.drained.store(true, Ordering::Release);
                    Ok(Frames::Pending)
                }
            }
        }

        fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
            Ok(())
        }

        fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
            self.position = to;
            Ok(to)
        }
    }

    /// Waits until `met`, at most five seconds.
    fn until(what: &str, mut met: impl FnMut() -> bool) {
        for _ in 0..5000 {
            if met() {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("{what}");
    }

    /// The segment seals of `id` in the journal of `dir`, read as a
    /// verifier reads them, beside a running Archive too.
    fn segment_seals(dir: &Path, id: u64) -> Vec<(SealKind, u64, u64)> {
        read_records(&mut ReadOnly(StdDisk), dir)
            .unwrap()
            .0
            .iter()
            .filter(|record| {
                record.subject == id
                    && matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment)
            })
            .map(|record| (record.kind, record.start, record.end))
            .collect()
    }

    /// The first `SealingStopped` event, waiting for it.
    fn stopped_event(agent: &ArchiveHandle) -> SealingStopped {
        for _ in 0..5000 {
            match agent.try_event() {
                Some(Event::SealingStopped(stopped)) => return stopped,
                Some(_) => {}
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        panic!("no event of a stopped sealing");
    }

    /// An async recording under `policy` that records [`LOSS`] beside a
    /// required recording and an async one that lose nothing: the
    /// Archive reports the lossy one alone, once, unsealed from
    /// `sealed`, with the loss, by a count, an event and its list, and
    /// every later start reports it from the directory.
    fn a_recorded_loss_stops_the_sealing(name: &str, policy: SyncPolicy, sealed: u64) {
        let dir = temp_dir(name);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        let gate = Arc::new(AtomicBool::new(false));
        let drained = Arc::new(AtomicBool::new(false));
        let lossy = agent
            .start(StartRecording {
                mode: Mode::Async {
                    on_lap: OnLap::Resume,
                },
                policy,
                source: Box::new(Lossy {
                    position: 0,
                    step: 0,
                    gate: Arc::clone(&gate),
                    drained: Arc::clone(&drained),
                }),
                ..start(Chunks::default())
            })
            .unwrap();
        let required_drained = Arc::new(AtomicBool::new(false));
        let required = agent
            .start(StartRecording {
                stream_id: 11,
                policy,
                ..start(Chunks {
                    chunks: vec![frames(10, 9), frames(10, 8)].into(),
                    drained: Arc::clone(&required_drained),
                    ..Chunks::default()
                })
            })
            .unwrap();
        let whole_drained = Arc::new(AtomicBool::new(false));
        let whole = agent
            .start(StartRecording {
                stream_id: 12,
                mode: Mode::Async {
                    on_lap: OnLap::Resume,
                },
                policy,
                ..start(Chunks {
                    chunks: vec![frames(10, 7), frames(10, 6)].into(),
                    drained: Arc::clone(&whole_drained),
                    ..Chunks::default()
                })
            })
            .unwrap();
        wait(&required_drained);
        wait(&whole_drained);
        if sealed > 0 {
            // What it wrote before the loss is durable, and sealed.
            until("the bytes before the loss were not sealed", || {
                segment_seals(&dir, lossy).last() == Some(&(SealKind::OpenSegment, 0, sealed))
            });
        }
        assert_eq!(agent.sealing_stopped(), 0);
        gate.store(true, Ordering::Release);
        wait(&drained);
        if sealed > 0 {
            // The range due after the loss holds it: reported while the
            // recording goes on, and once, though the range comes due
            // again at every interval.
            until("the stopped sealing was not counted", || {
                agent.sealing_stopped() == 1
            });
            std::thread::sleep(Duration::from_millis(50));
        } else {
            // Nothing of it is durable before its stop, so nothing was
            // due: its closing seal is the one refused.
            assert_eq!(agent.sealing_stopped(), 0);
        }
        let ended = agent.stop(lossy).unwrap();
        assert_eq!((ended.position, ended.incomplete), (END, true));
        agent.stop(required).unwrap();
        agent.stop(whole).unwrap();
        until("the stopped sealing was not counted", || {
            agent.sealing_stopped() == 1
        });
        let stops = agent.sealing_stops();
        assert_eq!(stops.len(), 1, "{stops:?}");
        let stopped = stops[0];
        assert_eq!(
            (stopped.recording, stopped.sealed, stopped.reason),
            (
                lossy,
                sealed,
                SealingStop::RecordedLoss {
                    from: LOSS.0,
                    to: LOSS.1
                }
            )
        );
        // The end of the range that was due: the stop for a closing
        // seal, and at least the loss's end for one of the sealing duty.
        if sealed == 0 {
            assert_eq!(stopped.end, END);
        } else {
            assert!((LOSS.1..=END).contains(&stopped.end), "{stopped:?}");
        }
        assert_eq!(stopped_event(&agent), stopped);
        assert_eq!(agent.sealing_stopped(), 1);
        agent.shutdown().unwrap();
        // The journal: the lossy recording's seals end where the report
        // says, and the two others are sealed to their ends.
        let before: Vec<(SealKind, u64, u64)> = if sealed > 0 {
            vec![(SealKind::OpenSegment, 0, sealed)]
        } else {
            Vec::new()
        };
        assert_eq!(segment_seals(&dir, lossy), before);
        for id in [required, whole] {
            let seals = segment_seals(&dir, id);
            assert_eq!(
                seals.last().map(|seal| (seal.0, seal.2)),
                Some((SealKind::ClosedSegment, 1920)),
                "recording {id}: {seals:?}"
            );
        }
        // Every later start reads the same from the directory.
        let at_start = SealingStopped::new(
            lossy,
            sealed,
            END,
            SealingStop::RecordedLoss {
                from: LOSS.0,
                to: LOSS.1,
            },
        );
        for _ in 0..2 {
            let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
            assert_eq!(agent.sealing_stopped_at_start(), [at_start]);
            // Nothing stopped while this one ran.
            assert_eq!(agent.sealing_stopped(), 0);
            assert!(agent.sealing_stops().is_empty());
            assert!(agent.sealed_ranges_missing_at_start().is_empty());
            agent.shutdown().unwrap();
        }
        assert_eq!(segment_seals(&dir, lossy), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Under `PerSegment` nothing of the recording is durable before the
    /// loss, so no seal of it exists: its closing seal is refused, and it
    /// is reported unsealed from its start.
    #[test]
    fn sealing_that_stops_at_a_recorded_loss_is_reported_from_the_recordings_start() {
        a_recorded_loss_stops_the_sealing("sealing-stopped-per-segment", SyncPolicy::PerSegment, 0);
    }

    /// Under `Every` what it wrote before the loss is durable and sealed:
    /// it is reported unsealed from that seal's end, while it records.
    #[test]
    fn sealing_that_stops_at_a_recorded_loss_is_reported_from_the_last_seal_before_it() {
        a_recorded_loss_stops_the_sealing(
            "sealing-stopped-every",
            SyncPolicy::Every { interval_ns: 1 },
            LOSS.0,
        );
    }

    /// A source that gives one more chunk of 960 bytes each time
    /// `allowed` grows.
    struct Stepped {
        position: u64,
        given: u64,
        allowed: Arc<std::sync::atomic::AtomicU64>,
    }

    impl FrameSource for Stepped {
        fn position(&self) -> u64 {
            self.position
        }

        fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
            if self.given >= self.allowed.load(Ordering::Acquire) {
                return Ok(Frames::Pending);
            }
            self.given += 1;
            let chunk = frames(10, u8::try_from(self.given).unwrap());
            let position = self.position;
            out[..chunk.len()].copy_from_slice(&chunk);
            self.position += chunk.len() as u64;
            Ok(Frames::Copied {
                position,
                len: chunk.len(),
                next: self.position,
            })
        }

        fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
            Ok(())
        }

        fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
            self.position = to;
            Ok(to)
        }
    }

    /// A read of the range that is due fails once, for a reason that is
    /// not a recorded loss, while the recording goes on (the second
    /// review of karyos#1403, its third finding). It is reported, once,
    /// as a read that failed and is tried again, not as a store that
    /// could not be read; the next interval reads the range again and
    /// seals it. The sealing went on, so a second failure, after that
    /// seal, is reported anew: the first report does not hide it. The
    /// recording ends sealed whole, and a later start lists nothing.
    #[test]
    fn a_read_that_fails_once_is_tried_again_and_a_later_failure_is_reported_anew() {
        let dir = temp_dir("sealing-read-failed");
        let disk = super::recovered::ReadsFail::default();
        let agent = ArchiveHandle::spawn(disk.clone(), &dir, sealing()).unwrap();
        let allowed = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let id = agent
            .start(StartRecording {
                policy: SyncPolicy::Every { interval_ns: 1 },
                source: Box::new(Stepped {
                    position: 0,
                    given: 0,
                    allowed: Arc::clone(&allowed),
                }),
                ..start(Chunks::default())
            })
            .unwrap();
        let sealed_to = |end: u64| segment_seals(&dir, id).last().map(|seal| seal.2) == Some(end);
        until("the first chunk was not sealed", || sealed_to(960));
        assert_eq!(agent.sealing_stopped(), 0);
        for (round, end) in [(1_u64, 1920_u64), (2, 2880)] {
            // The next read of the recording's data fails, once: that of
            // the range the next chunk makes due.
            disk.fail_next(1);
            let _ = allowed.fetch_add(1, Ordering::AcqRel);
            until("the read that failed was not reported", || {
                agent.sealing_stopped() == round
            });
            let stopped = SealingStopped::new(id, end - 960, end, SealingStop::ReadFailed);
            assert_eq!(agent.sealing_stops().last(), Some(&stopped), "{round}");
            assert_eq!(stopped_event(&agent), stopped, "{round}");
            assert_eq!(disk.left(), 0, "{round}");
            // The next interval reads the range again, and seals it.
            until("the range was not sealed by a later read", || {
                sealed_to(end)
            });
            // Once: the reads that followed did not fail.
            assert_eq!(agent.sealing_stopped(), round);
        }
        let ended = agent.stop(id).unwrap();
        assert_eq!((ended.position, ended.incomplete), (2880, false));
        assert_eq!(agent.sealing_stopped(), 2);
        agent.shutdown().unwrap();
        // Sealed whole: its seals adjoin from its start to its stop.
        let mut at = 0;
        for (_, start, end) in segment_seals(&dir, id) {
            assert_eq!(start, at);
            at = end;
        }
        assert_eq!(at, 2880);
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert!(agent.sealing_stopped_at_start().is_empty());
        assert_eq!(agent.sealing_stopped(), 0);
        assert_eq!(agent.sealed_at_recovery(), Default::default());
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A read of the range that is due fails while the recording goes
    /// on, and every read after it fails too, the one of its closing
    /// seal included, so no seal is made in between (the second review
    /// of karyos#1403, its fourth finding). The read that failed is
    /// reported once, as tried again, however many intervals read it
    /// again; the stop is then reported as well, as a store that could
    /// not be read: the report of the read does not hide the end of the
    /// recording's sealing. Its tail stays unsealed.
    #[test]
    fn a_read_that_fails_until_the_stop_is_reported_as_tried_again_and_then_as_unreadable() {
        let dir = temp_dir("sealing-read-failed-to-the-stop");
        let disk = super::recovered::ReadsFail::default();
        let agent = ArchiveHandle::spawn(disk.clone(), &dir, sealing()).unwrap();
        let allowed = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let id = agent
            .start(StartRecording {
                policy: SyncPolicy::Every { interval_ns: 1 },
                source: Box::new(Stepped {
                    position: 0,
                    given: 0,
                    allowed: Arc::clone(&allowed),
                }),
                ..start(Chunks::default())
            })
            .unwrap();
        until("the first chunk was not sealed", || {
            segment_seals(&dir, id).last().map(|seal| seal.2) == Some(960)
        });
        // Every read of the recording's data fails from here on.
        disk.fail_next(1 << 32);
        let _ = allowed.fetch_add(1, Ordering::AcqRel);
        until("the read that failed was not reported", || {
            agent.sealing_stopped() == 1
        });
        let retried = SealingStopped::new(id, 960, 1920, SealingStop::ReadFailed);
        assert_eq!(agent.sealing_stops(), [retried]);
        assert_eq!(stopped_event(&agent), retried);
        // Read again at every interval, and failing each time: once.
        let left = disk.left();
        until("the range was not read again", || disk.left() + 3 <= left);
        assert_eq!(agent.sealing_stopped(), 1);
        let ended = agent.stop(id).unwrap();
        assert_eq!((ended.position, ended.incomplete), (1920, false));
        until("the stop for good was not reported", || {
            agent.sealing_stopped() == 2
        });
        let unreadable = SealingStopped::new(id, 960, 1920, SealingStop::Unreadable);
        assert_eq!(agent.sealing_stops(), [retried, unreadable]);
        assert_eq!(stopped_event(&agent), unreadable);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(agent.sealing_stopped(), 2);
        agent.shutdown().unwrap();
        assert_eq!(segment_seals(&dir, id).last().map(|seal| seal.2), Some(960));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The controls: a required recording and an async one that loses
    /// nothing report no stopped sealing, by no count, event or list,
    /// while they record, at their stop, or at a later start.
    #[test]
    fn recordings_that_lose_nothing_report_no_stopped_sealing() {
        let dir = temp_dir("sealing-stopped-controls");
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        let mut ids = Vec::new();
        for (stream_id, mode) in [
            (11, Mode::Required),
            (
                12,
                Mode::Async {
                    on_lap: OnLap::Resume,
                },
            ),
        ] {
            let drained = Arc::new(AtomicBool::new(false));
            let id = agent
                .start(StartRecording {
                    stream_id,
                    mode,
                    policy: SyncPolicy::Every { interval_ns: 1 },
                    ..start(Chunks {
                        chunks: vec![frames(10, 9), frames(10, 8)].into(),
                        drained: Arc::clone(&drained),
                        ..Chunks::default()
                    })
                })
                .unwrap();
            wait(&drained);
            ids.push(id);
        }
        for &id in &ids {
            until("the recording was not sealed", || {
                segment_seals(&dir, id).last().map(|seal| seal.2) == Some(1920)
            });
            agent.stop(id).unwrap();
        }
        // A cycle after the stops, which is when one would be reported.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(agent.sealing_stopped(), 0);
        assert!(agent.sealing_stops().is_empty());
        while let Some(event) = agent.try_event() {
            assert!(!matches!(event, Event::SealingStopped(_)), "{event:?}");
        }
        agent.shutdown().unwrap();
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert!(agent.sealing_stopped_at_start().is_empty());
        assert_eq!(agent.sealing_stopped(), 0);
        agent.shutdown().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
