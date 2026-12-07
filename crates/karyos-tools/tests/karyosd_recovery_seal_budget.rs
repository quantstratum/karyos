// SPDX-License-Identifier: Apache-2.0

//! The time `karyosd`'s start has for sealing what earlier runs left
//! unsealed (Linux; karyos#1420): a start whose time for it is over goes
//! on without the rest and logs what it left and where its time was
//! over; starts with as little time leave it again, and a start with
//! more seals it. The daemon gives the Archive half of its startup deadline
//! ([`recovery_seal_budget`]); here the Archive is started as the daemon
//! starts it ([`DaemonArchive::start`]) with no time at all and then with
//! no bound, since a real deadline cannot be made to fall at a chosen
//! point of the sealing.
//!
//! One test, in a process of its own: it installs the process's log
//! subscriber.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::ffi::OsString;
use std::io::Write;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use karyos_driver::{EmbeddedDriver, SystemClock};
use karyos_tools::args::recovery_seal_budget;
use karyos_tools::args::{Command, Options, parse};
use karyos_tools::daemon::ipc_config;
use karyos_tools::daemon_archive::DaemonArchive;

/// What `karyosd` logs, once, of what its Archive's start sealed at
/// recovery and of what it left.
const SEALED_AT_RECOVERY: &str = "archive start sealed the tails of recordings";

/// The log, kept in memory.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    /// What was logged since the last call.
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

/// A recording a crash left open in `archive`: four writes of 4096 in two
/// segments of 8192, the first of them sealed and the rest not, as a run
/// that died after its last interval leaves it.
fn crashed_unsealed(archive: &Path) -> u64 {
    use karyos_archive::catalog::{Catalog, NewRecording, SourceIncarnation, StreamFormat};
    use karyos_archive::disk::StdDisk;
    use karyos_archive::integrity::journal::IntegrityJournal;
    use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};

    std::fs::create_dir_all(archive).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut catalog = Catalog::open(StdDisk, archive).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: 2,
            session_id: 1,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [1, 2],
                    registration: 3,
                    incarnation: 1,
                },
            },
            required: false,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(StdDisk, archive, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let mut journal = IntegrityJournal::open(StdDisk, archive).unwrap().journal;
    for index in 0..4u8 {
        let bytes = vec![index + 1; 4096];
        let at = u64::from(index) * 4096;
        store.append(at, &bytes).unwrap();
        if index == 0 {
            journal.seal_segment(id, at, &bytes, false).unwrap();
        }
    }
    store.sync().unwrap();
    id
}

/// Starts the Archive of `options` as the daemon does, with `budget` as
/// the time its start has for sealing at recovery, runs the first cycle,
/// which logs what the start found, and stops it. Returns the lines that
/// cycle logged of the sealing at recovery.
fn started(options: &Options, budget: Option<Duration>, log: &Captured) -> Vec<String> {
    let driver = EmbeddedDriver::with_ipc(
        options.driver,
        ipc_config(&options.admission),
        Box::new(SystemClock::new()),
    )
    .unwrap();
    // The options as `parse` made them, with `budget` in place of half the
    // startup deadline: what `DaemonArchive::start` gives the agent.
    let mut archive_options = options.archive.clone().unwrap();
    assert_eq!(
        archive_options.recovery_seal_budget,
        Some(recovery_seal_budget(options.driver.startup_timeout))
    );
    archive_options.recovery_seal_budget = budget;
    let (mut archive, _control) =
        DaemonArchive::start(driver, &options.terms, &archive_options, |driver| {
            let _ = driver.do_work();
            std::thread::sleep(Duration::from_millis(1));
            ControlFlow::Continue(())
        })
        .unwrap();
    let _ = log.take();
    let _ = archive.cycle().unwrap();
    let text = log.take();
    drop(archive.shutdown());
    text.lines()
        .filter(|line| line.contains(SEALED_AT_RECOVERY))
        .map(str::to_owned)
        .collect()
}

/// The one line of `lines`, a warning, with each of `fields` in it.
fn line_with(lines: &[String], fields: &[&str]) -> String {
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = lines.first().unwrap().clone();
    assert!(line.contains("WARN"), "{line}");
    for field in fields {
        assert!(line.contains(field), "{field}: {line}");
    }
    line
}

/// The daemon gives the sealing half of its startup deadline. A start
/// with no time for it settles the crashed recording, seals nothing of
/// it, completes and logs the recording and the bytes it left, that its
/// time was over at that recording before it kept any seal of it, and
/// that only a --startup-timeout leaving room to read its index files and
/// seal a range gets past it, never that the next start goes on;
/// a second start with no time leaves it the same; a start with a larger
/// time, 60 s, then seals it and leaves nothing; the start after that
/// logs no such line.
#[test]
fn a_start_out_of_sealing_time_goes_on_and_logs_what_it_left() {
    assert_eq!(
        recovery_seal_budget(karyos_driver::DriverConfig::default().startup_timeout),
        Duration::from_secs(15)
    );
    assert_eq!(recovery_seal_budget(1), Duration::ZERO);

    let log = Captured::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::INFO)
        .try_init()
        .unwrap();

    // Short: the driver's socket path is under it (karyos#1421).
    let dir = std::env::temp_dir().join(format!("karyosd-rsb-{}", std::process::id()));
    let archive = dir.with_extension("archive");
    for path in [&dir, &archive] {
        let _ = std::fs::remove_dir_all(path);
    }
    assert_eq!(crashed_unsealed(&archive), 1);
    let args = [
        "--dir",
        dir.to_str().unwrap(),
        "--archive",
        archive.to_str().unwrap(),
        "--archive-control",
        "100,101",
        "--archive-anchor-interval",
        "3600s",
        "--archive-min-free",
        "0",
        "--term-length",
        "64k",
    ];
    let options = match parse(args.iter().map(OsString::from)).unwrap() {
        Command::Run(options) => *options,
        other => panic!("{other:?}"),
    };

    // No time, twice: nothing sealed, three writes of 4096 left, and the
    // line says where and that only more time gets past it.
    for _ in 0..2 {
        let line = line_with(
            &started(&options, Some(Duration::ZERO), &log),
            &[
                "recordings=0 ",
                "seals=0 ",
                "bytes=0 ",
                "unread=0 ",
                "left_recordings=1 ",
                "left_bytes=12288",
                "this start's time for the sealing, 0ns, was over at recording 1 before it \
                 kept any seal of it, so the next start begins it again",
                "only a start whose --startup-timeout leaves room to read its index files \
                 and seal a range of it gets past it",
            ],
        );
        assert!(!line.contains("goes on"), "{line}");
    }

    // A larger time: the tail, one range in each segment, and nothing
    // said of a next start.
    let line = line_with(
        &started(&options, Some(Duration::from_secs(60)), &log),
        &[
            "recordings=1 ",
            "seals=2 ",
            "bytes=12288 ",
            "unread=0 ",
            "left_recordings=0 ",
            "left_bytes=0",
        ],
    );
    assert!(!line.contains("next start"), "{line}");

    // Nothing left to seal, nothing to say.
    assert_eq!(started(&options, None, &log), Vec::<String>::new());

    for path in [&dir, &archive] {
        let _ = std::fs::remove_dir_all(path);
    }
}
