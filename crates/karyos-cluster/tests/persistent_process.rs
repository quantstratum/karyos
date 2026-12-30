// SPDX-License-Identifier: Apache-2.0

//! The lock of a node's directory between processes (karyos#1717, ADR-0152
//! section 2). Apart from `persistent_node.rs`: a process that starts has
//! every open lock of this one for a moment, and a test beside it would
//! find its own directory busy.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::io::{self, BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::DedupConfig;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::LAN_DEDICATED;
use karyos_cluster::driver::Limits;
use karyos_cluster::node::TimedConfig;
use karyos_cluster::output::OutputSizes;
use karyos_cluster::peer_codec::LARGEST_FRAME;
use karyos_cluster::persistent::{PersistentConfig, PersistentError, PersistentNode};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context};
use karyos_cluster::snapshot::SnapshotConfig;

/// One test at a time, for the same reason.
static ONE: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
struct Nothing;

impl ClusteredService for Nothing {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

type Node = PersistentNode<Nothing, StdDisk>;

fn config() -> PersistentConfig {
    let container = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(4)
            .with_response_bytes(16),
    );
    PersistentConfig {
        id: 1,
        voters: vec![1, 2, 3],
        identity: ClusterId([7; 32]),
        geometry: Geometry::new(1 << 16, 1 << 20).unwrap(),
        timed: TimedConfig {
            profile: LAN_DEDICATED,
            limits: Limits::W2,
            largest_frame: LARGEST_FRAME,
            container,
            backlog: BacklogLimits::of(&container),
        },
        snapshots: SnapshotConfig::default(),
        part_bytes: 64,
        parts: 1,
        largest_snapshot: 1 << 30,
        output: OutputSizes::least(3, LARGEST_FRAME).unwrap(),
    }
}

fn create(dir: &Path) -> Result<Node, PersistentError> {
    Node::create((StdDisk, dir), Nothing, &config())
}

fn open(dir: &Path) -> Result<Node, PersistentError> {
    Node::open((StdDisk, dir), Nothing, &config())
}

/// A directory of its own, removed at the end.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "karyos-persistent-process-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const CHILD_DIR: &str = "KARYOS_PERSISTENT_PROCESS_CHILD_DIR";
const CHILD_CREATES: &str = "KARYOS_PERSISTENT_PROCESS_CHILD_CREATES";

/// The other process of the next tests: without its variable, nothing.
#[test]
fn child_that_takes_a_directory() {
    let Some(dir) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let dir = Path::new(&dir);
    let mut stdout = io::stdout();
    let mut say = |word: &str| {
        writeln!(stdout, "\n{word}").unwrap();
        stdout.flush().unwrap();
    };
    let result = if std::env::var_os(CHILD_CREATES).is_some() {
        // Both wait for the same line, so that they start together.
        say("ready");
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line).unwrap();
        create(dir)
    } else {
        open(dir)
    };
    match &result {
        Ok(_) => say("held"),
        Err(PersistentError::Busy) => say("busy"),
        Err(error) => say(&format!("{error:?}")),
    }
    // Until its parent kills it.
    loop {
        std::thread::park();
    }
}

/// The longest wait for the other process, on a loaded host.
const WAIT: Duration = Duration::from_secs(60);

/// Another process, killed when it goes.
struct Child {
    process: std::process::Child,
    lines: Receiver<String>,
}

impl Child {
    fn new(dir: &Path, creates: bool) -> Self {
        let mut command = Command::new(std::env::current_exe().unwrap());
        let _ = command
            .args(["--exact", "child_that_takes_a_directory", "--nocapture"])
            .env(CHILD_DIR, dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if creates {
            let _ = command.env(CHILD_CREATES, "1");
        }
        let mut process = command.spawn().unwrap();
        let stdout = BufReader::new(process.stdout.take().unwrap());
        let (says, lines) = channel();
        // Ends with the process, or with the test.
        let _ = std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if says.send(line).is_err() {
                    break;
                }
            }
        });
        Self { process, lines }
    }

    /// The next word it says, past the test runner's own lines.
    fn word(&self) -> String {
        let end = Instant::now() + WAIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let line = self
                .lines
                .recv_timeout(left)
                .expect("the other process says nothing");
            if !line.is_empty() && !line.starts_with("running") && !line.starts_with("test") {
                return line;
            }
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[test]
fn another_process_is_excluded_until_it_dies() {
    let _one = ONE.lock().unwrap();
    let root = Root::new();
    drop(create(&root.0).unwrap());
    let child = Child::new(&root.0, false);
    assert_eq!(child.word(), "held");
    let busy = open(&root.0).err();
    drop(child);
    assert!(matches!(busy, Some(PersistentError::Busy)), "{busy:?}");
    assert!(open(&root.0).is_ok());
}

#[test]
fn of_two_processes_that_create_at_once_one_has_the_directory() {
    let _one = ONE.lock().unwrap();
    for _ in 0..10 {
        let root = Root::new();
        let mut children = [Child::new(&root.0, true), Child::new(&root.0, true)];
        for child in &children {
            assert_eq!(child.word(), "ready");
        }
        for child in &mut children {
            child
                .process
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"go\n")
                .unwrap();
        }
        let mut words = children.each_ref().map(Child::word);
        words.sort_unstable();
        assert_eq!(words, ["busy", "held"]);
        drop(children);
        assert!(open(&root.0).is_ok());
    }
}

#[test]
fn a_pipe_in_place_of_the_lock_is_refused() {
    let _one = ONE.lock().unwrap();
    let root = Root::new();
    let made = Command::new("mkfifo")
        .arg(root.0.join("cluster-lock"))
        .status()
        .unwrap();
    assert!(made.success());
    for result in [create(&root.0), open(&root.0)] {
        assert!(matches!(result.err(), Some(PersistentError::Foreign(_))));
    }
}
