// SPDX-License-Identifier: Apache-2.0

//! The lock of a node's directory between processes (karyos#1717, ADR-0152
//! section 2). Apart from `persistent_node.rs`: a process that starts has
//! every open lock of this one for a moment, and a test beside it would
//! find its own directory busy.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::io::{self, BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::DedupConfig;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::LAN_DEDICATED;
use karyos_cluster::driver::Limits;
use karyos_cluster::node::TimedConfig;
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
    PersistentConfig {
        id: 0,
        voters: vec![0, 1, 2],
        identity: ClusterId([7; 32]),
        geometry: Geometry::new(1 << 16, 1 << 20).unwrap(),
        timed: TimedConfig {
            profile: LAN_DEDICATED,
            limits: Limits::W2,
            container: ContainerConfig::default().with_dedup(
                DedupConfig::default()
                    .with_sessions(4)
                    .with_response_bytes(16),
            ),
        },
        snapshots: SnapshotConfig::default(),
        part_bytes: 64,
        parts: 1,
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

/// Another process, killed when it goes.
struct Child {
    process: std::process::Child,
    lines: io::Lines<BufReader<std::process::ChildStdout>>,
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
        let lines = BufReader::new(process.stdout.take().unwrap()).lines();
        Self { process, lines }
    }

    /// The next word it says, past the test runner's own lines.
    fn word(&mut self) -> String {
        self.lines
            .by_ref()
            .map(Result::unwrap)
            .find(|line| {
                !line.is_empty() && !line.starts_with("running") && !line.starts_with("test")
            })
            .unwrap()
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
    let mut child = Child::new(&root.0, false);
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
        for child in &mut children {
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
        let mut words = children.each_mut().map(Child::word);
        words.sort_unstable();
        assert_eq!(words, ["busy", "held"]);
        drop(children);
        assert!(open(&root.0).is_ok());
    }
}
