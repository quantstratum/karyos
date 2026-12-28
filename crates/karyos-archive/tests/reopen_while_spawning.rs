// SPDX-License-Identifier: Apache-2.0

//! Reopens of a journal and a ledger while their process starts other
//! processes (karyos#1067): a child shares the open files of its parent,
//! with their locks, from its fork until its exec, so a file the parent has
//! just closed still looks locked. A test binary of its own: such a child
//! also shares the open files of every other test of the same process
//! (karyos#1693).

// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::cell::Cell;
use std::fs::File;
use std::io;
use std::path::Path;
use std::process::{ChildStdin, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use karyos_archive::disk::{Disk, StdDisk};
use karyos_archive::integrity::journal::{
    IntegrityError, IntegrityJournal, JOURNAL_FILE, LOCK_SPAWN_WINDOW,
};
use karyos_archive::integrity::ledger::Ledger;
use karyos_archive::integrity::trust::{KEYS_FILE, REGISTRY_ENTRY_LENGTH};

/// The least time the reopens race against the spawns.
const RACE: Duration = Duration::from_secs(2);

/// The least number of reopens, however slow the disk is.
const REOPENS: u32 = 40;

/// How long a file that nobody has open may stay locked. A child's exec
/// ends its hold; only a disk that stalls for this long fails here.
const FREE_WITHIN: Duration = Duration::from_secs(60);

/// Opens and closes a file that nobody else has open. A disk busy with
/// syncs can delay a child's exec beyond the window, so `Locked` is
/// allowed, but only after the whole window, and an open tried again must
/// succeed within [`FREE_WITHIN`].
fn reopen<T>(mut open: impl FnMut() -> Result<T, IntegrityError>) {
    let first = Instant::now();
    let mut refused = false;
    loop {
        let start = Instant::now();
        let outcome = open();
        let waited = start.elapsed();
        refused |= matches!(outcome, Err(IntegrityError::Locked));
        // An open that is never refused may take as long as the disk does.
        assert!(
            !refused || first.elapsed() < FREE_WITHIN,
            "a closed file stayed locked: {:?} since the first open",
            first.elapsed()
        );
        match outcome {
            Ok(opened) => return drop(opened),
            Err(IntegrityError::Locked) => {
                assert!(
                    waited >= LOCK_SPAWN_WINDOW,
                    "refused after {waited:?}, without the retry"
                );
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

/// The operating system's files, and a child that holds a lock of one until
/// the first try of the lock is refused.
struct LetsGo {
    /// The child ends when this closes.
    child_input: Option<ChildStdin>,
    /// The tries of the lock.
    tries: Rc<Cell<u32>>,
}

impl Disk for LetsGo {
    type File = File;

    fn lock(&mut self, file: &File) -> io::Result<()> {
        self.tries.set(self.tries.get() + 1);
        let outcome = StdDisk.lock(file);
        if matches!(&outcome, Err(error) if error.kind() == io::ErrorKind::WouldBlock) {
            self.child_input = None;
        }
        outcome
    }

    fn create(&mut self, path: &Path) -> io::Result<File> {
        StdDisk.create(path)
    }

    fn create_new(&mut self, path: &Path) -> io::Result<File> {
        StdDisk.create_new(path)
    }

    fn open(&mut self, path: &Path) -> io::Result<File> {
        StdDisk.open(path)
    }

    fn open_read(&mut self, path: &Path) -> io::Result<File> {
        StdDisk.open_read(path)
    }

    fn write_at(&mut self, file: &File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        StdDisk.write_at(file, offset, bytes)
    }

    fn read_at(&mut self, file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        StdDisk.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &File) -> io::Result<u64> {
        StdDisk.len(file)
    }

    fn set_len(&mut self, file: &File, len: u64) -> io::Result<()> {
        StdDisk.set_len(file, len)
    }

    fn sync(&mut self, file: &File) -> io::Result<()> {
        StdDisk.sync(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        StdDisk.rename(from, to)
    }
}

/// Opens `path` with `open` while a child shares its lock, as its standard
/// output, after this process has closed the file: the time between a fork
/// and an exec, made to last until the lock has been refused once.
fn reopen_shared_with_a_child<T>(
    path: &Path,
    mut open: impl FnMut(LetsGo) -> Result<T, IntegrityError>,
) {
    let file = File::options().read(true).write(true).open(path).unwrap();
    file.lock().unwrap();
    // Writes nothing: it ends when its input does.
    let mut child = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::from(file))
        .spawn()
        .unwrap();
    let mut child_input = child.stdin.take();
    assert!(child_input.is_some());
    let tries = Rc::new(Cell::new(0));
    let mut first_open = None;
    reopen(|| {
        let outcome = open(LetsGo {
            child_input: child_input.take(),
            tries: Rc::clone(&tries),
        });
        first_open.get_or_insert(tries.get());
        outcome
    });
    assert!(
        first_open >= Some(2),
        "the first open tried the lock {first_open:?} times"
    );
    assert!(child.wait().unwrap().success());
}

/// The first try of each of these opens is refused, always, so without the
/// retry each open is refused at once, on every platform.
#[test]
fn a_closed_file_whose_lock_a_child_still_shares_is_opened_when_the_child_lets_go() {
    let dir = std::env::temp_dir().join(format!("karyos-lock-child-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    reopen(|| IntegrityJournal::open(StdDisk, &dir));
    reopen(|| Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE));
    reopen_shared_with_a_child(&dir.join(JOURNAL_FILE), |disk| {
        IntegrityJournal::open(disk, &dir)
    });
    reopen_shared_with_a_child(&dir.join(KEYS_FILE), |disk| {
        Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(disk, &dir, KEYS_FILE)
    });
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same with real spawns, whose window is short. On Linux about two
/// thirds of the reopens were refused without the retry (karyos#1067); on
/// macOS few or none meet the window, so there the test above is the one
/// that fails without it.
#[test]
fn a_reopen_raced_against_spawns_is_retried_for_the_window_and_then_succeeds() {
    let dir = std::env::temp_dir().join(format!("karyos-lock-spawn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let stop = AtomicBool::new(false);
    let spawned: u32 = std::thread::scope(|scope| {
        // Stops the spawners when a reopen panics too: the scope joins them.
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let stopper = Stop(&stop);
        let spawners: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    let mut spawned = 0u32;
                    while !stop.load(Ordering::Relaxed) {
                        // A loaded host can refuse one.
                        if Command::new("true").status().is_ok() {
                            spawned += 1;
                        }
                    }
                    spawned
                })
            })
            .collect();
        let mut reopened = 0u32;
        let start = Instant::now();
        while start.elapsed() < RACE || reopened < REOPENS {
            reopen(|| IntegrityJournal::open(StdDisk, &dir));
            reopen(|| Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE));
            reopened += 2;
        }
        drop(stopper);
        spawners
            .into_iter()
            .map(|spawner| spawner.join().unwrap())
            .sum()
    });
    assert!(spawned > 0, "no process was started");
    std::fs::remove_dir_all(&dir).unwrap();
}
