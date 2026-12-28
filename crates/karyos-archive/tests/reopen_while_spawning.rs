// SPDX-License-Identifier: Apache-2.0

//! Reopens of a journal and a ledger while their process starts other
//! processes (karyos#1067): a child shares the open files of its parent,
//! with their locks, from its fork until its exec, so a file the parent has
//! just closed still looks locked. A test binary of its own: such a child
//! also shares the open files of every other test of the same process
//! (karyos#1693).

// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::panic, reason = "tests, as ADR-0007 allows")]

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use karyos_archive::disk::StdDisk;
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
/// succeed.
fn reopen<T>(mut open: impl FnMut() -> Result<T, IntegrityError>) {
    let first = Instant::now();
    loop {
        let start = Instant::now();
        match open() {
            Ok(opened) => return drop(opened),
            Err(IntegrityError::Locked) => {
                let waited = start.elapsed();
                assert!(
                    waited >= LOCK_SPAWN_WINDOW,
                    "refused after {waited:?}, without the retry"
                );
                assert!(
                    first.elapsed() < FREE_WITHIN,
                    "a closed file is still locked after {:?}",
                    first.elapsed()
                );
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

/// A child that shares the lock of `path` for 0.3 s, as its standard input,
/// after this process has closed the file: the window between a fork and an
/// exec, made long enough to be met every time.
fn child_with_the_lock_of(path: &Path) -> Result<Child, std::io::Error> {
    let file = std::fs::File::options().read(true).write(true).open(path)?;
    file.lock()?;
    Command::new("sleep")
        .arg("0.3")
        .stdin(Stdio::from(file))
        .spawn()
}

/// The retry waits for a child's hold to end: without it, each of these
/// opens is refused at once, on every platform.
#[test]
fn a_closed_file_whose_lock_a_child_still_shares_is_opened_when_the_child_lets_go() {
    let dir = std::env::temp_dir().join(format!("karyos-lock-child-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    reopen(|| IntegrityJournal::open(StdDisk, &dir));
    reopen(|| Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE));

    let mut child = child_with_the_lock_of(&dir.join(JOURNAL_FILE)).unwrap();
    reopen(|| IntegrityJournal::open(StdDisk, &dir));
    assert!(child.wait().unwrap().success());

    let mut child = child_with_the_lock_of(&dir.join(KEYS_FILE)).unwrap();
    reopen(|| Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE));
    assert!(child.wait().unwrap().success());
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
