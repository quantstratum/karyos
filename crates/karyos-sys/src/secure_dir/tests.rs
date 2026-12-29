// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use super::*;
use crate::spawn_window::LOCK_SPAWN_WINDOW;

/// A fresh base directory, mode `0755`, owned by this process.
fn base(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-secure-dir-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("keys")).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(dir.join("keys"), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn put(dir: &Path, name: &str, bytes: &[u8], mode: u32) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
}

fn me() -> u32 {
    effective_uid()
}

#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn a_checked_directory_reads_writes_and_lists() {
    let base = base("ok");
    put(&base.join("keys"), "1-1.key", b"abc\n", 0o600);
    let dir = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    let mut buf = [0_u8; 4097];
    assert_eq!(dir.read("1-1.key", &mut buf).unwrap(), 4);
    assert_eq!(buf.get(..4).unwrap(), b"abc\n");
    dir.write_atomic("state", b"one").unwrap();
    dir.write_atomic("state", b"two").unwrap();
    assert_eq!(dir.read("state", &mut buf).unwrap(), 3);
    assert_eq!(buf.get(..3).unwrap(), b"two");
    let mut names = dir.names().unwrap();
    names.sort();
    assert_eq!(names, ["1-1.key", "state"]);
    assert_eq!(dir.read("missing", &mut buf), Err(SecureDirError::NotFound));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn the_descriptor_survives_a_rename_of_the_path() {
    let base = base("rename");
    let dir = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    fs::rename(base.join("keys"), base.join("moved")).unwrap();
    fs::create_dir(base.join("keys")).unwrap();
    dir.write_atomic("state", b"x").unwrap();
    assert!(base.join("moved/state").exists());
    assert!(!base.join("keys/state").exists());
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn symbolic_links_and_wide_directories_are_refused() {
    let base = base("dirs");
    symlink(base.join("keys"), base.join("link")).unwrap();
    assert_eq!(
        SecureDir::open_beneath(&base, Path::new("link"), me()).unwrap_err(),
        SecureDirError::Symlink
    );
    fs::set_permissions(base.join("keys"), fs::Permissions::from_mode(0o720)).unwrap();
    assert_eq!(
        SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap_err(),
        SecureDirError::Mode
    );
    fs::set_permissions(base.join("keys"), fs::Permissions::from_mode(0o700)).unwrap();
    // A group-writable ancestor fails as well.
    fs::create_dir(base.join("keys/inner")).unwrap();
    fs::set_permissions(base.join("keys"), fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        SecureDir::open_beneath(&base, Path::new("keys/inner"), me()).unwrap_err(),
        SecureDirError::Mode
    );
    fs::set_permissions(base.join("keys"), fs::Permissions::from_mode(0o700)).unwrap();
    // Another owner: no process owns uid `u32::MAX - 1`.
    assert_eq!(
        SecureDir::open_beneath(&base, Path::new("keys"), u32::MAX - 1).unwrap_err(),
        SecureDirError::Owner
    );
    assert_eq!(
        SecureDir::open(Path::new("relative"), me()).unwrap_err(),
        SecureDirError::Path
    );
    assert_eq!(
        SecureDir::open_beneath(&base, Path::new("keys/.."), me()).unwrap_err(),
        SecureDirError::Path
    );
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn files_are_refused_by_link_type_mode_and_size() {
    let base = base("files");
    let keys = base.join("keys");
    put(&keys, "wide.key", b"x\n", 0o640);
    put(&keys, "max.key", &[b'a'; 4096], 0o600);
    put(&keys, "big.key", &[b'a'; 4096 + 1], 0o600);
    put(&keys, "target", b"x\n", 0o600);
    symlink(keys.join("target"), keys.join("link.key")).unwrap();
    fs::create_dir(keys.join("sub.key")).unwrap();
    let dir = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    let mut buf = [0_u8; 4097];
    assert_eq!(dir.read("wide.key", &mut buf), Err(SecureDirError::Mode));
    assert_eq!(dir.read("max.key", &mut buf), Ok(4096));
    assert_eq!(dir.read("big.key", &mut buf), Err(SecureDirError::TooLarge));
    assert_eq!(dir.read("link.key", &mut buf), Err(SecureDirError::Symlink));
    assert_eq!(dir.read("sub.key", &mut buf), Err(SecureDirError::FileType));
    assert_eq!(dir.read("../x", &mut buf), Err(SecureDirError::Name));
    assert_eq!(dir.write_atomic("", b""), Err(SecureDirError::Name));
    fs::remove_dir_all(&base).unwrap();
}

/// How long a directory that nobody has open may stay locked: a child's exec
/// ends its hold.
const FREE_WITHIN: Duration = Duration::from_secs(60);

/// Opens, locks and closes the directory, which nobody else has open. A slow
/// exec can hold a closed lock beyond `LOCK_SPAWN_WINDOW` (karyos#1693), so
/// `Locked` is allowed, but only after the whole window, and a later try must
/// succeed within [`FREE_WITHIN`]. No other error is allowed.
fn relock(base: &Path) {
    let first = Instant::now();
    let mut refused = false;
    loop {
        let dir = SecureDir::open_beneath(base, Path::new("keys"), me()).unwrap();
        let start = Instant::now();
        let outcome = dir.lock_exclusive();
        let waited = start.elapsed();
        refused |= outcome == Err(SecureDirError::Locked);
        // Before a success is accepted: one that comes later is a failure.
        assert!(
            !refused || first.elapsed() < FREE_WITHIN,
            "a closed directory stayed locked: {:?} since the first try",
            first.elapsed()
        );
        match outcome {
            Ok(()) => return,
            Err(SecureDirError::Locked) => assert!(
                waited >= LOCK_SPAWN_WINDOW,
                "refused after {waited:?}, without the retry"
            ),
            Err(error) => panic!("{error:?}"),
        }
    }
}

/// karyos#1067: the directory is locked again and again while other threads
/// start processes. A child holds a closed descriptor's lock from its fork
/// until its exec, and the lock is tried again meanwhile.
#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn a_relock_raced_against_spawns_is_retried_for_the_window_and_then_succeeds() {
    let base = base("spawn");
    let stop = AtomicBool::new(false);
    let (relocked, spawned) = std::thread::scope(|scope| {
        // Stops the spawners when a relock panics too: the scope joins them.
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
                    let mut spawned = 0_u32;
                    while !stop.load(Ordering::Relaxed) {
                        assert!(Command::new("true").status().unwrap().success());
                        spawned += 1;
                    }
                    spawned
                })
            })
            .collect();
        let mut relocked = 0_u32;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            relock(&base);
            relocked += 1;
        }
        drop(stopper);
        let spawned: u32 = spawners
            .into_iter()
            .map(|spawner| spawner.join().unwrap())
            .sum();
        (relocked, spawned)
    });
    assert!(
        relocked > 0 && spawned > 0,
        "{relocked} relocks beside {spawned} spawns"
    );
    fs::remove_dir_all(&base).unwrap();
}

/// The time between a fork and an exec, made to last: a child shares the lock
/// of a descriptor this process has closed. Without the retry the refusal
/// comes at once, every time (karyos#1725).
#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn a_closed_lock_that_a_child_still_shares_is_refused_only_after_the_window() {
    /// Ends the child when the test does, by a panic too.
    struct Sharer(Child);
    impl Drop for Sharer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let base = base("child");
    let shared = fs::File::open(base.join("keys")).unwrap();
    shared.try_lock().unwrap();
    // It ends by itself too, so a lock that waits without a bound returns
    // `Ok` and fails below.
    let sharer = Sharer(
        Command::new("sleep")
            .arg("60")
            .stdout(Stdio::from(shared))
            .spawn()
            .unwrap(),
    );
    let dir = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    let start = Instant::now();
    let outcome = dir.lock_exclusive();
    let waited = start.elapsed();
    drop(sharer);
    assert_eq!(outcome, Err(SecureDirError::Locked));
    assert!(
        waited >= LOCK_SPAWN_WINDOW,
        "refused after {waited:?}, without the retry"
    );
    drop(dir);
    relock(&base);
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn the_exclusive_lock_admits_one_opener_until_it_drops() {
    let base = base("lock");
    let first = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    let second = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    first.lock_exclusive().unwrap();
    assert_eq!(second.lock_exclusive(), Err(SecureDirError::Locked));
    drop(first);
    second.lock_exclusive().unwrap();
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "host syscalls")]
fn overlapping_writers_stage_under_their_own_names_and_leave_none_behind() {
    let base = base("stage");
    let one = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    let two = SecureDir::open_beneath(&base, Path::new("keys"), me()).unwrap();
    // A staging file left by another writer under the old fixed name, or
    // under any other name, is neither reused nor removed.
    put(&base.join("keys"), ".state.tmp", b"theirs", 0o600);
    one.write_atomic("state", b"one").unwrap();
    two.write_atomic("state", b"two").unwrap();
    let mut buf = [0_u8; 16];
    assert_eq!(one.read(".state.tmp", &mut buf).unwrap(), 6);
    let mut names = one.names().unwrap();
    names.sort();
    assert_eq!(names, [".state.tmp", "state"]);
    // A failed write removes its own staging file: a name that is a
    // directory makes the rename fail.
    fs::create_dir(base.join("keys").join("busy")).unwrap();
    fs::write(base.join("keys").join("busy").join("x"), b"").unwrap();
    assert!(one.write_atomic("busy", b"x").is_err());
    let mut names = one.names().unwrap();
    names.sort();
    assert_eq!(names, [".state.tmp", "busy", "state"]);
    fs::remove_dir_all(&base).unwrap();
}
