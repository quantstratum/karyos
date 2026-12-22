// SPDX-License-Identifier: Apache-2.0

//! A private directory for the admission socket of a test's IPC driver,
//! shared by the concurrent publisher tests (karyos#1480).

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The longest path of a Unix socket on Linux, in bytes.
const SOCKET_PATH_MAX: usize = 107;
/// Bounded number of candidate directory names tried on collision.
const MAX_DIR_ATTEMPTS: usize = 64;
static NEXT_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exclusively created `0700` private directory for the local IPC
/// admission socket, removed on drop only for the path this guard created.
pub(super) struct IpcDir(PathBuf);

fn socket_path_len(base: &Path, name: &str) -> usize {
    base.join(name)
        .join("driver.sock")
        .as_os_str()
        .as_bytes()
        .len()
}

fn select_scratch_root(preferred: &Path, tag: &str, linux_fallback: bool) -> PathBuf {
    let max_seq = NEXT_DIR_SEQ
        .load(Ordering::Relaxed)
        .saturating_add(u64::try_from(MAX_DIR_ATTEMPTS).unwrap());
    let worst_name = format!("kcpg-{tag}-{}-{max_seq}", std::process::id());
    if linux_fallback && socket_path_len(preferred, &worst_name) > SOCKET_PATH_MAX {
        PathBuf::from("/tmp")
    } else {
        preferred.to_path_buf()
    }
}

fn verify_private_dir(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    assert!(meta.is_dir(), "{} is not a directory", path.display());
    assert_eq!(
        meta.mode() & 0o777,
        0o700,
        "{} mode is {:o}, expected 0700",
        path.display(),
        meta.mode() & 0o777
    );
    Ok(())
}

impl IpcDir {
    pub(super) fn new(tag: &str) -> Self {
        let preferred = std::env::temp_dir();
        let base = select_scratch_root(&preferred, tag, cfg!(target_os = "linux"));
        Self::create_in(&base, tag).unwrap()
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }

    fn create_in(base: &Path, tag: &str) -> std::io::Result<Self> {
        Self::create_with_names(base, |_| {
            let seq = NEXT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            format!("kcpg-{tag}-{}-{seq}", std::process::id())
        })
    }

    fn create_with_names(
        base: &Path,
        next_name: impl FnMut(usize) -> String,
    ) -> std::io::Result<Self> {
        Self::create_with_names_and_verify(base, next_name, verify_private_dir)
    }

    fn create_with_names_and_verify(
        base: &Path,
        mut next_name: impl FnMut(usize) -> String,
        mut verify: impl FnMut(&Path) -> std::io::Result<()>,
    ) -> std::io::Result<Self> {
        for attempt in 0..MAX_DIR_ATTEMPTS {
            let candidate = base.join(next_name(attempt));
            let socket = candidate.join("driver.sock");
            let socket_len = socket.as_os_str().as_bytes().len();
            if socket_len > SOCKET_PATH_MAX {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "{} ({socket_len} bytes) exceeds Linux Unix socket path limit ({SOCKET_PATH_MAX} bytes)",
                        socket.display()
                    ),
                ));
            }
            match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    // Arm the guard immediately after create succeeds so
                    // any metadata error or assertion failure removes only
                    // the directory created here.
                    let guard = Self(candidate);
                    verify(guard.path())?;
                    return Ok(guard);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "exhausted {MAX_DIR_ATTEMPTS} attempts to create a private IPC directory under {}",
                base.display()
            ),
        ))
    }
}

impl Drop for IpcDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn private_ipc_dir_is_exclusive_0700_and_leaves_preexisting_entries_untouched() {
    let root = IpcDir::new("col");
    let root_path = root.path().to_path_buf();

    // Pre-existing file, directory, live symlink, and dangling symlink.
    let file_path = root_path.join("c0");
    std::fs::write(&file_path, b"keep-file").unwrap();

    let dir_path = root_path.join("c1");
    std::fs::create_dir(&dir_path).unwrap();
    let sentinel_path = dir_path.join("sentinel");
    std::fs::write(&sentinel_path, b"keep-dir").unwrap();

    let live_link = root_path.join("c2");
    std::os::unix::fs::symlink(&file_path, &live_link).unwrap();

    let dangling_target = root_path.join("missing-target");
    let dangling_link = root_path.join("c3");
    std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();

    // Exclusive creation skips all pre-existing entries (including symlinks)
    // and creates the first free name with mode 0700.
    let created = IpcDir::create_with_names(&root_path, |i| format!("c{i}")).unwrap();
    let created_path = created.path().to_path_buf();
    assert_eq!(created_path, root_path.join("c4"));
    let created_meta = std::fs::symlink_metadata(&created_path).unwrap();
    assert!(created_meta.is_dir());
    assert_eq!(created_meta.mode() & 0o777, 0o700);

    // Dropping removes only the created directory; pre-existing entries
    // remain completely unchanged.
    drop(created);
    assert!(!created_path.exists());
    assert_eq!(std::fs::read(&file_path).unwrap(), b"keep-file");
    assert_eq!(std::fs::read(&sentinel_path).unwrap(), b"keep-dir");
    assert!(
        std::fs::symlink_metadata(&live_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_link(&live_link).unwrap(), file_path);
    assert!(
        std::fs::symlink_metadata(&dangling_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_link(&dangling_link).unwrap(), dangling_target);

    // Bounded collision exhaustion fails cleanly without touching c0.
    let exhausted = IpcDir::create_with_names(&root_path, |_| "c0".to_owned())
        .err()
        .unwrap();
    assert_eq!(exhausted.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&file_path).unwrap(), b"keep-file");

    drop(root);
    assert!(!root_path.exists());
}

#[test]
fn private_ipc_dir_cleans_up_created_dir_on_post_create_failure_and_rejects_bad_roots() {
    let root = IpcDir::create_in(Path::new("/tmp"), "cln").unwrap();
    let root_path = root.path().to_path_buf();

    let keep_dir = root_path.join("keep");
    std::fs::create_dir(&keep_dir).unwrap();
    let keep_file = keep_dir.join("sentinel");
    std::fs::write(&keep_file, b"untouched").unwrap();

    // Post-create I/O error removes only the newly created directory.
    let err_candidate = root_path.join("err-dir");
    let err = IpcDir::create_with_names_and_verify(
        &root_path,
        |_| "err-dir".to_owned(),
        |created| {
            assert!(created.exists());
            Err(std::io::Error::other("simulated metadata failure"))
        },
    )
    .err()
    .unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::Other);
    assert!(!err_candidate.exists());
    assert_eq!(std::fs::read(&keep_file).unwrap(), b"untouched");

    // Post-create assertion panic also removes only the newly created directory.
    let panic_candidate = root_path.join("panic-dir");
    let panicked = std::panic::catch_unwind(|| {
        let _ = IpcDir::create_with_names_and_verify(
            &root_path,
            |_| "panic-dir".to_owned(),
            |created| {
                assert!(created.exists());
                panic!("simulated permission assertion failure");
            },
        );
    });
    assert!(panicked.is_err());
    assert!(!panic_candidate.exists());
    assert_eq!(std::fs::read(&keep_file).unwrap(), b"untouched");

    // Explicitly bad fixture roots fail clearly without falling back.
    let too_long_root = PathBuf::from(format!("/tmp/{}", "a".repeat(SOCKET_PATH_MAX)));
    let too_long_err = IpcDir::create_in(&too_long_root, "bad").err().unwrap();
    assert_eq!(too_long_err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        too_long_err
            .to_string()
            .contains(&SOCKET_PATH_MAX.to_string())
    );

    let missing_root = root_path.join("does-not-exist");
    let missing_err = IpcDir::create_in(&missing_root, "bad").err().unwrap();
    assert_eq!(missing_err.kind(), std::io::ErrorKind::NotFound);

    // Scratch root selection keeps a short preferred dir and falls back to
    // /tmp under Linux only when preferred would exceed the socket limit.
    let short_pref = Path::new("/tmp");
    assert_eq!(
        select_scratch_root(short_pref, "rb", true),
        PathBuf::from("/tmp")
    );
    assert_eq!(
        select_scratch_root(&too_long_root, "rb", true),
        PathBuf::from("/tmp")
    );
    assert_eq!(
        select_scratch_root(&too_long_root, "rb", false),
        too_long_root
    );

    drop(root);
    assert!(!root_path.exists());
}
