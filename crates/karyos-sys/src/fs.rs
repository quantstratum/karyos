// SPDX-License-Identifier: Apache-2.0

//! File system queries for hosts of the driver (Linux): the free space
//! of the file system that holds a path, which `karyosd` checks before it
//! starts an Archive recording (`quantstratum-docs:
//! karyos/design/archive-host.md`, H3, `--archive-min-free`), and the
//! immutable attribute of a sealed segment (SPEC.md §8.4, "Immutability
//! enforcement"; karyos#958).

use std::path::Path;

use crate::error::SysError;

/// The bytes available to an unprivileged user on the file system that
/// holds `path` (`statvfs`: available blocks times the fragment size).
///
/// # Errors
///
/// [`SysError::Os`] when `statvfs` fails, for example for a path that
/// does not exist, and with `EOVERFLOW` when the product does not fit a
/// `u64`.
pub fn free_bytes(path: &Path) -> Result<u64, SysError> {
    let stat = rustix::fs::statvfs(path).map_err(|errno| SysError::Os {
        operation: "statvfs",
        errno: errno.raw_os_error(),
    })?;
    stat.f_bavail
        .checked_mul(stat.f_frsize)
        .ok_or(SysError::Os {
            operation: "statvfs",
            errno: rustix::io::Errno::OVERFLOW.raw_os_error(),
        })
}

/// What setting or clearing a file's immutable attribute came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub enum Immutability {
    /// The attribute is now as asked.
    Applied,
    /// The platform or the file system has no immutable attribute.
    Unsupported,
    /// The attribute exists but this process may not change it (on Linux,
    /// it needs `CAP_LINUX_IMMUTABLE`).
    NotPermitted,
}

/// Sets (`immutable`) or clears the immutable attribute of the file at
/// `path`: on Linux `FS_IOC_SETFLAGS` with `FS_IMMUTABLE_FL`, through
/// `rustix`'s safe wrapper, so no `unsafe` is added (karyos#958). An
/// immutable file can be neither written, renamed nor removed until the
/// attribute is cleared.
///
/// Only the immutable bit changes: every other flag is written back as
/// `FS_IOC_GETFLAGS` read it, those `rustix` does not name included,
/// such as ext4's `EXTENTS_FL` (karyos#1434). When the flags read already
/// show the attribute as asked, no `FS_IOC_SETFLAGS` is sent and the
/// answer is [`Immutability::Applied`].
///
/// The answers:
///
/// - [`Immutability::Applied`]: the attribute is now as asked. A
///   `FS_IOC_SETFLAGS` refused with `EOPNOTSUPP`, `ENOTTY` or `EINVAL`
///   (this flag change is not supported here) is still `Applied` when the
///   flags read again show the attribute as asked.
/// - [`Immutability::NotPermitted`]: `EPERM` or `EACCES`; on Linux the
///   change needs `CAP_LINUX_IMMUTABLE`.
/// - [`Immutability::Unsupported`]: the file system has no such
///   attribute: its flags cannot be read (`ENOTTY`, `EOPNOTSUPP`,
///   `EINVAL`), or a set is refused with one of those errnos and the
///   flags read again cannot be read or show no immutable attribute. A
///   clear is sent only when the flags read showed the attribute, so a
///   clear is never `Unsupported` after its ioctl.
///
/// # Errors
///
/// [`SysError::Os`] when the file cannot be opened or its flags read for
/// another reason than missing support; (`EINVAL`) for a path that is not
/// a regular file: it is opened without blocking (a FIFO would otherwise
/// wait for a writer) and checked with `fstat` before any `ioctl` reaches
/// it (karyos#958 review); with the errno of `FS_IOC_SETFLAGS` for any
/// refusal other than missing support or permission (`EIO`, `EROFS`,
/// `ENOSPC` and the like), whatever the flags read again show, since what
/// the inode shows says nothing of what reached the disk; and with the
/// errno of a missing-support refusal of a clear when the flags read
/// again still show the attribute, or cannot be read (the operation then
/// says so): that file system has the attribute, and nothing shows it
/// was cleared, which is never [`Immutability::Unsupported`]
/// (karyos#1434).
pub fn set_immutable(path: &Path, immutable: bool) -> Result<Immutability, SysError> {
    use rustix::fs::{FileType, IFlags, Mode, OFlags, fstat, ioctl_getflags, ioctl_setflags, open};
    use rustix::io::Errno;

    let os = |operation: &'static str| {
        move |errno: Errno| SysError::Os {
            operation,
            errno: errno.raw_os_error(),
        }
    };
    let file = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(os("open"))?;
    let stat = fstat(&file).map_err(os("fstat"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(os("not a regular file")(Errno::INVAL));
    }
    let flags = match ioctl_getflags(&file) {
        Ok(flags) => flags,
        Err(errno) if unsupported(errno) => return Ok(Immutability::Unsupported),
        Err(errno) => return Err(os("ioctl(FS_IOC_GETFLAGS)")(errno)),
    };
    applied(
        flags.bits(),
        immutable,
        |wanted| ioctl_setflags(&file, IFlags::from_bits_retain(wanted)),
        || ioctl_getflags(&file).map(|now| now.contains(IFlags::IMMUTABLE)),
    )
}

/// `flags` with only the immutable bit set or cleared: every other bit
/// is kept as read, unnamed ones included. `!IFlags::IMMUTABLE` would
/// drop the bits `rustix` does not name, and ext4 then takes the clear
/// as a request to move the file off extents too: done for a file of at
/// most 12 blocks whose data is on disk, refused with `EOPNOTSUPP`
/// otherwise, after the attribute was cleared (karyos#1434).
fn with_immutable(flags: u32, immutable: bool) -> u32 {
    let bit = rustix::fs::IFlags::IMMUTABLE.bits();
    if immutable { flags | bit } else { flags & !bit }
}

/// The errnos that say a file system has no flags to read or set.
fn unsupported(errno: rustix::io::Errno) -> bool {
    use rustix::io::Errno;
    matches!(errno, Errno::NOTTY | Errno::OPNOTSUPP | Errno::INVAL)
}

/// What setting (`immutable`) or clearing the attribute of a file whose
/// flags read `flags` comes to: nothing is sent when they are already as
/// asked; otherwise `set` sends the flags with only the immutable bit
/// changed. A refusal that says the flag change is not supported here is
/// decided by the attribute `reread` shows: as asked, the change took
/// effect; after a clear, still set or not readable, an error with the
/// errno: the file system has the attribute and nothing shows it was
/// cleared; after a set, not set or not readable,
/// [`Immutability::Unsupported`]. Any other refusal is an error with its
/// errno, whatever the flags show (karyos#1434).
fn applied(
    flags: u32,
    immutable: bool,
    set: impl FnOnce(u32) -> Result<(), rustix::io::Errno>,
    reread: impl FnOnce() -> Result<bool, rustix::io::Errno>,
) -> Result<Immutability, SysError> {
    use rustix::io::Errno;

    let wanted = with_immutable(flags, immutable);
    if wanted == flags {
        return Ok(Immutability::Applied);
    }
    let refused = |errno: Errno| SysError::Os {
        operation: "ioctl(FS_IOC_SETFLAGS)",
        errno: errno.raw_os_error(),
    };
    match set(wanted) {
        Ok(()) => Ok(Immutability::Applied),
        Err(Errno::PERM | Errno::ACCESS) => Ok(Immutability::NotPermitted),
        Err(errno) if unsupported(errno) => match (immutable, reread()) {
            (_, Ok(now)) if now == immutable => Ok(Immutability::Applied),
            (true, _) => Ok(Immutability::Unsupported),
            (false, Ok(_)) => Err(refused(errno)),
            (false, Err(_)) => Err(SysError::Os {
                operation: "ioctl(FS_IOC_SETFLAGS), then FS_IOC_GETFLAGS failed",
                errno: errno.raw_os_error(),
            }),
        },
        Err(errno) => Err(refused(errno)),
    }
}

/// Whether the regular file at `path` carries the immutable attribute
/// (`FS_IOC_GETFLAGS`, `FS_IMMUTABLE_FL`), read through `rustix`'s safe
/// wrapper as [`set_immutable`] reads it: `None` where the file system
/// has no such attribute. `karyos-catalog verify` reports it per copy
/// (karyos#1087).
///
/// # Errors
///
/// [`SysError::Os`] when the file cannot be opened or its flags read for
/// another reason than missing support, and (`EINVAL`) for a path that is
/// not a regular file.
pub fn is_immutable(path: &Path) -> Result<Option<bool>, SysError> {
    use rustix::fs::{FileType, IFlags, Mode, OFlags, fstat, ioctl_getflags, open};
    use rustix::io::Errno;

    let os = |operation: &'static str| {
        move |errno: Errno| SysError::Os {
            operation,
            errno: errno.raw_os_error(),
        }
    };
    let file = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(os("open"))?;
    let stat = fstat(&file).map_err(os("fstat"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(os("not a regular file")(Errno::INVAL));
    }
    match ioctl_getflags(&file) {
        Ok(flags) => Ok(Some(flags.contains(IFlags::IMMUTABLE))),
        Err(Errno::NOTTY | Errno::OPNOTSUPP | Errno::INVAL) => Ok(None),
        Err(errno) => Err(os("ioctl(FS_IOC_GETFLAGS)")(errno)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;

    /// A directory that exists has some free space reported (a test host
    /// with a full disk would fail other tests first); a path that does
    /// not exist is an OS error, never zero. Miri cannot call `statvfs`
    /// (karyos#924).
    #[cfg(not(miri))]
    #[test]
    #[cfg_attr(miri, ignore = "host syscalls")]
    fn the_free_space_of_a_path_is_read() {
        let dir = std::env::temp_dir();
        assert!(free_bytes(&dir).unwrap() > 0);
        let missing = dir.join("karyos-fs-no-such-dir/x");
        assert!(matches!(
            free_bytes(&missing),
            Err(SysError::Os {
                operation: "statvfs",
                ..
            })
        ));
    }

    /// The attribute is set and cleared where this process may; a file
    /// made immutable refuses writes and removal until released. Without
    /// support or `CAP_LINUX_IMMUTABLE` the typed answer says so.
    #[test]
    #[cfg_attr(miri, ignore = "host syscalls")]
    fn the_immutable_attribute_is_set_and_released_or_reported() {
        let dir = std::env::temp_dir().join(format!("karyos-immutable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealed.seg");
        std::fs::write(&path, b"sealed").unwrap();
        match set_immutable(&path, true).unwrap() {
            Immutability::Applied => {
                assert!(
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .is_err()
                );
                assert!(std::fs::remove_file(&path).is_err());
                assert_eq!(set_immutable(&path, false).unwrap(), Immutability::Applied);
                std::fs::remove_file(&path).unwrap();
            }
            other => {
                assert!(matches!(
                    other,
                    Immutability::Unsupported | Immutability::NotPermitted
                ));
                // Clearing an attribute never set changes nothing.
                let _ = set_immutable(&path, false).unwrap();
            }
        }
        assert!(set_immutable(&dir.join("missing"), true).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
    /// karyos#958 review: a path that is not a regular file is refused
    /// before any ioctl, and a FIFO does not block the open waiting for a
    /// writer.
    #[test]
    #[cfg_attr(miri, ignore = "host syscalls")]
    fn a_fifo_is_refused_without_blocking() {
        let dir =
            std::env::temp_dir().join(format!("karyos-immutable-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        // The open runs on its own thread with a bound: a missing
        // O_NONBLOCK makes this fail on the timeout instead of hanging.
        let (sender, outcome) = std::sync::mpsc::channel();
        let path = fifo.clone();
        let _ = std::thread::spawn(move || {
            let _ = sender.send(set_immutable(&path, true));
        });
        let refused = outcome
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(matches!(
            refused,
            Err(SysError::Os {
                operation: "not a regular file",
                ..
            })
        ));
        assert!(matches!(
            set_immutable(&dir, true),
            Err(SysError::Os {
                operation: "not a regular file",
                ..
            })
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1434: a clear writes back every other flag as read. ext4
    /// reports `EXTENTS_FL`, which `rustix` does not name. A clear that
    /// dropped it moved a file of at most 48 KiB off extents, so its flags
    /// changed, and was refused `EOPNOTSUPP` for a larger one, after the
    /// attribute was gone, and answered as no attribute. One file of each
    /// size; each is synced first, so its data is on disk, as a sealed
    /// segment's is. Without support or `CAP_LINUX_IMMUTABLE` nothing is
    /// set or cleared: the test says so on a `KARYOS-SKIP` line and
    /// returns, unless `KARYOS_IMMUTABLE_REQUIRED` is set, when it fails.
    /// With that variable it also fails unless each file carries
    /// `EXTENTS_FL`, so the required run holds the flag the bug dropped.
    #[cfg(not(miri))]
    #[test]
    #[cfg_attr(miri, ignore = "host syscalls")]
    fn clearing_the_immutable_attribute_keeps_every_other_flag() {
        use rustix::fs::{Mode, OFlags, ioctl_getflags, open};

        let flags = |path: &Path| {
            let file = open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
            ioctl_getflags(&file).ok().map(|flags| flags.bits())
        };
        let dir =
            std::env::temp_dir().join(format!("karyos-immutable-flags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for size in [16 * 1024u32, 64 * 1024] {
            let path = dir.join(format!("sealed-{size}.seg"));
            let content: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let mut file = std::fs::File::create(&path).unwrap();
            std::io::Write::write_all(&mut file, &content).unwrap();
            file.sync_all().unwrap();
            drop(file);
            let before = flags(&path);
            let extents = 0x0008_0000;
            assert!(
                std::env::var_os("KARYOS_IMMUTABLE_REQUIRED").is_none()
                    || before.is_some_and(|before| before & extents != 0),
                "KARYOS_IMMUTABLE_REQUIRED is set and the {size} B file carries no \
                 EXTENTS_FL ({before:x?}): the test needs ext4 under the temporary directory"
            );
            match set_immutable(&path, true).unwrap() {
                Immutability::Applied => {
                    assert_eq!(
                        set_immutable(&path, false).unwrap(),
                        Immutability::Applied,
                        "{size} B"
                    );
                    assert_eq!(flags(&path), before, "{size} B");
                    assert_eq!(std::fs::read(&path).unwrap(), content, "{size} B");
                }
                other => {
                    assert!(
                        std::env::var_os("KARYOS_IMMUTABLE_REQUIRED").is_none(),
                        "KARYOS_IMMUTABLE_REQUIRED is set and the attribute was not set: {other:?}"
                    );
                    // One write of the line `scripts/linux-gate.sh` counts
                    // (karyos#1401), on standard error directly: libtest keeps
                    // what a passing test prints to itself.
                    use std::io::Write as _;
                    let line = format!(
                        "KARYOS-SKIP host: {}: the immutable attribute was not set ({other:?}): no support or no CAP_LINUX_IMMUTABLE\n",
                        std::thread::current().name().unwrap_or("?")
                    );
                    let _ = std::io::stderr().write_all(line.as_bytes());
                }
            }
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// karyos#1434: only the immutable bit changes, unnamed bits kept, and
    /// nothing is sent when the flags are already as asked. A refusal that
    /// says the change is not supported here is decided by the flags read
    /// again: as asked, the change took effect; still set after a clear,
    /// the file system kept an attribute it has, an error with the errno;
    /// otherwise no attribute. Any other refusal is an error with its
    /// errno, whatever the flags read again show.
    #[test]
    fn a_refused_flag_change_is_decided_by_its_errno_and_the_flags_read_again() {
        use rustix::fs::IFlags;
        use rustix::io::Errno;

        let extents = 0x0008_0000;
        let bit = IFlags::IMMUTABLE.bits();
        assert_eq!(with_immutable(extents, true), extents | bit);
        assert_eq!(with_immutable(extents | bit, false), extents);
        // As asked already: no ioctl, no reread.
        for (flags, immutable) in [(extents, false), (extents | bit, true)] {
            assert_eq!(
                applied(
                    flags,
                    immutable,
                    |_| panic!("an ioctl for flags already as asked"),
                    || panic!("a reread for flags already as asked"),
                )
                .unwrap(),
                Immutability::Applied
            );
        }
        // The flags sent keep every other bit.
        let mut sent = None;
        assert_eq!(
            applied(
                extents | bit,
                false,
                |wanted| {
                    sent = Some(wanted);
                    Ok(())
                },
                || panic!("a reread after an accepted change"),
            )
            .unwrap(),
            Immutability::Applied
        );
        assert_eq!(sent, Some(extents));
        let refusal = |immutable: bool, errno: Errno, now: Result<bool, Errno>| {
            let flags = if immutable { extents } else { extents | bit };
            applied(flags, immutable, |_| Err(errno), || now)
        };
        let kept = |outcome: Result<Immutability, SysError>, errno: Errno| {
            matches!(
                outcome,
                Err(SysError::Os {
                    operation: "ioctl(FS_IOC_SETFLAGS)",
                    errno: raw,
                }) if raw == errno.raw_os_error()
            )
        };
        for errno in [Errno::OPNOTSUPP, Errno::NOTTY, Errno::INVAL] {
            assert_eq!(
                refusal(false, errno, Ok(false)).unwrap(),
                Immutability::Applied
            );
            assert_eq!(
                refusal(true, errno, Ok(true)).unwrap(),
                Immutability::Applied
            );
            assert!(kept(refusal(false, errno, Ok(true)), errno));
            assert_eq!(
                refusal(true, errno, Ok(false)).unwrap(),
                Immutability::Unsupported
            );
            // A clear is sent only where the flags read showed the
            // attribute: refused, with nothing read since, it may still be
            // set, so the answer is the error, never Unsupported.
            assert!(matches!(
                refusal(false, errno, Err(errno)),
                Err(SysError::Os {
                    operation: "ioctl(FS_IOC_SETFLAGS), then FS_IOC_GETFLAGS failed",
                    errno: raw,
                }) if raw == errno.raw_os_error()
            ));
            assert_eq!(
                refusal(true, errno, Err(errno)).unwrap(),
                Immutability::Unsupported
            );
        }
        for errno in [Errno::PERM, Errno::ACCESS] {
            assert_eq!(
                refusal(false, errno, Ok(false)).unwrap(),
                Immutability::NotPermitted
            );
        }
        for errno in [Errno::IO, Errno::ROFS, Errno::NOSPC, Errno::DQUOT] {
            for immutable in [false, true] {
                for now in [Ok(immutable), Ok(!immutable), Err(Errno::IO)] {
                    assert!(kept(refusal(immutable, errno, now), errno));
                }
            }
        }
    }

    /// A plain file reads as not immutable, or as no attribute where the
    /// file system has none; a directory is refused (karyos#1087).
    #[cfg(not(miri))]
    #[test]
    #[cfg_attr(miri, ignore = "host syscalls")]
    fn the_immutable_attribute_of_a_file_is_read() {
        let dir = std::env::temp_dir().join(format!("karyos-fs-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("plain");
        std::fs::write(&path, b"x").unwrap();
        assert!(matches!(is_immutable(&path).unwrap(), Some(false) | None));
        assert!(is_immutable(&dir).is_err());
        assert!(is_immutable(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
