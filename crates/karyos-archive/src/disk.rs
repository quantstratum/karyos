// SPDX-License-Identifier: Apache-2.0

//! The file operations of the Archive's stores, behind a trait so that the
//! torn-write and restart tests can crash them at any point.

use std::ffi::OsString;
use std::io;
use std::path::Path;

/// What a path is ([`Disk::kind`], [`Disk::entries`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// Anything else, a symbolic link included.
    Other,
}

impl EntryKind {
    fn of(kind: std::fs::FileType) -> Self {
        if kind.is_file() {
            Self::File
        } else if kind.is_dir() {
            Self::Directory
        } else {
            Self::Other
        }
    }
}

/// The file operations of the Archive's stores.
pub trait Disk {
    /// An open file.
    type File: core::fmt::Debug;

    /// Creates `path` empty, replacing any file there, and opens it.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn create(&mut self, path: &Path) -> io::Result<Self::File>;

    /// Creates `path` empty and opens it, failing with
    /// [`io::ErrorKind::AlreadyExists`] if it exists: never truncates a
    /// file another opener created first. The default checks then
    /// creates, which is atomic only for a disk with one user (the
    /// in-memory test disk); [`StdDisk`] creates exclusively.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::AlreadyExists`], or the operating system's error.
    fn create_new(&mut self, path: &Path) -> io::Result<Self::File> {
        match self.open_read(path) {
            Ok(_) => Err(io::Error::from(io::ErrorKind::AlreadyExists)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.create(path),
            Err(error) => Err(error),
        }
    }

    /// Opens the existing `path` for reading and writing.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn open(&mut self, path: &Path) -> io::Result<Self::File>;

    /// Opens the existing `path` for reading only, so a read-only archive
    /// directory can be replayed.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn open_read(&mut self, path: &Path) -> io::Result<Self::File>;

    /// Writes all of `bytes` at `offset`, extending the file as needed.
    ///
    /// # Errors
    ///
    /// The operating system's error; part of `bytes` may have been written.
    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()>;

    /// Reads exactly `buf.len()` bytes at `offset`.
    ///
    /// # Errors
    ///
    /// The operating system's error, or [`io::ErrorKind::UnexpectedEof`]
    /// past the end of the file.
    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// The length of the file.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn len(&mut self, file: &Self::File) -> io::Result<u64>;

    /// Sets the file's length to `len` bytes: shortened, or extended with
    /// zeros.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()>;

    /// Makes the file's data durable. On Apple targets the standard library
    /// issues `F_FULLFSYNC`, since `fsync` there does not reach stable
    /// storage; on Linux, `fdatasync`.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn sync(&mut self, file: &Self::File) -> io::Result<()>;

    /// Makes the entries of `dir` durable: a file created, renamed or
    /// removed there survives a crash only after this. It syncs the
    /// directory on every unix target (`F_FULLFSYNC` on Apple ones).
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn sync_dir(&mut self, dir: &Path) -> io::Result<()>;

    /// Creates the directory `path`, whose parent exists; one that is there
    /// already is left as it is. Its name is durable only after
    /// [`Disk::sync_dir`] of the parent. A disk where a directory exists as
    /// soon as a path names it has nothing to do, and says so with a body of
    /// its own.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::Unsupported`] by default, else the operating
    /// system's error, also when `path` is another kind of file, a symbolic
    /// link to a directory included.
    fn create_dir(&mut self, path: &Path) -> io::Result<()> {
        let _ = path;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Every entry of `dir` with its kind, for an owner that must know all
    /// that its directory holds, where [`Disk::list`] leaves out a name that
    /// is not UTF-8. An entry that is a link is [`EntryKind::Other`]; `dir`
    /// itself may be one, which [`Disk::kind`] tells. A second hard link to
    /// a file and a mounted directory look like any other.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::Unsupported`] by default, else the operating
    /// system's error.
    fn entries(&mut self, dir: &Path) -> io::Result<Vec<(OsString, EntryKind)>> {
        let _ = dir;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// What `path` is, without following it when it is a link.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::Unsupported`] by default, else the operating
    /// system's error, [`io::ErrorKind::NotFound`] when there is nothing.
    fn kind(&mut self, path: &Path) -> io::Result<EntryKind> {
        let _ = path;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// The names of the files in `dir`.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>>;

    /// Removes `path`.
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn remove(&mut self, path: &Path) -> io::Result<()>;

    /// When `path` was last modified, in ns of UTC (karyos#1093): when a
    /// segment stopped taking writes, which bounds when its range closed.
    ///
    /// # Errors
    ///
    /// The operating system's error; [`io::ErrorKind::Unsupported`] on a
    /// disk that keeps no times, so whatever needs one fails closed.
    fn modified(&mut self, path: &Path) -> io::Result<u64> {
        let _ = path;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Renames `from` to `to`, replacing `to` atomically. The new name is
    /// durable only after [`Disk::sync_dir`].
    ///
    /// # Errors
    ///
    /// The operating system's error.
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()>;

    /// Takes an exclusive advisory lock on `file` for as long as this
    /// handle is open, without waiting: the single-writer ownership of an
    /// append-only file. A disk with no other writer (the in-memory test
    /// disk, a read-only disk) has nothing to exclude.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::WouldBlock`] when the lock is held, by another
    /// handle or for a moment after one closed
    /// ([`karyos_sys::spawn_window`]); otherwise the operating system's
    /// error.
    fn lock(&mut self, file: &Self::File) -> io::Result<()> {
        let _ = file;
        Ok(())
    }

    /// Whether the file at `path` carries the immutable attribute
    /// (Linux's `FS_IMMUTABLE_FL`): `None` where this disk has no such
    /// attribute, as off Linux, on a file system without it, or on a disk
    /// that keeps none (karyos#1407).
    ///
    /// # Errors
    ///
    /// The operating system's error when the attribute cannot be read.
    fn immutable(&mut self, path: &Path) -> io::Result<Option<bool>> {
        let _ = path;
        Ok(None)
    }
}

/// The operating system's files, through the standard library.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdDisk;

impl Disk for StdDisk {
    type File = std::fs::File;

    fn modified(&mut self, path: &Path) -> io::Result<u64> {
        let since = std::fs::metadata(path)?
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?;
        u64::try_from(since.as_nanos()).map_err(io::Error::other)
    }

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
    }

    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
    }

    fn create_new(&mut self, path: &Path) -> io::Result<Self::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
    }

    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        std::fs::OpenOptions::new().read(true).open(path)
    }

    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        use std::os::unix::fs::FileExt as _;
        file.write_all_at(bytes, offset)
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        use std::os::unix::fs::FileExt as _;
        file.read_exact_at(buf, offset)
    }

    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        Ok(file.metadata()?.len())
    }

    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()> {
        file.set_len(len)
    }

    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        file.sync_data()
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        // `fsync` of the directory on Linux; `F_FULLFSYNC` of it on Apple
        // targets, where the standard library issues it for `sync_all`.
        #[cfg(unix)]
        {
            std::fs::File::open(dir)?.sync_all()
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(())
        }
    }

    fn create_dir(&mut self, path: &Path) -> io::Result<()> {
        match std::fs::create_dir(path) {
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && std::fs::symlink_metadata(path)?.is_dir() =>
            {
                Ok(())
            }
            created => created,
        }
    }

    fn entries(&mut self, dir: &Path) -> io::Result<Vec<(OsString, EntryKind)>> {
        std::fs::read_dir(dir)?
            .map(|entry| {
                let entry = entry?;
                let kind = EntryKind::of(entry.file_type()?);
                Ok((entry.file_name(), kind))
            })
            .collect()
    }

    fn kind(&mut self, path: &Path) -> io::Result<EntryKind> {
        Ok(EntryKind::of(std::fs::symlink_metadata(path)?.file_type()))
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            if let Some(name) = entry?.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        Ok(names)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn lock(&mut self, file: &Self::File) -> io::Result<()> {
        // `flock` on unix: held by this open file description, released
        // when the handle is dropped or the process exits.
        file.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => io::Error::from(io::ErrorKind::WouldBlock),
            std::fs::TryLockError::Error(error) => error,
        })
    }

    #[cfg(target_os = "linux")]
    fn immutable(&mut self, path: &Path) -> io::Result<Option<bool>> {
        karyos_sys::fs::is_immutable(path).map_err(|error| {
            let kind = match &error {
                karyos_sys::SysError::Os { errno, .. } => {
                    io::Error::from_raw_os_error(*errno).kind()
                }
                _ => io::ErrorKind::Other,
            };
            io::Error::new(kind, error)
        })
    }
}

/// Another disk, read only: every file opens for reading, and every call
/// that would change a file or a directory fails with
/// [`io::ErrorKind::PermissionDenied`], so a store opened through it is
/// read and never repaired. A sync has nothing to write and succeeds.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReadOnly<D>(pub D);

/// The error of a write through [`ReadOnly`].
fn read_only() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "a read-only disk")
}

impl<D: Disk> Disk for ReadOnly<D> {
    type File = D::File;

    fn create(&mut self, _path: &Path) -> io::Result<Self::File> {
        Err(read_only())
    }

    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        self.0.open_read(path)
    }

    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        self.0.open_read(path)
    }

    fn write_at(&mut self, _file: &Self::File, _offset: u64, _bytes: &[u8]) -> io::Result<()> {
        Err(read_only())
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        self.0.len(file)
    }

    fn set_len(&mut self, _file: &Self::File, _len: u64) -> io::Result<()> {
        Err(read_only())
    }

    fn sync(&mut self, _file: &Self::File) -> io::Result<()> {
        Ok(())
    }

    fn sync_dir(&mut self, _dir: &Path) -> io::Result<()> {
        Ok(())
    }

    fn create_dir(&mut self, _path: &Path) -> io::Result<()> {
        Err(read_only())
    }

    fn entries(&mut self, dir: &Path) -> io::Result<Vec<(OsString, EntryKind)>> {
        self.0.entries(dir)
    }

    fn kind(&mut self, path: &Path) -> io::Result<EntryKind> {
        self.0.kind(path)
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        self.0.list(dir)
    }

    fn remove(&mut self, _path: &Path) -> io::Result<()> {
        Err(read_only())
    }

    fn rename(&mut self, _from: &Path, _to: &Path) -> io::Result<()> {
        Err(read_only())
    }

    fn immutable(&mut self, path: &Path) -> io::Result<Option<bool>> {
        self.0.immutable(path)
    }
}
