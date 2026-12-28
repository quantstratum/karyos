// SPDX-License-Identifier: Apache-2.0

//! Cross-process IPC primitives (Linux): regions and descriptor passing
//! (`quantstratum-docs: karyos/design/ipc-implementation.md`, i1; `quantstratum-docs: karyos/design/ipc-admission.md`).
//!
//! A [`Region`] is one `memfd` that the driver creates, sizes, stamps with a
//! 64-byte header and seals against resizing (`F_SEAL_SHRINK | F_SEAL_GROW
//! | F_SEAL_SEAL`, the "size seals") before any participant sees it. Unlike
//! the local [`crate::mmap::SealedMapping`], it carries no write seal:
//! participants in other processes need writable mappings of it
//! (ADR-0045). A participant attaches a received descriptor only after the
//! exact seals, the exact size and then the header match the record it
//! expects. Every access to the region is an aligned atomic word access
//! through [`AtomicWords`]; no slice or reference to its bytes exists.
//!
//! The transport sends one `SOCK_SEQPACKET` message with at most one
//! descriptor, and receives with a control buffer for exactly one: every
//! received descriptor is owned at once (an [`OwnedFd`], closed on drop),
//! and any violation drops every descriptor of the datagram.
//!
//! Size seals are kernel seals, distinct from the protocol's `Sealed`
//! mapping state (ADR-0013).

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use std::io::{IoSlice, IoSliceMut};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{MemfdFlags, SealFlags};
use rustix::mm::{Advice, MapFlags, ProtFlags};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    sockopt::Timeout,
};

use crate::atomic_view::{AtomicWords, ReadOnlyWords, WORD_BYTES};
use crate::error::SysError;
use crate::mmap::retry_interrupted;

/// Bytes before a region's structure: the 64-byte header, padded to the
/// 128-byte stride (`quantstratum-docs: karyos/design/cnc-primitives.md`).
pub const HEADER_STRIDE: usize = crate::sizing::REGION_HEADER_STRIDE;
/// Words of the header.
const HEADER_WORDS: usize = 8;
/// The first header word of every region: "KARYOS" and a format byte.
pub const REGION_MAGIC: u64 = u64::from_le_bytes(*b"KARYOSr1");

/// The kernel seals a region must carry: exactly these, plus `F_SEAL_EXEC`
/// when the kernel adds it for a non-executable `memfd`.
const SIZE_SEALS: SealFlags = SealFlags::SHRINK
    .union(SealFlags::GROW)
    .union(SealFlags::SEAL);

/// The seals of a region only the driver writes (owner decision Q7, A2;
/// `quantstratum-docs: karyos/design/observability-and-tools.md`, "Read-only
/// views"): the size seals plus `F_SEAL_FUTURE_WRITE`, added after the
/// driver's single writable mapping, so every later mapping is read-only.
const DRIVER_ONLY_SEALS: SealFlags = SIZE_SEALS.union(SealFlags::FUTURE_WRITE);

/// The seal set a read-only attach accepts for a region kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealProfile {
    /// The size seals: a region participants also write.
    Shared,
    /// The size seals and `F_SEAL_FUTURE_WRITE`: a region only the driver
    /// writes (A2).
    DriverOnly,
}

impl SealProfile {
    const fn seals(self) -> SealFlags {
        match self {
            Self::Shared => SIZE_SEALS,
            Self::DriverOnly => DRIVER_ONLY_SEALS,
        }
    }
}

/// What a region holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionKind {
    /// A client's command ring.
    CommandRing,
    /// The broadcast buffer.
    Broadcast,
    /// The counters.
    Counters,
    /// One log buffer generation.
    LogBuffer,
    /// A client's trace journal (`quantstratum-docs:
    /// karyos/design/trace-journal-region.md`): the client writes the
    /// records and the driver writes `consumed`, so the region keeps the
    /// size seals only.
    Journal,
    /// The error log (driver only).
    ErrorLog,
    /// The loss report (driver only).
    LossReport,
    /// The client counters: the driver allocates the cells and each client
    /// writes its own, so the region keeps the size seals only.
    ClientCounters,
    /// The trace mirror (driver only): the journal table and the record
    /// ring the driver fills from the client journals it drains.
    TraceMirror,
    /// A conflation table (driver only): the slots and the update journal
    /// of one conflated stream, which views map read-only.
    ConflationTable,
    /// The guard audit ring (driver only): every guard transition, for
    /// tools (`quantstratum-docs:
    /// karyos/design/management-agent-gap-analysis.md`, M4).
    GuardAudit,
    /// The guard region (driver only): every guard's word, which a client
    /// with a guarded handle maps read-only (`quantstratum-docs:
    /// karyos/design/guards-and-abort.md`, "The binding across processes").
    GuardRegion,
    /// A guarded handle's outcome ring (driver only), which its client
    /// maps read-only.
    OutcomeRing,
    /// A guarded handle's consumed cell: its own client writes the count
    /// and the driver reads it, so the region keeps the size seals only.
    ConsumedCell,
}

impl RegionKind {
    const fn code(self) -> u64 {
        match self {
            Self::CommandRing => 1,
            Self::Broadcast => 2,
            Self::Counters => 3,
            Self::LogBuffer => 4,
            Self::Journal => 5,
            Self::ErrorLog => 6,
            Self::LossReport => 7,
            Self::ClientCounters => 8,
            Self::TraceMirror => 9,
            Self::ConflationTable => 10,
            Self::GuardAudit => 11,
            Self::GuardRegion => 12,
            Self::OutcomeRing => 13,
            Self::ConsumedCell => 14,
        }
    }
}

/// What a region's header says, and what a participant expects of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionRecord {
    /// The driver instance that created it.
    pub instance: u128,
    /// Its id, unique within the driver instance.
    pub region: u64,
    /// What it holds.
    pub kind: RegionKind,
    /// Its mapping generation (log buffers; 0 otherwise).
    pub generation: u64,
    /// The layout version of its structure.
    pub layout: u64,
    /// Bytes of its structure after the header stride: a nonzero multiple
    /// of 128.
    pub structure_length: usize,
}

impl RegionRecord {
    /// The region's total size: the header stride plus the structure.
    fn size(&self) -> Result<usize, SysError> {
        let len = self.structure_length;
        crate::sizing::region_length(len).ok_or(SysError::InvalidRegion { address: 0, len })
    }

    fn header_words(&self) -> [u64; HEADER_WORDS] {
        [
            REGION_MAGIC,
            self.instance as u64,
            (self.instance >> 64) as u64,
            self.region,
            self.kind.code(),
            self.generation,
            self.layout,
            self.structure_length as u64,
        ]
    }
}

/// A mapped region, viewed only as atomic words.
#[derive(Debug)]
pub struct Region {
    base: NonNull<u8>,
    len: usize,
    record: RegionRecord,
    /// The creator keeps the descriptor to pass it; a participant closes it
    /// right after mapping.
    fd: Option<OwnedFd>,
}

// SAFETY: the mapping is process-wide memory, valid from any thread until
// `drop`. `Region` exposes it only through `AtomicWords`, i.e. shared
// references to `AtomicU64`, which are `Send` and `Sync`. No other state is
// shared without synchronization.
unsafe impl Send for Region {}
// SAFETY: see the `Send` impl.
unsafe impl Sync for Region {}

impl Region {
    /// Creates a region for `record` (driver side): a fresh sealable
    /// `memfd` of `128 + structure_length` bytes, mapped shared read-write,
    /// zero-filled, stamped with the header, then size-sealed and checked.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::InvalidRegion`] for an invalid structure length,
    /// [`SysError::SealMismatch`] when the kernel does not apply the size
    /// seals, and [`SysError::Os`] when a system call fails. Everything
    /// acquired before a failure is released.
    pub fn create(record: RegionRecord) -> Result<Self, SysError> {
        let len = record.size()?;
        let file_len =
            u64::try_from(len).map_err(|_| SysError::InvalidRegion { address: 0, len })?;
        let fd = create_memfd()?;
        retry_interrupted(|| rustix::fs::ftruncate(&fd, file_len)).map_err(os("ftruncate"))?;
        let region = Self::map(fd, len, record)?;
        let words = region.words_checked()?;
        for (index, value) in record.header_words().into_iter().enumerate() {
            if let Some(word) = words.get(index) {
                word.store(value, Ordering::Release);
            }
        }
        let Some(fd) = region.fd.as_ref() else {
            return Err(SysError::InvalidRegion { address: 0, len });
        };
        rustix::fs::fcntl_add_seals(fd, SIZE_SEALS).map_err(os("fcntl_add_seals"))?;
        check_seals(fd, SIZE_SEALS)?;
        Ok(region)
    }

    /// Creates a region only the driver writes, in the A2 order of owner
    /// decision Q7: a fresh sealable `memfd` sized for `record`, sealed
    /// against resizing, mapped shared read-write once (the driver's only
    /// writable mapping), zero-filled and stamped with the header, then
    /// sealed with `F_SEAL_FUTURE_WRITE | F_SEAL_SEAL`. Every later mapping
    /// of its descriptor, by clients or tools, can only be read-only.
    ///
    /// # Errors
    ///
    /// As [`Region::create`].
    pub fn create_driver_only(record: RegionRecord) -> Result<Self, SysError> {
        let len = record.size()?;
        let file_len =
            u64::try_from(len).map_err(|_| SysError::InvalidRegion { address: 0, len })?;
        let fd = create_memfd()?;
        retry_interrupted(|| rustix::fs::ftruncate(&fd, file_len)).map_err(os("ftruncate"))?;
        rustix::fs::fcntl_add_seals(&fd, SealFlags::SHRINK | SealFlags::GROW)
            .map_err(os("fcntl_add_seals"))?;
        let region = Self::map(fd, len, record)?;
        let words = region.words_checked()?;
        for (index, value) in record.header_words().into_iter().enumerate() {
            if let Some(word) = words.get(index) {
                word.store(value, Ordering::Release);
            }
        }
        let Some(fd) = region.fd.as_ref() else {
            return Err(SysError::InvalidRegion { address: 0, len });
        };
        rustix::fs::fcntl_add_seals(fd, SealFlags::FUTURE_WRITE | SealFlags::SEAL)
            .map_err(os("fcntl_add_seals"))?;
        check_seals(fd, DRIVER_ONLY_SEALS)?;
        Ok(region)
    }

    /// Attaches a received descriptor (participant side), in the order of
    /// `quantstratum-docs: karyos/design/ipc-admission.md`: the exact size seals, the exact size
    /// for `expected`, one whole mapping followed at once by
    /// `MADV_DONTFORK`, the descriptor closed, then the header compared with
    /// `expected` by atomic loads.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::SealMismatch`], [`SysError::InvalidRegion`] (a
    /// size or header that does not match) or [`SysError::Os`]. The
    /// descriptor is closed and any mapping undone on every error.
    pub fn attach(fd: OwnedFd, expected: RegionRecord) -> Result<Self, SysError> {
        let len = expected.size()?;
        check_seals(&fd, SIZE_SEALS)?;
        let stat = rustix::fs::fstat(&fd).map_err(os("fstat"))?;
        if u64::try_from(stat.st_size).ok() != u64::try_from(len).ok() {
            return Err(SysError::InvalidRegion {
                address: 0,
                len: usize::try_from(stat.st_size).unwrap_or(usize::MAX),
            });
        }
        let mut region = Self::map(fd, len, expected)?;
        // Closed once mapped: the mapping keeps the memory alive.
        region.fd = None;
        let words = region.words_checked()?;
        let matches = expected
            .header_words()
            .into_iter()
            .enumerate()
            .all(|(index, value)| {
                words
                    .get(index)
                    .is_some_and(|word| word.load(Ordering::Acquire) == value)
            });
        if !matches {
            return Err(SysError::InvalidRegion { address: 0, len });
        }
        Ok(region)
    }

    /// Maps `len` bytes of `fd` shared read-write, then advises
    /// `MADV_DONTFORK` before anything else.
    fn map(fd: OwnedFd, len: usize, record: RegionRecord) -> Result<Self, SysError> {
        // SAFETY: a fresh mapping at an address chosen by the kernel (null
        // hint) over `len` bytes of a file whose size is `len` (checked or
        // set by the caller) and, once size-sealed, can never change. It
        // aliases no existing Rust object.
        let raw = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &fd,
                0,
            )
        }
        .map_err(os("mmap"))?;
        let Some(base) = NonNull::new(raw.cast::<u8>()) else {
            // SAFETY: unmaps exactly the range just mapped, which nothing
            // references.
            let _ = unsafe { rustix::mm::munmap(raw, len) };
            return Err(SysError::InvalidRegion { address: 0, len });
        };
        // From here `region` owns the mapping; an early return unmaps it.
        let region = Self {
            base,
            len,
            record,
            fd: Some(fd),
        };
        // SAFETY: advises exactly the range this object maps; the advice
        // changes no contents.
        unsafe { rustix::mm::madvise(raw, len, Advice::LinuxDontFork) }.map_err(os("madvise"))?;
        Ok(region)
    }

    /// The record the region was created or attached for.
    #[inline]
    #[must_use]
    pub fn record(&self) -> RegionRecord {
        self.record
    }

    /// The descriptor to pass to a participant: the creator's only.
    #[must_use]
    pub fn descriptor(&self) -> Option<BorrowedFd<'_>> {
        self.fd.as_ref().map(AsFd::as_fd)
    }

    /// A read-only descriptor of the region for a tool (owner decision Q7,
    /// A1): the creator's descriptor reopened with [`reopen_read_only`].
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Protocol`] for a region without a descriptor (an
    /// attached one), and the errors of [`reopen_read_only`].
    pub fn read_only_descriptor(&self) -> Result<OwnedFd, SysError> {
        let fd = self.descriptor().ok_or(SysError::Protocol {
            reason: "only the creator of a region holds its descriptor",
        })?;
        reopen_read_only(fd)
    }

    /// The region's structure: the words after the header stride.
    #[must_use]
    pub fn structure(&self) -> AtomicWords<'_> {
        match self.words_checked() {
            Ok(words) => words.slice_from(HEADER_STRIDE / WORD_BYTES),
            // `create` or `attach` validated the same region.
            Err(_) => AtomicWords::empty(),
        }
    }

    fn words_checked(&self) -> Result<AtomicWords<'_>, SysError> {
        // SAFETY: `base..base + len` is mapped read-write for as long as
        // `self` lives (unmapped only in `drop`), the backing is size-sealed
        // (or, during `create`, not yet shared and sized exactly `len`), the
        // view borrows `self`, and this process accesses the region only
        // through `AtomicWords`.
        unsafe { AtomicWords::from_raw(self.base.as_ptr(), self.len) }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the range mapped in `map`, once. No view
        // outlives `self`, because every view borrows it.
        let _ = unsafe { rustix::mm::munmap(self.base.as_ptr().cast::<c_void>(), self.len) };
    }
}

/// A region mapped read-only (`PROT_READ`), viewed only through
/// [`ReadOnlyWords`]: nothing in it can store.
#[derive(Debug)]
pub struct ReadOnlyRegion {
    base: NonNull<u8>,
    len: usize,
    record: RegionRecord,
}

// SAFETY: as for `Region`: the mapping is process-wide memory, valid from
// any thread until `drop`, exposed only through load-only atomic views.
unsafe impl Send for ReadOnlyRegion {}
// SAFETY: see the `Send` impl.
unsafe impl Sync for ReadOnlyRegion {}

impl ReadOnlyRegion {
    /// Attaches a received descriptor read-only, in the order of
    /// [`Region::attach`]: exactly the seals of `profile` (plus
    /// `F_SEAL_EXEC`), the exact size for `expected`, one whole `PROT_READ`
    /// shared mapping followed at once by `MADV_DONTFORK`, the descriptor
    /// closed, then the header compared with `expected` by atomic loads.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::SealMismatch`], [`SysError::InvalidRegion`] or
    /// [`SysError::Os`]. The descriptor is closed and any mapping undone on
    /// every error.
    pub fn attach(
        fd: OwnedFd,
        expected: RegionRecord,
        profile: SealProfile,
    ) -> Result<Self, SysError> {
        let len = expected.size()?;
        check_seals(&fd, profile.seals())?;
        let stat = rustix::fs::fstat(&fd).map_err(os("fstat"))?;
        if u64::try_from(stat.st_size).ok() != u64::try_from(len).ok() {
            return Err(SysError::InvalidRegion {
                address: 0,
                len: usize::try_from(stat.st_size).unwrap_or(usize::MAX),
            });
        }
        // SAFETY: a fresh read-only mapping at an address chosen by the
        // kernel over `len` bytes of a size-sealed file of exactly `len`
        // bytes (checked). It aliases no existing Rust object.
        let raw = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                len,
                ProtFlags::READ,
                MapFlags::SHARED,
                &fd,
                0,
            )
        }
        .map_err(os("mmap"))?;
        let Some(base) = NonNull::new(raw.cast::<u8>()) else {
            // SAFETY: unmaps exactly the range just mapped, which nothing
            // references.
            let _ = unsafe { rustix::mm::munmap(raw, len) };
            return Err(SysError::InvalidRegion { address: 0, len });
        };
        // From here `region` owns the mapping; an early return unmaps it.
        let region = Self {
            base,
            len,
            record: expected,
        };
        // SAFETY: advises exactly the range this object maps.
        unsafe { rustix::mm::madvise(raw, len, Advice::LinuxDontFork) }.map_err(os("madvise"))?;
        // Closed once mapped: the mapping keeps the memory alive.
        drop(fd);
        let words = region.words_checked()?;
        let matches = expected
            .header_words()
            .into_iter()
            .enumerate()
            .all(|(index, value)| words.load_acquire(index) == Some(value));
        if !matches {
            return Err(SysError::InvalidRegion { address: 0, len });
        }
        Ok(region)
    }

    /// The record the region was attached for.
    #[inline]
    #[must_use]
    pub fn record(&self) -> RegionRecord {
        self.record
    }

    /// The region's structure: the words after the header stride.
    #[must_use]
    pub fn structure(&self) -> ReadOnlyWords<'_> {
        match self.words_checked() {
            Ok(words) => words.slice_from(HEADER_STRIDE / WORD_BYTES),
            // `attach` validated the same region.
            Err(_) => ReadOnlyWords::empty(),
        }
    }

    fn words_checked(&self) -> Result<ReadOnlyWords<'_>, SysError> {
        // SAFETY: `base..base + len` is mapped readable for as long as
        // `self` lives (unmapped only in `drop`), the backing is
        // size-sealed, the view borrows `self`, and this process accesses
        // the region only through atomic loads.
        unsafe { ReadOnlyWords::from_raw(self.base.as_ptr(), self.len) }
    }
}

impl Drop for ReadOnlyRegion {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the range mapped in `attach`, once. No view
        // outlives `self`, because every view borrows it.
        let _ = unsafe { rustix::mm::munmap(self.base.as_ptr().cast::<c_void>(), self.len) };
    }
}

/// Exactly the `expected` seals, ignoring `F_SEAL_EXEC`.
fn check_seals(fd: &OwnedFd, expected: SealFlags) -> Result<(), SysError> {
    let found = rustix::fs::fcntl_get_seals(fd).map_err(os("fcntl_get_seals"))?;
    if found.difference(SealFlags::EXEC) == expected {
        Ok(())
    } else {
        Err(SysError::SealMismatch {
            expected: expected.bits(),
            found: found.bits(),
        })
    }
}

/// Reopens the file behind `fd` read-only through `/proc/self/fd/<n>` with
/// `O_RDONLY | O_CLOEXEC` (owner decision Q7, A1;
/// `quantstratum-docs: karyos/design/observability-and-tools.md`, Tool
/// attach). The result is a new open file description of the same file:
/// its seals and size are the file's, but the kernel refuses a shared
/// writable mapping of it (`EACCES`), and `mprotect` cannot add write
/// access to a mapping made from it later. The new descriptor is checked
/// to be read-only and to name the same file (`st_dev`, `st_ino`) as `fd`.
///
/// A1 protects against mistakes, not against a deliberate process of the
/// same uid (Q7): a holder of the read-only descriptor can reopen the same
/// path with `O_RDWR` and map a region that has only the size seals (the
/// client counters) writable. For the driver-only regions the A2 seal
/// `F_SEAL_FUTURE_WRITE` is what holds: a writable mapping is refused
/// whatever the descriptor's access mode (review of #129).
///
/// # Errors
///
/// Returns [`SysError::Os`] when `/proc` cannot reopen the file or a check
/// cannot be made, and [`SysError::Protocol`] when the result is not a
/// read-only descriptor of the same file.
pub fn reopen_read_only(fd: BorrowedFd<'_>) -> Result<OwnedFd, SysError> {
    use rustix::fd::AsRawFd;
    use rustix::fs::{Mode, OFlags};
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    let reopened = retry_interrupted(|| {
        rustix::fs::open(
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )
    })
    .map_err(os("open(/proc/self/fd)"))?;
    let flags = rustix::fs::fcntl_getfl(&reopened).map_err(os("fcntl(F_GETFL)"))?;
    if flags.intersection(OFlags::RWMODE) != OFlags::RDONLY {
        return Err(SysError::Protocol {
            reason: "the reopened descriptor is not read-only",
        });
    }
    let original = rustix::fs::fstat(fd).map_err(os("fstat"))?;
    let copy = rustix::fs::fstat(&reopened).map_err(os("fstat"))?;
    if (original.st_dev, original.st_ino) != (copy.st_dev, copy.st_ino) {
        return Err(SysError::Protocol {
            reason: "the reopened descriptor names another file",
        });
    }
    Ok(reopened)
}

fn create_memfd() -> Result<OwnedFd, SysError> {
    let base = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    match rustix::fs::memfd_create("karyos-region", base | MemfdFlags::NOEXEC_SEAL) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::INVAL) => {
            rustix::fs::memfd_create("karyos-region", base).map_err(os("memfd_create"))
        }
        Err(errno) => Err(os("memfd_create")(errno)),
    }
}

fn os(operation: &'static str) -> impl Fn(rustix::io::Errno) -> SysError {
    move |errno| SysError::Os {
        operation,
        errno: errno.raw_os_error(),
    }
}

/// A connected pair of `SOCK_SEQPACKET` Unix sockets, close-on-exec.
///
/// # Errors
///
/// Returns [`SysError::Os`] when `socketpair` fails.
pub fn seqpacket_pair() -> Result<(OwnedFd, OwnedFd), SysError> {
    rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(os("socketpair"))
}

/// Whether a message went out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// The whole message was sent.
    Sent,
    /// The socket is non-blocking and full: nothing was sent; keep the
    /// message and try again later.
    WouldBlock,
}

/// Whether a [`send`] that did not send may succeed if tried again later
/// on the same connection (karyos#1388): the socket's send buffer was full
/// ([`Sent::WouldBlock`], also what an interrupted send past its timeout
/// reports), or the kernel had no memory for the record (`ENOBUFS`,
/// `ENOMEM`). A gone peer (`EPIPE`, `ECONNRESET`) and every other error
/// never do.
#[must_use]
pub fn send_may_succeed_later(sent: &Result<Sent, SysError>) -> bool {
    match sent {
        Ok(Sent::WouldBlock) => true,
        Err(SysError::Os { errno, .. }) => {
            *errno == rustix::io::Errno::NOBUFS.raw_os_error()
                || *errno == rustix::io::Errno::NOMEM.raw_os_error()
        }
        _ => false,
    }
}

/// Sends one message with at most one descriptor.
///
/// A send that a signal interrupts (`EINTR`, which a socket with
/// `SO_SNDTIMEO` gets even under `SA_RESTART`) is sent again while the
/// socket's send timeout has not passed since the first attempt; past it,
/// it is [`Sent::WouldBlock`], as when the kernel's own timeout expires.
/// The timeout is not shortened for a retry, so one call may last up to
/// about twice it. Without a timeout it is sent again until it is not
/// interrupted, as a blocking send would wait anyway.
///
/// # Errors
///
/// Returns [`SysError::Os`] when `sendmsg` fails, and
/// [`SysError::Protocol`] for an empty message (a receiver could not tell
/// it from a shutdown) or when the kernel took only part of the message.
pub fn send(
    socket: BorrowedFd<'_>,
    bytes: &[u8],
    fd: Option<BorrowedFd<'_>>,
) -> Result<Sent, SysError> {
    if bytes.is_empty() {
        return Err(SysError::Protocol {
            reason: "empty message",
        });
    }
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = fd.as_slice();
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(SysError::Protocol {
            reason: "control buffer too small for one descriptor",
        });
    }
    // An interrupted `sendmsg` sent nothing (a seqpacket record goes whole
    // or not at all) and left the control data as it was: it is sent
    // again, within the socket's timeout.
    let start = std::time::Instant::now();
    let mut limit = None;
    let sent = loop {
        match rustix::net::sendmsg(
            socket,
            &[IoSlice::new(bytes)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(rustix::io::Errno::INTR) => {
                match interrupted_within(socket, Timeout::Send, start, &mut limit) {
                    Ok(true) => {}
                    // Past the timeout: what its expiry reports.
                    Ok(false) => break Err(rustix::io::Errno::AGAIN),
                    Err(errno) => return Err(os("getsockopt(SO_SNDTIMEO)")(errno)),
                }
            }
            done => break done,
        }
    };
    match sent {
        Ok(sent) if sent == bytes.len() => Ok(Sent::Sent),
        Ok(_) => Err(SysError::Protocol {
            reason: "partial seqpacket send",
        }),
        Err(rustix::io::Errno::AGAIN) => Ok(Sent::WouldBlock),
        Err(errno) => Err(os("sendmsg")(errno)),
    }
}

/// Whether a call on `socket` that a signal interrupted, first tried at
/// `start`, may be tried again within the socket's `kind` timeout. The
/// timeout is read once, at the first interruption, into `limit`; the
/// fast path never reads it.
fn interrupted_within(
    socket: BorrowedFd<'_>,
    kind: Timeout,
    start: std::time::Instant,
    limit: &mut Option<Option<core::time::Duration>>,
) -> rustix::io::Result<bool> {
    let timeout = match *limit {
        Some(timeout) => timeout,
        None => *limit.insert(rustix::net::sockopt::socket_timeout(socket, kind)?),
    };
    Ok(crate::retry::retry_interrupted_within(
        start.elapsed(),
        timeout,
    ))
}

/// One received message: its length in the caller's buffer and its
/// descriptor, if it carried one.
#[derive(Debug)]
pub struct Received {
    /// Bytes of the message.
    pub len: usize,
    /// The descriptor, owned: dropping it closes it.
    pub fd: Option<OwnedFd>,
}

/// What a receive found.
#[derive(Debug)]
pub enum Recv {
    /// One message.
    Message(Received),
    /// A non-blocking socket has nothing now.
    WouldBlock,
    /// The peer closed the connection (or sent an empty record, which the
    /// protocol never does: [`send`] refuses empty messages, so an empty
    /// record without a descriptor is read as the orderly shutdown it is
    /// indistinguishable from).
    PeerClosed,
}

/// Receives one message into `buffer`, with at most one descriptor.
///
/// A receive that a signal interrupts (`EINTR`, which a socket with
/// `SO_RCVTIMEO` gets even under `SA_RESTART`) is tried again while the
/// socket's receive timeout has not passed since the first attempt; past
/// it, it is [`Recv::WouldBlock`], as when the kernel's own timeout
/// expires. The timeout is not shortened for a retry, so one call may
/// last up to about twice it. Without a timeout it is tried again until
/// it is not interrupted, as a blocking receive would wait anyway.
///
/// # Errors
///
/// Returns [`SysError::Protocol`] for a truncated message or control data,
/// more than one descriptor, or any other control message (every
/// descriptor received in that datagram is closed), and [`SysError::Os`]
/// when `recvmsg` fails.
pub fn recv(socket: BorrowedFd<'_>, buffer: &mut [u8]) -> Result<Recv, SysError> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    // Every descriptor the kernel installed is owned here first, so every
    // return below closes those not handed out.
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut other = false;
    let start = std::time::Instant::now();
    let mut limit = None;
    let message = loop {
        // A fresh control buffer for each attempt. An interrupted
        // `recvmsg` took no record and installed no descriptor, so
        // nothing is lost or left open.
        let mut control = RecvAncillaryBuffer::new(&mut space);
        match rustix::net::recvmsg(
            socket,
            &mut [IoSliceMut::new(buffer)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(message) => {
                for item in control.drain() {
                    match item {
                        RecvAncillaryMessage::ScmRights(received) => fds.extend(received),
                        _ => other = true,
                    }
                }
                break message;
            }
            Err(rustix::io::Errno::INTR) => {
                match interrupted_within(socket, Timeout::Recv, start, &mut limit) {
                    Ok(true) => {}
                    // Past the timeout: what its expiry reports.
                    Ok(false) => return Ok(Recv::WouldBlock),
                    Err(errno) => return Err(os("getsockopt(SO_RCVTIMEO)")(errno)),
                }
            }
            Err(rustix::io::Errno::AGAIN) => return Ok(Recv::WouldBlock),
            Err(errno) => return Err(os("recvmsg")(errno)),
        }
    };
    if message.flags.contains(ReturnFlags::CTRUNC) {
        return Err(SysError::Protocol {
            reason: "truncated control data",
        });
    }
    if message.flags.contains(ReturnFlags::TRUNC) || message.bytes > buffer.len() {
        return Err(SysError::Protocol {
            reason: "truncated message",
        });
    }
    if other {
        return Err(SysError::Protocol {
            reason: "unexpected control message",
        });
    }
    if message.bytes == 0 && fds.is_empty() {
        // An orderly shutdown of the peer.
        return Ok(Recv::PeerClosed);
    }
    let fd = fds.pop();
    if !fds.is_empty() {
        return Err(SysError::Protocol {
            reason: "more than one descriptor",
        });
    }
    Ok(Recv::Message(Received {
        len: message.bytes,
        fd,
    }))
}

/// Whether a receive on `socket` would not block: a message, an error or
/// the peer's close is pending (`poll` with a zero timeout). A tool uses it
/// to notice, without blocking, that the driver closed its connection.
///
/// # Errors
///
/// Returns [`SysError::Os`] when `poll` fails.
pub fn readable(socket: BorrowedFd<'_>) -> Result<bool, SysError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(&socket, PollFlags::IN)];
    let ready = poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(os("poll(socket)"))?;
    Ok(ready > 0
        && fds.iter().any(|fd| {
            fd.revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
        }))
}

/// Whether `socket`'s peer has shut its sending side down or closed
/// (`POLLRDHUP` or `POLLHUP`), checked without waiting: how a 0-byte read
/// is told apart from a 0-byte datagram a live peer sent (karyos#827).
/// A failed `poll` reads as hung up.
#[must_use]
pub fn peer_hung_up(socket: BorrowedFd<'_>) -> bool {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(&socket, PollFlags::RDHUP)];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // A failed poll reads as hung up (the #831 review, point 2): the
    // caller saw end of file, which is then taken as the peer's close, never
    // as up to a budget of empty datagrams from a live peer.
    poll(&mut fds, Some(&zero)).map_or(true, |ready| {
        ready > 0
            && fds
                .iter()
                .any(|fd| fd.revents().intersects(PollFlags::RDHUP | PollFlags::HUP))
    })
}

/// Test hooks over raw descriptors (feature `test-hooks`): probes that the
/// kernel refuses write access to a region's memory.
#[cfg(any(test, feature = "test-hooks"))]
pub mod probe {
    use rustix::fd::BorrowedFd;
    use rustix::mm::{MapFlags, MprotectFlags, ProtFlags};

    use super::os;
    use crate::error::SysError;

    /// The size of the file behind `fd`, as a mapping length.
    fn length(fd: BorrowedFd<'_>) -> Result<usize, SysError> {
        let stat = rustix::fs::fstat(fd).map_err(os("fstat"))?;
        usize::try_from(stat.st_size)
            .ok()
            .filter(|len| *len > 0)
            .ok_or(SysError::InvalidRegion { address: 0, len: 0 })
    }

    /// Tries one shared writable mapping of the whole file behind `fd`:
    /// `Ok(None)` when the kernel grants it (it is unmapped at once,
    /// untouched), `Ok(Some(errno))` with the error it refused it with.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Os`] when `fstat` fails and
    /// [`SysError::InvalidRegion`] for an empty file.
    pub fn writable_mapping(fd: BorrowedFd<'_>) -> Result<Option<i32>, SysError> {
        let len = length(fd)?;
        // SAFETY: a fresh mapping at an address chosen by the kernel (null
        // hint) over the whole file; nothing references it, and it is
        // unmapped below without being accessed.
        let mapped = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                fd,
                0,
            )
        };
        match mapped {
            Ok(raw) => {
                // SAFETY: unmaps exactly the range just mapped, which
                // nothing references.
                let _ = unsafe { rustix::mm::munmap(raw, len) };
                Ok(None)
            }
            Err(errno) => Ok(Some(errno.raw_os_error())),
        }
    }

    /// Maps the whole file behind `fd` shared and read-only, then tries to
    /// add write access with `mprotect`: `Ok(None)` when the kernel grants
    /// it, `Ok(Some(errno))` with the error it refused it with. The mapping
    /// is unmapped, untouched, either way.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Os`] when `fstat` or the read-only mapping
    /// fails, and [`SysError::InvalidRegion`] for an empty file.
    pub fn mprotect_writable(fd: BorrowedFd<'_>) -> Result<Option<i32>, SysError> {
        let len = length(fd)?;
        // SAFETY: as in `writable_mapping`, read-only.
        let raw = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                len,
                ProtFlags::READ,
                MapFlags::SHARED,
                fd,
                0,
            )
        }
        .map_err(os("mmap"))?;
        // SAFETY: changes the protection of exactly the range just mapped,
        // which nothing references.
        let changed =
            unsafe { rustix::mm::mprotect(raw, len, MprotectFlags::READ | MprotectFlags::WRITE) };
        // SAFETY: unmaps exactly the range just mapped, which nothing
        // references.
        let _ = unsafe { rustix::mm::munmap(raw, len) };
        Ok(changed.err().map(rustix::io::Errno::raw_os_error))
    }
}

/// The peer's credentials (`SO_PEERCRED`), cached by the kernel at connect
/// time.
///
/// # Errors
///
/// Returns [`SysError::Os`] when `getsockopt` fails.
pub fn peer_credentials(socket: BorrowedFd<'_>) -> Result<rustix::net::UCred, SysError> {
    rustix::net::sockopt::socket_peercred(socket).map_err(os("getsockopt(SO_PEERCRED)"))
}

/// The file name of the driver's admission socket in its directory.
pub const SOCKET_NAME: &str = "driver.sock";

/// The bytes of path a Unix socket address holds on this platform:
/// `sun_path` less its terminator. The driver's directory and
/// [`SOCKET_NAME`] after it must fit ([`SysError::SocketPath`];
/// karyos#1421).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const SOCKET_PATH_MAX: usize = 107;

/// The bytes of path a Unix socket address holds on this platform:
/// `sun_path` less its terminator. The driver's directory and
/// [`SOCKET_NAME`] after it must fit ([`SysError::SocketPath`];
/// karyos#1421).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const SOCKET_PATH_MAX: usize = 103;

/// The page size the kernel maps and charges a region in: every region is
/// its own `memfd`, so each takes whole pages (R-CORE-34).
#[must_use]
pub fn page_size() -> usize {
    rustix::param::page_size()
}

/// The effective uid of this process.
#[must_use]
pub fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// This process's soft limit of open descriptors (`RLIMIT_NOFILE`);
/// `None` when it is unlimited.
#[must_use]
pub fn descriptor_limit() -> Option<u64> {
    descriptor_limits().0
}

/// This process's soft and hard limits of open descriptors
/// (`RLIMIT_NOFILE`); `None` for an unlimited one. The soft limit may be
/// raised up to the hard one without privilege.
#[must_use]
pub fn descriptor_limits() -> (Option<u64>, Option<u64>) {
    let limits = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    (limits.current, limits.maximum)
}

/// Checks that `path` is a directory (not a symbolic link) owned by this
/// uid with mode `0700`.
fn check_private_dir(path: &std::path::Path) -> Result<(), SysError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path).map_err(io_error("stat(dir)"))?;
    if !metadata.is_dir() || metadata.uid() != own_uid() || metadata.mode() & 0o777 != 0o700 {
        return Err(SysError::Protocol {
            reason: "the socket directory is not a private directory of this uid",
        });
    }
    Ok(())
}

/// Whether `metadata` is a socket of this uid, with any mode.
fn owned_socket(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    metadata.file_type().is_socket() && metadata.uid() == own_uid()
}

/// Whether `metadata` is a socket of this uid with mode `0600`.
fn private_socket(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    owned_socket(metadata) && metadata.mode() & 0o777 == 0o600
}

fn io_error(operation: &'static str) -> impl Fn(std::io::Error) -> SysError {
    move |error| SysError::Os {
        operation,
        errno: error.raw_os_error().unwrap_or(0),
    }
}

/// The address of the socket at `path`, which must fit in one
/// ([`SOCKET_PATH_MAX`]): a longer path is refused here by its length,
/// before any call, so the caller can say which path and what the limit
/// is (karyos#1421).
fn unix_address(path: &std::path::Path) -> Result<rustix::net::SocketAddrUnix, SysError> {
    use std::os::unix::ffi::OsStrExt;
    let length = path.as_os_str().as_bytes().len();
    if length > SOCKET_PATH_MAX {
        return Err(SysError::SocketPath {
            length,
            limit: SOCKET_PATH_MAX,
        });
    }
    rustix::net::SocketAddrUnix::new(path).map_err(os("sockaddr_un"))
}

fn seqpacket(flags: SocketFlags) -> Result<OwnedFd, SysError> {
    rustix::net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None)
        .map_err(os("socket"))
}

/// The driver's admission socket in `dir` (`quantstratum-docs: karyos/design/ipc-admission.md`):
/// the directory is created with mode `0700` if absent and must otherwise
/// be a private directory of this uid; the socket, `0600`, non-blocking
/// and close-on-exec, listens with `backlog`. A socket file of a live
/// driver is never replaced; a socket of this uid that refuses connections
/// is stale, whatever its mode, and removed first; one that its owner may
/// not write to ends the start with an error, unless this runs as root.
///
/// A client that looks meanwhile finds no socket, one that refuses it, or
/// the driver; the socket has its mode from the moment it is at its path
/// (karyos#1626). Starts in the same directory take turns by a `flock` of
/// the directory, held only during this call, so one of them gets the
/// socket and the others find a live driver. The kernel ends the lock of a
/// driver that dies, and what such a driver leaves is a stale socket at
/// most. Nothing else may keep a `flock` of this directory, for example a
/// wrapper that runs the driver under `flock <dir>`: no start gets past it.
///
/// # Errors
///
/// Returns [`SysError::Protocol`] for a directory that is not private, a
/// socket of a live driver, or a directory that something else keeps locked
/// for longer than [`crate::spawn_window::LOCK_SPAWN_WINDOW`],
/// [`SysError::SocketPath`] when the socket's path in `dir` is longer than a
/// socket address holds ([`SOCKET_PATH_MAX`]), and [`SysError::Os`] when a
/// call fails.
pub fn listen(dir: &std::path::Path, backlog: i32) -> Result<OwnedFd, SysError> {
    listen_with(dir, backlog, || {})
}

/// [`listen`], which calls `bound` between the bind and the listen.
fn listen_with(
    dir: &std::path::Path,
    backlog: i32,
    bound: impl FnOnce(),
) -> Result<OwnedFd, SysError> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(io_error("mkdir")(error)),
    }
    check_private_dir(dir)?;
    let path = dir.join(SOCKET_NAME);
    let address = unix_address(&path)?;
    let lock = lock_dir(dir).map_err(|error| {
        // If a driver lives, that is what the caller must know.
        let lives = std::fs::symlink_metadata(&path).is_ok_and(|found| owned_socket(&found))
            && has_listener(&address) == Ok(true);
        if lives { LIVE_DRIVER } else { error }
    })?;
    let listener = remove_stale(&path, &address)
        .and_then(|()| bind_private(&path, &address))
        .and_then(|listener| {
            bound();
            rustix::net::listen(&listener, backlog).map_err(os("listen"))?;
            Ok(listener)
        });
    // Not left to the close: a child that another thread has just spawned
    // shares the descriptor until its exec, and would keep the lock.
    let _ = rustix::fs::flock(&lock, rustix::fs::FlockOperation::Unlock);
    listener
}

/// Takes the `flock` of `dir` that one start at a time holds.
fn lock_dir(dir: &std::path::Path) -> Result<OwnedFd, SysError> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let lock = rustix::fs::open(dir, flags, Mode::empty()).map_err(os("open(dir)"))?;
    crate::spawn_window::retry_held(
        || rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive),
        |errno| {
            matches!(
                *errno,
                rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR
            )
        },
    )
    .map_err(|errno| match errno {
        rustix::io::Errno::WOULDBLOCK => SysError::Protocol {
            reason: "something else keeps the socket directory locked",
        },
        errno => os("flock(dir)")(errno),
    })?;
    Ok(lock)
}

/// Why a start ends that finds a driver at work.
const LIVE_DRIVER: SysError = SysError::Protocol {
    reason: "a live driver holds the socket",
};

/// Whether somebody listens on the socket at `address`.
fn has_listener(address: &rustix::net::SocketAddrUnix) -> Result<bool, SysError> {
    let probe = seqpacket(SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?;
    probe_listener(&probe, address).map_err(os("connect(probe)"))
}

/// Whether somebody listens on the stream socket at `path`. Never waits.
///
/// For the start of `karyos-agent` only (karyos#1640), and not part of the
/// public API: it can change or go without notice.
///
/// # Errors
///
/// The operating system's error, of kind
/// [`NotFound`](std::io::ErrorKind::NotFound) when nothing is at `path`.
#[doc(hidden)]
pub fn stream_has_listener(path: &std::path::Path) -> std::io::Result<bool> {
    let address = rustix::net::SocketAddrUnix::new(path)?;
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let probe = rustix::net::socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
    Ok(probe_listener(&probe, &address)?)
}

/// Connects `probe`, which must not block: a live process with a full
/// backlog then answers `EAGAIN` at once instead of blocking the start.
fn probe_listener(
    probe: &OwnedFd,
    address: &rustix::net::SocketAddrUnix,
) -> Result<bool, rustix::io::Errno> {
    match rustix::net::connect(probe, address) {
        Ok(()) | Err(rustix::io::Errno::AGAIN) => Ok(true),
        Err(rustix::io::Errno::CONNREFUSED) => Ok(false),
        Err(errno) => Err(errno),
    }
}

/// Removes the socket at `path` if nobody listens on it any more. The
/// caller holds the lock of the directory: without it the socket could be
/// one that another start has bound and does not listen on yet.
fn remove_stale(
    path: &std::path::Path,
    address: &rustix::net::SocketAddrUnix,
) -> Result<(), SysError> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error("stat(socket)")(error)),
        Ok(metadata) => {
            // Only a socket of this uid is ever replaced; anything else at
            // the path is left alone. The mode is not compared: a driver
            // from before karyos#1626 could die before it had set it. The
            // look below fails if the owner may not write to the socket.
            if !owned_socket(&metadata) {
                return Err(SysError::Protocol {
                    reason: "the socket path holds something other than a driver socket",
                });
            }
            if has_listener(address)? {
                return Err(LIVE_DRIVER);
            }
            std::fs::remove_file(path).map_err(io_error("unlink(socket)"))?;
        }
    }
    Ok(())
}

/// A socket bound at `path` with mode `0600`, which does not listen yet.
///
/// Linux gives the file that `bind` makes the mode of the socket less the
/// umask (`unix_bind_bsd` in `net/unix/af_unix.c`), so the mode is set on
/// the socket first and the file never has another one. That is what the
/// kernel does, and we found no documentation that promises it. On a kernel
/// that does otherwise, the `chmod` after the bind still gives the mode, only
/// a moment later.
fn bind_private(
    path: &std::path::Path,
    address: &rustix::net::SocketAddrUnix,
) -> Result<OwnedFd, SysError> {
    use std::os::unix::fs::PermissionsExt;
    let listener = seqpacket(SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?;
    let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
    // An error here is no reason to end the start, as the `chmod` follows.
    let _ = rustix::fs::fchmod(&listener, mode);
    rustix::net::bind(&listener, address).map_err(os("bind"))?;
    // On Linux it changes something only under a umask that takes the owner's
    // own bits.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(io_error("chmod(socket)"))?;
    Ok(listener)
}

/// Accepts one pending connection, non-blocking and close-on-exec; `None`
/// when none is pending.
///
/// # Errors
///
/// Returns [`SysError::Os`] when `accept` fails otherwise.
pub fn accept(listener: BorrowedFd<'_>) -> Result<Option<OwnedFd>, SysError> {
    match rustix::net::accept_with(listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
        Ok(socket) => Ok(Some(socket)),
        Err(rustix::io::Errno::AGAIN) => Ok(None),
        Err(errno) => Err(os("accept")(errno)),
    }
}

/// Requests a send buffer (`SO_SNDBUF`) of `bytes` on `socket`. The kernel
/// decides what it keeps (Linux caps the request at `net.core.wmem_max`,
/// doubles it for its bookkeeping and applies its minimum); [`send_buffer`]
/// reads back what it kept.
///
/// # Errors
///
/// Returns [`SysError::Os`] when `setsockopt` fails.
pub fn set_send_buffer(socket: BorrowedFd<'_>, bytes: u32) -> Result<(), SysError> {
    let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
    rustix::net::sockopt::set_socket_send_buffer_size(socket, bytes)
        .map_err(os("setsockopt(SO_SNDBUF)"))
}

/// The send buffer (`SO_SNDBUF`) of `socket`, as the kernel keeps it.
///
/// # Errors
///
/// Returns [`SysError::Os`] when `getsockopt` fails.
pub fn send_buffer(socket: BorrowedFd<'_>) -> Result<usize, SysError> {
    rustix::net::sockopt::socket_send_buffer_size(socket).map_err(os("getsockopt(SO_SNDBUF)"))
}

/// Whether `error`, from [`send`] or [`recv`] on a connected socket, says
/// its peer is gone (`EPIPE` or `ECONNRESET`): the peer closed it, or the
/// peer process is exiting (karyos#827).
#[must_use]
pub fn peer_gone(error: &SysError) -> bool {
    matches!(error, SysError::Os { errno, .. }
        if *errno == rustix::io::Errno::PIPE.raw_os_error()
            || *errno == rustix::io::Errno::CONNRESET.raw_os_error())
}

/// Shuts the receiving side of `socket` down while the descriptor stays
/// open, so its peer's sends fail with `EPIPE` and its own sends still go:
/// how a test stands for a process whose descriptors are closing before
/// its exit is visible (karyos#827).
///
/// # Errors
///
/// Returns [`SysError::Os`] when the call fails.
pub fn shutdown_read(socket: BorrowedFd<'_>) -> Result<(), SysError> {
    rustix::net::shutdown(socket, rustix::net::Shutdown::Read).map_err(os("shutdown"))
}

/// Shuts the sending side of `socket` down while the descriptor stays
/// open, so its peer reads the end of the connection from a live process:
/// how a test stands for a client that closes without exiting
/// (karyos#827).
///
/// # Errors
///
/// Returns [`SysError::Os`] when the call fails.
pub fn shutdown_write(socket: BorrowedFd<'_>) -> Result<(), SysError> {
    rustix::net::shutdown(socket, rustix::net::Shutdown::Write).map_err(os("shutdown"))
}

/// Connects to the driver's admission socket in `dir` (client side,
/// `quantstratum-docs: karyos/design/ipc-admission.md`): the directory must be a private
/// directory of this uid, the socket a socket of this uid with mode
/// `0600`, and the connected peer (`SO_PEERCRED`) this uid. The connection
/// attempt is bounded by `timeout` (a full backlog is retried, never waited
/// on without bound); the socket is then blocking with `timeout` on every
/// receive and send; close-on-exec.
///
/// # Errors
///
/// Returns [`SysError::Protocol`] when a check fails,
/// [`SysError::SocketPath`] when the socket's path in `dir` is longer than
/// a socket address holds ([`SOCKET_PATH_MAX`]), and [`SysError::Os`] when
/// a call fails.
pub fn connect(dir: &std::path::Path, timeout: core::time::Duration) -> Result<OwnedFd, SysError> {
    check_private_dir(dir)?;
    let path = dir.join(SOCKET_NAME);
    // Before the socket is looked for: no driver listens at a path that
    // no address holds, and "no such socket" would hide why (karyos#1421).
    let address = unix_address(&path)?;
    let metadata = std::fs::symlink_metadata(&path).map_err(io_error("stat(socket)"))?;
    if !private_socket(&metadata) {
        return Err(SysError::Protocol {
            reason: "the admission socket is not a socket of this uid with mode 0600",
        });
    }
    // Non-blocking, so a full listen backlog (`EAGAIN`) is retried until
    // `timeout` instead of blocking without bound.
    let socket = seqpacket(SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?;
    let start = std::time::Instant::now();
    loop {
        match rustix::net::connect(&socket, &address) {
            Ok(()) => break,
            Err(rustix::io::Errno::AGAIN) if start.elapsed() < timeout => {
                std::thread::sleep(core::time::Duration::from_millis(1));
            }
            Err(errno) => return Err(os("connect")(errno)),
        }
    }
    rustix::io::ioctl_fionbio(&socket, false).map_err(os("ioctl(FIONBIO)"))?;
    if peer_credentials(socket.as_fd())?.uid.as_raw() != own_uid() {
        return Err(SysError::Protocol {
            reason: "the driver runs as another uid",
        });
    }
    set_timeouts(socket.as_fd(), timeout)?;
    Ok(socket)
}

/// Sets `timeout` on every receive and send of `socket` (`SO_RCVTIMEO`,
/// `SO_SNDTIMEO`): a client's attach waits its own timeout, then its
/// session the call timeout (karyos#851).
///
/// # Errors
///
/// Returns [`SysError::Os`] when a call fails.
pub fn set_timeouts(socket: BorrowedFd<'_>, timeout: core::time::Duration) -> Result<(), SysError> {
    for (kind, operation) in [
        (
            rustix::net::sockopt::Timeout::Recv,
            "setsockopt(SO_RCVTIMEO)",
        ),
        (
            rustix::net::sockopt::Timeout::Send,
            "setsockopt(SO_SNDTIMEO)",
        ),
    ] {
        rustix::net::sockopt::set_socket_timeout(socket, kind, Some(timeout))
            .map_err(os(operation))?;
    }
    Ok(())
}

/// The receive timeout of `socket` (`SO_RCVTIMEO`), `None` for none.
///
/// # Errors
///
/// Returns [`SysError::Os`] when the call fails.
pub fn receive_timeout(socket: BorrowedFd<'_>) -> Result<Option<core::time::Duration>, SysError> {
    rustix::net::sockopt::socket_timeout(socket, rustix::net::sockopt::Timeout::Recv)
        .map_err(os("getsockopt(SO_RCVTIMEO)"))
}

/// A descriptor known to be a pidfd: the client's exit proof
/// (`quantstratum-docs: karyos/design/ipc-admission.md`). Validated once, when it is built, so
/// [`PidFd::exited`] never mistakes another readable descriptor for an
/// exited process.
#[derive(Debug)]
pub struct PidFd {
    fd: OwnedFd,
    pid: i32,
}

impl PidFd {
    /// A pidfd of this process (`pidfd_open(getpid())`), the descriptor a
    /// client passes with `Hello`. Close-on-exec, as every pidfd.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Os`] when `pidfd_open` fails (Linux before 5.3).
    pub fn of_self() -> Result<Self, SysError> {
        let fd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .map_err(os("pidfd_open"))?;
        Self::validate(fd)
    }

    /// A pidfd of process `pid` (test hook: a driver never opens a pidfd by
    /// pid, which could name a reused pid; it validates the one it
    /// receives).
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Os`] when `pidfd_open` fails.
    #[cfg(feature = "test-hooks")]
    pub fn open(pid: i32) -> Result<Self, SysError> {
        let pid = rustix::process::Pid::from_raw(pid).ok_or(SysError::Protocol {
            reason: "not a pid",
        })?;
        let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
            .map_err(os("pidfd_open"))?;
        Self::validate(fd)
    }

    /// Validates a received descriptor as a process pidfd of a process not
    /// yet reaped: its `fdinfo` has a `Pid:` field naming a positive pid,
    /// and it is not a thread pidfd (`PIDFD_THREAD`). A descriptor that is
    /// not a pidfd, a thread pidfd, or one whose process is already reaped
    /// is refused (and closed).
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Os`] when the `fdinfo` cannot be read, and
    /// [`SysError::Protocol`] when the descriptor is not a pidfd or names
    /// no live pid.
    pub fn validate(fd: OwnedFd) -> Result<Self, SysError> {
        let pid = fdinfo_pid(fd.as_fd())?.ok_or(SysError::Protocol {
            reason: "the pidfd names a reaped process",
        })?;
        // A thread pidfd (`PIDFD_THREAD`, Linux 6.9+, stored as `O_EXCL` in
        // the file flags) polls readable when its one thread exits, while
        // the rest of the process and its mappings live on: never an exit
        // proof.
        let flags = rustix::fs::fcntl_getfl(&fd).map_err(os("fcntl(F_GETFL)"))?;
        if flags.contains(rustix::fs::OFlags::EXCL) {
            return Err(SysError::Protocol {
                reason: "a thread pidfd is not a process exit proof",
            });
        }
        Ok(Self { fd, pid })
    }

    /// The pid it named when validated.
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// The descriptor, to pass it.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Whether the process has exited: the pidfd is readable (`poll` with
    /// a zero timeout), which the kernel reports from the exit on, also
    /// while the process is a zombie.
    ///
    /// # Errors
    ///
    /// Returns [`SysError::Os`] when `poll` fails.
    pub fn exited(&self) -> Result<bool, SysError> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        let ready = poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )
        .map_err(os("poll(pidfd)"))?;
        Ok(ready > 0
            && fds
                .iter()
                .any(|fd| fd.revents().intersects(PollFlags::IN | PollFlags::HUP)))
    }
}

/// The pid a pidfd names, from the `Pid:` field of its `fdinfo`: `None`
/// once the process is reaped (the kernel reports `-1`).
fn fdinfo_pid(fd: BorrowedFd<'_>) -> Result<Option<i32>, SysError> {
    use rustix::fd::AsRawFd;
    let path = format!("/proc/self/fdinfo/{}", fd.as_raw_fd());
    let info = std::fs::read_to_string(path).map_err(|error| SysError::Os {
        operation: "read(fdinfo)",
        errno: error.raw_os_error().unwrap_or(0),
    })?;
    let pid = info
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|value| value.trim().parse::<i32>().ok())
        .ok_or(SysError::Protocol {
            reason: "not a pidfd",
        })?;
    Ok((pid > 0).then_some(pid))
}

// Miri cannot execute these system calls.
#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use super::*;
    use rustix::fd::AsRawFd;

    fn record() -> RegionRecord {
        RegionRecord {
            instance: 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00,
            region: 7,
            kind: RegionKind::LogBuffer,
            generation: 2,
            layout: 1,
            structure_length: 4096,
        }
    }

    fn send_two(socket: BorrowedFd<'_>, pair: [BorrowedFd<'_>; 2]) {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&pair)));
        rustix::net::sendmsg(
            socket,
            &[IoSlice::new(b"two")],
            &mut control,
            SendFlags::empty(),
        )
        .unwrap();
    }

    fn pass(region: &Region) -> OwnedFd {
        let (a, b) = seqpacket_pair().unwrap();
        assert_eq!(
            send(a.as_fd(), b"region", region.descriptor()).unwrap(),
            Sent::Sent
        );
        let mut buffer = [0u8; 64];
        let Recv::Message(received) = recv(b.as_fd(), &mut buffer).unwrap() else {
            panic!("no message");
        };
        assert_eq!(&buffer[..received.len], b"region");
        received.fd.unwrap()
    }

    #[test]
    fn a_region_is_created_passed_attached_and_shared() {
        let region = Region::create(record()).unwrap();
        let fd = pass(&region);
        // Received close-on-exec.
        let flags = rustix::io::fcntl_getfd(&fd).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        let attached = Region::attach(fd, record()).unwrap();
        assert!(attached.descriptor().is_none());
        assert_eq!(attached.structure().len(), 4096 / WORD_BYTES);
        region
            .structure()
            .get(3)
            .unwrap()
            .store(42, Ordering::Release);
        assert_eq!(
            attached.structure().get(3).unwrap().load(Ordering::Acquire),
            42
        );
        attached
            .structure()
            .get(9)
            .unwrap()
            .store(7, Ordering::Release);
        assert_eq!(
            region.structure().get(9).unwrap().load(Ordering::Acquire),
            7
        );
    }

    /// A1: a descriptor reopened read-only names the same sealed file,
    /// attaches read-only under the region's own seal profile and reads
    /// what the creator writes, but the kernel refuses a shared writable
    /// mapping of it and write access added later by `mprotect` (`EACCES`),
    /// and a write through it (`EBADF`); for a shared region as for a
    /// driver-only one.
    #[test]
    fn a_reopened_descriptor_is_read_only() {
        for (region, profile) in [
            (Region::create(record()).unwrap(), SealProfile::Shared),
            (
                Region::create_driver_only(record()).unwrap(),
                SealProfile::DriverOnly,
            ),
        ] {
            let fd = region.read_only_descriptor().unwrap();
            let flags = rustix::fs::fcntl_getfl(&fd).unwrap();
            assert_eq!(
                flags.intersection(rustix::fs::OFlags::RWMODE),
                rustix::fs::OFlags::RDONLY
            );
            assert!(
                rustix::io::fcntl_getfd(&fd)
                    .unwrap()
                    .contains(rustix::io::FdFlags::CLOEXEC)
            );
            let errno = rustix::io::Errno::ACCESS.raw_os_error();
            assert_eq!(probe::writable_mapping(fd.as_fd()).unwrap(), Some(errno));
            assert_eq!(probe::mprotect_writable(fd.as_fd()).unwrap(), Some(errno));
            assert_eq!(
                rustix::io::pwrite(&fd, &[1], 200),
                Err(rustix::io::Errno::BADF)
            );
            // Passed like any descriptor, it attaches read-only.
            let (a, b) = seqpacket_pair().unwrap();
            assert_eq!(
                send(a.as_fd(), b"ro", Some(fd.as_fd())).unwrap(),
                Sent::Sent
            );
            drop(fd);
            let mut buffer = [0u8; 8];
            let Recv::Message(received) = recv(b.as_fd(), &mut buffer).unwrap() else {
                panic!("no message");
            };
            let view = ReadOnlyRegion::attach(received.fd.unwrap(), record(), profile).unwrap();
            region
                .structure()
                .get(5)
                .unwrap()
                .store(77, Ordering::Release);
            assert_eq!(view.structure().load_acquire(5), Some(77));
        }
        // The creator's own descriptor of a shared region stays writable:
        // the probe can tell the two apart.
        let shared = Region::create(record()).unwrap();
        assert_eq!(
            probe::writable_mapping(shared.descriptor().unwrap()).unwrap(),
            None
        );
        // An attached region has no descriptor to reopen.
        let attached = Region::attach(pass(&shared), record()).unwrap();
        assert!(matches!(
            attached.read_only_descriptor(),
            Err(SysError::Protocol { .. })
        ));
    }

    /// A deliberate `O_RDWR` reopen through `/proc` defeats A1 alone: a
    /// shared region then maps writable. A driver-only region still refuses
    /// a writable mapping (A2, `EPERM`), which is the real enforcement.
    #[test]
    fn a_read_write_reopen_is_stopped_only_by_the_driver_only_seal() {
        use rustix::fd::AsRawFd;
        use rustix::fs::{Mode, OFlags};
        let reopen_read_write = |fd: BorrowedFd<'_>| {
            rustix::fs::open(
                format!("/proc/self/fd/{}", fd.as_raw_fd()).as_str(),
                OFlags::RDWR | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap()
        };
        let shared = Region::create(record()).unwrap();
        let read_only = shared.read_only_descriptor().unwrap();
        let writable = reopen_read_write(read_only.as_fd());
        assert_eq!(probe::writable_mapping(writable.as_fd()).unwrap(), None);

        let driver_only = Region::create_driver_only(record()).unwrap();
        let read_only = driver_only.read_only_descriptor().unwrap();
        let writable = reopen_read_write(read_only.as_fd());
        assert_eq!(
            probe::writable_mapping(writable.as_fd()).unwrap(),
            Some(rustix::io::Errno::PERM.raw_os_error())
        );
    }

    /// A socket is readable once a message is pending or the peer closed.
    #[test]
    fn readable_reports_a_pending_message_and_a_closed_peer() {
        let (a, b) = seqpacket_pair().unwrap();
        assert!(!readable(b.as_fd()).unwrap());
        assert_eq!(send(a.as_fd(), b"x", None).unwrap(), Sent::Sent);
        assert!(readable(b.as_fd()).unwrap());
        let mut buffer = [0u8; 8];
        assert!(matches!(
            recv(b.as_fd(), &mut buffer).unwrap(),
            Recv::Message(_)
        ));
        assert!(!readable(b.as_fd()).unwrap());
        drop(a);
        wait_for_peer_close(|| readable(b.as_fd()).unwrap());
        assert!(matches!(
            recv(b.as_fd(), &mut buffer).unwrap(),
            Recv::PeerClosed
        ));
    }

    #[test]
    fn a_region_cannot_be_resized_through_any_descriptor() {
        let region = Region::create(record()).unwrap();
        let fd = region.descriptor().unwrap();
        assert_eq!(rustix::fs::ftruncate(fd, 0), Err(rustix::io::Errno::PERM));
        assert_eq!(
            rustix::fs::ftruncate(fd, 1 << 20),
            Err(rustix::io::Errno::PERM)
        );
        let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
        let reopened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        assert!(reopened.set_len(0).is_err());
        assert!(reopened.set_len(1 << 20).is_err());
        assert_eq!(
            rustix::fs::fallocate(&reopened, rustix::fs::FallocateFlags::empty(), 0, 1 << 20),
            Err(rustix::io::Errno::PERM)
        );
        // Writing through a reopen succeeds: outside the isolation boundary
        // (ADR-0045, "What this decision does not yet prove").
        assert!(std::os::unix::fs::FileExt::write_at(&reopened, &[1], 200).is_ok());
    }

    #[test]
    fn attach_rejects_wrong_seals_size_header_and_plain_files() {
        // Missing seals: a bare memfd of the right size.
        let bare =
            rustix::fs::memfd_create("bare", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
                .unwrap();
        rustix::fs::ftruncate(&bare, (HEADER_STRIDE + 4096) as u64).unwrap();
        assert!(matches!(
            Region::attach(bare, record()),
            Err(SysError::SealMismatch { .. })
        ));
        // Extra seal: a write seal as well.
        let sealed =
            rustix::fs::memfd_create("extra", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
                .unwrap();
        rustix::fs::ftruncate(&sealed, (HEADER_STRIDE + 4096) as u64).unwrap();
        rustix::fs::fcntl_add_seals(&sealed, SIZE_SEALS | SealFlags::WRITE).unwrap();
        assert!(matches!(
            Region::attach(sealed, record()),
            Err(SysError::SealMismatch { .. })
        ));
        // Wrong size for the record.
        let region = Region::create(record()).unwrap();
        let larger = RegionRecord {
            structure_length: 8192,
            ..record()
        };
        assert!(matches!(
            Region::attach(pass(&region), larger),
            Err(SysError::InvalidRegion { .. })
        ));
        // Same size and seals, another region: caught by the header.
        for other in [
            RegionRecord {
                region: 8,
                ..record()
            },
            RegionRecord {
                generation: 3,
                ..record()
            },
            RegionRecord {
                kind: RegionKind::Broadcast,
                ..record()
            },
            RegionRecord {
                instance: 1,
                ..record()
            },
            RegionRecord {
                layout: 2,
                ..record()
            },
        ] {
            assert!(matches!(
                Region::attach(pass(&region), other),
                Err(SysError::InvalidRegion { .. })
            ));
        }
        // A plain file cannot carry seals.
        let file = std::fs::File::open("/proc/self/stat").unwrap();
        assert!(Region::attach(OwnedFd::from(file), record()).is_err());
        // Invalid structure lengths.
        for structure_length in [0, 100, 4097] {
            assert!(matches!(
                Region::create(RegionRecord {
                    structure_length,
                    ..record()
                }),
                Err(SysError::InvalidRegion { .. })
            ));
        }
    }

    #[test]
    fn the_transport_accepts_zero_or_one_descriptor_and_rejects_the_rest() {
        let region = Region::create(record()).unwrap();
        let other = Region::create(RegionRecord {
            region: 8,
            ..record()
        })
        .unwrap();
        let (a, b) = seqpacket_pair().unwrap();
        let mut buffer = [0u8; 16];
        // No descriptor.
        assert_eq!(send(a.as_fd(), b"hello", None).unwrap(), Sent::Sent);
        let Recv::Message(plain) = recv(b.as_fd(), &mut buffer).unwrap() else {
            panic!("no message");
        };
        assert_eq!((plain.len, plain.fd.is_none()), (5, true));
        // An empty message is refused before sending.
        assert!(matches!(
            send(a.as_fd(), b"", None),
            Err(SysError::Protocol { .. })
        ));
        // Two descriptors in one message: rejected, both closed.
        send_two(
            a.as_fd(),
            [region.descriptor().unwrap(), other.descriptor().unwrap()],
        );
        assert!(matches!(
            recv(b.as_fd(), &mut buffer),
            Err(SysError::Protocol { .. })
        ));
        // A message longer than the buffer: rejected, its descriptor closed.
        assert_eq!(
            send(a.as_fd(), &[9u8; 64], region.descriptor()).unwrap(),
            Sent::Sent
        );
        assert!(matches!(
            recv(b.as_fd(), &mut buffer),
            Err(SysError::Protocol { .. })
        ));
        // Nothing queued on a non-blocking socket, then the peer closes:
        // two different outcomes.
        rustix::io::ioctl_fionbio(&b, true).unwrap();
        assert!(matches!(
            recv(b.as_fd(), &mut buffer).unwrap(),
            Recv::WouldBlock
        ));
        drop(a);
        wait_for_peer_close(|| match recv(b.as_fd(), &mut buffer).unwrap() {
            Recv::PeerClosed => true,
            Recv::WouldBlock => false,
            other => panic!("unexpected {other:?}"),
        });
        assert!(matches!(
            recv(b.as_fd(), &mut buffer).unwrap(),
            Recv::PeerClosed
        ));
    }

    /// Polls `closed` until it reports the peer's close, within 10 s.
    ///
    /// Dropping one end does not always close it at once: a test of this
    /// process that spawns a child forks it with a copy of every open
    /// descriptor, and the copy of the dropped end lives until the child
    /// execs (karyos#1067). The close is then seen a moment later.
    fn wait_for_peer_close(mut closed: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !closed() {
            assert!(
                std::time::Instant::now() < deadline,
                "the peer's close was never seen"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn a_full_non_blocking_socket_reports_would_block() {
        let (a, _b) = seqpacket_pair().unwrap();
        rustix::io::ioctl_fionbio(&a, true).unwrap();
        // A host may raise wmem_default far past what 10_000 sends fill.
        rustix::net::sockopt::set_socket_send_buffer_size(&a, 4096).unwrap();
        let message = [0u8; 4096];
        let mut outcome = Sent::Sent;
        for _ in 0..10_000 {
            outcome = send(a.as_fd(), &message, None).unwrap();
            if outcome == Sent::WouldBlock {
                break;
            }
        }
        assert_eq!(outcome, Sent::WouldBlock);
    }

    #[test]
    fn peer_credentials_name_this_process() {
        let (a, _b) = seqpacket_pair().unwrap();
        let credentials = peer_credentials(a.as_fd()).unwrap();
        assert_eq!(
            credentials.pid.as_raw_nonzero().get().cast_unsigned(),
            std::process::id()
        );
        let owner = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        assert_eq!(credentials.uid.as_raw(), owner);
    }

    #[test]
    fn a_pidfd_names_its_process_until_it_exits() {
        let own = PidFd::of_self().unwrap();
        assert_eq!(own.pid(), rustix::process::getpid().as_raw_nonzero().get());
        assert!(!own.exited().unwrap());

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let child_pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let open = || {
            rustix::process::pidfd_open(child_pid, rustix::process::PidfdFlags::empty()).unwrap()
        };
        let pidfd = PidFd::validate(open()).unwrap();
        assert_eq!(pidfd.pid(), child_pid.as_raw_nonzero().get());
        assert!(!pidfd.exited().unwrap());
        child.kill().unwrap();
        // Exited is reported from the exit on, before and after the reap.
        while !pidfd.exited().unwrap() {
            std::thread::yield_now();
        }
        let zombie = open();
        child.wait().unwrap();
        assert!(pidfd.exited().unwrap());
        // A pidfd whose process is reaped is refused at validation.
        assert!(matches!(
            PidFd::validate(zombie),
            Err(SysError::Protocol { .. })
        ));
    }

    #[test]
    fn a_readable_descriptor_that_is_not_a_pidfd_is_refused() {
        // A memfd polls readable: it must never pass as an exited pidfd.
        let region = Region::create(record()).unwrap();
        let fd = region.descriptor().unwrap().try_clone_to_owned().unwrap();
        assert!(matches!(
            PidFd::validate(fd),
            Err(SysError::Protocol { .. })
        ));
    }

    #[test]
    fn a_thread_pidfd_is_refused() {
        // `PIDFD_THREAD` is `O_EXCL` (Linux 6.9+); older kernels refuse the
        // flag at `pidfd_open`, and then there is nothing to validate.
        let thread = rustix::process::PidfdFlags::from_bits_retain(rustix::fs::OFlags::EXCL.bits());
        match rustix::process::pidfd_open(rustix::process::getpid(), thread) {
            Ok(fd) => assert!(matches!(
                PidFd::validate(fd),
                Err(SysError::Protocol { .. })
            )),
            Err(errno) => assert_eq!(errno, rustix::io::Errno::INVAL),
        }
        // A process pidfd of the same process carries no such flag.
        assert!(PidFd::of_self().is_ok());
    }

    fn private_dir() -> std::path::PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("karyos-ipc-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    #[test]
    fn a_client_connects_to_the_listening_socket() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_dir().join("driver");
        let listener = listen(&dir, 8).unwrap();
        assert_eq!(
            std::fs::metadata(dir.join(SOCKET_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(accept(listener.as_fd()).unwrap().is_none());
        let client = connect(&dir, core::time::Duration::from_secs(1)).unwrap();
        let server = accept(listener.as_fd()).unwrap().unwrap();
        assert_eq!(send(client.as_fd(), b"hi", None).unwrap(), Sent::Sent);
        let mut buffer = [0u8; 8];
        assert!(matches!(
            recv(server.as_fd(), &mut buffer).unwrap(),
            Recv::Message(_)
        ));
        // A second driver cannot take a live socket.
        assert!(matches!(listen(&dir, 8), Err(SysError::Protocol { .. })));
        // A stale socket file (no listener) is replaced. Another test that
        // spawns a process can hold a copy of the listener between its fork
        // and exec (close-on-exec acts only at exec), so retry briefly.
        drop(listener);
        let start = std::time::Instant::now();
        let again = loop {
            match listen(&dir, 8) {
                Ok(again) => break again,
                Err(_) if start.elapsed() < core::time::Duration::from_secs(2) => {
                    std::thread::yield_now();
                }
                Err(error) => panic!("{error:?}"),
            }
        };
        drop(connect(&dir, core::time::Duration::from_secs(1)).unwrap());
        assert!(accept(again.as_fd()).unwrap().is_some());
    }

    /// `listen`, tried again while a child that another test spawns holds a
    /// copy of a listener that this test has closed.
    fn listen_again(dir: &std::path::Path) -> OwnedFd {
        let start = std::time::Instant::now();
        loop {
            match listen(dir, 64) {
                Ok(listener) => return listener,
                Err(error) => assert!(start.elapsed().as_secs() < 5, "{error:?}"),
            }
            std::thread::yield_now();
        }
    }

    /// Waits until nobody listens on the socket in `dir`, which stays there as
    /// a stale one, after this test has closed its listener. A child that
    /// another test spawns holds a copy of the listener until its exec, and a
    /// start meanwhile is right to find a live driver. With no listener left
    /// in this process no later child gets a copy (karyos#1675).
    fn wait_until_stale(dir: &std::path::Path) {
        let address = unix_address(&dir.join(SOCKET_NAME)).unwrap();
        let start = std::time::Instant::now();
        while has_listener(&address).unwrap() {
            assert!(start.elapsed().as_secs() < 10, "somebody still listens");
            std::thread::sleep(core::time::Duration::from_micros(100));
        }
    }

    /// karyos#1626: the socket has its mode as soon as it is at its path,
    /// without the `chmod` that comes after.
    #[test]
    fn a_bound_socket_has_its_mode_before_anything_changes_the_file() {
        use std::os::unix::fs::MetadataExt;
        let path = private_dir().join(SOCKET_NAME);
        let socket = seqpacket(SocketFlags::CLOEXEC).unwrap();
        rustix::fs::fchmod(&socket, rustix::fs::Mode::from_raw_mode(0o600)).unwrap();
        rustix::net::bind(&socket, &unix_address(&path).unwrap()).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }

    /// karyos#1626: a client that tries all the time while drivers start and
    /// go finds no socket, one that refuses, or a driver.
    #[test]
    fn a_client_that_tries_during_a_start_never_sees_a_wrong_mode() {
        use std::sync::atomic::AtomicBool;
        /// Ends the clients also when a start fails: the scope waits for
        /// them, so the test would otherwise run on instead of failing.
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let dir = private_dir();
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let end = Done(&done);
            let clients: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let mut connected = 0_u32;
                        while !done.load(Ordering::Relaxed) {
                            match connect(&dir, core::time::Duration::from_secs(5)) {
                                Ok(_) => connected += 1,
                                Err(SysError::Os { errno, .. })
                                    if errno == rustix::io::Errno::NOENT.raw_os_error()
                                        || errno
                                            == rustix::io::Errno::CONNREFUSED.raw_os_error() => {}
                                Err(error) => return Err(error),
                            }
                        }
                        Ok(connected)
                    })
                })
                .collect();
            for _ in 0..500 {
                let listener = listen_again(&dir);
                for _ in 0..8 {
                    while accept(listener.as_fd()).unwrap().is_some() {}
                    std::thread::yield_now();
                }
            }
            drop(end);
            let connected: u32 = clients
                .into_iter()
                .map(|client| client.join().unwrap().unwrap())
                .sum();
            assert!(connected > 0, "no client ever met a driver");
        });
    }

    /// karyos#1626: of several starts at the same time one gets the socket,
    /// with and without a stale one, and clients reach that one.
    #[test]
    fn starts_at_the_same_time_end_with_one_driver() {
        for _ in 0..200 {
            let dir = private_dir();
            for _ in 0..2 {
                let ready = std::sync::Barrier::new(4);
                let started: Vec<_> = std::thread::scope(|scope| {
                    let starts: Vec<_> = (0..4)
                        .map(|_| {
                            scope.spawn(|| {
                                ready.wait();
                                listen(&dir, 8)
                            })
                        })
                        .collect();
                    starts
                        .into_iter()
                        .map(|start| start.join().unwrap())
                        .collect()
                });
                let mut drivers = Vec::new();
                for start in started {
                    match start {
                        Ok(listener) => drivers.push(listener),
                        Err(error) => assert_eq!(
                            error,
                            SysError::Protocol {
                                reason: "a live driver holds the socket"
                            }
                        ),
                    }
                }
                assert_eq!(drivers.len(), 1);
                let _client = connect(&dir, core::time::Duration::from_secs(1)).unwrap();
                assert!(accept(drivers[0].as_fd()).unwrap().is_some());
                drop(drivers);
                // The next round finds the stale socket.
                wait_until_stale(&dir);
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// karyos#1626: a start works after a driver that died at any point of
    /// its own start, also one from before the socket had its mode at once.
    #[test]
    fn a_start_works_after_a_driver_that_died_at_any_point_of_its_own() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_dir();
        let path = dir.join(SOCKET_NAME);
        let address = unix_address(&path).unwrap();
        let works = || {
            let listener = listen_again(&dir);
            drop(connect(&dir, core::time::Duration::from_secs(1)).unwrap());
            assert!(accept(listener.as_fd()).unwrap().is_some());
            drop(listener);
            wait_until_stale(&dir);
        };
        // With the lock, before and after the stale socket is removed.
        drop(lock_dir(&dir).unwrap());
        works();
        drop(lock_dir(&dir).unwrap());
        remove_stale(&path, &address).unwrap();
        works();
        // After the bind, with this mode and with those that a umask of
        // `0022` and of `0` gave before.
        for mode in [0o600, 0o755, 0o777] {
            let _ = std::fs::remove_file(&path);
            drop(bind_private(&path, &address).unwrap());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            works();
        }
        // After the listen, with the lock.
        let lock = lock_dir(&dir).unwrap();
        remove_stale(&path, &address).unwrap();
        let listener = bind_private(&path, &address).unwrap();
        rustix::net::listen(&listener, 8).unwrap();
        drop((listener, lock));
        works();
    }

    /// karyos#1626: a start waits for another one that is in the middle, and
    /// does not take its socket for a stale one. It gives up after a bound.
    #[test]
    fn a_start_never_removes_the_socket_of_one_in_the_middle() {
        let dir = private_dir();
        let path = dir.join(SOCKET_NAME);
        let lock = lock_dir(&dir).unwrap();
        let bound = bind_private(&path, &unix_address(&path).unwrap()).unwrap();
        assert_eq!(
            listen(&dir, 8).unwrap_err(),
            SysError::Protocol {
                reason: "something else keeps the socket directory locked"
            }
        );
        rustix::net::listen(&bound, 8).unwrap();
        drop(lock);
        drop(connect(&dir, core::time::Duration::from_secs(1)).unwrap());
        assert!(accept(bound.as_fd()).unwrap().is_some());
    }

    /// karyos#1626: a start has the lock from before its bind until it
    /// listens, so a second one waits and then finds a live driver.
    #[test]
    fn a_second_start_waits_until_the_first_one_listens() {
        let dir = private_dir();
        let (ended, end) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let first = listen_with(&dir, 8, || {
                scope.spawn(|| ended.send(listen(&dir, 8)).unwrap());
                let early = end.recv_timeout(core::time::Duration::from_millis(200));
                assert!(early.is_err(), "the second start did not wait");
            })
            .unwrap();
            let second = end.recv_timeout(core::time::Duration::from_secs(10));
            assert_eq!(second.unwrap().unwrap_err(), LIVE_DRIVER);
            drop(connect(&dir, core::time::Duration::from_secs(1)).unwrap());
            assert!(accept(first.as_fd()).unwrap().is_some());
        });
    }

    /// karyos#1626: a start that does not get the lock still says that a
    /// driver lives, if one does.
    #[test]
    fn a_live_driver_is_named_also_when_the_directory_stays_locked() {
        let dir = private_dir();
        let _listener = listen(&dir, 8).unwrap();
        let _lock = lock_dir(&dir).unwrap();
        assert_eq!(listen(&dir, 8).unwrap_err(), LIVE_DRIVER);
    }

    #[test]
    fn modes_and_owners_are_checked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_dir();
        let listener = listen(&dir, 8).unwrap();
        let socket = dir.join(SOCKET_NAME);
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            connect(&dir, core::time::Duration::from_secs(1)),
            Err(SysError::Protocol { .. })
        ));
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            connect(&dir, core::time::Duration::from_secs(1)),
            Err(SysError::Protocol { .. })
        ));
        drop(listener);
        assert!(matches!(listen(&dir, 8), Err(SysError::Protocol { .. })));
    }

    /// A private directory whose socket path is `length` bytes long, or
    /// `None` when the temporary directory's own path leaves no room for
    /// a name of this test's.
    fn dir_with_socket_path(length: usize) -> Option<std::path::PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        let base = private_dir();
        std::fs::remove_dir(&base).unwrap();
        let parent = base.parent().unwrap().as_os_str().as_bytes().len();
        let mut name = base.file_name().unwrap().to_str().unwrap().to_owned();
        // <parent>/<name>/driver.sock
        let room = length.checked_sub(parent + 1 + 1 + SOCKET_NAME.len())?;
        let pad = room.checked_sub(name.len())?;
        name.push_str(&"x".repeat(pad));
        let dir = base.with_file_name(name);
        assert_eq!(dir.join(SOCKET_NAME).as_os_str().as_bytes().len(), length);
        Some(dir)
    }

    /// karyos#1421: the driver's socket path must fit in a socket
    /// address. A path of exactly the bytes one holds listens and
    /// connects; one byte more is refused by both with the length and
    /// the limit, not with a bare `ENAMETOOLONG` from the listener and
    /// "no such socket" from the client.
    #[test]
    fn a_socket_path_longer_than_an_address_holds_is_refused_with_its_length() {
        let (Some(at), Some(past)) = (
            dir_with_socket_path(SOCKET_PATH_MAX),
            dir_with_socket_path(SOCKET_PATH_MAX + 1),
        ) else {
            panic!(
                "the temporary directory {} is too long for this test: it needs a socket path of {} bytes under it",
                std::env::temp_dir().display(),
                SOCKET_PATH_MAX
            );
        };
        let timeout = core::time::Duration::from_secs(5);
        let listener = listen(&at, 8).unwrap();
        let client = connect(&at, timeout).unwrap();
        drop((client, listener));

        let refused = SysError::SocketPath {
            length: SOCKET_PATH_MAX + 1,
            limit: SOCKET_PATH_MAX,
        };
        assert_eq!(listen(&past, 8).unwrap_err(), refused);
        // The listener made the directory before it refused the path.
        assert!(past.is_dir());
        assert_eq!(connect(&past, timeout).unwrap_err(), refused);
        assert_eq!(
            refused.to_string(),
            format!(
                "the socket path is {} bytes long and a Unix socket address holds {SOCKET_PATH_MAX}",
                SOCKET_PATH_MAX + 1
            )
        );
        for dir in [at, past] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// karyos#1421: only a path longer than an address holds is
    /// [`SysError::SocketPath`]; any other refusal of the address, here a
    /// NUL inside the path, stays [`SysError::Os`] of `sockaddr_un` with
    /// its own errno, as it was.
    #[test]
    fn an_address_refused_for_another_reason_keeps_its_os_error() {
        assert_eq!(
            unix_address(std::path::Path::new("/tmp/karyos\0driver.sock")).unwrap_err(),
            SysError::Os {
                operation: "sockaddr_un",
                errno: rustix::io::Errno::INVAL.raw_os_error(),
            }
        );
        // The length is checked first: a path both too long and with a NUL
        // is refused by its length.
        let long = format!("/{}\0", "x".repeat(SOCKET_PATH_MAX));
        assert_eq!(
            unix_address(std::path::Path::new(&long)).unwrap_err(),
            SysError::SocketPath {
                length: SOCKET_PATH_MAX + 2,
                limit: SOCKET_PATH_MAX,
            }
        );
        assert!(
            unix_address(&std::path::Path::new("/").join("x".repeat(SOCKET_PATH_MAX - 1))).is_ok()
        );
    }

    #[test]
    fn listen_never_replaces_what_is_not_a_driver_socket() {
        let dir = private_dir();
        let path = dir.join(SOCKET_NAME);
        std::fs::write(&path, b"not a socket").unwrap();
        assert!(matches!(listen(&dir, 8), Err(SysError::Protocol { .. })));
        assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
    }

    #[test]
    fn a_full_backlog_bounds_connect_and_the_start_probe() {
        let dir = private_dir();
        let listener = listen(&dir, 0).unwrap();
        let timeout = core::time::Duration::from_millis(100);
        // Never accepted: the backlog fills, then connect gives up in time.
        let mut held = Vec::new();
        let start = std::time::Instant::now();
        loop {
            match connect(&dir, timeout) {
                Ok(socket) => held.push(socket),
                Err(_) => break,
            }
            assert!(held.len() < 64, "the backlog never filled");
        }
        assert!(start.elapsed() < core::time::Duration::from_secs(5));
        // A second driver's start probe answers at once.
        let probe = std::time::Instant::now();
        assert!(matches!(listen(&dir, 8), Err(SysError::Protocol { .. })));
        assert!(probe.elapsed() < core::time::Duration::from_secs(1));
        drop(listener);
    }

    /// REVIEWER-02: a blocking `recv` that a signal interrupts is called
    /// again and returns the message sent after the signals. The socket has
    /// `SO_RCVTIMEO`, as a client's does, so `recvmsg` fails with `EINTR`
    /// even though `signal` installs the handler with `SA_RESTART`.
    #[test]
    fn a_signal_does_not_fail_a_blocking_recv() {
        use core::ffi::c_int;
        use core::sync::atomic::AtomicUsize;
        use std::os::unix::thread::{JoinHandleExt, RawPthread};

        static DELIVERED: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn count(_signal: c_int) {
            DELIVERED.fetch_add(1, Ordering::Relaxed);
        }
        // The C library std links; no crate is needed for two calls.
        unsafe extern "C" {
            fn signal(signal: c_int, handler: extern "C" fn(c_int)) -> usize;
            fn pthread_kill(thread: RawPthread, signal: c_int) -> c_int;
        }
        let usr1 = rustix::process::Signal::USR1.as_raw();
        // SAFETY: the handler only adds to an atomic, which is
        // async-signal-safe; no other test uses SIGUSR1.
        let previous = unsafe { signal(usr1, count) };
        assert_ne!(previous, usize::MAX, "SIG_ERR");

        let (a, b) = seqpacket_pair().unwrap();
        let timeout = core::time::Duration::from_secs(10);
        rustix::net::sockopt::set_socket_timeout(
            &b,
            rustix::net::sockopt::Timeout::Recv,
            Some(timeout),
        )
        .unwrap();
        let (done, result) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            let mut buffer = [0u8; 16];
            let received = recv(b.as_fd(), &mut buffer).map(|received| match received {
                Recv::Message(message) => buffer[..message.len].to_vec(),
                other => panic!("{other:?}"),
            });
            done.send(received).unwrap();
        });
        let thread = receiver.as_pthread_t();
        // Signals while the receiver blocks; any one of them interrupts it.
        for _ in 0..50 {
            // SAFETY: `thread` is the receiver, not joined until below, so
            // its id stays valid.
            let _ = unsafe { pthread_kill(thread, usr1) };
            std::thread::sleep(core::time::Duration::from_millis(2));
        }
        assert!(DELIVERED.load(Ordering::Relaxed) > 0, "no signal arrived");
        // Still blocked: an interrupted receive must not have returned.
        if let Ok(early) = result.try_recv() {
            panic!("recv returned before the message: {early:?}");
        }
        assert_eq!(send(a.as_fd(), b"after", None).unwrap(), Sent::Sent);
        let received = result.recv_timeout(timeout).unwrap();
        assert_eq!(received.unwrap(), b"after");
        receiver.join().unwrap();
    }
}
