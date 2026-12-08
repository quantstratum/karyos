// SPDX-License-Identifier: Apache-2.0

//! The segment store of one recording (quantstratum-docs:
//! karyos/design/archive-gap-analysis.md, A2; SPEC §8.1, ADR-0023).
//!
//! - **Layout.** A recording's stream positions are kept in segment files
//!   of `segment_length` bytes, a checked multiple of the term length. The
//!   segment of position `p` starts at `p - p % segment_length`, and `p` is
//!   at that offset in its file, so the frames sit as in the log and a
//!   replay reads by position. Each segment `<recording>-<base>.seg` has an
//!   index `<recording>-<base>.idx`: a header, then one entry per write,
//!   each with the CRC-32C of the written range and its own.
//! - **Positions.** `written` is the end of the last indexed write.
//!   `durable` covers the data and the index both: a sync makes the data
//!   durable, then the index, and only then advances `durable` to the
//!   `written` it started from. A new segment's files and their directory
//!   entries are durable before anything in it is written.
//! - **Policies.** No sync; sync per segment (a finished segment, on the
//!   append that rolls past it, and the close); or sync when
//!   [`SegmentStore::tick`] finds the interval passed, a finished segment
//!   included (its files stay open until then, so no sync runs on the
//!   write path; a roll past four waiting segments syncs them inline). An explicit [`SegmentStore::sync`] is always possible;
//!   under no sync it cannot cover a segment finished without one, so
//!   `durable` stays. Under every policy, the append that rolls into a new
//!   segment creates its files and syncs them and their directory entries:
//!   that write-path latency is the price of a durable segment start.
//! - **Recovery.** [`SegmentStore::recover`] walks the indexes in order and
//!   stops at the first entry that is torn, whose own CRC fails, that does
//!   not continue the previous one, or whose data does not match its CRC.
//!   The index is cut there, the data file shortened, later segments
//!   dropped and the cut reported; everything kept is synced, so `durable`
//!   equals `written` afterwards. A write the index does not cover was
//!   never `written`, so a torn write is never read back. The data file is
//!   shortened to `written`, so no stale byte past it lingers.
//! - **Verification.** [`SegmentStore::verify`] reports what recovery
//!   would do, as a [`RecoveryPlan`] (the kept segment and extent, the
//!   cut, the segments removed and why), without changing anything: it
//!   lists, opens for reading and reads. `recover` applies the same scan's
//!   plan, so the two never disagree; a refusal is the same error from
//!   both.
//! - **Truncation.** [`SegmentStore::truncate`] cuts the recording at the
//!   end of a write: it syncs everything, writes an invalid entry right
//!   after the last write kept and syncs it (from then on recovery cuts
//!   there and removes every later segment unread), then shortens the
//!   data file, removes the later segments and drops the invalid entry.
//!   A crash inside recovers either as before or at the cut.
//! - **Purge.** [`SegmentStore::purge_before`] moves the recording's start
//!   forward to a write boundary, for a log that compacts its prefix, and
//!   drops the whole segments below the new start's. The new start, the
//!   floor, is replaced atomically in its own file, `<recording>.floor`
//!   (written, synced, renamed, its directory synced), before any segment
//!   is removed; then the segments below the floor's are removed, lowest
//!   first, and the directory synced. Recovery drops every segment below
//!   the floor's and starts the recording at the floor, so a crash inside
//!   a purge recovers as before it (the floor not replaced yet) or at the
//!   floor (a removal cut short leaves only segments below it). The bytes
//!   of the floor's segment below the floor stay in its file, never read
//!   back, though recovery still checks them as it walks the segment: a
//!   cut there leaves the floor past the written position. A floor whose
//!   segment is missing, or past the written position, is refused, never
//!   skipped. A floor's temporary file left by a crash is removed at
//!   recovery. A purge to the written end on a segment boundary, where
//!   no segment holds the floor yet, first creates that segment, empty
//!   and durable, exactly as a roll does (karyos#1398): a crash after it
//!   recovers a recording that ends in a segment just rolled to, which
//!   recovery already knows, and the format is unchanged.
//! - **Offload.** Tiering (ADR-0104) removes whole segments from the
//!   start, oldest first, after their remote copies verify.
//!   [`SegmentStore::raise_start_for_offload`] moves the start past the
//!   lowest segment exactly as a purge publishes its floor, and the floor
//!   record then also keeps the offload floor: the start before the first
//!   offload, the lowest position the recording still retains, locally or
//!   remotely. That second position is a cache of the integrity journal's
//!   offload records, which win over it. A floor record with an offload
//!   floor is 36 bytes with its own magic, "KYSO"; an older build refuses
//!   it as damaged, as it refuses the journal's offload records.
//! - **Headers.** Only the last segment can be one being created, and
//!   recovery removes it: its index header is missing, short or zeroed, or
//!   torn (failing its CRC) with no data and no entry behind it; or its
//!   header is valid with no entry and no data file, since a crash can
//!   keep the index's directory entry and lose the data file's (the
//!   creation gap). Creation makes the header durable before any write, so
//!   a torn header with data or entries behind it is corruption. Any other
//!   bad header is a typed error that removes nothing: one missing or torn
//!   before the last segment, a data file missing before the last segment
//!   or under entries, a corrupt one, one of another format version, one
//!   naming another recording or geometry, or one whose start is outside
//!   its segment.
//!
//! - **Kinds.** An index entry covers data, a fill or a gap (byte 16 of
//!   the entry; zero, data, in every entry of the first version). A fill
//!   is a padding or aborted block: its canonical 32-byte record is stored
//!   and checked, and the entry covers the block's logical extent. A gap is
//!   a range an async recording lost: nothing is stored, and a read inside
//!   it is refused. Positions stay contiguous across all three. An entry of
//!   a kind this version does not know is refused at recovery, never cut.
//! - **Record time.** Index version 2 stamps each entry with the time the
//!   Archive wrote it (bytes 20 to 27: nanoseconds of the recorder's
//!   monotonic clock, set by [`SegmentStore::stamp`]; 0 when unknown). It
//!   is the arrival cadence the recorder saw, not the publish time, and it
//!   serves only relative pacing of a replay: its origin is the Archive
//!   process, so only differences within one recording mean anything. The
//!   wall-clock start stays in the catalog.

#[cfg(test)]
mod tests;

pub mod replay;

use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};

pub use crate::disk::{Disk, StdDisk};

use crate::crc32c::{Crc32c, crc32c};

/// The default segment length, where the term length divides it.
pub const DEFAULT_SEGMENT_LENGTH: u64 = 128 << 20;

/// "KYSX", the index magic.
const MAGIC: u32 = u32::from_le_bytes(*b"KYSX");
/// The index format version: 2 adds the record time of each entry.
const VERSION: u32 = 2;
/// The index header's length.
const HEADER: u64 = 48;
/// [`HEADER`] as a buffer length.
const HEADER_BYTES: usize = 48;
const _: () = assert!(HEADER == 48, "HEADER_BYTES is HEADER");
/// An index entry's length.
const ENTRY: u64 = 32;
/// "KYSF", the floor record's magic.
const FLOOR_MAGIC: [u8; 4] = *b"KYSF";
/// The floor record: magic, reserved, recording, the floor (the
/// recording's start), CRC-32C of the first 24 bytes.
const FLOOR_LEN: usize = 28;
/// "KYSO", the magic of a floor record with an offload floor (ADR-0104).
const OFFLOAD_FLOOR_MAGIC: [u8; 4] = *b"KYSO";
/// The floor record with an offload floor: magic, reserved, recording, the
/// start, the offload floor, CRC-32C of the first 32 bytes.
const OFFLOAD_FLOOR_LEN: usize = 36;

/// A recording's floor record: its start, and the lowest position it
/// retains when segments below the start are offloaded (ADR-0104).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Floor {
    start: u64,
    offloaded: Option<u64>,
    /// The start was last moved down by a restore (ADR-0104, decision 6):
    /// an offload record at the start is a restore whose record a crash
    /// cut short, never an offload whose start was not raised. Bit 0 of
    /// the reserved word of an offload floor record.
    restored: bool,
}

/// Finished segments the interval policy keeps open for its next tick; a
/// roll past this many syncs them inline, so a store that is never ticked
/// holds a bounded number of files.
const MAX_FINISHED: usize = 4;

/// A recording's segment geometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    term_length: u32,
    segment_length: u64,
}

impl Geometry {
    /// Segments of `segment_length` bytes for terms of `term_length`.
    ///
    /// # Errors
    ///
    /// [`SegmentError::InvalidGeometry`] unless the term length is nonzero
    /// and the segment length is a multiple of it, at most `u32::MAX`.
    pub fn new(term_length: u32, segment_length: u64) -> Result<Self, SegmentError> {
        let valid = term_length > 0
            && segment_length > 0
            && segment_length <= u64::from(u32::MAX)
            && segment_length.is_multiple_of(u64::from(term_length));
        if !valid {
            return Err(SegmentError::InvalidGeometry);
        }
        Ok(Self {
            term_length,
            segment_length,
        })
    }

    /// [`DEFAULT_SEGMENT_LENGTH`] where `term_length` divides it, else one
    /// term per segment.
    ///
    /// # Errors
    ///
    /// As [`Geometry::new`].
    pub fn with_default_length(term_length: u32) -> Result<Self, SegmentError> {
        let term = u64::from(term_length);
        let length = if term > 0 && term <= DEFAULT_SEGMENT_LENGTH {
            DEFAULT_SEGMENT_LENGTH - DEFAULT_SEGMENT_LENGTH % term
        } else {
            term
        };
        Self::new(term_length, length)
    }

    /// The term length.
    #[must_use]
    pub const fn term_length(&self) -> u32 {
        self.term_length
    }

    /// The segment length.
    #[must_use]
    pub const fn segment_length(&self) -> u64 {
        self.segment_length
    }

    /// The base of the segment holding `position`.
    #[must_use]
    pub const fn base_of(&self, position: u64) -> u64 {
        position - position % self.segment_length
    }
}

/// When the store syncs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SyncPolicy {
    /// Never on its own; `durable` advances only by an explicit sync.
    None,
    /// When a segment is finished, and at the close.
    PerSegment,
    /// When [`SegmentStore::tick`] finds `interval_ns` passed since the
    /// last sync, and at the close.
    Every {
        /// The interval, in nanoseconds of the caller's clock.
        interval_ns: u64,
    },
}

impl SyncPolicy {
    /// How many of a recording's last segments a crash can have left
    /// holding writes that were never synced, under this policy (ADR-0134):
    /// the one being written under [`SyncPolicy::PerSegment`], since a roll
    /// syncs the finished segment's data and index before it creates the
    /// next; under [`SyncPolicy::Every`], the `MAX_FINISHED` finished ones a
    /// roll keeps open for the next tick and the one being written, since a
    /// roll syncs them inline once more than that many wait; every one under
    /// [`SyncPolicy::None`] (`None`), whose roll syncs nothing. The settle
    /// of a recording a crash left open reads these whole
    /// ([`SegmentStore::recover_settling`]).
    #[must_use]
    pub const fn unsynced_segments(self) -> Option<usize> {
        match self {
            Self::None => None,
            Self::PerSegment => Some(1),
            Self::Every { .. } => Some(MAX_FINISHED + 1),
        }
    }
}

/// What an index entry covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryKind {
    /// Frames, stored at their positions and checked by their CRC.
    Data,
    /// A padding or aborted block: its canonical 32-byte record is stored
    /// at its position and checked, and the entry covers the block's whole
    /// logical extent, so positions stay contiguous.
    Fill,
    /// A range the recording lost (an async recording lapped): nothing is
    /// stored, and a read inside it is refused.
    Gap,
}

impl EntryKind {
    const fn code(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Fill => 1,
            Self::Gap => 2,
        }
    }

    const fn of(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Data),
            1 => Some(Self::Fill),
            2 => Some(Self::Gap),
            _ => None,
        }
    }
}

/// The length of a fill's canonical record.
pub const FILL_RECORD: usize = 32;
/// [`FILL_RECORD`] as an entry length.
const FILL_RECORD_LEN: u32 = 32;

/// The most [`SegmentStore::matches_index`] reads at once of a write it
/// checks from its file: a write may be as long as its segment.
const CHECK_PIECE: usize = 64 << 10;

/// The ranges of one write whose checksums [`SegmentStore::matches_index`]
/// keeps from the read that checked the write: past them the write is
/// checked from its file again. 16 KiB of checksums at most.
const CHECK_RANGES: usize = 4096;

/// A write longer than the range [`SegmentStore::matches_index`] met it
/// in: checked whole from its file then, in one read of it that also
/// took the checksum of each range that follows, so a later range is
/// matched against the bytes that read held and against nothing weaker.
#[derive(Debug)]
struct Spanning {
    /// Where the write starts.
    start: u64,
    /// Where its next range starts.
    next: u64,
    /// The length of a range: of each but the write's last, which is
    /// what is left.
    length: usize,
    /// The checksums of the ranges from `next` on, in order.
    ranges: VecDeque<u32>,
}

/// The lost ranges a store records at most; a gap past them is refused
/// ([`SegmentError::TooManyGaps`]), so the list a read checks is bounded.
pub const MAX_GAPS: usize = 1024;

/// Why recovery cut a recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CutReason {
    /// An index entry was only partly written.
    TornEntry,
    /// An index entry's own CRC failed.
    EntryChecksum,
    /// An entry does not continue the previous one, or leaves its segment.
    NotContiguous,
    /// The data does not match its entry's CRC: a torn data write.
    DataChecksum,
    /// A segment's index header is missing or torn.
    Header,
}

/// Where recovery cut a recording, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cut {
    /// The position the recording now ends at.
    pub position: u64,
    /// Why.
    pub reason: CutReason,
}

/// Why recovery removes a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DropReason {
    /// It lies after the cut: nothing continues the recording.
    AfterCut,
    /// The last segment, being created: its index header is missing or
    /// torn, with no data and no entry behind it.
    Creating,
    /// The last segment, its creation cut short: a valid index header, no
    /// entry, and no data file (its directory entry did not survive).
    CreationGap,
    /// It does not start where the previous segment ends.
    NotContiguous,
    /// It lies below the recording's floor: a purge removed it, or was
    /// removing it when it stopped.
    Purged,
}

/// A segment recovery removes, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DroppedSegment {
    /// The segment's base position.
    pub base: u64,
    /// Why it is removed.
    pub reason: DropReason,
}

/// The newest segment recovery keeps, and the recording's extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeptSegment {
    /// The segment's base position.
    pub base: u64,
    /// The recording's start.
    pub start: u64,
    /// The end of the last write kept: the store's `written` and
    /// `durable` after recovery.
    pub written: u64,
    /// The index entries it keeps.
    pub entries: u64,
    /// The length its index is cut to, when the cut lies in it.
    pub index_length: Option<u64>,
    /// The length its data file is shortened to, when bytes lie past
    /// `written`.
    pub data_length: Option<u64>,
    /// The index entries past the cut, a torn one counted: the writes
    /// recovery drops from this segment.
    pub dropped_entries: u64,
}

/// What recovery does to a recording, computed by
/// [`SegmentStore::verify`] without changing anything, and applied by
/// [`SegmentStore::recover`], which is built on the same scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// The segment kept as the newest; `None` when no segment has a valid
    /// header, and recovery then removes every segment and returns
    /// [`SegmentError::NotFound`].
    pub kept: Option<KeptSegment>,
    /// Where the recording is cut, if it is.
    pub cut: Option<Cut>,
    /// The segments removed, in order.
    pub dropped: Vec<DroppedSegment>,
    gaps: Vec<(u64, u64)>,
    /// The floor record's offload floor and restored mark (ADR-0104).
    offloaded: Option<(u64, bool)>,
}

/// The segment store's errors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SegmentError {
    /// The geometry is invalid.
    #[error("invalid segment geometry")]
    InvalidGeometry,
    /// The recording already has files.
    #[error("recording {recording} already exists")]
    Exists {
        /// The recording.
        recording: u64,
    },
    /// The recording has no recoverable segment.
    #[error("recording {recording} has no recoverable segment")]
    NotFound {
        /// The recording.
        recording: u64,
    },
    /// A write does not start at the written position.
    #[error("write at {got}, the written position is {expected}")]
    NotContiguous {
        /// The written position.
        expected: u64,
        /// The write's position.
        got: u64,
    },
    /// A read outside the recorded range.
    #[error("read of [{position}, +{length}) outside [{start}, {written})")]
    OutOfRange {
        /// The read's position.
        position: u64,
        /// The read's length.
        length: u64,
        /// The recording's start.
        start: u64,
        /// The written position.
        written: u64,
    },
    /// A position does not fit 64 bits.
    #[error("position overflow")]
    PositionOverflow,
    /// A fill shorter than its record, or longer than its segment's room.
    #[error("a fill of {extent} bytes does not fit")]
    InvalidFill {
        /// The fill's extent.
        extent: u32,
    },
    /// A read touches a range the recording lost.
    #[error("[{from}, {to}) was lost")]
    Gap {
        /// The lost range's start.
        from: u64,
        /// Its end.
        to: u64,
    },
    /// An index entry of a kind this version does not know (a newer
    /// format): recovery refuses it rather than cut recorded data.
    #[error("index entry at {position} has unknown kind {kind}")]
    UnknownEntryKind {
        /// The entry's position.
        position: u64,
        /// Its kind code.
        kind: u8,
    },
    /// An earlier operation failed: the store's state on disk is unknown
    /// until it is recovered.
    #[error("the store failed earlier and must be recovered")]
    Failed,
    /// The store records [`MAX_GAPS`] lost ranges already.
    #[error("more than {MAX_GAPS} lost ranges")]
    TooManyGaps,
    /// A truncation to a position outside `[start, written]`, or inside a
    /// write: nothing changed.
    #[error("cannot truncate to {position}: not a write boundary in [{start}, {written}]")]
    InvalidTruncate {
        /// The position asked.
        position: u64,
        /// The recording's first position.
        start: u64,
        /// The written position.
        written: u64,
    },
    /// A segment's index header is bad where recovery cannot treat it as a
    /// segment being created; nothing was removed.
    #[error("the index header of the segment at {base} is bad: {problem:?}")]
    BadHeader {
        /// The segment's base.
        base: u64,
        /// What is wrong.
        problem: HeaderProblem,
    },
    /// A purge to a position that is not in `[start, durable]`, or in a
    /// segment not created yet other than the written end's on a segment
    /// boundary, which the purge creates (karyos#1398): nothing changed.
    #[error("cannot purge before {position}: outside [{start}, {durable}]")]
    InvalidPurge {
        /// The position asked.
        position: u64,
        /// The recording's first position.
        start: u64,
        /// The durable position.
        durable: u64,
    },
    /// A restore was refused (ADR-0104, decision 6): nothing below the
    /// start is offloaded, the start is not a segment's base, or the
    /// files did not scan whole. Nothing changed.
    #[error("cannot restore below {start}: {why}")]
    InvalidRestore {
        /// The recording's start.
        start: u64,
        /// Why.
        why: &'static str,
    },
    /// The recording's floor record is not one this version wrote whole,
    /// or names another recording.
    #[error("the floor record of recording {recording} is damaged")]
    FloorDamaged {
        /// The recording.
        recording: u64,
    },
    /// The recording's floor lies in a segment that is missing, or past
    /// the written position: what remains cannot start the recording.
    #[error("the recording's floor {floor} is not held")]
    FloorMissing {
        /// The floor.
        floor: u64,
    },
    /// A write to a store opened with [`SegmentStore::open_stopped`]
    /// without a recovery: its segment files are open for reading only,
    /// and nothing was written (karyos#1407).
    #[error("recording {recording} was opened stopped, for reading: it takes no write")]
    Stopped {
        /// The recording.
        recording: u64,
    },
    /// [`SegmentStore::open_stopped`] found that the recording needs a
    /// recovery write (a cut, a truncation, a segment dropped, or the
    /// removal of a purge's or a restore's leftover temporary file), and
    /// the system refused it for lack of permission. What was read of the
    /// recording's segment files' immutable attribute is named; the
    /// attribute is never released to repair (karyos#1407).
    #[error(
        "recording {recording} needs a recovery write, which was refused ({error}): {attribute}; {}",
        begun(.changed)
    )]
    NotWritable {
        /// The recording.
        recording: u64,
        /// The refusal.
        error: io::Error,
        /// What was read of the attribute.
        attribute: AttributeRead,
        /// The recovery had begun changing the recording's files.
        changed: bool,
    },
    /// The operating system's error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Whether a refused recovery had begun changing the files.
const fn begun(changed: &bool) -> &'static str {
    if *changed {
        "the recovery had begun changing its files"
    } else {
        "nothing was changed"
    }
}

/// What was read of the immutable attribute of a recording's segment
/// files when a recovery write was refused (karyos#1407).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttributeRead {
    /// Set on these files, in order.
    Set(Vec<PathBuf>),
    /// Set on none of them.
    NotSet,
    /// Not read: this disk has no such attribute (off Linux, or a file
    /// system without it).
    NotRead,
    /// It could not be read on this file (or, when no file could be
    /// listed, the directory).
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The error.
        error: String,
    },
}

impl std::fmt::Display for AttributeRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Set(paths) => {
                let first = paths
                    .first()
                    .map_or_else(String::new, |path| path.display().to_string());
                match paths.len() {
                    0 | 1 => write!(f, "the immutable attribute is set on {first}"),
                    more => write!(
                        f,
                        "the immutable attribute is set on {first} and {} other segment files",
                        more - 1
                    ),
                }
            }
            Self::NotSet => {
                f.write_str("the immutable attribute is set on none of its segment files")
            }
            Self::NotRead => {
                f.write_str("the immutable attribute was not read: this disk has none")
            }
            Self::Unreadable { path, error } => write!(
                f,
                "the immutable attribute of {} could not be read: {error}",
                path.display()
            ),
        }
    }
}

/// `error` as [`SegmentError::NotWritable`] where the system refused a
/// recovery write of `recording` for lack of permission, with what is
/// read of its attribute through `disk` and whether its files had
/// `changed`; any other error as it is (karyos#1407).
fn not_writable<D: Disk>(
    error: SegmentError,
    changed: bool,
    disk: &mut D,
    dir: &Path,
    recording: u64,
) -> SegmentError {
    match error {
        SegmentError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            SegmentError::NotWritable {
                recording,
                error,
                attribute: attribute_of(disk, dir, recording),
                changed,
            }
        }
        error => error,
    }
}

/// What is read of the immutable attribute of `recording`'s segment
/// files in `dir`: those that carry it, else the first that could not be
/// read, else whether any file has such an attribute at all.
fn attribute_of<D: Disk>(disk: &mut D, dir: &Path, recording: u64) -> AttributeRead {
    let names = match disk.list(dir) {
        Ok(names) => names,
        Err(error) => {
            return AttributeRead::Unreadable {
                path: dir.to_path_buf(),
                error: error.to_string(),
            };
        }
    };
    let mut set = Vec::new();
    let mut unreadable = None;
    let mut read = false;
    for base in bases(recording, &names) {
        for name in [data_name(recording, base), index_name(recording, base)] {
            let path = dir.join(name);
            match disk.immutable(&path) {
                Ok(Some(true)) => {
                    read = true;
                    set.push(path);
                }
                Ok(Some(false)) => read = true,
                Ok(None) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    if unreadable.is_none() {
                        unreadable = Some(AttributeRead::Unreadable {
                            path,
                            error: error.to_string(),
                        });
                    }
                }
            }
        }
    }
    if !set.is_empty() {
        AttributeRead::Set(set)
    } else if let Some(unreadable) = unreadable {
        unreadable
    } else if read {
        AttributeRead::NotSet
    } else {
        AttributeRead::NotRead
    }
}

/// What is wrong with an index header recovery refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderProblem {
    /// Missing, short, zeroed or torn, before the last segment; or a data
    /// file missing under its index, before the last segment or with
    /// entries.
    Incomplete,
    /// Torn (failing its CRC) with data or entries behind it: written and
    /// made durable at creation, then damaged.
    Corrupt,
    /// Another format (magic or version) under a valid CRC.
    Foreign,
    /// Another recording, base or geometry under a valid CRC: the store is
    /// opened with the wrong arguments.
    Mismatch,
    /// Its start lies outside its segment.
    OutOfRange,
}

/// What reading an index header gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderRead {
    Valid(Header),
    /// Missing, short or zeroed.
    Missing,
    /// Whole but failing its CRC.
    Torn,
    /// A valid CRC over another magic or version.
    Foreign,
}

/// A recovered store.
#[derive(Debug)]
#[non_exhaustive]
pub struct Recovered<D: Disk> {
    /// The store, open for appends at its written position.
    pub store: SegmentStore<D>,
    /// Where recovery cut the recording, if it did.
    pub cut: Option<Cut>,
    /// Segments after the cut, removed.
    pub dropped_segments: u32,
}

/// Why [`SegmentStore::recover_reporting`] failed (karyos#1384 review).
#[derive(Debug)]
#[non_exhaustive]
pub struct RecoverFailure {
    /// The error, as [`SegmentStore::recover`] returns it.
    pub error: SegmentError,
    /// Whether the recovery had begun changing the recording's files: a
    /// removal or a truncation was tried. They then hold what a crash at
    /// that point leaves, which a later recovery completes. False for
    /// every refusal of [`SegmentStore::verify`] and for an error reading
    /// the files: the files are as they were.
    pub changed: bool,
}

/// The open segment.
#[derive(Debug)]
struct Open<F> {
    base: u64,
    data: F,
    index: F,
    entries: u64,
    /// Written since its last sync.
    dirty: bool,
}

/// The segment store of one recording.
#[derive(Debug)]
pub struct SegmentStore<D: Disk> {
    disk: D,
    dir: PathBuf,
    recording: u64,
    geometry: Geometry,
    policy: SyncPolicy,
    start: u64,
    /// The lowest position retained when segments below the start are
    /// offloaded (ADR-0104): the floor record's offload floor.
    offloaded: Option<u64>,
    /// A restore last moved the start: the floor record's restored mark.
    restored: bool,
    written: u64,
    durable: u64,
    current: Option<Open<D::File>>,
    /// The last finished segment [`SegmentStore::read`] opened, by base:
    /// kept so a scan reads each segment through one handle instead of
    /// opening its file for every read (karyos#1001). Dropped before any
    /// segment file is created, cut or removed.
    reader: Option<(u64, D::File)>,
    /// The write [`SegmentStore::matches_index`] is part way through.
    spanning: Option<Spanning>,
    /// The lost ranges, in order: reads inside them are refused.
    gaps: Vec<(u64, u64)>,
    /// Finished segments the interval policy syncs at its next tick.
    finished: Vec<Open<D::File>>,
    /// The first segment finished without a sync (no-sync policy):
    /// `durable` cannot pass it until [`SegmentStore::close_synced`] syncs
    /// it and those after it.
    unsynced_behind: Option<u64>,
    last_sync_ns: u64,
    /// A sync ran since the last tick (explicit, or a roll's).
    synced_since_tick: bool,
    failed: bool,
    /// Opened by [`SegmentStore::open_stopped`] without a recovery: its
    /// segment files are open for reading only, so every write is refused
    /// with [`SegmentError::Stopped`] (karyos#1407).
    stopped: bool,
    /// The record time stamped on the next entries ([`SegmentStore::stamp`]).
    time_ns: u64,
    /// Test only: the index is not synced (a negative control).
    #[cfg(test)]
    skip_index_sync: bool,
}

/// An index entry: its range, its kind (byte 16), the CRC of what it
/// stored and its record time (bytes 20 to 27; 0 when unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    start: u64,
    length: u32,
    data_crc: u32,
    kind: EntryKind,
    time_ns: u64,
}

/// A decoded entry, or the code of a kind this version does not know.
type Decoded = Result<Entry, (u64, u8)>;

impl Entry {
    fn encode(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        put(&mut bytes, 0, &self.start.to_le_bytes());
        put(&mut bytes, 8, &self.length.to_le_bytes());
        put(&mut bytes, 12, &self.data_crc.to_le_bytes());
        put(&mut bytes, 16, &[self.kind.code()]);
        put(&mut bytes, 20, &self.time_ns.to_le_bytes());
        let crc = crc32c(bytes.get(..28).unwrap_or_default());
        put(&mut bytes, 28, &crc.to_le_bytes());
        bytes
    }

    /// The entry in `bytes`, if its own CRC holds.
    fn decode(bytes: &[u8; 32]) -> Option<Decoded> {
        if crc32c(bytes.get(..28)?) != u32_at(bytes, 28)? {
            return None;
        }
        let start = u64_at(bytes, 0)?;
        let code = *bytes.get(16)?;
        let Some(kind) = EntryKind::of(code) else {
            return Some(Err((start, code)));
        };
        Some(Ok(Self {
            start,
            length: u32_at(bytes, 8)?,
            data_crc: u32_at(bytes, 12)?,
            kind,
            time_ns: u64_at(bytes, 20)?,
        }))
    }

    fn end(self) -> Option<u64> {
        self.start.checked_add(u64::from(self.length))
    }
}

/// An index header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    recording: u64,
    base: u64,
    start: u64,
    segment_length: u64,
    term_length: u32,
}

impl Header {
    fn encode(self) -> [u8; HEADER_BYTES] {
        let mut bytes = [0u8; HEADER_BYTES];
        put(&mut bytes, 0, &MAGIC.to_le_bytes());
        put(&mut bytes, 4, &VERSION.to_le_bytes());
        put(&mut bytes, 8, &self.recording.to_le_bytes());
        put(&mut bytes, 16, &self.base.to_le_bytes());
        put(&mut bytes, 24, &self.start.to_le_bytes());
        put(&mut bytes, 32, &self.segment_length.to_le_bytes());
        put(&mut bytes, 40, &self.term_length.to_le_bytes());
        let crc = crc32c(bytes.get(..44).unwrap_or_default());
        put(&mut bytes, 44, &crc.to_le_bytes());
        bytes
    }

    fn read(bytes: Option<&[u8; HEADER_BYTES]>) -> HeaderRead {
        let Some(bytes) = bytes else {
            return HeaderRead::Missing;
        };
        if bytes.iter().all(|byte| *byte == 0) {
            return HeaderRead::Missing;
        }
        let checked = bytes
            .get(..44)
            .map(crc32c)
            .zip(u32_at(bytes, 44))
            .is_some_and(|(crc, stored)| crc == stored);
        if !checked {
            return HeaderRead::Torn;
        }
        if u32_at(bytes, 0) != Some(MAGIC) || u32_at(bytes, 4) != Some(VERSION) {
            return HeaderRead::Foreign;
        }
        match (
            u64_at(bytes, 8),
            u64_at(bytes, 16),
            u64_at(bytes, 24),
            u64_at(bytes, 32),
            u32_at(bytes, 40),
        ) {
            (Some(recording), Some(base), Some(start), Some(segment_length), Some(term_length)) => {
                HeaderRead::Valid(Self {
                    recording,
                    base,
                    start,
                    segment_length,
                    term_length,
                })
            }
            _ => HeaderRead::Missing,
        }
    }
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    if let Some(target) = at
        .checked_add(value.len())
        .and_then(|end| bytes.get_mut(at..end))
    {
        target.copy_from_slice(value);
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    Some(u64::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

/// The geometry recording `recording`'s first segment in `dir` names in
/// its header, read only: `None` when it has no segment, or its first
/// header is missing, torn or foreign. A tool that reads a store it did
/// not create learns its geometry here, before [`SegmentStore::recover`].
///
/// # Errors
///
/// The operating system's errors.
pub fn recorded_geometry<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
) -> Result<Option<Geometry>, SegmentError> {
    let Some(&base) = bases(recording, &disk.list(dir)?).first() else {
        return Ok(None);
    };
    let index = match disk.open_read(&dir.join(index_name(recording, base))) {
        Ok(index) => index,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = [0u8; HEADER_BYTES];
    let header = match disk.read_at(&index, 0, &mut bytes) {
        Ok(()) => Header::read(Some(&bytes)),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    Ok(match header {
        HeaderRead::Valid(header) if header.recording == recording => {
            Geometry::new(header.term_length, header.segment_length).ok()
        }
        _ => None,
    })
}

fn data_name(recording: u64, base: u64) -> String {
    format!("{recording:016x}-{base:016x}.seg")
}

fn index_name(recording: u64, base: u64) -> String {
    format!("{recording:016x}-{base:016x}.idx")
}

fn floor_name(recording: u64) -> String {
    format!("{recording:016x}.floor")
}

fn encode_floor(recording: u64, floor: Floor) -> Vec<u8> {
    let (magic, length) = match floor.offloaded {
        None => (FLOOR_MAGIC, FLOOR_LEN),
        Some(_) => (OFFLOAD_FLOOR_MAGIC, OFFLOAD_FLOOR_LEN),
    };
    let mut bytes = Vec::with_capacity(length);
    bytes.extend_from_slice(&magic);
    let flags: u32 = if floor.restored && floor.offloaded.is_some() {
        1
    } else {
        0
    };
    bytes.extend_from_slice(&flags.to_le_bytes());
    bytes.extend_from_slice(&recording.to_le_bytes());
    bytes.extend_from_slice(&floor.start.to_le_bytes());
    if let Some(offloaded) = floor.offloaded {
        bytes.extend_from_slice(&offloaded.to_le_bytes());
    }
    let sum = crc32c(&bytes);
    bytes.extend_from_slice(&sum.to_le_bytes());
    bytes
}

/// The floor in `bytes`, if they are a whole record of `recording`.
fn decode_floor(recording: u64, bytes: &[u8]) -> Option<Floor> {
    let (body, crc) = bytes.split_last_chunk::<4>()?;
    if u32::from_le_bytes(*crc) != crc32c(body) {
        return None;
    }
    let (magic, rest) = body.split_first_chunk::<4>()?;
    let (reserved, rest) = rest.split_first_chunk::<4>()?;
    let (id, rest) = rest.split_first_chunk::<8>()?;
    let (start, rest) = rest.split_first_chunk::<8>()?;
    let flags = u32::from_le_bytes(*reserved);
    if u64::from_le_bytes(*id) != recording {
        return None;
    }
    let start = u64::from_le_bytes(*start);
    match (*magic, rest.len()) {
        (FLOOR_MAGIC, 0) if flags == 0 => Some(Floor {
            start,
            offloaded: None,
            restored: false,
        }),
        (OFFLOAD_FLOOR_MAGIC, 8) => {
            let offloaded: [u8; 8] = rest.try_into().ok()?;
            let offloaded = u64::from_le_bytes(offloaded);
            // The offload floor lies at or below the start.
            (offloaded <= start && flags <= 1).then_some(Floor {
                start,
                offloaded: Some(offloaded),
                restored: flags == 1,
            })
        }
        _ => None,
    }
}

/// The floor of `recording` in `dir`: `None` when it was never purged or
/// offloaded.
fn read_floor<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
) -> Result<Option<Floor>, SegmentError> {
    let file = match disk.open_read(&dir.join(floor_name(recording))) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let damaged = SegmentError::FloorDamaged { recording };
    let length = disk.len(&file)?;
    let length = match usize::try_from(length) {
        Ok(length) if length == FLOOR_LEN || length == OFFLOAD_FLOOR_LEN => length,
        _ => return Err(damaged),
    };
    let mut bytes = vec![0u8; length];
    disk.read_at(&file, 0, &mut bytes)?;
    decode_floor(recording, &bytes).map(Some).ok_or(damaged)
}

/// Replaces `recording`'s floor record in `dir` atomically: written to a
/// temporary file, synced, renamed over the record, its directory synced.
fn write_floor<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
    floor: Floor,
) -> Result<(), SegmentError> {
    let temporary = dir.join(format!("{}.tmp", floor_name(recording)));
    let file = disk.create(&temporary)?;
    disk.write_at(&file, 0, &encode_floor(recording, floor))?;
    disk.sync(&file)?;
    drop(file);
    disk.rename(&temporary, &dir.join(floor_name(recording)))?;
    disk.sync_dir(dir)?;
    Ok(())
}

/// The floor record of `recording` in `dir`, for tiering's
/// reconciliation (ADR-0104): its start, its offload floor and whether a
/// restore last moved the start. `None` when there is none.
///
/// # Errors
///
/// [`SegmentError::FloorDamaged`], and the operating system's errors.
pub fn floor_of<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
) -> Result<Option<(u64, Option<u64>, bool)>, SegmentError> {
    Ok(read_floor(disk, dir, recording)?
        .map(|floor| (floor.start, floor.offloaded, floor.restored)))
}

/// Raises `recording`'s start in `dir` to `start`, with `offloaded` as its
/// offload floor, before any scan of its segments: the reconciliation of
/// an offload record whose start a crash left unraised (ADR-0104,
/// decision 4). Never lowers the start; returns whether it wrote.
///
/// # Errors
///
/// [`SegmentError::FloorDamaged`], and the operating system's errors.
pub fn raise_floor<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
    start: u64,
    offloaded: u64,
) -> Result<bool, SegmentError> {
    let current = read_floor(disk, dir, recording)?;
    if current.is_some_and(|floor| floor.start >= start) {
        return Ok(false);
    }
    let lowest = current
        .and_then(|floor| floor.offloaded)
        .map_or(offloaded, |known| known.min(offloaded));
    write_floor(
        disk,
        dir,
        recording,
        Floor {
            start,
            offloaded: Some(lowest.min(start)),
            restored: false,
        },
    )?;
    Ok(true)
}

/// The temporary name a restore writes a segment file under, before it
/// is scanned and renamed into place (ADR-0104, decision 6).
fn restoring_name(name: &str) -> String {
    format!("{name}.restoring")
}

/// The segment bases of `recording` among `names`, in order.
fn bases(recording: u64, names: &[String]) -> Vec<u64> {
    let prefix = format!("{recording:016x}-");
    let mut bases: Vec<u64> = names
        .iter()
        .filter_map(|name| {
            let rest = name.strip_prefix(&prefix)?;
            let hex = rest
                .strip_suffix(".seg")
                .or_else(|| rest.strip_suffix(".idx"))?;
            (hex.len() == 16)
                .then(|| u64::from_str_radix(hex, 16).ok())
                .flatten()
        })
        .collect();
    bases.sort_unstable();
    bases.dedup();
    bases
}

/// The segments the directory listing `names` holds whole, by recording:
/// the bases whose data file and index file are both listed, in ascending
/// order. A listing only: nothing is opened, so a file's content is not
/// checked (karyos#1376).
#[must_use]
pub fn listed_segments(names: &[String]) -> std::collections::BTreeMap<u64, Vec<u64>> {
    let mut data = std::collections::BTreeSet::new();
    let mut index = std::collections::BTreeSet::new();
    for name in names {
        let (stem, into) = if let Some(stem) = name.strip_suffix(".seg") {
            (stem, &mut data)
        } else if let Some(stem) = name.strip_suffix(".idx") {
            (stem, &mut index)
        } else {
            continue;
        };
        let Some((recording, base)) = stem.split_once('-') else {
            continue;
        };
        if recording.len() != 16 || base.len() != 16 {
            continue;
        }
        if let (Ok(recording), Ok(base)) = (
            u64::from_str_radix(recording, 16),
            u64::from_str_radix(base, 16),
        ) {
            let _ = into.insert((recording, base));
        }
    }
    let mut listed: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
    for &(recording, base) in data.intersection(&index) {
        listed.entry(recording).or_default().push(base);
    }
    listed
}

/// The offset of index entry `entry`.
fn entry_offset(entry: u64) -> Option<u64> {
    entry.checked_mul(ENTRY)?.checked_add(HEADER)
}

/// Entry `entry` of `index`; `None` when it does not decode.
fn read_entry<D: Disk>(
    disk: &mut D,
    index: &D::File,
    entry: u64,
) -> Result<Option<Entry>, SegmentError> {
    let at = entry_offset(entry).ok_or(SegmentError::PositionOverflow)?;
    let mut bytes = [0u8; 32];
    disk.read_at(index, at, &mut bytes)?;
    Ok(Entry::decode(&bytes).and_then(Result::ok))
}

impl<D: Disk> SegmentStore<D> {
    /// Creates recording `recording` in `dir`, starting at `start`. Its
    /// first segment's files and directory entries are durable on return.
    ///
    /// # Errors
    ///
    /// [`SegmentError::Exists`] when the recording has files in `dir`, and
    /// the operating system's errors.
    pub fn create(
        mut disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
        start: u64,
    ) -> Result<Self, SegmentError> {
        if !bases(recording, &disk.list(dir)?).is_empty() {
            return Err(SegmentError::Exists { recording });
        }
        // A floor left by an earlier recording of this id, whose segments
        // are gone: it would drop the new one's first segments.
        match disk.remove(&dir.join(floor_name(recording))) {
            Ok(()) => disk.sync_dir(dir)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut store = Self {
            disk,
            dir: dir.to_path_buf(),
            recording,
            geometry,
            policy,
            start,
            offloaded: None,
            restored: false,
            written: start,
            durable: start,
            current: None,
            reader: None,
            spanning: None,
            gaps: Vec::new(),
            finished: Vec::new(),
            unsynced_behind: None,
            last_sync_ns: 0,
            synced_since_tick: false,
            failed: false,
            stopped: false,
            time_ns: 0,
            #[cfg(test)]
            skip_index_sync: false,
        };
        let base = geometry.base_of(start);
        let open = store.open_new(base, start)?;
        store.current = Some(open);
        Ok(store)
    }

    /// The recording this store holds.
    #[must_use]
    pub const fn recording(&self) -> u64 {
        self.recording
    }

    /// The recording's first position.
    #[must_use]
    pub const fn start(&self) -> u64 {
        self.start
    }

    /// Whether a restore last moved the start (ADR-0104): the floor
    /// record's restored mark.
    #[must_use]
    pub const fn restored(&self) -> bool {
        self.restored
    }

    /// The offload floor: the start before the first offload, when
    /// segments below the start are offloaded (ADR-0104). A cache of the
    /// integrity journal's offload records, which win over it.
    #[must_use]
    pub const fn offload_floor(&self) -> Option<u64> {
        self.offloaded
    }

    /// The recording's lowest retained position, local or offloaded: the
    /// offload floor when segments are offloaded, the start otherwise
    /// (ADR-0104, decision 5). Purge recovery and purge evidence start
    /// here, never at the local start.
    #[must_use]
    pub const fn lowest_retained(&self) -> u64 {
        match self.offloaded {
            Some(offloaded) if offloaded < self.start => offloaded,
            _ => self.start,
        }
    }

    /// The data and index files of the segment at `base`.
    #[must_use]
    pub fn segment_paths(&self, base: u64) -> (PathBuf, PathBuf) {
        (
            self.dir.join(data_name(self.recording, base)),
            self.dir.join(index_name(self.recording, base)),
        )
    }

    /// The range the lowest local segment holds, `[start, end)`, when it
    /// is a finished segment (not the one being written) and wholly
    /// durable: the only segment an offload may take (ADR-0104, decision
    /// 1). `None` otherwise.
    #[must_use]
    pub fn lowest_finished_segment(&self) -> Option<(u64, u64)> {
        let base = self.geometry.base_of(self.start);
        let end = base.checked_add(self.geometry.segment_length)?;
        let open = self.current.as_ref()?;
        (open.base > base && end <= self.durable && self.start < end).then_some((self.start, end))
    }

    /// Raises the start past the lowest local segment for its offload
    /// (ADR-0104, decision 4), as a purge publishes its floor: the floor
    /// record, with the offload floor, is replaced durably before
    /// anything is removed. The segment's files stay on disk; the caller
    /// releases their immutability and removes them through
    /// [`SegmentStore::files_left_below_floor`] and
    /// [`SegmentStore::remove_left_below_floor`], and a crash in between
    /// leaves only files below the floor, which recovery drops. Returns
    /// the new start.
    ///
    /// # Errors
    ///
    /// [`SegmentError::InvalidPurge`] unless the lowest segment is one
    /// [`SegmentStore::lowest_finished_segment`] names, changing nothing;
    /// [`SegmentError::Failed`] after an earlier failure; the operating
    /// system's errors, after which the store fails until recovered.
    pub fn raise_start_for_offload(&mut self) -> Result<u64, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let Some((_, end)) = self.lowest_finished_segment() else {
            return Err(SegmentError::InvalidPurge {
                position: self.start,
                start: self.start,
                durable: self.durable,
            });
        };
        self.reader = None;
        self.failed = true;
        let offloaded = self.lowest_retained();
        write_floor(
            &mut self.disk,
            &self.dir,
            self.recording,
            Floor {
                start: end,
                offloaded: Some(offloaded),
                restored: false,
            },
        )?;
        self.start = end;
        self.offloaded = Some(offloaded);
        self.restored = false;
        self.finished.retain(|open| open.base >= end);
        self.gaps.retain(|(_, to)| *to > end);
        if let Some(first) = self.gaps.first_mut() {
            first.0 = first.0.max(end);
        }
        self.failed = false;
        Ok(end)
    }

    /// Clears the floor record's restored mark durably, before an offload
    /// chains its record (ADR-0104): from then on an offload record at the
    /// start is an offload whose start was not raised, never a restore.
    ///
    /// # Errors
    ///
    /// The operating system's errors, after which the store fails until
    /// recovered.
    pub fn clear_restored(&mut self) -> Result<(), SegmentError> {
        if !self.restored {
            return Ok(());
        }
        if self.failed {
            return Err(SegmentError::Failed);
        }
        self.failed = true;
        write_floor(
            &mut self.disk,
            &self.dir,
            self.recording,
            Floor {
                start: self.start,
                offloaded: self.offloaded,
                restored: false,
            },
        )?;
        self.restored = false;
        self.failed = false;
        Ok(())
    }

    /// Restores the segment just below the start from its original
    /// `index` file and its `data` file (ADR-0104, decision 6), and lowers
    /// the start to its first retained position, never below the offload
    /// floor. Both files are written under temporary names and synced; the
    /// store's own recovery scanner runs over them, and the restore is
    /// refused unless they scan whole, with nothing cut. Then they are
    /// renamed into place, the directory synced, and the start lowered
    /// durably, with the floor record marked restored. A crash before the
    /// start moves leaves only files below it, which recovery removes.
    /// Returns the new start.
    ///
    /// # Errors
    ///
    /// [`SegmentError::InvalidRestore`], which changes nothing but the
    /// temporary files it removes; [`SegmentError::Failed`] after an
    /// earlier failure; the operating system's errors, after which the
    /// store fails until recovered.
    pub fn restore_below(&mut self, data: &[u8], index: &[u8]) -> Result<u64, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let start = self.start;
        let refuse = move |why| SegmentError::InvalidRestore { start, why };
        let lowest = self.lowest_retained();
        if lowest >= self.start {
            return Err(refuse("nothing below the start is offloaded"));
        }
        if self.geometry.base_of(self.start) != self.start {
            return Err(refuse("the start is not a segment's base"));
        }
        let base = self
            .start
            .checked_sub(self.geometry.segment_length)
            .ok_or(SegmentError::PositionOverflow)?;
        let restored_start = base.max(lowest);
        let (data_path, index_path) = self.segment_paths(base);
        let (data_temporary, index_temporary) = (
            self.dir
                .join(restoring_name(&data_name(self.recording, base))),
            self.dir
                .join(restoring_name(&index_name(self.recording, base))),
        );
        self.reader = None;
        self.failed = true;
        for (path, bytes) in [(&data_temporary, data), (&index_temporary, index)] {
            let file = self.disk.create(path)?;
            self.disk.write_at(&file, 0, bytes)?;
            self.disk.sync(&file)?;
        }
        let scanned = self.scan_restored(base, restored_start, (&data_temporary, &index_temporary));
        // The restored segment's lost ranges joined to the recording's, the
        // touching ones merged, within the bound recovery holds the
        // recording to: checked before anything moves.
        let merged = scanned.map(|found| {
            found.and_then(|restored| {
                let mut merged: Vec<(u64, u64)> = Vec::with_capacity(restored.len());
                for (from, to) in restored.into_iter().chain(self.gaps.iter().copied()) {
                    if !push_gap(&mut merged, from, to) {
                        return None;
                    }
                }
                Some(merged)
            })
        });
        let gaps = match merged {
            Ok(Some(gaps)) => gaps,
            other => {
                for path in [&data_temporary, &index_temporary] {
                    self.disk.remove(path)?;
                }
                self.disk.sync_dir(&self.dir)?;
                self.failed = false;
                other?;
                return Err(refuse(
                    "the restored files do not scan whole, or their lost ranges exceed the bound",
                ));
            }
        };
        self.disk.rename(&data_temporary, &data_path)?;
        self.disk.rename(&index_temporary, &index_path)?;
        self.disk.sync_dir(&self.dir)?;
        let offloaded = (lowest < restored_start).then_some(lowest);
        write_floor(
            &mut self.disk,
            &self.dir,
            self.recording,
            Floor {
                start: restored_start,
                offloaded: Some(offloaded.unwrap_or(restored_start)),
                restored: true,
            },
        )?;
        self.start = restored_start;
        self.offloaded = Some(offloaded.unwrap_or(restored_start));
        self.restored = true;
        self.gaps = gaps;
        self.failed = false;
        Ok(restored_start)
    }

    /// Scans a restored segment's files at `paths` with the recovery
    /// scanner: its lost ranges from `from` on when it scans whole up to
    /// the start, every entry kept and nothing cut; `None` otherwise.
    fn scan_restored(
        &mut self,
        base: u64,
        from: u64,
        paths: (&Path, &Path),
    ) -> Result<Option<Vec<(u64, u64)>>, SegmentError> {
        let mut scan = Scan {
            start: None,
            written: None,
            cut: None,
            kept: None,
            dropped: Vec::new(),
            gaps: Vec::new(),
            stopped: false,
        };
        let kept = match scan_segment(
            &mut self.disk,
            paths,
            self.recording,
            self.geometry,
            base,
            false,
            Access::Read,
            &mut || false,
            &mut scan,
        ) {
            Ok(Ok(kept)) => kept,
            Ok(Err(_)) | Err(SegmentError::BadHeader { .. }) => return Ok(None),
            Err(error) => return Err(error),
        };
        let index_length = self.disk.len(&kept.index)?;
        let entries = index_length
            .checked_sub(HEADER)
            .filter(|bytes| bytes.is_multiple_of(ENTRY))
            .map(|bytes| bytes / ENTRY);
        let whole = scan.cut.is_none()
            && kept.index_length.is_none()
            && entries == Some(kept.entries)
            && scan.written == Some(self.start)
            && scan.start.is_some_and(|start| start <= from)
            && self.disk.len(&kept.data)? <= self.start.saturating_sub(base);
        if !whole {
            return Ok(None);
        }
        let mut gaps = scan.gaps;
        gaps.retain(|(_, to)| *to > from);
        if let Some(first) = gaps.first_mut() {
            first.0 = first.0.max(from);
        }
        Ok(Some(gaps))
    }

    /// The end of the last indexed write.
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }

    /// Its sync policy.
    #[must_use]
    pub const fn policy(&self) -> SyncPolicy {
        self.policy
    }

    /// The end of what a sync made durable, data and index both.
    #[must_use]
    pub const fn durable(&self) -> u64 {
        self.durable
    }

    /// The geometry.
    #[must_use]
    pub const fn geometry(&self) -> Geometry {
        self.geometry
    }

    /// The ranges the recording lost, in order.
    #[must_use]
    pub fn gaps(&self) -> &[(u64, u64)] {
        &self.gaps
    }

    /// Creates the segment at `base` (its index header naming `start`),
    /// then makes its files and their directory entries durable.
    fn open_new(&mut self, base: u64, start: u64) -> Result<Open<D::File>, SegmentError> {
        self.reader = None;
        let data_path = self.dir.join(data_name(self.recording, base));
        let index_path = self.dir.join(index_name(self.recording, base));
        let data = self.disk.create(&data_path)?;
        let index = self.disk.create(&index_path)?;
        let header = Header {
            recording: self.recording,
            base,
            start,
            segment_length: self.geometry.segment_length,
            term_length: self.geometry.term_length,
        };
        self.disk.write_at(&index, 0, &header.encode())?;
        self.disk.sync(&index)?;
        self.disk.sync(&data)?;
        self.disk.sync_dir(&self.dir)?;
        Ok(Open {
            base,
            data,
            index,
            entries: 0,
            dirty: false,
        })
    }

    /// Fails the store on an error: its state on disk is unknown.
    fn guard<T>(&mut self, result: Result<T, SegmentError>) -> Result<T, SegmentError> {
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Appends `bytes` at `position`, which must be the written position.
    /// Returns the new written position.
    ///
    /// # Errors
    ///
    /// [`SegmentError::NotContiguous`] and
    /// [`SegmentError::PositionOverflow`], which change nothing;
    /// [`SegmentError::Failed`] after an earlier failure; the operating
    /// system's errors, after which the store fails until recovered.
    pub fn append(&mut self, position: u64, bytes: &[u8]) -> Result<u64, SegmentError> {
        if self.stopped {
            return Err(SegmentError::Stopped {
                recording: self.recording,
            });
        }
        if self.failed {
            return Err(SegmentError::Failed);
        }
        if position != self.written {
            return Err(SegmentError::NotContiguous {
                expected: self.written,
                got: position,
            });
        }
        let length = u64::try_from(bytes.len()).map_err(|_| SegmentError::PositionOverflow)?;
        position
            .checked_add(length)
            .ok_or(SegmentError::PositionOverflow)?;
        let result = self.append_all(bytes);
        self.guard(result)
    }

    fn append_all(&mut self, mut bytes: &[u8]) -> Result<u64, SegmentError> {
        while !bytes.is_empty() {
            let base = self.geometry.base_of(self.written);
            if self.current.as_ref().is_none_or(|open| open.base != base) {
                self.roll(base)?;
            }
            let room = base
                .checked_add(self.geometry.segment_length)
                .and_then(|end| end.checked_sub(self.written))
                .ok_or(SegmentError::PositionOverflow)?;
            let take = usize::try_from(room).map_or(bytes.len(), |room| room.min(bytes.len()));
            let (chunk, rest) = bytes.split_at(take);
            self.write_chunk(chunk)?;
            bytes = rest;
        }
        Ok(self.written)
    }

    /// Writes `chunk`, which fits the open segment, then its entry.
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), SegmentError> {
        let length = u32::try_from(chunk.len()).map_err(|_| SegmentError::PositionOverflow)?;
        let entry = Entry {
            start: self.written,
            length,
            data_crc: crc32c(chunk),
            kind: EntryKind::Data,
            time_ns: self.time_ns,
        };
        self.write_entry(entry, chunk, None)
    }

    /// Writes `stored` at the entry's position, extends the data file to
    /// `extend_to` when given, then appends the entry: the entry is last,
    /// so what it covers is in place before it counts.
    fn write_entry(
        &mut self,
        entry: Entry,
        stored: &[u8],
        extend_to: Option<u64>,
    ) -> Result<(), SegmentError> {
        let open = self.current.as_mut().ok_or(SegmentError::Failed)?;
        let offset = entry
            .start
            .checked_sub(open.base)
            .ok_or(SegmentError::PositionOverflow)?;
        let entry_at = entry_offset(open.entries).ok_or(SegmentError::PositionOverflow)?;
        if !stored.is_empty() {
            self.disk.write_at(&open.data, offset, stored)?;
        }
        if let Some(length) = extend_to
            && self.disk.len(&open.data)? < length
        {
            self.disk.set_len(&open.data, length)?;
        }
        self.disk.write_at(&open.index, entry_at, &entry.encode())?;
        open.entries = open
            .entries
            .checked_add(1)
            .ok_or(SegmentError::PositionOverflow)?;
        open.dirty = true;
        self.written = entry.end().ok_or(SegmentError::PositionOverflow)?;
        Ok(())
    }

    /// Opens the segment for the written position, if the open one ends
    /// there.
    fn segment_for_written(&mut self) -> Result<u64, SegmentError> {
        let base = self.geometry.base_of(self.written);
        if self.current.as_ref().is_none_or(|open| open.base != base) {
            self.roll(base)?;
        }
        Ok(base)
    }

    /// Appends a padding or aborted block at `position`, the written
    /// position: its canonical `record` is stored and checked, and the
    /// entry covers its logical `extent`, which stays inside one segment
    /// (a block never crosses a term end). Returns the written position.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::append`], and [`SegmentError::InvalidFill`].
    pub fn append_fill(
        &mut self,
        position: u64,
        record: &[u8; FILL_RECORD],
        extent: u32,
    ) -> Result<u64, SegmentError> {
        if self.stopped {
            return Err(SegmentError::Stopped {
                recording: self.recording,
            });
        }
        if self.failed {
            return Err(SegmentError::Failed);
        }
        if position != self.written {
            return Err(SegmentError::NotContiguous {
                expected: self.written,
                got: position,
            });
        }
        // Checked before anything is written: a refusal changes nothing.
        let base = self.geometry.base_of(self.written);
        let room = base
            .checked_add(self.geometry.segment_length)
            .and_then(|end| end.checked_sub(self.written))
            .ok_or(SegmentError::PositionOverflow)?;
        if extent < FILL_RECORD_LEN || u64::from(extent) > room {
            return Err(SegmentError::InvalidFill { extent });
        }
        let result = self.fill(record, extent);
        self.guard(result)
    }

    fn fill(&mut self, record: &[u8; FILL_RECORD], extent: u32) -> Result<u64, SegmentError> {
        let base = self.segment_for_written()?;
        let entry = Entry {
            start: self.written,
            length: extent,
            data_crc: crc32c(record),
            kind: EntryKind::Fill,
            time_ns: self.time_ns,
        };
        let end = entry.end().ok_or(SegmentError::PositionOverflow)?;
        let extent_end = end
            .checked_sub(base)
            .ok_or(SegmentError::PositionOverflow)?;
        self.write_entry(entry, record, Some(extent_end))?;
        Ok(self.written)
    }

    /// Records the range `[position, to)` as lost: nothing is stored, and a
    /// read inside it is refused. Returns the written position, `to`.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::append`].
    pub fn append_gap(&mut self, position: u64, to: u64) -> Result<u64, SegmentError> {
        if self.stopped {
            return Err(SegmentError::Stopped {
                recording: self.recording,
            });
        }
        if self.failed {
            return Err(SegmentError::Failed);
        }
        if position != self.written {
            return Err(SegmentError::NotContiguous {
                expected: self.written,
                got: position,
            });
        }
        if to <= position {
            return Ok(self.written);
        }
        // Checked before anything is written: a refusal changes nothing.
        if !self.gap_fits() {
            return Err(SegmentError::TooManyGaps);
        }
        let result = self.gap(to);
        self.guard(result)
    }

    fn gap(&mut self, to: u64) -> Result<u64, SegmentError> {
        let from = self.written;
        while self.written < to {
            let base = self.segment_for_written()?;
            let segment_end = base
                .checked_add(self.geometry.segment_length)
                .ok_or(SegmentError::PositionOverflow)?;
            let end = to.min(segment_end);
            let length = end
                .checked_sub(self.written)
                .and_then(|length| u32::try_from(length).ok())
                .ok_or(SegmentError::PositionOverflow)?;
            let entry = Entry {
                start: self.written,
                length,
                data_crc: 0,
                kind: EntryKind::Gap,
                time_ns: self.time_ns,
            };
            self.write_entry(entry, &[], None)?;
        }
        // `append_gap` checked that it fits.
        let _ = push_gap(&mut self.gaps, from, to);
        Ok(self.written)
    }

    /// Finishes the open segment, synced unless the policy is no sync, and
    /// opens the one at `base`.
    fn roll(&mut self, base: u64) -> Result<(), SegmentError> {
        let dirty = self.current.as_ref().is_some_and(|open| open.dirty);
        match self.policy {
            SyncPolicy::None if dirty => {
                if self.unsynced_behind.is_none() {
                    self.unsynced_behind = self.current.as_ref().map(|open| open.base);
                }
            }
            SyncPolicy::PerSegment if dirty => self.sync_open()?,
            // The next tick syncs it: no sync on the write path, unless
            // more than `MAX_FINISHED` wait (no tick for many rolls).
            SyncPolicy::Every { .. } if dirty => {
                if let Some(open) = self.current.take() {
                    self.finished.push(open);
                }
                if self.finished.len() > MAX_FINISHED {
                    self.sync_open()?;
                }
            }
            _ => {}
        }
        self.current = None;
        let open = self.open_new(base, base)?;
        self.current = Some(open);
        Ok(())
    }

    /// Syncs the open segment's data, then its index, then advances
    /// `durable` to the written position it started from.
    fn sync_open(&mut self) -> Result<(), SegmentError> {
        let target = self.written;
        for open in &self.finished {
            self.disk.sync(&open.data)?;
            self.disk.sync(&open.index)?;
        }
        self.finished.clear();
        if let Some(open) = self.current.as_mut()
            && open.dirty
        {
            self.disk.sync(&open.data)?;
            #[cfg(test)]
            let skip = self.skip_index_sync;
            #[cfg(not(test))]
            let skip = false;
            if !skip {
                self.disk.sync(&open.index)?;
            }
            open.dirty = false;
        }
        if self.unsynced_behind.is_none() {
            self.durable = target;
        }
        self.synced_since_tick = true;
        Ok(())
    }

    /// Makes everything written durable, data then index, and returns the
    /// durable position. Under no sync, a segment finished without one
    /// keeps `durable` where it was.
    ///
    /// # Errors
    ///
    /// [`SegmentError::Failed`] after an earlier failure, and the operating
    /// system's errors, after which the store fails until recovered.
    pub fn sync(&mut self) -> Result<u64, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let result = self.sync_open();
        self.guard(result)?;
        Ok(self.durable)
    }

    /// The interval policy's clock: syncs when `interval_ns` passed since
    /// the last sync and something was written since. Returns the durable
    /// position.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::sync`].
    pub fn tick(&mut self, now_ns: u64) -> Result<u64, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        // A sync since the last tick (explicit, or a roll's) restarts the
        // interval here.
        if self.synced_since_tick {
            self.synced_since_tick = false;
            self.last_sync_ns = now_ns;
        }
        if let SyncPolicy::Every { interval_ns } = self.policy
            && now_ns
                .checked_sub(self.last_sync_ns)
                .is_some_and(|elapsed| elapsed >= interval_ns)
            && self.written > self.durable
        {
            self.last_sync_ns = now_ns;
            self.sync()?;
            self.synced_since_tick = false;
        }
        Ok(self.durable)
    }

    /// Closes the store, synced unless the policy is no sync, and returns
    /// the durable position.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::sync`].
    pub fn close(mut self) -> Result<u64, SegmentError> {
        if self.policy != SyncPolicy::None {
            self.sync()?;
        }
        Ok(self.durable)
    }

    /// Closes the store with everything written durable, whatever its
    /// policy: a recording's end, whose catalog entry names the returned
    /// durable position. Segments a no-sync policy finished unsynced are
    /// opened again and synced, data then index, before the open one.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::sync`].
    pub fn close_synced(mut self) -> Result<u64, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let result = self.sync_behind();
        self.guard(result)?;
        self.sync()?;
        Ok(self.durable)
    }

    /// Syncs the segments finished without a sync, from the first of them
    /// up to the open one.
    /// Syncs everything written, the segments rolled over unsynced
    /// included, and keeps the store open: the durable position is then
    /// the written one. Returns it.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::sync`].
    pub fn sync_all(&mut self) -> Result<u64, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let result = self.sync_behind();
        self.guard(result)?;
        self.sync()
    }

    fn sync_behind(&mut self) -> Result<(), SegmentError> {
        let Some(mut base) = self.unsynced_behind else {
            return Ok(());
        };
        let open = self.current.as_ref().map(|open| open.base);
        while Some(base) != open && base < self.written {
            for name in [
                data_name(self.recording, base),
                index_name(self.recording, base),
            ] {
                let file = self.disk.open(&self.dir.join(name))?;
                self.disk.sync(&file)?;
            }
            base = base
                .checked_add(self.geometry.segment_length)
                .ok_or(SegmentError::PositionOverflow)?;
        }
        self.unsynced_behind = None;
        Ok(())
    }

    /// Whether [`SegmentStore::purge_before`] can take `position` now:
    /// within `[start, durable]`, with the segment holding it already
    /// created, or the written end on a segment boundary, whose segment
    /// the purge creates first when that end is also durable (karyos#1398).
    /// Checked before a purge's intent is journalled, so
    /// the deletion never fails after it. Never on a store
    /// [`SegmentStore::open_stopped`] returned on read-only handles, without
    /// a recovery, whose purge is refused with [`SegmentError::Stopped`]
    /// (karyos#1407); one it returned after a recovery is as any other.
    #[must_use]
    pub fn can_purge_to(&self, position: u64) -> bool {
        !self.failed
            && !self.stopped
            && position >= self.start
            && position <= self.durable
            && (position == self.start
                || self.purge_opens_floor(position)
                || self
                    .current
                    .as_ref()
                    .is_some_and(|open| self.geometry.base_of(position) <= open.base))
    }

    /// Whether a purge to `position` must first create the segment that
    /// holds it (karyos#1398): `position` is the written end, durable, on
    /// the boundary right after the open segment, which a roll has not
    /// opened yet because nothing was written there. The purge creates
    /// that segment empty and durable as a roll does, and recovery reads
    /// it as a segment just rolled to.
    fn purge_opens_floor(&self, position: u64) -> bool {
        position == self.written
            && position == self.durable
            && self.current.as_ref().is_some_and(|open| {
                open.base
                    .checked_add(self.geometry.segment_length)
                    .is_some_and(|next| next == position)
            })
    }

    /// Whether `position` starts a write, or is the recording's start or
    /// its written end: the positions [`SegmentStore::purge_before`] may
    /// take. Read from the index of the segment holding it.
    ///
    /// # Errors
    ///
    /// [`SegmentError::Failed`] after an earlier failure; the operating
    /// system's errors reading the index.
    pub fn is_write_start(&mut self, position: u64) -> Result<bool, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        if position == self.start || position == self.written {
            return Ok(true);
        }
        if position < self.start || position > self.written {
            return Ok(false);
        }
        let base = self.geometry.base_of(position);
        let opened;
        let index = match self.current.as_ref().filter(|open| open.base == base) {
            Some(open) => &open.index,
            None => {
                opened = self
                    .disk
                    .open_read(&self.dir.join(index_name(self.recording, base)))?;
                &opened
            }
        };
        let length = self.disk.len(index)?;
        let mut offset = HEADER;
        let mut bytes = [0u8; 32];
        while offset.checked_add(ENTRY).is_some_and(|end| end <= length) {
            self.disk.read_at(index, offset, &mut bytes)?;
            match Entry::decode(&bytes) {
                Some(Ok(entry)) if entry.start == position => return Ok(true),
                Some(Ok(entry)) if entry.start > position => return Ok(false),
                Some(Ok(_)) => {}
                _ => return Ok(false),
            }
            offset = offset
                .checked_add(ENTRY)
                .ok_or(SegmentError::PositionOverflow)?;
        }
        Ok(false)
    }

    /// Moves the recording's start to `position`, a write boundary, and
    /// drops the whole segments below the one holding it; returns the new
    /// start, or the start, unchanged, when `position` is not past it.
    /// What is dropped is gone, and the new start durable, on return; see
    /// the module's purge for the crash cases.
    ///
    /// `position` must lie in `[start, durable]`, so nothing purged is
    /// unsynced, in a segment already created, or be the written end on
    /// a segment boundary: then the purge first creates that segment,
    /// empty and durable, as a roll does (karyos#1398). It must be the start of a
    /// write (the caller's frames start there); the store does not check
    /// it, and a recording that starts inside a write reads that write's
    /// tail first.
    ///
    /// # Errors
    ///
    /// [`SegmentError::InvalidPurge`], which changes nothing;
    /// [`SegmentError::Stopped`] on a store opened by
    /// [`SegmentStore::open_stopped`] without a recovery;
    /// [`SegmentError::Failed`] after an earlier failure; the operating
    /// system's errors, after which the store fails until recovered.
    pub fn purge_before(&mut self, position: u64) -> Result<u64, SegmentError> {
        // A store opened stopped is read, not purged (karyos#1407).
        if self.stopped {
            return Err(SegmentError::Stopped {
                recording: self.recording,
            });
        }
        self.purge_before_inner(position)
    }

    /// The data files of the whole segments [`SegmentStore::purge_before`]
    /// at `position` removes, lowest first: what a purge must release
    /// from an immutability enforcement before it deletes them
    /// (karyos#995). Empty at or below the start.
    ///
    /// # Errors
    ///
    /// [`SegmentError::PositionOverflow`].
    pub fn segment_files_below(
        &self,
        position: u64,
    ) -> Result<Vec<std::path::PathBuf>, SegmentError> {
        let floor_base = self.geometry.base_of(position);
        let mut base = self.geometry.base_of(self.start);
        let mut files = Vec::new();
        while base < floor_base {
            files.push(self.dir.join(data_name(self.recording, base)));
            base = base
                .checked_add(self.geometry.segment_length)
                .ok_or(SegmentError::PositionOverflow)?;
        }
        Ok(files)
    }

    /// The files of the segments still on disk below the floor's segment,
    /// each with its base and whether it is the data file, lowest first:
    /// what a purge's removal a crash cut short left after the floor moved
    /// (karyos#1121 review). Read from the directory.
    ///
    /// # Errors
    ///
    /// The operating system's errors listing the directory.
    pub fn files_left_below_floor(
        &mut self,
    ) -> Result<Vec<(u64, std::path::PathBuf, bool)>, SegmentError> {
        let floor_base = self.geometry.base_of(self.start);
        let prefix = format!("{:016x}-", self.recording);
        let mut files: Vec<(u64, std::path::PathBuf, bool)> = self
            .disk
            .list(&self.dir)?
            .iter()
            .filter_map(|name| {
                let rest = name.strip_prefix(&prefix)?;
                let (hex, data) = match rest.strip_suffix(".seg") {
                    Some(hex) => (hex, true),
                    None => (rest.strip_suffix(".idx")?, false),
                };
                if hex.len() != 16 {
                    return None;
                }
                let base = u64::from_str_radix(hex, 16).ok()?;
                (base < floor_base).then(|| (base, self.dir.join(name), data))
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// Removes the segments at `bases`, each below the floor's segment,
    /// and makes the removal durable: the rest of a purge a crash cut
    /// short (karyos#1121 review). A base at or above the floor's segment
    /// is left alone.
    ///
    /// # Errors
    ///
    /// The operating system's errors.
    pub fn remove_left_below_floor(&mut self, bases: &[u64]) -> Result<(), SegmentError> {
        let floor_base = self.geometry.base_of(self.start);
        let mut removed = false;
        for base in bases.iter().copied().filter(|base| *base < floor_base) {
            remove_segment(&mut self.disk, &self.dir, self.recording, base)?;
            removed = true;
        }
        if removed {
            self.disk.sync_dir(&self.dir)?;
        }
        Ok(())
    }

    /// The data files of every segment that holds a byte below `position`,
    /// lowest first, the one `position` falls inside included: the files a
    /// purge before `position` reads its range's close time from
    /// (karyos#1093). Empty at or below the start.
    ///
    /// # Errors
    ///
    /// [`SegmentError::PositionOverflow`].
    pub fn segment_files_holding_below(
        &self,
        position: u64,
    ) -> Result<Vec<std::path::PathBuf>, SegmentError> {
        if position <= self.start {
            return Ok(Vec::new());
        }
        let last = self.geometry.base_of(position.saturating_sub(1));
        let mut files = self.segment_files_below(last)?;
        files.push(self.dir.join(data_name(self.recording, last)));
        Ok(files)
    }

    /// The data files of every segment that holds a byte of the
    /// recording, lowest first: what a closed recording's copy covers
    /// (karyos#1024).
    ///
    /// # Errors
    ///
    /// [`SegmentError::PositionOverflow`].
    pub fn segment_files(&self) -> Result<Vec<std::path::PathBuf>, SegmentError> {
        if self.written <= self.start {
            return Ok(Vec::new());
        }
        let last = self.geometry.base_of(self.written.saturating_sub(1));
        let mut files = self.segment_files_below(last)?;
        files.push(self.dir.join(data_name(self.recording, last)));
        Ok(files)
    }

    fn purge_before_inner(&mut self, position: u64) -> Result<u64, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let refused = SegmentError::InvalidPurge {
            position,
            start: self.start,
            durable: self.durable,
        };
        if position < self.start || position > self.durable {
            return Err(refused);
        }
        if position == self.start {
            return Ok(self.start);
        }
        self.reader = None;
        let floor_base = self.geometry.base_of(position);
        // The floor's segment must exist. At the written end on a segment
        // boundary the next one is not created yet: the purge creates it
        // first, as a roll does, so that the floor never names a missing
        // segment (karyos#1398).
        let opens_floor = self.purge_opens_floor(position);
        if !opens_floor
            && self
                .current
                .as_ref()
                .is_none_or(|open| floor_base > open.base)
        {
            return Err(refused);
        }
        self.failed = true;
        if opens_floor {
            // Durable on return, the previous segment synced already
            // (`position` is durable): a crash from here on recovers the
            // recording whole, ending in an empty segment.
            self.roll(floor_base)?;
        }
        write_floor(
            &mut self.disk,
            &self.dir,
            self.recording,
            Floor {
                start: position,
                offloaded: self.offloaded,
                restored: false,
            },
        )?;
        // Lowest first: a removal cut short leaves only segments below the
        // floor's, which recovery drops.
        let mut base = self.geometry.base_of(self.start);
        let removing = base < floor_base;
        while base < floor_base {
            remove_segment(&mut self.disk, &self.dir, self.recording, base)?;
            base = base
                .checked_add(self.geometry.segment_length)
                .ok_or(SegmentError::PositionOverflow)?;
        }
        if removing {
            self.disk.sync_dir(&self.dir)?;
        }
        self.start = position;
        self.restored = false;
        self.finished.retain(|open| open.base >= floor_base);
        self.gaps.retain(|(_, to)| *to > position);
        if let Some(first) = self.gaps.first_mut() {
            first.0 = first.0.max(position);
        }
        self.failed = false;
        Ok(position)
    }

    /// Truncates the recording to `position`, the end of a write (or the
    /// start): everything after it is removed, on disk and in the store,
    /// and what is kept is durable on return. Returns the durable
    /// position, `position`.
    ///
    /// A crash at any point inside leaves a recording that recovers either
    /// as it was or to `position`. First everything is synced, and an
    /// invalid entry is written right after the last write kept and
    /// synced: from then on recovery cuts there, and removes every later
    /// segment without reading it. Then the data file is shortened, the
    /// later segments are removed, and the invalid entry is dropped.
    ///
    /// # Errors
    ///
    /// [`SegmentError::InvalidTruncate`] for a position outside `[start,
    /// written]` or inside a write, which changes nothing;
    /// [`SegmentError::Failed`] after an earlier failure; the operating
    /// system's errors, after which the store fails until recovered.
    pub fn truncate(&mut self, position: u64) -> Result<u64, SegmentError> {
        if self.stopped {
            return Err(SegmentError::Stopped {
                recording: self.recording,
            });
        }
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let invalid = SegmentError::InvalidTruncate {
            position,
            start: self.start,
            written: self.written,
        };
        if position < self.start || position > self.written {
            return Err(invalid);
        }
        // The segment that keeps the last write: at a segment's end, the
        // one it ends; at the start, the first.
        let segment_length = self.geometry.segment_length;
        let base = if position > self.start && position.is_multiple_of(segment_length) {
            position
                .checked_sub(segment_length)
                .ok_or(SegmentError::PositionOverflow)?
        } else {
            self.geometry.base_of(position)
        };
        let result = self.boundary(base, position);
        let entries = match self.guard(result)? {
            Some(entries) => entries,
            None => return Err(invalid),
        };
        let result = self.cut(base, entries, position);
        self.guard(result)?;
        Ok(self.durable)
    }

    /// The number of entries of the segment at `base` that end at
    /// `position`; `None` when no write ends there.
    fn boundary(&mut self, base: u64, position: u64) -> Result<Option<u64>, SegmentError> {
        let index = self
            .disk
            .open(&self.dir.join(index_name(self.recording, base)))?;
        let mut header = [0u8; HEADER_BYTES];
        self.disk.read_at(&index, 0, &mut header)?;
        let HeaderRead::Valid(header) = Header::read(Some(&header)) else {
            return Err(SegmentError::BadHeader {
                base,
                problem: HeaderProblem::Corrupt,
            });
        };
        let mut at = header.start;
        let mut entries = 0u64;
        let length = self.disk.len(&index)?;
        while at < position {
            let offset = entry_offset(entries).ok_or(SegmentError::PositionOverflow)?;
            if offset >= length {
                return Ok(None);
            }
            let mut bytes = [0u8; 32];
            self.disk.read_at(&index, offset, &mut bytes)?;
            let Some(Ok(entry)) = Entry::decode(&bytes) else {
                return Ok(None);
            };
            at = entry.end().ok_or(SegmentError::PositionOverflow)?;
            entries = entries
                .checked_add(1)
                .ok_or(SegmentError::PositionOverflow)?;
        }
        Ok((at == position).then_some(entries))
    }

    /// Cuts the recording after the first `entries` entries of the segment
    /// at `base`, which end at `position` (see [`SegmentStore::truncate`]
    /// for the order).
    fn cut(&mut self, base: u64, entries: u64, position: u64) -> Result<(), SegmentError> {
        self.reader = None;
        self.sync_behind()?;
        self.sync_open()?;
        let index_path = self.dir.join(index_name(self.recording, base));
        let data_path = self.dir.join(data_name(self.recording, base));
        let index = self.disk.open(&index_path)?;
        let data = self.disk.open(&data_path)?;
        // From here a crash may recover to `position`: nothing past it is
        // claimed written or durable any more.
        self.written = position;
        self.durable = self.durable.min(position);
        // The invalid entry: its own CRC fails, so recovery cuts there.
        let keep = entry_offset(entries).ok_or(SegmentError::PositionOverflow)?;
        let terminator = entry_offset(
            entries
                .checked_add(1)
                .ok_or(SegmentError::PositionOverflow)?,
        )
        .ok_or(SegmentError::PositionOverflow)?;
        self.disk.write_at(&index, keep, &[0u8; 32])?;
        self.disk.set_len(&index, terminator)?;
        self.disk.sync(&index)?;
        let length = position
            .checked_sub(base)
            .ok_or(SegmentError::PositionOverflow)?;
        self.disk.set_len(&data, length)?;
        self.disk.sync(&data)?;
        // The open and finished segments go before their files do.
        self.current = None;
        self.finished.clear();
        for later in bases(self.recording, &self.disk.list(&self.dir)?)
            .into_iter()
            .filter(|later| *later > base)
            .rev()
        {
            remove_segment(&mut self.disk, &self.dir, self.recording, later)?;
        }
        self.disk.sync_dir(&self.dir)?;
        self.disk.set_len(&index, keep)?;
        self.disk.sync(&index)?;
        self.gaps.retain(|(from, _)| *from < position);
        self.written = position;
        self.durable = position;
        self.unsynced_behind = None;
        self.current = Some(Open {
            base,
            data,
            index,
            entries,
            dirty: false,
        });
        Ok(())
    }

    /// Whether the store records a gap at the written position: it merges
    /// with the last one, or fewer than [`MAX_GAPS`] are recorded.
    #[must_use]
    pub fn gap_fits(&self) -> bool {
        self.gaps.len() < MAX_GAPS || self.gaps.last().is_some_and(|last| last.1 == self.written)
    }

    /// Sets the record time stamped on the entries written next: the
    /// recorder's monotonic clock in nanoseconds. 0 means unknown, so a
    /// time of 0 is stamped as 1.
    pub fn stamp(&mut self, now_ns: u64) {
        self.time_ns = now_ns.max(1);
    }

    /// Reads `buf.len()` bytes at `position`, within `[start, written)`.
    ///
    /// # Errors
    ///
    /// [`SegmentError::OutOfRange`], and the operating system's errors.
    pub fn read(&mut self, position: u64, buf: &mut [u8]) -> Result<(), SegmentError> {
        let length = u64::try_from(buf.len()).map_err(|_| SegmentError::PositionOverflow)?;
        let end = position.checked_add(length);
        let Some(end) = end.filter(|end| position >= self.start && *end <= self.written) else {
            return Err(SegmentError::OutOfRange {
                position,
                length,
                start: self.start,
                written: self.written,
            });
        };
        if let Some(&(from, to)) = self
            .gaps
            .iter()
            .find(|(from, to)| *from < end && position < *to)
        {
            return Err(SegmentError::Gap { from, to });
        }
        let mut position = position;
        let mut buf = buf;
        while !buf.is_empty() {
            let base = self.geometry.base_of(position);
            let room = base
                .checked_add(self.geometry.segment_length)
                .and_then(|end| end.checked_sub(position))
                .ok_or(SegmentError::PositionOverflow)?;
            let take = usize::try_from(room).map_or(buf.len(), |room| room.min(buf.len()));
            let (chunk, rest) = buf.split_at_mut(take);
            let offset = position
                .checked_sub(base)
                .ok_or(SegmentError::PositionOverflow)?;
            match self.current.as_ref().filter(|open| open.base == base) {
                Some(open) => self.disk.read_at(&open.data, offset, chunk)?,
                None => match self.reader.as_ref().filter(|(at, _)| *at == base) {
                    Some((_, file)) => self.disk.read_at(file, offset, chunk)?,
                    None => {
                        self.reader = None;
                        let path = self.dir.join(data_name(self.recording, base));
                        let file = self.disk.open_read(&path)?;
                        self.disk.read_at(&file, offset, chunk)?;
                        self.reader = Some((base, file));
                    }
                },
            }
            position = position
                .checked_add(u64::try_from(take).map_err(|_| SegmentError::PositionOverflow)?)
                .ok_or(SegmentError::PositionOverflow)?;
            buf = rest;
        }
        Ok(())
    }

    /// Whether `bytes`, as read at `position`, are what the index says
    /// was written there: every write the range touches is in the index
    /// of its segment, the writes adjoin over the whole range, and what
    /// each stored matches the checksum its entry holds of it. It is the
    /// check [`SegmentStore::open_verified`] makes of a whole recording,
    /// made of one range: a store opened by
    /// [`SegmentStore::open_indexed`] has not made it (karyos#1391).
    ///
    /// A write the range holds only a part of, which may be as long as a
    /// segment, is checked whole from its file, read in pieces of at most
    /// 64 KiB, and `bytes` must agree with the file where they hold it.
    /// That read also takes the checksum of each range of the write that
    /// follows, of the length of `bytes`. So when the ranges are given in
    /// order, each of that length and starting where the one before
    /// ended, the write is read once for the check: a later range of it
    /// is matched against the checksum that read took of its bytes, and
    /// is refused when what it holds differs from what that read held.
    /// No range matches on the strength of a check still to come. Each
    /// byte is read once for the check beside the caller's own read,
    /// whatever the length of a write, and the memory used is 4 bytes a
    /// range of the write, for at most 4096 ranges: past them, or for a
    /// range of another length or out of order, the write is checked
    /// from its file again.
    ///
    /// # Errors
    ///
    /// [`SegmentError::Failed`] after an earlier failure,
    /// [`SegmentError::OutOfRange`] for a range outside `[start,
    /// written)`, and the operating system's errors.
    pub fn matches_index(&mut self, position: u64, bytes: &[u8]) -> Result<bool, SegmentError> {
        if self.failed {
            return Err(SegmentError::Failed);
        }
        let length = u64::try_from(bytes.len()).map_err(|_| SegmentError::PositionOverflow)?;
        let end = position.checked_add(length);
        let Some(end) = end.filter(|end| position >= self.start && *end <= self.written) else {
            return Err(SegmentError::OutOfRange {
                position,
                length,
                start: self.start,
                written: self.written,
            });
        };
        let mut covered = position;
        while covered < end {
            let base = self.geometry.base_of(covered);
            let Some(entries) = self.entries_over(base, covered, end)? else {
                return Ok(false);
            };
            for entry in entries {
                // The first holds `covered`; each next starts where the
                // one before ended.
                let Some(entry_end) = entry.end().filter(|entry_end| *entry_end > covered) else {
                    return Ok(false);
                };
                if entry.start > covered || !self.entry_matches(entry, position, bytes)? {
                    return Ok(false);
                }
                covered = entry_end;
            }
            // The entries of a segment reach its end, or the range's.
            if covered < end && self.geometry.base_of(covered) == base {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The index entries of the segment at `base` that hold a byte of
    /// `[from, end)`, in order; `None` when one of them, or one read to
    /// find them, does not decode.
    fn entries_over(
        &mut self,
        base: u64,
        from: u64,
        end: u64,
    ) -> Result<Option<Vec<Entry>>, SegmentError> {
        let opened;
        let index = match self.current.as_ref().filter(|open| open.base == base) {
            Some(open) => &open.index,
            None => {
                opened = self
                    .disk
                    .open_read(&self.dir.join(index_name(self.recording, base)))?;
                &opened
            }
        };
        let count = self.disk.len(index)?.saturating_sub(HEADER) / ENTRY;
        // Entries are in order of position: the first that ends past
        // `from`, by bisection.
        let (mut low, mut high) = (0u64, count);
        while low < high {
            let middle = low.saturating_add(high.saturating_sub(low) / 2);
            let Some(entry) = read_entry(&mut self.disk, index, middle)? else {
                return Ok(None);
            };
            if entry.end().is_some_and(|entry_end| entry_end > from) {
                high = middle;
            } else {
                low = middle.saturating_add(1);
            }
        }
        let mut entries = Vec::new();
        while low < count {
            let Some(entry) = read_entry(&mut self.disk, index, low)? else {
                return Ok(None);
            };
            if entry.start >= end {
                break;
            }
            entries.push(entry);
            low = low.saturating_add(1);
        }
        Ok(Some(entries))
    }

    /// Whether what `entry` stored matches the checksum it holds of it:
    /// taken from `bytes`, read at `position`, where they hold it whole.
    /// A write they hold a part of is checked from its file when it is
    /// first met ([`SegmentStore::spanning_checked`]) and by the checksum
    /// of its parts from then on. A recorded loss matches nothing.
    fn entry_matches(
        &mut self,
        entry: Entry,
        position: u64,
        bytes: &[u8],
    ) -> Result<bool, SegmentError> {
        let stored = match entry.kind {
            EntryKind::Data => entry.length,
            EntryKind::Fill if entry.length >= FILL_RECORD_LEN => FILL_RECORD_LEN,
            EntryKind::Fill | EntryKind::Gap => return Ok(false),
        };
        let length = usize::try_from(stored).map_err(|_| SegmentError::PositionOverflow)?;
        let held = entry
            .start
            .checked_sub(position)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| bytes.get(offset..offset.checked_add(length)?));
        if let Some(held) = held {
            return Ok(crc32c(held) == entry.data_crc);
        }
        // The part of the write the range holds: `[from, to)`, which is
        // empty past what a fill stored.
        let Some(stored_end) = entry.start.checked_add(u64::from(stored)) else {
            return Ok(false);
        };
        let range_end = u64::try_from(bytes.len())
            .ok()
            .and_then(|length| position.checked_add(length))
            .ok_or(SegmentError::PositionOverflow)?;
        let from = entry.start.max(position);
        let to = stored_end.min(range_end).max(from);
        let part = usize::try_from(from.saturating_sub(position))
            .ok()
            .zip(usize::try_from(to.saturating_sub(position)).ok())
            .and_then(|(from, to)| bytes.get(from..to))
            .ok_or(SegmentError::PositionOverflow)?;
        // A later range of a write already checked whole: the range the
        // check expected next, matched against the checksum that read
        // took of it. What it holds is what was checked, or it is refused.
        if let Some(mut spanning) = self.spanning.take()
            && spanning.start == entry.start
            && spanning.next == from
            && (part.len() == spanning.length || (to == stored_end && part.len() < spanning.length))
            && let Some(expected) = spanning.ranges.pop_front()
        {
            if crc32c(part) != expected {
                return Ok(false);
            }
            if to < stored_end {
                spanning.next = to;
                self.spanning = Some(spanning);
            }
            return Ok(true);
        }
        let checked = self.spanning_checked(entry, stored_end, from, part, bytes.len())?;
        let matched = checked.is_some();
        self.spanning = checked.filter(|_| to < stored_end);
        Ok(matched)
    }

    /// Checks from its file the write of `entry`, which ends at
    /// `stored_end`, in pieces of at most [`CHECK_PIECE`]: its checksum
    /// is the entry's, and where it holds `part`, read at `from`, the two
    /// agree. The same read takes the checksum of each range of `length`
    /// bytes of the write after `part`, the last one shorter, which is
    /// what is returned for the ranges that follow; `None` when the write
    /// does not match.
    fn spanning_checked(
        &mut self,
        entry: Entry,
        stored_end: u64,
        from: u64,
        part: &[u8],
        length: usize,
    ) -> Result<Option<Spanning>, SegmentError> {
        let length = length.max(1);
        let to = from.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX));
        let mut whole = Crc32c::new();
        let mut agree = true;
        let mut ranges = VecDeque::new();
        let (mut range, mut left) = (Crc32c::new(), length);
        let mut piece = vec![0u8; CHECK_PIECE];
        let mut at = entry.start;
        while at < stored_end {
            let take = usize::try_from(stored_end.saturating_sub(at))
                .map_or(CHECK_PIECE, |rest| rest.min(CHECK_PIECE));
            let read = piece.get_mut(..take).unwrap_or_default();
            self.read(at, read)?;
            whole.update(read);
            // What of this piece is before `from`, what is in `part`, and
            // what is after it, in the ranges that follow.
            let head = usize::try_from(from.saturating_sub(at)).map_or(take, |head| head.min(take));
            let skipped = usize::try_from(at.saturating_sub(from)).unwrap_or(usize::MAX);
            let shared = part.get(skipped..).unwrap_or_default();
            let ours = read.get(head..).unwrap_or_default();
            let both = shared.len().min(ours.len());
            agree &= shared.get(..both) == ours.get(..both);
            let tail = usize::try_from(to.saturating_sub(at)).map_or(take, |skip| skip.min(take));
            let mut after = read.get(tail..).unwrap_or_default();
            while !after.is_empty() && ranges.len() < CHECK_RANGES {
                let (now, later) = after.split_at(left.min(after.len()));
                range.update(now);
                left = left.saturating_sub(now.len());
                after = later;
                if left == 0 {
                    ranges.push_back(range.finish());
                    (range, left) = (Crc32c::new(), length);
                }
            }
            at = at.saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
        }
        if left < length && ranges.len() < CHECK_RANGES {
            ranges.push_back(range.finish());
        }
        Ok(
            (agree && whole.finish() == entry.data_crc).then_some(Spanning {
                start: entry.start,
                next: to,
                length,
                ranges,
            }),
        )
    }

    /// Recovers recording `recording` in `dir` after a crash or a close:
    /// keeps every whole, checked write in order, cuts at the first that
    /// is not, removes later segments, and makes what it kept durable. It
    /// applies the plan [`SegmentStore::verify`] reports.
    ///
    /// # Errors
    ///
    /// [`SegmentError::NotFound`] when no segment has a valid header (the
    /// recording's creation did not complete; its files are removed),
    /// [`SegmentError::BadHeader`] and the other refusals of
    /// [`SegmentStore::verify`], which remove nothing, and the operating
    /// system's errors.
    pub fn recover(
        disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
    ) -> Result<Recovered<D>, SegmentError> {
        Self::recover_reporting(disk, dir, recording, geometry, policy)
            .map_err(|failure| failure.error)
    }

    /// [`SegmentStore::recover`], telling a failure that came once it had
    /// begun changing the recording's files from one that changed nothing
    /// ([`RecoverFailure::changed`]; karyos#1384 review).
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::recover`].
    pub fn recover_reporting(
        disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
    ) -> Result<Recovered<D>, RecoverFailure> {
        let mut changed = false;
        Self::recover_marking(disk, dir, recording, geometry, policy, None, &mut changed)
            .map_err(|error| RecoverFailure { error, changed })
    }

    /// [`SegmentStore::recover_reporting`] for the settle of a recording a
    /// crash left open (ADR-0134; karyos#1422): only the last segments
    /// `policy` can have left with writes never synced are read whole, each
    /// write checked against its entry's checksum as a recovery checks it.
    /// The segments before them, which `policy` synced before it created
    /// the next ones, are checked from their index alone: every entry as a
    /// verification checks it, and the data file for its length, never
    /// read. Under [`SyncPolicy::None`] every segment is read whole.
    ///
    /// A byte of data changed in one of those older segments after its
    /// sync is not found here: [`SegmentStore::verify`] finds it, and so
    /// does a seal's check of the range. A restore's scan of its files
    /// reads them whole all the same (ADR-0104, decision 6).
    ///
    /// `policy` must be the policy the recording was written under, as the
    /// catalog records it with the recording: the bound is only as sound
    /// as that. Given a policy that syncs more than the recording's did, a
    /// segment that can hold writes never synced is checked from its index
    /// alone, and zeros a crash left under valid entries there are kept.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::recover`].
    pub fn recover_settling(
        disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
    ) -> Result<Recovered<D>, RecoverFailure> {
        let mut changed = false;
        Self::recover_marking(
            disk,
            dir,
            recording,
            geometry,
            policy,
            policy.unsynced_segments(),
            &mut changed,
        )
        .map_err(|error| RecoverFailure { error, changed })
    }

    /// [`SegmentStore::recover`], setting `changed` before its first
    /// removal or truncation, and reading whole only the recording's last
    /// `whole_last` segments when that is bounded ([`scan_recording`]).
    fn recover_marking(
        mut disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
        whole_last: Option<usize>,
        changed: &mut bool,
    ) -> Result<Recovered<D>, SegmentError> {
        let (plan, files) = scan_recording(
            &mut disk,
            dir,
            recording,
            geometry,
            Access::Write,
            whole_last,
        )?;
        remove_stale(&mut disk, dir, recording, changed)?;
        if let (Some(kept), Some((_, index))) = (plan.kept, &files)
            && let Some(length) = kept.index_length
        {
            *changed = true;
            disk.set_len(index, length)?;
        }
        for dropped in &plan.dropped {
            *changed = true;
            remove_segment(&mut disk, dir, recording, dropped.base)?;
        }
        let (Some(kept), Some((data, index))) = (plan.kept, files) else {
            return Err(SegmentError::NotFound { recording });
        };
        // What lies beyond the kept writes is never read; dropping it keeps
        // the file's length at its written end.
        if let Some(length) = kept.data_length {
            *changed = true;
            disk.set_len(&data, length)?;
        }
        disk.sync(&data)?;
        disk.sync(&index)?;
        disk.sync_dir(dir)?;
        let store = Self::recovered(
            disk,
            dir,
            recording,
            geometry,
            policy,
            kept,
            (data, index),
            plan.gaps,
            plan.offloaded,
        );
        Ok(Recovered {
            store,
            cut: plan.cut,
            dropped_segments: u32::try_from(plan.dropped.len())
                .map_err(|_| SegmentError::PositionOverflow)?,
        })
    }

    /// Opens recording `recording` in `dir` for reading, as
    /// [`SegmentStore::recover`] would leave it, changing nothing: the plan
    /// of [`SegmentStore::verify`] applied in memory only. What recovery
    /// would cut is past `written` and never read; a segment it would drop
    /// lies past the cut. It opens the files for reading, so it runs on a
    /// read-only directory, and every write fails there.
    ///
    /// # Errors
    ///
    /// [`SegmentStore::recover`]'s refusals, and the operating system's
    /// errors.
    pub fn open_verified(
        disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
    ) -> Result<Self, SegmentError> {
        Self::open_scanned(
            disk,
            dir,
            recording,
            geometry,
            policy,
            Access::Read,
            &mut || false,
        )?
        .ok_or(SegmentError::NotFound { recording })
    }

    /// Opens recording `recording` in `dir` for reading from its index
    /// alone, changing nothing: as [`SegmentStore::open_verified`], but
    /// the data an index entry describes is not read to open the store.
    /// Every entry is checked as there (its own checksum, its place after
    /// the one before), and its data only for being in the file: a data
    /// file too short for an entry cuts the recording at it. So the cost
    /// of opening is the recording's index files, not its data, and a
    /// caller that reads a part of a large recording reads that part
    /// (karyos#1380, karyos#1391).
    ///
    /// A read returns the bytes as the files hold them. Damage inside a
    /// data file, which [`SegmentStore::open_verified`] and
    /// [`SegmentStore::verify`] find by the entry's checksum of its data
    /// and cut the recording at, is not found by this open:
    /// [`SegmentStore::matches_index`] makes that check of a range read.
    ///
    /// # Errors
    ///
    /// As [`SegmentStore::open_verified`].
    pub fn open_indexed(
        disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
    ) -> Result<Self, SegmentError> {
        Self::open_scanned(
            disk,
            dir,
            recording,
            geometry,
            policy,
            Access::Index,
            &mut || false,
        )?
        .ok_or(SegmentError::NotFound { recording })
    }

    /// Opens stopped recording `recording` in `dir` as
    /// [`SegmentStore::recover`] leaves it, opening its segment files for
    /// writing only where the recovery must change one (karyos#1407).
    ///
    /// The scan is [`SegmentStore::recover`]'s, read-only, with the same
    /// checks and refusals. When its plan cuts nothing, truncates no file
    /// and drops no segment at or above the floor, the store is returned
    /// on read-only handles, after the same syncs, with a purge's or a
    /// restore's leftover temporary files removed as recovery removes
    /// them. Segments left below the floor stay for the caller, which
    /// releases and removes them as a purge does (ADR-0104, decision 4).
    /// Such a store takes no write ([`SegmentError::Stopped`]); the
    /// floor record, the files below the floor and a restore's new files
    /// are what it changes. Otherwise the recovery runs, read-write, as
    /// [`SegmentStore::recover`].
    ///
    /// So a stopped recording whose segment files carry the immutable
    /// attribute opens, and the attribute is never released to repair
    /// one that needs a recovery write.
    ///
    /// # Errors
    ///
    /// [`SegmentStore::recover`]'s, and [`SegmentError::NotWritable`]
    /// when the recovery's write, or on the read-only path the removal
    /// of a leftover temporary file, is refused for lack of permission,
    /// saying whether a file had changed before.
    pub fn open_stopped(
        mut disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
    ) -> Result<Self, SegmentError>
    where
        D: Clone,
    {
        let (plan, files) =
            scan_recording(&mut disk, dir, recording, geometry, Access::Read, None)?;
        let mut probe = disk.clone();
        // An index is shortened only at a cut (`scan_segment`), so no cut
        // means no index truncation; the data file can still hold bytes
        // past the last write.
        if let (Some(kept), Some((data, index))) = (plan.kept, files)
            && plan.cut.is_none()
            && kept.data_length.is_none()
            && plan
                .dropped
                .iter()
                .all(|dropped| dropped.reason == DropReason::Purged)
        {
            // A refusal after a leftover was removed says so, as
            // recovery's does.
            let mut changed = false;
            let removed = remove_stale(&mut disk, dir, recording, &mut changed);
            if let Err(error) = removed {
                return Err(not_writable(error, changed, &mut probe, dir, recording));
            }
            // As recovery: the kept files and then the names, so the
            // durable position never rests on a directory entry a crash
            // can still take.
            disk.sync(&data)?;
            disk.sync(&index)?;
            disk.sync_dir(dir)?;
            let mut store = Self::recovered(
                disk,
                dir,
                recording,
                geometry,
                policy,
                kept,
                (data, index),
                plan.gaps,
                plan.offloaded,
            );
            store.stopped = true;
            return Ok(store);
        }
        Self::recover_reporting(disk, dir, recording, geometry, policy)
            .map(|recovered| recovered.store)
            .map_err(|failure| {
                not_writable(failure.error, failure.changed, &mut probe, dir, recording)
            })
    }

    /// [`SegmentStore::open_indexed`], asking `spent` before each segment
    /// and every [`SCAN_ASK_ENTRIES`] entries of its index: once it has
    /// said the caller's time is over, nothing more is read and the store
    /// is not opened (`None`). The sealing at recovery opens a recording
    /// this way, inside its budget (karyos#1420): the index files of a
    /// large recording are many reads.
    pub(crate) fn open_indexed_until(
        disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
        spent: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Self>, SegmentError> {
        Self::open_scanned(disk, dir, recording, geometry, policy, Access::Index, spent)
    }

    /// The store a read-only scan of the recording leaves; `None` when
    /// `spent` stopped the scan.
    fn open_scanned(
        mut disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
        access: Access,
        spent: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Self>, SegmentError> {
        let Some((plan, files)) =
            scan_recording_until(&mut disk, dir, recording, geometry, access, None, spent)?
        else {
            return Ok(None);
        };
        let (Some(kept), Some(files)) = (plan.kept, files) else {
            return Err(SegmentError::NotFound { recording });
        };
        Ok(Some(Self::recovered(
            disk,
            dir,
            recording,
            geometry,
            policy,
            kept,
            files,
            plan.gaps,
            plan.offloaded,
        )))
    }

    /// The store a recovery plan leaves, its newest segment `kept` open.
    #[allow(clippy::too_many_arguments, reason = "the store's fields, once")]
    fn recovered(
        disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
        policy: SyncPolicy,
        kept: KeptSegment,
        (data, index): KeptFiles<D>,
        gaps: Vec<(u64, u64)>,
        offloaded: Option<(u64, bool)>,
    ) -> Self {
        Self {
            disk,
            dir: dir.to_path_buf(),
            recording,
            geometry,
            policy,
            start: kept.start,
            offloaded: offloaded.map(|(offloaded, _)| offloaded),
            restored: offloaded.is_some_and(|(_, restored)| restored),
            written: kept.written,
            durable: kept.written,
            current: Some(Open {
                base: kept.base,
                data,
                index,
                entries: kept.entries,
                dirty: false,
            }),
            reader: None,
            spanning: None,
            gaps,
            finished: Vec::new(),
            unsynced_behind: None,
            last_sync_ns: 0,
            synced_since_tick: false,
            failed: false,
            stopped: false,
            time_ns: 0,
            #[cfg(test)]
            skip_index_sync: false,
        }
    }

    /// Ends the store's view at `end`, in memory only, for a store opened
    /// by [`SegmentStore::open_verified`]: what lies past it is not
    /// written, and a range up to it that the store does not hold is a
    /// gap. It is more lenient than [`SegmentStore::recover`] with a
    /// truncation or a gap: an end inside a write, an end below the start
    /// and any number of gaps are taken as they are, which a read-only
    /// view may do and a recovery may not.
    pub(crate) fn view_until(&mut self, end: u64) {
        if self.written > end {
            self.written = end.max(self.start);
            self.durable = self.durable.min(self.written);
        } else if self.written < end {
            self.gaps.push((self.written, end));
            self.written = end;
            self.durable = end;
        }
    }

    /// Reports what [`SegmentStore::recover`] would do to recording
    /// `recording` in `dir`, changing nothing: it only lists the directory,
    /// opens files for reading and reads them, so it runs on a read-only
    /// directory too. `recover` applies the same scan, so the two agree.
    ///
    /// # Errors
    ///
    /// The refusals of [`SegmentStore::recover`] other than
    /// [`SegmentError::NotFound`], which is a plan with no kept segment,
    /// and the operating system's errors.
    pub fn verify(
        mut disk: D,
        dir: &Path,
        recording: u64,
        geometry: Geometry,
    ) -> Result<RecoveryPlan, SegmentError> {
        scan_recording(&mut disk, dir, recording, geometry, Access::Read, None)
            .map(|(plan, _)| plan)
    }
}

/// How a scan opens the files it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// For reading only: a verification.
    Read,
    /// For reading only, and from the index alone: every entry is checked
    /// as a verification checks it, and the data an entry describes is
    /// checked for its length only, never read.
    Index,
    /// For reading and writing: a recovery, which then applies the plan.
    Write,
    /// For reading and writing, and checked from the index alone as
    /// [`Access::Index`] checks: a settle's recovery of a segment the
    /// recording's sync policy synced before the crash (ADR-0134).
    WriteIndex,
}

impl Access {
    /// This access, checking from the index alone.
    const fn index_only(self) -> Self {
        match self {
            Self::Read | Self::Index => Self::Index,
            Self::Write | Self::WriteIndex => Self::WriteIndex,
        }
    }
}

/// The kept segment's data and index files.
type KeptFiles<D> = (<D as Disk>::File, <D as Disk>::File);

/// Removes `recording`'s leftover temporary files in `dir`, setting
/// `changed` before the first: a purge's floor record not renamed yet (the
/// purge never began) and a restore's files not renamed into place (it
/// never began; ADR-0104, decision 6). Only where there are some: a
/// recovery that writes nothing else runs on a read-only directory too.
fn remove_stale<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
    changed: &mut bool,
) -> Result<(), SegmentError> {
    let temporary = format!("{}.tmp", floor_name(recording));
    let names = disk.list(dir)?;
    let prefix = format!("{recording:016x}-");
    let mut stale: Vec<&String> = names
        .iter()
        .filter(|name| {
            **name == temporary || (name.starts_with(&prefix) && name.ends_with(".restoring"))
        })
        .collect();
    stale.sort();
    for name in &stale {
        *changed = true;
        disk.remove(&dir.join(name))?;
    }
    if !stale.is_empty() {
        disk.sync_dir(dir)?;
    }
    Ok(())
}

/// The base from which [`scan_recording`] scans every segment with its
/// access, under a bound of `whole_last` segments (ADR-0134): the base of
/// the `whole_last`-th last of the recording's own segments. Those are the
/// segments a scan from the index alone keeps, read once more for this.
/// A stray a crash left after the end (a segment whose files were created
/// and never written, or one after a cut) is dropped by that scan, so it
/// takes no place among them and cannot leave a segment of the recording
/// that may hold unsynced bytes to be checked from its index. Every
/// segment is scanned whole (`0`) with no bound or no more segments than
/// it.
fn whole_from<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
    geometry: Geometry,
    access: Access,
    whole_last: Option<usize>,
    bases: &[u64],
) -> Result<u64, SegmentError> {
    let Some(whole) = whole_last.filter(|whole| bases.len() > *whole) else {
        return Ok(0);
    };
    let (plan, _) = scan_recording(disk, dir, recording, geometry, access.index_only(), None)?;
    let dropped: std::collections::BTreeSet<u64> =
        plan.dropped.iter().map(|dropped| dropped.base).collect();
    let own: Vec<u64> = bases
        .iter()
        .copied()
        .filter(|base| !dropped.contains(base))
        .collect();
    Ok(own
        .len()
        .checked_sub(whole)
        .and_then(|from| own.get(from))
        .copied()
        .unwrap_or(0))
}

/// What a scan of a recording finds: its plan and the files it kept open.
type Scanned<D> = (RecoveryPlan, Option<KeptFiles<D>>);

/// Scans recording `recording`'s segments in order, changing nothing:
/// the plan, and the kept segment's data and index files. With
/// `whole_last` of `Some(n)`, only the recording's last `n` segments, and
/// any stray after them, are scanned with `access`; those before them are
/// checked from their index alone ([`Access::index_only`], [`whole_from`];
/// ADR-0134).
fn scan_recording<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
    geometry: Geometry,
    access: Access,
    whole_last: Option<usize>,
) -> Result<Scanned<D>, SegmentError> {
    // Never stopped: no time is ever over.
    scan_recording_until(
        disk,
        dir,
        recording,
        geometry,
        access,
        whole_last,
        &mut || false,
    )?
    .ok_or(SegmentError::NotFound { recording })
}

/// [`scan_recording`], asking `spent` before each segment and every
/// [`SCAN_ASK_ENTRIES`] entries of an index: `None` once it has said the
/// caller's time is over, with nothing more read (karyos#1420).
fn scan_recording_until<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
    geometry: Geometry,
    access: Access,
    whole_last: Option<usize>,
    spent: &mut dyn FnMut() -> bool,
) -> Result<Option<Scanned<D>>, SegmentError> {
    let floor = read_floor(disk, dir, recording)?;
    let bases = bases(recording, &disk.list(dir)?);
    let whole_from = whole_from(disk, dir, recording, geometry, access, whole_last, &bases)?;
    let mut scan = Scan {
        start: None,
        written: None,
        cut: None,
        kept: None,
        dropped: Vec::new(),
        gaps: Vec::new(),
        stopped: false,
    };
    let last = bases.last().copied();
    // Every segment from the floor's on is the recording; the floor's own
    // segment must be there to start it.
    let floor_record = floor;
    let floor = floor_record.map(|floor| floor.start);
    let floor_base = floor.map(|floor| geometry.base_of(floor));
    if let (Some(floor), Some(floor_base)) = (floor, floor_base)
        && !bases.contains(&floor_base)
    {
        return Err(SegmentError::FloorMissing { floor });
    }
    // The segments before `whole_from` are checked from their index.
    for base in bases {
        // Asked before each segment; inside one, `scan_segment` asks.
        if scan.stopped || spent() {
            scan.stopped = true;
            break;
        }
        if floor_base.is_some_and(|floor_base| base < floor_base) {
            scan.dropped.push(DroppedSegment {
                base,
                reason: DropReason::Purged,
            });
            continue;
        }
        // After a cut nothing continues the recording.
        if scan.cut.is_some() {
            scan.dropped.push(DroppedSegment {
                base,
                reason: DropReason::AfterCut,
            });
            continue;
        }
        let is_last = Some(base) == last;
        let (data_path, index_path) = (
            dir.join(data_name(recording, base)),
            dir.join(index_name(recording, base)),
        );
        match scan_segment(
            disk,
            (&data_path, &index_path),
            recording,
            geometry,
            base,
            is_last,
            if base < whole_from {
                access.index_only()
            } else {
                access
            },
            spent,
            &mut scan,
        )? {
            // The previous kept segment is finished; this one is the newest.
            Ok(kept) => scan.kept = Some(kept),
            Err(reason) => scan.dropped.push(DroppedSegment { base, reason }),
        }
    }
    if scan.stopped {
        return Ok(None);
    }
    // A purged recording starts at its floor, inside the floor's segment.
    let start = match (scan.start, floor) {
        (Some(start), Some(floor)) if floor > start => {
            if scan.written.is_none_or(|written| floor > written) {
                return Err(SegmentError::FloorMissing { floor });
            }
            scan.gaps.retain(|(_, to)| *to > floor);
            if let Some(first) = scan.gaps.first_mut() {
                first.0 = first.0.max(floor);
            }
            Some(floor)
        }
        (start, _) => start,
    };
    let (kept, files) = match (start, scan.kept) {
        (Some(start), Some(kept)) => {
            let written = scan.written.unwrap_or(start);
            let length = written
                .checked_sub(kept.base)
                .ok_or(SegmentError::PositionOverflow)?;
            let data_length = (disk.len(&kept.data)? > length).then_some(length);
            // Every entry the index file holds, a torn last one too.
            let held = disk
                .len(&kept.index)?
                .checked_sub(HEADER)
                .and_then(|bytes| bytes.checked_add(ENTRY - 1))
                .map_or(0, |bytes| bytes / ENTRY);
            // The kept entries are among those the file holds.
            let dropped_entries = held
                .checked_sub(kept.entries)
                .ok_or(SegmentError::PositionOverflow)?;
            (
                Some(KeptSegment {
                    base: kept.base,
                    start,
                    written,
                    entries: kept.entries,
                    index_length: kept.index_length,
                    data_length,
                    dropped_entries,
                }),
                Some((kept.data, kept.index)),
            )
        }
        _ => (None, None),
    };
    Ok(Some((
        RecoveryPlan {
            kept,
            cut: scan.cut,
            dropped: scan.dropped,
            gaps: scan.gaps,
            offloaded: floor_record
                .and_then(|floor| floor.offloaded.map(|offloaded| (offloaded, floor.restored))),
        },
        files,
    )))
}

/// A segment recovery keeps.
#[derive(Debug)]
struct Kept<F> {
    base: u64,
    data: F,
    index: F,
    entries: u64,
    /// The length its index is cut to, when the cut lies in it.
    index_length: Option<u64>,
}

/// Recovery's progress over the segments, in order.
#[derive(Debug)]
struct Scan<F> {
    start: Option<u64>,
    written: Option<u64>,
    cut: Option<Cut>,
    kept: Option<Kept<F>>,
    dropped: Vec<DroppedSegment>,
    gaps: Vec<(u64, u64)>,
    /// The caller's time ran out during the scan (karyos#1420): what the
    /// scan holds is partial, and nothing is made of it.
    stopped: bool,
}

/// How many entries of an index a scan reads between two questions to its
/// caller's `spent` ([`SegmentStore::open_indexed_until`]; karyos#1420): 32
/// KiB of index, so a scan stops within that much of reading once it is
/// told to.
#[cfg(not(test))]
const SCAN_ASK_ENTRIES: u64 = 1024;

/// In this crate's tests, every entry: their indexes are short.
#[cfg(test)]
const SCAN_ASK_ENTRIES: u64 = 1;

/// Adds the lost range `[from, to)` to `gaps`, joining it to the last one
/// when they touch; `false`, with nothing added, past [`MAX_GAPS`].
fn push_gap(gaps: &mut Vec<(u64, u64)>, from: u64, to: u64) -> bool {
    let full = gaps.len() >= MAX_GAPS;
    match gaps.last_mut() {
        Some(last) if last.1 == from => last.1 = to,
        _ if full => return false,
        _ => gaps.push((from, to)),
    }
    true
}

/// Removes both files of the segment at `base`, those that exist.
fn remove_segment<D: Disk>(
    disk: &mut D,
    dir: &Path,
    recording: u64,
    base: u64,
) -> Result<(), SegmentError> {
    for name in [data_name(recording, base), index_name(recording, base)] {
        match disk.remove(&dir.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Scans the segment at `base`, changing nothing: why it is removed, or
/// the segment, with where its index is cut at the first entry that does
/// not hold.
#[allow(
    clippy::too_many_arguments,
    reason = "one segment of one recovery: its place and the scan's state"
)]
fn scan_segment<D: Disk>(
    disk: &mut D,
    (data_path, index_path): (&Path, &Path),
    recording: u64,
    geometry: Geometry,
    base: u64,
    last: bool,
    access: Access,
    spent: &mut dyn FnMut() -> bool,
    scan: &mut Scan<D::File>,
) -> Result<Result<Kept<D::File>, DropReason>, SegmentError> {
    let bad = |problem| SegmentError::BadHeader { base, problem };
    // The data file is created before the index, but a crash can keep the
    // index's directory entry and lose the data file's: on the last
    // segment with no entry, that is a creation cut short.
    let open = |disk: &mut D, path: &Path| match access {
        Access::Read | Access::Index => disk.open_read(path),
        Access::Write | Access::WriteIndex => disk.open(path),
    };
    let data = match open(disk, data_path) {
        Ok(data) => Some(data),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let index = match open(disk, index_path) {
        Ok(index) => Some(index),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let read = match &index {
        Some(index) => {
            let mut bytes = [0u8; HEADER_BYTES];
            match disk.read_at(index, 0, &mut bytes) {
                Ok(()) => Header::read(Some(&bytes)),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Header::read(None),
                Err(error) => return Err(error.into()),
            }
        }
        None => HeaderRead::Missing,
    };
    // The header is durable before anything is written in the segment: a
    // header missing or torn with data or entries behind it was durable
    // once, so the segment was not being created, it is damaged.
    let empty = match (&data, &index) {
        (Some(data), Some(index)) => disk.len(data)? == 0 && disk.len(index)? <= HEADER,
        (None, Some(index)) => disk.len(index)? <= HEADER,
        (Some(data), None) => disk.len(data)? == 0,
        (None, None) => true,
    };
    let (header, data, index) = match (read, data, index) {
        (HeaderRead::Valid(header), Some(data), Some(index)) => (header, data, index),
        // A creation cut short: the index's directory entry survived the
        // crash, the data file's did not, and nothing was written. Only
        // the last segment can be one; elsewhere the data file was lost.
        (HeaderRead::Valid(_), None, Some(_)) if last && empty => {
            if scan.start.is_some() && scan.written.is_some_and(|written| written != base) {
                scan.cut = Some(Cut {
                    position: scan.written.unwrap_or(base),
                    reason: CutReason::NotContiguous,
                });
            }
            return Ok(Err(DropReason::CreationGap));
        }
        (HeaderRead::Valid(_), None, Some(_)) => return Err(bad(HeaderProblem::Incomplete)),
        (HeaderRead::Foreign, _, _) => return Err(bad(HeaderProblem::Foreign)),
        (HeaderRead::Torn, _, _) if !empty => return Err(bad(HeaderProblem::Corrupt)),
        (HeaderRead::Missing, _, Some(_)) if !empty => return Err(bad(HeaderProblem::Corrupt)),
        (HeaderRead::Missing, _, None) if !empty => return Err(bad(HeaderProblem::Incomplete)),
        // Only the last segment can be the one being created (at the
        // recording's start, or a roll, with nothing written in it).
        (HeaderRead::Missing | HeaderRead::Torn, _, _) if last => {
            if scan.start.is_some() && scan.written.is_some_and(|written| written != base) {
                scan.cut = Some(Cut {
                    position: scan.written.unwrap_or(base),
                    reason: CutReason::Header,
                });
            }
            return Ok(Err(DropReason::Creating));
        }
        _ => return Err(bad(HeaderProblem::Incomplete)),
    };
    if (
        header.recording,
        header.base,
        header.segment_length,
        header.term_length,
    ) != (
        recording,
        base,
        geometry.segment_length,
        geometry.term_length,
    ) {
        return Err(bad(HeaderProblem::Mismatch));
    }
    let segment_end = base
        .checked_add(geometry.segment_length)
        .ok_or(SegmentError::PositionOverflow)?;
    if header.start < base || header.start >= segment_end {
        return Err(bad(HeaderProblem::OutOfRange));
    }
    let segment_start = header.start;
    let next = scan.written.unwrap_or(segment_start);
    if scan.start.is_none() {
        scan.start = Some(segment_start);
    } else if segment_start != base || next != base {
        scan.cut = Some(Cut {
            position: next,
            reason: CutReason::NotContiguous,
        });
        return Ok(Err(DropReason::NotContiguous));
    }
    let length = disk.len(&index)?;
    // An index shorter than its header holds no entry.
    let whole = length
        .checked_sub(HEADER)
        .map_or(0, |entries| entries / ENTRY);
    let torn = length > HEADER && !(length - HEADER).is_multiple_of(ENTRY);
    let end = base
        .checked_add(geometry.segment_length)
        .ok_or(SegmentError::PositionOverflow)?;
    let mut expected_start = next;
    let mut kept = 0u64;
    let mut cut = None;
    let mut buffer = Vec::new();
    // An index-only scan holds an entry's data to its length alone.
    let data_length = match access {
        Access::Index | Access::WriteIndex => Some(disk.len(&data)?),
        Access::Read | Access::Write => None,
    };
    for index_entry in 0..whole {
        // The caller's time, asked inside a long index too (karyos#1420).
        if index_entry > 0 && index_entry.is_multiple_of(SCAN_ASK_ENTRIES) && spent() {
            scan.stopped = true;
            break;
        }
        let at = entry_offset(index_entry).ok_or(SegmentError::PositionOverflow)?;
        let mut bytes = [0u8; 32];
        disk.read_at(&index, at, &mut bytes)?;
        let Some(decoded) = Entry::decode(&bytes) else {
            cut = Some(CutReason::EntryChecksum);
            break;
        };
        let entry = decoded
            .map_err(|(position, kind)| SegmentError::UnknownEntryKind { position, kind })?;
        let entry_end = entry.end().ok_or(SegmentError::PositionOverflow)?;
        if entry.start != expected_start || entry_end > end || entry.length == 0 {
            cut = Some(CutReason::NotContiguous);
            break;
        }
        let offset = entry
            .start
            .checked_sub(base)
            .ok_or(SegmentError::PositionOverflow)?;
        let stored = match entry.kind {
            EntryKind::Data => entry.length,
            EntryKind::Fill if entry.length >= FILL_RECORD_LEN => FILL_RECORD_LEN,
            EntryKind::Fill => {
                cut = Some(CutReason::NotContiguous);
                break;
            }
            EntryKind::Gap => 0,
        };
        if stored > 0 {
            let mut matches = if let Some(data_length) = data_length {
                offset
                    .checked_add(u64::from(stored))
                    .is_some_and(|stored_end| stored_end <= data_length)
            } else {
                buffer.resize(
                    usize::try_from(stored).map_err(|_| SegmentError::PositionOverflow)?,
                    0,
                );
                match disk.read_at(&data, offset, &mut buffer) {
                    Ok(()) => crc32c(&buffer) == entry.data_crc,
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => false,
                    Err(error) => return Err(error.into()),
                }
            };
            // A fill's extent is in the file before its entry.
            let extent_end = entry_end
                .checked_sub(base)
                .ok_or(SegmentError::PositionOverflow)?;
            if entry.kind == EntryKind::Fill && disk.len(&data)? < extent_end {
                matches = false;
            }
            if !matches {
                cut = Some(CutReason::DataChecksum);
                break;
            }
        }
        // Only a crafted index holds more gaps than a store records.
        if entry.kind == EntryKind::Gap && !push_gap(&mut scan.gaps, entry.start, entry_end) {
            return Err(SegmentError::TooManyGaps);
        }
        expected_start = entry_end;
        kept = index_entry
            .checked_add(1)
            .ok_or(SegmentError::PositionOverflow)?;
    }
    if cut.is_none() && torn {
        cut = Some(CutReason::TornEntry);
    }
    let mut index_length = None;
    if let Some(reason) = cut {
        index_length = Some(entry_offset(kept).ok_or(SegmentError::PositionOverflow)?);
        scan.cut = Some(Cut {
            position: expected_start,
            reason,
        });
    }
    scan.written = Some(expected_start);
    Ok(Ok(Kept {
        base,
        data,
        index,
        entries: kept,
        index_length,
    }))
}
