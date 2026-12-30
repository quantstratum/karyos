// SPDX-License-Identifier: Apache-2.0

//! `karyos-catalog verify` (quantstratum-docs: karyos/SPEC.md §8.4,
//! "Verification"; karyos#665): the per-range integrity outcomes of an
//! archive directory, read only and offline.
//!
//! The logic is [`karyos_archive::integrity::verify`]; this module gathers
//! its evidence from the directory and prints the report. The trust is
//! supplied outside the export, in a trust file:
//!
//! ```text
//! # comments and blank lines are ignored
//! archive <64 hex digits>     the Archive's identity
//! authority <64 hex digits>   an authority public key (one or more)
//! journal <id>                the journal's identity (default 0)
//! time-journal <id>           the time evidence journal's identity, another
//!                             than the journal's; required to verify or
//!                             sign time evidence, never guessed
//! local <64 hex digits>       a store on this host, never external
//! anchors <64 hex digits>     an Archive this one anchors (circular)
//! ```
//!
//! Without `--trust`, every sealed range is `inconsistent` with reason
//! `untrusted_evidence`. Each `--anchors LOCATION=DIR` adds the operator
//! export store in DIR, which the operator identifies by its location
//! digest outside the export: an anchor counts only if it names that
//! location.
//!
//! A sealed range is shown with the counter of its seal record (`seal`) and
//! the digest of that record (`seal_digest`): 64 lower case hex digits, the
//! value the next record of the journal carries as its previous digest. It is
//! the digest of the record, not that of the bytes it seals. A range with no
//! seal has `null` for both in JSON and neither in the text. The digest is
//! that of the record as read, and no verdict: an `inconsistent` range has one
//! too, and only the outcome says what it is worth.
//!
//! Exit status: 0 when nothing is inconsistent, 1 when a range,
//! the journal or the copy catalog is, 2 for an error, including a report
//! that could not be written.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use karyos_archive::catalog::{CatalogError, list};
use karyos_archive::disk::{Disk, ReadOnly, StdDisk};
use karyos_archive::integrity::anchor::{ANCHOR_FILE, ANCHOR_LENGTH, Externality, StoredAnchors};
use karyos_archive::integrity::copies::{
    COPIES_FILE, COPY_RECORD_LENGTH, CopyRecord, CopyState, Enforcement, replay_current,
};
use karyos_archive::integrity::journal::{IntegrityError, read_records};
use karyos_archive::integrity::ledger::read_entries;
use karyos_archive::integrity::time::{self, Requirement, Verdict};
use karyos_archive::integrity::time_evidence;
use karyos_archive::integrity::trust::{
    Custody, HEADS_FILE, KEYS_FILE, PUBLIC_KEY_LENGTH, REGISTRY_ENTRY_LENGTH, SIGNED_HEAD_LENGTH,
    SignedHead, TrustRoot,
};
use karyos_archive::integrity::verify::{
    Evidence, OFFLOADED_COVERAGE, Outcome, RangeBytes, RangeReport, Residency, Verification, verify,
};
use karyos_archive::integrity::{SealKind, SealRecord};
use karyos_archive::segment::{
    SegmentError, SegmentStore, SyncPolicy, floor_of, recorded_geometry,
};

use crate::catalog::EXIT_ERROR;

/// Exit status when a range is inconsistent.
pub const EXIT_INCONSISTENT: u8 = 1;

/// The usage text of `karyos-catalog verify --help`.
pub const HELP: &str = "\
karyos-catalog verify: the integrity of an Archive's recordings (SPEC.md
section 8.4).

Usage: karyos-catalog verify <dir> [--trust FILE] [--anchors HEX=DIR]...
                             [--json]

  verify <dir>   recompute every sealed range's digest, walk the chain,
                 check the signed heads under the trust file and compare
                 with the anchors; read only. Each range is reported
                 verified, beyond_anchor, unsealed, purged or
                 inconsistent, with its reasons. Only verified supports a
                 tamper-evidence statement; every other outcome is
                 unverifiable (C-EXTRACT). A range with no surviving
                 seal is unsealed, or inconsistent when a trusted signed
                 head, an anchor or a break in the chain proves that the
                 journal lost records. A sealed range shows its seal
                 record: seal, its counter, and seal_digest, the
                 SHA-256 digest of the record in 64 lower case hex
                 digits, which the next record carries as its previous
                 digest. It is not the digest of the sealed bytes, and
                 no verdict: an inconsistent range has one too
  --trust FILE   the trust supplied outside the export: lines
                 `archive HEX`, `authority HEX`, `journal N`,
                 `time-journal N`, `local HEX`, `anchors HEX`; without
                 it nothing is trusted
  --anchors HEX=DIR
                 an operator export store of anchors (DIR/anchors.kya)
                 at the location HEX (64 hex digits), stated by the
                 operator; repeatable
  --time-requirement NS:GRAN
                 report the time verdict of the entries in
                 <dir>/time-evidence against this requirement: a maximum
                 divergence from UTC of NS nanoseconds and a granularity
                 of GRAN nanoseconds or finer (SPEC.md 8.4); without it
                 no time verdict is reported. A trace recording's losses
                 (ADR-0117) are reported beside it, each sealed range
                 with the lost journal and sequences, and the verdict is
                 then never met: no_evidence, capture incomplete. Among
                 the records its entries cover, those that state an
                 uncertainty past the granularity the recording declares
                 (karyosd --archive-trace-clock) are counted beside it
                 too, with the largest: they are out of session and have
                 no evidence.
                 Without it, a trace recording's entries are judged
                 against the requirement the recording carries for
                 their clock domain (karyosd --archive-time-requirement),
                 when --time-anchors is given; with it, the flag is the
                 verifier's own requirement and overrides what the
                 recordings carry. Each recording's declared
                 requirement is always shown beside the applied one, and
                 an applied one looser than declared (a larger divergence
                 or a coarser granularity) is flagged looser than
                 declared
  --recording ID the time verdict of recording ID alone: its entries,
                 uncovered ranges and losses; needs --time-requirement
                 or --time-anchors
  --time-anchors HEX=DIR
                 an operator export store of the anchors of
                 <dir>/time-evidence's own journal, as --anchors;
                 repeatable; required with --time-requirement, since
                 that journal has its own anchor store
  --json         one JSON object instead of text
  -h, --help     print this text

A recording whose segment store does not open is named on standard
error with its error, and none of its ranges is reported; every other
recording is.

Exit status: 0 nothing inconsistent; 1 a range, the journal or the copy
catalog inconsistent; 2 an error, a recording whose store does not open,
or a report that could not be written.
";

/// A parsed `verify` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyArgs {
    /// The archive directory.
    pub dir: PathBuf,
    /// The trust file.
    pub trust: Option<PathBuf>,
    /// The operator export anchor stores: each one's location, as the
    /// operator states it, and its directory.
    pub anchors: Vec<([u8; 32], PathBuf)>,
    /// JSON output.
    pub json: bool,
    /// The operator's time requirement; `None` reports no time verdict
    /// (karyos#1065).
    pub time_requirement: Option<Requirement>,
    /// The anchor stores of the entries' own journal, required with a
    /// time requirement.
    pub time_anchors: Vec<([u8; 32], PathBuf)>,
    /// The one recording whose time verdict is reported
    /// (`--recording`, ADR-0117 point 10); `None` reports every one.
    pub recording: Option<u64>,
}

/// A command line `verify` refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum UsageError {
    /// `--trust` with no file after it.
    #[error("--trust needs a file")]
    TrustNeedsFile,
    /// `--trust` given more than once.
    #[error("--trust given twice")]
    TrustTwice,
    /// `--anchors` with no value after it.
    #[error("--anchors needs HEX=DIR")]
    AnchorsNeedsValue,
    /// An `--anchors` value that is not text.
    #[error("--anchors HEX=DIR is not text")]
    AnchorsNotText,
    /// An `--anchors` value with no `=`.
    #[error("--anchors needs HEX=DIR: the store's location, then its directory")]
    AnchorsNoSeparator,
    /// An `--anchors` location that is not 64 hex digits.
    #[error(transparent)]
    AnchorsLocation(HexError),
    /// An unknown option.
    #[error("unknown option {0}")]
    UnknownOption(String),
    /// More than one directory.
    #[error("one directory only")]
    OneDirectoryOnly,
    /// No directory.
    #[error("verify needs a directory")]
    NoDirectory,
    /// `--time-requirement` without `--time-anchors`: the entries' journal
    /// has its own anchor store (ADR-0095).
    #[error("--time-requirement needs --time-anchors, the entries' own anchor store")]
    TimeAnchorsRequired,
    /// A `--time-requirement` that is not `NS:GRAN`.
    #[error("--time-requirement needs NS:GRAN, two numbers of nanoseconds")]
    TimeRequirement,
    /// A `--recording` that is not a recording id.
    #[error("--recording needs a recording id")]
    Recording,
    /// `--recording` without `--time-requirement` or `--time-anchors`: it
    /// selects a time verdict.
    #[error("--recording needs --time-requirement or --time-anchors")]
    RecordingNeedsRequirement,
}

/// A value that is not 64 hex digits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HexError {
    /// Not 64 characters long.
    #[error("{0:?} is not 64 hex digits")]
    Length(String),
    /// A character that is not a hex digit.
    #[error("{0:?} is not hex")]
    NotHex(String),
}

/// A malformed line of a trust file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LineError {
    /// A key with no value.
    #[error("{0:?} has no value")]
    NoValue(String),
    /// A key whose value is not 64 hex digits.
    #[error(transparent)]
    Hex(HexError),
    /// A `journal` value that is not a journal id.
    #[error("{0:?} is not a journal id")]
    JournalId(String),
    /// An unknown key.
    #[error("unknown key {0:?}")]
    UnknownKey(String),
}

/// A trust file `verify` refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TrustError {
    /// A malformed line, numbered from 1.
    #[error("line {line}: {error}")]
    Line {
        /// The line number, from 1.
        line: usize,
        /// What is wrong with it.
        error: LineError,
    },
    /// No `archive` line.
    #[error("the trust file names no archive")]
    NoArchive,
    /// No `authority` line.
    #[error("the trust file names no authority")]
    NoAuthority,
    /// The time evidence journal's identity is the journal's
    /// (karyos#1128).
    #[error("the time evidence journal needs a journal id of its own")]
    TimeJournal,
    /// No `time-journal` line, where time evidence is verified: its
    /// journal's identity is never guessed (karyos#1128).
    #[error("the trust file has no time-journal line: time evidence needs its journal's id")]
    NoTimeJournal,
}

/// A recording's store that cannot be opened or read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The segment store refused.
    #[error(transparent)]
    Segment(SegmentError),
    /// The directory could not be listed.
    #[error(transparent)]
    Io(io::Error),
    /// Segment files are there, but their geometry cannot be recovered.
    #[error("segment files whose geometry cannot be recovered")]
    UnrecoverableGeometry,
}

/// The errors of `karyos-catalog verify`, each with its context; they
/// are formatted only by [`run_verify`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// The command line.
    #[error("{0} (karyos-catalog verify --help for the usage)")]
    Usage(#[from] UsageError),
    /// The trust file could not be read.
    #[error("{}: {source}", path.display())]
    TrustRead {
        /// The trust file.
        path: PathBuf,
        /// The read error.
        source: io::Error,
    },
    /// The trust file is malformed.
    #[error("{}: {source}", path.display())]
    Trust {
        /// The trust file.
        path: PathBuf,
        /// What is wrong with it.
        source: TrustError,
    },
    /// An I/O error on a file or directory of the archive or an anchor
    /// store.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The I/O error.
        source: io::Error,
    },
    /// The catalog could not be listed.
    #[error("{}: {source}", dir.display())]
    Catalog {
        /// The archive directory.
        dir: PathBuf,
        /// The catalog error.
        source: CatalogError,
    },
    /// A recording's store could not be opened.
    #[error("{} recording {recording}: {source}", dir.display())]
    Store {
        /// The archive directory.
        dir: PathBuf,
        /// The recording.
        recording: u64,
        /// The store error.
        source: StoreError,
    },
    /// A range of a recording could not be read.
    #[error("{} recording {recording} [{start}, {end}): {source}", dir.display())]
    Read {
        /// The archive directory.
        dir: PathBuf,
        /// The recording.
        recording: u64,
        /// The range's start.
        start: u64,
        /// The range's end.
        end: u64,
        /// The read error.
        source: SegmentError,
    },
    /// A sealed range lies below the floor the recording's store records
    /// and no purge or offload record covers it. A purge whose floor
    /// moved and whose record is not chained yet reads so; a start of the
    /// Archive chains that record when the purge's intent is outstanding
    /// and passes its recheck, and otherwise leaves it. The verifier does
    /// not read the purge intents, so it cannot tell that purge from a
    /// floor that no intent explains.
    #[error(
        "{} recording {recording} [{start}, {end}): below the floor {floor} its store records, \
         and no purge or offload record covers it: a start of the Archive completes a purge \
         whose intent is outstanding and passes its recheck; this command does not read the \
         intents",
        dir.display()
    )]
    UncoveredBelowFloor {
        /// The archive directory.
        dir: PathBuf,
        /// The recording.
        recording: u64,
        /// The range's start.
        start: u64,
        /// The range's end.
        end: u64,
        /// The floor the store records.
        floor: u64,
    },
    /// The report could not be written.
    #[error("writing the report: {0}")]
    ReportWrite(io::Error),
    /// The copy catalog does not hold a change the chain commits.
    #[error("{}: copy catalog: {source}", dir.display())]
    Copies {
        /// The archive directory.
        dir: PathBuf,
        /// The error.
        source: karyos_archive::integrity::journal::IntegrityError,
    },
    /// The time evidence entries could not be read.
    #[error("{}: {source}", dir.display())]
    TimeEvidence {
        /// The entries' directory.
        dir: PathBuf,
        /// The error.
        source: time_evidence::StoreError,
    },
    /// A signed entry is invalid evidence (karyos#1137): the zero clock
    /// identity other than as the sentinel, or positions its directory's
    /// chain does not seal, or overlapping another entry of its subject.
    /// An integrity failure, never a verdict.
    #[error("{}: invalid time evidence entry of {recording} [{start}, {end}): {why}", dir.display())]
    InvalidTimeEvidence {
        /// The entries' directory.
        dir: PathBuf,
        /// The entry's recording or group.
        recording: u64,
        /// Its start.
        start: u64,
        /// Its end.
        end: u64,
        /// Why.
        why: &'static str,
    },
}

/// Parses the arguments after `verify`: `Ok(None)` for `--help`.
///
/// # Errors
///
/// The usage error.
pub fn parse_verify(
    args: impl IntoIterator<Item = OsString>,
) -> Result<Option<VerifyArgs>, UsageError> {
    let (mut dir, mut trust, mut anchors, mut json) = (None, None, Vec::new(), false);
    let mut time_requirement = None;
    let mut time_anchors = Vec::new();
    let mut recording = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(None),
            Some("--json") => json = true,
            Some("--time-anchors") => {
                let value = args.next().ok_or(UsageError::AnchorsNeedsValue)?;
                let value = value.to_str().ok_or(UsageError::AnchorsNotText)?;
                let (location, store) = value
                    .split_once('=')
                    .ok_or(UsageError::AnchorsNoSeparator)?;
                time_anchors.push((
                    hex32(location).map_err(UsageError::AnchorsLocation)?,
                    PathBuf::from(store),
                ));
            }
            Some("--recording") => {
                let value = args.next().ok_or(UsageError::Recording)?;
                recording = Some(
                    value
                        .to_str()
                        .and_then(|value| value.parse::<u64>().ok())
                        .filter(|id| *id != 0)
                        .ok_or(UsageError::Recording)?,
                );
            }
            Some("--time-requirement") => {
                let value = args.next().ok_or(UsageError::TimeRequirement)?;
                let (divergence, granularity) = value
                    .to_str()
                    .and_then(|value| value.split_once(':'))
                    .ok_or(UsageError::TimeRequirement)?;
                time_requirement = Some(Requirement {
                    max_divergence_ns: divergence
                        .parse()
                        .map_err(|_| UsageError::TimeRequirement)?,
                    max_granularity_ns: granularity
                        .parse()
                        .map_err(|_| UsageError::TimeRequirement)?,
                });
            }
            Some("--trust") => {
                let value = args.next().ok_or(UsageError::TrustNeedsFile)?;
                if trust.replace(PathBuf::from(value)).is_some() {
                    return Err(UsageError::TrustTwice);
                }
            }
            Some("--anchors") => {
                let value = args.next().ok_or(UsageError::AnchorsNeedsValue)?;
                let value = value.to_str().ok_or(UsageError::AnchorsNotText)?;
                let (location, store) = value
                    .split_once('=')
                    .ok_or(UsageError::AnchorsNoSeparator)?;
                anchors.push((
                    hex32(location).map_err(UsageError::AnchorsLocation)?,
                    PathBuf::from(store),
                ));
            }
            Some(flag) if flag.starts_with('-') => {
                return Err(UsageError::UnknownOption(flag.to_owned()));
            }
            _ => {
                if dir.replace(PathBuf::from(arg)).is_some() {
                    return Err(UsageError::OneDirectoryOnly);
                }
            }
        }
    }
    let dir = dir.ok_or(UsageError::NoDirectory)?;
    if time_requirement.is_some() && time_anchors.is_empty() {
        return Err(UsageError::TimeAnchorsRequired);
    }
    if recording.is_some() && time_requirement.is_none() && time_anchors.is_empty() {
        return Err(UsageError::RecordingNeedsRequirement);
    }
    Ok(Some(VerifyArgs {
        dir,
        trust,
        anchors,
        json,
        time_requirement,
        time_anchors,
        recording,
    }))
}

/// The time verdict of a directory's entries (karyos#1065).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeReport {
    /// Each entry, with its verdict: `met` only for an entry its own
    /// integrity journal verifies, `no_evidence` otherwise.
    pub entries: Vec<(time_evidence::Entry, Verdict)>,
    /// The sealed positions of each subject with entries that no entry
    /// covers, `(subject, start, end)`: `no_evidence` (ADR-0098 item 2).
    pub gaps: Vec<(u64, u64, u64)>,
    /// The losses a trace recording holds (ADR-0117, point 5): each with
    /// its sealed range. Each makes the verdict `no_evidence` for
    /// capture, never `met`.
    pub losses: Vec<RangeLoss>,
    /// The records of each trace recording that state an uncertainty
    /// past the granularity it declares (ADR-0117, point 2; karyos#1377):
    /// why their entries name no clock.
    pub past: Vec<RecordsPast>,
    /// The requirements the recordings carry, by recording (karyos#1128):
    /// they decide the verdicts unless `--time-requirement` overrides them.
    pub recorded: Vec<(u64, karyos_trace::stream::TimeRequirement)>,
    /// The requirement `--time-requirement` applied instead of them, if
    /// given.
    pub applied: Option<Requirement>,
    /// The combined verdict: `not_met` over `no_evidence` over `met`.
    pub verdict: Verdict,
}

/// A loss message of a trace recording, in the sealed range that holds
/// it (ADR-0117, point 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeLoss {
    /// The trace recording.
    pub recording: u64,
    /// The sealed range's start.
    pub start: u64,
    /// The sealed range's end.
    pub end: u64,
    /// What was lost: the journal (0 for ring records whose journal is
    /// unknown) and the first and last lost sequence.
    pub loss: karyos_trace::stream::StreamLoss,
}

/// The records of a trace recording that only their own uncertainty put
/// out of session (ADR-0117, point 2; karyos#1377): each states more than
/// the granularity of the clock the recording's first message declares,
/// which is the one `karyosd --archive-trace-clock` gave its Archive. Read
/// from the recording's own sealed bytes, by the rule the Archive applied
/// when it produced the entries; no entry holds it. Only the bytes the
/// recording's entries cover are read, as the Archive read them: the
/// count explains those entries, so a record in a sealed range that no
/// entry covers is not in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordsPast {
    /// The trace recording.
    pub recording: u64,
    /// The declared clock's domain.
    pub domain: u64,
    /// The declared granularity, in ns.
    pub granularity: u64,
    /// How many records.
    pub records: u64,
    /// The largest uncertainty among them, in ns.
    pub largest: u64,
}

/// The time verdict of `args.dir`'s entries against its requirement,
/// `None` without one. The entries' own integrity is verified under the
/// same trust, as the trust file's `time-journal`, with `time_anchors`;
/// an entry not verified is `no_evidence`.
///
/// # Errors
///
/// As [`run_checks`], for the entries' directory, and a malformed entry.
pub fn time_report(args: &VerifyArgs) -> Result<Option<TimeReport>, VerifyError> {
    time_report_past(args, &BTreeSet::new())
}

/// [`time_report`], past the recordings in `unopened`, whose store does
/// not open: their bytes are not read, as bytes the store no longer
/// serves are not, and the integrity report's caller names each
/// (karyos#1384).
fn time_report_past(
    args: &VerifyArgs,
    unopened: &BTreeSet<u64>,
) -> Result<Option<TimeReport>, VerifyError> {
    // A requirement is declared by the flag, or carried by a recording
    // (read below); without the flag the entries' anchors still decide.
    if args.time_requirement.is_none() && args.time_anchors.is_empty() {
        return Ok(None);
    }
    let dir = time_evidence::entries_dir(&args.dir);
    let entries = time_evidence::read_sealed(StdDisk, &args.dir).map_err(|source| {
        VerifyError::TimeEvidence {
            dir: dir.clone(),
            source,
        }
    })?;
    let verified: Vec<(u64, u64)> = if entries.is_empty() {
        Vec::new()
    } else {
        let anchors = args.time_anchors.clone();
        let checked = checked(
            &VerifyArgs {
                dir: dir.clone(),
                anchors,
                time_requirement: None,
                time_anchors: Vec::new(),
                ..args.clone()
            },
            Chain::TimeEvidence,
        )?
        .verified()?;
        checked
            .ranges
            .iter()
            .filter(|range| {
                range.recording == time_evidence::ENTRIES && range.outcome == Outcome::Verified
            })
            .map(|range| (range.start, range.end))
            .collect()
    };
    let mut gaps = coverage(&args.dir, &dir, &entries)?;
    let (mut losses, carried, mut past) = trace_reading(&args.dir, &entries, unopened)?;
    // A recording that carries a requirement and has no entry: its sealed
    // ranges are uncovered, `no_evidence`, never silent.
    for (recording, start, end) in sealed_ranges(&args.dir, &dir)? {
        if carried.contains_key(&recording)
            && entries.iter().all(|entry| entry.recording != recording)
        {
            gaps.push((recording, start, end));
        }
    }
    // Each entry's requirement: the flag's, or what its recording carries
    // for its clock domain.
    let requirement_of = |entry: &time_evidence::Entry| {
        args.time_requirement.or_else(|| {
            carried
                .get(&entry.recording)
                .and_then(|requirements| requirements.get(&entry.clock[3]))
                .map(|recorded| Requirement {
                    max_divergence_ns: recorded.max_divergence_ns,
                    max_granularity_ns: recorded.max_granularity_ns,
                })
        })
    };
    let mut recorded: Vec<(u64, karyos_trace::stream::TimeRequirement)> = carried
        .iter()
        .flat_map(|(recording, requirements)| {
            requirements
                .values()
                .map(move |requirement| (*recording, *requirement))
        })
        .collect();
    if let Some(recording) = args.recording {
        recorded.retain(|(subject, _)| *subject == recording);
    }
    // No requirement declared for what is reported: no verdict (a report
    // with none is refused). The recording filter applies first, so with
    // --recording B only B's requirements count, never another
    // recording's (ADR-0119 point 3).
    let Some(declared) = args.time_requirement.or_else(|| {
        recorded.first().map(|(_, recorded)| Requirement {
            max_divergence_ns: recorded.max_divergence_ns,
            max_granularity_ns: recorded.max_granularity_ns,
        })
    }) else {
        return Ok(None);
    };
    if let Some(recording) = args.recording {
        gaps.retain(|(subject, _, _)| *subject == recording);
        losses.retain(|loss| loss.recording == recording);
        past.retain(|past| past.recording == recording);
    }
    let length = time_evidence::ENTRY_LENGTH as u64;
    let mut at = 0u64;
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let end = at.saturating_add(length);
        // The entry's place in the store counts whether or not it is
        // reported: the verified ranges are of the store.
        if args
            .recording
            .is_some_and(|recording| recording != entry.recording)
        {
            at = end;
            continue;
        }
        let covered = verified
            .iter()
            .any(|&(start, stop)| start <= at && end <= stop);
        // The zero identity is "provenance unknown", never a clock to look
        // up (quantstratum-docs: karyos/design/trace-clocks.md).
        let verdict = match requirement_of(&entry) {
            _ if !covered || entry.clock == [0; 5] => Verdict::NoEvidence,
            Some(requirement) => entry.verdict(&requirement),
            // No requirement for its domain: what fails whatever the
            // requirement (an unsynchronised clock) stays not_met, ahead
            // of the missing requirement (SPEC.md 8.4 precedence); only
            // what would be met is downgraded to no_evidence (ADR-0119).
            None => match entry.verdict(&Requirement {
                max_divergence_ns: u64::MAX,
                max_granularity_ns: u64::MAX,
            }) {
                Verdict::Met => Verdict::NoEvidence,
                other => other,
            },
        };
        out.push((entry, verdict));
        at = end;
    }
    let mut verdicts: Vec<Verdict> = out.iter().map(|(_, verdict)| *verdict).collect();
    verdicts.extend(gaps.iter().map(|_| Verdict::NoEvidence));
    // A loss leaves its capture incomplete: never an unqualified `met`.
    verdicts.extend(losses.iter().map(|_| Verdict::NoEvidence));
    let verdict = time::reduce(&verdicts, Some(&declared))
        .map(|combined| combined.verdict)
        .unwrap_or(Verdict::NoEvidence);
    Ok(Some(TimeReport {
        entries: out,
        gaps,
        losses,
        past,
        recorded,
        applied: args.time_requirement,
        verdict,
    }))
}

/// The loss messages of each trace recording among the subjects of
/// `entries` (ADR-0117, point 5), each in the sealed range that holds it,
/// the time requirements each carries (karyos#1128), and its records past
/// the granularity it declares (karyos#1377).
/// A recording is a trace recording when its first message is the trace
/// stream's self message; its sealed bytes are read in position order and
/// walked as [`karyos_archive::integrity::trace_evidence::fold`] walks
/// them. Bytes the store no longer serves end the walk of that recording:
/// the integrity report says why. The records past the granularity come
/// from a second walk, against the clock the recording's first message
/// declares, of the bytes `entries` cover for that recording and of no
/// others: a sealed range without an entry (a production that stopped
/// part way) is reported uncovered, and its records are not counted. The
/// stores of `unopened` are not opened: their bytes are read as gone.
///
/// # Errors
///
/// The journal's read error, and a store, not in `unopened`, that cannot
/// be opened.
fn trace_reading(
    archive: &std::path::Path,
    entries: &[time_evidence::Entry],
    unopened: &BTreeSet<u64>,
) -> Result<(Vec<RangeLoss>, Carried, Vec<RecordsPast>), VerifyError> {
    use karyos_archive::integrity::time_producer::EventClock;
    use karyos_archive::integrity::trace_evidence::{TraceSession, fold};
    let mut carried = Carried::new();
    let (records, _) =
        read_records(&mut StdDisk, archive).map_err(|source| VerifyError::TimeEvidence {
            dir: time_evidence::entries_dir(archive),
            source: time_evidence::StoreError::Io(source),
        })?;
    // Every sealed recording, not only those with entries: a trace
    // recording whose evidence never started (no declared clock, or a
    // production that failed before its first entry) still carries its
    // requirement and its losses.
    let mut subjects: BTreeSet<u64> = entries.iter().map(|entry| entry.recording).collect();
    subjects.extend(
        records
            .iter()
            .filter(|record| record.kind.is_range())
            .map(|record| record.subject),
    );
    let mut stores = Stores {
        dir: archive.to_path_buf(),
        open: BTreeMap::new(),
        unopened: unopened.clone(),
        error: None,
    };
    // No clock: only the losses are read.
    let clock = EventClock {
        clock: [0; 5],
        granularity: 0,
    };
    let mut losses = Vec::new();
    let mut past = Vec::new();
    for subject in subjects {
        let mut seals: Vec<(u64, u64)> = records
            .iter()
            .filter(|record| record.kind.is_range() && record.subject == subject)
            .map(|record| (record.start, record.end))
            .collect();
        seals.sort_unstable();
        seals.dedup();
        let mut session = TraceSession::new();
        // The frames its entries cover, against the declared clock: only
        // this walk tells a record past the granularity from the others,
        // and it reads what the Archive's own session read to produce
        // those entries (karyos#1377).
        let mut stated = TraceSession::new();
        let mut covers: Vec<(u64, u64)> = entries
            .iter()
            .filter(|entry| entry.recording == subject)
            .map(|entry| (entry.start, entry.end))
            .collect();
        covers.sort_unstable();
        let mut cover = 0usize;
        // Where the second walk has read to: no byte twice.
        let mut read = 0u64;
        let Some(mut at) = seals.first().map(|&(start, _)| start) else {
            continue;
        };
        for &(start, end) in &seals {
            // The walk continues from its own next frame; a hole in the
            // seals ends it.
            if start > at {
                break;
            }
            if end <= at {
                continue;
            }
            let RangeBytes::Bytes(bytes) = stores.read(subject, at, end) else {
                break;
            };
            let folded = fold(&mut session, &clock, &bytes, at);
            let Some(own) = session.own() else {
                break;
            };
            let declared = EventClock {
                clock: own.clock,
                granularity: own.granularity,
            };
            // Entries end where frames do, so each part is whole frames.
            read = read.max(at);
            while let Some(&(from, to)) = covers.get(cover) {
                if from >= folded.end {
                    break;
                }
                let (low, high) = (from.max(read), to.min(folded.end));
                let part = usize::try_from(low.saturating_sub(at))
                    .ok()
                    .zip(usize::try_from(high.saturating_sub(at)).ok())
                    .and_then(|(first, last)| bytes.get(first..last));
                if let Some(part) = part {
                    let _ = fold(&mut stated, &declared, part, low);
                    read = high;
                }
                if to > folded.end {
                    break;
                }
                cover = cover.saturating_add(1);
            }
            losses.extend(folded.losses.iter().map(|&(_, loss)| RangeLoss {
                recording: subject,
                start,
                end,
                loss,
            }));
            at = folded.end;
        }
        if !session.requirements().is_empty() {
            let _ = carried.insert(subject, session.requirements().clone());
        }
        let seen = stated.past_granularity();
        if let Some(own) = session.own()
            && seen.records > 0
        {
            let [.., domain, _] = own.clock;
            past.push(RecordsPast {
                recording: subject,
                domain,
                granularity: own.granularity,
                records: seen.records,
                largest: seen.largest,
            });
        }
    }
    match stores.error {
        Some(error) => Err(error),
        None => Ok((losses, carried, past)),
    }
}

/// Each recording's sealed ranges, merged, as `(recording, start, end)`.
///
/// # Errors
///
/// The journal's read error.
fn sealed_ranges(
    archive: &std::path::Path,
    dir: &std::path::Path,
) -> Result<Vec<(u64, u64, u64)>, VerifyError> {
    let (records, _) =
        read_records(&mut StdDisk, archive).map_err(|source| VerifyError::TimeEvidence {
            dir: dir.to_path_buf(),
            source: time_evidence::StoreError::Io(source),
        })?;
    let mut sealed: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for record in records.iter().filter(|record| record.kind.is_range()) {
        sealed
            .entry(record.subject)
            .or_default()
            .push((record.start, record.end));
    }
    let mut out = Vec::new();
    for (subject, mut ranges) in sealed {
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        out.extend(merged.into_iter().map(|(start, end)| (subject, start, end)));
    }
    Ok(out)
}

/// The time requirements each trace recording carries, by recording and
/// clock domain.
type Carried = BTreeMap<u64, BTreeMap<u64, karyos_trace::stream::TimeRequirement>>;

/// Checks `entries` against what `archive`'s own integrity journal seals
/// for their subjects (ADR-0098 item 2; docs#975), and returns the sealed
/// positions of each subject with entries that none covers.
///
/// # Errors
///
/// [`VerifyError::InvalidTimeEvidence`] for an entry of the zero identity
/// other than the sentinel, one naming positions the chain does not seal,
/// or one overlapping another of its subject; and the journal's read
/// error.
fn coverage(
    archive: &std::path::Path,
    dir: &std::path::Path,
    entries: &[time_evidence::Entry],
) -> Result<Vec<(u64, u64, u64)>, VerifyError> {
    use std::collections::BTreeMap;
    let invalid = |entry: &time_evidence::Entry, why| VerifyError::InvalidTimeEvidence {
        dir: dir.to_path_buf(),
        recording: entry.recording,
        start: entry.start,
        end: entry.end,
        why,
    };
    let (records, _) = karyos_archive::integrity::journal::read_records(&mut StdDisk, archive)
        .map_err(|source| VerifyError::TimeEvidence {
            dir: dir.to_path_buf(),
            source: time_evidence::StoreError::Io(source),
        })?;
    // Each subject's sealed ranges, merged.
    let mut sealed: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for record in records.iter().filter(|record| record.kind.is_range()) {
        sealed
            .entry(record.subject)
            .or_default()
            .push((record.start, record.end));
    }
    for ranges in sealed.values_mut() {
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for &(start, end) in ranges.iter() {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        *ranges = merged;
    }
    let mut covered: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for entry in entries {
        if !time_evidence::keeps_sentinel(entry) {
            return Err(invalid(
                entry,
                "the zero clock identity with a bound or a record",
            ));
        }
        let inside = sealed.get(&entry.recording).is_some_and(|ranges| {
            ranges
                .iter()
                .any(|&(start, end)| start <= entry.start && entry.end <= end)
        });
        if !inside {
            return Err(invalid(entry, "positions the chain does not seal"));
        }
        covered
            .entry(entry.recording)
            .or_default()
            .push((entry.start, entry.end));
    }
    let mut gaps = Vec::new();
    for (subject, mut spans) in covered {
        spans.sort_unstable();
        if let Some([_, (start, end)]) = spans
            .windows(2)
            .find(|pair| matches!(pair, [a, b] if b.0 < a.1))
        {
            return Err(VerifyError::InvalidTimeEvidence {
                dir: dir.to_path_buf(),
                recording: subject,
                start: *start,
                end: *end,
                why: "overlapping another entry",
            });
        }
        for &(start, end) in sealed.get(&subject).into_iter().flatten() {
            let mut at = start;
            for &(from, to) in spans.iter().filter(|&&(from, to)| to > start && from < end) {
                if from > at {
                    gaps.push((subject, at, from));
                }
                at = at.max(to);
            }
            if at < end {
                gaps.push((subject, at, end));
            }
        }
    }
    Ok(gaps)
}

const fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Met => "met",
        Verdict::NoEvidence => "no_evidence",
        Verdict::NotMet => "not_met",
    }
}

/// Whether `applied` is looser than `declared`: a larger divergence or a
/// coarser granularity (ADR-0119).
fn looser(applied: &Requirement, declared: &karyos_trace::stream::TimeRequirement) -> bool {
    applied.max_divergence_ns > declared.max_divergence_ns
        || applied.max_granularity_ns > declared.max_granularity_ns
}

/// The time report as text lines.
#[must_use]
pub fn time_text(report: &TimeReport) -> String {
    let mut out = String::new();
    for (entry, verdict) in &report.entries {
        let [_, _, _, domain, epoch] = entry.clock;
        let _ = writeln!(
            out,
            "time recording {} [{}, {}) clock {domain}:{epoch} {}",
            entry.recording,
            entry.start,
            entry.end,
            verdict_name(*verdict)
        );
    }
    for (subject, start, end) in &report.gaps {
        let _ = writeln!(
            out,
            "time recording {subject} [{start}, {end}) uncovered no_evidence"
        );
    }
    // Both the declared requirement and the applied one, always; an
    // applied one looser than declared is flagged (ADR-0119).
    for (recording, declared) in &report.recorded {
        let (applied, source) = match report.applied {
            Some(applied) => (
                (applied.max_divergence_ns, applied.max_granularity_ns),
                if looser(&applied, declared) {
                    "--time-requirement, looser than declared"
                } else {
                    "--time-requirement"
                },
            ),
            None => (
                (declared.max_divergence_ns, declared.max_granularity_ns),
                "recorded",
            ),
        };
        let _ = writeln!(
            out,
            "time requirement of recording {recording} clock domain {}: declared {}:{}, applied {}:{} ({source})",
            declared.domain,
            declared.max_divergence_ns,
            declared.max_granularity_ns,
            applied.0,
            applied.1,
        );
    }
    for loss in &report.losses {
        let _ = writeln!(
            out,
            "time recording {} [{}, {}) loss journal {} sequences [{}, {}] no_evidence",
            loss.recording,
            loss.start,
            loss.end,
            loss.loss.journal,
            loss.loss.first,
            loss.loss.last
        );
    }
    for past in &report.past {
        let _ = writeln!(
            out,
            "time recording {} clock domain {}: {} records state an uncertainty past the declared granularity of {} ns, the largest {} ns: out of session, no_evidence",
            past.recording, past.domain, past.records, past.granularity, past.largest
        );
    }
    // Why the verdict is not an unqualified one: the losses, and the
    // records past the declared granularity (karyos#1377).
    let mut reasons = Vec::new();
    if !report.losses.is_empty() {
        reasons.push(format!(
            "capture incomplete: {} losses",
            report.losses.len()
        ));
    }
    let records = report
        .past
        .iter()
        .fold(0u64, |sum, past| sum.saturating_add(past.records));
    if records > 0 {
        reasons.push(format!("{records} records past the declared granularity"));
    }
    if reasons.is_empty() {
        let _ = writeln!(out, "time verdict: {}", verdict_name(report.verdict));
    } else {
        let _ = writeln!(
            out,
            "time verdict: {} ({})",
            verdict_name(report.verdict),
            reasons.join("; ")
        );
    }
    out
}

/// The time report as a JSON value.
#[must_use]
pub fn time_json(report: &TimeReport) -> String {
    let entries: Vec<String> = report
        .entries
        .iter()
        .map(|(entry, verdict)| {
            let [_, _, _, domain, epoch] = entry.clock;
            format!(
                "{{\"recording\":{},\"start\":{},\"end\":{},\"domain\":{},\"epoch\":{},\"verdict\":\"{}\"}}",
                entry.recording,
                entry.start,
                entry.end,
                domain,
                epoch,
                verdict_name(*verdict)
            )
        })
        .collect();
    let gaps: Vec<String> = report
        .gaps
        .iter()
        .map(|(subject, start, end)| {
            format!("{{\"recording\":{subject},\"start\":{start},\"end\":{end}}}")
        })
        .collect();
    let losses: Vec<String> = report
        .losses
        .iter()
        .map(|loss| {
            format!(
                "{{\"recording\":{},\"start\":{},\"end\":{},\"journal\":{},\"first\":{},\"last\":{}}}",
                loss.recording,
                loss.start,
                loss.end,
                loss.loss.journal,
                loss.loss.first,
                loss.loss.last
            )
        })
        .collect();
    let past: Vec<String> = report
        .past
        .iter()
        .map(|past| {
            format!(
                "{{\"recording\":{},\"domain\":{},\"granularity\":{},\"records\":{},\"largest\":{}}}",
                past.recording, past.domain, past.granularity, past.records, past.largest
            )
        })
        .collect();
    format!(
        "{{\"verdict\":\"{}\",\"entries\":[{}],\"gaps\":[{}],\"losses\":[{}],\"past_granularity\":[{}]}}",
        verdict_name(report.verdict),
        entries.join(","),
        gaps.join(","),
        losses.join(","),
        past.join(",")
    )
}

pub(crate) fn hex32(text: &str) -> Result<[u8; 32], HexError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(HexError::Length(text.to_owned()));
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let pair = std::str::from_utf8(pair).map_err(|_| HexError::NotHex(text.to_owned()))?;
        *slot = u8::from_str_radix(pair, 16).map_err(|_| HexError::NotHex(text.to_owned()))?;
    }
    Ok(out)
}

/// The trust and externality a trust file states, and the journal id.
///
/// # Errors
///
/// As [`parse_trust_journals`].
pub fn parse_trust(text: &str) -> Result<(TrustRoot, Externality, u64), TrustError> {
    parse_trust_journals(text).map(|(trust, externality, journal, _)| (trust, externality, journal))
}

/// [`parse_trust`], with the time evidence journal's identity last
/// (karyos#1128): `time-journal N`, `None` without that line.
///
/// # Errors
///
/// The first malformed line, a missing archive or authority, and
/// [`TrustError::TimeJournal`] for a time evidence journal with the
/// journal's identity.
pub fn parse_trust_journals(
    text: &str,
) -> Result<(TrustRoot, Externality, u64, Option<u64>), TrustError> {
    let mut archive = None;
    let mut authorities: Vec<[u8; PUBLIC_KEY_LENGTH]> = Vec::new();
    let mut journal = 0u64;
    let mut time_journal = None;
    let mut externality = Externality::default();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |error: LineError| TrustError::Line {
            line: number.saturating_add(1),
            error,
        };
        let hex = |value: &str| hex32(value).map_err(|error| at(LineError::Hex(error)));
        let (key, value) = line
            .split_once(char::is_whitespace)
            .ok_or_else(|| at(LineError::NoValue(line.to_owned())))?;
        let value = value.trim();
        match key {
            "archive" => archive = Some(hex(value)?),
            "authority" => authorities.push(hex(value)?),
            "journal" => {
                journal = value
                    .parse()
                    .map_err(|_| at(LineError::JournalId(value.to_owned())))?;
            }
            "time-journal" => {
                time_journal = Some(
                    value
                        .parse()
                        .map_err(|_| at(LineError::JournalId(value.to_owned())))?,
                );
            }
            "local" => {
                externality.local_locations.insert(hex(value)?);
            }
            "anchors" => {
                externality.anchored_by_this.insert(hex(value)?);
            }
            other => return Err(at(LineError::UnknownKey(other.to_owned()))),
        }
    }
    let archive_id = archive.ok_or(TrustError::NoArchive)?;
    if authorities.is_empty() {
        return Err(TrustError::NoAuthority);
    }
    if time_journal == Some(journal) {
        return Err(TrustError::TimeJournal);
    }
    externality.local_archive = archive_id;
    Ok((
        TrustRoot {
            archive_id,
            authorities,
        },
        externality,
        journal,
        time_journal,
    ))
}

/// Opens each recording's store read only, once.
///
/// A recording with no segment files has no store (`None`); a store that
/// cannot be opened, or a read that fails, is an error of the command,
/// never reported as an index shortened below a seal.
struct Stores {
    dir: PathBuf,
    open: BTreeMap<u64, Option<SegmentStore<ReadOnly<StdDisk>>>>,
    /// The recordings whose store does not open, whose ranges are not
    /// read (karyos#1384).
    unopened: BTreeSet<u64>,
    /// The first read error, which fails the command.
    error: Option<VerifyError>,
}

impl Stores {
    fn store(
        &mut self,
        recording: u64,
    ) -> Result<Option<&mut SegmentStore<ReadOnly<StdDisk>>>, VerifyError> {
        if !self.open.contains_key(&recording) {
            let at = |source: StoreError| VerifyError::Store {
                dir: self.dir.clone(),
                recording,
                source,
            };
            let mut disk = ReadOnly(StdDisk);
            let store = match recorded_geometry(&mut disk, &self.dir, recording)
                .map_err(|error| at(StoreError::Segment(error)))?
            {
                // No geometry: an absent store only if the recording has no
                // segment file at all; files whose geometry cannot be
                // recovered are a damaged store.
                None => {
                    let prefix = format!("{recording:016x}-");
                    let names = disk
                        .list(&self.dir)
                        .map_err(|error| at(StoreError::Io(error)))?;
                    if names.iter().any(|name| name.starts_with(&prefix)) {
                        return Err(at(StoreError::UnrecoverableGeometry));
                    }
                    None
                }
                Some(geometry) => Some(
                    SegmentStore::open_verified(
                        disk,
                        &self.dir,
                        recording,
                        geometry,
                        SyncPolicy::None,
                    )
                    .map_err(|error| at(StoreError::Segment(error)))?,
                ),
            };
            let _ = self.open.insert(recording, store);
        }
        Ok(self.open.get_mut(&recording).and_then(Option::as_mut))
    }

    fn read(&mut self, recording: u64, start: u64, end: u64) -> RangeBytes {
        if self.unopened.contains(&recording) {
            return RangeBytes::Missing;
        }
        let store = match self.store(recording) {
            Ok(Some(store)) => store,
            Ok(None) => return RangeBytes::Missing,
            Err(error) => {
                let _ = self.error.get_or_insert(error);
                return RangeBytes::Missing;
            }
        };
        // A seal is corrupt input: its range is checked against what the
        // store holds before anything is allocated for it.
        if start > end || end > store.written() {
            return RangeBytes::Missing;
        }
        // Below the store's start the bytes are missing as they are above
        // its end: a leading segment is gone, and no purge or offload
        // record says why, or the range would not be read (karyos#1376).
        // Unless the store itself records a floor above the range: a purge
        // whose floor moved and whose record is not chained yet reads so,
        // which a crash can leave. That is not damage, so it is not
        // reported as such and stays an error of the command, as it was.
        // The verifier does not read the purge intents: the error states
        // the floor and the missing record, and what a start does for an
        // intent that is outstanding and passes its recheck. An intent
        // that fails it, or a floor with no intent, stays as it is.
        if start < store.start() {
            let floor = match floor_of(&mut ReadOnly(StdDisk), &self.dir, recording) {
                Ok(floor) => floor.map(|(floor, _, _)| floor),
                Err(error) => {
                    let _ = self.error.get_or_insert(VerifyError::Store {
                        dir: self.dir.clone(),
                        recording,
                        source: StoreError::Segment(error),
                    });
                    return RangeBytes::Missing;
                }
            };
            if let Some(floor) = floor.filter(|floor| start < *floor) {
                let _ = self.error.get_or_insert(VerifyError::UncoveredBelowFloor {
                    dir: self.dir.clone(),
                    recording,
                    start,
                    end,
                    floor,
                });
            }
            return RangeBytes::Missing;
        }
        let Some(length) = end
            .checked_sub(start)
            .and_then(|length| usize::try_from(length).ok())
        else {
            return RangeBytes::Missing;
        };
        let mut buf = Vec::new();
        if buf.try_reserve_exact(length).is_err() {
            return RangeBytes::Missing;
        }
        buf.resize(length, 0);
        match store.read(start, &mut buf) {
            Ok(()) => RangeBytes::Bytes(buf),
            Err(error) => {
                let _ = self.error.get_or_insert(VerifyError::Read {
                    dir: self.dir.clone(),
                    recording,
                    start,
                    end,
                    source: error,
                });
                RangeBytes::Missing
            }
        }
    }
}

/// Verifies the archive directory `args.dir`.
///
/// # Errors
///
/// An I/O error, a malformed trust file, or a store that cannot be
/// opened or read.
pub fn run_checks(args: &VerifyArgs) -> Result<Verification, VerifyError> {
    checked(args, Chain::Integrity).and_then(Checked::verified)
}

/// A verification and the journal snapshot it checked, from which the
/// copies are replayed: a second read of a live archive could hold
/// records this verification never checked (karyos#1087 review).
struct Checked {
    verification: Verification,
    records: Vec<SealRecord>,
    /// The locations the trust file names as this directory's: its
    /// Archive and its `local` stores; empty without a trust file.
    local: BTreeSet<[u8; 32]>,
    /// Each recording's store that does not open, in order of recording,
    /// as its error: none of its ranges is in the verification
    /// (karyos#1384).
    unopened: Vec<VerifyError>,
    /// What the report adds to the verification from the directory.
    annotations: Annotations,
}

/// What the report says of a range beside its verification, each read
/// from the directory and none changing an outcome or the exit status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Annotations {
    /// The ranges with no seal that hold a loss their recording recorded
    /// (karyos#1380).
    pub losses: Vec<UnsealedLoss>,
    /// The counters of the segment seals made at recovery: those of a
    /// recording that the chain holds after the chain record of that
    /// recording's stop (ADR-0132; karyos#1391). A run seals a recording
    /// before it stops it, its closing seal included; only the start
    /// that recovers a recording seals it after its stop, and such a
    /// seal attests the bytes as that start found them. A recording
    /// whose stop record no chain record matches has none here.
    pub sealed_at_recovery: BTreeSet<u64>,
    /// The ranges, each reported as a range of its own with no seal, between
    /// what could be read of a stopped recording and the stop the catalog
    /// records of it (karyos#1404).
    pub unread: Vec<UnreadTail>,
}

impl Annotations {
    /// Whether `range` is under a seal made at recovery.
    fn at_recovery(&self, range: &RangeReport) -> bool {
        range
            .counter
            .is_some_and(|counter| self.sealed_at_recovery.contains(&counter))
    }
}

/// The counters of the segment seals in `records` that follow, in the
/// chain, the chain record of their recording's stop: the catalog record
/// of that recording over the bytes of one of `stops`.
fn sealed_at_recovery(
    records: &[SealRecord],
    stops: &[karyos_archive::catalog::StopRecord],
) -> BTreeSet<u64> {
    let stop_bytes: BTreeSet<(u64, karyos_archive::integrity::Digest)> = stops
        .iter()
        .map(|stop| {
            (
                stop.recording,
                karyos_archive::integrity::digest(&stop.bytes),
            )
        })
        .collect();
    let mut stopped = BTreeSet::new();
    let mut found = BTreeSet::new();
    for record in records {
        match record.kind {
            SealKind::Catalog if stop_bytes.contains(&(record.subject, record.content)) => {
                let _ = stopped.insert(record.subject);
            }
            SealKind::OpenSegment | SealKind::ClosedSegment
                if stopped.contains(&record.subject) =>
            {
                let _ = found.insert(record.counter);
            }
            _ => {}
        }
    }
    found
}

/// A range with no seal that holds a loss its recording recorded: the
/// reason it has none, read from the recording's store and from
/// nothing else (karyos#1380). A seal's range is read whole from the
/// store, which serves nothing across a recorded loss, so the Archive
/// seals nothing of the recording from its last seal before the loss. The
/// range is `unsealed`, or `inconsistent` when the journal is proved to
/// have lost records (ADR-0142).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsealedLoss {
    /// The recording.
    pub recording: u64,
    /// The range's start.
    pub start: u64,
    /// The first loss the range holds, `[from, to)`.
    pub loss: (u64, u64),
}

impl UnsealedLoss {
    /// The loss `range` holds, if it is a range with no seal and with one
    /// in `losses`.
    fn of(losses: &[Self], range: &RangeReport) -> Option<(u64, u64)> {
        if range.counter.is_some() {
            return None;
        }
        losses
            .iter()
            .find(|loss| loss.recording == range.recording && loss.start == range.start)
            .map(|loss| loss.loss)
    }

    /// What the report states of a range with no seal that holds the loss
    /// `[from, to)`.
    fn statement((from, to): (u64, u64)) -> String {
        format!(
            "the recording recorded the loss of [{from}, {to}), and its sealing stopped at \
             its last seal before that loss: no seal is made of a range that holds one"
        )
    }
}

/// The bytes of a stopped recording that the catalog says were recorded
/// and that the verifier could not read: from the end of what its files
/// hold in a readable state, or from the end of the recording's last
/// reported range when that is higher, to the stop the catalog records
/// (karyos#1404). The verifier reads a recording up to its first write
/// that fails the checksum of its index, or to the end of its files, so a
/// tail damaged, cut or removed after the stop is past what it reads. No
/// seal covers these bytes, or they would be in a sealed range, reported
/// as missing: they are reported as one more range with no seal and this
/// reason, `unsealed`, which changes no exit status, or `inconsistent` when
/// the journal is proved to have lost records (ADR-0142).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadTail {
    /// The recording.
    pub recording: u64,
    /// The range's start.
    pub start: u64,
    /// Where the readable data of the recording ends.
    pub readable: u64,
    /// The stop the catalog records: the range's end.
    pub stop: u64,
}

impl UnreadTail {
    /// The tail `range` is, if it is the range reported for one of
    /// `tails`.
    fn of(tails: &[Self], range: &RangeReport) -> Option<Self> {
        if range.counter.is_some() {
            return None;
        }
        tails
            .iter()
            .find(|tail| {
                tail.recording == range.recording
                    && tail.start == range.start
                    && tail.stop == range.end
            })
            .copied()
    }

    /// What the report states of the range.
    fn statement(self) -> String {
        format!(
            "the recording's files hold no readable data past {}, and the catalog records \
             its stop at {}: these bytes are in no seal and cannot be checked",
            self.readable, self.stop
        )
    }
}

impl Checked {
    /// The verification, or the first store that did not open: the error
    /// a caller that reports no recording alone gets, as before
    /// karyos#1384.
    fn verified(self) -> Result<Verification, VerifyError> {
        match self.unopened.into_iter().next() {
            Some(error) => Err(error),
            None => Ok(self.verification),
        }
    }

    /// The records of the accepted prefix: those before the journal's
    /// first inconsistent record.
    fn accepted(&self) -> &[SealRecord] {
        let end = self
            .verification
            .journal_break
            .and_then(|position| usize::try_from(position).ok())
            .map_or(self.records.len(), |position| {
                position.min(self.records.len())
            });
        self.records.get(..end).unwrap_or_default()
    }
}

/// Which journal of the trust file a directory's chain is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chain {
    /// The integrity journal, `journal`.
    Integrity,
    /// The time evidence entries' journal, `time-journal` (karyos#1128).
    TimeEvidence,
}

/// The signed heads of `dir` to verify `records` with: the `earlier` ones,
/// read before the records, so that one past them proves a loss of records
/// (ADR-0142), and those appended since that name a record read, so that a
/// record sealed and signed between the two reads has its head. One
/// appended since that is past the records is left out: a running Archive
/// may have sealed what it names after they were read.
pub(crate) fn heads_over(
    disk: &mut impl Disk,
    dir: &Path,
    earlier: Vec<[u8; SIGNED_HEAD_LENGTH]>,
    records: &[SealRecord],
) -> io::Result<Vec<[u8; SIGNED_HEAD_LENGTH]>> {
    let past = |counter: u64| usize::try_from(counter).is_ok_and(|at| at >= records.len());
    let since: Vec<[u8; SIGNED_HEAD_LENGTH]> = read_entries(disk, dir, HEADS_FILE)?;
    let known = earlier.len();
    let mut heads = earlier;
    heads.extend(
        since
            .into_iter()
            .skip(known)
            .filter(|bytes| !SignedHead::decode(bytes).is_ok_and(|head| past(head.head.counter))),
    );
    Ok(heads)
}

/// [`run_checks`] of `args.dir` as the journal `chain`, keeping the
/// journal snapshot it verified: its heads and anchors must name that
/// journal's identity, so another chain's anchor is refused as
/// `WrongJournal`.
fn checked(args: &VerifyArgs, chain: Chain) -> Result<Checked, VerifyError> {
    let dir = &args.dir;
    let at = |source: io::Error| VerifyError::Io {
        path: dir.clone(),
        source,
    };
    let mut disk = ReadOnly(StdDisk);
    // The heads and the anchors before the records: one that a running
    // Archive signs or publishes between the two reads would name a record
    // not read, a loss that is none (ADR-0142).
    let earlier: Vec<[u8; SIGNED_HEAD_LENGTH]> =
        read_entries(&mut disk, dir, HEADS_FILE).map_err(at)?;
    let (trust, externality, journal_id) = match &args.trust {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|source| VerifyError::TrustRead {
                path: path.clone(),
                source,
            })?;
            let (trust, externality, journal, time_journal) =
                parse_trust_journals(&text).map_err(|source| VerifyError::Trust {
                    path: path.clone(),
                    source,
                })?;
            let journal = match chain {
                Chain::Integrity => journal,
                Chain::TimeEvidence => time_journal.ok_or_else(|| VerifyError::Trust {
                    path: path.clone(),
                    source: TrustError::NoTimeJournal,
                })?,
            };
            (Some(trust), externality, journal)
        }
        None => (None, Externality::default(), 0),
    };
    // Each store named on the command line is read from the store itself,
    // which is what confirms an anchor's counter and receipt.
    let mut anchors = Vec::new();
    let mut anchor_stores = Vec::new();
    let mut anchor_faults = 0u64;
    for (location, store) in &args.anchors {
        // A store named on the command line must be there: a mistyped path
        // is an error, never an empty store.
        let ledger = store.join(ANCHOR_FILE);
        if let Err(source) = disk.open_read(&ledger) {
            return Err(VerifyError::Io {
                path: ledger,
                source,
            });
        }
        let entries: Vec<[u8; ANCHOR_LENGTH]> = read_entries(&mut disk, store, ANCHOR_FILE)
            .map_err(|source| VerifyError::Io {
                path: store.clone(),
                source,
            })?;
        let stored = StoredAnchors::new(*location, entries);
        anchors.extend(stored.anchors());
        anchor_faults = anchor_faults.saturating_add(stored.malformed());
        anchor_stores.push(stored);
    }
    let (records, journal_fault) = read_records(&mut disk, dir).map_err(at)?;
    let heads = heads_over(&mut disk, dir, earlier, &records).map_err(at)?;
    // The registry after the records: an entry is written before the record
    // that commits it, so every entry the records name is read, and one
    // they do not name yet is skipped.
    let keys: Vec<[u8; REGISTRY_ENTRY_LENGTH]> =
        read_entries(&mut disk, dir, KEYS_FILE).map_err(at)?;

    // Every recording the catalog or the chain names, with its written end.
    let mut recordings: BTreeSet<u64> = records
        .iter()
        .filter(|record| record.kind.is_range())
        .map(|record| record.subject)
        .collect();
    // A directory that cannot be listed is an error, never an empty
    // report; one without a catalog lists as missing.
    let listing = list(ReadOnly(StdDisk), dir).map_err(|source| VerifyError::Catalog {
        dir: dir.clone(),
        source,
    })?;
    recordings.extend(listing.recordings.iter().map(|recording| recording.id));
    let mut stores = Stores {
        dir: dir.clone(),
        open: BTreeMap::new(),
        unopened: BTreeSet::new(),
        error: None,
    };
    let mut written: Vec<(u64, u64)> = Vec::new();
    // A store that does not open is that recording's error, and the
    // others are verified (karyos#1384).
    let mut unopened = Vec::new();
    for &recording in &recordings {
        match stores.store(recording) {
            Ok(Some(store)) => written.push((recording, store.written())),
            Ok(None) => {}
            Err(error @ VerifyError::Store { .. }) => unopened.push((recording, error)),
            Err(error) => return Err(error),
        }
    }
    stores.unopened = unopened.iter().map(|(recording, _)| *recording).collect();
    let evidence = Evidence {
        records: &records,
        journal_fault,
        journal_id,
        trust: trust.as_ref(),
        registry: &keys,
        heads: &heads,
        anchors: &anchors,
        anchor_faults,
        stores: &anchor_stores,
        externality: &externality,
        written: &written,
    };
    let mut verification = verify(&evidence, |recording, start, end| {
        stores.read(recording, start, end)
    });
    verification
        .ranges
        .retain(|range| !stores.unopened.contains(&range.recording));
    // Why a range has no seal, where the recording's store says: the
    // first loss it recorded inside the range (karyos#1380).
    let mut losses = Vec::new();
    for range in &verification.ranges {
        if range.counter.is_some() {
            continue;
        }
        if let Some(store) = stores.store(range.recording)?
            && let Some(&loss) = store
                .gaps()
                .iter()
                .find(|(from, to)| *to > range.start && *from < range.end)
        {
            losses.push(UnsealedLoss {
                recording: range.recording,
                start: range.start,
                loss,
            });
        }
    }
    // What the catalog says a stopped recording recorded and its files no
    // longer hold in a readable state: a range of its own, so the report
    // names every byte up to the recorded stop (karyos#1404).
    let mut unread = Vec::new();
    for recording in &listing.recordings {
        // A store that does not open reports no range of its
        // recording (karyos#1384).
        if stores.unopened.contains(&recording.id) {
            continue;
        }
        let Some(stop) = recording.stop.as_ref() else {
            continue;
        };
        let readable = stores
            .store(recording.id)?
            .map_or(recording.start, |store| store.written());
        let reported = verification
            .ranges
            .iter()
            .filter(|range| range.recording == recording.id)
            .map(|range| range.end)
            .max()
            .unwrap_or(recording.start);
        let start = readable.max(reported);
        if stop.position > start {
            unread.push(UnreadTail {
                recording: recording.id,
                start,
                readable,
                stop: stop.position,
            });
        }
    }
    for tail in &unread {
        let report = verification.without_seal(tail.recording, tail.start, tail.stop);
        verification.ranges.push(report);
    }
    match stores.error {
        Some(error) => Err(error),
        None => {
            let local = if trust.is_some() {
                let mut local = externality.local_locations.clone();
                let _ = local.insert(externality.local_archive);
                local
            } else {
                BTreeSet::new()
            };
            let annotations = Annotations {
                losses,
                unread,
                sealed_at_recovery: sealed_at_recovery(&records, &listing.stops),
            };
            Ok(Checked {
                verification,
                records,
                local,
                unopened: unopened.into_iter().map(|(_, error)| error).collect(),
                annotations,
            })
        }
    }
}

/// The custody label of the signed coverage, as reported: a test
/// signer's heads are "no custody separation".
fn custody_name(custody: Option<Custody>) -> &'static str {
    match custody {
        None => "none",
        Some(Custody::NoSeparation) => "no custody separation",
        Some(Custody::Declared) => "declared",
        Some(Custody::ExternallyEvidenced) => "externally evidenced",
        Some(_) => "unknown",
    }
}

/// The report as text: one line per range, then the coverage.
#[must_use]
pub fn text(verification: &Verification, annotations: &Annotations) -> String {
    let mut out = String::new();
    for range in &verification.ranges {
        let _ = write!(
            out,
            "recording {} [{}, {}) {}",
            range.recording,
            range.start,
            range.end,
            range.outcome.name()
        );
        if let Some(counter) = range.counter {
            let _ = write!(out, " seal={counter}");
        }
        if let Some(digest) = &range.seal_digest {
            let _ = write!(out, " seal_digest={}", digest_hex(digest));
        }
        if annotations.at_recovery(range) {
            out.push_str(" sealed_at_recovery");
        }
        if !range.reasons.is_empty() {
            let reasons: Vec<&str> = range.reasons.iter().map(|reason| reason.name()).collect();
            let _ = write!(out, " reasons={}", reasons.join(","));
        }
        if let Some(first) = range.first_inconsistent {
            let _ = write!(out, " first_inconsistent={first}");
        }
        if range.outcome.is_unverifiable() {
            out.push_str(" unverifiable");
        }
        if let Residency::Offloaded { record } = range.residency {
            let _ = write!(
                out,
                " residency=offloaded offload_record={record} ({OFFLOADED_COVERAGE})"
            );
        }
        if let Some(statement) = range.outcome.statement() {
            let _ = write!(out, ": {statement}");
        } else if let Some(loss) = UnsealedLoss::of(&annotations.losses, range) {
            let _ = write!(out, ": {}", UnsealedLoss::statement(loss));
        } else if let Some(tail) = UnreadTail::of(&annotations.unread, range) {
            let _ = write!(out, ": {}", tail.statement());
        }
        out.push('\n');
    }
    if let Some(first) = verification.journal_break {
        let _ = writeln!(
            out,
            "journal inconsistent first_inconsistent={first}: nothing from this record on is verified"
        );
    }
    if !verification.evidence.is_empty() {
        let reasons: Vec<&str> = verification
            .evidence
            .iter()
            .map(|reason| reason.name())
            .collect();
        let _ = writeln!(out, "evidence inconsistent reasons={}", reasons.join(","));
    }
    let coverage = &verification.coverage;
    let through = |value: Option<u64>| value.map_or_else(|| "none".to_owned(), |v| v.to_string());
    let _ = writeln!(
        out,
        "coverage: {} records, signed through {} ({}), anchored through {}",
        coverage.records,
        through(coverage.signed_through),
        custody_name(coverage.custody),
        through(coverage.anchored_through)
    );
    out.push_str("time evidence: not evaluated by the integrity verifier\n");
    out
}

/// The report as one JSON object, with integrity and time in separate
/// fields.
#[must_use]
pub fn json(verification: &Verification, annotations: &Annotations) -> String {
    let mut out = String::from("{\"integrity\":[");
    for (index, range) in verification.ranges.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let reasons: Vec<String> = range
            .reasons
            .iter()
            .map(|reason| format!("\"{}\"", reason.name()))
            .collect();
        let option =
            |value: Option<u64>| value.map_or_else(|| "null".to_owned(), |v| v.to_string());
        let statement = range
            .outcome
            .statement()
            .map(str::to_owned)
            .or_else(|| UnsealedLoss::of(&annotations.losses, range).map(UnsealedLoss::statement))
            .or_else(|| UnreadTail::of(&annotations.unread, range).map(UnreadTail::statement))
            .map_or_else(|| "null".to_owned(), |text| format!("\"{text}\""));
        let _ = write!(
            out,
            "{{\"recording\":{},\"start\":{},\"end\":{},\"seal\":{},\"seal_digest\":{},\"outcome\":\"{}\",\"reasons\":[{}],\"first_inconsistent\":{},\"unverifiable\":{},\"statement\":{},\"residency\":\"{}\",\"offload_record\":{},\"sealed_at_recovery\":{}}}",
            range.recording,
            range.start,
            range.end,
            option(range.counter),
            range.seal_digest.as_ref().map_or_else(
                || "null".to_owned(),
                |digest| format!("\"{}\"", digest_hex(digest))
            ),
            range.outcome.name(),
            reasons.join(","),
            option(range.first_inconsistent),
            range.outcome.is_unverifiable(),
            statement,
            range.residency.name(),
            option(match range.residency {
                Residency::Offloaded { record } => Some(record),
                _ => None,
            }),
            annotations.at_recovery(range)
        );
    }
    let evidence: Vec<String> = verification
        .evidence
        .iter()
        .map(|reason| format!("\"{}\"", reason.name()))
        .collect();
    let coverage = &verification.coverage;
    let option = |value: Option<u64>| value.map_or_else(|| "null".to_owned(), |v| v.to_string());
    let _ = writeln!(
        out,
        "],\"journal_first_inconsistent\":{},\"evidence\":[{}],\"coverage\":{{\"records\":{},\"signed_through\":{},\"custody\":\"{}\",\"anchored_through\":{}}},\"time\":\"not_evaluated\"}}",
        option(verification.journal_break),
        evidence.join(","),
        coverage.records,
        option(coverage.signed_through),
        custody_name(coverage.custody),
        option(coverage.anchored_through)
    );
    out
}

/// The copies `verify` reports: the current copies the chain commits,
/// and the first copy change the catalog does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyReport {
    /// The current copies, each with its recorded enforcement and what
    /// its files carry; empty when a change could not be replayed.
    pub copies: Vec<(CopyRecord, Observed)>,
    /// The counter of the first copy change the chain commits that the
    /// copy catalog does not hold or holds in a form that does not match:
    /// an inconsistency of the evidence, never an error of the command.
    pub first_inconsistent: Option<u64>,
}

/// What `verify` reads of a copy's immutable attribute on its segment
/// files, beside the enforcement the catalog records (karyos#1087).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Observed {
    /// Not read: the copy is removed, or its location is not one the
    /// trust file names as this directory's (`archive` or `local`).
    NotChecked,
    /// Every segment file of the copy carries the immutable attribute.
    Immutable,
    /// A segment file of the copy does not carry it.
    Absent,
    /// It could not be read: no segment file, a platform or file system
    /// without the attribute, or a read that failed.
    Unknown,
}

impl Observed {
    /// The name `verify` reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotChecked => "not_checked",
            Self::Immutable => "immutable_attribute",
            Self::Absent => "none",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether `copy` records an immutable attribute its files do not carry:
/// an inconsistency, a protection the catalog states that is not there.
fn mismatched(copy: &CopyRecord, observed: Observed) -> bool {
    copy.enforcement == Enforcement::ImmutableAttribute && observed == Observed::Absent
}

/// Whether the file at `path` carries the immutable attribute: `None`
/// when that cannot be read.
#[cfg(target_os = "linux")]
fn immutable_attribute(path: &std::path::Path) -> Option<bool> {
    karyos_sys::fs::is_immutable(path).ok().flatten()
}

/// Whether the file at `path` carries the immutable attribute, the user
/// or the system flag of `chflags`: `None` when that cannot be read.
#[cfg(target_os = "macos")]
fn immutable_attribute(path: &std::path::Path) -> Option<bool> {
    use std::os::macos::fs::MetadataExt as _;
    const UF_IMMUTABLE: u32 = 0x0000_0002;
    const SF_IMMUTABLE: u32 = 0x0002_0000;
    std::fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|metadata| metadata.st_flags() & (UF_IMMUTABLE | SF_IMMUTABLE) != 0)
}

/// No immutable attribute is read on this platform.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn immutable_attribute(_path: &std::path::Path) -> Option<bool> {
    None
}

/// What the segment files of `copy` carry, read from `stores`.
fn observe(stores: &mut Stores, copy: &CopyRecord, local: &BTreeSet<[u8; 32]>) -> Observed {
    if copy.state == CopyState::Removed || !local.contains(&copy.location) {
        return Observed::NotChecked;
    }
    let files = match stores.store(copy.recording) {
        Ok(Some(store)) => store.segment_files().unwrap_or_default(),
        Ok(None) | Err(_) => Vec::new(),
    };
    if files.is_empty() {
        return Observed::Unknown;
    }
    let mut observed = Observed::Immutable;
    for file in &files {
        match immutable_attribute(file) {
            Some(true) => {}
            Some(false) => return Observed::Absent,
            None => observed = Observed::Unknown,
        }
    }
    observed
}

/// The current copies of `args.dir`'s copy catalog, as the journal
/// `records` commits them, each with its enforcement (karyos#1087).
/// `records` is the accepted prefix of the journal snapshot the
/// verification checked: never a second read, and nothing from the
/// journal's first inconsistent record on. A copy change the catalog
/// does not hold, a truncated catalog for one, is reported in
/// [`CopyReport::first_inconsistent`]. The immutable attribute of each
/// copy at a location in `local` is read from its segment files in
/// `args.dir`, never assumed from the record.
///
/// # Errors
///
/// An I/O error on the catalog.
pub fn copies_report(
    args: &VerifyArgs,
    records: &[SealRecord],
    local: &BTreeSet<[u8; 32]>,
) -> Result<CopyReport, VerifyError> {
    let dir = &args.dir;
    let at = |source: io::Error| VerifyError::Io {
        path: dir.clone(),
        source,
    };
    let mut disk = ReadOnly(StdDisk);
    let entries: Vec<[u8; COPY_RECORD_LENGTH]> =
        read_entries(&mut disk, dir, COPIES_FILE).map_err(at)?;
    match replay_current(records, &entries) {
        Ok(copies) => {
            let mut stores = Stores {
                dir: dir.clone(),
                open: BTreeMap::new(),
                unopened: BTreeSet::new(),
                error: None,
            };
            let copies = copies
                .into_iter()
                .map(|copy| {
                    let observed = observe(&mut stores, &copy, local);
                    (copy, observed)
                })
                .collect();
            Ok(CopyReport {
                copies,
                first_inconsistent: None,
            })
        }
        Err(IntegrityError::Unrecorded { counter }) => Ok(CopyReport {
            copies: Vec::new(),
            first_inconsistent: Some(counter),
        }),
        Err(source) => Err(VerifyError::Copies {
            dir: dir.clone(),
            source,
        }),
    }
}

const fn state_name(state: CopyState) -> &'static str {
    match state {
        CopyState::Unverified => "unverified",
        CopyState::Verified => "verified",
        CopyState::Removed => "removed",
        _ => "unknown",
    }
}

const fn enforcement_name(enforcement: Enforcement) -> &'static str {
    match enforcement {
        Enforcement::Unsupported => "none",
        Enforcement::ImmutableAttribute => "immutable_attribute",
        Enforcement::ObjectLock => "object_lock",
        _ => "unknown",
    }
}

/// A digest as 64 lower case hex digits.
fn digest_hex(digest: &[u8; 32]) -> String {
    digest
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The copies as text lines.
#[must_use]
pub fn copies_text(report: &CopyReport) -> String {
    let mut out = String::new();
    for (copy, observed) in &report.copies {
        let _ = write!(
            out,
            "copy recording {} [{}, {}) location {} {} enforcement {} observed {}",
            copy.recording,
            copy.start,
            copy.end,
            digest_hex(&copy.location),
            state_name(copy.state),
            enforcement_name(copy.enforcement),
            observed.name()
        );
        if mismatched(copy, *observed) {
            out.push_str(" enforcement_mismatch");
        }
        out.push('\n');
    }
    if let Some(first) = report.first_inconsistent {
        let _ = writeln!(
            out,
            "copies inconsistent first_inconsistent={first}: the copy catalog does not hold this change"
        );
    }
    out
}

/// The copies as JSON fields: `copies`, an array, and
/// `copies_first_inconsistent`.
#[must_use]
pub fn copies_json(report: &CopyReport) -> String {
    let items: Vec<String> = report
        .copies
        .iter()
        .map(|(copy, observed)| {
            format!(
                "{{\"recording\":{},\"start\":{},\"end\":{},\"location\":\"{}\",\"state\":\"{}\",\"enforcement\":\"{}\",\"observed\":\"{}\",\"mismatch\":{}}}",
                copy.recording,
                copy.start,
                copy.end,
                digest_hex(&copy.location),
                state_name(copy.state),
                enforcement_name(copy.enforcement),
                observed.name(),
                mismatched(copy, *observed)
            )
        })
        .collect();
    format!(
        "\"copies\":[{}],\"copies_first_inconsistent\":{}",
        items.join(","),
        report
            .first_inconsistent
            .map_or_else(|| "null".to_owned(), |first| first.to_string())
    )
}

/// `report` with the copies placed before its time part: a `copies`
/// field before `time` in JSON, lines before the time lines in text.
fn insert_copies(report: String, copies: &CopyReport, json: bool) -> String {
    let (marker, inserted) = if json {
        ("\"time\":", format!("{},", copies_json(copies)))
    } else {
        ("time ", copies_text(copies))
    };
    let at = if json {
        report.rfind(marker)
    } else {
        // The first time line: the verdict lines or "time evidence:".
        report
            .match_indices(marker)
            .find(|(at, _)| *at == 0 || report.get(at.saturating_sub(1)..*at) == Some("\n"))
            .map(|(at, _)| at)
    };
    match at {
        Some(at) => format!(
            "{}{}{}",
            report.get(..at).unwrap_or_default(),
            inserted,
            report.get(at..).unwrap_or_default()
        ),
        None => report,
    }
}

/// Runs `verify` on `args` (the arguments after `verify`), printing the
/// help, the report (to `stdout`) or the error (to `stderr`), and returns
/// the exit status.
pub fn run_verify(
    args: impl IntoIterator<Item = OsString>,
    stdout: &mut dyn std::io::Write,
    stderr: &mut dyn std::io::Write,
) -> u8 {
    let parsed = match parse_verify(args) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            let _ = stdout.write_all(HELP.as_bytes());
            return 0;
        }
        Err(error) => return report_error(stderr, &VerifyError::Usage(error)),
    };
    match checked(&parsed, Chain::Integrity).and_then(|checked| {
        // The time report goes on past the stores the integrity check
        // could not open, as that check does (karyos#1384).
        let unopened: BTreeSet<u64> = checked
            .unopened
            .iter()
            .filter_map(|error| match error {
                VerifyError::Store { recording, .. } => Some(*recording),
                _ => None,
            })
            .collect();
        let time = time_report_past(&parsed, &unopened)?;
        let copies = copies_report(&parsed, checked.accepted(), &checked.local)?;
        Ok((
            checked.verification,
            checked.annotations,
            time,
            copies,
            checked.unopened,
        ))
    }) {
        Ok((verification, losses, time, copies, unopened)) => {
            let report = match (&time, parsed.json) {
                (None, true) => json(&verification, &losses),
                (None, false) => text(&verification, &losses),
                (Some(time), true) => {
                    let integrity = json(&verification, &losses);
                    let field = "\"time\":\"not_evaluated\"";
                    match integrity.rfind(field) {
                        Some(at) => format!(
                            "{}\"time\":{}{}",
                            integrity.get(..at).unwrap_or_default(),
                            time_json(time),
                            integrity
                                .get(at.saturating_add(field.len())..)
                                .unwrap_or_default()
                        ),
                        None => integrity,
                    }
                }
                (Some(time), false) => {
                    let integrity = text(&verification, &losses);
                    let head = integrity
                        .strip_suffix("time evidence: not evaluated by the integrity verifier\n")
                        .unwrap_or(&integrity);
                    format!("{head}{}", time_text(time))
                }
            };
            // Each copy's enforcement, before the time (karyos#1087).
            let report = insert_copies(report, &copies, parsed.json);
            // A report that could not be written is an error, never a
            // status automation would read as the evidence's.
            if let Err(error) = stdout
                .write_all(report.as_bytes())
                .and_then(|()| stdout.flush())
            {
                return report_error(stderr, &VerifyError::ReportWrite(error));
            }
            // Each recording whose store does not open, which the report
            // leaves out: the command could not verify it (karyos#1384).
            let mut status = None;
            for error in &unopened {
                status = Some(report_error(stderr, error));
            }
            if let Some(status) = status {
                status
            } else if verification.journal_break.is_some()
                || copies.first_inconsistent.is_some()
                || copies
                    .copies
                    .iter()
                    .any(|(copy, observed)| mismatched(copy, *observed))
                || !verification.evidence.is_empty()
                || verification
                    .ranges
                    .iter()
                    .any(|range| range.outcome == Outcome::Inconsistent)
            {
                EXIT_INCONSISTENT
            } else {
                0
            }
        }
        Err(error) => report_error(stderr, &error),
    }
}

/// Prints `error` to `stderr`, the one place an error becomes text, and
/// returns its exit status.
fn report_error(stderr: &mut dyn io::Write, error: &VerifyError) -> u8 {
    let _ = writeln!(stderr, "karyos-catalog: {error}");
    EXIT_ERROR
}

#[cfg(test)]
pub(crate) mod tests;
