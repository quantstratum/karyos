// SPDX-License-Identifier: Apache-2.0

//! `karyos-catalog verify` over a real archive directory: a recording,
//! its seals, a registry endorsed by a test authority, a signed head and
//! an operator anchor store (karyos#665).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use karyos_archive::disk::StdDisk;
use karyos_archive::integrity::anchor::{LedgerAnchorStore, publish_due};
use karyos_archive::integrity::journal::IntegrityJournal;
use karyos_archive::integrity::ledger::Ledger;
use karyos_archive::integrity::signing::HeadSigner as _;
use karyos_archive::integrity::test_key::TestKey;
use karyos_archive::integrity::trust::*;
use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};

use super::*;

pub(crate) const ARCHIVE: [u8; 32] = [7; 32];
/// The seed of the fixture's Archive signer.
pub(crate) const SIGNER_SEED: [u8; 32] = [9; 32];
pub(crate) const OPERATOR: [u8; 32] = [21; 32];
pub(crate) const RECORDING: u64 = 3;

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) struct Archive {
    root: PathBuf,
}

impl Drop for Archive {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Archive {
    pub(crate) fn dir(&self) -> PathBuf {
        self.root.join("archive")
    }
    pub(crate) fn anchors(&self) -> PathBuf {
        self.root.join("operator")
    }
    pub(crate) fn trust(&self) -> PathBuf {
        self.root.join("trust")
    }
}

fn range(index: u64) -> Vec<u8> {
    (index * 1_000).to_le_bytes().to_vec()
}

/// An archive of six sealed eight-byte ranges and four unsealed bytes,
/// the head signed at the last seal and anchored at the fourth range.
pub(crate) fn archive(name: &str) -> Archive {
    let root = std::env::temp_dir().join(format!("karyos-verify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let mut store = SegmentStore::create(
        StdDisk,
        &dir,
        RECORDING,
        Geometry::new(64, 128).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    let mut journal = open_journal(&dir);
    let authority = TestKey::from_seed([1; 32]);
    let mut signer = TestKey::from_seed(SIGNER_SEED);
    let mut entry = RegistryEntry {
        action: RegistryAction::Register,
        algorithm: Algorithm::Ed25519,
        custody: Custody::NoSeparation,
        sequence: 0,
        key_id: signer.key_id(),
        public: signer.public(),
        effective: 0,
        evidence: [0; 32],
        endorsement: [0; 64],
    };
    entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&ARCHIVE));
    let trust = TrustRoot {
        archive_id: ARCHIVE,
        authorities: vec![authority.public()],
    };
    let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE).unwrap();
    KeyRegistry::new(trust)
        .append(&entry, &mut journal, &mut keys)
        .unwrap();
    for index in 0..6 {
        store.append(index * 8, &range(index)).unwrap();
        journal
            .seal_segment(RECORDING, index * 8, &range(index), false)
            .unwrap();
    }
    store.append(48, b"tail").unwrap();
    store.sync().unwrap();
    let records = journal.records().unwrap();
    let mut head = |counter: usize| {
        let head = ChainHead {
            archive_id: ARCHIVE,
            journal_id: 0,
            counter: records[counter].counter,
            digest: records[counter].digest(),
        };
        SignedHead {
            head,
            key_id: signer.key_id(),
            custody: Custody::NoSeparation,
            signature: signer.sign(&head).unwrap(),
        }
    };
    let mut heads = Ledger::<_, SIGNED_HEAD_LENGTH>::open(StdDisk, &dir, HEADS_FILE).unwrap();
    heads.append(head(6).encode()).unwrap();
    let mut anchors = LedgerAnchorStore::open(StdDisk, &archive.anchors(), OPERATOR).unwrap();
    publish_due(
        &mut anchors,
        None,
        Some(&head(4)),
        std::num::NonZeroU64::new(1).unwrap(),
    )
    .unwrap()
    .unwrap();
    std::fs::write(
        archive.trust(),
        format!(
            "# test trust\narchive {}\nauthority {}\njournal 0\n",
            hex(&ARCHIVE),
            hex(&authority.public())
        ),
    )
    .unwrap();
    archive
}

/// `signer`'s head over `record`.
pub(crate) fn head_over(signer: &mut TestKey, record: &SealRecord) -> SignedHead {
    let head = ChainHead {
        archive_id: ARCHIVE,
        journal_id: 0,
        counter: record.counter,
        digest: record.digest(),
    };
    SignedHead {
        head,
        key_id: signer.key_id(),
        custody: Custody::NoSeparation,
        signature: signer.sign(&head).unwrap(),
    }
}

fn run(args: &[&Path], flags: &[&str]) -> (u8, String, String) {
    let mut argv: Vec<OsString> = args.iter().map(|path| path.as_os_str().into()).collect();
    argv.extend(flags.iter().map(OsString::from));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = run_verify(argv, &mut out, &mut err);
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn full(archive: &Archive, json: bool) -> (u8, String, String) {
    let dir = archive.dir();
    let trust = archive.trust();
    let anchors = archive.anchors();
    let mut argv: Vec<OsString> = vec![
        dir.into(),
        "--trust".into(),
        trust.into(),
        "--anchors".into(),
        format!("{}={}", hex(&OPERATOR), anchors.display()).into(),
    ];
    if json {
        argv.push("--json".into());
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = run_verify(argv, &mut out, &mut err);
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// What the text says of a range under the seal `counter` of the journal in `dir`.
fn seal(dir: &Path, counter: u64) -> String {
    let records = open_journal(dir).records().unwrap();
    let record = &records[usize::try_from(counter).unwrap()];
    format!("seal={counter} seal_digest={}", hex(&record.digest()))
}

#[test]
fn verify_shows_the_digest_of_each_seal_as_the_next_record_carries_it() {
    let archive = archive("seal-digest");
    let records = open_journal(&archive.dir()).records().unwrap();
    let (_, out, _) = full(&archive, false);
    let (_, json_out, _) = full(&archive, true);
    let lines: Vec<&str> = out.lines().collect();
    for index in 0..6 {
        let record = &records[index + 1];
        let shown = hex(&record.digest());
        assert_eq!(shown.len(), 64);
        assert_ne!(record.digest(), record.content);
        if let Some(next) = records.get(index + 2) {
            assert_eq!(shown, hex(&next.previous));
        }
        let counter = record.counter;
        assert!(
            lines[index].contains(&format!(" seal={counter} seal_digest={shown}")),
            "{out}"
        );
        let object = format!(
            "{{\"recording\":3,\"start\":{},\"end\":{},\"seal\":{counter},\
             \"seal_digest\":\"{shown}\",\"outcome\":",
            record.start, record.end
        );
        assert!(json_out.contains(&object), "{object}:\n{json_out}");
    }
    // A range with no seal: nothing in the text, `null` in JSON.
    assert_eq!(lines[6], "recording 3 [48, 52) unsealed unverifiable");
    assert!(
        json_out.contains(
            "\"start\":48,\"end\":52,\"seal\":null,\"seal_digest\":null,\"outcome\":\"unsealed\""
        ),
        "{json_out}"
    );
}

#[test]
fn verify_reports_verified_beyond_anchor_and_unsealed_ranges() {
    let archive = archive("outcomes");
    let (status, out, err) = full(&archive, false);
    assert_eq!((status, err.as_str()), (0, ""), "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        lines[0].starts_with(&format!(
            "recording 3 [0, 8) verified {}: tamper evident",
            seal(&archive.dir(), 1)
        )),
        "{out}"
    );
    assert!(
        lines[3].starts_with("recording 3 [24, 32) verified"),
        "{out}"
    );
    assert_eq!(
        lines[4],
        format!(
            "recording 3 [32, 40) beyond_anchor {} reasons=no_anchor unverifiable",
            seal(&archive.dir(), 5)
        )
    );
    assert_eq!(lines[6], "recording 3 [48, 52) unsealed unverifiable");
    assert_eq!(
        lines[7],
        "coverage: 7 records, signed through 6 (no custody separation), anchored through 4"
    );
    assert_eq!(
        lines[8],
        "time evidence: not evaluated by the integrity verifier"
    );
    // Only verified lines carry the tamper-evidence statement.
    for line in &lines {
        assert_eq!(line.contains("tamper evident"), line.contains(" verified "));
    }
}

#[test]
fn verify_without_trust_reports_untrusted_evidence_not_corruption() {
    let archive = archive("untrusted");
    let (status, out, _) = run(&[&archive.dir()], &[]);
    assert_eq!(status, EXIT_INCONSISTENT);
    for line in out.lines().take(6) {
        assert!(
            line.contains("inconsistent") && line.contains("untrusted_evidence"),
            "{line}"
        );
        assert!(!line.contains("corruption"), "{line}");
    }
}

#[test]
fn verify_finds_an_altered_byte_on_disk() {
    let archive = archive("altered");
    let segment = std::fs::read_dir(archive.dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|extension| extension == "seg"))
        .unwrap();
    let mut bytes = std::fs::read(&segment).unwrap();
    // The data of range 2 ([16, 24)): find it and flip one byte.
    let needle = range(2);
    let at = bytes
        .windows(needle.len())
        .position(|window| window == needle.as_slice())
        .unwrap();
    bytes[at] ^= 1;
    std::fs::write(&segment, bytes).unwrap();
    let (status, out, _) = full(&archive, false);
    assert_eq!(status, EXIT_INCONSISTENT);
    // The store's CRC-32C detects the damaged entry and its recovery cuts
    // the index there, so the bytes below the seals are gone: an index
    // shortened below a seal, which the verifier reports as inconsistent
    // from that range on, while the ranges before it still verify.
    assert!(out.contains("recording 3 [8, 16) verified seal=2"), "{out}");
    assert!(
        out.contains(&format!(
            "recording 3 [16, 24) inconsistent {} reasons=shortened_index first_inconsistent=3 unverifiable",
            seal(&archive.dir(), 3)
        )),
        "{out}"
    );
}

#[test]
fn verify_writes_integrity_and_time_in_separate_json_fields() {
    let archive = archive("json");
    let (status, out, _) = full(&archive, true);
    assert_eq!(status, 0);
    assert!(
        out.starts_with("{\"integrity\":[{\"recording\":3,"),
        "{out}"
    );
    assert!(out.contains("\"outcome\":\"verified\""), "{out}");
    assert!(out.contains("\"unverifiable\":false"), "{out}");
    assert!(out.ends_with(",\"time\":\"not_evaluated\"}\n"), "{out}");
    assert!(!out.contains("\"met\"") && !out.contains("no_evidence"));
}

#[test]
fn verify_refuses_bad_arguments_and_a_bad_trust_file() {
    let (status, out, _) = run(&[], &["--help"]);
    assert_eq!(
        (status, out.starts_with("karyos-catalog verify")),
        (0, true)
    );
    let (status, _, err) = run(&[], &[]);
    assert_eq!(status, EXIT_ERROR);
    assert!(err.contains("verify needs a directory"), "{err}");
    let (status, _, err) = run(&[], &["--frob"]);
    assert_eq!(status, EXIT_ERROR);
    assert!(err.contains("unknown option --frob"), "{err}");
    assert!(parse_trust("archive 00\n").is_err());
    assert!(parse_trust(&format!("archive {}\n", hex(&ARCHIVE))).is_err());
    assert!(parse_trust("colour blue\n").is_err());
}

#[test]
fn verify_reports_a_seal_larger_than_its_recording_without_reading_it() {
    let archive = archive("oversized");
    let mut journal = open_journal(&archive.dir());
    // A corrupt seal declaring far more than the recording holds.
    journal
        .append(
            karyos_archive::integrity::SealKind::OpenSegment,
            RECORDING,
            48,
            u64::MAX / 2,
            [0; 32],
        )
        .unwrap();
    drop(journal);
    let (status, out, _) = full(&archive, false);
    assert_eq!(status, EXIT_INCONSISTENT);
    assert!(
        out.contains(&format!(
            "recording 3 [48, {}) inconsistent {} reasons=shortened_index",
            u64::MAX / 2,
            seal(&archive.dir(), 7)
        )),
        "{out}"
    );
}

#[test]
fn verify_reports_a_journal_record_that_does_not_decode() {
    let archive = archive("malformed");
    let path = IntegrityJournal::<StdDisk>::path(&archive.dir());
    let mut bytes = std::fs::read(&path).unwrap();
    let record = karyos_archive::integrity::SEAL_RECORD_LENGTH;
    bytes.extend(std::iter::repeat_n(0xFF, record));
    std::fs::write(&path, bytes).unwrap();
    let (status, out, _) = full(&archive, false);
    assert_eq!(status, EXIT_INCONSISTENT);
    assert!(
        out.contains("journal inconsistent first_inconsistent=7"),
        "{out}"
    );
    let (_, json_out, _) = full(&archive, true);
    assert!(
        json_out.contains("\"journal_first_inconsistent\":7"),
        "{json_out}"
    );
}

#[test]
fn verify_of_a_directory_that_does_not_exist_is_an_error() {
    let missing = std::env::temp_dir().join(format!("karyos-verify-absent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&missing);
    let (status, out, err) = run(&[&missing], &[]);
    assert_eq!(status, EXIT_ERROR, "{out}");
    assert!(err.contains("karyos-verify-absent"), "{err}");
}

#[test]
fn verify_counts_anchors_only_from_the_store_location_the_operator_names() {
    let archive = archive("location");
    let dir = archive.dir();
    let elsewhere = [22u8; 32];
    let argv: Vec<OsString> = vec![
        dir.into(),
        "--trust".into(),
        archive.trust().into(),
        "--anchors".into(),
        format!("{}={}", hex(&elsewhere), archive.anchors().display()).into(),
    ];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = run_verify(argv, &mut out, &mut err);
    let out = String::from_utf8(out).unwrap();
    // The store's entries claim another location than the operator stated:
    // nothing is anchored, and the mismatch is reported as evidence.
    assert_eq!(status, EXIT_INCONSISTENT, "{out}");
    assert!(out.contains("anchored through none"), "{out}");
    assert!(!out.contains(" verified seal="), "{out}");
    assert!(
        out.contains("evidence inconsistent reasons=malformed_evidence"),
        "{out}"
    );
    let (status, _, err) = run(&[&archive.dir()], &["--anchors", "not-a-location"]);
    assert_eq!(status, EXIT_ERROR);
    assert!(err.contains("--anchors needs HEX=DIR"), "{err}");
}

/// A writer that always fails.
struct Broken;

impl std::io::Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("closed"))
    }
}

#[test]
fn a_report_that_cannot_be_written_is_an_error() {
    let archive = archive("broken-out");
    let argv: Vec<OsString> = vec![archive.dir().into()];
    let mut err = Vec::new();
    assert_eq!(run_verify(argv, &mut Broken, &mut err), EXIT_ERROR);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("writing the report"),
        "the error is reported"
    );
}

/// karyos#1376: the sealed ranges of a segment that is gone are
/// `inconsistent` with `shortened_index`, whichever segment went, and the
/// ranges still held are reported beside them. A leading segment was a
/// read below the store's start, which failed the whole command with no
/// range reported.
#[test]
fn verify_reports_the_sealed_ranges_of_a_segment_that_is_gone() {
    // Sealed ranges of 4096, two to a segment of 8192, no trust: a range
    // that is read is `untrusted_evidence`, one that is missing is
    // `shortened_index`. With a middle segment gone the store ends before
    // it, as recovery would leave it, so what follows is missing too: the
    // ranges the Archive's start reports.
    /// A case: its name, the segments removed, and whether each range is
    /// missing.
    type Case = (&'static str, &'static [u64], &'static [bool]);
    let cases: [Case; 5] = [
        ("none", &[], &[false; 4]),
        ("first", &[0], &[true, true, false, false]),
        ("last", &[8192], &[false, false, true, true]),
        ("all", &[0, 8192], &[true; 4]),
        ("middle", &[8192], &[false, false, true, true, true, true]),
    ];
    for (name, removed, missing) in cases {
        let dir =
            std::env::temp_dir().join(format!("karyos-verify-gone-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let geometry = Geometry::new(4096, 8192).unwrap();
        let mut store =
            SegmentStore::create(StdDisk, &dir, 1, geometry, SyncPolicy::PerSegment, 0).unwrap();
        let mut journal = open_journal(&dir);
        for index in 0..missing.len() {
            let bytes = vec![u8::try_from(index).unwrap() + 1; 4096];
            let at = u64::try_from(index).unwrap() * 4096;
            store.append(at, &bytes).unwrap();
            journal.seal_segment(1, at, &bytes, false).unwrap();
        }
        store.sync().unwrap();
        drop(store);
        drop(journal);
        for base in removed {
            for extension in ["seg", "idx"] {
                std::fs::remove_file(dir.join(format!("{:016x}-{base:016x}.{extension}", 1)))
                    .unwrap();
            }
        }
        let (status, out, err) = run(&[&dir], &[]);
        assert_eq!(status, EXIT_INCONSISTENT, "{name}: {out}{err}");
        let lines: Vec<&str> = out
            .lines()
            .filter(|line| line.starts_with("recording 1 ["))
            .collect();
        assert_eq!(lines.len(), missing.len(), "{name}: {out}");
        for (index, (line, &gone)) in lines.iter().zip(missing).enumerate() {
            let range = format!("[{}, {})", index * 4096, (index + 1) * 4096);
            assert!(line.contains(&range), "{name}: {line}");
            assert!(line.contains("inconsistent"), "{name}: {line}");
            assert_eq!(line.contains("shortened_index"), gone, "{name}: {line}");
            assert_eq!(line.contains("untrusted_evidence"), !gone, "{name}: {line}");
        }
        // One file of a segment's two gone is another thing: the store
        // cannot be opened, which is an error of the command, as before;
        // the command names it and reports none of its ranges
        // (karyos#1384).
        for extension in ["seg", "idx"] {
            let path = dir.join(format!("{:016x}-{:016x}.{extension}", 1, 0));
            if !path.exists() {
                continue;
            }
            let kept = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let (status, out, err) = run(&[&dir], &[]);
            assert_eq!(status, EXIT_ERROR, "{name} {extension}: {out}{err}");
            assert!(!out.contains("recording 1 ["), "{name} {extension}: {out}");
            assert!(err.contains("recording 1"), "{name} {extension}: {err}");
            std::fs::write(&path, kept).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// What the verifier prints of a sealed range below a floor its store
/// records, with no purge or offload record over it (karyos#1376).
const BELOW_FLOOR: &str = "recording 1 [0, 4096): below the floor 8192 its store records, and no \
                           purge or offload record covers it: a start of the Archive completes a \
                           purge whose intent is outstanding and passes its recheck; this command \
                           does not read the intents";

/// An archive directory whose recording 1, stopped at 24576 and sealed in
/// six ranges over three segments, has its floor at 8192 and no purge
/// record: what a purge leaves between moving the floor and chaining its
/// record. With `intent`, the purge's intent is in the operations
/// journal, as the Archive journals it before it moves a floor; with
/// `copy`, a verified copy of the recording is recorded at another
/// location, which the recheck of an intent asks for.
fn floor_moved_without_a_purge_record(name: &str, intent: bool, copy: bool) -> PathBuf {
    use karyos_archive::catalog::{
        Catalog, NewRecording, SourceIncarnation, StopReason, StreamFormat,
    };
    use karyos_archive::integrity::copies::{
        ArrivalProfile, CopyCatalog, CopyRecord, CopyState, Enforcement,
    };
    use karyos_archive::integrity::ledger::Ledger;
    use karyos_archive::integrity::retention::{
        OPERATION_LENGTH, OPERATIONS_FILE, Operation, OperationsJournal, PurgeSource, seals_digest,
    };

    let dir = std::env::temp_dir().join(format!("karyos-verify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: 0,
            session_id: 0,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [0, 0],
                    registration: 0,
                    incarnation: 0,
                },
            },
            required: false,
        })
        .unwrap();
    assert_eq!(id, 1);
    let mut store =
        SegmentStore::create(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let mut journal = open_journal(&dir);
    for index in 0..6u8 {
        let bytes = vec![index + 1; 4096];
        let at = u64::from(index) * 4096;
        store.append(at, &bytes).unwrap();
        journal.seal_segment(id, at, &bytes, false).unwrap();
    }
    store.sync().unwrap();
    catalog
        .stop(id, 24576, 0, StopReason::Recovered, false)
        .unwrap();
    drop(catalog);
    if copy {
        let records = journal.records().unwrap();
        let mut copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
        copies
            .record(
                CopyRecord {
                    sequence: 0,
                    recording: id,
                    start: 0,
                    end: 24576,
                    location: [6; 32],
                    digest: seals_digest(&records, id, 0, 24576),
                    retain_until_ns: 0,
                    state: CopyState::Verified,
                    enforcement: Enforcement::Unsupported,
                    profile: ArrivalProfile::Local,
                },
                &mut journal,
            )
            .unwrap();
    }
    drop(journal);
    if intent {
        let mut operations =
            Ledger::<StdDisk, OPERATION_LENGTH>::open(StdDisk, &dir, OPERATIONS_FILE).unwrap();
        OperationsJournal::append(
            &mut operations,
            &Operation::PurgeIntent {
                id: 1,
                recording: id,
                before: 8192,
                operator: 9,
                closed_ns: 1,
                source: PurgeSource::Operator,
                from: 0,
            },
        )
        .unwrap();
    }
    assert_eq!(store.purge_before(8192).unwrap(), 8192);
    drop(store);
    assert!(dir.join(format!("{id:016x}.floor")).exists());
    assert!(!dir.join(format!("{id:016x}-{:016x}.seg", 0)).exists());
    dir
}

/// Starts the Archive on `dir` with a retention policy and a copy
/// location, as an Archive that purges runs, and returns the sealed
/// ranges its start reports missing, as (recording, start, end, counter).
fn start_of_a_purging_archive(dir: &Path) -> Vec<(u64, u64, u64, u64)> {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle};
    use karyos_archive::integrity::retention::{PurgeMode, RetentionPolicy};

    let config = AgentConfig::default()
        .with_seal_interval(Some(std::time::Duration::from_millis(1)))
        .with_copy_location(Some([5; 32]))
        .with_retention_policy(Some(RetentionPolicy {
            policy: 1,
            version: 1,
            retain_for_ns: 0,
            min_copies: std::num::NonZeroU32::MIN,
            storage_tier: 0,
            purge: PurgeMode::Manual,
        }));
    let agent = ArchiveHandle::spawn(StdDisk, dir, config).unwrap();
    let missing = agent
        .sealed_ranges_missing_at_start()
        .iter()
        .map(|lost| (lost.recording, lost.start, lost.end, lost.counter))
        .collect();
    agent.shutdown().unwrap();
    missing
}

/// The purge records of the integrity journal in `dir`.
fn purge_records(dir: &Path) -> usize {
    open_journal(dir)
        .records()
        .unwrap()
        .iter()
        .filter(|record| record.kind == karyos_archive::integrity::SealKind::Purge)
        .count()
}

/// karyos#1376 review: a purge whose floor moved and whose purge record
/// is not chained yet, which a crash between the two leaves, is not a
/// leading segment that is gone. The store records the floor, so the
/// sealed ranges below it are not reported `inconsistent`: the command
/// fails, as it did, and says what it sees and what a start does for a
/// purge that is pending. The verifier does not read the purge intents.
/// Here the intent passes its recheck: the start of the Archive chains
/// its purge record, and the command then reports every range and none
/// as a shortened index: the ranges below the floor are under a purge
/// record, which this run, having no trust file, reports
/// `unauthenticated_purge`.
#[test]
fn verify_fails_on_a_purge_still_to_reconcile_and_reports_it_purged_after_a_start() {
    let dir = floor_moved_without_a_purge_record("purging", true, true);
    let (status, out, err) = run(&[&dir], &[]);
    assert_eq!(status, EXIT_ERROR, "{out}{err}");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains(BELOW_FLOOR), "{err}");

    assert_eq!(start_of_a_purging_archive(&dir), []);
    assert_eq!(purge_records(&dir), 1);

    let (status, out, err) = run(&[&dir], &[]);
    assert_eq!(status, EXIT_INCONSISTENT, "{out}{err}");
    assert!(err.is_empty(), "{err}");
    let lines: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with("recording 1 ["))
        .collect();
    assert_eq!(lines.len(), 6, "{out}");
    for (index, line) in lines.iter().enumerate() {
        let range = format!("[{}, {})", index * 4096, (index + 1) * 4096);
        assert!(line.contains(&range), "{line}");
        assert!(!line.contains("shortened_index"), "{line}");
        assert_eq!(line.contains("unauthenticated_purge"), index < 2, "{line}");
        // No trust file: every range is untrusted evidence, which is the
        // status 1 of this run.
        assert!(line.contains("untrusted_evidence"), "{line}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1376 review: an intent that fails its recheck stays outstanding
/// (here no verified copy is elsewhere, so it is below the policy's
/// minimum of copies), and no start chains its purge record. The
/// verifier fails with the same line before and after each start, which
/// is why that line promises a start's reconciliation only for an intent
/// that passes its recheck. The start reports nothing for the ranges
/// below the floor: the outstanding intent excuses them.
#[test]
fn verify_keeps_failing_on_a_purge_whose_intent_fails_its_recheck() {
    let dir = floor_moved_without_a_purge_record("purging-below-copies", true, false);
    for pass in 0..3 {
        let (status, out, err) = run(&[&dir], &[]);
        assert_eq!(status, EXIT_ERROR, "{pass}: {out}{err}");
        assert!(out.is_empty(), "{pass}: {out}");
        assert!(err.contains(BELOW_FLOOR), "{pass}: {err}");
        assert_eq!(start_of_a_purging_archive(&dir), [], "{pass}");
        assert_eq!(purge_records(&dir), 0, "{pass}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1376 review: a floor that no purge intent explains reads the
/// same to the verifier, which does not read the intents, and a start
/// has nothing to complete: the command fails with the same line before
/// and after each start. The start, having no intent to excuse them,
/// lists the ranges below the floor as missing. The state is made by
/// hand: the Archive journals a purge's intent before it moves a floor.
#[test]
fn verify_keeps_failing_below_a_floor_that_no_purge_intent_explains() {
    let dir = floor_moved_without_a_purge_record("floor-alone", false, true);
    for pass in 0..3 {
        let (status, out, err) = run(&[&dir], &[]);
        assert_eq!(status, EXIT_ERROR, "{pass}: {out}{err}");
        assert!(out.is_empty(), "{pass}: {out}");
        assert!(err.contains(BELOW_FLOOR), "{pass}: {err}");
        assert_eq!(
            start_of_a_purging_archive(&dir),
            [(1, 0, 8192, 0)],
            "{pass}"
        );
        assert_eq!(purge_records(&dir), 0, "{pass}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1376, the case its review left without a test: the segment at
/// a recorded floor gone, on a stopped recording whose purge is recorded.
/// The store does not open without the segment its floor names, so the
/// command fails, naming the floor, and reports no range of the
/// recording, before and after each start; since karyos#1384 it reports
/// the rest of the directory (here, with no other recording, the
/// journal's evidence, the copy catalog and the time evidence), where it
/// reported nothing; `a_store_that_does_not_open_is_named_and_the_others_are_verified`
/// holds the other recordings' ranges. The start goes on, and lists the sealed range of
/// that segment as missing, with its first seal record, every time.
#[test]
fn verify_fails_when_the_segment_at_a_recorded_floor_is_gone() {
    let dir = floor_moved_without_a_purge_record("floor-segment-gone", true, true);
    assert_eq!(start_of_a_purging_archive(&dir), []);
    assert_eq!(purge_records(&dir), 1);
    for extension in ["seg", "idx"] {
        std::fs::remove_file(dir.join(format!("{:016x}-{:016x}.{extension}", 1, 8192))).unwrap();
    }
    for pass in 0..2 {
        let (status, out, err) = run(&[&dir], &[]);
        assert_eq!(status, EXIT_ERROR, "{pass}: {out}{err}");
        assert_eq!(
            out,
            format!(
                "evidence inconsistent reasons=untrusted_evidence\n\
                 coverage: 11 records, signed through none (none), anchored through none\n\
                 copy recording 1 [0, 24576) location {} verified enforcement none observed \
                 not_checked\n\
                 time evidence: not evaluated by the integrity verifier\n",
                "06".repeat(32)
            ),
            "{pass}"
        );
        assert!(
            err.contains("recording 1: the recording's floor 8192 is not held"),
            "{pass}: {err}"
        );
        assert_eq!(
            start_of_a_purging_archive(&dir),
            [(1, 8192, 16384, 2)],
            "{pass}"
        );
        assert_eq!(purge_records(&dir), 1, "{pass}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What the report states of an unsealed range that holds the loss of
/// [960, 1920) (karyos#1380).
const UNSEALED_AT_A_LOSS: &str = "the recording recorded the loss of [960, 1920), and its \
     sealing stopped at its last seal before that loss: no seal is made of a range that holds one";

/// A stopped recording in `catalog`'s directory `dir`: 960 bytes, sealed
/// when `sealed`; then, when `loss`, the recorded loss of [960, 1920) and
/// 2,880 bytes more, stopped at 4800 as a recording with a loss is, or
/// else 960 bytes more, stopped at 1920. Nothing after the first 960
/// bytes is sealed.
fn stopped_unsealed(
    catalog: &mut karyos_archive::catalog::Catalog<StdDisk>,
    dir: &Path,
    sealed: bool,
    loss: bool,
) -> u64 {
    use karyos_archive::catalog::{NewRecording, SourceIncarnation, StopReason, StreamFormat};

    let geometry = Geometry::new(4096, 8192).unwrap();
    let id = catalog
        .start(NewRecording {
            stream_id: 0,
            session_id: 0,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [0, 0],
                    registration: 0,
                    incarnation: 0,
                },
            },
            required: false,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(StdDisk, dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let first = vec![1u8; 960];
    store.append(0, &first).unwrap();
    if sealed {
        open_journal(dir)
            .seal_segment(id, 0, &first, false)
            .unwrap();
    }
    let end = if loss {
        assert_eq!(store.append_gap(960, 1920).unwrap(), 1920);
        store.append(1920, &vec![2u8; 2880]).unwrap()
    } else {
        store.append(960, &first).unwrap()
    };
    store.sync().unwrap();
    catalog.stop(id, end, 0, StopReason::Stopped, loss).unwrap();
    id
}

/// karyos#1380: an unsealed range that holds a loss its recording
/// recorded says so, in the text and in the JSON's `statement`, from the
/// recording's store alone: sealed up to the loss (what `Every` leaves)
/// or not sealed at all (what `PerSegment` leaves). An unsealed range
/// with no loss in it says nothing more than before. The start of an
/// Archive on the same directory lists the same two recordings, with the
/// same ranges and the same loss, and changes nothing of the report.
#[test]
fn verify_names_the_recorded_loss_that_left_a_range_unsealed() {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle};
    use karyos_archive::catalog::Catalog;
    use karyos_archive::integrity::sealer::{SealingStop, SealingStopped};

    let dir = std::env::temp_dir().join(format!("karyos-verify-loss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    assert_eq!(stopped_unsealed(&mut catalog, &dir, true, true), 1);
    assert_eq!(stopped_unsealed(&mut catalog, &dir, false, true), 2);
    assert_eq!(stopped_unsealed(&mut catalog, &dir, true, false), 3);
    drop(catalog);
    for pass in 0..2 {
        let (status, out, err) = run(&[&dir], &[]);
        // No trust file: the sealed ranges are untrusted evidence.
        assert_eq!(status, EXIT_INCONSISTENT, "{pass}: {out}{err}");
        let lines: Vec<&str> = out.lines().collect();
        for line in [
            format!("recording 1 [960, 4800) unsealed unverifiable: {UNSEALED_AT_A_LOSS}"),
            format!("recording 2 [0, 4800) unsealed unverifiable: {UNSEALED_AT_A_LOSS}"),
            "recording 3 [960, 1920) unsealed unverifiable".to_owned(),
        ] {
            assert!(lines.contains(&line.as_str()), "{pass}: {line}:\n{out}");
        }
        let (status, json_out, err) = run(&[&dir], &["--json"]);
        assert_eq!(status, EXIT_INCONSISTENT, "{pass}: {json_out}{err}");
        let unsealed = |recording: u64, start: u64, end: u64, statement: &str| {
            format!(
                "{{\"recording\":{recording},\"start\":{start},\"end\":{end},\"seal\":null,\"seal_digest\":null,\
                 \"outcome\":\"unsealed\",\"reasons\":[],\"first_inconsistent\":null,\
                 \"unverifiable\":true,\"statement\":{statement},"
            )
        };
        let stated = format!("\"{UNSEALED_AT_A_LOSS}\"");
        for range in [
            unsealed(1, 960, 4800, &stated),
            unsealed(2, 0, 4800, &stated),
            unsealed(3, 960, 1920, "null"),
        ] {
            assert!(json_out.contains(&range), "{pass}: {range}:\n{json_out}");
        }
        // The start of an Archive reads the same from the directory.
        let config =
            AgentConfig::default().with_seal_interval(Some(std::time::Duration::from_millis(1)));
        let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
        let loss = SealingStop::RecordedLoss {
            from: 960,
            to: 1920,
        };
        assert_eq!(
            agent.sealing_stopped_at_start(),
            [
                SealingStopped::new(1, 960, 4800, loss),
                SealingStopped::new(2, 0, 4800, loss),
            ],
            "{pass}"
        );
        agent.shutdown().unwrap();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recording a crash left open in `dir`: `writes` writes of `length`
/// bytes each, the first `sealed` of them sealed, as a run that died
/// after its last interval leaves it (karyos#1391). Returns its id.
fn crashed_unsealed(dir: &Path, geometry: Geometry, length: usize, writes: u8, sealed: u8) -> u64 {
    use karyos_archive::catalog::{Catalog, NewRecording, SourceIncarnation, StreamFormat};

    let mut catalog = Catalog::open(StdDisk, dir).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: 0,
            session_id: 0,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [0, 0],
                    registration: 0,
                    incarnation: 0,
                },
            },
            required: false,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(StdDisk, dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let mut journal = open_journal(dir);
    for index in 0..writes {
        let bytes = vec![index + 1; length];
        let at = u64::from(index) * length as u64;
        store.append(at, &bytes).unwrap();
        if index < sealed {
            journal.seal_segment(id, at, &bytes, false).unwrap();
        }
    }
    store.sync().unwrap();
    id
}

/// Starts a sealing Archive on `dir` and returns what it sealed at
/// recovery: recordings, seal records, bytes, recordings left unread.
fn start_sealing(dir: &Path) -> (u64, u64, u64, u64) {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle};

    let config =
        AgentConfig::default().with_seal_interval(Some(std::time::Duration::from_millis(1)));
    let agent = ArchiveHandle::spawn(StdDisk, dir, config).unwrap();
    let sealed = agent.sealed_at_recovery();
    agent.shutdown().unwrap();
    (sealed.recordings, sealed.seals, sealed.bytes, sealed.unread)
}

/// Chunks from position 0, then nothing; `drained` once read.
struct Chunks {
    position: u64,
    chunks: std::collections::VecDeque<Vec<u8>>,
    drained: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl karyos_archive::recorder::FrameSource for Chunks {
    fn position(&self) -> u64 {
        self.position
    }

    fn read(
        &mut self,
        out: &mut [u8],
    ) -> Result<karyos_archive::recorder::Frames, karyos_archive::recorder::SourceError> {
        use karyos_archive::recorder::Frames;

        let Some(chunk) = self.chunks.pop_front() else {
            self.drained
                .store(true, std::sync::atomic::Ordering::Release);
            return Ok(Frames::Pending);
        };
        let position = self.position;
        out[..chunk.len()].copy_from_slice(&chunk);
        self.position += chunk.len() as u64;
        Ok(Frames::Copied {
            position,
            len: chunk.len(),
            next: self.position,
        })
    }

    fn consumed(&mut self, _position: u64) -> Result<(), karyos_archive::recorder::SourceError> {
        Ok(())
    }

    fn resume(&mut self, to: u64) -> Result<u64, karyos_archive::recorder::SourceError> {
        self.position = to;
        Ok(to)
    }
}

/// The lines of `out` about `recording`.
fn lines_of(out: &str, recording: u64) -> Vec<String> {
    let prefix = format!("recording {recording} [");
    out.lines()
        .filter(|line| line.starts_with(&prefix))
        .map(str::to_owned)
        .collect()
}

/// ADR-0132, karyos#1391: the report marks a range `sealed_at_recovery`
/// when its seal follows the chain record of its recording's stop, and
/// no other. Both sides, each made by the Archive itself: a recording a
/// run recorded, sealed and stopped in order, whose seals, the closing
/// one included, are all before its stop record and carry no mark, before
/// and after later starts; and a recording a crash left open with one
/// seal of its run, whose tail the next start seals after stopping it,
/// one range in each of its two segments: those ranges carry the mark,
/// the run's seal of the same recording does not. The mark changes no outcome, reason or exit status, and the
/// JSON carries it as the last key of every range.
#[test]
fn verify_marks_the_seals_made_at_recovery_and_no_seal_of_a_run() {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle, StartRecording};
    use karyos_archive::catalog::{SourceIncarnation, StreamFormat};
    use karyos_archive::integrity::SealKind;
    use karyos_archive::recorder::Mode;

    let dir = std::env::temp_dir().join(format!("karyos-verify-recovery-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();

    // The run: recorded, sealed and stopped in order.
    let config =
        AgentConfig::default().with_seal_interval(Some(std::time::Duration::from_millis(1)));
    let agent = ArchiveHandle::spawn(StdDisk, &dir, config).unwrap();
    let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let recorded = agent
        .start(StartRecording::new(
            10,
            3,
            b"karyos:ipc".to_vec(),
            geometry,
            SyncPolicy::PerSegment,
            Mode::Required,
            StreamFormat {
                lane: karyos_sys::frame::Lane::ZERO,
                initial_term_id: 0,
                mtu: core::num::NonZeroU32::new(1408).unwrap(),
                source: SourceIncarnation {
                    driver: [1, 2],
                    registration: 3,
                    incarnation: 1,
                },
            },
            Box::new(Chunks {
                position: 0,
                chunks: vec![vec![1u8; 3000], vec![2u8; 3000], vec![3u8; 3000]].into(),
                drained: std::sync::Arc::clone(&drained),
            }),
        ))
        .unwrap();
    let waited = std::time::Instant::now();
    while !drained.load(std::sync::atomic::Ordering::Acquire) {
        assert!(waited.elapsed() < std::time::Duration::from_secs(10));
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(agent.stop(recorded).unwrap().position, 9000);
    agent.shutdown().unwrap();
    // Its last seal closes it, and its stop record is chained after it.
    let records = open_journal(&dir).records().unwrap();
    let of_run: Vec<SealKind> = records
        .iter()
        .filter(|record| record.subject == recorded)
        .map(|record| record.kind)
        .collect();
    assert_eq!(
        of_run[of_run.len() - 2..],
        [SealKind::ClosedSegment, SealKind::Catalog],
        "{of_run:?}"
    );

    // The crash: one seal of its run, two writes after it.
    let crashed = crashed_unsealed(&dir, geometry, 4096, 3, 1);
    let (status, before, err) = run_verify_on(&dir);
    assert_eq!(status, EXIT_INCONSISTENT, "{before}{err}");
    assert!(!before.contains("sealed_at_recovery"), "{before}");
    assert_eq!(
        lines_of(&before, crashed)[1],
        format!("recording {crashed} [4096, 12288) unsealed unverifiable")
    );

    assert_eq!(start_sealing(&dir), (1, 2, 8192, 0));
    for pass in 0..2 {
        let (status, out, err) = run_verify_on(&dir);
        assert_eq!(status, EXIT_INCONSISTENT, "{pass}: {out}{err}");
        // The run's recording reads as before, line for line.
        assert_eq!(
            lines_of(&out, recorded),
            lines_of(&before, recorded),
            "{pass}"
        );
        let lines = lines_of(&out, crashed);
        assert_eq!(lines.len(), 3, "{pass}: {out}");
        // The run's seal of the crashed recording: as before.
        assert_eq!(lines[0], lines_of(&before, crashed)[0], "{pass}");
        for (line, range) in lines[1..].iter().zip(["[4096, 8192)", "[8192, 12288)"]) {
            let marked = format!("recording {crashed} {range} inconsistent seal=");
            assert!(line.starts_with(&marked), "{pass}: {line}");
            assert!(
                line.contains(
                    " sealed_at_recovery reasons=untrusted_evidence,missing_evidence \
                     first_inconsistent="
                ),
                "{pass}: {line}"
            );
        }
        assert_eq!(
            out.matches("sealed_at_recovery").count(),
            2,
            "{pass}: {out}"
        );

        let (status, json_out, err) = run(&[&dir], &["--json"]);
        assert_eq!(status, EXIT_INCONSISTENT, "{pass}: {json_out}{err}");
        let ranges = json_out.matches("{\"recording\":").count();
        assert_eq!(
            json_out.matches(",\"sealed_at_recovery\":false}").count(),
            ranges - 2,
            "{pass}: {json_out}"
        );
        assert_eq!(
            json_out.matches(",\"sealed_at_recovery\":true}").count(),
            2,
            "{pass}: {json_out}"
        );
        let object = json_out
            .split("{\"recording\":")
            .find(|object| object.starts_with(&format!("{crashed},\"start\":4096,")))
            .unwrap();
        assert!(
            object.contains("\"sealed_at_recovery\":true}"),
            "{pass}: {object}"
        );
        // A later start seals nothing more and changes nothing here.
        assert_eq!(start_sealing(&dir), (0, 0, 0, 0), "{pass}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The verification of `dir` with no trust file: status, text, errors.
fn run_verify_on(dir: &Path) -> (u8, String, String) {
    run(&[dir], &[])
}

/// karyos#1422 (ADR-0134, decision 3): a byte changed in a segment the
/// recording's sync policy synced before the crash is not found by the
/// start's settle, which reads that segment from its index and stops the
/// recording at its written end, damaged or not. The verifier reads every
/// byte and reports the damaged range, and only when it is damaged.
#[test]
fn a_byte_changed_in_an_older_synced_segment_is_left_by_the_settle_and_reported_by_verify() {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle};
    use karyos_archive::catalog::{Catalog, StopReason};

    for damaged in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "karyos-verify-settle-bound-{damaged}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let geometry = Geometry::new(4096, 8192).unwrap();
        // Three segments of two writes each, every write sealed; the run
        // died with the recording open. Per segment: the first two
        // segments were synced at their rolls.
        let id = crashed_unsealed(&dir, geometry, 4096, 6, 6);
        if damaged {
            let path = dir.join(format!("{id:016x}-{:016x}.seg", 0));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[10] = !bytes[10];
            std::fs::write(&path, &bytes).unwrap();
        }
        // Settled by an Archive that does not seal.
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        agent.shutdown().unwrap();
        let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let stop = catalog.get(id).unwrap().stop.unwrap();
        assert_eq!(
            (stop.position, stop.reason),
            (6 * 4096, StopReason::Recovered),
            "damaged {damaged}"
        );
        drop(catalog);

        let (_, out, err) = run_verify_on(&dir);
        let lines = lines_of(&out, id);
        let first = lines.first().map(String::as_str).unwrap_or_default();
        assert!(
            first.starts_with(&format!("recording {id} [0, 4096) ")),
            "damaged {damaged}: {out}{err}"
        );
        assert_eq!(
            first.contains("shortened_index"),
            damaged,
            "damaged {damaged}: {out}{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A tail longer than the bound of one seal made at recovery (16 MiB)
/// takes several: here 17 MiB, sealed as [0, 16 MiB) and a closing
/// [16 MiB, 17 MiB), both marked, both holding the digest of the bytes
/// on disk (karyos#1391).
#[test]
fn a_recovered_tail_longer_than_the_bound_is_sealed_in_several_ranges() {
    const MIB: u64 = 1 << 20;
    let dir = std::env::temp_dir().join(format!(
        "karyos-verify-recovery-long-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // One segment of 32 MiB: only the bound cuts the tail.
    let geometry = Geometry::new(1 << 20, 32 << 20).unwrap();
    let id = crashed_unsealed(&dir, geometry, 1 << 20, 17, 0);
    assert_eq!(start_sealing(&dir), (1, 2, 17 * MIB, 0));
    let (status, out, err) = run_verify_on(&dir);
    assert_eq!(status, EXIT_INCONSISTENT, "{out}{err}");
    let lines = lines_of(&out, id);
    assert_eq!(lines.len(), 2, "{out}");
    for (line, (start, end)) in lines.iter().zip([(0, 16 * MIB), (16 * MIB, 17 * MIB)]) {
        let range = format!("recording {id} [{start}, {end}) inconsistent seal=");
        assert!(line.starts_with(&range), "{line}");
        assert!(line.contains(" sealed_at_recovery reasons="), "{line}");
        // The digests hold: untrusted for want of a trust file, no more.
        assert!(!line.contains("corruption"), "{line}");
        assert!(!line.contains("shortened_index"), "{line}");
    }
    assert_eq!(start_sealing(&dir), (0, 0, 0, 0));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// No seal made at recovery attests bytes the recording's index
/// contradicts: a byte of the tail changed before the start that seals
/// it leaves its range without a seal, and the start counts the
/// recording unread, at that start and at the next. The range before it
/// is sealed and marked. The verifier reports the damaged bytes, before
/// that start and after it, as an unsealed range of their own, from the
/// end of what it could read to the stop the catalog records
/// (ADR-0132; karyos#1391, karyos#1404).
#[test]
fn a_tail_its_index_contradicts_is_left_unsealed_and_reported() {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle};

    let dir = std::env::temp_dir().join(format!(
        "karyos-verify-recovery-damaged-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let id = crashed_unsealed(&dir, geometry, 4096, 3, 1);
    // Stopped as recovered by an Archive that does not seal.
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    agent.shutdown().unwrap();
    let path = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[10] = !bytes[10];
    std::fs::write(&path, &bytes).unwrap();

    let damaged = format!(
        "recording {id} [8192, 12288) unsealed unverifiable: the recording's files hold no \
         readable data past 8192, and the catalog records its stop at 12288: these bytes are \
         in no seal and cannot be checked"
    );
    let (_, before, _) = run_verify_on(&dir);
    let lines = lines_of(&before, id);
    assert_eq!(lines.len(), 3, "{before}");
    assert_eq!(
        lines[1],
        format!("recording {id} [4096, 8192) unsealed unverifiable")
    );
    assert_eq!(lines[2], damaged);
    assert_eq!(start_sealing(&dir), (1, 1, 4096, 1));
    let (status, out, err) = run_verify_on(&dir);
    assert_eq!(status, EXIT_INCONSISTENT, "{out}{err}");
    let lines = lines_of(&out, id);
    assert_eq!(lines.len(), 3, "{out}");
    assert!(!lines[0].contains("sealed_at_recovery"), "{out}");
    let sealed = format!("recording {id} [4096, 8192) inconsistent seal=");
    assert!(lines[1].starts_with(&sealed), "{out}");
    assert!(lines[1].contains(" sealed_at_recovery reasons="), "{out}");
    // The damaged range has no seal, so no mark, and reads as before.
    assert_eq!(lines[2], damaged);
    assert_eq!(start_sealing(&dir), (0, 0, 0, 1));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1404: the report names every byte the catalog says a stopped
/// recording recorded. The verifier reads a recording up to its first
/// write that fails the checksum of its index, or to the end of its
/// files; what lies between there and the recorded stop was in no line
/// of the report. It is now an `unsealed` range of its own that says
/// where the readable data ends and where the catalog's stop is, in the
/// text report and in the `statement` of the JSON one, by the existing
/// fields; like every unsealed range it changes no exit status. Here:
/// a byte changed in an unsealed tail after the stop, a last segment cut
/// short, and one whose files are gone. A sealed range the verifier no
/// longer reaches is `inconsistent` with `shortened_index`, as it was,
/// and only the bytes past the last seal get the new range. A recording
/// whose files hold all of it gets none.
#[test]
fn verify_names_the_bytes_between_what_it_could_read_and_the_recorded_stop() {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle};

    /// What is done to a recording's files after its stop.
    type Damage = fn(&Path, u64);

    let geometry = Geometry::new(4096, 8192).unwrap();
    // The case; the writes its run sealed, of three; the damage; where
    // the readable data then ends; where the new range starts.
    let cases: [(&str, u8, Damage, u64, u64); 4] = [
        (
            "flipped",
            1,
            |dir, id| {
                let path = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[10] = !bytes[10];
                std::fs::write(&path, &bytes).unwrap();
            },
            8192,
            8192,
        ),
        (
            "cut",
            1,
            |dir, id| {
                let path = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
                let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                file.set_len(100).unwrap();
            },
            8192,
            8192,
        ),
        (
            "gone",
            1,
            |dir, id| {
                for extension in ["seg", "idx"] {
                    std::fs::remove_file(dir.join(format!("{id:016x}-{:016x}.{extension}", 8192)))
                        .unwrap();
                }
            },
            8192,
            8192,
        ),
        (
            "sealed",
            2,
            |dir, id| {
                let path = dir.join(format!("{id:016x}-{:016x}.seg", 0));
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[10] = !bytes[10];
                std::fs::write(&path, &bytes).unwrap();
            },
            0,
            8192,
        ),
    ];
    for (name, sealed, damage, readable, from) in cases {
        let dir = std::env::temp_dir().join(format!(
            "karyos-verify-unread-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = crashed_unsealed(&dir, geometry, 4096, 3, sealed);
        // Stopped as recovered, at 12288, by an Archive that does not seal.
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        agent.shutdown().unwrap();
        // Whole: every byte is in a range, and none is the new one.
        let (whole_status, whole, err) = run_verify_on(&dir);
        assert_ne!(whole_status, EXIT_ERROR, "{name}: {err}");
        assert!(!whole.contains("no readable data"), "{name}: {whole}");
        let last = lines_of(&whole, id).pop().unwrap();
        assert_eq!(
            last,
            format!(
                "recording {id} [{}, 12288) unsealed unverifiable",
                u64::from(sealed) * 4096
            ),
            "{name}"
        );

        damage(&dir, id);
        let statement = format!(
            "the recording's files hold no readable data past {readable}, and the catalog \
             records its stop at 12288: these bytes are in no seal and cannot be checked"
        );
        let (status, out, err) = run_verify_on(&dir);
        // An unsealed range changes no exit status: it is what the
        // evidence makes it, here as before the damage unless a sealed
        // range is now missing too, which is `inconsistent`.
        let expected = if name == "sealed" {
            EXIT_INCONSISTENT
        } else {
            whole_status
        };
        assert_eq!(status, expected, "{name}: {out}{err}");
        let lines = lines_of(&out, id);
        assert_eq!(
            lines.last().unwrap(),
            &format!("recording {id} [{from}, 12288) unsealed unverifiable: {statement}"),
            "{name}: {out}"
        );
        assert_eq!(out.matches("no readable data").count(), 1, "{name}: {out}");
        // Every byte up to the stop is in exactly one range, in order.
        let mut at = 0;
        for line in &lines {
            let range = line.split(['[', ')']).nth(1).unwrap();
            let (start, end) = range.split_once(", ").unwrap();
            assert_eq!(start.parse::<u64>().unwrap(), at, "{name}: {out}");
            at = end.parse().unwrap();
        }
        assert_eq!(at, 12288, "{name}: {out}");
        if name == "sealed" {
            // The sealed ranges the verifier no longer reaches are
            // missing, as they were before this report.
            assert_eq!(lines.len(), 3, "{out}");
            for line in &lines[..2] {
                assert!(line.contains(" inconsistent seal="), "{out}");
                assert!(line.contains("shortened_index"), "{out}");
            }
        } else {
            assert_eq!(lines.len(), 3, "{name}: {out}");
            assert_eq!(
                lines[1],
                format!("recording {id} [4096, 8192) unsealed unverifiable"),
                "{name}"
            );
        }
        // The JSON report: the same range, its reason in `statement`.
        let (json_status, json_out, err) = run(&[&dir], &["--json"]);
        assert_eq!(json_status, status, "{name}: {err}");
        let object = format!(
            "{{\"recording\":{id},\"start\":{from},\"end\":12288,\"seal\":null,\"seal_digest\":null,\
             \"outcome\":\"unsealed\",\"reasons\":[],\"first_inconsistent\":null,\
             \"unverifiable\":true,\"statement\":\"{statement}\",\"residency\":\"local\",\
             \"offload_record\":null,\"sealed_at_recovery\":false}}"
        );
        assert!(json_out.contains(&object), "{name}: {json_out}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// An archive directory as a deployment prepares it: its signer's key
/// registered at record 0, a trust file and an empty operator directory.
fn registered(name: &str) -> (Archive, TestKey) {
    let root = std::env::temp_dir().join(format!("karyos-verify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let authority = TestKey::from_seed([1; 32]);
    let signer = TestKey::from_seed(SIGNER_SEED);
    let mut entry = RegistryEntry {
        action: RegistryAction::Register,
        algorithm: Algorithm::Ed25519,
        custody: Custody::NoSeparation,
        sequence: 0,
        key_id: signer.key_id(),
        public: signer.public(),
        effective: 0,
        evidence: [0; 32],
        endorsement: [0; 64],
    };
    entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&ARCHIVE));
    let trust = TrustRoot {
        archive_id: ARCHIVE,
        authorities: vec![authority.public()],
    };
    let mut journal = open_journal(&dir);
    let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &dir, KEYS_FILE).unwrap();
    KeyRegistry::new(trust)
        .append(&entry, &mut journal, &mut keys)
        .unwrap();
    std::fs::write(
        archive.trust(),
        format!(
            "# test trust\narchive {}\nauthority {}\njournal 0\n",
            hex(&ARCHIVE),
            hex(&authority.public())
        ),
    )
    .unwrap();
    (archive, signer)
}

/// Gives `archive` a catalog that names its recording, as a deployment's
/// does: with every seal gone, the catalog alone names it. The two
/// recordings before it wrote nothing.
pub(crate) fn catalogued(archive: &Archive) {
    use karyos_archive::catalog::{Catalog, NewRecording, SourceIncarnation, StreamFormat};

    let mut catalog = Catalog::open(StdDisk, &archive.dir()).unwrap().catalog;
    for id in 1..=RECORDING {
        let started = catalog
            .start(NewRecording {
                stream_id: 0,
                session_id: 0,
                channel: b"karyos:ipc",
                start: 0,
                start_time_ns: 0,
                geometry: Geometry::new(64, 128).unwrap(),
                policy: SyncPolicy::None,
                format: StreamFormat {
                    lane: karyos_sys::frame::Lane::ZERO,
                    initial_term_id: 0,
                    mtu: core::num::NonZeroU32::new(1408).unwrap(),
                    source: SourceIncarnation {
                        driver: [0, 0],
                        registration: 0,
                        incarnation: 0,
                    },
                },
                required: false,
            })
            .unwrap();
        assert_eq!(started, id);
    }
}

/// Rewrites the integrity journal of `dir` as the records `keep` leaves
/// of it, by position.
pub(crate) fn keep_records(dir: &Path, keep: impl Fn(usize) -> bool) {
    use karyos_archive::integrity::SEAL_RECORD_LENGTH;
    use karyos_archive::integrity::journal::JOURNAL_FILE;

    let path = dir.join(JOURNAL_FILE);
    let kept: Vec<u8> = std::fs::read(&path)
        .unwrap()
        .chunks(SEAL_RECORD_LENGTH)
        .enumerate()
        .filter(|(position, _)| keep(*position))
        .flat_map(|(_, record)| record.to_vec())
        .collect();
    std::fs::write(&path, kept).unwrap();
}

/// ADR-0142 (karyos#1505): over a journal cut below its signed head, the
/// report names the lost seals' bytes `inconsistent`, with the reasons and
/// the first record lost, and the status is 1.
#[test]
fn verify_reports_bytes_whose_seals_were_cut_off_as_inconsistent() {
    let archive = archive("cut");
    catalogued(&archive);
    // The head is at record 6, the anchor at record 4.
    for (kept, tail) in [
        (
            5,
            "recording 3 [32, 52) inconsistent reasons=corruption,missing_evidence \
             first_inconsistent=5 unverifiable",
        ),
        (
            1,
            "recording 3 [0, 52) inconsistent \
             reasons=conflicting_anchors,corruption,missing_evidence \
             first_inconsistent=1 unverifiable",
        ),
    ] {
        keep_records(&archive.dir(), |position| position < kept);
        let (status, out, err) = full(&archive, false);
        assert_eq!((status, err.as_str()), (EXIT_INCONSISTENT, ""), "{out}");
        assert_eq!(lines_of(&out, RECORDING).last().unwrap(), tail, "{out}");
        assert!(!out.contains(" unsealed "), "{out}");
    }
}

/// A head read before the records proves a loss when it is past them; one
/// appended since counts only for a record read (ADR-0142; karyos#1505).
#[test]
fn a_head_appended_after_the_records_were_read_proves_no_loss() {
    let archive = archive("later-head");
    let dir = archive.dir();
    // The archive's one head is at record 6.
    let records = open_journal(&dir).records().unwrap();
    let stored: Vec<[u8; SIGNED_HEAD_LENGTH]> =
        read_entries(&mut StdDisk, &dir, HEADS_FILE).unwrap();
    let over = |earlier: &[[u8; SIGNED_HEAD_LENGTH]], held: usize| {
        heads_over(&mut StdDisk, &dir, earlier.to_vec(), &records[..held]).unwrap()
    };
    assert_eq!(over(&stored, 6), stored);
    assert!(over(&[], 6).is_empty());
    assert_eq!(over(&[], 7), stored);
}

/// ADR-0142 (karyos#1505): a record sealed, signed and anchored while
/// `verify` reads the directory is not a loss of records. The trust file is
/// a FIFO, read after the heads and before the anchors, so the Archive's
/// writes land between the two: had the records been read with the
/// first heads, the new anchor would name a record not read, and had the
/// heads not been read again, the new record would have no head.
#[test]
fn verify_takes_no_record_sealed_while_it_reads_for_a_loss() {
    let archive = archive("running");
    let (dir, trust, anchors) = (archive.dir(), archive.trust(), archive.anchors());
    let text = std::fs::read(&trust).unwrap();
    std::fs::remove_file(&trust).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&trust)
            .status()
            .unwrap()
            .success()
    );
    let args = VerifyArgs {
        dir: dir.clone(),
        trust: Some(trust.clone()),
        anchors: vec![(OPERATOR, anchors.clone())],
        json: false,
        time_requirement: None,
        time_anchors: Vec::new(),
        recording: None,
    };
    let running = std::thread::spawn(move || {
        // Opens once the verifier opens it to read.
        let mut fifo = std::fs::OpenOptions::new()
            .write(true)
            .open(&trust)
            .unwrap();
        let mut journal = open_journal(&dir);
        journal.seal_segment(RECORDING, 48, b"tail", false).unwrap();
        let sealed = *journal.records().unwrap().last().unwrap();
        let signed = head_over(&mut TestKey::from_seed(SIGNER_SEED), &sealed);
        Ledger::<_, SIGNED_HEAD_LENGTH>::open(StdDisk, &dir, HEADS_FILE)
            .unwrap()
            .append(signed.encode())
            .unwrap();
        let mut store = LedgerAnchorStore::open(StdDisk, &anchors, OPERATOR).unwrap();
        publish_due(
            &mut store,
            None,
            Some(&signed),
            std::num::NonZeroU64::new(1).unwrap(),
        )
        .unwrap()
        .unwrap();
        std::io::Write::write_all(&mut fifo, &text).unwrap();
    });
    let verification = checked(&args, Chain::Integrity)
        .unwrap()
        .verified()
        .unwrap();
    running.join().unwrap();
    assert_eq!(verification.loss, None);
    let last = verification.ranges.last().unwrap();
    assert_eq!(
        (last.start, last.end, last.outcome),
        (48, 52, Outcome::Verified)
    );
}

/// ADR-0142, decisions 2 and 7: with a proved loss of records, the notes
/// on a recorded loss and on a tail that cannot be read stay on their
/// ranges, now `inconsistent`, in the text report and in the JSON one.
/// Before the cut the same two ranges are `unsealed`.
#[test]
fn verify_keeps_the_notes_on_ranges_whose_seals_were_cut_off() {
    let (archive, mut signer) = registered("cut-notes");
    let dir = archive.dir();
    let mut catalog = karyos_archive::catalog::Catalog::open(StdDisk, &dir)
        .unwrap()
        .catalog;
    let lossy = stopped_unsealed(&mut catalog, &dir, true, true);
    let unread = stopped_unsealed(&mut catalog, &dir, false, false);
    drop(catalog);
    for extension in ["seg", "idx"] {
        std::fs::remove_file(dir.join(format!("{unread:016x}-{:016x}.{extension}", 0))).unwrap();
    }
    // A head over the seal of the first recording, record 1.
    let sealed = open_journal(&dir).records().unwrap()[1];
    let signed = head_over(&mut signer, &sealed);
    Ledger::<_, SIGNED_HEAD_LENGTH>::open(StdDisk, &dir, HEADS_FILE)
        .unwrap()
        .append(signed.encode())
        .unwrap();
    let unread_note = "the recording's files hold no readable data past 0, and the catalog \
                       records its stop at 1920: these bytes are in no seal and cannot be checked";
    let trust = archive.trust();
    let verify = |flags: &[&str]| run(&[&dir, Path::new("--trust"), &trust], flags);
    let (_, out, err) = verify(&[]);
    for line in [
        format!("recording {lossy} [960, 4800) unsealed unverifiable: {UNSEALED_AT_A_LOSS}"),
        format!("recording {unread} [0, 1920) unsealed unverifiable: {unread_note}"),
    ] {
        assert!(
            out.lines().any(|found| found == line),
            "{line}:\n{out}{err}"
        );
    }

    keep_records(&dir, |position| position == 0);
    let (status, out, err) = verify(&[]);
    assert_eq!((status, err.as_str()), (EXIT_INCONSISTENT, ""), "{out}");
    let (json_status, json_out, _) = verify(&["--json"]);
    assert_eq!(json_status, EXIT_INCONSISTENT, "{json_out}");
    for (recording, end, note) in [
        (lossy, 4800, UNSEALED_AT_A_LOSS),
        (unread, 1920, unread_note),
    ] {
        assert_eq!(
            lines_of(&out, recording),
            [format!(
                "recording {recording} [0, {end}) inconsistent \
                 reasons=corruption,missing_evidence first_inconsistent=1 unverifiable: {note}"
            )]
        );
        let object = format!(
            "{{\"recording\":{recording},\"start\":0,\"end\":{end},\"seal\":null,\"seal_digest\":null,\
             \"outcome\":\"inconsistent\",\"reasons\":[\"corruption\",\"missing_evidence\"],\
             \"first_inconsistent\":1,\"unverifiable\":true,\"statement\":\"{note}\","
        );
        assert!(json_out.contains(&object), "{object}:\n{json_out}");
    }
}

/// Seals made at recovery are verified like any other under the trust of
/// the deployment: a signed head over them and an anchor make the first
/// `verified` and leave the last `beyond_anchor`, each with its mark,
/// and the status is 0. The mark is the only thing that tells them from
/// a run's seals, which is why the report carries it (ADR-0132;
/// karyos#1391).
#[test]
fn verify_reports_recovery_seals_verified_and_beyond_anchor_under_trust() {
    let (archive, mut signer) = registered("recovery-trust");
    let dir = archive.dir();
    // Two crashes: one with a seal of its run, one with none.
    let geometry = Geometry::new(4096, 8192).unwrap();
    let first = crashed_unsealed(&dir, geometry, 4096, 3, 1);
    let second = crashed_unsealed(&dir, geometry, 4096, 2, 0);
    assert_eq!(start_sealing(&dir), (2, 3, 8192 + 8192, 0));

    let mut journal = open_journal(&dir);
    let records = journal.records().unwrap();
    drop(journal);
    // Every segment seal but the first, which is the run's: the two of
    // the first recording's tail, one in each segment, and the second
    // recording's.
    let recovery: Vec<u64> = records
        .iter()
        .filter(|record| {
            matches!(
                record.kind,
                karyos_archive::integrity::SealKind::OpenSegment
                    | karyos_archive::integrity::SealKind::ClosedSegment
            )
        })
        .skip(1)
        .map(|record| record.counter)
        .collect();
    assert_eq!(recovery.len(), 3, "{records:?}");
    let mut head = |counter: u64| {
        let record = records
            .iter()
            .find(|record| record.counter == counter)
            .unwrap();
        let head = ChainHead {
            archive_id: ARCHIVE,
            journal_id: 0,
            counter: record.counter,
            digest: record.digest(),
        };
        SignedHead {
            head,
            key_id: signer.key_id(),
            custody: Custody::NoSeparation,
            signature: signer.sign(&head).unwrap(),
        }
    };
    let mut heads = Ledger::<_, SIGNED_HEAD_LENGTH>::open(StdDisk, &dir, HEADS_FILE).unwrap();
    heads.append(head(recovery[2]).encode()).unwrap();
    let mut anchors = LedgerAnchorStore::open(StdDisk, &archive.anchors(), OPERATOR).unwrap();
    publish_due(
        &mut anchors,
        None,
        Some(&head(recovery[1])),
        std::num::NonZeroU64::new(1).unwrap(),
    )
    .unwrap()
    .unwrap();

    let (status, out, err) = full(&archive, false);
    assert_eq!((status, err.as_str()), (0, ""), "{out}");
    let of_first = lines_of(&out, first);
    assert_eq!(of_first.len(), 3, "{out}");
    // The run's seal: verified, unmarked.
    assert!(
        of_first[0].starts_with(&format!(
            "recording {first} [0, 4096) verified {}: tamper",
            seal(&dir, 1)
        )),
        "{out}"
    );
    for (line, (range, counter)) in of_first[1..].iter().zip([
        ("[4096, 8192)", recovery[0]),
        ("[8192, 12288)", recovery[1]),
    ]) {
        assert_eq!(
            *line,
            format!(
                "recording {first} {range} verified {} sealed_at_recovery: {}",
                seal(&dir, counter),
                karyos_archive::integrity::verify::VERIFIED_STATEMENT
            )
        );
    }
    assert_eq!(
        lines_of(&out, second),
        [format!(
            "recording {second} [0, 8192) beyond_anchor {} sealed_at_recovery \
             reasons=no_anchor unverifiable",
            seal(&dir, recovery[2])
        )]
    );
    drop(archive);
}

#[test]
fn a_store_that_cannot_be_opened_is_an_error_not_a_shortened_index() {
    use std::os::unix::fs::PermissionsExt as _;
    let archive = archive("unreadable");
    let segment = std::fs::read_dir(archive.dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|extension| extension == "seg"))
        .unwrap();
    std::fs::set_permissions(&segment, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&segment).is_ok() {
        // Running as a user permissions do not bind (root in a container):
        // the store cannot be made unreadable this way.
        std::fs::set_permissions(&segment, std::fs::Permissions::from_mode(0o644)).unwrap();
        return;
    }
    let (status, out, err) = full(&archive, false);
    std::fs::set_permissions(&segment, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(status, EXIT_ERROR, "{out}");
    assert!(err.contains("recording 3"), "{err}");
    assert!(!out.contains("shortened_index"), "{out}");
}

/// karyos#1384: a recording whose store does not open (the index of its
/// segment gone) is named on standard error with its error, alone, and
/// none of its ranges is reported, in text or JSON; every other recording
/// is reported as it was. The status is 2: the command could not verify
/// that recording.
#[test]
fn a_store_that_does_not_open_is_named_and_the_others_are_verified() {
    let archive = archive("one-unopened");
    let dir = archive.dir();
    let other = RECORDING + 2;
    let mut store = SegmentStore::create(
        StdDisk,
        &dir,
        other,
        Geometry::new(64, 128).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    let mut journal = open_journal(&dir);
    for index in 0..2 {
        store.append(index * 8, &range(index)).unwrap();
        journal
            .seal_segment(other, index * 8, &range(index), false)
            .unwrap();
    }
    store.sync().unwrap();
    drop(store);
    drop(journal);
    let reported = |out: &str, recording: u64| -> Vec<String> {
        out.lines()
            .filter(|line| line.starts_with(&format!("recording {recording} [")))
            .map(str::to_owned)
            .collect()
    };
    let (status, whole, err) = full(&archive, false);
    assert_eq!(err, "", "{status} {whole}");
    let others = reported(&whole, other);
    assert_eq!(others.len(), 2, "{whole}");
    assert!(!reported(&whole, RECORDING).is_empty(), "{whole}");

    std::fs::remove_file(dir.join(format!("{RECORDING:016x}-{:016x}.idx", 0))).unwrap();
    let (status, out, err) = full(&archive, false);
    assert_eq!(status, EXIT_ERROR, "{out}{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(err.contains(&format!("recording {RECORDING}: ")), "{err}");
    assert!(reported(&out, RECORDING).is_empty(), "{out}");
    assert_eq!(reported(&out, other), others, "{out}");
    let (status, json, err) = full(&archive, true);
    assert_eq!(status, EXIT_ERROR, "{json}{err}");
    assert!(
        !json.contains(&format!("{{\"recording\":{RECORDING},")),
        "{json}"
    );
    assert!(
        json.contains(&format!("{{\"recording\":{other},")),
        "{json}"
    );
    // With the time report asked for, whose trace scan reads every sealed
    // recording: the same, and the time report after it (review).
    let mut argv: Vec<OsString> = vec![
        dir.clone().into(),
        "--trust".into(),
        archive.trust().into(),
        "--anchors".into(),
        format!("{}={}", hex(&OPERATOR), archive.anchors().display()).into(),
        "--time-anchors".into(),
        format!("{}={}", hex(&OPERATOR), archive.anchors().display()).into(),
        "--time-requirement".into(),
        "1000:1".into(),
    ];
    for json in [false, true] {
        if json {
            argv.push("--json".into());
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = run_verify(argv.clone(), &mut out, &mut err);
        let (out, err) = (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        );
        assert_eq!(status, EXIT_ERROR, "{json} {out}{err}");
        assert_eq!(err.lines().count(), 1, "{json} {err}");
        assert!(err.contains(&format!("recording {RECORDING}: ")), "{err}");
        if json {
            assert!(
                !out.contains(&format!("{{\"recording\":{RECORDING},")),
                "{out}"
            );
            assert!(out.contains(&format!("{{\"recording\":{other},")), "{out}");
            assert!(!out.contains("\"time\":\"not_evaluated\""), "{out}");
        } else {
            assert!(reported(&out, RECORDING).is_empty(), "{out}");
            assert_eq!(reported(&out, other), others, "{out}");
            assert!(out.contains("time verdict: "), "{out}");
        }
    }
}

#[test]
fn verify_reports_the_custody_of_the_signed_coverage() {
    let archive = archive("custody");
    let (status, out, _) = full(&archive, false);
    assert_eq!(status, 0, "{out}");
    assert!(
        out.contains("signed through 6 (no custody separation)"),
        "{out}"
    );
    let (_, json_out, _) = full(&archive, true);
    assert!(
        json_out.contains("\"custody\":\"no custody separation\""),
        "{json_out}"
    );
}

#[test]
fn verify_fails_on_a_malformed_anchor_entry_even_with_no_sealed_range() {
    let root = std::env::temp_dir().join(format!("karyos-verify-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("archive");
    let store = root.join("anchors");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(
        store.join(karyos_archive::integrity::anchor::ANCHOR_FILE),
        vec![0xFF; karyos_archive::integrity::anchor::ANCHOR_LENGTH],
    )
    .unwrap();
    let anchors = format!("{}={}", hex(&OPERATOR), store.display());
    let (status, out, _) = run(&[&dir], &["--anchors", &anchors]);
    assert_eq!(status, EXIT_INCONSISTENT, "{out}");
    assert!(out.contains("evidence inconsistent"), "{out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_store_whose_geometry_cannot_be_recovered_is_an_error_not_an_absent_store() {
    let archive = archive("geometry");
    let index = std::fs::read_dir(archive.dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|extension| extension == "idx"))
        .unwrap();
    std::fs::write(&index, b"").unwrap();
    let (status, out, err) = full(&archive, false);
    assert_eq!(status, EXIT_ERROR, "{out}");
    assert!(err.contains("geometry cannot be recovered"), "{err}");
}

#[test]
fn an_anchor_store_named_but_missing_is_an_error() {
    let archive = archive("missing-store");
    let absent = archive.dir().join("no-such-store");
    let anchors = format!("{}={}", hex(&OPERATOR), absent.display());
    let (status, out, err) = run(&[&archive.dir()], &["--anchors", &anchors]);
    assert_eq!(status, EXIT_ERROR, "{out}");
    assert!(err.contains("no-such-store"), "{err}");
}

fn usage(args: &[&str]) -> UsageError {
    parse_verify(args.iter().map(OsString::from)).unwrap_err()
}

#[test]
fn each_usage_error_is_typed_and_keeps_its_message() {
    let location = hex(&OPERATOR);
    let cases: [(&[&str], UsageError, &str); 9] = [
        (
            &["--trust"],
            UsageError::TrustNeedsFile,
            "--trust needs a file",
        ),
        (
            &["--trust", "a", "--trust", "b"],
            UsageError::TrustTwice,
            "--trust given twice",
        ),
        (
            &["--anchors"],
            UsageError::AnchorsNeedsValue,
            "--anchors needs HEX=DIR",
        ),
        (
            &["--anchors", "nodir"],
            UsageError::AnchorsNoSeparator,
            "--anchors needs HEX=DIR: the store's location, then its directory",
        ),
        (
            &["--anchors", "00=d"],
            UsageError::AnchorsLocation(HexError::Length("00".into())),
            "\"00\" is not 64 hex digits",
        ),
        (
            &["--frob"],
            UsageError::UnknownOption("--frob".into()),
            "unknown option --frob",
        ),
        (
            &["a", "b"],
            UsageError::OneDirectoryOnly,
            "one directory only",
        ),
        (&[], UsageError::NoDirectory, "verify needs a directory"),
        (
            &["--trust", "t", &format!("--anchors={location}")],
            UsageError::UnknownOption(format!("--anchors={location}")),
            "unknown option --anchors=",
        ),
    ];
    for (args, expected, message) in cases {
        let error = usage(args);
        assert_eq!(error, expected, "{args:?}");
        assert!(error.to_string().starts_with(message), "{error}");
    }
    let zz = "z".repeat(64);
    assert_eq!(
        usage(&["--anchors", &format!("{zz}=d")]),
        UsageError::AnchorsLocation(HexError::NotHex(zz.clone()))
    );
    {
        use std::os::unix::ffi::OsStringExt as _;
        let error = parse_verify([OsString::from("--anchors"), OsString::from_vec(vec![0xff])])
            .unwrap_err();
        assert_eq!(error, UsageError::AnchorsNotText);
    }
}

#[test]
fn each_trust_file_error_is_typed_with_its_line() {
    let key = hex(&ARCHIVE);
    let line = |line, error| TrustError::Line { line, error };
    let cases = [
        ("archive\n", line(1, LineError::NoValue("archive".into()))),
        (
            "# c\narchive 00\n",
            line(2, LineError::Hex(HexError::Length("00".into()))),
        ),
        (
            &*format!("archive {key}\njournal x\n"),
            line(2, LineError::JournalId("x".into())),
        ),
        (
            "colour blue\n",
            line(1, LineError::UnknownKey("colour".into())),
        ),
        (&*format!("authority {key}\n"), TrustError::NoArchive),
        (&*format!("archive {key}\n"), TrustError::NoAuthority),
    ];
    for (text, expected) in cases {
        assert_eq!(parse_trust(text).unwrap_err(), expected, "{text:?}");
    }
    assert_eq!(
        line(2, LineError::JournalId("x".into())).to_string(),
        "line 2: \"x\" is not a journal id"
    );
}

#[test]
fn run_checks_errors_keep_their_path_and_source() {
    let archive = archive("typed-errors");
    let args = |trust: Option<PathBuf>, anchors: Vec<([u8; 32], PathBuf)>| VerifyArgs {
        recording: None,
        dir: archive.dir(),
        trust,
        anchors,
        json: false,
        time_requirement: None,
        time_anchors: Vec::new(),
    };
    let missing = archive.root.join("no-such-trust");
    match run_checks(&args(Some(missing.clone()), Vec::new())) {
        Err(VerifyError::TrustRead { path, source }) => {
            assert_eq!(path, missing);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("{other:?}"),
    }
    let bad = archive.root.join("bad-trust");
    std::fs::write(&bad, "colour blue\n").unwrap();
    match run_checks(&args(Some(bad.clone()), Vec::new())) {
        Err(VerifyError::Trust { path, source }) => {
            assert_eq!(path, bad);
            assert_eq!(
                source,
                TrustError::Line {
                    line: 1,
                    error: LineError::UnknownKey("colour".into())
                }
            );
        }
        other => panic!("{other:?}"),
    }
    let store = archive.root.join("no-such-store");
    match run_checks(&args(None, vec![(OPERATOR, store.clone())])) {
        Err(VerifyError::Io { path, source }) => {
            assert_eq!(path, store.join(ANCHOR_FILE));
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("{other:?}"),
    }
}

/// A groups directory the running Archive sealed (karyos#1088): one
/// group whose journal holds timer events, made durable and sealed by the
/// agent, then signed and anchored at its last seal by the operator.
/// Returns the directory and the group journal's segment file.
fn sealed_groups(name: &str) -> (Archive, PathBuf) {
    use karyos_archive::agent::{AgentConfig, ArchiveHandle, NewGroup, StartGroup};
    use karyos_archive::group::capture::CaptureConfig;
    use karyos_archive::group::journal::JournalConfig;
    use karyos_archive::group::record::{
        Capture, EndOutcome, EventEnd, GroupRecord, MAX_RECORD, TimerEvent,
    };

    const GROUP: u64 = 5;
    let root = std::env::temp_dir().join(format!("karyos-verify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let groups = archive.dir();
    std::fs::create_dir_all(&groups).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let host = archive.root.join("host");
    std::fs::create_dir_all(&host).unwrap();
    let config =
        AgentConfig::default().with_seal_interval(Some(std::time::Duration::from_millis(1)));
    let agent = ArchiveHandle::spawn(StdDisk, &host, config).unwrap();
    let start = StartGroup::new(
        GROUP,
        groups.clone(),
        JournalConfig::new(
            karyos_archive::group::journal::MIN_SEGMENT_LENGTH,
            SyncPolicy::Every { interval_ns: 0 },
        ),
        CaptureConfig::new(1 << 16, 4096, 64),
    )
    .with_new(NewGroup::new(1, 4096, Capture::Strict, b"m".to_vec()));
    let mut sender = agent.start_group(start).unwrap();
    let mut out = vec![0u8; MAX_RECORD];
    for seq in 1..=3u64 {
        let mut bytes = Vec::new();
        for record in [
            GroupRecord::Timer(TimerEvent {
                group_seq: seq,
                logical_time: seq,
                timer_id: 1,
            }),
            GroupRecord::End(EventEnd {
                group_seq: seq,
                observations: 0,
                outcome: EndOutcome::Complete,
            }),
        ] {
            let length = record.encode(&mut out).unwrap();
            bytes.extend_from_slice(&out[..length]);
        }
        sender.admit().unwrap();
        sender.send(&bytes, seq).unwrap();
    }
    assert_eq!(
        sender
            .waiter()
            .wait_durable(3, std::time::Duration::from_secs(5)),
        Ok(3)
    );
    // A duty after the durability seals it.
    std::thread::sleep(std::time::Duration::from_millis(100));
    agent.shutdown().unwrap();

    // The operator's key, signed head and anchor, as for an archive.
    let mut journal = open_journal(&groups);
    let authority = TestKey::from_seed([1; 32]);
    let mut signer = TestKey::from_seed([9; 32]);
    let mut entry = RegistryEntry {
        action: RegistryAction::Register,
        algorithm: Algorithm::Ed25519,
        custody: Custody::NoSeparation,
        sequence: 0,
        key_id: signer.key_id(),
        public: signer.public(),
        // Effective from the next record: the journal holds the group's
        // seals already.
        effective: u64::try_from(journal.records().unwrap().len()).unwrap(),
        evidence: [0; 32],
        endorsement: [0; 64],
    };
    entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&ARCHIVE));
    let trust = TrustRoot {
        archive_id: ARCHIVE,
        authorities: vec![authority.public()],
    };
    let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, &groups, KEYS_FILE).unwrap();
    KeyRegistry::new(trust)
        .append(&entry, &mut journal, &mut keys)
        .unwrap();
    let records = journal.records().unwrap();
    assert!(
        records
            .iter()
            .any(|record| record.subject == GROUP && record.kind.is_range()),
        "the agent sealed the group journal"
    );
    let last = records.last().unwrap();
    let head = ChainHead {
        archive_id: ARCHIVE,
        journal_id: 0,
        counter: last.counter,
        digest: last.digest(),
    };
    let signed = SignedHead {
        head,
        key_id: signer.key_id(),
        custody: Custody::NoSeparation,
        signature: signer.sign(&head).unwrap(),
    };
    let mut heads = Ledger::<_, SIGNED_HEAD_LENGTH>::open(StdDisk, &groups, HEADS_FILE).unwrap();
    heads.append(signed.encode()).unwrap();
    let mut anchors = LedgerAnchorStore::open(StdDisk, &archive.anchors(), OPERATOR).unwrap();
    publish_due(
        &mut anchors,
        None,
        Some(&signed),
        std::num::NonZeroU64::new(1).unwrap(),
    )
    .unwrap()
    .unwrap();
    std::fs::write(
        archive.trust(),
        format!(
            "archive {}\nauthority {}\njournal 0\n",
            hex(&ARCHIVE),
            hex(&authority.public())
        ),
    )
    .unwrap();
    let segment = std::fs::read_dir(&groups)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|extension| extension == "seg"))
        .unwrap();
    (archive, segment)
}

/// karyos#1088: `karyos-catalog verify` of a groups directory the Archive
/// sealed reports the group journal's ranges verified, and a tampered
/// byte in it inconsistent.
#[test]
fn verify_reports_a_sealed_group_journal_and_its_tampering() {
    let (archive, segment) = sealed_groups("groups");
    let (status, out, err) = full(&archive, false);
    assert_eq!((status, err.as_str()), (0, ""), "{out}");
    let ranges: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with("recording 5 "))
        .collect();
    assert!(!ranges.is_empty(), "{out}");
    assert!(
        ranges.iter().all(|line| line.contains(" verified ")),
        "{out}"
    );

    let mut bytes = std::fs::read(&segment).unwrap();
    // A byte inside the first sealed range (the data file holds the
    // journal's bytes from position 0): a digest mismatch.
    bytes[20] ^= 0xff;
    std::fs::write(&segment, &bytes).unwrap();
    let (status, out, _) = full(&archive, false);
    assert_eq!(status, EXIT_INCONSISTENT, "{out}");
    assert!(out.contains(" inconsistent "), "{out}");
}

/// An archive directory whose only content is two time evidence entries,
/// sealed in `time-evidence/`, the head there signed and anchored by the
/// operator (karyos#1065) as journal `journal_id`, the trust file's
/// `time-journal 1`. The first entry meets a 1000 ns requirement, the
/// second has no evidence.
fn time_archive(name: &str, journal_id: u64) -> Archive {
    use karyos_archive::integrity::time::{Source, SyncState};
    use karyos_archive::integrity::time_evidence::{Entry, EntryStore, NO_BOUND, entries_dir};

    let root = std::env::temp_dir().join(format!("karyos-verify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    let entries = entries_dir(&dir);
    std::fs::create_dir_all(&entries).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let met = Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [1, 0, 2, 3, 4],
        recording: 7,
        start: 0,
        end: 4096,
        min_time: 1000,
        max_time: 2000,
        granularity: 1,
        bound_min_ns: 150,
        bound_max_ns: 160,
        calibration: [0xAA; 32],
        utc_reference: [0xBB; 32],
        tick_fs: 1_000_000,
    };
    let missing = Entry {
        start: 4096,
        end: 8192,
        bound_min_ns: NO_BOUND,
        bound_max_ns: NO_BOUND,
        utc_reference: [0; 32],
        ..met
    };
    // The Archive seals recording 7's [0, 8192), which the entries cite
    // (karyos#1137: an entry naming unsealed positions is invalid).
    let mut recording = SegmentStore::create(
        StdDisk,
        &dir,
        7,
        Geometry::new(4096, 8192).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    let bytes = vec![7u8; 8192];
    recording.append(0, &bytes).unwrap();
    recording.sync().unwrap();
    drop(recording);
    let mut sealed = open_journal(&dir);
    sealed.seal_segment(7, 0, &bytes[..4096], false).unwrap();
    sealed.seal_segment(7, 4096, &bytes[4096..], false).unwrap();
    drop(sealed);
    let mut store = EntryStore::open(StdDisk, &dir).unwrap();
    store.append(&met).unwrap();
    store.append(&missing).unwrap();
    drop(store);
    sign_time_evidence(&archive, &entries, journal_id);
    archive
}

/// Signs and anchors the head of the time evidence journal in `entries` as
/// journal `journal_id`, the operator's, and writes the trust file naming
/// it `time-journal 1`.
fn sign_time_evidence(archive: &Archive, entries: &Path, journal_id: u64) {
    let mut journal = open_journal(entries);
    let authority = TestKey::from_seed([1; 32]);
    let mut signer = TestKey::from_seed([9; 32]);
    let mut entry = RegistryEntry {
        action: RegistryAction::Register,
        algorithm: Algorithm::Ed25519,
        custody: Custody::NoSeparation,
        sequence: 0,
        key_id: signer.key_id(),
        public: signer.public(),
        effective: u64::try_from(journal.records().unwrap().len()).unwrap(),
        evidence: [0; 32],
        endorsement: [0; 64],
    };
    entry.endorsement = authority.sign_bytes(&entry.endorsement_bytes(&ARCHIVE));
    let trust = TrustRoot {
        archive_id: ARCHIVE,
        authorities: vec![authority.public()],
    };
    let mut keys = Ledger::<_, REGISTRY_ENTRY_LENGTH>::open(StdDisk, entries, KEYS_FILE).unwrap();
    KeyRegistry::new(trust)
        .append(&entry, &mut journal, &mut keys)
        .unwrap();
    let records = journal.records().unwrap();
    let last = records.last().unwrap();
    let head = ChainHead {
        archive_id: ARCHIVE,
        journal_id,
        counter: last.counter,
        digest: last.digest(),
    };
    let signed = SignedHead {
        head,
        key_id: signer.key_id(),
        custody: Custody::NoSeparation,
        signature: signer.sign(&head).unwrap(),
    };
    let mut heads = Ledger::<_, SIGNED_HEAD_LENGTH>::open(StdDisk, entries, HEADS_FILE).unwrap();
    heads.append(signed.encode()).unwrap();
    let mut anchors = LedgerAnchorStore::open(StdDisk, &archive.anchors(), OPERATOR).unwrap();
    publish_due(
        &mut anchors,
        None,
        Some(&signed),
        std::num::NonZeroU64::new(1).unwrap(),
    )
    .unwrap()
    .unwrap();
    std::fs::write(
        archive.trust(),
        format!(
            "archive {}\nauthority {}\njournal 0\ntime-journal 1\n",
            hex(&ARCHIVE),
            hex(&authority.public())
        ),
    )
    .unwrap();
}

/// A whole data frame of trace stream `message`, aligned.
fn trace_frame(message: &karyos_trace::stream::StreamMessage) -> Vec<u8> {
    use karyos_sys::frame::{FRAME_ALIGNMENT, Flags, FrameType, HEADER_LENGTH, Lane, Word0};
    let mut payload = [0u8; karyos_trace::stream::MAX_MESSAGE_BYTES];
    let length = message.encode(&mut payload).unwrap();
    let frame = HEADER_LENGTH as usize + length;
    let word0 = Word0::new(
        i32::try_from(frame).unwrap(),
        Flags::new(true, true, false, false, Lane::ZERO),
        FrameType::Data,
    );
    let mut bytes = vec![0u8; HEADER_LENGTH as usize];
    bytes[..8].copy_from_slice(&word0.pack().to_le_bytes());
    bytes.extend_from_slice(&payload[..length]);
    bytes.resize(frame.next_multiple_of(FRAME_ALIGNMENT as usize), 0);
    bytes
}

/// ADR-0117 point 5 and 10: a trace recording (recording 7, its first
/// message the self message) holding a loss message reports the loss
/// beside its verdict, which is never `met`; `--recording` reports one
/// recording alone and needs a requirement.
#[test]
fn verify_reports_a_trace_recordings_losses_and_one_recording_alone() {
    use karyos_archive::integrity::time::{Source, SyncState};
    use karyos_archive::integrity::time_evidence::{Entry, EntryStore, NO_BOUND, entries_dir};
    use karyos_trace::stream::{DriverSelf, StreamLoss, StreamMessage};

    let root = std::env::temp_dir().join(format!("karyos-verify-trace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(entries_dir(&dir)).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let mut bytes = trace_frame(&StreamMessage::DriverSelf(DriverSelf {
        namespace: 1,
        namespace_inode: 9,
        clock: [0, 0, 0, 5, 77],
        granularity: 1000,
    }));
    bytes.extend(trace_frame(&StreamMessage::Loss(StreamLoss {
        journal: 7,
        first: 3,
        last: 4,
    })));
    let length = bytes.len() as u64;
    let mut recording = SegmentStore::create(
        StdDisk,
        &dir,
        7,
        Geometry::new(4096, 8192).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    recording.append(0, &bytes).unwrap();
    recording.sync().unwrap();
    drop(recording);
    let mut sealed = open_journal(&dir);
    sealed.seal_segment(7, 0, &bytes, false).unwrap();
    drop(sealed);
    // One entry of the met kind covers the whole range: only the loss
    // keeps the verdict from `met`.
    let met = Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [0, 0, 0, 5, 77],
        recording: 7,
        start: 0,
        end: length,
        min_time: 1000,
        max_time: 2000,
        granularity: 1,
        bound_min_ns: 150,
        bound_max_ns: 160,
        calibration: [0xAA; 32],
        utc_reference: [0xBB; 32],
        tick_fs: 1_000_000,
    };
    assert_ne!(met.bound_max_ns, NO_BOUND);
    let mut store = EntryStore::open(StdDisk, &dir).unwrap();
    store.append(&met).unwrap();
    drop(store);
    sign_time_evidence(&archive, &entries_dir(&dir), 1);
    let (_, out, err) = time_run(&archive, &["--time-requirement", "1000:1"]);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains(&format!("time recording 7 [0, {length}) clock 5:77 met")),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "time recording 7 [0, {length}) loss journal 7 sequences [3, 4] no_evidence"
        )),
        "{out}"
    );
    assert!(
        out.ends_with("time verdict: no_evidence (capture incomplete: 1 losses)\n"),
        "{out}"
    );
    let (_, out, _) = time_run(&archive, &["--time-requirement", "1000:1", "--json"]);
    assert!(
        out.contains(&format!(
            "\"losses\":[{{\"recording\":7,\"start\":0,\"end\":{length},\"journal\":7,\"first\":3,\"last\":4}}]"
        )),
        "{out}"
    );
    // Another recording alone: nothing of 7's, so no evidence and no loss.
    let (_, out, _) = time_run(
        &archive,
        &["--time-requirement", "1000:1", "--recording", "8"],
    );
    assert!(!out.contains("time recording 7"), "{out}");
    assert!(out.ends_with("time verdict: no_evidence\n"), "{out}");
    let (_, out, _) = time_run(
        &archive,
        &["--time-requirement", "1000:1", "--recording", "7"],
    );
    assert!(out.contains("loss journal 7"), "{out}");
    assert_eq!(
        usage(&["d", "--recording", "7"]),
        UsageError::RecordingNeedsRequirement
    );
    for bad in ["0", "x"] {
        assert_eq!(
            usage(&["d", "--recording", bad, "--time-requirement", "1:1"]),
            UsageError::Recording
        );
    }
}

/// karyos#1128: the requirement a trace recording carries (karyosd
/// --archive-time-requirement) judges its entries when verify is given no
/// --time-requirement: recording 7 carries 1000:1 (met), recording 8
/// 100:1 (not_met). A --time-requirement is the verifier's own and
/// overrides what the recordings carry, reported as such.
#[test]
fn verify_judges_entries_against_the_requirement_their_recording_carries() {
    use karyos_archive::integrity::time::{Source, SyncState};
    use karyos_archive::integrity::time_evidence::{Entry, EntryStore, entries_dir};
    use karyos_trace::stream::{DriverSelf, StreamMessage, TimeRequirement};

    let root = std::env::temp_dir().join(format!("karyos-verify-carried-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(entries_dir(&dir)).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let mut journal = open_journal(&dir);
    let mut store_entries = Vec::new();
    for (recording, divergence) in [(7u64, 1000u64), (8, 100)] {
        let mut bytes = trace_frame(&StreamMessage::DriverSelf(DriverSelf {
            namespace: 1,
            namespace_inode: 9,
            clock: [0, 0, 0, 5, 77],
            granularity: 1000,
        }));
        bytes.extend(trace_frame(&StreamMessage::Requirement(TimeRequirement {
            domain: 5,
            max_divergence_ns: divergence,
            max_granularity_ns: 1,
        })));
        let length = bytes.len() as u64;
        let mut store = SegmentStore::create(
            StdDisk,
            &dir,
            recording,
            Geometry::new(4096, 8192).unwrap(),
            SyncPolicy::None,
            0,
        )
        .unwrap();
        store.append(0, &bytes).unwrap();
        store.sync().unwrap();
        drop(store);
        journal.seal_segment(recording, 0, &bytes, false).unwrap();
        store_entries.push(Entry {
            source: Source::Gnss,
            sync_state: SyncState::Synchronised,
            clock: [0, 0, 0, 5, 77],
            recording,
            start: 0,
            end: length,
            min_time: 1000,
            max_time: 2000,
            granularity: 1,
            bound_min_ns: 150,
            bound_max_ns: 160,
            calibration: [0xAA; 32],
            utc_reference: [0xBB; 32],
            tick_fs: 1_000_000,
        });
    }
    drop(journal);
    let mut store = EntryStore::open(StdDisk, &dir).unwrap();
    for entry in &store_entries {
        store.append(entry).unwrap();
    }
    drop(store);
    sign_time_evidence(&archive, &entries_dir(&dir), 1);
    let (_, out, err) = time_run(&archive, &[]);
    assert_eq!(err, "", "{out}");
    assert!(out.contains("time recording 7 [0, "), "{out}");
    assert!(out.contains("clock 5:77 met\n"), "{out}");
    assert!(out.contains("clock 5:77 not_met\n"), "{out}");
    assert!(
        out.contains(
            "time requirement of recording 7 clock domain 5: declared 1000:1, applied 1000:1 (recorded)"
        ),
        "{out}"
    );
    assert!(out.ends_with("time verdict: not_met\n"), "{out}");
    // Recording 7 alone: its own requirement, met.
    let (_, out, _) = time_run(&archive, &["--recording", "7"]);
    assert!(out.ends_with("time verdict: met\n"), "{out}");
    // A flag that agrees with recording 7, alone.
    // The flag is the verifier's own requirement: it overrides both, and
    // says so.
    let (status, out, _) = time_run(&archive, &["--time-requirement", "1000:1"]);
    assert_eq!(status, 1, "{out}");
    // Both shown, always; looser than declared is flagged: 1000 ns
    // against recording 8's 100, but not against recording 7's 1000.
    assert!(
        out.contains("time requirement of recording 8 clock domain 5: declared 100:1, applied 1000:1 (--time-requirement, looser than declared)"),
        "{out}"
    );
    assert!(
        out.contains("time requirement of recording 7 clock domain 5: declared 1000:1, applied 1000:1 (--time-requirement)"),
        "{out}"
    );
    assert!(!out.contains("not_met"), "{out}");
    // Coarser granularity alone is looser too; stricter on both is not.
    let (_, out, _) = time_run(&archive, &["--time-requirement", "100:2"]);
    assert!(
        out.contains("declared 100:1, applied 100:2 (--time-requirement, looser than declared)"),
        "{out}"
    );
    let (_, out, _) = time_run(&archive, &["--time-requirement", "10:1"]);
    assert!(!out.contains("looser"), "{out}");
    assert!(
        out.contains("declared 1000:1, applied 10:1 (--time-requirement)"),
        "{out}"
    );
}

fn time_run(archive: &Archive, extra: &[&str]) -> (u8, String, String) {
    let mut argv: Vec<OsString> = vec![
        archive.dir().into(),
        "--trust".into(),
        archive.trust().into(),
        // The entries' own journal is anchored in its own store.
        "--time-anchors".into(),
        format!("{}={}", hex(&OPERATOR), archive.anchors().display()).into(),
    ];
    argv.extend(extra.iter().map(OsString::from));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = run_verify(argv, &mut out, &mut err);
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// karyos#1065: the time verdict of verified entries, per entry and
/// combined, apart from integrity; none without a requirement.
#[test]
fn verify_reports_the_time_verdict_of_verified_entries() {
    let archive = time_archive("time", 1);
    // The Archive's own chain seals recording 7 unsigned in this fixture,
    // so integrity is unverifiable (1); the time verdict stays apart.
    let (status, out, err) = time_run(&archive, &[]);
    assert_eq!((status, err.as_str()), (1, ""), "{out}");
    assert!(
        out.contains("time evidence: not evaluated by the integrity verifier"),
        "{out}"
    );
    let (status, out, err) = time_run(&archive, &["--time-requirement", "1000:1"]);
    assert_eq!((status, err.as_str()), (1, ""), "{out}");
    assert!(
        out.contains("time recording 7 [0, 4096) clock 3:4 met"),
        "{out}"
    );
    assert!(
        out.contains("time recording 7 [4096, 8192) clock 3:4 no_evidence"),
        "{out}"
    );
    assert!(out.ends_with("time verdict: no_evidence\n"), "{out}");
    let (_, out, _) = time_run(&archive, &["--time-requirement", "155:1"]);
    assert!(out.contains("[0, 4096) clock 3:4 not_met"), "{out}");
    assert!(out.ends_with("time verdict: not_met\n"), "{out}");
    let (_, out, _) = time_run(&archive, &["--time-requirement", "1000:1", "--json"]);
    assert!(
        out.contains("\"time\":{\"verdict\":\"no_evidence\",\"entries\":[{\"recording\":7,\"start\":0,\"end\":4096,\"domain\":3,\"epoch\":4,\"verdict\":\"met\"}"),
        "{out}"
    );
    // Both sealed ranges are covered: no gap.
    assert!(out.contains("\"gaps\":[]"), "{out}");
    // The entries' journal has its own anchor store: a requirement
    // without it is a usage error, never an unverified `no_evidence`.
    assert_eq!(
        usage(&["d", "--time-requirement", "1000:1"]),
        UsageError::TimeAnchorsRequired
    );
    assert_eq!(
        usage(&["d", "--time-requirement", "x"]),
        UsageError::TimeRequirement
    );
}

/// karyos#1138 review P2: the entries' journal is verified as the trust
/// file's `time-journal`, never as the integrity journal: a head and
/// anchor naming the integrity journal's identity is `WrongJournal`, so
/// its entries have no evidence.
#[test]
fn time_evidence_anchored_as_another_journal_has_no_evidence() {
    let archive = time_archive("time-wrong-journal", 0);
    let (_, out, _) = time_run(&archive, &["--time-requirement", "1000:1"]);
    assert!(
        out.contains("time recording 7 [0, 4096) clock 3:4 no_evidence"),
        "{out}"
    );
    assert!(out.ends_with("time verdict: no_evidence\n"), "{out}");
}

/// karyos#1128: the time evidence journal's identity is the trust
/// file's `time-journal`, never guessed and never the journal's own;
/// without that line, time evidence is refused with a clear error.
#[test]
fn the_time_journal_is_another_than_the_journal() {
    use super::parse_trust_journals;
    let base = format!("archive {}\nauthority {}\n", hex(&ARCHIVE), hex(&[3; 32]));
    assert_eq!(parse_trust_journals(&base).unwrap().3, None);
    let explicit = format!("{base}journal 4\ntime-journal 9\n");
    let parsed = parse_trust_journals(&explicit).unwrap();
    assert_eq!((parsed.2, parsed.3), (4, Some(9)));
    assert_eq!(
        parse_trust_journals(&format!("{base}journal 4\ntime-journal 4\n")).unwrap_err(),
        TrustError::TimeJournal
    );
    // A time verdict asked of a trust file with no `time-journal` line.
    let archive = time_archive("time-no-journal-line", 1);
    std::fs::write(
        archive.trust(),
        format!(
            "archive {}\nauthority {}\njournal 0\n",
            hex(&ARCHIVE),
            hex(&[3; 32])
        ),
    )
    .unwrap();
    let (status, _, err) = time_run(&archive, &["--time-requirement", "1000:1"]);
    assert_eq!(status, 2, "{err}");
    assert!(err.contains("no time-journal line"), "{err}");
}

/// karyos#1087: each copy the chain commits is reported with its state
/// and enforcement, in text and JSON.
#[test]
fn verify_reports_each_copy_and_its_enforcement() {
    use karyos_archive::integrity::copies::{CopyCatalog, CopyRecord, CopyState, Enforcement};
    let archive = archive("copies");
    let dir = archive.dir();
    {
        let mut journal = open_journal(&dir);
        let mut copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
        for (location, enforcement) in [
            ([0x11u8; 32], Enforcement::ImmutableAttribute),
            ([0x22u8; 32], Enforcement::Unsupported),
        ] {
            copies
                .record(
                    CopyRecord {
                        sequence: 0,
                        recording: RECORDING,
                        start: 0,
                        end: 48,
                        location,
                        digest: [0; 32],
                        retain_until_ns: 0,
                        state: CopyState::Verified,
                        enforcement,
                        profile: karyos_archive::integrity::copies::ArrivalProfile::Local,
                    },
                    &mut journal,
                )
                .unwrap();
        }
    }
    let (_, out, err) = full(&archive, false);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains(&format!(
            "copy recording 3 [0, 48) location {} verified enforcement immutable_attribute observed not_checked\n",
            hex(&[0x11; 32])
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "copy recording 3 [0, 48) location {} verified enforcement none observed not_checked\n",
            hex(&[0x22; 32])
        )),
        "{out}"
    );
    let (_, out, _) = full(&archive, true);
    assert!(
        out.contains("\"copies\":[{\"recording\":3,\"start\":0,\"end\":48,"),
        "{out}"
    );
    assert!(
        out.contains("\"enforcement\":\"immutable_attribute\""),
        "{out}"
    );
}

/// Records one copy of `[0, 48)` of the test recording per entry of
/// `changes`, each a location, a state and an enforcement, in order.
fn record_copies(
    dir: &Path,
    changes: &[(
        [u8; 32],
        karyos_archive::integrity::copies::CopyState,
        karyos_archive::integrity::copies::Enforcement,
    )],
) {
    use karyos_archive::integrity::copies::{CopyCatalog, CopyRecord};
    let mut journal = open_journal(dir);
    let mut copies = CopyCatalog::open(StdDisk, dir, &mut journal).unwrap();
    for &(location, state, enforcement) in changes {
        copies
            .record(
                CopyRecord {
                    sequence: 0,
                    recording: RECORDING,
                    start: 0,
                    end: 48,
                    location,
                    digest: [0; 32],
                    retain_until_ns: 0,
                    state,
                    enforcement,
                    profile: karyos_archive::integrity::copies::ArrivalProfile::Local,
                },
                &mut journal,
            )
            .unwrap();
    }
}

/// karyos#1087 review: the copies are replayed from the journal snapshot
/// the verification checked, limited to its accepted prefix. A matching
/// copy update chained after the journal's first inconsistent record
/// never changes the reported copy state.
#[test]
fn a_copy_update_after_a_chain_break_does_not_change_the_copy_state() {
    use karyos_archive::integrity::copies::{CopyState, Enforcement};
    let archive = archive("copies-break");
    let dir = archive.dir();
    record_copies(
        &dir,
        &[
            ([0x11; 32], CopyState::Verified, Enforcement::Unsupported),
            ([0x11; 32], CopyState::Removed, Enforcement::Unsupported),
        ],
    );
    // The first copy change, still decodable, no longer chains to the
    // second: the journal breaks at the second, position 8.
    let path = IntegrityJournal::<StdDisk>::path(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let length = karyos_archive::integrity::SEAL_RECORD_LENGTH;
    let at = 7 * length;
    let mut record =
        karyos_archive::integrity::SealRecord::decode(&bytes[at..at + length]).unwrap();
    record.end ^= 1;
    bytes[at..at + length].copy_from_slice(&record.encode());
    std::fs::write(&path, bytes).unwrap();
    let (status, out, err) = full(&archive, false);
    assert_eq!(err, "", "{out}");
    assert_eq!(status, EXIT_INCONSISTENT, "{out}");
    assert!(
        out.contains("journal inconsistent first_inconsistent=8"),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "copy recording 3 [0, 48) location {} verified enforcement none",
            hex(&[0x11; 32])
        )),
        "{out}"
    );
    assert!(!out.contains("removed"), "{out}");
}

/// karyos#1087 review: a copy change the chain commits whose record the
/// copy catalog no longer holds is an inconsistency of the report (exit
/// 1, the report written, JSON included), never an error that discards
/// it.
#[test]
fn a_truncated_copy_catalog_is_reported_inconsistent_not_an_error() {
    use karyos_archive::integrity::copies::{COPIES_FILE, CopyState, Enforcement};
    let archive = archive("copies-truncated");
    let dir = archive.dir();
    record_copies(
        &dir,
        &[([0x11; 32], CopyState::Verified, Enforcement::Unsupported)],
    );
    std::fs::write(dir.join(COPIES_FILE), b"").unwrap();
    let (status, out, err) = full(&archive, false);
    assert_eq!(err, "", "{out}");
    assert_eq!(status, EXIT_INCONSISTENT, "{out}");
    assert!(
        out.contains("copies inconsistent first_inconsistent=7"),
        "{out}"
    );
    let (status, out, err) = full(&archive, true);
    assert_eq!(err, "", "{out}");
    assert_eq!(status, EXIT_INCONSISTENT, "{out}");
    assert!(
        out.contains("\"copies\":[],\"copies_first_inconsistent\":7"),
        "{out}"
    );
}

/// karyos#1087 review: the immutable attribute of a copy in this
/// directory is read from its segment files, never assumed from the
/// record. A copy recorded immutable whose files do not carry the
/// attribute is reported with what they carry and, where they plainly do
/// not, as an enforcement mismatch (exit 1).
#[test]
fn verify_reads_the_attribute_of_a_local_copy_from_its_files() {
    use karyos_archive::integrity::copies::{CopyState, Enforcement};
    let archive = archive("copies-observed");
    let dir = archive.dir();
    record_copies(
        &dir,
        &[(
            ARCHIVE,
            CopyState::Verified,
            Enforcement::ImmutableAttribute,
        )],
    );
    let (status, out, err) = full(&archive, false);
    assert_eq!(err, "", "{out}");
    let prefix = format!(
        "copy recording 3 [0, 48) location {} verified enforcement immutable_attribute observed ",
        hex(&ARCHIVE)
    );
    let line = out
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(!line.contains("observed immutable_attribute"), "{out}");
    if line.contains("observed none") {
        assert!(line.ends_with(" enforcement_mismatch"), "{out}");
        assert_eq!(status, EXIT_INCONSISTENT, "{out}");
        let (_, json_out, _) = full(&archive, true);
        assert!(
            json_out.contains("\"observed\":\"none\",\"mismatch\":true"),
            "{json_out}"
        );
    } else {
        // A file system with no attribute to read.
        assert!(line.ends_with("observed unknown"), "{out}");
    }
    if cfg!(target_os = "macos") {
        assert!(line.contains("observed none"), "{out}");
    }
}

/// karyos#1087 review: on macOS the owner may set the user immutable flag
/// (`chflags uchg`), and a copy whose every segment file carries it is
/// reported as carrying the attribute, with no mismatch.
#[cfg(target_os = "macos")]
#[test]
fn verify_reports_the_immutable_flag_its_files_carry() {
    use karyos_archive::integrity::copies::{CopyState, Enforcement};
    struct Flagged(Vec<PathBuf>);
    impl Drop for Flagged {
        fn drop(&mut self) {
            for file in &self.0 {
                let _ = std::process::Command::new("chflags")
                    .arg("nouchg")
                    .arg(file)
                    .status();
            }
        }
    }
    let archive = archive("copies-flagged");
    let dir = archive.dir();
    record_copies(
        &dir,
        &[(
            ARCHIVE,
            CopyState::Verified,
            Enforcement::ImmutableAttribute,
        )],
    );
    let prefix = format!("{RECORDING:016x}-");
    let files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".seg"))
        })
        .collect();
    assert!(!files.is_empty());
    let flagged = Flagged(files);
    for file in &flagged.0 {
        let status = std::process::Command::new("chflags")
            .arg("uchg")
            .arg(file)
            .status()
            .unwrap();
        assert!(status.success());
    }
    let (_, out, err) = full(&archive, false);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains(&format!(
            "copy recording 3 [0, 48) location {} verified enforcement immutable_attribute observed immutable_attribute\n",
            hex(&ARCHIVE)
        )),
        "{out}"
    );
    drop(flagged);
}

/// Opens the integrity journal of `dir`. An agent's shutdown releases the
/// journal's lock, but `flock` belongs to the open file description: a
/// child another test of this binary forks while the agent's file was open
/// shares it until the child execs, so `Locked` can be seen for that
/// instant (karyos#1148). Retried, bounded.
/// Opens the journal in `dir`, retrying while it is `Locked` for about 30 s
/// (the last try may follow a late sleep): a handle the test dropped can
/// still hold the lock for a moment (karyos#1067). A time window, not a
/// count of tries, which a loaded host stretched.
pub(crate) fn open_journal(dir: &std::path::Path) -> IntegrityJournal<StdDisk> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match IntegrityJournal::open(StdDisk, dir) {
            Ok(opened) => break opened.journal,
            Err(karyos_archive::integrity::journal::IntegrityError::Locked)
                if std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

/// karyos#1137 (ADR-0098 item 2; docs#975): entries are checked against
/// what their directory's chain seals. A sealed range no entry covers is
/// reported `no_evidence`; an entry naming positions the chain does not
/// seal, or a zero identity entry other than the sentinel, is an
/// integrity failure (exit 2), never a verdict.
#[test]
fn time_evidence_is_checked_against_its_directorys_seals() {
    use karyos_archive::integrity::time_evidence::{Entry, EntryStore, NO_BOUND, entries_dir};
    let archive = time_archive("time-coverage", 1);
    let dir = archive.dir();
    // A third range, sealed, with no entry.
    let mut recording = SegmentStore::recover(
        StdDisk,
        &dir,
        7,
        Geometry::new(4096, 8192).unwrap(),
        SyncPolicy::None,
    )
    .unwrap()
    .store;
    let bytes = vec![7u8; 4096];
    recording.append(8192, &bytes).unwrap();
    recording.sync().unwrap();
    drop(recording);
    let mut sealed = open_journal(&dir);
    sealed.seal_segment(7, 8192, &bytes, false).unwrap();
    drop(sealed);
    let (_, out, _) = time_run(&archive, &["--time-requirement", "1000:1"]);
    assert!(
        out.contains("time recording 7 [8192, 12288) uncovered no_evidence"),
        "{out}"
    );
    assert!(out.ends_with("time verdict: no_evidence\n"), "{out}");
    let base = time_evidence_first(&dir);
    // An entry naming positions the chain does not seal, appended to a
    // fresh copy's store: exit 2.
    let copy = time_archive("time-invalid-unsealed", 1);
    let mut store = EntryStore::open(StdDisk, &copy.dir()).unwrap();
    store
        .append(&Entry {
            start: 12_288,
            end: 16_384,
            ..base
        })
        .unwrap();
    drop(store);
    let (status, _, err) = time_run(&copy, &["--time-requirement", "1000:1"]);
    assert_eq!(status, 2, "{err}");
    assert!(err.contains("invalid time evidence entry"), "{err}");
    // A zero identity entry with a bound, as a store written by another
    // build could hold (this build's store refuses it): invalid.
    let bad = Entry {
        clock: [0; 5],
        ..base
    };
    assert!(matches!(
        super::coverage(&dir, &entries_dir(&dir), &[bad]),
        Err(super::VerifyError::InvalidTimeEvidence { .. })
    ));
    // Two entries over the same positions: invalid.
    assert!(matches!(
        super::coverage(&dir, &entries_dir(&dir), &[base, base]),
        Err(super::VerifyError::InvalidTimeEvidence { .. })
    ));
    let _ = NO_BOUND;
}

/// The first entry of `dir`'s store.
fn time_evidence_first(dir: &std::path::Path) -> karyos_archive::integrity::time_evidence::Entry {
    karyos_archive::integrity::time_evidence::read_sealed(StdDisk, dir).unwrap()[0]
}

/// karyos#1137's last acceptance point: a group recorded by a running
/// Archive agent, whose calibration source is the one `karyosd
/// --archive-calibration-journal` gives it, gets time evidence entries
/// from the records `karyos-tools calibrate append` writes to the journal
/// on disk, including records appended after the group's events, while
/// the agent waits for them; `verify --time-requirement` then reports a
/// verdict. The UTC reference records are synthetic: no hardware here is
/// UTC traceable, and nothing here claims UTC.
#[cfg(target_os = "linux")]
#[test]
fn a_group_gets_time_evidence_from_the_calibration_journal_on_disk() {
    use karyos_archive::agent::{
        AgentConfig, ArchiveHandle, GroupTimeEvidence, NewGroup, StartGroup,
    };
    use karyos_archive::group::capture::CaptureConfig;
    use karyos_archive::group::journal::JournalConfig;
    use karyos_archive::group::record::{
        Capture, EndOutcome, EventEnd, ExternalEvent, GroupRecord, MAX_RECORD,
    };
    use karyos_archive::integrity::time_evidence::{NO_BOUND, entries_dir, read_sealed};
    use karyos_archive::integrity::time_producer::EventClock;
    use karyos_trace::clocks::utc::{
        Scale, Source as UtcSource, SyncState as UtcSync, UtcReference,
    };
    use karyos_trace::clocks::{Calibration, ClockKey};
    use karyos_trace::journal::ObserverId;

    const GROUP: u64 = 5;
    let key = |[low, high, journal, domain, epoch]: [u64; 5]| ClockKey {
        observer: ObserverId {
            driver: [low, high],
            journal,
        },
        domain,
        epoch,
    };
    let calibration = |valid_from: u64, valid_to: u64| {
        Calibration {
            from: key([1, 0, 2, 3, 4]),
            to: key([9, 0, 9, 9, 9]),
            reference: valid_from,
            offset: 10,
            offset_uncertainty: 2,
            drift: 0,
            drift_uncertainty: 0,
            valid_from,
            valid_to,
        }
        .encode()
        .unwrap()
    };
    let reference = |valid_from: u64, valid_to: u64| {
        UtcReference {
            clock: key([9, 0, 9, 9, 9]),
            source: UtcSource::Gnss,
            sync_state: UtcSync::Synchronised,
            bound: 100,
            valid_from,
            valid_to,
            tick_fs: 1_000_000,
            scale: Scale::Tai,
            origin: 0,
            origin_scale_ns: 2_000_000_000_000_000_000,
            leap_table: 69,
            transform_uncertainty_ns: 0,
        }
        .encode()
        .unwrap()
    };
    let root = std::env::temp_dir().join(format!(
        "karyos-verify-calibration-journal-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let groups = archive.dir();
    std::fs::create_dir_all(entries_dir(&groups)).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let host = archive.root.join("host");
    std::fs::create_dir_all(&host).unwrap();
    let calibrations = archive.root.join("calibrations");
    // The producer's CLI, as an operator pipes `calibrate phc` into it.
    let append = |records: &[[u64; 18]]| {
        let text: String = records
            .iter()
            .map(|words| {
                let words: Vec<String> = words.iter().map(|word| format!("{word:#018x}")).collect();
                format!("record {}\n", words.join(" "))
            })
            .collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = crate::calibrate::journal::run(
            [OsString::from("--journal"), calibrations.clone().into()].into_iter(),
            &mut std::io::Cursor::new(text.into_bytes()),
            &mut out,
            &mut err,
        );
        assert_eq!(status, 0, "{}", String::from_utf8_lossy(&err));
    };
    append(&[calibration(0, 100), reference(0, 1999)]);

    // karyosd's own path: its arguments parsed, then the source its start
    // sets on the agent from them.
    let parsed = match crate::args::parse(
        [
            "--dir",
            "/run/k",
            "--archive",
            host.to_str().unwrap(),
            "--archive-control",
            "100,101",
            "--archive-anchor-interval",
            "3600s",
            "--archive-calibration-journal",
            calibrations.to_str().unwrap(),
        ]
        .iter()
        .map(OsString::from),
    )
    .unwrap()
    {
        crate::args::Command::Run(options) => options.archive.unwrap(),
        _ => panic!("expected options"),
    };
    assert_eq!(
        parsed.calibration_journal.as_deref(),
        Some(calibrations.as_path())
    );
    let daemon_source = crate::daemon_archive::configured_calibration_source(&parsed).unwrap();
    let config =
        AgentConfig::default().with_seal_interval(Some(std::time::Duration::from_millis(1)));
    let agent = ArchiveHandle::spawn(StdDisk, &host, config).unwrap();
    agent.set_calibration_source(daemon_source).unwrap();
    let clock = EventClock {
        clock: [1, 0, 2, 3, 4],
        granularity: 1,
    };
    let start = StartGroup::new(
        GROUP,
        groups.clone(),
        JournalConfig::new(
            karyos_archive::group::journal::MIN_SEGMENT_LENGTH,
            SyncPolicy::Every { interval_ns: 0 },
        ),
        CaptureConfig::new(1 << 16, 4096, 64),
    )
    .with_new(NewGroup::new(1, 4096, Capture::Strict, b"m".to_vec()))
    .with_time_evidence(GroupTimeEvidence::new(
        clock,
        std::time::Duration::from_secs(30),
    ));
    let mut sender = agent.start_group(start).unwrap();
    let mut out = vec![0u8; MAX_RECORD];
    for seq in 1..=3u64 {
        let mut bytes = Vec::new();
        for record in [
            GroupRecord::External(ExternalEvent {
                group_seq: seq,
                logical_time: seq,
                kind: 1,
                value: b"x",
            }),
            GroupRecord::End(EventEnd {
                group_seq: seq,
                observations: 0,
                outcome: EndOutcome::Complete,
            }),
        ] {
            let length = record.encode(&mut out).unwrap();
            bytes.extend_from_slice(&out[..length]);
        }
        sender.admit().unwrap();
        sender.send(&bytes, seq).unwrap();
    }
    assert_eq!(
        sender
            .waiter()
            // Each write is synced (`SyncPolicy::Every`): on a loaded host
            // running the whole suite in parallel, 5 s was not always
            // enough for three syncs. The wait only bounds a stall.
            .wait_durable(3, std::time::Duration::from_secs(60)),
        Ok(3)
    );
    // The range is sealed and waits: the journal holds no completeness
    // boundary past it yet.
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(read_sealed(StdDisk, &groups).unwrap().is_empty());
    // The producer publishes past it, while the agent runs.
    append(&[calibration(1000, 2000), reference(2000, 3000)]);
    let mut entries = Vec::new();
    for _ in 0..10_000 {
        entries = read_sealed(StdDisk, &groups).unwrap();
        if !entries.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    agent.shutdown().unwrap();
    assert!(!entries.is_empty(), "no entry produced");
    for entry in &entries {
        assert_eq!(entry.recording, GROUP);
        assert_eq!(entry.clock, [1, 0, 2, 3, 4]);
        assert_ne!(entry.bound_min_ns, NO_BOUND);
        assert_ne!(entry.utc_reference, [0; 32]);
    }

    sign_time_evidence(&archive, &entries_dir(&groups), 1);
    let (_, out, err) = time_run(&archive, &["--time-requirement", "1000:1"]);
    assert_eq!(err, "", "{out}");
    // Every event range is met through the journal's records. The group
    // journal's header, before the session's first event, carries no
    // timestamp and has no entry, as for any group (karyos#1137): it is
    // the one uncovered range, so the combined verdict stays no_evidence.
    let first = entries.iter().map(|entry| entry.start).min().unwrap();
    let ranges: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with(&format!("time recording {GROUP} [")))
        .collect();
    assert!(!ranges.is_empty(), "{out}");
    for line in &ranges {
        if line.contains("uncovered") {
            assert_eq!(
                *line,
                format!("time recording {GROUP} [0, {first}) uncovered no_evidence"),
                "{out}"
            );
        } else {
            assert!(line.ends_with("clock 3:4 met"), "{out}");
        }
    }
    assert_eq!(
        ranges.iter().filter(|line| line.ends_with(" met")).count(),
        entries.len(),
        "{out}"
    );
    let (_, out, _) = time_run(&archive, &["--time-requirement", "50:1"]);
    assert!(out.contains("clock 3:4 not_met"), "{out}");
    assert!(out.ends_with("time verdict: not_met\n"), "{out}");
    std::fs::remove_dir_all(&archive.root).unwrap();
}

/// ADR-0119 point 3, Codex review of docs#1071: recording 7 carries a
/// requirement for clock domain 5; recording 9 carries none, and holds an
/// unsynchronised entry and a synchronised one of domain 6.
/// - An unsynchronised clock is `not_met` even with no requirement for its
///   domain (SPEC.md 8.4 precedence); only what would be met becomes
///   `no_evidence`.
/// - `--recording 9` with no flag counts only 9's requirements: none, so no
///   verdict, though recording 7 carries one.
#[test]
fn a_missing_requirement_never_masks_not_met_and_the_filter_comes_first() {
    use karyos_archive::integrity::time::{Source, SyncState};
    use karyos_archive::integrity::time_evidence::{Entry, EntryStore, entries_dir};
    use karyos_trace::stream::{DriverSelf, StreamMessage, TimeRequirement};

    let root = std::env::temp_dir().join(format!("karyos-verify-scope-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(entries_dir(&dir)).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let met = Entry {
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        clock: [0, 0, 0, 5, 77],
        recording: 7,
        start: 0,
        end: 0,
        min_time: 1000,
        max_time: 2000,
        granularity: 1,
        bound_min_ns: 150,
        bound_max_ns: 160,
        calibration: [0xAA; 32],
        utc_reference: [0xBB; 32],
        tick_fs: 1_000_000,
    };
    let mut journal = open_journal(&dir);
    let mut store_entries = Vec::new();
    for recording in [7u64, 9] {
        let mut bytes = trace_frame(&StreamMessage::DriverSelf(DriverSelf {
            namespace: 1,
            namespace_inode: 9,
            clock: [0, 0, 0, 5, 77],
            granularity: 1000,
        }));
        if recording == 7 {
            bytes.extend(trace_frame(&StreamMessage::Requirement(TimeRequirement {
                domain: 5,
                max_divergence_ns: 1000,
                max_granularity_ns: 1,
            })));
        }
        let length = bytes.len() as u64;
        let mut store = SegmentStore::create(
            StdDisk,
            &dir,
            recording,
            Geometry::new(4096, 8192).unwrap(),
            SyncPolicy::None,
            0,
        )
        .unwrap();
        store.append(0, &bytes).unwrap();
        store.sync().unwrap();
        drop(store);
        journal.seal_segment(recording, 0, &bytes, false).unwrap();
        if recording == 7 {
            store_entries.push(Entry { end: length, ..met });
        } else {
            let clock = [0, 0, 0, 6, 77];
            store_entries.push(Entry {
                recording,
                clock,
                end: 32,
                sync_state: SyncState::Unsynchronised,
                ..met
            });
            store_entries.push(Entry {
                recording,
                clock,
                start: 32,
                end: length,
                ..met
            });
        }
    }
    drop(journal);
    let mut store = EntryStore::open(StdDisk, &dir).unwrap();
    for entry in &store_entries {
        store.append(entry).unwrap();
    }
    drop(store);
    sign_time_evidence(&archive, &entries_dir(&dir), 1);
    let (_, out, err) = time_run(&archive, &[]);
    assert_eq!(err, "", "{out}");
    assert!(out.contains("time recording 7 [0, "), "{out}");
    assert!(
        out.contains("time recording 9 [0, 32) clock 6:77 not_met\n"),
        "{out}"
    );
    assert!(out.contains("time recording 9 [32, "), "{out}");
    assert!(out.contains(") clock 6:77 no_evidence\n"), "{out}");
    assert!(out.ends_with("time verdict: not_met\n"), "{out}");
    // Recording 9 alone carries no requirement: no verdict, though 7 does.
    let (_, out, err) = time_run(&archive, &["--recording", "9"]);
    assert_eq!(err, "", "{out}");
    assert!(!out.contains("time verdict"), "{out}");
    assert!(!out.contains("time recording 9"), "{out}");
    let (_, out, _) = time_run(&archive, &["--recording", "7"]);
    assert!(out.ends_with("time verdict: met\n"), "{out}");
}

/// Codex review of #1278, P2: a trace recording that carries a requirement
/// and a loss but has no evidence entry (no declared clock, or production
/// that failed first) is found from the seals: its sealed range is
/// uncovered `no_evidence` and its loss reported, never invisible.
#[test]
fn a_trace_recording_without_entries_is_found_from_its_seals() {
    use karyos_archive::integrity::time_evidence::entries_dir;
    use karyos_trace::stream::{DriverSelf, StreamLoss, StreamMessage, TimeRequirement};

    let root = std::env::temp_dir().join(format!("karyos-verify-unentried-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(entries_dir(&dir)).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let mut bytes = trace_frame(&StreamMessage::DriverSelf(DriverSelf {
        namespace: 1,
        namespace_inode: 9,
        clock: [0; 5],
        granularity: 0,
    }));
    bytes.extend(trace_frame(&StreamMessage::Requirement(TimeRequirement {
        domain: 5,
        max_divergence_ns: 1000,
        max_granularity_ns: 1,
    })));
    bytes.extend(trace_frame(&StreamMessage::Loss(StreamLoss {
        journal: 7,
        first: 3,
        last: 4,
    })));
    let length = bytes.len() as u64;
    let mut store = SegmentStore::create(
        StdDisk,
        &dir,
        4,
        Geometry::new(4096, 8192).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    store.append(0, &bytes).unwrap();
    store.sync().unwrap();
    drop(store);
    let mut journal = open_journal(&dir);
    journal.seal_segment(4, 0, &bytes, false).unwrap();
    drop(journal);
    // A signed entries journal that holds no entry.
    sign_time_evidence(&archive, &entries_dir(&dir), 1);
    let (_, out, err) = time_run(&archive, &[]);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains("time requirement of recording 4 clock domain 5: declared 1000:1"),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "time recording 4 [0, {length}) uncovered no_evidence"
        )),
        "{out}"
    );
    assert!(
        out.contains("loss journal 7 sequences [3, 4] no_evidence"),
        "{out}"
    );
    assert!(out.contains("time verdict: no_evidence"), "{out}");
}

/// A `Publish` record of journal 7, generation 1, stating `uncertainty`.
fn trace_record(time: u64, uncertainty: u64) -> karyos_trace::stream::StreamMessage {
    use karyos_trace::{ObservedTime, Point, PublicationId, RECORD_WORDS, TraceIds, TraceRecord};
    let trace = TraceRecord {
        point: Point::Publish,
        publication: PublicationId {
            driver: [1, 2],
            registration: 3,
            stream_id: 4,
            session_id: 5,
            incarnation: 6,
        },
        lane: 0,
        position: time,
        ids: TraceIds {
            trace_id: [time, 1],
            span_id: 1,
            parent_span_id: 0,
            message_id: time,
        },
        observed: ObservedTime {
            time,
            clock: 1,
            epoch: 1,
            uncertainty,
        },
        subscriber: None,
        packet: None,
        network: None,
        root: true,
    };
    // The observation, then the collection stamp (time, clock, epoch).
    let mut words = [0u64; RECORD_WORDS];
    for (word, value) in words
        .iter_mut()
        .zip(trace.encode().unwrap().into_iter().chain([time, 1, 1]))
    {
        *word = value;
    }
    karyos_trace::stream::StreamMessage::Record(karyos_trace::stream::StreamRecord {
        journal: 7,
        generation: 1,
        sequence: time,
        words,
    })
}

/// karyos#1377: verify names why a trace recording's records have no
/// evidence when they state an uncertainty past the granularity the
/// recording declares, from the recording's own bytes: how many, against
/// which granularity, the largest, on a line of its own, in the verdict
/// and in the JSON. A record at the granularity exactly is not one, and
/// another recording alone reports none.
#[test]
fn verify_names_the_records_past_the_declared_granularity() {
    use karyos_archive::integrity::time::{Source, SyncState};
    use karyos_archive::integrity::time_evidence::{Entry, EntryStore, NO_BOUND, entries_dir};
    use karyos_trace::stream::{DriverSelf, JournalFacts, StreamMessage};

    let root = std::env::temp_dir().join(format!("karyos-verify-past-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(entries_dir(&dir)).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let mut bytes = trace_frame(&StreamMessage::DriverSelf(DriverSelf {
        namespace: 1,
        namespace_inode: 9,
        clock: [0, 0, 0, 5, 77],
        granularity: 1000,
    }));
    bytes.extend(trace_frame(&StreamMessage::Facts(JournalFacts {
        journal: 7,
        generation: 1,
        kind: 2,
        time_namespace: 1,
        provenance: karyos_trace::ClockProvenance::HostMonotonic.word(),
    })));
    for (time, uncertainty) in [(5_000, 1000), (6_000, 1001), (7_000, 1956)] {
        bytes.extend(trace_frame(&trace_record(time, uncertainty)));
    }
    let length = bytes.len() as u64;
    let mut recording = SegmentStore::create(
        StdDisk,
        &dir,
        7,
        Geometry::new(4096, 8192).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    recording.append(0, &bytes).unwrap();
    recording.sync().unwrap();
    drop(recording);
    let mut sealed = open_journal(&dir);
    sealed.seal_segment(7, 0, &bytes, false).unwrap();
    drop(sealed);
    // The entry the Archive gives such records: no clock, no bound.
    let unbounded = Entry {
        source: Source::NotStated,
        sync_state: SyncState::NotStated,
        clock: [0; 5],
        recording: 7,
        start: 0,
        end: length,
        min_time: 6000,
        max_time: 7000,
        granularity: 0,
        bound_min_ns: NO_BOUND,
        bound_max_ns: NO_BOUND,
        calibration: [0; 32],
        utc_reference: [0; 32],
        tick_fs: 0,
    };
    let mut store = EntryStore::open(StdDisk, &dir).unwrap();
    store.append(&unbounded).unwrap();
    drop(store);
    sign_time_evidence(&archive, &entries_dir(&dir), 1);
    let (_, out, err) = time_run(&archive, &["--time-requirement", "1000:1000"]);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains(&format!(
            "time recording 7 [0, {length}) clock 0:0 no_evidence"
        )),
        "{out}"
    );
    assert!(
        out.contains(
            "time recording 7 clock domain 5: 2 records state an uncertainty past the \
             declared granularity of 1000 ns, the largest 1956 ns: out of session, no_evidence"
        ),
        "{out}"
    );
    assert!(
        out.ends_with("time verdict: no_evidence (2 records past the declared granularity)\n"),
        "{out}"
    );
    let (_, out, _) = time_run(&archive, &["--time-requirement", "1000:1000", "--json"]);
    assert!(
        out.contains(
            "\"past_granularity\":[{\"recording\":7,\"domain\":5,\"granularity\":1000,\"records\":2,\"largest\":1956}]"
        ),
        "{out}"
    );
    // Another recording alone: nothing of 7's.
    let (_, out, _) = time_run(
        &archive,
        &["--time-requirement", "1000:1000", "--recording", "8"],
    );
    assert!(!out.contains("past the declared granularity"), "{out}");
    assert!(out.ends_with("time verdict: no_evidence\n"), "{out}");
    let _ = std::fs::remove_dir_all(&archive.root);
}

/// An archive whose recording 7 is a trace recording that declares domain
/// 5 at 1000 ns, sealed whole: its self message and its journal's facts,
/// then `covered`, all under one entry of no clock, then `after`, which
/// no entry covers. Returns it with the entry's end and the recording's.
fn past_archive(
    name: &str,
    covered: &[karyos_trace::stream::StreamMessage],
    after: &[karyos_trace::stream::StreamMessage],
) -> (Archive, u64, u64) {
    use karyos_archive::integrity::time::{Source, SyncState};
    use karyos_archive::integrity::time_evidence::{Entry, EntryStore, NO_BOUND, entries_dir};
    use karyos_trace::stream::{DriverSelf, JournalFacts, StreamMessage};

    let root = std::env::temp_dir().join(format!("karyos-verify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let archive = Archive { root };
    let dir = archive.dir();
    std::fs::create_dir_all(entries_dir(&dir)).unwrap();
    std::fs::create_dir_all(archive.anchors()).unwrap();
    let mut bytes = trace_frame(&StreamMessage::DriverSelf(DriverSelf {
        namespace: 1,
        namespace_inode: 9,
        clock: [0, 0, 0, 5, 77],
        granularity: 1000,
    }));
    bytes.extend(trace_frame(&StreamMessage::Facts(JournalFacts {
        journal: 7,
        generation: 1,
        kind: 2,
        time_namespace: 1,
        provenance: karyos_trace::ClockProvenance::HostMonotonic.word(),
    })));
    for message in covered {
        bytes.extend(trace_frame(message));
    }
    let entry_end = bytes.len() as u64;
    for message in after {
        bytes.extend(trace_frame(message));
    }
    let length = bytes.len() as u64;
    let mut recording = SegmentStore::create(
        StdDisk,
        &dir,
        7,
        Geometry::new(4096, 8192).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    recording.append(0, &bytes).unwrap();
    recording.sync().unwrap();
    drop(recording);
    let mut sealed = open_journal(&dir);
    sealed.seal_segment(7, 0, &bytes, false).unwrap();
    drop(sealed);
    // The entry the Archive gives such records: no clock, no bound.
    let unbounded = Entry {
        source: Source::NotStated,
        sync_state: SyncState::NotStated,
        clock: [0; 5],
        recording: 7,
        start: 0,
        end: entry_end,
        min_time: 5000,
        max_time: 6000,
        granularity: 0,
        bound_min_ns: NO_BOUND,
        bound_max_ns: NO_BOUND,
        calibration: [0; 32],
        utc_reference: [0; 32],
        tick_fs: 0,
    };
    let mut store = EntryStore::open(StdDisk, &dir).unwrap();
    store.append(&unbounded).unwrap();
    drop(store);
    sign_time_evidence(&archive, &entries_dir(&dir), 1);
    (archive, entry_end, length)
}

/// karyos#1377 review: the count explains the entries, so verify reads
/// only the bytes they cover. A recording sealed whole whose production
/// stopped after its first entry (the Archive appends a batch's entries
/// one at a time): two records past the granularity under that entry,
/// then one within it and one more past it, stating 3000 ns, that no
/// entry covers. verify counts the two, the largest 1956 ns, as the
/// Archive did, and reports the rest of the seal uncovered.
#[test]
fn verify_counts_only_the_records_its_entries_cover() {
    let (archive, covered, length) = past_archive(
        "covered",
        &[trace_record(5_000, 1001), trace_record(6_000, 1956)],
        &[trace_record(7_000, 1000), trace_record(8_000, 3000)],
    );
    assert!(covered < length);
    let (_, out, err) = time_run(&archive, &["--time-requirement", "1000:1000"]);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains(&format!(
            "time recording 7 [0, {covered}) clock 0:0 no_evidence"
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "time recording 7 [{covered}, {length}) uncovered no_evidence"
        )),
        "{out}"
    );
    assert!(
        out.contains(
            "time recording 7 clock domain 5: 2 records state an uncertainty past the \
             declared granularity of 1000 ns, the largest 1956 ns: out of session, no_evidence"
        ),
        "{out}"
    );
    assert!(!out.contains("3 records"), "{out}");
    assert!(!out.contains("largest 3000 ns"), "{out}");
    assert!(
        out.ends_with("time verdict: no_evidence (2 records past the declared granularity)\n"),
        "{out}"
    );
    let (_, out, _) = time_run(&archive, &["--time-requirement", "1000:1000", "--json"]);
    assert!(
        out.contains(
            "\"past_granularity\":[{\"recording\":7,\"domain\":5,\"granularity\":1000,\"records\":2,\"largest\":1956}]"
        ),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&archive.root);
}

/// karyos#1377 review: a recording with a loss and a record past the
/// granularity has both reasons in the verdict line, the losses first,
/// and each on its own line.
#[test]
fn verify_names_both_reasons_in_the_verdict() {
    use karyos_trace::stream::{StreamLoss, StreamMessage};

    let (archive, covered, length) = past_archive(
        "both-reasons",
        &[
            trace_record(5_000, 1001),
            StreamMessage::Loss(StreamLoss {
                journal: 7,
                first: 3,
                last: 4,
            }),
        ],
        &[],
    );
    assert_eq!(covered, length);
    let (_, out, err) = time_run(&archive, &["--time-requirement", "1000:1000"]);
    assert_eq!(err, "", "{out}");
    assert!(
        out.contains(&format!(
            "time recording 7 [0, {length}) loss journal 7 sequences [3, 4] no_evidence"
        )),
        "{out}"
    );
    assert!(
        out.contains(
            "time recording 7 clock domain 5: 1 records state an uncertainty past the \
             declared granularity of 1000 ns, the largest 1001 ns: out of session, no_evidence"
        ),
        "{out}"
    );
    assert!(!out.contains("uncovered"), "{out}");
    assert!(
        out.ends_with(
            "time verdict: no_evidence (capture incomplete: 1 losses; 1 records past the \
             declared granularity)\n"
        ),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(&archive.root);
}
