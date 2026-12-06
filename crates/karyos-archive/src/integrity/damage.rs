// SPDX-License-Identifier: Apache-2.0

//! Detecting an index shortened by media damage (u5 of the review of
//! karyos#437; quantstratum-docs: karyos/SPEC.md §8.4; karyos#671).
//!
//! A2's recovery keeps every whole, checked write and cuts at the first
//! that is not, because the index is synced after the data: an unindexed
//! tail can be a write that was never acknowledged, and that rule stays.
//! The seal chain is the second source of truth. A range a seal covers
//! was durable when it was sealed, so a recovered store whose written end
//! falls below its recording's sealed end lost sealed bytes: that is
//! damage, never an unacknowledged write. An unindexed tail above the last
//! seal is still an unacknowledged write and is not reported.
//!
//! That check looks at one recording as it is settled, and only at its
//! end. [`sealed_missing`] is the check of a whole directory at a start
//! (karyos#1376): every segment seal of every recording, against the
//! position its catalog entry stops at and the segment files the
//! directory lists. It finds the sealed bytes of a recording stopped
//! empty because all its files are gone, and those of a leading or a
//! middle segment, which the end does not show; and it finds them at
//! every start, not only at the one that settles the recording.

use std::collections::BTreeMap;

use super::verify::{Offloads, purges_by_range};
use super::{SealKind, SealRecord};

/// A recording whose recovered store ends below what its seals cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortenedIndex {
    /// The recording.
    pub recording: u64,
    /// Where its recovered store ends.
    pub written: u64,
    /// Where its seals end.
    pub sealed_end: u64,
    /// The first seal record whose range the store no longer holds whole.
    pub counter: u64,
}

impl ShortenedIndex {
    /// The lost range, `[written, sealed_end)`.
    #[must_use]
    #[inline]
    pub const fn lost(&self) -> (u64, u64) {
        (self.written, self.sealed_end)
    }
}

/// The damage, if any, of `recording` recovered to `written` under the
/// chain `records`: `None` when its seals end at or below `written`.
#[must_use]
pub fn shortened_below_seal(
    records: &[SealRecord],
    recording: u64,
    written: u64,
) -> Option<ShortenedIndex> {
    below_seal(records, recording, written, SealKind::is_range)
}

/// As [`shortened_below_seal`], for a recording stopped empty at `start`
/// because the directory holds no segment of it (karyos#1376): only its
/// segment seals count, as in [`sealed_missing`]. A recording with no
/// segment may never have written a byte, and a [`SealKind::ClusterLog`]
/// seal under its number may be another subject's (a seal epoch), so it
/// is no evidence that this recording lost anything.
#[must_use]
pub fn emptied_below_seal(
    records: &[SealRecord],
    recording: u64,
    start: u64,
) -> Option<ShortenedIndex> {
    below_seal(records, recording, start, |kind| {
        matches!(kind, SealKind::OpenSegment | SealKind::ClosedSegment)
    })
}

fn below_seal(
    records: &[SealRecord],
    recording: u64,
    written: u64,
    counts: impl Fn(SealKind) -> bool,
) -> Option<ShortenedIndex> {
    let mut ranges = records
        .iter()
        .filter(|record| counts(record.kind) && record.subject == recording);
    let sealed_end = ranges.clone().map(|record| record.end).max()?;
    if sealed_end <= written {
        return None;
    }
    let counter = ranges.find(|record| record.end > written)?.counter;
    Some(ShortenedIndex {
        recording,
        written,
        sealed_end,
        counter,
    })
}

/// A sealed range of a recording that its directory no longer holds
/// (karyos#1376).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MissingSealed {
    /// The recording.
    pub recording: u64,
    /// Where the missing range starts.
    pub start: u64,
    /// Where it ends, exclusive.
    pub end: u64,
    /// The first seal record of the range.
    pub counter: u64,
}

/// What a directory holds of one recording, for [`sealed_missing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Where the recording's catalog entry stops it.
    pub end: u64,
    /// The length of its segments.
    pub segment_length: u64,
    /// The bases of the segments whose data and index files the directory
    /// lists, in ascending order.
    pub bases: Vec<u64>,
    /// The position below which a purge of the recording was asked and is
    /// not reconciled yet: its segments may be removed with its purge
    /// record still to chain, so nothing below it is reported.
    pub purging_below: u64,
}

impl Held {
    /// Whether the directory lists the segment at `base`.
    fn lists(&self, base: u64) -> bool {
        self.bases.binary_search(&base).is_ok()
    }
}

/// The sealed ranges of the recordings of `held` that the chain `records`
/// seals and their directory does not hold, by recording and then by
/// position, each run of adjoining ranges once.
///
/// A range counts as held when it ends at or below the recording's stop
/// and the directory lists the segment of each of its bytes; what the
/// files contain is the verifier's to check, not this function's. A range
/// a later purge record covers, or one an offload record holds remotely,
/// is not expected in the directory: the rule is the verifier's
/// ([`super::verify::verify`]), so a range reported here is one the
/// verifier would read from the directory, and reports `inconsistent`
/// with `shortened_index` when it finds no bytes for it. This function
/// decides from the directory's listing alone. Only segment seals count
/// ([`SealKind::OpenSegment`], [`SealKind::ClosedSegment`]): the subject
/// of a [`SealKind::ClusterLog`] seal may be a seal epoch, not a
/// recording.
#[must_use]
pub fn sealed_missing(records: &[SealRecord], held: &BTreeMap<u64, Held>) -> Vec<MissingSealed> {
    if held.is_empty() {
        return Vec::new();
    }
    let whole = |_: u64| true;
    let purged = purges_by_range(records, &whole);
    let offloads = Offloads::of(records, &whole);
    let mut missing: BTreeMap<u64, Vec<MissingSealed>> = BTreeMap::new();
    for (position, record) in records.iter().enumerate() {
        if !matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment) {
            continue;
        }
        let Some(held) = held.get(&record.subject) else {
            continue;
        };
        if record.end <= held.purging_below
            || purged.contains_key(&position)
            || offloads.covering(position, record).is_some()
        {
            continue;
        }
        let runs = missing.entry(record.subject).or_default();
        let mut lost = |start: u64, end: u64| match runs.last_mut() {
            Some(run) if run.end == start => run.end = end,
            _ => runs.push(MissingSealed {
                recording: record.subject,
                start,
                end,
                counter: record.counter,
            }),
        };
        // Below the stop, segment by segment; above it, nothing is held.
        let stop = record.end.min(held.end).max(record.start);
        let mut at = record.start;
        while at < stop {
            let Some(base) = at
                .checked_rem(held.segment_length)
                .and_then(|within| at.checked_sub(within))
            else {
                break;
            };
            let next = base.saturating_add(held.segment_length).min(stop);
            if !held.lists(base) {
                lost(at, next);
            }
            at = next;
        }
        if stop < record.end {
            lost(stop, record.end);
        }
    }
    missing.into_values().flatten().collect()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests, as ADR-0007 allows"
    )]

    use super::*;
    use crate::integrity::test_support::chain;

    #[test]
    fn a_store_ending_below_its_seals_is_damage_naming_the_first_lost_seal() {
        // Recording 3 sealed in eight-byte ranges to 32.
        let (_, records) = chain(4);
        let damage = shortened_below_seal(&records, 3, 12).unwrap();
        assert_eq!(damage.lost(), (12, 32));
        assert_eq!(damage.counter, records[1].counter);
        assert_eq!(
            shortened_below_seal(&records, 3, 0).unwrap().lost(),
            (0, 32)
        );
    }

    /// The damage injected on a `FaultDisk`: a synced, sealed store whose
    /// index the test shortens recovers below its seals, and the check
    /// names it; the recovery rule itself is unchanged.
    #[test]
    fn a_store_recovered_from_a_shortened_index_is_found_below_its_seals() {
        use std::path::Path;

        use crate::disk::Disk as _;
        use crate::fault::FaultDisk;
        use crate::integrity::journal::IntegrityJournal;
        use crate::segment::{Geometry, SegmentStore, SyncPolicy};

        let mut disk = FaultDisk::default();
        let dir = Path::new("/archive");
        let geometry = Geometry::new(64, 128).unwrap();
        let mut store =
            SegmentStore::create(disk.clone(), dir, 3, geometry, SyncPolicy::PerSegment, 0)
                .unwrap();
        let mut journal = IntegrityJournal::open(disk.clone(), dir).unwrap().journal;
        for (index, fill) in [1u8, 2].into_iter().enumerate() {
            let bytes = vec![fill; 32];
            let at = index as u64 * 32;
            store.append(at, &bytes).unwrap();
            journal.seal_segment(3, at, &bytes, false).unwrap();
        }
        store.sync().unwrap();
        drop(store);
        // The media damage: the index loses its last entry.
        let index = dir.join(format!("{:016x}-{:016x}.idx", 3, 0));
        let file = disk.open(&index).unwrap();
        let length = disk.len(&file).unwrap();
        disk.set_len(&file, length - 32).unwrap();
        let recovered =
            SegmentStore::recover(disk.clone(), dir, 3, geometry, SyncPolicy::PerSegment).unwrap();
        let written = recovered.store.written();
        assert_eq!(written, 32, "A2 keeps the indexed write only");
        let records = journal.records().unwrap();
        let damage = shortened_below_seal(&records, 3, written).unwrap();
        assert_eq!(damage.lost(), (32, 64));
    }

    /// What a directory holds of a recording stopped at `end`, in
    /// segments of 16 bytes.
    fn held(end: u64, bases: &[u64]) -> Held {
        Held {
            end,
            segment_length: 16,
            bases: bases.to_vec(),
            purging_below: 0,
        }
    }

    /// The missing ranges of recording 3 of `records`, as `(start, end,
    /// counter)`.
    fn missing(records: &[SealRecord], held: Held) -> Vec<(u64, u64, u64)> {
        sealed_missing(records, &BTreeMap::from([(3, held)]))
            .into_iter()
            .map(|lost| {
                assert_eq!(lost.recording, 3);
                (lost.start, lost.end, lost.counter)
            })
            .collect()
    }

    #[test]
    fn sealed_ranges_are_missing_by_the_stop_and_by_the_segments_listed() {
        // Recording 3 sealed in eight-byte ranges to 32: two segments of 16.
        let (_, records) = chain(4);
        let counter = |index: usize| records[index].counter;
        // Held whole, and with bytes past the last seal.
        assert_eq!(missing(&records, held(32, &[0, 16])), []);
        assert_eq!(missing(&records, held(48, &[0, 16, 32])), []);
        // Stopped empty with every file gone: everything it sealed.
        assert_eq!(missing(&records, held(0, &[])), [(0, 32, counter(0))]);
        // The last segment gone, and the recording stopped below it.
        assert_eq!(missing(&records, held(16, &[0])), [(16, 32, counter(2))]);
        // The first segment gone: the end shows nothing.
        assert_eq!(missing(&records, held(32, &[16])), [(0, 16, counter(0))]);
        // A stop inside a sealed range.
        assert_eq!(missing(&records, held(12, &[0])), [(12, 32, counter(1))]);
        // Both ends gone, the middle held: two runs.
        let (_, long) = chain(6);
        assert_eq!(
            missing(&long, held(32, &[16])),
            [(0, 16, long[0].counter), (32, 48, long[4].counter)]
        );
        // A middle segment gone under a stop that does not show it.
        assert_eq!(
            missing(&long, held(48, &[0, 32])),
            [(16, 32, long[2].counter)]
        );
        // A recording the directory is not asked about is not reported,
        // nor one that sealed nothing.
        assert_eq!(sealed_missing(&records, &BTreeMap::new()), []);
        let nine = BTreeMap::from([(9, held(0, &[]))]);
        assert_eq!(sealed_missing(&records, &nine), []);
        // Nor the subject of a Cluster log seal, which may be a seal
        // epoch and not a recording.
        let (mut journal, _) = chain(4);
        let sealed = journal.seal_cluster_log(9, 0, &[1; 8], 8).unwrap().unwrap();
        assert_eq!((sealed.subject, sealed.end), (9, 8));
        let records = journal.records().unwrap();
        assert_eq!(sealed_missing(&records, &nine), []);
        // The settle's check of a recording stopped empty agrees: a
        // Cluster log seal under its number is not its loss, a segment
        // seal is.
        assert_eq!(emptied_below_seal(&records, 9, 0), None);
        assert_eq!(
            shortened_below_seal(&records, 9, 0).map(|damage| damage.sealed_end),
            Some(8)
        );
        assert_eq!(
            emptied_below_seal(&records, 3, 0).map(|damage| damage.lost()),
            shortened_below_seal(&records, 3, 0).map(|damage| damage.lost())
        );
        assert!(emptied_below_seal(&records, 3, 0).is_some());
    }

    #[test]
    fn a_range_under_a_purge_still_to_reconcile_is_not_missing() {
        let (_, records) = chain(4);
        let purging = Held {
            purging_below: 16,
            ..held(32, &[16])
        };
        assert_eq!(missing(&records, purging), []);
        let purging = Held {
            purging_below: 16,
            ..held(16, &[])
        };
        assert_eq!(
            missing(&records, purging),
            [(16, 32, records[2].counter)],
            "what lies above the purge is still reported"
        );
    }

    /// The verifier's rule: a later purge record covers a range, an
    /// offload record after a copy record holds it remotely, and a restore
    /// record brings it back.
    #[test]
    fn a_purged_or_offloaded_range_is_not_expected_in_the_directory() {
        let gone = held(32, &[16]);
        let (mut journal, _) = chain(4);
        journal.record_purge(3, 0, 16, [7; 32]).unwrap();
        assert_eq!(missing(&journal.records().unwrap(), gone.clone()), []);

        let (mut journal, records) = chain(4);
        journal.record_offload(3, 0, 16, [6; 32]).unwrap();
        assert_eq!(
            missing(&journal.records().unwrap(), gone.clone()),
            [(0, 16, records[0].counter)],
            "an offload record with no copy record before it holds nothing"
        );

        let (mut journal, records) = chain(4);
        journal.record_copy_change(3, 0, &[5; 8]).unwrap();
        journal.record_offload(3, 0, 16, [6; 32]).unwrap();
        assert_eq!(missing(&journal.records().unwrap(), gone.clone()), []);
        journal.record_restore(3, 0, 16, [6; 32]).unwrap();
        assert_eq!(
            missing(&journal.records().unwrap(), gone),
            [(0, 16, records[0].counter)]
        );
    }

    #[test]
    fn a_tail_above_the_last_seal_or_an_unsealed_recording_is_not_damage() {
        let (_, records) = chain(4);
        assert_eq!(shortened_below_seal(&records, 3, 32), None);
        assert_eq!(shortened_below_seal(&records, 3, 40), None);
        assert_eq!(shortened_below_seal(&records, 9, 0), None);
    }
}
