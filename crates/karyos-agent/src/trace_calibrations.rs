// SPDX-License-Identifier: Apache-2.0

//! The export of a driver's realtime evidence (R-CORE-13, karyos#1726,
//! ADR-0153): pages of the records in which the driver states how its trace
//! times relate to Unix time (`karyos_trace::clocks::realtime`), read
//! straight from its trace mirror with a cursor the reader keeps.
//!
//! - **Cursor, epoch, refusals and loss** are those of
//!   [`crate::trace_export`], over the evidence records' own numbers. The two
//!   cursors are independent. A record of a kind or a reason this agent does
//!   not know is lost, `malformed`, as a consumer of the words would leave it
//!   out.
//! - **`covered_to` belongs to `next`**: the last nanosecond that the record
//!   before `next` states. A reader keeps the two together.
//! - **`ended` is said only at the end**: when the driver has ended and `next`
//!   is past its last record. Before that a page says `running`, since records
//!   follow, so a reader never closes evidence that it has not read whole.
//! - **What it rests on.** The agent measures nothing and keeps nothing. The
//!   evidence assumes that no clock is set while the driver's detector starts,
//!   and that afterwards the kernel's notice of a clock set runs before the
//!   driver's next check, while the set still holds. A set outside of that can
//!   escape detection.

use karyos_sys::diag_ring::ScanStop;
use karyos_sys::trace_mirror::{EvidenceState, TraceMirrorReader};
use karyos_trace::clocks::realtime::{REALTIME_EVIDENCE_VERSION, RealtimeRecord};

use crate::api::{
    CalibrationCollection, CalibrationEntry, CalibrationPage, ExportLoss, ExportRefusal, LossReason,
};
use crate::trace_export::{LOSS_BYTES, OVERWRITE_RETRIES};

/// Reads of the ring's bounds retried while a publication is in progress.
const BUSY_RETRIES: usize = 16;

#[cfg(test)]
thread_local! {
    /// Tests: run at each record that a scan delivers, to lap the ring there.
    static DURING_SCAN: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        std::cell::RefCell::new(None);
}

/// Up to `count` records (at most [`crate::api::CALIBRATIONS_MAX`]) of the
/// realtime evidence in `mirror`, of driver instance `epoch`, from number
/// `from` on, in a reply of at most `max_bytes` plus one record; `asked` is
/// the epoch of the reader's cursor, if it has one.
///
/// # Errors
///
/// [`ExportRefusal::EpochChanged`] when `asked` is another instance;
/// [`ExportRefusal::Ahead`] for a cursor beyond the next record's number;
/// [`ExportRefusal::Busy`] when the ring's bounds could not be read.
pub fn calibrations(
    mirror: &TraceMirrorReader,
    epoch: u128,
    from: u64,
    count: usize,
    asked: Option<u128>,
    max_bytes: usize,
) -> Result<CalibrationPage, ExportRefusal> {
    if asked.is_some_and(|asked| asked != epoch) {
        return Err(ExportRefusal::EpochChanged { epoch });
    }
    // Before the scan: a driver that has ended writes no record after it.
    let state = mirror.evidence_state();
    let bounds = (0..BUSY_RETRIES)
        .find_map(|_| mirror.evidence_bounds())
        .ok_or(ExportRefusal::Busy)?;
    if from > bounds.next {
        return Err(ExportRefusal::Ahead { next: bounds.next });
    }
    // What the scans of this read may still copy, all of them together.
    let mut left = u64::try_from(count.min(crate::api::CALIBRATIONS_MAX)).unwrap_or(u64::MAX);
    let mut cursor = from;
    let mut lost: Vec<ExportLoss> = Vec::new();
    let mut records: Vec<CalibrationEntry> = Vec::new();
    // The number of the last record that the page states, and its last
    // nanosecond; `None` for one that cannot be read.
    let mut last = None;
    let mut used = crate::json::CALIBRATIONS_REPLY_OVERHEAD;
    let mut stop = None;
    let mut retries = 0;
    loop {
        let before = cursor;
        let scan = mirror.scan_evidence(&mut cursor, left, |record| {
            #[cfg(test)]
            DURING_SCAN.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook();
                }
            });
            if stop.is_some() {
                return;
            }
            let entry = entry(record.seq, record.words);
            let size = match entry {
                Some(_) => crate::api::MAX_CALIBRATION_REPLY,
                None => LOSS_BYTES,
            };
            if !records.is_empty() && used.saturating_add(size) > max_bytes {
                stop = Some(record.seq);
                return;
            }
            used = used.saturating_add(size);
            last = Some((record.seq, entry.map(|(_, end)| end)));
            if let Some((entry, _)) = entry {
                records.push(entry);
            } else {
                lost.push(ExportLoss {
                    first: record.seq,
                    last: record.seq,
                    reason: LossReason::Malformed,
                });
            }
        });
        left = left.saturating_sub(scan.delivered);
        // Only a scan before the first record finds any: they come first.
        if let Some(end) = scan.overwritten.checked_sub(1) {
            lost.push(ExportLoss {
                first: before,
                last: before.saturating_add(end),
                reason: LossReason::Overwritten,
            });
        }
        // Overwritten under the reader: the next scan proves how much, in this
        // page while it has no record yet, else in the next one.
        if scan.stopped != Some(ScanStop::Overwritten)
            || !records.is_empty()
            || retries == OVERWRITE_RETRIES
        {
            break;
        }
        retries += 1;
    }
    let next = stop.unwrap_or(cursor);
    lost.sort_by_key(|loss| loss.first);
    lost.dedup_by(|later, earlier| {
        let joined =
            later.reason == earlier.reason && earlier.last.checked_add(1) == Some(later.first);
        if joined {
            earlier.last = later.last;
        }
        joined
    });
    let head = (0..BUSY_RETRIES)
        .find_map(|_| mirror.evidence_bounds())
        .map_or(bounds.next, |now| now.next)
        .max(next);
    Ok(CalibrationPage {
        epoch,
        version: REALTIME_EVIDENCE_VERSION,
        from,
        lost,
        records,
        next,
        head,
        covered_to: covered_to(mirror, next, last),
        collection: match state {
            Some(EvidenceState::Ended) if next == head => CalibrationCollection::Ended,
            Some(EvidenceState::Unsupported) => CalibrationCollection::Unsupported,
            Some(EvidenceState::NoDetector) => CalibrationCollection::NoDetector,
            // Also a state that is not stated: nothing says that no record
            // comes.
            Some(EvidenceState::Running | EvidenceState::Ended) | None => {
                CalibrationCollection::Running
            }
        },
        host_epoch: Some(mirror.evidence_host()).filter(|hash| *hash != 0),
    })
}

/// The last nanosecond of the record before `next`: of `last`, the last one
/// the page states, or of one that an earlier page stated, if it is held.
fn covered_to(
    mirror: &TraceMirrorReader,
    next: u64,
    last: Option<(u64, Option<u64>)>,
) -> Option<u64> {
    let before = next.checked_sub(1)?;
    if let Some((seq, end)) = last
        && seq == before
    {
        return end;
    }
    let mut cursor = before;
    let mut end = None;
    let _ = mirror.scan_evidence(&mut cursor, 1, |record| {
        if record.seq == before {
            end = entry(record.seq, record.words).map(|(_, end)| end);
        }
    });
    end
}

/// The record of `words` as the page states it, and its last nanosecond.
/// `None` for one that this build cannot read.
fn entry(
    seq: u64,
    words: &[u64; karyos_sys::trace_mirror::EVIDENCE_WORDS],
) -> Option<(CalibrationEntry, u64)> {
    match RealtimeRecord::decode(words)? {
        RealtimeRecord::Segment(calibration) => Some((
            CalibrationEntry::Segment {
                seq,
                words: *words.last_chunk()?,
            },
            calibration.valid_to,
        )),
        RealtimeRecord::Gap {
            first,
            last,
            reason,
        } => Some((
            CalibrationEntry::Gap {
                seq,
                first,
                last,
                reason,
            },
            last,
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
