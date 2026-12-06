// SPDX-License-Identifier: Apache-2.0

//! Chaining the catalog records an integrity journal lacks (karyos#1365,
//! karyos#1367).
//!
//! A catalog record is durable before its chain record is appended to the
//! integrity journal of its directory, so whoever dies, or fails, between
//! the two leaves the record in the catalog and out of the chain. The
//! chain covers every catalog change (SPEC.md §8.4, "Sealing and tamper
//! evidence"; ADR-0093, decision 2), so each start of whoever writes the
//! catalog chains what is missing before it changes the catalog again:
//! [`chain_unchained`].
//!
//! The Archive's agent calls it at each start with a `seal_interval`
//! ([`crate::agent::ArchiveHandle::catalog_records_chained_at_start`]). A
//! caller that drives a [`Catalog`] and an [`IntegrityJournal`] itself, as
//! a journal the Archive records as a recording does, calls it the same
//! way: after it opened both, and after every record it appended to the
//! catalog whose change it does not chain itself
//! ([`IntegrityJournal::record_catalog_change`]).

use std::collections::{BTreeMap, BTreeSet};

use super::journal::{IntegrityError, IntegrityJournal};
use super::{DIGEST_LENGTH, Digest, SealKind, digest};
use crate::catalog::{Catalog, CatalogError};
use crate::disk::Disk;

/// What [`chain_unchained`] did with the catalog records the journal did
/// not chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogRepair {
    /// Records chained now.
    pub chained: u64,
    /// Records left unchained: the journal chains other bytes for their
    /// recording.
    pub conflicting: u64,
    /// The recordings the journal contradicts, each once, in ascending
    /// order: those of the records left unchained, and those all of whose
    /// remaining records are chained.
    pub contradicted: Vec<u64>,
}

/// Why [`chain_unchained`] stopped. The records it chained before stay
/// chained, and the next call chains the rest.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CatalogChainError {
    /// The catalog could not be read.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    /// The journal could not be read or appended to.
    #[error(transparent)]
    Integrity(#[from] IntegrityError),
}

/// Chains every record of the catalog's log that the integrity journal
/// does not chain yet, in log order, each with the catalog change record
/// the journal writes for an append
/// ([`IntegrityJournal::record_catalog_change`]), and says what it did
/// (karyos#1365).
///
/// A record is chained when the journal holds a catalog record of its
/// recording with the digest of its bytes, whatever its generation: a
/// compaction moves a record in the log, and keeps the bytes of one in the
/// current encoding. Records are matched one for one, so the repair is
/// idempotent: a death during it leaves the first of them chained, and
/// the next call chains the rest. Only a catalog record of the journal
/// counts: a segment seal has the same subject, and its digest is of bytes
/// a client chose.
///
/// `catalog` and `journal` are those of one directory. The call reads the
/// log and the journal from disk, so it sees what any earlier writer left;
/// it does not take the catalog's pending changes
/// ([`Catalog::take_changes`]): a caller that chains those itself calls
/// this before the catalog changes, or after it chained them, since a
/// change chained after this call chained its record is chained twice.
///
/// # A catalog that contradicts its chain
///
/// A record with no chain record is a leftover only while the journal
/// does not say otherwise. Records are only appended to the log, so after
/// a death, at any age, every catalog record the journal chains for a
/// recording is still one of that recording's log records. A recording
/// with a chain record over bytes its log records do not have was changed
/// under its journal: its unchained records are not chained, since that
/// would chain, and sign, bytes that contradict what the chain holds.
/// They are counted apart ([`CatalogRepair::conflicting`]), at every
/// call, and stay as they are for whoever examines the directory; the
/// call succeeds, and whether its caller goes on is the caller's rule
/// (the Archive's start goes on, as it does for an index found shortened
/// below its seals). The recording is named
/// ([`CatalogRepair::contradicted`]) whether or not it has an unchained
/// record: when a record was cut from the log, every remaining one is
/// chained and only the journal's record tells. The journal is append
/// only, so it is named at every call for as long as the directory lives.
/// Only the records found unchained are withheld: what the caller writes
/// for the recording afterwards, as the stop the Archive's settle appends
/// when it finds it open, is a true record of that run and is chained as
/// any other. A recording with no record left in the log is not held to
/// this: a forgotten recording leaves the log whole at a compaction. Nor
/// is recording 0, the id watermark, which a compaction replaces.
///
/// One change that is no tampering reads as a conflict:
/// [`Catalog::compact`] writes every record anew from what it decoded, so
/// a `Started` in an older encoding (one without its mode, which no tagged
/// release wrote) gets other bytes. The Archive never compacts its
/// catalog; a caller of the crate that does, over such a record, is
/// reported a conflict for that recording.
///
/// # Cost
///
/// One read of the log and of the journal at every call, and for each
/// record chained one write and one sync, as any append to the journal:
/// 1.1 to 1.8 ms a record measured on an XFS disk (karyos#1366), so a
/// call chains 17,000 to 27,000 records in 30 s. A death leaves one or
/// two. Thousands are missing only after a run that kept recording once
/// its integrity work failed, or when a directory whose catalog was never
/// chained is first sealed: that call chains the whole log.
///
/// A caller that ends before the repair does, as an Archive at a daemon's
/// startup deadline, keeps every record it chained, and the next call
/// chains the rest: such a directory needs a first start whose deadline
/// is the records of its log times the slower rate, or several starts.
/// While a call still repairs, the journal's length shows it, 112 bytes a
/// record.
///
/// The syncs are not batched. The journal's recovery cuts one torn record,
/// the last, and refuses a damaged record before it
/// ([`IntegrityJournal::open`]), which is sound only while at most one
/// record is unsynced: of several records written under one sync, a power
/// loss may damage any and keep the ones after it, and the journal would
/// not open again.
///
/// # Errors
///
/// [`CatalogChainError`]: the catalog's or the journal's own error, after
/// which the records chained so far stay chained.
pub fn chain_unchained<D: Disk>(
    catalog: &mut Catalog<D>,
    journal: &mut IntegrityJournal<D>,
) -> Result<CatalogRepair, CatalogChainError> {
    // For each record the log holds, by recording and digest: how many the
    // log holds, then how many of them the journal chains.
    let mut held: BTreeMap<(u64, Digest), (u64, u64)> = BTreeMap::new();
    catalog.logged(|recording, _, bytes| {
        let (logged, _) = held.entry((recording, digest(bytes))).or_insert((0, 0));
        *logged = logged.checked_add(1).ok_or(IntegrityError::Overflow)?;
        Ok::<_, CatalogChainError>(())
    })?;
    let mut repair = CatalogRepair::default();
    if held.is_empty() {
        return Ok(repair);
    }
    // The recordings the log holds for which the journal chains a catalog
    // record over bytes that none of their log records has.
    let mut contradicted = BTreeSet::new();
    journal.scan(|record| {
        if record.kind != SealKind::Catalog {
            return;
        }
        if let Some((logged, chained)) = held.get_mut(&(record.subject, record.content)) {
            if let Some(more) = chained.checked_add(1).filter(|more| *more <= *logged) {
                *chained = more;
            }
        } else if record.subject != 0
            && held
                .range(
                    (record.subject, [u8::MIN; DIGEST_LENGTH])
                        ..=(record.subject, [u8::MAX; DIGEST_LENGTH]),
                )
                .next()
                .is_some()
        {
            let _ = contradicted.insert(record.subject);
        }
    })?;
    // Reported whether or not any of their records lacks a chain record:
    // a record cut from the log leaves every remaining one chained.
    repair.contradicted = contradicted.iter().copied().collect();
    if held.values().all(|(logged, chained)| chained == logged) {
        return Ok(repair);
    }
    // The records the journal chains are the first of their bytes: the
    // rest are chained, in log order, at their offsets, but for those of a
    // recording the journal contradicts.
    catalog.logged(|recording, offset, bytes| {
        let Some((_, chained)) = held.get_mut(&(recording, digest(bytes))) else {
            return Ok(());
        };
        if let Some(left) = chained.checked_sub(1) {
            *chained = left;
            return Ok(());
        }
        if contradicted.contains(&recording) {
            repair.conflicting = repair
                .conflicting
                .checked_add(1)
                .ok_or(IntegrityError::Overflow)?;
            return Ok(());
        }
        journal.record_catalog_change(recording, offset, bytes)?;
        repair.chained = repair
            .chained
            .checked_add(1)
            .ok_or(IntegrityError::Overflow)?;
        Ok::<_, CatalogChainError>(())
    })?;
    Ok(repair)
}
