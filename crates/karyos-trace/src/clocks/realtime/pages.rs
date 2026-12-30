// SPDX-License-Identifier: Apache-2.0

//! The snapshot of a consumer that reads the evidence in pages.

use super::{
    Collection, NumberedRecord, REALTIME_EVIDENCE_VERSION, RealtimeSnapshot, has_room,
    lost_between, next_time,
};

/// One page of an export of a driver's evidence, as the management agent's
/// request `trace-calibrations` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidencePage<'a> {
    /// The version of the evidence.
    pub version: u64,
    /// The driver instance of the page, as words 1 and 2 of its trace records.
    pub instance: [u64; 2],
    /// The number the page was asked from.
    pub from: u64,
    /// The number to ask for next.
    pub next: u64,
    /// The number of the driver's next record.
    pub head: u64,
    /// The coverage that the page gives for `next`.
    pub covered_to: Option<u64>,
    /// The collection that the page states for `next`.
    pub collection: Collection,
    /// The records that could be read, by number. One that
    /// [`RealtimeRecord::decode`](super::RealtimeRecord::decode) does not know
    /// is left out, and its time is then lost.
    pub records: &'a [NumberedRecord],
}

/// Why a page does not go on from the ones before it. Nothing of it is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PageError {
    /// Another version of the evidence.
    #[error("unsupported realtime evidence version {version}")]
    Version {
        /// The version found.
        version: u64,
    },
    /// The page is of another driver instance: the one before it has ended.
    /// Its evidence is a collection of its own.
    #[error("the page is of another driver instance")]
    Instance,
    /// The page does not start at the cursor.
    #[error("the page starts at {from} and the cursor is {cursor}")]
    From {
        /// The page's start.
        from: u64,
        /// The cursor.
        cursor: u64,
    },
    /// The page's numbers do not grow from `from` over its records to `next`,
    /// or `next` is above `head`.
    #[error("the numbers of the page are out of order")]
    Order,
    /// The page says that the driver has ended and that records follow it, or
    /// an earlier page has named a later one.
    #[error("the driver has ended at {next}, with records up to {head}")]
    Unfinished {
        /// The page's `next`.
        next: u64,
        /// The highest `head` seen.
        head: u64,
    },
    /// The page gives a coverage that cannot follow the last one known: another
    /// one for the same cursor, or one without room for the numbers in between.
    #[error("covered_to {covered_to} does not follow the known coverage {known}")]
    CoveredTo {
        /// The coverage of the page.
        covered_to: u64,
        /// The last one known.
        known: u64,
    },
    /// The page's first record cannot follow the last coverage known: it
    /// starts before it, without room for the numbers lost in between, or
    /// later than right after it with none lost.
    #[error("record {sequence} starts at {first} and does not follow the known coverage {known}")]
    Start {
        /// The record's number.
        sequence: u64,
        /// Its first nanosecond.
        first: u64,
        /// The last coverage known.
        known: u64,
    },
    /// The collection has ended or was closed.
    #[error("the collection takes no more pages: {collection:?}")]
    Over {
        /// The collection.
        collection: Collection,
    },
}

/// The last coverage that a page gave, with the cursor it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Coverage {
    cursor: u64,
    to: u64,
}

impl Coverage {
    /// Whether a record with number `sequence` can start at `first`.
    fn precedes(self, sequence: u64, first: i128) -> bool {
        let lost = lost_between(self.cursor.checked_sub(1), sequence);
        has_room(next_time(Some(self.to)), first, lost)
    }
}

/// The evidence of one driver instance, collected page by page.
///
/// It keeps what a consumer must not mix up: `covered_to` with its own cursor,
/// one driver instance, and the highest number that a page named as the
/// driver's next one. When the collection is over before the consumer has read
/// up to there, [`Self::snapshot`] says that the rest is lost.
///
/// It checks how the pages fit together: their numbers, heads, ends and
/// coverages, and that a page starts after the last coverage known. What their records mean is not checked here:
/// [`RealtimeEvidence::new`](super::RealtimeEvidence::new) does that, and
/// refuses a snapshot whose pages were all taken when a record or a coverage is
/// impossible.
///
/// It keeps every record in memory, about one a second for as long as the
/// consumer collects, and never drops one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealtimePages {
    instance: [u64; 2],
    cursor: u64,
    known: Option<Coverage>,
    head: u64,
    collection: Collection,
    records: Vec<NumberedRecord>,
}

impl RealtimePages {
    /// No page yet, of driver `instance`.
    #[must_use]
    pub const fn new(instance: [u64; 2]) -> Self {
        Self {
            instance,
            cursor: 0,
            known: None,
            head: 0,
            collection: Collection::Running,
            records: Vec::new(),
        }
    }

    /// The number to ask the next page from.
    #[must_use]
    pub const fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Takes the next page.
    ///
    /// # Errors
    ///
    /// Returns [`PageError`], with nothing taken.
    pub fn add(&mut self, page: &EvidencePage<'_>) -> Result<(), PageError> {
        if page.version != REALTIME_EVIDENCE_VERSION {
            return Err(PageError::Version {
                version: page.version,
            });
        }
        if page.instance != self.instance {
            return Err(PageError::Instance);
        }
        if self.collection != Collection::Running {
            return Err(PageError::Over {
                collection: self.collection,
            });
        }
        if page.from != self.cursor {
            return Err(PageError::From {
                from: page.from,
                cursor: self.cursor,
            });
        }
        let mut above = page.from;
        for held in page.records {
            if held.sequence < above || held.sequence >= page.next {
                return Err(PageError::Order);
            }
            above = held.sequence.saturating_add(1);
        }
        if page.next < page.from || page.head < page.next {
            return Err(PageError::Order);
        }
        let head = self.head.max(page.head);
        if page.collection == Collection::Ended && page.next < head {
            return Err(PageError::Unfinished {
                next: page.next,
                head,
            });
        }
        if let Some(known) = self.known {
            // With a record, how the coverage fits it is checked with the
            // evidence.
            if let Some(held) = page.records.first() {
                let (sequence, (first, _)) = (held.sequence, held.record.span());
                if !known.precedes(sequence, i128::from(first)) {
                    return Err(PageError::Start {
                        sequence,
                        first,
                        known: known.to,
                    });
                }
            } else if let Some(covered_to) = page.covered_to
                && !known.precedes(page.next, next_time(Some(covered_to)))
            {
                return Err(PageError::CoveredTo {
                    covered_to,
                    known: known.to,
                });
            }
        }
        self.records.extend_from_slice(page.records);
        self.cursor = page.next;
        // A page that gives none takes nothing away from the last one known: the
        // record at its end can be gone from the driver since.
        if let Some(to) = page.covered_to {
            self.known = Some(Coverage {
                cursor: page.next,
                to,
            });
        }
        self.head = head;
        self.collection = page.collection;
        Ok(())
    }

    /// The driver has ended: its agent reports the end of this instance, or
    /// serves another one. An agent that only detached reports no such thing.
    pub fn driver_ended(&mut self) {
        self.over(Collection::Ended);
    }

    /// The consumer waits no longer, without proof that the driver ended.
    pub fn close(&mut self) {
        self.over(Collection::Closed);
    }

    fn over(&mut self, collection: Collection) {
        if self.collection == Collection::Running {
            self.collection = collection;
        }
    }

    /// The evidence as collected so far. When the collection is over with a
    /// rest unread, the cursor is the highest head seen and the coverage is not
    /// known, so a time after the last record held is lost and not missing.
    #[must_use]
    pub fn snapshot(&self) -> RealtimeSnapshot<'_> {
        let unread = self.collection != Collection::Running && self.cursor < self.head;
        let (cursor, covered_to) = if unread {
            (self.head, None)
        } else {
            let known = self.known.filter(|known| known.cursor == self.cursor);
            (self.cursor, known.map(|known| known.to))
        };
        RealtimeSnapshot {
            version: REALTIME_EVIDENCE_VERSION,
            instance: self.instance,
            cursor,
            covered_to,
            collection: self.collection,
            records: &self.records,
        }
    }
}
