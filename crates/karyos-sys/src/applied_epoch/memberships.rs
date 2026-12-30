// SPDX-License-Identifier: Apache-2.0

//! The rows of a sender with a fan-out in its [`AppliedEpoch`] cell
//! (ADR-0151, section 4): what is provably handed over for each membership.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;

use super::{Applied, AppliedEpoch, LANES};
use crate::frame::Lane;
use crate::sync::{AtomicU64, Ordering};

/// Words of an encoded row: what it is, the membership, two of the address, its
/// scope and flow label, and two for the run of each lane.
const WORDS: usize = 5 + 2 * LANES;

/// Words of a row that a cell stores. A model has only the first two: each word
/// is one more load that Loom has to try with every value it can see.
#[cfg(not(loom))]
const STORED: usize = WORDS;
#[cfg(loom)]
const STORED: usize = 2;

/// The first word of a row that is there; an empty one is 0.
const PRESENT: u64 = 1 << 63;
const SERVED: u64 = 1 << 62;
const V6: u64 = 1 << 61;

/// Names a membership: one receiver, from its join to its end. Two of them can
/// have one address, one after the other, and one of them can have two addresses,
/// if two destinations are the same receiver. A row is of a membership at one
/// address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MembershipId {
    /// The slot of its session.
    pub slot: u32,
    /// The generation of that slot.
    pub generation: u32,
}

/// The positions `[from, to)` of a lane, each datagram of which was provably
/// handed to a backend for one membership. Never empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenRun {
    from: u64,
    to: u64,
}

impl ProvenRun {
    /// The run `[from, to)`; `None` if nothing is in it.
    #[must_use]
    pub const fn new(from: u64, to: u64) -> Option<Self> {
        if from < to {
            Some(Self { from, to })
        } else {
            None
        }
    }

    /// Its first position.
    #[must_use]
    pub const fn from(self) -> u64 {
        self.from
    }

    /// The position after its last one.
    #[must_use]
    pub const fn to(self) -> u64 {
        self.to
    }
}

/// What a sender says of one membership at one address. If it has another address
/// too, that is another row: neither says what the other address got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MembershipRow {
    /// The address of the destination.
    pub address: SocketAddr,
    /// The membership.
    pub membership: MembershipId,
    /// Whether it is still served; its end is final.
    pub served: bool,
    /// The last run of each lane. A message inside it was provably handed over
    /// for this membership. For any other message the row proves nothing, also
    /// not that the destination lacks it.
    pub runs: [Option<ProvenRun>; LANES],
}

impl MembershipRow {
    fn encode(&self) -> [u64; WORDS] {
        let (family, ip, scope) = match self.address {
            SocketAddr::V4(v4) => (0, u128::from(u32::from(*v4.ip())), 0),
            SocketAddr::V6(v6) => (V6, u128::from(*v6.ip()), pack(v6.scope_id(), v6.flowinfo())),
        };
        let served = if self.served { SERVED } else { 0 };
        let what = PRESENT | served | family | u64::from(self.address.port());
        let MembershipId { slot, generation } = self.membership;
        let [high, low] = [ip >> 64, ip & u128::from(u64::MAX)]
            .map(|half| u64::try_from(half).unwrap_or(u64::MAX));
        let [a, b, c, d] = self
            .runs
            .map(|run| run.map_or([0, 0], |run| [run.from, run.to]));
        let ([a0, a1], [b0, b1], [c0, c1], [d0, d1]) = (a, b, c, d);
        [
            what,
            pack(slot, generation),
            low,
            high,
            scope,
            a0,
            a1,
            b0,
            b1,
            c0,
            c1,
            d0,
            d1,
        ]
    }

    /// The row of `words`; `None` for an empty one.
    fn decode(words: [u64; WORDS]) -> Option<Self> {
        let [
            what,
            member,
            low,
            high,
            scope,
            a0,
            a1,
            b0,
            b1,
            c0,
            c1,
            d0,
            d1,
        ] = words;
        if what & PRESENT == 0 {
            return None;
        }
        let ip = (u128::from(high) << 64) | u128::from(low);
        let [_, _, port_high, port_low] = low_bytes(what);
        let port = u16::from_be_bytes([port_high, port_low]);
        let address = if what & V6 == 0 {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(low_bytes(low))), port)
        } else {
            let (scope_id, flowinfo) = unpack(scope);
            SocketAddrV6::new(Ipv6Addr::from(ip), port, flowinfo, scope_id).into()
        };
        let (slot, generation) = unpack(member);
        Some(Self {
            address,
            membership: MembershipId { slot, generation },
            served: what & SERVED != 0,
            runs: [(a0, a1), (b0, b1), (c0, c1), (d0, d1)]
                .map(|(from, to)| ProvenRun::new(from, to)),
        })
    }
}

fn pack(high: u32, low: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

fn unpack(word: u64) -> (u32, u32) {
    (
        u32::from_be_bytes(low_bytes(word >> 32)),
        u32::from_be_bytes(low_bytes(word)),
    )
}

/// The low half of `word`, the most significant byte first.
fn low_bytes(word: u64) -> [u8; 4] {
    let [_, _, _, _, a, b, c, d] = word.to_be_bytes();
    [a, b, c, d]
}

/// One row in the cell.
#[derive(Debug)]
pub(super) struct RowCell([AtomicU64; STORED]);

impl Default for RowCell {
    fn default() -> Self {
        Self(core::array::from_fn(|_| AtomicU64::new(0)))
    }
}

impl RowCell {
    fn store(&self, row: Option<MembershipRow>) {
        let words = row.map_or([0; WORDS], |row| row.encode());
        for (cell, word) in self.0.iter().zip(words) {
            cell.store(word, Ordering::Relaxed);
        }
    }

    /// The words of the row, if there is one: an empty one costs one load.
    fn load(&self) -> Option<[u64; WORDS]> {
        let mut cells = self.0.iter().map(|cell| cell.load(Ordering::Relaxed));
        let what = cells.next().filter(|what| what & PRESENT != 0)?;
        let mut words = [0; WORDS];
        for (word, value) in words.iter_mut().zip(core::iter::once(what).chain(cells)) {
            *word = value;
        }
        Some(words)
    }
}

/// The rows that a reader copied out of a cell, still encoded.
#[derive(Debug, Default)]
pub struct CopiedRows(Vec<[u64; WORDS]>);

impl CopiedRows {
    /// None yet, with room for all that `cell` can have.
    #[must_use]
    pub fn with_room_for(cell: &AppliedEpoch) -> Self {
        Self(Vec::with_capacity(cell.room()))
    }

    /// The rows, in no particular order.
    pub fn rows(&self) -> impl Iterator<Item = MembershipRow> {
        self.0
            .iter()
            .filter_map(|words| MembershipRow::decode(*words))
    }

    pub(super) fn copy(&mut self, cells: &[RowCell]) {
        self.0.clear();
        self.0.extend(cells.iter().filter_map(RowCell::load));
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

/// Why a change of the memberships was refused. Nothing changed then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MembershipError {
    /// As many are served as the cell was made for.
    #[error("the cell has no room for one more served membership")]
    Full,
    /// This membership is served at this address already.
    #[error("the membership is served at this address already")]
    Known,
    /// No such membership is served at this address.
    #[error("no such membership is served at this address")]
    NotServed,
}

/// One row as the sender keeps it.
#[derive(Debug, Clone, Copy, Default)]
struct Kept {
    row: Option<MembershipRow>,
    /// The place of its end among all ends, from 1; 0 while it is served.
    ended: u64,
    /// Whether the cell has something else.
    changed: bool,
}

/// The sender's side of the rows: the memberships it serves and the newest that
/// ended, as many as the cell has destinations. A change is in the cell after the
/// next [`Self::publish`]. Nothing here allocates after [`Self::new`].
///
/// It makes the cell that it writes, so no other table has written rows there that
/// this one would not know of. The reader gets the cell from [`Self::cell`].
///
/// The ends are numbered, and there are assumed to be fewer than 2^64 of them. After
/// that many the newest would share one number, and the row that goes would no longer
/// be sure to be the oldest; the count of those that are gone would stay at its
/// highest value.
#[derive(Debug)]
pub struct Memberships {
    cell: Arc<AppliedEpoch>,
    rows: Box<[Kept]>,
    ends: u64,
    forgotten: u64,
}

impl Memberships {
    /// No membership yet, for a sender that serves at most `destinations` at a
    /// time, with a cell of its own.
    #[must_use]
    pub fn new(destinations: u8) -> Self {
        Self::over(AppliedEpoch::with_destinations(destinations))
    }

    /// Loom only: as [`Self::new`], with a negative control's writer.
    #[cfg(loom)]
    #[doc(hidden)]
    #[must_use]
    pub fn with_control(control: super::WriterControl, destinations: u8) -> Self {
        Self::over(AppliedEpoch {
            control,
            ..AppliedEpoch::with_destinations(destinations)
        })
    }

    fn over(cell: AppliedEpoch) -> Self {
        let cell = Arc::new(cell);
        let rows = vec![Kept::default(); cell.room()].into_boxed_slice();
        Self {
            cell,
            rows,
            ends: 0,
            forgotten: 0,
        }
    }

    /// The cell, for its reader. Whoever holds it must not publish: this table is
    /// its single writer.
    #[must_use]
    pub fn cell(&self) -> &Arc<AppliedEpoch> {
        &self.cell
    }

    /// A receiver joined at `address`: nothing is proven for it there yet, also
    /// if it was there before. The end of a row is final, so it gets a new one.
    ///
    /// # Errors
    ///
    /// [`MembershipError::Known`] and [`MembershipError::Full`].
    pub fn join(
        &mut self,
        address: SocketAddr,
        membership: MembershipId,
    ) -> Result<(), MembershipError> {
        if self
            .rows
            .iter()
            .any(|kept| is_served(kept, address, membership))
        {
            return Err(MembershipError::Known);
        }
        if self.rows().filter(|row| row.served).count() >= self.destinations() {
            return Err(MembershipError::Full);
        }
        // Neither half is above its share, so a served one below its own has a
        // free place.
        let free = self.rows.iter_mut().find(|kept| kept.row.is_none());
        let kept = free.ok_or(MembershipError::Full)?;
        *kept = Kept {
            row: Some(MembershipRow {
                address,
                membership,
                served: true,
                runs: [None; LANES],
            }),
            ended: 0,
            changed: true,
        };
        Ok(())
    }

    /// The last run of `membership` at `address` in `lane` is `run` now.
    ///
    /// # Errors
    ///
    /// [`MembershipError::NotServed`].
    pub fn prove(
        &mut self,
        address: SocketAddr,
        membership: MembershipId,
        lane: Lane,
        run: Option<ProvenRun>,
    ) -> Result<(), MembershipError> {
        let (row, changed) = self.served(address, membership)?;
        if let Some(last) = row.runs.get_mut(usize::from(lane.get()))
            && *last != run
        {
            *last = run;
            *changed = true;
        }
        Ok(())
    }

    /// `membership` ended at `address`. Its row stays with its last runs until as many newer
    /// ones have ended as the cell has destinations; then it is counted as
    /// forgotten.
    ///
    /// # Errors
    ///
    /// [`MembershipError::NotServed`].
    pub fn end(
        &mut self,
        address: SocketAddr,
        membership: MembershipId,
    ) -> Result<(), MembershipError> {
        let place = self.ends.saturating_add(1);
        let kept = self
            .rows
            .iter_mut()
            .find(|kept| is_served(kept, address, membership))
            .ok_or(MembershipError::NotServed)?;
        if let Some(row) = &mut kept.row {
            row.served = false;
        }
        kept.ended = place;
        kept.changed = true;
        self.ends = place;
        let destinations = self.destinations();
        let ended = || self.rows.iter().filter(|kept| kept.ended > 0);
        if ended().count() > destinations
            && let Some(oldest) = ended().map(|kept| kept.ended).min()
            && let Some(kept) = self.rows.iter_mut().find(|kept| kept.ended == oldest)
        {
            *kept = Kept {
                changed: true,
                ..Kept::default()
            };
            self.forgotten = self.forgotten.saturating_add(1);
        }
        Ok(())
    }

    /// The rows as they are now, published or not.
    pub fn rows(&self) -> impl Iterator<Item = &MembershipRow> {
        self.rows.iter().filter_map(|kept| kept.row.as_ref())
    }

    /// Publishes `applied` and the rows that changed, as one publication.
    pub fn publish(&mut self, applied: Applied) {
        self.cell.publish_with(applied, || {
            for (cell, kept) in self.cell.rows.iter().zip(&self.rows) {
                if kept.changed {
                    cell.store(kept.row);
                }
            }
            self.cell.forgotten.store(self.forgotten, Ordering::Relaxed);
        });
        for kept in &mut self.rows {
            kept.changed = false;
        }
    }

    /// The most that are served at a time.
    fn destinations(&self) -> usize {
        self.rows.len() / 2
    }

    fn served(
        &mut self,
        address: SocketAddr,
        membership: MembershipId,
    ) -> Result<(&mut MembershipRow, &mut bool), MembershipError> {
        self.rows
            .iter_mut()
            .find(|kept| is_served(kept, address, membership))
            .and_then(|kept| Some((kept.row.as_mut()?, &mut kept.changed)))
            .ok_or(MembershipError::NotServed)
    }
}

fn is_served(kept: &Kept, address: SocketAddr, membership: MembershipId) -> bool {
    kept.row
        .is_some_and(|row| row.served && (row.address, row.membership) == (address, membership))
}

#[cfg(all(test, not(loom)))]
mod tests;
