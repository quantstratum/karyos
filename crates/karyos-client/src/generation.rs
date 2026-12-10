// SPDX-License-Identifier: Apache-2.0

//! The generation link of a client handle (`quantstratum-docs: karyos/design/mapping-generations.md`,
//! g2): how a handle learns of, and moves to, the successor of the mapping it
//! uses.
//!
//! Each handle shares one link with the driver. The driver marks a cutover
//! pending, offers a successor capability with its base once the cutover
//! opens, or fences the handle. The handle reads the link only after its sys
//! handle reported the end of its mapping (`Closed` from a publisher, the seal
//! position from a subscriber), which is the slow path; the data path never
//! touches it. The state sits behind a mutex: the driver's fence and the
//! handle's move are both transitions under it, so exactly one of them wins
//! for an offered successor.
//!
//! A subscriber that moves in process leaves its predecessor in the link's
//! retired slot too (karyos#1456): its poll neither frees nor unmaps, so
//! the predecessor's cell is freed there by one atomic step and what it
//! held, memory alone, waits in the slot for the driver. The handle then
//! sets the link's flag, and the driver's duty cycle, which reads that
//! flag for each handle it knows and takes no lock while it is clear,
//! takes the entry under the lock and drops it after. The slot holds one
//! entry and is never full at a move: each offer empties it under the
//! lock that makes the link `Offered`, and a move both takes the offer
//! and fills the slot under one hold of that lock, so the handle never
//! waits for the driver and never drops what it leaves.
//!
//! A subscriber its rejoin policy closes leaves in its link everything it
//! held (karyos#1456): what its cell held, its copy buffer, its export, a
//! successor it was offered and never read, and the stream lease of a
//! handle from the direct driver API. The poll that closes drops none of
//! it. It sets the flag, and the control path that serves the link takes
//! it all at its next look and drops it there: the driver's duty cycle
//! for a handle in its process, the client's session for a remote one.
//! One rule for every handle: the link is what a handle shares with the
//! party that serves it, so no handle needs anything else to be relieved
//! of what a poll must not drop, and none keeps a mapping, an export or a
//! lease until its owner drops it. A handle whose driver, or whose
//! client, is gone is served by nobody, and keeps it until it is dropped.
//!
//! A remote handle's link is fed by its client's control path instead
//! (`quantstratum-docs: karyos/design/ipc-data-path.md`, Generations across
//! processes). Its successor arrives prepared, not adopted: the handle
//! activates it when it reaches the seal, a bounded and allocation-free
//! step, and leaves its predecessor in the link's retired slot, which the
//! control path drops later (unmapping it and sending its `Detach`). A
//! remote handle learns of a cutover only from the driver's broadcast, which
//! can come after its data path sees the seal; the seal word marks whether
//! a successor exists (owner decision 2026-10-15, ACS 13103). A remote link
//! reports a seal with a successor as pending until the control path offers
//! the successor or closes the link, and a seal without one as the end.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use karyos_sys::log_buffer::{
    ConcurrentPublication, LogBuffer, PreparedConcurrentPublication, PreparedPublication,
    PreparedSubscription, Publication, ReleasedSubscription, SenderRead, Subscription,
};
use karyos_sys::term_bytes::{HeapTerms, TermBytes};

use crate::link::{Export, Lease};

/// Stream positions stay below `2^63` (SPEC.md §4).
pub const POSITION_LIMIT: u64 = 1 << 63;

/// Whether a mapping of `buffer` starting at stream position `base` keeps
/// every position it can report below [`POSITION_LIMIT`]: a mapping spans
/// fewer than `2^31` terms, so its local positions stay below
/// `2^31 × term_length`. Handles accept only such bases, so their
/// `base + local` additions never overflow.
#[must_use]
pub fn representable<T: TermBytes>(base: u64, buffer: &LogBuffer<T>) -> bool {
    let span = (1u64 << 31) * u64::from(buffer.term_length());
    base.checked_add(span)
        .is_some_and(|end| end <= POSITION_LIMIT)
}

/// A successor capability reserved for one handle.
#[derive(Debug)]
#[non_exhaustive]
pub enum Successor<T: TermBytes = HeapTerms> {
    /// The successor's exclusive publication.
    Publication(Publication<Arc<LogBuffer<T>>>),
    /// A publisher slot of the successor.
    Concurrent(ConcurrentPublication<Arc<LogBuffer<T>>>),
    /// A subscriber cell of the successor, with the private copy buffer for
    /// its largest message, allocated by the driver on the control path.
    Subscription {
        /// The cell.
        inner: Subscription<Arc<LogBuffer<T>>>,
        /// The copy buffer.
        scratch: Box<[u8]>,
    },
    /// A recording reader's cell of the successor (mapping-generations.md,
    /// "Recordings"), its read capability built by the driver on the
    /// control path.
    Recording(Box<SenderRead<Arc<LogBuffer<T>>>>),
    /// A remote grant's exclusive publication, prepared on the control path
    /// and activated by the handle at the seal.
    PreparedPublication {
        /// The prepared adoption.
        prepared: PreparedPublication<Arc<LogBuffer<T>>>,
        /// The successor grant's export, sent `Detach` when dropped.
        export: Export,
    },
    /// A remote grant's publisher slot, prepared as
    /// [`Successor::PreparedPublication`].
    PreparedConcurrent {
        /// The prepared adoption.
        prepared: PreparedConcurrentPublication<Arc<LogBuffer<T>>>,
        /// The successor grant's export.
        export: Export,
    },
    /// A remote grant's subscriber cell, prepared as
    /// [`Successor::PreparedPublication`], with its copy buffer.
    PreparedSubscription {
        /// The prepared adoption.
        prepared: PreparedSubscription<Arc<LogBuffer<T>>>,
        /// The copy buffer.
        scratch: Box<[u8]>,
        /// The successor grant's export.
        export: Export,
    },
}

impl<T: TermBytes> Successor<T> {
    /// The successor mapping's buffer.
    #[must_use]
    pub fn buffer(&self) -> &LogBuffer<T> {
        match self {
            Self::Publication(inner) => inner.buffer(),
            Self::Concurrent(inner) => inner.buffer(),
            Self::Subscription { inner, .. } => inner.buffer(),
            Self::Recording(inner) => inner.buffer(),
            Self::PreparedPublication { prepared, .. } => prepared.buffer(),
            Self::PreparedConcurrent { prepared, .. } => prepared.buffer(),
            Self::PreparedSubscription { prepared, .. } => prepared.buffer(),
        }
    }
}

/// What a remote handle leaves behind when it moves or fails to: dropped
/// by the control path, never by a data call. The handle goes first, so
/// the mapping is gone before the export's drop sends `Detach`.
#[derive(Debug)]
pub(crate) struct Retired<T: TermBytes = HeapTerms> {
    /// Held only for its drop.
    pub(crate) _handle: Option<RetiredHandle<T>>,
    /// Held only for its drop, after the handle's.
    pub(crate) _export: Option<Export>,
}

/// The sys handle of a [`Retired`] entry, held only for its drop.
#[derive(Debug)]
#[allow(dead_code, reason = "held only for its drop")]
pub(crate) enum RetiredHandle<T: TermBytes = HeapTerms> {
    /// A predecessor's exclusive publication.
    Publication(Publication<Arc<LogBuffer<T>>>),
    /// A predecessor's publisher slot.
    Concurrent(ConcurrentPublication<Arc<LogBuffer<T>>>),
    /// A predecessor's subscriber cell and copy buffer.
    Subscription {
        inner: Subscription<Arc<LogBuffer<T>>>,
        scratch: Box<[u8]>,
    },
    /// A successor whose activation failed.
    Successor(Successor<T>),
    /// What a subscriber cell freed by [`Retired::released`] held, if the
    /// cell was the handle's to free, and its copy buffer: memory alone.
    Released {
        inner: Option<ReleasedSubscription<Arc<LogBuffer<T>>>>,
        scratch: Box<[u8]>,
    },
}

impl<T: TermBytes> Retired<T> {
    /// Frees, now, the subscriber cell this entry holds, and keeps what
    /// the cell's owner held as memory for the control path. For a poll
    /// that leaves the entry for a bin it may not be able to hand it to:
    /// a cell left there holds its publisher for as long as the
    /// application keeps the subscription, polled or not.
    ///
    /// - A subscription (a predecessor's, or a successor never read, in
    ///   process or adopted): its cell is freed
    ///   ([`Subscription::release`]).
    /// - A remote successor still prepared: its cell is the driver's
    ///   registration for the export, and the driver frees it only at the
    ///   `Detach` that the export's drop sends, on the control path. The
    ///   handle frees it by adopting it, as a move does, and letting it
    ///   go; the export stays for the control path. When the driver's
    ///   fence won, the cell is not the handle's and the entry stays as
    ///   it is.
    /// - A publication or a recording's reader is no subscriber's
    ///   successor: the entry stays as it is.
    ///
    /// Never allocates, frees or waits: each step is a move or an atomic
    /// one.
    pub(crate) fn released(self) -> Self {
        let Self {
            _handle: handle,
            _export: export,
        } = self;
        match (handle, export) {
            (
                Some(
                    RetiredHandle::Subscription { inner, scratch }
                    | RetiredHandle::Successor(Successor::Subscription { inner, scratch }),
                ),
                export,
            ) => Self {
                _handle: Some(RetiredHandle::Released {
                    inner: Some(inner.release()),
                    scratch,
                }),
                _export: export,
            },
            (
                Some(RetiredHandle::Successor(Successor::PreparedSubscription {
                    prepared,
                    scratch,
                    export,
                })),
                None,
            ) => match prepared.activate() {
                Ok(inner) => Self {
                    _handle: Some(RetiredHandle::Released {
                        inner: Some(inner.release()),
                        scratch,
                    }),
                    _export: Some(export),
                },
                Err(refused) => match refused.prepared {
                    Some(prepared) => Self {
                        _handle: Some(RetiredHandle::Successor(Successor::PreparedSubscription {
                            prepared,
                            scratch,
                            export,
                        })),
                        _export: None,
                    },
                    None => Self {
                        _handle: Some(RetiredHandle::Released {
                            inner: None,
                            scratch,
                        }),
                        _export: Some(export),
                    },
                },
            },
            (handle, export) => Self {
                _handle: handle,
                _export: export,
            },
        }
    }
}

/// What a subscriber its rejoin policy closed leaves in its link
/// (karyos#1456): everything it held, none of it dropped by the poll that
/// closes ([`GenerationLink::close_leaving`]). The control path that
/// serves the link drops it, in the order of the fields: the mapping and
/// the copy buffer, then the export, whose drop sends `Detach`; the
/// successor never read; and the stream lease last, once nothing of the
/// stream is held.
#[derive(Debug)]
pub(crate) struct Closed<T: TermBytes = HeapTerms> {
    /// What the handle's cell held, its copy buffer and its export.
    _own: Retired<T>,
    /// The successor the link was offered, never read, its cell freed.
    _unused: Option<Retired<T>>,
    /// The stream lease of a handle from the direct driver API.
    _lease: Option<Lease>,
}

/// The link's state, as the driver sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkStatus {
    /// No cutover concerns the handle: it uses the stream's current mapping
    /// (after moving, if a cutover just opened).
    Current,
    /// A cutover is pending: the successor's base is not known yet.
    Pending,
    /// A successor capability is offered and not taken yet.
    Offered,
    /// Fenced: the handle will not move; its mapping is its last.
    Fenced,
    /// Closed: its mapping is its last and no successor can be offered.
    Closed,
}

#[derive(Debug)]
enum State<T: TermBytes = HeapTerms> {
    Current,
    Pending,
    Offered { base: u64, successor: Successor<T> },
    Fenced,
    Closed,
}

#[derive(Debug)]
struct Inner<T: TermBytes = HeapTerms> {
    state: State<T>,
    /// What a moved handle left, until the control path drops it: a
    /// remote handle's predecessor or failed successor (its client's
    /// service takes it), or what the predecessor of a subscriber that
    /// moved in process held (the driver takes it).
    retired: Option<Retired<T>>,
    /// What a subscriber its rejoin policy closed held
    /// ([`GenerationLink::close_leaving`]), until the control path drops
    /// it with the retired slot's entry. A field of its own: the retired
    /// slot may hold the predecessor of the handle's last move.
    closed: Option<Closed<T>>,
}

/// What a handle finds when its mapping ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum Next<T: TermBytes = HeapTerms> {
    /// The cutover is pending: retry later.
    Wait,
    /// Moved: the successor and its base, now the handle's.
    Moved {
        /// The successor's base: the stream position of its first byte.
        base: u64,
        /// The successor capability.
        successor: Successor<T>,
    },
    /// No successor will come: fenced, or a seal without a successor.
    End,
}

/// What an ended mapping means for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// A successor exists or will: `AdminAction`, retry.
    Retry,
    /// No successor: `Closed`.
    Closed,
}

impl End {
    /// The outcome the link announces, without moving.
    pub(crate) fn peek<T: TermBytes>(link: Option<&GenerationLink<T>>) -> Self {
        let Some(link) = link else {
            return Self::Closed;
        };
        match link.status() {
            LinkStatus::Pending | LinkStatus::Offered => Self::Retry,
            // Read before the seal word is: retry, and the next call decides
            // from the seal's successor mark.
            LinkStatus::Current if link.remote => Self::Retry,
            _ => Self::Closed,
        }
    }
}

/// The link shared by one handle and its driver.
#[derive(Debug)]
pub struct GenerationLink<T: TermBytes = HeapTerms> {
    inner: Mutex<Inner<T>>,
    /// Fed by a remote client's control path rather than by the driver.
    remote: bool,
    /// The link may hold something for the control path, in its retired
    /// slot or left by a close: what tells the control path to look, so
    /// that it takes the lock of no link that left nothing.
    ///
    /// The order is the whole contract. The handle stores its entry under
    /// the lock and sets the flag after; the control path clears the flag
    /// and takes after. So an entry stored before the take is taken, and
    /// a flag set after the clear stays set for the next look: an entry
    /// is never left behind a clear flag. The other order on either side
    /// (the flag set before the store, or cleared after the take) can
    /// leave one there until the next offer. A flag set over an empty
    /// slot costs one lock at the next look and nothing else.
    left: AtomicBool,
}

impl<T: TermBytes> GenerationLink<T> {
    /// A link in the `Current` state.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::with_remote(false)
    }

    /// A remote handle's link, in the `Current` state: an unresolved seal
    /// reads as pending, and its control path offers prepared successors
    /// without a `Pending` step.
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        allow(dead_code, reason = "remote clients exist only on Linux")
    )]
    #[must_use]
    pub(crate) fn new_remote() -> Arc<Self> {
        Self::with_remote(true)
    }

    fn with_remote(remote: bool) -> Arc<Self> {
        // A lane that ends with no cutover before takes this lock for the
        // first time in a poll, so it is made here (`crate::prelocked`).
        Arc::new(Self {
            inner: crate::prelocked::mutex(Inner {
                state: State::Current,
                retired: None,
                closed: None,
            }),
            remote,
            left: AtomicBool::new(false),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner<T>> {
        // Every transition below is a single assignment, so a panic in
        // another holder never leaves a partial state.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The link's state.
    #[must_use]
    pub fn status(&self) -> LinkStatus {
        match self.lock().state {
            State::Current => LinkStatus::Current,
            State::Pending => LinkStatus::Pending,
            State::Offered { .. } => LinkStatus::Offered,
            State::Fenced => LinkStatus::Fenced,
            State::Closed => LinkStatus::Closed,
        }
    }

    /// Driver: a cutover started. Only a `Current` link becomes `Pending`;
    /// returns whether it did.
    pub fn set_pending(&self) -> bool {
        let mut inner = self.lock();
        if matches!(inner.state, State::Current) {
            inner.state = State::Pending;
            true
        } else {
            false
        }
    }

    /// Driver: the cutover opened at `base`. A `Pending` link, or a remote
    /// one still `Current`, is offered `successor`; any other state gives
    /// it back.
    ///
    /// # Errors
    ///
    /// Returns the successor when the link cannot take it, or when its
    /// mapping starting at `base` is not [`representable`].
    #[expect(
        clippy::result_large_err,
        reason = "the error gives the successor back by value, with its ownership; boxing it would allocate on the cutover path"
    )]
    ///
    /// An offer an in-process link takes empties the retired slot in the
    /// same step, and drops what it held once the lock is released
    /// (control path): the slot is then empty when the handle moves to
    /// this successor, which is what lets a move that leaves its
    /// predecessor there never find it full.
    pub fn offer(&self, base: u64, successor: Successor<T>) -> Result<(), Successor<T>> {
        if !representable(base, successor.buffer()) {
            return Err(successor);
        }
        let left = {
            let mut inner = self.lock();
            let takes = match inner.state {
                State::Pending => true,
                State::Current => self.remote,
                _ => false,
            };
            if !takes {
                return Err(successor);
            }
            inner.state = State::Offered { base, successor };
            // A remote link's slot is its client's service's to empty,
            // and its handle waits while the slot is full.
            if self.remote {
                None
            } else {
                inner.retired.take()
            }
        };
        drop(left);
        Ok(())
    }

    /// Driver: fences a `Pending` or `Offered` link and returns the
    /// successor it reserved, if any, for the driver to drop or reissue. A
    /// `Current` link (the handle already moved) or a `Fenced` one is left
    /// as it is, and `None` is returned. A `Closed` link stays closed.
    ///
    /// A link the driver fences is one it may forget: what a handle that
    /// moved in process left in the retired slot is taken here and
    /// dropped once the lock is released (control path). A remote link's
    /// slot is its client's service's to empty and is left alone.
    pub fn fence(&self) -> Option<Successor<T>> {
        let (successor, left) = {
            let mut inner = self.lock();
            let left = if self.remote {
                None
            } else {
                inner.retired.take()
            };
            let successor = match core::mem::replace(&mut inner.state, State::Fenced) {
                State::Offered { successor, .. } => Some(successor),
                State::Pending | State::Fenced => None,
                kept @ (State::Current | State::Closed) => {
                    inner.state = kept;
                    None
                }
            };
            (successor, left)
        };
        drop(left);
        successor
    }

    /// Closes the link for good, whatever its state: the handle's mapping
    /// is its last. Returns the offered successor, if any, for the caller
    /// to drop outside the link.
    pub fn close(&self) -> Option<Successor<T>> {
        match core::mem::replace(&mut self.lock().state, State::Closed) {
            State::Offered { successor, .. } => Some(successor),
            _ => None,
        }
    }

    /// Subscriber, in a poll: closes the link for good, as
    /// [`GenerationLink::close`], and leaves in it everything the handle
    /// held instead of dropping any of it (karyos#1456): `own`, what its
    /// cell held with its copy buffer and its export, `lease`, the stream
    /// lease of a handle from the direct driver API, and the successor
    /// the link was offered, which the handle never read.
    ///
    /// Every cell that could hold a publisher is freed here, each by one
    /// atomic step ([`Retired::released`]): the offered successor's, and
    /// the cell of what the retired slot holds; the handle freed its own
    /// before the call. What is left is memory, exports and the lease. It
    /// waits for the control path that serves the link, which the flag
    /// tells to look ([`GenerationLink::drop_left`]); the flag is set
    /// after the lock is released (the field's order). Never allocates
    /// or frees. It takes the link's lock, as a handle at its seal does:
    /// every holder keeps that lock for a few assignments and drops what
    /// it took once it has released it, so the wait is for those
    /// assignments and never for an unmap.
    pub(crate) fn close_leaving(&self, own: Retired<T>, lease: Option<Lease>) {
        {
            let mut inner = self.lock();
            let unused = match core::mem::replace(&mut inner.state, State::Closed) {
                State::Offered { successor, .. } => Some(
                    Retired {
                        _handle: Some(RetiredHandle::Successor(successor)),
                        _export: None,
                    }
                    .released(),
                ),
                _ => None,
            };
            inner.retired = inner.retired.take().map(Retired::released);
            let closed = Closed {
                _own: own,
                _unused: unused,
                _lease: lease,
            };
            // Empty, so nothing is dropped here: only this fills it, a
            // link is one handle's, and a handle closes once, giving its
            // link up as it does (`ClientSubscription::close_by_overrun`
            // takes it out of the handle). Were it full, the entry given
            // here would be dropped by this poll, under the lock: the
            // assertion is what says it is not.
            debug_assert!(inner.closed.is_none(), "a link is closed once");
            if inner.closed.is_none() {
                inner.closed = Some(closed);
            }
        }
        self.flag_left();
    }

    /// Handle: its mapping ended, with a seal that marks a `successor` or
    /// not. Takes an offered successor (the link is `Current` again, for a
    /// later cutover), or reports a pending cutover or the end. A `Current`
    /// link means no cutover was started: the end, except for a remote link
    /// whose seal marks a successor, whose control path has not heard of
    /// the cutover yet. A remote handle whose retired slot is still full
    /// waits until its control path empties it.
    pub fn next(&self, successor: bool) -> Next<T> {
        Self::step(&mut self.lock(), self.remote, successor)
    }

    /// [`GenerationLink::next`], under the lock the caller holds.
    fn step(inner: &mut Inner<T>, remote: bool, successor: bool) -> Next<T> {
        if remote && inner.retired.is_some() && matches!(inner.state, State::Offered { .. }) {
            return Next::Wait;
        }
        match core::mem::replace(&mut inner.state, State::Current) {
            State::Offered { base, successor } => Next::Moved { base, successor },
            State::Pending => {
                inner.state = State::Pending;
                Next::Wait
            }
            State::Current if remote && successor => Next::Wait,
            ended @ (State::Fenced | State::Closed) => {
                inner.state = ended;
                Next::End
            }
            State::Current => Next::End,
        }
    }

    /// Handle: [`GenerationLink::next`], and in the same step, under one
    /// hold of the lock, keeps what `moved` leaves behind for the control
    /// path (karyos#1456). `moved` is given what `next` found, does the
    /// handle's side of a move and returns its own result with what the
    /// move left, if anything.
    ///
    /// One hold of the lock is what keeps the slot empty at every move:
    /// were the entry stored after the lock was released, the driver
    /// could see the link `Current`, start the next cutover and offer,
    /// emptying a slot not filled yet, and the move to that successor
    /// would find this entry in it. As it is, a move is followed by its
    /// entry before any offer, each offer empties the slot, and a move
    /// needs an offer: the slot is empty here. The flag is set after the
    /// lock is released (see the field's order).
    ///
    /// `moved` runs under the lock: it must neither wait nor touch the
    /// link. Never allocates or frees.
    pub(crate) fn next_leaving<R>(
        &self,
        successor: bool,
        moved: impl FnOnce(Next<T>) -> (R, Option<Retired<T>>),
    ) -> R {
        let (result, stored) = {
            let mut inner = self.lock();
            let next = Self::step(&mut inner, self.remote, successor);
            let (result, left) = moved(next);
            let stored = left.is_some();
            if let Some(left) = left {
                Self::keep(&mut inner, left);
            }
            (result, stored)
        };
        if stored {
            self.flag_left();
        }
        result
    }

    /// Stores `retired` in the slot, which is empty (see
    /// [`GenerationLink::next_leaving`] and, for a remote handle,
    /// [`GenerationLink::next`], which waits otherwise).
    ///
    /// Were the slot full, `retired` would be dropped here, by a poll and
    /// under the link's lock. It is never full: an entry is stored only
    /// by a move or by a failed activation, which follows an offer the
    /// handle took. In process, the offer emptied the slot under the lock
    /// that made the link `Offered`, and the move takes the offer and
    /// stores under one hold of that lock, so nothing is stored between
    /// the two. A remote handle does not take an offer while its slot is
    /// full ([`GenerationLink::next`] answers `Wait`), and only its own
    /// move fills it. The assertion is what says so in a debug build.
    fn keep(inner: &mut Inner<T>, retired: Retired<T>) {
        debug_assert!(inner.retired.is_none(), "one retired entry at a time");
        if inner.retired.is_none() {
            inner.retired = Some(retired);
        }
    }

    /// Handle: tells the control path the slot may hold something. After
    /// the store, never before (the field's order).
    fn flag_left(&self) {
        self.left.store(true, Ordering::Release);
    }

    /// Control path: clears the flag, and whether it was set. Before the
    /// take, never after (the field's order).
    fn unflag_left(&self) -> bool {
        // A load first: the look of every duty cycle writes nothing to a
        // link that left nothing.
        self.left.load(Ordering::Acquire) && self.left.swap(false, Ordering::AcqRel)
    }

    /// Remote handle: keeps what it left behind for the control path. The
    /// slot is empty when the handle moves ([`GenerationLink::next`] waits
    /// otherwise), so nothing is dropped here.
    pub(crate) fn retire(&self, retired: Retired<T>) {
        Self::keep(&mut self.lock(), retired);
        self.flag_left();
    }

    /// Control path (the driver's duty cycle, for each handle it made a
    /// link for; a remote client's session, for each of its links): drops
    /// what a handle that moved left in the retired slot and what a
    /// handle its rejoin policy closed left, and whether there was
    /// something. While the flag is clear this is one atomic load and no
    /// lock; when it is set, the flag is cleared, both are taken under
    /// the lock and dropped once the lock is released, so a handle at its
    /// seal, which takes that lock, never waits behind an unmap.
    pub fn drop_left(&self) -> bool {
        if !self.unflag_left() {
            return false;
        }
        let (retired, closed) = self.take_left();
        retired.is_some() || closed.is_some()
    }

    /// What the link holds for the control path, taken under the lock,
    /// which is released before this returns: the caller drops it.
    fn take_left(&self) -> (Option<Retired<T>>, Option<Closed<T>>) {
        let mut inner = self.lock();
        (inner.retired.take(), inner.closed.take())
    }

    /// Remote handle: its successor's activation failed (the driver's
    /// fence won): the link closes, keeping the successor for the control
    /// path.
    pub(crate) fn fail_activation(&self, retired: Retired<T>) {
        {
            let mut inner = self.lock();
            inner.state = State::Closed;
            Self::keep(&mut inner, retired);
        }
        self.flag_left();
    }

    /// Control path, and a lane of an aggregate that gives its link up:
    /// takes the retired slot's entry, to drop it or to hand it on. The
    /// flag is left as it is: it may stand for what a close left, which
    /// this does not take, and a flag set over an empty slot costs one
    /// lock at the next look.
    pub(crate) fn take_retired(&self) -> Option<Retired<T>> {
        self.lock().retired.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::{DEFAULT_CLAIM_DEADLINE, LogBufferConfig, PublicationMode};
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    fn successor() -> Successor {
        tracked().0
    }

    /// karyos#1433: a link's lock is made with the link. A poll is the
    /// first to lock the link of a stream that was never reconfigured, at
    /// the lane's end, and the standard library's mutex allocates at its
    /// first lock on macOS: nothing is allocated here, for a link of
    /// either kind.
    #[test]
    fn a_fresh_links_first_lock_allocates_nothing() {
        for link in [
            GenerationLink::<HeapTerms>::new(),
            GenerationLink::new_remote(),
        ] {
            let (status, operations) = karyos_sys::alloc_count::count(|| link.status());
            assert_eq!(status, LinkStatus::Current);
            assert_eq!(operations, 0, "the link's first lock allocated");
        }
    }

    /// A successor whose buffer only it holds, and a weak reference that
    /// fails to upgrade once the successor is dropped.
    fn tracked() -> (Successor, std::sync::Weak<LogBuffer>) {
        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 3,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let weak = Arc::downgrade(&buffer);
        let successor = Successor::Publication(buffer.publication_owned().unwrap().unwrap());
        drop(buffer);
        (successor, weak)
    }

    #[test]
    fn a_link_moves_through_pending_and_offered_to_current() {
        let link = GenerationLink::<HeapTerms>::new();
        assert_eq!(link.status(), LinkStatus::Current);
        assert!(matches!(link.next(true), Next::End));
        assert!(link.offer(5, successor()).is_err());
        assert!(link.set_pending());
        assert!(!link.set_pending());
        assert!(matches!(link.next(true), Next::Wait));
        assert!(link.offer(5, successor()).is_ok());
        assert_eq!(link.status(), LinkStatus::Offered);
        assert!(matches!(link.next(true), Next::Moved { base: 5, .. }));
        assert_eq!(link.status(), LinkStatus::Current);
        // Admitted: a late fence changes nothing.
        assert!(link.fence().is_none());
        assert_eq!(link.status(), LinkStatus::Current);
    }

    #[test]
    fn a_fence_wins_over_a_later_move_and_returns_the_successor() {
        let link = GenerationLink::<HeapTerms>::new();
        assert!(link.set_pending());
        assert!(link.offer(5, successor()).is_ok());
        assert!(matches!(link.fence(), Some(Successor::Publication(_))));
        assert_eq!(link.status(), LinkStatus::Fenced);
        assert!(matches!(link.next(true), Next::End));
        assert!(matches!(link.next(true), Next::End));
        assert!(!link.set_pending());
        assert!(link.offer(9, successor()).is_err());
    }

    #[test]
    fn a_remote_link_waits_at_an_unresolved_seal_and_takes_an_offer_without_pending() {
        let link = GenerationLink::<HeapTerms>::new_remote();
        assert!(matches!(link.next(true), Next::Wait));
        assert_eq!(End::peek(Some(&link)), End::Retry);
        assert!(link.offer(5, successor()).is_ok());
        assert!(matches!(link.next(true), Next::Moved { base: 5, .. }));
        assert_eq!(link.status(), LinkStatus::Current);
        // The next mapping's seal is unresolved again.
        assert!(matches!(link.next(true), Next::Wait));
    }

    #[test]
    fn a_remote_link_ends_at_a_seal_without_a_successor() {
        let link = GenerationLink::<HeapTerms>::new_remote();
        assert!(matches!(link.next(false), Next::End));
        // An offer that came first is still taken.
        assert!(link.offer(5, successor()).is_ok());
        assert!(matches!(link.next(false), Next::Moved { base: 5, .. }));
        // The in-process link ignores the mark.
        let link = GenerationLink::<HeapTerms>::new();
        assert!(matches!(link.next(true), Next::End));
    }

    /// Counts the drops of what it marks.
    struct Dropped(Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// An entry whose drop `drops` counts.
    fn marked(drops: &Arc<std::sync::atomic::AtomicUsize>) -> Retired<HeapTerms> {
        Retired {
            _handle: None,
            _export: Some(Export::new(Dropped(Arc::clone(drops)))),
        }
    }

    /// karyos#1456, the order of the flag. The handle stores its entry
    /// and then sets the flag; the control path clears the flag and then
    /// takes. The two sides' steps are run here by hand in every order
    /// that keeps each side's own: whatever the order, the entry is taken
    /// by that look or the flag is left set, so the next look takes it.
    /// The other order on the handle's side leaves an entry behind a
    /// clear flag, which no look would find.
    #[test]
    fn an_entry_is_never_left_behind_a_clear_flag() {
        let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // S: the handle stores; F: it sets the flag; U: the control path
        // clears the flag; T: it takes, if it found the flag set.
        for order in [b"SFUT", b"SUFT", b"SUTF", b"USFT", b"USTF", b"UTSF"] {
            let link = GenerationLink::<HeapTerms>::new();
            let (mut found, mut taken) = (false, false);
            for &step in order {
                match step {
                    b'S' => GenerationLink::keep(&mut link.lock(), marked(&drops)),
                    b'F' => link.flag_left(),
                    b'U' => found = link.unflag_left(),
                    _ if found => taken = link.take_left().0.is_some(),
                    _ => {}
                }
            }
            let order = core::str::from_utf8(order).unwrap();
            assert_eq!(
                taken,
                !link.left.load(Ordering::Acquire),
                "{order}: taken, or flagged for the next look"
            );
            assert_eq!(link.drop_left(), !taken, "{order}: the next look");
            assert!(link.take_left().0.is_none(), "{order}: an entry left");
        }
        assert_eq!(drops.load(Ordering::Relaxed), 6);
        // The flag set before the store, and a look between the two.
        let link = GenerationLink::<HeapTerms>::new();
        link.flag_left();
        assert!(!link.drop_left());
        GenerationLink::keep(&mut link.lock(), marked(&drops));
        assert!(
            !link.drop_left(),
            "a clear flag hides the entry from a look"
        );
        assert!(link.take_left().0.is_some(), "the entry no look would find");
    }

    /// Records, at its drop, whether its link's lock was free.
    struct Probe {
        link: std::sync::Weak<GenerationLink<HeapTerms>>,
        free: Arc<std::sync::atomic::AtomicUsize>,
        held: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            let Some(link) = self.link.upgrade() else {
                return;
            };
            let count = match link.inner.try_lock() {
                Ok(_) => &self.free,
                Err(_) => &self.held,
            };
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// karyos#1456: the control path's look drops what it took after it
    /// released the link's lock, never under it, so a handle at its seal
    /// never waits behind an unmap. Each entry here tries the link's lock
    /// as it is dropped: it finds it free. The same holds for what an
    /// offer and a fence take out of the slot.
    #[test]
    fn what_a_look_an_offer_and_a_fence_take_is_dropped_after_the_links_lock() {
        let free = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let held = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let link = GenerationLink::<HeapTerms>::new();
        let probe = || Retired {
            _handle: None,
            _export: Some(Export::new(Probe {
                link: Arc::downgrade(&link),
                free: Arc::clone(&free),
                held: Arc::clone(&held),
            })),
        };
        let counts = || (free.load(Ordering::Relaxed), held.load(Ordering::Relaxed));
        // The look: a retired entry, and what a close left.
        link.retire(probe());
        assert!(link.drop_left());
        assert_eq!(counts(), (1, 0), "the look dropped under the lock");
        // The offer and the fence.
        link.retire(probe());
        assert!(link.set_pending());
        assert!(link.offer(5, successor()).is_ok());
        assert_eq!(counts(), (2, 0), "the offer dropped under the lock");
        link.retire(probe());
        drop(link.fence());
        assert_eq!(counts(), (3, 0), "the fence dropped under the lock");
        // A close: the retired entry and the handle's own, both taken by
        // one look.
        link.retire(probe());
        link.close_leaving(probe(), None);
        assert_eq!(counts(), (3, 0), "the close dropped something");
        assert!(link.drop_left());
        assert_eq!(counts(), (5, 0), "the look dropped under the lock");
    }

    /// karyos#1456: the control path's look at a link that left nothing
    /// takes no lock, and one that left something is emptied once.
    #[test]
    fn a_link_that_left_nothing_is_looked_at_without_its_lock() {
        let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let link = GenerationLink::<HeapTerms>::new();
        // The look, on another thread as the control path's is, while
        // this one holds the link's lock as a handle at its seal does. It
        // answers during the hold; a look that took the lock would answer
        // only after it.
        let (answer, looked) = std::sync::mpsc::channel();
        let held = link.lock();
        let looking = Arc::clone(&link);
        let look = std::thread::spawn(move || answer.send(looking.drop_left()));
        let found = looked.recv_timeout(std::time::Duration::from_secs(20));
        drop(held);
        look.join().unwrap().unwrap();
        assert_eq!(found, Ok(false), "the look waited for the link's lock");
        link.retire(marked(&drops));
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert!(link.drop_left());
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(!link.drop_left());
    }

    /// karyos#1456: an offer taken by an in-process link empties its
    /// retired slot, and so does the driver's fence: the slot is empty
    /// when the handle moves, and nothing waits in a link the driver
    /// forgets. An offer the link refuses leaves the slot alone.
    #[test]
    fn an_offer_and_a_fence_empty_the_slot_of_an_in_process_link() {
        let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let link = GenerationLink::<HeapTerms>::new();
        link.retire(marked(&drops));
        // Not pending: refused, and the slot is as it was.
        assert!(link.offer(5, successor()).is_err());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert!(link.set_pending());
        assert!(link.offer(5, successor()).is_ok());
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        // The handle's move leaves its predecessor under the same hold of
        // the lock, and the flag is set after.
        let moved = link.next_leaving(false, |next| {
            (
                matches!(next, Next::Moved { base: 5, .. }),
                Some(marked(&drops)),
            )
        });
        assert!(moved);
        assert!(link.left.load(Ordering::Acquire));
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert!(link.set_pending());
        assert!(link.fence().is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        assert!(!link.drop_left());
    }

    /// karyos#1456: a subscriber's link closed in its poll takes what the
    /// handle held and its lease, keeps the successor it was offered and
    /// what its slot held, and drops none of it there. It sets the flag,
    /// and the control path's next look takes it all and drops it: the
    /// handle's own, the slot's entry, the successor and the lease. A
    /// link of either kind does the same.
    #[test]
    fn a_link_closed_in_a_poll_keeps_what_it_and_its_handle_held_for_the_next_look() {
        for link in [
            GenerationLink::<HeapTerms>::new(),
            GenerationLink::new_remote(),
        ] {
            let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (offered, buffer) = tracked();
            if !link.remote {
                assert!(link.set_pending());
            }
            assert!(link.offer(5, offered).is_ok());
            link.retire(marked(&drops));
            // The flag of the retired entry is cleared, as by a look that
            // ran between the store and the take: the close sets its own.
            assert!(link.unflag_left());
            let leases = Arc::new(crate::link::StreamLeases::default());
            let lease = Lease::acquire(&leases, &Arc::new(crate::link::LeaseEnd::default()));
            let own = marked(&drops);
            let ((), operations) =
                karyos_sys::alloc_count::count(|| link.close_leaving(own, Some(lease)));
            assert_eq!(operations, 0, "the close allocated or freed");
            assert_eq!(link.status(), LinkStatus::Closed);
            assert_eq!(drops.load(Ordering::Relaxed), 0);
            assert!(buffer.upgrade().is_some(), "the successor dropped");
            assert_eq!(leases.live(), 1, "the lease ended in the poll");
            assert!(link.left.load(Ordering::Acquire), "the close set no flag");
            assert!(matches!(link.next(false), Next::End));
            assert!(link.drop_left());
            assert_eq!(drops.load(Ordering::Relaxed), 2);
            assert!(buffer.upgrade().is_none(), "the successor kept");
            assert_eq!(leases.live(), 0, "the lease kept");
            assert!(!link.drop_left());
            let (retired, closed) = link.take_left();
            assert!(retired.is_none() && closed.is_none());
        }
    }

    #[test]
    fn a_remote_link_does_not_move_while_its_retired_slot_is_full() {
        let link = GenerationLink::<HeapTerms>::new_remote();
        link.retire(Retired {
            _handle: None,
            _export: None,
        });
        assert!(link.offer(5, successor()).is_ok());
        assert!(matches!(link.next(true), Next::Wait));
        assert_eq!(link.status(), LinkStatus::Offered);
        assert!(link.take_retired().is_some());
        assert!(link.take_retired().is_none());
        assert!(matches!(link.next(true), Next::Moved { base: 5, .. }));
    }

    #[test]
    fn the_counting_allocator_sees_an_allocation_and_its_free() {
        let ((), operations) = karyos_sys::alloc_count::count(|| {
            drop(std::hint::black_box(vec![0u8; 64]));
        });
        assert_eq!(operations, 2);
    }

    #[test]
    fn a_failed_activation_closes_the_link_and_keeps_what_it_held() {
        let link = GenerationLink::<HeapTerms>::new_remote();
        link.fail_activation(Retired {
            _handle: None,
            _export: None,
        });
        assert_eq!(link.status(), LinkStatus::Closed);
        assert!(matches!(link.next(true), Next::End));
        assert!(link.take_retired().is_some());
    }

    #[test]
    fn a_pending_link_can_be_fenced_before_any_offer() {
        let link = GenerationLink::<HeapTerms>::new();
        assert!(link.set_pending());
        assert!(link.fence().is_none());
        assert_eq!(link.status(), LinkStatus::Fenced);
        assert!(matches!(link.next(true), Next::End));
    }

    /// The link's states, reached from `Current`.
    #[derive(Debug, Clone, Copy)]
    enum Start {
        Current,
        Pending,
        Offered,
        Fenced,
    }

    /// Drives `link` to `start`; returns the weak reference of an offered
    /// successor.
    fn drive(link: &GenerationLink, start: Start) -> Option<std::sync::Weak<LogBuffer>> {
        match start {
            Start::Current => None,
            Start::Pending => {
                assert!(link.set_pending());
                None
            }
            Start::Offered => {
                assert!(link.set_pending());
                let (successor, weak) = tracked();
                assert!(link.offer(5, successor).is_ok());
                Some(weak)
            }
            Start::Fenced => {
                assert!(link.set_pending());
                assert!(link.fence().is_none());
                None
            }
        }
    }

    /// rejoin-policies.md, Tests: with a retained clone of the link, `close`
    /// from each of `Current`, `Pending`, `Offered` and `Fenced` is terminal;
    /// an offered successor is handed back and dropped.
    #[test]
    fn test_generation_link_close_is_terminal() {
        for remote in [false, true] {
            for start in [
                Start::Current,
                Start::Pending,
                Start::Offered,
                Start::Fenced,
            ] {
                let link = GenerationLink::<HeapTerms>::with_remote(remote);
                let retained = Arc::clone(&link);
                let offered = drive(&link, start);
                let returned = retained.close();
                assert_eq!(returned.is_some(), offered.is_some(), "{start:?}");
                drop(returned);
                if let Some(weak) = offered {
                    assert!(weak.upgrade().is_none(), "the offered successor is dropped");
                }
                drop(link);
                assert_eq!(retained.status(), LinkStatus::Closed, "{start:?}");
                assert_eq!(End::peek(Some(&retained)), End::Closed, "{start:?}");
                assert!(!retained.set_pending());
                let (late, weak) = tracked();
                let refused = retained.offer(9, late);
                assert!(refused.is_err(), "{start:?}: a late offer is given back");
                drop(refused);
                assert!(weak.upgrade().is_none());
                assert!(matches!(retained.next(true), Next::End));
                assert!(matches!(retained.next(false), Next::End));
                assert!(retained.fence().is_none());
                assert!(retained.close().is_none());
                assert_eq!(retained.status(), LinkStatus::Closed, "{start:?}");
            }
        }
    }

    /// `close` races the driver's cutover (`set_pending`, `offer`), its fence
    /// and the handle's move: every successor offered ends up with exactly
    /// one owner and is dropped, and the link ends `Closed`.
    #[test]
    fn close_races_the_cutover_the_fence_and_the_move() {
        for round in 0..500 {
            for remote in [false, true] {
                let link = GenerationLink::<HeapTerms>::with_remote(remote);
                let (successor, weak) = tracked();
                let start = std::sync::Barrier::new(4);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        start.wait();
                        let _ = link.set_pending();
                        drop(link.offer(5, successor));
                    });
                    scope.spawn(|| {
                        start.wait();
                        drop(link.fence());
                    });
                    scope.spawn(|| {
                        start.wait();
                        drop(link.close());
                    });
                    scope.spawn(|| {
                        start.wait();
                        for _ in 0..4 {
                            match link.next(true) {
                                Next::Moved { successor, .. } => drop(successor),
                                Next::Wait => std::thread::yield_now(),
                                Next::End => break,
                            }
                        }
                    });
                });
                assert!(
                    weak.upgrade().is_none(),
                    "round {round}: the successor was kept"
                );
                // Close is terminal whatever won; a move before it left the
                // link `Current`, which close then ended.
                assert_eq!(link.status(), LinkStatus::Closed, "round {round}");
                assert!(!link.set_pending());
                assert!(matches!(link.next(true), Next::End));
            }
        }
    }
}
