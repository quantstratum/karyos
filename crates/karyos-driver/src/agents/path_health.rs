// SPDX-License-Identifier: Apache-2.0

//! What the agents tell the conductor of the declared paths (ADR-0158 decision 8): the
//! receiver, whether each has replies to its RTTM REQUESTs ([`PathCells`]), and the
//! sender, which controls an endpoint could not send ([`SendFaults`]).
//!
//! Each cell has one writer. The conductor reads them now and then, and a read
//! beside a write can mix two of its moments; the next one is right again.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use karyos_io::backend::SendError;

use super::EndpointId;

/// The replies on one bound path of an image.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Replies {
    /// When the last RTTM REPLY was accepted.
    last: Option<u64>,
    /// The REQUESTs submitted since then.
    unanswered: u64,
    /// When the first of these was sent.
    oldest: Option<u64>,
}

impl Replies {
    /// A REQUEST was submitted; it was sent at `start`.
    pub(crate) fn submitted(&mut self, start: u64) {
        self.unanswered = self.unanswered.saturating_add(1);
        let _ = self.oldest.get_or_insert(start);
    }

    /// A REPLY was accepted at `now`.
    pub(crate) fn answered(&mut self, now: u64) {
        *self = Self {
            last: Some(now),
            ..Self::default()
        };
    }
}

/// What all images have on one declared path: the last reply of any, and the wait of
/// the one that waits for longest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Heard {
    replies: Replies,
    /// An image sends its controls of this path from the receive endpoint.
    on_receive: bool,
}

impl Heard {
    /// Adds an image with `replies` on the path, which sends its controls from the
    /// receive endpoint or not.
    pub(crate) fn add(&mut self, replies: Replies, on_receive: bool) {
        let all = &mut self.replies;
        all.last = all.last.max(replies.last);
        if let Some(oldest) = replies.oldest
            && all.oldest.is_none_or(|held| oldest < held)
        {
            all.oldest = Some(oldest);
            all.unanswered = replies.unanswered;
        }
        self.on_receive |= on_receive;
    }
}

/// What the receiver tells of one declared path. The driver makes one with the
/// subscription, reads it, and shows it as `NetworkPathState`; a new one is
/// `PathCells::default()`.
#[derive(Debug, Default)]
pub struct PathCells {
    /// One more than the time of the last accepted REPLY; 0 for none.
    last: AtomicU64,
    unanswered: AtomicU64,
    silent: AtomicBool,
    on_receive: AtomicBool,
}

/// What the conductor reads of a [`PathCells`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PathRead {
    pub(crate) last_reply: Option<u64>,
    pub(crate) unanswered: u64,
    /// It gets data, and for the liveness timeout no REPLY.
    pub(crate) silent: bool,
    /// An image sends from its receive endpoint.
    pub(crate) on_receive: bool,
}

impl PathCells {
    /// Tells `heard` of the images that are bound here now. The time of the last REPLY
    /// outlives them. `silent`: the oldest REQUEST without one is too old.
    pub(crate) fn tell(&self, heard: &Heard, silent: impl FnOnce(u64) -> bool) {
        if let Some(last) = heard.replies.last {
            let last = last
                .saturating_add(1)
                .max(self.last.load(Ordering::Relaxed));
            self.last.store(last, Ordering::Relaxed);
        }
        let Replies {
            unanswered, oldest, ..
        } = heard.replies;
        self.unanswered.store(unanswered, Ordering::Relaxed);
        self.silent
            .store(oldest.is_some_and(silent), Ordering::Relaxed);
        self.on_receive.store(heard.on_receive, Ordering::Relaxed);
    }

    pub(crate) fn read(&self) -> PathRead {
        PathRead {
            last_reply: self.last.load(Ordering::Relaxed).checked_sub(1),
            unanswered: self.unanswered.load(Ordering::Relaxed),
            silent: self.silent.load(Ordering::Relaxed),
            on_receive: self.on_receive.load(Ordering::Relaxed),
        }
    }
}

/// Controls that did not leave an endpoint, by their error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ControlSendFailures {
    /// The network, the host or the interface could not be reached.
    pub unreachable: u64,
    /// The local address is gone.
    pub address_unavailable: u64,
    /// The system refused the send.
    pub denied: u64,
    /// The datagram is too large for the path.
    pub too_large: u64,
    /// The kernel had no buffers for it.
    pub no_buffers: u64,
    /// The send buffer had no room for it.
    pub no_room: u64,
    /// Any other error, also of the driver before the send.
    pub other: u64,
    /// The last error number of the system, if one had any.
    pub last_errno: Option<i32>,
}

/// The kinds of [`ControlSendFailures`], by their place.
const KINDS: usize = 7;

/// Why a control did not leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// A send failed.
    Send(SendError),
    NoBuffers,
    NoRoom,
    Other,
}

impl Fault {
    /// Its place among the kinds, and its error number.
    const fn kind(self) -> (usize, Option<i32>) {
        match self {
            Self::Send(SendError::Unreachable { errno }) => (0, Some(errno)),
            Self::Send(SendError::AddressUnavailable) => (1, None),
            Self::Send(SendError::Denied { errno }) => (2, Some(errno)),
            Self::Send(SendError::MessageTooLarge) => (3, None),
            Self::Send(SendError::NoBuffers) | Self::NoBuffers => (4, None),
            Self::Send(SendError::WouldBlock) | Self::NoRoom => (5, None),
            Self::Send(SendError::Other { errno }) => (6, Some(errno)),
            Self::Send(_) | Self::Other => (6, None),
        }
    }
}

/// The failures of one endpoint.
#[derive(Debug, Default)]
struct EndpointFaults {
    /// One more than its id; 0 for none.
    endpoint: AtomicU64,
    kinds: [AtomicU64; KINDS],
    /// 0 for none.
    errno: AtomicI32,
}

/// The controls that each endpoint of the sender could not send, allocated once.
#[derive(Debug, Clone)]
pub(crate) struct SendFaults(Arc<[EndpointFaults]>);

impl SendFaults {
    /// Room for the `endpoints` that the sender holds at once.
    pub(crate) fn new(endpoints: usize) -> Self {
        Self((0..endpoints).map(|_| EndpointFaults::default()).collect())
    }

    /// Counts `fault` of `endpoint`, on the sender. `held`: whether it still holds an
    /// endpoint; one that it does not gives its place away.
    pub(crate) fn note(
        &self,
        endpoint: EndpointId,
        fault: Fault,
        mut held: impl FnMut(EndpointId) -> bool,
    ) {
        let id = |cell: &EndpointFaults| cell.endpoint.load(Ordering::Relaxed);
        let own = u64::from(endpoint.0).saturating_add(1);
        let mut cells = self.0.iter();
        let cell = match cells.find(|cell| id(cell) == own) {
            Some(cell) => cell,
            None => {
                let free = self.0.iter().find(|cell| {
                    let of = id(cell).checked_sub(1).map(u32::try_from);
                    of.is_none_or(|of| of.is_ok_and(|of| !held(EndpointId(of))))
                });
                let Some(cell) = free else {
                    return;
                };
                // A reader that finds the new id finds none of the old counts.
                cell.endpoint.store(0, Ordering::Release);
                for kind in &cell.kinds {
                    kind.store(0, Ordering::Relaxed);
                }
                cell.errno.store(0, Ordering::Relaxed);
                cell.endpoint.store(own, Ordering::Release);
                cell
            }
        };
        let (kind, errno) = fault.kind();
        if let Some(count) = cell.kinds.get(kind) {
            let next = count.load(Ordering::Relaxed).saturating_add(1);
            count.store(next, Ordering::Relaxed);
        }
        if let Some(errno) = errno {
            cell.errno.store(errno, Ordering::Relaxed);
        }
    }

    /// The failures of `endpoint`.
    pub(crate) fn read(&self, endpoint: EndpointId) -> ControlSendFailures {
        let own = u64::from(endpoint.0).saturating_add(1);
        let mut cells = self.0.iter();
        let Some(cell) = cells.find(|cell| cell.endpoint.load(Ordering::Acquire) == own) else {
            return ControlSendFailures::default();
        };
        let mut kinds = [0; KINDS];
        for (read, kind) in kinds.iter_mut().zip(&cell.kinds) {
            *read = kind.load(Ordering::Relaxed);
        }
        let errno = cell.errno.load(Ordering::Relaxed);
        let [
            unreachable,
            address_unavailable,
            denied,
            too_large,
            no_buffers,
            no_room,
            other,
        ] = kinds;
        ControlSendFailures {
            unreachable,
            address_unavailable,
            denied,
            too_large,
            no_buffers,
            no_room,
            other,
            last_errno: (errno != 0).then_some(errno),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;

    /// Only an accepted REPLY ends the wait, which begins with the first REQUEST after it.
    #[test]
    fn the_wait_begins_with_the_first_request_after_a_reply() {
        let mut replies = Replies::default();
        replies.submitted(5);
        replies.submitted(7);
        assert_eq!((replies.oldest, replies.unanswered), (Some(5), 2));
        replies.answered(8);
        assert_eq!((replies.last, replies.oldest), (Some(8), None));
        replies.submitted(9);
        assert_eq!((replies.oldest, replies.unanswered), (Some(9), 1));
    }

    /// The image that waits for longest speaks for the path, and the last REPLY of any
    /// image stays when the images are gone.
    #[test]
    fn the_longest_wait_speaks_for_the_path() {
        let (mut one, mut other) = (Replies::default(), Replies::default());
        one.answered(3 * SECOND);
        one.submitted(4 * SECOND);
        other.submitted(SECOND);
        other.submitted(2 * SECOND);
        for images in [[one, other], [other, one]] {
            let cells = PathCells::default();
            let mut heard = Heard::default();
            for image in images {
                heard.add(image, false);
            }
            cells.tell(&heard, |oldest| oldest <= SECOND);
            let read = PathRead {
                last_reply: Some(3 * SECOND),
                unanswered: 2,
                silent: true,
                on_receive: false,
            };
            assert_eq!(cells.read(), read);
            cells.tell(&Heard::default(), |_| true);
            let gone = PathRead {
                last_reply: Some(3 * SECOND),
                ..PathRead::default()
            };
            assert_eq!(cells.read(), gone);
        }
    }

    /// Each endpoint has its own counts, by the kind of the error. An endpoint that is
    /// gone gives its place to the next.
    #[test]
    fn the_failures_are_counted_by_endpoint_and_error() {
        let faults = SendFaults::new(2);
        let [one, two, three] = [1, 2, 3].map(EndpointId);
        faults.note(
            one,
            Fault::Send(SendError::Unreachable { errno: 101 }),
            |_| true,
        );
        faults.note(one, Fault::NoRoom, |_| true);
        faults.note(two, Fault::Send(SendError::AddressUnavailable), |_| true);
        let of_one = ControlSendFailures {
            unreachable: 1,
            no_room: 1,
            last_errno: Some(101),
            ..ControlSendFailures::default()
        };
        assert_eq!(faults.read(one), of_one);
        assert_eq!(faults.read(two).address_unavailable, 1);
        faults.note(three, Fault::Other, |_| true);
        assert_eq!(faults.read(three), ControlSendFailures::default());
        faults.note(three, Fault::Other, |held| held == two);
        assert_eq!(faults.read(one), ControlSendFailures::default());
        assert_eq!(faults.read(three).other, 1);
        assert_eq!(faults.read(three).last_errno, None);
        assert_eq!(faults.read(two).address_unavailable, 1);
    }
}
