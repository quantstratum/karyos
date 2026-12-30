// SPDX-License-Identifier: Apache-2.0

//! A publication lane's header-only DATA frames (SPEC §6, item 4: idle
//! senders emit heartbeats; the frame table: a header-only DATA frame with
//! no payload is a heartbeat).
//!
//! An established single-path publication's lane that submitted no DATA
//! for `sender_heartbeat_interval` sends one at its next position, with
//! BEGIN and END and no EOS, and again every interval while it stays
//! idle; any DATA it submits restarts the wait. A receiver's image then
//! learns where the lane stands, so a lost tail shows as a hole it NAKs,
//! instead of waiting for liveness to retire the image. A removal's EOS
//! (`removal`) is the same frame with the EOS flag, and replaces the idle
//! heartbeat while the publication is removed. A lane whose guard does not
//! admit it sends neither (GC-6). A routed publication's lane sends the
//! same frame on every path that can send (karyos#834), and PATH_HB keeps
//! each path's binding live (redundant-paths.md RP-3).
//!
//! The frame goes past the lane sender, so what a send error does to the queue
//! is handled here (karyos#1677): the fault is cleared and counted, and the
//! frame is tried again after a pause, an interval for a heartbeat. It never
//! removes an optional destination: only the faults of DATA count toward that
//! limit (MD-12).

use std::num::NonZeroU16;

use karyos_io::backend::driver::TxHalf;
use karyos_io::backend::{
    Commit, FlushRequest, FlushStop, PendingCause, QueueError, SenderToken, TxFrame, TxOptions,
    TxQueueId,
};
use karyos_io::lanes::LaneGate;
use karyos_protocol::frame::{Flags, FrameType, HEADER_LENGTH, Lane, Word0};
use karyos_sys::term::TermCount;

use super::Outbound;
use crate::agents::alone::{Alone, Check, Fate, fate, said};
use crate::embedded::StreamTerms;

/// A header-only frame's length in bytes: the DATA header alone.
const HEADER: usize = 32;
const _: () = assert!(
    HEADER_LENGTH == 32,
    "a header-only frame is the 32-byte header"
);

/// What became of a header-only frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HeaderSent {
    /// Submitted.
    Submitted,
    /// The socket is full: it takes no other frame now either.
    Full,
    /// This one did not leave, but the next try can succeed, and another one
    /// could leave now: a lack of buffers, an interrupted call, or a peer's
    /// error that was reported instead of a send.
    Later,
    /// A send error faulted the queue, and the fault is cleared: the next try
    /// can succeed. The caller counts it and waits before that try, since the
    /// error may last (karyos#1677).
    Faulted,
    /// Only a reset of the endpoint brings the queue back.
    Lost,
    /// A guarded publication's frame may have left, now or before, so its close
    /// waits for a reset of the endpoint (karyos#1734).
    Uncertain,
    /// The guard kept it back: by its word, or by its lease.
    Withheld,
    /// Not sent for another reason.
    NotSent,
}

impl<T: StreamTerms> Outbound<T> {
    /// The idle heartbeats due at `now` of a single-path or
    /// multi-destination publication (a routed one has
    /// `serve_routed_heartbeats`): each lane idle for `interval`, with
    /// nothing staged or pending, sends one at its next position.
    /// None while the publication is removed (its EOS replaces them).
    /// Returns the heartbeats submitted; `None` only if their count
    /// overflowed, which at most four lanes cannot.
    pub(crate) fn serve_heartbeats<X: TxHalf>(
        &mut self,
        tx: &mut X,
        now: u64,
        interval: u64,
    ) -> Option<u32> {
        if self.fanout.is_some() {
            return self.serve_fanout_heartbeats(tx, now, interval);
        }
        if self.removing() {
            return Some(0);
        }
        let mut sent = 0u32;
        for lane in 0..self.readers.len() {
            let busy = self
                .tracks
                .get(lane)
                .is_none_or(|track| !track.staged.is_empty())
                || self.sender.pending(lane).unwrap_or(0) > 0;
            let Some(since) = self.idle_since.get_mut(lane) else {
                continue;
            };
            if busy {
                *since = Some(now);
                continue;
            }
            let since = *since.get_or_insert(now);
            if now.checked_sub(since).is_none_or(|idle| idle < interval) {
                continue;
            }
            if self
                .guard
                .as_deref_mut()
                .is_some_and(|guard| !LaneGate::admits(guard, lane))
            {
                continue;
            }
            let Some(position) = self.readers.get(lane).map(|reader| reader.position()) else {
                continue;
            };
            let result = self.write_heartbeat(tx, lane, position, false);
            // After a send error too the next one is due an interval later.
            if matches!(result, HeaderSent::Submitted | HeaderSent::Faulted)
                && let Some(slot) = self.idle_since.get_mut(lane)
            {
                *slot = Some(now);
            }
            if result == HeaderSent::Submitted {
                sent = sent.checked_add(1)?;
            }
        }
        Some(sent)
    }

    /// Claims, writes and flushes a header-only DATA frame of `lane` at
    /// `position`, with the EOS flag when `eos` (a removal's EOS, §7) or
    /// without it (an idle heartbeat, SPEC §6). Not taken now, it is dropped:
    /// the caller sends it again at its next cadence. The lane's guard is asked
    /// at the flush, and the caller asks it as of this cycle before, so that
    /// nothing is written for a lane that is closed already.
    pub(super) fn write_heartbeat<X: TxHalf>(
        &mut self,
        tx: &mut X,
        lane: usize,
        position: u64,
        eos: bool,
    ) -> HeaderSent {
        let Some(queue) = self.queues.get(lane).copied() else {
            return HeaderSent::NotSent;
        };
        let sent = self.write_heartbeat_on(tx, (queue, 0), lane, position, eos);
        if matches!(sent, HeaderSent::Lost | HeaderSent::Uncertain) && !self.needs_reset {
            self.counters.bump(|c| &mut c.send_faults, 1);
            self.needs_reset = true;
        }
        if sent == HeaderSent::Faulted {
            self.counters.bump(|c| &mut c.send_faults, 1);
        }
        sent
    }

    /// [`Outbound::write_heartbeat`] on `queue`, a queue of `tx`: the
    /// lane's own, or on redundant paths the one of `route`, or over several
    /// destinations the one of the destination whose seat that is.
    pub(super) fn write_heartbeat_on<X: TxHalf>(
        &mut self,
        tx: &mut X,
        (queue, route): (TxQueueId, usize),
        lane: usize,
        position: u64,
        eos: bool,
    ) -> HeaderSent {
        let doubt = self.guard.as_deref();
        if doubt.is_some_and(|guard| guard.in_doubt(lane, route)) {
            return HeaderSent::Uncertain;
        }
        let Some(reader) = self.readers.get(lane) else {
            return HeaderSent::NotSent;
        };
        let config = reader.subscription().buffer().config();
        let term_length = u64::from(config.term_length.get());
        let Some((count, offset)) = position
            .checked_div(term_length)
            .and_then(|count| u32::try_from(count).ok())
            .zip(position.checked_rem(term_length))
            .and_then(|(count, offset)| Some((count, i32::try_from(offset).ok()?)))
        else {
            return HeaderSent::NotSent;
        };
        let Ok(lane_id) = u8::try_from(lane)
            .map_err(drop)
            .and_then(|lane| Lane::try_new(lane).map_err(drop))
        else {
            return HeaderSent::NotSent;
        };
        let Ok(length) = i32::try_from(HEADER_LENGTH) else {
            return HeaderSent::NotSent;
        };
        let header = HEADER;
        let mut bytes = [0u8; HEADER];
        let word0 = Word0::new(
            length,
            Flags::new(true, true, eos, false, lane_id),
            FrameType::Data,
        );
        let Ok(count) = TermCount::try_new(count) else {
            return HeaderSent::NotSent;
        };
        let term_id = config.initial_term_id.advanced_by(count).get();
        for (at, field) in [
            (0, word0.pack().to_le_bytes().as_slice()),
            (8, offset.to_le_bytes().as_slice()),
            (12, config.session_id.to_le_bytes().as_slice()),
            (16, config.stream_id.to_le_bytes().as_slice()),
            (20, term_id.to_le_bytes().as_slice()),
        ] {
            if let Some(target) = bytes.get_mut(at..at + field.len()) {
                target.copy_from_slice(field);
            }
        }
        // An authenticated lane's heartbeat is sealed like its DATA, under
        // a fresh envelope sequence; without a session key none leaves.
        // Nor does one leave an admission-pending publication.
        if !self.auth_ready() || self.admission_pending() {
            return HeaderSent::NotSent;
        }
        let Ok(mut frame) = tx.claim_tx(queue, header + self.auth.envelope()) else {
            // Its lane is idle, so no flush of DATA tells it (karyos#1669).
            return if crate::agents::only_reset_clears(tx, queue) {
                HeaderSent::Lost
            } else {
                HeaderSent::NotSent
            };
        };
        let Some(target) = frame.bytes_mut().get_mut(..header) else {
            return HeaderSent::NotSent;
        };
        target.copy_from_slice(&bytes);
        let Some(len) = self.auth.seal(frame.bytes_mut(), header) else {
            return HeaderSent::NotSent;
        };
        let Ok(ticket) = frame.commit(Commit {
            len,
            token: SenderToken::new(0),
            options: TxOptions::none(),
        }) else {
            return HeaderSent::NotSent;
        };
        let guarded = self.guard.is_some();
        let mut gate = Alone::new(self.guard.as_deref_mut(), Check::Lane(lane));
        let flushed = tx.flush(
            FlushRequest {
                queue,
                max_datagrams: NonZeroU16::MIN,
                max_bytes: u32::MAX,
            },
            &mut gate,
            &mut self.report,
        );
        let permitted = gate.permitted();
        let fate = if guarded {
            fate(&mut self.report, ticket, permitted)
        } else if said(&mut self.report).submitted {
            Fate::Submitted
        } else {
            Fate::Unreported
        };
        if fate == Fate::Submitted {
            return HeaderSent::Submitted;
        }
        // Not taken now: dropped, and sent again at the next cadence.
        let _ = tx.cancel_pending(queue, &mut self.report);
        while self.report.pop_front().is_some() {}
        if let (Fate::Uncertain { defied }, Some(guard)) = (fate, self.guard.as_deref_mut()) {
            guard.header_uncertain(lane, route, defied);
            return HeaderSent::Uncertain;
        }
        if fate == Fate::Pending(PendingCause::GateDenied) {
            return HeaderSent::Withheld;
        }
        match flushed.stop {
            FlushStop::WouldBlock => HeaderSent::Full,
            FlushStop::NoBuffers | FlushStop::Interrupted | FlushStop::PeerError => {
                HeaderSent::Later
            }
            // The lane sender did not see this fault, so no control path
            // retries the queue. Left there, it would stop every flush until
            // the lane's next DATA met it (karyos#1677).
            FlushStop::Faulted(_) => match tx.retry_queue(queue) {
                Ok(()) => HeaderSent::Faulted,
                Err(QueueError::NeedsReset) => HeaderSent::Lost,
                Err(_) => HeaderSent::NotSent,
            },
            // A late fault with a slot still free: the claim did not tell it.
            FlushStop::Queue(QueueError::NeedsReset) => HeaderSent::Lost,
            _ => HeaderSent::NotSent,
        }
    }
}

#[cfg(test)]
mod tests;
