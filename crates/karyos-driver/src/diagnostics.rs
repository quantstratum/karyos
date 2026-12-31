// SPDX-License-Identifier: Apache-2.0

//! The driver's error log and loss report (`quantstratum-docs:
//! karyos/design/observability-and-tools.md`, "Error log" and "Loss
//! report"): the conductor turns refusals, faults and losses into records
//! on the control path. Data-path code never formats or writes one.

use karyos_sys::diag::{
    ErrorLog, ErrorLogReader, LossRecord, LossReport, LossReportReader, Reported,
};
use karyos_sys::host_clock::host_monotonic_ns;

use crate::counters::{DriverCounters, Event};
use crate::error::DriverError;

/// Error codes: a stable `u32` enum, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ErrorCode {
    /// A client sent a command or message that breaks the protocol.
    ClientProtocolViolation = 1,
    /// A connection's hello was refused.
    HelloRejected = 2,
    /// A client did not drain its admission messages within the fetch
    /// deadline.
    FetchDeadlineMissed = 3,
    /// A stream configuration was refused.
    StreamConfigRejected = 4,
    /// A client counter allocation was refused for lack of resources; the
    /// key is the client and the reason (1 client limit, 2 no free cell,
    /// 3 identities exhausted).
    CounterAllocationRefused = 5,
    /// The cleaner fell behind (phase 2).
    CleanerLag = 6,
    /// Two receive paths conflicted (phase 2).
    ReceiveConflict = 7,
    /// A stream's conflation feeder failed and the stream was ended with
    /// `ConflationFeederLost`; the key is the aggregate registration and the
    /// lane.
    ConflationFeederLost = 8,
    /// A guard word broke its encoding (`quantstratum-docs:
    /// karyos/design/guards-and-abort.md`, G2): the guard is treated as
    /// closed; the key is the guard id and the word.
    GuardWordCorrupt = 9,
    /// A guard walker was lapped, a broken invariant (it holds the
    /// retention floor): the outcome streams of the stream's handles were
    /// abandoned with an unknown lost count. The key is the stream id.
    GuardWalkerLapped = 10,
    /// A guard close took effect but sealing a stream it binds failed (a
    /// broken invariant); the walker's duty retries the claim abort. The
    /// key is the guard id.
    GuardSealFailed = 11,
    /// On the `etf` route, a drop report arrived after its entry was
    /// retired as sent (ADR-0109 point 7): nothing was resubmitted. The key
    /// is the aggregate registration and the report's time; the message
    /// names the lane.
    EtfLateDropReport = 12,
    /// A network endpoint failed for good, for example because a reset could
    /// not bind its address again (karyos#1567): its socket is closed, and
    /// the publications and subscriptions on it send and receive nothing
    /// there. The key is the endpoint's id; the message has the reason, the
    /// address it was opened for and how many held it, and whether they have to
    /// be added again: the driver replaces a control endpoint of multicast
    /// subscriptions by itself (karyos#1569, karyos#1695).
    EndpointFailed = 13,
    /// The sending or receiving half of a network endpoint stopped on a
    /// failure, for example because its socket was destroyed from outside
    /// (karyos#1572). The driver resets the endpoint, at most once per second
    /// and less often while the failure recurs; no longer once a network
    /// agent has failed or the network closes, and the message then says so.
    /// The key is the endpoint's id and the half, 1 for sending and 2 for
    /// receiving; the message has the address and the reason.
    EndpointHalfFailed = 14,
    /// A network agent failed or panicked (DN-9): the driver's network does
    /// nothing more. The key is the agent, 1 for the sender and 2 for the
    /// receiver.
    NetworkAgentFailed = 15,
    /// The backend of the network said that nothing is left to serve (ADR-0145
    /// rule 9): the driver entered its terminal state. The key is zero.
    BackendEnded = 16,
    /// A network endpoint had failed, and the agent of its other half did not
    /// give it back within the bound of the backend (ADR-0145 rule 6): the
    /// half can still be open. The record of
    /// [`EndpointFailed`](Self::EndpointFailed) has the first error. The key
    /// is the endpoint's id and the half, 1 for sending and 2 for receiving;
    /// the message has the bound.
    EndpointHalfOverdue = 17,
    /// A publisher on port 0 found its port taken by another socket at a reset
    /// and sends from a new one (karyos#1636). A receiver behind a firewall
    /// that lets only the old port through is lost later, as slow or by its
    /// timeout. The key is the endpoint's id and the new port; the message has
    /// both addresses.
    EndpointPortMoved = 18,
    /// Two redundant paths of a channel to a group are on one interface since an
    /// endpoint was reset, because an address moved, or the interface of a path is
    /// no longer known (karyos#1711). The paths stay and work, but one failure can
    /// stop both. The gauge `network channels with paths not apart` says how many
    /// channels are so now; an open endpoint stays on its interface until it is
    /// opened again. Each finding has a record of its own. The key is the channel,
    /// a publication's registration or a subscription's first endpoint and stream,
    /// and then its kind, 1 for a publication and 2 for a subscription, with the
    /// number of the finding in the bits from 8: 0 to 5 for a pair of paths, from 6
    /// for a path whose interface is not known. The upper 32 bits have the index of
    /// the shared interface, or 0. The message has the addresses of the paths and the
    /// interface.
    PathsNotApart = 19,
    /// The unicast control endpoint that multicast images send from had failed for
    /// good, and its recovery ended (ADR-0154). Either it works again at its
    /// address, or it did not come back within half of `image_liveness_timeout`:
    /// then the paths that sent from it are lost, and an image with no other path
    /// ended. New images use a control endpoint at a new port. The key is the id of
    /// the endpoint that failed and the result, 1 for one that is back and 2 for a
    /// lost one; the message has the address and the number of images that ended.
    ControlEndpointRecovery = 20,
    /// The controls of a path of a multicast channel with two or more entries in
    /// `paths` do not leave from a socket on its interface, or do so again (ADR-0158).
    /// Without the interface the path can seem to work over the link of another one. The
    /// gauge `network paths in a control fallback` says how many paths are so now. The key
    /// has the subscription, its first endpoint in the upper 32 bits and its stream in
    /// the lower ones, and then twice the place of the path in `paths`, plus 1 when it
    /// entered the state. The message has the reason.
    PathControlFallback = 21,
    /// A path of such a channel gets data, and none of its RTTM REQUESTs of the last
    /// `image_liveness_timeout` had a reply; or it has replies again. The routes to its
    /// address and the reverse path filter of the host are the first places to look at.
    /// The gauge `network paths without replies` says how many paths are so now. The key
    /// is that of [`PathControlFallback`](Self::PathControlFallback).
    PathWithoutReplies = 22,
}

/// The agent that reported an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ErrorSource {
    /// The driver conductor, admission included.
    Conductor = 1,
}

/// Loss kinds of the loss report: a stable `u16` enum, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum LossKind {
    /// A subscriber was overrun (`ReportLoss`). The configured policy is a
    /// `RejoinPolicyCode`, the applied one a `RejoinOutcomeCode` (for
    /// `replay`, its secondary's outcome) and the reason a
    /// `FallbackReasonCode`, 0 unless `replay` fell back.
    Overrun = 1,
    /// A required participant was lost. Its range is `[position,
    /// position)`, empty: the participant's position at the loss, with no
    /// data claimed lost.
    RequiredParticipantLost = 2,
    /// An incarnation was aborted by the `abort` policy.
    AbortedIncarnation = 3,
}

/// The loss record flag of a report the driver could not verify: its
/// participant had already ended (bit 0).
pub(crate) const LOSS_UNVERIFIED: u8 = 1;

/// A rejoin policy as a loss record carries it: the wire codes of
/// `LossPolicyCode`.
pub(crate) const fn policy_code(policy: karyos_sys::log_buffer::LossPolicy) -> u8 {
    match policy {
        karyos_sys::log_buffer::LossPolicy::Hold => 1,
        karyos_sys::log_buffer::LossPolicy::Continue => 2,
        karyos_sys::log_buffer::LossPolicy::Abort => 3,
    }
}

/// The error log and the loss report, written only by the conductor.
#[derive(Debug)]
pub(crate) struct Diagnostics {
    errors: ErrorLog,
    losses: LossReport,
}

impl Diagnostics {
    /// Both rings on the heap.
    pub(crate) fn new(config: &crate::DriverConfig) -> Result<Self, DriverError> {
        Ok(Self {
            errors: karyos_sys::diag::error_log(
                config.error_log_records,
                config.error_dedup_window,
            )
            .map_err(|_| DriverError::InvalidConfig)?,
            losses: karyos_sys::diag::loss_report(config.loss_report_records)
                .map_err(|_| DriverError::InvalidConfig)?,
        })
    }

    /// Both rings in driver-only shared regions (IPC mode), with fresh
    /// region ids.
    #[cfg(target_os = "linux")]
    pub(crate) fn new_in<T: crate::embedded::StreamTerms>(
        admission: &mut crate::admission::Admission<T>,
        config: &crate::DriverConfig,
    ) -> Result<Self, DriverError> {
        let (instance, errors) = admission.next_region()?;
        let (_, losses) = admission.next_region()?;
        Ok(Self {
            errors: karyos_sys::diag::error_log_in(
                instance,
                errors,
                config.error_log_records,
                config.error_dedup_window,
            )?,
            losses: karyos_sys::diag::loss_report_in(instance, losses, config.loss_report_records)?,
        })
    }

    /// Records an error now, deduplicated by `(code, key)`; counts an
    /// overwritten record.
    pub(crate) fn error(
        &mut self,
        counters: &mut DriverCounters,
        code: ErrorCode,
        key: [u64; 2],
        message: &str,
    ) {
        let reported = self.errors.report(
            host_monotonic_ns(),
            code as u32,
            ErrorSource::Conductor as u16,
            key,
            message,
        );
        match reported {
            Some(Reported::New {
                overwrote: true, ..
            }) => counters.add(Event::ErrorRecordsOverwritten, 1),
            Some(_) => {}
            // Sequences exhausted: the event cannot be recorded.
            None => counters.add(Event::ErrorEventsDropped, 1),
        }
    }

    /// Appends a loss record stamped now; counts an overwritten record.
    pub(crate) fn loss(&mut self, counters: &mut DriverCounters, record: LossRecord) {
        let record = LossRecord {
            time: host_monotonic_ns(),
            ..record
        };
        if self
            .losses
            .record(&record)
            .is_some_and(|appended| appended.overwrote.is_some())
        {
            counters.add(Event::LossRecordsOverwritten, 1);
        }
    }

    /// A reader of the error log.
    pub(crate) fn error_reader(&self) -> ErrorLogReader {
        self.errors.reader()
    }

    /// A reader of the loss report.
    pub(crate) fn loss_reader(&self) -> LossReportReader {
        self.losses.reader()
    }

    /// The error log's region, to grant it to tools; `None` on the heap.
    #[cfg(target_os = "linux")]
    pub(crate) fn error_region(&self) -> Option<&karyos_sys::ipc::Region> {
        self.errors.region()
    }

    /// The loss report's region, to grant it to tools; `None` on the heap.
    #[cfg(target_os = "linux")]
    pub(crate) fn loss_region(&self) -> Option<&karyos_sys::ipc::Region> {
        self.losses.region()
    }
}
