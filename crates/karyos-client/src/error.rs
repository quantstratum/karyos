// SPDX-License-Identifier: Apache-2.0

//! Errors of the client API.

use karyos_sys::conflation::ConflationError;
use karyos_sys::error::{LayoutError, SysError};
use karyos_sys::outcome_ring::OutcomeError;
use thiserror::Error;

/// Errors returned by publications and subscriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The message exceeds the publication's maximum message length.
    #[error("message of {length} bytes exceeds the maximum of {max}")]
    MessageTooLarge {
        /// The message length.
        length: u32,
        /// The maximum message length.
        max: u32,
    },
    /// An application message must carry at least one byte.
    #[error("empty application message")]
    EmptyMessage,
    /// A mapping starting at `base` could report a stream position at or
    /// above `2^63` (`quantstratum-docs: karyos/design/mapping-generations.md`).
    #[error("a mapping starting at {base} exceeds the stream position range")]
    PositionsExhausted {
        /// The rejected base.
        base: u64,
    },
    /// The subscription was closed by its rejoin policy after an overrun
    /// (`quantstratum-docs: karyos/design/rejoin-policies.md`): it takes no
    /// generation link.
    #[error("the subscription was closed by its rejoin policy")]
    ClosedByOverrun,
    /// A conflated publication rejected its key or value size.
    #[error(transparent)]
    Conflation(#[from] ConflationError),
    /// The driver faulted this guarded handle's outcome stream: it wrote
    /// the final `OutcomesLost` record, so outstanding reservations can no
    /// longer be resolved. The handle is terminal; take a new one
    /// (`quantstratum-docs: karyos/design/guards-and-abort.md`, G5).
    #[error("the guarded publication's outcomes were lost; the handle is terminal")]
    OutcomesLost,
    /// A guarded publication's outcome ring is invalid or corrupt
    /// (`quantstratum-docs: karyos/design/guards-and-abort.md`, G5).
    #[error(transparent)]
    Outcomes(#[from] OutcomeError),
    /// A timed send was refused before reservation
    /// (`quantstratum-docs: karyos/design/timed-tx.md`, section 7): a
    /// requested time below the lane's last accepted one (times within a
    /// timed lane never go backwards), a plain offer or claim on a timed
    /// lane, a timed offer on a lane that is not timed, or a clock domain
    /// this host does not have.
    #[error("invalid schedule: {reason}")]
    InvalidSchedule {
        /// What is wrong.
        reason: &'static str,
    },
    /// A trace extension a [`crate::MessageTrace`] refuses at construction
    /// (karyos#1463): undefined extension flags, a zero trace id (an
    /// extension's presence means the message is traced, and a zero trace
    /// id is defined as no context), a zero message id, or a span that is
    /// its own parent.
    #[error("invalid trace extension: {reason}")]
    InvalidTrace {
        /// What is wrong.
        reason: &'static str,
    },
    /// The requested time is beyond the publication's `max_horizon`.
    #[error("requested time {tx_time} is beyond the horizon {limit}")]
    ScheduleTooFar {
        /// The requested time.
        tx_time: u64,
        /// The latest time accepted now.
        limit: u64,
    },
    /// A deadline sum (`now + max_horizon`, `tx_time + lateness_tolerance`)
    /// overflows the time type: refused, never wrapped.
    #[error("a schedule deadline overflows the time type")]
    ScheduleOverflow,
    /// A lower layer failed.
    #[error(transparent)]
    Sys(SysError),
    /// The facade's context is not usable (`client::ContextBuilder::build`).
    #[error("invalid context: {reason}")]
    InvalidContext {
        /// What is wrong.
        reason: &'static str,
    },
    /// A subscription's options do not fit its channel
    /// (`client::SubscriptionOptions`): a snapshot rejoin policy, or a
    /// replay whose secondary is one, on a network subscription, whose
    /// several images cannot share one snapshot source.
    #[error("invalid subscription options: {reason}")]
    InvalidOptions {
        /// What is wrong.
        reason: &'static str,
    },
    /// [`Client::add_counter`](crate::Client::add_counter): this client
    /// already holds a live application counter of the same label and
    /// kind. Its export would repeat one series, which Prometheus refuses
    /// (R-CORE-3).
    #[error("an application counter of this label and kind is already registered")]
    DuplicateCounter,
    /// [`Client::add_trace_point`](crate::Client::add_trace_point): this
    /// client already holds a live trace point of the same label (R-CORE-1).
    #[error("a trace point of this label is already registered")]
    DuplicateTracePoint,
    /// [`Client::add_trace_point`](crate::Client::add_trace_point): the
    /// label is empty, longer than 64 bytes or holds a control character;
    /// nothing was requested and nothing is truncated.
    #[error("the label is empty, too long or holds a control character")]
    InvalidLabel,
    /// `Client::connect` needs the driver's directory.
    #[error("the context names no driver directory")]
    NoDirectory,
    /// Attaching to the driver, or taking a grant from it, failed.
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Attach(#[from] crate::ipc::AttachError),
    /// A request could not be submitted.
    #[error(transparent)]
    Conductor(#[from] crate::conductor::ConductorError),
    /// A request did not complete within the context's timeout. What its
    /// late answer grants is released when it arrives
    /// (`Client::late_grants_released`).
    #[error("the driver did not answer in time")]
    Timeout,
    /// The driver does not serve this channel on this connection: a
    /// network channel on a driver with no network, or a feature not wired
    /// yet.
    #[error("the driver does not serve this channel (detail {detail})")]
    UnsupportedChannel {
        /// The refusal's detail.
        detail: u64,
    },
    /// The driver refused the request.
    #[error("the driver refused the request ({code:?}, detail {detail})")]
    Refused {
        /// Why.
        code: karyos_protocol::cnc::ErrorCode,
        /// The refusal's detail.
        detail: u64,
    },
    /// A request ended without a usable answer: the driver was lost, or it
    /// answered with a grant of another kind.
    #[error("the request ended without a usable answer")]
    Unknown,
    /// A conflated view closed for good (SPEC.md §7.1): its table published
    /// a terminal invalidation.
    #[error(transparent)]
    ViewClosed(#[from] crate::conflated_subscription::ViewClosed),
    /// Driver events were lost, so a network subscription can no longer
    /// know its images: it is closed.
    #[error("driver events were lost; the subscription is closed")]
    EventsLost,
}

impl From<SysError> for ClientError {
    fn from(error: SysError) -> Self {
        match error {
            SysError::EmptyMessage => Self::EmptyMessage,
            SysError::Layout(LayoutError::MessageTooLarge { length, max }) => {
                Self::MessageTooLarge { length, max }
            }
            SysError::Schedule(karyos_sys::schedule_ring::ScheduleError::NotScheduled) => {
                Self::InvalidSchedule {
                    reason: "a timed lane takes timed offers only, and only a timed lane does",
                }
            }
            SysError::Schedule(karyos_sys::schedule_ring::ScheduleError::Backwards) => {
                Self::InvalidSchedule {
                    reason: "a requested time below the lane's last",
                }
            }
            other => Self::Sys(other),
        }
    }
}

impl ClientError {
    /// Whether the driver takes this refusal for one that can pass: its network
    /// is busy, and a retry can succeed a little later (karyos#1578).
    ///
    /// So it is, for example, while the endpoint at the address closes after a
    /// removal or a failure, or opens again after a reset, and while a command ring
    /// of a network agent is full. There are other causes, such as an earlier
    /// publication with the same stream and session id on an overlapping path.
    ///
    /// `true` does not say that no other program holds the port. One that took it
    /// while the endpoint closed or was reset can look for a short time like the
    /// driver's own socket, and the refusal can have the mark: after a removal for
    /// up to one second. Once the driver has forgotten that closing, the
    /// address collision alone no longer earns the mark.
    ///
    /// `false` says only that the refusal is not this one: with
    /// `ResourcesUnavailable` it can be a port that another program holds, but
    /// also a full table or a removed publication that still lingers.
    #[must_use]
    pub fn is_network_busy(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                code: karyos_protocol::cnc::ErrorCode::ResourcesUnavailable,
                detail,
            } if detail >> 56 == 4
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        reason = "tests, as ADR-0007 allows"
    )]

    use karyos_protocol::cnc::ErrorCode;

    use super::ClientError;

    /// karyos#1578: `is_network_busy` returns true only when code is
    /// `ResourcesUnavailable` and the detail's top byte is 4.
    #[test]
    fn is_network_busy_checks_code_and_top_byte() {
        let stream_id = 42u64;

        // Top byte 4 + ResourcesUnavailable → busy.
        assert!(
            ClientError::Refused {
                code: ErrorCode::ResourcesUnavailable,
                detail: (4u64 << 56) | stream_id,
            }
            .is_network_busy()
        );

        // Top byte 0 + ResourcesUnavailable → not busy (another program holds the port).
        assert!(
            !ClientError::Refused {
                code: ErrorCode::ResourcesUnavailable,
                detail: stream_id,
            }
            .is_network_busy()
        );

        // Top byte 1 is an endpoint-capacity discriminant, not NetworkBusy.
        assert!(
            !ClientError::Refused {
                code: ErrorCode::ResourcesUnavailable,
                detail: (1u64 << 56) | stream_id,
            }
            .is_network_busy()
        );

        // Wrong code even with top byte 4.
        assert!(
            !ClientError::Refused {
                code: ErrorCode::LaneMismatch,
                detail: (4u64 << 56) | stream_id,
            }
            .is_network_busy()
        );

        // Non-Refused variants are never busy.
        assert!(!ClientError::InvalidSchedule { reason: "test" }.is_network_busy());
    }
}
