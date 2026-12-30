// SPDX-License-Identifier: Apache-2.0

//! Trace context, bounded journals, clock calibration and HDR aggregation
//! (the planned scope from `quantstratum-docs: karyos/SPEC.md` §14).
//!
//! Implemented so far: the trace observation record (`record`) and a typed
//! trace journal over the bounded record journal (`journal`), as designed in
//! `quantstratum-docs: karyos/design/trace-records.md`; loss attribution to traces in one journal
//! (`attribution`), as designed in `quantstratum-docs: karyos/design/trace-attribution.md`; and
//! the sampling policy (`sampling`), as designed in
//! `quantstratum-docs: karyos/design/trace-sampling.md`; and the report
//! (`report`) over journal sources (`source`), the in-process collector or
//! a tool's reader of the driver's trace mirror, as designed in
//! `quantstratum-docs: karyos/design/trace-tool.md`; and clock calibration
//! ([`clocks`], [`calibrate`]) and latency histograms ([`histogram`]).
//! Seals for long-running journals do not exist yet.
//!
//! # Support
//!
//! Published to crates.io for its first consumer, the analysis engine of
//! karyos-insights (ADR-0068, INS-Q4; karyos#997). Its public analysis
//! surface is **supported in alpha**, on the same terms as the `karyos`
//! facade, `karyos-client` and `karyos-archive` (alpha releases may still
//! break it, and say so in their release notes):
//!
//! - the report: [`report`], with [`TraceReport`], [`TraceAnswer`],
//!   [`PublicationSummary`], [`PublicationKey`], [`JournalClock`],
//!   [`JournalId`], [`HeldMessage`] and [`HistogramConfig`];
//! - journal sources: [`source`], with the [`JournalSource`] contract,
//!   [`SourceState`] and [`SourceLosses`];
//! - histograms: [`histogram`], with [`Histogram`], [`HistogramCounts`],
//!   [`SideCounts`], [`Quantile`] and [`HistogramError`];
//! - clock calibration: [`clocks`], with [`Calibration`], [`latency`],
//!   [`Latency`], [`ClockKey`], [`Observation`], [`CalibrationError`] and
//!   [`Unavailable`];
//! - and the types those signatures name: [`TraceError`], [`Verdict`],
//!   [`AttributionConfig`], [`ClockProvenance`], [`Collected`],
//!   [`ObserverId`] and the record types of [`record`] a source yields;
//! - the two decoders of a journal record, [`decode_record`] and the
//!   lossless [`decode_record_with_sampling`], which returns a layout
//!   version 5 declaration, with the types that declaration names:
//!   [`PublishSampling`], [`SamplingClass`] and [`Sampling`] (ADR-0138,
//!   decision 8; karyos#1460). A declaration is the publisher's claim: a
//!   consumer applies the consumer rule of that ADR before it reports a
//!   policy;
//! - the journal types those signatures carry, re-exported from
//!   `karyos-protocol` so a crate that depends only on `karyos-trace` can
//!   implement [`JournalSource`]: [`Stamp`] (the collection stamp of
//!   [`Collected::Record`]), [`DropRange`] (the loss ranges of
//!   [`SourceLosses::ranges`]) and [`JournalError`] (the cause carried by
//!   [`TraceError::Journal`]). Build a [`Stamp`] or a [`DropRange`] with a
//!   struct literal that names every field, never from `Default` with
//!   fields assigned afterwards: a field added in a later alpha then fails
//!   to compile instead of reaching a report as a fabricated zero.
//! - the registration types those signatures carry, re-exported from
//!   `karyos-protocol` so a crate that depends only on `karyos-trace` can
//!   register every journal exactly (decided for karyos#1349 on the
//!   precedent of karyos#1305: they are part of the supported surface):
//!   [`NetSide`], the side of a network journal in
//!   [`TraceReport::add_network_source`] and [`TraceReport::add_network`],
//!   built by naming its variant ([`NetSide::Sender`] or
//!   [`NetSide::Receiver`]); [`Lane`], the lane of
//!   [`TraceReport::add_subscriber`],
//!   [`TraceReport::add_subscriber_source`] and
//!   [`TraceReport::out_of_scope`], built with [`Lane::ZERO`] or
//!   [`Lane::try_new`]; and [`LayoutError`], the refusal of
//!   [`Lane::try_new`], which is always [`LayoutError::InvalidLane`]
//!   there.
//!
//! Everything else is internal and unstable in alpha, with no
//! compatibility promise: the writers, collectors and journals
//! ([`journal`]), the trace agents ([`agent`], [`network_agent`]),
//! sampling ([`sampling`] beyond the [`Sampling`] policy), the version 5
//! instrumentation ([`TraceAgent::new_with_sampling_evidence`], its counts,
//! [`encode_publish_record_with_sampling`],
//! [`TraceWriter::record_publish_with_sampling`] and
//! [`SamplingTraceCollector`]), id sources ([`ids`]), trace clocks
//! ([`trace_clock`]), the realtime evidence, which has no producer yet
//! ([`clocks::realtime`], karyos#1726), and the attributor's own state ([`attribution`]
//! beyond [`Verdict`] and [`AttributionConfig`]). The C ABI of
//! `karyos-ffi` keeps its own `0.y.z` rule.

pub mod agent;
pub mod attribution;
pub mod calibrate;
pub mod clocks;
pub mod error;
pub mod histogram;
pub mod ids;
pub mod journal;
pub mod network_agent;
pub mod record;
pub mod report;
pub mod sampling;
pub mod source;
pub mod stream;
pub mod trace_clock;

pub use agent::{
    AgentCounter, AgentCounts, SamplingEvidenceCounter, SamplingEvidenceCounts, TraceAgent,
};
pub use attribution::{AttributionConfig, Attributor, HeldRange, Observed, Verdict, combine};
pub use clocks::{
    Calibration, CalibrationError, ClockKey, Latency, Observation, Unavailable, latency,
};
pub use error::TraceError;
pub use histogram::{Histogram, HistogramCounts, HistogramError, Quantile, SideCounts};
pub use ids::{BufferedIds, OsRandom, RandomSource};
pub use journal::{
    ApplicationContext, ApplicationPoint, Collected, CollectedWithSampling, ObserverId,
    SamplingTraceCollector, TraceCollector, TraceWriter, trace_journal, trace_writer,
};
pub use karyos_protocol::LayoutError;
pub use karyos_protocol::frame::Lane;
pub use karyos_protocol::journal::{DropRange, JournalError, Stamp};
pub use karyos_protocol::trace_hook::NetSide;
pub use network_agent::{NetworkCounter, NetworkCounts, NetworkTraceAgent};
pub use record::{
    MAX_LANE, MAX_METADATA, Metadata, NetworkPath, OBSERVATION_WORDS, ObservedTime, PacketId,
    Point, PublicationId, PublishSampling, RECORD_VERSION, RECORD_VERSION_1, RECORD_VERSION_2,
    RECORD_VERSION_4, RECORD_VERSION_5, RECORD_WORDS, SamplingClass, SubscriberId, TraceIds,
    TraceRecord, Value, decode_record, decode_record_with_sampling,
    encode_publish_record_with_sampling, encode_record,
};
pub use report::{
    HeldMessage, HistogramConfig, JournalClock, JournalId, PublicationKey, PublicationSummary,
    TraceAnswer, TraceReport,
};
pub use sampling::{Decision, IdSource, Sampler, Sampling};
pub use source::{JournalSource, SourceLosses, SourceState};
pub use trace_clock::{ClockProvenance, HostMonotonicClock, MonotonicClock, TraceClock};

/// The counting allocator, so unit tests can prove a call allocates nothing
/// (`karyos_sys::alloc_count`).
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;
