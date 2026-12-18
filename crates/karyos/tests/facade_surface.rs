// SPDX-License-Identifier: Apache-2.0

//! A crate on the `karyos` facade alone names every type the facade's
//! top-level signatures name (karyos#1357). This file names no path of
//! `karyos-client`, `karyos-sys` or `karyos-protocol`: it compiles only
//! while the facade exports those types, and
//! `crates/karyos-tools/tests/supported_paths.rs` fails if a word of it
//! is another Karyos crate.
//!
//! `scripts/check-facade-surface.py` keeps the list complete. This file
//! holds the other half: that each exported name is the type the
//! signature uses, by passing values through the signatures themselves.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos::embedded::{
    ClientConcurrentClaim, ClientConcurrentPublication, CommitOutcome, ConcurrentClaimOutcome,
    ConcurrentOfferOutcome,
};
use karyos::{
    Aborted, Client, ClientError, ConductorError, Connection, ErrorCode, GapReason, HeapTerms,
    ImageChange, JoinLoss, Lane, LayoutError, MergeError, MessageInfo, MessageLength, MessageTrace,
    NotRejoinable, OfferError, OfferOptions, OutcomeError, OutcomeKind, OutcomeRecord, PollSummary,
    ProtocolError, Publication, PublicationIdentity, PublicationRoles, RejoinOutcome,
    RejoiningSubscription, Replay, ReplayFallbackReason, ReplayProvider, ReplayRequest,
    ReplayStatus, ReplayStop, ReplayTargetSubscriber, ReplayUnavailable, Roles, ScheduleError,
    Secondary, SecondaryOutcome, SharedTerms, SkipReason, Skipped, StreamId, Subscription,
    SysError, TermBytes, TraceExtension, TracePointHandle, UnknownCode,
};

/// A provider with no Archive behind it: it records what it was asked
/// and answers that no recording exists.
#[derive(Default)]
struct NoArchive {
    asked: Vec<ReplayRequest>,
    cancelled: bool,
}

/// For a subscription in process, whose terms are the default.
impl ReplayProvider for NoArchive {
    fn replay(&mut self, request: &ReplayRequest) -> ReplayStatus {
        self.asked.push(*request);
        ReplayStatus::Unavailable(ReplayUnavailable::NoRecording)
    }

    fn cancel(&mut self) {
        self.cancelled = true;
    }
}

/// For a subscription of a client of a driver in another process.
impl ReplayProvider<SharedTerms> for NoArchive {
    fn replay(&mut self, request: &ReplayRequest) -> ReplayStatus<SharedTerms> {
        self.asked.push(*request);
        ReplayStatus::Unavailable(ReplayUnavailable::Refused)
    }

    fn cancel(&mut self) {
        self.cancelled = true;
    }
}

/// A replay provider is implemented, asked and cancelled by name, for
/// both term storages.
#[test]
fn a_replay_provider_is_implemented_through_the_facade() {
    let source = PublicationIdentity {
        registration: 7,
        stream_id: 1001,
        session_id: 3,
        ..PublicationIdentity::default()
    };
    let request = ReplayRequest::new(source, 64, 128);

    let mut provider = NoArchive::default();
    let in_process: &mut dyn ReplayProvider<HeapTerms> = &mut provider;
    let reason = match in_process.replay(&request) {
        ReplayStatus::Unavailable(reason) => reason,
        other => panic!("not unavailable: {other:?}"),
    };
    assert_eq!(reason, ReplayUnavailable::NoRecording);
    assert_eq!(
        ReplayFallbackReason::from(reason),
        ReplayFallbackReason::NoRecording
    );

    let remote: &mut dyn ReplayProvider<SharedTerms> = &mut provider;
    assert!(matches!(
        remote.replay(&request),
        ReplayStatus::Unavailable(ReplayUnavailable::Refused)
    ));
    remote.cancel();
    assert!(provider.cancelled);
    assert_eq!(provider.asked, [request, request]);
    assert_eq!(
        provider.asked.first().map(|asked| asked.source),
        Some(source)
    );
}

/// What a poll reports beside its messages, by name: a skipped range with
/// its reason, and how a rejoin went.
#[test]
fn a_polls_loss_reports_are_named_through_the_facade() {
    let mut summary = PollSummary::default();
    summary.skipped = Some(Skipped::new(
        192,
        32,
        SkipReason::LocalGap(GapReason::ReorderExpired),
    ));
    summary.rejoin = Some(RejoinOutcome::ReplayFallback {
        reason: ReplayFallbackReason::RetentionShort,
        secondary: SecondaryOutcome::ResumedAtHead,
    });

    let skipped: Skipped = summary.skipped.unwrap();
    assert_eq!((skipped.position, skipped.extent), (192, 32));
    let gap = match skipped.reason {
        SkipReason::LocalGap(gap) => gap,
        other => panic!("not a local gap: {other:?}"),
    };
    assert_eq!(gap, GapReason::ReorderExpired);
    assert_eq!(GapReason::from_code(gap.code()), Some(gap));

    let rejoin: RejoinOutcome = summary.rejoin.unwrap();
    assert!(matches!(
        rejoin,
        RejoinOutcome::ReplayFallback {
            reason: ReplayFallbackReason::RetentionShort,
            secondary: SecondaryOutcome::ResumedAtHead,
        }
    ));

    let loss = JoinLoss::new(64, 256);
    assert_eq!((loss.from, loss.to), (64, 256));

    summary.aborted = Some(Aborted::new(256, 64));
    let aborted: Aborted = summary.aborted.unwrap();
    assert_eq!((aborted.position, aborted.extent), (256, 64));
}

/// The payloads of the client's errors, by name.
#[test]
fn the_payloads_of_the_clients_errors_are_named_through_the_facade() {
    let refused: LayoutError = Lane::try_new(9).unwrap_err();
    assert_eq!(refused, LayoutError::InvalidLane { lane: 9 });
    let sys: SysError = refused.into();
    assert_eq!(sys, SysError::Layout(LayoutError::InvalidLane { lane: 9 }));
    assert_eq!(ClientError::from(sys), ClientError::Sys(sys));

    let scheduled: SysError = ScheduleError::Full.into();
    assert_eq!(scheduled, SysError::Schedule(ScheduleError::Full));

    let outcomes: ClientError = OutcomeError::Exhausted.into();
    assert_eq!(outcomes, ClientError::Outcomes(OutcomeError::Exhausted));

    let conductor: karyos::Error = ConductorError::Full.into();
    assert_eq!(conductor, karyos::Error::Conductor(ConductorError::Full));

    let refused = ClientError::Refused {
        code: ErrorCode::ResourcesUnavailable,
        detail: 0,
    };
    let code = match refused {
        ClientError::Refused { code, .. } => code,
        other => panic!("not a refusal: {other:?}"),
    };
    assert_eq!(unknown(code), None);
}

/// The code of a refusal this client does not know.
fn unknown(code: ErrorCode) -> Option<u64> {
    match code {
        ErrorCode::Unknown(code) => {
            let code: UnknownCode = code;
            Some(code.get())
        }
        _ => None,
    }
}

/// Why an attach failed, by name.
#[cfg(target_os = "linux")]
#[test]
fn an_attach_failure_is_named_through_the_facade() {
    use karyos::AttachError;

    let failed: ClientError = AttachError::Timeout.into();
    assert_eq!(failed, ClientError::Attach(AttachError::Timeout));
    assert!(matches!(
        AttachError::from(SysError::EmptyMessage),
        AttachError::Sys(SysError::EmptyMessage)
    ));
}

/// A delivery outcome and a trace context, by name.
#[test]
fn an_outcome_record_and_a_trace_context_are_named_through_the_facade() {
    let record = OutcomeRecord {
        kind: OutcomeKind::Submitted,
        lane: 0,
        receiver: 0,
        incarnation: 1,
        start: 0,
        end: 64,
        epoch: 0,
        reason: 0,
        lost: 0,
    };
    assert!(!record.kind.is_range());
    assert!(OutcomeKind::Range.is_range());

    let context = TraceExtension {
        trace_id: [1, 2],
        span_id: 3,
        ..TraceExtension::default()
    };
    let mut bytes = [0u8; 64];
    context.encode(&mut bytes).unwrap();
    assert_eq!(TraceExtension::decode(&bytes), Ok(context));
    let short: Result<TraceExtension, ProtocolError> = TraceExtension::decode(&bytes[..4]);
    assert!(short.is_err());
}

/// A validated message trace and the options that carry it, by name
/// (karyos#1463): construction refuses what the design defines as never
/// legitimate, and the accepted value keeps its extension exactly.
#[test]
fn a_message_trace_is_named_through_the_facade() {
    let context = TraceExtension {
        trace_id: [1, 2],
        span_id: 3,
        parent_span_id: 0,
        message_id: 1,
        ..TraceExtension::default()
    };
    let trace = MessageTrace::try_new(context).unwrap();
    assert_eq!(trace.extension(), context);
    let options = OfferOptions::new().with_reserved_value(7).with_trace(trace);
    assert_eq!(options.trace, Some(trace));
    assert_eq!(options.reserved_value, 7);

    let zero_trace = TraceExtension {
        trace_id: [0, 0],
        message_id: 1,
        ..TraceExtension::default()
    };
    assert!(matches!(
        MessageTrace::try_new(zero_trace),
        Err(ClientError::InvalidTrace { .. })
    ));
}

/// A traced offer and claim, by name; compiling is the test.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a publication of a running driver"
)]
fn a_traced_write_through_the_facade<T: TermBytes>(
    publication: &mut Publication<T>,
    options: OfferOptions,
) -> Result<(), OfferError> {
    let _accepted = publication.offer_on_with(Lane::ZERO, b"order", options)?;
    let mut claim =
        publication.try_claim_on_with(Lane::ZERO, MessageLength::try_new(8)?, options)?;
    claim.payload().fill(0);
    let _accepted = claim.commit()?;
    Ok(())
}

/// The borrowed roles of a publication, by name.
#[test]
fn a_publications_borrowed_roles_are_named_through_the_facade() {
    let roles = PublicationRoles {
        strategy: karyos::Strategy::Min,
        required: vec![11, 12],
        tags: vec![(11, 1)],
    };
    let borrowed: Roles<'_> = roles.roles();
    assert_eq!(borrowed.required, [11, 12]);
    assert_eq!(borrowed.tags, [(11, 1)]);
}

/// The handles of a client whose handles keep their terms in `T`.
type Handles<T> = (
    ReplayTargetSubscriber<T>,
    TracePointHandle,
    ClientConcurrentPublication<T>,
);

/// The handles a client gives, by name; compiling is the test.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a client of a running driver"
)]
fn handles_through_the_facade<C: Connection>(
    client: &mut Client<C>,
) -> Result<Handles<C::Terms>, ClientError> {
    let targets = client.replay_targets();
    let point = client.add_trace_point("orders in")?;
    let concurrent = client.add_concurrent_publication("karyos:ipc", StreamId::new(7))?;
    Ok((targets, point, concurrent))
}

/// An offer and a claim on a concurrent publication, by name; compiling
/// is the test.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a publication of a running driver"
)]
fn a_concurrent_claim_through_the_facade<T: TermBytes>(
    publication: &mut ClientConcurrentPublication<T>,
) -> Result<Option<(Lane, u64)>, ClientError> {
    let offered: ConcurrentOfferOutcome = publication.offer(b"order")?;
    if offered == ConcurrentOfferOutcome::BackPressured {
        return Ok(None);
    }
    let outcome: ConcurrentClaimOutcome<'_, T> = publication.try_claim(8)?;
    let ConcurrentClaimOutcome::Claimed(claim) = outcome else {
        return Ok(None);
    };
    let mut claim: ClientConcurrentClaim<'_, T> = claim;
    claim.payload().fill(0);
    Ok(match claim.commit() {
        CommitOutcome::Accepted { lane, position } => Some((lane, position)),
        _ => None,
    })
}

/// A rejoin over a replay provider, by name; compiling is the test.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a subscription of a running driver"
)]
fn a_rejoin_through_the_facade<T: TermBytes>(
    subscription: Subscription<T>,
    provider: Box<dyn ReplayProvider<T>>,
    secondary: Secondary,
) -> Result<(Option<MergeError>, PublicationIdentity), Box<NotRejoinable<T>>> {
    let rejoining: RejoiningSubscription<T> = subscription.rejoin_with(provider, secondary)?;
    Ok((rejoining.merge_failure(), *rejoining.source()))
}

/// The subscription a refused rejoin gives back, and why it was refused.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a subscription of a running driver"
)]
fn a_refused_rejoin_through_the_facade<T: TermBytes>(
    refused: NotRejoinable<T>,
) -> (Subscription<T>, ClientError) {
    (refused.subscription, refused.error)
}

/// A replay with its stop, by name; compiling is the test.
#[allow(
    dead_code,
    reason = "compiled, never called: a replay wraps a subscription of a running driver"
)]
fn a_replay_through_the_facade(
    replay: Replay<HeapTerms>,
    stop: Box<dyn ReplayStop>,
) -> (Replay, PublicationIdentity) {
    let source = *replay.source();
    (replay.with_stop(stop), source)
}

/// What a publication's outcomes, a message and an image change report.
type Reports = (
    Vec<(u64, OutcomeKind)>,
    Option<TraceExtension>,
    Option<JoinLoss>,
);

/// A publication's outcomes, a message's trace context and an image's
/// join loss, by name; compiling is the test.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs handles of a running driver"
)]
fn outcomes_and_reports_through_the_facade<T: TermBytes>(
    publication: &mut Publication<T>,
    info: &MessageInfo,
    change: &ImageChange,
) -> Result<Reports, OfferError> {
    let mut seen = Vec::new();
    let _ = publication.poll_outcomes_on(Lane::ZERO, 8, |sequence, record: OutcomeRecord| {
        seen.push((sequence, record.kind));
    })?;
    Ok((seen, info.trace(), change.join_loss))
}

/// A client of a driver in another process and its handles, by their
/// concrete types; compiling is the test.
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a running driver"
)]
fn a_remote_client_through_the_facade(
    context: karyos::Context,
) -> Result<(Client<karyos::RemoteClient>, Subscription<SharedTerms>), ClientError> {
    let mut client: Client<karyos::RemoteClient> = Client::connect(context)?;
    let subscription: Subscription<SharedTerms> =
        client.add_subscription("karyos:ipc", StreamId::new(2001))?;
    Ok((client, subscription))
}
