// SPDX-License-Identifier: Apache-2.0

//! A concurrent IPC writer with this facade alone (ADR-0140, karyos#1480):
//! every type and result of the supported publisher is written from the
//! root of `karyos`, as a language binding does. Compiling is the test;
//! `karyos-tools`' tests run the publisher against drivers.

use karyos::{
    Accepted, Claim, Client, ClientError, ConcurrentPublisher, ConcurrentPublisherClaim,
    Connection, HeapTerms, Lane, MessageLength, OfferError, OfferOptions, OutcomeError,
    OutcomeKind, OutcomeRecord, Publication, SharedTerms, StreamId, TermBytes,
};

/// What a binding does with one attempt: every result by its name.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a publisher of a running driver"
)]
fn a_result_by_name(result: Result<Accepted, OfferError>) -> Result<(Lane, u64), &'static str> {
    match result {
        Ok(accepted) => Ok((accepted.lane(), accepted.position())),
        Err(OfferError::Aborted { lane, position }) => Ok((lane, position)),
        Err(OfferError::NotConnected) => Err("not connected"),
        Err(OfferError::BackPressured) => Err("back pressured"),
        Err(OfferError::AdminAction) => Err("retry"),
        Err(OfferError::Closed) => Err("closed"),
        Err(OfferError::Gated) => Err("gated"),
        Err(OfferError::RateLimited) => Err("rate limited"),
        Err(OfferError::MessageTooLarge { length: _, max: _ }) => Err("too large"),
        Err(OfferError::InvalidLane { lane: _ }) => Err("no such lane"),
        Err(OfferError::Client(ClientError::OutcomesLost)) => Err("outcomes lost"),
        Err(OfferError::Client(ClientError::Outcomes(OutcomeError::Corrupt { sequence: _ }))) => {
            Err("corrupt outcome")
        }
        Err(_) => Err("another refusal"),
    }
}

/// What a binding does with an outcome record.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a guarded publisher"
)]
fn an_outcome_by_name(record: OutcomeRecord) -> bool {
    matches!(record.kind, OutcomeKind::Submitted)
}

/// The registration and the removal, over any connection.
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a client of a running driver"
)]
fn a_concurrent_publisher_client_roundtrip_through_the_facade<C: Connection>(
    client: &mut Client<C>,
) -> Result<usize, ClientError> {
    let publisher: ConcurrentPublisher<C::Terms> =
        client.add_concurrent_publisher("karyos:ipc", StreamId::new(7))?;
    let lanes: usize = publisher.lane_count();
    client.remove_concurrent_publisher(publisher);
    Ok(lanes)
}

/// Concurrent publisher data-path and outcome calls, using only top-level
/// `karyos` names; compiling is the test (karyos#1480).
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a publisher of a running driver"
)]
fn a_concurrent_publisher_through_the_facade<T: TermBytes>(
    publisher: &mut ConcurrentPublisher<T>,
    options: OfferOptions,
) -> Result<Accepted, OfferError> {
    let _lanes: usize = publisher.lane_count();
    let _max_len: Option<u32> = publisher.max_message_length(Lane::ZERO);
    let _offered: Accepted = publisher.offer(b"order")?;
    let _offered_on: Accepted = publisher.offer_on(Lane::ZERO, b"order")?;
    let _offered_with: Accepted = publisher.offer_on_with(Lane::ZERO, b"order", options)?;
    {
        let mut claim: ConcurrentPublisherClaim<'_, T> =
            publisher.try_claim(MessageLength::try_new(8)?)?;
        let _lane: Lane = claim.lane();
        let _pos: u64 = claim.position();
        claim.payload().fill(0);
        claim.abort();
    }
    let mut claim: ConcurrentPublisherClaim<'_, T> =
        publisher.try_claim_on(Lane::ZERO, MessageLength::try_new(8)?)?;
    claim.payload().fill(1);
    let _accepted_plain: Accepted = claim.commit()?;
    let mut traced_claim: ConcurrentPublisherClaim<'_, T> =
        publisher.try_claim_on_with(Lane::ZERO, MessageLength::try_new(8)?, options)?;
    traced_claim.payload().fill(2);
    let accepted: Accepted = traced_claim.commit()?;
    let mut seen = Vec::new();
    let _polled: usize =
        publisher.poll_outcomes_on(Lane::ZERO, 8, |sequence, record: OutcomeRecord| {
            seen.push((sequence, record.kind));
        })?;
    Ok(accepted)
}

/// A remote client's concurrent publisher and claim by their concrete
/// `SharedTerms` types on Linux; compiling is the test (karyos#1480).
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "compiled, never called: it needs a running driver"
)]
fn a_remote_concurrent_publisher_through_the_facade(
    context: karyos::Context,
) -> Result<(Client<karyos::RemoteClient>, Accepted), OfferError> {
    let mut client: Client<karyos::RemoteClient> = Client::connect(context)?;
    let mut publisher: ConcurrentPublisher<SharedTerms> =
        client.add_concurrent_publisher("karyos:ipc", StreamId::new(2002))?;
    let mut claim: ConcurrentPublisherClaim<'_, SharedTerms> =
        publisher.try_claim(MessageLength::try_new(8)?)?;
    claim.payload().fill(0);
    let accepted: Accepted = claim.commit()?;
    client.remove_concurrent_publisher(publisher);
    Ok((client, accepted))
}

/// The auto traits of the publisher and its claim over both term types, and
/// of the exclusive types they follow: `Send` and `Unpin`, never `Sync` or
/// `Clone` (ADR-0140). Compiling is the test: `T: Sync` makes `NOT_SYNC`
/// ambiguous.
const _: () = {
    struct Check<T: ?Sized>(std::marker::PhantomData<T>);

    const fn assert_send<T: Send>() {}
    const fn assert_unpin<T: Unpin>() {}

    trait NotSync {
        const NOT_SYNC: () = ();
    }
    impl<T: ?Sized> NotSync for Check<T> {}

    #[allow(
        dead_code,
        reason = "ambiguity with NotSync fails compilation if T implements Sync"
    )]
    trait IsSync {
        const NOT_SYNC: () = ();
    }
    impl<T: ?Sized + Sync> IsSync for Check<T> {}

    trait NotClone {
        const NOT_CLONE: () = ();
    }
    impl<T: ?Sized> NotClone for Check<T> {}

    #[allow(
        dead_code,
        reason = "ambiguity with NotClone fails compilation if T implements Clone"
    )]
    trait IsClone {
        const NOT_CLONE: () = ();
    }
    impl<T: Clone> IsClone for Check<T> {}

    assert_send::<ConcurrentPublisher<HeapTerms>>();
    assert_send::<ConcurrentPublisher<SharedTerms>>();
    assert_send::<ConcurrentPublisherClaim<'static, HeapTerms>>();
    assert_send::<ConcurrentPublisherClaim<'static, SharedTerms>>();

    assert_send::<Publication<HeapTerms>>();
    assert_send::<Publication<SharedTerms>>();
    assert_send::<Claim<'static, HeapTerms>>();
    assert_send::<Claim<'static, SharedTerms>>();
    assert_unpin::<Publication<HeapTerms>>();
    assert_unpin::<Publication<SharedTerms>>();
    assert_unpin::<Claim<'static, HeapTerms>>();
    assert_unpin::<Claim<'static, SharedTerms>>();

    assert_unpin::<ConcurrentPublisher<HeapTerms>>();
    assert_unpin::<ConcurrentPublisher<SharedTerms>>();
    assert_unpin::<ConcurrentPublisherClaim<'static, HeapTerms>>();
    assert_unpin::<ConcurrentPublisherClaim<'static, SharedTerms>>();

    let () = Check::<ConcurrentPublisher<HeapTerms>>::NOT_SYNC;
    let () = Check::<ConcurrentPublisher<SharedTerms>>::NOT_SYNC;
    let () = Check::<ConcurrentPublisherClaim<'static, HeapTerms>>::NOT_SYNC;
    let () = Check::<ConcurrentPublisherClaim<'static, SharedTerms>>::NOT_SYNC;

    let () = Check::<ConcurrentPublisher<HeapTerms>>::NOT_CLONE;
    let () = Check::<ConcurrentPublisher<SharedTerms>>::NOT_CLONE;
    let () = Check::<ConcurrentPublisherClaim<'static, HeapTerms>>::NOT_CLONE;
    let () = Check::<ConcurrentPublisherClaim<'static, SharedTerms>>::NOT_CLONE;
};
