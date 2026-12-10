// SPDX-License-Identifier: Apache-2.0

//! `karyos_subscription_poll_with` and its `karyos_poll_report`
//! (karyos#1455): what a poll reports once (an overrun, a skipped range,
//! an aborted block) reaches C with its image and its lane, for every
//! kind of subscription, and `karyos_subscription_poll` tells none of it,
//! as before.

use super::*;

/// A `karyos_poll_report` as a caller leaves it before a call: its size,
/// and something else in every field the library fills.
fn unwritten() -> PollReport {
    PollReport {
        size: size_of_u32::<PollReport>(),
        kind: 7,
        lane: 7,
        session_id: 7,
        image_id: 7,
        from: 7,
        to: 7,
        resume: 7,
        detail: 7,
        reserved: 7,
    }
}

/// A report of nothing, as the library writes it into this version's
/// struct.
fn nothing() -> PollReport {
    PollReport {
        size: size_of_u32::<PollReport>(),
        kind: REPORT_NONE,
        lane: 0,
        session_id: 0,
        image_id: 0,
        from: 0,
        to: 0,
        resume: 0,
        detail: 0,
        reserved: 0,
    }
}

/// The report's sized write as `karyos_subscription_poll_with` makes it:
/// the size read once and checked, then the write by that size. Whether
/// the report could be written.
fn write(report: *mut PollReport, reported: Option<&api::subscription::Report>) -> bool {
    // SAFETY: each caller passes a live struct with its size first.
    let Some(size) = (unsafe { poll_report_size(report) }) else {
        return false;
    };
    // SAFETY: as above, and writable for the size it states.
    unsafe { write_poll_report(report, size, reported) };
    true
}

/// `karyos_subscription_poll_with` into `seen`: the status, the count and
/// the report.
pub(super) fn poll_with(subscription: u64, seen: &mut Seen, limit: u32) -> (i32, u32, PollReport) {
    let mut delivered = u32::MAX;
    let mut report = unwritten();
    // SAFETY: `record` has the handler's signature; `seen` is a live
    // `Seen` for the call; `delivered` is a live `uint32_t` and `report`
    // a live `karyos_poll_report` with its size.
    let status = unsafe {
        karyos_subscription_poll_with(
            subscription,
            Some(record),
            (&raw mut *seen).cast(),
            limit,
            &mut delivered,
            &mut report,
        )
    };
    (status, delivered, report)
}

/// Four terms of the largest messages on `publication`, none read: its
/// limit moves on without an optional reader, which is lapped.
fn lap(publication: u64) {
    let message = vec![7u8; 8000];
    let terms = karyos_sys::sizing::MIN_TERM_LENGTH as usize * 4;
    let start = std::time::Instant::now();
    for _ in 0..terms / message.len() {
        while offer(publication, &message).0 != Status::Ok.code() {
            assert!(start.elapsed() < std::time::Duration::from_secs(3600));
            std::thread::yield_now();
        }
    }
}

/// `payload` offered on `publication`, however long the stream takes.
fn offered(publication: u64, payload: &[u8]) {
    let start = std::time::Instant::now();
    while offer(publication, payload).0 != Status::Ok.code() {
        assert!(start.elapsed() < std::time::Duration::from_secs(3600));
        std::thread::yield_now();
    }
}

/// The report is written by the caller's size: this version's struct takes
/// every field and keeps its size; a newer, longer one reads zero in the
/// fields this version does not know, up to its size and no further; one
/// below the first size takes nothing. The one test of the sized write
/// under Miri.
#[test]
fn a_poll_report_is_written_by_the_callers_size() {
    use api::subscription::{Report, ReportKind};
    /// `karyos_poll_report` of a newer header: two more fields.
    #[repr(C)]
    struct Newer {
        report: PollReport,
        later: [u64; 2],
    }
    let overrun = Report {
        kind: ReportKind::Overrun(Some(karyos_client::RejoinOutcome::ResumedAtHead)),
        lane: 3,
        session_id: -9,
        image_id: 5,
        from: 4096,
        to: 8192,
        resume: 12288,
    };
    let ours = size_of_u32::<PollReport>();
    assert_eq!(ours, POLL_REPORT_SIZE_0_1);
    let written = PollReport {
        size: ours,
        kind: REPORT_OVERRUN,
        lane: 3,
        session_id: -9,
        image_id: 5,
        from: 4096,
        to: 8192,
        resume: 12288,
        detail: OVERRUN_RESUMED,
        reserved: 0,
    };
    let mut report = unwritten();
    assert!(write(&mut report, Some(&overrun)));
    assert_eq!(report, written);
    // Nothing reported: zero in every field after the size.
    let mut report = unwritten();
    assert!(write(&mut report, None));
    assert_eq!(report, nothing());
    // A newer struct: its later fields read zero, and its size stays.
    let longer = size_of_u32::<Newer>();
    let mut newer = Newer {
        report: PollReport {
            size: longer,
            ..unwritten()
        },
        later: [u64::MAX; 2],
    };
    assert!(write((&raw mut newer).cast(), Some(&overrun)));
    assert_eq!(
        newer.report,
        PollReport {
            size: longer,
            ..written
        }
    );
    assert_eq!(newer.later, [0, 0]);
    // Zeroed up to the caller's size, and nothing past it.
    let mut newer = Newer {
        report: PollReport {
            size: ours + 8,
            ..unwritten()
        },
        later: [u64::MAX; 2],
    };
    assert!(write((&raw mut newer).cast(), None));
    assert_eq!(
        newer.report,
        PollReport {
            size: ours + 8,
            ..nothing()
        }
    );
    assert_eq!(newer.later, [0, u64::MAX]);
    // Below the first size: nothing is written.
    let small = PollReport {
        size: ours - 4,
        ..unwritten()
    };
    let mut report = small;
    assert!(!write(&mut report, Some(&overrun)));
    assert_eq!(report, small);
}

/// Each kind of report has its code, and its detail: what the rejoin
/// policy did after an overrun (a fallback of the Archive rejoin is what
/// its secondary did), or why a range was skipped.
#[test]
fn a_report_names_its_kind_and_its_detail() {
    use api::subscription::ReportKind;
    use karyos_client::{
        GapReason, RejoinOutcome, ReplayFallbackReason, SecondaryOutcome, SkipReason,
    };
    let fallback = |secondary| RejoinOutcome::ReplayFallback {
        reason: ReplayFallbackReason::NoRecording,
        secondary,
    };
    for (outcome, detail) in [
        (Some(RejoinOutcome::ResumedAtHead), OVERRUN_RESUMED),
        (Some(RejoinOutcome::SnapshotRebuilt), OVERRUN_RESUMED),
        (Some(RejoinOutcome::Closed), OVERRUN_CLOSED),
        (Some(RejoinOutcome::SnapshotFailed), OVERRUN_CLOSED),
        (
            Some(fallback(SecondaryOutcome::ResumedAtHead)),
            OVERRUN_RESUMED,
        ),
        (Some(fallback(SecondaryOutcome::Closed)), OVERRUN_CLOSED),
        (Some(RejoinOutcome::Replaying), OVERRUN_RECOVERING),
        (Some(RejoinOutcome::Replayed { cutover: 64 }), OVERRUN_OTHER),
        (None, OVERRUN_OTHER),
    ] {
        assert_eq!(
            report_codes(ReportKind::Overrun(outcome)),
            (REPORT_OVERRUN, detail),
            "{outcome:?}"
        );
    }
    for (reason, detail) in [
        (SkipReason::MessageTooLarge, SKIP_MESSAGE_TOO_LARGE),
        (SkipReason::MissingEnd, SKIP_MISSING_END),
        (SkipReason::Interrupted, SKIP_INTERRUPTED),
        (SkipReason::Orphan, SKIP_ORPHAN),
        (SkipReason::JoinedMidMessage, SKIP_JOINED_MID_MESSAGE),
        (SkipReason::AfterLoss, SKIP_AFTER_LOSS),
        (
            SkipReason::LocalGap(GapReason::ReorderExpired),
            SKIP_LOCAL_GAP,
        ),
    ] {
        assert_eq!(
            report_codes(ReportKind::Skipped(reason)),
            (REPORT_SKIPPED, detail),
            "{reason:?}"
        );
        assert_ne!(detail, SKIP_OTHER);
    }
    assert_eq!(report_codes(ReportKind::Aborted), (REPORT_ABORTED, 0));
}

/// A report the library cannot write (null, misaligned, or a struct
/// below the first size) is refused with `KARYOS_E_INVALID_ARGUMENT`
/// before anything is polled: the message waiting is still there for the
/// call that follows, whose report says that nothing was reported. Under
/// Miri it reaches the call's report pointer, its size read and its
/// write.
#[test]
fn poll_with_refuses_a_report_it_cannot_write_and_polls_nothing() {
    let (_driven, ours, _theirs) = driven();
    let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
        .unwrap()
        .raw();
    let (status, subscription) = add_subscription_of(client, STREAM);
    assert_eq!(status, Status::Ok.code());
    let (status, publication) = add_publication(client);
    assert_eq!(status, Status::Ok.code());
    offered(publication, b"one");
    let mut seen = Seen::default();
    let mut refused = |report: *mut PollReport| {
        let mut delivered = u32::MAX;
        // SAFETY: `record` and a live `Seen` and count; `report` is null,
        // misaligned or a live struct with its size, each of which the
        // call checks before it reads further.
        let status = unsafe {
            karyos_subscription_poll_with(
                subscription,
                Some(record),
                (&raw mut seen).cast(),
                8,
                &mut delivered,
                report,
            )
        };
        assert_eq!(
            (status, delivered),
            (Status::InvalidArgument.code(), u32::MAX)
        );
    };
    refused(core::ptr::null_mut());
    // Misaligned, with a size the call accepts at an aligned address:
    // the alignment alone refuses it, and nothing is written through it.
    let mut words = [0u64; 8];
    let misaligned = words
        .as_mut_ptr()
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<PollReport>();
    // SAFETY: four bytes inside `words`, from its second byte; the write
    // needs no alignment.
    unsafe {
        misaligned
            .cast::<u32>()
            .write_unaligned(size_of_u32::<PollReport>());
    }
    let before = words;
    refused(misaligned);
    assert_eq!(words, before, "written through a misaligned pointer");
    let small = PollReport {
        size: POLL_REPORT_SIZE_0_1 - 1,
        ..unwritten()
    };
    let mut report = small;
    refused(&mut report);
    assert_eq!(report, small, "left as it was");
    assert!(seen.messages.is_empty());
    // A report that can be written is written by every return, whatever
    // else the call refuses. No handler: refused as
    // `karyos_subscription_poll` refuses it, with a report of nothing.
    let mut report = unwritten();
    // SAFETY: a live report with its size; no handler and no count.
    let status = unsafe {
        karyos_subscription_poll_with(
            subscription,
            None,
            core::ptr::null_mut(),
            8,
            core::ptr::null_mut(),
            &mut report,
        )
    };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(report, nothing());
    // A count the call cannot write: the same.
    let mut report = unwritten();
    // SAFETY: a live report with its size, `record` and a live `Seen`;
    // the misaligned count is checked before it is written.
    let status = unsafe {
        karyos_subscription_poll_with(
            subscription,
            Some(record),
            (&raw mut seen).cast(),
            8,
            words.as_mut_ptr().cast::<u8>().wrapping_add(1).cast(),
            &mut report,
        )
    };
    assert_eq!(status, Status::InvalidArgument.code());
    assert_eq!(report, nothing());
    // No such subscription: its status, and a report of nothing.
    let mut report = unwritten();
    let mut delivered = u32::MAX;
    // SAFETY: live pointers of their types; the handle names nothing.
    let status = unsafe {
        karyos_subscription_poll_with(
            0,
            Some(record),
            (&raw mut seen).cast(),
            8,
            &mut delivered,
            &mut report,
        )
    };
    assert_ne!(status, Status::Ok.code());
    assert_eq!(report, nothing());
    assert!(seen.messages.is_empty());
    let start = std::time::Instant::now();
    while seen.messages.is_empty() {
        assert!(start.elapsed() < std::time::Duration::from_secs(3600));
        let _ = poll(client);
        let (status, delivered, report) = poll_with(subscription, &mut seen, 8);
        assert_eq!(status, Status::Ok.code());
        assert!(delivered <= 1);
        assert_eq!(report, nothing());
        idle();
    }
    assert_eq!(seen.messages, [b"one".to_vec()]);
    assert_eq!(karyos_client_close(client), Status::Ok.code());
}

/// What [`grow`] is given: where it records, and the caller's report,
/// whose size it changes.
struct Growing {
    seen: Seen,
    size: *mut u32,
    grown: u32,
}

/// [`record`], and then a larger size stored in the caller's report while
/// the call runs.
unsafe extern "C" fn grow(
    context: *mut c_void,
    data: *const u8,
    length: usize,
    info: *const MessageInfo,
) {
    // SAFETY: the function's contract: `context` is a live `Growing`.
    let growing = unsafe { &mut *context.cast::<Growing>() };
    // SAFETY: `record`'s contract, with the `Seen` it is given.
    unsafe { record((&raw mut growing.seen).cast(), data, length, info) };
    // SAFETY: `size` is the size field of the caller's live report.
    unsafe { growing.size.write(growing.grown) };
}

/// The size read on entry bounds the report's write: a handler that stores
/// a larger size in the caller's report while the call runs moves nothing.
/// The report is written by the size the caller set, which it reads back,
/// and the caller's memory after it is as it was.
#[test]
fn the_size_read_on_entry_bounds_the_reports_write() {
    /// The caller's report, and memory of its own after it.
    #[repr(C)]
    struct Guarded {
        report: PollReport,
        after: [u64; 4],
    }
    let (_driven, ours, _theirs) = driven();
    let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
        .unwrap()
        .raw();
    let (status, subscription) = add_subscription_of(client, STREAM);
    assert_eq!(status, Status::Ok.code());
    let (status, publication) = add_publication(client);
    assert_eq!(status, Status::Ok.code());
    offered(publication, b"one");
    let mut guarded = Guarded {
        report: unwritten(),
        after: [u64::MAX; 4],
    };
    let base = &raw mut guarded;
    let mut growing = Growing {
        seen: Seen::default(),
        size: base.cast(),
        grown: size_of_u32::<Guarded>(),
    };
    let start = std::time::Instant::now();
    while growing.seen.messages.is_empty() {
        assert!(start.elapsed() < std::time::Duration::from_secs(3600));
        let _ = poll(client);
        let mut delivered = u32::MAX;
        // SAFETY: `grow` and a live `Growing`; a live count; `base` is a
        // live report with its size, and the struct around it is the
        // size the handler states.
        let status = unsafe {
            karyos_subscription_poll_with(
                subscription,
                Some(grow),
                (&raw mut growing).cast(),
                8,
                &mut delivered,
                base.cast(),
            )
        };
        assert_eq!(status, Status::Ok.code());
        idle();
    }
    assert_eq!(growing.seen.messages, [b"one".to_vec()]);
    // SAFETY: `base` is the live struct above.
    let read = unsafe { base.read() };
    assert_eq!(read.report, nothing(), "by the size read on entry");
    assert_eq!(read.after, [u64::MAX; 4], "nothing past it");
    assert_eq!(karyos_client_close(client), Status::Ok.code());
}

/// A block claimed and aborted on a `karyos:ipc` stream of one lane. The
/// old poll answers `KARYOS_OK` with no message, then delivers the next
/// one: its caller is told nothing. `karyos_subscription_poll_with`
/// reports the block once, with the stream's session, lane 0 and no
/// image, and the message that follows is at its `resume`.
#[test]
fn an_aborted_block_is_reported_and_the_old_poll_says_nothing() {
    let (_driven, ours, theirs) = driven();
    let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
        .unwrap()
        .raw();
    let (status, old) = add_subscription_of(client, STREAM);
    assert_eq!(status, Status::Ok.code());
    let (status, new) = add_subscription_of(client, STREAM);
    assert_eq!(status, Status::Ok.code());
    // The C claim is staged and writes nothing until its commit, so an
    // aborted block comes from a publisher of the Rust client.
    let mut publisher = Client::with_conductor(theirs, test_context());
    let mut publication = publisher
        .add_exclusive_publication("karyos:ipc", karyos_client::StreamId::new(STREAM))
        .unwrap();
    let length = karyos_client::MessageLength::try_new(8).unwrap();
    let start = std::time::Instant::now();
    let long = std::time::Duration::from_secs(3600);
    loop {
        assert!(start.elapsed() < long);
        if let Ok(claim) = publication.try_claim(length) {
            claim.abort();
            break;
        }
        let _ = publisher.poll();
        idle();
    }
    while publication.offer(b"next").is_err() {
        assert!(start.elapsed() < long);
        let _ = publisher.poll();
        idle();
    }
    let mut seen = Seen::default();
    poll_until(old, client, &mut seen, 8, 1);
    assert_eq!(seen.messages, [b"next".to_vec()]);
    let mut seen = Seen::default();
    let mut reports = Vec::new();
    while seen.messages.is_empty() {
        assert!(start.elapsed() < long);
        let _ = poll(client);
        let (status, delivered, report) = poll_with(new, &mut seen, 8);
        assert_eq!(status, Status::Ok.code());
        if report.kind != REPORT_NONE {
            assert_eq!(delivered, 0, "the report ends its poll");
            assert!(seen.messages.is_empty(), "and precedes the message");
            reports.push(report);
        }
        idle();
    }
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = reports[0];
    assert_eq!(
        (report.kind, report.lane, report.image_id, report.detail),
        (REPORT_ABORTED, 0, 0, 0)
    );
    assert_eq!(report.reserved, 0);
    assert!(report.to > report.from, "{report:?}");
    assert_eq!(report.resume, report.to);
    assert_eq!(seen.messages, [b"next".to_vec()]);
    assert_eq!(seen.infos[0].position, report.resume);
    assert_eq!(seen.infos[0].session_id, report.session_id);
    assert_eq!(karyos_client_close(client), Status::Ok.code());
}

/// An optional reader of a `karyos:ipc` stream of one lane, lapped, under
/// `KARYOS_REJOIN_AT_HEAD`. The old poll answers `KARYOS_OK` and goes on
/// at the head: its caller is told nothing.
/// `karyos_subscription_poll_with` reports the overrun once: lane 0, the
/// stream's session, the range not delivered and where delivery goes on.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn a_rejoined_overrun_is_reported_and_the_old_poll_says_nothing() {
    // A stream takes one such reader of a client: each poll has its own
    // driver.
    for reporting in [false, true] {
        let (_driven, ours, _theirs) = driven();
        let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
            .unwrap()
            .raw();
        let options = SubscriptionOptions {
            role: ROLE_OPTIONAL,
            rejoin: REJOIN_AT_HEAD,
            ..subscription_defaults()
        };
        // SAFETY: a live local of its stated size.
        let (status, subscription) = unsafe { add_subscription_with(client, STREAM, &options) };
        assert_eq!(status, Status::Ok.code());
        let (status, publication) = add_publication(client);
        assert_eq!(status, Status::Ok.code());
        lap(publication);
        let mut seen = Seen::default();
        if !reporting {
            assert_eq!(
                poll_into(subscription, &mut seen, 64),
                (Status::Ok.code(), 0)
            );
            offered(publication, b"after");
            poll_until(subscription, client, &mut seen, 64, 1);
            assert_eq!(seen.messages, [b"after".to_vec()]);
            assert_eq!(replay::subscription_end(subscription).1.reason, END_NONE);
            assert_eq!(karyos_client_close(client), Status::Ok.code());
            continue;
        }
        let (status, delivered, report) = poll_with(subscription, &mut seen, 64);
        assert_eq!((status, delivered), (Status::Ok.code(), 0));
        assert_eq!(
            (report.kind, report.lane, report.image_id, report.detail),
            (REPORT_OVERRUN, 0, 0, OVERRUN_RESUMED)
        );
        assert_eq!(report.reserved, 0);
        // Nothing was read before the lap: the loss starts at the join.
        assert_eq!(report.from, 0, "{report:?}");
        assert!(report.to > report.from, "{report:?}");
        assert!(report.resume >= report.to, "{report:?}");
        offered(publication, b"after");
        let start = std::time::Instant::now();
        while seen.messages.is_empty() {
            assert!(start.elapsed() < std::time::Duration::from_secs(3600));
            let _ = poll(client);
            let (status, _, after) = poll_with(subscription, &mut seen, 64);
            assert_eq!(status, Status::Ok.code());
            assert_eq!(after, nothing(), "reported once");
            idle();
        }
        assert_eq!(seen.messages, [b"after".to_vec()]);
        assert_eq!(seen.infos[0].position, report.resume);
        assert_eq!(seen.infos[0].session_id, report.session_id);
        assert_eq!(karyos_client_close(client), Status::Ok.code());
    }
}

/// An overrun whose rejoin policy closes the reader is reported once, as
/// the overrun with `KARYOS_OVERRUN_CLOSED`, by the poll that met it,
/// beside the end: the status and `karyos_subscription_end_state` are
/// what they were, and every later poll answers the status with no
/// report.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn an_overrun_that_closes_is_reported_once_beside_its_end() {
    let (_driven, ours, _theirs) = driven();
    let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
        .unwrap()
        .raw();
    let options = SubscriptionOptions {
        role: ROLE_OPTIONAL,
        rejoin: REJOIN_CLOSE,
        ..subscription_defaults()
    };
    // SAFETY: a live local of its stated size.
    let (status, subscription) = unsafe { add_subscription_with(client, STREAM, &options) };
    assert_eq!(status, Status::Ok.code());
    let (status, publication) = add_publication(client);
    assert_eq!(status, Status::Ok.code());
    lap(publication);
    let mut seen = Seen::default();
    let (status, delivered, report) = poll_with(subscription, &mut seen, 64);
    assert_eq!((status, delivered), (Status::ClosedByOverrun.code(), 0));
    assert_eq!(
        (report.kind, report.lane, report.image_id, report.detail),
        (REPORT_OVERRUN, 0, 0, OVERRUN_CLOSED)
    );
    assert!(report.to > report.from, "{report:?}");
    let (status, delivered, after) = poll_with(subscription, &mut seen, 64);
    assert_eq!((status, delivered), (Status::ClosedByOverrun.code(), 0));
    assert_eq!(after, nothing(), "the end again, the overrun once");
    // The loss starts where the end state says delivery stopped.
    let end = replay::subscription_end(subscription).1;
    assert_eq!(
        (end.reason, end.position),
        (END_CLOSED_BY_OVERRUN, report.from),
        "{report:?}"
    );
    assert_eq!(karyos_client_close(client), Status::Ok.code());
}

/// A `karyos:ipc` subscription of every lane with two lanes lapped: each
/// lane's overrun is one poll's report, neither dropped, and lane 0 reads
/// on. The old poll answers `KARYOS_OK` throughout and queues no image
/// change: its caller is told nothing.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn each_lapped_lane_of_an_every_lane_subscription_is_one_polls_report() {
    use karyos_sys::frame::Lane;
    use std::time::{Duration, Instant};
    // A stream takes one such reader of a client: each poll has its own
    // driver.
    for reporting in [false, true] {
        let (_driven, _remove, ours, theirs) = driven_lanes();
        let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
            .unwrap()
            .raw();
        let every = SubscriptionOptions {
            lanes: LANES_EVERY,
            role: ROLE_OPTIONAL,
            rejoin: REJOIN_AT_HEAD,
            ..subscription_defaults()
        };
        // SAFETY: a live local of its stated size.
        let (status, subscription) = unsafe { add_subscription_with(client, STREAM_LANES, &every) };
        assert_eq!(status, Status::Ok.code());
        let mut publisher = Client::with_conductor(theirs, test_context());
        let mut publication = publisher
            .add_exclusive_publication("karyos:ipc", karyos_client::StreamId::new(STREAM_LANES))
            .unwrap();
        let (start, long) = (Instant::now(), Duration::from_secs(60));
        let mut offer = |lane: u8, message: &[u8]| {
            let lane = Lane::try_new(lane).unwrap();
            while publication.offer_on(lane, message).is_err() {
                assert!(start.elapsed() < long, "lane {}", lane.get());
                let _ = publisher.poll();
                idle();
            }
        };
        let message = vec![7u8; 8000];
        let terms = karyos_sys::sizing::MIN_TERM_LENGTH as usize * 4;
        for lane in [1, 2] {
            for _ in 0..terms / message.len() {
                offer(lane, &message);
            }
        }
        offer(0, b"zero");
        let mut seen = Seen::default();
        let mut changes = Vec::new();
        let mut reports = Vec::new();
        // The polls until lane 0's message has come and, where the poll
        // reports, both lanes have; a few more without, since the lapped
        // lanes rejoin under the old poll as well, unseen.
        let mut more = 8;
        while more > 0 {
            assert!(start.elapsed() < long, "{} reports", reports.len());
            let _ = poll(client);
            if reporting {
                let (status, _, report) = poll_with(subscription, &mut seen, 8);
                assert_eq!(status, Status::Ok.code());
                if report.kind != REPORT_NONE {
                    reports.push(report);
                }
            } else {
                assert_eq!(poll_into(subscription, &mut seen, 8).0, Status::Ok.code());
            }
            if !seen.messages.is_empty() && (!reporting || reports.len() >= 2) {
                more -= 1;
            }
            idle();
        }
        assert_eq!(seen.messages, [b"zero".to_vec()]);
        reports.sort_by_key(|report| report.lane);
        if reporting {
            assert_eq!(reports.len(), 2, "{reports:?}");
        }
        for (report, lane) in reports.iter().zip([1, 2]) {
            assert_eq!(
                (report.kind, report.lane, report.image_id, report.detail),
                (REPORT_OVERRUN, lane, 0, OVERRUN_RESUMED)
            );
            // Nothing was read before the lap: the loss starts at the
            // join.
            assert_eq!(report.from, 0, "{report:?}");
            assert!(report.to > report.from, "{report:?}");
            assert!(report.resume >= report.to, "{report:?}");
        }
        // Each lane goes on, at its report's resume, and reports no more.
        offer(1, b"one");
        offer(2, b"two");
        while seen.messages.len() < 3 {
            assert!(start.elapsed() < long);
            let _ = poll(client);
            if reporting {
                let (status, _, report) = poll_with(subscription, &mut seen, 8);
                assert_eq!(status, Status::Ok.code());
                assert_eq!(report, nothing(), "reported once");
            } else {
                assert_eq!(poll_into(subscription, &mut seen, 8).0, Status::Ok.code());
            }
            idle();
        }
        for report in &reports {
            let info = seen
                .infos
                .iter()
                .find(|info| info.lane == report.lane)
                .unwrap();
            assert_eq!(info.position, report.resume);
            assert_eq!(info.session_id, report.session_id);
        }
        take_image_changes(subscription, &mut changes);
        assert!(changes.is_empty(), "{}", changes.len());
        assert_eq!(replay::subscription_end(subscription).1.reason, END_NONE);
        assert_eq!(karyos_subscription_close(subscription), Status::Ok.code());
        assert_eq!(karyos_client_close(client), Status::Ok.code());
    }
}

/// A lane of a `karyos:ipc` subscription of every lane that its rejoin
/// policy closes: the poll that met the overrun reports it with the lane
/// and `KARYOS_OVERRUN_CLOSED`, and the lane's end still comes as its
/// image change, as before karyos#1455.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn a_lane_closed_by_its_overrun_is_reported_and_keeps_its_record() {
    use karyos_sys::frame::Lane;
    use std::time::{Duration, Instant};
    let (_driven, _remove, ours, theirs) = driven_lanes();
    let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
        .unwrap()
        .raw();
    let every = SubscriptionOptions {
        lanes: LANES_EVERY,
        role: ROLE_OPTIONAL,
        rejoin: REJOIN_CLOSE,
        ..subscription_defaults()
    };
    // SAFETY: a live local of its stated size.
    let (status, subscription) = unsafe { add_subscription_with(client, STREAM_LANES, &every) };
    assert_eq!(status, Status::Ok.code());
    let mut publisher = Client::with_conductor(theirs, test_context());
    let mut publication = publisher
        .add_exclusive_publication("karyos:ipc", karyos_client::StreamId::new(STREAM_LANES))
        .unwrap();
    let three = Lane::try_new(3).unwrap();
    let (start, long) = (Instant::now(), Duration::from_secs(60));
    let message = vec![7u8; 8000];
    let terms = karyos_sys::sizing::MIN_TERM_LENGTH as usize * 4;
    for _ in 0..terms / message.len() {
        while publication.offer_on(three, &message).is_err() {
            assert!(start.elapsed() < long);
            let _ = publisher.poll();
            idle();
        }
    }
    let mut seen = Seen::default();
    let (mut reports, mut ends) = (Vec::new(), Vec::new());
    while reports.is_empty() || ends.is_empty() {
        assert!(start.elapsed() < long, "{} reports", reports.len());
        let _ = poll(client);
        let (status, _, report) = poll_with(subscription, &mut seen, 8);
        assert_eq!(status, Status::Ok.code());
        let reported = report.kind != REPORT_NONE;
        if reported {
            reports.push(report);
            assert!(ends.is_empty(), "the record is not queued before");
        }
        take_image_changes(subscription, &mut ends);
        // The poll that reports the overrun has queued the lane's end.
        if reported {
            assert_eq!(ends.len(), 1, "queued by the poll that reports");
        }
        idle();
    }
    assert_eq!(reports.len(), 1);
    assert_eq!(
        (
            reports[0].kind,
            reports[0].lane,
            reports[0].image_id,
            reports[0].detail
        ),
        (REPORT_OVERRUN, 3, 0, OVERRUN_CLOSED)
    );
    assert_eq!(ends.len(), 1);
    assert_eq!(
        (ends[0].lane, ends[0].available, ends[0].end_reason),
        (3, 0, END_CLOSED_BY_OVERRUN)
    );
    assert_eq!(ends[0].session_id, reports[0].session_id);
    // The loss starts where the lane's record says delivery stopped.
    assert_eq!(ends[0].end_position, reports[0].from, "{reports:?}");
    // Later polls report nothing more of the lane.
    for _ in 0..8 {
        let _ = poll(client);
        let (status, _, report) = poll_with(subscription, &mut seen, 8);
        assert_eq!((status, report), (Status::Ok.code(), nothing()));
    }
    assert_eq!(karyos_subscription_close(subscription), Status::Ok.code());
    assert_eq!(karyos_client_close(client), Status::Ok.code());
}

/// A network subscription of lane 0 whose image was lapped: what its
/// test polls next.
struct Lapped {
    /// The driver, the publisher and its publication, closed at the end.
    opened: Opened,
    /// The subscriber's client.
    subscriber: u64,
    /// The publisher's client.
    publisher: u64,
    /// The subscription, optional, under the rejoin policy asked for.
    subscription: u64,
    /// The publication.
    publication: u64,
    /// The image's attach, as its image change gave it.
    attach: ImageChange,
}

/// An optional subscription of `stream` under `rejoin` over UDP on
/// loopback, with a real driver, that read one message of its image and
/// then did not poll while the publisher sent four terms: the receiver's
/// window moved on without it (ADR-0100), and its reader is lapped.
fn lapped_image(stream: i32, rejoin: u32) -> Lapped {
    let (status, driver, publisher) = network_driver(api::driver::NETWORK_ON);
    assert_eq!(status, Status::Ok.code());
    let mut subscriber = 0;
    // SAFETY: a live, aligned `u64`; no detail.
    let status = unsafe { karyos_driver_connect(driver, &mut subscriber, core::ptr::null_mut()) };
    assert_eq!(status, Status::Ok.code());
    let mut opened = Opened {
        driver,
        client: publisher,
        ..Opened::default()
    };
    let port = test_port();
    let receive = std::ffi::CString::new(format!("karyos:udp?endpoint=127.0.0.1:{port}")).unwrap();
    let send = std::ffi::CString::new(format!(
        "karyos:udp?endpoint=127.0.0.1:{port}|interface=127.0.0.1|term-length=65536"
    ))
    .unwrap();
    let mut options = subscription_defaults();
    options.role = ROLE_OPTIONAL;
    options.rejoin = rejoin;
    let mut subscription = 0;
    // SAFETY: live C string, options and `u64`; no detail.
    let status = unsafe {
        karyos_client_add_subscription_with(
            subscriber,
            receive.as_ptr(),
            stream,
            &options,
            &mut subscription,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, Status::Ok.code());
    opened.subscription = subscription;
    let mut publication = 0;
    // SAFETY: a live C string and `u64`; no detail.
    let status = unsafe {
        karyos_client_add_publication(
            publisher,
            send.as_ptr(),
            stream,
            &mut publication,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, Status::Ok.code());
    opened.publication = publication;
    // One message through: the image is attached and its reader placed.
    let start = std::time::Instant::now();
    let long = std::time::Duration::from_secs(30);
    let (mut first, mut seen, mut changes) = (false, Seen::default(), Vec::new());
    while seen.messages.is_empty() || changes.is_empty() {
        assert!(start.elapsed() < long, "no first message");
        first = first || offer(publication, b"first").0 == Status::Ok.code();
        let _ = poll(publisher);
        let _ = poll(subscriber);
        assert_eq!(poll_into(subscription, &mut seen, 8).0, Status::Ok.code());
        take_image_changes(subscription, &mut changes);
        idle();
    }
    assert_eq!(seen.messages, [b"first".to_vec()]);
    assert_eq!(changes.len(), 1);
    let attach = changes[0];
    assert_eq!((attach.available, attach.lane), (1, 0));
    assert_ne!(attach.image_id, 0);
    // Four 64 KiB terms while the subscription is not polled.
    let payload = [7u8; 1000];
    let (mut sent, start) = (0usize, std::time::Instant::now());
    while sent < 256 * 1000 {
        assert!(start.elapsed() < long, "sent {sent}");
        if offer(publication, &payload).0 == Status::Ok.code() {
            sent += payload.len();
        }
        let _ = poll(publisher);
    }
    Lapped {
        opened,
        subscriber,
        publisher,
        subscription,
        publication,
        attach,
    }
}

/// karyos#1455, task 1: what a C caller learns from
/// `karyos_subscription_poll` when lane 0 of a network image is overrun
/// and rejoins. Every poll answers `KARYOS_OK`, no image change is
/// queued, the subscription has not ended, and delivery goes on with a
/// later message: nothing says that messages were lost. Unchanged by
/// karyos#1455.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn the_old_poll_says_nothing_of_a_network_images_overrun() {
    let _drivers = crate::test_drivers::drivers(1);
    let lapped = lapped_image(1455, REJOIN_AT_HEAD);
    let (start, long) = (
        std::time::Instant::now(),
        std::time::Duration::from_secs(30),
    );
    let mut seen = Seen::default();
    let mut changes = Vec::new();
    // A last message, offered again each round: the reader may be lapped
    // more than once while the receiver catches up, and a rejoin at the
    // head passes what was sent before it.
    while seen.messages.last().map(Vec::as_slice) != Some(b"last".as_slice()) {
        assert!(start.elapsed() < long, "{} messages", seen.messages.len());
        let _ = offer(lapped.publication, b"last");
        let _ = poll(lapped.publisher);
        let _ = poll(lapped.subscriber);
        assert_eq!(
            poll_into(lapped.subscription, &mut seen, 64).0,
            Status::Ok.code()
        );
        take_image_changes(lapped.subscription, &mut changes);
        idle();
    }
    // Fewer than were sent, and the caller was told of none of it.
    assert!(payloads(&seen) < 256, "{}", payloads(&seen));
    assert!(changes.is_empty(), "{}", changes.len());
    assert_eq!(
        replay::subscription_end(lapped.subscription).1.reason,
        END_NONE
    );
    assert_eq!(karyos_client_close(lapped.subscriber), Status::Ok.code());
    drop(lapped.opened);
}

/// How many of the 1000-byte messages a lap sends `seen` holds.
fn payloads(seen: &Seen) -> usize {
    seen.messages
        .iter()
        .filter(|message| message.len() == 1000)
        .count()
}

/// Checks the reports of `lane` of a network image under
/// `KARYOS_REJOIN_AT_HEAD`, each with the count of messages delivered
/// when it came. The reader is lapped once, or more while the receiver
/// catches up, so there is at least one. Each is an overrun that resumed,
/// of the image and session of `attach`; the ranges come in order, each
/// starting at or past where the one before resumed; and a report
/// follows what its call delivered and precedes the rest: every message
/// of the lane delivered before it lies below its loss, every later one
/// at or past its resume.
fn chained(reports: &[(PollReport, usize)], lane: u32, attach: &ImageChange, seen: &Seen) {
    let mut resumed = None;
    for (report, after) in reports.iter().filter(|(report, _)| report.lane == lane) {
        assert_eq!(
            (report.kind, report.detail, report.reserved),
            (REPORT_OVERRUN, OVERRUN_RESUMED, 0),
            "{report:?}"
        );
        assert_eq!(report.image_id, attach.image_id);
        assert_eq!(report.session_id, attach.session_id);
        assert!(report.from >= resumed.unwrap_or(0), "{reports:?}");
        assert!(report.to >= report.from, "{report:?}");
        assert!(report.resume >= report.to, "{report:?}");
        assert!(report.resume > report.from, "{report:?}");
        resumed = Some(report.resume);
        for (index, info) in seen.infos.iter().enumerate() {
            if info.lane != lane {
                continue;
            }
            if index < *after {
                assert!(info.position < report.from, "{} {report:?}", info.position);
            } else {
                assert!(
                    info.position >= report.resume,
                    "{} {report:?}",
                    info.position
                );
            }
        }
    }
    assert!(resumed.is_some(), "lane {lane}: {reports:?}");
}

/// karyos#1455: `karyos_subscription_poll_with` reports the overrun of
/// lane 0 of a network image, with the image's attach id and session as
/// its image change gave them, the range not delivered and where
/// delivery goes on; the poll's status stays `KARYOS_OK` and no image
/// change is queued.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn a_network_images_overrun_is_reported_with_its_image_and_lane() {
    let _drivers = crate::test_drivers::drivers(1);
    let lapped = lapped_image(1456, REJOIN_AT_HEAD);
    let (start, long) = (
        std::time::Instant::now(),
        std::time::Duration::from_secs(30),
    );
    let mut seen = Seen::default();
    let mut changes = Vec::new();
    let mut reports = Vec::new();
    // A last message, offered again each round (a rejoin at the head
    // passes what was sent before it).
    while seen.messages.last().map(Vec::as_slice) != Some(b"last".as_slice()) {
        assert!(start.elapsed() < long, "{} messages", seen.messages.len());
        let _ = offer(lapped.publication, b"last");
        let _ = poll(lapped.publisher);
        let _ = poll(lapped.subscriber);
        let (status, _, report) = poll_with(lapped.subscription, &mut seen, 64);
        assert_eq!(status, Status::Ok.code());
        if report.kind != REPORT_NONE {
            reports.push((report, seen.messages.len()));
        }
        take_image_changes(lapped.subscription, &mut changes);
        idle();
    }
    assert!(changes.is_empty(), "{}", changes.len());
    assert!(
        reports.iter().all(|(report, _)| report.lane == 0),
        "{reports:?}"
    );
    chained(&reports, 0, &lapped.attach, &seen);
    assert_eq!(karyos_client_close(lapped.subscriber), Status::Ok.code());
    drop(lapped.opened);
}

/// karyos#1455: the reader of a network image that its rejoin policy
/// closes after an overrun. The poll that met it reports the overrun with
/// the image, lane 0 and `KARYOS_OVERRUN_CLOSED`, and answers `KARYOS_OK`:
/// a network subscription does not end with one image. Nothing more of
/// the image is delivered, no image change is queued for it, and no later
/// poll reports it again.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn a_network_image_closed_by_its_overrun_is_reported_once() {
    let _drivers = crate::test_drivers::drivers(1);
    let lapped = lapped_image(1458, REJOIN_CLOSE);
    let (start, long) = (
        std::time::Instant::now(),
        std::time::Duration::from_secs(30),
    );
    let mut seen = Seen::default();
    let mut changes = Vec::new();
    let mut reports = Vec::new();
    let (mut last, mut after) = (false, 0u32);
    // Until the report has come, a later message was sent, and polls
    // enough have followed for it to arrive were the image still read.
    while after < 200 {
        assert!(start.elapsed() < long, "{} reports", reports.len());
        last = last || offer(lapped.publication, b"last").0 == Status::Ok.code();
        let _ = poll(lapped.publisher);
        let _ = poll(lapped.subscriber);
        let (status, delivered, report) = poll_with(lapped.subscription, &mut seen, 64);
        assert_eq!(status, Status::Ok.code());
        if report.kind != REPORT_NONE {
            reports.push((report, delivered));
        }
        if last && !reports.is_empty() {
            after += 1;
        }
        take_image_changes(lapped.subscription, &mut changes);
        idle();
    }
    assert_eq!(reports.len(), 1, "{reports:?}");
    let (report, delivered) = reports[0];
    assert_eq!(
        (report.kind, report.lane, report.detail, report.reserved),
        (REPORT_OVERRUN, 0, OVERRUN_CLOSED, 0)
    );
    assert_eq!(report.image_id, lapped.attach.image_id);
    assert_eq!(report.session_id, lapped.attach.session_id);
    assert!(report.to > report.from, "{report:?}");
    assert_eq!(delivered, 0);
    assert!(seen.messages.is_empty(), "{}", seen.messages.len());
    assert!(changes.is_empty(), "{}", changes.len());
    assert_eq!(
        replay::subscription_end(lapped.subscription).1.reason,
        END_NONE
    );
    assert_eq!(karyos_client_close(lapped.subscriber), Status::Ok.code());
    drop(lapped.opened);
}

/// karyos#1455: an image read on every lane (`KARYOS_LANES_EVERY`) over
/// UDP, between two drivers, with two of its lanes lapped. The old poll
/// answers `KARYOS_OK` throughout and queues no image change. Each lane's
/// overrun is a report of `karyos_subscription_poll_with`, one to a poll,
/// with the image's attach id and session and that lane; neither lane's
/// is dropped, and each lane goes on at or past its report's `resume`.
#[test]
#[cfg_attr(miri, ignore = "UDP sockets")]
fn each_lapped_lane_of_a_network_image_is_one_polls_report() {
    use karyos_sys::frame::Lane;
    use std::time::{Duration, Instant};
    const STREAM: i32 = 1457;
    for reporting in [false, true] {
        let (_reading, [ours]) = driven_network::<1>();
        let (_writing, [theirs]) = driven_network::<1>();
        let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
            .unwrap()
            .raw();
        let port = test_port();
        let uri = std::ffi::CString::new(format!("karyos:udp?endpoint=127.0.0.1:{port}|lanes=4"))
            .unwrap();
        let options = SubscriptionOptions {
            lanes: LANES_EVERY,
            role: ROLE_OPTIONAL,
            rejoin: REJOIN_AT_HEAD,
            ..subscription_defaults()
        };
        let mut subscription = 0;
        // SAFETY: a live C string, live options of their stated size, a
        // live `u64`, no detail.
        let status = unsafe {
            karyos_client_add_subscription_with(
                client,
                uri.as_ptr(),
                STREAM,
                &options,
                &mut subscription,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(status, Status::Ok.code());
        let mut publisher = Client::with_conductor(theirs, test_context());
        let mut publication = publisher
            .add_exclusive_publication(
                &format!(
                    "karyos:udp?endpoint=127.0.0.1:{port}|interface=127.0.0.1|lanes=4|term-length=65536"
                ),
                karyos_client::StreamId::new(STREAM),
            )
            .unwrap();
        let (start, long) = (Instant::now(), Duration::from_secs(60));
        // One message of lane 0 through: the image is attached on every
        // lane and its readers placed.
        let mut seen = Seen::default();
        let mut changes = Vec::new();
        let mut first = false;
        while seen.messages.is_empty() || changes.is_empty() {
            assert!(start.elapsed() < long, "no first message");
            first = first || publication.offer(b"first").is_ok();
            let _ = (publisher.poll(), poll(client));
            assert_eq!(poll_into(subscription, &mut seen, 8).0, Status::Ok.code());
            take_image_changes(subscription, &mut changes);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(seen.messages, [b"first".to_vec()]);
        assert_eq!(changes.len(), 1);
        let attach = changes[0];
        assert_eq!((attach.available, attach.lane), (1, 0));
        // Four 64 KiB terms on lanes 1 and 3 while nothing is polled.
        let payload = [7u8; 1000];
        for lane in [1, 3] {
            let lane = Lane::try_new(lane).unwrap();
            let mut sent = 0usize;
            while sent < 256 * 1000 {
                assert!(start.elapsed() < long, "lane {}: sent {sent}", lane.get());
                if publication.offer_on(lane, &payload).is_ok() {
                    sent += payload.len();
                }
                let _ = publisher.poll();
            }
        }
        let last = |seen: &Seen, lane: u32| {
            seen.messages
                .iter()
                .zip(&seen.infos)
                .any(|(message, info)| info.lane == lane && message == b"last")
        };
        let mut reports: Vec<(PollReport, usize)> = Vec::new();
        // A last message on each lane once both have rejoined, offered
        // again each round (a rejoin at the head passes what was sent
        // before it, and a lane may be lapped again while the receiver
        // catches up): after a report of each lane, or after polls enough
        // for both under the old poll, which shows none.
        let mut polls = 0u32;
        while !(last(&seen, 1) && last(&seen, 3)) {
            assert!(
                start.elapsed() < long,
                "{} reports, {} messages, {polls} polls",
                reports.len(),
                seen.messages.len()
            );
            let both = [1, 3]
                .iter()
                .all(|lane| reports.iter().any(|(report, _)| report.lane == *lane));
            if both || (!reporting && polls >= 16) {
                for lane in [1, 3] {
                    let _ = publication.offer_on(Lane::try_new(lane).unwrap(), b"last");
                }
            }
            polls = polls.checked_add(1).unwrap();
            let _ = (publisher.poll(), poll(client));
            if reporting {
                let (status, _, report) = poll_with(subscription, &mut seen, 64);
                assert_eq!(status, Status::Ok.code());
                if report.kind != REPORT_NONE {
                    reports.push((report, seen.infos.len()));
                }
            } else {
                assert_eq!(poll_into(subscription, &mut seen, 64).0, Status::Ok.code());
            }
            take_image_changes(subscription, &mut changes);
            std::thread::sleep(Duration::from_millis(1));
        }
        // Less than was sent on the two lanes, and no image change.
        assert!(payloads(&seen) < 512, "{}", payloads(&seen));
        assert_eq!(changes.len(), 1, "the attach alone");
        assert_eq!(replay::subscription_end(subscription).1.reason, END_NONE);
        if !reporting {
            assert_eq!(karyos_client_close(client), Status::Ok.code());
            continue;
        }
        assert!(
            reports
                .iter()
                .all(|(report, _)| report.lane == 1 || report.lane == 3),
            "{reports:?}"
        );
        for lane in [1, 3] {
            chained(&reports, lane, &attach, &seen);
        }
        assert_eq!(karyos_client_close(client), Status::Ok.code());
    }
}

/// karyos#1455: a report ends the call even when another lane stopped at
/// its seal in the same poll. A `karyos:ipc` subscription of every lane:
/// lane 1 is lapped, and lane 0 stands at the seal of a cutover with one
/// message in its successor. One call serves both: lane 1 reports its
/// overrun, and lane 0 stops at its seal, which alone makes the call
/// adopt the successor and poll again. A second round would write its
/// own report, of nothing, over the first, and the caller would never
/// hear of the loss: the call ends at the report instead, and lane 0's
/// message past the seal is a later call's.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn a_report_ends_the_call_though_another_lane_stopped_at_its_seal() {
    use karyos_sys::frame::Lane;
    use karyos_sys::sizing::{MIN_TERM_LENGTH, TermLength};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    let (_driven, cut, ours, theirs) = driven_lanes_asked(|driver, aggregate| {
        let _ = driver
            .reconfigure_aggregate(
                aggregate,
                karyos_driver::Reconfiguration {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 3,
                },
            )
            .unwrap();
    });
    let client = client::insert_embedded(Client::with_conductor(ours, test_context()))
        .unwrap()
        .raw();
    let every = SubscriptionOptions {
        lanes: LANES_EVERY,
        role: ROLE_OPTIONAL,
        rejoin: REJOIN_AT_HEAD,
        ..subscription_defaults()
    };
    // SAFETY: a live local of its stated size.
    let (status, subscription) = unsafe { add_subscription_with(client, STREAM_LANES, &every) };
    assert_eq!(status, Status::Ok.code());
    let mut publisher = Client::with_conductor(theirs, test_context());
    let mut publication = publisher
        .add_exclusive_publication("karyos:ipc", karyos_client::StreamId::new(STREAM_LANES))
        .unwrap();
    let (start, long) = (Instant::now(), Duration::from_secs(60));
    let mut offer = |lane: u8, message: &[u8]| {
        let lane = Lane::try_new(lane).unwrap();
        while publication.offer_on(lane, message).is_err() {
            assert!(start.elapsed() < long, "lane {}", lane.get());
            let _ = publisher.poll();
            idle();
        }
    };
    // Lane 1 is lapped, none of it read.
    let message = vec![7u8; 8000];
    let terms = MIN_TERM_LENGTH as usize * 4;
    for _ in 0..terms / message.len() {
        offer(1, &message);
    }
    // The cutover of every lane. Lane 0's publisher meets its seal, moves,
    // and its message is its successor's first: the reader of lane 0,
    // which read nothing, stands at the seal.
    cut.store(true, Ordering::Release);
    while cut.load(Ordering::Acquire) {
        assert!(start.elapsed() < long, "no cutover");
        idle();
    }
    offer(0, b"past the seal");
    // The subscription's first poll: no earlier one moved a lane.
    let mut seen = Seen::default();
    let (status, delivered, report) = poll_with(subscription, &mut seen, 8);
    assert_eq!((status, delivered), (Status::Ok.code(), 0), "{report:?}");
    assert_eq!(
        (report.kind, report.lane, report.image_id, report.detail),
        (REPORT_OVERRUN, 1, 0, OVERRUN_RESUMED),
        "the report was written over: {report:?}"
    );
    assert!(seen.messages.is_empty());
    // Later calls adopt lane 0's successor and deliver its message; the
    // overrun is reported no more.
    let past = b"past the seal".to_vec();
    while !seen.messages.contains(&past) {
        assert!(start.elapsed() < long, "lane 0 never moved");
        let _ = poll(client);
        let (status, _, report) = poll_with(subscription, &mut seen, 8);
        assert_eq!(status, Status::Ok.code());
        assert_ne!(report.kind, REPORT_OVERRUN, "reported twice: {report:?}");
        idle();
    }
    assert_eq!(karyos_subscription_close(subscription), Status::Ok.code());
    assert_eq!(karyos_client_close(client), Status::Ok.code());
}
