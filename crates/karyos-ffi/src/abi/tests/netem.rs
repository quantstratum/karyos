// SPDX-License-Identifier: Apache-2.0

//! The C ABI's network fault test (karyos#1455): an unreliable
//! `karyos:udp` channel over the loopback that `scripts/netem-test.sh`
//! shapes with tc netem (loss, reorder, delay, duplicate). Ignored in the
//! normal suites, and it refuses to run outside the job, as the driver's
//! own tests do (karyos-driver, `net::e2e::netem`).
//!
//! - N12: N1 through the C ABI. An unreliable channel delivers each
//!   message at most once and in order, and every message it does not
//!   deliver lies in a range `karyos_subscription_poll_with` reported as
//!   skipped, with the image and the lane; `karyos_subscription_poll`
//!   would have said nothing of it.

#![allow(
    clippy::print_stdout,
    reason = "the job's log records what the faults did (run with --nocapture)"
)]

use super::report::poll_with;
use super::*;

/// The publication's term length, which its URI sets.
const TERM: u64 = 65536;

/// The bytes a 1000-byte message takes in a term: its 32-byte header,
/// aligned to 32.
const FRAME: u64 = 1056;

/// The messages the test accounts for.
const COUNT: u32 = 2000;

/// The messages sent after them, so that a loss among the last of
/// [`COUNT`] is followed by something that shows it.
const TAIL: u32 = 400;

/// The stream position of message `n` of a log that holds only 1000-byte
/// messages from position 0: 62 to a term, whose last 64 bytes are padding.
fn position(n: u32) -> u64 {
    let per_term = u32::try_from(TERM / FRAME).unwrap();
    u64::from(n / per_term) * TERM + u64::from(n % per_term) * FRAME
}

/// The number a message of the test carries in its first four bytes.
fn number(message: &[u8]) -> u32 {
    u32::from_le_bytes(message[..4].try_into().unwrap())
}

/// N12: over loss, reordering and duplication, a required subscription of
/// an unreliable channel read through `karyos_subscription_poll_with`
/// gets each message at most once and in order, at its position, and
/// every message it does not get, from the first one delivered on, lies
/// in a range a poll reported as skipped. Each report is of the image the
/// attach announced and of lane 0, resumes at its range's end, follows
/// every message delivered below its range and precedes every message
/// past it; no report covers a delivered message. What lies below the
/// first message delivered is the join's, which an image change tells.
#[test]
#[ignore = "runs under scripts/netem-test.sh"]
fn n12_a_range_an_unreliable_channel_lost_is_reported_as_skipped() {
    assert_eq!(
        std::env::var("KARYOS_NETEM_ACTIVE").as_deref(),
        Ok("1"),
        "run through scripts/netem-test.sh (tc netem on the container's loopback)"
    );
    let _drivers = crate::test_drivers::drivers(1);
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
    let receive = std::ffi::CString::new(format!(
        "karyos:udp?endpoint=127.0.0.1:{port}|reliable=false"
    ))
    .unwrap();
    let send = std::ffi::CString::new(format!(
        "karyos:udp?endpoint=127.0.0.1:{port}|interface=127.0.0.1|term-length={TERM}|reliable=false"
    ))
    .unwrap();
    // The defaults: a required reader of lane 0, which is never overrun,
    // so every report is of the channel's loss.
    let options = subscription_defaults();
    let mut subscription = 0;
    // SAFETY: live C string, options and `u64`; no detail.
    let status = unsafe {
        karyos_client_add_subscription_with(
            subscriber,
            receive.as_ptr(),
            1455,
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
            1455,
            &mut publication,
            core::ptr::null_mut(),
        )
    };
    assert_eq!(status, Status::Ok.code());
    opened.publication = publication;

    let (start, long) = (
        std::time::Instant::now(),
        std::time::Duration::from_secs(300),
    );
    let mut sent = 0u32;
    let mut seen = Seen::default();
    let mut changes = Vec::new();
    // The numbers delivered, in order.
    let mut delivered: Vec<u32> = Vec::new();
    // Each report, with how many messages had been delivered when it came.
    let mut reports: Vec<(PollReport, usize)> = Vec::new();
    // Messages below it, from the first delivered on, were delivered or
    // lie in a reported range.
    let mut accounted: Option<u32> = None;
    while accounted != Some(COUNT) {
        assert!(
            start.elapsed() < long,
            "sent {sent}, delivered {}, {} reports, accounted {accounted:?}",
            delivered.len(),
            reports.len()
        );
        for _ in 0..16 {
            if sent == COUNT + TAIL {
                break;
            }
            let mut payload = [0u8; 1000];
            payload[..4].copy_from_slice(&sent.to_le_bytes());
            if offer(publication, &payload).0 != Status::Ok.code() {
                break;
            }
            sent += 1;
        }
        let _ = poll(publisher);
        let _ = poll(subscriber);
        // One message a call: a call reports at most one thing, after the
        // messages it delivered, so each report is placed to the message.
        for _ in 0..32 {
            let (status, count, report) = poll_with(subscription, &mut seen, 1);
            assert_eq!(status, Status::Ok.code());
            if report.kind != REPORT_NONE {
                reports.push((report, seen.messages.len()));
            } else if count == 0 {
                break;
            }
        }
        take_image_changes(subscription, &mut changes);
        for (message, info) in seen.messages.iter().zip(&seen.infos).skip(delivered.len()) {
            let n = number(message);
            assert!(
                delivered.last().is_none_or(|last| n > *last),
                "{n} after {:?}: at most once, in order",
                delivered.last()
            );
            assert_eq!((info.lane, info.position), (0, position(n)), "message {n}");
            delivered.push(n);
        }
        let in_range = |n: u32| {
            reports
                .iter()
                .any(|(report, _)| report.from <= position(n) && position(n) < report.to)
        };
        if let Some(first) = delivered.first() {
            let mut next = accounted.unwrap_or(*first).min(COUNT);
            while next < COUNT && (delivered.binary_search(&next).is_ok() || in_range(next)) {
                next += 1;
            }
            accounted = Some(next);
        }
        idle();
    }

    assert_eq!(changes.len(), 1, "one image, attached once: {changes:?}");
    let attach = changes[0];
    assert_eq!((attach.available, attach.lane), (1, 0));
    assert_ne!(attach.image_id, 0);
    let mut local_gaps = 0u32;
    for (report, after) in &reports {
        assert_eq!(
            (report.kind, report.lane, report.reserved),
            (REPORT_SKIPPED, 0, 0),
            "{report:?}"
        );
        assert_eq!(
            (report.image_id, report.session_id),
            (attach.image_id, attach.session_id),
            "{report:?}"
        );
        assert!(report.to > report.from, "{report:?}");
        assert_eq!(report.resume, report.to, "{report:?}");
        assert!(
            (SKIP_MESSAGE_TOO_LARGE..=SKIP_LOCAL_GAP).contains(&report.detail),
            "{report:?}"
        );
        local_gaps += u32::from(report.detail == SKIP_LOCAL_GAP);
        // It follows what was delivered below it and precedes the rest.
        for (index, info) in seen.infos.iter().enumerate() {
            if index < *after {
                assert!(info.position < report.from, "{} {report:?}", info.position);
            } else {
                assert!(info.position >= report.to, "{} {report:?}", info.position);
            }
        }
    }
    let first = delivered.first().copied().unwrap_or(COUNT);
    let got = u32::try_from(delivered.iter().filter(|n| **n < COUNT).count()).unwrap();
    println!(
        "N12: sent {sent}, first delivered {first} (join loss {} to {}), delivered {got} of the \
         {} from it to {COUNT}, {} skipped ranges reported, {local_gaps} of them local gaps",
        attach.join_loss_from,
        attach.join_loss_to,
        COUNT - first.min(COUNT),
        reports.len(),
    );
    assert!(local_gaps > 0, "no loss over {COUNT} messages: netem idle?");
    assert_eq!(karyos_client_close(subscriber), Status::Ok.code());
    drop(opened);
}
