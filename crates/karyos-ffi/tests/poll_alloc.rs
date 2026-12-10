// SPDX-License-Identifier: Apache-2.0

//! A subscription's poll over the C ABI allocates, reallocates and frees
//! nothing (karyos#1455, karyos#1456; `rules/global_rules.md`, the data
//! path): `karyos_subscription_poll` and `karyos_subscription_poll_with`
//! through the exported symbols, on `karyos:ipc` subscriptions of an
//! embedded driver's clients. Counted, each for both calls: polls that
//! find nothing; polls that deliver; the poll that meets an overrun under
//! `KARYOS_REJOIN_AT_HEAD`, which the new call reports, and the polls
//! after it; the poll on which `KARYOS_REJOIN_CLOSE` closes the
//! subscription, and the polls after it. This binary's counting allocator
//! counts the calling thread, which is the poll's; the driver runs on its
//! own.
//!
//! Native only (MIRI.md, the profile): both tests drive a started driver,
//! whose thread yields while idle, and lap a reader with 300 offers in
//! loops that yield, which costs hours under Miri and adds no unsafe site:
//! the report's checks and writes run under Miri in
//! `src/abi/tests/report.rs`. What is counted here, the allocator's calls
//! on the polling thread, is a native property.
//!
//! Not here: a client of a driver in another process, whose handle holds
//! an export (karyos-client's own counted tests cover its poll), a
//! `karyos:udp` image, and the Archive rejoin.

// Test helpers outside `#[test]` functions.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use karyos_ffi as _;
use karyos_sys::alloc_count::{CountingAllocator, count, count_allocations};

mod support {
    #[allow(dead_code, reason = "each test binary calls a part of the ABI")]
    pub mod abi;
}

use support::abi::{self, PollReport, Tally};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

// The statuses and constants of karyos.h this test reads.
const OK: i32 = 0;
const BACK_PRESSURED: i32 = 1;
const NOT_CONNECTED: i32 = 2;
const ADMIN_ACTION: i32 = 3;
const CLOSED_BY_OVERRUN: i32 = 201;
const ROLE_OPTIONAL: u32 = 1;
const REJOIN_AT_HEAD: u32 = 0;
const REJOIN_CLOSE: u32 = 1;
const IDLE_YIELD: u32 = 1;
const REPORT_NONE: u32 = 0;
const REPORT_OVERRUN: u32 = 1;
const OVERRUN_RESUMED: u32 = 1;
const OVERRUN_CLOSED: u32 = 2;

const STREAM: i32 = 1456;
/// More than four of the stream's 64 KiB terms, in messages of 1000
/// bytes: an optional reader that reads none of them is lapped.
const LAP: u32 = 300;

/// A started embedded driver with [`STREAM`].
fn driver() -> u64 {
    let (status, driver) = abi::driver_create();
    assert_eq!(status, OK);
    let (status, options) = abi::stream_options(STREAM);
    assert_eq!(status, OK);
    let (status, _) = abi::driver_add_stream(driver, &options);
    assert_eq!(status, OK);
    assert_eq!(abi::driver_start(driver, IDLE_YIELD, 0), OK);
    driver
}

/// A client of `driver` and its optional subscription of [`STREAM`] under
/// `rejoin`.
fn reader(driver: u64, rejoin: u32) -> (u64, u64) {
    let (status, client) = abi::driver_connect(driver);
    assert_eq!(status, OK);
    let (status, mut options) = abi::subscription_options();
    assert_eq!(status, OK);
    options.role = ROLE_OPTIONAL;
    options.rejoin = rejoin;
    let (status, subscription) = abi::client_add_subscription_with(
        client,
        c"karyos:ipc",
        STREAM,
        &options,
        u32::try_from(size_of_val(&options)).unwrap(),
    );
    assert_eq!(status, OK);
    (client, subscription)
}

/// `payload` offered on `publication`, however long the stream takes.
fn offered(publication: u64, payload: &[u8]) {
    let start = std::time::Instant::now();
    loop {
        match abi::publication_offer(publication, payload) {
            OK => return,
            BACK_PRESSURED | NOT_CONNECTED | ADMIN_ACTION => {
                assert!(start.elapsed() < std::time::Duration::from_secs(120));
                std::thread::yield_now();
            }
            other => panic!("offer answered {other}"),
        }
    }
}

/// The allocations (reallocations included) and the frees of `call` on
/// this thread, apart.
fn counted<R>(call: impl FnOnce() -> R) -> (R, (u64, u64)) {
    let ((result, operations), allocations) = count_allocations(|| count(call));
    (result, (allocations, operations - allocations))
}

/// One counted poll of `subscription`, with the old call or the new: the
/// status, the count, the report (of nothing, for the old call) and the
/// allocations and frees of the call.
fn polled(
    subscription: u64,
    reporting: bool,
    tally: &mut Tally,
) -> (i32, u32, PollReport, (u64, u64)) {
    if reporting {
        let ((status, delivered, report), operations) =
            counted(|| abi::subscription_poll_with_tally(subscription, 8, tally));
        (status, delivered, report, operations)
    } else {
        let ((status, delivered), operations) =
            counted(|| abi::subscription_poll_tally(subscription, 8, tally));
        (status, delivered, PollReport::default(), operations)
    }
}

/// Neither call allocates or frees: with nothing to read, while it
/// delivers, at an overrun it rejoins after, and after it.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn a_poll_that_delivers_or_rejoins_allocates_and_frees_nothing() {
    for reporting in [false, true] {
        let driver = driver();
        let (client, subscription) = reader(driver, REJOIN_AT_HEAD);
        let (status, publication) = abi::client_add_ipc_publication(client, STREAM);
        assert_eq!(status, OK);
        // Warm-up, not counted: the first delivery.
        offered(publication, b"first");
        let mut tally = Tally::default();
        let start = std::time::Instant::now();
        while tally.messages == 0 {
            assert!(start.elapsed() < std::time::Duration::from_secs(120));
            let _ = abi::client_poll(client);
            let (status, _, _, _) = polled(subscription, reporting, &mut tally);
            assert_eq!(status, OK);
        }
        // The control: the counter sees this thread's poll. The kit's
        // keeping handler copies each message, which allocates.
        offered(publication, b"kept");
        let (kept, operations) = count(|| {
            let mut messages = 0;
            while messages == 0 {
                assert!(start.elapsed() < std::time::Duration::from_secs(120));
                let (status, _, seen, _) =
                    abi::subscription_poll(subscription, 8, abi::OnMessage::Keep);
                assert_eq!(status, OK);
                messages = seen.len();
            }
            messages
        });
        assert_eq!(kept, 1);
        assert!(operations > 0, "the counter does not see the poll");
        // Nothing to read.
        for _ in 0..16 {
            let (status, delivered, report, operations) =
                polled(subscription, reporting, &mut tally);
            assert_eq!((status, delivered, report.kind), (OK, 0, REPORT_NONE));
            assert_eq!(operations, (0, 0), "an empty poll, reporting {reporting}");
        }
        // Deliveries, of several lengths.
        let mut tally = Tally::default();
        for length in [1usize, 100, 1000, 4000] {
            offered(publication, &vec![7u8; length]);
        }
        while tally.messages < 4 {
            assert!(start.elapsed() < std::time::Duration::from_secs(120));
            let (status, _, report, operations) = polled(subscription, reporting, &mut tally);
            assert_eq!((status, report.kind), (OK, REPORT_NONE));
            assert_eq!(
                operations,
                (0, 0),
                "a delivering poll, reporting {reporting}"
            );
        }
        assert_eq!(tally.bytes, 5101);
        // The overrun: the poll that meets it, and those that follow.
        let lost = vec![9u8; 1000];
        for _ in 0..LAP {
            offered(publication, &lost);
        }
        let mut tally = Tally::default();
        let (status, delivered, report, operations) = polled(subscription, reporting, &mut tally);
        assert_eq!(
            operations,
            (0, 0),
            "the poll at the overrun, reporting {reporting}"
        );
        assert_eq!((status, delivered), (OK, 0));
        if reporting {
            assert_eq!(
                (report.kind, report.lane, report.detail),
                (REPORT_OVERRUN, 0, OVERRUN_RESUMED),
                "{report:?}"
            );
        }
        offered(publication, b"after");
        let mut reports = 0u32;
        while tally.messages == 0 {
            assert!(start.elapsed() < std::time::Duration::from_secs(120));
            let (status, _, report, operations) = polled(subscription, reporting, &mut tally);
            assert_eq!(status, OK);
            assert_eq!(
                operations,
                (0, 0),
                "a poll after the overrun, reporting {reporting}"
            );
            reports += u32::from(report.kind != REPORT_NONE);
        }
        assert_eq!(reports, 0, "the overrun was reported once");
        assert_eq!(abi::client_close(client), OK);
        assert_eq!(abi::driver_close(driver), OK);
    }
}

/// Neither call allocates or frees on the poll that closes a subscription
/// by its rejoin policy, nor on those after it.
#[test]
#[cfg_attr(miri, ignore = "driver integration; covered natively")]
fn a_poll_that_closes_by_the_rejoin_policy_allocates_and_frees_nothing() {
    for reporting in [false, true] {
        let driver = driver();
        let (client, subscription) = reader(driver, REJOIN_CLOSE);
        let (status, publication) = abi::client_add_ipc_publication(client, STREAM);
        assert_eq!(status, OK);
        // Warm-up, not counted: the first delivery.
        offered(publication, b"first");
        let mut tally = Tally::default();
        let start = std::time::Instant::now();
        while tally.messages == 0 {
            assert!(start.elapsed() < std::time::Duration::from_secs(120));
            let _ = abi::client_poll(client);
            let (status, _, _, _) = polled(subscription, reporting, &mut tally);
            assert_eq!(status, OK);
        }
        let lost = vec![9u8; 1000];
        for _ in 0..LAP {
            offered(publication, &lost);
        }
        let mut tally = Tally::default();
        let (status, delivered, report, operations) = polled(subscription, reporting, &mut tally);
        assert_eq!(
            operations,
            (0, 0),
            "the poll that closes, reporting {reporting}"
        );
        assert_eq!((status, delivered), (CLOSED_BY_OVERRUN, 0));
        if reporting {
            assert_eq!(
                (report.kind, report.lane, report.detail),
                (REPORT_OVERRUN, 0, OVERRUN_CLOSED),
                "{report:?}"
            );
        }
        for _ in 0..4 {
            let (status, delivered, report, operations) =
                polled(subscription, reporting, &mut tally);
            assert_eq!(
                operations,
                (0, 0),
                "a poll after the close, reporting {reporting}"
            );
            assert_eq!(
                (status, delivered, report.kind),
                (CLOSED_BY_OVERRUN, 0, REPORT_NONE)
            );
        }
        assert_eq!(tally, Tally::default());
        assert_eq!(abi::client_close(client), OK);
        assert_eq!(abi::driver_close(driver), OK);
    }
}
