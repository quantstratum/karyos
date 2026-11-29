// SPDX-License-Identifier: Apache-2.0

//! The Cluster client over the C ABI allocates nothing once registered
//! (karyos#698; the Cluster's hard gate, SPEC.md §9): a steady stream of
//! submits, answers, redirects and their resends, timeouts and retries,
//! leader announcements and polls, through the exported symbols, on an
//! established handle. Open and registration reserve everything; this
//! binary's counting allocator proves the rest allocates nothing.

// Test helpers outside `#[test]` functions.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use karyos_ffi as _;
use karyos_sys::alloc_count::{CountingAllocator, count_allocations};

mod support {
    #[allow(dead_code, reason = "each test binary calls a part of the ABI")]
    pub mod abi;
}

use support::abi::{self, ClusterBounds, ClusterSend, ClusterStamp, Detail};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const LIVE: [u8; 32] = [0x11; 32];
const WINDOW: u32 = 8;

// `KARYOS_CLUSTER_REPLY_*` and `KARYOS_CLUSTER_EVENT_*` of karyos.h.
const REPLY_APPLIED: u32 = 1;
const REPLY_REDIRECT: u32 = 9;
const EVENT_COMPLETED: usize = 1;
const EVENT_RESEND: usize = 2;
const EVENT_UNKNOWN: usize = 3;
const EVENT_LEADER_CHANGED: usize = 11;

fn stamp() -> ClusterStamp {
    ClusterStamp {
        size: u32::try_from(size_of::<ClusterStamp>()).unwrap(),
        reserved: 0,
        generation: 1,
        cluster: LIVE,
    }
}

fn send() -> ClusterSend {
    ClusterSend {
        size: u32::try_from(size_of::<ClusterSend>()).unwrap(),
        attempt: 0,
        to: 0,
        client: 0,
        epoch: 0,
        sequence: 0,
        lowest_unanswered: 0,
        cluster: [0; 32],
    }
}

fn detail() -> Detail {
    Detail {
        size: u32::try_from(size_of::<Detail>()).unwrap(),
        reserved: 0,
        code: 0,
        value: 0,
    }
}

/// A key as `karyos_cluster_client_replied` and `_timed_out` take it.
const fn key(send: &ClusterSend) -> (u64, u64, u32) {
    (send.epoch, send.sequence, send.attempt)
}

/// One round of every steady-state call, checked: what each poll hands
/// over is the event the feed before it reported.
fn round(cluster: u64, events: &mut [u32; 16]) {
    let (mut sent, mut detail) = (send(), detail());
    let from = stamp();
    let poll = |events: &mut [u32; 16]| {
        let (status, _, counts) = abi::cluster_client_poll_counting(cluster, u32::MAX);
        assert_eq!(status, 0);
        for (total, count) in events.iter_mut().zip(counts) {
            *total = total.saturating_add(count);
        }
    };
    // A request applied.
    assert_eq!(
        abi::cluster_client_submit_into(cluster, &mut sent, &mut detail),
        0
    );
    assert_eq!(
        abi::cluster_client_replied(cluster, key(&sent), &from, REPLY_APPLIED, 0),
        0
    );
    poll(events);
    // A redirect to server 2, its resend handed over and answered.
    assert_eq!(
        abi::cluster_client_submit_into(cluster, &mut sent, &mut detail),
        0
    );
    assert_eq!(
        abi::cluster_client_replied(cluster, key(&sent), &from, REPLY_REDIRECT, 2),
        0
    );
    poll(events);
    let resent = (sent.epoch, sent.sequence, sent.attempt.saturating_add(1));
    assert_eq!(
        abi::cluster_client_replied(cluster, resent, &from, REPLY_APPLIED, 0),
        0
    );
    poll(events);
    // A timeout makes a request unknown; the caller's retry settles it.
    assert_eq!(
        abi::cluster_client_submit_into(cluster, &mut sent, &mut detail),
        0
    );
    assert_eq!(abi::cluster_client_timed_out(cluster, key(&sent)), 0);
    poll(events);
    let sequence = sent.sequence;
    assert_eq!(
        abi::cluster_client_retry_into(cluster, sequence, &mut sent, &mut detail),
        0
    );
    assert_eq!(
        abi::cluster_client_replied(cluster, key(&sent), &from, REPLY_APPLIED, 0),
        0
    );
    poll(events);
    // A redirect whose resend is overtaken by a leader announcement back
    // to server 1: the resend is dropped, the request unknown, then
    // retried and applied.
    assert_eq!(
        abi::cluster_client_submit_into(cluster, &mut sent, &mut detail),
        0
    );
    assert_eq!(
        abi::cluster_client_replied(cluster, key(&sent), &from, REPLY_REDIRECT, 2),
        0
    );
    assert_eq!(
        abi::cluster_client_leader_changed(cluster, Some(1), &from),
        0
    );
    poll(events);
    let sequence = sent.sequence;
    assert_eq!(
        abi::cluster_client_retry_into(cluster, sequence, &mut sent, &mut detail),
        0
    );
    assert_eq!(
        abi::cluster_client_replied(cluster, key(&sent), &from, REPLY_APPLIED, 0),
        0
    );
    poll(events);
    assert_eq!(abi::cluster_client_generation(cluster), (0, 1));
}

#[test]
fn the_steady_state_calls_allocate_nothing() {
    let mut options = abi::cluster_client_options();
    options.client_id = 9;
    options.has_leader = 1;
    options.leader = 1;
    options.primary = LIVE;
    let (status, cluster) = abi::cluster_client_open_sized(&options, options.size);
    assert_eq!(status, 0);
    let bounds = ClusterBounds {
        size: u32::try_from(size_of::<ClusterBounds>()).unwrap(),
        sessions: 4,
        window: WINDOW,
        response_bytes: 64,
        ttl_ns: 1_000_000,
    };
    assert_eq!(
        abi::cluster_client_registered(cluster, 7, &bounds, &stamp()),
        0
    );
    let mut events = [0u32; 16];
    // A warm-up round outside the count: the handle table's and the
    // thread's first touches.
    round(cluster, &mut events);
    let mut counted = [0u32; 16];
    let ((), allocations) = count_allocations(|| {
        for _ in 0..100 {
            round(cluster, &mut counted);
        }
    });
    assert_eq!(allocations, 0);
    // Each round: 4 completions, 1 resend handed over (the other dropped),
    // 2 unknowns, and 2 leader changes (1 to 2 and back).
    assert_eq!(counted[EVENT_COMPLETED], 400);
    assert_eq!(counted[EVENT_RESEND], 100);
    assert_eq!(counted[EVENT_UNKNOWN], 200);
    assert_eq!(counted[EVENT_LEADER_CHANGED], 200);
    assert_eq!(abi::cluster_client_close(cluster), 0);
}
