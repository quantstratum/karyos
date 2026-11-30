// SPDX-License-Identifier: Apache-2.0

//! The Cluster client over the C ABI allocates, reallocates and frees
//! nothing once registered (karyos#698; the Cluster's hard gate, SPEC.md
//! §9): a steady stream of submits, answers, redirects and their resends,
//! timeouts and retries, leader announcements, an expiry and the new
//! session after it, the refusals (`KARYOS_E_WINDOW_FULL`,
//! `_TOO_MANY_PENDING`, `_NO_LEADER`, `_NOT_OUTSTANDING`) and the polls,
//! through the exported symbols, on an established handle. Open and the
//! first registration reserve everything; this binary's counting
//! allocator proves the rest touches the heap not at all.

// Test helpers outside `#[test]` functions.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use karyos_ffi as _;
use karyos_sys::alloc_count::{CountingAllocator, count};

mod support {
    #[allow(dead_code, reason = "each test binary calls a part of the ABI")]
    pub mod abi;
}

use support::abi::{self, CLUSTER_EVENT_KINDS, ClusterBounds, ClusterSend, ClusterStamp, Detail};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const LIVE: [u8; 32] = [0x11; 32];
const WINDOW: u32 = 8;
const SLOTS: usize = WINDOW as usize;
const EPOCH: u64 = 7;
/// The rounds counted, after one warm-up round.
const ROUNDS: u32 = 100;

// `KARYOS_CLUSTER_REPLY_*`, `KARYOS_CLUSTER_EVENT_*` and the statuses of
// karyos.h.
const REPLY_APPLIED: u32 = 1;
const REPLY_SESSION_EXPIRED: u32 = 5;
const REPLY_REDIRECT: u32 = 9;
const REPLY_REDIRECT_NO_LEADER: u32 = 10;
const EVENT_COMPLETED: usize = 1;
const EVENT_RESEND: usize = 2;
const EVENT_UNKNOWN: usize = 3;
const EVENT_EXPIRED: usize = 4;
const EVENT_NO_LEADER: usize = 9;
const EVENT_LEADER_CHANGED: usize = 11;
const OK: i32 = 0;
const WINDOW_FULL: i32 = 8;
const NO_LEADER: i32 = 9;
const NOT_OUTSTANDING: i32 = 113;
const TOO_MANY_PENDING: i32 = 302;

/// What one round reports, by kind: the completions of its five single
/// requests and its full window; the unknowns of a timeout, two
/// announcements and the expiry's two requests plus the window's two
/// timeouts; one resend handed over (three are removed before a poll).
const COMPLETED_PER_ROUND: u32 = 5 + WINDOW;
const RESENDS_PER_ROUND: u32 = 1;
const UNKNOWN_PER_ROUND: u32 = 5 + 2 * WINDOW;
const EXPIRED_PER_ROUND: u32 = 1;
const NO_LEADER_PER_ROUND: u32 = 1;
const LEADER_CHANGES_PER_ROUND: u32 = 4;

type Counts = [u32; CLUSTER_EVENT_KINDS];

fn stamp() -> ClusterStamp {
    ClusterStamp {
        size: u32::try_from(size_of::<ClusterStamp>()).unwrap(),
        reserved: 0,
        generation: 1,
        cluster: LIVE,
    }
}

fn bounds() -> ClusterBounds {
    ClusterBounds {
        size: u32::try_from(size_of::<ClusterBounds>()).unwrap(),
        sessions: 4,
        window: WINDOW,
        response_bytes: 64,
        ttl_ns: 1_000_000,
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

/// The client under test, with no heap of its own: every call goes
/// through the exports into caller-owned structs.
struct Steady {
    cluster: u64,
    events: Counts,
    sent: [ClusterSend; SLOTS],
    detail: Detail,
}

impl Steady {
    fn poll(&mut self) {
        let (status, _, counts) = abi::cluster_client_poll_counting(self.cluster, u32::MAX);
        assert_eq!(status, OK);
        for (total, count) in self.events.iter_mut().zip(counts) {
            *total = total.saturating_add(count);
        }
    }

    fn submit(&mut self, at: usize) -> i32 {
        abi::cluster_client_submit_into(self.cluster, &mut self.sent[at], &mut self.detail)
    }

    fn retry(&mut self, at: usize) -> i32 {
        let sequence = self.sent[at].sequence;
        abi::cluster_client_retry_into(self.cluster, sequence, &mut self.sent[at], &mut self.detail)
    }

    fn reply(&self, at: usize, reply: u32, value: u64) -> i32 {
        abi::cluster_client_replied(self.cluster, key(&self.sent[at]), &stamp(), reply, value)
    }

    fn timed_out(&self, at: usize) -> i32 {
        abi::cluster_client_timed_out(self.cluster, key(&self.sent[at]))
    }

    fn leader(&self, leader: Option<u64>) -> i32 {
        abi::cluster_client_leader_changed(self.cluster, leader, &stamp())
    }

    /// One round of every steady-state call and refusal, checked.
    fn round(&mut self) {
        // A request applied.
        assert_eq!(self.submit(0), OK);
        assert_eq!(self.reply(0, REPLY_APPLIED, 0), OK);
        self.poll();
        // A redirect to server 2, its resend handed over and answered.
        assert_eq!(self.submit(0), OK);
        assert_eq!(self.reply(0, REPLY_REDIRECT, 2), OK);
        self.poll();
        self.sent[0].attempt = self.sent[0].attempt.saturating_add(1);
        assert_eq!(self.reply(0, REPLY_APPLIED, 0), OK);
        self.poll();
        // A redirect whose queued resend a retry overtakes, then a
        // timeout makes it unknown; the caller's retry settles it.
        assert_eq!(self.submit(0), OK);
        assert_eq!(self.reply(0, REPLY_REDIRECT, 2), OK);
        assert_eq!(self.retry(0), OK);
        assert_eq!(self.timed_out(0), OK);
        self.poll();
        assert_eq!(self.retry(0), OK);
        assert_eq!(self.reply(0, REPLY_APPLIED, 0), OK);
        self.poll();
        // A redirect overtaken by a leader announcement back to 1: the
        // resend is removed, the request unknown, then retried, applied.
        assert_eq!(self.submit(0), OK);
        assert_eq!(self.reply(0, REPLY_REDIRECT, 2), OK);
        assert_eq!(self.leader(Some(1)), OK);
        self.poll();
        assert_eq!(self.retry(0), OK);
        assert_eq!(self.reply(0, REPLY_APPLIED, 0), OK);
        self.poll();
        // A full window, refused past it; a retry of nothing outstanding.
        for at in 0..SLOTS {
            assert_eq!(self.submit(at), OK);
        }
        let mut spare = send();
        assert_eq!(
            abi::cluster_client_submit_into(self.cluster, &mut spare, &mut self.detail),
            WINDOW_FULL
        );
        assert_eq!(
            abi::cluster_client_retry_into(self.cluster, u64::MAX, &mut spare, &mut self.detail),
            NOT_OUTSTANDING
        );
        // Unpolled events past the room: the feed is refused until a poll.
        for at in 0..SLOTS {
            assert_eq!(self.timed_out(at), OK);
        }
        for at in 0..SLOTS {
            assert_eq!(self.retry(at), OK);
        }
        let mut refused = false;
        for at in 0..SLOTS {
            match self.timed_out(at) {
                OK => {}
                TOO_MANY_PENDING => {
                    refused = true;
                    self.poll();
                    assert_eq!(self.timed_out(at), OK);
                }
                status => panic!("timed out: {status}"),
            }
        }
        assert!(refused);
        self.poll();
        for at in 0..SLOTS {
            assert_eq!(self.retry(at), OK);
            assert_eq!(self.reply(at, REPLY_APPLIED, 0), OK);
        }
        self.poll();
        // No leader: a submit is refused until an announcement names one.
        assert_eq!(self.submit(0), OK);
        assert_eq!(self.reply(0, REPLY_REDIRECT_NO_LEADER, 0), OK);
        let mut spare = send();
        assert_eq!(
            abi::cluster_client_submit_into(self.cluster, &mut spare, &mut self.detail),
            NO_LEADER
        );
        assert_eq!(self.leader(Some(1)), OK);
        self.poll();
        assert_eq!(self.retry(0), OK);
        assert_eq!(self.reply(0, REPLY_APPLIED, 0), OK);
        // An expiry with a resend queued: removed, every request unknown,
        // and the same window registered again.
        assert_eq!(self.submit(0), OK);
        assert_eq!(self.submit(1), OK);
        assert_eq!(self.reply(0, REPLY_REDIRECT, 1), OK);
        assert_eq!(self.reply(1, REPLY_SESSION_EXPIRED, 0), OK);
        self.poll();
        assert_eq!(
            abi::cluster_client_registered(self.cluster, EPOCH, &bounds(), &stamp()),
            OK
        );
        self.poll();
        assert_eq!(abi::cluster_client_generation(self.cluster), (OK, 1));
    }
}

#[test]
fn the_steady_state_calls_touch_no_heap() {
    let mut options = abi::cluster_client_options();
    options.client_id = 9;
    options.has_leader = 1;
    options.leader = 1;
    options.primary = LIVE;
    let (status, cluster) = abi::cluster_client_open_sized(&options, options.size);
    assert_eq!(status, OK);
    assert_eq!(
        abi::cluster_client_registered(cluster, EPOCH, &bounds(), &stamp()),
        OK
    );
    let mut steady = Steady {
        cluster,
        events: [0; CLUSTER_EVENT_KINDS],
        sent: [send(); SLOTS],
        detail: detail(),
    };
    // A warm-up round outside the count: the handle table's and the
    // thread's first touches.
    steady.round();
    steady.events = [0; CLUSTER_EVENT_KINDS];
    let ((), operations) = count(|| {
        for _ in 0..ROUNDS {
            steady.round();
        }
    });
    assert_eq!(operations, 0, "allocations, reallocations and frees");
    let counted = steady.events;
    assert_eq!(counted[EVENT_COMPLETED], COMPLETED_PER_ROUND * ROUNDS);
    assert_eq!(counted[EVENT_RESEND], RESENDS_PER_ROUND * ROUNDS);
    assert_eq!(counted[EVENT_UNKNOWN], UNKNOWN_PER_ROUND * ROUNDS);
    assert_eq!(counted[EVENT_EXPIRED], EXPIRED_PER_ROUND * ROUNDS);
    assert_eq!(counted[EVENT_NO_LEADER], NO_LEADER_PER_ROUND * ROUNDS);
    assert_eq!(
        counted[EVENT_LEADER_CHANGED],
        LEADER_CHANGES_PER_ROUND * ROUNDS
    );
    assert_eq!(abi::cluster_client_close(cluster), OK);
}
