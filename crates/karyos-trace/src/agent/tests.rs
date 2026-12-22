// SPDX-License-Identifier: Apache-2.0

// Tests of the trace agent (`quantstratum-docs:
// karyos/design/trace-data-path.md`, "Tests", the parts batch p6a can show
// without the client).

use std::io;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use karyos_protocol::frame::Lane;

use super::*;
use crate::journal::{Collected, ObserverId, TraceCollector, trace_journal};

/// A deterministic source that fails the test if it is asked to fill while
/// `armed`: only the control path may refill.
struct Words {
    next: u64,
    armed: Arc<AtomicBool>,
}

impl RandomSource for Words {
    fn fill(&mut self, words: &mut [u64]) -> io::Result<()> {
        assert!(
            !self.armed.load(Ordering::SeqCst),
            "the data path asked for a refill"
        );
        for word in words {
            self.next += 1;
            *word = self.next;
        }
        Ok(())
    }
}

const DOMAIN: u64 = 11;

const PUBLICATION: PublicationIdentity = PublicationIdentity {
    driver: [1, 2],
    registration: 3,
    stream_id: 10,
    session_id: -4,
    incarnation: 1,
};

fn context() -> PublishContext {
    PublishContext {
        publication: PUBLICATION,
        lane: Lane::ZERO,
    }
}

type Agent = TraceAgent<Words, MonotonicClock>;

fn new_agent(
    policy: Sampling,
    ids: usize,
    capacity: usize,
) -> (Agent, TraceCollector, Arc<AtomicBool>) {
    let armed = Arc::new(AtomicBool::new(false));
    let source = Words {
        next: 0,
        armed: Arc::clone(&armed),
    };
    let ids = BufferedIds::new(ids, source).unwrap();
    let observer = ObserverId {
        driver: [1, 2],
        journal: 5,
    };
    let (writer, collector) = trace_journal(capacity, 4, observer, DOMAIN).unwrap();
    let agent = TraceAgent::new(policy, ids, MonotonicClock::new(DOMAIN), writer);
    armed.store(true, Ordering::SeqCst);
    (agent, collector, armed)
}

fn records(collector: &mut TraceCollector) -> Vec<TraceRecord> {
    let mut out = Vec::new();
    loop {
        match collector.take() {
            Collected::Record { record, .. } => out.push(record),
            Collected::Empty | Collected::Closed => return out,
            Collected::Corrupt { error, .. } => panic!("corrupt record: {error:?}"),
        }
    }
}

#[test]
fn test_trace_off_writes_no_ext_and_no_record() {
    let (mut agent, mut collector, _) = new_agent(Sampling::Off, 64, 8);
    for _ in 0..10 {
        assert_eq!(agent.on_publish(None, &context()), None);
    }
    assert!(records(&mut collector).is_empty());
    assert_eq!(agent.counts(), AgentCounts::default());
}

#[test]
fn test_trace_sampled_n_traces_every_nth_root() {
    let n = NonZeroU32::new(3).unwrap();
    let (mut agent, _collector, _) = new_agent(Sampling::Sampled(n), 256, 8);
    let traced: Vec<bool> = (0..9)
        .map(|_| agent.on_publish(None, &context()).is_some())
        .collect();
    assert_eq!(
        traced,
        [true, false, false, true, false, false, true, false, false]
    );
}

#[test]
fn test_trace_child_inherits_trace_id() {
    let (mut agent, _collector, _) = new_agent(Sampling::All, 64, 8);
    let parent = agent.on_publish(None, &context()).unwrap();
    assert_ne!(parent.trace_id, [0, 0]);
    let child = agent.on_publish(Some(&parent), &context()).unwrap();
    assert_eq!(child.trace_id, parent.trace_id);
    assert_ne!(child.span_id, parent.span_id);
    assert_eq!(child.parent_span_id, parent.span_id);
    assert!(child.message_id > parent.message_id);
    // A child of a traced parent is traced even when roots are not.
    let (mut off_roots, _collector, _) =
        new_agent(Sampling::Sampled(NonZeroU32::new(1000).unwrap()), 64, 8);
    let _ = off_roots.on_publish(None, &context());
    assert!(off_roots.on_publish(None, &context()).is_none());
    assert!(off_roots.on_publish(Some(&parent), &context()).is_some());
}

#[test]
fn test_trace_publish_and_poll_records_match() {
    let (mut publisher, mut published, _) = new_agent(Sampling::All, 64, 8);
    let (mut subscriber, mut polled, _) = new_agent(Sampling::Off, 64, 8);
    let ext = publisher.on_publish(None, &context()).unwrap();
    let committed = Committed {
        publication: PUBLICATION,
        lane: Lane::try_new(2).unwrap(),
        position: 4096,
    };
    publisher.on_committed(&ext, &committed);
    let subscriber_id = SubscriberIdentity {
        driver: [1, 2],
        registration: 9,
        incarnation: 1,
    };
    subscriber.on_delivered(
        &ext,
        &Delivered {
            publication: PUBLICATION,
            subscriber: subscriber_id,
            lane: committed.lane,
            position: committed.position,
        },
    );
    let [publish] = records(&mut published)[..] else {
        panic!("one Publish record");
    };
    let [poll] = records(&mut polled)[..] else {
        panic!("one SubscriberPoll record");
    };
    assert_eq!(publish.point, Point::Publish);
    assert_eq!(poll.point, Point::SubscriberPoll);
    for record in [publish, poll] {
        assert_eq!(record.publication, PublicationId::from(PUBLICATION));
        assert_eq!(record.lane, 2);
        assert_eq!(record.position, 4096);
        assert_eq!(record.ids, TraceIds::from(ext));
        assert_eq!(record.observed.clock, DOMAIN);
        assert_eq!(record.observed.epoch, MonotonicClock::epoch());
    }
    assert_eq!(publish.subscriber, None);
    assert_eq!(poll.subscriber, Some(SubscriberId::from(subscriber_id)));
    assert!(publish.observed.time <= poll.observed.time);
}

#[test]
fn test_trace_full_journal_drops_never_blocks() {
    let (mut agent, mut collector, _) = new_agent(Sampling::All, 4096, 2);
    let ext = agent.on_publish(None, &context()).unwrap();
    for position in 0..50 {
        agent.on_committed(
            &ext,
            &Committed {
                publication: PUBLICATION,
                lane: Lane::ZERO,
                position: position * 64,
            },
        );
    }
    let counts = agent.counts();
    assert_eq!(counts.stored + counts.dropped, 50);
    assert!(counts.dropped > 0);
    assert_eq!(counts.refused, 0);
    let stored = records(&mut collector);
    assert_eq!(stored.len() as u64, counts.stored);
    assert!(!collector.losses().ranges.is_empty());
}

#[test]
fn test_trace_ids_run_out_and_maintenance_refills() {
    let (mut agent, _collector, armed) = new_agent(Sampling::All, 6, 8);
    // Three words per root: two roots, then untraced.
    assert!(agent.on_publish(None, &context()).is_some());
    assert!(agent.on_publish(None, &context()).is_some());
    assert!(agent.on_publish(None, &context()).is_none());
    // The control path refills; the data path never did (the source would
    // have failed the test).
    armed.store(false, Ordering::SeqCst);
    agent.maintain();
    armed.store(true, Ordering::SeqCst);
    assert!(agent.on_publish(None, &context()).is_some());
}

#[test]
fn test_trace_custom_clock_records_its_own_domain() {
    struct Fixed;
    impl TraceClock for Fixed {
        fn now(&mut self) -> ObservedTime {
            ObservedTime {
                time: 500,
                clock: DOMAIN,
                epoch: 3,
                uncertainty: 9,
            }
        }
    }
    let ids = BufferedIds::new(
        16,
        Words {
            next: 0,
            armed: Arc::new(AtomicBool::new(false)),
        },
    )
    .unwrap();
    let observer = ObserverId {
        driver: [1, 2],
        journal: 6,
    };
    let (writer, mut collector) = trace_journal(4, 2, observer, DOMAIN).unwrap();
    let mut agent = TraceAgent::new(Sampling::All, ids, Fixed, writer);
    assert_eq!(
        agent.clock().provenance(),
        crate::trace_clock::ClockProvenance::Opaque
    );
    let ext = agent.on_publish(None, &context()).unwrap();
    agent.on_committed(
        &ext,
        &Committed {
            publication: PUBLICATION,
            lane: Lane::ZERO,
            position: 0,
        },
    );
    let [record] = records(&mut collector)[..] else {
        panic!("one record");
    };
    assert_eq!(record.observed.time, 500);
    assert_eq!(record.observed.uncertainty, 9);
}

#[test]
fn test_trace_extension_and_ids_convert_both_ways() {
    let ids = TraceIds {
        trace_id: [1, 2],
        span_id: 3,
        parent_span_id: 4,
        message_id: 5,
    };
    let ext = TraceExtension::from(ids);
    assert_eq!(ext.extension_flags, 0);
    assert_eq!(TraceIds::from(ext), ids);
    let mut bytes = [0u8; 64];
    ext.encode(&mut bytes).unwrap();
    assert_eq!(TraceExtension::decode(&bytes).unwrap(), ext);
}

#[test]
fn counters_are_checked_and_report_the_first_overflow() {
    let (mut agent, _collector, _) = new_agent(Sampling::All, 64, 8);
    let ext = agent.on_publish(None, &context()).unwrap();
    let at = Committed {
        publication: PUBLICATION,
        lane: Lane::ZERO,
        position: 0,
    };
    agent.counts.stored = u64::MAX;
    agent.on_committed(&ext, &at);
    assert_eq!(agent.counts().stored, u64::MAX);
    assert_eq!(agent.counts().overflowed, Some(super::AgentCounter::Stored));
    // Refusals after close: the refused counter at its limit stays there,
    // and the first overflow stays reported.
    agent.close();
    agent.counts.refused = u64::MAX - 1;
    agent.on_committed(&ext, &at);
    assert_eq!(agent.counts().refused, u64::MAX);
    agent.on_committed(&ext, &at);
    assert_eq!(agent.counts().refused, u64::MAX);
    assert_eq!(agent.counts().overflowed, Some(super::AgentCounter::Stored));
}

#[test]
fn the_dropped_counter_is_checked() {
    let (mut agent, _collector, _) = new_agent(Sampling::All, 64, 1);
    let ext = agent.on_publish(None, &context()).unwrap();
    let at = Committed {
        publication: PUBLICATION,
        lane: Lane::ZERO,
        position: 0,
    };
    agent.on_committed(&ext, &at);
    agent.counts.dropped = u64::MAX;
    agent.on_committed(&ext, &at);
    assert_eq!(agent.counts().dropped, u64::MAX);
    assert_eq!(
        agent.counts().overflowed,
        Some(super::AgentCounter::Dropped)
    );
}

/// The `root` flag (trace-records.md, "Root flag"): set on the `Publish`
/// of a fresh trace (no context, or a context whose trace id is zero),
/// never on a child, a parentless join or a `SubscriberPoll`.
#[test]
fn test_trace_root_flag_marks_only_fresh_traces() {
    let (mut agent, mut collector, _) = new_agent(Sampling::All, 64, 16);
    let commit = |agent: &mut Agent, ext: &TraceExtension, position| {
        agent.on_committed(
            ext,
            &Committed {
                publication: PUBLICATION,
                lane: Lane::ZERO,
                position,
            },
        );
    };
    let fresh = agent.on_publish(None, &context()).unwrap();
    let zero_context = TraceExtension {
        trace_id: [0, 0],
        ..fresh
    };
    let fresh_too = agent.on_publish(Some(&zero_context), &context()).unwrap();
    let child = agent.on_publish(Some(&fresh), &context()).unwrap();
    let join = TraceExtension {
        span_id: 0,
        parent_span_id: 0,
        ..fresh
    };
    let parentless = agent.on_publish(Some(&join), &context()).unwrap();
    assert_eq!(parentless.parent_span_id, 0, "a parentless join");
    for (position, ext) in [&fresh, &fresh_too, &child, &parentless].iter().enumerate() {
        commit(&mut agent, ext, position as u64 * 64);
    }
    agent.on_delivered(
        &fresh,
        &Delivered {
            publication: PUBLICATION,
            subscriber: SubscriberIdentity {
                driver: [1, 2],
                registration: 9,
                incarnation: 1,
            },
            lane: Lane::ZERO,
            position: 0,
        },
    );
    let roots: Vec<bool> = records(&mut collector).iter().map(|r| r.root).collect();
    assert_eq!(roots, [true, true, false, false, false]);
}

// --- Opt-in layout version 5 sampling-evidence tests (karyos#1460) ---

use karyos_protocol::journal::{JournalConsumer, Taken, record_journal};

use crate::journal::trace_writer;
use crate::record::{RECORD_VERSION, RECORD_VERSION_5, RECORD_WORDS, decode_record_with_sampling};

fn new_raw_agent(
    policy: Sampling,
    ids: usize,
    capacity: usize,
    opt_in: bool,
) -> (Agent, JournalConsumer, Arc<AtomicBool>) {
    let armed = Arc::new(AtomicBool::new(false));
    let source = Words {
        next: 0,
        armed: Arc::clone(&armed),
    };
    let ids = BufferedIds::new(ids, source).unwrap();
    let observer = ObserverId {
        driver: [1, 2],
        journal: 7,
    };
    let (raw, consumer) = record_journal(capacity, RECORD_WORDS, 8).unwrap();
    let writer = trace_writer(raw, observer, DOMAIN).unwrap();
    let agent = if opt_in {
        TraceAgent::new_with_sampling_evidence(policy, ids, MonotonicClock::new(DOMAIN), writer)
    } else {
        TraceAgent::new(policy, ids, MonotonicClock::new(DOMAIN), writer)
    };
    armed.store(true, Ordering::SeqCst);
    (agent, consumer, armed)
}

fn take_raw_records(
    consumer: &mut JournalConsumer,
) -> Vec<([u64; RECORD_WORDS], TraceRecord, Option<PublishSampling>)> {
    let mut out = Vec::new();
    loop {
        match consumer.take() {
            Taken::Record(taken) => {
                let words: [u64; RECORD_WORDS] = taken.payload.try_into().unwrap();
                let (record, sampling, _) = decode_record_with_sampling(&words).unwrap();
                out.push((words, record, sampling));
            }
            Taken::Empty | Taken::Closed => return out,
        }
    }
}

fn commit_at(agent: &mut Agent, ext: &TraceExtension, position: u64) {
    agent.on_committed(
        ext,
        &Committed {
            publication: PUBLICATION,
            lane: Lane::ZERO,
            position,
        },
    );
}

#[test]
fn default_agent_emits_identical_legacy_v3_bytes_and_no_evidence_counts() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 8, false);
    assert_eq!(agent.sampling_evidence_counts(), None);

    let root_ext = agent.on_publish(None, &context()).unwrap();
    let child_ext = agent.on_publish(Some(&root_ext), &context()).unwrap();
    commit_at(&mut agent, &root_ext, 64);
    commit_at(&mut agent, &child_ext, 128);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 2);
    for (words, record, sampling) in &items {
        assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION));
        assert_eq!(words[16..22], [0; 6]);
        assert_eq!(*sampling, None);
        assert_eq!(record.point, Point::Publish);
    }
    assert!(items[0].1.root);
    assert!(!items[1].1.root);
    assert_eq!(agent.sampling_evidence_counts(), None);
}

#[test]
fn opt_in_agent_records_policy_transitions_including_off_and_parentless_join() {
    let sampled_4 = Sampling::Sampled(NonZeroU32::new(4).unwrap());
    let sampled_1 = Sampling::Sampled(NonZeroU32::MIN);
    let (mut agent, mut consumer, _) = new_raw_agent(sampled_4, 128, 16, true);
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts::default())
    );

    // 1. Root selected under Sampled(4).
    let root_s4 = agent.on_publish(None, &context()).unwrap();
    // 2. Child forced under Sampled(4) (even though next root would not be sampled).
    let child_s4 = agent.on_publish(Some(&root_s4), &context()).unwrap();
    // 3. Parentless join (trace_id != 0, span_id == 0) forced under Sampled(4).
    let join_ctx = TraceExtension {
        span_id: 0,
        parent_span_id: 0,
        ..root_s4
    };
    let parentless_s4 = agent.on_publish(Some(&join_ctx), &context()).unwrap();
    assert_eq!(parentless_s4.parent_span_id, 0);

    // Transition to All before committing the Sampled(4) entries.
    agent.sampler_mut().set_policy(Sampling::All);
    let root_all = agent.on_publish(None, &context()).unwrap();

    // Transition to Sampled(1) (must be stored as Sampled(1), never normalised to All).
    agent.sampler_mut().set_policy(sampled_1);
    let root_s1 = agent.on_publish(None, &context()).unwrap();

    // Transition to Off: new decisions return None, but pending entries keep
    // their decision-time policy and still commit as v5.
    agent.sampler_mut().set_policy(Sampling::Off);
    assert_eq!(agent.on_publish(None, &context()), None);
    assert_eq!(agent.on_publish(Some(&root_s4), &context()), None);

    // Commit in a different order than decided.
    commit_at(&mut agent, &root_s1, 10);
    commit_at(&mut agent, &parentless_s4, 20);
    commit_at(&mut agent, &root_s4, 30);
    commit_at(&mut agent, &root_all, 40);
    commit_at(&mut agent, &child_s4, 50);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 5);
    let expected = [
        (
            true,
            PublishSampling::new(sampled_1, SamplingClass::RootSelected).unwrap(),
        ),
        (
            false,
            PublishSampling::new(sampled_4, SamplingClass::ChildForced).unwrap(),
        ),
        (
            true,
            PublishSampling::new(sampled_4, SamplingClass::RootSelected).unwrap(),
        ),
        (
            true,
            PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap(),
        ),
        (
            false,
            PublishSampling::new(sampled_4, SamplingClass::ChildForced).unwrap(),
        ),
    ];
    for ((words, record, sampling), (expected_root, expected_decl)) in
        items.iter().zip(expected.iter())
    {
        assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION_5));
        assert_eq!(record.root, *expected_root);
        assert_eq!(*sampling, Some(*expected_decl));
    }
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts::default())
    );
}

#[test]
fn opt_in_agent_reordering_and_overflow_evicts_oldest_and_counts_separately() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 256, 32, true);

    // 17 outstanding decisions exceed the 16-entry bounded table by 1.
    let mut exts = Vec::new();
    for _ in 0..17 {
        exts.push(agent.on_publish(None, &context()).unwrap());
    }
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 1,
            missing_or_ambiguous: 0,
            encode_refused: 0,
            overflowed: None,
        })
    );

    // Commit all 17 in reverse order: the newest 16 produce exact v5 records,
    // and the evicted oldest (exts[0]) produces legacy v3.
    for (idx, ext) in exts.iter().rev().enumerate() {
        commit_at(&mut agent, ext, idx as u64 * 64);
    }

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 17);
    let expected_decl = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
    for (words, record, sampling) in &items[..16] {
        assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION_5));
        assert!(record.root);
        assert_eq!(*sampling, Some(expected_decl));
    }
    // Oldest was evicted from both `roots` (16) and `pending` (16).
    let (oldest_words, oldest_record, oldest_sampling) = &items[16];
    assert_eq!(oldest_words[0] & 0xFF, u64::from(RECORD_VERSION));
    assert!(!oldest_record.root);
    assert_eq!(*oldest_sampling, None);
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 1,
            missing_or_ambiguous: 1,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

#[test]
fn opt_in_agent_matches_full_parent_span_id_and_handles_reuse_and_foreign_ext() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 128, 16, true);

    // 1. Two extensions differing only in `parent_span_id`: mismatched parent
    // must NOT resolve the pending entry.
    let root = agent.on_publish(None, &context()).unwrap();
    let child = agent.on_publish(Some(&root), &context()).unwrap();
    let wrong_parent = TraceExtension {
        parent_span_id: child.parent_span_id.wrapping_add(1),
        ..child
    };
    commit_at(&mut agent, &wrong_parent, 10);
    // The real child entry is still intact and commits as v5.
    commit_at(&mut agent, &child, 20);

    // 2. Repeated commit of the same extension: first gets v5, second gets
    // legacy v3 and increments `missing_or_ambiguous`.
    commit_at(&mut agent, &root, 30);
    commit_at(&mut agent, &root, 40);

    // 3. Foreign extension (not decided by this agent) writes legacy v3.
    let foreign = TraceExtension {
        extension_flags: 0,
        trace_id: [0xDEAD, 0xBEEF],
        span_id: 0xCAFE,
        parent_span_id: 0x1234,
        message_id: 999,
    };
    commit_at(&mut agent, &foreign, 50);

    // 4. Abandoned decision never surfaces as a record.
    let _abandoned = agent.on_publish(None, &context()).unwrap();

    // 5. If a bogus commit with wrong `parent_span_id` consumes legacy `roots`
    // for a fresh root, the real commit sees `root == false` which contradicts
    // `RootSelected`, so it conservatively emits legacy v3 instead of failing
    // or mislabeling.
    let root2 = agent.on_publish(None, &context()).unwrap();
    let root2_wrong_parent = TraceExtension {
        parent_span_id: 777,
        ..root2
    };
    commit_at(&mut agent, &root2_wrong_parent, 60);
    commit_at(&mut agent, &root2, 70);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 7);
    // 0: wrong_parent -> legacy v3
    assert_eq!(items[0].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[0].2, None);
    // 1: real child -> v5 ChildForced
    assert_eq!(items[1].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[1].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap())
    );
    // 2: root first commit -> v5 RootSelected
    assert_eq!(items[2].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[2].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap())
    );
    // 3: root repeated commit -> legacy v3
    assert_eq!(items[3].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[3].2, None);
    // 4: foreign -> legacy v3
    assert_eq!(items[4].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[4].2, None);
    // 5: root2_wrong_parent -> legacy v3 (miss on pending, consumed legacy root)
    assert_eq!(items[5].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[5].2, None);
    // 6: root2 -> legacy v3 (root=false contradicts RootSelected, conservatively downgraded)
    assert_eq!(items[6].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[6].2, None);

    assert_eq!(consumer.losses().attempted, 7);
    assert_eq!(consumer.losses().stored, 7);
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: 5,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

#[test]
fn opt_in_agent_full_journal_drop_clears_entry_with_no_double_append() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 1, true);

    let ext1 = agent.on_publish(None, &context()).unwrap();
    let ext2 = agent.on_publish(None, &context()).unwrap();

    // First fills the 1-slot journal (Stored, v5).
    commit_at(&mut agent, &ext1, 64);
    // Second is dropped by the full journal (Dropped, no retry / no double append).
    commit_at(&mut agent, &ext2, 128);

    assert_eq!(agent.counts().stored, 1);
    assert_eq!(agent.counts().dropped, 1);
    assert_eq!(agent.counts().refused, 0);
    assert_eq!(consumer.losses().attempted, 2);
    assert_eq!(consumer.losses().stored, 1);

    // Drain slot 0 and retry committing ext2: its entry was cleared on the
    // dropped commit, so the repeat writes legacy v3 and increments
    // `missing_or_ambiguous`.
    let drained = take_raw_records(&mut consumer);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].0[0] & 0xFF, u64::from(RECORD_VERSION_5));

    commit_at(&mut agent, &ext2, 192);
    let retried = take_raw_records(&mut consumer);
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(retried[0].2, None);
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: 1,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

#[test]
fn opt_in_agent_conservatively_invalidates_on_sampler_rewind_and_repeat() {
    let sampled_2 = Sampling::Sampled(NonZeroU32::new(2).unwrap());
    let (mut agent, mut consumer, _) = new_raw_agent(sampled_2, 128, 16, true);

    // Issue message_id 1 and 2 (high_water_mark becomes 3).
    let pre1 = agent.on_publish(None, &context()).unwrap();
    let pre2 = agent.on_publish(Some(&pre1), &context()).unwrap();
    assert_eq!((pre1.message_id, pre2.message_id), (1, 2));

    // Replace sampler via `*sampler_mut() = Sampler::resume(...)` rewinding
    // next_message_id back to 1 (repeats 1 and 2).
    *agent.sampler_mut() = Sampler::resume(Sampling::All, 1);

    // Committing `pre1` even before any new `on_publish` detects the rewind
    // and conservatively invalidates pending entries -> legacy v3.
    commit_at(&mut agent, &pre1, 10);

    // New decisions with repeated message ids 1 and 2 must NOT emit v5.
    let rep1 = agent.on_publish(None, &context()).unwrap();
    let rep2 = agent.on_publish(None, &context()).unwrap();
    assert_eq!((rep1.message_id, rep2.message_id), (1, 2));
    commit_at(&mut agent, &rep1, 20);
    commit_at(&mut agent, &rep2, 30);

    // Once message_id reaches 3 (the high-water mark, never previously issued),
    // exact v5 tracking resumes cleanly.
    let fresh3 = agent.on_publish(None, &context()).unwrap();
    assert_eq!(fresh3.message_id, 3);
    commit_at(&mut agent, &fresh3, 40);

    // A non-rewound `Sampler::resume` (at or above the high-water mark) keeps
    // pending entries valid and emits exact v5.
    let pending4 = agent.on_publish(None, &context()).unwrap();
    assert_eq!(pending4.message_id, 4);
    *agent.sampler_mut() = Sampler::resume(sampled_2, 10);
    let fresh10 = agent.on_publish(None, &context()).unwrap();
    assert_eq!(fresh10.message_id, 10);
    commit_at(&mut agent, &pending4, 50);
    commit_at(&mut agent, &fresh10, 60);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 6);
    // pre1, rep1, rep2 -> legacy v3 (3 missing_or_ambiguous)
    for item in &items[..3] {
        assert_eq!(item.0[0] & 0xFF, u64::from(RECORD_VERSION));
        assert_eq!(item.2, None);
    }
    // fresh3 -> v5 All/RootSelected
    assert_eq!(items[3].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[3].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap())
    );
    // pending4 -> v5 All/RootSelected (survived non-rewound resume)
    assert_eq!(items[4].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[4].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap())
    );
    // fresh10 -> v5 Sampled(2)/RootSelected
    assert_eq!(items[5].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[5].2,
        Some(PublishSampling::new(sampled_2, SamplingClass::RootSelected).unwrap())
    );
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: 3,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

/// The decision after a rewind clears the pending table itself: once later
/// decisions carry the sequence back past the mark, the commit no longer
/// sees a rewind, and a declaration left pending would attach to its
/// message (karyos#1460).
#[test]
fn opt_in_agent_clears_pending_entries_at_the_decision_after_a_rewind() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 128, 16, true);
    let pre1 = agent.on_publish(None, &context()).unwrap();
    let pre2 = agent.on_publish(None, &context()).unwrap();
    assert_eq!((pre1.message_id, pre2.message_id), (1, 2));

    *agent.sampler_mut() = Sampler::resume(Sampling::All, 1);
    let later: Vec<TraceExtension> = (0..3)
        .map(|_| agent.on_publish(None, &context()).unwrap())
        .collect();
    let message_ids: Vec<u64> = later.iter().map(|ext| ext.message_id).collect();
    assert_eq!(message_ids, [1, 2, 3]);
    // The sequence is past the old mark of 3: no rewind shows at a commit.
    assert_eq!(agent.sampler_mut().next_message_id(), 4);

    commit_at(&mut agent, &pre1, 10);
    commit_at(&mut agent, &pre2, 20);
    // The control: id 3 was never issued before, so it declares.
    commit_at(&mut agent, &later[2], 30);

    let items = take_raw_records(&mut consumer);
    let versions: Vec<u64> = items.iter().map(|item| item.0[0] & 0xFF).collect();
    assert_eq!(
        versions,
        [RECORD_VERSION, RECORD_VERSION, RECORD_VERSION_5].map(u64::from)
    );
    assert_eq!((items[0].2, items[1].2), (None, None));
    assert_eq!(
        items[2].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap())
    );
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            missing_or_ambiguous: 2,
            ..SamplingEvidenceCounts::default()
        })
    );
}

#[test]
fn opt_in_agent_clears_pending_on_rewind_detected_at_on_publish_before_commit() {
    // The pending table is cleared when `on_publish` detects a rewind, even
    // when no commit has yet flushed the pre-rewind entries.  A commit of a
    // pre-rewind extension that arrives after `on_publish` cleared the table
    // must produce a legacy version 3 record, not a version 5 one.
    let sampled_2 = Sampling::Sampled(NonZeroU32::new(2).unwrap());
    let (mut agent, mut consumer, _) = new_raw_agent(sampled_2, 128, 16, true);

    // Decide ids 1 and 2; high_water_mark advances to 3.
    let pre1 = agent.on_publish(None, &context()).unwrap();
    let pre2 = agent.on_publish(Some(&pre1), &context()).unwrap();
    assert_eq!((pre1.message_id, pre2.message_id), (1, 2));

    // Rewind the sampler to message id 1 without committing anything.
    *agent.sampler_mut() = Sampler::resume(Sampling::All, 1);

    // Three new on_publish calls: the first detects the rewind and clears the
    // pending table; the remaining two run with an empty table.
    let rep1 = agent.on_publish(None, &context()).unwrap();
    let rep2 = agent.on_publish(None, &context()).unwrap();
    let rep3 = agent.on_publish(None, &context()).unwrap();
    assert_eq!(
        (rep1.message_id, rep2.message_id, rep3.message_id),
        (1, 2, 3)
    );

    // Now commit the pre-rewind extensions.  The pending table was already
    // cleared by on_publish, so take() finds nothing and both records fall
    // back to legacy version 3.
    commit_at(&mut agent, &pre1, 10);
    commit_at(&mut agent, &pre2, 20);

    // Commit the post-rewind decisions.  rep1 and rep2 were decided during the
    // rewind window (message ids 1 and 2 were below the high-water mark after
    // the clear), so they also produce version 3.  rep3 is the first id that
    // reached the high-water mark again (3), so it carries version 5.
    commit_at(&mut agent, &rep1, 30);
    commit_at(&mut agent, &rep2, 40);
    commit_at(&mut agent, &rep3, 50);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 5);
    // pre1 -> v3: pending was cleared before commit
    assert_eq!(items[0].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[0].2, None);
    // pre2 -> v3: same reason
    assert_eq!(items[1].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[1].2, None);
    // rep1 -> v3: decided under rewind (id 1 < high_water_mark 3 after clear)
    assert_eq!(items[2].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[2].2, None);
    // rep2 -> v3: decided under rewind (id 2 < high_water_mark 3 after clear)
    assert_eq!(items[3].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[3].2, None);
    // rep3 -> v5: first id >= high_water_mark (3), declarations resume
    assert_eq!(items[4].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[4].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap())
    );
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: 4,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

#[test]
fn sampling_evidence_counters_are_checked_on_overflow() {
    let mut counts = SamplingEvidenceCounts {
        evicted: u64::MAX,
        missing_or_ambiguous: u64::MAX - 1,
        encode_refused: u64::MAX - 1,
        overflowed: None,
    };
    counts.count(SamplingEvidenceCounter::Evicted);
    assert_eq!(counts.evicted, u64::MAX);
    assert_eq!(counts.overflowed, Some(SamplingEvidenceCounter::Evicted));

    counts.count(SamplingEvidenceCounter::MissingOrAmbiguous);
    assert_eq!(counts.missing_or_ambiguous, u64::MAX);
    counts.count(SamplingEvidenceCounter::MissingOrAmbiguous);
    assert_eq!(counts.missing_or_ambiguous, u64::MAX);
    counts.count(SamplingEvidenceCounter::EncodeRefused);
    assert_eq!(counts.encode_refused, u64::MAX);
    counts.count(SamplingEvidenceCounter::EncodeRefused);
    assert_eq!(counts.encode_refused, u64::MAX);
    // First overflow stays reported.
    assert_eq!(counts.overflowed, Some(SamplingEvidenceCounter::Evicted));
}

fn commit_with_context(
    agent: &mut Agent,
    ext: &TraceExtension,
    ctx: PublishContext,
    position: u64,
) {
    agent.on_committed(
        ext,
        &Committed {
            publication: ctx.publication,
            lane: ctx.lane,
            position,
        },
    );
}

#[test]
fn opt_in_agent_refuses_and_invalidates_pending_entry_on_each_publish_context_mismatch() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 256, 32, true);
    let base = context();

    // One mismatched context per field of PublicationIdentity plus lane.
    let mismatched_contexts = [
        PublishContext {
            publication: PublicationIdentity {
                driver: [base.publication.driver[0] ^ 1, base.publication.driver[1]],
                ..base.publication
            },
            ..base
        },
        PublishContext {
            publication: PublicationIdentity {
                driver: [base.publication.driver[0], base.publication.driver[1] ^ 1],
                ..base.publication
            },
            ..base
        },
        PublishContext {
            publication: PublicationIdentity {
                registration: base.publication.registration + 1,
                ..base.publication
            },
            ..base
        },
        PublishContext {
            publication: PublicationIdentity {
                stream_id: base.publication.stream_id + 1,
                ..base.publication
            },
            ..base
        },
        PublishContext {
            publication: PublicationIdentity {
                session_id: base.publication.session_id + 1,
                ..base.publication
            },
            ..base
        },
        PublishContext {
            publication: PublicationIdentity {
                incarnation: base.publication.incarnation + 1,
                ..base.publication
            },
            ..base
        },
        PublishContext {
            lane: Lane::try_new(1).unwrap(),
            ..base
        },
    ];

    // Use a child seed so replay invalidation is proved independently of `roots`.
    let seed = agent.on_publish(None, &base).unwrap();
    commit_with_context(&mut agent, &seed, base, 0);

    let mut pos = 64u64;
    for bad_ctx in mismatched_contexts {
        // Root decision: mismatched commit must refuse v5 and invalidate the entry,
        // so a subsequent commit with the original context also falls back to v3.
        let root_ext = agent.on_publish(None, &base).unwrap();
        commit_with_context(&mut agent, &root_ext, bad_ctx, pos);
        pos += 64;
        commit_with_context(&mut agent, &root_ext, base, pos);
        pos += 64;

        // Child decision: same invariant without involving `roots`.
        let child_ext = agent.on_publish(Some(&seed), &base).unwrap();
        commit_with_context(&mut agent, &child_ext, bad_ctx, pos);
        pos += 64;
        commit_with_context(&mut agent, &child_ext, base, pos);
        pos += 64;
    }

    let items = take_raw_records(&mut consumer);
    let expected_fallbacks = (mismatched_contexts.len() * 4) as u64;
    assert_eq!(items.len(), 1 + expected_fallbacks as usize);

    // Seed record succeeded as v5.
    assert_eq!(items[0].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[0].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap())
    );

    // Every mismatched commit and every repeat commit after mismatch fell back to v3.
    for (words, _record, sampling) in &items[1..] {
        assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION));
        assert_eq!(*sampling, None);
    }

    assert_eq!(consumer.losses().attempted, items.len() as u64);
    assert_eq!(consumer.losses().stored, items.len() as u64);
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: expected_fallbacks,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

#[test]
fn opt_in_agent_context_mismatch_root_fallback_matches_legacy_v3_without_attesting() {
    struct StepClock(u64);
    impl TraceClock for StepClock {
        fn now(&mut self) -> ObservedTime {
            self.0 += 10;
            ObservedTime {
                time: self.0,
                clock: DOMAIN,
                epoch: 1,
                uncertainty: 0,
            }
        }
    }

    let make_agent = |opt_in: bool| {
        let ids = BufferedIds::new(
            64,
            Words {
                next: 0,
                armed: Arc::new(AtomicBool::new(false)),
            },
        )
        .unwrap();
        let (raw, consumer) = record_journal(8, RECORD_WORDS, 4).unwrap();
        let writer = trace_writer(
            raw,
            ObserverId {
                driver: [1, 2],
                journal: 9,
            },
            DOMAIN,
        )
        .unwrap();
        let agent = if opt_in {
            TraceAgent::new_with_sampling_evidence(Sampling::All, ids, StepClock(100), writer)
        } else {
            TraceAgent::new(Sampling::All, ids, StepClock(100), writer)
        };
        (agent, consumer)
    };

    let (mut legacy_agent, mut legacy_consumer) = make_agent(false);
    let (mut opt_in_agent, mut opt_in_consumer) = make_agent(true);

    let base = context();
    let mismatched = PublishContext {
        publication: PublicationIdentity {
            registration: base.publication.registration + 1,
            ..base.publication
        },
        lane: Lane::try_new(1).unwrap(),
    };

    let legacy_ext = legacy_agent.on_publish(None, &base).unwrap();
    let opt_in_ext = opt_in_agent.on_publish(None, &base).unwrap();
    assert_eq!(legacy_ext, opt_in_ext);

    // Commit the root under a mismatched PublishContext, then replay under the
    // original PublishContext. Both agents consume legacy `roots` on the first
    // commit (`root = true`) and leave it empty for the replay (`root = false`).
    // The opt-in agent must NOT attest the mismatched declaration in v5; both
    // commits fall back to unattested legacy v3 records matching `TraceAgent::new`.
    for (ctx, position) in [(mismatched, 64), (base, 128)] {
        let committed = Committed {
            publication: ctx.publication,
            lane: ctx.lane,
            position,
        };
        legacy_agent.on_committed(&legacy_ext, &committed);
        opt_in_agent.on_committed(&opt_in_ext, &committed);
    }

    let legacy_items = take_raw_records(&mut legacy_consumer);
    let opt_in_items = take_raw_records(&mut opt_in_consumer);
    assert_eq!(legacy_items.len(), 2);
    assert_eq!(opt_in_items.len(), 2);

    // Wire words, decoded TraceRecord fields (including `root`, publication,
    // lane, ids, observed time) and absence of sampling declaration match
    // legacy v3 identically on both commits.
    for (legacy, opt_in) in legacy_items.iter().zip(opt_in_items.iter()) {
        assert_eq!(opt_in.0[0] & 0xFF, u64::from(RECORD_VERSION));
        assert_eq!(opt_in.0[16..22], [0; 6]);
        assert_eq!(opt_in.0, legacy.0);
        assert_eq!(opt_in.1, legacy.1);
        assert_eq!(opt_in.2, None);
        assert_eq!(legacy.2, None);
    }

    assert!(opt_in_items[0].1.root);
    assert_eq!(
        opt_in_items[0].1.publication,
        PublicationId::from(mismatched.publication)
    );
    assert_eq!(opt_in_items[0].1.lane, mismatched.lane.get());

    assert!(!opt_in_items[1].1.root);
    assert_eq!(
        opt_in_items[1].1.publication,
        PublicationId::from(base.publication)
    );
    assert_eq!(opt_in_items[1].1.lane, base.lane.get());

    assert_eq!(opt_in_agent.counts(), legacy_agent.counts());
    assert_eq!(
        opt_in_agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: 2,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

#[test]
fn opt_in_agent_interleaved_valid_multiple_contexts_commit_as_v5() {
    let sampled_3 = Sampling::Sampled(NonZeroU32::new(3).unwrap());
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 128, 16, true);

    let ctx_a = PublishContext {
        publication: PublicationIdentity {
            driver: [10, 20],
            registration: 1,
            stream_id: 100,
            session_id: 1,
            incarnation: 1,
        },
        lane: Lane::ZERO,
    };
    let ctx_b = PublishContext {
        publication: PublicationIdentity {
            driver: [10, 20],
            registration: 2,
            stream_id: 100,
            session_id: 1,
            incarnation: 1,
        },
        lane: Lane::try_new(2).unwrap(),
    };
    let ctx_c = PublishContext {
        publication: PublicationIdentity {
            driver: [30, 40],
            registration: 1,
            stream_id: 200,
            session_id: -7,
            incarnation: 5,
        },
        lane: Lane::try_new(3).unwrap(),
    };

    let ext_a = agent.on_publish(None, &ctx_a).unwrap();
    let ext_b = agent.on_publish(Some(&ext_a), &ctx_b).unwrap();
    agent.sampler_mut().set_policy(sampled_3);
    let ext_c = agent.on_publish(None, &ctx_c).unwrap();
    let ext_a2 = agent.on_publish(Some(&ext_c), &ctx_a).unwrap();

    // Commit in interleaved order, each with its exact matching PublishContext.
    commit_with_context(&mut agent, &ext_b, ctx_b, 100);
    commit_with_context(&mut agent, &ext_c, ctx_c, 200);
    commit_with_context(&mut agent, &ext_a2, ctx_a, 300);
    commit_with_context(&mut agent, &ext_a, ctx_a, 400);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 4);
    let expected = [
        (
            ctx_b,
            false,
            PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap(),
        ),
        (
            ctx_c,
            true,
            PublishSampling::new(sampled_3, SamplingClass::RootSelected).unwrap(),
        ),
        (
            ctx_a,
            false,
            PublishSampling::new(sampled_3, SamplingClass::ChildForced).unwrap(),
        ),
        (
            ctx_a,
            true,
            PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap(),
        ),
    ];

    for ((words, record, sampling), (expected_ctx, expected_root, expected_decl)) in
        items.iter().zip(expected.iter())
    {
        assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION_5));
        assert_eq!(
            record.publication,
            PublicationId::from(expected_ctx.publication)
        );
        assert_eq!(record.lane, expected_ctx.lane.get());
        assert_eq!(record.root, *expected_root);
        assert_eq!(*sampling, Some(*expected_decl));
    }

    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts::default())
    );
}

#[test]
fn opt_in_agent_partial_ext_match_stays_a_miss_without_invalidating_entry() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 128, 16, true);
    let ctx = context();

    let root = agent.on_publish(None, &ctx).unwrap();
    commit_with_context(&mut agent, &root, ctx, 0);

    let child = agent.on_publish(Some(&root), &ctx).unwrap();
    let partials = [
        TraceExtension {
            trace_id: [child.trace_id[0] ^ 1, child.trace_id[1]],
            ..child
        },
        TraceExtension {
            trace_id: [child.trace_id[0], child.trace_id[1] ^ 1],
            ..child
        },
        TraceExtension {
            span_id: child.span_id ^ 1,
            ..child
        },
        TraceExtension {
            parent_span_id: child.parent_span_id ^ 1,
            ..child
        },
        TraceExtension {
            message_id: child.message_id + 1,
            ..child
        },
    ];

    for (idx, partial) in partials.iter().enumerate() {
        commit_with_context(&mut agent, partial, ctx, (idx as u64 + 1) * 64);
    }
    // The real child entry must still be intact after partial EXT misses.
    commit_with_context(&mut agent, &child, ctx, 1024);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 2 + partials.len());
    assert_eq!(items[0].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    for (words, _record, sampling) in &items[1..1 + partials.len()] {
        assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION));
        assert_eq!(*sampling, None);
    }
    let last = items.last().unwrap();
    assert_eq!(last.0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        last.2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap())
    );
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: partials.len() as u64,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

#[test]
fn opt_in_agent_handles_sampler_exhaustion_and_post_exhaustion_rewind() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 128, 16, true);
    let ctx = context();

    // Advance sampler cleanly to the last assignable message id.
    *agent.sampler_mut() = Sampler::resume(Sampling::All, u64::MAX - 1);
    let last_ext = agent.on_publish(None, &ctx).unwrap();
    assert_eq!(last_ext.message_id, u64::MAX - 1);
    // Next decision is exhausted and returns None without disturbing pending state.
    assert_eq!(agent.on_publish(None, &ctx), None);
    commit_with_context(&mut agent, &last_ext, ctx, 64);

    // Rewinding back from exhaustion to u64::MAX - 1 repeats a used id and must fall back to v3.
    *agent.sampler_mut() = Sampler::resume(Sampling::All, u64::MAX - 1);
    let repeated_ext = agent.on_publish(None, &ctx).unwrap();
    assert_eq!(repeated_ext.message_id, u64::MAX - 1);
    commit_with_context(&mut agent, &repeated_ext, ctx, 128);

    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].0[0] & 0xFF, u64::from(RECORD_VERSION_5));
    assert_eq!(
        items[0].2,
        Some(PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap())
    );
    assert_eq!(items[1].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[1].2, None);
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: 1,
            encode_refused: 0,
            overflowed: None,
        })
    );
}

fn publish_record_for_test(root: bool, parent_span_id: u64, position: u64) -> TraceRecord {
    TraceRecord {
        point: Point::Publish,
        publication: PUBLICATION.into(),
        lane: 0,
        position,
        ids: TraceIds {
            trace_id: [11, 22],
            span_id: 33,
            parent_span_id,
            message_id: position.max(1),
        },
        observed: ObservedTime {
            time: 100 + position,
            clock: DOMAIN,
            epoch: MonotonicClock::epoch(),
            uncertainty: 0,
        },
        subscriber: None,
        packet: None,
        network: None,
        root,
    }
}

fn take_raw_records_with_sequences(
    consumer: &mut JournalConsumer,
) -> Vec<(
    u64,
    [u64; RECORD_WORDS],
    TraceRecord,
    Option<PublishSampling>,
)> {
    let mut out = Vec::new();
    loop {
        match consumer.take() {
            Taken::Record(taken) => {
                let words: [u64; RECORD_WORDS] = taken.payload.try_into().unwrap();
                let (record, sampling, _) = decode_record_with_sampling(&words).unwrap();
                out.push((taken.sequence, words, record, sampling));
            }
            Taken::Empty | Taken::Closed => return out,
        }
    }
}

#[test]
fn opt_in_agent_counts_declaration_encode_refusal_and_falls_back_to_v3_with_one_sequence() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 16, true);
    let root_decl = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
    let child_decl = PublishSampling::new(
        Sampling::Sampled(NonZeroU32::new(4).unwrap()),
        SamplingClass::ChildForced,
    )
    .unwrap();

    // Legal concrete types with class/context mismatches trigger
    // `TraceError::SamplingPolicy` before any append, count `encode_refused`,
    // and fall back to an ordinary layout version 3 `Publish` consuming
    // exactly one journal sequence.
    let cases = [
        (publish_record_for_test(false, 0, 64), root_decl),
        (publish_record_for_test(true, 42, 128), root_decl),
        (publish_record_for_test(true, 0, 192), child_decl),
    ];
    for (record, sampling) in cases {
        agent.record_publish_with_sampling(record, sampling, record.observed);
    }

    let items = take_raw_records_with_sequences(&mut consumer);
    assert_eq!(items.len(), 3);
    assert_eq!(consumer.losses().attempted, 3);
    assert_eq!(consumer.losses().stored, 3);
    for (expected_seq, ((seq, words, decoded, sampling), (expected_record, _))) in
        items.iter().zip(cases.iter()).enumerate()
    {
        assert_eq!(*seq, expected_seq as u64);
        assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION));
        assert_eq!(words[16..22], [0; 6]);
        assert_eq!(*sampling, None);
        assert_eq!(*decoded, *expected_record);
    }

    assert_eq!(
        agent.counts(),
        AgentCounts {
            stored: 3,
            dropped: 0,
            refused: 0,
            overflowed: None,
        }
    );
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: 0,
            missing_or_ambiguous: 0,
            encode_refused: 3,
            overflowed: None,
        })
    );
}

#[test]
fn a_decision_without_a_valid_declaration_is_counted_once_as_a_miss_at_its_commit() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 8, true);
    let ids = TraceIds {
        trace_id: [1, 2],
        span_id: 3,
        parent_span_id: 0,
        message_id: 1,
    };
    let evidence = agent.sampling_evidence.as_mut().unwrap();
    evidence.record_decision(ids, context(), Sampling::Off, SamplingClass::RootSelected);
    evidence.record_decision(ids, context(), Sampling::Off, SamplingClass::ChildForced);
    assert!(evidence.pending.is_empty());
    assert_eq!(evidence.counts, SamplingEvidenceCounts::default());

    commit_at(&mut agent, &TraceExtension::from(ids), 64);
    let items = take_raw_records(&mut consumer);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].0[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            missing_or_ambiguous: 1,
            ..SamplingEvidenceCounts::default()
        })
    );
}

#[test]
fn opt_in_agent_encode_refused_overflow_keeps_max_and_still_emits_v3_fallback() {
    let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 8, true);
    agent
        .sampling_evidence
        .as_mut()
        .unwrap()
        .counts
        .encode_refused = u64::MAX;

    let record = publish_record_for_test(false, 0, 64);
    let root_decl = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
    agent.record_publish_with_sampling(record, root_decl, record.observed);

    // A later eviction overflow must not overwrite the first overflow.
    agent.sampling_evidence.as_mut().unwrap().counts.evicted = u64::MAX;
    agent
        .sampling_evidence
        .as_mut()
        .unwrap()
        .counts
        .count(SamplingEvidenceCounter::Evicted);

    let items = take_raw_records_with_sequences(&mut consumer);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].0, 0);
    assert_eq!(items[0].1[0] & 0xFF, u64::from(RECORD_VERSION));
    assert_eq!(items[0].3, None);
    assert_eq!(consumer.losses().attempted, 1);
    assert_eq!(
        agent.counts(),
        AgentCounts {
            stored: 1,
            dropped: 0,
            refused: 0,
            overflowed: None,
        }
    );
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts {
            evicted: u64::MAX,
            missing_or_ambiguous: 0,
            encode_refused: u64::MAX,
            overflowed: Some(SamplingEvidenceCounter::EncodeRefused),
        })
    );
}

#[test]
fn opt_in_agent_never_retries_a_drop_or_a_journal_refusal_and_counts_every_encode_refusal() {
    let root_decl = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();

    // 1. Full journal drop (`Append::Dropped`): no retry, no double-append, no encode_refused.
    {
        let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 1, true);
        let first = publish_record_for_test(true, 0, 64);
        let second = publish_record_for_test(true, 0, 128);
        agent.record_publish_with_sampling(first, root_decl, first.observed);
        agent.record_publish_with_sampling(second, root_decl, second.observed);
        assert_eq!(
            agent.counts(),
            AgentCounts {
                stored: 1,
                dropped: 1,
                refused: 0,
                overflowed: None,
            }
        );
        assert_eq!(
            agent.sampling_evidence_counts(),
            Some(SamplingEvidenceCounts::default())
        );
        assert_eq!(consumer.losses().attempted, 2);
        assert_eq!(consumer.losses().stored, 1);
    }

    // 2. Closed journal refusal (`JournalError::Closed`): no retry, no double-append,
    // no encode_refused.
    {
        let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 8, true);
        let ext = agent.on_publish(None, &context()).unwrap();
        agent.close();
        commit_at(&mut agent, &ext, 64);
        let direct = publish_record_for_test(true, 0, 128);
        agent.record_publish_with_sampling(direct, root_decl, direct.observed);
        assert_eq!(
            agent.counts(),
            AgentCounts {
                stored: 0,
                dropped: 0,
                refused: 2,
                overflowed: None,
            }
        );
        assert_eq!(
            agent.sampling_evidence_counts(),
            Some(SamplingEvidenceCounts::default())
        );
        assert_eq!(consumer.losses().attempted, 0);
        assert_eq!(consumer.losses().stored, 0);
    }

    // 3. Stamp regression (`JournalError::StampRegression`) and epoch regression
    // (`TraceError::CollectionClock`): no retry, no encode_refused, no extra sequence.
    {
        struct SeqClock {
            stamps: [ObservedTime; 3],
            index: usize,
        }
        impl TraceClock for SeqClock {
            fn now(&mut self) -> ObservedTime {
                let stamp = self.stamps[self.index];
                self.index += 1;
                stamp
            }
        }
        let clock = SeqClock {
            stamps: [
                ObservedTime {
                    time: 200,
                    clock: DOMAIN,
                    epoch: 2,
                    uncertainty: 0,
                },
                // Same epoch, earlier time -> `JournalError::StampRegression`.
                ObservedTime {
                    time: 100,
                    clock: DOMAIN,
                    epoch: 2,
                    uncertainty: 0,
                },
                // Earlier epoch -> `TraceError::CollectionClock`.
                ObservedTime {
                    time: 300,
                    clock: DOMAIN,
                    epoch: 1,
                    uncertainty: 0,
                },
            ],
            index: 0,
        };
        let ids = BufferedIds::new(
            64,
            Words {
                next: 0,
                armed: Arc::new(AtomicBool::new(false)),
            },
        )
        .unwrap();
        let (raw, mut consumer) = record_journal(8, RECORD_WORDS, 4).unwrap();
        let writer = trace_writer(
            raw,
            ObserverId {
                driver: [1, 2],
                journal: 9,
            },
            DOMAIN,
        )
        .unwrap();
        let mut agent = TraceAgent::new_with_sampling_evidence(Sampling::All, ids, clock, writer);
        let e1 = agent.on_publish(None, &context()).unwrap();
        let e2 = agent.on_publish(None, &context()).unwrap();
        let e3 = agent.on_publish(None, &context()).unwrap();
        for (pos, ext) in [(64, &e1), (128, &e2), (192, &e3)] {
            agent.on_committed(
                ext,
                &Committed {
                    publication: PUBLICATION,
                    lane: Lane::ZERO,
                    position: pos,
                },
            );
        }
        assert_eq!(
            agent.counts(),
            AgentCounts {
                stored: 1,
                dropped: 0,
                refused: 2,
                overflowed: None,
            }
        );
        assert_eq!(
            agent.sampling_evidence_counts(),
            Some(SamplingEvidenceCounts::default())
        );
        assert_eq!(consumer.losses().attempted, 1);
        assert_eq!(consumer.losses().stored, 1);
    }

    // 4. Collection clock domain mismatch (`TraceError::CollectionClock`): no retry,
    // no encode_refused, no sequence consumed.
    {
        let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 8, true);
        let mut record = publish_record_for_test(true, 0, 64);
        record.observed.clock = DOMAIN + 1;
        agent.record_publish_with_sampling(record, root_decl, record.observed);
        assert_eq!(
            agent.counts(),
            AgentCounts {
                stored: 0,
                dropped: 0,
                refused: 1,
                overflowed: None,
            }
        );
        assert_eq!(
            agent.sampling_evidence_counts(),
            Some(SamplingEvidenceCounts::default())
        );
        assert_eq!(consumer.losses().attempted, 0);
    }

    // 5. Any other version 5 encode error (`TraceError::Lane`, `TraceError::Packet`)
    // is an encode refusal too. The version 3 record is then tried, and here it is
    // refused for the same field, with no sequence consumed.
    {
        let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 8, true);
        let mut bad_lane = publish_record_for_test(true, 0, 64);
        bad_lane.lane = crate::record::MAX_LANE + 1;
        agent.record_publish_with_sampling(bad_lane, root_decl, bad_lane.observed);

        let mut bad_packet = publish_record_for_test(true, 0, 128);
        bad_packet.packet = Some(crate::record::PacketId {
            packet: 7,
            path: 0,
            attempt: 0,
        });
        agent.record_publish_with_sampling(bad_packet, root_decl, bad_packet.observed);

        assert_eq!(
            agent.counts(),
            AgentCounts {
                stored: 0,
                dropped: 0,
                refused: 2,
                overflowed: None,
            }
        );
        assert_eq!(
            agent.sampling_evidence_counts(),
            Some(SamplingEvidenceCounts {
                encode_refused: 2,
                ..SamplingEvidenceCounts::default()
            })
        );
        assert_eq!(consumer.losses().attempted, 0);
    }

    // 6. Declaration encode refusal on a closed journal counts `encode_refused`
    // and then `AgentCounter::Refused` when the v3 fallback is refused by the
    // closed journal, with zero sequences written.
    {
        let (mut agent, mut consumer, _) = new_raw_agent(Sampling::All, 64, 8, true);
        agent.close();
        let mismatch = publish_record_for_test(false, 0, 64);
        agent.record_publish_with_sampling(mismatch, root_decl, mismatch.observed);
        assert_eq!(
            agent.counts(),
            AgentCounts {
                stored: 0,
                dropped: 0,
                refused: 1,
                overflowed: None,
            }
        );
        assert_eq!(
            agent.sampling_evidence_counts(),
            Some(SamplingEvidenceCounts {
                evicted: 0,
                missing_or_ambiguous: 0,
                encode_refused: 1,
                overflowed: None,
            })
        );
        assert_eq!(consumer.losses().attempted, 0);
    }
}

/// A clock that steps forward, except that every 13th reading steps back,
/// which the journal refuses as a stamp regression.
struct SteppingClock {
    reads: u64,
}

impl TraceClock for SteppingClock {
    fn now(&mut self) -> ObservedTime {
        self.reads += 1;
        ObservedTime {
            time: if self.reads.is_multiple_of(13) {
                1
            } else {
                self.reads * 10
            },
            clock: DOMAIN,
            epoch: 1,
            uncertainty: 0,
        }
    }
}

fn stepping_agent(
    policy: Sampling,
    capacity: usize,
    opt_in: bool,
) -> (TraceAgent<Words, SteppingClock>, JournalConsumer) {
    let source = Words {
        next: 0,
        armed: Arc::new(AtomicBool::new(false)),
    };
    let ids = BufferedIds::new(16_384, source).unwrap();
    let observer = ObserverId {
        driver: [1, 2],
        journal: 7,
    };
    let (raw, consumer) = record_journal(capacity, RECORD_WORDS, 8).unwrap();
    let writer = trace_writer(raw, observer, DOMAIN).unwrap();
    let clock = SteppingClock { reads: 0 };
    let agent = if opt_in {
        TraceAgent::new_with_sampling_evidence(policy, ids, clock, writer)
    } else {
        TraceAgent::new(policy, ids, clock, writer)
    };
    (agent, consumer)
}

/// The accounting of trace-records.md ("Counts"): over a long mixed input
/// (roots, children, abandoned, repeated, foreign and reordered commits,
/// other lanes, policy changes, rewinds, a full journal, stamp regressions
/// and a closed journal) each commit ends in exactly one of the four ways,
/// the ways add up to the commits, and the records and the ordinary counts
/// equal a default agent's.
#[test]
fn every_commit_ends_in_one_of_four_ways_and_ordinary_counts_match_a_default_agent() {
    const COMMITS: u64 = 4_000;
    let (mut opted, mut opted_journal) = stepping_agent(Sampling::All, 8, true);
    let (mut plain, mut plain_journal) = stepping_agent(Sampling::All, 8, false);
    let policies = [
        Sampling::All,
        Sampling::Sampled(NonZeroU32::new(1).unwrap()),
        Sampling::Sampled(NonZeroU32::new(3).unwrap()),
        Sampling::Off,
    ];
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut random = |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };
    let mut pending: Vec<TraceExtension> = Vec::new();
    let mut last = None;
    let (mut v5_stored, mut v5_dropped, mut v5_refused) = (0u64, 0u64, 0u64);
    let mut v5_read = 0u64;
    let mut commits = 0u64;
    while commits < COMMITS {
        if commits == COMMITS - 100 {
            opted.close();
            plain.close();
        }
        match random(100) {
            0..=1 => {
                let policy = policies[usize::try_from(random(4)).unwrap()];
                opted.sampler_mut().set_policy(policy);
                plain.sampler_mut().set_policy(policy);
            }
            2 => {
                let next = opted.sampler_mut().next_message_id().saturating_sub(5);
                *opted.sampler_mut() = Sampler::resume(Sampling::All, next);
                *plain.sampler_mut() = Sampler::resume(Sampling::All, next);
            }
            3..=54 => {
                let incoming = if random(3) == 0 { last } else { None };
                let decided = opted.on_publish(incoming.as_ref(), &context());
                assert_eq!(decided, plain.on_publish(incoming.as_ref(), &context()));
                if let Some(ext) = decided {
                    last = decided;
                    if random(20) != 0 {
                        pending.push(ext);
                    }
                }
            }
            _ => {
                let ext = match random(12) {
                    0 => last,
                    1 => last.map(|ext| TraceExtension {
                        parent_span_id: ext.parent_span_id ^ 1,
                        ..ext
                    }),
                    _ if pending.is_empty() => None,
                    _ => {
                        let index = random(pending.len() as u64);
                        Some(pending.remove(usize::try_from(index).unwrap()))
                    }
                };
                let Some(ext) = ext else { continue };
                let at = Committed {
                    publication: PUBLICATION,
                    lane: Lane::try_new(u8::from(random(15) == 0)).unwrap(),
                    position: commits * 64,
                };
                let before = (opted.counts(), opted.sampling_evidence_counts().unwrap());
                opted.on_committed(&ext, &at);
                plain.on_committed(&ext, &at);
                commits += 1;
                let after = (opted.counts(), opted.sampling_evidence_counts().unwrap());
                assert_eq!(after.0, plain.counts());
                assert_eq!(after.1.evicted, before.1.evicted);
                let stored = after.0.stored - before.0.stored;
                let dropped = after.0.dropped - before.0.dropped;
                let refused = after.0.refused - before.0.refused;
                assert_eq!(stored + dropped + refused, 1);
                let fallback = after.1.missing_or_ambiguous - before.1.missing_or_ambiguous
                    + after.1.encode_refused
                    - before.1.encode_refused;
                assert!(fallback <= 1);
                if fallback == 0 {
                    v5_stored += stored;
                    v5_dropped += dropped;
                    v5_refused += refused;
                }
            }
        }
        if random(10) == 0 {
            let written = take_raw_records(&mut opted_journal);
            let default = take_raw_records(&mut plain_journal);
            assert_eq!(written.len(), default.len());
            for ((words, record, sampling), (plain_words, plain_record, _)) in
                written.iter().zip(&default)
            {
                // The projection is the record a default agent writes.
                assert_eq!(record, plain_record);
                if sampling.is_some() {
                    v5_read += 1;
                    assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION_5));
                } else {
                    assert_eq!(words, plain_words);
                }
            }
        }
    }
    v5_read += take_raw_records(&mut opted_journal)
        .iter()
        .filter(|(_, _, sampling)| sampling.is_some())
        .count() as u64;
    let evidence = opted.sampling_evidence_counts().unwrap();
    assert_eq!(v5_read, v5_stored);
    assert_eq!(evidence.encode_refused, 0);
    assert_eq!(
        commits,
        v5_stored
            + v5_dropped
            + v5_refused
            + evidence.encode_refused
            + evidence.missing_or_ambiguous
    );
    // The input reached every way but the encode refusal, which no input of
    // the hook produces.
    for reached in [
        v5_stored,
        v5_dropped,
        v5_refused,
        evidence.missing_or_ambiguous,
        evidence.evicted,
    ] {
        assert!(reached > 0, "{evidence:?} {:?}", opted.counts());
    }
}

/// Review of #1490: a declaration that matches a commit the journal refuses
/// (closed, or a refused stamp) moves `refused` once and no
/// sampling-evidence count. It is consumed: a second commit is a miss.
#[test]
fn a_matching_declaration_the_journal_refuses_is_consumed_and_moves_only_refused() {
    // The 13th reading steps back, so the 13th commit's stamp is refused.
    let (mut agent, mut consumer) = stepping_agent(Sampling::All, 32, true);
    let commit = |agent: &mut TraceAgent<Words, SteppingClock>, ext: &TraceExtension| {
        agent.on_committed(
            ext,
            &Committed {
                publication: PUBLICATION,
                lane: Lane::ZERO,
                position: 64,
            },
        );
    };
    for _ in 0..12 {
        let ext = agent.on_publish(None, &context()).unwrap();
        commit(&mut agent, &ext);
    }
    let regressed = agent.on_publish(None, &context()).unwrap();
    commit(&mut agent, &regressed);
    let expect = |agent: &TraceAgent<Words, SteppingClock>, stored, refused, missing| {
        assert_eq!(
            agent.counts(),
            AgentCounts {
                stored,
                refused,
                ..AgentCounts::default()
            }
        );
        assert_eq!(
            agent.sampling_evidence_counts(),
            Some(SamplingEvidenceCounts {
                missing_or_ambiguous: missing,
                ..SamplingEvidenceCounts::default()
            })
        );
    };
    expect(&agent, 12, 1, 0);
    // The entry went with the refusal.
    commit(&mut agent, &regressed);
    expect(&agent, 13, 1, 1);

    let closed = agent.on_publish(None, &context()).unwrap();
    agent.close();
    commit(&mut agent, &closed);
    expect(&agent, 13, 2, 1);
    commit(&mut agent, &closed);
    expect(&agent, 13, 3, 2);
    assert_eq!(consumer.losses().attempted, 13);
}

/// The stated limit of the mark (ADR-0138, decision 4, "Rebuild"): an agent
/// rebuilt within one incarnation has its own mark, so a sampler that starts
/// again at message 1 declares for an id the earlier agent used.
#[test]
fn an_agent_rebuilt_within_one_incarnation_declares_for_reused_message_ids() {
    let sampled = Sampling::Sampled(NonZeroU32::new(5).unwrap());
    for policy in [Sampling::All, sampled] {
        let (mut agent, mut consumer, _) = new_raw_agent(policy, 64, 8, true);
        let ext = agent.on_publish(None, &context()).unwrap();
        assert_eq!(ext.message_id, 1);
        commit_at(&mut agent, &ext, 64);
        let items = take_raw_records(&mut consumer);
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].2,
            Some(PublishSampling::new(policy, SamplingClass::RootSelected).unwrap())
        );
    }
}

/// Two agents of one incarnation, each with its own table: neither resolves
/// the other's decision, and each records its own policy.
#[test]
fn two_agents_of_one_incarnation_each_record_their_own_policy() {
    let sampled = Sampling::Sampled(NonZeroU32::new(5).unwrap());
    let (mut first, mut first_journal, _) = new_raw_agent(Sampling::All, 64, 8, true);
    let (mut second, mut second_journal, _) = new_raw_agent(Sampling::All, 64, 8, true);
    // The second's ids differ, as those of two random sources do: an
    // abandoned decision moves its id source ahead of the first's.
    *second.sampler_mut() = Sampler::resume(Sampling::All, 50);
    let _abandoned = second.on_publish(None, &context()).unwrap();
    *second.sampler_mut() = Sampler::resume(sampled, 100);
    let from_first = first.on_publish(None, &context()).unwrap();
    let from_second = second.on_publish(None, &context()).unwrap();
    // Crossed commits are foreign to each agent.
    commit_at(&mut first, &from_second, 64);
    commit_at(&mut second, &from_first, 64);
    commit_at(&mut first, &from_first, 128);
    commit_at(&mut second, &from_second, 128);
    for (agent, journal, policy) in [
        (&first, &mut first_journal, Sampling::All),
        (&second, &mut second_journal, sampled),
    ] {
        let declared: Vec<_> = take_raw_records(journal)
            .into_iter()
            .map(|(_, _, sampling)| sampling.map(PublishSampling::policy))
            .collect();
        assert_eq!(declared, [None, Some(policy)]);
        assert_eq!(
            agent
                .sampling_evidence_counts()
                .unwrap()
                .missing_or_ambiguous,
            1
        );
    }
}
