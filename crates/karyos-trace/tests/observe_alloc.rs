// SPDX-License-Identifier: Apache-2.0

//! Application trace points (R-CORE-1, karyos#722) cost the data path
//! nothing new, over a counting global allocator: a driver point's record
//! allocates nothing and keeps layout version 3 with no point registered,
//! and recording an application point, metadata included, allocates
//! nothing either.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use core::num::NonZeroU32;
use std::io;

use karyos_protocol::frame::{Lane, TraceExtension};
use karyos_protocol::journal::{Append, Stamp};
use karyos_protocol::trace_hook::{Committed, PublicationIdentity, PublishContext, TraceHook};
use karyos_sys::alloc_count::{CountingAllocator, count};
use karyos_trace::{
    ApplicationContext, ApplicationPoint, BufferedIds, CollectedWithSampling, Metadata,
    MonotonicClock, ObservedTime, ObserverId, Point, PublicationId, PublishSampling,
    RECORD_VERSION_5, RandomSource, Sampler, Sampling, SamplingClass, SamplingEvidenceCounts,
    TraceAgent, TraceIds, TraceRecord, Value, decode_record, decode_record_with_sampling,
    encode_publish_record_with_sampling, encode_record, trace_journal,
};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const OBSERVER: ObserverId = ObserverId {
    driver: [3, 4],
    journal: 1,
};

fn publish(position: u64) -> TraceRecord {
    TraceRecord {
        point: Point::Publish,
        publication: PublicationId {
            driver: [1, 2],
            registration: 5,
            stream_id: 10,
            session_id: 3,
            incarnation: 1,
        },
        lane: 0,
        position,
        ids: TraceIds {
            trace_id: [7, 8],
            span_id: 1,
            parent_span_id: 0,
            message_id: position,
        },
        observed: ObservedTime {
            time: position,
            clock: 1,
            epoch: 0,
            uncertainty: 0,
        },
        subscriber: None,
        packet: None,
        network: None,
        root: false,
    }
}

fn stamp(time: u64) -> Stamp {
    Stamp {
        time,
        clock: 1,
        epoch: 0,
    }
}

#[test]
fn a_driver_point_without_application_points_allocates_nothing() {
    let (mut writer, _collector) = trace_journal(8, 2, OBSERVER, 1).unwrap();
    let record = publish(64);
    let (appended, operations) = count(|| writer.record(&record, stamp(1)));
    assert_eq!(appended, Ok(Append::Stored { sequence: 0 }));
    assert_eq!(operations, 0);
    // Layout version 3 and point 1, exactly as before application points.
    let words = encode_record(&record, stamp(1)).unwrap();
    assert_eq!(words[0] & 0xFFFF, 0x0103);
}

#[test]
fn observing_an_application_point_allocates_nothing() {
    let (writer, _collector) = trace_journal(8, 2, OBSERVER, 1).unwrap();
    let mut writer = writer.for_client(9);
    let point = ApplicationPoint::new(4, 9).unwrap();
    let sample = publish(32);
    let context = ApplicationContext {
        publication: sample.publication,
        lane: sample.lane,
        position: sample.position,
        ids: sample.ids,
        observed: sample.observed,
    };
    let (appended, operations) = count(|| {
        let metadata = Metadata::new(&[
            Value::U64(1),
            Value::I64(-1),
            Value::from_f64(0.5),
            Value::Tag(*b"fill\0\0\0\0"),
        ])?;
        point.observe(&mut writer, &context, metadata, stamp(2))
    });
    assert_eq!(appended, Ok(Append::Stored { sequence: 0 }));
    assert_eq!(operations, 0);
}

#[test]
fn encoding_and_decoding_version_5_publish_allocates_nothing() {
    let mut record = publish(96);
    record.root = true;
    let sampling = PublishSampling::new(
        Sampling::Sampled(NonZeroU32::new(4).unwrap()),
        SamplingClass::RootSelected,
    )
    .unwrap();
    let collected = stamp(3);
    let (result, operations) = count(|| {
        let words = encode_publish_record_with_sampling(&record, sampling, collected)?;
        let (decoded, declared, decoded_stamp) = decode_record_with_sampling(&words)?;
        let (projected, projected_stamp) = decode_record(&words)?;
        Ok::<_, karyos_trace::TraceError>((
            decoded,
            declared,
            decoded_stamp,
            projected,
            projected_stamp,
        ))
    });
    assert_eq!(
        result,
        Ok((record, Some(sampling), collected, record, collected))
    );
    assert_eq!(operations, 0);
}

#[test]
fn recording_version_5_publish_to_journal_allocates_nothing() {
    let (mut writer, _collector) = trace_journal(8, 2, OBSERVER, 1).unwrap();
    let mut record = publish(96);
    record.root = true;
    let sampling = PublishSampling::new(
        Sampling::Sampled(NonZeroU32::new(4).unwrap()),
        SamplingClass::RootSelected,
    )
    .unwrap();
    let (appended, operations) =
        count(|| writer.record_publish_with_sampling(&record, sampling, stamp(1)));
    assert_eq!(appended, Ok(Append::Stored { sequence: 0 }));
    assert_eq!(operations, 0);

    // Typed SamplingPolicy refusal before append plus v3 fallback allocates nothing.
    let mismatch = publish(160);
    let (fallback, fallback_ops) = count(|| {
        let refused = writer.record_publish_with_sampling(&mismatch, sampling, stamp(2));
        let stored = writer.record(&mismatch, stamp(2));
        (refused, stored)
    });
    assert_eq!(
        fallback,
        (
            Err(karyos_trace::TraceError::SamplingPolicy),
            Ok(Append::Stored { sequence: 1 })
        )
    );
    assert_eq!(fallback_ops, 0);
}

struct SeqWords(u64);

impl RandomSource for SeqWords {
    fn fill(&mut self, words: &mut [u64]) -> io::Result<()> {
        for word in words {
            self.0 += 1;
            *word = self.0;
        }
        Ok(())
    }
}

#[test]
fn only_opted_in_agent_allocates_evidence_table_and_hot_path_allocates_nothing() {
    const DOMAIN: u64 = 1;
    const PUB: PublicationIdentity = PublicationIdentity {
        driver: [1, 2],
        registration: 5,
        stream_id: 10,
        session_id: 3,
        incarnation: 1,
    };
    let pub_ctx = PublishContext {
        publication: PUB,
        lane: Lane::ZERO,
    };

    let (default_writer, _c1) = trace_journal(32, 4, OBSERVER, DOMAIN).unwrap();
    let default_ids = BufferedIds::new(256, SeqWords(0)).unwrap();
    let (mut default_agent, default_ctor_allocs) = count(|| {
        TraceAgent::new(
            Sampling::All,
            default_ids,
            MonotonicClock::new(DOMAIN),
            default_writer,
        )
    });

    let (opt_in_writer, opt_in_collector) = trace_journal(32, 4, OBSERVER, DOMAIN).unwrap();
    let opt_in_ids = BufferedIds::new(256, SeqWords(0)).unwrap();
    let (mut opt_in_agent, opt_in_ctor_allocs) = count(|| {
        TraceAgent::new_with_sampling_evidence(
            Sampling::All,
            opt_in_ids,
            MonotonicClock::new(DOMAIN),
            opt_in_writer,
        )
    });

    // Only the opted-in agent allocates the bounded sampling-evidence table on
    // construction (one extra allocation compared to the default agent).
    assert_eq!(opt_in_ctor_allocs, default_ctor_allocs + 1);

    // Hot path on default agent: zero allocations.
    let ((), default_hot_allocs) = count(|| {
        for i in 0..17u64 {
            let ext = default_agent.on_publish(None, &pub_ctx).unwrap();
            default_agent.on_committed(
                &ext,
                &Committed {
                    publication: PUB,
                    lane: Lane::ZERO,
                    position: i * 64,
                },
            );
        }
    });
    assert_eq!(default_hot_allocs, 0);

    // Hot path on opted-in agent: 17 outstanding decisions (eviction/overflow),
    // reverse-order commits, miss, policy transition to Off, and sampler rewind
    // all allocate nothing.
    let mut exts = [TraceExtension {
        extension_flags: 0,
        trace_id: [0, 0],
        span_id: 0,
        parent_span_id: 0,
        message_id: 0,
    }; 17];
    let ((), opt_in_hot_allocs) = count(|| {
        for slot in &mut exts {
            *slot = opt_in_agent.on_publish(None, &pub_ctx).unwrap();
        }
        opt_in_agent.sampler_mut().set_policy(Sampling::Off);
        assert!(opt_in_agent.on_publish(None, &pub_ctx).is_none());
        for (idx, ext) in exts.iter().rev().enumerate() {
            opt_in_agent.on_committed(
                ext,
                &Committed {
                    publication: PUB,
                    lane: Lane::ZERO,
                    position: idx as u64 * 64,
                },
            );
        }
        // Rewind sampler and commit repeated message id.
        *opt_in_agent.sampler_mut() = Sampler::resume(Sampling::All, 1);
        let rep = opt_in_agent.on_publish(None, &pub_ctx).unwrap();
        opt_in_agent.on_committed(
            &rep,
            &Committed {
                publication: PUB,
                lane: Lane::ZERO,
                position: 2048,
            },
        );
        // Advance past high-water mark, then exercise interleaved contexts and
        // a mismatched-context invalidation plus repeat commit with zero allocs.
        *opt_in_agent.sampler_mut() = Sampler::resume(Sampling::All, 100);
        let alt_pub = PublicationIdentity {
            incarnation: PUB.incarnation + 1,
            ..PUB
        };
        let alt_ctx = PublishContext {
            publication: alt_pub,
            lane: Lane::try_new(1).unwrap(),
        };
        let valid_a = opt_in_agent.on_publish(None, &pub_ctx).unwrap();
        let valid_b = opt_in_agent.on_publish(None, &alt_ctx).unwrap();
        let mismatch = opt_in_agent.on_publish(None, &pub_ctx).unwrap();
        opt_in_agent.on_committed(
            &valid_b,
            &Committed {
                publication: alt_ctx.publication,
                lane: alt_ctx.lane,
                position: 2112,
            },
        );
        opt_in_agent.on_committed(
            &mismatch,
            &Committed {
                publication: alt_ctx.publication,
                lane: alt_ctx.lane,
                position: 2176,
            },
        );
        opt_in_agent.on_committed(
            &mismatch,
            &Committed {
                publication: pub_ctx.publication,
                lane: pub_ctx.lane,
                position: 2240,
            },
        );
        opt_in_agent.on_committed(
            &valid_a,
            &Committed {
                publication: pub_ctx.publication,
                lane: pub_ctx.lane,
                position: 2304,
            },
        );
        // Context/class disagreement (bogus parent consumes legacy root, real commit
        // sees root == false vs RootSelected) allocates nothing.
        let disagree = opt_in_agent.on_publish(None, &pub_ctx).unwrap();
        let bogus_parent = TraceExtension {
            parent_span_id: 999,
            ..disagree
        };
        opt_in_agent.on_committed(
            &bogus_parent,
            &Committed {
                publication: pub_ctx.publication,
                lane: pub_ctx.lane,
                position: 2368,
            },
        );
        opt_in_agent.on_committed(
            &disagree,
            &Committed {
                publication: pub_ctx.publication,
                lane: pub_ctx.lane,
                position: 2432,
            },
        );
        // Closed-journal refusal allocates nothing.
        let closed_ext = opt_in_agent.on_publish(None, &pub_ctx).unwrap();
        opt_in_agent.close();
        opt_in_agent.on_committed(
            &closed_ext,
            &Committed {
                publication: pub_ctx.publication,
                lane: pub_ctx.lane,
                position: 2496,
            },
        );
    });
    assert_eq!(opt_in_hot_allocs, 0);
    assert_eq!(default_agent.sampling_evidence_counts(), None);
    let default_counts = default_agent.counts();
    assert_eq!(default_counts.stored, 17);
    assert_eq!(default_counts.dropped, 0);
    assert_eq!(default_counts.refused, 0);
    assert_eq!(default_counts.overflowed, None);

    let counts = opt_in_agent.sampling_evidence_counts().unwrap();
    // 17 outstanding decisions in a 16-entry table evict entry 0.
    assert_eq!(counts.evicted, 1);
    // 6 commits fall back to layout version 3:
    // 1) evicted entry 0
    // 2) rewound-sequence decision `rep`
    // 3) mismatched-context commit on `mismatch`
    // 4) repeat commit on invalidated `mismatch`
    // 5) `bogus_parent` commit (unknown `parent_span_id`)
    // 6) `disagree` commit (`root == false` vs pending `RootSelected`)
    assert_eq!(counts.missing_or_ambiguous, 6);
    assert_eq!(counts.encode_refused, 0);
    assert_eq!(counts.overflowed, None);

    let opt_in_counts = opt_in_agent.counts();
    // 16 surviving initial commits + 2 valid interleaved commits (v5)
    // + 6 fallback commits (v3) = 24 recorded; 1 closed-journal refusal.
    assert_eq!(opt_in_counts.stored, 24);
    assert_eq!(opt_in_counts.dropped, 0);
    assert_eq!(opt_in_counts.refused, 1);
    assert_eq!(opt_in_counts.overflowed, None);

    let expected_v5 = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
    let mut sampling_collector = opt_in_collector.into_sampling_collector();
    let mut v5_count = 0u64;
    let mut v3_count = 0u64;
    loop {
        match sampling_collector.take() {
            CollectedWithSampling::Record {
                gap,
                sampling: Some(decl),
                ..
            } => {
                assert_eq!(gap, None);
                assert_eq!(decl, expected_v5);
                v5_count += 1;
            }
            CollectedWithSampling::Record {
                gap,
                sampling: None,
                ..
            } => {
                assert_eq!(gap, None);
                v3_count += 1;
            }
            CollectedWithSampling::Closed => break,
            other => panic!("unexpected collector item: {other:?}"),
        }
    }
    assert_eq!(v5_count, 18);
    assert_eq!(v3_count, 6);
}

#[test]
fn opt_in_zero_trace_id_with_nonzero_span_id_records_root_selected_without_allocating() {
    const DOMAIN: u64 = 1;
    const PUB: PublicationIdentity = PublicationIdentity {
        driver: [1, 2],
        registration: 5,
        stream_id: 10,
        session_id: 3,
        incarnation: 1,
    };
    let pub_ctx = PublishContext {
        publication: PUB,
        lane: Lane::ZERO,
    };
    let policy = Sampling::Sampled(NonZeroU32::new(4).unwrap());
    let (writer, collector) = trace_journal(8, 2, OBSERVER, DOMAIN).unwrap();
    let ids = BufferedIds::new(64, SeqWords(0)).unwrap();
    let mut agent =
        TraceAgent::new_with_sampling_evidence(policy, ids, MonotonicClock::new(DOMAIN), writer);

    // Zero `trace_id` means no incoming trace context even when `span_id`
    // (and other fields) are nonzero: the sampler treats it as a fresh root
    // subject to root cadence and records `RootSelected` with `root = true`
    // and `parent_span_id = 0`.
    let zero_trace_incoming = TraceExtension {
        extension_flags: 0,
        trace_id: [0, 0],
        span_id: 0xDEAD_BEEF,
        parent_span_id: 0xCAFE_BABE,
        message_id: 0x1234,
    };

    let ((first, second), hot_allocs) = count(|| {
        let first = agent.on_publish(Some(&zero_trace_incoming), &pub_ctx);
        if let Some(ext) = first {
            agent.on_committed(
                &ext,
                &Committed {
                    publication: PUB,
                    lane: Lane::ZERO,
                    position: 128,
                },
            );
        }
        // Under 1-in-4 cadence, a second zero-trace-id publish consumes the
        // next root slot and is untraced (not forced as a child).
        let second = agent.on_publish(Some(&zero_trace_incoming), &pub_ctx);
        (first, second)
    });
    assert_eq!(hot_allocs, 0);

    let ext = first.expect("first root slot under 1-in-4 cadence must be selected");
    assert_eq!(second, None);
    assert_ne!(ext.trace_id, [0, 0]);
    assert_ne!(ext.span_id, 0);
    assert_eq!(ext.parent_span_id, 0);
    assert_eq!(ext.message_id, 1);

    let counts = agent.counts();
    assert_eq!(counts.stored, 1);
    assert_eq!(counts.dropped, 0);
    assert_eq!(counts.refused, 0);
    assert_eq!(counts.overflowed, None);
    assert_eq!(
        agent.sampling_evidence_counts(),
        Some(SamplingEvidenceCounts::default())
    );

    let mut sampling_collector = collector.into_sampling_collector();
    let expected_sampling = PublishSampling::new(policy, SamplingClass::RootSelected).unwrap();
    match sampling_collector.take() {
        CollectedWithSampling::Record {
            sequence,
            gap,
            record,
            sampling,
            words,
            ..
        } => {
            assert_eq!(sequence, 0);
            assert_eq!(gap, None);
            assert_eq!(record.point, Point::Publish);
            assert!(record.root);
            assert_eq!(record.ids.parent_span_id, 0);
            assert_eq!(record.ids.trace_id, ext.trace_id);
            assert_eq!(record.ids.span_id, ext.span_id);
            assert_eq!(record.ids.message_id, ext.message_id);
            assert_eq!(record.position, 128);
            assert_eq!(record.lane, 0);
            assert_eq!(sampling, Some(expected_sampling));
            assert_eq!(words[0] & 0xFF, u64::from(RECORD_VERSION_5));
        }
        other => panic!("expected one recorded v5 Publish record, got {other:?}"),
    }
    assert_eq!(sampling_collector.take(), CollectedWithSampling::Empty);
}
