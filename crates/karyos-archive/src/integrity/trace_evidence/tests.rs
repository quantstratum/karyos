// SPDX-License-Identifier: Apache-2.0

//! Which trace records are in session (ADR-0117 point 2, Validation), and
//! how a range folds.

use karyos_sys::frame::{Flags, HEADER_LENGTH, Lane};
use karyos_trace::stream::{MAX_MESSAGE_BYTES, StreamRecord};
use karyos_trace::{
    ObservedTime, Point, PublicationId, PublishSampling, RECORD_WORDS, Sampling, SamplingClass,
    TraceIds, TraceRecord, decode_record, encode_publish_record_with_sampling,
};

use super::*;

/// The declared clock of these tests: domain 5, epoch 77, 1 us.
pub(crate) const CLOCK: EventClock = EventClock {
    clock: [0, 0, 0, 5, 77],
    granularity: 1000,
};

pub(crate) const OWN: DriverSelf = DriverSelf {
    namespace: 1,
    namespace_inode: 4_026_531_834,
    clock: CLOCK.clock,
    granularity: 1000,
};

/// A whole unfragmented data frame carrying `message`, padded to the
/// frame alignment.
pub(crate) fn frame(message: &StreamMessage) -> Vec<u8> {
    let mut payload = [0u8; MAX_MESSAGE_BYTES];
    let length = message.encode(&mut payload).unwrap();
    data_frame(&payload[..length], true, true)
}

/// A data frame of `payload` with the begin and end flags given.
pub(crate) fn data_frame(payload: &[u8], begin: bool, end: bool) -> Vec<u8> {
    let length = HEADER_LENGTH as usize + payload.len();
    let flags = Flags::new(begin, end, false, false, Lane::default());
    let word0 = Word0::new(i32::try_from(length).unwrap(), flags, FrameType::Data);
    let mut bytes = vec![0u8; HEADER_LENGTH as usize];
    bytes[..8].copy_from_slice(&word0.pack().to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes.resize(length.next_multiple_of(FRAME_ALIGNMENT as usize), 0);
    bytes
}

/// A padding frame of `length` bytes.
pub(crate) fn pad(length: usize) -> Vec<u8> {
    let word0 = Word0::new(i32::try_from(length).unwrap(), Flags::NONE, FrameType::Pad);
    let mut bytes = vec![0u8; length];
    bytes[..8].copy_from_slice(&word0.pack().to_le_bytes());
    bytes
}

pub(crate) fn facts(
    journal: u64,
    generation: u64,
    namespace: u64,
    provenance: u64,
) -> StreamMessage {
    StreamMessage::Facts(JournalFacts {
        journal,
        generation,
        kind: 2,
        time_namespace: namespace,
        provenance,
    })
}

/// A `Publish` record of `journal` under facts `generation`, observed at
/// `time` with `uncertainty`.
pub(crate) fn record(journal: u64, generation: u64, time: u64, uncertainty: u64) -> StreamMessage {
    let observed = ObservedTime {
        time,
        clock: 1,
        epoch: 1,
        uncertainty,
    };
    let trace = TraceRecord {
        point: Point::Publish,
        publication: PublicationId {
            driver: [1, 2],
            registration: 3,
            stream_id: 4,
            session_id: 5,
            incarnation: 6,
        },
        lane: 0,
        position: time,
        ids: TraceIds {
            trace_id: [time, 1],
            span_id: 1,
            parent_span_id: 0,
            message_id: time,
        },
        observed,
        subscriber: None,
        packet: None,
        network: None,
        root: true,
    };
    // The observation, then the collection stamp (time, clock, epoch).
    let mut words = [0u64; RECORD_WORDS];
    for (word, value) in words
        .iter_mut()
        .zip(trace.encode().unwrap().into_iter().chain([time, 1, 1]))
    {
        *word = value;
    }
    StreamMessage::Record(StreamRecord {
        journal,
        generation,
        sequence: time,
        words,
    })
}

const HOST: u64 = 2;

fn session_with(messages: &[StreamMessage]) -> TraceSession {
    let mut session = TraceSession::new();
    for message in messages {
        let mut out = [0u8; MAX_MESSAGE_BYTES];
        let length = message.encode(&mut out).unwrap();
        let _ = session.observe(Some(&out[..length]), &CLOCK);
    }
    session
}

fn observe(session: &mut TraceSession, message: &StreamMessage) -> Observation {
    let mut out = [0u8; MAX_MESSAGE_BYTES];
    let length = message.encode(&mut out).unwrap();
    session.observe(Some(&out[..length]), &CLOCK)
}

fn in_session(observation: Observation) -> bool {
    match observation {
        Observation::Timed { in_session, .. } => in_session,
        other => panic!("not a record: {other:?}"),
    }
}

/// Point 2: a record is in session only with its generation's facts
/// before it, provenance `HostMonotonic`, the driver's own namespace, and
/// an uncertainty within the granularity.
#[test]
fn only_a_record_meeting_every_rule_is_in_session() {
    let own = StreamMessage::DriverSelf(OWN);
    let mut session = session_with(&[own, facts(7, 1, 1, HOST)]);
    assert_eq!(
        observe(&mut session, &record(7, 1, 5000, 1000)),
        Observation::Timed {
            time: 5000,
            in_session: true
        }
    );
    // Uncertainty past the granularity.
    assert!(!in_session(observe(
        &mut session,
        &record(7, 1, 6000, 1001)
    )));
    // Another provenance: standard monotonic, opaque.
    for provenance in [0, 1, 9] {
        let mut session = session_with(&[own, facts(7, 1, 1, provenance)]);
        assert!(!in_session(observe(&mut session, &record(7, 1, 5000, 0))));
    }
    // An unknown or a different namespace.
    for namespace in [0, 2] {
        let mut session = session_with(&[own, facts(7, 1, namespace, HOST)]);
        assert!(!in_session(observe(&mut session, &record(7, 1, 5000, 0))));
    }
    // No facts at all, or another journal's.
    let mut session = session_with(&[own, facts(8, 1, 1, HOST)]);
    assert!(!in_session(observe(&mut session, &record(7, 1, 5000, 0))));
    assert!(!in_session(observe(&mut session, &record(7, 0, 5000, 0))));
}

/// A lost facts change never lets earlier facts apply: generation 2's
/// message is missing, so generation 2's records are out of session even
/// though generation 1 was in session.
#[test]
fn a_lost_facts_change_never_lets_earlier_facts_apply() {
    let mut session = session_with(&[StreamMessage::DriverSelf(OWN), facts(7, 1, 1, HOST)]);
    assert!(in_session(observe(&mut session, &record(7, 1, 5000, 0))));
    assert!(!in_session(observe(&mut session, &record(7, 2, 6000, 0))));
    // Its facts arriving later puts the later records in session.
    let _ = observe(&mut session, &facts(7, 2, 1, HOST));
    assert!(in_session(observe(&mut session, &record(7, 2, 7000, 0))));
    // A change that leaves the namespace: out of session.
    let _ = observe(&mut session, &facts(7, 3, 2, HOST));
    assert!(!in_session(observe(&mut session, &record(7, 3, 8000, 0))));
}

/// karyos#1128: the session keeps the first requirement of each domain the
/// recording carries.
#[test]
fn the_session_keeps_the_requirements_the_recording_carries() {
    use karyos_trace::stream::TimeRequirement;
    let first = TimeRequirement {
        domain: 5,
        max_divergence_ns: 1000,
        max_granularity_ns: 10,
    };
    let session = session_with(&[
        StreamMessage::DriverSelf(OWN),
        StreamMessage::Requirement(first),
        StreamMessage::Requirement(TimeRequirement {
            max_divergence_ns: 1,
            ..first
        }),
        StreamMessage::Requirement(TimeRequirement { domain: 6, ..first }),
    ]);
    assert_eq!(session.requirements().len(), 2);
    assert_eq!(session.requirements()[&5], first);
}

/// The self message must come first and declare the recording's clock.
#[test]
fn the_self_message_must_come_first_and_declare_the_clock() {
    // Facts first, self later: never the self message.
    let mut session = session_with(&[facts(7, 1, 1, HOST), StreamMessage::DriverSelf(OWN)]);
    assert!(session.own().is_none());
    assert!(!in_session(observe(&mut session, &record(7, 1, 5000, 0))));
    // Another clock, another granularity, or a zero namespace word.
    for own in [
        DriverSelf {
            clock: [0, 0, 0, 5, 78],
            ..OWN
        },
        DriverSelf {
            granularity: 999,
            ..OWN
        },
        DriverSelf {
            namespace: 0,
            ..OWN
        },
    ] {
        let mut session = session_with(&[StreamMessage::DriverSelf(own), facts(7, 1, 1, HOST)]);
        assert!(!in_session(observe(&mut session, &record(7, 1, 5000, 0))));
    }
    // A record that does not decode has no time.
    let mut session = session_with(&[StreamMessage::DriverSelf(OWN), facts(7, 1, 1, HOST)]);
    let StreamMessage::Record(mut bad) = record(7, 1, 5000, 0) else {
        unreachable!()
    };
    bad.words[0] = u64::MAX;
    assert_eq!(
        observe(&mut session, &StreamMessage::Record(bad)),
        Observation::Unreadable
    );
}

/// The events tile the range: the self and facts frames belong to the
/// first record, padding and a loss to the record before; a partial frame
/// at the end is left for the next range.
#[test]
fn a_range_folds_into_tiling_events_and_its_losses() {
    let loss = StreamLoss {
        journal: 7,
        first: 3,
        last: 4,
    };
    let mut bytes = Vec::new();
    for message in [
        StreamMessage::DriverSelf(OWN),
        facts(7, 1, 1, HOST),
        record(7, 1, 5000, 10),
        StreamMessage::Loss(loss),
        record(7, 1, 6000, 2000),
    ] {
        bytes.extend(frame(&message));
    }
    bytes.extend(pad(64));
    let whole = bytes.len() as u64;
    // Half a frame more.
    bytes.extend(&frame(&record(7, 1, 7000, 0))[..64]);
    let base = 4096;
    let mut session = TraceSession::new();
    let folded = fold(&mut session, &CLOCK, &bytes, base);
    assert_eq!(folded.end, base + whole);
    assert_eq!(folded.events.len(), 2);
    let [first, second] = [folded.events[0], folded.events[1]];
    assert_eq!(
        (first.start, first.time, first.in_session),
        (base, 5000, true)
    );
    assert_eq!(first.end, second.start);
    assert_eq!((second.time, second.in_session), (6000, false));
    assert_eq!(second.end, base + whole);
    assert_eq!(folded.losses.len(), 1);
    assert_eq!(folded.losses[0].1, loss);
    // A fragment and a heartbeat carry no message.
    let mut seen = Vec::new();
    let mut odd = data_frame(&[1; 40], true, false);
    odd.extend(data_frame(&[], true, true));
    let end = frames(&odd, 0, |start, end, payload| {
        seen.push((start, end, payload.is_some()));
    });
    assert_eq!(seen, [(0, 96, false), (96, 128, false)]);
    assert_eq!(end, 128);
}

/// The Archive's canonical fill record (`queue::fill_record`): a 32-byte
/// Pad header whose frame length is 32 and whose extent is in bytes
/// 24..32. Mid-range, it is skipped by its extent, joins the event before
/// it, and the next record is read where it ends.
#[test]
fn a_canonical_fill_record_mid_range_is_skipped_by_its_extent() {
    let mut fill = vec![0u8; 256];
    let word0 = Word0::new(HEADER_LENGTH as i32, Flags::NONE, FrameType::Pad);
    fill[..8].copy_from_slice(&word0.pack().to_le_bytes());
    fill[24..32].copy_from_slice(&256i64.to_le_bytes());
    let mut bytes = frame(&StreamMessage::DriverSelf(OWN));
    bytes.extend(frame(&facts(7, 1, 1, HOST)));
    bytes.extend(frame(&record(7, 1, 5000, 0)));
    let before = bytes.len() as u64;
    bytes.extend(&fill);
    bytes.extend(frame(&record(7, 1, 6000, 0)));
    let mut session = TraceSession::new();
    let folded = fold(&mut session, &CLOCK, &bytes, 0);
    assert_eq!(folded.end, bytes.len() as u64);
    assert_eq!(folded.events.len(), 2);
    assert_eq!(folded.events[0].end, before + 256);
    assert_eq!(folded.events[1].start, before + 256);
    assert!(folded.events.iter().all(|event| event.in_session));
    // The log buffer's form, a frame length that is the extent, still is.
    let mut seen = Vec::new();
    let end = frames(&pad(96), 0, |start, end, payload| {
        seen.push((start, end, payload.is_some()));
    });
    assert_eq!((seen, end), (vec![(0, 96, false)], 96));
}

/// A data message that is not a trace stream message is unreadable, out
/// of session at time 0, never folded into the event before it; only a
/// frame with no whole message is untimed.
#[test]
fn a_data_message_that_does_not_decode_is_unreadable() {
    let mut session = session_with(&[StreamMessage::DriverSelf(OWN)]);
    assert_eq!(
        session.observe(Some(&[1, 2, 3]), &CLOCK),
        Observation::Unreadable
    );
    assert_eq!(session.observe(None, &CLOCK), Observation::Untimed);
    let mut bytes = frame(&StreamMessage::DriverSelf(OWN));
    bytes.extend(frame(&facts(7, 1, 1, HOST)));
    bytes.extend(frame(&record(7, 1, 5000, 0)));
    let garbage = bytes.len() as u64;
    bytes.extend(data_frame(&[9u8; 40], true, true));
    let mut session = TraceSession::new();
    let folded = fold(&mut session, &CLOCK, &bytes, 0);
    assert_eq!(folded.events.len(), 2);
    assert_eq!(folded.events[1].start, garbage);
    assert_eq!(
        (folded.events[1].time, folded.events[1].in_session),
        (0, false)
    );
}

/// karyos#1377: the session counts the records that only their own
/// uncertainty puts out of session, with the first and the largest of
/// them; a record out of session by another rule is not one of them,
/// whatever it states.
#[test]
fn the_records_past_the_granularity_are_counted_apart() {
    let own = StreamMessage::DriverSelf(OWN);
    let mut session = session_with(&[own, facts(7, 1, 1, HOST), facts(8, 1, 1, 0)]);
    assert_eq!(session.past_granularity(), PastGranularity::default());
    // At the granularity exactly: in session, not counted.
    assert!(in_session(observe(&mut session, &record(7, 1, 5000, 1000))));
    assert_eq!(session.past_granularity(), PastGranularity::default());
    for uncertainty in [1001, 1956, 1200] {
        assert!(!in_session(observe(
            &mut session,
            &record(7, 1, 6000, uncertainty)
        )));
    }
    // Another provenance, and a journal without facts.
    assert!(!in_session(observe(
        &mut session,
        &record(8, 1, 6000, 5000)
    )));
    assert!(!in_session(observe(
        &mut session,
        &record(9, 1, 6000, 5000)
    )));
    let past = session.past_granularity();
    assert_eq!((past.records, past.first, past.largest), (3, 1001, 1956));
    // Against no declared clock nothing is past it: the losses' reading.
    let none = EventClock {
        clock: [0; 5],
        granularity: 0,
    };
    let mut out = [0u8; MAX_MESSAGE_BYTES];
    let length = record(7, 1, 7000, 9000).encode(&mut out).unwrap();
    let _ = session.observe(Some(&out[..length]), &none);
    assert_eq!(session.past_granularity(), past);
}

/// karyos#1460 (ADR-0138, decision 10): a layout version 5 `Publish` is
/// time evidence as its version 3 projection is, so a `karyosd` with this
/// decoder keeps complete capture; a malformed one stays unreadable and the
/// next frame is still read.
#[test]
fn a_version_5_publish_is_time_evidence_as_its_version_3_projection() {
    let StreamMessage::Record(plain) = record(7, 1, 5000, 1000) else {
        panic!("not a record");
    };
    let (observation, stamp) = decode_record(&plain.words).unwrap();
    let sampling = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
    let declared = StreamRecord {
        words: encode_publish_record_with_sampling(&observation, sampling, stamp).unwrap(),
        ..plain
    };
    assert_eq!(declared.words[0] & 0xFF, 5);
    let mut malformed = declared;
    malformed.words[17] = 1;
    let mut session = session_with(&[StreamMessage::DriverSelf(OWN), facts(7, 1, 1, HOST)]);
    let timed = Observation::Timed {
        time: 5000,
        in_session: true,
    };
    for (message, expected) in [
        (plain, timed),
        (declared, timed),
        (malformed, Observation::Unreadable),
        (declared, timed),
    ] {
        assert_eq!(
            observe(&mut session, &StreamMessage::Record(message)),
            expected
        );
    }
}
