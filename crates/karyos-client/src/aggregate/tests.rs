// SPDX-License-Identifier: Apache-2.0

//! The aggregate subscriber over an image (`quantstratum-docs:
//! karyos/design/aggregate-subscriber.md`, "The probe in the lane
//! source"): a zero-charge `Interrupted` skip is applied by the probe,
//! outside DRR service, and the probe then reports the interrupting frame's
//! own charge. In-process aggregates are publication mode; this fixture
//! anticipates image lanes.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::sync::Arc;

use karyos_sys::frame::{Flags, FrameType, Word0};
use karyos_sys::log_buffer::{
    DEFAULT_CLAIM_DEADLINE, LogBufferConfig, PublicationMode, ReceiveOwner, Role, STEP_CHARGE,
};
use karyos_sys::receive::{ImageParams, Item, ValidatedDatagram};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

use super::*;

const SESSION: i32 = 3;
const STREAM: i32 = 4;
const INITIAL: u32 = 7;

fn params() -> ImageParams {
    ImageParams::new(
        SESSION,
        STREAM,
        1,
        TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
        DEFAULT_MTU,
    )
    .unwrap()
}

fn image() -> Arc<LogBuffer> {
    Arc::new(
        LogBuffer::new(LogBufferConfig {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
            spare_slots: 5,
            max_subscribers: 2,
            mtu: DEFAULT_MTU,
            max_reserved: MIN_TERM_LENGTH / 8,
            initial_term_id: TermId::new(INITIAL),
            lane: Lane::ZERO,
            session_id: SESSION,
            stream_id: STREAM,
            claim_deadline: DEFAULT_CLAIM_DEADLINE,
            publication: PublicationMode::Image {
                join: 0,
                local_gaps: false,
            },
            schedule_capacity: 0,
        })
        .unwrap(),
    )
}

/// One frame of term 0 at `offset` on the wire.
fn wire(word0: Word0, offset: u32, reserved_value: i64, payload: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&word0.pack().to_le_bytes());
    out.extend_from_slice(&offset.cast_signed().to_le_bytes());
    out.extend_from_slice(&SESSION.to_le_bytes());
    out.extend_from_slice(&STREAM.to_le_bytes());
    out.extend_from_slice(&INITIAL.to_le_bytes());
    out.extend_from_slice(&reserved_value.to_le_bytes());
    out.extend((0..payload).map(|i| u8::try_from(i % 251).unwrap()));
    out
}

fn fragment(offset: u32, begin: bool, end: bool) -> Vec<u8> {
    let flags = Flags::new(begin, end, false, false, Lane::ZERO);
    wire(Word0::new(64, flags, FrameType::Data), offset, 0, 32)
}

fn receive(owner: &mut ReceiveOwner, bytes: &[u8]) {
    let datagram = ValidatedDatagram::parse(bytes, &params()).unwrap();
    let Some(Item::Frame(frame)) = datagram.items().next() else {
        panic!("no frame");
    };
    let _ = owner.receive(&frame).unwrap();
}

#[test]
fn an_interrupted_skip_is_applied_by_the_probe() {
    let buffer = image();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    let mut owner = ReceiveOwner::new(params(), vec![Arc::clone(&buffer)]).unwrap();
    // A BEGIN without its END, interrupted by an ABORTED record, then a
    // whole message.
    receive(&mut owner, &fragment(0, true, false));
    receive(
        &mut owner,
        &wire(Word0::new(32, Flags::NONE, FrameType::Aborted), 64, 64, 0),
    );
    receive(&mut owner, &fragment(128, true, true));
    let frame = 1408;
    let mut aggregate = AggregateSubscription::new(
        DrrConfig::new(&[frame], frame).unwrap(),
        vec![(Lane::ZERO, subscription)],
    )
    .unwrap();
    let mut delivered = Vec::new();
    let report = aggregate.poll(
        |bytes, lane, info| delivered.push((lane, info.position, bytes.len(), info.extent)),
        Budget {
            work: 16,
            bytes: 10 * frame,
        },
    );
    // The BEGIN was copied (64), the Interrupted skip applied by the probe
    // (no charge), the ABORTED record stepped (32) and the message served
    // (64).
    assert_eq!(
        report.drr.lanes[0].served_bytes,
        64 + u64::from(STEP_CHARGE) + 64
    );
    // The message's one frame: its extent.
    assert_eq!(delivered, [(Lane::ZERO, 128, 32, 64)]);
    let lane = report.lanes[0];
    assert_eq!(
        lane.skipped.map(|skipped| skipped.reason),
        Some(SkipReason::Interrupted)
    );
    assert_eq!(lane.first_loss, Some(0));
    assert!(lane.end.is_none());
}

/// A publication-mode buffer of 3 spare slots for optional readers.
fn publication_buffer() -> Arc<LogBuffer> {
    publication_lane(Lane::ZERO)
}

/// [`publication_buffer`], of `lane`.
fn publication_lane(lane: Lane) -> Arc<LogBuffer> {
    Arc::new(
        LogBuffer::new(LogBufferConfig {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
            spare_slots: 3,
            max_subscribers: 2,
            mtu: DEFAULT_MTU,
            max_reserved: MIN_TERM_LENGTH / 8,
            initial_term_id: TermId::new(INITIAL),
            lane,
            session_id: SESSION,
            stream_id: STREAM,
            claim_deadline: DEFAULT_CLAIM_DEADLINE,
            publication: PublicationMode::Exclusive,
            schedule_capacity: 0,
        })
        .unwrap(),
    )
}

/// An overrun that `serve_frame` finds between the probe's peek and the
/// serve is consumed by it: the lane source applies it there, so the loss,
/// the rejoin policy and the first loss are not lost.
#[test]
fn an_overrun_between_peek_and_serve_is_applied() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome};
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    let mut publication = buffer.publication_owned().unwrap().unwrap();
    assert!(matches!(
        publication
            .append(&[7; 100], AppendOptions::default())
            .unwrap(),
        AppendOutcome::Appended { .. }
    ));
    let frame = 1408;
    let mut aggregate = AggregateSubscription::new(
        DrrConfig::new(&[frame], frame).unwrap(),
        vec![(Lane::ZERO, subscription)],
    )
    .unwrap();
    // Between the peek and the serve, the publisher laps the reader.
    aggregate.between = Some(Box::new(move || {
        for _ in 0..300 {
            // Back pressure or an admin action only delays the lap.
            let _ = publication.append(&[1; 3000], AppendOptions::default());
            let _ = conductor.duty_cycle().unwrap();
        }
    }));
    let mut delivered = 0;
    let report = aggregate.poll(
        |_, _, _| delivered += 1,
        Budget {
            work: 4,
            bytes: frame,
        },
    );
    assert_eq!(delivered, 0, "the lapped message is never delivered");
    let lane = report.lanes[0];
    let (overrun, _) = lane.overrun.expect("the overrun is reported");
    assert_eq!(overrun.from, 0);
    assert_eq!(lane.first_loss, Some(0));
    assert_eq!(report.drr.lanes[0].served_bytes, 0);
}

/// A peeked charge above every frame of the geometry (`F_max`) ends the
/// lane as a corrupt term, with nothing charged.
#[test]
fn a_charge_above_f_max_ends_the_lane() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome};
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    let mut publication = buffer.publication_owned().unwrap().unwrap();
    assert!(matches!(
        publication
            .append(&[7; 1000], AppendOptions::default())
            .unwrap(),
        AppendOutcome::Appended { .. }
    ));
    // A profile whose largest charge is below the frame just committed.
    let mut aggregate = AggregateSubscription::new(
        DrrConfig::new(&[256], 256).unwrap(),
        vec![(Lane::ZERO, subscription)],
    )
    .unwrap();
    let report = aggregate.poll(
        |_, _, _| panic!("nothing is delivered"),
        Budget {
            work: 8,
            bytes: 4096,
        },
    );
    assert!(matches!(
        report.lanes[0].end,
        Some(LaneEnd::Failed(ClientError::Sys(
            SysError::CorruptTerm { .. }
        )))
    ));
    assert_eq!(report.drr.lanes[0].served_bytes, 0);
    assert_eq!(report.terminal, Some(Terminal { clean: false }));
}

/// A subscription its rejoin policy already closed cannot become a lane.
#[test]
fn a_closed_subscription_is_refused() {
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let mut subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap())
        .with_rejoin(RejoinPolicy::Close);
    let mut publication = buffer.publication_owned().unwrap().unwrap();
    for _ in 0..300 {
        let _ = publication.append(&[1; 3000], karyos_sys::log_buffer::AppendOptions::default());
        let _ = conductor.duty_cycle().unwrap();
    }
    let _ = subscription.poll(|_, _| {}, crate::subscription::MessageLimit::new(1));
    assert!(subscription.is_closed_by_overrun());
    assert!(matches!(
        AggregateSubscription::new(
            DrrConfig::new(&[1408], 1408).unwrap(),
            vec![(Lane::ZERO, subscription)],
        ),
        Err(ClientError::ClosedByOverrun)
    ));
}

/// A 64-byte DATA frame of term `term` at `offset`, BEGIN and END.
fn whole(term: u32, offset: u32) -> Vec<u8> {
    let flags = Flags::new(true, true, false, false, Lane::ZERO);
    let mut out = wire(Word0::new(64, flags, FrameType::Data), offset, 0, 32);
    out[20..24].copy_from_slice(&INITIAL.wrapping_add(term).to_le_bytes());
    out
}

/// The PAD that fills term `term` from `offset`.
fn pad(term: u32, offset: u32) -> Vec<u8> {
    let extent = MIN_TERM_LENGTH - offset;
    let mut out = wire(
        Word0::new(32, Flags::NONE, FrameType::Pad),
        offset,
        i64::from(extent),
        0,
    );
    out[20..24].copy_from_slice(&INITIAL.wrapping_add(term).to_le_bytes());
    out
}

/// An overrun that the probe's zero-charge serve finds is consumed by
/// `serve_frame`: the probe applies it (rejoin policy, loss report, first
/// loss) instead of dropping it.
#[test]
fn an_overrun_at_the_probes_zero_charge_serve_is_applied() {
    let buffer = image();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    let mut owner = ReceiveOwner::new(params(), vec![Arc::clone(&buffer)]).unwrap();
    // A BEGIN without its END, then an ABORTED record: the probe peeks an
    // Interrupted skip, a zero-charge step.
    receive(&mut owner, &fragment(0, true, false));
    receive(
        &mut owner,
        &wire(Word0::new(32, Flags::NONE, FrameType::Aborted), 64, 64, 0),
    );
    let frame = 1408;
    let mut aggregate = AggregateSubscription::new(
        DrrConfig::new(&[frame], frame).unwrap(),
        vec![(Lane::ZERO, subscription)],
    )
    .unwrap();
    // The first poll copies the BEGIN.
    let _ = aggregate.poll(
        |_, _, _| panic!("nothing complete"),
        Budget {
            work: 1,
            bytes: frame,
        },
    );
    // Before the zero-charge serve, the image moves on by whole terms and
    // its slot of term 0 is reclaimed: the serve finds an overrun.
    aggregate.before_zero_charge = Some(Box::new(move || {
        receive(&mut owner, &pad(0, 128));
        for term in 1..8u32 {
            receive(&mut owner, &whole(term, 0));
            receive(&mut owner, &pad(term, 64));
            let _ = conductor.duty_cycle().unwrap();
            while owner.duty() {}
        }
    }));
    let report = aggregate.poll(
        |_, _, _| {},
        Budget {
            work: 4,
            bytes: frame,
        },
    );
    let lane = report.lanes[0];
    let (overrun, _) = lane.overrun.expect("the probe applied the overrun");
    assert_eq!(overrun.from, 0);
    assert_eq!(lane.first_loss, Some(0));
    assert!(lane.end.is_none(), "rejoined at the head");
}

/// A lane ends cleanly at the stream's removal or at an image's remote EOS
/// bound; a retired image, an unknown reason or any other end is not
/// clean.
#[test]
fn a_lane_ends_cleanly_at_a_removal_or_an_images_eos() {
    use karyos_sys::log_buffer::SealReason;

    let closed = |reason| LaneEnd::Closed {
        position: 0,
        reason,
    };
    assert!(closed(SealReason::StreamRemoved).clean());
    assert!(closed(SealReason::EndOfStream).clean());
    assert!(!closed(SealReason::ImageRetired).clean());
    assert!(!closed(SealReason::Unspecified).clean());
    assert!(!LaneEnd::Revoked { position: 0 }.clean());
}

/// karyos#1433: an image's poll says one lane's report of more than
/// deliveries, so each lane's end is some poll's report, with its lane,
/// and none hides another's. Once every lane has ended, each poll
/// reports the first lane's end again.
#[test]
fn an_images_poll_reports_each_lanes_end_with_its_lane() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome, SealReason};
    let one = Lane::try_new(1).unwrap();
    let mut conductors = Vec::new();
    let mut lanes = Vec::new();
    for (lane, reason) in [
        (Lane::ZERO, SealReason::EndOfStream),
        (one, SealReason::ImageRetired),
    ] {
        let buffer = publication_lane(lane);
        let mut conductor = buffer.conductor_owned().unwrap();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
        let mut publication = buffer.publication_owned().unwrap().unwrap();
        assert!(matches!(
            publication
                .append(&[7; 100], AppendOptions::default())
                .unwrap(),
            AppendOutcome::Appended { .. }
        ));
        drop(publication);
        conductor.seal_with_reason(reason).unwrap();
        let _ = conductor.duty_cycle().unwrap();
        conductors.push(conductor);
        lanes.push((lane, subscription));
    }
    let profile = image_profile(&lanes).unwrap();
    let mut aggregate = AggregateSubscription::of_image(profile, lanes).unwrap();
    let mut delivered = Vec::new();
    // What the polls report, in order; a poll that only delivers reports
    // nothing.
    let mut reports = Vec::new();
    for _ in 0..6 {
        let poll = aggregate.poll_image(
            |_, lane, _| {
                delivered.push(lane);
                true
            },
            16,
            false,
        );
        assert!(poll.failed.is_none());
        reports.extend(
            poll.stopped
                .map(|(lane, summary)| (lane, summary.close_reason)),
        );
    }
    assert_eq!(delivered, [Lane::ZERO, one]);
    let first = (Lane::ZERO, Some(SealReason::EndOfStream));
    // Each lane's end once, in its own poll, and then the first lane's.
    assert_eq!(
        reports.get(..3),
        Some(&[first, (one, Some(SealReason::ImageRetired)), first][..])
    );
    assert!(reports.len() > 3, "{reports:?}");
    assert!(reports.iter().skip(2).all(|report| *report == first));
}

/// karyos#1433: what a later lane has to report is kept for the next poll
/// when an earlier lane reports first. Lane 0 ends and lane 1 was overrun:
/// the first poll names lane 0 with its end, the second lane 1 with its
/// overrun, and lane 1 then goes on delivering.
#[test]
fn an_images_poll_keeps_a_later_lanes_overrun_for_the_next_poll() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome, SealReason};
    let one = Lane::try_new(1).unwrap();
    let ended = publication_lane(Lane::ZERO);
    let mut ended_conductor = ended.conductor_owned().unwrap();
    let first = ClientSubscription::new(ended_conductor.subscribe(Role::Optional).unwrap());
    ended_conductor
        .seal_with_reason(SealReason::EndOfStream)
        .unwrap();
    let _ = ended_conductor.duty_cycle().unwrap();
    let lapped = publication_lane(one);
    let mut conductor = lapped.conductor_owned().unwrap();
    let second = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    let mut publication = lapped.publication_owned().unwrap().unwrap();
    // The publisher laps lane 1's reader before it reads anything.
    for _ in 0..300 {
        // Back pressure or an admin action only delays the lap.
        let _ = publication.append(&[1; 3000], AppendOptions::default());
        let _ = conductor.duty_cycle().unwrap();
    }
    let lanes = vec![(Lane::ZERO, first), (one, second)];
    let profile = image_profile(&lanes).unwrap();
    let mut aggregate = AggregateSubscription::of_image(profile, lanes).unwrap();
    let mut delivered = 0u32;
    let mut poll = |aggregate: &mut AggregateSubscription<_>| {
        aggregate.poll_image(
            |_, lane, _| {
                assert_eq!(lane, one);
                delivered += 1;
                true
            },
            4,
            false,
        )
    };
    let (lane, summary) = poll(&mut aggregate).stopped.expect("lane 0 ended");
    assert_eq!(lane, Lane::ZERO);
    assert_eq!(summary.close_reason, Some(SealReason::EndOfStream));
    assert!(summary.overrun.is_none());
    let (lane, summary) = poll(&mut aggregate).stopped.expect("lane 1 was overrun");
    assert_eq!(lane, one);
    assert!(summary.overrun.is_some());
    assert!(summary.close_reason.is_none());
    // Lane 1 rejoined at the head and reads on: what is offered next is
    // delivered, and lane 0's end is not said again while a lane is open.
    let mut offered = false;
    for _ in 0..64 {
        // Back pressure or an admin action only delays the offer.
        offered = matches!(
            publication.append(&[2; 100], AppendOptions::default()),
            Ok(AppendOutcome::Appended { .. })
        );
        let _ = conductor.duty_cycle().unwrap();
        if offered {
            break;
        }
    }
    assert!(offered);
    let third = poll(&mut aggregate);
    assert!(third.stopped.is_none(), "{:?}", third.stopped);
    assert_eq!(third.delivered, 1);
}

/// Laps the optional reader of a lane: more is published than its buffer
/// holds.
fn lap(
    publication: &mut karyos_sys::log_buffer::Publication<Arc<LogBuffer>>,
    conductor: &mut karyos_sys::log_buffer::Conductor<Arc<LogBuffer>>,
) {
    for _ in 0..300 {
        // Back pressure or an admin action only delays the lap.
        let _ = publication.append(&[1; 3000], karyos_sys::log_buffer::AppendOptions::default());
        let _ = conductor.duty_cycle().unwrap();
    }
}

/// The facade's aggregate over the lanes of an image, or of a `karyos:ipc`
/// stream.
fn facade(lanes: Vec<(Lane, ClientSubscription)>, image: bool) -> AggregateSubscription {
    let profile = image_profile(&lanes).unwrap();
    let built = if image {
        AggregateSubscription::of_image(profile, lanes)
    } else {
        AggregateSubscription::of_stream(profile, lanes)
    };
    built.map_err(|refused| refused.error).unwrap()
}

/// karyos#1433: a lane that reports at every poll starves no other. Lane
/// 0 is overrun before every poll and lane 1 has one message for each:
/// every poll says lane 0's overrun and delivers lane 1's message. A poll
/// that ended at the first lane that reports delivered none of them.
#[test]
fn a_lane_overrun_before_every_poll_starves_no_other() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome};
    let one = Lane::try_new(1).unwrap();
    let lapped = publication_lane(Lane::ZERO);
    let mut lapped_conductor = lapped.conductor_owned().unwrap();
    let first = ClientSubscription::new(lapped_conductor.subscribe(Role::Optional).unwrap());
    let mut lapping = lapped.publication_owned().unwrap().unwrap();
    let steady = publication_lane(one);
    let mut steady_conductor = steady.conductor_owned().unwrap();
    let second = ClientSubscription::new(steady_conductor.subscribe(Role::Optional).unwrap());
    let mut publication = steady.publication_owned().unwrap().unwrap();
    let mut aggregate = facade(vec![(Lane::ZERO, first), (one, second)], true);
    for round in 0..8u8 {
        lap(&mut lapping, &mut lapped_conductor);
        assert!(matches!(
            publication.append(&[round; 100], AppendOptions::default()),
            Ok(AppendOutcome::Appended { .. })
        ));
        let _ = steady_conductor.duty_cycle().unwrap();
        let mut delivered = Vec::new();
        let poll = aggregate.poll_image(
            |bytes, lane, _| {
                delivered.push((lane, bytes.first().copied()));
                true
            },
            16,
            false,
        );
        assert_eq!(delivered, [(one, Some(round))], "round {round}");
        let (lane, summary) = poll.stopped.expect("lane 0 was overrun");
        assert_eq!(lane, Lane::ZERO, "round {round}");
        assert!(summary.overrun.is_some(), "round {round}: {summary:?}");
        assert_eq!(summary.delivered, 1);
    }
}

/// karyos#1433: each poll says one lane's report, in turn. Both lanes are
/// overrun before every poll: the polls name them alternately, so the
/// lane after the first is heard, and a lane whose report waits is not
/// read meanwhile, so no overrun of it replaces the one not said yet.
#[test]
fn the_lanes_reports_are_said_in_turn() {
    let one = Lane::try_new(1).unwrap();
    let mut writers = Vec::new();
    let mut lanes = Vec::new();
    for lane in [Lane::ZERO, one] {
        let buffer = publication_lane(lane);
        let mut conductor = buffer.conductor_owned().unwrap();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
        let publication = buffer.publication_owned().unwrap().unwrap();
        writers.push((publication, conductor));
        lanes.push((lane, subscription));
    }
    let mut aggregate = facade(lanes, true);
    let mut named = Vec::new();
    let mut resumes = Vec::new();
    for _ in 0..6 {
        for (publication, conductor) in &mut writers {
            lap(publication, conductor);
        }
        let poll = aggregate.poll_image(|_, _, _| true, 16, false);
        let (lane, summary) = poll.stopped.expect("both lanes were overrun");
        named.push(lane);
        resumes.push(summary.overrun.expect("an overrun").resume);
    }
    assert_eq!(named, [Lane::ZERO, one, Lane::ZERO, one, Lane::ZERO, one]);
    // Each lane's overruns come in order: none was replaced unsaid.
    assert!(
        resumes[0] < resumes[2] && resumes[2] < resumes[4],
        "{resumes:?}"
    );
    assert!(
        resumes[1] < resumes[3] && resumes[3] < resumes[5],
        "{resumes:?}"
    );
}

/// A lane's writer: its publication and its conductor.
type Writer = (
    karyos_sys::log_buffer::Publication<Arc<LogBuffer>>,
    karyos_sys::log_buffer::Conductor<Arc<LogBuffer>>,
);

/// Two lanes of an image, both overrun: the facade's aggregate over them
/// and their writers, lane 0's first.
fn two_lanes_overrun() -> (AggregateSubscription, Vec<Writer>) {
    let mut writers = Vec::new();
    let mut lanes = Vec::new();
    for lane in [Lane::ZERO, Lane::try_new(1).unwrap()] {
        let buffer = publication_lane(lane);
        let mut conductor = buffer.conductor_owned().unwrap();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
        let mut publication = buffer.publication_owned().unwrap().unwrap();
        lap(&mut publication, &mut conductor);
        writers.push((publication, conductor));
        lanes.push((lane, subscription));
    }
    (facade(lanes, true), writers)
}

/// karyos#1433: a lane whose report waits to be said is served no
/// further. Both lanes are overrun and the first poll says lane 0's; a
/// message is then offered on lane 1. The next poll says lane 1's overrun
/// and delivers nothing, and the message comes with the poll after it:
/// never before the overrun it follows.
#[test]
fn a_lane_with_a_report_not_said_yet_is_served_no_further() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome};
    let one = Lane::try_new(1).unwrap();
    let (mut aggregate, mut writers) = two_lanes_overrun();
    let first = aggregate.poll_image(|_, _, _| true, 16, false);
    assert_eq!(first.stopped.map(|(lane, _)| lane), Some(Lane::ZERO));
    let (publication, conductor) = &mut writers[1];
    let mut offered = false;
    for _ in 0..64 {
        // Back pressure or an admin action only delays the offer.
        offered = matches!(
            publication.append(&[7; 100], AppendOptions::default()),
            Ok(AppendOutcome::Appended { .. })
        );
        let _ = conductor.duty_cycle().unwrap();
        if offered {
            break;
        }
    }
    assert!(offered);
    let mut delivered = Vec::new();
    let second = aggregate.poll_image(
        |bytes, lane, _| {
            delivered.push((lane, bytes.first().copied()));
            true
        },
        16,
        false,
    );
    let (lane, summary) = second.stopped.expect("lane 1 was overrun");
    assert_eq!(lane, one);
    assert!(summary.overrun.is_some(), "{summary:?}");
    assert_eq!(second.delivered, 0);
    assert!(delivered.is_empty(), "{delivered:?}");
    let third = aggregate.poll_image(
        |bytes, lane, _| {
            delivered.push((lane, bytes.first().copied()));
            true
        },
        16,
        false,
    );
    assert!(third.stopped.is_none(), "{:?}", third.stopped);
    assert_eq!(delivered, [(one, Some(7))]);
}

/// karyos#1433: an overrun not said yet is not replaced by the lane's
/// next. Both lanes are overrun and the first poll says lane 0's; lane 1
/// is overrun again before the second poll. The second poll says lane 1's
/// first overrun and the third its second, each once.
#[test]
fn an_overrun_not_said_yet_is_not_replaced_by_the_next() {
    let one = Lane::try_new(1).unwrap();
    let (mut aggregate, mut writers) = two_lanes_overrun();
    let first = aggregate.poll_image(|_, _, _| true, 16, false);
    assert_eq!(first.stopped.map(|(lane, _)| lane), Some(Lane::ZERO));
    let (publication, conductor) = &mut writers[1];
    lap(publication, conductor);
    let mut said = Vec::new();
    for _ in 0..2 {
        let poll = aggregate.poll_image(|_, _, _| true, 16, false);
        let (lane, summary) = poll.stopped.expect("lane 1 was overrun twice");
        assert_eq!(lane, one);
        said.push(summary.overrun.expect("an overrun"));
    }
    assert!(
        said[0].resume <= said[1].from && said[1].from < said[1].resume,
        "{said:?}"
    );
    let fourth = aggregate.poll_image(|_, _, _| true, 16, false);
    assert!(fourth.stopped.is_none(), "{:?}", fourth.stopped);
}

/// karyos#1433: once a lane has failed the subscription is over with its
/// error, as a failed subscription of one lane is. Lane 1 fails (a frame
/// above every charge of its profile). What lane 0 then holds is not
/// delivered, and its overrun and its end are said by no poll, so nothing
/// of lane 0 is read as the failed lane's.
#[test]
fn after_a_lane_failed_no_poll_serves_or_says_anything_of_another() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome, SealReason};
    let one = Lane::try_new(1).unwrap();
    let open = publication_lane(Lane::ZERO);
    let mut open_conductor = open.conductor_owned().unwrap();
    let first = ClientSubscription::new(open_conductor.subscribe(Role::Optional).unwrap());
    let mut open_publication = open.publication_owned().unwrap().unwrap();
    let corrupt = publication_lane(one);
    let mut corrupt_conductor = corrupt.conductor_owned().unwrap();
    let second = ClientSubscription::new(corrupt_conductor.subscribe(Role::Optional).unwrap());
    let mut corrupt_publication = corrupt.publication_owned().unwrap().unwrap();
    assert!(matches!(
        corrupt_publication
            .append(&[7; 1000], AppendOptions::default())
            .unwrap(),
        AppendOutcome::Appended { .. }
    ));
    let profile = DrrConfig::new(&[256, 256], 256).unwrap();
    let mut aggregate =
        AggregateSubscription::of_stream(profile, vec![(Lane::ZERO, first), (one, second)])
            .map_err(|refused| refused.error)
            .unwrap();
    let mut delivered = 0u32;
    let mut poll = |aggregate: &mut AggregateSubscription<_>| {
        aggregate.poll_image(
            |_, _, _| {
                delivered += 1;
                true
            },
            8,
            false,
        )
    };
    let over = |poll: &ImagePoll| {
        matches!(
            poll.failed,
            Some((lane, ClientError::Sys(SysError::CorruptTerm { .. }))) if lane == one
        ) && poll.stopped.is_none()
            && !poll.again
            && poll.delivered == 0
    };
    assert!(over(&poll(&mut aggregate)));
    // A message its profile would serve waits on lane 0: not delivered.
    assert!(matches!(
        open_publication
            .append(&[1; 100], AppendOptions::default())
            .unwrap(),
        AppendOutcome::Appended { .. }
    ));
    let _ = open_conductor.duty_cycle().unwrap();
    assert!(over(&poll(&mut aggregate)));
    // Lane 0 is overrun: not said.
    lap(&mut open_publication, &mut open_conductor);
    assert!(over(&poll(&mut aggregate)));
    // Lane 0 ends: not said.
    open_conductor
        .seal_with_reason(SealReason::EndOfStream)
        .unwrap();
    let _ = open_conductor.duty_cycle().unwrap();
    assert!(over(&poll(&mut aggregate)));
    assert_eq!(delivered, 0);
}

/// One lane of a facade's aggregate over `buffer`, with its bin.
fn one_lane(
    subscription: ClientSubscription,
    profile: Option<DrrConfig>,
) -> (AggregateSubscription, Leftovers<HeapTerms>) {
    let lanes = vec![(Lane::ZERO, subscription)];
    let aggregate = match profile {
        Some(profile) => AggregateSubscription::of_stream(profile, lanes)
            .map_err(|refused| refused.error)
            .unwrap(),
        None => facade(lanes, false),
    };
    let bin = Arc::clone(aggregate.leftovers().unwrap());
    (aggregate, bin)
}

/// The poll in which the one lane of `aggregate` ends: it neither
/// allocates nor frees, and the lane's reader, which holds `buffer`, is in
/// the bin until the control path empties it.
fn ends_freeing_nothing(
    aggregate: &mut AggregateSubscription,
    bin: &Leftovers<HeapTerms>,
    buffer: &Arc<LogBuffer>,
) -> ImagePoll {
    let held = Arc::strong_count(buffer);
    let (poll, operations) =
        karyos_sys::alloc_count::count(|| aggregate.poll_image(|_, _, _| true, 8, false));
    assert_eq!(operations, 0, "the lane's end allocated or freed");
    assert_eq!(Arc::strong_count(buffer), held, "the reader was dropped");
    assert_eq!(bin.lock().unwrap().len(), 1);
    let mut emptied = Vec::new();
    empty_leftovers(bin, &mut emptied);
    assert_eq!(Arc::strong_count(buffer), held - 1);
    assert!(bin.lock().unwrap().is_empty());
    poll
}

/// karyos#1433: a lane's end frees nothing in the poll, however it ends:
/// closed at its seal, closed by its rejoin policy after an overrun,
/// revoked, or failed. Its reader goes to the aggregate's bin, which the
/// client empties at its next service.
#[test]
fn a_lanes_end_frees_nothing_in_the_poll() {
    use karyos_sys::log_buffer::{AppendOptions, AppendOutcome, LossPolicy, SealReason};
    // Closed at its seal.
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    conductor.seal_with_reason(SealReason::EndOfStream).unwrap();
    let _ = conductor.duty_cycle().unwrap();
    let (mut aggregate, bin) = one_lane(subscription, None);
    let poll = ends_freeing_nothing(&mut aggregate, &bin, &buffer);
    let (_, summary) = poll.stopped.unwrap();
    assert_eq!(summary.close_reason, Some(SealReason::EndOfStream));

    // Closed by its rejoin policy.
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap())
        .with_rejoin(RejoinPolicy::Close);
    let mut publication = buffer.publication_owned().unwrap().unwrap();
    lap(&mut publication, &mut conductor);
    let (mut aggregate, bin) = one_lane(subscription, None);
    let poll = ends_freeing_nothing(&mut aggregate, &bin, &buffer);
    let (_, summary) = poll.stopped.unwrap();
    assert!(summary.closed_by_overrun.is_some(), "{summary:?}");

    // Revoked.
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let inner = conductor.subscribe_as(Role::Required, false, 7).unwrap();
    let cell = inner.cell();
    let (mut aggregate, bin) = one_lane(ClientSubscription::new(inner), None);
    assert!(
        conductor
            .revoke_participant(cell, 7, LossPolicy::Abort)
            .is_ok()
    );
    let poll = ends_freeing_nothing(&mut aggregate, &bin, &buffer);
    let (_, summary) = poll.stopped.unwrap();
    assert!(summary.revoked.is_some(), "{summary:?}");

    // Failed: a charge above every frame of the profile.
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    let mut publication = buffer.publication_owned().unwrap().unwrap();
    assert!(matches!(
        publication
            .append(&[7; 1000], AppendOptions::default())
            .unwrap(),
        AppendOutcome::Appended { .. }
    ));
    let profile = DrrConfig::new(&[256], 256).unwrap();
    let (mut aggregate, bin) = one_lane(subscription, Some(profile));
    let poll = ends_freeing_nothing(&mut aggregate, &bin, &buffer);
    assert!(matches!(
        poll.failed,
        Some((lane, ClientError::Sys(SysError::CorruptTerm { .. }))) if lane == Lane::ZERO
    ));
}

/// karyos#1433: a poll only tries the bin's lock. While the client holds
/// it, what a lane's end left stays in the lane, dropped by nobody, and a
/// later poll hands it over; neither poll allocates, frees or waits.
#[test]
fn a_lanes_end_waits_in_the_lane_while_the_bin_is_being_emptied() {
    use karyos_sys::log_buffer::SealReason;
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    conductor.seal_with_reason(SealReason::EndOfStream).unwrap();
    let _ = conductor.duty_cycle().unwrap();
    let (mut aggregate, bin) = one_lane(subscription, None);
    let held = Arc::strong_count(&buffer);
    let emptying = bin.lock().unwrap();
    let (poll, operations) =
        karyos_sys::alloc_count::count(|| aggregate.poll_image(|_, _, _| true, 8, false));
    assert_eq!(operations, 0);
    assert!(poll.stopped.is_some());
    assert!(emptying.is_empty());
    assert_eq!(Arc::strong_count(&buffer), held);
    drop(emptying);
    let (_, operations) =
        karyos_sys::alloc_count::count(|| aggregate.poll_image(|_, _, _| true, 8, false));
    assert_eq!(operations, 0);
    assert_eq!(bin.lock().unwrap().len(), 1);
    assert_eq!(Arc::strong_count(&buffer), held);
}

/// The aggregate anyone builds with [`AggregateSubscription::new`] has no
/// bin, and frees what a lane's end leaves where it finds it, as it
/// always did.
#[test]
fn an_aggregate_with_no_bin_drops_a_lanes_reader_at_its_end() {
    use karyos_sys::log_buffer::SealReason;
    let buffer = publication_buffer();
    let mut conductor = buffer.conductor_owned().unwrap();
    let subscription = ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap());
    conductor.seal_with_reason(SealReason::EndOfStream).unwrap();
    let _ = conductor.duty_cycle().unwrap();
    let lanes = vec![(Lane::ZERO, subscription)];
    let profile = image_profile(&lanes).unwrap();
    let mut aggregate = AggregateSubscription::new(profile, lanes).unwrap();
    assert!(aggregate.leftovers().is_none());
    let held = Arc::strong_count(&buffer);
    let _ = aggregate.poll_image(|_, _, _| true, 8, false);
    assert_eq!(Arc::strong_count(&buffer), held - 1);
}
