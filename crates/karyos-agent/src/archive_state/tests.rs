// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::num::NonZeroU32;
use std::path::Path;

use karyos_archive::integrity::verify::{Outcome, RangeReport, Reason, Residency};
use karyos_archive::recorder::OnLap;

use super::*;
use crate::api::{CatalogRecording, RecordingRetention, RetentionView};
use crate::json::{archive_state, archive_state_refusal};

fn answer(state: &ArchiveState) -> String {
    archive_state(Path::new("/run/a"), state, 7)
}

fn policy(purge: PurgeMode) -> RetentionPolicy {
    RetentionPolicy {
        policy: 5,
        version: 2,
        retain_for_ns: u64::MAX,
        min_copies: NonZeroU32::MIN,
        storage_tier: 0,
        purge,
    }
}

/// A healthy Archive that reports every group.
#[test]
fn a_normal_state_names_every_field_losslessly() {
    let mut state = ArchiveState::new();
    state.recordings = Report::Reported(Rows::new(vec![
        RecordingPositions::new(
            1,
            Some(Mode::Required),
            u64::MAX,
            Some(9_007_199_254_740_993),
        ),
        RecordingPositions::new(
            2,
            Some(Mode::Async {
                on_lap: OnLap::Resume,
            }),
            64,
            Some(0),
        ),
    ]));
    let mut replica = RecordingReplication::new(1, Some(State::Streaming));
    replica.replica = Some("standby-a".to_owned());
    replica.verified = Some(true);
    replica.sealed_end = Some(4096);
    replica.verified_end = Some(4096);
    replica.lag_bytes = Some(0);
    state.replication = Report::Reported(Rows::new(vec![replica]));
    state.tiering = Report::Reported(Rows::new(vec![
        TieredRange::new(1, 0, 4096, Tier::Offloaded),
        TieredRange::new(1, 4096, 8192, Tier::Both),
        TieredRange::new(1, 8192, 9000, Tier::Local),
    ]));
    state.scrub = Report::Reported(ScrubState::new(Some(100), Some(200), Rows::default()));
    state.seals = Report::Reported(SealState {
        recordings: Rows::new(vec![SealedRecording {
            recording_id: 1,
            sealed_end: Some(4096),
        }]),
        last_anchor_ns: Some(90),
        anchor_interval_ns: Some(1000),
        anchor_beyond_policy: Some(false),
    });
    state.policy = Report::Reported(Rows::new(vec![PolicyRule::of(
        Some("orders".to_owned()),
        &policy(PurgeMode::AfterExpiry),
    )]));
    state.purge = Report::Reported(Rows::new(vec![
        PurgeEligibility::new(1, Some(true), None),
        PurgeEligibility::new(2, Some(false), Some("not_expired".to_owned())),
    ]));
    assert_eq!(
        answer(&state),
        concat!(
            r#"{"dir":"/run/a","read_ns":7,"source":"gateway","#,
            r#""recordings":{"state":"reported","recordings":["#,
            r#"{"recording_id":1,"mode":"required","written":18446744073709551615,"durable":9007199254740993},"#,
            r#"{"recording_id":2,"mode":"async","written":64,"durable":0}],"left_out":0},"#,
            r#""replication":{"state":"reported","recordings":[{"recording_id":1,"replica":"standby-a","#,
            r#""state":"streaming","verified":true,"sealed_end":4096,"verified_end":4096,"lag_bytes":0}],"left_out":0},"#,
            r#""tiering":{"state":"reported","ranges":["#,
            r#"{"recording_id":1,"start":0,"end":4096,"tier":"offloaded"},"#,
            r#"{"recording_id":1,"start":4096,"end":8192,"tier":"both"},"#,
            r#"{"recording_id":1,"start":8192,"end":9000,"tier":"local"}],"left_out":0},"#,
            r#""scrub":{"state":"reported","last_ns":100,"next_ns":200,"mismatches":[],"left_out":0},"#,
            r#""seals":{"state":"reported","last_anchor_ns":90,"anchor_interval_ns":1000,"anchor_beyond_policy":false,"#,
            r#""recordings":[{"recording_id":1,"sealed_end":4096}],"left_out":0},"#,
            r#""policy":{"state":"reported","rules":[{"class":"orders","policy":5,"version":2,"#,
            r#""retain_for_ns":18446744073709551615,"min_copies":1,"storage_tier":0,"purge":"after_expiry"}],"left_out":0},"#,
            r#""purge":{"state":"reported","recordings":["#,
            r#"{"recording_id":1,"eligible":true,"reason":null},"#,
            r#"{"recording_id":2,"eligible":false,"reason":"not_expired"}],"left_out":0}}"#
        )
    );
}

/// The degraded states: a replica that is not verified and lags, a scrub
/// that found mismatches, an anchor beyond its policy.
#[test]
fn a_degraded_state_shows_the_replica_the_mismatch_and_the_late_anchor() {
    let mut state = ArchiveState::new();
    let mut replica = RecordingReplication::new(1, Some(State::Interrupted));
    replica.verified = Some(false);
    replica.sealed_end = Some(4096);
    replica.lag_bytes = Some(4096);
    state.replication = Report::Reported(Rows::new(vec![replica]));
    let evidence = ScrubMismatch::of(&ScrubEvent {
        at_ns: 100,
        finding: ScrubFinding::Evidence {
            reasons: vec![Reason::UnknownKey],
        },
    });
    let journal = ScrubMismatch::of(&ScrubEvent {
        at_ns: 100,
        finding: ScrubFinding::Journal {
            first_inconsistent: 12,
        },
    });
    let range = ScrubMismatch::of(&ScrubEvent {
        at_ns: 100,
        finding: ScrubFinding::Range(RangeReport {
            recording: 1,
            start: 0,
            end: 4096,
            counter: Some(3),
            outcome: Outcome::Inconsistent,
            reasons: vec![Reason::Corruption],
            first_inconsistent: Some(3),
            residency: Residency::Local,
        }),
    });
    state.scrub = Report::Reported(ScrubState::new(
        Some(100),
        None,
        Rows::new(vec![range.unwrap(), evidence.unwrap(), journal.unwrap()]),
    ));
    state.seals = Report::Reported(SealState {
        last_anchor_ns: Some(90),
        anchor_interval_ns: Some(10),
        anchor_beyond_policy: Some(true),
        ..SealState::default()
    });
    let text = answer(&state);
    for part in [
        r#"{"recording_id":1,"replica":null,"state":"interrupted","verified":false,"sealed_end":4096,"verified_end":null,"lag_bytes":4096}"#,
        r#""last_ns":100,"next_ns":null,"mismatches":[{"kind":"range","recording_id":1,"start":0,"end":4096,"first_inconsistent":3,"reasons":["corruption"]},"#,
        r#"{"kind":"evidence","recording_id":null,"start":null,"end":null,"first_inconsistent":null,"reasons":["unknown_key"]},"#,
        r#"{"kind":"journal","recording_id":null,"start":null,"end":null,"first_inconsistent":12,"reasons":[]}]"#,
        r#""last_anchor_ns":90,"anchor_interval_ns":10,"anchor_beyond_policy":true"#,
    ] {
        assert!(text.contains(part), "{part} in {text}");
    }
}

/// What is absent: every group of an empty state, and the unknown values of
/// reported groups.
#[test]
fn an_absent_state_is_unavailable_or_null_never_zero() {
    let mut state = ArchiveState::new();
    let text = answer(&state);
    for group in [
        "recordings",
        "replication",
        "tiering",
        "scrub",
        "seals",
        "policy",
        "purge",
    ] {
        assert!(
            text.contains(&format!(
                r#""{group}":{{"state":"unavailable","reason":"not_reported"}}"#
            )),
            "{group} in {text}"
        );
    }
    state.replication = Report::Reported(Rows::new(vec![RecordingReplication::new(4, None)]));
    state.scrub = Report::Reported(ScrubState::default());
    state.seals = Report::Reported(SealState {
        recordings: Rows::new(vec![SealedRecording {
            recording_id: 4,
            sealed_end: None,
        }]),
        ..SealState::default()
    });
    state.purge = Report::Reported(Rows::new(vec![PurgeEligibility::new(4, None, None)]));
    let text = answer(&state);
    for part in [
        r#"{"recording_id":4,"replica":null,"state":null,"verified":null,"sealed_end":null,"verified_end":null,"lag_bytes":null}"#,
        r#""last_ns":null,"next_ns":null,"mismatches":[]"#,
        r#""last_anchor_ns":null,"anchor_interval_ns":null,"anchor_beyond_policy":null,"recordings":[{"recording_id":4,"sealed_end":null}]"#,
        r#"{"recording_id":4,"eligible":null,"reason":null}"#,
    ] {
        assert!(text.contains(part), "{part} in {text}");
    }
    assert_eq!(
        archive_state_refusal(StateRefusal::NoArchive),
        r#"{"error":"no archive"}"#
    );
}

fn listed(recording_id: u64, recording: bool, position: u64) -> CatalogRecording {
    CatalogRecording {
        recording_id,
        stream_id: 1,
        session_id: 1,
        channel: "karyos:ipc".to_owned(),
        start: 0,
        start_time_ns: 1,
        recording,
        position,
        stopped_ns: (!recording).then_some(2),
        stop_reason: (!recording).then(|| "stopped".to_owned()),
        incomplete: false,
    }
}

fn retained(recording_id: u64, policy: Option<(u64, u64)>) -> RecordingRetention {
    RecordingRetention {
        recording_id,
        hold: "none",
        hold_since_ns: None,
        close_time_ns: None,
        earliest_expiry_ns: None,
        policy,
    }
}

/// Over the control streams: positions as listed and answered, a policy by
/// its name only, and `not_carried` for what schema 1 has no field for.
#[test]
fn the_control_streams_state_says_what_they_do_not_carry() {
    let mut catalog = Catalog::default();
    let durable = BTreeMap::from([(2, 40), (3, 90)]);
    assert_eq!(ArchiveState::from_catalog(&catalog, &durable), None);
    catalog.listed_at = Some(5);
    catalog.left_out = 1;
    catalog.recordings = vec![
        listed(1, false, 100),
        listed(2, true, 64),
        // Its durable position was read after the listing.
        listed(3, true, 64),
        listed(4, true, 64),
    ];
    let state = ArchiveState::from_catalog(&catalog, &durable).unwrap();
    let positions: Vec<_> = state
        .recordings
        .reported()
        .unwrap()
        .rows()
        .iter()
        .map(|row| (row.recording_id, row.mode, row.written, row.durable))
        .collect();
    assert_eq!(
        positions,
        [
            (1, None, 100, Some(100)),
            (2, None, 64, Some(40)),
            (3, None, 90, Some(90)),
            (4, None, 64, None),
        ]
    );
    let text = answer(&state);
    assert!(text.contains(r#""source":"control""#), "{text}");
    assert!(text.contains(r#""left_out":1}"#), "{text}");
    for group in ["replication", "tiering", "scrub", "seals", "purge"] {
        assert!(
            text.contains(&format!(
                r#""{group}":{{"state":"unavailable","reason":"not_carried"}}"#
            )),
            "{group} in {text}"
        );
    }
    assert_eq!(
        state.policy,
        Report::Unavailable(Unreported::NotConfigured),
        "no retention state stream"
    );
    let mut view = RetentionView::default();
    catalog.retention = Some(view.clone());
    let state = ArchiveState::from_catalog(&catalog, &durable).unwrap();
    assert_eq!(state.policy, Report::Unavailable(Unreported::Unreadable));
    view.read_at = Some(6);
    view.recordings = vec![
        retained(1, Some((5, 2))),
        retained(2, Some((5, 2))),
        retained(3, None),
    ];
    catalog.retention = Some(view);
    let state = ArchiveState::from_catalog(&catalog, &durable).unwrap();
    assert_eq!(
        state.policy.reported().unwrap().rows(),
        [PolicyRule::named(5, 2)]
    );
    assert!(
        answer(&state).contains(
            r#"{"class":null,"policy":5,"version":2,"retain_for_ns":null,"min_copies":null,"storage_tier":null,"purge":null}"#
        )
    );
}

#[test]
fn a_manual_policy_and_its_class_are_named() {
    let rule = PolicyRule::of(None, &policy(PurgeMode::Manual));
    assert_eq!((rule.class, rule.purge), (None, Some("manual")));
}
