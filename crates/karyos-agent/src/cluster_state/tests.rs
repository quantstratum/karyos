// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use super::*;
use crate::json::cluster_state;
use crate::report::Unreported;

const V1: Version = Version {
    service: 1,
    schema: 1,
};

/// The whole answer of a standby in a rolling upgrade: member 3 does not run
/// version 2 yet, and the activation waits for its index. Every `u64` is
/// written in full.
#[test]
fn a_full_state_names_every_field_losslessly() {
    let mut state = ClusterState::new(2, Some(u64::MAX));
    state.snapshot = Report::Reported(SnapshotState::new(
        Some(Snapshot {
            last: LogPosition {
                index: 9_007_199_254_740_993,
                term: 4,
            },
            bytes: 4096,
            digest: 0xab,
        }),
        Some(3),
    ));
    state.standby = Report::Reported(StandbyState::new(
        Some(LogPosition { index: 80, term: 4 }),
        NonZeroU64::new(512).map(RecoveryPoint::Behind),
    ));
    state.versions = Report::Reported(
        VersionState::new(
            Some(PendingActivation {
                version: Version {
                    service: 2,
                    schema: 1,
                },
                index: u64::MAX,
            }),
            vec![
                MemberVersions::new(3, Some(V1), Some(1)),
                MemberVersions::new(1, None, None),
                MemberVersions::new(2, Some(V1), Some(2)),
            ],
        )
        .unwrap(),
    );
    state.upgrade = Report::Reported(
        UpgradeState::new(vec![
            UpgradeEvidence::new("replay_diff", "identical", Some("00ff")).unwrap(),
            UpgradeEvidence::new("differential_test", "running", None).unwrap(),
        ])
        .unwrap(),
    );
    assert_eq!(
        cluster_state("seq", &state, 7),
        concat!(
            r#"{"cluster":"seq","read_ns":7,"node":2,"applied":18446744073709551615,"#,
            r#""snapshot":{"state":"reported","latest":{"index":9007199254740993,"term":4,"#,
            r#""bytes":4096,"digest":"000000ab"},"generation":3},"#,
            r#""standby":{"state":"reported","verified":{"index":80,"term":4},"#,
            r#""recovery_point":{"kind":"behind","bytes":512}},"#,
            r#""versions":{"state":"reported","#,
            r#""pending":{"service":2,"schema":1,"index":18446744073709551615},"members":["#,
            r#"{"id":1,"active":null,"supported":null},"#,
            r#"{"id":2,"active":{"service":1,"schema":1},"supported":2},"#,
            r#"{"id":3,"active":{"service":1,"schema":1},"supported":1}]},"#,
            r#""upgrade":{"state":"reported","evidence":["#,
            r#"{"kind":"replay_diff","status":"identical","digest":"00ff"},"#,
            r#"{"kind":"differential_test","status":"running","digest":null}]}}"#
        )
    );
}

/// What nobody reported is unavailable with its reason, and what a reported
/// group does not know is `null`: neither is ever 0.
#[test]
fn an_unknown_value_is_null_and_an_absent_group_unavailable() {
    let mut state = ClusterState::new(1, None);
    assert_eq!(
        cluster_state("seq", &state, 7),
        concat!(
            r#"{"cluster":"seq","read_ns":7,"node":1,"applied":null,"#,
            r#""snapshot":{"state":"unavailable","reason":"not_reported"},"#,
            r#""standby":{"state":"unavailable","reason":"not_reported"},"#,
            r#""versions":{"state":"unavailable","reason":"not_reported"},"#,
            r#""upgrade":{"state":"unavailable","reason":"not_reported"}}"#
        )
    );
    state.snapshot = Report::Reported(SnapshotState::default());
    state.standby = Report::Reported(StandbyState::default());
    state.versions = Report::Unavailable(Unreported::NotConfigured);
    state.upgrade = Report::Reported(UpgradeState::new(Vec::new()).unwrap());
    let text = cluster_state("seq", &state, 7);
    assert!(
        text.contains(
            r#""snapshot":{"state":"reported","latest":null,"generation":null},"standby":{"state":"reported","verified":null,"recovery_point":null}"#
        ),
        "{text}"
    );
    assert!(
        text.contains(r#""versions":{"state":"unavailable","reason":"not_configured"}"#),
        "{text}"
    );
    assert!(text.contains(r#""evidence":[]"#), "{text}");
}

/// Verified to the sealed end is not "nothing to lose": the answer is the
/// bound of the tail, in the unit it was given.
#[test]
fn a_standby_at_the_sealed_end_reports_the_bound_of_the_tail() {
    let mut state = ClusterState::new(1, Some(5));
    for (bound, text) in [
        (TailBound::Interval(1000), r#"{"interval":1000}"#),
        (TailBound::Bytes(65_536), r#"{"bytes":65536}"#),
    ] {
        state.standby = Report::Reported(StandbyState::new(
            None,
            Some(RecoveryPoint::AtSealedEnd(bound)),
        ));
        let answer = cluster_state("seq", &state, 7);
        assert!(
            answer.contains(&format!(
                r#""recovery_point":{{"kind":"at_sealed_end","tail_bound":{text}}}"#
            )),
            "{answer}"
        );
    }
}

#[test]
fn members_and_evidence_out_of_bounds_are_refused() {
    let member = |id| MemberVersions::new(id, None, None);
    assert!(VersionState::new(None, vec![member(1), member(1)]).is_none());
    assert!(VersionState::new(None, (0..8).map(member).collect()).is_none());
    assert!(VersionState::new(None, (0..7).map(member).collect()).is_some());
    let long = "a".repeat(MAX_WORD + 1);
    for (kind, status, digest) in [
        ("", "passed", None),
        ("replay_diff", "", None),
        ("Replay", "passed", None),
        ("replay diff", "passed", None),
        (long.as_str(), "passed", None),
        ("replay_diff", "passed", Some("")),
        ("replay_diff", "passed", Some("AB")),
        ("replay_diff", "passed", Some("xy")),
    ] {
        assert!(
            UpgradeEvidence::new(kind, status, digest).is_none(),
            "{kind:?} {status:?} {digest:?}"
        );
    }
    let digest = "a".repeat(MAX_DIGEST + 1);
    assert!(UpgradeEvidence::new("replay_diff", "passed", Some(&digest)).is_none());
    let one = UpgradeEvidence::new("replay_diff", "passed", None).unwrap();
    assert!(UpgradeState::new(vec![one.clone(); MAX_EVIDENCE + 1]).is_none());
    assert!(UpgradeState::new(vec![one; MAX_EVIDENCE]).is_some());
}

/// A product can change a group after it made it. What is past a bound then is
/// not shown when the agent takes the state in.
#[test]
fn a_group_changed_past_its_bounds_is_taken_in_as_out_of_bounds() {
    let mut state = ClusterState::new(1, None);
    state.snapshot = Report::Reported(SnapshotState::default());
    let member = MemberVersions::new(1, None, None);
    let mut versions = VersionState::new(None, vec![member]).unwrap();
    let evidence = UpgradeEvidence::new("replay_diff", "passed", None).unwrap();
    let mut upgrade = UpgradeState::new(vec![evidence]).unwrap();
    state.versions = Report::Reported(versions.clone());
    state.upgrade = Report::Reported(upgrade.clone());
    assert_eq!(state.clone().bounded(), state);

    versions.members.push(member);
    upgrade.evidence[0].status = "a".repeat(MAX_WORD + 1);
    state.versions = Report::Reported(versions);
    state.upgrade = Report::Reported(upgrade);
    let text = cluster_state("seq", &state.bounded(), 7);
    for part in [
        r#""snapshot":{"state":"reported","#,
        r#""versions":{"state":"unavailable","reason":"out_of_bounds"}"#,
        r#""upgrade":{"state":"unavailable","reason":"out_of_bounds"}"#,
    ] {
        assert!(text.contains(part), "{part} in {text}");
    }
}
