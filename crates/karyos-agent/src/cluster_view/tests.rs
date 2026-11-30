// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A leader's view of members 1 to 3: 1 itself at the commit, 2 and 3 at
/// `matched_2` and `matched_3`.
fn leading(commit: u64, matched_2: u64, matched_3: u64) -> ClusterView {
    ClusterView::new(
        (1, ClusterRole::Leader, 4, Some(1)),
        (commit, commit),
        vec![
            MemberView::new(3, true, Some(matched_3)),
            MemberView::new(1, true, Some(commit)),
            MemberView::new(2, true, Some(matched_2)),
        ],
    )
    .unwrap()
}

fn rules() -> AlertRules {
    AlertRules::default()
        .with_cluster_lag_entries(10)
        .with_lag_refreshes(2)
}

#[test]
fn a_view_keeps_its_members_by_id_and_refuses_a_duplicate_or_too_many() {
    let view = leading(20, 20, 5);
    assert_eq!(
        view.members
            .iter()
            .map(|member| member.id)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    let lags: Vec<Option<u64>> = view.members.iter().map(|member| view.lag(member)).collect();
    assert_eq!(lags, [Some(0), Some(0), Some(15)]);
    let twice = vec![
        MemberView::new(1, true, None),
        MemberView::new(1, false, None),
    ];
    assert!(ClusterView::new((1, ClusterRole::Follower, 1, None), (0, 0), twice).is_none());
    let many: Vec<MemberView> = (1..=8)
        .map(|id| MemberView::new(id, id <= 5, None))
        .collect();
    assert!(ClusterView::new((1, ClusterRole::Follower, 1, None), (0, 0), many).is_none());
    let seven: Vec<MemberView> = (1..=7)
        .map(|id| MemberView::new(id, id <= 5, None))
        .collect();
    assert!(ClusterView::new((1, ClusterRole::Follower, 1, None), (0, 0), seven).is_some());
}

/// A follower does not know its peers' progress: no lag, never a guess.
#[test]
fn a_follower_reports_no_lag() {
    let view = ClusterView::new(
        (2, ClusterRole::Follower, 4, Some(1)),
        (20, 18),
        vec![
            MemberView::new(1, true, None),
            MemberView::new(2, true, None),
        ],
    )
    .unwrap();
    assert!(view.members.iter().all(|member| view.lag(member).is_none()));
}

/// The lag alert fires once a member lags in the declared number of
/// consecutive views, keeps its start, and reports its last lag.
#[test]
fn the_lag_alert_fires_after_the_declared_views() {
    let rules = rules();
    let mut watch = ClusterWatch::default();
    watch.update(&rules, Some(leading(20, 20, 11)), 100);
    assert!(watch.firing().is_empty(), "below the bound");
    watch.update(&rules, Some(leading(20, 20, 10)), 200);
    assert!(watch.firing().is_empty(), "one view at the bound");
    watch.update(&rules, Some(leading(30, 30, 10)), 300);
    let alert = Alert {
        kind: AlertKind::ClusterLag,
        stream: 0,
        lane: 0,
        participant: 3,
        value: 20,
        since: 300,
    };
    assert_eq!(watch.firing(), vec![alert.clone()]);
    watch.update(&rules, Some(leading(40, 40, 10)), 400);
    assert_eq!(
        watch.firing(),
        [Alert { value: 30, ..alert }],
        "the start is kept"
    );
    assert_eq!(
        watch.last().map(|(view, at)| (view.commit, at)),
        Some((40, 400))
    );
}

/// One view below the bound, the member gone, a view without its
/// progress, or no view at all clears the alert.
#[test]
fn the_lag_alert_clears() {
    let rules = rules();
    let firing = || {
        let mut watch = ClusterWatch::default();
        watch.update(&rules, Some(leading(20, 20, 0)), 1);
        watch.update(&rules, Some(leading(20, 20, 0)), 2);
        assert_eq!(watch.firing().len(), 1);
        watch
    };
    let mut below = firing();
    below.update(&rules, Some(leading(20, 20, 11)), 3);
    assert!(below.firing().is_empty());
    let mut gone = firing();
    let without_3 = ClusterView::new(
        (1, ClusterRole::Leader, 4, Some(1)),
        (20, 20),
        vec![
            MemberView::new(1, true, Some(20)),
            MemberView::new(2, true, Some(20)),
        ],
    );
    gone.update(&rules, without_3, 3);
    assert!(gone.firing().is_empty());
    let mut follows = firing();
    let follower = ClusterView::new(
        (1, ClusterRole::Follower, 5, Some(2)),
        (20, 20),
        vec![
            MemberView::new(1, true, None),
            MemberView::new(2, true, None),
            MemberView::new(3, true, None),
        ],
    );
    follows.update(&rules, follower, 3);
    assert!(follows.firing().is_empty());
    let mut none = firing();
    none.update(&rules, None, 3);
    assert!(none.firing().is_empty());
    assert!(none.last().is_none());
    // Lagging again starts over.
    none.update(&rules, Some(leading(20, 20, 0)), 4);
    assert!(none.firing().is_empty());
}

/// `cluster-view`'s answer: every field, `null` where the node does not
/// know it, and the alerts.
#[test]
fn the_answer_names_every_field() {
    let mut watch = ClusterWatch::default();
    let rules = AlertRules::default()
        .with_cluster_lag_entries(10)
        .with_lag_refreshes(1);
    watch.update(&rules, Some(leading(20, 20, 5)), 7);
    let (view, at) = watch.last().unwrap();
    assert_eq!(
        crate::json::cluster_view("seq", view, at, &watch.firing()),
        concat!(
            r#"{"cluster":"seq","read_ns":7,"node":1,"role":"leader","term":4,"leader":1,"#,
            r#""commit":20,"applied":20,"members":["#,
            r#"{"id":1,"voter":true,"matched":20,"lag":0},"#,
            r#"{"id":2,"voter":true,"matched":20,"lag":0},"#,
            r#"{"id":3,"voter":true,"matched":5,"lag":15}],"#,
            r#""alerts":[{"kind":"cluster_lag","stream":0,"lane":0,"participant":3,"value":15,"since":7}]}"#
        )
    );
    let follower = ClusterView::new(
        (2, ClusterRole::PreCandidate, 4, None),
        (20, 18),
        vec![MemberView::new(2, false, None)],
    )
    .unwrap();
    assert_eq!(
        crate::json::cluster_view("seq", &follower, 9, &[]),
        concat!(
            r#"{"cluster":"seq","read_ns":9,"node":2,"role":"pre_candidate","term":4,"leader":null,"#,
            r#""commit":20,"applied":18,"members":[{"id":2,"voter":false,"matched":null,"lag":null}],"#,
            r#""alerts":[]}"#
        )
    );
    assert_eq!(
        crate::json::view_refusal(crate::cluster_admin::ViewRefusal::UnknownCluster),
        r#"{"error":"unknown cluster"}"#
    );
    assert_eq!(
        crate::json::view_refusal(crate::cluster_admin::ViewRefusal::Unavailable),
        r#"{"error":"view unavailable"}"#
    );
}
