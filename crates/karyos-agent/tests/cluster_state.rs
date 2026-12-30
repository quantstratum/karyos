// SPDX-License-Identifier: Apache-2.0

//! A node's state (karyos#1767; `karyos_agent::cluster_state`) built from the
//! types of `karyos-cluster` as a product builds it: the service container's
//! versions and its pending activation, the snapshot store's last snapshot,
//! and a standby's verified position and recovery point.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_agent::cluster_state::{
    ClusterState, LogPosition, MemberVersions, PendingActivation, RecoveryPoint, Snapshot,
    SnapshotState, StandbyState, TailBound, Version, VersionState,
};
use karyos_agent::json;
use karyos_agent::report::Report;
use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::log::Entry;
use karyos_cluster::service::{
    Activation, ActiveVersion, ClusteredService, ContainerConfig, Context, ServiceContainer,
};
use karyos_cluster::snapshot::{SectionKind, SnapshotConfig, SnapshotStore};
use karyos_cluster::standby::{self, DigestCheck, Position, Standby, StandbyConfig};

/// A service whose binary runs up to version 2.
#[derive(Debug)]
struct Service;

impl ClusteredService for Service {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}

    fn supported_version(&self) -> u32 {
        2
    }
}

fn version(version: ActiveVersion) -> Version {
    Version {
        service: version.service,
        schema: u32::from(version.schema),
    }
}

/// The product's reading of a standby's recovery point.
fn recovery_point(point: standby::RecoveryPoint) -> Option<RecoveryPoint> {
    match point {
        standby::RecoveryPoint::Behind { bytes } => Some(RecoveryPoint::Behind(bytes)),
        standby::RecoveryPoint::AtSealedEnd { bound } => {
            Some(RecoveryPoint::AtSealedEnd(match bound {
                standby::TailBound::Interval(interval) => TailBound::Interval(interval),
                standby::TailBound::Bytes(bytes) => TailBound::Bytes(bytes),
            }))
        }
        standby::RecoveryPoint::Unknown => None,
    }
}

#[test]
fn a_nodes_own_types_fill_the_state() {
    let mut container = ServiceContainer::new(Service, ContainerConfig::default()).unwrap();
    let activation = Activation::new(ActiveVersion::new(2, 1), 5, &[]);
    let _ = container
        .apply(&Entry {
            index: 1,
            term: 3,
            event_time: 1,
            payload: activation.to_vec().unwrap(),
        })
        .unwrap();

    let dir = std::env::temp_dir().join(format!("karyos-cluster-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut snapshots = SnapshotStore::open(
        StdDisk,
        &dir,
        Geometry::new(4096, 4096).unwrap(),
        SnapshotConfig::default(),
    )
    .unwrap()
    .store;
    let none = snapshots.latest();
    assert!(none.is_none());
    let mut pending = snapshots.begin(1, 3).unwrap();
    pending.section(SectionKind::Sessions, 1, 2).unwrap();
    pending.write(b"ok").unwrap();
    let written = snapshots.publish(pending).unwrap();

    let standby = Standby::new(
        StandbyConfig {
            primary_first_index: 1,
            status_interval: 10,
            tail_bound: standby::TailBound::Interval(1000),
            generation: 4,
        },
        DigestCheck,
        Some(Position { index: 1, term: 3 }),
    );

    let mut state = ClusterState::new(7, container.applied());
    state.snapshot = Report::Reported(SnapshotState::new(
        snapshots.latest().map(|info| Snapshot {
            last: LogPosition {
                index: info.index,
                term: info.term,
            },
            bytes: info.length,
            digest: info.digest,
        }),
        Some(standby.generation()),
    ));
    state.standby = Report::Reported(StandbyState::new(
        standby.verified().map(|position| LogPosition {
            index: position.index,
            term: position.term,
        }),
        recovery_point(standby.recovery_point(100)),
    ));
    state.versions = Report::Reported(
        VersionState::new(
            container
                .pending_activation()
                .map(|(pending, index)| PendingActivation {
                    version: version(pending),
                    index,
                }),
            vec![
                MemberVersions::new(
                    7,
                    Some(version(container.active_version())),
                    Some(container.service().supported_version()),
                ),
                // A peer that still runs the old binary, as the product
                // learned it.
                MemberVersions::new(8, None, Some(1)),
            ],
        )
        .unwrap(),
    );
    let text = json::cluster_state("seq", &state, 9);
    assert_eq!(
        text,
        format!(
            concat!(
                r#"{{"cluster":"seq","read_ns":9,"node":7,"applied":1,"#,
                r#""snapshot":{{"state":"reported","latest":{{"index":1,"term":3,"bytes":{},"digest":"{:08x}"}},"generation":4}},"#,
                r#""standby":{{"state":"reported","verified":{{"index":1,"term":3}},"recovery_point":null}},"#,
                r#""versions":{{"state":"reported","pending":{{"service":2,"schema":1,"index":6}},"members":["#,
                r#"{{"id":7,"active":{{"service":1,"schema":1}},"supported":2}},"#,
                r#"{{"id":8,"active":null,"supported":1}}]}},"#,
                r#""upgrade":{{"state":"unavailable","reason":"not_reported"}}}}"#
            ),
            written.length, written.digest
        )
    );
    assert_eq!(
        recovery_point(standby::RecoveryPoint::AtSealedEnd {
            bound: standby::TailBound::Bytes(8)
        }),
        Some(RecoveryPoint::AtSealedEnd(TailBound::Bytes(8)))
    );
    let _ = std::fs::remove_dir_all(&dir);
}
