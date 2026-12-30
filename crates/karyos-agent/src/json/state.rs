// SPDX-License-Identifier: Apache-2.0

//! `cluster-state` as JSON (karyos#1767):
//! each group `{"state":"reported",...}` or
//! `{"state":"unavailable","reason":R}` ([`crate::report`]).

use super::{Fields, Out};
use crate::cluster_state::{ClusterState, LogPosition, RecoveryPoint, TailBound, Version};
use crate::report::Report;

/// One group: `write` adds the fields of a reported one.
fn group<T>(
    fields: &mut Fields<'_, '_>,
    key: &str,
    report: &Report<T>,
    write: impl FnOnce(&mut Fields<'_, '_>, &T),
) {
    fields.key(key).object(|fields| match report {
        Report::Reported(value) => {
            fields.string("state", "reported");
            write(fields, value);
        }
        Report::Unavailable(reason) => {
            fields.string("state", "unavailable");
            fields.string("reason", reason.name());
        }
    });
}

fn number(fields: &mut Fields<'_, '_>, key: &str, value: Option<impl core::fmt::Display>) {
    fields
        .key(key)
        .option(value, |out, value| out.number(value));
}

fn string(fields: &mut Fields<'_, '_>, key: &str, value: Option<&str>) {
    fields
        .key(key)
        .option(value, |out, value| out.string(value));
}

fn position(out: &mut Out<'_>, position: LogPosition) {
    out.object(|fields| {
        fields.number("index", position.index);
        fields.number("term", position.term);
    });
}

fn version(out: &mut Out<'_>, version: Version) {
    out.object(|fields| {
        fields.number("service", version.service);
        fields.number("schema", version.schema);
    });
}

fn recovery_point(out: &mut Out<'_>, point: RecoveryPoint) {
    out.object(|fields| match point {
        RecoveryPoint::Behind(bytes) => {
            fields.string("kind", "behind");
            fields.number("bytes", bytes);
        }
        RecoveryPoint::AtSealedEnd(bound) => {
            fields.string("kind", "at_sealed_end");
            fields.key("tail_bound").object(|fields| match bound {
                TailBound::Interval(interval) => fields.number("interval", interval),
                TailBound::Bytes(bytes) => fields.number("bytes", bytes),
            });
        }
    });
}

/// `cluster-state CLUSTER` as one JSON object (karyos#1767;
/// [`crate::cluster_state`]): the state the gateway of `cluster` reported,
/// read at host time `read_ns`.
#[must_use]
pub fn cluster_state(cluster: &str, state: &ClusterState, read_ns: u64) -> String {
    let mut text = String::new();
    Out(&mut text).object(|fields| {
        fields.string("cluster", cluster);
        fields.number("read_ns", read_ns);
        fields.number("node", state.node);
        number(fields, "applied", state.applied);
        group(fields, "snapshot", &state.snapshot, |fields, snapshot| {
            fields.key("latest").option(snapshot.latest, |out, latest| {
                out.object(|fields| {
                    fields.number("index", latest.last.index);
                    fields.number("term", latest.last.term);
                    fields.number("bytes", latest.bytes);
                    fields.string("digest", &format!("{:08x}", latest.digest));
                });
            });
            number(fields, "generation", snapshot.generation);
        });
        group(fields, "standby", &state.standby, |fields, standby| {
            fields.key("verified").option(standby.verified, position);
            fields
                .key("recovery_point")
                .option(standby.recovery_point, recovery_point);
        });
        group(fields, "versions", &state.versions, |fields, versions| {
            fields
                .key("pending")
                .option(versions.pending, |out, pending| {
                    out.object(|fields| {
                        fields.number("service", pending.version.service);
                        fields.number("schema", pending.version.schema);
                        fields.number("index", pending.index);
                    });
                });
            fields
                .key("members")
                .array(&versions.members, |out, member| {
                    out.object(|fields| {
                        fields.number("id", member.id);
                        fields.key("active").option(member.active, version);
                        number(fields, "supported", member.supported);
                    });
                });
        });
        group(fields, "upgrade", &state.upgrade, |fields, upgrade| {
            fields
                .key("evidence")
                .array(&upgrade.evidence, |out, evidence| {
                    out.object(|fields| {
                        fields.string("kind", &evidence.kind);
                        fields.string("status", &evidence.status);
                        string(fields, "digest", evidence.digest.as_deref());
                    });
                });
        });
    });
    text
}
