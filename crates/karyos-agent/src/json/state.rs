// SPDX-License-Identifier: Apache-2.0

//! `cluster-state` and `archive-state` as JSON (karyos#1767, karyos#1768):
//! each group `{"state":"reported",...}` or
//! `{"state":"unavailable","reason":R}` ([`crate::report`]).

use std::path::Path;

use super::{Fields, Out};
use crate::archive_state::{ArchiveState, StateRefusal};
use crate::cluster_state::{ClusterState, LogPosition, RecoveryPoint, TailBound, Version};
use crate::report::{Report, Rows};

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

/// `rows` under `key`, then how many were left out.
fn rows<T>(
    fields: &mut Fields<'_, '_>,
    key: &str,
    rows: &Rows<T>,
    mut write: impl FnMut(&mut Fields<'_, '_>, &T),
) {
    fields.key(key).array(rows.rows(), |out, row| {
        out.object(|fields| write(fields, row));
    });
    fields.number("left_out", rows.left_out());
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

fn boolean(fields: &mut Fields<'_, '_>, key: &str, value: Option<bool>) {
    fields.key(key).option(value, |out, value| out.bool(value));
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

/// `archive-state DIR` as one JSON object (karyos#1768;
/// [`crate::archive_state`]): the state of the Archive of the driver in
/// `dir`, read at host time `read_ns`.
#[must_use]
pub fn archive_state(dir: &Path, state: &ArchiveState, read_ns: u64) -> String {
    let mut text = String::new();
    Out(&mut text).object(|fields| {
        fields.string("dir", &dir.to_string_lossy());
        fields.number("read_ns", read_ns);
        fields.string("source", state.source.name());
        string(fields, "last_error", state.last_error.as_deref());
        group(fields, "recordings", &state.recordings, |fields, all| {
            rows(fields, "recordings", all, |fields, row| {
                fields.number("recording_id", row.recording_id);
                string(fields, "mode", row.mode);
                fields.number("written", row.written);
                number(fields, "durable", row.durable);
            });
        });
        group(fields, "replication", &state.replication, |fields, all| {
            rows(fields, "recordings", all, |fields, row| {
                fields.number("recording_id", row.recording_id);
                string(fields, "replica", row.replica.as_deref());
                string(fields, "state", row.state);
                boolean(fields, "verified", row.verified);
                number(fields, "sealed_end", row.sealed_end);
                number(fields, "verified_end", row.verified_end);
                number(fields, "lag_bytes", row.lag_bytes);
            });
        });
        group(fields, "tiering", &state.tiering, |fields, all| {
            rows(fields, "ranges", all, |fields, row| {
                fields.number("recording_id", row.recording_id);
                fields.number("start", row.start);
                fields.number("end", row.end);
                fields.string("tier", row.tier.name());
            });
        });
        group(fields, "scrub", &state.scrub, |fields, scrub| {
            number(fields, "last_ns", scrub.last_ns);
            number(fields, "next_ns", scrub.next_ns);
            rows(fields, "mismatches", &scrub.mismatches, |fields, row| {
                fields.string("kind", row.kind);
                number(fields, "recording_id", row.range.map(|range| range.0));
                number(fields, "start", row.range.map(|range| range.1));
                number(fields, "end", row.range.map(|range| range.2));
                number(fields, "first_inconsistent", row.first_inconsistent);
                fields
                    .key("reasons")
                    .array(&row.reasons, |out, reason| out.string(reason));
                fields.number("reasons_left_out", row.reasons_left_out);
            });
        });
        group(fields, "seals", &state.seals, |fields, seals| {
            number(fields, "last_anchor_ns", seals.last_anchor_ns);
            number(fields, "anchor_interval_ns", seals.anchor_interval_ns);
            boolean(fields, "anchor_beyond_policy", seals.anchor_beyond_policy);
            rows(fields, "recordings", &seals.recordings, |fields, row| {
                fields.number("recording_id", row.recording_id);
                number(fields, "sealed_end", row.sealed_end);
            });
        });
        group(fields, "policy", &state.policy, |fields, policy| {
            rows(fields, "rules", &policy.rules, |fields, row| {
                string(fields, "class", row.class.as_deref());
                fields.number("policy", row.policy);
                fields.number("version", row.version);
                number(fields, "retain_for_ns", row.retain_for_ns);
                number(fields, "min_copies", row.min_copies);
                number(fields, "storage_tier", row.storage_tier);
                string(fields, "purge", row.purge);
            });
            fields.key("partial").bool(policy.partial);
        });
        group(fields, "purge", &state.purge, |fields, all| {
            rows(fields, "recordings", all, |fields, row| {
                fields.number("recording_id", row.recording_id);
                boolean(fields, "eligible", row.eligible);
                string(fields, "reason", row.reason.as_deref());
            });
        });
    });
    text
}

/// An `archive-state` refusal: `{"error":"unknown driver"}`,
/// `{"error":"no archive"}` or `{"error":"state unavailable"}`.
#[must_use]
pub fn archive_state_refusal(refusal: StateRefusal) -> String {
    let mut text = String::new();
    Out(&mut text).object(|fields| fields.string("error", &refusal.to_string()));
    text
}
