// SPDX-License-Identifier: Apache-2.0

//! Unit equivalence and refusal tests for [`LocalStreamConfig`] and
//! [`EmbeddedDriver::declare_stream`] (karyos#1476).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_protocol::cnc::StreamId;
use karyos_sys::conflation::ConflationConfig;
use karyos_sys::diag::ErrorRecord;
use karyos_sys::error::{LayoutError, SysError};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{
    DEFAULT_CLAIM_DEADLINE, LogBufferConfig, LossPolicy, PublicationMode,
};
use karyos_sys::sizing::{DEFAULT_MTU, MAX_TERM_LENGTH, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

use super::*;
use crate::diagnostics::ErrorCode;

fn base_local(stream_id: i32) -> LocalStreamConfig {
    LocalStreamConfig {
        stream_id: StreamId::new(stream_id),
        session_id: 0,
        lane: Lane::ZERO,
        term_length: MIN_TERM_LENGTH,
        spare_slots: 3,
        max_subscribers: 4,
        mtu: DEFAULT_MTU,
        max_reserved: MIN_TERM_LENGTH / 8,
        claim_deadline: DEFAULT_CLAIM_DEADLINE,
        publication: LocalPublication::Exclusive,
        allow_unconnected: true,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    }
}

fn base_stream(stream_id: i32) -> StreamConfig {
    StreamConfig {
        buffer: LogBufferConfig {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
            spare_slots: 3,
            max_subscribers: 4,
            mtu: DEFAULT_MTU,
            max_reserved: MIN_TERM_LENGTH / 8,
            initial_term_id: TermId::new(0),
            lane: Lane::ZERO,
            session_id: 0,
            stream_id,
            publication: PublicationMode::Exclusive,
            claim_deadline: DEFAULT_CLAIM_DEADLINE,
            schedule_capacity: 0,
        },
        allow_unconnected: true,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    }
}

fn error_records(driver: &EmbeddedDriver) -> Vec<ErrorRecord> {
    let mut records = Vec::new();
    let _ = driver
        .error_log()
        .scan(&mut 0, |record| records.push(record));
    records
}

#[test]
fn local_stream_config_converts_field_for_field_to_stream_config() {
    let conflation = ConflationConfig {
        keys: 8,
        value_capacity: 16,
        journal_capacity: 1024,
        refresh: true,
    };
    let cases = [
        (base_local(10), base_stream(10)),
        (
            LocalStreamConfig {
                stream_id: StreamId::new(-42),
                session_id: 7,
                lane: Lane::try_new(2).unwrap(),
                term_length: MIN_TERM_LENGTH * 2,
                spare_slots: 5,
                max_subscribers: 8,
                mtu: 2048,
                max_reserved: (MIN_TERM_LENGTH * 2) / 8,
                claim_deadline: 5_000_000,
                publication: LocalPublication::Concurrent {
                    publishers: 3,
                    allow_non_lse: true,
                },
                allow_unconnected: false,
                on_required_loss: LossPolicy::Continue,
                conflation: Some(conflation),
            },
            StreamConfig {
                buffer: LogBufferConfig {
                    term_length: TermLength::try_new(MIN_TERM_LENGTH * 2).unwrap(),
                    spare_slots: 5,
                    max_subscribers: 8,
                    mtu: 2048,
                    max_reserved: (MIN_TERM_LENGTH * 2) / 8,
                    initial_term_id: TermId::new(0),
                    lane: Lane::try_new(2).unwrap(),
                    session_id: 7,
                    stream_id: -42,
                    publication: PublicationMode::Concurrent {
                        publishers: 3,
                        allow_non_lse: true,
                    },
                    claim_deadline: 5_000_000,
                    schedule_capacity: 0,
                },
                allow_unconnected: false,
                on_required_loss: LossPolicy::Continue,
                conflation: Some(conflation),
            },
        ),
    ];

    for (local, expected) in cases {
        let converted = local.try_into_stream_config().unwrap();
        assert_eq!(converted, expected);
    }
}

#[test]
fn invalid_term_length_is_refused_early_logged_and_leaves_driver_state_unchanged() {
    let mut driver = EmbeddedDriver::new().unwrap();
    let existing = driver.declare_stream(base_local(1)).unwrap();
    let count_before = driver.streams.len();
    let next_before = driver.next_stream;

    let bad_lengths = [
        0u32,
        MIN_TERM_LENGTH - 1,
        MIN_TERM_LENGTH / 2,
        MIN_TERM_LENGTH + 1,
        96 * 1024,
        MAX_TERM_LENGTH.saturating_mul(2),
        u32::MAX,
    ];

    for (index, &bad_length) in bad_lengths.iter().enumerate() {
        let stream_id = 100 + i32::try_from(index).unwrap();
        let mut config = base_local(stream_id);
        config.session_id = 9;
        config.term_length = bad_length;

        let err = driver.declare_stream(config).unwrap_err();
        assert_eq!(
            err,
            DriverError::Sys(SysError::Layout(LayoutError::InvalidTermLength {
                value: bad_length,
            }))
        );
        assert_eq!(driver.streams.len(), count_before);
        assert_eq!(driver.next_stream, next_before);
    }

    let records = error_records(&driver);
    assert_eq!(records.len(), bad_lengths.len());
    for (index, record) in records.iter().enumerate() {
        let stream_id = 100 + i32::try_from(index).unwrap();
        assert_eq!(record.code, ErrorCode::StreamConfigRejected as u32);
        assert_eq!(
            record.key,
            [
                u64::from(stream_id.cast_unsigned()),
                u64::from(9i32.cast_unsigned())
            ]
        );
        assert_eq!(record.occurrences, 1);
    }

    // Existing stream stays active and a later valid declare succeeds.
    assert_eq!(driver.stream_state(existing).unwrap(), StreamState::Active);
    let later = driver.declare_stream(base_local(2)).unwrap();
    assert_eq!(driver.stream_state(later).unwrap(), StreamState::Active);
    assert_eq!(driver.streams.len(), count_before + 1);
}

#[test]
fn representable_refusals_match_add_stream_error_for_error() {
    let min_bytes = stream_lane_bytes(&base_stream(1).buffer, None).unwrap();
    let bad_conflation = ConflationConfig {
        keys: 0,
        value_capacity: 8,
        journal_capacity: 1024,
        refresh: false,
    };

    let cases: Vec<(&str, LocalStreamConfig)> = vec![
        (
            "zero mtu",
            LocalStreamConfig {
                mtu: 0,
                ..base_local(10)
            },
        ),
        (
            "mtu alignment overflow",
            LocalStreamConfig {
                mtu: u32::MAX,
                ..base_local(11)
            },
        ),
        (
            "mtu too small",
            LocalStreamConfig {
                mtu: 16,
                ..base_local(12)
            },
        ),
        (
            "mtu leaves no payload room",
            LocalStreamConfig {
                mtu: 32,
                ..base_local(13)
            },
        ),
        (
            "spare_slots below cleaning headroom",
            LocalStreamConfig {
                spare_slots: 0,
                ..base_local(20)
            },
        ),
        (
            "max_reserved above term/8",
            LocalStreamConfig {
                max_reserved: MIN_TERM_LENGTH / 8 + 1,
                ..base_local(14)
            },
        ),
        (
            "spare_slots overflow",
            LocalStreamConfig {
                spare_slots: u8::MAX,
                ..base_local(15)
            },
        ),
        (
            "zero claim_deadline",
            LocalStreamConfig {
                claim_deadline: 0,
                ..base_local(16)
            },
        ),
        (
            "zero concurrent publishers",
            LocalStreamConfig {
                publication: LocalPublication::Concurrent {
                    publishers: 0,
                    allow_non_lse: false,
                },
                ..base_local(17)
            },
        ),
        (
            "publishers times max_reserved above term/2",
            LocalStreamConfig {
                publication: LocalPublication::Concurrent {
                    publishers: 5,
                    allow_non_lse: true,
                },
                max_reserved: MIN_TERM_LENGTH / 8,
                ..base_local(18)
            },
        ),
        (
            "invalid conflation config",
            LocalStreamConfig {
                conflation: Some(bad_conflation),
                ..base_local(19)
            },
        ),
    ];

    for (label, local) in cases {
        let mut via_declare = EmbeddedDriver::new().unwrap();
        let mut via_add = EmbeddedDriver::new().unwrap();

        let stream_cfg = local.try_into_stream_config().unwrap();
        let err_declare = via_declare.declare_stream(local).unwrap_err();
        let err_add = via_add.add_stream(stream_cfg).unwrap_err();
        assert_eq!(err_declare, err_add, "mismatch for {label}");
        assert_eq!(via_declare.streams.len(), 0, "state leaked for {label}");
        assert_eq!(
            error_records(&via_declare).len(),
            1,
            "not logged for {label}"
        );
    }

    // Duplicate before quota precedence matches add_stream.
    let mut via_declare = EmbeddedDriver::with_config(DriverConfig {
        max_streams: 1,
        ..DriverConfig::default()
    })
    .unwrap();
    let mut via_add = EmbeddedDriver::with_config(DriverConfig {
        max_streams: 1,
        ..DriverConfig::default()
    })
    .unwrap();
    let first = base_local(20);
    let _ = via_declare.declare_stream(first).unwrap();
    let _ = via_add
        .add_stream(first.try_into_stream_config().unwrap())
        .unwrap();
    assert_eq!(
        via_declare.declare_stream(first).unwrap_err(),
        via_add
            .add_stream(first.try_into_stream_config().unwrap())
            .unwrap_err()
    );
    let second = base_local(21);
    assert_eq!(
        via_declare.declare_stream(second).unwrap_err(),
        via_add
            .add_stream(second.try_into_stream_config().unwrap())
            .unwrap_err()
    );

    // StreamTooLarge matches add_stream.
    let mut cap_declare = EmbeddedDriver::with_config(DriverConfig {
        max_stream_bytes: Some(min_bytes),
        ..DriverConfig::default()
    })
    .unwrap();
    let mut cap_add = EmbeddedDriver::with_config(DriverConfig {
        max_stream_bytes: Some(min_bytes),
        ..DriverConfig::default()
    })
    .unwrap();
    let large = LocalStreamConfig {
        term_length: MIN_TERM_LENGTH * 2,
        max_reserved: (MIN_TERM_LENGTH * 2) / 8,
        ..base_local(22)
    };
    assert_eq!(
        cap_declare.declare_stream(large).unwrap_err(),
        cap_add
            .add_stream(large.try_into_stream_config().unwrap())
            .unwrap_err()
    );
}

#[test]
fn declared_stream_matches_add_stream_max_message_length() {
    let mut driver = EmbeddedDriver::new().unwrap();
    let local = base_local(30);
    let h_declare = driver.declare_stream(local).unwrap();
    let h_add = driver.add_stream(base_stream(31)).unwrap();

    let pub_declare = driver.publication(h_declare).unwrap();
    let pub_add = driver.publication(h_add).unwrap();
    assert_eq!(
        pub_declare.max_message_length(),
        pub_add.max_message_length()
    );
}
