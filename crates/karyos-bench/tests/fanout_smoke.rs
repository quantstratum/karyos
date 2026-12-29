// SPDX-License-Identifier: Apache-2.0

//! The fan-out benchmark in a short run of each kind (karyos#1702). No time is
//! asserted, nor that the host was quiet: other tests run beside these.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use karyos_bench::env::Labels;
use karyos_bench::fanout::{COMMIT, Config, Kind, LIMITS, Outcome, cell, run};
use karyos_bench::report::field;

#[cfg(feature = "alloc-count")]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;

fn short(kind: Kind, destinations: usize) -> Config {
    Config {
        messages: 300,
        warmup: 30,
        ..Config::new(kind, destinations)
    }
}

/// Every message once to every destination, and nothing else counted as a copy.
fn whole(config: &Config) -> Outcome {
    let outcome = run(config).unwrap_or_else(|cause| panic!("{config}: {cause}"));
    assert_eq!(outcome.faults, Vec::<String>::new(), "{config}");
    let messages = config.messages + config.warmup;
    let destinations = u64::try_from(config.destinations).unwrap();
    assert_eq!(outcome.copies, messages * destinations, "{config}");
    let (copy, backend) = (outcome.copy.unwrap(), outcome.backend.unwrap());
    assert!(backend.p50 <= copy.max, "{config}");
    assert!(outcome.sender.unwrap() > 0, "{config}");
    // Too short to count, and the record says so.
    assert!(!outcome.counts(), "{config}");
    outcome
}

#[test]
fn every_destination_gets_every_message_once() {
    for destinations in [1, 4] {
        for rate in [Some(2_000), None] {
            let config = Config {
                rate,
                ..short(Kind::Fanout, destinations)
            };
            let outcome = whole(&config);
            assert_eq!(outcome.close, None);
            assert_eq!(
                outcome.spread.unwrap().max == 0,
                destinations == 1,
                "{config}"
            );
        }
    }
}

/// One sender driver holds 64 destinations, the most that a driver takes, each a
/// receiver driver of its own.
#[test]
fn one_driver_serves_sixty_four_destinations() {
    let _ = whole(&Config {
        messages: 100,
        warmup: 10,
        rate: Some(500),
        ..Config::new(Kind::Fanout, 64)
    });
}

#[test]
fn one_receiver_without_a_list_runs_with_and_without_a_guard() {
    assert_eq!(whole(&short(Kind::Plain, 1)).close, None);
    let close = whole(&short(Kind::Guarded, 1)).close.unwrap();
    assert!(close.queued > 0, "{close:?}");
    assert!(close.applied <= close.effective, "{close:?}");
    assert_eq!(close.late, 0, "{close:?}");
}

/// A record says what the run was and that it decides nothing.
#[test]
fn a_record_can_be_read_back() {
    let labels = Labels::detect();
    let outcome = whole(&short(Kind::Guarded, 1));
    let line = outcome.line(&labels);
    for (name, value) in [
        ("kind", "guarded"),
        ("destinations", "1"),
        ("rate", "2000"),
        ("decides_a_target", "false"),
        ("copies", "330"),
        ("commit", COMMIT),
        ("run", &outcome.run),
    ] {
        assert_eq!(field(&line, name), Some(value), "{line}");
    }
    assert_eq!(
        field(&line, "copy_p50_ps"),
        Some(outcome.copy.unwrap().p50.to_string().as_str())
    );
    assert_eq!(
        field(&line, "counts"),
        Some(outcome.counts().to_string().as_str())
    );
    assert!(outcome.text(&labels).contains(LIMITS));
}

#[test]
fn the_cell_is_read_whole_or_not_at_all() {
    for period_ns in [0, 1_000] {
        let config = cell::Config {
            reads: 20_000,
            period_ns,
        };
        let outcome = cell::run(config).unwrap();
        assert!(outcome.after_retries + outcome.without_value <= config.reads);
        let line = outcome.line(&Labels::detect());
        assert_eq!(field(&line, "attempts"), Some("8"), "{line}");
    }
    assert!(
        cell::run(cell::Config {
            reads: 0,
            period_ns: 0
        })
        .is_err()
    );
}
