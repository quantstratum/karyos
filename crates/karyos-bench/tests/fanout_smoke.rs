// SPDX-License-Identifier: Apache-2.0

//! The fan-out benchmark in a short run of each kind (karyos#1702). Nothing here
//! depends on how long a run took or on a quiet host: other tests run beside these.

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
    for figure in [outcome.copy, outcome.backend, outcome.spread, outcome.last] {
        assert!(figure.is_some(), "{config}");
    }
    assert!(outcome.sender <= outcome.sender_whole, "{config}");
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
            // One copy is its own first and last one.
            assert!(destinations > 1 || outcome.spread.unwrap().max == 0);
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
    let line = outcome.line(&labels, 1);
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
    let config = cell::Config {
        reads: 2_000,
        read_period_ns: 10_000,
        seed: 1,
        period_ns: 100_000,
        destinations: 64,
        changed: 64,
    };
    for (period_ns, destinations, changed) in [
        (0, 0, 0),
        (1_000, 0, 0),
        (0, 64, 64),
        (100_000, 64, 0),
        (100_000, 64, 1),
        (100_000, 64, 64),
    ] {
        let config = cell::Config {
            period_ns,
            destinations,
            changed,
            ..config
        };
        let outcome = cell::run(config).unwrap();
        let tally = outcome.tally;
        assert_eq!(
            tally.after_retries + tally.without_value,
            tally.first_in_progress + tally.first_changed + tally.first_untold
        );
        // How many were made, and whether anything was published meanwhile, is up to
        // the scheduler of the host.
        assert_eq!(outcome.completed + outcome.skipped, config.reads);
        if period_ns > 0 {
            let writes = outcome.published + outcome.skipped_writes;
            assert_eq!(writes, outcome.window_ns.div_ceil(period_ns));
            assert_eq!(writes, outcome.scheduled_writes);
        }
        assert!(outcome.late_writes <= outcome.published);
        assert_eq!(outcome.snapshot.is_some(), outcome.with_value() > 0);
        assert_eq!(outcome.rows.is_some(), outcome.with_value() > 0);
        assert!(tally.gave_up <= tally.without_value && tally.without_value <= outcome.completed);
        let line = outcome.line(&Labels::detect());
        assert_eq!(field(&line, "attempts"), Some("8"), "{line}");
        assert_eq!(field(&line, "commit"), Some(COMMIT), "{line}");
        assert!(outcome.to_string().contains(cell::LIMITS));
    }
    for bad in [
        cell::Config { reads: 0, ..config },
        cell::Config {
            read_period_ns: 0,
            ..config
        },
        cell::Config {
            changed: 65,
            ..config
        },
    ] {
        assert!(cell::run(bad).is_err(), "{bad:?}");
    }
}
