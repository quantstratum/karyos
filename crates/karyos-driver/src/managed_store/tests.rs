#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::*;
use crate::embedded::EmbeddedDriver;
use crate::managed::Durable;

/// An in-memory state directory, shared between handles, as a restart
/// finds it.
#[derive(Debug, Clone, Default)]
struct Mem {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    fail_writes: Arc<Mutex<bool>>,
}

impl Files for Mem {
    fn names(&self) -> Result<Vec<String>, FileError> {
        Ok(self.files.lock().unwrap().keys().cloned().collect())
    }

    fn read(&self, name: &str, buf: &mut [u8]) -> Result<usize, FileError> {
        let files = self.files.lock().unwrap();
        let bytes = files.get(name).ok_or(FileError::NotFound)?;
        if bytes.len() >= buf.len() {
            return Err(FileError::Refused);
        }
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(bytes.len())
    }

    fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), FileError> {
        if *self.fail_writes.lock().unwrap() {
            return Err(FileError::Refused);
        }
        self.files
            .lock()
            .unwrap()
            .insert(name.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn lock(&self) -> Result<(), FileError> {
        Ok(())
    }
}

#[test]
fn a_state_reads_back_as_stored_and_a_missing_one_is_none() {
    let mem = Mem::default();
    let mut store = ManagedFiles::new(mem.clone());
    assert_eq!(store.load("g").unwrap(), None);
    let durable = Durable {
        disabled: true,
        breaches: vec![(7, 100), (u128::MAX, 0)],
        pending: vec![(3, 5, 9)],
        pending_dropped: 4,
    };
    store.store("g", &durable).unwrap();
    assert_eq!(ManagedFiles::new(mem).load("g").unwrap(), Some(durable));
}

#[test]
fn a_malformed_or_oversized_state_is_unreadable_never_empty() {
    let mem = Mem::default();
    let store = ManagedFiles::new(mem.clone());
    let name = file_name("g").unwrap();
    for text in [
        "",
        "karyos-managed-guard-v0\ndisabled=0\n",
        "karyos-managed-guard-v2\ndisabled=2\n",
        "karyos-managed-guard-v2\ndisabled=0\n",
        "karyos-managed-guard-v1\ndisabled=0\ndropped=0\n",
        "karyos-managed-guard-v2\ndisabled=0\ndropped=x\n",
        "karyos-managed-guard-v2\ndisabled=0\ndropped=0",
        "karyos-managed-guard-v2\ndisabled=0\ndropped=0\nbreach=1:2\n",
        "karyos-managed-guard-v2\ndisabled=0\ndropped=0\npending=1:2\n",
        "karyos-managed-guard-v2\ndisabled=0\ndropped=0\n\nextra",
        "karyos-managed-guard-v2\ndisabled=0\ndropped=0\nother=1\n",
    ] {
        mem.files
            .lock()
            .unwrap()
            .insert(name.clone(), text.as_bytes().to_vec());
        assert_eq!(store.load("g"), Err(MarkError::Unreadable), "{text:?}");
    }
    mem.files
        .lock()
        .unwrap()
        .insert(name, vec![b'x'; MAX_BYTES]);
    assert_eq!(store.load("g"), Err(MarkError::Unreadable));
    assert_eq!(
        store.load(&"n".repeat(MAX_NAME + 1)),
        Err(MarkError::Unreadable)
    );
}

/// The widest state that a guard keeps, every number with all its digits, is
/// stored and reads back. A close can concern twice the default live senders.
#[test]
fn the_widest_state_fits_its_file() {
    use crate::managed::{HISTORY_KEPT, PENDING_KEPT};

    let durable = Durable {
        disabled: true,
        breaches: vec![(u128::MAX, u64::MAX); HISTORY_KEPT],
        pending: vec![(u64::MAX, u64::MAX, u64::MAX); PENDING_KEPT],
        pending_dropped: u64::MAX,
    };
    assert_eq!(PENDING_KEPT, 128);
    assert_eq!(render(&durable).len(), 24_768);
    let mut store = ManagedFiles::new(Mem::default());
    store.store("g", &durable).unwrap();
    assert_eq!(store.load("g").unwrap(), Some(durable));
}

/// The files of earlier builds are read: the first format has no count of the
/// senders dropped, and the second one does.
#[test]
fn the_files_of_earlier_builds_are_read() {
    let mem = Mem::default();
    let boot = "000000000000000000000000000000ab";
    for (format, dropped, pending_dropped) in [("v1", "", 0), ("v2", "dropped=6\n", 6)] {
        let text = format!(
            "karyos-managed-guard-{format}\ndisabled=1\n{dropped}\
             breach={boot}:10\npending=4:3:77\npending=5:3:78\n"
        );
        let name = file_name("g").unwrap();
        mem.files.lock().unwrap().insert(name, text.into_bytes());
        let read = ManagedFiles::new(mem.clone()).load("g").unwrap();
        let expected = Durable {
            disabled: true,
            breaches: vec![(0xab, 10)],
            pending: vec![(4, 3, 77), (5, 3, 78)],
            pending_dropped,
        };
        assert_eq!(read, Some(expected), "{format}");
    }
}

static HOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn host() -> u64 {
    HOST.load(std::sync::atomic::Ordering::Relaxed)
}

fn new_driver() -> EmbeddedDriver {
    let mut driver = EmbeddedDriver::new().unwrap();
    driver.set_host_clock(host);
    driver
}

/// karyos#683 (design §§4, 7): a restarted driver restores each managed
/// guard's disabled flag, places a breach read on another boot at its
/// start time, and reports the senders pending on an earlier run's close
/// unresolved; the state survives because it is stored as it changes.
#[test]
fn a_restarted_driver_keeps_the_disabled_flag_the_breaches_and_the_pending_senders() {
    HOST.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mem = Mem::default();
    ManagedFiles::new(mem.clone())
        .store(
            "g",
            &Durable {
                disabled: true,
                breaches: vec![(0xfeed, 10)],
                pending: vec![(4, 3, 77)],
                pending_dropped: 6,
            },
        )
        .unwrap();
    let mut driver = new_driver();
    driver.boot = 0xbeef;
    driver.set_managed_store(Box::new(ManagedFiles::new(mem.clone())));
    let guard = driver.add_managed_guard("g").unwrap();
    let report = driver.managed_loss_report(guard).unwrap();
    assert!(report.disabled);
    assert_eq!(
        report.retained,
        [1_000],
        "another boot's t1 is placed at now"
    );
    assert_eq!(report.pending.len(), 1);
    assert!(report.pending[0].pending.restored);
    assert_eq!(
        (
            report.pending[0].pending.sender,
            report.pending[0].pending.epoch
        ),
        (4, 3)
    );
    // Stored again under this boot: a second restart on it keeps the t1.
    let stored = ManagedFiles::new(mem).load("g").unwrap().unwrap();
    assert_eq!(stored.breaches, [(0xbeef, 1_000)]);
    assert!(stored.disabled);
    assert_eq!(stored.pending_dropped, 6, "dropped pending senders survive");
    assert_eq!(report.pending_dropped, 6);
}

/// karyos#1346 (#1348 review): a host that cannot state its boot (0,
/// which is also every run under Miri) compares no stored breach, not
/// even one an earlier run stored under 0: its `t1` is placed at the
/// start time, the fail-closed reading, and never read as a time of this
/// boot's clock.
#[test]
fn an_unknown_boot_compares_no_breach_not_even_one_stored_under_it() {
    HOST.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mem = Mem::default();
    ManagedFiles::new(mem.clone())
        .store(
            "g",
            &Durable {
                breaches: vec![(0, 10)],
                ..Durable::default()
            },
        )
        .unwrap();
    let mut driver = new_driver();
    driver.boot = 0;
    driver.set_managed_store(Box::new(ManagedFiles::new(mem.clone())));
    let guard = driver.add_managed_guard("g").unwrap();
    let report = driver.managed_loss_report(guard).unwrap();
    assert!(!report.disabled);
    assert_eq!(
        report.retained,
        [1_000],
        "an unknown boot's t1 is placed at now"
    );
    let stored = ManagedFiles::new(mem).load("g").unwrap().unwrap();
    assert_eq!(stored.breaches, [(0, 1_000)]);
}

/// karyos#683 (design §4): a state it cannot read disables every managed
/// guard, as does a store that fails; neither is taken as empty.
#[test]
fn an_unreadable_or_unwritable_state_disables_every_managed_guard() {
    HOST.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mem = Mem::default();
    mem.files
        .lock()
        .unwrap()
        .insert(file_name("bad").unwrap(), b"not a state".to_vec());
    let mut driver = new_driver();
    let other = driver.add_managed_guard("other").unwrap();
    driver.set_managed_store(Box::new(ManagedFiles::new(mem.clone())));
    assert!(!driver.managed_loss_report(other).unwrap().disabled);
    let bad = driver.add_managed_guard("bad").unwrap();
    for guard in [other, bad] {
        assert!(driver.managed_loss_report(guard).unwrap().disabled);
    }

    let mem = Mem::default();
    *mem.fail_writes.lock().unwrap() = true;
    let mut driver = new_driver();
    let guard = driver.add_managed_guard("g").unwrap();
    driver.set_managed_store(Box::new(ManagedFiles::new(mem)));
    assert!(!driver.managed_loss_report(guard).unwrap().disabled);
    // A breach within every bound: only its store fails.
    driver
        .guards
        .lease(guard)
        .unwrap()
        .report_breach(karyos_sys::guard_lease::Breach {
            t0: 990,
            t1: 995,
            cutoff: 2_000,
        });
    let _ = driver.do_work().unwrap();
    assert!(driver.managed_loss_report(guard).unwrap().disabled);
}

static OVERRUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn overrun_host() -> u64 {
    OVERRUN.load(std::sync::atomic::Ordering::Relaxed)
}

/// karyos#683 (design §§3, 7): a duty pass later than `θ` after the
/// previous one is a `cutoff_overrun`, counted with by how much; a latch
/// that closes the word keeps its registered sender pending until the
/// sender applies the close with nothing in flight; the loss report
/// carries the latch, the pending interval and the overruns.
#[test]
fn the_duty_counts_overruns_and_resolves_an_outstanding_close() {
    use karyos_sys::applied_epoch::Applied;
    use karyos_sys::frame::Lane;
    let set = |at: u64| OVERRUN.store(at, std::sync::atomic::Ordering::Relaxed);
    set(1_000);
    let mut driver = new_driver();
    driver.set_host_clock(overrun_host);
    driver.config.guard_cutoff_slack = 100;
    let guard = driver.add_managed_guard("g").unwrap();
    let (_, cell) = driver.register_guard_sender(guard).unwrap();
    let _ = driver.do_work().unwrap();
    set(1_050);
    let _ = driver.do_work().unwrap();
    assert_eq!(driver.managed_overruns().count, 0);
    set(1_400);
    let _ = driver.do_work().unwrap();
    let overruns = driver.managed_overruns();
    assert_eq!((overruns.count, overruns.last, overruns.max), (1, 250, 250));

    // Open it, then an attach latches it: the close is outstanding.
    let open = |driver: &mut EmbeddedDriver| {
        use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedRequest};
        let id = |sequence| ManagedId {
            session: 1,
            sequence,
        };
        let view = driver
            .managed_guard(guard, id(1), ManagedRequest::Read)
            .unwrap()
            .1;
        for (sequence, command) in [
            ManagedCommand::RecoveryCutoff {
                generation: view.generation,
                token: 1 << 63 | 1,
                until: u64::MAX >> 1,
                grant: 1,
            },
            ManagedCommand::RecoveryReopen {
                word: view.word,
                generation: view.generation,
                token: 1 << 63 | 1,
            },
        ]
        .into_iter()
        .enumerate()
        {
            let _ = driver
                .managed_guard(
                    guard,
                    id(2 + sequence as u64),
                    ManagedRequest::Command(command),
                )
                .unwrap();
        }
    };
    open(&mut driver);
    assert!(driver.guard_state(guard).unwrap().open);
    driver.attach_managed();
    let closed = driver.guard_state(guard).unwrap().epoch;
    let report = driver.managed_loss_report(guard).unwrap();
    assert!(report.latched);
    assert_eq!(report.latched_at, Some(1_400));
    assert_eq!(report.pending.len(), 1);
    assert_eq!(report.pending[0].pending.epoch, closed);
    assert_eq!(report.overruns, overruns);
    assert_eq!(
        report.resolution.map(|resolution| resolution.token),
        Some(1 << 63 | 1)
    );
    // Applied with work in flight: still pending.
    cell.publish(Applied {
        epoch: closed,
        positions: [0; Lane::COUNT as usize],
        in_flight: 1,
    });
    set(1_410);
    let _ = driver.do_work().unwrap();
    assert_eq!(driver.managed_loss_report(guard).unwrap().pending.len(), 1);
    // Applied, nothing in flight: resolved.
    cell.publish(Applied {
        epoch: closed,
        positions: [0; Lane::COUNT as usize],
        in_flight: 0,
    });
    set(1_420);
    let _ = driver.do_work().unwrap();
    assert!(
        driver
            .managed_loss_report(guard)
            .unwrap()
            .pending
            .is_empty()
    );
}

static REVIEW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn review_host() -> u64 {
    REVIEW.load(std::sync::atomic::Ordering::Relaxed)
}

/// Opens `guard` through a recovery under `token`, a cutoff far ahead.
fn open_managed(driver: &mut EmbeddedDriver, guard: crate::guards::GuardHandle, token: u64) {
    use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};
    let id = |sequence| ManagedId {
        session: 9,
        sequence,
    };
    let view = driver
        .managed_guard(guard, id(token), ManagedRequest::Read)
        .unwrap()
        .1;
    for command in [
        ManagedCommand::RecoveryCutoff {
            generation: view.generation,
            token,
            until: u64::MAX >> 1,
            grant: token,
        },
        ManagedCommand::RecoveryReopen {
            word: view.word,
            generation: view.generation,
            token,
        },
    ] {
        let (outcome, _) = driver
            .managed_guard(guard, id(token), ManagedRequest::Command(command))
            .unwrap();
        assert_eq!(outcome, ManagedOutcome::Applied);
    }
    assert!(driver.guard_state(guard).unwrap().open);
}

/// A driver on the review clock with a store over `mem`, and one managed
/// guard `g`, open.
fn open_driver(mem: &Mem) -> (EmbeddedDriver, crate::guards::GuardHandle) {
    REVIEW.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mut driver = new_driver();
    driver.set_host_clock(review_host);
    driver.set_managed_store(Box::new(ManagedFiles::new(mem.clone())));
    let guard = driver.add_managed_guard("g").unwrap();
    open_managed(&mut driver, guard, 1 << 63 | 1);
    (driver, guard)
}

/// Closes `guard` over the control path, as a remote agent's `Close`.
fn remote_close(driver: &mut EmbeddedDriver, guard: crate::guards::GuardHandle) -> u64 {
    use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedRequest, RequestId};
    let word = driver.guard_state(guard).unwrap().epoch;
    let _ = driver.managed_command(
        1,
        RequestId {
            client: 1,
            sequence: 1,
        },
        guard.id(),
        ManagedId {
            session: 9,
            sequence: 50,
        },
        ManagedRequest::Command(ManagedCommand::Close { word }),
    );
    driver.guard_state(guard).unwrap().epoch
}

/// The pending senders stored for `g`, by sender and epoch.
fn stored_pending(mem: &Mem) -> Vec<(u64, u64)> {
    ManagedFiles::new(mem.clone())
        .load("g")
        .unwrap()
        .unwrap()
        .pending
        .iter()
        .map(|(sender, epoch, _)| (*sender, *epoch))
        .collect()
}

/// #1322 review, point 4: a close over the control path is durable
/// before its answer, not only at the next duty pass.
#[test]
fn a_remote_close_is_durable_before_its_answer() {
    let mem = Mem::default();
    let (mut driver, guard) = open_driver(&mem);
    let (sender, _cell) = driver.register_guard_sender(guard).unwrap();
    let closed = remote_close(&mut driver, guard);
    assert_eq!(stored_pending(&mem), [(sender.get(), closed)]);
}

/// #1322 review, point 6: a sender that applied the close with nothing in
/// flight and then deregisters is resolved, not left pending.
#[test]
fn a_sender_that_applied_the_close_and_deregisters_is_resolved() {
    use karyos_sys::applied_epoch::Applied;
    use karyos_sys::frame::Lane;
    let mem = Mem::default();
    let (mut driver, guard) = open_driver(&mem);
    let (sender, cell) = driver.register_guard_sender(guard).unwrap();
    let closed = remote_close(&mut driver, guard);
    cell.publish(Applied {
        epoch: closed,
        positions: [0; Lane::COUNT as usize],
        in_flight: 0,
    });
    driver.deregister_guard_sender(sender).unwrap();
    assert!(
        driver
            .managed_loss_report(guard)
            .unwrap()
            .pending
            .is_empty()
    );
    assert!(stored_pending(&mem).is_empty());
}

/// #1322 review, point 1: a store that fails latches every managed guard
/// as well as disabling it, so no open word keeps exposing: here the only
/// trigger is a close of another guard whose outstanding close cannot be
/// stored.
#[test]
fn a_failed_store_latches_every_managed_guard() {
    let mem = Mem::default();
    let (mut driver, guard) = open_driver(&mem);
    let other = driver.add_managed_guard("other").unwrap();
    open_managed(&mut driver, other, 1 << 63 | 2);
    let _ = driver.register_guard_sender(guard).unwrap();
    *mem.fail_writes.lock().unwrap() = true;
    let _ = remote_close(&mut driver, guard);
    let report = driver.managed_loss_report(other).unwrap();
    assert!(report.disabled && report.latched);
    assert!(!driver.guard_state(other).unwrap().open);
}

/// #1322 review, point 2: the disable holds for a managed guard added
/// after it.
#[test]
fn a_disable_holds_for_a_managed_guard_added_later() {
    let mem = Mem::default();
    let (mut driver, _guard) = open_driver(&mem);
    driver.disable_managed_route(crate::managed::DisableCause::Store, 1_000);
    let later = driver.add_managed_guard("later").unwrap();
    assert!(driver.managed_loss_report(later).unwrap().disabled);
}

/// #1322 re-review, point 1: a disable with no new breach (a restored
/// history already at `N`) latches every managed guard too, so a guard
/// recovered before it does not stay open.
#[test]
fn a_disable_without_a_new_breach_latches_every_managed_guard() {
    let mem = Mem::default();
    let boot = 0xabc;
    ManagedFiles::new(mem.clone())
        .store(
            "g",
            &Durable {
                breaches: vec![(boot, 990), (boot, 991), (boot, 992)],
                ..Durable::default()
            },
        )
        .unwrap();
    REVIEW.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mut driver = new_driver();
    driver.set_host_clock(review_host);
    driver.boot = boot;
    driver.set_managed_store(Box::new(ManagedFiles::new(mem)));
    let guard = driver.add_managed_guard("g").unwrap();
    open_managed(&mut driver, guard, 1 << 63 | 3);
    let _ = driver.do_work().unwrap();
    let report = driver.managed_loss_report(guard).unwrap();
    assert!(report.disabled && report.latched, "{report:?}");
    assert!(!driver.guard_state(guard).unwrap().open);
}

/// #1322 re-review, point 2: a state stored disabled disables the route:
/// an open managed guard is latched, and one added later starts disabled.
#[test]
fn a_restored_disable_is_the_routes() {
    let mem = Mem::default();
    ManagedFiles::new(mem.clone())
        .store(
            "g",
            &Durable {
                disabled: true,
                ..Durable::default()
            },
        )
        .unwrap();
    REVIEW.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mut driver = new_driver();
    driver.set_host_clock(review_host);
    driver.set_managed_store(Box::new(ManagedFiles::new(mem)));
    let other = driver.add_managed_guard("other").unwrap();
    open_managed(&mut driver, other, 1 << 63 | 4);
    let _ = driver.add_managed_guard("g").unwrap();
    let report = driver.managed_loss_report(other).unwrap();
    assert!(report.disabled && report.latched, "{report:?}");
    assert!(!driver.guard_state(other).unwrap().open);
    let later = driver.add_managed_guard("later").unwrap();
    assert!(driver.managed_loss_report(later).unwrap().disabled);
}

/// karyos#683 (#1322 review, structural): every cause of a route disable
/// goes through `disable_managed_route`. For each cause, an open managed
/// guard ends disabled, latched and closed; the cause is counted; a guard
/// added after it starts disabled; and, where the store works, the
/// disabled flag is durable.
#[test]
fn every_cause_of_a_disable_latches_and_counts() {
    use crate::managed::RouteDisables;
    let causes: [(&str, RouteDisables); 4] = [
        (
            "breaches",
            RouteDisables {
                breaches: 1,
                ..RouteDisables::default()
            },
        ),
        (
            "store",
            RouteDisables {
                store: 1,
                ..RouteDisables::default()
            },
        ),
        (
            "unreadable",
            RouteDisables {
                unreadable: 1,
                ..RouteDisables::default()
            },
        ),
        (
            "restored",
            RouteDisables {
                restored: 1,
                ..RouteDisables::default()
            },
        ),
    ];
    for (cause, counted) in causes {
        let mem = Mem::default();
        let (mut driver, guard) = open_driver(&mem);
        match cause {
            "breaches" => {
                driver.config.managed_breach_limit = 1;
                driver.guards.lease(guard).unwrap().report_breach(
                    karyos_sys::guard_lease::Breach {
                        t0: 990,
                        t1: 995,
                        cutoff: u64::MAX >> 1,
                    },
                );
                let _ = driver.do_work().unwrap();
            }
            "store" => {
                *mem.fail_writes.lock().unwrap() = true;
                let _ = driver.register_guard_sender(guard).unwrap();
                let _ = remote_close(&mut driver, guard);
            }
            "unreadable" => {
                mem.files
                    .lock()
                    .unwrap()
                    .insert(file_name("bad").unwrap(), b"not a state".to_vec());
                let _ = driver.add_managed_guard("bad").unwrap();
            }
            _ => {
                ManagedFiles::new(mem.clone())
                    .store(
                        "stored",
                        &Durable {
                            disabled: true,
                            ..Durable::default()
                        },
                    )
                    .unwrap();
                let _ = driver.add_managed_guard("stored").unwrap();
            }
        }
        let report = driver.managed_loss_report(guard).unwrap();
        assert!(report.disabled && report.latched, "{cause}: {report:?}");
        assert!(!driver.guard_state(guard).unwrap().open, "{cause}");
        assert_eq!(driver.managed_route_disables(), counted, "{cause}");
        let later = driver.add_managed_guard("later").unwrap();
        assert!(
            driver.managed_loss_report(later).unwrap().disabled,
            "{cause}"
        );
        if cause != "store" {
            let stored = ManagedFiles::new(mem.clone()).load("g").unwrap().unwrap();
            assert!(stored.disabled, "{cause}: the flag is durable");
        }
    }
}

/// karyos#683 (#1326 review): a state written before the dropped pending
/// senders were stored (format v1, no `dropped=` line) still loads, with
/// none dropped, rather than disabling the route as unreadable.
#[test]
fn a_state_from_an_earlier_build_loads_with_none_dropped() {
    let mem = Mem::default();
    let store = ManagedFiles::new(mem.clone());
    let name = file_name("g").unwrap();
    let boot = format!("{:032x}", 7_u128);
    let text = format!("karyos-managed-guard-v1\ndisabled=1\nbreach={boot}:100\npending=3:5:9\n");
    mem.files.lock().unwrap().insert(name, text.into_bytes());
    assert_eq!(
        store.load("g").unwrap(),
        Some(Durable {
            disabled: true,
            breaches: vec![(7, 100)],
            pending: vec![(3, 5, 9)],
            pending_dropped: 0,
        })
    );
}

/// karyos#683 (#1326 review): a route disabled once stores the flag on
/// every managed guard; restoring them after a restart counts one
/// restored disable, not one per guard.
#[test]
fn restoring_a_disabled_route_counts_one_disable() {
    let mem = Mem::default();
    let mut files = ManagedFiles::new(mem.clone());
    for name in ["g", "h", "i"] {
        files
            .store(
                name,
                &Durable {
                    disabled: true,
                    ..Durable::default()
                },
            )
            .unwrap();
    }
    REVIEW.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mut driver = new_driver();
    driver.set_host_clock(review_host);
    let _ = driver.add_managed_guard("g").unwrap();
    let _ = driver.add_managed_guard("h").unwrap();
    driver.set_managed_store(Box::new(ManagedFiles::new(mem.clone())));
    let _ = driver.add_managed_guard("i").unwrap();
    assert_eq!(
        driver.managed_route_disables(),
        crate::managed::RouteDisables {
            restored: 1,
            ..crate::managed::RouteDisables::default()
        }
    );
}

/// karyos#1346: a boot id's text is its 32 hexadecimal digits as a
/// number, in the form Linux's file has (the UUID's hyphens and a
/// trailing newline) and bare, as a stored breach states it.
#[test]
fn a_boot_ids_text_is_its_32_hex_digits_as_a_number() {
    let number = 0x6b1d_3f2e_8c4a_4f0b_9d7e_1a2b_3c4d_5e6f_u128;
    assert_eq!(
        parse_boot_id("6b1d3f2e-8c4a-4f0b-9d7e-1a2b3c4d5e6f\n"),
        Some(number)
    );
    assert_eq!(
        parse_boot_id("6b1d3f2e8c4a4f0b9d7e1a2b3c4d5e6f"),
        Some(number)
    );
    assert_eq!(
        parse_boot_id("6B1D3F2E-8C4A-4F0B-9D7E-1A2B3C4D5E6F"),
        Some(number)
    );
    assert_eq!(
        parse_boot_id("ffffffff-ffff-ffff-ffff-ffffffffffff\n"),
        Some(u128::MAX)
    );
    // A hyphen is skipped wherever it is, not only where a UUID has one.
    assert_eq!(
        parse_boot_id("6-b-1-d3f2e8c4a4f0b9d7e1a2b3c4d5e6f----"),
        Some(number)
    );
}

/// karyos#1346: text that is not a boot id states none, so the host's
/// boot is unknown (0) and never compares with a stored one.
#[test]
fn text_that_is_not_a_boot_id_states_none() {
    for text in [
        "",
        "\n",
        "6b1d3f2e-8c4a-4f0b-9d7e-1a2b3c4d5e6",
        "6b1d3f2e-8c4a-4f0b-9d7e-1a2b3c4d5e6f0",
        "6b1d3f2e-8c4a-4f0b-9d7e-1a2b3c4d5e6g",
        "6b1d3f2e 8c4a 4f0b 9d7e 1a2b3c4d5e6f",
        // A sign is not a digit, though `from_str_radix` would take it.
        "+b1d3f2e8c4a4f0b9d7e1a2b3c4d5e6f",
        "+6b1d3f2e8c4a4f0b9d7e1a2b3c4d5e6f",
    ] {
        assert_eq!(parse_boot_id(text), None, "{text:?}");
    }
}

/// karyos#1346: the host's boot id is its file's number where the file
/// can be read, which on Linux it can, and 0 (unknown) where it cannot.
/// Under Miri it is 0 without a read: isolation would end the process at
/// the `open`, so reaching the assertion there is the check.
#[test]
fn the_hosts_boot_id_is_its_files_number_and_unknown_without_one() {
    let boot = boot_id();
    if cfg!(miri) {
        assert_eq!(boot, 0);
        return;
    }
    let stated = std::fs::read_to_string(BOOT_ID_PATH)
        .ok()
        .and_then(|text| parse_boot_id(&text));
    assert_eq!(boot, stated.unwrap_or(0));
    if cfg!(target_os = "linux") {
        assert!(stated.is_some(), "Linux states a boot id");
        assert_ne!(boot, 0);
    }
}

/// A driver that stores in `mem`, with as many active network `publications` behind the
/// open managed guard `g`.
#[cfg(target_os = "linux")]
fn network_driver(
    mem: &Mem,
    threading: crate::agents::ThreadingMode,
    publications: i32,
) -> (EmbeddedDriver, crate::guards::GuardHandle) {
    use karyos_protocol::channel::{Destination, Interface, Security, UdpConfig};
    use karyos_sys::log_buffer::{LogBufferConfig, LossPolicy, PublicationMode};
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};

    use crate::embedded::{AggregateConfig, DriverConfig, StreamConfig};
    use crate::net::{NetworkConfig, NetworkGuard, NetworkPublicationState};

    REVIEW.store(1_000, std::sync::atomic::Ordering::Relaxed);
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    driver.set_host_clock(review_host);
    driver.set_managed_store(Box::new(ManagedFiles::new(mem.clone())));
    let guard = driver.add_managed_guard("g").unwrap();
    open_managed(&mut driver, guard, 1 << 63 | 1);
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let socket = std::net::UdpSocket::bind((loopback, 0)).unwrap();
    let aggregate = |stream_id| AggregateConfig {
        stream: StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 4,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: karyos_sys::term::TermId::new(7),
                lane: karyos_sys::frame::Lane::ZERO,
                session_id: 1,
                stream_id,
                claim_deadline: 100,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: true,
            on_required_loss: LossPolicy::Hold,
            conflation: None,
        },
        quanta: vec![u64::from(DEFAULT_MTU) * 4],
    };
    let channel = UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination: Destination::Unicast(socket.local_addr().unwrap()),
        interface: Some(Interface::Address(loopback)),
        paths: Vec::new(),
        reliable: true,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    };
    let guarded = NetworkGuard {
        guard,
        messages: 2,
        rate: None,
    };
    for stream_id in 10..10 + publications {
        let publication = driver
            .add_guarded_network_publication(aggregate(stream_id), &channel, guarded)
            .unwrap();
        let active = (0..3_000).any(|_| {
            let _ = driver.do_work().unwrap();
            std::thread::sleep(std::time::Duration::from_micros(200));
            driver.network_publication_state(&publication) == Some(NetworkPublicationState::Active)
        });
        assert!(active);
    }
    (driver, guard)
}

/// The sender agent of `driver` fails.
#[cfg(target_os = "linux")]
fn fail_the_sender(driver: &mut EmbeddedDriver) {
    let links = driver.net.as_ref().unwrap().links();
    let panics = |_reply| crate::agents::AgentCommand::Panic;
    links.sender.post(panics).unwrap();
    assert!(driver.do_work().is_err());
}

/// The record of a managed close is history: resolved by a live sender, it stays so when
/// the sender agent fails later. The acknowledgement answers for now, and goes back to
/// not effective (karyos#1758).
#[cfg(target_os = "linux")]
#[test]
fn a_resolved_managed_close_stays_resolved_after_a_failed_agent() {
    let mem = Mem::default();
    let (mut driver, guard) = network_driver(&mem, crate::agents::ThreadingMode::Shared, 1);
    let closed = remote_close(&mut driver, guard);
    assert_eq!(stored_pending(&mem).len(), 1);
    let resolved = (0..3_000).any(|_| {
        let _ = driver.do_work().unwrap();
        std::thread::sleep(std::time::Duration::from_micros(200));
        stored_pending(&mem).is_empty()
    });
    assert!(resolved);
    let effective = |driver: &mut EmbeddedDriver| {
        let ack = driver.close_guard_ack(guard, closed).unwrap();
        assert_eq!(ack.senders.len(), 1, "{ack:?}");
        ack.effective()
    };
    assert_eq!(effective(&mut driver), Some(true));

    fail_the_sender(&mut driver);
    for _ in 0..3 {
        assert!(driver.do_work().is_err());
        assert_eq!(effective(&mut driver), Some(false));
        let report = driver.managed_loss_report(guard).unwrap();
        assert!(report.pending.is_empty(), "{report:?}");
        assert_eq!(stored_pending(&mem), []);
    }
    let _ = driver.close_network().unwrap();
    assert_eq!(effective(&mut driver), Some(true));
    assert_eq!(stored_pending(&mem), []);
}

/// The receiver failed, and then the sender, on its own thread, with a managed close
/// pending on two publications. Both had applied it, but no duty had resolved it before
/// the failure. All of them end before the record is looked at, so none is resolved by
/// the last count of a gate that stopped (karyos#1758).
#[cfg(target_os = "linux")]
#[test]
fn a_failed_sender_ends_all_its_guard_senders_before_a_close_is_resolved() {
    let mem = Mem::default();
    let threading = crate::agents::ThreadingMode::Dedicated;
    let (mut driver, guard) = network_driver(&mem, threading, 2);
    let eventually = |done: &mut dyn FnMut() -> bool| {
        (0..40_000).any(|_| {
            std::thread::sleep(std::time::Duration::from_micros(100));
            done()
        })
    };
    let panics = |_reply| crate::agents::AgentCommand::Panic;
    let links = driver.net.as_ref().unwrap().links();
    links.receiver.post(panics).unwrap();
    assert!(eventually(&mut || driver.do_work().is_err()));
    let closed = remote_close(&mut driver, guard);
    assert_eq!(stored_pending(&mem).len(), 2);
    // No duty from here to the failure: the close is applied, and still pending.
    assert!(eventually(&mut || {
        let ack = driver.close_guard_ack(guard, closed).unwrap();
        assert_eq!(ack.senders.len(), 2, "{ack:?}");
        ack.effective() == Some(true)
    }));
    let net = driver.net.as_ref().unwrap();
    net.links().sender.post(panics).unwrap();
    assert!(eventually(&mut || net.gates_stopped()));

    for _ in 0..3 {
        assert!(driver.do_work().is_err());
        assert_eq!(stored_pending(&mem).len(), 2);
        let ack = driver.close_guard_ack(guard, closed).unwrap();
        assert_eq!(ack.effective(), Some(false), "{ack:?}");
    }
    assert_eq!(driver.net.as_ref().unwrap().guard_release_counts(), (0, 0));
    let shutdown = driver.close_network().unwrap();
    assert_eq!(shutdown.guard_senders_released, 0, "released before");
    assert_eq!(stored_pending(&mem), []);
}

/// The sender agent fails with a managed close pending on its publication. The stop
/// proves the work over, also when it is not the one that releases the sender, and
/// stores that: a restart finds nothing pending (karyos#1758).
#[cfg(target_os = "linux")]
#[test]
fn a_stop_after_a_failed_agent_stores_the_settled_close() {
    let mem = Mem::default();
    let (mut driver, guard) = network_driver(&mem, crate::agents::ThreadingMode::Shared, 1);
    fail_the_sender(&mut driver);
    let closed = remote_close(&mut driver, guard);
    // The duty releases the sender, long before the stop.
    assert!(driver.do_work().is_err());
    let [(_, epoch)] = stored_pending(&mem)[..] else {
        panic!("one sender pending");
    };
    assert_eq!(epoch, closed);

    let shutdown = driver.close_network().unwrap();
    assert_eq!(shutdown.guard_senders_released, 0, "it was released before");
    assert_eq!(shutdown.endpoints_dropped, 0);
    assert_eq!(stored_pending(&mem), []);
    drop(driver);

    let mut restarted = new_driver();
    restarted.set_host_clock(review_host);
    restarted.set_managed_store(Box::new(ManagedFiles::new(mem)));
    let guard = restarted.add_managed_guard("g").unwrap();
    let report = restarted.managed_loss_report(guard).unwrap();
    assert!(report.pending.is_empty(), "{report:?}");
}
