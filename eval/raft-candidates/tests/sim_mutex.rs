// SPDX-License-Identifier: Apache-2.0

//! Regression tests for [`SimMutex`] under [`openraft_rt::Mutex`].
//!
//! Covers `Send` and `Sync` bounds, sole-owner release on normal drop and
//! unwind, cancellation while pending and after wake, cross-thread guard
//! transfer and release, and ordinary borrowing through the trait. Every
//! test is bounded and deterministic with no sleeps so it runs cleanly
//! under both native execution and default Miri.

use std::cell::Cell;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;

use karyos_raft_eval::executor::SimRuntime;
use karyos_raft_eval::executor::channels::SimMutex;
use openraft_rt::{AsyncRuntime, Mutex, OptionalSend, OwnedGuard};

#[derive(Default)]
struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        let _ = self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let _ = self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll_once<F: Future>(fut: Pin<&mut F>, wakes: &Arc<WakeCounter>) -> Poll<F::Output> {
    let waker = Waker::from(Arc::clone(wakes));
    let mut cx = Context::from_waker(&waker);
    fut.poll(&mut cx)
}

struct DropCounter {
    value: u64,
    drops: Arc<AtomicUsize>,
}

impl Drop for DropCounter {
    fn drop(&mut self) {
        let _ = self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

/// Holds through one impl for every type and through a second for a `Sync`
/// one, so `NotSync<_>` resolves only when the type is not `Sync`.
trait NotSync<Marker> {}
struct IsSync;
impl<T> NotSync<()> for T {}
impl<T: Sync> NotSync<IsSync> for T {}

#[test]
fn sim_mutex_and_guards_satisfy_send_and_sync_bounds() {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send_val<T: Send>(_: &T) {}
    fn assert_not_sync<T: NotSync<Marker>, Marker>() {}
    fn assert_guard_send<M, T>()
    where
        M: Mutex<T>,
        T: OptionalSend + 'static,
        for<'a> M::Guard<'a>: Send,
    {
    }
    fn assert_guard_send_sync<M, T>()
    where
        M: Mutex<T>,
        T: OptionalSend + 'static,
        for<'a> M::Guard<'a>: Send + Sync,
    {
    }

    assert_send_sync::<SimMutex<u64>>();
    assert_send_sync::<SimMutex<Cell<u64>>>();
    assert_send_sync::<<SimRuntime as AsyncRuntime>::Mutex<u64>>();
    assert_guard_send_sync::<SimMutex<u64>, u64>();
    assert_guard_send::<SimMutex<Cell<u64>>, Cell<u64>>();
    assert_send_sync::<OwnedGuard<SimMutex<u64>, u64>>();
    assert_send::<OwnedGuard<SimMutex<Cell<u64>>, Cell<u64>>>();

    // A `Cell` guard is `Send` only: sharing it would share the `Cell`. If
    // either guard became `Sync`, both impls of `NotSync` would apply, the
    // inferred marker would be ambiguous and this would not compile.
    assert_not_sync::<<SimMutex<Cell<u64>> as Mutex<Cell<u64>>>::Guard<'static>, _>();
    assert_not_sync::<OwnedGuard<SimMutex<Cell<u64>>, Cell<u64>>, _>();

    let fut = Arc::new(SimMutex::new(0u64)).lock_owned();
    assert_send_val(&fut);
    drop(fut);

    let cell_mutex = SimMutex::new(Cell::new(0u64));
    let cell_lock_fut = cell_mutex.lock();
    assert_send_val(&cell_lock_fut);
    drop(cell_lock_fut);

    let cell_owned_fut = Arc::new(SimMutex::new(Cell::new(0u64))).lock_owned();
    assert_send_val(&cell_owned_fut);
    drop(cell_owned_fut);
}

#[test]
fn lock_owned_sole_owner_normal_drop_drops_value_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mutex = Arc::new(SimMutex::new(DropCounter {
        value: 1,
        drops: Arc::clone(&drops),
    }));
    let wakes = Arc::new(WakeCounter::default());
    let mut guard = {
        let mut fut = pin!(mutex.lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    guard.value += 1;
    assert_eq!(guard.value, 2);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(guard);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn lock_owned_sole_owner_unwind_drops_value_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mutex = Arc::new(SimMutex::new(DropCounter {
        value: 10,
        drops: Arc::clone(&drops),
    }));
    let wakes = Arc::new(WakeCounter::default());
    let guard = {
        let mut fut = pin!(mutex.lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    let outcome = catch_unwind(AssertUnwindSafe(move || {
        let mut guard = guard;
        guard.value += 5;
        assert_eq!(guard.value, 15);
        panic!("simulated unwind while holding sole owned guard");
    }));
    assert!(outcome.is_err());
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn cancelled_pending_waiter_allows_subsequent_reacquire() {
    let mutex = Arc::new(SimMutex::new(0u64));
    let wakes_first = Arc::new(WakeCounter::default());
    let wakes_cancelled = Arc::new(WakeCounter::default());
    let wakes_next = Arc::new(WakeCounter::default());

    let mut first = {
        let mut fut = pin!(Arc::clone(&mutex).lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes_first) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    *first = 1;

    let mut pending = Box::pin(Arc::clone(&mutex).lock_owned());
    assert!(poll_once(pending.as_mut(), &wakes_cancelled).is_pending());
    drop(pending);

    drop(first);

    let mut reacquired = {
        let mut fut = pin!(Arc::clone(&mutex).lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes_next) else {
            panic!("mutex should be immediately acquirable after release");
        };
        guard
    };
    assert_eq!(*reacquired, 1);
    *reacquired = 42;
    drop(reacquired);

    let mut verified = pin!(mutex.lock_owned());
    let Poll::Ready(final_guard) = poll_once(verified.as_mut(), &wakes_next) else {
        panic!("mutex should be immediately acquirable after second release");
    };
    assert_eq!(*final_guard, 42);
    drop(final_guard);
}

#[test]
fn cancelled_woken_waiter_hands_off_progress_to_another_waiter() {
    let mutex = Arc::new(SimMutex::new(0u64));
    let wakes_holder = Arc::new(WakeCounter::default());
    let wakes_a = Arc::new(WakeCounter::default());
    let wakes_b = Arc::new(WakeCounter::default());

    let holder = {
        let mut fut = pin!(Arc::clone(&mutex).lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes_holder) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };

    let mut waiter_a = Box::pin(Arc::clone(&mutex).lock_owned());
    let mut waiter_b = Box::pin(Arc::clone(&mutex).lock_owned());
    assert!(poll_once(waiter_a.as_mut(), &wakes_a).is_pending());
    assert!(poll_once(waiter_b.as_mut(), &wakes_b).is_pending());
    assert_eq!(wakes_a.0.load(Ordering::SeqCst), 0);
    assert_eq!(wakes_b.0.load(Ordering::SeqCst), 0);

    drop(holder);

    let a_woken = wakes_a.0.load(Ordering::SeqCst);
    let b_woken = wakes_b.0.load(Ordering::SeqCst);
    assert_eq!(a_woken + b_woken, 1, "releasing the lock wakes one waiter");

    let (mut survivor, survivor_wakes) = if a_woken == 1 {
        drop(waiter_a);
        assert!(
            wakes_b.0.load(Ordering::SeqCst) >= 1,
            "cancelling the woken waiter must wake the remaining waiter"
        );
        (waiter_b, wakes_b)
    } else {
        drop(waiter_b);
        assert!(
            wakes_a.0.load(Ordering::SeqCst) >= 1,
            "cancelling the woken waiter must wake the remaining waiter"
        );
        (waiter_a, wakes_a)
    };

    let Poll::Ready(mut next_guard) = poll_once(survivor.as_mut(), &survivor_wakes) else {
        panic!("surviving waiter must acquire the lock after wake handoff");
    };
    *next_guard += 1;
    assert_eq!(*next_guard, 1);
    drop(next_guard);
}

#[test]
fn lock_owned_transfers_and_releases_across_threads() {
    let mutex = Arc::new(SimMutex::new(1u64));
    let wakes = Arc::new(WakeCounter::default());

    let mut guard = {
        let mut fut = pin!(Arc::clone(&mutex).lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    assert_eq!(*guard, 1);
    *guard = 2;

    let worker = thread::spawn(move || {
        assert_eq!(*guard, 2);
        *guard = 3;
        drop(guard);
    });
    worker.join().unwrap();

    let mut after = pin!(mutex.lock_owned());
    let Poll::Ready(guard) = poll_once(after.as_mut(), &wakes) else {
        panic!("mutex should be acquirable after cross-thread release");
    };
    assert_eq!(*guard, 3);
    drop(guard);
}

#[test]
fn lock_owned_sole_owner_transfers_across_threads_and_drops_value_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mutex = Arc::new(SimMutex::new(DropCounter {
        value: 7,
        drops: Arc::clone(&drops),
    }));
    let wakes = Arc::new(WakeCounter::default());

    let mut guard = {
        let mut fut = pin!(mutex.lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    guard.value += 3;
    assert_eq!(guard.value, 10);
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    let drops_in_worker = Arc::clone(&drops);
    let worker = thread::spawn(move || {
        assert_eq!(guard.value, 10);
        guard.value += 5;
        assert_eq!(guard.value, 15);
        assert_eq!(drops_in_worker.load(Ordering::SeqCst), 0);
        drop(guard);
    });
    worker.join().unwrap();

    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn cancelled_pending_waiter_as_last_outside_owner_drops_value_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mutex = Arc::new(SimMutex::new(DropCounter {
        value: 20,
        drops: Arc::clone(&drops),
    }));
    let wakes_holder = Arc::new(WakeCounter::default());
    let wakes_waiter = Arc::new(WakeCounter::default());

    let mut holder = {
        let mut fut = pin!(Arc::clone(&mutex).lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes_holder) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    holder.value += 1;

    let mut pending = Box::pin(mutex.lock_owned());
    assert!(poll_once(pending.as_mut(), &wakes_waiter).is_pending());
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    drop(pending);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(holder.value, 21);

    drop(holder);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn cancelled_woken_waiter_as_last_outside_owner_drops_value_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    let mutex = Arc::new(SimMutex::new(DropCounter {
        value: 30,
        drops: Arc::clone(&drops),
    }));
    let wakes_holder = Arc::new(WakeCounter::default());
    let wakes_waiter = Arc::new(WakeCounter::default());

    let mut holder = {
        let mut fut = pin!(Arc::clone(&mutex).lock_owned());
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes_holder) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    holder.value += 2;
    assert_eq!(holder.value, 32);

    let mut woken = Box::pin(mutex.lock_owned());
    assert!(poll_once(woken.as_mut(), &wakes_waiter).is_pending());
    assert_eq!(wakes_waiter.0.load(Ordering::SeqCst), 0);
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    drop(holder);
    assert!(
        wakes_waiter.0.load(Ordering::SeqCst) >= 1,
        "releasing the lock must wake the sole waiting future"
    );
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    drop(woken);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn trait_borrowed_lock_mutates_and_releases_through_generic_caller() {
    fn lock_and_increment<M: Mutex<u64>>(mutex: &M) -> u64 {
        let wakes = Arc::new(WakeCounter::default());
        let mut fut = pin!(mutex.lock());
        let Poll::Ready(mut guard) = poll_once(fut.as_mut(), &wakes) else {
            panic!("unlocked mutex should resolve immediately");
        };
        *guard += 1;
        *guard
    }

    let mutex = SimMutex::new(10u64);
    assert_eq!(lock_and_increment(&mutex), 11);
    assert_eq!(lock_and_increment(&mutex), 12);

    let wakes_a = Arc::new(WakeCounter::default());
    let wakes_b = Arc::new(WakeCounter::default());
    let guard = {
        let mut fut = pin!(Mutex::lock(&mutex));
        let Poll::Ready(guard) = poll_once(fut.as_mut(), &wakes_a) else {
            panic!("unlocked mutex should resolve immediately");
        };
        guard
    };
    let mut waiter = pin!(Mutex::lock(&mutex));
    assert!(poll_once(waiter.as_mut(), &wakes_b).is_pending());
    drop(guard);
    assert!(wakes_b.0.load(Ordering::SeqCst) >= 1);
    let Poll::Ready(mut second) = poll_once(waiter.as_mut(), &wakes_b) else {
        panic!("waiter should acquire after borrowed guard drops");
    };
    *second += 8;
    assert_eq!(*second, 20);
    drop(second);
}
