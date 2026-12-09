// SPDX-License-Identifier: Apache-2.0

//! Mutexes whose first lock is taken where they are built.
//!
//! The standard library's mutex may make its lock at the first use: on
//! macOS it allocates it then (one allocation), on Linux it does not. A
//! poll never allocates (`rules/global_rules.md`), so a mutex that a
//! subscription's poll can lock must not meet its first lock there. Each
//! such mutex of this crate is built by [`mutex`], on the control path,
//! which locks it once before handing it out. The lock stays made when
//! the mutex is moved: the standard library keeps it behind a pointer.

use std::sync::Mutex;

/// A mutex over `value` that has been locked once.
pub(crate) fn mutex<T>(value: T) -> Mutex<T> {
    let mutex = Mutex::new(value);
    // Nothing else can hold it yet: this neither waits nor finds it
    // poisoned.
    drop(mutex.lock());
    mutex
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    /// karyos#1433: a mutex built here allocates nothing at its next lock,
    /// also once moved into the shared allocation it is used from. On
    /// macOS this fails for a mutex built with `Mutex::new` alone.
    #[test]
    fn a_mutex_built_here_allocates_nothing_at_its_next_lock() {
        let shared = Arc::new(super::mutex(7u8));
        let (value, operations) =
            karyos_sys::alloc_count::count(|| shared.lock().map(|held| *held).ok());
        assert_eq!(value, Some(7));
        assert_eq!(operations, 0, "the lock after the first allocated");
        let (free, operations) = karyos_sys::alloc_count::count(|| shared.try_lock().is_ok());
        assert!(free);
        assert_eq!(operations, 0);
    }
}
