// SPDX-License-Identifier: Apache-2.0

//! Unstable until R-CORE-26. The names that a backend gives to its own
//! counters, and what a set of them may hold (`quantstratum-docs:
//! karyos/adr/0148-a-backend-names-its-counters-and-the-conductor-reads-them.md`;
//! R-CORE-5, karyos#1688).

use std::borrow::Cow;

use karyos_sys::counters::{MAX_LABEL_LENGTH, TYPE_BACKEND_EVENT, TYPE_BACKEND_GAUGE};

/// Unstable until R-CORE-26. The most counters that one backend value may
/// name: 128. A higher number is a new minor of the contract, and a lower one a
/// new major.
pub const MAX_BACKEND_COUNTERS: usize = 128;

/// Unstable until R-CORE-26. One counter of a backend: its name and what its
/// value means ([`Backend::backend_counters`](super::Backend::backend_counters)).
///
/// [`check_backend_counters`] says which names a driver takes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BackendCounter {
    name: Cow<'static, str>,
    kind: BackendCounterKind,
}

impl BackendCounter {
    /// A total that only grows.
    #[must_use]
    pub fn event(name: impl Into<Cow<'static, str>>) -> Self {
        Self {
            name: name.into(),
            kind: BackendCounterKind::Event,
        }
    }

    /// A current value, which can also fall.
    #[must_use]
    pub fn gauge(name: impl Into<Cow<'static, str>>) -> Self {
        Self {
            name: name.into(),
            kind: BackendCounterKind::Gauge,
        }
    }

    /// The name, as the tools show it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What the value means.
    #[must_use]
    pub const fn kind(&self) -> BackendCounterKind {
        self.kind
    }
}

/// Unstable until R-CORE-26. What the value of a [`BackendCounter`] means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendCounterKind {
    /// A total that only grows.
    Event,
    /// A current value.
    Gauge,
}

impl BackendCounterKind {
    /// For the driver, and no part of the contract: the type id of the cells of
    /// this kind in its counters region. It is here because only this crate can
    /// match every kind without a wildcard, so that a new one needs an id to
    /// build.
    #[doc(hidden)]
    #[must_use]
    pub const fn type_id(self) -> u64 {
        match self {
            Self::Event => TYPE_BACKEND_EVENT,
            Self::Gauge => TYPE_BACKEND_GAUGE,
        }
    }
}

/// Unstable until R-CORE-26. Why a driver refuses the counters of a backend.
/// An `index` is the place of the first wrong one in the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BackendCountersError {
    /// More counters than a driver takes.
    #[error("{count} counters, above the limit of {limit}")]
    TooMany {
        /// How many the backend named.
        count: usize,
        /// [`MAX_BACKEND_COUNTERS`].
        limit: usize,
    },
    /// A counter without a name.
    #[error("counter {index} has an empty name")]
    EmptyName {
        /// Its place.
        index: usize,
    },
    /// A name of more than 64 bytes in UTF-8.
    #[error("the name of counter {index} is longer than {MAX_LABEL_LENGTH} bytes")]
    NameTooLong {
        /// Its place.
        index: usize,
    },
    /// A name with a control character ([`char::is_control`]).
    #[error("the name of counter {index} has a control character")]
    ControlCharacter {
        /// Its place.
        index: usize,
    },
    /// A name that an earlier counter has too, of whatever kind.
    #[error("counter {index} has the name of an earlier one")]
    Duplicate {
        /// The place of the later one.
        index: usize,
    },
}

/// Unstable until R-CORE-26. Whether a driver takes `counters` as the set of
/// one backend: at most [`MAX_BACKEND_COUNTERS`], each with a name of 1 to 64
/// bytes in UTF-8, without a control character, that no other one has. The
/// driver asks this while it is built, and so can the tests of a backend.
///
/// # Errors
///
/// Returns [`BackendCountersError::TooMany`], or what is wrong with the first
/// counter that does not fit.
pub fn check_backend_counters(counters: &[BackendCounter]) -> Result<(), BackendCountersError> {
    let count = counters.len();
    if count > MAX_BACKEND_COUNTERS {
        return Err(BackendCountersError::TooMany {
            count,
            limit: MAX_BACKEND_COUNTERS,
        });
    }
    for (index, counter) in counters.iter().enumerate() {
        let name = counter.name();
        if name.is_empty() {
            return Err(BackendCountersError::EmptyName { index });
        }
        if name.len() > MAX_LABEL_LENGTH {
            return Err(BackendCountersError::NameTooLong { index });
        }
        if name.chars().any(char::is_control) {
            return Err(BackendCountersError::ControlCharacter { index });
        }
        if counters
            .iter()
            .take(index)
            .any(|other| other.name() == name)
        {
            return Err(BackendCountersError::Duplicate { index });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbered(count: usize) -> Vec<BackendCounter> {
        (0..count)
            .map(|number| BackendCounter::event(format!("counter {number}")))
            .collect()
    }

    /// A set whose third counter has `name`, after two that fit.
    fn third(name: impl Into<Cow<'static, str>>) -> Vec<BackendCounter> {
        let mut counters = numbered(2);
        counters.push(BackendCounter::gauge(name));
        counters
    }

    #[test]
    fn a_counter_keeps_its_name_and_kind() {
        let sent = BackendCounter::event("frames sent");
        assert_eq!(
            (sent.name(), sent.kind()),
            ("frames sent", BackendCounterKind::Event)
        );
        let free = BackendCounter::gauge(String::from("frames free"));
        assert_eq!(
            (free.name(), free.kind()),
            ("frames free", BackendCounterKind::Gauge)
        );
    }

    #[test]
    fn a_set_has_at_most_128_counters() {
        assert_eq!(check_backend_counters(&[]), Ok(()));
        assert_eq!(check_backend_counters(&numbered(128)), Ok(()));
        let refused = check_backend_counters(&numbered(129)).unwrap_err();
        assert_eq!(
            refused,
            BackendCountersError::TooMany {
                count: 129,
                limit: 128
            }
        );
        let text = refused.to_string();
        assert!(text.contains("129") && text.contains("128"), "{text}");
    }

    #[test]
    fn a_wrong_name_is_refused_with_its_place() {
        let index = 2;
        for (name, refused) in [
            ("", BackendCountersError::EmptyName { index }),
            ("a\0b", BackendCountersError::ControlCharacter { index }),
            ("a\rb", BackendCountersError::ControlCharacter { index }),
            ("a\u{85}b", BackendCountersError::ControlCharacter { index }),
            ("counter 1", BackendCountersError::Duplicate { index }),
        ] {
            assert_eq!(
                check_backend_counters(&third(name)),
                Err(refused),
                "{name:?}"
            );
            assert!(refused.to_string().contains('2'), "{refused}");
        }
        // The kinds of the two differ, and case and spaces count.
        assert_eq!(check_backend_counters(&third("Counter 1")), Ok(()));
        assert_eq!(check_backend_counters(&third("counter 1 ")), Ok(()));
    }

    /// Bytes count, not characters: the border can fall inside a character.
    #[test]
    fn a_name_has_at_most_64_bytes() {
        let two = "\u{e9}";
        assert_eq!(two.len(), 2);
        for (name, fits) in [
            ("x".repeat(64), true),
            ("x".repeat(65), false),
            (two.repeat(32), true),
            (format!("{}{two}", "x".repeat(62)), true),
            (format!("{}{two}", "x".repeat(63)), false),
        ] {
            let expected = if fits {
                Ok(())
            } else {
                Err(BackendCountersError::NameTooLong { index: 2 })
            };
            assert_eq!(
                check_backend_counters(&third(name.clone())),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn the_first_wrong_counter_is_named() {
        let mut counters = third("");
        counters.push(BackendCounter::event("a\nb"));
        assert_eq!(
            check_backend_counters(&counters),
            Err(BackendCountersError::EmptyName { index: 2 })
        );
    }
}
