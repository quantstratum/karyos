// SPDX-License-Identifier: Apache-2.0

//! The two clocks of a node that a host runs (ADR-0152 section 4;
//! karyos#1723).
//!
//! A host gives both in each [`ClockSample`]:
//!
//! - **The monotonic clock** drives the elections, the heartbeats, the
//!   log's seal duty and the interval between lease renewals. It means
//!   nothing outside one run of the process. [`TickClock`] turns it into
//!   the core's ticks.
//! - **The event time** stamps the entries a leader appends, clamped to
//!   the log's watermark ([`crate::stamp`], ADR-0111). A due timer and a
//!   lease renewal use the stamp that the next entry would get.

use std::num::NonZeroU64;

use crate::consensus::TimeoutProfile;

/// One reading of a host's two clocks, in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample {
    /// The monotonic clock. Its origin is any, and lasts one run of the
    /// process.
    pub monotonic_ns: u64,
    /// The raw event time (ADR-0111). Every replica uses one scale with one
    /// origin, which survives a restart: a monotonic clock is not valid.
    pub event_time_ns: u64,
}

/// Why a profile gives no clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClockError {
    /// A tick of 0, or one too long to count in nanoseconds.
    #[error("a tick of {0} us is 0 or too long")]
    Tick(u64),
}

/// The core's ticks, from a monotonic clock.
///
/// The first reading is the baseline and gives none. After it, the elapsed
/// time gives whole ticks and the rest is kept, so short steps add up. One
/// reading gives at most `election_min - 1` ticks and drops the other
/// whole ones: a pause leaves no debt, and no whole election timeout runs
/// in one call. A reading below the highest is no time, and is counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickClock {
    tick_ns: NonZeroU64,
    /// Ticks one reading gives at most.
    most: u64,
    /// The highest reading; `None` before the first.
    highest: Option<u64>,
    /// The time below a tick that is kept.
    remainder: u64,
    backwards: u64,
}

impl TickClock {
    /// The clock of `profile`, before its first reading.
    ///
    /// # Errors
    ///
    /// [`ClockError::Tick`].
    pub fn new(profile: &TimeoutProfile) -> Result<Self, ClockError> {
        let tick_ns = profile
            .tick_us
            .checked_mul(1_000)
            // Two parts of a tick always add up without overflow.
            .filter(|tick_ns| *tick_ns <= u64::MAX / 2)
            .and_then(NonZeroU64::new)
            .ok_or(ClockError::Tick(profile.tick_us))?;
        Ok(Self {
            tick_ns,
            most: u64::from(profile.election_min).saturating_sub(1),
            highest: None,
            remainder: 0,
            backwards: 0,
        })
    }

    /// Takes a reading: the ticks to run for it.
    pub fn read(&mut self, monotonic_ns: u64) -> u64 {
        let Some(highest) = self.highest else {
            self.highest = Some(monotonic_ns);
            return 0;
        };
        let Some(elapsed) = monotonic_ns.checked_sub(highest) else {
            self.backwards = self.backwards.saturating_add(1);
            return 0;
        };
        self.highest = Some(monotonic_ns);
        let part = (elapsed % self.tick_ns).saturating_add(self.remainder);
        self.remainder = part % self.tick_ns;
        (elapsed / self.tick_ns)
            .saturating_add(part / self.tick_ns)
            .min(self.most)
    }

    /// The highest reading, 0 before the first.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.highest.unwrap_or(0)
    }

    /// The readings that were below the highest one.
    #[must_use]
    pub const fn backwards(&self) -> u64 {
        self.backwards
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{LAN_DEDICATED, LAN_SHARED, SAME_HOST};

    fn clock() -> TickClock {
        TickClock::new(&SAME_HOST).unwrap()
    }

    #[test]
    fn the_first_reading_is_the_baseline() {
        for first in [0, 7, u64::MAX] {
            let mut clock = clock();
            assert_eq!(clock.read(first), 0);
            assert_eq!(clock.read(first), 0);
            assert_eq!(clock.now(), first);
            assert_eq!(clock.backwards(), 0);
        }
    }

    #[test]
    fn short_steps_give_the_ticks_of_a_long_one() {
        let origin = 1_234_567_891;
        for step in [1, 333, 999_999, 1_000_001, 1_700_000] {
            let mut clock = clock();
            let mut now = origin;
            let mut ticks = clock.read(now);
            while now < origin + 14_000_000 {
                now += step;
                ticks += clock.read(now);
            }
            assert_eq!(ticks, (now - origin) / 1_000_000, "steps of {step} ns");
        }
    }

    #[test]
    fn a_pause_leaves_no_debt_and_keeps_the_part_of_a_tick() {
        for profile in [SAME_HOST, LAN_DEDICATED, LAN_SHARED] {
            let mut clock = TickClock::new(&profile).unwrap();
            clock.read(5);
            let pause = 5 + 3_600_000_000_000 + 400_000;
            assert_eq!(clock.read(pause), u64::from(profile.election_min) - 1);
            assert_eq!(clock.read(pause), 0);
            assert_eq!(clock.read(pause + 599_999), 0);
            assert_eq!(clock.read(pause + 600_000), 1);
        }
    }

    #[test]
    fn a_reading_that_goes_back_is_no_time_and_is_counted() {
        let mut clock = clock();
        clock.read(10_000_000);
        assert_eq!(clock.read(10_400_000), 0);
        assert_eq!(clock.read(3), 0);
        assert_eq!(clock.read(10_399_999), 0);
        assert_eq!((clock.backwards(), clock.now()), (2, 10_400_000));
        // Time runs again from the highest reading.
        assert_eq!(clock.read(11_000_000), 1);
        assert_eq!(clock.backwards(), 2);
    }

    #[test]
    fn a_tick_of_zero_or_too_long_is_refused_and_the_longest_counts() {
        for tick_us in [0, u64::MAX, u64::MAX / 1_000, u64::MAX / 2_000 + 1] {
            let profile = TimeoutProfile {
                tick_us,
                ..SAME_HOST
            };
            assert_eq!(TickClock::new(&profile), Err(ClockError::Tick(tick_us)));
        }
        let tick_us = u64::MAX / 2_000;
        let tick = tick_us * 1_000;
        let mut clock = TickClock::new(&TimeoutProfile {
            tick_us,
            ..SAME_HOST
        })
        .unwrap();
        clock.read(0);
        assert_eq!(clock.read(tick - 1), 0);
        assert_eq!(clock.read(2 * tick - 1), 1);
        assert_eq!(clock.read(u64::MAX), 1);
    }
}
