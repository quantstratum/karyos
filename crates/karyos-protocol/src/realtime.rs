// SPDX-License-Identifier: Apache-2.0

//! The records of the realtime evidence, as a driver writes them (ADR-0153;
//! `quantstratum-docs: karyos/design/trace-clocks.md`, "Realtime evidence").
//! `karyos-trace` reads and resolves them. They are here because the driver
//! never depends on `karyos-trace` (SPEC.md §14).

/// Words of a record: its kind, then 18 words.
pub const RECORD_WORDS: usize = 19;
/// The kind word of a segment. Its other words are a calibration record of
/// `karyos-trace`, version [`CALIBRATION_VERSION`].
pub const SEGMENT: u64 = 1;
/// The kind word of a gap. Its other words are its first and last nanosecond
/// and the [`GapReason`] code, and then zero.
pub const GAP: u64 = 2;
/// The version word of the calibration in a segment.
pub const CALIBRATION_VERSION: u64 = 1;
/// The journal number of the driver's own clocks: no trace journal has it.
pub const DRIVER_JOURNAL: u64 = 0;
/// The domain of the driver's `CLOCK_MONOTONIC` under [`DRIVER_JOURNAL`].
pub const DRIVER_MONOTONIC_DOMAIN: u64 = 1;
/// The epoch of the driver's `CLOCK_MONOTONIC`, as of every host clock.
pub const DRIVER_MONOTONIC_EPOCH: u64 = 1;
/// The domain of `CLOCK_REALTIME` under [`DRIVER_JOURNAL`].
pub const DRIVER_REALTIME_DOMAIN: u64 = 2;

/// Why the driver proved nothing for a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GapReason {
    /// The kernel said that the clock was set, or the host was suspended.
    ClockSet,
    /// No single offset fits the readings.
    Discontinuity,
    /// A reading has a time that goes back, or one that does not fit its word,
    /// such as a `CLOCK_REALTIME` before 1970.
    ReadFailed,
    /// The notice of clock sets failed.
    DetectorFailed,
}

impl GapReason {
    /// The word that states it.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::ClockSet => 1,
            Self::Discontinuity => 2,
            Self::ReadFailed => 3,
            Self::DetectorFailed => 4,
        }
    }

    /// Its name for people and in JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClockSet => "clock_set",
            Self::Discontinuity => "discontinuity",
            Self::ReadFailed => "read_failed",
            Self::DetectorFailed => "detector_failed",
        }
    }

    /// The reason of a word; `None` for one this build does not know.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::ClockSet),
            2 => Some(Self::Discontinuity),
            3 => Some(Self::ReadFailed),
            4 => Some(Self::DetectorFailed),
            _ => None,
        }
    }
}

/// One record as the driver states it. Times are of its `CLOCK_MONOTONIC`, in
/// ns, and `first` and `last` are both in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverRecord {
    /// One offset to `CLOCK_REALTIME` held for the whole time.
    Segment {
        /// The driver instance, two words.
        driver: [u64; 2],
        /// The epoch of `CLOCK_REALTIME`: from 1, a later one after every gap.
        epoch: u64,
        /// The first nanosecond.
        first: u64,
        /// The last one.
        last: u64,
        /// Unix time less monotonic time, in ns.
        offset: i64,
        /// Half the width of the offsets that are possible.
        offset_uncertainty: u64,
    },
    /// Nothing is proved.
    Gap {
        /// The first nanosecond.
        first: u64,
        /// The last one.
        last: u64,
        /// Why.
        reason: GapReason,
    },
}

impl DriverRecord {
    /// Its words. `None` for a time that ends before it begins: that is no
    /// record.
    #[must_use]
    pub const fn encode(&self) -> Option<[u64; RECORD_WORDS]> {
        match *self {
            Self::Segment {
                driver: [high, low],
                epoch,
                first,
                last,
                offset,
                offset_uncertainty,
            } => {
                if last < first {
                    return None;
                }
                Some([
                    SEGMENT,
                    CALIBRATION_VERSION,
                    high,
                    low,
                    DRIVER_JOURNAL,
                    DRIVER_MONOTONIC_DOMAIN,
                    DRIVER_MONOTONIC_EPOCH,
                    high,
                    low,
                    DRIVER_JOURNAL,
                    DRIVER_REALTIME_DOMAIN,
                    epoch,
                    // The reference: the offset has no drift.
                    first,
                    offset.cast_unsigned(),
                    offset_uncertainty,
                    0,
                    0,
                    first,
                    last,
                ])
            }
            Self::Gap {
                first,
                last,
                reason,
            } => {
                if last < first {
                    return None;
                }
                let mut words = [0; RECORD_WORDS];
                [words[0], words[1], words[2], words[3]] = [GAP, first, last, reason.code()];
                Some(words)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of the design, literally: they are shared memory.
    #[test]
    fn records_have_the_words_of_the_design() {
        let segment = DriverRecord::Segment {
            driver: [11, 12],
            epoch: 7,
            first: 100,
            last: 199,
            offset: -5,
            offset_uncertainty: 3,
        };
        assert_eq!(
            segment.encode(),
            Some([
                1,
                1,
                11,
                12,
                0,
                1,
                1,
                11,
                12,
                0,
                2,
                7,
                100,
                u64::MAX - 4,
                3,
                0,
                0,
                100,
                199
            ])
        );
        for (code, reason, name) in [
            (1, GapReason::ClockSet, "clock_set"),
            (2, GapReason::Discontinuity, "discontinuity"),
            (3, GapReason::ReadFailed, "read_failed"),
            (4, GapReason::DetectorFailed, "detector_failed"),
        ] {
            assert_eq!(reason.name(), name);
            let gap = DriverRecord::Gap {
                first: 5,
                last: 5,
                reason,
            };
            let mut words = [0; RECORD_WORDS];
            words[..4].copy_from_slice(&[2, 5, 5, code]);
            assert_eq!(gap.encode(), Some(words));
            assert_eq!(GapReason::from_code(code), Some(reason));
        }
        assert_eq!(GapReason::from_code(0), None);
        assert_eq!(GapReason::from_code(5), None);
    }

    #[test]
    fn a_time_that_ends_before_it_begins_is_no_record() {
        let gap = DriverRecord::Gap {
            first: 6,
            last: 5,
            reason: GapReason::ClockSet,
        };
        let segment = DriverRecord::Segment {
            driver: [1, 2],
            epoch: 1,
            first: 6,
            last: 5,
            offset: 0,
            offset_uncertainty: 0,
        };
        assert_eq!((gap.encode(), segment.encode()), (None, None));
    }
}
