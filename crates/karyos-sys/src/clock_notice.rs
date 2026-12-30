// SPDX-License-Identifier: Apache-2.0

//! The kernel's notice that `CLOCK_REALTIME` was set (ADR-0153;
//! `quantstratum-docs: karyos/design/trace-clocks.md`, "The notice of a clock
//! set"): a `timerfd` of that clock, armed for a time far away with
//! `TFD_TIMER_CANCEL_ON_SET`. A set of the clock, a leap second that the
//! kernel applies and a resume after a suspend make the next read of it fail
//! with `ECANCELED`. Linux only. Control path, through safe `rustix`.

/// What a check of a `ClockSetTimer` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockNotice {
    /// No notice since the timer was armed.
    Clean,
    /// The clock was set, or the host resumed.
    Set,
    /// The timer expired or cannot be read, so it no longer watches.
    Failed,
}

/// A timer that watches `CLOCK_REALTIME`. It is never armed again: after a
/// notice or a failure a new one takes its place, because the kernel keeps
/// the offset that it compares with from the creation of the timer.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct ClockSetTimer(std::os::fd::OwnedFd);

#[cfg(target_os = "linux")]
impl ClockSetTimer {
    /// 2200-01-01 in Unix seconds: far away, and within what the kernel's
    /// timers hold.
    const FAR: i64 = 7_258_118_400;

    /// Creates the timer and arms it.
    ///
    /// # Errors
    ///
    /// The kernel's error, for example when the process has no descriptor
    /// left.
    pub fn arm() -> std::io::Result<Self> {
        Self::arm_for(Self::FAR)
    }

    fn arm_for(seconds: i64) -> std::io::Result<Self> {
        use rustix::time::{
            Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
            timerfd_settime,
        };
        let timer = timerfd_create(
            TimerfdClockId::Realtime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )?;
        let at = |tv_sec| Timespec { tv_sec, tv_nsec: 0 };
        timerfd_settime(
            &timer,
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
            &Itimerspec {
                it_interval: at(0),
                it_value: at(seconds),
            },
        )?;
        Ok(Self(timer))
    }

    /// Reads the timer without blocking. A notice stays until it is read, so
    /// a late check still finds it.
    #[must_use]
    pub fn check(&self) -> ClockNotice {
        match rustix::io::read(&self.0, &mut [0u8; 8]) {
            Err(rustix::io::Errno::AGAIN) => ClockNotice::Clean,
            Err(rustix::io::Errno::CANCELED) => ClockNotice::Set,
            _ => ClockNotice::Failed,
        }
    }
}

// Miri has no timerfd of CLOCK_REALTIME.
#[cfg(all(test, target_os = "linux", not(miri)))]
mod tests {
    use super::*;

    /// No notice comes by itself, on every check. That a clock set gives one
    /// is not tested: it needs the privilege to set the host's clock.
    #[test]
    fn an_armed_timer_has_no_notice_and_does_not_block() {
        let timer = ClockSetTimer::arm().unwrap();
        for _ in 0..3 {
            assert_eq!(timer.check(), ClockNotice::Clean);
        }
    }

    /// A timer that expired gives a count, which is no clean check.
    #[test]
    fn an_expired_timer_has_failed() {
        let timer = ClockSetTimer::arm_for(1).unwrap();
        assert_eq!(timer.check(), ClockNotice::Failed);
    }
}
