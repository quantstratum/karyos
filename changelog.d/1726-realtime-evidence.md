### Added

- `karyos-trace` can turn a host-monotonic trace time into Unix `CLOCK_REALTIME` nanoseconds from evidence that a driver measured (`clocks::realtime`, karyos#1726). It uses exactly one calibration that covers the whole interval, or gives a typed reason: an invalid interval, a clock that is not the driver's, lost evidence, evidence that is still to come, none, one that does not cover all of it, a contradiction, or an overflow. It never guesses an offset. No driver writes this evidence yet, so nothing changes for a deployment. The module is not part of the surface supported in alpha.
