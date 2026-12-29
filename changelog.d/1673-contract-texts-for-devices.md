### Changed

- Texts of the backend contract, before its version 1.0, so that they hold for a device
  as well as for a kernel; no behaviour changes. A release of an item says that its
  storage is free, not that the datagram was sent (`Backend::reset`, `Backend::retire`,
  `Seat::close`). `SubmissionId::generation` is never 0 and never repeats for one slot in
  an epoch of an instance, and no longer has to begin at 1 and grow by one.
  `CapabilitySnapshot::clock` is the base clock and `ClockInfo::granularity_ns` the step in
  which it is read; each `Observation` has its own clock and uncertainty, and these
  count. `WouldBlock`, `NoBuffers` and `ErrorLost` are told without a system call, and
  `FlushStop` says how a burst is reported that is taken in part, and after which
  stop its items are offered again.
  `Backend::isolates_paths` names what the driver asks the operating system on Linux and
  what it asks elsewhere. That a panic of a `SenderGate` leaves nothing changed holds for
  `check` alone: `handed_over` must not panic (karyos#1673).
- The frozen backend also fixes `TX_REPORT_CAPACITY` at 64 and uses
  `ContractVersion::serves`, and a second one, which is only built, takes every default
  (karyos#1673).
