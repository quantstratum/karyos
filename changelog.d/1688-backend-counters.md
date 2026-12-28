### Added

- A network backend can show counters of its own, at most 128
  (`karyos_io::backend::driver::Backend::backend_counters` and
  `read_backend_counters`, ADR-0148, R-CORE-5). It names totals and gauges;
  the driver allocates their cells with the new type ids 9 and 10 and the
  conductor reads the values when it samples the positions, and once more at
  the close. A set with more, with a name that is empty, longer than 64 bytes
  or used twice, or with a control character is refused with
  `DriverError::BackendCounters` before an agent starts. Both methods have a
  default, so a backend without counters needs no change. (#1688)
