### Added

- The network driver of `karyos-driver` calls
  `karyos_io::backend::driver::Backend::poll` once per duty cycle, also after a
  network agent has failed (rule 9 of ADR-0145). When the backend answers that
  nothing is left to serve, `do_work` returns the new
  `DriverError::BackendEnded` once, the error log has a record with the new code
  `BackendEnded` (16), and the driver is in its terminal state. Sockets never
  answer that.
- The driver's error log has a record with the new code `NetworkAgentFailed`
  (15), once, when a network agent fails or panics, over any backend. (#1566)
