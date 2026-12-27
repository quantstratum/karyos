### Changed

- A backend can report a capability that the core has no field for, and a later
  release can add capabilities without breaking a backend. `Capability`,
  `CapabilityState`, `Reason`, `Platform`, `CopyMode`, `QueueAssignment`,
  `CapabilitySnapshot` and `ObservationPoints` are `#[non_exhaustive]`, and so are
  `BackendFailure`, `RxDropReason` and `ClockDomain` of `karyos_io::backend`. A
  `match` on one of these enums needs a wildcard arm. A backend makes its
  snapshot with `CapabilitySnapshot::new` instead of a literal, sets the fields
  that differ, and gives the state of any capability with
  `CapabilitySnapshot::set_state`; `ObservationPoints::NONE` is the start for its
  observation points. `CapabilitySnapshot::state` now answers what was set for
  `PathMtu`, `UringRing` and `XdpSocket`, which it always called
  `NotRequested`. Nothing changes for the sockets backend. Unstable until
  R-CORE-26. (#1673)
