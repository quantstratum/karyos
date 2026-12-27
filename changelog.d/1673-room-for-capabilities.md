### Changed

- A backend can report a capability that the core has no field for, and a later
  release can add capabilities without breaking a backend. These items of
  `karyos_io::backend` are `#[non_exhaustive]` now. A `match` on one of the enums
  needs a wildcard arm, and a struct is made with its constructor instead of a
  literal; its fields can be set after that. Nothing changes for the sockets
  backend. Unstable until version 1.0 of the backend contract is released
  (R-CORE-26). (#1673)
  - Enums: `Capability`, `CapabilityState`, `Reason`, `Platform`, `CopyMode`,
    `QueueAssignment`, `InterfaceSel`, `ObservationPoint`, `ClockDomain`,
    `BackendFailure`, `RxDropReason` and `EtfDrainError`; also `ErrEntry` and
    `TxtimeCode` of `karyos_io::sockets::errqueue`.
  - What a backend reports: `CapabilitySnapshot::new`, `ClockInfo::new`,
    `Membership::new`, `Observation::new`, `RxDrop::new`,
    `ObservationPoints::NONE` and `BufferSize::NOT_REQUESTED`.
  - What a backend is given: `TxQueueConfig::new`, `EtfQueue::new` and
    `MulticastConfig::new`.
- `CapabilitySnapshot::set_state` gives the state of any capability.
  `CapabilitySnapshot::state` now answers what was set for `PathMtu`, `UringRing`
  and `XdpSocket`, which it always called `NotRequested`. These three have no
  gauge, and a fallback of theirs is not counted. (#1673)
