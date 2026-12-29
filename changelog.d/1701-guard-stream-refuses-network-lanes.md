### Fixed

- `EmbeddedDriver::guard_stream` refuses a lane of a network publication with the
  new `DriverError::GuardOnNetworkLane`. Until now it returned `Ok(())` for one
  that was added without a guard, but the sender of that publication had no gate.
  Messages committed before the guard closed, or before the cutoff of a managed
  one passed, left after it, and their outcome records said `Submitted`. A host
  that makes this call gives the guard when it adds the publication instead, with
  `add_guarded_network_publication`, `add_guarded_network_publication_with_roles` or
  `add_timed_network_publication`. A publication with a manual destination list or
  an allowlist cannot be added with a guard, so it cannot be guarded; before, it only
  looked guarded.
  Local streams are guarded as before (karyos#1701).
