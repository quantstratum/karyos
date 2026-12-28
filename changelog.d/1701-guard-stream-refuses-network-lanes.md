### Fixed

- `EmbeddedDriver::guard_stream` refuses a lane of a network publication with the
  new `DriverError::GuardOnNetworkLane`. Until now it returned `Ok(())` for one
  that was added without a guard, but the sender of that publication had no gate.
  Messages committed before the guard closed, or before the cutoff of a managed
  one passed, left after it, and their outcome records said `Submitted`. A host
  that makes this call gives the guard when it adds the publication instead, with
  `add_guarded_network_publication` or `add_timed_network_publication`. The calls
  that add a publication with roles, required destinations or an allowlist take no
  guard, so such a publication cannot be guarded; before, it only looked guarded.
  Local streams are guarded as before (karyos#1701).
