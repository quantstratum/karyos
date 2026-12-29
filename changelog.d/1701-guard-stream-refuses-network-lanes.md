### Fixed

- `EmbeddedDriver::guard_stream` refuses a lane of a network publication with the
  new `DriverError::GuardOnNetworkLane`. Until now it returned `Ok(())`, but the
  guard did not stop the sender of that publication. A host that makes this call
  gives the guard when it adds the publication instead, with
  `add_guarded_network_publication`, `add_guarded_network_publication_with_roles` or
  `add_timed_network_publication`. A publication with a manual destination list or
  an allowlist takes no guard. Local streams are guarded as before (karyos#1701).
