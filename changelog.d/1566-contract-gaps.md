### Added

- `karyos_io::backend::OpenError` has the value `NoCapacity`: the backend has no
  free queue or port left for another endpoint. The driver takes it as final, not
  as `NetworkBusy`. Unstable until the backend contract has a version
  (R-CORE-26). (#1566)
- `QueueAssignment` has the value `BackendAssigned`, for a backend that gives its
  endpoints their queues itself. The gauge `capability queue assignment` is 2
  then, and `karyosd` logs `backend_assigned`. A `match` on the enum without a
  wildcard arm has to name the new variant. Unstable until R-CORE-26. (#1566)
- The text of `Seat::close`, `Backend::reset` and `TxItemOutcome::Unknown` says
  what a backend reports of the frames that were in flight at a close: only those
  whose release it has not seen, as `Unknown`. (#1566)
