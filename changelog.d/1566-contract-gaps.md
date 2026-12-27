### Added

- `karyos_io::backend::OpenError` has the value `NoCapacity`: the backend has no
  free queue or port left for another endpoint. The driver takes it as final, not
  as `NetworkBusy`. `Backend::reopen` does not answer it for what the endpoint
  had before its reset. Unstable until version 1.0 of the backend contract is
  released (R-CORE-26). (#1566)
- `QueueAssignment` has the value `BackendAssigned`, for a backend that gives its
  endpoints their queues itself. The gauge `capability queue assignment` is 2
  then, and `karyosd` logs `backend_assigned`. The enum is `#[non_exhaustive]`
  since #1673, so a `match` on it needs a wildcard arm. Unstable until version
  1.0 of the backend contract is released (R-CORE-26). (#1566)
- The text of `Seat::close`, `Backend::reset` and `TxItemOutcome::Unknown` says
  what a backend reports of the frames that were in flight at a close: only those
  whose release it has not seen, as `Unknown`. A reset may leave such a frame out
  while the device goes on and can still send it. (#1566)
- The text of `PendingCause` allows both `GateDenied` and `NotAttempted` for an
  item behind the ones that a permit covers. (#1566)
- `Backend::detach_bound` also holds while an agent has no room for the call, or
  has not opened its seat, of an endpoint that is failing or that has to be reset
  or retired, so a backend learns that its last one has ended. The late half is called back as soon as
  there is room; until then no other endpoint opens. The bound begins again when
  the agent opens its seat, or takes a command while its queue has no room for the
  call, since it works then. A reset that an agent asked for counts until no agent
  is in its way. (#1566)
