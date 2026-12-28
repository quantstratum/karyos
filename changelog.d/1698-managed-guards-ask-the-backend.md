### Changed

- A network publication that names a managed guard needs a backend that bounds
  its handoffs, and says so with the new
  `karyos_io::backend::driver::Backend::supports_managed_guards` (ADR-0149). The
  driver asks once at its start. Without it the publication is refused with
  `DriverError::ManagedRouteUnsupported` before it has a lane. Until now the driver
  took every backend for sockets, so over one that did not report its handoffs a
  late exposure was neither seen nor counted. The default is `false`: a backend
  that keeps the promise has to say so, and one that wraps another passes the
  call on. The sockets backend answers `true` on Linux. Elsewhere it reads no
  clock, so a publication whose managed guard let nothing through is now
  refused. Local streams behind a managed guard and guards that are not managed
  work over every backend as before (karyos#1698).
- The conformance suite of the backend contract has two more cases: the answer
  does not change, and with `true` the gate learns of each handoff once, with its
  times. A backend that answers `false` passes them (karyos#1698).
