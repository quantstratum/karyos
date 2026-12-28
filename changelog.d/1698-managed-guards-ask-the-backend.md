### Changed

- A network publication that names a managed guard needs a backend that bounds
  its handoffs, and says so with the new
  `karyos_io::backend::driver::Backend::supports_managed_guards` (ADR-0149). The
  driver asks once at its start. Without it the publication is refused with
  `DriverError::ManagedRouteUnsupported` before it has a lane. Until now the driver
  took every backend for sockets, so over one that did not report its handoffs a
  late exposure was neither seen nor counted. The default is `false`: a backend
  that keeps the promise has to say so, and one that wraps another passes the
  call on. The sockets backend answers `true` on Linux. On macOS and on every
  other system it reads no clock and answers `false`: a network publication that
  names a managed guard is now refused there. Until now it was added, and its
  guard let nothing through. Local streams behind a managed guard and guards that
  are not managed work over every backend as before (karyos#1698).
- The conformance suite of the backend contract has two more cases: the answer
  does not change, and with `true` the gate learns once of each permitted flush
  that exposes anything, with its times, and just the submitted part of what it
  permitted arrives. `SenderGate::handed_over` says so too,
  and that `Handoff::count` is the length of the permitted prefix. A backend that
  answers `false` passes both cases (karyos#1698).
