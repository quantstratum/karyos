### Added

- An embedded driver can run its network over a backend of the caller (step 5 of
  ADR-0145, #1566): `EmbeddedDriver::with_backend`, and on Linux
  `EmbeddedDriver::with_ipc_backend`, take a value of any
  `karyos_io::backend::driver::Backend`. `EmbeddedDriver` and
  `NetworkShutdown` have the backend as a second type parameter, whose default,
  `net::DefaultBackend`, is the operating system's sockets: code that names no
  backend compiles and behaves as before. A driver over a backend whose halves
  are not `Send` is not `Send` either. A backend given with a configuration
  without a network is refused with `DriverError::BackendWithoutNetwork`. All
  of this is unstable until R-CORE-26.
- Until step 6 of ADR-0145 the driver calls neither `Backend::poll` nor
  `Backend::detach_bound`, and takes `Progress::NotYet` as a final failure of
  the endpoint. A backend that needs one of them cannot be used yet.
- Redundant paths and `etf` declarations still need addresses that the
  operating system knows, whatever the backend. Over a backend that is not the
  default one, a channel refused for its paths names the first address that no
  interface of the host has (`DriverError::UnknownInterface`). (#1566, #1603)
