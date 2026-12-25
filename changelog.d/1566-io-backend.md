### Added

- `karyos_io::backend::driver` has the traits `Backend` and `Seat`, with
  `Seats`, `Progress` and `EndpointRequest`: how the driver will open, reset,
  reopen and retire the endpoints of any backend, and hand each half to its
  agent's thread without the half being `Send`.
  `karyos_io::sockets::backend::Sockets` is the sockets backend behind them.
  `OpenError` has two new values, `BoundExpired` and `HalvesNotJoined`. The
  driver does not use any of it yet, and all of it is unstable until the
  backend contract has a version (R-CORE-26). (#1566)
