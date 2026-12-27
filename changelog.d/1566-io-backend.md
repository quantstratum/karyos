### Added

- `karyos_io::backend::driver` has the traits `Backend` and `Seat`, with
  `Seats`, `Progress` and `EndpointRequest`: how the driver opens, resets,
  reopens and retires the endpoints of any backend, and hands each half to its
  agent's thread without the half being `Send`.
  `karyos_io::sockets::backend::Sockets` is the sockets backend behind them.
  `OpenError` has two new values, `BoundExpired` and `HalvesNotJoined`. All
  of it is unstable until version 1.0 of the backend contract is released
  (R-CORE-26). (#1566)
