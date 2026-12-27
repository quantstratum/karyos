### Added

- A binary can run the daemon of `karyos-tools` over a network backend of its
  own (step 7 of ADR-0145): `Daemon::start_with` takes the options and a value
  of any `karyos_io::backend::driver::Backend`, which does not have to be
  `Send`. `Daemon`, `DaemonArchive`, `DaemonHost` and `DriverHost` have the
  backend as a type parameter, whose default is the operating system's sockets,
  and the functions of `Replications` and `Replicas` take a driver over any
  backend: code that names no backend compiles and behaves as before. The type
  parameter and `start_with` are unstable: a release may change them (R-CORE-26).
- `versions::current_with` and `versions::intercept_with` of `karyos-tools`
  report the backends that a given `IoSchema` registers, for a binary with
  others than `karyosd`.
- The sizing report says that the memory of a network backend that is not the
  default one is not counted.
- The daemon logs a duty cycle error also while its Archive stops, so the log
  says why it ends when the backend ends then. (#1566)
