### Added

- Version 1.0 of the network backend contract is released
  (`karyos_io::backend`, ADR-0147, R-CORE-26). `karyosd --versions` says
  `"released":true`, and so does
  `karyos_io::backend::driver::SERVED_CONTRACT_RELEASED`. A backend that is
  written for it and keeps its rules builds and works, without a change, over every
  release that serves major 1. An addition that leaves such a backend correct as it
  is raises the minor. Everything else is a new major, and the changelog then says
  what a backend must change. The items of the contract are no longer marked as
  unstable. The backend in `scripts/frozen-backend` is frozen with it, and each gate
  runs it. Not promised, as before: the driver and the daemon, the conformance suite,
  and the entry points that take a backend (`EmbeddedDriver::with_backend` and
  `with_ipc_backend`, and in `karyos-tools` `Daemon::start_with`, `Daemon::run`,
  `args::parse_with`, `IoSchema` and `signals::stop_flag`): a release may change
  these, and its changelog says what to write instead (karyos#1673).
