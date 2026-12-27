### Added

- `karyos_tools::signals::stop_flag` registers `SIGTERM` and `SIGINT` and
  gives the flag that `Daemon::run` takes, so a daemon built on
  `karyos-tools` needs no signal handling of its own. Unstable, as
  `Daemon::start_with` is. `karyosd` and `karyos-trace` use it and behave as
  before (karyos#1670).
