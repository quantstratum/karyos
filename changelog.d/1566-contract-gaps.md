### Added

- `karyos_io::backend::OpenError` has the value `NoCapacity`: the backend has no
  free queue or port left for another endpoint. The driver takes it as final, not
  as `NetworkBusy`. Unstable until the backend contract has a version
  (R-CORE-26). (#1566)
