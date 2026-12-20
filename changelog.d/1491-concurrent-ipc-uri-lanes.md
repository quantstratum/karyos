### Fixed

- `karyos-driver` validates an explicit `lanes` parameter on concurrent
  `karyos:ipc` publication requests against the local stream's configured
  lane count before acquiring a publisher slot or consuming a
  registration, refusing mismatches with `LaneMismatch` and the
  configured lane count as detail while keeping concurrent handles on
  lane 0 and preserving `InvalidPublicationMode`, `UnknownStream` and
  `UnsupportedChannel` refusal precedence (karyos#1491).
