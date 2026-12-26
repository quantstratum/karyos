### Added

- A conformance suite for network backends, `karyos-io-conformance` (step 8 of
  ADR-0145), with a backend in memory over which it tests itself. It is internal
  to the workspace, not published, and unstable until R-CORE-26. (#1566)
- The text of `karyos_io::backend::driver::Backend` says when the address of an
  endpoint and its share of the backend are free again. The address is free at
  the latest after the next `Backend::poll` once the endpoint has ended. The
  share waits for evidence that the device has nothing of the endpoint any more,
  so a new endpoint can begin with fewer free slots than it asked for. (#1566)
