### Added

- `scripts/frozen-backend` is a whole network backend outside the workspace, with
  public items only, for version 1.0 of the backend contract. From the release of
  that version on it changes only with a new major, so a gate that builds and runs
  it shows that a backend of the same major still works. `make frozen-backend-check`
  runs the conformance suite, a driver and, on Linux, a daemon over it, and is part
  of `make pre-push`. It can also serve as an example. (#1673)
