### Fixed

- The `libkaryos release artifact` CI jobs now run `cargo fetch --locked`
  before `make libkaryos-release-check` so `scripts/release-notices.py` can
  run `cargo metadata --offline --locked` with all workspace packages in the
  registry cache. (#1562)
