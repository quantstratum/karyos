### Added

- The conformance scenario `abi.manifest.older.minor` covers the row "older minor ABI client against a newer library": a client of the released header 0.1.7 (v0.1.0-alpha.4) runs against the newer library, and a format 2 scenario's new `released` header makes the runner check every sized struct it passes against that header's struct manifest, `crates/karyos-ffi/abi/released/0.1.7.txt`, which the libkaryos package now ships under `share/karyos/abi/released/` (karyos#948).
