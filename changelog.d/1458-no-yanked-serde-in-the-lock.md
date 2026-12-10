### Fixed

- `Cargo.lock` no longer pins a yanked crate (karyos#1458): `serde`, `serde_core` and `serde_derive` move from 1.0.229, which crates.io yanked, to 1.0.230, and nothing else in the lock changes. The hosted "Advisories" job (cargo-deny) failed on `main` with `error[yanked]` for the three. The minimum Rust version `serde` and `serde_core` declare rises from 1.56 to 1.71 (`serde_derive` already declared 1.71), below the workspace's toolchain; `deps/dependencies.md` records it.
