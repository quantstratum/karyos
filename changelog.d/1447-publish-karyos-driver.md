### Added

- `karyos-driver` is published to crates.io from 0.1.0-alpha.8, the twelfth crate, after `karyos-io` (karyos#1447). It is published for its first consumer outside the workspace, the Python binding, which runs a driver in its own process from Rust. It is internal and unstable, and not supported surface: its README names the public items that exist only for this workspace's tests. `make pre-push` checks that it reaches only published crates.
