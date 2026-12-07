### Fixed

- The `karyos` facade no longer depends on `karyos-archive` and
  `karyos-cluster`, which it never used: a default build of the facade
  compiles 13 crates fewer on macOS and 16 on Linux (ed25519 and
  curve25519, the codec derive, `karyos-io`, and on Linux `syn` 2 among
  them). Its public
  surface is unchanged: it re-exported neither. A crate that uses the
  Archive or the Cluster depends on `karyos-archive` or `karyos-cluster`
  itself, as it already had to. The published README of `karyos` no
  longer says that it re-exports the Archive and Cluster APIs, and
  `make pre-push` checks that the facade's normal dependencies are
  `karyos-client` and `thiserror` alone (karyos#1416).
