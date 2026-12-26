### Fixed

- `Daemon::start` of `karyos-tools` refuses options that name another I/O
  backend than `sockets`, with the new `StartError::Backend`. Options read with
  a schema that registers another backend could name it, and the daemon ran over
  sockets without a word. A `match` on `StartError` without a wildcard arm has to
  name the new variant. `karyosd` itself registers only sockets, so nothing
  changes for it. (#1566)
