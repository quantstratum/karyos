### Changed

- `karyos_io::lanes::Left` has a new variant, `Dropped`: a flush gave the head
  back because the link was down or the next hop was not resolved. A caller
  that matches `Left` without a wildcard needs an arm for it. Such a head was
  `Returned` before. (#1634)
