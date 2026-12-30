### Changed

- **Breaking:** `CloseAck` is `#[non_exhaustive]` and has a new field, `destinations`. Code outside `karyos-driver` can no longer build one, and a pattern that takes it apart needs `..`. Only `EmbeddedDriver::close_guard_ack` gives one. A later field will not break such code again (Part of `karyos#1702`).
