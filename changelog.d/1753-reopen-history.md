### Changed

- **Breaking:** `DestinationRemoval` is `#[non_exhaustive]` and has a new field, `sender`: the guard sender that removed the destination, as `CloseAck` names it, and `None` without a guard. A membership is of one sender, and after a reopen another one can have the same slot and generation. Code outside `karyos-driver` can no longer build a `DestinationRemoval`, and a pattern that takes it apart needs `..` (Part of `karyos#1753`).
