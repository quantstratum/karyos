### Fixed

- `make loom` builds again: the guard lease counts a breach with a compare-exchange loop instead of `AtomicU64::try_update`, which loom's atomics do not provide (karyos#683).
