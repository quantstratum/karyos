### Added

- `karyos-cluster` has a node over a directory of its own
  (`persistent::PersistentNode`), the ground for the node of the
  `karyos` facade (ADR-0152 section 2). `create` and `open` are apart: the
  first refuses a directory that holds a node or anything it did not leave
  itself, and goes on with a creation that a crash cut short; the second
  refuses a directory without its records, of another cluster or of other
  voters. The voters are a durable record, `cluster-members`. One node at a
  time has the directory. The membership is fixed: another one in the log, a
  snapshot or an append stops the node before it takes it. The log is never
  purged. The crate stays internal, and the facade does not export it yet
  (karyos#1717).
- `Disk::create_dir` and `Disk::entries` in `karyos-archive`, for an owner
  that makes a directory and must know all that is in one. Both answer
  `Unsupported` by default; `StdDisk` has them, and follows no symbolic link
  in either (karyos#1717).
