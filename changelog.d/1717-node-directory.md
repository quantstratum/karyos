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
- `Disk::create_dir` in `karyos-archive`, with a default that does nothing,
  for a disk whose directories exist as soon as a path names them. A disk
  that forwards to the file system must forward it too (karyos#1717).
