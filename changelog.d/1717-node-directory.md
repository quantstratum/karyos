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
  purged. The directory is the node's alone, and no file in it may share an
  inode with a file outside: a copy made of hard links (`cp -al`, or the
  live directory as `--link-dest`) breaks as the node goes on, and a real
  copy of a stopped node is good. The crate stays internal, and the facade
  does not export it yet (karyos#1717).
- `Disk::create_dir`, `Disk::entries` and `Disk::kind` in `karyos-archive`,
  for an owner that makes a directory and must know all that is in one. They
  answer `Unsupported` by default, and `StdDisk` has them. `entries` tells
  a symbolic link in the directory from a file, and `kind` tells one at a
  path; neither tells a hard link or a mount (karyos#1717).
