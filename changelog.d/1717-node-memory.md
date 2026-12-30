### Changed

- A `TimedNode` of `karyos-cluster` owns the memory for the entries that it
  receives, proposes and applies, and no longer takes it from its thread's
  pool: 128 entries of 65,581 bytes and short ones for its queue (ADR-0152
  section 5). It is reserved before the node touches its directory, with the
  new `StartError::Memory` when that fails, moves with the node to another
  thread, and is freed when the node goes down. A start refuses only
  a queue that would take more than 256 MiB, above 812,595 entries with
  three voters on a 64 bit target, and no longer a large
  `in_flight_entries`. A node that opens reads its log back 64 entries at a
  time, where it held the whole log in memory once more. What a leader
  sends as a value still takes its memory from the allocator. The harness keeps its pool. The
  crate stays internal (karyos#1717).
- A `ClusterNode` and a `TimedNode` are `Send` when their service, their
  disk and its file type are. `node::Storage::hold` and `ClusterNode::with_hold` take a
  `Box<dyn HoldSource + Send>`: a `Retention` is one when its journal, its
  disk and that disk's file type are `Send` (karyos#1717).
