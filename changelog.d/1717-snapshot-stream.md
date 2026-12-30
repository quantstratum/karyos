### Added

- `karyos_cluster::snapshot_stream`: a snapshot as the one stream of bytes in
  which a leader will send it to another server (ADR-0152).
  `StreamReader` takes it in pieces of any length, allocates nothing and
  refuses another order of the sections, a kind or a version that this build
  does not read, a length beyond the stream, and a consensus section that is
  not one membership of ids that servers have. `write_stream` writes it under
  the same rules: it checks the sections and their sum first, and then
  reserves the memory, or gives a `WriteError` and changes nothing. Golden
  vectors that were derived from the design note alone check both. No node
  sends or takes a snapshot yet (karyos#1717).
- `PersistentConfig` gains `largest_snapshot`, the bytes of the largest
  snapshot that a server takes. `snapshot_stream::largest_stream` gives
  the least value for the session bounds and the service's parts. A
  `PersistentNode` refuses less in `create` and `open`, with
  `PersistentError::LargestSnapshot`. Session bounds in its log that allow a
  larger snapshot stop it with `NodeFault::LargestSnapshot`, before they
  change the session table; so do those with a reply that is too long. The
  crate stays internal (karyos#1717).
- A `PersistentNode` stops before an entry of the replicated guards in its log,
  with `NodeFault::Guards`, and does not open on a snapshot that has them, with
  `NodeError::Guards`. It proposes none, and applied one that came from
  another leader (karyos#1717).
