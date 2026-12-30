### Changed

- A `persistent::PersistentNode` of `karyos-cluster` gives one outcome for
  each request and registration that it took, whatever room its host leaves
  (ADR-0152 section 5). An entry whose largest answer has no room in the
  output waits in the log, and nothing changes at it or after it; an unknown
  outcome without room waits in the node and keeps its place among the open
  requests. Consensus goes on, and each call returns `Left`: the entries and
  outcomes that wait, and which part of the output is full. A node that went
  down hands out what it owes in later calls (karyos#1717).
- `PersistentNode::request` and `PersistentNode::register` take a client's
  message with a token of 16 bytes, which comes back with the answer and is
  never in the log. They refuse the number 0 and a voter's as a client.
  `tick` and `receive` have no outbox any more: what goes to clients, and
  what is theirs between two servers, is in the `output::NodeOutput`, still
  as values, each counted with the length that its message will have.
  `OutputSizes` gains `clients`, at least 1,048,659 bytes, and
  `OutputTooSmall` gains `part`, which of the two is too small. `deliver`
  borrows a client's message or answer from another voter: after
  `DeliverError::Full` the host still has it and delivers it again. An answer
  to another client than the one that it is for is refused. So is everything
  else, with `DeliverError::Unserved`, which a message of the core gets too:
  `DeliverError::Core` is gone, and so are `refused_snapshots`, `buffer` and
  `recycle` (karyos#1717).
- `PersistentNode::close` returns a `Closing`: the directory is free at
  once, `Closing::drain` hands out the unknown outcomes as there is room, and
  `Closing::finish` returns the result of closing the log (karyos#1717).
- A `PersistentNode` refuses session bounds whose longest reply does not fit
  its largest frame: in its configuration, in a snapshot that it opens, and in
  its log, where they stop it with `NodeFault::Replies`. In a log that has none,
  the session bounds are the first entry after the one that opened the
  leader's term. `NotTaken::BoundsPending` asks a client to try again until
  the log has them, which `RaftLog::first_bounds` tells without a read. A
  registration that waits for them in a log without an index left has an
  unknown outcome. The crate stays internal (karyos#1717).
