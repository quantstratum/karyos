### Changed

- A `persistent::PersistentNode` of `karyos-cluster` sends and takes the
  messages of the consensus as frames of schema 7 (ADR-0152 sections 5 and
  7). `tick`, `deliver` and the new `receive` get an `output::NodeOutput` for
  the frames to the other servers, beside the outbox for the clients. It never
  grows: `OutputSizes::least` is the least that a node takes, and a call with
  less is refused and does nothing. An append without room leaves as a
  heartbeat, is counted in `PersistentNode::lost` and is sent again. The host
  sends the frames and clears the output when it likes; once its log has
  grown to its load, a node allocates nothing to make and read the frames of
  normal work. `deliver` refuses a message of the core,
  which now comes in a frame. A `TimedNode` and the harness's node still send
  values. The crate stays internal (karyos#1717).
- `PersistentNode::receive` refuses, each with an error and a count, a frame of
  another cluster, of no other voter, with another version of the header or of
  the schema, malformed, or accepting entries that the leader does not have.
  None changes the node, and the next good frame is taken (karyos#1717).
- `PersistentConfig` gains `output`. A `PersistentNode` refuses a voter with
  the number 0, which no frame can name: a directory made for one never opens
  again. It refuses a configuration with a capacity for timers other than the
  default of 1,024, which every replica must share. No directory records that
  capacity, so nothing detects one that was used with another
  (karyos#1717).
- `u64::MAX` is no term and no index of a Cluster. A node whose next term it
  would be campaigns no more, and a leader whose next index it would be takes
  no entry. `consensus::ProposeError` gains `Exhausted`, and
  `PersistentNode::exhausted` says which of the two it is (karyos#1717).
