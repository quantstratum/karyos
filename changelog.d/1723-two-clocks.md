### Fixed

- A Cluster node can run on real clocks. `ClusterNode::tick` takes one
  number, runs one election tick for each unit of it and stamps the entries
  with it, so a host that passed nanoseconds never got a stable leader, and
  one that passed a count of steps had sessions that never expired by time.
  `node::TimedNode` takes a `timed::ClockSample` with a monotonic clock
  and an event time, both in nanoseconds, and starts its core under a
  `TimeoutProfile`, also when it joins or restarts. The monotonic clock
  drives elections, heartbeats, the seal of an idle log (after one second)
  and the interval between lease renewals. The event time stamps entries and
  decides due timers and leases, never below the log's own time. Steps
  shorter than a tick add up, a long pause leaves no debt of ticks, and a
  monotonic clock that goes back gives no time and is counted. A start that
  the core refuses returns the reason, and so does a log or a snapshot that
  cannot be read back: the node stays down and a later restart may work.
  `ClusterNode` also stays down now when its snapshot cannot be read back,
  where it went on without it. A leader proposes no lease renewal whose
  lease would end past `u64::MAX`, since that entry stopped every replica. A
  `TimedNode` has no replicated guards yet. `NodeError` gains `Core` and
  `Clock`. `ClusterNode::tick` stays as it is, for a harness that counts
  steps. The node is internal, and the clock contract is section 4 of
  ADR-0152, Proposed until it is accepted.

  **Migration.** Recorded logs and snapshots keep their bytes and replay to
  the same state. A directory whose event times are a count of steps is not
  supported on a `TimedNode`: its sessions would expire and its timers fire
  at the first real time. Nothing converts it and nothing detects it, so
  start from an empty directory (karyos#1723).
