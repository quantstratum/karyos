### Changed

- A `TimedNode` of `karyos-cluster` applies its committed entries from its
  log, at most 1,024 entries and 1 MiB of frames in each call, and goes on in
  the next one (ADR-0152 section 5). With a log of more committed
  entries than 64 Readys hold, 4,096 under `Limits::W2`, its first drive after
  every open stopped it, and now it goes on. Votes, appends and
  heartbeats go on during a long replay. `ClusterNode::behind` says how many
  entries are left. After a failed write nothing more applies, and an entry
  that cannot be read back stops the node. Its leader proposes the session
  bounds, the timer firings and the guards' entries once an entry of its own
  term has applied. The harness's node is as it was. The crate stays internal
  (karyos#1717).
