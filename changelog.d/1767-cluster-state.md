### Added

- Agent API v1: `cluster-state CLUSTER`, for every role, answers with what the
  gateway of an attached Cluster reports beside its replication view: the last
  snapshot and the generation, a standby's verified position and recovery
  point, the versions of each member with the pending activation index, and
  the evidence of a rolling upgrade as its tool gave it. Each group is
  `reported`, or `unavailable` with a reason; a value that is not known is
  `null`, never 0, and a group past its bounds is `out_of_bounds`. `ClusterGateway` gains `state`, which reports nothing by
  default. `cluster-view` does not change (karyos#1767).
