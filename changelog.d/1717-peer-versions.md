### Added

- `--versions` of every binary reports `cluster_peer`, the versions of the
  messages between the servers of a Cluster that the build writes and reads,
  under the rule `cluster-peer-readers-first`: each side reads the version
  that the other writes. The compatibility matrix has the surface. It is
  absent from 0.1.0-alpha.9 and 0.1.0-alpha.10, which get a column of
  their own, not covered against `main` until a two-build run
  (karyos#1717).
