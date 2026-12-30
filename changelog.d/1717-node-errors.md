### Changed

- `node::NodeError` of `karyos-cluster` has three variants more, of a node
  with a fixed membership: `Membership`, `Section` and `NotWhole`. A match
  without a wildcard needs them (karyos#1717).
