### Added

- Replicated guards on the shipped Cluster node: `ClusterNode::with_guards` makes a leader propose the guard bounds and renew the lease, `ClusterNode::propose_guard` takes an operator or agent guard entry, and `ClusterNode::take_guard_changes` hands the host every change of the guard table in log order, for the agent delivery loop (karyos#683, karyos#748).
- R-CORE-4 guard kill in the simulator: a kill through a replicated guard runs end to end on three servers, each with the shipped node, a real driver with a managed guard, the agent delivery loop and a gateway, all on simulated clocks (karyos#748, part).
