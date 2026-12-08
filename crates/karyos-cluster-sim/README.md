# karyos-cluster-sim

The public simulation surface of the Karyos Cluster (R-CORE-4): a
deterministic, seeded run of several nodes on skewed virtual clocks over a
faulty network, with a simulated disk. A run is a function of its seed.

A run can carry the guard kill: an operator's close through the replicated
guards on the leader, delivered on every server through a
`karyos_cluster::guard_delivery::ManagedPort` the consumer supplies. The
crate has no driver of its own (it does not depend on `karyos-driver`), so its
check covers a kill only up to its delivery to that port. Proving that
sends stop after the kill is the consumer's job, with its own driver behind
the port.

Licensed under Apache-2.0.
