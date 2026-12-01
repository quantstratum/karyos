### Added

- A replicated guard close on a member's ingress publication cuts that member's traffic end to end: the close the Cluster decides reaches the member's driver through the agent's delivery loop and gates the guarded publication for every ingress session on it, while other members' publications keep flowing (tested end to end in karyos-agent's `replicated_guards` tests; `karyos_cluster::ingress` documents it). Part of karyos#743.
