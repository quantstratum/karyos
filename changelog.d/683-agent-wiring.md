### Added

- Replicated guards delivered to drivers through the management agent (C9 part b, karyos#683). `karyos_cluster::guard_delivery::GuardDelivery` drives a guard follower against a driver port and a Cluster proposer: each reply is handled before the state after it, which is the follower's re-read; unanswered commands time out into an `Invalidate`; recovery closes are proposed until applied; and an operator close that carries the reserved reason or a token's operation is refused. `karyos_client` gains `managed_guard` and `managed_attach`, completing as `Outcome::ManagedState` and `Outcome::ManagedConfig` (the driver's handoff bound). `karyos_agent::replicated_guards` (feature `replicated-guards`, off by default) provides `DriverPort` over the agent's own client: it sends no command unless the driver's handoff bound equals the agent's. It also provides `ReplicatedGuards`. End to end tests against a driver cover a Cluster close applied to the driver, bounded authority loss at the cutoff, a previous agent's reopen refused after a new attach, and an agent with another handoff bound sending nothing. These are the semantic forms of item 36; the authenticated forms are karyos#075.

### Changed

- `karyos_cluster::guard_follower::ManagedCommand` is exhaustive: the control path fixes its six kinds.
