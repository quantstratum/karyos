### Changed

- **Breaking:** `agents::AgentCommand` and `agents::AgentLinks` change for code that uses the
  network agents without the driver (ADR-0158, karyos#1790).
  - `AgentCommand::AddSubscription` has a new field, `declared_paths`: `None`, or for a path
    of a multicast channel with two or more `paths` an `Arc<agents::PathCells>`, new and
    exported, to which the receiver writes what it knows of the replies on the path.
  - `AgentCommand` has a new variant, `PathControl`: a `match` without a wildcard needs it.
  - `AgentLinks` has a field that is not public. Only `agents::network_agents` and
    `agents::network_agents_over` make one.
