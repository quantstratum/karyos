### Fixed

- An `AgentRunner` of `karyos-driver` that is dropped without a stop now asks
  its agents to stop. Before, their threads ran on while the caller kept the
  links, and nothing could join them. The drop does not wait: use
  `AgentRunner::stop` for that. (#1566)
