### Changed

- `karyos-driver` agent threads now hold their endpoint halves in thread-local
  `AgentHalves` / `NetworkHalves` tables rather than inside `AgentCore`, and
  close and return held and unread halves on the agent thread when stopping or
  failing (step 3 of ADR-0145, #1566). In `Shared` mode the driver takes the
  halves out of both tables at once when an agent fails, not first at the close.
  For callers of the agents: `do_work` of `SenderAgent`, `ReceiverAgent` and
  `NetworkAgents` takes the table of halves, and always the same one for an
  agent; `take_halves` of the two agents is gone, use that of the table or
  `Stopped::halves`; `Endpoints::reclaim` takes the halves that the agents
  gave back.
