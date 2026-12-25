### Changed

- `karyos-driver` agent threads now hold their endpoint halves in thread-local
  `AgentHalves` / `NetworkHalves` tables rather than inside `AgentCore`, and
  close and return held and unread halves on the agent thread when stopping or
  failing (step 3 of ADR-0145, #1566).
