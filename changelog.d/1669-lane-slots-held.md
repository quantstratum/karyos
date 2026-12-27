### Fixed

- A lane goes on after faults that its backend reports late hold all its send
  slots until a reset of the endpoint. Before, the lane could claim no slot, sent
  nothing more, not even its heartbeat, and nothing asked for the reset. Now the
  lane asks for it, on one path, over redundant paths for the endpoint of that
  path alone, and toward several destinations, where an optional one is removed
  after its limit of faults, as before. A control route with such a queue is
  replaced. The sockets backend does not reach this state (karyos#1669).
