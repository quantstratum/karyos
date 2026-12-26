### Changed

- A stop of the network driver of `karyos-driver` waits for a backend that
  answers `Progress::NotYet` (rule 10 of ADR-0145): once per millisecond it
  polls the backend and asks every endpoint that is not done, until each one is
  or fails. So `close_network`, and a drop of the driver, take as long as the
  longest bound of the backend. The driver serves nothing meanwhile and its
  heartbeat stands still. An endpoint that was being reset is dropped once its
  reset is done. One that the backend cannot finish has a record in the error
  log. Sockets are done at once.
- For callers of the agents: `Endpoints::reclaim` takes the agents by value and
  the driver clock. It drops the agents before the first retirement, so that no
  receive shard still holds a socket then, also after an agent failed. An
  endpoint that fails at the stop counts in `EndpointCounters::failed`. (#1566)
