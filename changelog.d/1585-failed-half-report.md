### Fixed

- When a half of a network endpoint and a network agent failed at about the
  same time, the error log could miss the failed half (`EndpointHalfFailed`),
  which can name the cause of the agent's failure. The driver now records it
  also when the agent fails in the same cycle, by an error or a panic, when the
  report was not read yet, and when the network closes before it was read. The
  record then says that the driver no longer resets the endpoint. (#1585)
