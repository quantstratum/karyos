### Fixed

- A reliable publication goes on with its repairs after its repair queue
  faults in a way that only a reset of the endpoint clears, for example after
  a repair whose exposure the backend cannot prove. Before, it repaired
  nothing more until something else reset the endpoint, so one datagram lost
  after that could stop the stream. Now it asks for the reset itself, as it
  does for a lane: over redundant paths of the endpoint of that path alone.
  The new driver counter `network repair queues lost` counts these queues
  (karyos#1667).
