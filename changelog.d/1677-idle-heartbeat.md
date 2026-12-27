### Fixed

- An idle publication goes on with its heartbeats after a send error, for
  example while the network is unreachable for a moment. Before, one such error
  stopped them until the publication sent new data, so a receiver dropped its
  image at the liveness timeout. The last frame of a removed publication had the
  same fault, and the end of its stream never left. Each error counts in
  `send_faults`, and is tried again after a pause: an interval for a heartbeat,
  an eighth of one for the last frame. Toward several destinations it counts as
  a fault of the destination, so an optional one is removed after three in a
  row. Lanes whose frames are due in the same cycle count as one, others each
  count, so three can come within one interval (#1677).
