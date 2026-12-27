### Fixed

- An idle publication goes on with its heartbeats after a send error, for
  example while the network is unreachable for a moment. Before, one such error
  stopped them until the publication sent new data, so a receiver dropped its
  image at the liveness timeout. The last frame of a removed publication had the
  same fault, and the end of its stream never left. Each error counts in
  `send_faults`, and is tried again after a pause: an interval for a heartbeat,
  an eighth of one for the last frame. Such frames carry no data, and their
  errors do not count toward the limit that removes an optional destination:
  only errors on data do, as before (#1677).
