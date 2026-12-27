### Fixed

- **Every release from 0.1.0-alpha.2 to 0.1.0-alpha.9 has this fault.** On a
  network channel, one send error on an idle publication's heartbeat, for example
  while the network is unreachable for a moment, stopped its heartbeats until the
  publication sent new data, also when the network worked again. A receiver then
  drops its image at the liveness timeout. The last frame of a removed
  publication had the same fault: after one error the end of its stream never
  left. No setting avoids it; before this release only new data on the lane
  brings the heartbeats back. Now the heartbeats go on. Each error counts in
  `send_faults`, and is tried again after a pause: an interval for a heartbeat,
  an eighth of one for the last frame. Such frames carry no data, and their
  errors do not count toward the limit that removes an optional destination:
  only errors on data do, as before (#1677).
