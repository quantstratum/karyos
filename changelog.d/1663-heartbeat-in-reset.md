### Fixed

- Over redundant paths, while the endpoint of one path was reset or had failed
  for good, the heartbeats of the other path could announce a datagram that no
  path had sent. The receivers' NAKs for it were refused, and on a reliable
  channel they closed the image after `range_invalid_limit` of them. For
  example, this happened when the reset waited for a port that was still in
  use. What such a path holds now counts as abandoned as soon as another path
  can send: the heartbeat announces it and a repair on the other path sends it,
  under the guard and the rate. A heartbeat never announces more than that. On
  an unreliable channel there is no repair, so such a datagram is lost, as
  before. (#1663)
- What a path with a failed endpoint held no longer keeps the EOS of a removed
  lane, the effective close of a guard or the outcomes of a guarded publication
  waiting. (#1663)
- The outcome of a message that only such a path held is now `Unknown` as soon
  as another path can send, also in a short reset. Before, the outcome waited
  for the path to come back. `Unknown` does not mean lost: on a reliable
  channel a repair may still deliver the message, and its outcome stays
  `Unknown`. (#1663)
