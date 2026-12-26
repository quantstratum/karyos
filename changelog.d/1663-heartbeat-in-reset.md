### Fixed

- Over redundant paths, while the endpoint of one path was reset, the
  heartbeats of the other path could announce a datagram that no path had sent
  yet. The receivers asked for it and were refused, and on a reliable channel
  they closed the image after `range_invalid_limit` refusals, for example when
  the reset waited for a port that was still in use. A heartbeat now announces
  at most what some path has sent. (#1663)
