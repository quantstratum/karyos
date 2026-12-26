### Fixed

- Over a backend that waits for its link or resolves its next hop, a datagram
  that a flush gave back stayed unknown to the repair path. If it was the last
  one of a stream, its receivers did not get it until something else was
  published, and a removal did not end as drained. It now counts as a datagram
  lost on the way, and a repair sends it, under the guard and the rate of a
  first send. A timed lane without cancel-on-deadline sends it late. With
  cancel-on-deadline the lane aborts with `DeadlineMissed`; this can happen for
  the first datagram to a next hop that is not resolved yet. The sockets
  backend gives no datagram back like this, and nothing changes for it.
  (#1634)
