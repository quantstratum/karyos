### Fixed

- While publications kept the send buffer of a socket full, the sender's path
  heartbeats and session aborts found no room there. An idle path could look
  dead to its receivers, and an abort could end at its deadline without being
  sent. Now those that found no room get a small place at the start of the next
  cycle. An abort that finds no room goes on at the same receiver as soon as
  there is some; it no longer waits twice as long after each try. A receiver
  that the kernel has no buffers for (`ENOBUFS`) is tried again at once and
  holds up no other one. (#1624)
