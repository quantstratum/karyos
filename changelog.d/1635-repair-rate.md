### Fixed

- A datagram that a guarded publication's sender took back unsent, and that
  then left for the first time as a repair, is checked and charged as a first
  send: the guard word and the lease at its exposure, and the rate. It went
  out free of the rate before, over redundant paths when a path that alone
  held it was reset or left the live set. A repair that the rate cannot pay
  for waits, and holds up no other. Repairs of what was sent stay free
  (karyos#1635).
