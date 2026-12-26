### Fixed

- A datagram that no first send of a guarded publication carried, and that
  then left for the first time as a repair, is checked and charged as a first
  send: the guard word and the lease at its exposure, and the rate. It went
  out free of the rate before: over redundant paths when a path that alone
  held it was reset or left the live set, and on any path when it could not
  be sealed or queued. A repair that the rate cannot pay for waits, and the
  first sends of every lane wait behind it, so that it gets its tokens; other
  repairs go on. A repair of what was sent, as a first send or as a repair,
  stays free (karyos#1635).
