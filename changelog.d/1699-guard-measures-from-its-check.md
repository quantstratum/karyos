### Fixed

- A managed guard measures a handoff from the clock reading that its check
  compared with the cutoff, not from the backend's reading just before the
  send. A sender that the host stopped between the two went out later than
  `managed_handoff_bound` allows, and nothing latched, counted or reported it.
  The cutoff itself held. `Breach::t0` is now the time of the check. The bound
  therefore covers what the backend does between the check and the send as well.
  Over the sockets backend on Linux x86-64 loopback that was 0.06 to 0.23 us in
  the median, next to 4 to 10 us for the send, and 33 us at most in 321,000
  handoffs on idle cores, where none took 1 ms. With two busy threads for each
  core, 683 of 279,000 handoffs took more than 1 ms, against 666 by the earlier
  measure. The default stays 1 ms. An operator who declared a bound close to the
  time of a send should measure it again: one late handoff latches every managed
  guard (karyos#1699).
