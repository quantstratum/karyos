### Added

- The sender of a publication over a list of destinations can have a guard: one gate for all of them, which everything that leaves asks for each destination (first sends, catch-ups, repairs, ERRs, heartbeats, EOS and SETUP). The copies of a datagram take the tokens of one. A copy that may have left a destination that was removed stays in flight until the queues of that destination are closed or the endpoint is reset. The public calls still refuse a guard with destinations, so no publication has such a gate yet (Part of `karyos#1702`).
