### Changed

- Backend contract: the text now says what follows for an endpoint that is gone. Once an
  endpoint, its halves or seats, and what the halves gave back have been dropped, no TX
  item of it is submitted any more, in whatever state it was. So the driver knows what
  became of the pending items of an endpoint that failed for good. This is no new rule,
  and the contract stays at 1.0: an item is submitted only in a flush, after its gate
  check, and one that stayed pending needs another flush. The case
  `halves_send_nothing_once_their_endpoint_is_gone` of the conformance suite looks at
  it. A backend that still submits, after these drops, items that were not submitted
  before broke 1.0 already and has to discard them. Frames that were submitted keep their
  storage until they are released. The sockets backend kept the rule already
  (karyos#1734).
- `karyos_io::sockets::endpoint::tx_discarded_on_drop` says when a count is no driver bug:
  the driver dropped an endpoint that failed for good, or whose agent did not stop in
  time. It counts as before (karyos#1734).
