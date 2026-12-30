### Changed

- Backend contract: once an endpoint, its halves or seats, and what the halves gave back
  have been dropped, nothing of the endpoint is submitted any more, in whatever state it
  was. So the driver knows what became of the pending items of an endpoint that failed for
  good. The case `halves_send_nothing_once_their_endpoint_is_gone` of the conformance
  suite looks at it. A backend whose pending items go with these values changes nothing;
  one that keeps them elsewhere, and still sends them later, has to discard them. The
  sockets backend kept the rule already (karyos#1734).
