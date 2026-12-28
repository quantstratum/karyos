### Fixed

- Backend contract: a queue whose `close_queue` says that more follows takes no claim
  and no flush until it is closed. The rule was there; the text now names the refusal,
  `UnknownQueue`. The case `halves_return_what_they_did_not_send` of the conformance
  suite looks at it between two calls of the close, and two backends that broke it are
  corrected: the one in memory of the suite and the frozen one. The sockets backend kept
  the rule already (karyos#1673).
- `TxHalf::close_queue` also says that `more` counts pending items alone: submitted
  ones do not delay the close, stay with the endpoint, and change nothing in a queue
  that is opened later. The new case `halves_keep_a_new_queue_from_late_completions`
  shows it (karyos#1673).
