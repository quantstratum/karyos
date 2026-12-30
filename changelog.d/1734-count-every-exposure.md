### Fixed

- The acknowledgement of a guard's close counts everything of the publication that
  may still leave, not only its messages: a repair, also one of a message that had
  left before, a heartbeat or a last frame, and a control, such as an ANNOUNCE, an
  ANSWER, an ERR or a reply to an RTTM. Until now a close could be effective
  while the backend had not said what became of one of them. Each counts from a
  report that is missing, unknown or contradictory until the endpoint has ended the
  epoch that it left in, or, for a control, until its queue is closed, or, for a
  destination that is removed, until its queues and its route are. That the
  sender gave its half back ends nothing. They take no tokens of the rate and change
  no outcome of a message, except that a repair in doubt that can have been the first
  exposure keeps what it holds from being `Aborted`.
  A queue with such a datagram takes nothing more, also no message, and the
  publication asks for the reset of its endpoint: with a missing or contradictory
  report too, where the queue stayed in use before. The queue of a control is closed
  instead, and the reset is asked for only if that fails or takes too long.
  Publications that share the endpoint share that reset, and those that send controls
  to the same address share that queue. A publication that is removed with something
  in flight writes no last zero: its acknowledgement keeps the count that it had. A
  managed guard goes on listing such a publication as pending; the acknowledgement of
  any other guard leaves it out once it is deregistered. A publication without a guard
  reads its reports as before. SESSION_ABORT is not counted, and what a publication
  answers to a REGISTER is (karyos#1734).
- A full cache of control routes gives away the place of a destination whose queue
  closed and whose route did not. It kept that place until the next cycle, so a control
  to another destination could be refused. This holds without a guard too (karyos#1734).
