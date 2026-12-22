### Fixed

- A handler of a guarded concurrent publication's `poll_outcomes` that
  unwinds no longer loses its record. The shared outcome reader releases the
  reservation and ends the stream only after the handler returns, so the next
  poll delivers the same record again, or a final `OutcomesLost` with an
  unknown count when the handle was faulted and its record overwritten in
  between (karyos#1493).
