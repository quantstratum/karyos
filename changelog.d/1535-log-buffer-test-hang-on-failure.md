### Fixed

- Five concurrent log buffer tests could hang instead of failing when any
  thread panicked. The three contract tests that pause a writer now keep
  `resume_tx` inside the `thread::scope` closure so that a panic on the main
  thread drops the sender and unblocks the writer. The region test now uses
  `Team` so a panic of the writer ends the reader's `Pending` loop. The
  observer test now sets a `poll_done` flag after `poll` returns so the
  reclaimer does not spin for ever when `poll` returns before the copy hook
  runs. (#1535)
