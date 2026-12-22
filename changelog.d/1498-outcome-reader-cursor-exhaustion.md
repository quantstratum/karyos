### Fixed

- The outcome record at the last sequence, `u64::MAX`, is delivered or
  skipped once. Its poll returns the records it read, and a later poll with a
  nonzero limit returns `OutcomeError::Exhausted` instead of handing the same
  record to the handler again. A final `OutcomesLost` there ends the stream as
  at any other sequence (karyos#1498).
