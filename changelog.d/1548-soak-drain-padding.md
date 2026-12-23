### Fixed

- `karyos-bench soak` could fail a healthy run with `drain_incomplete` when the
  run ended on the padding of a term. The subscriber looked for its drain target
  after a poll, so it could stop on a poll that ran before the padding was
  written. It now looks before the poll, in both modes. (#1548)
