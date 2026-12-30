### Fixed

- With a guard that has a rate, new data leaves again when a repair has waited for
  tokens, the bucket can pay, and only the repair queue or its socket takes nothing.
  The repair kept its turn at the rate and held back first sends for as long as
  that lasted. This holds with one path and with redundant paths (karyos#1732).
