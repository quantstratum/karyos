### Fixed

- A guarded publication over redundant paths no longer records `Aborted` for a
  message of which one path may have sent a copy. It did so when the guard closed
  while another path still held its copy. The record is `Unknown` now. A message
  of which no copy can have left is still `Aborted` (karyos#1730).
