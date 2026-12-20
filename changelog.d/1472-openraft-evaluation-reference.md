### Changed

- The isolated Raft evaluation proposes OpenRaft 0.10.2 as a differential
  reference (karyos#1472). Its adapter now uses an owned mutex guard.
  The new lifecycle tests cover release, cancellation, unwinding and
  transfer between threads. The shipped Cluster and the historical C5
  comparison are unchanged. This proposal awaits admission.
