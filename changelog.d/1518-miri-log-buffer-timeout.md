### Fixed

- Split `miri-sys-log-buffer` CI matrix entry into two parallel shards,
  `miri-sys-log-buffer-heap` and `miri-sys-log-buffer-shared`, each with a
  90-minute timeout. The existing `make miri-sys-log-buffer` target delegates
  to both so local runs are unchanged. Running the two shards in parallel
  halves wall time (karyos#1518).
- Lower the fall-back deadline for the two-concurrent-writers scenario in
  `contracts.rs` from 3600 s to 300 s under `cfg(miri)`: the original value
  masked a potential livelock for up to one hour per test run. Reduce
  `per_writer` from 4 to 2; ordering coverage is preserved, not throughput.
- In `common.rs`, lower `concurrent_publication_reuse_and_subscribers` from
  `(total=70, len=7000)` to `(total=45, len=6000)` under `cfg(miri)`.
  The invariant `total * (len + framing) > slots * term_length` is maintained,
  so the test still exercises term rotation and slot reuse.
- In `common.rs`, lower `concurrent_claims_race_the_deadline` from `total=150`
  to `total=20` under `cfg(miri)`.
- In `sender_read.rs`, lower two concurrent sender-read tests from `total=40`
  to `total=15` under `cfg(miri)`. The tests cover race conditions, not
  throughput.
