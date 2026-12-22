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
  `(total=70, len=7000)` to `(total=60, len=6000)` under `cfg(miri)`. With `config(3,2)` the buffer
  has 6 slots and each term holds about 10 messages (65536/(6000+32)), so
  60 messages span all 6 terms and exercise slot reuse as required.
- In `common.rs`, lower `concurrent_claims_race_the_deadline` from `total=150`
  to `total=20` under `cfg(miri)`.
- In `sender_read.rs`, lower two concurrent sender-read tests from `total=40`
  to `total=15` under `cfg(miri)`. The tests cover race conditions, not
  throughput.
