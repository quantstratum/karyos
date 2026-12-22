# karyos#1518 — Reduce Miri log buffer job duration

The Miri `miri-sys-log-buffer` job was taking 162-357 minutes per run because
the concurrent log buffer tests carry large per-test work counts and a one-hour
fall-back deadline, all multiplied across two test modules (`heap_tests` and
`shared_tests`).

Changes to bring the job under 60 minutes on ubuntu-24.04:

**CI and Makefile** (`#1518`): Split `miri-sys-log-buffer` into two independent
matrix shards, `miri-sys-log-buffer-heap` and `miri-sys-log-buffer-shared`, each
with a 90-minute timeout.  Running them in parallel halves wall time.  The
existing `make miri-sys-log-buffer` target now delegates to both so local
runs remain unchanged.

**`log_buffer_tests/contracts.rs`**: The fall-back deadline for the
two-concurrent-writers scenario was `3600 s` under Miri (a hang mask); lowered
to `300 s`, which is generous for `per_writer = 2` messages but still surfaces
a true livelock within the job timeout.  Reduced `per_writer` from `4` to `2`
under `cfg(miri)`: the goal is ordering, not throughput.

**`log_buffer_tests/common.rs`**: `concurrent_publication_reuse_and_subscribers`
used `(total=70, len=7000)` under Miri—70 rotations with 7 KB messages each,
causing many term-rotation cycles that Miri intercepts atomically.  Lowered to
`(total=15, len=512)`.  `concurrent_claims_race_the_deadline_the_reader_and_the_reclaimer`
lowered from `total=150` to `total=20`.

**`log_buffer_tests/sender_read.rs`**: Two concurrent sender-read tests each ran
`total=40` messages; lowered to `15`.  The tests cover race conditions, not
throughput.

No unsafe code path covered by these tests loses coverage: each test still
exercises every branch including term rotation, back pressure, overrun, claim
abort and deadline service.  Only the number of repetitions is reduced.
