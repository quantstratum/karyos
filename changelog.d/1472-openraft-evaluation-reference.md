### Changed

- The isolated Raft evaluation uses OpenRaft 0.10.2 as its differential
  reference (karyos#1472), admitted for that evaluation only
  (quantstratum-docs#1502). Its adapter now uses an owned mutex
  guard.
  The new lifecycle tests cover release, cancellation (including last
  outside owner pending and woken waiters), unwinding, cross-thread
  sole-owner transfer, and `Cell` future `Send` bounds. The Linux W2
  real-process companion JSON output now carries the `#1472`
  harness-only evidence stamp and canonical variant label. A narrow
  `eval/raft-candidates/check.sh --miri-sim-mutex` mode and a dedicated
  Linux `eval-miri` CI job (separate from shipped `make miri`) run the
  ten `SimMutex` lifecycle tests under default Miri with the root
  Makefile's pinned nightly, and the evaluation README documents the
  reproduction commands, bundled `protoc` selection, and limitations.
  The shipped Cluster and the historical C5 comparison are unchanged.
