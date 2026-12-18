### Added

- The signed release set carries `karyos-agent` as its own artifact,
  `karyos-agent-<core>-<triple>.tar.gz`, beside `libkaryos` and `karyosd`
  (karyos#1464): an operator closing a guard or reopening it at the
  closed epoch needs no build tree, with the agent protocol's audit
  properties (every close journalled and audited, every reopen
  journalled durable before it is sent and refused without the journal).
  The artifacts-apart check generalizes to the three artifacts pairwise,
  the signing, digest and reproducibility checks cover the third archive
  unchanged, and `crates/karyos-agent/GUARD-OPERATIONS.md` is the
  operator runbook: verification, the privilege model, the wire lines
  and what honest evidence looks like.
  `scripts/evidence-release-guards.sh` produces that evidence against
  the signed artifacts themselves: a close of one of two guards through
  the shipped binaries gates that guard's publications alone, a reopen
  binds a fresh incarnation whose positions continue past the seal, and
  the journal evidences both operations.
