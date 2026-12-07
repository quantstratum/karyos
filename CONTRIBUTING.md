<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to Karyos

## Changelog

Pull requests do not edit `CHANGELOG.md`. A pull request adds its entry as
a fragment in `changelog.d/` (see `changelog.d/README.md`), and the release
folds the fragments into `CHANGELOG.md`. The entries already under
`[Unreleased]` stay there. An open pull request that still edits
`CHANGELOG.md` moves its entry to a fragment at its next rebase.

## Tests that start processes

Tests run on hosts shared with other jobs, so a test signals only what it
can prove is its own (karyos#1406, karyos#1425):

- A test signals only a `Child` it holds and has not reaped. While a child
  is unreaped its pid cannot be another process's, even after it exits.
  `karyos_sys::test_signal::signal` (feature `test-hooks`) reads the
  child's exit first and sends nothing to a child that has exited; use it
  rather than running `kill` on `child.id()`. `Child::kill` is safe as it
  is: it sends nothing to a child already waited for.
- A test signals a process group only when that same unreaped child leads
  it (spawned with `process_group(0)`), so the group id is pinned too.
- A test never signals a pid read from a file, found by a name pattern
  (`pkill`, `pgrep`) or by a port, and never stops a container by a name
  once the container may be gone: it uses the id Docker returned
  (`docker run --cidfile`, or `KARYOS_LINUX_CIDFILE` of
  `scripts/linux-test.sh`).
- A shell script never signals a background job's `$!` (nor probes it
  with `kill -0`) once the job may have ended: bash reaps a background job
  as soon as it exits, and its pid can then be another process's. A job
  that writes a status file when it ends tells the script it ended; a
  container is stopped by its id (`scripts/container-id.sh`); daemons in
  a container end with the container's main process.
- A helper process that is not the test's own child (a grandchild, or one
  that leaves its group) ends by itself: a bound in its own arguments or
  loop, or a pipe it reads that closes. A test that needs it gone waits
  for that end; it does not kill it from outside.
