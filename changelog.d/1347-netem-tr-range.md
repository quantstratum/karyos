### Fixed

- `scripts/netem-test.sh` and `scripts/sim-arch-compare.sh` name their
  target volume with the portable `tr` set of `scripts/linux-test.sh`
  (the hyphen last). The Linux `tr` read `.-\n` as a reversed range and
  exited, so `scripts/netem-test.sh` failed on every Linux host before
  Docker started (karyos#1347).
