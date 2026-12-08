### Changed

- The Archive's start settles a recording a crash left open within what
  its sync policy can have left unsynced (ADR-0134): it reads whole, and
  checks against each write's checksum, only the last segment under the
  per-segment policy, the last five under the interval policy, and every
  segment under no sync. It checks the segments before those from their
  index and their data file's length. A start no longer reads every byte
  of a large crashed recording, which could pass `--startup-timeout` on a
  slow device. A byte changed after its sync in an older segment is left
  to `karyos-catalog verify` and the seal checks; a restore still reads
  its segment whole (karyos#1422).
- `karyosd`'s `startup deadline missed` line ends with the step of the
  Archive's start under way, after `during`: for example, the settle of a
  named recording (karyos#1422).
