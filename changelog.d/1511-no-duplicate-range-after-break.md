### Fixed

- `verify` no longer reports bytes of a rejected or duplicated seal record past a chain break under two outcomes (SPEC §8.4; karyos#1511). Ranges at or past `journal_break` subtract all already-reported intervals for that recording so neither duplicated seals nor partially overlapping rejected records emit duplicate bytes, while `journal_break` still names the break and `karyos-catalog verify` still exits with `1`.
