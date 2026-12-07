### Changed

- A purge's cutoff is checked as a write start before its seals, and only then against the store's durable position. A write start past the durable position, which only a store under no sync can have, after a segment finished unsynced, was refused `not_a_write_start` and is now refused `not_sealed`, since the seals cover durable bytes only: a caller that matched on `not_a_write_start` for that case now sees `not_sealed`. A cutoff inside a write, below the start or past the written end is still refused `not_a_write_start` (karyos#1398).
