### Added

- `CloseAck::destinations`: for each applied sender with a list of destinations, one row for each membership with the last range of every lane that was provably handed over for it, the newest ended ones included, and the count of those that are gone. The rows are read together with the epoch, the positions and the work in flight. No sender of the driver has a list yet, because it still refuses a guard with destinations, so the field is empty (Part of `karyos#1702`).
