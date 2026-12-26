### Changed

- `Probe::Held` now carries the full scheduling semantics for a rate-limited head in `Drr::serve`: the visit is suspended (deficit and credit preserved), the cursor advances without forfeiture, and no other lane may draw a quantum while this lane waits (Rules 2-4, karyos#1644).

### Fixed

- Preserve a rate-held lane's turn and deficit in `Drr::serve` via `Probe::Held` and `LaneGate::rate_held` so two busy lanes under a guard's message or byte rate share the rate instead of one starving the other (karyos#1644).
