### Fixed

- Preserve a rate-held lane's turn and deficit in `Drr::serve` via `Probe::Held` and `LaneGate::rate_held` so two busy lanes under a guard's message or byte rate share the rate instead of one starving the other (karyos#1644).
