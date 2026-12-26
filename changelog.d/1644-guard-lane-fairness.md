### Changed

- `Probe::Held` now carries full DRR scheduling semantics: the lane's visit and deficit are preserved, the cursor advances without forfeiture, and no other lane may draw a new quantum while this lane waits for the rate bucket (Rules 2-4, 6-7, karyos#1644). Two busy lanes under a guard's message or byte rate now share the rate fairly instead of one starving the other.
