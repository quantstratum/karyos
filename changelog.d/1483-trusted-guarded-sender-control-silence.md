### Fixed

- A guarded publication on a trusted socket now stops sending control frames when its guard close takes effect, even if a lane had already faulted (karyos#1483). The sender discards queued announcements, rejects late registrations and stops replies, heartbeats and repairs for the closed publication. Other publications on the route and a fresh incarnation can still send. An authenticated sender can still send a signed `SESSION_ABORT` for a valid close. If a corrupt guard leaves no valid epoch, the sender reports an interruption without signing an abort.
