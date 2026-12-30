### Fixed

- Everything that a publication of a managed guard sends needs its lease, asked for
  with a fresh reading of the clock right before it leaves: DATA, repairs, heartbeats,
  last frames and controls, on every kind of publication. SESSION_ABORT, and what a
  receiver sends, need no lease. Until now not all of them were asked for or judged.
  The handoff of each is now judged as that of a first send. **A control or a heartbeat
  that is handed over later than `managed_handoff_bound` (1 ms by default) is a breach
  like late DATA, also when the lease has long to go.** It stops its publication, which
  does not start again, and the driver latches every managed guard that it has, also
  those of other publications: recover each of them. `managed_breach_limit` late
  handoffs within `managed_breach_window` disable them all until the driver is
  restarted, and so does a single one that the driver records later than
  `guard_cutoff_slack` or in a cycle that came that late. A publication that sends few
  messages and many controls or repairs now meets this more often: measure the bound on
  the host under its load before relying on it.
  A guard that is not managed reads its word once more for each of these frames, and
  no clock. Without a guard nothing changes (karyos#1735).
