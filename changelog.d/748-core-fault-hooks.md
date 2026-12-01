### Added

- Two of R-CORE-4's core fault hooks in the simulator harness: `LeaderAction::CrashBeforeReply` crashes the leader after an entry is committed and applied but before its reply is released, and the client's retry is then answered from deduplication (C-DEDUP). `Action::ClockStep` and `LeaderAction::ClockStep` move a server's clock ahead at a chosen step, through `ClusterSim::step_clock` (karyos#748, part).
