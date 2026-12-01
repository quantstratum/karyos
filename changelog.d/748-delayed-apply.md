### Added

- R-CORE-4 hook 2 in the simulator harness: `Action::HoldApply` holds a server's application from a chosen committed entry while its core keeps appending, replicating and committing and the server keeps admitting requests, and `Action::ReleaseApply` applies what waited, in order (karyos#748, part). Triggers of `LeaderAction::CrashBeforeReply` that fire in the same step are now placed at their own drop points.
