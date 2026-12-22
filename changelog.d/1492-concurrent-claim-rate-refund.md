### Fixed

- `ClientConcurrentClaim` now refunds its guarded handle's local rate
  token once on an explicit abort, an uncommitted drop, or a commit
  rejected as `CommitOutcome::Aborted` (such as a deadline abort).
  Accepted commits (including a live claim committed after a seal) and
  claims leaked with `mem::forget` keep the handle's local rate token
  spent, and outcome reservations remain unchanged (karyos#1492).
