### Changed

- The macOS CI jobs of `main` share one concurrency group, so a newer merge
  replaces one that is still pending. GitHub cancels a job that waits too long
  for an arm64 Mac runner, which turned runs of `main` red with nothing
  failed. (#1543)
