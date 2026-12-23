### Changed

- The macOS CI job runs in a virtual machine on a Mac of the project, made for
  one job and deleted after it, no longer on a GitHub-hosted runner. GitHub
  cancels a job that waits too long for an arm64 Mac runner, which turned runs
  of `main` red with nothing failed. On `main`, a newer merge replaces a
  macOS job that is still pending. While that Mac is off the job waits, and
  GitHub cancels it after 24 hours. (#1543)
