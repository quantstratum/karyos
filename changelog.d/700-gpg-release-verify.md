### Added

- `scripts/verify-release.sh` verifies a release directory offline: `SHA256SUMS`, then every signature by the pinned fingerprint in a throwaway keyring. `make sign-release-check` (part of `make pre-push`) runs both scripts against throwaway keys with each tampering and refusal case.
