### Added

- `make release-checks-selftest` (`scripts/release-checks-selftest.sh`), part of `pre-push` and of the hosted lint job: it feeds the two release checks of karyos#1408 throwaway libraries and archives they must refuse, and ones they must accept. The archives check is its own script now, `scripts/check-artifacts-apart.sh`.
- `make lint-sync` refuses a script under `scripts/` that sets `pipefail` and tests a pipe with a grep that leaves at its first match (`grep -q`, `-m`, `-l`, `-L`), with a self test of the forms it must and must not report, and says what to write instead. The check needs no ShellCheck, so it runs on every host; ShellCheck reports the first form as SC2337 from 0.12.0 on, and `scripts/` is clean under 0.9.0, 0.11.0 and 0.12.0 (karyos#1408).
