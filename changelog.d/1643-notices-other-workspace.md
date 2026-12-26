### Added

- `scripts/release-notices.py` writes and checks the third-party notices for a
  package of another Cargo workspace that is built on the karyos crates, with
  the reviewed tables of this repository: `--workspace`, `--package` and a free
  name in `--artifact`, with `--features` and `--no-default-features` as for the
  build. The file names the crates of that workspace, whose notices it does not
  have. `--no-libraries` leaves out the section on shared libraries, for a
  workspace that names those itself. A crate without a reviewed text is refused
  there too. The notices of the artifacts of this repository do not change
  (karyos#1643).
