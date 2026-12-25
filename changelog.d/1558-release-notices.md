### Fixed

- Every release archive now holds `THIRD-PARTY-NOTICES.txt`: the copyright
  notices and licence texts of the crates and of the Rust standard library
  inside it, and on Linux those of glibc and `libgcc_s`, which it links
  dynamically. The archives carried only the licence of Karyos. A crate without
  its licence text, or a shared library that nobody reviewed, stops the
  release, and `make release-notices-check` finds it before. `scripts/verify-release.sh`
  refuses an archive without the file, except in the releases up to
  0.1.0-alpha.9, which were published without it. (#1558)
