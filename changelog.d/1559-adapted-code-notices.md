### Fixed

- `THIRD-PARTY-NOTICES.txt` of a release archive names the origin of code that
  `aes`, `cmov`, `curve25519-dalek`, `libc`, `once_cell`, `rustix`, `sha2`, `tracing-subscriber`,
  `typenum`, `winnow` and `zeroize` took from others without a copyright line
  (`deps/notices/adapted.tsv`). A comment that says that code came from others
  stops the release until a row for it is written or `deps/notices/remarks.tsv`
  says why none is needed. `make release-notices-check` compares the notices of
  the standard library with its sources. The script finds more forms of a notice
  in the sources of a crate, keeps the terms that blank lines split from it, and
  reads the tests, benchmarks and examples of a crate too.
  `scripts/verify-release.sh` compares the file as bytes, so that blank lines at
  the end and NUL bytes are refused. (#1559)
