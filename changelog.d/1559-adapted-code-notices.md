### Fixed

- `THIRD-PARTY-NOTICES.txt` of a release archive names the origin of code that
  `aes`, `cmov`, `libc`, `once_cell`, `rustix`, `sha2`, `tracing-subscriber`,
  `typenum`, `winnow` and `zeroize` took from others without a copyright line
  (`deps/notices/adapted.tsv`). A source file that says that its code came from
  others stops the release until one is written or `deps/notices/remarks.tsv`
  says why none is needed. The script finds more forms of a notice
  in the sources of a crate, keeps the terms that blank lines split from it, and
  reads the tests, benchmarks and examples of a crate too.
  `scripts/verify-release.sh` compares the file as bytes, so that blank lines at
  the end and NUL bytes are refused. (#1559)
