### Changed

- Third-party notice generation (`scripts/release-notices.py`) now also reads
  `tests`, `benches`, and `examples`, detects `(c) Name`, `Copyright by Name`,
  `Copyright the Name authors`, and author+licence comments without the word
  `copyright`, preserves notice conditions split across blank lines, and
  includes reviewed adapted-code rows from `deps/notices/adapted.tsv` (`aes`,
  `sha2`, `tracing-subscriber`, `rustix`, `libc`). `scripts/verify-release.sh`
  now hashes the exact bytes of `THIRD-PARTY-NOTICES.txt` so trailing blank
  lines and NUL bytes are detected. (#1559)
