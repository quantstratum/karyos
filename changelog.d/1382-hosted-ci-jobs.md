### Fixed

- `scripts/package-libkaryos.sh` reads rustc's `native-static-libs` note whatever colour its caller asked of cargo: it builds the static library with `--color never`. With `CARGO_TERM_COLOR=always` in the environment, as the hosted workflow sets it, the note came with colour codes, the script found none and stopped with "rustc printed no native-static-libs for the staticlib" after a build that had succeeded; the package it produces is unchanged (karyos#1382).
