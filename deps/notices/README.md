<!-- SPDX-License-Identifier: Apache-2.0 -->

# Third-party notices of the release archives

Every archive of `scripts/release-libkaryos.sh` holds
`THIRD-PARTY-NOTICES.txt` (karyos#1558), written by
`scripts/release-notices.py`. This directory has what that script cannot take
from the packages. The reading of the licences is an engineering reading, not
legal advice.

## What the file lists

- **Crates.** The packages from crates.io that the artifact links on its
  target: the normal dependencies of the package that is built, with its own
  features, from `cargo tree` and `cargo metadata`, `--locked --offline`. Dev
  and build dependencies are not linked and are not listed. `cargo metadata`
  alone would not do: it merges the features of the whole workspace and of
  its tests.
- **Procedural macros.** One that a linked crate uses is listed, because the
  code it writes is compiled in, as `crates/karyos-io/src/xdp/NOTICE` already
  does. What the macro itself depends on runs in the compiler only and is not
  listed.
- **Code that this repository includes.** The files of `repository.tsv`, when
  the artifact links the crate with the feature named there.
- **The Rust standard library.** It is linked statically:
  `rust-std-<version>.txt`, for the pinned toolchain.
- **Libraries linked dynamically.** Those that the binary names (`NEEDED` on
  Linux, the load commands on macOS), from `libraries.tsv`. glibc and
  `libgcc_s` get a notice and their licence texts, the reading of ADR-0030 of
  karyos-native. The libraries of macOS are a part of the system and get none.

## Which licence is taken

Where a crate offers a choice, one is taken: the first in the order MIT,
BSD-3-Clause, BSD-2-Clause, ISC, Zlib, Unicode-3.0, Apache-2.0, Apache-2.0
with the LLVM exception, whose text the package has. MIT comes first because
its text carries the copyright notice that it asks for. Where a crate needs
two licences at once, both are taken. A licence file counts only when it holds
the words of that licence. The `COPYRIGHT` and `NOTICE` files of a package,
and licence files deeper in it, are copied too. When no text has a copyright
line, the authors that the manifest names are given.

## What stops a release

- A crate without the text of its licence and without a row in `crates.tsv`,
  with a licence outside the list above, or from another source than crates.io.
- A shared library without a row in `libraries.tsv`.
- A Rust version without its `rust-std` file, or a crate in its standard
  library that nobody reviewed.
- A notice file of a crate of this repository without a row in
  `repository.tsv`.
- A text that is not the one whose SHA-256 is recorded.

`make release-notices-check`, a part of `make pre-push`, checks the crates of
every artifact and target, so that a dependency without a text fails in the
pull request that adds it.

## Changing it

- **A crate without a text:** find the text at the source of that version, put
  it in this repository, and add its row to `crates.tsv` with the source and
  the SHA-256. The reviewer compares it with the source.
- **A new Rust version:** `rustup component add rust-src`, then
  `python3 -I scripts/release-notices.py rust-std >deps/notices/rust-std-<version>.txt`,
  and remove the old file. Review the difference, and the lists of standard
  library crates at the top of the script against the `[dependencies]` of
  `library/std/Cargo.toml`.
- **A new shared library:** add its row, and its text to `texts/` and
  `texts.tsv` when it needs one.
