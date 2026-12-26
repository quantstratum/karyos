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

## An artifact of another workspace

A workspace that builds its own binary on the crates of this repository can use
the script and the tables here, from a checkout of this repository that its
crates come from:

```
python3 -I scripts/release-notices.py generate --workspace DIR --package PACKAGE \
    --artifact NAME --target TRIPLE --out FILE --no-libraries
python3 -I scripts/release-notices.py check --workspace DIR --package PACKAGE \
    --artifact NAME --target TRIPLE --no-libraries
```

Cargo and the toolchain are those of `DIR`, and its `Cargo.lock` says which
versions are read. The file is the same, with these differences:

- It lists the crates of this repository, with the text of `LICENSE.md`.
- It names the crates below `DIR` that the artifact links, each with the licence
  that its manifest declares, and says that their notices are not in it. A crate
  of others that was copied into `DIR` is one of them: its notice is for that
  workspace to give.
- It is read for the features of the package that the artifact is built with:
  the default ones, and those of `--features`, or without the default ones
  with `--no-default-features`. Give the same as for the build: what another
  feature links is not in the file. The file says which package and features it
  was read for.
- `--no-libraries` leaves out the libraries linked dynamically, for a workspace
  that names them itself, and the file says that it does not name them. Without
  it, `--binary` or `--libraries` and `libraries.tsv` apply as here.
- A notice file in a crate of the other workspace stops it: `repository.tsv` has
  rows for this repository only. So does a crate from a directory that belongs
  to neither, and one of this repository from another checkout below `DIR`.

The rows of `adapted.tsv` and `remarks.tsv` are for the versions that the
artifacts here link. Another version of such a crate is refused there too, so
the other workspace takes the version that this `Cargo.lock` has.

## Which licence is taken

Where a crate offers a choice, one is taken: the first in the order MIT,
BSD-3-Clause, BSD-2-Clause, ISC, Zlib, Unicode-3.0, Apache-2.0, Apache-2.0
with the LLVM exception, whose text the package has. MIT comes first because
its text carries the copyright notice that it asks for. Where a crate needs
two licences at once, both are taken. A licence file counts only when it holds
the words of that licence. The `COPYRIGHT`, `NOTICE` and `ACKNOWLEDGEMENTS`
files of a package, and licence files deeper in it, are copied too. When the
licence text names no copyright holder, the file says so and gives the authors
that the manifest names, if any.

## Notices in source files

A crate can hold code of others whose notice is only in a comment of a source
file. Every comment that names a copyright holder, holds a permission text, or
names an author and a licence is copied, whole and once, from the crates and
from the standard library. Blank lines can split a notice into several
comments: those next to it that have its terms are copied with it. The sources
read are those of the whole package, its tests, benchmarks and examples too,
because a crate can compile a file from there: some are not compiled for the
target, and their notices are listed all the same. The comments are collected,
not kept in a reviewed table, because a table repeats what the package of that
version already says, is out of date at each new version, and holds only what a
reviewer noticed. A notice that is not in a comment the script can read stops
the release, so none is left out in silence.

## Code taken from others without a notice

Some code says where it was taken from and has no notice, so the script cannot
find it. `adapted.tsv` has a reviewed row for each that is known, with its
origin and the text of its licence, and the archives that link the crate say
what it says. A row can say what is known and give no licence, and a row for code
of one architecture is written for its targets only. The rows are for one
version of a crate: another version needs its own review.

The script looks for comments that say so, "taken from" and the like with an
address, a file or a known name, in the crates and not in the standard library.
It refuses such a comment, when it has no copyright notice itself, unless a row
of `adapted.tsv` for its file quotes words of it, or one of `remarks.tsv`, which
says why it needs none. So a row that is dropped is noticed, and so is a second
remark in a file that has a row. One comment with two remarks counts once, and a
remark in other words is not found: the review of a new version still reads the
sources. A `//` remark after code on the same line is not seen either.

What is known and open:

- The row of `libc` names a file of the Linux kernel, from which libc says that
  it adapted the code of five functions. The first line of that file is
  "SPDX-License-Identifier: GPL-2.0". The row says so and states no licence for
  the five functions. What follows from it is not decided here.
- `sha2` says of two files, compiled for aarch64 only, that they are adapted
  from mbedtls, and names no version. They were compared with mbedtls 3.2.1: the
  rounds are the same steps in the same order. The rows take the licence of that
  version, Apache-2.0. Other versions of mbedtls have not been read.
- The rows of `curve25519-dalek` give no licence. The authors of Ed25519 say
  that their software is in the public domain, on a page that does not name
  `ref10`. The page with the points of low order says so of its library, and
  not of itself.
- The row of `once_cell` for `sptr` has the licence that the `Cargo.toml` of
  `sptr` 0.3.2 names. Its repository has no licence text, so there is none to
  copy, and no copyright holder to name.

## What stops a release

- A copyright notice in a source file that is not in a `//` or `/* */` comment.
- A crate without the text of its licence and without a row in `crates.tsv`,
  with a licence outside the list above, or from another source than crates.io.
- A crate with rows in `adapted.tsv` for other versions only, or a row there
  whose words are not in the file it names.
- A comment that says that code came from others, without a notice in it and
  without a row in `adapted.tsv` or `remarks.tsv` that quotes it, or a row of
  `remarks.tsv` that quotes no such comment.
- A shared library without a row in `libraries.tsv`, or a row without a licence
  for a system other than macOS.
- A Rust version without its `rust-std` file, or a crate in its standard
  library that nobody reviewed.
- A notice file of a crate of this repository without a row in
  `repository.tsv`, or a row there with a feature that the crate does not
  declare.
- A text that is not the one whose SHA-256 is recorded.

`make release-notices-check`, a part of `make pre-push`, checks the crates of
every artifact and target, so that a dependency without a text fails in the
pull request that adds it. It also refuses a row of `adapted.tsv` or
`remarks.tsv` for a crate that no artifact links, and a `rust-std` file that is
not what the script writes now. That comparison needs the `rust-src` component:
without it the check says that it was not made, which is not a pass, and with
`REQUIRE_RUST_SRC=1` it refuses. CI installs the component and sets that.

## Changing it

- **A crate without a text:** find the text at the source of that version, put
  it in this repository, and add its row to `crates.tsv` with the source and
  the SHA-256. The reviewer compares it with the source.
- **A new Rust version:** `rustup component add rust-src`, then
  `python3 -I scripts/release-notices.py rust-std >deps/notices/rust-std-<version>.txt`,
  put its SHA-256 in `texts.tsv`, and remove the old file and its row. Review
  the difference, and the lists of standard library crates at the top of the
  script against the `[dependencies]` of `library/std/Cargo.toml`.
- **A new version of a crate in `adapted.tsv`:** compare its files with those of
  the rows, look for more code taken from others, and write the rows of the new
  version, in `remarks.tsv` too.
- **A new shared library:** add its row, and its text to `texts/` and
  `texts.tsv` when it needs one.
