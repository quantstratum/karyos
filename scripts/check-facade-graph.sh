#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# The `karyos` facade's normal dependencies are `karyos-client` and
# `thiserror` alone, on every target and with its default features
# (karyos#1416): it re-exports the client API only, so a product on the
# facade compiles neither the Archive nor the Cluster. A dependency added
# to it, the two of them included, fails here until this list and the
# facade's documentation say why. `karyos-sys` comes in only with the
# `alloc-count` test feature, which is not a default.
# Negative controls: the facade's development graph holds
# `karyos-archive` (tests/conflated_surface.rs), so the check sees the
# crate where it is; a tree with a third direct dependency is refused;
# and a cargo tree that fails fails the listing.
set -u
CARGO="${CARGO:-cargo}"
fail() {
  echo "check-facade-graph: $1" >&2
  exit 1
}
# The facade's direct dependencies over the given edges, one name a line,
# sorted, without the facade itself.
# cargo's status is its own, never the pipeline's.
direct() {
  tree=$("$CARGO" tree --locked -p karyos --target all -e "$1" --depth 1 \
    --prefix none --format '{p}') || return 1
  printf '%s\n' "$tree" | sed -n '2,$p' | sed 's/ .*//' | sort -u
}
# Whether the list on standard input is exactly the facade's allowed one.
allowed() {
  [ "$(cat)" = "$(printf 'karyos-client\nthiserror')" ]
}
normal=$(direct normal) || fail "cargo tree failed"
printf '%s\n' "$normal" | allowed || {
  printf '%s\n' "$normal" >&2
  fail "the facade's normal dependencies are not karyos-client and thiserror alone"
}
# Nothing of the Archive or the Cluster anywhere in its normal graph.
whole=$("$CARGO" tree --locked -p karyos --target all -e normal --prefix none) ||
  fail "cargo tree failed"
if printf '%s\n' "$whole" | grep -E '^karyos-(archive|cluster) '; then
  fail "the facade's normal graph reaches the Archive or the Cluster"
fi
# Controls.
dev=$(direct normal,dev) || fail "cargo tree failed"
printf '%s\n' "$dev" | grep -qx 'karyos-archive' ||
  fail "negative control: the facade's development graph shows no karyos-archive"
printf 'karyos-archive\nkaryos-client\nthiserror\n' | allowed &&
  fail "negative control: a third direct dependency passed"
(CARGO=false; direct normal) >/dev/null 2>&1 &&
  fail "negative control: a failed cargo tree passed"
echo "check-facade-graph: the facade depends on karyos-client and thiserror alone"
