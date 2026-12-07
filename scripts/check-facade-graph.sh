#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
# The `karyos` facade's normal dependencies are `karyos-client` and
# `thiserror` alone, on every target and with its default features
# (karyos#1416): by default it re-exports the client API only, so a
# product on the facade compiles neither the Archive nor the Cluster. A
# dependency added to it fails here until this list and the facade's
# documentation say why. `karyos-sys` comes in only with the `alloc-count`
# test feature, which is not a default.
# Each optional module adds one crate and no other (karyos#1427): the
# `archive` feature adds `karyos-archive`, whose graph has no Cluster; the
# `cluster` feature adds `karyos-cluster`, which itself depends on
# `karyos-archive`. Neither graph reaches the driver, the tiering client or
# the tools.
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
# The facade's direct dependencies over the given edges and with the given
# features (none: the defaults), one name a line, sorted, without the
# facade itself. cargo's status is its own, never the pipeline's.
direct() {
  tree=$("$CARGO" tree --locked -p karyos --target all -e "$1" ${2:+--features "$2"} \
    --depth 1 --prefix none --format '{p}') || return 1
  printf '%s\n' "$tree" | sed -n '2,$p' | sed 's/ .*//' | sort -u
}
# The facade's whole normal graph with the given features, one crate a line.
whole() {
  "$CARGO" tree --locked -p karyos --target all -e normal ${1:+--features "$1"} --prefix none
}
# Whether the list on standard input is exactly the facade's allowed one,
# with the crate the given feature adds.
allowed() {
  [ "$(cat)" = "$(printf 'karyos-client\nthiserror\n%s' "${1:-}" | sed '/^$/d' | sort)" ]
}
normal=$(direct normal) || fail "cargo tree failed"
printf '%s\n' "$normal" | allowed || {
  printf '%s\n' "$normal" >&2
  fail "the facade's normal dependencies are not karyos-client and thiserror alone"
}
# Nothing of the Archive or the Cluster anywhere in its default graph.
graph=$(whole) || fail "cargo tree failed"
if printf '%s\n' "$graph" | grep -E '^karyos-(archive|cluster) '; then
  fail "the facade's normal graph reaches the Archive or the Cluster"
fi
# Each feature: its one crate, and none of the server side.
for feature in archive cluster; do
  normal=$(direct normal "$feature") || fail "cargo tree failed"
  printf '%s\n' "$normal" | allowed "karyos-$feature" || {
    printf '%s\n' "$normal" >&2
    fail "with \`$feature\`, the facade's normal dependencies are not karyos-client, thiserror and karyos-$feature"
  }
  graph=$(whole "$feature") || fail "cargo tree failed"
  printf '%s\n' "$graph" | grep -q "^karyos-$feature " ||
    fail "with \`$feature\`, the facade's normal graph has no karyos-$feature"
  if printf '%s\n' "$graph" | grep -E '^karyos-(driver|tiering|tools|agent|control|otlp|ffi) '; then
    fail "with \`$feature\`, the facade's normal graph reaches the server side"
  fi
done
graph=$(whole archive) || fail "cargo tree failed"
if printf '%s\n' "$graph" | grep -E '^karyos-cluster '; then
  fail "with \`archive\`, the facade's normal graph reaches the Cluster"
fi
# Controls.
dev=$(direct normal,dev) || fail "cargo tree failed"
printf '%s\n' "$dev" | grep -qx 'karyos-archive' ||
  fail "negative control: the facade's development graph shows no karyos-archive"
printf 'karyos-archive\nkaryos-client\nthiserror\n' | allowed &&
  fail "negative control: a third direct dependency passed"
printf 'karyos-client\nthiserror\n' | allowed karyos-archive &&
  fail "negative control: a feature's graph without its crate passed"
(CARGO=false; direct normal) >/dev/null 2>&1 &&
  fail "negative control: a failed cargo tree passed"
echo "check-facade-graph: the facade depends on karyos-client and thiserror alone, and each feature adds its one crate"
