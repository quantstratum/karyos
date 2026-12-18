#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# No release artifact holds another (owner item 44; karyos#700): each
# artifact's listing is searched for every other artifact's marker, the
# string its own content is told by, and a hit is a refusal. The markers
# of the alpha line are `libkaryos`, `karyosd` and `karyos-agent`, one per
# artifact; scripts/release-libkaryos.sh runs this on the archives it has
# just written, passing each with its marker as TARBALL:MARKER.
#
# Each listing is captured whole and then searched (karyos#1408): a
# `tar -tzf | grep -q` under pipefail read a match as "absent" whenever
# grep left before tar had listed everything. Silent when every pair
# holds.
#
# Usage: scripts/check-artifacts-apart.sh TARBALL:MARKER [TARBALL:MARKER...]
set -euo pipefail

fail() {
    echo "check-artifacts-apart: $*" >&2
    exit 1
}

[ $# -ge 2 ] || fail "usage: check-artifacts-apart.sh TARBALL:MARKER [TARBALL:MARKER...]"

tarballs=()
markers=()
for arg in "$@"; do
    case "$arg" in
    *:*?) ;;
    *) fail "argument \"$arg\" is not TARBALL:MARKER" ;;
    esac
    tarballs+=("${arg%%:*}")
    markers+=("${arg#*:}")
done

# Every artifact is listed once, captured whole. A marker of one artifact
# inside another's listing refuses the pair, in either order.
listings=()
for tarball in "${tarballs[@]}"; do
    entries="$(tar -tzf "$tarball")" || fail "cannot list $tarball"
    [ -n "$entries" ] || fail "$tarball lists no entry"
    listings+=("$entries")
done

for i in "${!tarballs[@]}"; do
    for j in "${!markers[@]}"; do
        [ "$i" -ne "$j" ] || continue
        if grep -qF -- "${markers[$j]}" <<<"${listings[$i]}"; then
            fail "the ${markers[$i]} artifact holds ${markers[$j]}"
        fi
    done
done
