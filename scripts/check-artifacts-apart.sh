#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Neither release artifact holds the other (owner item 44; karyos#700): the
# libkaryos archive lists no entry that names karyosd, and the karyosd
# archive none that names libkaryos. scripts/release-libkaryos.sh runs it on
# the two archives it has just written.
#
# Each listing is captured whole and then searched (karyos#1408): a
# `tar -tzf | grep -q` under pipefail read a match as "absent" whenever
# grep left before tar had listed everything. Silent when both hold.
#
# Usage: scripts/check-artifacts-apart.sh LIBKARYOS.tar.gz KARYOSD.tar.gz
set -euo pipefail

fail() {
    echo "check-artifacts-apart: $*" >&2
    exit 1
}

[ $# -eq 2 ] || fail "usage: check-artifacts-apart.sh LIBKARYOS.tar.gz KARYOSD.tar.gz"
lib_entries="$(tar -tzf "$1")" || fail "cannot list $1"
[ -n "$lib_entries" ] || fail "$1 lists no entry"
daemon_entries="$(tar -tzf "$2")" || fail "cannot list $2"
[ -n "$daemon_entries" ] || fail "$2 lists no entry"
if grep -q 'karyosd' <<<"$lib_entries"; then
    fail "the libkaryos artifact holds karyosd"
fi
if grep -q 'libkaryos' <<<"$daemon_entries"; then
    fail "the karyosd artifact holds libkaryos"
fi
