#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds libkaryos with the karyos-ffi feature `test-hooks` and runs the C
# program crates/karyos-ffi/tests/c/cluster_client.c against it: a C caller
# of the Cluster client (karyos#698) submits a request and reads its reply,
# follows a leader change and a generation change, against the test kit's
# harness cluster (include/karyos_test_hooks.h). The program checks every
# step itself and exits 0 when all hold.
#
# It compiles C, so it is a check of its own (`make cluster-c-check`), as
# libkaryos-static-check is, not part of pre-push. The test-hooks library
# is never a release artifact (make test-hooks-absent-check).
#
# Usage: scripts/check-cluster-c.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cargo="${CARGO:-cargo}"
cc="${CC:-cc}"
target="${CARGO_TARGET_DIR:-$root/target}/cluster-c"

fail() {
    echo "check-cluster-c: $*" >&2
    exit 1
}

# A target directory of its own, so the test-hooks library never replaces
# the one a release or a test build left in the shared one.
CARGO_TARGET_DIR="$target" "$cargo" build --locked -p karyos-ffi --features test-hooks ||
    fail "the test-hooks library did not build"
lib="$target/debug"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
"$cc" -std=c11 -Wall -Wextra -Werror -I "$root/crates/karyos-ffi/include" \
    -o "$work/cluster_client" "$root/crates/karyos-ffi/tests/c/cluster_client.c" \
    -L "$lib" -lkaryos_ffi -Wl,-rpath,"$lib" ||
    fail "the C program did not compile against include/karyos.h"
"$work/cluster_client" || fail "the C program failed"
echo "check-cluster-c: the C program ran the Cluster client against the harness cluster"
