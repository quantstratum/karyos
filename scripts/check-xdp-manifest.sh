#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The committed XDP object's provenance manifest
# (crates/karyos-io/src/xdp/karyos_xdp.manifest.toml, written by
# scripts/xdp-object.sh, ADR-0038) is true of the tree: its lock_sha256 is
# the SHA-256 of bpf/karyos-xdp/Cargo.lock, its source_sha256 that of
# bpf/karyos-xdp/src/main.rs, and its [object] sha256 that of the committed
# karyos_xdp.bpf.o. A change to one of those files fails here until the
# object is rebuilt by the recipe and the manifest regenerated with it
# (karyos#1438, where the lock moved and nothing said so).
#
# Usage: scripts/check-xdp-manifest.sh [ROOT]   (default: this repository)
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
manifest="$root/crates/karyos-io/src/xdp/karyos_xdp.manifest.toml"

sha256() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

# recorded SECTION KEY: the value of KEY in [SECTION] of the manifest.
recorded() {
    awk -v section="[$1]" -v key="$2" '
        /^\[/ { inside = ($0 == section) }
        inside && $1 == key && $2 == "=" { gsub(/"/, "", $3); print $3; exit }
    ' "$manifest"
}

status=0
check() {
    # check SECTION KEY FILE
    local want got
    want="$(recorded "$1" "$2")"
    got="$(sha256 "$root/$3")"
    if [ -z "$want" ]; then
        echo "check-xdp-manifest: the manifest records no $2 in [$1]" >&2
        status=1
    elif [ "$want" != "$got" ]; then
        echo "check-xdp-manifest: $3 is $got, the manifest's $2 is $want: rebuild the object by scripts/xdp-object.sh and commit its manifest" >&2
        status=1
    fi
}
check source lock_sha256 bpf/karyos-xdp/Cargo.lock
check source source_sha256 bpf/karyos-xdp/src/main.rs
check object sha256 crates/karyos-io/src/xdp/karyos_xdp.bpf.o
if [ "$status" = 0 ]; then
    echo "xdp manifest: lock, source and object digests match"
fi
exit "$status"
