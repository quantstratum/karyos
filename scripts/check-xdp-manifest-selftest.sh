#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of check-xdp-manifest.sh (karyos#1438): on a copy of the three
# files and the manifest, the check passes as committed, and fails, naming
# the file, when the lock, the source or the object changes, and when the
# manifest records no lock digest.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
check="$root/scripts/check-xdp-manifest.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
files="bpf/karyos-xdp/Cargo.lock bpf/karyos-xdp/src/main.rs crates/karyos-io/src/xdp/karyos_xdp.bpf.o crates/karyos-io/src/xdp/karyos_xdp.manifest.toml"
controls=0
fail() {
    echo "check-xdp-manifest-selftest: $1" >&2
    exit 1
}
fresh() {
    rm -rf "$work/tree"
    local f
    for f in $files; do
        mkdir -p "$work/tree/$(dirname "$f")"
        cp "$root/$f" "$work/tree/$f"
    done
}

controls=$((controls + 1))
fresh
"$check" "$work/tree" > /dev/null 2>&1 || fail "the committed files do not pass"

# A changed file fails, and the message names it.
for f in bpf/karyos-xdp/Cargo.lock bpf/karyos-xdp/src/main.rs crates/karyos-io/src/xdp/karyos_xdp.bpf.o; do
    controls=$((controls + 1))
    fresh
    printf '\n' >> "$work/tree/$f"
    if "$check" "$work/tree" > "$work/out" 2>&1; then
        fail "a changed $f passes"
    fi
    grep -qF "$f is " "$work/out" || fail "a changed $f fails without naming it: $(cat "$work/out")"
done

# A manifest without a lock digest fails.
controls=$((controls + 1))
fresh
m="$work/tree/crates/karyos-io/src/xdp/karyos_xdp.manifest.toml"
grep -v '^lock_sha256 = ' "$m" > "$work/m" && cp "$work/m" "$m"
if "$check" "$work/tree" > "$work/out" 2>&1; then
    fail "a manifest without lock_sha256 passes"
fi
grep -qF "records no lock_sha256" "$work/out" || fail "a manifest without lock_sha256 fails without saying so: $(cat "$work/out")"

echo "check-xdp-manifest-selftest: ok ($controls controls)"
