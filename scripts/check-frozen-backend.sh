#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The frozen backend of the served major of the backend contract
# (scripts/frozen-backend, ADR-0147 rule 8, karyos#1673) builds outside the
# workspace against the crates of this tree, passes the current conformance
# suite, and runs in a driver and, on Linux, in a daemon.
# Self test: a method with a default is taken out of a trait in a copy of
# karyos-io. The copy still builds by itself. The frozen backend no longer builds
# over it, because its method is not part of the trait, and for no other reason.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
frozen="$root/scripts/frozen-backend"
cargo="${CARGO:-cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
# The incremental state would take more room in it than the crates themselves.
export CARGO_INCREMENTAL=0
# For this host, also where a caller builds for another target.
unset CARGO_BUILD_TARGET
work="$(mktemp -d)"
mkdir "$work/gate"
# The crates of the tree stay built for the next run. What this run made of its
# own crate goes, since cargo would keep it for each path that it was made at.
clean() {
    "$cargo" clean --quiet --offline --manifest-path "$work/gate/Cargo.toml" -p frozen-backend || true
    rm -rf "$work"
}
trap clean EXIT
fail() {
    echo "check-frozen-backend: $1" >&2
    exit 1
}

# The manifest of the backend in $1, over the crates of the tree $2. What only the
# harness needs is a dev dependency, so the backend itself sees the contract alone.
manifest() {
    cat <<EOF
[package]
name = "frozen-backend"
version = "1.0.0"
edition = "2024"
publish = false

[dependencies]
karyos-io = { path = "$1/crates/karyos-io" }
karyos-sys = { path = "$1/crates/karyos-sys" }

[workspace]
EOF
}

cp -R "$frozen/." "$work/gate"
cp "$root/Cargo.lock" "$work/gate/Cargo.lock"
manifest "$root" >"$work/gate/Cargo.toml"
cat >>"$work/gate/Cargo.toml" <<EOF

[dev-dependencies]
karyos-client = { path = "$root/crates/karyos-client" }
karyos-driver = { path = "$root/crates/karyos-driver" }
karyos-io-conformance = { path = "$root/crates/karyos-io-conformance" }
karyos-protocol = { path = "$root/crates/karyos-protocol" }

[target.'cfg(target_os = "linux")'.dev-dependencies]
karyos-tools = { path = "$root/crates/karyos-tools" }
EOF
# Offline: the lock file is the workspace's, and its crates are here once the
# workspace was built.
"$cargo" test --offline --color never --manifest-path "$work/gate/Cargo.toml" \
    --test gate -- --nocapture >"$work/gate.log" 2>&1 || {
    cat "$work/gate.log" >&2
    fail "the frozen backend does not build, or fails"
}
cases="$(sed -n 's/^\([0-9]* cases: .*\)$/\1/p' "$work/gate.log")"
[ -n "$cases" ] || fail "the suite did not run"
tests="$(sed -n 's/^test result: ok\. \([0-9]* passed\);.*$/\1/p' "$work/gate.log")"

# The copy: karyos-io is changed, and everything else is the tree's.
method='detach_bound'
mkdir -p "$work/core/crates"
for entry in "$root"/*; do
    case "${entry##*/}" in
        crates | target) ;;
        *) ln -s "$entry" "$work/core/" ;;
    esac
done
for entry in "$root"/crates/*; do
    [ "${entry##*/}" = karyos-io ] || ln -s "$entry" "$work/core/crates/"
done
cp -R "$root/crates/karyos-io" "$work/core/crates/"
trait="$work/core/crates/karyos-io/src/backend/driver.rs"
# The method with the attribute above it, up to the brace that ends it. Its
# documentation goes to the next method, which changes nothing.
awk -v method="fn $method(" '
    index($0, method) { taken++; held = ""; inside = 1 }
    inside { if ($0 == "    }") inside = 0; next }
    { if (held != "") print held; held = "" }
    $0 == "    #[must_use]" { held = $0; next }
    { print }
    END { if (taken != 1) exit 1 }
' "$trait" >"$work/driver.rs" || fail "self test: no single method $method to take out"
cp "$work/driver.rs" "$trait"
# In a directory of its own: the names are those of the tree's crates, so a clean
# would take these too.
check() {
    CARGO_TARGET_DIR="$work/target" "$cargo" check --offline --color never --manifest-path "$1/Cargo.toml" "${@:2}" \
        >"$work/check.log" 2>&1
}
check "$work/core" --locked -p karyos-io || {
    cat "$work/check.log" >&2
    fail "self test: the core without $method does not build by itself"
}
mkdir "$work/changed"
cp -R "$frozen/src" "$work/changed/src"
cp "$root/Cargo.lock" "$work/changed/Cargo.lock"
manifest "$work/core" >"$work/changed/Cargo.toml"
if check "$work/changed" --lib; then
    fail "self test: the frozen backend builds over a core without $method"
fi
errors="$(grep '^error' "$work/check.log" | grep -v '^error: could not compile' || true)"
if [ "$errors" != "error[E0407]: method \`$method\` is not a member of trait \`Backend\`" ]; then
    cat "$work/check.log" >&2
    fail "self test: refused, but not only because $method is gone"
fi
echo "check-frozen-backend: tests: $tests; the suite: $cases; without $method in the core it does not build"
