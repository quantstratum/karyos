#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A driver, and the conformance suite, over a backend that is written for a
# version of the contract which this core does not serve do not build, and the
# compiler's message names both versions (karyos#1673). The backend is a
# crate outside the workspace, scripts/backend-contract, made for this run
# over the crates of this tree with their lock file.
# Control: the same calls over a backend that fits build and run, so a
# refusal is one of the version and of nothing else.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cargo="${CARGO:-cargo}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
# For this host, also where a caller builds for another target.
unset CARGO_BUILD_TARGET
work="$(mktemp -d)"
# The crates of the tree stay built for the next run. What this run made of its
# own crate goes, since cargo would keep it for each path that it was made at.
clean() {
    "$cargo" clean --quiet --offline --manifest-path "$work/Cargo.toml" -p backend-contract || true
    rm -rf "$work"
}
trap clean EXIT
fail() {
    echo "check-backend-contract: $1" >&2
    exit 1
}

mkdir -p "$work/src/bin"
cp "$root/scripts/backend-contract/src/lib.rs" "$work/src/lib.rs"
cp "$root/Cargo.lock" "$work/Cargo.lock"
cat >"$work/Cargo.toml" <<EOF
[package]
name = "backend-contract"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
karyos-driver = { path = "$root/crates/karyos-driver" }
karyos-io = { path = "$root/crates/karyos-io" }
karyos-io-conformance = { path = "$root/crates/karyos-io-conformance" }

[workspace]
EOF

# Builds a program with the body $2 under the name $1. Offline: the lock file
# is the workspace's, and its crates are here once the workspace was built.
# Without colours, since the text of the errors is compared.
build() {
    cat >"$work/src/bin/$1.rs" <<EOF
use backend_contract as made;

type Above<const MAJOR: u32, const MINOR: u32> = made::Above<MAJOR, MINOR>;

fn main() {
    $2
}
EOF
    "$cargo" build --offline --color never --manifest-path "$work/Cargo.toml" --bin "$1" >"$work/$1.log" 2>&1
}

fits='Above<0, 0>'
build contract_fits "made::driver::<$fits>(); made::suite::<$fits, $fits>();
    println!(\"{}\", karyos_io::backend::driver::SERVED_CONTRACT);" || {
    cat "$work/contract_fits.log" >&2
    fail "a backend that fits does not build"
}
served="$("$CARGO_TARGET_DIR/debug/contract_fits")" || fail "a backend that fits does not run"
[[ "$served" =~ ^([0-9]+)\.([0-9]+)$ ]] || fail "the served version is '$served'"
major="$((BASH_REMATCH[1] + 1)).${BASH_REMATCH[2]}"
minor="${BASH_REMATCH[1]}.$((BASH_REMATCH[2] + 1))"

# The program $1 with the body $4 is refused, for a backend of version $2 and
# by the constructor of $3. The suite makes drivers too, so the same refusal can
# come from both.
refused() {
    if build "$1" "$4"; then
        fail "$1: a backend for contract $2 builds on a core that serves $served"
    fi
    local wanted="the backend is written for contract $2, this core serves $served"
    local errors
    errors="$(grep '^error\[' "$work/$1.log" | sort -u || true)"
    if [ "$errors" != "error[E0080]: evaluation panicked: $wanted" ]; then
        cat "$work/$1.log" >&2
        fail "$1: refused, but not with '$wanted' alone"
    fi
    grep -qE "while instantiating \`fn ([a-z_]+::)*$3::<.*::new\`" "$work/$1.log" ||
        fail "$1: refused, but not by the constructor of $3"
}

refused contract_driver_major "$major" Endpoints 'made::driver::<Above<1, 0>>();'
refused contract_driver_minor "$minor" Endpoints 'made::driver::<Above<0, 1>>();'
refused contract_suite_major "$major" Suite "made::suite::<Above<1, 0>, $fits>();"
refused contract_suite_minor "$minor" Suite "made::suite::<Above<0, 1>, $fits>();"
refused contract_peer_major "$major" Suite "made::suite::<$fits, Above<1, 0>>();"
refused contract_peer_minor "$minor" Suite "made::suite::<$fits, Above<0, 1>>();"
echo "check-backend-contract: contract $served; a backend for $major or $minor is refused by the driver, and by the suite as backend and as peer"
