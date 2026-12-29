#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A user's crate with an SBE schema of their own (scripts/sbe-consumer,
# karyos#1718) builds outside the workspace with karyos-sbe as its only normal
# dependency, and its codecs, which its build script generates with
# ironsbe-codegen, write a message and read it back.
#
# The version of the generator is the one that karyos-sbe takes, read from its
# manifest, and the texts of karyos-sbe have to name it. The crate resolves
# offline to the packages of the workspace's lock file and to nothing else.
# These are the bounds of quantstratum-docs:
# karyos/reviews/dependency-admission-ironsbe.md, "Amendment of 2026-12-29".
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cargo="${CARGO:-cargo}"
sbe="$root/crates/karyos-sbe"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
case "$CARGO_TARGET_DIR" in
/*) ;;
*) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
esac
# For this host, also where a caller builds for another target.
unset CARGO_BUILD_TARGET
# Always the same place, so a run builds only what changed since the last one.
work="$CARGO_TARGET_DIR/sbe-consumer"
fail() {
    echo "check-sbe-consumer: $1" >&2
    exit 1
}

generator="$(sed -n 's/^ironsbe-codegen = "=\([0-9][0-9A-Za-z.-]*\)"$/\1/p' "$sbe/Cargo.toml")"
[ -n "$generator" ] || fail "no exact version of ironsbe-codegen in $sbe/Cargo.toml"
for text in "$sbe/src/lib.rs" "$sbe/README.md"; do
    grep -qF "\`ironsbe-codegen\` \`=$generator\`" "$text" ||
        fail "$text does not name \`ironsbe-codegen\` \`=$generator\`, the version that karyos-sbe takes"
done

rm -rf "$work"
mkdir -p "$work"
cp -R "$root/scripts/sbe-consumer/." "$work"
cp "$root/Cargo.lock" "$work/Cargo.lock"
cat >"$work/Cargo.toml" <<EOF
[package]
name = "sbe-consumer"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
karyos-sbe = { path = "$sbe" }

[build-dependencies]
ironsbe-codegen = "=$generator"

[workspace]
EOF
# Offline: the crates of the lock file are here once the workspace was built.
"$cargo" test --offline --color never --manifest-path "$work/Cargo.toml" \
    --test round_trip >"$work/test.log" 2>&1 || {
    cat "$work/test.log" >&2
    fail "a user's schema does not build over karyos-sbe, or does not read back"
}
tests="$(sed -n 's/^test result: ok\. \([1-9][0-9]* passed\);.*$/\1/p' "$work/test.log")"
[ -n "$tests" ] || fail "no test ran"

# Each package of a lock file: its name, version and checksum.
packages() {
    awk '
        function out() { if (name != "") print name, version, checksum }
        $0 == "[[package]]" { out(); name = version = checksum = "" }
        $1 == "name" { name = $3 }
        $1 == "version" { version = $3 }
        $1 == "checksum" { checksum = $3 }
        END { out() }
    ' "$1" | LC_ALL=C sort
}
packages "$root/Cargo.lock" >"$work/workspace.packages"
packages "$work/Cargo.lock" >"$work/consumer.packages"
other="$(LC_ALL=C comm -13 "$work/workspace.packages" "$work/consumer.packages")"
[ "$other" = '"sbe-consumer" "0.0.0" ' ] ||
    fail "packages that are not in the workspace's lock file: $other"
echo "check-sbe-consumer: tests: $tests; ironsbe-codegen $generator, as karyos-sbe"
