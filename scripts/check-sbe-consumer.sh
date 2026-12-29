#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A user's crate with an SBE schema of their own (scripts/sbe-consumer,
# karyos#1718) builds outside the workspace with karyos-sbe as its only normal
# dependency, and its codecs, which its build script generates with
# ironsbe-codegen, write a message and read it back.
#
# The version of the generator is the one that karyos-sbe takes, read from its
# manifest, and the texts of karyos-sbe have to name it. The crate resolves
# offline, and only to packages of the workspace's lock file: that is compared
# before anything is built, so no other package's build script runs. These are
# the bounds of quantstratum-docs:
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
# What cargo builds stays for the next run, in a directory of this tree's own, so
# that another tree with the same target directory does not share it. The crate
# itself is written to a temporary directory. Nothing is deleted by a path that
# comes from the caller; cargo takes out what it made for the crate.
CARGO_TARGET_DIR="$CARGO_TARGET_DIR/sbe-consumer-$(printf '%s' "$root" | cksum | cut -d ' ' -f 1)"
work="$(mktemp -d)"
mkdir "$work/crate"
clean() {
    "$cargo" clean --quiet --offline --manifest-path "$work/crate/Cargo.toml" -p sbe-consumer \
        >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap clean EXIT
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

cp -R "$root/scripts/sbe-consumer/." "$work/crate"
cp "$root/Cargo.lock" "$work/crate/Cargo.lock"
cat >"$work/crate/Cargo.toml" <<EOF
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

# This only resolves, and keeps what the lock file has. Offline: its crates are
# here once the workspace was built.
"$cargo" metadata --offline --format-version 1 --manifest-path "$work/crate/Cargo.toml" \
    >/dev/null 2>"$work/resolve.log" || {
    cat "$work/resolve.log" >&2
    fail "the consumer does not resolve offline"
}
packages "$root/Cargo.lock" >"$work/workspace.packages"
packages "$work/crate/Cargo.lock" >"$work/consumer.packages"
other="$(LC_ALL=C comm -13 "$work/workspace.packages" "$work/consumer.packages")"
[ "$other" = '"sbe-consumer" "0.0.0" ' ] ||
    fail "packages that are not in the workspace's lock file: $other"

# Frozen: what was compared is what is built.
"$cargo" test --frozen --color never --manifest-path "$work/crate/Cargo.toml" \
    --test round_trip >"$work/test.log" 2>&1 || {
    cat "$work/test.log" >&2
    fail "a user's schema does not build over karyos-sbe, or does not read back"
}
round_trip=a_message_of_the_users_schema_reads_back
grep -qx "test $round_trip \.\.\. ok" "$work/test.log" || {
    cat "$work/test.log" >&2
    fail "the test $round_trip did not run"
}
echo "check-sbe-consumer: $round_trip passed; ironsbe-codegen $generator, as karyos-sbe"
