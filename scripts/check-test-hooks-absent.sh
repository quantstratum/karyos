#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The conformance test kit's fault hook (karyos-ffi feature `test-hooks`,
# include/karyos_test_hooks.h; karyos#699) is absent from the release
# library: neither its shared nor its static libkaryos exports a
# `karyos_test_` symbol, and neither carries the hook's panic text, so the
# code is not there either, not only the symbol. Run after a release
# build (`make build-release`, which pre-push runs first).
#
# The symbol listing is written to a file and then searched, and it is
# accounted for (karyos#1408): `nm | grep -q` under pipefail read a match as
# "absent" whenever grep left before nm had written everything, which on
# the static library is always. So nm's status is read, its standard error
# may hold nothing but `no symbols` notices, the listing must name a
# `karyos_` symbol at all, and for the static library it must hold one
# header for each object `ar -t` lists.
#
# On macOS the system nm (Apple's LLVM) cannot read the members that the
# Rust toolchain's newer LLVM produced, and exits 1: the llvm-nm of the
# Homebrew llvm the Mac builds use is taken instead when it is there
# (KARYOS_LLVM_NM, by default /opt/homebrew/opt/llvm@23/bin/llvm-nm).
# Without it the system nm is used and the members it could not read are
# named: none may be one of this repository's crates, each must be one nm
# reports an error for, nm may say nothing else and must exit 1; for those
# members only the check of the bytes below speaks.
#
# Usage: scripts/check-test-hooks-absent.sh [RELEASE DIR] (default
# target/release).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
release="${1:-${CARGO_TARGET_DIR:-$root/target}/release}"
# The panic payload of the hook in crates/karyos-ffi/src/api/driver.rs.
marker="the fault hook's panic"

fail() {
    echo "check-test-hooks-absent: $*" >&2
    exit 1
}

grep -qF "\"$marker\"" "$root/crates/karyos-ffi/src/api/driver.rs" ||
    fail "the hook's panic text is no longer \"$marker\": update this check"

nm_tool="nm"
# Whether the nm in use is known to leave members unread (see above).
partial=no
if [ "$(uname -s)" = Darwin ]; then
    llvm_nm="${KARYOS_LLVM_NM:-/opt/homebrew/opt/llvm@23/bin/llvm-nm}"
    if [ -x "$llvm_nm" ]; then
        nm_tool="$llvm_nm"
    else
        partial=yes
    fi
fi
nm_version="$("$nm_tool" --version 2>&1)" || fail "$nm_tool --version failed"
# The first line that holds a number: GNU nm's first, llvm-nm's second.
nm_version_line="$(awk '/[0-9]/ && !found { print; found = 1 }' <<<"$nm_version")"
echo "check-test-hooks-absent: nm is $(command -v "$nm_tool") (${nm_version_line:-${nm_version%%$'\n'*}})"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The global symbols of library $1 hold no `karyos_test_`, and the listing
# they are read from is whole.
check_symbols() {
    local library="$1" status=0 objects extra unread ours named
    "$nm_tool" -g "$library" >"$work/nm.out" 2>"$work/nm.err" || status=$?
    # First, whatever else is wrong with the listing.
    if grep -q 'karyos_test_' "$work/nm.out"; then
        fail "$library exports a karyos_test_ symbol"
    fi
    # A listing of libkaryos names its API. This is also what refuses a
    # stripped shared library, of which nm lists nothing and says only
    # `no symbols`, and an archive without an object.
    grep -q 'karyos_' "$work/nm.out" ||
        fail "$nm_tool lists no karyos_ symbol in $library (status $status): not a listing of libkaryos"
    unread=
    case "$library" in
    *.a)
        ar -t "$library" >"$work/members" || fail "ar cannot list $library"
        if grep -vE '\.o$|^__\.SYMDEF' "$work/members" >"$work/odd"; then
            fail "$library holds members that are not objects: $(tr '\n' ' ' <"$work/odd"): update this check"
        fi
        grep -E '\.o$' "$work/members" | LC_ALL=C sort >"$work/objects" || true
        sed -n 's/^\(.*\.o\):$/\1/p' "$work/nm.out" | LC_ALL=C sort >"$work/headers"
        objects="$(wc -l <"$work/objects" | tr -d ' ')"
        # The two lists are compared name by name: equal counts would not
        # say that the objects listed are the objects held.
        extra="$(LC_ALL=C comm -13 "$work/objects" "$work/headers")"
        [ -z "$extra" ] ||
            fail "$nm_tool lists objects that ar does not find in $library: $(tr '\n' ' ' <<<"$extra")"
        unread="$(LC_ALL=C comm -23 "$work/objects" "$work/headers")"
        ;;
    esac
    if [ "$partial" = yes ] && [ -n "$unread" ]; then
        # The system nm of macOS: say what it left unread, and refuse if
        # any of it is this repository's.
        ours="$(grep -E '^karyos' <<<"$unread" || true)"
        [ -z "$ours" ] ||
            fail "$nm_tool cannot read members of this repository in $library: $(tr '\n' ' ' <<<"$ours")"
        # The partial listing is taken only as the one failure it is
        # known for: nm names each object it left out in an error of its
        # own, says nothing else, and exits with the 1 of those errors.
        # Anything more is another failure, and the check stays closed.
        named="$(sed -n 's/^.*: error: .*(\(.*\.o\)): .*$/\1/p' "$work/nm.err" | LC_ALL=C sort)"
        [ "$named" = "$unread" ] ||
            fail "$nm_tool leaves objects of $library unread without an error for each, or the other way round: unread $(tr '\n' ' ' <<<"$unread"); errors for ${named:+$(tr '\n' ' ' <<<"$named")}"
        if grep -vE '^$|no symbols$|: error: .*\(.*\.o\): ' "$work/nm.err" >"$work/complaints"; then
            fail "$nm_tool complains about $library: $(tr '\n' ' ' <"$work/complaints")"
        fi
        [ "$status" -eq 1 ] ||
            fail "$nm_tool exits $status on $library with objects unread, not 1"
        echo "check-test-hooks-absent: $nm_tool cannot read $(grep -c '' <<<"$unread") of the $objects objects of $library, none of them this repository's; their symbols are not checked and the check of the bytes carries them (install llvm@23, or set KARYOS_LLVM_NM, for a whole listing): $(tr '\n' ' ' <<<"$unread")" >&2
        return 0
    fi
    [ -z "$unread" ] ||
        fail "$nm_tool cannot read $(grep -c '' <<<"$unread") objects of $library (an llvm-nm older than the toolchain's LLVM cannot read its members: use the one the build uses): $(tr '\n' ' ' <<<"$unread")"
    [ "$status" -eq 0 ] ||
        fail "$nm_tool exits $status on $library: $(tr '\n' ' ' <"$work/nm.err")"
    if grep -vE '^$|no symbols$' "$work/nm.err" >"$work/complaints"; then
        fail "$nm_tool complains about $library: $(tr '\n' ' ' <"$work/complaints")"
    fi
}

checked=0
for library in "$release/libkaryos_ffi.so" "$release/libkaryos_ffi.dylib" "$release/libkaryos_ffi.a"; do
    [ -f "$library" ] || continue
    checked=$((checked + 1))
    check_symbols "$library"
    if LC_ALL=C grep -aqF "$marker" "$library"; then
        fail "$library carries the fault hook's code"
    fi
done
[ "$checked" -ge 2 ] || fail "no shared and static libkaryos_ffi in $release (make build-release)"
echo "check-test-hooks-absent: $checked libraries, no fault hook"
