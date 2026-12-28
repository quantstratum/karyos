#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The release checks that could not fail (karyos#1408) are fed what they
# exist to refuse, and what they must accept:
#
#   scripts/check-test-hooks-absent.sh   throwaway libraries, built here
#                                        from generated C with the host's cc
#   scripts/check-artifacts-apart.sh     throwaway archives
#   scripts/release-notices.py           a throwaway tree and packages, with
#                                        stand-ins for cargo, rustc and
#                                        readelf (karyos#1558)
#
# The first two tested a pipe with `grep -q` under pipefail, and a match read as
# "absent" whenever the producer still wrote after it. So each artifact to
# refuse holds what is searched for early and much after it (20,000 symbols,
# 4,000 entries of long names): put the pipe back and this self test fails.
#
# Builds nothing of the workspace and reads none of its build. Part of
# pre-push and of the hosted lint job; needs cc, ar, nm, strip, tar and python3.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

# expect ok|refuse <label> <text a refusal must hold> <command...>
expect() {
    local want="$1" label="$2" text="$3" out status=0
    shift 3
    out="$("$@" 2>&1)" || status=$?
    if [ "$want" = ok ]; then
        if [ "$status" -ne 0 ]; then
            echo "FAIL: $label: refused (status $status): $out" >&2
            failures=$((failures + 1))
        fi
    elif [ "$status" -eq 0 ]; then
        echo "FAIL: $label: accepted: $out" >&2
        failures=$((failures + 1))
    elif ! grep -qF -- "$text" <<<"$out"; then
        echo "FAIL: $label: refused, but not for \"$text\" (status $status): $out" >&2
        failures=$((failures + 1))
    fi
}

# C for a library: karyos_open, then symbol $2 if given, the text $3 if
# given, and $4 symbols that sort after both.
source_of() {
    {
        echo 'int karyos_open(void) { return 0; }'
        [ -z "$2" ] || echo "int $2(void) { return 0; }"
        [ -z "$3" ] || echo "const char *karyos_note(void) { return \"$3\"; }"
        awk -v n="$4" 'BEGIN { for (i = 0; i < n; i++) printf "int zz_fill_%05d(void) { return %d; }\n", i, i }'
    } >"$1"
}

# A release directory $1 with a static and a shared libkaryos_ffi: the
# static one with symbol $2, the shared one with symbol $3, the static one
# with the text $4, each with $5 more symbols.
release_dir() {
    local dir="$1"
    mkdir -p "$dir/build"
    source_of "$dir/build/static.c" "$2" "$4" "$5"
    source_of "$dir/build/shared.c" "$3" "" "$5"
    cc -c -o "$dir/build/karyos_static.o" "$dir/build/static.c"
    (cd "$dir/build" && ar -rc ../libkaryos_ffi.a karyos_static.o)
    if [ "$(uname -s)" = Darwin ]; then
        cc -dynamiclib -o "$dir/libkaryos_ffi.dylib" "$dir/build/shared.c"
    else
        cc -shared -fPIC -o "$dir/libkaryos_ffi.so" "$dir/build/shared.c"
    fi
}

hooks="$root/scripts/check-test-hooks-absent.sh"
# The text the hook panics with, as check-test-hooks-absent.sh has it.
marker="the fault hook's panic"

release_dir "$work/good" "" "" "" 10
expect ok "libraries without the hook" "" "$hooks" "$work/good"
release_dir "$work/static-symbol" karyos_test_fault "" "" 20000
expect refuse "a static library that exports the hook" "exports a karyos_test_ symbol" "$hooks" "$work/static-symbol"
release_dir "$work/shared-symbol" "" karyos_test_fault "" 20000
expect refuse "a shared library that exports the hook" "exports a karyos_test_ symbol" "$hooks" "$work/shared-symbol"
release_dir "$work/text" "" "" "$marker" 10
expect refuse "a library that carries the hook's text" "carries the fault hook's code" "$hooks" "$work/text"
# A stripped shared library that exports the hook: nm lists nothing of it
# and says `no symbols`, which is no complaint. What refuses it is that a
# listing of libkaryos must name a karyos_ symbol.
shared_name=libkaryos_ffi.so
[ "$(uname -s)" != Darwin ] || shared_name=libkaryos_ffi.dylib
release_dir "$work/stripped" "" karyos_test_fault "" 10
strip "$work/stripped/$shared_name"
expect refuse "a stripped shared library that exports the hook" "lists no karyos_ symbol" "$hooks" "$work/stripped"
# A member of the static library that is not an object (ar -S, since the
# ranlib of macOS would drop it): llvm-nm passes over it in silence.
release_dir "$work/odd" "" "" "" 10
echo notes >"$work/odd/build/notes.txt"
(cd "$work/odd/build" && ar -rcS ../libkaryos_ffi.a notes.txt)
expect refuse "a static library with a member that is not an object" "members that are not objects" "$hooks" "$work/odd"

# The listing is accounted for. A stand-in nm runs the real one and then
# leaves an object out, exits 1, or complains, as FAKE_NM says; the check
# takes it as its nm (first on PATH, and as KARYOS_LLVM_NM on macOS).
real_nm="nm"
if [ "$(uname -s)" = Darwin ] && [ -x "${KARYOS_LLVM_NM:-/opt/homebrew/opt/llvm@23/bin/llvm-nm}" ]; then
    real_nm="${KARYOS_LLVM_NM:-/opt/homebrew/opt/llvm@23/bin/llvm-nm}"
fi
real_nm="$(command -v "$real_nm")"
mkdir "$work/fake"
cat >"$work/fake/nm" <<'EOF'
#!/usr/bin/env bash
# FAKE_NM says what to do to the listing of a static library (a shared one
# is listed as it is); FAKE_NM_REAL is the nm to run.
#   leave <object>     the object is left out, in silence, status 0
#   swap <object>      the object's header names another one, status 0
#   unread <object>    the object is left out with an error for it, status 1
#   unread0 <object>   the same, status 0
#   unread+ <object>   the same as unread, and one more complaint
#   status             the whole listing, status 1
#   complain           the whole listing and a complaint, status 0
[ "$1" = --version ] && { echo "stand-in nm version 0"; exit 0; }
case "$2" in *.a) ;; *) exec "$FAKE_NM_REAL" "$@" ;; esac
object="${FAKE_NM#* }"
without() { "$FAKE_NM_REAL" "$@" | awk -v object="$object:" '$0 ~ /\.o:$/ { skip = ($0 == object) } !skip'; }
case "$FAKE_NM" in
leave\ *) without "$@" ;;
swap\ *) "$FAKE_NM_REAL" "$@" | awk -v object="$object:" '$0 == object { print "ghost.o:"; next } { print }' ;;
unread\ * | unread0\ * | unread+\ *)
    without "$@"
    echo "nm: error: $2($object): cannot be read" >&2
    case "$FAKE_NM" in
    unread+\ *) echo "nm: warning: something else is wrong" >&2 ;;
    unread0\ *) exit 0 ;;
    esac
    exit 1
    ;;
status) "$FAKE_NM_REAL" "$@"; exit 1 ;;
complain) "$FAKE_NM_REAL" "$@"; echo "nm: warning: something is wrong" >&2 ;;
esac
EOF
chmod 755 "$work/fake/nm"
with_nm() { # <FAKE_NM> <command...>
    local how="$1"
    shift
    env FAKE_NM="$how" FAKE_NM_REAL="$real_nm" KARYOS_LLVM_NM="$work/fake/nm" PATH="$work/fake:$PATH" "$@"
}
# A second object beside karyos_static.o, named $2, in the static library of $1.
second_object() {
    echo "int karyos_second(void) { return 0; }" >"$1/build/second.c"
    cc -c -o "$1/build/$2" "$1/build/second.c"
    (cd "$1/build" && ar -rc ../libkaryos_ffi.a "$2")
}
release_dir "$work/two" "" "" "" 10
second_object "$work/two" karyos_second.o
expect ok "a static library of two objects" "" "$hooks" "$work/two"
expect ok "the stand-in nm, leaving nothing out" "" with_nm "leave nothing.o" "$hooks" "$work/two"
expect refuse "an nm that leaves an object out and exits 0" "cannot read 1 objects" \
    with_nm "leave karyos_second.o" "$hooks" "$work/two"
expect refuse "an nm that lists as many objects, one of them another" "that ar does not find" \
    with_nm "swap karyos_second.o" "$hooks" "$work/two"
expect refuse "an nm that exits 1" "exits 1" with_nm status "$hooks" "$work/two"
expect refuse "an nm that complains and exits 0" "complains about" with_nm complain "$hooks" "$work/two"
if [ "$(uname -s)" = Darwin ]; then
    # Without the Homebrew llvm-nm the system nm is used (here the stand-in,
    # as the first nm on PATH): it still refuses the hook. An object it
    # could not read is accepted only when it is not this repository's,
    # nm reports an error for it, says nothing else, and exits 1.
    system_nm() { # <FAKE_NM> <command...>
        local how="$1"
        shift
        env FAKE_NM="$how" FAKE_NM_REAL="$real_nm" KARYOS_LLVM_NM=/nonexistent PATH="$work/fake:$PATH" "$@"
    }
    release_dir "$work/other" "" "" "" 10
    second_object "$work/other" other_second.o
    expect ok "the system nm, nothing left out" "" system_nm "leave nothing.o" "$hooks" "$work/two"
    expect refuse "the system nm, a static library that exports the hook" "exports a karyos_test_ symbol" \
        system_nm "leave nothing.o" "$hooks" "$work/static-symbol"
    expect refuse "the system nm, an object of this repository unread" "of this repository" \
        system_nm "unread karyos_second.o" "$hooks" "$work/two"
    expect ok "the system nm, an object of another crate unread, with its error and status 1" "" \
        system_nm "unread other_second.o" "$hooks" "$work/other"
    expect refuse "the system nm, an object of another crate left out in silence" "without an error for each" \
        system_nm "leave other_second.o" "$hooks" "$work/other"
    expect refuse "the system nm, an object unread and another complaint" "complains about" \
        system_nm "unread+ other_second.o" "$hooks" "$work/other"
    expect refuse "the system nm, an object unread and status 0" "with objects unread, not 1" \
        system_nm "unread0 other_second.o" "$hooks" "$work/other"
    expect refuse "the system nm, as many objects listed, one of them another" "that ar does not find" \
        system_nm "swap other_second.o" "$hooks" "$work/other"
    expect refuse "llvm-nm, an object of another crate unread" "cannot read 1 objects" \
        with_nm "unread other_second.o" "$hooks" "$work/other"
fi

# An archive $1 of a directory named $2, holding the entries given and $3
# more that sort after them, listed sorted as the release script does.
archive_of() {
    local out="$1" top="$2" fill="$3" tree
    shift 3
    tree="$(mktemp -d "$work/tree.XXXXXX")"
    mkdir -p "$tree/$top/zz"
    for entry in "$@"; do
        mkdir -p "$tree/$top/$(dirname "$entry")"
        : >"$tree/$top/$entry"
    done
    # Long names, so that the listing after a match is far more than a
    # pipe holds, with GNU tar and with bsdtar.
    awk -v n="$fill" -v d="$tree/$top/zz" 'BEGIN {
        tail = sprintf("%120s", ""); gsub(/ /, "x", tail)
        for (i = 0; i < n; i++) printf "%s/f%04d-%s\n", d, i, tail
    }' | xargs touch
    (
        cd "$tree"
        find "$top" -print | LC_ALL=C sort >"$tree/list"
        tar --no-recursion -czf "$out" -T "$tree/list"
    )
}

apart="$root/scripts/check-artifacts-apart.sh"
archive_of "$work/lib.tar.gz" libkaryos-0-x 10 include/karyos.h lib/libkaryos.a
archive_of "$work/daemon.tar.gz" karyosd-0-x 10 bin/karyosd MANIFEST
archive_of "$work/agent.tar.gz" karyos-agent-0-x 10 bin/karyos-agent MANIFEST
archive_of "$work/lib-with-daemon.tar.gz" libkaryos-0-x 4000 bin/karyosd include/karyos.h lib/libkaryos.a
archive_of "$work/daemon-with-lib.tar.gz" karyosd-0-x 4000 bin/karyosd lib/libkaryos.a
archive_of "$work/agent-with-daemon.tar.gz" karyos-agent-0-x 4000 bin/karyos-agent bin/karyosd MANIFEST
archive_of "$work/daemon-with-agent.tar.gz" karyosd-0-x 4000 bin/karyosd bin/karyos-agent MANIFEST
archive_of "$work/lib-with-agent.tar.gz" libkaryos-0-x 4000 include/karyos.h lib/libkaryos.a bin/karyos-agent
expect ok "two artifacts apart" "" "$apart" "$work/lib.tar.gz:libkaryos" "$work/daemon.tar.gz:karyosd"
expect ok "three artifacts apart" "" "$apart" "$work/lib.tar.gz:libkaryos" "$work/daemon.tar.gz:karyosd" "$work/agent.tar.gz:karyos-agent"
expect refuse "a libkaryos artifact that holds karyosd" "the libkaryos artifact holds karyosd" \
    "$apart" "$work/lib-with-daemon.tar.gz:libkaryos" "$work/daemon.tar.gz:karyosd"
expect refuse "a karyosd artifact that holds libkaryos" "the karyosd artifact holds libkaryos" \
    "$apart" "$work/lib.tar.gz:libkaryos" "$work/daemon-with-lib.tar.gz:karyosd"
expect refuse "a karyos-agent artifact that holds karyosd" "the karyos-agent artifact holds karyosd" \
    "$apart" "$work/agent-with-daemon.tar.gz:karyos-agent" "$work/daemon.tar.gz:karyosd"
expect refuse "a karyosd artifact that holds karyos-agent" "the karyosd artifact holds karyos-agent" \
    "$apart" "$work/daemon-with-agent.tar.gz:karyosd" "$work/agent.tar.gz:karyos-agent"
expect refuse "a libkaryos artifact that holds karyos-agent among three" "the libkaryos artifact holds karyos-agent" \
    "$apart" "$work/lib-with-agent.tar.gz:libkaryos" "$work/daemon.tar.gz:karyosd" "$work/agent.tar.gz:karyos-agent"
expect refuse "an artifact that is not there" "cannot list" "$apart" "$work/absent.tar.gz:libkaryos" "$work/daemon.tar.gz:karyosd"
expect refuse "an argument without a marker" "is not TARBALL:MARKER" "$apart" "$work/lib.tar.gz" "$work/daemon.tar.gz:karyosd"
expect refuse "one artifact alone" "usage:" "$apart" "$work/lib.tar.gz:libkaryos"
# An archive of no entry holds nothing of the other artifact, and is no
# artifact: each of the two is refused for it.
tar -czf "$work/empty.tar.gz" -T /dev/null
expect refuse "a libkaryos artifact of no entry" "empty.tar.gz lists no entry" \
    "$apart" "$work/empty.tar.gz:libkaryos" "$work/daemon.tar.gz:karyosd"
expect refuse "a karyosd artifact of no entry" "empty.tar.gz lists no entry" \
    "$apart" "$work/lib.tar.gz:libkaryos" "$work/empty.tar.gz:karyosd"

# The third-party notices (karyos#1558). A tree $work/notices/root with the
# tables of this one, whose karyosd links `plain` (MIT OR Apache-2.0) and
# `both` (MIT AND BSD-3-Clause) from the registry, its own crate karyos-io,
# and the procedural macro `macro`, which depends on `inner`. The package of
# `inner` has no licence at all: it runs in the compiler and is not listed.
notices_tree() {
    rm -rf "$work/notices"
    mkdir -p "$work/notices/root/deps" "$work/notices/std/lib/rustlib/x86_64-unknown-linux-gnu/lib"
    cp -R "$root/deps/notices" "$work/notices/root/deps/notices"
    python3 -I - "$root" "$work/notices" <<'EOF'
import json, os, sys
source, top = sys.argv[1:]
root, registry = top + "/root", top + "/registry"
def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
mit = open(source + "/deps/notices/texts/Rust-MIT.txt", encoding="utf-8").read()
bsd = "Copyright (c) B\nRedistribution and use in source and binary forms\nNeither the name of B\n"
write(registry + "/plain-1.0.0/LICENSE-MIT", mit.replace("The Rust Project Contributors", "Plain"))
write(registry + "/plain-1.0.0/src/taken/LICENSE", "the licence of code that plain took in\n")
write(registry + "/both-2.0.0/LICENSE", mit + bsd)
write(registry + "/both-2.0.0/ACKNOWLEDGEMENTS.md", "Copyright (c) 2012 Acknowledged\n")
write(registry + "/both-2.0.0/src/a.rs", "//! Taken in.\n//! Copyright (c) 2016 Commented\n//!\n//! Its terms.\n\nfn a() {}\n")
write(registry + "/both-2.0.0/src/b/b.c", "/* Permission is hereby granted\n * to all. */\nint b;\n")
write(registry + "/both-2.0.0/tests/t.rs", "// Copyright (c) 2016 Tested\n")
# The other forms of a notice, one file for each, and what is not one.
for number, form in enumerate([
    "// (c) Nameonly", "// (C) ACME", "// © Signonly", "// Copyright by Bywho", "// copyright the Lower authors",
    "// Author: Written Alone\n// Licensed under MIT.", "// Written by Some One.\n// In the public domain.",
    "/* Permission is\n * hereby granted. Across lines. */",
    "// Copyright (c) 2016 Split\n\n// A line between.\n\n// Redistributions must keep this notice.\n\n// Unrelated words.",
]):
    write(registry + "/both-2.0.0/src/form%d.rs" % number, form + "\nfn f(c: C) -> C { g(C) }\n")
# Code that looks like a holder: neither copied nor refused.
write(registry + "/both-2.0.0/src/cast.c", "#define F(C) (C)X + (C) XY\nint c = (C)X + (C) ACMECAST;\n")
write(registry + "/both-2.0.0/src/none.rs", "// The author of a type can choose repr(C) Here.\nfn n() {}\n\n// Author: Named Without Terms\n")
write(registry + "/both-2.0.0/src/taken.rs", "// see https://example.invalid/x\nfn t() {}\n")
write(registry + "/macro-3.0.0/LICENSE-MIT", mit.replace("The Rust Project Contributors", "Macro"))
write(registry + "/inner-4.0.0/README", "nothing\n")
write(registry + "/gated-5.0.0/LICENSE-MIT", mit.replace("The Rust Project Contributors", "Gated"))
write(root + "/LICENSE.md", open(source + "/LICENSE.md", encoding="utf-8").read())
for file in ("crates/karyos-io/src/xdp/NOTICE", "crates/karyos-sbe/THIRD-PARTY-NOTICES.md"):
    write(root + "/" + file, open(source + "/" + file, encoding="utf-8").read())
crates = "registry+https://github.com/rust-lang/crates.io-index"
def package(name, version, licence, where):
    return {"name": name, "version": version, "license": licence, "license_file": None, "authors": [], "features": {"xdp": []},
            "source": crates if where.startswith(registry) else None, "manifest_path": where + "/Cargo.toml"}
json.dump({"packages": [
    package("karyos-tools", "0.0.0", "Apache-2.0", root + "/crates/karyos-tools"),
    package("karyos-io", "0.0.0", "Apache-2.0", root + "/crates/karyos-io"),
    package("plain", "1.0.0", "MIT OR Apache-2.0", registry + "/plain-1.0.0"),
    package("both", "2.0.0", "MIT AND BSD-3-Clause", registry + "/both-2.0.0"),
    package("macro", "3.0.0", "MIT/Apache-2.0", registry + "/macro-3.0.0"),
    package("inner", "4.0.0", None, registry + "/inner-4.0.0"),
]}, open(top + "/metadata.json", "w"))
# Another workspace, whose package `app` links its own crate `app-io`, the
# crate karyos-io of the tree above, and `plain`, which is a default feature.
# Its feature `wire` adds `gated` and the feature xdp of karyos-io. Cargo names
# `gated` in its metadata only when it is asked for all features.
write(top + "/other/app/src/main.rs", "fn main() {}\n")
write(top + "/other/app-io/src/lib.rs", "fn a() {}\n")
others = [
    package("app", "0.1.0", "Zlib", top + "/other/app"),
    package("app-io", "0.1.0", "Zlib", top + "/other/app-io"),
    package("karyos-io", "0.0.0", "Apache-2.0", root + "/crates/karyos-io"),
    package("plain", "1.0.0", "MIT OR Apache-2.0", registry + "/plain-1.0.0"),
]
json.dump({"packages": others}, open(top + "/other/metadata.json", "w"))
others.append(package("gated", "5.0.0", "MIT", registry + "/gated-5.0.0"))
json.dump({"packages": others}, open(top + "/other/metadata-all.json", "w"))
write(top + "/other/tree", """0app v0.1.0 (/x/app)|
1app-io v0.1.0 (/x/app-io)|
2karyos-io v0.0.0 (/x/karyos-io)|
1plain v1.0.0|
""")
write(top + "/tree", """0karyos-tools v0.0.0 (/x/karyos-tools)|
1karyos-io v0.0.0 (/x/karyos-io)|
2both v2.0.0|std
1macro v3.0.0 (proc-macro)|
2inner v4.0.0|
1plain v1.0.0|
""")
std = top + "/std/lib/rustlib/x86_64-unknown-linux-gnu/lib/lib%s-0123456789abcdef.rlib"
for name in ("std", "core", "hashbrown", "test"):
    write(std % name, "")
EOF
    cat >"$work/notices/cargo" <<'EOF'
#!/bin/sh
# For the other workspace in its directory, with its manifest and its package.
here="$(dirname "$0")"
case "$(pwd):$*" in
*/other:metadata*/other/Cargo.toml* | */other:tree\ --package\ app\ */other/Cargo.toml*) here="$here/other" ;;
*/other:*) exit 1 ;;
esac
case "$*" in
metadata*\ --all-features\ *) cat "$here/metadata-all.json" ;;
metadata*) cat "$here/metadata.json" ;;
tree*)
    case "$*" in
    *\ --no-default-features\ *) grep -v '^1plain' "$here/tree" ;;
    *) cat "$here/tree" ;;
    esac | case "$*" in
    *\ --features\ extra,wire\ *) sed 's/^\(2karyos-io .*|\)$/\1xdp/' && echo '1gated v5.0.0|' ;;
    *) cat ;;
    esac
    ;;
esac
EOF
    # The version of the reviewed notices of the standard library.
    version="$(find "$root/deps/notices" -name 'rust-std-*.txt' | sed 's/.*rust-std-\(.*\)\.txt/\1/' | LC_ALL=C sort | tail -n 1)"
    cat >"$work/notices/rustc" <<EOF
#!/bin/sh
case "\$1" in
-V) if [ -e rust-version ]; then echo "rustc \$(cat rust-version) (0 0)"; else echo "rustc $version (0 0)"; fi ;;
--print) echo "$work/notices/std" ;;
esac
EOF
    cat >"$work/notices/readelf" <<'EOF'
#!/bin/sh
echo " 0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]"
echo " 0x0000000000000001 (NEEDED)             Shared library: [${FAKE_NEEDED:-libc.so.6}]"
EOF
    chmod 755 "$work/notices/cargo" "$work/notices/rustc" "$work/notices/readelf"
}
notices() {
    env PATH="$work/notices:$PATH" CARGO="$work/notices/cargo" RUSTC="$work/notices/rustc" \
        python3 -I "$root/scripts/release-notices.py" --root "$work/notices/root" generate --artifact karyosd \
        --target x86_64-unknown-linux-gnu --binary "$work/notices/readelf" --out "$work/notices/out"
}
# The same for the package `app` of the other workspace.
of_other() { # generate|check <options...>
    env PATH="$work/notices:$PATH" CARGO="$work/notices/cargo" RUSTC="$work/notices/rustc" \
        python3 -I "$root/scripts/release-notices.py" --root "$work/notices/root" "$1" \
        --workspace "$work/notices/other" --package app --artifact app --target x86_64-unknown-linux-gnu "${@:2}"
}
other_notices() {
    of_other generate --no-libraries --out "$work/notices/out"
}
# refuse_notices <label> <text of the refusal> [<command>]: refused, and
# nothing written.
refuse_notices() {
    expect refuse "$1" "$2" "${3:-notices}"
    if [ -e "$work/notices/out" ]; then
        echo "FAIL: $1: a refusal wrote a notices file" >&2
        failures=$((failures + 1))
    fi
    notices_tree
}
# in_notices yes|no <text>: whether the file written has the line.
in_notices() {
    local found=no
    ! grep -qxF -- "$2" "$work/notices/out" || found=yes
    if [ "$found" != "$1" ]; then
        echo "FAIL: the notices file: \"$2\" is there: $found, wanted $1" >&2
        failures=$((failures + 1))
    fi
}
tables="$work/notices/root/deps/notices"
notices_tree
expect ok "notices of crates that all have their texts" "" notices
in_notices yes "Third-party notices of karyosd"
in_notices yes "plain 1.0.0"
in_notices yes "Licence: MIT"
in_notices yes "Copyright (c) Plain"
in_notices yes "the licence of code that plain took in"
in_notices yes "Licence: MIT AND BSD-3-Clause"
in_notices yes "Copyright (c) Macro"
in_notices no "inner 4.0.0"
in_notices yes "--- ACKNOWLEDGEMENTS.md ---"
in_notices yes "In src/a.rs:"
in_notices yes "Copyright (c) 2016 Commented"
in_notices yes "Its terms."
in_notices yes "In src/b/b.c:"
in_notices yes "Permission is hereby granted"
in_notices no "fn a() {}"
in_notices yes "In tests/t.rs:"
in_notices yes "Copyright (c) 2016 Tested"
for form in "(c) Nameonly" "(C) ACME" "© Signonly" "Copyright by Bywho" "copyright the Lower authors" "Author: Written Alone" \
    "Licensed under MIT." "Written by Some One." "hereby granted. Across lines." "Copyright (c) 2016 Split" \
    "A line between." "Redistributions must keep this notice."; do
    in_notices yes "$form"
done
in_notices no "Unrelated words."
in_notices no "Author: Named Without Terms"
in_notices no "In src/none.rs:"
in_notices no "In src/cast.c:"
in_notices no "--- Code taken from others ---"
in_notices no "The package names no copyright holder and no author."
in_notices yes "The Rust standard library"
in_notices yes "libgcc_s: libgcc_s.so.1"
in_notices yes "glibc: libc.so.6"
in_notices yes "                  GNU LESSER GENERAL PUBLIC LICENSE"
in_notices no "Code that this repository includes: crates/karyos-io/src/xdp/NOTICE"
digest="$(python3 -I -c 'import hashlib, sys
print(hashlib.sha256(b"".join(open(sys.argv[1], "rb").readlines()[:-1])).hexdigest())' "$work/notices/out")"
in_notices yes "End of the third-party notices of karyosd for x86_64-unknown-linux-gnu; SHA-256 of the lines above: $digest"
# The same bytes from another directory, umask, locale and time zone.
mv "$work/notices/out" "$work/notices/first"
(cd / && umask 077 && export TZ=Asia/Tokyo LC_ALL=C && notices) || failures=$((failures + 1))
cmp "$work/notices/first" "$work/notices/out" || failures=$((failures + 1))
# The object of karyos-io is in the binary only with the feature xdp.
sed -i.bak 's/^\(1karyos-io .*|\)$/\1xdp/' "$work/notices/tree"
expect ok "notices with the xdp feature" "" notices
in_notices yes "Code that this repository includes: crates/karyos-io/src/xdp/NOTICE"
notices_tree

# A licence text without a holder, with words that speak of copyright: the
# authors of the manifest, or a line that says that there is none.
plain="$work/notices/registry/plain-1.0.0/LICENSE-MIT"
for authors in '' 'A. Author'; do
    sed -i.bak '/^Copyright/d' "$plain"
    printf '%s\n' "COPYRIGHT AND PERMISSION NOTICE" "copyright license to reproduce" \
        "Copyright License" "Copyright [yyyy] [name of copyright owner]" >>"$plain"
    rm "$plain.bak"
    if [ -z "$authors" ]; then
        expect ok "a crate that names no holder" "" notices
        in_notices yes "The package names no copyright holder and no author."
    else
        sed -i.bak "s/\"authors\": \[\]/\"authors\": [\"$authors\"]/g" "$work/notices/metadata.json"
        expect ok "a crate whose manifest names its authors" "" notices
        in_notices yes "Its licence text names no copyright holder. Authors, as its manifest names them: $authors"
    fi
    notices_tree
done

# Code taken from others, with its row in adapted.tsv.
adapted() { # <version> <words> <text> [<architecture>]
    printf 'both\t%s\tsrc/taken.rs\t%s\tan origin\tWhat is known.\tMIT\t%s\t%s\n' "$1" "$2" "$3" "${4:--}" >>"$tables/adapted.tsv"
}
adapted 2.0.0 "https://example.invalid/x" http-MIT.txt
expect ok "a crate with a row in adapted.tsv" "" notices
in_notices yes "--- Code taken from others ---"
in_notices yes "src/taken.rs: from an origin"
in_notices yes "  What is known."
in_notices yes "--- http-MIT.txt ---"
in_notices yes "Copyright (c) 2017 http-rs authors"
notices_tree
adapted 2.0.1 "https://example.invalid/x" http-MIT.txt
refuse_notices "a row of another version of the crate" "adapted.tsv has rows of version 2.0.1 only"
adapted 2.0.0 "taken from elsewhere" http-MIT.txt
refuse_notices "a row whose words are not in the file" "does not have the words"
adapted 2.0.0 "https://example.invalid/x" none.txt
refuse_notices "a row whose text is missing" "none.txt has no row in deps/notices/texts.tsv"
adapted 2.0.0 "https://example.invalid/x" http-MIT.txt x86_64
expect ok "a row for the architecture of the target" "" notices
in_notices yes "src/taken.rs: from an origin"
notices_tree
adapted 2.0.0 "https://example.invalid/x" http-MIT.txt aarch64
expect ok "a row for another architecture" "" notices
in_notices no "--- Code taken from others ---"
in_notices no "src/taken.rs: from an origin"
notices_tree
adapted 2.0.0 "https://example.invalid/x" http-MIT.txt arm65
refuse_notices "a row for an architecture without a target" "no target of a release is of arm65"
# A file that says that its code came from others needs a row in one table.
remark="$work/notices/registry/both-2.0.0/src/taken.rs"
for words in "taken from https://example.invalid/x" "Copied from \`std::x\`." "derived from Rust's library/std/x.rs" \
    "adapted from the C implementation" "derived from \`x\` in Rust's x.rs" "Vendored functions" "A fork: it is a fork of x" \
    "originally derived from X's code"; do
    printf '// %s\n' "$words" >"$remark"
    refuse_notices "a remark without a row: $words" "both 2.0.0: src/taken.rs:1 says that its code came from others"
done
# A notice in another comment of the file, and a second remark next to one that
# has a row, do not make up for it.
printf '// Copyright (c) 2016 X\n\nfn a() {}\n// taken from https://example.invalid/x\n' >"$remark"
refuse_notices "a remark with a notice elsewhere in the file" "src/taken.rs:4 says that its code came from others"
for row in adapted remarks; do
    printf '// taken from https://example.invalid/x\nfn a() {}\n// taken from https://example.invalid/y\n' >"$remark"
    if [ "$row" = adapted ]; then
        adapted 2.0.0 "https://example.invalid/x" http-MIT.txt
    else
        printf 'both\t2.0.0\tsrc/taken.rs\tinvalid/x\tWhy.\n' >>"$tables/remarks.tsv"
    fi
    refuse_notices "a second remark in a file with a row of $row.tsv" "src/taken.rs:3 says that its code came from others"
done
for words in "data taken from the queue" "derived from the key" "Copyright (c) 2016 X\n// taken from https://example.invalid/x"; do
    printf '// %b\n' "$words" >"$remark"
    expect ok "no remark, or one with a notice: $words" "" notices
    notices_tree
done
echo "// taken from https://example.invalid/x" >"$remark"
adapted 2.0.0 "https://example.invalid/x" http-MIT.txt
expect ok "a remark with a row in adapted.tsv" "" notices
notices_tree
for file in src/taken.rs src/; do
    echo "// taken from https://example.invalid/x" >"$remark"
    printf 'both\t2.0.0\t%s\ttaken from\tWhy.\n' "$file" >>"$tables/remarks.tsv"
    expect ok "a remark with the row $file in remarks.tsv" "" notices
    notices_tree
done
echo "// taken from https://example.invalid/x" >"$remark"
printf 'both\t2.0.1\tsrc/taken.rs\ttaken from\tWhy.\n' >>"$tables/remarks.tsv"
refuse_notices "a remark with a row of another version" "src/taken.rs:1 says that its code came from others"
printf 'both\t2.0.0\tsrc/taken.rs\tsee\tWhy.\n' >>"$tables/remarks.tsv"
refuse_notices "a row for a file without a remark" "remarks.tsv has a row for src/taken.rs, which has no such remark"

sed -i.bak '/^[a-z]/d' "$tables/adapted.tsv"
printf 'absent\t1.0.0\tsrc/a.rs\twords\tan origin\tWhat is known.\t-\t-\t-\n' >>"$tables/adapted.tsv"
expect refuse "a row of a crate that nothing links" "no artifact links absent 1.0.0" env CARGO="$work/notices/cargo" \
    RUSTC="$work/notices/rustc" python3 -I "$root/scripts/release-notices.py" --root "$work/notices/root" check
notices_tree
sed -i.bak '/^[a-z]/d' "$tables/adapted.tsv" "$tables/remarks.tsv"
printf 'absent\t1.0.0\tsrc/a.rs\twords\tWhy.\n' >>"$tables/remarks.tsv"
expect refuse "a row of remarks.tsv that nothing links" "remarks.tsv: no artifact links absent 1.0.0" env \
    CARGO="$work/notices/cargo" RUSTC="$work/notices/rustc" python3 -I "$root/scripts/release-notices.py" \
    --root "$work/notices/root" check
notices_tree
# The reviewed notices of the standard library against its sources, with the
# pinned toolchain when it has them.
sysroot="$(cd "$root" && rustc --print sysroot)"
check_std() {
    sed -i.bak '/^[a-z]/d' "$tables/adapted.tsv" "$tables/remarks.tsv"
    env CARGO="$work/notices/cargo" RUSTC="$1" python3 -I "$root/scripts/release-notices.py" --root "$work/notices/root" check \
        "${@:2}"
}
out="$(check_std "$work/notices/rustc" 2>&1)" || failures=$((failures + 1))
if ! grep -q 'NOT compared, not a pass: no rust-src component' <<<"$out"; then
    echo "FAIL: a check without rust-src does not say so: $out" >&2
    failures=$((failures + 1))
fi
notices_tree
expect refuse "a check without the rust-src component that it requires" "NOT compared, not a pass: no rust-src component" \
    check_std "$work/notices/rustc" --require-rust-src
notices_tree
if [ -d "$sysroot/lib/rustlib/src/rust/library" ]; then
    expect ok "notices of the standard library as its sources give them" "" check_std "$sysroot/bin/rustc" --require-rust-src
    notices_tree
    std_file="$tables/rust-std-$version.txt"
    old="$(shasum -a 256 "$std_file")"
    sed -i.bak 's/ and \([0-9]*\) more:$/ and 1\1 more:/' "$std_file"
    new="$(shasum -a 256 "$std_file")"
    sed -i.bak "s/${old%% *}/${new%% *}/" "$tables/texts.tsv"
    expect refuse "reviewed notices of the standard library that its sources do not give" \
        "rust-std-$version.txt is not the output of release-notices.py rust-std" check_std "$sysroot/bin/rustc"
    notices_tree
else
    echo "release-checks-selftest: no rust-src component: the notices of the standard library are not compared"
fi

echo 'const C: &str = "Copyright (c) 2016 Printed";' >"$work/notices/registry/both-2.0.0/src/c.rs"
refuse_notices "a notice in a source file outside a comment" "both-2.0.0/src/c.rs:1 has a copyright notice that is not in a comment"
cp "$tables/texts/Unicode-3.0.txt" "$work/notices/registry/plain-1.0.0/LICENSE-MIT"
refuse_notices "the Unicode licence as the text of MIT" "plain 1.0.0 has no text of its licence"
sed -i.bak 's/	xdp	/	xpd	/' "$tables/repository.tsv"
refuse_notices "a feature that the manifest does not declare" "karyos-io has no feature xpd"
sed -i.bak 's/^\(libc\.so\.6	linux	glibc	\)[^	]*/\1-/' "$tables/libraries.tsv"
refuse_notices "a library of Linux without a licence" "libc.so.6 has no licence"
sed -i.bak '/^LGPL-2\.1\.txt/d' "$tables/texts.tsv"
refuse_notices "a shared library whose licence text is missing" "LGPL-2.1.txt has no row in deps/notices/texts.tsv"
rm "$tables/texts/LGPL-2.1.txt"
refuse_notices "a shared library whose licence text has no file" "cannot read"
rm -r "$work/notices/std/lib/rustlib/x86_64-unknown-linux-gnu"
refuse_notices "a target without its standard library" "the toolchain has no standard library for x86_64-unknown-linux-gnu"
rm "$work/notices/registry/plain-1.0.0/LICENSE-MIT"
refuse_notices "a crate without its licence text" "plain 1.0.0 has no text of its licence"
echo "MIT" >"$work/notices/registry/plain-1.0.0/LICENSE-MIT"
refuse_notices "a licence file that names the licence and has no text" "plain 1.0.0 has no text of its licence"
cp "$work/notices/registry/plain-1.0.0/LICENSE-MIT" "$work/notices/registry/both-2.0.0/LICENSE"
refuse_notices "a crate with one text of the two it needs" "both 2.0.0 has no text of its licence"
sed -i.bak 's/MIT AND BSD-3-Clause/GPL-3.0-only/' "$work/notices/metadata.json"
refuse_notices "a licence that is not known" "no licence of 'GPL-3.0-only'"
sed -i.bak 's|"registry+https://github.com/rust-lang/crates.io-index"|"git+https://example.invalid/x"|' "$work/notices/metadata.json"
refuse_notices "a crate that is not from crates.io" "not from crates.io"
echo x >"$work/notices/root/crates/karyos-io/NOTICE"
refuse_notices "a notice of this repository without a row" "crates/karyos-io/NOTICE has no row"
export FAKE_NEEDED=libssl.so.3
refuse_notices "a shared library without a row" "the shared library libssl.so.3 has 0 rows"
unset FAKE_NEEDED
echo x >>"$tables/texts/LGPL-2.1.txt"
refuse_notices "a licence text that changed" "is not the text whose SHA-256"
echo x >>"$tables/rust-std-$version.txt"
refuse_notices "notices of the standard library that were extended" "is not the text whose SHA-256"
: >"$tables/rust-std-$version.txt"
refuse_notices "notices of the standard library that were emptied" "is not the text whose SHA-256"
sed -i.bak '/^rust-std-/d' "$tables/texts.tsv"
refuse_notices "a Rust version whose standard library nobody reviewed" "no reviewed notices of the standard library"
: >"$work/notices/std/lib/rustlib/x86_64-unknown-linux-gnu/lib/libnewcrate-0123456789abcdef.rlib"
refuse_notices "a standard library with a crate that nobody reviewed" "holds crates that nobody reviewed: newcrate"

# A crate without a text, with its row in crates.tsv; and the same row with
# the SHA-256 of another text.
rm "$work/notices/registry/plain-1.0.0/LICENSE-MIT"
printf 'plain\t1.0.0\tMIT\tdeps/notices/texts/Rust-MIT.txt\treviewed here\t%s\n' \
    "$(sed -n 's/^Rust-MIT\.txt	\([0-9a-f]*\)	.*/\1/p' "$tables/texts.tsv")" >>"$tables/crates.tsv"
expect ok "a crate without a text that has a row" "" notices
in_notices yes "--- deps/notices/texts/Rust-MIT.txt (reviewed here) ---"
rm "$work/notices/out"
echo x >>"$tables/texts/Rust-MIT.txt"
refuse_notices "a row whose text changed" "is not the text whose SHA-256"

# An artifact of another workspace, with the tables of this one.
notices_tree
expect ok "notices for another workspace" "" other_notices
in_notices yes "Third-party notices of app"
in_notices yes "Crates of karyos"
in_notices yes "  karyos-io 0.0.0"
in_notices yes "                                 Apache License"
in_notices yes "plain 1.0.0"
in_notices yes "Copyright (c) Plain"
in_notices no "both 2.0.0"
in_notices yes "Crates of the workspace that app is built in"
in_notices yes "  app 0.1.0: Zlib"
in_notices yes "  app-io 0.1.0: Zlib"
in_notices no "  karyos-io 0.0.0: Apache-2.0"
in_notices yes "Read for the package: app"
in_notices yes "Its default features: on"
in_notices yes "Other features asked for: none"
in_notices no "gated 5.0.0"
in_notices no "app is under the Apache License 2.0 (LICENSE.md). It contains the code named"
in_notices yes "The Rust standard library"
in_notices yes "This file does not name them."
in_notices no "glibc: libc.so.6"
in_notices no "Code that karyos includes: crates/karyos-io/src/xdp/NOTICE"
# What a feature links is there when the feature is asked for.
expect ok "notices for another workspace with a feature" "" \
    of_other generate --no-libraries --out "$work/notices/out" --features wire,extra,wire
in_notices yes "Code that karyos includes: crates/karyos-io/src/xdp/NOTICE"
in_notices yes "gated 5.0.0"
in_notices yes "Copyright (c) Gated"
in_notices yes "plain 1.0.0"
in_notices yes "Its default features: on"
in_notices yes "Other features asked for: extra, wire"
expect ok "notices for another workspace without its default features" "" \
    of_other generate --no-libraries --out "$work/notices/out" --no-default-features
in_notices no "plain 1.0.0"
in_notices yes "Its default features: off"
rm "$work/notices/registry/gated-5.0.0/LICENSE-MIT"
expect ok "a check without the feature of a crate without its text" "" of_other check --no-libraries
expect refuse "a check with the feature of a crate without its text" "gated 5.0.0 has no text of its licence" \
    of_other check --no-libraries --features extra,wire
notices_tree
# A crate of others that was copied into the workspace is named there.
sed -i.bak 's/"app-io", "version": "0.1.0", "license": "Zlib"/"app-io", "version": "0.1.0", "license": "MIT"/' \
    "$work/notices/other/metadata.json"
mkdir -p "$work/notices/other/vendor"
mv "$work/notices/other/app-io" "$work/notices/other/vendor/app-io"
echo "MIT" >"$work/notices/other/vendor/app-io/LICENSE-MIT"
sed -i.bak 's|/other/app-io|/other/vendor/app-io|' "$work/notices/other/metadata.json"
expect ok "a crate of others in another workspace" "" other_notices
in_notices yes "  app-io 0.1.0: MIT"
in_notices yes "Their notices are not in this file, also those of a crate of others that was"
notices_tree
expect ok "notices for another workspace with its libraries" "" \
    of_other generate --binary "$work/notices/readelf" --out "$work/notices/out"
in_notices yes "glibc: libc.so.6"
in_notices no "This file does not name them."
# This tree through a link, as a directory next to the workspace can be one.
notices_tree
ln -s "$work/notices/root" "$work/notices/link"
sed -i.bak 's|/root/crates/|/link/crates/|' "$work/notices/other/metadata.json"
expect ok "notices for another workspace that reaches this tree by a link" "" other_notices
in_notices yes "  karyos-io 0.0.0"
notices_tree
rm "$work/notices/registry/plain-1.0.0/LICENSE-MIT"
refuse_notices "a crate of another workspace without its licence text" "plain 1.0.0 has no text of its licence" other_notices
printf 'plain\t1.0.1\tsrc/a.rs\twords\tan origin\tWhat is known.\t-\t-\t-\n' >>"$tables/adapted.tsv"
refuse_notices "a crate of another workspace in a version that nobody reviewed" "adapted.tsv has rows of version 1.0.1 only" \
    other_notices
# A directory whose name only begins like that of the workspace.
mv "$work/notices/other/app-io" "$work/notices/other-io"
sed -i.bak 's|/other/app-io|/other-io|' "$work/notices/other/metadata.json"
refuse_notices "a crate that is neither of the workspace nor of this tree" "app-io 0.1.0 is in" other_notices
# A second checkout of this repository, below the workspace.
mkdir -p "$work/notices/other/karyos/crates/karyos-io"
sed -i.bak 's|/root/crates/karyos-io|/other/karyos/crates/karyos-io|' "$work/notices/other/metadata.json"
refuse_notices "a crate of this tree from another checkout" "and the tree of this script has that crate" other_notices
echo x >"$work/notices/other/app-io/src/NOTICE"
refuse_notices "a notice file in a crate of another workspace" "app-io 0.1.0 has a notice file" other_notices
sed -i.bak 's/"karyos-io", "version": "0.0.0", "license": "Apache-2.0"/"karyos-io", "version": "0.0.0", "license": "MIT"/' \
    "$work/notices/other/metadata.json"
refuse_notices "a crate of this tree under another licence" "karyos-io 0.0.0 is under MIT" other_notices
echo x >"$work/notices/root/crates/karyos-io/NOTICE"
refuse_notices "a notice of this tree without a row, for another workspace" "crates/karyos-io/NOTICE has no row" other_notices
# The toolchain is that of the other workspace.
echo 0.0.1 >"$work/notices/other/rust-version"
refuse_notices "another workspace with a Rust version that nobody reviewed" "no reviewed notices of the standard library of Rust 0.0.1" \
    other_notices

# "check" for another workspace: no file, and no standard library needed.
rm -r "$work/notices/std/lib/rustlib/x86_64-unknown-linux-gnu"
expect ok "a check of another workspace" "" of_other check --no-libraries
out="$(of_other check --no-libraries 2>&1)" || true
if [ "$out" != "release-notices: app for x86_64-unknown-linux-gnu: 1 crates, each with its text" ]; then
    echo "FAIL: a check of another workspace says: $out" >&2
    failures=$((failures + 1))
fi
rm "$work/notices/registry/plain-1.0.0/LICENSE-MIT"
expect refuse "a check of another workspace with a crate without its text" "plain 1.0.0 has no text of its licence" \
    of_other check --no-libraries
notices_tree

# The options that belong together.
script=(python3 -I "$root/scripts/release-notices.py")
write=(generate --target x86_64-unknown-linux-gnu --out "$work/notices/out")
expect refuse "an artifact that this tree does not have" "invalid choice: 'app'" "${script[@]}" "${write[@]}" --artifact app --libraries x
expect refuse "a package without its workspace" "need --workspace" "${script[@]}" "${write[@]}" --artifact karyosd --package app --libraries x
expect refuse "an artifact of this tree without its libraries" "need --workspace" "${script[@]}" "${write[@]}" --artifact karyosd --no-libraries
expect refuse "features of an artifact of this tree" "need --workspace" "${script[@]}" "${write[@]}" --artifact karyosd --features xdp \
    --libraries x
expect refuse "an artifact of this tree without its default features" "need --workspace" "${script[@]}" "${write[@]}" --artifact karyosd \
    --no-default-features --libraries x
for features in "" "a,,b" "a b" "--all-features"; do
    expect refuse "features that are no names: '$features'" "--features needs the names" of_other check --no-libraries "--features=$features"
done
expect refuse "a workspace without a package" "--workspace needs --package" "${script[@]}" "${write[@]}" --artifact app --workspace x --no-libraries
expect refuse "an artifact name of two lines" "--workspace needs --package" "${script[@]}" "${write[@]}" --artifact $'a\nb' --workspace x \
    --package app --no-libraries
expect refuse "a check of one target of this tree" "need --workspace" "${script[@]}" check --target x86_64-unknown-linux-gnu
expect refuse "a check of another workspace against rust-src" "--require-rust-src is for" of_other check --require-rust-src
if [ -e "$work/notices/out" ]; then
    echo "FAIL: refused options wrote a notices file" >&2
    failures=$((failures + 1))
fi

# verify-release.sh on notices that release-notices.py wrote: it takes them as
# they are, and refuses each change. It runs in a directory with Python modules
# that leave a mark when they are loaded, and with a python3 that leaves one.
notices_tree
expect ok "notices for an archive" "" notices
archived="$work/archived"
name=karyosd-0.0.0-x86_64-unknown-linux-gnu
mkdir -p "$archived/release" "$archived/$name" "$archived/here" "$archived/bin"
for module in hashlib sys os re; do
    printf 'open("%s", "w").close()\n' "$archived/ran" >"$archived/here/$module.py"
done
printf '#!/bin/sh\n: >"%s"\nexit 1\n' "$archived/ran" >"$archived/bin/python3"
chmod 755 "$archived/bin/python3"
verify_notices() {
    tar -czf "$archived/release/$name.tar.gz" -C "$archived" "$name"
    (cd "$archived/release" && shasum -a 256 "$name.tar.gz" >SHA256SUMS)
    (cd "$archived/here" && PATH="$archived/bin:$PATH" "$root/scripts/verify-release.sh" --check-only "$archived/release")
}
generated="$work/notices/out"
held="$archived/$name/THIRD-PARTY-NOTICES.txt"
cp "$generated" "$held"
expect ok "an archive with the notices as they were generated" "" verify_notices
printf '\n' >>"$held"
expect refuse "generated notices with a blank line more" "was cut or changed" verify_notices
{ cat "$generated" && printf '\0'; } >"$held"
expect refuse "generated notices with a NUL byte more" "was cut or changed" verify_notices
sed 's/Copyright (c) Plain/Copyright (c) Plane/' "$generated" >"$held"
expect refuse "generated notices with one letter changed" "was cut or changed" verify_notices
sed '$d' "$generated" >"$held"
expect refuse "generated notices without the last line" "was cut or changed" verify_notices
if [ -e "$archived/ran" ]; then
    echo "FAIL: verify-release.sh ran python3 or a module of the current directory" >&2
    failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
    echo "release-checks-selftest: $failures failures" >&2
    exit 1
fi
echo "release-checks-selftest: the hook check, the artifacts check and the notices refuse what they exist for"
