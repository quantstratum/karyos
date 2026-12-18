#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The release checks that could not fail (karyos#1408) are fed what they
# exist to refuse, and what they must accept:
#
#   scripts/check-test-hooks-absent.sh   throwaway libraries, built here
#                                        from generated C with the host's cc
#   scripts/check-artifacts-apart.sh     throwaway archives
#
# Both tested a pipe with `grep -q` under pipefail, and a match read as
# "absent" whenever the producer still wrote after it. So each artifact to
# refuse holds what is searched for early and much after it (20,000 symbols,
# 4,000 entries of long names): put the pipe back and this self test fails.
#
# Builds nothing of the workspace and reads none of its build. Part of
# pre-push and of the hosted lint job; needs cc, ar, nm, strip and tar.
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

if [ "$failures" -ne 0 ]; then
    echo "release-checks-selftest: $failures failures" >&2
    exit 1
fi
echo "release-checks-selftest: the hook check and the artifacts check refuse what they exist for"
