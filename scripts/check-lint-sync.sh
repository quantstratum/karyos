#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# karyos-sys, karyos-io and karyos-ffi cannot inherit the workspace lints
# (they allow unsafe, karyos-ffi only at its boundary), so they repeat the
# clippy set. Fail if any workspace clippy lint is missing from one of them.
# For karyos-ffi (SPEC.md §10.2, §14; ADR-0053) also fail unless the crate
# denies unsafe_code, the only `expect(unsafe_code)` attributes are the one
# on `mod abi` in src/lib.rs and the one of tests/support/abi.rs, nothing
# allows unsafe_code, and no workspace profile sets panic = "abort" (the
# boundary catches panics only if libkaryos unwinds). Also fail unless the
# conformance formats of FORMAT.md's marker line, which the package script
# reads, equal the reference runner's FORMATS.
# Also fail on a shellcheck finding in scripts/, where shellcheck is
# installed, and on a grep that tests a pipe (karyos#1408), everywhere.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
workspace_lints="$(awk '/^\[workspace.lints.clippy\]/{f=1;next} /^\[/{f=0} f && /=/' "$root/Cargo.toml" | sed 's/ //g')"
status=0
for crate in karyos-sys karyos-io karyos-ffi; do
    manifest="$root/crates/$crate/Cargo.toml"
    crate_lints="$(awk '/^\[lints.clippy\]/{f=1;next} /^\[/{f=0} f && /=/' "$manifest" | sed 's/ //g')"
    while IFS= read -r lint; do
        if ! grep -qxF "$lint" <<<"$crate_lints"; then
            echo "$crate is missing workspace clippy lint: $lint" >&2
            status=1
        fi
    done <<<"$workspace_lints"
done

# karyos-io (SPEC.md §14; the io-uring and libc R8 records): unsafe_code
# denied for the crate, expected only on exactly these declarations, each
# checked against the item it annotates: `pub mod ring` of src/uring.rs and
# src/xdp.rs, and the Linux-only `mod linux_sys` of src/lib.rs (the joint
# libc record); never allowed.
io="$root/crates/karyos-io"
io_rust_lints="$(awk '/^\[lints.rust\]/{f=1;next} /^\[/{f=0} f' "$io/Cargo.toml")"
if ! grep -qx 'unsafe_code = "deny"' <<<"$io_rust_lints"; then
    echo 'karyos-io must set unsafe_code = "deny" in [lints.rust]' >&2
    status=1
fi
# Every expect(unsafe_code ...) with the declaration it sits on (other
# attributes between them skipped); an expect on anything else prints
# "<other>".
# shellcheck disable=SC2016
io_expects="$(cd "$io" && find src -name '*.rs' -print0 | sort -z | xargs -0 perl -0ne '
    while (/#\[expect\(\s*unsafe_code\b/g) {
        my $rest = substr($_, pos($_));
        if ($rest =~ /\A,\s*reason\s*=\s*"[^"]+",?\s*\)\]\s*(?:#\[[^\]]*\]\s*)*((?:pub\s+)?mod\s+\w+)\s*;/) {
            print "$ARGV $1\n";
        } else {
            print "$ARGV <other>\n";
        }
    }' | sort)"
io_wanted="$(printf '%s\n' 'src/lib.rs mod linux_sys' 'src/uring.rs pub mod ring' 'src/xdp.rs pub mod ring' | sort)"
if [ "$io_expects" != "$io_wanted" ]; then
    printf 'karyos-io expect(unsafe_code) attributes differ from the allowed declarations:\n%s\n' "$io_expects" >&2
    status=1
fi
if grep -rqE 'allow\(\s*unsafe_code' "$io/src"; then
    echo 'karyos-io must not allow unsafe_code' >&2
    status=1
fi

ffi="$root/crates/karyos-ffi"
ffi_rust_lints="$(awk '/^\[lints.rust\]/{f=1;next} /^\[/{f=0} f' "$ffi/Cargo.toml")"
if ! grep -qx 'unsafe_code = "deny"' <<<"$ffi_rust_lints"; then
    echo 'karyos-ffi must set unsafe_code = "deny" in [lints.rust]' >&2
    status=1
fi
if ! grep -qx '#!\[deny(unsafe_code)\]' "$ffi/src/lib.rs"; then
    echo 'karyos-ffi src/lib.rs must declare #![deny(unsafe_code)]' >&2
    status=1
fi
# $ARGV is perl's, in a single-quoted perl program.
# shellcheck disable=SC2016
expects="$(cd "$ffi" && find src tests -name '*.rs' -print0 | sort -z | xargs -0 perl -0ne 'while (/expect\(\s*unsafe_code\b/g) { print "$ARGV\n" }')"
if [ "$expects" != "$(printf 'src/lib.rs\ntests/support/abi.rs')" ]; then
    printf 'karyos-ffi expects unsafe_code outside src/lib.rs (mod abi) and tests/support/abi.rs, or not once in each:\n%s\n' "$expects" >&2
    status=1
fi
if ! perl -0ne 'exit(/#\[expect\(\s*unsafe_code,\s*reason\s*=\s*"[^"]+",?\s*\)\]\s*mod abi;/ ? 0 : 1)' "$ffi/src/lib.rs"; then
    echo 'karyos-ffi src/lib.rs: the expect(unsafe_code, reason = "...") must sit on mod abi' >&2
    status=1
fi
if grep -rqE 'allow\(\s*unsafe_code' "$ffi/src" "$ffi/tests"; then
    echo 'karyos-ffi must not allow unsafe_code' >&2
    status=1
fi
# The conformance formats: FORMAT.md's marker, which the package script
# reads, must name exactly the formats the reference runner accepts
# (FORMATS in tests/conformance.rs), so a retitled or extended FORMAT.md
# cannot break `make libkaryos` unseen.
if marker="$("$root/scripts/conformance-formats.sh")"; then
    runner="$(sed -n 's/^const FORMATS: \[&str; [0-9]*\] = \[\(.*\)\];$/\1/p' "$ffi/tests/conformance.rs" |
        tr -d '" ' | tr ',' ' ')"
    if [ -z "$runner" ] || [ "$marker" != "$runner" ]; then
        echo "conformance formats differ: FORMAT.md's marker '$marker', tests/conformance.rs FORMATS '$runner'" >&2
        status=1
    fi
else
    status=1
fi
# The scripts stay shellcheck-clean, where shellcheck is installed (a
# directive in a script states each deliberate exception).
if command -v shellcheck >/dev/null 2>&1; then
    # Its version, since what it reports differs between versions and a
    # host's log must say which one judged the scripts (karyos#1382).
    echo "lint-sync: shellcheck $(shellcheck --version | sed -n 's/^version: //p')"
    if ! shellcheck "$root"/scripts/*.sh; then
        echo 'a script under scripts/ has shellcheck findings' >&2
        status=1
    fi
else
    echo 'lint-sync: shellcheck not installed: scripts/ not checked' >&2
fi
# No script tests a pipe with a grep that leaves at its first match
# (karyos#1408): grep -q, -m or -L, or a grep whose output goes to
# /dev/null, which GNU grep ends at the first match as well. The scripts
# run under pipefail, where the producer then dies of SIGPIPE and the
# pipeline's status says "no match" for a match: a check built on it lets
# through what it exists to refuse. ShellCheck reports the first form as
# SC2337, from 0.12.0 on only; this check needs no ShellCheck and runs on
# every host. It prints the offending lines of the files given, of those
# that name pipefail: without it a pipeline's status is grep's own.
pipe_grep() {
    local file
    for file in "$@"; do
        grep -q 'pipefail' "$file" || continue
        pipe_grep_lines "$file"
    done
}
pipe_grep_lines() {
    awk '
        FNR == 1 { held = "" }
        /^[[:space:]]*#/ { next }
        {
            line = held $0
            # A pipe or a backslash at the end of the line: the command goes on.
            if (line ~ /(^|[^|])\|[[:space:]]*$/ || line ~ /\\$/) { sub(/\\$/, "", line); held = line " "; next }
            held = ""
            into = "(^|[^|])\\|[[:space:]]*([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*grep"
            if (line ~ (into "([[:space:]]+-[^[:space:]]+)*[[:space:]]+(-[A-Za-z]*[qmL][A-Za-z0-9]*|--quiet|--silent|--max-count[=0-9]*|--files-without-match)([[:space:]]|$)") ||
                line ~ (into "[[:space:]][^|;]*[^0-9>&]&?>[[:space:]]*/dev/null"))
                print FILENAME ":" FNR ": " $0
        }' "$@"
}
# The check sees each form it exists for and none of the forms that are
# sound, before its verdict on scripts/ is believed. The bar of each sample
# is put in by printf, so that this file does not hold the form itself.
pipe_grep_work="$(mktemp -d)"
trap 'rm -rf "$pipe_grep_work"' EXIT
# The samples are text for the check, not shell to expand.
# shellcheck disable=SC2016
printf '%s\n' \
    'set -euo pipefail' \
    'producer BAR grep -q pattern' \
    "producer BAR grep -qE 'a|b'" \
    'producer BAR' \
    '    grep -q pattern' \
    'producer BS' \
    '    BAR grep -q pattern' \
    'producer BAR LC_ALL=C grep -aqF pattern' \
    'first="$(producer BAR grep -m1 pattern)"' \
    'producer BAR grep -L pattern' \
    'producer BAR grep --quiet pattern' \
    'producer BAR grep pattern >/dev/null' \
    'producer BAR grep -E pattern &>/dev/null' |
    sed -e 's/BAR/|/g' -e 's/ BS$/ \\/' >"$pipe_grep_work/bad.sh"
# shellcheck disable=SC2016
printf '%s\n' \
    'set -euo pipefail' \
    'grep -q pattern <<<"$captured"' \
    'grep -q pattern file BARBAR producer' \
    'producer BAR grep pattern >"$file"' \
    'producer BAR grep -c pattern' \
    'producer BAR grep -v pattern 2>/dev/null BAR sort' \
    '# producer BAR grep -q pattern' \
    'producer BAR sort BAR uniq' |
    sed -e 's/BARBAR/||/g' -e 's/BAR/|/g' >"$pipe_grep_work/good.sh"
# The same bad forms in a script without pipefail: none is reported.
sed '1d' "$pipe_grep_work/bad.sh" >"$pipe_grep_work/plain.sh"
pipe_grep_bad="$(pipe_grep "$pipe_grep_work/bad.sh")"
pipe_grep_good="$(pipe_grep "$pipe_grep_work/good.sh" "$pipe_grep_work/plain.sh")"
# bad.sh holds ten commands on twelve lines; each is reported once, on its last line.
if [ "$(grep -c '' <<<"$pipe_grep_bad")" != 10 ] || [ -n "$pipe_grep_good" ]; then
    printf 'lint-sync: the check for a grep that tests a pipe fails its self test:\nreported of the bad forms:\n%s\nreported of the sound forms:\n%s\n' "$pipe_grep_bad" "$pipe_grep_good" >&2
    status=1
fi
pipe_grep_found="$(pipe_grep "$root"/scripts/*.sh)"
if [ -n "$pipe_grep_found" ]; then
    printf '%s\n' "$pipe_grep_found" >&2
    cat >&2 <<'EOF'
a script under scripts/ that names pipefail tests a pipe with a grep that
leaves at its first match (grep -q, -m, -L, or output to /dev/null): the
producer dies of SIGPIPE and a match reads as "no match" (karyos#1408).
Capture, then test:
    out="$(producer)" || fail "producer failed"
    grep -q PATTERN <<<"$out"
or write the producer's output to a file and grep the file. Do not swap
-q for a redirection to /dev/null: GNU grep leaves at the first match
there too.
EOF
    status=1
fi
if grep -qE '^[[:space:]]*panic[[:space:]]*=[[:space:]]*"abort"' "$root/Cargo.toml"; then
    echo 'a workspace profile sets panic = "abort"; libkaryos must unwind' >&2
    status=1
fi
exit "$status"
