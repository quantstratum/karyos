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
# installed.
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
if ! awk '/^\[lints.rust\]/{f=1;next} /^\[/{f=0} f' "$io/Cargo.toml" | grep -qx 'unsafe_code = "deny"'; then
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
if ! awk '/^\[lints.rust\]/{f=1;next} /^\[/{f=0} f' "$ffi/Cargo.toml" | grep -qx 'unsafe_code = "deny"'; then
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
if grep -qE '^[[:space:]]*panic[[:space:]]*=[[:space:]]*"abort"' "$root/Cargo.toml"; then
    echo 'a workspace profile sets panic = "abort"; libkaryos must unwind' >&2
    status=1
fi
exit "$status"
