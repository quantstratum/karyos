#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies a release directory signed by scripts/sign-release.sh
# (karyos-deploy ADR-0022): SHA256SUMS matches the archives and
# lists every archive the directory holds, and SHA256SUMS and every archive
# carry a detached OpenPGP signature, `<file>.asc`, by the pinned key.
#
# The trust root is KARYOS_RELEASE_PUBKEY, the release key's armored public
# export, pinned by KARYOS_RELEASE_FINGERPRINT, the full fingerprint
# published apart from the artifacts (40 or 64 hex digits): the primary
# key's or the signing subkey's. The export is imported into a throwaway
# keyring, never the caller's; an export that carries a secret key, or does
# not hold the pinned key, is refused. Nothing is fetched: no keyserver, no
# network. A signature counts only when gpg reports it good (`GOODSIG`) and
# made by the pinned key (`VALIDSIG`, its signing key or its primary key),
# and never when the key is revoked or expired, or the signature expired
# (`REVKEYSIG`, `EXPKEYSIG`, `EXPSIG`): gpg still exits 0 and reports
# `VALIDSIG` for those. A file name SHA256SUMS lists must be plain
# (letters, digits, `.`, `_`, `+`, `-`): the names come from
# release-libkaryos.sh, and anything else is refused, not parsed.
#
# Every archive also holds THIRD-PARTY-NOTICES.txt for that artifact and
# target (karyos#1558), whose last line has the SHA-256 of the lines above it:
# a file that was cut, emptied or changed is refused. The archives of
# 0.1.0-alpha.4 to 0.1.0-alpha.9, listed by name below, were published without
# it: their signatures verify, with a line that says so.
#
# With --check-only it checks SHA256SUMS against the directory, and the
# notices of every archive, whatever its version, and nothing else
# (sign-release.sh's check before it signs; it needs no key).
#
# Usage: scripts/verify-release.sh [--check-only] [DIR]
# (default target/release-artifacts).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
check_only=false
if [ "${1:-}" = "--check-only" ]; then
    check_only=true
    shift
fi
dir="${1:-${CARGO_TARGET_DIR:-$root/target}/release-artifacts}"

fail() {
    echo "verify-release: $*" >&2
    exit 1
}

[ -f "$dir/SHA256SUMS" ] || fail "$dir is not a release directory (no SHA256SUMS)"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && sha256sum --quiet -c SHA256SUMS) || fail "the artifacts do not match SHA256SUMS"
else
    (cd "$dir" && shasum -a 256 --quiet -c SHA256SUMS) || fail "the artifacts do not match SHA256SUMS"
fi
listed="$(awk '{print $2}' "$dir/SHA256SUMS" | sed 's/^\*//' | LC_ALL=C sort)"
[ -n "$listed" ] || fail "$dir/SHA256SUMS lists nothing"
if grep -qvE '^[0-9a-f]{64} [ *][A-Za-z0-9._+-]+$' "$dir/SHA256SUMS"; then
    fail "$dir/SHA256SUMS holds a line that is not a digest and a plain file name"
fi
archives="$(cd "$dir" && find . -mindepth 1 -maxdepth 1 -name '*.tar.gz' | sed 's|^\./||' | LC_ALL=C sort)"
[ "$archives" = "$listed" ] ||
    fail "$dir holds archives SHA256SUMS does not list, or lacks one it lists"

# Whether the archive $1 (without .tar.gz) is one of those that were published
# before karyos#1558. No later release joins this list.
published_without_notices() {
    local triple name
    for triple in aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
        name="${1%"-$triple"}"
        [ "$name" != "$1" ] || continue
        case "$name" in
        karyosd-0.1.0-alpha.[4-9] | libkaryos-0.1.7-0.1.0-alpha.4 | \
            libkaryos-0.1.9-0.1.0-alpha.[5-8] | libkaryos-0.1.10-0.1.0-alpha.9) return 0 ;;
        karyos-agent-0.1.0-alpha.9) [ "$triple" = aarch64-apple-darwin ] || return 0 ;;
        esac
    done
    return 1
}

# The third-party notices of the archive $1: the file is there, begins with
# the artifact and the target of the archive's name, and ends with the line
# that has the SHA-256 of all the lines above.
check_notices() {
    local base="${1%.tar.gz}" artifact text target last digest
    case "$base" in
    libkaryos-*) artifact=libkaryos ;;
    karyosd-*) artifact=karyosd ;;
    karyos-agent-*) artifact=karyos-agent ;;
    *) fail "$1 is not named as an artifact of a release" ;;
    esac
    if ! $check_only && published_without_notices "$base"; then
        echo "no third-party notices, as published: $1"
        return
    fi
    local notices_file
    notices_file="$(mktemp)"
    if ! tar -xzOf "$dir/$1" "$base/THIRD-PARTY-NOTICES.txt" >"$notices_file" 2>/dev/null; then
        rm -f "$notices_file"
        fail "$1 holds no THIRD-PARTY-NOTICES.txt"
    fi
    local rc=0
    python3 - "$notices_file" "$artifact" "$base" <<'PY' || rc=$?
import hashlib
import sys

path, artifact, base = sys.argv[1:]
with open(path, "rb") as f:
    raw = f.read()

if b"\x00" in raw:
    sys.stderr.write("NUL byte in THIRD-PARTY-NOTICES.txt\n")
    sys.exit(2)
if not raw.endswith(b"\n"):
    sys.stderr.write("THIRD-PARTY-NOTICES.txt does not end with a newline\n")
    sys.exit(3)

body_and_last = raw[:-1]
idx = body_and_last.rfind(b"\n")
if idx < 0:
    sys.stderr.write("THIRD-PARTY-NOTICES.txt is cut short\n")
    sys.exit(3)

body = body_and_last[: idx + 1]
last = body_and_last[idx + 1 :].decode("utf-8", errors="replace")
first_lines = body.split(b"\n", 2)
line1 = first_lines[0].decode("utf-8", errors="replace") if len(first_lines) > 0 else ""
line2 = first_lines[1].decode("utf-8", errors="replace") if len(first_lines) > 1 else ""
file_target = line2[len("target: "):] if line2.startswith("target: ") else ""
if line1 != f"Third-party notices of {artifact}" or not file_target or not base.endswith(f"-{file_target}"):
    sys.stderr.write("wrong artifact or target\n")
    sys.exit(4)

prefix = f"End of the third-party notices of {artifact} for {file_target}; SHA-256 of the lines above: "
if not last.startswith(prefix):
    sys.stderr.write("THIRD-PARTY-NOTICES.txt is cut short\n")
    sys.exit(3)
digest = last[len(prefix):]
if hashlib.sha256(body).hexdigest() != digest:
    sys.stderr.write("SHA-256 differs\n")
    sys.exit(5)
PY
    if [ "$rc" -ne 0 ]; then
        rm -f "$notices_file"
        case "$rc" in
        4) fail "$1: its THIRD-PARTY-NOTICES.txt is of another artifact or target" ;;
        5) fail "$1: its THIRD-PARTY-NOTICES.txt is not the one that was written: its SHA-256 differs" ;;
        *) fail "$1: its THIRD-PARTY-NOTICES.txt is cut short or has invalid bytes" ;;
        esac
    fi
    rm -f "$notices_file"
}
if $check_only; then
    while read -r name; do
        check_notices "$name"
    done <<<"$listed"
    exit 0
fi

pin="${KARYOS_RELEASE_FINGERPRINT:-}"
[[ "$pin" =~ ^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$ ]] ||
    fail "KARYOS_RELEASE_FINGERPRINT is not a full fingerprint (40 or 64 hex digits)"
pin="$(printf '%s' "$pin" | tr '[:lower:]' '[:upper:]')"
[ -f "${KARYOS_RELEASE_PUBKEY:-}" ] ||
    fail "no KARYOS_RELEASE_PUBKEY: the release key's armored public export is required"
command -v gpg >/dev/null 2>&1 || fail "gpg is not installed"

home="$(mktemp -d)"
cleanup() {
    gpgconf --homedir "$home" --kill all >/dev/null 2>&1 || true
    rm -rf "$home"
}
trap cleanup EXIT
chmod 700 "$home"
g() {
    gpg --homedir "$home" --batch --no-auto-key-locate --no-auto-key-retrieve "$@"
}

shown="$(g --with-colons --show-keys "$KARYOS_RELEASE_PUBKEY" 2>/dev/null)" ||
    fail "KARYOS_RELEASE_PUBKEY is not an OpenPGP key export"
if grep -qE '^(sec|ssb):' <<<"$shown"; then
    fail "KARYOS_RELEASE_PUBKEY carries a secret key: only the public export is accepted"
fi
grep -q "^fpr:::::::::$pin:" <<<"$shown" ||
    fail "KARYOS_RELEASE_PUBKEY does not hold the pinned key $pin"
g --quiet --import "$KARYOS_RELEASE_PUBKEY" 2>/dev/null ||
    fail "KARYOS_RELEASE_PUBKEY could not be imported"

while read -r name; do
    [ -f "$dir/$name.asc" ] || fail "$name has no signature ($name.asc)"
    status="$(g --status-fd 1 --verify "$dir/$name.asc" "$dir/$name" 2>/dev/null)" ||
        fail "$name: the signature does not verify"
    if grep -qE '^\[GNUPG:\] (REVKEYSIG|EXPKEYSIG|EXPSIG) ' <<<"$status"; then
        fail "$name: signed by a revoked or expired key, or the signature expired"
    fi
    grep -qE '^\[GNUPG:\] GOODSIG ' <<<"$status" || fail "$name: no good signature"
    # VALIDSIG <signing key fpr> ... <primary key fpr>
    valid="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" {print $3, $NF}' <<<"$status")"
    [ -n "$valid" ] || fail "$name: no valid signature"
    case " $valid " in
    *" $pin "*) ;;
    *) fail "$name: signed by $valid, not the pinned key $pin" ;;
    esac
    echo "verified: $name"
done <<<"$listed"$'\n'SHA256SUMS
# After the signatures: nothing is read out of an archive before its own is good.
while read -r name; do
    check_notices "$name"
done <<<"$listed"
