#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies a release directory signed by scripts/sign-release.sh
# (karyos-deploy ADR-0022, Proposed): SHA256SUMS matches the archives and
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
# With --check-only it checks SHA256SUMS against the directory and nothing
# else (sign-release.sh's check before it signs; it needs no key).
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
[ "$(wc -l <"$dir/SHA256SUMS" | tr -d ' ')" = "$(printf '%s\n' "$listed" | wc -l | tr -d ' ')" ] &&
    ! grep -qvE '^[0-9a-f]{64} [ *][A-Za-z0-9._+-]+$' "$dir/SHA256SUMS" ||
    fail "$dir/SHA256SUMS holds a line that is not a digest and a plain file name"
archives="$(cd "$dir" && find . -mindepth 1 -maxdepth 1 -name '*.tar.gz' | sed 's|^\./||' | LC_ALL=C sort)"
[ "$archives" = "$listed" ] ||
    fail "$dir holds archives SHA256SUMS does not list, or lacks one it lists"
if $check_only; then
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
