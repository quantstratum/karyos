#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Signs the release artifacts of scripts/release-libkaryos.sh with OpenPGP
# (karyos-deploy ADR-0022, Proposed, after owner decision D62 of
# 2026-12-02, which replaces ADR-0003's cosign and PKCS #11 token): one
# detached, ASCII-armored signature per archive and for SHA256SUMS,
# `<file>.asc`, then verifies every one with scripts/verify-release.sh.
#
# Run by the owner on the host that holds the release key. The key is
# named by its full fingerprint in KARYOS_RELEASE_KEY (40 or 64 hex
# digits; a user id, a short id or a file path is refused) and is used
# from the caller's own keyring as it is: this script never creates,
# imports, exports or reads a secret key, and has no fallback key. The
# verification uses only KARYOS_RELEASE_PUBKEY, the release key's armored
# public export, in a throwaway keyring, pinned to the same fingerprint
# (or to KARYOS_RELEASE_FINGERPRINT, the primary key's, when
# KARYOS_RELEASE_KEY names a signing subkey).
#
# It signs exactly the archives SHA256SUMS lists, after checking them, and
# refuses a directory holding an archive it does not list.
#
# Usage: scripts/sign-release.sh [DIR] (default target/release-artifacts).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dir="${1:-${CARGO_TARGET_DIR:-$root/target}/release-artifacts}"

fail() {
    echo "sign-release: $*" >&2
    exit 1
}

fingerprint() {
    [[ "$1" =~ ^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$ ]]
}

[ -n "${KARYOS_RELEASE_KEY:-}" ] ||
    fail "no KARYOS_RELEASE_KEY: the release key's full fingerprint is required, and there is no fallback"
fingerprint "$KARYOS_RELEASE_KEY" ||
    fail "KARYOS_RELEASE_KEY is not a full fingerprint (40 or 64 hex digits): a user id, a short id or a file is refused"
[ -n "${KARYOS_RELEASE_PUBKEY:-}" ] ||
    fail "no KARYOS_RELEASE_PUBKEY: each signature is verified with the release key's public export"
command -v gpg >/dev/null 2>&1 || fail "gpg is not installed"
"$root/scripts/verify-release.sh" --check-only "$dir" ||
    fail "$dir is not a release directory to sign"

listed="$(awk '{print $2}' "$dir/SHA256SUMS" | sed 's/^\*//' | LC_ALL=C sort)"
while read -r name; do
    # `!`: exactly this key, never another subkey gpg would prefer.
    gpg --batch --yes --armor --local-user "${KARYOS_RELEASE_KEY}!" \
        --output "$dir/$name.asc" --detach-sign "$dir/$name"
    echo "signed: $name"
done <<<"$listed"$'\n'SHA256SUMS

KARYOS_RELEASE_FINGERPRINT="${KARYOS_RELEASE_FINGERPRINT:-$KARYOS_RELEASE_KEY}" \
    "$root/scripts/verify-release.sh" "$dir"
