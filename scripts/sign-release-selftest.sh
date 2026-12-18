#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of sign-release.sh and verify-release.sh (karyos-deploy
# ADR-0022): in a throwaway keyring with two throwaway keys made
# here (never a real key, never the caller's keyring), a release directory
# is signed and verified, and each tampering or refusal ADR-0022's
# validation names is shown to fail: a modified archive, a missing or
# modified signature, a signature by another key, a signature by a revoked
# key or by an expired one, a SHA256SUMS line with a name that is not plain, a public export that
# carries a secret key or not the pinned key, and the signing step's
# refusals (no key, a key that is not a full fingerprint, an archive
# SHA256SUMS does not list, archives that do not match it). A key with a
# signing subkey, the shape of the release key from 0.1.0-alpha.6, signs
# with the subkey and verifies under either pin, and an export taken
# before the subkey existed is refused. Nothing is fetched.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
export GNUPGHOME="$work/keys"
cleanup() {
    gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
mkdir -m 700 "$GNUPGHOME"
command -v gpg >/dev/null 2>&1 || { echo "sign-release-selftest: gpg is not installed" >&2; exit 1; }

key() {
    gpg --batch --quiet --passphrase '' --pinentry-mode loopback \
        --quick-gen-key "$1 <selftest@invalid>" ed25519 sign never 2>/dev/null
    gpg --batch --with-colons --list-keys "$1" | awk -F: '$1 == "fpr" {print $10; exit}'
}
a="$(key 'karyos selftest A')"
b="$(key 'karyos selftest B')"
gpg --batch --armor --export "$a" >"$work/a.pub.asc"
gpg --batch --armor --passphrase '' --pinentry-mode loopback \
    --export-secret-keys "$a" >"$work/a.secret.asc"

release() {
    rm -rf "$work/rel"
    mkdir "$work/rel"
    printf 'libkaryos\n' | gzip -n >"$work/rel/libkaryos-0.0.0-x86_64.tar.gz"
    printf 'karyosd\n' | gzip -n >"$work/rel/karyosd-0.0.0-x86_64.tar.gz"
    printf 'karyos-agent\n' | gzip -n >"$work/rel/karyos-agent-0.0.0-x86_64.tar.gz"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$work/rel" && sha256sum ./*.tar.gz | sed 's| \./| |') >"$work/SUMS"
    else
        (cd "$work/rel" && shasum -a 256 ./*.tar.gz | sed 's| \./| |') >"$work/SUMS"
    fi
    mv "$work/SUMS" "$work/rel/SHA256SUMS"
}

failures=0
# `expect ok|fail <what> <message> <command...>`: fail cases must print
# <message> on stderr.
expect() {
    local want="$1" what="$2" message="$3"
    shift 3
    local out status=0
    out="$("$@" 2>&1)" || status=$?
    if [ "$want" = ok ] && [ "$status" -ne 0 ]; then
        echo "FAIL: $what: exit $status: $out" >&2
        failures=$((failures + 1))
    elif [ "$want" = fail ] && { [ "$status" -eq 0 ] || ! grep -qF -- "$message" <<<"$out"; }; then
        echo "FAIL: $what: exit $status, wanted a refusal with \"$message\": $out" >&2
        failures=$((failures + 1))
    else
        echo "ok: $what"
    fi
}
sign() {
    KARYOS_RELEASE_KEY="$1" KARYOS_RELEASE_PUBKEY="$2" "$here/sign-release.sh" "$work/rel"
}
verify() {
    KARYOS_RELEASE_FINGERPRINT="$1" KARYOS_RELEASE_PUBKEY="$2" "$here/verify-release.sh" "$work/rel"
}

# The signing step's refusals, on an unsigned directory.
release
expect fail "no key" "no KARYOS_RELEASE_KEY" sign "" "$work/a.pub.asc"
expect fail "a short key id" "not a full fingerprint" sign "${a: -16}" "$work/a.pub.asc"
expect fail "a key file" "not a full fingerprint" sign "$work/a.secret.asc" "$work/a.pub.asc"
expect fail "no public export" "no KARYOS_RELEASE_PUBKEY" sign "$a" ""
printf 'extra\n' | gzip -n >"$work/rel/extra.tar.gz"
expect fail "an archive SHA256SUMS does not list" "does not list" sign "$a" "$work/a.pub.asc"
release
printf 'changed\n' | gzip -n >"$work/rel/karyosd-0.0.0-x86_64.tar.gz"
expect fail "archives that do not match SHA256SUMS" "do not match SHA256SUMS" sign "$a" "$work/a.pub.asc"
release
[ -z "$(find "$work/rel" -name '*.asc')" ] || { echo "FAIL: a refusal left a signature" >&2; failures=$((failures + 1)); }

# Signed and verified.
expect ok "sign and verify" "" sign "$a" "$work/a.pub.asc"
for file in libkaryos-0.0.0-x86_64.tar.gz karyosd-0.0.0-x86_64.tar.gz karyos-agent-0.0.0-x86_64.tar.gz SHA256SUMS; do
    # Captured, then tested: no pipe into `grep -q` (karyos#1408).
    first="$(head -1 "$work/rel/$file.asc")" || first=
    grep -q -- '-----BEGIN PGP SIGNATURE-----' <<<"$first" ||
        { echo "FAIL: $file.asc is not an armored detached signature" >&2; failures=$((failures + 1)); }
done
expect ok "verify alone" "" verify "$a" "$work/a.pub.asc"
expect ok "verify with a lowercase pin" "" verify "$(printf '%s' "$a" | tr '[:upper:]' '[:lower:]')" "$work/a.pub.asc"

# Tampering, each on a fresh signed copy.
signed() {
    release
    sign "$a" "$work/a.pub.asc" >/dev/null 2>&1
}
signed
printf 'changed\n' | gzip -n >"$work/rel/libkaryos-0.0.0-x86_64.tar.gz"
expect fail "a modified archive" "do not match SHA256SUMS" verify "$a" "$work/a.pub.asc"
signed
# The same sums in another order: every archive still matches, but the
# signed bytes changed.
(cd "$work/rel" && awk '{ line[NR] = $0 } END { for (i = NR; i > 0; i--) print line[i] }' SHA256SUMS >SUMS &&
    ! cmp -s SUMS SHA256SUMS && mv SUMS SHA256SUMS)
expect fail "a modified SHA256SUMS" "SHA256SUMS: the signature does not verify" verify "$a" "$work/a.pub.asc"
signed
rm "$work/rel/karyosd-0.0.0-x86_64.tar.gz.asc"
expect fail "a missing signature" "has no signature" verify "$a" "$work/a.pub.asc"
signed
cp "$work/rel/libkaryos-0.0.0-x86_64.tar.gz.asc" "$work/rel/karyosd-0.0.0-x86_64.tar.gz.asc"
expect fail "another file's signature" "does not verify" verify "$a" "$work/a.pub.asc"
signed
gpg --batch --yes --armor --local-user "$b!" --output "$work/rel/karyosd-0.0.0-x86_64.tar.gz.asc" \
    --detach-sign "$work/rel/karyosd-0.0.0-x86_64.tar.gz"
gpg --batch --armor --export "$a" "$b" >"$work/ab.pub.asc"
expect fail "a signature by another key" "not the pinned key" verify "$a" "$work/ab.pub.asc"
signed
expect fail "a pin the export does not hold" "does not hold the pinned key" verify "$b" "$work/a.pub.asc"
expect fail "an export with a secret key" "carries a secret key" verify "$a" "$work/a.secret.asc"
expect fail "no pin" "not a full fingerprint" verify "" "$work/a.pub.asc"

# A name SHA256SUMS lists that is not plain (a space), with its archive
# present and matching.
release
printf 'spaced\n' | gzip -n >"$work/rel/a b.tar.gz"
(cd "$work/rel" && if command -v sha256sum >/dev/null 2>&1; then sha256sum "a b.tar.gz"; else shasum -a 256 "a b.tar.gz"; fi) >>"$work/rel/SHA256SUMS"
expect fail "a name that is not plain" "not a digest and a plain file name" "$here/verify-release.sh" --check-only "$work/rel"

# A signature by a key revoked in the pinned export: gpg still reports
# VALIDSIG, and the verify must refuse it. gpg keeps each new key's
# revocation certificate, guarded by a leading `:`, in openpgp-revocs.d.
c="$(key 'karyos selftest C')"
signed_by() {
    release
    for file in libkaryos-0.0.0-x86_64.tar.gz karyosd-0.0.0-x86_64.tar.gz karyos-agent-0.0.0-x86_64.tar.gz SHA256SUMS; do
        gpg --batch --yes --armor --local-user "$1!" --output "$work/rel/$file.asc" \
            --detach-sign "$work/rel/$file"
    done
}
signed_by "$c"
gpg --batch --armor --export "$c" >"$work/c.pub.asc"
expect ok "a live key's signatures" "" verify "$c" "$work/c.pub.asc"
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$c.rev" >"$work/c.rev"
gpg --batch --quiet --import "$work/c.rev" 2>/dev/null
gpg --batch --armor --export "$c" >"$work/c.revoked.asc"
expect fail "a signature by a revoked key" "revoked or expired" verify "$c" "$work/c.revoked.asc"

# A signature by an expired key: made in 2020, under gpg's faked clock,
# by a key that expired a day later. gpg still reports VALIDSIG and exits
# 0 (with EXPKEYSIG), and the verify must refuse it.
then="20200101T000000!"
gpg --batch --quiet --faked-system-time "$then" --passphrase '' --pinentry-mode loopback \
    --quick-gen-key "karyos selftest D <selftest@invalid>" ed25519 sign 1d 2>/dev/null
d="$(gpg --batch --with-colons --list-keys "karyos selftest D" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')"
release
for file in libkaryos-0.0.0-x86_64.tar.gz karyosd-0.0.0-x86_64.tar.gz karyos-agent-0.0.0-x86_64.tar.gz SHA256SUMS; do
    gpg --batch --quiet --yes --faked-system-time "$then" --armor --local-user "$d!" \
        --output "$work/rel/$file.asc" --detach-sign "$work/rel/$file" 2>/dev/null
done
gpg --batch --armor --export "$d" >"$work/d.pub.asc"
expect fail "a signature by an expired key" "revoked or expired" verify "$d" "$work/d.pub.asc"

# A signing subkey (RELEASING.md, step 3 of the artifacts): the key gets
# its signing subkey after a first export, as the release key did, so
# that export does not hold it. KARYOS_RELEASE_KEY names the subkey and
# KARYOS_RELEASE_FINGERPRINT pins the primary key.
e="$(key 'karyos selftest E')"
gpg --batch --armor --export "$e" >"$work/e.before.asc"
gpg --batch --quiet --passphrase '' --pinentry-mode loopback \
    --quick-add-key "$e" ed25519 sign never 2>/dev/null
es="$(gpg --batch --with-colons --list-keys "$e" 2>/dev/null | awk -F: '$1 == "sub" {sub_seen = 1} sub_seen && $1 == "fpr" {print $10; exit}')"
gpg --batch --armor --export "$e" >"$work/e.pub.asc"
sign_pinned() {
    KARYOS_RELEASE_KEY="$1" KARYOS_RELEASE_FINGERPRINT="$2" KARYOS_RELEASE_PUBKEY="$3" "$here/sign-release.sh" "$work/rel"
}
# `<signing key> <primary key>` of the signature of SHA256SUMS.
signer() {
    gpg --batch --status-fd 1 --verify "$work/rel/SHA256SUMS.asc" "$work/rel/SHA256SUMS" 2>/dev/null |
        awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" {print $3, $NF}'
}
if [ -z "$es" ] || [ "$es" = "$e" ]; then
    echo "FAIL: no signing subkey was made" >&2
    failures=$((failures + 1))
fi
release
expect ok "sign with a signing subkey, pinned to the primary key" "" sign_pinned "$es" "$e" "$work/e.pub.asc"
[ "$(signer)" = "$es $e" ] ||
    { echo "FAIL: signed by $(signer), not by the subkey $es of $e" >&2; failures=$((failures + 1)); }
expect ok "a subkey's signatures under the primary key's pin" "" verify "$e" "$work/e.pub.asc"
expect ok "a subkey's signatures under the subkey's pin" "" verify "$es" "$work/e.pub.asc"
expect fail "a subkey's signatures against an export taken before the subkey" "the signature does not verify" verify "$e" "$work/e.before.asc"
expect fail "the subkey's pin on an export taken before the subkey" "does not hold the pinned key" verify "$es" "$work/e.before.asc"
# The primary key's fingerprint as the signing key signs with the primary
# key itself, never with its subkey.
release
expect ok "sign with the primary key of a key that has a signing subkey" "" sign "$e" "$work/e.pub.asc"
[ "$(signer)" = "$e $e" ] ||
    { echo "FAIL: signed by $(signer), not by the primary key $e itself" >&2; failures=$((failures + 1)); }

if [ "$failures" -ne 0 ]; then
    echo "sign-release-selftest: $failures failed" >&2
    exit 1
fi
echo "sign-release-selftest: ok"
