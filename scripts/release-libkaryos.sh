#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the release artifacts of libkaryos and karyosd for the host, and
# of karyos-agent where the host is Linux, as separate artifacts (owner
# item 44; karyos#700, the agent since karyos#1464), into DEST:
#
#   libkaryos-<abi>-<core>-<triple>.tar.gz      the package of
#                                               scripts/package-libkaryos.sh:
#                                               the library alone
#   karyosd-<core>-<triple>.tar.gz              the driver daemon, its own
#                                               artifact
#   karyos-agent-<core>-<triple>.tar.gz         the management agent, its
#                                               own artifact, only in a
#                                               Linux host's set: elsewhere
#                                               the binary is the "Linux
#                                               only" stub and ships nothing
#   SHA256SUMS                                  the artifacts' digests
#
# The tree must be clean (KARYOS_PACKAGE_REQUIRE_CLEAN=1): an artifact is
# built from a commit, never from local changes. The conformance test kit
# (scripts/package-testkit.sh) is never put here: it is not a release
# package. Signing is a separate step, scripts/sign-release.sh (OpenPGP,
# karyos-deploy ADR-0022), run by the release key's holder; this script
# signs nothing.
# Every MANIFEST says `signed=no`: a signature is a detached file beside
# the archive, never inside it, so an archive states that it carries none
# and its release notes say whether one was published (RELEASING.md).
#
# Every archive holds LICENSE.md and THIRD-PARTY-NOTICES.txt, the notices of
# the third-party code in it (scripts/release-notices.py, karyos#1558). A
# crate without its licence text, or a shared library that nobody reviewed,
# stops the release here.
#
# The archives are deterministic for a commit, a toolchain and a host
# tar: sorted entries, owner 0, modes from the file's kind (not the
# umask), file times set to the commit's time in UTC (not the builder's
# TZ), no extended attributes, ACLs or Mac metadata, and gzip without a
# name or time. scripts/check-release-reproducible.sh builds twice under
# different TZ and umask and compares. Whether two independent machines
# give the same bytes is karyos-deploy's reproducibility gate (C-REPRO),
# not checked here.
#
# Usage: scripts/release-libkaryos.sh [DEST] (default target/release-artifacts).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cargo="${CARGO:-cargo}"
target_dir="${CARGO_TARGET_DIR:-$root/target}"
dest="${1:-$target_dir/release-artifacts}"
case "$dest" in
/*) ;;
*) dest="$PWD/$dest" ;;
esac
# Without trailing slashes, as package-libkaryos.sh's DEST.
while [ "$dest" != / ] && [ "${dest%/}" != "$dest" ]; do dest="${dest%/}"; done

fail() {
    echo "release-libkaryos: $*" >&2
    exit 1
}

[ -z "$(git -C "$root" status --porcelain)" ] ||
    fail "the tree has uncommitted changes; a release artifact is built from a commit"
# DEST is replaced at the end, so it must be absent or an unsigned
# release directory of this script: SHA256SUMS and the archives it lists,
# nothing else (a signature included: a signed release is never
# overwritten). Never / or $HOME.
if [ "$dest" = / ] || [ "$dest" = "${HOME%/}" ]; then
    fail "refusing DEST $dest"
fi
if [ -e "$dest" ]; then
    if [ ! -d "$dest" ] || [ ! -f "$dest/SHA256SUMS" ]; then
        fail "$dest exists and is not a release directory; remove it or pick another DEST"
    fi
    listed="$(awk '{print $2}' "$dest/SHA256SUMS" | sed 's/^\*//' | LC_ALL=C sort)"
    present="$(cd "$dest" || exit 1; find . -mindepth 1 | sed 's|^\./||' | grep -vx SHA256SUMS | LC_ALL=C sort || true)"
    [ "$present" = "$listed" ] ||
        fail "$dest holds files other than its SHA256SUMS and the archives it lists; remove it or pick another DEST"
fi
commit="$(git -C "$root" rev-parse HEAD)"
epoch="$(git -C "$root" log -1 --format=%ct HEAD)"
triple="$(rustc -vV | sed -n 's/^host: //p')"
core="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The library package, built clean and checked by its own script.
KARYOS_PACKAGE_REQUIRE_CLEAN=1 CARGO="$cargo" \
    "$root/scripts/package-libkaryos.sh" "$work/package"
abi="$(sed -n 's/^abi_version=//p' "$work/package/share/karyos/MANIFEST")"
[ -n "$abi" ] || fail "the package's MANIFEST has no abi_version"
grep -qx 'contents=library' "$work/package/share/karyos/MANIFEST" ||
    fail "the package's MANIFEST does not say contents=library"
lib_name="libkaryos-$abi-$core-$triple"

# The notices of artifact $1, whose binary is $3, into its directory $2.
notices() {
    CARGO="$cargo" python3 -I "$root/scripts/release-notices.py" generate --artifact "$1" \
        --target "$triple" --binary "$3" --out "$2/THIRD-PARTY-NOTICES.txt" ||
        fail "$1 has no complete third-party notices"
}

# karyosd everywhere, and the management agent where it serves: its
# attach is Linux only, so on any other host the built binary is a stub
# that prints "Linux only" and exits, and shipping it would sign a
# useless artifact. The condition is the compiler's own target_os, the
# predicate the binary itself compiles under, never a triple pattern
# (aarch64-linux-android carries "linux" in its triple and is not one).
agent_linux=0
# Captured, then tested: a pipe into `grep -q` under pipefail can read a
# SIGPIPE'd compiler as "not Linux" and drop the agent from its own set.
rustc_cfg="$(rustc --print cfg)"
if grep -qx 'target_os="linux"' <<<"$rustc_cfg"; then
    agent_linux=1
fi
"$cargo" build -p karyos-tools --bin karyosd --release --locked
if [ "$agent_linux" = 1 ]; then
    "$cargo" build -p karyos-agent --bin karyos-agent --release --locked
fi
daemon_name="karyosd-$core-$triple"
mkdir -p "$work/$daemon_name/bin"
cp "$target_dir/release/karyosd" "$work/$daemon_name/bin/karyosd"
cp "$root/LICENSE.md" "$work/$daemon_name/LICENSE.md"
notices karyosd "$work/$daemon_name" "$work/$daemon_name/bin/karyosd"
cat >"$work/$daemon_name/MANIFEST" <<EOF
artifact=karyosd
core_version=$core
core_commit=$commit
target=$triple
rustc=$(rustc -V)
profile=release
contents=karyosd
excludes=libkaryos,karyos-agent
signed=no
EOF

agent_name="karyos-agent-$core-$triple"
if [ "$agent_linux" = 1 ]; then
    mkdir -p "$work/$agent_name/bin"
    cp "$target_dir/release/karyos-agent" "$work/$agent_name/bin/karyos-agent"
    cp "$root/LICENSE.md" "$work/$agent_name/LICENSE.md"
    notices karyos-agent "$work/$agent_name" "$work/$agent_name/bin/karyos-agent"
    cat >"$work/$agent_name/MANIFEST" <<EOF
artifact=karyos-agent
core_version=$core
core_commit=$commit
target=$triple
rustc=$(rustc -V)
profile=release
contents=karyos-agent
excludes=libkaryos,karyosd
signed=no
EOF
fi

# `sha256sum`'s output for the files given (GNU coreutils, or shasum).
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}

# A deterministic gzip'd tar of directory $2 named $1, with GNU tar or
# bsdtar (their owner and time options differ).
archive() {
    local name="$1" dir="$2"
    # Modes from the files' kind, not the builder's umask: 755 for
    # directories and executables, 644 for the rest.
    find "$dir" -type d -exec chmod 755 {} +
    find "$dir" -type f -perm -u+x -exec chmod 755 {} +
    find "$dir" -type f ! -perm -u+x -exec chmod 644 {} +
    # A symbolic link's own mode follows the umask on BSD and is archived;
    # Linux has none to set (its links are 777), and GNU chmod no -h.
    find "$dir" -type l -exec chmod -h 755 {} + 2>/dev/null || true
    # The commit's time, in UTC whichever TZ the builder has: BSD
    # `touch -t` reads its argument as local time.
    find "$dir" -exec touch -h -d "@$epoch" {} + 2>/dev/null ||
        find "$dir" -exec env TZ=UTC touch -h -t "$(date -u -r "$epoch" +%Y%m%d%H%M.%S)" {} +
    (
        cd "$(dirname "$dir")"
        find "$(basename "$dir")" -print | LC_ALL=C sort >"$work/$name.list"
        # Captured, then tested: a pipe into `grep -q` can read GNU tar
        # as absent under pipefail (karyos#1408).
        tar_version="$(tar --version 2>/dev/null)" || tar_version=
        if grep -q 'GNU tar' <<<"$tar_version"; then
            tar --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
                --no-xattrs --no-acls --no-selinux --format=gnu \
                --no-recursion -cf - -T "$work/$name.list"
        else
            # No extended attributes, ACLs or Mac metadata: pax headers
            # that would follow the builder's files.
            COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --uname '' --gname '' \
                --no-xattrs --no-acls --no-mac-metadata --format=ustar \
                --no-recursion -cf - -T "$work/$name.list"
        fi
    ) | gzip -n -9 >"$work/out/$name.tar.gz"
}

mv "$work/package" "$work/$lib_name"
mkdir -p "$work/out"
archive "$lib_name" "$work/$lib_name"
archive "$daemon_name" "$work/$daemon_name"
sums=("$lib_name.tar.gz" "$daemon_name.tar.gz")
apart=(
    "$work/out/$lib_name.tar.gz:libkaryos"
    "$work/out/$daemon_name.tar.gz:karyosd"
)
if [ "$agent_linux" = 1 ]; then
    archive "$agent_name" "$work/$agent_name"
    sums+=("$agent_name.tar.gz")
    apart+=("$work/out/$agent_name.tar.gz:karyos-agent")
fi
(
    cd "$work/out"
    sha256 "${sums[@]}" >SHA256SUMS
)

# No artifact holds another.
"$root/scripts/check-artifacts-apart.sh" "${apart[@]}" ||
    fail "the artifacts are not apart"

rm -rf "$dest"
# DEST's parent may not exist yet, as with a CARGO_TARGET_DIR outside
# the tree, where `target/` is never created.
mkdir -p "$(dirname "$dest")"
mv "$work/out" "$dest"
echo "release artifacts of core $commit in $dest:"
cat "$dest/SHA256SUMS"
