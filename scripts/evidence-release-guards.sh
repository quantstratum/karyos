#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The signed-release operator path evidence of karyos#1464: verifies the
# release directory with scripts/verify-release.sh exactly as an operator
# would (digests against SHA256SUMS, every archive and SHA256SUMS carrying
# a good detached signature of the pinned key), extracts the shipped
# karyosd and karyos-agent binaries from the verified archives, and runs
# crates/karyos-agent/tests/release_guard_evidence.rs against exactly
# those bytes in the Linux Docker harness (scripts/linux-test.sh), never
# against a build-tree binary. The test binaries are the evidence subject;
# the harness binary is built from this tree inside the container.
#
# The run fails unless exactly the test file's two tests pass, so a test
# renamed or filtered out can never read as a pass (the
# linux-gate-selftest lesson). It fails before running anything when the
# verification does, so an unsigned or digest-mismatched artifact set is
# never evidenced.
#
# The release directory is built by scripts/release-libkaryos.sh and
# signed by scripts/sign-release.sh; verification needs the operator's
# trust root in the environment (KARYOS_RELEASE_PUBKEY and
# KARYOS_RELEASE_FINGERPRINT, as verify-release.sh documents). For a local
# evidence run a throwaway key serves: sign-release.sh signs with whatever
# KARYOS_RELEASE_KEY names and verifies against the same export.
#
# The release directory the evidence names is the one it executes:
# exactly one daemon archive and exactly one agent archive, of one
# version+triple pair. A directory that holds several (an x86_64 and an
# aarch64 set together) is refused, so a run can never claim coverage
# for archives it did not execute; pass the target triple as TARGET to
# select one pair out of such a directory.
#
# Usage: scripts/evidence-release-guards.sh [RELEASE_DIR] [TARGET]
# (default target/release-artifacts, no target selection).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dir="${1:-${CARGO_TARGET_DIR:-$root/target}/release-artifacts}"
target="${2:-}"

fail() {
    echo "evidence-release-guards: $*" >&2
    exit 1
}

# TARGET selects archives by name, so it is validated as the characters
# a triple carries, never glob syntax taken as a pattern.
case "$target" in
*[!A-Za-z0-9._+-]*) fail "TARGET carries characters no target triple has: $target" ;;
esac

# The operator's verification, unchanged: digests and signatures.
"$root/scripts/verify-release.sh" "$dir" || fail "the release directory does not verify"

# Extract the two operator binaries from the verified archives, each into
# its own tree so the archives' MANIFEST and LICENSE.md entries do not
# meet. The staging lives inside the tree so the container, which mounts
# the tree at /work, sees it at the translated path.
staging="${CARGO_TARGET_DIR:-$root/target}/release-guard-evidence"
rm -rf "$staging"
mkdir -p "$staging/daemon" "$staging/agent"
# The matches of one archive kind in $1, one per line, sorted: the
# selection below counts before it picks, never taking a first match
# whose order the filesystem chooses.
matches() {
    (cd "$dir" && find . -mindepth 1 -maxdepth 1 -name "$1" | sed 's|^\./||' | LC_ALL=C sort)
}

if [ -n "$target" ]; then
    daemon_archive="$(matches "karyosd-*-$target.tar.gz")"
    agent_archive="$(matches "karyos-agent-*-$target.tar.gz")"
    [ "$(printf '%s\n' "$daemon_archive" | grep -c .)" = 1 ] ||
        fail "$dir holds no single karyosd archive of target $target; refusing to guess"
    [ "$(printf '%s\n' "$agent_archive" | grep -c .)" = 1 ] ||
        fail "$dir holds no single karyos-agent archive of target $target; refusing to guess"
else
    daemon_archive="$(matches 'karyosd-*.tar.gz')"
    agent_archive="$(matches 'karyos-agent-*.tar.gz')"
    [ -n "$daemon_archive" ] || fail "$dir holds no karyosd archive"
    [ -n "$agent_archive" ] || fail "$dir holds no karyos-agent archive"
    [ "$(printf '%s\n' "$daemon_archive" | grep -c .)" = 1 ] ||
        fail "$dir holds several karyosd archives; pass the target triple as the second argument"
    [ "$(printf '%s\n' "$agent_archive" | grep -c .)" = 1 ] ||
        fail "$dir holds several karyos-agent archives; pass the target triple as the second argument"
fi
# The pair must be one version+triple: a daemon of one build and an
# agent of another evidence nothing about either.
daemon_rest="${daemon_archive#karyosd-}"
agent_rest="${agent_archive#karyos-agent-}"
daemon_rest="${daemon_rest%.tar.gz}"
agent_rest="${agent_rest%.tar.gz}"
[ "$daemon_rest" = "$agent_rest" ] ||
    fail "the daemon archive $daemon_archive and the agent archive $agent_archive are not one version+target pair"
tar -xzf "$dir/$daemon_archive" -C "$staging/daemon"
tar -xzf "$dir/$agent_archive" -C "$staging/agent"
daemon_bin="$(find "$staging/daemon" -type f -path '*/bin/karyosd' | head -n 1)"
agent_bin="$(find "$staging/agent" -type f -path '*/bin/karyos-agent' | head -n 1)"
[ -n "$daemon_bin" ] || fail "$daemon_archive holds no bin/karyosd"
[ -n "$agent_bin" ] || fail "$agent_archive holds no bin/karyos-agent"
chmod +x "$daemon_bin" "$agent_bin" 2>/dev/null || true

# The evidence names what it ran against: exactly the two selected
# archives' digests as SHA256SUMS carries them, never another archive
# the directory happens to hold.
echo "evidence-release-guards: archives evidenced:"
digests="$(awk -v d="$daemon_archive" -v a="$agent_archive" '{n=$2; sub(/^\*/, "", n)} n==d || n==a' "$dir/SHA256SUMS")"
[ "$(printf '%s\n' "$digests" | grep -c .)" = 2 ] ||
    fail "SHA256SUMS does not carry exactly the two selected archives"
printf '%s\n' "$digests" | sed 's/^/  /'

# The container paths: the tree is mounted at /work.
case "$daemon_bin" in
"$root"/*) container_daemon="/work/${daemon_bin#"$root"/}" ;;
*) fail "the daemon extraction is outside the tree: $daemon_bin" ;;
esac
case "$agent_bin" in
"$root"/*) container_agent="/work/${agent_bin#"$root"/}" ;;
*) fail "the agent extraction is outside the tree: $agent_bin" ;;
esac
export KARYOS_RELEASE_KARYOSD="$container_daemon"
export KARYOS_RELEASE_AGENT="$container_agent"

log="$staging/evidence.log"
status=0
"$root/scripts/linux-test.sh" -p karyos-agent --test release_guard_evidence --locked -- --ignored --test-threads 1 2>&1 | tee "$log" || status=$?
if [ "$status" -ne 0 ]; then
    fail "the evidence run failed (status $status); the log is $log"
fi
# Exactly the file's two tests, passed: a renamed or filtered test fails
# here, never reading as a pass.
if ! grep -Eq 'test result: ok\. 2 passed' "$log"; then
    fail "the evidence did not pass exactly 2 tests; the log is $log"
fi
echo "evidence-release-guards: the shipped binaries closed and reopened one guard of two, and refused a reopen without the journal"
