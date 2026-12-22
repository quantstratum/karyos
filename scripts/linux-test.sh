#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs Linux-only tests in Docker on a non-Linux development machine
# (quantstratum-docs: karyos/design/ipc-implementation.md, "Where Linux tests run"). Functional
# evidence only: the kernel is a VM kernel. Prints the kernel and
# architecture first so the evidence names them.
#
# Usage: scripts/linux-test.sh [--clean] [cargo test arguments...]
# Default: cargo test --workspace --locked
#
# --clean (or KARYOS_LINUX_CLEAN=1) removes this tree's target volume once
# the tests finish, whatever their result; use it from one-off clones (a
# gate on a fresh checkout) so the 25 to 50 GB volume does not outlive the
# run. Only a leading --clean is taken; everything else goes to cargo test.
#
# Every tree is mounted at the same /work path, so cargo cannot tell trees
# apart inside a shared target directory: concurrent runs from different
# worktrees replace each other's test binaries, and a log can then show
# another tree's tests. Each tree therefore gets its own target volume,
# named from KARYOS_LINUX_TARGET or, by default,
# karyos-linux-target-<basename>-<checksum>: the basename of the
# repository root, for reading, and the POSIX cksum of its full physical
# path, so that two trees with the same basename get different volumes.
#
# The volume is created with the labels karyos.linux-target=1 and
# karyos.root=<physical root path>, and before each run every labelled
# target volume whose tree no longer exists on this host and that no
# container uses is removed by exact name; unlabelled volumes are never
# touched. KARYOS_LINUX_KEEP_VOLUMES=1 skips that pruning. Details in
# scripts/linux-target-volume.sh.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=scripts/linux-target-volume.sh
. "$root/scripts/linux-target-volume.sh"
clean="${KARYOS_LINUX_CLEAN:-}"
if [ "${1:-}" = --clean ]; then
    clean=1
    shift
fi
image="${KARYOS_LINUX_IMAGE:-rust:1.99}"
tree="$(basename "$root" | tr -c 'A-Za-z0-9_.\n-' '-')"
sum="$(printf '%s' "$root" | cksum | cut -d ' ' -f 1)"
target="${KARYOS_LINUX_TARGET:-karyos-linux-target-$tree-$sum}"
# KARYOS_LINUX_PLATFORM selects another container platform, for example
# linux/amd64 under emulation. Its build artifacts get their own target
# volume, so they never replace the native ones.
platform_args=()
if [ -n "${KARYOS_LINUX_PLATFORM:-}" ]; then
    platform_args=(--platform "$KARYOS_LINUX_PLATFORM")
    target="$target-$(printf '%s' "$KARYOS_LINUX_PLATFORM" | tr -c 'A-Za-z0-9_.-' '-')"
fi
# KARYOS_LINUX_NAME names the container. KARYOS_LINUX_CIDFILE is a path
# that does not exist yet, where Docker writes the id of the container it
# creates: a caller stops the container by that id, which no other
# container ever has, and never by its name, which another container can
# take once this one is gone (karyos#1425).
name_args=()
if [ -n "${KARYOS_LINUX_NAME:-}" ]; then
    name_args=(--name "$KARYOS_LINUX_NAME")
fi
# With --clean the script stops the container itself on a termination, by
# its id, so it takes a file of its own when the caller gives none.
cidfile="${KARYOS_LINUX_CIDFILE:-}"
work=''
if [ "$clean" = 1 ]; then
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    cidfile="${cidfile:-$work/cid}"
fi
if [ -n "$cidfile" ]; then
    name_args+=(--cidfile "$cidfile")
fi
# The simulator's seed selection, KARYOS_URING_REQUIRED (the io_uring
# tests fail instead of skipping where io_uring is denied),
# KARYOS_URING_EXPECT_DENIED, KARYOS_XDP_REQUIRED (the XDP load test
# fails instead of skipping) and KARYOS_IMMUTABLE_REQUIRED (the karyos-sys
# immutable attribute test fails instead of skipping without
# CAP_LINUX_IMMUTABLE, and unless its files carry ext4's EXTENTS_FL;
# karyos#1434) pass through to the container, as do the release
# evidence binary paths of scripts/evidence-release-guards.sh and its
# control inversion KARYOS_EVIDENCE_NO_GUARDS (karyos#1464), and
# QEMU_GUEST_BASE, which QEMU's user emulator reads and nothing else does:
# the hosted arm64 simulator job needs it (.github/workflows/ci.yml; karyos#11).
env_args=()
for name in KARYOS_SIM_SEED KARYOS_SIM_SEEDS KARYOS_URING_REQUIRED KARYOS_URING_EXPECT_DENIED KARYOS_XDP_REQUIRED KARYOS_XDP_EXPECT_DENIED KARYOS_ETF_REQUIRED KARYOS_IMMUTABLE_REQUIRED KARYOS_RELEASE_KARYOSD KARYOS_RELEASE_AGENT KARYOS_EVIDENCE_NO_GUARDS QEMU_GUEST_BASE; do
    if [ -n "${!name+set}" ]; then
        env_args+=(-e "$name=${!name}")
    fi
done
# KARYOS_LINUX_CAPS adds Linux capabilities to the container, comma
# separated, for the tests that need one (karyos#1143: LINUX_IMMUTABLE).
cap_args=()
if [ -n "${KARYOS_LINUX_CAPS:-}" ]; then
    IFS=',' read -r -a caps <<<"$KARYOS_LINUX_CAPS"
    for cap in "${caps[@]}"; do
        cap_args+=(--cap-add "$cap")
    done
fi
# KARYOS_LINUX_SECCOMP sets the container's seccomp profile: Docker's
# default profile denies the io_uring system calls (quantstratum-docs
# karyos/design/io-uring-backend.md section 9). ci/seccomp/io-uring.json is
# that default profile plus the three io_uring calls only (IU-10); a path
# inside the tree is taken from the tree's root.
seccomp_args=()
if [ -n "${KARYOS_LINUX_SECCOMP:-}" ]; then
    profile="$KARYOS_LINUX_SECCOMP"
    if [ -f "$root/$profile" ]; then
        profile="$root/$profile"
    fi
    seccomp_args=(--security-opt "seccomp=$profile")
fi
args=("$@")
if [ ${#args[@]} -eq 0 ]; then
    args=(--workspace --locked)
fi

karyos_target_volume_prepare "$target" "$root"
# shellcheck disable=SC2016 # expanded by the container's shell
run=(docker run --rm \
    ${platform_args[@]+"${platform_args[@]}"} \
    ${name_args[@]+"${name_args[@]}"} \
    ${seccomp_args[@]+"${seccomp_args[@]}"} \
    ${cap_args[@]+"${cap_args[@]}"} \
    -v "$root":/work \
    -v "$target":/target \
    -v karyos-linux-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target \
    ${env_args[@]+"${env_args[@]}"} \
    -w /work \
    "$image" \
    sh -c 'echo "kernel $(uname -r) $(uname -m) target volume $1"; shift; cargo test "$@"' \
    sh "$target" "${args[@]}")
if [ "$clean" != 1 ]; then
    exec "${run[@]}"
fi
# With --clean the script outlives the container to remove its volume, so
# on a termination it stops the container, by the id Docker wrote for it
# (scripts/container-id.sh; never by signalling the client's `$!`, which
# bash may have reaped already: karyos#1425), and still cleans up once the
# client has exited. A container not created yet is stopped as soon as it
# is. The client's job writes its status to a file when it ends: how the
# script knows it ended, with no pid probed.
# shellcheck source=scripts/container-id.sh
. "$root/scripts/container-id.sh"
(
    # A termination sent to the whole process group must not end this
    # job before it writes the status, which the script waits for; the
    # client, which does not inherit a handler, still ends by it.
    trap ':' TERM HUP
    status=0
    "${run[@]}" || status=$?
    echo "$status" >"$work/status.tmp" && mv "$work/status.tmp" "$work/status"
) &
pid=$!
stopped=0
signals=0
trap 'stopped=1; signals=$((signals + 1))' TERM INT HUP
stop_sent=0
# Every way out ends the loop: the status written, or the job gone without
# it (killed, or a status it could not write), which reads as a failure.
while [ ! -e "$work/status" ]; do
    if [ "$stopped" = 1 ] && [ "$stop_sent" = 0 ]; then
        # The container has no id until Docker creates it, and a stop can
        # fail: retried each second while the client's job runs, then
        # waited for as below.
        if karyos_container_stop "$cidfile"; then
            stop_sent=1
            continue
        fi
        karyos_job_running "$work/jobs" || break
        sleep 1
    else
        # `wait` returns when the job ends or when a trap runs; a return
        # with no new signal counted is the job's end.
        seen="$signals"
        wait "$pid" || true
        [ "$signals" != "$seen" ] || break
    fi
done
trap - TERM INT HUP
if [ -e "$work/status" ]; then
    status="$(cat "$work/status")"
else
    echo 'linux-test: the client job ended without writing its status' >&2
    status=1
fi
# A stopped run never reads as a pass, whatever the client returned.
if [ "$stopped" = 1 ] && [ "$status" -eq 0 ]; then
    status=143
fi
if ! karyos_target_volume_clean "$target" "$root" && [ "$status" -eq 0 ]; then
    status=1
fi
exit "$status"
