#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs the simulator's seed sweep in a native linux/arm64 container and in
# an emulated linux/amd64 container (Docker), both through
# scripts/linux-test.sh, so that only the architecture differs, and reports
# both outcomes and timings (issue #11, "aarch64 native against emulated runs").
# Timings are never compared against a threshold. The emulated run keeps its
# own target volume, whose name and removal command the report prints.
#
# The report's last word is one line, one of:
#   comparison: passed         both legs ran on their own architecture, passed,
#                              and reported the same tests with the same outcome
#   comparison: LEGS DIFFER    the native leg passed, and the emulated leg ran
#                              amd64 code and failed or reported other tests
#   comparison: NOT VERIFIED   no comparison was made: this host could not run
#                              amd64 code, a leg was stopped at its limit, or
#                              the native leg failed. Never a pass.
#
# Exit status: the native leg's own when it failed; 3 when the legs differ;
# 0 when nothing was verified, or 4 with KARYOS_SIM_ARCH_REQUIRED=1, which a
# host that was given emulation on purpose sets, as KARYOS_URING_REQUIRED
# does for io_uring; 0 when the comparison passed.
# scripts/sim-arch-selftest.sh holds these rules.
#
# Usage: scripts/sim-arch-compare.sh
# KARYOS_SIM_SEEDS        seeds per scenario (default 2000, as `make sim`)
# KARYOS_SIM_ARCH_TIMEOUT seconds allowed for the emulated run (default 3600)
# KARYOS_SIM_ARCH_STOP_GRACE seconds the limit waits for a launch still
#                         pending (no container id yet) to create its
#                         container, so that it can stop it (default 600)
# KARYOS_SIM_ARCH_REQUIRED 1 fails a comparison that was not verified
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
seeds="${KARYOS_SIM_SEEDS:-2000}"
limit="${KARYOS_SIM_ARCH_TIMEOUT:-3600}"
grace="${KARYOS_SIM_ARCH_STOP_GRACE:-600}"
required="${KARYOS_SIM_ARCH_REQUIRED:-}"
host_arch="$(uname -m)"
case "$host_arch" in
    arm64 | aarch64) ;;
    *)
        printf 'sim-arch-compare needs an AArch64 host, found %s\n' "$host_arch" >&2
        exit 2
        ;;
esac
cd "$root"

printf 'host: %s %s\n' "$(uname -s)" "$host_arch"
printf 'seeds per scenario: %s\n' "$seeds"

# Both runs are named containers, stopped on any exit of this script, so an
# interrupted comparison leaves nothing running. Each is stopped by the id
# Docker wrote for it (KARYOS_LINUX_CIDFILE, scripts/container-id.sh),
# never by its name, which another container can take once this one is
# gone, and never by signalling a background job's `$!` (karyos#1425).
# shellcheck source=scripts/container-id.sh
. "$root/scripts/container-id.sh"
native_container="karyos-sim-arch-native-$$"
container="karyos-sim-arch-$$"
ids="$(mktemp -d)"
native_cid="$ids/native.cid"
emulated_cid="$ids/emulated.cid"
# The emulated leg's job writes its status here when it ends: how the
# script knows the leg ended, with no pid probed.
emulated_done="$ids/emulated.status"
# Each leg's standard output, also printed: the architecture its container
# ran on and its tests' outcomes are read from it.
native_log="$ids/native.log"
emulated_log="$ids/emulated.log"
emulated_started=0
# Stops the emulated leg's container within $1 seconds. A leg still
# launching has no id yet, so this waits for Docker to create the
# container and stops it as soon as it exists, and a stop that fails is
# tried again, unless the leg's job ends first (its status written, or the
# job gone without it). Status 0 once stopped or ended; 1, said on
# standard error, when $1 seconds pass first.
stop_emulated() {
    local waited=0 stop=0
    while :; do
        stop=0
        karyos_container_stop "$emulated_cid" || stop=$?
        if [ "$stop" = 0 ] || [ -e "$emulated_done" ] || ! karyos_job_running "$ids/jobs"; then
            return 0
        fi
        if [ "$waited" -ge "$1" ]; then
            if [ "$stop" = 1 ]; then
                printf 'emulated linux/amd64: no container id after %s s, not stopped\n' "$1" >&2
            else
                printf 'emulated linux/amd64: its container did not stop in %s s\n' "$1" >&2
            fi
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}
# Called by the trap below, which shellcheck does not follow: SC2329 from
# version 0.11, SC2317 before it.
# shellcheck disable=SC2317,SC2329
cleanup() {
    karyos_container_stop "$native_cid" || true
    if [ "$emulated_started" = 1 ]; then
        stop_emulated 60 || true
    fi
    rm -rf "$ids"
}
trap cleanup EXIT
# A signal ends the script and leaves the stopping to the EXIT trap: a trap
# that returned would let the script go on into the next leg.
trap 'exit 130' INT
trap 'exit 143' TERM

# The machine a leg's container ran on, from the first line its shell prints
# (scripts/linux-test.sh); empty when the container never ran its shell.
leg_machine() {
    awk '$1 == "kernel" && $4 == "target" && $5 == "volume" { print $3; exit }' "$1"
}
# The outcome libtest printed for each test of a leg, in name order.
leg_tests() {
    awk '/^test .* \.\.\. /' "$1" | LC_ALL=C sort
}

# Native run, linux/arm64 on this host: its status is the script's status.
start=$(date +%s)
set +e
KARYOS_SIM_SEED='' KARYOS_SIM_SEEDS="$seeds" KARYOS_LINUX_NAME="$native_container" \
    KARYOS_LINUX_CIDFILE="$native_cid" scripts/linux-test.sh -p karyos-sim --release --locked --test scenarios \
    | tee "$native_log"
native=$?
set -e
native_seconds=$(($(date +%s) - start))

# Emulated run, bounded by the limit. It runs in the background, so that
# the script can stop its container when the limit passes.
start=$(date +%s)
(
    # A termination sent to the whole process group must not end this
    # job before it writes the status, which the script waits for; the
    # client, which does not inherit a handler, still ends by it.
    trap ':' TERM HUP
    status=0
    KARYOS_SIM_SEED='' KARYOS_SIM_SEEDS="$seeds" KARYOS_LINUX_PLATFORM=linux/amd64 \
        KARYOS_LINUX_NAME="$container" KARYOS_LINUX_CIDFILE="$emulated_cid" \
        scripts/linux-test.sh -p karyos-sim --release --locked --test scenarios \
        | tee "$emulated_log" || status=$?
    echo "$status" >"$emulated_done.tmp" && mv "$emulated_done.tmp" "$emulated_done"
) &
emulated_pid=$!
emulated_started=1
emulated=''
# Until the status is written, or the job is gone without it (then read as
# a failure below).
while [ ! -e "$emulated_done" ] && karyos_job_running "$ids/jobs"; do
    if [ $(($(date +%s) - start)) -ge "$limit" ]; then
        # A leg that has not created its container yet is stopped once it
        # has, within the grace; one that cannot be stopped in it is
        # reported as such, and not waited for.
        if stop_emulated "$grace"; then
            emulated='timeout'
        else
            emulated='unstopped'
        fi
        break
    fi
    sleep 5
done
if [ "$emulated" != unstopped ]; then
    set +e
    wait "$emulated_pid"
    set -e
fi
emulated_status="$(cat "$emulated_done" 2>/dev/null || echo 1)"
emulated_seconds=$(($(date +%s) - start))

touch "$native_log" "$emulated_log"
native_machine="$(leg_machine "$native_log")"
emulated_machine="$(leg_machine "$emulated_log")"
leg_tests "$native_log" >"$ids/native.tests"
leg_tests "$emulated_log" >"$ids/emulated.tests"
tests="$(awk 'END { print NR }' "$ids/native.tests")"
verdict=unverified
if [ "$native" -ne 0 ]; then
    why='the native leg failed'
elif [ "$native_machine" != aarch64 ]; then
    why="the native leg ran on ${native_machine:-no machine it named}, not aarch64"
elif [ -n "$emulated" ]; then
    why='the emulated leg passed its time limit'
elif [ "$emulated_machine" != x86_64 ]; then
    why='emulation unavailable: no linux/amd64 container ran here'
elif [ "$emulated_status" -ne 0 ]; then
    verdict=differ
    why="native passed, emulated ran and failed with exit $emulated_status"
elif ! cmp -s "$ids/native.tests" "$ids/emulated.tests"; then
    verdict=differ
    why='both passed, with different tests or outcomes'
elif [ "$tests" -eq 0 ]; then
    why='no test ran in either leg'
else
    verdict=passed
    why="$tests tests, the same outcome in both legs"
fi

printf '\nreport (informational; no threshold)\n'
if [ "$native" -eq 0 ]; then
    printf 'native linux/arm64: passed in %s s\n' "$native_seconds"
else
    printf 'native linux/arm64: FAILED (exit %s) after %s s\n' "$native" "$native_seconds"
fi
if [ "$emulated" = 'timeout' ]; then
    printf 'emulated linux/amd64: not verifiable on this host (stopped after %s s)\n' "$limit"
elif [ "$emulated" = 'unstopped' ]; then
    printf 'emulated linux/amd64: not verifiable on this host (past %s s, and NOT STOPPED within %s s more: its launch may still run)\n' \
        "$limit" "$grace"
elif [ "$emulated_status" -eq 0 ]; then
    printf 'emulated linux/amd64: passed in %s s\n' "$emulated_seconds"
elif [ "$emulated_machine" = x86_64 ]; then
    printf 'emulated linux/amd64: FAILED (exit %s) after %s s\n' "$emulated_status" "$emulated_seconds"
else
    printf 'emulated linux/amd64: not verifiable on this host (exit %s after %s s)\n' \
        "$emulated_status" "$emulated_seconds"
fi
# The same name linux-test.sh gives the emulated leg's volume, honoring a
# KARYOS_LINUX_TARGET override.
tree="$(basename "$root" | tr -c 'A-Za-z0-9_.\n-' '-')"
sum="$(printf '%s' "$root" | cksum | cut -d ' ' -f 1)"
volume="${KARYOS_LINUX_TARGET:-karyos-linux-target-$tree-$sum}-linux-amd64"
printf 'emulated target volume: %s\n' "$volume"
printf 'remove it with: docker volume rm %s (linux-test.sh also prunes it once this tree is gone)\n' "$volume"
if [ "$verdict" = differ ]; then
    diff "$ids/native.tests" "$ids/emulated.tests" || true
fi
status="$native"
case "$verdict" in
    passed) printf 'comparison: passed (%s)\n' "$why" ;;
    differ)
        printf 'comparison: LEGS DIFFER (%s)\n' "$why"
        status=3
        ;;
    *)
        printf 'comparison: NOT VERIFIED (%s)\n' "$why"
        if [ "$status" -eq 0 ] && [ "$required" = 1 ]; then
            status=4
        fi
        ;;
esac
exit "$status"
