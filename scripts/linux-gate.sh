#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The Linux gate (karyos#1401): the workspace's tests in Docker, then every
# run that needs a kernel profile or a capability the default container
# does not give, on one target volume, with one verdict. It is the gate
# form of scripts/linux-test.sh, which runs each step.
#
# Why it exists. A test that needs io_uring, CAP_BPF or the etf qdisc
# cannot run in the default container, so it returns early there and
# libtest prints "ok": in the workspace run alone, "passed" included tests
# that never ran. The Archive's immutable copy tests, which need
# CAP_LINUX_IMMUTABLE, are ignored there. The steps below give each family
# what it needs, and require it:
#
#   workspace     the whole workspace, in the default container
#   uring-narrow  the io_uring tests under ci/seccomp/io-uring.json
#   uring-denied  the default profile denies io_uring_setup with EPERM
#   xdp-narrow    the AF_XDP tests with the capabilities they need beyond
#                 Docker's default set
#   xdp-denied    without them, loading the program is denied
#   etf           the etf qdisc tests with CAP_NET_ADMIN (CAP_NET_RAW is in
#                 Docker's default set); needs the host kernel's sch_etf
#   immutable     the Archive's immutable copy tests with
#                 CAP_LINUX_IMMUTABLE
#
# The table is the function step_table below: each step's environment for
# scripts/linux-test.sh, its cargo test arguments and its floor, the least
# number of tests that must pass in it. `--list` prints it.
#
# What makes a step fail:
# - its log was not written whole, or the status of the log's writer was
#   not recorded: the verdict is read from the log, so a log that is or
#   may be cut short gives none, whatever the run's status;
# - its run fails (a test fails, the build fails, Docker refuses the
#   profile or a capability);
# - a step other than `workspace` prints a KARYOS-SKIP line: its tests were
#   given what they need, so one that still skips names something this
#   host lacks, and the line says what;
# - a step other than `workspace` passes fewer tests than its floor: a
#   filter that matches nothing, or tests renamed out of it, never reads
#   as a pass.
# In the `workspace` step a skip is expected (that is the default
# container), so the gate counts the KARYOS-SKIP lines there and prints
# them by family: a reader of the log sees how many of the tests that
# "passed" did not run, and that the later steps ran them. A family with
# no line (io_uring, xdp, etf) fails that step: the default container
# cannot run those tests, so silence means that their lines are no longer
# written, which is the state this gate was made to end.
#
# A test says that it did not run with one line on standard error,
# written directly so that libtest does not keep it to itself:
#   KARYOS-SKIP <family>: <test>: <reason>
#
# The gate asks a host for nothing wider than the table: no --privileged,
# no sysctl, nothing installed. A host that cannot give a step what it
# needs fails that step.
#
# Usage: scripts/linux-gate.sh [--clean] [--allow-dirty] [--only <step>]...
#        scripts/linux-gate.sh --list
#        scripts/linux-gate.sh --judge <step> <log> <exit status> [<status of the log's writer>]
#
# --clean removes this tree's target volume when the gate ends, whatever
#   its result, as scripts/linux-test.sh --clean does: use it from a
#   one-off clone.
# --only <step> runs that step alone; repeatable, in the table's order.
# --allow-dirty is for a development run. A gate is of a head: without
#   the flag the gate refuses to start on a tree with changed or
#   untracked files, with no head or with a state git cannot read, and
#   ends with status 3 where the tree is not the same clean head after
#   the run. With it the steps run and the status is theirs, and the last
#   line still says DIRTY TREE: not a gate result.
# --judge prints the verdict the gate gives a step whose run wrote <log>
#   and ended with <exit status>, the log's writer with the status after
#   it (0 when left out); scripts/linux-gate-selftest.sh checks the rules
#   above with it. It runs nothing.
#
# A TERM, INT or HUP stops the gate: no further step starts, the container
# of the step that runs is stopped, by the id Docker wrote for it (never by
# its name, scripts/container-id.sh), and the gate ends with no verdict
# (status 143). Where Docker cannot stop that container, the gate says
# STOP FAILED and ends with status 1, never as a stopped step.
#
# The gate sets the variables of its table itself and refuses to start
# with one of them set, so that a step is the same run on every host:
# KARYOS_LINUX_SECCOMP, KARYOS_LINUX_CAPS, KARYOS_URING_REQUIRED,
# KARYOS_URING_EXPECT_DENIED, KARYOS_XDP_REQUIRED,
# KARYOS_XDP_EXPECT_DENIED, KARYOS_ETF_REQUIRED and KARYOS_LINUX_CLEAN;
# and KARYOS_LINUX_CIDFILE, by which it learns each step's container id.
# KARYOS_LINUX_NAME, if set, names the steps' containers.
# KARYOS_LINUX_IMAGE, KARYOS_LINUX_TARGET, KARYOS_LINUX_PLATFORM and
# KARYOS_LINUX_KEEP_VOLUMES are scripts/linux-test.sh's.
#
# It ends with one line for the tree (head, files changed and untracked
# before and after), one line a step and the verdict, each starting with
# "linux-gate:", for a gate's report to quote. Exit status: 0 when every
# step passed, 1 when one failed, 2 when the gate refused to start, 3
# when every step passed and the tree was not one clean head before and
# after (0 with --allow-dirty), 143 when the gate was stopped, 1 when it
# was stopped and Docker could not stop the step's container.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

# The steps, in the order they run.
steps="workspace uring-narrow uring-denied xdp-narrow xdp-denied etf immutable"

# Sets step_env, step_args, step_floor and step_needs for step $1.
step_table() {
    step_env=()
    case "$1" in
        workspace)
            step_args=(--workspace --all-features --locked --no-fail-fast)
            step_floor=0
            step_needs="Docker's default container"
            ;;
        uring-narrow)
            step_env=(KARYOS_URING_REQUIRED=1 KARYOS_LINUX_SECCOMP=ci/seccomp/io-uring.json)
            # The denial is the next step's: under this profile it does not happen.
            step_args=(-p karyos-io --all-features --locked uring -- --skip a_denying_seccomp_profile_is_reported_as_denied)
            step_floor=59
            step_needs="a Docker that loads ci/seccomp/io-uring.json and a kernel with io_uring enabled (kernel.io_uring_disabled=0)"
            ;;
        uring-denied)
            step_env=(KARYOS_URING_EXPECT_DENIED=1)
            step_args=(-p karyos-io --all-features --locked a_denying_seccomp_profile_is_reported_as_denied)
            step_floor=1
            step_needs="Docker's default seccomp profile, which denies io_uring_setup with EPERM"
            ;;
        xdp-narrow)
            # Least capability (karyos#1401). The hosted job of karyos#643
            # also asked for NET_RAW and IPC_LOCK. NET_RAW, which an AF_XDP
            # socket needs, is in Docker's default set; and the step passes
            # without IPC_LOCK on swarmer03, flumix and xaskar (Linux 7.0,
            # Docker 29.10.1), where a container's memlock limit is 8 MiB
            # and the tests' UMEM is a few frames of 2048 bytes.
            step_env=(KARYOS_XDP_REQUIRED=1 'KARYOS_LINUX_CAPS=BPF,NET_ADMIN,PERFMON')
            # As for io_uring: the denial is the next step's.
            step_args=(-p karyos-io --all-features --locked xdp -- --skip a_missing_privilege_is_reported_as_denied)
            step_floor=29
            step_needs="a Docker that grants CAP_BPF, CAP_NET_ADMIN and CAP_PERFMON and whose default set holds CAP_NET_RAW, a memlock limit in the container that holds the tests' UMEM (CAP_IPC_LOCK is not asked for), and a kernel with AF_XDP and veth"
            ;;
        xdp-denied)
            step_env=(KARYOS_XDP_EXPECT_DENIED=1)
            step_args=(-p karyos-io --all-features --locked a_missing_privilege_is_reported_as_denied)
            step_floor=1
            step_needs="Docker's default capabilities, under which loading the XDP program is denied"
            ;;
        etf)
            step_env=(KARYOS_ETF_REQUIRED=1 KARYOS_LINUX_CAPS=NET_ADMIN)
            step_args=(-p karyos-io --all-features --locked etf)
            step_floor=17
            step_needs="a Docker that grants CAP_NET_ADMIN, a kernel with veth and the etf qdisc (sch_etf), and IPv6 on the container's loopback"
            ;;
        immutable)
            step_env=(KARYOS_LINUX_CAPS=LINUX_IMMUTABLE)
            step_args=(-p karyos-archive --all-features --locked --lib -- --ignored immutable)
            step_floor=2
            step_needs="a Docker that grants CAP_LINUX_IMMUTABLE and whose storage under the container's /tmp, where the tests write, is a file system with the immutable attribute (FS_IOC_SETFLAGS); the tree's own file system has no part in it"
            ;;
        *)
            return 1
            ;;
    esac
}

# The sum of the numbers before " $2" in the "test result:" lines of log $1.
tally() {
    awk -v word="$2" '
        /test result: / {
            for (i = 2; i <= NF; i++) {
                field = $i
                sub(/;$/, "", field)
                if (field == word) total += $(i - 1)
            }
        }
        END { print total + 0 }
    ' "$1"
}

# The KARYOS-SKIP lines of log $1, each from its marker on: libtest may
# write a test's name before it on the same line.
skip_lines() {
    sed -n 's/.*\(KARYOS-SKIP [^ ]*: .*\)$/\1/p' "$1"
}

# "family count, ..." for the skip lines of log $1.
skip_families() {
    skip_lines "$1" | sort -u | sed 's/^KARYOS-SKIP \([^ ]*\): .*$/\1/' | sort | uniq -c \
        | awk '{ printf "%s%s %s", sep, $2, $1; sep = ", " } END { print "" }'
}

# Prints the verdict line of step $1, whose run wrote log $2 and ended
# with status $3 (and took $4 seconds, if given), the log's writer with
# status $5: 0 only where $5 is not given at all, which the gate's own run
# never does. An empty $5 is a status that was not recorded. Fails when
# the step fails.
judge() {
    local name="$1" log="$2" status="$3" wall="${4:-}" written="${5-0}"
    local passed failed ignored skipped verdict reason lines family silent
    passed="$(tally "$log" passed)"
    failed="$(tally "$log" failed)"
    ignored="$(tally "$log" ignored)"
    # A test that says it twice did not run once.
    skipped="$(skip_lines "$log" | sort -u | wc -l | tr -d ' ')"
    # The families the default container cannot run, with no line.
    silent=""
    if [ "$name" = workspace ]; then
        lines="$(skip_lines "$log")"
        for family in io_uring xdp etf; do
            case "$lines" in
                *"KARYOS-SKIP $family: "*) ;;
                *) silent="$silent $family" ;;
            esac
        done
    fi
    verdict=ok
    reason=""
    case "$written" in
        '' | *[!0-9]*) written="not recorded" ;;
    esac
    if [ "$written" = "not recorded" ]; then
        verdict=FAILED
        reason="the status of its log's writer was not recorded (its run ended with status $status): a log that may be cut short gives no verdict"
    elif [ "$written" != 0 ]; then
        verdict=FAILED
        reason="its log was not written whole (its writer ended with status $written, its run with status $status): a log cut short gives no verdict"
    elif [ "$status" != 0 ]; then
        verdict=FAILED
        reason="its run ended with status $status"
    elif [ "$name" != workspace ] && [ "$skipped" != 0 ]; then
        verdict=FAILED
        reason="$skipped of its tests did not run"
    elif [ "$passed" -lt "$step_floor" ]; then
        verdict=FAILED
        reason="$passed tests passed, fewer than its floor of $step_floor"
    elif [ -n "$silent" ]; then
        verdict=FAILED
        reason="no test said that it did not run for:$silent; the default container cannot run the io_uring, AF_XDP and etf tests, so their KARYOS-SKIP lines are no longer written, or no longer reach the log"
    fi
    printf 'linux-gate: step %-13s %-6s exit %s, %s passed' "$name" "$verdict" "$status" "$passed"
    if [ "$name" != workspace ]; then
        printf ' (floor %s)' "$step_floor"
    fi
    printf ', %s failed, %s ignored, %s skipped' "$failed" "$ignored" "$skipped"
    if [ "$skipped" != 0 ]; then
        printf ' (%s)' "$(skip_families "$log")"
    fi
    if [ -n "$wall" ]; then
        printf ', %ss' "$wall"
    fi
    printf '\n'
    if [ "$verdict" = ok ]; then
        if [ "$name" = workspace ] && [ "$skipped" != 0 ]; then
            printf 'linux-gate:   %s tests of the workspace run did not run in the default container; the steps after it run them\n' "$skipped"
        fi
        return 0
    fi
    printf 'linux-gate:   %s: %s\n' "$name" "$reason"
    if [ "$name" != workspace ]; then
        printf 'linux-gate:   %s needs %s\n' "$name" "$step_needs"
        skip_lines "$log" | sort -u | sed 's/^/linux-gate:   /'
    fi
    return 1
}

clean=""
allow_dirty=""
only=""
while [ $# -gt 0 ]; do
    case "$1" in
        --clean)
            clean=1
            shift
            ;;
        --allow-dirty)
            allow_dirty=1
            shift
            ;;
        --only)
            if ! step_table "${2:-}"; then
                echo "linux-gate: no step named '${2:-}'; the steps are: $steps" >&2
                exit 2
            fi
            only="$only $2"
            shift 2
            ;;
        --list)
            for name in $steps; do
                step_table "$name"
                printf '%s\n  environment: %s\n  cargo test %s\n  floor: %s\n  needs: %s\n' \
                    "$name" "${step_env[*]:-none}" "${step_args[*]}" "$step_floor" "$step_needs"
            done
            exit 0
            ;;
        --judge)
            if [ $# -lt 4 ] || [ $# -gt 5 ] || ! step_table "$2"; then
                echo "usage: scripts/linux-gate.sh --judge <step> <log> <exit status> [<status of the log's writer>]" >&2
                exit 2
            fi
            if [ $# -eq 5 ]; then
                judge "$2" "$3" "$4" "" "$5"
            else
                judge "$2" "$3" "$4"
            fi
            exit $?
            ;;
        *)
            echo "usage: scripts/linux-gate.sh [--clean] [--allow-dirty] [--only <step>]... | --list | --judge <step> <log> <exit status> [<status of the log's writer>]" >&2
            exit 2
            ;;
    esac
done

for name in KARYOS_LINUX_SECCOMP KARYOS_LINUX_CAPS KARYOS_URING_REQUIRED KARYOS_URING_EXPECT_DENIED \
    KARYOS_XDP_REQUIRED KARYOS_XDP_EXPECT_DENIED KARYOS_ETF_REQUIRED KARYOS_LINUX_CLEAN \
    KARYOS_LINUX_CIDFILE; do
    if [ -n "${!name+set}" ]; then
        echo "linux-gate: $name is set; the gate sets it for each step itself: unset it" >&2
        exit 2
    fi
done

# The steps to run, in the table's order.
run=""
for name in $steps; do
    case " $only " in
        "  " | *" $name "*) run="$run $name" ;;
    esac
done

# shellcheck source=scripts/linux-target-volume.sh
. "$root/scripts/linux-target-volume.sh"
# The name scripts/linux-test.sh gives this tree's target volume.
tree="$(basename "$root" | tr -c 'A-Za-z0-9_.\n-' '-')"
sum="$(printf '%s' "$root" | cksum | cut -d ' ' -f 1)"
target="${KARYOS_LINUX_TARGET:-karyos-linux-target-$tree-$sum}"
if [ -n "${KARYOS_LINUX_PLATFORM:-}" ]; then
    target="$target-$(printf '%s' "$KARYOS_LINUX_PLATFORM" | tr -c 'A-Za-z0-9_.-' '-')"
fi
# shellcheck source=scripts/container-id.sh
. "$root/scripts/container-id.sh"
# Each step's container is named for the reader of `docker ps`, and is
# stopped by the id Docker writes for it in the step's own cidfile (a path
# that does not exist yet), never by its name: once a container is gone,
# another can take its name (karyos#1425).
container="${KARYOS_LINUX_NAME:-karyos-linux-gate-$sum-$$}"
cidfile=""

# "head <sha>, <n> changed, <m> untracked" for the tree, from one reading
# of it. A head or a status that cannot be read is said, never counted as
# nothing changed.
tree_state() {
    local head status changed untracked
    if ! head="$(git -C "$root" rev-parse HEAD 2> /dev/null)"; then
        echo "head unknown (not a git tree)"
        return 0
    fi
    # Untracked files are asked for by name: a checkout may hide them from
    # a plain status (status.showUntrackedFiles=no).
    if ! status="$(git -C "$root" status --porcelain --untracked-files=normal 2> /dev/null)"; then
        echo "head $head, tree unknown (git status failed)"
        return 0
    fi
    changed=0
    untracked=0
    if [ -n "$status" ]; then
        changed="$(grep -vc '^??' <<< "$status" || true)"
        untracked="$(grep -c '^??' <<< "$status" || true)"
    fi
    echo "head $head, $changed changed, $untracked untracked"
}

# Whether tree state $1 is a head with nothing changed and nothing
# untracked.
tree_clean() {
    case "$1" in
        "head unknown"*) return 1 ;;
        *", 0 changed, 0 untracked") return 0 ;;
    esac
    return 1
}
not_a_gate="DIRTY TREE: not a gate result"

logs="$(mktemp -d)"
gate_status=1
stopped=0
stopper=""
settled=0
stop_result=""

# Runs on TERM, INT and HUP. From then on no step starts, and the container
# of the step that runs is stopped, by the id in its cidfile: at once if
# Docker has written it, and every two seconds until the gate ends, since a
# step that has just started has no container yet. It does not depend on
# where the signal found the gate: one that lands between two steps, or
# before the gate waits for a step, interrupts no wait, and the step would
# otherwise run to its end (karyos#1401). The cidfile of a step is set
# before the gate looks whether it is stopped, so a step that starts is
# always the one the loop stops.
stop_gate() {
    stopped=1
    # A gate that is stopping has nothing to learn from a second signal,
    # and its loop must outlive one sent to the whole process group (as
    # timeout does): ignored here, before the loop starts, it is ignored
    # there from its first instruction.
    trap '' TERM INT HUP
    if [ -z "$stopper" ]; then
        : > "$logs/stopping"
        (
            while [ -e "$logs/stopping" ]; do
                if [ -n "$cidfile" ]; then
                    # A stop that keeps failing here is only a diagnostic:
                    # the last stop, in settle_stop, decides. Status 1 is
                    # a container with no id yet, not a failure.
                    result=0
                    karyos_container_stop "$cidfile" || result=$?
                    if [ "$result" = 2 ]; then
                        : > "$logs/stop-failed"
                    fi
                fi
                sleep 2
            done
        ) > /dev/null 2>&1 &
        stopper=$!
    fi
}

# Ends stop_gate's loop and stops the step's container once more: a
# signal sent to the whole group ends the step's own processes before its
# container, which the loop may not have seen yet. That last stop alone
# gives the result, in $stop_result: 0 stopped, gone, or never created; 2
# a stop that keeps failing (karyos_container_stop). An earlier failure of
# the loop is only said. Once per gate.
settle_stop() {
    if [ "$settled" = 1 ]; then
        return 0
    fi
    settled=1
    rm -f "$logs/stopping"
    if [ -n "$stopper" ]; then
        wait "$stopper" 2> /dev/null || true
    fi
    stop_result=0
    if [ -n "$cidfile" ]; then
        karyos_container_stop "$cidfile" > /dev/null 2>&1 || stop_result=$?
    fi
    if [ "$stop_result" = 1 ]; then
        stop_result=0
    fi
    if [ -e "$logs/stop-failed" ] && [ "$stop_result" = 0 ]; then
        echo "linux-gate: an earlier docker stop of the step's container failed; the last one stopped it" >&2
    fi
}

finish() {
    if [ "$stopped" = 1 ] && [ "$settled" != 1 ]; then
        # Stopped after the verdict, or before one could be said.
        settle_stop
        if [ "$stop_result" = 2 ]; then
            echo "linux-gate: STOP FAILED: docker could not stop the container of the step that ran ($(cat "$cidfile" 2> /dev/null)); it may still run" >&2
            gate_status=1
        fi
    fi
    rm -rf "$logs"
    if [ "$clean" = 1 ]; then
        karyos_target_volume_clean "$target" "$root" || gate_status=1
    fi
    exit "$gate_status"
}
trap finish EXIT
trap stop_gate TERM INT HUP

before="$(tree_state)"
if ! tree_clean "$before" && [ "$allow_dirty" != 1 ]; then
    echo "linux-gate: $before" >&2
    echo "linux-gate: REFUSED, $not_a_gate: a gate is of a head, and this tree has changed or untracked files, no head, or a state that could not be read. Commit first, or pass --allow-dirty for a development run" >&2
    gate_status=2
    exit 2
fi
echo "linux-gate: $before; steps:$run"
summary="$logs/summary"
: > "$summary"
failures=""
stopped_step=""
for name in $run; do
    # Before the look at $stopped: see stop_gate.
    cidfile="$logs/$name.cid"
    if [ "$stopped" = 1 ]; then
        echo "linux-gate: stopped before step $name" | tee -a "$summary"
        break
    fi
    step_table "$name"
    log="$logs/$name.log"
    echo "linux-gate: == $name: ${step_env[*]:-} scripts/linux-test.sh ${step_args[*]}"
    started="$(date +%s)"
    (
        set +e
        env KARYOS_LINUX_NAME="$container" KARYOS_LINUX_CIDFILE="$cidfile" ${step_env[@]+"${step_env[@]}"} \
            "$root/scripts/linux-test.sh" "${step_args[@]}" 2>&1 | tee "$log"
        ran=("${PIPESTATUS[@]}")
        # The status of the log's writer, beside the run's. If it cannot
        # be recorded the step fails by that alone.
        if ! echo "${ran[1]}" > "$log.written"; then
            exit 125
        fi
        exit "${ran[0]}"
    ) &
    pid=$!
    # A signal ends the wait with the step still running: the gate waits
    # again until the step itself has ended, which for a stopped gate is
    # when stop_gate's loop has stopped its container.
    while :; do
        status=0
        wait "$pid" 2> /dev/null || status=$?
        if kill -0 "$pid" 2> /dev/null; then
            continue
        fi
        break
    done
    if [ "$stopped" = 1 ]; then
        # Said once the last stop has answered, after the loop.
        stopped_step="$name"
        break
    fi
    # Empty or unreadable when the step could not record it: judge takes
    # neither for 0.
    written="$(cat "$log.written" 2> /dev/null || true)"
    # The step's verdict now, and again in the summary.
    if verdict="$(judge "$name" "$log" "$status" "$(($(date +%s) - started))" "$written")"; then
        :
    else
        failures="$failures $name"
    fi
    printf '%s\n' "$verdict" | tee -a "$summary"
done

# One result for a stopped gate, from the last stop of its step's container.
if [ "$stopped" = 1 ]; then
    settle_stop
    if [ -n "$stopped_step" ]; then
        if [ "$stop_result" = 2 ]; then
            echo "linux-gate: step $stopped_step: its container could not be stopped (docker stop failed); it may still run" | tee -a "$summary"
        else
            echo "linux-gate: stopped in step $stopped_step" | tee -a "$summary"
        fi
    fi
fi
after="$(tree_state)"
echo "linux-gate: ================================================================"
echo "linux-gate: before: $before"
echo "linux-gate: after:  $after"
echo "linux-gate: host $(uname -n), $(uname -sr) $(uname -m), image ${KARYOS_LINUX_IMAGE:-rust:1.99}"
cat "$summary"
# One clean head, before and after: anything else is not a gate result,
# and the last line says so in words.
dirty=""
if ! tree_clean "$before" || [ "$after" != "$before" ]; then
    dirty=1
fi
if [ "$stopped" = 1 ]; then
    # Stopped while the summary was written: its last stop answers now.
    settle_stop
    if [ "$stop_result" = 2 ]; then
        echo "linux-gate: STOP FAILED: no verdict, and docker could not stop the step's container"
        gate_status=1
    else
        echo "linux-gate: STOPPED: no verdict"
        gate_status=143
    fi
elif [ -n "$failures" ]; then
    if [ -n "$dirty" ]; then
        echo "linux-gate: FAILED, $not_a_gate:$failures"
    else
        echo "linux-gate: FAILED:$failures"
    fi
    gate_status=1
elif [ -n "$dirty" ]; then
    echo "linux-gate: PASSED, $not_a_gate:$run"
    if [ "$allow_dirty" = 1 ]; then
        gate_status=0
    else
        gate_status=3
    fi
else
    echo "linux-gate: PASSED:$run"
    gate_status=0
fi
