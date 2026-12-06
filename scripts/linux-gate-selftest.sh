#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of scripts/linux-gate.sh (karyos#1401), without Docker: the
# rules by which the gate judges a step, on logs written here, through its
# `--judge` mode, which runs nothing.
#
# A step that is given what its tests need (every step but `workspace`)
# passes when its run ended with status 0, at least its floor of tests
# passed and none said that it did not run. It fails, and says why, when
# its log was not written whole or the status of the log's writer was not
# recorded (an empty one is not 0), when its run failed, when one test fewer than its floor passed (the passes of
# every test binary of the step are added), and when a test printed a
# KARYOS-SKIP line, also where libtest wrote the test's name before the
# line. A failure names what the step needs from the host and repeats the
# skip lines.
#
# The `workspace` step passes with tests that did not run, since it is the
# default container, and counts them by family, a line said twice once; it
# fails when its run failed, and when no test said that it did not run:
# that container cannot run them, so the lines are no longer written.
#
# The table holds the seven steps, and the `workspace` step is the
# workspace run of every Linux gate before this script, argument for
# argument. A step the table does not hold is refused, and so is a start
# with one of the table's variables set.
#
# The gate's own run, on a copy of it beside a scripts/linux-test.sh and
# with a docker, a git and a tee of this check before the real ones, so
# that nothing of Docker runs: a step whose log's writer fails is refused,
# so is one that cannot record that writer's status, and the same step
# with its log written whole passes; a gate stopped
# while a step runs stops that step's container, starts no further step
# and ends with status 143 and no verdict; and a gate stopped before its
# first step, where no wait is there to be interrupted, starts none.
#
# The tests' side of the contract, read from the sources: every line a test
# writes starts `KARYOS-SKIP <family>: <test>: `, and no test says that it
# skipped through `eprintln!`, which libtest keeps to itself for a test
# that passes.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
gate="$here/linux-gate.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
controls=0

fail() {
    echo "linux-gate-selftest: $1" >&2
    if [ -f "$work/out" ]; then
        cat "$work/out" >&2
    fi
    exit 1
}

# result PASSED [FAILED [IGNORED]]: one "test result:" line, as libtest
# writes it.
result() {
    local word=ok
    if [ "${2:-0}" != 0 ]; then
        word=FAILED
    fi
    echo "test result: $word. $1 passed; ${2:-0} failed; ${3:-0} ignored; 0 measured; 280 filtered out; finished in 0.05s"
}

# passes WHAT STEP STATUS: the gate accepts $work/log for the step.
passes() {
    controls=$((controls + 1))
    if ! "$gate" --judge "$2" "$work/log" "$3" > "$work/out" 2>&1; then
        fail "$1: refused"
    fi
}

# refuses WHAT STEP STATUS: the gate fails the step on $work/log.
refuses() {
    controls=$((controls + 1))
    if "$gate" --judge "$2" "$work/log" "$3" > "$work/out" 2>&1; then
        fail "$1: accepted"
    fi
}

# says WHAT TEXT: the verdict holds TEXT.
says() {
    if ! grep -qF -- "$2" "$work/out"; then
        fail "$1: the verdict does not say \"$2\""
    fi
}

# row STEP KEY: the line of the step's entry in the table that starts with
# KEY. The table is read whole from a file: a reader that stopped early
# would end the gate's `--list` on a closed pipe.
row() {
    awk -v step="$1" -v key="$2" '
        $0 == step { found = 1; next }
        /^[^ ]/ { found = 0 }
        found && index($0, "  " key) == 1 { print substr($0, 3) }
    ' "$work/table"
}

# The floor of a step, from the table.
floor_of() {
    row "$1" "floor: " | sed 's/^floor: //'
}

"$gate" --list > "$work/table"
controls=$((controls + 1))
listed="$(grep -v '^  ' "$work/table" | tr '\n' ' ')"
if [ "$listed" != "workspace uring-narrow uring-denied xdp-narrow xdp-denied etf immutable " ]; then
    fail "the table's steps are: $listed"
fi
controls=$((controls + 1))
if [ "$(row workspace "cargo test ")" != "cargo test --workspace --all-features --locked --no-fail-fast" ]; then
    fail "the workspace step is not the workspace run of the Linux gates before it"
fi
controls=$((controls + 1))
if [ "$(row workspace "environment: ")" != "environment: none" ]; then
    fail "the workspace step sets a variable"
fi

for step in uring-narrow uring-denied xdp-narrow xdp-denied etf immutable; do
    floor="$(floor_of "$step")"
    case "$floor" in
        '' | 0 | *[!0-9]*) fail "$step: its floor is '$floor'" ;;
    esac

    # At its floor, over two test binaries.
    {
        echo "kernel 7.0.0-44-generic x86_64 target volume karyos-linux-target-x-1"
        result $((floor - 1))
        result 1
        result 0
    } > "$work/log"
    passes "$step at its floor" "$step" 0
    says "$step at its floor" "$floor passed (floor $floor)"

    # One test fewer.
    {
        result $((floor - 1))
        result 0
    } > "$work/log"
    refuses "$step under its floor" "$step" 0
    says "$step under its floor" "fewer than its floor of $floor"
    says "$step under its floor" "$step needs "

    # Its run failed, with its floor of passes.
    {
        result "$floor" 1
    } > "$work/log"
    refuses "$step with a failed run" "$step" 101
    says "$step with a failed run" "its run ended with status 101"

    # Its floor of passes and a run that ended well, in a log that was not
    # written whole.
    {
        result "$floor"
    } > "$work/log"
    controls=$((controls + 1))
    if "$gate" --judge "$step" "$work/log" 0 141 > "$work/out" 2>&1; then
        fail "$step with a log not written whole: accepted"
    fi
    says "$step with a log not written whole" "its log was not written whole (its writer ended with status 141"

    # The same, with the status of the log's writer not recorded: empty,
    # or not a number. Only a status left out altogether is 0, as in the
    # controls above.
    for written in "" unknown "0 0"; do
        controls=$((controls + 1))
        if "$gate" --judge "$step" "$work/log" 0 "$written" > "$work/out" 2>&1; then
            fail "$step with the status '$written' for its log's writer: accepted"
        fi
        says "$step with the status '$written' for its log's writer" "the status of its log's writer was not recorded"
    done

    # A test that did not run, with its floor of passes.
    {
        echo "KARYOS-SKIP etf: sockets::etf::tests::a_test: veth unavailable: errno 1"
        result "$floor"
    } > "$work/log"
    refuses "$step with a test that did not run" "$step" 0
    says "$step with a test that did not run" "1 of its tests did not run"
    says "$step with a test that did not run" "veth unavailable: errno 1"
    says "$step with a test that did not run" "$step needs "

    # The same, where libtest wrote a test's name or its result before
    # the line.
    {
        echo "test uring::tx::tests::a ... KARYOS-SKIP io_uring: main: io_uring unavailable"
        echo "test uring::tx::tests::b ... okKARYOS-SKIP xdp: xdp::tests::c: XDP load denied"
        result "$floor"
    } > "$work/log"
    refuses "$step with skips behind other output" "$step" 0
    says "$step with skips behind other output" "2 of its tests did not run"
done

# The workspace step: tests that did not run are counted, not refused.
{
    echo "KARYOS-SKIP etf: sockets::etf::tests::a: veth unavailable: errno 1"
    echo "KARYOS-SKIP etf: sockets::etf::tests::b: veth unavailable: errno 1"
    echo "test x ... okKARYOS-SKIP io_uring: uring::tx::tests::kernel::c: io_uring unavailable"
    echo "KARYOS-SKIP host: net::subscribe::tests::d: no multicast: os error 19"
    echo "KARYOS-SKIP host: net::subscribe::tests::d: no multicast: os error 19"
    result 300 0 6
    result 12000 0 71
} > "$work/log"
passes "the workspace step with tests that did not run" workspace 0
says "the workspace step with tests that did not run" "12300 passed, 0 failed, 77 ignored, 4 skipped (etf 2, host 1, io_uring 1)"
says "the workspace step with tests that did not run" "4 tests of the workspace run did not run in the default container"
{
    result 300 2
} > "$work/log"
refuses "the workspace step with a failed run" workspace 101
says "the workspace step with a failed run" "its run ended with status 101"
says "the workspace step with a failed run" "300 passed, 2 failed"
{
    result 300
} > "$work/log"
refuses "the workspace step with no test that says it did not run" workspace 0
says "the workspace step with no test that says it did not run" "0 skipped"
says "the workspace step with no test that says it did not run" "the KARYOS-SKIP lines are no longer written"

# What the gate refuses to start with; nothing is run.
controls=$((controls + 1))
status=0
"$gate" --only no-such-step > "$work/out" 2>&1 || status=$?
if [ "$status" != 2 ]; then
    fail "a step the table does not hold: status $status"
fi
says "a step the table does not hold" "no step named 'no-such-step'"
for name in KARYOS_LINUX_SECCOMP KARYOS_LINUX_CAPS KARYOS_URING_REQUIRED KARYOS_URING_EXPECT_DENIED \
    KARYOS_XDP_REQUIRED KARYOS_XDP_EXPECT_DENIED KARYOS_ETF_REQUIRED KARYOS_LINUX_CLEAN; do
    controls=$((controls + 1))
    status=0
    env "$name=1" "$gate" --only immutable > "$work/out" 2>&1 || status=$?
    if [ "$status" != 2 ]; then
        fail "a start with $name set: status $status"
    fi
    says "a start with $name set" "$name is set"
done

# The gate's own run, on a copy of it with a step, a docker, a git and a
# tee of this check. The step records that it started, has the gate
# stopped where the control says so, and ends when its container is
# stopped (or at once, or after 20 seconds).
stub="$work/stub"
mkdir -p "$stub/tree/scripts" "$stub/bin" "$stub/git"
cp "$gate" "$here/linux-target-volume.sh" "$stub/tree/scripts/"
cat > "$stub/tree/scripts/linux-test.sh" << 'EOF'
#!/usr/bin/env bash
echo "$KARYOS_LINUX_NAME" >> "$STUB/started"
if [ -n "${STUB_STEP_STOPS_GATE:-}" ]; then
    kill -TERM "$(cat "$STUB/gate.pid")"
fi
n=0
while [ -z "${STUB_STEP_ENDS:-}" ] && [ ! -e "$STUB/stopped" ] && [ "$n" -lt 100 ]; do
    sleep 0.2
    n=$((n + 1))
done
# How it ended: by the stop of its container, or by itself.
if [ -e "$STUB/stopped" ]; then
    echo stopped > "$STUB/ended"
else
    echo alone > "$STUB/ended"
fi
echo "test result: ok. 99 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s"
EOF
cat > "$stub/bin/docker" << 'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = stop ]; then
    echo "${2:-}" >> "$STUB/stopped"
fi
EOF
# The writer of a step's log fails where the control says so, after it
# wrote the log, or leaves a directory where the gate records the writer's
# status, so that the status cannot be recorded; the gate's other uses of
# tee (-a) are the real one.
cat > "$stub/bin/tee" << EOF
#!/usr/bin/env bash
if [ -n "\${STUB_TEE_FAILS:-}" ] && [ "\${1:-}" != -a ]; then
    cat > "\$1"
    exit 1
fi
if [ -n "\${STUB_STATUS_UNWRITABLE:-}" ] && [ "\${1:-}" != -a ]; then
    cat > "\$1"
    mkdir "\$1.written"
    exit 0
fi
exec "$(command -v tee)" "\$@"
EOF
# A git that stops the gate when the gate first asks for its head, before
# any step.
cat > "$stub/git/git" << 'EOF'
#!/usr/bin/env bash
kill -TERM "$(cat "$STUB/gate.pid")"
exit 1
EOF
chmod +x "$stub/tree/scripts/linux-test.sh" "$stub/bin/docker" "$stub/bin/tee" "$stub/git/git"

# stub_gate PATH-PREFIX [NAME=VALUE]...: the copy's run of two steps, its
# output in $work/out and its status in $status. The gate's pid is written
# before the gate starts.
stub_gate() {
    local path="$1"
    shift
    rm -f "$stub/started" "$stub/stopped" "$stub/ended" "$stub/gate.pid"
    status=0
    (
        unset KARYOS_LINUX_NAME KARYOS_LINUX_TARGET KARYOS_LINUX_PLATFORM
        # shellcheck disable=SC2016 # expanded by the shell it starts
        env STUB="$stub" PATH="$path:$PATH" "$@" sh -c 'echo $$ > "$STUB/gate.pid"; exec "$0" "$@"' \
            "$stub/tree/scripts/linux-gate.sh" --only uring-denied --only xdp-denied
    ) > "$work/out" 2>&1 || status=$?
}

controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_ENDS=1
if [ "$status" != 0 ]; then
    fail "the copy's run of two steps that pass: status $status"
fi
says "the copy's run of two steps that pass" "linux-gate: PASSED: uring-denied xdp-denied"
if [ "$(wc -l < "$stub/started" | tr -d ' ')" != 2 ]; then
    fail "the copy's run of two steps that pass: not two steps started"
fi

controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_ENDS=1 STUB_TEE_FAILS=1
if [ "$status" != 1 ]; then
    fail "a step whose log's writer fails: status $status"
fi
says "a step whose log's writer fails" "its log was not written whole (its writer ended with status 1, its run with status 0)"
says "a step whose log's writer fails" "linux-gate: FAILED: uring-denied xdp-denied"

controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_ENDS=1 STUB_STATUS_UNWRITABLE=1
if [ "$status" != 1 ]; then
    fail "a step that cannot record its log writer's status: status $status"
fi
says "a step that cannot record its log writer's status" "FAILED exit 125, 99 passed"
says "a step that cannot record its log writer's status" "the status of its log's writer was not recorded (its run ended with status 125)"
says "a step that cannot record its log writer's status" "linux-gate: FAILED: uring-denied xdp-denied"

controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_STOPS_GATE=1
if [ "$status" != 143 ]; then
    fail "a gate stopped while a step runs: status $status"
fi
says "a gate stopped while a step runs" "linux-gate: stopped in step uring-denied"
says "a gate stopped while a step runs" "linux-gate: STOPPED: no verdict"
if [ "$(wc -l < "$stub/started" | tr -d ' ')" != 1 ]; then
    fail "a gate stopped while a step runs: it started another step"
fi
if [ ! -s "$stub/stopped" ] || [ "$(sort -u "$stub/stopped")" != "$(cat "$stub/started")" ]; then
    fail "a gate stopped while a step runs: the step's container was not the one stopped"
fi
# The step ended because its container was stopped while it ran, not by
# itself with the stop coming after it.
if [ "$(cat "$stub/ended")" != stopped ]; then
    fail "a gate stopped while a step runs: the step ran to its own end"
fi

controls=$((controls + 1))
stub_gate "$stub/git:$stub/bin"
if [ "$status" != 143 ]; then
    fail "a gate stopped before its first step: status $status"
fi
says "a gate stopped before its first step" "linux-gate: stopped before step uring-denied"
says "a gate stopped before its first step" "linux-gate: STOPPED: no verdict"
if [ -e "$stub/started" ]; then
    fail "a gate stopped before its first step: it started a step"
fi

# The tests' side: the line's form, and no skip said through eprintln!.
rm -f "$work/out"
controls=$((controls + 1))
writers="$(grep -rn --include='*.rs' 'KARYOS-SKIP' "$root/crates" | grep '"KARYOS-SKIP' || true)"
if [ -z "$writers" ]; then
    fail "no test writes a KARYOS-SKIP line"
fi
odd="$(printf '%s\n' "$writers" | grep -Ev '"KARYOS-SKIP (\{family\}|[a-z_]+): \{[a-z]*\}: ' || true)"
if [ -n "$odd" ]; then
    fail "a KARYOS-SKIP line of another form: $odd"
fi
controls=$((controls + 1))
quiet="$(grep -rnE --include='*.rs' 'eprintln!\([[:space:]]*"[^"]*([Ss]kip|SKIP)' "$root/crates" || true)"
if [ -n "$quiet" ]; then
    fail "a test says that it skipped through eprintln!, which libtest keeps to itself: $quiet"
fi

echo "linux-gate-selftest: ok ($controls controls)"
