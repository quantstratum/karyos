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
# fails when its run failed, and when no test of one of the families that
# container cannot run (io_uring, xdp, etf) said that it did not run: its
# lines are no longer written.
#
# The table holds the seven steps, each with exactly the environment, the
# arguments and the floor written here: a step asks for nothing wider than
# its row, and the `workspace` step is the workspace run of every Linux
# gate before this script, argument for argument. A step the table does
# not hold is refused, and so is a start with one of the table's variables
# set, also to nothing.
#
# The gate's own run, on a copy of it beside a scripts/linux-test.sh and
# with a docker, a git and a tee of this check before the real ones, so
# that nothing of Docker runs: a step whose run fails is refused with its
# status, a step whose log's writer fails is refused, so is one that
# cannot record that writer's status, and the same step with its log
# written whole passes; a tree with changed or untracked files, with no
# head or with a state git cannot read, is refused at the start, and with --allow-dirty, or where the tree
# changed during the run, the last line says DIRTY TREE: not a gate
# result, with status 3 without the flag; on a tree of a real git whose
# checkout hides untracked files, an untracked file is still counted; a gate stopped
# while a step runs stops that step's container, starts no further step
# and ends with status 143 and no verdict; and a gate stopped before its
# first step, where no wait is there to be interrupted, starts none.
#
# The tests' side of the contract, read from the sources: every line a test
# writes starts `KARYOS-SKIP <family>: <test>: `, no test says that it
# skipped through `eprintln!`, which libtest keeps to itself for a test
# that passes, and none writes the `SKIPPED ...` line of before, which the
# gate does not count.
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

# says_not WHAT TEXT: the verdict does not hold TEXT.
says_not() {
    if grep -qF -- "$2" "$work/out"; then
        fail "$1: the verdict says \"$2\""
    fi
}

# holds STEP ENVIRONMENT ARGUMENTS FLOOR: the step's row of the table,
# whole: a row asks Docker for nothing but this.
holds() {
    controls=$((controls + 1))
    if [ "$(row "$1" "environment: ")" != "environment: $2" ]; then
        fail "$1: its environment is not \"$2\" but \"$(row "$1" "environment: ")\""
    fi
    if [ "$(row "$1" "cargo test ")" != "cargo test $3" ]; then
        fail "$1: its arguments are not \"$3\" but \"$(row "$1" "cargo test ")\""
    fi
    if [ "$(floor_of "$1")" != "$4" ]; then
        fail "$1: its floor is not $4 but $(floor_of "$1")"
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
holds workspace none "--workspace --all-features --locked --no-fail-fast" 0
holds uring-narrow "KARYOS_URING_REQUIRED=1 KARYOS_LINUX_SECCOMP=ci/seccomp/io-uring.json" \
    "-p karyos-io --all-features --locked uring -- --skip a_denying_seccomp_profile_is_reported_as_denied" 59
holds uring-denied "KARYOS_URING_EXPECT_DENIED=1" \
    "-p karyos-io --all-features --locked a_denying_seccomp_profile_is_reported_as_denied" 1
holds xdp-narrow "KARYOS_XDP_REQUIRED=1 KARYOS_LINUX_CAPS=BPF,NET_ADMIN,PERFMON" \
    "-p karyos-io --all-features --locked xdp -- --skip a_missing_privilege_is_reported_as_denied" 29
holds xdp-denied "KARYOS_XDP_EXPECT_DENIED=1" \
    "-p karyos-io --all-features --locked a_missing_privilege_is_reported_as_denied" 1
holds etf "KARYOS_ETF_REQUIRED=1 KARYOS_LINUX_CAPS=NET_ADMIN" "-p karyos-io --all-features --locked etf" 17
holds immutable "KARYOS_LINUX_CAPS=LINUX_IMMUTABLE" \
    "-p karyos-archive --all-features --locked --lib -- --ignored immutable" 2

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
    echo "KARYOS-SKIP xdp: xdp::tests::e: XDP load denied by this environment"
    result 300 0 6
    result 12000 0 71
} > "$work/log"
passes "the workspace step with tests that did not run" workspace 0
says "the workspace step with tests that did not run" "12300 passed, 0 failed, 77 ignored, 5 skipped (etf 2, host 1, io_uring 1, xdp 1)"
says "the workspace step with tests that did not run" "5 tests of the workspace run did not run in the default container"
# A family the default container cannot run, with no line.
for family in io_uring xdp etf; do
    {
        for other in io_uring xdp etf host; do
            if [ "$other" != "$family" ]; then
                echo "KARYOS-SKIP $other: a::test: it cannot run here"
            fi
        done
        result 300
    } > "$work/log"
    refuses "the workspace step with no $family test that says it did not run" workspace 0
    says "the workspace step with no $family test that says it did not run" "no test said that it did not run for: $family;"
done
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
says "the workspace step with no test that says it did not run" "no test said that it did not run for: io_uring xdp etf;"

# What the gate refuses to start with; nothing is run.
controls=$((controls + 1))
status=0
"$gate" --only no-such-step > "$work/out" 2>&1 || status=$?
if [ "$status" != 2 ]; then
    fail "a step the table does not hold: status $status"
fi
says "a step the table does not hold" "no step named 'no-such-step'"
for name in KARYOS_LINUX_SECCOMP KARYOS_LINUX_CAPS KARYOS_URING_REQUIRED KARYOS_URING_EXPECT_DENIED \
    KARYOS_XDP_REQUIRED KARYOS_XDP_EXPECT_DENIED KARYOS_ETF_REQUIRED KARYOS_LINUX_CLEAN \
    KARYOS_LINUX_CIDFILE; do
    controls=$((controls + 1))
    status=0
    env "$name=1" "$gate" --only immutable > "$work/out" 2>&1 || status=$?
    if [ "$status" != 2 ]; then
        fail "a start with $name set: status $status"
    fi
    says "a start with $name set" "$name is set"
    # Set to nothing is set.
    controls=$((controls + 1))
    status=0
    env "$name=" "$gate" --only immutable > "$work/out" 2>&1 || status=$?
    if [ "$status" != 2 ]; then
        fail "a start with $name set to nothing: status $status"
    fi
    says "a start with $name set to nothing" "$name is set"
done

# The gate's own run, on a copy of it with a step, a docker, a git and a
# tee of this check. The step writes its container's id to the cidfile
# the gate gives it, as Docker does (later, where the control says so),
# records that id as started, has the gate stopped where the control says
# so, and ends when its container is stopped (or at once, or after 20
# seconds), with the status and the change to the tree the control names.
# The docker records what it was asked to stop. The git answers for a tree
# with one head, clean unless the control says otherwise.
stub="$work/stub"
mkdir -p "$stub/tree/scripts" "$stub/bin" "$stub/git"
cp "$gate" "$here/linux-target-volume.sh" "$here/container-id.sh" "$stub/tree/scripts/"
cat > "$stub/tree/scripts/linux-test.sh" << 'EOF'
#!/usr/bin/env bash
id="$(printf '%064d' "$(printf '%s' "$KARYOS_LINUX_CIDFILE" | cksum | cut -d ' ' -f 1)")"
echo "$id" >> "$STUB/started"
if [ -z "${STUB_ID_LATE:-}" ]; then
    echo "$id" > "$KARYOS_LINUX_CIDFILE"
fi
if [ -n "${STUB_STEP_STOPS_GATE:-}" ]; then
    kill -TERM "$(cat "$STUB/gate.pid")"
fi
if [ -n "${STUB_ID_LATE:-}" ]; then
    # After the gate's first try to stop the container, which finds no id.
    sleep 3
    echo "$id" > "$KARYOS_LINUX_CIDFILE"
fi
n=0
while [ -z "${STUB_STEP_ENDS:-}" ] && [ ! -e "$STUB/stopped" ] && [ "$n" -lt "${STUB_STEP_TICKS:-100}" ]; do
    sleep 0.2
    n=$((n + 1))
done
# How it ended: by the stop of its container, or by itself.
if [ -e "$STUB/stopped" ]; then
    echo stopped > "$STUB/ended"
else
    echo alone > "$STUB/ended"
fi
if [ -n "${STUB_STEP_CHANGES_THE_TREE:-}" ]; then
    echo " M crates/a/src/lib.rs" > "$STUB/porcelain"
fi
echo "test result: ok. 99 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s"
exit "${STUB_STEP_STATUS:-0}"
EOF
cat > "$stub/bin/git" << 'EOF'
#!/usr/bin/env bash
case "$*" in
    *"rev-parse HEAD")
        if [ -n "${STUB_NO_HEAD:-}" ]; then
            exit 128
        fi
        echo 0123456789abcdef0123456789abcdef01234567
        ;;
    *"status --porcelain"*)
        # Where the control says so, the gate is stopped once its steps
        # have run, while it reads the tree for its verdict.
        if [ -n "${STUB_GIT_STOPS_GATE:-}" ] && [ -e "$STUB/ended" ] && [ ! -e "$STUB/git-stopped" ]; then
            : > "$STUB/git-stopped"
            kill -TERM "$(cat "$STUB/gate.pid")"
        fi
        if [ -n "${STUB_NO_STATUS:-}" ]; then
            exit 128
        fi
        if [ -n "${STUB_UNTRACKED:-}" ]; then
            echo "?? notes.txt"
        fi
        if [ -e "$STUB/porcelain" ]; then
            cat "$STUB/porcelain"
        fi
        ;;
esac
EOF
cat > "$stub/bin/docker" << 'EOF'
#!/usr/bin/env bash
# Where the control says so, a stop that fails on a container that runs:
# always, until its step has ended, or once it has.
if [ "${1:-}" = stop ]; then
    fails=""
    case "${STUB_STOP_FAILS:-}" in
        '') ;;
        until-end) [ -e "$STUB/ended" ] || fails=1 ;;
        after-end) [ ! -e "$STUB/ended" ] || fails=1 ;;
        *) fails=1 ;;
    esac
    if [ -n "$fails" ]; then
        echo "${2:-}" >> "$STUB/stop-tries"
        exit 1
    fi
    echo "${2:-}" >> "$STUB/stopped"
fi
if [ "${1:-} ${2:-}" = "container inspect" ]; then
    echo true
fi
exit 0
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
# any step, and then answers as the other does.
cat > "$stub/git/git" << 'EOF'
#!/usr/bin/env bash
kill -TERM "$(cat "$STUB/gate.pid")"
exec "$STUB/bin/git" "$@"
EOF
chmod +x "$stub/tree/scripts/linux-test.sh" "$stub/bin/docker" "$stub/bin/tee" "$stub/bin/git" "$stub/git/git"

# stub_gate PATH-PREFIX [NAME=VALUE]...: the run of two steps of the copy
# in $stub_tree, with the options of $stub_options before them, its output
# in $work/out and its status in $status. The gate's pid is written before
# the gate starts.
stub_options=""
stub_tree="$stub/tree"
stub_gate() {
    local path="$1"
    shift
    rm -f "$stub/started" "$stub/stopped" "$stub/stop-tries" "$stub/ended" "$stub/gate.pid" "$stub/porcelain" "$stub/git-stopped"
    status=0
    (
        unset KARYOS_LINUX_NAME KARYOS_LINUX_TARGET KARYOS_LINUX_PLATFORM GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
        # shellcheck disable=SC2016 # expanded by the shell it starts
        # shellcheck disable=SC2086 # one option, or none
        env STUB="$stub" PATH="$path:$PATH" "$@" sh -c 'echo $$ > "$STUB/gate.pid"; exec "$0" "$@"' \
            "$stub_tree/scripts/linux-gate.sh" $stub_options --only uring-denied --only xdp-denied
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

says_not "the copy's run of two steps that pass" "DIRTY TREE"

controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_ENDS=1 STUB_STEP_STATUS=101
if [ "$status" != 1 ]; then
    fail "a step whose run fails: status $status"
fi
says "a step whose run fails" "FAILED exit 101, 99 passed"
says "a step whose run fails" "its run ended with status 101"
says "a step whose run fails" "linux-gate: FAILED: uring-denied xdp-denied"

# A gate is of a head: a tree with a changed or an untracked file, with no
# head, or whose state git cannot read though its head resolves, is
# refused before any step.
for tree in STUB_UNTRACKED STUB_NO_HEAD STUB_NO_STATUS; do
    controls=$((controls + 1))
    stub_gate "$stub/bin" STUB_STEP_ENDS=1 "$tree=1"
    if [ "$status" != 2 ]; then
        fail "a start on a tree that is not one clean head ($tree): status $status"
    fi
    says "a start on a tree that is not one clean head ($tree)" "linux-gate: REFUSED, DIRTY TREE: not a gate result"
    if [ -e "$stub/started" ]; then
        fail "a start on a tree that is not one clean head ($tree): it started a step"
    fi
done
# A development run of it: the steps' status, and the words.
controls=$((controls + 1))
stub_options=--allow-dirty
stub_gate "$stub/bin" STUB_STEP_ENDS=1 STUB_UNTRACKED=1
stub_options=""
if [ "$status" != 0 ]; then
    fail "a development run on a tree with an untracked file: status $status"
fi
says "a development run on a tree with an untracked file" "linux-gate: PASSED, DIRTY TREE: not a gate result: uring-denied xdp-denied"
says_not "a development run on a tree with an untracked file" "linux-gate: PASSED: "
# A tree that changed while the gate ran: no gate result, status 3.
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_ENDS=1 STUB_STEP_CHANGES_THE_TREE=1
if [ "$status" != 3 ]; then
    fail "a tree that changed during the run: status $status"
fi
says "a tree that changed during the run" "linux-gate: PASSED, DIRTY TREE: not a gate result: uring-denied xdp-denied"
says_not "a tree that changed during the run" "linux-gate: PASSED: "
# The same with a step that failed: the steps' failure, and the words.
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_ENDS=1 STUB_STEP_CHANGES_THE_TREE=1 STUB_STEP_STATUS=101
if [ "$status" != 1 ]; then
    fail "a failed step on a tree that changed during the run: status $status"
fi
says "a failed step on a tree that changed during the run" "linux-gate: FAILED, DIRTY TREE: not a gate result: uring-denied xdp-denied"

# The same on a tree of a real git, whose checkout hides untracked files
# from a plain status (status.showUntrackedFiles=no): the gate asks for
# them by name, so the clean tree passes and one untracked file is
# counted and refused.
repo="$stub/repo"
mkdir -p "$repo/scripts" "$stub/nogit"
cp "$stub/tree/scripts/linux-gate.sh" "$stub/tree/scripts/linux-test.sh" "$stub/tree/scripts/linux-target-volume.sh" \
    "$stub/tree/scripts/container-id.sh" "$repo/scripts/"
cp "$stub/bin/docker" "$stub/bin/tee" "$stub/nogit/"
if ! (
    unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
    cd "$repo"
    git init -q .
    git add scripts
    git -c user.name=selftest -c user.email=selftest@example.invalid -c commit.gpgsign=false commit -q -m tree
    git config status.showUntrackedFiles no
) > "$work/out" 2>&1; then
    fail "the tree of a real git could not be made"
fi
stub_tree="$repo"
controls=$((controls + 1))
stub_gate "$stub/nogit" STUB_STEP_ENDS=1
if [ "$status" != 0 ]; then
    fail "a clean tree of a real git: status $status"
fi
says "a clean tree of a real git" ", 0 changed, 0 untracked; steps: uring-denied xdp-denied"
says "a clean tree of a real git" "linux-gate: PASSED: uring-denied xdp-denied"
controls=$((controls + 1))
: > "$repo/notes.txt"
stub_gate "$stub/nogit" STUB_STEP_ENDS=1
if [ "$status" != 2 ]; then
    fail "an untracked file in a checkout that hides untracked files: status $status"
fi
says "an untracked file in a checkout that hides untracked files" ", 0 changed, 1 untracked"
says "an untracked file in a checkout that hides untracked files" "linux-gate: REFUSED, DIRTY TREE: not a gate result"
stub_tree="$stub/tree"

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
    fail "a gate stopped while a step runs: the step's container was not the one stopped, by its id"
fi
# The step ended because its container was stopped while it ran, not by
# itself with the stop coming after it.
if [ "$(cat "$stub/ended")" != stopped ]; then
    fail "a gate stopped while a step runs: the step ran to its own end"
fi

# Stopped before Docker wrote the container's id: the gate tries again
# until the id is there, and stops the container by it.
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_STOPS_GATE=1 STUB_ID_LATE=1
if [ "$status" != 143 ]; then
    fail "a gate stopped before its step's container has an id: status $status"
fi
says "a gate stopped before its step's container has an id" "linux-gate: STOPPED: no verdict"
if [ ! -s "$stub/stopped" ] || [ "$(sort -u "$stub/stopped")" != "$(cat "$stub/started")" ]; then
    fail "a gate stopped before its step's container has an id: the container was not stopped by its id once written"
fi
if [ "$(cat "$stub/ended")" != stopped ]; then
    fail "a gate stopped before its step's container has an id: the step ran to its own end"
fi

# Stopped, and Docker cannot stop the step's container: the gate says so,
# never reports the step as stopped, and its status is not a stop's.
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_STOPS_GATE=1 STUB_STOP_FAILS=1 STUB_STEP_TICKS=25
if [ "$status" != 1 ]; then
    fail "a gate whose step's container cannot be stopped: status $status"
fi
says "a gate whose step's container cannot be stopped" "its container could not be stopped (docker stop failed)"
says "a gate whose step's container cannot be stopped" "linux-gate: STOP FAILED: no verdict"
if grep -q "STOPPED: no verdict\|stopped in step" "$work/out"; then
    fail "a gate whose step's container cannot be stopped: it reports the step as stopped"
fi
if [ ! -s "$stub/stop-tries" ] || [ "$(sort -u "$stub/stop-tries")" != "$(cat "$stub/started")" ]; then
    fail "a gate whose step's container cannot be stopped: it did not try to stop that container by its id"
fi

# One result, from the last stop. Stops that fail while the step runs and
# a last one that stops its container: a stopped gate (143), the failure
# only said. A stop that stops the container and a last one that keeps
# failing: STOP FAILED (1), never STOPPED before it.
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_STOPS_GATE=1 STUB_STOP_FAILS=until-end STUB_STEP_TICKS=25
if [ "$status" != 143 ]; then
    fail "a gate whose last stop succeeds after failed ones: status $status"
fi
says "a gate whose last stop succeeds after failed ones" "linux-gate: STOPPED: no verdict"
says "a gate whose last stop succeeds after failed ones" "an earlier docker stop of the step's container failed; the last one stopped it"
if grep -q "STOP FAILED\|could not be stopped" "$work/out"; then
    fail "a gate whose last stop succeeds after failed ones: it reports a failed stop"
fi
if [ ! -s "$stub/stop-tries" ] || [ "$(sort -u "$stub/stopped")" != "$(cat "$stub/started")" ]; then
    fail "a gate whose last stop succeeds after failed ones: its stops were not by the step's id"
fi
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_STOPS_GATE=1 STUB_STOP_FAILS=after-end
if [ "$status" != 1 ]; then
    fail "a gate whose last stop fails after one that stopped: status $status"
fi
says "a gate whose last stop fails after one that stopped" "linux-gate: STOP FAILED: no verdict"
if grep -q "STOPPED: no verdict\|stopped in step" "$work/out"; then
    fail "a gate whose last stop fails after one that stopped: it reports the step as stopped"
fi
if [ "$(grep -c "STOP FAILED" "$work/out")" != 1 ]; then
    fail "a gate whose last stop fails after one that stopped: not one result ($(grep -c "STOP FAILED" "$work/out") STOP FAILED lines)"
fi
# Stopped after its last step, while it reads the tree for its verdict:
# the verdict waits for the last stop, and is the only result.
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_ENDS=1 STUB_GIT_STOPS_GATE=1 STUB_STOP_FAILS=1
if [ "$status" != 1 ]; then
    fail "a gate stopped while it reads the tree, whose last stop fails: status $status"
fi
says "a gate stopped while it reads the tree, whose last stop fails" "linux-gate: STOP FAILED: no verdict"
if grep -q "STOPPED: no verdict" "$work/out" || [ "$(grep -c "STOP FAILED" "$work/out")" != 1 ]; then
    fail "a gate stopped while it reads the tree, whose last stop fails: not one result"
fi
# A stop before the container has an id is no failure to report.
controls=$((controls + 1))
stub_gate "$stub/bin" STUB_STEP_STOPS_GATE=1 STUB_ID_LATE=1
says_not "a gate stopped before its step's container has an id" "an earlier docker stop"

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
# The form before this one, which the gate does not count.
controls=$((controls + 1))
older="$(grep -rnE --include='*.rs' '"SKIPPED[ :]' "$root/crates" || true)"
if [ -n "$older" ]; then
    fail "a test says that it skipped in a line that is not KARYOS-SKIP: $older"
fi

echo "linux-gate-selftest: ok ($controls controls)"
