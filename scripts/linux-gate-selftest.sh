#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of scripts/linux-gate.sh (karyos#1401), without Docker: the
# rules by which the gate judges a step, on logs written here, through its
# `--judge` mode, which runs nothing.
#
# A step that is given what its tests need (every step but `workspace`)
# passes when its run ended with status 0, at least its floor of tests
# passed and none said that it did not run. It fails, and says why, when
# its run failed, when one test fewer than its floor passed (the passes of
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
