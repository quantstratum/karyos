#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of scripts/sim-arch-compare.sh (karyos#11), without Docker: the
# rules by which it tells a comparison that passed from legs that differ
# and from a comparison that was not made. It runs a copy of the script
# beside a scripts/linux-test.sh of this check, which prints what a leg's
# container would, with a uname, a docker and a sleep of this check before
# the real ones, so that nothing of Docker runs and any host can run it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
controls=0
mkdir -p "$work/tree/scripts" "$work/bin"
cp "$here/sim-arch-compare.sh" "$here/container-id.sh" "$work/tree/scripts/"

# A leg: its files in $LEGS are named after it. `hang` makes it wait to be
# stopped, as a container does.
cat >"$work/tree/scripts/linux-test.sh" <<'EOF'
#!/usr/bin/env bash
leg=native
[ "${KARYOS_LINUX_PLATFORM:-}" != linux/amd64 ] || leg=emulated
printf '%064d' 1 >"$KARYOS_LINUX_CIDFILE"
cat "$LEGS/$leg.out"
if [ -e "$LEGS/$leg.hang" ]; then
    while [ ! -e "$LEGS/stopped" ]; do sleep 1; done
fi
exit "$(cat "$LEGS/$leg.exit")"
EOF
cat >"$work/bin/uname" <<'EOF'
#!/bin/sh
if [ "$1" = -m ]; then echo aarch64; else echo Linux; fi
EOF
cat >"$work/bin/docker" <<'EOF'
#!/bin/sh
[ "$1" = stop ] && : >"$LEGS/stopped"
EOF
cat >"$work/bin/sleep" <<'EOF'
#!/bin/sh
exec /bin/sleep 0.05
EOF
chmod +x "$work/tree/scripts/linux-test.sh" "$work/bin/"*

export LEGS="$work/legs"

# leg NAME MACHINE EXIT [TEST OUTCOME]...: what the leg prints and returns;
# an empty machine is a container that never ran its shell.
leg() {
    local name="$1" machine="$2" status="$3"
    shift 3
    mkdir -p "$LEGS"
    {
        if [ -n "$machine" ]; then
            echo "kernel 7.0.0-test $machine target volume t"
        fi
        while [ $# -gt 0 ]; do
            echo "test $1 ... $2"
            shift 2
        done
    } >"$LEGS/$name.out"
    echo "$status" >"$LEGS/$name.exit"
}

# judged WHAT REQUIRED STATUS TEXT: the script ends with STATUS and its
# last line starts with TEXT.
judged() {
    local status=0 last
    controls=$((controls + 1))
    rm -f "$LEGS/stopped"
    PATH="$work/bin:$PATH" KARYOS_SIM_ARCH_REQUIRED="$2" \
        KARYOS_SIM_ARCH_TIMEOUT="${limit:-60}" KARYOS_SIM_ARCH_STOP_GRACE=60 \
        "$work/tree/scripts/sim-arch-compare.sh" >"$work/out" 2>&1 || status=$?
    last="$(tail -n 1 "$work/out")"
    if [ "$status" != "$3" ] || [ "${last#"$4"}" = "$last" ]; then
        echo "sim-arch-selftest: $1: exit $status, wanted $3 and \"$4\"" >&2
        cat "$work/out" >&2
        exit 1
    fi
}

leg native aarch64 0 steady ok mixed ok
leg emulated x86_64 0 mixed ok steady ok
judged 'the same outcomes in another order' 1 0 'comparison: passed (2 tests'

leg emulated x86_64 101 mixed FAILED steady ok
judged 'a test that fails only under emulation' '' 3 'comparison: LEGS DIFFER'
judged 'the same, required' 1 3 'comparison: LEGS DIFFER'

leg emulated x86_64 101
judged 'an emulated leg that ran and failed before its tests' '' 3 'comparison: LEGS DIFFER'

leg emulated x86_64 0 steady ok
judged 'a test missing under emulation' '' 3 'comparison: LEGS DIFFER'

leg emulated '' 255
judged 'an exec format error' '' 0 'comparison: NOT VERIFIED (emulation unavailable'
judged 'an exec format error where emulation is required' 1 4 'comparison: NOT VERIFIED (emulation unavailable'

leg emulated aarch64 0 steady ok mixed ok
judged 'an emulated leg that ran on arm64' 1 4 'comparison: NOT VERIFIED (emulation unavailable'

leg emulated x86_64 0 steady ok
: >"$LEGS/emulated.hang"
limit=0
judged 'an emulated leg past its limit' '' 0 'comparison: NOT VERIFIED (the emulated leg passed its time limit'
judged 'the same, required' 1 4 'comparison: NOT VERIFIED (the emulated leg passed its time limit'
if [ ! -e "$LEGS/stopped" ]; then
    echo 'sim-arch-selftest: the leg past its limit was not stopped' >&2
    exit 1
fi
limit=60
rm "$LEGS/emulated.hang"

leg native x86_64 0 steady ok
judged 'a native leg that ran on amd64' 1 4 'comparison: NOT VERIFIED (the native leg ran on x86_64'

leg native aarch64 0
leg emulated x86_64 0
judged 'legs without a test' 1 4 'comparison: NOT VERIFIED (no test ran'

leg native aarch64 101 steady FAILED
leg emulated x86_64 101 steady FAILED
judged 'a native leg that fails' 1 101 'comparison: NOT VERIFIED (the native leg failed'

echo "sim-arch-selftest: $controls controls passed"
