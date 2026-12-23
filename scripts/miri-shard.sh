#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# karyos-sys's log buffer tests under Miri, in shards that CI runs as
# separate jobs (karyos#1518).
#
#   scripts/miri-shard.sh run <shard> <shards>   one shard, from 1
#   scripts/miri-shard.sh rest                   every other library test
#   scripts/miri-shard.sh check <shards>         the parts cover every test
#
# A shard takes every <shards>th name of the sorted test list, so a new test
# is in a shard without anyone naming it, and heavy neighbours (a test and
# its variants) are spread out. The list comes from the same Miri build that
# then runs, so the tests that Miri compiles out are not looked for.
#
# `check` builds the list natively. It fails unless every library test of
# karyos-sys is in exactly one part (a log buffer shard or `rest`), no part
# is empty, and the Miri matrix of .github/workflows/ci.yml has exactly the
# parts of `make miri`. It checks what each part is given, not what runs: a
# test that Miri ignores or compiles out counts as given to its part, and
# only the `:=` line of MIRI_PARTS is read.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export LC_ALL=C
cargo="${CARGO:-cargo}"
filter="log_buffer::"
# What the shards leave out, for `rest` and for `check`.
rest_args=(--skip "$filter")

usage() {
    echo "usage: $0 run <shard> <shards> | rest | check <shards>" >&2
    exit 2
}

number() {
    [[ "$1" =~ ^[1-9][0-9]*$ ]] || usage
}

# The names in a `--list` output, sorted.
names() {
    sed -n 's/: test$//p' | sort
}

# Shard $1 of $2 of the sorted names on stdin.
shard_of() {
    awk -v shard="$1" -v shards="$2" '(NR - 1) % shards == shard - 1'
}

run() {
    local shard="$1" shards="$2" list selected count
    if [ "$shard" -gt "$shards" ]; then
        usage
    fi
    local miri=("$cargo" "+${MIRI_TOOLCHAIN:?}" miri test -p karyos-sys --lib --locked)
    list="$("${miri[@]}" "$filter" -- --list | names)"
    selected=()
    while IFS= read -r name; do
        selected+=("$name")
    done < <(shard_of "$shard" "$shards" <<<"$list")
    count="${#selected[@]}"
    if [ -z "$list" ] || [ "$count" -eq 0 ]; then
        echo "miri-shard: shard $shard of $shards has no test" >&2
        exit 1
    fi
    echo "miri-shard: shard $shard of $shards, $count of $(wc -l <<<"$list" | tr -d ' ') tests"
    # Global: the trap runs after this function has returned.
    log="$(mktemp)"
    trap 'rm -f "$log"' EXIT
    "${miri[@]}" -- --exact "${selected[@]}" | tee "$log"
    # A name that matches nothing is not an error to the test harness.
    if ! grep -qx "running $count tests\{0,1\}" "$log"; then
        echo "miri-shard: the harness did not run the $count tests of the shard" >&2
        exit 1
    fi
}

rest() {
    "$cargo" "+${MIRI_TOOLCHAIN:?}" miri test -p karyos-sys --lib --locked -- "${rest_args[@]}"
}

check() {
    local shards="$1" all log_buffer rest parts wanted found part status=0
    local list=("$cargo" test -p karyos-sys --lib --locked)
    all="$("${list[@]}" -- --list | names)"
    log_buffer="$("${list[@]}" "$filter" -- --list | names)"
    rest="$("${list[@]}" -- "${rest_args[@]}" --list | names)"
    parts="$rest"
    for ((shard = 1; shard <= shards; shard++)); do
        part="$(shard_of "$shard" "$shards" <<<"$log_buffer")"
        if [ -z "$part" ]; then
            echo "miri-shard: shard $shard of $shards is empty" >&2
            status=1
        fi
        parts+=$'\n'"$part"
    done
    parts="$(sort <<<"$parts")"
    if [ -z "$all" ] || [ -z "$rest" ] || [ "$parts" != "$all" ]; then
        echo "miri-shard: tests in no part (<) or in more than one (>):" >&2
        diff <(echo "$all") <(echo "$parts") >&2 || true
        status=1
    fi
    # `make miri` with the shard targets expanded, against the CI matrix.
    wanted="$(sed -n 's/^MIRI_PARTS := //p' Makefile | tr ' ' '\n' | sort)"
    found="$(sed -n 's/^ *- part: \(miri-[a-z0-9-]*\)$/\1/p' .github/workflows/ci.yml | sort)"
    if [ -z "$wanted" ] || [ "$wanted" != "$found" ]; then
        echo "miri-shard: MIRI_PARTS of the Makefile (<) and the Miri matrix of ci.yml (>) differ:" >&2
        diff <(echo "$wanted") <(echo "$found") >&2 || true
        status=1
    fi
    for ((shard = 1; shard <= shards; shard++)); do
        if ! grep -qx "miri-sys-log-buffer-$shard" <<<"$wanted"; then
            echo "miri-shard: MIRI_PARTS lacks miri-sys-log-buffer-$shard" >&2
            status=1
        fi
    done
    if [ "$(grep -c '^miri-sys-log-buffer-' <<<"$wanted")" -ne "$shards" ]; then
        echo "miri-shard: MIRI_PARTS does not have $shards log buffer shards" >&2
        status=1
    fi
    if [ "$status" -eq 0 ]; then
        echo "miri-shard: $(wc -l <<<"$all" | tr -d ' ') tests, each in one of $shards log buffer shards ($(wc -l <<<"$log_buffer" | tr -d ' ')) or the rest"
    fi
    exit "$status"
}

case "${1:-}" in
run)
    [ "$#" -eq 3 ] || usage
    number "$2"
    number "$3"
    run "$2" "$3"
    ;;
rest)
    [ "$#" -eq 1 ] || usage
    rest
    ;;
check)
    [ "$#" -eq 2 ] || usage
    number "$2"
    check "$2"
    ;;
*) usage ;;
esac
