#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The evaluation workspace's gate (make raft-eval, in make pre-push):
# format, clippy with -D warnings and the tests, all --locked, with the
# protoc that raft-proto's build script runs pinned and reported
# (quantstratum-docs:
# karyos/reviews/dependency-admission-raft-candidates-evaluation.md,
# condition 5; karyos#678).
#
# With --miri-sim-mutex, runs the narrow Miri regression for
# tests/sim_mutex.rs using the root Makefile's pinned MIRI_TOOLCHAIN,
# default Miri, a fresh isolated target directory under build output,
# and exact verification of all ten lifecycle tests (karyos#1472).
# No arguments runs the full native gate; any unknown argument fails.
#
# protoc: $PROTOC when set (a path or a command on PATH); otherwise the
# prebuilt protoc 3.9.0 that the locked protobuf-build 0.14.1 package
# bundles for this host. raft-proto accepts only protoc 3.1 or later in
# 3.x, so a newer system protoc is never used. On macOS aarch64, which
# protobuf-build bundles no binary for, a native protoc 3.x is preferred:
# Homebrew's protobuf@21 (libprotoc 3.21), then a 3.x `protoc` on PATH;
# then the bundled x86_64 binary under Rosetta 2. With none of them the
# gate fails and says how to get one; it never skips (karyos#956 review).
set -euo pipefail

mode="full"
if [ "$#" -gt 0 ]; then
    if [ "$#" -eq 1 ] && [ "$1" = "--miri-sim-mutex" ]; then
        mode="miri-sim-mutex"
    else
        echo "raft-eval: unsupported argument(s): $*" >&2
        echo "usage: $0 [--miri-sim-mutex]" >&2
        exit 2
    fi
fi

here="$(cd "$(dirname "$0")" && pwd)"
cargo="${CARGO:-cargo}"
cd "$here"

cargo_cmd=("$cargo")
if [ "$mode" = "miri-sim-mutex" ]; then
    if [ -n "${MIRIFLAGS:-}" ]; then
        echo "raft-eval: MIRIFLAGS override is not permitted in --miri-sim-mutex (default Miri required)" >&2
        exit 1
    fi
    makefile="$here/../../Makefile"
    if [ ! -f "$makefile" ]; then
        echo "raft-eval: root Makefile not found at $makefile" >&2
        exit 1
    fi
    miri_toolchain="$(awk '/^MIRI_TOOLCHAIN[[:space:]]*\?=/ { sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]*$/, ""); print; exit }' "$makefile")"
    if [ -z "$miri_toolchain" ]; then
        echo "raft-eval: could not read MIRI_TOOLCHAIN from $makefile" >&2
        exit 1
    fi
    if [ -n "${MIRI_TOOLCHAIN:-}" ] && [ "$MIRI_TOOLCHAIN" != "$miri_toolchain" ]; then
        echo "raft-eval: MIRI_TOOLCHAIN=$MIRI_TOOLCHAIN does not match root Makefile ($miri_toolchain)" >&2
        exit 1
    fi
    cargo_cmd=("$cargo" "+$miri_toolchain")
fi

bundled_linux_x86_64=0
if [ -z "${PROTOC:-}" ]; then
    manifest="$("${cargo_cmd[@]}" metadata --format-version 1 --locked |
        python3 -I -c 'import json,sys; print(next(p["manifest_path"] for p in json.load(sys.stdin)["packages"] if p["name"] == "protobuf-build"))')"
    bin="$(dirname "$manifest")/bin"
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64)
            PROTOC="$bin/protoc-linux-x86_64"
            bundled_linux_x86_64=1
            ;;
        Linux/aarch64) PROTOC="$bin/protoc-linux-aarch_64" ;;
        Darwin/x86_64) PROTOC="$bin/protoc-osx-x86_64" ;;
        Darwin/arm64)
            PROTOC=""
            brew_prefix="$(brew --prefix 2>/dev/null || echo /opt/homebrew)"
            for candidate in "$brew_prefix/opt/protobuf@21/bin/protoc" \
                "$(command -v protoc || true)" "$bin/protoc-osx-x86_64"; do
                [ -n "$candidate" ] && [ -x "$candidate" ] || continue
                case "$("$candidate" --version 2>/dev/null || true)" in
                    "libprotoc 3."[1-9]*)
                        PROTOC="$candidate"
                        break
                        ;;
                esac
            done
            if [ -z "$PROTOC" ]; then
                echo "raft-eval: no usable protoc 3.x on this Apple Silicon host: install Homebrew's protobuf@21 (brew install protobuf@21) or Rosetta 2 (softwareupdate --install-rosetta), or set PROTOC to a protoc 3.1 or later in 3.x" >&2
                exit 1
            fi
            ;;
        *)
            echo "raft-eval: no bundled protoc for $(uname -s)/$(uname -m); set PROTOC to a protoc 3.x" >&2
            exit 1
            ;;
    esac
fi
# Resolved to an absolute executable, so the version probe, the
# checksum and protobuf-build all use the same file.
if [[ "$PROTOC" != */* ]]; then
    resolved="$(command -v "$PROTOC" || true)"
    if [ -z "$resolved" ]; then
        echo "raft-eval: protoc $PROTOC is not on PATH" >&2
        exit 1
    fi
    PROTOC="$resolved"
fi
if [ ! -f "$PROTOC" ] || [ ! -x "$PROTOC" ]; then
    echo "raft-eval: protoc at $PROTOC is not an executable file" >&2
    exit 1
fi
PROTOC="$(cd "$(dirname "$PROTOC")" && pwd)/$(basename "$PROTOC")"
export PROTOC
# Checked before anything runs: a protoc that cannot run, or is not 3.x,
# stops the gate (karyos#956 review).
if ! version="$("$PROTOC" --version 2>&1)"; then
    echo "raft-eval: protoc at $PROTOC cannot run: $version" >&2
    exit 1
fi
case "$version" in
    "libprotoc 3."[1-9]*) ;;
    *)
        echo "raft-eval: raft-proto needs protoc 3.1 or later in 3.x; $PROTOC is $version" >&2
        exit 1
        ;;
esac
# raft-proto's build script does not rerun when PROTOC changes, and any
# stamp kept beside its output can drift from it (a direct rebuild with
# another compiler leaves the stamp behind). So every run regenerates it:
# in full mode raft-proto is cleaned, in both profiles, before anything
# builds; in --miri-sim-mutex mode Miri runs in a fresh isolated target
# directory under build output. The provenance printed is the compiler
# this run hands to its build script (karyos#956 review).
protoc_sha256="$({ sha256sum "$PROTOC" 2>/dev/null || shasum -a 256 "$PROTOC"; } | cut -d' ' -f1)"
identity="$version $PROTOC $protoc_sha256"
if [ "$mode" = "miri-sim-mutex" ]; then
    if [ "$bundled_linux_x86_64" -eq 1 ]; then
        expected_version="libprotoc 3.9.0"
        expected_sha256="30c6f9b5c03fb4ad7c2f0ad2efa0297c1f4e349726b6c968a029a277e864d48e"
        if [ "$version" != "$expected_version" ] || [ "$protoc_sha256" != "$expected_sha256" ]; then
            echo "raft-eval: bundled Linux x86_64 protoc mismatch: got $version ($protoc_sha256), expected $expected_version ($expected_sha256)" >&2
            exit 1
        fi
    fi
else
    "$cargo" clean --locked -p raft-proto
    "$cargo" clean --locked --release -p raft-proto
fi
echo "raft-eval: $identity"

# No Tokio in the evaluation graph either (owner item 33: no measured run
# uses Tokio; karyos#690).
# The tree is captured first, so a failure to produce it stops the gate,
# and the search reads a finished string (no pipe for grep to close early;
# karyos#959 review).
graph="$("${cargo_cmd[@]}" tree --locked --target all -e normal,build,dev --prefix none)"
if grep -Eq '^tokio(-[a-z-]+)? ' <<<"$graph"; then
    echo "raft-eval: Tokio is in the evaluation graph" >&2
    exit 1
fi

if [ "$mode" = "miri-sim-mutex" ]; then
    base_target_dir="${CARGO_TARGET_DIR:-$here/target}"
    mkdir -p "$base_target_dir"
    base_target_dir="$(cd "$base_target_dir" && pwd)"
    miri_target_dir="$(mktemp -d "$base_target_dir/miri-sim-mutex.XXXXXX")"
    output="$(mktemp)"
    trap 'rm -rf "$miri_target_dir" "$output"' EXIT

    status=0
    CARGO_TARGET_DIR="$miri_target_dir" "${cargo_cmd[@]}" miri test --locked --test sim_mutex 2>&1 | tee "$output" || status=$?
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi

    python3 -I - "$output" <<'PY'
import re
import sys

expected = {
    "sim_mutex_and_guards_satisfy_send_and_sync_bounds",
    "lock_owned_sole_owner_normal_drop_drops_value_once",
    "lock_owned_sole_owner_unwind_drops_value_once",
    "cancelled_pending_waiter_allows_subsequent_reacquire",
    "cancelled_woken_waiter_hands_off_progress_to_another_waiter",
    "lock_owned_transfers_and_releases_across_threads",
    "lock_owned_sole_owner_transfers_across_threads_and_drops_value_once",
    "cancelled_pending_waiter_as_last_outside_owner_drops_value_once",
    "cancelled_woken_waiter_as_last_outside_owner_drops_value_once",
    "trait_borrowed_lock_mutates_and_releases_through_generic_caller",
}

ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
running_re = re.compile(r"^running (\d+) tests?$")
test_re = re.compile(r"^test ([A-Za-z0-9_:]+) \.\.\. (.+)$")
summary_re = re.compile(
    r"^test result: ([^.]+)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;"
)

with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    lines = [ansi_re.sub("", line).rstrip("\r\n") for line in fh]

running_counts = []
summaries = []
seen = {}
errors = []

for line in lines:
    m = running_re.match(line)
    if m:
        running_counts.append(int(m.group(1)))
        continue
    m = test_re.match(line)
    if m:
        name, outcome = m.group(1), m.group(2).strip()
        if name in seen:
            errors.append(f"duplicate test result for {name}")
        seen[name] = outcome
        continue
    m = summary_re.match(line)
    if m:
        summaries.append(
            (
                m.group(1).strip(),
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)),
                int(m.group(5)),
                int(m.group(6)),
            )
        )

if running_counts != [len(expected)]:
    errors.append(f"expected single 'running {len(expected)} tests' header, got {running_counts}")

if summaries != [("ok", len(expected), 0, 0, 0, 0)]:
    errors.append(
        f"expected single ok summary with {len(expected)} passed and 0 failed/ignored/measured/filtered, got {summaries}"
    )

non_ok = {k: v for k, v in seen.items() if v != "ok"}
if non_ok:
    errors.append(f"non-passing test outcomes: {sorted(non_ok.items())}")

missing = sorted(expected - set(seen))
unexpected = sorted(set(seen) - expected)
if missing:
    errors.append(f"missing expected tests: {missing}")
if unexpected:
    errors.append(f"unexpected tests: {unexpected}")

if errors:
    for err in errors:
        print(f"raft-eval: --miri-sim-mutex verification failed: {err}", file=sys.stderr)
    sys.exit(1)
PY
    exit 0
fi

"$cargo" fmt -- --check
"$cargo" clippy --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" "$cargo" doc --no-deps --locked
# The tests' output is kept beside what it prints, to count the verdicts
# of the real-process runs at the end (karyos#1383): a liveness failure on
# a host the run measured as stalled is "inconclusive: host stalled" and
# is run once more inside its test, which fails unless that second run
# passes. An acceptance test whose clean run the host stalls is made
# again, three times at most, and if every clean run stalled the test
# does not fail: the acceptance is not shown on this host, and its last
# line is counted apart. Both counts are printed whether the tests passed
# or not, and a SHA reply states them. A test that injects the stall
# itself prints another line, which is not counted.
output="$(mktemp)"
trap 'rm -f "$output"' EXIT
status=0
"$cargo" test --release --locked 2>&1 | tee "$output" || status=$?
echo "raft-eval: inconclusive verdicts (host stalled; each run once more): $(grep -c 'raft-eval verdict: inconclusive: host stalled' "$output" || true)"
echo "raft-eval: acceptance not shown (host stalled every clean run): $(grep -c 'raft-eval verdict: inconclusive: host stalled: acceptance .*; the acceptance not shown on this host$' "$output" || true)"
exit "$status"
