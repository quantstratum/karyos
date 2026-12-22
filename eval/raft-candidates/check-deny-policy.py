#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the evaluation advisory policy in eval/raft-candidates/deny.toml."""

from pathlib import Path
import sys
import tomllib

EXPECTED_IGNORES = frozenset({"RUSTSEC-2024-0437", "RUSTSEC-2025-0057"})
WITHDRAWN_IGNORE = "RUSTSEC-2026-0543"
ALLOWED_ADVISORY_KEYS = frozenset({"yanked", "ignore"})
ALLOWED_ENTRY_KEYS = frozenset({"id", "reason"})


def fail(message: str) -> None:
    print(f"raft-eval deny policy check failed. {message}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    if len(sys.argv) > 2:
        fail("expected at most one path argument")
    default_path = Path(__file__).resolve().parent / "deny.toml"
    target = Path(sys.argv[1]) if len(sys.argv) == 2 else default_path
    try:
        doc = tomllib.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        fail(f"cannot load {target} ({exc})")

    advisories = doc.get("advisories")
    if not isinstance(advisories, dict):
        fail(f"{target} must define an [advisories] table")
    if set(advisories) != ALLOWED_ADVISORY_KEYS:
        fail(f"{target} [advisories] must contain only yanked and ignore keys")
    if advisories["yanked"] != "deny":
        fail(f'{target} must keep yanked = "deny" under [advisories]')

    ignores = advisories["ignore"]
    if not isinstance(ignores, list):
        fail(f"{target} [advisories].ignore must be a list")

    ids = []
    for entry in ignores:
        if not isinstance(entry, dict) or set(entry) != ALLOWED_ENTRY_KEYS:
            fail(f"{target} ignore entries must be tables with only id and reason")
        advisory_id, reason = entry["id"], entry["reason"]
        if not isinstance(advisory_id, str) or not advisory_id.strip():
            fail(f"{target} ignore entry must have a non-empty string id")
        if not isinstance(reason, str) or not reason.strip():
            fail(f"{target} ignore entry must have a non-empty string reason")
        ids.append(advisory_id)

    if WITHDRAWN_IGNORE in ids:
        fail(f"{target} reintroduces withdrawn advisory ignore {WITHDRAWN_IGNORE}")
    if len(ids) != len(set(ids)) or set(ids) != EXPECTED_IGNORES:
        fail(f"{target} must ignore only {sorted(EXPECTED_IGNORES)}, found {ids}")


if __name__ == "__main__":
    main()
