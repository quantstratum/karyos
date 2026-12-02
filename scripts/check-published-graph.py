#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A published crate reaches only published crates (karyos#748).

Walks the normal and build dependencies of PACKAGE, all features on, in
`cargo metadata` and fails if it reaches a workspace member with
`publish = false` (metadata `"publish": []`) or a path dependency outside
the workspace, either of which would make PACKAGE unpublishable. Packages
are matched by their metadata id and name, never by directory, and the
walk fails closed: a package or a resolve node it cannot find is an error,
not a skip.

Usage: check-published-graph.py PACKAGE [--metadata FILE]
(FILE: a saved `cargo metadata --format-version 1` output, for the
selftest; by default cargo is run).
"""

import json
import subprocess
import sys


def fail(message):
    print(f"check-published-graph: {message}", file=sys.stderr)
    sys.exit(1)


def load(args):
    if "--metadata" in args:
        with open(args[args.index("--metadata") + 1], encoding="utf-8") as handle:
            return json.load(handle)
    output = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features"]
    )
    return json.loads(output)


def main():
    args = sys.argv[1:]
    if not args or args[0].startswith("--"):
        fail("usage: check-published-graph.py PACKAGE [--metadata FILE]")
    name = args[0]
    metadata = load(args)
    packages = {package["id"]: package for package in metadata["packages"]}
    members = set(metadata["workspace_members"])
    resolve = metadata.get("resolve")
    if not resolve:
        fail("the metadata has no resolve graph")
    nodes = {node["id"]: node for node in resolve["nodes"]}
    roots = [id for id in members if id in packages and packages[id]["name"] == name]
    if len(roots) != 1:
        fail(f"{name} is not exactly one workspace member ({len(roots)} found)")
    seen = set()
    stack = [roots[0]]
    while stack:
        id = stack.pop()
        if id in seen:
            continue
        seen.add(id)
        node = nodes.get(id)
        if node is None:
            fail(f"no resolve node for {id}")
        for dep in node.get("deps", []):
            kinds = [kind.get("kind") for kind in dep.get("dep_kinds", [])]
            if not kinds or any(kind in (None, "build") for kind in kinds):
                stack.append(dep["pkg"])
    bad = []
    for id in sorted(seen):
        package = packages.get(id)
        if package is None:
            fail(f"no package for {id}")
        if package.get("source") is not None:
            continue
        if id not in members:
            bad.append(f"{package['name']}, a path dependency outside the workspace")
        elif package.get("publish") == []:
            bad.append(f"{package['name']}, which is not published")
    for reason in bad:
        print(f"check-published-graph: {name} reaches {reason}", file=sys.stderr)
    if bad:
        sys.exit(1)


if __name__ == "__main__":
    main()
