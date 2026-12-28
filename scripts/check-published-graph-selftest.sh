#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Controls of check-published-graph.py (karyos#748): over synthetic cargo
# metadata, it passes a graph of published crates, and fails closed on a
# member with publish = false whose directory is not its name, on a path
# dependency outside the workspace, on a package missing from the resolve
# graph, and on a root that is not a workspace member; an unpublished
# dev-only dependency passes (it is not published with the crate). With
# --exact it refuses a loose requirement between crates of the workspace.
# Nothing is built.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mode=surface

# metadata NAME [JSON overrides as python statements on `m`]
metadata() {
    python3 -I - "$work/$1.json" "${2:-}" <<"PY"
import json, sys
def pkg(name, dir, publish=None, source=None):
    return {"id": f"path+file:///w/{dir}#{name}@0.1.0", "name": name,
            "publish": publish, "source": source, "version": "0.1.0", "dependencies": []}
def node(p, *deps):
    return {"id": p["id"], "deps": [{"pkg": d["id"], "dep_kinds": [{"kind": k}]} for d, k in deps]}
root = pkg("surface", "crates/surface", None)
lib = pkg("lib", "crates/lib", None)
m = {"packages": [root, lib], "workspace_members": [root["id"], lib["id"]],
     "resolve": {"nodes": [node(root, (lib, None)), node(lib)]}}
def requires(p, name, req, kind=None):
    p["dependencies"].append({"name": name, "req": req, "kind": kind})
exec(sys.argv[2])
json.dump(m, open(sys.argv[1], "w"))
PY
}

failures=0
expect() {
    local want="$1" what="$2" message="$3" file="$4" out status=0
    out="$(python3 -I "$here/check-published-graph.py" "$mode" --metadata "$file" 2>&1)" || status=$?
    if [ "$want" = ok ] && [ "$status" -ne 0 ]; then
        echo "FAIL: $what: $out" >&2
        failures=$((failures + 1))
    elif [ "$want" = fail ] && { [ "$status" -eq 0 ] || ! grep -qF -- "$message" <<<"$out"; }; then
        echo "FAIL: $what: exit $status, wanted \"$message\": $out" >&2
        failures=$((failures + 1))
    else
        echo "ok: $what"
    fi
}

metadata clean
expect ok "a graph of published crates" "" "$work/clean.json"

metadata renamed "
hidden = pkg(\"karyos-unpublished\", \"crates/some-other-dir\", [])
m[\"packages\"].append(hidden); m[\"workspace_members\"].append(hidden[\"id\"])
m[\"resolve\"][\"nodes\"][1][\"deps\"].append({\"pkg\": hidden[\"id\"], \"dep_kinds\": [{\"kind\": None}]})
m[\"resolve\"][\"nodes\"].append(node(hidden))"
expect fail "an unpublished member whose directory is not its name" "karyos-unpublished, which is not published" "$work/renamed.json"

metadata outside "
far = pkg(\"far\", \"../elsewhere\", None)
m[\"packages\"].append(far)
m[\"resolve\"][\"nodes\"][1][\"deps\"].append({\"pkg\": far[\"id\"], \"dep_kinds\": [{\"kind\": \"build\"}]})
m[\"resolve\"][\"nodes\"].append(node(far))"
expect fail "a path dependency outside the workspace" "far, a path dependency outside the workspace" "$work/outside.json"

metadata devonly "
dev = pkg(\"devtool\", \"crates/devtool\", [])
m[\"packages\"].append(dev); m[\"workspace_members\"].append(dev[\"id\"])
m[\"resolve\"][\"nodes\"][0][\"deps\"].append({\"pkg\": dev[\"id\"], \"dep_kinds\": [{\"kind\": \"dev\"}]})
m[\"resolve\"][\"nodes\"].append(node(dev))"
expect ok "an unpublished dev-dependency only" "" "$work/devonly.json"

metadata missing "m[\"resolve\"][\"nodes\"].pop()"
expect fail "a package missing from the resolve graph" "no resolve node" "$work/missing.json"

metadata noroot "m[\"workspace_members\"].remove(m[\"packages\"][0][\"id\"])"
expect fail "a root that is not a member" "is not exactly one workspace member" "$work/noroot.json"

mode=--exact
metadata exact "
requires(root, 'lib', '=0.1.0'); requires(root, 'outside', '^2')
requires(root, 'surface', '*', 'dev')"
expect ok "exact requirements, one outside the workspace, a dev-dependency without a version" "" "$work/exact.json"

metadata loose "requires(root, 'lib', '=0.1.0'); requires(lib, 'surface', '^0.1.0')"
expect fail "a loose requirement" "lib requires surface ^0.1.0, not =0.1.0" "$work/loose.json"

metadata loosebuild "requires(root, 'lib', '^0.1.0', 'build')"
expect fail "a loose build requirement" "surface requires lib ^0.1.0, not =0.1.0" "$work/loosebuild.json"

metadata loosedev "requires(root, 'lib', '^0.1.0', 'dev')"
expect fail "a loose dev requirement with a version" "surface requires lib ^0.1.0, not =0.1.0" "$work/loosedev.json"

metadata noversion "requires(root, 'lib', '*')"
expect fail "a requirement without a version" "surface requires lib *, not =0.1.0" "$work/noversion.json"

metadata older "requires(root, 'lib', '=0.0.9')"
expect fail "an exact requirement of another version" "surface requires lib =0.0.9, not =0.1.0" "$work/older.json"

metadata unpublished "
root['publish'] = []
requires(root, 'lib', '^0.1.0'); requires(lib, 'surface', '=0.1.0')"
expect ok "a loose requirement of an unpublished crate" "" "$work/unpublished.json"

metadata none ""
expect fail "no requirement at all" "no requirement between the crates" "$work/none.json"

if [ "$failures" -ne 0 ]; then
    echo "check-published-graph-selftest: $failures failed" >&2
    exit 1
fi
echo "check-published-graph-selftest: ok"
