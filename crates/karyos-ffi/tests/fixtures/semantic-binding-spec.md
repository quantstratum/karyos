<!-- SPDX-License-Identifier: Apache-2.0 -->

# Fixture binding SPEC

The clauses that `semantic-manifest.txt` names, for the controls of
`../support/semantic_target_controls.rs` (karyos#1475). It is no binding's
SPEC: a real manifest names the clauses of its own.

## 4. Threads and handlers

| Contract | Pass condition |
| --- | --- |
| C-SUITE | The conformance suite passes at the pinned core |
| C-VERSION | Another protocol version is refused, and the linked versions are read |
| C-STATUS | Every failure keeps its typed status |
| C-LIFETIME | A second close is fine, and a closed object refuses every other call |
| C-CLAIM | A claim publishes once, or not at all |
| C-FFI-EQUIV | A panic is contained, and a reentrant poll is refused |
| C-POLL-STOP | A failing handler stops its poll, and nothing is delivered twice |
| C-HANDLER-THREAD | A handler runs on the thread that polls |

## 5. Features the binding may lack

Each feature the suite names, until the step that ships its surface.

## 6. Steps

| Step | Scope |
| --- | --- |
| B1 | Client, publications, claims, subscriptions with their handlers |
| B4 | The Cluster client |
