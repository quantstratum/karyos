<!-- SPDX-License-Identifier: Apache-2.0 -->

# The directories of each release

One file for each release from 0.1.0-alpha.11 on: the directories of the three servers of a Cluster as that
release left them, and what it made of them itself (karyos#1717). A later release opens them, goes on from
them and has to give the same. `tests/release_directories.rs` writes the files and checks them.

A release writes its file once, from a clean worktree of its tag:

    cargo test -p karyos-cluster --locked --test release_directories -- \
        --ignored --exact write_the_directories_of_this_release

The command makes `<version>.txt` here, and refuses if it is there. A pull request then adds that file and
nothing else. The tests of the next version fail without it. A file never changes afterwards, and none is
written from another tree than the tag's: it would say what a later build does.

A branch that repairs a release takes the file of that release first, before it changes anything: its version
is a later one, so its tests ask for the file.

## What a file has

| Line | What it is |
| --- | --- |
| `version`, `clock` | The release, and the nanoseconds of its clock when the servers closed |
| `directory`, `file` | A directory; a file with its length |
| `at` | Bytes of the last file: the offset and the bytes, or one byte and how often. What no line names is 0 |
| `opened` | A server alone: the term, vote and commit in its log; as it opens, its log, snapshot, term and commit; then all that its container holds, from the snapshot and once more when it has applied its log: the service, each timer with its deadline, each session with its window, replies and digests |
| `ask` | A client's request to the three together: client, epoch, sequence, lowest unanswered, command and the outcome |
| `wait` | Seconds that pass, for timers and for sessions that end |
| `end` | The state of every server after the last of these |

The directories hold a log of two segments over two terms with commands of the largest size, two snapshots,
entries after the last one, timers, a full session table with a hole and a reply that did not fit, and an
entry of an old leader that no other server has. They hold no entry of the guards, no activation of another
service version and no configuration entry: a node with a directory of its own proposes none.
