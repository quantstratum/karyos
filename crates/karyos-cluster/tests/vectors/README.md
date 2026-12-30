<!-- SPDX-License-Identifier: Apache-2.0 -->

# Vectors of the snapshot stream

Independent golden vectors of the framing of a snapshot's stream, schema 7 version 1 (quantstratum-docs:
karyos/design/cluster-peer-codec.md section 6.1). The session that wrote them did not write the framing and
had not read it.

| File | What it is |
| --- | --- |
| `snapshot_stream_v1.py` | The generator, Python standard library only, written from the note and the texts it names. A reader of its own checks each stream before it is printed |
| `snapshot-stream-v1.txt` | Its output, one vector per line. The head of the file explains the lines |

To regenerate (the file must not change):

    python3 -I crates/karyos-cluster/tests/vectors/snapshot_stream_v1.py \
        > crates/karyos-cluster/tests/vectors/snapshot-stream-v1.txt

**Not covered,** because the note has two readings:

- A valid membership of other servers in a stream that also breaks a rule of the framing: a refusal with
  reason 4, or the stop of the receiver.
- A membership entry that schema 5 takes, with a core id that is no server's (1, or above `u32::MAX` + 1):
  not valid here, so reason 4, or another membership, so the stop.
