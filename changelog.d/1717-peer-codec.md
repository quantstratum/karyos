### Added

- `karyos_cluster::peer_codec`: the messages between the nodes of a Cluster,
  schema 7 version 1, with checked encoding and decoding (ADR-0152). It has
  the fourteen messages of the consensus, of the clients' commands sent on to
  the leader and of a snapshot's transfer, and the frame that carries one.
  Decoding checks every length and value before a caller reserves anything
  for them, and allocates nothing. A `PersistentNode` sends
  the consensus's. Version 1
  is fixed from the first release that has it (karyos#1717).
- The codec's derive macro has a last field that takes the rest of a message,
  `#[field(tail, min = ..., max = ...)]`, and `karyos-codec` has
  `Decoder::tail` and `Encoder::tail` for it. Messages without such a field
  are generated and encoded as before (karyos#1717).
