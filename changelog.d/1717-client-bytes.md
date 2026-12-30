### Changed

- A `persistent::PersistentNode` of `karyos-cluster` exchanges what is a
  client's in bytes too (ADR-0152 sections 5 and 6). `NodeOutput::clients`
  gives each answer as one message of schema 7, template 9, 10, 11 or 12, with
  the number of its client, through the new iterator `output::Messages`. The requests and registrations that a server
  forwards, and the answers to them, are frames among
  `NodeOutput::peers`, and `receive` takes them. `deliver`,
  `NodeOutput::shared`, `ClientMessage` and `DeliverError` are gone. An
  answer that a server passes on is copied as it came, so a client reads the
  same whichever server it asked. A client whose request another server
  forwarded now learns why nothing was proposed: backpressure, the versions,
  a stop or session bounds that have not applied (karyos#1717).
- The place of a frame in `NodeOutput::peers` holds until the next call only:
  a call can add a frame of the consensus before those of the clients that
  are there. A host that keeps a count and skips so many would miss one
  frame and send another twice, so it sends all of them and clears the part.
  A client's frame that is sent twice can open two sessions or give two
  answers (karyos#1717).
- `peer_codec::RegisterRefusal` implements `From<dedup::RegisterError>`
  (karyos#1717).
- `NodeFault` gains `Output`: the core did not give back the output that the
  caller lent it. It replaces an assertion, and stops the node
  (karyos#1717).
- `ReceiveError` gains `Full`: an answer for a client that has no room yet, whose
  frame the host gives again after the next `clear_clients`. The node goes on
  in that call and can hand out other answers. It gains `Client` for a number
  that no client can have, and the public struct `Refused` gains the field
  `clients`, which counts them. `OutputSizes` and `OutputPart` gain
  `shared`, the room for the clients' messages to other servers, which was
  the last part of `peers`: the least of both together is what it was
  (karyos#1717).
- `node::Answer::Other` is now `node::Answer::OutOfOrder`, with the sequence
  that the session expects (karyos#1717).
