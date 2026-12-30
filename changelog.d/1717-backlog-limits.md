### Added

- A `TimedNode` of `karyos-cluster` that leads takes a request only while
  the entries that wait to apply, their bytes and the open requests stay
  within `TimedConfig::backlog`: by default 4,096 entries, 16 MiB, and every
  session with its window full. A new leader counts all that it inherits. Its
  own entries, at most the timer slots and two, are left out. The new
  `Delivery::Backpressure` names the limit, one of the core's included, also
  through a follower (ADR-0152 section 5). `CoreRefused` and
  `ProposeRefused` gain `Backpressure` (karyos#1717).
- A registration that a `TimedNode` took and cannot answer gets
  `Delivery::RegisterUnknown`, and no longer silence. A lost leadership is
  settled before anything more applies. A timer has at most one firing that
  waits, and the timers that are due go in the order in which they became
  due. The registrations held for the session bounds go before those and
  before newer messages. The harness's node keeps its answers. The crate
  stays internal (karyos#1717).
- `PersistentNode::close` and `TimedNode::shutdown` take the output. Each
  request and registration that waits gets its unknown outcome there, once,
  also when the log's close fails (karyos#1717).
