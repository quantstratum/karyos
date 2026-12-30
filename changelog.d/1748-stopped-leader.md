### Fixed

- A Cluster server whose container stopped, for example at an activation above
  the version that its service supports, no longer keeps the leadership. It
  brings the voters that answer it up to its log, for 16 quorum checks at most,
  and then steps down, so a server that can apply leads. It stands for election no
  more until it is restarted, and still votes, stores and acknowledges entries.
  With every server stopped nobody leads. `ConsensusCore` gains
  `withdraw`, by default `Unsupported`: a core without it keeps today's
  behaviour, which its documentation states (karyos#1748).
