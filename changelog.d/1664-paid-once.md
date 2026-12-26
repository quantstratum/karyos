### Fixed

- A datagram of a guarded publication pays the rate once, in every order of
  exposure, result, reset and repair. When a reset cut its first send short,
  it got its tokens back though it may have left; and a reliable lane that
  read it again after a reset, or a repair of it, could pay a second time.
  What a lane reads again after a reset takes no tokens now if it was paid
  for. One reset sends at most the retransmit window again without
  tokens, or what a required receiver that lags further has not consumed.
  The driver itself resets an endpoint at most once a second, and less often,
  down to once a minute, while it is asked for more; a reset that its owner
  calls for has no such limit. After a reset a lane may pack its messages into
  other datagrams: one that holds a message that was paid for and one that was
  not pays for both. (#1664)
- A datagram that has not provably left is checked by the guard and the lease
  at the moment it is sent again, also as a repair and also when the result of
  its first send, or of a repair, was unknown. Such a repair passed only the
  look at the guard and the lease that each round of repairs begins with.
  (#1664)
