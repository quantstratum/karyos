### Fixed

- Reopen a multicast `SOLICIT` control endpoint that failed for good, so that existing multicast subscriptions do not keep sending `SOLICIT`s through a dead endpoint. The driver does it in `Network::duty` and tells the receiver, which then uses the new one.
