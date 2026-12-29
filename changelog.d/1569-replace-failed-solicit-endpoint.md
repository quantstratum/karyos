### Fixed

- Reopen a failed multicast `SOLICIT` control endpoint in `Network::duty` and update the receiver's `solicit_from` mapping via `AgentCommand::SetSolicitEndpoint` so existing multicast subscriptions do not keep sending `SOLICIT`s through a dead endpoint.
