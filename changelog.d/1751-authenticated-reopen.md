### Fixed

- A guarded publication on an authenticated channel comes back when its guard opens again. The close ended its session and the driver then removed the whole publication, so `publication()` answered `UnknownStream` unless it was called before the session had ended. Now only the incarnation ends: the publication reads `NetworkPublicationState::Reincarnating` until the guard opens or the publication is removed, and it keeps its endpoint meanwhile, without a time limit. A publication that follows a remote guard is removed at the close, as before (Closes `karyos#1751`).
