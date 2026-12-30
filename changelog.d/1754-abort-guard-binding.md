### Fixed

- A publisher with the signing key of its channel's abort authority sends the `SESSION_ABORT` of a guard close. The driver did not bind the guard id of the channel with the authority, so none was sent, the session counted as interrupted at once, and the receiver kept its image until the liveness timeout (Closes `karyos#1754`).
