### Fixed

- The news that the SOLICIT endpoint of a multicast subscription failed, or was replaced, reaches every path also through a receiver command ring with less room than the subscription has paths: one command tells it for all of them, and one that finds no room is posted again in the next cycle. A path that joins meanwhile waits for the new endpoint with the others. Removals that have begun go first (karyos#1787).
