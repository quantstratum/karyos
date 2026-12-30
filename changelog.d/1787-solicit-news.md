### Fixed

- The news that the SOLICIT endpoint of a multicast subscription failed, or was replaced, reaches every path through a receiver command ring with less room than the subscription has paths. The driver keeps the paths that were told and goes on with the rest in the next cycle. A path that joins meanwhile has the present endpoint from its start and does not hear of it again. Before, it started at the first path each time: the later ones never heard of it, and the ring stayed full, so a removal could get `NetworkBusy` without end (karyos#1787).
