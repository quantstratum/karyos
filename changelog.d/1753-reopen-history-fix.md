### Fixed

- What a host reads of a list of destinations stays when the guard closes and opens again: the answers that it has not taken, the removals and the count of overwritten ones, within `max_destinations` as before, and also while the next incarnation waits. A removal that the old sender had not reported when it ended is there too. No publication of a public call reopens with a list yet (Closes `karyos#1753`).
