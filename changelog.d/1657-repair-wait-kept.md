### Fixed

- A repair that waits for the rate of its guarded publication keeps its wait
  until it leaves or ends: a round of repairs that stopped before it came to
  that repair, at its budget or for lack of room, ended the wait, and first
  sends could take the tokens (karyos#1657).
