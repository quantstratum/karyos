### Fixed

- A close of a guard could be effective over redundant paths while the backend could
  still send what a path had exposed: the sender gives its half back before the endpoint
  is reset, and took the missing half for the end of that work. The close now waits until
  the reset or the retirement of the endpoint has ended, or the endpoint failed and was
  dropped with both halves. If an agent never gives its half back, the close stays without
  effect (karyos#1734).
- A close of a guard becomes effective once the reset of the endpoint has ended, also when
  the endpoint does not open again. With one path and with a list of destinations it waited
  for good (karyos#1734).
- A publication, guarded or not, went on asking for the reset of its endpoint after that
  reset, as long as its queues did not open again there. Each reset that was
  accepted interrupted whoever used the endpoint. The end of the epoch now ends the
  need (karyos#1734).
