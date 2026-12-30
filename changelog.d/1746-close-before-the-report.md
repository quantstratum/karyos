### Fixed

- With one path and with redundant paths, a close of a guard could be effective with
  nothing in flight before the backend had reported on the copy that the guard just
  denied. A report that contradicts the denial then came too late. The close is now
  published once the reports of the cycle were read, still in the same cycle. After
  a contradicting report the copy counts as in flight until the endpoint is reset,
  which the publication asks for, and its lane has a fault, as with a list of
  destinations. This needs a backend that breaks its contract (karyos#1746).
