### Fixed

- A publisher that moves back to an earlier port no longer waits up to 10 s for
  its destinations. A receiver that still holds that path, but has had no sign
  of life from it for 1 s (`path_evict_silent`), answers a SETUP from there with
  a fresh challenge. Only the complete answer renews the path. Encrypted
  channels are as before: there the wait still ends with the old path.
  (#1639)
