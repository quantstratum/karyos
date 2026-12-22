### Fixed

- `karyos-driver` seals the lanes of a retiring network image before
  announcing `ImageUnavailable`. Clients can read the end reasons as
  soon as they receive the event. The event still precedes lane closes
  and attachment refusals (karyos#1479).
- `karyos-client` waits for the terminal seal position of every reported
  lane before delivering the retirement of a network image (karyos#1479).
