### Added

- A supported concurrent IPC publisher in `karyos-client` and at the root of
  the `karyos` facade (ADR-0140): `Client::add_concurrent_publisher` gives a
  `ConcurrentPublisher`, whose offers, claims (`ConcurrentPublisherClaim`) and
  outcome polls return `Accepted` or a typed `OfferError`, and
  `Client::remove_concurrent_publisher` removes it.
  `Client::add_concurrent_publication` and
  `Client::remove_concurrent_publication` keep their signatures, and the C ABI
  does not change (karyos#1480).

### Changed

- The message of `OfferError::InvalidLane` now says that the lane is not served by
  this publication (karyos#1480).
