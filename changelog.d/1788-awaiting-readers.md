### Fixed

- Removing one of several equal handles of a network subscription no longer withdraws the readers that `await_network_images` asked for. One call covers every handle of the same stream on the same address that the embedded API gave, and ends with the last of them. A client's handle on the same key does not count. A call for a subscription whose last handle was removed gives the new `DriverError::UnknownNetworkSubscription` and keeps nothing; it was accepted before (karyos#1788).
