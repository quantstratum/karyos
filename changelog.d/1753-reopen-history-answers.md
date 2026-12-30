### Added

- `EmbeddedDriver::network_destination_changes_overwritten` counts the answers to run-time destination changes that newer ones overwrote before the host took them. Only the newest `max_destinations` are kept, and the older ones went without a count before. The count goes on when the guard closes and opens again (Part of `karyos#1753`).
