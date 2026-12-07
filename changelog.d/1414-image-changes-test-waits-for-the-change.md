### Fixed

- Tests: `karyos-driver`'s `a_network_subscription_reports_its_image_changes` waits for the image changes it asserts, not for the image count. The count moves as a retirement is adopted, while the retirement's change waits for the image's clean end to be positioned (karyos#1067), so on a loaded host the test read the queue one change short (karyos#1414).
- `karyos-client`: the documentation of `Subscription::image_count`, `Subscription::image_changes` and `Subscription::next_image_change` says that the count can move before the change that reports it, and that an application waiting for a subscription to have no images drains until the retirement's change (karyos#1414). No behaviour changes.
