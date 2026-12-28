### Added

- A client over IPC can learn that a network endpoint failed for good.
  `NetworkAdmission::EndpointFailed` (code 4) is returned by
  `network_publication_admission` when every path's endpoint is gone.
  The embedded driver broadcasts `SubscriptionEndpointFailed` (0xCA) once
  when a subscription's endpoint fails, and again after a lap before the
  `QueryCutover` answer so a reconnecting client resynchronises.
  `Client::network_subscription_endpoint_failed_of` exposes this to IPC
  clients. The C ABI exposes both: `karyos_publication_network_admission`
  returns `KARYOS_ADMISSION_ENDPOINT_FAILED` (= 4) for publications, and
  `karyos_subscription_network_endpoint_failed` queries it for subscriptions
  (karyos#1571).
