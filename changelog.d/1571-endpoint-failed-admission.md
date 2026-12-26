### Added

- A client over IPC can learn that a network endpoint failed for good.
  `NetworkAdmission::EndpointFailed` (code 4) is returned by
  `network_publication_admission` when every path's endpoint is gone.
  The embedded driver broadcasts `SubscriptionEndpointFailed` (0xCA) each
  cycle once a subscription's endpoint fails; `Client::network_subscription_endpoint_failed_of`
  exposes this to IPC clients. After a lap the event is re-sent before the
  `QueryCutover` answer so the client resynchronises (karyos#1571).
