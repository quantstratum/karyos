### Added

- Mark transient `NetworkBusy` refusals on network `add_publication` / `add_subscription` with `4 << 56 | (stream_id as u32)` in `refusal_detail` (`ErrorCode::ResourcesUnavailable`) and add `ClientError::is_network_busy()` so callers can distinguish a closing endpoint or full command ring from another program holding the port (#1578).
