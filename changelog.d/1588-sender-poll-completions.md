### Fixed

- `SenderRole::duty` now calls `TxBackend::poll_completions` once per held
  transmit half in each duty cycle (including when idle) before the receive
  and flush steps, handles `TxEvent::Released` / `TxEvent::SendResult` while
  ignoring older-epoch events, and counts work only when completions or backend
  work occurred. (#1588)
