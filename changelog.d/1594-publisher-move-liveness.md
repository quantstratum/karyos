### Fixed

- Refresh multi-destination liveness targets in `SenderRole::duty` even when the publication is not established, and clear a pending reset request once the endpoint reopens in a new epoch, so a multi-destination publisher resumes announcing and serving after a port move or liveness lapse without extra reset requests (#1594).
