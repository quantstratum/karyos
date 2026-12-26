### Fixed

- Detect duplicate manual multi-destination status messages from the same receiver driver at another destination: refuse a second required destination so it does not stall silently at `NotJoined`, keep serving an optional second destination, and expose `network duplicate receiver` in each network publication's CnC counters (#1607).
