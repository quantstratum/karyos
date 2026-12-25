### Fixed

- Check a required destination's boot id only against the receiver that joined at its endpoint, instead of refusing it when another destination shares its default or configured receiver id, and expose `network required boot changed` in each network publication's CnC counters (#1605).
