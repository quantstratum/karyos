### Fixed

- Evict the longest-silent path binding when a publication's `max_paths` places are full and an address has been silent for at least `path_evict_silent` (1 s by default), reporting it as lost to its owner instead of refusing a moved publisher for `path_liveness_timeout` (#1610).
