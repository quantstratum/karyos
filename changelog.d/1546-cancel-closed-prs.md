### Changed

- Closing or merging a pull request cancels its CI run, which held the runners
  that `main` needs. The push to `main` runs the same jobs on the merged
  tree. (#1546)
