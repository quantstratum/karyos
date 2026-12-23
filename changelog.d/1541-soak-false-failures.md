### Fixed

- `karyos-bench soak` and its smoke tests could fail while the run was healthy.
  One slot quarantined by the exclusive publication's standing loan is now
  accepted. More than one still fails, and so does one at the end of the run
  that the loan does not explain. The baseline waits for a full
  sampling pass, as the check at the end does. The tests that open files no
  longer run while another test counts the descriptors of the process. (#1541)
