### Added

- Add `karyos-bench fanout`, which measures a publication to 1 to 64 destinations through the driver over loopback sockets (time for each copy, first to last copy, last destination), and to one receiver with and without a guard; `fanout-cell`, which counts the reads of a close acknowledgement that find no whole value; and `fanout-compare`, which compares two builds and gives no verdict when the old one differs from itself by more than 3 percent. A run that is not clean, or on a host that was not quiet, does not count (Part of `karyos#1702`).
