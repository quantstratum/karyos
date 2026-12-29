### Fixed

- The counters `network retransmits` and `network naks received` of a
  publication with a list of destinations are the sums over its destinations.
  They stayed at 0 however many repairs it sent. They only grow: a destination
  that is removed or replaced takes nothing away (karyos#1720).
