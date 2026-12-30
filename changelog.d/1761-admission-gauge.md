### Fixed

- The gauge `network admission` of a network publication reads 4, endpoint
  failed, once the endpoint of every path has failed for good, and stays there
  until the publication is removed. It went on reading what the sender saw last, 1
  (open) for example, so a monitor that reads only the counters took a publication
  that sends nothing for a healthy one. The event to the client had code 4 already
  (karyos#1761).
