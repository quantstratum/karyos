### Changed

- On Linux, an endpoint that joins a multicast group without an address or an interface of its
  own now joins it on the interface of the kernel's route to the group, policy rules included,
  names that interface in its capabilities, and sends to the group over it until it is
  reopened. Before, the interface was the same but unknown (`None`), and what the endpoint sent
  followed a later change of the routes while its membership stayed. The check that two paths
  of a channel are on two interfaces now follows the policy rules too (karyos#1790).
