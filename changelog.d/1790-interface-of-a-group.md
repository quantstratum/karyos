### Changed

- On Linux, an endpoint that joins a multicast group without an address or an interface of its
  own now joins it on the interface of the kernel's route for its own datagrams to the group,
  names that interface in its capabilities, and sends to the group over it until it is
  reopened. Before, the interface was unknown (`None`), and what the endpoint sent followed a
  later change of the routes while its membership stayed. The same holds for an IPv6 group with
  index 0. The query has the policy rules, also those by protocol or by user, which a join
  that names no interface does not see: with such a rule the group can now be joined on another
  interface than before, the one that the sends take. The open is refused without a route, as
  before, and now also when the query fails. A process that may have no netlink socket leaves the
  choice to the kernel as before and names no interface. The check that two paths of a channel
  are on two interfaces asks the same query (karyos#1790).
