<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.11

Prepared 2026-12-31; not published yet. It will be the ninth crates.io
publication, of the same fourteen crates as 0.1.0-alpha.10.

**Upgrade the driver and everything that attaches to it together.** The
admission protocol is version 9. A driver of this release refuses clients, tools
and agents of 0.1.0-alpha.10 and earlier, and theirs refuse it. Hosts can still
be upgraded one at a time: the network frame does not change. With authenticated
channels, update the receivers first. See "Compatibility with 0.1.0-alpha.10".

**There is no way back for new group journals.** They say capture contract 2,
which 0.1.0-alpha.10 cannot read. See "Compatibility with 0.1.0-alpha.10",
"Group journals", before you upgrade a host that records groups.

| Value (`--versions`) | 0.1.0-alpha.10 | 0.1.0-alpha.11 |
| --- | --- | --- |
| Admission protocol | 8 | **9** |
| C ABI | 0.1.10 | **0.1.11** |
| Network frame | 1 | 1 |
| Archive control | 1 | 1 |
| Cluster log | 1 | 1 |
| Group record | 2 | 2 |
| Capture contract | 1 | **2**, reads 1 |
| Archive durable formats | 1 | 1 |
| Configuration | 1 | 1 |
| Cluster peer messages (new field) | none | **1** |
| Backend contract | 1.0, not released | **1.0, released** |

What changes:
- **The backend contract 1.0 is released (karyos#1673, ADR-0147).** See "The
  backend contract".
- **A driver measures how its trace times relate to Unix time** (karyos#1726,
  ADR-0153). It does so on Linux only. The trace mirror's layout is 2 for it, which
  raises the admission protocol: a reader of that region of your own needs the new
  layout. The agent serves the measurements with `trace-calibrations`.
- **The acknowledgement of a guard's close includes more of what is still
  outstanding:** repairs, heartbeats and controls beside messages, and senders that
  ended with work in flight (karyos#1734, karyos#1758). The three errata of
  0.1.0-alpha.10 are corrected. See "Guards".
- **A client learns that a network endpoint failed for good** (karyos#1571), and
  which refused adds are worth trying again (karyos#1578).
- **Multicast channels use the interface and the `ttl` that they name**
  (karyos#1708, karyos#1709, karyos#1710). See "What changes for an operator".
- **The driver tries to replace a failed control endpoint of a multicast
  subscription**, again and again with a pause of 10 ms to 1 s (karyos#1569,
  karyos#1695), and replies reach the right image when several
  endpoints of one driver share a port (karyos#1728).
- **The agent answers `cluster-state` and `archive-state`** (karyos#1767,
  karyos#1768). They report what the attached Cluster or Archive gives them, and
  mark every other group `unavailable` with a reason.
- **`karyos-cluster`, which stays internal, has a persistent node**
  (karyos#1717, ADR-0152). See "The messages between Cluster servers".

## The backend contract

**Version 1.0 is released with this release.** `karyosd --versions` answers for
`backend_contract`: version `1.0`, rule `exact-major-min-minor`,
`"released":true`.

**What that promises.** A network backend that is written for 1.0 and keeps its
rules builds and works, without a change, over every release that serves major 1.
An addition that leaves such a backend correct raises the minor. Everything else
is a new major, and the changelog then says what a backend must change. A build
of a driver over a backend that does not fit is refused, with a text that names
both versions; `cargo check` does not see it.

**How to require it.** A backend names the contract that it is written for in
`Backend::CONTRACT`, as before. In its `Cargo.toml` it no longer needs an exact
version: `karyos-io = "0.1.0-alpha.11"`, without `=`. With the driver of a later
alpha, Cargo takes the `karyos-io` of that driver for both.

**What is not promised.** `EmbeddedDriver::with_backend` and
`with_ipc_backend`; in `karyos-tools` `Daemon::start_with`, `Daemon::run`,
`args::parse_with`, `IoSchema` and `signals::stop_flag`; and the conformance
suite, `karyos-io-conformance`, which is not published and runs from a checkout of
the tag. A release may change these, and its changelog says what to write instead.

**What a network backend must change since 0.1.0-alpha.10**, where 1.0 was not
released and could still change:
1. **Sends to groups.** `EndpointRequest` has `group_tx` (`GroupTx`: the TTL and
   the loopback). A backend obeys it or refuses it by name. Without it, or a
   joined group, `add_route` refuses a group with `RouteError::Unsupported`
   (karyos#1708).
2. **The interface.** A backend that answers `true` to `isolates_paths` names the
   interface of an endpoint for groups on a specified address in
   `CapabilitySnapshot::interface`. A path without it is treated as one on a shared
   interface (karyos#1710).
3. **Managed guards.** A backend that bounds and reports its handoffs says so with
   `supports_managed_guards`. The default is `false`, and a network publication
   with a managed guard is then refused; outside Linux it is refused whatever the
   backend answers. One that wraps another passes the call on (karyos#1698,
   ADR-0149).
4. **A queue that is closing** answers a claim and a flush with `UnknownQueue`.
5. **An endpoint that is gone.** Once the driver has dropped an endpoint and all
   that belongs to it, the backend submits none of its waiting items any more. It
   keeps the storage of items submitted before until they are released
   (karyos#1734).
6. **`SenderGate::handed_over` must not panic.**

New and optional: counters of its own, at most 128, with `backend_counters` and
`read_backend_counters` (karyos#1688, ADR-0148). `CHANGELOG.md` has the texts that
were made clearer. `scripts/frozen-backend` is a whole backend with public items
only, and is frozen with this release.

## Guards

This section concerns programs that embed the driver and guard publications.
`karyosd` guards only local streams and makes no managed guard.

**The three errata of RELEASE-NOTES-0.1.0-alpha.10.md are corrected:**
- `guard_stream` refuses a lane of a network publication with
  `DriverError::GuardOnNetworkLane`. Give the guard when you add the publication,
  with `add_guarded_network_publication`,
  `add_guarded_network_publication_with_roles` or
  `add_timed_network_publication` (karyos#1701).
- A managed guard on a network publication needs a backend that reports its
  handoffs, or it is refused with `DriverError::ManagedRouteUnsupported`. The
  sockets do that on Linux. **On macOS such a publication is now refused**
  (karyos#1698).
- `managed_handoff_bound` is measured from the check of the guard (karyos#1699).

**What a host has to know about the acknowledgement of a close (karyos#1734,
karyos#1758):**
- It does not count `SESSION_ABORT`. An effective close does not say that a receiver
  has seen the abort.
- A sender that ended with work in flight stays in the answer, and the close is
  not effective until that work is settled. A close can therefore take longer to
  become effective than before, and it never does if an agent does not give its half
  of the endpoint back. A settled sender stays in the answer until the next close of
  that guard.
- An answer that was effective can go back to not effective when the sender agent
  fails afterwards, until the endpoints of its publications are gone. The first
  answer was right for that incarnation of the sender, and a caller that acted on
  it has nothing more to do.
- A host that deregisters a sender of its own still publishes the applied close in
  the cell of that sender. Without that, a close that concerns it is never
  effective.
- `deregister_guard_sender` ends only what `register_guard_sender` returned. For
  the sender of a network publication it answers `UnknownGuardSender`.
- `TooManyGuardSenders` also answers when twice `max_guard_senders` senders are
  live or ended with work that is not settled.
- The driver reserves the memory for this when it starts, and answers
  `InvalidConfig` without it. `PENDING_KEPT` is 128; it was 64.

**A late control, repair or heartbeat is a breach of a managed guard
(karyos#1735).** All that a publication sends, but for `SESSION_ABORT`, is now judged
as its first sends are. The consequences are those of late data:
- One handoff later than `managed_handoff_bound`, 1 ms by default, stops its
  publication, which does not start again, and latches **every** managed guard of the
  driver, also when the lease has long to go. Recover each of them.
- By default three within 60 s disable the managed guards until the driver is
  restarted. So does a single one that the driver records more than
  `guard_cutoff_slack` late, 10 ms by default, or in a cycle that came that late.

Measure the bound on the host under its own load before relying on it. A changed rule
for this is under discussion (karyos#1757).

**New:** `add_guarded_network_publication_with_roles` (karyos#1702). It refuses
protected channels. A publication with a manual destination list or an allowlist still
takes no guard, so `CloseAck::destinations` is empty for now. Add one guarded
publication for each receiver instead, each on a stream of its own, with the same
guard.

**The cost for lists without a guard is not settled (karyos#1762).** The sender has
new checks for guarded lists of destinations. A list without a guard passes them
too. The measurement was inconclusive: that such a list got slower by more than the
project's limit of 3 percent is not ruled out.

## The messages between Cluster servers

**Schema 7, version 1, is fixed by this release.** `karyos_cluster::peer_codec` has
the messages between the servers of a Cluster, and `--versions` reports them as
`cluster_peer`, under the rule `cluster-peer-readers-first`: each side reads the
version that the other one writes. From here on another form needs another version.
Its messages for a snapshot's transfer have not run between two servers yet: tests
check their encoding alone.

**The persistent node is not for use yet.** `karyos-cluster` stays internal, and the
`karyos` facade does not export the node. `PersistentNode` has a fixed membership,
sends and takes no snapshot, and never purges its log. karyos#1717 stays open.

**A node on real clocks needs a new directory.** `node::TimedNode` (karyos#1723)
stamps its entries in nanoseconds. Do not open a directory with it whose event times
are a count of steps, as a host that called `ClusterNode::tick` with one has:
sessions would expire and timers fire at once. Nothing detects or converts such a
directory, although its snapshots are readable. Start from an empty one.

**A server whose container stopped gives the leadership up (karyos#1748)**, for example
at an activation above the version that its service supports. It first tries to bring
the voters that answer it up to its log, for 16 quorum checks at most. It still votes
and stores entries, and stands for election again only once it is restarted. When fewer
servers than a quorum go on, another one can lead only if its log is at least as
current as those of a quorum. A consensus core of your own needs
`ConsensusCore::withdraw` for it: the default is `Unsupported`, and a stopped leader
then goes on leading.

## Published crates

In dependency order, which is also the order of the upload:
1. `karyos-sys`
2. `karyos-protocol`
3. `karyos-trace`
4. `karyos-codec`
5. `karyos-codec-derive`
6. `karyos-client`
7. `karyos-io`
8. `karyos-driver`
9. `karyos-feed`
10. `karyos-sbe`
11. `karyos-archive`
12. `karyos-cluster`
13. `karyos-cluster-sim`
14. `karyos`

Depend on them by the exact pre-release, for example
`karyos = "=0.1.0-alpha.11"`. A Cargo pre-release does not match a plain
`0.1` requirement. Every other crate keeps `publish = false`.

The crates require each other exactly, so all of them move together. A network backend
is the exception: see "The backend contract".

**`karyos-driver` 0.1.0-alpha.8 and 0.1.0-alpha.9 without a lockfile** do not
build, as since 0.1.0-alpha.10. Move to this release, or build with a `Cargo.lock`
that names the whole set at that version: RELEASE-NOTES-0.1.0-alpha.10.md,
"Published crates".

## Supported API

Additions:
- `ClientError::is_network_busy` (karyos#1578), `NetworkAdmission::EndpointFailed`
  and `Client::network_subscription_endpoint_failed_of` (karyos#1571).
- `Publication::registration`, and with it `Client::network_admission`, now answer in a
  client of a driver in another process too, as does
  `karyos_publication_network_admission` in the C ABI (karyos#1783).
- In `karyos::cluster`, which is alpha without a promise: `Answer::Refused`,
  `Event::Refused`, `CoreRefusal` and `ActiveVersion` (karyos#1722).

**What can stop a build:**
- An exhaustive `match` on `karyos::cluster::Event` needs the variant `Refused`.
  A request that is refused so stays open: it may be sent again, and a later outcome
  can still come.
- `karyos_archive`, recording groups (karyos#1744): `Effects::external` takes
  `max`, the maximum length of the value in bytes, and returns `External`;
  `Dispatched::Event` has the field `complete`; `Gateway::new` and
  `ReplayGateway::with_capture` refuse another capture mode than that of the
  journal, with `ConfigError::Capture` and `ReplayError::CaptureMode`, and the
  second one returns a `Result`; `Call::External` has `max` and
  `Recorded::External` has `length`.
- A literal of `RangeReport` has to set `seal_digest` (karyos#1775).

**Effects outside Karyos, from a recording group (karyos#1744).** Neither
`External::Admitted` nor `complete: true` gives the right to perform one: a replay can
give both. Only the code that made the live gateway performs it. Under strict capture:
1. In the handler, stage the request for this dispatch only, on `External::Admitted`
   with equal bytes. On every other answer stage nothing.
2. After the dispatch, perform what was staged only on `Dispatched::Event` with
   `complete: true`. On `complete: false` or an error drop it, and stop.
3. If the request must not leave before the journal has it, wait until the event is
   durable first (`GroupWaiter::wait_durable`).

Best effort capture needs a rule of your own. The documentation of `Effects` has more.

**A Cluster service** gets the parts of a snapshot by ascending id in
`ClusteredService::restore`. One that relies on their position has to write them by
ascending id, or read them by id (karyos#1717).

**Changes in crates that are not supported surface**, which can stop a build:
- `karyos-driver`: `DriverConfig` has `trace_evidence_records`, which is at least 1,
  and `NetworkConfig` has `multicast_loopback`. `CloseAck` (`destinations`),
  `DestinationRemoval` (`sender`) and `ControlRefusal` (`in_doubt`) have a new field
  each and are `#[non_exhaustive]`: a pattern needs `..`, and no literal builds one.
  `managed::HandoffRoute` is gone. `await_network_images` refuses a subscription whose
  last handle was removed with `DriverError::UnknownNetworkSubscription`. One call
  covers every equal handle, until the last of them is removed.
  `remove_network_subscription` gives `false` for such a subscription, also when a
  client of the driver holds the same one, which goes on (karyos#1788).
- `karyos-io`: `SocketsConfig` has `group_tx`. In `sockets::path_interface`, the
  function `path_interface` is gone; `interface_index` and `route_interface` return
  an index.
- `karyos-sys`: the functions of `trace_mirror` take a fourth size.

No check of source compatibility was run between the two releases.

**The C ABI is 0.1.11.** It gains `KARYOS_ADMISSION_ENDPOINT_FAILED` (4) and
`karyos_subscription_network_endpoint_failed`, and `KARYOS_PROTOCOL_VERSION` is 9.
No function and no struct of 0.1.10 changes. A caller of
`karyos_publication_network_admission` has to expect the value 4. A Cluster request
that is refused as its entry applies is reported as `KARYOS_CLUSTER_EVENT_UNKNOWN`
with `KARYOS_E_OUTCOME_UNKNOWN` (karyos#1722). That the language bindings pass the two
additions on is tracked in karyos#1759.

## What changes for an operator

- **Multicast, on every host (karyos#1708, karyos#1709, karyos#1710):**
  - The `ttl` of a channel takes effect. It was read and not used, and everything
    left with 1, which stays the default. **A channel that names more now reaches
    further:** check the values before the upgrade.
  - A second subscription of one stream with another `ttl` is refused with
    `MulticastTtlMismatch` if it has a NAK control group.
  - Publications to groups have endpoints apart from unicast ones, and one for each
    `ttl`. That takes more ports and TX slots: leave room for them.
  - A publication leaves over the interface that has its `interface` address, and
    is refused with `GroupTxUnsupported` where none has it.
  - On Linux the driver reads the IPv4 addresses of the host over an `AF_NETLINK`
    socket, for paired paths and `etf` too. A sandbox around it has to permit that.
  - A multicast address where a unicast one belongs is refused, and so are redundant
    paths that would use one interface. When only the opened endpoints show that, a
    subscription goes on without the later path; `network_path_counters` counts it.
  - On macOS an IPv6 group needs a link-local `interface` with a scope ID in the
    group, or no `interface`.
  - `multicast_loopback` in the `[io]` table is new, `true` by default as before. With
    `false`, subscriptions on the same host get nothing of the driver's multicast
    publications, except over the loopback interface: what is sent there always comes
    back to the host.
  - The `io_uring` endpoint of `karyos-io` sends to no multicast group. For a driver
    over a backend of your own that uses it, publish to groups over the sockets.
- **The driver's error log** has `PathsNotApart` (19), beside the gauge
  `network channels with paths not apart` (karyos#1711): after a reset two paths
  share an interface, and one failure can stop both. Put the address back, then have
  the endpoint opened again; removing one channel is not enough while another one
  holds it.
- **An endpoint that failed for good:** the gauge `network admission` of a publication
  reads 4 once the endpoint of every path has (karyos#1761). A subscription is asked
  with the new query, whose `false` can also mean not reported yet. Remove the
  publication or subscription and add it again.
- **Two destinations at one receiver driver (karyos#1607).** A required second one is
  refused, and the publication stays `NotJoined`. Name each receiver driver once. The
  new counter `network duplicate receiver` shows it.
- **Counters that were 0 or too low** are right now: `network bytes sent`,
  `network retransmits` and `network naks received` over lists and redundant paths
  (karyos#1720, karyos#1724, karyos#1738). Check alert thresholds on them.
- **A later path or a NAK control group that is busy at the add joins later
  (karyos#1606).** The driver tries again on `NetworkBusy`, every 10 ms and 500 times
  at most. Any other cause is counted once and not tried again. The new gauge
  `network paths missing` counts the later paths that have not opened, those given up
  included; it does not count control groups, or an endpoint that failed after it opened.
  Once the removal of a subscription has begun, the driver finishes it: an add of the
  same stream on one of its addresses can get `NetworkBusy` until then.
- **Authenticated channels come back after a silence** longer than the image liveness,
  while both processes run (karyos#1776). Before, one process had to start again.
  - On unicast and on lists, a publication takes a receiver back eight times at most
    for each file epoch of its pairwise key, restarts of the receiver included. It then
    refuses it until that key is rotated or the publication is added again.
    `auth_boot_ids_full` counts it, or `reg_full` for a receiver that registers. A
    member of a multicast group that comes back after a silence does not count
    towards it.
  - The receivers need this release; the publisher can still be 0.1.0-alpha.10. A
    receiver on 0.1.0-alpha.10 has to be started again after such a silence. In a group
    that is not enough while another member is established: it joins once this release
    runs there, or once no member is established.
  - A required receiver that was lost is not taken back in its place.
  - In one process, one image of an authenticated publication is of one receiver id. A
    subscription with another id gets no image while that one lives;
    `setup_other_receiver` counts it.
  - An image of an authenticated unicast channel has one path: the source and the
    endpoint it was established on. A setup of its publication from another source, or
    at another endpoint of the process, is refused, and `setup_second_path` counts it.
    If the address of the publisher changes, or the path expires before the image, the
    path comes back with a new image. While an image lives or is being set up, an
    endpoint of a group with the same pairwise key asks for no setup on its session and
    stream.
- **A member that subscribes to an authenticated multicast group later joins it**, also
  when another one is established already (karyos#1780). That member needs this release;
  the publisher can still be 0.1.0-alpha.10.
- **The smallest `counters_capacity`** that a driver accepts goes from 84 to 85. The
  default stays 1024.
- **Room for counters:** 19 cells for each network publication, one more than before,
  and one more for a driver with a network. Raise `counters_capacity` (1024 by
  default) if `counters unavailable` grows.
- **More memory:** the default `--trace-evidence-records`, 4096, takes 688,256 bytes
  more in the trace mirror.
- **Trace times in Unix time** exist only where one measurement of the driver covers
  the whole interval; otherwise the answer is a reason and no time. They assume that no
  clock is set while the driver's detector starts, and that afterwards the kernel's
  notice of a clock set comes before the driver's next check. A set outside of that can
  go unnoticed.
- **An addition to a list of a protected publication** is refused with
  `DestinationReceiverRequired`, by the call itself; before, it was answered `Added`
  and got nothing. A receiver removed from a list set by hand comes back only with a
  new publication (karyos#1752).

`CHANGELOG.md` has every defect that is fixed.

## Compatibility with 0.1.0-alpha.10

0.1.0-alpha.10 has the versions tuple of 0.1.0-alpha.9, so it is the column
`0.1.0-alpha.9` of `crates/karyos-tools/compat/matrix.toml`. The two-build gate
checks admission, the network frame and the C ABI (Evidence). It does not
check journals, snapshots or the messages between Cluster servers.

- **On a host, all at once.** The driver, its clients, the tools and the agent change
  together. A mixed pair is refused before any region is mapped, with
  `AttachError::IncompatibleVersion` or `KARYOS_E_INCOMPATIBLE_DRIVER`, in both
  directions.
  1. Stop new offers, and wait for the outcomes that are pending.
  2. Stop the clients, the tools and the agent, then the driver.
  3. Install the whole set. A program that links `libkaryos` dynamically gets the new
     library; one that links it statically has to be linked again. A language binding
     has to load the new library.
  4. Start the driver, then the rest.
- **A rollback** is the same the other way round. It brings the three errata of
  0.1.0-alpha.10 back, and it cannot take the new group journals along. Restore the C
  programs and bindings that were built for 0.1.11 to their builds for 0.1.10 too: the
  older library alone is not enough.
- **Between hosts: one at a time.** `karyos:udp` streams go on between the releases, but
  a receiver that restarts has to join again. With authenticated channels, update the
  receivers first, and every member of an authenticated group before its publisher. A
  group member left on 0.1.0-alpha.10 with a publisher on this release can stay without
  data after a silence longer than the image liveness, and starting it again may not
  bring it back: update it. If all members are on 0.1.0-alpha.10, such a silence can stop
  the publication for the whole group until one of them is started again. While another
  member is established, only a member of this release joins such a group (karyos#1776,
  karyos#1780).
- **C programs.** One built with the header of 0.1.10 runs on the library 0.1.11.
  One built with the header of 0.1.11 must not use an older one, and the program is the
  side that checks: call `karyos_abi_version` before anything else, and accept `0.1` with
  at least the patch of your header.
- **Group journals (karyos#1742).** Contract 2 records an offer of a concurrent
  publication that lost to an abort, as `Outcome::Aborted`.
  - Every journal that this release begins says contract 2, and 0.1.0-alpha.10 refuses
    it at its header, also an empty one.
  - Journals of contract 1 are read, replayed and continued under their old rule: such
    an offer is not recorded, and its event is incomplete. Strict capture ends there,
    and best effort goes on.
  - **To keep a way back,** begin no new group journal until you are sure of the
    upgrade, and keep a copy of the journals that you have.
- **Other files.** No version constant of another durable format changes. A
  Cluster snapshot of either release is read by the other one.

## Dependencies

No third party package moves, and `Cargo.lock` gains no package. `karyos-io` uses
`rustix` on macOS too, so the published graph there goes from 41 to 44 packages, with
`errno` and `bitflags`. It stays 46 on x86_64 Linux and 44 on aarch64 Linux.

## libkaryos, karyosd and karyos-agent

The archives will be attached to the GitHub release of `v0.1.0-alpha.11`.
`scripts/release-libkaryos.sh` builds them at the tag for aarch64 and x86_64
Linux and aarch64 macOS:

- `libkaryos-0.1.11-0.1.0-alpha.11-<triple>.tar.gz`: the header, the static and
  shared libraries, the pkg-config files, the conformance suite and the ABI
  manifest.
- `karyosd-0.1.0-alpha.11-<triple>.tar.gz`: the driver daemon alone.
- `karyos-agent-0.1.0-alpha.11-<triple>.tar.gz`: the management agent alone,
  for the two Linux triples only.
- `SHA256SUMS` per host.

Each archive holds `THIRD-PARTY-NOTICES.txt`.

**Signatures.** One detached, armored OpenPGP signature per archive and per
`SHA256SUMS`, as in 0.1.0-alpha.10:
- They are made by the release key's signing subkey,
  `6D5A2D0BD10CC1937935A016980D76322FF3691A`.
- The release key, `706B03A2175635DF09E065C15782A6A9361489B6`, is the trust
  root and the pin.

To verify, put the files of one triple in an empty directory, with
`SHA256SUMS-<triple>` and its `.asc` renamed to `SHA256SUMS` and
`SHA256SUMS.asc`, and take the release key's public export of 2026-12-06
(sha256
`735952037492d973e0d8779adaf40cfff153c76b64ce5d846c7ea20485ef7e18`):

```sh
KARYOS_RELEASE_PUBKEY=karyos-release-key.asc \
KARYOS_RELEASE_FINGERPRINT=706B03A2175635DF09E065C15782A6A9361489B6 \
scripts/verify-release.sh "$directory"
```

## Known limits

**A guard over many authenticated channels.** Its close can take seconds, and with
about 16 channels or more to one receiver some can end as interrupted. Treat those as
not confirmed (karyos#1778).

**Two drivers on one Linux host that subscribe to multicast groups on one port:**
only one gets the unicast replies of the publisher. At the other one an image with a
loss that can no longer be repaired does not close, and it has no round trip sample
(karyos#1745).

**A list of destinations without a guard:** what the new checks cost is not settled
(karyos#1762, "Guards").

**Over a backend that is not sockets**, redundant paths and `etf` declarations
still need addresses that the operating system knows (karyos#1603).

**A recording group with an observation budget of its own,** set with
`set_observation_budget`: under strict capture a claim or a poll is performed also when
the budget has no room for all that it records (karyos#1791). The default budget is not
concerned. Give one that you set room for all the observations of an event: 2 for each
claim, 1 and its `max` for each poll, and 1 for each other call.

**A trace verdict can miss a reader.** If a `Publish` is recorded only after its
reader closed its trace journal and the driver reused that journal's entry,
`karyos-trace` can report the trace as `Complete` without that reader
(karyos#1795). The same can happen in two more cases: a program opens a publisher's
trace journal after a reader ended and that reader's entry was reused, or
`karyos-trace` attaches while the entry of a reader's journal is being written. In
this release, `Complete` is therefore not proof that every reader was seen;
0.1.0-alpha.10 behaves the same. Set `--max-trace-journals` to at least the number of
trace journals of the driver's whole run, so that no entry is reused. That does not
help in the last case.

A trace tool that follows a network receiver whose image ended with an unfilled hole
can also report `Complete` although the mirror lost the record of a frame committed
beyond the hole, or of a later fragment. This holds since 0.1.0-alpha.2, and was
reproduced on the present code (karyos#1795).

**After a change of the machine generation** three things can go wrong (karyos#1805). All
are latent: they need a program that builds its own `VmGenerationWatch` with a signal,
since no platform signal exists, and nobody is known to have met them.
- The trace report can say `Complete` although a network reader is missing. This holds
  since 0.1.0-alpha.5; it was read in the code and not reproduced.
- The driver does not answer a valid loss report that names its former id, and retires
  the client that sent it. This holds in 0.1.0-alpha.5 to 0.1.0-alpha.10 and in this
  release; a test showed it in 0.1.0-alpha.5 and in the present code.
- An authenticated or encrypted publication that is made around the change, or waits for
  its remote guard then, can keep the driver id from before it. This holds since
  0.1.0-alpha.5; it was read in the code, and a test showed it on the present code.

**A calibration journal replaced in place.** Do not replace a calibration journal
(`--archive-calibration-journal`) while `karyosd` runs: if another journal is moved
into the same directory during a read, a time evidence entry can state a bound that
rests on an incomplete set of calibrations. To rotate the journal, use a new directory
and restart `karyosd` with it. This holds since 0.1.0-alpha.5; it was read in the code
and not reproduced (karyos#1785).

**A late answer to `karyos-agent`.** Every hold, release, purge and seal verification
of the agent uses the same correlation id. After a timeout, the late answer to one
operation can be taken for the answer to the next, so the outcome that the agent
reports and journals can belong to the earlier one. After a timeout, check the state
with a listing or the Archive's evidence before you rely on the next answer. This holds
since 0.1.0-alpha.4; it was read in the code and not reproduced (karyos#1800).

**The audit log of the Archive's daemon** calls the request for a hold, its release, a
purge or a seal verification `not a request`, and a replication or durability request
`malformed`, without their correlation id and recording. It logs a hold that is in
force without its evidence as refused. Every release since 0.1.0-alpha.4 has this; it
was read in the code (karyos#1801).

**The bound of a time evidence entry** can be too small by a few nanoseconds (2 at most
in our random tests), since 0.1.0-alpha.4: it is taken at the smallest and the largest
timestamp of the entry, and rounding can make the bound of an event between them
larger. An entry can then be met where the requirement is missed by that much
(karyos#1786).

**AF_XDP.** A queue stays busy for some milliseconds after its socket closes, so
a reopen can fail (karyos#1668).

**The soak tests of 24, 48 and 72 hours were not run**, as for 0.1.0-alpha.10.
They stay outstanding for 1.0.0 (karyos#1469).

**A registered receiver whose publisher falls silent**, without heartbeats too, comes
back late: after about 20 s with the defaults, plus up to one REGISTER interval. A
dynamic publication stays on the fixed port of `control`. When another socket holds
that port at a reset, the driver tries for 1 s and then the endpoint fails
(karyos#1598).

The other limits that RELEASE-NOTES-0.1.0-alpha.10.md refers to hold for this release
too. Two of that release are gone: a client over IPC is told of an endpoint that failed
for good (karyos#1571), and a later path or control group that is busy at the add is
tried again (karyos#1606).

## Changes

See the `0.1.0-alpha.11` section of `CHANGELOG.md`.

## Evidence

Functional evidence only. Docker and virtual machines say nothing about latency
on physical hosts. A row that says "Not run yet" has no result and
blocks the tag (`RELEASING.md`).

The rows of `4da65bb1` ran on the frozen release head. The head of this branch differs
from it only in this file. The rows of `35e17b4e` ran on an earlier head: no manifest
and no lockfile changed after it.

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | macOS arm64 | not set | Not run yet |
| The Loom models marked `#[ignore]` | `make loom-full` | macOS arm64 | not set | Not run yet |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked` | macOS arm64 | not set | Not run yet |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked` | macOS arm64 | not set | Not run yet |
| The simulator sweep | `make sim` (seeds 1 to 2000) | macOS arm64 | not set | Not run yet |
| The wire compatibility matrix | `scripts/compat-test.sh <worktree of v0.1.0-alpha.10> 0.1.0-alpha.9` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `4da65bb1` | This tree against `v0.1.0-alpha.10`, whose column is `0.1.0-alpha.9`. Exit 0, 0 failures; every outcome is the one of the matrix. Admission: a client of either build, Rust or C, is refused by the driver of the other one, and the C client maps no region. Frame: 200 of 200 in order in both directions and in both same build controls. C ABI: a program built with the header of 0.1.10 runs on the library 0.1.11; one built with the header of 0.1.11 refuses the library 0.1.10. 250 s. The image holds 1.99.1; the pinned 1.99.0 of the host was mounted, and nothing was downloaded. Log sha256 `029fbdb17ec651b8cd825de715326570a56e19a033de0e25d6ff50136fcce5a8` |
| The Linux tests | `scripts/linux-gate.sh --clean` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `4da65bb1` | Exit 0, every step `ok`. `workspace`: 9922 passed, 0 failed, 93 ignored, 27 skipped (etf 9, host 2, io_uring 12, xdp 4), 2951 s. `uring-narrow`: 62 passed (floor 59). `uring-denied`: 1 (floor 1). `xdp-narrow`: 42 (floor 29). `xdp-denied`: 1 (floor 1). `etf`: 17 (floor 17). `immutable`: 4 (floor 2). 0 failed, 0 ignored and 0 skipped in each step after `workspace`. The tree is the same clean head before and after. 2990 s in all. The image holds 1.99.1; the pinned 1.99.0 of the host was mounted, and nothing was downloaded. Log sha256 `2adbf662d489af4aef214a128f2272fd2d1aee5bb34cfc551d8d9876868ef92a` |
| The immutable attribute's tests | `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE KARYOS_IMMUTABLE_REQUIRED=1 scripts/linux-test.sh -p karyos-sys -p karyos-archive -p karyos-tiering --all-features --locked --lib -- --include-ignored --skip measure_the_sync_cost` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64, with `CAP_LINUX_IMMUTABLE` | `4da65bb1` | Exit 0: 2260 passed, 0 failed, 0 ignored over the three crates, none skipped; 144 s. The image holds 1.99.1; the pinned 1.99.0 of the host was mounted, and nothing was downloaded. Log sha256 `d2c6b91eab9bbcae271c26510bafa8224cd0212e69bf64b06bcd7a35dbab6b61` |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `4da65bb1` | Exit 0, no warnings; 49 s. The image holds 1.99.1; the pinned 1.99.0 of the host was mounted, and nothing was downloaded. Log sha256 `14ac2c18d33c6a59bbf057cd9a1bad47c29d4557091cdf8035acd917c5f62cf9` |
| The network impairment suite | `scripts/netem-test.sh` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64, with `--cap-add NET_ADMIN` | `4da65bb1` | Exit 0: 14 passed, 0 failed, 0 ignored over 2 test suites; 81 s. The image holds 1.99.1; the pinned 1.99.0 of the host was mounted, and nothing was downloaded. Log sha256 `1d053ed4a6922c8d1036ba3358c6237b7789dd07c2d437f5838df26a503189bb` |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | macOS arm64 | not set | Not run yet |
| The binding conformance suite | `scripts/linux-test.sh -p karyos-ffi --all-features --locked --test conformance` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `4da65bb1` | Exit 0: 69 passed, 0 failed, 0 ignored; 63 s. The image holds 1.99.1; the pinned 1.99.0 of the host was mounted, and nothing was downloaded. Log sha256 `efa7409e9d14edc62144821f700092c431bdcdd7604b6a1ccaa427c74ca60af0` |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked --offline -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | macOS 27.3 arm64, rustc and cargo 1.99.0, clean worktree | `4da65bb1` | Exit 0: 2 passed, 0 failed. Log sha256 `df34002ca3a6bb06355d8a68d84259902788bc4dfcee1414ff82a183876da491` |
| The served backend contract | `cargo run --offline --locked -p karyos-tools --bin karyosd -- --versions` | macOS 27.3 arm64, rustc and cargo 1.99.0, clean worktree | `4da65bb1` | Exit 0: release 0.1.0-alpha.11, admission 9, frame 1, C ABI 0.1.11, capture contract 2, peer messages 1, `"backend_contract":{"version":"1.0","released":true,"rule":"exact-major-min-minor"}`. Log sha256 `388121c72a0a66b8a08566cccff6e6e2f6465911151b9b8cbb4469a5dc991e9a` |
| Advisories, bans, licences and sources, `Cargo.lock` | `cargo deny check` | macOS 27.3 arm64, cargo-deny 0.20.2, advisory database `3231c623` of 2026-12-30 | `35e17b4e` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 1 s. Log sha256 `43086f4f190f21a6e89d949b7a80019d68f38d9fe0fb6209b6ae9d9beba5b390` |
| Advisories, bans, licences and sources, `eval/raft-candidates/Cargo.lock` | `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check` | macOS 27.3 arm64, cargo-deny 0.20.2, advisory database `3231c623` of 2026-12-30 | `35e17b4e` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 1 s. Log sha256 `0ec4f2fd100b0041fc37be3705d5136b9d288988b5be60769fc03dcef4aa18d7` |
| Advisories, bans, licences and sources, `bpf/karyos-xdp/Cargo.lock` | `cargo deny --manifest-path bpf/karyos-xdp/Cargo.toml check` | macOS 27.3 arm64, cargo-deny 0.20.2, advisory database `3231c623` of 2026-12-30 | `35e17b4e` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 1 s. Log sha256 `642168f4b8f660f16e03b5381edddddcd3677a1559fd86943ed8ddef611b412a` |
| Admission review of the published graph | `cargo tree --locked -e normal,build` over the fourteen published packages, with both feature sets and the three targets | macOS 27.3 arm64, cargo 1.99.0 | `35e17b4e` | Exit 0. 46, 44 and 44 packages outside the workspace on x86_64 Linux, aarch64 Linux and aarch64 macOS, the same with either feature set. On Linux they are the packages and versions of `v0.1.0-alpha.10`; on macOS there are three more, `rustix` 1.1.6, `errno` 0.3.14 and `bitflags` 2.13.2, which the Linux graph already had. No lockfile gains or moves a third party package. Log sha256 `76dcaaab144b1197c512c0a8e8f84d15ecd790921c42e9043b63a275b2ce4be4` |
| Joint package dry run | `cargo publish --dry-run --locked` over the fourteen crates | x86_64 Linux, clean clone | not set | Not run yet |
| Joint package dry run with the facade's features | the command above with `--features karyos/archive,karyos/cluster` | x86_64 Linux, clean clone | not set | Not run yet |
| Packaged requirements and notice | the manifests in the archives of the two dry runs | the same archives | not set | Not run yet |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners` for the fourteen, anonymous, read only | crates.io, 2026-12-30 at 23:19Z | `35e17b4e` | Each of the fourteen is owned only by `joaquinbejar`, and answers 0.1.0-alpha.10 as its newest version; none has 0.1.0-alpha.11. The one version yanked is 0.1.0-alpha.4 of `karyos-driver`. Log sha256 `d8f744141e2e65671d70c6d59515fedc8b812a6b9cf5a48c05d6f0cbe58d4545` |
| The local gate on Linux (additional) | `CHANGELOG_RELEASE=1 make -o raft-eval pre-push`, then `make raft-eval` with its data in memory (`TMPDIR` below `/dev/shm`) | Linux 7.0.0-44-generic x86_64, without a container, rustc and cargo 1.99.0, cbindgen 0.29.4 | `4da65bb1` | In two parts, because the times of `raft-eval` on the disk of this host are not usable. Exit 0 each: 381 test suites, 10279 passed, 0 failed, 99 ignored; 3787 s in all. `raft-eval`: 0 inconclusive verdicts, and no acceptance that was not shown. 11 tests did not run for a missing capability: the rows of the Linux tests and of the immutable attribute run nine of etf and the one of the attribute; `a_client_in_another_time_namespace_gets_a_reason` has not run at this head. `abi manifest: 0.1.11, 23 structs, 192 constants, 86 declarations: matches; the same as released ABI 0.1.11`; `check-frozen-backend: tests: 9 passed; the suite: 78 cases: 78 passed, 0 failed, 0 not run`. The Loom build prints two warnings for functions of `karyos-sys` that it does not use. **This is the second run.** The first one failed: the path of the temporary directory was too long for the socket of one test of `karyos-agent` (112 bytes, the limit is 107), and `make` stopped there. The second one had a shorter directory and the same head. Log sha256 `68863ffe76ea9a1b17515718a657f3a7488f72c83014ef6777ca9b55895d5e88`; of the first run `fc9cb66c9f5d14c5a0e3207a29330cafbf5d3221d12f1c939625310b0c0e3466` |

`scripts/privileged-test.sh` was not run at `4da65bb1`.
