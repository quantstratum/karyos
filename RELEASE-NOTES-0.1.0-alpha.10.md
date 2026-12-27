<!-- SPDX-License-Identifier: Apache-2.0 -->

# Karyos 0.1.0-alpha.10

Prepared 2026-12-27; not published yet. It will be the eighth crates.io
publication, of the same fourteen crates as 0.1.0-alpha.9.

**Every release from 0.1.0-alpha.2 to 0.1.0-alpha.9 has a fault that this
one corrects (karyos#1677).** On a network channel, one send error on the
heartbeat of an idle publication with one lane on one path stops its
heartbeats, also when the network works again. A receiver then drops the image
at its liveness timeout. A short network outage while a publication is idle is
enough. For more lanes or paths, see "The idle heartbeat fault".

It changes no wire format, no file format and no C ABI. Its versions tuple
(`--versions`) is that of 0.1.0-alpha.9:

| Value | 0.1.0-alpha.9 | 0.1.0-alpha.10 |
| --- | --- | --- |
| Admission protocol | 8 | 8 |
| C ABI | 0.1.10 | 0.1.10 |
| Network frame | 1 | 1 |
| Archive control | 1 | 1 |
| Cluster log | 1 | 1 |
| Group record | 2 | 2 |
| Capture contract | 1 | 1 |
| Archive durable formats | 1 | 1 |
| Configuration | 1 | 1 |
| Backend contract (new field) | none | 1.0, not released |

What changes:
- **A driver and a daemon over another network backend (karyos#1566,
  ADR-0145).** `EmbeddedDriver::with_backend` and `Daemon::start_with` take
  any `karyos_io::backend::driver::Backend`. The default is the operating
  system's sockets, as before.
- **The backend contract has a version, 1.0, which is not released
  (karyos#1673, ADR-0147).** See "The backend contract".
- **Failures of an endpoint are seen and repaired.** A failed receiving half
  is reset (karyos#1572), a port in use for a moment does not end an endpoint
  (karyos#1573), and a dead endpoint is not given to the next publication
  (karyos#1567).
- **A full send buffer is shared.** Publications take turns, and heartbeats,
  aborts and the end of a stream find room (karyos#1619, karyos#1622,
  karyos#1624, karyos#1625).
- **Redundant paths, several destinations and guarded rates** go on after
  resets that stopped or silenced them before (karyos#1594, karyos#1605,
  karyos#1635, karyos#1638, karyos#1644, karyos#1661, karyos#1663,
  karyos#1664, karyos#1667, karyos#1669).
- **Every release archive has `THIRD-PARTY-NOTICES.txt`** (karyos#1558,
  karyos#1559).

## The idle heartbeat fault

**Affected:** 0.1.0-alpha.2 to 0.1.0-alpha.9, every publication on a
`karyos:udp` channel. IPC streams have no such heartbeat and are not affected.
In 0.1.0-alpha.2 a publication over redundant paths sends no such heartbeat at
all (karyos#834 came later); there only the last frame of a removed publication
has the fault.

**What happens.** An idle publication sends a heartbeat each interval. When the
send of one fails, for example with `ENETUNREACH`, `EHOSTUNREACH`, `ENETDOWN`
or `EPERM`, its queue stays faulted and nothing clears it. No later heartbeat
leaves that queue until the publication sends new data on that lane. The last
frame of a removed publication has the same fault: after one error the end of
the stream never leaves that queue.

**When a receiver drops its image.** Each lane has its own queue on each path
and toward each destination, and an error stops the heartbeats of that queue
only. A receiver drops its image at the liveness timeout once no heartbeat of
the publication reaches it: with one lane on one path, one error is enough. A
network outage normally meets every queue that uses that network.

**What to do.** Upgrade the driver that publishes. No setting avoids the fault
in an earlier release; there, new data on the lane brings the heartbeats back.

**Now** the fault is cleared and counted in `send_faults`, and the frame is
tried again after a pause.

## The backend contract

`karyosd --versions` of this release answers for `backend_contract`: version
`1.0`, rule `exact-major-min-minor`, `"released":false`.

**Version 1.0 is not released.** It can change under the same number, also in
the next release. A network backend outside this repository pins the exact
version: `karyos-io = "=0.1.0-alpha.10"`. It then builds with the
`karyos-driver` of this release only, and Cargo refuses a later one.

**Once a version is released**, a backend can require
`karyos-io = "0.1.0-alpha.N"`, without `=`. The exact requirements of
`karyos-driver` do not hinder that: with the driver of a later alpha, Cargo takes
the `karyos-io` of that driver for both (Evidence).

**What a network backend must change since 0.1.0-alpha.9.** In 0.1.0-alpha.9 a
complete backend could be written only inside `karyos-io`: the constructors of
its tickets, reports and datagrams were private, and the driver took sockets
alone. The signatures of the methods of `TxBackend` and `RxBackend` are the
same. A backend now:
1. implements `Backend`, a `Seat` for each half, `TxHalf` and `RxHalf` of
   `karyos_io::backend::driver`, beside `TxBackend` and `RxBackend`;
2. names the version that it is written for, in numbers:
   `const CONTRACT: ContractVersion = ContractVersion::new(1, 0);`. A build
   that makes a driver over a backend that does not fit fails; `cargo check`
   does not see it;
3. makes its tickets, reports and datagrams with `SubmissionId::new`,
   `TxTicket::new`, `TxReport::writer`, `ReportWriter::push` and
   `RxDatagram::new`, which are public now;
4. makes `CapabilitySnapshot`, `ClockInfo`, `Membership`, `Observation`,
   `RxDrop`, `TxQueueConfig`, `EtfQueue` and `MulticastConfig` with their
   constructors, not with a literal, and has a wildcard arm in each `match` on
   an enum that is `#[non_exhaustive]` now (`CHANGELOG.md`, karyos#1673, has
   the list);
5. keeps the rules that the documentation of these items states. The ones that
   are new or were not written before:
   - the items of one queue come back in the order of their commits;
   - an item reported with `Release::AtSubmission` gets no
     `TxEvent::Released`;
   - `poll_completions` is called once in each duty cycle, also with nothing to
     send;
   - while the link is down, a claim and a flush answer `NotActive`, the items
     of a flush return with `ReturnReason::LinkDown`, and every other call goes
     on;
   - `OpenError::NoCapacity` says that no queue or port is free, and
     `Backend::poll` answers when nothing is left to serve;
   - the address and the share of an ended endpoint are free again as
     `Backend` says.

`scripts/frozen-backend` in this repository is a whole backend with public
items only, and can serve as an example. The conformance suite of the contract,
`karyos-io-conformance`, is not published: it runs from a checkout of the tag.

`EmbeddedDriver::with_backend`, `with_ipc_backend`, `Daemon::start_with` and
`signals::stop_flag` are not part of the contract. They are unstable, and a
release may change them.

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
`karyos = "=0.1.0-alpha.10"`. A Cargo pre-release does not match a plain
`0.1` requirement. Every other crate keeps `publish = false`.

**The crates require each other exactly, from this release on.** Every
requirement between them is `=0.1.0-alpha.10`. Before, only the codec pair and
`karyos-feed` were exact, and Cargo could build an older crate over newer ones.
They are released as one set, and nothing promises that they mix. So all of them
move together: a project that asks for two releases of them at once, one crate at
`=0.1.0-alpha.10` and another at a later one, can fail to resolve.

**`karyos-driver` 0.1.0-alpha.8 and 0.1.0-alpha.9 without a lockfile stop
building once this release is on crates.io.** Their own requirements are loose,
and a published crate cannot be changed. Without a `Cargo.lock`, or after `cargo
update`, `karyos-driver = "=0.1.0-alpha.8"` and `"=0.1.0-alpha.9"` get
`karyos-io`, `karyos-client`, `karyos-protocol` and `karyos-sys` of
0.1.0-alpha.10, and the driver does not compile over that `karyos-io`. A build
with its `Cargo.lock` is not affected. These two are the only earlier releases of
the driver: 0.1.0-alpha.7 and older ones did not publish it. The 0.1.0-alpha.4 on
crates.io is not a release of this project, is yanked, and does not compile over
the crates of 0.1.0-alpha.9 either. One of these is enough:
- move to `karyos-driver = "=0.1.0-alpha.10"`, which also has the correction of
  karyos#1677;
- commit the `Cargo.lock`, and build with `--locked`;
- require the whole set exactly, each crate at the version of the driver. For
  0.1.0-alpha.9, and in the same way with `=0.1.0-alpha.8` for 0.1.0-alpha.8:

  ```toml
  karyos-driver = "=0.1.0-alpha.9"
  karyos-client = "=0.1.0-alpha.9"
  karyos-io = "=0.1.0-alpha.9"
  karyos-protocol = "=0.1.0-alpha.9"
  karyos-sys = "=0.1.0-alpha.9"
  ```

The other published crates of 0.1.0-alpha.9 still compile without a lockfile, but
most of them then run over crates of this release, a mix that no test covers. Pin
them in the same way, or move.

## Supported API

The supported API is that of 0.1.0-alpha.9, with one addition:
`karyos_archive`'s `DeliveryOutcome::from_record` makes a delivery outcome from
the client's `OutcomeRecord` (karyos#1553). `karyos::embedded`,
`karyos-driver`, `karyos-io`, `karyos-feed` and `karyos-sbe` are not supported
surface.

**Changes in crates that are not supported surface**, which can stop a build:
- `karyos-driver`: `NetworkPublicationState` and `NetworkShutdown` are
  `#[non_exhaustive]`, `EndpointEvent` has the new variants `HalfOverdue` and
  `Moved`, and the agents and the endpoint table have a `Backend` as their
  first type parameter. `add_dynamic_network_publication` refuses a `control`
  address with port 0 with `UnsupportedChannel`, as the URI parser does
  (karyos#1598).
- `karyos-io`: `RoutedLaneSender::catch_up` takes a budget, `Left` has the
  variant `Dropped`, `LaneGate` has `rate`, `XskOps` needs `tx_waiting`, and
  the types of "The backend contract" are made with constructors.
- `karyos-protocol`: `lanes::drr` has `Probe::Payable`, `Probe::Held` and
  `Service::Held`.

No check of source compatibility was run between the two releases.

## What changes for an operator

- **New records in the driver's error log:** `EndpointFailed` (13),
  `EndpointHalfFailed` (14), `NetworkAgentFailed` (15), `BackendEnded` (16),
  `EndpointHalfOverdue` (17) and `EndpointPortMoved` (18). 16 and 17 do not
  occur over sockets.
- **New driver counters:** `endpoint reopens waited`, `endpoint ports moved`,
  `status messages refused boot changed`, `network late send failures` and
  `network repair queues lost`. The smallest `counters_capacity` that a driver
  accepts goes from 82 to 84; the default is 1024.
- **`NetworkBusy` in more cases.** An add at an address whose endpoint is being
  reset, fails or was just removed is refused with it and can be tried again,
  where some gave a final error before (karyos#1566, karyos#1573).
- **A lock of the directory at a start (karyos#1626, karyos#1629).** Two
  `karyosd`, or two `karyos-agent`, that start in one directory take turns by a
  `flock` of it. So `flock <dir> karyosd --dir <dir>`, which worked before, is
  refused, and so is `flock <dir> karyos-agent --api-dir <dir>`: lock another
  file. A start also replaces the socket that a dead process of the same user
  left.
- **`Unknown` as an outcome over redundant paths** can now come during a short
  reset of one path. It does not mean lost (karyos#1663).
- **`--versions`** has the field `backend_contract`.

`CHANGELOG.md` has every defect that is fixed.

## Compatibility with 0.1.0-alpha.9

The two releases have one versions tuple, so both are the column `main` of
`crates/karyos-tools/compat/matrix.toml`: admission over IPC, the network frame
and the C ABI interoperate in both directions. The two-build gate checks that
(Evidence).

- **Upgrade order.** None is needed on a host: a driver of one release takes
  clients of the other. The corrections of this release are nearly all in the
  driver, so it is the driver that has to be upgraded, `karyosd` or the one
  that a program embeds.
- **Hosts can be upgraded one at a time.**
- **0.1.0-alpha.8 and earlier** are refused over IPC in both directions, as by
  0.1.0-alpha.9: RELEASE-NOTES-0.1.0-alpha.9.md, "Upgrade order".
- **Files.** No version constant of a durable format changes.

## Dependencies

No third party package moves. `Cargo.lock` gains one package of the workspace,
`karyos-io-conformance`, which is not published. `cargo tree --locked
-e normal,build` over the fourteen crates lists the packages of 0.1.0-alpha.9:
46 on x86_64 Linux, 44 on aarch64 Linux and 41 on aarch64 macOS.

## libkaryos, karyosd and karyos-agent

The archives will be attached to the GitHub release of `v0.1.0-alpha.10`.
`scripts/release-libkaryos.sh` builds them at the tag for aarch64 and x86_64
Linux and aarch64 macOS:

- `libkaryos-0.1.10-0.1.0-alpha.10-<triple>.tar.gz`: the header, the static and
  shared libraries, the pkg-config files, the conformance suite and the ABI
  manifest. The ABI is 0.1.10, as in 0.1.0-alpha.9.
- `karyosd-0.1.0-alpha.10-<triple>.tar.gz`: the driver daemon alone.
- `karyos-agent-0.1.0-alpha.10-<triple>.tar.gz`: the management agent alone,
  for the two Linux triples only.
- `SHA256SUMS` per host.

**Third party notices.** Each archive holds `THIRD-PARTY-NOTICES.txt`, the
copyright notices and licence texts of what is inside it (karyos#1558). The
archives of 0.1.0-alpha.4 to 0.1.0-alpha.9 were published without it.

**Signatures.** One detached, armored OpenPGP signature per archive and per
`SHA256SUMS`, as in 0.1.0-alpha.9:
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
scripts/verify-release.sh <directory>
```

## Known limits

**Over a backend that is not sockets**, redundant paths and `etf` declarations
still need addresses that the operating system knows (karyos#1603).

**A later path or a control group that is refused at the add** is left out for
the life of the subscription (karyos#1606).

**An endpoint that failed for good.** A client over IPC is not told
(karyos#1571), and a multicast subscription goes on sending through a failed
control endpoint (karyos#1569). The error log has the record.

**A registered receiver whose publisher falls silent**, without heartbeats too,
comes back late. Its image ends after `image_liveness_timeout` (10 s by default),
and it takes the same publication again only after `alias_quarantine` more (10 s
by default): about 20 s, plus up to one REGISTER interval. A dynamic publication
stays on the fixed port of `control`. When another socket holds that port at a
reset, the driver tries for 1 s and then the endpoint fails; to register again
does not help there (karyos#1598).

**AF_XDP.** A queue stays busy for some milliseconds after its socket closes, so
a reopen can fail (karyos#1668).

**The soak tests of 24, 48 and 72 hours were not run**, as for 0.1.0-alpha.9.
They stay outstanding for 1.0.0 (karyos#1469).

The other limits of RELEASE-NOTES-0.1.0-alpha.9.md, "Known limits", hold for
this release too, but for one: scenarios now cover a poll handler that polls,
that fails, and the thread that it runs on (karyos#1475).

## Changes

See the `0.1.0-alpha.10` section of `CHANGELOG.md`.

## Evidence

Functional evidence only. Docker and virtual machines say nothing about latency
on physical hosts.

The rows that ask the network, `cargo deny`, the two dry runs with the packaged
requirements, and the crate names, ran at `030a4ac8`. Every other gate ran at
`b327ee0c`, and the head of this branch differs from it only in this file and in
`RELEASING.md`. Cargo was offline in those other gates; in the
containers through `CARGO_NET_OFFLINE=true`, which a wrapper around `docker run`
added to the logged commands. The containers downloaded the toolchain, and no
crate.

Rows of `f650d0be`, `27b20864` and `f1bc7c8e` were not run at the release
head: they are of earlier trees of this branch. After `27b20864` came text, and
the merge of main `4ef2c7e8` (karyos#1671), which changes three source files of
`karyos-driver` and no manifest or lockfile.

| Check | Command | Platform | Head | Result |
| --- | --- | --- | --- | --- |
| The local gate | `CHANGELOG_RELEASE=1 make pre-push` | macOS 27.3.1 (Darwin 27.3.0) arm64, rustc 1.99.0 (`b940084d7`), cargo 1.99.0 (`5f94df478`), clippy 0.1.99, cbindgen 0.29.4, Python 3.15.3 | `b327ee0c` | Exit 0: 360 test suites, 8604 passed, 0 failed, 51 ignored; 2779 s. `abi manifest: 0.1.10, 23 structs, 191 constants, 85 declarations: matches; the same as released ABI 0.1.10`; `xdp manifest: lock, source and object digests match`; `sign-release-selftest: ok`; `linux-gate-selftest: ok (110 controls)`; `check-published-graph-selftest: ok`; `check-facade-surface: 148 names checked`; `check-frozen-backend: tests: 4 passed; the suite: 65 cases: 65 passed, 0 failed, 0 not run`. One `KARYOS-SKIP host` line: the second path of `a_subscription_holds_an_endpoint_per_path`, whose join failed on this host. **The temporary files of this run were on a RAM disk**, so it says nothing about a sync to a medium; the Linux rows and the run named next do. An earlier run at this head, with the temporary files on a slow USB RAID set, ended with exit 2: `a_version_1_replay_and_a_version_2_page_share_one_archive` of `karyos-archive` had 2918 of 3000 signals at its fixed limit of 300 s, and the later targets did not run. There one full sync takes 49 ms (4 ms on the internal disk of that host). Alone on that disk and with a longer limit, the test got all 3000 signals after 250 s and passed. The test and its limit are those of 0.1.0-alpha.9. Log sha256 `52958bcde9c3d1d93343abe8c4f5d7e871c9281b77ac5ce14723303189a7a618`; of the earlier run `b9f8add58def26f11f60bdce5bbe4482f0fd9b0da4aba10265895baf0fb915e2` |
| The Loom models marked `#[ignore]` | `make loom-full` | macOS 27.3.1 (Darwin 27.3.0) arm64, rustc 1.99.0 | `b327ee0c` | Exit 0: 220 passed, 0 failed, 0 ignored over 41 test suites; 1831 s, beside the Miri runs. Log sha256 `7515ff66fe7ab32ead9da89b3a00b0e9d5e1d5f9ce7199b6591c5eac21dfd4e6` |
| Miri, `karyos-sys` | `cargo +nightly-2026-10-11 miri test -p karyos-sys --lib --locked` | macOS 27.3.1 (Darwin 27.3.0) arm64, Miri 0.1.0 (`6f5da406b5`, 2026-10-10), rustc 1.101.0-nightly (`6f5da406b`) | `b327ee0c` | In 10 shards of `--exact` names over the 1075 names of `-- --list`, 5 at a time. Exit 0 on every shard: 1073 passed, 0 failed, 2 ignored; the slowest shard 428 s, 825 s in all. The names the shards ran are exactly the 1075 of the list, none missing and none twice. Log sha256 `e28ff77b338e4022f2cbdaa7f5509766131774c9ac282d9b122e2bc7af8cb1e9` |
| Miri, `karyos-ffi` | `cargo +nightly-2026-10-11 miri test -p karyos-ffi --locked` | the same | `b327ee0c` | In 6 library shards of `--exact` names over the 224 names of `-- --list`, one shard for the integration tests and one for the doc tests, 4 at a time. Exit 0 on every shard: 167 passed, 0 failed, 139 ignored. Library: 149 passed, 75 ignored; the names are exactly the 224 of the list, none missing and none twice. Integration: 18 passed, 64 ignored (`abi` 5 passed; `cluster_alloc` 1; `conformance` 6 passed, 59 ignored; `driver` 6 passed, 3 ignored; `poll_alloc` 2 ignored; `connect` and `outcomes` run nothing on macOS). Doc tests: none. The binding conformance suite runs in full, without Miri, in its own row. 1051 s in all. Log sha256 `2632aaef38c070baa115e883b9475f09318ec6c51005109588b33dd7d5e1082b` |
| The simulator sweep | `make sim` (seeds 1 to 2000) | macOS 27.3.1 (Darwin 27.3.0) arm64, rustc 1.99.0 | `b327ee0c` | Exit 0: 18 passed, 0 failed, 0 ignored over 3 test suites; 30 s. Log sha256 `34119239263bcea56968287b71f2e7d8ae10de49631785b23848fe65048f2e27` |
| The Linux tests | `scripts/linux-gate.sh --clean` (`make linux-gate`) | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `b327ee0c` | Exit 0, every step `ok`. `workspace`: 8934 passed, 0 failed, 73 ignored, 26 skipped (etf 9, host 1, io_uring 12, xdp 4), 2975 s; the later steps and the next row run what was skipped. `uring-narrow`: 62 passed (floor 59). `uring-denied`: 1 (floor 1). `xdp-narrow`: 44 (floor 29). `xdp-denied`: 1 (floor 1). `etf`: 17 (floor 17). `immutable`: 4 (floor 2). 0 failed, 0 ignored and 0 skipped in each step after `workspace`. The tree is the same clean head before and after. 3082 s in all. The image holds 1.99.1, so rustup downloaded the pinned 1.99.0 in the container of each step. Log sha256 `e7574a67db5d4d3f4a497c2502b9dc6ac8e1c507a5e9742a53cdf70121d9d193` |
| The immutable attribute's tests | `KARYOS_LINUX_CAPS=LINUX_IMMUTABLE KARYOS_IMMUTABLE_REQUIRED=1 scripts/linux-test.sh -p karyos-sys -p karyos-archive -p karyos-tiering --all-features --locked --lib -- --include-ignored --skip measure_the_sync_cost` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64, with `CAP_LINUX_IMMUTABLE`; overlay2 on storage that `stat -f` names `ext2/ext3` | `b327ee0c` | Exit 0: 2216 passed, 0 failed, 0 ignored over the three crates. No test of the attribute was skipped; 191 s. The image holds 1.99.1, so rustup downloaded the pinned 1.99.0 in the container. Log sha256 `9033719ce5872856a4e9892de4e8d000f35ab55ab6541e9d241e9b5e055cefc8` |
| Clippy with every feature | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `b327ee0c` | Exit 0, no warnings; 77 s. The image holds 1.99.1, so rustup downloaded the pinned 1.99.0 in the container. Log sha256 `d1488a77df7dbdafc86b0668e57132d65fae590dfed63dd4dd6b2ae860e88205` |
| The network impairment suite | `scripts/netem-test.sh` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64, with `--cap-add NET_ADMIN` | `b327ee0c` | Exit 0: 14 passed, 0 failed, 0 ignored over 2 test suites; 95 s. The image holds 1.99.1, so rustup downloaded the pinned 1.99.0 in the container. Log sha256 `875b662b4be1ffbddb63d1097873193efc13ad8ac31ddfae2564d7fdcc397b1d` |
| The C library package | `make libkaryos`, `make libkaryos-static-check`, `make libkaryos-copies-check` | macOS 27.3.1 (Darwin 27.3.0) arm64, cbindgen 0.29.4 | `b327ee0c` | Exit 0 each: libkaryos 0.1.10, soname `@rpath/libkaryos.0.1.dylib`, protocol 8, 80 functions, pkg-config checked (`karyos`, `karyos-static`); links statically through `karyos-static.pc` (plain and `--static`); two loaded copies each refuse the other's handles; 41 s, 5 s and 5 s. The static link prints `ld: warning: ignoring duplicate libraries: '-lSystem', '-lc'`. Log sha256 `1feb804acf662a50f2bdef8244baaa1dab1006b3ebc9720774ddf2e1fe178776` |
| The binding conformance suite | `scripts/linux-test.sh -p karyos-ffi --all-features --locked --test conformance` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `b327ee0c` | Exit 0: 69 passed, 0 failed, 0 ignored; 173 s. The image holds 1.99.1, so rustup downloaded the pinned 1.99.0 in the container. Log sha256 `27e817cb5c36c5dd2ac113904a47d90733988aa8a5a79ff461fc29d208977598` |
| The wire compatibility matrix | `scripts/compat-test.sh <worktree of v0.1.0-alpha.9> main` | Docker 29.10.1, `rust:1.99`, kernel 7.0.0-44-generic x86_64 | `b327ee0c` | This tree against `v0.1.0-alpha.9` (`bc83db0a`). Exit 0, 0 failures; every outcome is the expected one. Admission: the Rust and the C clients of each build attach to the driver of the other one, and the negative check with no driver is not an attach (`stat(dir)`, errno 2). Frame: 200 of 200 in order in both directions and in both same build controls. C ABI: a program built with the header of either build runs on the library of the other one (200 read), and `karyos_subscription_poll_with` reports the overrun. 230 s. In a first run at this head the script had the same outcomes, 0 failures and exit 0, and the wrapper around it then ended with exit 127 for a stray line of its own; the row is of the second run. The image holds 1.99.1, so rustup downloaded the pinned 1.99.0 in the container. Log sha256 `3d4456d63b354a504c4c4669329d024505ee514b931bd700729edd7af1479c82` |
| Forward-compatible error codes | `cargo test -p karyos-protocol --lib --locked --offline -- an_undefined_refusal_code_decodes_as_unknown every_defined_code_round_trips_to_its_variant` | macOS 27.3 arm64, rustc and cargo 1.99.0, clean worktree | `b327ee0c` | Exit 0: 2 passed, 0 failed; 9 s. Log sha256 `955883132753724b058307af0913556f47fdc6b1f04c6231ac33a67535de8a5f`, one log for the rows that name it |
| The served backend contract | `cargo run --offline --locked -p karyos-tools --bin karyosd -- --versions` | macOS 27.3 arm64, rustc and cargo 1.99.0, clean worktree | `b327ee0c` | Exit 0: release 0.1.0-alpha.10, admission 8, frame 1, C ABI 0.1.10, `"backend_contract":{"version":"1.0","released":false,"rule":"exact-major-min-minor"}`; 10 s. The same log |
| Advisories, bans, licences and sources, `Cargo.lock` | `cargo deny check` | macOS 27.3 arm64, cargo-deny 0.20.2, advisory database `a2b2d223` of 2026-12-27 | `030a4ac8` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 1 s. Log sha256 `402a2e49c8ac996ddbf221c7761de853c60846d345f6cdd2dd92a55c98c73a99` |
| Advisories, bans, licences and sources, `eval/raft-candidates/Cargo.lock` | `cargo deny --manifest-path eval/raft-candidates/Cargo.toml check` | macOS 27.3 arm64, cargo-deny 0.20.2, advisory database `a2b2d223` of 2026-12-27 | `030a4ac8` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 1 s. Log sha256 `be23f352a75af3961894cdeb972b57d0cc1178cba36ecd8b5dccb737b68a072c` |
| Advisories, bans, licences and sources, `bpf/karyos-xdp/Cargo.lock` | `cargo deny --manifest-path bpf/karyos-xdp/Cargo.toml check` | macOS 27.3 arm64, cargo-deny 0.20.2, advisory database `a2b2d223` of 2026-12-27 | `030a4ac8` | Exit 0: `advisories ok, bans ok, licenses ok, sources ok`; 1 s. Log sha256 `cb70c0f7cd658577bb523a1f3ba36768f834c06b82d3ba0fed838464b915083d` |
| Admission review of the published graph | `cargo tree --locked -e normal,build` over the fourteen published packages, with both feature sets and the three targets | macOS 27.3 arm64, cargo 1.99.0 | `b327ee0c` | 46, 44 and 41 packages outside the workspace on x86_64 Linux, aarch64 Linux and aarch64 macOS, the same with either feature set, and the same packages and versions as at `v0.1.0-alpha.9`. `Cargo.lock` differs from that of `v0.1.0-alpha.9` in no third party package. Exit 0; 1 s for each tree. The log of the error codes, with the list |
| Joint package dry run | `cargo publish --dry-run --locked -p karyos-sys -p karyos-protocol -p karyos-trace -p karyos-codec -p karyos-codec-derive -p karyos-client -p karyos-io -p karyos-driver -p karyos-feed -p karyos-sbe -p karyos-archive -p karyos-cluster -p karyos-cluster-sim -p karyos` | Linux 7.0.0-44-generic x86_64, cargo 1.99.0, clean clone | `030a4ac8` | Exit 0: the fourteen crates packaged, verified and not uploaded; 64 s. The only warning is `aborting upload due to dry run`. Log sha256 `f9cc5a3c4e8cf04488111a69d012e5c32e25f306ba76910465728a02db7975a2` |
| Joint package dry run with the facade's features | the command above with `--features karyos/archive,karyos/cluster` | the same | `030a4ac8` | Exit 0: the same, with the same fourteen archives (sha256); 10 s. Log sha256 `e71a7f8e55cc67b83c59714b07572bc1b69aecddd9a94b909cfa2751af4e5f8f` |
| Packaged requirements and notice | `tar -xzOf target/package/tmp-crate/<crate>-0.1.0-alpha.10.crate <crate>-0.1.0-alpha.10/Cargo.toml` for each of the fourteen, and the notice in `karyos-sbe` | the archives of the two dry runs | `030a4ac8` | Every requirement of a packaged crate on another one is `=0.1.0-alpha.10`. In `karyos`, `karyos-archive` and `karyos-cluster` are optional and `[features]` has `archive = ["dep:karyos-archive"]` and `cluster = ["dep:karyos-cluster"]`. `karyos-sbe` has the `THIRD-PARTY-NOTICES.md` of the tree, byte for byte |
| Crate names | `https://crates.io/api/v1/crates/<crate>` and `/owners` for the fourteen, anonymous, read only | crates.io, 2026-12-27 at 17:47Z | `030a4ac8` | Each of the fourteen is owned only by `joaquinbejar`, and answers 0.1.0-alpha.9 as its newest version; none has 0.1.0-alpha.10. The one version yanked is 0.1.0-alpha.4 of `karyos-driver` |
| The crates build as a set, from their packages (additional) | `cargo package --locked --offline` over the fourteen crates in one command, then the same with `--features karyos/archive,karyos/cluster`. It packages and verifies as the joint dry run does, and asks the registry nothing; it does not replace those two rows | macOS 27.3 arm64, cargo 1.99.0, clean clone | `27b20864` | Exit 0 each: 14 crates packaged and verified, 25 s and 6 s, with the same 14 archives (sha256) from both runs. Every requirement of a packaged crate on another one is `=0.1.0-alpha.10`. At `f650d0be`, before the exact requirements, the same two runs passed, and `karyos` had its two features and optional dependencies and `karyos-sbe` the `THIRD-PARTY-NOTICES.md` of the tree |
| What Cargo resolves once this release is in the index (additional) | a local registry with the crates.io archives of 0.1.0-alpha.9 (all but `karyos-cluster-sim`), those of `cargo package` of this tree and the third party packages of `Cargo.lock`, its index written from their manifests; then, in a new project without a lockfile for each crate, `cargo generate-lockfile` and `cargo check` | macOS 27.3 arm64, cargo 1.99.0 | `27b20864` | `karyos-driver = "=0.1.0-alpha.9"` takes `karyos-io`, `karyos-client`, `karyos-protocol` and `karyos-sys` 0.1.0-alpha.10 and does not compile (18 errors). With the five requirements of "Published crates" it takes 0.1.0-alpha.9 alone and compiles. `karyos-protocol`, `karyos-trace`, `karyos-codec`, `karyos-client`, `karyos-io`, `karyos-sbe`, `karyos-archive`, `karyos-cluster` and `karyos` (without and with both features) of 0.1.0-alpha.9 compile; all but `karyos-codec` and `karyos-sbe` take crates of 0.1.0-alpha.10. `karyos-driver` and `karyos` of 0.1.0-alpha.10 compile, with 0.1.0-alpha.10 alone. In the review at `c5b89d83`, in a registry that also had the archives of 0.1.0-alpha.8: `karyos-driver = "=0.1.0-alpha.8"` alone takes the same four crates of 0.1.0-alpha.10 and fails with the same 18 errors; with the other four at `=0.1.0-alpha.9`, which is what Cargo takes before this release, it compiles, and with all five at `=0.1.0-alpha.8` too. `karyos-cluster-sim` (packaged from the tag), `karyos-feed` and `karyos-codec-derive` of 0.1.0-alpha.9 compile |
| The same for the releases before 0.1.0-alpha.9 (additional) | the method of the row above, with every archive of 0.1.0-alpha.3, 0.1.0-alpha.4 and 0.1.0-alpha.8 that was in the local cache; each crate alone at its exact version, once in a registry that ends with 0.1.0-alpha.9 and once in one that also has this tree | macOS 27.3 arm64, cargo 1.99.0 | `f1bc7c8e` | Only `karyos-driver` 0.1.0-alpha.8 compiles before this release and not after it (18 errors). `karyos-driver` 0.1.0-alpha.4 fails in both (7 and 17 errors), and so does `karyos-client` of 0.1.0-alpha.3, 0.1.0-alpha.4 and 0.1.0-alpha.8, with the same number of errors in both. `karyos-io`, `karyos-archive`, `karyos-cluster`, `karyos-codec`, `karyos-protocol` and `karyos` of the three releases, and `karyos-codec-derive` and `karyos-trace` of the last two, compile in both. Not tested: 0.1.0-alpha.5 to 0.1.0-alpha.7, whose archives were not in the cache, and `karyos-cluster-sim` of 0.1.0-alpha.8 |
| The idle heartbeat fault in the earlier releases (additional) | in the review: one test added to each of the eight tags and to this branch, one lane on one path, with one `ENETUNREACH` on a heartbeat and one on the last frame of a removal; at 0.1.0-alpha.9 also two lanes on one path | review | tags `v0.1.0-alpha.2` to `v0.1.0-alpha.9`, and `c5b89d83` | Each tag: none of 20 heartbeats left after the error, they came back after new data, and the end of the stream never left. `c5b89d83`: 19 of 20 left, one fault was counted, and the end of the stream left. With two lanes, one is silent and the other one goes on. That redundant paths behave in the same way, one path silent and the other one not, was read in the code and not run. At 0.1.0-alpha.2 the test ran with rustix 1.1.6, not with the 1.1.5 of its `Cargo.lock` |
| An outside backend and the driver of a later release (additional) | the same registry with this tree also packaged as 0.1.0-alpha.11; `scripts/frozen-backend` as a crate that requires `karyos-io` and `karyos-sys` `0.1.0-alpha.10`, in a project with `karyos-driver` at `=0.1.0-alpha.11`; `cargo test` with the driver test of `scripts/frozen-backend` | macOS 27.3 arm64, cargo 1.99.0 | `27b20864` | Cargo takes 0.1.0-alpha.11 for every Karyos crate; 1 passed, 0 failed. With the driver at `=0.1.0-alpha.10` it takes 0.1.0-alpha.10 alone, also while 0.1.0-alpha.11 is in the registry; 1 passed. A backend that requires `=0.1.0-alpha.10` does not resolve with the later driver, as "The backend contract" says. 0.1.0-alpha.11 is this tree under another number: no later release was tried |
| The local gate on Linux (additional) | `CHANGELOG_RELEASE=1 make pre-push` | Linux 7.0.0-44-generic x86_64, without a container, cargo 1.99.0 | `b327ee0c` | Exit 0: 360 test suites, 9280 passed, 0 failed, 79 ignored; 75 min. 10 tests did not run for a missing capability (etf 9, host 1); the rows of the Linux tests and of the immutable attribute run them. `check-frozen-backend: tests: 6 passed; the suite: 65 cases: 65 passed, 0 failed, 0 not run`. The Loom build prints two warnings for functions of `karyos-sys` that it does not use. Log sha256 `3550ecb0fd824ee0af12e51d81152e9a788a44b014711b862676cb919b99c5db` |
| Parts of the local gate (additional) | `make` with `fmt-check`, `changelog-check` (`CHANGELOG_RELEASE=1`), `lint-sync`, `sign-release-check`, `release-checks-selftest`, `linux-gate-check`, `sim-arch-check`, `deps-check`, `release-notices-check`, `shipped-graph-check`, `control-plane-graph-check`, `otlp-graph-check`, `tiering-graph-check`, `cluster-backup-graph-check`, `cluster-sim-graph-check`, `sbe-graph-check`, `abi-manifest-check`, `xdp-manifest-check`, `header-check` and `miri-parts-check`, each alone | macOS 27.3 arm64 | `f650d0be` | Exit 0 each. `abi manifest: 0.1.10, 23 structs, 191 constants, 85 declarations: matches; the same as released ABI 0.1.10`. `sign-release-check` signs with throwaway keys only. No lint, test, Loom or build of the gate ran |
| The compatibility matrix file (additional) | `cargo test --offline --locked -p karyos-tools --lib compat` | macOS 27.3 arm64, rustc and cargo 1.99.0, clean worktree | `b327ee0c` | Exit 0: 17 passed, 0 failed, `the_matrix_is_valid_and_main_is_this_build` among them. It runs no other release. 17 s. The same log |

### After the tag

Dated rows (`RELEASING.md`, "After the tag"). None yet.
