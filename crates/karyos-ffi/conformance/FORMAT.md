<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- conformance-formats: 1 2 -->
<!-- semantic-target-ledger: 1 -->

# Conformance scenarios, formats 1 and 2

The language-neutral conformance suite of the C ABI and the bindings
(SPEC.md §10.2, §13; ADR-0053, ADR-0067) lives here, beside
`karyos-ffi`. ADR-0073 settles its format (owner item 46, decision
BIND-Q2): format 1 tests the C ABI through its functions and is kept;
format 2 adds a semantic layer of ops that every binding runs through
its public API, full 64-bit values, the steps that require a scenario,
the features it needs, and the identities a run pins. A binding's
runner can be written from this file alone, with its language's
standard library; the Rust runner, `../tests/conformance.rs`, is the
reference, and its semantic adapter (`../tests/support/semantic.rs`)
runs the ops as a minimal binding over the C ABI.

## Files

- This file's second line, `<!-- conformance-formats: 1 2 -->`, lists
  the formats the suite holds, ascending. Tools read it, not the title:
  `scripts/conformance-formats.sh` prints it, the libkaryos package
  records it in its MANIFEST, and `make lint-sync` fails when it differs
  from the reference runner's formats.
- This file's third line, `<!-- semantic-target-ledger: 1 -->`, says that
  the suite holds the contract of Semantic target ledger, below, and its
  version. A suite whose own FORMAT.md has no such line is unextended:
  nothing of that section applies to a run pinned to it. Its third line
  is then blank, as in every release before the marker. Any other third
  line, and any line after it that starts, past its whitespace, with
  `<!--`, is a failure and never an unextended suite: a marker indented,
  misspelled, misplaced, given twice or of a version the reader does not
  know.
- `scenarios/*.kcs`: one scenario per file, UTF-8, read line by line. A
  file in `scenarios/` with another extension is a failure.
- `index.txt`: the coverage map from the §13 contract rows to scenario
  ids (Index, below).
- The status names come from `../include/karyos.h` (`#define KARYOS_OK`,
  `#define KARYOS_E_*`). A runner that drives the C ABI reads them from
  the header of the library it tests, never from a copy. A semantic
  runner (Pinning) tests no library: it reads them from the header in the
  tagged source of its pinned core release, by its pinned digest
  (Semantic target ledger, Validation sources).

## Lines and tokens

Outside a quoted string, `#` starts a comment that runs to the end of
the line. A line that holds only whitespace or a comment is blank and is
ignored everywhere, before `format` too. Every other line is a keyword
followed by tokens.

Tokens are separated by runs of whitespace: spaces and tabs. A token is
a run of characters with no whitespace between them, in which a double
quote opens a quoted string that runs to the next unescaped double
quote. Inside a quoted string, whitespace and `#` are literal, and `\"`
and `\\` are the only escapes; any other backslash, or a line that ends
inside a string, is a failure. So `text="a # b"` is one token, the name
`text`, `=`, and the quoted value.

| Keyword | Tokens | Meaning |
| --- | --- | --- |
| `format` | `1` or `2` | The format version; the first line that is not blank |
| `id` | a name without whitespace | The scenario's id, unique in the suite |
| `abi` | `MAJOR.MINOR` | The ABI version the scenario needs |
| `covers` | one quoted string | The §13 contract row it checks, as `index.txt` names it |
| `call` | a function name, then `name=value` arguments | Calls the C function |
| `expect` | an optional status name, then `name=value` results | Checks the last call |
| `since` | a step | Format 2 only, and required there (Format 2) |
| `feature` | a feature name | Format 2 only; repeatable (Format 2) |
| `released` | `MAJOR.MINOR.PATCH` | Format 2 only: the released header the scenario is a client of (Released headers) |
| `op` | an op name, then `name=value` arguments | Format 2 only: runs the op (Format 2) |

`format`, `id`, `abi`, `covers`, `since` and `released` come once each, and
`feature` once per feature, in any order after `format` and all before
the first step. A step is a `call` or an `op`; every step is followed by
exactly one `expect`, before the next step. A scenario has at least one
step. A `name=value` token splits at its first `=`, and a name given
twice in one line is a failure.

## Values

- An integer: decimal, optionally negative. In format 1 it lies within
  64-bit signed range (`108`, `-1`); in format 2 from -2^63 to 2^64 - 1,
  so a `uint64_t` handle or position past the signed range can be
  written (`18446744073709551615`). An argument whose type is narrower
  (such as the `int32_t` `status`) and that does not fit it is a
  failure. Positions never reach 2^63 (a term count below 2^31 times a
  term of at most 2^30 bytes), nor do `karyos_detail` codes and values.
  Handles do: a handle's high 32 bits are its generation, drawn from a
  random base per copy of the library, so about half of all handles are
  at least 2^63, and every scenario's handle variables cross the signed
  range in about half the runs. The suite also checks the range on
  arguments (`op.replay.u64`). A binding's own tests pin both
  deterministically, since one run's handles may all fall below 2^63.
- `null`: a null pointer, for a pointer argument.
- A quoted string.
- `$name`: a variable. Variables live for one scenario and carry across
  its steps. In an `expect`, an unbound variable binds to the result,
  and a bound one is compared with it. In a `call`, a variable must be
  bound by an earlier `expect` of the same scenario.

## Calls

A runner passes every pointer argument a scenario does not name as a
valid pointer to a value it owns, and reads the results from there. A
scenario names an argument only to pass something else, such as `null`.
The arguments and results of each function are those of the header:

| Function | Arguments | Results |
| --- | --- | --- |
| `karyos_abi_version` | `major`, `minor`, `patch` (`null` only) | status, `major`, `minor`, `patch` |
| `karyos_status_message` | `status` (required) | `text` (no status) |
| `karyos_driver_create` | `size`, `reserved`: the options of `karyos_driver_options_init`, with `reserved` set when given | status, `driver` |
| `karyos_driver_start` | `driver` (required), `idle_strategy` (default `KARYOS_IDLE_YIELD_THEN_SLEEP`, 3, the ABI's declared default), `idle_sleep_ns` (default 0) | status |
| `karyos_driver_stop` | `driver` (required) | status |
| `karyos_driver_startup_complete` | `driver` (required) | status, `complete` |
| `karyos_driver_readiness` | `driver` (required), `size`: a `karyos_readiness` output | status, `state`, `reason`, `reserved` (when written), `tail` |
| `karyos_driver_add_stream` | `driver` and `stream_id` (required), `allow_unconnected`, `schedule_capacity`, `conflation_keys`, `conflation_value_capacity`, `conflation_journal_capacity`, `publication_mode`, `publishers`, `size`: the options of `karyos_stream_options_init` otherwise | status |
| `karyos_driver_subscribe_conflated` | `driver` and `stream_id` (required) | status, `conflated` (on `KARYOS_OK`) |
| `karyos_conflated_poll` | `conflated` (required), `key_budget` (default 1): a handler that counts the values | status, `delivered` (the count written, checked against the handler's calls) |
| `karyos_conflated_close` | `conflated` (required) | status |
| `karyos_client_add_conflated_subscription` | `client` and `stream_id` (required), `uri` (default `"karyos:ipc"`) | status, `conflated` (on `KARYOS_OK`) |
| `karyos_driver_connect` | `driver` (required) | status, `client` |
| `karyos_driver_do_work` | `driver` (required) | status, `work` |
| `karyos_driver_close` | `driver` (required) | status |
| `karyos_client_poll` | `client` (required) | status, `served` |
| `karyos_client_close` | `client` (required) | status |
| `karyos_client_connect` | `size` (required): the options of `karyos_client_options_init` with a null `dir` | status |
| `karyos_client_add_publication` | `client` and `stream_id` (required), `uri` (default `"karyos:ipc"`), `detail_size` | status, `publication` (on `KARYOS_OK`), `detail_written`, `code`, `value`, `detail_tail` |
| `karyos_client_add_concurrent_publication` | `client` and `stream_id` (required), `uri` (default `"karyos:ipc"`), `detail_size` | status, `publication` (on `KARYOS_OK`), `detail_written`, `code`, `value`, `detail_tail` |
| `karyos_publication_offer` | `publication` (required), `lane` (default 0), `payload` or `length` (one of them), `accepted_size` | status, `lane`, `position`, `tail` |
| `karyos_publication_offer_at` | `publication` and `tx_time` (required), `lane` (default 0), `payload` or `length` (one of them), `accepted_size` | status, `lane`, `position`, `tail` |
| `karyos_clock_now` | `domain` (required): `KARYOS_CLOCK_MONOTONIC` 0 or `KARYOS_CLOCK_TAI` 1 | status, `now` (when written) |
| `karyos_publication_claim` | `publication` and `length` (required), `lane` (default 0) | status, `claim` (on `KARYOS_OK`) |
| `karyos_claim_commit` | `claim` (required), `accepted_size` | status, `lane`, `position`, `tail` |
| `karyos_claim_abort` | `claim` (required) | status |
| `karyos_publication_close` | `publication` (required) | status |
| `karyos_client_add_subscription_with` | `client` and `stream_id` (required), `uri` (default `"karyos:ipc"`), `size`, `role`, `rejoin`, `reserved`, `lanes`, `reserved1`: the options of `karyos_subscription_options_init` with each given field set | status, `subscription` (on `KARYOS_OK`) |
| `karyos_client_add_publication_with_roles` | `client` and `stream_id` (required), `uri` (default `"karyos:udp?group=239.255.0.21:40001\|fc=min"`), `strategy` and `tagged_group` (default 0), `required` (a string of comma-separated receiver ids, or `null`; default empty), `required_count` (default the list's count), `required_fill` (the ids 1 to n in place of `required`), `tags` (a string of comma-separated `id:tag` pairs, or `null`; default empty), `tag_count` (default the pairs' count), `detail_size` | status, `publication` (on `KARYOS_OK`), `code`, `value` |
| `karyos_client_add_subscription_as` | `client` and `stream_id` (required), `uri` (default `"karyos:udp?group=239.255.0.21:40001"`), `receiver_id` (default 77), `group_tag` (default 0), `rejoin`, `archive`: the options of `karyos_subscription_options_init` with each given field set | status, `subscription` (on `KARYOS_OK`) |
| `karyos_publication_network_admission` | `publication` (required), `admission` (`null` only) | status, `admission` (when written) |
| `karyos_subscription_close` | `subscription` (required) | status |
| `karyos_publication_offer_with` | `publication` (required), `lane` (default 0), `payload` or `length` (one of them), `size`, `reserved`, `reserved_value`: the options of `karyos_offer_options_init` with each given field set, `accepted_size` | status, `lane`, `position`, `tail` |
| `karyos_subscription_poll` | `subscription` (required), `limit` (default 1), `handler`: `"keep"` (default) keeps each message's bytes; `"reenter"` also polls the same subscription from inside the handler, once, with a limit of 1 | status, `delivered` (the count written, checked against the handler's calls), `last` (the last message delivered, as UTF-8 text, when there is one), `reentered` (with `"reenter"`, the name of the status the inner poll returned, as text) |
| `karyos_publication_poll_outcomes` | `publication` (required), `lane` (default 0), `limit` (default 1): a handler that counts the records | status, `delivered` (the count written, checked against the handler's calls) |
| `karyos_cluster_client_open` | `client_id` (default 9), `leader` (left out: no leader), `primary` (a byte, default 17: the 32-byte identity of that byte), `standby` (a byte; left out: none), `reserved`, `size`: the options of `karyos_cluster_client_options_init` with each given field set | status, `cluster` (on `KARYOS_OK`) |
| `karyos_cluster_client_close` | `cluster` (required) | status |
| `karyos_cluster_client_registered` | `cluster` (required), `epoch` (default 1), `sessions` (4), `window` (4), `response_bytes` (64), `ttl_ns` (1000000), `size` (of the bounds), `identity` (a byte, default 17) and `generation` (default 1) of the stamp | status |
| `karyos_cluster_client_submit` | `cluster` (required), `size` (of the `karyos_cluster_send`) | status, `to`, `epoch`, `sequence`, `attempt`, `lowest_unanswered` (when written), `code`, `value` (the detail, when written), `tail` |
| `karyos_cluster_client_retry` | `cluster` (required), `sequence` (default 0) | as `karyos_cluster_client_submit` |
| `karyos_cluster_client_replied` | `cluster` (required), `epoch` (default 1), `sequence` and `attempt` (default 0), `identity` and `generation` of the stamp (as `karyos_cluster_client_registered`), `reply` (a `KARYOS_CLUSTER_REPLY_*` code), `value` (default 0) | status |
| `karyos_cluster_client_leader_changed` | `cluster` (required), `leader` (left out: none), `identity` and `generation` of the stamp | status |
| `karyos_cluster_client_timed_out` | `cluster` (required), `epoch` (default 1), `sequence` and `attempt` (default 0) | status |
| `karyos_cluster_client_poll` | `cluster` (required), `limit` (default 16), `handler`: `"keep"` (default) keeps each event; `"reenter"` also polls the same client from inside the handler, once, with a limit of 1 | status, `delivered` (checked against the handler's calls), `kinds` (each event's kind as its `KARYOS_CLUSTER_EVENT_` name in lower case without the prefix, comma-separated), `statuses` (each event's status name, comma-separated), the last event's `sequence`, `value`, `generation`, `to`, `attempt`, `reply` and `identity` (the first byte of its cluster identity) (when there is one), `reentered` (with `"reenter"`, the inner poll's status name) |
| `karyos_cluster_client_generation` | `cluster` (required) | status, `generation` (on `KARYOS_OK`) |

`payload` is a quoted string whose UTF-8 bytes are the message; `length`
is a message of that many zero bytes. A `karyos_client_connect` with a
size the library accepts goes on to find no driver, and what it answers
then depends on the platform: a scenario names only a size below the
smallest.

A handle is an integer value, bound from a result (`expect KARYOS_OK
driver=$driver`) and passed back (`call karyos_driver_do_work
driver=$driver`).

A result named in an `expect` that the call did not write is a failure.

## Sized structs

A struct whose first field is its `uint32_t` size (SPEC.md §10.2) is
passed as a header of another minor version lays it out, so a scenario
can check both halves of minor compatibility. An argument `size`,
`detail_size` or `accepted_size` sets the size field to its value; left
out, it is the size of the struct in the header the runner reads.

- The runner places the struct in 8-aligned memory of the larger of that
  size and its header's size, plus 16 bytes, and fills every byte the
  struct does not set with the sentinel `0xA5`: the tail past its
  header's size, and every field but the size of an output struct
  (`karyos_detail`, `karyos_accepted`, `karyos_readiness`).
- An input struct carries the values the defaults or the other arguments
  give it, then the sentinel.
- An output field is written when it no longer holds the sentinel; only
  then is it a result (`lane` and `position` of `karyos_accepted`;
  `code` and `value` of `karyos_detail`). `detail_written` is 1 when
  `code` and `value` were written, 0 otherwise, so a scenario can expect
  nothing written. A field written with a value whose bytes are all
  `0xA5` reads as unwritten: no 0.1.0 output field holds such a value in
  practice, but a runner cannot tell it apart.
- `tail` (`karyos_accepted`, `karyos_readiness`) and `detail_tail` (`karyos_detail`) are
  `"intact"` when every byte past the header's size still holds the
  sentinel, `"changed"` otherwise.

## Format 2

A format 2 scenario uses the lines, tokens and values above, with the
additions of this section. Format 1 scenarios run unchanged.

### Layers

A format 2 scenario's steps are all `call`, or all `op`; mixing them is
a failure.

- **The ABI layer** (`call`): the functions, arguments and results of
  Calls and Sized structs, with format 2 values. The runners that drive
  the C ABI run it.
- **The semantic layer** (`op`): ops that a binding runs through its
  public API, with no private shortcut, and the outcomes and close rules
  below. Its expectations are those of a binding, which need not equal
  the raw C answers: a second close is `ok` where the C ABI answers
  `KARYOS_E_CLOSED`. Every runner runs it, the reference runner through
  its adapter. A semantic runner (Pinning) runs this layer alone, and
  still validates the other (Semantic target ledger).

### Released headers

`released` names a released header, `MAJOR.MINOR.PATCH` of the
scenario's `abi`, and makes the scenario a client built against it: an
older ABI version running against the newer library under test (SPEC.md
§13, "older minor ABI client against a newer library"). The header's
struct manifest is `../abi/released/<MAJOR.MINOR.PATCH>.txt` from this
directory (`share/karyos/abi/released/` in the libkaryos package), the
manifest the release published, whose first line is
`abi_version=<MAJOR.MINOR.PATCH>` and whose `struct <name> size=<n>`
lines give each struct's size. Before any step runs, a runner checks:

- the manifest exists, and its version is the one named;
- the scenario's steps are all `call`;
- every call passes only structs the scenario sizes, or none: the
  calls of Calls but `karyos_client_add_subscription_as`,
  `karyos_client_add_publication_with_roles`, the poll, outcome, list
  and `karyos_cluster_client_*` calls, which pass a struct at the size
  of the runner's own header;
- every sized struct a call passes (Calls, Sized structs: `size`,
  `detail_size`, `accepted_size`) is named, never left at the size of
  the runner's own header, and equals that struct's `size=` in the
  manifest;
- every such struct is in the manifest.

Any of these failing fails the scenario, so a scenario whose expected
sizes drift from what the release published never passes. A runner then
initialises each options struct of a `released` scenario at its size
in the released header (the `*_options_init_sized` call given that
size), as a client of that header does, never at its own header's
size, so the fields later versions added keep the library's defaults
for a struct that ends before them.

### Steps

`since` names the delivery step from which a scenario is required:
`B0` to `B5`, as each binding SPEC numbers its steps in its steps table
(quantstratum-docs: `karyos/design/bindings-plan.md` §2). It names a
binding SPEC's step, never a batch of that plan's §7, whose numbers
differ. A runner declares the step it targets. Where the binding SPECs
place one surface at different steps, a scenario carries a `feature`
for it rather than a `since` that one binding would get wrong.

A released scenario keeps its `since`: a binding pinned to a released
core reads that release's files, and a mark moved later would change
what its gate requires. A surface required earlier than a released
scenario marks it gets a new scenario with the earlier mark, as the B2
network scenarios beside the B3 ones (karyos#1429).

### Features

A scenario names with `feature` each feature its ops need; an op used
without its feature is a failure. A runner declares the features it
offers. The features are:

| Feature | What it needs |
| --- | --- |
| `archive-replay` | An Archive the runner provides, and the replay ops: `archive.*`, `replay.subscribe` (Archive replays, below; Linux only) |
| `claim-retry` | A claim held across calls: `publication.claim`, `claim.commit`, `claim.abort` (the C++ and Go object APIs) |
| `cluster` | The Cluster client, `karyos_cluster_client_*` (ABI 0.1.9, karyos#698), and the ops `cluster.*` (Cluster client, below; karyos#1475), with no cluster provided, since the client is transport neutral and a scenario feeds it what a cluster would answer. A binding without a Cluster client declares it absent; no other scenario calls a Cluster function or runs a Cluster op |
| `cluster-poll-handler` | A Cluster client that polls its events into a handler of the caller's: `cluster.poll_handler`, with `cluster` (Poll handlers, below; karyos#1475). A binding whose calls return or report their events has no such poll and declares it absent; the manifest of one that ships the handler must name `ships` for it, which the manifest's review checks (Coverage manifest) |
| `concurrent-publication` | `publication.add_concurrent` |
| `conflation` | The conflated views: `driver.subscribe_conflated`, `conflated.*` |
| `embedded-driver` | A driver the scenario creates: `driver.*` |
| `embedded-network` | An embedded driver with its network on (`driver.create_networked`, `KARYOS_NETWORK_ON`, ABI 0.1.4), and a loopback endpoint `$network_uri`: `karyos:udp?endpoint=127.0.0.1:<p>`, a free port `p` the runner picks for the scenario, outside the ephemeral range. `$network_lanes_uri` is the same endpoint with four lanes, `karyos:udp?endpoint=127.0.0.1:<p>\|lanes=4`, since a network publication has the one lane of the driver's stream defaults unless its URI names more (karyos#1429). As for a remote publication, the runner retries an offer of such a driver's client on a `karyos:udp` channel that answers `back_pressured`, `admin_action` or `not_connected`, serving the client, for up to 10 s, since its network publication connects asynchronously. |
| `every-lane` | A subscription of every lane, of each image of a `karyos:udp` channel or of the stream of a `karyos:ipc` one: `subscription.add_every_lane` (`KARYOS_LANES_EVERY` in `karyos_subscription_options.lanes`, ABI 0.1.10, karyos#1433). A binding built on an older header, or one that does not expose the option, declares it absent |
| `fault-hook` | The test kit's fault hook, `karyos_test_panic_next_duty_cycle` (Fault hook, below): a library built for the test kit only |
| `guarded-publication` | The outcome stream: `publication.poll_outcomes` |
| `image-wait` | `subscription.await_image`, a network subscription's wait for its images (Remote driver) |
| `incompatible-driver` | Two admission directories the runner provides, `$refusing_dir` and `$other_version_dir`, whose drivers refuse the client's protocol version or admit it at another (Incompatible driver, below; Linux only) |
| `poll-handler` | A subscription's poll that hands its messages to a handler of the caller's: `subscription.poll_handler` (Poll handlers, below; karyos#1475). The manifest of a binding that ships the handler must name `ships` for it, which the manifest's review checks (Coverage manifest) |
| `poll-report` | A poll that takes the report of what it met besides its messages: `subscription.poll_report` (`karyos_subscription_poll_with` and `karyos_poll_report`, ABI 0.1.10, karyos#1455), and `publication.offer_repeated`, which its scenarios lap a reader with. A binding built on an older header, or one that does not expose the report, declares it absent |
| `remote-driver` | A client of a driver in another process the runner provides, `$remote_client`, with its conflated, guarded, plain, timed network and four-lane streams, and a loopback endpoint `$loopback_uri` (Remote driver, below; Linux only) |
| `stream-cap` | An embedded driver with a stream cap: `driver.create_capped` (`karyos_driver_options.max_stream_bytes`, ABI 0.1.5) |
| `tai-clock` | `clock.now` of the TAI domain, which some platforms lack |

A new feature is added here; a feature name not in this table is a
failure.

### The provided driver

A semantic scenario without `embedded-driver` creates no driver. Before
its first step the runner binds `$driver` to a driver it provides,
started and serving streams 1 to 15 with the default stream options:
an embedded driver of its own, or a driver it starts or attaches to
where the binding has no embedded one. The reference runner provides
an embedded driver, closed after the scenario.

A process holds at most `KARYOS_MAX_DRIVERS` (8) embedded drivers open
at once, and a scenario holds up to two at once today
(`op.panic.poisons`), the provided driver included. A runner therefore
runs a process's scenarios one at a time, or bounds how many run at
once so that their drivers stay within that limit, and closes a
scenario's objects whether it passes or fails. The reference runner
runs them one at a time, and closes a failed semantic scenario's
objects; it does not yet close those of a failed scenario of ABI-layer
`call` steps (Layers), whose handles stay open for the rest of the
process (karyos#1429).

### Outcomes

An `op` is followed by an `expect` that starts with its outcome:

- `ok`, then the results it checks as `name=value`;
- `status=<name>`: a failure, named by its header status in lower case
  without `KARYOS_E_` (`not_connected`, `claim_outstanding`, `closed`),
  with no results but three exceptions below. A binding maps its own
  results to these names through the one mapping it already has
  (BIND-S1); the class follows the header's range, and whether the
  binding returns or raises it is the binding's own policy. A name the
  header does not define is a failure, and so is `invalid_handle`,
  which no op answers (Close). The exception: after `status=refused`,
  `archive.replay` and `archive.stop_replay` may check `code=<n>`, the
  Archive's response code (1 an error, such as a host's refusal; 2 an
  unknown recording; 3 an unknown replay; 4 an invalid request; 5 an
  unsupported schema), so a refusal for one reason cannot pass for
  another. And after any status, `driver.add_stream` may check `code` and
  `value`, its `karyos_detail` (karyos#818): above a driver's stream cap,
  the lane's bytes and the cap. And after `status=closed_by_overrun`,
  `subscription.poll_report` may check its report (`kind`, `lane`,
  `session_id`, `image_id`, `from`, `to`, `resume`, `detail`;
  karyos#1455): the poll on which the rejoin policy closes the reader
  answers that status and reports the overrun, and every later poll
  answers it with `kind="none"`.

A result checked as `name>=value` (format 2, either layer) holds an
integer at least `value`; `value` is a literal or a bound variable.

Objects (the arguments named `archive`, `cluster`, `driver`, `client`,
`publication`, `subscription`, `conflated` and `claim`) are opaque: an
op's result binds one to a variable, and an op takes it only as a
variable. A result an op does not have, or an argument it does not
take, is a failure; so is a required argument left out.

### Close

- A close after the object's successful close is `ok` and closes
  nothing more.
- Closing a parent closes its children: a driver its clients and views,
  a client its publications, subscriptions and views, a publication its
  claim. A child's close after its parent's close is `ok`, as a
  deferred close or a destructor runs it. This covers the closes of the
  table below, not `claim.abort`, which is no close (the last rule).
- Any other op on a closed object, or on a child of a closed parent,
  answers `status=closed`, whatever the C ABI answers for its stale
  handle.
- A close that answers `busy` or `reentrant` closes nothing: the object
  stays usable and the close may be retried.
- A claim ends at a successful commit, at an abort, at a commit that
  answers a status other than the five retryable ones
  (`back_pressured`, `not_connected`, `admin_action`, `rate_limited`,
  `gated`), which keep it staged, or at the close of its publication or
  client. An ended claim answers `closed` to both `claim.commit` and
  `claim.abort`.

### Ops

Arguments in brackets are optional; `payload` or `length`, one of them,
gives a message as in Calls. `->` lists the results of `ok`.

| Op | Arguments | Results | Feature |
| --- | --- | --- | --- |
| `library.version` | none | `major`, `minor`, `patch`; for a semantic runner, its core release and protocol version (Versions) | |
| `clock.now` | `domain`: `"monotonic"` or `"tai"` | `now` | `tai-clock` for `"tai"` |
| `driver.create` | none | `driver` | `embedded-driver` |
| `driver.create_networked` | none: the options of `karyos_driver_options_init` with `network` set to `KARYOS_NETWORK_ON` | `driver` | `embedded-driver`, `embedded-network` |
| `driver.create_capped` | `max_stream_bytes`: the options of `karyos_driver_options_init` with `max_stream_bytes` set | `driver` | `embedded-driver`, `stream-cap` |
| `driver.add_stream` | `driver`, `stream_id`, [`allow_unconnected`, `publication_mode`, `publishers`, `spare_slots`, `term_length`, `conflation_keys`, `conflation_value_capacity`, `conflation_journal_capacity`]: the stream options otherwise | none; on a failure, `code` and `value` of its `karyos_detail` beside the status | `embedded-driver` |
| `driver.start` | `driver`, [`idle_strategy`: `"busy_spin"`, `"yield"`, `"sleep"` or `"yield_then_sleep"`, default `"yield_then_sleep"`, the ABI's declared default; `idle_sleep_ns`] | none | `embedded-driver` |
| `driver.do_work` | `driver` | `work` | `embedded-driver` |
| `driver.subscribe_conflated` | `driver`, `stream_id` | `conflated` | `embedded-driver`, `conflation` |
| `driver.fault_panic` | `driver`: its next `driver.do_work` panics inside the library (Fault hook) | none | `embedded-driver`, `fault-hook` |
| `driver.close` | `driver` | none | `embedded-driver` |
| `client.connect` | `driver`, or `dir`: an admission directory, a string (Incompatible driver) | `client` | |
| `client.poll` | `client` | `served` | |
| `client.close` | `client` | none | |
| `publication.add` | `client`, `stream_id`, [`uri`, default `"karyos:ipc"`] | `publication` | |
| `publication.add_concurrent` | as `publication.add` | `publication` | `concurrent-publication` |
| `publication.offer` | `publication`, [`lane`, `reserved_value`], `payload` or `length` | `lane`, `position` | |
| `publication.offer_at` | `publication`, [`lane`], `payload` or `length`, `tx_time` or `delay_ns`: `karyos_publication_offer_at` at `tx_time`, or at `delay_ns` after the runner's `karyos_clock_now` of the monotonic domain, read at each attempt | `lane`, `position`, `tx_time` (the time offered) | |
| `publication.offer_repeated` | `publication`, `count`, [`lane`], `payload` or `length`: `count` offers of that one message, one after another. An offer that answers `admin_action` (a term's end) or `back_pressured` is tried again, serving the publication's client, for up to 10 s; any other status ends the op with that status | `first` and `position`: the positions of the first and of the last message offered | `poll-report` |
| `publication.publish_claimed` | `publication`, [`lane`], `payload` or `length` | `lane`, `position` | |
| `publication.claim` | `publication`, `length`, [`lane`] | `claim` | `claim-retry` |
| `claim.commit` | `claim` | `lane`, `position` | `claim-retry` |
| `claim.abort` | `claim` | none | `claim-retry` |
| `publication.poll_outcomes` | `publication`, [`lane`, `limit` (default 1), `until`] | `delivered`, `last_kind` and `last_start` (the last record delivered, when there is one: its `KARYOS_OUTCOME_*` kind in lower case without the prefix, `"other"` for a kind the header does not define, and its `start`, the position of the offer it reports; karyos#1429) | `guarded-publication` |
| `publication.close` | `publication` | none | |
| `subscription.add` | `client`, `stream_id`, [`uri`, `role`, `rejoin`: the values of the header's subscription options] | `subscription` | |
| `subscription.add_every_lane` | As `subscription.add`: the subscription reads every lane (`KARYOS_LANES_EVERY`), of each image of a `karyos:udp` channel or of the stream of a `karyos:ipc` one, where `subscription.add` reads lane 0 alone. On a `karyos:udp` channel `subscription.await_image` then answers for an image once all its lanes are attached, so what is offered on any lane after it is delivered (karyos#1433). The scenarios use it on a `karyos:udp` channel of an embedded driver (`op.network.lanes.every`) and on stream 29 of the remote driver, a `karyos:ipc` stream of four lanes (`op.remote.lanes.every`): the driver the C ABI embeds configures `karyos:ipc` streams of one lane | `subscription` | `every-lane` |
| `subscription.poll` | `subscription`, [`limit` (default 1), `until` (Remote driver), `not_before`: a monotonic time; the runner reads `karyos_clock_now` when a poll that delivered returns, and fails if that reading is below it] | `delivered`, `last` (the last message as UTF-8 text, when there is one), `last_lane` and `last_length` (that message's lane, from its `karyos_message_info`, and its length in bytes, when there is one; karyos#1429). A subscription of `subscription.add` reads lane 0 of its image only, so it answers `last_lane=0`; one of `subscription.add_every_lane` answers the lane each message was offered on, which `op.network.lanes.every` checks for lanes 1 to 3 (karyos#1433), so a runner that always answers `last_lane=0` fails it | |
| `subscription.poll_handler` | `subscription`, `handler`: `"keep"`, `"reenter"` or `"fail"`, [`fail_at` (default 1), `limit` (default 1)]: one poll of the binding with that handler (Poll handlers, below) | `delivered`, `messages` (every message the handler was given, as UTF-8 text, separated by commas and with no space), `reentered`, `failed`, `thread` | `poll-handler` |
| `subscription.poll_report` | `subscription`, [`limit` (default 1)]: one poll that takes its report (`karyos_subscription_poll_with`) | `delivered`, `last`, `last_lane` and `last_length` as `subscription.poll`; `last_session`, the last message's session id, from its `karyos_message_info`, when there is one: a report's `session_id` is checked against it, so a runner that fills the report's session with anything else fails both scenarios; `kind`: `"none"`, `"overrun"`, `"skipped"`, `"aborted"`, or `"other"` for a kind the header does not define; and unless `kind` is `"none"`: `lane`, `session_id`, `image_id`, `from`, `to` and `resume` of its `karyos_poll_report`, and for an overrun or a skipped range `detail`, its `KARYOS_OVERRUN_*` or `KARYOS_SKIP_*` code in lower case without the prefix (`"resumed"`, `"closed"`, `"recovering"`; `"after_loss"`), `"other"` for a code the header does not define | `poll-report` |
| `subscription.close` | `subscription` | none | |
| `conflated.add` | `client`, `stream_id`, [`uri`] | `conflated` | `conflation` |
| `conflated.poll` | `conflated`, [`key_budget` (default 1), `until`] | `delivered` | `conflation` |
| `conflated.close` | `conflated` | none | `conflation` |
| `subscription.poll_to_end` | `subscription`, [`limit` (default 16)] | `delivered` (the count of every poll), `last` | |
| `subscription.end` | `subscription` | `reason`: `"none"`, `"end_of_stream"`, `"image_retired"`, `"stream_removed"`, `"revoked"`, `"closed_by_overrun"` or `"other"`; `position`; `seal_code` | |
| `subscription.await_image` | `subscription`, [`count` (default 1)] | none: `ok` once the subscription has reported `count` images since it was added; `events_lost` or `timeout` otherwise, in the order of `subscription.await_image` below | `image-wait` |
| `archive.connect` | `client` | `archive` | `archive-replay` |
| `archive.replay` | `archive`, `recording`, `target_stream_id`, [`position` (default 0), `length` (default to the recording's end), `rate`: `"full"` (default), `"as_recorded"` or `"scaled"`, `scale_ppm`] | `replay`, `session` | `archive-replay` |
| `archive.stop_replay` | `archive`, `replay` | none | `archive-replay` |
| `archive.close` | `archive` | none | `archive-replay` |
| `replay.subscribe` | `client`, `stream_id`, `session` | `subscription` | `archive-replay` |
| `cluster.open` | [`client_id` (default 9), `leader`, `primary` (default 17), `standby`]: a client that knows the leader and accepts the standby only when given | `cluster` | `cluster` |
| `cluster.registered` | `cluster`, `epoch`, [`sessions` and `window` (default 4), `response_bytes` (default 64), `ttl_ns` (default 1000000), `identity`, `generation`]: a session of that epoch with those bounds | none | `cluster` |
| `cluster.submit` | `cluster` | `to`, `epoch`, `sequence`, `attempt`, `lowest_unanswered`: the send | `cluster` |
| `cluster.retry` | `cluster`, `sequence` | as `cluster.submit` | `cluster` |
| `cluster.replied` | `cluster`, `epoch`, `sequence`, `attempt`, `reply`, [`value` (default 0), `identity`, `generation`]: an answer to that send | none | `cluster` |
| `cluster.leader_changed` | `cluster`, [`leader` (left out: none is known), `identity`, `generation`] | none | `cluster` |
| `cluster.timed_out` | `cluster`, `epoch`, `sequence`, `attempt`: the send's timer fired | none | `cluster` |
| `cluster.poll` | `cluster`, [`limit` (default 16)] | `delivered`, `kinds`, `statuses`, and fields of the last event (Cluster client) | `cluster` |
| `cluster.poll_handler` | `cluster`, `handler`: `"keep"`, `"reenter"` or `"fail"`, [`fail_at` (default 1), `limit` (default 16)]: one poll of the binding with that handler (Poll handlers, below) | as `cluster.poll`, and `reentered`, `failed`, `thread` | `cluster`, `cluster-poll-handler` |
| `cluster.generation` | `cluster` | `generation`: the highest followed | `cluster` |
| `cluster.close` | `cluster` | none | `cluster` |

A text argument with a fixed set of values (`domain`, `idle_strategy`,
`reply`, `handler`) is checked when the scenario is read, so a value outside
its set fails even in a scenario reported `skipped`, `later` or
`unsupported`; so does `clock.now` with `domain="tai"` in a scenario without
`feature tai-clock`.

`subscription.poll_to_end` polls the subscription, serving its client
before each poll, until a poll answers `closed` or `closed_by_overrun`,
then answers `ok` with the messages delivered on the way and the last
of them; another status ends it with that status, and no end within 20
s (past a replay target's linger, 5 s) answers `timeout`.
`subscription.end` reads how a stream subscription ended
(`karyos_subscription_end_state`): `"none"` while it has not, and for a
network subscription, whose images' ends its image changes report.
`seal_code` is the raw seal code of the core, which a scenario does not
pin; `reason` and `position` are the contract.

`subscription.poll_report` is one poll through the call that reports
(karyos#1455): what `subscription.poll` answers, and that poll's report,
which is that call's alone and which the library does not keep. A
binding answers it from whatever its API gives the report through; the
results are the fields of `karyos_poll_report`. A poll reports at most
one thing, after the messages it delivered. What a `subscription.poll`
meets it does not report, and no later `subscription.poll_report` gives
it. The poll on which the rejoin policy closes the reader of a
`karyos:ipc` subscription of one lane answers `closed_by_overrun` and
carries the report (Outcomes). The scenarios cover an overrun on a
`karyos:ipc` stream of the provided driver, rejoined
(`op.poll.report.resumed`) and closed (`op.poll.report.closed`): a
reader of role 1 (`KARYOS_ROLE_OPTIONAL`), which does not hold its
publisher back, lapped by `publication.offer_repeated` with 300
messages of 1000 bytes, more than the four 64 KiB terms of a default
stream. A skipped range and an aborted block are reported through the
same results and no op reaches them: a range is skipped in an image
that lost it for good, and a claim aborted over the C ABI writes no
block.

`publication.publish_claimed` is one claim, fill and commit through the
binding's claim API (BIND-S3): on a retryable status it returns that
status with no claim left outstanding, so the next attempt starts
afresh. An object API runs it as a claim, a commit and, on a retryable
status, an abort; a fill-callback API as its one commit attempt. Every
binding offers it, so it needs no feature.

### Poll handlers

Features `poll-handler` and `cluster-poll-handler` (karyos#1475; ADR-0139,
ADR-0067). `subscription.poll_handler` and `cluster.poll_handler` are one
call of the binding's own poll, with a handler written as its users write
one. The runner supplies that handler and nothing of the poll: a runner
that stops the poll, catches the failure or moves the handler itself tests
itself.

- `handler="keep"` keeps each item it is given. `"reenter"` keeps them too
  and, given its first one, polls the same object once with a limit of 1.
  `"fail"` keeps its items too and fails on the item `fail_at` of its poll,
  counted from 1, once it kept it. It fails in the binding's own way: an
  exception, a panic, an error it returns. `fail_at` with another handler,
  or below 1, is a failure when the scenario is read.
- `delivered` and the lists count every item the handler was given, the one
  it failed on included.
- `reentered`, with `"reenter"` and an item, is what the inner poll
  answered: a status name in lower case, or `ok`. The poll of an object from
  its own handler answers `reentrant` and takes nothing.
- `failed`, when the handler failed, is 1 when the call that polled gave
  its caller the handler's own failure, and 0 when it returned as if nothing
  had failed or raised another failure in its place. A handler's failure is
  no status, so the op answers `ok`.
- `thread`, when there is an item, is `"caller"` when every one was handed
  over on the thread that called the poll, and `"other"` otherwise.

After a failure the poll hands over nothing more, whatever its limit. The
failed item is not delivered again, and the ones after it are the next
polls' (ADR-0067): a binding polls the core with a limit of 1 in a loop, and
stops there. That holds for a failure on any item, so the failure scenarios
fail a handler on the first item of a poll and on one after an item it
handled.

A binding that ships a handler offers its feature from the step that ships
it, and its manifest must name that step in `ships`. A run that then has the
feature absent at that step or a later one fails (`feature-provision`). The
gate cannot see that a manifest leaves `ships` out: it would take the
feature for one the binding lacks, and only the manifest's review against
the binding SPEC catches that (Coverage manifest). The two features
are apart because the two handlers are: a binding may take one for its
subscriptions while its Cluster client returns its events.

The reference runner tests no binding. It stands a minimal one's bounded
poll over the C ABI, and over the Rust client for the failure and the thread
of a subscription's handler. The reentrant poll cannot be written there:
`Subscription::poll` borrows the subscription mutably while its handler
runs, so a handler that polls it does not compile, and the runner gives no
result for it. The Rust Cluster client has no poll and no handler of one, so
over it the runner does not run the scenarios of `cluster-poll-handler`.

These scenarios check the handlers of `subscription.poll_handler` and
`cluster.poll_handler` and no other. The handler of a conflated view's poll,
of `publication.poll_outcomes`, of an Archive's listing or of any other poll
a binding has is not checked by them, and a run that passes them says
nothing of it.

### Cluster client

Feature `cluster` (karyos#1475; ADR-0139). The Cluster client is transport
neutral: the application sends what the client gives it and feeds it what
it receives. A scenario is that application, so the ops need no cluster
and no hook: each is one call of the binding's public API. The scenarios
`op.cluster.*` are the semantic counterparts of the `call` scenarios
`cluster.*`, as Cluster behaviours, below, pairs them.

- `primary`, `standby` and `identity` are cluster identities: 32 bytes,
  each the value given. `identity` (default 17) and `generation` (default
  1) are the stamp of what the client receives.
- `reply` is `"applied"`, `"retained"`, `"duplicate"`,
  `"reply_too_large"`, `"session_expired"`, `"window_full"`,
  `"payload_mismatch"`, `"out_of_order"` (`value`: the expected sequence),
  `"redirect"` (`value`: the leader), `"redirect_no_leader"` or
  `"unknown"`.
- `cluster.poll` hands over at most `limit` events, oldest first.
  `kinds` lists the kind of each, separated by commas and with no space:
  its `KARYOS_CLUSTER_EVENT_*` name in lower case without the prefix.
  `statuses` lists its typed outcome the same way, `ok` or a status name.
  Of the last event it gives the fields that the kind has and no other:

  | Kind | Fields |
  | --- | --- |
  | `completed` | `sequence`, `reply`, and `value`, the advertised reply bytes, when `reply` is `"reply_too_large"` |
  | `resend` | `sequence`, `attempt`, `to`, `identity` |
  | `unknown`, `no_leader` | `sequence` |
  | `expired` | `value`, the advertised time to live in ns |
  | `stale_generation` | `generation`, the one refused, and `value`, the highest |
  | `foreign_cluster` | `identity`, the one refused |
  | `busy` | `sequence`, and `value`, the advertised window |
  | `out_of_order` | `sequence`, and `value`, the expected sequence |
  | `generation_changed` | `generation`, the new one, and `value`, the one before |
  | `leader_changed` | `to`, when a leader is known |

- A binding whose calls return or report their events, with no poll of its
  own, keeps them in the runner until `cluster.poll`, in the order the call
  gave them. After them it adds `generation_changed`, then
  `leader_changed`, when the call moved what the client's public
  properties say. A resend is routed when it is handed over, by the
  binding's public call for it (`ClusterClient::resend_now` in Rust): to
  the leader and cluster followed then, as `no_leader` when none is known,
  and dropped and not counted once its attempt is no longer live.

### Archive replays

Feature `archive-replay` (B6; quantstratum-docs:
`karyos/design/archive-replay-control.md`). It needs a client of a
driver that runs an Archive, which a runner provides as below, with no
Rust: Linux only, because the client attaches to a driver in another
process, which only Linux's remote client does. A runner elsewhere
declares the feature absent.

- **karyosd.** The runner starts the karyosd of the pinned core:
  `KARYOS_KARYOSD` when set, else `bin/karyosd` of the conformance test
  kit (`make libkaryos-testkit`, beside the libkaryos package and from
  the same core commit, which its MANIFEST records), else one built with
  `cargo build --release --locked -p karyos-tools --bin karyosd` from
  the pinned core. The core's own runner builds it in the test's
  profile instead, beside the test binary:

  ```text
  karyosd --dir <private directory> --stream 20:1 --archive <empty directory>
          --archive-control 1030,1031 --record 20:1
          --stream 22:1 --conflation 22:1:4:64:4k
          --stream 23:1:allow-unconnected --guard orders:23:1:4
          --stream 24:1:allow-unconnected
          --stream 27:1:allow-unconnected --guard limits:27:1:4:1:2
          --network on --timed-network 25:4 --timed-network 28:4
          --stream 26:1:allow-unconnected
  ```

  Stream 20 is recorded from boot; 1030 and 1031 are the Archive's
  request and response streams; 22 to 28 are the remote driver's
  (Remote driver, below). Stream 1041, the replay target's, is
  not configured: each replay opens its own target there. Its output
  goes to a file the runner prints when the provisioning or a scenario
  fails; after the scenarios the runner sends it SIGTERM, waits at most
  10 s, then sends SIGKILL.
- **Readiness.** karyosd binds its admission socket first and serves
  it from then on, also while its Archive starts (karyos#1356). Its
  start is complete once its streams and its Archive exist, and the
  Archive makes its files durable before that: the start lasts as long
  as the host's disk takes to sync them, 5 to 11 s measured beside a
  heavy writer and more than 20 s once on a shared host (karyos#1351).
  In between a readiness probe (`karyos-tools probe`) reads `starting`,
  and a `karyos_client_connect` is not answered yet: karyosd holds it
  and admits it once it has started, unless the connect's own timeout
  ends first, which answers `KARYOS_E_TIMEOUT`.
  A start that is not complete at karyosd's startup deadline
  (`--startup-timeout`, 30 s by default) is a failed start: at the
  deadline karyosd prints `karyosd: startup deadline missed` with the
  time and the deadline, exits with status 2 and never logs its start
  line; a connect it held is closed unanswered (karyos#1355). A runner
  on a host whose disk can take that
  long raises the deadline: the core's runner adds
  `--startup-timeout 120s`, the bound of its own wait.
  The runner therefore waits for karyosd's start before it connects: the
  line `karyosd started` in karyosd's output, which karyosd logs at its
  default level. It stops waiting at once when karyosd has exited. The
  bound on this wait, and on each later wait of the seeding, is not an
  expected duration: it only ends a run whose karyosd is running and
  stuck (the core's runner: 120 s). A runner that gives up says which
  step it waited for, whether karyosd was running, whether its socket
  existed and whether it had logged its start, and prints karyosd's
  output.
- **Seeding.** The runner connects a client with
  `karyos_client_connect` to that directory, binds it to
  `$archive_client`, and opens an Archive connection through it (client
  id 1, the streams above, a deadline of 10 s). It publishes the
  messages `"r0"` to `"r4"` on `karyos:ipc` stream 20, lists the catalog
  until the first recording's position is past `"r4"`'s start, pauses
  50 ms, publishes `"r5"` to `"r9"`, and lists again until the position
  is past `"r9"`'s start. A message of one frame is recorded whole once
  the position is past its start. The runner binds `$recording` to that
  recording's id and `$recording_end` to that position, and closes the
  connection. The barrier holds the second half: a recorder duty stamps
  one record time on everything it copies and ends at an empty source,
  so `"r5"` to `"r9"` carry a stamp at least 50 ms after the first
  half's, and a replay at a millionth of the recorded pace holds them
  for at least 50 000 s (op.replay.stopped). A pause alone does not: one
  duty that copies all ten messages stamps them alike. The catalog shows
  no record times, so a runner cannot check the gap; only a recorder
  thread descheduled for the whole pause between writing `"r4"` and its
  next read could still lose it. The recording stays live: karyosd
  cannot stop it from C (recording control is B6b), so scenarios replay
  an explicit length.
- **Connections.** `archive.connect` opens a connection on the streams
  above with a deadline of 10 s and a client id the runner hands out,
  100, 200 and up, so no connection's id, nor its replayer's (one
  more), meets another's, and a late answer never lands in another
  connection. The request stream takes 8 concurrent publishers (karyosd's
  `REQUEST_PUBLISHERS`): the provisioning holds none once seeded, and a
  scenario at most two, its connection and that connection's replayer.
- **Replay subscriptions.** `replay.subscribe` serves the client until
  the target's grant (`KARYOS_E_NOT_CONNECTED` before it), up to the
  connection's deadline, then answers `timeout`: no grant by then, not
  a transport failure.
- **Isolation.** A scenario uses `$archive_client` and never closes it:
  its close ends only the scenario's use of it. At a scenario's end the
  runner stops every replay the scenario started and did not stop
  (their answers ignored), since closing a connection leaves its
  replays running, then closes what the scenario left open.

### Remote driver

Feature `remote-driver` (karyos#585): a client of the karyosd that
Archive replays provisions, `$remote_client`, bound to the same client
as `$archive_client`, Linux only. A runner offers it with
`archive-replay`'s provisioning, and declares it absent elsewhere. Its
streams:

- **22:** a conflation table of 4 keys and 64-byte values. An offer's
  `reserved_value` is its key.
- **23:** guarded by guard `orders` (4 messages), which karyosd opens at
  start; offers need no subscriber.
- **24:** plain, neither conflated nor guarded; offers need no
  subscriber.
- **25:** a timed network stream (`--network on --timed-network 25:4`,
  owner item 65): a publication `$remote_client` adds with a `karyos:udp`
  URI is timed, with a schedule ring of 4 entries on its lane and the
  default schedule. A driver's own stream is never timed.
- **26:** plain, offers need no subscriber: the timed scenario's lane
  that is not timed.
- **27:** guarded by guard `limits` (4 messages), which karyosd opens at
  start, with a rate limit over each publication of one message a second
  and a burst of two (`--guard limits:27:1:4:1:2`, karyos#1429); offers
  need no subscriber.
- **28:** a timed network stream as 25 (`--timed-network 28:4`), for the
  B2 scheduled scenario (karyos#1429), since 25's publication is
  `publication.timed.offer`'s.
- **29:** four lanes (`--stream 29:1:allow-unconnected:lanes=4`,
  karyos#1433), neither conflated nor guarded; offers need no subscriber.
  Its publication offers on lanes 0 to 3, and a subscription of every
  lane (`subscription.add_every_lane`) reads them all.

The runner binds `$loopback_uri` to `karyos:udp?endpoint=127.0.0.1:<p>`,
a free loopback port `p`: a network subscription of `$remote_client`
there receives what its network publication of the same stream sends.

A client's heartbeat advances only when it is polled, and karyosd
releases a client that stays silent for its client liveness timeout; a
call of the released client answers `closed`. The runner therefore
serves `$remote_client` before every scenario and provisions it after
anything slow (the incompatible driver's stubs), so the client is silent
for one scenario at most (karyos#820). A scenario that does not use the
client must take less than karyosd's client liveness timeout (10 s).

A reader joins an image at its head (SPEC §4, "Monotonic limits and
joining"), and a network publication is connected once its receiver's
status messages are live (SPEC §4, "Connection"), before the client that
subscribed has attached the image. A message offered before that image is
attached may never reach the subscription (karyos#830). A scenario that
needs it to declares the wait itself: `subscription.await_image`
(feature `image-wait`), after the publication is added and before its
first offer or claim.

`subscription.await_image subscription=$s` waits until `$s` has reported
`count` images (default 1) since it was added, counting the image changes
that report an image available (`karyos_subscription_next_image_change`).
While it waits, the runner serves every open client of the scenario,
and runs every embedded driver the scenario did not start, so the
publisher's side moves as well as the subscriber's. It answers `ok` once
`count` is reached, with no result: a subscription may report more images
than it waited for (a reattach, another session). It answers
`status=timeout` when `count` is not reached within 10 s, and
`status=events_lost` when the subscription's image change queue dropped
changes (`karyos_subscription_image_changes_lost`), since a dropped change
may have been an image. That lost count is cumulative since the
subscription was added, not since the op started.

Each round reads the pending image changes with
`karyos_subscription_next_image_change`, then answers the first of these
that holds, in this order:

1. that call failed: its status;
2. `count` is reached: `ok`, even when changes were also dropped, since
   the images it counted were reported;
3. only now, with `count` not reached, the runner calls
   `karyos_subscription_image_changes_lost`. If that call fails, it
   answers its status;
4. the lost count is above 0: `events_lost`;
5. the deadline has passed: `timeout`.

So `ok` wins over a failing lost call and over `events_lost`, which wins
over `timeout`. A runner that reaches `count` does not call the lost
function in that round.
The runner waits nowhere else: it matches no URI and keys no session.

Each exclusive stream's publication is added at most once in the whole
suite run, since karyosd serves every scenario: a remote publication is
released asynchronously after its close, so a later `publication.add`
of the same stream, in any scenario, may be refused.

The driver works in another process, so a conflated view's values and a
guarded publication's outcome records arrive after the offer.
`conflated.poll`, `publication.poll_outcomes` and `subscription.poll`
take `until`: the
runner polls, serving the object's client, until the `delivered` total
reaches `until`, and answers that total, or fails at 10 s.

For the same reason an offer on a remote publication may answer
`back_pressured` or `admin_action` until its client has been served,
and a network publication's `not_connected` until its receiver's status
messages arrive. The runner retries every `publication.offer` and
`publication.offer_at` on a publication of a provided client
(`$remote_client` or `$archive_client`, one karyosd client) while it
answers any of the three, serving the client, and answers the first
other status, or the last one at 10 s. A scenario does not retry offers
itself.

On any other publication, except the `karyos:udp` ones that
`embedded-network` (Features) covers, the runner retries those two ops in
the same way while they answer `back_pressured`, and answers every other
status at once.
The embedded driver moves a publication's limit once in each of its cycles,
so on a busy host an offer that follows many others, as those of
`publication.offer_repeated`, may come before the cycle that admits it,
though no reader holds the publisher back (karyos#1551).

### Incompatible driver

Feature `incompatible-driver`: SPEC.md §13's "older protocol version
refused at admission", as the C ABI reports it. The runner provides two
admission directories, each served by `karyos-admission-stub`, which
answers every client's `Hello` with the admission codec of the pinned
core and nothing else:

- **`$refusing_dir`:** `Refused` with `INCOMPATIBLE_VERSION`.
- **`$other_version_dir`:** `Admitted` at the protocol version after the
  core's, `VERSION + 1`: a newer driver, which an older client meets.

`client.connect dir=…` connects there with `karyos_client_connect` and
answers `status=incompatible_driver` (`KARYOS_E_INCOMPATIBLE_DRIVER`),
binding no client. The stub is
`KARYOS_ADMISSION_STUB` when set, else `bin/karyos-admission-stub` of
the conformance test kit, else one built with `cargo build --release
--locked -p karyos-tools --features test-hooks --bin
karyos-admission-stub` from the pinned core; it is a test-kit binary
only, never in a product build. The runner starts one per directory,
each in a directory of its own:

```text
karyos-admission-stub --dir <directory> --mode refuse
karyos-admission-stub --dir <directory> --mode version
```

It waits until each directory's admission socket accepts a connection,
which it closes at once, and stops the stubs after the scenarios. That
the socket's file exists is not enough: the stub binds the socket before
it listens, and refuses a connection in between. Linux only, as the
admission socket is; a runner elsewhere, or one without the provisioning,
declares the feature absent.

### Fault hook

No call of the C ABI can make libkaryos panic, so the panic row of §13
("panic poisons the handle and does not unwind") needs a library built
for the test kit: karyos-ffi with its feature `test-hooks`, which
exports `karyos_test_panic_next_duty_cycle(uint64_t driver)`, declared
in `include/karyos_test_hooks.h` and never in `karyos.h`. It makes the
next `karyos_driver_do_work` on that driver panic while it holds the
driver. No release builds the feature: `make test-hooks-absent-check`,
part of pre-push, fails when the release library exports a
`karyos_test_` symbol or carries the hook's code. A runner offers
`fault-hook` only when its library exports the hook, and declares it
absent otherwise; the reference runner offers it under `--features
test-hooks` (the Linux gate's `--all-features`) and never against a
package.

### Bounds

A runner refuses, as a failure, a scenario file over 64 KiB, a line
over 4096 bytes or 64 tokens, a scenario over 1024 steps or 256
variables, and a suite over 4096 scenarios. Integers are bounded as in
Values; a runner holds them in a type that carries the whole range.

### Pinning

A run prints, before any outcome, the identities it ran with:

```text
suite <sha256> header <sha256> core <major.minor.patch> <library id>
```

- `suite`: SHA-256 over the suite's files, `FORMAT.md`, `index.txt`
  and every file under `scenarios/` (only `.kcs` files may be there,
  Files), sorted by their path under this directory as
  bytes, each hashed as its path in UTF-8, a NUL byte, its length as
  8 bytes big-endian, then its bytes.
- `header`: SHA-256 of the `karyos.h` the runner was compiled against,
  not one installed beside the library.
- `core`: the library's `karyos_abi_version`, then its identity: the
  SHA-256 of the `libkaryos` file the runner links, or for the
  reference runner `karyos-ffi` and the crate's version.

The Python binding wraps the Rust crates, not the C ABI: it prints the
suite, then its semantic target in place of the header and core,
`core <release> protocol <version>`, the core release and the protocol
version it was built against. A runner that prints this line is a
semantic runner, and checks versions as Versions, Semantic target says.
This line fixes the layers a runner executes, and no flag, feature or
step changes them: with `header` and an ABI `core`, both; with a semantic
target, the semantic layer only.

## Failures

A scenario fails, and is reported as failed, on any of these:

- an unknown `format`, keyword, function, op, argument, result, step,
  feature or status name (a status name the header does not define). A
  runner that meets a function, op or argument it does not know fails
  the scenario, never skips it, so an older runner never passes a newer
  scenario by ignoring part of it;
- a header line repeated, missing, or after a step; `since` missing in
  format 2; `since`, `feature`, `released`, `op` or `>=` in format 1;
- in a `released` scenario, a breach of Released headers;
- a step without its `expect`, an `expect` without a step, no step at
  all, or `call` and `op` in one scenario;
- an op used without the feature it needs, or an object argument not
  passed as a variable;
- a breach of the bounds (Format 2, Bounds);
- a malformed token or value (Lines and tokens, Values);
- an unbound variable in a `call`;
- a status that differs from the `expect`'s, an `expect` with a status
  for a function that returns none, or one without a status for a
  function that returns one;
- a result that differs from the `expect`'s, or was not written.

## Versions

The ABI version is independent of the workspace version. A runner calls
`karyos_abi_version` first, before any other call. This suite needs ABI
0.1.3 or a later 0.1.z (0.1.2 adds the roles calls,
`karyos_client_add_publication_with_roles` and
`karyos_client_add_subscription_as`, and
`karyos_publication_network_admission`, karyos#637; 0.1.3 adds
`karyos_driver_startup_complete` and `karyos_driver_readiness`,
karyos#794): before 1.0 a runner
accepts exactly the 0.y the suite targets, with at least its minimum
0.y.z, and checks it once, before any scenario; a library outside it
fails the run.

A feature may need a later ABI than the suite: `embedded-network` needs
0.1.4, which adds `karyos_driver_options.network` (karyos#735),
`stream-cap` needs 0.1.5, which adds `karyos_driver_options.max_stream_bytes`
(karyos#818), and `every-lane` and `poll-report` need 0.1.10, which adds
`karyos_subscription_options.lanes` (karyos#1433) and
`karyos_subscription_poll_with` (karyos#1455). A runner
offers such a feature only on a library at its floor or later, and
declares it absent otherwise; the rest of the suite runs as before.

A runner then compares each scenario's `abi` with the library's. A
scenario runs when the major versions are equal and:

- before 1.0 (major 0), the minor versions are equal, because a `0.y`
  minor may break (ffi-gap-analysis.md §4.5);
- from 1.0 on, the scenario's minor is not newer than the library's,
  because minors only add.

Any other scenario is skipped, never reported as passed.

### Semantic target

A runner with no ABI version (Pinning: a binding that wraps the Rust
crates, not the C ABI) targets a core release and a protocol version
instead. In place of the `karyos_abi_version` check it compares, first,
before any other call, the core release and the protocol version it
pins with `karyos::CORE_VERSION` and `karyos::PROTOCOL_VERSION` of the
crates it links; a mismatch fails the run, as a library outside the
range above does. In place of the library's ABI version, each
scenario's `abi` is compared, by the rules above, with the ABI version
that the pinned core release declares: the `karyos_abi_version` of that
release, which the one `abi_version=` line, the first, of
`crates/karyos-ffi/abi/manifest.txt` in that release's tagged source
records.

`op.library.version` (`library.version`) reports, for a semantic runner,
the core release and the protocol version of the crates it links, not
the ABI's `major` and `minor`. The runner checks them against its
pinned core release and protocol version in place of the scenario's
`major` and `minor` results, and a mismatch fails the scenario. The
scenario is required of a semantic runner from step B1, not B0, since
that runner's B0 calls no client API: at B0 it reports it `later`.

The runners that drive the C ABI keep the rules above unchanged.

## Reporting

A runner prints the pinning line first (Format 2, Pinning), then the
step it targets and its declared features,

```text
step <step> offers <feature ...|none> absent <feature ...|none>
```

in which every feature of Format 2, Features appears once, offered or
absent, then every scenario id with one outcome, and for a failure the
file and line of the step that failed. A semantic runner prints an
outcome for every scenario of the semantic layer and none for one of the
ABI layer, which its ledger accounts for (Semantic target ledger). The
outcomes:

- `passed`;
- `failed`;
- `skipped`: its `abi` does not run against the library, or for a
  semantic runner against the ABI version its pinned core release
  declares (Versions);
- `unsupported <feature>`: it needs a feature the runner declared
  absent. A feature the runner neither offers nor declares absent is a
  failure, never `unsupported`;
- `later`: its `since` step comes after the runner's step. For a
  semantic runner, `op.library.version`'s `since B0` reads as B1
  (Versions, Semantic target), so at B0 it is `later`.

A runner checks a scenario in that order, its `abi` (`skipped`), its
`since` (`later`), then its features (`unsupported`), and reports the
first that applies, so the reports of two runners of the same layers
compare line by line.

A scenario is required when its `abi` runs, its `since` is the runner's
step or earlier (for a semantic runner, with `op.library.version`'s
`since` read as B1), and the runner offers its features; a required
scenario passes or fails, and is never skipped. A binding release
requires no failure, no skip at the ABI version it targets (for a
semantic runner, at the core release it targets) and no
`later` at the step it releases (SPEC.md §13). A semantic runner's B0
release therefore carries `op.library.version` as `later`, the one
`later` that rule allows it at B0, and from B1 on the scenario is
required and passes or fails. Each `unsupported` is
one of the features its binding SPEC lets it lack at that step, and the
binding's runner states which features it offers and why it lacks the
others. The declaration line lets a release gate check the absent
features against the binding SPEC from the run's output alone. The
coverage map of a run is its rows with each scenario's outcome, so
applicable, missing and unsupported features are told apart
(ADR-0073, Coverage).

## Semantic target ledger

This section binds a semantic runner (Pinning) pinned to a suite that
holds it, and the release gate that judges the runner's binding. It is
the contract of ADR-0139. It changes nothing for a runner that drives the
C ABI. `../tests/support/semantic_target.rs` is its reference
implementation, and the controls beside it hold a failing case for each
error.

A run with no failure is not yet coverage: a semantic runner cannot
execute the ABI layer, so a row can pass a semantic scenario while
another of its obligations has only a `call`. The run therefore accounts
for every scenario, row and obligation in a ledger, against a manifest
reviewed before the run, and the gate derives the result again.

### Eligible suites

The suite of a core release tagged `v<release>` is eligible when its own
FORMAT.md has the marker of Files. The runner reads it first and applies
one contract to the whole run:

| Suite | Runner | Gate, at B0 | Gate, from B1 |
| --- | --- | --- | --- |
| Eligible | This section | Static validation, no coverage | Judged as below |
| Tagged, with no marker (`v0.1.0-alpha.8` and before) | Its released text alone: no check, ledger or manifest of this section | No rule and no credit | `diagnostic-only`, with or without a manifest or a ledger |
| Not tagged: a branch head, a working tree | The same | No rule and no credit | `pin-source` |

A pin names the commit of its tag as 40 hexadecimal digits in lower case;
in another spelling the suite is not tagged.

A manifest or a ledger written for a suite that is not eligible is never
evidence.

### Validation sources

A semantic runner reads and checks every file of the suite, both formats
and layers, as strictly as a runner that executes them. What a check needs
from outside the suite comes from the tagged source of the pinned release:

| Role | Path | What it gives |
| --- | --- | --- |
| `abi-version` | `crates/karyos-ffi/abi/manifest.txt` | The ABI version the release declares (Versions, Semantic target) |
| `header` | `crates/karyos-ffi/include/karyos.h` | The status names |
| `released-abi` | every file under `crates/karyos-ffi/abi/released/` | The struct sizes of Released headers |

The runner pins the SHA-256 of each, as it pins the suite's, and checks it
before it parses. A source that is absent, unpinned or of another digest
fails the run; the check it serves is never left out.

### Coverage manifest

A manifest states, for one binding SPEC revision, suite, semantic target
and platform, what the binding owes and where the suite proves it. It is
reviewed and pinned by its SHA-256 before the run, and one manifest serves
every step. It holds the lines, comments, tokens and strings of a scenario,
within the same bounds for a line, and at most 1 MiB. Its first line is
`manifest 1`. Every other line is a keyword and `name=value` fields, each
once and none empty; a list is one string of names separated by spaces.

| Line | Fields |
| --- | --- |
| `binding` | `name`, `spec` (the path of its SPEC), `revision` (the SPEC's) |
| `target` | `suite` (its hash), `core`, `protocol`, `platform` |
| `steps` | no field: the delivery steps it covers, ascending |
| `feature` | `name`; `ships`, the step from which the binding ships its surface; `absent`, the clause that permits its absence before that step, or at every step without one. One of the two at least. A binding must name `ships` for every feature whose surface it ships (below) |
| `row` | `name`; its index disposition, one of `scenarios` (the ids in the index's order), `pending` (the issue's number) and `outside` (the file under `crates/karyos-ffi/` and the test the index names); `behaviours`, or `none` with the reason it holds no obligation above the C ABI |
| `behaviour` | `id`, `row`, `step` (the first at which it is owed), `clause` (of the SPEC), `features` (`none`, or those that must all be offered, with `absence`, the clause that permits their absence); `scenarios`, the semantic scenarios that prove it, or `uncovered` with the reason the suite holds none |
| `scenario` | `id`; one of `covers` (the behaviours a semantic scenario proves), `tied` (the behaviours whose C ABI control an ABI layer scenario is) and `abi-only` (the reason it has no meaning above the C ABI) |

Every feature of Features, every row of the index and every scenario of
the suite has one entry, and every behaviour is listed by its row. A
scenario names behaviours of its own row only, and a behaviour and the
scenarios that cover it name each other. A clause is `section <n>`, the
heading `## <n>.` of the SPEC, or the first cell of a row of one of its
tables.

**A shipped surface must name `ships`.** Without it the entry permits the
absence at every step, and check 6 cannot tell that the binding ships the
surface: its behaviours would read `feature-absent` and no error would
show. Only the review of the manifest against the binding SPEC catches
that, so the review checks each feature that has no `ships`.

The `call` scenarios of the rows `reentrant poll` and `bounded poll stops on
callback failure` are never `abi-only`: ADR-0067 makes their contract every
binding's.

At a step, a behaviour is `not-due` before its own step, then
`feature-absent` when a feature it needs is absent, and `due` otherwise. A
due behaviour is covered when it has a scenario and every one it has
passed in this run. Nothing else covers it: not another scenario of its
row, a `call`, a unit test, or a run of another step, driver or runner. An
obligation marked `uncovered` still fails the step at which it is due.

### Proof ledger

Beside its report the runner writes a ledger: evidence, never an outcome.
Its lines, in this order:

```text
ledger 1 step <step> mark <static-validation|none>
suite <sha256> core <release> protocol <version> manifest <1 <sha256>|absent>
release <tag> commit <commit>
binding "<name>" revision "<revision>" platform "<platform>"
driver "<kind>" revision "<revision>" artifact "<sha256>"
spec "<path>" revision "<revision>"
source <role> <path> tag <tag> commit <commit> sha256 <sha256> [declares <abi version>]
feature <name> offered "<provisioning>"
feature <name> absent "<reason>" clause <"<clause>"|none>
scenario <id> format <n> layer semantic row "<row>" <reported <outcome>|unreported>
scenario <id> format <n> layer abi row "<row>" outside-layer <disposition>
row "<row>" <index disposition> behaviours <count> [none "<reason>"]
behaviour <id> step <step> clause "<clause>" features <names|none> scenarios <ids|none> state <not-due|feature-absent|due covered|due uncovered> [expected-uncovered "<reason>"]
totals scenarios <n> [format-<n>-<layer> <n> ...] reported <n> outside-layer <n> passed <n> failed <n> skipped <n> unsupported <n> later <n> rows <n> behaviours <n> not-due <n> feature-absent <n> due <n> covered <n> uncovered <n>
error <name> "<detail>"
```

There is a `source` line for each validation source, a `feature` line for
each feature in the order of Features, a `scenario` line for each file in
the suite's order, and a `row` line for each row of the manifest in its
order, followed by its behaviours. With no manifest there is no `spec`,
`row` or `behaviour` line, and an ABI layer scenario's disposition is
`disposition none`. `outside-layer` is an entry of the account. It is no
outcome and counts toward nothing. There is an `error` line for each
failure of checks 8 to 10.

### Checks

The runner checks in this order. A failure in 1 to 7 ends the run before
anything executes, with its file and line where there is one. After
execution 9 and 10 both run. The run's error is its first, and the ledger
records the others.

| | Error | Fails when |
| --- | --- | --- |
| 1 | `pin-mismatch` | The linked crates are not the pinned core release and protocol version, or the ABI version in use is not the one its source declares |
| 2 | `suite-file`, `source-pin` | The suite's file set, bounds, marker or hash; then a validation source |
| 3 | `parse` | Any scenario, of either format and layer |
| 4 | `index` | An id twice, or the index in either direction |
| 5 | `manifest-missing`, `manifest-pin`, `manifest-entry`, `manifest-drift` | No manifest, another digest, an entry that breaks Coverage manifest, or one that is not this suite's, target's, platform's or step's |
| 6 | `feature-provision` | An offered feature is not provisioned or is below its ABI floor, or an absent one has no reason, no clause, or a surface the binding ships at this step |
| 7 | `layer` | The outcome lines planned are not one for each semantic scenario and none for another |
| 8 | `failed` | An executed scenario failed |
| 9 | `static-only`, `empty-step`, `uncovered-obligation` | At B0: the run is presented as a pass, a behaviour is due, or a scenario needs execution. From B1: nothing was executed; a due behaviour is not covered |
| 10 | `totals` | Reported and outside the layer do not add up to the scenarios, or the outcomes to those reported |

At B0 a semantic run is static validation: it executes nothing, 6 and 8 do
not run, and 5 runs only where a manifest is pinned. It passes no
conformance and covers nothing.

### Release gate

From B1 a binding's claim to a step needs the gate. It reads the marker
first (Eligible suites). For an eligible suite it takes the pinned suite,
the validation sources, the manifest, the binding SPEC at the manifest's
revision, the report and the ledger, runs checks 1 to 7 again, derives
the ledger from the report and compares the two texts. It never settles a
claim from the ledger alone. Besides the errors above it fails with:

| Error | Fails when |
| --- | --- |
| `pin-source`, `diagnostic-only` | The suite is not eligible (above) |
| `gate-input` | An input is missing or unreadable, the report or the ledger is over 1 MiB, or the ledger is of an unknown version |
| `evidence` | A clause the manifest names is not in the SPEC, or the test of an `outside` row is not in the release's source. No result is taken from that test |
| `report` | The report is not written as below, or is not of this run: its first lines, its scenarios, or an outcome the step, features and ABI version do not allow |
| `ledger` | The ledger differs from the one derived |
| `driver-matrix` | A driver the binding SPEC requires, such as the released and the nightly one, has no report and ledger of its own, two of them record the same revision and artifact digest, one records either in a spelling the gate does not take (below), or the runs differ in more than the driver: in the binding build, platform, step, core release, suite, manifest or the digest of any validation source |

The report the gate takes is the two lines of Reporting, then one line
for each semantic scenario in the suite's order: its id, one space and
its outcome, with nothing before or after and no comment. A failure is
`failed "<reason>"`, one quoted string of one line, with the file and line
of the step in the reason. Every line ends with one line feed.

A driver is its revision and its artifact digest. The digest is 64
hexadecimal digits in lower case, and the revision is printable ASCII with
no space: a driver in another spelling is not identified. Two
revisions that differ only in the case of their ASCII letters are one. The
gate cannot tell that an abbreviated revision names the same commit as the
whole one; the provisioning records the whole one. One driver is never both
the released and the nightly one, so while the main branch still is the
released commit and builds the same artifact, the claim waits. The digest
alone does not decide: two revisions that build the same bytes are two
drivers, each with a run of its own. The gate cannot see that a run recorded
under two revisions was one run; the provisioning that records the revision
answers for it.

A ledger marked `static-validation` fails every claim with `static-only`.
No failure is reduced to a warning.

### Cluster behaviours

What the Cluster client owes above the C ABI, for the manifests of the
bindings that ship one. The ids are the ones a manifest uses; its binding
SPEC gives the clause and the step.

| Behaviour | Row | C ABI control | Semantic scenario |
| --- | --- | --- | --- |
| `cluster.outcomes.typed` | cluster client | `cluster.retry.outcomes` | `op.cluster.retry.outcomes` |
| `cluster.unknown.not.resent` | cluster client | `cluster.unknown.not.resubmitted` | `op.cluster.unknown.not.resubmitted` |
| `cluster.changes.followed` | cluster client | `cluster.leader.generation` | `op.cluster.leader.generation` |
| `cluster.resend.late.redirect` | cluster client | `cluster.delayed.redirects` | `op.cluster.delayed.redirects` |
| `cluster.resend.late.standby` | cluster client | `cluster.delayed.standby` | `op.cluster.delayed.standby` |
| `cluster.resend.late.no.leader` | cluster client | `cluster.delayed.no.leader` | `op.cluster.delayed.no.leader` |
| `cluster.close.twice` | double close | `cluster.double.close` | `op.cluster.double.close` |
| `cluster.statuses.typed` | typed status codes | `cluster.typed.statuses` | `op.cluster.typed.statuses` |
| `cluster.handler.reentrant` | reentrant poll | `cluster.poll.reentrant` | `op.cluster.handler.reentrant` |
| `cluster.handler.failure` | bounded poll stops on callback failure | `cluster.poll.bounded` | `op.cluster.handler.failure` |
| `cluster.handler.thread` | poll handler on the calling thread | none | `op.cluster.handler.thread` |

`struct.size.cluster` is `abi-only`. The last three are owed by a binding
whose Cluster client takes a handler, which offers `cluster-poll-handler`.

### Subscription handler behaviours

What a subscription's poll owes above the C ABI in a binding that hands its
messages to a handler, which offers `poll-handler`.

| Behaviour | Row | C ABI control | Semantic scenario |
| --- | --- | --- | --- |
| `subscription.handler.reentrant` | reentrant poll | `subscription.poll.reentrant` | `op.subscription.handler.reentrant` |
| `subscription.handler.failure` | bounded poll stops on callback failure | `subscription.poll.bounded` | `op.subscription.handler.failure` |
| `subscription.handler.thread` | poll handler on the calling thread | none | `op.subscription.handler.thread` |

A binding that ships either handler, pinned to a release whose suite has no
scenario for these behaviours, cannot claim the step that ships it:
`uncovered-obligation`.

## Index

`index.txt` holds one row per line, with `#` comments and blank lines as
in scenarios:

```text
<row name>: <scenario id> [<scenario id> ...]
<row name>: pending issue <N> <reason>
<row name>: outside <reason and the test that covers it>
```

The row name is the text before the first `:`, trimmed, not empty and
without `#`; rows are unique. After the `:` comes one of:

- one or more scenario ids separated by whitespace;
- `pending issue <N>` and a reason: no scenario covers the row yet, and
  quantstratum/karyos issue N is what closes it. A `pending` row without
  an issue number and a reason is a failure (a `#` reference would start
  a comment, so the number stands alone);
- `outside` and a reason: a test of karyos-ffi covers the row for good,
  and no portable runner can, so no scenario ever will; the reason names
  that test.

A row lists scenarios of either format and layer. A scenario's row is
the one its `covers` header names. Its `feature` headers are a separate
axis, what the scenario needs to run, and a check over this file
compares rows with `covers`, never with features: three scenarios need
`remote-driver` while the remote driver row lists two, because the
third, `publication.timed.offer`, covers typed status codes.

Scenario ids are stable: a scenario keeps its id when it changes, and
an id once used is never given to another scenario.

The map is checked both ways, and any breach is a failure:

- every id a row lists names an existing scenario whose `covers` is that
  row;
- every scenario is listed by the row its `covers` names, so a scenario
  appears under exactly one row.
