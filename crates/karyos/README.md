<!-- SPDX-License-Identifier: Apache-2.0 -->

# karyos

Public facade: re-exports the client API, defines karyos::Error, and behind features the Archive's and the Cluster's clients.

This crate is part of the supported alpha API. Alpha releases may still break APIs, wire formats and shared-memory layouts.

Two features, both off by default, add the client side of the Archive and of the Cluster, for a product or a language binding that builds on this crate alone:

| Feature | Module | What it exports |
| --- | --- | --- |
| `archive` | `karyos::archive` | The Archive's client: its control streams, the recording lister, the replayer and the rejoin's replay provider, with every type they name. These are the calls the C ABI's `karyos_archive_*` wrap. Supported, as `karyos-archive`'s client surface is. |
| `cluster` | `karyos::cluster` | The Cluster's client: its session, requests, answers and failover across generations, with every type they name. These are the calls the C ABI's `karyos_cluster_client_*` wrap. Alpha, with no compatibility promise yet. |

Their errors are variants of `karyos::Error`. Neither feature exports the Archive's server side (its agent, storage, integrity journals, retention and replication) or the Cluster's node, consensus core and administration.

Part of [Karyos](https://github.com/quantstratum/karyos). Licensed under Apache-2.0.
