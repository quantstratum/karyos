<!-- SPDX-License-Identifier: Apache-2.0 -->

# karyos-driver

The Karyos driver. The embedded driver (`EmbeddedDriver`) owns the log buffers and their conductor in the application's process, admits clients and serves their commands. Around it are the admission server for client processes (Linux), and the network sender and receiver agents over `karyos-io`'s backends. The media driver process, `karyosd`, is in `karyos-tools` and is not published.

This crate is internal to Karyos and unstable in alpha, with no compatibility promise. It is not supported surface. The supported API, as the [Karyos README](https://github.com/quantstratum/karyos#readme) lists it:
- the `karyos` facade;
- `karyos-client` and `karyos-archive`;
- the analysis surface of `karyos-trace`;
- the C ABI, under its own `0.y.z` rule.

`karyos-cluster-sim` is the public simulation surface of the Cluster. The facade's `karyos::embedded` module is not supported surface either (owner decision D83).

This crate is published for consumers that run a driver in their own process from Rust, such as the Python binding (karyos#1447). Any release may change its API. Declare local streams on `EmbeddedDriver` with `EmbeddedDriver::declare_stream`, `LocalStreamConfig` and `LocalPublication` using only `karyos` and `karyos-driver`, without importing internal storage types (karyos#1476):

```rust
use karyos::{Client, Context, Lane, StreamId};
use karyos_driver::{EmbeddedDriver, LocalPublication, LocalStreamConfig, LossPolicy};

fn setup_local_stream() -> Result<(), Box<dyn std::error::Error>> {
    let mut driver = EmbeddedDriver::new()?;
    let handle = driver.declare_stream(LocalStreamConfig {
        stream_id: StreamId::new(1001),
        session_id: 0,
        lane: Lane::ZERO,
        term_length: 65_536,
        spare_slots: 3,
        max_subscribers: 4,
        mtu: 1408,
        max_reserved: 8_192,
        claim_deadline: 1_000_000_000,
        publication: LocalPublication::Exclusive,
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    })?;
    let _client = Client::with_conductor(driver.connect()?, Context::builder().build()?);
    driver.remove_stream(handle)?;
    Ok(())
}
```

Some public items are hidden from the documentation because they exist for this workspace's tests. They are not for use, and they may change or go away in any release:

- `DriverConfig::initial_term_id` and `NetworkStreamDefaults::initial_term_id`: leave them `None` (the default), so each publication draws its own initial term id. Build both structs with `..Default::default()` rather than naming every field.
- `EmbeddedDriver::network_subscription_address` and `EmbeddedDriver::add_stream_with_external_schedule`.
- Everything behind the `test-hooks` feature. Never enable that feature outside tests.

Part of [Karyos](https://github.com/quantstratum/karyos). Licensed under Apache-2.0.
