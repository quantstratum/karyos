// SPDX-License-Identifier: Apache-2.0

//! A daemon over the frozen backend, as the binary of its author starts one.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use frozen_backend::port::Network;
use karyos_client::ipc::RemoteClient;
use karyos_client::{Client, Context, MessageLimit, OfferError, StreamId};
use karyos_tools::args::{self, Command, Options};
use karyos_tools::config::{IoBackend, IoSchema, TableError};
use karyos_tools::daemon::{Daemon, EXIT_CLEAN};
use karyos_tools::signals;

const LIMIT: Duration = Duration::from_secs(30);

/// The backend in a configuration.
struct Table;

impl IoBackend for Table {
    const NAME: &'static str = "frozen";
    type Table = ();

    fn validate((): &()) -> Result<(), TableError> {
        Ok(())
    }

    fn capabilities() -> &'static [&'static str] {
        &[]
    }
}

fn options(dir: &Path) -> Options {
    let mut schema = IoSchema::core();
    schema.register::<Table>().unwrap();
    let dir = dir.to_str().unwrap();
    let args = ["--dir", dir, "--network", "on", "--io-backend", "frozen"];
    match args::parse_with(args.into_iter().map(Into::into), &schema).unwrap() {
        Command::Run(options) => *options,
        other => panic!("{other:?}"),
    }
}

fn connect(dir: &Path) -> Client<RemoteClient> {
    let began = Instant::now();
    loop {
        let context = Context::builder().dir(dir).timeout(Duration::from_secs(5));
        match Client::connect(context.build().unwrap()) {
            Ok(client) => return client,
            Err(error) => assert!(began.elapsed() < LIMIT, "{error}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Messages between two endpoints of the daemon. The port is one of the network in
/// memory, so nothing else on the host can have it.
fn exchange(client: &mut Client<RemoteClient>) {
    let uri = "karyos:udp?endpoint=127.0.0.1:7001";
    let stream = StreamId::new(7);
    let mut reading = client.add_subscription(uri, stream).unwrap();
    let uri = format!("{uri}|interface=127.0.0.1");
    let mut publication = client.add_exclusive_publication(&uri, stream).unwrap();
    let began = Instant::now();
    let mut seen = 0;
    while seen < 16 {
        assert!(began.elapsed() < LIMIT, "{seen} messages");
        let _ = client.poll();
        if reading.image_count() > 0 {
            match publication.offer(b"over the frozen backend") {
                Ok(_)
                | Err(
                    OfferError::BackPressured | OfferError::AdminAction | OfferError::NotConnected,
                ) => {}
                Err(error) => panic!("{error}"),
            }
        }
        let limit = MessageLimit::new(16);
        let _ = reading.poll(|_, _| seen += 1, limit).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_daemon_serves_a_client() {
    let dir = std::env::temp_dir().join(format!("karyos-frozen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let options = options(&dir.join("ipc"));
    let stop = signals::stop_flag().unwrap();
    let stopped = stop.clone();
    let (tell, told) = channel();
    // The backend is made on the thread of the daemon, as it need not be `Send`.
    let daemon = std::thread::spawn(move || {
        let port = Network::default().port(Duration::from_millis(500));
        let started = Daemon::start_with(&options, port).unwrap();
        let _ = tell.send(started.run(&stopped).code());
    });
    let mut client = connect(&dir.join("ipc"));
    exchange(&mut client);
    drop(client);
    stop.store(true, Ordering::Release);
    assert_eq!(told.recv_timeout(LIMIT).unwrap(), EXIT_CLEAN);
    daemon.join().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
