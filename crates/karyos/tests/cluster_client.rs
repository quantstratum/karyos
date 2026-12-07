// SPDX-License-Identifier: Apache-2.0

//! A binding of the Cluster's client on the facade alone (karyos#1427): a
//! language binding that wraps the Rust API builds on `karyos` with its
//! `cluster` feature and nothing else of Karyos. This test stands for
//! one. It names only `karyos` paths (`karyos-tools`'
//! `tests/supported_paths.rs` holds it to that) and drives a client
//! through what the C ABI's `karyos_cluster_client_*` do: a session
//! opened, a request sent and answered, a redirect to another leader, a
//! failover to a higher generation, an answer of an older one refused,
//! and the errors that reach `karyos::Error`.
//!
//! No Cluster runs: a node is not part of the facade, so the test plays
//! the answers a binding's transport would carry to the client.

#![cfg(feature = "cluster")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos::cluster::{
    Accepted, Answer, ClusterClient, ClusterId, DedupConfig, Delivery, Event, RegisterError,
    Registered, Reply, Stamp, SubmitError,
};

/// The cluster the client accepts, and one it does not.
const PRIMARY: ClusterId = ClusterId([1; 32]);
const FOREIGN: ClusterId = ClusterId([9; 32]);
/// The client's identity.
const CLIENT: u64 = 7;

fn from(generation: u64) -> Stamp {
    Stamp {
        cluster: PRIMARY,
        generation,
    }
}

#[test]
fn a_binding_opens_sends_and_fails_over_through_the_facade() {
    let mut events: Vec<Event> = Vec::new();
    let mut client = ClusterClient::new(CLIENT, Some(1), Accepted::only(PRIMARY));

    // karyos_cluster_client_submit before a session: refused, and the
    // error is one of the facade's.
    let refused = client.submit().unwrap_err();
    assert_eq!(refused, SubmitError::NotRegistered);
    assert_eq!(
        karyos::Error::from(refused),
        karyos::Error::ClusterSubmit(SubmitError::NotRegistered)
    );

    // karyos_cluster_client_registered: the session and its bounds.
    let bounds = DedupConfig::default().with_window(4);
    client
        .registered(Registered::new(1, bounds), from(1), &mut |event| {
            events.push(event);
        })
        .unwrap();
    assert_eq!(events, []);
    assert_eq!(client.bounds(), Some(bounds));
    assert_eq!((client.leader(), client.generation()), (Some(1), 1));

    // A request: the send to offer, and its answer.
    let send = client.submit().unwrap();
    assert_eq!((send.to, send.cluster), (1, PRIMARY));
    assert_eq!((send.request.client, send.request.epoch), (CLIENT, 1));
    client.replied(
        send.key,
        from(1),
        Reply::Outcome(Answer::Applied),
        &mut |event| {
            events.push(event);
        },
    );
    assert_eq!(
        events,
        [Event::Completed {
            sequence: send.request.sequence,
            answer: Answer::Applied,
        }]
    );
    events.clear();

    // A redirect: the same request, sent again to the leader named.
    let send = client.submit().unwrap();
    client.replied(
        send.key,
        from(1),
        Reply::Redirect { leader: Some(2) },
        &mut |event| events.push(event),
    );
    assert_eq!(client.leader(), Some(2));
    let &[Event::Resend(again)] = events.as_slice() else {
        panic!("no resend: {events:?}");
    };
    assert_eq!(again.request, send.request);
    match client.resend_now(&again) {
        Delivery::Send(resent) => assert_eq!((resent.to, resent.request), (2, send.request)),
        other => panic!("not resent: {other:?}"),
    }
    events.clear();

    // A failover across generations: the request still outstanding may
    // have been applied by the old leader, so it is unknown.
    client.leader_changed(Some(3), from(2), &mut |event| events.push(event));
    assert_eq!(
        events,
        [Event::Unknown {
            client: CLIENT,
            sequence: send.request.sequence,
        }]
    );
    assert_eq!((client.leader(), client.generation()), (Some(3), 2));
    events.clear();

    // An answer of the older generation is refused.
    client.replied(
        again.key,
        from(1),
        Reply::Outcome(Answer::Applied),
        &mut |event| {
            events.push(event);
        },
    );
    assert_eq!(
        events,
        [Event::StaleGeneration {
            generation: 1,
            highest: 2,
        }]
    );
    events.clear();

    // A registration from a cluster the client does not accept: refused,
    // and the error is one of the facade's.
    let foreign = Stamp {
        cluster: FOREIGN,
        generation: 3,
    };
    let refused = client
        .registered(Registered::new(2, bounds), foreign, &mut |event| {
            events.push(event);
        })
        .unwrap_err();
    assert_eq!(refused, RegisterError::ForeignCluster { received: FOREIGN });
    assert_eq!(
        karyos::Error::from(refused),
        karyos::Error::ClusterRegister(RegisterError::ForeignCluster { received: FOREIGN })
    );
    assert_eq!(events, [Event::ForeignCluster { received: FOREIGN }]);
}
