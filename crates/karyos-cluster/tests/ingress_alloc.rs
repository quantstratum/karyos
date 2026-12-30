// SPDX-License-Identifier: Apache-2.0

//! An ingress's data path allocates nothing (rules/global_rules.md, buffers
//! reserved at initialisation): the first admitted submission encodes into
//! the buffer the ingress reserved when it was made, and a rejection
//! allocates nothing either.

#![allow(clippy::unwrap_used)]

use karyos_cluster::DedupConfig;
use karyos_cluster::dedup::Request;
use karyos_cluster::ingress::{
    Admitted, Candidate, Ingress, IngressConfig, Leader, Publication, Role, Route, Verdict,
};
use karyos_cluster::service::{
    ClusteredService, ContainerConfig, Context, CoreRefused, Propose, REQUEST, ServiceContainer,
};
use karyos_sys::alloc_count::{CountingAllocator, count};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

struct Quiet;

impl ClusteredService for Quiet {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }
    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}
    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

/// A core that copies each proposal into a buffer it reserved.
struct Reserved(Vec<u8>);

impl Propose for Reserved {
    fn propose(&mut self, payload: Vec<u8>) -> Result<(), CoreRefused> {
        self.propose_slice(&payload)
    }

    fn propose_slice(&mut self, payload: &[u8]) -> Result<(), CoreRefused> {
        self.0.clear();
        self.0.extend_from_slice(payload);
        Ok(())
    }
}

#[test]
fn the_first_submission_allocates_nothing() {
    let dedup = DedupConfig::default()
        .with_sessions(4)
        .with_window(4)
        .with_response_bytes(16)
        .with_ttl(1000);
    let container =
        ServiceContainer::new(Quiet, ContainerConfig::default().with_dedup(dedup)).unwrap();
    let mut core = Reserved(Vec::with_capacity(
        usize::try_from(REQUEST.max_length).unwrap(),
    ));
    let mut ingress = Ingress::new(
        IngressConfig {
            sessions: 2,
            lanes: 2,
        },
        |candidate: &Candidate<'_>| {
            if candidate.lane == 0 {
                Verdict::Admit
            } else {
                Verdict::Reject { reason: 1 }
            }
        },
    )
    .unwrap();
    let route = Route {
        publication: Publication(1),
        session: 1,
    };
    ingress.open(route, 7, 2).unwrap();
    let role = Role::Leader(Leader {
        node: 1,
        term: 1,
        generation: 1,
    });
    let command = [0x5a_u8; 256];
    let (admitted, seen) = count(|| {
        ingress.submit(
            route,
            0,
            Request::new(7, 1, 0, 0),
            &command,
            role,
            &container,
            &mut core,
        )
    });
    assert_eq!(admitted, Ok(Admitted::Proposed));
    assert_eq!(
        seen, 0,
        "{seen} allocations on the first admitted submission"
    );
    let (rejected, seen) = count(|| {
        ingress.submit(
            route,
            1,
            Request::new(7, 1, 1, 0),
            &command,
            role,
            &container,
            &mut core,
        )
    });
    assert!(matches!(rejected, Ok(Admitted::Rejected(_))));
    assert_eq!(seen, 0, "{seen} allocations on a rejection");
}
