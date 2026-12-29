// SPDX-License-Identifier: Apache-2.0

//! The counters that a backend names (ADR-0148). One that names none passes: no
//! total of it can fall. Nothing here knows what a name means, so a half that
//! counts twice in a total is not seen.

use karyos_io::backend::driver::{BackendCounter, BackendCounterKind, check_backend_counters};

use super::*;

pub(super) fn cases<H: Harness>() -> Vec<Case<H>> {
    const PEER: Need = Need::Peer;
    let case = |name: &str, needs: &[Need], run| Case {
        name: name.to_owned(),
        needs: needs.to_vec(),
        run: Body::Halves(run),
    };
    vec![
        case("counters_stay_the_set_that_they_were", &[], set),
        case(
            "counters_keep_their_totals_when_an_endpoint_ends",
            &[PEER],
            ends,
        ),
        case(
            "counters_keep_their_totals_after_a_refused_join",
            &[PEER, Need::TwoEndpoints],
            refused_join,
        ),
        case(
            "counters_keep_their_totals_when_halves_are_dropped",
            &[PEER],
            dropped,
        ),
    ]
}

/// A driver takes the set, and the backend names the same one again: before and
/// after an endpoint opens, is reset and retires.
fn set<H: Harness>(harness: &mut H) -> Done {
    let backend = harness.backend()?;
    let named = backend.backend_counters();
    check_backend_counters(&named)
        .map_err(|error| format!("a driver refuses the counters: {error}"))?;
    let again = |backend: &H::Backend, when: &str| {
        same(
            &format!("the counters {when}"),
            &backend.backend_counters(),
            &named,
        )
    };
    again(&backend, "when it is asked twice")?;
    let side = Side::new(backend, harness.address(), harness.limit())?;
    again(&side.backend, "with an endpoint")?;
    let side = turned(side, &[])?;
    again(&side.backend, "after a reset")?;
    again(&ended(side, &[])?, "after a retirement")
}

/// The counters of a backend as a driver reads them: always into the same values.
/// No total is lower in a read than in the one before it.
struct Totals {
    named: Vec<BackendCounter>,
    values: Vec<u64>,
}

impl Totals {
    /// The values now.
    fn new<B: Backend>(backend: &mut B) -> Result<Self, String> {
        let named = backend.backend_counters();
        let mut totals = Self {
            values: vec![0; named.len()],
            named,
        };
        totals.read(backend, "in the first read")?;
        Ok(totals)
    }

    /// A driver never asks a backend that names none.
    fn read<B: Backend>(&mut self, backend: &mut B, when: &str) -> Done {
        if self.values.is_empty() {
            return Ok(());
        }
        let before = self.values.clone();
        backend.read_backend_counters(&mut self.values);
        for ((counter, before), after) in self.named.iter().zip(before).zip(&self.values) {
            if counter.kind() == BackendCounterKind::Event && *after < before {
                return Err(format!(
                    "the total {:?} fell from {before} to {after} {when}",
                    counter.name()
                ));
            }
        }
        Ok(())
    }

    /// Runs `what` between two reads.
    fn over<B: Backend, T>(
        &mut self,
        backend: &mut B,
        what: &str,
        run: impl FnOnce(&mut B) -> T,
    ) -> Result<T, String> {
        self.read(backend, &format!("before {what}"))?;
        let result = run(backend);
        self.read(backend, &format!("over {what}"))?;
        Ok(result)
    }
}

/// Over each step of a reset and of a retirement, after datagrams went both ways.
fn ends<H: Harness>(harness: &mut H) -> Done {
    let (here, _there) = both(harness)?;
    let epoch = here.tx.capabilities().epoch;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        limit,
        ..
    } = here;
    let (backend, time) = (&mut backend, (began, limit));
    let mut totals = Totals::new(backend)?;
    let close = |tx, rx| {
        (
            <H::Backend as Backend>::TxSeat::close(tx),
            <H::Backend as Backend>::RxSeat::close(rx),
        )
    };

    let backs = totals.over(backend, "a close of both halves", |_| close(tx, rx))?;
    totals.over(backend, "a join", |backend| {
        join(backend, &mut endpoint, backs)
    })??;
    let _ = totals.over(backend, "a reset", |backend| {
        steps(backend, time, false, |backend, report| {
            backend.reset(&mut endpoint, report)
        })
    })??;
    let (tx, rx) = totals.over(backend, "a reopen", |backend| {
        next_epoch(backend, &mut endpoint, &EndpointRequest::new(local), epoch)
    })??;

    let backs = totals.over(backend, "a second close", |_| close(tx, rx))?;
    totals.over(backend, "a second join", |backend| {
        join(backend, &mut endpoint, backs)
    })??;
    let _ = totals.over(backend, "a retirement", |backend| {
        steps(backend, time, false, |backend, report| {
            backend.retire(&mut endpoint, report)
        })
    })??;
    totals.over(backend, "the drop of an endpoint", |_| drop(endpoint))?;
    totals.over(backend, "a poll", |backend| poll(backend, began))?
}

/// Over a join of the halves of two endpoints, and the drop of what the other
/// two left.
fn refused_join<H: Harness>(harness: &mut H) -> Done {
    let (here, _there) = both(harness)?;
    let Side {
        tx,
        rx,
        mut endpoint,
        mut backend,
        local,
        began,
        ..
    } = here;
    let other = second(&mut backend, local)?;
    let backend = &mut backend;
    let mut totals = Totals::new(backend)?;
    let (other, (other_tx, other_rx)) =
        totals.over(backend, "a close of a second endpoint", |_| other.close())?;
    let (tx, rx) = totals.over(backend, "a close of both halves", |_| {
        (
            <H::Backend as Backend>::TxSeat::close(tx),
            <H::Backend as Backend>::RxSeat::close(rx),
        )
    })?;
    let refused = totals.over(backend, "a refused join", |backend| {
        backend.join(&mut endpoint, tx, other_rx)
    })?;
    same(
        "a join of the halves of two endpoints",
        &refused,
        &Err(OpenError::HalvesNotJoined),
    )?;
    totals.over(backend, "the drop of what halves gave back", |_| {
        drop((other_tx, rx));
    })?;
    totals.over(backend, "the drop of two endpoints", |_| {
        drop((endpoint, other));
    })?;
    totals.over(backend, "a poll", |backend| poll(backend, began))?
}

/// Over the drop of each half without a close, as of an agent that failed.
fn dropped<H: Harness>(harness: &mut H) -> Done {
    let (here, _there) = both(harness)?;
    let Side {
        tx,
        rx,
        endpoint,
        mut backend,
        began,
        ..
    } = here;
    let backend = &mut backend;
    let mut totals = Totals::new(backend)?;
    totals.over(backend, "the drop of a TX half", |_| drop(tx))?;
    totals.over(backend, "the drop of an RX half", |_| drop(rx))?;
    totals.over(backend, "the drop of an endpoint", |_| drop(endpoint))?;
    totals.over(backend, "a poll", |backend| poll(backend, began))?
}
