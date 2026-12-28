// SPDX-License-Identifier: Apache-2.0

//! What a backend promises for managed guards (ADR-0149). One that promises
//! nothing passes: the driver refuses them over it. Nothing here sees when the
//! kernel or the device takes a datagram, so a `t1` that comes before it is not
//! seen.

use karyos_io::backend::Handoff;
use karyos_sys::host_clock::host_monotonic_ns;

use super::*;

pub(super) fn cases<H: Harness>() -> Vec<Case<H>> {
    let case = |name: &str, needs: &[Need], run| Case {
        name: name.to_owned(),
        needs: needs.to_vec(),
        run: Body::Halves(run),
    };
    vec![
        case("managed_guards_get_one_answer", &[], answer),
        case(
            "managed_guards_learn_of_each_handoff",
            &[Need::Peer],
            handoffs,
        ),
    ]
}

/// The answer is the same before and after an endpoint opens, is reset and
/// retires.
fn answer<H: Harness>(harness: &mut H) -> Done {
    let backend = harness.backend()?;
    let first = backend.supports_managed_guards();
    let again = |backend: &H::Backend, when: &str| {
        same(
            &format!("the answer for managed guards {when}"),
            &backend.supports_managed_guards(),
            &first,
        )
    };
    again(&backend, "when it is asked twice")?;
    let side = Side::new(backend, harness.address(), harness.limit())?;
    again(&side.backend, "with an endpoint")?;
    let side = turned(side, &[])?;
    again(&side.backend, "after a reset")?;
    again(&ended(side, &[])?, "after a retirement")
}

/// A gate that reads the clock at its check, as that of a managed guard does.
struct Measured {
    permit: Permit,
    checked: u64,
    handoffs: Vec<Handoff>,
}

impl SenderGate for Measured {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        self.checked = host_monotonic_ns();
        self.permit.check(candidate)
    }

    fn handed_over(&mut self, handoff: Handoff) {
        self.handoffs.push(handoff);
    }
}

/// Each permitted flush that exposes anything tells the gate once, with the
/// length of the permitted prefix and times of the clock of the check that lie
/// between the check and the end of the flush. One that is denied does not. In the
/// first epoch and in the next.
fn handoffs<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    if !here.backend.supports_managed_guards() {
        return Ok(());
    }
    for epoch in ["the first epoch", "the epoch after a reset"] {
        let (route, queue) = open_queue(&mut here.tx, there.local)?;
        let mut items = Vec::new();
        let mut exposed = Vec::new();
        for permit in [0, 1, 2] {
            exposed.extend(
                handed(&mut here, &mut there, queue, permit, &mut items).map_err(|error| {
                    format!("a flush with a permit of {permit} in {epoch}: {error}")
                })?,
            );
        }
        while here
            .tx
            .cancel_pending(queue, &mut TxReport::new())
            .map_err(|error| format!("the items do not come back: {error}"))?
            .more
        {}
        // What else arrives is the matter of other cases.
        let seen = before_the_last(&mut here, &mut there)?;
        for ticket in exposed {
            let arrived = items.iter().any(|item: &Item| {
                item.ticket == ticket && seen.iter().any(|came| came.bytes == item.bytes)
            });
            holds(
                &format!("a datagram that a flush submitted in {epoch} does not arrive"),
                arrived,
            )?;
        }
        close_queue(&mut here.tx, route, queue)?;
        here = turned(here, &[])?;
        greet(&mut here, &mut there).map_err(|error| format!("after a reset: {error}"))?;
    }
    Ok(())
}

/// Offers more than `permit` items until a flush exposes one of the permitted
/// ones, and gives the tickets of what it exposed. A permit is no exposure: a
/// flush can find no room, and the next one asks the gate again. With a permit of
/// 0, until the gate denies. `items` gets what is queued for it.
fn handed<S: Backend, R: Backend>(
    here: &mut Side<S>,
    there: &mut Side<R>,
    queue: TxQueueId,
    permit: u16,
    items: &mut Vec<Item>,
) -> Result<Vec<TxTicket>, String> {
    let began = Instant::now();
    let mut waiting = Vec::new();
    loop {
        for _ in waiting.len()..3 {
            has_slot(here, there, queue)?;
            let token = u64::try_from(items.len()).unwrap_or(u64::MAX);
            let bytes = format!("measured {token}").into_bytes();
            let ticket = send(&mut here.tx, queue, token, &bytes)?;
            waiting.push(ticket);
            items.push(Item {
                ticket,
                token,
                bytes,
            });
        }
        let (stop, entries) = told(&mut here.tx, queue, permit)?;
        waiting.retain(|ticket| {
            !entries.iter().any(|entry| {
                entry.ticket == *ticket && !matches!(entry.outcome, TxItemOutcome::Pending { .. })
            })
        });
        let exposed: Vec<_> = submitted_of(&entries).collect();
        here.sent.extend(&exposed);
        match stop {
            FlushStop::GateDenied if permit == 0 => return Ok(exposed),
            FlushStop::Exposed
            | FlushStop::ErrorLost
            | FlushStop::PeerError
            | FlushStop::WouldBlock
            | FlushStop::NoBuffers
            | FlushStop::Interrupted
            | FlushStop::Queue(QueueError::NotActive)
                if permit > 0 =>
            {
                if !exposed.is_empty() {
                    return Ok(exposed);
                }
            }
            FlushStop::Queue(QueueError::NotActive) => {}
            other => return Err(format!("it stops with {other:?}")),
        }
        if began.elapsed() >= here.limit {
            return Err(format!("nothing is exposed within {:?}", here.limit));
        }
        here.drive()?;
        there.drive()?;
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// One flush: how it stopped and what it reported. Its gate learns of one handoff
/// if it exposed anything. Of a permit that exposed nothing it may learn.
fn told(
    tx: &mut impl TxHalf,
    queue: TxQueueId,
    permit: u16,
) -> Result<(FlushStop, Vec<TxEntry>), String> {
    let mut gate = Measured {
        permit: Permit::new(permit),
        checked: 0,
        handoffs: Vec::new(),
    };
    let request = FlushRequest {
        queue,
        max_datagrams: NonZeroU16::MAX,
        max_bytes: u32::MAX,
    };
    let mut report = TxReport::new();
    let outcome = tx.flush(request, &mut gate, &mut report);
    let end = host_monotonic_ns();
    let entries = drain(&mut report);
    let exposes = submitted_of(&entries).next().is_some() || outcome.submitted > 0;
    let asked = gate.permit.asked.len();
    holds("the gate is asked more than once", asked <= 1)?;
    let counts: Vec<_> = gate.handoffs.iter().map(|handoff| handoff.count).collect();
    let silent = counts.is_empty() && !exposes;
    if !silent {
        let wanted = if permit == 0 || asked == 0 {
            Vec::new()
        } else {
            vec![permit]
        };
        same("the permits of the handoffs", &counts, &wanted)?;
    }
    for Handoff { t0, t1, .. } in gate.handoffs {
        let (Some(t0), Some(t1)) = (t0, t1) else {
            return Err(format!("a handoff without its times: {t0:?}, {t1:?}"));
        };
        let times = [gate.checked, t0, t1, end];
        holds(
            &format!("the check, t0, t1 and the end are not in this order: {times:?}"),
            times.is_sorted(),
        )?;
    }
    Ok((outcome.stop, entries))
}
