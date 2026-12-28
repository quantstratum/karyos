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

/// Each flush that sends tells the gate once, with times of the clock of the
/// check that lie between the check and the end of the flush. One that sends
/// nothing does not. In the first epoch and in the next.
fn handoffs<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    if !here.backend.supports_managed_guards() {
        return Ok(());
    }
    for epoch in ["the first epoch", "the epoch after a reset"] {
        let (route, queue) = open_queue(&mut here.tx, there.local)?;
        let _ = queued(&mut here.tx, queue, 3)?;
        for (permit, sent) in [(0, 0), (1, 1), (2, 2)] {
            let what = format!("a flush with a permit of {permit} in {epoch}");
            told(&mut here.tx, queue, permit, sent).map_err(|error| format!("{what}: {error}"))?;
        }
        // What arrives is the matter of other cases.
        let _ = before_the_last(&mut here, &mut there)?;
        close_queue(&mut here.tx, route, queue)?;
        here = turned(here, &[])?;
        greet(&mut here, &mut there).map_err(|error| format!("after a reset: {error}"))?;
    }
    Ok(())
}

/// One flush, whose gate learns of a handoff of `sent` datagrams, or of none.
fn told(tx: &mut impl TxHalf, queue: TxQueueId, permit: u16, sent: u16) -> Done {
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
    let _ = tx.flush(request, &mut gate, &mut TxReport::new());
    let end = host_monotonic_ns();
    let counts: Vec<_> = gate.handoffs.iter().map(|handoff| handoff.count).collect();
    let wanted = if sent == 0 { Vec::new() } else { vec![sent] };
    same("the datagrams of the handoffs", &counts, &wanted)?;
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
    Ok(())
}
