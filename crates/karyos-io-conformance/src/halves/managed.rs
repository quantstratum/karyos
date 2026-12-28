// SPDX-License-Identifier: Apache-2.0

//! What a backend promises for managed guards (ADR-0149). One that promises
//! nothing passes: the driver refuses them over it. Nothing here sees when the
//! kernel or the device takes a datagram, so a `t1` that comes before it is not
//! seen.

use std::collections::HashMap;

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

/// How much of an offer a gate permits.
#[derive(Debug, Clone, Copy)]
enum Plan {
    AtMost(u16),
    All,
    Nothing,
}

/// One answer of the gate: when it read the clock, what it was offered, and how
/// many of these it permitted.
struct Decision {
    at: u64,
    tokens: Vec<u64>,
    permit: usize,
}

/// A gate that reads the clock at its check, as that of a managed guard does, and
/// never permits more than it is offered. It keeps its answers and what it is told.
struct Recorder {
    plan: Plan,
    decisions: Vec<Decision>,
    handoffs: Vec<Handoff>,
}

impl SenderGate for Recorder {
    fn check(&mut self, candidate: &Exposure<'_>) -> GateDecision {
        let at = host_monotonic_ns();
        let tokens: Vec<_> = candidate.tokens.iter().map(|token| token.get()).collect();
        let permit = match self.plan {
            Plan::AtMost(most) => tokens.len().min(usize::from(most)),
            Plan::All => tokens.len(),
            Plan::Nothing => 0,
        };
        self.decisions.push(Decision { at, tokens, permit });
        u16::try_from(permit)
            .ok()
            .and_then(NonZeroU16::new)
            .map_or(GateDecision::Deny, |count| GateDecision::Permit { count })
    }

    fn handed_over(&mut self, handoff: Handoff) {
        self.handoffs.push(handoff);
    }
}

/// One flush: what its gate knows, what it reported, and when it was over.
struct Flushed {
    gate: Recorder,
    entries: Vec<TxEntry>,
    stop: FlushStop,
    end: u64,
}

/// What everyone saw of one queue: the gates and the reports of its flushes, what a
/// cancel gave back, and what arrived. [`agrees`](Self::agrees) compares them, and
/// nothing before it judges a flush. So a flush may find no room or no link, may
/// submit a part, and may offer one datagram at a time.
#[derive(Default)]
struct Record {
    items: Vec<Item>,
    flushes: Vec<Flushed>,
    back: Vec<TxEntry>,
    arrived: Vec<Arrived>,
}

/// Datagrams that wait before each flush.
const WAITING: usize = 3;

impl Record {
    /// Offers the queue once more, with [`WAITING`] items in it. Gives something once
    /// the gate has denied, for [`Plan::Nothing`], or a datagram was submitted.
    /// `waiting` has the items that are still in the queue.
    fn offer(
        &mut self,
        tx: &mut impl TxHalf,
        queue: TxQueueId,
        plan: Plan,
        waiting: &mut Vec<TxTicket>,
    ) -> Result<Option<Vec<TxTicket>>, String> {
        while waiting.len() < WAITING {
            let token = u64::try_from(self.items.len()).unwrap_or(u64::MAX);
            let bytes = format!("measured {token}").into_bytes();
            let Some(ticket) = try_send(tx, queue, token, &bytes)? else {
                return Ok(None);
            };
            waiting.push(ticket);
            self.items.push(Item {
                ticket,
                token,
                bytes,
            });
        }
        let request = FlushRequest {
            queue,
            max_datagrams: NonZeroU16::MAX,
            max_bytes: u32::MAX,
        };
        let mut gate = Recorder {
            plan,
            decisions: Vec::new(),
            handoffs: Vec::new(),
        };
        let mut report = TxReport::new();
        let stop = tx.flush(request, &mut gate, &mut report).stop;
        let end = host_monotonic_ns();
        let entries = drain(&mut report);
        waiting.retain(|ticket| {
            !entries.iter().any(|entry| {
                entry.ticket == *ticket && !matches!(entry.outcome, TxItemOutcome::Pending { .. })
            })
        });
        let submitted: Vec<_> = submitted_of(&entries).collect();
        let done = match plan {
            Plan::Nothing => !gate.decisions.is_empty(),
            Plan::AtMost(_) | Plan::All => !submitted.is_empty(),
        };
        self.flushes.push(Flushed {
            gate,
            entries,
            stop,
            end,
        });
        // Also when it is not what the plan waits for: a reset can name it.
        Ok((done || !submitted.is_empty()).then_some(submitted))
    }

    /// The one rule: what a report says was submitted is a head that the gate of the
    /// same flush permitted, the gate learns of it once, and just that arrives.
    ///
    /// A backend can need many flushes, so each of them is looked at once.
    fn agrees(&self) -> Done {
        step("the gates, the reports and what arrived are compared");
        let mut others: HashMap<&[u8], usize> = HashMap::new();
        for came in &self.arrived {
            let count = others.entry(&came.bytes).or_default();
            *count = count.saturating_add(1);
        }
        // How often each item arrived, and its last entry: before that one it was
        // still in the queue. The token of an item is its place.
        let arrivals: Vec<_> = self
            .items
            .iter()
            .map(|item| others.remove(item.bytes.as_slice()).unwrap_or(0))
            .collect();
        let mut last = vec![None; self.items.len()];
        let of_flushes = self.flushes.iter().flat_map(|flushed| &flushed.entries);
        for entry in of_flushes.chain(&self.back) {
            let known = place(entry.token.get())
                .and_then(|at| self.items.get(at).zip(last.get_mut(at)))
                .filter(|(item, _)| item.ticket == entry.ticket);
            let Some((_, last)) = known else {
                return Err(format!("a report names no item of the queue: {entry:?}"));
            };
            *last = Some(entry.outcome);
        }
        for flushed in &self.flushes {
            flushed.agrees(&arrivals)?;
        }
        for ((item, arrived), last) in self.items.iter().zip(&arrivals).zip(last) {
            let right = match last {
                Some(TxItemOutcome::Submitted { .. }) => *arrived == 1,
                Some(TxItemOutcome::Unknown) => *arrived <= 1,
                Some(TxItemOutcome::Returned { .. } | TxItemOutcome::Pending { .. }) | None => {
                    *arrived == 0
                }
            };
            if !right {
                return Err(format!(
                    "item {} arrived {arrived} times, and its last report is {last:?}",
                    item.token
                ));
            }
        }
        let mut arrived = self.arrived.iter();
        match arrived.find(|came| others.contains_key(came.bytes.as_slice())) {
            Some(came) => Err(format!("something else arrived: {came:?}")),
            None => Ok(()),
        }
    }
}

/// The place in [`Record::items`] of the item with `token`.
fn place(token: u64) -> Option<usize> {
    usize::try_from(token).ok()
}

impl Flushed {
    /// Whether its gate and its report agree. `arrivals` says how often each item
    /// arrived.
    fn agrees(&self, arrivals: &[usize]) -> Done {
        let Recorder {
            plan,
            decisions,
            handoffs,
        } = &self.gate;
        let what = format!(
            "a flush with a permit of {plan:?} that stops with {:?}",
            self.stop
        );
        holds(
            &format!("{what} asks the gate more than once"),
            decisions.len() <= 1,
        )?;
        let decision = decisions.first();
        let permitted = decision.map_or(&[][..], |asked| {
            asked.tokens.get(..asked.permit).unwrap_or_default()
        });
        let (mut submitted, mut unknown) = (Vec::new(), Vec::new());
        for entry in &self.entries {
            match entry.outcome {
                TxItemOutcome::Submitted { .. } => submitted.push(entry.token.get()),
                TxItemOutcome::Unknown => unknown.push(entry.token.get()),
                TxItemOutcome::Returned { .. } | TxItemOutcome::Pending { .. } => {}
            }
        }
        // One that is unknown may stand anywhere in a report, so it only has to be
        // permitted. The others leave in the order of the gate.
        let others: Vec<_> = permitted
            .iter()
            .copied()
            .filter(|token| !unknown.contains(token))
            .collect();
        holds(
            &format!(
                "{what} submits {submitted:?} and does not know of {unknown:?}, and its gate \
                 permitted {permitted:?}"
            ),
            unknown.iter().all(|token| permitted.contains(token)) && others.starts_with(&submitted),
        )?;
        // Of one that is unknown only its arrival shows that it was exposed.
        let arrived = |token: &u64| place(*token).and_then(|at| arrivals.get(at)) > Some(&0);
        let exposes = !submitted.is_empty() || unknown.iter().any(arrived);
        let told: Vec<_> = handoffs
            .iter()
            .map(|handoff| usize::from(handoff.count))
            .collect();
        // Of a permit that exposed nothing the gate may learn.
        let silent = told.is_empty() && !exposes;
        if !silent {
            let once = if permitted.is_empty() {
                Vec::new()
            } else {
                vec![permitted.len()]
            };
            same(&format!("the permits that {what} tells"), &told, &once)?;
        }
        for Handoff { t0, t1, .. } in handoffs {
            let (Some(at), Some(t0), Some(t1)) = (decision.map(|asked| asked.at), *t0, *t1) else {
                return Err(format!("{what} tells no times: {t0:?}, {t1:?}"));
            };
            let times = [at, t0, t1, self.end];
            holds(
                &format!("the check, t0, t1 and the end of {what} are not in order: {times:?}"),
                times.is_sorted(),
            )?;
        }
        Ok(())
    }
}

/// Each permitted flush that exposes anything tells the gate once, with the length
/// of the permitted prefix and times of the clock of the check that lie between the
/// check and the end of the flush. One that is denied exposes and tells nothing. In
/// the first epoch and in the next.
fn handoffs<H: Harness>(harness: &mut H) -> Done {
    let (mut here, mut there) = both(harness)?;
    if !here.backend.supports_managed_guards() {
        return Ok(());
    }
    for epoch in ["the first epoch", "the epoch after a reset"] {
        recorded(&mut here, &mut there)
            .and_then(|record| record.agrees())
            .map_err(|error| format!("in {epoch}: {error}"))?;
        here = turned(here, &[])?;
        greet(&mut here, &mut there).map_err(|error| format!("after a reset: {error}"))?;
    }
    Ok(())
}

/// Flushes a new queue under each plan, cancels what is left and closes it. The
/// denial comes last, so the cancel has something to give back.
fn recorded<S: Backend, R: Backend>(
    here: &mut Side<S>,
    there: &mut Side<R>,
) -> Result<Record, String> {
    let (route, queue) = open_queue(&mut here.tx, there.local)?;
    let (mut record, mut waiting) = (Record::default(), Vec::new());
    for plan in [Plan::AtMost(1), Plan::AtMost(2), Plan::All, Plan::Nothing] {
        let what = format!("a flush does what a permit of {plan:?} lets it do");
        until(here, there, &what, |here| {
            let submitted = record.offer(&mut here.tx, queue, plan, &mut waiting)?;
            here.sent.extend(submitted.iter().flatten());
            Ok(submitted)
        })
        .map_err(|error| {
            let stop = record.flushes.last().map(|flushed| flushed.stop);
            format!("{error}; the last flush stopped with {stop:?}")
        })?;
    }
    record.back = all_back(waiting.len(), |report| {
        here.tx.cancel_pending(queue, report)
    })?;
    record.arrived = before_the_last(here, there)?;
    close_queue(&mut here.tx, route, queue)?;
    Ok(record)
}
