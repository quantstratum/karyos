// SPDX-License-Identifier: Apache-2.0

// The observer role (roadmap P2; quantstratum-docs:
// `karyos/design/observer-role.md`): it never bounds the publisher, holds a
// spare-slot credit, keeps the publication connected, and holds a loan only
// inside one copy. Included once per term backing after `loss.rs`, whose
// `hold_loan` it uses.

/// Appends `messages` messages of `data`, running a duty cycle after each,
/// and returns how often the publication was back-pressured.
fn publish_running_duty(
    publication: &mut Publication<&LogBuffer<Terms>>,
    conductor: &mut Conductor<&LogBuffer<Terms>>,
    data: &[u8],
    messages: u32,
) -> u32 {
    let mut back_pressured = 0;
    for _ in 0..messages {
        loop {
            match publication.append(data, AppendOptions::default()).unwrap() {
                AppendOutcome::Appended { .. } => break,
                AppendOutcome::BackPressured => back_pressured += 1,
                AppendOutcome::AdminAction => {}
                AppendOutcome::Closed | AppendOutcome::Gated => panic!("not sealed"),
            }
            let _ = conductor.duty_cycle().unwrap();
        }
        let _ = conductor.duty_cycle().unwrap();
    }
    back_pressured
}

#[test]
fn test_observer_never_bounds_the_limit() {
    // S = 3, C = 1: two credits, the publication's and the observer's.
    let buffer = new_buffer(config(3, 2)).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let mut observer = conductor.subscribe(Role::Observer).unwrap();
    let mut publication = buffer.publication().unwrap().unwrap();
    // A stalled observer: many terms go by without it polling.
    let data = vec![3u8; 7000];
    let back_pressured = publish_running_duty(&mut publication, &mut conductor, &data, 60);
    assert_eq!(back_pressured, 0, "an observer bounded the publisher");
    match poll(&mut observer) {
        PollOutcome::Overrun {
            from,
            lost_to,
            resume,
        } => {
            assert_eq!(from, 0);
            assert!(lost_to > 0 && resume >= lost_to);
        }
        other => panic!("expected an overrun, got {other:?}"),
    }
}

#[test]
fn test_observer_credit_counts_against_spares() {
    // S = 4, C = 1: three credits for the publication, an optional reader
    // and an observer.
    let buffer = new_buffer(config(4, 4)).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let _optional = conductor.subscribe(Role::Optional).unwrap();
    let observer = conductor.subscribe(Role::Observer).unwrap();
    for role in [Role::Observer, Role::Optional] {
        assert_eq!(
            conductor.subscribe(role).err(),
            Some(SysError::ResourcesUnavailable)
        );
    }
    // A required reader takes no credit.
    let _required = conductor.subscribe(Role::Required).unwrap();
    // Closing the observer returns its credit.
    observer.close();
    assert!(conductor.subscribe(Role::Observer).is_ok());
}

#[test]
fn test_observer_keeps_the_publication_connected() {
    let buffer = new_buffer(config(3, 2)).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    assert_eq!(buffer.attached_subscribers(), 0);
    let observer = conductor.subscribe(Role::Observer).unwrap();
    assert_eq!(buffer.attached_subscribers(), 1);
    observer.close();
    assert_eq!(buffer.attached_subscribers(), 0);
}

#[test]
fn test_observer_slow_handler_pins_nothing() {
    let buffer = new_buffer(config(3, 2)).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let mut observer = conductor.subscribe(Role::Observer).unwrap();
    let mut publication = buffer.publication().unwrap().unwrap();
    let first = message(1);
    let _ = publication.append(&first, AppendOptions::default()).unwrap();
    // The copy delivers, and the loan ends with the poll.
    assert_eq!(poll_message(&mut observer), Some(first));
    let cell = buffer.cells().get(observer.cell()).unwrap();
    assert_eq!(cell.loan.load(Ordering::Acquire), 0);
    // While its handler is slow, terms are reclaimed and cleaned.
    let data = vec![4u8; 7000];
    let mut cleaned = 0;
    let mut quarantined = 0;
    for _ in 0..60 {
        loop {
            let outcome = publication.append(&data, AppendOptions::default()).unwrap();
            let report = conductor.duty_cycle().unwrap();
            cleaned += report.cleaned;
            quarantined += report.quarantined;
            if matches!(outcome, AppendOutcome::Appended { .. }) {
                break;
            }
        }
    }
    assert!(cleaned > 0, "nothing was reclaimed");
    assert_eq!(quarantined, 0, "the observer pinned a slot");
    assert!(matches!(poll(&mut observer), PollOutcome::Overrun { .. }));
}

#[test]
fn test_observer_is_revoked_like_an_optional_reader() {
    let buffer = new_buffer(config(3, 2)).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let cell = conductor.register_subscriber(Role::Observer, 9).unwrap();
    assert_eq!(cell_state(&buffer, cell), CELL_OBSERVER);
    let _ = conductor
        .revoke_participant(cell, 9, LossPolicy::Hold)
        .unwrap();
    // Revoked, it keeps its credit until it is freed.
    assert_eq!(cell_state(&buffer, cell), CELL_LOST_RESERVED);
}

/// SPEC.md §13 "Stall isolation and capacity", phase 1 part: a paused claim
/// of one concurrent publisher, optional readers and an observer paused
/// inside their copies, while another publisher runs ten terms; then one
/// more admission arrives. Pinned slots are counted in every state outside
/// the three rotation slots (an `ACTIVE` or `READY` slot of an earlier term
/// counts as much as a `RECLAIMING` or `CLEANING` one), and the publisher's
/// outcomes are matched explicitly against `ResourcesUnavailable`.
#[test]
fn test_stall_isolation_optional_observer_claim() {
    // Two publishers, two optional readers and an observer: five credits.
    let config = LogBufferConfig {
        publication: PublicationMode::Concurrent {
            publishers: 2,
            allow_non_lse: true,
        },
        ..config(6, 4)
    };
    let buffer = new_buffer(config).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let readers: Vec<_> = [Role::Optional, Role::Optional, Role::Observer]
        .into_iter()
        .map(|role| conductor.subscribe(role).unwrap())
        .collect();
    let mut paused = conductor.concurrent_publication().unwrap().unwrap();
    let mut running = conductor.concurrent_publication().unwrap().unwrap();
    // One more admission does not fit the spares.
    assert_eq!(
        conductor.subscribe(Role::Optional).err(),
        Some(SysError::ResourcesUnavailable)
    );
    // Something committed in term 0 for the readers to be copying.
    let first = message(1);
    loop {
        if let ConcurrentOfferOutcome::Appended { .. } =
            running.offer(&first, AppendOptions::default()).unwrap()
        {
            break;
        }
        let _ = conductor.duty_cycle().unwrap();
    }
    // Every reader pauses inside its copy of term 0: a loan held.
    for reader in &readers {
        hold_loan(&buffer, reader.cell());
    }
    let committed = word0_of_term0(&buffer, 0).load(Ordering::Acquire);
    assert!(committed as u32 as i32 > 0, "term 0 holds no committed frame");
    // Publisher A pauses inside a claim, holding its write credit.
    let claim = concurrent_claimed(paused.try_claim(64, AppendOptions::default()));
    // Publisher B runs ten terms at full rate.
    let data = vec![9u8; 6000];
    let target = 10 * TERM;
    let mut appended = 0u64;
    let mut cycles = 0u32;
    let mut most_pinned = 0usize;
    while appended < target {
        match running.offer(&data, AppendOptions::default()) {
            Ok(ConcurrentOfferOutcome::Appended { .. }) => appended += data.len() as u64,
            Ok(ConcurrentOfferOutcome::BackPressured) => {
                panic!("back-pressured by a paused reader")
            }
            Ok(ConcurrentOfferOutcome::AdminAction) => {}
            Err(SysError::ResourcesUnavailable) => {
                panic!("the running publisher got ResourcesUnavailable")
            }
            other => panic!("unexpected {other:?}"),
        }
        let _ = conductor.duty_cycle().unwrap();
        cycles += 1;
        assert!(cycles < 100_000, "publisher B made no progress");
        // Pinned plus uncleaned slots never exceed S: every slot that is not
        // FREE and does not hold the previous, active or next term, in any
        // state, ACTIVE and READY included.
        let active = buffer.active_count().load(Ordering::Acquire) as u32;
        let mut pinned = 0usize;
        let mut pinned_live = 0usize;
        for slot in 0..buffer.slots {
            let descriptor =
                Descriptor::decode(buffer.descriptor(slot).unwrap().load(Ordering::Acquire))
                    .unwrap();
            if descriptor.state() == SlotState::Free {
                continue;
            }
            let count = descriptor
                .term_id()
                .count_from(buffer.initial_term_id)
                .unwrap()
                .get();
            if count + 1 < active || count > active + 1 {
                pinned += 1;
                if matches!(descriptor.state(), SlotState::Active | SlotState::Ready) {
                    pinned_live += 1;
                }
            }
        }
        assert!(
            pinned <= usize::from(buffer.spare_slots),
            "{pinned} slots pinned ({pinned_live} ACTIVE or READY), S = {}",
            buffer.spare_slots
        );
        // A term below the floor leaves ACTIVE in the duty cycle that finds
        // it there, loans or not: what stays pinned is RECLAIMING.
        assert_eq!(pinned_live, 0, "an earlier term stayed ACTIVE or READY");
        most_pinned = most_pinned.max(pinned);
    }
    // The stalled holders did pin something, within the spares.
    assert!(most_pinned >= 1, "no slot was ever pinned");
    // One more admission after the run still does not fit the spares, and
    // the running publisher is unaffected by the refusal.
    assert_eq!(
        conductor.subscribe(Role::Optional).err(),
        Some(SysError::ResourcesUnavailable)
    );
    assert!(matches!(
        running.offer(&data, AppendOptions::default()),
        Ok(ConcurrentOfferOutcome::Appended { .. } | ConcurrentOfferOutcome::AdminAction)
    ));
    // Term 0, under the readers' loans, was never cleaned or reused.
    let state = Descriptor::decode(buffer.descriptor(0).unwrap().load(Ordering::Acquire)).unwrap();
    assert_eq!(state.term_id(), buffer.initial_term_id);
    assert_ne!(state.state(), SlotState::Free);
    // Each paused reader, still under its loan, finds the committed frame
    // intact; then its copy ends and it is lapped.
    for reader in &readers {
        let loan = &buffer.cells().get(reader.cell()).unwrap().loan;
        assert_ne!(loan.load(Ordering::Acquire), 0, "the reader's loan was lost");
        assert_eq!(word0_of_term0(&buffer, 0).load(Ordering::Acquire), committed);
        let mut bytes = vec![0u8; first.len()];
        // SAFETY: the reader's read loan on term 0 is held; the frame's
        // word 0 was loaded with Acquire above; the payload starts after its
        // 32-byte header, a multiple of 8, and lies inside the slot.
        unsafe { buffer.regions.read_bytes(0, HEADER_LENGTH, &mut bytes) };
        assert_eq!(bytes, first, "a held term's bytes changed");
        release_loan(loan);
    }
    drop(claim);
    for mut reader in readers {
        assert!(matches!(poll(&mut reader), PollOutcome::Overrun { .. }));
    }
}

/// SPEC.md §13 "Stall isolation and capacity", the sender part (phase 1
/// plan item 1): optional readers and an observer paused inside their
/// copies, while a publisher runs ten terms and a network sender's reader
/// keeps up, reading every committed frame and registering it as sent; with
/// `hold`, a reliable lane's retention hold rides `sent - window` behind it.
/// The sender's cursor never holds the publisher back: no
/// `BackPressured` and no `ResourcesUnavailable`, pinned slots within `S`,
/// no earlier term left `ACTIVE` or `READY`, and the sender reads up to the
/// head, so it missed nothing.
fn stall_isolation_with_a_sender_kept_up(hold: bool) {
    // A publication, two optional readers, an observer and the sender's
    // reader: five credits of six spares; one more cell for the hold.
    let buffer = new_buffer(config(6, 5)).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let readers: Vec<_> = [Role::Optional, Role::Optional, Role::Observer]
        .into_iter()
        .map(|role| conductor.subscribe(role).unwrap())
        .collect();
    let mut sender = sr_reader(&mut conductor);
    let hold_cell = hold.then(|| {
        let at = sender.sent_position();
        let admitted = conductor.admit_hold(2, at).unwrap();
        let cell = admitted.cell;
        sender.with_hold(admitted).unwrap();
        cell
    });
    let mut publication = buffer.publication().unwrap().unwrap();
    // Something committed in term 0, under every paused reader's loan.
    let first = message(1);
    while !matches!(
        publication.append(&first, AppendOptions::default()).unwrap(),
        AppendOutcome::Appended { .. }
    ) {
        let _ = conductor.duty_cycle().unwrap();
    }
    for reader in &readers {
        hold_loan(&buffer, reader.cell());
    }
    let window = TERM / 2;
    let data = vec![9u8; 6000];
    let mut out = sr_out();
    let mut appended = 0u64;
    let mut held = 0u64;
    let mut cycles = 0u32;
    let mut most_pinned = 0usize;
    while appended < 10 * TERM {
        match publication.append(&data, AppendOptions::default()).unwrap() {
            AppendOutcome::Appended { .. } => appended += data.len() as u64,
            AppendOutcome::BackPressured => panic!("back-pressured with the sender kept up"),
            AppendOutcome::AdminAction => {}
            other => panic!("unexpected {other:?}"),
        }
        // The sender keeps up: it reads every committed frame and registers
        // what it read; the hold follows a window behind.
        sr_drain(&mut sender, &mut out);
        sr_sent(&mut sender);
        if hold {
            // The hold moves to `sent - window`, never down.
            let sent = sender.sent_position();
            let target = sent.max(window) - window;
            assert_eq!(sender.hold_at(target), Some(target), "the hold did not move");
            assert!(target >= held, "the hold moved down from {held} to {target}");
            held = target;
        }
        let _ = conductor.duty_cycle().unwrap();
        cycles += 1;
        assert!(cycles < 100_000, "the publisher made no progress");
        let active = buffer.active_count().load(Ordering::Acquire) as u32;
        let mut pinned = 0usize;
        let mut pinned_live = 0usize;
        for slot in 0..buffer.slots {
            let descriptor =
                Descriptor::decode(buffer.descriptor(slot).unwrap().load(Ordering::Acquire))
                    .unwrap();
            if descriptor.state() == SlotState::Free {
                continue;
            }
            let count = descriptor
                .term_id()
                .count_from(buffer.initial_term_id)
                .unwrap()
                .get();
            if count + 1 < active || count > active + 1 {
                pinned += 1;
                if matches!(descriptor.state(), SlotState::Active | SlotState::Ready) {
                    pinned_live += 1;
                }
            }
        }
        assert!(
            pinned <= usize::from(buffer.spare_slots),
            "{pinned} slots pinned ({pinned_live} ACTIVE or READY), S = {}",
            buffer.spare_slots
        );
        assert_eq!(pinned_live, 0, "an earlier term stayed ACTIVE or READY");
        most_pinned = most_pinned.max(pinned);
    }
    assert!(most_pinned >= 1, "no slot was ever pinned");
    // The sender read everything the publisher committed, up to the head.
    sr_drain(&mut sender, &mut out);
    assert_eq!(
        sender.position(),
        conductor.head().unwrap(),
        "the sender's cursor stopped short of the head"
    );
    // The paused readers still hold their loans.
    for reader in &readers {
        let loan = &buffer.cells().get(reader.cell()).unwrap().loan;
        assert_ne!(loan.load(Ordering::Acquire), 0, "a paused reader's loan was lost");
    }
    // The hold followed the sender, and dropping the sender frees its cell.
    if let Some(cell) = hold_cell {
        assert!(held > 0, "the hold never moved");
        drop(sender);
        assert_eq!(cell_state(&buffer, cell), CELL_FREE, "the hold's cell was not freed");
    }
}

/// Reads at the sender's cursor until nothing more is committed: a copied
/// datagram or a canonical record goes on, `Pending` or a term not active
/// yet (`Retry`) ends, and any other error fails, naming it.
fn sr_drain(sender: &mut SenderRead<&LogBuffer<Terms>>, out: &mut [u8]) {
    loop {
        match sr_read(sender, out) {
            Ok(ReadOutcome::Copied { .. } | ReadOutcome::Canonical { .. }) => {}
            Ok(ReadOutcome::Pending) | Err(ReadError::Retry) => return,
            Err(error) => panic!("the sender's read failed: {error:?}"),
        }
    }
}

#[test]
fn test_stall_isolation_a_kept_up_sender_never_holds_the_publisher() {
    stall_isolation_with_a_sender_kept_up(false);
}

#[test]
fn test_stall_isolation_a_kept_up_reliable_sender_and_its_hold_never_hold_the_publisher() {
    stall_isolation_with_a_sender_kept_up(true);
}

/// Under Miri's data race detector: a publisher, an observer and the
/// conductor's duty cycle on three threads. The observer delivers a
/// contiguous run of the published messages or reports an overrun, and
/// resumes after it with later messages. The run publishes more terms than
/// the buffer holds and the observer never bounds, so the duty cycle must
/// reclaim and clean slots while the observer polls: the test asserts it
/// did. It does not force a reclaim of the very slot whose copy is under
/// way (the duty cycle reports none quarantined): that needs a pause inside
/// the observer's copy, which `Subscription::poll` does not offer.
#[test]
fn test_observer_concurrent_publish_and_reclaim_no_data_race() {
    let (total, len): (u32, usize) = if cfg!(miri) { (60, 7000) } else { (3000, 3000) };
    let buffer = new_buffer(config(3, 2)).unwrap();
    let published = AtomicBool::new(false);
    let finished = AtomicBool::new(false);
    // Set while the observer polls; the duty cycle counts what it cleans
    // meanwhile.
    let observing = AtomicBool::new(false);
    let cleaned = std::sync::atomic::AtomicU32::new(0);
    let mut conductor = buffer.conductor().unwrap();
    let mut observer = conductor.subscribe(Role::Observer).unwrap();
    let mut publication = buffer.publication().unwrap().unwrap();
    let team = &Team::default();
    std::thread::scope(|scope| {
        let _member = team.join();
        let duty = scope.spawn(|| {
            let _member = team.join();
            while !finished.load(Ordering::Acquire) {
                let report = conductor.duty_cycle().unwrap();
                if observing.load(Ordering::Acquire) {
                    let _ = cleaned.fetch_add(report.cleaned, Ordering::Relaxed);
                }
                team.wait();
            }
        });
        scope.spawn(|| {
            let _member = team.join();
            for sequence in 0..total {
                let data = sized_message(sequence, len);
                while !matches!(
                    publication.append(&data, AppendOptions::default()).unwrap(),
                    AppendOutcome::Appended { .. }
                ) {
                    team.wait();
                }
            }
            published.store(true, Ordering::Release);
        });
        let mut out = vec![0u8; 8192];
        let mut last = None::<u32>;
        let mut contiguous = true;
        observing.store(true, Ordering::Release);
        loop {
            match observer.poll(&mut out).unwrap() {
                PollOutcome::Message { length, .. } => {
                    let sequence = u32::from_le_bytes(out[..4].try_into().unwrap());
                    assert_eq!(&out[..length as usize], &sized_message(sequence, len)[..]);
                    if let Some(previous) = last {
                        // Contiguous until an overrun, increasing after it.
                        assert!(if contiguous { sequence == previous + 1 } else { sequence > previous });
                    } else {
                        assert!(!contiguous || sequence == 0);
                    }
                    contiguous = true;
                    last = Some(sequence);
                    if sequence + 1 == total {
                        break;
                    }
                }
                PollOutcome::Overrun { .. } => contiguous = false,
                PollOutcome::Pending => {
                    if published.load(Ordering::Acquire)
                        && observer.position() >= buffer.reserved_head().load(Ordering::Acquire)
                    {
                        break;
                    }
                    team.wait();
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        observing.store(false, Ordering::Release);
        finished.store(true, Ordering::Release);
        duty.join().unwrap();
    });
    assert!(
        cleaned.into_inner() > 0,
        "no slot was reclaimed while the observer polled"
    );
}

/// Plan items 9 and 3 (contract traceability, "Observer race freedom"): a
/// reclaim of the very slot an observer is copying. The observer's poll
/// pauses inside its copy, its loan held after the floor check
/// (`copy_pause`), while another thread publishes past the floor and runs
/// the duty cycle until that cycle meets the loan and quarantines the slot.
/// The copy then completes with the committed bytes, unchanged; once the
/// loan is released the next cycle cleans the slot. Under Miri, the
/// cleaner and the copy run on two threads around the held loan.
#[test]
fn test_observer_copy_paused_while_its_slot_is_reclaimed() {
    use std::sync::Arc;

    let len = 7000;
    let buffer = new_buffer(config(3, 2)).unwrap();
    let mut conductor = buffer.conductor().unwrap();
    let mut observer = conductor.subscribe(Role::Observer).unwrap();
    let mut publication = buffer.publication().unwrap().unwrap();
    assert!(matches!(
        publication
            .append(&sized_message(0, len), AppendOptions::default())
            .unwrap(),
        AppendOutcome::Appended { .. }
    ));
    let paused = Arc::new(AtomicBool::new(false));
    let met = Arc::new(AtomicBool::new(false));
    let (pausing, meeting) = (Arc::clone(&paused), Arc::clone(&met));
    let team = Team::default();
    let pausing_team = team.clone();
    // Set after observer.poll() returns: the reclaimer checks this so that
    // it does not spin for ever when poll returns before the copy hook runs
    // (karyos#1535).
    let poll_done = Arc::new(AtomicBool::new(false));
    let poll_done_reclaimer = Arc::clone(&poll_done);
    let mut first = true;
    crate::log_buffer::copy_pause::set(Some(Box::new(move || {
        if !core::mem::take(&mut first) {
            return;
        }
        pausing.store(true, Ordering::Release);
        while !meeting.load(Ordering::Acquire) {
            pausing_team.wait();
        }
    })));
    let observer_cell = observer.cell();
    let mut out = vec![0u8; 8192];
    std::thread::scope(|scope| {
        let _member = team.join();
        let reclaimer = scope.spawn(|| {
            let _member = team.join();
            while !paused.load(Ordering::Acquire) {
                if poll_done_reclaimer.load(Ordering::Acquire) {
                    // poll returned without reaching the copy hook; skip.
                    return None;
                }
                team.wait();
            }
            // Past the floor: the duty cycle reclaims the term the observer
            // is copying, and meets its loan.
            // The observer goes on either way; `None` if no cycle met it.
            let mut sequence = 1u32;
            let mut quarantined = None;
            for _ in 0..10_000 {
                if matches!(
                    publication
                        .append(&sized_message(sequence, len), AppendOptions::default())
                        .unwrap(),
                    AppendOutcome::Appended { .. }
                ) {
                    sequence += 1;
                }
                if conductor.duty_cycle().unwrap().quarantined > 0 {
                    // The slots quarantined, and the slot the observer's
                    // loan names, compared once the observer goes on.
                    let word = buffer.cells().get(observer_cell).unwrap();
                    let loan = Loan::decode(word.loan.load(Ordering::Acquire));
                    let loaned = loan.ok().flatten().map(|loan| loan.slot().get());
                    quarantined = Some((sequence, conductor.quarantined.clone(), loaned));
                    break;
                }
            }
            met.store(true, Ordering::Release);
            quarantined
        });
        let outcome = observer.poll(&mut out).unwrap();
        poll_done.store(true, Ordering::Release);
        let quarantined = reclaimer.join().unwrap();
        let (sequence, slots, loaned) =
            quarantined.expect("the duty cycle never met the observer's loan");
        assert!(sequence > 1);
        // The quarantined slot is the one the observer's loan names.
        let loaned = loaned.expect("the observer's loan is held");
        assert_eq!(slots, [loaned]);
        match outcome {
            PollOutcome::Message { position, length, .. } => {
                assert_eq!(position, 0);
                assert_eq!(&out[..length as usize], &sized_message(0, len)[..]);
            }
            other => panic!("unexpected {other:?}"),
        }
    });
    crate::log_buffer::copy_pause::set(None);
    // The loan is released: the quarantined slot is cleaned.
    let report = conductor.duty_cycle().unwrap();
    assert_eq!(report.quarantined, 0, "{report:?}");
    assert!(report.cleaned >= 1, "{report:?}");
}
