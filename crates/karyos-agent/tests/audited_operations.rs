// SPDX-License-Identifier: Apache-2.0

//! The named contract test of SPEC §13's "Audited operations" row
//! (ADR-0055; karyos#719), its unauthenticated half, which needs no
//! security profile: a purge by unauthorised and authorised operators
//! through the agent, each request and its outcome journalled; the
//! journal asymmetry of owner item 51 for the retention operations (a
//! hold goes ahead and still inhibits a purge with the journal down; a
//! release and a purge fail closed); a relayed operator and the relay
//! recorded apart; every request ending in an outcome or inside an
//! unknown interval. The standby promotion is the product Cluster's
//! registered admin command `promote` (SPEC §11; karyos#1316), tested by
//! unauthorised and authorised operators, with the journal down, relayed,
//! and to its outcome or unknown interval; a replicated close is imported
//! by operation id and a stale one refused, and each driver's
//! acknowledgement of it, or the senders and receivers it still waits on,
//! is a separate entry after it. The guard close and reopen
//! clauses are in `tests/operations.rs`.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use karyos_agent::cluster_admin::{
    AdminCommand, Authority, ClusterGateway, ClusterReply, RefusalCode, Submission,
};
use karyos_agent::guard_import::{
    AckAnswer, AckState, Action, DriverCloseAck, GuardDecision, ImportAnswer, ImportRefusal,
    UnreachableReceivers,
};
use karyos_agent::journal::retention::{REFUSED, refusal_word};
use karyos_agent::journal::{HISTORY_MAX, Journal, JournalRecord, Kind, UNKNOWN_OUTCOME};
use karyos_agent::retention::{RangeOutcome, RetentionBackend, RetentionReply};
use karyos_agent::server::{ApiConfig, Principal, Role, Served, Server};
use karyos_agent::{Agent, AgentConfig};

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-audited-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn own() -> u32 {
    karyos_sys::ipc::own_uid()
}

/// An Archive that keeps its holds across agents, refuses a purge of a
/// held recording, and records what reached it.
#[derive(Debug, Default, Clone)]
struct Archive {
    sent: Arc<Mutex<Vec<String>>>,
    holds: Arc<Mutex<HashSet<u64>>>,
}

impl RetentionBackend for Archive {
    fn hold(&mut self, recording: u64, _: u64, _: u32) -> RetentionReply {
        self.sent.lock().unwrap().push(format!("hold {recording}"));
        let _ = self.holds.lock().unwrap().insert(recording);
        RetentionReply::Done { evidenced: true }
    }

    fn release(&mut self, recording: u64, _: u64, _: u32) -> RetentionReply {
        self.sent
            .lock()
            .unwrap()
            .push(format!("release {recording}"));
        let _ = self.holds.lock().unwrap().remove(&recording);
        RetentionReply::Done { evidenced: true }
    }

    fn purge(&mut self, recording: u64, before: u64, _: u64, _: u32) -> RetentionReply {
        self.sent
            .lock()
            .unwrap()
            .push(format!("purge {recording} {before}"));
        if self.holds.lock().unwrap().contains(&recording) {
            return RetentionReply::Refused {
                code: 2,
                reason: "legal_hold".to_owned(),
            };
        }
        RetentionReply::Done { evidenced: true }
    }

    fn verify(&mut self, recording: u64) -> Option<Vec<RangeOutcome>> {
        self.sent
            .lock()
            .unwrap()
            .push(format!("verify {recording}"));
        Some(Vec::new())
    }
}

/// An agent journalling in `journal`, over `archive`.
fn agent(journal: &Path, archive: &Archive) -> Agent {
    let mut agent = Agent::new(AgentConfig::new(Vec::new()).with_journal(journal.to_path_buf()));
    agent.set_retention(Box::new(archive.clone()));
    agent
}

/// Sends `request` to `server` and serves it.
fn ask(server: &mut Server, agent: &mut Agent, request: &str) -> String {
    let path = server.path().to_path_buf();
    let line = format!("KARYOS-AGENT 1 {request}\n");
    std::thread::scope(|scope| {
        let client = scope.spawn(move || {
            let mut stream = UnixStream::connect(path).unwrap();
            // Bounded, so a serve that fails ends the test instead of
            // leaving this read waiting.
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            stream.write_all(line.as_bytes()).unwrap();
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer).unwrap();
            answer
        });
        let mut served: Vec<Served> = Vec::new();
        let start = Instant::now();
        while served.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(10), "never served");
            served = server.poll(agent).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        client.join().unwrap().trim_end().to_owned()
    })
}

/// A server where this uid has `role`, in its own directory.
fn server(dir: &Path, role: Role) -> Server {
    Server::bind(ApiConfig::new(
        dir.join(format!("api-{role:?}")),
        vec![(own(), role)],
    ))
    .unwrap()
}

/// The journal's records, every one written made durable first, as
/// before a view.
fn records(agent: &mut Agent) -> Vec<JournalRecord> {
    agent.settle_journal();
    agent
        .journal_history(None, HISTORY_MAX)
        .unwrap()
        .records
        .into_iter()
        .filter_map(|record| record.record)
        .collect()
}

/// The outcome kind of a retention request kind.
fn outcome_of(kind: Kind) -> Option<Kind> {
    Some(match kind {
        Kind::HoldRequest => Kind::HoldOutcome,
        Kind::ReleaseRequest => Kind::ReleaseOutcome,
        Kind::PurgeRequest => Kind::PurgeOutcome,
        Kind::VerifyRequest => Kind::VerifyOutcome,
        _ => return None,
    })
}

/// The records of `kind`.
fn of(records: &[JournalRecord], kind: Kind) -> Vec<&JournalRecord> {
    records
        .iter()
        .filter(|record| record.kind == kind)
        .collect()
}

/// A purge requested by every unauthorised role and then by an
/// administrator: only the administrator's reaches the Archive; each of
/// the four is journalled, request then outcome under one operation id
/// with its requester, the refusals as `not_authorised`.
#[test]
fn test_agent_audited_operations_a_purge_by_unauthorised_and_authorised_operators_is_journalled() {
    let dir = dir("purge");
    let archive = Archive::default();
    let mut agent = agent(&dir.join("journal"), &archive);
    for role in [Role::Viewer, Role::Operator, Role::RiskOfficer] {
        let answer = ask(&mut server(&dir, role), &mut agent, "purge 7 4096 expired");
        assert_eq!(answer, r#"{"error":"forbidden"}"#, "{role:?}");
    }
    assert!(archive.sent.lock().unwrap().is_empty(), "nothing sent");
    let answer = ask(
        &mut server(&dir, Role::Administrator),
        &mut agent,
        "purge 7 4096 expired",
    );
    assert!(answer.contains(r#""evidenced":true"#), "{answer}");
    assert_eq!(*archive.sent.lock().unwrap(), ["purge 7 4096"]);

    let records = records(&mut agent);
    let requests = of(&records, Kind::PurgeRequest);
    let outcomes = of(&records, Kind::PurgeOutcome);
    assert_eq!((requests.len(), outcomes.len()), (4, 4));
    for (request, outcome) in requests.iter().zip(&outcomes) {
        assert_eq!(request.operation, outcome.operation);
        assert_eq!(
            (request.operator, outcome.operator),
            (u64::from(own()), u64::from(own()))
        );
        assert_eq!(request.reason, b"expired");
    }
    for refused in &outcomes[..3] {
        assert_eq!(
            (refused.code, refused.word),
            (REFUSED, refusal_word("not_authorised"))
        );
    }
    assert_eq!((outcomes[3].code, outcomes[3].word), (0, 1));
    let ids: HashSet<u64> = requests.iter().map(|request| request.operation).collect();
    assert_eq!(ids.len(), 4, "one operation id each");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Owner item 51's asymmetry for the retention operations, one clause
/// each, with the journal down (it could not be opened): a hold goes
/// ahead; a release and a purge fail closed, unsent. Back up, the hold
/// taken while it was down inhibits the purge, and the outage is the
/// recorded unknown interval the hold falls inside.
#[test]
fn test_agent_audited_operations_with_the_journal_down_a_hold_inhibits_and_a_release_and_a_purge_fail_closed()
 {
    let dir = dir("asymmetry");
    let journal = dir.join("journal");
    let archive = Archive::default();
    // A file stands where the journal's directory goes: it cannot open.
    std::fs::write(&journal, b"not a directory").unwrap();
    let mut down = agent(&journal, &archive);
    assert!(down.view().journal.unwrap().unavailable);
    let mut admin = server(&dir, Role::Administrator);
    let answer = ask(&mut admin, &mut down, "legal-hold 7 case 12");
    assert!(
        answer.contains(r#""evidenced":true"#),
        "the hold goes ahead: {answer}"
    );
    for request in ["hold-release 7 closed", "purge 7 4096"] {
        assert_eq!(
            ask(&mut admin, &mut down, request),
            r#"{"error":"journal unavailable"}"#,
            "{request} fails closed"
        );
    }
    assert_eq!(
        *archive.sent.lock().unwrap(),
        ["hold 7"],
        "only the hold was sent"
    );
    drop(admin);
    drop(down);

    std::fs::remove_file(&journal).unwrap();
    let mut up = agent(&journal, &archive);
    let gap = up.view().journal.unwrap().gap.unwrap();
    assert_eq!(gap.reason, "journal_unavailable_at_start");
    let answer = ask(
        &mut server(&dir, Role::Administrator),
        &mut up,
        "purge 7 4096",
    );
    assert!(
        answer.contains(r#""reason":"legal_hold""#),
        "the hold inhibits the purge: {answer}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A relayed principal's purge: the journal records the principal's
/// operator id and the relay's id as separate fields, for the
/// administrator's purge and for an operator's refused one alike.
#[test]
fn test_agent_audited_operations_a_relayed_purge_records_the_operator_and_the_relay_apart() {
    let dir = dir("relayed");
    let archive = Archive::default();
    let mut agent = agent(&dir.join("journal"), &archive);
    let principals = vec![
        Principal::new("alice@example", 50_001, Role::Administrator).unwrap(),
        Principal::new("bob@example", 50_002, Role::Operator).unwrap(),
    ];
    let mut server = Server::bind(
        ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])
            .with_relays(vec![(own(), 7)], principals),
    )
    .unwrap();
    assert_eq!(
        ask(&mut server, &mut agent, "relay bob@example purge 7 4096"),
        r#"{"error":"forbidden"}"#
    );
    let answer = ask(&mut server, &mut agent, "relay alice@example purge 7 4096");
    assert!(answer.contains(r#""evidenced":true"#), "{answer}");
    let records = records(&mut agent);
    let requests = of(&records, Kind::PurgeRequest);
    assert_eq!(
        requests
            .iter()
            .map(|request| (request.operator, request.relay))
            .collect::<Vec<_>>(),
        [(50_002, 7), (50_001, 7)]
    );
    assert!(
        of(&records, Kind::PurgeOutcome)
            .iter()
            .all(|outcome| outcome.relay == 7)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every retention request, authorised or not, ends in its outcome under
/// its operation id; one whose outcome a stop cut off falls inside the
/// unknown interval the next start records. There is no third case.
#[test]
fn test_agent_audited_operations_every_request_ends_in_an_outcome_or_an_unknown_interval() {
    let dir = dir("outcomes");
    let journal = dir.join("journal");
    let archive = Archive::default();
    let mut agent = agent(&journal, &archive);
    let mut viewer = server(&dir, Role::Viewer);
    let mut admin = server(&dir, Role::Administrator);
    for (role, request) in [
        (Role::Viewer, "legal-hold 7"),
        (Role::Viewer, "hold-release 7"),
        (Role::Viewer, "purge 7 64"),
        (Role::Viewer, "seal-verify 7"),
        (Role::Administrator, "legal-hold 7"),
        (Role::Administrator, "purge 7 64"),
        (Role::Administrator, "hold-release 7"),
        (Role::Administrator, "purge 7 64"),
    ] {
        let server = if role == Role::Viewer {
            &mut viewer
        } else {
            &mut admin
        };
        let _ = ask(server, &mut agent, request);
    }
    let records = records(&mut agent);
    let mut requests = 0;
    for (at, request) in records.iter().enumerate() {
        let Some(outcome) = outcome_of(request.kind) else {
            continue;
        };
        requests += 1;
        assert!(
            records[at + 1..]
                .iter()
                .any(|later| later.kind == outcome && later.operation == request.operation),
            "{request:?} has no outcome"
        );
    }
    assert_eq!(requests, 8);
    drop(viewer);
    drop(admin);
    drop(agent);

    // A purge's request durable and its outcome never written, as a stop
    // between them leaves it: the next start's unknown interval.
    let mut cut = Journal::open(&journal, 1).unwrap();
    let mut request = JournalRecord::new(Kind::PurgeRequest, 2);
    request.operation = 99;
    let _ = cut.append_durable(&request, 2).unwrap();
    drop(cut);
    let mut agent = self::agent(&journal, &archive);
    let gap = agent.view().journal.unwrap().gap.unwrap();
    assert_eq!(gap.reason, "request_without_outcome");
    let records = self::records(&mut agent);
    let at = records
        .iter()
        .position(|record| record.operation == 99)
        .unwrap();
    assert!(
        !records[at + 1..]
            .iter()
            .any(|record| record.kind == Kind::PurgeOutcome && record.operation == 99)
    );
    assert_eq!(records[at + 1].kind, Kind::UnknownInterval);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A product Cluster that registers standby promotion as the admin
/// command `promote` (SPEC §11: a standby is promoted by its product's
/// Cluster, never by an agent operation; karyos#1316), for administrators
/// only. It records each submission, and answers with the log index it
/// sequenced the promotion at, or no answer when `lose` is set.
#[derive(Debug, Default, Clone)]
struct Standby {
    submitted: Arc<Mutex<Vec<(u64, u32, u64)>>>,
    lose: Arc<Mutex<bool>>,
}

impl ClusterGateway for Standby {
    fn commands(&self) -> Vec<AdminCommand> {
        vec![AdminCommand::new("promote", Authority::Administrator).unwrap()]
    }

    fn submit(&mut self, submission: &Submission<'_>) -> ClusterReply {
        let mut submitted = self.submitted.lock().unwrap();
        submitted.push((submission.operation, submission.operator, submission.relay));
        if *self.lose.lock().unwrap() {
            return ClusterReply::NoAnswer;
        }
        let index = u64::try_from(submitted.len()).unwrap() + 10;
        ClusterReply::sequenced(index, 3, b"promoted", None).unwrap()
    }
}

/// An agent journalling in `journal`, with `standby` attached as
/// `replica`.
fn promoting(journal: &Path, standby: &Standby) -> Agent {
    let mut agent = Agent::new(AgentConfig::new(Vec::new()).with_journal(journal.to_path_buf()));
    agent
        .attach_cluster("replica", Box::new(standby.clone()))
        .unwrap();
    agent
}

/// A standby promotion requested by every unauthorised role and then by
/// an administrator: only the administrator's reaches the product's
/// Cluster; each refusal is journalled `forbidden` under the command's
/// name, unsent, and the administrator's is journalled request then
/// outcome under its operation id, with the requester and the reason.
#[test]
fn test_agent_audited_operations_a_promotion_by_unauthorised_and_authorised_operators_is_journalled()
 {
    let dir = dir("promote");
    let standby = Standby::default();
    let mut agent = promoting(&dir.join("journal"), &standby);
    for (operation, role) in [
        (1, Role::Viewer),
        (2, Role::Registrar),
        (3, Role::Operator),
        (4, Role::RiskOfficer),
    ] {
        let answer = ask(
            &mut server(&dir, role),
            &mut agent,
            &format!("cluster-command {operation} replica promote - failover"),
        );
        assert_eq!(
            answer, r#"{"error":"forbidden","journalled":true}"#,
            "{role:?}"
        );
    }
    assert!(standby.submitted.lock().unwrap().is_empty(), "nothing sent");
    let answer = ask(
        &mut server(&dir, Role::Administrator),
        &mut agent,
        "cluster-command 5 replica promote - failover",
    );
    assert!(answer.contains(r#""outcome":"sequenced""#), "{answer}");
    assert_eq!(*standby.submitted.lock().unwrap(), [(5, own(), 0)]);

    let records = records(&mut agent);
    let refused = of(&records, Kind::ClusterRefused);
    assert_eq!(refused.len(), 4);
    for record in &refused {
        assert_eq!(record.code, RefusalCode::Forbidden.code());
        assert_eq!(record.operator, u64::from(own()));
        assert_eq!(
            (record.target.as_slice(), record.command.as_slice()),
            (&b"replica"[..], &b"promote"[..])
        );
    }
    let requests = of(&records, Kind::ClusterRequest);
    let outcomes = of(&records, Kind::ClusterOutcome);
    assert_eq!((requests.len(), outcomes.len()), (1, 1));
    let (request, outcome) = (requests[0], outcomes[0]);
    assert_eq!((request.operation, outcome.operation), (5, 5));
    assert_eq!(request.operator, u64::from(own()));
    assert_eq!(request.reason, b"failover");
    assert_eq!(request.command, b"promote");
    assert_eq!((outcome.code, outcome.word, outcome.expected), (0, 11, 3));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Owner item 51's clause for the promotion: with the journal down, a
/// standby promotion fails closed, unsent, its operation id still free.
#[test]
fn test_agent_audited_operations_with_the_journal_down_a_promotion_fails_closed() {
    let dir = dir("promote-down");
    let journal = dir.join("journal");
    std::fs::write(&journal, b"not a directory").unwrap();
    let standby = Standby::default();
    let mut down = promoting(&journal, &standby);
    assert!(down.view().journal.unwrap().unavailable);
    assert_eq!(
        ask(
            &mut server(&dir, Role::Administrator),
            &mut down,
            "cluster-command 5 replica promote -"
        ),
        r#"{"error":"journal unavailable"}"#
    );
    assert!(standby.submitted.lock().unwrap().is_empty(), "never sent");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A relayed principal's promotion: the journal records the principal's
/// operator id and the relay's id as separate fields, and the product's
/// Cluster receives them apart too.
#[test]
fn test_agent_audited_operations_a_relayed_promotion_records_the_operator_and_the_relay_apart() {
    let dir = dir("promote-relayed");
    let standby = Standby::default();
    let mut agent = promoting(&dir.join("journal"), &standby);
    let principals = vec![
        Principal::new("alice@example", 50_001, Role::Administrator).unwrap(),
        Principal::new("bob@example", 50_002, Role::Operator).unwrap(),
    ];
    let mut server = Server::bind(
        ApiConfig::new(dir.join("api"), vec![(own(), Role::Viewer)])
            .with_relays(vec![(own(), 7)], principals),
    )
    .unwrap();
    assert_eq!(
        ask(
            &mut server,
            &mut agent,
            "relay bob@example cluster-command 1 replica promote -"
        ),
        r#"{"error":"forbidden","journalled":true}"#
    );
    let answer = ask(
        &mut server,
        &mut agent,
        "relay alice@example cluster-command 2 replica promote -",
    );
    assert!(answer.contains(r#""outcome":"sequenced""#), "{answer}");
    assert_eq!(*standby.submitted.lock().unwrap(), [(2, 50_001, 7)]);
    let records = records(&mut agent);
    let refused = of(&records, Kind::ClusterRefused);
    assert_eq!((refused[0].operator, refused[0].relay), (50_002, 7));
    let requests = of(&records, Kind::ClusterRequest);
    assert_eq!((requests[0].operator, requests[0].relay), (50_001, 7));
    assert!(
        of(&records, Kind::ClusterOutcome)
            .iter()
            .all(|outcome| outcome.relay == 7)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A promotion whose answer never came ends in an outcome record of an
/// unknown outcome, never success; one cut off by a stop between its
/// request and its outcome falls inside the next start's unknown
/// interval. There is no third case.
#[test]
fn test_agent_audited_operations_a_promotion_ends_in_an_outcome_or_an_unknown_interval() {
    let dir = dir("promote-outcomes");
    let journal = dir.join("journal");
    let standby = Standby::default();
    *standby.lose.lock().unwrap() = true;
    let mut agent = promoting(&journal, &standby);
    let answer = ask(
        &mut server(&dir, Role::Administrator),
        &mut agent,
        "cluster-command 5 replica promote -",
    );
    assert!(answer.contains(r#""outcome":"unknown""#), "{answer}");
    let records = records(&mut agent);
    let outcomes = of(&records, Kind::ClusterOutcome);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        (outcomes[0].operation, outcomes[0].code),
        (5, UNKNOWN_OUTCOME)
    );
    agent.stop().unwrap();
    drop(agent);

    let mut cut = Journal::open(&journal, 1).unwrap();
    let mut request = JournalRecord::new(Kind::ClusterRequest, 2);
    request.operation = 99;
    request.target = b"replica".to_vec();
    request.command = b"promote".to_vec();
    let _ = cut.append_durable(&request, 2).unwrap();
    drop(cut);
    let mut agent = promoting(&journal, &standby);
    let gap = agent.view().journal.unwrap().gap.unwrap();
    assert_eq!(gap.reason, "request_without_outcome");
    let records = self::records(&mut agent);
    let at = records
        .iter()
        .position(|record| record.operation == 99)
        .unwrap();
    assert!(
        !records[at + 1..]
            .iter()
            .any(|record| record.kind == Kind::ClusterOutcome && record.operation == 99)
    );
    assert_eq!(records[at + 1].kind, Kind::UnknownInterval);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A replicated guard close is imported into the operations journal by
/// the Cluster's operation id, with its requester and the relay apart;
/// a stale close (one at an older log index, replayed after a later
/// decision) is refused and recorded as refused.
#[test]
fn test_agent_audited_operations_a_replicated_close_is_imported_by_operation_id_and_a_stale_one_refused()
 {
    let dir = dir("replicated");
    let mut agent = agent(&dir.join("journal"), &Archive::default());
    let close = GuardDecision::new("orders", 9, Action::Close, 301, 77, 5, 1, 10, 4);
    let reopen = GuardDecision::new("orders", 9, Action::Reopen, 302, 77, 5, 2, 12, 4);
    for decision in [&close, &reopen] {
        assert!(matches!(
            agent.import_guard_decision(decision),
            ImportAnswer::Imported { .. }
        ));
    }
    assert!(matches!(
        agent.import_guard_decision(&close),
        ImportAnswer::Refused {
            refusal: ImportRefusal::Stale,
            ..
        }
    ));
    let records = records(&mut agent);
    let imported = of(&records, Kind::GuardDecisionImported);
    assert_eq!(
        imported
            .iter()
            .map(|record| (
                record.operation,
                record.command.as_slice(),
                record.operator,
                record.relay
            ))
            .collect::<Vec<_>>(),
        [(301, &b"close"[..], 77, 5), (302, &b"reopen"[..], 77, 5)]
    );
    let refused = of(&records, Kind::GuardDecisionRefused);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (refused[0].operation, refused[0].code),
        (301, ImportRefusal::Stale.code())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Each driver's state after an imported replicated close is a separate
/// entry after the close's own, its state derived from its fields:
/// incomplete with its pending and overdue senders or its work in flight,
/// unknown without an answer, then effective. An acknowledgement of any
/// other operation or epoch is not recorded.
#[test]
fn test_agent_audited_operations_a_replicated_close_is_acknowledged_per_driver_or_its_pending_senders_recorded()
 {
    let dir = dir("acknowledged");
    let mut agent = agent(&dir.join("journal"), &Archive::default());
    let close = GuardDecision::new("orders", 9, Action::Close, 401, 77, 5, 1, 10, 4);
    assert!(matches!(
        agent.import_guard_decision(&close),
        ImportAnswer::Imported { .. }
    ));
    let close_of = ("orders", 9, 401, 1);
    let mut east = DriverCloseAck::new(1);
    east.unanswered = false;
    east.pending_senders = 2;
    east.overdue_senders = 1;
    east.unreachable = UnreachableReceivers::NotTracked;
    let west = DriverCloseAck::new(2);
    let mut east_done = east;
    east_done.applied_epoch = Some(1);
    (east_done.pending_senders, east_done.overdue_senders) = (0, 0);
    let mut west_done = east_done;
    west_done.driver = 2;
    west_done.remaining_work = 3;
    let mut west_settled = west_done;
    west_settled.remaining_work = 0;
    // A later epoch applied counts, as the driver's `DriverClose` takes it.
    west_settled.applied_epoch = Some(3);
    for (report, state) in [
        (east, AckState::Incomplete),
        (west, AckState::Unknown),
        (east_done, AckState::Effective),
        (west_done, AckState::Incomplete),
        (west_settled, AckState::Effective),
    ] {
        assert!(
            matches!(
                agent.record_close_ack(close_of, &report),
                AckAnswer::Recorded { state: got, .. } if got == state
            ),
            "{report:?}"
        );
    }
    assert_eq!(
        agent.record_close_ack(("orders", 9, 400, 1), &east_done),
        AckAnswer::Unmatched,
        "not the close imported"
    );
    assert_eq!(
        agent.record_close_ack(("orders", 9, 401, 3), &east_done),
        AckAnswer::Unmatched,
        "another epoch"
    );
    let records = records(&mut agent);
    let at = records
        .iter()
        .position(|record| record.kind == Kind::GuardDecisionImported)
        .unwrap();
    let acks: Vec<_> = records[at + 1..]
        .iter()
        .filter(|record| record.kind == Kind::GuardCloseAcknowledged)
        .map(|record| {
            (
                record.operation,
                record.expected,
                record.parameters,
                record.code,
                record.word,
                String::from_utf8(record.reason.clone()).unwrap(),
            )
        })
        .collect();
    let unknown = karyos_agent::journal::UNKNOWN_OUTCOME;
    let text = |work, pending, overdue, unanswered: u8| {
        let unreachable = if unanswered == 1 {
            "unanswered"
        } else {
            "not_tracked"
        };
        format!(
            "remaining_work={work} pending={pending} overdue={overdue} no_senders=0 unanswered={unanswered} stale=0 unreachable={unreachable}"
        )
    };
    assert_eq!(
        acks,
        [
            (
                401,
                1,
                1,
                AckState::Incomplete.code(),
                unknown,
                text(0, 2, 1, 0)
            ),
            (
                401,
                1,
                2,
                AckState::Unknown.code(),
                unknown,
                text(0, 0, 0, 1)
            ),
            (401, 1, 1, AckState::Effective.code(), 1, text(0, 0, 0, 0)),
            (401, 1, 2, AckState::Incomplete.code(), 1, text(3, 0, 0, 0)),
            (401, 1, 2, AckState::Effective.code(), 3, text(0, 0, 0, 0)),
        ]
    );
    assert_eq!(
        of(&records, Kind::GuardCloseAcknowledged).len(),
        5,
        "nothing else recorded"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
