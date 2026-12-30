// SPDX-License-Identifier: Apache-2.0

//! Child worker loop and parent [`ChildProcess`] handle with bounded pipe I/O,
//! owned-handle `SIGKILL`, and `Drop` cleanup (karyos#1487;
//! `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).

use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use karyos_archive::disk::StdDisk;
use karyos_cluster::cluster_identity::{ClusterId, IdentityRecord};
use karyos_cluster::driver::{ConsensusCore, NodeId};
use karyos_cluster::node::{Answer, ClusterNode, Delivery, Outbox, Storage};
use karyos_cluster::peer_frame::{Admission, PeerGate};

use super::protocol::{
    IpcCommand, IpcResponse, MAX_FRAMES_PER_RESPONSE, MAX_LINE_BYTES, NodeDump, NodeStatus,
    SpawnMode, WireAnswer, WireClientReply, WireOutboxItem, admit_and_decode_peer_frame,
    decode_command_ipc, decode_response_ipc, encode_command_ipc, encode_response_ipc,
    format_auth_line, hex_decode, hex_encode, parse_auth_line, read_bounded_line, wrap_peer_frame,
};
use super::service::{
    EntryKind, Node, NodeMessage, RecordedService, all_peers, container_config,
    directory_manifest_hash, log_geometry,
};

const CHILD_TEST_NAME: &str = "physical_process_probe_child_worker";

const ENV_PARENT_OPT_IN: &str = "KARYOS_PROCESS_PROBE";
const ENV_CHILD_ROLE: &str = "KARYOS_PROCESS_PROBE_ROLE";
const ENV_CHILD_NONCE: &str = "KARYOS_PROCESS_PROBE_NONCE";
const ENV_CHILD_NODE_ID: &str = "KARYOS_PROCESS_PROBE_NODE_ID";
const ENV_CHILD_DIR: &str = "KARYOS_PROCESS_PROBE_DIR";
const ENV_CHILD_MODE: &str = "KARYOS_PROCESS_PROBE_MODE";
const ENV_CHILD_CLUSTER_ID: &str = "KARYOS_PROCESS_PROBE_CLUSTER_ID";
const ENV_CHILD_PARENT_PID: &str = "KARYOS_PROCESS_PROBE_PARENT_PID";

const MAX_NON_PROTOCOL_LINES: usize = 64;
const MAX_DIAG_LINE_CHARS: usize = 64;
const MAX_STDERR_BYTES: usize = 16 * 1024;
const CHANNEL_BOUND: usize = 64;
const WRITER_CHANNEL_BOUND: usize = 1;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const CHILD_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const THREAD_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) const SIGKILL_SIGNAL: i32 = 9;

/// Writes a fixed, bounded child startup progress marker to `stderr` without
/// protocol payloads, nonces, or paths.
fn emit_child_progress(marker: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(b"probe-child:");
    let _ = stderr.write_all(marker.as_bytes());
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();
}

/// Emits a single leading newline while `stdout` is locked so any preexisting
/// partial libtest banner (`test physical_process_probe_child_worker ... `
/// without a trailing newline) is terminated before the first authenticated
/// `KPF1:` frame is written.
fn write_stdout_line_boundary(stdout: &mut impl Write) -> std::io::Result<()> {
    stdout.write_all(b"\n")?;
    stdout.flush()
}

/// Writes and flushes one authenticated `KPF1:` response line.
fn write_framed_ipc_response(
    stdout: &mut impl Write,
    nonce: u64,
    encoded: &[u8],
) -> std::io::Result<()> {
    let line = format_auth_line(nonce, encoded);
    stdout.write_all(line.as_bytes())?;
    stdout.flush()
}

// ============================================================================
// Child worker process implementation (owned test child; exits on stdin EOF)
// ============================================================================

fn node_status(node: &Node, node_id: NodeId, gate: &PeerGate) -> NodeStatus {
    let (term, leads, received, committed) = match node.core() {
        Some(core) => (core.term(), core.leads(), core.received(), core.committed()),
        None => (0, false, None, None),
    };
    NodeStatus {
        pid: std::process::id(),
        node_id,
        is_up: node.is_up(),
        halted: node.halted().is_some(),
        early_sends: node.early_sends(),
        term,
        leads,
        received,
        committed,
        applied: node.container().applied(),
        apply_count: node.container().service().apply_count,
        gate_dropped: gate.dropped(),
    }
}

fn wire_reply_from_delivery(msg: &NodeMessage) -> Option<WireClientReply> {
    match msg {
        Delivery::Registered { epoch } => Some(WireClientReply::Registered { epoch: *epoch }),
        Delivery::RegisterRefused => Some(WireClientReply::RegisterRefused),
        Delivery::NotLeader { leader } => Some(WireClientReply::NotLeader { leader: *leader }),
        Delivery::Answer { request, answer } => Some(WireClientReply::Answer {
            request: *request,
            answer: WireAnswer::from(answer),
        }),
        _ => None,
    }
}

fn delivery_from_wire_reply(reply: WireClientReply) -> NodeMessage {
    match reply {
        WireClientReply::Registered { epoch } => Delivery::Registered { epoch },
        WireClientReply::RegisterRefused => Delivery::RegisterRefused,
        WireClientReply::NotLeader { leader } => Delivery::NotLeader { leader },
        WireClientReply::Answer { request, answer } => {
            let answer = match answer {
                WireAnswer::Applied(b) => Answer::Applied(b),
                WireAnswer::Retained(b) => Answer::Retained(b),
                WireAnswer::Duplicate => Answer::Duplicate,
                WireAnswer::ReplyTooLarge => Answer::ReplyTooLarge,
                WireAnswer::SessionExpired => Answer::SessionExpired,
                WireAnswer::WindowFull => Answer::WindowFull,
                WireAnswer::PayloadMismatch => Answer::PayloadMismatch,
                WireAnswer::Unknown => Answer::Unknown,
                WireAnswer::OutOfOrder(expected) => Answer::OutOfOrder { expected },
            };
            Delivery::Answer { request, answer }
        }
    }
}

fn drain_node_outbox(
    node: &mut Node,
    own_id: NodeId,
    cluster_id: ClusterId,
    out: &mut Outbox<NodeMessage>,
) -> Result<Vec<WireOutboxItem>, String> {
    if out.len() > MAX_FRAMES_PER_RESPONSE {
        return Err(format!(
            "outbox count {} exceeded MAX_FRAMES_PER_RESPONSE ({MAX_FRAMES_PER_RESPONSE})",
            out.len()
        ));
    }
    let mut wire_items = Vec::with_capacity(out.len());
    for (to, msg) in out.drain(..) {
        match msg {
            Delivery::Core(core_msg) => {
                let frame = wrap_peer_frame(cluster_id, own_id, &core_msg)
                    .ok_or_else(|| "failed to encode peer frame within bounds".to_owned())?;
                wire_items.push(WireOutboxItem::PeerFrame { to, frame });
                node.recycle(Delivery::Core(core_msg));
            }
            Delivery::Registered { epoch } => {
                wire_items.push(WireOutboxItem::ClientReply {
                    to,
                    reply: WireClientReply::Registered { epoch },
                });
            }
            Delivery::RegisterRefused => {
                wire_items.push(WireOutboxItem::ClientReply {
                    to,
                    reply: WireClientReply::RegisterRefused,
                });
            }
            Delivery::NotLeader { leader } => {
                wire_items.push(WireOutboxItem::ClientReply {
                    to,
                    reply: WireClientReply::NotLeader { leader },
                });
            }
            Delivery::Answer { request, answer } => {
                let wire_ans = WireAnswer::from(&answer);
                wire_items.push(WireOutboxItem::ClientReply {
                    to,
                    reply: WireClientReply::Answer {
                        request,
                        answer: wire_ans,
                    },
                });
                node.recycle(Delivery::Answer { request, answer });
            }
            Delivery::Forward { client, message } => match *message {
                Delivery::Register => {
                    wire_items.push(WireOutboxItem::ForwardRegister { to, client });
                }
                Delivery::Request { request, command } => {
                    wire_items.push(WireOutboxItem::ForwardRequest {
                        to,
                        client,
                        request,
                        command,
                    });
                }
                other => {
                    return Err(format!("unexpected forwarded delivery: {other:?}"));
                }
            },
            Delivery::Relay { client, message } => {
                let reply = wire_reply_from_delivery(&message)
                    .ok_or_else(|| format!("unexpected relayed delivery: {message:?}"))?;
                wire_items.push(WireOutboxItem::Relay { to, client, reply });
            }
            other => {
                return Err(format!("unexpected outbox delivery variant: {other:?}"));
            }
        }
    }
    Ok(wire_items)
}

pub(super) fn run_child_worker() {
    let role = std::env::var(ENV_CHILD_ROLE).unwrap_or_default();
    assert_eq!(
        role, "child",
        "physical_process_probe_child_worker is an internal worker; run physical_process_sigkill_probe instead"
    );
    emit_child_progress("entered");

    let nonce_str = std::env::var(ENV_CHILD_NONCE).unwrap();
    let nonce = u64::from_str_radix(nonce_str.trim(), 16).unwrap();
    let node_id: NodeId = std::env::var(ENV_CHILD_NODE_ID).unwrap().parse().unwrap();
    let raw_dir = PathBuf::from(std::env::var(ENV_CHILD_DIR).unwrap());
    let mode_str = std::env::var(ENV_CHILD_MODE).unwrap();
    let mode = match mode_str.as_str() {
        "fresh" => SpawnMode::Fresh,
        "reopen" => SpawnMode::Reopen,
        other => panic!("invalid {ENV_CHILD_MODE}={other:?}"),
    };
    let cluster_hex = std::env::var(ENV_CHILD_CLUSTER_ID).unwrap();
    let cluster_raw = hex_decode(cluster_hex.trim(), 32).unwrap();
    let cluster_bytes: [u8; 32] = cluster_raw.try_into().unwrap();
    let cluster_id = ClusterId(cluster_bytes);
    let parent_pid: u32 = std::env::var(ENV_CHILD_PARENT_PID)
        .unwrap()
        .parse()
        .unwrap();

    let own_pid = std::process::id();
    assert_ne!(own_pid, parent_pid, "child pid must differ from parent pid");
    let dir = validate_node_dir(&raw_dir, &std::env::temp_dir())
        .unwrap_or_else(|err| panic!("child {node_id} refused node directory: {err}"));

    // Record pre-open on-disk manifest BEFORE opening RaftLog so reopen
    // handshakes can compare file names and lengths across SIGKILL.
    let pre_open_manifest_hash = directory_manifest_hash(&dir);

    let mut disk = StdDisk;
    match mode {
        SpawnMode::Fresh => {
            let record = IdentityRecord {
                identity: cluster_id,
                isolated_from: None,
            };
            record
                .create(&mut disk, &dir)
                .unwrap_or_else(|e| panic!("fresh identity create failed: {e}"));
        }
        SpawnMode::Reopen => {
            let loaded = IdentityRecord::load(&mut disk, &dir)
                .unwrap_or_else(|e| panic!("reopen identity load failed: {e}"))
                .unwrap_or_else(|| panic!("reopen identity missing in {}", dir.display()));
            assert_eq!(
                loaded.identity, cluster_id,
                "reopen cluster identity mismatch"
            );
            assert_eq!(
                loaded.isolated_from, None,
                "unexpected isolated_from on reopen"
            );
        }
    }

    let mut gate = PeerGate::new(cluster_id);
    let peers = all_peers();
    let geometry = log_geometry();
    let container_cfg = container_config();

    let mut node: Node = match mode {
        SpawnMode::Fresh => ClusterNode::new(
            node_id,
            peers,
            (StdDisk, &dir),
            geometry,
            RecordedService::default(),
            container_cfg,
        )
        .unwrap()
        .with_records(),
        SpawnMode::Reopen => ClusterNode::open(
            node_id,
            peers,
            (StdDisk, &dir),
            geometry,
            RecordedService::default(),
            container_cfg,
            Storage::default(),
        )
        .unwrap()
        .with_records(),
    };

    emit_child_progress("node-ready");

    let mut out: Outbox<NodeMessage> = Vec::with_capacity(256);
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut stdout = std::io::stdout().lock();
    write_stdout_line_boundary(&mut stdout).unwrap();
    emit_child_progress("ipc-ready");
    let mut line_buf = Vec::with_capacity(4096);

    loop {
        let got_line = match read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
            Ok(v) => v,
            Err(err) => panic!("child {node_id} stdin framing error: {err}"),
        };
        if !got_line {
            // Stdin EOF: parent exited or closed pipe; terminate cleanly to prevent orphans.
            break;
        }
        let line_str = std::str::from_utf8(&line_buf)
            .unwrap()
            .trim_end_matches(['\r', '\n']);
        let cmd_bytes = match parse_auth_line(line_str, nonce) {
            Some(Ok(b)) => b,
            Some(Err(err)) => panic!("child {node_id} rejected command line: {err}"),
            None => panic!("child {node_id} received unauthenticated stdin line"),
        };
        let cmd = decode_command_ipc(&cmd_bytes)
            .unwrap_or_else(|| panic!("child {node_id} failed to decode IPC command"));

        let is_handshake = matches!(cmd, IpcCommand::Handshake);
        let mut should_exit = false;
        let response = match cmd {
            IpcCommand::Handshake => IpcResponse::HandshakeAck {
                pid: own_pid,
                node_id,
                dir: dir.to_string_lossy().into_owned(),
                mode_is_fresh: mode == SpawnMode::Fresh,
                cluster_id: cluster_id.0,
                status: node_status(&node, node_id, &gate),
                pre_open_manifest_hash,
            },
            IpcCommand::Tick { now } => {
                node.tick(now, &mut out);
                match drain_node_outbox(&mut node, node_id, cluster_id, &mut out) {
                    Ok(outbox) => IpcResponse::Step {
                        status: node_status(&node, node_id, &gate),
                        outbox,
                    },
                    Err(err) => IpcResponse::Error(err),
                }
            }
            IpcCommand::DeliverPeer { from, frame } => {
                let (admission, decoded) = admit_and_decode_peer_frame(&mut gate, &frame);
                let admitted = if admission == Admission::Admit {
                    if let Some((frame_sender, core_msg)) = decoded {
                        if frame_sender == from {
                            node.deliver(from, Delivery::Core(core_msg), &mut out);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                match drain_node_outbox(&mut node, node_id, cluster_id, &mut out) {
                    Ok(outbox) => IpcResponse::DeliverPeer {
                        admitted,
                        gate_dropped: gate.dropped(),
                        status: node_status(&node, node_id, &gate),
                        outbox,
                    },
                    Err(err) => IpcResponse::Error(err),
                }
            }
            IpcCommand::DeliverForwardRegister { from, client } => {
                node.deliver(
                    from,
                    Delivery::Forward {
                        client,
                        message: Box::new(Delivery::Register),
                    },
                    &mut out,
                );
                match drain_node_outbox(&mut node, node_id, cluster_id, &mut out) {
                    Ok(outbox) => IpcResponse::Step {
                        status: node_status(&node, node_id, &gate),
                        outbox,
                    },
                    Err(err) => IpcResponse::Error(err),
                }
            }
            IpcCommand::DeliverForwardRequest {
                from,
                client,
                request,
                command,
            } => {
                let mut buf = node.buffer();
                buf.extend_from_slice(&command);
                node.deliver(
                    from,
                    Delivery::Forward {
                        client,
                        message: Box::new(Delivery::Request {
                            request,
                            command: buf,
                        }),
                    },
                    &mut out,
                );
                match drain_node_outbox(&mut node, node_id, cluster_id, &mut out) {
                    Ok(outbox) => IpcResponse::Step {
                        status: node_status(&node, node_id, &gate),
                        outbox,
                    },
                    Err(err) => IpcResponse::Error(err),
                }
            }
            IpcCommand::DeliverRelay {
                from,
                client,
                reply,
            } => {
                node.deliver(
                    from,
                    Delivery::Relay {
                        client,
                        message: Box::new(delivery_from_wire_reply(reply)),
                    },
                    &mut out,
                );
                match drain_node_outbox(&mut node, node_id, cluster_id, &mut out) {
                    Ok(outbox) => IpcResponse::Step {
                        status: node_status(&node, node_id, &gate),
                        outbox,
                    },
                    Err(err) => IpcResponse::Error(err),
                }
            }
            IpcCommand::RegisterClient { client } => {
                node.deliver(client, Delivery::Register, &mut out);
                match drain_node_outbox(&mut node, node_id, cluster_id, &mut out) {
                    Ok(outbox) => IpcResponse::Step {
                        status: node_status(&node, node_id, &gate),
                        outbox,
                    },
                    Err(err) => IpcResponse::Error(err),
                }
            }
            IpcCommand::Propose {
                client,
                request,
                payload,
            } => {
                let mut command = node.buffer();
                command.extend_from_slice(&payload);
                node.deliver(client, Delivery::Request { request, command }, &mut out);
                match drain_node_outbox(&mut node, node_id, cluster_id, &mut out) {
                    Ok(outbox) => IpcResponse::Step {
                        status: node_status(&node, node_id, &gate),
                        outbox,
                    },
                    Err(err) => IpcResponse::Error(err),
                }
            }
            IpcCommand::Status => IpcResponse::Status(node_status(&node, node_id, &gate)),
            IpcCommand::Dump => IpcResponse::Dump(NodeDump {
                status: node_status(&node, node_id, &gate),
                history: node.container().service().history.clone(),
                identities: node.identities().to_vec(),
                kinds: node
                    .kinds()
                    .iter()
                    .map(|&(idx, k)| (idx, EntryKind::from_kind_str(k)))
                    .collect(),
                sessions_encoded: node.container().sessions().encode(),
                disk_manifest_hash: directory_manifest_hash(&dir),
            }),
            IpcCommand::Shutdown => {
                should_exit = true;
                match node.shutdown() {
                    Ok(()) => IpcResponse::ShutdownAck,
                    Err(err) => IpcResponse::Error(format!("shutdown failed: {err}")),
                }
            }
        };

        let encoded = encode_response_ipc(&response)
            .unwrap_or_else(|| panic!("child {node_id} failed to encode IPC response"));
        write_framed_ipc_response(&mut stdout, nonce, &encoded).unwrap();
        if is_handshake {
            emit_child_progress("handshake-sent");
        }
        if should_exit {
            break;
        }
    }
}

// ============================================================================
// Parent child-process handle with strict Drop guard and bounded I/O
// ============================================================================

/// Validates that `dir` is an absolute directory strictly inside `expected_root`
/// with no `.` or `..` components and no symlink components below the root,
/// returning the canonicalized node path verified against the canonical root.
fn validate_node_dir(dir: &Path, expected_root: &Path) -> Result<PathBuf, String> {
    if !dir.is_absolute() {
        return Err(format!(
            "node directory must be absolute: {}",
            dir.display()
        ));
    }
    for comp in dir.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(format!(
                "node directory contains disallowed path component: {}",
                dir.display()
            ));
        }
    }

    let canonical_root = std::fs::canonicalize(expected_root).map_err(|err| {
        format!(
            "failed to canonicalize test root {}: {err}",
            expected_root.display()
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(format!(
            "canonical test root is not a directory: {}",
            canonical_root.display()
        ));
    }

    // Verify `dir` is lexically under either `canonical_root` or
    // `expected_root` (handling platforms where temp_dir traverses a system
    // symlink such as `/var` -> `/private/var`), and reject any symlink
    // component below that root.
    let (base, rel) = if let Ok(rel) = dir.strip_prefix(&canonical_root) {
        (canonical_root.as_path(), rel)
    } else if let Ok(rel) = dir.strip_prefix(expected_root) {
        (expected_root, rel)
    } else {
        return Err(format!(
            "node directory {} is outside test root {} (canonical {})",
            dir.display(),
            expected_root.display(),
            canonical_root.display()
        ));
    };

    if rel.as_os_str().is_empty() {
        return Err(format!(
            "node directory must be a subdirectory of test root: {}",
            dir.display()
        ));
    }

    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = std::fs::symlink_metadata(&cur).map_err(|err| {
                    format!("failed to inspect path component {}: {err}", cur.display())
                })?;
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink component in node directory path: {}",
                        cur.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "node directory component is not a directory: {}",
                        cur.display()
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "unexpected non-normal component in relative node path: {}",
                    dir.display()
                ));
            }
        }
    }

    let canonical_dir = std::fs::canonicalize(dir).map_err(|err| {
        format!(
            "failed to canonicalize node directory {}: {err}",
            dir.display()
        )
    })?;
    if !canonical_dir.is_dir() {
        return Err(format!(
            "canonical node path is not a directory: {}",
            canonical_dir.display()
        ));
    }
    if !canonical_dir.starts_with(&canonical_root) || canonical_dir == canonical_root {
        return Err(format!(
            "canonical node directory {} escapes canonical test root {}",
            canonical_dir.display(),
            canonical_root.display()
        ));
    }

    Ok(canonical_dir)
}

/// Verifies owned handle identity and live state (`try_wait`) and sends
/// `SIGKILL` through `Child::kill` only if the child has not already exited.
/// Returns `Ok(Some(status))` if the child had already exited (without
/// signaling it), `Ok(None)` if `Child::kill` was issued, or `Err` if safety
/// cannot be proven.
fn safe_kill_owned_child(
    child: &mut Child,
    expected_pid: u32,
    parent_pid: u32,
) -> Result<Option<ExitStatus>, String> {
    let current_pid = std::process::id();
    let handle_pid = child.id();
    if expected_pid == 0 || handle_pid == 0 {
        return Err("refusing to signal invalid pid 0".to_owned());
    }
    if handle_pid != expected_pid {
        return Err(format!(
            "refusing to signal mismatched child handle pid ({handle_pid} != {expected_pid})"
        ));
    }
    if handle_pid == current_pid || handle_pid == parent_pid {
        return Err(format!(
            "refusing to signal self or parent process (pid={handle_pid})"
        ));
    }
    match child.try_wait() {
        Ok(Some(status)) => return Ok(Some(status)),
        Ok(None) => {}
        Err(err) => {
            return Err(format!("refusing to signal child; try_wait failed: {err}"));
        }
    }
    child
        .kill()
        .map(|()| None)
        .map_err(|err| format!("Child::kill failed: {err}"))
}

/// Bounded wait on an owned [`Child`] handle via `try_wait` so a stuck child
/// cannot hang the test indefinitely. Never re-signals an already-exited child.
fn wait_child_bounded(
    child: &mut Child,
    expected_pid: u32,
    parent_pid: u32,
    timeout: Duration,
) -> Result<ExitStatus, String> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Ok(Some(status)) = safe_kill_owned_child(child, expected_pid, parent_pid)
                    {
                        return Ok(status);
                    }
                    let kill_deadline = Instant::now()
                        .checked_add(Duration::from_secs(1))
                        .unwrap_or_else(Instant::now);
                    while Instant::now() < kill_deadline {
                        if let Ok(Some(status)) = child.try_wait() {
                            return Err(format!(
                                "child timed out after {timeout:?} and was force-killed ({status:?})"
                            ));
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    return Err(format!(
                        "child timed out after {timeout:?} and did not reap"
                    ));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(err) => return Err(format!("try_wait failed: {err}")),
        }
    }
}

/// Bounded join for a helper thread that signals completion on `done`.
/// Distinguishes clean completion from timeout and thread panic so normal
/// completion paths cannot silently ignore helper-thread failures.
fn join_bounded_checked<T>(
    name: &str,
    handle: JoinHandle<T>,
    done: &Receiver<()>,
    timeout: Duration,
) -> Result<T, String> {
    match done.recv_timeout(timeout) {
        Ok(()) => handle.join().map_err(|_| format!("{name} thread panicked")),
        Err(RecvTimeoutError::Timeout) => {
            Err(format!("{name} thread did not finish within {timeout:?}"))
        }
        Err(RecvTimeoutError::Disconnected) => match handle.join() {
            Ok(_) => Err(format!("{name} thread exited without signaling completion")),
            Err(_) => Err(format!("{name} thread panicked")),
        },
    }
}

/// RAII wrapper around an owned [`Child`] handle that records the expected
/// child PID at spawn and guarantees bounded kill-and-reap on drop if the
/// child has not already been reaped.
struct OwnedChild {
    child: Option<Child>,
    expected_pid: u32,
    parent_pid: u32,
    reaped: bool,
}

impl OwnedChild {
    fn new(child: Child, parent_pid: u32) -> Self {
        let expected_pid = child.id();
        Self {
            child: Some(child),
            expected_pid,
            parent_pid,
            reaped: false,
        }
    }

    fn take_stdio(&mut self) -> Result<(ChildStdin, ChildStdout, ChildStderr), String> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| "child handle missing while taking stdio".to_owned())?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "child stdin pipe missing".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "child stdout pipe missing".to_owned())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "child stderr pipe missing".to_owned())?;
        Ok((stdin, stdout, stderr))
    }

    /// Verifies handle identity, live state via `try_wait`, not self/parent,
    /// and not already reaped before issuing `Child::kill`. Fails closed if
    /// safety cannot be proven.
    fn send_deliberate_sigkill(&mut self) -> Result<(), String> {
        if self.reaped {
            return Err("child handle already reaped".to_owned());
        }
        let Some(child) = self.child.as_mut() else {
            self.reaped = true;
            return Err("child handle missing".to_owned());
        };
        let current_pid = std::process::id();
        let handle_pid = child.id();
        if self.expected_pid == 0 || handle_pid == 0 {
            return Err("refusing to signal invalid pid 0".to_owned());
        }
        if handle_pid != self.expected_pid {
            return Err(format!(
                "refusing to signal mismatched child handle pid ({handle_pid} != {})",
                self.expected_pid
            ));
        }
        if handle_pid == current_pid || handle_pid == self.parent_pid {
            return Err(format!(
                "refusing to signal self or parent process (pid={handle_pid})"
            ));
        }
        match child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => {
                self.reaped = true;
                self.child = None;
                return Err(format!(
                    "refusing to signal already-exited child (status={status:?})"
                ));
            }
            Err(err) => {
                return Err(format!("refusing to signal child; try_wait failed: {err}"));
            }
        }
        child
            .kill()
            .map_err(|err| format!("Child::kill failed: {err}"))
    }

    fn wait_bounded_reap(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
        if self.reaped {
            return Err("child handle already reaped".to_owned());
        }
        let Some(mut child) = self.child.take() else {
            self.reaped = true;
            return Err("child handle missing".to_owned());
        };
        self.reaped = true;
        let handle_pid = child.id();
        if handle_pid != self.expected_pid {
            return Err(format!(
                "child handle pid mismatch at reap ({handle_pid} != {})",
                self.expected_pid
            ));
        }
        wait_child_bounded(&mut child, self.expected_pid, self.parent_pid, timeout)
    }

    fn kill_and_reap_best_effort(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        self.reaped = true;
        if let Ok(None) = safe_kill_owned_child(&mut child, self.expected_pid, self.parent_pid) {
            let _ = wait_child_bounded(
                &mut child,
                self.expected_pid,
                self.parent_pid,
                CHILD_WAIT_TIMEOUT,
            );
        }
    }

    /// Non-destructive live-state check for failure diagnostics before reaping.
    fn peek_state_label(&mut self) -> String {
        if self.reaped {
            return "reaped".to_owned();
        }
        let Some(child) = self.child.as_mut() else {
            return "missing".to_owned();
        };
        match child.try_wait() {
            Ok(None) => "alive".to_owned(),
            Ok(Some(status)) => format!("exited({status:?})"),
            Err(err) => format!("try_wait_err({err})"),
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        self.kill_and_reap_best_effort();
    }
}

/// Dedicated per-child writer thread with bounded 1-slot command and
/// acknowledgement channels. Enforces at most one command outstanding and
/// never blocks the caller past a monotonic deadline.
struct BoundedWriter {
    tx: Option<SyncSender<Vec<u8>>>,
    ack_rx: Option<Receiver<Result<(), String>>>,
    thread: Option<(JoinHandle<()>, Receiver<()>)>,
    in_flight: bool,
}

impl BoundedWriter {
    fn spawn<W: Write + Send + 'static>(writer: W, thread_name: String) -> Result<Self, String> {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<Vec<u8>>(WRITER_CHANNEL_BOUND);
        let (ack_tx, ack_rx) = mpsc::sync_channel::<Result<(), String>>(WRITER_CHANNEL_BOUND);
        let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
        let handle = thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let mut writer = writer;
                while let Ok(bytes) = cmd_rx.recv() {
                    let res = writer
                        .write_all(&bytes)
                        .and_then(|()| writer.flush())
                        .map_err(|err| err.to_string());
                    let failed = res.is_err();
                    if ack_tx.try_send(res).is_err() || failed {
                        break;
                    }
                }
                drop(writer);
                let _ = done_tx.try_send(());
            })
            .map_err(|err| format!("failed to spawn writer thread: {err}"))?;
        Ok(Self {
            tx: Some(cmd_tx),
            ack_rx: Some(ack_rx),
            thread: Some((handle, done_rx)),
            in_flight: false,
        })
    }

    fn write_bounded(&mut self, bytes: Vec<u8>, deadline: Instant) -> Result<(), String> {
        if self.in_flight {
            return Err("writer already has a command in flight".to_owned());
        }
        if Instant::now() >= deadline {
            return Err("deadline expired before write".to_owned());
        }
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| "writer channel already closed".to_owned())?;
        let ack_rx = self
            .ack_rx
            .as_ref()
            .ok_or_else(|| "writer ack channel already closed".to_owned())?;

        match tx.try_send(bytes) {
            Ok(()) => {
                self.in_flight = true;
            }
            Err(TrySendError::Full(_)) => {
                return Err("writer channel full (one command outstanding violated)".to_owned());
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err("writer thread disconnected before send".to_owned());
            }
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        match ack_rx.recv_timeout(remaining) {
            Ok(Ok(())) => {
                self.in_flight = false;
                Ok(())
            }
            Ok(Err(err)) => {
                self.in_flight = false;
                Err(format!("writer I/O error: {err}"))
            }
            Err(RecvTimeoutError::Timeout) => {
                // Keep `in_flight = true` so no second command can be queued
                // behind an unacknowledged write.
                Err("writer timed out before deadline".to_owned())
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.in_flight = false;
                Err("writer thread disconnected before ack".to_owned())
            }
        }
    }

    /// Drops the command sender and acknowledgement receiver to unblock the
    /// writer thread before joining it.
    fn release_channels(&mut self) {
        self.tx.take();
        self.ack_rx.take();
    }

    fn join_until_checked(&mut self, join_deadline: Instant) -> Result<(), String> {
        self.release_channels();
        if let Some((handle, done)) = self.thread.take() {
            let rem = join_deadline.saturating_duration_since(Instant::now());
            join_bounded_checked("writer", handle, &done, rem)
        } else {
            Ok(())
        }
    }
}

impl Drop for BoundedWriter {
    fn drop(&mut self) {
        let join_deadline = Instant::now()
            .checked_add(THREAD_JOIN_TIMEOUT)
            .unwrap_or_else(Instant::now);
        let _ = self.join_until_checked(join_deadline);
    }
}

/// Computes one absolute monotonic deadline constrained by both `io_timeout`
/// and `global_deadline`.
fn compute_call_deadline(
    now: Instant,
    io_timeout: Duration,
    global_deadline: Instant,
) -> Result<Instant, String> {
    if now >= global_deadline {
        return Err("global watchdog budget exceeded".to_owned());
    }
    let local_deadline = now.checked_add(io_timeout).unwrap_or(global_deadline);
    Ok(local_deadline.min(global_deadline))
}

/// Sends one encoded command line through `writer` and awaits one response
/// payload from `response_rx`, charging both stages under one absolute
/// monotonic deadline constrained by `global_deadline`.
fn exchange_bounded(
    writer: &mut BoundedWriter,
    response_rx: &Receiver<Result<Vec<u8>, String>>,
    line_bytes: Vec<u8>,
    io_timeout: Duration,
    global_deadline: Instant,
) -> Result<Vec<u8>, String> {
    let deadline = compute_call_deadline(Instant::now(), io_timeout, global_deadline)?;
    writer.write_bounded(line_bytes, deadline)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    match response_rx.recv_timeout(remaining) {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(err)) => Err(format!("IPC response error: {err}")),
        Err(RecvTimeoutError::Timeout) => Err("IPC response timed out before deadline".to_owned()),
        Err(RecvTimeoutError::Disconnected) => Err("IPC response channel disconnected".to_owned()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct StdoutDiagnosticsSnapshot {
    protocol_replies: u64,
    discarded_lines: u64,
    discarded_empty_lines: u64,
    discarded_with_embedded_prefix: u64,
    saw_eof: bool,
    reader_error: Option<String>,
    last_discarded_preview: Option<String>,
}

/// Formats a bounded, sanitized diagnostic preview of a discarded non-protocol
/// line. Never prints raw `KPF1:` payloads or nonces.
fn sanitize_discarded_preview(line: &str) -> String {
    let (prefix, redacted) = match line.split_once("KPF1:") {
        Some((before, _)) => (before, true),
        None => (line, false),
    };
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in prefix.chars().enumerate() {
        if count >= MAX_DIAG_LINE_CHARS {
            truncated = true;
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    if truncated {
        out.push_str("...");
    }
    if redacted {
        out.push_str("[<redacted-kpf1>]");
    }
    out
}

struct StdoutReaderStats {
    inner: Mutex<StdoutDiagnosticsSnapshot>,
}

impl StdoutReaderStats {
    fn new() -> Self {
        Self {
            inner: Mutex::new(StdoutDiagnosticsSnapshot::default()),
        }
    }

    fn record_reply(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.protocol_replies = guard.protocol_replies.saturating_add(1);
        }
    }

    fn record_discarded(&self, line: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.discarded_lines = guard.discarded_lines.saturating_add(1);
            if line.is_empty() {
                guard.discarded_empty_lines = guard.discarded_empty_lines.saturating_add(1);
            } else {
                if line.contains("KPF1:") {
                    guard.discarded_with_embedded_prefix =
                        guard.discarded_with_embedded_prefix.saturating_add(1);
                }
                guard.last_discarded_preview = Some(sanitize_discarded_preview(line));
            }
        }
    }

    fn record_eof(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.saw_eof = true;
        }
    }

    fn record_error(&self, err: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.reader_error = Some(err.to_owned());
        }
    }

    fn snapshot(&self) -> StdoutDiagnosticsSnapshot {
        self.inner
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

/// Strictly reads bounded lines from child `stdout`, forwarding only lines
/// starting with the authenticated `KPF1:` prefix at column 0 and recording
/// bounded diagnostics for discarded lines and errors.
fn pump_child_stdout(
    reader: &mut impl BufRead,
    nonce: u64,
    tx: &SyncSender<Result<Vec<u8>, String>>,
    stats: &StdoutReaderStats,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut non_proto_lines = 0usize;
    loop {
        match read_bounded_line(reader, &mut buf, MAX_LINE_BYTES) {
            Ok(false) => {
                stats.record_eof();
                let _ = tx.send(Err("child stdout EOF".to_owned()));
                break;
            }
            Ok(true) => {
                let Ok(text) = std::str::from_utf8(&buf) else {
                    let msg = "non-utf8 child stdout line".to_owned();
                    stats.record_error(&msg);
                    let _ = tx.send(Err(msg));
                    break;
                };
                let trimmed = text.trim_end_matches(['\r', '\n']);
                match parse_auth_line(trimmed, nonce) {
                    Some(Ok(payload)) => {
                        stats.record_reply();
                        if tx.send(Ok(payload)).is_err() {
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        stats.record_error(&err);
                        let _ = tx.send(Err(err));
                        break;
                    }
                    None => {
                        stats.record_discarded(trimmed);
                        non_proto_lines += 1;
                        if non_proto_lines > MAX_NON_PROTOCOL_LINES {
                            let preview = sanitize_discarded_preview(trimmed);
                            let msg = format!(
                                "exceeded MAX_NON_PROTOCOL_LINES ({MAX_NON_PROTOCOL_LINES}); last={preview:?}"
                            );
                            stats.record_error(&msg);
                            let _ = tx.send(Err(msg));
                            break;
                        }
                    }
                }
            }
            Err(err) => {
                stats.record_error(&err);
                let _ = tx.send(Err(err));
                break;
            }
        }
    }
}

pub(super) struct ChildProcess {
    node_id: NodeId,
    pub(super) pid: u32,
    nonce: u64,
    child: OwnedChild,
    writer: Option<BoundedWriter>,
    stdout_rx: Option<Receiver<Result<Vec<u8>, String>>>,
    stdout_stats: Arc<StdoutReaderStats>,
    stdout_thread: Option<(JoinHandle<()>, Receiver<()>)>,
    stderr_thread: Option<(JoinHandle<String>, Receiver<()>)>,
    handshake_done: bool,
    completed_calls: u64,
    pub(super) last_status: NodeStatus,
    pub(super) pre_open_manifest_hash: u64,
}

impl ChildProcess {
    pub(super) fn spawn(
        node_id: NodeId,
        dir: &Path,
        mode: SpawnMode,
        cluster_id: ClusterId,
        nonce: u64,
        global_deadline: Instant,
    ) -> Self {
        let canonical_dir = validate_node_dir(dir, &std::env::temp_dir()).unwrap_or_else(|err| {
            panic!("refusing to spawn node {node_id} with invalid directory: {err}")
        });
        let exe = std::env::current_exe().unwrap();
        let parent_pid = std::process::id();
        let raw_child = Command::new(exe)
            .arg("--ignored")
            .arg("--exact")
            .arg(CHILD_TEST_NAME)
            .arg("--nocapture")
            .env_remove(ENV_PARENT_OPT_IN)
            .env(ENV_CHILD_ROLE, "child")
            .env(ENV_CHILD_NONCE, format!("{nonce:016x}"))
            .env(ENV_CHILD_NODE_ID, node_id.to_string())
            .env(ENV_CHILD_DIR, &canonical_dir)
            .env(ENV_CHILD_MODE, mode.as_str())
            .env(ENV_CHILD_CLUSTER_ID, hex_encode(&cluster_id.0))
            .env(ENV_CHILD_PARENT_PID, parent_pid.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn child node {node_id}: {e}"));

        // Guard the raw Child handle immediately so any panic during PID
        // validation, stdio extraction, or thread creation kills and reaps it.
        let mut owned_child = OwnedChild::new(raw_child, parent_pid);
        let pid = owned_child.expected_pid;
        assert_ne!(pid, 0, "spawned child pid is 0");
        assert_ne!(pid, parent_pid, "spawned child pid equals parent pid");

        let (stdin, stdout, stderr) = owned_child.take_stdio().unwrap_or_else(|err| {
            panic!("failed to take stdio for node {node_id} (pid={pid}): {err}")
        });

        let placeholder_status = NodeStatus {
            pid,
            node_id,
            is_up: false,
            halted: false,
            early_sends: 0,
            term: 0,
            leads: false,
            received: None,
            committed: None,
            applied: None,
            apply_count: 0,
            gate_dropped: 0,
        };

        let stdout_stats = Arc::new(StdoutReaderStats::new());
        let mut proc = Self {
            node_id,
            pid,
            nonce,
            child: owned_child,
            writer: None,
            stdout_rx: None,
            stdout_stats: Arc::clone(&stdout_stats),
            stdout_thread: None,
            stderr_thread: None,
            handshake_done: false,
            completed_calls: 0,
            last_status: placeholder_status,
            pre_open_manifest_hash: 0,
        };

        let writer =
            BoundedWriter::spawn(stdin, format!("probe-stdin-{node_id}")).unwrap_or_else(|err| {
                panic!("failed to spawn writer thread for node {node_id} (pid={pid}): {err}")
            });
        proc.writer = Some(writer);

        let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(CHANNEL_BOUND);
        let (stdout_done_tx, stdout_done_rx) = mpsc::sync_channel::<()>(1);
        let stdout_thread = thread::Builder::new()
            .name(format!("probe-stdout-{node_id}"))
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                pump_child_stdout(&mut reader, nonce, &tx, &stdout_stats);
                let _ = stdout_done_tx.try_send(());
            })
            .unwrap_or_else(|err| {
                panic!("failed to spawn stdout thread for node {node_id} (pid={pid}): {err}")
            });
        proc.stdout_rx = Some(rx);
        proc.stdout_thread = Some((stdout_thread, stdout_done_rx));

        let (stderr_done_tx, stderr_done_rx) = mpsc::sync_channel::<()>(1);
        let stderr_thread = thread::Builder::new()
            .name(format!("probe-stderr-{node_id}"))
            .spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut collected = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    match std::io::Read::read(&mut reader, &mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let room = MAX_STDERR_BYTES.saturating_sub(collected.len());
                            if room > 0 {
                                let take = n.min(room);
                                collected.extend_from_slice(&chunk[..take]);
                            }
                        }
                    }
                }
                let out = String::from_utf8_lossy(&collected).into_owned();
                let _ = stderr_done_tx.try_send(());
                out
            })
            .unwrap_or_else(|err| {
                panic!("failed to spawn stderr thread for node {node_id} (pid={pid}): {err}")
            });
        proc.stderr_thread = Some((stderr_thread, stderr_done_rx));

        let resp = proc.call(&IpcCommand::Handshake, global_deadline);
        let IpcResponse::HandshakeAck {
            pid: ack_pid,
            node_id: ack_node_id,
            dir: ack_dir,
            mode_is_fresh,
            cluster_id: ack_cluster_id,
            status,
            pre_open_manifest_hash,
        } = resp
        else {
            let diag = proc.format_call_diagnostics(&IpcCommand::Handshake);
            let stderr = proc.reap_and_read_stderr();
            panic!(
                "node {node_id} (pid={pid}) expected HandshakeAck, got {resp:?}; diag({diag}); stderr={stderr:?}"
            );
        };

        assert_eq!(ack_pid, pid, "handshake pid mismatch");
        assert_eq!(ack_node_id, node_id, "handshake node_id mismatch");
        assert_eq!(
            PathBuf::from(&ack_dir),
            canonical_dir,
            "handshake directory mismatch"
        );
        assert_eq!(
            mode_is_fresh,
            mode == SpawnMode::Fresh,
            "handshake mode mismatch"
        );
        assert_eq!(
            ack_cluster_id, cluster_id.0,
            "handshake cluster_id mismatch"
        );
        assert!(status.is_up, "node {node_id} not up at handshake");
        assert!(!status.halted, "node {node_id} halted at handshake");

        proc.handshake_done = true;
        proc.last_status = status;
        proc.pre_open_manifest_hash = pre_open_manifest_hash;
        proc
    }

    fn format_call_diagnostics(&mut self, cmd: &IpcCommand) -> String {
        let stage = if !self.handshake_done || matches!(cmd, IpcCommand::Handshake) {
            "spawn/handshake"
        } else {
            "duty"
        };
        let child_state = self.child.peek_state_label();
        let snap = self.stdout_stats.snapshot();
        let last_discarded = snap.last_discarded_preview.as_deref().unwrap_or("<none>");
        let reader_err = snap.reader_error.as_deref().unwrap_or("<none>");
        format!(
            "stage={stage} cmd={} completed_calls={} child_state={child_state} stdout_replies={} stdout_discarded={} stdout_empty_discarded={} stdout_embedded_prefix={} stdout_eof={} stdout_last_discarded={last_discarded:?} stdout_reader_err={reader_err:?}",
            cmd.name(),
            self.completed_calls,
            snap.protocol_replies,
            snap.discarded_lines,
            snap.discarded_empty_lines,
            snap.discarded_with_embedded_prefix,
            snap.saw_eof,
        )
    }

    pub(super) fn call(&mut self, cmd: &IpcCommand, global_deadline: Instant) -> IpcResponse {
        let Some(encoded) = encode_command_ipc(cmd) else {
            let diag = self.format_call_diagnostics(cmd);
            let stderr = self.reap_and_read_stderr();
            panic!(
                "failed to encode IPC command for node {} (pid={}); diag({diag}); stderr={stderr:?}",
                self.node_id, self.pid
            );
        };
        let line = format_auth_line(self.nonce, &encoded);
        if line.len() > MAX_LINE_BYTES {
            let diag = self.format_call_diagnostics(cmd);
            let stderr = self.reap_and_read_stderr();
            panic!(
                "command line exceeded MAX_LINE_BYTES ({MAX_LINE_BYTES}) for node {} (pid={}); diag({diag}); stderr={stderr:?}",
                self.node_id, self.pid
            );
        }

        let exchange_result = match (self.writer.as_mut(), self.stdout_rx.as_ref()) {
            (Some(writer), Some(stdout_rx)) => exchange_bounded(
                writer,
                stdout_rx,
                line.into_bytes(),
                IO_TIMEOUT,
                global_deadline,
            ),
            (None, _) => Err("writer already closed".to_owned()),
            (_, None) => Err("stdout receiver already closed".to_owned()),
        };

        let payload = match exchange_result {
            Ok(bytes) => bytes,
            Err(err) => {
                let diag = self.format_call_diagnostics(cmd);
                let stderr = self.reap_and_read_stderr();
                panic!(
                    "IPC call failed for node {} (pid={}): {err}; diag({diag}); stderr={stderr:?}",
                    self.node_id, self.pid
                );
            }
        };

        let Some(resp) = decode_response_ipc(&payload) else {
            let diag = self.format_call_diagnostics(cmd);
            let stderr = self.reap_and_read_stderr();
            panic!(
                "failed to decode IPC response from node {} (pid={}); diag({diag}); stderr={stderr:?}",
                self.node_id, self.pid
            );
        };
        if let IpcResponse::Error(ref err) = resp {
            let diag = self.format_call_diagnostics(cmd);
            let stderr = self.reap_and_read_stderr();
            panic!(
                "child node {} (pid={}) reported error: {err}; diag({diag}); stderr={stderr:?}",
                self.node_id, self.pid
            );
        }
        self.completed_calls = self.completed_calls.saturating_add(1);
        resp
    }

    fn release_channels(&mut self) {
        if let Some(writer) = self.writer.as_mut() {
            writer.release_channels();
        }
        self.stdout_rx.take();
    }

    /// Releases all senders and receivers to unblock helper threads, then
    /// joins stderr, stdout, and writer threads under one bounded deadline,
    /// returning an error if any helper thread timed out or panicked.
    fn release_and_join_threads_checked(&mut self) -> Result<String, String> {
        self.release_channels();
        let join_deadline = Instant::now()
            .checked_add(THREAD_JOIN_TIMEOUT)
            .unwrap_or_else(Instant::now);
        let mut errors = Vec::new();

        let stderr = match self.stderr_thread.take() {
            Some((h, done)) => {
                let rem = join_deadline.saturating_duration_since(Instant::now());
                match join_bounded_checked("stderr", h, &done, rem) {
                    Ok(s) => s,
                    Err(err) => {
                        errors.push(err);
                        String::new()
                    }
                }
            }
            None => String::new(),
        };

        if let Some((h, done)) = self.stdout_thread.take() {
            let rem = join_deadline.saturating_duration_since(Instant::now());
            if let Err(err) = join_bounded_checked("stdout", h, &done, rem) {
                errors.push(err);
            }
        }

        if let Some(mut writer) = self.writer.take()
            && let Err(err) = writer.join_until_checked(join_deadline)
        {
            errors.push(err);
        }

        if errors.is_empty() {
            Ok(stderr)
        } else {
            Err(format!(
                "helper thread join failed for node {} (pid={}): {}; stderr={stderr:?}",
                self.node_id,
                self.pid,
                errors.join("; ")
            ))
        }
    }

    /// Best-effort bounded thread join for error reporting and `Drop` unwind
    /// cleanup. Never panics.
    fn release_and_join_threads_best_effort(&mut self) -> String {
        self.release_and_join_threads_checked().unwrap_or_default()
    }

    fn reap_and_read_stderr(&mut self) -> String {
        self.child.kill_and_reap_best_effort();
        self.release_and_join_threads_best_effort()
    }

    /// Sends `SIGKILL` to this owned test child handle without closing stdin
    /// first (so the child terminates via `SIGKILL`, not stdin EOF).
    pub(super) fn send_sigkill_only(&mut self) {
        self.child.send_deliberate_sigkill().unwrap_or_else(|err| {
            panic!(
                "refused or failed SIGKILL on node {} (pid={}): {err}",
                self.node_id, self.pid
            )
        });
    }

    /// Reaps this child after `send_sigkill_only` using bounded `try_wait`,
    /// verifies `signal == 9`, and verifies that all helper threads (stderr,
    /// stdout, writer) finish and join cleanly without error.
    #[cfg(unix)]
    pub(super) fn wait_and_verify_sigkill(&mut self) -> (u32, i32) {
        use std::os::unix::process::ExitStatusExt as _;

        let status = match self.child.wait_bounded_reap(CHILD_WAIT_TIMEOUT) {
            Ok(status) => status,
            Err(err) => {
                let stderr = self.release_and_join_threads_best_effort();
                panic!(
                    "bounded wait failed on node {} (pid={}): {err}; stderr={stderr:?}",
                    self.node_id, self.pid
                );
            }
        };
        let join_res = self.release_and_join_threads_checked();
        let stderr_for_diag = join_res.as_deref().unwrap_or("<helper-thread-join-failed>");
        let sig = status.signal();
        assert_eq!(
            sig,
            Some(SIGKILL_SIGNAL),
            "node {} (pid={}) expected SIGKILL (signal 9), got status {status:?}; stderr={stderr_for_diag:?}",
            self.node_id,
            self.pid
        );
        if let Err(err) = join_res {
            panic!("{err}");
        }
        (self.pid, SIGKILL_SIGNAL)
    }

    #[cfg(not(unix))]
    pub(super) fn wait_and_verify_sigkill(&mut self) -> (u32, i32) {
        panic!("physical_process_probe requires Unix SIGKILL signal verification");
    }

    /// Cleanly shuts down the child via IPC, verifies exit code 0 with bounded
    /// wait, and verifies that all helper threads (stderr, stdout, writer)
    /// finish and join cleanly without error.
    pub(super) fn shutdown_cleanly(&mut self, global_deadline: Instant) {
        let resp = self.call(&IpcCommand::Shutdown, global_deadline);
        if !matches!(resp, IpcResponse::ShutdownAck) {
            let stderr = self.reap_and_read_stderr();
            panic!(
                "node {} (pid={}) expected ShutdownAck, got {resp:?}; stderr={stderr:?}",
                self.node_id, self.pid
            );
        }
        if let Some(writer) = self.writer.as_mut() {
            writer.release_channels();
        }
        let status = match self.child.wait_bounded_reap(CHILD_WAIT_TIMEOUT) {
            Ok(status) => status,
            Err(err) => {
                let stderr = self.release_and_join_threads_best_effort();
                panic!(
                    "node {} (pid={}) clean shutdown wait failed: {err}; stderr={stderr:?}",
                    self.node_id, self.pid
                );
            }
        };
        let join_res = self.release_and_join_threads_checked();
        let stderr_for_diag = join_res.as_deref().unwrap_or("<helper-thread-join-failed>");
        assert!(
            status.success(),
            "node {} (pid={}) exited non-zero on clean shutdown: {status:?}; stderr={stderr_for_diag:?}",
            self.node_id,
            self.pid
        );
        if let Err(err) = join_res {
            panic!("{err}");
        }
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.reap_and_read_stderr();
    }
}

// ============================================================================
// Focused unit tests. Only the kill checks start processes: a short lived
// `sh` or `cat` child each, signaled through its own handle.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct SharedBufWriter {
        buf: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for SharedBufWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct BlockingWriter {
        started_tx: SyncSender<()>,
        release_rx: Receiver<()>,
    }

    impl Write for BlockingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let _ = self.started_tx.try_send(());
            let _ = self.release_rx.recv();
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailingWriter {
        fail_on_flush: bool,
    }

    impl Write for FailingWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.fail_on_flush {
                Ok(data.len())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated write broken pipe",
                ))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_on_flush {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated flush broken pipe",
                ))
            } else {
                Ok(())
            }
        }
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "karyos-proc-unit-{label}-p{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if self.path.starts_with(std::env::temp_dir()) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }
    }

    /// Wraps a real child without the IPC helper threads, so the kill and
    /// termination checks run against a status the operating system reports.
    #[cfg(unix)]
    fn child_process_for(command: &mut Command) -> ChildProcess {
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child = OwnedChild::new(child, std::process::id());
        let pid = child.expected_pid;
        ChildProcess {
            node_id: 0,
            pid,
            nonce: 0,
            child,
            writer: None,
            stdout_rx: None,
            stdout_stats: Arc::new(StdoutReaderStats::new()),
            stdout_thread: None,
            stderr_thread: None,
            handshake_done: false,
            completed_calls: 0,
            last_status: NodeStatus {
                pid,
                node_id: 0,
                is_up: false,
                halted: false,
                early_sends: 0,
                term: 0,
                leads: false,
                received: None,
                committed: None,
                applied: None,
                apply_count: 0,
                gate_dropped: 0,
            },
            pre_open_manifest_hash: 0,
        }
    }

    #[cfg(unix)]
    fn panic_text(f: impl FnOnce()) -> String {
        let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
            .expect_err("the check must refuse");
        payload.downcast_ref::<String>().unwrap().clone()
    }

    #[cfg(unix)]
    #[test]
    fn a_live_owned_child_is_reported_killed_with_its_pid_and_signal() {
        // `cat` lives until its stdin closes, and the handle keeps it open.
        let mut proc = child_process_for(&mut Command::new("cat"));
        let pid = proc.pid;
        proc.send_sigkill_only();
        assert_eq!(proc.wait_and_verify_sigkill(), (pid, SIGKILL_SIGNAL));
    }

    #[cfg(unix)]
    #[test]
    fn a_child_that_ended_without_sigkill_is_never_reported_as_killed() {
        for (script, status) in [
            ("exit 0", "unix_wait_status(0)"),
            ("kill -TERM $$", "unix_wait_status(15)"),
        ] {
            let mut proc = child_process_for(Command::new("sh").args(["-c", script]));
            let text = panic_text(|| {
                proc.wait_and_verify_sigkill();
            });
            assert!(
                text.contains("expected SIGKILL (signal 9)") && text.contains(status),
                "{script}: {text}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_exited_child_and_a_foreign_pid_are_not_signaled() {
        // Exited but not reaped yet: the kill is refused, not reported.
        let mut exited = child_process_for(Command::new("sh").args(["-c", "exit 0"]));
        let deadline = Instant::now() + CHILD_WAIT_TIMEOUT;
        while exited.child.peek_state_label() == "alive" {
            assert!(Instant::now() < deadline, "sh did not exit");
            thread::sleep(Duration::from_millis(2));
        }
        let text = panic_text(|| exited.send_sigkill_only());
        assert!(text.contains("already-exited child"), "{text}");

        // A handle whose pid is not the one recorded at spawn is left alone.
        let mut foreign = child_process_for(&mut Command::new("cat"));
        let own_pid = foreign.child.expected_pid;
        foreign.child.expected_pid = own_pid + 1;
        let text = panic_text(|| foreign.send_sigkill_only());
        assert!(text.contains("mismatched child handle pid"), "{text}");
        assert_eq!(foreign.child.peek_state_label(), "alive");
        foreign.child.expected_pid = own_pid;
    }

    #[test]
    fn bounded_writer_and_exchange_succeed_within_shared_deadline() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let mut writer = BoundedWriter::spawn(
            SharedBufWriter {
                buf: Arc::clone(&written),
            },
            "test-writer-ok".to_owned(),
        )
        .unwrap();
        let (resp_tx, resp_rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(1);
        resp_tx.send(Ok(b"pong".to_vec())).unwrap();

        let global_deadline = Instant::now().checked_add(Duration::from_secs(2)).unwrap();
        let reply = exchange_bounded(
            &mut writer,
            &resp_rx,
            b"ping\n".to_vec(),
            Duration::from_secs(1),
            global_deadline,
        )
        .unwrap();

        assert_eq!(reply, b"pong");
        assert_eq!(*written.lock().unwrap(), b"ping\n");
        let join_deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
        assert!(writer.join_until_checked(join_deadline).is_ok());
    }

    #[test]
    fn bounded_writer_times_out_when_write_blocks_and_rejects_second_in_flight() {
        let (started_tx, started_rx) = mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let mut writer = BoundedWriter::spawn(
            BlockingWriter {
                started_tx,
                release_rx,
            },
            "test-writer-block".to_owned(),
        )
        .unwrap();
        let (_resp_tx, resp_rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(1);

        let start = Instant::now();
        let short_budget = Duration::from_millis(25);
        let global_deadline = start.checked_add(Duration::from_secs(2)).unwrap();
        let err = exchange_bounded(
            &mut writer,
            &resp_rx,
            b"blocked\n".to_vec(),
            short_budget,
            global_deadline,
        )
        .unwrap_err();
        assert!(
            err.contains("writer timed out"),
            "unexpected timeout error: {err}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "blocked write did not return promptly at deadline"
        );
        assert!(
            started_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
            "blocking writer never entered write()"
        );

        // A second command must be rejected immediately while the first write
        // is still in flight (strictly one command outstanding).
        let second_deadline = Instant::now()
            .checked_add(Duration::from_millis(100))
            .unwrap();
        let second_err = writer
            .write_bounded(b"second\n".to_vec(), second_deadline)
            .unwrap_err();
        assert!(
            second_err.contains("in flight"),
            "expected in-flight rejection, got: {second_err}"
        );

        // Simulate pipe closure unblocking the writer thread, then join cleanly.
        drop(release_tx);
        let join_deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
        assert!(writer.join_until_checked(join_deadline).is_ok());
    }

    #[test]
    fn exchange_charges_write_and_response_under_one_deadline_constrained_by_global_deadline() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let mut writer = BoundedWriter::spawn(
            SharedBufWriter {
                buf: Arc::clone(&written),
            },
            "test-writer-global-deadline".to_owned(),
        )
        .unwrap();
        let (_resp_tx, resp_rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(1);

        // Expired global deadline fails closed before sending to the writer.
        let expired_err = exchange_bounded(
            &mut writer,
            &resp_rx,
            b"should-not-write\n".to_vec(),
            Duration::from_secs(10),
            Instant::now(),
        )
        .unwrap_err();
        assert!(
            expired_err.contains("global watchdog budget exceeded"),
            "unexpected expired-deadline error: {expired_err}"
        );
        assert!(
            written.lock().unwrap().is_empty(),
            "expired global deadline must not write to channel"
        );

        // Short global_deadline constrains a much larger io_timeout across
        // write + response wait. One second leaves a loaded host time to
        // schedule the writer, so the response wait is what expires.
        let start = Instant::now();
        let short_global = start.checked_add(Duration::from_secs(1)).unwrap();
        let timeout_err = exchange_bounded(
            &mut writer,
            &resp_rx,
            b"cmd\n".to_vec(),
            Duration::from_secs(10),
            short_global,
        )
        .unwrap_err();
        assert!(
            timeout_err.contains("IPC response timed out"),
            "unexpected response-timeout error: {timeout_err}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "global_deadline did not bound response wait"
        );

        let join_deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
        assert!(writer.join_until_checked(join_deadline).is_ok());
    }

    #[test]
    fn bounded_writer_surfaces_write_and_flush_io_errors_cleanly() {
        for (fail_on_flush, expected_fragment) in [
            (false, "simulated write broken pipe"),
            (true, "simulated flush broken pipe"),
        ] {
            let mut writer = BoundedWriter::spawn(
                FailingWriter { fail_on_flush },
                "test-writer-err".to_owned(),
            )
            .unwrap();
            let (_resp_tx, resp_rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(1);
            let global_deadline = Instant::now().checked_add(Duration::from_secs(2)).unwrap();

            let err = exchange_bounded(
                &mut writer,
                &resp_rx,
                b"payload\n".to_vec(),
                Duration::from_secs(1),
                global_deadline,
            )
            .unwrap_err();
            assert!(
                err.contains(expected_fragment),
                "expected writer error containing {expected_fragment:?}, got: {err}"
            );

            let join_deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
            assert!(writer.join_until_checked(join_deadline).is_ok());
        }
    }

    #[test]
    fn validate_node_dir_rejects_parent_components_and_symlink_escapes() {
        let root_guard = TempDirGuard::new("dir-check");
        let node_dir = root_guard.path.join("node-0");
        std::fs::create_dir(&node_dir).unwrap();

        // Valid subdirectory passes and resolves under canonical root.
        let canonical = validate_node_dir(&node_dir, &root_guard.path).unwrap();
        let canonical_root = std::fs::canonicalize(&root_guard.path).unwrap();
        assert!(canonical.starts_with(&canonical_root));
        assert_ne!(canonical, canonical_root);

        // Reject root itself, relative paths, and parent components.
        assert!(validate_node_dir(&root_guard.path, &root_guard.path).is_err());
        assert!(validate_node_dir(Path::new("relative/node-0"), &root_guard.path).is_err());
        let traversal = node_dir.join("..").join("node-0");
        assert!(validate_node_dir(&traversal, &root_guard.path).is_err());

        // Reject symlink escape on Unix.
        #[cfg(unix)]
        {
            let outside_guard = TempDirGuard::new("outside-target");
            let link_path = root_guard.path.join("node-link");
            std::os::unix::fs::symlink(&outside_guard.path, &link_path).unwrap();
            assert!(validate_node_dir(&link_path, &root_guard.path).is_err());
        }
    }

    #[test]
    fn join_bounded_checked_reports_clean_exit_timeout_and_thread_panic() {
        // Clean completion succeeds.
        let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);
        let handle = thread::spawn(move || {
            let _ = done_tx.try_send(());
            42u32
        });
        assert_eq!(
            join_bounded_checked("ok-helper", handle, &done_rx, Duration::from_secs(1)).unwrap(),
            42
        );

        // Panicking helper thread surfaces an explicit error.
        let (panic_done_tx, panic_done_rx) = mpsc::sync_channel::<()>(1);
        let panic_handle = thread::spawn(move || {
            let _keep = panic_done_tx;
            panic!("simulated helper thread panic");
        });
        let panic_err = join_bounded_checked(
            "panic-helper",
            panic_handle,
            &panic_done_rx,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(
            panic_err.contains("panicked"),
            "expected panic error, got: {panic_err}"
        );

        // Stuck helper thread surfaces a timeout error and releases cleanly.
        let (unblock_tx, unblock_rx) = mpsc::sync_channel::<()>(1);
        let (stuck_done_tx, stuck_done_rx) = mpsc::sync_channel::<()>(1);
        let stuck_handle = thread::spawn(move || {
            let _ = unblock_rx.recv();
            let _ = stuck_done_tx.try_send(());
        });
        let timeout_err = join_bounded_checked(
            "stuck-helper",
            stuck_handle,
            &stuck_done_rx,
            Duration::from_millis(20),
        )
        .unwrap_err();
        assert!(
            timeout_err.contains("did not finish"),
            "expected timeout error, got: {timeout_err}"
        );
        drop(unblock_tx);
    }

    #[test]
    fn child_stdout_boundary_isolates_first_handshake_after_partial_and_plain_libtest_banners() {
        let nonce = 0x1234_5678_9abc_def0u64;
        let ack_payload = encode_response_ipc(&IpcResponse::ShutdownAck).unwrap();
        let status_payload = encode_response_ipc(&IpcResponse::Status(NodeStatus {
            pid: 4242,
            node_id: 0,
            is_up: true,
            halted: false,
            early_sends: 0,
            term: 1,
            leads: true,
            received: Some(1),
            committed: Some(1),
            applied: Some(1),
            apply_count: 0,
            gate_dropped: 0,
        }))
        .unwrap();

        // Case 1: preexisting partial libtest banner without trailing newline
        // (deterministic RUST_TEST_THREADS=1 / --exact --nocapture repro).
        let mut partial_stream =
            b"running 1 test\ntest physical_process_probe_child_worker ... ".to_vec();
        write_stdout_line_boundary(&mut partial_stream).unwrap();
        write_framed_ipc_response(&mut partial_stream, nonce, &ack_payload).unwrap();
        write_framed_ipc_response(&mut partial_stream, nonce, &status_payload).unwrap();

        let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(8);
        let stats = StdoutReaderStats::new();
        let mut reader = BufReader::new(partial_stream.as_slice());
        pump_child_stdout(&mut reader, nonce, &tx, &stats);

        assert_eq!(rx.recv().unwrap().unwrap(), ack_payload);
        assert_eq!(rx.recv().unwrap().unwrap(), status_payload);
        assert_eq!(rx.recv().unwrap().unwrap_err(), "child stdout EOF");
        let snap = stats.snapshot();
        assert_eq!(snap.protocol_replies, 2);
        assert_eq!(snap.discarded_lines, 2);
        assert_eq!(snap.discarded_empty_lines, 0);
        assert_eq!(snap.discarded_with_embedded_prefix, 0);
        assert!(snap.saw_eof);
        assert_eq!(
            snap.last_discarded_preview.as_deref(),
            Some("test physical_process_probe_child_worker ... ")
        );

        // Case 2: plain banner that already ends with a newline.
        let mut plain_stream =
            b"running 1 test\ntest physical_process_probe_child_worker ... \n".to_vec();
        write_stdout_line_boundary(&mut plain_stream).unwrap();
        write_framed_ipc_response(&mut plain_stream, nonce, &ack_payload).unwrap();

        let (tx2, rx2) = mpsc::sync_channel::<Result<Vec<u8>, String>>(8);
        let stats2 = StdoutReaderStats::new();
        let mut reader2 = BufReader::new(plain_stream.as_slice());
        pump_child_stdout(&mut reader2, nonce, &tx2, &stats2);

        assert_eq!(rx2.recv().unwrap().unwrap(), ack_payload);
        assert_eq!(rx2.recv().unwrap().unwrap_err(), "child stdout EOF");
        let snap2 = stats2.snapshot();
        assert_eq!(snap2.protocol_replies, 1);
        assert_eq!(snap2.discarded_lines, 3);
        assert_eq!(snap2.discarded_empty_lines, 1);
        assert_eq!(snap2.discarded_with_embedded_prefix, 0);
        assert_eq!(
            snap2.last_discarded_preview.as_deref(),
            Some("test physical_process_probe_child_worker ... ")
        );
    }

    #[test]
    fn child_stdout_parser_strictly_rejects_prefixed_fakes_wrong_nonce_and_oversized_lines() {
        let nonce = 0x0fed_cba9_8765_4321u64;
        let wrong_nonce = 0xaaaa_bbbb_cccc_dddd_u64;
        let payload = encode_response_ipc(&IpcResponse::ShutdownAck).unwrap();
        let framed_valid = format_auth_line(nonce, &payload);
        let framed_wrong_nonce = format_auth_line(wrong_nonce, &payload);

        // 1. Prefixed frames (partial banner without boundary, leading space,
        //    or arbitrary prefix) MUST be discarded and never substring-parsed.
        let mut prefixed_stream = Vec::new();
        prefixed_stream.extend_from_slice(b"test physical_process_probe_child_worker ... ");
        prefixed_stream.extend_from_slice(framed_valid.as_bytes());
        prefixed_stream.extend_from_slice(b"  ");
        prefixed_stream.extend_from_slice(framed_valid.as_bytes());
        prefixed_stream.extend_from_slice(b"fake-prefix:");
        prefixed_stream.extend_from_slice(framed_valid.as_bytes());

        let (tx, rx) = mpsc::sync_channel::<Result<Vec<u8>, String>>(8);
        let stats = StdoutReaderStats::new();
        let mut reader = BufReader::new(prefixed_stream.as_slice());
        pump_child_stdout(&mut reader, nonce, &tx, &stats);

        // Zero protocol replies admitted; reader hits EOF.
        assert_eq!(rx.recv().unwrap().unwrap_err(), "child stdout EOF");
        let snap = stats.snapshot();
        assert_eq!(snap.protocol_replies, 0);
        assert_eq!(snap.discarded_lines, 3);
        assert_eq!(snap.discarded_with_embedded_prefix, 3);
        let preview = snap.last_discarded_preview.as_deref().unwrap();
        assert!(
            preview.contains("[<redacted-kpf1>]"),
            "preview must mark redacted KPF1 suffix: {preview:?}"
        );
        assert!(
            !preview.contains(&format!("{nonce:016x}")),
            "diagnostic preview must never leak nonce: {preview:?}"
        );
        assert!(
            !preview.contains(&hex_encode(&payload)),
            "diagnostic preview must never leak raw payload: {preview:?}"
        );

        // 2. Wrong nonce at column 0 is a hard protocol error and must not leak
        //    either the expected or received nonce.
        let (tx2, rx2) = mpsc::sync_channel::<Result<Vec<u8>, String>>(8);
        let stats2 = StdoutReaderStats::new();
        let mut reader2 = BufReader::new(framed_wrong_nonce.as_bytes());
        pump_child_stdout(&mut reader2, nonce, &tx2, &stats2);

        let err = rx2.recv().unwrap().unwrap_err();
        assert_eq!(err, "nonce mismatch");
        assert!(!err.contains(&format!("{nonce:016x}")));
        assert!(!err.contains(&format!("{wrong_nonce:016x}")));
        let snap2 = stats2.snapshot();
        assert_eq!(snap2.protocol_replies, 0);
        assert_eq!(snap2.reader_error.as_deref(), Some("nonce mismatch"));

        // 3. Oversized line exceeding MAX_LINE_BYTES is strictly rejected.
        let mut oversized = vec![b'x'; MAX_LINE_BYTES + 1];
        oversized.push(b'\n');
        let (tx3, rx3) = mpsc::sync_channel::<Result<Vec<u8>, String>>(8);
        let stats3 = StdoutReaderStats::new();
        let mut reader3 = BufReader::new(oversized.as_slice());
        pump_child_stdout(&mut reader3, nonce, &tx3, &stats3);

        let oversize_err = rx3.recv().unwrap().unwrap_err();
        assert!(
            oversize_err.contains("line exceeded bound"),
            "unexpected oversize error: {oversize_err}"
        );
        assert_eq!(stats3.snapshot().protocol_replies, 0);

        // 4. Exceeding MAX_NON_PROTOCOL_LINES fails closed with a bounded,
        //    sanitized preview.
        let mut spam = Vec::new();
        for _ in 0..=MAX_NON_PROTOCOL_LINES {
            spam.extend_from_slice(b"noise-");
            spam.extend_from_slice(&[b'a'; 128]);
            spam.extend_from_slice(framed_valid.as_bytes());
        }
        let (tx4, rx4) = mpsc::sync_channel::<Result<Vec<u8>, String>>(8);
        let stats4 = StdoutReaderStats::new();
        let mut reader4 = BufReader::new(spam.as_slice());
        pump_child_stdout(&mut reader4, nonce, &tx4, &stats4);

        let spam_err = rx4.recv().unwrap().unwrap_err();
        assert!(
            spam_err.contains("exceeded MAX_NON_PROTOCOL_LINES"),
            "unexpected spam error: {spam_err}"
        );
        assert!(
            !spam_err.contains(&format!("{nonce:016x}")),
            "spam error must not leak nonce: {spam_err}"
        );
        assert!(
            spam_err.len() < 256,
            "spam error must remain strictly bounded: len={}",
            spam_err.len()
        );
    }
}
