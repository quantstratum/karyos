// SPDX-License-Identifier: Apache-2.0

//! Deterministic service state machine, PRNG, bounded environment
//! configuration, and per-trial directory management for the physical process
//! probe (karyos#1487; `quantstratum-docs: karyos/design/cluster-dedup-and-snapshots.md`).

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::DedupConfig;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::custom::Custom;
use karyos_cluster::driver::{ConsensusCore, NodeId};
use karyos_cluster::node::{ClusterNode, Delivery};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context};

pub(super) const SERVERS: u32 = 3;
pub(super) const CLIENT: NodeId = 100;

const DEFAULT_TRIALS: usize = 4;
const MAX_TRIALS: usize = 20;
const DEFAULT_OPS_PER_PHASE: u64 = 4;
const MAX_OPS_PER_PHASE: u64 = 64;
pub(super) const NO_FAULT_BASELINE_OPS: u64 = 4;
const DEFAULT_SEED: u64 = 0x0015_0001;

const SEGMENT_LENGTH: u32 = 65_536;
pub(super) const COMMAND_BYTES: usize = 16;
pub(super) const REPLY_BYTES: usize = 16;

/// Wall time every run may use, before the share of the requested operations.
const BASE_WALL_BUDGET_SECS: u64 = 180;
pub(super) const FNV1A_EMPTY: u64 = 0xcbf2_9ce4_8422_2325;

const ENV_OPT_IN: &str = "KARYOS_PROCESS_PROBE";
const ENV_TRIALS: &str = "KARYOS_PROCESS_PROBE_TRIALS";
const ENV_OPS_PER_PHASE: &str = "KARYOS_PROCESS_PROBE_OPS_PER_PHASE";
const ENV_SEED: &str = "KARYOS_PROCESS_PROBE_SEED";
const ENV_REVISION: &str = "KARYOS_PROCESS_PROBE_REVISION";

pub(super) const UNKNOWN_REVISION: &str = "unknown";
const MAX_CLEANUP_ENTRIES: usize = 4096;
const MAX_CLEANUP_DEPTH: usize = 8;

pub(super) type Node = ClusterNode<Custom, RecordedService, StdDisk>;
pub(super) type NodeMessage = Delivery<<Custom as ConsensusCore>::Message>;

static RUN_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Deterministic PRNG and configuration
// ============================================================================

/// Deterministic SplitMix64 PRNG (modular arithmetic by definition).
#[derive(Debug, Clone)]
pub(super) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub(super) fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub(super) fn next_u64(&mut self) -> u64 {
        // SplitMix64 defines modular wrapping arithmetic.
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(super) fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        if denominator == 0 || numerator == 0 {
            return false;
        }
        (self.next_u64() % denominator) < numerator
    }
}

pub(super) fn next_unique_nonce(rng: &mut SplitMix64) -> u64 {
    let seq = RUN_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    rng.next_u64() ^ seq.rotate_left(13) ^ u64::from(std::process::id()).rotate_left(29)
}

pub(super) fn trial_seed_for(seed: u64, trial: usize) -> u64 {
    seed.wrapping_add((u64::try_from(trial).unwrap()).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

/// Separate deterministic seed for the single pre-trial no-fault baseline,
/// independent of the fault trial seed schedule (`trial_seed_for`).
pub(super) fn baseline_seed_for(seed: u64) -> u64 {
    seed ^ 0x4E4F_4641_554C_5431
}

/// Validates an optional 40-hex-character git commit hash supplied by the
/// coordinator, returning `"unknown"` whenever unset or invalid. Never invents
/// a revision value.
pub(super) fn parse_source_revision(raw: Option<&str>) -> String {
    let Some(raw_str) = raw else {
        return UNKNOWN_REVISION.to_owned();
    };
    let trimmed = raw_str.trim();
    if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        trimmed.to_ascii_lowercase()
    } else {
        UNKNOWN_REVISION.to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProbeConfig {
    pub(super) trials: usize,
    pub(super) ops_per_phase: u64,
    pub(super) seed: u64,
    pub(super) source_revision: String,
}

impl ProbeConfig {
    pub(super) fn from_env() -> Self {
        let opt_in = std::env::var(ENV_OPT_IN).unwrap_or_default();
        assert_eq!(
            opt_in.trim(),
            "1",
            "refusing to spawn child processes without {ENV_OPT_IN}=1"
        );
        let trials = parse_bounded_usize(ENV_TRIALS, DEFAULT_TRIALS, 1, MAX_TRIALS);
        let ops_per_phase = parse_bounded_u64(
            ENV_OPS_PER_PHASE,
            DEFAULT_OPS_PER_PHASE,
            1,
            MAX_OPS_PER_PHASE,
        );
        let seed = parse_u64_env(ENV_SEED, DEFAULT_SEED);
        let source_revision = parse_source_revision(std::env::var(ENV_REVISION).ok().as_deref());
        Self {
            trials,
            ops_per_phase,
            seed,
            source_revision,
        }
    }

    /// Wall time the whole run may use: a fixed part plus half a second for
    /// each operation requested per phase and trial. Bounded, because both
    /// factors are.
    pub(super) fn wall_budget(&self) -> Duration {
        let ops = u64::try_from(self.trials).unwrap() * self.ops_per_phase;
        Duration::from_secs(BASE_WALL_BUDGET_SECS + ops / 2)
    }
}

fn parse_bounded_usize(name: &str, default: usize, min: usize, max: usize) -> usize {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => default,
        Err(err) => panic!("invalid env var {name}: {err}"),
        Ok(raw) => {
            let trimmed = raw.trim();
            let value = trimmed
                .parse::<usize>()
                .unwrap_or_else(|err| panic!("{name}={trimmed:?} is not a valid usize: {err}"));
            assert!(
                (min..=max).contains(&value),
                "{name}={value} out of bounds ({min}..={max})"
            );
            value
        }
    }
}

fn parse_bounded_u64(name: &str, default: u64, min: u64, max: u64) -> u64 {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => default,
        Err(err) => panic!("invalid env var {name}: {err}"),
        Ok(raw) => {
            let trimmed = raw.trim();
            let value = trimmed
                .parse::<u64>()
                .unwrap_or_else(|err| panic!("{name}={trimmed:?} is not a valid u64: {err}"));
            assert!(
                (min..=max).contains(&value),
                "{name}={value} out of bounds ({min}..={max})"
            );
            value
        }
    }
}

fn parse_u64_env(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => default,
        Err(err) => panic!("invalid env var {name}: {err}"),
        Ok(raw) => {
            let trimmed = raw.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).unwrap_or_else(|err| {
                    panic!("{name}={trimmed:?} is not a valid hex u64: {err}")
                })
            } else {
                trimmed
                    .parse::<u64>()
                    .unwrap_or_else(|err| panic!("{name}={trimmed:?} is not a valid u64: {err}"))
            }
        }
    }
}

// ============================================================================
// Deterministic state machine and command/reply helpers
// ============================================================================

/// Log identity of a client increment: `(term, index, op_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OpIdentity {
    pub(super) term: u64,
    pub(super) index: u64,
    pub(super) op_id: u64,
}

/// One applied client command recorded by [`RecordedService`], including its
/// log identity `(term, index)` from [`Context`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AppliedOp {
    pub(super) ordinal: u64,
    pub(super) client: u64,
    pub(super) op_id: u64,
    pub(super) tag: u64,
    pub(super) term: u64,
    pub(super) index: u64,
}

impl AppliedOp {
    pub(super) fn identity(&self) -> OpIdentity {
        OpIdentity {
            term: self.term,
            index: self.index,
            op_id: self.op_id,
        }
    }
}

/// Compact wire representation of [`ClusterNode::kinds`] entry kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum EntryKind {
    Core = 0,
    Bounds = 1,
    Guard = 2,
    Register = 3,
    Close = 4,
    Request = 5,
    Timer = 6,
    Configuration = 7,
    Unknown = 8,
}

impl EntryKind {
    pub(super) fn from_kind_str(s: &str) -> Self {
        match s {
            "core" => Self::Core,
            "bounds" => Self::Bounds,
            "guard" => Self::Guard,
            "register" => Self::Register,
            "close" => Self::Close,
            "request" => Self::Request,
            "timer" => Self::Timer,
            "configuration" => Self::Configuration,
            _ => Self::Unknown,
        }
    }

    pub(super) fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Core,
            1 => Self::Bounds,
            2 => Self::Guard,
            3 => Self::Register,
            4 => Self::Close,
            5 => Self::Request,
            6 => Self::Timer,
            7 => Self::Configuration,
            8 => Self::Unknown,
            _ => return None,
        })
    }
}

/// Deterministic state machine that records every applied command in order
/// with its `(term, index)` log identity and replies with `(ordinal, op_id)`
/// in little-endian bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct RecordedService {
    pub(super) apply_count: u64,
    pub(super) history: Vec<AppliedOp>,
}

impl ClusteredService for RecordedService {
    fn on_command(
        &mut self,
        context: &mut Context<'_>,
        client: u64,
        command: &[u8],
        reply: &mut [u8],
    ) -> Option<usize> {
        if command.len() != COMMAND_BYTES {
            return None;
        }
        let op_id = u64::from_le_bytes(command[0..8].try_into().ok()?);
        let tag = u64::from_le_bytes(command[8..16].try_into().ok()?);
        self.apply_count = self.apply_count.checked_add(1)?;
        self.history.push(AppliedOp {
            ordinal: self.apply_count,
            client,
            op_id,
            tag,
            term: context.term(),
            index: context.index(),
        });
        let out = reply.get_mut(..REPLY_BYTES)?;
        out[0..8].copy_from_slice(&self.apply_count.to_le_bytes());
        out[8..16].copy_from_slice(&op_id.to_le_bytes());
        Some(REPLY_BYTES)
    }

    fn on_timer(&mut self, _context: &mut Context<'_>, _timer: u64) {}

    fn on_configuration(&mut self, _context: &mut Context<'_>, _configuration: &[u8]) {}
}

pub(super) fn encode_command(op_id: u64, tag: u64) -> [u8; COMMAND_BYTES] {
    let mut buf = [0u8; COMMAND_BYTES];
    buf[0..8].copy_from_slice(&op_id.to_le_bytes());
    buf[8..16].copy_from_slice(&tag.to_le_bytes());
    buf
}

pub(super) fn decode_reply(bytes: &[u8]) -> (u64, u64) {
    assert_eq!(
        bytes.len(),
        REPLY_BYTES,
        "unexpected reply length: {}",
        bytes.len()
    );
    let ordinal = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let op_id = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    (ordinal, op_id)
}

pub(super) fn make_tag(seed: u64, trial: usize, phase: u64, seq: u64) -> u64 {
    let trial_u64 = u64::try_from(trial).unwrap();
    // Deterministic hash mixing; wrapping multiply is intentional.
    seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ trial_u64.rotate_left(17)
        ^ phase.rotate_left(33)
        ^ seq
}

pub(super) fn container_config() -> ContainerConfig {
    ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(8)
            .with_window(16)
            .with_response_bytes(32),
    )
}

pub(super) fn log_geometry() -> Geometry {
    Geometry::with_default_length(SEGMENT_LENGTH).unwrap()
}

pub(super) fn all_peers() -> Vec<NodeId> {
    (0..SERVERS).collect()
}

pub(super) fn cluster_id_for_trial(seed: u64, trial: usize, run_nonce: u64) -> ClusterId {
    let mut rng = SplitMix64::new(
        seed ^ (u64::try_from(trial).unwrap()).rotate_left(21) ^ run_nonce.rotate_left(7),
    );
    let mut bytes = [0u8; 32];
    for chunk in bytes.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    ClusterId(bytes)
}

/// Deterministic FNV-1a manifest digest of sorted `(filename, byte_len)` in `dir`.
pub(super) fn directory_manifest_hash(dir: &Path) -> u64 {
    let mut items: Vec<(String, u64)> = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        let len = entry.metadata().unwrap().len();
        items.push((name, len));
    }
    items.sort();
    let mut hash: u64 = FNV1A_EMPTY;
    for (name, len) in items {
        for b in name.as_bytes() {
            hash = (hash ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
        for b in len.to_le_bytes() {
            hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

// ============================================================================
// Per-trial private directories (verified explicit cleanup before trial
// completion, plus bounded no-symlink Drop fallback on unwind; left on disk if
// the parent process itself is abruptly killed with SIGKILL)
// ============================================================================

/// Verifies that `target` is an absolute directory strictly inside
/// `expected_parent` with no `.` or `..` components and no symlink components
/// below `expected_parent`.
fn verify_owned_dir_path(target: &Path, expected_parent: &Path) -> Result<PathBuf, String> {
    if !target.is_absolute() {
        return Err(format!(
            "owned directory must be absolute: {}",
            target.display()
        ));
    }
    if !expected_parent.is_absolute() {
        return Err(format!(
            "expected parent directory must be absolute: {}",
            expected_parent.display()
        ));
    }
    for comp in target.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(format!(
                "owned directory contains disallowed path component: {}",
                target.display()
            ));
        }
    }
    for comp in expected_parent.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(format!(
                "expected parent contains disallowed path component: {}",
                expected_parent.display()
            ));
        }
    }

    let canonical_parent = std::fs::canonicalize(expected_parent).map_err(|err| {
        format!(
            "failed to canonicalize expected parent {}: {err}",
            expected_parent.display()
        )
    })?;
    if !canonical_parent.is_dir() {
        return Err(format!(
            "canonical expected parent is not a directory: {}",
            canonical_parent.display()
        ));
    }

    let (base, rel) = if let Ok(rel) = target.strip_prefix(&canonical_parent) {
        (canonical_parent.as_path(), rel)
    } else if let Ok(rel) = target.strip_prefix(expected_parent) {
        (expected_parent, rel)
    } else {
        return Err(format!(
            "refusing path outside owned test root: {} not inside {} (canonical {})",
            target.display(),
            expected_parent.display(),
            canonical_parent.display()
        ));
    };

    if rel.as_os_str().is_empty() {
        return Err(format!(
            "refusing to operate on test root itself: {}",
            target.display()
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
                        "refusing symlink component during cleanup: {}",
                        cur.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "expected directory component during cleanup: {}",
                        cur.display()
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "unexpected non-normal component in owned directory path: {}",
                    target.display()
                ));
            }
        }
    }

    let canonical_target = std::fs::canonicalize(target).map_err(|err| {
        format!(
            "failed to canonicalize owned directory {}: {err}",
            target.display()
        )
    })?;
    if !canonical_target.starts_with(&canonical_parent) || canonical_target == canonical_parent {
        return Err(format!(
            "canonical owned directory {} escapes canonical parent {}",
            canonical_target.display(),
            canonical_parent.display()
        ));
    }
    Ok(canonical_target)
}

fn remove_dir_contents_bounded(
    dir: &Path,
    canonical_root: &Path,
    remaining_entries: &mut usize,
    depth: usize,
    max_depth: usize,
) -> Result<(), String> {
    if depth > max_depth {
        return Err(format!(
            "cleanup depth exceeded bound ({max_depth}) at {}",
            dir.display()
        ));
    }
    let dir_meta = std::fs::symlink_metadata(dir)
        .map_err(|err| format!("failed to inspect directory {}: {err}", dir.display()))?;
    if dir_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to traverse symlink directory {}",
            dir.display()
        ));
    }
    if !dir_meta.file_type().is_dir() {
        return Err(format!("expected directory at {}", dir.display()));
    }
    if !dir.starts_with(canonical_root) {
        return Err(format!(
            "cleanup path {} escaped owned root {}",
            dir.display(),
            canonical_root.display()
        ));
    }

    let entries = std::fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory {}: {err}", dir.display()))?;
    for entry_res in entries {
        if *remaining_entries == 0 {
            return Err(format!(
                "cleanup entry budget exceeded while removing {}",
                canonical_root.display()
            ));
        }
        *remaining_entries -= 1;

        let entry =
            entry_res.map_err(|err| format!("failed to read entry in {}: {err}", dir.display()))?;
        let path = entry.path();
        if !path.starts_with(canonical_root) {
            return Err(format!(
                "directory entry {} escaped owned root {}",
                path.display(),
                canonical_root.display()
            ));
        }
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to inspect entry {}: {err}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "refusing symlink traversal or removal at {}",
                path.display()
            ));
        }
        if ft.is_dir() {
            remove_dir_contents_bounded(
                &path,
                canonical_root,
                remaining_entries,
                depth + 1,
                max_depth,
            )?;
            std::fs::remove_dir(&path).map_err(|err| {
                format!("failed to remove subdirectory {}: {err}", path.display())
            })?;
        } else if ft.is_file() {
            std::fs::remove_file(&path)
                .map_err(|err| format!("failed to remove file {}: {err}", path.display()))?;
        } else {
            return Err(format!(
                "refusing to remove non-regular filesystem entry {}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Safely removes `target` strictly inside `expected_parent` without following
/// any symlinks, bounded by `max_entries` and `max_depth`.
fn remove_owned_dir_tree_no_symlinks(
    target: &Path,
    expected_parent: &Path,
    max_entries: usize,
    max_depth: usize,
) -> Result<(), String> {
    let canonical_target = verify_owned_dir_path(target, expected_parent)?;
    let mut remaining = max_entries;
    remove_dir_contents_bounded(
        &canonical_target,
        &canonical_target,
        &mut remaining,
        0,
        max_depth,
    )?;
    std::fs::remove_dir(&canonical_target).map_err(|err| {
        format!(
            "failed to remove owned directory {}: {err}",
            canonical_target.display()
        )
    })?;
    match std::fs::symlink_metadata(&canonical_target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(format!(
            "owned directory still exists after removal: {}",
            canonical_target.display()
        )),
        Err(err) => Err(format!(
            "failed to verify removal of {}: {err}",
            canonical_target.display()
        )),
    }
}

pub(super) struct TrialDirs {
    base_root: PathBuf,
    root: PathBuf,
    nodes: Vec<PathBuf>,
    cleaned: bool,
}

impl TrialDirs {
    pub(super) fn new(seed: u64, trial: usize, nonce: u64) -> Self {
        Self::new_in_labeled(
            &std::env::temp_dir(),
            format!(
                "karyos-proc-probe-p{}-n{nonce:016x}-s{seed:x}-t{trial}",
                std::process::id()
            ),
        )
    }

    pub(super) fn new_baseline(seed: u64, nonce: u64) -> Self {
        Self::new_in_labeled(
            &std::env::temp_dir(),
            format!(
                "karyos-proc-probe-p{}-n{nonce:016x}-s{seed:x}-baseline",
                std::process::id()
            ),
        )
    }

    fn new_in_labeled(base: &Path, label: String) -> Self {
        let base_root = std::fs::canonicalize(base).unwrap();
        let raw_root = base_root.join(label);
        assert!(
            !raw_root.exists(),
            "refusing to reuse existing temp dir {}",
            raw_root.display()
        );
        std::fs::create_dir(&raw_root).unwrap();
        let root = verify_owned_dir_path(&raw_root, &base_root).unwrap();
        let mut nodes = Vec::with_capacity(SERVERS as usize);
        for id in 0..SERVERS {
            let raw_dir = root.join(format!("node-{id}"));
            std::fs::create_dir(&raw_dir).unwrap();
            let dir = verify_owned_dir_path(&raw_dir, &root).unwrap();
            nodes.push(dir);
        }
        Self {
            base_root,
            root,
            nodes,
            cleaned: false,
        }
    }

    pub(super) fn node_dir(&self, id: NodeId) -> &Path {
        &self.nodes[id as usize]
    }

    /// Explicitly verifies and removes only each owned node directory created
    /// by this trial, then verifies and removes the now-empty trial root
    /// directory. Must be called only after all child processes are reaped.
    pub(super) fn cleanup_checked(mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        for node_dir in &self.nodes {
            if let Err(err) = remove_owned_dir_tree_no_symlinks(
                node_dir,
                &self.root,
                MAX_CLEANUP_ENTRIES,
                MAX_CLEANUP_DEPTH,
            ) {
                errors.push(err);
            }
        }
        if errors.is_empty() {
            let canonical_root = verify_owned_dir_path(&self.root, &self.base_root)?;
            std::fs::remove_dir(&canonical_root).map_err(|err| {
                format!(
                    "failed to remove trial root {} (expected empty after owned node cleanup): {err}",
                    canonical_root.display()
                )
            })?;
            match std::fs::symlink_metadata(&canonical_root) {
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(format!(
                        "trial root still exists after removal: {}",
                        canonical_root.display()
                    ));
                }
                Err(err) => {
                    return Err(format!(
                        "failed to verify trial root removal {}: {err}",
                        canonical_root.display()
                    ));
                }
            }
            self.cleaned = true;
            Ok(())
        } else {
            // Mark cleaned so Drop does not re-attempt a failing tree; return
            // the explicit error to fail the trial before any pass output.
            self.cleaned = true;
            Err(errors.join("; "))
        }
    }
}

impl Drop for TrialDirs {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        // Best-effort bounded fallback on unwind: never panics, never follows
        // symlinks, and never touches paths outside `self.base_root`.
        for node_dir in &self.nodes {
            let _ = remove_owned_dir_tree_no_symlinks(
                node_dir,
                &self.root,
                MAX_CLEANUP_ENTRIES,
                MAX_CLEANUP_DEPTH,
            );
        }
        let _ = remove_owned_dir_tree_no_symlinks(
            &self.root,
            &self.base_root,
            MAX_CLEANUP_ENTRIES,
            MAX_CLEANUP_DEPTH,
        );
        self.cleaned = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_budget_grows_with_the_requested_operations() {
        let budget = |trials, ops_per_phase| {
            ProbeConfig {
                trials,
                ops_per_phase,
                seed: 1,
                source_revision: UNKNOWN_REVISION.to_owned(),
            }
            .wall_budget()
        };
        assert_eq!(budget(1, 1), Duration::from_secs(180));
        assert_eq!(budget(20, 4), Duration::from_secs(220));
        assert_eq!(
            budget(MAX_TRIALS, MAX_OPS_PER_PHASE),
            Duration::from_secs(820)
        );
    }

    #[test]
    fn parse_source_revision_accepts_only_40_hex_and_defaults_to_unknown() {
        assert_eq!(parse_source_revision(None), "unknown");
        assert_eq!(parse_source_revision(Some("")), "unknown");
        assert_eq!(parse_source_revision(Some("   ")), "unknown");
        assert_eq!(parse_source_revision(Some("dd8bc118")), "unknown");
        assert_eq!(
            parse_source_revision(Some("dd8bc1180000000000000000000000000000000g")),
            "unknown"
        );
        assert_eq!(
            parse_source_revision(Some("dd8bc118000000000000000000000000000000000")),
            "unknown"
        );
        assert_eq!(
            parse_source_revision(Some("  DD8BC1180123456789ABCDEF0123456789abcdef  ")),
            "dd8bc1180123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn trial_dirs_explicit_cleanup_removes_only_owned_directories() {
        let mut rng = SplitMix64::new(0x1487_0001);
        let nonce = next_unique_nonce(&mut rng);
        let dirs = TrialDirs::new(0x1487, 0, nonce);
        let root_path = dirs.root.clone();
        let node0 = dirs.node_dir(0).to_path_buf();
        std::fs::write(node0.join("segment.log"), b"data").unwrap();

        dirs.cleanup_checked().unwrap();
        assert!(
            !node0.exists(),
            "node-0 directory still exists after cleanup"
        );
        assert!(
            !root_path.exists(),
            "trial root directory still exists after cleanup"
        );
    }

    #[test]
    fn safe_cleanup_rejects_outside_paths_root_itself_and_symlinks() {
        let mut rng = SplitMix64::new(0x1487_0002);
        let nonce_a = next_unique_nonce(&mut rng);
        let nonce_b = next_unique_nonce(&mut rng);
        let owned = TrialDirs::new(0x1487, 1, nonce_a);
        let outside = TrialDirs::new(0x1487, 2, nonce_b);
        let outside_sentinel = outside.node_dir(0).join("keep.txt");
        std::fs::write(&outside_sentinel, b"must-survive").unwrap();

        // Reject removing the parent root itself.
        let err_root = remove_owned_dir_tree_no_symlinks(
            &owned.root,
            &owned.root,
            MAX_CLEANUP_ENTRIES,
            MAX_CLEANUP_DEPTH,
        )
        .unwrap_err();
        assert!(err_root.contains("test root itself"), "err={err_root}");

        // Reject removing a path outside owned.root.
        let err_outside = remove_owned_dir_tree_no_symlinks(
            outside.node_dir(0),
            &owned.root,
            MAX_CLEANUP_ENTRIES,
            MAX_CLEANUP_DEPTH,
        )
        .unwrap_err();
        assert!(
            err_outside.contains("outside owned test root"),
            "err={err_outside}"
        );
        assert!(outside_sentinel.exists(), "outside file was touched");

        // Reject `..` traversal component.
        let traversal = owned.node_dir(0).join("..").join("node-0");
        let err_trav = remove_owned_dir_tree_no_symlinks(
            &traversal,
            &owned.root,
            MAX_CLEANUP_ENTRIES,
            MAX_CLEANUP_DEPTH,
        )
        .unwrap_err();
        assert!(
            err_trav.contains("disallowed path component"),
            "err={err_trav}"
        );

        #[cfg(unix)]
        {
            // Symlink inside an owned node directory must be rejected without
            // touching the outside target.
            let nested_link = owned.node_dir(0).join("escape-link");
            std::os::unix::fs::symlink(outside.node_dir(0), &nested_link).unwrap();
            let err_link = remove_owned_dir_tree_no_symlinks(
                owned.node_dir(0),
                &owned.root,
                MAX_CLEANUP_ENTRIES,
                MAX_CLEANUP_DEPTH,
            )
            .unwrap_err();
            assert!(
                err_link.contains("refusing symlink"),
                "unexpected nested symlink error: {err_link}"
            );
            assert!(
                outside_sentinel.exists(),
                "outside file was removed through symlink"
            );
            // Clean up the test symlink manually so explicit cleanup succeeds.
            std::fs::remove_file(&nested_link).unwrap();
        }

        owned.cleanup_checked().unwrap();
        outside.cleanup_checked().unwrap();
    }

    #[test]
    fn baseline_seed_is_separate_from_fault_trial_seeds_and_baseline_dir_cleans_up() {
        let seed = 0x0015_0001;
        let base_seed = baseline_seed_for(seed);
        for trial in 0..MAX_TRIALS {
            assert_ne!(
                base_seed,
                trial_seed_for(seed, trial),
                "baseline seed must stay separate from fault trial {trial}"
            );
        }

        let mut rng = SplitMix64::new(base_seed);
        let nonce = next_unique_nonce(&mut rng);
        let dirs = TrialDirs::new_baseline(seed, nonce);
        let root_path = dirs.root.clone();
        assert!(root_path.exists());
        dirs.cleanup_checked().unwrap();
        assert!(!root_path.exists());
    }
}
