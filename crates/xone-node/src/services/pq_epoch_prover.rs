//! Off-critical-path epoch prover daemon for non-masternode full nodes (Option B driver of
//! the epoch prover hook in `xone-consensus`, `spec/consensus/pq-epoch-prover-hook.md`, WP v0.6
//! section 5.9).
//!
//! Off by default. The daemon runs [`EpochProverBackend`] whole-epoch and streaming in-epoch
//! batch/merge jobs on a capped pool of named OS threads (`1..=max(4, num_cpus / 2)`), never on
//! the consensus path. Every backend call runs inside `catch_unwind`, so a panicking backend
//! records a failure and trips the circuit breaker instead of taking the node down.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroUsize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

use alloy_primitives::B256;

use super::pq_stark_lib::{stark_lib, RegisteredLib};
use xone_consensus::v2::pq_epoch_prover::{
    BatchProof, BatchProofInput, BlockBatchItem, Completion, EpochProofEnvelope, EpochProofInput,
    EpochProofVerifier, EpochProverBackend, EpochProverError, EpochProverQueue, NodeRole,
    OptionBEpochProofVerifier, OptionBEpochProver, StreamingBatchConfig,
};
use xone_consensus::v2::pq_epoch_stark::{
    StarkEpochProofVerifier, StarkEpochProver, EPOCH_PROVER_STARK_SCHEME_ID,
};

/// Default worker threads.
pub const DEFAULT_PROVER_THREADS: usize = 1;
/// Minimum upper bound on prover worker threads (WP v0.6 section 5.9: `max(4, num_cpus / 2)`).
pub const MIN_MAX_PROVER_THREADS: usize = 4;
/// Consecutive backend failures or panics that open the circuit breaker.
pub const CIRCUIT_BREAKER_FAILURES: u32 = 3;
/// Completed proofs kept until taken; the oldest is dropped beyond this.
pub const MAX_COMPLETED_PROOFS: usize = 64;
/// Maximum concurrent in-epoch streaming accumulators tracked at once.
pub const MAX_ACTIVE_STREAMING_EPOCHS: usize = 4;
/// Maximum pending leaf-batch jobs waiting for a worker thread.
pub const MAX_PENDING_BATCH_JOBS: usize = 128;
/// Maximum remembered cancelled/completed streaming epochs.
const MAX_TRACKED_STREAMING_EPOCHS: usize = 64;

/// Compute the WP v0.6 section 5.9 prover thread cap for a host with `host_cpus` logical CPUs:
/// `max(4, host_cpus / 2)`.
pub const fn max_prover_threads_for_cpus(host_cpus: usize) -> usize {
    let half = host_cpus / 2;
    if half > MIN_MAX_PROVER_THREADS {
        half
    } else {
        MIN_MAX_PROVER_THREADS
    }
}

/// Dynamic WP v0.6 section 5.9 prover thread cap on this host:
/// `max(4, available_parallelism() / 2)`.
pub fn max_prover_threads() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    max_prover_threads_for_cpus(cpus)
}

/// Prover backend selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EpochProverBackendKind {
    /// No prover configured.
    None,
    /// Built-in concrete Option B epoch prover and verifier (`0xe6`-`0xe8`): the default.
    #[default]
    OptionB,
    /// The v1 STARK epoch proof from the `pqStarkEpochBlock` row on, the interim quorum attestation
    /// before it (needs the lab aggregator, see `pq_stark_lib`). Devnet only.
    Stark,
    /// A backend and verifier supplied by the caller ([`EpochProverBackends`]): the slot for a
    /// succinct STARK backend under its own `prover_scheme_id`.
    External,
}

impl EpochProverBackendKind {
    pub fn parse(v: &str) -> Option<Self> {
        match v {
            "none" => Some(Self::None),
            "option-b" | "optionb" => Some(Self::OptionB),
            "stark" => Some(Self::Stark),
            "external" => Some(Self::External),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OptionB => "option-b",
            Self::Stark => "stark",
            Self::External => "external",
        }
    }
}

/// Built-in Option B backend factory and verifier for `--pq.epoch-prover.backend=option-b`.
pub fn builtin_option_b_backends() -> EpochProverBackends {
    EpochProverBackends {
        factory: Arc::new(|| Box::new(OptionBEpochProver)),
        verifier: Arc::new(OptionBEpochProofVerifier),
    }
}

/// Backend that proves epochs from `stark_from_epoch` on as a v1 STARK, earlier ones as the
/// interim quorum attestation. `stark_from_epoch` is the first epoch whose first block is at or past
/// the `pqStarkEpochBlock` row (`u64::MAX` when the row is never).
pub struct SwitchingBackend {
    pub stark_from_epoch: u64,
}

impl EpochProverBackend for SwitchingBackend {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError> {
        if input.epoch >= self.stark_from_epoch {
            StarkEpochProver(RegisteredLib).prove(input)
        } else {
            OptionBEpochProver.prove(input)
        }
    }
}

/// Verifies an envelope by its scheme: `0x0103` as a STARK, anything else as Option B.
pub struct SwitchingVerifier;

impl EpochProofVerifier for SwitchingVerifier {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
        if envelope.prover_scheme_id == EPOCH_PROVER_STARK_SCHEME_ID {
            StarkEpochProofVerifier(RegisteredLib).verify(envelope, input)
        } else {
            OptionBEpochProofVerifier.verify(envelope, input)
        }
    }
}

/// Backends for `--pq.epoch-prover.backend=stark`: the row decides per epoch.
pub fn builtin_stark_backends(
    row: xone_chainspec::ForkBlock,
    epoch_len: u64,
) -> EpochProverBackends {
    let stark_from_epoch = match row {
        xone_chainspec::ForkBlock::At(b) if epoch_len > 0 => b.div_ceil(epoch_len),
        _ => u64::MAX,
    };
    EpochProverBackends {
        factory: Arc::new(move || Box::new(SwitchingBackend { stark_from_epoch })),
        verifier: Arc::new(SwitchingVerifier),
    }
}

/// Operator configuration (`--pq.epoch-prover*`). Off by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochProverConfig {
    pub enabled: bool,
    pub threads: usize,
    pub backend: EpochProverBackendKind,
    pub batch: StreamingBatchConfig,
}

impl Default for EpochProverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threads: DEFAULT_PROVER_THREADS,
            backend: EpochProverBackendKind::OptionB,
            batch: StreamingBatchConfig::default(),
        }
    }
}

/// A backend factory (one backend per worker thread) and the verifier for its proofs.
#[derive(Clone)]
pub struct EpochProverBackends {
    pub factory: Arc<dyn Fn() -> Box<dyn EpochProverBackend + Send> + Send + Sync>,
    pub verifier: Arc<dyn EpochProofVerifier + Send + Sync>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochProverStartError {
    #[error(
        "--pq.epoch-prover runs the epoch prover only on a non-masternode full node; this node is a validator/masternode signer (--mine or --mine.shadow). Remove --pq.epoch-prover or run the prover on a separate full node"
    )]
    MasternodeRole,
    #[error("--pq.epoch-prover.threads must be 1..={max}, got {got}")]
    BadThreads { got: usize, max: usize },
    #[error(
        "--pq.epoch-prover is set with --pq.epoch-prover.backend=none: drop that flag to use the default option-b backend (or register an external backend), or remove --pq.epoch-prover"
    )]
    NoBackend,
    #[error(
        "--pq.epoch-prover.backend=external needs a registered backend and verifier; none is registered in this build"
    )]
    ExternalNotRegistered,
    #[error(
        "--pq.epoch-prover.backend=stark needs the STARK C ABI library: set XONE_PQ_STARK_BIN to the lab aggregator binary"
    )]
    StarkLibMissing,
    #[error("the epoch prover daemon is disabled")]
    Disabled,
    #[error("cannot spawn epoch prover worker thread: {0}")]
    Spawn(String),
    #[error(transparent)]
    Queue(#[from] EpochProverError),
}

/// Startup role and configuration guard parameterized by host logical CPU count.
pub fn validate_epoch_prover_startup_for_cpus(
    config: &EpochProverConfig,
    is_masternode_or_validator: bool,
    backend_registered: bool,
    host_cpus: usize,
) -> Result<(), EpochProverStartError> {
    let max_threads = max_prover_threads_for_cpus(host_cpus);
    if !(1..=max_threads).contains(&config.threads) {
        return Err(EpochProverStartError::BadThreads {
            got: config.threads,
            max: max_threads,
        });
    }
    config.batch.validate()?;
    if !config.enabled {
        return Ok(());
    }
    validate_epoch_prover_role(config, is_masternode_or_validator)?;
    match config.backend {
        EpochProverBackendKind::None => Err(EpochProverStartError::NoBackend),
        EpochProverBackendKind::OptionB => Ok(()),
        EpochProverBackendKind::Stark if stark_lib().is_none() => {
            Err(EpochProverStartError::StarkLibMissing)
        }
        EpochProverBackendKind::Stark => Ok(()),
        EpochProverBackendKind::External if !backend_registered => {
            Err(EpochProverStartError::ExternalNotRegistered)
        }
        EpochProverBackendKind::External => Ok(()),
    }
}

/// Startup role and configuration guard. Refuses an enabled prover on a validator/masternode
/// signer, out-of-range thread counts, invalid batch caps, and an enabled prover without a usable
/// backend.
pub fn validate_epoch_prover_startup(
    config: &EpochProverConfig,
    is_masternode_or_validator: bool,
    backend_registered: bool,
) -> Result<(), EpochProverStartError> {
    let cpus = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    validate_epoch_prover_startup_for_cpus(
        config,
        is_masternode_or_validator,
        backend_registered,
        cpus,
    )
}

/// Role guard: an enabled epoch prover is refused on a validator/masternode signer.
pub fn validate_epoch_prover_role(
    config: &EpochProverConfig,
    is_masternode_or_validator: bool,
) -> Result<(), EpochProverStartError> {
    if config.enabled && is_masternode_or_validator {
        return Err(EpochProverStartError::MasternodeRole);
    }
    Ok(())
}

/// Counters and circuit-breaker state of the daemon.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochProverStats {
    pub queued: u64,
    pub completed: u64,
    pub failed: u64,
    pub panicked: u64,
    pub cancelled: u64,
    pub batches_queued: u64,
    pub batches_completed: u64,
    pub batches_failed: u64,
    pub merges_completed: u64,
    pub circuit_open: bool,
}

/// A verified completed proof paired with the epoch's `last_block_hash` and `headers_root`
/// so the node can publish it over `0xe6..=0xe8`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedEpochProof {
    pub envelope: EpochProofEnvelope,
    pub last_block_hash: B256,
    pub headers_root: B256,
}

/// Process-wide Prometheus snapshot of the Option B epoch prover daemon.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochProverMetricsSnapshot {
    pub queued: u64,
    pub completed: u64,
    pub failed: u64,
    pub panicked: u64,
    pub cancelled: u64,
    pub batches_queued: u64,
    pub batches_completed: u64,
    pub batches_failed: u64,
    pub merges_completed: u64,
    pub circuit_open: bool,
    pub last_prove_ms: u64,
    pub last_proof_bytes: u64,
}

static PROVER_QUEUED: AtomicU64 = AtomicU64::new(0);
static PROVER_COMPLETED: AtomicU64 = AtomicU64::new(0);
static PROVER_FAILED: AtomicU64 = AtomicU64::new(0);
static PROVER_PANICKED: AtomicU64 = AtomicU64::new(0);
static PROVER_CANCELLED: AtomicU64 = AtomicU64::new(0);
static PROVER_BATCHES_QUEUED: AtomicU64 = AtomicU64::new(0);
static PROVER_BATCHES_COMPLETED: AtomicU64 = AtomicU64::new(0);
static PROVER_BATCHES_FAILED: AtomicU64 = AtomicU64::new(0);
static PROVER_MERGES_COMPLETED: AtomicU64 = AtomicU64::new(0);
static PROVER_CIRCUIT_OPEN: AtomicBool = AtomicBool::new(false);
static PROVER_LAST_PROVE_MS: AtomicU64 = AtomicU64::new(0);
static PROVER_LAST_PROOF_BYTES: AtomicU64 = AtomicU64::new(0);

/// Snapshot of process-wide Option B epoch prover counters for `/metrics`.
pub fn epoch_prover_metrics_snapshot() -> EpochProverMetricsSnapshot {
    EpochProverMetricsSnapshot {
        queued: PROVER_QUEUED.load(Ordering::Relaxed),
        completed: PROVER_COMPLETED.load(Ordering::Relaxed),
        failed: PROVER_FAILED.load(Ordering::Relaxed),
        panicked: PROVER_PANICKED.load(Ordering::Relaxed),
        cancelled: PROVER_CANCELLED.load(Ordering::Relaxed),
        batches_queued: PROVER_BATCHES_QUEUED.load(Ordering::Relaxed),
        batches_completed: PROVER_BATCHES_COMPLETED.load(Ordering::Relaxed),
        batches_failed: PROVER_BATCHES_FAILED.load(Ordering::Relaxed),
        merges_completed: PROVER_MERGES_COMPLETED.load(Ordering::Relaxed),
        circuit_open: PROVER_CIRCUIT_OPEN.load(Ordering::Relaxed),
        last_prove_ms: PROVER_LAST_PROVE_MS.load(Ordering::Relaxed),
        last_proof_bytes: PROVER_LAST_PROOF_BYTES.load(Ordering::Relaxed),
    }
}

struct EpochBatchAccumulator {
    epoch: u64,
    pq_keys_root: B256,
    next_batch_index: u32,
    current_blocks: Vec<BlockBatchItem>,
    current_signatures: usize,
    seen_blocks: BTreeSet<u64>,
    finalized: bool,
    expected_batches: Option<u32>,
}

impl EpochBatchAccumulator {
    fn new(epoch: u64, pq_keys_root: B256) -> Self {
        Self {
            epoch,
            pq_keys_root,
            next_batch_index: 0,
            current_blocks: Vec::new(),
            current_signatures: 0,
            seen_blocks: BTreeSet::new(),
            finalized: false,
            expected_batches: None,
        }
    }

    fn flush_current(&mut self) -> Option<BatchProofInput> {
        if self.current_blocks.is_empty() {
            return None;
        }
        let items = std::mem::take(&mut self.current_blocks);
        self.current_signatures = 0;
        let batch_index = self.next_batch_index;
        self.next_batch_index = self.next_batch_index.saturating_add(1);

        let start_block_number = items.iter().map(|b| b.block_number).min().unwrap_or(0);
        let end_block_number = items
            .iter()
            .map(|b| b.block_number)
            .max()
            .unwrap_or(start_block_number);
        let mut block_hashes = Vec::with_capacity(items.len());
        let mut block_signer_bitmaps = Vec::with_capacity(items.len());
        let mut sidecar_hashes = Vec::with_capacity(items.len());
        let mut signature_count: u32 = 0;
        for item in items {
            block_hashes.push(item.block_hash);
            block_signer_bitmaps.push(item.signer_bitmap);
            sidecar_hashes.push(item.sidecar_payload_hash);
            signature_count = signature_count.saturating_add(item.signature_count);
        }

        Some(BatchProofInput {
            epoch: self.epoch,
            batch_index,
            pq_keys_root: self.pq_keys_root,
            start_block_number,
            end_block_number,
            block_hashes,
            block_signer_bitmaps,
            signature_count,
            sidecar_hashes,
        })
    }
}

enum WorkItem {
    Merge {
        input: Arc<EpochProofInput>,
        batches: Vec<BatchProof>,
    },
    Batch(Arc<BatchProofInput>),
    WholeEpoch(Box<EpochProofInput>),
}

struct State {
    queue: EpochProverQueue,
    batch_cfg: StreamingBatchConfig,
    accumulators: BTreeMap<u64, EpochBatchAccumulator>,
    pending_batches: VecDeque<BatchProofInput>,
    running_batches: BTreeMap<(u64, u32), Arc<BatchProofInput>>,
    completed_batches: BTreeMap<u64, BTreeMap<u32, BatchProof>>,
    pending_merges: BTreeMap<u64, EpochProofInput>,
    running_merges: BTreeMap<u64, Arc<EpochProofInput>>,
    cancelled_streaming_epochs: BTreeSet<u64>,
    aborted_streaming_epochs: BTreeSet<u64>,
    completed_streaming_epochs: BTreeSet<u64>,
    completed: VecDeque<EpochProofEnvelope>,
    unannounced: VecDeque<CompletedEpochProof>,
    stats: EpochProverStats,
    consecutive_failures: u32,
    stop: bool,
}

// A reorg can reuse an epoch and batch number while an earlier worker finishes.
// Only the worker holding the current dispatch may remove its running entry.
fn finish_dispatch<K: Ord, T>(running: &mut BTreeMap<K, Arc<T>>, key: K, input: &Arc<T>) -> bool {
    use std::collections::btree_map::Entry;
    match running.entry(key) {
        Entry::Occupied(entry) if Arc::ptr_eq(entry.get(), input) => {
            entry.remove();
            true
        }
        _ => false,
    }
}

impl State {
    fn insert_bounded(set: &mut BTreeSet<u64>, epoch: u64) {
        set.insert(epoch);
        while set.len() > MAX_TRACKED_STREAMING_EPOCHS {
            if let Some(&oldest) = set.first() {
                set.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn enqueue_batch(&mut self, batch: BatchProofInput) -> bool {
        if self.pending_batches.len() >= MAX_PENDING_BATCH_JOBS {
            return false;
        }
        self.pending_batches.push_back(batch);
        self.stats.batches_queued += 1;
        PROVER_BATCHES_QUEUED.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn drop_streaming_epoch(&mut self, epoch: u64) -> bool {
        let mut had_work = false;
        if self.accumulators.remove(&epoch).is_some() {
            had_work = true;
        }
        let before_pb = self.pending_batches.len();
        self.pending_batches.retain(|b| b.epoch != epoch);
        if self.pending_batches.len() != before_pb {
            had_work = true;
        }
        let before_rb = self.running_batches.len();
        self.running_batches.retain(|&(e, _), _| e != epoch);
        if self.running_batches.len() != before_rb {
            had_work = true;
        }
        if self.completed_batches.remove(&epoch).is_some() {
            had_work = true;
        }
        if self.pending_merges.remove(&epoch).is_some() {
            had_work = true;
        }
        if self.running_merges.remove(&epoch).is_some() {
            had_work = true;
        }
        had_work
    }

    /// Drop all streaming state for `epoch` and tombstone it so subsequent `record_block` calls
    /// do not start a fresh partial accumulator; `commit_epoch` will fall back to whole-epoch
    /// proving.
    fn abort_streaming_epoch(&mut self, epoch: u64) -> bool {
        let had_work = self.drop_streaming_epoch(epoch);
        State::insert_bounded(&mut self.aborted_streaming_epochs, epoch);
        had_work
    }

    fn next_work_item(&mut self) -> Option<WorkItem> {
        // 1. Prioritize commit-time merges once all leaf batches for an epoch are proved.
        let ready_merge_epoch = self.pending_merges.keys().copied().find(|&epoch| {
            let expected = self
                .accumulators
                .get(&epoch)
                .and_then(|a| a.expected_batches);
            let Some(expected) = expected else {
                return false;
            };
            if expected == 0 {
                return false;
            }
            let has_running_batch = self.running_batches.keys().any(|&(e, _)| e == epoch);
            if has_running_batch {
                return false;
            }
            let completed_len = self.completed_batches.get(&epoch).map_or(0, BTreeMap::len);
            completed_len == expected as usize
        });
        if let Some(epoch) = ready_merge_epoch {
            if let Some(input) = self.pending_merges.remove(&epoch) {
                let batches = self
                    .completed_batches
                    .remove(&epoch)
                    .map(|m| m.into_values().collect::<Vec<_>>())
                    .unwrap_or_default();
                self.accumulators.remove(&epoch);
                let input = Arc::new(input);
                self.running_merges.insert(epoch, Arc::clone(&input));
                return Some(WorkItem::Merge { input, batches });
            }
        }

        // 2. Next, prove pending in-epoch leaf batches.
        if let Some(batch) = self.pending_batches.pop_front() {
            let batch = Arc::new(batch);
            self.running_batches
                .insert((batch.epoch, batch.batch_index), Arc::clone(&batch));
            return Some(WorkItem::Batch(batch));
        }

        // 3. Fall back to whole-epoch jobs from the queue.
        if let Ok(Some(job)) = self.queue.start_next() {
            return Some(WorkItem::WholeEpoch(Box::new(job)));
        }

        None
    }

    fn record_verified_proof(
        &mut self,
        env: EpochProofEnvelope,
        last_block_hash: B256,
        headers_root: B256,
        prove_ms: u64,
        from_merge: bool,
    ) {
        self.stats.completed += 1;
        if from_merge {
            self.stats.merges_completed += 1;
            PROVER_MERGES_COMPLETED.fetch_add(1, Ordering::Relaxed);
        }
        self.consecutive_failures = 0;
        PROVER_COMPLETED.fetch_add(1, Ordering::Relaxed);
        PROVER_CIRCUIT_OPEN.store(false, Ordering::Relaxed);
        PROVER_LAST_PROVE_MS.store(prove_ms, Ordering::Relaxed);
        PROVER_LAST_PROOF_BYTES.store(
            u64::try_from(env.proof_bytes.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        if self.completed.len() >= MAX_COMPLETED_PROOFS {
            self.completed.pop_front();
        }
        self.completed.push_back(env.clone());
        if self.unannounced.len() >= MAX_COMPLETED_PROOFS {
            self.unannounced.pop_front();
        }
        self.unannounced.push_back(CompletedEpochProof {
            envelope: env,
            last_block_hash,
            headers_root,
        });
    }

    fn record_failure(&mut self, is_batch: bool) {
        if is_batch {
            self.stats.batches_failed += 1;
            PROVER_BATCHES_FAILED.fetch_add(1, Ordering::Relaxed);
        }
        self.stats.failed += 1;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        PROVER_FAILED.fetch_add(1, Ordering::Relaxed);
        if self.consecutive_failures >= CIRCUIT_BREAKER_FAILURES {
            PROVER_CIRCUIT_OPEN.store(true, Ordering::Relaxed);
        }
    }
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    backends: EpochProverBackends,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Option B driver: bounded queue + WP v0.6 section 5.9 streaming batch/merge scheduler on a
/// capped pool of panic-isolated worker threads.
pub struct EpochProverDaemon {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
}

impl EpochProverDaemon {
    /// Start the daemon on a non-masternode full node. `is_masternode_or_validator` must be the
    /// node's signer role; an enabled prover is refused there.
    pub fn start(
        config: &EpochProverConfig,
        is_masternode_or_validator: bool,
        backends: Option<EpochProverBackends>,
    ) -> Result<Self, EpochProverStartError> {
        validate_epoch_prover_startup(config, is_masternode_or_validator, backends.is_some())?;
        if !config.enabled {
            return Err(EpochProverStartError::Disabled);
        }
        let backends = match (config.backend, backends) {
            (EpochProverBackendKind::OptionB, None) => builtin_option_b_backends(),
            (_, Some(b)) => b,
            _ => return Err(EpochProverStartError::NoBackend),
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                queue: EpochProverQueue::new(NodeRole::FullNode),
                batch_cfg: config.batch,
                accumulators: BTreeMap::new(),
                pending_batches: VecDeque::new(),
                running_batches: BTreeMap::new(),
                completed_batches: BTreeMap::new(),
                pending_merges: BTreeMap::new(),
                running_merges: BTreeMap::new(),
                cancelled_streaming_epochs: BTreeSet::new(),
                aborted_streaming_epochs: BTreeSet::new(),
                completed_streaming_epochs: BTreeSet::new(),
                completed: VecDeque::new(),
                unannounced: VecDeque::new(),
                stats: EpochProverStats::default(),
                consecutive_failures: 0,
                stop: false,
            }),
            wake: Condvar::new(),
            backends,
        });
        let max_threads = max_prover_threads();
        let threads = config.threads.clamp(1, max_threads);
        let mut workers = Vec::with_capacity(threads);
        for i in 0..threads {
            let s = Arc::clone(&shared);
            match std::thread::Builder::new()
                .name(format!("pq-epoch-prover-{i}"))
                .spawn(move || worker(&s))
            {
                Ok(h) => workers.push(h),
                Err(e) => {
                    let mut d = Self { shared, workers };
                    d.shutdown();
                    return Err(EpochProverStartError::Spawn(e.to_string()));
                }
            }
        }
        Ok(Self { shared, workers })
    }

    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Queue a whole-epoch proof job directly.
    pub fn enqueue(&self, input: EpochProofInput) -> Result<(), EpochProverError> {
        let mut st = self.shared.lock();
        if st.stop {
            return Err(EpochProverError::BackendFailed);
        }
        if st.completed_streaming_epochs.contains(&input.epoch)
            || st.pending_merges.contains_key(&input.epoch)
            || st.running_merges.contains_key(&input.epoch)
        {
            return Err(EpochProverError::Duplicate);
        }
        st.queue.enqueue(input)?;
        st.stats.queued += 1;
        PROVER_QUEUED.fetch_add(1, Ordering::Relaxed);
        drop(st);
        self.shared.wake.notify_one();
        Ok(())
    }

    /// Feed a newly committed block into the streaming in-epoch batch accumulator for `epoch`.
    ///
    /// Flushes a leaf-batch job to the worker pool whenever the batch reaches
    /// `max_blocks_per_batch` (~18 blocks) or would exceed `max_signatures_per_batch`
    /// (~1,300 signatures). Returns `Ok(true)` if at least one batch was flushed.
    pub fn record_block(
        &self,
        epoch: u64,
        pq_keys_root: B256,
        item: BlockBatchItem,
    ) -> Result<bool, EpochProverError> {
        if item.block_hash.is_zero() {
            return Err(EpochProverError::BadInput);
        }
        let mut st = self.shared.lock();
        if st.stop {
            return Err(EpochProverError::BackendFailed);
        }
        if st.queue.is_proved(epoch)
            || st.cancelled_streaming_epochs.contains(&epoch)
            || st.aborted_streaming_epochs.contains(&epoch)
            || st.completed_streaming_epochs.contains(&epoch)
            || st.pending_merges.contains_key(&epoch)
            || st.running_merges.contains_key(&epoch)
        {
            return Ok(false);
        }

        if !st.accumulators.contains_key(&epoch) {
            while st.accumulators.len() >= MAX_ACTIVE_STREAMING_EPOCHS {
                if let Some(&oldest) = st
                    .accumulators
                    .iter()
                    .find(|(_, a)| !a.finalized)
                    .map(|(e, _)| e)
                {
                    st.accumulators.remove(&oldest);
                } else {
                    break;
                }
            }
            st.accumulators
                .insert(epoch, EpochBatchAccumulator::new(epoch, pq_keys_root));
        }

        let batch_cfg = st.batch_cfg;
        let mut flushed_batches = Vec::new();
        {
            let acc = st
                .accumulators
                .get_mut(&epoch)
                .ok_or(EpochProverError::BackendFailed)?;
            if acc.finalized || !acc.seen_blocks.insert(item.block_number) {
                return Ok(false);
            }
            if !pq_keys_root.is_zero() {
                acc.pq_keys_root = pq_keys_root;
            }
            let item_sigs = item.signature_count as usize;
            if !acc.current_blocks.is_empty()
                && acc.current_signatures.saturating_add(item_sigs)
                    > batch_cfg.max_signatures_per_batch
            {
                if let Some(batch) = acc.flush_current() {
                    flushed_batches.push(batch);
                }
            }
            acc.current_signatures = acc.current_signatures.saturating_add(item_sigs);
            acc.current_blocks.push(item);
            if acc.current_blocks.len() >= batch_cfg.max_blocks_per_batch
                || acc.current_signatures >= batch_cfg.max_signatures_per_batch
            {
                if let Some(batch) = acc.flush_current() {
                    flushed_batches.push(batch);
                }
            }
        }

        let mut queued_any = false;
        for batch in flushed_batches {
            if !st.enqueue_batch(batch) {
                st.abort_streaming_epoch(epoch);
                return Err(EpochProverError::QueueFull);
            }
            queued_any = true;
        }
        drop(st);
        if queued_any {
            self.shared.wake.notify_all();
        }
        Ok(queued_any)
    }

    /// Commit `epoch`: flush any remaining partial streaming batch and schedule `merge_batches`
    /// once all batches finish. If no blocks were streamed for `epoch` (for example after fast
    /// sync or restart), falls back seamlessly to whole-epoch proving.
    pub fn commit_epoch(&self, input: EpochProofInput) -> Result<(), EpochProverError> {
        input.validate()?;
        let mut st = self.shared.lock();
        if st.stop {
            return Err(EpochProverError::BackendFailed);
        }
        let epoch = input.epoch;
        if st.queue.is_proved(epoch)
            || st.completed_streaming_epochs.contains(&epoch)
            || st.pending_merges.contains_key(&epoch)
            || st.running_merges.contains_key(&epoch)
        {
            return Err(EpochProverError::Duplicate);
        }

        let final_batch_and_expected = if let Some(acc) = st.accumulators.get_mut(&epoch) {
            if acc.pq_keys_root.is_zero() {
                acc.pq_keys_root = input.pq_keys_root;
            }
            let partial = acc.flush_current();
            acc.finalized = true;
            let expected = acc.next_batch_index;
            acc.expected_batches = Some(expected);
            Some((partial, expected))
        } else {
            None
        };

        if let Some((partial, expected)) = final_batch_and_expected {
            if expected == 0 {
                st.accumulators.remove(&epoch);
            } else if partial.is_some_and(|batch| !st.enqueue_batch(batch)) {
                // This is the final flush. Fall through to whole-epoch proving
                // now because the caller may never retry this commit.
                st.abort_streaming_epoch(epoch);
            } else {
                st.pending_merges.insert(epoch, input);
                st.stats.queued += 1;
                PROVER_QUEUED.fetch_add(1, Ordering::Relaxed);
                drop(st);
                self.shared.wake.notify_all();
                return Ok(());
            }
        }

        // No streamed batches available for this epoch: fall back to whole-epoch prove.
        st.queue.enqueue(input)?;
        st.stats.queued += 1;
        PROVER_QUEUED.fetch_add(1, Ordering::Relaxed);
        drop(st);
        self.shared.wake.notify_one();
        Ok(())
    }

    /// An accepted proof for `epoch` arrived from peers: immediately cancel all whole-epoch and
    /// streaming batch/merge work and discard partial batch proofs for `epoch`. Returns true when
    /// any local work was cancelled.
    pub fn on_peer_proof_accepted(&self, epoch: u64) -> bool {
        let mut st = self.shared.lock();
        let mut cancelled = st.queue.peer_proof_accepted(epoch);
        if st.drop_streaming_epoch(epoch) {
            cancelled = true;
        }
        State::insert_bounded(&mut st.cancelled_streaming_epochs, epoch);
        if cancelled {
            st.stats.cancelled += 1;
            PROVER_CANCELLED.fetch_add(1, Ordering::Relaxed);
        }
        cancelled
    }

    /// Drop any accumulated, pending, running, or completed streaming batches for `epoch` after
    /// a mid-epoch canonical reorg without cancelling `epoch`, so the canonical blocks can be
    /// cleanly re-streamed from the start of `epoch`. Returns true when any streaming state was
    /// invalidated.
    pub fn invalidate_epoch(&self, epoch: u64) -> bool {
        let mut st = self.shared.lock();
        let mut had_work = st.drop_streaming_epoch(epoch);
        if st.aborted_streaming_epochs.remove(&epoch) {
            had_work = true;
        }
        had_work
    }

    /// Completed, verified proofs not yet taken.
    pub fn completed_proofs(&self) -> Vec<EpochProofEnvelope> {
        self.shared.lock().completed.iter().cloned().collect()
    }

    /// Take completed, verified proofs.
    pub fn take_completed(&self) -> Vec<EpochProofEnvelope> {
        self.shared.lock().completed.drain(..).collect()
    }

    /// Drain newly completed proofs awaiting `0xe6` wire announcement without clearing `completed_proofs`.
    pub fn take_unannounced(&self) -> Vec<CompletedEpochProof> {
        self.shared.lock().unannounced.drain(..).collect()
    }

    pub fn stats(&self) -> EpochProverStats {
        let st = self.shared.lock();
        let mut s = st.stats;
        s.circuit_open = st.consecutive_failures >= CIRCUIT_BREAKER_FAILURES;
        s
    }

    pub fn metrics(&self) -> EpochProverStats {
        self.stats()
    }

    /// Pending whole-epoch jobs.
    pub fn pending_len(&self) -> usize {
        self.shared.lock().queue.pending_len()
    }

    /// Pending leaf-batch jobs.
    pub fn pending_batch_len(&self) -> usize {
        self.shared.lock().pending_batches.len()
    }

    /// Summary of streaming state for `epoch`:
    /// `(accumulated_blocks, pending_or_running_batches, completed_partial_batches)`.
    pub fn streaming_epoch_state(&self, epoch: u64) -> (usize, usize, usize) {
        let st = self.shared.lock();
        let acc_blocks = st
            .accumulators
            .get(&epoch)
            .map_or(0, |a| a.current_blocks.len());
        let pending = st
            .pending_batches
            .iter()
            .filter(|b| b.epoch == epoch)
            .count();
        let running = st
            .running_batches
            .keys()
            .filter(|&&(e, _)| e == epoch)
            .count();
        let completed = st.completed_batches.get(&epoch).map_or(0, BTreeMap::len);
        (acc_blocks, pending + running, completed)
    }

    /// Stop the workers and join them. An in-flight backend call finishes first.
    pub fn shutdown(&mut self) {
        {
            let mut st = self.shared.lock();
            st.stop = true;
        }
        self.shared.wake.notify_all();
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for EpochProverDaemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn worker(shared: &Shared) {
    let backend = catch_unwind(AssertUnwindSafe(|| (shared.backends.factory)()));
    let mut backend = match backend {
        Ok(b) => b,
        Err(_) => {
            let mut st = shared.lock();
            st.stats.panicked += 1;
            st.consecutive_failures = CIRCUIT_BREAKER_FAILURES;
            PROVER_PANICKED.fetch_add(1, Ordering::Relaxed);
            PROVER_CIRCUIT_OPEN.store(true, Ordering::Relaxed);
            return;
        }
    };
    loop {
        let item = {
            let mut st = shared.lock();
            loop {
                if st.stop {
                    return;
                }
                if st.consecutive_failures < CIRCUIT_BREAKER_FAILURES {
                    if let Some(item) = st.next_work_item() {
                        break item;
                    }
                }
                st = shared.wake.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        };

        match item {
            WorkItem::Batch(batch_input) => {
                let outcome = catch_unwind(AssertUnwindSafe(|| backend.prove_batch(&batch_input)));
                let mut st = shared.lock();
                let was_running = finish_dispatch(
                    &mut st.running_batches,
                    (batch_input.epoch, batch_input.batch_index),
                    &batch_input,
                );
                let cancelled = !was_running
                    || st.cancelled_streaming_epochs.contains(&batch_input.epoch)
                    || st.queue.is_proved(batch_input.epoch);
                if cancelled {
                    continue;
                }
                let panicked = outcome.is_err();
                let result = match outcome {
                    Ok(r) => r,
                    Err(_) => Err(EpochProverError::BackendFailed),
                };
                if panicked {
                    st.stats.panicked += 1;
                    PROVER_PANICKED.fetch_add(1, Ordering::Relaxed);
                }
                match result.and_then(|bp| bp.check_binding(&batch_input).map(|()| bp)) {
                    Ok(bp) => {
                        st.stats.batches_completed += 1;
                        st.consecutive_failures = 0;
                        PROVER_BATCHES_COMPLETED.fetch_add(1, Ordering::Relaxed);
                        PROVER_CIRCUIT_OPEN.store(false, Ordering::Relaxed);
                        st.completed_batches
                            .entry(batch_input.epoch)
                            .or_default()
                            .insert(batch_input.batch_index, bp);
                        if st.pending_merges.contains_key(&batch_input.epoch) {
                            shared.wake.notify_all();
                        }
                    }
                    Err(_) => {
                        st.record_failure(true);
                        // Drop remaining partial streaming state and tombstone this epoch so
                        // subsequent record_block calls do not build an incomplete suffix;
                        // commit_epoch will fall back to whole-epoch proving.
                        st.abort_streaming_epoch(batch_input.epoch);
                    }
                }
            }
            WorkItem::Merge { input, batches } => {
                let t0 = Instant::now();
                let outcome =
                    catch_unwind(AssertUnwindSafe(|| backend.merge_batches(&input, &batches)));
                let prove_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
                let mut st = shared.lock();
                let was_running = finish_dispatch(&mut st.running_merges, input.epoch, &input);
                let cancelled = !was_running
                    || st.cancelled_streaming_epochs.contains(&input.epoch)
                    || st.queue.is_proved(input.epoch);
                if cancelled {
                    continue;
                }
                let panicked = outcome.is_err();
                let result = match outcome {
                    Ok(r) => r,
                    Err(_) => Err(EpochProverError::BackendFailed),
                };
                if panicked {
                    st.stats.panicked += 1;
                    PROVER_PANICKED.fetch_add(1, Ordering::Relaxed);
                }
                let verifier = Arc::clone(&shared.backends.verifier);
                let verified = result.and_then(|env| {
                    env.check_binding(&input)?;
                    if !verifier.verify(&env, &input) {
                        return Err(EpochProverError::VerificationFailed);
                    }
                    Ok(env)
                });
                match verified {
                    Ok(env) => {
                        State::insert_bounded(&mut st.completed_streaming_epochs, input.epoch);
                        st.record_verified_proof(
                            env,
                            input.last_block_hash,
                            input.headers_root,
                            prove_ms,
                            true,
                        );
                    }
                    Err(_) => {
                        st.record_failure(false);
                    }
                }
            }
            WorkItem::WholeEpoch(job) => {
                let t0 = Instant::now();
                let outcome = catch_unwind(AssertUnwindSafe(|| backend.prove(&job)));
                let prove_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
                let mut st = shared.lock();
                let panicked = outcome.is_err();
                let result = match outcome {
                    Ok(r) => r,
                    Err(_) => Err(EpochProverError::BackendFailed),
                };
                if panicked {
                    st.stats.panicked += 1;
                    PROVER_PANICKED.fetch_add(1, Ordering::Relaxed);
                }
                let verifier = Arc::clone(&shared.backends.verifier);
                match st.queue.complete(job.epoch, result, verifier.as_ref()) {
                    Ok(Completion::Proved(env)) => {
                        st.record_verified_proof(
                            env,
                            job.last_block_hash,
                            job.headers_root,
                            prove_ms,
                            false,
                        );
                    }
                    Ok(Completion::Cancelled) => {
                        // already counted when the peer proof cancelled the running job
                    }
                    Err(_) => {
                        st.record_failure(false);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use alloy_primitives::B256;
    use xone_consensus::v2::pq_epoch_prover::{
        encode_option_b_batch_proof, DEFAULT_BATCH_BLOCKS, DEFAULT_BATCH_SIGNATURES,
        EPOCH_PROOF_ENVELOPE_VERSION, V06_SIGNER_BITMAP_BYTES,
    };

    use super::*;

    fn job(epoch: u64) -> EpochProofInput {
        EpochProofInput {
            epoch,
            last_block_hash: B256::repeat_byte(0x11),
            headers_root: B256::repeat_byte(0x22),
            pq_keys_root: B256::repeat_byte(0xa0),
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment: B256::repeat_byte(0xc0),
            quorum_cert_count: 900,
            quorum_threshold: 3,
            attestations: Vec::new(),
            v06_public_inputs: None,
        }
    }

    fn block_item(block_number: u64, sigs: u32) -> BlockBatchItem {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&block_number.to_be_bytes());
        h[31] = 0x55;
        BlockBatchItem {
            block_number,
            block_hash: B256::from(h),
            signer_bitmap: [0u8; V06_SIGNER_BITMAP_BYTES],
            signature_count: sigs,
            sidecar_payload_hash: B256::ZERO,
        }
    }

    /// Test-only backend: echoes the sidecar commitment. Makes no soundness claim.
    struct EchoBackend {
        panic_on: Option<u64>,
        panic_batch: bool,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
        calls: Arc<AtomicUsize>,
        batch_calls: Arc<AtomicUsize>,
        merge_calls: Arc<AtomicUsize>,
    }

    impl EpochProverBackend for EchoBackend {
        fn prove(
            &mut self,
            input: &EpochProofInput,
        ) -> Result<EpochProofEnvelope, EpochProverError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(g) = &self.gate {
                let mut open = g.0.lock().unwrap();
                while !*open {
                    open = g.1.wait(open).unwrap();
                }
            }

            assert!(self.panic_on.is_none(), "test backend panic");
            Ok(EpochProofEnvelope {
                version: EPOCH_PROOF_ENVELOPE_VERSION,
                epoch: input.epoch,
                pq_keys_root: input.pq_keys_root,
                prover_scheme_id: 1,
                proof_bytes: input.sidecar_commitment.as_slice().to_vec(),
            })
        }

        fn prove_batch(&mut self, input: &BatchProofInput) -> Result<BatchProof, EpochProverError> {
            self.batch_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(g) = &self.gate {
                let mut open = g.0.lock().unwrap();
                while !*open {
                    open = g.1.wait(open).unwrap();
                }
            }
            assert!(!self.panic_batch, "test batch panic");
            encode_option_b_batch_proof(input)
        }

        fn merge_batches(
            &mut self,
            epoch_input: &EpochProofInput,
            batches: &[BatchProof],
        ) -> Result<EpochProofEnvelope, EpochProverError> {
            self.merge_calls.fetch_add(1, Ordering::SeqCst);
            xone_consensus::v2::pq_epoch_prover::validate_batch_sequence(
                epoch_input.epoch,
                None,
                batches,
            )?;
            self.prove(epoch_input)
        }
    }

    struct EchoVerifier;
    impl EpochProofVerifier for EchoVerifier {
        fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
            envelope.proof_bytes == input.sidecar_commitment.as_slice()
        }
    }

    fn backends_full(
        panic_on: Option<u64>,
        panic_batch: bool,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    ) -> (
        EpochProverBackends,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let calls = Arc::new(AtomicUsize::new(0));
        let batch_calls = Arc::new(AtomicUsize::new(0));
        let merge_calls = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&calls);
        let bc = Arc::clone(&batch_calls);
        let mc = Arc::clone(&merge_calls);
        (
            EpochProverBackends {
                factory: Arc::new(move || {
                    Box::new(EchoBackend {
                        panic_on,
                        panic_batch,
                        gate: gate.clone(),
                        calls: Arc::clone(&c),
                        batch_calls: Arc::clone(&bc),
                        merge_calls: Arc::clone(&mc),
                    })
                }),
                verifier: Arc::new(EchoVerifier),
            },
            calls,
            batch_calls,
            merge_calls,
        )
    }

    fn backends(
        panic_on: Option<u64>,
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    ) -> (EpochProverBackends, Arc<AtomicUsize>) {
        let (b, calls, _, _) = backends_full(panic_on, false, gate);
        (b, calls)
    }

    fn enabled(threads: usize) -> EpochProverConfig {
        EpochProverConfig {
            enabled: true,
            threads,
            backend: EpochProverBackendKind::External,
            batch: StreamingBatchConfig::default(),
        }
    }

    fn wait_for(mut f: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < end, "condition not reached");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn default_config_is_disabled_and_threads_follow_half_cores_cap() {
        let d = EpochProverConfig::default();
        assert!(!d.enabled);
        assert_eq!(d.threads, 1);
        assert_eq!(d.backend, EpochProverBackendKind::OptionB);
        assert_eq!(d.batch.max_blocks_per_batch, DEFAULT_BATCH_BLOCKS);
        assert_eq!(d.batch.max_signatures_per_batch, DEFAULT_BATCH_SIGNATURES);
        assert!(validate_epoch_prover_startup(&d, true, false).is_ok());

        // Section 5.9 cap: max(4, num_cpus / 2).
        assert_eq!(max_prover_threads_for_cpus(1), 4);
        assert_eq!(max_prover_threads_for_cpus(4), 4);
        assert_eq!(max_prover_threads_for_cpus(8), 4);
        assert_eq!(max_prover_threads_for_cpus(12), 6);
        assert_eq!(max_prover_threads_for_cpus(16), 8);

        // 12-core host accepts --pq.epoch-prover.threads=6 (Table 6b) and rejects 7.
        let six = EpochProverConfig { threads: 6, ..d };
        assert!(validate_epoch_prover_startup_for_cpus(&six, false, false, 12).is_ok());
        let seven = EpochProverConfig { threads: 7, ..d };
        assert_eq!(
            validate_epoch_prover_startup_for_cpus(&seven, false, false, 12),
            Err(EpochProverStartError::BadThreads { got: 7, max: 6 })
        );

        // 4-core host caps at 4 and rejects 0 and 5.
        for n in [0, 5, 64] {
            let c = EpochProverConfig { threads: n, ..d };
            assert_eq!(
                validate_epoch_prover_startup_for_cpus(&c, false, false, 4),
                Err(EpochProverStartError::BadThreads { got: n, max: 4 })
            );
        }
        for n in 1..=4 {
            let c = EpochProverConfig { threads: n, ..d };
            assert!(validate_epoch_prover_startup_for_cpus(&c, false, false, 4).is_ok());
        }
        assert_eq!(
            EpochProverBackendKind::parse("none"),
            Some(EpochProverBackendKind::None)
        );
        assert_eq!(EpochProverBackendKind::parse("stub"), None);
    }

    #[test]
    fn role_guard_refuses_validator_and_allows_full_node() {
        let c = enabled(1);
        assert_eq!(
            validate_epoch_prover_role(&c, true),
            Err(EpochProverStartError::MasternodeRole)
        );
        assert!(validate_epoch_prover_role(&c, false).is_ok());
        assert_eq!(
            validate_epoch_prover_startup(&c, true, true),
            Err(EpochProverStartError::MasternodeRole)
        );
        assert!(validate_epoch_prover_startup(&c, false, true).is_ok());
        // enabled without a backend: refused cleanly
        assert_eq!(
            validate_epoch_prover_startup(&c, false, false),
            Err(EpochProverStartError::ExternalNotRegistered)
        );
        let none = EpochProverConfig {
            backend: EpochProverBackendKind::None,
            ..c
        };
        assert_eq!(
            validate_epoch_prover_startup(&none, false, false),
            Err(EpochProverStartError::NoBackend)
        );
        let (b, _) = backends(None, None);
        assert!(matches!(
            EpochProverDaemon::start(&c, true, Some(b.clone())),
            Err(EpochProverStartError::MasternodeRole)
        ));
        assert!(matches!(
            EpochProverDaemon::start(&c, false, None),
            Err(EpochProverStartError::ExternalNotRegistered)
        ));
        assert!(matches!(
            EpochProverDaemon::start(&EpochProverConfig::default(), false, Some(b)),
            Err(EpochProverStartError::Disabled)
        ));
    }

    #[test]
    fn daemon_proves_verifies_and_binds_pq_keys_root() {
        let (b, _) = backends(None, None);
        let mut d = EpochProverDaemon::start(&enabled(2), false, Some(b)).unwrap();
        assert_eq!(d.worker_count(), 2);
        for e in 1..=5 {
            d.enqueue(job(e)).unwrap();
        }
        assert_eq!(d.enqueue(job(3)), Err(EpochProverError::Duplicate));
        wait_for(|| d.stats().completed == 5);
        let done = d.completed_proofs();
        assert_eq!(done.len(), 5);
        for env in &done {
            assert_eq!(env.pq_keys_root, job(env.epoch).pq_keys_root);
            assert_eq!(env.check_binding(&job(env.epoch)), Ok(()));
        }
        let s = d.stats();
        assert_eq!((s.queued, s.failed, s.panicked, s.cancelled), (5, 0, 0, 0));
        assert!(!s.circuit_open);
        assert_eq!(d.take_completed().len(), 5);
        assert!(d.completed_proofs().is_empty());
        d.shutdown();
        d.shutdown();
    }

    #[test]
    fn panicking_backend_is_isolated_and_trips_the_breaker() {
        let (b, calls) = backends(Some(1), None);
        let mut d = EpochProverDaemon::start(&enabled(1), false, Some(b)).unwrap();
        for e in 1..=3 {
            d.enqueue(job(e)).unwrap();
            let want = e;
            wait_for(|| d.stats().panicked == want);
        }
        let s = d.stats();
        assert_eq!((s.panicked, s.failed, s.completed), (3, 3, 0));
        assert!(s.circuit_open);
        // breaker open: later jobs stay pending, the daemon and its worker stay alive
        d.enqueue(job(4)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(d.pending_len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(d.worker_count(), 1);
        d.shutdown();
    }

    #[test]
    fn peer_proof_cancels_pending_and_running_jobs_and_discards_late_completion() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (b, calls) = backends(None, Some(Arc::clone(&gate)));
        let mut d = EpochProverDaemon::start(&enabled(1), false, Some(b)).unwrap();
        d.enqueue(job(7)).unwrap();
        wait_for(|| calls.load(Ordering::SeqCst) == 1);
        d.enqueue(job(8)).unwrap();
        assert!(d.on_peer_proof_accepted(8));
        assert!(d.on_peer_proof_accepted(7));
        assert!(!d.on_peer_proof_accepted(9));
        assert_eq!(d.pending_len(), 0);
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        wait_for(|| d.stats().cancelled == 2 && calls.load(Ordering::SeqCst) >= 1);
        std::thread::sleep(Duration::from_millis(30));
        assert!(d.completed_proofs().is_empty());
        assert_eq!(d.stats().completed, 0);
        assert_eq!(d.enqueue(job(7)), Err(EpochProverError::Duplicate));
        d.shutdown();
    }

    #[test]
    fn bounded_queue_and_clean_shutdown() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (b, calls) = backends(None, Some(Arc::clone(&gate)));
        let mut d = EpochProverDaemon::start(&enabled(1), false, Some(b)).unwrap();
        // one job is taken by the blocked worker; 16 more fit the pending queue
        d.enqueue(job(0)).unwrap();
        wait_for(|| calls.load(Ordering::SeqCst) == 1);
        for e in 1..=16 {
            d.enqueue(job(e))
                .unwrap_or_else(|err| panic!("enqueue {e}: {err}"));
        }
        assert_eq!(d.enqueue(job(100)), Err(EpochProverError::QueueFull));
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        let t = Instant::now();
        d.shutdown();
        assert!(t.elapsed() < Duration::from_secs(10));
        assert_eq!(d.worker_count(), 0);
        assert_eq!(d.enqueue(job(200)), Err(EpochProverError::BackendFailed));
    }

    #[test]
    fn streaming_batch_accumulation_partial_final_batch_and_commit_merge() {
        let (b, _calls, batch_calls, merge_calls) = backends_full(None, false, None);
        let cfg = EpochProverConfig {
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 3,
                max_signatures_per_batch: 1_300,
            },
            ..enabled(2)
        };
        let mut d = EpochProverDaemon::start(&cfg, false, Some(b)).unwrap();
        let root = B256::repeat_byte(0xa0);

        // Stream 8 blocks for epoch 5: flushes batches of 3, 3, and leaves 2 partial blocks.
        for n in 1..=8u64 {
            let flushed = d.record_block(5, root, block_item(n, 73)).unwrap();
            assert_eq!(flushed, n == 3 || n == 6);
        }
        // Duplicate block number is ignored idempotently.
        assert!(!d.record_block(5, root, block_item(8, 73)).unwrap());

        wait_for(|| d.stats().batches_completed == 2);
        assert_eq!(d.streaming_epoch_state(5).0, 2);

        // Commit epoch 5: flushes final partial batch (2 blocks) and merges all 3 batches.
        let mut input = job(5);
        input.quorum_cert_count = 8;
        d.commit_epoch(input.clone()).unwrap();

        wait_for(|| d.stats().completed == 1);
        let s = d.stats();
        assert_eq!(s.batches_queued, 3);
        assert_eq!(s.batches_completed, 3);
        assert_eq!(s.merges_completed, 1);
        assert_eq!(batch_calls.load(Ordering::SeqCst), 3);
        assert_eq!(merge_calls.load(Ordering::SeqCst), 1);

        let done = d.take_completed();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].epoch, 5);
        assert!(done[0].check_binding(&input).is_ok());
        assert_eq!(d.take_unannounced().len(), 1);
        d.shutdown();
    }

    #[test]
    fn streaming_signature_cap_flushes_before_exceeding_bound() {
        let (b, _calls, batch_calls, merge_calls) = backends_full(None, false, None);
        let cfg = EpochProverConfig {
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 18,
                max_signatures_per_batch: 150,
            },
            ..enabled(1)
        };
        let mut d = EpochProverDaemon::start(&cfg, false, Some(b)).unwrap();
        let root = B256::repeat_byte(0xa0);

        // Each block has 73 sigs: 2 blocks = 146 <= 150; 3rd block would be 219 > 150 so batch 0
        // flushes BEFORE adding block 3, keeping every batch <= 150 sigs.
        assert!(!d.record_block(12, root, block_item(1, 73)).unwrap());
        assert!(!d.record_block(12, root, block_item(2, 73)).unwrap());
        assert!(d.record_block(12, root, block_item(3, 73)).unwrap());
        wait_for(|| d.stats().batches_completed == 1);

        let mut input = job(12);
        input.quorum_cert_count = 3;
        d.commit_epoch(input).unwrap();
        wait_for(|| d.stats().completed == 1);
        assert_eq!(batch_calls.load(Ordering::SeqCst), 2);
        assert_eq!(merge_calls.load(Ordering::SeqCst), 1);
        d.shutdown();
    }

    #[test]
    fn streaming_batch_panic_is_isolated_and_trips_circuit_breaker() {
        let (b, _calls, _batch_calls, _merge_calls) = backends_full(None, true, None);
        let cfg = EpochProverConfig {
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 1,
                max_signatures_per_batch: 1_300,
            },
            ..enabled(1)
        };
        let mut d = EpochProverDaemon::start(&cfg, false, Some(b)).unwrap();
        let root = B256::repeat_byte(0xa0);

        for epoch in 1..=3u64 {
            assert!(d.record_block(epoch, root, block_item(epoch, 73)).unwrap());
            wait_for(|| d.stats().panicked == epoch);
            // Failed epoch's partial state is dropped cleanly.
            assert_eq!(d.streaming_epoch_state(epoch), (0, 0, 0));
        }
        let s = d.stats();
        assert_eq!(
            (s.panicked, s.batches_failed, s.failed, s.completed),
            (3, 3, 3, 0)
        );
        assert!(s.circuit_open);
        assert_eq!(d.worker_count(), 1);
        d.shutdown();
    }

    struct GateGuard(Arc<(Mutex<bool>, Condvar)>);

    impl Drop for GateGuard {
        fn drop(&mut self) {
            *self.0 .0.lock().unwrap_or_else(PoisonError::into_inner) = true;
            self.0 .1.notify_all();
        }
    }

    #[test]
    fn mid_epoch_peer_proof_cancels_accumulated_pending_running_and_completed_batches() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (b, _calls, batch_calls, merge_calls) =
            backends_full(None, false, Some(Arc::clone(&gate)));
        let cfg = EpochProverConfig {
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 2,
                max_signatures_per_batch: 1_300,
            },
            ..enabled(1)
        };
        let mut d = EpochProverDaemon::start(&cfg, false, Some(b)).unwrap();
        // Declared after `d` so unwinding opens `gate` before `d.shutdown()` joins workers.
        let _gate_guard = GateGuard(Arc::clone(&gate));
        let root = B256::repeat_byte(0xa0);

        // Flush batch 0 (blocks 1..=2) so worker picks it up and blocks on gate.
        d.record_block(20, root, block_item(1, 73)).unwrap();
        assert!(d.record_block(20, root, block_item(2, 73)).unwrap());
        wait_for(|| batch_calls.load(Ordering::SeqCst) == 1);

        // Queue batch 1 (pending) and accumulate block 5 (partial).
        d.record_block(20, root, block_item(3, 73)).unwrap();
        assert!(d.record_block(20, root, block_item(4, 73)).unwrap());
        assert!(!d.record_block(20, root, block_item(5, 73)).unwrap());
        assert_eq!(d.pending_batch_len(), 1);

        // Peer proof for epoch 20 arrives mid-epoch: everything for epoch 20 is dropped.
        assert!(d.on_peer_proof_accepted(20));
        assert_eq!(d.pending_batch_len(), 0);
        assert_eq!(d.streaming_epoch_state(20), (0, 0, 0));

        // Release blocked worker; late batch completion must be discarded.
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(d.stats().batches_completed, 0);
        assert_eq!(d.stats().completed, 0);
        assert_eq!(merge_calls.load(Ordering::SeqCst), 0);
        // Further blocks or commit for cancelled epoch 20 are ignored/rejected.
        assert!(!d.record_block(20, root, block_item(6, 73)).unwrap());
        assert_eq!(d.commit_epoch(job(20)), Err(EpochProverError::Duplicate));
        d.shutdown();
    }

    #[test]
    fn commit_epoch_without_streamed_blocks_falls_back_to_whole_epoch_prove() {
        let (b, calls, batch_calls, merge_calls) = backends_full(None, false, None);
        let mut d = EpochProverDaemon::start(&enabled(1), false, Some(b)).unwrap();
        d.commit_epoch(job(42)).unwrap();
        wait_for(|| d.stats().completed == 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(batch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(merge_calls.load(Ordering::SeqCst), 0);
        assert_eq!(d.take_completed().len(), 1);
        d.shutdown();
    }

    #[test]
    fn late_batch_cannot_replace_work_on_the_new_branch() {
        let gates = [0, 1].map(|_| Arc::new((Mutex::new(false), Condvar::new())));
        let (a, _, a_batches, _) = backends_full(None, false, Some(Arc::clone(&gates[0])));
        let (b, _, b_batches, _) = backends_full(None, false, Some(Arc::clone(&gates[1])));
        let next = AtomicUsize::new(0);
        let factories = [a.factory, b.factory];
        let backends = EpochProverBackends {
            factory: Arc::new(move || factories[next.fetch_add(1, Ordering::SeqCst)]()),
            verifier: a.verifier,
        };
        let mut cfg = enabled(2);
        cfg.batch.max_blocks_per_batch = 1;
        let mut d = EpochProverDaemon::start(&cfg, false, Some(backends)).unwrap();
        let guards = gates.clone().map(GateGuard);
        let root = job(5).pq_keys_root;
        assert!(d.record_block(5, root, block_item(1, 73)).unwrap());
        let calls = || a_batches.load(Ordering::SeqCst) + b_batches.load(Ordering::SeqCst);
        wait_for(|| calls() == 1);
        let old = usize::from(a_batches.load(Ordering::SeqCst) == 0);
        assert!(d.invalidate_epoch(5));

        // Same epoch and batch index, different canonical block.
        let mut replacement = block_item(1, 73);
        replacement.block_hash = B256::repeat_byte(0x77);
        assert!(d.record_block(5, root, replacement).unwrap());
        wait_for(|| calls() == 2);
        // Only the old worker can take this third job. Once it does, its first
        // result has been handled and the replacement worker is still blocked.
        assert!(d.record_block(6, root, block_item(2, 73)).unwrap());
        *gates[old].0.lock().unwrap() = true;
        gates[old].1.notify_all();
        wait_for(|| calls() == 3);
        assert_eq!(d.streaming_epoch_state(5), (0, 1, 0));
        drop(guards);
        wait_for(|| d.streaming_epoch_state(5) == (0, 0, 1));
        d.shutdown();
    }

    #[test]
    fn late_merge_cannot_complete_the_replacement_epoch() {
        // Use the default batch implementation and block only the final prove call.
        struct GatedMerge(Box<dyn EpochProverBackend + Send>);
        impl EpochProverBackend for GatedMerge {
            fn prove(
                &mut self,
                input: &EpochProofInput,
            ) -> Result<EpochProofEnvelope, EpochProverError> {
                self.0.prove(input)
            }
        }
        let gates = [0, 1].map(|_| Arc::new((Mutex::new(false), Condvar::new())));
        let (a, left) = backends(None, Some(Arc::clone(&gates[0])));
        let (b, right) = backends(None, Some(Arc::clone(&gates[1])));
        let next = AtomicUsize::new(0);
        let factories = [a.factory, b.factory];
        let backend = EpochProverBackends {
            factory: Arc::new(move || {
                Box::new(GatedMerge(factories[next.fetch_add(1, Ordering::SeqCst)]()))
            }),
            verifier: a.verifier,
        };
        let mut d = EpochProverDaemon::start(&enabled(2), false, Some(backend)).unwrap();
        let guards = gates.clone().map(GateGuard);
        let calls = || left.load(Ordering::SeqCst) + right.load(Ordering::SeqCst);
        let commit = |tip| {
            let mut input = job(5);
            input.last_block_hash = B256::repeat_byte(tip);
            let mut block = block_item(1, 73);
            block.block_hash = input.last_block_hash;
            d.record_block(5, input.pq_keys_root, block).unwrap();
            d.commit_epoch(input).unwrap();
        };
        commit(1);
        wait_for(|| calls() == 1);
        let old = usize::from(left.load(Ordering::SeqCst) == 0);
        assert!(d.invalidate_epoch(5));
        commit(2);
        wait_for(|| calls() == 2);
        d.enqueue(job(6)).unwrap();
        *gates[old].0.lock().unwrap() = true;
        gates[old].1.notify_all();
        wait_for(|| calls() == 3);
        assert!(d.shared.lock().running_merges.contains_key(&5));
        drop(guards);
        wait_for(|| d.stats().completed == 2);
        d.shutdown();
        let result = d
            .take_unannounced()
            .into_iter()
            .find(|p| p.envelope.epoch == 5)
            .unwrap();
        assert_eq!(result.last_block_hash, B256::repeat_byte(2));
    }

    #[test]
    fn full_queue_at_final_flush_uses_one_whole_epoch_job() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (b, calls, batch_calls, merge_calls) =
            backends_full(None, false, Some(Arc::clone(&gate)));
        let mut cfg = enabled(1);
        cfg.batch.max_blocks_per_batch = 2;
        let mut d = EpochProverDaemon::start(&cfg, false, Some(b)).unwrap();
        let guard = GateGuard(gate);
        let root = job(5).pq_keys_root;
        for n in 1..=2 {
            d.record_block(5, root, block_item(n, 73)).unwrap();
        }
        wait_for(|| batch_calls.load(Ordering::SeqCst) == 1);
        // Leave an odd final block to flush only at commit.
        for n in 3..=2 * u64::try_from(MAX_PENDING_BATCH_JOBS).unwrap() + 3 {
            d.record_block(5, root, block_item(n, 73)).unwrap();
        }
        assert_eq!(d.pending_batch_len(), MAX_PENDING_BATCH_JOBS);
        d.commit_epoch(job(5)).unwrap();
        assert_eq!(d.pending_len(), 1);
        assert_eq!(d.streaming_epoch_state(5), (0, 0, 0));
        drop(guard);
        wait_for(|| d.stats().completed == 1);
        d.shutdown();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(merge_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn record_block_queue_full_drops_streaming_epoch_and_falls_back_on_commit() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (b, calls, batch_calls, merge_calls) =
            backends_full(None, false, Some(Arc::clone(&gate)));
        let cfg = EpochProverConfig {
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 1,
                max_signatures_per_batch: 1_300,
            },
            ..enabled(1)
        };
        let mut d = EpochProverDaemon::start(&cfg, false, Some(b)).unwrap();
        let _gate_guard = GateGuard(Arc::clone(&gate));
        let root = B256::repeat_byte(0xa0);

        // Start 1 running batch on the blocked worker, then fill pending_batches to capacity.
        assert!(d.record_block(100, root, block_item(1, 73)).unwrap());
        wait_for(|| batch_calls.load(Ordering::SeqCst) == 1);
        for i in 2..=(MAX_PENDING_BATCH_JOBS as u64 + 1) {
            assert!(d.record_block(100, root, block_item(i, 73)).unwrap());
        }
        assert_eq!(d.pending_batch_len(), MAX_PENDING_BATCH_JOBS);

        // Next epoch's batch flush hits QueueFull: streaming state for epoch 101 must be dropped
        // and tombstoned so commit_epoch falls back to whole-epoch proving instead of stalling.
        assert_eq!(
            d.record_block(101, root, block_item(1, 73)),
            Err(EpochProverError::QueueFull)
        );
        assert_eq!(d.streaming_epoch_state(101), (0, 0, 0));
        // Subsequent blocks for the tombstoned epoch are ignored (no fresh partial accumulator).
        assert!(!d.record_block(101, root, block_item(2, 73)).unwrap());
        assert_eq!(d.streaming_epoch_state(101), (0, 0, 0));

        // Release workers and cancel filler epoch 100 so commit_epoch(101) runs immediately.
        assert!(d.on_peer_proof_accepted(100));
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();

        d.commit_epoch(job(101)).unwrap();
        wait_for(|| d.stats().completed == 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(merge_calls.load(Ordering::SeqCst), 0);
        let done = d.take_completed();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].epoch, 101);
        d.shutdown();
    }

    #[test]
    fn mid_epoch_batch_failure_tombstones_epoch_and_falls_back_to_whole_epoch() {
        let (b, calls, batch_calls, merge_calls) = backends_full(None, true, None);
        let cfg = EpochProverConfig {
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 2,
                max_signatures_per_batch: 1_300,
            },
            ..enabled(1)
        };
        let mut d = EpochProverDaemon::start(&cfg, false, Some(b)).unwrap();
        let root = B256::repeat_byte(0xa0);

        // Batch 0 panics mid-epoch, dropping and tombstoning epoch 55.
        assert!(!d.record_block(55, root, block_item(1, 73)).unwrap());
        assert!(d.record_block(55, root, block_item(2, 73)).unwrap());
        wait_for(|| d.stats().batches_failed == 1);
        assert_eq!(d.streaming_epoch_state(55), (0, 0, 0));

        // Subsequent blocks for epoch 55 must NOT create a new partial accumulator from batch 0.
        assert!(!d.record_block(55, root, block_item(3, 73)).unwrap());
        assert!(!d.record_block(55, root, block_item(4, 73)).unwrap());
        assert_eq!(d.streaming_epoch_state(55), (0, 0, 0));
        assert_eq!(batch_calls.load(Ordering::SeqCst), 1);

        // commit_epoch falls back cleanly to whole-epoch proving (not an incomplete suffix merge).
        d.commit_epoch(job(55)).unwrap();
        wait_for(|| d.stats().completed == 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(merge_calls.load(Ordering::SeqCst), 0);
        let done = d.take_completed();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].epoch, 55);
        d.shutdown();
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn builtin_option_b_daemon_starts_and_proves_without_external_registration() {
        let cfg = EpochProverConfig {
            enabled: true,
            threads: 1,
            backend: EpochProverBackendKind::OptionB,
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 2,
                max_signatures_per_batch: 1_300,
            },
        };
        assert_eq!(
            EpochProverBackendKind::parse("option-b"),
            Some(EpochProverBackendKind::OptionB)
        );
        assert_eq!(EpochProverBackendKind::OptionB.name(), "option-b");
        assert_eq!(
            validate_epoch_prover_startup(&cfg, true, false),
            Err(EpochProverStartError::MasternodeRole)
        );
        assert!(validate_epoch_prover_startup(&cfg, false, false).is_ok());

        use alloy_primitives::Address;
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes, Signer};
        use xone_consensus::v2::hybrid::ML_DSA_65;
        use xone_consensus::v2::pq_epoch_prover::{
            compute_headers_root, epoch_attestation_digest, supermajority_quorum,
            EpochQuorumAttestation,
        };
        use xone_consensus::v2::pq_keys_root::{pq_keys_root, prove_inclusion, ActiveKeyLeaf};

        let mut pairs = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = i + 1;
            seed[31] = 0x33;
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            let mut addr = [0u8; 20];
            addr[19] = i + 1;
            pairs.push((
                ActiveKeyLeaf {
                    candidate: Address::from(addr),
                    scheme_id: ML_DSA_65,
                    active_pk: pk.into_bytes().to_vec(),
                },
                sk,
            ));
        }
        let leaves: Vec<ActiveKeyLeaf> = pairs.iter().map(|(l, _)| l.clone()).collect();
        let root = pq_keys_root(&leaves).unwrap();
        let last_block_hash = B256::repeat_byte(0x91);
        let headers_root = compute_headers_root(&[B256::repeat_byte(0x90), last_block_hash]);
        let sidecar_commitment = B256::repeat_byte(0xcd);
        let quorum_threshold = supermajority_quorum(4);
        let digest = epoch_attestation_digest(
            9,
            last_block_hash,
            headers_root,
            root,
            B256::ZERO,
            sidecar_commitment,
            60,
        );
        let mut attestations = Vec::new();
        for (leaf, sk) in pairs.iter().take(usize::from(quorum_threshold)) {
            let (_, key_proof) = prove_inclusion(&leaves, leaf.candidate).unwrap();
            let sig = sk
                .try_sign_with_seed(&[0u8; 32], digest.as_slice(), &[])
                .unwrap()
                .to_vec();
            attestations.push(EpochQuorumAttestation {
                leaf: leaf.clone(),
                key_proof,
                signature: sig,
            });
        }
        let input = EpochProofInput {
            epoch: 9,
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment,
            quorum_cert_count: 60,
            quorum_threshold,
            attestations,
            v06_public_inputs: None,
        };

        let mut d = EpochProverDaemon::start(&cfg, false, None).unwrap();
        for n in 1..=5u64 {
            d.record_block(9, root, block_item(n, 73)).unwrap();
        }
        d.commit_epoch(input.clone()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let proof = loop {
            if let Some(p) = d.take_completed().into_iter().next() {
                break p;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for OptionB proof"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(proof.epoch, 9);
        assert!(OptionBEpochProofVerifier.verify(&proof, &input));
        assert_eq!(d.stats().batches_completed, 3);
        assert_eq!(d.stats().merges_completed, 1);
        let unannounced = d.take_unannounced();
        assert_eq!(unannounced.len(), 1);
        assert_eq!(unannounced[0].last_block_hash, last_block_hash);
        assert_eq!(unannounced[0].headers_root, headers_root);
        let snap = epoch_prover_metrics_snapshot();
        assert!(snap.completed >= 1);
        assert!(snap.batches_completed >= 3);
        assert!(snap.merges_completed >= 1);
        assert!(snap.last_proof_bytes > 0);
        d.shutdown();
    }
}
