//! Node side of the PQ consensus p2p messages (XDPoS PQ Consensus design paper v0.5, sections 5.7
//! and 5.8): routes 0xe5 sidecars and 0xe6..=0xe8 epoch proofs from peer sessions into
//! [`xone_net::pq_gossip::PqGossip`], sends its answers, and disconnects a peer that served a proof
//! failing relay step 3 or 4.
//!
//! Built only with the `pq-devnet` feature and used only on a `pq_devnet` chain spec. The messages
//! are accepted only on sessions that negotiated the PQ devnet eth version, and only once the head
//! reaches the chain's `pqConsensusBlock`.
//!
//! Epoch proofs (`0xe6..=0xe8`) use [`NodeEpochView`] (committed per-epoch `last_block_hash`,
//! `headers_root`, `pq_keys_root`, and `min_quorum`) and [`OptionBWireProofVerifier`], which
//! delegates cryptographic verification to
//! [`xone_consensus::v2::pq_epoch_prover::OptionBEpochProofVerifier::verify_wire_proof`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use super::pq_stark_lib::verify_stark_payload;
use alloy_primitives::{Bytes, B256};
use xone_consensus::v2::pq_epoch_prover::{EpochProofEnvelope, OptionBEpochProofVerifier};
use xone_consensus::v2::pq_epoch_stark::StarkExpected;
use xone_net::pq_epoch_proof::{
    EpochChainView, EpochProof, EpochProofCheck, EpochProofMessage, RelayCheck,
    CIRCUIT_VERSION_STARK, CIRCUIT_VERSION_V06, EPOCH_PROOF, GET_EPOCH_PROOF, NEW_EPOCH_PROOF,
};
use xone_net::pq_gossip::PqGossip;
use xone_net::pq_sidecar::{
    BlockEpochProof, ConsensusSidecarPayload, EpochProofInclusionIndex, PqVerifiedSigCache,
    DEFAULT_SIDECAR_RETENTION_EPOCHS,
};
use xone_net::rlpx::PeerId;
use xone_primitives::{ExtraFieldsV3, Header};

/// Maximum committed epochs kept in [`NodeEpochView`].
pub const MAX_TRACKED_COMMITTED_EPOCHS: usize = 128;

/// Process-wide sidecar store and P0 registration gauges for `/metrics`. Each word packs the
/// value in its low 63 bits and a "sampled" flag in bit 63, so a scrape reads one consistent word.
static SIDECAR_ENTRIES: AtomicU64 = AtomicU64::new(0);
static SIDECAR_BYTES: AtomicU64 = AtomicU64::new(0);
static SIDECAR_UNPROVEN_EPOCHS: AtomicU64 = AtomicU64::new(0);
static P0_REGISTERED_CANDIDATES: AtomicU64 = AtomicU64::new(0);
static P0_TOTAL_CANDIDATES: AtomicU64 = AtomicU64::new(0);
static P0_REGISTERED_STAKE_BPS: AtomicU64 = AtomicU64::new(0);
static SIDECAR_PEER_BYTES: AtomicU64 = AtomicU64::new(0);
static SIDECAR_DISK_ENTRIES: AtomicU64 = AtomicU64::new(0);
static SIDECAR_DISK_BYTES: AtomicU64 = AtomicU64::new(0);
static SIDECAR_EVICTIONS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// Sidecar availability: fetch timeouts, retries, withheld blocks, withholding points, parked blocks.
static SIDECAR_AVAIL: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
const SAMPLED: u64 = 1 << 63;

fn pack(v: u64) -> u64 {
    (v & !SAMPLED) | SAMPLED
}

fn unpack(v: u64) -> Option<u64> {
    (v & SAMPLED != 0).then_some(v & !SAMPLED)
}

/// Sidecar store gauges: `(entries, bytes, unproven epochs)`, or `None` before the first sample.
pub fn sidecar_store_gauges() -> Option<(u64, u64, u64)> {
    Some((
        unpack(SIDECAR_ENTRIES.load(Ordering::Relaxed))?,
        unpack(SIDECAR_BYTES.load(Ordering::Relaxed))?,
        unpack(SIDECAR_UNPROVEN_EPOCHS.load(Ordering::Relaxed))?,
    ))
}

pub fn sidecar_disk_gauges() -> Option<(u64, u64)> {
    Some((
        unpack(SIDECAR_DISK_ENTRIES.load(Ordering::Relaxed))?,
        unpack(SIDECAR_DISK_BYTES.load(Ordering::Relaxed))?,
    ))
}

/// Sidecar store budget series: bytes charged to peers (unsettled chunks) and evictions by
/// [`xone_net::pq_sidecar::SIDECAR_EVICTION_REASONS`], or `None` before the first sample.
pub fn sidecar_budget_gauges() -> Option<(u64, [u64; 3])> {
    let peer_bytes = unpack(SIDECAR_PEER_BYTES.load(Ordering::Relaxed))?;
    let mut ev = [0; 3];
    for (e, a) in ev.iter_mut().zip(&SIDECAR_EVICTIONS) {
        *e = unpack(a.load(Ordering::Relaxed))?;
    }
    Some((peer_bytes, ev))
}

/// Record the sidecar availability counts and the blocks parked for want of their sidecar.
pub fn record_sidecar_availability(s: xone_net::pq_sidecar_avail::AvailStats, parked: usize) {
    let parked = u64::try_from(parked).unwrap_or(u64::MAX);
    let values = [
        s.fetch_timeouts,
        s.retries,
        s.withheld,
        s.withhold_penalties,
        parked,
    ];
    for (a, v) in SIDECAR_AVAIL.iter().zip(values) {
        a.store(pack(v), Ordering::Relaxed);
    }
}

/// Sidecar availability series as recorded by [`record_sidecar_availability`]: fetch timeouts,
/// retries, withheld blocks, withholding points, parked blocks; `None` before the first sample.
pub fn sidecar_availability_gauges() -> Option<[u64; 5]> {
    let mut out = [0; 5];
    for (o, a) in out.iter_mut().zip(&SIDECAR_AVAIL) {
        *o = unpack(a.load(Ordering::Relaxed))?;
    }
    Some(out)
}

/// P0 registration gauges: `(registered candidates, total candidates, registered stake bps)`, or
/// `None` before the first sample.
pub fn p0_registration_gauges() -> Option<(u64, u64, u64)> {
    Some((
        unpack(P0_REGISTERED_CANDIDATES.load(Ordering::Relaxed))?,
        unpack(P0_TOTAL_CANDIDATES.load(Ordering::Relaxed))?,
        unpack(P0_REGISTERED_STAKE_BPS.load(Ordering::Relaxed))?,
    ))
}

/// Record the P0 stake-weighted registration snapshot read from `0x88` and `PQRegistry`.
pub fn record_p0_registration(registered: u64, total: u64, registered_stake_bps: u64) {
    P0_REGISTERED_CANDIDATES.store(pack(registered), Ordering::Relaxed);
    P0_TOTAL_CANDIDATES.store(pack(total), Ordering::Relaxed);
    P0_REGISTERED_STAKE_BPS.store(pack(registered_stake_bps.min(10_000)), Ordering::Relaxed);
}

/// Process-wide counters for `0xe6..=0xe8` epoch proof verification outcomes.
static EPOCH_PROOFS_VERIFIED: AtomicU64 = AtomicU64::new(0);
static EPOCH_PROOFS_REJECTED: AtomicU64 = AtomicU64::new(0);

pub const EPOCH_PROOF_SENT_KINDS: [&str; 3] = ["announcement", "request", "answer"];
pub const EPOCH_PROOF_DROP_REASONS: [&str; 9] = [
    "queue",
    "syncing",
    "session",
    "malformed",
    "size_or_version",
    "unrecorded_epoch",
    "not_needed",
    "roots",
    "unusable_answer",
];
static EPOCH_PROOFS_SENT: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static EPOCH_PROOFS_DROPPED: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];

pub fn epoch_proof_message_counts() -> ([u64; 3], [u64; 9]) {
    (
        std::array::from_fn(|i| EPOCH_PROOFS_SENT[i].load(Ordering::Relaxed)),
        std::array::from_fn(|i| EPOCH_PROOFS_DROPPED[i].load(Ordering::Relaxed)),
    )
}

fn count_epoch_proof_drop(reason: &str) {
    let at = EPOCH_PROOF_DROP_REASONS.iter().position(|r| *r == reason);
    if let Some(n) = at.and_then(|i| EPOCH_PROOFS_DROPPED.get(i)) {
        n.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn count_epoch_proof_send(code: u64, sent: bool) {
    let kind = match code {
        NEW_EPOCH_PROOF => 0,
        GET_EPOCH_PROOF => 1,
        EPOCH_PROOF => 2,
        _ => return,
    };
    if !sent {
        count_epoch_proof_drop("queue");
    } else if let Some(n) = EPOCH_PROOFS_SENT.get(kind) {
        n.fetch_add(1, Ordering::Relaxed);
    }
}

fn epoch_proof_drop_reason(
    out: &xone_net::pq_gossip::GossipOutcome,
    code: u64,
    body: &[u8],
    view: &NodeEpochView,
) -> Option<&'static str> {
    if code == xone_net::pq_sidecar::SIDECAR_CODE {
        return None;
    }
    if out.ignored.is_some() {
        return Some("session");
    }
    let r = out.proof.as_ref()?;
    if r.malformed {
        return Some("malformed");
    }
    match r.rejected {
        Some(RelayCheck::SizeOrCircuit) => Some("size_or_version"),
        Some(RelayCheck::NotNeeded) => match EpochProofMessage::decode(code, body) {
            Ok(EpochProofMessage::New(n)) if view.get(n.epoch).is_none() => {
                Some("unrecorded_epoch")
            }
            _ => Some("not_needed"),
        },
        Some(RelayCheck::RootsMismatch) => Some("roots"),
        Some(RelayCheck::InvalidProof) => None,
        None => (code == EPOCH_PROOF && r.accepted.is_none()).then_some("unusable_answer"),
    }
}

/// Snapshot of epoch-proof relay verification counters `(verified, rejected)`.
pub fn epoch_proof_relay_counts() -> (u64, u64) {
    (
        EPOCH_PROOFS_VERIFIED.load(Ordering::Relaxed),
        EPOCH_PROOFS_REJECTED.load(Ordering::Relaxed),
    )
}

/// Committed local chain roots and minimum quorum threshold for one completed epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochRoots {
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub min_quorum: u16,
    /// WP v0.6 section 5.3 `public_inputs_hash` the node computed for the epoch from its own
    /// headers (per-block signer bitmaps) and key root. `Some` from the `pqV06SidecarBlock` row on:
    /// proofs of the epoch must be `CIRCUIT_VERSION_V06` and bound to it. `None` keeps v0.5.
    pub public_inputs_hash: Option<B256>,
    /// The epoch's first block is at or past the `pqStarkEpochBlock` row: its proof is the v1 STARK
    /// (circuit version 3), not the interim quorum attestation. Needs `public_inputs_hash`.
    pub stark: bool,
}

impl EpochRoots {
    /// The wire circuit version of this epoch's proof; `fallback` when it has no v0.6 inputs.
    pub fn circuit_version(&self, fallback: u16) -> u16 {
        match (self.stark, self.public_inputs_hash) {
            (true, Some(_)) => CIRCUIT_VERSION_STARK,
            (_, Some(_)) => CIRCUIT_VERSION_V06,
            _ => fallback,
        }
    }

    /// Cryptographic check of Option B proof bytes against these locally computed roots: the v0.6
    /// public-inputs digest when the epoch is past the activation row, the v0.5 digest before it.
    pub fn verify_option_b(&self, epoch: u64, proof_bytes: &[u8]) -> bool {
        if self.stark {
            // From the row on, only the STARK proof counts, through the registered C ABI library.
            return self.public_inputs_hash.is_some_and(|h| {
                verify_stark_payload(
                    &StarkExpected {
                        epoch,
                        last_block_hash: self.last_block_hash,
                        headers_root: self.headers_root,
                        pq_keys_root: self.pq_keys_root,
                        min_quorum: self.min_quorum,
                        public_inputs_hash: h,
                    },
                    proof_bytes,
                )
            });
        }
        let v = OptionBEpochProofVerifier;
        match self.public_inputs_hash {
            Some(h) => v.verify_wire_proof_v06(
                epoch,
                self.last_block_hash,
                self.headers_root,
                self.pq_keys_root,
                self.min_quorum,
                proof_bytes,
                h,
            ),
            None => v.verify_wire_proof(
                epoch,
                self.last_block_hash,
                self.headers_root,
                self.pq_keys_root,
                self.min_quorum,
                proof_bytes,
            ),
        }
    }

    /// Cryptographic check of an Option B proof carried in a `BlockBody.epoch_proof`.
    ///
    /// Verifies against the WP v0.6 public-inputs digest when `public_inputs_hash` is active, and
    /// falls back to the v0.5 Option B digest against the same committed epoch roots so blocks
    /// sealed before the v0.6 public-inputs upgrade remain importable during rolling upgrades and
    /// historical sync. Wire gossip (`0xe8`) continues to enforce strict v0.6 binding via
    /// [`Self::verify_option_b`].
    pub fn verify_body_option_b(&self, epoch: u64, proof_bytes: &[u8]) -> bool {
        if self.verify_option_b(epoch, proof_bytes) {
            return true;
        }
        if self.public_inputs_hash.is_some() && !self.stark {
            return OptionBEpochProofVerifier.verify_wire_proof(
                epoch,
                self.last_block_hash,
                self.headers_root,
                self.pq_keys_root,
                self.min_quorum,
                proof_bytes,
            );
        }
        false
    }
}

/// Node-side committed-epoch view backing v0.5 section 5.8 relay checks 1..=3.
#[derive(Clone, Debug)]
pub struct NodeEpochView {
    pub circuit_version: u16,
    committed: BTreeMap<u64, EpochRoots>,
    on_chain: BTreeSet<u64>,
}

impl Default for NodeEpochView {
    fn default() -> Self {
        Self::new(1)
    }
}

impl NodeEpochView {
    pub fn new(circuit_version: u16) -> Self {
        Self {
            circuit_version,
            committed: BTreeMap::new(),
            on_chain: BTreeSet::new(),
        }
    }

    /// Record committed roots for a finished epoch. Ignores zero roots or zero quorum.
    pub fn record_committed_epoch(&mut self, epoch: u64, roots: EpochRoots) -> bool {
        if roots.last_block_hash.is_zero()
            || roots.headers_root.is_zero()
            || roots.pq_keys_root.is_zero()
            || roots.min_quorum == 0
            || roots.public_inputs_hash.is_some_and(|h| h.is_zero())
        {
            return false;
        }
        self.committed.insert(epoch, roots);
        while self.committed.len() > MAX_TRACKED_COMMITTED_EPOCHS {
            let Some(oldest) = self.committed.keys().next().copied() else {
                break;
            };
            self.committed.remove(&oldest);
            self.on_chain.remove(&oldest);
        }
        true
    }

    /// Mark an epoch as already having a committed proof on chain.
    pub fn mark_proof_on_chain(&mut self, epoch: u64) {
        self.on_chain.insert(epoch);
    }

    /// Forget committed roots and on-chain markers for `epoch >= from_epoch` (reorg).
    pub fn forget_from_epoch(&mut self, from_epoch: u64) {
        let _ = self.committed.split_off(&from_epoch);
        let _ = self.on_chain.split_off(&from_epoch);
    }

    /// Read the committed roots of `epoch`, if tracked.
    pub fn get(&self, epoch: u64) -> Option<EpochRoots> {
        self.committed.get(&epoch).copied()
    }
}

struct BlockLookupView<'a, F> {
    view: &'a NodeEpochView,
    knows_block: F,
}

impl<F: Fn(B256) -> bool> EpochChainView for BlockLookupView<'_, F> {
    fn active_circuit_version(&self, epoch: u64) -> u16 {
        match self.view.get(epoch) {
            Some(r) => r.circuit_version(self.view.circuit_version),
            None => self.view.circuit_version,
        }
    }

    fn epoch_committed(&self, epoch: u64) -> bool {
        self.view.committed.contains_key(&epoch)
    }

    fn proof_on_chain(&self, epoch: u64) -> bool {
        self.view.on_chain.contains(&epoch)
    }

    fn epoch_roots(&self, epoch: u64) -> Option<(B256, B256, B256)> {
        self.view
            .committed
            .get(&epoch)
            .map(|r| (r.last_block_hash, r.headers_root, r.pq_keys_root))
    }

    fn knows_block(&self, block_hash: B256) -> bool {
        (self.knows_block)(block_hash)
    }
}

/// Cryptographic verifier for `0xe8` wire epoch proofs backed by [`OptionBEpochProofVerifier`].
pub struct OptionBWireProofVerifier<'a> {
    view: &'a NodeEpochView,
}

impl<'a> OptionBWireProofVerifier<'a> {
    pub fn new(view: &'a NodeEpochView) -> Self {
        Self { view }
    }
}

impl EpochProofCheck for OptionBWireProofVerifier<'_> {
    fn verify(&self, proof: &EpochProof) -> bool {
        let Some(roots) = self.view.get(proof.epoch) else {
            EPOCH_PROOFS_REJECTED.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        // The relay checks already matched the wire roots to `roots`; the wire commitment must
        // also be the one this node computed (none before the v0.6 row).
        let ok = proof.public_inputs_hash == roots.public_inputs_hash
            && roots.verify_option_b(proof.epoch, proof.proof.as_ref());
        if ok {
            EPOCH_PROOFS_VERIFIED.fetch_add(1, Ordering::Relaxed);
        } else {
            EPOCH_PROOFS_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }
}

/// Convert a locally produced [`EpochProofEnvelope`] into the v0.5 section 5.8 wire [`EpochProof`].
pub fn envelope_to_wire_proof(
    envelope: &EpochProofEnvelope,
    last_block_hash: B256,
    headers_root: B256,
    circuit_version: u16,
) -> EpochProof {
    EpochProof {
        epoch: envelope.epoch,
        circuit_version,
        last_block_hash,
        headers_root,
        pq_keys_root: envelope.pq_keys_root,
        public_inputs_hash: None,
        proof: Bytes::copy_from_slice(&envelope.proof_bytes),
    }
}

/// Convert a locally produced [`EpochProofEnvelope`] into a wire [`EpochProof`] for
/// `circuit_version`, carrying the WP v0.6 public-inputs commitment when required.
///
/// Fails closed (`None`) unless the version and commitment agree: `CIRCUIT_VERSION_V06` requires
/// `Some(h)` with non-zero `h`, and any other version requires `None`. This keeps a v0.6 proof
/// from being built with a missing or zero `public_inputs_hash`, which wire decoding rejects.
pub fn envelope_to_wire_proof_checked(
    envelope: &EpochProofEnvelope,
    last_block_hash: B256,
    headers_root: B256,
    circuit_version: u16,
    public_inputs_hash: Option<B256>,
) -> Option<EpochProof> {
    match (circuit_version, public_inputs_hash) {
        (CIRCUIT_VERSION_V06 | CIRCUIT_VERSION_STARK, Some(h)) if !h.is_zero() => {}
        (CIRCUIT_VERSION_V06 | CIRCUIT_VERSION_STARK, _) => return None,
        (_, None) => {}
        (_, Some(_)) => return None,
    }
    Some(EpochProof {
        epoch: envelope.epoch,
        circuit_version,
        last_block_hash,
        headers_root,
        pq_keys_root: envelope.pq_keys_root,
        public_inputs_hash,
        proof: Bytes::copy_from_slice(&envelope.proof_bytes),
    })
}

/// What the follower must do after one PQ message.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PqActions {
    pub send: Vec<(PeerId, u64, Vec<u8>)>,
    pub disconnect: Vec<PeerId>,
    /// Epoch of a peer proof accepted into the pool (caller cancels any local proving job for it).
    pub accepted_proof_epoch: Option<u64>,
}

/// What the follower must do after one announce-and-fetch vote gossip message (0xe9 or 0xeb).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct VoteGossipActions {
    pub send: Vec<(PeerId, u64, Vec<u8>)>,
    /// A fetched full vote or timeout `(code, body)` for the consensus verifier.
    pub deliver: Option<(u64, Vec<u8>)>,
    /// The sender's offence: `Invalid` when the message was malformed or the body did not match
    /// its digest or decode as its BFT code, `Useless` for a body nobody asked it for.
    pub offence: Option<xone_primitives::limits::Offence>,
}

/// Shared WP v0.6 coordinator held on `Core` so `producer.rs` and `chain.rs` share the
/// verified-signature cache, on-chain proof inclusion index, verified pooled proofs, and locally
/// assembled `ConsensusSidecarPayload` queue.
/// Maximum number of recent Extra v3 block QC signature lookups cached in memory by
/// `V06Coordinator` to avoid repeated disk reads on BFT ticks.
const MAX_CACHED_QC_SIGS: usize = 64;

#[derive(Debug)]
pub struct V06Coordinator {
    sig_cache: Arc<PqVerifiedSigCache>,
    inclusion_index: std::sync::Mutex<EpochProofInclusionIndex>,
    pooled_proofs: std::sync::RwLock<BTreeMap<u64, Bytes>>,
    pending_sidecars: std::sync::Mutex<Vec<(u64, ConsensusSidecarPayload)>>,
    pending_reorg_fork: std::sync::Mutex<Option<u64>>,
    reorged_proofs: std::sync::Mutex<BTreeMap<u64, Bytes>>,
    settled_qc_sigs: std::sync::Mutex<std::collections::VecDeque<(B256, Option<Vec<Bytes>>)>>,
}

impl Default for V06Coordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl V06Coordinator {
    pub fn new() -> Self {
        Self {
            sig_cache: Arc::new(PqVerifiedSigCache::default()),
            inclusion_index: std::sync::Mutex::new(EpochProofInclusionIndex::new(
                DEFAULT_SIDECAR_RETENTION_EPOCHS,
            )),
            pooled_proofs: std::sync::RwLock::new(BTreeMap::new()),
            pending_sidecars: std::sync::Mutex::new(Vec::new()),
            pending_reorg_fork: std::sync::Mutex::new(None),
            reorged_proofs: std::sync::Mutex::new(BTreeMap::new()),
            settled_qc_sigs: std::sync::Mutex::new(std::collections::VecDeque::new()),
        }
    }

    pub fn sig_cache(&self) -> &Arc<PqVerifiedSigCache> {
        &self.sig_cache
    }

    /// Record a verified epoch proof available in the local pool for proposer block-body inclusion.
    pub fn note_verified_proof(&self, epoch: u64, proof_bytes: Bytes) {
        let mut pool = self
            .pooled_proofs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pool.insert(epoch, proof_bytes);
        while pool.len() > MAX_TRACKED_COMMITTED_EPOCHS {
            let Some(oldest) = pool.keys().next().copied() else {
                break;
            };
            pool.remove(&oldest);
        }
    }

    /// Select at most one oldest unproven epoch (< `current_epoch`) for `BlockBody.epoch_proof`.
    pub fn select_oldest_unproven_proof(&self, current_epoch: u64) -> Option<BlockEpochProof> {
        let pool = self
            .pooled_proofs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = self
            .inclusion_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let target = idx.select_oldest_unproven_epoch(pool.keys().copied(), current_epoch)?;
        let proof_bytes = pool.get(&target)?.clone();
        Some(BlockEpochProof {
            epoch: target,
            proof_bytes,
        })
    }

    /// Record that `epoch`'s proof was committed on-chain in `block_number` and drop it from the
    /// proposer's pending proof pool.
    pub fn record_committed_proof(&self, epoch: u64, block_number: u64, proof_hash: B256) {
        self.pooled_proofs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&epoch);
        self.inclusion_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_committed_proof(epoch, block_number, proof_hash);
    }

    /// Look up the committed block number and proof hash for `epoch`.
    pub fn committed_proof(&self, epoch: u64) -> Option<(u64, B256)> {
        self.inclusion_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .committed_proof(epoch)
    }

    /// Invalidate proof-inclusion records committed above `fork_block` after a chain reorg
    /// and record the fork point so the follower's `NodePqGossip::on_reorg_v06` also syncs.
    pub fn reorg_above(&self, fork_block: u64) -> Vec<u64> {
        let mut pending = self
            .pending_reorg_fork
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *pending = Some(pending.map_or(fork_block, |cur| cur.min(fork_block)));
        drop(pending);
        self.inclusion_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reorg_above(fork_block)
    }

    /// Take the lowest pending reorg fork block for `NodePqGossip::on_reorg_v06`.
    pub fn take_reorg_fork(&self) -> Option<u64> {
        self.pending_reorg_fork
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub fn set_aside_proofs(&self, proofs: impl IntoIterator<Item = (u64, Bytes)>) {
        let mut kept = self
            .reorged_proofs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.extend(proofs);
        while kept.len() > MAX_TRACKED_COMMITTED_EPOCHS {
            kept.pop_first();
        }
    }

    pub fn set_aside_pooled_above(&self, fork_block: u64, epoch_len: u64) {
        let from_epoch = fork_block.saturating_add(1) / epoch_len.max(1);
        let pooled = self
            .pooled_proofs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .split_off(&from_epoch);
        self.set_aside_proofs(pooled);
    }

    pub fn take_reorged_proofs(&self) -> BTreeMap<u64, Bytes> {
        std::mem::take(
            &mut *self
                .reorged_proofs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Queue a locally assembled WP v0.6 `ConsensusSidecarPayload` for `0xe5` broadcast.
    pub fn push_local_sidecar(&self, epoch: u64, sidecar: ConsensusSidecarPayload) {
        self.record_settled_qc_sigs(sidecar.block_hash, sidecar.qc_sigs.clone());
        let mut q = self
            .pending_sidecars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() >= 64 {
            q.remove(0);
        }
        q.push((epoch, sidecar));
    }

    /// Cache verified QC signatures from a settled WP v0.6 consensus sidecar for `block_hash`.
    pub fn record_settled_qc_sigs(&self, block_hash: B256, qc_sigs: Vec<Bytes>) {
        self.cache_qc_sigs(block_hash, Some(qc_sigs));
    }

    /// Look up verified QC signatures carried by `header`'s WP v0.6 consensus sidecar: first from
    /// the bounded in-memory settled cache, and on a miss from `<datadir>/pq-sidecars` on disk
    /// (verifying the payload against `header` and `extra` before caching).
    pub fn qc_sigs_for_header(
        &self,
        datadir: &std::path::Path,
        epoch: u64,
        header: &xone_primitives::Header,
        extra: &xone_primitives::ExtraFieldsV3,
        block_hash: B256,
    ) -> Option<Vec<Bytes>> {
        {
            let cache = self
                .settled_qc_sigs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, sigs)) = cache.iter().find(|(h, _)| *h == block_hash) {
                return sigs.clone();
            }
        }
        let dir = datadir.join("pq-sidecars");
        let sigs = xone_net::pq_sidecar::read_persisted_sidecar(&dir, epoch, block_hash)
            .and_then(|raw| ConsensusSidecarPayload::decode(&raw).ok())
            .filter(|p| {
                let stage = match p.ecdsa {
                    Some(_) => xone_net::pq_sidecar::SidecarStage::P1Hybrid,
                    None => xone_net::pq_sidecar::SidecarStage::P2PqOnly,
                };
                p.verify_against_header_for_stage(header, extra, stage)
                    .is_ok()
            })
            .map(|p| p.qc_sigs);
        self.cache_qc_sigs(block_hash, sigs.clone());
        sigs
    }

    fn cache_qc_sigs(&self, block_hash: B256, sigs: Option<Vec<Bytes>>) {
        let mut cache = self
            .settled_qc_sigs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|(h, _)| *h != block_hash);
        if cache.len() >= MAX_CACHED_QC_SIGS {
            cache.pop_front();
        }
        cache.push_back((block_hash, sigs));
    }

    /// Clear cached QC signatures (simulates a cold process restart in tests).
    #[cfg(test)]
    pub fn clear_qc_sigs_cache(&self) {
        self.settled_qc_sigs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Drain queued local `ConsensusSidecarPayload` entries for `0xe5` origination.
    pub fn drain_local_sidecars(&self) -> Vec<(u64, ConsensusSidecarPayload)> {
        let mut q = self
            .pending_sidecars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *q)
    }
}

/// PQ gossip of the follower.
pub struct NodePqGossip {
    gossip: PqGossip,
    /// First block of the PQ consensus fork; `u64::MAX` when the chain has none.
    fork_block: u64,
    epoch_len: u64,
    epoch: u64,
    /// When `true`, the node is syncing historical blocks and suppresses `0xe6..=0xe8`
    /// epoch-proof gossip fetches and announcements (WP v0.6 section 5.8).
    syncing: bool,
    caught_up: bool,
    view: NodeEpochView,
    /// WP v0.6 on-chain epoch-proof inclusion index driving K = 10 proof-gated sidecar pruning.
    inclusion_index: EpochProofInclusionIndex,
    /// Shared WP v0.6 verified-signature cache reused across vote gossip and sidecar QC verify.
    sig_cache: Arc<PqVerifiedSigCache>,
    /// Optional local epoch prover daemon cancelled immediately on valid `0xe8` peer proofs.
    epoch_prover: Option<std::sync::Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    /// Verified ephemeral TC commitments `(round, tc_hash)` kept without retaining TC signatures.
    verified_tc_hashes: std::collections::BTreeSet<(u64, B256)>,
    retained_head: Option<B256>,
    /// Blocks a proven epoch's sidecars outlive the finality of its proof, so a lagging peer can still fetch them.
    retain_blocks: u64,
    /// First block of the WP v0.6 sidecar fork; `u64::MAX` when the chain has none.
    v06_block: u64,
    seen_head: Option<SeenHead>,
    /// Canonical hashes observed at each block number, for reorg detection.
    canonical_seen: BTreeMap<u64, B256>,
    /// Highest canonical block already scanned for a committed `EpochProof`.
    proof_scan_cursor: Option<u64>,
    /// Set when a reorg rewound `proof_scan_cursor` to the start of the reorged epoch; the next
    /// scan then runs from the rewound cursor without the `MAX_PROOF_SCAN_BLOCKS` floor.
    proof_scan_rewound: bool,
    /// `header.epoch_proof_hash` -> proved epoch, for proofs this node verified or produced.
    known_proof_hashes: BTreeMap<B256, u64>,
    /// Canonical block -> committed `header.epoch_proof_hash` whose proof this node had not seen
    /// when the block was scanned; resolved once that proof is verified or produced.
    pending_committed_proofs: BTreeMap<u64, B256>,
}

/// Canonical block hashes remembered for reorg detection (bounded).
pub const MAX_TRACKED_CANONICAL_BLOCKS: usize = 16 * 1024;
/// Canonical blocks scanned per head advance when looking for committed epoch proofs (bounded).
pub const MAX_PROOF_SCAN_BLOCKS: u64 = 4 * 1024;

/// Canonical-chain position last observed by PQ gossip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SeenHead {
    number: u64,
    hash: B256,
}

impl std::fmt::Debug for NodePqGossip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodePqGossip")
            .field("gossip", &self.gossip)
            .field("fork_block", &self.fork_block)
            .field("epoch_len", &self.epoch_len)
            .field("epoch", &self.epoch)
            .field("view", &self.view)
            .field("has_epoch_prover", &self.epoch_prover.is_some())
            .finish()
    }
}

impl NodePqGossip {
    pub fn new(fork_block: u64, epoch_len: u64) -> Self {
        Self::new_with_archive(fork_block, epoch_len, false)
    }

    /// Construct node PQ gossip with optional archive-mode sidecar retention (WP v0.6 section 5.2).
    pub fn new_with_archive(fork_block: u64, epoch_len: u64, archive: bool) -> Self {
        let mut gossip = PqGossip::new();
        gossip.set_archive(archive);
        Self {
            gossip,
            fork_block,
            epoch_len: epoch_len.max(1),
            epoch: 0,
            syncing: false,
            caught_up: false,
            view: NodeEpochView::new(1),
            inclusion_index: EpochProofInclusionIndex::new(DEFAULT_SIDECAR_RETENTION_EPOCHS),
            sig_cache: Arc::new(PqVerifiedSigCache::default()),
            epoch_prover: None,
            verified_tc_hashes: std::collections::BTreeSet::new(),
            retained_head: None,
            retain_blocks: 0,
            v06_block: u64::MAX,
            seen_head: None,
            canonical_seen: BTreeMap::new(),
            proof_scan_cursor: None,
            proof_scan_rewound: false,
            known_proof_hashes: BTreeMap::new(),
            pending_committed_proofs: BTreeMap::new(),
        }
    }

    pub fn with_sig_cache(mut self, sig_cache: Arc<PqVerifiedSigCache>) -> Self {
        self.sig_cache = sig_cache;
        self
    }

    /// Keep the sidecars of a proven epoch for `blocks` more blocks after its proof is final
    /// (`--pq.sidecar.retain-blocks`).
    pub fn with_retain_blocks(mut self, blocks: u64) -> Self {
        self.retain_blocks = blocks;
        // the epoch-switch prune keeps the same window (5150 lost epochs 849-878 without it)
        self.gossip
            .sidecars_mut()
            .set_retain_epochs(blocks.div_ceil(self.epoch_len));
        self
    }

    pub fn inclusion_index(&self) -> &EpochProofInclusionIndex {
        &self.inclusion_index
    }

    pub fn inclusion_index_mut(&mut self) -> &mut EpochProofInclusionIndex {
        &mut self.inclusion_index
    }

    pub fn sig_cache(&self) -> &Arc<PqVerifiedSigCache> {
        &self.sig_cache
    }

    /// Select at most one oldest unproven epoch (< `current_epoch`) from the verified proof pool
    /// for inclusion in a WP v0.6 `BlockBody.epoch_proof`.
    pub fn select_next_body_epoch_proof(&self, current_epoch: u64) -> Option<BlockEpochProof> {
        let available: Vec<u64> = self
            .view
            .committed
            .keys()
            .copied()
            .filter(|&e| self.gossip.proofs().pooled(e).is_some())
            .collect();
        let target = self
            .inclusion_index
            .select_oldest_unproven_epoch(available, current_epoch)?;
        let proof = self.gossip.proofs().pooled(target)?;
        Some(BlockEpochProof {
            epoch: target,
            proof_bytes: proof.proof.clone(),
        })
    }

    /// Verify a `BlockBody.epoch_proof` received on import.
    ///
    /// Returns `Ok(true)` when the exact `proof_hash` is already verified in the local proof pool
    /// (skipping redundant cryptographic verification), `Ok(false)` when freshly verified against
    /// committed epoch roots, or `Err` if verification fails.
    pub fn verify_or_skip_body_epoch_proof(
        &self,
        proof: &BlockEpochProof,
    ) -> Result<bool, &'static str> {
        let expected_hash = proof.proof_hash();
        if let Some(pooled) = self.gossip.proofs().pooled(proof.epoch) {
            if alloy_primitives::keccak256(&pooled.proof) == expected_hash {
                return Ok(true);
            }
        }
        let Some(roots) = self.view.get(proof.epoch) else {
            return Err(rejected(
                proof,
                "no committed epoch roots for block body epoch proof",
            ));
        };
        let ok = roots.verify_body_option_b(proof.epoch, &proof.proof_bytes);
        if ok {
            EPOCH_PROOFS_VERIFIED.fetch_add(1, Ordering::Relaxed);
            Ok(false)
        } else {
            EPOCH_PROOFS_REJECTED.fetch_add(1, Ordering::Relaxed);
            Err(rejected(
                proof,
                "block body epoch proof failed cryptographic verification",
            ))
        }
    }

    pub fn wire_proof(&self, epoch: u64, proof: Bytes) -> Option<EpochProof> {
        let roots = self.view.get(epoch)?;
        let wire = EpochProof {
            epoch,
            circuit_version: roots.circuit_version(self.view.circuit_version),
            last_block_hash: roots.last_block_hash,
            headers_root: roots.headers_root,
            pq_keys_root: roots.pq_keys_root,
            public_inputs_hash: roots.public_inputs_hash,
            proof,
        };
        OptionBWireProofVerifier::new(&self.view)
            .verify(&wire)
            .then_some(wire)
    }

    /// Attach the local [`super::pq_epoch_prover::EpochProverDaemon`] so accepting a valid
    /// gossiped `0xe8` `EpochProof(E)` immediately cancels any in-flight proving work for `E`.
    pub fn with_epoch_prover(
        mut self,
        prover: Option<std::sync::Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    ) -> Self {
        self.epoch_prover = prover;
        self
    }

    /// Replace or clear the attached epoch prover daemon.
    pub fn set_epoch_prover(
        &mut self,
        prover: Option<std::sync::Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    ) {
        self.epoch_prover = prover;
    }

    /// Set the disk budget of the sidecar store. Call before `set_archive_dir`.
    pub fn set_disk_budget(&mut self, max_bytes: u64, max_entries: usize) {
        self.gossip
            .sidecars_mut()
            .set_disk_budget(max_bytes, max_entries);
    }

    /// Enable or disable archive-mode sidecar retention (skips `K = 10` pruning).
    pub fn set_archive(&mut self, archive: bool) {
        self.gossip.set_archive(archive);
    }

    /// Keep archive-retained sidecars on disk under `dir`.
    pub fn set_archive_dir(&mut self, dir: impl Into<std::path::PathBuf>) {
        self.gossip.set_archive_dir(dir);
    }

    /// Whether archive-mode sidecar retention is active.
    pub fn is_archive(&self) -> bool {
        self.gossip.is_archive()
    }

    /// Set whether the node is currently syncing. While syncing, `0xe6..=0xe8` epoch-proof
    /// gossip fetches, retries, and announcements are suppressed because proofs arrive inside
    /// synced block bodies (WP v0.6 section 5.8).
    pub fn set_syncing(&mut self, syncing: bool) {
        self.syncing = syncing;
    }

    pub fn set_caught_up(&mut self, caught_up: bool) {
        self.caught_up = caught_up;
    }

    pub fn is_caught_up(&self) -> bool {
        self.caught_up
    }

    /// Whether `0xe6..=0xe8` epoch-proof gossip is currently suppressed due to sync mode.
    pub fn is_syncing(&self) -> bool {
        self.syncing
    }

    /// Set the first block of the WP v0.6 sidecar fork (`u64::MAX` for none).
    pub fn set_v06_block(&mut self, block: u64) {
        self.v06_block = block;
    }

    /// Remember `proof` by its `header.epoch_proof_hash` commitment so a later canonical block
    /// carrying it can be mapped back to its epoch.
    pub fn note_known_proof(&mut self, proof: &EpochProof) {
        let hash = proof.proof_hash();
        self.known_proof_hashes.insert(hash, proof.epoch);
        // A canonical block scanned before this proof was known may already commit it.
        let waiting: Vec<u64> = self
            .pending_committed_proofs
            .iter()
            .filter(|(_, &h)| h == hash)
            .map(|(&n, _)| n)
            .collect();
        for n in waiting {
            self.pending_committed_proofs.remove(&n);
            let commit_epoch = n / self.epoch_len;
            if proof.epoch < commit_epoch {
                self.record_proof_commit(proof.epoch, commit_epoch);
            }
        }
        while self.known_proof_hashes.len() > MAX_TRACKED_COMMITTED_EPOCHS {
            let Some(oldest) = self
                .known_proof_hashes
                .iter()
                .min_by_key(|(_, &e)| e)
                .map(|(&h, _)| h)
            else {
                break;
            };
            self.known_proof_hashes.remove(&oldest);
        }
    }

    /// Epoch of a proof this node knows by its `epoch_proof_hash` commitment.
    pub fn known_proof_epoch(&self, hash: B256) -> Option<u64> {
        self.known_proof_hashes.get(&hash).copied()
    }

    /// Compare the canonical chain with the hashes observed earlier. When a remembered canonical
    /// block is no longer canonical (a reorg), invalidate every epoch `>= from_epoch`, where
    /// `from_epoch` holds the lowest remembered block that changed, and return `Some(from_epoch)`.
    /// `canonical` returns the current canonical hash at a block number.
    pub fn observe_canonical(
        &mut self,
        head: u64,
        head_hash: B256,
        canonical: impl Fn(u64) -> Option<B256>,
    ) -> Option<u64> {
        let mut reorg_from = None;
        if let Some(prev) = self.seen_head {
            if canonical(prev.number) != Some(prev.hash) {
                let first = self
                    .canonical_seen
                    .iter()
                    .find(|(&n, &h)| canonical(n) != Some(h))
                    .map_or(prev.number.min(head), |(&n, _)| n);
                reorg_from = Some(first);
            }
        }
        let mut from_epoch = None;
        if let Some(first) = reorg_from {
            let e = first / self.epoch_len;
            self.invalidate_from_epoch(e);
            let _ = self.canonical_seen.split_off(&first);
            let window = u64::try_from(MAX_TRACKED_CANONICAL_BLOCKS).unwrap_or(u64::MAX);
            for n in first.max(head.saturating_sub(window))..=head {
                if let Some(h) = canonical(n) {
                    self.canonical_seen.insert(n, h);
                }
            }
            // Rewind to the start of `from_epoch`: a still-canonical block earlier in that
            // epoch may have committed a proof whose record `invalidate_from_epoch` dropped.
            let epoch_start = e.saturating_mul(self.epoch_len);
            self.proof_scan_cursor = epoch_start.checked_sub(1);
            self.proof_scan_rewound = true;
            let _ = self.pending_committed_proofs.split_off(&epoch_start);
            from_epoch = Some(e);
        } else if let Some(prev) = self.seen_head {
            let window = u64::try_from(MAX_TRACKED_CANONICAL_BLOCKS).unwrap_or(u64::MAX);
            let start = prev
                .number
                .saturating_add(1)
                .max(head.saturating_sub(window));
            for n in start..=head {
                if let Some(h) = canonical(n) {
                    self.canonical_seen.insert(n, h);
                }
            }
        }
        self.canonical_seen.insert(head, head_hash);
        while self.canonical_seen.len() > MAX_TRACKED_CANONICAL_BLOCKS {
            let Some(lo) = self.canonical_seen.keys().next().copied() else {
                break;
            };
            self.canonical_seen.remove(&lo);
        }
        self.seen_head = Some(SeenHead {
            number: head,
            hash: head_hash,
        });
        from_epoch
    }

    /// Scan canonical blocks after the scan cursor up to `head`, at and after the v0.6 sidecar
    /// fork, for headers committing an epoch proof, and start the pruning countdown for each
    /// proved epoch whose proof this node knows by hash. Returns the proved epochs recorded.
    pub fn scan_committed_proofs(
        &mut self,
        head: u64,
        header_proof_hash: impl Fn(u64) -> Option<B256>,
    ) -> Vec<u64> {
        if self.v06_block == u64::MAX {
            return Vec::new();
        }
        let start = match self.proof_scan_cursor {
            Some(c) => c.saturating_add(1),
            None => self.v06_block,
        }
        .max(self.v06_block);
        // The bounded floor keeps a large forward head jump from scanning the whole chain, but
        // after a reorg rewind it would skip still-canonical blocks of the reorged epoch when the
        // head is more than `MAX_PROOF_SCAN_BLOCKS` past that epoch's start (for example catch-up).
        let start = if self.proof_scan_rewound {
            start
        } else {
            start.max(head.saturating_sub(MAX_PROOF_SCAN_BLOCKS))
        };
        self.proof_scan_rewound = false;
        let mut recorded = Vec::new();
        for n in start..=head {
            let Some(h) = header_proof_hash(n) else {
                continue;
            };
            if h.is_zero() {
                continue;
            }
            if let Some(&epoch) = self.known_proof_hashes.get(&h) {
                let commit_epoch = n / self.epoch_len;
                if epoch < commit_epoch {
                    self.record_proof_commit(epoch, commit_epoch);
                    recorded.push(epoch);
                }
            } else {
                // Proof not seen yet: keep the commitment until the proof is known.
                self.pending_committed_proofs.insert(n, h);
                while self.pending_committed_proofs.len() > MAX_TRACKED_COMMITTED_EPOCHS {
                    let Some(lo) = self.pending_committed_proofs.keys().next().copied() else {
                        break;
                    };
                    self.pending_committed_proofs.remove(&lo);
                }
            }
        }
        self.proof_scan_cursor = Some(head);
        recorded
    }

    /// Record a committed WP v0.6 block: if it carried `epoch_proof`, drop that epoch from the
    /// proof pool and index `epoch -> (block_number, proof_hash)`.
    pub fn on_committed_block_v06(
        &mut self,
        block_number: u64,
        epoch_proof: Option<&BlockEpochProof>,
    ) {
        if let Some(ep) = epoch_proof {
            self.mark_proof_on_chain(ep.epoch);
            self.inclusion_index
                .record_committed_proof(ep.epoch, block_number, ep.proof_hash());
        }
    }

    /// Drop the sidecars of every epoch whose proof is final: committed in a block at or below
    /// `finalized`, the XDPoS committed block, minus the `retain_blocks` window. An archive node keeps them. Returns the number of
    /// pruned sidecar entries.
    pub fn prune_final_proved(&mut self, finalized: u64) -> usize {
        // the proof commit must have been final for `retain_blocks` blocks
        let Some(aged) = finalized.checked_sub(self.retain_blocks) else {
            return 0;
        };
        let epochs = self.inclusion_index.final_proved_epochs(aged);
        self.gossip.sidecars_mut().prune_proved_epochs(&epochs)
    }

    pub fn retain_imported_sidecars(
        &mut self,
        head_hash: B256,
        header: impl Fn(B256) -> Option<Header>,
        matches: impl Fn(&Header, &ExtraFieldsV3, &[u8]) -> bool,
    ) {
        if self.v06_block == u64::MAX || self.retained_head.replace(head_hash) == Some(head_hash) {
            return;
        }
        let first_epoch = self.v06_block / self.epoch_len;
        for (epoch, hash) in self.gossip.sidecars().unretained() {
            if epoch < first_epoch {
                continue;
            }
            let Some(h) = header(hash).filter(|h| h.number >= self.v06_block) else {
                continue;
            };
            let Ok(extra) = h.extra_fields_v3() else {
                continue;
            };
            let store = self.gossip.sidecars_mut();
            if h.number / self.epoch_len != epoch {
                store.discard(epoch, hash);
                continue;
            }
            if let Err(e) = store.retain(epoch, hash, |raw| matches(&h, &extra, raw)) {
                tracing::warn!(
                    target: "pq_gossip",
                    epoch,
                    block = %hash,
                    error = %e,
                    "cannot write a sidecar to disk; it is kept in memory only"
                );
                return;
            }
        }
    }

    /// Invalidate proof-inclusion records committed above `fork_block` after a chain reorg.
    ///
    /// Also clears the on-chain marker of each invalidated epoch, unless the header scan still
    /// records a canonical commit for it.
    pub fn on_reorg_v06(&mut self, fork_block: u64) -> Vec<u64> {
        let invalidated = self.inclusion_index.reorg_above(fork_block);
        for epoch in &invalidated {
            if self.gossip.sidecars().proof_commit_epoch(*epoch).is_none() {
                self.view.on_chain.remove(epoch);
            }
        }
        invalidated
    }

    /// Verify an ephemeral WP v0.6 TC sidecar payload via `verify_and_drop` and immediately
    /// discard its signatures without retaining them in `SidecarStore` or epoch-proof inputs.
    pub fn on_ephemeral_tc_sidecar<F>(
        &mut self,
        body: &[u8],
        verify_sigs: F,
    ) -> Result<(u64, B256), xone_net::pq_sidecar::TcSidecarError>
    where
        F: FnOnce(
            u64,
            u64,
            &[u8; xone_primitives::SIGNER_BITMAP_BYTES],
            &[alloy_primitives::Bytes],
        ) -> bool,
    {
        let tc = xone_net::pq_sidecar::TcSidecarPayload::decode(body)?;
        let verified = tc.verify_and_drop(verify_sigs)?;
        while self.verified_tc_hashes.len() >= 64 {
            let Some(oldest) = self.verified_tc_hashes.iter().next().copied() else {
                break;
            };
            self.verified_tc_hashes.remove(&oldest);
        }
        self.verified_tc_hashes.insert(verified);
        Ok(verified)
    }

    /// Whether an ephemeral TC sidecar for `(round, tc_hash)` was verified.
    pub fn has_verified_tc(&self, round: u64, tc_hash: B256) -> bool {
        self.verified_tc_hashes.contains(&(round, tc_hash))
    }

    pub fn gossip(&self) -> &PqGossip {
        &self.gossip
    }

    pub fn gossip_mut(&mut self) -> &mut PqGossip {
        &mut self.gossip
    }

    pub fn epoch_view(&self) -> &NodeEpochView {
        &self.view
    }

    pub fn epoch_len(&self) -> u64 {
        self.epoch_len
    }

    pub fn fork_block(&self) -> u64 {
        self.fork_block
    }

    /// Record committed local chain roots for a finished epoch so `0xe6..=0xe8` relay checks can
    /// accept announcements and verify proofs for it.
    pub fn record_committed_epoch(&mut self, epoch: u64, roots: EpochRoots) -> bool {
        self.view.record_committed_epoch(epoch, roots)
    }

    /// Mark an epoch as already having a proof on chain and evict it from the local pool.
    pub fn mark_proof_on_chain(&mut self, epoch: u64) {
        self.view.mark_proof_on_chain(epoch);
        self.gossip.proofs_mut().on_chain(epoch);
    }

    /// Store a locally produced and verified proof into the pool and return `0xe6` announcements.
    /// The proof always enters the local pool; while syncing, the outbound `0xe6` announcements
    /// wait for the first [`Self::on_tick`] after the sync.
    pub fn publish_local_proof(&mut self, proof: EpochProof) -> PqActions {
        let send = if self.syncing {
            self.gossip.store_local_proof(proof);
            Vec::new()
        } else {
            self.gossip.insert_local_proof(proof)
        };
        PqActions {
            send,
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        }
    }

    /// Originate a local `0xe5` consensus sidecar chunk and return outbound frames for PQ peers.
    pub fn originate_sidecar(
        &mut self,
        chunk: &xone_net::pq_sidecar::SidecarChunk,
    ) -> Result<PqActions, xone_net::pq_sidecar::SidecarError> {
        Ok(PqActions {
            send: self.gossip.originate_sidecar(chunk)?,
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        })
    }

    /// Record that a canonical block committed in epoch `commit_epoch` carried `EpochProof(epoch)`.
    /// Starts the `K`-epoch sidecar pruning countdown for `epoch` and marks the proof on chain.
    pub fn record_proof_commit(&mut self, epoch: u64, commit_epoch: u64) {
        if epoch >= commit_epoch {
            return;
        }
        self.gossip
            .sidecars_mut()
            .record_proof_commit(epoch, commit_epoch);
        self.mark_proof_on_chain(epoch);
    }

    /// Distinct stored epochs older than `K` epochs that still have no committed `EpochProof`.
    pub fn unproven_overdue_epochs(&self) -> usize {
        self.gossip.sidecars().unproven_overdue_epochs(self.epoch)
    }

    /// Chain reorg that replaced canonical blocks in `from_epoch` or later: drop pooled proofs,
    /// in-flight fetches, peer-known markers, committed roots, on-chain markers, and proof-commit
    /// records for every `epoch >= from_epoch`, and rewind the head epoch so the new branch's
    /// completed epochs are recorded again. Returns the pooled proofs dropped.
    pub fn invalidate_from_epoch(&mut self, from_epoch: u64) -> usize {
        let dropped = self.gossip.proofs_mut().invalidate_from_epoch(from_epoch);
        self.view.forget_from_epoch(from_epoch);
        let forgotten = self
            .gossip
            .sidecars_mut()
            .forget_proof_commits_from(from_epoch);
        // A proof of an epoch `< from_epoch` committed in an orphaned block `>= from_epoch`
        // is no longer on chain: clear its marker so `0xe6` announcements are accepted again.
        for epoch in forgotten {
            self.view.on_chain.remove(&epoch);
        }
        self.epoch = self.epoch.min(from_epoch);
        dropped
    }

    /// Look up a verified epoch proof currently held in the local relay pool.
    pub fn pooled_proof(&self, epoch: u64) -> Option<EpochProof> {
        self.gossip.proofs().pooled(epoch).cloned()
    }

    /// Publish the sidecar store gauges: stored entries, stored payload bytes, and the distinct
    /// stored epochs whose epoch proof is neither pooled here nor marked committed on chain.
    pub fn publish_sidecar_gauges(&self) {
        let store = self.gossip.sidecars();
        let unproven = self.unproven_epochs();
        SIDECAR_ENTRIES.store(
            pack(u64::try_from(store.len()).unwrap_or(u64::MAX)),
            Ordering::Relaxed,
        );
        SIDECAR_BYTES.store(
            pack(u64::try_from(store.total_bytes()).unwrap_or(u64::MAX)),
            Ordering::Relaxed,
        );
        SIDECAR_UNPROVEN_EPOCHS.store(
            pack(u64::try_from(unproven).unwrap_or(u64::MAX)),
            Ordering::Relaxed,
        );
        SIDECAR_PEER_BYTES.store(
            pack(u64::try_from(store.peer_bytes_total()).unwrap_or(u64::MAX)),
            Ordering::Relaxed,
        );
        SIDECAR_DISK_ENTRIES.store(
            pack(u64::try_from(store.disk_len()).unwrap_or(u64::MAX)),
            Ordering::Relaxed,
        );
        SIDECAR_DISK_BYTES.store(pack(store.disk_bytes()), Ordering::Relaxed);
        for (a, v) in SIDECAR_EVICTIONS.iter().zip(store.evictions()) {
            a.store(pack(v), Ordering::Relaxed);
        }
    }

    /// Distinct stored sidecar epochs whose proof is neither pooled locally nor committed on chain.
    /// The view's marker expires with its bounded window, so the commit records decide for the
    /// older epochs an archive node still stores.
    fn unproven_epochs(&self) -> usize {
        let store = self.gossip.sidecars();
        let proofs = self.gossip.proofs();
        store
            .epochs()
            .into_iter()
            .filter(|e| {
                proofs.pooled(*e).is_none()
                    && !self.view.on_chain.contains(e)
                    && store.proof_commit_epoch(*e).is_none()
                    && !self.inclusion_index.is_proved(*e)
            })
            .count()
    }

    /// Follow the head: activate at the fork block and prune sidecars at each epoch switch.
    /// Returns `Some(completed_epoch)` when the head advances into a new epoch.
    pub fn on_head(&mut self, head: u64) -> Option<u64> {
        self.gossip
            .set_active(self.fork_block != u64::MAX && head >= self.fork_block);
        let epoch = head / self.epoch_len;
        if epoch > self.epoch {
            self.epoch = epoch;
            self.gossip.on_epoch_switch(epoch);
            return Some(epoch - 1);
        }
        None
    }

    pub fn on_connected(&mut self, peer: PeerId, version: u64) {
        self.gossip.on_connected(peer, version);
    }

    pub fn on_disconnected(&mut self, peer: &PeerId) -> PqActions {
        let mut send = self.gossip.on_disconnected(peer);
        if self.syncing {
            send.retain(|(_, code, _)| *code == xone_net::pq_sidecar::SIDECAR_CODE);
        }
        PqActions {
            send,
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        }
    }

    /// One inbound message, checking `knows_block` before storing or relaying a sidecar and
    /// cryptographically verifying `0xe8` epoch proofs against [`NodeEpochView`].
    /// `None` when `code` is not a PQ message code.
    pub fn on_message_with(
        &mut self,
        peer: &PeerId,
        code: u64,
        body: &[u8],
        knows_block: impl Fn(B256) -> bool,
    ) -> Option<PqActions> {
        if !PqGossip::is_pq_code(code) {
            return None;
        }
        // Ephemeral TC sidecars (XONETC06) and SyncInfo certificate responses (XONECR06) travel on
        // 0xe5 but must never be inserted into SidecarStore or covered by epoch proofs.
        if code == xone_net::pq_sidecar::SIDECAR_CODE
            && (body.starts_with(xone_net::pq_sidecar::TC_SIDECAR_MAGIC)
                || body.starts_with(xone_net::pq_sidecar::CERT_RESP_MAGIC))
        {
            return Some(PqActions::default());
        }
        // WP v0.6 section 5.8: syncing nodes receive proofs inside block bodies and never use
        // 0xe6..=0xe8 gossip messages. Keep 0xe5 sidecars active for trailing K = 10 epochs.
        if self.syncing && code != xone_net::pq_sidecar::SIDECAR_CODE {
            count_epoch_proof_drop("syncing");
            return Some(PqActions::default());
        }
        let view = BlockLookupView {
            view: &self.view,
            knows_block,
        };
        let verifier = OptionBWireProofVerifier::new(&self.view);
        let (out, send) = self.gossip.on_message(peer, code, body, &view, &verifier);
        if let Some(reason) = epoch_proof_drop_reason(&out, code, body, &self.view) {
            count_epoch_proof_drop(reason);
        }
        if let Some(epoch) = out.proof_accepted {
            if let Some(prover) = self.epoch_prover.as_ref() {
                if prover.on_peer_proof_accepted(epoch) {
                    tracing::debug!(
                        target: "pq_epoch_prover",
                        epoch,
                        "cancelled local epoch prover work upon accepting 0xe8 peer proof"
                    );
                }
            }
        }
        Some(PqActions {
            send,
            disconnect: out.disconnect,
            accepted_proof_epoch: out.proof_accepted,
        })
    }

    /// One inbound message with a fail-closed block lookup (unknown blocks are rejected).
    /// `None` when `code` is not a PQ message code.
    pub fn on_message(&mut self, peer: &PeerId, code: u64, body: &[u8]) -> Option<PqActions> {
        self.on_message_with(peer, code, body, |_| false)
    }

    /// Whether the PQ consensus fork is active (announce-and-fetch runs only then).
    pub fn is_active(&self) -> bool {
        self.gossip.is_active()
    }

    /// One inbound announce-and-fetch vote gossip message (0xe9 or 0xeb).
    pub fn on_vote_gossip(&mut self, peer: &PeerId, code: u64, body: &[u8]) -> VoteGossipActions {
        let (send, deliver, offence) = self.gossip.on_vote_gossip(peer, code, body);
        VoteGossipActions {
            send,
            deliver,
            offence,
        }
    }

    /// Vote fetch timeouts: requests to retry with another announcer, and the peers that
    /// announced a body and did not serve it in time.
    pub fn on_vote_tick(&mut self) -> (xone_net::pq_gossip::Frames, Vec<PeerId>) {
        if self.gossip.is_active() {
            self.gossip.on_vote_tick()
        } else {
            (Vec::new(), Vec::new())
        }
    }

    /// A full vote or timeout body arrived on the existing path.
    pub fn on_full_vote(&mut self, body: &[u8]) {
        self.gossip.on_full_vote(body);
    }

    pub fn on_tick(&mut self) -> PqActions {
        if self.syncing {
            self.gossip.clear_push_budget();
            return PqActions::default();
        }
        PqActions {
            send: self.gossip.on_tick(),
            disconnect: Vec::new(),
            accepted_proof_epoch: None,
        }
    }
}

/// Inputs for cryptographic verification of one ephemeral WP v0.6 TC sidecar.
#[cfg(feature = "pq-devnet")]
pub struct TcSidecarVerifyCtx<'a> {
    pub spec: &'a xone_chainspec::ChainSpec,
    /// Timeout-role PQ keys of the epoch of `gap_number`, by masternode address.
    pub keys: &'a BTreeMap<alloy_primitives::Address, Bytes>,
    /// Masternodes of the TC's epoch, in slot order (slot `i` is `masternodes[i]`).
    pub masternodes: &'a [alloy_primitives::Address],
    /// Candidate pool size of the gap snapshot at `gap_number` (0 refuses the TC).
    pub snapshot_candidates: usize,
    /// `certificateThreshold` of the V2 config at the TC's round.
    pub threshold: f64,
    /// Registry epoch index of the TC's epoch (selects the signature family).
    pub epoch_index: u64,
}

/// Cryptographically verify the timeout signatures of an ephemeral TC sidecar against the
/// timeout keys and masternodes of its epoch, exactly as consensus verifies a `TimeoutCert`
/// (`hybrid::verify_tc`), and bind every signature to its signer-bitmap slot: `tc_sigs[i]` must be
/// the timeout signature of the masternode in the `i`-th set bit of `signer_bitmap`.
#[cfg(feature = "pq-devnet")]
pub fn verify_tc_sidecar_sigs(
    ctx: &TcSidecarVerifyCtx<'_>,
    round: u64,
    gap_number: u64,
    signer_bitmap: &[u8; xone_primitives::SIGNER_BITMAP_BYTES],
    tc_sigs: &[Bytes],
) -> bool {
    use xone_consensus::v2::cert::{timeout_digest, Scheme};
    use xone_consensus::v2::hybrid::{Family, HybridScheme};
    use xone_primitives::Domain;

    if ctx.masternodes.is_empty() || tc_sigs.is_empty() {
        return false;
    }
    let tc = xone_primitives::TimeoutCert {
        round,
        signatures: tc_sigs.to_vec(),
        gap_number,
    };
    let tctx = xone_consensus::v2::cert::TcContext {
        snapshot_candidates: ctx.snapshot_candidates,
        masternodes: ctx.masternodes,
        threshold: ctx.threshold,
    };
    let family = Family::of_epoch(ctx.spec, ctx.epoch_index);
    if xone_consensus::v2::hybrid::verify_tc(ctx.spec, family, ctx.keys, &tc, &tctx).is_err() {
        return false;
    }
    // Slot binding: the signatures follow the set bits of the bitmap, counted from slot 0.
    let payload = xone_consensus::v2::cert::timeout_payload(round, gap_number);
    let Some(scheme) = HybridScheme::new(ctx.spec, ctx.keys, Domain::TimeoutV2, &payload)
        .map(|s| s.with_epoch(gap_number))
    else {
        return false;
    };
    let digest = timeout_digest(round, gap_number);

    let slots = (0..xone_primitives::MAX_SIGNER_SLOTS)
        .filter(|&i| (signer_bitmap[i / 8] >> (i % 8)) & 1 == 1);
    let mut n = 0usize;
    for (slot, sig) in slots.zip(tc_sigs) {
        let Some(&expected) = ctx.masternodes.get(slot) else {
            return false;
        };
        match scheme.recover(&digest, sig) {
            Ok(who) if who == expected => n += 1,
            _ => return false,
        }
    }
    n == tc_sigs.len()
}

/// Build the ephemeral TC sidecar of `tc` for v111 peers: signatures ordered by masternode slot,
/// with the matching signer bitmap. `None` when a signature does not recover to a masternode.
#[cfg(feature = "pq-devnet")]
pub fn tc_sidecar_for(
    spec: &xone_chainspec::ChainSpec,
    keys: &BTreeMap<alloy_primitives::Address, Bytes>,
    masternodes: &[alloy_primitives::Address],
    tc: &xone_primitives::TimeoutCert,
) -> Option<xone_net::pq_sidecar::TcSidecarPayload> {
    use xone_consensus::v2::cert::{timeout_digest, Scheme};
    use xone_consensus::v2::hybrid::HybridScheme;
    use xone_primitives::Domain;
    if tc.signatures.is_empty() || masternodes.is_empty() {
        return None;
    }
    let payload = xone_consensus::v2::cert::timeout_payload(tc.round, tc.gap_number);
    let scheme =
        HybridScheme::new(spec, keys, Domain::TimeoutV2, &payload)?.with_epoch(tc.gap_number);
    let digest = timeout_digest(tc.round, tc.gap_number);
    let mut by_slot: BTreeMap<usize, Bytes> = BTreeMap::new();
    for sig in &tc.signatures {
        let who = scheme.recover(&digest, sig).ok()?;
        let slot = masternodes.iter().position(|m| *m == who)?;
        by_slot.entry(slot).or_insert_with(|| sig.clone());
    }
    let slots: Vec<usize> = by_slot.keys().copied().collect();
    let signer_bitmap = xone_primitives::encode_signer_bitmap(&slots).ok()?;
    let tc_sigs: Vec<Bytes> = by_slot.into_values().collect();
    let tc_hash = xone_primitives::compute_tc_sigs_root(tc.round, tc.gap_number, &tc_sigs);
    Some(xone_net::pq_sidecar::TcSidecarPayload {
        round: tc.round,
        gap_number: tc.gap_number,
        tc_hash,
        signer_bitmap,
        tc_sigs,
    })
}

/// Send the ephemeral TC sidecar of `tc` to every v111 peer, once the WP v0.6 sidecar fork is
/// active. Returns the peers reached.
#[cfg(feature = "pq-devnet")]
pub fn send_tc_sidecar_v111(
    peers: &xone_net::peers::Peers,
    core_spec: &xone_chainspec::ChainSpec,
    hist: &super::hist::HistInner,
    tc: &xone_primitives::TimeoutCert,
) -> usize {
    use xone_primitives::pq_registry::Role;
    let sigs: usize = tc.signatures.iter().map(|s| s.len()).sum();
    if !peers.pq_v06_sync_info()
        || xone_consensus::v2::cert::is_blank_tc(tc)
        || sigs > xone_net::pq_sidecar::MAX_TC_SIDECAR_BYTES
    {
        return 0;
    }
    let Some(w) = hist
        .switches
        .iter()
        .rev()
        .find(|w| w.round <= tc.round)
        .or_else(|| hist.switches.last())
    else {
        return 0;
    };
    let masternodes = hist.switch_masternodes(w);
    let Some(keys) = hist.pq_keys(Role::Timeout, tc.gap_number) else {
        return 0;
    };
    let Some(payload) = tc_sidecar_for(core_spec, keys, &masternodes, tc) else {
        return 0;
    };
    peers
        .pq_v111_peers()
        .iter()
        .filter(|p| peers.send_tc_sidecar(p, &payload).is_ok())
        .count()
}

/// Logs a rejected `BlockBody.epoch_proof` and returns `why`.
fn rejected(proof: &BlockEpochProof, why: &'static str) -> &'static str {
    tracing::warn!(
        target: "pq_epoch_prover",
        epoch = proof.epoch,
        proof_hash = %proof.proof_hash(),
        why,
        "rejected block body epoch proof"
    );
    why
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::{Address, Bytes};
    use xone_consensus::v2::hybrid::ML_DSA_65;
    use xone_consensus::v2::pq_epoch_prover::{
        compute_headers_root, supermajority_quorum, EpochProofInput, EpochProverBackend,
        EpochQuorumAttestation, OptionBEpochProver, V06EpochPublicInputs, V06_SIGNER_BITMAP_BYTES,
    };
    use xone_consensus::v2::pq_keys_root::{pq_keys_root, prove_inclusion, ActiveKeyLeaf};
    use xone_net::eth::codes::PQ_WIRE_VERSION;
    use xone_net::pq_epoch_proof::{
        EpochProofMsg, GetEpochProof, NewEpochProof, CIRCUIT_VERSION_V05,
    };
    use xone_net::pq_sidecar::{SidecarChunk, SIDECAR_CODE};

    fn chunk(epoch: u64, h: u8) -> SidecarChunk {
        SidecarChunk {
            epoch,
            block_hash: B256::repeat_byte(h),
            scheme_id: 6,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from(vec![h; 64]),
        }
    }

    fn real_wire_epoch_proof(epoch: u64) -> (EpochRoots, EpochProof) {
        real_wire_epoch_proof_with(epoch, None)
    }

    #[allow(clippy::type_complexity)]
    fn real_wire_epoch_proof_with(
        epoch: u64,
        v06: Option<(Vec<[u8; V06_SIGNER_BITMAP_BYTES]>, Option<(B256, u32)>)>,
    ) -> (EpochRoots, EpochProof) {
        real_wire_epoch_proof_of(
            epoch,
            &[B256::repeat_byte(0x50), B256::repeat_byte(0x51)],
            v06,
        )
    }

    /// A real Option B proof of `epoch`. With `v06 = Some((bitmaps, switch))` the attestations sign
    /// the WP v0.6 public inputs built from those per-block bitmaps and the optional gap-block
    /// key switch `(next_pq_keys_root, key_switch_index)`, and the wire proof is v0.6.
    #[allow(clippy::type_complexity)]
    pub(in crate::services) fn real_wire_epoch_proof_of(
        epoch: u64,
        hashes: &[B256],
        v06: Option<(Vec<[u8; V06_SIGNER_BITMAP_BYTES]>, Option<(B256, u32)>)>,
    ) -> (EpochRoots, EpochProof) {
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes, Signer};

        let mut pairs = Vec::new();
        for i in 0..4u8 {
            let mut seed = [0u8; 32];
            seed[0] = i + 1;
            seed[31] = 0x77;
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
        let last_block_hash = *hashes.last().unwrap();
        let headers_root = compute_headers_root(hashes);
        let prev_epoch_proof_hash = B256::ZERO;
        let sidecar_commitment = B256::repeat_byte(0xc1);
        let min_quorum = supermajority_quorum(4);
        let v06_public_inputs = v06.map(|(block_signer_bitmaps, switch)| V06EpochPublicInputs {
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            next_pq_keys_root: switch.map(|(r, _)| r),
            key_switch_index: switch.map(|(_, i)| i),
            block_signer_bitmaps,
        });
        let quorum_cert_count = v06_public_inputs.as_ref().map_or(900, |v| {
            u32::try_from(v.block_signer_bitmaps.len()).unwrap()
        });
        let mut input = EpochProofInput {
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            prev_epoch_proof_hash,
            sidecar_commitment,
            quorum_cert_count,
            quorum_threshold: min_quorum,
            attestations: Vec::new(),
            v06_public_inputs,
        };
        let digest = input.attestation_digest();
        let mut attestations = Vec::new();
        for (leaf, sk) in pairs.iter().take(usize::from(min_quorum)) {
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
        input.attestations = attestations;
        let env = OptionBEpochProver.prove(&input).unwrap();
        let public_inputs_hash = input
            .v06_public_inputs
            .as_ref()
            .map(V06EpochPublicInputs::public_inputs_hash);
        let version = public_inputs_hash.map_or(CIRCUIT_VERSION_V05, |_| CIRCUIT_VERSION_V06);
        let wire = envelope_to_wire_proof_checked(
            &env,
            last_block_hash,
            headers_root,
            version,
            public_inputs_hash,
        )
        .unwrap();
        let roots = EpochRoots {
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            min_quorum,
            public_inputs_hash,
            stark: false,
        };
        (roots, wire)
    }

    fn v06_bitmaps(n: usize) -> Vec<[u8; V06_SIGNER_BITMAP_BYTES]> {
        (0..n)
            .map(|i| xone_primitives::encode_signer_bitmap(&[0, 1, 2 + i % 2]).unwrap())
            .collect()
    }

    /// `roots` with the public inputs of `v06`, as a node that computed them from its own chain.
    fn roots_for(roots: EpochRoots, v06: &V06EpochPublicInputs) -> EpochRoots {
        EpochRoots {
            public_inputs_hash: Some(v06.public_inputs_hash()),
            ..roots
        }
    }

    /// WP v0.6 section 5.3: a proof over an epoch with a gap-block key switch verifies against the
    /// same locally computed inputs; one flipped signer bit or another key set at the gap block
    /// gives other inputs, and the proof fails there, on the wire and in a block body.
    #[test]
    fn v06_proof_is_bound_to_signer_bitmaps_and_gap_block_key_set() {
        let next = B256::repeat_byte(0xee);
        let (roots, wire) = real_wire_epoch_proof_with(5, Some((v06_bitmaps(6), Some((next, 3)))));
        assert_eq!(wire.circuit_version, CIRCUIT_VERSION_V06);
        let local = V06EpochPublicInputs {
            epoch: 5,
            last_block_hash: roots.last_block_hash,
            headers_root: roots.headers_root,
            pq_keys_root: roots.pq_keys_root,
            next_pq_keys_root: Some(next),
            key_switch_index: Some(3),
            block_signer_bitmaps: v06_bitmaps(6),
        };
        assert_eq!(roots, roots_for(roots, &local));
        let body = BlockEpochProof {
            epoch: 5,
            proof_bytes: wire.proof.clone(),
        };
        let check = |r: EpochRoots| {
            let mut view = NodeEpochView::new(CIRCUIT_VERSION_V05);
            assert!(view.record_committed_epoch(5, r));
            let wire_ok = OptionBWireProofVerifier::new(&view).verify(&wire);
            let mut g = NodePqGossip::new(0, 900);
            assert!(g.record_committed_epoch(5, r));
            (wire_ok, g.verify_or_skip_body_epoch_proof(&body).is_ok())
        };
        assert_eq!(check(roots), (true, true));

        let mut flipped = local.clone();
        flipped.block_signer_bitmaps[4][0] ^= 0x01;
        assert_eq!(check(roots_for(roots, &flipped)), (false, false));

        let mut other_keys = local.clone();
        other_keys.next_pq_keys_root = Some(B256::repeat_byte(0xef));
        assert_eq!(check(roots_for(roots, &other_keys)), (false, false));

        let mut moved = local.clone();
        moved.key_switch_index = Some(2);
        assert_eq!(check(roots_for(roots, &moved)), (false, false));

        // Before the v0.6 row the node expects a v0.5 proof: the v0.6 proof is refused.
        let v05_roots = EpochRoots {
            public_inputs_hash: None,
            ..roots
        };
        assert_eq!(check(v05_roots), (false, false));
    }

    /// Old proofs keep verifying before the v0.6 row; the accepted circuit version follows each
    /// The `pqStarkEpochBlock` row makes an epoch's circuit version 3 and its only valid proof the
    /// STARK one: an Option B proof of that epoch is refused (wire and body), and so is anything when
    /// no C ABI library is registered. An epoch before the row keeps version 2 and Option B.
    #[test]
    fn stark_row_selects_circuit_version_3_and_refuses_option_b() {
        let (v06_roots, v06_wire) = real_wire_epoch_proof_with(2, Some((v06_bitmaps(4), None)));
        assert_eq!(
            v06_roots.circuit_version(CIRCUIT_VERSION_V05),
            CIRCUIT_VERSION_V06
        );
        assert!(v06_roots.verify_option_b(2, v06_wire.proof.as_ref()));
        let stark = EpochRoots {
            stark: true,
            ..v06_roots
        };
        assert_eq!(
            stark.circuit_version(CIRCUIT_VERSION_V05),
            CIRCUIT_VERSION_STARK
        );
        assert!(!stark.verify_option_b(2, v06_wire.proof.as_ref()));
        assert!(!stark.verify_body_option_b(2, v06_wire.proof.as_ref()));
        assert!(!stark.verify_body_option_b(2, b"XONESTK1"));
        // the row needs the v0.6 public inputs: without them the epoch stays on its old version
        let no_inputs = EpochRoots {
            stark: true,
            public_inputs_hash: None,
            ..v06_roots
        };
        assert_eq!(
            no_inputs.circuit_version(CIRCUIT_VERSION_V05),
            CIRCUIT_VERSION_V05
        );

        let mut view = NodeEpochView::new(CIRCUIT_VERSION_V05);
        assert!(view.record_committed_epoch(2, stark));
        let lookup = BlockLookupView {
            view: &view,
            knows_block: |_| true,
        };
        assert_eq!(lookup.active_circuit_version(2), CIRCUIT_VERSION_STARK);
        // a version 2 proof of that epoch is dropped at relay check 1
        assert!(!OptionBWireProofVerifier::new(&view).verify(&v06_wire));
    }

    /// epoch's row, so a v0.5 proof is refused for an epoch past the row.
    #[test]
    fn circuit_version_follows_the_v06_row_per_epoch() {
        let (v05_roots, v05_wire) = real_wire_epoch_proof(1);
        assert_eq!(v05_wire.circuit_version, CIRCUIT_VERSION_V05);
        let (v06_roots, v06_wire) = real_wire_epoch_proof_with(2, Some((v06_bitmaps(4), None)));

        let mut view = NodeEpochView::new(CIRCUIT_VERSION_V05);
        assert!(view.record_committed_epoch(1, v05_roots));
        assert!(view.record_committed_epoch(2, v06_roots));
        let lookup = BlockLookupView {
            view: &view,
            knows_block: |_| true,
        };
        assert_eq!(lookup.active_circuit_version(1), CIRCUIT_VERSION_V05);
        assert_eq!(lookup.active_circuit_version(2), CIRCUIT_VERSION_V06);
        let verifier = OptionBWireProofVerifier::new(&view);
        assert!(verifier.verify(&v05_wire));
        assert!(verifier.verify(&v06_wire));

        // A v0.5 proof of a v0.6 epoch fails the public-inputs binding.
        let mut view = NodeEpochView::new(CIRCUIT_VERSION_V05);
        assert!(view.record_committed_epoch(
            1,
            EpochRoots {
                public_inputs_hash: Some(B256::repeat_byte(0x99)),
                ..v05_roots
            }
        ));
        assert!(!OptionBWireProofVerifier::new(&view).verify(&v05_wire));
        // A zero commitment is never recorded.
        assert!(!view.record_committed_epoch(
            3,
            EpochRoots {
                public_inputs_hash: Some(B256::ZERO),
                ..v05_roots
            }
        ));
    }

    /// During a rolling upgrade onto v0.6 public-inputs binding, canonical blocks sealed by
    /// pre-upgrade validators can carry a valid v0.5 Option B proof in `BlockBody.epoch_proof`
    /// for an epoch at or after `pqV06SidecarBlock`. Block-body import must still accept that
    /// cryptographically valid v0.5 proof against the same committed roots while wire gossip
    /// (`0xe8`) continues to require strict v0.6 binding and tampered/mismatched proofs fail.
    #[test]
    fn body_epoch_proof_accepts_legacy_v05_proof_under_v06_roots_while_wire_stays_strict() {
        let (v05_roots, v05_wire) = real_wire_epoch_proof(79);
        assert_eq!(v05_wire.circuit_version, CIRCUIT_VERSION_V05);
        let v06_roots = EpochRoots {
            public_inputs_hash: Some(B256::repeat_byte(0x99)),
            ..v05_roots
        };

        // Wire gossip still rejects the v0.5 proof when v0.6 public inputs are expected.
        let mut view = NodeEpochView::new(CIRCUIT_VERSION_V05);
        assert!(view.record_committed_epoch(79, v06_roots));
        assert!(!OptionBWireProofVerifier::new(&view).verify(&v05_wire));

        // Block-body import accepts the cryptographically valid legacy v0.5 proof.
        let body = BlockEpochProof {
            epoch: 79,
            proof_bytes: v05_wire.proof.clone(),
        };
        let mut g = NodePqGossip::new(0, 900);
        assert!(g.record_committed_epoch(79, v06_roots));
        assert_eq!(g.verify_or_skip_body_epoch_proof(&body), Ok(false));

        // Tampered proof bytes still fail cryptographic verification.
        let mut tampered = body.proof_bytes.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert_eq!(
            g.verify_or_skip_body_epoch_proof(&BlockEpochProof {
                epoch: 79,
                proof_bytes: tampered.into(),
            }),
            Err("block body epoch proof failed cryptographic verification")
        );

        // Wrong committed roots still fail cryptographic verification.
        let mut bad_roots_g = NodePqGossip::new(0, 900);
        assert!(bad_roots_g.record_committed_epoch(
            79,
            EpochRoots {
                headers_root: B256::repeat_byte(0xaa),
                ..v06_roots
            }
        ));
        assert_eq!(
            bad_roots_g.verify_or_skip_body_epoch_proof(&body),
            Err("block body epoch proof failed cryptographic verification")
        );
    }

    #[test]
    fn sidecars_relay_only_after_the_fork_and_only_on_pq_sessions() {
        let mut g = NodePqGossip::new(100, 900);
        let (a, b, eth) = (
            PeerId::repeat_byte(1),
            PeerId::repeat_byte(2),
            PeerId::repeat_byte(3),
        );
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        g.on_connected(eth, 101);
        let body = chunk(1, 7).encode().unwrap();
        g.on_head(99);
        let r = g.on_message(&a, SIDECAR_CODE, &body).unwrap();
        assert!(r.send.is_empty());
        g.on_head(100);
        let r = g
            .on_message_with(&a, SIDECAR_CODE, &body, |_| true)
            .unwrap();
        assert_eq!(r.send.len(), 1);
        assert_eq!(r.send[0].0, b);
        assert_eq!(r.send[0].1, SIDECAR_CODE);
        let r = g.on_message(&eth, SIDECAR_CODE, &body).unwrap();
        assert!(r.send.is_empty());
        assert!(g.on_message(&a, 0x02, &[]).is_none());
    }

    #[test]
    fn epoch_switch_prunes_old_sidecars() {
        let mut g = NodePqGossip::new(0, 10);
        let a = PeerId::repeat_byte(1);
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_head(0);
        let body = chunk(0, 1).encode().unwrap();
        g.on_message_with(&a, SIDECAR_CODE, &body, |_| true);
        assert!(g.gossip().sidecars().get(0, B256::repeat_byte(1)).is_some());
        g.on_head(110);
        // Epoch 0 has no committed EpochProof, so its sidecar is retained.
        assert!(g.gossip().sidecars().get(0, B256::repeat_byte(1)).is_some());
        g.record_proof_commit(0, 1);
        g.on_head(120);
        assert!(g.gossip().sidecars().get(0, B256::repeat_byte(1)).is_none());
    }

    #[test]
    fn e6_e7_e8_real_epoch_proof_relay_accepts_valid_and_disconnects_tampered() {
        let mut g = NodePqGossip::new(0, 900);
        let (a, b) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        g.on_head(900);

        let (roots, proof) = real_wire_epoch_proof(1);
        assert!(g.record_committed_epoch(1, roots));

        // 1. Peer A announces 0xe6 -> node requests 0xe7 from A
        let ann = EpochProofMessage::New(NewEpochProof {
            epoch: 1,
            proof_hash: proof.proof_hash(),
            size: u64::try_from(proof.proof.len()).unwrap(),
        })
        .encode();
        let r = g.on_message(&a, NEW_EPOCH_PROOF, &ann).unwrap();
        assert_eq!(r.send.len(), 1);
        assert_eq!(r.send[0].0, a);
        assert_eq!(r.send[0].1, GET_EPOCH_PROOF);
        let req = match EpochProofMessage::decode(GET_EPOCH_PROOF, &r.send[0].2).unwrap() {
            EpochProofMessage::Get(GetEpochProof { request_id, epoch }) => {
                assert_eq!(epoch, 1);
                request_id
            }
            _ => panic!("expected GetEpochProof"),
        };

        // 2. Peer A sends a tampered 0xe8 proof -> rejected & Peer A disconnected
        let mut bad_proof = proof.clone();
        let mut bytes = bad_proof.proof.to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        bad_proof.proof = Bytes::from(bytes);
        let bad_msg = EpochProofMessage::Proof(EpochProofMsg {
            request_id: req,
            proof: Some(bad_proof),
        })
        .encode();
        let r = g.on_message(&a, EPOCH_PROOF, &bad_msg).unwrap();
        assert_eq!(r.disconnect, vec![a]);
        assert_eq!(r.accepted_proof_epoch, None);
        assert!(g.gossip().proofs().pooled(1).is_none());

        // 3. Peer B announces 0xe6 and delivers the real valid 0xe8 proof -> accepted, pooled & announced
        let r = g.on_message(&b, NEW_EPOCH_PROOF, &ann).unwrap();
        let req_b = match EpochProofMessage::decode(GET_EPOCH_PROOF, &r.send[0].2).unwrap() {
            EpochProofMessage::Get(g) => g.request_id,
            _ => panic!("expected GetEpochProof"),
        };
        let ok_msg = EpochProofMessage::Proof(EpochProofMsg {
            request_id: req_b,
            proof: Some(proof.clone()),
        })
        .encode();
        let r = g.on_message(&b, EPOCH_PROOF, &ok_msg).unwrap();
        assert!(r.disconnect.is_empty());
        assert_eq!(r.accepted_proof_epoch, Some(1));
        assert!(g.gossip().proofs().pooled(1).is_some());
        // Pool serves 0xe7 requests with 0xe8
        let get_body = EpochProofMessage::Get(GetEpochProof {
            request_id: 99,
            epoch: 1,
        })
        .encode();
        let served = g.on_message(&a, GET_EPOCH_PROOF, &get_body).unwrap();
        assert_eq!(served.send.len(), 1);
        assert_eq!(served.send[0].1, EPOCH_PROOF);
    }

    #[test]
    fn publish_local_proof_stores_in_pool_and_announces_e6() {
        let mut g = NodePqGossip::new(0, 900);
        let (a, b) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        g.on_head(900);

        let (roots, proof) = real_wire_epoch_proof(2);
        assert!(g.record_committed_epoch(2, roots));
        let acts = g.publish_local_proof(proof);
        assert_eq!(acts.send.len(), 2);
        assert!(acts
            .send
            .iter()
            .all(|(_, code, _)| *code == NEW_EPOCH_PROOF));
        assert!(g.gossip().proofs().pooled(2).is_some());
    }

    fn offers(acts: &PqActions) -> Vec<(PeerId, u64)> {
        let mut out: Vec<_> = (acts.send.iter())
            .map(
                |(p, code, body)| match EpochProofMessage::decode(*code, body) {
                    Ok(EpochProofMessage::New(n)) => (*p, n.epoch),
                    other => panic!("expected an announcement: {other:?}"),
                },
            )
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_proof_made_while_syncing_or_before_a_peer_came_is_offered_later() {
        let (a, b) = (PeerId::repeat_byte(0xa1), PeerId::repeat_byte(0xb1));
        let mut g = NodePqGossip::new(0, 900);
        let (_, proof) = real_wire_epoch_proof(2);
        let mut early = NodePqGossip::new(900, 900);
        early.set_syncing(true);
        early.publish_local_proof(proof.clone());
        assert!(early.pooled_proof(2).is_none(), "the fork is not active");

        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_head(2700);
        g.set_syncing(true);
        assert!(g.publish_local_proof(proof).send.is_empty());
        assert!(g.on_tick().send.is_empty());
        g.set_syncing(false);
        assert_eq!(offers(&g.on_tick()), [(a, 2)]);
        assert!(g.on_tick().send.is_empty(), "offered once");

        g.on_connected(b, PQ_WIRE_VERSION);
        assert_eq!(offers(&g.on_tick()), [(b, 2)]);
        assert!(g.on_tick().send.is_empty());

        g.on_head(3600);
        assert_eq!(offers(&g.on_tick()), [(a, 2), (b, 2)], "a new epoch");
        assert!(g.on_tick().send.is_empty());
        g.record_proof_commit(2, 4);
        g.on_head(4500);
        assert!(g.on_tick().send.is_empty(), "committed");
    }

    #[test]
    fn pooled_proofs_are_offered_a_few_per_tick() {
        let max = xone_net::pq_epoch_proof::MAX_OFFERS_PER_PEER_PER_TICK;
        let mut g = NodePqGossip::new(0, 900);
        g.on_head(9000);
        let (_, proof) = real_wire_epoch_proof(1);
        let count = max + 1;
        for epoch in (1..).take(count) {
            g.publish_local_proof(EpochProof {
                epoch,
                ..proof.clone()
            });
        }
        g.on_connected(PeerId::repeat_byte(0xa1), PQ_WIRE_VERSION);
        assert_eq!(g.on_tick().send.len(), max);
        assert_eq!(g.on_tick().send.len(), count - max);
        assert!(g.on_tick().send.is_empty());
    }

    #[test]
    fn dropped_epoch_proof_messages_have_a_reason() {
        let peer = PeerId::repeat_byte(0xa1);
        let (roots, proof) = real_wire_epoch_proof(1);
        let announce = |epoch, size| {
            EpochProofMessage::New(NewEpochProof {
                epoch,
                proof_hash: proof.proof_hash(),
                size,
            })
            .encode()
        };
        let answer = |request_id, proof: &EpochProof| {
            EpochProofMessage::Proof(EpochProofMsg {
                request_id,
                proof: Some(proof.clone()),
            })
            .encode()
        };
        let reason = |g: &mut NodePqGossip, code, body: &[u8]| {
            let view = g.view.clone();
            let chain = BlockLookupView {
                view: &view,
                knows_block: |_| false,
            };
            let verifier = OptionBWireProofVerifier::new(&view);
            let (out, _) = g.gossip.on_message(&peer, code, body, &chain, &verifier);
            epoch_proof_drop_reason(&out, code, body, &view)
        };
        let mut g = NodePqGossip::new(0, 900);
        g.on_head(1800);
        let ann = announce(1, 100);
        assert_eq!(reason(&mut g, NEW_EPOCH_PROOF, &ann), Some("session"));
        let sidecar = xone_net::pq_sidecar::SIDECAR_CODE;
        assert_eq!(reason(&mut g, sidecar, &ann), None);
        g.on_connected(peer, PQ_WIRE_VERSION);
        assert_eq!(reason(&mut g, NEW_EPOCH_PROOF, &[1]), Some("malformed"));
        assert_eq!(
            reason(&mut g, NEW_EPOCH_PROOF, &ann),
            Some("unrecorded_epoch")
        );
        assert_eq!(
            reason(&mut g, NEW_EPOCH_PROOF, &announce(1, 0)),
            Some("size_or_version")
        );
        assert!(g.record_committed_epoch(1, roots));
        assert_eq!(
            reason(&mut g, EPOCH_PROOF, &answer(9, &proof)),
            Some("unusable_answer")
        );
        assert_eq!(reason(&mut g, NEW_EPOCH_PROOF, &ann), None);
        let mut other = proof.clone();
        other.headers_root = B256::repeat_byte(9);
        assert_eq!(
            reason(&mut g, EPOCH_PROOF, &answer(1, &other)),
            Some("roots")
        );
        assert_eq!(reason(&mut g, NEW_EPOCH_PROOF, &ann), None);
        assert_eq!(reason(&mut g, EPOCH_PROOF, &answer(2, &proof)), None);
        assert_eq!(reason(&mut g, NEW_EPOCH_PROOF, &ann), Some("not_needed"));

        let count = |r: &str| {
            let at = EPOCH_PROOF_DROP_REASONS.iter().position(|x| *x == r);
            epoch_proof_message_counts().1[at.unwrap()]
        };
        let before = (count("syncing"), count("not_needed"), count("queue"));
        g.on_message(&peer, NEW_EPOCH_PROOF, &ann).unwrap();
        g.set_syncing(true);
        g.on_message(&peer, NEW_EPOCH_PROOF, &ann).unwrap();
        count_epoch_proof_send(EPOCH_PROOF, false);
        assert!(count("syncing") > before.0);
        assert!(count("not_needed") > before.1);
        assert!(count("queue") > before.2);
        for (i, code) in [NEW_EPOCH_PROOF, GET_EPOCH_PROOF, EPOCH_PROOF]
            .into_iter()
            .enumerate()
        {
            let before = epoch_proof_message_counts().0[i];
            count_epoch_proof_send(code, true);
            assert!(epoch_proof_message_counts().0[i] > before);
        }
    }

    #[test]
    fn reorg_invalidates_orphaned_epoch_proofs_and_accepts_the_canonical_branch_proof() {
        let mut g = NodePqGossip::new(0, 10);
        g.set_v06_block(0);
        let (a, b) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);

        // Branch A canonical chain: block n has hash 0xA0 + n.
        let branch_a = |n: u64| {
            Some(B256::from(
                [0xA0u8.wrapping_add(u8::try_from(n % 16).unwrap()); 32],
            ))
        };
        for h in 0..=25u64 {
            assert_eq!(g.observe_canonical(h, branch_a(h).unwrap(), branch_a), None);
            g.on_head(h);
        }
        let (roots, proof_a) = real_wire_epoch_proof(1);
        assert!(g.record_committed_epoch(1, roots));
        g.note_known_proof(&proof_a);
        let _ = g.publish_local_proof(proof_a.clone());
        assert!(g.pooled_proof(1).is_some());
        g.record_proof_commit(1, 2);
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));

        // Reorg at block 15 (epoch 1): branch B hashes differ from block 15 on.
        let branch_b = move |n: u64| {
            if n < 15 {
                branch_a(n)
            } else {
                Some(B256::repeat_byte(0xB0))
            }
        };
        assert_eq!(
            g.observe_canonical(26, B256::repeat_byte(0xB0), branch_b),
            Some(1)
        );
        // Orphaned branch A proof, roots, and commit record for epoch 1 are gone.
        assert!(g.pooled_proof(1).is_none());
        assert!(g.epoch_view().get(1).is_none());
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), None);

        // Canonical branch B: epoch 1 roots recorded again, branch B proof fetched and accepted.
        assert!(g.record_committed_epoch(1, roots));
        let ann = EpochProofMessage::New(NewEpochProof {
            epoch: 1,
            proof_hash: proof_a.proof_hash(),
            size: u64::try_from(proof_a.proof.len()).unwrap(),
        })
        .encode();
        let r = g.on_message(&b, NEW_EPOCH_PROOF, &ann).unwrap();
        assert_eq!(r.send.len(), 1);
        assert_eq!(r.send[0].1, GET_EPOCH_PROOF);
        let req = match EpochProofMessage::decode(GET_EPOCH_PROOF, &r.send[0].2).unwrap() {
            EpochProofMessage::Get(g) => g.request_id,
            _ => panic!("expected GetEpochProof"),
        };
        let ok = EpochProofMessage::Proof(EpochProofMsg {
            request_id: req,
            proof: Some(proof_a.clone()),
        })
        .encode();
        let r = g.on_message(&b, EPOCH_PROOF, &ok).unwrap();
        assert_eq!(r.accepted_proof_epoch, Some(1));
        assert!(g.pooled_proof(1).is_some());

        // Negative: extending the canonical chain is not a reorg.
        assert_eq!(
            g.observe_canonical(27, B256::repeat_byte(0xB0), branch_b),
            None
        );
        assert!(g.pooled_proof(1).is_some());
    }

    #[test]
    fn committed_header_proof_hash_starts_the_sidecar_pruning_countdown() {
        let mut g = NodePqGossip::new(0, 10);
        let (_, proof) = real_wire_epoch_proof(1);
        let hash = proof.proof_hash();
        g.note_known_proof(&proof);
        // Before the v0.6 sidecar fork is set, nothing is scanned.
        assert!(g.scan_committed_proofs(35, |_| Some(hash)).is_empty());
        g.set_v06_block(0);
        // EpochProof(1) committed in block 25 (epoch 2).
        let recorded = g.scan_committed_proofs(35, |n| (n == 25).then_some(hash));
        assert_eq!(recorded, vec![1]);
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));
        // Unknown proof hashes are not attributed to any epoch.
        assert!(g
            .scan_committed_proofs(40, |n| (n == 38).then_some(B256::repeat_byte(0xEE)))
            .is_empty());
    }

    #[test]
    fn proof_committed_before_it_was_known_starts_the_countdown_once_known() {
        let mut g = NodePqGossip::new(0, 10);
        g.set_v06_block(0);
        let (_, proof) = real_wire_epoch_proof(1);
        let hash = proof.proof_hash();
        // Block 25 (epoch 2) commits EpochProof(1) before this node has seen the proof.
        assert!(g
            .scan_committed_proofs(30, |n| (n == 25).then_some(hash))
            .is_empty());
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), None);
        // The proof arrives later: the earlier commitment now starts the countdown.
        g.note_known_proof(&proof);
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));
        // Resolved once; a second note does not restart anything.
        g.note_known_proof(&proof);
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));
    }

    #[test]
    fn no_fork_stays_inactive() {
        let mut g = NodePqGossip::new(u64::MAX, 900);
        g.on_head(1_000_000);
        assert!(!g.gossip().is_active());
    }

    #[test]
    fn envelope_to_wire_proof_checked_binds_public_inputs_hash_to_circuit_version() {
        let env = EpochProofEnvelope {
            version: 2,
            epoch: 7,
            pq_keys_root: B256::repeat_byte(0xa0),
            prover_scheme_id: 2,
            proof_bytes: vec![0x01, 0x02, 0x03],
        };
        let (last, headers) = (B256::repeat_byte(0x42), B256::repeat_byte(0x43));
        let h = B256::repeat_byte(0x77);

        // v0.5: no commitment; identical to the existing conversion.
        let v05 =
            envelope_to_wire_proof_checked(&env, last, headers, CIRCUIT_VERSION_V05, None).unwrap();
        assert_eq!(
            v05,
            envelope_to_wire_proof(&env, last, headers, CIRCUIT_VERSION_V05)
        );
        assert_eq!(v05.public_inputs_hash, None);
        assert!(
            envelope_to_wire_proof_checked(&env, last, headers, CIRCUIT_VERSION_V05, Some(h))
                .is_none()
        );

        // v0.6: non-zero commitment required and carried; the encoded proof round-trips.
        let v06 = envelope_to_wire_proof_checked(&env, last, headers, CIRCUIT_VERSION_V06, Some(h))
            .unwrap();
        assert_eq!(v06.circuit_version, CIRCUIT_VERSION_V06);
        assert_eq!(v06.public_inputs_hash, Some(h));
        assert!(v06.verify_v06_public_inputs(h));
        let msg = EpochProofMessage::Proof(EpochProofMsg {
            request_id: 1,
            proof: Some(v06.clone()),
        });
        assert_eq!(
            EpochProofMessage::decode(EPOCH_PROOF, &msg.encode()).unwrap(),
            msg
        );
        assert!(
            envelope_to_wire_proof_checked(&env, last, headers, CIRCUIT_VERSION_V06, None)
                .is_none()
        );
        assert!(envelope_to_wire_proof_checked(
            &env,
            last,
            headers,
            CIRCUIT_VERSION_V06,
            Some(B256::ZERO)
        )
        .is_none());
    }

    /// An archive node keeps sidecars past the committed-epoch window, so an old proven epoch must
    /// stay proven there. Epoch 2 is never proved and is the control.
    #[test]
    fn archive_backlog_counts_only_unproven_epochs_past_the_committed_window() {
        let window = u64::try_from(MAX_TRACKED_COMMITTED_EPOCHS).unwrap();
        let mut g = NodePqGossip::new_with_archive(0, 10, true);
        let (roots, _) = real_wire_epoch_proof(1);
        g.on_head(50);
        for epoch in 1..=3u8 {
            g.originate_sidecar(&chunk(u64::from(epoch), epoch))
                .unwrap();
        }
        assert_eq!(g.unproven_epochs(), 3);
        // Epoch 1 is proved through the header scan, epoch 3 through a v0.6 block body.
        g.record_proof_commit(1, 2);
        let proof = BlockEpochProof {
            epoch: 3,
            proof_bytes: Bytes::from_static(&[1]),
        };
        g.on_committed_block_v06(45, Some(&proof));

        for epoch in 1..=window {
            assert!(g.record_committed_epoch(epoch, roots));
        }
        assert_eq!(g.unproven_epochs(), 1, "inside the window");
        for epoch in window + 1..=window + 5 {
            assert!(g.record_committed_epoch(epoch, roots));
        }
        assert!(g.epoch_view().on_chain.is_empty(), "both markers expired");
        assert_eq!(g.unproven_epochs(), 1, "past the window");
    }

    /// A reorg that orphans the v0.6 block carrying a proof makes its epoch unproven again; a proof
    /// committed below the fork stays, and a new commit on the replacement branch counts.
    #[test]
    fn v06_reorg_returns_an_orphaned_proof_epoch_to_the_backlog() {
        let mut g = NodePqGossip::new(0, 10);
        g.on_head(35);
        g.originate_sidecar(&chunk(1, 0x01)).unwrap();
        g.originate_sidecar(&chunk(2, 0x02)).unwrap();
        let proof = |epoch| BlockEpochProof {
            epoch,
            proof_bytes: Bytes::from_static(&[1]),
        };
        g.on_committed_block_v06(31, Some(&proof(1)));
        g.on_committed_block_v06(34, Some(&proof(2)));
        assert_eq!(g.unproven_epochs(), 0);

        assert_eq!(g.on_reorg_v06(33), vec![2]);
        assert_eq!(g.unproven_epochs(), 1, "epoch 2 lost its commit");

        g.on_committed_block_v06(35, Some(&proof(2)));
        assert_eq!(g.unproven_epochs(), 0);
    }

    #[test]
    fn only_sidecars_of_imported_v06_blocks_are_retained_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let mut g = NodePqGossip::new(0, 10);
        g.set_v06_block(10);
        g.set_archive_dir(tmp.path());
        let extra = ExtraFieldsV3 {
            round: 2,
            quorum_cert: xone_primitives::QuorumCertV3 {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: B256::ZERO,
                    round: 1,
                    number: 1,
                },
                gap_number: 0,
                signer_bitmap: xone_primitives::encode_signer_bitmap(&[0]).unwrap(),
                sigs_root: B256::ZERO,
            },
        };
        let header = |number| Header {
            number,
            extra_data: extra.encode_extra(),
            ..Default::default()
        };
        let (imported, unknown, before) = (header(25), header(26), header(9));
        let add = |g: &mut NodePqGossip, epoch, h: &Header| {
            let mut c = chunk(epoch, 1);
            c.block_hash = h.hash();
            g.gossip_mut().sidecars_mut().insert(c).unwrap();
        };
        add(&mut g, 2, &imported);
        add(&mut g, 1, &imported);
        add(&mut g, 2, &unknown);
        add(&mut g, 0, &before);
        let known = [imported.clone(), before.clone()];
        let find = |h: B256| known.iter().find(|x| x.hash() == h).cloned();
        g.retain_imported_sidecars(B256::repeat_byte(1), find, |_, _, _| true);
        let kept = |g: &NodePqGossip| g.gossip().sidecars().clone();
        assert!(kept(&g).is_retained(2, imported.hash()));
        assert!(!kept(&g).is_complete(1, imported.hash()), "a wrong epoch");
        assert!(!kept(&g).is_retained(2, unknown.hash()));
        assert!(!kept(&g).is_retained(0, before.hash()));

        let all = |h: B256| {
            [&imported, &unknown]
                .into_iter()
                .find(|x| x.hash() == h)
                .cloned()
        };
        g.retain_imported_sidecars(B256::repeat_byte(1), all, |_, _, _| true);
        assert!(!kept(&g).is_retained(2, unknown.hash()), "same head");
        g.retain_imported_sidecars(B256::repeat_byte(2), all, |_, _, _| false);
        assert!(!kept(&g).is_complete(2, unknown.hash()), "a wrong payload");
        assert!(kept(&g).is_retained(2, imported.hash()));
    }

    #[test]
    fn sidecar_gauges_count_stored_entries_bytes_and_unproven_epochs() {
        let mut g = NodePqGossip::new(0, 900);
        g.on_head(900 * 3);
        g.originate_sidecar(&chunk(2, 0x21)).unwrap();
        g.originate_sidecar(&chunk(3, 0x31)).unwrap();
        g.publish_sidecar_gauges();
        let (entries, bytes, unproven) = sidecar_store_gauges().expect("sampled");
        let store = g.gossip().sidecars();
        assert_eq!(entries, u64::try_from(store.len()).unwrap());
        assert_eq!(bytes, u64::try_from(store.total_bytes()).unwrap());
        assert_eq!(entries, 2);
        assert!(bytes >= 128);
        assert_eq!(unproven, 2);
        assert_eq!(store.epochs().len(), 2);

        // A committed proof on chain takes its epoch out of the unproven backlog.
        g.mark_proof_on_chain(2);
        g.publish_sidecar_gauges();
        assert_eq!(sidecar_store_gauges().unwrap().2, 1);
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn accepted_0xe8_proof_immediately_cancels_whole_epoch_and_streaming_prover_work() {
        use crate::services::pq_epoch_prover::{
            EpochProverBackendKind, EpochProverBackends, EpochProverConfig, EpochProverDaemon,
        };
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::{Duration, Instant};
        use xone_consensus::v2::pq_epoch_prover::{
            BatchProof, BatchProofInput, BlockBatchItem, EpochProofVerifier, EpochProverError,
            StreamingBatchConfig, V06_SIGNER_BITMAP_BYTES,
        };

        struct GatedBackend {
            gate: Arc<(Mutex<bool>, Condvar)>,
            entered: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl EpochProverBackend for GatedBackend {
            fn prove(
                &mut self,
                input: &EpochProofInput,
            ) -> Result<EpochProofEnvelope, EpochProverError> {
                self.entered
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut open = self.gate.0.lock().unwrap();
                while !*open {
                    open = self.gate.1.wait(open).unwrap();
                }
                Ok(EpochProofEnvelope {
                    version: xone_consensus::v2::pq_epoch_prover::EPOCH_PROOF_ENVELOPE_VERSION,
                    epoch: input.epoch,
                    pq_keys_root: input.pq_keys_root,
                    prover_scheme_id: 1,
                    proof_bytes: vec![1u8; 32],
                })
            }
            fn prove_batch(
                &mut self,
                input: &BatchProofInput,
            ) -> Result<BatchProof, EpochProverError> {
                self.entered
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut open = self.gate.0.lock().unwrap();
                while !*open {
                    open = self.gate.1.wait(open).unwrap();
                }
                xone_consensus::v2::pq_epoch_prover::encode_option_b_batch_proof(input)
            }
        }
        struct AlwaysOkVerifier;
        impl EpochProofVerifier for AlwaysOkVerifier {
            fn verify(&self, _: &EpochProofEnvelope, _: &EpochProofInput) -> bool {
                true
            }
        }

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let g_clone = Arc::clone(&gate);
        let e_clone = Arc::clone(&entered);
        let backends = EpochProverBackends {
            factory: Arc::new(move || {
                Box::new(GatedBackend {
                    gate: Arc::clone(&g_clone),
                    entered: Arc::clone(&e_clone),
                })
            }),
            verifier: Arc::new(AlwaysOkVerifier),
        };
        let cfg = EpochProverConfig {
            enabled: true,
            threads: 2,
            backend: EpochProverBackendKind::External,
            batch: StreamingBatchConfig {
                max_blocks_per_batch: 2,
                max_signatures_per_batch: 1_300,
            },
        };
        struct GateGuard(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for GateGuard {
            fn drop(&mut self) {
                *self.0 .0.lock().unwrap_or_else(|e| e.into_inner()) = true;
                self.0 .1.notify_all();
            }
        }

        let prover = Arc::new(EpochProverDaemon::start(&cfg, false, Some(backends)).unwrap());
        // Declared after `prover` so unwinding opens `gate` before `prover` drops and joins workers.
        let _gate_guard = GateGuard(Arc::clone(&gate));

        // 1. Start a whole-epoch job for epoch 3 and a streaming batch job for epoch 4.
        let (roots3, proof3) = real_wire_epoch_proof(3);
        let (roots4, proof4) = real_wire_epoch_proof(4);
        prover
            .enqueue(EpochProofInput {
                epoch: 3,
                last_block_hash: roots3.last_block_hash,
                headers_root: roots3.headers_root,
                pq_keys_root: roots3.pq_keys_root,
                prev_epoch_proof_hash: B256::ZERO,
                sidecar_commitment: B256::repeat_byte(0x33),
                quorum_cert_count: 60,
                quorum_threshold: roots3.min_quorum,
                attestations: Vec::new(),
                v06_public_inputs: None,
            })
            .unwrap();
        for n in 1..=3u64 {
            let mut h = [0u8; 32];
            h[31] = u8::try_from(n).unwrap();
            prover
                .record_block(
                    4,
                    roots4.pq_keys_root,
                    BlockBatchItem {
                        block_number: n,
                        block_hash: B256::from(h),
                        signer_bitmap: [0u8; V06_SIGNER_BITMAP_BYTES],
                        signature_count: 73,
                        sidecar_payload_hash: B256::ZERO,
                    },
                )
                .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while entered.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            assert!(Instant::now() < deadline, "workers did not start");
            std::thread::sleep(Duration::from_millis(5));
        }

        // 2. Wire NodePqGossip to the prover and deliver valid 0xe8 proofs for epochs 3 & 4.
        let mut g = NodePqGossip::new(0, 900).with_epoch_prover(Some(Arc::clone(&prover)));
        g.on_head(900 * 5);
        let peer = PeerId::repeat_byte(7);
        g.on_connected(peer, PQ_WIRE_VERSION);
        g.record_committed_epoch(3, roots3);
        g.record_committed_epoch(4, roots4);

        for (ep, proof) in [(3u64, proof3), (4u64, proof4)] {
            let ann = EpochProofMessage::New(NewEpochProof {
                epoch: ep,
                proof_hash: proof.proof_hash(),
                size: u64::try_from(proof.proof.len()).unwrap(),
            })
            .encode();
            let req_actions = g.on_message(&peer, NEW_EPOCH_PROOF, &ann).unwrap();
            let req_id =
                match EpochProofMessage::decode(GET_EPOCH_PROOF, &req_actions.send[0].2).unwrap() {
                    EpochProofMessage::Get(GetEpochProof { request_id, .. }) => request_id,
                    _ => panic!("expected GetEpochProof"),
                };
            let reply = EpochProofMessage::Proof(EpochProofMsg {
                request_id: req_id,
                proof: Some(proof),
            })
            .encode();
            let accepted = g.on_message(&peer, EPOCH_PROOF, &reply).unwrap();
            assert_eq!(accepted.accepted_proof_epoch, Some(ep));
        }

        // 3. Both whole-epoch (3) and streaming (4) work were immediately cancelled.
        assert_eq!(prover.streaming_epoch_state(4), (0, 0, 0));
        assert_eq!(prover.stats().cancelled, 2);

        // Unblock workers; late completions are discarded.
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        std::thread::sleep(Duration::from_millis(40));
        assert!(prover.completed_proofs().is_empty());
        assert_eq!(prover.stats().completed, 0);
        assert_eq!(prover.stats().batches_completed, 0);
    }

    #[test]
    fn ephemeral_tc_sidecar_verifies_and_drops_without_storing_in_sidecar_store() {
        let mut g = NodePqGossip::new(100, 900);
        g.on_head(100);
        let a = PeerId::repeat_byte(1);
        g.on_connected(a, xone_net::eth::codes::PQ_AF_WIRE_VERSION);

        let slots: Vec<usize> = (0..73).collect();
        let bitmap = xone_primitives::encode_signer_bitmap(&slots).unwrap();
        let tc_sigs: Vec<Bytes> = (0..73u8).map(|i| Bytes::from(vec![i; 64])).collect();
        let tc_hash = xone_primitives::compute_tc_sigs_root(12, 450, &tc_sigs);
        let payload = xone_net::pq_sidecar::TcSidecarPayload {
            round: 12,
            gap_number: 450,
            tc_hash,
            signer_bitmap: bitmap,
            tc_sigs,
        };
        let wire = payload.encode().unwrap();

        // on_message_with must never pass TC sidecars into SidecarStore.
        let actions = g
            .on_message_with(&a, xone_net::pq_sidecar::SIDECAR_CODE, &wire, |_| true)
            .unwrap();
        assert!(actions.send.is_empty());
        assert_eq!(g.gossip().sidecars().total_bytes(), 0);

        // verify_and_drop verifies and records only (round, tc_hash), never retaining signatures.
        assert_eq!(
            g.on_ephemeral_tc_sidecar(&wire, |r, gap, _, sigs| r == 12
                && gap == 450
                && sigs.len() == 73)
                .unwrap(),
            (12, tc_hash)
        );
        assert!(g.has_verified_tc(12, tc_hash));
        assert_eq!(g.gossip().sidecars().total_bytes(), 0);
    }

    /// Four masternodes with hybrid ML-DSA-65 keys, for ephemeral TC sidecar verification tests.
    fn tc_nodes() -> Vec<(
        k256::ecdsa::SigningKey,
        fips204::ml_dsa_65::PrivateKey,
        alloy_primitives::Address,
        Bytes,
    )> {
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen as _, SerDes as _};
        (0..4u8)
            .map(|i| {
                let ec = k256::ecdsa::SigningKey::from_slice(&[i + 1; 32]).unwrap();
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i + 1; 32]);
                let p = ec.verifying_key().to_encoded_point(false);
                let who = alloy_primitives::Address::from_slice(
                    &alloy_primitives::keccak256(&p.as_bytes()[1..])[12..],
                );
                (ec, sk, who, Bytes::from(pk.into_bytes().to_vec()))
            })
            .collect()
    }

    fn tc_devnet_spec() -> xone_chainspec::ChainSpec {
        let mut s = xone_chainspec::Network::Devnet.spec();
        s.set_pq_devnet(true);
        s
    }

    fn hybrid_timeout_sig(
        n: &(
            k256::ecdsa::SigningKey,
            fips204::ml_dsa_65::PrivateKey,
            alloy_primitives::Address,
            Bytes,
        ),
        spec: &xone_chainspec::ChainSpec,
        round: u64,
        gap: u64,
    ) -> Bytes {
        use fips204::traits::Signer as _;
        let payload = xone_consensus::v2::cert::timeout_payload(round, gap);
        let m =
            xone_consensus::v2::hybrid::message(xone_primitives::Domain::TimeoutV2, spec, &payload);
        let (sig, id) =
            n.0.sign_prehash_recoverable(alloy_primitives::keccak256(&m).as_slice())
                .unwrap();
        let mut ec = sig.to_bytes().to_vec();
        ec.push(id.to_byte());
        let pq = n.1.try_sign_with_seed(&[9u8; 32], &m, &[]).unwrap();
        [ec, pq.to_vec()].concat().into()
    }

    #[test]
    fn forged_ephemeral_tc_sidecar_with_matching_root_is_rejected_and_not_recorded() {
        let spec = tc_devnet_spec();
        let nodes = tc_nodes();
        let masternodes: Vec<_> = nodes.iter().map(|n| n.2).collect();
        let keys: BTreeMap<_, _> = nodes.iter().map(|n| (n.2, n.3.clone())).collect();
        let (round, gap) = (12u64, 450u64);
        let ctx = TcSidecarVerifyCtx {
            spec: &spec,
            keys: &keys,
            masternodes: &masternodes,
            snapshot_candidates: 4,
            threshold: 0.667,
            epoch_index: 0,
        };
        let verify =
            |r: u64, g: u64, bm: &[u8; xone_primitives::SIGNER_BITMAP_BYTES], sigs: &[Bytes]| {
                verify_tc_sidecar_sigs(&ctx, r, g, bm, sigs)
            };
        let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1, 2]).unwrap();

        // genuine: three hybrid timeout signatures of slots 0, 1, 2
        let good: Vec<Bytes> = (0..3)
            .map(|i| hybrid_timeout_sig(&nodes[i], &spec, round, gap))
            .collect();
        let good_hash = xone_primitives::compute_tc_sigs_root(round, gap, &good);
        let good_wire = xone_net::pq_sidecar::TcSidecarPayload {
            round,
            gap_number: gap,
            tc_hash: good_hash,
            signer_bitmap: bitmap,
            tc_sigs: good.clone(),
        }
        .encode()
        .unwrap();
        let mut g = NodePqGossip::new(0, 900);
        assert_eq!(
            g.on_ephemeral_tc_sidecar(&good_wire, verify).unwrap(),
            (round, good_hash)
        );
        assert!(g.has_verified_tc(round, good_hash));

        // forged: garbage signatures whose root matches the attacker-chosen tc_hash
        let forged: Vec<Bytes> = (0..3u8)
            .map(|i| Bytes::from(vec![0xa0 ^ i; good[0].len()]))
            .collect();
        let forged_hash = xone_primitives::compute_tc_sigs_root(round, gap, &forged);
        let forged_wire = xone_net::pq_sidecar::TcSidecarPayload {
            round,
            gap_number: gap,
            tc_hash: forged_hash,
            signer_bitmap: bitmap,
            tc_sigs: forged,
        }
        .encode()
        .unwrap();
        assert_eq!(
            g.on_ephemeral_tc_sidecar(&forged_wire, verify),
            Err(xone_net::pq_sidecar::TcSidecarError::VerificationFailed)
        );
        assert!(!g.has_verified_tc(round, forged_hash));

        // genuine signatures placed in the wrong bitmap slots are refused
        let swapped: Vec<Bytes> = vec![good[1].clone(), good[0].clone(), good[2].clone()];
        let swapped_hash = xone_primitives::compute_tc_sigs_root(round, gap, &swapped);
        let swapped_wire = xone_net::pq_sidecar::TcSidecarPayload {
            round,
            gap_number: gap,
            tc_hash: swapped_hash,
            signer_bitmap: bitmap,
            tc_sigs: swapped,
        }
        .encode()
        .unwrap();
        assert!(g.on_ephemeral_tc_sidecar(&swapped_wire, verify).is_err());
        assert!(!g.has_verified_tc(round, swapped_hash));

        // below the certificate threshold (one signer) is refused
        let one = vec![good[0].clone()];
        let one_hash = xone_primitives::compute_tc_sigs_root(round, gap, &one);
        let one_wire = xone_net::pq_sidecar::TcSidecarPayload {
            round,
            gap_number: gap,
            tc_hash: one_hash,
            signer_bitmap: xone_primitives::encode_signer_bitmap(&[0]).unwrap(),
            tc_sigs: one,
        }
        .encode()
        .unwrap();
        assert!(g.on_ephemeral_tc_sidecar(&one_wire, verify).is_err());
        assert!(!g.has_verified_tc(round, one_hash));

        // the originating side rebuilds a sidecar the verifier accepts, ordered by slot
        let tc = xone_primitives::TimeoutCert {
            round,
            signatures: vec![good[2].clone(), good[0].clone(), good[1].clone()],
            gap_number: gap,
        };
        let built = tc_sidecar_for(&spec, &keys, &masternodes, &tc).unwrap();
        assert_eq!(built.tc_sigs, good);
        assert_eq!(built.signer_bitmap, bitmap);

        // WP v0.6 section 5.4: the TC a sidecar rebuilds has the certificate hash of the inline
        // TC, and the inline check (`verify_tc`) agrees with the sidecar check
        let rebuilt = xone_primitives::TimeoutCert {
            round,
            signatures: built.tc_sigs.clone(),
            gap_number: gap,
        };
        assert_eq!(
            xone_primitives::timeout_cert_hash(&rebuilt),
            xone_primitives::timeout_cert_hash(&tc)
        );
        let tctx = xone_consensus::v2::cert::TcContext {
            snapshot_candidates: 4,
            masternodes: &masternodes,
            threshold: 0.667,
        };
        let family = xone_consensus::v2::hybrid::Family::of_epoch(&spec, 0);
        let inline_ok = |sigs: &[Bytes]| {
            let t = xone_primitives::TimeoutCert {
                round,
                signatures: sigs.to_vec(),
                gap_number: gap,
            };
            xone_consensus::v2::hybrid::verify_tc(&spec, family, &keys, &t, &tctx).is_ok()
        };
        assert!(inline_ok(&tc.signatures));
        assert!(verify(round, gap, &built.signer_bitmap, &built.tc_sigs));
        let forged_sigs: Vec<Bytes> = (0..3u8)
            .map(|i| Bytes::from(vec![0xa0 ^ i; good[0].len()]))
            .collect();
        assert!(!inline_ok(&forged_sigs));
        assert!(!verify(round, gap, &bitmap, &forged_sigs));
        // a different signature set is a different certificate
        let mut other = tc.clone();
        other.signatures.pop();
        assert_ne!(
            xone_primitives::timeout_cert_hash(&other),
            xone_primitives::timeout_cert_hash(&tc)
        );
        let mut g2 = NodePqGossip::new(0, 900);
        assert!(g2
            .on_ephemeral_tc_sidecar(&built.encode().unwrap(), verify)
            .is_ok());
    }
    #[test]
    fn stage4_pure_pq_timeout_signatures_pass_sidecar_verification_and_building() {
        let nodes = tc_nodes();
        let masternodes: Vec<_> = nodes.iter().map(|n| n.2).collect();
        let keys: BTreeMap<_, _> = nodes.iter().map(|n| (n.2, n.3.clone())).collect();
        let (round, gap) = (12u64, 450u64);
        let mut spec = tc_devnet_spec();
        let switch = gap + spec.xdpos.gap;
        spec.pq_v05_stage1_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage2_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage3_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage4_block = xone_chainspec::ForkBlock::At(switch);
        assert!(spec.is_pq_v05_pure_pq_gap(gap));
        let ctx = TcSidecarVerifyCtx {
            spec: &spec,
            keys: &keys,
            masternodes: &masternodes,
            snapshot_candidates: 4,
            threshold: 0.667,
            epoch_index: 0,
        };
        let classical = xone_primitives::CLASSICAL_SIG;
        // Stage 4: the PQ part of each hybrid timeout signature stands alone
        let pq_only: Vec<Bytes> = (0..3)
            .map(|i| {
                hybrid_timeout_sig(&nodes[i], &spec, round, gap)[classical..]
                    .to_vec()
                    .into()
            })
            .collect();
        let bitmap = xone_primitives::encode_signer_bitmap(&[0, 1, 2]).unwrap();
        assert!(verify_tc_sidecar_sigs(&ctx, round, gap, &bitmap, &pq_only));

        // a PQ-only signature placed in the wrong slot is still refused
        let swapped = vec![pq_only[1].clone(), pq_only[0].clone(), pq_only[2].clone()];
        assert!(!verify_tc_sidecar_sigs(&ctx, round, gap, &bitmap, &swapped));

        // the originating side rebuilds the sidecar from a TC of PQ-only signatures
        let tc = xone_primitives::TimeoutCert {
            round,
            signatures: vec![pq_only[2].clone(), pq_only[0].clone(), pq_only[1].clone()],
            gap_number: gap,
        };
        let built = tc_sidecar_for(&spec, &keys, &masternodes, &tc).unwrap();
        assert_eq!(built.tc_sigs, pq_only);
        assert_eq!(built.signer_bitmap, bitmap);

        // before Stage 4 the same PQ-only signatures are refused
        let before = tc_devnet_spec();
        assert!(!before.is_pq_v05_pure_pq_gap(gap));
        let old = TcSidecarVerifyCtx {
            spec: &before,
            ..ctx
        };
        assert!(!verify_tc_sidecar_sigs(&old, round, gap, &bitmap, &pq_only));
        assert!(tc_sidecar_for(&before, &keys, &masternodes, &tc).is_none());
    }

    #[test]
    fn sync_mode_suppresses_epoch_proof_gossip_but_keeps_sidecars() {
        let mut g = NodePqGossip::new(0, 900);
        let p = PeerId::repeat_byte(0x51);
        g.on_connected(p, PQ_WIRE_VERSION);
        g.on_head(900);

        let (roots, proof) = real_wire_epoch_proof(0);
        assert!(g.record_committed_epoch(0, roots));

        // Enter sync mode: 0xe6 announcement must NOT trigger 0xe7 GetEpochProof fetch.
        g.set_syncing(true);
        assert!(g.is_syncing());
        let ann = EpochProofMessage::New(NewEpochProof {
            epoch: 0,
            proof_hash: proof.proof_hash(),
            size: u64::try_from(proof.proof.len()).unwrap(),
        });
        let r = g
            .on_message(&p, NEW_EPOCH_PROOF, &ann.encode())
            .expect("pq code");
        assert!(
            r.send.is_empty(),
            "0xe6 must not emit 0xe7 fetch while syncing"
        );
        assert!(r.disconnect.is_empty());
        assert_eq!(r.accepted_proof_epoch, None);

        // 0xe7 GetEpochProof and 0xe8 EpochProof are also suppressed while syncing.
        let get_msg = EpochProofMessage::Get(GetEpochProof {
            request_id: 7,
            epoch: 0,
        });
        assert!(g
            .on_message(&p, GET_EPOCH_PROOF, &get_msg.encode())
            .unwrap()
            .send
            .is_empty());
        let proof_msg = EpochProofMessage::Proof(EpochProofMsg {
            request_id: 7,
            proof: Some(proof.clone()),
        });
        let r_proof = g.on_message(&p, EPOCH_PROOF, &proof_msg.encode()).unwrap();
        assert!(r_proof.send.is_empty());
        assert_eq!(r_proof.accepted_proof_epoch, None);
        assert!(g.pooled_proof(0).is_none());

        // Local proof publish keeps the proof in the local pool while syncing; only the
        // outbound 0xe6 announcements are suppressed. Tick retries are suppressed.
        assert!(g.publish_local_proof(proof.clone()).send.is_empty());
        assert!(
            g.pooled_proof(0).is_some(),
            "local proof must enter the pool while syncing"
        );
        assert!(g.on_tick().send.is_empty());

        // 0xe5 sidecars still work while syncing (needed for trailing K = 10 epochs).
        let chunk = xone_net::pq_sidecar::SidecarChunk {
            epoch: 1,
            block_hash: B256::repeat_byte(0x7a),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from_static(b"trailing-sidecar"),
        };
        let r_sc = g
            .on_message_with(
                &p,
                xone_net::pq_sidecar::SIDECAR_CODE,
                &chunk.encode().unwrap(),
                |h| h == B256::repeat_byte(0x7a),
            )
            .unwrap();
        assert!(r_sc.disconnect.is_empty());
        assert!(g
            .gossip()
            .sidecars()
            .is_complete(1, B256::repeat_byte(0x7a)));

        // Leaving sync mode re-enables 0xe6 -> 0xe7 fetch immediately. Epoch 0 is already pooled
        // from the local publish above, so announce another committed epoch.
        g.set_syncing(false);
        assert!(!g.is_syncing());
        let (roots3, proof3) = real_wire_epoch_proof(3);
        assert!(g.record_committed_epoch(3, roots3));
        let ann3 = EpochProofMessage::New(NewEpochProof {
            epoch: 3,
            proof_hash: proof3.proof_hash(),
            size: u64::try_from(proof3.proof.len()).unwrap(),
        });
        let r_after = g
            .on_message(&p, NEW_EPOCH_PROOF, &ann3.encode())
            .expect("pq code");
        assert_eq!(r_after.send.len(), 1);
        assert_eq!(r_after.send[0].1, GET_EPOCH_PROOF);
    }

    #[test]
    fn archive_node_pq_gossip_retains_sidecars_across_more_than_ten_epochs() {
        let mut archive = NodePqGossip::new_with_archive(0, 10, true);
        let mut full = NodePqGossip::new_with_archive(0, 10, false);
        assert!(archive.is_archive());
        assert!(!full.is_archive());

        let p = PeerId::repeat_byte(0x61);
        archive.on_connected(p, PQ_WIRE_VERSION);
        full.on_connected(p, PQ_WIRE_VERSION);

        for epoch in 0..=14u64 {
            let head = epoch * 10;
            archive.on_head(head);
            full.on_head(head);
            let bh = B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]);
            let chunk = xone_net::pq_sidecar::SidecarChunk {
                epoch,
                block_hash: bh,
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: Bytes::from_static(b"epoch-sidecar"),
            };
            let body = chunk.encode().unwrap();
            archive.on_message_with(&p, xone_net::pq_sidecar::SIDECAR_CODE, &body, |h| h == bh);
            full.on_message_with(&p, xone_net::pq_sidecar::SIDECAR_CODE, &body, |h| h == bh);
        }

        // Advance to epoch 15 (head = 150): K = 10 prunes epochs 0..5 on full, keeps all on archive.
        archive.on_head(150);
        full.on_head(150);

        assert_eq!(archive.gossip().sidecars().len(), 15);
        for epoch in 0..=14u64 {
            let bh = B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]);
            assert!(archive.gossip().sidecars().is_complete(epoch, bh));
        }

        // Proof-gated pruning: epochs 0..5 have their proofs committed on chain early enough
        // for the K-epoch countdown to finish by epoch 15.
        for epoch in 0..5u64 {
            full.gossip_mut()
                .sidecars_mut()
                .record_proof_commit(epoch, epoch + 1);
        }
        assert_eq!(full.gossip_mut().sidecars_mut().prune(15), 5);
        assert_eq!(full.gossip().sidecars().len(), 10);
        for epoch in 0..5u64 {
            let bh = B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]);
            assert!(!full.gossip().sidecars().is_complete(epoch, bh));
        }
        for epoch in 5..=14u64 {
            let bh = B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]);
            assert!(full.gossip().sidecars().is_complete(epoch, bh));
        }
    }

    /// Sidecars of a proved epoch go only once the block that commits the proof is final. A
    /// proof reorged out before that keeps them; archive nodes keep them always.
    #[test]
    fn v06_sidecars_are_pruned_only_after_the_proof_commit_is_final() {
        let proof = BlockEpochProof {
            epoch: 1,
            proof_bytes: Bytes::from_static(&[7]),
        };
        let sidecar = chunk(1, 0x01);
        let mut full = NodePqGossip::new_with_archive(0, 10, false);
        let mut archive = NodePqGossip::new_with_archive(0, 10, true);
        for node in [&mut full, &mut archive] {
            node.on_head(30);
            node.originate_sidecar(&sidecar).unwrap();
            node.on_committed_block_v06(35, Some(&proof));
            assert_eq!(node.prune_final_proved(34), 0, "commit not final");
        }
        // The commit is orphaned before it is final: the epoch is unproven and keeps its sidecar.
        assert_eq!(full.on_reorg_v06(33), vec![1]);
        assert_eq!(full.prune_final_proved(100), 0);
        assert!(full.gossip().sidecars().is_complete(1, sidecar.block_hash));
        // Committed again on the new branch, then final.
        full.on_committed_block_v06(36, Some(&proof));
        assert_eq!(full.prune_final_proved(35), 0);
        assert_eq!(full.prune_final_proved(36), 1);
        assert!(!full.gossip().sidecars().is_complete(1, sidecar.block_hash));
        assert_eq!(archive.prune_final_proved(100), 0);
        assert!(archive
            .gossip()
            .sidecars()
            .is_complete(1, sidecar.block_hash));
    }

    /// A node that finalizes the proof keeps the sidecars for the retention window, so a peer
    /// that is an epoch or more behind can still fetch them; past the window they go.
    #[test]
    fn v06_sidecars_outlive_proof_finality_by_the_retention_window() {
        let proof = BlockEpochProof {
            epoch: 1,
            proof_bytes: Bytes::from_static(&[7]),
        };
        let sidecar = chunk(1, 0x01);
        let mut n = NodePqGossip::new_with_archive(0, 10, false).with_retain_blocks(25);
        n.on_head(30);
        n.originate_sidecar(&sidecar).unwrap();
        n.on_committed_block_v06(35, Some(&proof));
        // final from 35, but two-plus epochs on the peer is still inside the window
        assert_eq!(n.prune_final_proved(59), 0);
        assert!(n.gossip().sidecars().is_complete(1, sidecar.block_hash));
        assert_eq!(n.prune_final_proved(60), 1);
        assert!(!n.gossip().sidecars().is_complete(1, sidecar.block_hash));
    }

    /// The epoch-switch prune keeps a proved epoch for the same retention window: K epochs after
    /// the commit is not enough (5150 lost epochs 849-878 to it, 27 Dec), the window is added.
    #[test]
    fn v06_epoch_switch_prune_keeps_the_retention_window() {
        let proof = BlockEpochProof {
            epoch: 1,
            proof_bytes: Bytes::from_static(&[7]),
        };
        let sidecar = chunk(1, 0x01);
        let mut n = NodePqGossip::new_with_archive(0, 10, false).with_retain_blocks(25);
        n.on_head(30);
        n.originate_sidecar(&sidecar).unwrap();
        n.on_committed_block_v06(35, Some(&proof));
        n.record_proof_commit(1, 3);
        // committed in epoch 3: K = 10 alone would drop it at epoch 13; 25 blocks is 3 epochs more
        n.on_head(150);
        assert!(n.gossip().sidecars().is_complete(1, sidecar.block_hash));
        n.on_head(160);
        assert!(!n.gossip().sidecars().is_complete(1, sidecar.block_hash));
    }

    #[test]
    fn v06_block_commit_retains_archive_sidecars() {
        let mut archive = NodePqGossip::new_with_archive(0, 10, true);
        let mut full = NodePqGossip::new_with_archive(0, 10, false);
        let sidecar = chunk(1, 0x01);
        let (_, wire_proof) = real_wire_epoch_proof(sidecar.epoch);
        let proof = BlockEpochProof {
            epoch: wire_proof.epoch,
            proof_bytes: wire_proof.proof,
        };

        for node in [&mut archive, &mut full] {
            node.on_head(30);
            node.originate_sidecar(&sidecar).unwrap();
            node.on_committed_block_v06(35, Some(&proof));
            assert_eq!(node.prune_final_proved(34), 0, "commit block not final yet");
            assert_eq!(
                node.inclusion_index().committed_proof(proof.epoch),
                Some((35, proof.proof_hash()))
            );
        }

        // Once block 35 is final, the full node drops the sidecar and the archive node keeps it.
        assert_eq!(full.prune_final_proved(35), 1);
        assert!(!full.gossip().sidecars().is_complete(1, sidecar.block_hash));
        assert_eq!(archive.prune_final_proved(35), 0);
        assert!(archive
            .gossip()
            .sidecars()
            .is_complete(1, sidecar.block_hash));
    }

    #[test]
    fn v06_body_proof_pool_hit_skips_reverify_commits_and_prunes_once_final() {
        let mut g = NodePqGossip::new(0, 10);
        g.on_head(20);
        let (roots1, proof1) = real_wire_epoch_proof(1);
        let (roots2, proof2) = real_wire_epoch_proof(2);
        assert!(g.record_committed_epoch(1, roots1));
        assert!(g.record_committed_epoch(2, roots2));
        // Insert both proofs into the local pool.
        let _ = g.publish_local_proof(proof1.clone());
        let _ = g.publish_local_proof(proof2.clone());

        // Insert sidecars for epochs 1 and 2.
        g.originate_sidecar(&chunk(1, 0x01)).unwrap();
        g.originate_sidecar(&chunk(2, 0x02)).unwrap();

        // Proposer selects oldest unproven epoch (epoch 1) first.
        let picked = g.select_next_body_epoch_proof(3).expect("pick epoch 1");
        assert_eq!(picked.epoch, 1);

        // Import sees pool hit -> returns Ok(true) without re-verifying.
        assert_eq!(g.verify_or_skip_body_epoch_proof(&picked), Ok(true));
        let mut no_roots = NodePqGossip::new(0, 10);
        no_roots.on_head(20);
        let _ = no_roots.publish_local_proof(proof1.clone());
        assert_eq!(
            no_roots.verify_or_skip_body_epoch_proof(&picked),
            Ok(true),
            "pool hit must skip cryptographic re-verify"
        );

        // Commit block 35 carrying epoch 1 proof: drops epoch 1 from pool and indexes it.
        g.on_committed_block_v06(35, Some(&picked));
        assert_eq!(g.prune_final_proved(34), 0);
        assert!(g.pooled_proof(1).is_none());
        assert_eq!(
            g.inclusion_index().committed_proof(1),
            Some((35, picked.proof_hash()))
        );

        // Next proposer pick skips proved epoch 1 and selects epoch 2.
        let picked2 = g.select_next_body_epoch_proof(3).expect("pick epoch 2");
        assert_eq!(picked2.epoch, 2);

        // Block 35 final: epoch 1 sidecar is pruned; unproven epoch 2 is KEPT!
        assert_eq!(g.prune_final_proved(35), 1);
        assert_eq!(g.gossip().sidecars().get(1, B256::repeat_byte(0x01)), None);
        assert!(g
            .gossip()
            .sidecars()
            .get(2, B256::repeat_byte(0x02))
            .is_some());

        // Syncing node without gossip (empty pool) verifies epoch 1 proof freshly -> Ok(false).
        let mut sync_node = NodePqGossip::new(0, 10);
        assert!(sync_node.record_committed_epoch(1, roots1));
        assert_eq!(
            sync_node.verify_or_skip_body_epoch_proof(&picked),
            Ok(false)
        );
        // Tampered proof bytes are rejected.
        let bad = BlockEpochProof {
            epoch: 1,
            proof_bytes: Bytes::from_static(b"forged-proof"),
        };
        assert!(sync_node.verify_or_skip_body_epoch_proof(&bad).is_err());
    }

    #[test]
    fn reorg_after_the_committing_block_lets_the_older_epoch_proof_be_fetched_again() {
        let mut g = NodePqGossip::new(0, 10);
        g.set_v06_block(0);
        let (a, b) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        let branch_a = |n: u64| {
            Some(B256::from(
                [0xA0u8.wrapping_add(u8::try_from(n % 16).unwrap()); 32],
            ))
        };
        for h in 0..=25u64 {
            assert_eq!(g.observe_canonical(h, branch_a(h).unwrap(), branch_a), None);
            g.on_head(h);
        }
        let (roots, proof) = real_wire_epoch_proof(1);
        assert!(g.record_committed_epoch(1, roots));
        g.note_known_proof(&proof);
        let _ = g.publish_local_proof(proof.clone());
        g.originate_sidecar(&chunk(1, 0x11)).unwrap();
        // Branch A commits EpochProof(1) in epoch 2: epoch 1 is marked on chain and leaves the pool.
        g.record_proof_commit(1, 2);
        assert!(g.epoch_view().on_chain.contains(&1));
        assert!(g.pooled_proof(1).is_none());
        g.publish_sidecar_gauges();
        assert_eq!(sidecar_store_gauges().unwrap().2, 0);

        // Tip reorg at block 24 (epoch 2) orphans the committing block; epoch 1 itself is untouched.
        let branch_b = move |n: u64| {
            if n < 24 {
                branch_a(n)
            } else {
                Some(B256::repeat_byte(0xB0))
            }
        };
        assert_eq!(
            g.observe_canonical(25, B256::repeat_byte(0xB0), branch_b),
            Some(2)
        );
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), None);
        assert!(!g.epoch_view().on_chain.contains(&1));
        // Branch B (blocks 24..=25) carries no commitment of EpochProof(1).
        assert!(g.scan_committed_proofs(25, |_| None).is_empty());
        g.publish_sidecar_gauges();
        assert_eq!(sidecar_store_gauges().unwrap().2, 1);

        // A peer's 0xe6 announcement for EpochProof(1) is wanted again and the proof is accepted.
        let ann = EpochProofMessage::New(NewEpochProof {
            epoch: 1,
            proof_hash: proof.proof_hash(),
            size: u64::try_from(proof.proof.len()).unwrap(),
        })
        .encode();
        let r = g.on_message(&b, NEW_EPOCH_PROOF, &ann).unwrap();
        assert_eq!(r.send.len(), 1);
        assert_eq!(r.send[0].1, GET_EPOCH_PROOF);
        let req = match EpochProofMessage::decode(GET_EPOCH_PROOF, &r.send[0].2).unwrap() {
            EpochProofMessage::Get(g) => g.request_id,
            _ => panic!("expected GetEpochProof"),
        };
        let ok = EpochProofMessage::Proof(EpochProofMsg {
            request_id: req,
            proof: Some(proof.clone()),
        })
        .encode();
        let r = g.on_message(&b, EPOCH_PROOF, &ok).unwrap();
        assert_eq!(r.accepted_proof_epoch, Some(1));
        assert!(g.pooled_proof(1).is_some());
    }

    #[test]
    fn only_a_pooled_proof_that_the_fork_can_change_is_set_aside() {
        let c = V06Coordinator::new();
        for epoch in 1..=3u64 {
            c.note_verified_proof(epoch, Bytes::from(vec![u8::try_from(epoch).unwrap()]));
        }
        c.set_aside_proofs([(0, Bytes::from_static(b"a")), (2, Bytes::from_static(b"b"))]);
        c.set_aside_pooled_above(29, 10);
        assert_eq!(
            c.take_reorged_proofs().into_keys().collect::<Vec<_>>(),
            [0, 2, 3]
        );
        c.note_verified_proof(3, Bytes::from_static(&[3]));
        c.set_aside_proofs([(0, Bytes::from_static(b"a")), (2, Bytes::from_static(b"b"))]);
        c.set_aside_pooled_above(28, 10);
        assert_eq!(c.select_oldest_unproven_proof(9).unwrap().epoch, 1);
        c.record_committed_proof(1, 40, B256::repeat_byte(1));
        assert_eq!(c.select_oldest_unproven_proof(9), None);
        let kept: Vec<_> = c.take_reorged_proofs().into_iter().collect();
        assert_eq!(
            kept,
            [
                (0, Bytes::from_static(b"a")),
                (2, Bytes::from_static(&[2])),
                (3, Bytes::from_static(&[3]))
            ]
        );
        assert!(c.take_reorged_proofs().is_empty());
    }

    #[test]
    fn the_proofs_set_aside_are_bounded_and_the_newest_epochs_stay() {
        let c = V06Coordinator::new();
        let n = u64::try_from(MAX_TRACKED_COMMITTED_EPOCHS).unwrap();
        c.set_aside_proofs((0..n + 5).map(|e| (e, Bytes::from_static(b"p"))));
        let kept: Vec<u64> = c.take_reorged_proofs().into_keys().collect();
        assert_eq!(kept, (5..n + 5).collect::<Vec<_>>());
    }

    #[test]
    fn a_proof_gets_its_wire_form_back_only_with_the_roots_it_proves() {
        let mut g = NodePqGossip::new(0, 10);
        let (roots, wire) = real_wire_epoch_proof(1);
        assert_eq!(g.wire_proof(1, wire.proof.clone()), None);
        assert!(g.record_committed_epoch(1, roots));
        assert_eq!(g.wire_proof(1, wire.proof.clone()), Some(wire.clone()));
        assert_eq!(g.wire_proof(1, Bytes::from_static(b"forged")), None);
        let (roots06, wire06) = real_wire_epoch_proof_with(2, Some((v06_bitmaps(4), None)));
        assert!(g.record_committed_epoch(2, roots06));
        assert_eq!(g.wire_proof(2, wire06.proof.clone()), Some(wire06.clone()));
        let other = EpochRoots {
            last_block_hash: B256::repeat_byte(0x99),
            ..roots
        };
        assert!(g.record_committed_epoch(1, other));
        assert_eq!(g.wire_proof(1, wire.proof), None);
    }

    #[test]
    fn mid_epoch_reorg_rescans_still_canonical_proof_commits_of_that_epoch() {
        let mut g = NodePqGossip::new(0, 10);
        g.set_v06_block(0);
        let (_, proof) = real_wire_epoch_proof(1);
        let hash = proof.proof_hash();
        g.note_known_proof(&proof);
        let branch_a = |n: u64| {
            Some(B256::from(
                [0xA0u8.wrapping_add(u8::try_from(n % 16).unwrap()); 32],
            ))
        };
        // Branch A: block 22 (epoch 2) commits EpochProof(1).
        let commit_a = move |n: u64| (n == 22).then_some(hash);
        for h in 0..=27u64 {
            assert_eq!(g.observe_canonical(h, branch_a(h).unwrap(), branch_a), None);
            g.on_head(h);
            let _ = g.scan_committed_proofs(h, commit_a);
        }
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));

        // Mid-epoch reorg at block 25 (still epoch 2); block 22 stays canonical and still commits it.
        let branch_b = move |n: u64| {
            if n < 25 {
                branch_a(n)
            } else {
                Some(B256::repeat_byte(0xB0))
            }
        };
        assert_eq!(
            g.observe_canonical(27, B256::repeat_byte(0xB0), branch_b),
            Some(2)
        );
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), None);
        let recorded = g.scan_committed_proofs(27, commit_a);
        assert_eq!(recorded, vec![1]);
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));
        assert!(g.epoch_view().on_chain.contains(&1));
    }

    #[test]
    fn rewound_cursor_after_mid_epoch_reorg_survives_a_head_jump_over_the_scan_cap() {
        let epoch_len = 900;
        let mut g = NodePqGossip::new(0, epoch_len);
        g.set_v06_block(0);
        let (_, proof) = real_wire_epoch_proof(1);
        let hash = proof.proof_hash();
        g.note_known_proof(&proof);
        let branch_a = |n: u64| {
            Some(B256::from(
                [0xA0u8.wrapping_add(u8::try_from(n % 16).unwrap()); 32],
            ))
        };
        // Epoch 2 starts at block 1800; block 1802 commits EpochProof(1).
        let commit_a = move |n: u64| (n == 1802).then_some(hash);
        for h in 0..=1810u64 {
            assert_eq!(g.observe_canonical(h, branch_a(h).unwrap(), branch_a), None);
            g.on_head(h);
            let _ = g.scan_committed_proofs(h, commit_a);
        }
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));

        // Mid-epoch reorg at block 1805 (epoch 2) observed together with a head jump to 6000,
        // more than MAX_PROOF_SCAN_BLOCKS past the epoch start (1800).
        let far_head = 6000u64;
        assert!(far_head - 1800 > MAX_PROOF_SCAN_BLOCKS);
        let branch_b = move |n: u64| {
            if n < 1805 {
                branch_a(n)
            } else {
                Some(B256::repeat_byte(0xB0))
            }
        };
        assert_eq!(
            g.observe_canonical(far_head, B256::repeat_byte(0xB0), branch_b),
            Some(2)
        );
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), None);
        assert_eq!(g.proof_scan_cursor, Some(1799));
        // Block 1802 is still canonical on branch B and still commits the proof.
        let recorded = g.scan_committed_proofs(far_head, commit_a);
        assert_eq!(recorded, vec![1]);
        assert_eq!(g.gossip().sidecars().proof_commit_epoch(1), Some(2));
        assert!(g.epoch_view().on_chain.contains(&1));
        assert!(!g.proof_scan_rewound);
        assert_eq!(g.proof_scan_cursor, Some(far_head));
    }

    #[test]
    fn reorg_at_block_zero_rescans_from_block_zero() {
        let mut g = NodePqGossip::new(0, 10);
        g.set_v06_block(0);
        let branch_a = |_: u64| Some(B256::repeat_byte(0xA0));
        for h in 0..=3u64 {
            assert_eq!(g.observe_canonical(h, branch_a(h).unwrap(), branch_a), None);
        }
        let branch_b = |_: u64| Some(B256::repeat_byte(0xB0));
        assert_eq!(
            g.observe_canonical(3, B256::repeat_byte(0xB0), branch_b),
            Some(0)
        );
        assert_eq!(g.proof_scan_cursor, None);
    }
}
