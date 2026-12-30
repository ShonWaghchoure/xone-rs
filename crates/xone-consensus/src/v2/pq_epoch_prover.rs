//! Off-critical-path epoch prover for non-masternode full nodes
//! (`spec/consensus/pq-epoch-prover-hook.md`; XDPoS PQ Consensus v0.5 sections 5.8 and 5.9).
//!
//! Devnet-only, behind the `pq-devnet` feature. Pluggable backend and verifier traits, a bounded
//! job queue, a bounded proof envelope, and the built-in Option B cryptographic PQ-quorum prover
//! and verifier (`OptionBEpochProver` / `OptionBEpochProofVerifier`).
//!
//! The built-in Option B backend binds an epoch transition (`epoch`, `last_block_hash`,
//! `headers_root`, `pq_keys_root`, `prev_epoch_proof_hash`, `sidecar_commitment`,
//! `quorum_cert_count`) to a quorum of real post-quantum validator signatures verified against
//! `PQRegistry` slot 7 (`pq_keys_root`) via 7-level Merkle inclusion proofs and
//! `xone_evm::precompiles::pq_devnet_verify`.
//!
//! The library spawns no threads and does no I/O: the node daemon drives jobs on a low-priority
//! worker pool. Nothing here activates on any live network without a fork-block decision by the
//! owner.
//!
//! Side-channel note: job inputs, envelopes, attestations and proofs are public data; no signing
//! key enters this module.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{keccak256, Address, B256};

use crate::v2::pq_keys_root::{
    verify_inclusion, ActiveKeyLeaf, InclusionProof, PQ_KEYS_ROOT_DEPTH, PQ_KEYS_ROOT_LEAVES,
};

/// Maximum proof bytes in an envelope (512 KiB, matching v0.5 section 5.8 `MaxEpochProofSize`).
pub const MAX_EPOCH_PROOF_BYTES: usize = 512 * 1024;
/// Maximum pending jobs.
pub const MAX_PENDING_EPOCH_JOBS: usize = 16;
/// Maximum QCs in one epoch job.
pub const MAX_QUORUM_CERTS_PER_EPOCH: u32 = 4096;
/// Only supported envelope version.
pub const EPOCH_PROOF_ENVELOPE_VERSION: u8 = 1;
/// Built-in Option B epoch prover scheme ID (cryptographic PQ-quorum epoch proof).
pub const EPOCH_PROVER_OPTION_B_SCHEME_ID: u16 = 0x0102;
/// Option B proof payload format version (v2: real PQ signatures + PQKeysRoot Merkle proofs).
pub const OPTION_B_PROOF_VERSION: u8 = 2;

const OPTION_B_MAGIC: &[u8; 8] = b"XONE-EPB";
const OPTION_B_ATTEST_DOMAIN: &[u8] = b"XDC-PQ-V05-EPOCH-ATTEST-V1";
const OPTION_B_TRANSCRIPT_DOMAIN: &[u8] = b"XDC-PQ-V05-EPOCH-PROOF-OPTB-V2";
const HEADERS_ROOT_DOMAIN: &[u8] = b"XDC-PQ-V05-HEADERS-ROOT-V1";
const SIDECAR_COMMIT_DOMAIN: &[u8] = b"XDC-PQ-V05-SIDECAR-COMMIT-V1";
const V06_SIGNER_BITMAPS_ROOT_DOMAIN: &[u8] = b"XDC-PQ-V06-SIGNER-BITMAPS-ROOT-V1";
const V06_PUBLIC_INPUTS_DOMAIN: &[u8] = b"XDC-PQ-V06-EPOCH-PUBLIC-INPUTS-V1";
const V06_OPTION_B_ATTEST_DOMAIN: &[u8] = b"XDC-PQ-V06-EPOCH-ATTEST-V1";
const BATCH_COMMIT_DOMAIN: &[u8] = b"XDC-PQ-V06-BATCH-COMMIT-V1";
const OPTION_B_BATCH_MAGIC: &[u8; 8] = b"XONE-BT1";
const OPTION_B_BATCH_PROOF_DOMAIN: &[u8] = b"XDC-PQ-V06-BATCH-PROOF-OPTB-V1";
/// Default blocks per streaming in-epoch batch (WP v0.6 section 5.9: ~18 blocks / ~35 s).
pub const DEFAULT_BATCH_BLOCKS: usize = 18;
/// Default signature cap per streaming in-epoch batch (WP v0.6 section 5.9: ~1,300 signatures).
pub const DEFAULT_BATCH_SIGNATURES: usize = 1_300;
/// Hard upper bound on blocks per streaming batch.
pub const MAX_BATCH_BLOCKS: usize = 256;
/// Hard upper bound on signatures per streaming batch.
pub const MAX_BATCH_SIGNATURES: usize = 16_384;
/// Maximum proof bytes in a single [`BatchProof`] (512 KiB).
pub const MAX_BATCH_PROOF_BYTES: usize = MAX_EPOCH_PROOF_BYTES;
/// Only supported [`BatchProof`] version.
pub const BATCH_PROOF_VERSION: u8 = 1;
/// Fixed Option B batch proof payload length:
/// magic(8) + ver(1) + epoch(8) + batch_index(4) + block_count(4) + sig_count(4) + commitment(32) + digest(32) = 93 bytes.
const OPTION_B_BATCH_PAYLOAD_LEN: usize = 8 + 1 + 8 + 4 + 4 + 4 + 32 + 32;
/// Per-block signer bitmap width in bytes (108 masternode slots; top 4 bits of byte 13 must be 0).
pub const V06_SIGNER_BITMAP_BYTES: usize = 14;
/// Mask of the 4 unused top bits in byte 13 of a 108-slot signer bitmap.
pub const V06_SIGNER_BITMAP_UNUSED_MASK: u8 = 0xF0;
/// Domain magic for validator Option B epoch attestations carried inside `0xe5` sidecars.
pub const EPOCH_ATTESTATION_SIDECAR_MAGIC: &[u8; 8] = b"XONEATT1";
const SIGNER_BITMAP_BYTES: usize = PQ_KEYS_ROOT_LEAVES / 8;
/// Fixed header size of a v2 Option B proof payload before the attestation records:
/// magic(8) + ver(1) + epoch(8) + qc_count(4) + threshold(2) + att_count(2)
/// + 5*B256(160) + bitmap(16) + transcript(32) = 233 bytes.
const OPTION_B_HEADER_LEN: usize = 8 + 1 + 8 + 4 + 2 + 2 + (5 * 32) + SIGNER_BITMAP_BYTES + 32;
/// Maximum length of a single public key or signature in an attestation record (64 KiB cap).
const MAX_ATTESTATION_FIELD_BYTES: usize = 65_535;

/// Node role as seen by the prover hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// Active masternode signer: never proves.
    Masternode,
    /// Ordinary full node: may prove.
    FullNode,
}

/// One validator's post-quantum quorum attestation for an epoch transition, proven against
/// `pq_keys_root` (`PQRegistry` slot 7) via a Merkle inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochQuorumAttestation {
    /// Validator's active PQ key leaf committed under `pq_keys_root`.
    pub leaf: ActiveKeyLeaf,
    /// Merkle inclusion proof of `leaf` in the `PQRegistry` slot-7 tree.
    pub key_proof: InclusionProof,
    /// Post-quantum signature over [`epoch_attestation_digest`] under `leaf.scheme_id`.
    pub signature: Vec<u8>,
}

/// Canonical WP v0.6 section 5.3 public inputs for an epoch proof.
///
/// Commits to the epoch's header-hash chain, per-block 108-slot signer bitmaps, and the PQ key
/// snapshot root(s), including mid-epoch key rotations or masternode-set changes at a gap block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V06EpochPublicInputs {
    pub epoch: u64,
    pub last_block_hash: B256,
    pub headers_root: B256,
    /// Active `PQRegistry` slot-7 root at the start of the epoch.
    pub pq_keys_root: B256,
    /// Post-gap-block `PQRegistry` root when a rotation or masternode-set change takes effect
    /// inside the proved epoch; `None` for steady-state epochs.
    pub next_pq_keys_root: Option<B256>,
    /// 0-based block index within the epoch where `next_pq_keys_root` takes effect.
    /// Must be `Some(idx)` with `0 < idx < block_signer_bitmaps.len()` iff `next_pq_keys_root.is_some()`.
    pub key_switch_index: Option<u32>,
    /// One 14-byte (108-slot) signer bitmap per proved block in the epoch.
    pub block_signer_bitmaps: Vec<[u8; V06_SIGNER_BITMAP_BYTES]>,
}

/// Deterministic, domain-separated commitment over an epoch's per-block signer bitmaps.
pub fn compute_signer_bitmaps_root(bitmaps: &[[u8; V06_SIGNER_BITMAP_BYTES]]) -> B256 {
    if bitmaps.is_empty() {
        return B256::ZERO;
    }
    let mut buf = Vec::with_capacity(
        V06_SIGNER_BITMAPS_ROOT_DOMAIN.len() + 4 + bitmaps.len() * V06_SIGNER_BITMAP_BYTES,
    );
    buf.extend_from_slice(V06_SIGNER_BITMAPS_ROOT_DOMAIN);
    buf.extend_from_slice(
        &u32::try_from(bitmaps.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for bm in bitmaps {
        buf.extend_from_slice(bm);
    }
    keccak256(&buf)
}

impl V06EpochPublicInputs {
    /// Validate structural invariants of the v0.6 public inputs.
    pub fn validate(&self) -> Result<(), EpochProverError> {
        if self.last_block_hash.is_zero()
            || self.headers_root.is_zero()
            || self.pq_keys_root.is_zero()
            || self.block_signer_bitmaps.is_empty()
            || u32::try_from(self.block_signer_bitmaps.len()).is_err()
            || u32::try_from(self.block_signer_bitmaps.len())
                .is_ok_and(|n| n > MAX_QUORUM_CERTS_PER_EPOCH)
        {
            return Err(EpochProverError::BadInput);
        }
        for bm in &self.block_signer_bitmaps {
            if bm[V06_SIGNER_BITMAP_BYTES - 1] & V06_SIGNER_BITMAP_UNUSED_MASK != 0 {
                return Err(EpochProverError::BadInput);
            }
        }
        match (self.next_pq_keys_root, self.key_switch_index) {
            (None, None) => {}
            (Some(next_root), Some(switch_idx)) => {
                // A switch to the same key set is a no-op and must be encoded as (None, None),
                // so each epoch key schedule has exactly one canonical encoding.
                if next_root.is_zero()
                    || next_root == self.pq_keys_root
                    || switch_idx == 0
                    || usize::try_from(switch_idx)
                        .map_or(true, |idx| idx >= self.block_signer_bitmaps.len())
                {
                    return Err(EpochProverError::BadInput);
                }
            }
            _ => return Err(EpochProverError::BadInput),
        }
        Ok(())
    }

    /// Return the active `PQKeysRoot` that governs block `block_index` within the epoch.
    pub fn active_keys_root_for_block(&self, block_index: u32) -> Option<B256> {
        if usize::try_from(block_index).map_or(true, |idx| idx >= self.block_signer_bitmaps.len()) {
            return None;
        }
        match (self.next_pq_keys_root, self.key_switch_index) {
            (Some(next_root), Some(switch_idx)) if block_index >= switch_idx => Some(next_root),
            _ => Some(self.pq_keys_root),
        }
    }

    /// Canonical commitment over all v0.6 public inputs, shared by Option B and STARK verifiers.
    pub fn public_inputs_hash(&self) -> B256 {
        let bitmaps_root = compute_signer_bitmaps_root(&self.block_signer_bitmaps);
        let block_count = u32::try_from(self.block_signer_bitmaps.len()).unwrap_or(u32::MAX);
        let mut buf = Vec::with_capacity(V06_PUBLIC_INPUTS_DOMAIN.len() + 8 + 4 * 32 + 33 + 5 + 4);
        buf.extend_from_slice(V06_PUBLIC_INPUTS_DOMAIN);
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(self.last_block_hash.as_slice());
        buf.extend_from_slice(self.headers_root.as_slice());
        buf.extend_from_slice(self.pq_keys_root.as_slice());
        match self.next_pq_keys_root {
            None => buf.push(0x00),
            Some(r) => {
                buf.push(0x01);
                buf.extend_from_slice(r.as_slice());
            }
        }
        match self.key_switch_index {
            None => buf.push(0x00),
            Some(idx) => {
                buf.push(0x01);
                buf.extend_from_slice(&idx.to_be_bytes());
            }
        }
        buf.extend_from_slice(bitmaps_root.as_slice());
        buf.extend_from_slice(&block_count.to_be_bytes());
        keccak256(&buf)
    }
}

/// Bounded input of one epoch proof job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProofInput {
    pub epoch: u64,
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub prev_epoch_proof_hash: B256,
    pub sidecar_commitment: B256,
    pub quorum_cert_count: u32,
    pub quorum_threshold: u16,
    pub attestations: Vec<EpochQuorumAttestation>,
    /// Optional WP v0.6 section 5.3 public inputs (per-block signer bitmaps + gap-block key switch).
    /// `None` preserves exact v0.5 / QNet 5051 attestation digests and validation.
    pub v06_public_inputs: Option<V06EpochPublicInputs>,
}

/// Bounded proof envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProofEnvelope {
    pub version: u8,
    pub epoch: u64,
    pub pq_keys_root: B256,
    pub prover_scheme_id: u16,
    pub proof_bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochProverError {
    #[error("epoch proving is refused on an active masternode")]
    MasternodeRole,
    #[error("invalid epoch proof job input")]
    BadInput,
    #[error("epoch already queued, running or proved")]
    Duplicate,
    #[error("epoch proof queue is full")]
    QueueFull,
    #[error("no running job for this epoch")]
    NotRunning,
    #[error("unsupported epoch proof envelope version")]
    BadVersion,
    #[error("epoch proof envelope scheme id is zero")]
    BadScheme,
    #[error("epoch proof is empty or exceeds the size cap")]
    BadProofSize,
    #[error("epoch proof envelope does not match the job")]
    BindingMismatch,
    #[error("epoch proof failed verification")]
    VerificationFailed,
    #[error("prover backend failed")]
    BackendFailed,
}

/// Bounded batch-sizing configuration for streaming in-epoch proving (WP v0.6 section 5.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamingBatchConfig {
    /// Flush a batch after accumulating this many blocks (default 18, ~35 s).
    pub max_blocks_per_batch: usize,
    /// Flush a batch before exceeding this many PQ signatures (default 1,300).
    pub max_signatures_per_batch: usize,
}

impl Default for StreamingBatchConfig {
    fn default() -> Self {
        Self {
            max_blocks_per_batch: DEFAULT_BATCH_BLOCKS,
            max_signatures_per_batch: DEFAULT_BATCH_SIGNATURES,
        }
    }
}

impl StreamingBatchConfig {
    pub fn validate(&self) -> Result<(), EpochProverError> {
        if self.max_blocks_per_batch == 0
            || self.max_blocks_per_batch > MAX_BATCH_BLOCKS
            || self.max_signatures_per_batch == 0
            || self.max_signatures_per_batch > MAX_BATCH_SIGNATURES
        {
            return Err(EpochProverError::BadInput);
        }
        Ok(())
    }
}

/// One committed block's contribution to an active streaming batch during epoch E.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockBatchItem {
    pub block_number: u64,
    pub block_hash: B256,
    pub signer_bitmap: [u8; V06_SIGNER_BITMAP_BYTES],
    pub signature_count: u32,
    pub sidecar_payload_hash: B256,
}

/// Input for proving one sub-epoch streaming batch (~18 blocks / ~1,300 signatures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchProofInput {
    pub epoch: u64,
    pub batch_index: u32,
    pub pq_keys_root: B256,
    pub start_block_number: u64,
    pub end_block_number: u64,
    pub block_hashes: Vec<B256>,
    pub block_signer_bitmaps: Vec<[u8; V06_SIGNER_BITMAP_BYTES]>,
    pub signature_count: u32,
    pub sidecar_hashes: Vec<B256>,
}

impl BatchProofInput {
    pub fn validate(&self) -> Result<(), EpochProverError> {
        if self.block_hashes.is_empty()
            || self.block_hashes.len() > MAX_BATCH_BLOCKS
            || self.start_block_number > self.end_block_number
            || self.block_hashes.iter().any(B256::is_zero)
        {
            return Err(EpochProverError::BadInput);
        }
        if !self.block_signer_bitmaps.is_empty() {
            if self.block_signer_bitmaps.len() != self.block_hashes.len() {
                return Err(EpochProverError::BadInput);
            }
            for bm in &self.block_signer_bitmaps {
                if bm[V06_SIGNER_BITMAP_BYTES - 1] & V06_SIGNER_BITMAP_UNUSED_MASK != 0 {
                    return Err(EpochProverError::BadInput);
                }
            }
        }
        if !self.sidecar_hashes.is_empty() && self.sidecar_hashes.len() != self.block_hashes.len() {
            return Err(EpochProverError::BadInput);
        }
        Ok(())
    }

    /// Deterministic domain-separated commitment over this batch's blocks, bitmaps, and sidecars.
    pub fn batch_commitment(&self) -> B256 {
        let cap = BATCH_COMMIT_DOMAIN.len()
            + 8
            + 4
            + 32
            + 8
            + 8
            + 4
            + 4
            + self.block_hashes.len() * 32
            + 4
            + self.block_signer_bitmaps.len() * V06_SIGNER_BITMAP_BYTES
            + 4
            + self.sidecar_hashes.len() * 32;
        let mut buf = Vec::with_capacity(cap);
        buf.extend_from_slice(BATCH_COMMIT_DOMAIN);
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(&self.batch_index.to_be_bytes());
        buf.extend_from_slice(self.pq_keys_root.as_slice());
        buf.extend_from_slice(&self.start_block_number.to_be_bytes());
        buf.extend_from_slice(&self.end_block_number.to_be_bytes());
        buf.extend_from_slice(&self.signature_count.to_be_bytes());
        buf.extend_from_slice(
            &u32::try_from(self.block_hashes.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for h in &self.block_hashes {
            buf.extend_from_slice(h.as_slice());
        }
        buf.extend_from_slice(
            &u32::try_from(self.block_signer_bitmaps.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for bm in &self.block_signer_bitmaps {
            buf.extend_from_slice(bm);
        }
        buf.extend_from_slice(
            &u32::try_from(self.sidecar_hashes.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for sh in &self.sidecar_hashes {
            buf.extend_from_slice(sh.as_slice());
        }
        keccak256(&buf)
    }
}

/// Output of proving a single sub-epoch batch, held until epoch commit merges all batches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchProof {
    pub version: u8,
    pub epoch: u64,
    pub batch_index: u32,
    pub prover_scheme_id: u16,
    pub block_count: u32,
    pub signature_count: u32,
    pub batch_commitment: B256,
    pub proof_bytes: Vec<u8>,
}

impl BatchProof {
    /// Structural checks only; backend-specific cryptographic checks happen in merge_batches.
    pub fn check_structure(&self) -> Result<(), EpochProverError> {
        if self.version != BATCH_PROOF_VERSION {
            return Err(EpochProverError::BadVersion);
        }
        if self.prover_scheme_id == 0 {
            return Err(EpochProverError::BadScheme);
        }
        if self.block_count == 0
            || self.batch_commitment.is_zero()
            || self.proof_bytes.is_empty()
            || self.proof_bytes.len() > MAX_BATCH_PROOF_BYTES
        {
            return Err(EpochProverError::BadProofSize);
        }
        Ok(())
    }

    /// Structural checks plus binding to the originating BatchProofInput.
    pub fn check_binding(&self, input: &BatchProofInput) -> Result<(), EpochProverError> {
        self.check_structure()?;
        let expected_blocks =
            u32::try_from(input.block_hashes.len()).map_err(|_| EpochProverError::BadInput)?;
        if self.epoch != input.epoch
            || self.batch_index != input.batch_index
            || self.block_count != expected_blocks
            || self.signature_count != input.signature_count
            || self.batch_commitment != input.batch_commitment()
        {
            return Err(EpochProverError::BindingMismatch);
        }
        Ok(())
    }
}

/// Encode the canonical Option B leaf-batch proof payload for input.
pub fn encode_option_b_batch_proof(
    input: &BatchProofInput,
) -> Result<BatchProof, EpochProverError> {
    input.validate()?;
    let block_count =
        u32::try_from(input.block_hashes.len()).map_err(|_| EpochProverError::BadInput)?;
    let commitment = input.batch_commitment();
    let mut payload = Vec::with_capacity(OPTION_B_BATCH_PAYLOAD_LEN);
    payload.extend_from_slice(OPTION_B_BATCH_MAGIC);
    payload.push(BATCH_PROOF_VERSION);
    payload.extend_from_slice(&input.epoch.to_be_bytes());
    payload.extend_from_slice(&input.batch_index.to_be_bytes());
    payload.extend_from_slice(&block_count.to_be_bytes());
    payload.extend_from_slice(&input.signature_count.to_be_bytes());
    payload.extend_from_slice(commitment.as_slice());

    let mut pre = Vec::with_capacity(OPTION_B_BATCH_PROOF_DOMAIN.len() + payload.len());
    pre.extend_from_slice(OPTION_B_BATCH_PROOF_DOMAIN);
    pre.extend_from_slice(&payload);
    let digest = keccak256(&pre);
    payload.extend_from_slice(digest.as_slice());

    Ok(BatchProof {
        version: BATCH_PROOF_VERSION,
        epoch: input.epoch,
        batch_index: input.batch_index,
        prover_scheme_id: EPOCH_PROVER_OPTION_B_SCHEME_ID,
        block_count,
        signature_count: input.signature_count,
        batch_commitment: commitment,
        proof_bytes: payload,
    })
}

/// Verify the canonical Option B leaf-batch proof payload structure and digest.
pub fn verify_option_b_batch_proof_payload(batch: &BatchProof) -> bool {
    if batch.check_structure().is_err()
        || batch.prover_scheme_id != EPOCH_PROVER_OPTION_B_SCHEME_ID
        || batch.proof_bytes.len() != OPTION_B_BATCH_PAYLOAD_LEN
    {
        return false;
    }
    let b = &batch.proof_bytes;
    if &b[0..8] != OPTION_B_BATCH_MAGIC || b[8] != BATCH_PROOF_VERSION {
        return false;
    }
    let Ok(epoch_bytes) = b[9..17].try_into() else {
        return false;
    };
    let Ok(idx_bytes) = b[17..21].try_into() else {
        return false;
    };
    let Ok(blk_bytes) = b[21..25].try_into() else {
        return false;
    };
    let Ok(sig_bytes) = b[25..29].try_into() else {
        return false;
    };
    if u64::from_be_bytes(epoch_bytes) != batch.epoch
        || u32::from_be_bytes(idx_bytes) != batch.batch_index
        || u32::from_be_bytes(blk_bytes) != batch.block_count
        || u32::from_be_bytes(sig_bytes) != batch.signature_count
    {
        return false;
    }
    if B256::from_slice(&b[29..61]) != batch.batch_commitment {
        return false;
    }
    let mut pre = Vec::with_capacity(OPTION_B_BATCH_PROOF_DOMAIN.len() + 61);
    pre.extend_from_slice(OPTION_B_BATCH_PROOF_DOMAIN);
    pre.extend_from_slice(&b[..61]);
    keccak256(&pre) == B256::from_slice(&b[61..93])
}

/// Validate that batches forms a non-empty, contiguous 0..N sequence for epoch.
/// When expected_blocks is Some(n), also requires total covered blocks to equal n.
pub fn validate_batch_sequence(
    epoch: u64,
    expected_blocks: Option<u32>,
    batches: &[BatchProof],
) -> Result<u32, EpochProverError> {
    if batches.is_empty() {
        return Err(EpochProverError::BadInput);
    }
    let mut total_blocks: u32 = 0;
    for (pos, batch) in batches.iter().enumerate() {
        batch.check_structure()?;
        let expected_idx = u32::try_from(pos).map_err(|_| EpochProverError::BadInput)?;
        if batch.epoch != epoch || batch.batch_index != expected_idx {
            return Err(EpochProverError::BindingMismatch);
        }
        total_blocks = total_blocks
            .checked_add(batch.block_count)
            .ok_or(EpochProverError::BadInput)?;
    }
    if total_blocks == 0 || total_blocks > MAX_QUORUM_CERTS_PER_EPOCH {
        return Err(EpochProverError::BadInput);
    }
    if let Some(expected) = expected_blocks {
        if total_blocks != expected {
            return Err(EpochProverError::BindingMismatch);
        }
    }
    Ok(total_blocks)
}

/// Pluggable prover backend, run by the driver off the consensus path.
///
/// Supports both whole-epoch proving (prove) and WP v0.6 section 5.9 streaming in-epoch
/// batch proving (prove_batch during the epoch + merge_batches at epoch commit).
pub trait EpochProverBackend {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError>;

    /// Prove one sub-epoch streaming batch (~18 blocks / ~1,300 signatures) while the epoch runs.
    fn prove_batch(&mut self, input: &BatchProofInput) -> Result<BatchProof, EpochProverError> {
        encode_option_b_batch_proof(input)
    }

    /// Merge finished leaf-batch proofs at epoch commit into the final EpochProofEnvelope.
    fn merge_batches(
        &mut self,
        epoch_input: &EpochProofInput,
        batches: &[BatchProof],
    ) -> Result<EpochProofEnvelope, EpochProverError> {
        epoch_input.validate()?;
        let total_blocks = validate_batch_sequence(epoch_input.epoch, None, batches)?;
        if total_blocks > epoch_input.quorum_cert_count {
            return Err(EpochProverError::BindingMismatch);
        }
        self.prove(epoch_input)
    }
}

/// Pluggable cryptographic verifier hook.
pub trait EpochProofVerifier {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool;
}

/// Deterministic, domain-separated commitment over an epoch's canonical block header hashes.
pub fn compute_headers_root(header_hashes: &[B256]) -> B256 {
    if header_hashes.is_empty() {
        return B256::ZERO;
    }
    let mut buf = Vec::with_capacity(HEADERS_ROOT_DOMAIN.len() + 8 + header_hashes.len() * 32);
    buf.extend_from_slice(HEADERS_ROOT_DOMAIN);
    buf.extend_from_slice(
        &u64::try_from(header_hashes.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for h in header_hashes {
        buf.extend_from_slice(h.as_slice());
    }
    keccak256(&buf)
}

/// Deterministic, domain-separated sidecar commitment for an epoch's canonical header root.
pub fn compute_epoch_sidecar_commitment(
    epoch: u64,
    last_block_hash: B256,
    headers_root: B256,
) -> B256 {
    let mut buf = Vec::with_capacity(SIDECAR_COMMIT_DOMAIN.len() + 8 + 64);
    buf.extend_from_slice(SIDECAR_COMMIT_DOMAIN);
    buf.extend_from_slice(&epoch.to_be_bytes());
    buf.extend_from_slice(last_block_hash.as_slice());
    buf.extend_from_slice(headers_root.as_slice());
    keccak256(&buf)
}

/// Encode a single validator's Option B epoch attestation for `0xe5` sidecar transport:
/// `magic(8) || epoch(8) || candidate(20) || scheme_id(2) || sig_len(4) || signature`.
pub fn encode_epoch_attestation_sidecar(
    epoch: u64,
    candidate: alloy_primitives::Address,
    scheme_id: u16,
    signature: &[u8],
) -> Vec<u8> {
    let sig_len = u32::try_from(signature.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(8 + 8 + 20 + 2 + 4 + signature.len());
    out.extend_from_slice(EPOCH_ATTESTATION_SIDECAR_MAGIC);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(candidate.as_slice());
    out.extend_from_slice(&scheme_id.to_be_bytes());
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(signature);
    out
}

/// Strictly decode a validator Option B epoch attestation sidecar payload.
pub fn decode_epoch_attestation_sidecar(
    payload: &[u8],
) -> Option<(u64, alloy_primitives::Address, u16, Vec<u8>)> {
    const HDR_LEN: usize = 8 + 8 + 20 + 2 + 4;
    if payload.len() <= HDR_LEN || &payload[..8] != EPOCH_ATTESTATION_SIDECAR_MAGIC {
        return None;
    }
    let epoch = u64::from_be_bytes(payload[8..16].try_into().ok()?);
    let candidate = alloy_primitives::Address::from_slice(&payload[16..36]);
    let scheme_id = u16::from_be_bytes(payload[36..38].try_into().ok()?);
    let sig_len = usize::try_from(u32::from_be_bytes(payload[38..42].try_into().ok()?)).ok()?;
    if scheme_id == 0 || sig_len == 0 || sig_len > MAX_ATTESTATION_FIELD_BYTES {
        return None;
    }
    if payload.len() != HDR_LEN.checked_add(sig_len)? {
        return None;
    }
    Some((epoch, candidate, scheme_id, payload[HDR_LEN..].to_vec()))
}

/// XDPoS 2.0 strict >2/3 supermajority quorum threshold (`floor(2 * N / 3) + 1`, capped at `N`).
/// Yields 3 of 4, 73 of 108, 1 of 1, and 0 of 0.
pub fn supermajority_quorum(roster_size: usize) -> u16 {
    if roster_size == 0 {
        return 0;
    }
    let q = (roster_size.saturating_mul(2)) / 3 + 1;
    let capped = q.min(roster_size);
    u16::try_from(capped).unwrap_or(u16::MAX)
}

/// Domain-separated 32-byte digest that each quorum validator signs for an epoch transition.
#[allow(clippy::too_many_arguments)]
pub fn epoch_attestation_digest(
    epoch: u64,
    last_block_hash: B256,
    headers_root: B256,
    pq_keys_root: B256,
    prev_epoch_proof_hash: B256,
    sidecar_commitment: B256,
    quorum_cert_count: u32,
) -> B256 {
    let mut pre = Vec::with_capacity(OPTION_B_ATTEST_DOMAIN.len() + 8 + 5 * 32 + 4);
    pre.extend_from_slice(OPTION_B_ATTEST_DOMAIN);
    pre.extend_from_slice(&epoch.to_be_bytes());
    pre.extend_from_slice(last_block_hash.as_slice());
    pre.extend_from_slice(headers_root.as_slice());
    pre.extend_from_slice(pq_keys_root.as_slice());
    pre.extend_from_slice(prev_epoch_proof_hash.as_slice());
    pre.extend_from_slice(sidecar_commitment.as_slice());
    pre.extend_from_slice(&quorum_cert_count.to_be_bytes());
    keccak256(&pre)
}

/// WP v0.6 attestation digest: `keccak256(V06_OPTION_B_ATTEST_DOMAIN || base || public_inputs_hash)`,
/// where `base` is [`epoch_attestation_digest`]. Validators sign it, and the prover and every
/// verifier recompute it, from the epoch's [`V06EpochPublicInputs::public_inputs_hash`].
pub fn v06_epoch_attestation_digest(base: B256, public_inputs_hash: B256) -> B256 {
    let mut pre = Vec::with_capacity(V06_OPTION_B_ATTEST_DOMAIN.len() + 64);
    pre.extend_from_slice(V06_OPTION_B_ATTEST_DOMAIN);
    pre.extend_from_slice(base.as_slice());
    pre.extend_from_slice(public_inputs_hash.as_slice());
    keccak256(&pre)
}

impl EpochProofInput {
    pub fn validate(&self) -> Result<(), EpochProverError> {
        if self.pq_keys_root.is_zero()
            || self.last_block_hash.is_zero()
            || self.headers_root.is_zero()
            || self.quorum_cert_count == 0
            || self.quorum_cert_count > MAX_QUORUM_CERTS_PER_EPOCH
            || self.quorum_threshold == 0
            || usize::from(self.quorum_threshold) > PQ_KEYS_ROOT_LEAVES
        {
            return Err(EpochProverError::BadInput);
        }
        if let Some(v06) = &self.v06_public_inputs {
            v06.validate()?;
            if v06.epoch != self.epoch
                || v06.last_block_hash != self.last_block_hash
                || v06.headers_root != self.headers_root
                || v06.pq_keys_root != self.pq_keys_root
                || u32::try_from(v06.block_signer_bitmaps.len()).ok()
                    != Some(self.quorum_cert_count)
            {
                return Err(EpochProverError::BadInput);
            }
        }
        Ok(())
    }

    pub fn attestation_digest(&self) -> B256 {
        let base = epoch_attestation_digest(
            self.epoch,
            self.last_block_hash,
            self.headers_root,
            self.pq_keys_root,
            self.prev_epoch_proof_hash,
            self.sidecar_commitment,
            self.quorum_cert_count,
        );
        match &self.v06_public_inputs {
            None => base,
            Some(v06) => v06_epoch_attestation_digest(base, v06.public_inputs_hash()),
        }
    }
}

impl EpochProofEnvelope {
    /// Structural checks only; no cryptographic claim.
    pub fn check_structure(&self) -> Result<(), EpochProverError> {
        if self.version != EPOCH_PROOF_ENVELOPE_VERSION {
            return Err(EpochProverError::BadVersion);
        }
        if self.prover_scheme_id == 0 {
            return Err(EpochProverError::BadScheme);
        }
        if self.proof_bytes.is_empty() || self.proof_bytes.len() > MAX_EPOCH_PROOF_BYTES {
            return Err(EpochProverError::BadProofSize);
        }
        Ok(())
    }

    /// Structural checks plus binding to `input` (epoch and PQKeysRoot).
    pub fn check_binding(&self, input: &EpochProofInput) -> Result<(), EpochProverError> {
        self.check_structure()?;
        if self.epoch != input.epoch || self.pq_keys_root != input.pq_keys_root {
            return Err(EpochProverError::BindingMismatch);
        }
        Ok(())
    }
}

/// Result of completing a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    /// Verified proof for the epoch.
    Proved(EpochProofEnvelope),
    /// The job was cancelled because a peer proof was accepted; result discarded.
    Cancelled,
}

/// Bounded, deterministic scheduler state.
#[derive(Clone, Debug)]
pub struct EpochProverQueue {
    role: NodeRole,
    pending: VecDeque<EpochProofInput>,
    running: BTreeMap<u64, EpochProofInput>,
    cancelled: BTreeSet<u64>,
    proved: BTreeSet<u64>,
    max_pending: usize,
}

impl EpochProverQueue {
    pub fn new(role: NodeRole) -> Self {
        Self {
            role,
            pending: VecDeque::new(),
            running: BTreeMap::new(),
            cancelled: BTreeSet::new(),
            proved: BTreeSet::new(),
            max_pending: MAX_PENDING_EPOCH_JOBS,
        }
    }

    pub fn set_role(&mut self, role: NodeRole) {
        self.role = role;
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn running_len(&self) -> usize {
        self.running.len()
    }

    pub fn is_proved(&self, epoch: u64) -> bool {
        self.proved.contains(&epoch)
    }

    fn contains(&self, epoch: u64) -> bool {
        self.pending.iter().any(|j| j.epoch == epoch) || self.running.contains_key(&epoch)
    }

    /// Enqueue a job on a non-masternode full node.
    pub fn enqueue(&mut self, input: EpochProofInput) -> Result<(), EpochProverError> {
        if self.role == NodeRole::Masternode {
            return Err(EpochProverError::MasternodeRole);
        }
        input.validate()?;
        if self.contains(input.epoch) || self.proved.contains(&input.epoch) {
            return Err(EpochProverError::Duplicate);
        }
        if self.pending.len() >= self.max_pending {
            return Err(EpochProverError::QueueFull);
        }
        self.cancelled.remove(&input.epoch);
        self.pending.push_back(input);
        Ok(())
    }

    /// Take the oldest pending job for the driver's worker.
    pub fn start_next(&mut self) -> Result<Option<EpochProofInput>, EpochProverError> {
        if self.role == NodeRole::Masternode {
            return Err(EpochProverError::MasternodeRole);
        }
        let Some(job) = self.pending.pop_front() else {
            return Ok(None);
        };
        self.running.insert(job.epoch, job.clone());
        Ok(Some(job))
    }

    /// An accepted proof for `epoch` arrived from peers: drop pending or running work for it.
    /// Returns true when local work was cancelled.
    pub fn peer_proof_accepted(&mut self, epoch: u64) -> bool {
        let before = self.pending.len();
        self.pending.retain(|j| j.epoch != epoch);
        let mut cancelled = self.pending.len() != before;
        if self.running.remove(&epoch).is_some() {
            self.cancelled.insert(epoch);
            cancelled = true;
        }
        self.proved.insert(epoch);
        cancelled
    }

    /// Finish a running job with the backend output, checking structure, binding and `verifier`.
    pub fn complete(
        &mut self,
        epoch: u64,
        result: Result<EpochProofEnvelope, EpochProverError>,
        verifier: &dyn EpochProofVerifier,
    ) -> Result<Completion, EpochProverError> {
        if self.cancelled.remove(&epoch) {
            return Ok(Completion::Cancelled);
        }
        let Some(input) = self.running.remove(&epoch) else {
            return Err(EpochProverError::NotRunning);
        };
        let envelope = result?;
        envelope.check_binding(&input)?;
        if !verifier.verify(&envelope, &input) {
            return Err(EpochProverError::VerificationFailed);
        }
        self.proved.insert(epoch);
        Ok(Completion::Proved(envelope))
    }
}

/// Decoded header fields of an Option B v2 epoch proof payload.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OptionBHeader {
    epoch: u64,
    quorum_cert_count: u32,
    quorum_threshold: u16,
    attestation_count: u16,
    last_block_hash: B256,
    headers_root: B256,
    pq_keys_root: B256,
    prev_epoch_proof_hash: B256,
    sidecar_commitment: B256,
    signer_bitmap: [u8; SIGNER_BITMAP_BYTES],
    transcript_hash: B256,
}

fn encode_attestation(
    att: &EpochQuorumAttestation,
    out: &mut Vec<u8>,
) -> Result<(), EpochProverError> {
    if att.key_proof.index >= PQ_KEYS_ROOT_LEAVES
        || att.leaf.active_pk.is_empty()
        || att.leaf.active_pk.len() > MAX_ATTESTATION_FIELD_BYTES
        || att.signature.is_empty()
        || att.signature.len() > MAX_ATTESTATION_FIELD_BYTES
    {
        return Err(EpochProverError::BadInput);
    }
    let pk_len = u16::try_from(att.leaf.active_pk.len()).map_err(|_| EpochProverError::BadInput)?;
    let sig_len = u16::try_from(att.signature.len()).map_err(|_| EpochProverError::BadInput)?;
    out.extend_from_slice(att.leaf.candidate.as_slice());
    out.extend_from_slice(&att.leaf.scheme_id.to_be_bytes());
    let idx_u8 = u8::try_from(att.key_proof.index).map_err(|_| EpochProverError::BadInput)?;
    out.push(idx_u8);
    for sib in &att.key_proof.siblings {
        out.extend_from_slice(sib.as_slice());
    }
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&att.leaf.active_pk);
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(&att.signature);
    Ok(())
}

fn decode_attestation(buf: &[u8], cursor: &mut usize) -> Option<EpochQuorumAttestation> {
    let fixed = 20 + 2 + 1 + (PQ_KEYS_ROOT_DEPTH * 32) + 2;
    if buf.len().checked_sub(*cursor)? < fixed {
        return None;
    }
    let candidate = Address::from_slice(&buf[*cursor..*cursor + 20]);
    *cursor += 20;
    let scheme_id = u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]);
    *cursor += 2;
    let index = usize::from(buf[*cursor]);
    *cursor += 1;
    if index >= PQ_KEYS_ROOT_LEAVES || scheme_id == 0 {
        return None;
    }
    let mut siblings = [B256::ZERO; PQ_KEYS_ROOT_DEPTH];
    for sib in &mut siblings {
        *sib = B256::from_slice(&buf[*cursor..*cursor + 32]);
        *cursor += 32;
    }
    let pk_len = usize::from(u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]));
    *cursor += 2;
    if pk_len == 0 || buf.len().checked_sub(*cursor)? < pk_len + 2 {
        return None;
    }
    let active_pk = buf[*cursor..*cursor + pk_len].to_vec();
    *cursor += pk_len;
    let sig_len = usize::from(u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]));
    *cursor += 2;
    if sig_len == 0 || buf.len().checked_sub(*cursor)? < sig_len {
        return None;
    }
    let signature = buf[*cursor..*cursor + sig_len].to_vec();
    *cursor += sig_len;
    Some(EpochQuorumAttestation {
        leaf: ActiveKeyLeaf {
            candidate,
            scheme_id,
            active_pk,
        },
        key_proof: InclusionProof { index, siblings },
        signature,
    })
}

fn compute_transcript_hash(header_without_transcript: &[u8], encoded_attestations: &[u8]) -> B256 {
    let att_hash = keccak256(encoded_attestations);
    let mut pre =
        Vec::with_capacity(OPTION_B_TRANSCRIPT_DOMAIN.len() + header_without_transcript.len() + 32);
    pre.extend_from_slice(OPTION_B_TRANSCRIPT_DOMAIN);
    pre.extend_from_slice(header_without_transcript);
    pre.extend_from_slice(att_hash.as_slice());
    keccak256(&pre)
}

#[cfg(feature = "pq-devnet")]
fn verify_pq_signature(scheme_id: u16, pk: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    use xone_evm::pq_leansig as ls;
    // leanSig: the attestation digest itself, at an epoch-attestation leaf (type 3 of the leaf
    // rule, so 4 | leaf). The exact leaf needs the round, which the attestation pool checks.
    if scheme_id == ls::SCHEME_ID {
        return ls::signature_leaf(sig).is_some_and(|l| l >= 4 && l % 4 == 0)
            && ls::verify(pk, digest, sig);
    }
    xone_evm::precompiles::pq_devnet_verify(scheme_id, pk, digest, sig)
}

#[cfg(not(feature = "pq-devnet"))]
fn verify_pq_signature(_scheme_id: u16, _pk: &[u8], _digest: &[u8], _sig: &[u8]) -> bool {
    false
}

/// Which key of the attestation's leaf (0 primary, 1 backup) verifies its signature over `digest`,
/// and its bytes. The STARK prover needs the key that signed.
pub(crate) fn signing_key_index(
    att: &EpochQuorumAttestation,
    digest: B256,
) -> Option<(u8, Vec<u8>)> {
    crate::v2::pq_keys_root::split_candidate_keys(att.leaf.scheme_id, &att.leaf.active_pk)
        .into_iter()
        .enumerate()
        .find_map(|(i, pk)| {
            let pk = pk?;
            let ok = verify_pq_signature(att.leaf.scheme_id, pk, digest.as_slice(), &att.signature);
            ok.then(|| (u8::from(i == 1), pk.to_vec()))
        })
}

pub(crate) fn verify_attestations_and_bitmap(
    pq_keys_root: B256,
    digest: B256,
    quorum_threshold: u16,
    attestations: &[EpochQuorumAttestation],
    require_strict_order: bool,
) -> Option<[u8; SIGNER_BITMAP_BYTES]> {
    if quorum_threshold == 0
        || usize::from(quorum_threshold) > PQ_KEYS_ROOT_LEAVES
        || attestations.len() < usize::from(quorum_threshold)
        || attestations.len() > PQ_KEYS_ROOT_LEAVES
    {
        return None;
    }
    let mut bitmap = [0u8; SIGNER_BITMAP_BYTES];
    let mut seen_candidates = BTreeSet::new();
    let mut prev_index: Option<usize> = None;

    for att in attestations {
        let idx = att.key_proof.index;
        if idx >= PQ_KEYS_ROOT_LEAVES {
            return None;
        }
        if require_strict_order {
            if let Some(prev) = prev_index {
                if idx <= prev {
                    return None;
                }
            }
            prev_index = Some(idx);
        }
        let byte_idx = idx / 8;
        let bit_mask = 1u8 << (idx % 8);
        if (bitmap[byte_idx] & bit_mask) != 0 {
            return None;
        }
        if !seen_candidates.insert(att.leaf.candidate) {
            return None;
        }
        // 1. Merkle inclusion proof against PQRegistry slot-7 PQKeysRoot.
        if !verify_inclusion(pq_keys_root, &att.leaf, &att.key_proof) {
            return None;
        }
        // 2. Real post-quantum signature verification over the epoch transition digest.
        //    When a candidate holds primary + backup keys (WP v0.6 section 6.1), active_pk packs
        //    primary || backup; accept if either key verifies the attestation, and fail closed on
        //    malformed lengths.
        let sig_ok =
            crate::v2::pq_keys_root::split_candidate_keys(att.leaf.scheme_id, &att.leaf.active_pk)
                .into_iter()
                .flatten()
                .any(|pk| {
                    verify_pq_signature(att.leaf.scheme_id, pk, digest.as_slice(), &att.signature)
                });
        if !sig_ok {
            return None;
        }
        bitmap[byte_idx] |= bit_mask;
    }

    if seen_candidates.len() < usize::from(quorum_threshold) {
        return None;
    }
    Some(bitmap)
}

fn decode_option_b_header(b: &[u8]) -> Option<OptionBHeader> {
    if b.len() < OPTION_B_HEADER_LEN || &b[0..8] != OPTION_B_MAGIC {
        return None;
    }
    if b[8] != OPTION_B_PROOF_VERSION {
        return None;
    }
    let epoch = u64::from_be_bytes(b[9..17].try_into().ok()?);
    let quorum_cert_count = u32::from_be_bytes(b[17..21].try_into().ok()?);
    let quorum_threshold = u16::from_be_bytes(b[21..23].try_into().ok()?);
    let attestation_count = u16::from_be_bytes(b[23..25].try_into().ok()?);
    let last_block_hash = B256::from_slice(&b[25..57]);
    let headers_root = B256::from_slice(&b[57..89]);
    let pq_keys_root = B256::from_slice(&b[89..121]);
    let prev_epoch_proof_hash = B256::from_slice(&b[121..153]);
    let sidecar_commitment = B256::from_slice(&b[153..185]);
    let mut signer_bitmap = [0u8; SIGNER_BITMAP_BYTES];
    signer_bitmap.copy_from_slice(&b[185..201]);
    let transcript_hash = B256::from_slice(&b[201..233]);
    Some(OptionBHeader {
        epoch,
        quorum_cert_count,
        quorum_threshold,
        attestation_count,
        last_block_hash,
        headers_root,
        pq_keys_root,
        prev_epoch_proof_hash,
        sidecar_commitment,
        signer_bitmap,
        transcript_hash,
    })
}

/// Concrete Option B epoch prover backend for non-masternode full nodes (`0xe6`-`0xe8`).
///
/// Verifies every validator's Merkle inclusion proof against `pq_keys_root` and real PQ
/// signature over `epoch_attestation_digest`, enforces distinct signers and `quorum_threshold`,
/// and emits a canonical, self-contained v2 Option B epoch proof envelope.
#[derive(Clone, Copy, Debug, Default)]
pub struct OptionBEpochProver;

impl EpochProverBackend for OptionBEpochProver {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError> {
        input.validate()?;
        if input.attestations.len() < usize::from(input.quorum_threshold)
            || input.attestations.len() > PQ_KEYS_ROOT_LEAVES
        {
            return Err(EpochProverError::BadInput);
        }

        // Canonicalize by leaf index ascending so proof output is deterministic.
        let mut sorted = input.attestations.clone();
        sorted.sort_by_key(|a| a.key_proof.index);

        let digest = input.attestation_digest();
        let bitmap = verify_attestations_and_bitmap(
            input.pq_keys_root,
            digest,
            input.quorum_threshold,
            &sorted,
            true,
        )
        .ok_or(EpochProverError::VerificationFailed)?;

        let mut encoded_attestations = Vec::new();
        for att in &sorted {
            encode_attestation(att, &mut encoded_attestations)?;
        }

        let att_count = u16::try_from(sorted.len()).map_err(|_| EpochProverError::BadInput)?;
        let total_len = OPTION_B_HEADER_LEN + encoded_attestations.len();
        if total_len > MAX_EPOCH_PROOF_BYTES {
            return Err(EpochProverError::BadProofSize);
        }

        let mut proof_bytes = Vec::with_capacity(total_len);
        proof_bytes.extend_from_slice(OPTION_B_MAGIC);
        proof_bytes.push(OPTION_B_PROOF_VERSION);
        proof_bytes.extend_from_slice(&input.epoch.to_be_bytes());
        proof_bytes.extend_from_slice(&input.quorum_cert_count.to_be_bytes());
        proof_bytes.extend_from_slice(&input.quorum_threshold.to_be_bytes());
        proof_bytes.extend_from_slice(&att_count.to_be_bytes());
        proof_bytes.extend_from_slice(input.last_block_hash.as_slice());
        proof_bytes.extend_from_slice(input.headers_root.as_slice());
        proof_bytes.extend_from_slice(input.pq_keys_root.as_slice());
        proof_bytes.extend_from_slice(input.prev_epoch_proof_hash.as_slice());
        proof_bytes.extend_from_slice(input.sidecar_commitment.as_slice());
        proof_bytes.extend_from_slice(&bitmap);
        let transcript = compute_transcript_hash(&proof_bytes, &encoded_attestations);
        proof_bytes.extend_from_slice(transcript.as_slice());
        proof_bytes.extend_from_slice(&encoded_attestations);

        Ok(EpochProofEnvelope {
            version: EPOCH_PROOF_ENVELOPE_VERSION,
            epoch: input.epoch,
            pq_keys_root: input.pq_keys_root,
            prover_scheme_id: EPOCH_PROVER_OPTION_B_SCHEME_ID,
            proof_bytes,
        })
    }

    fn prove_batch(&mut self, input: &BatchProofInput) -> Result<BatchProof, EpochProverError> {
        encode_option_b_batch_proof(input)
    }

    fn merge_batches(
        &mut self,
        epoch_input: &EpochProofInput,
        batches: &[BatchProof],
    ) -> Result<EpochProofEnvelope, EpochProverError> {
        epoch_input.validate()?;
        let total_blocks = validate_batch_sequence(epoch_input.epoch, None, batches)?;
        if total_blocks > epoch_input.quorum_cert_count {
            return Err(EpochProverError::BindingMismatch);
        }
        for batch in batches {
            if !verify_option_b_batch_proof_payload(batch) {
                return Err(EpochProverError::VerificationFailed);
            }
        }
        self.prove(epoch_input)
    }
}

/// Cryptographic verifier for [`OptionBEpochProver`] envelopes and `0xe8` wire epoch proofs.
#[derive(Clone, Copy, Debug, Default)]
pub struct OptionBEpochProofVerifier;

impl OptionBEpochProofVerifier {
    /// Standalone cryptographic verification of an Option B v2 proof payload directly from the
    /// v0.5 section 5.8 wire fields (`epoch`, `last_block_hash`, `headers_root`,
    /// `pq_keys_root`) and the local minimum quorum threshold `min_quorum`.
    pub fn verify_wire_proof(
        &self,
        epoch: u64,
        last_block_hash: B256,
        headers_root: B256,
        pq_keys_root: B256,
        min_quorum: u16,
        proof_bytes: &[u8],
    ) -> bool {
        self.verify_wire_proof_with_v06_inputs(
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root,
            min_quorum,
            proof_bytes,
            None,
        )
    }

    /// Standalone cryptographic verification of a WP v0.6 Option B proof payload whose
    /// attestations are bound to the v0.6 public-inputs commitment `v06_public_inputs_hash`
    /// (non-zero). A v0.5 proof, or a v0.6 proof bound to different public inputs, is rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_wire_proof_v06(
        &self,
        epoch: u64,
        last_block_hash: B256,
        headers_root: B256,
        pq_keys_root: B256,
        min_quorum: u16,
        proof_bytes: &[u8],
        v06_public_inputs_hash: B256,
    ) -> bool {
        if v06_public_inputs_hash.is_zero() {
            return false;
        }
        self.verify_wire_proof_with_v06_inputs(
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root,
            min_quorum,
            proof_bytes,
            Some(v06_public_inputs_hash),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_wire_proof_with_v06_inputs(
        &self,
        epoch: u64,
        last_block_hash: B256,
        headers_root: B256,
        pq_keys_root: B256,
        min_quorum: u16,
        proof_bytes: &[u8],
        v06_public_inputs_hash: Option<B256>,
    ) -> bool {
        if proof_bytes.is_empty()
            || proof_bytes.len() > MAX_EPOCH_PROOF_BYTES
            || pq_keys_root.is_zero()
            || last_block_hash.is_zero()
            || headers_root.is_zero()
            || min_quorum == 0
            || usize::from(min_quorum) > PQ_KEYS_ROOT_LEAVES
        {
            return false;
        }
        let Some(hdr) = decode_option_b_header(proof_bytes) else {
            return false;
        };
        if hdr.epoch != epoch
            || hdr.last_block_hash != last_block_hash
            || hdr.headers_root != headers_root
            || hdr.pq_keys_root != pq_keys_root
            || hdr.quorum_cert_count == 0
            || hdr.quorum_cert_count > MAX_QUORUM_CERTS_PER_EPOCH
            || hdr.quorum_threshold < min_quorum
            || usize::from(hdr.quorum_threshold) > PQ_KEYS_ROOT_LEAVES
            || hdr.attestation_count < hdr.quorum_threshold
            || usize::from(hdr.attestation_count) > PQ_KEYS_ROOT_LEAVES
        {
            return false;
        }

        let att_slice = &proof_bytes[OPTION_B_HEADER_LEN..];
        let expected_transcript = compute_transcript_hash(&proof_bytes[..201], att_slice);
        if hdr.transcript_hash != expected_transcript {
            return false;
        }

        let mut cursor = 0usize;
        let mut attestations = Vec::with_capacity(usize::from(hdr.attestation_count));
        for _ in 0..hdr.attestation_count {
            let Some(att) = decode_attestation(att_slice, &mut cursor) else {
                return false;
            };
            attestations.push(att);
        }
        // Strict canonical decoding: no trailing bytes allowed.
        if cursor != att_slice.len() {
            return false;
        }

        let base = epoch_attestation_digest(
            hdr.epoch,
            hdr.last_block_hash,
            hdr.headers_root,
            hdr.pq_keys_root,
            hdr.prev_epoch_proof_hash,
            hdr.sidecar_commitment,
            hdr.quorum_cert_count,
        );
        // v0.5 (`None`): the base digest. v0.6 (`Some(h)`): the domain-separated digest
        // `keccak256(V06_OPTION_B_ATTEST_DOMAIN || base || h)`, matching `EpochProofInput::attestation_digest`.
        let digest = match v06_public_inputs_hash {
            None => base,
            Some(h) => v06_epoch_attestation_digest(base, h),
        };
        let Some(bitmap) = verify_attestations_and_bitmap(
            hdr.pq_keys_root,
            digest,
            hdr.quorum_threshold,
            &attestations,
            true,
        ) else {
            return false;
        };
        bitmap == hdr.signer_bitmap
    }
}

impl EpochProofVerifier for OptionBEpochProofVerifier {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
        if input.validate().is_err() {
            return false;
        }
        if envelope.check_binding(input).is_err() {
            return false;
        }
        if envelope.prover_scheme_id != EPOCH_PROVER_OPTION_B_SCHEME_ID {
            return false;
        }
        let Some(hdr) = decode_option_b_header(&envelope.proof_bytes) else {
            return false;
        };
        if hdr.quorum_cert_count != input.quorum_cert_count
            || hdr.quorum_threshold != input.quorum_threshold
            || hdr.prev_epoch_proof_hash != input.prev_epoch_proof_hash
            || hdr.sidecar_commitment != input.sidecar_commitment
        {
            return false;
        }
        // Bind to the same digest the prover signed: v0.6 public inputs (when attached) select the
        // domain-separated v0.6 digest; `None` keeps the exact v0.5 verification.
        self.verify_wire_proof_with_v06_inputs(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &envelope.proof_bytes,
            input
                .v06_public_inputs
                .as_ref()
                .map(V06EpochPublicInputs::public_inputs_hash),
        )
    }
}

/// Test-only deterministic stub backend. It produces a fixed byte pattern and makes **no**
/// claim about cryptographic soundness.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StubBackend;

#[cfg(test)]
impl EpochProverBackend for StubBackend {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError> {
        Ok(EpochProofEnvelope {
            version: EPOCH_PROOF_ENVELOPE_VERSION,
            epoch: input.epoch,
            pq_keys_root: input.pq_keys_root,
            prover_scheme_id: 1,
            proof_bytes: input.sidecar_commitment.as_slice().to_vec(),
        })
    }
}

/// Test-only stub verifier: accepts a stub proof that echoes the sidecar commitment.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StubVerifier;

#[cfg(test)]
impl EpochProofVerifier for StubVerifier {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
        envelope.proof_bytes == input.sidecar_commitment.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "pq-devnet")]
    use crate::v2::hybrid::ML_DSA_65;
    #[cfg(feature = "pq-devnet")]
    use crate::v2::pq_keys_root::{pq_keys_root, prove_inclusion};
    #[cfg(feature = "pq-devnet")]
    use fips204::ml_dsa_65;
    #[cfg(feature = "pq-devnet")]
    use fips204::traits::{KeyGen, SerDes, Signer};
    #[cfg(feature = "pq-devnet")]
    use std::time::Instant;

    fn job(epoch: u64) -> EpochProofInput {
        EpochProofInput {
            epoch,
            last_block_hash: B256::repeat_byte(0x11),
            headers_root: compute_headers_root(&[B256::repeat_byte(0x10), B256::repeat_byte(0x11)]),
            pq_keys_root: B256::repeat_byte(0xa0),
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment: B256::repeat_byte(0xc0),
            quorum_cert_count: 900,
            quorum_threshold: 3,
            attestations: Vec::new(),
            v06_public_inputs: None,
        }
    }

    #[cfg(feature = "pq-devnet")]
    fn mldsa65_roster(count: usize) -> (B256, Vec<(ActiveKeyLeaf, ml_dsa_65::PrivateKey)>) {
        let mut pairs = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[0] = u8::try_from(i + 1).unwrap();
            seed[31] = 0x55;
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            let mut addr = [0u8; 20];
            addr[19] = u8::try_from(i + 1).unwrap();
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
        (root, pairs)
    }

    #[cfg(feature = "pq-devnet")]
    fn signed_epoch_job(epoch: u64, roster_size: usize, signer_count: usize) -> EpochProofInput {
        let (root, pairs) = mldsa65_roster(roster_size);
        let leaves: Vec<ActiveKeyLeaf> = pairs.iter().map(|(l, _)| l.clone()).collect();
        let last_block_hash = B256::repeat_byte(0x42);
        let headers_root = compute_headers_root(&[
            B256::repeat_byte(0x40),
            B256::repeat_byte(0x41),
            last_block_hash,
        ]);
        let prev_epoch_proof_hash = B256::repeat_byte(0x09);
        let sidecar_commitment = B256::repeat_byte(0xc0);
        let quorum_cert_count = 900;
        let quorum_threshold = supermajority_quorum(roster_size);
        let digest = epoch_attestation_digest(
            epoch,
            last_block_hash,
            headers_root,
            root,
            prev_epoch_proof_hash,
            sidecar_commitment,
            quorum_cert_count,
        );
        let mut attestations = Vec::with_capacity(signer_count);
        for (leaf, sk) in pairs.iter().take(signer_count) {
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
        EpochProofInput {
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            prev_epoch_proof_hash,
            sidecar_commitment,
            quorum_cert_count,
            quorum_threshold,
            attestations,
            v06_public_inputs: None,
        }
    }

    fn run_one(q: &mut EpochProverQueue) -> (u64, Result<EpochProofEnvelope, EpochProverError>) {
        let mut backend = StubBackend;
        let j = q.start_next().unwrap().expect("a pending job");
        (j.epoch, backend.prove(&j))
    }

    #[test]
    fn masternode_role_refuses_enqueue_and_start() {
        let mut q = EpochProverQueue::new(NodeRole::Masternode);
        assert_eq!(q.enqueue(job(1)), Err(EpochProverError::MasternodeRole));
        assert_eq!(q.start_next(), Err(EpochProverError::MasternodeRole));
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(job(1)).unwrap();
        q.set_role(NodeRole::Masternode);
        assert_eq!(q.start_next(), Err(EpochProverError::MasternodeRole));
        assert_eq!(q.pending_len(), 1);
    }

    #[test]
    fn full_node_enqueue_dedup_and_complete() {
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(job(5)).unwrap();
        assert_eq!(q.enqueue(job(5)), Err(EpochProverError::Duplicate));
        q.enqueue(job(6)).unwrap();
        let (e, r) = run_one(&mut q);
        assert_eq!(e, 5);
        assert_eq!(q.enqueue(job(5)), Err(EpochProverError::Duplicate));
        let done = q.complete(e, r, &StubVerifier).unwrap();
        let Completion::Proved(env) = done else {
            panic!("proof expected")
        };
        assert_eq!(env.epoch, 5);
        assert!(q.is_proved(5));
        assert_eq!(q.enqueue(job(5)), Err(EpochProverError::Duplicate));
        assert_eq!(
            q.complete(5, Err(EpochProverError::BackendFailed), &StubVerifier),
            Err(EpochProverError::NotRunning)
        );
        assert_eq!(q.start_next().unwrap().map(|j| j.epoch), Some(6));
        assert_eq!(q.start_next().unwrap(), None);
    }

    #[test]
    fn peer_proof_cancels_pending_and_running_jobs() {
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(job(7)).unwrap();
        q.enqueue(job(8)).unwrap();
        assert!(q.peer_proof_accepted(8));
        assert_eq!(q.pending_len(), 1);
        let (e, r) = run_one(&mut q);
        assert_eq!(e, 7);
        assert!(q.peer_proof_accepted(7));
        assert_eq!(q.complete(7, r, &StubVerifier), Ok(Completion::Cancelled));
        assert!(q.is_proved(7) && q.is_proved(8));
        assert!(!q.peer_proof_accepted(9));
        assert_eq!(q.enqueue(job(7)), Err(EpochProverError::Duplicate));
    }

    #[test]
    fn queue_cap_and_bad_inputs() {
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        for e in 0..MAX_PENDING_EPOCH_JOBS {
            q.enqueue(job(u64::try_from(e).unwrap_or(0))).unwrap();
        }
        assert_eq!(q.enqueue(job(100)), Err(EpochProverError::QueueFull));
        let mut bad = job(200);
        bad.pq_keys_root = B256::ZERO;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(201);
        bad.quorum_cert_count = 0;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(202);
        bad.quorum_cert_count = MAX_QUORUM_CERTS_PER_EPOCH + 1;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(203);
        bad.last_block_hash = B256::ZERO;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(204);
        bad.headers_root = B256::ZERO;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(205);
        bad.quorum_threshold = 0;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
    }

    #[test]
    fn oversize_malformed_and_unbound_proofs_are_rejected() {
        let input = job(3);
        let mut backend = StubBackend;
        let good = backend.prove(&input).unwrap();
        assert_eq!(good.check_binding(&input), Ok(()));

        let mut e = good.clone();
        e.proof_bytes = vec![0; MAX_EPOCH_PROOF_BYTES + 1];
        assert_eq!(e.check_structure(), Err(EpochProverError::BadProofSize));
        let mut e = good.clone();
        e.proof_bytes.clear();
        assert_eq!(e.check_structure(), Err(EpochProverError::BadProofSize));
        let mut e = good.clone();
        e.version = 2;
        assert_eq!(e.check_structure(), Err(EpochProverError::BadVersion));
        let mut e = good.clone();
        e.prover_scheme_id = 0;
        assert_eq!(e.check_structure(), Err(EpochProverError::BadScheme));

        let mut e = good.clone();
        e.pq_keys_root = B256::repeat_byte(0xa1);
        assert_eq!(
            e.check_binding(&input),
            Err(EpochProverError::BindingMismatch)
        );
        let mut e = good.clone();
        e.epoch = 4;
        assert_eq!(
            e.check_binding(&input),
            Err(EpochProverError::BindingMismatch)
        );

        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(input.clone()).unwrap();
        q.start_next().unwrap();
        let mut e = good.clone();
        e.pq_keys_root = B256::repeat_byte(0xa1);
        assert_eq!(
            q.complete(3, Ok(e), &StubVerifier),
            Err(EpochProverError::BindingMismatch)
        );
        q.enqueue(input.clone()).unwrap();
        q.start_next().unwrap();
        let mut e = good.clone();
        e.proof_bytes = vec![1; 32];
        assert_eq!(
            q.complete(3, Ok(e), &StubVerifier),
            Err(EpochProverError::VerificationFailed)
        );
        q.enqueue(input).unwrap();
        q.start_next().unwrap();
        assert_eq!(
            q.complete(3, Err(EpochProverError::BackendFailed), &StubVerifier),
            Err(EpochProverError::BackendFailed)
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn option_b_real_mldsa65_quorum_roundtrip_and_negative_cases() {
        // 4-validator roster (quorum = 3), all 3 real ML-DSA-65 signers
        let input = signed_epoch_job(42, 4, 3);
        let mut prover = OptionBEpochProver;
        let verifier = OptionBEpochProofVerifier;

        let t0 = Instant::now();
        let env = prover.prove(&input).unwrap();
        let prove_us = t0.elapsed().as_micros();

        assert_eq!(env.prover_scheme_id, EPOCH_PROVER_OPTION_B_SCHEME_ID);
        assert!(env.proof_bytes.len() > OPTION_B_HEADER_LEN);
        assert!(env.proof_bytes.len() <= MAX_EPOCH_PROOF_BYTES);

        let t1 = Instant::now();
        assert!(verifier.verify(&env, &input));
        let verify_us = t1.elapsed().as_micros();

        // Standalone wire verification (what 0xe8 relay step 4 runs)
        assert!(verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));
        eprintln!(
            "OptionB ML-DSA-65 3-of-4 proof: {} bytes, prove={} us, verify={} us",
            env.proof_bytes.len(),
            prove_us,
            verify_us
        );

        // Negative 1: wrong epoch
        let mut wrong_epoch = input.clone();
        wrong_epoch.epoch = 43;
        assert!(!verifier.verify(&env, &wrong_epoch));
        assert!(!verifier.verify_wire_proof(
            43,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));

        // Negative 2: mismatched pq_keys_root
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            B256::repeat_byte(0xff),
            input.quorum_threshold,
            &env.proof_bytes,
        ));

        // Negative 3: mismatched headers_root or last_block_hash
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            B256::repeat_byte(0xee),
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            B256::repeat_byte(0xdd),
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));

        // Negative 4: tampered proof byte (signature bit flip)
        let mut tampered = env.clone();
        let last = tampered.proof_bytes.len() - 1;
        tampered.proof_bytes[last] ^= 0x01;
        assert!(!verifier.verify(&tampered, &input));

        // Negative 5: trailing garbage bytes rejected
        let mut trailing = env.clone();
        trailing.proof_bytes.push(0x00);
        assert!(!verifier.verify(&trailing, &input));

        // Negative 6: verifier demands higher quorum than proof carries
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            4,
            &env.proof_bytes,
        ));

        // Negative 7: prover refuses insufficient quorum (< 3 of 4)
        let under_quorum = signed_epoch_job(42, 4, 2);
        assert_eq!(prover.prove(&under_quorum), Err(EpochProverError::BadInput));

        // Negative 8: prover refuses bad PQ signature
        let mut bad_sig = input.clone();
        bad_sig.attestations[0].signature[10] ^= 0x80;
        assert_eq!(
            prover.prove(&bad_sig),
            Err(EpochProverError::VerificationFailed)
        );

        // Negative 9: prover refuses duplicate signer
        let mut dup = input.clone();
        dup.attestations[2] = dup.attestations[0].clone();
        assert_eq!(
            prover.prove(&dup),
            Err(EpochProverError::VerificationFailed)
        );

        // Negative 10: prover refuses invalid Merkle inclusion proof
        let mut bad_merkle = input.clone();
        bad_merkle.attestations[1].key_proof.siblings[0] = B256::repeat_byte(0x99);
        assert_eq!(
            prover.prove(&bad_merkle),
            Err(EpochProverError::VerificationFailed)
        );
    }

    #[test]
    fn supermajority_quorum_matches_xdpos_thresholds() {
        assert_eq!(supermajority_quorum(0), 0);
        assert_eq!(supermajority_quorum(1), 1);
        assert_eq!(supermajority_quorum(4), 3);
        assert_eq!(supermajority_quorum(108), 73);
    }

    #[test]
    fn epoch_attestation_sidecar_roundtrip_and_strict_decode() {
        let candidate = alloy_primitives::Address::repeat_byte(0x42);
        let sig = vec![0xabu8; 128];
        let enc = encode_epoch_attestation_sidecar(940, candidate, 0x0002, &sig);
        let (ep, cand, sid, out_sig) = decode_epoch_attestation_sidecar(&enc).expect("valid");
        assert_eq!(ep, 940);
        assert_eq!(cand, candidate);
        assert_eq!(sid, 0x0002);
        assert_eq!(out_sig, sig);
        // Trailing byte rejected
        let mut bad = enc.clone();
        bad.push(0x00);
        assert!(decode_epoch_attestation_sidecar(&bad).is_none());
        // Bad magic rejected
        let mut bad_magic = enc.clone();
        bad_magic[0] ^= 0xff;
        assert!(decode_epoch_attestation_sidecar(&bad_magic).is_none());
        // Zero scheme rejected
        let zero_scheme = encode_epoch_attestation_sidecar(940, candidate, 0, &sig);
        assert!(decode_epoch_attestation_sidecar(&zero_scheme).is_none());
        // Deterministic sidecar commitment
        let c1 =
            compute_epoch_sidecar_commitment(940, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        let c2 =
            compute_epoch_sidecar_commitment(940, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        let c3 =
            compute_epoch_sidecar_commitment(941, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        assert_eq!(c1, c2);
        assert_ne!(c1, c3);
    }

    fn bitmap_with_signers(slots: &[usize]) -> [u8; V06_SIGNER_BITMAP_BYTES] {
        let mut bm = [0u8; V06_SIGNER_BITMAP_BYTES];
        for &slot in slots {
            bm[slot / 8] |= 1 << (slot % 8);
        }
        bm
    }

    #[test]
    fn v06_public_inputs_steady_state_rotation_and_set_change_vectors() {
        use crate::v2::pq_keys_root::pq_keys_root;

        let addr = |b: u8| Address::repeat_byte(b);
        let roster_a = vec![
            ActiveKeyLeaf {
                candidate: addr(0x01),
                scheme_id: 0x0102,
                active_pk: vec![0x11; 32],
            },
            ActiveKeyLeaf {
                candidate: addr(0x02),
                scheme_id: 0x0102,
                active_pk: vec![0x22; 32],
            },
            ActiveKeyLeaf {
                candidate: addr(0x03),
                scheme_id: 0x0102,
                active_pk: vec![0x33; 32],
            },
        ];
        // Key rotation: validator 0x02 rotates its active PQ public key at the gap block.
        let roster_rotated = vec![
            ActiveKeyLeaf {
                candidate: addr(0x01),
                scheme_id: 0x0102,
                active_pk: vec![0x11; 32],
            },
            ActiveKeyLeaf {
                candidate: addr(0x02),
                scheme_id: 0x0102,
                active_pk: vec![0x99; 32],
            },
            ActiveKeyLeaf {
                candidate: addr(0x03),
                scheme_id: 0x0102,
                active_pk: vec![0x33; 32],
            },
        ];
        // Masternode-set change: validator 0x03 leaves and 0x04 joins at the gap block.
        let roster_set_change = vec![
            ActiveKeyLeaf {
                candidate: addr(0x01),
                scheme_id: 0x0102,
                active_pk: vec![0x11; 32],
            },
            ActiveKeyLeaf {
                candidate: addr(0x02),
                scheme_id: 0x0102,
                active_pk: vec![0x22; 32],
            },
            ActiveKeyLeaf {
                candidate: addr(0x04),
                scheme_id: 0x0102,
                active_pk: vec![0x44; 32],
            },
        ];

        let root_a = pq_keys_root(&roster_a).unwrap();
        let root_rot = pq_keys_root(&roster_rotated).unwrap();
        let root_set = pq_keys_root(&roster_set_change).unwrap();
        assert_ne!(root_a, root_rot);
        assert_ne!(root_a, root_set);
        assert_ne!(root_rot, root_set);

        let headers_root = compute_headers_root(&[
            B256::repeat_byte(0x01),
            B256::repeat_byte(0x02),
            B256::repeat_byte(0x03),
            B256::repeat_byte(0x04),
        ]);
        let last_block_hash = B256::repeat_byte(0x04);
        let bitmaps = vec![
            bitmap_with_signers(&[0, 1, 2]),
            bitmap_with_signers(&[0, 1]),
            bitmap_with_signers(&[1, 2]),
            bitmap_with_signers(&[0, 2]),
        ];

        let steady = V06EpochPublicInputs {
            epoch: 10,
            last_block_hash,
            headers_root,
            pq_keys_root: root_a,
            next_pq_keys_root: None,
            key_switch_index: None,
            block_signer_bitmaps: bitmaps.clone(),
        };
        steady.validate().unwrap();
        assert_eq!(steady.active_keys_root_for_block(0), Some(root_a));
        assert_eq!(steady.active_keys_root_for_block(3), Some(root_a));
        assert_eq!(steady.active_keys_root_for_block(4), None);

        let rotation = V06EpochPublicInputs {
            next_pq_keys_root: Some(root_rot),
            key_switch_index: Some(2),
            ..steady.clone()
        };
        rotation.validate().unwrap();
        assert_eq!(rotation.active_keys_root_for_block(0), Some(root_a));
        assert_eq!(rotation.active_keys_root_for_block(1), Some(root_a));
        assert_eq!(rotation.active_keys_root_for_block(2), Some(root_rot));
        assert_eq!(rotation.active_keys_root_for_block(3), Some(root_rot));

        let set_change = V06EpochPublicInputs {
            next_pq_keys_root: Some(root_set),
            key_switch_index: Some(2),
            ..steady.clone()
        };
        set_change.validate().unwrap();
        assert_eq!(set_change.active_keys_root_for_block(1), Some(root_a));
        assert_eq!(set_change.active_keys_root_for_block(2), Some(root_set));

        // All three scenarios produce distinct public-input hashes.
        let h_steady = steady.public_inputs_hash();
        let h_rot = rotation.public_inputs_hash();
        let h_set = set_change.public_inputs_hash();
        assert_ne!(h_steady, h_rot);
        assert_ne!(h_steady, h_set);
        assert_ne!(h_rot, h_set);

        // Mutating a single block's signer bitmap changes the commitment.
        let mut flipped = steady.clone();
        flipped.block_signer_bitmaps[1] = bitmap_with_signers(&[0, 2]);
        assert_ne!(flipped.public_inputs_hash(), h_steady);
    }

    #[test]
    fn v06_public_inputs_reject_invalid_bitmaps_and_switch_indices() {
        let valid = V06EpochPublicInputs {
            epoch: 12,
            last_block_hash: B256::repeat_byte(0xaa),
            headers_root: B256::repeat_byte(0xbb),
            pq_keys_root: B256::repeat_byte(0xcc),
            next_pq_keys_root: Some(B256::repeat_byte(0xdd)),
            key_switch_index: Some(1),
            block_signer_bitmaps: vec![
                bitmap_with_signers(&[0, 1]),
                bitmap_with_signers(&[1, 107]),
            ],
        };
        valid.validate().unwrap();

        // Top 4 bits of byte 13 (slot >= 108) must be rejected.
        let mut bad_bm = valid.clone();
        bad_bm.block_signer_bitmaps[0][13] = 0x10;
        assert_eq!(bad_bm.validate(), Err(EpochProverError::BadInput));

        // Empty bitmaps rejected.
        let mut empty = valid.clone();
        empty.next_pq_keys_root = None;
        empty.key_switch_index = None;
        empty.block_signer_bitmaps.clear();
        assert_eq!(empty.validate(), Err(EpochProverError::BadInput));

        // Partial switch specification rejected.
        let mut no_idx = valid.clone();
        no_idx.key_switch_index = None;
        assert_eq!(no_idx.validate(), Err(EpochProverError::BadInput));

        let mut no_root = valid.clone();
        no_root.next_pq_keys_root = None;
        assert_eq!(no_root.validate(), Err(EpochProverError::BadInput));

        // Out-of-bounds switch index (0 or >= len) and zero next root rejected.
        let mut zero_idx = valid.clone();
        zero_idx.key_switch_index = Some(0);
        assert_eq!(zero_idx.validate(), Err(EpochProverError::BadInput));

        let mut oob_idx = valid.clone();
        oob_idx.key_switch_index = Some(2);
        assert_eq!(oob_idx.validate(), Err(EpochProverError::BadInput));

        let mut zero_next = valid.clone();
        zero_next.next_pq_keys_root = Some(B256::ZERO);
        assert_eq!(zero_next.validate(), Err(EpochProverError::BadInput));

        // No-op switch (next root equals the epoch-start root) rejected: it must be
        // encoded as (None, None) so the key schedule has one canonical encoding.
        let mut noop = valid.clone();
        noop.next_pq_keys_root = Some(noop.pq_keys_root);
        assert_eq!(noop.validate(), Err(EpochProverError::BadInput));
        let mut canonical = valid.clone();
        canonical.next_pq_keys_root = None;
        canonical.key_switch_index = None;
        canonical.validate().unwrap();
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn v06_public_inputs_bind_into_option_b_attestation_digest_and_verify() {
        let mut base = signed_epoch_job(15, 4, 3);
        let v05_digest = base.attestation_digest();
        let bitmaps =
            vec![bitmap_with_signers(&[0, 1, 2]); usize::try_from(base.quorum_cert_count).unwrap()];
        let v06 = V06EpochPublicInputs {
            epoch: base.epoch,
            last_block_hash: base.last_block_hash,
            headers_root: base.headers_root,
            pq_keys_root: base.pq_keys_root,
            next_pq_keys_root: Some(B256::repeat_byte(0xee)),
            key_switch_index: Some(1),
            block_signer_bitmaps: bitmaps,
        };
        base.v06_public_inputs = Some(v06);
        base.validate().unwrap();
        // Attestation digest must differ from v0.5 once v0.6 public inputs are attached.
        assert_ne!(base.attestation_digest(), v05_digest);
        // Existing v0.5 signatures over v05_digest must fail verification against v0.6 public inputs.
        assert!(OptionBEpochProver.prove(&base).is_err());

        // Mismatched bitmap count vs quorum_cert_count must fail validation.
        let mut mismatch = base.clone();
        mismatch
            .v06_public_inputs
            .as_mut()
            .unwrap()
            .block_signer_bitmaps
            .pop();
        assert_eq!(mismatch.validate(), Err(EpochProverError::BadInput));
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn v06_option_b_mldsa65_prove_verify_roundtrip_and_tamper_rejection() {
        let verifier = OptionBEpochProofVerifier;

        // v0.5 job: signed over the v0.5 digest; prove -> verify still succeeds (unchanged).
        let v05 = signed_epoch_job(16, 4, 3);
        let v05_env = OptionBEpochProver.prove(&v05).expect("v0.5 proof");
        assert!(verifier.verify(&v05_env, &v05));

        // v0.6 job: attach public inputs, then re-sign every attestation over the v0.6 digest.
        let mut v06 = v05.clone();
        let bitmaps =
            vec![bitmap_with_signers(&[0, 1, 2]); usize::try_from(v06.quorum_cert_count).unwrap()];
        v06.v06_public_inputs = Some(V06EpochPublicInputs {
            epoch: v06.epoch,
            last_block_hash: v06.last_block_hash,
            headers_root: v06.headers_root,
            pq_keys_root: v06.pq_keys_root,
            next_pq_keys_root: Some(B256::repeat_byte(0xee)),
            key_switch_index: Some(1),
            block_signer_bitmaps: bitmaps,
        });
        v06.validate().unwrap();
        let (_, pairs) = mldsa65_roster(4);
        let v06_digest = v06.attestation_digest();
        assert_ne!(v06_digest, v05.attestation_digest());
        for (att, (_, sk)) in v06.attestations.iter_mut().zip(pairs.iter()) {
            att.signature = sk
                .try_sign_with_seed(&[0u8; 32], v06_digest.as_slice(), &[])
                .unwrap()
                .to_vec();
        }

        // Positive round-trip: sign -> prove -> verify.
        let v06_env = OptionBEpochProver
            .prove(&v06)
            .expect("v0.6 proof from v0.6-signed attestations");
        assert!(
            verifier.verify(&v06_env, &v06),
            "valid v0.6 Option B proof must verify against its v0.6 input"
        );

        let h = v06.v06_public_inputs.as_ref().unwrap().public_inputs_hash();
        assert!(verifier.verify_wire_proof_v06(
            v06.epoch,
            v06.last_block_hash,
            v06.headers_root,
            v06.pq_keys_root,
            v06.quorum_threshold,
            &v06_env.proof_bytes,
            h,
        ));
        // Wire v0.6 verification with a mismatched or zero public-inputs hash fails.
        assert!(!verifier.verify_wire_proof_v06(
            v06.epoch,
            v06.last_block_hash,
            v06.headers_root,
            v06.pq_keys_root,
            v06.quorum_threshold,
            &v06_env.proof_bytes,
            B256::repeat_byte(0x01),
        ));
        assert!(!verifier.verify_wire_proof_v06(
            v06.epoch,
            v06.last_block_hash,
            v06.headers_root,
            v06.pq_keys_root,
            v06.quorum_threshold,
            &v06_env.proof_bytes,
            B256::ZERO,
        ));
        // Wire v0.5 verification rejects a v0.6 proof, and v0.6 verification rejects a v0.5 proof.
        assert!(!verifier.verify_wire_proof(
            v06.epoch,
            v06.last_block_hash,
            v06.headers_root,
            v06.pq_keys_root,
            v06.quorum_threshold,
            &v06_env.proof_bytes,
        ));
        assert!(!verifier.verify_wire_proof_v06(
            v05.epoch,
            v05.last_block_hash,
            v05.headers_root,
            v05.pq_keys_root,
            v05.quorum_threshold,
            &v05_env.proof_bytes,
            h,
        ));

        // Cross-version envelope verification is rejected both ways.
        assert!(!verifier.verify(&v06_env, &v05));
        assert!(!verifier.verify(&v05_env, &v06));

        // Mutating any v0.6 public-input field changes the bound hash and is rejected.
        let mut flipped = v06.clone();
        flipped
            .v06_public_inputs
            .as_mut()
            .unwrap()
            .block_signer_bitmaps[0][0] ^= 0x08;
        assert_ne!(
            flipped
                .v06_public_inputs
                .as_ref()
                .unwrap()
                .public_inputs_hash(),
            h
        );
        assert!(!verifier.verify(&v06_env, &flipped));

        let mut moved = v06.clone();
        moved.v06_public_inputs.as_mut().unwrap().key_switch_index = Some(2);
        assert!(!verifier.verify(&v06_env, &moved));

        let mut next_changed = v06.clone();
        next_changed
            .v06_public_inputs
            .as_mut()
            .unwrap()
            .next_pq_keys_root = Some(B256::repeat_byte(0xef));
        assert!(!verifier.verify(&v06_env, &next_changed));

        // Dropping the v0.6 public inputs (claiming v0.5) is rejected.
        let mut dropped = v06.clone();
        dropped.v06_public_inputs = None;
        assert!(!verifier.verify(&v06_env, &dropped));

        // Structurally invalid v0.6 input is rejected even with a matching proof.
        let mut invalid = v06.clone();
        invalid
            .v06_public_inputs
            .as_mut()
            .unwrap()
            .block_signer_bitmaps
            .pop();
        assert!(!verifier.verify(&v06_env, &invalid));
    }

    #[test]
    fn streaming_batch_config_defaults_and_validation() {
        let def = StreamingBatchConfig::default();
        assert_eq!(def.max_blocks_per_batch, DEFAULT_BATCH_BLOCKS);
        assert_eq!(def.max_signatures_per_batch, DEFAULT_BATCH_SIGNATURES);
        assert!(def.validate().is_ok());

        let zero_blocks = StreamingBatchConfig {
            max_blocks_per_batch: 0,
            ..def
        };
        assert_eq!(zero_blocks.validate(), Err(EpochProverError::BadInput));

        let too_many_blocks = StreamingBatchConfig {
            max_blocks_per_batch: MAX_BATCH_BLOCKS + 1,
            ..def
        };
        assert_eq!(too_many_blocks.validate(), Err(EpochProverError::BadInput));

        let zero_sigs = StreamingBatchConfig {
            max_signatures_per_batch: 0,
            ..def
        };
        assert_eq!(zero_sigs.validate(), Err(EpochProverError::BadInput));

        let too_many_sigs = StreamingBatchConfig {
            max_signatures_per_batch: MAX_BATCH_SIGNATURES + 1,
            ..def
        };
        assert_eq!(too_many_sigs.validate(), Err(EpochProverError::BadInput));
    }

    #[test]
    fn batch_proof_input_validation_and_option_b_batch_roundtrip() {
        let mut input = BatchProofInput {
            epoch: 7,
            batch_index: 0,
            pq_keys_root: B256::repeat_byte(0xaa),
            start_block_number: 6300,
            end_block_number: 6302,
            block_hashes: vec![
                B256::repeat_byte(0x01),
                B256::repeat_byte(0x02),
                B256::repeat_byte(0x03),
            ],
            block_signer_bitmaps: vec![[0u8; V06_SIGNER_BITMAP_BYTES]; 3],
            signature_count: 219,
            sidecar_hashes: vec![B256::repeat_byte(0x10); 3],
        };
        assert!(input.validate().is_ok());

        let batch = OptionBEpochProver.prove_batch(&input).unwrap();
        assert!(batch.check_binding(&input).is_ok());
        assert!(verify_option_b_batch_proof_payload(&batch));

        // Tampering with payload bytes fails verification.
        let mut tampered = batch.clone();
        tampered.proof_bytes[65] ^= 0xff;
        assert!(!verify_option_b_batch_proof_payload(&tampered));

        // Unused top 4 bits in signer bitmap byte 13 are rejected.
        input.block_signer_bitmaps[0][V06_SIGNER_BITMAP_BYTES - 1] = 0x10;
        assert_eq!(input.validate(), Err(EpochProverError::BadInput));
    }

    #[test]
    fn validate_batch_sequence_checks_contiguity_epoch_and_totals() {
        let mk = |epoch: u64, idx: u32, blocks: u32| {
            let input = BatchProofInput {
                epoch,
                batch_index: idx,
                pq_keys_root: B256::repeat_byte(0xbb),
                start_block_number: u64::from(idx) * 10,
                end_block_number: u64::from(idx) * 10 + u64::from(blocks) - 1,
                block_hashes: (0..blocks)
                    .map(|b| B256::repeat_byte(u8::try_from((b + 1) & 0xff).unwrap()))
                    .collect(),
                block_signer_bitmaps: Vec::new(),
                signature_count: blocks * 73,
                sidecar_hashes: Vec::new(),
            };
            OptionBEpochProver.prove_batch(&input).unwrap()
        };

        let b0 = mk(5, 0, 18);
        let b1 = mk(5, 1, 12);
        assert_eq!(
            validate_batch_sequence(5, Some(30), &[b0.clone(), b1.clone()]),
            Ok(30)
        );
        // Empty sequence rejected.
        assert_eq!(
            validate_batch_sequence(5, None, &[]),
            Err(EpochProverError::BadInput)
        );
        // Non-contiguous index rejected.
        assert_eq!(
            validate_batch_sequence(5, None, std::slice::from_ref(&b1)),
            Err(EpochProverError::BindingMismatch)
        );
        // Wrong epoch rejected.
        assert_eq!(
            validate_batch_sequence(6, None, &[b0.clone(), b1.clone()]),
            Err(EpochProverError::BindingMismatch)
        );
        // Wrong expected total rejected.
        assert_eq!(
            validate_batch_sequence(5, Some(31), &[b0, b1]),
            Err(EpochProverError::BindingMismatch)
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn option_b_streaming_prove_batch_and_merge_batches_verifies() {
        let epoch = 11u64;
        let epoch_input = signed_epoch_job(epoch, 4, 3);
        let root = epoch_input.pq_keys_root;

        let mut prover = OptionBEpochProver;
        let b0 = prover
            .prove_batch(&BatchProofInput {
                epoch,
                batch_index: 0,
                pq_keys_root: root,
                start_block_number: 0,
                end_block_number: 1,
                block_hashes: vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)],
                block_signer_bitmaps: Vec::new(),
                signature_count: 146,
                sidecar_hashes: Vec::new(),
            })
            .unwrap();
        let b1 = prover
            .prove_batch(&BatchProofInput {
                epoch,
                batch_index: 1,
                pq_keys_root: root,
                start_block_number: 2,
                end_block_number: 3,
                block_hashes: vec![B256::repeat_byte(0x33), B256::repeat_byte(0x44)],
                block_signer_bitmaps: Vec::new(),
                signature_count: 146,
                sidecar_hashes: Vec::new(),
            })
            .unwrap();

        let env = prover
            .merge_batches(&epoch_input, &[b0.clone(), b1.clone()])
            .unwrap();
        assert!(OptionBEpochProofVerifier.verify(&env, &epoch_input));

        // Tampered batch proof is rejected during merge.
        let mut bad_b1 = b1;
        bad_b1.proof_bytes[65] ^= 0x01;
        assert_eq!(
            prover.merge_batches(&epoch_input, &[b0, bad_b1]),
            Err(EpochProverError::VerificationFailed)
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn option_b_epoch_proof_verifies_dual_key_primary_and_backup_attestations() {
        use crate::v2::pq_registry_a1::{key_hash, CandidateKey};
        use alloy_primitives::Bytes;

        let verifier = OptionBEpochProofVerifier;
        // 3 candidates; candidate 0 holds both a primary and a backup ML-DSA-65 key.
        let (_, pairs) = mldsa65_roster(3);
        let mut leaves: Vec<ActiveKeyLeaf> = pairs.iter().map(|(l, _)| l.clone()).collect();
        let (bak_pk, bak_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x99u8; 32]);
        let bak_pk_bytes = bak_pk.into_bytes().to_vec();
        let cand0 = leaves[0].candidate;
        let primary_key = CandidateKey {
            scheme_id: ML_DSA_65,
            activation_epoch: 1,
            key_hash: key_hash(ML_DSA_65, &leaves[0].active_pk),
            public_key: Bytes::from(leaves[0].active_pk.clone()),
        };
        let backup_key = CandidateKey {
            scheme_id: ML_DSA_65,
            activation_epoch: 1,
            key_hash: key_hash(ML_DSA_65, &bak_pk_bytes),
            public_key: Bytes::from(bak_pk_bytes),
        };
        leaves[0] = ActiveKeyLeaf::from_effective_keys(cand0, &[&primary_key, &backup_key])
            .expect("dual-key leaf");
        assert_eq!(leaves[0].active_pk.len(), 1_952 * 2);

        let root = pq_keys_root(&leaves).unwrap();
        let build_job = |use_backup_for_cand0: bool| -> EpochProofInput {
            let mut input = EpochProofInput {
                epoch: 21,
                last_block_hash: B256::repeat_byte(0x21),
                headers_root: B256::repeat_byte(0x41),
                pq_keys_root: root,
                quorum_cert_count: 10,
                quorum_threshold: 2,
                prev_epoch_proof_hash: B256::repeat_byte(0x61),
                sidecar_commitment: B256::repeat_byte(0x81),
                attestations: Vec::new(),
                v06_public_inputs: None,
            };
            let digest = input.attestation_digest();
            let mut attestations = Vec::with_capacity(2);
            for idx in 0..2 {
                let (_, key_proof) = prove_inclusion(&leaves, leaves[idx].candidate).unwrap();
                let sk = if idx == 0 && use_backup_for_cand0 {
                    &bak_sk
                } else {
                    &pairs[idx].1
                };
                let signature = sk
                    .try_sign_with_seed(&[0u8; 32], digest.as_slice(), &[])
                    .unwrap()
                    .to_vec();
                attestations.push(EpochQuorumAttestation {
                    leaf: leaves[idx].clone(),
                    key_proof,
                    signature,
                });
            }
            input.attestations = attestations;
            input
        };

        // Primary key signature on a dual-key leaf must prove and verify.
        let primary_job = build_job(false);
        let primary_env = OptionBEpochProver
            .prove(&primary_job)
            .expect("primary signature on dual-key leaf must prove");
        assert!(verifier.verify(&primary_env, &primary_job));

        // Backup key signature on a dual-key leaf must prove and verify.
        let backup_job = build_job(true);
        let backup_env = OptionBEpochProver
            .prove(&backup_job)
            .expect("backup signature on dual-key leaf must prove");
        assert!(verifier.verify(&backup_env, &backup_job));

        // Tampered signature on a dual-key leaf must be rejected.
        let mut tampered = backup_job.clone();
        tampered.attestations[0].signature[0] ^= 0xff;
        assert!(OptionBEpochProver.prove(&tampered).is_err());
    }
}
