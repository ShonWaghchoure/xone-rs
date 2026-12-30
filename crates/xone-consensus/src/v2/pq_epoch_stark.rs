//! v1 STARK epoch proof (WP v0.6 sections 5.8 and 5.9; design `docs/pq/stark-epoch-prover-design.md`,
//! statement S2): the epoch attestation that the interim quorum attestation (Option B) collects,
//! aggregated into one leanMultisig proof. Wire `CircuitVersion` 3, `prover_scheme_id` `0x0103`,
//! selected per epoch by the `pqStarkEpochBlock` row; Option B stays valid before it.
//!
//! The aggregator itself is a C ABI library (`leansig_epoch_attestation_verify`, see
//! `labs/pq/stark-epoch/include/leansig_epoch_verifier.h`), reached through [`StarkLib`]. The node
//! provides one (xone-node holds the process-wide registration, no global state here); no library means
//! no STARK proof is accepted or made.
//!
//! Payload (the envelope `proof_bytes`, the wire `proof`, the body `epoch_proof` bytes), big endian:
//! `"XONESTK1" | version u8 = 1 | epoch u64 | quorum_cert_count u32 | quorum_threshold u16 |
//! n u16 | last_block_hash | headers_root | pq_keys_root | prev_epoch_proof_hash |
//! sidecar_commitment | leaf u32 | n x signer | proof_len u32 | proof`, where a signer is
//! `candidate[20] | scheme_id u16 | index u8 | siblings 7 x 32 | pk_len u16 | active_pk | which u8`
//! (`which`: 0 primary key, 1 backup key of the leaf). Signers are in strict index order. The proof
//! is leanMultisig `compress_without_pubkeys`.
//!
//! The verifier takes nothing from the proof that its own chain does not check: the epoch, the
//! three roots and the quorum are compared with its own; the signer keys are authenticated by their
//! Merkle path to its `pq_keys_root`; the message is the v0.6 epoch attestation digest it computes
//! from those fields and its own `public_inputs_hash`; the leaf must be an epoch-attestation leaf.

use alloy_primitives::{Address, B256};

use crate::v2::pq_epoch_prover::{
    epoch_attestation_digest, signing_key_index, v06_epoch_attestation_digest,
    verify_attestations_and_bitmap, EpochProofEnvelope, EpochProofInput, EpochProofVerifier,
    EpochProverBackend, EpochProverError, EPOCH_PROOF_ENVELOPE_VERSION, MAX_EPOCH_PROOF_BYTES,
};
use crate::v2::pq_keys_root::{
    split_candidate_keys, verify_inclusion, ActiveKeyLeaf, InclusionProof, PQ_KEYS_ROOT_DEPTH,
    PQ_KEYS_ROOT_LEAVES,
};

/// Prover scheme id of the STARK backend (Option B is `0x0102`).
pub const EPOCH_PROVER_STARK_SCHEME_ID: u16 = 0x0103;
/// Wire `CircuitVersion` of the leanSig STARK circuit (1 = v0.5, 2 = v0.6 Option B).
pub const CIRCUIT_VERSION_STARK_LEANSIG: u16 = 3;
/// leanSig `0x0017`: the only scheme the aggregator proves.
const LEANSIG_SCHEME_ID: u16 = 0x0017;
/// 4-byte little-endian leaf, then 2,536 bytes of SSZ signature.
const LEANSIG_SIG_LEN: usize = 4 + 2_536;
const MAGIC: &[u8; 8] = b"XONESTK1";
const PAYLOAD_VERSION: u8 = 1;
const FIXED_HEADER: usize = 8 + 1 + 8 + 4 + 2 + 2 + 5 * 32 + 4;

/// The aggregator behind the C ABI. `verify` must be exactly `leansig_epoch_attestation_verify == 0`.
pub trait StarkLib: Send + Sync {
    /// The proof aggregates leanSig signatures of every key over `message` at `leaf`.
    fn verify(&self, proof: &[u8], message: &[u8; 32], leaf: u32, keys: &[[u8; 52]]) -> bool;
    /// Aggregates one signature per key (`keys[i]` signed with `sigs[i]`, 2,536 SSZ bytes) into a proof.
    /// Slow (seconds) and memory hungry: run it in a child process, one at a time.
    fn prove(
        &self,
        message: &[u8; 32],
        leaf: u32,
        keys: &[[u8; 52]],
        sigs: &[Vec<u8>],
    ) -> Result<Vec<u8>, EpochProverError>;
}

/// One signer of the aggregate: its registry leaf and the Merkle path to `pq_keys_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkSigner {
    pub leaf: ActiveKeyLeaf,
    pub key_proof: InclusionProof,
    /// 0: the primary key of the leaf signed, 1: the backup key.
    pub which: u8,
}

/// Decoded STARK epoch payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarkPayload {
    pub epoch: u64,
    pub quorum_cert_count: u32,
    pub quorum_threshold: u16,
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub prev_epoch_proof_hash: B256,
    pub sidecar_commitment: B256,
    pub leaf: u32,
    pub signers: Vec<StarkSigner>,
    pub proof: Vec<u8>,
}

impl StarkPayload {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let n = u16::try_from(self.signers.len()).ok()?;
        let mut o = Vec::with_capacity(FIXED_HEADER + self.proof.len() + self.signers.len() * 330);
        o.extend_from_slice(MAGIC);
        o.push(PAYLOAD_VERSION);
        o.extend_from_slice(&self.epoch.to_be_bytes());
        o.extend_from_slice(&self.quorum_cert_count.to_be_bytes());
        o.extend_from_slice(&self.quorum_threshold.to_be_bytes());
        o.extend_from_slice(&n.to_be_bytes());
        for h in [
            self.last_block_hash,
            self.headers_root,
            self.pq_keys_root,
            self.prev_epoch_proof_hash,
            self.sidecar_commitment,
        ] {
            o.extend_from_slice(h.as_slice());
        }
        o.extend_from_slice(&self.leaf.to_be_bytes());
        for s in &self.signers {
            o.extend_from_slice(s.leaf.candidate.as_slice());
            o.extend_from_slice(&s.leaf.scheme_id.to_be_bytes());
            o.push(u8::try_from(s.key_proof.index).ok()?);
            for sib in &s.key_proof.siblings {
                o.extend_from_slice(sib.as_slice());
            }
            o.extend_from_slice(&u16::try_from(s.leaf.active_pk.len()).ok()?.to_be_bytes());
            o.extend_from_slice(&s.leaf.active_pk);
            o.push(s.which);
        }
        o.extend_from_slice(&u32::try_from(self.proof.len()).ok()?.to_be_bytes());
        o.extend_from_slice(&self.proof);
        (o.len() <= MAX_EPOCH_PROOF_BYTES).then_some(o)
    }

    /// Strict: no trailing bytes, no signer out of order, no size over the cap.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < FIXED_HEADER || b.len() > MAX_EPOCH_PROOF_BYTES {
            return None;
        }
        if &b[..8] != MAGIC || b[8] != PAYLOAD_VERSION {
            return None;
        }
        let mut c = Cursor { b, at: 9 };
        let epoch = u64::from_be_bytes(c.take(8)?.try_into().ok()?);
        let quorum_cert_count = u32::from_be_bytes(c.take(4)?.try_into().ok()?);
        let quorum_threshold = u16::from_be_bytes(c.take(2)?.try_into().ok()?);
        let n = usize::from(u16::from_be_bytes(c.take(2)?.try_into().ok()?));
        if n == 0 || n > PQ_KEYS_ROOT_LEAVES {
            return None;
        }
        let mut h = [B256::ZERO; 5];
        for x in &mut h {
            *x = B256::from_slice(c.take(32)?);
        }
        let leaf = u32::from_be_bytes(c.take(4)?.try_into().ok()?);
        let mut signers = Vec::with_capacity(n);
        let mut prev: Option<usize> = None;
        for _ in 0..n {
            let candidate = Address::from_slice(c.take(20)?);
            let scheme_id = u16::from_be_bytes(c.take(2)?.try_into().ok()?);
            let index = usize::from(c.take(1)?[0]);
            if index >= PQ_KEYS_ROOT_LEAVES || prev.is_some_and(|p| index <= p) {
                return None;
            }
            prev = Some(index);
            let mut siblings = [B256::ZERO; PQ_KEYS_ROOT_DEPTH];
            for s in &mut siblings {
                *s = B256::from_slice(c.take(32)?);
            }
            let pk_len = usize::from(u16::from_be_bytes(c.take(2)?.try_into().ok()?));
            let active_pk = c.take(pk_len)?.to_vec();
            let which = c.take(1)?[0];
            signers.push(StarkSigner {
                leaf: ActiveKeyLeaf {
                    candidate,
                    scheme_id,
                    active_pk,
                },
                key_proof: InclusionProof { index, siblings },
                which,
            });
        }
        let proof_len = usize::try_from(u32::from_be_bytes(c.take(4)?.try_into().ok()?)).ok()?;
        let proof = c.take(proof_len)?.to_vec();
        if c.at != b.len() || proof.is_empty() {
            return None;
        }
        Some(Self {
            epoch,
            quorum_cert_count,
            quorum_threshold,
            last_block_hash: h[0],
            headers_root: h[1],
            pq_keys_root: h[2],
            prev_epoch_proof_hash: h[3],
            sidecar_commitment: h[4],
            leaf,
            signers,
            proof,
        })
    }

    /// The message the roster signed: the v0.6 epoch attestation digest.
    pub fn message(&self, public_inputs_hash: B256) -> B256 {
        v06_epoch_attestation_digest(
            epoch_attestation_digest(
                self.epoch,
                self.last_block_hash,
                self.headers_root,
                self.pq_keys_root,
                self.prev_epoch_proof_hash,
                self.sidecar_commitment,
                self.quorum_cert_count,
            ),
            public_inputs_hash,
        )
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
}

/// What a verifier knows from its own chain about the epoch.
#[derive(Clone, Copy, Debug)]
pub struct StarkExpected {
    pub epoch: u64,
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub min_quorum: u16,
    pub public_inputs_hash: B256,
}

/// Verifies STARK payload bytes against the verifier's own chain, through `lib`.
pub fn verify_stark_payload_with(lib: &dyn StarkLib, want: &StarkExpected, bytes: &[u8]) -> bool {
    let Some(p) = StarkPayload::decode(bytes) else {
        return false;
    };
    if want.public_inputs_hash.is_zero()
        || want.min_quorum == 0
        || p.epoch != want.epoch
        || p.last_block_hash != want.last_block_hash
        || p.headers_root != want.headers_root
        || p.pq_keys_root != want.pq_keys_root
        || p.quorum_cert_count == 0
        || p.quorum_threshold < want.min_quorum
        || p.signers.len() < usize::from(p.quorum_threshold)
        // An epoch-attestation leaf is type 3 of the leaf rule: 4 | leaf, and not leaf 0.
        || p.leaf < 4
        || p.leaf % 4 != 0
    {
        return false;
    }
    let mut keys = Vec::with_capacity(p.signers.len());
    for s in &p.signers {
        if s.leaf.scheme_id != LEANSIG_SCHEME_ID
            || !verify_inclusion(p.pq_keys_root, &s.leaf, &s.key_proof)
        {
            return false;
        }
        let Some(Some(pk)) = split_candidate_keys(s.leaf.scheme_id, &s.leaf.active_pk)
            .get(usize::from(s.which))
            .copied()
        else {
            return false;
        };
        let Ok(key) = <[u8; 52]>::try_from(pk) else {
            return false;
        };
        keys.push(key);
    }
    let mut seen = keys.clone();
    seen.sort_unstable();
    if seen.windows(2).any(|w| w[0] == w[1]) {
        return false;
    }
    lib.verify(
        &p.proof,
        &p.message(want.public_inputs_hash).0,
        p.leaf,
        &keys,
    )
}

/// Prover backend: checks the attestations natively (as Option B does), then has `lib` aggregate them.
pub struct StarkEpochProver<L: StarkLib>(pub L);

impl<L: StarkLib> EpochProverBackend for StarkEpochProver<L> {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError> {
        input.validate()?;
        input
            .v06_public_inputs
            .as_ref()
            .ok_or(EpochProverError::BadInput)?;
        if input.attestations.len() < usize::from(input.quorum_threshold)
            || input.attestations.len() > PQ_KEYS_ROOT_LEAVES
        {
            return Err(EpochProverError::BadInput);
        }
        let mut sorted = input.attestations.clone();
        sorted.sort_by_key(|a| a.key_proof.index);
        let digest = input.attestation_digest();
        verify_attestations_and_bitmap(
            input.pq_keys_root,
            digest,
            input.quorum_threshold,
            &sorted,
            true,
        )
        .ok_or(EpochProverError::VerificationFailed)?;
        let mut signers = Vec::with_capacity(sorted.len());
        let mut keys = Vec::with_capacity(sorted.len());
        let mut sigs = Vec::with_capacity(sorted.len());
        let mut leaf = None;
        for a in &sorted {
            let (which, pk) =
                signing_key_index(a, digest).ok_or(EpochProverError::VerificationFailed)?;
            let key =
                <[u8; 52]>::try_from(pk.as_slice()).map_err(|_| EpochProverError::BadInput)?;
            if a.leaf.scheme_id != LEANSIG_SCHEME_ID || a.signature.len() != LEANSIG_SIG_LEN {
                return Err(EpochProverError::BadInput);
            }
            let l = u32::from_le_bytes(
                a.signature[..4]
                    .try_into()
                    .map_err(|_| EpochProverError::BadInput)?,
            );
            if leaf.replace(l).is_some_and(|prev| prev != l) {
                return Err(EpochProverError::BadInput);
            }
            keys.push(key);
            sigs.push(a.signature[4..].to_vec());
            signers.push(StarkSigner {
                leaf: a.leaf.clone(),
                key_proof: a.key_proof.clone(),
                which,
            });
        }
        let leaf = leaf.ok_or(EpochProverError::BadInput)?;
        let proof = self.0.prove(&digest.0, leaf, &keys, &sigs)?;
        let payload = StarkPayload {
            epoch: input.epoch,
            quorum_cert_count: input.quorum_cert_count,
            quorum_threshold: input.quorum_threshold,
            last_block_hash: input.last_block_hash,
            headers_root: input.headers_root,
            pq_keys_root: input.pq_keys_root,
            prev_epoch_proof_hash: input.prev_epoch_proof_hash,
            sidecar_commitment: input.sidecar_commitment,
            leaf,
            signers,
            proof,
        };
        Ok(EpochProofEnvelope {
            version: EPOCH_PROOF_ENVELOPE_VERSION,
            epoch: input.epoch,
            pq_keys_root: input.pq_keys_root,
            prover_scheme_id: EPOCH_PROVER_STARK_SCHEME_ID,
            proof_bytes: payload.encode().ok_or(EpochProverError::BadProofSize)?,
        })
    }
}

/// Verifier of STARK envelopes (the prover daemon checks its own output with it).
pub struct StarkEpochProofVerifier<L: StarkLib>(pub L);

impl<L: StarkLib> EpochProofVerifier for StarkEpochProofVerifier<L> {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
        let Some(v06) = input.v06_public_inputs.as_ref() else {
            return false;
        };
        input.validate().is_ok()
            && envelope.check_binding(input).is_ok()
            && envelope.prover_scheme_id == EPOCH_PROVER_STARK_SCHEME_ID
            && verify_stark_payload_with(
                &self.0,
                &StarkExpected {
                    epoch: input.epoch,
                    last_block_hash: input.last_block_hash,
                    headers_root: input.headers_root,
                    pq_keys_root: input.pq_keys_root,
                    min_quorum: input.quorum_threshold,
                    public_inputs_hash: v06.public_inputs_hash(),
                },
                &envelope.proof_bytes,
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::pq_epoch_prover::compute_headers_root;
    use crate::v2::pq_keys_root::{pq_keys_root, prove_inclusion};
    use alloy_primitives::keccak256;

    /// Mock aggregator: the "proof" is keccak(message || leaf || sorted keys). No soundness; it shows
    /// that the verifier hands the library exactly the message, leaf and keys its own chain implies.
    struct Mock;
    fn mock_proof(message: &[u8; 32], leaf: u32, keys: &[[u8; 52]]) -> Vec<u8> {
        let mut k = keys.to_vec();
        k.sort_unstable();
        let mut b = message.to_vec();
        b.extend_from_slice(&leaf.to_le_bytes());
        k.iter().for_each(|x| b.extend_from_slice(x));
        keccak256(&b).to_vec()
    }
    impl StarkLib for Mock {
        fn verify(&self, proof: &[u8], m: &[u8; 32], leaf: u32, keys: &[[u8; 52]]) -> bool {
            proof == mock_proof(m, leaf, keys)
        }
        fn prove(
            &self,
            m: &[u8; 32],
            leaf: u32,
            keys: &[[u8; 52]],
            _: &[Vec<u8>],
        ) -> Result<Vec<u8>, EpochProverError> {
            Ok(mock_proof(m, leaf, keys))
        }
    }

    const PI: B256 = B256::repeat_byte(0x77);

    fn roster(n: usize) -> (B256, Vec<ActiveKeyLeaf>) {
        let leaves: Vec<ActiveKeyLeaf> = (0..n)
            .map(|i| {
                let mut a = [0u8; 20];
                a[19] = u8::try_from(i + 1).unwrap();
                ActiveKeyLeaf {
                    candidate: Address::from(a),
                    scheme_id: LEANSIG_SCHEME_ID,
                    active_pk: vec![u8::try_from(i + 1).unwrap(); 52],
                }
            })
            .collect();
        (pq_keys_root(&leaves).unwrap(), leaves)
    }

    fn proof_for(p: &StarkPayload) -> Vec<u8> {
        let keys: Vec<[u8; 52]> = p
            .signers
            .iter()
            .map(|s| s.leaf.active_pk.clone().try_into().unwrap_or([0; 52]))
            .collect();
        mock_proof(&p.message(PI).0, p.leaf, &keys)
    }

    /// A payload for a roster of 4 where 3 signed, built like the prover does.
    fn payload() -> StarkPayload {
        let (root, leaves) = roster(4);
        let last = B256::repeat_byte(0x11);
        let mut p = StarkPayload {
            epoch: 7,
            quorum_cert_count: 90,
            quorum_threshold: 3,
            last_block_hash: last,
            headers_root: compute_headers_root(&[B256::repeat_byte(0x10), last]),
            pq_keys_root: root,
            prev_epoch_proof_hash: B256::repeat_byte(0x33),
            sidecar_commitment: B256::repeat_byte(0xc0),
            leaf: 8,
            signers: leaves
                .iter()
                .take(3)
                .map(|l| StarkSigner {
                    leaf: l.clone(),
                    key_proof: prove_inclusion(&leaves, l.candidate).unwrap().1,
                    which: 0,
                })
                .collect(),
            proof: Vec::new(),
        };
        p.proof = proof_for(&p);
        p
    }

    fn want(p: &StarkPayload) -> StarkExpected {
        StarkExpected {
            epoch: p.epoch,
            last_block_hash: p.last_block_hash,
            headers_root: p.headers_root,
            pq_keys_root: p.pq_keys_root,
            min_quorum: 3,
            public_inputs_hash: PI,
        }
    }

    fn ok(w: &StarkExpected, bytes: &[u8]) -> bool {
        verify_stark_payload_with(&Mock, w, bytes)
    }

    #[test]
    fn payload_round_trips_and_verifies() {
        let p = payload();
        let bytes = p.encode().unwrap();
        assert_eq!(StarkPayload::decode(&bytes), Some(p.clone()));
        assert!(ok(&want(&p), &bytes));
        assert_eq!(EPOCH_PROVER_STARK_SCHEME_ID, 0x0103);
        assert_eq!(CIRCUIT_VERSION_STARK_LEANSIG, 3);
    }

    #[test]
    fn refuses_what_its_own_chain_contradicts() {
        let p = payload();
        let bytes = p.encode().unwrap();
        let w = want(&p);
        // another epoch, root, public inputs or a higher quorum than the signers reach
        for bad in [
            StarkExpected { epoch: 8, ..w },
            StarkExpected {
                last_block_hash: B256::repeat_byte(1),
                ..w
            },
            StarkExpected {
                headers_root: B256::repeat_byte(2),
                ..w
            },
            StarkExpected {
                pq_keys_root: B256::repeat_byte(3),
                ..w
            },
            StarkExpected {
                public_inputs_hash: B256::repeat_byte(4),
                ..w
            },
            StarkExpected {
                public_inputs_hash: B256::ZERO,
                ..w
            },
            StarkExpected { min_quorum: 4, ..w },
            StarkExpected { min_quorum: 0, ..w },
        ] {
            assert!(!ok(&bad, &bytes));
        }
        // a flipped proof byte, a flipped header byte, a wrong magic, a short or long payload
        for i in [bytes.len() - 1, FIXED_HEADER + 5, 0] {
            let mut t = bytes.clone();
            t[i] ^= 1;
            assert!(!ok(&w, &t), "flip {i}");
        }
        assert!(!ok(&w, &bytes[..bytes.len() - 1]));
        assert!(!ok(&w, &[bytes.clone(), vec![0]].concat()));
        assert!(!ok(&w, &[]));
    }

    #[test]
    fn refuses_a_bad_leaf_a_foreign_key_a_bad_slot_and_a_short_quorum() {
        let p = payload();
        let w = want(&p);
        // re-prove with the mock after the edit, so only the edited rule can fail
        let rebuilt = |edit: &dyn Fn(&mut StarkPayload)| {
            let mut q = p.clone();
            edit(&mut q);
            q.proof = proof_for(&q);
            q.encode().unwrap()
        };
        assert!(ok(&w, &rebuilt(&|_| {})));
        for leaf in [0, 3, 6] {
            assert!(!ok(&w, &rebuilt(&|q| q.leaf = leaf)), "leaf {leaf}");
        }
        // a key that is not under pq_keys_root
        assert!(!ok(
            &w,
            &rebuilt(&|q| q.signers[0].leaf.active_pk = vec![9; 52])
        ));
        // the backup slot, which this leaf does not have
        assert!(!ok(&w, &rebuilt(&|q| q.signers[0].which = 1)));
        // fewer signers than the threshold the payload claims
        assert!(!ok(
            &w,
            &rebuilt(&|q| {
                q.signers.pop();
            })
        ));
        // an out-of-order signer list does not decode
        assert!(!ok(&w, &rebuilt(&|q| q.signers.swap(0, 1))));
    }
}
