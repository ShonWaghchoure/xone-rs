//! STARK epoch proof prototype for leanSig `0x0017`, on leanMultisig at `e2592df4`.
//!
//! Statement (one epoch): every seal and QC signature of the epoch's blocks is a valid leanSig
//! signature, under the signer's registered key, of the v0.6 consensus message
//! `keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 || msg_type || digest)`, at the leaf
//! `1 + 4 * (round - r0) + msg_type`. Signatures that share a (message, leaf) pair (the QC of one
//! block) form one single-message aggregate; `per_chunk` (at most [`MAX_COMPONENTS`]) are merged into one
//! multi-message proof (a chunk). The epoch proof is the list of chunks.
//!
//! The verifier never takes a message, a leaf or a key from the proof: it builds the expected
//! components from its own chain ([`Epoch::expected`]) and hands leanMultisig the keys
//! (`decompress_without_pubkeys`).
#![cfg(feature = "pq-devnet")]

use lean_multisig::{
    MAX_RECURSIONS, MultiMessageAggregateSignature, SingleMessageAggregateSignature, XmssPublicKey,
    XmssSignature, aggregate_single_message_signatures, merge_single_message_aggregates,
    verify_multi_message_aggregate, verify_single_message_aggregate,
};

pub mod ffi;
use leansig_wrapper::{xmss_public_key_from_ssz, xmss_signature_from_ssz, xmss_verify};
use serde_json::Value;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// leanMultisig merges at most this many single-message aggregates into one chunk. The prover's
/// tables can overflow below it (measured: 16 fails at rate 1/2), so callers pass `per_chunk`.
pub const MAX_COMPONENTS: usize = MAX_RECURSIONS;
/// The 512 KiB cap of an epoch proof on the wire (`MAX_EPOCH_PROOF_BYTES`).
pub const MAX_EPOCH_PROOF_BYTES: usize = 512 * 1024;
/// xOne wire: a 4-byte little-endian leaf, then the 2,536-byte leanSig SSZ signature.
const LEAF_LEN: usize = 4;
const SIGNATURE_LEN: usize = LEAF_LEN + 2_536;
const CONSENSUS_DOMAIN: &[u8] = b"XDPoS-PQ-consensus/v1";

/// One (message, leaf) group, its keys sorted as leanMultisig requires.
#[derive(Clone)]
pub struct Component {
    pub message: [u8; 32],
    pub slot: u32,
    pub signers: Vec<(XmssPublicKey, XmssSignature)>,
}

/// What a verifier knows from its own chain: message, leaf and the sorted keys of each component.
#[derive(Clone, PartialEq, Eq)]
pub struct Expected {
    pub message: [u8; 32],
    pub slot: u32,
    pub keys: Vec<XmssPublicKey>,
}

pub struct Epoch {
    pub epoch: u64,
    pub blocks: usize,
    pub components: Vec<Component>,
}

/// `keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 || msg_type || digest)`.
pub fn consensus_message(chain_id: u64, msg_type: u8, digest: &[u8; 32]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(CONSENSUS_DOMAIN);
    h.update(chain_id.to_be_bytes());
    h.update([msg_type]);
    h.update(digest);
    h.finalize().into()
}

fn hex32(v: &Value) -> Result<[u8; 32], String> {
    hex(v)?.try_into().map_err(|_| "not 32 bytes".into())
}

fn hex(v: &Value) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or("not a string")?;
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(s.get(i..i + 2).ok_or("odd hex")?, 16).map_err(|e| e.to_string())
        })
        .collect()
}

fn num(v: &Value) -> Result<u64, String> {
    v.as_u64().ok_or_else(|| "not an integer".into())
}

impl Epoch {
    /// Reads an `export_epoch.py` file and groups its signatures by (message, leaf). Fails on a wrong
    /// length, a leaf off the leaf rule, two values of `r0`, a key that is not 52 bytes, or a
    /// signature that does not decode. It does not verify signatures ([`Epoch::verify_native`] does).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let chain_id = num(&v["chainId"])?;
        let keys: BTreeMap<&str, XmssPublicKey> = v["keys"]
            .as_object()
            .ok_or("no keys")?
            .iter()
            .map(|(a, k)| {
                let b = hex(k)?;
                (b.len() == 52)
                    .then(|| xmss_public_key_from_ssz(&b).ok())
                    .flatten()
                    .map(|pk| (a.as_str(), pk))
                    .ok_or_else(|| format!("key of {a} is not a leanSig key"))
            })
            .collect::<Result<_, String>>()?;
        let blocks = v["blocks"].as_array().ok_or("no blocks")?;
        let mut groups: BTreeMap<([u8; 32], u32), Vec<(XmssPublicKey, XmssSignature)>> =
            BTreeMap::new();
        let mut order = Vec::new();
        let mut r0 = None;
        for b in blocks {
            for s in b["sigs"].as_array().ok_or("no sigs")? {
                let t = u8::try_from(num(&s["type"])?).map_err(|e| e.to_string())?;
                let round = num(&s["round"])?;
                let raw = hex(&s["sig"])?;
                if raw.len() != SIGNATURE_LEN || t > 3 {
                    return Err(format!(
                        "block {}: bad signature length or type",
                        b["number"]
                    ));
                }
                let leaf = u32::from_le_bytes(raw[..LEAF_LEN].try_into().unwrap());
                // Leaf rule: leaf = 1 + 4 (round - r0) + type, with one r0 for the whole epoch.
                let steps = u64::from(leaf)
                    .checked_sub(1 + u64::from(t))
                    .filter(|d| d % 4 == 0);
                let this_r0 = steps.and_then(|d| round.checked_sub(d / 4));
                if this_r0.is_none() || r0.is_some_and(|r| Some(r) != this_r0) {
                    return Err(format!(
                        "block {}: leaf {leaf} is off the leaf rule",
                        b["number"]
                    ));
                }
                r0 = this_r0;
                let signer = s["signer"].as_str().ok_or("no signer")?;
                let pk = keys
                    .get(signer)
                    .ok_or_else(|| format!("no key for {signer}"))?
                    .clone();
                let sig = xmss_signature_from_ssz(&raw[LEAF_LEN..])
                    .map_err(|()| format!("block {}: signature does not decode", b["number"]))?;
                // Type 3, the v0.6 epoch attestation, signs its digest as is (`sign_attestation`).
                let digest = hex32(&s["digest"])?;
                let msg = if t == 3 {
                    digest
                } else {
                    consensus_message(chain_id, t, &digest)
                };
                let g = groups.entry((msg, leaf)).or_default();
                if g.is_empty() {
                    order.push((msg, leaf));
                }
                g.push((pk, sig));
            }
        }
        let components = order
            .into_iter()
            .map(|k| {
                let mut signers = groups.remove(&k).unwrap();
                signers.sort_by(|a, b| a.0.cmp(&b.0));
                if signers.windows(2).any(|w| w[0].0 == w[1].0) {
                    return Err("one key signs a (message, leaf) twice".to_string());
                }
                Ok(Component {
                    message: k.0,
                    slot: k.1,
                    signers,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            epoch: num(&v["epoch"])?,
            blocks: blocks.len(),
            components,
        })
    }

    pub fn signatures(&self) -> usize {
        self.components.iter().map(|c| c.signers.len()).sum()
    }

    /// The verifier's view: no signature, only what the chain fixes.
    pub fn expected(&self) -> Vec<Expected> {
        self.components
            .iter()
            .map(|c| Expected {
                message: c.message,
                slot: c.slot,
                keys: c.signers.iter().map(|s| s.0.clone()).collect(),
            })
            .collect()
    }

    /// Plain leanSig verification of every signature (the work the proof replaces).
    pub fn verify_native(&self) -> Result<(), String> {
        for c in &self.components {
            for (pk, sig) in &c.signers {
                xmss_verify(pk, c.slot, &c.message, sig)
                    .map_err(|()| format!("signature at leaf {} does not verify", c.slot))?;
            }
        }
        Ok(())
    }
}

/// Timings of one epoch proof.
#[derive(Debug, Default)]
pub struct ProveStats {
    pub aggregate: Duration,
    pub merge: Duration,
}

/// Call once per process before [`prove`]. Never prove twice at once in one process (leanMultisig's
/// arena is per process).
pub fn setup_prover() {
    lean_multisig::setup_prover();
}

/// Call once per process before [`verify`] when [`setup_prover`] was not called.
pub fn setup_verifier() {
    lean_multisig::setup_verifier();
}

fn phase<T: Clone>(f: impl FnOnce() -> T) -> T {
    zk_alloc::begin_phase();
    let out = f();
    zk_alloc::end_phase();
    out.clone() // leave the arena before the next phase reuses it (as leanMultisig's own bench does)
}

/// The epoch proof: one chunk per `per_chunk` components, each a leanMultisig multi-message
/// proof without keys.
pub fn prove(
    e: &Epoch,
    log_inv_rate: usize,
    per_chunk: usize,
) -> Result<(Vec<Vec<u8>>, ProveStats), String> {
    if !(1..=MAX_COMPONENTS).contains(&per_chunk) {
        return Err("per_chunk out of range".into());
    }
    let mut st = ProveStats::default();
    let t = Instant::now();
    let singles = e
        .components
        .iter()
        .map(|c| {
            phase(|| {
                aggregate_single_message_signatures(
                    &[],
                    c.signers.clone(),
                    c.message,
                    c.slot,
                    log_inv_rate,
                )
            })
            .map_err(|err| format!("aggregate at leaf {}: {err:?}", c.slot))
        })
        .collect::<Result<Vec<SingleMessageAggregateSignature>, _>>()?;
    st.aggregate = t.elapsed();
    let t = Instant::now();
    let chunks = singles
        .chunks(per_chunk)
        .map(|ch| {
            phase(|| merge_single_message_aggregates(ch.to_vec(), log_inv_rate))
                .map(|m| m.compress_without_pubkeys())
                .map_err(|err| format!("merge: {err:?}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    st.merge = t.elapsed();
    Ok((chunks, st))
}

/// Accepts `proof` only if it proves exactly `expected`, in order: same count, and per component the
/// same message, leaf and keys.
pub fn verify(expected: &[Expected], proof: &[Vec<u8>], per_chunk: usize) -> Result<(), String> {
    if expected.is_empty()
        || !(1..=MAX_COMPONENTS).contains(&per_chunk)
        || proof.len() != expected.len().div_ceil(per_chunk)
    {
        return Err("chunk count does not match the epoch".into());
    }
    for (want, bytes) in expected.chunks(per_chunk).zip(proof) {
        let keys = want.iter().map(|w| w.keys.clone()).collect();
        let m = MultiMessageAggregateSignature::decompress_without_pubkeys(bytes, keys)
            .ok_or("chunk does not decode")?;
        for (info, w) in m.info.iter().zip(want) {
            if info.without_pubkeys.message != w.message || info.without_pubkeys.slot != w.slot {
                return Err("chunk proves another message or leaf".into());
            }
        }
        verify_multi_message_aggregate(&m)
            .map_err(|err| format!("chunk does not verify: {err:?}"))?;
    }
    Ok(())
}

/// Wire form: `u32 count || (u32 len || chunk)*`, all little-endian.
pub fn encode(proof: &[Vec<u8>]) -> Vec<u8> {
    let mut out = (proof.len() as u32).to_le_bytes().to_vec();
    for c in proof {
        out.extend_from_slice(&(c.len() as u32).to_le_bytes());
        out.extend_from_slice(c);
    }
    out
}

/// v1 (epoch attestation): the one component of `e` as a single-message aggregate, without keys.
pub fn prove_attestation(e: &Epoch, log_inv_rate: usize) -> Result<Vec<u8>, String> {
    let [c] = e.components.as_slice() else {
        return Err("an attestation epoch has exactly one (message, leaf)".into());
    };
    phase(|| {
        aggregate_single_message_signatures(&[], c.signers.clone(), c.message, c.slot, log_inv_rate)
    })
    .map(|a| a.compress_without_pubkeys())
    .map_err(|err| format!("aggregate: {err:?}"))
}

/// The prover child of the node (`prove-attestation` on stdin and stdout): `message[32] | leaf u32_le |
/// n u16_le | n x key[52] | n x signature[2536]` (SSZ, without the leaf), keys in any order. Returns the
/// proof, as [`prove_attestation`] does. Call once per process after [`setup_prover`].
pub fn prove_raw(input: &[u8], log_inv_rate: usize) -> Result<Vec<u8>, String> {
    const KEY: usize = 52;
    const SIG: usize = SIGNATURE_LEN - LEAF_LEN;
    let n = usize::from(u16::from_le_bytes(
        input.get(36..38).ok_or("short input")?.try_into().unwrap(),
    ));
    if n == 0 || input.len() != 38 + n * (KEY + SIG) {
        return Err("bad input length".into());
    }
    let message: [u8; 32] = input[..32].try_into().unwrap();
    let leaf = u32::from_le_bytes(input[32..36].try_into().unwrap());
    let (keys, sigs) = input[38..].split_at(n * KEY);
    let mut signers = keys
        .chunks(KEY)
        .zip(sigs.chunks(SIG))
        .map(|(k, s)| {
            Ok((
                xmss_public_key_from_ssz(k).map_err(|()| "bad key")?,
                xmss_signature_from_ssz(s).map_err(|()| "bad signature")?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    signers.sort_by(|a, b| a.0.cmp(&b.0));
    if signers.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("one key twice".into());
    }
    phase(|| aggregate_single_message_signatures(&[], signers.clone(), message, leaf, log_inv_rate))
        .map(|a| a.compress_without_pubkeys())
        .map_err(|err| format!("aggregate: {err:?}"))
}

/// Accepts `proof` only if it aggregates signatures of exactly `want.keys` over `want.message` at
/// `want.slot`. Proofs over 512 KiB are refused before decoding.
pub fn verify_attestation(want: &Expected, proof: &[u8]) -> Result<(), String> {
    if proof.len() > MAX_EPOCH_PROOF_BYTES {
        return Err("proof over the cap".into());
    }
    let a = SingleMessageAggregateSignature::decompress_without_pubkeys(proof, want.keys.clone())
        .ok_or("proof does not decode")?;
    let info = &a.info.without_pubkeys;
    if info.message != want.message || info.slot != want.slot {
        return Err("proof is for another message or leaf".into());
    }
    verify_single_message_aggregate(&a).map_err(|err| format!("proof does not verify: {err:?}"))?;
    Ok(())
}
