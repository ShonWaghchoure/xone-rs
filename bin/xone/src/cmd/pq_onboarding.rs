//! Operator onboarding CLI for XMSS / leanSig (WP v0.6 section 6.6, EIP-8310, EIP-8559):
//! - `xone pq keygen --scheme xmss`: encrypted EIP-8310 stateful keystore (mode 0600, never overwriting)
//! - `xone pq register-candidate`: 3-signature `registerCandidatePQ` payload & calldata builder
//!   (leaf-0 PoP + candidate ECDSA co-signature + cold-owner consent digest)
//! - `xone pq leaf-export` / `xone pq leaf-import`: EIP-8559 `used_leaf_ranges` export/import
//!   bound to `genesis_hash`.

use std::path::{Path, PathBuf};

use alloy_primitives::{hex, keccak256, Address, B256, U256};
use clap::ArgMatches;
use serde_json::json;
use xone_consensus::v2::pq_registry_a1 as a1;
#[cfg(feature = "pq-profiles-lab")]
use xone_node::pq_xmss::{generate_xmss_keystore, open_xmss_key};

/// The keystore id of leanXMSS-160.
const LEAN_XMSS_160_ID: u16 = xone_primitives::pq_scheme::LEAN_XMSS_160.id;

const REG_CAND_ECDSA_TAG: &str = "XDC-PQ-V05-REG-CAND-ECDSA";
const REG_CAND_POP_TAG: &str = "XDC-PQ-V05-REG-CAND-POP";
const REG_CAND_OWNER_TAG: &str = "XDC-PQ-V05-REG-CAND-OWNER";
const REG_CAND_SIG: &str =
    "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))";

/// Framed digests for `PQRegistry.registerCandidatePQ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationDigests {
    pub cand_key_hash: B256,
    pub ecdsa_digest: B256,
    pub pop_digest: B256,
    pub owner_digest: B256,
}

/// Complete arguments for encoding `PQRegistry.registerCandidatePQ(RegisterCandidateArgs)`.
#[derive(Debug, Clone)]
pub struct RegisterCandidateCall {
    pub candidate: Address,
    pub cand_scheme: u16,
    pub cand_pk: Vec<u8>,
    pub cand_pop_sig: Vec<u8>,
    pub cand_ecdsa_v: u8,
    pub cand_ecdsa_r: B256,
    pub cand_ecdsa_s: B256,
    pub owner_scheme: u16,
    pub owner_pk: Vec<u8>,
    pub owner_pq_sig: Vec<u8>,
}

/// Computes `(candKeyHash, abi.encode(uint16(candSchemeId), bytes32(candKeyHash)))`.
pub fn candidate_registration_payload(cand_scheme: u16, cand_pk: &[u8]) -> (B256, Vec<u8>) {
    let cand_kh = a1::key_hash(cand_scheme, cand_pk);
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(&U256::from(cand_scheme).to_be_bytes::<32>());
    payload.extend_from_slice(cand_kh.as_slice());
    (cand_kh, payload)
}

/// Computes the three domain-separated digests verified by `PQRegistry.registerCandidatePQ`.
pub fn candidate_registration_digests(
    chain_id: u64,
    registry: Address,
    candidate: Address,
    nonce: u64,
    cand_scheme: u16,
    cand_pk: &[u8],
) -> Result<RegistrationDigests, String> {
    let (cand_key_hash, payload) = candidate_registration_payload(cand_scheme, cand_pk);
    let ecdsa_digest = a1::framed_digest(
        REG_CAND_ECDSA_TAG,
        chain_id,
        registry,
        candidate,
        nonce,
        &payload,
    )
    .ok_or("failed to compute candidate ECDSA digest")?;
    let pop_digest = a1::framed_digest(
        REG_CAND_POP_TAG,
        chain_id,
        registry,
        candidate,
        nonce,
        &payload,
    )
    .ok_or("failed to compute candidate PoP digest")?;
    let owner_digest = a1::framed_digest(
        REG_CAND_OWNER_TAG,
        chain_id,
        registry,
        candidate,
        nonce,
        &payload,
    )
    .ok_or("failed to compute cold-owner consent digest")?;
    Ok(RegistrationDigests {
        cand_key_hash,
        ecdsa_digest,
        pop_digest,
        owner_digest,
    })
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

fn abi_pad_bytes(data: &[u8]) -> Vec<u8> {
    let padded = data.len().div_ceil(32).saturating_mul(32);
    let mut out = Vec::with_capacity(32 + padded);
    out.extend_from_slice(&abi_word_u64(u64::try_from(data.len()).unwrap_or(0)));
    out.extend_from_slice(data);
    out.resize(32 + padded, 0u8);
    out
}

#[cfg(feature = "pq-devnet")]
const ROT_CAND_TAG: &str = "XDC-PQ-V05-ROT-CAND";
#[cfg(feature = "pq-devnet")]
const POP_CAND_TAG: &str = "XDC-PQ-V05-POP-CAND";
#[cfg(feature = "pq-devnet")]
const ROT_CAND_SIG: &str = "rotateCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))";

#[cfg(feature = "pq-devnet")]
/// Encodes `PQRegistry.rotateCandidatePQ(RotateCandidateArgs)` calldata.
pub fn encode_rotate_candidate_calldata(
    candidate: Address,
    (new_scheme, new_pk, new_pop): (u16, &[u8], &[u8]),
    (owner_scheme, owner_pk, owner_sig): (u16, &[u8], &[u8]),
) -> Vec<u8> {
    let parts = [
        abi_pad_bytes(new_pk),
        abi_pad_bytes(new_pop),
        abi_pad_bytes(owner_pk),
        abi_pad_bytes(owner_sig),
    ];
    let mut offs = [0u64; 4];
    let mut cur: u64 = 7 * 32;
    for (i, p) in parts.iter().enumerate() {
        offs[i] = cur;
        cur = cur.saturating_add(u64::try_from(p.len()).unwrap_or(0));
    }
    let mut out = Vec::with_capacity(4 + 32 + usize::try_from(cur).unwrap_or(0));
    out.extend_from_slice(&keccak256(ROT_CAND_SIG.as_bytes())[..4]);
    out.extend_from_slice(&abi_word_u64(32));
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&abi_word_u64(u64::from(new_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[0]));
    out.extend_from_slice(&abi_word_u64(offs[1]));
    out.extend_from_slice(&abi_word_u64(u64::from(owner_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[2]));
    out.extend_from_slice(&abi_word_u64(offs[3]));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

/// Frame-transaction gas (`xone pq frame-send --gas` / `--state-gas`) that lands each rotation. The
/// ML-DSA abort stores a 1,952-byte key (state gas) and checks two ML-DSA proofs: it needs about 7.2M
/// gas in all and its state-gas share is above 3M. With `--state-gas 3000000` the call frame runs out
/// of gas, the transaction is mined and the pending key does not change (`eth_call` cannot show it, it
/// has no state-gas split). The leanSig rotation needs about 0.8M.
#[cfg(feature = "pq-devnet")]
const LEANSIG_ROTATE_GAS: (u64, u64) = (3_000_000, 500_000);
#[cfg(feature = "pq-devnet")]
const MLDSA_ABORT_GAS: (u64, u64) = (9_000_000, 9_000_000);

/// `xone pq leansig-rotate`: makes a leanSig `0x0017` key (`<prefix>-leansig.json`, mode 0600,
/// never overwriting) and the self-rotation `rotateCandidatePQ` calldata: the current ML-DSA
/// candidate key (`<prefix>-seal.json`) signs the rotation, the new key proves possession at leaf 0.
/// A self-rotation does not bump the nonce, so the calldata can be made ahead; it takes effect at
/// `targetEpoch()` of the block that includes it. Sends nothing.
#[cfg(feature = "pq-devnet")]
pub fn leansig_rotate(m: &ArgMatches) -> Result<String, String> {
    use xone_consensus::v2::hybrid::LEANSIG;
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let seal = arg("pq.keyfile");
    let by_leansig = arg("auth") == "leansig";
    let prefix = match by_leansig {
        true => seal
            .strip_suffix("-leansig.json")
            .or_else(|| seal.strip_suffix("-seal.json"))
            .ok_or("--pq.keyfile must be the <prefix>-leansig.json key (or <prefix>-seal.json)")?,
        false => seal
            .strip_suffix("-seal.json")
            .ok_or("--pq.keyfile must be the <prefix>-seal.json key")?,
    };
    let candidate: Address = arg("candidate")
        .parse()
        .map_err(|e| format!("--candidate: {e}"))?;
    let log2 = parse_u64_arg("--leaves-log2", &arg("leaves-log2"))?;
    let first = u32::try_from(parse_u64_arg("--first-leaf", &arg("first-leaf"))?)
        .map_err(|_| "--first-leaf: above 2^32 - 1")?;
    if !(17..=32).contains(&log2) {
        return Err("--leaves-log2: 17..=32".into());
    }
    let last = u32::try_from(
        u64::from(first)
            .saturating_add(1u64 << log2)
            .saturating_sub(1)
            .min(u64::from(u32::MAX)),
    )
    .unwrap_or(u32::MAX);
    let (chain_id, nonce) = match m.get_one::<String>("rpc") {
        Some(rpc) => fetch_rpc_chain_and_nonce(rpc, candidate)?,
        None => (
            parse_u64_arg("--chain-id", &arg("chain-id"))?,
            parse_u64_arg("--nonce", &arg("nonce"))?,
        ),
    };
    if by_leansig {
        let out = match m.get_one::<String>("out") {
            Some(o) => PathBuf::from(o),
            None => PathBuf::from(format!("{prefix}-leansig-next.json")),
        };
        let (mut old, mut new) = xone_node::keystore::leansig_self_rotation_keys(
            prefix,
            &out,
            Path::new(&arg("password")),
            (first, last),
            m.get_flag("lightkdf"),
        )?;
        let leaf = old.key.rotation_leaf();
        let (new_kh, rot, pop, calldata) =
            leansig_rotation_calldata(&mut old.key, &mut new, candidate, chain_id, nonce)?;
        return Ok(serde_json::to_string_pretty(&json!({
            "leansigKey": out.display().to_string(),
            "publicKey": format!("0x{}", hex::encode(new.public_key())),
            "keyHash": format!("{new_kh:#x}"),
            "leafRange": [first, last],
            "authLeaf": leaf,
            "candidate": format!("{candidate:#x}"),
            "chainId": chain_id,
            "nonce": nonce,
            "to": format!("{:#x}", a1::PQ_REGISTRY_A1_ADDRESS),
            "rotationDigest": format!("{rot:#x}"),
            "popDigest": format!("{pop:#x}"),
            "calldata": format!("0x{}", hex::encode(&calldata)),
            "note": "signed by the current leanSig key at the last leaf of its range (reserved: no consensus message uses it); the key takes effect at targetEpoch() of the including block. Put the key file beside the current one as <prefix>-leansig-next.json: the node signs with it from that epoch, no restart.",
            "frameGas": LEANSIG_ROTATE_GAS.0,
            "frameStateGas": LEANSIG_ROTATE_GAS.1,
        }))
        .map_err(|e| e.to_string())?
            + "\n");
    }
    let (out, owner, mut key) = xone_node::keystore::leansig_rotation_keys(
        prefix,
        Path::new(&arg("password")),
        (first, last),
        m.get_flag("lightkdf"),
    )?;
    let owner_pk = owner.public_key();
    let pk = key.public_key().clone();
    let (new_kh, payload) = candidate_registration_payload(LEANSIG, &pk);
    let registry = a1::PQ_REGISTRY_A1_ADDRESS;
    let rot = a1::framed_digest(ROT_CAND_TAG, chain_id, registry, candidate, nonce, &payload)
        .ok_or("rotation digest")?;
    let pop = a1::framed_digest(POP_CAND_TAG, chain_id, registry, candidate, nonce, &payload)
        .ok_or("PoP digest")?;
    let owner_sig = owner.sign(rot.as_slice())?;
    if !owner.verifies(rot.as_slice(), &owner_sig) {
        return Err("the ML-DSA rotation signature does not verify".into());
    }
    let pop_sig = key.sign_pop(&pop)?;
    let calldata = encode_rotate_candidate_calldata(
        candidate,
        (LEANSIG, &pk, &pop_sig),
        (owner.id(), &owner_pk, &owner_sig),
    );
    Ok(serde_json::to_string_pretty(&json!({
        "leansigKey": out.display().to_string(),
        "publicKey": format!("0x{}", hex::encode(&pk)),
        "keyHash": format!("{new_kh:#x}"),
        "leafRange": [first, last],
        "candidate": format!("{candidate:#x}"),
        "chainId": chain_id,
        "nonce": nonce,
        "to": format!("{registry:#x}"),
        "rotationDigest": format!("{rot:#x}"),
        "popDigest": format!("{pop:#x}"),
        "calldata": format!("0x{}", hex::encode(&calldata)),
        "note": "the key takes effect at targetEpoch() of the including block; include it in the window where that is the epoch of pqLeanSigConsensusBlock",
        "frameGas": LEANSIG_ROTATE_GAS.0,
        "frameStateGas": LEANSIG_ROTATE_GAS.1,
    }))
    .map_err(|e| e.to_string())?
        + "\n")
}

/// The self-rotation of `candidate` from its current leanSig key `old` to the leanSig key `new`:
/// `(newKeyHash, rotationDigest, popDigest, calldata)`. `old` signs the rotation digest at its last
/// leaf ([`LeanSigKey::rotation_leaf`], never a consensus leaf: sign on a scratch key, see
/// `LeanSigKey::open_scratch`); `new` proves possession at leaf 0. Both are checked here.
#[cfg(feature = "pq-devnet")]
pub fn leansig_rotation_calldata(
    old: &mut xone_consensus::v2::hybrid::LeanSigKey,
    new: &mut xone_consensus::v2::hybrid::LeanSigKey,
    candidate: Address,
    chain_id: u64,
    nonce: u64,
) -> Result<(B256, B256, B256, Vec<u8>), String> {
    use xone_consensus::v2::hybrid::LEANSIG;
    let (old_pk, pk) = (old.public_key().clone(), new.public_key().clone());
    if old_pk == pk {
        return Err("the new key is the current key (the registry reverts SameKey)".into());
    }
    let (new_kh, payload) = candidate_registration_payload(LEANSIG, &pk);
    let registry = a1::PQ_REGISTRY_A1_ADDRESS;
    let rot = a1::framed_digest(ROT_CAND_TAG, chain_id, registry, candidate, nonce, &payload)
        .ok_or("rotation digest")?;
    let pop = a1::framed_digest(POP_CAND_TAG, chain_id, registry, candidate, nonce, &payload)
        .ok_or("PoP digest")?;
    let auth_sig = old.sign_rotation(&rot)?;
    let pop_sig = new.sign_pop(&pop)?;
    let calldata = encode_rotate_candidate_calldata(
        candidate,
        (LEANSIG, &pk, &pop_sig),
        (LEANSIG, &old_pk, &auth_sig),
    );
    Ok((new_kh, rot, pop, calldata))
}

/// The self-rotation of `candidate` from its current ML-DSA candidate key `owner` to the ML-DSA key
/// `new`: `(newKeyHash, rotationDigest, popDigest, calldata)`. Both signatures are checked here.
#[cfg(feature = "pq-devnet")]
pub fn mldsa_rotation_calldata(
    owner: &xone_consensus::v2::hybrid::PqKey,
    new: &xone_consensus::v2::hybrid::PqKey,
    candidate: Address,
    chain_id: u64,
    nonce: u64,
) -> Result<(B256, B256, B256, Vec<u8>), String> {
    let (owner_pk, pk) = (owner.public_key(), new.public_key());
    if owner_pk == pk {
        return Err("the new key is the current key (the registry reverts SameKey)".into());
    }
    let (new_kh, payload) = candidate_registration_payload(new.id(), &pk);
    let registry = a1::PQ_REGISTRY_A1_ADDRESS;
    let rot = a1::framed_digest(ROT_CAND_TAG, chain_id, registry, candidate, nonce, &payload)
        .ok_or("rotation digest")?;
    let pop = a1::framed_digest(POP_CAND_TAG, chain_id, registry, candidate, nonce, &payload)
        .ok_or("PoP digest")?;
    let owner_sig = owner.sign(rot.as_slice())?;
    let pop_sig = new.sign(pop.as_slice())?;
    if !owner.verifies(rot.as_slice(), &owner_sig) || !new.verifies(pop.as_slice(), &pop_sig) {
        return Err("an ML-DSA rotation signature does not verify".into());
    }
    let calldata = encode_rotate_candidate_calldata(
        candidate,
        (new.id(), &pk, &pop_sig),
        (owner.id(), &owner_pk, &owner_sig),
    );
    Ok((new_kh, rot, pop, calldata))
}

/// `xone pq mldsa-rotate`: the abort path of a leanSig switch. Makes a fresh ML-DSA-65 candidate
/// key in `--out-dir` (same file name as `--pq.keyfile`, with copies of its vote and timeout
/// siblings; an existing one is reused) and the self-rotation `rotateCandidatePQ` calldata signed
/// by the current ML-DSA key. Included while `targetEpoch()` is the epoch of a pending leanSig
/// key, it replaces that key (the registry retires it). Sends nothing.
#[cfg(feature = "pq-devnet")]
pub fn mldsa_rotate(m: &ArgMatches) -> Result<String, String> {
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let candidate: Address = arg("candidate")
        .parse()
        .map_err(|e| format!("--candidate: {e}"))?;
    let (chain_id, nonce) = match m.get_one::<String>("rpc") {
        Some(rpc) => fetch_rpc_chain_and_nonce(rpc, candidate)?,
        None => (
            parse_u64_arg("--chain-id", &arg("chain-id"))?,
            parse_u64_arg("--nonce", &arg("nonce"))?,
        ),
    };
    let (out, owner, new) = xone_node::keystore::mldsa_rotation_keys(
        Path::new(&arg("pq.keyfile")),
        Path::new(&arg("out-dir")),
        Path::new(&arg("password")),
        m.get_flag("lightkdf"),
    )?;
    let (new_kh, rot, pop, calldata) =
        mldsa_rotation_calldata(&owner, &new, candidate, chain_id, nonce)?;
    Ok(serde_json::to_string_pretty(&json!({
        "mldsaKey": out.display().to_string(),
        "schemeId": new.id(),
        "keyHash": format!("{new_kh:#x}"),
        "candidate": format!("{candidate:#x}"),
        "chainId": chain_id,
        "nonce": nonce,
        "to": format!("{:#x}", a1::PQ_REGISTRY_A1_ADDRESS),
        "rotationDigest": format!("{rot:#x}"),
        "popDigest": format!("{pop:#x}"),
        "calldata": format!("0x{}", hex::encode(&calldata)),
        "note": "the key takes effect at targetEpoch() of the including block; the node signs with mldsaKey from that epoch",
        "frameGas": MLDSA_ABORT_GAS.0,
        "frameStateGas": MLDSA_ABORT_GAS.1,
    }))
    .map_err(|e| e.to_string())?
        + "\n")
}

/// Encodes `PQRegistry.registerCandidatePQ(RegisterCandidateArgs)` calldata.
pub fn encode_register_candidate_calldata(call: &RegisterCandidateCall) -> Vec<u8> {
    let parts = [
        abi_pad_bytes(&call.cand_pk),
        abi_pad_bytes(&call.cand_pop_sig),
        abi_pad_bytes(&call.owner_pk),
        abi_pad_bytes(&call.owner_pq_sig),
    ];
    let mut offs = [0u64; 4];
    let mut cur: u64 = 10 * 32;
    for (i, p) in parts.iter().enumerate() {
        offs[i] = cur;
        cur = cur.saturating_add(u64::try_from(p.len()).unwrap_or(0));
    }
    let selector = &keccak256(REG_CAND_SIG.as_bytes())[..4];
    let mut out = Vec::with_capacity(4 + 32 + usize::try_from(cur).unwrap_or(0));
    out.extend_from_slice(selector);
    out.extend_from_slice(&abi_word_u64(32));
    out.extend_from_slice(call.candidate.into_word().as_slice());
    out.extend_from_slice(&abi_word_u64(u64::from(call.cand_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[0]));
    out.extend_from_slice(&abi_word_u64(offs[1]));
    out.extend_from_slice(&abi_word_u64(u64::from(call.cand_ecdsa_v)));
    out.extend_from_slice(call.cand_ecdsa_r.as_slice());
    out.extend_from_slice(call.cand_ecdsa_s.as_slice());
    out.extend_from_slice(&abi_word_u64(u64::from(call.owner_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[2]));
    out.extend_from_slice(&abi_word_u64(offs[3]));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

fn parse_u64_arg(flag: &str, s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    let res = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(h) => u64::from_str_radix(h, 16),
        None => trimmed.parse::<u64>(),
    };
    res.map_err(|e| format!("--{flag} {s}: {e}"))
}

fn parse_u16_arg(flag: &str, s: &str) -> Result<u16, String> {
    let trimmed = s.trim();
    let res = match trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Some(h) => u16::from_str_radix(h, 16),
        None => trimmed.parse::<u16>(),
    };
    res.map_err(|e| format!("--{flag} {s}: {e}"))
}

#[cfg(feature = "pq-profiles-lab")]
fn parse_b256_arg(flag: &str, s: &str) -> Result<B256, String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("--{flag}: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("--{flag}: expected 32 bytes, got {}", raw.len()));
    }
    Ok(B256::from_slice(&raw))
}

fn hex_or_file(flag: &str, s: &str) -> Result<Vec<u8>, String> {
    if let Some(path) = s.strip_prefix('@') {
        let raw = std::fs::read(path).map_err(|e| format!("--{flag} {path}: {e}"))?;
        let text = String::from_utf8_lossy(&raw);
        let t = text.trim();
        if t.starts_with("0x") || t.starts_with("0X") {
            return hex::decode(t).map_err(|e| format!("--{flag} {path}: {e}"));
        }
        return Ok(raw);
    }
    hex::decode(s.trim()).map_err(|e| format!("--{flag}: {e}"))
}

/// `xone pq keygen --scheme xmss`: generates an encrypted EIP-8310 stateful XMSS/leanSig
/// keystore (`xone-pq-2`, mode 0600) plus its public tree cache (`.cache`, mode 0600).
/// Refuses to overwrite any existing file or symlink.
#[cfg(not(feature = "pq-profiles-lab"))]
pub fn keygen_xmss(_m: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-profiles-lab feature (XMSS/leanSig keygen requires --features pq-profiles-lab)".into())
}

#[cfg(feature = "pq-profiles-lab")]
pub fn keygen_xmss(m: &ArgMatches) -> Result<(), String> {
    let out = m
        .get_one::<String>("out")
        .map(String::as_str)
        .ok_or("--out is required")?;
    let password = m
        .get_one::<String>("password")
        .map(String::as_str)
        .ok_or("--password is required")?;
    let leaves_str = m
        .get_one::<String>("leaves")
        .map(String::as_str)
        .unwrap_or("4096");
    let first_str = m
        .get_one::<String>("first-leaf")
        .map(String::as_str)
        .unwrap_or("0");
    let threads_str = m
        .get_one::<String>("threads")
        .map(String::as_str)
        .unwrap_or("1");
    let leaves = parse_u64_arg("leaves", leaves_str)?;
    let first = parse_u64_arg("first-leaf", first_str)?;
    let threads = usize::try_from(parse_u64_arg("threads", threads_str)?)
        .map_err(|_| "--threads: too large")?;
    let light = m.get_flag("lightkdf");

    let summary = generate_xmss_keystore(out, Path::new(password), first, leaves, threads, light)?;
    println!(
        "xmss     {} cache={} scheme={:#06x} leaf-range=[{},{}] public-key=0x{} key-hash={:#x}",
        summary.keystore_path.display(),
        summary.cache_path.display(),
        LEAN_XMSS_160_ID,
        summary.leaf_range[0],
        summary.leaf_range[1],
        hex::encode(&summary.public_key),
        summary.key_hash,
    );
    Ok(())
}

struct SignedPop {
    scheme_id: u16,
    public_key: Vec<u8>,
    signature: Vec<u8>,
    pop_leaf: Option<u32>,
}

fn sign_candidate_pop(
    pq_key_path: &Path,
    pw_path: &Path,
    pop_digest: B256,
) -> Result<SignedPop, String> {
    let alg = xone_node::keystore::pq_key_algorithm(pq_key_path)?;
    if alg == LEAN_XMSS_160_ID {
        #[cfg(feature = "pq-profiles-lab")]
        {
            use xone_pq_profile::keys::{LeanKey160, PqSigningKey};
            let key = open_xmss_key(pq_key_path, pw_path)?;
            let pk = key.public_key();
            let sig = key
                .sign_pop_digest_leaf0(&pop_digest.0)
                .map_err(|e| format!("leaf-0 PoP signing failed: {e:?}"))?;
            if sig.len() < 4 || sig[..4] != [0, 0, 0, 0] {
                return Err("refused: PoP signature leaf index is not 0".into());
            }
            if !LeanKey160::verify_pop_digest_leaf0(&pk, &pop_digest.0, &sig) {
                return Err("refused: newly signed leaf-0 PoP failed self-verification".into());
            }
            return Ok(SignedPop {
                scheme_id: LEAN_XMSS_160_ID,
                public_key: pk,
                signature: sig,
                pop_leaf: Some(0),
            });
        }
        #[cfg(not(feature = "pq-profiles-lab"))]
        {
            let _ = (pw_path, pop_digest);
            return Err("XMSS/leanSig PoP signing requires --features pq-profiles-lab".into());
        }
    }
    #[cfg(feature = "pq-devnet")]
    {
        let key = xone_node::keystore::pq_open_key(pq_key_path, pw_path)?;
        let pk = key.public_key().to_vec();
        let sig = key.sign(pop_digest.as_slice())?;
        Ok(SignedPop {
            scheme_id: alg,
            public_key: pk,
            signature: sig,
            pop_leaf: None,
        })
    }
    #[cfg(not(feature = "pq-devnet"))]
    {
        let _ = (pw_path, pop_digest);
        Err(format!(
            "unsupported candidate PQ scheme {alg:#06x} in this build"
        ))
    }
}

fn fetch_rpc_chain_and_nonce(rpc_url: &str, candidate: Address) -> Result<(u64, u64), String> {
    let client =
        xone_rpc_client::Client::new(rpc_url).map_err(|e| format!("--rpc {rpc_url}: {e}"))?;
    let chain_val = client
        .raw("eth_chainId", json!([]))
        .map_err(|e| format!("eth_chainId: {e}"))?;
    let chain_hex = chain_val
        .as_str()
        .ok_or_else(|| format!("eth_chainId: unexpected {chain_val}"))?;
    let chain_id = parse_u64_arg("rpc chainId", chain_hex)?;
    let slot = a1::mapping_address_slot(candidate, a1::SLOT_NONCE);
    let nonce_val = client
        .raw(
            "eth_getStorageAt",
            json!([a1::PQ_REGISTRY_A1_ADDRESS, slot, "latest"]),
        )
        .map_err(|e| format!("eth_getStorageAt: {e}"))?;
    let nonce_hex = nonce_val
        .as_str()
        .ok_or_else(|| format!("eth_getStorageAt: unexpected {nonce_val}"))?;
    let nonce = parse_u64_arg("rpc nonce", nonce_hex)?;
    Ok((chain_id, nonce))
}

/// `xone pq register-candidate`: signs the candidate's leaf-0 PQ PoP and ECDSA co-signature for
/// `PQRegistry.registerCandidatePQ`, returning the JSON bundle (and full calldata when cold-owner
/// fields are provided).
pub fn register_candidate(m: &ArgMatches) -> Result<String, String> {
    let ks_path = Path::new(
        m.get_one::<String>("keystore")
            .map(String::as_str)
            .ok_or("--keystore is required")?,
    );
    let pq_key_path = Path::new(
        m.get_one::<String>("pq-key")
            .map(String::as_str)
            .ok_or("--pq-key is required")?,
    );
    let pw_path = Path::new(
        m.get_one::<String>("password")
            .map(String::as_str)
            .ok_or("--password is required")?,
    );
    let pq_pw_path = m
        .get_one::<String>("pq-password")
        .map(|s| Path::new(s.as_str()))
        .unwrap_or(pw_path);

    let (candidate, signer) = xone_node::keystore::candidate_signer(ks_path, pw_path)?;

    let (chain_id, nonce) = match m.get_one::<String>("rpc") {
        Some(url) => {
            let (rpc_chain, rpc_nonce) = fetch_rpc_chain_and_nonce(url, candidate)?;
            let cid = match m.get_one::<String>("chain-id") {
                Some(s) => parse_u64_arg("chain-id", s)?,
                None => rpc_chain,
            };
            let n = match m.get_one::<String>("nonce") {
                Some(s) => parse_u64_arg("nonce", s)?,
                None => rpc_nonce,
            };
            (cid, n)
        }
        None => {
            let cid = parse_u64_arg(
                "chain-id",
                m.get_one::<String>("chain-id")
                    .map(String::as_str)
                    .ok_or("--chain-id is required when --rpc is not set")?,
            )?;
            let n = match m.get_one::<String>("nonce") {
                Some(s) => parse_u64_arg("nonce", s)?,
                None => 0,
            };
            (cid, n)
        }
    };

    // Read candidate public key + scheme first to compute exact framed digests.
    let cand_scheme = xone_node::keystore::pq_key_algorithm(pq_key_path)?;
    let cand_pk_label = xone_node::keystore::pq_key_public_key(pq_key_path)?;

    let registry = a1::PQ_REGISTRY_A1_ADDRESS;
    let digests = candidate_registration_digests(
        chain_id,
        registry,
        candidate,
        nonce,
        cand_scheme,
        &cand_pk_label,
    )?;

    // 1. Candidate PQ PoP (leaf 0 for XMSS)
    let signed_pop = sign_candidate_pop(pq_key_path, pq_pw_path, digests.pop_digest)?;
    let (signed_scheme, cand_pk, cand_pop_sig, pop_leaf) = (
        signed_pop.scheme_id,
        signed_pop.public_key,
        signed_pop.signature,
        signed_pop.pop_leaf,
    );
    if signed_scheme != cand_scheme || cand_pk != cand_pk_label {
        return Err("candidate PQ key label mismatch during PoP signing".into());
    }

    // 2. Candidate ECDSA co-signature
    let ecdsa_raw = xone_primitives::Signer::sign(
        &signer,
        xone_primitives::Domain::TxEip155,
        &digests.ecdsa_digest,
    )
    .map_err(|e| format!("ECDSA co-signature failed: {e}"))?;
    let ecdsa_sig = ecdsa_raw.bytes.as_ref();
    if ecdsa_sig.len() != 65 {
        return Err("ECDSA co-signature length is not 65 bytes".into());
    }
    let recovered = xone_primitives::ecrecover(&digests.ecdsa_digest, ecdsa_sig)
        .map_err(|e| format!("ECDSA self-check failed: {e}"))?;
    if recovered != candidate {
        return Err("ECDSA co-signature recovered unexpected address".into());
    }
    let cand_ecdsa_v = 27u8.saturating_add(ecdsa_sig[64]);
    let cand_ecdsa_r = B256::from_slice(&ecdsa_sig[..32]);
    let cand_ecdsa_s = B256::from_slice(&ecdsa_sig[32..64]);

    // Optional initial EIP-8559 interchange file recording leaf 0 as used.
    if let Some(interchange_out) = m.get_one::<String>("interchange-out") {
        #[cfg(feature = "pq-profiles-lab")]
        {
            let gh_str = m
                .get_one::<String>("genesis-hash")
                .map(String::as_str)
                .ok_or("--interchange-out requires --genesis-hash")?;
            let genesis_hash = parse_b256_arg("genesis-hash", gh_str)?;
            let doc = xone_pq_profile::interchange::Interchange::for_keygen(
                genesis_hash,
                &cand_pk,
                pop_leaf.unwrap_or(0),
            );
            let pretty = doc
                .to_json_pretty()
                .map_err(|e| format!("interchange JSON: {e}"))?;
            xone_node::keystore::write_new_files(&[(PathBuf::from(interchange_out), pretty)])?;
        }
        #[cfg(not(feature = "pq-profiles-lab"))]
        {
            let _ = interchange_out;
            return Err("--interchange-out requires --features pq-profiles-lab".into());
        }
    }

    // 3. Optional cold-owner PQ consent -> full registerCandidatePQ calldata
    let owner_scheme_arg = m.get_one::<String>("owner-scheme");
    let owner_pk_arg = m.get_one::<String>("owner-pk");
    let owner_sig_arg = m.get_one::<String>("owner-sig");
    let owner_present = [
        owner_scheme_arg.is_some(),
        owner_pk_arg.is_some(),
        owner_sig_arg.is_some(),
    ];
    let (owner_json, calldata_hex) = if owner_present.iter().all(|&b| b) {
        let owner_scheme = parse_u16_arg(
            "owner-scheme",
            owner_scheme_arg.map(String::as_str).unwrap_or_default(),
        )?;
        let owner_pk = hex_or_file(
            "owner-pk",
            owner_pk_arg.map(String::as_str).unwrap_or_default(),
        )?;
        let owner_sig = hex_or_file(
            "owner-sig",
            owner_sig_arg.map(String::as_str).unwrap_or_default(),
        )?;
        let call = RegisterCandidateCall {
            candidate,
            cand_scheme,
            cand_pk: cand_pk.clone(),
            cand_pop_sig: cand_pop_sig.clone(),
            cand_ecdsa_v,
            cand_ecdsa_r,
            cand_ecdsa_s,
            owner_scheme,
            owner_pk: owner_pk.clone(),
            owner_pq_sig: owner_sig.clone(),
        };
        let cd = encode_register_candidate_calldata(&call);
        (
            Some(json!({
                "ownerSchemeId": owner_scheme,
                "ownerPk": format!("0x{}", hex::encode(&owner_pk)),
                "ownerPqSig": format!("0x{}", hex::encode(&owner_sig)),
            })),
            Some(format!("0x{}", hex::encode(&cd))),
        )
    } else if owner_present.iter().any(|&b| b) {
        return Err(
            "--owner-scheme, --owner-pk, and --owner-sig must all be supplied at once".into(),
        );
    } else {
        (None, None)
    };

    let bundle = json!({
        "registry": format!("{registry:#x}"),
        "chainId": chain_id,
        "nonce": nonce,
        "candidate": format!("{candidate:#x}"),
        "candSchemeId": cand_scheme,
        "candPk": format!("0x{}", hex::encode(&cand_pk)),
        "candKeyHash": format!("{:#x}", digests.cand_key_hash),
        "candPopLeaf": pop_leaf,
        "candPopDigest": format!("{:#x}", digests.pop_digest),
        "candPopSig": format!("0x{}", hex::encode(&cand_pop_sig)),
        "candEcdsaDigest": format!("{:#x}", digests.ecdsa_digest),
        "candEcdsaV": cand_ecdsa_v,
        "candEcdsaR": format!("{cand_ecdsa_r:#x}"),
        "candEcdsaS": format!("{cand_ecdsa_s:#x}"),
        "ownerConsentDigest": format!("{:#x}", digests.owner_digest),
        "owner": owner_json,
        "calldata": calldata_hex,
    });
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| format!("json: {e}"))? + "\n";

    if let Some(out_path) = m.get_one::<String>("out") {
        xone_node::keystore::write_new_files(&[(PathBuf::from(out_path), text.clone())])?;
    }
    Ok(text)
}

#[cfg(feature = "pq-profiles-lab")]
fn resolve_chain_and_rule(
    m: &ArgMatches,
) -> Result<(B256, xone_pq_profile::msg::LeafRule), String> {
    use xone_pq_profile::msg::LeafRule;

    let mut rule = LeafRule {
        origin_round: 0,
        stride: 3,
        epoch_len: 900,
        gap_len: 450,
    };
    let mut genesis_hash_from_spec: Option<B256> = None;

    if let Some(genesis_path) = m.get_one::<String>("genesis") {
        let raw = std::fs::read_to_string(genesis_path)
            .map_err(|e| format!("--genesis {genesis_path}: {e}"))?;
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&raw)
            .map_err(|e| format!("--genesis {genesis_path}: {e}"))?;
        genesis_hash_from_spec = Some(spec.genesis_hash);
        rule.epoch_len = spec.xdpos.epoch.max(1);
        rule.gap_len = spec.xdpos.gap;
        if let Some(p) = spec.pq_profile() {
            if let xone_chainspec::LeafRule::Fixed {
                origin_round,
                stride,
            } = p.leaf_rule
            {
                rule.origin_round = origin_round;
                rule.stride = u64::from(stride);
            }
        }
    }

    let genesis_hash = match (m.get_one::<String>("genesis-hash"), genesis_hash_from_spec) {
        (Some(s), Some(spec_hash)) => {
            let parsed = parse_b256_arg("genesis-hash", s)?;
            if parsed != spec_hash {
                return Err(format!(
                    "--genesis-hash ({parsed:#x}) does not match --genesis ({spec_hash:#x})"
                ));
            }
            parsed
        }
        (Some(s), None) => parse_b256_arg("genesis-hash", s)?,
        (None, Some(spec_hash)) => spec_hash,
        (None, None) => {
            return Err("either --genesis-hash or --genesis is required for chain binding".into());
        }
    };

    Ok((genesis_hash, rule))
}

/// `xone pq leaf-export`: exports EIP-8559 `used_leaf_ranges` from a stateful XMSS leaf log,
/// bound to `genesis_hash`, and locks the source log against further signing.
#[cfg(not(feature = "pq-profiles-lab"))]
pub fn leaf_export(_m: &ArgMatches) -> Result<String, String> {
    Err("this build has no pq-profiles-lab feature (leaf-export requires --features pq-profiles-lab)".into())
}

#[cfg(feature = "pq-profiles-lab")]
pub fn leaf_export(m: &ArgMatches) -> Result<String, String> {
    use xone_pq_profile::keys::PqSigningKey;
    use xone_pq_profile::leaflog::LeafLog;
    use xone_pq_profile::pair::PqPair;

    let log_path = Path::new(
        m.get_one::<String>("log")
            .map(String::as_str)
            .ok_or("--log is required")?,
    );
    let key_path = Path::new(
        m.get_one::<String>("key")
            .map(String::as_str)
            .ok_or("--key is required")?,
    );
    let pw_path = Path::new(
        m.get_one::<String>("password")
            .map(String::as_str)
            .ok_or("--password is required")?,
    );
    let out_path = PathBuf::from(
        m.get_one::<String>("out")
            .map(String::as_str)
            .ok_or("--out is required")?,
    );
    if out_path.symlink_metadata().is_ok() {
        return Err(format!(
            "--out {}: the file is already there",
            out_path.display()
        ));
    }

    let (genesis_hash, rule) = resolve_chain_and_rule(m)?;
    let key = open_xmss_key(key_path, pw_path)?;
    let pk = key.public_key();
    let pop_leaf_zero = !m.get_flag("no-pop-leaf-zero");

    let mut log = LeafLog::open(log_path, &key, PqPair::EcdsaLeanXmss160, rule)
        .map_err(|e| format!("leaf log {}: {e:?}", log_path.display()))?;
    let doc = log
        .export_interchange(genesis_hash, pop_leaf_zero)
        .map_err(|e| format!("export interchange: {e:?}"))?;
    let pretty = doc
        .to_json_pretty()
        .map_err(|e| format!("serialize interchange: {e}"))?
        + "\n";
    xone_node::keystore::write_new_files(&[(out_path.clone(), pretty)])?;

    let ranges: Vec<[u32; 2]> = doc
        .ranges_for_pubkey(&pk)
        .into_iter()
        .map(|r| [r.first, r.last])
        .collect();
    let report = json!({
        "out": out_path.display().to_string(),
        "genesisHash": format!("{genesis_hash:#x}"),
        "pubkey": format!("0x{}", hex::encode(&pk)),
        "usedLeafRanges": ranges,
        "sourceLogLocked": true,
    });
    serde_json::to_string_pretty(&report)
        .map(|s| s + "\n")
        .map_err(|e| format!("json: {e}"))
}

/// `xone pq leaf-import`: monotonically imports EIP-8559 `used_leaf_ranges` into a destination
/// stateful XMSS leaf log after verifying `genesis_hash` chain binding and key match.
#[cfg(not(feature = "pq-profiles-lab"))]
pub fn leaf_import(_m: &ArgMatches) -> Result<String, String> {
    Err("this build has no pq-profiles-lab feature (leaf-import requires --features pq-profiles-lab)".into())
}

#[cfg(feature = "pq-profiles-lab")]
pub fn leaf_import(m: &ArgMatches) -> Result<String, String> {
    use xone_pq_profile::interchange::Interchange;
    use xone_pq_profile::keys::PqSigningKey;
    use xone_pq_profile::leaflog::LeafLog;
    use xone_pq_profile::pair::PqPair;

    let in_path = Path::new(
        m.get_one::<String>("in")
            .map(String::as_str)
            .ok_or("--in is required")?,
    );
    let log_path = Path::new(
        m.get_one::<String>("log")
            .map(String::as_str)
            .ok_or("--log is required")?,
    );
    let key_path = Path::new(
        m.get_one::<String>("key")
            .map(String::as_str)
            .ok_or("--key is required")?,
    );
    let pw_path = Path::new(
        m.get_one::<String>("password")
            .map(String::as_str)
            .ok_or("--password is required")?,
    );

    let (genesis_hash, rule) = resolve_chain_and_rule(m)?;
    let raw =
        std::fs::read_to_string(in_path).map_err(|e| format!("--in {}: {e}", in_path.display()))?;
    let doc =
        Interchange::from_json(&raw).map_err(|e| format!("--in {}: {e}", in_path.display()))?;
    doc.verify_chain(genesis_hash)
        .map_err(|e| format!("--in {}: {e}", in_path.display()))?;

    let key = open_xmss_key(key_path, pw_path)?;
    let pk = key.public_key();
    if !doc.data.iter().any(|d| d.pubkey == pk) {
        return Err(format!(
            "--in {}: interchange file has no entry for loaded key 0x{}",
            in_path.display(),
            hex::encode(&pk)
        ));
    }

    let mut log = LeafLog::open(log_path, &key, PqPair::EcdsaLeanXmss160, rule)
        .map_err(|e| format!("leaf log {}: {e:?}", log_path.display()))?;
    let imported = log
        .import_interchange(&doc, genesis_hash)
        .map_err(|e| format!("import interchange: {e:?}"))?;

    let ranges: Vec<[u32; 2]> = doc
        .ranges_for_pubkey(&pk)
        .into_iter()
        .map(|r| [r.first, r.last])
        .collect();
    let report = json!({
        "log": log_path.display().to_string(),
        "genesisHash": format!("{genesis_hash:#x}"),
        "pubkey": format!("0x{}", hex::encode(&pk)),
        "importedRangeCount": imported,
        "usedLeafRanges": ranges,
    });
    serde_json::to_string_pretty(&report)
        .map(|s| s + "\n")
        .map_err(|e| format!("json: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_candidate_digests_and_calldata_encode_canonically() {
        let cand = Address::repeat_byte(0x11);
        let pk = vec![0x22u8; 40];
        let digests = candidate_registration_digests(
            551,
            a1::PQ_REGISTRY_A1_ADDRESS,
            cand,
            0,
            LEAN_XMSS_160_ID,
            &pk,
        )
        .expect("digests");
        assert_eq!(digests.cand_key_hash, a1::key_hash(LEAN_XMSS_160_ID, &pk));
        assert_ne!(digests.ecdsa_digest, digests.pop_digest);
        assert_ne!(digests.pop_digest, digests.owner_digest);
        assert_ne!(digests.ecdsa_digest, digests.owner_digest);

        let call = RegisterCandidateCall {
            candidate: cand,
            cand_scheme: LEAN_XMSS_160_ID,
            cand_pk: pk,
            cand_pop_sig: vec![0u8; 64],
            cand_ecdsa_v: 27,
            cand_ecdsa_r: B256::repeat_byte(0xaa),
            cand_ecdsa_s: B256::repeat_byte(0xbb),
            owner_scheme: 0x0002,
            owner_pk: vec![0x33u8; 48],
            owner_pq_sig: vec![0x44u8; 64],
        };
        let cd = encode_register_candidate_calldata(&call);
        assert_eq!(&cd[..4], &keccak256(REG_CAND_SIG.as_bytes())[..4]);
        // Tuple head offset is 32
        assert_eq!(&cd[4..36], &abi_word_u64(32));
        // Candidate address word follows
        assert_eq!(&cd[36..68], cand.into_word().as_slice());
        // Total length is 4 + multiple of 32
        assert_eq!((cd.len() - 4) % 32, 0);
    }

    /// Lab finding (28 Dec 2026): an ML-DSA abort sent with 3M state gas runs out of gas and leaves the
    /// pending leanSig key; the frame gas the tool names must keep the state-gas share above that.
    #[test]
    #[cfg(feature = "pq-devnet")]
    fn abort_frame_state_gas_covers_the_ml_dsa_key_store() {
        assert!(MLDSA_ABORT_GAS.1 > 3_000_000 && MLDSA_ABORT_GAS.0 >= 9_000_000);
        assert!(LEANSIG_ROTATE_GAS.0 <= MLDSA_ABORT_GAS.0);
    }

    /// The abort path of a leanSig switch: a self-rotation back to a fresh ML-DSA key. The calldata
    /// names scheme 0x0002 and the new key, the current key signs the rotation digest and the new
    /// key the PoP digest (as `PQRegistry.rotateCandidatePQ` checks them); the same key is refused.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn mldsa_abort_rotation_calldata_is_signed_by_both_keys() {
        use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65};
        let (owner, new) = (PqKey::from_seed(&[1; 32]), PqKey::from_seed(&[2; 32]));
        let cand = Address::repeat_byte(0x11);
        let (kh, rot, pop, cd) = mldsa_rotation_calldata(&owner, &new, cand, 5150, 7).unwrap();
        assert_eq!(&cd[..4], &keccak256(ROT_CAND_SIG.as_bytes())[..4]);
        let t = &cd[36..];
        let word =
            |i: usize| usize::try_from(U256::from_be_slice(&t[i * 32..i * 32 + 32])).unwrap();
        let bytes = |i: usize| {
            let o = word(i);
            let n = usize::try_from(U256::from_be_slice(&t[o..o + 32])).unwrap();
            t[o + 32..o + 32 + n].to_vec()
        };
        assert_eq!(&t[..32], cand.into_word().as_slice());
        assert_eq!(
            (word(1), word(4)),
            (usize::from(ML_DSA_65), usize::from(ML_DSA_65))
        );
        assert_eq!(
            (bytes(2), bytes(5)),
            (new.public_key().to_vec(), owner.public_key().to_vec())
        );
        assert_eq!(kh, a1::key_hash(ML_DSA_65, &new.public_key()));
        let (want_kh, payload) = candidate_registration_payload(ML_DSA_65, &new.public_key());
        assert_eq!(kh, want_kh);
        let reg = a1::PQ_REGISTRY_A1_ADDRESS;
        assert_eq!(
            Some(rot),
            a1::framed_digest(ROT_CAND_TAG, 5150, reg, cand, 7, &payload)
        );
        assert_eq!(
            Some(pop),
            a1::framed_digest(POP_CAND_TAG, 5150, reg, cand, 7, &payload)
        );
        assert!(new.verifies(pop.as_slice(), &bytes(3)));
        assert!(owner.verifies(rot.as_slice(), &bytes(6)));
        assert!(mldsa_rotation_calldata(&owner, &owner, cand, 5150, 7).is_err());
    }

    /// A leanSig-to-leanSig self-rotation. The current leanSig key signs the rotation digest
    /// at the last leaf of its range, the new key proves possession at leaf 0, and the calldata
    /// names scheme 0x0017 for both; the same key is refused.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn leansig_rotation_calldata_is_signed_by_the_old_key_at_its_last_leaf() {
        use xone_consensus::v2::hybrid::{LeanSigKey, LEANSIG};
        let key = |seed: u8, last: u32| {
            let mut secret = [seed; 40];
            secret[32..36].copy_from_slice(&0u32.to_be_bytes());
            secret[36..40].copy_from_slice(&last.to_be_bytes());
            LeanSigKey::from_secret(&secret).unwrap()
        };
        let (mut old, mut new) = (key(1, 4_000), key(2, 5_000));
        let cand = Address::repeat_byte(0x11);
        let (kh, rot, pop, cd) =
            leansig_rotation_calldata(&mut old, &mut new, cand, 5151, 7).unwrap();
        assert_eq!(&cd[..4], &keccak256(ROT_CAND_SIG.as_bytes())[..4]);
        let t = &cd[36..];
        let word =
            |i: usize| usize::try_from(U256::from_be_slice(&t[i * 32..i * 32 + 32])).unwrap();
        let bytes = |i: usize| {
            let o = word(i);
            let n = usize::try_from(U256::from_be_slice(&t[o..o + 32])).unwrap();
            t[o + 32..o + 32 + n].to_vec()
        };
        assert_eq!(
            (word(1), word(4)),
            (usize::from(LEANSIG), usize::from(LEANSIG))
        );
        assert_eq!(
            (bytes(2), bytes(5)),
            (new.public_key().to_vec(), old.public_key().to_vec())
        );
        let (want_kh, payload) = candidate_registration_payload(LEANSIG, new.public_key());
        assert_eq!(kh, want_kh);
        let reg = a1::PQ_REGISTRY_A1_ADDRESS;
        assert_eq!(
            Some(rot),
            a1::framed_digest(ROT_CAND_TAG, 5151, reg, cand, 7, &payload)
        );
        assert_eq!(
            Some(pop),
            a1::framed_digest(POP_CAND_TAG, 5151, reg, cand, 7, &payload)
        );
        let (pop_sig, auth_sig) = (bytes(3), bytes(6));
        assert!(xone_evm::pq_leansig::verify(
            new.public_key(),
            pop.as_slice(),
            &pop_sig
        ));
        assert!(xone_evm::pq_leansig::verify(
            old.public_key(),
            rot.as_slice(),
            &auth_sig
        ));
        // the proof of possession is leaf 0 (the registry needs it); the rotation is the old key's last leaf
        assert_eq!(xone_evm::pq_leansig::signature_leaf(&pop_sig), Some(0));
        assert_eq!(xone_evm::pq_leansig::signature_leaf(&auth_sig), Some(4_000));
        let mut same = key(1, 4_000);
        assert!(leansig_rotation_calldata(&mut old, &mut same, cand, 5151, 7).is_err());
    }

    #[cfg(feature = "pq-profiles-lab")]
    #[test]
    fn xmss_onboarding_end_to_end_keygen_register_and_leaf_interchange() {
        // Building the full clap command tree needs more stack than the default 8 MiB test
        // thread has in unoptimised builds, so run the scenario on a thread with a larger stack.
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(xmss_onboarding_scenario)
            .expect("spawn")
            .join()
            .expect("scenario thread");
    }

    #[cfg(feature = "pq-profiles-lab")]
    fn xmss_onboarding_scenario() {
        use std::os::unix::fs::PermissionsExt as _;
        use xone_pq_profile::interchange::Interchange;
        use xone_pq_profile::keys::LeanKey160;
        use xone_pq_profile::leaflog::{LeafLog, Refusal};
        use xone_pq_profile::msg::{Intent, Kind, LeafRule};
        use xone_pq_profile::pair::PqPair;

        let dir = tempfile::tempdir().expect("tempdir");
        let pw_path = dir.path().join("pass.txt");
        std::fs::write(&pw_path, "onboarding-test-pw\n").expect("write pw");
        std::fs::set_permissions(&pw_path, std::fs::Permissions::from_mode(0o600))
            .expect("password mode 0600");

        // 1. Keygen XMSS keystore + cache (mode 0600) and refuse overwrite
        let key_prefix = dir.path().join("cand-xmss");
        let out =
            generate_xmss_keystore(key_prefix.to_str().expect("utf8"), &pw_path, 0, 64, 1, true)
                .expect("xmss keygen");
        assert_eq!(out.leaf_range, [0, 63]);
        assert_eq!(out.public_key.len(), 40);
        let ks_mode = std::fs::metadata(&out.keystore_path)
            .expect("ks meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ks_mode, 0o600);

        // Overwrite must be refused
        assert!(generate_xmss_keystore(
            key_prefix.to_str().expect("utf8"),
            &pw_path,
            0,
            64,
            1,
            true,
        )
        .is_err());

        // Non-zero first leaf must be refused
        let bad_prefix = dir.path().join("bad-xmss");
        assert!(generate_xmss_keystore(
            bad_prefix.to_str().expect("utf8"),
            &pw_path,
            1,
            64,
            1,
            true,
        )
        .is_err());

        // 2. Build 3-signature registerCandidatePQ bundle via CLI parser
        let ecdsa_dir = dir.path().join("ecdsa");
        std::fs::create_dir_all(&ecdsa_dir).expect("mkdir ecdsa");
        let pw_src = xone_node::keystore::PasswordSource::File(pw_path.clone());
        let acct = xone_node::keystore::create(&ecdsa_dir, &pw_src, true).expect("ecdsa acct");
        let genesis_hash = B256::repeat_byte(0x55);
        let interchange_init = dir.path().join("init-interchange.json");
        let bundle_out = dir.path().join("reg-bundle.json");

        let cli = crate::flags::command();
        let m = cli
            .try_get_matches_from([
                "xone",
                "pq",
                "register-candidate",
                "--keystore",
                acct.path.to_str().expect("ks"),
                "--pq-key",
                out.keystore_path.to_str().expect("pq"),
                "--password",
                pw_path.to_str().expect("pw"),
                "--chain-id",
                "551",
                "--nonce",
                "0",
                "--genesis-hash",
                &format!("{genesis_hash:#x}"),
                "--interchange-out",
                interchange_init.to_str().expect("init"),
                "--owner-scheme",
                "0x0002",
                "--owner-pk",
                "0x11223344",
                "--owner-sig",
                "0x55667788",
                "--out",
                bundle_out.to_str().expect("out"),
            ])
            .expect("parse register-candidate");
        let (_, pq_m) = m.subcommand().expect("pq");
        let (_, reg_m) = pq_m.subcommand().expect("register-candidate");
        let bundle_str = register_candidate(reg_m).expect("register_candidate");
        let bundle: serde_json::Value = serde_json::from_str(&bundle_str).expect("bundle json");
        assert_eq!(bundle["candPopLeaf"], 0);
        assert!(bundle["calldata"]
            .as_str()
            .expect("calldata")
            .starts_with("0x"));

        let pop_digest = parse_b256_arg(
            "candPopDigest",
            bundle["candPopDigest"].as_str().expect("popDigest"),
        )
        .expect("b256");
        let pop_sig = hex::decode(bundle["candPopSig"].as_str().expect("popSig")).expect("hex");
        assert_eq!(&pop_sig[..4], &[0u8; 4]);
        assert!(LeanKey160::verify_pop_digest_leaf0(
            &out.public_key,
            &pop_digest.0,
            &pop_sig
        ));

        let init_doc = Interchange::from_json(
            &std::fs::read_to_string(&interchange_init).expect("read init interchange"),
        )
        .expect("parse init interchange");
        init_doc.verify_chain(genesis_hash).expect("chain match");
        let init_ranges = init_doc.ranges_for_pubkey(&out.public_key);
        assert_eq!(init_ranges.len(), 1);
        assert_eq!((init_ranges[0].first, init_ranges[0].last), (0, 0));

        // 3. Leaf export -> source locked -> leaf import into fresh log -> wrong-chain refused
        let src_log_path = dir.path().join("src-pq-leaf.log");
        let rule = LeafRule {
            origin_round: 0,
            stride: 3,
            epoch_len: 900,
            gap_len: 450,
        };
        let key = open_xmss_key(&out.keystore_path, &pw_path).expect("open xmss");
        let make_intent = |round: u64, payload_byte: u8| Intent {
            kind: Kind::Vote,
            chain_id: 551,
            genesis: genesis_hash.0,
            fork_id: 1,
            profile_id: 1,
            epoch: 0,
            round,
            gap: 0,
            keyset_version: 1,
            keyset_hash: [0u8; 32],
            payload: [payload_byte; 32],
        };
        let intent1 = make_intent(2, 0x77);
        {
            let mut src_log =
                LeafLog::open(&src_log_path, &key, PqPair::EcdsaLeanXmss160, rule).expect("open");
            let _ = src_log.sign(&key, &intent1).expect("sign round 2");
        }

        let exported_path = dir.path().join("exported-leaves.json");
        let m_exp = crate::flags::command()
            .try_get_matches_from([
                "xone",
                "pq",
                "leaf-export",
                "--log",
                src_log_path.to_str().expect("log"),
                "--key",
                out.keystore_path.to_str().expect("key"),
                "--password",
                pw_path.to_str().expect("pw"),
                "--genesis-hash",
                &format!("{genesis_hash:#x}"),
                "--out",
                exported_path.to_str().expect("out"),
            ])
            .expect("parse leaf-export");
        let (_, pq_e) = m_exp.subcommand().expect("pq");
        let (_, exp_m) = pq_e.subcommand().expect("leaf-export");
        let _ = leaf_export(exp_m).expect("leaf_export");

        // Source log must now refuse further signing
        {
            let mut src_log =
                LeafLog::open(&src_log_path, &key, PqPair::EcdsaLeanXmss160, rule).expect("reopen");
            let intent_next = make_intent(3, 0x88);
            assert_eq!(src_log.reserve(&intent_next), Err(Refusal::Exported));
        }

        // Wrong genesis hash on import must be refused
        let dst_log_path = dir.path().join("dst-pq-leaf.log");
        let wrong_hash = B256::repeat_byte(0x99);
        let m_bad = crate::flags::command()
            .try_get_matches_from([
                "xone",
                "pq",
                "leaf-import",
                "--in",
                exported_path.to_str().expect("in"),
                "--log",
                dst_log_path.to_str().expect("log"),
                "--key",
                out.keystore_path.to_str().expect("key"),
                "--password",
                pw_path.to_str().expect("pw"),
                "--genesis-hash",
                &format!("{wrong_hash:#x}"),
            ])
            .expect("parse bad leaf-import");
        let (_, pq_b) = m_bad.subcommand().expect("pq");
        let (_, bad_m) = pq_b.subcommand().expect("leaf-import");
        assert!(leaf_import(bad_m).is_err());

        // Matching genesis hash imports cleanly and blocks previously used leaves
        let m_imp = crate::flags::command()
            .try_get_matches_from([
                "xone",
                "pq",
                "leaf-import",
                "--in",
                exported_path.to_str().expect("in"),
                "--log",
                dst_log_path.to_str().expect("log"),
                "--key",
                out.keystore_path.to_str().expect("key"),
                "--password",
                pw_path.to_str().expect("pw"),
                "--genesis-hash",
                &format!("{genesis_hash:#x}"),
            ])
            .expect("parse leaf-import");
        let (_, pq_i) = m_imp.subcommand().expect("pq");
        let (_, imp_m) = pq_i.subcommand().expect("leaf-import");
        let _ = leaf_import(imp_m).expect("leaf_import");

        let mut dst_log =
            LeafLog::open(&dst_log_path, &key, PqPair::EcdsaLeanXmss160, rule).expect("open dst");
        assert_eq!(dst_log.reserve(&intent1), Err(Refusal::LeafImported));
        let intent_fresh = make_intent(3, 0xaa);
        assert!(dst_log.sign(&key, &intent_fresh).is_ok());
    }
}
