#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! End-to-end EVM and consensus tests for WP v0.6 PQRegistry lifecycle:
//! - `candidateRegisteredOwner` (slot 14), stale-owner overwrite on resign/re-propose,
//!   and gap-block consensus owner check rejecting a prior owner's stale PQ key.
//! - up to two simultaneously active PQ keys per candidate (primary + backup in slot 15),
//!   `pqKeysRoot` commitment, multi-key consensus `verify_qc`, and strict address-level QC
//!   deduplication (two signatures from the same candidate count as 1 vote).
//! - cold-owner `emergencyRotateCandidatePQ` immediate key switch without permanent
//!   candidate retirement, rejecting hot-key self-calls and replayed nonces.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use k256::ecdsa::SigningKey;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::v2::{
    cert::vote_payload,
    hybrid::{message as hybrid_message, registry_keys, verify_qc, Family},
    pq_keys_root::{pq_keys_root, prove_inclusion, verify_inclusion, ActiveKeyLeaf},
    pq_registry_a1::{
        candidate_role_keys_for_owner, framed_digest, is_key_retired, key_hash,
        mapping_address_slot, pq_registry_a1_runtime_bytes, read_candidate_backup_key,
        read_candidate_record, read_candidate_registered_owner, read_nonce, CandidateRoleKeys,
        PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
    },
    Error as V2Error,
};
use xone_evm::{
    api::{run_tx, AccountView, ExecResult, State, StateDiff, TxInput},
    spec::XdcBlock,
};
use xone_primitives::pq_registry::Role;
use xone_primitives::{BlockInfo, Domain, QuorumCert};
use xone_state::{system_contracts::validator_0x88, Account, StateRead};

const VALIDATOR_0X88: Address = validator_0x88::ADDRESS;
const SCHEME_MLDSA_65: u16 = 0x0002;
const FREEZE_BLOCK: u64 = 10_000;

// Mock 0x88 runtime: PUSH1 4 CALLDATALOAD SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
// Answers getCandidateOwner(candidate) from storage[candidate].
const MOCK_0X88_CODE: [u8; 12] = [
    0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
];

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    storage: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn fund(&mut self, a: Address) {
        let balance = U256::from(10u64).pow(U256::from(21));
        self.accounts.insert(
            a,
            AccountView {
                balance,
                code_hash: KECCAK256_EMPTY,
                ..Default::default()
            },
        );
    }

    fn deploy(&mut self, a: Address, bytecode: &[u8]) {
        let code = Bytes::copy_from_slice(bytecode);
        let code_hash = keccak256(&code);
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
                code_hash,
                ..Default::default()
            },
        );
    }

    fn set_slot(&mut self, a: Address, slot: U256, val: U256) {
        self.storage.insert((a, slot), val);
    }

    /// Set candidate owner in both the mock 0x88 getter slot (storage[candidate]) and the real
    /// 0x88 `validatorsState[candidate].owner` slot (slot 1 mapping) read by `validator_0x88`.
    fn set_0x88_owner(&mut self, candidate: Address, owner: Address) {
        let owner_word = U256::from_be_bytes(owner.into_word().0);
        // Mock 0x88 getCandidateOwner(candidate) reads slot = candidate
        self.set_slot(
            VALIDATOR_0X88,
            U256::from_be_bytes(candidate.into_word().0),
            owner_word,
        );
        // Real 0x88 validatorsState[candidate].owner reads mapping_slot(candidate, 1)
        let real_slot = mapping_address_slot(candidate, validator_0x88::VALIDATORS_STATE);
        self.set_slot(VALIDATOR_0X88, U256::from_be_bytes(real_slot.0), owner_word);
    }

    fn apply_diff(&mut self, diff: &StateDiff) {
        for (addr, acc) in diff {
            let entry = self.accounts.entry(*addr).or_default();
            entry.balance = acc.balance;
            entry.nonce = acc.nonce;
            for (k, v) in &acc.slots {
                self.storage.insert((*addr, *k), *v);
            }
        }
    }

    fn sload_registry(&self) -> impl Fn(B256) -> U256 + '_ {
        move |slot| {
            let k = U256::from_be_bytes(slot.0);
            self.storage
                .get(&(PQ_REGISTRY_A1_ADDRESS, k))
                .copied()
                .unwrap_or(U256::ZERO)
        }
    }
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

impl StateRead for Mem {
    fn account(&self, _a: Address) -> Option<Account> {
        None
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.storage
            .get(&(a, U256::from_be_bytes(k.0)))
            .copied()
            .unwrap_or(U256::ZERO)
    }
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn pad32(data: &[u8]) -> Vec<u8> {
    let padded = data.len().div_ceil(32).saturating_mul(32);
    let mut out = Vec::with_capacity(32 + padded);
    out.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
    out.extend_from_slice(data);
    out.resize(32 + padded, 0u8);
    out
}

fn abi_encode_scheme_and_kh(scheme_id: u16, kh: B256) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    out.extend_from_slice(kh.as_slice());
    out
}

fn encode_register_owner(scheme_id: u16, pk: &[u8], pop_sig: &[u8]) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let sig_enc = pad32(pop_sig);
    let mut out = Vec::new();
    out.extend_from_slice(&selector("registerOwnerPQ(uint16,bytes,bytes)"));
    out.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96 + pk_enc.len()).to_be_bytes::<32>());
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&sig_enc);
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_register_candidate(
    candidate: Address,
    cand_scheme: u16,
    cand_pk: &[u8],
    cand_pop: &[u8],
    v: u8,
    r: B256,
    s: B256,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_sig: &[u8],
) -> Vec<u8> {
    let cpk = pad32(cand_pk);
    let cpop = pad32(cand_pop);
    let opk = pad32(owner_pk);
    let osig = pad32(owner_sig);
    let head = 10 * 32;
    let off_cpk = head;
    let off_cpop = off_cpk + cpk.len();
    let off_opk = off_cpop + cpop.len();
    let off_osig = off_opk + opk.len();

    let mut inner = Vec::new();
    inner.extend_from_slice(candidate.into_word().as_slice());
    inner.extend_from_slice(&U256::from(cand_scheme).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_cpk).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_cpop).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(v).to_be_bytes::<32>());
    inner.extend_from_slice(r.as_slice());
    inner.extend_from_slice(s.as_slice());
    inner.extend_from_slice(&U256::from(owner_scheme).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_opk).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_osig).to_be_bytes::<32>());
    inner.extend_from_slice(&cpk);
    inner.extend_from_slice(&cpop);
    inner.extend_from_slice(&opk);
    inner.extend_from_slice(&osig);

    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))",
    ));
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(&inner);
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_rotate_candidate_like(
    fn_sig: &str,
    candidate: Address,
    new_scheme: u16,
    new_pk: &[u8],
    new_pop: &[u8],
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_sig: &[u8],
) -> Vec<u8> {
    let npk = pad32(new_pk);
    let npop = pad32(new_pop);
    let opk = pad32(owner_pk);
    let osig = pad32(owner_sig);
    let head = 7 * 32;
    let off_npk = head;
    let off_npop = off_npk + npk.len();
    let off_opk = off_npop + npop.len();
    let off_osig = off_opk + opk.len();

    let mut inner = Vec::new();
    inner.extend_from_slice(candidate.into_word().as_slice());
    inner.extend_from_slice(&U256::from(new_scheme).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_npk).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_npop).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(owner_scheme).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_opk).to_be_bytes::<32>());
    inner.extend_from_slice(&U256::from(off_osig).to_be_bytes::<32>());
    inner.extend_from_slice(&npk);
    inner.extend_from_slice(&npop);
    inner.extend_from_slice(&opk);
    inner.extend_from_slice(&osig);

    let mut out = Vec::new();
    out.extend_from_slice(&selector(fn_sig));
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(&inner);
    out
}

fn encode_revoke_like(
    fn_sig: &str,
    candidate: Address,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_sig: &[u8],
) -> Vec<u8> {
    let opk = pad32(owner_pk);
    let osig = pad32(owner_sig);
    let mut out = Vec::new();
    out.extend_from_slice(&selector(fn_sig));
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&U256::from(owner_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(128u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(128 + opk.len()).to_be_bytes::<32>());
    out.extend_from_slice(&opk);
    out.extend_from_slice(&osig);
    out
}

fn ecdsa_key_and_addr(seed: u8) -> (SigningKey, Address) {
    let mut bytes = [0u8; 32];
    bytes[31] = seed;
    bytes[0] = 0x55;
    let sk = SigningKey::from_bytes(&bytes.into()).unwrap();
    let vk = sk.verifying_key().to_encoded_point(false);
    let hash = keccak256(&vk.as_bytes()[1..]);
    let addr = Address::from_slice(&hash[12..]);
    (sk, addr)
}

fn ecdsa_sign(sk: &SigningKey, digest: B256) -> (u8, B256, B256) {
    let (sig, rid) = sk.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let raw = sig.to_bytes();
    (
        27 + rid.to_byte(),
        B256::from_slice(&raw[..32]),
        B256::from_slice(&raw[32..]),
    )
}

fn mldsa_keypair(seed: u8) -> (Vec<u8>, ml_dsa_65::PrivateKey) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    (pk.into_bytes().to_vec(), sk)
}

fn mldsa_sign(sk: &ml_dsa_65::PrivateKey, msg: &[u8]) -> Vec<u8> {
    sk.try_sign_with_seed(&[0u8; 32], msg, &[])
        .unwrap()
        .to_vec()
}

fn v05_spec() -> ChainSpec {
    let mut spec = Network::Devnet.spec();
    spec.pq_consensus_block = ForkBlock::At(0);
    spec.pq_v05_stage1_block = ForkBlock::At(1);
    spec.pq_v05_stage2_block = ForkBlock::At(1);
    spec.pq_strict_block = ForkBlock::At(1);
    spec
}

fn call_registry(
    mem: &mut Mem,
    spec: &ChainSpec,
    block_number: u64,
    from: Address,
    data: Vec<u8>,
) -> ExecResult {
    let mut rules = xone_evm::spec::rules(spec, block_number).unwrap();
    rules.pq_verify = true;
    rules.fee_to_owner = false;
    let blk = XdcBlock {
        number: block_number,
        timestamp: 1_700_000_000 + block_number,
        gas_limit: 30_000_000,
        beneficiary: Address::repeat_byte(0xfe),
        base_fee: Some(1_000_000_000),
        ..Default::default()
    };
    let nonce = mem.accounts.get(&from).map_or(0, |a| a.nonce);
    let tx = TxInput {
        caller: from,
        to: Some(PQ_REGISTRY_A1_ADDRESS),
        nonce,
        gas_limit: 10_000_000,
        gas_price: 1_000_000_000,
        data: Bytes::from(data),
        ..Default::default()
    };
    let (res, diff) = run_tx(&mut *mem, spec, rules, &blk, None, [], &tx).unwrap();
    if res.success {
        mem.apply_diff(&diff);
    }
    res
}

fn setup_mem() -> (Mem, ChainSpec) {
    let spec = v05_spec();
    let mut mem = Mem::default();
    let runtime = pq_registry_a1_runtime_bytes().expect("pinned PQRegistry runtime");
    mem.deploy(PQ_REGISTRY_A1_ADDRESS, &runtime);
    mem.deploy(VALIDATOR_0X88, &MOCK_0X88_CODE);
    let cfg = U256::from(900u64) | (U256::from(450u64) << 64) | (U256::from(FREEZE_BLOCK) << 128);
    mem.set_slot(PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG), cfg);
    (mem, spec)
}

fn register_owner_on_chain(
    mem: &mut Mem,
    spec: &ChainSpec,
    block: u64,
    owner: Address,
    owner_pk: &[u8],
    owner_sk: &ml_dsa_65::PrivateKey,
) {
    mem.fund(owner);
    let kh = key_hash(SCHEME_MLDSA_65, owner_pk);
    let payload = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, kh);
    let d = framed_digest(
        "XDC-PQ-V05-REG-OWNER",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        0,
        &payload,
    )
    .unwrap();
    let sig = mldsa_sign(owner_sk, d.as_slice());
    let data = encode_register_owner(SCHEME_MLDSA_65, owner_pk, &sig);
    let res = call_registry(mem, spec, block, owner, data);
    assert!(res.success, "registerOwnerPQ failed");
}

#[allow(clippy::too_many_arguments)]
fn register_candidate_on_chain(
    mem: &mut Mem,
    spec: &ChainSpec,
    block: u64,
    caller: Address,
    cand_ecdsa: &SigningKey,
    candidate: Address,
    cand_pk: &[u8],
    cand_sk: &ml_dsa_65::PrivateKey,
    owner_pk: &[u8],
    owner_sk: &ml_dsa_65::PrivateKey,
) -> ExecResult {
    let nonce = read_nonce(candidate, mem.sload_registry());
    let kh = key_hash(SCHEME_MLDSA_65, cand_pk);
    let payload = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, kh);
    let d_ec = framed_digest(
        "XDC-PQ-V05-REG-CAND-ECDSA",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        nonce,
        &payload,
    )
    .unwrap();
    let (v, r, s) = ecdsa_sign(cand_ecdsa, d_ec);
    let d_pop = framed_digest(
        "XDC-PQ-V05-REG-CAND-POP",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        nonce,
        &payload,
    )
    .unwrap();
    let pop = mldsa_sign(cand_sk, d_pop.as_slice());
    let d_own = framed_digest(
        "XDC-PQ-V05-REG-CAND-OWNER",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        candidate,
        nonce,
        &payload,
    )
    .unwrap();
    let osig = mldsa_sign(owner_sk, d_own.as_slice());
    let data = encode_register_candidate(
        candidate,
        SCHEME_MLDSA_65,
        cand_pk,
        &pop,
        v,
        r,
        s,
        SCHEME_MLDSA_65,
        owner_pk,
        &osig,
    );
    call_registry(mem, spec, block, caller, data)
}

fn sign_hybrid_vote(
    spec: &ChainSpec,
    ecdsa_sk: &SigningKey,
    pq_sk: &ml_dsa_65::PrivateKey,
    info: &BlockInfo,
    gap: u64,
) -> Bytes {
    let payload = vote_payload(info, gap);
    let msg = hybrid_message(Domain::VoteV2, spec, &payload);
    let (sig, rid) = ecdsa_sk
        .sign_prehash_recoverable(keccak256(&msg).as_slice())
        .unwrap();
    let mut out = Vec::with_capacity(65 + 3309);
    out.extend_from_slice(&sig.to_bytes());
    out.push(rid.to_byte());
    out.extend_from_slice(&mldsa_sign(pq_sk, &msg));
    Bytes::from(out)
}

/// O1 registers PQ key K1 for C -> C resigns on 0x88 -> O2 re-proposes C ->
/// gap-block consensus owner check rejects O1's stale K1 -> O1 cannot rotate/revoke C ->
/// O2 overwrites with fresh K2 (retiring K1) -> next gap block accepts O2's K2.
#[test]
fn stale_and_hijacked_owner_check_blocks_prior_owner_and_allows_new_owner_overwrite() {
    let (mut mem, spec) = setup_mem();
    let (_, o1) = ecdsa_key_and_addr(1);
    let (_, o2) = ecdsa_key_and_addr(2);
    let (c_ec, cand) = ecdsa_key_and_addr(3);
    let (o1_pk, o1_sk) = mldsa_keypair(11);
    let (o2_pk, o2_sk) = mldsa_keypair(12);
    let (k1_pk, k1_sk) = mldsa_keypair(21);
    let (k2_pk, k2_sk) = mldsa_keypair(22);

    register_owner_on_chain(&mut mem, &spec, 100, o1, &o1_pk, &o1_sk);
    register_owner_on_chain(&mut mem, &spec, 101, o2, &o2_pk, &o2_sk);
    mem.set_0x88_owner(cand, o1);

    // O1 registers K1 for C at block 110 -> targetEpoch() = 1.
    let res = register_candidate_on_chain(
        &mut mem, &spec, 110, o1, &c_ec, cand, &k1_pk, &k1_sk, &o1_pk, &o1_sk,
    );
    assert!(res.success, "O1 registerCandidatePQ failed");
    assert_eq!(
        read_candidate_registered_owner(cand, mem.sload_registry()),
        Some(o1)
    );

    // Gap snapshot for epoch 1 with 0x88 owner == O1 accepts K1.
    let keys_e1 = registry_keys(&spec, &mem, &[cand], Role::Vote, 1).unwrap();
    assert_eq!(
        keys_e1.get(&cand).map(|b| b.as_ref()),
        Some(k1_pk.as_slice())
    );

    // C resigns on 0x88 and O2 re-proposes C (0x88 owner is now O2, PQRegistry untouched).
    mem.set_0x88_owner(cand, o2);

    // Gap snapshot for epoch 1 MUST reject O1's stale K1 (treated as unregistered -> empty key in strict mode).
    assert_eq!(
        candidate_role_keys_for_owner(
            cand,
            Role::Vote,
            1,
            Some(SCHEME_MLDSA_65),
            Some(o2),
            mem.sload_registry(),
        ),
        CandidateRoleKeys::Unregistered
    );
    let keys_stale = registry_keys(&spec, &mem, &[cand], Role::Vote, 1).unwrap();
    assert_eq!(keys_stale.get(&cand).map(|b| b.len()), Some(0));

    // A QC signed with O1's stale K1 is rejected by consensus verify_qc.
    let info = BlockInfo {
        hash: B256::repeat_byte(0xaa),
        round: 1,
        number: 901,
    };
    let stale_qc = QuorumCert {
        proposed_block_info: info.clone(),
        signatures: vec![sign_hybrid_vote(&spec, &c_ec, &k1_sk, &info, 450)],
        gap_number: 450,
    };
    assert!(matches!(
        verify_qc(&spec, Family::MlDsa, &keys_stale, &stale_qc, &[cand], 0.67),
        Err(V2Error::PqSignature(a)) if a == cand
    ));

    // O1 cannot revoke or rotate C after ownership moved to O2.
    let nonce = read_nonce(cand, mem.sload_registry());
    let k1_kh = key_hash(SCHEME_MLDSA_65, &k1_pk);
    let d_rev = framed_digest(
        "XDC-PQ-V05-REVOKE-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        cand,
        nonce,
        k1_kh.as_slice(),
    )
    .unwrap();
    let rev_data = encode_revoke_like(
        "revokeCandidatePQ(address,uint16,bytes,bytes)",
        cand,
        SCHEME_MLDSA_65,
        &o1_pk,
        &mldsa_sign(&o1_sk, d_rev.as_slice()),
    );
    let rev_res = call_registry(&mut mem, &spec, 120, o1, rev_data);
    assert!(
        !rev_res.success,
        "O1 must not revoke C after O2 re-proposed C"
    );

    // O2 registers fresh key K2 for C -> overwrites stale binding, retires K1, records O2.
    let res2 = register_candidate_on_chain(
        &mut mem, &spec, 500, o2, &c_ec, cand, &k2_pk, &k2_sk, &o2_pk, &o2_sk,
    );
    assert!(res2.success, "O2 stale-owner overwrite failed");
    assert_eq!(
        read_candidate_registered_owner(cand, mem.sload_registry()),
        Some(o2)
    );
    assert!(is_key_retired(k1_kh, mem.sload_registry()));

    // Target epoch at block 500 (epoch 900, gap 450): (500 + 449) / 900 + 1 = 2.
    let keys_e2 = registry_keys(&spec, &mem, &[cand], Role::Vote, 2).unwrap();
    assert_eq!(
        keys_e2.get(&cand).map(|b| b.as_ref()),
        Some(k2_pk.as_slice())
    );

    let good_qc = QuorumCert {
        proposed_block_info: info.clone(),
        signatures: vec![sign_hybrid_vote(&spec, &c_ec, &k2_sk, &info, 1350)],
        gap_number: 1350,
    };
    assert!(verify_qc(&spec, Family::MlDsa, &keys_e2, &good_qc, &[cand], 0.67).is_ok());
}

/// Up to 2 simultaneously active PQ keys (primary + backup) per candidate in PQRegistry,
/// pqKeysRoot commitment, verify_qc accepting either key, and strict address-level QC deduplication.
#[test]
fn dual_active_keys_primary_and_backup_verify_and_deduplicate_by_address() {
    let (mut mem, spec) = setup_mem();
    let (_, owner) = ecdsa_key_and_addr(1);
    let (c1_ec, c1) = ecdsa_key_and_addr(2);
    let (_, c2) = ecdsa_key_and_addr(3);
    let (_, c3) = ecdsa_key_and_addr(4);
    let (o_pk, o_sk) = mldsa_keypair(31);
    let (k1_pk, k1_sk) = mldsa_keypair(41);
    let (kbak_pk, kbak_sk) = mldsa_keypair(42);
    let (k3_pk, k3_sk) = mldsa_keypair(43);

    register_owner_on_chain(&mut mem, &spec, 100, owner, &o_pk, &o_sk);
    mem.set_0x88_owner(c1, owner);

    let r = register_candidate_on_chain(
        &mut mem, &spec, 110, owner, &c1_ec, c1, &k1_pk, &k1_sk, &o_pk, &o_sk,
    );
    assert!(r.success);

    // Register backup key kbak_pk for c1 (cold-owner authorized).
    let nonce = read_nonce(c1, mem.sload_registry());
    let bak_kh = key_hash(SCHEME_MLDSA_65, &kbak_pk);
    let payload = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, bak_kh);
    let d_own = framed_digest(
        "XDC-PQ-V06-REG-BACKUP-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        c1,
        nonce,
        &payload,
    )
    .unwrap();
    let d_pop = framed_digest(
        "XDC-PQ-V06-POP-BACKUP-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        c1,
        nonce,
        &payload,
    )
    .unwrap();
    let data = encode_rotate_candidate_like(
        "registerBackupCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
        c1,
        SCHEME_MLDSA_65,
        &kbak_pk,
        &mldsa_sign(&kbak_sk, d_pop.as_slice()),
        SCHEME_MLDSA_65,
        &o_pk,
        &mldsa_sign(&o_sk, d_own.as_slice()),
    );
    let r_bak = call_registry(&mut mem, &spec, 120, owner, data);
    assert!(r_bak.success, "registerBackupCandidatePQ failed");

    // Attempting to register a 3rd key MUST fail (capped at 2).
    let nonce2 = read_nonce(c1, mem.sload_registry());
    let k3_kh = key_hash(SCHEME_MLDSA_65, &k3_pk);
    let p3 = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, k3_kh);
    let d_own3 = framed_digest(
        "XDC-PQ-V06-REG-BACKUP-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        c1,
        nonce2,
        &p3,
    )
    .unwrap();
    let d_pop3 = framed_digest(
        "XDC-PQ-V06-POP-BACKUP-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        c1,
        nonce2,
        &p3,
    )
    .unwrap();
    let data3 = encode_rotate_candidate_like(
        "registerBackupCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
        c1,
        SCHEME_MLDSA_65,
        &k3_pk,
        &mldsa_sign(&k3_sk, d_pop3.as_slice()),
        SCHEME_MLDSA_65,
        &o_pk,
        &mldsa_sign(&o_sk, d_own3.as_slice()),
    );
    let r3 = call_registry(&mut mem, &spec, 121, owner, data3);
    assert!(!r3.success, "3rd active key must be rejected");

    // Consensus reader sees both keys and pqKeysRoot commits both in one leaf.
    let rec = read_candidate_record(c1, mem.sload_registry());
    let eff = rec.effective_keys_for_owner(1, Some(owner));
    assert_eq!(eff.len(), 2);
    let dual_leaf = ActiveKeyLeaf::from_effective_keys(c1, &eff).unwrap();
    let single_leaf = ActiveKeyLeaf::from_effective_keys(c1, &eff[..1]).unwrap();
    let dual_root = pq_keys_root(std::slice::from_ref(&dual_leaf)).unwrap();
    let single_root = pq_keys_root(&[single_leaf]).unwrap();
    assert_ne!(dual_root, single_root);
    let (r_inc, proof) = prove_inclusion(std::slice::from_ref(&dual_leaf), c1).unwrap();
    assert_eq!(r_inc, dual_root);
    assert!(verify_inclusion(dual_root, &dual_leaf, &proof));

    // v05_registry_keys loads both keys (2 * pk_len).
    let keys = registry_keys(&spec, &mem, &[c1, c2, c3], Role::Vote, 1).unwrap();
    assert_eq!(keys.get(&c1).unwrap().len(), k1_pk.len() * 2);

    let info = BlockInfo {
        hash: B256::repeat_byte(0xbb),
        round: 2,
        number: 902,
    };
    let sig_primary = sign_hybrid_vote(&spec, &c1_ec, &k1_sk, &info, 450);
    let sig_backup = sign_hybrid_vote(&spec, &c1_ec, &kbak_sk, &info, 450);

    // Primary key alone verifies for 1-of-1 committee.
    let qc_p = QuorumCert {
        proposed_block_info: info.clone(),
        signatures: vec![sig_primary.clone()],
        gap_number: 450,
    };
    assert!(verify_qc(&spec, Family::MlDsa, &keys, &qc_p, &[c1], 0.67).is_ok());

    // Backup key alone ALSO verifies in the same epoch.
    let qc_b = QuorumCert {
        proposed_block_info: info.clone(),
        signatures: vec![sig_backup.clone()],
        gap_number: 450,
    };
    assert!(verify_qc(&spec, Family::MlDsa, &keys, &qc_b, &[c1], 0.67).is_ok());

    // Duplicate-address QC check: 2 valid signatures from c1 (primary + backup) MUST count as only
    // 1 unique voter in a 3-node committee (threshold 0.67 -> requires 3 or 2; 0.60 -> requires 2).
    let qc_dup = QuorumCert {
        proposed_block_info: info.clone(),
        signatures: vec![sig_primary, sig_backup],
        gap_number: 450,
    };
    assert!(matches!(
        verify_qc(&spec, Family::MlDsa, &keys, &qc_dup, &[c1, c2, c3], 0.60),
        Err(V2Error::BelowThreshold {
            unique: 1,
            required: 2,
            masternodes: 3,
        })
    ));

    // Cold owner revokes backup key -> retired in slot 6, backup slot cleared.
    let nonce_rev = read_nonce(c1, mem.sload_registry());
    let d_rev_bak = framed_digest(
        "XDC-PQ-V06-REVOKE-BACKUP-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        c1,
        nonce_rev,
        bak_kh.as_slice(),
    )
    .unwrap();
    let rev_bak_data = encode_revoke_like(
        "revokeBackupCandidatePQ(address,uint16,bytes,bytes)",
        c1,
        SCHEME_MLDSA_65,
        &o_pk,
        &mldsa_sign(&o_sk, d_rev_bak.as_slice()),
    );
    let r_rev = call_registry(&mut mem, &spec, 130, owner, rev_bak_data);
    assert!(r_rev.success, "revokeBackupCandidatePQ failed");
    assert!(is_key_retired(bak_kh, mem.sload_registry()));
    assert!(read_candidate_backup_key(c1, mem.sload_registry()).is_none());
}

/// Cold-owner emergencyRotateCandidatePQ replaces a compromised hot key immediately
/// without setting CandidateRetired, rejects hot-key self-calls, retires old active/pending/backup
/// keys, and rejects nonce replay.
#[test]
fn cold_owner_emergency_rotate_replaces_key_without_retiring_candidate() {
    let (mut mem, spec) = setup_mem();
    let (_, owner) = ecdsa_key_and_addr(1);
    let (c_ec, cand) = ecdsa_key_and_addr(2);
    let (o_pk, o_sk) = mldsa_keypair(51);
    let (k1_pk, k1_sk) = mldsa_keypair(61);
    let (kbak_pk, kbak_sk) = mldsa_keypair(62);
    let (kemerg_pk, kemerg_sk) = mldsa_keypair(63);

    register_owner_on_chain(&mut mem, &spec, 100, owner, &o_pk, &o_sk);
    mem.set_0x88_owner(cand, owner);
    assert!(
        register_candidate_on_chain(
            &mut mem, &spec, 110, owner, &c_ec, cand, &k1_pk, &k1_sk, &o_pk, &o_sk,
        )
        .success
    );

    // Also attach a backup key so we verify emergency rotation retires it too.
    let n0 = read_nonce(cand, mem.sload_registry());
    let bak_kh = key_hash(SCHEME_MLDSA_65, &kbak_pk);
    let p_bak = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, bak_kh);
    let bak_data = encode_rotate_candidate_like(
        "registerBackupCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
        cand,
        SCHEME_MLDSA_65,
        &kbak_pk,
        &mldsa_sign(
            &kbak_sk,
            framed_digest(
                "XDC-PQ-V06-POP-BACKUP-CAND",
                spec.chain_id,
                PQ_REGISTRY_A1_ADDRESS,
                cand,
                n0,
                &p_bak,
            )
            .unwrap()
            .as_slice(),
        ),
        SCHEME_MLDSA_65,
        &o_pk,
        &mldsa_sign(
            &o_sk,
            framed_digest(
                "XDC-PQ-V06-REG-BACKUP-CAND",
                spec.chain_id,
                PQ_REGISTRY_A1_ADDRESS,
                cand,
                n0,
                &p_bak,
            )
            .unwrap()
            .as_slice(),
        ),
    );
    assert!(call_registry(&mut mem, &spec, 115, owner, bak_data).success);

    // 1. Hot key self-call to emergencyRotateCandidatePQ MUST be rejected.
    let n1 = read_nonce(cand, mem.sload_registry());
    let emerg_kh = key_hash(SCHEME_MLDSA_65, &kemerg_pk);
    let p_em = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, emerg_kh);
    let d_em_rot = framed_digest(
        "XDC-PQ-V06-EMERG-ROT-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        cand,
        n1,
        &p_em,
    )
    .unwrap();
    let d_em_pop = framed_digest(
        "XDC-PQ-V06-EMERG-POP-CAND",
        spec.chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        cand,
        n1,
        &p_em,
    )
    .unwrap();
    let hot_attempt = encode_rotate_candidate_like(
        "emergencyRotateCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
        cand,
        SCHEME_MLDSA_65,
        &kemerg_pk,
        &mldsa_sign(&kemerg_sk, d_em_pop.as_slice()),
        SCHEME_MLDSA_65,
        &k1_pk,
        &mldsa_sign(&k1_sk, d_em_rot.as_slice()),
    );
    let r_hot = call_registry(&mut mem, &spec, 120, owner, hot_attempt);
    assert!(
        !r_hot.success,
        "hot key must not invoke emergencyRotateCandidatePQ"
    );

    // 2. Cold owner executes emergencyRotateCandidatePQ at block 950 (currentEpoch = 1).
    let cold_call = encode_rotate_candidate_like(
        "emergencyRotateCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
        cand,
        SCHEME_MLDSA_65,
        &kemerg_pk,
        &mldsa_sign(&kemerg_sk, d_em_pop.as_slice()),
        SCHEME_MLDSA_65,
        &o_pk,
        &mldsa_sign(&o_sk, d_em_rot.as_slice()),
    );
    let r_cold = call_registry(&mut mem, &spec, 950, owner, cold_call.clone());
    assert!(
        r_cold.success,
        "cold owner emergencyRotateCandidatePQ failed"
    );

    // Old active & backup keys are retired; new key is immediately active at epoch 1; NOT retired.
    assert!(is_key_retired(
        key_hash(SCHEME_MLDSA_65, &k1_pk),
        mem.sload_registry()
    ));
    assert!(is_key_retired(bak_kh, mem.sload_registry()));
    let rec = read_candidate_record(cand, mem.sload_registry());
    assert!(
        !rec.retired,
        "emergency switch must not set CandidateRetired"
    );
    assert!(rec.pending.is_none());
    assert!(rec.backup.is_none());
    let eff = rec
        .effective_at(1)
        .expect("new key immediately active at currentEpoch()");
    assert_eq!(eff.key_hash, emerg_kh);
    assert_eq!(read_nonce(cand, mem.sload_registry()), n1 + 1);

    // 3. Replaying the exact same emergencyRotateCandidatePQ calldata MUST fail.
    let r_replay = call_registry(&mut mem, &spec, 951, owner, cold_call);
    assert!(
        !r_replay.success,
        "replayed emergencyRotateCandidatePQ must fail"
    );
}
