#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! leanSig `0x0017` in `PQRegistry` (devnet only): a candidate key registers through the
//! 3-signature `registerCandidatePQ` with a leaf-0 proof of possession verified by live `0x0101`
//! only with the leanSig-aware runtime and `pqLeanSigV06Block`. Without the row `0x0101` refuses
//! the id, so registration reverts; with the row a proof at any leaf but 0 reverts. Harness as in
//! `pq_registry_a1_evm.rs`.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use k256::ecdsa::SigningKey;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_consensus::v2::pq_registry_a1::{
    framed_digest, key_hash, pq_registry_a1_runtime_bytes, read_candidate_record, read_nonce,
    read_owner_pq_hash, PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
};
use xone_evm::{
    api::{run_tx, AccountView, ExecResult, State, StateDiff, TxInput},
    pq_leansig,
    spec::XdcBlock,
};

const VALIDATOR_0X88: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
]);
const SCHEME_MLDSA_65: u16 = 0x0002;
const SCHEME_LEANSIG: u16 = 0x0017;

// Read-only mock 0x88 runtime: PUSH1 4 CALLDATALOAD SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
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

fn encode_register_owner_or_voter(
    fn_sig: &str,
    scheme_id: u16,
    pk: &[u8],
    pop_sig: &[u8],
) -> Vec<u8> {
    let pk_enc = pad32(pk);
    let sig_enc = pad32(pop_sig);
    let mut out = Vec::new();
    out.extend_from_slice(&selector(fn_sig));
    out.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    // offset to pk = 96, offset to popSig = 96 + pk_enc.len()
    out.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96 + pk_enc.len()).to_be_bytes::<32>());
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&sig_enc);
    out
}

#[allow(clippy::too_many_arguments)] // mirrors Solidity RegisterCandidateArgs struct fields 1:1
fn encode_register_candidate(
    candidate: Address,
    cand_scheme: u16,
    cand_pk: &[u8],
    cand_pop_sig: &[u8],
    v: u8,
    r: B256,
    s: B256,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_pq_sig: &[u8],
) -> Vec<u8> {
    // registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))
    let sig = "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))";
    let cand_pk_enc = pad32(cand_pk);
    let cand_sig_enc = pad32(cand_pop_sig);
    let owner_pk_enc = pad32(owner_pk);
    let owner_sig_enc = pad32(owner_pq_sig);

    let head_len = 10 * 32;
    let off_cand_pk = head_len;
    let off_cand_sig = off_cand_pk + cand_pk_enc.len();
    let off_owner_pk = off_cand_sig + cand_sig_enc.len();
    let off_owner_sig = off_owner_pk + owner_pk_enc.len();

    let mut out = Vec::new();
    out.extend_from_slice(&selector(sig));
    // outer tuple offset = 32
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    // struct head (10 slots)
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&U256::from(cand_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_cand_pk).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_cand_sig).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(v).to_be_bytes::<32>());
    out.extend_from_slice(r.as_slice());
    out.extend_from_slice(s.as_slice());
    out.extend_from_slice(&U256::from(owner_scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_owner_pk).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(off_owner_sig).to_be_bytes::<32>());
    // struct tail
    out.extend_from_slice(&cand_pk_enc);
    out.extend_from_slice(&cand_sig_enc);
    out.extend_from_slice(&owner_pk_enc);
    out.extend_from_slice(&owner_sig_enc);
    out
}

fn address_from_signing_key(sk: &SigningKey) -> Address {
    let vk = sk.verifying_key();
    let encoded = vk.to_encoded_point(false);
    let h = keccak256(&encoded.as_bytes()[1..]);
    Address::from_slice(&h[12..])
}

fn ecdsa_sign_prehash(sk: &SigningKey, digest: B256) -> (u8, B256, B256) {
    let Ok((sig, recid)) = sk.sign_prehash_recoverable(digest.as_slice()) else {
        panic!("secp256k1 recoverable sign must succeed");
    };
    let bytes = sig.to_bytes();
    let r = B256::from_slice(&bytes[..32]);
    let s = B256::from_slice(&bytes[32..64]);
    let v = 27u8.saturating_add(recid.to_byte());
    (v, r, s)
}

fn mldsa65_keypair(seed_byte: u8) -> (Vec<u8>, ml_dsa_65::PrivateKey) {
    let seed = [seed_byte; 32];
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    (pk.into_bytes().to_vec(), sk)
}

fn mldsa65_sign(sk: &ml_dsa_65::PrivateKey, digest: B256) -> Vec<u8> {
    let Ok(sig) = sk.try_sign_with_seed(&[0u8; 32], digest.as_slice(), &[]) else {
        panic!("ML-DSA-65 deterministic sign must succeed");
    };
    sig.to_vec()
}

fn exec_tx(
    mem: &mut Mem,
    block_number: u64,
    caller: Address,
    data: Vec<u8>,
    leansig: bool,
) -> (ExecResult, StateDiff) {
    let spec = Network::Devnet.spec();
    let Ok(mut rules) = xone_evm::spec::rules(&spec, block_number) else {
        panic!("devnet rules must build");
    };
    rules.pq_verify = true;
    rules.pq_verify_extended = true;
    rules.pq_leansig_v06 = leansig;
    rules.fee_to_owner = false;
    let block = XdcBlock {
        number: block_number,
        timestamp: 1_700_000_000 + block_number,
        gas_limit: 30_000_000,
        beneficiary: Address::repeat_byte(0xfe),
        base_fee: Some(1_000_000_000),
        ..Default::default()
    };
    let nonce = mem.accounts.get(&caller).map_or(0, |a| a.nonce);
    let tx = TxInput {
        caller,
        to: Some(PQ_REGISTRY_A1_ADDRESS),
        nonce,
        gas_limit: 10_000_000,
        gas_price: 1_000_000_000,
        data: Bytes::from(data),
        ..Default::default()
    };
    let res = match run_tx(&mut *mem, &spec, rules, &block, None, [], &tx) {
        Ok(r) => r,
        Err(e) => panic!("EVM execution faulted: {e:?}"),
    };
    if res.0.success {
        mem.apply_diff(&res.1);
    }
    res
}

fn setup_state(runtime: &[u8]) -> (Mem, u64) {
    let spec = Network::Devnet.spec();
    let mut mem = Mem::default();
    mem.deploy(PQ_REGISTRY_A1_ADDRESS, runtime);
    mem.deploy(VALIDATOR_0X88, &MOCK_0X88_CODE);
    // Slot 0 config: epochLen=900, gapLen=450, freezeBlock=10000, deadline1Block=5000
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(10_000u64) << 128)
        | (U256::from(5_000u64) << 192);
    mem.set_slot(PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG), cfg);
    (mem, spec.chain_id)
}

fn leansig_runtime() -> Vec<u8> {
    alloy_primitives::hex::decode(
        include_str!("../contracts/PQRegistry.leansig.bin-runtime").trim(),
    )
    .expect("leanSig runtime hex")
}

struct Setup {
    mem: Mem,
    chain_id: u64,
    relayer: Address,
    candidate: Address,
    cand_ecdsa: SigningKey,
    owner_pk: Vec<u8>,
    owner_sk: ml_dsa_65::PrivateKey,
}

/// A registry with `runtime`, a registered ML-DSA-65 owner and a 0x88 candidate of that owner.
fn setup(runtime: &[u8]) -> Setup {
    let (mut mem, chain_id) = setup_state(runtime);
    let (owner, relayer) = (Address::repeat_byte(0x11), Address::repeat_byte(0x33));
    let cand_ecdsa = SigningKey::from_slice(&[0x44u8; 32]).expect("secp256k1 key");
    let candidate = address_from_signing_key(&cand_ecdsa);
    mem.fund(owner);
    mem.fund(relayer);
    mem.set_slot(
        VALIDATOR_0X88,
        U256::from_be_bytes(candidate.into_word().0),
        U256::from_be_bytes(owner.into_word().0),
    );
    let (owner_pk, owner_sk) = mldsa65_keypair(0x01);
    let owner_kh = key_hash(SCHEME_MLDSA_65, &owner_pk);
    let d = framed_digest(
        "XDC-PQ-V05-REG-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        0,
        &abi_encode_scheme_and_kh(SCHEME_MLDSA_65, owner_kh),
    )
    .expect("owner digest");
    let call = encode_register_owner_or_voter(
        "registerOwnerPQ(uint16,bytes,bytes)",
        SCHEME_MLDSA_65,
        &owner_pk,
        &mldsa65_sign(&owner_sk, d),
    );
    assert!(exec_tx(&mut mem, 100, owner, call, false).0.success);
    assert_eq!(
        read_owner_pq_hash(owner, mem.sload_registry()),
        Some(owner_kh)
    );
    Setup {
        mem,
        chain_id,
        relayer,
        candidate,
        cand_ecdsa,
        owner_pk,
        owner_sk,
    }
}

/// `registerCandidatePQ` of a leanSig key whose proof of possession is signed at `pop_leaf`.
fn register_leansig(
    s: &mut Setup,
    key: &mut pq_leansig::SigningKey,
    pop_leaf: u32,
    leansig: bool,
) -> bool {
    let pk = key.public_key();
    let payload = abi_encode_scheme_and_kh(SCHEME_LEANSIG, key_hash(SCHEME_LEANSIG, &pk));
    let digest = |tag: &str| {
        framed_digest(
            tag,
            s.chain_id,
            PQ_REGISTRY_A1_ADDRESS,
            s.candidate,
            0,
            &payload,
        )
        .expect("digest")
    };
    let (v, r, sig_s) = ecdsa_sign_prehash(&s.cand_ecdsa, digest("XDC-PQ-V05-REG-CAND-ECDSA"));
    let pop = key
        .sign(pop_leaf, &digest("XDC-PQ-V05-REG-CAND-POP").0)
        .expect("leanSig proof of possession");
    let consent = mldsa65_sign(&s.owner_sk, digest("XDC-PQ-V05-REG-CAND-OWNER"));
    let call = encode_register_candidate(
        s.candidate,
        SCHEME_LEANSIG,
        &pk,
        &pop,
        v,
        r,
        sig_s,
        SCHEME_MLDSA_65,
        &s.owner_pk,
        &consent,
    );
    exec_tx(&mut s.mem, 500, s.relayer, call, leansig).0.success
}

#[test]
fn a_leansig_candidate_key_registers_only_from_the_row_and_only_at_leaf_0() {
    let current = pq_registry_a1_runtime_bytes().expect("current runtime");
    let leansig = leansig_runtime();
    assert_ne!(keccak256(&current), keccak256(&leansig));
    let mut key = pq_leansig::SigningKey::from_seed([0x17; 32], 0, 1_000).expect("key");

    // no row (5051 and 5150 today): 0x0101 refuses 0x0017, so registration reverts
    for runtime in [&current, &leansig] {
        let mut s = setup(runtime);
        assert!(!register_leansig(&mut s, &mut key, 0, false));
        assert_eq!(read_nonce(s.candidate, s.mem.sload_registry()), 0);
    }

    // the row and the leanSig runtime: a proof at leaf 1 reverts (BadPopLeaf), leaf 0 registers
    let mut s = setup(&leansig);
    assert!(!register_leansig(&mut s, &mut key, 1, true));
    assert!(register_leansig(&mut s, &mut key, 0, true));
    let rec = read_candidate_record(s.candidate, s.mem.sload_registry());
    let active = rec.active.expect("active candidate key");
    assert_eq!(active.scheme_id, SCHEME_LEANSIG);
    assert_eq!(active.public_key, key.public_key());
    assert_eq!(active.public_key.len(), pq_leansig::PUBLIC_KEY_LEN);

    // the runtime without the leaf check would take a proof at leaf 2: why the row installs it
    let mut s = setup(&current);
    assert!(register_leansig(&mut s, &mut key, 2, true));
}

/// `rotateCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))`
fn encode_rotate_candidate(
    candidate: Address,
    new: (u16, &[u8], &[u8]),
    auth: (u16, &[u8], &[u8]),
) -> Vec<u8> {
    let (a, b, c, d) = (pad32(new.1), pad32(new.2), pad32(auth.1), pad32(auth.2));
    let head = 7 * 32;
    let mut out = Vec::new();
    out.extend_from_slice(&selector(
        "rotateCandidatePQ((address,uint16,bytes,bytes,uint16,bytes,bytes))",
    ));
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&U256::from(new.0).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head + a.len()).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(auth.0).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head + a.len() + b.len()).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head + a.len() + b.len() + c.len()).to_be_bytes::<32>());
    for p in [a, b, c, d] {
        out.extend_from_slice(&p);
    }
    out
}

/// Candidate self-rotation signed by `auth` (the current candidate key); returns success.
fn self_rotate(
    s: &mut Setup,
    new: (u16, &[u8], Vec<u8>),
    new_pop: impl Fn(B256) -> Vec<u8>,
    auth_pk: &[u8],
    auth_sk: &ml_dsa_65::PrivateKey,
) -> bool {
    let nonce = read_nonce(s.candidate, s.mem.sload_registry());
    let payload = abi_encode_scheme_and_kh(new.0, key_hash(new.0, new.1));
    let d = |tag: &str| {
        framed_digest(
            tag,
            s.chain_id,
            PQ_REGISTRY_A1_ADDRESS,
            s.candidate,
            nonce,
            &payload,
        )
        .expect("digest")
    };
    let auth_sig = mldsa65_sign(auth_sk, d("XDC-PQ-V05-ROT-CAND"));
    let pop = new_pop(d("XDC-PQ-V05-POP-CAND"));
    let call = encode_rotate_candidate(
        s.candidate,
        (new.0, new.1, &pop),
        (SCHEME_MLDSA_65, auth_pk, &auth_sig),
    );
    let r = exec_tx(&mut s.mem, 500, s.relayer, call, true).0;
    println!(
        "rotate scheme {:#x}: success {} gas {} exec {} state {}",
        new.0, r.success, r.gas_used, r.execution_gas, r.state_gas
    );
    r.success
}

/// G5 abort: a leanSig self-rotation, then an ML-DSA self-rotation in the same window must
/// replace the pending leanSig key (the registry retires it).
#[test]
fn an_mldsa_self_rotation_replaces_a_pending_leansig_key_in_the_same_window() {
    for f in ["PQRegistry.v06", "PQRegistry.leansig"] {
        let path = format!("{}/contracts/{f}.bin-runtime", env!("CARGO_MANIFEST_DIR"));
        let rt =
            alloy_primitives::hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap();
        println!("runtime {f}");
        abort_replaces_pending(&rt);
    }
}

fn abort_replaces_pending(leansig: &[u8]) {
    let mut s = setup(leansig);
    // ML-DSA candidate registration
    let (cpk, csk) = mldsa65_keypair(0x21);
    let payload = abi_encode_scheme_and_kh(SCHEME_MLDSA_65, key_hash(SCHEME_MLDSA_65, &cpk));
    let d = |tag: &str| {
        framed_digest(
            tag,
            s.chain_id,
            PQ_REGISTRY_A1_ADDRESS,
            s.candidate,
            0,
            &payload,
        )
        .expect("digest")
    };
    let (v, r, sg) = ecdsa_sign_prehash(&s.cand_ecdsa, d("XDC-PQ-V05-REG-CAND-ECDSA"));
    let call = encode_register_candidate(
        s.candidate,
        SCHEME_MLDSA_65,
        &cpk,
        &mldsa65_sign(&csk, d("XDC-PQ-V05-REG-CAND-POP")),
        v,
        r,
        sg,
        SCHEME_MLDSA_65,
        &s.owner_pk,
        &mldsa65_sign(&s.owner_sk, d("XDC-PQ-V05-REG-CAND-OWNER")),
    );
    assert!(exec_tx(&mut s.mem, 500, s.relayer, call, true).0.success);

    // leanSig self-rotation signed by the ML-DSA candidate key
    let mut lkey = pq_leansig::SigningKey::from_seed([0x17; 32], 0, 1_000).expect("key");
    let lpk = lkey.public_key();
    let lkey_cell = std::cell::RefCell::new(&mut lkey);
    assert!(self_rotate(
        &mut s,
        (SCHEME_LEANSIG, &lpk, vec![]),
        |dg| lkey_cell.borrow_mut().sign(0, &dg.0).expect("pop"),
        &cpk,
        &csk
    ));
    let pend = read_candidate_record(s.candidate, s.mem.sload_registry())
        .pending
        .expect("pending");
    assert_eq!(pend.scheme_id, SCHEME_LEANSIG);

    // abort: fresh ML-DSA key, same window
    let (npk, nsk) = mldsa65_keypair(0x22);
    let ok = self_rotate(
        &mut s,
        (SCHEME_MLDSA_65, &npk, vec![]),
        |dg| mldsa65_sign(&nsk, dg),
        &cpk,
        &csk,
    );
    let pend = read_candidate_record(s.candidate, s.mem.sload_registry())
        .pending
        .expect("pending");
    assert!(ok, "abort tx reverted");
    assert_eq!(
        pend.scheme_id, SCHEME_MLDSA_65,
        "pending key stayed leanSig"
    );
}

/// A seat that holds only a leanSig key rotates to another leanSig key. The registry takes
/// the current effective candidate key as the authority (self-rotation): the signature is at the
/// last leaf of the current key's range, a leaf no consensus message uses, and the deployed
/// registry code needs no change. A third key is refused, the same call again is refused (SameKey),
/// and the next key proves possession at leaf 0 only.
#[test]
fn a_leansig_self_rotation_is_signed_by_the_current_leansig_key_at_its_last_leaf() {
    for f in ["PQRegistry.v06", "PQRegistry.leansig"] {
        let path = format!("{}/contracts/{f}.bin-runtime", env!("CARGO_MANIFEST_DIR"));
        let rt =
            alloy_primitives::hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap();
        println!("runtime {f}");
        let mut s = setup(&rt);
        let last = 1_000u32;
        let mut a = pq_leansig::SigningKey::from_seed([0x17; 32], 0, last).expect("key");
        assert!(register_leansig(&mut s, &mut a, 0, true));
        let (mut b, mut c) = (
            pq_leansig::SigningKey::from_seed([0x18; 32], 0, last).expect("next key"),
            pq_leansig::SigningKey::from_seed([0x19; 32], 0, last).expect("third key"),
        );
        let (apk, bpk) = (a.public_key(), b.public_key());
        let rotate_at = |blk: u64,
                         s: &mut Setup,
                         auth: (&[u8], &mut pq_leansig::SigningKey, u32),
                         new: (&[u8], &mut pq_leansig::SigningKey, u32)| {
            let nonce = read_nonce(s.candidate, s.mem.sload_registry());
            let payload = abi_encode_scheme_and_kh(SCHEME_LEANSIG, key_hash(SCHEME_LEANSIG, new.0));
            let d = |tag: &str| {
                framed_digest(
                    tag,
                    s.chain_id,
                    PQ_REGISTRY_A1_ADDRESS,
                    s.candidate,
                    nonce,
                    &payload,
                )
                .expect("digest")
            };
            let auth_sig = auth
                .1
                .sign(auth.2, &d("XDC-PQ-V05-ROT-CAND").0)
                .expect("auth");
            let pop = new.1.sign(new.2, &d("XDC-PQ-V05-POP-CAND").0).expect("pop");
            let call = encode_rotate_candidate(
                s.candidate,
                (SCHEME_LEANSIG, new.0, &pop),
                (SCHEME_LEANSIG, auth.0, &auth_sig),
            );
            let r = exec_tx(&mut s.mem, blk, s.relayer, call, true).0;
            println!("leanSig rotate: success {} gas {}", r.success, r.gas_used);
            r.success
        };
        let rotate = |s: &mut Setup,
                      auth: (&[u8], &mut pq_leansig::SigningKey, u32),
                      new: (&[u8], &mut pq_leansig::SigningKey, u32)| {
            rotate_at(500, s, auth, new)
        };
        // a key that is not the effective one cannot authorise it
        let cpk = c.public_key();
        assert!(!rotate(&mut s, (&cpk, &mut c, last), (&bpk, &mut b, 0)));
        // the next key's proof of possession must be leaf 0 (BadPopLeaf): only the leanSig runtime
        // checks it (the v06 runtime is the one before the row; see the first test)
        if f == "PQRegistry.leansig" {
            assert!(!rotate(&mut s, (&apk, &mut a, last), (&bpk, &mut b, 1)));
        }
        assert!(read_candidate_record(s.candidate, s.mem.sload_registry())
            .pending
            .is_none());
        // the current key at its last leaf: accepted, the next key is pending
        let nonce0 = read_nonce(s.candidate, s.mem.sload_registry());
        assert!(rotate(&mut s, (&apk, &mut a, last), (&bpk, &mut b, 0)));
        let rec = read_candidate_record(s.candidate, s.mem.sload_registry());
        let pend = rec.pending.expect("pending next key");
        assert_eq!(pend.scheme_id, SCHEME_LEANSIG);
        assert_eq!(pend.public_key, bpk);
        assert_eq!(rec.active.expect("active").public_key, apk);
        // the same rotation again reverts (SameKey); the nonce did not move
        assert_eq!(read_nonce(s.candidate, s.mem.sload_registry()), nonce0);
        assert!(!rotate(&mut s, (&apk, &mut a, last), (&bpk, &mut b, 0)));

        // no undo, no cancel (Anil, 28 Dec): a landed rotation is replaced by another key. Same
        // window: the current key rotates again to a fresh key, the pending one is retired.
        let mut d = pq_leansig::SigningKey::from_seed([0x1a; 32], 0, last).expect("fresh key");
        let dpk = d.public_key();
        assert!(rotate(&mut s, (&apk, &mut a, last), (&dpk, &mut d, 0)));
        let pend = read_candidate_record(s.candidate, s.mem.sload_registry())
            .pending
            .expect("pending");
        assert_eq!(pend.public_key, dpk);
        assert!(
            !rotate(&mut s, (&apk, &mut a, last), (&bpk, &mut b, 0)),
            "B is retired"
        );
        // Later window: the pending key is the effective one by then; it rotates to another fresh
        // key at its own last leaf and that is accepted.
        let mut e = pq_leansig::SigningKey::from_seed([0x1b; 32], 0, last).expect("fresh key");
        let epk = e.public_key();
        assert!(rotate_at(
            5_000,
            &mut s,
            (&dpk, &mut d, last),
            (&epk, &mut e, 0)
        ));
        let rec = read_candidate_record(s.candidate, s.mem.sload_registry());
        assert_eq!(rec.pending.expect("pending").public_key, epk);
        assert_eq!(rec.active.expect("active").public_key, dpk);
    }
}
