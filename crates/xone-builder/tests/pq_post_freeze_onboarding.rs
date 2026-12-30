#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: panics report assertion failures"
)]
//! Post-freeze Type `0x06` PQ frame-account deploy & relay path for newcomer
//! validator onboarding (`PQRegistry.onboardPQNewcomer` + `PQOwnerVault.vaultProposePQ`) and
//! `PQRegistry` (`0x009b`) slot 0 sync for both QNet 5051 (slot 0 already set) and Chain 5150
//! (slot 0 unset at genesis).

mod common;

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use std::{collections::BTreeMap, sync::Arc};
use xone_builder::txpool::{frame::PrefixSimulator, special::Authority, Config, Pool, PoolTx};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::{
    chain::{BlockReader, HeaderView, SignTx},
    v2::pq_registry_a1::{
        self as a1, PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG, SLOT_OWNER_PQ_HASH, SLOT_VAULT,
    },
    verify::Body,
};
use xone_evm::basefee::base_fee_for_block;
use xone_evm::frame::{Frame, Mode};
use xone_evm::pq_frame_account::{
    build_signed_pq_frame_tx, derive_pq_frame_account_address, pq_key_hash, PqFrameTxRequest,
    CREATE2_DEPLOYER_ADDRESS, DEFAULT_DEPLOY_EXEC_GAS, DEFAULT_DEPLOY_STATE_GAS,
    DEFAULT_PROOF_EXEC_GAS, DEFAULT_VERIFY_EXEC_GAS, PQ_FRAME_VERIFIER_ADDRESS,
};
use xone_executor::{
    execute_unsealed,
    frame_sim::{simulate_prefix, DynView, SimHead},
    pq_registry_upgrade_code, Env,
};
use xone_primitives::{Header, WideBalance};
use xone_state::{testkit::MemState, Account, StateRead};

const GAS_LIMIT: u64 = 50_000_000;
const ML_DSA_65_SCHEME: u16 = 0x0002;
const ML_DSA_65_SIG_LEN: usize = 3_309;
const VALIDATOR_0X88: Address = address!("0000000000000000000000000000000000000088");

/// Minimal 0x88 mock: records `propose(address)` calls and returns 0 for `getCandidateOwner`
/// and `getCandidatesByOwner` so `PQRegistry.onboardPQNewcomer` treats newcomers as non-legacy.
/// On `propose(address)` (selector `0x01267951`): stores caller in slot 0, callvalue in slot 1,
/// candidate in slot 2, and returns. On any other call (legacy lookups): returns 64 zero bytes.
fn mock_0x88_code() -> Bytes {
    // Selector of propose(address): keccak256("propose(address)")[..4] = 0x01267951
    // Bytecode:
    //   00: PUSH1 0x00 CALLDATALOAD PUSH1 0xe0 SHR  (selector)
    //   06: PUSH4 0x01267951 EQ PUSH1 0x16 JUMPI
    //   0f: PUSH1 0x40 PUSH1 0x00 RETURN            (return 64 zero bytes for lookups)
    //   16: JUMPDEST
    //   17: CALLER PUSH1 0x00 SSTORE
    //   1b: CALLVALUE PUSH1 0x01 SSTORE
    //   1f: PUSH1 0x04 CALLDATALOAD PUSH1 0x02 SSTORE
    //   25: STOP
    Bytes::from(vec![
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, // selector
        0x63, 0x01, 0x26, 0x79, 0x51, 0x14, 0x60, 0x14, 0x57, // if == propose -> 0x14
        0x60, 0x40, 0x60, 0x00, 0xf3, // return 64 zero bytes
        0x5b, // 0x14: JUMPDEST
        0x33, 0x60, 0x00, 0x55, // slot 0 = caller (vault)
        0x34, 0x60, 0x01, 0x55, // slot 1 = msg.value (stake)
        0x60, 0x04, 0x35, 0x60, 0x02, 0x55, // slot 2 = candidate
        0x00, // STOP
    ])
}

#[derive(Clone)]
struct TestEnv {
    spec: ChainSpec,
    codes: BTreeMap<B256, Bytes>,
}

impl BlockReader for TestEnv {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for TestEnv {
    fn hash_of(&self, _: u64) -> Result<Option<B256>, xone_executor::ReadError> {
        Ok(None)
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Result<Option<Bytes>, xone_executor::ReadError> {
        Ok(self.codes.get(&h).cloned())
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

impl PrefixSimulator for TestEnv {
    fn simulate(
        &self,
        state: &dyn StateRead,
        head: &SimHead,
        f: &xone_evm::frame::FrameTx,
        len: usize,
        deploy: Option<usize>,
    ) -> Result<(), String> {
        simulate_prefix(&self.spec, &DynView(state), self, head, f, len, deploy)
    }
}

fn post_freeze_spec(
    chain_id: u64,
    epoch: u64,
    gap: u64,
    stage3: u64,
    onboarding_block: u64,
) -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    for f in [
        &mut s.eip1559,
        &mut s.berlin,
        &mut s.london,
        &mut s.shanghai,
        &mut s.cancun,
        &mut s.prague,
    ] {
        *f = ForkBlock::At(0);
    }
    s.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
        "bogotaTime".to_string(),
        serde_json::Value::from(0u64),
    )]));
    s.chain_id = chain_id;
    s.xdpos.epoch = epoch;
    s.xdpos.gap = gap;
    s.xdpos.v2 = None;
    s.pq_verify_block = ForkBlock::At(1);
    s.pq_verify_extended_block = ForkBlock::At(1);
    s.pq_v05_stage1_block = ForkBlock::At(1);
    s.pq_v05_stage2_block = ForkBlock::At(2);
    s.pq_v05_stage3_block = ForkBlock::At(stage3);
    s.pq_v05_stage4_block = ForkBlock::At(stage3 + 1);
    s.restricted_ecrecover = ForkBlock::At(stage3);
    s.pq_ecdsa_freeze_block = ForkBlock::At(stage3);
    s.pq_frame_ecdsa_freeze_block = ForkBlock::At(stage3);
    s.pq_post_freeze_onboarding_block = ForkBlock::At(onboarding_block);
    s
}

fn header(spec: &ChainSpec, number: u64, parent_hash: B256) -> Header {
    Header {
        parent_hash,
        number,
        gas_limit: GAS_LIMIT,
        timestamp: 1_765_200_000 + number * 2,
        base_fee: base_fee_for_block(spec, number).map(U256::from),
        ..Default::default()
    }
}

fn apply_diff(st: &mut MemState, env: &mut TestEnv, out: &xone_executor::BlockOutcome) {
    for (h, c) in &out.codes {
        env.codes.insert(*h, c.clone());
    }
    for (a, acc) in &out.diff.accounts {
        match acc {
            Some(acc) => {
                st.accounts.insert(*a, acc.clone());
            }
            None => {
                st.accounts.remove(a);
            }
        }
    }
    for ((a, k), v) in &out.diff.storage {
        st.slots.insert((*a, *k), *v);
    }
}

fn mldsa_keypair(seed_byte: u8) -> (Vec<u8>, ml_dsa_65::PrivateKey) {
    let seed = [seed_byte; 32];
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    (pk.into_bytes().to_vec(), sk)
}

fn mldsa_sign(sk: &ml_dsa_65::PrivateKey, msg: &[u8]) -> Vec<u8> {
    sk.try_sign_with_seed(&[0u8; 32], msg, &[])
        .expect("ml-dsa-65 sign")
        .to_vec()
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

fn abi_pad_bytes(data: &[u8]) -> Vec<u8> {
    let padded = data.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(32 + padded);
    out.extend_from_slice(&abi_word_u64(u64::try_from(data.len()).unwrap()));
    out.extend_from_slice(data);
    out.resize(32 + padded, 0u8);
    out
}

#[allow(
    clippy::too_many_arguments,
    reason = "one argument per ABI field of onboardPQNewcomer"
)]
fn encode_onboard_newcomer(
    owner: Address,
    candidate: Address,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_pop_sig: &[u8],
    cand_scheme: u16,
    cand_pk: &[u8],
    cand_pop_sig: &[u8],
) -> Vec<u8> {
    let parts = [
        abi_pad_bytes(owner_pk),
        abi_pad_bytes(owner_pop_sig),
        abi_pad_bytes(cand_pk),
        abi_pad_bytes(cand_pop_sig),
    ];
    let mut offs = [0u64; 4];
    let mut cur = 8 * 32u64;
    for (i, p) in parts.iter().enumerate() {
        offs[i] = cur;
        cur += u64::try_from(p.len()).unwrap();
    }
    let sel =
        &keccak256("onboardPQNewcomer((address,address,uint16,bytes,bytes,uint16,bytes,bytes))")
            [..4];
    let mut out = Vec::new();
    out.extend_from_slice(sel);
    out.extend_from_slice(&abi_word_u64(32));
    out.extend_from_slice(owner.into_word().as_slice());
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&abi_word_u64(u64::from(owner_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[0]));
    out.extend_from_slice(&abi_word_u64(offs[1]));
    out.extend_from_slice(&abi_word_u64(u64::from(cand_scheme)));
    out.extend_from_slice(&abi_word_u64(offs[2]));
    out.extend_from_slice(&abi_word_u64(offs[3]));
    for p in &parts {
        out.extend_from_slice(p);
    }
    out
}

fn encode_vault_propose(scheme: u16, pk: &[u8], candidate: Address, sig: &[u8]) -> Vec<u8> {
    let pk_enc = abi_pad_bytes(pk);
    let sel = &keccak256("vaultProposePQ(uint16,bytes,address,bytes)")[..4];
    let mut out = Vec::new();
    out.extend_from_slice(sel);
    out.extend_from_slice(&abi_word_u64(u64::from(scheme)));
    out.extend_from_slice(&abi_word_u64(128));
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend_from_slice(&abi_word_u64(128 + u64::try_from(pk_enc.len()).unwrap()));
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&abi_pad_bytes(sig));
    out
}

fn vault_propose_digest(
    chain_id: u64,
    vault: Address,
    vault_nonce: u64,
    candidate: Address,
    stake: U256,
) -> B256 {
    let mut op_args = Vec::with_capacity(64);
    op_args.extend_from_slice(candidate.into_word().as_slice());
    op_args.extend_from_slice(&stake.to_be_bytes::<32>());

    let op_args_enc = abi_pad_bytes(&op_args);
    let mut stmt = Vec::new();
    stmt.extend_from_slice(&abi_word_u64(vault_nonce));
    stmt.extend_from_slice(&abi_word_u64(96)); // offset of bytes opArgs
    stmt.extend_from_slice(Address::ZERO.into_word().as_slice()); // sweepTo = address(0)
    stmt.extend_from_slice(&op_args_enc);

    let tag = b"XDC-PQ-V05-VAULT-PROPOSE";
    let mut pre = Vec::new();
    pre.push(u8::try_from(tag.len()).unwrap());
    pre.extend_from_slice(tag);
    pre.extend_from_slice(&chain_id.to_be_bytes());
    pre.extend_from_slice(vault.as_slice());
    pre.extend_from_slice(&stmt);
    keccak256(&pre)
}

fn setup_world(
    spec: &ChainSpec,
    initial_slot0: Option<U256>,
    funded: &[(Address, U256)],
) -> (MemState, TestEnv) {
    let mut st = MemState::default();
    let mut env = TestEnv {
        spec: spec.clone(),
        codes: BTreeMap::new(),
    };
    let reg_code = pq_registry_upgrade_code().expect("PQRegistry bytecode");
    let reg_hash = keccak256(&reg_code);
    env.codes.insert(reg_hash, reg_code);
    st.accounts.insert(
        PQ_REGISTRY_A1_ADDRESS,
        Account {
            nonce: 1,
            balance: WideBalance::default(),
            storage_root: B256::ZERO,
            code_hash: reg_hash,
        },
    );
    if let Some(slot0) = initial_slot0 {
        st.slots.insert(
            (PQ_REGISTRY_A1_ADDRESS, B256::from(U256::from(SLOT_CONFIG))),
            slot0,
        );
    }

    let val_code = mock_0x88_code();
    let val_hash = keccak256(&val_code);
    env.codes.insert(val_hash, val_code);
    st.accounts.insert(
        VALIDATOR_0X88,
        Account {
            nonce: 1,
            balance: WideBalance::default(),
            storage_root: B256::ZERO,
            code_hash: val_hash,
        },
    );

    for (addr, bal) in funded {
        st.accounts.insert(*addr, common::account(0, *bal, &[]));
    }
    st.root = Some(B256::ZERO);
    (st, env)
}

/// Runs the full post-freeze newcomer onboarding journey:
/// 1. Executes the `pqPostFreezeOnboardingBlock` fork block.
/// 2. Submits Type `0x06` tx 1 (DEPLOY + PROOF + VERIFY + SENDER `onboardPQNewcomer`) through
///    both `Pool` (mempool admission + prefix simulation) and `execute_unsealed` (block execution).
/// 3. Submits Type `0x06` tx 2 (PROOF + VERIFY + SENDER `vaultProposePQ` with 10M XDC) through
///    both `Pool` and `execute_unsealed`.
/// 4. Verifies `PQRegistry` storage, deployed `PQOwnerVault`, and `0x88.propose` call with stake.
fn run_full_post_freeze_journey(
    chain_id: u64,
    epoch: u64,
    gap: u64,
    stage3: u64,
    onboarding_block: u64,
    initial_slot0: Option<U256>,
    expected_slot0: U256,
) {
    let spec = post_freeze_spec(chain_id, epoch, gap, stage3, onboarding_block);
    let (frame_pk, frame_sk) = mldsa_keypair(0x11);
    let (owner_pk, owner_sk) = mldsa_keypair(0x22);
    let (cand_pk, cand_sk) = mldsa_keypair(0x33);

    let frame_kh = pq_key_hash(ML_DSA_65_SCHEME, &frame_pk);
    let frame_sender = derive_pq_frame_account_address(frame_kh, B256::ZERO);
    let owner_addr = address!("4dd30000000000000000000000000000000091d1");
    let cand_addr = address!("0ccebc30ca76431c18d2e3f80c89b50f179f557f");
    let stake = U256::from(10_000_000u64) * U256::from(10u64).pow(U256::from(18));
    let fund = U256::from(20_000_000u64) * U256::from(10u64).pow(U256::from(18));

    let (mut st, mut env) = setup_world(&spec, initial_slot0, &[(frame_sender, fund)]);

    // Block before onboarding_block: neither CREATE2 deployer nor PQ_FRAME_VERIFIER exists yet.
    let parent = header(&spec, onboarding_block - 1, B256::ZERO);
    assert!(st.account(CREATE2_DEPLOYER_ADDRESS).is_none());
    assert!(st.account(PQ_FRAME_VERIFIER_ADDRESS).is_none());

    // Execute onboarding_block (empty body): installs 0x4e59...956c, 0x009c, and syncs 0x009b slot 0.
    let fork_hdr = header(&spec, onboarding_block, parent.hash());
    let fork_out = execute_unsealed(
        &spec,
        &st,
        &fork_hdr,
        Address::ZERO,
        &Body::default(),
        &parent,
        &env,
    )
    .expect("onboarding fork block executes");
    apply_diff(&mut st, &mut env, &fork_out);

    assert!(st.account(CREATE2_DEPLOYER_ADDRESS).is_some());
    assert!(st.account(PQ_FRAME_VERIFIER_ADDRESS).is_some());
    assert_eq!(
        st.storage(PQ_REGISTRY_A1_ADDRESS, B256::from(U256::from(SLOT_CONFIG))),
        expected_slot0,
        "PQRegistry slot 0 mismatch on chain {chain_id}"
    );

    // Build Pool with real PrefixSimulator at fork_hdr (post-Stage 3/4).
    let mut pool = Pool::new(
        spec.clone(),
        &Config::default(),
        Authority::Syncing,
        fork_hdr.number,
        GAS_LIMIT,
    )
    .unwrap();
    pool.set_prefix_simulator(Arc::new(env.clone()));
    pool.reset(&st, fork_hdr.timestamp, fork_hdr.number, GAS_LIMIT)
        .unwrap();

    // --- Tx 1: self-deploy PQ frame account + call PQRegistry.onboardPQNewcomer ---
    let owner_kh = a1::key_hash(ML_DSA_65_SCHEME, &owner_pk);
    let cand_kh = a1::key_hash(ML_DSA_65_SCHEME, &cand_pk);
    let mut op_payload = Vec::with_capacity(5 * 32);
    op_payload.extend_from_slice(owner_addr.into_word().as_slice());
    op_payload.extend_from_slice(&abi_word_u64(u64::from(ML_DSA_65_SCHEME)));
    op_payload.extend_from_slice(owner_kh.as_slice());
    op_payload.extend_from_slice(&abi_word_u64(u64::from(ML_DSA_65_SCHEME)));
    op_payload.extend_from_slice(cand_kh.as_slice());
    let onboard_digest = a1::framed_digest(
        "XDC-PQ-V05-ONBOARD-NEWCOMER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        cand_addr,
        0,
        &op_payload,
    )
    .expect("onboard digest");
    let owner_pop = mldsa_sign(&owner_sk, onboard_digest.as_slice());
    let cand_pop = mldsa_sign(&cand_sk, onboard_digest.as_slice());
    let onboard_calldata = encode_onboard_newcomer(
        owner_addr,
        cand_addr,
        ML_DSA_65_SCHEME,
        &owner_pk,
        &owner_pop,
        ML_DSA_65_SCHEME,
        &cand_pk,
        &cand_pop,
    );

    let tx1 = build_signed_pq_frame_tx(
        &PqFrameTxRequest {
            chain_id,
            nonce: 0,
            scheme_id: ML_DSA_65_SCHEME,
            pk: frame_pk.clone(),
            sig_len: ML_DSA_65_SIG_LEN,
            salt: B256::ZERO,
            include_deploy: true,
            max_fee: 100_000_000_000_000_000_000u128,
            max_priority_fee: 1_000_000_000u128,
            proof_exec_gas: DEFAULT_PROOF_EXEC_GAS,
            deploy_exec_gas: DEFAULT_DEPLOY_EXEC_GAS,
            deploy_state_gas: DEFAULT_DEPLOY_STATE_GAS,
            verify_exec_gas: DEFAULT_VERIFY_EXEC_GAS,
            sender_frames: vec![Frame {
                mode: Mode::Sender,
                flags: 0,
                to: Some(PQ_REGISTRY_A1_ADDRESS),
                execution_gas: 3_000_000,
                state_gas: 15_000_000,
                value: U256::ZERO,
                data: Bytes::from(onboard_calldata),
            }],
        },
        |h| Ok(mldsa_sign(&frame_sk, h)),
    )
    .expect("build tx1");
    let raw_tx1 = Bytes::from(tx1.encode());

    // Tampered signature must be refused by Pool.
    let mut bad_tx1 = tx1.clone();
    let mut bad_data = bad_tx1.frames[0].data.to_vec();
    let last = bad_data.len() - 1;
    bad_data[last] ^= 0xff;
    bad_tx1.frames[0].data = Bytes::from(bad_data);
    let bad_raw = Bytes::from(bad_tx1.encode());
    let bad_ptx = PoolTx::decode(&bad_raw, chain_id).unwrap();
    assert!(
        pool.add_decoded(&st, fork_hdr.timestamp, vec![Ok(bad_ptx)])
            .remove(0)
            .is_err(),
        "tampered PQ signature must be refused by txpool"
    );

    // Valid tx1 must be admitted by Pool past Stage 3/4!
    let ptx1 = PoolTx::decode(&raw_tx1, chain_id).expect("decode tx1");
    pool.add_decoded(&st, fork_hdr.timestamp, vec![Ok(ptx1)])
        .remove(0)
        .expect("txpool must admit post-freeze Type 0x06 deploy+onboard tx");

    // Execute tx1 in block onboarding_block + 1!
    let hdr1 = header(&spec, onboarding_block + 1, fork_hdr.hash());
    let body1 = Body {
        transactions: vec![raw_tx1],
        ..Default::default()
    };
    let out1 = execute_unsealed(&spec, &st, &hdr1, Address::ZERO, &body1, &fork_hdr, &env)
        .expect("block with tx1 executes");
    assert_eq!(out1.receipts.len(), 1);
    assert!(out1.receipts[0].success, "tx1 receipt must succeed");
    apply_diff(&mut st, &mut env, &out1);

    // Verify PQ frame account is deployed, ownerPqHash is set, and PQOwnerVault is deployed!
    assert_ne!(
        st.account(frame_sender).unwrap().code_hash,
        alloy_primitives::KECCAK256_EMPTY,
        "PQ frame account code must be deployed"
    );
    let owner_slot = a1::mapping_address_slot(owner_addr, SLOT_OWNER_PQ_HASH);
    assert_eq!(
        B256::from(st.storage(PQ_REGISTRY_A1_ADDRESS, owner_slot)),
        owner_kh,
        "ownerPqHash must be registered"
    );
    let vault_slot = a1::mapping_address_slot(cand_addr, SLOT_VAULT);
    let vault_addr = Address::from_word(B256::from(st.storage(PQ_REGISTRY_A1_ADDRESS, vault_slot)));
    assert_ne!(vault_addr, Address::ZERO, "PQOwnerVault must be deployed");

    // --- Tx 2: already-deployed PQ frame account calls PQOwnerVault.vaultProposePQ(10M XDC) ---
    pool.set_prefix_simulator(Arc::new(env.clone()));
    pool.reset(&st, hdr1.timestamp, hdr1.number, GAS_LIMIT)
        .unwrap();

    let propose_digest = vault_propose_digest(chain_id, vault_addr, 0, cand_addr, stake);
    let propose_sig = mldsa_sign(&owner_sk, propose_digest.as_slice());
    let propose_calldata =
        encode_vault_propose(ML_DSA_65_SCHEME, &owner_pk, cand_addr, &propose_sig);

    let sender_nonce = st.account(frame_sender).unwrap().nonce;
    let tx2 = build_signed_pq_frame_tx(
        &PqFrameTxRequest {
            chain_id,
            nonce: sender_nonce,
            scheme_id: ML_DSA_65_SCHEME,
            pk: frame_pk.clone(),
            sig_len: ML_DSA_65_SIG_LEN,
            salt: B256::ZERO,
            include_deploy: false,
            max_fee: 10_000_000_000_000_000_000u128,
            max_priority_fee: 1_000_000_000u128,
            proof_exec_gas: DEFAULT_PROOF_EXEC_GAS,
            deploy_exec_gas: 0,
            deploy_state_gas: 0,
            verify_exec_gas: DEFAULT_VERIFY_EXEC_GAS,
            sender_frames: vec![Frame {
                mode: Mode::Sender,
                flags: 0,
                to: Some(vault_addr),
                execution_gas: 1_000_000,
                state_gas: 500_000,
                value: stake,
                data: Bytes::from(propose_calldata),
            }],
        },
        |h| Ok(mldsa_sign(&frame_sk, h)),
    )
    .expect("build tx2");
    let raw_tx2 = Bytes::from(tx2.encode());

    let ptx2 = PoolTx::decode(&raw_tx2, chain_id).expect("decode tx2");
    pool.add_decoded(&st, hdr1.timestamp, vec![Ok(ptx2)])
        .remove(0)
        .expect("txpool must admit post-freeze Type 0x06 vaultProposePQ tx");

    let hdr2 = header(&spec, onboarding_block + 2, hdr1.hash());
    let body2 = Body {
        transactions: vec![raw_tx2],
        ..Default::default()
    };
    let out2 = execute_unsealed(&spec, &st, &hdr2, Address::ZERO, &body2, &hdr1, &env)
        .expect("block with tx2 executes");
    assert_eq!(out2.receipts.len(), 1);
    assert!(
        out2.receipts[0].success,
        "tx2 vaultProposePQ receipt must succeed"
    );
    apply_diff(&mut st, &mut env, &out2);

    // Confirm 0x88.propose(candidate) received the call from vault_addr with 10M XDC!
    assert_eq!(
        Address::from_word(B256::from(
            st.storage(VALIDATOR_0X88, B256::from(U256::from(0u64)))
        )),
        vault_addr,
        "0x88.propose caller must be PQOwnerVault"
    );
    assert_eq!(
        st.storage(VALIDATOR_0X88, B256::from(U256::from(1u64))),
        stake,
        "0x88.propose must receive 10M XDC stake"
    );
    assert_eq!(
        Address::from_word(B256::from(
            st.storage(VALIDATOR_0X88, B256::from(U256::from(2u64)))
        )),
        cand_addr,
        "0x88.propose must receive newcomer candidate address"
    );
}

#[test]
fn qnet_5051_preserves_existing_slot0_and_completes_post_freeze_onboarding() {
    // QNet 5051: slot 0 already set in genesis (epoch=900, gap=450, freeze=7200, deadline1=6300).
    let slot0_5051 = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(7200u64) << 128)
        | (U256::from(6300u64) << 192);
    run_full_post_freeze_journey(5051, 900, 450, 7200, 16_000, Some(slot0_5051), slot0_5051);
}

#[test]
fn chain_5150_syncs_unset_slot0_and_completes_post_freeze_onboarding() {
    // Chain 5150: slot 0 unset (0) in genesis, epoch=90, gap=45, Stage 3 at 630.
    // After pqPostFreezeOnboardingBlock (900), slot 0 has epoch=90, gap=45, freeze=630, deadline1=0.
    let expected_5150 = U256::from(90u64) | (U256::from(45u64) << 64) | (U256::from(630u64) << 128);
    run_full_post_freeze_journey(5150, 90, 45, 630, 900, None, expected_5150);
}
/// Post-freeze funding from a codeless genesis treasury EOA: before `pqDevnetTreasuryFundBlock`
/// (`H`) balances and state roots are unchanged; at `H` the treasury is debited and the PQ frame
/// account credited; the funded frame account then completes Type `0x06` `onboardPQNewcomer`
/// and `vaultProposePQ` with the funded stake.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per chain parameter of the journey"
)]
fn run_treasury_funded_journey(
    chain_id: u64,
    epoch: u64,
    gap: u64,
    stage3: u64,
    onboarding_block: u64,
    initial_slot0: Option<U256>,
    expected_slot0: U256,
    treasury: Address,
) {
    let mut spec = post_freeze_spec(chain_id, epoch, gap, stage3, onboarding_block);
    // The treasury funding row lands one block after the onboarding row.
    let fund_block = onboarding_block + 1;
    spec.pq_devnet_treasury_fund_block = ForkBlock::At(fund_block);
    spec.pq_devnet_treasury_fund = Some(xone_chainspec::PqDevnetTreasuryFund {
        from: treasury,
        to: derive_pq_frame_account_address(
            pq_key_hash(ML_DSA_65_SCHEME, &mldsa_keypair(0x11).0),
            B256::ZERO,
        ),
        amount: U256::from(20_000_000u64) * U256::from(10u64).pow(U256::from(18)),
    });
    let spec = spec;
    let (frame_pk, frame_sk) = mldsa_keypair(0x11);
    let (owner_pk, owner_sk) = mldsa_keypair(0x22);
    let (cand_pk, cand_sk) = mldsa_keypair(0x33);

    let frame_kh = pq_key_hash(ML_DSA_65_SCHEME, &frame_pk);
    let frame_sender = derive_pq_frame_account_address(frame_kh, B256::ZERO);
    let owner_addr = address!("4dd30000000000000000000000000000000091d1");
    let cand_addr = address!("0ccebc30ca76431c18d2e3f80c89b50f179f557f");
    let stake = U256::from(10_000_000u64) * U256::from(10u64).pow(U256::from(18));
    let fund = U256::from(20_000_000u64) * U256::from(10u64).pow(U256::from(18));

    // The PQ frame account starts empty; only the codeless genesis treasury EOA holds funds.
    let treasury_start = fund * U256::from(3u64);
    let (mut st, mut env) = setup_world(&spec, initial_slot0, &[(treasury, treasury_start)]);
    let bal =
        |st: &MemState, a: Address| st.account(a).map_or(WideBalance::default(), |x| x.balance);
    assert_eq!(bal(&st, frame_sender), WideBalance::default());

    // Block before onboarding_block: neither CREATE2 deployer nor PQ_FRAME_VERIFIER exists yet.
    let parent = header(&spec, onboarding_block - 1, B256::ZERO);
    assert!(st.account(CREATE2_DEPLOYER_ADDRESS).is_none());
    assert!(st.account(PQ_FRAME_VERIFIER_ADDRESS).is_none());

    // Execute onboarding_block (empty body): installs 0x4e59...956c, 0x009c, and syncs 0x009b slot 0.
    let fork_hdr = header(&spec, onboarding_block, parent.hash());
    let fork_out = execute_unsealed(
        &spec,
        &st,
        &fork_hdr,
        Address::ZERO,
        &Body::default(),
        &parent,
        &env,
    )
    .expect("onboarding fork block executes");
    apply_diff(&mut st, &mut env, &fork_out);

    assert!(st.account(CREATE2_DEPLOYER_ADDRESS).is_some());
    assert!(st.account(PQ_FRAME_VERIFIER_ADDRESS).is_some());
    assert_eq!(
        st.storage(PQ_REGISTRY_A1_ADDRESS, B256::from(U256::from(SLOT_CONFIG))),
        expected_slot0,
        "PQRegistry slot 0 mismatch on chain {chain_id}"
    );

    // Block H-1 (the onboarding block) leaves the treasury and the frame account untouched, and
    // its state root equals the one of the same block without the treasury funding row.
    assert_eq!(bal(&st, treasury), WideBalance::from(treasury_start));
    assert_eq!(bal(&st, frame_sender), WideBalance::default());
    {
        let mut plain = spec.clone();
        plain.pq_devnet_treasury_fund_block = ForkBlock::Never;
        plain.pq_devnet_treasury_fund = None;
        let (st0, env0) = setup_world(&plain, initial_slot0, &[(treasury, treasury_start)]);
        let plain_out = execute_unsealed(
            &plain,
            &st0,
            &fork_hdr,
            Address::ZERO,
            &Body::default(),
            &parent,
            &env0,
        )
        .expect("plain onboarding block executes");
        assert_eq!(
            fork_out.state_root, plain_out.state_root,
            "blocks before H keep their state root"
        );
    }

    // Block H: the treasury is debited and the PQ frame account credited by the same amount.
    let fund_hdr = header(&spec, fund_block, fork_hdr.hash());
    let fund_out = execute_unsealed(
        &spec,
        &st,
        &fund_hdr,
        Address::ZERO,
        &Body::default(),
        &fork_hdr,
        &env,
    )
    .expect("treasury funding block executes");
    apply_diff(&mut st, &mut env, &fund_out);
    assert_eq!(
        bal(&st, treasury),
        WideBalance::from(treasury_start - fund),
        "treasury must be debited at H"
    );
    assert_eq!(
        bal(&st, frame_sender),
        WideBalance::from(fund),
        "PQ frame account must be credited at H"
    );

    // Build Pool with real PrefixSimulator at fork_hdr (post-Stage 3/4).
    let mut pool = Pool::new(
        spec.clone(),
        &Config::default(),
        Authority::Syncing,
        fork_hdr.number,
        GAS_LIMIT,
    )
    .unwrap();
    pool.set_prefix_simulator(Arc::new(env.clone()));
    pool.reset(&st, fund_hdr.timestamp, fund_hdr.number, GAS_LIMIT)
        .unwrap();

    // --- Tx 1: self-deploy PQ frame account + call PQRegistry.onboardPQNewcomer ---
    let owner_kh = a1::key_hash(ML_DSA_65_SCHEME, &owner_pk);
    let cand_kh = a1::key_hash(ML_DSA_65_SCHEME, &cand_pk);
    let mut op_payload = Vec::with_capacity(5 * 32);
    op_payload.extend_from_slice(owner_addr.into_word().as_slice());
    op_payload.extend_from_slice(&abi_word_u64(u64::from(ML_DSA_65_SCHEME)));
    op_payload.extend_from_slice(owner_kh.as_slice());
    op_payload.extend_from_slice(&abi_word_u64(u64::from(ML_DSA_65_SCHEME)));
    op_payload.extend_from_slice(cand_kh.as_slice());
    let onboard_digest = a1::framed_digest(
        "XDC-PQ-V05-ONBOARD-NEWCOMER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        cand_addr,
        0,
        &op_payload,
    )
    .expect("onboard digest");
    let owner_pop = mldsa_sign(&owner_sk, onboard_digest.as_slice());
    let cand_pop = mldsa_sign(&cand_sk, onboard_digest.as_slice());
    let onboard_calldata = encode_onboard_newcomer(
        owner_addr,
        cand_addr,
        ML_DSA_65_SCHEME,
        &owner_pk,
        &owner_pop,
        ML_DSA_65_SCHEME,
        &cand_pk,
        &cand_pop,
    );

    let tx1 = build_signed_pq_frame_tx(
        &PqFrameTxRequest {
            chain_id,
            nonce: 0,
            scheme_id: ML_DSA_65_SCHEME,
            pk: frame_pk.clone(),
            sig_len: ML_DSA_65_SIG_LEN,
            salt: B256::ZERO,
            include_deploy: true,
            max_fee: 100_000_000_000_000_000_000u128,
            max_priority_fee: 1_000_000_000u128,
            proof_exec_gas: DEFAULT_PROOF_EXEC_GAS,
            deploy_exec_gas: DEFAULT_DEPLOY_EXEC_GAS,
            deploy_state_gas: DEFAULT_DEPLOY_STATE_GAS,
            verify_exec_gas: DEFAULT_VERIFY_EXEC_GAS,
            sender_frames: vec![Frame {
                mode: Mode::Sender,
                flags: 0,
                to: Some(PQ_REGISTRY_A1_ADDRESS),
                execution_gas: 3_000_000,
                state_gas: 15_000_000,
                value: U256::ZERO,
                data: Bytes::from(onboard_calldata),
            }],
        },
        |h| Ok(mldsa_sign(&frame_sk, h)),
    )
    .expect("build tx1");
    let raw_tx1 = Bytes::from(tx1.encode());

    // Tampered signature must be refused by Pool.
    let mut bad_tx1 = tx1.clone();
    let mut bad_data = bad_tx1.frames[0].data.to_vec();
    let last = bad_data.len() - 1;
    bad_data[last] ^= 0xff;
    bad_tx1.frames[0].data = Bytes::from(bad_data);
    let bad_raw = Bytes::from(bad_tx1.encode());
    let bad_ptx = PoolTx::decode(&bad_raw, chain_id).unwrap();
    assert!(
        pool.add_decoded(&st, fund_hdr.timestamp, vec![Ok(bad_ptx)])
            .remove(0)
            .is_err(),
        "tampered PQ signature must be refused by txpool"
    );

    // Valid tx1 must be admitted by Pool past Stage 3/4!
    let ptx1 = PoolTx::decode(&raw_tx1, chain_id).expect("decode tx1");
    pool.add_decoded(&st, fund_hdr.timestamp, vec![Ok(ptx1)])
        .remove(0)
        .expect("txpool must admit post-freeze Type 0x06 deploy+onboard tx");

    // Execute tx1 in block H + 1!
    let hdr1 = header(&spec, fund_block + 1, fund_hdr.hash());
    let body1 = Body {
        transactions: vec![raw_tx1],
        ..Default::default()
    };
    let out1 = execute_unsealed(&spec, &st, &hdr1, Address::ZERO, &body1, &fund_hdr, &env)
        .expect("block with tx1 executes");
    assert_eq!(out1.receipts.len(), 1);
    assert!(out1.receipts[0].success, "tx1 receipt must succeed");
    apply_diff(&mut st, &mut env, &out1);

    // Verify PQ frame account is deployed, ownerPqHash is set, and PQOwnerVault is deployed!
    assert_ne!(
        st.account(frame_sender).unwrap().code_hash,
        alloy_primitives::KECCAK256_EMPTY,
        "PQ frame account code must be deployed"
    );
    let owner_slot = a1::mapping_address_slot(owner_addr, SLOT_OWNER_PQ_HASH);
    assert_eq!(
        B256::from(st.storage(PQ_REGISTRY_A1_ADDRESS, owner_slot)),
        owner_kh,
        "ownerPqHash must be registered"
    );
    let vault_slot = a1::mapping_address_slot(cand_addr, SLOT_VAULT);
    let vault_addr = Address::from_word(B256::from(st.storage(PQ_REGISTRY_A1_ADDRESS, vault_slot)));
    assert_ne!(vault_addr, Address::ZERO, "PQOwnerVault must be deployed");

    // --- Tx 2: already-deployed PQ frame account calls PQOwnerVault.vaultProposePQ(10M XDC) ---
    pool.set_prefix_simulator(Arc::new(env.clone()));
    pool.reset(&st, hdr1.timestamp, hdr1.number, GAS_LIMIT)
        .unwrap();

    let propose_digest = vault_propose_digest(chain_id, vault_addr, 0, cand_addr, stake);
    let propose_sig = mldsa_sign(&owner_sk, propose_digest.as_slice());
    let propose_calldata =
        encode_vault_propose(ML_DSA_65_SCHEME, &owner_pk, cand_addr, &propose_sig);

    let sender_nonce = st.account(frame_sender).unwrap().nonce;
    let tx2 = build_signed_pq_frame_tx(
        &PqFrameTxRequest {
            chain_id,
            nonce: sender_nonce,
            scheme_id: ML_DSA_65_SCHEME,
            pk: frame_pk.clone(),
            sig_len: ML_DSA_65_SIG_LEN,
            salt: B256::ZERO,
            include_deploy: false,
            max_fee: 10_000_000_000_000_000_000u128,
            max_priority_fee: 1_000_000_000u128,
            proof_exec_gas: DEFAULT_PROOF_EXEC_GAS,
            deploy_exec_gas: 0,
            deploy_state_gas: 0,
            verify_exec_gas: DEFAULT_VERIFY_EXEC_GAS,
            sender_frames: vec![Frame {
                mode: Mode::Sender,
                flags: 0,
                to: Some(vault_addr),
                execution_gas: 1_000_000,
                state_gas: 500_000,
                value: stake,
                data: Bytes::from(propose_calldata),
            }],
        },
        |h| Ok(mldsa_sign(&frame_sk, h)),
    )
    .expect("build tx2");
    let raw_tx2 = Bytes::from(tx2.encode());

    let ptx2 = PoolTx::decode(&raw_tx2, chain_id).expect("decode tx2");
    pool.add_decoded(&st, hdr1.timestamp, vec![Ok(ptx2)])
        .remove(0)
        .expect("txpool must admit post-freeze Type 0x06 vaultProposePQ tx");

    let hdr2 = header(&spec, fund_block + 2, hdr1.hash());
    let body2 = Body {
        transactions: vec![raw_tx2],
        ..Default::default()
    };
    let out2 = execute_unsealed(&spec, &st, &hdr2, Address::ZERO, &body2, &hdr1, &env)
        .expect("block with tx2 executes");
    assert_eq!(out2.receipts.len(), 1);
    assert!(
        out2.receipts[0].success,
        "tx2 vaultProposePQ receipt must succeed"
    );
    apply_diff(&mut st, &mut env, &out2);

    // Confirm 0x88.propose(candidate) received the call from vault_addr with 10M XDC!
    assert_eq!(
        Address::from_word(B256::from(
            st.storage(VALIDATOR_0X88, B256::from(U256::from(0u64)))
        )),
        vault_addr,
        "0x88.propose caller must be PQOwnerVault"
    );
    assert_eq!(
        st.storage(VALIDATOR_0X88, B256::from(U256::from(1u64))),
        stake,
        "0x88.propose must receive 10M XDC stake"
    );
    assert_eq!(
        Address::from_word(B256::from(
            st.storage(VALIDATOR_0X88, B256::from(U256::from(2u64)))
        )),
        cand_addr,
        "0x88.propose must receive newcomer candidate address"
    );
}

#[test]
fn qnet_5051_treasury_funds_pq_frame_account_for_post_freeze_onboarding() {
    let slot0_5051 = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(7200u64) << 128)
        | (U256::from(6300u64) << 192);
    run_treasury_funded_journey(
        5051,
        900,
        450,
        7200,
        16_000,
        Some(slot0_5051),
        slot0_5051,
        address!("a5ea57bd2238f517b2eb6488b4b6e7bbd4ef18ab"),
    );
}

#[test]
fn chain_5150_treasury_funds_pq_frame_account_for_post_freeze_onboarding() {
    let expected_5150 = U256::from(90u64) | (U256::from(45u64) << 64) | (U256::from(630u64) << 128);
    run_treasury_funded_journey(
        5150,
        90,
        45,
        630,
        900,
        None,
        expected_5150,
        address!("6b5a210e5eba2934e341a52362629865b944f49c"),
    );
}

/// `pqDevnetTreasuryFunds`: each entry moves its amount once at its block, after the single
/// `pqDevnetTreasuryFundBlock` row of the same block; blocks before the first entry keep their
/// state roots; a treasury that cannot pay leaves both balances as they are; the sum of the
/// three balances never changes.
#[test]
fn treasury_funds_list_moves_each_entry_once_after_the_single_row() {
    use xone_chainspec::PqDevnetTreasuryFund;
    let xdc = |n: u64| U256::from(n) * U256::from(10u64).pow(U256::from(18));
    let treasury = address!("6b5a210e5eba2934e341a52362629865b944f49c");
    let frame = address!("65a9d26f5dbce1f7d40c974ca512db5372553475");
    let other = address!("1111111111111111111111111111111111111111");
    let start = xdc(37_000_000_000);
    let fund = |to, amount| PqDevnetTreasuryFund {
        from: treasury,
        to,
        amount,
    };

    let mut plain = post_freeze_spec(5150, 90, 45, 630, 899);
    plain.pq_devnet_treasury_fund_block = ForkBlock::At(901);
    plain.pq_devnet_treasury_fund = Some(fund(frame, xdc(20_000_000)));
    let mut spec = plain.clone();
    spec.pq_devnet_treasury_funds = vec![
        (901, fund(other, U256::from(7u64))),
        (903, fund(frame, xdc(70_100_000))),
        // more than the treasury holds by then: skipped
        (905, fund(frame, start)),
    ];

    let run = |spec: &ChainSpec| {
        let (mut st, mut env) = setup_world(spec, None, &[(treasury, start)]);
        let mut parent = header(spec, 899, B256::ZERO);
        let mut out = Vec::new();
        for n in 900..=906 {
            let h = header(spec, n, parent.hash());
            let o = execute_unsealed(
                spec,
                &st,
                &h,
                Address::ZERO,
                &Body::default(),
                &parent,
                &env,
            )
            .expect("block executes");
            apply_diff(&mut st, &mut env, &o);
            let bal = |a: Address| {
                st.account(a)
                    .map_or(U256::ZERO, |x| x.balance.to_u256().expect("fits"))
            };
            out.push((o.state_root, [bal(treasury), bal(frame), bal(other)]));
            parent = h;
        }
        out
    };
    let (want, got) = (run(&plain), run(&spec));
    // block 900, before the first entry: same root as without the list
    assert_eq!(got[0].0, want[0].0);
    let single = xdc(20_000_000);
    let after901 = [start - single - U256::from(7u64), single, U256::from(7u64)];
    let after903 = [
        after901[0] - xdc(70_100_000),
        single + xdc(70_100_000),
        after901[2],
    ];
    let expect = [
        [start, U256::ZERO, U256::ZERO],
        after901,
        after901,
        after903,
        after903,
        after903,
        after903,
    ];
    for (i, ((_, bals), e)) in got.iter().zip(expect).enumerate() {
        assert_eq!(*bals, e, "block {}", 900 + i);
        assert_eq!(bals.iter().fold(U256::ZERO, |a, b| a + b), start, "supply");
    }
    // the plain spec moves only the single row
    assert_eq!(want[6].1, [start - single, single, U256::ZERO]);
}

/// Chain 5150 shape: the second entry takes its funds from the first entry's recipient.
/// Entries of one list run in order at their own blocks, so funds that arrive at block 903 can
/// move on at 905 but not at 903 or earlier; the sum of the balances never changes.
#[test]
fn treasury_funds_second_entry_moves_what_the_first_delivered() {
    use xone_chainspec::PqDevnetTreasuryFund;
    let xdc = |n: u64| U256::from(n) * U256::from(10u64).pow(U256::from(18));
    let source = address!("6b5a210e5eba2934e341a52362629865b944f49c");
    let treasury = address!("ca69057ab974c775899f52d66682b386f2bba7a3");
    let frame = address!("565b1b9a994e430abfc6e519793b41503f498658");
    let start = xdc(1_000);
    let fund = |from, to, amount| PqDevnetTreasuryFund { from, to, amount };
    let mut spec = post_freeze_spec(5150, 90, 45, 630, 899);
    spec.pq_devnet_treasury_funds = vec![
        (903, fund(source, treasury, xdc(900))),
        (905, fund(treasury, frame, xdc(800))),
    ];
    let (mut st, mut env) = setup_world(&spec, None, &[(source, start)]);
    let mut parent = header(&spec, 899, B256::ZERO);
    let mut got = Vec::new();
    for n in 900..=906 {
        let h = header(&spec, n, parent.hash());
        let o = execute_unsealed(
            &spec,
            &st,
            &h,
            Address::ZERO,
            &Body::default(),
            &parent,
            &env,
        )
        .expect("block executes");
        apply_diff(&mut st, &mut env, &o);
        let bal = |a: Address| {
            st.account(a)
                .map_or(U256::ZERO, |x| x.balance.to_u256().expect("fits"))
        };
        got.push([bal(source), bal(treasury), bal(frame)]);
        parent = h;
    }
    let z = U256::ZERO;
    let (a, b) = ([xdc(100), xdc(900), z], [xdc(100), xdc(100), xdc(800)]);
    let expect = [[start, z, z], [start, z, z], [start, z, z], a, a, b, b];
    for (i, (bals, e)) in got.iter().zip(expect).enumerate() {
        assert_eq!(*bals, e, "block {}", 900 + i);
        assert_eq!(bals.iter().fold(z, |x, y| x + y), start, "supply");
    }
}
