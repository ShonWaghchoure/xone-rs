#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! A frame transaction whose approval rests on a secp256k1 (`0x81a1`) claim is refused by
//! the pool from Stage 3, as a classical transaction is, and by a block only from
//! `pqFrameEcdsaFreezeBlock`. One approved without that claim is taken by both, and nothing changes
//! before Stage 3.
mod common;

use alloy_primitives::{address, hex, keccak256, Address, Bytes, B256, U256};
use common::account;
use k256::ecdsa::SigningKey;
use std::{collections::BTreeMap, sync::Arc};
use xone_builder::txpool::{frame::PrefixSimulator, special::Authority, Config, Pool, PoolTx};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::{
    chain::{BlockReader, HeaderView, SignTx},
    verify::Body,
};
use xone_evm::basefee::base_fee_for_block;
use xone_evm::frame::{
    Frame, FrameTx, Mode, Profile, APPROVE_EXECUTION, APPROVE_PAYMENT, APPROVE_SCOPE,
};
use xone_evm::frame_claim::SECP256K1_VERIFIER;
use xone_executor::{
    execute_unsealed,
    frame_sim::{simulate_prefix, DynView, SimHead},
    Env,
};
use xone_primitives::{Header, WideBalance};
use xone_state::{testkit::MemState, StateRead};

const GAS_LIMIT: u64 = 50_000_000;
const STAGE3: u64 = 10;
const ROW: u64 = 20;
const PQ_ACCOUNT: Address = address!("00000000000000000000000000000000a5500001");

#[derive(Clone)]
struct Codes {
    spec: ChainSpec,
    codes: BTreeMap<B256, Bytes>,
}

impl BlockReader for Codes {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for Codes {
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

impl PrefixSimulator for Codes {
    fn simulate(
        &self,
        state: &dyn StateRead,
        head: &SimHead,
        f: &FrameTx,
        len: usize,
        deploy: Option<usize>,
    ) -> Result<(), String> {
        simulate_prefix(&self.spec, &DynView(state), self, head, f, len, deploy)
    }
}

fn spec(stage3: ForkBlock, row: ForkBlock) -> ChainSpec {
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
    s.chain_id = 1;
    s.pq_v05_stage3_block = stage3;
    s.pq_frame_ecdsa_freeze_block = row;
    s
}

fn key(b: u8) -> (SigningKey, Address) {
    let k = SigningKey::from_slice(&[b; 32]).unwrap();
    let pk = k.verifying_key().to_encoded_point(false);
    let a = Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..]);
    (k, a)
}

fn frame(mode: Mode, flags: u8, to: Option<Address>, data: Vec<u8>) -> Frame {
    Frame {
        mode,
        flags,
        to,
        execution_gas: 30_000,
        state_gas: 0,
        value: U256::ZERO,
        data: data.into(),
    }
}

fn verify(flags: u8, to: Option<Address>) -> Frame {
    frame(Mode::Verify, flags, to, vec![])
}

fn ecdsa_tx(signers: &[u8], sender: Address, frames: Vec<Frame>) -> Bytes {
    let proofs = signers.iter().map(|b| {
        let mut d = key(*b).1.into_word().to_vec();
        d.extend_from_slice(&[0; 32 + 65]);
        frame(Mode::Proof, 0, Some(SECP256K1_VERIFIER), d)
    });
    let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), vec![]);
    let mut t = FrameTx {
        chain_id: 1,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender,
        frames: proofs.chain(frames).chain([call]).collect(),
        max_fee: U256::from(10u64)
            .pow(U256::from(18))
            .to_be_bytes_trimmed_vec()
            .into(),
        max_priority_fee: U256::from(1_000_000_000u64)
            .to_be_bytes_trimmed_vec()
            .into(),
        blob_hashes: vec![],
    };
    let h = t.signature_hash();
    for (i, b) in signers.iter().enumerate() {
        let (sig, id) = key(*b).0.sign_prehash_recoverable(h.as_slice()).unwrap();
        let mut d = t.frames[i].data[..64].to_vec();
        d.push(id.to_byte());
        d.extend_from_slice(&sig.to_bytes());
        t.frames[i].data = d.into();
    }
    t.encode().into()
}

fn approve(scope: u8) -> Vec<u8> {
    vec![0x60, scope, 0x5f, 0x5f, 0xaa]
}

fn approve_on_ecdsa_claim(signer: Address) -> Vec<u8> {
    let mut c = vec![0x60, 0x08, 0xb0, 0x73];
    c.extend_from_slice(signer.as_slice());
    c.push(0x73);
    c.extend_from_slice(SECP256K1_VERIFIER.as_slice());
    c.extend_from_slice(&[0xb4, 0x15, 0x60]);
    let jump = c.len();
    c.extend_from_slice(&[0, 0x57]);
    c.extend(approve(APPROVE_SCOPE));
    c[jump] = u8::try_from(c.len()).unwrap();
    c.extend_from_slice(&[0x5b, 0x5f, 0x5f, 0xfd]);
    c
}

fn pq_fixture() -> (Bytes, Vec<u8>, U256) {
    let j: serde_json::Value = serde_json::from_str(include_str!(
        "../../../labs/pq/testdata/frame-account/valid.json"
    ))
    .unwrap();
    let t = &j["pq_valid_verify_frame"];
    let a = &t["pre"][PQ_ACCOUNT.to_string().to_lowercase()];
    let text = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
    (
        hex::decode(text(&t["post"]["Bogota"][0]["txbytes"]))
            .unwrap()
            .into(),
        hex::decode(text(&a["code"])).unwrap(),
        text(&a["storage"]["0x00"]).parse().unwrap(),
    )
}

struct Case {
    name: &'static str,
    raw: Bytes,
    coded: Vec<(Address, Vec<u8>)>,
    slot: Option<(Address, U256)>,
    frozen: bool,
}

fn cases() -> Vec<Case> {
    let (eoa, sponsor, smart) = (key(7).1, key(8).1, Address::repeat_byte(0x5a));
    let case = |name, raw, coded, frozen| Case {
        name,
        raw,
        coded,
        slot: None,
        frozen,
    };
    let (raw, code, word) = pq_fixture();
    vec![
        case(
            "sender approved by default code",
            ecdsa_tx(&[7], eoa, vec![verify(APPROVE_SCOPE, None)]),
            vec![],
            true,
        ),
        case(
            "sender and sponsor approved by default code",
            ecdsa_tx(
                &[7, 8],
                eoa,
                vec![
                    verify(APPROVE_EXECUTION, None),
                    verify(APPROVE_PAYMENT, Some(sponsor)),
                ],
            ),
            vec![],
            true,
        ),
        case(
            "contract sender, sponsor approved by default code",
            ecdsa_tx(
                &[8],
                smart,
                vec![
                    verify(APPROVE_EXECUTION, None),
                    verify(APPROVE_PAYMENT, Some(sponsor)),
                ],
            ),
            vec![(smart, approve(APPROVE_EXECUTION))],
            true,
        ),
        case(
            "contract sender approved on HASCLAIM(0x81a1)",
            ecdsa_tx(&[7], smart, vec![verify(APPROVE_SCOPE, None)]),
            vec![(smart, approve_on_ecdsa_claim(eoa))],
            true,
        ),
        case(
            "contract sender that does not read its secp256k1 claim",
            ecdsa_tx(&[7], smart, vec![verify(APPROVE_SCOPE, None)]),
            vec![(smart, approve(APPROVE_SCOPE))],
            false,
        ),
        Case {
            name: "leanSPHINCS account on HASCLAIM(0x81a3)",
            raw,
            coded: vec![(PQ_ACCOUNT, code)],
            slot: Some((PQ_ACCOUNT, word)),
            frozen: false,
        },
    ]
}

struct Setup {
    pool: Pool,
    state: MemState,
    env: Codes,
    tx: Arc<PoolTx>,
}

fn setup(c: &Case, spec: &ChainSpec, next: u64) -> Setup {
    let rich = U256::from(10u64).pow(U256::from(24));
    let mut state = MemState::default();
    for b in [7, 8] {
        state.accounts.insert(key(b).1, account(0, rich, &[]));
    }
    let mut env = Codes {
        spec: spec.clone(),
        codes: BTreeMap::new(),
    };
    let tx = PoolTx::decode(&c.raw, 1).unwrap();
    for (a, code) in &c.coded {
        state.accounts.insert(*a, account(tx.tx.nonce, rich, code));
        env.codes.insert(keccak256(code), code.clone().into());
    }
    if let Some((a, v)) = c.slot {
        state.slots.insert((a, B256::ZERO), v);
    }
    state.root = Some(B256::ZERO);
    let mut pool = Pool::new(
        spec.clone(),
        &Config::default(),
        Authority::Syncing,
        next - 1,
        GAS_LIMIT,
    )
    .unwrap();
    pool.set_prefix_simulator(Arc::new(env.clone()));
    pool.reset(&state, 1, next - 1, GAS_LIMIT).unwrap();
    Setup {
        pool,
        state,
        env,
        tx,
    }
}

fn mined(s: &Setup, spec: &ChainSpec, raw: &Bytes, number: u64) -> Result<(), String> {
    let header = |number| Header {
        number,
        gas_limit: GAS_LIMIT,
        timestamp: 1,
        base_fee: base_fee_for_block(spec, number).map(U256::from),
        ..Header::default()
    };
    let body = Body {
        transactions: vec![raw.clone()],
        uncles: vec![],
        withdrawals: Some(vec![]),
        epoch_proof: None,
    };
    let out = execute_unsealed(
        spec,
        &s.state,
        &header(number),
        Address::ZERO,
        &body,
        &header(number - 1),
        &s.env,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(out.receipts.len(), 1);
    Ok(())
}

fn check(c: &Case, spec: &ChainSpec, next: u64, pool_frozen: bool, block_frozen: bool) {
    let mut s = setup(c, spec, next);
    let pool = s
        .pool
        .add_decoded(&s.state, 1, vec![Ok(s.tx.clone())])
        .remove(0)
        .map_err(|e| e.to_string());
    let block = mined(&s, spec, &c.raw, next);
    assert_eq!(
        (pool.is_ok(), block.is_ok()),
        (!(pool_frozen && c.frozen), !(block_frozen && c.frozen)),
        "{} at {next}: (pool, block) = {pool:?}, {block:?}",
        c.name
    );
}

#[test]
fn the_pool_refuses_an_ecdsa_approved_frame_from_stage3_and_a_block_from_the_row() {
    let spec = spec(ForkBlock::At(STAGE3), ForkBlock::At(ROW));
    for c in cases() {
        for (next, pool, block) in [
            (STAGE3 - 1, false, false),
            (STAGE3, true, false),
            (ROW - 1, true, false),
            (ROW, true, true),
            (ROW + 100, true, true),
        ] {
            check(&c, &spec, next, pool, block);
        }
    }
}

/// The 5051 shape: Stage 3 is scheduled and `pqFrameEcdsaFreezeBlock` is not, so the pool
/// refuses an ECDSA-approved frame and block validity does not change.
#[test]
fn stage3_without_the_row_freezes_frames_in_the_pool_only() {
    let spec = spec(ForkBlock::At(STAGE3), ForkBlock::Never);
    for c in cases() {
        check(&c, &spec, STAGE3 - 1, false, false);
        check(&c, &spec, STAGE3, true, false);
        check(&c, &spec, ROW, true, false);
    }
}

#[test]
fn the_row_without_stage3_freezes_no_frame() {
    let spec = spec(ForkBlock::Never, ForkBlock::At(ROW));
    for c in cases() {
        check(&c, &spec, ROW, false, false);
    }
}

#[test]
fn the_pool_drops_a_held_ecdsa_frame_when_the_next_block_is_stage3() {
    let spec = spec(ForkBlock::At(STAGE3), ForkBlock::Never);
    for c in cases() {
        let mut s = setup(&c, &spec, STAGE3 - 1);
        let r = s.pool.add_decoded(&s.state, 1, vec![Ok(s.tx.clone())]);
        assert_eq!(r, vec![Ok(())], "{}", c.name);
        s.pool.reset(&s.state, 2, STAGE3 - 1, GAS_LIMIT).unwrap();
        assert_eq!(s.pool.has(&s.tx.hash), !c.frozen, "{}", c.name);
    }
}
