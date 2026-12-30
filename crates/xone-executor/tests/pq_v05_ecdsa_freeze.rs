#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! WP v0.5 Stage 3/4 execution-layer ECDSA freeze:
//! - Before `pqV05Stage3Block` (block 7199 on 5051), classical ECDSA transactions (`0x00`, `0x01`,
//!   `0x02`, `0x04`) succeed.
//! - At and after `pqV05Stage3Block` (7200) and `pqV05Stage4Block` (8100), classical ECDSA
//!   transactions are refused with `ExecError::Tx { error: TxError::Type(ty) }`.
//! - EIP-8141 Type `0x06` frame transactions continue to pass at Stage 3 and Stage 4 until
//!   `pqFrameEcdsaFreezeBlock`, which refuses those approved on a secp256k1 claim.
//! - An `0x88` masternode candidate's `0x89` `SignTx` stays admitted so XDPoS block signing
//!   continues across Stage 3/4, while a non-candidate's `0x89` tx is refused.
//! - Block validation refuses only from `pqEcdsaFreezeBlock`: a block between Stage 3 and
//!   that row keeps its classical transactions, as 5051 blocks 8141 to 19095 do.

use alloy_primitives::{keccak256, Address, Bytes, U256};
use alloy_rlp::Encodable;
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::verify::Body;
use xone_evm::frame::{
    gas::AUTH_BASE, Frame, FrameError, FrameTx, Mode, Profile, APPROVE_SCOPE, SET_DELEGATE_SELECTOR,
};
use xone_evm::frame_claim::SECP256K1_VERIFIER;
use xone_evm::spec::{ecdsa_freeze_at, ecdsa_freeze_block_at, frame_ecdsa_freeze_at, rules_at};
use xone_executor::{execute_unsealed, BlockOutcome, ExecError, TxError};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const TARGET: Address = Address::repeat_byte(0x77);
const STAGE3: u64 = 10;
const STAGE4: u64 = 20;

fn v05_spec() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.berlin = ForkBlock::At(0);
    s.london = ForkBlock::At(0);
    s.shanghai = ForkBlock::At(0);
    s.cancun = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.restricted_ecrecover = ForkBlock::At(STAGE3);
    s.pq_v05_stage3_block = ForkBlock::At(STAGE3);
    s.pq_v05_stage4_block = ForkBlock::At(STAGE4);
    s.pq_ecdsa_freeze_block = ForkBlock::At(STAGE3);
    s.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
        "bogotaTime".to_string(),
        serde_json::Value::from(0u64),
    )]));
    s.frame_fee_burn = true;
    s
}

fn key(byte: u8) -> SigningKey {
    SigningKey::from_slice(&[byte; 32]).unwrap()
}

fn address_of(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn rlp_list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

fn sign_typed(k: &SigningKey, ty: u8, unsigned_fields: &[u8]) -> Bytes {
    let unsigned_list = rlp_list(unsigned_fields);
    let mut preimage = Vec::with_capacity(1 + unsigned_list.len());
    preimage.push(ty);
    preimage.extend_from_slice(&unsigned_list);
    let hash = keccak256(&preimage);
    let (sig, rec) = k.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let r = U256::from_be_slice(&sig.r().to_bytes());
    let s = U256::from_be_slice(&sig.s().to_bytes());
    let y_parity = u64::from(rec.to_byte());

    let mut signed_fields = unsigned_fields.to_vec();
    y_parity.encode(&mut signed_fields);
    r.encode(&mut signed_fields);
    s.encode(&mut signed_fields);

    let signed_list = rlp_list(&signed_fields);
    let mut out = Vec::with_capacity(1 + signed_list.len());
    out.push(ty);
    out.extend_from_slice(&signed_list);
    Bytes::from(out)
}

fn legacy_tx(k: &SigningKey, chain_id: u64, to: Address, gas_price: u64) -> Bytes {
    let mut unsigned = Vec::new();
    0u64.encode(&mut unsigned); // nonce
    gas_price.encode(&mut unsigned);
    100_000u64.encode(&mut unsigned);
    to.encode(&mut unsigned);
    U256::ZERO.encode(&mut unsigned);
    Bytes::new().encode(&mut unsigned);
    chain_id.encode(&mut unsigned);
    0u8.encode(&mut unsigned);
    0u8.encode(&mut unsigned);
    let hash = keccak256(rlp_list(&unsigned));
    let (sig, rec) = k.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let v = chain_id * 2 + 35 + u64::from(rec.to_byte());
    let r = U256::from_be_slice(&sig.r().to_bytes());
    let s = U256::from_be_slice(&sig.s().to_bytes());

    let mut signed = Vec::new();
    0u64.encode(&mut signed);
    gas_price.encode(&mut signed);
    100_000u64.encode(&mut signed);
    to.encode(&mut signed);
    U256::ZERO.encode(&mut signed);
    Bytes::new().encode(&mut signed);
    v.encode(&mut signed);
    r.encode(&mut signed);
    s.encode(&mut signed);
    Bytes::from(rlp_list(&signed))
}

fn eip2930_tx(k: &SigningKey, chain_id: u64, to: Address) -> Bytes {
    let mut f = Vec::new();
    chain_id.encode(&mut f);
    0u64.encode(&mut f);
    20_000_000_000u64.encode(&mut f);
    100_000u64.encode(&mut f);
    to.encode(&mut f);
    U256::ZERO.encode(&mut f);
    Bytes::new().encode(&mut f);
    Vec::<u8>::new().encode(&mut f); // empty access list: 0xc0
                                     // Fix empty list encoding
    f.pop();
    f.push(0xc0);
    sign_typed(k, 1, &f)
}

fn eip1559_tx(k: &SigningKey, chain_id: u64, to: Address) -> Bytes {
    let mut f = Vec::new();
    chain_id.encode(&mut f);
    0u64.encode(&mut f);
    1_000_000_000u64.encode(&mut f); // max_priority_fee
    20_000_000_000u64.encode(&mut f); // max_fee
    100_000u64.encode(&mut f);
    to.encode(&mut f);
    U256::ZERO.encode(&mut f);
    Bytes::new().encode(&mut f);
    f.push(0xc0); // empty access list
    sign_typed(k, 2, &f)
}

fn eip7702_tx(k: &SigningKey, chain_id: u64, to: Address) -> Bytes {
    // One valid self-signed authorization tuple
    let mut auth_fields = Vec::new();
    chain_id.encode(&mut auth_fields);
    TARGET.encode(&mut auth_fields);
    0u64.encode(&mut auth_fields);
    let auth_list_inner = rlp_list(&auth_fields);
    let mut auth_preimage = Vec::with_capacity(1 + auth_list_inner.len());
    auth_preimage.push(0x05);
    auth_preimage.extend_from_slice(&auth_list_inner);
    let auth_hash = keccak256(&auth_preimage);
    let (asig, arec) = k.sign_prehash_recoverable(auth_hash.as_slice()).unwrap();
    let mut auth_tuple = auth_fields;
    u64::from(arec.to_byte()).encode(&mut auth_tuple);
    U256::from_be_slice(&asig.r().to_bytes()).encode(&mut auth_tuple);
    U256::from_be_slice(&asig.s().to_bytes()).encode(&mut auth_tuple);
    let auth_list = rlp_list(&rlp_list(&auth_tuple));

    let mut f = Vec::new();
    chain_id.encode(&mut f);
    0u64.encode(&mut f);
    1_000_000_000u64.encode(&mut f);
    20_000_000_000u64.encode(&mut f);
    150_000u64.encode(&mut f);
    to.encode(&mut f);
    U256::ZERO.encode(&mut f);
    Bytes::new().encode(&mut f);
    f.push(0xc0); // empty access list
    f.extend_from_slice(&auth_list);
    sign_typed(k, 4, &f)
}

fn frame_tx(k: &SigningKey, chain_id: u64) -> Bytes {
    frame_tx_with(k, chain_id, None)
}

fn frame_tx_with(k: &SigningKey, chain_id: u64, last: Option<Frame>) -> Bytes {
    let sender = address_of(k);
    let mut proof = sender.into_word().to_vec();
    proof.extend_from_slice(&[0; 32 + 65]);
    let mk = |mode, flags, to, gas, data| Frame {
        mode,
        flags,
        to,
        execution_gas: gas,
        state_gas: 0,
        value: U256::ZERO,
        data: Bytes::from(data),
    };
    let mut t = FrameTx {
        chain_id,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender,
        frames: vec![
            mk(Mode::Proof, 0, Some(SECP256K1_VERIFIER), 80_000, proof),
            mk(Mode::Verify, APPROVE_SCOPE, None, 50_000, vec![]),
            last.unwrap_or_else(|| mk(Mode::Default, 0, Some(TARGET), 30_000, vec![])),
        ],
        max_fee: Bytes::from(
            U256::from(10u64)
                .pow(U256::from(17))
                .to_be_bytes_trimmed_vec(),
        ),
        max_priority_fee: Bytes::from(U256::from(1_000_000_000u64).to_be_bytes_trimmed_vec()),
        blob_hashes: vec![],
    };
    let h = t.signature_hash();
    let (sig, id) = k.sign_prehash_recoverable(h.as_slice()).unwrap();
    let mut d = t.frames[0].data[..64].to_vec();
    d.push(id.to_byte());
    d.extend_from_slice(&sig.to_bytes());
    t.frames[0].data = Bytes::from(d);
    Bytes::from(t.encode())
}

fn funded_world(sender: Address, as_candidate: bool) -> World {
    let mut w = World::default();
    w.accounts.insert(
        sender,
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(21))),
            ..Account::default()
        },
    );
    if as_candidate {
        let mut k = [0u8; 64];
        k[12..32].copy_from_slice(sender.as_slice());
        k[63] = 1;
        w.slots.insert(
            (Address::with_last_byte(0x88), keccak256(k)),
            U256::from_be_slice(Address::repeat_byte(0x0e).into_word().as_slice()),
        );
    }
    w
}

fn run_at(spec: &ChainSpec, world: &World, number: u64, raw: Bytes) -> Result<(), ExecError> {
    outcome_at(spec, world, number, raw).map(|_| ())
}

fn outcome_at(
    spec: &ChainSpec,
    world: &World,
    number: u64,
    raw: Bytes,
) -> Result<BlockOutcome, ExecError> {
    let parent = Header {
        number: number.saturating_sub(1),
        gas_limit: 30_000_000,
        ..Default::default()
    };
    let header = Header {
        number,
        gas_limit: 30_000_000,
        timestamp: 100,
        base_fee: Some(U256::from(12_500_000_000u64)),
        ..Default::default()
    };
    let body = Body {
        transactions: vec![raw],
        uncles: vec![],
        withdrawals: Some(vec![]),
        epoch_proof: None,
    };
    execute_unsealed(spec, world, &header, Address::ZERO, &body, &parent, world)
}

#[test]
fn qnet_rules_activate_ecdsa_freeze_and_restricted_ecrecover_at_stage3() {
    let qnet = Network::Qnet.spec();
    let r_before = rules_at(&qnet, 7199, 0, U256::ONE).unwrap();
    let r_stage3 = rules_at(&qnet, 7200, 0, U256::ONE).unwrap();
    let r_stage4 = rules_at(&qnet, 8100, 0, U256::ONE).unwrap();

    assert!(!r_before.restricted_ecrecover);
    assert_eq!(r_stage3.restricted_ecrecover, cfg!(feature = "pq-devnet"));
    assert_eq!(r_stage4.restricted_ecrecover, cfg!(feature = "pq-devnet"));

    assert!(!r_before.ecdsa_freeze);
    assert_eq!(r_stage3.ecdsa_freeze, cfg!(feature = "pq-devnet"));
    assert_eq!(r_stage4.ecdsa_freeze, cfg!(feature = "pq-devnet"));

    // Mainnet (50) and Apothem (51) never freeze ECDSA.
    for net in [Network::Mainnet, Network::Apothem] {
        let s = net.spec();
        for n in [0, 7200, 8100, 100_000_000] {
            assert!(!ecdsa_freeze_at(&s, n), "{} at {n}", net.name());
        }
    }
}

#[test]
fn classical_ecdsa_txs_pass_before_stage3_and_reject_in_stage3_and_stage4() {
    let spec = v05_spec();
    let k = key(7);
    let sender = address_of(&k);
    let world = funded_world(sender, false);

    let cases: Vec<(u8, Bytes)> = vec![
        (0, legacy_tx(&k, spec.chain_id, TARGET, 20_000_000_000)),
        (1, eip2930_tx(&k, spec.chain_id, TARGET)),
        (2, eip1559_tx(&k, spec.chain_id, TARGET)),
        (4, eip7702_tx(&k, spec.chain_id, TARGET)),
    ];

    for (ty, raw) in &cases {
        run_at(&spec, &world, STAGE3 - 1, raw.clone())
            .unwrap_or_else(|e| panic!("type 0x{ty:02x} should pass before Stage 3: {e:?}"));

        for n in [STAGE3, STAGE4] {
            let err = run_at(&spec, &world, n, raw.clone()).unwrap_err();
            assert!(
                matches!(err, ExecError::Tx { index: 0, error: TxError::Type(t) } if t == *ty),
                "type 0x{ty:02x} at block {n}: expected TxError::Type({ty}), got {err:?}"
            );
        }
    }
}

/// A type-2 transaction between Stage 3 and `pqEcdsaFreezeBlock` is accepted in a block
/// (blocks `N - 1` and earlier), and refused at the row `N` and after it. With the row never, a
/// block keeps it at Stage 3 and Stage 4.
#[test]
fn block_freeze_waits_for_its_own_row() {
    const FREEZE: u64 = 15;
    let k = key(13);
    let sender = address_of(&k);
    let world = funded_world(sender, false);
    let mut spec = v05_spec();
    let raw = eip1559_tx(&k, spec.chain_id, TARGET);
    spec.pq_ecdsa_freeze_block = ForkBlock::At(FREEZE);
    for n in [STAGE3, FREEZE - 1] {
        run_at(&spec, &world, n, raw.clone())
            .unwrap_or_else(|e| panic!("type 0x02 before the row, block {n}: {e:?}"));
    }
    for n in [FREEZE, STAGE4] {
        let err = run_at(&spec, &world, n, raw.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                ExecError::Tx {
                    index: 0,
                    error: TxError::Type(2)
                }
            ),
            "block {n}: {err:?}"
        );
    }
    spec.pq_ecdsa_freeze_block = ForkBlock::Never;
    for n in [STAGE3, STAGE4, 1_000] {
        run_at(&spec, &world, n, raw.clone())
            .unwrap_or_else(|e| panic!("type 0x02 with the row never, block {n}: {e:?}"));
    }
}

/// The 5051 row is above the last classical transaction of the live chain (block
/// 19,095), so blocks 8141 and 19095 stay valid; the pool freeze still starts at Stage 3.
#[test]
fn qnet_block_freeze_row_is_after_the_live_classical_transactions() {
    let qnet = Network::Qnet.spec();
    let on = cfg!(feature = "pq-devnet");
    let row = if on {
        ForkBlock::At(28_800)
    } else {
        ForkBlock::Never
    };
    assert_eq!(qnet.pq_ecdsa_freeze_block, row);
    for n in [7200, 8141, 19_095, 28_799] {
        assert!(!ecdsa_freeze_block_at(&qnet, n), "block {n}");
        assert_eq!(ecdsa_freeze_at(&qnet, n), on, "block {n}");
    }
    assert_eq!(ecdsa_freeze_block_at(&qnet, 28_800), on);
}

#[test]
fn eip8141_frame_tx_continues_to_pass_in_stage3_and_stage4() {
    let spec = v05_spec();
    let k = key(9);
    let sender = address_of(&k);
    let world = funded_world(sender, false);
    let raw = frame_tx(&k, spec.chain_id);

    for n in [STAGE3 - 1, STAGE3, STAGE4] {
        run_at(&spec, &world, n, raw.clone())
            .unwrap_or_else(|e| panic!("type 0x06 frame tx should pass at block {n}: {e:?}"));
    }
}

#[test]
fn ecdsa_set_delegate_frame_is_refused_from_the_frame_freeze_row() {
    const FREEZE: u64 = 15;
    let mut spec = v05_spec();
    let k = key(9);
    let sender = address_of(&k);
    let world = funded_world(sender, false);
    let mut data = SET_DELEGATE_SELECTOR.to_vec();
    data.extend_from_slice(TARGET.as_slice());
    let raw = frame_tx_with(
        &k,
        spec.chain_id,
        Some(Frame {
            mode: Mode::Sender,
            flags: 0,
            to: Some(sender),
            execution_gas: 100_000,
            state_gas: 2 * AUTH_BASE,
            value: U256::ZERO,
            data: data.into(),
        }),
    );
    let delegated = keccak256([&[0xef, 0x01, 0x01][..], TARGET.as_slice()].concat());
    let installs = |spec: &ChainSpec, n| {
        let out = outcome_at(spec, &world, n, raw.clone())
            .unwrap_or_else(|e| panic!("set-delegate frame at block {n}: {e:?}"));
        let code = out.diff.accounts[&sender].as_ref().unwrap().code_hash;
        assert_eq!(code, delegated, "block {n}");
    };
    for n in [STAGE3, STAGE4] {
        installs(&spec, n);
    }
    spec.pq_frame_ecdsa_freeze_block = ForkBlock::At(FREEZE);
    for n in [STAGE3 - 1, STAGE3, FREEZE - 1] {
        installs(&spec, n);
    }
    for n in [FREEZE, STAGE4] {
        let err = outcome_at(&spec, &world, n, raw.clone())
            .map(|_| ())
            .unwrap_err();
        assert!(
            matches!(
                err,
                ExecError::Tx {
                    index: 0,
                    error: TxError::Frame(FrameError::Execution("VERIFY frame failed"))
                }
            ),
            "block {n}: {err:?}"
        );
    }
}

#[test]
fn no_built_in_network_sets_the_frame_freeze_row() {
    for net in [Network::Mainnet, Network::Apothem, Network::Qnet] {
        let s = net.spec();
        assert_eq!(s.pq_frame_ecdsa_freeze_block, ForkBlock::Never);
        for n in [7_200, 8_100, 278_100, u64::MAX] {
            assert!(!frame_ecdsa_freeze_at(&s, n), "{} at {n}", net.name());
            assert!(!rules_at(&s, n, 0, U256::ONE).unwrap().frame_ecdsa_freeze);
        }
    }
}

#[test]
fn candidate_sign_tx_stays_admitted_in_stage3_and_stage4_while_non_candidate_is_refused() {
    let spec = v05_spec();
    let k = key(11);
    let sender = address_of(&k);
    let raw = legacy_tx(&k, spec.chain_id, xone_evm::route::BLOCK_SIGNERS, 0);

    let non_cand = funded_world(sender, false);
    let err = run_at(&spec, &non_cand, STAGE3, raw.clone()).unwrap_err();
    assert!(
        matches!(
            err,
            ExecError::Tx {
                index: 0,
                error: TxError::Type(0)
            }
        ),
        "non-candidate 0x89 tx must be refused in Stage 3, got {err:?}"
    );

    let cand = funded_world(sender, true);
    for n in [STAGE3, STAGE4] {
        run_at(&spec, &cand, n, raw.clone())
            .unwrap_or_else(|e| panic!("0x88 candidate SignTx should pass at block {n}: {e:?}"));
    }
}
