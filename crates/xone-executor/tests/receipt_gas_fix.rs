#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! `receiptGasFixBlock`: which EIP-8037 counter the receipt of a 0x89 sign transaction carries in
//! an Amsterdam block. Below the row (and with no row) it is the block gas `max(execution, state)`,
//! as QNet 5051 history has; from the row it is the receipt total, so `cumulativeGasUsed` never
//! goes down. The header `gasUsed` is the block gas under both rules. The QNet 5051 block 65,656
//! vector pins the receipt root of each rule.

mod support;

use alloy_primitives::{b256, keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use support::World;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_evm::special::{apply_sign_tx, Receipt};
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

const N: u64 = 10;
const FEE: u128 = 1_000_000_000_000;
const BLOCK_SIGNERS: Address = Address::with_last_byte(0x89);
/// PUSH1 1 PUSH1 0 SSTORE STOP: one new storage word, which pays EIP-8037 state gas.
const STORE: [u8; 6] = [0x60, 0x01, 0x60, 0x00, 0x55, 0x00];
const STORER: Address = Address::with_last_byte(0x99);

fn key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn sender() -> Address {
    let pk = key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

/// A signed EIP-155 legacy transaction with no value and no data.
fn signed(to: Address, nonce: u64, chain_id: u64) -> Bytes {
    signed_call(to, nonce, chain_id, U256::ZERO, Bytes::new())
}

fn signed_call(to: Address, nonce: u64, chain_id: u64, value: U256, data: Bytes) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct L {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let mut l = L {
        nonce,
        gas_price: FEE,
        gas: 500_000,
        to,
        value,
        data,
        v: U256::from(chain_id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) = key()
        .sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

/// The devnet with Prague and Amsterdam from block 0 and `row` as its `receiptGasFixBlock`.
fn spec(row: ForkBlock) -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.amsterdam = ForkBlock::At(0);
    s.receipt_gas_fix = row;
    s
}

fn funded_world(code: Bytes) -> World {
    let mut w = World::default();
    w.accounts.insert(
        sender(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    w.accounts.insert(
        STORER,
        Account {
            nonce: 1,
            code_hash: keccak256(&code),
            ..Account::default()
        },
    );
    w.codes.insert(keccak256(&code), code);
    w
}

fn execute(spec: &ChainSpec, w: &World, number: u64, body: &Body) -> BlockOutcome {
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from);
    let parent = Header {
        number: number - 1,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number,
        gas_limit: 30_000_000,
        timestamp: number,
        base_fee,
        ..Header::default()
    };
    execute_unsealed(spec, w, &header, Address::ZERO, body, &parent, w).expect("the block executes")
}

/// Block `N`, the 65,656 shape: two sign transactions, a call that writes a new storage word,
/// then two more sign transactions.
fn run(spec: &ChainSpec) -> BlockOutcome {
    let id = spec.chain_id;
    let body = Body {
        transactions: vec![
            signed(BLOCK_SIGNERS, 0, id),
            signed(BLOCK_SIGNERS, 1, id),
            signed(STORER, 2, id),
            signed(BLOCK_SIGNERS, 3, id),
            signed(BLOCK_SIGNERS, 4, id),
        ],
        uncles: vec![],
        withdrawals: None,
        epoch_proof: None,
    };
    execute(spec, &funded_world(Bytes::from_static(&STORE)), N, &body)
}

fn qnet_fixture() -> ChainSpec {
    let mut spec = xone_chainspec::qnet();
    // No quorum certificates or reward history in this single-transaction fixture.
    spec.xdpos.v2 = None;
    spec.xdpos.reward_checkpoint = 10_000;
    spec
}

/// EIP-7708. STOP emits no contract logs, so the only possible log is the transfer.
#[test]
fn qnet_transfer_logs_start_at_amsterdam() {
    let spec = qnet_fixture();
    let world = funded_world(Bytes::from_static(&[0x00]));
    let from = sender();
    for (to, value) in [
        (STORER, U256::from(1)),
        (STORER, U256::ZERO),
        (from, U256::from(1)),
    ] {
        let body = Body {
            transactions: vec![signed_call(to, 0, spec.chain_id, value, Bytes::new())],
            ..Body::default()
        };
        for number in [4_499, 4_500] {
            let out = execute(&spec, &world, number, &body);
            let receipt = out.receipts.first().unwrap();
            assert!(receipt.success);
            let emits = number == 4_500 && to == STORER && !value.is_zero();
            assert_eq!(
                receipt.logs.len(),
                usize::from(emits),
                "block {number}, to {to}, value {value}"
            );
            if emits {
                let log = &receipt.logs[0];
                assert_eq!(
                    log.address,
                    alloy_primitives::address!("fffffffffffffffffffffffffffffffffffffffe")
                );
                assert_eq!(
                    log.data.topics(),
                    &[
                        keccak256("Transfer(address,address,uint256)"),
                        from.into_word(),
                        to.into_word()
                    ]
                );
                assert_eq!(log.data.data.as_ref(), &value.to_be_bytes::<32>());
            }
        }
    }
}

/// EIP-7976. STOP consumes no execution gas, so the calldata floor sets both totals.
#[test]
fn qnet_calldata_floor_sets_receipt_and_header_gas_at_amsterdam() {
    let spec = qnet_fixture();
    let world = funded_world(Bytes::from_static(&[0x00]));
    for (byte, before) in [(0, 31_000), (1, 61_000)] {
        let data = Bytes::from(vec![byte; 1_000]);
        let body = Body {
            transactions: vec![signed_call(STORER, 0, spec.chain_id, U256::ZERO, data)],
            ..Body::default()
        };
        for (number, floor) in [(4_499, before), (4_500, 79_000)] {
            let out = execute(&spec, &world, number, &body);
            let receipt = out.receipts.first().unwrap();
            assert!(receipt.success);
            assert_eq!(receipt.gas_used, floor, "block {number}, byte {byte}");
            assert_eq!(out.gas_used, floor, "block {number}, byte {byte}");
        }
    }
}

/// EIP-7778. Clearing a nonzero slot costs the same up front as overwriting it.
/// Only the clear earns a refund. Amsterdam keeps that refund out of the header.
#[test]
fn qnet_amsterdam_excludes_storage_refunds_from_block_gas() {
    let spec = qnet_fixture();
    let body = Body {
        transactions: vec![signed(STORER, 0, spec.chain_id)],
        ..Body::default()
    };
    let store = |number, value| {
        let mut code = STORE;
        code[1] = value;
        let mut w = funded_world(Bytes::from(code.to_vec()));
        w.slots.insert((STORER, B256::ZERO), U256::from(2));
        let out = execute(&spec, &w, number, &body);
        let receipt = out.receipts.first().unwrap();
        assert!(receipt.success);
        assert_eq!(receipt.gas_used, receipt.cumulative_gas_used);
        (out.gas_used, receipt.gas_used)
    };
    for number in [4_499, 4_500] {
        let (gross, overwrite) = store(number, 1);
        let (header, clear) = store(number, 0);
        assert_eq!(gross, overwrite);
        assert!(
            clear < overwrite,
            "the clear must earn a refund at {number}"
        );
        assert_eq!(header, if number == 4_499 { clear } else { gross });
    }
}

fn cumulative(out: &BlockOutcome) -> Vec<u64> {
    out.receipts.iter().map(|r| r.cumulative_gas_used).collect()
}

/// The counters of the shape: the call's receipt gas (the receipt total) and the block gas.
fn counters(out: &BlockOutcome) -> (u64, u64) {
    let (exec, state) = out.gas_dims.expect("an Amsterdam block");
    let total = out.receipts[2].gas_used;
    assert!(
        state > 0 && total > exec.max(state),
        "{total} {exec} {state}"
    );
    (total, exec.max(state))
}

/// Unit test 1 (legacy): below the row, the sign receipts after the call carry the block gas, so
/// `cumulativeGasUsed` goes down by the state-gas split, as block 65,656 of QNet 5051 has.
#[test]
fn below_the_row_a_sign_receipt_carries_the_block_gas() {
    let out = run(&spec(ForkBlock::At(N + 1)));
    let (total, block) = counters(&out);
    assert_eq!(cumulative(&out), vec![0, 0, total, block, block]);
    assert_eq!(out.gas_used, block);
}

/// Unit test 2 (fix): at the row the sign receipts carry the receipt total, `cumulativeGasUsed`
/// never goes down, and each sign receipt derives 0 gas. The header gas is unchanged.
#[test]
fn from_the_row_cumulative_gas_never_goes_down() {
    for row in [N, 0] {
        let out = run(&spec(ForkBlock::At(row)));
        let (total, block) = counters(&out);
        let c = cumulative(&out);
        assert_eq!(c, vec![0, 0, total, total, total], "row {row}");
        assert!(c.windows(2).all(|w| w[0] <= w[1]), "{c:?}");
        assert_eq!(out.gas_used, block, "row {row}");
        let legacy = run(&spec(ForkBlock::At(N + 1)));
        assert_eq!(legacy.gas_used, out.gas_used);
        assert_eq!(legacy.state_root, out.state_root);
        assert_ne!(legacy.receipt_root, out.receipt_root);
    }
}

/// Unit test 3: a chain with no row keeps the legacy rule (no change for any running network).
#[test]
fn without_the_row_the_legacy_rule_stays() {
    let none = run(&spec(ForkBlock::Never));
    let legacy = run(&spec(ForkBlock::At(N + 1)));
    assert_eq!(cumulative(&none), cumulative(&legacy));
    assert_eq!(none.receipt_root, legacy.receipt_root);
}

/// QNet 5051 block 65,656: sign transactions 0 to 3, a `setOpening(bytes32)` call to 0x90 with
/// receipt gas 125,977 (header `gasUsed` 97,920), then sign transactions 5 to 8. The live chain's
/// `receiptsRoot` is the legacy rule's; the monotonic rule gives the legacy validator's root.
#[test]
fn block_65656_receipt_roots_of_each_rule() {
    const TOTAL: u64 = 125_977;
    const BLOCK: u64 = 97_920;
    let spec = xone_chainspec::devnet();
    let root = |after: u64| {
        let receipts: Vec<Receipt> = (0..9u64)
            .map(|i| match i {
                0..=3 => apply_sign_tx(&spec, 1, i, i, 0).unwrap().1,
                4 => Receipt::new(0, true, TOTAL, TOTAL, vec![]),
                _ => apply_sign_tx(&spec, 1, i, i, after).unwrap().1,
            })
            .collect();
        let enc: Vec<Bytes> = receipts.iter().map(|r| Bytes::from(r.encode())).collect();
        alloy_trie::root::ordered_trie_root_encoded(&enc)
    };
    let live: B256 = b256!("5933fa41fd8df9c9e7cca69175a23768b90cfd7136a8dda775c3dbde32651135");
    let monotonic: B256 = b256!("dfd6a3939e069135c472ee298aaa728a349f29f6682587001b14647626ec95b8");
    assert_eq!(root(BLOCK), live, "legacy rule");
    assert_eq!(root(TOTAL), monotonic, "monotonic rule");
}
