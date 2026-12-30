#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_sendRawTransaction` must refuse a transaction whose `to` is the XDC
//! BlockSigners or RandomizeSMC system contract, with the canonical message,
//! before the pool sees it. Any other destination still reaches the pool.

mod common;
use common::{ask, req, Chain, Cons, Net, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use xone_evm::route::{BLOCK_SIGNERS, RANDOMIZE, XDCX};
use xone_rpc::{
    api::{Backend, PoolApi},
    server::{Limits, Rpc},
};

const SPECIAL_MSG: &str =
    "don't allow transaction sent to BlockSigners & RandomizeSMC smart contract via API";

struct Pool {
    /// Times the pool was asked to admit a raw transaction.
    admitted: AtomicU64,
}

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        Default::default()
    }
    fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        Err("nonce too low".into())
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

/// Replay-protected legacy transaction (EIP-155 `v` for Apothem, chain id 51).
fn legacy_raw(to: Option<Address>) -> String {
    let mut body = Vec::new();
    0u64.encode(&mut body);
    1u64.encode(&mut body); // gas price
    21_000u64.encode(&mut body);
    match to {
        Some(a) => a.encode(&mut body),
        None => Bytes::new().encode(&mut body),
    }
    U256::ZERO.encode(&mut body);
    Bytes::new().encode(&mut body);
    (51u64 * 2 + 35).encode(&mut body);
    U256::from(1u64).encode(&mut body);
    U256::from(1u64).encode(&mut body);
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    format!("0x{}", alloy_primitives::hex::encode(out))
}

fn rpc() -> (Arc<Rpc>, Arc<Pool>) {
    rpc_with(Limits::default())
}

fn rpc_with(limits: Limits) -> (Arc<Rpc>, Arc<Pool>) {
    rpc_on(xone_chainspec::apothem(), limits)
}

fn rpc_on(spec: xone_chainspec::ChainSpec, limits: Limits) -> (Arc<Rpc>, Arc<Pool>) {
    let pool = Arc::new(Pool {
        admitted: AtomicU64::new(0),
    });
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(spec)),
            state: Arc::new(St),
            pool: pool.clone(),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned()]).expect("known namespace");
    (r, pool)
}

/// A protected legacy transaction to 0x89 or 0x90 must be refused with the
/// canonical string and must not reach the pool. A call to another address,
/// and a contract creation, still reach the pool.
#[test]
fn send_raw_transaction_refuses_a_tx_to_the_block_signers_or_randomize_contracts() {
    let (r, pool) = rpc();
    for to in [BLOCK_SIGNERS, RANDOMIZE] {
        let before = pool.admitted.load(Ordering::SeqCst);
        let o = ask(
            &r,
            req(1, "eth_sendRawTransaction", json!([legacy_raw(Some(to))])),
        );
        assert_eq!(o["error"]["message"], SPECIAL_MSG, "to={to:#x} -> {o}");
        assert!(o.get("result").is_none(), "to={to:#x} -> {o}");
        assert_eq!(
            pool.admitted.load(Ordering::SeqCst),
            before,
            "special destination {to:#x} reached the pool"
        );
    }

    let ordinary = [
        Some(Address::repeat_byte(0x11)),
        Some(XDCX),
        None, // contract creation
    ];
    for (i, to) in ordinary.into_iter().enumerate() {
        let before = pool.admitted.load(Ordering::SeqCst);
        let o = ask(
            &r,
            req(
                10 + u64::try_from(i).unwrap(),
                "eth_sendRawTransaction",
                json!([legacy_raw(to)]),
            ),
        );
        assert_eq!(
            o["error"]["message"], "nonce too low",
            "ordinary {to:?} -> {o}"
        );
        assert_eq!(
            pool.admitted.load(Ordering::SeqCst),
            before + 1,
            "ordinary {to:?} did not reach the pool"
        );
    }
}

/// On Ethereum rules 0x89 and 0x90 are ordinary addresses, as in go-ethereum.
#[test]
fn ethereum_rules_pass_a_tx_to_0x89_or_0x90_on_to_the_pool() {
    let (r, pool) = rpc_on(
        xone_chainspec::apothem().with_ethereum_rules(),
        Limits::default(),
    );
    for (n, to) in [(1, BLOCK_SIGNERS), (2, RANDOMIZE)] {
        let o = ask(
            &r,
            req(n, "eth_sendRawTransaction", json!([legacy_raw(Some(to))])),
        );
        assert_eq!(o["error"]["message"], "nonce too low", "to={to:#x} -> {o}");
        assert_eq!(pool.admitted.load(Ordering::SeqCst), n, "to={to:#x}");
    }
}

/// Type-6 transaction with a total `max_fee` in wei.
fn frame_raw(max_fee: U256) -> String {
    let f = xone_evm::frame::FrameTx {
        chain_id: 51,
        profile: xone_evm::frame::Profile::Hegota0,
        nonce_seq: 0,
        nonce_keys: vec![],
        sender: Address::repeat_byte(0x11),
        frames: vec![xone_evm::frame::Frame {
            mode: xone_evm::frame::Mode::Default,
            flags: 0,
            to: Some(Address::repeat_byte(0x22)),
            execution_gas: 50_000,
            state_gas: 0,
            value: U256::ZERO,
            data: Bytes::new(),
        }],
        max_fee: Bytes::from(max_fee.to_be_bytes_trimmed_vec()),
        max_priority_fee: Bytes::from(vec![1u8]),
        blob_hashes: vec![],
    };
    format!("0x{}", alloy_primitives::hex::encode(f.encode()))
}

/// The fee cap and the send policy read a frame transaction's `max_fee` as the total it is.
#[test]
fn a_frame_transaction_is_held_to_the_fee_cap_and_counted_by_the_send_policy() {
    let ether = U256::from(10u64).pow(U256::from(18u64));
    let dir = std::env::temp_dir().join(format!("xone-frame-fee-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (rules, journal) = (dir.join("rules"), dir.join("journal"));
    std::fs::write(
        &rules,
        format!("from {}\n", Address::repeat_byte(0x11)) + "cap 5 60\n",
    )
    .unwrap();
    let policy = xone_rpc::send_policy::SendPolicy::open(&rules, &journal, true).unwrap();
    let (r, pool) = rpc_with(Limits {
        send_policy: Some(Arc::new(policy)),
        ..Limits::default()
    });
    let send = |fee| {
        ask(
            &r,
            req(1, "eth_sendRawTransaction", json!([frame_raw(fee)])),
        )
    };

    let o = send(ether * U256::from(2u64));
    let msg = o["error"]["message"].as_str().unwrap();
    assert!(msg.contains("tx fee (2.00 XDC) exceeds"), "{o}");
    assert_eq!(pool.admitted.load(Ordering::SeqCst), 0);

    let o = send(ether);
    assert_eq!(o["error"]["message"], "nonce too low", "{o}");
    assert_eq!(pool.admitted.load(Ordering::SeqCst), 1);
    let spent = std::fs::read_to_string(&journal).unwrap();
    assert!(spent.contains(&ether.to_string()), "{spent}");
    std::fs::remove_dir_all(&dir).unwrap();
}
