#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `--rpc.txforward` with the default local pool: the pool checks a transaction without adding
//! it, the upstream is asked, and only a transaction the upstream accepts is added to the local
//! pool. `eth_sendRawTransactionSync` is forwarded the same way, before its receipt wait.

mod common;
use common::{Chain, Cons, Net, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex,
    },
};
use xone_rpc::{
    api::{Backend, PoolApi},
    historical::{Forward, TxError},
    server::{Limits, Rpc},
    txforward::TxForward,
};

#[derive(Default)]
struct Pool {
    checks: AtomicU32,
    adds: AtomicU32,
}

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        (BTreeMap::new(), BTreeMap::new())
    }
    fn add_raw(&self, raw: &[u8]) -> Result<B256, String> {
        self.adds.fetch_add(1, Ordering::SeqCst);
        Ok(alloy_primitives::keccak256(raw))
    }
    fn check_raw(&self, raw: &[u8]) -> Result<B256, String> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        Ok(alloy_primitives::keccak256(raw))
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

struct Up {
    calls: Mutex<Vec<(String, Value)>>,
    answer: Value,
    pool: Arc<Pool>,
    /// Local additions seen while the upstream request ran.
    adds_during: AtomicU32,
}

impl Forward for Up {
    fn forward(&self, _: &str, _: &Value) -> Result<Value, String> {
        unreachable!("a write goes through forward_tx")
    }
    fn forward_tx(&self, method: &str, params: &Value) -> Result<Value, TxError> {
        self.adds_during
            .fetch_max(self.pool.adds.load(Ordering::SeqCst), Ordering::SeqCst);
        self.calls
            .lock()
            .unwrap()
            .push((method.to_owned(), params.clone()));
        Ok(self.answer.clone())
    }
}

fn node(answer: Value) -> (Arc<Rpc>, Arc<Pool>, Arc<Up>) {
    let pool = Arc::new(Pool::default());
    let up = Arc::new(Up {
        calls: Mutex::new(Vec::new()),
        answer,
        pool: pool.clone(),
        adds_during: AtomicU32::new(0),
    });
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem())),
            state: Arc::new(St),
            pool: pool.clone(),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits {
            txforward: TxForward(Some(up.clone()), Arc::default()),
            txforward_local: true,
            tx_sync_default_timeout: std::time::Duration::from_millis(50),
            ..Limits::default()
        },
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned()]).expect("known namespace");
    (r, pool, up)
}

fn ask(r: &Rpc, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    serde_json::from_slice(&r.handle_bytes(body.to_string().as_bytes()).unwrap()).unwrap()
}

#[test]
fn an_upstream_rejection_leaves_the_local_pool_unchanged() {
    let (r, pool, up) = node(json!({"error": {"code": -32000, "message": "nonce too low"}}));
    for method in ["eth_sendRawTransaction", "eth_sendRawTransactionSync"] {
        let out = ask(&r, method, json!(["0x02c0"]));
        assert_eq!(out["error"]["message"], "nonce too low", "{out}");
    }
    assert_eq!(up.calls.lock().unwrap().len(), 2);
    assert_eq!(pool.checks.load(Ordering::SeqCst), 2);
    assert_eq!(
        pool.adds.load(Ordering::SeqCst),
        0,
        "a rejected transaction was added to the local pool"
    );
}

#[test]
fn an_accepted_transaction_is_added_locally_only_after_the_upstream_accepts() {
    let (r, pool, up) = node(json!({"result": "0xup"}));
    let out = ask(&r, "eth_sendRawTransaction", json!(["0x02c0"]));
    assert_eq!(out["result"], "0xup", "{out}");
    assert_eq!(
        up.adds_during.load(Ordering::SeqCst),
        0,
        "added before the upstream answered"
    );
    assert_eq!(pool.adds.load(Ordering::SeqCst), 1);
}

#[test]
fn send_raw_transaction_sync_is_forwarded_as_eth_send_raw_transaction() {
    let (r, pool, up) = node(json!({"result": "0xup"}));
    // no receipt in the fake chain: the wait ends with its timeout error, after the forward
    let out = ask(&r, "eth_sendRawTransactionSync", json!(["0x02c0", 10]));
    assert!(
        out.get("error").is_some() || out.get("result").is_some(),
        "{out}"
    );
    let calls = up.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1, "{out}");
    assert_eq!(calls[0].0, "eth_sendRawTransaction");
    assert_eq!(
        calls[0].1,
        json!(["0x02c0"]),
        "only the raw transaction goes upstream"
    );
    assert_eq!(up.adds_during.load(Ordering::SeqCst), 0);
    assert_eq!(pool.adds.load(Ordering::SeqCst), 1);
}
