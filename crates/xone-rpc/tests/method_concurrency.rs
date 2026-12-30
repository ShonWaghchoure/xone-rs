#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `Limits::method_concurrency` (`--rpc.method-concurrency`): a method at its cap is -32005,
//! other methods and a method below its cap still run.

mod common;
use common::{Chain, Cons, Net, St};

use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use xone_rpc::{
    api::{Backend, PoolApi},
    server::{Limits, Rpc},
};

struct Pool {
    pending: BTreeMap<Address, Vec<Bytes>>,
}

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (self.pending.values().map(Vec::len).sum(), 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        (self.pending.clone(), BTreeMap::new())
    }
    fn add_raw(&self, _: &[u8]) -> Result<B256, String> {
        Err("nonce too low".into())
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

fn rpc(cap: Option<usize>) -> Arc<Rpc> {
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(xone_chainspec::apothem())),
            state: Arc::new(St),
            pool: Arc::new(Pool {
                pending: BTreeMap::new(),
            }),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits {
            method_concurrency: cap
                .map(|n| ("eth_chainId".to_owned(), n))
                .into_iter()
                .collect(),
            ..Limits::default()
        },
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned(), "txpool".to_owned(), "debug".to_owned()])
            .expect("known namespace");
    r
}

fn raw_response(r: &Rpc, method: &str, params: Value) -> String {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    String::from_utf8(
        r.handle_bytes(body.to_string().as_bytes())
            .expect("a response"),
    )
    .unwrap()
}

#[test]
fn a_method_at_its_concurrency_cap_is_refused_and_others_run() {
    let open = rpc(None);
    assert!(raw_response(&open, "eth_chainId", json!([])).contains("result"));
    let capped = rpc(Some(0));
    let refused = raw_response(&capped, "eth_chainId", json!([]));
    assert!(
        refused.contains("-32005") && refused.contains("concurrency limit"),
        "{refused}"
    );
    assert!(raw_response(&capped, "eth_blockNumber", json!([])).contains("result"));
    // a cap of 1 with nothing running lets the call through, and the slot is free again after it
    let one = rpc(Some(1));
    for _ in 0..3 {
        assert!(raw_response(&one, "eth_chainId", json!([])).contains("result"));
    }
}
