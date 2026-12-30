#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! WP v0.6 `epochProofHash` on block responses: left out of JSON-RPC before the fork, emitted as a
//! `0x` 32-byte hash from the fork on; `null` in GraphQL before the fork and the hash after it.

mod common;
use common::{ask, req, Chain, Cons, Net, Pool, St};
use xone_rpc::api::Backend;

use alloy_primitives::B256;
use serde_json::{json, Value};
use std::sync::Arc;
use xone_chainspec::Network;
use xone_primitives::Header;
use xone_rpc::{json::header_json, server::Rpc};

const PROOF: B256 = B256::repeat_byte(0x5a);

fn pre_fork(n: u64) -> Header {
    Header {
        number: n,
        ..Header::default()
    }
}

fn post_fork_zero(n: u64) -> Header {
    Header {
        number: n,
        epoch_proof_hash: Some(B256::ZERO),
        ..Header::default()
    }
}

fn post_fork_proof(n: u64) -> Header {
    Header {
        number: n,
        epoch_proof_hash: Some(PROOF),
        ..Header::default()
    }
}

fn rpc(make_header: fn(u64) -> Header) -> Arc<Rpc> {
    Rpc::new(
        Backend {
            chain: Arc::new(Chain::with_headers(Network::Devnet.spec(), make_header)),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        xone_rpc::server::Limits::default(),
    )
}

fn gql(r: &Arc<Rpc>, query: &str) -> Value {
    let conn = r.new_conn(8);
    let body = serde_json::to_vec(&json!({"query": query})).expect("body");
    let reply = xone_rpc::graphql::serve(r, &conn, body);
    serde_json::from_slice(reply.body.as_deref().unwrap_or(b"{}")).expect("json")
}

#[test]
fn json_header_omits_epoch_proof_hash_before_the_fork_and_emits_it_after() {
    let pre = header_json(&pre_fork(5), pre_fork(5).hash());
    assert!(!pre.contains_key("epochProofHash"));

    let zero = header_json(&post_fork_zero(5), post_fork_zero(5).hash());
    assert_eq!(zero["epochProofHash"], json!(format!("{:#x}", B256::ZERO)));

    let proof = header_json(&post_fork_proof(5), post_fork_proof(5).hash());
    let v = proof["epochProofHash"].as_str().unwrap();
    assert_eq!(v, format!("{PROOF:#x}"));
    assert!(v.starts_with("0x") && v.len() == 66);
}

#[test]
fn eth_get_block_carries_epoch_proof_hash_only_after_the_fork() {
    let pre = rpc(pre_fork);
    for m in ["eth_getBlockByNumber", "eth_getBlockByHash"] {
        let sel = if m.ends_with("Number") {
            json!(["0x5", false])
        } else {
            json!([format!("{:#x}", pre_fork(5).hash()), false])
        };
        let b = ask(&pre, req(1, m, sel));
        assert!(b["result"].is_object(), "{m}: {b}");
        assert!(b["result"].get("epochProofHash").is_none(), "{m}: {b}");
    }

    for (zero, want) in [(true, B256::ZERO), (false, PROOF)] {
        let r = if zero {
            rpc(post_fork_zero)
        } else {
            rpc(post_fork_proof)
        };
        let by_number = ask(&r, req(1, "eth_getBlockByNumber", json!(["0x5", true])));
        assert_eq!(
            by_number["result"]["epochProofHash"],
            json!(format!("{want:#x}")),
            "{by_number}"
        );
        let by_hash = ask(
            &r,
            req(
                1,
                "eth_getBlockByHash",
                json!([
                    format!(
                        "{:#x}",
                        if zero {
                            post_fork_zero(5).hash()
                        } else {
                            post_fork_proof(5).hash()
                        }
                    ),
                    false
                ]),
            ),
        );
        assert_eq!(
            by_hash["result"]["epochProofHash"],
            json!(format!("{want:#x}")),
            "{by_hash}"
        );
    }
}

#[test]
fn graphql_block_epoch_proof_hash_is_null_before_the_fork_and_the_hash_after() {
    let q = "{ block(number: 5) { number epochProofHash } }";
    let pre = gql(&rpc(pre_fork), q);
    assert!(pre.get("errors").is_none(), "{pre}");
    assert_eq!(pre["data"]["block"]["epochProofHash"], Value::Null);

    let zero = gql(&rpc(post_fork_zero), q);
    assert_eq!(
        zero["data"]["block"]["epochProofHash"],
        json!(format!("{:#x}", B256::ZERO)),
        "{zero}"
    );
    let proof = gql(&rpc(post_fork_proof), q);
    assert_eq!(
        proof["data"]["block"]["epochProofHash"],
        json!(format!("{PROOF:#x}")),
        "{proof}"
    );
}
