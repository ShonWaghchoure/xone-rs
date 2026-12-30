#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! A GraphQL document is checked whole before a resolver runs. The expected outcomes are the
//! answers of geth v1.17.12 (graphql-go v1.3.0) to the same documents, except where a line says so.

mod common;
use common::{Chain, Cons, Net, St};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Encodable;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use xone_primitives::Header;
use xone_rpc::{
    api::{Backend, PoolApi},
    server::{Limits, Rpc},
};

#[derive(Default)]
struct Pool(Mutex<Vec<Bytes>>);

impl Pool {
    fn took(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl PoolApi for Pool {
    fn status(&self) -> (usize, usize) {
        (0, 0)
    }
    fn content(&self) -> (BTreeMap<Address, Vec<Bytes>>, BTreeMap<Address, Vec<Bytes>>) {
        Default::default()
    }
    fn add_raw(&self, raw: &[u8]) -> Result<B256, String> {
        self.0.lock().unwrap().push(Bytes::copy_from_slice(raw));
        Ok(keccak256(raw))
    }
    fn pending_nonce(&self, _: Address) -> Option<u64> {
        None
    }
    fn gas_price(&self) -> U256 {
        U256::from(1u64)
    }
}

fn chain() -> Chain {
    Chain::new(xone_chainspec::apothem())
}

fn rpc(chain: Chain, limits: Limits) -> (Arc<Rpc>, Arc<Pool>) {
    let pool = Arc::new(Pool::default());
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(chain),
            state: Arc::new(St),
            pool: pool.clone(),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    );
    Arc::get_mut(&mut r).expect("unshared").graphql = true;
    (r, pool)
}

fn send(r: &Arc<Rpc>, body: &Value) -> Value {
    let reply = xone_rpc::graphql::serve(r, &r.new_conn(8), body.to_string().into_bytes());
    serde_json::from_slice(&reply.body.expect("a body")).expect("json")
}

fn gql(r: &Arc<Rpc>, query: &str) -> Value {
    send(r, &json!({ "query": query }))
}

fn refused(v: &Value, want: &str, q: &str) {
    assert_eq!(v["errors"][0]["message"], want, "{q}: {v}");
    assert!(v.get("data").is_none(), "{q}: {v}");
}

fn unknown(field: &str, ty: &str) -> String {
    format!("Cannot query field \"{field}\" on type \"{ty}\".")
}

fn rlp_list(fields: &[&dyn Encodable]) -> Vec<u8> {
    let mut body = Vec::new();
    for f in fields {
        f.encode(&mut body);
    }
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    out
}

#[test]
fn a_mutation_that_geth_refuses_sends_no_transaction() {
    let (r, pool) = rpc(chain(), Limits::default());
    let tx = "sendRawTransaction(data:\"0x0101\")";
    for (q, name, want) in [
        (
            format!("mutation{{{tx} nope}}"),
            Value::Null,
            unknown("nope", "Mutation"),
        ),
        (
            format!("mutation{{{tx} chainID}}"),
            Value::Null,
            unknown("chainID", "Mutation"),
        ),
        (
            format!("mutation{{{tx}{{x}}}}"),
            Value::Null,
            "Field \"sendRawTransaction\" must not have a selection since its type has no subfields."
                .to_owned(),
        ),
        (
            format!("mutation A{{{tx}}} query B{{nope}}"),
            json!("A"),
            unknown("nope", "Query"),
        ),
        (
            format!("query B{{block}} mutation A{{{tx}}}"),
            json!("A"),
            "Field \"block\" of type \"Block\" must have a selection of subfields. Did you mean \"block { ... }\"?"
                .to_owned(),
        ),
        (
            format!("{{{tx}}}"),
            Value::Null,
            unknown("sendRawTransaction", "Query"),
        ),
    ] {
        let v = send(&r, &json!({ "query": q, "operationName": name }));
        refused(&v, &want, &q);
        assert_eq!(pool.took(), 0, "{q}");
    }
    let hash = format!("{:#x}", keccak256([1u8, 1]));
    assert_eq!(
        gql(&r, &format!("mutation{{{tx}}}")),
        json!({ "data": { "sendRawTransaction": hash } })
    );
    assert_eq!(pool.took(), 1);
}

#[test]
fn unknown_fields_and_wrong_sub_selections_are_refused_as_in_geth() {
    let (r, _) = rpc(chain(), Limits::default());
    let missing = |f: &str, ty: &str| {
        format!("Field \"{f}\" of type \"{ty}\" must have a selection of subfields. Did you mean \"{f} {{ ... }}\"?")
    };
    let extra = |f: &str| {
        format!("Field \"{f}\" must not have a selection since its type has no subfields.")
    };
    let any = "0x0000000000000000000000000000000000000000000000000000000000000001";
    for (q, want) in [
        ("{block{number nope}}", unknown("nope", "Block")),
        ("{block(number:-1){nope}}", unknown("nope", "Block")),
        ("{syncing{currentBlock nope}}", unknown("nope", "SyncState")),
        (
            "{block{transactions{accessList{address nope}}}}",
            unknown("nope", "AccessTuple"),
        ),
        (
            "{block{withdrawals{index nope}}}",
            unknown("nope", "Withdrawal"),
        ),
        (
            "{block{call(data:{}){nope}}}",
            unknown("nope", "CallResult"),
        ),
        (
            &format!("{{transaction(hash:\"{any}\"){{nope}}}}"),
            unknown("nope", "Transaction"),
        ),
        ("{block}", missing("block", "Block")),
        ("{block{}}", missing("block", "Block")),
        ("{block{parent{parent}}}", missing("parent", "Block")),
        ("{syncing}", missing("syncing", "SyncState")),
        ("{pending}", missing("pending", "Pending")),
        (
            "{block{transactions{accessList}}}",
            missing("accessList", "AccessTuple"),
        ),
        ("{block{number{x}}}", extra("number")),
        ("{chainID{x}}", extra("chainID")),
        (
            "{block{transactions{accessList{address{x}}}}}",
            extra("address"),
        ),
    ] {
        refused(&gql(&r, q), &want, q);
    }
    for (q, want) in [
        (
            "{block{number{}}}",
            json!({ "block": { "number": "0x64" } }),
        ),
        ("{syncing{currentBlock}}", json!({ "syncing": null })),
        (
            "{block{slotNumber blockAccessListHash}}",
            json!({ "block": { "slotNumber": null, "blockAccessListHash": null } }),
        ),
    ] {
        assert_eq!(gql(&r, q), json!({ "data": want }), "{q}");
    }
    assert_eq!(
        gql(&r, "{block{totalDifficulty}}"),
        json!({ "data": { "block": { "totalDifficulty": null } } }),
        "not in geth's schema, kept here"
    );
}

#[test]
fn syncing_access_lists_and_withdrawals_return_the_selected_fields() {
    let to = Address::repeat_byte(0x11);
    let key = B256::repeat_byte(0x22);
    let one = U256::from(1u64);
    let access = rlp_list(&[&to, &vec![key]]);
    let mut list = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: access.len(),
    }
    .encode(&mut list);
    list.extend(access);
    struct Raw(Vec<u8>);
    impl Encodable for Raw {
        fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
            out.put_slice(&self.0);
        }
    }
    let mut raw = vec![1u8];
    raw.extend(rlp_list(&[
        &51u64,
        &0u64,
        &1u64,
        &30_000u64,
        &to,
        &0u64,
        &Bytes::new(),
        &Raw(list),
        &0u64,
        &one,
        &one,
    ]));
    let mut c = Chain::with_blocks(xone_chainspec::apothem(), 100, vec![raw.into()]);
    c.sync = Some((1, 2, 3));
    let (r, _) = rpc(c, Limits::default());
    for (q, want) in [
        (
            "{syncing{currentBlock}}",
            json!({ "syncing": { "currentBlock": "0x2" } }),
        ),
        (
            "{s:syncing{h:highestBlock startingBlock}}",
            json!({ "s": { "h": "0x3", "startingBlock": "0x1" } }),
        ),
        (
            "{block{transactions{accessList{address}}}}",
            json!({ "block": { "transactions": [{ "accessList": [{ "address": to }] }] } }),
        ),
        (
            "{block{transactions{accessList{k:storageKeys}}}}",
            json!({ "block": { "transactions": [{ "accessList": [{ "k": [key] }] }] } }),
        ),
    ] {
        assert_eq!(gql(&r, q), json!({ "data": want }), "{q}");
    }

    let mut c = Chain::with_headers(xone_chainspec::apothem(), |n| Header {
        withdrawals_hash: Some(B256::ZERO),
        ..common::header(n)
    });
    c.withdrawals = Some(vec![rlp_list(&[&1u64, &2u64, &to, &3u64]).into()]);
    let (r, _) = rpc(c, Limits::default());
    assert_eq!(
        gql(&r, "{block{withdrawals{v:validator amount}}}"),
        json!({ "data": { "block": { "withdrawals": [{ "v": "0x2", "amount": "0x3" }] } } })
    );
}

#[test]
fn a_logs_range_above_the_head_is_refused_as_in_geth() {
    let (r, _) = rpc(chain(), Limits::default());
    for (q, path) in [
        ("{logs(filter:{fromBlock:101,toBlock:101}){index}}", "logs"),
        ("{x:logs(filter:{fromBlock:0,toBlock:101}){index}}", "x"),
        (
            "{chainID logs(filter:{fromBlock:100,toBlock:200}){index}}",
            "logs",
        ),
        ("{logs(filter:{toBlock:101}){index}}", "logs"),
    ] {
        let v = gql(&r, q);
        assert_eq!(
            v["errors"][0]["message"], "block range extends beyond current head block",
            "{q}: {v}"
        );
        assert_eq!(v["errors"][0]["path"], json!([path]), "{q}: {v}");
        assert_eq!(v.get("data"), Some(&Value::Null), "{q}: {v}");
    }
    for q in [
        "{logs(filter:{fromBlock:0,toBlock:100}){index}}",
        "{logs(filter:{fromBlock:100,toBlock:100}){index}}",
        "{logs(filter:{toBlock:100}){index}}",
        "{logs(filter:{}){index}}",
    ] {
        assert_eq!(gql(&r, q), json!({ "data": { "logs": [] } }), "{q}");
    }
    let (r, _) = rpc(
        chain(),
        Limits {
            logs_blocks: 10,
            ..Limits::default()
        },
    );
    let v = gql(&r, "{logs(filter:{fromBlock:0,toBlock:101}){index}}");
    assert_eq!(
        v["errors"][0]["message"], "exceed maximum block range: 10",
        "{v}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_get_request_uses_its_operation_name_and_variables() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (r, _) = rpc(chain(), Limits::default());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ls.local_addr().unwrap();
    let server = tokio::spawn(xone_rpc::transport::serve_http(r, ls));
    let by_number = "query=query($n:Long){block(number:$n){number}}";
    let two = "query=query%20A{block(number:1){number}}+query%20B{block(number:2){number}}";
    let number = |n: &str| json!({ "data": { "block": { "number": n } } });
    let error = |m: &str| json!({ "errors": [{ "message": m }] });
    for (params, status, want) in [
        (
            format!("{by_number}&variables=%7B%22n%22%3A7%7D"),
            200,
            number("0x7"),
        ),
        (
            format!("variables={{%22n%22:%220x9%22}}&{by_number}"),
            200,
            number("0x9"),
        ),
        (by_number.to_owned(), 200, number("0x64")),
        (
            format!("{by_number}&variables=&operationName="),
            200,
            number("0x64"),
        ),
        (format!("{by_number}&variables=null"), 200, number("0x64")),
        (format!("{two}&operationName=B"), 200, number("0x2")),
        (
            format!("{by_number}&variables={{n"),
            400,
            error("variables must be an object"),
        ),
        (
            format!("{by_number}&variables=[7]"),
            400,
            error("variables must be an object"),
        ),
    ] {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!(
                "GET /graphql?{params} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let (head, body) = out.split_once("\r\n\r\n").expect("a response");
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status} ")),
            "{params}: {out}"
        );
        let body: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        assert_eq!(body, want, "{params}: {out}");
    }
    server.abort();
}
