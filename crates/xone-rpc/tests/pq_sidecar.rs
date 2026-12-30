#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! eth_getPqSidecar and XDPoS_getPqSidecar: the decoded WP v0.6 consensus sidecar of a block.

mod common;
use common::{ask, header, req, Chain, Net, Pool, St};

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Encodable, Header};
use serde_json::{json, Value};
use std::sync::Arc;
use xone_chainspec::Network;
use xone_rpc::{
    api::{Backend, ConsensusApi},
    server::{Limits, Rpc},
};

const MAGIC: &[u8; 8] = b"XONESC06";

/// Consensus fake holding one sidecar per block hash.
struct Sidecars(Vec<(B256, Vec<u8>)>);

impl ConsensusApi for Sidecars {
    fn snapshot(
        &self,
        hash: B256,
    ) -> Result<xone_consensus::v1::snapshot::Snapshot, xone_rpc::types::RpcError> {
        Ok(xone_consensus::v1::snapshot::Snapshot::new(1, hash, []))
    }
    fn masternodes(
        &self,
        _: B256,
    ) -> Result<Vec<alloy_primitives::Address>, xone_rpc::types::RpcError> {
        Ok(Vec::new())
    }
    fn round(&self, _: B256) -> Result<u64, xone_rpc::types::RpcError> {
        Ok(0)
    }
    fn penalties(
        &self,
        _: B256,
    ) -> Result<Vec<alloy_primitives::Address>, xone_rpc::types::RpcError> {
        Ok(Vec::new())
    }
    fn standbynodes(
        &self,
        _: B256,
    ) -> Result<Vec<alloy_primitives::Address>, xone_rpc::types::RpcError> {
        Ok(Vec::new())
    }
    fn epoch_info(&self, _: u64) -> Result<xone_rpc::api::EpochInfo, xone_rpc::types::RpcError> {
        Err(xone_rpc::types::RpcError::server("no epoch"))
    }
    fn epoch_switches_between(
        &self,
        _: B256,
        _: B256,
    ) -> Result<Vec<u64>, xone_rpc::types::RpcError> {
        Ok(Vec::new())
    }
    fn missed_rounds(
        &self,
        _: B256,
    ) -> Result<xone_rpc::api::MissedRounds, xone_rpc::types::RpcError> {
        Ok(xone_rpc::api::MissedRounds::default())
    }
    fn pq_sidecar(&self, _: u64, block_hash: B256) -> Option<Bytes> {
        self.0
            .iter()
            .find(|(h, _)| *h == block_hash)
            .map(|(_, raw)| Bytes::copy_from_slice(raw))
    }
}

fn envelope(hash: B256, qc: &[Vec<u8>], seal: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    hash.encode(&mut inner);
    qc.iter()
        .map(|s| Bytes::copy_from_slice(s))
        .collect::<Vec<_>>()
        .encode(&mut inner);
    Bytes::copy_from_slice(seal).encode(&mut inner);
    let mut out = MAGIC.to_vec();
    Header {
        list: true,
        payload_length: inner.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&inner);
    out
}

fn leansig(leaf: u32) -> Vec<u8> {
    let mut s = leaf.to_le_bytes().to_vec();
    s.resize(2_540, 0x5a);
    s
}

fn rpc(sidecars: Vec<(B256, Vec<u8>)>) -> Arc<Rpc> {
    Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(Network::Devnet.spec())),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Sidecars(sidecars)),
        },
        Limits::default(),
    )
}

fn get(r: &Rpc, method: &str, params: Value) -> Value {
    ask(r, req(1, method, params))
}

fn hash_of(n: u64) -> B256 {
    header(n).hash()
}

#[test]
fn leansig_sidecar_by_number_tag_and_hash_reports_leaf_indices() {
    let raw = envelope(
        hash_of(50),
        &[leansig(7), leansig(8), leansig(9)],
        &leansig(6),
    );
    let r = rpc(vec![(hash_of(50), raw.clone())]);
    for params in [
        json!(["0x32"]),
        json!([format!("{:#x}", hash_of(50))]),
        json!([{ "blockNumber": "0x32" }]),
        json!([{ "blockHash": format!("{:#x}", hash_of(50)) }]),
    ] {
        let v = get(&r, "eth_getPqSidecar", params.clone());
        let res = &v["result"];
        assert_eq!(res["blockNumber"], "0x32", "{v}");
        assert_eq!(res["magic"], "XONESC06");
        assert_eq!(res["stage"], "p2PqOnly");
        assert_eq!(res["blockHashMatches"], true);
        assert_eq!(res["sealSig"]["length"], "0x9ec");
        assert_eq!(res["sealSig"]["leafIndex"], "0x6");
        assert_eq!(res["sealSig"]["kind"], "leanSig");
        let qc = res["qcSigs"].as_array().unwrap();
        assert_eq!(qc.len(), 3);
        assert_eq!(qc[0]["length"], "0x9ec");
        assert_eq!(qc[0]["leafIndex"], "0x7");
        assert_eq!(qc[2]["leafIndex"], "0x9");
        assert_eq!(qc[2]["index"], "0x2");
        assert_eq!(
            res["raw"],
            format!("0x{}", alloy_primitives::hex::encode(&raw))
        );
        let alias = get(&r, "XDPoS_getPqSidecar", params);
        assert_eq!(alias["result"], *res);
    }
}

#[test]
fn hybrid_3374_sidecar_reports_lengths_and_null_leaf_index() {
    let h = vec![0x11u8; 3_374];
    let raw = envelope(hash_of(60), &[h.clone(), h.clone()], &h);
    let r = rpc(vec![(hash_of(60), raw)]);
    let v = get(&r, "eth_getPqSidecar", json!(["0x3c"]));
    let res = &v["result"];
    assert_eq!(res["sealSig"]["length"], "0xd2e", "{v}");
    assert_eq!(res["sealSig"]["kind"], "hybridMlDsa65");
    assert!(res["sealSig"]["leafIndex"].is_null());
    assert_eq!(res["qcSigs"][1]["length"], "0xd2e");
    assert!(res["qcSigs"][1]["leafIndex"].is_null());
}

#[test]
fn missing_sidecar_unknown_block_and_latest_are_null() {
    let r = rpc(vec![(
        hash_of(50),
        envelope(hash_of(50), &[leansig(1)], &leansig(1)),
    )]);
    for params in [
        json!(["0x33"]),
        json!(["latest"]),
        json!(["0x3e7"]),
        json!([]),
    ] {
        let v = get(&r, "eth_getPqSidecar", params.clone());
        assert!(v["result"].is_null(), "{params}: {v}");
        assert!(v.get("error").is_none(), "{v}");
    }
    let bad = get(&r, "eth_getPqSidecar", json!(["nope"]));
    assert!(bad.get("error").is_some(), "{bad}");
}
