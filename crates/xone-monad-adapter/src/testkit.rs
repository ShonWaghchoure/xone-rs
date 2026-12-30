//! Test kit (feature `testkit`): encoders for consensus headers and bodies and a ledger-directory writer, so
//! other crates can build an end-to-end ledger test. Layout as documented in `codec`. Not for production use.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::codec::{ConsensusHeader, HeaderVersion};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Encodable;

pub fn enc<T: Encodable>(t: &T) -> Vec<u8> {
    alloy_rlp::encode(t)
}

pub fn list(items: Vec<Vec<u8>>) -> Vec<u8> {
    let payload = items.concat();
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

/// Consensus header bytes. `parent` is the certified block id; `delayed` are raw Ethereum header items.
pub fn header_bytes(
    v: HeaderVersion,
    number: u64,
    parent: B256,
    body_id: B256,
    tx_root: B256,
    delayed: &[&[u8]],
) -> Vec<u8> {
    let mut inputs = vec![
        enc(&B256::repeat_byte(1)),
        enc(&Address::repeat_byte(2)),
        enc(&tx_root),
        enc(&U256::ZERO),
        enc(&number),
        enc(&200_000_000u64),
        enc(&1_767_000_000u64),
        enc(&Bytes::new()),
        enc(&B256::ZERO),
        enc(&[0u8; 8]),
        enc(&U256::from(100_000_000_000u64)),
        enc(&alloy_trie::EMPTY_ROOT_HASH),
        enc(&0u64),
        enc(&0u64),
        enc(&B256::ZERO),
    ];
    if v != HeaderVersion::V0 {
        inputs.push(enc(&B256::repeat_byte(5))); // requests hash
    }
    consensus_header(v, number, parent, body_id, delayed, inputs)
}

/// Consensus header bytes whose execution inputs are copied from a real Ethereum header (`eth`, raw RLP), so the
/// executor sees exactly what the chain executed. Only the consensus fields (round, certificate, signatures) stay
/// synthetic.
pub fn header_from_eth(
    v: HeaderVersion,
    eth: &[u8],
    parent: B256,
    body_id: B256,
    delayed: &[&[u8]],
) -> Vec<u8> {
    // parent, ommers, beneficiary, state, txs, receipts, bloom, difficulty, number, gas limit, gas used,
    // timestamp, extra, mix hash, nonce, base fee, withdrawals, blob gas, excess, beacon root, requests
    let mut items = Vec::new();
    let mut p = eth;
    let h = alloy_rlp::Header::decode(&mut p).unwrap();
    let mut p = &p[..h.payload_length];
    while !p.is_empty() {
        let whole = p;
        let h = alloy_rlp::Header::decode(&mut p).unwrap();
        p = &p[h.payload_length..];
        items.push(whole[..whole.len() - p.len()].to_vec());
    }
    let pick = [1, 2, 4, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
    let inputs: Vec<Vec<u8>> = pick.iter().filter_map(|&i| items.get(i).cloned()).collect();
    let number: u64 = alloy_rlp::Decodable::decode(&mut items[8].as_slice()).unwrap();
    consensus_header(v, number, parent, body_id, delayed, inputs)
}

fn consensus_header(
    v: HeaderVersion,
    number: u64,
    parent: B256,
    body_id: B256,
    delayed: &[&[u8]],
    inputs: Vec<Vec<u8>>,
) -> Vec<u8> {
    let mut vote = vec![enc(&parent), enc(&7u64), enc(&1u64)];
    if v == HeaderVersion::V0 {
        vote.push(enc(&B256::repeat_byte(9)));
        vote.push(enc(&6u64));
    }
    let sigs = list(vec![
        list(vec![enc(&4u32), enc(&Bytes::from_static(&[0x0b]))]),
        enc(&[3u8; 96]),
    ]);
    let qc = list(vec![list(vote), sigs]);
    let mut f = vec![
        enc(&(number + 10)),
        enc(&2u64),
        qc,
        enc(&[2u8; 33]),
        enc(&number),
        enc(&(1_767_000_000_123_456_789u128)),
        enc(&[4u8; 96]),
        list(delayed.iter().map(|d| d.to_vec()).collect()),
        list(inputs),
        enc(&body_id),
    ];
    if v == HeaderVersion::V2 {
        f.extend([enc(&100u64), enc(&1u64), enc(&2u64)]);
    }
    list(f)
}

pub fn body_bytes(txs: Vec<Vec<u8>>) -> Vec<u8> {
    list(vec![list(vec![list(txs), list(vec![]), list(vec![])])])
}

/// One block for [`write_ledger`]: its number and the raw Ethereum header items it carries as delayed results.
pub struct LedgerBlock<'a> {
    pub number: u64,
    pub delayed: Vec<&'a [u8]>,
}

/// Write a ledger directory: one empty body, one header per block chained by parent id starting from
/// `first_parent`, and the `finalized_head` link to the last. Returns the header ids in order.
pub fn write_ledger(
    dir: &std::path::Path,
    version: HeaderVersion,
    first_parent: B256,
    blocks: &[LedgerBlock<'_>],
) -> Vec<B256> {
    std::fs::create_dir_all(dir.join("headers")).unwrap();
    std::fs::create_dir_all(dir.join("bodies")).unwrap();
    let body = body_bytes(vec![]);
    let body_id = ConsensusHeader::file_id(&body);
    std::fs::write(
        dir.join("bodies")
            .join(alloy_primitives::hex::encode(body_id)),
        &body,
    )
    .unwrap();
    let mut parent = first_parent;
    let mut ids = Vec::new();
    for b in blocks {
        let raw = header_bytes(
            version,
            b.number,
            parent,
            body_id,
            alloy_trie::EMPTY_ROOT_HASH,
            &b.delayed,
        );
        let id = ConsensusHeader::file_id(&raw);
        std::fs::write(
            dir.join("headers").join(alloy_primitives::hex::encode(id)),
            &raw,
        )
        .unwrap();
        ids.push(id);
        parent = id;
    }
    let link = dir.join("headers/finalized_head");
    std::os::unix::fs::symlink(
        dir.join("headers")
            .join(alloy_primitives::hex::encode(parent)),
        link,
    )
    .unwrap();
    ids
}
