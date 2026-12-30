#![allow(
    clippy::unwrap_used,
    reason = "test code: a panic is the failure signal"
)]

use alloy_primitives::{keccak256, Address, B256};
use serde_json::{json, Value};
use xone_chainspec::{ChainSpec, Network};
use xone_consensus::chain::{SignTx, SignedBlock};
use xone_consensus::reward::{tiered, v1, Holders, RewardMap, RewardWindow};

const OLD: Address = Address::repeat_byte(0x11);
const NEW: Address = Address::repeat_byte(0x22);
const NODE: Address = Address::repeat_byte(0x01);
const OWNER: Address = Address::repeat_byte(0x02);
const PERIOD: u64 = 20;

type Pay = fn(&ChainSpec, u64) -> RewardMap;

fn hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

fn spec(row: Option<u64>) -> ChainSpec {
    let mut g: Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    let c = &mut g["config"];
    c["XDPoS"]["foudationWalletAddr"] = json!(OLD);
    c["XDPoS"]["rewardCheckpoint"] = PERIOD.into();
    if let Some(n) = row {
        c["tipFoundationWalletBlock"] = n.into();
        c["XDPoS"]["newFoundationWalletAddr"] = json!(NEW);
    }
    ChainSpec::from_genesis_json(&g.to_string()).unwrap()
}

fn window(number: u64) -> RewardWindow {
    let (start, end) = (number - 2 * PERIOD + 1, number - PERIOD);
    let blocks = (start..number)
        .map(|n| SignedBlock {
            number: n,
            hash: hash(n),
            signs: if n % 15 == 1 {
                vec![SignTx {
                    sender: NODE,
                    signed: hash(n - 1),
                    ok: true,
                }]
            } else {
                vec![]
            },
        })
        .collect();
    RewardWindow::new(start, end, blocks, vec![NODE], vec![], vec![]).unwrap()
}

fn flat(spec: &ChainSpec, number: u64) -> RewardMap {
    let root = hash(1);
    let h = Holders::new(root, [(NODE, OWNER, vec![])]);
    v1::rewards(spec, number, &window(number), &h, root).unwrap()
}

fn tier(spec: &ChainSpec, number: u64) -> RewardMap {
    let root = hash(1);
    let h = Holders::new(root, [(NODE, OWNER, vec![])]);
    let cfg = tiered::config(spec, 0).unwrap();
    tiered::rewards(spec, number, cfg, &window(number), &h, root).unwrap()
}

#[test]
fn the_paying_header_number_selects_the_foundation_wallet() {
    let (with, without) = (spec(Some(100)), spec(None));
    let paths: [(&str, Pay); 2] = [("flat", flat), ("tiered", tier)];
    for (name, pay) in paths {
        for (n, to, other) in [(99, OLD, NEW), (100, NEW, OLD), (101, NEW, OLD)] {
            let (got, base) = (pay(&with, n), pay(&without, n));
            assert!(!base[&OLD].is_zero(), "{name} {n}");
            assert_eq!(got[&to], base[&OLD], "{name} {n}");
            assert_eq!(got[&OWNER], base[&OWNER], "{name} {n}");
            assert!(!got.contains_key(&other), "{name} {n}");
            assert!(!base.contains_key(&NEW), "{name} {n}");
        }
    }
}
