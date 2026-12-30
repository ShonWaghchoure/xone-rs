#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! era1 blocks import through `Core::import`, and `--history.pre-merge=drop` deletes the
//! bodies and receipts below the merge block on an Ethereum network and nothing on XDC.

mod common;

use std::path::PathBuf;

use common::{parts, scratch, vectors};
use xone_chainspec::{EthereumNetwork, Network};
use xone_node::services::core::{now, Core, Opts};
use xone_sync::era1;

fn fixture() -> era1::Era1 {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/era1/mainnet-00000-first20.era1");
    let e = era1::read(&std::fs::read(p).unwrap()).unwrap();
    era1::verify(&e).unwrap();
    e
}

#[test]
fn drop_removes_bodies_and_receipts_below_the_merge_block_and_keeps_headers() {
    let net = EthereumNetwork::Mainnet;
    let dir = scratch("era1-drop");
    let opts = Opts {
        pre_merge_drop: true,
        ..Opts::default()
    };
    let core = Core::open_opts(
        net.spec().unwrap(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
        opts,
    )
    .unwrap();
    let e = fixture();
    for b in e.blocks.iter().skip(1) {
        let (h, body) = era1::parts_of(b).unwrap();
        core.import(h, body, now()).unwrap();
    }
    let (head, _) = core.head();
    assert_eq!(head, 19);
    core.flush_persisted();
    core.prune_history(0).unwrap();
    // the merge block is far above the head: everything below the last seven blocks goes (those
    // stay for the ommer rules; the node now advertises that earliest block to peers), the head
    // stays, headers stay
    let from = core.served_from();
    assert!(from > 5 && from <= head, "served from {from}");
    assert!(
        core.hist.read().header_at(5).is_some(),
        "header of block 5 kept"
    );
    let h = core.hist.read().hash_at(head).unwrap();
    assert!(core.body(head, h).is_some());
    // the bodies the ommer rules read (seven below the head) stay, the ones below them go
    let kept = head - 7;
    assert_eq!(from, kept, "served from {from}");
    let hk = core.hist.read().hash_at(kept).unwrap();
    assert!(core.body(kept, hk).is_some(), "body of block {kept} kept");
}

#[test]
fn keep_is_the_default_and_xdc_ignores_the_flag() {
    let net = EthereumNetwork::Mainnet;
    let dir = scratch("era1-keep");
    let core = Core::open(
        net.spec().unwrap(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
    )
    .unwrap();
    for b in fixture().blocks.iter().skip(1) {
        let (h, body) = era1::parts_of(b).unwrap();
        core.import(h, body, now()).unwrap();
    }
    core.prune_history(0).unwrap();
    assert_eq!(core.served_from(), 0);

    let net = Network::Apothem;
    let dir = scratch("era1-xdc");
    let opts = Opts {
        pre_merge_drop: true,
        ..Opts::default()
    };
    let core = Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
        opts,
    )
    .unwrap();
    for b in &vectors(12)[1..=12] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    core.prune_history(0).unwrap();
    assert_eq!(core.served_from(), 0);
}

/// Opens mainnet with `--history.chain <cut>`, imports the 20 fixture blocks, prunes.
fn cut_run(tag: &str, cut: xone_chainspec::HistoryCut) -> (Core, Result<(), String>) {
    let net = EthereumNetwork::Mainnet;
    let dir = scratch(tag);
    let opts = Opts {
        history_cut: Some(cut),
        ..Opts::default()
    };
    let core = Core::open_opts(
        net.spec().unwrap(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
        opts,
    )
    .unwrap();
    for b in fixture().blocks.iter().skip(1) {
        let (h, body) = era1::parts_of(b).unwrap();
        core.import(h, body, now()).unwrap();
    }
    core.flush_persisted();
    let r = core.prune_history(0).map_err(|e| e.to_string());
    (core, r)
}

#[test]
fn a_hash_cut_prunes_below_the_block_when_the_hash_matches() {
    let hash5 = fixture().blocks[5].header.hash();
    let (core, r) = cut_run("cut-ok", xone_chainspec::HistoryCut::At(5, hash5));
    r.unwrap();
    assert_eq!(core.served_from(), 5);
    assert!(core.hist.read().header_at(2).is_some(), "headers stay");
}

#[test]
fn a_hash_cut_with_the_wrong_hash_prunes_nothing_and_says_so() {
    let (core, r) = cut_run(
        "cut-bad",
        xone_chainspec::HistoryCut::At(5, alloy_primitives::B256::repeat_byte(9)),
    );
    assert!(r.unwrap_err().contains("--history.chain"));
    assert_eq!(core.served_from(), 0);
}

#[test]
fn a_cut_above_the_head_waits() {
    let (core, r) = cut_run(
        "cut-wait",
        xone_chainspec::HistoryCut::At(500, alloy_primitives::B256::repeat_byte(9)),
    );
    r.unwrap();
    assert_eq!(core.served_from(), 0);
}

#[test]
fn xdc_ignores_a_history_cut() {
    let net = Network::Apothem;
    let opts = Opts {
        history_cut: Some(xone_chainspec::HistoryCut::Prague),
        ..Opts::default()
    };
    // XDC ignores the flag, as it ignores --history.pre-merge
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &scratch("cut-xdc").join("xone"),
        0,
        opts,
    )
    .unwrap();
}
