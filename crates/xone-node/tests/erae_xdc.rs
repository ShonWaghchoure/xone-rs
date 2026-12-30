#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use alloy_primitives::{B256, U256};
use common::{call, free_port, parts, scratch, vectors, vectors_of};
use serde_json::{json, Value};
use xone_chainspec::{EthereumNetwork, Network};
use xone_net::eth::Block as WireBlock;
use xone_node::{
    datadir,
    era_history::{export_erae, import_erae, local_erae_files},
    services::{
        self,
        core::{now, Core},
    },
    Config,
};
use xone_sync::{era1, erae, export::encode_block, import::decode_block};

fn open(net: Network, dir: &Path) -> Core {
    Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap()
}

fn filled(net: Network, dir: &Path, blocks: &[WireBlock]) -> Core {
    let core = open(net, dir);
    let run: Vec<_> = blocks[1..].iter().map(parts).collect();
    for part in run.chunks(192) {
        assert_eq!(core.import_run(part.to_vec(), now()).unwrap(), part.len());
    }
    core.chain.flush_pipeline().unwrap();
    core
}

fn apothem(dir: &Path, to: usize) -> Core {
    filled(Network::Apothem, dir, &vectors(to))
}

fn names(files: &[PathBuf]) -> Vec<&str> {
    files
        .iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap())
        .collect()
}

fn assert_same_blocks(a: &Core, b: &Core, to: u64) {
    assert_eq!(a.head(), b.head());
    for n in 0..=to {
        let hash = a.hist.read().hash_at(n).unwrap();
        assert_eq!(b.hist.read().hash_at(n), Some(hash), "hash of block {n}");
        let ha = a.hist.read().header_at(n).unwrap().into_owned();
        let hb = b.hist.read().header_at(n).unwrap().into_owned();
        assert_eq!(ha, hb, "header of block {n}");
        let (body_a, receipts_a) = a.records(n, hash).unwrap();
        let (body_b, receipts_b) = b.records(n, hash).unwrap();
        assert_eq!(
            encode_block(&ha, &body_a),
            encode_block(&hb, &body_b),
            "block {n}"
        );
        assert_eq!(receipts_a, receipts_b, "receipts of block {n}");
        assert_eq!(
            a.td(n, hash),
            b.td(n, hash),
            "total difficulty of block {n}"
        );
    }
}

fn round_trip(net: Network, blocks: &[WireBlock]) {
    let dir = scratch(&format!("erae-round-{}", net.name()));
    let head = u64::try_from(blocks.len() - 1).unwrap();
    let source = filled(net, &dir.join("a"), blocks);
    let (first, second) = (dir.join("first"), dir.join("second"));
    assert_eq!(export_erae(&source, net.name(), &first, 0, head), Ok(1));

    let files = local_erae_files(&first).unwrap();
    let raw = std::fs::read(&files[0]).unwrap();
    let archive = erae::read(&raw).unwrap();
    erae::verify(&archive).unwrap();
    assert_eq!(archive.blocks.len(), blocks.len());
    for (b, wire) in archive.blocks.iter().zip(blocks) {
        let (header, body) = parts(wire);
        assert_eq!(b.header_rlp, alloy_rlp::encode(&header));
        let (h, back) = erae::parts_of(b).unwrap();
        assert_eq!(h, header);
        assert!(!h.is_ethereum_layout());
        assert_eq!(encode_block(&h, &back), encode_block(&header, &body));
    }
    assert!(blocks.iter().any(|b| !b.transactions.is_empty()));

    let target = open(net, &dir.join("b"));
    let done = import_erae(&target, &files, None, 0, 0).unwrap();
    assert_eq!((done.files, done.blocks), (1, head));
    assert_same_blocks(&source, &target, head);

    assert_eq!(export_erae(&target, net.name(), &second, 0, head), Ok(1));
    let again = local_erae_files(&second).unwrap();
    assert_eq!(names(&files), names(&again));
    assert_eq!(raw, std::fs::read(&again[0]).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_apothem_range_round_trips_with_its_hashes_bodies_and_receipts() {
    round_trip(Network::Apothem, &vectors(1800));
}

#[test]
fn a_v2_chain_round_trips_with_its_hashes_bodies_and_receipts() {
    round_trip(Network::Net2040, &vectors_of("net2040-0-899.jsonl.gz", 899));
}

#[test]
fn apothem_v2_window_blocks_keep_every_byte_in_a_file() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-v2-56827800-56830294.jsonl.gz");
    let mut text = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    let raws: Vec<Vec<u8>> = text
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap()
        })
        .collect();
    let mut td = U256::from(1_000);
    let mut blocks = Vec::new();
    for raw in &raws {
        let (header, body) = decode_block(raw).unwrap();
        td += header.difficulty;
        blocks.push(erae::block_of(&header, &body, &[], Some(td)).unwrap());
    }
    assert!(blocks.iter().any(|b| !b.header.validators.is_empty()));
    assert!(blocks.iter().any(|b| !b.header.penalties.is_empty()));
    assert!(blocks.iter().all(|b| !b.header.validator.is_empty()));
    let archive = erae::read(&erae::write(&blocks).unwrap()).unwrap();
    erae::verify(&archive).unwrap();
    assert_eq!(archive.blocks, blocks);
    for (b, raw) in archive.blocks.iter().zip(&raws) {
        let (header, body) = erae::parts_of(b).unwrap();
        assert_eq!(&encode_block(&header, &body), raw);
    }
}

#[test]
fn a_file_of_another_network_is_refused_before_any_block_is_written() {
    let dir = scratch("erae-xdc-foreign");
    let source = apothem(&dir.join("a"), 40);
    let (whole, head, tail) = (dir.join("whole"), dir.join("head"), dir.join("tail"));
    export_erae(&source, "apothem", &whole, 0, 40).unwrap();
    export_erae(&source, "apothem", &head, 0, 20).unwrap();
    export_erae(&source, "apothem", &tail, 21, 40).unwrap();

    let mainnet = open(Network::Mainnet, &dir.join("m"));
    let genesis = mainnet.head();
    for (files, why) in [(&whole, "genesis"), (&tail, "does not continue")] {
        let files = local_erae_files(files).unwrap();
        let err = import_erae(&mainnet, &files, None, 0, 0).unwrap_err();
        assert!(err.contains(why), "{err}");
        assert_eq!(mainnet.head(), genesis);
    }

    let ethereum = EthereumNetwork::Mainnet;
    let eth = Core::open(
        ethereum.spec().unwrap(),
        &ethereum.genesis().unwrap(),
        &dir.join("e").join("xone"),
        0,
    )
    .unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/era1/mainnet-00000-first20.era1");
    for b in &era1::read(&std::fs::read(fixture).unwrap()).unwrap().blocks[1..] {
        let (h, body) = era1::parts_of(b).unwrap();
        eth.import(h, body, now()).unwrap();
    }
    let foreign = dir.join("foreign");
    export_erae(&eth, "mainnet", &foreign, 0, 19).unwrap();

    let sums = [&head, &tail, &foreign]
        .map(|d| std::fs::read_to_string(d.join("checksums_sha256.txt")).unwrap())
        .concat();
    let target = open(Network::Apothem, &dir.join("b"));
    let genesis = target.head();
    let mut files = local_erae_files(&head).unwrap();
    files.extend(local_erae_files(&foreign).unwrap());
    let err = import_erae(&target, &files, Some(&sums), 0, 0).unwrap_err();
    assert!(err.contains("genesis"), "{err}");
    assert_eq!(
        target.head(),
        genesis,
        "the good first file was not written"
    );

    files.truncate(1);
    files.extend(local_erae_files(&tail).unwrap());
    assert_eq!(
        import_erae(&target, &files, Some(&sums), 0, 0)
            .unwrap()
            .blocks,
        40
    );
    assert_eq!(target.head(), source.head());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_without_the_required_block_is_refused_before_any_block_is_written() {
    let dir = scratch("erae-xdc-required");
    let source = apothem(&dir.join("a"), 40);
    let out = dir.join("out");
    export_erae(&source, "apothem", &out, 0, 40).unwrap();
    let files = local_erae_files(&out).unwrap();
    let mut target = open(Network::Apothem, &dir.join("b"));
    target
        .chain
        .set_required_blocks(vec![(30, B256::repeat_byte(7))]);
    let err = import_erae(&target, &files, None, 0, 0).unwrap_err();
    assert!(err.contains("required block 30"), "{err}");
    assert_eq!(target.head().0, 0);
    let good = source.hist.read().hash_at(30).unwrap();
    target.chain.set_required_blocks(vec![(30, good)]);
    assert_eq!(import_erae(&target, &files, None, 0, 0).unwrap().blocks, 40);
    let _ = std::fs::remove_dir_all(&dir);
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let t = Instant::now();
    while !done() {
        assert!(t.elapsed() < Duration::from_secs(120), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_admin_methods_import_and_export_an_apothem_archive() {
    let dir = scratch("erae-xdc-rpc");
    let source = apothem(&dir.join("a"), 200);
    let (input, output) = (dir.join("in"), dir.join("out"));
    export_erae(&source, "apothem", &input, 0, 200).unwrap();

    let port = free_port();
    let mut cfg = Config::default();
    cfg.set("apothem", "true").unwrap();
    cfg.datadir = dir.join("node");
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = port;
    cfg.http.api = vec!["eth".into(), "admin".into()];
    cfg.ipc.disabled = true;
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(
        &cfg,
        &marker,
        spec,
        &genesis,
        "xOne/v0.0.0-test/linux-x86_64/rustc1",
    )
    .unwrap();
    built.node.start().unwrap();

    let started = call(port, "admin_importEraHistory", json!([input, 0, 0]));
    assert_eq!(started, "Started import task");
    wait("import", || {
        call(port, "eth_blockNumber", json!([])) == "0xc8"
    });
    let head = call(port, "eth_getBlockByNumber", json!(["0xc8", false]));
    assert_eq!(head["hash"], Value::String(source.head().1.to_string()));

    let started = call(port, "admin_exportEraHistory", json!([output, 0, 0]));
    assert_eq!(started, "Started export task");
    let sums = |d: &Path| std::fs::read_to_string(d.join("checksums_sha256.txt")).ok();
    wait("export", || sums(&output).is_some_and(|s| !s.is_empty()));
    assert_eq!(sums(&output), sums(&input));
    built.node.stop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
