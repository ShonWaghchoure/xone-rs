#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! Per-transaction state diffs queued for one block are written only with that block
//! (same number and same hash), and a later block queued while its commit is in flight does not
//! replace them. A `Meta` `manifest` or `committed` row that is present but does not
//! decode refuses the open instead of being read as absent.

use alloy_primitives::{Address, Bytes, B256, U256};
use flate2::read::GzDecoder;
use std::{io::Read, path::Path};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::{
    mdbx::{Env, T},
    segments::OsDir,
};
use xone_primitives::Header;
use xone_state::StateDiff;
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{Config, MdbxStore, OpenError},
    store::{Block, Record, Store, Unwound},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;
type Accept = fn(&dyn ChainRead, &Header, &Header, u64) -> Result<(), HeaderError>;

fn accept(_: &dyn ChainRead, _: &Header, _: &Header, _: u64) -> Result<(), HeaderError> {
    Ok(())
}

fn blocks(n: usize) -> Vec<Block> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .skip(1)
        .take(n)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let raw: Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
            let (h, b) = decode_block(raw.as_ref()).unwrap();
            Block::new(h, b)
        })
        .collect()
}

fn cfg() -> Config {
    Config {
        retention: 128,
        per_file: 1_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    }
}

fn open(dir: &Path) -> Result<MdbxStore<OsDir>, OpenError> {
    MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), cfg())
}

fn fresh(tag: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("xone-7022-{tag}-"))
        .tempdir()
        .unwrap()
}

/// A datadir at the head `k - 1` of the first `k` blocks, plus the stored record of block `k`.
fn upto(dir: &Path, bs: &[Block], k: usize) -> (MdbxStore<OsDir>, Record) {
    let mut store = open(dir).unwrap();
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    for b in &bs[..k] {
        c.insert_open(b.clone(), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let store = c.into_store();
    let rec = store.record(bs[k - 1].hash()).unwrap();
    (store, rec)
}

fn diffs(tag: u8) -> Vec<StateDiff> {
    let mut d = StateDiff::default();
    d.storage.insert(
        (Address::repeat_byte(tag), B256::repeat_byte(tag)),
        U256::from(tag),
    );
    vec![d]
}

#[test]
fn diffs_queued_for_another_block_at_the_same_height_are_not_written() {
    let bs = blocks(12);
    let dir = fresh("other-hash");
    let (mut s, rec) = upto(dir.path(), &bs, 12);
    s.unwind_to(11, Unwound::Drop).unwrap();
    let n = bs[11].number();
    assert_eq!(n, 12);
    // a side block at height 12 queued its diffs and was stored as a side block
    s.queue_tx_state(n, B256::repeat_byte(7), diffs(0xa));
    // canonical block 12 commits without queueing diffs of its own
    s.commit_block(&rec, None).unwrap();
    assert_eq!(
        s.tx_state(n).unwrap(),
        None,
        "diffs of another block at height {n} stay out of TxStateHist"
    );
}

#[test]
fn diffs_queued_for_the_block_are_written_with_it() {
    let bs = blocks(12);
    let dir = fresh("same-hash");
    let (mut s, rec) = upto(dir.path(), &bs, 12);
    s.unwind_to(11, Unwound::Drop).unwrap();
    let n = bs[11].number();
    s.queue_tx_state(n, B256::repeat_byte(7), diffs(0xa));
    s.queue_tx_state(n, bs[11].hash(), diffs(0xb));
    s.commit_block(&rec, None).unwrap();
    assert_eq!(s.tx_state(n).unwrap(), Some(diffs(0xb)));
}

#[test]
fn a_later_block_queued_before_this_commit_does_not_replace_its_diffs() {
    let bs = blocks(13);
    let dir = fresh("overlap");
    let (mut s, rec12) = upto(dir.path(), &bs, 13);
    let rec13 = rec12;
    let rec12 = s.record(bs[11].hash()).unwrap();
    s.unwind_to(11, Unwound::Drop).unwrap();
    // block 12 executed and queued its diffs; its commit is in flight
    s.queue_tx_state(12, bs[11].hash(), diffs(0xc));
    // block 13 executes and queues its diffs before the commit of block 12 runs
    s.queue_tx_state(13, bs[12].hash(), diffs(0xd));
    s.commit_block(&rec12, None).unwrap();
    assert_eq!(s.tx_state(12).unwrap(), Some(diffs(0xc)));
    s.commit_block(&rec13, None).unwrap();
    assert_eq!(s.tx_state(13).unwrap(), Some(diffs(0xd)));
}

fn put_meta(dir: &Path, key: &[u8], value: &[u8]) {
    let env = Env::open(&dir.join("chain.mdbx"), &T::ALL.map(T::name)).unwrap();
    let tx = env.write().unwrap();
    tx.put(T::Meta, key, value).unwrap();
    tx.commit().unwrap();
}

fn meta(dir: &Path, key: &[u8]) -> Option<Vec<u8>> {
    let s = open(dir);
    match s {
        Ok(s) => s.raw_get(T::Meta, key).unwrap(),
        Err(_) => {
            let env = Env::open(&dir.join("chain.mdbx"), &T::ALL.map(T::name)).unwrap();
            let rd = env.read().unwrap();
            rd.get(T::Meta, key).unwrap().map(|b| b.to_vec())
        }
    }
}

#[test]
fn a_valid_datadir_reopens_and_a_fresh_one_opens() {
    let bs = blocks(3);
    let dir = fresh("valid");
    let (s, _) = upto(dir.path(), &bs, 3);
    let head = s.head();
    drop(s);
    let s = open(dir.path()).expect("a valid datadir opens");
    assert_eq!(s.head(), head);
    drop(s);
    let empty = fresh("empty");
    open(empty.path()).expect("a fresh datadir without Meta rows opens");
}

#[test]
fn a_corrupt_committed_row_refuses_the_open() {
    let bs = blocks(3);
    let dir = fresh("committed");
    let (s, _) = upto(dir.path(), &bs, 3);
    drop(s);
    put_meta(dir.path(), b"committed", &[1, 2, 3]);
    match open(dir.path()) {
        Err(e @ OpenError::MetaCorrupt(_)) => {
            let m = e.to_string();
            assert!(m.contains("committed"), "names the row: {m}");
            assert!(m.contains("backup"), "names the recovery: {m}");
        }
        Err(e) => panic!("wrong error: {e}"),
        Ok(_) => panic!("a corrupt committed row opened as if it were absent"),
    }
}

#[test]
fn a_corrupt_manifest_row_refuses_the_open() {
    let bs = blocks(3);
    let dir = fresh("manifest");
    let (s, _) = upto(dir.path(), &bs, 3);
    drop(s);
    let mut m = meta(dir.path(), b"manifest").expect("manifest row");
    m.truncate(m.len() / 2);
    put_meta(dir.path(), b"manifest", &m);
    match open(dir.path()) {
        Err(e @ OpenError::MetaCorrupt(_)) => {
            let m = e.to_string();
            assert!(m.contains("manifest"), "names the row: {m}");
            assert!(m.contains("backup"), "names the recovery: {m}");
        }
        Err(e) => panic!("wrong error: {e}"),
        Ok(s) => panic!("a corrupt manifest row opened with head {:?}", s.head()),
    }
}
