#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]

use alloy_primitives::Address;
use flate2::read::GzDecoder;
use std::{
    io::Read,
    path::Path,
    sync::{Arc, Mutex},
};
use xone_chainspec::Network;
use xone_consensus::verify::{Body, HeaderError};
use xone_db::{mdbx::Env, segments::OsDir};
use xone_primitives::Header;
use xone_state::StateRead;
use xone_sync::{
    chain::{insert::Outcome, Chain, ChainRead, InsertError},
    executor::{BlockExecutor, ExecError, Execution},
    import::decode_block,
    mdbx::{Config, MdbxStore},
    store::{Block, Store, StoreError, Unwound},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;

type Accept = fn(&dyn ChainRead, &Header, &Header, u64) -> Result<(), HeaderError>;
type DiskChain = Chain<MdbxStore<OsDir>, XdcExecutor, Accept>;

fn accept(_: &dyn ChainRead, _: &Header, _: &Header, _: u64) -> Result<(), HeaderError> {
    Ok(())
}

fn blocks() -> Vec<Block> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .skip(1)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let raw: alloy_primitives::Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
            let (h, b) = decode_block(raw.as_ref()).unwrap();
            Block::new(h, b)
        })
        .collect()
}

fn store(dir: &Path) -> MdbxStore<OsDir> {
    MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: None,
            disk_state: true,
            cache_mb: 64,
            trie_cache_mb: 0,
            geometry: Default::default(),
        },
    )
    .unwrap()
}

fn chain(dir: &Path) -> DiskChain {
    let s = store(dir);
    let exec = XdcExecutor::restore(NET, &s).unwrap();
    Chain::open(NET.spec(), s, exec, accept as Accept)
        .unwrap()
        .0
}

fn chain_to(dir: &Path, blocks: &[Block]) -> DiskChain {
    let (g, flat, _) = genesis(NET).unwrap();
    store(dir).init_anchor(g, flat).unwrap();
    let c = chain(dir);
    for b in blocks {
        assert_eq!(c.insert(b.clone(), u64::MAX).unwrap(), Outcome::Extended);
    }
    drop(c);
    chain(dir)
}

macro_rules! no_readers {
    ($env:expr, $do:expr) => {{
        let mut held = Vec::new();
        while let Ok(r) = $env.read() {
            held.push(r);
        }
        let r = $do;
        drop(held);
        r
    }};
}

fn changing(blocks: &[Block], from: usize) -> usize {
    (from..blocks.len())
        .find(|i| blocks[*i].header.state_root != blocks[*i - 1].header.state_root)
        .expect("a block that changes state")
}

#[test]
fn a_block_is_imported_after_an_import_without_readers() {
    let bs = blocks();
    let dir = tempfile::tempdir().unwrap();
    let k = changing(&bs, 20);
    let c = chain_to(dir.path(), &bs[..k]);
    let env = c.with_store(|s| s.env());
    for b in &bs[k..k + 3] {
        let r = no_readers!(env, c.insert(b.clone(), u64::MAX));
        assert!(
            matches!(r, Err(InsertError::Store(StoreError::Read(_)))),
            "{r:?}"
        );
        assert_eq!(c.invalid_blocks().0, 0);
        assert_eq!(c.insert(b.clone(), u64::MAX).unwrap(), Outcome::Extended);
    }
}

#[test]
fn a_header_that_cannot_be_read_is_not_an_unknown_parent() {
    let bs = blocks();
    let dir = tempfile::tempdir().unwrap();
    let c = chain_to(dir.path(), &bs[..4]);
    let env = c.with_store(|s| s.env());
    let parent = bs[3].hash();
    assert!(c.reader().header(parent).is_some());
    assert_eq!(c.with_store(|s| s.row_read_failures()), 0);
    assert!(no_readers!(env, c.reader().header(parent)).is_none());
    assert!(c.with_store(|s| s.row_read_failures()) > 0);
    let r = no_readers!(env, c.prepare_open(bs[4].clone(), u64::MAX).map(|_| ()));
    assert!(
        matches!(r, Err(InsertError::Store(StoreError::Read(_)))),
        "{r:?}"
    );
    let r = c.insert(bs[5].clone(), u64::MAX);
    assert!(matches!(r, Err(InsertError::UnknownParent { .. })), "{r:?}");
}

#[test]
fn a_commit_or_unwind_without_readers_changes_nothing() {
    let bs = blocks();
    let k = changing(&bs, 20);
    let (whole, part) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let rec = {
        let c = chain_to(whole.path(), &bs[..=k]);
        c.with_store(|s| s.record(bs[k].hash())).unwrap()
    };
    let mut s = chain_to(part.path(), &bs[..k]).into_store();
    let env = s.env();
    let head = s.head();

    let r = no_readers!(env, s.commit_block(&rec, None));
    assert!(
        matches!(r, Err(StoreError::State(_) | StoreError::Read(_))),
        "{r:?}"
    );
    assert_eq!(s.head(), head);
    s.commit_block(&rec, None).unwrap();
    assert_eq!(s.head().1, bs[k].hash());
    assert_eq!(s.flat_root(), bs[k].header.state_root);

    drop((s, env));
    let mut s = chain(part.path()).into_store();
    let env = s.env();
    let r = no_readers!(env, s.unwind_to(k as u64 - 1, Unwound::Drop));
    assert!(
        matches!(r, Err(StoreError::State(_) | StoreError::Read(_))),
        "{r:?}"
    );
    assert_eq!(s.head().1, bs[k].hash());
    let number = bs[k - 2].number();
    s.unwind_to(number, Unwound::Drop).unwrap();
    assert_eq!(s.head().1, bs[k - 2].hash());
    assert_eq!(s.flat_root(), bs[k - 2].header.state_root);
}

struct LateFault {
    inner: XdcExecutor,
    env: Mutex<Option<Arc<Env>>>,
}

impl BlockExecutor for LateFault {
    fn execute(
        &self,
        parent: &dyn StateRead,
        header: &Header,
        body: &Body,
    ) -> Result<Execution, ExecError> {
        let done = self.inner.execute(parent, header, body)?;
        if let Some(env) = self.env.lock().unwrap().take() {
            let view = parent.as_sync().unwrap();
            let read = || view.account(Address::repeat_byte(0x5a));
            no_readers!(env, std::thread::scope(|t| t.spawn(read).join().unwrap()));
        }
        Ok(done)
    }
}

#[test]
fn a_result_is_dropped_when_a_read_failed_and_the_store_goes_on() {
    let bs = blocks();
    let dir = tempfile::tempdir().unwrap();
    drop(chain_to(dir.path(), &bs[..4]));
    let s = store(dir.path());
    let env = s.env();
    let exec = LateFault {
        inner: XdcExecutor::restore(NET, &s).unwrap(),
        env: Mutex::new(Some(env)),
    };
    let c = Chain::open(NET.spec(), s, exec, accept as Accept)
        .unwrap()
        .0;
    let r = c.insert(bs[4].clone(), u64::MAX);
    assert!(
        matches!(r, Err(InsertError::Store(StoreError::Read(_)))),
        "{r:?}"
    );
    assert_eq!(c.invalid_blocks().0, 0);
    for b in &bs[4..7] {
        assert_eq!(c.insert(b.clone(), u64::MAX).unwrap(), Outcome::Extended);
    }
}
