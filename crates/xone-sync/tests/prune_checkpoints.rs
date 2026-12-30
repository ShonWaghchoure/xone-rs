#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! Per-segment prune modes and `PruneCheckpoints`: the floors each mode asks for, a row that says
//! what was deleted and no more, after a bounded call, a restart and a kill.

use alloy_primitives::{Address, Bytes};
use flate2::read::GzDecoder;
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::segments::{OsDir, Probe, SegDir};
use xone_primitives::Header;
use xone_sync::{
    bootstrap::{
        minimal::{keep_history, HistoryWindows},
        retention::Window,
    },
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{
        prune::{self, PruneMode, PruneSegment},
        Config, MdbxStore,
    },
    store::{Block, Store},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;
type Accept = fn(&dyn ChainRead, &Header, &Header, u64) -> Result<(), HeaderError>;

fn accept(_: &dyn ChainRead, _: &Header, _: &Header, _: u64) -> Result<(), HeaderError> {
    Ok(())
}

/// An `OsDir` that dies at one named kill point.
struct KillAt(OsDir, Option<&'static str>);

impl SegDir for KillAt {
    type File = <OsDir as SegDir>::File;
    fn create(&self, name: &str) -> io::Result<Self::File> {
        self.0.create(name)
    }
    fn open(&self, name: &str) -> io::Result<Option<Self::File>> {
        self.0.open(name)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.0.list(dir)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }
    fn sync(&self, dir: &str) -> io::Result<()> {
        self.0.sync(dir)
    }
    fn boot_id(&self) -> String {
        "test-boot".into()
    }
    fn probe(&self, point: &'static str) -> Option<Probe> {
        (self.1 == Some(point)).then_some(Probe::Crash)
    }
}

fn open<D: SegDir>(dir: &Path, d: D) -> MdbxStore<D> {
    let cfg = Config {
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
    };
    MdbxStore::open(&dir.join("chain.mdbx"), d, cfg).unwrap()
}

fn reopen(dir: &Path) -> MdbxStore<OsDir> {
    open(dir, OsDir::open(dir).unwrap())
}

/// 12 Apothem blocks in a fresh datadir.
fn datadir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xone-prune-ckpt-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    let mut s = reopen(&dir);
    let (g, flat, _) = genesis(NET).unwrap();
    s.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        s,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    for l in text.lines().skip(1).take(12) {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        let raw: Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
        let (h, b) = decode_block(raw.as_ref()).unwrap();
        c.insert_open(Block::new(h, b), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    drop(c.into_store());
    dir
}

fn below<D: SegDir>(s: &MdbxStore<D>, seg: PruneSegment) -> u64 {
    let env = s.env();
    let rd = env.read().unwrap();
    prune::read(&rd, seg).unwrap().map_or(0, |c| c.pruned_below)
}

/// The body and receipt rows say exactly what the manifest floors say, and no row below is left.
fn rows_match<D: SegDir>(s: &MdbxStore<D>) {
    let m = s.manifest().unwrap();
    for (seg, entry) in [
        (PruneSegment::Bodies, &m.entries[1]),
        (PruneSegment::Receipts, &m.entries[2]),
    ] {
        assert_eq!(below(s, seg), entry.first_block, "{}", seg.name());
    }
}

#[test]
fn every_mode_stays_below_the_consensus_and_committed_floors() {
    let spec = NET.spec();
    let head = 5_000_000;
    // bodies and receipts have their own consensus lookback
    let at = |mode, committed| {
        let w = HistoryWindows {
            bodies: mode,
            receipts: mode,
            logs: 0,
        };
        let k = keep_history(&spec, head, committed, w, false).unwrap();
        [k.bodies_from, k.receipts_from]
    };
    // the furthest any mode may go: a mode that names the head stops here
    let floors = at(PruneMode::Before(u64::MAX), None);
    assert_eq!(at(PruneMode::Full, None), [0, 0]);
    assert_eq!(
        at(PruneMode::Distance(1_000_000), None),
        [head + 1 - 1_000_000; 2]
    );
    assert_eq!(at(PruneMode::Before(1_000), None), [1_000; 2]);
    for mode in [PruneMode::Distance(64), PruneMode::Minimal] {
        for (from, most) in at(mode, None).into_iter().zip(floors) {
            assert!(from > 0 && from <= most, "{mode}: {from} above {most}");
            assert!(from <= head + 1 - prune::PRUNE_MARGIN, "{mode}");
        }
    }
    for mode in [
        PruneMode::Distance(64),
        PruneMode::Before(u64::MAX),
        PruneMode::Minimal,
    ] {
        assert!(
            at(mode, Some(100_000)).iter().all(|f| *f <= 100_000),
            "{mode}"
        );
    }
}

#[test]
fn a_bounded_prune_resumes_after_a_restart_with_rows_that_match_the_floors() {
    let dir = datadir("resume");
    let mut calls = 0;
    loop {
        let mut s = reopen(&dir);
        if s.manifest().unwrap().entries[1].first_block >= 8 {
            break;
        }
        // 5 rows a call: one block a step, then the process ends
        s.set_prune_budget(Some((5, Duration::from_secs(60))));
        s.prune_parts(1, 8, 10).unwrap();
        rows_match(&s);
        let tx = below(&s, PruneSegment::TransactionLookup);
        assert!(tx <= 8, "{tx}");
        calls += 1;
        assert!(calls < 100);
    }
    assert!(calls > 1, "the budget split the prune");
    let s = reopen(&dir);
    rows_match(&s);
    assert_eq!(below(&s, PruneSegment::Bodies), 8);
    assert_eq!(below(&s, PruneSegment::TransactionLookup), 8);
    // the changesets go up to the lower record floor
    assert_eq!(below(&s, PruneSegment::AccountHistory), 8);
    assert_eq!(below(&s, PruneSegment::StorageHistory), 8);
}

#[test]
fn a_kill_around_the_prune_commit_leaves_rows_and_floors_together() {
    for (point, floor) in [("PR1", 0), ("PR2", 8)] {
        let dir = datadir(point);
        let mut s = open(&dir, KillAt(OsDir::open(&dir).unwrap(), Some(point)));
        assert!(s.prune_parts(1, 8, 8).is_err(), "{point}");
        drop(s);
        let s = reopen(&dir);
        rows_match(&s);
        assert_eq!(below(&s, PruneSegment::Bodies), floor, "{point}");
    }
}

#[test]
fn the_tx_lookup_window_and_the_log_filter_move_their_rows() {
    let dir = datadir("lookup");
    let mut s = reopen(&dir);
    s.prune_tx_lookup_below(6, 1024).unwrap();
    assert_eq!(below(&s, PruneSegment::TransactionLookup), 6);
    assert_eq!(below(&s, PruneSegment::Bodies), 0);
    s.set_retain_logs(vec![(Address::repeat_byte(0xaa), Window::Full)])
        .unwrap();
    s.prune_parts(1, 1, 9).unwrap();
    assert_eq!(below(&s, PruneSegment::ReceiptsLogFilter), 9);
    rows_match(&s);
}

#[test]
fn modes_persist_and_a_wider_one_brings_nothing_back() {
    let dir = datadir("modes");
    let mut s = reopen(&dir);
    s.prune_parts(1, 8, 8).unwrap();
    // as a datadir an older build pruned: no rows yet
    {
        let env = s.env();
        let tx = env.write().unwrap();
        prune::clear(&tx).unwrap();
        tx.commit().unwrap();
    }
    s.set_prune_modes(&[(PruneSegment::Bodies, PruneMode::Before(8))])
        .unwrap();
    drop(s);
    let mut s = reopen(&dir);
    let row = |s: &MdbxStore<OsDir>| {
        let env = s.env();
        let rd = env.read().unwrap();
        prune::read(&rd, PruneSegment::Bodies).unwrap().unwrap()
    };
    assert_eq!(
        (row(&s).mode, row(&s).pruned_below),
        (PruneMode::Before(8), 8)
    );
    s.set_prune_modes(&[(PruneSegment::Bodies, PruneMode::Full)])
        .unwrap();
    assert_eq!((row(&s).mode, row(&s).pruned_below), (PruneMode::Full, 8));
}
