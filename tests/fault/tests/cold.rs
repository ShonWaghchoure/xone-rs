#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
//! `--cold.datadir` over real files: a store restarts and serves every block after its closed
//! chunks moved to the cold volume, with the volume attached or not, and a process that tiers is
//! killed with SIGKILL at random points and resumed without losing a byte.

mod support;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
    time::Duration,
};

use alloy_primitives::B256;
use support::*;
use xone_db::{
    cold::ColdVolume,
    segments::{frame, OsDir, Segs, HEADER_LEN},
    Segment,
};
use xone_fault::{cfg, Scratch};
use xone_sync::{chain::Chain, mdbx::MdbxStore};

type DiskChain = Chain<MdbxStore<OsDir>, xone_sync::testkit::VectorExecutor, Accept>;

const CHAIN: u64 = 51;
const GENESIS: B256 = B256::repeat_byte(1);

fn tier(root: &Path, cold: &Path, finalized: u64) -> usize {
    let stop = AtomicBool::new(false);
    let mut v = ColdVolume::open(root, cold, CHAIN, GENESIS).unwrap();
    while v.copy_pass(finalized, 1024, &stop).unwrap() {}
    let list = v.evictable(0, &stop).unwrap();
    list.iter().filter(|e| e.apply().unwrap()).count()
}

/// The store of `p` in `root`, as the node opens it.
fn open(p: &Parts, root: &Path) -> MdbxStore<OsDir> {
    MdbxStore::open(
        &root.join("chain.mdbx"),
        OsDir::open(root).unwrap(),
        cfg(p.retention, p.bpf),
    )
    .unwrap()
}

#[test]
fn a_store_restarts_and_serves_evicted_blocks() {
    let labels = ["m1", "m2", "m3", "m4", "m5", "m6", "m7", "m8", "m9"];
    let p = Parts::new(true, 0, labels, 4);
    let sc = Scratch::new("cold-store");
    let (root, cold) = (sc.path().join("hot"), sc.path().join("cold"));
    fs::create_dir_all(&cold).unwrap();
    let mut store = open(&p, &root);
    let g = &p.t.blocks["s0"];
    store
        .init_anchor(g.block.header.clone(), Default::default())
        .unwrap();
    let chain: DiskChain = Chain::new(p.spec.clone(), store, p.exec.clone(), accept as Accept);
    for l in &labels[..8] {
        chain.insert(p.t.block(l), 0).unwrap();
    }
    let store = chain.into_store();
    let block = |s: &MdbxStore<OsDir>, n| format!("{:?}", s.canonical_block(n).unwrap().unwrap());
    let before: Vec<String> = (1..=8).map(|n| block(&store, n)).collect();
    drop(store);

    // 0..4 and 4..8 are closed; only 0..4 lies strictly below cold_head 7, in three segments
    assert_eq!(tier(&root, &cold, 7), 3);
    let evicted = root.join("static/receipts/0000000000.seg");
    assert!(fs::symlink_metadata(&evicted).unwrap().is_symlink());

    let store = open(&p, &root);
    for n in 1..=8 {
        assert_eq!(block(&store, n), before[n as usize - 1], "#{n}");
    }
    drop(store);

    // the volume goes while the node runs: it keeps importing, old blocks report an error
    let (chain, _) = Chain::open(
        p.spec.clone(),
        open(&p, &root),
        p.exec.clone(),
        accept as Accept,
    )
    .unwrap();
    let chain: DiskChain = chain;
    let away = sc.path().join("away");
    fs::rename(&cold, &away).unwrap();
    chain.insert(p.t.block("m9"), 0).unwrap();
    let store = chain.into_store();
    assert!(store.canonical_block(1).is_err());
    assert_eq!(block(&store, 8), before[7]);
    // and the datadir still opens without it
    drop(store);
    let store = open(&p, &root);
    assert_eq!(block(&store, 8), before[7]);
    fs::rename(&away, &cold).unwrap();
    assert_eq!(block(&store, 1), before[0]);
}

/// Startup recovery (`resume`, which runs `repair` and its freeze-leftover cleanup) after
/// `--cold.evict-hot`: it succeeds with the cold volume attached and with it moved away, and the
/// evicted links stay in place while the volume is away.
#[test]
fn resume_starts_after_eviction_with_the_cold_volume_absent() {
    let labels = ["m1", "m2", "m3", "m4", "m5", "m6", "m7", "m8", "m9"];
    let p = Parts::new(true, 0, labels, 4);
    let sc = Scratch::new("cold-resume");
    let (root, cold) = (sc.path().join("hot"), sc.path().join("cold"));
    fs::create_dir_all(&cold).unwrap();
    let mut store = open(&p, &root);
    let g = &p.t.blocks["s0"];
    store
        .init_anchor(g.block.header.clone(), Default::default())
        .unwrap();
    let chain: DiskChain = Chain::new(p.spec.clone(), store, p.exec.clone(), accept as Accept);
    for l in &labels[..8] {
        chain.insert(p.t.block(l), 0).unwrap();
    }
    let store = chain.into_store();
    let block = |s: &MdbxStore<OsDir>, n| format!("{:?}", s.canonical_block(n).unwrap().unwrap());
    let before: Vec<String> = (1..=8).map(|n| block(&store, n)).collect();
    drop(store);

    assert_eq!(tier(&root, &cold, 7), 3);
    let evicted: Vec<PathBuf> = ["headers", "bodies", "receipts"]
        .iter()
        .map(|s| root.join(format!("static/{s}/0000000000.seg")))
        .collect();
    for e in &evicted {
        assert!(
            fs::symlink_metadata(e).unwrap().is_symlink(),
            "{}",
            e.display()
        );
    }

    let mut store = open(&p, &root);
    xone_sync::chain::resume::resume(&mut store).expect("resume with the cold volume attached");
    for n in 1..=8 {
        assert_eq!(block(&store, n), before[n as usize - 1], "#{n}");
    }
    drop(store);

    // the volume is gone at restart: the node still starts, the links are kept
    let away = sc.path().join("away");
    fs::rename(&cold, &away).unwrap();
    let mut store = open(&p, &root);
    xone_sync::chain::resume::resume(&mut store)
        .expect("resume with the cold volume absent after eviction");
    assert_eq!(block(&store, 8), before[7]);
    assert!(store.canonical_block(1).is_err());
    for e in &evicted {
        assert!(
            fs::symlink_metadata(e).unwrap().is_symlink(),
            "startup deleted {}",
            e.display()
        );
    }
    drop(store);

    // the volume is back: the old blocks read again, and startup still succeeds
    fs::rename(&away, &cold).unwrap();
    let mut store = open(&p, &root);
    xone_sync::chain::resume::resume(&mut store).expect("resume with the cold volume back");
    for n in 1..=8 {
        assert_eq!(block(&store, n), before[n as usize - 1], "#{n}");
    }
}

const CHUNKS: u64 = 24;

fn payload(s: Segment, block: u64) -> Vec<u8> {
    (0..256 << 10)
        .map(|i: u64| (i * 31 + block * 7 + s as u64) as u8)
        .collect()
}

fn check(root: &Path) {
    let segs = Segs::new(OsDir::open(root).unwrap(), 10);
    for s in Segment::ALL {
        for c in 0..=CHUNKS {
            let got = segs.read(s, c * 10, HEADER_LEN).unwrap();
            assert_eq!(got, payload(s, c * 10), "{s:?} chunk {c}");
        }
    }
}

/// The child of the kill test: tiers one chunk at a time until it is killed.
#[test]
fn cold_child() {
    let Some(base) = std::env::var_os("XONE_COLD_CHILD").map(PathBuf::from) else {
        return;
    };
    let stop = AtomicBool::new(false);
    let mut v = ColdVolume::open(&base.join("hot"), &base.join("cold"), CHAIN, GENESIS).unwrap();
    while v.copy_pass(u64::MAX, 1, &stop).unwrap() {
        for e in v.evictable(0, &stop).unwrap() {
            e.apply().unwrap();
        }
    }
}

#[test]
fn a_sigkill_mid_tiering_loses_nothing() {
    let sc = Scratch::new("cold-kill");
    let (root, cold) = (sc.path().join("hot"), sc.path().join("cold"));
    fs::create_dir_all(&cold).unwrap();
    {
        let mut segs = Segs::new(OsDir::open(&root).unwrap(), 10);
        for s in Segment::ALL {
            for c in 0..=CHUNKS {
                segs.write_chunk(s, c * 10, &frame(c * 10, &payload(s, c * 10)))
                    .unwrap();
            }
        }
    }
    let mut delay = 3u64;
    let mut killed = 0;
    for _ in 0..40 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["cold_child", "--exact", "--test-threads=1"])
            .env("XONE_COLD_CHILD", sc.path())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(delay));
        let done = child.try_wait().unwrap();
        child.kill().unwrap();
        let status = child.wait().unwrap();
        match done {
            Some(s) => {
                assert!(s.success(), "the child failed: {s} / {status}");
                break;
            }
            None => killed += 1,
        }
        check(&root);
        delay = 3 + (delay * 7) % 41;
    }
    assert!(killed > 0, "no kill landed before the child finished");
    let stop = AtomicBool::new(false);
    let mut v = ColdVolume::open(&root, &cold, CHAIN, GENESIS).unwrap();
    while v.copy_pass(u64::MAX, 1024, &stop).unwrap() {}
    for e in v.evictable(0, &stop).unwrap() {
        e.apply().unwrap();
    }
    assert_eq!(v.head(), CHUNKS * 10 - 1);
    check(&root);
}
