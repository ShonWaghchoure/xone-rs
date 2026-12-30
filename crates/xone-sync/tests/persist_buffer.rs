#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
// test code
// the killed child is told its datadir, and the measurement its disk, by environment variables
#![allow(clippy::disallowed_methods)]
//! The persistence buffer (`MdbxStore::set_buffer`): the tables it leaves are those of one commit
//! per block; a reorg among the buffered blocks writes nothing to MDBX; a process killed with
//! blocks in memory reopens at the last persisted block and goes on.

mod common;

use common::{accept, counter, Accept, World};
use flate2::read::GzDecoder;
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use xone_chainspec::Network;
use xone_db::{
    mdbx::{Env, T},
    segments::OsDir,
};
use xone_state::{FlatRead, MemFlat};
use xone_sync::{
    chain::{resume::resume, Chain, ChainRead},
    import::decode_block,
    mdbx::{BufferLimits, Config, MdbxStore},
    store::{Block, Store},
    testkit::VectorExecutor,
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;
type Node = Chain<MdbxStore<OsDir>, XdcExecutor, Accept>;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xone-buffer-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open(dir: &Path, group: bool) -> MdbxStore<OsDir> {
    MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: group.then_some(Duration::from_secs(3600)),
            disk_state: false,
            cache_mb: 0,
            trie_cache_mb: 0,
            geometry: Default::default(),
        },
    )
    .unwrap()
}

const fn limits(threshold: u64, target: u64, max_blocks: u64) -> Option<BufferLimits> {
    Some(BufferLimits {
        threshold,
        target,
        max_blocks,
    })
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

/// A new Apothem chain over `store`.
fn node(mut store: MdbxStore<OsDir>) -> Node {
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    )
}

fn import(c: &Node, blocks: &[Block]) {
    for b in blocks {
        c.insert(b.clone(), u64::MAX).unwrap();
    }
}

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn tables(dir: &Path) -> BTreeMap<&'static str, Rows> {
    let env = Env::open_read_only(&dir.join("chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    T::ALL
        .iter()
        .map(|t| (t.name(), rd.range(*t, &[], None).unwrap()))
        .collect()
}

#[test]
fn a_buffered_run_leaves_the_tables_of_one_commit_per_block() {
    let bs = blocks();
    let run = |tag: &str, buffer| {
        let dir = scratch(tag);
        let mut s = open(&dir, true);
        s.set_buffer(buffer);
        let c = node(s);
        import(&c, &bs[..600]);
        let stats = c.with_store(MdbxStore::buffer_stats);
        let mut store = c.into_store();
        store.steady().unwrap();
        (dir, stats)
    };
    let (one, _) = run("one", None);
    // the second run waits for its persists (a small `max_blocks`): both paths are taken
    for (tag, l) in [("async", limits(2, 2, 1_000)), ("full", limits(8, 1, 4))] {
        let (dir, stats) = run(tag, l);
        assert!(stats.persisted > 0, "{tag}: {stats:?}");
        let (a, b) = (tables(&one), tables(&dir));
        for t in T::ALL {
            assert_eq!(a[t.name()], b[t.name()], "{tag}: table {}", t.name());
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    let _ = std::fs::remove_dir_all(one);
}

/// A target at or above the cap (or a cap below 2) is lowered below the cap, so the cap still
/// makes imports wait and the buffer does not grow past it.
#[test]
fn a_target_at_or_above_the_cap_is_kept_below_it() {
    let bs = blocks();
    for (tag, l, cap) in [
        ("target-over", limits(1, 40, 4), 4),
        ("cap-zero", limits(1, 0, 0), 2),
    ] {
        let dir = scratch(tag);
        let mut s = open(&dir, true);
        s.set_buffer(l);
        let c = node(s);
        let mut deepest = 0;
        for b in &bs[..60] {
            c.insert(b.clone(), u64::MAX).unwrap();
            deepest = deepest.max(c.with_store(MdbxStore::buffer_stats).depth);
        }
        let stats = c.with_store(MdbxStore::buffer_stats);
        assert!(stats.persisted > 0, "{tag}: {stats:?}");
        assert!(
            deepest <= cap,
            "{tag}: {deepest} blocks buffered, cap {cap}"
        );
        drop(c);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A standby that starts to sign: the buffer is written and stays off.
#[test]
fn set_durable_writes_the_buffer_and_turns_it_off() {
    let dir = scratch("promote");
    let mut s = open(&dir, true);
    s.set_buffer(limits(64, 1, 1_000));
    let c = node(s);
    let bs = blocks();
    import(&c, &bs[..10]);
    assert!(c.with_store(MdbxStore::buffer_stats).depth > 0);
    c.with_store_mut(Store::set_durable).unwrap();
    let before = c.with_store(|s| s.mdbx_txn_id().unwrap());
    import(&c, &bs[10..11]);
    assert!(c.with_store(|s| s.mdbx_txn_id().unwrap()) > before);
    assert_eq!(c.with_store(MdbxStore::buffer_stats).depth, 0);
    assert_eq!(c.with_store(Store::first_volatile), None);
    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_store_without_group_commit_does_not_buffer() {
    let dir = scratch("signer");
    let mut s = open(&dir, false);
    s.set_buffer(limits(64, 1, 1_000));
    let c = node(s);
    import(&c, &blocks()[..3]);
    let before = c.with_store(|s| s.mdbx_txn_id().unwrap());
    import(&c, &blocks()[3..4]);
    assert!(c.with_store(|s| s.mdbx_txn_id().unwrap()) > before);
    assert_eq!(c.with_store(MdbxStore::buffer_stats).depth, 0);
    assert_eq!(c.with_store(Store::first_volatile), None);
    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}

/// The blocks of a [`World`] on an MDBX store that buffers up to 1,000 of them.
fn world(dir: &Path) -> (World, Chain<MdbxStore<OsDir>, VectorExecutor, Accept>) {
    let mut w = World::new(false, 2);
    for label in ["m5", "a6"] {
        w.make(label);
    }
    let mut s = open(dir, true);
    s.set_buffer(limits(1_000, 1, 1_000));
    let g = w.block("s0");
    s.init_anchor(g.header, MemFlat::default()).unwrap();
    let exec = std::mem::take(&mut w.exec);
    let c = Chain::new(w.spec.clone(), s, exec, accept as Accept);
    (w, c)
}

/// The head, the canonical index, the state and the records are those of branch `tip`.
fn assert_branch(c: &Chain<MdbxStore<OsDir>, VectorExecutor, Accept>, w: &World, tip: &str) {
    let mut label = tip.to_owned();
    assert_eq!(c.head().1, w.blocks[tip].block.hash(), "{tip}");
    loop {
        let g = &w.blocks[&label];
        let (n, hash) = (g.block.number(), g.block.hash());
        assert_eq!(c.reader().canonical_hash(n), Some(hash), "{tip}: {label}");
        c.reader()
            .with_state(hash, &mut |s| {
                assert_eq!(s.account(counter()), g.flat.account(counter()), "{label}");
                let slot = alloy_primitives::B256::from(alloy_primitives::U256::from(n));
                assert_eq!(
                    s.storage(counter(), slot),
                    g.flat.storage(counter(), slot),
                    "{label}"
                );
            })
            .unwrap();
        if n == 0 {
            break;
        }
        assert_eq!(c.record_any(hash).unwrap().block.hash(), hash, "{label}");
        label = w.parent_label(&label);
    }
    let above = w.blocks[tip].block.number() + 1;
    assert_eq!(c.reader().canonical_hash(above), None, "{tip}");
}

/// Engine API order: `newPayload` for each block of a branch, then the forkchoice.
fn adopt(c: &Chain<MdbxStore<OsDir>, VectorExecutor, Accept>, w: &World, labels: &[&str]) {
    for l in labels {
        let b = w.blocks[*l].block.clone();
        c.insert_without_set_head(b, u64::MAX).unwrap();
    }
    let tip = labels.last().unwrap();
    c.adopt_hash(w.blocks[*tip].block.hash()).unwrap();
}

#[test]
fn a_reorg_among_the_buffered_blocks_writes_nothing_to_mdbx() {
    let dir = scratch("reorg");
    let (w, c) = world(&dir);
    let txn = c.with_store(|s| s.mdbx_txn_id().unwrap());
    for l in ["s1", "s2", "m3", "m4", "m5"] {
        adopt(&c, &w, &[l]);
    }
    assert_branch(&c, &w, "m5");
    // to the sibling branch, back, and again
    adopt(&c, &w, &["a3", "a4", "a5", "a6"]);
    assert_branch(&c, &w, "a6");
    c.adopt_hash(w.blocks["m5"].block.hash()).unwrap();
    assert_branch(&c, &w, "m5");
    c.adopt_hash(w.blocks["a6"].block.hash()).unwrap();
    assert_branch(&c, &w, "a6");
    assert_eq!(c.with_store(|s| s.mdbx_txn_id().unwrap()), txn);
    // a shutdown writes the chosen branch
    let mut s = c.into_store();
    s.steady().unwrap();
    assert!(s.mdbx_txn_id().unwrap() > txn);
    drop(s);
    let (c, _) = Chain::open(
        w.spec.clone(),
        open(&dir, true),
        VectorExecutor::default(),
        accept as Accept,
    )
    .unwrap();
    assert_branch(&c, &w, "a6");
    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}

/// A reorg that stays in memory cuts segment frames; a kill then finds the datadir whole.
#[test]
fn a_kill_after_a_buffered_reorg_reopens_at_the_persisted_block() {
    let dir = scratch("reorg-kill");
    let (mut w, c) = world(&dir);
    for l in ["s1", "s2"] {
        adopt(&c, &w, &[l]);
    }
    c.with_store_mut(MdbxStore::steady).unwrap();
    for l in ["m3", "m4", "m5"] {
        adopt(&c, &w, &[l]);
    }
    adopt(&c, &w, &["a3"]);
    assert_branch(&c, &w, "a3");
    // the overlay dies with the store, as it does with the process
    drop(c);
    let exec = std::mem::take(&mut World::new(false, 2).exec);
    let (c, _) = Chain::open(w.spec.clone(), open(&dir, true), exec, accept as Accept).unwrap();
    assert_branch(&c, &w, "s2");
    drop(c);
    // and it takes the blocks again
    w = World::new(false, 2);
    w.make("m5");
    let exec = std::mem::take(&mut w.exec);
    let (c, _) = Chain::open(w.spec.clone(), open(&dir, true), exec, accept as Accept).unwrap();
    for l in ["m3", "m4", "m5"] {
        adopt(&c, &w, &[l]);
    }
    assert_branch(&c, &w, "m5");
    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}

const CHILD: &str = "XONE_BUFFER_KILL_DIR";
const KILLED_AT: usize = 500;

/// The process [`a_killed_node_reopens_at_the_last_persisted_block`] kills: it imports and waits.
#[test]
#[ignore = "run by a_killed_node_reopens_at_the_last_persisted_block"]
fn kill_child() {
    let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) else {
        return;
    };
    let mut s = open(&dir, true);
    s.set_buffer(limits(4, 3, 1_000));
    let c = node(s);
    import(&c, &blocks()[..KILLED_AT]);
    assert!(c.with_store(MdbxStore::buffer_stats).depth > 0);
    std::fs::write(dir.join("ready"), b"").unwrap();
    std::thread::sleep(Duration::from_secs(600));
}

#[test]
fn a_killed_node_reopens_at_the_last_persisted_block() {
    let dir = scratch("kill9");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "kill_child", "--ignored"])
        .env(CHILD, &dir)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !dir.join("ready").exists() {
        assert!(child.try_wait().unwrap().is_none(), "the child ended");
        assert!(start.elapsed() < Duration::from_secs(300));
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    child.wait().unwrap();

    let bs = blocks();
    // what a restart does: reconcile, restore the executor context from the stored rows, open
    let mut store = open(&dir, true);
    resume(&mut store).unwrap();
    let exec = XdcExecutor::restore(NET, &store).unwrap();
    let c = Chain::new(NET.spec(), store, exec, accept as Accept);
    let (n, hash) = c.head();
    let imported = bs[KILLED_AT - 1].number();
    assert!(n < imported, "nothing was buffered: head {n}");
    assert!(n + 32 > imported, "the persists stopped: head {n}");
    let at = bs.iter().position(|b| b.number() == n).unwrap();
    assert_eq!(hash, bs[at].hash());
    import(&c, &bs[at + 1..KILLED_AT + 100]);
    assert_eq!(c.head().1, bs[KILLED_AT + 99].hash());
    drop(c);
    let _ = std::fs::remove_dir_all(dir);
}

/// Engine API latency, `newPayload` and forkchoice per block, for each commit mode. Run it on the
/// disk under test, with and without another process that syncs on it:
/// `XONE_BENCH_DIR=<dir> cargo test --release -p xone-sync --features testkit --test persist_buffer
/// latency -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn latency() {
    let root = std::env::var_os("XONE_BENCH_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let bs = blocks();
    // (mode, group commit period, buffer)
    let modes = [
        ("sync every block (signer)", None, None),
        ("group commit 1s", Some(1_000), None),
        ("group 1s + buffer 32/2", Some(1_000), limits(32, 2, 128)),
        ("group 1s + buffer 2/2", Some(1_000), limits(2, 2, 64)),
    ];
    for (name, group, buffer) in modes {
        let dir = root.join(format!("xone-buffer-latency-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg_store = open(&dir, group.is_some());
        cfg_store.set_buffer(buffer);
        cfg_store.set_defer_side_writes(group.is_some());
        let c = node(cfg_store);
        let (mut np, mut fcu) = (Vec::new(), Vec::new());
        for b in &bs {
            let t = Instant::now();
            c.insert_engine_payload(b.clone(), u64::MAX).unwrap();
            np.push(t.elapsed());
            let t = Instant::now();
            c.adopt_hash(b.hash()).unwrap();
            fcu.push(t.elapsed());
            // group commit syncs by time: blocks arrive apart, as at a chain's tip
            std::thread::sleep(Duration::from_millis(20));
        }
        for (call, mut v) in [("newPayload", np), ("forkchoice", fcu)] {
            v.sort();
            let p = |q: usize| v[(v.len() - 1) * q / 1000].as_micros();
            println!(
                "{name:28} {call:10} n={} p50={}us p95={}us p99={}us p999={}us max={}us",
                v.len(),
                p(500),
                p(950),
                p(990),
                p(999),
                p(1000)
            );
        }
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
