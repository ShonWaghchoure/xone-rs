#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `admin_prune` on a `--state.disk` node: blocks are imported, read and reorganised while the
//! prune runs, and afterwards the trie rows are exactly those a rebuild from the flat tables
//! writes, with the header's state root.

mod common;

use std::{
    path::Path,
    time::{Duration, Instant},
};

use common::{parts, scratch, vectors_of};
use xone_chainspec::Network;
use xone_db::mdbx::{Env, T};
use xone_node::services::core::{now, Core, Opts};
use xone_state::pathpack;
use xone_sync::mdbx::trierows::rebuild_parallel;

const HEAD: usize = 200;

fn open(dir: &Path, disk_state: bool, archive: bool) -> Core {
    let net = Network::Net2040;
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        50,
        Opts {
            disk_state,
            archive,
            ..Opts::default()
        },
    )
    .unwrap()
}

fn rows(env: &Env) -> Vec<(Vec<u8>, Vec<u8>)> {
    env.read().unwrap().range(T::TrieNodes, &[], None).unwrap()
}

/// Rows of the storage trie of an account that does not exist: all dead.
fn add_dead(env: &Env, n: u32) {
    let prefix = [&[1u8][..], &[0xee; 32]].concat();
    let tx = env.write().unwrap();
    for i in 0..n {
        let nibs: Vec<u8> = (0..8)
            .map(|d| u8::try_from((i >> (4 * d)) & 0xf).unwrap())
            .collect();
        let key = pathpack::pack_key_nibs(&prefix, &nibs);
        tx.put(T::TrieNodes, &key, &[0xc2, 0x80, 0x80]).unwrap();
    }
    tx.commit().unwrap();
}

fn wait(core: &Core) {
    let t = Instant::now();
    while core.state_prune.running() {
        assert!(t.elapsed() < Duration::from_secs(120), "the prune hangs");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_prune_runs_beside_import_reads_and_a_reorg() {
    let dir = scratch("stateprune");
    let blocks = vectors_of("net2040-0-899.jsonl.gz", HEAD);
    let core = open(&dir, true, false);
    let import = |n: usize| {
        let (h, body) = parts(&blocks[n]);
        core.import(h, body, now()).unwrap();
    };
    (1..=HEAD / 2).for_each(import);
    let env = core.chain.with_store(|s| s.env());
    add_dead(&env, 100_000);

    assert_eq!(core.prune_state(), "starting");
    assert_eq!(core.prune_state(), "alreadyRunning");
    let mut reorged_during_prune = false;
    for (n, block) in blocks.iter().enumerate().skip(HEAD / 2 + 1) {
        import(n);
        if n % 20 == 1 {
            // a reorg: the last blocks are undone and imported again
            core.unwind_to(n as u64 - 5).unwrap();
            (n - 4..=n).for_each(import);
            // the first one comes right after the start; later blocks may outlast the prune
            reorged_during_prune |= core.state_prune.running();
        }
        let root = core.chain.with_store(|s| s.state_root());
        assert_eq!(root, block.header.state_root, "block {n}");
    }
    wait(&core);
    assert!(
        reorged_during_prune,
        "the prune ended before the first reorg"
    );
    assert_eq!(core.head().0, HEAD as u64);

    let pruned = rows(&env);
    assert_eq!(
        rebuild_parallel(&env, 2).unwrap(),
        blocks[HEAD].header.state_root
    );
    assert_eq!(pruned, rows(&env), "a live row went or a dead one stayed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_node_dropped_mid_prune_reopens_and_prunes_the_rest() {
    let dir = scratch("stateprune-drop");
    let blocks = vectors_of("net2040-0-899.jsonl.gz", 40);
    let core = open(&dir, true, false);
    for b in &blocks[1..=40] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let env = core.chain.with_store(|s| s.env());
    let live = rows(&env);
    add_dead(&env, 50_000);
    drop(env);
    assert_eq!(core.prune_state(), "starting");
    drop(core); // stops the thread and waits for it

    let core = open(&dir, true, false);
    assert_eq!(core.head().0, 40);
    let env = core.chain.with_store(|s| s.env());
    assert!(rows(&env).len() > live.len(), "the prune was not cut short");
    assert_eq!(core.prune_state(), "starting");
    wait(&core);
    assert_eq!(rows(&env), live);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn archive_and_memory_state_nodes_answer_disabled() {
    for (tag, disk, archive) in [("archive", true, true), ("memory", false, false)] {
        let dir = scratch(&format!("stateprune-{tag}"));
        let core = open(&dir, disk, archive);
        assert_eq!(core.prune_state(), "disabled", "{tag}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
