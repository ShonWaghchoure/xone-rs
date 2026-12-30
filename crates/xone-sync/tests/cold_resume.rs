#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! Resume and evicted cold chunks: a lost cold file while the volume is mounted fails
//! the start, a detached volume still starts, and the link from the block above an offline
//! chunk to that chunk's canonical hash is still checked.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use alloy_primitives::B256;
use xone_db::{
    cold::ColdVolume,
    mdbx::{Env, T},
    segments::OsDir,
};
use xone_primitives::Header;
use xone_state::{trie::state_root, MemFlat};
use xone_sync::{
    chain::resume::{resume, ResumeError},
    mdbx::{Config, MdbxStore},
    store::{Block, Record, Store},
};

const HEAD: u64 = 40;

fn open(dir: &Path) -> MdbxStore<OsDir> {
    let cfg = Config {
        retention: 64,
        per_file: 10,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: true,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), cfg).unwrap()
}

/// Chunks of 10 blocks, head 40: chunks 0, 10 and 20 are closed and below the head chunk.
fn filled(dir: &Path) -> Vec<B256> {
    let mut s = open(dir);
    resume(&mut s).unwrap();
    s.set_archive(true).unwrap();
    let g = Header {
        state_root: state_root([]),
        gas_limit: 8_000_000,
        ..Default::default()
    };
    let mut hashes = vec![g.hash()];
    s.init_anchor(g, MemFlat::default()).unwrap();
    for n in 1..=HEAD {
        let h = Header {
            number: n,
            parent_hash: *hashes.last().unwrap(),
            state_root: state_root([]),
            gas_limit: 8_000_000,
            timestamp: n,
            ..Default::default()
        };
        hashes.push(h.hash());
        let rec = Record {
            block: Block::new(h, Default::default()),
            receipts: vec![],
            diff: Default::default(),
            aux: Default::default(),
            codes: Default::default(),
        };
        s.commit_block(&rec, None).unwrap();
    }
    hashes
}

fn evict(root: &Path, cold: &Path) {
    fs::create_dir_all(cold).unwrap();
    let mut v = ColdVolume::open(root, cold, 1, B256::ZERO).unwrap();
    let stop = AtomicBool::new(false);
    while v.copy_pass(HEAD, 1024, &stop).unwrap() {}
    let list = v.evictable(0, &stop).unwrap();
    let n = list.iter().filter(|e| e.apply().unwrap()).count();
    assert!(n > 0, "nothing evicted");
}

fn link(root: &Path, first: u64) -> bool {
    fs::symlink_metadata(root.join(format!("static/headers/{first:010}.seg")))
        .unwrap()
        .is_symlink()
}

struct Case {
    _t: tempfile::TempDir,
    root: PathBuf,
    cold: PathBuf,
    hashes: Vec<B256>,
}

fn case() -> Case {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("hot");
    let cold = t.path().join("cold");
    let hashes = filled(&root);
    evict(&root, &cold);
    assert!(link(&root, 0) && link(&root, 20), "chunks 0 and 20 evicted");
    assert!(!link(&root, 30), "chunk 30 stays hot");
    Case {
        _t: t,
        root,
        cold,
        hashes,
    }
}

#[test]
fn a_lost_cold_header_file_fails_resume_while_the_volume_is_mounted() {
    let c = case();
    fs::remove_file(c.cold.join("static/headers/0000000000.seg")).unwrap();
    let mut s = open(&c.root);
    let err = resume(&mut s).unwrap_err();
    // Startup cleanup opens the dangling link, or the header walk finds the header missing:
    // either way the node refuses to start instead of treating the loss as a detached volume.
    assert!(
        matches!(
            err,
            ResumeError::Store(_) | ResumeError::MissingHeader { .. }
        ),
        "{err:?}"
    );
}

#[test]
fn a_detached_cold_volume_still_resumes() {
    let c = case();
    fs::rename(&c.cold, c.cold.with_extension("away")).unwrap();
    let mut s = open(&c.root);
    resume(&mut s).expect("a detached volume starts");
}

#[test]
fn the_link_into_an_offline_chunk_is_checked() {
    let c = case();
    // block 30 is hot; its parent is block 29, in evicted chunk 20
    fs::rename(&c.cold, c.cold.with_extension("away")).unwrap();
    {
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&c.root.join("chain.mdbx"), &names).unwrap();
        let wr = env.write().unwrap();
        wr.put(
            T::CanonicalHeaders,
            &29u64.to_be_bytes(),
            B256::repeat_byte(9).as_slice(),
        )
        .unwrap();
        wr.commit().unwrap();
    }
    let mut s = open(&c.root);
    assert_eq!(s.canonical_hash(29), Some(B256::repeat_byte(9)));
    let err = resume(&mut s).unwrap_err();
    assert!(
        matches!(err, ResumeError::BrokenLink { number: 30 }),
        "{err:?}"
    );
    let _ = c.hashes;
}
