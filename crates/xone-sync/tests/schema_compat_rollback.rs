#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! Cross-version open and rollback of the state-table schema: a new datadir kept at the
//! previous schema by the N-1 opt-in, committed with 10 blocks, reopened without the opt-in and
//! still at the previous schema; the default new datadir at this build's schema refused by the
//! opt-in; the migration registry discipline; and the LogBitmaps v2 rollback warning.

use alloy_primitives::Bytes;
use flate2::read::GzDecoder;
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::mdbx::{Env, KNOWN_SCHEMA, T};
use xone_db::migrations::{layout_bump_is_covered, PREVIOUS_LAYOUT, REGISTRY};
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{Config, MdbxStore, OpenError, PREVIOUS_SCHEMA},
    store::{Block, Store},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;

fn accept(
    _: &dyn ChainRead,
    _: &xone_primitives::Header,
    _: &xone_primitives::Header,
    _: u64,
) -> Result<(), HeaderError> {
    Ok(())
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

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "xone-schema-compat-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open(d: &Path, previous: bool) -> Result<MdbxStore<xone_db::segments::OsDir>, OpenError> {
    MdbxStore::open_with_compat(
        &d.join("chain.mdbx"),
        xone_db::segments::OsDir::open(d).unwrap(),
        cfg(),
        previous,
    )
}

/// (schema marker, HashedStorages packed)
fn layout(d: &Path) -> (Option<u64>, bool) {
    let env = Env::open_read_only(&d.join("chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    let m = rd
        .get(T::Meta, b"schema")
        .unwrap()
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
    (m, env.hs_packed())
}

/// Commits genesis and the next 10 Apothem blocks.
fn commit_ten(s: MdbxStore<xone_db::segments::OsDir>) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    let mut s = s;
    let (g, flat, _) = genesis(NET).unwrap();
    s.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        s,
        XdcExecutor::new(NET).unwrap(),
        accept as fn(&dyn ChainRead, &_, &_, u64) -> Result<(), HeaderError>,
    );
    for l in text.lines().skip(1).take(10) {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        let raw: Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
        let (h, b) = decode_block(raw.as_ref()).unwrap();
        c.insert_open(Block::new(h, b), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    drop(c.into_store());
}

#[test]
fn a_new_datadir_kept_at_the_previous_schema_reopens_on_the_previous_schema_rules() {
    assert_eq!((PREVIOUS_SCHEMA, KNOWN_SCHEMA), (11, 12));
    let d = dir("previous");
    let s = open(&d, true).unwrap();
    assert!(
        s.env().hs_packed(),
        "previous layout (schema 11) has packed HashedStorages"
    );
    commit_ten(s);
    assert_eq!(layout(&d), (Some(PREVIOUS_SCHEMA), true));
    // the rollout is confirmed: the next start drops the opt-in, and the datadir stays at 10,
    // which the previous release reads
    let s = open(&d, false).unwrap();
    assert_eq!(s.head().0, 10);
    drop(s);
    assert_eq!(layout(&d), (Some(PREVIOUS_SCHEMA), true));
    // and a start that still passes the opt-in opens it too
    drop(open(&d, true).unwrap());
    assert_eq!(layout(&d), (Some(PREVIOUS_SCHEMA), true));
}

#[test]
fn a_default_new_datadir_is_this_schema_and_the_opt_in_refuses_it() {
    let d = dir("current");
    let s = open(&d, false).unwrap();
    assert!(s.env().hs_packed());
    drop(s);
    assert_eq!(layout(&d), (Some(KNOWN_SCHEMA), true));
    match open(&d, true) {
        Err(e @ OpenError::CompatSchema(v)) => {
            assert_eq!(v, KNOWN_SCHEMA);
            assert!(e.to_string().contains("nothing was changed"), "{e}");
        }
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("the opt-in opened a schema 12 datadir"),
    }
    assert_eq!(layout(&d), (Some(KNOWN_SCHEMA), true));
}

#[test]
fn a_schema_bump_needs_the_previous_layout_or_a_registered_migration() {
    assert!(
        layout_bump_is_covered(KNOWN_SCHEMA, PREVIOUS_LAYOUT, REGISTRY.len()),
        "KNOWN_SCHEMA {KNOWN_SCHEMA}: set migrations::PREVIOUS_LAYOUT to {} or register the layout step in migrations::REGISTRY",
        KNOWN_SCHEMA - 1
    );
    assert!(!layout_bump_is_covered(13, 11, 0));
    assert!(layout_bump_is_covered(13, 11, 1));
    assert!(layout_bump_is_covered(13, 12, 0));
}

#[test]
fn a_v2_log_index_without_v1_rows_warns_before_a_rollback() {
    let d = dir("logs");
    let s = open(&d, false).unwrap();
    // a new datadir is v2 with an empty v1 table
    let why = xone_sync::mdbx::log_index_rollback_warning(&s.env())
        .unwrap()
        .expect("warning");
    assert!(why.contains("LogBitmaps v2"), "{why}");
    assert!(why.contains("eth_getLogs"), "{why}");
    // a v1 datadir does not warn
    let env = s.env();
    let tx = env.write().unwrap();
    tx.del(T::Meta, b"logindex2").unwrap();
    tx.commit().unwrap();
    assert_eq!(
        xone_sync::mdbx::log_index_rollback_warning(&s.env()).unwrap(),
        None
    );
}
