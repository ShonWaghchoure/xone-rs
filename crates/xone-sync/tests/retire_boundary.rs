#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! Retired archive history: the `schema` marker that makes an older build refuse the datadir, and
//! the unwind and dry-run refusals at the retirement boundary (`end - 1` allowed, `end - 2` refused).

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use xone_consensus::verify::Body;
use xone_db::{
    mdbx::{Env, T},
    segments::OsDir,
};
use xone_primitives::Header;
use xone_state::{
    trie::{state_root, storage_root},
    Account, MemFlat, StateDiff,
};
use xone_sync::{
    mdbx::{dry::PriorState, retire, Config, MdbxStore},
    store::{Block, Record, Store, StoreError, Unwound},
};

const HEAD: u64 = 40;
const WIDTH: u64 = 8;

fn addr(i: u64) -> Address {
    Address::from_word(B256::from(U256::from(i)))
}

fn account(n: u64) -> Account {
    Account {
        balance: U256::from(n).into(),
        storage_root: storage_root([]),
        ..Default::default()
    }
}

fn open(dir: &std::path::Path) -> MdbxStore<OsDir> {
    let cfg = Config {
        retention: 64,
        per_file: 100_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: true,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    let mut s = MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), cfg).unwrap();
    xone_sync::chain::resume::resume(&mut s).unwrap();
    s
}

/// An archive store of `HEAD` blocks; account `n % 5 + 1` changes at block `n`.
fn archive(dir: &std::path::Path) -> MdbxStore<OsDir> {
    let mut s = open(dir);
    s.set_archive(true).unwrap();
    s.init_anchor(
        Header {
            state_root: state_root([]),
            gas_limit: 8_000_000,
            ..Default::default()
        },
        MemFlat::default(),
    )
    .unwrap();
    let mut state: BTreeMap<Address, u64> = BTreeMap::new();
    let mut parent = s.head().1;
    for n in 1..=HEAD {
        let a = addr(n % 5 + 1);
        let mut d = StateDiff::default();
        d.accounts.insert(a, Some(account(n)));
        state.insert(a, n);
        let h = Header {
            number: n,
            parent_hash: parent,
            state_root: state_root(state.iter().map(|(a, b)| (*a, account(*b)))),
            gas_limit: 8_000_000,
            timestamp: n,
            ..Default::default()
        };
        parent = h.hash();
        let rec = Record {
            block: Block::new(h, Body::default()),
            receipts: vec![],
            diff: d,
            aux: Default::default(),
            codes: Default::default(),
        };
        s.commit_block(&rec, None).unwrap();
    }
    s
}

fn meta(dir: &std::path::Path, key: &[u8]) -> Option<Vec<u8>> {
    let env = Env::open_read_only(&dir.join("chain.mdbx")).ok()?;
    let v = env.read().unwrap().get(T::Meta, key).unwrap();
    v
}

fn schema(dir: &std::path::Path) -> Option<u64> {
    meta(dir, b"schema").map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

fn retired_end(dir: &std::path::Path) -> u64 {
    meta(dir, b"hist_retired").map_or(0, |b| {
        xone_db::segments::history::Retired::decode(&b).unwrap().end
    })
}

#[test]
fn retirement_marks_the_datadir_too_new_for_a_build_that_reads_schema_6() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let s = archive(dir);
    drop(s);
    // a datadir made by this build is schema 12 from its first open
    assert_eq!(schema(dir), Some(12));
    // a datadir made by an older build: schema 6, which older builds open, before retirement
    set_schema(dir, 6);
    assert_eq!(schema(dir), Some(6));
    let d = OsDir::open(dir).unwrap();
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dir.join("chain.mdbx"), &names).unwrap();
    let r = retire::retire(&env, &d, WIDTH, HEAD - WIDTH).unwrap();
    assert!(r.epochs > 0 && r.end > 1, "{r:?}");
    drop(env);
    drop(d);
    // the marker an older build (which reads up to 6) refuses at open
    assert_eq!(schema(dir), Some(7));
    assert!(xone_db::mdbx::refuse_newer_schema(&dir.join("chain.mdbx")).is_ok());
    // this build opens it and keeps the marker
    let s = open(dir);
    drop(s);
    assert_eq!(schema(dir), Some(7));

    // a datadir retired before the marker existed (schema 6 with `hist_retired`) takes 7 on open
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dir.join("chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    tx.put(T::Meta, b"schema", &6u64.to_le_bytes()).unwrap();
    tx.commit().unwrap();
    drop(env);
    let s = open(dir);
    drop(s);
    assert_eq!(schema(dir), Some(7));
}

fn set_schema(dir: &std::path::Path, v: u64) {
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dir.join("chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    tx.put(T::Meta, b"schema", &v.to_le_bytes()).unwrap();
    tx.commit().unwrap();
}

fn retire_all(dir: &std::path::Path) -> retire::Report {
    let d = OsDir::open(dir).unwrap();
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dir.join("chain.mdbx"), &names).unwrap();
    retire::retire(&env, &d, WIDTH, HEAD - WIDTH).unwrap()
}

#[test]
fn an_unretired_datadir_stays_at_schema_6() {
    let tmp = tempfile::tempdir().unwrap();
    drop(archive(tmp.path()));
    // what an older build left: schema 6
    set_schema(tmp.path(), 6);
    let s = open(tmp.path());
    drop(s);
    assert_eq!(schema(tmp.path()), Some(6));
    assert_eq!(retired_end(tmp.path()), 0);
}

/// Schema 7 is a retired datadir with its leaf rows; schema 8 is a leafless datadir. Each keeps
/// its own marker, and retiring a leafless datadir never lowers it to 7.
#[test]
fn retired_schema_7_and_leafless_schema_8_keep_their_markers() {
    // retired, schema 7: opens and stays 7
    let retired = tempfile::tempdir().unwrap();
    drop(archive(retired.path()));
    set_schema(retired.path(), 6);
    let r = retire_all(retired.path());
    assert!(r.epochs > 0, "{r:?}");
    assert_eq!(schema(retired.path()), Some(7));
    drop(open(retired.path()));
    assert_eq!(schema(retired.path()), Some(7));

    // a datadir made by this build is schema 12: small subtrees omitted, Zstd bytecodes, packed HS
    let lean = tempfile::tempdir().unwrap();
    drop(archive(lean.path()));
    assert_eq!(schema(lean.path()), Some(12));
    drop(open(lean.path()));
    assert_eq!(schema(lean.path()), Some(12));

    // retiring it keeps schema 12: neither `retire-history` nor the next open lowers it to 7
    let r = retire_all(lean.path());
    assert!(r.epochs > 0, "{r:?}");
    assert_eq!(schema(lean.path()), Some(12));
    drop(open(lean.path()));
    assert_eq!(schema(lean.path()), Some(12));

    // schema 8, schema 9 and schema 10 stay as they are
    for keep in [8u64, 9u64, 10u64, 11u64] {
        let prev = tempfile::tempdir().unwrap();
        drop(archive(prev.path()));
        set_schema(prev.path(), keep);
        drop(open(prev.path()));
        assert_eq!(schema(prev.path()), Some(keep));
    }

    // a build that reads up to schema 10 refuses schema 11: the refusal is `marker > newest`, and
    // this build's newest is 11, so the next marker, 12, is refused here the same way
    assert_eq!(xone_db::mdbx::KNOWN_SCHEMA, 12);
    const SCHEMA_11_BUILD: u64 = 11;
    assert!(schema(lean.path()).unwrap() > SCHEMA_11_BUILD);
    set_schema(lean.path(), 13);
    let cfg = Config {
        retention: 64,
        per_file: 100_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: true,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    let e = MdbxStore::open(
        &lean.path().join("chain.mdbx"),
        OsDir::open(lean.path()).unwrap(),
        cfg,
    )
    .err()
    .expect("schema 13 refused");
    assert!(e.to_string().contains("schema 13"), "{e}");
}

#[test]
fn unwind_stops_at_the_retired_history() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    drop(archive(dir));
    let d = OsDir::open(dir).unwrap();
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dir.join("chain.mdbx"), &names).unwrap();
    let r = retire::retire(&env, &d, WIDTH, HEAD - WIDTH).unwrap();
    drop(env);
    drop(d);
    let mut s = open(dir);
    let end = r.end;
    assert!(end >= 2 * WIDTH, "{r:?}");
    // end - 2 is inside the retired history: refused, and nothing moves
    let refused = s.unwind_to(end - 2, Unwound::Drop);
    assert!(
        matches!(refused, Err(StoreError::Unwind(n)) if n == end - 2),
        "{refused:?}"
    );
    assert_eq!(s.head().0, HEAD);
    // end - 1 is the last block whose changesets the unwind needs from chain.mdbx only: allowed
    s.unwind_to(end - 1, Unwound::Drop).unwrap();
    assert_eq!(s.head().0, end - 1);
}

#[test]
fn dry_run_stops_at_the_retired_history() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    drop(archive(dir));
    let d = OsDir::open(dir).unwrap();
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dir.join("chain.mdbx"), &names).unwrap();
    let r = retire::retire(&env, &d, WIDTH, HEAD - WIDTH).unwrap();
    drop(env);
    drop(d);
    let end = r.end;
    assert!(end >= 2 * WIDTH, "{r:?}");
    let rd = { Env::open_read_only(&dir.join("chain.mdbx")).unwrap() };
    let rd = rd.read().unwrap();
    PriorState::new(&rd, end - 1, HEAD, 1 << 20).unwrap();
    let e = PriorState::new(&rd, end - 2, HEAD, 1 << 20)
        .err()
        .expect("below the retired history");
    assert!(e.contains("below the retired history"), "{e}");
}
