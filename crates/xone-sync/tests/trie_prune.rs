#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The online prune of `TrieNodes` deletes the rows the trie does not reach and no other, in
//! batches of any size, across a close of the environment, and deletes nothing that hash-checked
//! nodes do not prove dead.

use std::{path::Path, sync::Arc};

use alloy_primitives::B256;
use xone_db::mdbx::{Env, T};
use xone_snap::testkit::flat_state;
use xone_state::{pathpack, trie::flat_root, FlatRead};
use xone_sync::mdbx::{
    trieprune::{sweep, SweepError},
    trierows::{rebuild_parallel, LEAFLESS_SCHEMA, TRIEROOT_KEY},
};

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn env(d: &Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(d, &names).unwrap())
}

fn rows(env: &Env) -> Rows {
    env.read().unwrap().range(T::TrieNodes, &[], None).unwrap()
}

/// The flat tables of a test state, the trie rows built from them and the marker.
fn built(d: &Path) -> (Arc<Env>, B256) {
    let (flat, _) = flat_state(2_000);
    let env = env(d);
    let tx = env.write().unwrap();
    for (ha, acc) in flat.hashed_accounts() {
        tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
            .unwrap();
        for (hs, v) in flat.hashed_slots(ha) {
            let k = [ha.as_slice(), hs.as_slice()].concat();
            tx.put(T::HashedStorages, &k, &v.to_be_bytes::<32>())
                .unwrap();
        }
    }
    tx.commit().unwrap();
    let root = rebuild_parallel(&env, 2).unwrap();
    assert_eq!(root, flat_root(&flat));
    let tx = env.write().unwrap();
    tx.put(T::Meta, TRIEROOT_KEY, root.as_slice()).unwrap();
    tx.commit().unwrap();
    (env, root)
}

/// Writes rows at positions the trie does not have: under an account that does not exist, deep
/// below the account trie, and deep below the storage trie of an account that has one. Returns
/// how many.
fn add_dead(env: &Env) -> u64 {
    let have = rows(env);
    let owner = have
        .iter()
        .find_map(|(k, _)| (k.first() == Some(&1)).then(|| k[..33].to_vec()))
        .expect("the state has a storage trie");
    let mut n = 0;
    let tx = env.write().unwrap();
    let ghost = [&[1u8][..], &[0xee; 32]].concat();
    for prefix in [&[0u8][..], &owner, &ghost] {
        for i in 0..40u8 {
            let key = pathpack::pack_key_nibs(prefix, &[i % 16, i / 16, 1, 2, 3, 4, 5, 6, 7, 8]);
            tx.put(T::TrieNodes, &key, &[0xc2, 0x80, 0x80]).unwrap();
            n += 1;
        }
    }
    tx.commit().unwrap();
    n
}

fn prune_all(env: &Env, batch: usize) -> u64 {
    let (mut from, mut deleted) = (Vec::new(), 0);
    loop {
        let s = sweep(env, &from, batch).unwrap();
        deleted += s.deleted;
        match s.next {
            Some(n) => from = n,
            None => return deleted,
        }
    }
}

#[test]
fn every_dead_row_goes_and_every_live_row_stays() {
    for batch in [1, 7, 100_000] {
        let d = tempfile::tempdir().unwrap();
        let (env, _) = built(d.path());
        let live = rows(&env);
        assert_eq!(prune_all(&env, batch), 0, "a built trie has no dead row");
        let dead = add_dead(&env);
        assert_eq!(prune_all(&env, batch), dead, "batch {batch}");
        assert_eq!(rows(&env), live, "batch {batch}");
    }
}

#[test]
fn a_prune_cut_short_leaves_a_whole_trie_and_the_next_one_ends_the_work() {
    let d = tempfile::tempdir().unwrap();
    let (env_a, root) = built(d.path());
    let live = rows(&env_a);
    let dead = add_dead(&env_a);
    // some batches, then the process goes away: no cursor is kept
    let (mut from, mut gone) = (Vec::new(), 0);
    while gone == 0 {
        let s = sweep(&env_a, &from, 50).unwrap();
        gone += s.deleted;
        from = s.next.expect("dead rows lie before the end");
    }
    drop(env_a);
    let env = env(d.path());
    assert!(rows(&env).len() > live.len(), "the prune was cut short");
    assert_eq!(rebuild_check(&env, &live), root);
    assert_eq!(prune_all(&env, 50), dead - gone);
    assert_eq!(rows(&env), live);
}

/// Every live row is still there; returns the marker.
fn rebuild_check(env: &Env, live: &Rows) -> B256 {
    let have = rows(env);
    assert!(live.iter().all(|r| have.binary_search(r).is_ok()));
    let m = env.read().unwrap().get(T::Meta, TRIEROOT_KEY).unwrap();
    B256::from_slice(&m.unwrap())
}

#[test]
fn a_damaged_trie_or_no_marker_deletes_nothing_it_cannot_prove() {
    let d = tempfile::tempdir().unwrap();
    let (env, root) = built(d.path());
    add_dead(&env);
    // a node with rows below it goes: what is below it cannot be judged
    let victim = pathpack::pack_key_nibs(&[0], &[3]);
    let tx = env.write().unwrap();
    assert!(tx.get(T::TrieNodes, &victim).unwrap().is_some());
    tx.del(T::TrieNodes, &victim).unwrap();
    tx.commit().unwrap();
    let before = rows(&env);
    let e = sweep(&env, &[], 100_000).unwrap_err();
    assert!(matches!(e, SweepError::Corrupt(_)), "{e}");
    assert_eq!(rows(&env), before);
    // no marker: a rebuild or a snap install owns the rows
    let tx = env.write().unwrap();
    tx.del(T::Meta, TRIEROOT_KEY).unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        sweep(&env, &[], 100_000),
        Err(SweepError::NotReady)
    ));
    assert_eq!(rows(&env), before);
    // a marker of another root: the root row does not match it
    let tx = env.write().unwrap();
    tx.put(T::Meta, TRIEROOT_KEY, B256::repeat_byte(9).as_slice())
        .unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        sweep(&env, &[], 100_000),
        Err(SweepError::Corrupt(_))
    ));
    assert_eq!(rows(&env), before);
    assert_ne!(root, B256::repeat_byte(9));
}

/// Marks the datadir leafless (schema 8) and builds its trie rows again, so that the leaf rows
/// the flat tables give are not stored; returns the rows that stay stored.
fn make_leafless(env: &Arc<Env>, root: B256) -> Rows {
    let full = rows(env);
    let tx = env.write().unwrap();
    tx.put(T::Meta, b"schema", &LEAFLESS_SCHEMA.to_le_bytes())
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(rebuild_parallel(env, 2).unwrap(), root);
    let tx = env.write().unwrap();
    tx.put(T::Meta, TRIEROOT_KEY, root.as_slice()).unwrap();
    tx.commit().unwrap();
    let kept = rows(env);
    assert!(kept.len() < full.len(), "no leaf row was omitted");
    assert!(kept.iter().all(|r| full.contains(r)));
    kept
}

#[test]
fn a_prune_of_a_leafless_schema_8_datadir_derives_the_omitted_leaves() {
    for batch in [1, 7, 100_000] {
        let d = tempfile::tempdir().unwrap();
        let (env, root) = built(d.path());
        let live = make_leafless(&env, root);
        assert_eq!(
            prune_all(&env, batch),
            0,
            "a built leafless trie has no dead row, batch {batch}"
        );
        let dead = add_dead(&env);
        assert_eq!(prune_all(&env, batch), dead, "batch {batch}");
        assert_eq!(rows(&env), live, "batch {batch}");
        assert_eq!(rebuild_check(&env, &live), root);
    }
}

#[test]
fn a_damaged_leafless_schema_8_trie_deletes_nothing_it_cannot_prove() {
    let d = tempfile::tempdir().unwrap();
    let (env, root) = built(d.path());
    make_leafless(&env, root);
    add_dead(&env);
    // a stored node with rows below it goes: what is below it cannot be judged
    let victim = pathpack::pack_key_nibs(&[0], &[3]);
    let tx = env.write().unwrap();
    assert!(tx.get(T::TrieNodes, &victim).unwrap().is_some());
    tx.del(T::TrieNodes, &victim).unwrap();
    tx.commit().unwrap();
    let before = rows(&env);
    let e = sweep(&env, &[], 100_000).unwrap_err();
    assert!(matches!(e, SweepError::Corrupt(_)), "{e}");
    assert_eq!(rows(&env), before);
}

#[test]
fn a_sweep_while_the_persistence_buffer_is_open_deletes_nothing_and_keeps_its_place() {
    let d = tempfile::tempdir().unwrap();
    let (env, _) = built(d.path());
    let live = rows(&env);
    let dead = add_dead(&env);
    let all = rows(&env);
    env.begin_batch();
    // a buffered block's rows, as the store commits them into the open batch
    let tx = env.write().unwrap();
    tx.put(T::Meta, b"buffered-test", b"1").unwrap();
    tx.commit().unwrap();
    let bytes = env.batch_bytes();
    let seq = env.batch_seq();
    let (mut from, mut deferred) = (Vec::new(), 0);
    for _ in 0..1_000 {
        let s = sweep(&env, &from, 50).unwrap();
        assert_eq!(s.deleted, 0, "a sweep deleted rows into the open batch");
        assert_eq!(
            env.batch_bytes(),
            bytes,
            "the open batch grew by prune rows"
        );
        assert_eq!(
            env.batch_seq(),
            seq,
            "a prune commit entered the open batch"
        );
        if s.deferred {
            deferred += 1;
            assert_eq!(
                s.next.as_deref(),
                Some(from.as_slice()),
                "the batch moved on"
            );
            if deferred == 3 {
                break;
            }
            continue;
        }
        match s.next {
            Some(n) => from = n,
            None => break,
        }
    }
    assert!(deferred > 0, "no sweep met the open batch");
    assert_eq!(rows(&env), all);
    // the buffer closes: the same prune deletes every dead row and no live one
    env.end_batch().unwrap();
    assert_eq!(prune_all(&env, 50), dead);
    assert_eq!(rows(&env), live);
}
