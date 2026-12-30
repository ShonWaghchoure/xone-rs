#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report
//! The root of a diff on a retained block below the head (`root_with_at`) equals the root
//! of the same diff on a provider whose head is that block, built by replaying the blocks up to
//! it (an oracle that never undoes a changeset). The chain and the diff on top have deletes,
//! wipes and recreations; the changesets are hot and cold; an unwind goes below the hot window.
use alloy_primitives::{keccak256, Address, B256, U256};
use proptest::prelude::*;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use xone_state::{
    Account, ChangeSet, ChangeSetSource, MemFlat, StateDiff, StateProvider, StateRead,
};

#[derive(Default)]
struct Rows(Mutex<BTreeMap<u64, ChangeSet>>);

impl ChangeSetSource for Rows {
    fn changeset(&self, number: u64) -> Option<ChangeSet> {
        self.0.lock().unwrap().get(&number).cloned()
    }
}

fn hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

/// Per address 1..=6: nothing, a delete, a new record with a slot write, or a recreation (wipe).
fn diff(spec: &[(u8, u8)]) -> StateDiff {
    let mut d = StateDiff::default();
    for (i, (a, s)) in spec.iter().enumerate() {
        let addr = Address::with_last_byte(i as u8 + 1);
        match a % 4 {
            0 => {}
            1 => {
                d.accounts.insert(addr, None);
            }
            k => {
                if k == 3 {
                    d.wiped.insert(addr);
                }
                d.accounts.insert(
                    addr,
                    Some(Account {
                        nonce: u64::from(*a) + 1,
                        ..Default::default()
                    }),
                );
                d.storage
                    .insert((addr, B256::with_last_byte(*s % 3 + 1)), U256::from(*s / 3));
            }
        }
    }
    d
}

fn genesis() -> MemFlat {
    let mut m = MemFlat::default();
    xone_state::FlatWrite::set_account(
        &mut m,
        Address::with_last_byte(1),
        Some(Account {
            nonce: 1,
            ..Default::default()
        }),
    );
    xone_state::FlatWrite::set_slot(
        &mut m,
        Address::with_last_byte(1),
        B256::with_last_byte(2),
        U256::from(9),
    );
    m
}

/// The root of `probe` on the state after `diffs[..n]`, from a provider whose head is block `n`
/// (`hashes[k]` is block `k`).
fn oracle(diffs: &[StateDiff], hashes: &[B256], n: usize, probe: &StateDiff) -> B256 {
    let mut p = StateProvider::new(genesis(), 0, hashes[0], 4096);
    for (i, d) in diffs[..n].iter().enumerate() {
        p.commit_block(hashes[i + 1], hashes[i], d).unwrap();
    }
    p.at(hashes[n]).unwrap().root_with(probe).unwrap()
}

fn run(hot: u64, blocks: &[Vec<(u8, u8)>], probe: &[(u8, u8)], unwind_by: u64) {
    let rows = Arc::new(Rows::default());
    let mut p = StateProvider::new(genesis(), 0, hash(0), 4096)
        .with_source(rows.clone())
        .with_hot_blocks(hot);
    let mut diffs: Vec<StateDiff> = blocks.iter().map(|b| diff(b)).collect();
    let mut hashes = vec![hash(0)];
    // `salt` gives the blocks of the chain after the unwind other hashes than the unwound ones
    let commit =
        |p: &mut StateProvider<MemFlat>, hashes: &mut Vec<B256>, d: &StateDiff, salt: u64| {
            let n = hashes.len() as u64;
            let h = keccak256([n.to_be_bytes(), salt.to_be_bytes()].concat());
            p.commit_block(h, *hashes.last().unwrap(), d).unwrap();
            hashes.push(h);
            let cs = p.changesets_above(n - 1).remove(0).1;
            rows.0.lock().unwrap().insert(n, (*cs).clone());
        };
    for d in &diffs {
        commit(&mut p, &mut hashes, d, 0);
    }
    let probe = diff(probe);
    let check = |p: &StateProvider<MemFlat>, diffs: &[StateDiff], hashes: &[B256]| {
        for n in 0..=diffs.len() {
            let v = p.at(hashes[n]).unwrap();
            for d in [&StateDiff::default(), &probe] {
                assert_eq!(
                    v.root_with(d).unwrap(),
                    oracle(diffs, hashes, n, d),
                    "block {n}"
                );
            }
        }
    };
    check(&p, &diffs, &hashes);
    let to = diffs.len() as u64 - unwind_by.min(diffs.len() as u64);
    p.unwind_to(to).unwrap();
    diffs.truncate(to as usize);
    hashes.truncate(to as usize + 1);
    for n in to + 1..=to + 3 {
        let d = diff(&[(3, n as u8), (2, 1), (1, 0)]);
        commit(&mut p, &mut hashes, &d, 1);
        diffs.push(d);
    }
    check(&p, &diffs, &hashes);
}

fn blocks(n: std::ops::Range<usize>) -> impl Strategy<Value = Vec<Vec<(u8, u8)>>> {
    prop::collection::vec(prop::collection::vec((0u8..12, 0u8..12), 6), n)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn root_below_the_head_equals_a_replay(
        hot in 1u64..6,
        b in blocks(4..20),
        probe in prop::collection::vec((0u8..12, 0u8..12), 6),
        by in 0u64..20,
    ) {
        run(hot, &b, &probe, by);
    }
}

/// One fixed case where a key changes in many blocks, is deleted and recreated, in hot and cold.
#[test]
fn a_key_changed_in_every_block_roots_as_a_replay() {
    let b: Vec<Vec<(u8, u8)>> = (0..16u8)
        .map(|i| {
            vec![
                (1 + i % 3, i),
                (2, i),
                (3, i + 1),
                (i % 4, 5),
                (0, 0),
                (1, 0),
            ]
        })
        .collect();
    run(4, &b, &[(2, 7), (3, 1), (1, 0), (0, 0), (2, 2), (3, 3)], 10);
}

/// A root asked over a recreation and then dropped (another block commits instead) undid the
/// recreation's slots after putting the old storage trie back, so they cleared slots of the old
/// trie; the next change of that account then rooted wrong. Also every root below the head
/// after such a drop.
#[test]
fn a_dropped_recreation_leaves_the_head_trie_right() {
    let b: Vec<StateDiff> = (0..16u8)
        .map(|i| {
            diff(&[
                (1 + i % 3, i),
                (2, i),
                (3, i + 1),
                (i % 4, 5),
                (0, 0),
                (1, 0),
            ])
        })
        .collect();
    let mut p = StateProvider::new(genesis(), 0, hash(0), 4096);
    for (i, d) in b.iter().enumerate() {
        let n = i as u64 + 1;
        p.commit_block(hash(n), hash(n - 1), d).unwrap();
    }
    // a candidate block recreates address 3 and writes one of its slots; it is not committed
    let recreate = diff(&[(0, 0), (0, 0), (3, 1)]);
    p.at(hash(16)).unwrap().root_with(&recreate).unwrap();
    // every retained block still roots as a replay
    let delete = diff(&[(0, 0), (0, 0), (1, 0)]);
    for n in 0..16usize {
        let got = p.at(hash(n as u64)).unwrap().root_with(&delete).unwrap();
        let hashes: Vec<B256> = (0..=16).map(hash).collect();
        assert_eq!(got, oracle(&b, &hashes, n, &delete), "block {n}");
    }
    // another block commits and changes another slot of address 3
    let next = diff(&[(0, 0), (0, 0), (2, 0)]);
    p.commit_block(hash(17), hash(16), &next).unwrap();
    assert_eq!(p.root(), xone_state::trie::flat_root(p.flat()));
}

/// A disk-state head trie holds part of a storage trie, the rest as stubs, while a root is taken
/// below the head: the copy shares those stubs, and each must still find its row.
#[test]
fn a_root_below_the_head_loads_the_stubs_it_shares_with_the_head() {
    stubs_below_the_head(0, true);
}

/// `--state.trie-cache` keeps the storage tries of committed blocks: no other root is needed.
#[test]
fn a_root_below_the_head_loads_the_stubs_the_trie_cache_kept() {
    stubs_below_the_head(1 << 20, false);
}

/// `held`: a root on the head, not committed, loads part of the storage trie.
fn stubs_below_the_head(trie_cache: usize, held: bool) {
    use xone_state::{Flush, NodeRows, StateTrie};
    #[derive(Default)]
    struct TrieRows(Mutex<BTreeMap<Vec<u8>, Vec<u8>>>);
    impl NodeRows for TrieRows {
        fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.0.lock().unwrap().get(key).cloned()
        }
    }
    impl TrieRows {
        fn apply(&self, f: &Flush) {
            let mut m = self.0.lock().unwrap();
            for p in &f.del_prefix {
                m.retain(|k, _| !k.starts_with(p));
            }
            for k in &f.del {
                m.remove(k);
            }
            m.extend(f.put.iter().cloned());
        }
    }
    let contract = Address::with_last_byte(0x89);
    let write = |nonce: u64, slots: std::ops::Range<u64>| {
        let mut d = StateDiff::default();
        d.accounts.insert(
            contract,
            Some(Account {
                nonce,
                ..Default::default()
            }),
        );
        for s in slots {
            d.storage
                .insert((contract, B256::from(U256::from(s))), U256::from(nonce));
        }
        d
    };
    let blocks = [write(1, 0..500), write(2, 0..1), write(3, 1..2)];
    let rows = Arc::new(TrieRows::default());
    let trie = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH)
        .with_prune_depth(1)
        .with_trie_cache(trie_cache);
    let mut p = StateProvider::from_head_with(MemFlat::default(), (0, hash(0)), vec![], 64, trie);
    let mut plain = StateProvider::new(MemFlat::default(), 0, hash(0), 64);
    for (n, d) in (1u64..).zip(&blocks[..2]) {
        let (_, f) = p.trie_rows(d).unwrap();
        rows.apply(&f);
        p.commit_block(hash(n), hash(n - 1), d).unwrap();
        p.trie_finish();
        plain.commit_block(hash(n), hash(n - 1), d).unwrap();
    }
    let mut delete = write(9, 0..0);
    for s in 100..140u64 {
        let slot = B256::from(U256::from(s));
        delete.storage.insert((contract, slot), U256::ZERO);
    }
    let probes = [write(9, 100..101), delete];
    let below = |p: &StateProvider<MemFlat>| {
        let v = p.at(hash(1)).unwrap();
        probes.each_ref().map(|d| v.root_with(d))
    };
    let want = below(&plain);
    assert!(want.iter().all(Result::is_ok));
    let on_head = |p: &StateProvider<MemFlat>| p.at(hash(2)).unwrap().root_with(&blocks[2]);
    let next = on_head(&plain).unwrap();
    if held {
        assert_eq!(below(&p), want, "nothing held by the head");
        assert_eq!(on_head(&p), Ok(next));
    }
    let got = below(&p);
    // the head is unharmed: the next block still gets its root and commits
    let (root, f) = p.trie_rows(&blocks[2]).unwrap();
    assert_eq!(root, next, "the head after the root below it");
    rows.apply(&f);
    p.commit_block(hash(3), hash(2), &blocks[2]).unwrap();
    p.trie_finish();
    assert!(!p.trie_failed());
    assert_eq!(
        got, want,
        "insert and delete, part of the storage trie held by the head"
    );
}
