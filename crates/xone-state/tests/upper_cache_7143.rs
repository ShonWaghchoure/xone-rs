#![allow(clippy::unwrap_used, clippy::expect_used)]
//! The upper-node cache by position, sorted batch row reads, and batched proof node hashing
//! change speed only: roots, proofs and rows stay the same.

use alloy_primitives::{keccak256, Address, B256, U256};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use xone_primitives::WideBalance;
use xone_state::{
    hash_proof_nodes, set_multilane_keccak, sorted_batch, Account, Flush, NodeRows, StateTrie,
};

#[derive(Default)]
struct MapRows {
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    reads: AtomicUsize,
}

impl NodeRows for MapRows {
    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.rows.lock().unwrap().get(key).cloned()
    }
}

impl MapRows {
    fn apply(&self, f: &Flush) {
        let mut m = self.rows.lock().unwrap();
        for p in &f.del_prefix {
            m.retain(|k, _| !k.starts_with(p));
        }
        for k in &f.del {
            m.remove(k);
        }
        for (k, v) in &f.put {
            m.insert(k.clone(), v.clone());
        }
    }
    fn reads(&self) -> usize {
        self.reads.load(Ordering::Relaxed)
    }
}

fn addr(i: u64) -> Address {
    let mut a = [0u8; 20];
    a[12..].copy_from_slice(&i.to_be_bytes());
    Address::from(a)
}

fn acc(n: u64) -> Account {
    Account {
        nonce: n,
        balance: WideBalance::from(U256::from(n * 7919 + 1)),
        ..Account::default()
    }
}

/// A committed state of the accounts `from..from + accounts`, `slots` storage slots each.
fn write(
    t: &mut StateTrie,
    rows: &MapRows,
    from: u64,
    accounts: u64,
    slots: u64,
    salt: u64,
) -> B256 {
    let mut a = BTreeMap::new();
    let mut s = BTreeMap::new();
    for i in from..from + accounts {
        let ha = keccak256(addr(i));
        a.insert(ha, Some(acc(i + salt)));
        for j in 0..slots {
            s.insert(
                (ha, keccak256(j.to_be_bytes())),
                U256::from(i * 1000 + j + salt),
            );
        }
    }
    let (root, _) = t.apply(&a, &s);
    rows.apply(&t.collect());
    t.finish();
    root
}

fn build(rows: &Arc<MapRows>, accounts: u64, slots: u64) -> (StateTrie, B256) {
    let mut t = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH);
    let root = write(&mut t, rows, 0, accounts, slots, 1);
    (t, root)
}

/// Every account proof with its slots, from a trie reopened at `root`.
fn proofs(
    t: &StateTrie,
    root: B256,
    accounts: u64,
    slots: u64,
) -> Vec<xone_state::trie::AccountProof> {
    let mut r = t.reopened(root).unwrap();
    let keys: Vec<B256> = (0..slots)
        .map(|j| B256::left_padding_from(&j.to_be_bytes()))
        .collect();
    (0..accounts)
        .map(|i| r.proof(root, addr(i), &keys).unwrap())
        .collect()
}

#[test]
fn upper_cache_hits_after_reopen_and_keeps_roots_and_proofs() {
    let rows = Arc::new(MapRows::default());
    let (t, root) = build(&rows, 40, 12);
    let cached = t.reopened(root).unwrap().with_trie_cache(64 << 20);
    let plain = t.reopened(root).unwrap();
    assert!(plain.upper_cache_stats().is_none());

    let before = rows.reads();
    let want = proofs(&plain, root, 40, 12);
    let plain_reads = rows.reads() - before;
    let before = rows.reads();
    let got = proofs(&cached, root, 40, 12);
    let cold_reads = rows.reads() - before;
    assert_eq!(got, want);
    let filled = cached.upper_cache_stats().unwrap();
    assert!(filled.entries > 0, "nothing cached");

    // The same walks again on a fresh reopen that shares the cache: upper nodes come from it.
    let before = rows.reads();
    let again = proofs(&cached, root, 40, 12);
    let warm_reads = rows.reads() - before;
    assert_eq!(again, want);
    let after = cached.upper_cache_stats().unwrap();
    assert!(
        after.hits > filled.hits,
        "no cache hit: {filled:?} -> {after:?}"
    );
    assert!(
        warm_reads < cold_reads,
        "row reads did not fall: cold {cold_reads}, warm {warm_reads}, plain {plain_reads}"
    );
    assert_eq!(cached.reopened(root).unwrap().root(), root);
}

#[test]
fn upper_cache_drops_stale_entries_after_a_commit_and_stays_bounded() {
    let rows = Arc::new(MapRows::default());
    let (mut t, root) = build(&rows, 40, 12);
    // A small bound: an eighth of 64 KiB.
    let mut cached = t.reopened(root).unwrap().with_trie_cache(64 << 10);
    let bound = (64 << 10) / 8;
    let _ = proofs(&cached, root, 40, 12);
    let s = cached.upper_cache_stats().unwrap();
    assert!(s.bytes <= bound, "{} > {bound}", s.bytes);

    // Change every account and slot, commit, and read again: stale upper nodes must not be served.
    let root2 = write(&mut t, &rows, 0, 40, 12, 2);
    assert_ne!(root, root2);
    cached = cached.reopened(root2).unwrap();
    let plain = t.reopened(root2).unwrap();
    assert_eq!(
        proofs(&cached, root2, 40, 12),
        proofs(&plain, root2, 40, 12)
    );
    assert_eq!(cached.reopened(root2).unwrap().root(), root2);
    assert!(cached.upper_cache_stats().unwrap().bytes <= bound);

    let root3 = write(&mut t, &rows, 10, 5, 12, 3);
    cached = cached.reopened(root3).unwrap();
    let plain = t.reopened(root3).unwrap();
    assert_eq!(
        proofs(&cached, root3, 40, 12),
        proofs(&plain, root3, 40, 12)
    );
}

#[test]
fn sorted_batch_reads_in_key_order_and_returns_caller_order() {
    let keys: Vec<Vec<u8>> = vec![vec![3], vec![1], vec![2], vec![1], vec![9], vec![0]];
    let mut seen = Vec::new();
    let got = sorted_batch(&keys, |k| {
        seen.push(k.to_vec());
        (k[0] != 2).then(|| vec![k[0]; 2])
    });
    assert_eq!(seen, vec![vec![0], vec![1], vec![2], vec![3], vec![9]]);
    let want: Vec<Option<Vec<u8>>> = keys
        .iter()
        .map(|k| (k[0] != 2).then(|| vec![k[0]; 2]))
        .collect();
    assert_eq!(got, want);
    assert!(sorted_batch::<u8>(&[], |_| 0).is_empty());
}

#[test]
fn batched_proof_hashing_matches_serial_hashing_and_proofs() {
    let inputs: Vec<Vec<u8>> = (0..37u8).map(|i| vec![i; usize::from(i) * 3]).collect();
    let refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let serial: Vec<B256> = inputs.iter().map(keccak256).collect();
    set_multilane_keccak(false);
    assert_eq!(hash_proof_nodes(&refs), serial);
    set_multilane_keccak(true);
    assert_eq!(hash_proof_nodes(&refs), serial);
    set_multilane_keccak(false);

    let rows = Arc::new(MapRows::default());
    let (t, root) = build(&rows, 30, 9);
    set_multilane_keccak(false);
    let scalar = proofs(&t, root, 30, 9);
    set_multilane_keccak(true);
    let lanes = proofs(&t, root, 30, 9);
    set_multilane_keccak(false);
    assert_eq!(scalar, lanes);
    assert!(scalar.iter().any(|p| !p.account_proof.is_empty()));
}

fn rlp_str_7143(s: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    if s.len() == 1 && s[0] < 0x80 {
        o.push(s[0]);
    } else {
        o.push(0x80 + u8::try_from(s.len()).unwrap());
        o.extend_from_slice(s);
    }
    o
}

fn rlp_list_7143(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.iter().flatten().copied().collect();
    let mut o = vec![0xc0 + u8::try_from(body.len()).unwrap()];
    o.extend(body);
    o
}

/// A damaged row: an extension with an empty path whose child is the row at the same position.
/// Before the step bound this walk never ended. A row that does not hash to its reference is
/// still reported as a hash error, as when each node is checked before it is walked.
#[test]
fn damaged_empty_extension_ends_the_proof_walk() {
    let ext = rlp_list_7143(&[rlp_str_7143(&[0x00]), rlp_str_7143(&[0x11u8; 32])]);
    let key = B256::repeat_byte(0x01);
    let bad_root = B256::repeat_byte(0x55);
    assert_ne!(keccak256(&ext), bad_root);
    for root in [bad_root, keccak256(&ext)] {
        let calls = AtomicUsize::new(0);
        let got = xone_state::rowproof::prove_from_rows(root, key, &|_| {
            assert!(
                calls.fetch_add(1, Ordering::Relaxed) < 1_000,
                "walk did not end"
            );
            Some(ext.clone())
        });
        assert_eq!(got, Err(xone_state::rowproof::RowProofError::Hash(0)));
        assert!(calls.load(Ordering::Relaxed) <= 130);
    }
}
