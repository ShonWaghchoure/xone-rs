#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! Adversarial deep-prefix tries: keys that share long nibble prefixes are inserted, deleted and
//! inserted again, so branches split and collapse repeatedly. After every round the root equals
//! the root built from scratch over the same leaves, and the resident memory the process gains
//! stays under a fixed ceiling that grows linearly with the number of leaves.

use alloy_primitives::{B256, U256};
use alloy_trie::{HashBuilder, Nibbles};
use std::collections::BTreeMap;
use xone_state::Trie;

/// Resident bytes of this process, from `/proc/self/statm`. The workspace forbids `unsafe`, so
/// a counting allocator is not used; resident pages only grow, so the last sample is the peak.
fn resident() -> usize {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: usize = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
    pages * 4096
}

/// The ceiling check: the growth stays at or under `ceiling`.
fn under_ceiling(growth: usize, ceiling: usize) -> bool {
    growth <= ceiling
}

/// A key whose first `shared` bytes are `0xab` (a deep shared prefix), then `salt`, then `i`.
fn key(shared: usize, salt: u8, i: u32) -> B256 {
    let mut k = [0xabu8; 32];
    k[shared] = salt;
    k[28..].copy_from_slice(&i.to_be_bytes());
    B256::from(k)
}

fn reference(leaves: &BTreeMap<B256, Vec<u8>>) -> B256 {
    let mut hb = HashBuilder::default();
    for (k, v) in leaves {
        hb.add_leaf(Nibbles::unpack(*k), v);
    }
    hb.root()
}

const LEAVES: u32 = 512;
/// Bytes the process may gain per leaf. A quadratic blowup on shared prefixes crosses it.
const BYTES_PER_LEAF: usize = 4096;

#[test]
fn deep_shared_prefixes_split_and_collapse_under_the_memory_ceiling() {
    let ceiling = usize::try_from(LEAVES).unwrap() * BYTES_PER_LEAF;
    // warm the allocator and the reference builder before the baseline
    let mut warm = Trie::default();
    warm.set(key(1, 0, 0), Some(vec![1]));
    let _ = warm.root();
    drop(warm);
    let base = resident();
    let mut tries = Vec::new();
    for shared in [1usize, 8, 16, 24, 27] {
        let mut trie = Trie::default();
        let mut leaves = BTreeMap::new();
        for round in 0..6u32 {
            // split: insert leaves under the shared prefix, in an order that splits branches
            for j in 0..LEAVES {
                let i = (j * 167 + round * 31) % LEAVES;
                let k = key(shared, u8::try_from(i % 3).unwrap(), i);
                let v = alloy_rlp::encode(U256::from(round + i + 1));
                trie.set(k, Some(v.clone()));
                leaves.insert(k, v);
            }
            assert_eq!(
                trie.root(),
                reference(&leaves),
                "shared {shared} round {round} after inserts"
            );
            // collapse: delete every third leaf, then all but a few, so branches collapse
            let keys: Vec<B256> = leaves.keys().copied().collect();
            for (j, k) in keys.iter().enumerate() {
                let drop = if round % 2 == 0 {
                    j % 3 == 0
                } else {
                    j % 16 != 0
                };
                if drop {
                    trie.set(*k, None);
                    leaves.remove(k);
                }
            }
            assert_eq!(
                trie.root(),
                reference(&leaves),
                "shared {shared} round {round} after deletes"
            );
            for (k, v) in &leaves {
                assert_eq!(trie.get(*k).as_ref(), Some(v), "shared {shared} leaf {k}");
            }
            let growth = resident().saturating_sub(base);
            assert!(
                under_ceiling(growth, ceiling * (tries.len() + 1)),
                "shared prefix {shared}: resident memory grew {growth} bytes, over the ceiling"
            );
        }
        // kept alive so later prefixes add to the resident size instead of reusing freed pages
        tries.push(trie);
    }
    let growth = resident().saturating_sub(base);
    let total = ceiling * tries.len();
    assert!(under_ceiling(growth, total), "growth {growth} over {total}");
    // the check itself fails when the ceiling is crossed
    assert!(
        !under_ceiling(total + 1, total),
        "a growth over the ceiling fails"
    );
    println!(
        "deep prefixes: {} tries x {LEAVES} leaves, resident growth {growth} bytes, ceiling {total} bytes",
        tries.len()
    );
}
