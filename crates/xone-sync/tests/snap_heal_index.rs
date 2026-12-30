#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Deterministic verification of the snap heal subtree hash index, ancestor invalidation,
//! heavy-storage range escalation, and verified storage root preservation across pivot moves.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::Arc,
};

use alloy_primitives::{keccak256, Bytes, B256, U256};
use xone_db::mdbx::{Env, T};
use xone_snap::{
    client::{
        sync, Backend, Config, Fault, HealNibbles, PeerError, PeerSource,
        HEAVY_STORAGE_HEAL_THRESHOLD,
    },
    codec::Message,
    server::{Limits, Server, Snapshot},
    testkit::{addr, flat_state, Loopback},
};
use xone_state::{trie::flat_root, Account, FlatRead, FlatWrite, MemFlat};
use xone_sync::mdbx::snapstate::SnapState;

fn dir(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "xone-snap-heal-idx-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn env(d: &std::path::Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(d, &names).unwrap())
}

fn server(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) -> Server {
    Server::new(Snapshot::from_flat(flat, codes.clone()), Limits::default())
}

struct CountingPeer {
    inner: Loopback,
    storage_ranges: usize,
    trie_nodes: usize,
    storage_range_accts: HashMap<B256, usize>,
    storage_trie_accts: HashMap<B256, usize>,
}

impl CountingPeer {
    fn new(server: Server) -> Self {
        Self {
            inner: Loopback::new(server),
            storage_ranges: 0,
            trie_nodes: 0,
            storage_range_accts: HashMap::new(),
            storage_trie_accts: HashMap::new(),
        }
    }
}

impl PeerSource for CountingPeer {
    fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
        match &req {
            Message::GetStorageRanges(r) => {
                self.storage_ranges += 1;
                for a in &r.accounts {
                    *self.storage_range_accts.entry(*a).or_default() += 1;
                }
            }
            Message::GetTrieNodes(r) => {
                self.trie_nodes += 1;
                for path_set in &r.paths {
                    if path_set.len() >= 2 && path_set[0].len() == 32 {
                        if let Ok(a) = B256::try_from(path_set[0].as_ref()) {
                            *self.storage_trie_accts.entry(a).or_default() += 1;
                        }
                    }
                }
            }
            _ => {}
        }
        self.inner.exchange(req)
    }

    fn report(&mut self, fault: &Fault) {
        self.inner.report(fault);
    }
}

#[test]
fn subtree_index_skips_unchanged_subtrees_and_cuts_row_scans() {
    let total_accounts = 2_000usize;
    let (flat_a, codes) = flat_state(total_accounts);
    let root_a = flat_root(&flat_a);

    // Mutate exactly 1 account (in 1 of the 16 top-level nibbles).
    let mut flat_b = flat_a.clone();
    let mut acc = flat_b.account(addr(42)).unwrap();
    acc.nonce += 7;
    flat_b.set_account(addr(42), Some(acc));
    let root_b = flat_root(&flat_b);
    assert_ne!(root_a, root_b);

    let d = dir("skip-unchanged");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    // All 16 depth-1 subtrees should be indexed in O(1) after the initial account download.
    for nib in 0..16u8 {
        let mut p = HealNibbles::default();
        p.push(nib);
        assert!(
            disk.cached_subtree_root(None, &p).is_some(),
            "expected depth-1 prefix {nib:x} to be cached after account download"
        );
    }

    // Move pivot to root_b and heal: 15 of 16 depth-1 subtrees must be skipped in O(1).
    disk.set_root(root_b).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_b, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);

    let hits = disk.heal_index_hits();
    let scanned = disk.heal_rows_scanned();
    assert!(
        hits >= 15,
        "expected >= 15 O(1) subtree index hits for unchanged subtrees, got {hits}"
    );
    assert!(
        scanned < u64::try_from(total_accounts).unwrap() / 10,
        "expected >90% reduction in MDBX flat rows scanned (< {}), got {scanned} (hits={hits})",
        total_accounts / 10
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn mutating_leaf_invalidates_cached_ancestors_and_reaches_exact_target_root() {
    let (flat_a, codes) = flat_state(512);
    let root_a = flat_root(&flat_a);

    let d = dir("invalidate");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    let target_addr = addr(10);
    let target_ha = keccak256(target_addr);
    let target_nibs = HealNibbles::unpack(target_ha);
    let first_nib = target_nibs.first().unwrap();
    let sibling_nib = (first_nib + 1) % 16;

    let mut p1 = HealNibbles::default();
    p1.push(first_nib);
    let mut sib1 = HealNibbles::default();
    sib1.push(sibling_nib);
    assert!(disk.cached_subtree_root(None, &p1).is_some());
    assert!(disk.cached_subtree_root(None, &sib1).is_some());

    // Mutate the leaf under the cached prefix directly via set_leaves.
    let mut mutated = flat_a.account(target_addr).unwrap();
    mutated.nonce += 99;
    disk.set_leaves(None, &target_nibs, None, vec![(target_ha, mutated.rlp())])
        .unwrap();

    // Every ancestor prefix (depth 0..=4) of the mutated leaf MUST be invalidated.
    for depth in 0..=4usize {
        let ancestor = target_nibs.slice(..depth);
        assert_eq!(
            disk.cached_subtree_root(None, &ancestor),
            None,
            "ancestor at depth {depth} was not invalidated after leaf mutation"
        );
    }
    // Unrelated sibling subtree stays cached.
    assert!(disk.cached_subtree_root(None, &sib1).is_some());

    // Healing to a new target state that changes the same leaf + another leaf must reach exact root.
    let mut flat_b = flat_a.clone();
    let mut acc_b = flat_b.account(target_addr).unwrap();
    acc_b.nonce += 1;
    flat_b.set_account(target_addr, Some(acc_b));
    let mut other = flat_b.account(addr(20)).unwrap();
    other.nonce += 2;
    flat_b.set_account(addr(20), Some(other));
    let root_b = flat_root(&flat_b);

    disk.set_root(root_b).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_b, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    assert_eq!(
        disk.accounts().unwrap().get(&target_ha).unwrap().nonce,
        flat_b.account(target_addr).unwrap().nonce
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn heavy_storage_account_escalates_to_bulk_storage_ranges() {
    // Build flat_a with 64 accounts where addr(0) starts with 1 slot.
    let mut flat_a = MemFlat::default();
    let codes = BTreeMap::new();
    for i in 0..64usize {
        flat_a.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(1000 + i).into(),
                ..Account::default()
            }),
        );
    }
    let contract = addr(0);
    let contract_ha = keccak256(contract);
    flat_a.set_slot(contract, keccak256(b"seed-slot"), U256::from(1u64));
    let root_a = flat_root(&flat_a);

    // Build flat_b where contract accumulates 900 slots (well above HEAVY_STORAGE_HEAL_THRESHOLD = 512).
    let slot_count = HEAVY_STORAGE_HEAL_THRESHOLD + 400;
    let mut flat_b = flat_a.clone();
    for s in 0..slot_count {
        let k = keccak256(format!("heavy-slot-{s}"));
        flat_b.set_slot(contract, k, U256::from(s + 1));
    }
    let root_b = flat_root(&flat_b);
    assert_ne!(root_a, root_b);

    let d = dir("heavy-storage");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    // Move pivot to root_b: contract's storage_root changed and its storage trie exceeds 512 paths.
    disk.set_root(root_b).unwrap();
    let mut peer = CountingPeer::new(server(&flat_b, &codes));
    sync(&mut disk, &mut peer, &cfg).unwrap();

    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    assert!(
        peer.storage_range_accts.get(&contract_ha).copied().unwrap_or(0) >= 1,
        "expected heavy storage account to escalate to bulk GetStorageRanges (storage_ranges={}, trie_nodes={})",
        peer.storage_ranges,
        peer.trie_nodes
    );
    assert!(
        peer.trie_nodes < 10,
        "expected bounded GetTrieNodes requests before escalation, got {}",
        peer.trie_nodes
    );
    assert_eq!(
        disk.slots(&contract_ha).unwrap().len(),
        slot_count + 1,
        "expected all slots of escalated account to be downloaded"
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn unchanged_storage_roots_are_preserved_across_pivot_moves() {
    let mut flat_a = MemFlat::default();
    let codes = BTreeMap::new();
    for i in 0..64usize {
        flat_a.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(500 + i).into(),
                ..Account::default()
            }),
        );
    }
    let unchanged_contract = addr(0);
    let changed_contract = addr(1);
    let unchanged_ha = keccak256(unchanged_contract);
    let changed_ha = keccak256(changed_contract);

    for s in 0..64usize {
        flat_a.set_slot(
            unchanged_contract,
            keccak256(format!("u-slot-{s}")),
            U256::from(s + 1),
        );
        flat_a.set_slot(
            changed_contract,
            keccak256(format!("c-slot-{s}")),
            U256::from(s + 100),
        );
    }
    let root_a = flat_root(&flat_a);

    let d = dir("preserve-storage-root");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open_with_prebuild(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    let unchanged_sroot = disk
        .accounts()
        .unwrap()
        .get(&unchanged_ha)
        .unwrap()
        .storage_root;
    // Verify storage root is indexed after download/prebuild (or via leaf_root).
    let got_sroot = disk
        .leaf_root(Some(unchanged_ha), &HealNibbles::default())
        .unwrap();
    assert_eq!(got_sroot, unchanged_sroot);
    assert_eq!(
        disk.cached_subtree_root(Some(unchanged_ha), &HealNibbles::default()),
        Some(unchanged_sroot)
    );

    // Move pivot: unchanged_contract bumps nonce (storage_root stays identical!),
    // while changed_contract mutates 1 storage slot.
    let mut flat_b = flat_a.clone();
    let mut acc0 = flat_b.account(unchanged_contract).unwrap();
    acc0.nonce += 5;
    flat_b.set_account(unchanged_contract, Some(acc0));
    flat_b.set_slot(
        changed_contract,
        keccak256("c-slot-0"),
        U256::from(999_999u64),
    );
    let root_b = flat_root(&flat_b);
    assert_ne!(root_a, root_b);

    disk.set_root(root_b).unwrap();
    let mut peer = CountingPeer::new(server(&flat_b, &codes));
    sync(&mut disk, &mut peer, &cfg).unwrap();

    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    // The unchanged contract's verified storage root must remain cached and never be re-walked.
    assert_eq!(
        disk.cached_subtree_root(Some(unchanged_ha), &HealNibbles::default()),
        Some(unchanged_sroot),
        "unchanged storage root should be preserved across pivot move"
    );
    assert_eq!(
        peer.storage_trie_accts
            .get(&unchanged_ha)
            .copied()
            .unwrap_or(0),
        0,
        "unchanged storage trie should not be re-walked with GetTrieNodes"
    );
    assert_eq!(
        peer.storage_range_accts
            .get(&unchanged_ha)
            .copied()
            .unwrap_or(0),
        0,
        "unchanged storage trie should not be re-fetched with GetStorageRanges"
    );
    // The changed contract's mutated slot must be healed.
    assert_eq!(
        disk.slots(&changed_ha)
            .unwrap()
            .get(&keccak256(keccak256("c-slot-0")))
            .copied(),
        Some(U256::from(999_999u64))
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn heavy_storage_escalation_removes_stale_slots_not_in_new_range() {
    let mut flat_a = MemFlat::default();
    let codes = BTreeMap::new();
    for i in 0..32usize {
        flat_a.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(1000 + i).into(),
                ..Account::default()
            }),
        );
    }
    let contract = addr(0);
    let contract_ha = keccak256(contract);
    let stale_keys: Vec<B256> = (0..10usize)
        .map(|s| keccak256(format!("stale-only-{s}")))
        .collect();
    for (i, k) in stale_keys.iter().enumerate() {
        flat_a.set_slot(contract, *k, U256::from(i + 1));
    }
    let root_a = flat_root(&flat_a);

    // Delete all 10 stale slots and write > 512 brand-new slots so escalation triggers.
    let mut flat_b = flat_a.clone();
    for k in &stale_keys {
        flat_b.set_slot(contract, *k, U256::ZERO);
    }
    let new_count = HEAVY_STORAGE_HEAL_THRESHOLD + 400;
    for s in 0..new_count {
        flat_b.set_slot(
            contract,
            keccak256(format!("fresh-heavy-{s}")),
            U256::from(s + 1),
        );
    }
    let root_b = flat_root(&flat_b);

    let d = dir("heavy-stale-removal");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.slots(&contract_ha).unwrap().len(), stale_keys.len());

    disk.set_root(root_b).unwrap();
    let mut peer = CountingPeer::new(server(&flat_b, &codes));
    sync(&mut disk, &mut peer, &cfg).unwrap();

    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    assert!(
        peer.storage_range_accts
            .get(&contract_ha)
            .copied()
            .unwrap_or(0)
            >= 1,
        "expected heavy storage escalation to GetStorageRanges"
    );
    let held = disk.slots(&contract_ha).unwrap();
    assert_eq!(held.len(), new_count);
    for k in &stale_keys {
        assert!(
            !held.contains_key(&keccak256(k)),
            "stale slot {k} survived heavy-storage escalation"
        );
    }

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn reopened_store_reloads_persisted_subtree_index_from_snap_progress() {
    let total_accounts = 1_000usize;
    let (flat_a, codes) = flat_state(total_accounts);
    let root_a = flat_root(&flat_a);

    let mut flat_b = flat_a.clone();
    let mut acc = flat_b.account(addr(17)).unwrap();
    acc.nonce += 3;
    flat_b.set_account(addr(17), Some(acc));
    let root_b = flat_root(&flat_b);

    let d = dir("reopen-reload");
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    {
        let e = env(&d);
        let mut disk = SnapState::open(e, root_a).unwrap();
        sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
        assert_eq!(disk.progress().verified, Some(root_a));
    }

    // Reopen fresh SnapState over the same MDBX directory and verify prefix-6 entries reloaded.
    let e2 = env(&d);
    let mut reopened = SnapState::open(e2, root_b).unwrap();
    for nib in 0..16u8 {
        let mut p = HealNibbles::default();
        p.push(nib);
        assert!(
            reopened.cached_subtree_root(None, &p).is_some(),
            "depth-1 prefix {nib:x} should be reloaded from SnapProgress on reopen"
        );
    }

    sync(
        &mut reopened,
        &mut Loopback::new(server(&flat_b, &codes)),
        &cfg,
    )
    .unwrap();
    assert_eq!(reopened.progress().verified, Some(root_b));
    assert_eq!(reopened.root().unwrap(), root_b);
    assert!(
        reopened.heal_rows_scanned() < u64::try_from(total_accounts).unwrap() / 10,
        "reopened store should skip unchanged subtrees using reloaded index (scanned={})",
        reopened.heal_rows_scanned()
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn storage_transitioning_to_empty_root_clears_slots_and_index() {
    let mut flat_a = MemFlat::default();
    let codes = BTreeMap::new();
    for i in 0..32usize {
        flat_a.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(500 + i).into(),
                ..Account::default()
            }),
        );
    }
    let contract = addr(0);
    let contract_ha = keccak256(contract);
    for s in 0..32usize {
        flat_a.set_slot(
            contract,
            keccak256(format!("clear-slot-{s}")),
            U256::from(s + 1),
        );
    }
    let root_a = flat_root(&flat_a);

    // Zero all storage slots so storage_root transitions to EMPTY_ROOT_HASH.
    let mut flat_b = flat_a.clone();
    for s in 0..32usize {
        flat_b.set_slot(contract, keccak256(format!("clear-slot-{s}")), U256::ZERO);
    }
    let root_b = flat_root(&flat_b);
    assert_ne!(root_a, root_b);

    let d = dir("storage-to-empty");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open_with_prebuild(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    let old_sroot = disk
        .leaf_root(Some(contract_ha), &HealNibbles::default())
        .unwrap();
    assert_eq!(
        disk.cached_subtree_root(Some(contract_ha), &HealNibbles::default()),
        Some(old_sroot)
    );

    disk.set_root(root_b).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_b, &codes)), &cfg).unwrap();

    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    assert!(
        disk.slots(&contract_ha).unwrap().is_empty(),
        "all storage slots should be cleared when storage_root becomes empty"
    );
    assert_ne!(
        disk.cached_subtree_root(Some(contract_ha), &HealNibbles::default()),
        Some(old_sroot),
        "stale non-empty storage root must not remain in SubtreeHashIndex"
    );

    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn bulk_storage_download_is_remembered_per_account_and_storage_root() {
    // Build flat_a, then move to flat_b where the contract grows past the escalation threshold.
    let mut flat_a = MemFlat::default();
    let codes = BTreeMap::new();
    for i in 0..64usize {
        flat_a.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(1000 + i).into(),
                ..Account::default()
            }),
        );
    }
    let contract = addr(0);
    let contract_ha = keccak256(contract);
    flat_a.set_slot(contract, keccak256(b"seed-slot"), U256::from(1u64));
    let root_a = flat_root(&flat_a);
    let mut flat_b = flat_a.clone();
    for s in 0..(HEAVY_STORAGE_HEAL_THRESHOLD + 400) {
        flat_b.set_slot(
            contract,
            keccak256(format!("dedup-slot-{s}")),
            U256::from(s + 1),
        );
    }
    let root_b = flat_root(&flat_b);

    let d = dir("bulk-dedup");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };
    let mut disk = SnapState::open(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    disk.set_root(root_b).unwrap();
    let mut peer = CountingPeer::new(server(&flat_b, &codes));
    sync(&mut disk, &mut peer, &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_b));
    let sroot = disk
        .accounts()
        .unwrap()
        .get(&contract_ha)
        .unwrap()
        .storage_root;
    assert!(
        peer.storage_range_accts
            .get(&contract_ha)
            .copied()
            .unwrap_or(0)
            >= 1,
        "the heavy account escalates once"
    );
    // The finished bulk download is remembered for this account at this storage root only.
    assert!(disk.bulk_storage_done(&contract_ha, sroot));
    assert!(!disk.bulk_storage_done(&contract_ha, keccak256(b"another storage root")));
    assert!(!disk.bulk_storage_done(&keccak256(addr(1)), sroot));

    let _ = std::fs::remove_dir_all(&d);
}

/// Regression test: a large already-synced storage contract whose storage root changes
/// by only a few slots across a pivot move must NOT falsely escalate to bulk `GetStorageRanges`
/// just because blind depth-1..3 expansion queues >512 uncompared paths.
#[test]
fn large_synced_storage_account_with_few_changes_does_not_falsely_escalate() {
    let codes = BTreeMap::new();
    let mut flat_a = MemFlat::default();
    for i in 0usize..4 {
        flat_a.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(100u64).into(),
                ..Account::default()
            }),
        );
    }
    let contract = addr(0);
    let contract_ha = keccak256(contract);
    let total_slots = 4_500usize;
    for s in 0..total_slots {
        let k = keccak256(format!("synced-slot-{s}"));
        flat_a.set_slot(contract, k, U256::from(s + 1));
    }
    let root_a = flat_root(&flat_a);

    let mut flat_b = flat_a.clone();
    for s in 0..3usize {
        let k = keccak256(format!("synced-slot-{s}"));
        flat_b.set_slot(contract, k, U256::from(100_000 + s));
    }
    let root_b = flat_root(&flat_b);
    assert_ne!(root_a, root_b);

    let d = dir("no-false-escalation");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    // Mirror production prebuilt storage-trie indexing (insert_prebuilt_roots / mark_storage_verified),
    // which indexes depth-0 storage roots without populating depths 1..3 in subtree_index.
    let old_sroot = disk.slots_root(&contract_ha).unwrap().unwrap();
    disk.mark_storage_verified(&contract_ha, old_sroot);

    disk.set_root(root_b).unwrap();
    let mut peer = CountingPeer::new(server(&flat_b, &codes));
    sync(&mut disk, &mut peer, &cfg).unwrap();

    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    assert_eq!(
        peer.storage_range_accts.get(&contract_ha).copied().unwrap_or(0),
        0,
        "large synced contract with only 3 changed slots must not escalate to bulk GetStorageRanges (storage_ranges={}, trie_nodes={})",
        peer.storage_ranges,
        peer.trie_nodes
    );
    assert_eq!(disk.slots(&contract_ha).unwrap().len(), total_slots);

    let _ = std::fs::remove_dir_all(&d);
}

/// Regression test: prebuilt storage `TrieNodes` answer depth 1..3 heal checks in O(1) without
/// scanning unchanged `HashedStorages` rows, and promoting upper prebuilt hashes before the first
/// heal mutation keeps sibling subtrees O(1) across multi-branch mutations.
#[test]
fn prebuilt_storage_trie_nodes_cut_heal_row_scans_and_survive_multi_branch_mutations() {
    let codes = BTreeMap::new();
    let mut flat_a = MemFlat::default();
    for i in 0usize..4 {
        flat_a.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(100u64).into(),
                ..Account::default()
            }),
        );
    }
    let contract = addr(0);
    let contract_ha = keccak256(contract);
    let total_slots = 4_500usize;
    for s in 0..total_slots {
        let k = keccak256(format!("prebuild-heal-slot-{s}"));
        flat_a.set_slot(contract, k, U256::from(s + 1));
    }
    let root_a = flat_root(&flat_a);

    // Mutate 6 slots across distinct depth-1 branches so heal writes multiple leaves in one account.
    let mut flat_b = flat_a.clone();
    for s in 0..6usize {
        let k = keccak256(format!("prebuild-heal-slot-{s}"));
        flat_b.set_slot(contract, k, U256::from(900_000 + s));
    }
    let root_b = flat_root(&flat_b);
    assert_ne!(root_a, root_b);

    let d = dir("prebuilt-trie-heal");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open_with_prebuild(e.clone(), root_a).unwrap();
    let mut slots: Vec<(B256, U256)> = (0..total_slots)
        .map(|s| {
            let raw = keccak256(format!("prebuild-heal-slot-{s}"));
            (keccak256(raw), U256::from(s + 1))
        })
        .collect();
    slots.sort_by_key(|(k, _)| *k);
    let contract_sroot = xone_state::trie::storage_root_sorted(slots.clone());
    let mut accts: Vec<(B256, Account)> = (0usize..4)
        .map(|i| {
            let ha = keccak256(addr(i));
            let storage_root = if i == 0 {
                contract_sroot
            } else {
                alloy_trie::EMPTY_ROOT_HASH
            };
            (
                ha,
                Account {
                    nonce: 1,
                    balance: U256::from(100u64).into(),
                    storage_root,
                    ..Account::default()
                },
            )
        })
        .collect();
    accts.sort_by_key(|(h, _)| *h);
    disk.put_accounts(accts, None).unwrap();
    disk.phase("storage");
    disk.put_slots(vec![(contract_ha, slots, None)]).unwrap();
    disk.phase("codes");
    disk.put_slots(vec![]).unwrap();

    // Wait briefly for the background prebuild worker and slot writer to commit `TrieNodes`
    // (signalled by depth-0 root entering `subtree_index`).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while disk
        .cached_leaf_root(
            Some(contract_ha),
            &xone_snap::client::HealNibbles::default(),
        )
        .is_none()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "prebuilt storage trie root was not committed in time"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    disk.set_root(root_b).unwrap();
    let mut peer = CountingPeer::new(server(&flat_b, &codes));
    sync(&mut disk, &mut peer, &cfg).unwrap();

    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    assert_eq!(disk.slots(&contract_ha).unwrap().len(), total_slots);
    assert_eq!(peer.storage_ranges, 0);
    assert!(
        disk.heal_index_hits() >= 20,
        "expected prebuilt TrieNodes index hits during storage heal, got {}",
        disk.heal_index_hits()
    );
    assert!(
        disk.heal_rows_scanned() < 600,
        "expected prebuilt TrieNodes to avoid scanning unchanged storage rows (scanned={} of {total_slots})",
        disk.heal_rows_scanned()
    );

    let _ = std::fs::remove_dir_all(&d);
}

/// Regression test: a large already-synced storage contract (>16,384 held slots) whose storage
/// changes by more than `HEAVY_STORAGE_HEAL_THRESHOLD` (512) paths across a pivot move must stay
/// on `GetTrieNodes` healing instead of wiping and re-downloading its entire storage trie.
#[test]
fn large_synced_contract_above_threshold_keeps_trie_heal_instead_of_bulk_wipe() {
    let codes = BTreeMap::new();
    let mut flat_a = MemFlat::default();
    flat_a.set_account(
        addr(0),
        Some(Account {
            nonce: 1,
            balance: U256::from(100u64).into(),
            ..Account::default()
        }),
    );
    let contract = addr(0);
    let contract_ha = keccak256(contract);
    let total_slots = 22_000usize;
    for s in 0..total_slots {
        let k = keccak256(format!("large-synced-slot-{s}"));
        flat_a.set_slot(contract, k, U256::from(s + 1));
    }
    let root_a = flat_root(&flat_a);

    let changed_slots = HEAVY_STORAGE_HEAL_THRESHOLD + 90;
    let mut flat_b = flat_a.clone();
    for s in 0..changed_slots {
        let k = keccak256(format!("large-synced-slot-{s}"));
        flat_b.set_slot(contract, k, U256::from(1_000_000 + s));
    }
    let root_b = flat_root(&flat_b);
    assert_ne!(root_a, root_b);

    let d = dir("large-synced-no-bulk-wipe");
    let e = env(&d);
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };

    let mut disk = SnapState::open(e.clone(), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    disk.set_root(root_b).unwrap();
    let mut peer = CountingPeer::new(server(&flat_b, &codes));
    sync(&mut disk, &mut peer, &cfg).unwrap();

    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    assert_eq!(disk.slots(&contract_ha).unwrap().len(), total_slots);
    assert_eq!(
        peer.storage_range_accts.get(&contract_ha).copied().unwrap_or(0),
        0,
        "large synced contract ({total_slots} slots, {changed_slots} changed) must not be wiped for bulk GetStorageRanges (storage_ranges={}, trie_nodes={})",
        peer.storage_ranges,
        peer.trie_nodes
    );
    assert!(peer.trie_nodes > 0, "expected GetTrieNodes healing");

    let _ = std::fs::remove_dir_all(&d);
}
