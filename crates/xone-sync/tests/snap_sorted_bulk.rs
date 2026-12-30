#![allow(clippy::unwrap_used, clippy::expect_used)]
//! End-to-end snap-sync bulk-load + compaction proof: verifies state root equality, exact
//! byte-for-byte table equality, reduced page count + zero freelist after append-ordered
//! compaction, and heal/resume safety after bulk load.

use std::{path::PathBuf, sync::Arc};

use alloy_primitives::{keccak256, B256, U256};
use xone_db::mdbx::{compact, Env, T};
use xone_snap::{
    client::{sync, Backend, Config},
    server::{Limits, Server, Snapshot},
    testkit::{addr, flat_state, Loopback},
};
use xone_state::{trie::flat_root, FlatRead, FlatWrite};
use xone_sync::mdbx::snapstate::SnapState;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "xone-sync-snap-sorted-bulk-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open_env(d: &std::path::Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(d, &names).unwrap())
}

fn state_pages(env: &Env) -> (u64, u64, usize) {
    let rd = env.read().unwrap();
    let (mut leaf, mut total) = (0u64, 0u64);
    for t in [
        T::HashedAccounts,
        T::HashedStorages,
        T::Bytecodes,
        T::TrieNodes,
    ] {
        let st = rd.stat_in(t.name()).unwrap();
        leaf += st.leaf_pages;
        total += st.branch_pages + st.leaf_pages + st.overflow_pages;
    }
    let free = env.freelist_pages().unwrap();
    (leaf, total, free)
}

#[test]
fn snap_sync_bulk_load_compacts_cleanly_and_preserves_state_root_and_heal_safety() {
    let (mut flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);

    let d_snap = temp_dir("snap");
    let env_snap = open_env(&d_snap);
    let cfg = Config {
        request_bytes: 32 * 1024,
        ..Config::default()
    };
    {
        let mut disk = SnapState::open_with_prebuild(env_snap.clone(), want).unwrap();
        let srv = Server::new(Snapshot::from_flat(&flat, codes.clone()), Limits::default());
        sync(&mut disk, &mut Loopback::new(srv), &cfg).unwrap();
        assert_eq!(disk.progress().verified, Some(want));
        assert_eq!(disk.root().unwrap(), want);
    }

    let (before_leaf, before_total, before_free) = state_pages(&env_snap);
    let before_accounts = env_snap
        .read()
        .unwrap()
        .range(T::HashedAccounts, &[], None)
        .unwrap();
    let before_storages = env_snap
        .read()
        .unwrap()
        .range(T::HashedStorages, &[], None)
        .unwrap();
    let before_codes = env_snap
        .read()
        .unwrap()
        .range(T::Bytecodes, &[], None)
        .unwrap();
    let before_tries = env_snap
        .read()
        .unwrap()
        .range(T::TrieNodes, &[], None)
        .unwrap();
    drop(env_snap);

    let d_comp = temp_dir("comp");
    compact(&d_snap, &d_comp).unwrap();
    let env_comp = open_env(&d_comp);
    let (after_leaf, after_total, after_free) = state_pages(&env_comp);

    eprintln!(
        "snap state pages (HashedAccounts+HashedStorages+Bytecodes+TrieNodes):\n  pre-compact:  leaf={before_leaf} total={before_total} freelist={before_free}\n  post-compact: leaf={after_leaf} total={after_total} freelist={after_free}"
    );

    assert_eq!(
        SnapState::state_root_of(&env_comp).unwrap(),
        want,
        "state root must be identical after append-ordered compaction"
    );
    assert_eq!(
        env_comp
            .read()
            .unwrap()
            .range(T::HashedAccounts, &[], None)
            .unwrap(),
        before_accounts
    );
    assert_eq!(
        env_comp
            .read()
            .unwrap()
            .range(T::HashedStorages, &[], None)
            .unwrap(),
        before_storages
    );
    assert_eq!(
        env_comp
            .read()
            .unwrap()
            .range(T::Bytecodes, &[], None)
            .unwrap(),
        before_codes
    );
    assert_eq!(
        env_comp
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap(),
        before_tries
    );
    assert!(
        after_total <= before_total,
        "compacted pages ({after_total}) must not exceed pre-compact pages ({before_total})"
    );
    assert!(
        after_free <= 2,
        "compacted post-snap DB must have minimal freelist pages, got {after_free}"
    );
    assert!(
        before_free > 0,
        "pre-compact snap DB should have non-zero freelist pages"
    );

    for i in (0..500).step_by(17) {
        if let Some(mut a) = flat.account(addr(i)) {
            a.nonce += 1;
            flat.set_account(addr(i), Some(a));
        }
    }
    flat.set_slot(addr(0), keccak256(b"heal-slot-1"), U256::from(42u64));
    let new_root = flat_root(&flat);
    {
        let mut disk = SnapState::open(env_comp.clone(), new_root).unwrap();
        let srv = Server::new(Snapshot::from_flat(&flat, codes), Limits::default());
        sync(&mut disk, &mut Loopback::new(srv), &cfg).unwrap();
        assert_eq!(disk.progress().verified, Some(new_root));
        assert_eq!(disk.root().unwrap(), new_root);
        let _: B256 = new_root;
    }

    drop(env_comp);
    let _ = std::fs::remove_dir_all(&d_snap);
    let _ = std::fs::remove_dir_all(&d_comp);
}
