#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Measured proof for sorted append-ordered bulk loading and append-ordered compaction:
//! compares unordered multi-transaction writes against sorted `put_sorted` / `put_ordered` +
//! `compact` across `HashedAccounts`, `HashedStorages`, and `TrieNodes`.

use std::path::{Path, PathBuf};

use xone_db::mdbx::{compact, Env, T};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "xone-db-sorted-append-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn open_env(dir: &Path) -> Env {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Env::open(dir, &names).unwrap()
}

fn key32(seed: u64) -> [u8; 32] {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
    let mut out = [0u8; 32];
    for chunk in out.as_chunks_mut::<8>().0 {
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        chunk.copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn packed_trie_path(idx: u64) -> Vec<u8> {
    let n0 = ((idx >> 4) & 0x0f) as u16;
    let n1 = (idx & 0x0f) as u16;
    let v = 1 + n0 * 273 + 1 + n1 * 17;
    let mut out = Vec::with_capacity(3);
    out.push(0x81);
    out.extend_from_slice(&v.to_be_bytes());
    out
}

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

fn dataset() -> (Rows, Rows, Rows) {
    let accounts: Vec<(Vec<u8>, Vec<u8>)> = (0u64..4_000)
        .map(|i| {
            let k = key32(i + 1).to_vec();
            let mut v = vec![0xab; 64];
            v[..8].copy_from_slice(&i.to_be_bytes());
            (k, v)
        })
        .collect();

    let mut storages: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(8_000);
    for a in 0u64..500 {
        let ha = key32(a + 1);
        for s in 0u64..16 {
            let hs = key32(100_000 + a * 32 + s);
            let mut k = Vec::with_capacity(64);
            k.extend_from_slice(&ha);
            k.extend_from_slice(&hs);
            let mut v = vec![0u8; 32];
            v[24..].copy_from_slice(&(a * 16 + s + 1).to_be_bytes());
            storages.push((k, v));
        }
    }

    let mut tries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(4_000);
    for a in 0u64..500 {
        let ha = key32(a + 1);
        for p in 0u64..8 {
            let mut k = Vec::with_capacity(36);
            k.push(1u8);
            k.extend_from_slice(&ha);
            k.extend_from_slice(&packed_trie_path(p));
            let mut v = vec![0xcd; 96];
            v[..8].copy_from_slice(&(a * 8 + p).to_be_bytes());
            tries.push((k, v));
        }
    }

    (accounts, storages, tries)
}

fn dump_table(env: &Env, t: T) -> Vec<(Vec<u8>, Vec<u8>)> {
    let rd = env.read().unwrap();
    rd.range(t, &[], None).unwrap()
}

fn total_pages(env: &Env, tables: &[T]) -> (u64, u64, u64, usize) {
    let rd = env.read().unwrap();
    let (mut leaf, mut branch, mut total) = (0u64, 0u64, 0u64);
    for &t in tables {
        let st = rd.stat_in(t.name()).unwrap();
        leaf += st.leaf_pages;
        branch += st.branch_pages;
        total += st.branch_pages + st.leaf_pages + st.overflow_pages;
    }
    let free = env.freelist_pages().unwrap();
    (leaf, branch, total, free)
}

#[test]
fn sorted_append_bulk_load_packs_pages_and_handles_overlapping_heal_updates() {
    let (accounts, storages, tries) = dataset();
    let tables = [T::HashedAccounts, T::HashedStorages, T::TrieNodes];

    let d_frag = temp_dir("frag");
    let env_frag = open_env(&d_frag);
    for chunk in accounts.chunks(125) {
        let tx = env_frag.write().unwrap();
        for (k, v) in chunk {
            tx.put(T::HashedAccounts, k, v).unwrap();
        }
        tx.commit().unwrap();
    }
    for chunk in storages.chunks(250) {
        let tx = env_frag.write().unwrap();
        for (k, v) in chunk {
            tx.put(T::HashedStorages, k, v).unwrap();
        }
        tx.commit().unwrap();
    }
    for chunk in tries.chunks(200) {
        let tx = env_frag.write().unwrap();
        for (k, v) in chunk {
            tx.put(T::TrieNodes, k, v).unwrap();
        }
        tx.commit().unwrap();
    }
    {
        let tx = env_frag.write().unwrap();
        for (k, _) in tries.iter().take(1_000) {
            tx.del(T::TrieNodes, k).unwrap();
        }
        tx.commit().unwrap();
    }
    {
        let tx = env_frag.write().unwrap();
        for (k, v) in tries.iter().take(1_000) {
            tx.put(T::TrieNodes, k, v).unwrap();
        }
        tx.commit().unwrap();
    }
    let (frag_leaf, frag_branch, frag_total, frag_free) = total_pages(&env_frag, &tables);

    let d_sorted = temp_dir("sorted");
    let env_sorted = open_env(&d_sorted);
    {
        let tx = env_sorted.write().unwrap();
        let (na, app_a) = tx
            .put_sorted(T::HashedAccounts, accounts.iter().map(|(k, v)| (k, v)))
            .unwrap();
        let (ns, app_s) = tx
            .put_sorted(T::HashedStorages, storages.iter().map(|(k, v)| (k, v)))
            .unwrap();
        let (nt, app_t) = tx
            .put_sorted(T::TrieNodes, tries.iter().map(|(k, v)| (k, v)))
            .unwrap();
        assert_eq!(na, accounts.len());
        assert_eq!(ns, storages.len());
        assert_eq!(nt, tries.len());
        assert!(app_a, "fresh HashedAccounts bulk load must use APPEND");
        assert!(
            app_s,
            "fresh HashedStorages bulk load must use APPEND/APPENDDUP"
        );
        assert!(app_t, "fresh TrieNodes bulk load must use APPEND/APPENDDUP");
        tx.commit().unwrap();
    }
    let (sort_leaf, sort_branch, sort_total, sort_free) = total_pages(&env_sorted, &tables);

    let d_comp = temp_dir("comp");
    drop(env_frag);
    let copied = compact(&d_frag, &d_comp).unwrap();
    assert_eq!(
        copied as usize,
        accounts.len() + storages.len() + tries.len()
    );
    let env_comp = open_env(&d_comp);
    let (comp_leaf, comp_branch, comp_total, comp_free) = total_pages(&env_comp, &tables);

    eprintln!(
        "measured pages (HashedAccounts+HashedStorages+TrieNodes):\n  fragmented: leaf={frag_leaf} branch={frag_branch} total={frag_total} freelist={frag_free}\n  sorted:     leaf={sort_leaf} branch={sort_branch} total={sort_total} freelist={sort_free}\n  compacted:  leaf={comp_leaf} branch={comp_branch} total={comp_total} freelist={comp_free}"
    );

    let env_frag = open_env(&d_frag);
    for &t in &tables {
        let f = dump_table(&env_frag, t);
        let s = dump_table(&env_sorted, t);
        let c = dump_table(&env_comp, t);
        assert_eq!(
            s, f,
            "sorted bulk load must match fragmented rows for {t:?}"
        );
        assert_eq!(c, f, "compacted DB must match fragmented rows for {t:?}");
    }

    assert!(
        sort_total < frag_total,
        "sorted bulk load ({sort_total}) must use fewer pages than fragmented ({frag_total})"
    );
    assert!(
        comp_total < frag_total,
        "compacted DB ({comp_total}) must use fewer pages than fragmented ({frag_total})"
    );
    assert!(
        sort_free <= 2,
        "fresh sorted bulk load must leave minimal freelist pages, got {sort_free}"
    );
    assert!(
        comp_free <= 2,
        "compacted DB must leave minimal freelist pages, got {comp_free}"
    );
    assert!(
        frag_free > 0,
        "fragmented DB must have non-zero freelist pages"
    );

    {
        let tx = env_sorted.write().unwrap();
        let mut heal_accounts = vec![
            (accounts[10].0.clone(), vec![0x11; 64]),
            (accounts[0].0.clone(), vec![0x22; 64]),
            (accounts[10].0.clone(), vec![0x33; 64]),
            (key32(999_999).to_vec(), vec![0x44; 64]),
        ];
        heal_accounts.reverse();
        let (written, appended) = tx.put_sorted(T::HashedAccounts, heal_accounts).unwrap();
        assert_eq!(written, 3);
        assert!(
            !appended,
            "overlapping heal batch must safely fall back to upsert"
        );

        let heal_storages = vec![
            (storages[50].0.clone(), vec![0x55; 32]),
            (storages[0].0.clone(), vec![0x66; 32]),
            (storages[50].0.clone(), vec![0x77; 32]),
        ];
        let (sw, sapp) = tx.put_sorted(T::HashedStorages, heal_storages).unwrap();
        assert_eq!(sw, 2);
        assert!(
            !sapp,
            "overlapping storage heal batch must safely fall back to upsert"
        );
        tx.commit().unwrap();
    }
    let rd = env_sorted.read().unwrap();
    assert_eq!(
        rd.get(T::HashedAccounts, &accounts[10].0).unwrap().unwrap(),
        vec![0x11; 64]
    );
    assert_eq!(
        rd.get(T::HashedAccounts, &accounts[0].0).unwrap().unwrap(),
        vec![0x22; 64]
    );
    assert_eq!(
        rd.get(T::HashedAccounts, &key32(999_999)).unwrap().unwrap(),
        vec![0x44; 64]
    );
    assert_eq!(
        rd.get(T::HashedStorages, &storages[50].0).unwrap().unwrap(),
        vec![0x77; 32]
    );
    assert_eq!(
        rd.get(T::HashedStorages, &storages[0].0).unwrap().unwrap(),
        vec![0x66; 32]
    );

    drop(rd);
    drop(env_frag);
    drop(env_sorted);
    drop(env_comp);
    let _ = std::fs::remove_dir_all(&d_frag);
    let _ = std::fs::remove_dir_all(&d_sorted);
    let _ = std::fs::remove_dir_all(&d_comp);
}
