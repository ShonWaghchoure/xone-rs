use alloy_primitives::keccak256;
use std::collections::BTreeMap;
use std::time::Instant;
use xone_db::mdbx::{self, Env, PACKED_HS_SCHEMA, T};

fn tables() -> Vec<&'static str> {
    T::ALL.iter().map(|t| t.name()).collect()
}

fn h_addr(i: u64) -> [u8; 32] {
    keccak256(format!("acct-{i}")).0
}

fn h_slot(a: u64, s: u64) -> [u8; 32] {
    keccak256(format!("slot-{a}-{s}")).0
}

fn make_key(ha: &[u8; 32], hs: &[u8; 32]) -> Vec<u8> {
    let mut k = Vec::with_capacity(64);
    k.extend_from_slice(ha);
    k.extend_from_slice(hs);
    k
}

#[test]
fn packed_hashed_storages_crud_range_split_delete_and_compat() {
    let dir = tempfile::tempdir().unwrap();
    let p_v9 = dir.path().join("v9");
    let p_v10 = dir.path().join("v10");

    // 1. Build a realistic dataset across 1-slot, 2-slot, 5-slot, and 150-slot accounts
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (acc_id, n_slots) in [(0u64, 1usize), (1, 2), (2, 5), (3, 150)] {
        let ha = h_addr(acc_id);
        for s in 0..n_slots {
            let hs = h_slot(acc_id, s as u64);
            let val = match s % 5 {
                0 => vec![0x01],
                1 => vec![0x61, 0xca, 0xcb, 0xef],
                2 => vec![0x01, 0x6b, 0xcc, 0x41, 0xe9, 0x00, 0x00],
                3 => vec![0xab; 20],
                _ => vec![0xff; 32],
            };
            model.insert(make_key(&ha, &hs), val);
        }
    }

    // 2. Schema 9 (unpacked): stays unpacked across writes and compaction
    {
        let env = Env::open(&p_v9, &tables()).unwrap();
        let wr = env.write().unwrap();
        wr.put(T::Meta, b"schema", &9u64.to_le_bytes()).unwrap();
        let (n, app) = wr.put_ordered(T::HashedStorages, model.iter()).unwrap();
        assert_eq!(n, model.len());
        assert!(app);
        wr.commit().unwrap();
        let rd = env.read().unwrap();
        assert!(!rd.hs_packed());
        assert_eq!(rd.entries(T::HashedStorages).unwrap(), model.len());
        let p_v9_c = dir.path().join("v9-compact");
        mdbx::compact_from(&rd, &p_v9_c).unwrap();
        let env_c = Env::open_read_only(&p_v9_c).unwrap();
        let rd_c = env_c.read().unwrap();
        assert!(!rd_c.hs_packed());
        assert_eq!(rd_c.entries(T::HashedStorages).unwrap(), model.len());
    }

    // 3. Schema 10 (packed): packs buckets, auto-detects on reopen
    {
        let env = Env::open_packed_hs(&p_v10, &tables()).unwrap();
        let wr = env.write().unwrap();
        wr.put(T::Meta, b"schema", &PACKED_HS_SCHEMA.to_le_bytes())
            .unwrap();
        let (n, app) = wr.put_ordered(T::HashedStorages, model.iter()).unwrap();
        assert_eq!(n, model.len());
        assert!(app);
        wr.commit().unwrap();

        let rd = env.read().unwrap();
        assert!(rd.entries(T::HashedStorages).unwrap() < model.len() / 4);
        assert_eq!(rd.hs_logical_entries().unwrap(), model.len());
    }

    // Reopen RW and verify auto-detection + full read equivalence
    let env = Env::open(&p_v10, &tables()).unwrap();
    assert!(env.hs_packed());
    {
        let rd = env.read().unwrap();
        for (k, v) in &model {
            assert_eq!(
                rd.get(T::HashedStorages, k).unwrap().as_deref(),
                Some(v.as_slice())
            );
            let got = rd.get_with(T::HashedStorages, k, |b| b.to_vec()).unwrap();
            assert_eq!(got.as_deref(), Some(v.as_slice()));
        }
        // Cold misses inside and outside existing accounts
        assert_eq!(
            rd.get(T::HashedStorages, &make_key(&h_addr(3), &[0u8; 32]))
                .unwrap(),
            None
        );
        assert_eq!(
            rd.get(T::HashedStorages, &make_key(&h_addr(3), &[0xffu8; 32]))
                .unwrap(),
            None
        );
        assert_eq!(
            rd.get(T::HashedStorages, &make_key(&h_addr(999), &[1u8; 32]))
                .unwrap(),
            None
        );

        // first / last / range / range_limit / scan_pages / prefix
        assert_eq!(
            rd.first(T::HashedStorages).unwrap(),
            model.iter().next().map(|(k, v)| (k.clone(), v.clone()))
        );
        assert_eq!(
            rd.last(T::HashedStorages).unwrap(),
            model
                .iter()
                .next_back()
                .map(|(k, v)| (k.clone(), v.clone()))
        );
        let all: Vec<_> = rd.range(T::HashedStorages, &[], None).unwrap();
        let want_all: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(all, want_all);

        assert!(rd
            .range_limit(T::HashedStorages, &[], None, 0)
            .unwrap()
            .is_empty());
        let mut paged = Vec::new();
        rd.scan_pages(T::HashedStorages, &[], None, 7, |k, v| {
            paged.push((k.to_vec(), v.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(paged, want_all);

        // Prefix scan on 32-byte account and 33-byte partial slot
        let ha3 = h_addr(3);
        let pref3 = rd.prefix(T::HashedStorages, &ha3).unwrap();
        let want3: Vec<_> = model
            .iter()
            .filter(|(k, _)| k.starts_with(&ha3))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(pref3, want3);

        let mut p33 = Vec::with_capacity(33);
        p33.extend_from_slice(&ha3);
        p33.push(want3[10].0[32]);
        let pref33 = rd.prefix(T::HashedStorages, &p33).unwrap();
        let want33: Vec<_> = model
            .iter()
            .filter(|(k, _)| k.starts_with(&p33))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(pref33, want33);
    }

    // 4. Point mutations: update first/middle/last in bucket, insert inside & outside bucket,
    //    force bucket split, delete single & range & ALLDUPS, overlapping put_ordered
    let keys3: Vec<Vec<u8>> = model
        .keys()
        .filter(|k| k.starts_with(&h_addr(3)))
        .cloned()
        .collect();
    {
        let wr = env.write().unwrap();
        // Update slot 0, middle, last of account 3
        for &idx in &[0usize, 17, keys3.len() - 1] {
            let new_val = vec![0x42; 32];
            wr.put(T::HashedStorages, &keys3[idx], &new_val).unwrap();
            model.insert(keys3[idx].clone(), new_val);
        }
        // Insert 80 new slots into account 3 (many will land inside existing buckets and force splits)
        let ha3 = h_addr(3);
        for s in 1000u64..1080 {
            let k = make_key(&ha3, &h_slot(3, s));
            let v = vec![0x99; 24];
            wr.put(T::HashedStorages, &k, &v).unwrap();
            model.insert(k, v);
        }
        // Delete first slot of account 1 (2-slot bucket shrinks to 1 single-slot)
        let k1_0 = model
            .keys()
            .find(|k| k.starts_with(&h_addr(1)))
            .unwrap()
            .clone();
        wr.del(T::HashedStorages, &k1_0).unwrap();
        model.remove(&k1_0);

        // Delete 15 slots from middle of account 3
        for k in &keys3[20..35] {
            wr.del(T::HashedStorages, k).unwrap();
            model.remove(k);
        }

        // del_range across account 2
        let ha2 = h_addr(2);
        let ha2_end = mdbx::prefix_end(&ha2);
        wr.del_range(T::HashedStorages, &ha2, ha2_end.as_deref())
            .unwrap();
        model.retain(|k, _| !k.starts_with(&ha2));

        // ALLDUPS delete on account 0
        let ha0 = h_addr(0);
        wr.del(T::HashedStorages, &ha0).unwrap();
        model.retain(|k, _| !k.starts_with(&ha0));

        // Overlapping put_ordered on account 3
        let mut overlap = BTreeMap::new();
        for s in 2000u64..2040 {
            let k = make_key(&ha3, &h_slot(3, s));
            let v = vec![0x77; 12];
            overlap.insert(k.clone(), v.clone());
            model.insert(k, v);
        }
        let (n, _) = wr.put_ordered(T::HashedStorages, overlap.iter()).unwrap();
        assert_eq!(n, 40);
        wr.commit().unwrap();
    }

    // Verify full equivalence after all mutations
    {
        let rd = env.read().unwrap();
        let got = rd.range(T::HashedStorages, &[], None).unwrap();
        let want: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(got, want);
        assert_eq!(rd.hs_logical_entries().unwrap(), model.len());
    }

    // 5. Compaction on schema-10 DB preserves all rows & repacks buckets
    let p_v10_c = dir.path().join("v10-compact");
    {
        let rd = env.read().unwrap();
        mdbx::compact_from(&rd, &p_v10_c).unwrap();
    }
    let env_c = Env::open_read_only(&p_v10_c).unwrap();
    assert!(env_c.hs_packed());
    let rd_c = env_c.read().unwrap();
    let got_c = rd_c.range(T::HashedStorages, &[], None).unwrap();
    let want: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(got_c, want);
    assert_eq!(rd_c.hs_logical_entries().unwrap(), model.len());
    assert!(rd_c.entries(T::HashedStorages).unwrap() < model.len() / 5);
}

#[test]
fn packed_hashed_storages_synthetic_mainnet_benchmark() {
    // 1,000 accounts, 150,000 slots with realistic Mainnet account & value distributions:
    // - 600 single-slot accounts (600 slots)
    // - 350 medium accounts with 20 slots each (7,000 slots)
    // - 45 large accounts with 1,000 slots each (45,000 slots)
    // - 5 heavy contracts with 19,480 slots each (97,400 slots)
    // Total = 150,000 slots
    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(150_000);
    let mut acc_idx = 0u64;
    let plan = [(600usize, 1usize), (350, 20), (45, 1000), (5, 19480)];
    for (n_accs, n_slots) in plan {
        for _ in 0..n_accs {
            let ha = h_addr(acc_idx);
            for s in 0..n_slots {
                let hs = h_slot(acc_idx, s as u64);
                let val = match s % 10 {
                    0 | 1 => vec![0x01],                                 // 20% 1B flags/bools
                    2 => vec![0x67, 0x1a, 0xbc, (s & 0xff) as u8],       // 10% 4B timestamps
                    3 => vec![0x01, 0x6b, 0xcc, 0x41, 0xe9, 0x00, 0x00], // 10% 7B balances
                    4 | 5 => {
                        // 20% 18B ERC-20 balances w/ trailing zeros
                        let mut v = vec![0u8; 18];
                        v[0] = ((s % 250) + 1) as u8;
                        v[1] = ((acc_idx % 250) + 1) as u8;
                        v[2..10].copy_from_slice(&(s as u64).to_be_bytes());
                        v
                    }
                    6 | 7 => {
                        // 20% 20B addresses (shared prefixes)
                        let mut v = vec![0x55u8; 20];
                        v[12..20].copy_from_slice(&((acc_idx * 31 + s as u64).to_be_bytes()));
                        v
                    }
                    _ => keccak256(format!("val-{acc_idx}-{s}")).0.to_vec(), // 20% 32B random hashes
                };
                rows.push((make_key(&ha, &hs), val));
            }
            acc_idx += 1;
        }
    }
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(rows.len(), 150_000);

    let dir = tempfile::tempdir().unwrap();
    let p_before = dir.path().join("before");
    let p_after = dir.path().join("after");

    // Before (schema 9, unpacked DUP_SORT)
    let env_before = Env::open(&p_before, &tables()).unwrap();
    let t0 = Instant::now();
    {
        let wr = env_before.write().unwrap();
        wr.put(T::Meta, b"schema", &9u64.to_le_bytes()).unwrap();
        wr.put_ordered(
            T::HashedStorages,
            rows.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        )
        .unwrap();
        wr.commit().unwrap();
    }
    let write_before = t0.elapsed();

    // After (schema 11, packed unique-key buckets)
    let env_after = Env::open_packed_hs(&p_after, &tables()).unwrap();
    let t1 = Instant::now();
    {
        let wr = env_after.write().unwrap();
        wr.put(T::Meta, b"schema", &PACKED_HS_SCHEMA.to_le_bytes())
            .unwrap();
        wr.put_ordered(
            T::HashedStorages,
            rows.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        )
        .unwrap();
        wr.commit().unwrap();
    }
    let write_after = t1.elapsed();

    // Verify 100% read equivalence + measure read throughput (10,000 hits + 10,000 misses + full scan)
    let rd_b = env_before.read().unwrap();
    let rd_a = env_after.read().unwrap();
    let stat_before = rd_b.stat_in("HashedStorages").unwrap();
    let stat_after = rd_a.stat_in("HashedStorages").unwrap();

    let sample_step = rows.len() / 10_000;
    let t_hb = Instant::now();
    for i in (0..rows.len()).step_by(sample_step) {
        let v = rd_b.get(T::HashedStorages, &rows[i].0).unwrap().unwrap();
        assert_eq!(v, rows[i].1);
    }
    let hits_before = t_hb.elapsed();

    let t_ha = Instant::now();
    for i in (0..rows.len()).step_by(sample_step) {
        let v = rd_a.get(T::HashedStorages, &rows[i].0).unwrap().unwrap();
        assert_eq!(v, rows[i].1);
    }
    let hits_after = t_ha.elapsed();

    let misses: Vec<Vec<u8>> = (0..10_000u64)
        .map(|i| {
            let mut k = rows[(i as usize * sample_step) % rows.len()].0.clone();
            k[63] ^= 0x01;
            k
        })
        .collect();
    let t_mb = Instant::now();
    for k in &misses {
        let _ = rd_b.get(T::HashedStorages, k).unwrap();
    }
    let miss_before = t_mb.elapsed();

    let t_ma = Instant::now();
    for k in &misses {
        let _ = rd_a.get(T::HashedStorages, k).unwrap();
    }
    let miss_after = t_ma.elapsed();

    let t_sb = Instant::now();
    let scan_b = rd_b.range(T::HashedStorages, &[], None).unwrap();
    let scan_before = t_sb.elapsed();

    let t_sa = Instant::now();
    let scan_a = rd_a.range(T::HashedStorages, &[], None).unwrap();
    let scan_after = t_sa.elapsed();

    assert_eq!(scan_a.len(), 150_000);
    assert_eq!(scan_a, scan_b);
    assert_eq!(rd_a.hs_logical_entries().unwrap(), 150_000);
    assert_eq!(
        stat_after.overflow_pages, 0,
        "packed buckets must not spill to overflow pages"
    );

    let reduction_pct = 100.0 * (1.0 - (stat_after.bytes() as f64 / stat_before.bytes() as f64));
    let b_per_slot_before = stat_before.bytes() as f64 / 150_000.0;
    let b_per_slot_after = stat_after.bytes() as f64 / 150_000.0;
    let proj_mainnet_mib = 4308.0 * (stat_after.bytes() as f64 / stat_before.bytes() as f64);

    println!("=== Synthetic Mainnet HashedStorages Benchmark (1,000 accounts, 150,000 slots) ===");
    println!(
        "BEFORE (schema 9):  bytes={} ({:.2} B/slot) entries={} leaf={} branch={} overflow={} write={:?}",
        stat_before.bytes(),
        b_per_slot_before,
        stat_before.entries,
        stat_before.leaf_pages,
        stat_before.branch_pages,
        stat_before.overflow_pages,
        write_before
    );
    println!(
        "AFTER  (schema 10): bytes={} ({:.2} B/slot) entries={} leaf={} branch={} overflow={} write={:?}",
        stat_after.bytes(),
        b_per_slot_after,
        stat_after.entries,
        stat_after.leaf_pages,
        stat_after.branch_pages,
        stat_after.overflow_pages,
        write_after
    );
    println!(
        "REDUCTION: {:.2}% ({} -> {} bytes) | Projected Mainnet HashedStorages: {:.0} MiB (save {:.0} MiB vs 4308 MiB)",
        reduction_pct,
        stat_before.bytes(),
        stat_after.bytes(),
        proj_mainnet_mib,
        4308.0 - proj_mainnet_mib
    );
    println!(
        "READS: 10k hits {:?} -> {:?} | 10k misses {:?} -> {:?} | 150k full scan {:?} -> {:?}",
        hits_before, hits_after, miss_before, miss_after, scan_before, scan_after
    );

    assert!(
        reduction_pct >= 25.0,
        "expected >= 25% HashedStorages reduction, got {reduction_pct:.2}%"
    );
}

type Row = (Vec<u8>, Vec<u8>);

fn slot_val(s: u64) -> Vec<u8> {
    match s % 4 {
        0 => vec![0x01],
        1 => vec![0x61, 0xca, 0xcb, 0xef],
        2 => vec![0xab; 20],
        _ => vec![0xff; 32],
    }
}

fn account_rows(acc: u64, slots: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    let ha = h_addr(acc);
    let mut rows: Vec<_> = (0..slots)
        .map(|s| (make_key(&ha, &h_slot(acc, s)), slot_val(s)))
        .collect();
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    rows
}

fn logical_dump(env: &Env) -> Vec<(Vec<u8>, Vec<u8>)> {
    let rd = env.read().unwrap();
    rd.range(T::HashedStorages, &[], None).unwrap()
}

#[test]
fn reverse_account_put_ordered_packs_like_forward_append() {
    let mut accounts: Vec<Vec<(Vec<u8>, Vec<u8>)>> =
        (0..40).map(|a| account_rows(a, 200)).collect();
    accounts.sort_by(|a, b| a[0].0.cmp(&b[0].0));

    let dir = tempfile::tempdir().unwrap();
    let fwd = Env::open_packed_hs(&dir.path().join("fwd"), &tables()).unwrap();
    {
        let wr = fwd.write().unwrap();
        for rows in &accounts {
            let (_, app) = wr
                .put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
            assert!(app);
        }
        wr.commit().unwrap();
    }

    let rev = Env::open_packed_hs(&dir.path().join("rev"), &tables()).unwrap();
    {
        let wr = rev.write().unwrap();
        let mut saw_non_append = false;
        for rows in accounts.iter().rev() {
            let (_, app) = wr
                .put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
            if !app {
                saw_non_append = true;
            }
        }
        assert!(saw_non_append);
        wr.commit().unwrap();
    }

    let fwd_rows = logical_dump(&fwd);
    let rev_rows = logical_dump(&rev);
    assert_eq!(fwd_rows, rev_rows);
    let fwd_phys = fwd.read().unwrap().entries(T::HashedStorages).unwrap();
    let rev_phys = rev.read().unwrap().entries(T::HashedStorages).unwrap();
    assert_eq!(rev_phys, fwd_phys);
    assert!(rev_phys < fwd_rows.len() / 4);
}

#[test]
fn non_append_put_ordered_merges_overlaps_like_a_btreemap() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::open_packed_hs(&dir.path().join("ov"), &tables()).unwrap();
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    let high = account_rows(9, 180);
    {
        let wr = env.write().unwrap();
        wr.put_ordered(T::HashedStorages, high.iter().map(|(k, v)| (k, v)))
            .unwrap();
        wr.commit().unwrap();
    }
    model.extend(high);

    // Lower accounts arrive after the tail, so put_ordered takes the non-append path.
    let mut low = account_rows(1, 160);
    low.extend(account_rows(2, 90));
    low.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    {
        let wr = env.write().unwrap();
        let (_, app) = wr
            .put_ordered(T::HashedStorages, low.iter().map(|(k, v)| (k, v)))
            .unwrap();
        assert!(!app);
        wr.commit().unwrap();
    }
    model.extend(low);

    // Overwrite every other slot of account 1 and insert slots between existing ones.
    let ha = h_addr(1);
    let mut patch: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for s in (0..160).step_by(2) {
        patch.insert(make_key(&ha, &h_slot(1, s)), vec![0x42; 8]);
    }
    for s in 1000..1040 {
        patch.insert(make_key(&ha, &h_slot(1, s)), vec![0x24; 16]);
    }
    {
        let wr = env.write().unwrap();
        let (n, app) = wr
            .put_ordered(
                T::HashedStorages,
                patch.iter().map(|(k, v)| (k.clone(), v.clone())),
            )
            .unwrap();
        assert_eq!(n, patch.len());
        assert!(!app);
        wr.commit().unwrap();
    }
    model.extend(patch);

    let got = logical_dump(&env);
    let want: Vec<_> = model.into_iter().collect();
    assert_eq!(got, want);
    assert_eq!(
        env.read().unwrap().hs_logical_entries().unwrap(),
        want.len()
    );
}

#[test]
fn del_range_matches_btreemap_across_bucket_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::open_packed_hs(&dir.path().join("del"), &tables()).unwrap();
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for a in 0..6 {
        let rows = account_rows(a, 400);
        let wr = env.write().unwrap();
        wr.put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
            .unwrap();
        wr.commit().unwrap();
        model.extend(rows);
    }

    let keys: Vec<Vec<u8>> = model.keys().cloned().collect();
    let cuts = [
        (keys[10].clone(), keys[20].clone()),
        (keys[70].clone(), keys[200].clone()),
        (keys[390].clone(), keys[810].clone()),
        (h_addr(4).to_vec(), mdbx::prefix_end(&h_addr(4)).unwrap()),
    ];
    for (from, to) in cuts {
        {
            let wr = env.write().unwrap();
            wr.del_range(T::HashedStorages, &from, Some(&to)).unwrap();
            wr.commit().unwrap();
        }
        model.retain(|k, _| k.as_slice() < from.as_slice() || k.as_slice() >= to.as_slice());
        let got = logical_dump(&env);
        let want: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(got, want, "del_range [{from:?}, {to:?})");
    }

    {
        let wr = env.write().unwrap();
        wr.del_range(T::HashedStorages, &[], None).unwrap();
        wr.commit().unwrap();
    }
    assert!(logical_dump(&env).is_empty());
}

/// Deletes `[from, to)` and checks the logical rows against the model.
fn delete_and_check(
    env: &Env,
    model: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    from: &[u8],
    to: Option<&[u8]>,
    what: &str,
) {
    {
        let wr = env.write().unwrap();
        wr.del_range(T::HashedStorages, from, to).unwrap();
        wr.commit().unwrap();
    }
    model.retain(|k, _| k.as_slice() < from || to.is_some_and(|to| k.as_slice() >= to));
    let want: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(logical_dump(env), want, "{what}");
    assert_eq!(
        env.read().unwrap().hs_logical_entries().unwrap(),
        want.len(),
        "{what}: logical count"
    );
}

fn succ(key: &[u8]) -> Vec<u8> {
    [key, &[0]].concat()
}

/// Boundary cases of the packed `del_range`: a range that starts inside a bucket (found through
/// the bucket's last slot hash), a range inside one bucket, `key || 0` stops, an account hash
/// ending in `0xff`, an empty range, and `from > to`.
#[test]
fn del_range_boundary_cases_match_btreemap() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::open_packed_hs(&dir.path().join("bounds"), &tables()).unwrap();
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    // an account whose hash ends in 0xff, so its prefix end is shorter than the hash
    let ff = (0..100_000u64)
        .map(|i| keccak256(format!("ff-{i}")).0)
        .find(|h| h[31] == 0xff)
        .unwrap();
    let mut groups: Vec<(Vec<u8>, Vec<Row>)> = Vec::new();
    for a in 0..5u64 {
        let rows = account_rows(a, 300);
        groups.push((h_addr(a).to_vec(), rows));
    }
    let ff_rows: Vec<_> = {
        let mut rows: Vec<_> = (0..200u64)
            .map(|s| (make_key(&ff, &h_slot(99, s)), slot_val(s)))
            .collect();
        rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        rows
    };
    groups.push((ff.to_vec(), ff_rows));
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, rows) in &groups {
        let wr = env.write().unwrap();
        wr.put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
            .unwrap();
        wr.commit().unwrap();
        model.extend(rows.iter().cloned());
    }
    assert!(env.read().unwrap().hs_packed());
    let keys: Vec<Vec<u8>> = model.keys().cloned().collect();
    let acct_keys = |ha: &[u8]| -> Vec<Vec<u8>> {
        keys.iter().filter(|k| k.starts_with(ha)).cloned().collect()
    };

    // empty ranges and from > to delete nothing
    delete_and_check(&env, &mut model, &keys[5], Some(&keys[5]), "empty range");
    delete_and_check(&env, &mut model, &keys[9], Some(&keys[3]), "from > to");

    // a range strictly inside one bucket: between key 2 and key 3 of the first account
    let a0 = acct_keys(&groups[0].0);
    let mut from = succ(&a0[2]);
    let to = a0[3].clone();
    delete_and_check(&env, &mut model, &from, Some(&to), "between two slots");

    // start inside a bucket (not on a bucket's first slot) and stop inside a later bucket,
    // with a `key || 0` stop right after a stored slot
    from = succ(&a0[5]);
    let to = succ(&a0[150]);
    delete_and_check(
        &env,
        &mut model,
        &from,
        Some(&to),
        "inside bucket to key||0",
    );

    // start exactly at `key || 0` of a stored slot: that slot stays, the next ones go
    let a1 = acct_keys(&groups[1].0);
    from = succ(&a1[10]);
    let to = succ(&a1[70]);
    delete_and_check(&env, &mut model, &from, Some(&to), "from key||0");

    // the account whose hash ends in 0xff: its whole prefix, then a range from its first slot
    let ffk = acct_keys(&ff);
    if let Some(end) = mdbx::prefix_end(&ff) {
        assert!(end.len() < ff.len());
        from = succ(&ffk[3]);
        delete_and_check(&env, &mut model, &from, Some(&end), "0xff account tail");
    } else {
        from = succ(&ffk[3]);
        delete_and_check(&env, &mut model, &from, None, "0xff account tail to end");
    }

    // a range across accounts that starts inside a bucket and ends at an account prefix
    let a3 = acct_keys(&groups[3].0);
    from = succ(&a3[7]);
    let to = groups[4].0.clone();
    delete_and_check(&env, &mut model, &from, Some(&to), "across accounts");

    // open end: everything from inside a bucket to the end of the table
    let left: Vec<Vec<u8>> = model.keys().cloned().collect();
    from = succ(&left[left.len() / 2]);
    delete_and_check(&env, &mut model, &from, None, "open end");
    assert!(!model.is_empty());
}

/// Non-append writes longer than one window (64 slots) are merged in windows. The stored rows
/// must pack exactly like the same slots written in one forward append, and `put_sorted_new`
/// must report exactly the slots that were not stored before, across windows and accounts.
#[test]
fn non_append_windows_pack_like_append_and_count_new_slots() {
    let dir = tempfile::tempdir().unwrap();
    let mut accounts: Vec<Vec<(Vec<u8>, Vec<u8>)>> =
        (0..12).map(|a| account_rows(a, 450)).collect();
    accounts.sort_by(|a, b| a[0].0.cmp(&b[0].0));

    let fwd = Env::open_packed_hs(&dir.path().join("wfwd"), &tables()).unwrap();
    {
        let wr = fwd.write().unwrap();
        for rows in &accounts {
            let (_, app) = wr
                .put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
            assert!(app);
        }
        wr.commit().unwrap();
    }

    let rev = Env::open_packed_hs(&dir.path().join("wrev"), &tables()).unwrap();
    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    {
        // the highest account first, so every later account is written below the tail
        let wr = rev.write().unwrap();
        wr.put_ordered(T::HashedStorages, accounts[11].iter().map(|(k, v)| (k, v)))
            .unwrap();
        wr.commit().unwrap();
        model.extend(accounts[11].iter().cloned());
        let mut non_append = 0;
        for rows in accounts[..11].iter().rev() {
            let wr = rev.write().unwrap();
            let added: usize = rows.iter().filter(|(k, _)| !model.contains_key(k)).count();
            let n = wr
                .put_sorted_new(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
            wr.commit().unwrap();
            assert_eq!(n, added, "fresh account below the tail");
            model.extend(rows.iter().cloned());
            non_append += 1;
        }
        assert_eq!(non_append, 11);
    }
    assert_eq!(logical_dump(&rev), logical_dump(&fwd));
    let rev_phys = rev.read().unwrap().entries(T::HashedStorages).unwrap();
    let fwd_phys = fwd.read().unwrap().entries(T::HashedStorages).unwrap();
    assert!(
        rev_phys <= fwd_phys,
        "windowed non-append writes pack at least as densely as forward appends: {rev_phys} vs {fwd_phys}"
    );

    // overlapping patch across several accounts: every third slot overwritten, gaps inserted,
    // some keys repeated, input unsorted; each account run spans several windows
    let mut patch: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for a in 0..12u64 {
        let ha = h_addr(a);
        for s in (0..450u64).step_by(3) {
            patch.push((make_key(&ha, &h_slot(a, s)), vec![0x33; 6]));
        }
        for s in 2000..2300u64 {
            patch.push((make_key(&ha, &h_slot(a, s)), slot_val(s)));
        }
        for s in (0..450u64).step_by(9) {
            patch.push((make_key(&ha, &h_slot(a, s)), vec![0x44; 3]));
        }
    }
    patch.sort_by(|a, b| a.0.cmp(&b.0));
    let mut shuffled = patch.clone();
    shuffled.reverse();
    let expect_new;
    {
        // put_sorted_new keeps the last value of a repeated key in its stable key order
        let mut ordered = shuffled.clone();
        ordered.sort_by(|a, b| a.0.cmp(&b.0));
        let mut seen = BTreeMap::new();
        for (k, v) in &ordered {
            seen.insert(k.clone(), v.clone());
        }
        expect_new = seen.keys().filter(|k| !model.contains_key(*k)).count();
        model.extend(seen);
    }
    {
        let wr = rev.write().unwrap();
        let n = wr
            .put_sorted_new(T::HashedStorages, shuffled.iter().map(|(k, v)| (k, v)))
            .unwrap();
        wr.commit().unwrap();
        assert_eq!(n, expect_new, "overlapping multi-account patch");
    }
    let want: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(logical_dump(&rev), want);

    // pure overwrite across windows adds nothing
    {
        let wr = rev.write().unwrap();
        let n = wr
            .put_sorted_new(T::HashedStorages, want.iter().map(|(k, v)| (k, v)))
            .unwrap();
        wr.commit().unwrap();
        assert_eq!(n, 0, "overwrite of every slot");
    }
    assert_eq!(logical_dump(&rev), want);
}

/// Timing harness for the packed hashed storage writes, run only by hand:
/// cargo test --release -p xone-db --test packed_hashed_storages bench_7043 -- --ignored --nocapture
#[test]
#[ignore]
fn bench_7043_non_append_put_ordered_and_del_range() {
    let dir = tempfile::tempdir().unwrap();
    let n_acct = 400u64;
    let n_slots = 300u64;
    let mut accounts: Vec<Vec<(Vec<u8>, Vec<u8>)>> =
        (0..n_acct).map(|a| account_rows(a, n_slots)).collect();
    accounts.sort_by(|a, b| a[0].0.cmp(&b[0].0));
    let logical = (n_acct * n_slots) as usize;

    // forward append baseline (same for both builds)
    let fwd = Env::open_packed_hs(&dir.path().join("b-fwd"), &tables()).unwrap();
    let t = Instant::now();
    {
        let wr = fwd.write().unwrap();
        for rows in &accounts {
            wr.put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
        }
        wr.commit().unwrap();
    }
    let fwd_ms = t.elapsed().as_secs_f64() * 1e3;

    // reverse account order: every account after the first is a non-append write
    let rev = Env::open_packed_hs(&dir.path().join("b-rev"), &tables()).unwrap();
    let t = Instant::now();
    let mut non_append = 0;
    {
        let wr = rev.write().unwrap();
        for rows in accounts.iter().rev() {
            let (_, app) = wr
                .put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
            if !app {
                non_append += 1;
            }
        }
        wr.commit().unwrap();
    }
    let rev_ms = t.elapsed().as_secs_f64() * 1e3;
    let fwd_phys = fwd.read().unwrap().entries(T::HashedStorages).unwrap();
    let rev_phys = rev.read().unwrap().entries(T::HashedStorages).unwrap();
    assert_eq!(logical_dump(&rev), logical_dump(&fwd));

    // overlapping non-append patch: every other slot of every account, below the tail
    let mut patch: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for a in 0..n_acct {
        let ha = h_addr(a);
        for s in (0..n_slots).step_by(2) {
            patch.push((make_key(&ha, &h_slot(a, s)), vec![0x55; 12]));
        }
    }
    patch.sort_by(|a, b| a.0.cmp(&b.0));
    let t = Instant::now();
    {
        let wr = rev.write().unwrap();
        let (_, app) = wr
            .put_ordered(
                T::HashedStorages,
                patch.iter().map(|(k, v)| (k.clone(), v.clone())),
            )
            .unwrap();
        assert!(!app);
        wr.commit().unwrap();
    }
    let patch_ms = t.elapsed().as_secs_f64() * 1e3;

    // del_range: delete the middle half of every other account, one range per account
    let t = Instant::now();
    let mut ranges = 0;
    {
        let wr = rev.write().unwrap();
        for rows in accounts.iter().step_by(2) {
            let from = rows[(n_slots / 4) as usize].0.clone();
            let to = rows[(3 * n_slots / 4) as usize].0.clone();
            wr.del_range(T::HashedStorages, &from, Some(&to)).unwrap();
            ranges += 1;
        }
        wr.commit().unwrap();
    }
    let del_ms = t.elapsed().as_secs_f64() * 1e3;
    let after_phys = rev.read().unwrap().entries(T::HashedStorages).unwrap();
    let after_logical = rev.read().unwrap().hs_logical_entries().unwrap();
    println!(
        "BENCH7043 accounts={n_acct} slots_per_account={n_slots} logical={logical} forward_append_ms={fwd_ms:.1} reverse_non_append_ms={rev_ms:.1} non_append_calls={non_append} fwd_phys={fwd_phys} rev_phys={rev_phys} overlap_patch_rows={} overlap_patch_ms={patch_ms:.1} del_range_calls={ranges} del_range_ms={del_ms:.1} after_del_phys={after_phys} after_del_logical={after_logical}",
        patch.len()
    );
}

struct WindowRng(u64);

impl WindowRng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn window_val(rng: &mut WindowRng, big: bool) -> Vec<u8> {
    if big {
        // large values: a bucket holds only a few slots, so the byte budget ends windows early
        return vec![0x5a; 20 + rng.below(13) as usize];
    }
    match rng.below(5) {
        0 => vec![0x01],
        1 => vec![0x61, 0xca, 0xcb, 0xef],
        2 => vec![0xab; 20],
        3 => vec![0xff; 32],
        _ => vec![0x10; 12],
    }
}

fn model_rows(model: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    model.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn apply_rows(model: &mut BTreeMap<Vec<u8>, Vec<u8>>, rows: &[(Vec<u8>, Vec<u8>)]) {
    // put_sorted_new sorts and keeps the last value of a repeated key
    let mut sorted = rows.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in sorted {
        model.insert(k, v);
    }
}

/// Compares range() output as returned, so a bucket stored out of slot order fails here.
fn assert_scan_matches(env: &Env, model: &BTreeMap<Vec<u8>, Vec<u8>>, what: &str) {
    let got = logical_dump(env);
    for w in got.windows(2) {
        assert!(
            w[0].0 < w[1].0,
            "{what}: range() returned slots out of order"
        );
    }
    assert_eq!(got, model_rows(model), "{what}: logical content");
}

/// Seeded non-append workloads that cross window boundaries, with large values on every third
/// seed and random range deletes between writes. Seed 39 leaves a stored bucket between the
/// tail carried from one window and the next window; that bucket must be merged too, so the
/// stored buckets stay disjoint and range() stays strictly ascending.
#[test]
fn non_append_windows_keep_scan_order_across_carried_tails() {
    for seed in 1..=40u64 {
        let mut rng = WindowRng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let big = seed % 3 == 0;
        let dir = tempfile::tempdir().unwrap();
        let env = Env::open_packed_hs(&dir.path().join("e"), &tables()).unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let n_acct = 3 + rng.below(6);
        let mut accts: Vec<u64> = (0..n_acct).collect();
        accts.sort_by_key(|a| h_addr(*a));
        let top = *accts.last().unwrap();
        // the highest account first, so later writes are non-append
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = (0..300)
            .map(|s| {
                (
                    make_key(&h_addr(top), &h_slot(top, s)),
                    window_val(&mut rng, big),
                )
            })
            .collect();
        rows.sort();
        {
            let wr = env.write().unwrap();
            wr.put_sorted_new(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
            wr.commit().unwrap();
        }
        apply_rows(&mut model, &rows);
        for step in 0..14 {
            let mut batch: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let k = 1 + rng.below(n_acct);
            for _ in 0..k {
                let a = rng.below(n_acct);
                let key = |s: u64| make_key(&h_addr(a), &h_slot(a, s));
                match rng.below(4) {
                    0 => {
                        let start = rng.below(900);
                        let len = 1 + rng.below(if step % 2 == 0 { 420 } else { 70 });
                        for s in start..start + len {
                            batch.push((key(s), window_val(&mut rng, big)));
                        }
                    }
                    1 => {
                        for _ in 0..(1 + rng.below(150)) {
                            let s = rng.below(1000);
                            batch.push((key(s), window_val(&mut rng, big)));
                        }
                    }
                    2 => {
                        let start = rng.below(300);
                        for s in (start..start + rng.below(500)).step_by(2) {
                            batch.push((key(s), window_val(&mut rng, big)));
                        }
                    }
                    _ => {
                        for _ in 0..(1 + rng.below(80)) {
                            let s = rng.below(1000);
                            batch.push((key(s), window_val(&mut rng, big)));
                            if rng.below(3) == 0 {
                                batch.push((key(s), window_val(&mut rng, big)));
                            }
                        }
                    }
                }
            }
            if batch.is_empty() {
                continue;
            }
            if rng.below(3) == 0 && !model.is_empty() {
                let ks: Vec<Vec<u8>> = model.keys().cloned().collect();
                let i = rng.below(ks.len() as u64) as usize;
                let j = rng.below(ks.len() as u64) as usize;
                let (lo, hi) = if i <= j { (i, j) } else { (j, i) };
                let from = if rng.below(2) == 0 {
                    ks[lo].clone()
                } else {
                    [ks[lo].as_slice(), &[0]].concat()
                };
                let to = if rng.below(2) == 0 {
                    ks[hi].clone()
                } else {
                    [ks[hi].as_slice(), &[0]].concat()
                };
                let wr = env.write().unwrap();
                wr.del_range(T::HashedStorages, &from, Some(&to)).unwrap();
                wr.commit().unwrap();
                model.retain(|kk, _| {
                    !(kk.as_slice() >= from.as_slice() && kk.as_slice() < to.as_slice())
                });
                assert_scan_matches(&env, &model, &format!("seed {seed} step {step} delete"));
            }
            {
                let wr = env.write().unwrap();
                wr.put_sorted_new(T::HashedStorages, batch.iter().map(|(k, v)| (k, v)))
                    .unwrap();
                wr.commit().unwrap();
            }
            apply_rows(&mut model, &batch);
            assert_scan_matches(&env, &model, &format!("seed {seed} step {step}"));
        }
    }
}

/// A non-append account run longer than one window carries the rows a later window can still
/// join instead of writing them early. With the tail carried, the stored rows of long runs
/// written below the table tail are fewer than the same content written by forward append;
/// without the carry-over the two layouts match.
#[test]
fn non_append_windows_carry_the_tail_and_pack_denser_than_forward_append() {
    for big in [false, true] {
        let len = 450u64;
        let dir = tempfile::tempdir().unwrap();
        let mut rng = WindowRng(len * 77 + big as u64 + 1);
        let fwd = Env::open_packed_hs(&dir.path().join("f"), &tables()).unwrap();
        let rev = Env::open_packed_hs(&dir.path().join("r"), &tables()).unwrap();
        let mut accts: Vec<u64> = (0..4).collect();
        accts.sort_by_key(|a| h_addr(*a));
        let all: Vec<Vec<(Vec<u8>, Vec<u8>)>> = accts
            .iter()
            .map(|a| {
                let mut v: Vec<_> = (0..len)
                    .map(|s| {
                        (
                            make_key(&h_addr(*a), &h_slot(*a, s)),
                            window_val(&mut rng, big),
                        )
                    })
                    .collect();
                v.sort();
                v
            })
            .collect();
        {
            let wr = fwd.write().unwrap();
            for rows in &all {
                let (_, app) = wr
                    .put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                    .unwrap();
                assert!(app);
            }
            wr.commit().unwrap();
        }
        let mut non_append = 0;
        {
            let wr = rev.write().unwrap();
            for rows in all.iter().rev() {
                let (_, app) = wr
                    .put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                    .unwrap();
                if !app {
                    non_append += 1;
                }
            }
            wr.commit().unwrap();
        }
        assert_eq!(non_append, 3, "big {big}");
        assert_eq!(logical_dump(&rev), logical_dump(&fwd), "big {big}: content");
        let rev_phys = rev.read().unwrap().entries(T::HashedStorages).unwrap();
        let fwd_phys = fwd.read().unwrap().entries(T::HashedStorages).unwrap();
        assert!(
            rev_phys < fwd_phys,
            "big {big}: carried tails pack long non-append runs denser than forward append: {rev_phys} vs {fwd_phys}"
        );
    }
}

/// A live block updates a few slots of a large packed contract below the table tail, so
/// `put_ordered` takes the non-append path. The merge must rewrite only the buckets that hold
/// the updated slots, not every bucket between the lowest and the highest updated slot.
#[test]
fn sparse_non_append_update_rewrites_only_touched_buckets() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::open_packed_hs(&dir.path().join("sparse"), &tables()).unwrap();
    let big = account_rows(1, 100_000);
    {
        let wr = env.write().unwrap();
        let (_, app) = wr
            .put_ordered(T::HashedStorages, big.iter().map(|(k, v)| (k, v)))
            .unwrap();
        assert!(app);
        wr.commit().unwrap();
    }
    // a row above the contract, so writes to the contract are below the table tail
    {
        let wr = env.write().unwrap();
        let k = make_key(&[0xffu8; 32], &[0xffu8; 32]);
        wr.put_ordered(T::HashedStorages, vec![(k, vec![1u8])])
            .unwrap();
        wr.commit().unwrap();
    }
    let before = logical_dump(&env);
    let phys = env.read().unwrap().entries(T::HashedStorages).unwrap();
    assert!(phys > 1_000, "the contract spans many buckets: {phys}");

    // two existing slots near both ends of the slot-hash range, and one new slot between them
    let ha = h_addr(1);
    let mut upd: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (big[3].0.clone(), vec![0x51; 8]),
        (big[big.len() - 3].0.clone(), vec![0x52; 8]),
        (make_key(&ha, &h_slot(1, 1_000_000)), vec![0x53; 8]),
    ];
    upd.sort();
    upd.dedup_by(|a, b| a.0 == b.0);
    assert_eq!(upd.len(), 3);
    env.hs_reset_merged_row_rewrites();
    {
        let wr = env.write().unwrap();
        let (_, app) = wr
            .put_ordered(T::HashedStorages, upd.iter().map(|(k, v)| (k, v)))
            .unwrap();
        assert!(!app, "the update is below the table tail");
        wr.commit().unwrap();
    }
    let rewritten = env.hs_merged_row_rewrites();
    assert!(
        rewritten <= 6,
        "a sparse update rewrote {rewritten} stored rows of a contract with {phys} rows"
    );

    let mut want: BTreeMap<Vec<u8>, Vec<u8>> = before.into_iter().collect();
    want.extend(upd.iter().cloned());
    let want: Vec<_> = want.into_iter().collect();
    assert_eq!(logical_dump(&env), want);
    assert_eq!(
        env.read().unwrap().hs_logical_entries().unwrap(),
        want.len()
    );
}

/// One step of the model test: rows put in key order (append or not), or a key range deleted.
#[derive(Debug, Clone)]
enum Step {
    Put { acct: u64, from: u64, n: u64 },
    Del { a: u16, b: u16 },
    DelAccount { acct: u64 },
}

fn step() -> impl proptest::strategy::Strategy<Value = Step> {
    use proptest::prelude::*;
    prop_oneof![
        (0u64..5, 0u64..300, 1u64..260).prop_map(|(acct, from, n)| Step::Put { acct, from, n }),
        (any::<u16>(), any::<u16>()).prop_map(|(a, b)| Step::Del { a, b }),
        (0u64..5).prop_map(|acct| Step::DelAccount { acct }),
    ]
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]
    /// Storage regression suite 3: any sequence of ordered puts (forward and non-append, spanning many
    /// buckets), key-range deletes and account deletes leaves the packed table equal to a
    /// `BTreeMap` of the same rows, in order, with the same logical count.
    #[test]
    fn packed_hashed_storages_match_a_btreemap_for_any_put_and_delete_sequence(
        steps in proptest::collection::vec(step(), 1..10),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::open_packed_hs(&dir.path().join("prop"), &tables()).unwrap();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for s in steps {
            match s {
                Step::Put { acct, from, n } => {
                    let ha = h_addr(acct);
                    let mut rows: Vec<_> = (from..from + n)
                        .map(|i| (make_key(&ha, &h_slot(acct, i)), slot_val(i)))
                        .collect();
                    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                    let wr = env.write().unwrap();
                    wr.put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v))).unwrap();
                    wr.commit().unwrap();
                    model.extend(rows);
                }
                Step::Del { a, b } => {
                    let keys: Vec<Vec<u8>> = model.keys().cloned().collect();
                    if keys.is_empty() {
                        continue;
                    }
                    let (i, j) = (usize::from(a) % keys.len(), usize::from(b) % keys.len());
                    let (from, to) = (keys[i.min(j)].clone(), keys[i.max(j)].clone());
                    let wr = env.write().unwrap();
                    wr.del_range(T::HashedStorages, &from, Some(&to)).unwrap();
                    wr.commit().unwrap();
                    model.retain(|k, _| k.as_slice() < from.as_slice() || k.as_slice() >= to.as_slice());
                }
                Step::DelAccount { acct } => {
                    let from = h_addr(acct).to_vec();
                    let to = mdbx::prefix_end(&from);
                    let wr = env.write().unwrap();
                    wr.del_range(T::HashedStorages, &from, to.as_deref()).unwrap();
                    wr.commit().unwrap();
                    model.retain(|k, _| !k.starts_with(&from));
                }
            }
            let want: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            proptest::prop_assert_eq!(logical_dump(&env), want.clone());
            proptest::prop_assert_eq!(env.read().unwrap().hs_logical_entries().unwrap(), want.len());
        }
    }
}
