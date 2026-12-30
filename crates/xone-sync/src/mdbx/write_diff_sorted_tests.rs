//! Compares the sorted writer with the previous map-based writer, byte for byte.
use super::*;

mod reference {
    use super::super::*;

    #[allow(
        clippy::too_many_arguments,
        reason = "one changeset row per call; a context struct would be a redesign"
    )]
    fn record_slot_cs(
        n: u64,
        archive: bool,
        index: bool,
        ha: &B256,
        hs: &B256,
        prior: Vec<u8>,
        storage_cs: &mut BTreeMap<[u8; slotcs::KEY_LEN], Vec<u8>>,
        storage_hist: &mut BTreeMap<[u8; 72], Vec<u8>>,
        storage_histidx: &mut Vec<[u8; 64]>,
        recorded: &mut std::collections::BTreeSet<(B256, B256)>,
    ) {
        if archive {
            if index {
                storage_histidx.push(hashed_skey(ha, hs));
            } else {
                storage_hist.insert(hist_skey(ha, hs, n), prior.clone());
            }
        }
        storage_cs.insert(slotcs::key(n, ha, hs), prior);
        recorded.insert((*ha, *hs));
    }

    pub(super) fn write_diff_keys(
        tx: &Wr,
        n: u64,
        d: &StateDiff,
        keys: &KeyHashes,
        roots: &BTreeMap<B256, B256>,
        archive: bool,
        keep: Preimages,
    ) -> R<ChangeSet> {
        let index = archive && histidx::published_tx(tx);
        let ha_of = |a: &Address| keys.address.get(a).copied().unwrap_or_else(|| keccak256(a));
        let hs_of = |s: &B256| keys.slot.get(s).copied().unwrap_or_else(|| keccak256(s));

        let mut account_cs = BTreeMap::<[u8; 40], Vec<u8>>::new();
        let mut account_hist = BTreeMap::<[u8; 40], Vec<u8>>::new();
        let mut account_histidx: Vec<[u8; 32]> = Vec::new();
        let mut storage_cs = BTreeMap::<[u8; slotcs::KEY_LEN], Vec<u8>>::new();
        let mut storage_hist = BTreeMap::<[u8; 72], Vec<u8>>::new();
        let mut storage_histidx: Vec<[u8; 64]> = Vec::new();
        let mut hashed_accounts_put = BTreeMap::<[u8; 32], Vec<u8>>::new();
        let mut hashed_accounts_del: Vec<[u8; 32]> = Vec::new();
        let mut hashed_storage_put = BTreeMap::<[u8; 64], Vec<u8>>::new();
        let mut hashed_storage_del: Vec<[u8; 64]> = Vec::new();
        let mut preimages = BTreeMap::<[u8; 32], Vec<u8>>::new();
        let mut slot_cs_recorded = std::collections::BTreeSet::<(B256, B256)>::new();

        let take_preimage = |hash: B256, pre: &[u8], out: &mut BTreeMap<[u8; 32], Vec<u8>>| {
            if keep == Preimages::Required && pre.len() != 20 {
                return;
            }
            out.insert(hash.0, pre.to_vec());
        };

        for (a, new) in &d.accounts {
            let ha = ha_of(a);
            let prior = match tx.get(T::HashedAccounts, ha.as_slice())? {
                None => vec![0],
                Some(r) => [&[1][..], &r].concat(),
            };
            if archive {
                if index {
                    account_histidx.push(ha.0);
                } else {
                    account_hist.insert(hist_key(&ha, n), prior.clone());
                }
            }
            account_cs.insert(cs_key(n, &ha), prior);
            if new.is_none() || d.wiped.contains(a) {
                // collect first, then delete after every prior is read: a recreate may put
                // a slot this wipe removed, and the storage loop still needs the old value
                tx.scan_prefix(T::HashedStorages, ha.as_slice(), SCAN_PAGE, |k, v| {
                    let hs = B256::from_slice(&k[32..]);
                    record_slot_cs(
                        n,
                        archive,
                        index,
                        &ha,
                        &hs,
                        enc_slot_value(U256::from_be_slice(v)),
                        &mut storage_cs,
                        &mut storage_hist,
                        &mut storage_histidx,
                        &mut slot_cs_recorded,
                    );
                    hashed_storage_del.push(k.try_into().map_err(|_| MdbxError::corrupted())?);
                    Ok(())
                })?;
            }
            if new.is_some() {
                take_preimage(ha, a.as_slice(), &mut preimages);
            }
        }
        for ((a, s), v) in &d.storage {
            if matches!(d.accounts.get(a), Some(None)) {
                continue;
            }
            let (ha, hs) = (ha_of(a), hs_of(s));
            let prior = tx
                .get(T::HashedStorages, &hashed_skey(&ha, &hs))?
                .unwrap_or_else(|| vec![0; 32]);
            if !d.wiped.contains(a) || !slot_cs_recorded.contains(&(ha, hs)) {
                record_slot_cs(
                    n,
                    archive,
                    index,
                    &ha,
                    &hs,
                    enc_slot_value(U256::from_be_slice(&prior)),
                    &mut storage_cs,
                    &mut storage_hist,
                    &mut storage_histidx,
                    &mut slot_cs_recorded,
                );
            }
            if v.is_zero() {
                hashed_storage_del.push(hashed_skey(&ha, &hs));
            } else {
                hashed_storage_put.insert(hashed_skey(&ha, &hs), enc_slot_value(*v));
                take_preimage(ha, a.as_slice(), &mut preimages);
                take_preimage(hs, s.as_slice(), &mut preimages);
            }
        }
        for (a, new) in &d.accounts {
            let ha = ha_of(a);
            match new {
                Some(x) => {
                    // the row keeps the trie's storage root, not the one the executor read
                    let rlp = match roots.get(&ha) {
                        Some(r) if *r != x.storage_root => xone_state::Account {
                            storage_root: *r,
                            ..x.clone()
                        }
                        .rlp(),
                        _ => x.rlp(),
                    };
                    hashed_accounts_put.insert(ha.0, rlp);
                }
                None => hashed_accounts_del.push(ha.0),
            }
        }
        // an account whose slots changed but that the diff does not list (an XDC system write)
        // gets its row rewritten with the new root, and a changeset row so an unwind restores it
        let listed: std::collections::BTreeSet<B256> = d.accounts.keys().map(ha_of).collect();
        for (ha, r) in roots {
            if listed.contains(ha) {
                continue;
            }
            let Some(row) = tx.get(T::HashedAccounts, ha.as_slice())? else {
                continue;
            };
            let Some(mut acc) = codec::dec_account(&row) else {
                continue;
            };
            if acc.storage_root == *r {
                continue;
            }
            let prior = [&[1][..], &row].concat();
            if archive {
                if index {
                    account_histidx.push(ha.0);
                } else {
                    account_hist.insert(hist_key(ha, n), prior.clone());
                }
            }
            account_cs.insert(cs_key(n, ha), prior);
            acc.storage_root = *r;
            hashed_accounts_put.insert(ha.0, acc.rlp());
        }

        tx.put_ordered(
            T::AccountChangeSets,
            account_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        )?;
        tx.put_ordered(
            slotcs::TABLE,
            storage_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        )?;
        if archive && !index {
            tx.put_ordered(
                T::AccountHistory,
                account_hist
                    .iter()
                    .map(|(k, v)| (k.as_slice(), v.as_slice())),
            )?;
            tx.put_ordered(
                T::StorageHistory,
                storage_hist
                    .iter()
                    .map(|(k, v)| (k.as_slice(), v.as_slice())),
            )?;
        }
        account_histidx.sort();
        for p in account_histidx {
            histidx::append_height(tx, T::AccountHistIdx, &p, n)?;
        }
        storage_histidx.sort();
        for p in storage_histidx {
            histidx::append_height(tx, T::StorageHistIdx, &p, n)?;
        }

        hashed_storage_del.sort();
        hashed_storage_del.dedup();
        for k in &hashed_storage_del {
            if !hashed_storage_put.contains_key(k) {
                tx.del(T::HashedStorages, k)?;
            }
        }
        tx.put_ordered(
            T::HashedStorages,
            hashed_storage_put
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice())),
        )?;
        hashed_accounts_del.sort();
        hashed_accounts_del.dedup();
        for k in &hashed_accounts_del {
            tx.del(T::HashedAccounts, k)?;
        }
        tx.put_ordered(
            T::HashedAccounts,
            hashed_accounts_put
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice())),
        )?;
        tx.put_ordered(
            T::Preimages,
            preimages.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        )?;
        // the changeset the rows above hold, from the staged rows: no second read of the priors
        changeset_rows(
            account_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
            storage_cs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        )
        .ok_or_else(MdbxError::corrupted)
    }
}

type Dump = Vec<(&'static str, Vec<(Vec<u8>, Vec<u8>)>)>;

fn dump(env: &Env) -> Dump {
    let rd = env.read().unwrap();
    T::ALL
        .iter()
        .map(|&t| (t.name(), rd.prefix(t, &[]).unwrap()))
        .collect()
}

fn addr(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn slot(i: u16) -> B256 {
    let mut b = [0u8; 32];
    b[30..].copy_from_slice(&i.to_be_bytes());
    B256::from(b)
}

fn acc(nonce: u64) -> Account {
    Account {
        nonce,
        ..Account::default()
    }
}

fn open(dir: &tempfile::TempDir, packed: bool) -> Env {
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let path = dir.path().join("chain.mdbx");
    if packed {
        Env::open_geometry_packed(&path, &names, false, Default::default(), Default::default())
            .unwrap()
    } else {
        Env::open_geometry_previous(&path, &names, false, Default::default(), Default::default())
            .unwrap()
    }
}

#[test]
fn sorted_diff_rows_keep_the_last_duplicate() {
    let mut empty = DiffRows::<1>::new();
    finish_diff_rows(&mut empty);
    assert!(empty.is_empty());

    let cases: Vec<Vec<u8>> = vec![
        vec![1],
        vec![1, 2, 3],
        vec![1, 1, 2, 2],
        vec![3, 2, 1],
        vec![2, 1, 2, 3, 1, 2],
        vec![4, 4, 4, 4],
    ];
    for keys in cases {
        let mut want = BTreeMap::new();
        let mut rows = DiffRows::<1>::new();
        for (i, k) in keys.into_iter().enumerate() {
            want.insert([k], vec![u8::try_from(i).unwrap()]);
            rows.push(([k], vec![u8::try_from(i).unwrap()]));
        }
        finish_diff_rows(&mut rows);
        assert_eq!(rows, want.into_iter().collect::<Vec<_>>());
    }
}

#[test]
fn sorted_diff_writer_matches_previous_rows_and_rewind() {
    for packed in [false, true] {
        for mode in 0..3 {
            for keep in [Preimages::All, Preimages::Required] {
                let archive = mode != 0;
                let new_dir = tempfile::tempdir().unwrap();
                let old_dir = tempfile::tempdir().unwrap();
                let new = open(&new_dir, packed);
                let old = open(&old_dir, packed);

                for env in [&new, &old] {
                    let tx = env.write().unwrap();
                    if mode == 2 {
                        histidx::mark_published(&tx).unwrap();
                    }
                    for a in 1..=6 {
                        put_account(&tx, &keccak256(addr(a)), &acc(u64::from(a)).rlp()).unwrap();
                        for s in 0..80 {
                            let value = if s % 2 == 0 {
                                enc_slot_value(U256::from(u64::from(s) + 1))
                            } else {
                                U256::from(u64::from(s) + 1).to_be_bytes::<32>().to_vec()
                            };
                            put_slot(&tx, &keccak256(addr(a)), &keccak256(slot(s)), &value)
                                .unwrap();
                        }
                    }
                    tx.commit().unwrap();
                }
                let initial = dump(&new);
                assert_eq!(initial, dump(&old));

                let mut blocks: Vec<(StateDiff, BTreeMap<B256, B256>, bool)> = Vec::new();
                blocks.push((StateDiff::default(), BTreeMap::new(), false));

                let mut d = StateDiff::default();
                d.accounts.insert(addr(1), None);
                d.accounts.insert(addr(2), Some(acc(20)));
                d.wiped.insert(addr(2));
                d.accounts.insert(addr(3), Some(acc(30)));
                d.accounts.insert(addr(8), None);
                d.accounts.insert(addr(9), Some(acc(90)));
                // Storage writes for a deleted account are ignored.
                d.storage.insert((addr(1), slot(0)), U256::from(5));
                // Recreated account: rewrite an old slot, add a new one, clear another.
                d.storage.insert((addr(2), slot(0)), U256::from(77));
                d.storage.insert((addr(2), slot(200)), U256::from(78));
                d.storage.insert((addr(2), slot(1)), U256::ZERO);
                d.storage.insert((addr(3), slot(3)), U256::ZERO);
                d.storage.insert((addr(3), slot(201)), U256::ZERO);
                d.storage.insert((addr(4), slot(4)), U256::from(44));
                let mut roots = BTreeMap::new();
                roots.insert(keccak256(addr(3)), B256::repeat_byte(3));
                roots.insert(keccak256(addr(4)), B256::repeat_byte(4));
                roots.insert(keccak256(addr(5)), acc(5).storage_root);
                roots.insert(keccak256(addr(10)), B256::repeat_byte(10));
                blocks.push((d, roots, false));

                // Recreate a deleted account and write only through unlisted roots.
                let mut d = StateDiff::default();
                d.accounts.insert(addr(1), Some(acc(11)));
                d.storage.insert((addr(1), slot(0)), U256::from(9));
                d.wiped.insert(addr(6));
                d.storage.insert((addr(6), slot(6)), U256::from(66));
                blocks.push((d, BTreeMap::new(), false));

                let mut roots = BTreeMap::new();
                roots.insert(keccak256(addr(6)), B256::repeat_byte(6));
                blocks.push((StateDiff::default(), roots, false));

                // Supplied hashes may repeat; the later entry in the original order wins.
                let mut d = StateDiff::default();
                d.accounts.insert(addr(3), Some(acc(31)));
                d.accounts.insert(addr(4), Some(acc(41)));
                d.wiped.insert(addr(4));
                d.storage.insert((addr(3), slot(10)), U256::from(1));
                d.storage.insert((addr(4), slot(10)), U256::from(2));
                d.storage.insert((addr(4), slot(11)), U256::from(3));
                d.storage.insert((addr(5), slot(10)), U256::ZERO);
                blocks.push((d, BTreeMap::new(), true));

                for (i, (d, roots, repeated)) in blocks.iter().enumerate() {
                    let n = u64::try_from(i).unwrap() + 1;
                    let mut keys = d.key_hashes();
                    if *repeated {
                        let shared = keccak256(addr(3));
                        keys.address.insert(addr(3), shared);
                        keys.address.insert(addr(4), shared);
                        let shared_slot = keccak256(slot(10));
                        keys.slot.insert(slot(11), shared_slot);
                    } else if i == 2 {
                        // Missing supplied hashes are computed by the writer.
                        keys.address.clear();
                        keys.slot.clear();
                    }
                    let tx = new.write().unwrap();
                    let got = write_diff_keys(&tx, n, d, &keys, roots, archive, keep).unwrap();
                    tx.commit().unwrap();
                    let tx = old.write().unwrap();
                    let want =
                        reference::write_diff_keys(&tx, n, d, &keys, roots, archive, keep).unwrap();
                    tx.commit().unwrap();
                    assert_eq!(got, want, "changeset of block {n}");
                    assert_eq!(dump(&new), dump(&old), "rows of block {n}");

                    if i == 0 {
                        assert_eq!(got, ChangeSet::default());
                        assert_eq!(dump(&new), initial);
                    }
                    if i == 1 {
                        let rd = new.read().unwrap();
                        let h1 = keccak256(addr(1));
                        let h2 = keccak256(addr(2));
                        let h9 = keccak256(addr(9));
                        assert_eq!(
                            rd.get(T::AccountChangeSets, &cs_key(n, &h9)).unwrap(),
                            Some(vec![0])
                        );
                        assert_eq!(
                            rd.get(T::AccountChangeSets, &cs_key(n, &h1)).unwrap(),
                            Some([&[1][..], &acc(1).rlp()].concat())
                        );
                        assert_eq!(
                            rd.get(slotcs::TABLE, &slotcs::key(n, &h2, &keccak256(slot(0))))
                                .unwrap(),
                            Some(vec![1])
                        );
                        assert_eq!(
                            rd.get(slotcs::TABLE, &slotcs::key(n, &h2, &keccak256(slot(200))))
                                .unwrap(),
                            Some(vec![0])
                        );
                        if archive && mode == 1 {
                            assert_eq!(
                                rd.get(T::StorageHistory, &hist_skey(&h2, &keccak256(slot(0)), n))
                                    .unwrap(),
                                Some(vec![1])
                            );
                        }
                    }
                }

                for n in (1..=u64::try_from(blocks.len()).unwrap()).rev() {
                    let tx = new.write().unwrap();
                    revert_block(&tx, n).unwrap();
                    tx.commit().unwrap();
                    let tx = old.write().unwrap();
                    revert_block(&tx, n).unwrap();
                    tx.commit().unwrap();
                    assert_eq!(dump(&new), dump(&old), "rewind of block {n}");
                }
                let rewound = dump(&new);
                for t in [T::HashedAccounts, T::HashedStorages] {
                    let rows = |d: &Dump| {
                        d.iter()
                            .find(|(name, _)| *name == t.name())
                            .unwrap()
                            .1
                            .clone()
                    };
                    let normalize = |v: Vec<(Vec<u8>, Vec<u8>)>| {
                        if t == T::HashedStorages {
                            v.into_iter()
                                .map(|(k, v)| {
                                    (k, U256::from_be_slice(&v).to_be_bytes::<32>().to_vec())
                                })
                                .collect::<Vec<_>>()
                        } else {
                            v
                        }
                    };
                    assert_eq!(normalize(rows(&rewound)), normalize(rows(&initial)));
                }
            }
        }
    }
}
