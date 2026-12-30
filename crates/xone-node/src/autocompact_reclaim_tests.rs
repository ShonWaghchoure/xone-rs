use super::*;
use std::os::unix::fs::MetadataExt;
use xone_db::mdbx::{Env, Geometry, ReadAhead, T};

fn names() -> Vec<&'static str> {
    T::ALL.iter().map(|t| t.name()).collect()
}

fn fill(store: &Path, ps: usize) {
    let db = store.join("chain.mdbx");
    let g = Geometry {
        max_size: xone_db::mdbx::DEFAULT_MAX_SIZE,
        growth_step: 1 << 20,
        page_size: Some(ps),
    };
    let env = Env::open_geometry_packed(&db, &names(), true, g, ReadAhead::Auto).unwrap();
    let w = env.write().unwrap();
    for i in 0..2048u32 {
        w.put(T::SegIdx, &i.to_be_bytes(), &vec![(i % 200) as u8; 8192])
            .unwrap();
    }
    for a in 0..8u8 {
        for slot in 0..4u8 {
            let mut k = [a; 64];
            k[32] = slot;
            w.put(T::HashedStorages, &k, &[a + slot + 1; 32]).unwrap();
        }
    }
    w.commit().unwrap();
    let w = env.write().unwrap();
    for i in 0..1536u32 {
        w.del(T::SegIdx, &i.to_be_bytes()).unwrap();
    }
    w.commit().unwrap();
    env.sync().unwrap();
}

fn check(store: &Path) {
    let db = store.join("chain.mdbx");
    let env = Env::open_read_only(&db).unwrap();
    let rd = env.read().unwrap();
    for i in 0..2048u32 {
        let got = rd.get(T::SegIdx, &i.to_be_bytes()).unwrap();
        if i < 1536 {
            assert_eq!(got, None);
        } else {
            assert_eq!(got, Some(vec![(i % 200) as u8; 8192]));
        }
    }
    for a in 0..8u8 {
        for slot in 0..4u8 {
            let mut k = [a; 64];
            k[32] = slot;
            assert_eq!(
                rd.get(T::HashedStorages, &k).unwrap(),
                Some(vec![a + slot + 1; 32])
            );
        }
    }
}

#[test]
fn stop_and_deferred_start_reclaim_the_same_file_in_place() {
    for ps in [4096, 16384] {
        for stop in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let store = dir.path();
            fill(store, ps);
            let data = store.join("chain.mdbx/mdbx.dat");
            build_slot_filter(store, 1).unwrap();
            let before = std::fs::metadata(&data).unwrap();
            note_work(store).unwrap();
            assert!(maybe_at_start_after_snap(store, true, 86400, true)
                .unwrap()
                .is_none());
            assert!(has_work(store));
            assert_eq!(std::fs::metadata(&data).unwrap().len(), before.len());

            // A leftover directory from an older copy does not affect the in-place pass.
            let leftover = store.join("chain.mdbx.compact");
            std::fs::write(&leftover, b"older partial copy").unwrap();
            let msg = if stop {
                maybe_at_stop(store, true, 86400)
            } else {
                maybe_at_start(store, true, 86400).unwrap()
            }
            .unwrap();
            assert!(msg.contains("reclaimed in place"), "{msg}");
            let after = std::fs::metadata(&data).unwrap();
            assert_eq!(before.ino(), after.ino());
            assert!(after.len() < before.len(), "{msg}");
            assert!(!has_work(store));
            assert!(last_compact_secs(store).is_some());
            assert!(leftover.exists());
            check(store);

            let env = Env::open_read_only(&store.join("chain.mdbx")).unwrap();
            let filter = xone_db::slotfilter::SlotFilter::file_stamp(
                &store.join(xone_db::slotfilter::FILE_NAME),
            )
            .unwrap();
            assert_eq!(filter.txnid, env.last_txn_id().unwrap());
            assert_eq!(env.page_size().unwrap(), ps);
        }
    }
}

#[test]
fn automatic_reclamation_never_falls_back_to_a_full_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path();
    fill(store, 4096);
    let db = store.join("chain.mdbx");
    note_work(store).unwrap();
    let marker = db.join("reclaim-geometry");
    std::fs::write(&marker, b"invalid").unwrap();
    let msg = maybe_at_stop(store, true, 1).unwrap();
    assert!(
        msg.contains("automatic compaction at stop skipped"),
        "{msg}"
    );
    assert!(has_work(store));
    assert!(last_compact_secs(store).is_none());
    assert!(!store.join("chain.mdbx.compact").exists());
    assert!(!store.join("chain.mdbx.old").exists());
    check(store);
    std::fs::remove_file(marker).unwrap();

    // The older interrupted full-copy swap is recovered before the in-place pass.
    std::fs::rename(&db, store.join("chain.mdbx.old")).unwrap();
    let ino = std::fs::metadata(store.join("chain.mdbx.old/mdbx.dat"))
        .unwrap()
        .ino();
    let msg = maybe_at_start(store, true, 1).unwrap().unwrap();
    assert!(msg.contains("reclaimed in place"), "{msg}");
    assert_eq!(std::fs::metadata(db.join("mdbx.dat")).unwrap().ino(), ino);
    check(store);

    // The manual operation still writes a compacted replacement.
    run(store, false).unwrap();
    assert_ne!(std::fs::metadata(db.join("mdbx.dat")).unwrap().ino(), ino);
    check(store);
}

/// Page size, lower size, growth step, shrink threshold and maximum size stored in the
/// database metadata.
fn stored_geometry(data: &Path) -> (usize, usize, usize, usize, usize) {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(data).unwrap();
    let mut head = [0u8; 128];
    f.read_exact_at(&mut head, 0).unwrap();
    let ps = u32::from_le_bytes(head[64..68].try_into().unwrap()) as usize;
    let pv = |v: u16| -> usize {
        let v = v as usize;
        if (v & 0x8001) != 0x8001 {
            v
        } else if v == 65535 {
            65536
        } else {
            32768 + ((((v >> 1) & 2047) + 1) << (((v >> 12) & 7) + 8))
        }
    };
    let mut best: Option<(u64, [u8; 184])> = None;
    for i in 0..3u64 {
        let mut m = [0u8; 184];
        f.read_exact_at(&mut m, i * ps as u64 + 20).unwrap();
        let a = u64::from_le_bytes(m[8..16].try_into().unwrap());
        let b = u64::from_le_bytes(m[176..184].try_into().unwrap());
        if a == b && best.is_none_or(|(t, _)| t < a) {
            best = Some((a, m));
        }
    }
    let m = best.unwrap().1;
    let grow = pv(u16::from_le_bytes(m[20..22].try_into().unwrap())) * ps;
    let shrink = pv(u16::from_le_bytes(m[22..24].try_into().unwrap())) * ps;
    let lower = u32::from_le_bytes(m[24..28].try_into().unwrap()) as usize * ps;
    let upper = u32::from_le_bytes(m[28..32].try_into().unwrap()) as usize * ps;
    (ps, lower, grow, shrink, upper)
}

/// Writes the record an interrupted in-place reclamation leaves, holding the current geometry.
fn leave_reclaim_geometry(db: &Path, data: &Path) {
    let (ps, lower, grow, shrink, upper) = stored_geometry(data);
    let mut b = b"XONERCL1".to_vec();
    for v in [ps, lower, upper, grow, shrink] {
        b.extend_from_slice(&(v as u64).to_le_bytes());
    }
    std::fs::write(db.join("reclaim-geometry"), b).unwrap();
}

#[test]
fn in_place_reclamation_keeps_the_geometry_when_a_slot_filter_is_refreshed() {
    for ps in [4096, 16384] {
        for stop in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let store = dir.path();
            fill(store, ps);
            let data = store.join("chain.mdbx/mdbx.dat");
            build_slot_filter(store, 1).unwrap();
            // Building the filter opens the database with the default geometry; put the
            // 1 MiB growth step back so that a later change of geometry is visible.
            let names = names();
            drop(
                Env::open_geometry_packed(
                    &store.join("chain.mdbx"),
                    &names,
                    true,
                    Geometry {
                        max_size: xone_db::mdbx::DEFAULT_MAX_SIZE,
                        growth_step: 1 << 20,
                        page_size: Some(ps),
                    },
                    ReadAhead::Auto,
                )
                .unwrap(),
            );
            let geometry = stored_geometry(&data);
            assert_eq!(geometry.2, 1 << 20, "page size {ps}: {geometry:?}");
            note_work(store).unwrap();
            let msg = if stop {
                maybe_at_stop(store, true, 86400)
            } else {
                maybe_at_start(store, true, 86400).unwrap()
            }
            .unwrap();
            assert!(msg.contains("reclaimed in place"), "{msg}");
            assert_eq!(stored_geometry(&data), geometry, "page size {ps}");
            assert!(!store.join("chain.mdbx/reclaim-geometry").exists());
            let env = Env::open_read_only(&store.join("chain.mdbx")).unwrap();
            let filter = xone_db::slotfilter::SlotFilter::file_stamp(
                &store.join(xone_db::slotfilter::FILE_NAME),
            )
            .unwrap();
            assert_eq!(filter.txnid, env.last_txn_id().unwrap());
            drop(env);
            check(store);
        }
    }
}

#[test]
fn a_start_does_not_repair_while_another_process_holds_the_datadir() {
    for enabled in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path();
        fill(store, 4096);
        let db = store.join("chain.mdbx");
        let data = db.join("mdbx.dat");
        leave_reclaim_geometry(&db, &data);
        let marker = std::fs::read(db.join("reclaim-geometry")).unwrap();
        let geometry = stored_geometry(&data);

        let held = xone_db::segments::OsDir::open(store).unwrap();
        let r = maybe_at_start(store, enabled, 1);
        assert!(r.is_err(), "enabled {enabled}: {r:?}");
        assert_eq!(
            std::fs::read(db.join("reclaim-geometry")).unwrap(),
            marker,
            "enabled {enabled}: the saved geometry record was changed"
        );
        assert_eq!(stored_geometry(&data), geometry);
        drop(held);

        // Once the datadir is free, the next start restores and removes the record.
        let m = maybe_at_start(store, false, 1).unwrap().unwrap();
        assert!(m.contains("restored database geometry"), "{m}");
        assert!(!db.join("reclaim-geometry").exists());
        assert_eq!(stored_geometry(&data), geometry);
        check(store);
    }
}

#[test]
fn a_start_without_pending_repair_leaves_a_missing_database_untouched() {
    fn entries(p: &Path) -> Vec<std::ffi::OsString> {
        let mut v: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        v.sort();
        v
    }
    for enabled in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("absent");
        assert!(!repair_pending(&absent));
        assert_eq!(maybe_at_start(&absent, enabled, 86400).unwrap(), None);
        assert!(!absent.exists(), "enabled {enabled}");

        let store = dir.path().join("fresh");
        std::fs::create_dir(&store).unwrap();
        assert!(!repair_pending(&store));
        assert_eq!(maybe_at_start(&store, enabled, 86400).unwrap(), None);
        assert!(entries(&store).is_empty(), "enabled {enabled}");

        // Each leftover of an interrupted swap makes a missing database pending.
        for leftover in [
            SWAP_MARKER,
            DISCARD_OLD,
            "chain.mdbx.compact",
            "chain.mdbx.old",
        ] {
            let d = tempfile::tempdir().unwrap();
            if leftover.starts_with("chain.mdbx") {
                std::fs::create_dir(d.path().join(leftover)).unwrap();
            } else {
                std::fs::write(d.path().join(leftover), b"").unwrap();
            }
            assert!(repair_pending(d.path()), "{leftover}");
        }
    }
}

#[test]
fn a_start_recovers_a_missing_database_from_interrupted_swap_leftovers() {
    let mk = |d: &Path, name: &str, tag: &str| {
        std::fs::create_dir_all(d.join(name)).unwrap();
        std::fs::write(d.join(name).join("data"), tag).unwrap();
    };
    for case in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let expected = match case {
            // The compacted copy is complete and takes the place of the missing database.
            0 => {
                mk(d, "chain.mdbx.compact", "new");
                mk(d, "chain.mdbx.old", "old");
                std::fs::write(d.join(SWAP_MARKER), b"").unwrap();
                Some("new")
            }
            // Without a swap marker the previous database goes back.
            1 => {
                mk(d, "chain.mdbx.compact", "partial");
                mk(d, "chain.mdbx.old", "old");
                Some("old")
            }
            // A compacted copy alone is never installed.
            _ => {
                mk(d, "chain.mdbx.compact", "partial");
                None
            }
        };
        let r = maybe_at_start(d, false, 86400).unwrap();
        assert_eq!(r.is_some(), expected.is_some(), "case {case}: {r:?}");
        match expected {
            Some(tag) => assert_eq!(
                std::fs::read_to_string(d.join("chain.mdbx/data")).unwrap(),
                tag,
                "case {case}"
            ),
            None => {
                assert!(!d.join("chain.mdbx").exists());
                assert!(d.join("chain.mdbx.compact").exists());
            }
        }
    }
}

#[test]
fn a_start_that_saw_no_pending_repair_does_not_repair_later_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path();
    std::fs::create_dir(store.join("chain.mdbx.old")).unwrap();
    std::fs::write(store.join("chain.mdbx.old/data"), b"old").unwrap();

    // The initial check found nothing; another process changed the datadir afterwards.
    let held = xone_db::segments::OsDir::open(store).unwrap();
    assert_eq!(repair_at_start(store, false).unwrap(), None);
    assert!(!store.join("chain.mdbx").exists());
    assert!(store.join("chain.mdbx.old/data").exists());

    // Pending repair refuses to run without the datadir lock.
    assert!(repair_at_start(store, true).is_err());
    assert!(!store.join("chain.mdbx").exists());
    assert!(store.join("chain.mdbx.old/data").exists());
    drop(held);

    // Another start already repaired it before this one took the lock.
    std::fs::rename(store.join("chain.mdbx.old"), store.join("chain.mdbx")).unwrap();
    assert_eq!(repair_at_start(store, true).unwrap(), None);

    // The next start recovers what is still pending and releases the lock.
    std::fs::rename(store.join("chain.mdbx"), store.join("chain.mdbx.old")).unwrap();
    let m = maybe_at_start(store, false, 86400).unwrap().unwrap();
    assert!(m.contains("restored the previous database"), "{m}");
    assert_eq!(
        std::fs::read(store.join("chain.mdbx/data")).unwrap(),
        b"old"
    );
    drop(xone_db::segments::OsDir::open(store).unwrap());
}
