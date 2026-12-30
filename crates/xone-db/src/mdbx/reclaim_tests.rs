use super::*;

pub(super) fn crash_point(phase: &str, commits: usize) {
    let Ok(spec) = std::env::var("XONE_TEST_RECLAIM_CRASH") else {
        return;
    };
    let Some((want, n)) = spec.split_once(':') else {
        return;
    };
    let hit = if want == phase {
        match phase {
            "saved" | "temporary" | "before-commit" | "restored" => true,
            _ => n.parse::<usize>().is_ok_and(|n| commits >= n),
        }
    } else {
        false
    };
    if hit {
        crash_kill();
    }
}

fn crash_kill() -> ! {
    let status = std::process::Command::new("kill")
        .args(["-KILL", &std::process::id().to_string()])
        .status();
    let _ = status;
    std::process::abort();
}

type Rows = Vec<(String, Vec<u8>, Vec<u8>)>;

fn snapshot(db: &Path) -> Rows {
    let f = File::open(db.join("mdbx.dat")).unwrap();
    let s = scan_file(&f, None).unwrap();
    let tables = s.l.tables.clone();
    drop(s);
    drop(f);
    let env = Db::open_with_options(
        db,
        DatabaseOptions {
            max_tables: Some(64),
            mode: Mode::ReadOnly,
            ..Default::default()
        },
    )
    .unwrap();
    let tx = env.begin_ro_txn().unwrap();
    let mut out = Vec::new();
    {
        let main = tx.open_table(None).unwrap();
        let mut c = tx.cursor(&main).unwrap();
        for row in c.iter_start::<Vec<u8>, Vec<u8>>() {
            let (k, v) = row.unwrap();
            if let Ok(name) = std::str::from_utf8(&k) {
                if tables.iter().any(|(n, _)| n == name) {
                    // A table descriptor records physical pages; its kind must not change.
                    out.push((String::new(), k.clone(), v[..2].to_vec()));
                    continue;
                }
            }
            out.push((String::new(), k, v));
        }
    }
    for (name, _) in &tables {
        let t = tx.open_table(Some(name)).unwrap();
        let mut c = tx.cursor(&t).unwrap();
        for row in c.iter_start::<Vec<u8>, Vec<u8>>() {
            let (k, v) = row.unwrap();
            out.push((name.clone(), k, v));
        }
    }
    out
}

fn geometry(ps: usize, growth: usize) -> super::super::Geometry {
    super::super::Geometry {
        max_size: super::super::DEFAULT_MAX_SIZE,
        growth_step: growth,
        page_size: Some(ps),
    }
}

/// A fragmented database with packed storage, duplicates and a large value at the end.
fn generate(db: &Path, ps: usize, growth: usize, mib: usize) {
    use super::super::{Env, ReadAhead, T};
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    {
        let env =
            Env::open_geometry_packed(db, &names, true, geometry(ps, growth), ReadAhead::Auto)
                .unwrap();
        let w = env.write().unwrap();
        for a in 0..4u8 {
            for slot in 0..8u8 {
                let mut k = [a; 64];
                k[32..].fill(slot);
                w.put(T::HashedStorages, &k, &[slot + 1; 32]).unwrap();
            }
        }
        w.commit().unwrap();
    }
    let g = read_meta(db).unwrap();
    let env = open(db, g, false).unwrap();
    let count = (mib << 20) / ps;
    {
        let tx = env.begin_rw_txn().unwrap();
        let large = tx
            .create_table(Some("TLarge"), TableFlags::empty())
            .unwrap();
        let rows = tx.create_table(Some("TRows"), TableFlags::empty()).unwrap();
        let dups = tx
            .create_table(Some("TDups"), TableFlags::DUP_SORT)
            .unwrap();
        let fixed = tx
            .create_table(Some("TFixed"), TableFlags::DUP_SORT | TableFlags::DUP_FIXED)
            .unwrap();
        for i in 0..count {
            let k = (i as u64).to_be_bytes();
            tx.put(
                &large,
                k,
                vec![(i % 251) as u8; ps - 64],
                WriteFlags::UPSERT,
            )
            .unwrap();
            if i % 32 == 0 {
                tx.put(&rows, k, [7u8; 100], WriteFlags::UPSERT).unwrap();
                let mut d = vec![(i % 255) as u8; 20];
                d.extend_from_slice(&k);
                tx.put(&dups, b"dup", d, WriteFlags::UPSERT).unwrap();
                tx.put(&fixed, b"fixed", k, WriteFlags::UPSERT).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    {
        let tx = env.begin_rw_txn().unwrap();
        let large = tx.open_table(Some("TLarge")).unwrap();
        for i in 0..count {
            if i % 3 != 0 {
                tx.del(&large, (i as u64).to_be_bytes(), None).unwrap();
            }
        }
        // Two thirds of the early part is freed, leaving mostly fragmented holes.
        tx.commit().unwrap();
    }
    {
        let tx = env.begin_rw_txn().unwrap();
        let large = tx.open_table(Some("TLarge")).unwrap();
        let rows = tx.open_table(Some("TRows")).unwrap();
        let dups = tx.open_table(Some("TDups")).unwrap();
        for i in 0..(mib << 20) / ps / 2 {
            let k = ((count + i) as u64).to_be_bytes();
            tx.put(&rows, k, vec![9u8; ps / 2 - 100], WriteFlags::UPSERT)
                .unwrap();
        }
        tx.put(&dups, b"dup", b"tail duplicate", WriteFlags::UPSERT)
            .unwrap();
        tx.put(
            &large,
            b"zzzz-large",
            vec![42u8; ps * 23],
            WriteFlags::UPSERT,
        )
        .unwrap();
        let hs = tx.open_table(Some("HashedStorages")).unwrap();
        for i in 0..64u16 {
            let mut k = [200u8; 34];
            k[32..].copy_from_slice(&i.to_be_bytes());
            tx.put(&hs, k, vec![5u8; 1900], WriteFlags::UPSERT).unwrap();
        }
        tx.commit().unwrap();
    }
    env.sync(true).unwrap();
}

fn small(dir: &tempfile::TempDir, ps: usize) -> PathBuf {
    let db = dir.path().join("chain.mdbx");
    generate(&db, ps, 1 << 20, 12);
    db
}

fn geometry_of(db: &Path) -> Meta {
    read_meta(db).unwrap()
}

fn check_complete(db: &Path, ps: usize, original: Meta, rows: &Rows) {
    let r = reclaim(db).unwrap_or_else(|e| panic!("{e}"));
    assert!(r.complete, "{r:?}");
    assert!(r.after <= r.before, "{r:?}");
    assert!(!reclaim_pending(db));
    let now = geometry_of(db);
    assert_eq!(now.ps, ps);
    assert!(same_geometry(now, original), "{now:?} != {original:?}");
    assert!(snapshot(db) == *rows, "stored rows changed");
}

#[test]
fn reclamation_shrinks_4k_and_16k_databases_and_keeps_every_stored_byte() {
    for ps in [4096, 16384] {
        let dir = tempfile::tempdir().unwrap();
        let db = small(&dir, ps);
        let rows = snapshot(&db);
        let g = geometry_of(&db);
        let before = file_len(&db).unwrap();
        check_complete(&db, ps, g, &rows);
        let after = file_len(&db).unwrap();
        assert!(after < before, "page size {ps}: {before} -> {after}");
        // A second run changes nothing.
        let again = reclaim(&db).unwrap();
        assert!(again.complete, "{again:?}");
        assert_eq!(again.commits, 0);
        assert!(snapshot(&db) == rows);
    }
}

#[test]
fn reclamation_keeps_default_geometry_with_4k_and_16k_pages() {
    for ps in [4096, 16384] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("chain.mdbx");
        generate(&db, ps, super::super::DEFAULT_GROWTH_STEP, 70);
        let rows = snapshot(&db);
        let g = geometry_of(&db);
        assert_eq!(g.grow, 64 << 20);
        assert_eq!(g.shrink, 128 << 20);
        assert_eq!(g.upper, 1 << 40);
        let before = file_len(&db).unwrap();
        check_complete(&db, ps, g, &rows);
        let after = file_len(&db).unwrap();
        assert!(after < before, "page size {ps}: {before} -> {after}");
    }
}

#[test]
fn a_limited_reclamation_keeps_the_database_valid_and_can_resume() {
    for ps in [4096, 16384] {
        let dir = tempfile::tempdir().unwrap();
        let db = small(&dir, ps);
        let rows = snapshot(&db);
        let g = geometry_of(&db);
        let r = reclaim_with(
            &db,
            ReclaimLimits {
                commits: 1,
                ..ReclaimLimits::default()
            },
        );
        // One transaction may already finish a small database; content must survive either way.
        let r = r.unwrap();
        assert!(r.commits >= 1);
        assert!(snapshot(&db) == rows);
        assert!(same_geometry(geometry_of(&db), g));
        assert!(!reclaim_pending(&db));

        let dir2 = tempfile::tempdir().unwrap();
        let db2 = small(&dir2, ps);
        let rows2 = snapshot(&db2);
        let zero = reclaim_with(
            &db2,
            ReclaimLimits {
                write_bytes: Some(0),
                ..ReclaimLimits::default()
            },
        )
        .unwrap();
        assert!(!zero.complete);
        assert_eq!(zero.stopped.as_deref(), Some("write limit reached"));
        assert_eq!(zero.commits, 0);
        assert!(snapshot(&db2) == rows2);
        assert!(same_geometry(geometry_of(&db2), g));
        assert!(!reclaim_pending(&db2));
        check_complete(&db2, ps, g, &rows2);
    }
}

#[test]
fn an_unreadable_layout_is_left_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("chain.mdbx");
    assert!(reclaim(&db).is_err());
    assert!(!db.exists());
    fs::create_dir(&db).unwrap();
    fs::write(db.join("mdbx.dat"), vec![0u8; 3 * 4096]).unwrap();
    assert!(reclaim(&db).is_err());
    assert!(!reclaim_pending(&db));
    assert_eq!(fs::read(db.join("mdbx.dat")).unwrap(), vec![0u8; 3 * 4096]);
}

/// Child process of the crash tests. Does nothing in an ordinary test run.
#[test]
fn reclaim_crash_child() {
    let Some(db) = std::env::var_os("XONE_TEST_RECLAIM_DB") else {
        return;
    };
    let _ = reclaim(Path::new(&db));
    std::process::exit(0);
}

fn kill_during(db: &Path, spec: &str) {
    use std::os::unix::process::ExitStatusExt;
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "mdbx::reclaim::tests::reclaim_crash_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("XONE_TEST_RECLAIM_DB", db)
        .env("XONE_TEST_RECLAIM_CRASH", spec)
        .output()
        .unwrap();
    assert_eq!(
        out.status.signal(),
        Some(9),
        "{spec}: {}\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn killed_reclamation_restores_geometry_and_resumes_with_4k_and_16k_pages() {
    for ps in [4096, 16384] {
        let dir = tempfile::tempdir().unwrap();
        let template = small(&dir, ps);
        let rows = snapshot(&template);
        let g = geometry_of(&template);
        for (i, spec) in [
            "saved:0",
            "temporary:0",
            "before-commit:0",
            "relocate:1",
            "relocate:2",
            "shrunk:0",
            "restored:0",
        ]
        .iter()
        .enumerate()
        {
            let db = dir.path().join(format!("case-{i}"));
            fs::create_dir(&db).unwrap();
            fs::copy(template.join("mdbx.dat"), db.join("mdbx.dat")).unwrap();
            kill_during(&db, spec);
            assert!(reclaim_pending(&db), "{spec}");
            assert!(snapshot(&db) == rows, "{spec}: stored rows changed");
            let mut expected = g;
            if i % 2 == 0 {
                let reopen = |path: &Path| {
                    let env = super::super::Env::open_geometry(path, &[], true, {
                        let mut gg = geometry(ps, g.grow);
                        gg.page_size = None;
                        gg
                    });
                    drop(env.unwrap());
                };
                // An ordinary writable open sets some geometry values itself. Compare with the
                // same open of an uninterrupted copy of the database.
                let control = dir.path().join(format!("control-{i}"));
                fs::create_dir(&control).unwrap();
                fs::copy(template.join("mdbx.dat"), control.join("mdbx.dat")).unwrap();
                reopen(&control);
                expected = geometry_of(&control);
                assert!(same_geometry(
                    Meta {
                        lower: g.lower,
                        ..expected
                    },
                    g
                ));
                reopen(&db);
            } else {
                assert!(recover_reclaim_geometry(&db).unwrap());
            }
            assert!(!reclaim_pending(&db), "{spec}");
            assert!(
                same_geometry(geometry_of(&db), expected),
                "{spec}: {:?} != {:?}",
                geometry_of(&db),
                expected
            );
            assert!(snapshot(&db) == rows, "{spec}: recovery changed rows");
            check_complete(&db, ps, expected, &rows);
        }
    }
}

#[test]
fn overflow_rows_and_free_list_pages_leave_the_end_of_the_file() {
    for ps in [4096, 16384] {
        for growth in [1 << 20, super::super::DEFAULT_GROWTH_STEP] {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("chain.mdbx");
            use super::super::{Env, ReadAhead, T};
            let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
            {
                let env = Env::open_geometry_packed(
                    &db,
                    &names,
                    true,
                    geometry(ps, growth),
                    ReadAhead::Auto,
                )
                .unwrap();
                let w = env.write().unwrap();
                for i in 0..2048u32 {
                    w.put(T::SegIdx, &i.to_be_bytes(), &vec![(i % 200) as u8; 8192])
                        .unwrap();
                }
                w.commit().unwrap();
                let w = env.write().unwrap();
                for i in 0..1536u32 {
                    w.del(T::SegIdx, &i.to_be_bytes()).unwrap();
                }
                w.commit().unwrap();
                env.sync().unwrap();
            }
            let rows = snapshot(&db);
            let g = geometry_of(&db);
            let before = file_len(&db).unwrap();
            let r = reclaim(&db).unwrap();
            assert!(r.complete, "page size {ps}, growth {growth}: {r:?}");
            assert!(file_len(&db).unwrap() < before);
            assert!(same_geometry(geometry_of(&db), g));
            assert!(snapshot(&db) == rows);
        }
    }
}

#[test]
fn sparse_storage_leaves_are_combined_below_the_default_growth_step() {
    // Four KiB is the default page size; sixteen KiB checks the same path with larger pages.
    for ps in [4096usize, 16384] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("chain.mdbx");
        use super::super::{Env, ReadAhead, T};
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let _env = Env::open_geometry_packed(
                &db,
                &names,
                true,
                geometry(ps, super::super::DEFAULT_GROWTH_STEP),
                ReadAhead::Auto,
            )
            .unwrap();
        }
        let g = read_meta(&db).unwrap();
        let key = |i: u32| {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_be_bytes());
            k
        };
        {
            let env = open(&db, g, false).unwrap();
            let count = ((80usize << 20) / (ps / 2)) as u32;
            {
                let tx = env.begin_rw_txn().unwrap();
                let hs = tx.open_table(Some("HashedStorages")).unwrap();
                tx.create_table(Some("SparseStorageRows"), TableFlags::empty())
                    .unwrap();
                for i in 0..count {
                    tx.put(
                        &hs,
                        key(i),
                        vec![(i % 251) as u8; ps / 2 - 148],
                        WriteFlags::APPEND,
                    )
                    .unwrap();
                }
                tx.commit().unwrap();
            }
            {
                let tx = env.begin_rw_txn().unwrap();
                let hs = tx.open_table(Some("HashedStorages")).unwrap();
                for i in 0..count {
                    if i % 3 != 0 {
                        assert!(tx.del(&hs, key(i), None).unwrap());
                    }
                }
                tx.commit().unwrap();
            }
            {
                let tx = env.begin_rw_txn().unwrap();
                let tail = tx.open_table(Some("SparseStorageRows")).unwrap();
                for i in 0..12u32 {
                    tx.put(
                        &tail,
                        i.to_be_bytes(),
                        vec![i as u8; ps * (2 + i as usize % 8)],
                        WriteFlags::UPSERT,
                    )
                    .unwrap();
                }
                tx.commit().unwrap();
            }
            env.sync(true).unwrap();
        }
        let inventory = |db: &Path| {
            let f = File::open(db.join("mdbx.dat")).unwrap();
            let s = scan_file(&f, None).unwrap();
            (s.l.live(), s.sparse_groups("HashedStorages").unwrap().len())
        };
        let (live_before, groups) = inventory(&db);
        assert!(groups > 0, "page size {ps}: no sparse storage leaves");
        let rows = snapshot(&db);
        let before = file_len(&db).unwrap();
        let r = reclaim(&db).unwrap();
        assert!(snapshot(&db) == rows, "stored rows changed");
        assert!(same_geometry(geometry_of(&db), g));
        assert!(!reclaim_pending(&db));
        let (live_after, _) = inventory(&db);
        assert!(
            live_after < live_before,
            "page size {ps}: live pages {live_before} -> {live_after}"
        );
        assert!(r.after < before, "{r:?}");
        assert!(r.complete, "{r:?}");
        let again = reclaim(&db).unwrap();
        assert!(again.complete, "{again:?}");
        assert!(snapshot(&db) == rows);
        let after = file_len(&db).unwrap();
        assert!(
            after <= ((inventory(&db).0 * ps + (24 << 20)) as u64),
            "page size {ps}: file {after}"
        );
        assert!(!dir.path().join("chain.mdbx.compact").exists());
    }
}

/// Largest length of `mdbx.dat` seen while `f` runs, sampled from another thread.
fn peak_while<T>(db: &Path, f: impl FnOnce() -> T) -> (T, u64) {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let data = db.join("mdbx.dat");
    let stop = AtomicBool::new(false);
    let peak = AtomicU64::new(fs::metadata(&data).unwrap().len());
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                if let Ok(m) = fs::metadata(&data) {
                    peak.fetch_max(m.len(), Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        });
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _guard = Stop(&stop);
        let out = f();
        drop(_guard);
        (out, peak.load(Ordering::Relaxed))
    })
}

#[test]
fn temporary_rows_never_grow_the_file_past_its_length_before_the_pass() {
    for ps in [4096, 16384] {
        let dir = tempfile::tempdir().unwrap();
        let db = small(&dir, ps);
        let rows = snapshot(&db);
        let before = file_len(&db).unwrap();
        let (r, peak) = peak_while(&db, || reclaim(&db).unwrap());
        assert!(r.complete, "page size {ps}: {r:?}");
        assert!(r.after < before, "page size {ps}: {r:?}");
        // Copy-on-write commits extend the file by part of a growth step before it is
        // truncated again; temporary rows must not extend it further than that allowance.
        let allowance = 64 << 20;
        assert!(
            peak <= before + allowance,
            "page size {ps}: peak {peak} is above {before} + {allowance}"
        );
        assert!(snapshot(&db) == rows, "stored rows changed");
    }
}

/// A database whose free pages sit in many runs shorter than the large values at its end, so
/// that moving those values writes temporary rows.
fn fragmented_tail(db: &Path, ps: usize) {
    use super::super::{Env, ReadAhead, T};
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    {
        let _env =
            Env::open_geometry_packed(db, &names, true, geometry(ps, 1 << 20), ReadAhead::Auto)
                .unwrap();
    }
    let g = read_meta(db).unwrap();
    let env = open(db, g, false).unwrap();
    let count = (48usize << 20) / ps;
    {
        let tx = env.begin_rw_txn().unwrap();
        let rows = tx.create_table(Some("TRows"), TableFlags::empty()).unwrap();
        for i in 0..count {
            let k = (i as u64).to_be_bytes();
            tx.put(&rows, k, vec![(i % 251) as u8; ps - 64], WriteFlags::UPSERT)
                .unwrap();
        }
        tx.commit().unwrap();
    }
    {
        // Delete every other row, leaving one-page free runs between live rows.
        let tx = env.begin_rw_txn().unwrap();
        let rows = tx.open_table(Some("TRows")).unwrap();
        for i in (0..count).step_by(2) {
            assert!(tx.del(&rows, (i as u64).to_be_bytes(), None).unwrap());
        }
        tx.commit().unwrap();
    }
    {
        let tx = env.begin_rw_txn().unwrap();
        let big = tx.create_table(Some("TBig"), TableFlags::empty()).unwrap();
        for i in 0..24u64 {
            tx.put(
                &big,
                i.to_be_bytes(),
                vec![7u8; ps * (20 + (i as usize % 40))],
                WriteFlags::UPSERT,
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    env.sync(true).unwrap();
}

#[test]
fn large_values_at_the_end_move_down_without_growing_the_file() {
    for ps in [4096, 16384] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("chain.mdbx");
        fragmented_tail(&db, ps);
        let rows = snapshot(&db);
        let g = geometry_of(&db);
        let before = file_len(&db).unwrap();
        let (r, peak) = peak_while(&db, || reclaim(&db).unwrap());
        assert!(snapshot(&db) == rows, "page size {ps}: stored rows changed");
        assert!(same_geometry(geometry_of(&db), g));
        assert!(!reclaim_pending(&db));
        let allowance = 64 << 20;
        assert!(
            peak <= before + allowance,
            "page size {ps}: peak {peak} is above {before} + {allowance}"
        );
        assert!(r.after <= before, "page size {ps}: {r:?}");
    }
}

fn large_free_tail_is_reclaimed_without_growing_on(ps: usize) {
    use super::super::{Env, ReadAhead};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("chain.mdbx");
    {
        let _env = Env::open_geometry_packed(
            &db,
            &["TKeep", "TDrop"],
            true,
            geometry(ps, 1 << 20),
            ReadAhead::Auto,
        )
        .unwrap();
    }
    let g = read_meta(&db).unwrap();
    let env = open(&db, g, false).unwrap();
    {
        let tx = env.begin_rw_txn().unwrap();
        let keep = tx.open_table(Some("TKeep")).unwrap();
        let drop_t = tx.open_table(Some("TDrop")).unwrap();
        tx.put(
            &drop_t,
            u64::MAX.to_be_bytes(),
            vec![0x44u8; ps - 64],
            WriteFlags::UPSERT,
        )
        .unwrap();
        for i in 0..1024u64 {
            tx.put(
                &keep,
                i.to_be_bytes(),
                vec![0x11u8; ps - 64],
                WriteFlags::UPSERT,
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    // Create ~180 MiB of rows across 12 separate transactions, then anchor the end of the file
    // with one live row and delete the 180 MiB across 12 transactions so the free pages sit in
    // multiple free-list records exceeding 128 MiB.
    let batches = 12u64;
    let per_batch = 15u64;
    let val = vec![0x22u8; (1 << 20) - ps];
    for b in 0..batches {
        let tx = env.begin_rw_txn().unwrap();
        let drop_t = tx.open_table(Some("TDrop")).unwrap();
        for j in 0..per_batch {
            let k = (b * per_batch + j).to_be_bytes();
            tx.put(&drop_t, k, &val, WriteFlags::UPSERT).unwrap();
        }
        tx.commit().unwrap();
    }
    {
        let tx = env.begin_rw_txn().unwrap();
        let keep = tx.open_table(Some("TKeep")).unwrap();
        tx.put(
            &keep,
            u64::MAX.to_be_bytes(),
            vec![0x33u8; ps - 64],
            WriteFlags::UPSERT,
        )
        .unwrap();
        tx.commit().unwrap();
    }
    for b in 0..batches {
        let tx = env.begin_rw_txn().unwrap();
        let drop_t = tx.open_table(Some("TDrop")).unwrap();
        for j in 0..per_batch {
            let k = (b * per_batch + j).to_be_bytes();
            assert!(tx.del(&drop_t, k, None).unwrap());
        }
        tx.commit().unwrap();
    }
    env.sync(true).unwrap();
    drop(env);

    let before = file_len(&db).unwrap();
    assert!(
        before >= 160 << 20,
        "expected large file before reclaim, got {before}"
    );
    let rows = snapshot(&db);
    let g = geometry_of(&db);
    let (r, peak) = peak_while(&db, || reclaim(&db).unwrap());
    assert!(snapshot(&db) == rows, "stored rows changed");
    assert!(same_geometry(geometry_of(&db), g));
    assert!(!reclaim_pending(&db));
    let allowance = 64 << 20;
    assert!(
        peak <= before + allowance,
        "peak {peak} is above {before} + {allowance}"
    );
    assert!(
        r.complete,
        "page size {ps}: reclaim did not complete: {r:?}"
    );
    assert!(
        r.after < before / 2,
        "page size {ps}: file did not shrink enough: {r:?}"
    );
    let peak_probe = PROBE_TXN_PEAK.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        peak_probe <= PROBE_BYTES,
        "page size {ps}: temporary rows in one transaction reached {peak_probe} bytes"
    );
}

#[test]
fn large_free_tail_is_reclaimed_without_growing() {
    for ps in [4096usize, 16384] {
        PROBE_TXN_PEAK.store(0, std::sync::atomic::Ordering::Relaxed);
        large_free_tail_is_reclaimed_without_growing_on(ps);
    }
}

#[test]
fn temporary_probe_rows_in_one_transaction_stay_within_the_byte_bound() {
    PROBE_TXN_PEAK.store(0, std::sync::atomic::Ordering::Relaxed);
    large_free_tail_is_reclaimed_without_growing_on(4096);
    let peak_probe = PROBE_TXN_PEAK.load(std::sync::atomic::Ordering::Relaxed);
    assert!(peak_probe > 0, "no temporary probe rows were recorded");
    assert!(
        peak_probe <= PROBE_BYTES,
        "temporary rows in one transaction reached {peak_probe} bytes"
    );
}

/// A reclaim scan reads every live page. Each release drops only the range read since the
/// previous release, and the ranges are recorded on that scan.
#[test]
fn reclaim_scan_drops_resident_mapping_pages() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("chain.mdbx");
    generate(&db, 4096, 1 << 20, 48);
    let file_bytes = file_len(&db).unwrap();
    assert!(
        file_bytes >= 32 << 20,
        "fixture is only {file_bytes} bytes; the scan would not cover several release windows"
    );
    let file = std::fs::File::open(db.join("mdbx.dat")).unwrap();
    let scan = super::scan_file(&file, None).unwrap();
    let map_len = scan.mapping_len();
    let ranges = scan.released_ranges();
    assert!(
        ranges.len() >= 2,
        "scan of {file_bytes} bytes released {} ranges",
        ranges.len()
    );
    for &(start, end) in &ranges {
        assert!(
            start < end && end <= map_len,
            "released range {start}..{end} is outside the {map_len} byte mapping"
        );
        assert!(
            end - start < map_len,
            "released range {start}..{end} covers the whole {map_len} byte mapping"
        );
    }
    drop(scan);
    drop(file);

    let rows = snapshot(&db);
    super::reset_write_mapping_releases();
    let report = reclaim(&db).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        super::write_mapping_releases() >= 1,
        "reclaim did not release the write mapping: {report:?}"
    );
    assert!(snapshot(&db) == rows, "stored rows changed");
}
