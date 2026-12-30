#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Bulk-load sessions of the snap tables: an empty table appends ordered batches, and the
//! session ends for good at the first overlapping batch, plain write or delete. A table that
//! holds rows gets no session.

use std::path::Path;

use xone_db::mdbx::{Env, T};

fn temp_dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

fn open_env(dir: &Path) -> Env {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Env::open(dir, &names).unwrap()
}

fn k(i: u8) -> [u8; 32] {
    [i; 32]
}

fn report(env: &Env, t: T) -> xone_db::mdbx::BulkLoadReport {
    env.snap_bulk_load_report()
        .into_iter()
        .find(|r| r.table == t.name())
        .unwrap()
}

fn rows(env: &Env, t: T) -> Vec<(Vec<u8>, Vec<u8>)> {
    env.read().unwrap().range(t, &[], None).unwrap()
}

#[test]
fn empty_tables_append_in_a_bulk_session_and_overlapping_batches_end_it() {
    let dir = temp_dir();
    let env = open_env(dir.path());
    let began = env.begin_snap_bulk_load().unwrap();
    assert_eq!(began.len(), 3, "all three snap tables are empty");
    for batch in [1u8, 3, 5] {
        let tx = env.write().unwrap();
        let (_, append) = tx
            .put_ordered(
                T::HashedAccounts,
                [batch, batch + 1].map(|i| (k(i).to_vec(), vec![i])),
            )
            .unwrap();
        assert!(append);
        tx.commit().unwrap();
    }
    let r = report(&env, T::HashedAccounts);
    assert!(r.on);
    assert_eq!((r.appended_rows, r.appended_batches), (6, 3));
    // a batch below the tail overlaps stored rows: upserted, and the session ends
    let tx = env.write().unwrap();
    let (_, append) = tx
        .put_ordered(T::HashedAccounts, [(k(2).to_vec(), vec![2])])
        .unwrap();
    assert!(!append);
    tx.commit().unwrap();
    let r = report(&env, T::HashedAccounts);
    assert!(!r.on);
    assert_eq!(r.ended.as_deref(), Some("a write overlapped stored rows"));
    // later batches above the tail are not counted as session appends
    let tx = env.write().unwrap();
    tx.put_ordered(T::HashedAccounts, [(k(9).to_vec(), vec![9])])
        .unwrap();
    tx.commit().unwrap();
    let r = report(&env, T::HashedAccounts);
    assert_eq!(r.appended_batches, 3);
    assert_eq!(r.other_batches, 2);
    let got: Vec<u8> = rows(&env, T::HashedAccounts)
        .iter()
        .map(|(k, _)| k[0])
        .collect();
    assert_eq!(got, vec![1, 2, 3, 4, 5, 6, 9]);
    drop(env);
}

#[test]
fn a_table_with_rows_gets_no_session_and_a_plain_write_ends_one() {
    let dir = temp_dir();
    let env = open_env(dir.path());
    let tx = env.write().unwrap();
    tx.put(T::Bytecodes, &k(4), b"code").unwrap();
    tx.commit().unwrap();
    let began = env.begin_snap_bulk_load().unwrap();
    assert!(!began.contains(&T::Bytecodes), "resumed table: no session");
    assert!(began.contains(&T::HashedStorages));
    assert!(env.snap_bulk_load_on(T::HashedStorages));
    // packed storage rows: ordered batches above the tail append
    let slot = |a: u8, s: u8| [vec![a; 32], vec![s; 32]].concat();
    let tx = env.write().unwrap();
    tx.put_sorted(
        T::HashedStorages,
        [(slot(1, 1), vec![1]), (slot(1, 2), vec![2])],
    )
    .unwrap();
    tx.commit().unwrap();
    let tx = env.write().unwrap();
    tx.put_sorted(T::HashedStorages, [(slot(2, 1), vec![3])])
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(report(&env, T::HashedStorages).appended_batches, 2);
    // a heal write (plain put) ends the session
    let tx = env.write().unwrap();
    tx.put(T::HashedStorages, &slot(3, 1), &[4]).unwrap();
    tx.commit().unwrap();
    let r = report(&env, T::HashedStorages);
    assert!(!r.on);
    assert_eq!(r.ended.as_deref(), Some("a plain write"));
    env.end_snap_bulk_load("heal");
    assert!(!env.snap_bulk_load_on(T::HashedAccounts));
    drop(env);
}

/// The stored rows of a bulk session equal the rows of the same writes without one, including
/// after an overlapping batch ends the session.
#[test]
fn bulk_session_rows_equal_plain_writes() {
    let order: Vec<Vec<u8>> = [5u8, 1, 7, 2, 9, 3]
        .iter()
        .map(|i| vec![*i, *i + 1])
        .collect();
    let run = |bulk: bool| {
        let dir = temp_dir();
        let env = open_env(dir.path());
        if bulk {
            env.begin_snap_bulk_load().unwrap();
        }
        for b in &order {
            let tx = env.write().unwrap();
            tx.put_sorted(
                T::HashedAccounts,
                b.iter().map(|i| (k(*i).to_vec(), vec![*i, 0xaa])),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let out = rows(&env, T::HashedAccounts);
        let report = report(&env, T::HashedAccounts);
        drop(env);
        (out, report)
    };
    let (bulk_rows, bulk) = run(true);
    let (plain_rows, plain) = run(false);
    assert_eq!(bulk_rows, plain_rows);
    // the same rows, and the bulk run wrote them through its session: it began a session and
    // appended the batches that stayed above the tail
    assert!(bulk.began, "the bulk run began a session: {bulk:?}");
    assert!(
        bulk.appended_batches > 0 && bulk.appended_rows > 0,
        "the bulk run appended: {bulk:?}"
    );
    assert!(!plain.began, "the plain run began no session: {plain:?}");
    assert_eq!(plain.appended_batches, 0);
}
