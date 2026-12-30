//! The absent-slot filter of `HashedStorages`: it never says "absent" for a row the table holds,
//! whatever wrote it, and a file that does not match the database is refused.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use proptest::prelude::*;
use xone_db::{
    mdbx::{Env, T},
    slotfilter::FILE_NAME,
    B256,
};

const BYTES: u64 = 4096;
const HEAD: B256 = B256::repeat_byte(7);

fn open(d: &Path) -> Env {
    Env::open(&d.join("chain.mdbx"), &["HashedStorages", "Meta"]).unwrap()
}

fn key(a: u8, s: u8) -> [u8; 64] {
    let mut k = [a; 64];
    k[32..].fill(s);
    k
}

fn covered(env: &Env) {
    let filter = env.slot_filter().expect("attached");
    for (k, _) in env
        .read()
        .unwrap()
        .range(T::HashedStorages, &[], None)
        .unwrap()
    {
        let (ha, hs) = (B256::from_slice(&k[..32]), B256::from_slice(&k[32..]));
        assert!(filter.may_contain(&ha, &hs), "false negative {ha} {hs}");
    }
}

#[derive(Debug, Clone)]
enum Op {
    Put(u8, u8, bool),
    PutOrdered(Vec<(u8, u8)>, bool),
    Del(u8, u8, bool),
    DelAccount(u8, bool),
    Clear,
    Batch,
    Flush,
    /// Close and open again, saved or not (a crash).
    Reopen {
        save: bool,
    },
}

fn op() -> impl Strategy<Value = Op> {
    let n = 0u8..12;
    prop_oneof![
        6 => (n.clone(), any::<u8>(), any::<bool>()).prop_map(|(a, s, c)| Op::Put(a, s, c)),
        3 => (proptest::collection::btree_set((n.clone(), any::<u8>()), 1..20), any::<bool>())
            .prop_map(|(k, c)| Op::PutOrdered(k.into_iter().collect(), c)),
        2 => (n.clone(), any::<u8>(), any::<bool>()).prop_map(|(a, s, c)| Op::Del(a, s, c)),
        1 => (n, any::<bool>()).prop_map(|(a, c)| Op::DelAccount(a, c)),
        1 => Just(Op::Clear),
        1 => Just(Op::Batch),
        1 => Just(Op::Flush),
        1 => any::<bool>().prop_map(|save| Op::Reopen { save }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Zero false negatives over puts, ordered puts, deletes, aborted writes (an unwind is puts
    /// and deletes), batches and restarts.
    #[test]
    fn a_row_of_the_table_is_never_said_to_be_absent(ops in proptest::collection::vec(op(), 1..60)) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let file = d.join(FILE_NAME);
        let mut env = open(d);
        env.attach_slot_filter(&file, BYTES, HEAD).unwrap();
        for o in ops {
            let write = |f: &dyn Fn(&xone_db::mdbx::Wr<'_>), commit: bool| {
                let tx = env.write().unwrap();
                f(&tx);
                if commit {
                    tx.commit().unwrap();
                }
            };
            match o {
                Op::Put(a, s, c) => write(&|tx| tx.put(T::HashedStorages, &key(a, s), &[1]).unwrap(), c),
                Op::PutOrdered(keys, c) => write(&|tx| {
                    let rows = keys.iter().map(|(a, s)| (key(*a, *s), [2u8]));
                    tx.put_ordered(T::HashedStorages, rows).unwrap();
                }, c),
                Op::Del(a, s, c) => write(&|tx| tx.del(T::HashedStorages, &key(a, s)).unwrap(), c),
                Op::DelAccount(a, c) => write(&|tx| tx.del(T::HashedStorages, &[a; 32]).unwrap(), c),
                Op::Clear => write(&|tx| tx.clear(T::HashedStorages).unwrap(), true),
                Op::Batch => env.begin_batch(),
                Op::Flush => env.flush_batch().unwrap(),
                Op::Reopen { save } => {
                    env.flush_batch().unwrap();
                    if save {
                        env.save_slot_filter(HEAD).unwrap();
                    }
                    drop(env);
                    env = open(d);
                    if env.attach_slot_filter(&file, BYTES, HEAD).is_err() {
                        // refused (a crash, or writes since the save): rebuild, as the command does
                        env.build_slot_filter(&file, BYTES, HEAD).unwrap();
                        env.attach_slot_filter(&file, BYTES, HEAD).unwrap();
                    }
                }
            }
            covered(&env);
        }
    }
}

#[test]
fn a_file_that_does_not_match_the_database_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let file = d.join(FILE_NAME);
    let put = |env: &Env, a: u8| {
        let tx = env.write().unwrap();
        tx.put(T::HashedStorages, &key(a, a), &[1]).unwrap();
        tx.commit().unwrap();
    };
    let env = open(d);
    env.attach_slot_filter(&file, BYTES, HEAD).unwrap();
    put(&env, 1);
    env.save_slot_filter(HEAD).unwrap();
    drop(env);
    let refused = |bytes: u64, head: B256| {
        let env = open(d);
        let why = env.attach_slot_filter(&file, bytes, head).unwrap_err();
        assert!(env.slot_filter().is_none());
        why
    };
    let good = std::fs::read(&file).unwrap();
    // a clean restart takes it, and it says "absent" for what was never put
    let env = open(d);
    env.attach_slot_filter(&file, BYTES, HEAD).unwrap();
    covered(&env);
    let filter = env.slot_filter().unwrap();
    let absent = (2..=255u8)
        .filter(|a| !filter.may_contain(&B256::repeat_byte(*a), &B256::repeat_byte(*a)))
        .count();
    assert!(absent > 250, "{absent}");
    drop(env);

    assert!(refused(BYTES, B256::ZERO).contains("stale"));
    assert!(refused(BYTES * 2, HEAD).contains("size"));
    let mut flipped = good.clone();
    flipped[100] ^= 1;
    std::fs::write(&file, &flipped).unwrap();
    assert!(refused(BYTES, HEAD).contains("checksum"));
    std::fs::write(&file, &good[..good.len() / 2]).unwrap();
    assert!(refused(BYTES, HEAD).contains("torn"));
    std::fs::remove_file(&file).unwrap();
    refused(BYTES, HEAD);
    // any write by a process without the filter makes the old file stale
    std::fs::write(&file, &good).unwrap();
    put(&open(d), 2);
    assert!(refused(BYTES, HEAD).contains("stale"));
}
