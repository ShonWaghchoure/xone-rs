#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{keccak256, Address, B256, U256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use xone_state::{
    provider::SideRoots, Account, Flush, MemFlat, Missing, NodeRows, RowReadFailed, StateDiff,
    StateProvider, StateRead, StateTrie,
};

#[derive(Default)]
struct Rows {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    fail_at: Option<usize>,
    reads: usize,
}

#[derive(Default)]
struct Failing(Mutex<Rows>);

impl Failing {
    fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, RowReadFailed> {
        let mut r = self.0.lock().unwrap();
        r.reads += 1;
        match r.fail_at {
            Some(n) if r.reads > n => Err(RowReadFailed),
            _ => Ok(r.map.get(key).cloned()),
        }
    }

    fn fail_at(&self, n: Option<usize>) {
        let mut r = self.0.lock().unwrap();
        (r.fail_at, r.reads) = (n, 0);
    }

    fn apply(&self, f: &Flush) {
        let map = &mut self.0.lock().unwrap().map;
        for p in &f.del_prefix {
            map.retain(|k, _| !k.starts_with(p));
        }
        for k in &f.del {
            map.remove(k);
        }
        map.extend(f.put.iter().cloned());
    }
}

impl NodeRows for Failing {
    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.read(key).ok()?
    }

    fn node_with(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool, RowReadFailed> {
        Ok(self.read(key)?.map(|v| f(&v)).is_some())
    }
}

fn hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

fn diff(n: u64) -> StateDiff {
    let mut d = StateDiff::default();
    for i in 0..24u8 {
        let a = Address::with_last_byte(i);
        let account = Account {
            nonce: n + u64::from(i),
            balance: U256::from(n).into(),
            ..Account::default()
        };
        d.accounts.insert(a, Some(account));
        if i % 6 == 0 {
            for s in 0..8u8 {
                d.storage
                    .insert((a, B256::with_last_byte(s)), U256::from(n + u64::from(s)));
            }
        }
    }
    if n == 4 {
        d.accounts.insert(Address::with_last_byte(6), None);
    }
    d
}

type Provider = StateProvider<MemFlat>;

fn chain(blocks: u64) -> (Arc<Failing>, Provider) {
    let rows = Arc::new(Failing::default());
    let trie = StateTrie::persisted(rows.clone(), alloy_trie::EMPTY_ROOT_HASH).with_prune_depth(0);
    let mut p = StateProvider::from_head_with(MemFlat::default(), (0, hash(0)), vec![], 64, trie);
    for n in 1..=blocks {
        commit(&rows, &mut p, n).unwrap();
    }
    (rows, p)
}

fn commit(rows: &Failing, p: &mut Provider, n: u64) -> Result<B256, Missing> {
    let (root, f) = p.trie_rows(&diff(n))?;
    rows.apply(&f);
    p.commit_block(hash(n), hash(n - 1), &diff(n)).unwrap();
    p.trie_finish();
    Ok(root)
}

fn every_failed_read(op: impl Fn(&Failing, &mut Provider) -> Result<B256, Missing>, want: B256) {
    let mut failures = 0;
    for n in 0.. {
        let (rows, mut p) = chain(3);
        let head = p.root();
        rows.fail_at(Some(n));
        let r = op(&rows, &mut p);
        rows.fail_at(None);
        match r {
            Ok(root) => {
                assert_eq!(root, want, "after {n} reads");
                break;
            }
            Err(e) => assert_eq!(e, Missing::ReadFailed, "read {n}"),
        }
        failures += 1;
        assert_eq!(p.root(), head, "read {n}");
        assert_eq!(op(&rows, &mut p), Ok(want), "read {n}, again");
    }
    assert!(failures > 5, "{failures} reads failed");
}

fn root_of(blocks: u64) -> B256 {
    chain(blocks).1.root()
}

#[test]
fn a_failed_read_gives_no_root_on_the_head() {
    every_failed_read(
        |_, p| p.at(hash(3)).unwrap().root_with(&diff(4)),
        root_of(4),
    );
}

#[test]
fn a_failed_read_gives_no_root_over_an_uncommitted_parent() {
    let over = |_: &Failing, p: &mut Provider| {
        let parent = diff(4);
        let v = p.at(hash(3)).unwrap().child(&parent);
        SideRoots(&v).root_with(&diff(5))
    };
    every_failed_read(over, root_of(5));
    every_failed_read(
        |rows, p| {
            p.at(hash(3)).unwrap().root_with(&diff(4))?;
            over(rows, p)
        },
        root_of(5),
    );
}

#[test]
fn a_failed_read_gives_no_root_below_the_head() {
    every_failed_read(
        |_, p| p.at(hash(1)).unwrap().root_with(&diff(2)),
        root_of(2),
    );
}

#[test]
fn a_failed_read_commits_nothing() {
    every_failed_read(|rows, p| commit(rows, p, 4), root_of(4));
    let (want, _) = chain(5);
    let (rows, mut p) = chain(3);
    rows.fail_at(Some(3));
    commit(&rows, &mut p, 4).unwrap_err();
    rows.fail_at(None);
    commit(&rows, &mut p, 4).unwrap();
    commit(&rows, &mut p, 5).unwrap();
    assert!(rows.0.lock().unwrap().map == want.0.lock().unwrap().map);
}

#[test]
fn a_failed_read_unwinds_nothing() {
    every_failed_read(
        |rows, p| {
            let head = p.head();
            if head.0 == 1 {
                return Ok(p.root());
            }
            if let Err(e) = p.unwind_to(1) {
                assert_eq!(p.head(), head);
                let account = p.at(head.1).unwrap().account(Address::ZERO).unwrap();
                assert_eq!(account.nonce, 3);
                return Err(e);
            }
            let (root, f) = p.trie_rows_now();
            rows.apply(&f);
            Ok(root)
        },
        root_of(1),
    );
}

#[test]
fn a_missing_row_is_named_and_is_not_a_failed_read() {
    let (rows, p) = chain(3);
    let all = std::mem::take(&mut rows.0.lock().unwrap().map);
    for _ in 0..2 {
        let e = p.at(hash(3)).unwrap().root_with(&diff(4)).unwrap_err();
        assert!(matches!(e, Missing::TrieNode { .. }), "{e:?}");
        assert!(e.to_string().contains("the state tables are damaged"));
    }
    rows.0.lock().unwrap().map = all;
    let root = p.at(hash(3)).unwrap().root_with(&diff(4));
    assert_eq!(root, Ok(root_of(4)));
}
