#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! `--state.archive-proofs`: `eth_getProof` from the versioned trie rows. Every recorded block's
//! proofs are checked against its header's state root, at and between checkpoints, after a restart
//! and after a reorg; with the flag off nothing is written.

use alloy_primitives::{Address, B256, U256};
use std::{collections::BTreeMap, time::Duration};
use xone_consensus::verify::Body;
use xone_db::{mdbx::T, segments::OsDir};
use xone_primitives::Header;
use xone_snap::rpcproof::{verify_account, verify_slot};
use xone_state::{
    trie::{state_root, storage_root},
    Account, MemFlat, StateDiff,
};
use xone_sync::{
    mdbx::{archive_trie, BufferLimits, Config, MdbxStore},
    store::{Block, Record, Store, Unwound},
};

const IV: archive_trie::Intervals = archive_trie::Intervals {
    shallow: 4,
    deep: 16,
};
/// Accounts `1..=ACCOUNTS`; the first `CONTRACTS` of them hold slots.
const ACCOUNTS: u64 = 60;
const CONTRACTS: u64 = 4;
const SLOTS: u64 = 40;

type State = BTreeMap<Address, (u64, BTreeMap<B256, U256>)>;

fn addr(i: u64) -> Address {
    Address::from_word(B256::from(U256::from(i)))
}

fn slot(i: u64) -> B256 {
    B256::from(U256::from(i))
}

fn account(balance: u64, slots: &BTreeMap<B256, U256>) -> Account {
    Account {
        balance: U256::from(balance).into(),
        storage_root: storage_root(slots.iter().map(|(k, v)| (*k, *v))),
        ..Default::default()
    }
}

fn root(s: &State) -> B256 {
    state_root(s.iter().map(|(a, (b, sl))| (*a, account(*b, sl))))
}

/// The diff of block `n` on `s`, applied to it. `fork` makes the blocks of another branch.
fn step(s: &mut State, n: u64, fork: u64) -> StateDiff {
    let mut d = StateDiff::default();
    let seed = n * 7 + fork * 1_000_003;
    let mut touched = vec![];
    if n == 1 {
        touched.extend(1..=ACCOUNTS);
    } else {
        touched.extend([seed % ACCOUNTS + 1, seed * 31 % ACCOUNTS + 1]);
    }
    // a contract destroyed every 37th block; a later block that touches it creates it again
    if n.is_multiple_of(37) {
        let a = addr(n / 37 % CONTRACTS + 1);
        if s.remove(&a).is_some() {
            d.accounts.insert(a, None);
        }
    }
    for i in touched {
        let a = addr(i);
        if d.accounts.contains_key(&a) {
            continue;
        }
        let e = s.entry(a).or_default();
        e.0 = seed + i;
        if i <= CONTRACTS {
            let writes = if n == 1 {
                (1..=SLOTS).collect()
            } else {
                vec![seed % SLOTS + 1, seed * 13 % SLOTS + 1, seed % 7 + 100]
            };
            for k in writes {
                // every fifth write clears the slot
                let v = if (seed + k).is_multiple_of(5) && n > 1 {
                    U256::ZERO
                } else {
                    U256::from(seed + k)
                };
                match v.is_zero() {
                    true => e.1.remove(&slot(k)),
                    false => e.1.insert(slot(k), v),
                };
                d.storage.insert((a, slot(k)), v);
            }
        }
        d.accounts.insert(a, Some(account(e.0, &BTreeMap::new())));
    }
    d
}

/// A chain's headers and the state after each block.
#[derive(Clone)]
struct Model {
    headers: Vec<Header>,
    states: Vec<State>,
}

impl Model {
    fn new() -> Self {
        Self {
            headers: vec![Header {
                state_root: root(&State::new()),
                gas_limit: 8_000_000,
                ..Default::default()
            }],
            states: vec![State::new()],
        }
    }

    fn commit(&mut self, s: &mut MdbxStore<OsDir>, to: u64, fork: u64) {
        for n in u64::try_from(self.headers.len()).unwrap()..=to {
            let mut state = self.states.last().unwrap().clone();
            let diff = step(&mut state, n, fork);
            let h = Header {
                number: n,
                parent_hash: self.headers.last().unwrap().hash(),
                state_root: root(&state),
                gas_limit: 8_000_000,
                timestamp: n + fork,
                ..Default::default()
            };
            let rec = Record {
                block: Block::new(h.clone(), Body::default()),
                receipts: vec![],
                diff,
                aux: Default::default(),
                codes: Default::default(),
            };
            s.commit_block(&rec, None).unwrap();
            self.headers.push(h);
            self.states.push(state);
        }
    }

    /// Every account and slot, present or not, at block `n` against that header's state root.
    fn check(&self, s: &MdbxStore<OsDir>, n: u64) {
        let h = &self.headers[usize::try_from(n).unwrap()];
        let state = &self.states[usize::try_from(n).unwrap()];
        let slots: Vec<B256> = (1..=SLOTS).chain(100..107).map(slot).collect();
        let targets: Vec<_> = (1..=ACCOUNTS + 2)
            .map(|i| {
                let keys = if i <= CONTRACTS {
                    slots.clone()
                } else {
                    vec![]
                };
                (addr(i), keys)
            })
            .collect();
        let proofs = s
            .archived_proofs(n, h.hash(), h.state_root, &targets)
            .unwrap_or_else(|e| panic!("block {n}: {e}"))
            .unwrap_or_else(|| panic!("block {n} is not recorded"));
        for (a, p) in proofs {
            let want = state.get(&a).map(|(b, sl)| account(*b, sl));
            assert_eq!(p.account, want, "block {n} {a}");
            verify_account(h.state_root, a, want.as_ref(), &p.account_proof)
                .unwrap_or_else(|e| panic!("block {n}: {e}"));
            for (k, v, nodes) in p.storage {
                let want = state.get(&a).and_then(|(_, sl)| sl.get(&k).copied());
                assert_eq!(v, want.unwrap_or(U256::ZERO), "block {n} {a} {k}");
                if p.storage_root != storage_root([]) {
                    verify_slot(p.storage_root, k, v, &nodes)
                        .unwrap_or_else(|e| panic!("block {n} {a}: {e}"));
                }
            }
        }
    }
}

fn open(dir: &std::path::Path) -> MdbxStore<OsDir> {
    open_with(dir, None)
}

fn open_with(dir: &std::path::Path, group_commit: Option<Duration>) -> MdbxStore<OsDir> {
    let cfg = Config {
        retention: 64,
        per_file: 100_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit,
        disk_state: true,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    let mut s = MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), cfg).unwrap();
    xone_sync::chain::resume::resume(&mut s).unwrap();
    s
}

fn fresh(dir: &std::path::Path) -> (MdbxStore<OsDir>, Model) {
    let m = Model::new();
    let mut s = open(dir);
    s.set_archive(true).unwrap();
    s.init_anchor(m.headers[0].clone(), MemFlat::default())
        .unwrap();
    (s, m)
}

fn stats(s: &MdbxStore<OsDir>) -> archive_trie::Stats {
    archive_trie::stats(&s.env().read().unwrap()).unwrap()
}

#[test]
fn every_recorded_block_proves_across_restart_and_reorg() {
    let dir = tempfile::tempdir().unwrap();
    let (mut s, mut m) = fresh(dir.path());
    s.set_archive_proofs(Some(IV)).unwrap();
    m.commit(&mut s, 300, 0);
    for n in 0..=300 {
        m.check(&s, n);
    }
    let st = stats(&s);
    assert!(st.checkpoints > 0 && st.diffs > 0, "{st:?}");

    drop(s);
    let mut s = open(dir.path());
    s.set_archive_proofs(Some(IV)).unwrap();
    for n in [0, 1, 4, 5, 36, 37, 38, 150, 299, 300] {
        m.check(&s, n);
    }

    let orphan = m.headers[280].clone();
    s.unwind_to(250, Unwound::Drop).unwrap();
    m.headers.truncate(251);
    m.states.truncate(251);
    m.commit(&mut s, 320, 1);
    for n in 0..=320 {
        m.check(&s, n);
    }
    let gone = s.archived_proofs(280, orphan.hash(), orphan.state_root, &[(addr(1), vec![])]);
    assert_eq!(gone.unwrap(), None, "a removed block is not served");
}

/// Turned on over a chain that already has state: the rows of the start block are saved before
/// they are overwritten, and blocks below the start are not served. An unwind below the start
/// empties the store.
#[test]
fn recording_from_a_later_block_keeps_the_start_blocks_rows() {
    let dir = tempfile::tempdir().unwrap();
    let (mut s, mut m) = fresh(dir.path());
    m.commit(&mut s, 30, 0);
    s.set_archive_proofs(Some(IV)).unwrap();
    m.commit(&mut s, 200, 0);
    for n in 30..=200 {
        m.check(&s, n);
    }
    let h = &m.headers[29];
    let below = s.archived_proofs(29, h.hash(), h.state_root, &[(addr(1), vec![])]);
    assert_eq!(below.unwrap(), None);

    s.unwind_to(160, Unwound::Drop).unwrap();
    for n in 30..=160 {
        m.check(&s, n);
    }
}

/// With the flag off nothing is written and the state rows are those of a recording node; a
/// datadir that committed blocks without it after recording refuses it.
#[test]
fn off_writes_nothing_and_a_gap_refuses_the_flag() {
    let (on, off) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (mut a, mut ma) = fresh(on.path());
    let (mut b, mut mb) = fresh(off.path());
    a.set_archive_proofs(Some(IV)).unwrap();
    ma.commit(&mut a, 100, 0);
    mb.commit(&mut b, 100, 0);
    let rows = |s: &MdbxStore<OsDir>, t: T| s.env().read().unwrap().range(t, &[], None).unwrap();
    assert_eq!(rows(&a, T::TrieNodes), rows(&b, T::TrieNodes));
    assert_eq!(rows(&b, T::ArchiveTrie), vec![]);
    assert_eq!(archive_trie::range(&b.env().read().unwrap()).unwrap(), None);
    let h = &mb.headers[50];
    let none = b.archived_proofs(50, h.hash(), h.state_root, &[(addr(1), vec![])]);
    assert_eq!(none.unwrap(), None);

    a.set_archive_proofs(None).unwrap();
    ma.commit(&mut a, 101, 0);
    let e = a.set_archive_proofs(Some(IV)).unwrap_err();
    assert!(e.to_string().contains("db clear ArchiveTrie"), "{e}");
}

/// Under the persistence buffer (`--engine.persistence-threshold`) the versions are those of one
/// commit per block, from memory and after a reorg; a drop with blocks in memory reopens with the
/// recorded tip at the last written block.
#[test]
fn buffered_persistence_records_the_same_versions_and_survives_a_drop() {
    let (plain, buffered) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (mut a, mut ma) = fresh(plain.path());
    let (s, mut m) = fresh(buffered.path());
    drop(s);
    let group = Some(Duration::from_secs(3600));
    let mut s = open_with(buffered.path(), group);
    s.set_buffer(Some(BufferLimits {
        threshold: 8,
        target: 4,
        max_blocks: 32,
    }));
    a.set_archive_proofs(Some(IV)).unwrap();
    s.set_archive_proofs(Some(IV)).unwrap();

    for (s, m) in [(&mut a, &mut ma), (&mut s, &mut m)] {
        m.commit(s, 100, 0);
        s.unwind_to(98, Unwound::Drop).unwrap();
        m.headers.truncate(99);
        m.states.truncate(99);
        m.commit(s, 104, 1);
        for n in 0..=104 {
            m.check(s, n);
        }
    }
    // a journal row (tag 2) lists the paths a block wrote, in no fixed order
    let rows = |s: &MdbxStore<OsDir>| {
        let env = s.env();
        let rd = env.read().unwrap();
        let mut rows = rd.range(T::ArchiveTrie, &[], None).unwrap();
        for (k, v) in &mut rows {
            if k.first() == Some(&2) {
                let mut paths = vec![];
                let mut rest = &v[..];
                while let Some((&len, tail)) = rest.split_first() {
                    let (path, tail) = tail.split_at(usize::from(len));
                    paths.push(path.to_vec());
                    rest = tail;
                }
                paths.sort_unstable();
                *v = paths.concat();
            }
        }
        rows
    };
    assert_eq!(rows(&a), rows(&s));
    assert!(s.buffer_stats().depth > 0);

    drop(s);
    let mut s = open_with(buffered.path(), group);
    let head = s.head().0;
    assert!(head > 0 && head < 104, "blocks were left in memory: {head}");
    s.set_archive_proofs(Some(IV)).unwrap();
    for n in 0..=head {
        m.check(&s, n);
    }
    let kept = usize::try_from(head).unwrap() + 1;
    m.headers.truncate(kept);
    m.states.truncate(kept);
    m.commit(&mut s, 120, 2);
    for n in 0..=120 {
        m.check(&s, n);
    }
}

/// Storage per block and p99 latency of a proof at depth: `cargo test --release -p xone-sync
/// --test archive_proofs -- --ignored --nocapture`.
#[test]
#[ignore = "benchmark"]
fn bench_bytes_per_block_and_p99_proof() {
    const BLOCKS: u64 = 3_000;
    let dir = tempfile::tempdir().unwrap();
    let (mut s, mut m) = fresh(dir.path());
    s.set_archive_proofs(Some(Default::default())).unwrap();
    m.commit(&mut s, BLOCKS, 0);
    let mut us: Vec<u128> = (0..2_000u64)
        .map(|i| {
            // blocks at least 1,000 below the head
            let n = 1 + i * 7919 % (BLOCKS - 1_000);
            let h = &m.headers[usize::try_from(n).unwrap()];
            let t = [(addr(i % CONTRACTS + 1), vec![slot(i % SLOTS + 1)])];
            let at = std::time::Instant::now();
            s.archived_proofs(n, h.hash(), h.state_root, &t)
                .unwrap()
                .unwrap();
            at.elapsed().as_micros()
        })
        .collect();
    us.sort_unstable();
    let st = stats(&s);
    println!(
        "blocks {BLOCKS}: {} bytes/block, {} checkpoints, {} diffs; proof p50 {} us, p99 {} us",
        st.bytes / BLOCKS,
        st.checkpoints,
        st.diffs,
        us[us.len() / 2],
        us[us.len() * 99 / 100]
    );
}
