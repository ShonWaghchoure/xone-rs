#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Heavy-storage heal escalations share one request pipeline: several escalated accounts, and
//! the chunks of one large account, are fetched at once, a failed request is asked again, and
//! the stored slots are exactly the slots of the new root.

use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::Arc,
};

use alloy_primitives::{keccak256, Bytes, B256, U256};
use xone_db::mdbx::{Env, T};
use xone_snap::{
    client::{sync, Backend, Config, Fault, PeerError, PeerSource},
    codec::Message,
    server::{Limits, Server, Snapshot},
    testkit::{addr, Loopback},
};
use xone_state::{trie::flat_root, Account, FlatRead, FlatWrite, MemFlat};
use xone_sync::mdbx::snapstate::SnapState;

fn dir(tag: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "xone-snap-heal-par-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn env(d: &std::path::Path) -> Arc<Env> {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    Arc::new(Env::open(d, &names).unwrap())
}

fn server(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) -> Server {
    Server::new(Snapshot::from_flat(flat, codes.clone()), Limits::default())
}

/// A source with `depth` requests in flight. Answers come back out of order (every other one
/// from the back). Storage requests that time out are counted by their place among the
/// storage requests served.
struct Pipe {
    inner: Loopback,
    depth: usize,
    queue: VecDeque<Message>,
    served: usize,
    storage_served: usize,
    /// Most storage requests out at once.
    most_storage: usize,
    /// Most storage requests for distinct accounts out at once.
    most_accounts: usize,
    /// Storage requests with a limit (chunks of a split account).
    chunk_requests: usize,
    storage_timeouts: Vec<usize>,
    timed_out: usize,
}

impl Pipe {
    fn new(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>, depth: usize) -> Self {
        Self {
            inner: Loopback::new(server(flat, codes)),
            depth,
            queue: VecDeque::new(),
            served: 0,
            storage_served: 0,
            most_storage: 0,
            most_accounts: 0,
            chunk_requests: 0,
            storage_timeouts: Vec::new(),
            timed_out: 0,
        }
    }
}

impl PeerSource for Pipe {
    fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
        self.inner.exchange(req)
    }
    fn depth(&self) -> usize {
        self.depth
    }
    fn submit(&mut self, req: Message) {
        if let Message::GetStorageRanges(r) = &req {
            if !r.limit.is_empty() {
                self.chunk_requests += 1;
            }
        }
        self.queue.push_back(req);
        let storage: Vec<B256> = self
            .queue
            .iter()
            .filter_map(|m| match m {
                Message::GetStorageRanges(r) => r.accounts.first().copied(),
                _ => None,
            })
            .collect();
        self.most_storage = self.most_storage.max(storage.len());
        let distinct: std::collections::HashSet<B256> = storage.iter().copied().collect();
        self.most_accounts = self.most_accounts.max(distinct.len());
    }
    fn poll(&mut self) -> Option<(u64, Result<Message, PeerError>)> {
        let req = if self.served % 2 == 1 {
            self.queue.pop_back()?
        } else {
            self.queue.pop_front()?
        };
        self.served += 1;
        let id = req.id();
        if matches!(req, Message::GetStorageRanges(_)) {
            self.storage_served += 1;
            if self.storage_timeouts.contains(&self.storage_served) {
                self.timed_out += 1;
                return Some((id, Err(PeerError::Timeout)));
            }
        }
        Some((id, self.inner.exchange(req)))
    }
    fn report(&mut self, _fault: &Fault) {}
    fn cancel(&mut self) {
        self.queue.clear();
    }
}

const HEAVY: usize = 900;

/// `accounts` plain accounts; the first `heavy` of them hold one slot.
fn base(accounts: usize, heavy: usize) -> MemFlat {
    let mut flat = MemFlat::default();
    for i in 0..accounts {
        flat.set_account(
            addr(i),
            Some(Account {
                nonce: 1,
                balance: U256::from(1000 + i).into(),
                ..Account::default()
            }),
        );
    }
    for i in 0..heavy {
        flat.set_slot(addr(i), keccak256(format!("seed-{i}")), U256::from(1u64));
    }
    flat
}

/// Gives each of the first `heavy` accounts `slots` more slots.
fn grow(flat: &MemFlat, heavy: usize, slots: usize) -> MemFlat {
    let mut out = flat.clone();
    for i in 0..heavy {
        for s in 0..slots {
            out.set_slot(
                addr(i),
                keccak256(format!("heavy-{i}-{s}")),
                U256::from(s + 1),
            );
        }
    }
    out
}

fn check_slots(disk: &SnapState, flat: &MemFlat, heavy: usize) {
    for i in 0..heavy {
        let want: BTreeMap<B256, U256> = flat.hashed_slots(keccak256(addr(i))).collect();
        let got: BTreeMap<B256, U256> = disk.slots(&keccak256(addr(i))).unwrap();
        assert_eq!(got, want, "slots of heavy account {i}");
    }
}

#[test]
fn heavy_storage_escalations_of_one_round_are_fetched_at_once() {
    let heavy = 6;
    let flat_a = base(64, heavy);
    let flat_b = grow(&flat_a, heavy, HEAVY);
    let codes = BTreeMap::new();
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    let d = dir("many");
    let cfg = Config {
        request_bytes: 512 * 1024,
        ..Config::default()
    };
    let mut disk = SnapState::open(env(&d), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    disk.set_root(root_b).unwrap();
    let mut pipe = Pipe::new(&flat_b, &codes, 8);
    sync(&mut disk, &mut pipe, &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    check_slots(&disk, &flat_b, heavy);
    assert!(
        pipe.most_accounts >= 2,
        "escalated accounts were fetched one after another (most distinct accounts out at once: {})",
        pipe.most_accounts
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn one_large_escalated_account_is_split_into_chunks_fetched_at_once() {
    let flat_a = base(64, 1);
    let flat_b = grow(&flat_a, 1, 12_000);
    let codes = BTreeMap::new();
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    let d = dir("large");
    // small answers: the account takes more than four answers and is split
    let cfg = Config {
        request_bytes: 16 * 1024,
        ..Config::default()
    };
    let mut disk = SnapState::open(env(&d), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_a));

    disk.set_root(root_b).unwrap();
    let mut pipe = Pipe::new(&flat_b, &codes, 8);
    // a few storage answers time out, in the run and in the chunks
    pipe.storage_timeouts = vec![2, 7, 12];
    sync(&mut disk, &mut pipe, &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    check_slots(&disk, &flat_b, 1);
    assert!(pipe.timed_out >= 1, "no storage request timed out");
    assert!(
        pipe.chunk_requests > 0,
        "the large escalated account was not split into chunks"
    );
    assert!(
        pipe.most_storage >= 2,
        "chunks of the large account were fetched one after another (most out at once: {})",
        pipe.most_storage
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn escalations_with_one_request_at_a_time_store_the_exact_slots() {
    let heavy = 3;
    let flat_a = base(64, heavy);
    let flat_b = grow(&flat_a, heavy, 3_000);
    let codes = BTreeMap::new();
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    let d = dir("serial");
    let cfg = Config {
        request_bytes: 16 * 1024,
        ..Config::default()
    };
    let mut disk = SnapState::open(env(&d), root_a).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_a, &codes)), &cfg).unwrap();
    disk.set_root(root_b).unwrap();
    sync(&mut disk, &mut Loopback::new(server(&flat_b, &codes)), &cfg).unwrap();
    assert_eq!(disk.progress().verified, Some(root_b));
    assert_eq!(disk.root().unwrap(), root_b);
    check_slots(&disk, &flat_b, heavy);
    let _ = std::fs::remove_dir_all(&d);
}
