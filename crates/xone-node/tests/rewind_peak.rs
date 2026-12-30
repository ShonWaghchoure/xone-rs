#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Peak heap of what a start and a rewind below the committed block do with the state: neither
//! builds a second copy of it. One test in this binary, so nothing else moves the counters.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use alloy_primitives::{keccak256, B256, U256};
use xone_node::services::{
    ckpt_bin,
    store::{self, Ckpt},
};
use xone_primitives::{Header, WideBalance};
use xone_state::{trie::flat_root, Account, FlatWrite, MemFlat};

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

fn grow(n: isize) {
    let now = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call is forwarded to `System`; the counters only observe sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        grow(l.size() as isize);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        grow(n as isize - l.size() as isize);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The heap `f` adds at its peak above what was live when it started.
fn peak_of<T>(f: impl FnOnce() -> T) -> (isize, T) {
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let out = f();
    (PEAK.load(Ordering::Relaxed) - base, out)
}

#[test]
fn the_state_is_checked_and_checkpointed_without_a_second_copy() {
    const ACCOUNTS: u64 = 50_000;
    let before = LIVE.load(Ordering::Relaxed);
    let mut flat = MemFlat::default();
    for i in 0..ACCOUNTS {
        let h = keccak256(i.to_be_bytes());
        flat.set_hashed_account(
            h,
            Some(Account {
                nonce: i,
                balance: WideBalance::from(U256::from(i)),
                code_hash: B256::repeat_byte(1),
                ..Default::default()
            }),
        );
        for k in 0..2u64 {
            flat.set_hashed_slot(h, keccak256(k.to_be_bytes()), U256::from(k + 1));
        }
    }
    let state = LIVE.load(Ordering::Relaxed) - before;
    let root = flat_root(&flat);
    let header = Header {
        state_root: root,
        ..Header::default()
    };
    let hash = header.hash();
    // what `Ckpt::of_flat` writes, for the bytes and the rows
    let listed = ckpt_bin::encode_file(&Ckpt::of_flat(0, hash, &flat));

    // a start: the rows of the checkpoint are hashed where they are
    let mut c = ckpt_bin::read_file(listed.as_slice()).unwrap();
    let (check, (got, wide)) = peak_of(|| c.take_root_and_wide());
    assert_eq!((got, wide.len()), (root, 0));
    // the account list only; a second state takes more than all of the first
    assert!(2 * check < state, "check peak {check} B, state {state} B");
    // rows out of key order give the same root, through a built state
    let mut c = ckpt_bin::read_file(listed.as_slice()).unwrap();
    c.haccounts.reverse();
    c.hstorage.reverse();
    assert_eq!(c.take_root_and_wide().0, root);

    // a rewind: the state at the block goes from the store to the file
    let dir = tempfile::tempdir().unwrap();
    let mut node = store::open(&dir.path().join("xone"), 128, None, false).unwrap();
    node.init_anchor(header, flat).unwrap();
    let (rewind, ()) = peak_of(|| {
        let at = node.mem_flat_at(0, hash).unwrap();
        store::save_ckpt_rows(dir.path(), &Ckpt::without_state(0, hash), &at).unwrap();
        assert!(store::holds_ckpt(dir.path(), 0, hash));
    });
    eprintln!("state {state} B; check peak {check} B; rewind checkpoint peak {rewind} B");
    // the gzip window and the file buffers
    assert!(rewind < 2 << 20, "peak {rewind} B: the state was copied");

    let file = dir.path().join("state/ckpt-00000000.bin");
    assert!(std::fs::read(&file).unwrap() == listed);
    assert!(!store::holds_ckpt(dir.path(), 0, B256::ZERO));
    for damaged in [&listed[..listed.len() - 1], &listed[..listed.len() / 2]] {
        std::fs::write(&file, damaged).unwrap();
        assert!(!store::holds_ckpt(dir.path(), 0, hash));
    }
    let mut flipped = listed.clone();
    flipped[listed.len() / 2] ^= 1;
    std::fs::write(&file, flipped).unwrap();
    assert!(!store::holds_ckpt(dir.path(), 0, hash));
}
