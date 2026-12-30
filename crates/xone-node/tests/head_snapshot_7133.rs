//! Published head snapshot and direct state reads for RPC.

mod common;

use std::{path::Path, sync::Arc};

use alloy_primitives::Address;
use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::{
    core::{now, Core, CoreError},
    rpc::{RpcState, STATE_LOCK_FALLBACKS},
};
use xone_rpc::api::StateApi;

const N: usize = 8;

fn open(dir: &Path, disk: bool) -> Result<Core, CoreError> {
    let net = Network::Apothem;
    Core::open_full(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        5,
        false,
        false,
        disk,
    )
}

#[test]
fn head_snapshot_follows_each_published_block_and_direct_reads_match() {
    for disk in [false, true] {
        let dir = scratch(if disk {
            "snap7133-disk"
        } else {
            "snap7133-mem"
        });
        let core = Arc::new(open(&dir, disk).unwrap());
        let blocks = vectors(N + 1);
        assert_eq!(*core.head_snapshot(), core.head(), "disk={disk} genesis");
        for b in &blocks[1..=N] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
            assert_eq!(
                *core.head_snapshot(),
                core.head(),
                "disk={disk} after import"
            );
        }
        assert_eq!(core.head_snapshot().0, N as u64);
        let state = RpcState::new(core.clone());
        let head = blocks[N].header.hash();
        let before = STATE_LOCK_FALLBACKS.load(std::sync::atomic::Ordering::Relaxed);
        let mut seen = 0;
        for b in &blocks[1..=N] {
            for a in [b.header.coinbase, Address::repeat_byte(0x11)] {
                let mut acct = None;
                StateApi::state(&state, head, &mut |s| acct = Some(s.account(a))).unwrap();
                assert!(acct.is_some());
                seen += 1;
            }
        }
        assert!(seen > 0);
        assert_eq!(
            STATE_LOCK_FALLBACKS.load(std::sync::atomic::Ordering::Relaxed),
            before,
            "disk={disk}: latest state reads took the locked fallback"
        );
    }
}

/// During an unwind, every removal event must see the snapshot already at the new history tip,
/// never the dropped head.
#[test]
fn head_snapshot_is_at_the_new_tip_during_every_unwind_removal_event() {
    use std::sync::{Mutex, OnceLock};
    use xone_node::hooks::{ChainEvent, LiveHooks};

    struct Probe {
        core: OnceLock<Arc<Core>>,
        /// (event number, removed, history tip, snapshot number) at each event
        seen: Mutex<Vec<(u64, bool, u64, u64)>>,
    }

    impl LiveHooks for Probe {
        fn on_block(&self, ev: ChainEvent<'_>) {
            let core = self.core.get().expect("core set before the first import");
            let tip = core.hist.read().tip_number();
            let snap = core.head_snapshot().0;
            self.seen
                .lock()
                .unwrap()
                .push((ev.number, ev.removed, tip, snap));
        }
    }

    let dir = scratch("snap7133-unwind");
    let core = Arc::new(open(&dir, false).unwrap());
    let probe = Arc::new(Probe {
        core: OnceLock::new(),
        seen: Mutex::new(vec![]),
    });
    probe.core.set(core.clone()).ok().expect("set once");
    core.add_hook(probe.clone());

    let blocks = vectors(17);
    for b in &blocks[1..=16] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    probe.seen.lock().unwrap().clear();

    let dropped = core.unwind_to(10).unwrap();
    assert_eq!(dropped.len(), 6);
    {
        let seen = probe.seen.lock().unwrap();
        let numbers: Vec<_> = seen.iter().map(|s| s.0).collect();
        assert_eq!(numbers, [11, 12, 13, 14, 15, 16]);
        for &(n, removed, tip, snap) in seen.iter() {
            assert!(removed, "event {n} is a removal");
            assert_eq!(tip, 10, "history tip at the removal of {n}");
            assert_eq!(snap, tip, "snapshot during removal event {n}");
        }
    }
    assert_eq!(*core.head_snapshot(), core.head());
    assert_eq!(core.head_snapshot().0, 10);
}
