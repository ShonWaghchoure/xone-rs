//! A loaded snap server (answers take hundreds of milliseconds) against the real client:
//! parallel xpre/3 chunks and snap/1 range walks must keep going instead of emptying the
//! rate bucket and falling back or disconnecting.

use alloy_primitives::{keccak256, Bytes, B256, U256};
use std::collections::BTreeMap;
use std::time::Duration;
use xone_snap::{chunksync::download_sharded, client::*, server::*, testkit::Loopback};
use xone_state::Account;

fn bulky_snapshot(accounts: usize, slots_each: usize) -> Snapshot {
    let mut accts = BTreeMap::new();
    let mut storage = BTreeMap::new();
    for i in 0..accounts {
        let h = keccak256(format!("stall-acct-{i}"));
        accts.insert(
            h,
            Account {
                nonce: u64::try_from(i).unwrap_or(0),
                balance: U256::from(u64::try_from(i).unwrap_or(0) + 1).into(),
                ..Account::default()
            },
        );
        let mut slots = BTreeMap::new();
        for s in 0..slots_each {
            slots.insert(
                keccak256(format!("stall-slot-{i}-{s}")),
                U256::from(u64::try_from(s).unwrap_or(0) + 1),
            );
        }
        storage.insert(h, slots);
    }
    Snapshot::from_hashed(accts, &storage, BTreeMap::<B256, Bytes>::new())
}

#[test]
fn loaded_host_parallel_chunks_keep_serving() {
    // About 1.4 KiB per account at 40 slots. 20,000 accounts is tens of MiB, so each shard
    // yields several normal-size (>= 1 MiB) chunks before a short tail.
    let snap = bulky_snapshot(20_000, 40);
    let root = snap.root();
    let mut server =
        Server::new(snap, Limits::default()).with_serve_took(Duration::from_millis(400));
    // Direct concurrent wave: three normal chunks of one peer, 400 ms each.
    let req = |id: u64, start: B256, end: B256| xone_snap::chunks::GetStateChunks {
        id,
        root,
        start: start.as_slice().to_vec().into(),
        end,
        bytes: xone_snap::chunks::CHUNK_BYTES,
        codecs: xone_snap::chunks::CODECS.to_vec(),
    };
    let peer_id = alloy_primitives::B512::repeat_byte(1);
    let wave = [
        req(1, B256::ZERO, B256::repeat_byte(0x3f)),
        req(2, B256::repeat_byte(0x40), B256::repeat_byte(0x7f)),
        req(3, B256::repeat_byte(0x80), B256::repeat_byte(0xbf)),
    ];
    let answers = server.handle_chunks_concurrent(peer_id, 0, &wave);
    for a in &answers {
        assert!(!a.is_empty(), "first concurrent wave must be admitted");
        assert!(
            a.len >= 1024 * 1024,
            "wave chunks must be normal-size, got {}",
            a.len
        );
    }
    let next = server.handle_chunk(
        peer_id,
        400,
        &req(4, B256::repeat_byte(0xc0), B256::repeat_byte(0xff)),
    );
    assert!(
        !next.is_empty(),
        "merged 400 ms wall time must leave the chunk bucket able to admit the next request"
    );

    let server = Server::new(bulky_snapshot(20_000, 40), Limits::default())
        .with_serve_took(Duration::from_millis(400));
    let mut peer = Loopback::new(server).with_chunks(3);
    peer.tick_ms = 400;
    let mut store = StateStore::new(root);
    let mut id = 0;
    let st = download_sharded(&mut store, &mut peer, &mut id, 4).unwrap();
    assert!(
        st.chunks >= 6,
        "concurrent 400 ms chunks must keep streaming, got {st:?}"
    );
    assert!(
        store.accounts.len() > 5_000,
        "chunks wrote accounts: {}",
        store.accounts.len()
    );
}

#[test]
fn loaded_host_snap1_sync_completes_when_answers_take_300ms() {
    let snap = bulky_snapshot(2_000, 8);
    let root = snap.root();
    let server = Server::new(snap, Limits::default()).with_serve_took(Duration::from_millis(300));
    let mut peer = Loopback::new(server);
    peer.tick_ms = 300;
    let mut store = StateStore::new(root);
    sync(
        &mut store,
        &mut peer,
        &Config {
            request_bytes: 32 * 1024,
            ..Config::default()
        },
    )
    .unwrap();
    assert_eq!(store.progress.verified, Some(root));
    assert_eq!(store.accounts.len(), 2_000);
}
