#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use alloy_primitives::{Bytes, B256};
use common::{parts, vectors_of};
use xone_chainspec::Network;
use xone_net::eth::Block as WireBlock;
use xone_node::services::core::{now, Core, Opts};
use xone_sync::store::Store;

type Records = Vec<(u64, Vec<Bytes>, Vec<Bytes>)>;

fn open(dir: &tempfile::TempDir, disk_state: bool) -> Core {
    let net = Network::Net2040;
    let o = Opts {
        disk_state,
        ..Opts::default()
    };
    Core::open_opts(net.spec(), &net.genesis().unwrap(), dir.path(), 50, o).unwrap()
}

fn import(core: &Core, blocks: &[WireBlock]) {
    for b in blocks {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
}

fn hash(blocks: &[WireBlock], n: u64) -> B256 {
    blocks[usize::try_from(n).unwrap()].header.hash()
}

fn served(core: &Core, blocks: &[WireBlock], to: u64) -> Records {
    (1..=to)
        .map(|n| {
            let (b, r) = core.records(n, hash(blocks, n)).unwrap();
            (n, b.transactions, r)
        })
        .collect()
}

fn with_transactions(all: &Records, from: u64, to: u64) -> u64 {
    all.iter()
        .rev()
        .find(|(n, t, _)| (from..=to).contains(n) && !t.is_empty())
        .expect("a block with a transaction")
        .0
}

#[test]
fn a_block_keeps_its_records_after_the_tip_moves_back() {
    let blocks = vectors_of("net2040-0-899.jsonl.gz", 200);
    for disk_state in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let core = open(&dir, disk_state);
        import(&core, &blocks[1..=200]);
        let all = served(&core, &blocks, 200);
        for (n, txs, receipts) in &all {
            let sent = parts(&blocks[usize::try_from(*n).unwrap()]).1.transactions;
            assert_eq!((txs, receipts.len()), (&sent, sent.len()), "block {n}");
        }
        with_transactions(&all, 60, 72);
        core.unwind_to(180).unwrap();
        assert_eq!(served(&core, &blocks, 180), all[..180]);
        let held: Vec<u64> = (0..=180)
            .filter(|n| core.hist.read().in_memory(*n))
            .collect();
        assert_eq!(held, (73..=180).collect::<Vec<_>>());
        drop(core);

        let core = open(&dir, disk_state);
        assert_eq!(core.head().0, 180);
        assert_eq!(served(&core, &blocks, 180), all[..180]);
        core.unwind_to(170).unwrap();
        assert_eq!(served(&core, &blocks, 170), all[..170]);
        import(&core, &blocks[171..=172]);
        assert_eq!(served(&core, &blocks, 172), all[..172]);
        import(&core, &blocks[173..=200]);
        assert_eq!(served(&core, &blocks, 200), all);
    }
}

#[test]
fn a_reopen_from_a_checkpoint_at_the_head_serves_every_block() {
    let blocks = vectors_of("net2040-0-899.jsonl.gz", 250);
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir, false);
    import(&core, &blocks[1..=250]);
    let all = served(&core, &blocks, 250);
    drop(core);
    let core = open(&dir, false);
    assert_eq!(core.evm_replayed, 0);
    assert_eq!(served(&core, &blocks, 250), all);
    let h = core.hist.read();
    let held: Vec<u64> = (0..=250).filter(|n| h.in_memory(*n)).collect();
    assert_eq!(held, (123..=250).collect::<Vec<_>>());
}

#[test]
fn records_pruned_inside_the_memory_window_are_not_served_as_empty() {
    let blocks = vectors_of("net2040-0-899.jsonl.gz", 200);
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir, true);
    import(&core, &blocks[1..=200]);
    let all = served(&core, &blocks, 200);
    let n = with_transactions(&all, 80, 189);
    let (floor, h) = (n + 1, hash(&blocks, n));
    let txs = &all[usize::try_from(n - 1).unwrap()].1;
    let check = |core: &Core| {
        assert_eq!(core.receipts(n, h), None);
        assert_eq!(&core.body(n, h).unwrap().transactions, txs);
    };
    core.chain
        .with_store_mut(|s| s.prune_parts(0, 0, floor))
        .unwrap();
    core.hist.inner.write().unwrap().prune(0, 0, floor, 0);
    check(&core);
    drop(core);
    let core = open(&dir, true);
    check(&core);
    core.chain
        .with_store_mut(|s| s.prune_parts(0, floor + 1, floor))
        .unwrap();
    core.hist
        .inner
        .write()
        .unwrap()
        .prune(0, floor + 1, floor, 0);
    assert!(core.body(n, h).is_none());
    assert!(core.body(floor, hash(&blocks, floor)).is_none());
}
