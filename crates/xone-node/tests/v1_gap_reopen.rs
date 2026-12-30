#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use std::{path::Path, sync::OnceLock};

use alloy_primitives::Address;
use common::{parts, scratch, vectors, vectors_of};
use xone_chainspec::Network;
use xone_consensus::{
    v1::{checkpoint::masternodes_of, snapshot::Snapshot},
    verify::Context,
};
use xone_net::eth::Block;
use xone_node::services::{
    core::{now, Core, CoreError, Opts},
    store::{load_ckpt, save_ckpt},
};

const GAP: usize = 1350;
const CHECKPOINT: usize = 1800;
const NEVER: u64 = 1_000_000;

fn try_open(
    net: Network,
    dir: &Path,
    every: u64,
    disk_state: bool,
    retention: u64,
) -> Result<Core, CoreError> {
    let o = Opts {
        disk_state,
        retention,
        ..Opts::default()
    };
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        every,
        o,
    )
}

fn open(dir: &Path, every: u64, disk: bool) -> Core {
    try_open(
        Network::Apothem,
        dir,
        every,
        disk,
        Opts::default().retention,
    )
    .unwrap()
}

fn import(core: &Core, blocks: &[Block]) {
    for b in blocks {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
}

fn tip(core: &Core) -> Snapshot {
    let h = core.hist.read();
    h.snaps.get(&h.tip_number()).unwrap().clone()
}

fn never_stopped() -> &'static [Snapshot] {
    static LIVE: OnceLock<Vec<Snapshot>> = OnceLock::new();
    LIVE.get_or_init(|| {
        let dir = scratch("gap-live");
        let core = open(&dir, NEVER, true);
        let mut out = vec![tip(&core)];
        for b in &vectors(CHECKPOINT)[1..] {
            import(&core, std::slice::from_ref(b));
            out.push(tip(&core));
        }
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(out[GAP - 1].signers.len(), 3);
        assert_eq!(out[GAP].signers.len(), 4);
        out
    })
}

fn sweep(disk: bool, checkpoints: &[usize], stops: &[usize]) {
    let blocks = vectors(CHECKPOINT);
    let live = never_stopped();
    for &every in checkpoints {
        let dir = scratch(&format!("gap-sweep-{disk}-{every}"));
        let mut core = open(&dir, every as u64, disk);
        let mut at = 0;
        for stop in stops.iter().copied().filter(|s| *s >= every) {
            import(&core, &blocks[at + 1..=every.max(at)]);
            core.set_trie_flush_interval(NEVER).unwrap();
            import(&core, &blocks[every.max(at) + 1..=stop]);
            at = stop;
            drop(core);
            core = open(&dir, NEVER, disk);
            assert_eq!(core.head().0, stop as u64);
            let replayed = if disk { 0 } else { stop - every };
            assert_eq!(core.evm_replayed, replayed as u64);
            for (n, snap) in &core.hist.read().snaps {
                assert_eq!(snap, &live[*n as usize], "every {every} stop {stop} at {n}");
            }
        }
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_disk_state_reopen_has_the_signers_of_a_node_that_never_stopped() {
    sweep(
        true,
        &[1000, GAP - 1, GAP, GAP + 1],
        &[
            GAP - 1,
            GAP,
            GAP + 1,
            GAP + 128,
            GAP + 129,
            GAP + 131,
            CHECKPOINT - 1,
            CHECKPOINT,
        ],
    );
}

#[test]
fn a_memory_state_reopen_has_the_signers_of_a_node_that_never_stopped() {
    sweep(false, &[GAP], &[GAP, GAP + 1, GAP + 129, CHECKPOINT]);
}

fn asked(core: &Core, header: &xone_primitives::Header) -> Vec<Address> {
    let mut h = core.hist.write();
    let id = std::mem::replace(&mut h.spec.chain_id, 50);
    let parent = h.tip().header.clone();
    let snap = h.snaps.get(&parent.number).unwrap().clone();
    let Ok(Context::V1(v)) = h.context(header, &parent, Some(&snap)) else {
        panic!("no V1 context");
    };
    h.spec.chain_id = id;
    v.checkpoint_signers
}

#[test]
fn a_reopened_node_asks_for_the_list_of_the_real_checkpoint_block() {
    let dir = scratch("gap-list");
    let blocks = vectors(CHECKPOINT);
    import(&open(&dir, 1000, true), &blocks[1..CHECKPOINT]);
    let core = open(&dir, 1000, true);
    let real = &blocks[CHECKPOINT].header;
    assert_eq!(
        asked(&core, real),
        masternodes_of(&real.extra_data).unwrap()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_checkpoint_saved_with_the_old_signers_is_repaired_on_reopen() {
    let blocks = vectors(CHECKPOINT);
    let live = never_stopped();
    for (saved, head) in [
        (GAP, GAP),
        (GAP + 1, GAP + 1),
        (GAP + 150, GAP + 150),
        (GAP + 150, CHECKPOINT - 1),
    ] {
        let dir = scratch("gap-repair");
        let xone = dir.join("xone");
        import(&open(&dir, saved as u64, true), &blocks[1..=head]);
        let mut ck = load_ckpt(&xone, saved as u64, |_| true).unwrap();
        assert_eq!(ck.number, saved as u64);
        assert_eq!(ck.signers, live[saved].get_signers());
        ck.signers = live[GAP - 1].get_signers();
        save_ckpt(&xone, &ck).unwrap();

        let core = open(&dir, NEVER, true);
        assert_eq!(core.evm_replayed, 0);
        assert_eq!(tip(&core), live[head], "saved {saved} head {head}");
        core.checkpoint().unwrap();
        drop(core);
        let ck = load_ckpt(&xone, head as u64, |_| true).unwrap();
        assert_eq!(ck.number, head as u64);
        assert_eq!(ck.signers, live[head].get_signers());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_gap_block_without_state_stops_the_reopen_only_while_its_signers_are_in_use() {
    let dir = scratch("gap-state");
    let blocks = vectors(1479);
    let live = never_stopped();
    let reopen = || try_open(Network::Apothem, &dir, NEVER, true, 200);
    import(&reopen().unwrap(), &blocks[1..=1477]);
    let e = reopen().err().unwrap().to_string();
    assert!(e.contains("within the last 200 blocks"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);

    import(&reopen().unwrap(), &blocks[1..=1478]);
    let core = reopen().unwrap();
    assert_eq!(core.evm_replayed, 0);
    assert_eq!(tip(&core).signers, live[1478].signers);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_reopened_v1_tail_takes_the_signers_of_the_gap_block() {
    let dir = scratch("gap-net2040");
    let blocks = vectors_of("net2040-0-899.jsonl.gz", 460);
    let open = || try_open(Network::Net2040, &dir, 400, true, Opts::default().retention).unwrap();
    import(&open(), &blocks[1..=440]);
    let xone = dir.join("xone");
    let mut ck = load_ckpt(&xone, 400, |_| true).unwrap();
    assert_eq!(ck.number, 400);
    let old = Address::repeat_byte(0xee);
    ck.signers.push(old);
    save_ckpt(&xone, &ck).unwrap();
    let live = {
        let core = open();
        assert!(tip(&core).signers.contains(&old));
        import(&core, &blocks[441..=460]);
        tip(&core)
    };
    assert!(!live.signers.contains(&old));
    let core = open();
    assert_eq!(core.evm_replayed, 0);
    assert_eq!(tip(&core).signers, live.signers);
    let _ = std::fs::remove_dir_all(&dir);
}
