#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
//! The absent-slot filter (`--state.slot-filter-mb`) over a disk-state store: it covers every slot
//! row through imports and a reorg, a clean stop keeps it, and after a crash or damage it is
//! refused and every read comes from the tables.

mod support;
use std::sync::atomic::Ordering::Relaxed;

use alloy_primitives::B256;
use support::*;
use xone_db::{
    fault::{MemDir, Pick},
    mdbx::T,
    slotfilter,
};
use xone_fault::{anchored, cfg, Scratch};
use xone_sync::{chain::Chain, mdbx::MdbxStore};

const MAIN: [&str; 10] = ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10"];
/// A fork off `s3` that outgrows `s1..s6`.
const FORK: [&str; 4] = ["m4", "m5", "m6", "m7"];
const MB: u32 = 1;

fn covered(c: &MChain) {
    let env = c.with_store(|s| s.env());
    let filter = env.slot_filter().expect("attached");
    let rows = env
        .read()
        .unwrap()
        .range(T::HashedStorages, &[], None)
        .unwrap();
    for (k, _) in &rows {
        let (ha, hs) = (B256::from_slice(&k[..32]), B256::from_slice(&k[32..]));
        assert!(filter.may_contain(&ha, &hs), "false negative {ha} {hs}");
    }
}

/// The process start: the store opens, the filter is attached before anything writes, then resume.
fn restart(p: &Parts, c: MChain) -> (MChain, Result<(), String>) {
    let (path, dir) = c.into_store().into_parts();
    let mut config = cfg(p.retention, p.bpf);
    config.disk_state = true;
    let store = MdbxStore::open(&path, dir.crash(Pick::Everything), config).unwrap();
    let attached = store.attach_slot_filter(MB);
    let (c, _) = Chain::open(
        p.spec.clone(),
        store,
        p.exec.clone(),
        accept as support::common::Accept,
    )
    .unwrap();
    (c, attached)
}

#[test]
fn the_filter_covers_every_slot_and_is_refused_after_a_crash_or_damage() {
    let p = Parts::new(false, 3, MAIN.iter().chain(&FORK), 4);
    let sc = Scratch::new("slot-filter");
    let mut config = cfg(p.retention, p.bpf);
    config.disk_state = true;
    let g = &p.t.blocks["s0"];
    let store = anchored(
        &sc,
        MemDir::new(),
        g.block.header.clone(),
        Default::default(),
        config,
    );
    store.attach_slot_filter(MB).unwrap();
    let c = p.chain(store);
    for l in MAIN[..6].iter().chain(&FORK) {
        c.insert(p.t.block(l), 0).unwrap();
        covered(&c);
        consistent(&c, &p.t);
    }
    assert!(slotfilter::HITS.load(Relaxed) > 0, "the filter answered");

    // a clean stop: the file is taken at the next start
    c.with_store(|s| s.save_slot_filter()).unwrap();
    let (c, attached) = restart(&p, c);
    attached.unwrap();
    covered(&c);
    consistent(&c, &p.t);

    // blocks, then a stop without a save (a crash): the old file is refused
    for l in &MAIN[6..] {
        c.insert(p.t.block(l), 0).unwrap();
        covered(&c);
    }
    let (c, attached) = restart(&p, c);
    assert!(attached.unwrap_err().contains("stale"));
    assert!(c.with_store(|s| s.env()).slot_filter().is_none());
    consistent(&c, &p.t);

    // rebuilt, then damaged: refused, and the reads are still right
    c.with_store(|s| s.build_slot_filter(MB)).unwrap();
    let file = sc.path().join(slotfilter::FILE_NAME);
    let good = std::fs::read(&file).unwrap();
    let (c, attached) = restart(&p, c);
    attached.unwrap();
    covered(&c);
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    std::fs::write(&file, bad).unwrap();
    let (c, attached) = restart(&p, c);
    assert!(attached.unwrap_err().contains("checksum"));
    consistent(&c, &p.t);
}
