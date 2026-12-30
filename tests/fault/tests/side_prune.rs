#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod support;
use std::collections::BTreeSet;

use support::*;
use xone_db::{fault::Pick, Durability};
use xone_fault::{Arm, Scratch};
use xone_sync::{
    chain::{side_prune::SIDE_SERVE_DEPTH, Outcome},
    store::{KillPoint, Store},
    testkit::Fault,
};

const SIDES: u64 = 10;
const STEP: usize = 4;

fn parts(v2: bool, last: u64, retention: u64) -> Parts {
    let main = (3..=last).map(|n| format!("m{n}"));
    let side = (3..3 + SIDES).map(|n| format!("a{n}"));
    let shared = ["s1", "s2"].map(str::to_owned);
    let labels: Vec<String> = shared.into_iter().chain(main).chain(side).collect();
    let mut p = Parts::new(v2, 2, labels, 64);
    p.retention = retention;
    p
}

fn grow(p: &Parts, chain: &MChain, last: u64) {
    for l in ["s1", "s2"] {
        chain.insert(p.t.block(l), 0).unwrap();
    }
    for n in 3..=last {
        chain.insert(p.t.block(&format!("m{n}")), 0).unwrap();
        if n < 3 + SIDES {
            let out = chain.insert(p.t.block(&format!("a{n}")), 0).unwrap();
            let side = matches!(out, Outcome::Side);
            assert_eq!(side, p.spec.xdpos.v2.is_some(), "a{n}: {out:?}");
        }
    }
}

fn held(p: &Parts, chain: &MChain) -> BTreeSet<String> {
    chain.with_store(|s| {
        s.sides()
            .iter()
            .map(|(hash, _, _)| label_of(&p.t, *hash))
            .collect()
    })
}

fn from(first: u64) -> BTreeSet<String> {
    (first..3 + SIDES).map(|n| format!("a{n}")).collect()
}

#[test]
fn a_crash_at_any_step_of_the_pruning_leaves_a_store_that_finishes_it() {
    let last = 3 + SIDES + SIDE_SERVE_DEPTH + 4;
    let p = parts(true, last + 1, 200);
    let points = [
        (KillPoint::K14, Fault::Kill, false),
        (KillPoint::K14, Fault::Io, false),
        (KillPoint::K16, Fault::Kill, true),
    ];
    for (point, fault, committed) in points {
        for done in 0..3u64 {
            let what = format!("{point:?} {fault:?} after {done} steps");
            let sc = Scratch::new("side-prune");
            let chain = p.chain(p.fresh(&sc));
            grow(&p, &chain, last);
            assert_eq!(held(&p, &chain), from(3), "{what}");
            let head = chain.head();
            for _ in 0..done {
                assert_eq!(chain.prune_sides(None, STEP, true).unwrap(), Some(STEP));
            }
            let mut store = chain.into_store();
            store.arm(point, fault, 0);
            let chain = p.chain(store);
            assert!(chain.prune_sides(None, STEP, true).is_err(), "{what}");
            let store = chain.into_store();
            assert_ne!(store.durability(), Durability::Durable, "{what}");

            let (chain, _) = p.reopen(&sc, store, Pick::Nothing).unwrap();
            let gone = (done + u64::from(committed)) * STEP as u64;
            assert_eq!(held(&p, &chain), from(3 + gone.min(SIDES)), "{what}");
            assert_eq!(chain.head(), head, "{what}");
            consistent(&chain, &p.t);
            while chain.prune_sides(None, STEP, true).unwrap() != Some(0) {}
            assert_eq!(held(&p, &chain), BTreeSet::new(), "{what}");

            let (chain, _) = p.reopen(&sc, chain.into_store(), Pick::Nothing).unwrap();
            assert_eq!(held(&p, &chain), BTreeSet::new(), "{what}");
            chain
                .insert(p.t.block(&format!("m{}", last + 1)), 0)
                .unwrap();
            assert_eq!(consistent(&chain, &p.t), format!("m{}", last + 1), "{what}");
        }
    }
}

#[test]
fn without_a_committed_block_the_lowest_unwindable_block_decides() {
    let retention = 16;
    let last = SIDE_SERVE_DEPTH + 8 + retention;
    let p = parts(false, last, retention);
    let sc = Scratch::new("side-prune-v1");
    let chain = p.chain(p.fresh(&sc));
    grow(&p, &chain, last);
    let (committed, floor) = chain.with_store(|s| (s.committed(), s.unwind_floor()));
    assert!(committed.is_none());
    let first = floor.saturating_sub(SIDE_SERVE_DEPTH) + 1;
    assert_eq!((floor, first), (last - retention, 9));
    assert_eq!(held(&p, &chain), from(3));
    while chain.prune_sides(None, STEP, true).unwrap() != Some(0) {}
    assert_eq!(held(&p, &chain), from(first));
    chain.set_head(floor).unwrap();
    assert_eq!(chain.head().0, floor);
    consistent(&chain, &p.t);
}
