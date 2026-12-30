#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod support;

use support::*;
use xone_db::fault::Pick;
use xone_fault::{Arm, Scratch};
use xone_sync::{
    chain::Outcome,
    store::{KillPoint, Store},
    testkit::Fault,
};

#[test]
fn a_kill_while_a_stored_side_block_runs_again_loses_neither_it_nor_the_head() {
    let mut p = Parts::new(true, 2, ["s1", "s2", "m3", "a3"], 64);
    let side = p.t.blocks["a3"].block.hash();
    p.exec.forgotten.insert(side);
    let mut hit = 0;
    for kp in KillPoint::ALL {
        for pick in [Pick::Nothing, Pick::Everything] {
            let what = format!("{kp:?} {pick:?}");
            let sc = Scratch::new("side-rerun");
            let chain = p.chain(p.fresh(&sc));
            for l in ["s1", "s2", "m3"] {
                chain.insert(p.t.block(l), 0).unwrap();
            }
            assert_eq!(chain.insert(p.t.block("a3"), 0).unwrap(), Outcome::Side);
            let ran = chain.executor().calls();
            assert_eq!(chain.insert(p.t.block("a3"), 0).unwrap(), Outcome::Side);
            assert_eq!(chain.executor().calls(), ran, "{what}");
            chain.set_head(2).unwrap();
            chain.with_store_mut(|s| s.arm(kp, Fault::Kill, 0));
            let killed = chain.insert(p.t.block("a3"), 0).is_err();
            hit += usize::from(killed);
            assert_eq!(chain.executor().calls(), ran + 1, "{what}");

            let (chain, _) = p.reopen(&sc, chain.into_store(), pick).unwrap();
            let head = label_of(&p.t, chain.head().1);
            assert!(head == "a3" || (killed && head == "s2"), "{what}: {head}");
            assert!(chain.with_store(|s| s.record(side).is_some()), "{what}");
            consistent(&chain, &p.t);
            chain.insert(p.t.block("a3"), 0).unwrap();
            assert_eq!(chain.head(), (3, side), "{what}");
            consistent(&chain, &p.t);
            chain.with_store(|s| assert_eq!(s.side_count(), 0, "{what}"));
        }
    }
    assert!(hit >= 16, "{hit}");
}
