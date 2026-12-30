#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]

mod support;

use support::*;
use xone_db::fault::{MemDir, Pick};
use xone_fault::{anchored, cfg, Arm as _, Scratch};
use xone_sync::{chain::Chain, mdbx::MdbxStore, store::KillPoint, testkit::Fault};

const LABELS: [&str; 9] = ["m1", "m2", "m3", "m4", "m5", "m6", "m7", "m8", "m9"];

#[test]
fn a_kill_in_a_rewind_leaves_the_old_pointers_or_all_the_new_ones() {
    let p = Parts::new(true, 0, LABELS, 4);
    let (mut old_seen, mut new_seen) = (0, 0);
    for disk_state in [false, true] {
        let cfg = || {
            let mut c = cfg(p.retention, p.bpf);
            c.disk_state = disk_state;
            c
        };
        for point in [
            KillPoint::U3a,
            KillPoint::U3b,
            KillPoint::U4a,
            KillPoint::U4b,
        ] {
            for pick in [Pick::Everything, Pick::Nothing] {
                let scratch = Scratch::new("rewind");
                let g = p.t.blocks["s0"].block.header.clone();
                let chain = p.chain(anchored(
                    &scratch,
                    MemDir::new(),
                    g,
                    Default::default(),
                    cfg(),
                ));
                for l in LABELS {
                    chain.insert(p.t.block(l), 0).unwrap();
                }
                let old = (chain.head(), chain.committed());
                let committed = chain.committed_at(4).unwrap();
                assert!(old.1.is_some_and(|c| c.number > 4));
                let new = ((4, p.t.hash("m4")), committed);
                let r = chain.with_store_mut(|s| {
                    s.arm(point, Fault::Kill, 0);
                    s.rewind_below_committed(4, committed)
                });
                assert!(r.is_err(), "{point:?}");
                let (path, dir) = chain.into_store().into_parts();
                let store = MdbxStore::open(&path, dir.crash(pick), cfg()).unwrap();
                let (chain, _) =
                    Chain::open(p.spec.clone(), store, p.exec.clone(), accept as Accept).unwrap();
                let got = (chain.head(), chain.committed());
                if point == KillPoint::U3a {
                    assert_eq!(got, old, "{point:?}");
                    old_seen += 1;
                    chain
                        .with_store_mut(|s| s.rewind_below_committed(4, committed))
                        .unwrap();
                } else {
                    new_seen += 1;
                }
                assert_eq!((chain.head(), chain.committed()), new, "{point:?}");
                assert_state_of(&chain, &p.t, "m4");
                for l in &LABELS[4..] {
                    chain.insert(p.t.block(l), 0).unwrap();
                }
                assert_eq!((chain.head(), chain.committed()), old);
            }
        }
    }
    assert_eq!((old_seen, new_seen), (4, 12));
}
