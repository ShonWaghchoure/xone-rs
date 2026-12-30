#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The snap bootstrap (`services::snap_sync`) talks to peers before `build` starts the node, so it
//! must set the PQ message caps first. When it did not, a joiner held every vote, timeout and sync
//! info of a PQ chain to the classical caps and dropped each peer as Oversized. The caps are
//! process-wide, so this test has its own process.

use xone_chainspec::{
    Network, PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyMode,
    PolicyPair, PqPolicy,
};
use xone_node::{lifecycle::Shutdown, services::snap_sync, Config};

#[test]
fn snap_sync_sets_the_pq_message_caps_before_it_talks_to_peers() {
    let mut spec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    spec.xdpos.max_masternodes_v2 = 4;
    let pair = PolicyPair::EcdsaMlDsa65;
    spec.pq_policy = Some(PqPolicy {
        version: 1,
        consensus: PolicyConsensus {
            pair,
            mode: PolicyMode::Hybrid,
            aggregate: PolicyAggregate::None,
        },
        accounts: PolicyAccounts {
            schemes: vec![pair.scheme_id()],
            mode: PolicyMode::Hybrid,
        },
        min_category: 3,
        activation: PolicyActivation {
            registration: 1800,
            hybrid: 3600,
            pq_only: None,
        },
    });
    assert!(xone_primitives::pq_limits::active().is_none());
    let genesis = Network::Devnet.genesis().unwrap();
    snap_sync(
        &Config::default(),
        &spec,
        &genesis,
        "t",
        &Shutdown::default(),
    )
    .unwrap();
    let l = xone_primitives::pq_limits::active().expect("PQ limits are active");
    // a hybrid vote is far over the classical 1 KiB
    assert!(l.vote > 1024, "{}", l.vote);
}
