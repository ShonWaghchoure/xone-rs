#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used)]
//! A chain born at WP v0.6 (`pqV06NativeBlock`): the first V2 epoch, opened by block `switch + 1`,
//! takes its leanSig keys from its gap block inside the V1 segment, and the block that opens it is
//! sealed with leanSig at r0 = 1, with no earlier leanSig epoch.

use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::v2::hybrid::{keys_required, leansig_switch_origin, seal_leansig, Family};
use xone_primitives::Header;

const EPOCH: u64 = 90;
const GAP: u64 = 45;
const SWITCH: u64 = 90;

fn spec(native: bool) -> ChainSpec {
    let mut s = Network::Devnet.spec();
    s.set_pq_devnet(true);
    s.xdpos.epoch = EPOCH;
    s.xdpos.gap = GAP;
    s.xdpos.v2.as_mut().unwrap().switch_block = SWITCH;
    s.pq_consensus_block = ForkBlock::At(SWITCH);
    s.pq_leansig_consensus_block = ForkBlock::At(SWITCH);
    s.pq_v05_stage1_block = ForkBlock::At(1);
    s.pq_v05_stage2_block = ForkBlock::At(SWITCH);
    s.pq_v05_stage3_block = ForkBlock::At(SWITCH + 1);
    if native {
        s.pq_v06_native_block = ForkBlock::At(SWITCH);
    }
    s
}

#[test]
fn the_first_v2_epoch_needs_its_keys_only_on_a_native_chain() {
    let native = spec(true);
    assert!(
        keys_required(&native, SWITCH - GAP),
        "first epoch gap block"
    );
    assert!(keys_required(&native, SWITCH + EPOCH - GAP), "later epoch");
    assert!(!keys_required(&native, 0), "V1 blocks stay classical");
    assert!(!keys_required(&native, SWITCH - GAP - 1));
    // the same rows without the native row: the first V2 epoch is classical (chain 5151)
    assert!(!keys_required(&spec(false), SWITCH - GAP));
}

#[test]
fn the_first_epoch_is_a_leansig_family_epoch() {
    let s = spec(true);
    assert_eq!(Family::of_epoch(&s, 1), Family::LeanSig);
}

/// The V2 switch block itself is the last V1 block: it names no r0.
#[test]
fn the_switch_block_names_no_r0_and_the_block_after_it_is_sealed_with_leansig() {
    let s = spec(true);
    let h = |n| Header {
        number: n,
        ..Default::default()
    };
    assert_eq!(leansig_switch_origin(&s, &h(SWITCH)), None);
    // block switch + 1 opens the first V2 epoch: its parent's switch is the V2 switch block, which
    // is a leanSig window by the row yet no leanSig epoch
    let first = h(SWITCH + 1);
    let seal = seal_leansig(&s, &first, SWITCH, Some(7));
    // the activation block names its own r0 (None here: the header has no QC fields), never the
    // recorded one
    assert_eq!(
        seal,
        Some(None),
        "an activation block never takes a recorded r0"
    );
}
