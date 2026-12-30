#![allow(clippy::unwrap_used)]
//! `pqV06NativeBlock`: a chain born at WP v0.6. One row at the V2 switch block stands for the stage
//! rows and the two consensus rows. Devnet only; refused beside a stage row.
#![cfg(feature = "pq-devnet")]

use serde_json::{json, Value};
use xone_chainspec::{ChainSpec, ForkBlock, Network, PqMigrationStage};

const NATIVE: &str = "pqV06NativeBlock";
/// The V2 switch block of the net2040 genesis (epoch 900, gap 450).
const SWITCH: u64 = 10_800;

fn base() -> Value {
    let mut g: Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    for (k, v) in [
        ("pqBlock", SWITCH),
        ("pqVerifyBlock", SWITCH + 1),
        ("pqVerifyExtendedBlock", SWITCH + 1),
        ("pqLeanSigV06Block", SWITCH + 1),
        (NATIVE, SWITCH),
    ] {
        g["config"][k] = json!(v);
    }
    g
}

fn load(g: &Value) -> Result<ChainSpec, xone_chainspec::Error> {
    ChainSpec::from_genesis_json(&g.to_string())
}

fn err_of(g: &Value) -> String {
    match load(g) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

#[test]
fn the_native_row_stands_for_the_stage_and_consensus_rows() {
    let spec = load(&base()).unwrap();
    assert_eq!(spec.pq_v06_native_block, ForkBlock::At(SWITCH));
    // registry hooks from block 1, post-quantum consensus from the first V2 epoch, ECDSA frozen
    // from the first V2 block
    assert_eq!(spec.pq_v05_stage1_block, ForkBlock::At(1));
    assert_eq!(spec.pq_v05_stage2_block, ForkBlock::At(SWITCH));
    assert_eq!(spec.pq_v05_stage3_block, ForkBlock::At(SWITCH + 1));
    assert_eq!(spec.pq_v05_stage4_block, ForkBlock::Never);
    assert_eq!(spec.pq_consensus_block, ForkBlock::At(SWITCH));
    assert_eq!(spec.pq_leansig_consensus_block, ForkBlock::At(SWITCH));
    assert_eq!(spec.pq_migration_stage(0), PqMigrationStage::Inactive);
    assert_eq!(
        spec.pq_migration_stage(1),
        PqMigrationStage::Stage1Registration
    );
    // the first V2 epoch is a leanSig epoch whose gap block is in the V1 segment
    let gap = SWITCH - 450;
    assert_eq!(spec.pq_v06_native_first_gap(), Some(gap));
    assert!(spec.is_pq_consensus_gap(gap) && spec.is_pq_leansig_consensus_gap(gap));
    assert!(!spec.is_pq_leansig_consensus_gap(gap - 1));
}

#[test]
fn without_the_row_nothing_is_derived() {
    let mut g = base();
    g["config"].as_object_mut().unwrap().remove(NATIVE);
    g["config"].as_object_mut().unwrap().remove("pqBlock");
    g["config"]["pqVerifyBlock"] = Value::Null;
    g["config"]["pqVerifyExtendedBlock"] = Value::Null;
    g["config"]["pqLeanSigV06Block"] = Value::Null;
    let spec = load(&g).unwrap();
    assert_eq!(spec.pq_v06_native_block, ForkBlock::Never);
    assert_eq!(spec.pq_v06_native_first_gap(), None);
    assert_eq!(spec.pq_v05_stage1_block, ForkBlock::Never);
    assert_eq!(spec.pq_leansig_consensus_block, ForkBlock::Never);
}

#[test]
fn a_stage_row_beside_the_native_row_is_refused() {
    for key in [
        "pqV05Stage1Block",
        "pqV05Stage2Block",
        "pqV05Stage3Block",
        "pqV05Stage4Block",
        "pqDevnet",
    ] {
        let mut g = base();
        g["config"][key] = json!(SWITCH + 5);
        let e = err_of(&g);
        assert!(e.contains(NATIVE) && e.contains(key), "{key}: {e}");
    }
    // a consensus row that disagrees with the native row
    for key in ["pqConsensusBlock", "pqLeanSigConsensusBlock"] {
        let mut g = base();
        g["config"][key] = json!(SWITCH + 900);
        assert!(err_of(&g).contains(key), "{key}");
    }
}

#[test]
fn the_native_row_must_be_the_v2_switch_block() {
    for bad in [SWITCH - 900, SWITCH + 900, SWITCH + 1] {
        let mut g = base();
        g["config"][NATIVE] = json!(bad);
        let e = err_of(&g);
        assert!(
            e.contains(NATIVE) && e.contains("V2 switch block"),
            "{bad}: {e}"
        );
    }
}

#[test]
fn the_native_row_is_refused_on_chain_ids_50_and_51() {
    for id in [50u64, 51] {
        let mut g = base();
        g["config"]["chainId"] = json!(id);
        let e = err_of(&g);
        assert!(
            e.contains(NATIVE) && e.contains(&format!("chain id {id}")),
            "{id}: {e}"
        );
    }
}
