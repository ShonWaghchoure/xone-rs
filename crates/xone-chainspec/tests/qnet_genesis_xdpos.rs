#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test
//! QNet 5051: the `config.XDPoS` section of the published `genesis/qnet.json` (read by geth-XDC
//! style clients) must equal the `xdpos` values of `genesis/qnet-forks.json` (read by xOneRS).
//! Compare the XDPoS section separately because it is outside the genesis hash.

use alloy_primitives::b256;
use serde_json::Value;
use xone_chainspec::{load, load_custom, Network, QNET_CHAIN_ID};

const FORKS: &str = include_str!("../genesis/qnet-forks.json");

fn num(v: &Value) -> u64 {
    // `switchBlock` is a string in the fork table and a number in the genesis file.
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .expect("number")
}

#[test]
fn qnet_and_legacy_dev_tables_load_the_same_5051_spec() {
    let spec = load(Network::Qnet, FORKS).unwrap();
    assert_eq!(spec.chain_id, QNET_CHAIN_ID);
    assert_eq!(load_custom(FORKS).unwrap(), spec);

    let mut table: Value = serde_json::from_str(FORKS).unwrap();
    let networks = table["networks"].as_object_mut().unwrap();
    let row = networks.remove("qnet").unwrap();
    networks.insert("dev".into(), row);
    let legacy = table.to_string();
    assert_eq!(load(Network::Qnet, &legacy).unwrap(), spec);
    assert_eq!(load_custom(&legacy).unwrap(), spec);

    table["networks"]["other"] = table["networks"]["dev"].clone();
    assert!(load(Network::Qnet, &table.to_string()).is_err());
    table["networks"].as_object_mut().unwrap().remove("other");

    // A different private chain may also have a row named dev.
    table["networks"]["dev"]["chainId"] = "5052".into();
    assert!(load(Network::Qnet, &table.to_string()).is_err());
}

#[test]
fn qnet_genesis_xdpos_equals_fork_table() {
    let g: Value = serde_json::from_str(include_str!("../genesis/qnet.json")).unwrap();
    let f: Value = serde_json::from_str(FORKS).unwrap();
    let (g, f) = (&g["config"]["XDPoS"], &f["networks"]["qnet"]["xdpos"]);
    for k in [
        "period",
        "epoch",
        "reward",
        "rewardCheckpoint",
        "gap",
        "foudationWalletAddr",
    ] {
        assert!(!f[k].is_null(), "fork table lacks {k}");
        assert_eq!(g[k], f[k], "XDPoS.{k}");
    }
    let (gv, fv) = (&g["v2"], &f["v2"]);
    assert_eq!(
        num(&gv["switchBlock"]),
        num(&fv["switchBlock"]),
        "v2.switchBlock"
    );
    assert_eq!(gv["SwitchEpoch"], fv["switchEpoch"], "v2.switchEpoch");
    let (ga, fa) = (
        gv["allConfigs"].as_object().unwrap(),
        fv["allConfigs"].as_object().unwrap(),
    );
    assert_eq!(
        ga.keys().collect::<Vec<_>>(),
        fa.keys().collect::<Vec<_>>(),
        "allConfigs rounds"
    );
    for (round, fc) in fa {
        for (k, fval) in fc.as_object().unwrap() {
            assert_eq!(&ga[round][k], fval, "allConfigs[{round}].{k}");
        }
        assert_eq!(&ga[round], fc, "allConfigs[{round}]");
    }
    // `v2.config` is geth's CurrentConfig at genesis: the round-0 entry.
    assert_eq!(gv["config"], fa["0"], "v2.config");
    assert_eq!(
        fa.keys().collect::<Vec<_>>(),
        ["0", "1800"],
        "round 0, and the Apothem tiered config from round 1800 (block 2700)"
    );
}

#[test]
fn qnet_genesis_hash_is_the_canonical_reset_genesis() {
    let n = Network::Qnet;
    let spec = n.spec();
    assert_eq!(spec.pq_tx_block, xone_chainspec::ForkBlock::Never);
    assert_eq!(spec.genesis_hash, n.genesis().unwrap().hash(&spec).unwrap());
    assert_eq!(
        spec.genesis_hash,
        b256!("49c4c4928a2cda5bb846c4e12b36f916812b5d81bc6247a75f8a7f5baebcb294")
    );
    if cfg!(feature = "pq-devnet") {
        assert_eq!(
            spec.pq_fixed_verify_block,
            xone_chainspec::ForkBlock::At(5400)
        );
        assert_eq!(
            spec.restricted_ecrecover,
            xone_chainspec::ForkBlock::At(7200)
        );
        assert_eq!(spec.time_fork("bogota"), Some(1_765_148_583));
        assert!(spec.frame_fee_burn);
        assert_eq!(
            spec.pq_v05_stage4_block,
            xone_chainspec::ForkBlock::At(8100)
        );
        assert_eq!(
            spec.pq_registry_upgrade_block,
            xone_chainspec::ForkBlock::At(5400)
        );
    }
}

#[test]
fn qnet_pq_registry_upgrade_runtime_is_pinned() {
    let pinned = include_str!("../../xone-consensus/contracts/PQRegistry.bin-runtime")
        .trim()
        .trim_start_matches("0x");
    let bytes = alloy_primitives::hex::decode(pinned).expect("valid hex runtime");
    assert_eq!(
        bytes.len(),
        22_267,
        "pinned PQRegistry.bin-runtime byte size"
    );
    assert_eq!(
        alloy_primitives::keccak256(&bytes),
        b256!("be312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e")
    );
}
