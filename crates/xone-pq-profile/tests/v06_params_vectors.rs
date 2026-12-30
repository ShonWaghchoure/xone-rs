//! Known-answer vector tests for the white paper v0.6 leaf-binding rule and parameter profile.
//!
//! The normative v0.6 rule reserves leaf 0 for proof of possession:
//! `leaf = 1 + (round - activation_round) * 4 + msg_type`.

use std::path::PathBuf;
use xone_pq_profile::msg::{Kind, LeafError, LeafRule};
use xone_pq_profile::v06::{
    domain_preimage_literal, domain_preimage_with_chain_id, encode_base8_digits,
    validate_base8_digits, V06LeafRule, V06MsgType, V06_LEAVES_PER_ROUND, V06_POP_LEAF,
    V06_PROFILE,
};

const LEAF_RULE_V06: &str = "spec/pq/vectors/leaf_rule_v06.tsv";

fn parse_expected(s: &str) -> Result<u32, LeafError> {
    match s {
        "reject:BeforeOrigin" => Err(LeafError::BeforeOrigin),
        "reject:UnassignedSlot" => Err(LeafError::UnassignedSlot),
        "reject:Overflow" => Err(LeafError::Overflow),
        "reject:PastLastLeaf" => Err(LeafError::PastLastLeaf),
        num => Ok(num
            .parse::<u32>()
            .unwrap_or_else(|e| panic!("bad u32 {num}: {e}"))),
    }
}

#[test]
fn v06_leaf_rule_vectors_match_shared_tsv() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(LEAF_RULE_V06);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut rows = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        assert_eq!(cols.len(), 5, "expected 5 columns: {trimmed}");
        let round: u64 = cols[0].parse().unwrap_or_else(|e| panic!("round: {e}"));
        let activation: u64 = cols[1]
            .parse()
            .unwrap_or_else(|e| panic!("activation: {e}"));
        let slot: u64 = cols[2].parse().unwrap_or_else(|e| panic!("slot: {e}"));
        let exp_lit = parse_expected(cols[3]);
        let exp_pop = parse_expected(cols[4]);

        let pop = V06LeafRule::with_pop_leaf_zero(activation);
        assert_eq!(
            pop.leaf_for_slot(round, slot),
            exp_pop,
            "normative row: {trimmed}"
        );
        // The literal paper formula is the normative leaf minus the +1 PoP offset, and the
        // normative leaf is never the proof-of-possession leaf 0.
        match (exp_lit, exp_pop) {
            (Ok(l), Ok(p)) => {
                assert_eq!(p, l + 1, "offset row: {trimmed}");
                assert_ne!(p, V06_POP_LEAF, "leaf 0 row: {trimmed}");
                if let Some(msg_type) = u8::try_from(slot).ok().and_then(V06MsgType::from_code) {
                    assert_eq!(pop.check_consensus_leaf(p, round, msg_type), Ok(()));
                    assert_eq!(
                        pop.check_consensus_leaf(V06_POP_LEAF, round, msg_type),
                        Err(LeafError::BeforeOrigin),
                        "leaf 0 must be rejected: {trimmed}"
                    );
                }
            }
            (Err(_), Err(_)) => {}
            // The only accepted literal leaf that the +1 rule pushes past u32::MAX.
            (Ok(_), Err(e)) => assert_eq!(e, LeafError::PastLastLeaf, "edge row: {trimmed}"),
            (Err(e), Ok(_)) => panic!("normative accepted a rejected literal row {trimmed}: {e:?}"),
        }
        rows += 1;
    }
    assert_eq!(rows, 37, "unexpected vector row count");
}

#[test]
fn v06_and_v05_leaf_order_delta_is_deterministic() {
    let v05 = LeafRule {
        origin_round: 100,
        stride: 3,
        epoch_len: 900,
        gap_len: 450,
    };
    let v06_pop = V06LeafRule::with_pop_leaf_zero(100);

    assert_eq!(v05.leaf_for_slot(100, v05.slot(Kind::Vote, 0)), Ok(1));
    assert_eq!(v05.leaf_for_slot(100, v05.slot(Kind::Timeout, 0)), Ok(2));
    assert_eq!(v05.leaf_for_slot(100, v05.slot(Kind::Seal, 0)), Ok(3));

    assert_eq!(v06_pop.leaf(100, V06MsgType::Seal), Ok(1));
    assert_eq!(v06_pop.leaf(100, V06MsgType::Vote), Ok(2));
    assert_eq!(v06_pop.leaf(100, V06MsgType::Timeout), Ok(3));
}

#[test]
fn v06_deterministic_signing_inputs_and_encoding() {
    assert_eq!(V06_PROFILE.winternitz_base, 8);
    assert_eq!(V06_PROFILE.winternitz_dimension, 46);
    assert_eq!(V06_PROFILE.log_lifetime, 32);

    let payload = [0x42u8; 32];
    let p1 = domain_preimage_literal(V06MsgType::Seal, &payload);
    let p2 = domain_preimage_literal(V06MsgType::Seal, &payload);
    assert_eq!(p1, p2);

    let c1 = domain_preimage_with_chain_id(5051, V06MsgType::Vote, &payload);
    let c2 = domain_preimage_with_chain_id(5051, V06MsgType::Vote, &payload);
    assert_eq!(c1, c2);
    assert_ne!(
        c1,
        domain_preimage_with_chain_id(50, V06MsgType::Vote, &payload)
    );

    let digits = encode_base8_digits(&payload);
    assert!(validate_base8_digits(&digits));
}

/// The v0.6 leaf rule is stride 4: seal, vote, timeout and the epoch attestation each get one
/// leaf per round, and the next round starts four leaves later. With stride 3 the epoch
/// attestation of round `r` would share a leaf with the seal of round `r + 1`.
#[test]
fn v06_leaf_rule_is_stride_four_with_a_distinct_epoch_attestation_slot() {
    assert_eq!(V06_LEAVES_PER_ROUND, 4);
    let rule = V06LeafRule::with_pop_leaf_zero(10);
    assert_eq!(rule.leaf(10, V06MsgType::Seal), Ok(1));
    assert_eq!(rule.leaf(10, V06MsgType::Vote), Ok(2));
    assert_eq!(rule.leaf(10, V06MsgType::Timeout), Ok(3));
    assert_eq!(rule.leaf_for_slot(10, 3), Ok(4), "epoch attestation slot");
    assert_eq!(rule.leaf(11, V06MsgType::Seal), Ok(5));
    assert_eq!(rule.leaf_for_slot(10, 4), Err(LeafError::UnassignedSlot));
    // Every (round, slot) pair of a range maps to its own leaf, and leaf 0 never appears.
    let mut seen = std::collections::BTreeSet::new();
    for round in 10..40 {
        for slot in 0..V06_LEAVES_PER_ROUND {
            let leaf = rule
                .leaf_for_slot(round, slot)
                .unwrap_or_else(|e| panic!("{e:?}"));
            assert_ne!(leaf, V06_POP_LEAF);
            assert_eq!(u64::from(leaf), 1 + (round - 10) * 4 + slot);
            assert!(seen.insert(leaf), "leaf {leaf} used twice");
        }
    }
}
