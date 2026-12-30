#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
#![allow(clippy::disallowed_types, clippy::disallowed_methods)] // test only: one key build per process (OnceLock) and UPDATE_VECTORS
//! WP v0.6 leanSig consensus switch (`pqLeanSigConsensusBlock`, devnet only): signing and
//! verification of votes, timeouts, QCs, TCs and seals dispatched by the scheme id of the epoch's
//! `PQRegistry` snapshot. Before the row ML-DSA-65 counts; from the row only leanSig `0x0017`
//! does, at leaf `1 + 4 * (round - activation_round) + msg_type`.
//! The row takes effect at the first epoch-switch block at or above it (the activation switch
//! block); `activation_round` (r0) is the round of that block's quorum certificate plus one.
//! Golden vectors: `spec/pq/vectors/leansig_consensus_v06.json` (regenerate with
//! `UPDATE_VECTORS=1`, the signatures are deterministic).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::v2::cert::{self, Scheme as _, TcContext};
use xone_consensus::v2::hybrid::{self, Family, PqKey, LEANSIG};
use xone_consensus::v2::pq_registry_a1::key_hash;
use xone_consensus::v2::pq_registry_a1::{
    candidate_genesis_writes, mapping_address_slot, solidity_bytes_writes, struct_field_slot,
    PQ_REGISTRY_A1_ADDRESS, SLOT_CANDIDATE_RECORD,
};
use xone_evm::pq_leansig::{consensus_leaf, consensus_message, SigningKey};
use xone_primitives::pq_registry::Role;
use xone_primitives::{BlockInfo, Domain, ExtraFieldsV2, Header, QuorumCert, TimeoutCert};
use xone_state::testkit::MemState;

/// The row: a multiple of the epoch length (90).
const ROW: u64 = 900;
/// First round whose leaves count (the round of the row's epoch switch block).
const ORIGIN: u64 = 1_000;
const ROUND: u64 = 1_005;
/// Registry epoch indices and their gap blocks (switch block - 45).
const E_BEFORE: u64 = 9;
const E_ROW: u64 = 10;
const GAP_BEFORE: u64 = 9 * 90 - 45;
const GAP_ROW: u64 = 10 * 90 - 45;

fn spec(row: Option<u64>) -> ChainSpec {
    let mut s = Network::Devnet.spec();
    s.set_pq_devnet(true);
    s.xdpos.epoch = 90;
    s.xdpos.gap = 45;
    s.pq_consensus_block = ForkBlock::At(0);
    s.pq_v05_stage1_block = ForkBlock::At(1);
    s.pq_v05_stage2_block = ForkBlock::At(1);
    s.pq_v05_stage3_block = ForkBlock::At(1);
    s.pq_v05_stage4_block = ForkBlock::At(1);
    s.pq_leansig_consensus_block = row.map_or(ForkBlock::Never, ForkBlock::At);
    s
}

struct Val {
    who: Address,
    ml: PqKey,
    ls: &'static Mutex<SigningKey>,
    ls_pk: Vec<u8>,
}

/// The three leanSig keys, built once (a key build hashes 2^17 one-time keys).
static KEYS: OnceLock<Vec<(Mutex<SigningKey>, Vec<u8>)>> = OnceLock::new();

fn val(i: u8) -> Val {
    let keys = KEYS.get_or_init(|| {
        (0..3u8)
            .map(|i| {
                let k = SigningKey::from_seed([0x40 + i; 32], 0, 4_000).unwrap();
                let pk = k.public_key();
                (Mutex::new(k), pk)
            })
            .collect()
    });
    let (ls, pk) = &keys[usize::from(i)];
    Val {
        who: Address::repeat_byte(0xa0 + i),
        ml: PqKey::from_seed(&[i + 1; 32]),
        ls_pk: pk.clone(),
        ls,
    }
}

/// Registry state: every validator has an ML-DSA-65 key from epoch 0; the validators in `rotated`
/// staged a leanSig key (`rotateCandidatePQ`) that takes effect at epoch `E_ROW`.
fn registry(vals: &[Val], rotated: &[usize]) -> MemState {
    let mut w: HashMap<(Address, B256), U256> = HashMap::new();
    for (i, v) in vals.iter().enumerate() {
        let base = mapping_address_slot(v.who, SLOT_CANDIDATE_RECORD);
        let mut writes = candidate_genesis_writes(v.who, 0x0002, 0, &v.ml.public_key());
        if rotated.contains(&i) {
            writes.push((
                struct_field_slot(base, 2),
                U256::from(LEANSIG) | (U256::from(E_ROW) << 16),
            ));
            writes.push((
                struct_field_slot(base, 3),
                U256::from_be_bytes(key_hash(LEANSIG, &v.ls_pk).0),
            ));
            writes.extend(solidity_bytes_writes(struct_field_slot(base, 5), &v.ls_pk));
        }
        w.extend(
            writes
                .into_iter()
                .map(|(s, x)| ((PQ_REGISTRY_A1_ADDRESS, s), x)),
        );
    }
    MemState::slots(w)
}

fn keys(spec: &ChainSpec, st: &MemState, vals: &[Val], epoch: u64) -> BTreeMap<Address, Bytes> {
    let list: Vec<Address> = vals.iter().map(|v| v.who).collect();
    hybrid::registry_keys(spec, st, &list, Role::Vote, epoch).unwrap()
}

fn ls_sign(spec: &ChainSpec, v: &Val, t: u8, round: u64, digest: &B256) -> Bytes {
    ls_sign_from(spec, v, t, (round, ORIGIN), digest)
}

fn ls_sign_from(spec: &ChainSpec, v: &Val, t: u8, (round, r0): (u64, u64), digest: &B256) -> Bytes {
    let leaf = consensus_leaf(round, r0, t).unwrap();
    let m = consensus_message(spec.chain_id, t, &digest.0);
    v.ls.lock().unwrap().sign(leaf, &m).unwrap().into()
}

/// [`spec`] with V2 from block 0: the rounds alone decide the epoch switches.
fn spec_v2(row: u64) -> ChainSpec {
    let mut s = spec(Some(row));
    s.xdpos.v2.as_mut().unwrap().switch_block = 0;
    s
}

/// The header of block `number` in V2 round `round`, its quorum certificate for a block of round
/// `qc_round`. It is an epoch-switch block when `qc_round` is below the first round of the epoch
/// of `round` (90 rounds an epoch).
fn header(number: u64, round: u64, qc_round: u64) -> Header {
    let extra = ExtraFieldsV2 {
        round,
        quorum_cert: QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(9),
                round: qc_round,
                number: number - 1,
            },
            signatures: vec![],
            gap_number: 0,
        },
    };
    Header {
        number,
        extra_data: extra.encode_extra().into(),
        ..Header::default()
    }
}

/// The activation vectors: a row of 900 on chains of epoch 90, gap 45. Each block is `(number,
/// round, qc_round, parent_switch)` with what the rule gives: `(epoch switch, leanSig epoch, r0,
/// seal leaf)`. `r0` and the leaf are `None` outside a leanSig epoch.
type Block = ((u64, u64, u64, u64), (bool, bool, Option<u64>, Option<u32>));
const ACTIVATION: &[(&str, &[Block])] = &[
    (
        // the 5150 shape: the epoch of rounds 900..989 opened at block 883, below the row, so the
        // blocks 900..972 keep its family; block 973 opens the next epoch and is the activation
        "row_inside_an_epoch",
        &[
            ((883, 900, 899, 793), (true, false, None, None)),
            ((899, 916, 915, 883), (false, false, None, None)),
            ((900, 917, 916, 883), (false, false, None, None)),
            ((972, 989, 988, 883), (false, false, None, None)),
            ((973, 990, 989, 883), (true, true, Some(990), Some(1))),
            ((974, 991, 990, 973), (false, true, Some(990), Some(5))),
            ((1063, 1080, 1079, 973), (true, true, Some(990), Some(361))),
        ],
    ),
    (
        // the nine-client lab run of 27 Dec, numbers and rounds less 900 (row 1800 there): block
        // 1799 had round 1717 and block 1800 round 1719, inside the epoch of rounds 1710..1799;
        // under rule 1 block 1800 was sealed with leanSig while its epoch's snapshot held ML-DSA
        // keys, the other clients refused it and no quorum certificate formed. Under rule 2 the
        // row block keeps its epoch's family and the switch near block 1880 activates.
        "lab_row_block_stays_in_its_epoch",
        &[
            ((892, 810, 809, 802), (true, false, None, None)),
            ((899, 817, 816, 892), (false, false, None, None)),
            ((900, 819, 817, 892), (false, false, None, None)),
            ((980, 900, 899, 892), (true, true, Some(900), Some(1))),
            ((981, 901, 900, 980), (false, true, Some(900), Some(5))),
        ],
    ),
    (
        "row_on_an_epoch_switch",
        &[
            ((899, 989, 988, 810), (false, false, None, None)),
            ((900, 990, 989, 810), (true, true, Some(990), Some(1))),
            ((901, 991, 990, 900), (false, true, Some(990), Some(5))),
        ],
    ),
    (
        // rounds 990 and 991 time out before the switch block: r0 stays the parent's round plus one
        "timeouts_before_the_switch",
        &[
            ((972, 989, 988, 883), (false, false, None, None)),
            ((973, 992, 989, 883), (true, true, Some(990), Some(9))),
            ((974, 993, 992, 973), (false, true, Some(990), Some(13))),
        ],
    ),
    (
        // the parent's last rounds time out too: r0 is below the first round of the new epoch
        "timeouts_on_both_sides",
        &[
            ((970, 985, 984, 883), (false, false, None, None)),
            ((971, 991, 985, 883), (true, true, Some(986), Some(21))),
        ],
    ),
];

fn ml_sign(spec: &ChainSpec, v: &Val, d: Domain, payload: &[u8]) -> Bytes {
    v.ml.sign(&hybrid::message(d, spec, payload))
        .unwrap()
        .into()
}

fn qc(spec: &ChainSpec, vals: &[&Val], gap: u64, leansig: bool) -> QuorumCert {
    let info = BlockInfo {
        hash: B256::repeat_byte(7),
        round: ROUND,
        number: 4_000,
    };
    let payload = cert::vote_payload(&info, gap);
    let signatures = vals
        .iter()
        .map(|v| match leansig {
            true => ls_sign(spec, v, 1, ROUND, &keccak256(&payload)),
            false => ml_sign(spec, v, Domain::VoteV2, &payload),
        })
        .collect();
    QuorumCert {
        proposed_block_info: info,
        signatures,
        gap_number: gap,
    }
}

fn tc(spec: &ChainSpec, vals: &[&Val], gap: u64, leansig: bool) -> TimeoutCert {
    let payload = cert::timeout_payload(ROUND, gap);
    let signatures = vals
        .iter()
        .map(|v| match leansig {
            true => ls_sign(spec, v, 2, ROUND, &keccak256(&payload)),
            false => ml_sign(spec, v, Domain::TimeoutV2, &payload),
        })
        .collect();
    TimeoutCert {
        round: ROUND,
        signatures,
        gap_number: gap,
    }
}

fn vqc(
    spec: &ChainSpec,
    k: &BTreeMap<Address, Bytes>,
    q: &QuorumCert,
    origin: Option<u64>,
) -> bool {
    let masters: Vec<Address> = k.keys().copied().collect();
    let family = Family::of_epoch(spec, (q.gap_number + 45) / 90);
    hybrid::verify_qc_at(spec, family, k, q, &masters, 0.6, origin).is_ok()
}

fn vtc(
    spec: &ChainSpec,
    k: &BTreeMap<Address, Bytes>,
    t: &TimeoutCert,
    origin: Option<u64>,
) -> bool {
    let masters: Vec<Address> = k.keys().copied().collect();
    let ctx = TcContext {
        snapshot_candidates: masters.len(),
        masternodes: &masters,
        threshold: 0.6,
    };
    let family = Family::of_epoch(spec, (t.gap_number + 45) / 90);
    hybrid::verify_tc_at(spec, family, k, t, &ctx, origin).is_ok()
}

#[test]
fn the_row_is_off_by_default_and_the_epochs_pick_their_family() {
    assert_eq!(
        Network::Devnet.spec().pq_leansig_consensus_block,
        ForkBlock::Never
    );
    let s = spec(Some(ROW));
    assert_eq!(Family::of_epoch(&s, E_BEFORE), Family::MlDsa);
    assert_eq!(Family::of_epoch(&s, E_ROW), Family::LeanSig);
    assert_eq!(Family::of_epoch(&spec(None), E_ROW), Family::MlDsa);
}

#[test]
fn before_the_row_ml_dsa_counts_and_leansig_does_not() {
    let s = spec(Some(ROW));
    let vals: Vec<Val> = (0..3).map(val).collect();
    let all: Vec<&Val> = vals.iter().collect();
    let k = keys(&s, &registry(&vals, &[0, 1, 2]), &vals, E_BEFORE);
    assert!(vals.iter().all(|v| k[&v.who].len() == 1_952));
    assert!(vqc(&s, &k, &qc(&s, &all, GAP_BEFORE, false), Some(ORIGIN)));
    assert!(vtc(&s, &k, &tc(&s, &all, GAP_BEFORE, false), Some(ORIGIN)));
    // a leanSig signature before the row names no scheme that counts
    assert!(!vqc(&s, &k, &qc(&s, &all, GAP_BEFORE, true), Some(ORIGIN)));
    assert!(!vtc(&s, &k, &tc(&s, &all, GAP_BEFORE, true), Some(ORIGIN)));
}

#[test]
fn from_the_row_only_leansig_counts_at_its_leaf() {
    let s = spec(Some(ROW));
    let vals: Vec<Val> = (0..3).map(val).collect();
    let all: Vec<&Val> = vals.iter().collect();
    let k = keys(&s, &registry(&vals, &[0, 1, 2]), &vals, E_ROW);
    assert!(vals
        .iter()
        .all(|v| k[&v.who].as_ref() == v.ls_pk.as_slice()));

    let good = qc(&s, &all, GAP_ROW, true);
    assert!(vqc(&s, &k, &good, Some(ORIGIN)));
    assert!(vtc(&s, &k, &tc(&s, &all, GAP_ROW, true), Some(ORIGIN)));
    // no leaf origin known: refused, never guessed
    assert!(!vqc(&s, &k, &good, None));

    // wrong scheme: ML-DSA-65 in a leanSig epoch (votes and timeouts)
    assert!(!vqc(&s, &k, &qc(&s, &all, GAP_ROW, false), Some(ORIGIN)));
    assert!(!vtc(&s, &k, &tc(&s, &all, GAP_ROW, false), Some(ORIGIN)));

    // wrong leaf: leaf 0 (proof of possession), another round's, another message type's
    let digest = keccak256(cert::vote_payload(&good.proposed_block_info, GAP_ROW));
    let m = |t: u8| consensus_message(s.chain_id, t, &digest.0);
    for leaf in [
        0,
        consensus_leaf(ROUND + 1, ORIGIN, 1).unwrap(),
        consensus_leaf(ROUND, ORIGIN, 0).unwrap(),
    ] {
        let mut bad = good.clone();
        bad.signatures[0] = vals[0].ls.lock().unwrap().sign(leaf, &m(1)).unwrap().into();
        assert!(!vqc(&s, &k, &bad, Some(ORIGIN)), "leaf {leaf}");
    }
    // a vote signature replayed as a timeout is a different message type and leaf
    let mut as_tc = tc(&s, &all, GAP_ROW, true);
    as_tc.signatures[0] = good.signatures[0].clone();
    assert!(!vtc(&s, &k, &as_tc, Some(ORIGIN)));
    // a leaf origin that is not the key's refuses everything
    assert!(!vqc(&s, &k, &good, Some(ORIGIN + 1)));
}

#[test]
fn the_seal_is_leansig_from_the_row_block_and_ml_dsa_before() {
    let s = spec(Some(ROW));
    let vals: Vec<Val> = (0..3).map(val).collect();
    let st = registry(&vals, &[0, 1, 2]);
    let h = B256::repeat_byte(0x5e);
    let seal = ls_sign(&s, &vals[1], 0, ROUND, &h);
    let k = keys(&s, &st, &vals, E_ROW);
    let at = |sig: &[u8], block| {
        hybrid::seal_signer_leansig(&s, &k, &h, sig, block, (ROUND, ORIGIN), vals[1].who)
    };
    assert_eq!(at(&seal, ROW).unwrap(), vals[1].who);
    assert_eq!(at(&seal, ROW + 89).unwrap(), vals[1].who);
    // an ML-DSA-65 seal (pure or hybrid length) and a vote-leaf leanSig seal are refused
    let ml = ml_sign(&s, &vals[1], Domain::SealV2, h.as_slice());
    assert!(at(&ml, ROW).is_err());
    assert!(at(&ls_sign(&s, &vals[1], 1, ROUND, &h), ROW).is_err());
    // the block before the row is an ML-DSA epoch: the leanSig seal is refused there
    let kb = keys(&s, &st, &vals, E_BEFORE);
    assert!(
        hybrid::seal_signer_leansig(&s, &kb, &h, &seal, ROW - 1, (ROUND, ORIGIN), vals[1].who)
            .is_err()
    );
}

#[test]
fn a_mixed_committee_across_the_switch_epoch() {
    let s = spec(Some(ROW));
    let vals: Vec<Val> = (0..3).map(val).collect();
    // validators 0 and 1 rotated; validator 2 did not
    let st = registry(&vals, &[0, 1]);
    let before = keys(&s, &st, &vals, E_BEFORE);
    let after = keys(&s, &st, &vals, E_ROW);
    // epoch 9: everyone counts with ML-DSA-65; epoch 10: the rotated key of 0 and 1, nothing of 2
    assert!(vals.iter().all(|v| before[&v.who].len() == 1_952));
    assert_eq!(after[&vals[0].who].as_ref(), vals[0].ls_pk.as_slice());
    assert_eq!(after[&vals[1].who].as_ref(), vals[1].ls_pk.as_slice());
    assert!(after[&vals[2].who].is_empty());

    // a block just after the row carries a QC of the old epoch (ML-DSA, three signers) ...
    let all: Vec<&Val> = vals.iter().collect();
    assert!(vqc(
        &s,
        &before,
        &qc(&s, &all, GAP_BEFORE, false),
        Some(ORIGIN)
    ));
    // ... and its own epoch's QC from the two rotated validators (2 >= 0.6 * 3)
    let two = [&vals[0], &vals[1]];
    assert!(vqc(&s, &after, &qc(&s, &two, GAP_ROW, true), Some(ORIGIN)));
    // the unrotated validator cannot sign for the new epoch with its ML-DSA key
    let mixed = QuorumCert {
        signatures: vec![
            qc(&s, &two, GAP_ROW, true).signatures[0].clone(),
            qc(&s, &[&vals[2]], GAP_ROW, false).signatures[0].clone(),
        ],
        ..qc(&s, &two, GAP_ROW, true)
    };
    assert!(!vqc(&s, &after, &mixed, Some(ORIGIN)));
}

#[test]
fn history_before_the_row_verifies_the_same_with_and_without_it() {
    let with = spec(Some(ROW));
    let without = spec(None);
    let vals: Vec<Val> = (0..3).map(val).collect();
    let all: Vec<&Val> = vals.iter().collect();
    let st = registry(&vals, &[0, 1, 2]);
    for e in [3, E_BEFORE] {
        let gap = e * 90 - 45;
        let q = qc(&without, &all, gap, false);
        let t = tc(&without, &all, gap, false);
        for sp in [&with, &without] {
            let k = keys(sp, &st, &vals, e);
            assert!(vqc(sp, &k, &q, None), "epoch {e}");
            assert!(vtc(sp, &k, &t, None), "epoch {e}");
        }
    }
    // without the row, epoch 10 is still ML-DSA and a leanSig key map does not exist
    let st = registry(&vals, &[]);
    let k = keys(&without, &st, &vals, E_ROW);
    assert!(vals.iter().all(|v| k[&v.who].len() == 1_952));
    assert!(vqc(&without, &k, &qc(&without, &all, GAP_ROW, false), None));
}

/// Golden vectors: one seal, vote, timeout and epoch attestation of validator 0 at the pinned leaves.
fn activation_json() -> serde_json::Value {
    let cases: Vec<serde_json::Value> = ACTIVATION
        .iter()
        .map(|(name, blocks)| {
            let blocks: Vec<serde_json::Value> = blocks
                .iter()
                .map(
                    |&((number, round, qc_round, parent_switch), (switch, leansig, r0, leaf))| {
                        serde_json::json!({
                            "number": number, "round": round, "qc_round": qc_round,
                            "parent_switch": parent_switch, "epoch_switch": switch,
                            "leansig": leansig, "r0": r0, "seal_leaf": leaf,
                        })
                    },
                )
                .collect();
            serde_json::json!({ "name": name, "blocks": blocks })
        })
        .collect();
    serde_json::json!({ "row": ROW, "epoch": 90, "gap": 45, "cases": cases })
}

#[test]
fn golden_vectors() {
    let s = spec(Some(ROW));
    let v = val(0);
    let digest = B256::repeat_byte(0x11);
    let rows: Vec<serde_json::Value> = [
        (0u8, "seal"),
        (1, "vote"),
        (2, "timeout"),
        (3, "epoch_attestation"),
    ]
    .iter()
    .map(|&(t, name)| {
        // the epoch attestation signs its 32-byte digest itself; the others the consensus message
        let (message, sig) = match t {
            3 => {
                let leaf = consensus_leaf(ROUND, ORIGIN, t).unwrap();
                let sig: Bytes = v.ls.lock().unwrap().sign(leaf, &digest.0).unwrap().into();
                (digest.0, sig)
            }
            _ => (
                consensus_message(s.chain_id, t, &digest.0),
                ls_sign(&s, &v, t, ROUND, &digest),
            ),
        };
        serde_json::json!({
            "type": name, "msg_type": t, "chain_id": s.chain_id, "round": ROUND,
            "activation_round": ORIGIN, "leaf": consensus_leaf(ROUND, ORIGIN, t).unwrap(),
            "digest": format!("{digest:#x}"),
            "message": format!("0x{}", alloy_primitives::hex::encode(message)),
            "signature": format!("{sig:#x}"),
        })
    })
    .collect();
    let doc = serde_json::json!({
        "scheme_id": LEANSIG, "seed": format!("0x{}", "40".repeat(32)), "first_leaf": 0, "last_leaf": 4_000,
        "public_key": format!("0x{}", alloy_primitives::hex::encode(&v.ls_pk)),
        "rows": rows,
        "activation": activation_json(),
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/pq/vectors/leansig_consensus_v06.json"
    );
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let have: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(
        have, doc,
        "signatures are deterministic; vector file is stale"
    );
    // the pinned signatures verify through the consensus verifier
    let k: BTreeMap<Address, Bytes> = [(v.who, Bytes::from(v.ls_pk.clone()))].into();
    let sig = |i: usize| -> Bytes {
        alloy_primitives::hex::decode(have["rows"][i]["signature"].as_str().unwrap())
            .unwrap()
            .into()
    };
    assert_eq!(
        hybrid::seal_signer_leansig(&s, &k, &digest, &sig(0), ROW, (ROUND, ORIGIN), v.who).unwrap(),
        v.who
    );
}

/// With r0 recorded (`set_leansig_origin`), the gossip, certificate and v0.6 sidecar paths verify
/// leanSig without being handed the round or r0; without it every one refuses.
#[test]
fn recorded_r0_serves_gossip_certificates_and_the_sidecar() {
    let mut s = spec_v2(ROW);
    s.chain_id = 990_017; // its own r0 slot: other tests run in this process
    let vals: Vec<Val> = (0..3).map(val).collect();
    let all: Vec<&Val> = vals.iter().collect();
    let st = registry(&vals, &[0, 1, 2]);
    let k = keys(&s, &st, &vals, E_ROW);
    let q = qc(&s, &all, GAP_ROW, true);
    let t = tc(&s, &all, GAP_ROW, true);
    let seal_hash = B256::repeat_byte(0x22);
    let seal = ls_sign(&s, &vals[0], 0, ROUND, &seal_hash);
    let info = q.proposed_block_info.clone();
    let side_qc = |who: Address, sig: &Bytes, ec: Option<&[u8]>| {
        hybrid::sidecar_qc_signer_ok(&s, Some(&k), &info, GAP_ROW, who, sig, ec)
    };
    let side_seal = |round: u64| {
        hybrid::sidecar_seal_signer_ok(
            &s,
            Some(&k),
            &seal_hash,
            (ROW + 5, round),
            Some(hybrid::leansig_origin_of(s.chain_id)),
            vals[0].who,
            &seal,
            None,
        )
    };
    let payload = cert::vote_payload(&info, GAP_ROW);
    let digest = keccak256(&payload);
    let gossip = || {
        hybrid::HybridScheme::new(&s, &k, Domain::VoteV2, &payload)
            .unwrap()
            .recover(&digest, &q.signatures[1])
            .ok()
    };

    hybrid::set_leansig_origin(s.chain_id, None);
    assert!(!vqc(&s, &k, &q, None) && !vtc(&s, &k, &t, None));
    assert!(gossip().is_none() && !side_qc(vals[2].who, &q.signatures[2], None));
    assert!(!side_seal(ROUND));

    hybrid::set_leansig_origin(s.chain_id, Some(ORIGIN));
    assert!(vqc(&s, &k, &q, None) && vtc(&s, &k, &t, None));
    assert_eq!(
        gossip(),
        Some(vals[1].who),
        "round and gap from the payload"
    );
    assert!(side_qc(vals[2].who, &q.signatures[2], None));
    // only the slot's own key, never with an ECDSA half
    assert!(!side_qc(vals[1].who, &q.signatures[2], None));
    assert!(!side_qc(vals[2].who, &q.signatures[2], Some(&[0u8; 65])));
    assert!(side_seal(ROUND));
    assert!(!side_seal(ROUND + 1), "another round's leaf");
    // the activation switch block names r0 itself, before any record: the round of its quorum
    // certificate plus one (here the rounds up to 1,079 timed out before it)
    hybrid::set_leansig_origin(s.chain_id, None);
    let switch = header(ROW, 1_080, ORIGIN - 1);
    let named = hybrid::seal_leansig(&s, &switch, ROW - 90, None);
    assert_eq!(named, Some(Some(ORIGIN)));
    let row_seal = ls_sign(&s, &vals[0], 0, 1_080, &seal_hash);
    assert!(hybrid::sidecar_seal_signer_ok(
        &s,
        Some(&k),
        &seal_hash,
        (ROW, 1_080),
        named,
        vals[0].who,
        &row_seal,
        None
    ));
    // the next block has none without the record: refused
    let next = header(ROW + 1, 1_081, 1_080);
    assert_eq!(hybrid::seal_leansig(&s, &next, ROW, None), Some(None));
    assert_eq!(
        hybrid::seal_leansig(&s, &next, ROW, Some(ORIGIN)),
        Some(Some(ORIGIN))
    );
}

/// The shared activation vectors (`"activation"` of `leansig_consensus_v06.json`): the epoch-switch
/// test, the leanSig decision of each seal, r0 and the seal leaf.
#[test]
fn activation_follows_the_epoch_switch_not_the_block_number() {
    let s = spec_v2(ROW);
    for (name, blocks) in ACTIVATION {
        let mut recorded = None;
        for &((number, round, qc_round, parent_switch), (switch, leansig, r0, leaf)) in *blocks {
            let h = header(number, round, qc_round);
            let at = format!("{name}: block {number}");
            let is_switch = xone_consensus::v2::epoch_switch::of_header_spec(&s, &h)
                .unwrap()
                .0;
            assert_eq!(is_switch, switch, "{at}");
            let got = hybrid::seal_leansig(&s, &h, parent_switch, recorded);
            assert_eq!(got.is_some(), leansig, "{at}");
            assert_eq!(got.flatten(), r0, "{at}");
            assert_eq!(
                got.flatten().and_then(|o| consensus_leaf(round, o, 0)),
                leaf,
                "{at}"
            );
            // a node records the first epoch-switch block at or above the row
            recorded = recorded.or_else(|| hybrid::leansig_switch_origin(&s, &h));
        }
    }
}

/// The row falls inside an epoch (chain 5150: the epoch of rounds 900..989 opened at block 883).
/// Block 905 is above the row and still an ML-DSA block, sealed and verified with the keys of its
/// own epoch: no stall. The first leanSig seal is the next epoch-switch block, 973.
#[test]
fn a_row_inside_an_epoch_keeps_ml_dsa_until_the_next_epoch_switch() {
    let s = spec_v2(ROW);
    let vals: Vec<Val> = (0..3).map(val).collect();
    let st = registry(&vals, &[0, 1, 2]);
    let (before, row) = (keys(&s, &st, &vals, E_BEFORE), keys(&s, &st, &vals, E_ROW));
    let seal_hash = B256::repeat_byte(0x33);
    let ok = |h: &Header, parent_switch, k: &BTreeMap<Address, Bytes>, sig: &Bytes| {
        let round = h.extra_fields_v2().unwrap().round;
        hybrid::sidecar_seal_signer_ok(
            &s,
            Some(k),
            &seal_hash,
            (h.number, round),
            hybrid::seal_leansig(&s, h, parent_switch, Some(990)),
            vals[1].who,
            sig,
            None,
        )
    };
    let ml = ml_sign(&s, &vals[1], Domain::SealV2, seal_hash.as_slice());
    let ls = |round| ls_sign_from(&s, &vals[1], 0, (round, 990), &seal_hash);

    // block 905 of the epoch that opened at 883: its registry snapshot is epoch 9, ML-DSA keys
    let inside = header(905, 922, 921);
    assert_eq!(hybrid::seal_leansig(&s, &inside, 883, Some(990)), None);
    assert!(
        ok(&inside, 883, &before, &ml),
        "an ML-DSA seal above the row"
    );
    // (round 922 is below r0 and has no leaf; any leanSig signature is refused in this epoch)
    assert!(!ok(&inside, 883, &before, &ls(990)));

    // block 973 opens the epoch of rounds 990..: the first leanSig seal, at leaf 1
    let switch = header(973, 990, 989);
    assert!(ok(&switch, 883, &row, &ls(990)));
    assert!(!ok(&switch, 883, &row, &ml), "ML-DSA in a leanSig epoch");
    assert!(ok(&header(974, 991, 990), 973, &row, &ls(991)));
}

/// The first leader of the activation epoch is down: rounds 990 and 991 time out before any
/// epoch-switch block exists. The timeouts are of the new epoch (the gap of the next block), so
/// they are leanSig, at the leaves of r0 = the tip's round plus one, which a node publishes from
/// its tip. The certificate forms, and the switch block of round 992 names the same r0.
#[test]
fn a_timeout_round_at_the_boundary_forms_a_tc() {
    let mut s = spec_v2(ROW);
    s.chain_id = 990_025; // its own r0 slot
    let vals: Vec<Val> = (0..3).map(val).collect();
    let k = keys(&s, &registry(&vals, &[0, 1, 2]), &vals, E_ROW);
    let (r0, round) = (990, 991);
    let payload = cert::timeout_payload(round, GAP_ROW);
    let digest = keccak256(&payload);
    let t = TimeoutCert {
        round,
        signatures: vals
            .iter()
            .map(|v| ls_sign_from(&s, v, 2, (round, r0), &digest))
            .collect(),
        gap_number: GAP_ROW,
    };
    // no r0: refused; the r0 published from the tip (block 972, round 989): the TC verifies
    hybrid::set_leansig_origin(s.chain_id, None);
    assert!(!vtc(&s, &k, &t, None));
    hybrid::set_leansig_origin(s.chain_id, Some(r0));
    assert!(vtc(&s, &k, &t, None));
    // one timeout of the gossip path names its signer
    let one = hybrid::HybridScheme::new(&s, &k, Domain::TimeoutV2, &payload)
        .unwrap()
        .recover(&digest, &t.signatures[2])
        .ok();
    assert_eq!(one, Some(vals[2].who));
    // ML-DSA timeouts do not count in the new epoch
    let mut ml = t.clone();
    ml.signatures = vals
        .iter()
        .map(|v| ml_sign(&s, v, Domain::TimeoutV2, &payload))
        .collect();
    assert!(!vtc(&s, &k, &ml, None));
    hybrid::set_leansig_origin(s.chain_id, None);

    // the switch block that follows the certificate names the r0 the timeouts used
    let switch = header(973, 992, 989);
    assert_eq!(hybrid::leansig_switch_origin(&s, &switch), Some(r0));
    assert_eq!(consensus_leaf(992, r0, 0), Some(9));
    // with r0 as the switch block's own round, round 991 would have had no leaf at all
    assert_eq!(consensus_leaf(round, 992, 2), None);
}

/// The producer key signs the golden vectors byte for byte, from the 40-byte stored secret.
#[test]
fn the_producer_key_signs_the_golden_vectors() {
    let s = spec(Some(ROW));
    let mut secret = [0x40u8; 40];
    secret[32..36].copy_from_slice(&0u32.to_be_bytes());
    secret[36..40].copy_from_slice(&4_000u32.to_be_bytes());
    let mut key = hybrid::LeanSigKey::from_secret(&secret).unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/pq/vectors/leansig_consensus_v06.json"
    );
    let have: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let digest = B256::repeat_byte(0x11);
    for r in have["rows"].as_array().unwrap() {
        let t = u8::try_from(r["msg_type"].as_u64().unwrap()).unwrap();
        if t == 3 {
            let leaf = u32::try_from(r["leaf"].as_u64().unwrap()).unwrap();
            let sig = key.sign_attestation(leaf, &digest).unwrap();
            assert_eq!(
                format!("0x{}", alloy_primitives::hex::encode(&sig)),
                r["signature"].as_str().unwrap()
            );
            continue;
        }
        let sig = key
            .sign_consensus(s.chain_id, t, &digest, (ROUND, ORIGIN))
            .unwrap();
        assert_eq!(
            format!("0x{}", alloy_primitives::hex::encode(&sig)),
            r["signature"].as_str().unwrap()
        );
    }
    // an attestation leaf only
    let leaf = consensus_leaf(ROUND, ORIGIN, 3).unwrap();
    assert!(key.sign_attestation(leaf + 1, &digest).is_err());
}
