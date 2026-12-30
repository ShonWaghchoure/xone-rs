#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
#![allow(clippy::disallowed_types)] // test only: one key build per process (OnceLock)
//! The consensus switch from leanSig `0x0017` to `0x0018` (WP v0.6 as written: Poseidon2,
//! leaf `(round - r0') * 3 + type`) at row `pqLeanSigP2ConsensusBlock` (devnet only).
//!
//! Each validator holds a `0x0017` primary key and a `0x0018` backup key in `PQRegistry`. An epoch
//! counts only the key of its own scheme, so the switch needs no rotation at the row: epochs below
//! it are `0x0017` epochs, epochs from it are `0x0018` epochs. As for `0x0017` (activation rule 2),
//! the row takes effect at the first epoch-switch block at or above it, and r0' is the round of
//! that block's quorum certificate plus one.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::v2::cert;
use xone_consensus::v2::hybrid::{self, Family, Lean, SealLean, LEANSIG, LEANSIG_P2};
use xone_consensus::v2::pq_registry_a1::{
    candidate_backup_genesis_writes, candidate_genesis_writes, PQ_REGISTRY_A1_ADDRESS,
};
use xone_evm::{pq_leansig, pq_leansig_p2};
use xone_primitives::pq_registry::Role;
use xone_primitives::{BlockInfo, ExtraFieldsV2, Header, QuorumCert, TimeoutCert};
use xone_state::testkit::MemState;

/// The `0x0017` row and the `0x0018` row, multiples of the epoch (90).
const ROW_V06: u64 = 900;
const ROW_P2: u64 = 1_800;
/// r0 of `0x0017` and r0' of `0x0018`.
const R0: u64 = 1_000;
const R0_P2: u64 = 1_900;
/// A `0x0017` epoch and a `0x0018` epoch (registry indices) and their gap blocks.
const E_V06: u64 = 15;
const E_P2: u64 = 21;
const GAP_V06: u64 = E_V06 * 90 - 45;
const GAP_P2: u64 = E_P2 * 90 - 45;

fn spec() -> ChainSpec {
    let mut s = Network::Devnet.spec();
    s.set_pq_devnet(true);
    s.xdpos.epoch = 90;
    s.xdpos.gap = 45;
    s.xdpos.v2.as_mut().unwrap().switch_block = 0;
    s.pq_consensus_block = ForkBlock::At(0);
    s.pq_v05_stage1_block = ForkBlock::At(1);
    s.pq_v05_stage2_block = ForkBlock::At(1);
    s.pq_v05_stage3_block = ForkBlock::At(1);
    s.pq_v05_stage4_block = ForkBlock::At(1);
    s.pq_leansig_consensus_block = ForkBlock::At(ROW_V06);
    s.pq_leansig_p2_consensus_block = ForkBlock::At(ROW_P2);
    s
}

struct Val {
    who: Address,
    v06: &'static Mutex<pq_leansig::SigningKey>,
    p2: &'static Mutex<pq_leansig_p2::SigningKey>,
    pk06: Vec<u8>,
    pk2: Vec<u8>,
}

type Keys = (
    Mutex<pq_leansig::SigningKey>,
    Mutex<pq_leansig_p2::SigningKey>,
    Vec<u8>,
    Vec<u8>,
);

/// Three validators with both keys, built once (each key hashes 2^17 one-time keys).
static KEYS: OnceLock<Vec<Keys>> = OnceLock::new();

fn vals() -> Vec<Val> {
    let keys = KEYS.get_or_init(|| {
        (0..3u8)
            .map(|i| {
                let a = pq_leansig::SigningKey::from_seed([0x70 + i; 32], 0, 4_000).unwrap();
                let b = pq_leansig_p2::SigningKey::from_seed([0x80 + i; 32], 0, 4_000).unwrap();
                let (pa, pb) = (a.public_key(), b.public_key());
                (Mutex::new(a), Mutex::new(b), pa, pb)
            })
            .collect()
    });
    keys.iter()
        .enumerate()
        .map(|(i, (a, b, pa, pb))| Val {
            who: Address::repeat_byte(0xb0 + u8::try_from(i).unwrap()),
            v06: a,
            p2: b,
            pk06: pa.clone(),
            pk2: pb.clone(),
        })
        .collect()
}

/// Every validator: `0x0017` primary and `0x0018` backup, both from epoch 0.
fn registry(vals: &[Val]) -> MemState {
    let mut w: HashMap<(Address, B256), U256> = HashMap::new();
    for v in vals {
        let writes = candidate_genesis_writes(v.who, LEANSIG, 0, &v.pk06)
            .into_iter()
            .chain(candidate_backup_genesis_writes(
                v.who, LEANSIG_P2, 0, &v.pk2,
            ));
        w.extend(writes.map(|(s, x)| ((PQ_REGISTRY_A1_ADDRESS, s), x)));
    }
    MemState::slots(w)
}

fn keys(spec: &ChainSpec, st: &MemState, vals: &[Val], epoch: u64) -> BTreeMap<Address, Bytes> {
    let list: Vec<Address> = vals.iter().map(|v| v.who).collect();
    hybrid::registry_keys(spec, st, &list, Role::Vote, epoch).unwrap()
}

fn sign(spec: &ChainSpec, lane: Lean, v: &Val, t: u8, (round, r0): (u64, u64), d: &B256) -> Bytes {
    let leaf = lane.leaf(round, r0, t).unwrap();
    let m = pq_leansig::consensus_message(spec.chain_id, t, &d.0);
    match lane {
        Lean::V06 => v.v06.lock().unwrap().sign(leaf, &m),
        Lean::P2 => v.p2.lock().unwrap().sign(leaf, &m),
    }
    .unwrap()
    .into()
}

fn qc(spec: &ChainSpec, lane: Lean, vals: &[Val], gap: u64, (round, r0): (u64, u64)) -> QuorumCert {
    let info = BlockInfo {
        hash: B256::repeat_byte(7),
        round,
        number: 4_000,
    };
    let d = keccak256(cert::vote_payload(&info, gap));
    QuorumCert {
        proposed_block_info: info,
        signatures: vals
            .iter()
            .map(|v| sign(spec, lane, v, 1, (round, r0), &d))
            .collect(),
        gap_number: gap,
    }
}

fn vqc(spec: &ChainSpec, k: &BTreeMap<Address, Bytes>, q: &QuorumCert, origin: u64) -> bool {
    let masters: Vec<Address> = k.keys().copied().collect();
    let family = Family::of_epoch(spec, (q.gap_number + 45) / 90);
    hybrid::verify_qc_at(spec, family, k, q, &masters, 0.6, Some(origin)).is_ok()
}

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

#[test]
fn the_rows_pick_the_scheme_family_and_registry_key_of_each_epoch() {
    let s = spec();
    assert_eq!(
        Network::Devnet.spec().pq_leansig_p2_consensus_block,
        ForkBlock::Never
    );
    assert_eq!(Lean::of_window(&s, ROW_V06 - 90), None);
    assert_eq!(Lean::of_window(&s, ROW_V06), Some(Lean::V06));
    assert_eq!(Lean::of_window(&s, ROW_P2 - 1), Some(Lean::V06));
    assert_eq!(Lean::of_window(&s, ROW_P2), Some(Lean::P2));
    assert_eq!(Lean::of_gap(&s, GAP_P2), Some(Lean::P2));
    assert_eq!(Family::of_epoch(&s, E_V06), Family::LeanSig);
    assert_eq!(Family::of_epoch(&s, E_P2), Family::LeanSigP2);
    assert_eq!(Lean::P2.id(), 0x0018);
    let v = vals();
    let st = registry(&v);
    // one key per validator and epoch: the key of the epoch's scheme only
    for e in [E_V06, E_P2] {
        let k = keys(&s, &st, &v, e);
        for x in &v {
            let want = if e == E_P2 { &x.pk2 } else { &x.pk06 };
            assert_eq!(
                k.get(&x.who).map(|b| b.to_vec()).as_ref(),
                Some(want),
                "epoch {e}"
            );
        }
    }
}

/// A `0x0018` QC at the paper leaf counts in a `0x0018` epoch only; a `0x0017` QC only in a
/// `0x0017` epoch; each needs its own r0.
#[test]
fn certificates_count_only_in_the_epochs_of_their_scheme() {
    let s = spec();
    let v = vals();
    let st = registry(&v);
    let (k06, k2) = (keys(&s, &st, &v, E_V06), keys(&s, &st, &v, E_P2));
    let q2 = qc(&s, Lean::P2, &v, GAP_P2, (R0_P2 + 4, R0_P2));
    assert!(vqc(&s, &k2, &q2, R0_P2));
    assert!(!vqc(&s, &k2, &q2, R0_P2 + 1), "wrong r0'");
    // the 0x0018 epoch refuses a 0x0017 QC of the same round and r0
    let q06_in_p2 = qc(&s, Lean::V06, &v, GAP_P2, (R0_P2 + 5, R0_P2));
    assert!(!vqc(&s, &k2, &q06_in_p2, R0_P2));
    // the 0x0017 epoch counts its own QC and refuses a 0x0018 one
    let q06 = qc(&s, Lean::V06, &v, GAP_V06, (R0 + 6, R0));
    assert!(vqc(&s, &k06, &q06, R0));
    let q2_in_v06 = qc(&s, Lean::P2, &v, GAP_V06, (R0 + 7, R0));
    assert!(!vqc(&s, &k06, &q2_in_v06, R0));
    // a TC of the 0x0018 epoch
    let round = R0_P2 + 8;
    let d = keccak256(cert::timeout_payload(round, GAP_P2));
    let t = TimeoutCert {
        round,
        signatures: v
            .iter()
            .map(|x| sign(&s, Lean::P2, x, 2, (round, R0_P2), &d))
            .collect(),
        gap_number: GAP_P2,
    };
    let masters: Vec<Address> = k2.keys().copied().collect();
    let ctx = cert::TcContext {
        snapshot_candidates: masters.len(),
        masternodes: &masters,
        threshold: 0.6,
    };
    assert!(hybrid::verify_tc_at(&s, Family::LeanSigP2, &k2, &t, &ctx, Some(R0_P2)).is_ok());
}

/// Activation rule 2 for the `0x0018` row: the first epoch-switch block at or above it names r0'
/// (its QC round plus one); the blocks before it keep `0x0017` and its r0; later blocks use the
/// recorded r0'. A seal verifies with the claimed signer's key of the seal's scheme only.
#[test]
fn the_first_switch_block_at_or_above_the_row_names_r0_prime() {
    let s = spec();
    // the epoch of rounds 1800..1889 opened at block 1780, below the row: block 1800 keeps 0x0017
    let inside = header(1_800, 1_806, 1_805);
    assert_eq!(
        hybrid::seal_lean(&s, &inside, 1_780, (Some(R0), Some(R0_P2))),
        Some(SealLean {
            lane: Lean::V06,
            origin: Some(R0)
        })
    );
    // block 1870 opens the epoch of round 1890: the activation switch block of 0x0018
    let switch = header(1_870, 1_890, 1_889);
    assert_eq!(
        hybrid::seal_lean(&s, &switch, 1_780, (Some(R0), None)),
        Some(SealLean {
            lane: Lean::P2,
            origin: Some(1_890)
        })
    );
    assert_eq!(
        xone_consensus::v2::epoch_switch::leansig_p2_switch_origin(&s, &switch),
        Some(1_890)
    );
    // the next block uses the recorded r0'; without one it is refused (fail closed)
    let next = header(1_871, 1_891, 1_890);
    assert_eq!(
        hybrid::seal_lean(&s, &next, 1_870, (Some(R0), Some(1_890))),
        Some(SealLean {
            lane: Lean::P2,
            origin: Some(1_890)
        })
    );
    hybrid::set_lean_origin(s.chain_id, Lean::P2, None);
    assert_eq!(
        hybrid::seal_lean(&s, &next, 1_870, (Some(R0), None)),
        Some(SealLean {
            lane: Lean::P2,
            origin: None
        })
    );
    // a 0x0018 seal of the claimed signer at leaf (1891 - 1890) * 3 + 0 = 3
    let v = vals();
    let st = registry(&v);
    let k = hybrid::registry_keys(
        &s,
        &st,
        &v.iter().map(|x| x.who).collect::<Vec<_>>(),
        Role::Seal,
        E_P2,
    )
    .unwrap();
    let digest = B256::repeat_byte(0x44);
    let seal = sign(&s, Lean::P2, &v[1], 0, (1_891, 1_890), &digest);
    assert_eq!(pq_leansig_p2::signature_leaf(&seal), Some(3));
    let ok = |lane, who| {
        hybrid::seal_signer_lean(&s, lane, &k, &digest, &seal, 1_871, (1_891, 1_890), who)
    };
    assert_eq!(ok(Lean::P2, v[1].who).unwrap(), v[1].who);
    assert!(ok(Lean::P2, v[0].who).is_err(), "another signer's key");
    assert!(
        ok(Lean::V06, v[1].who).is_err(),
        "the 0x0017 rule and verifier"
    );
    // the seal of the activation round itself has no 0x0018 leaf (leaf 0 is the proof of
    // possession)
    assert_eq!(Lean::P2.leaf(1_890, 1_890, 0), None);
}
