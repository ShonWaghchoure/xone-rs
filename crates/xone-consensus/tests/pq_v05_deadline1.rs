#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! v0.5 Deadline 1 at the epoch switch: after `deadline1Block` (and only then) masternodes
//! without a valid PQ vote key are left out of the next set.

use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes, B256};
use xone_chainspec::ChainSpec;
use xone_consensus::v2::{
    epoch_switch::{self, SwitchQuery},
    gap_snapshot::SnapshotV2,
};

const ML_DSA_65_PK: usize = 1_952;

fn addr(n: u8) -> Address {
    Address::repeat_byte(n)
}

fn pool() -> Vec<Address> {
    (1..=4).map(addr).collect()
}

fn keys(registered: &[u8]) -> BTreeMap<Address, Bytes> {
    registered
        .iter()
        .map(|&n| (addr(n), Bytes::from(vec![n; ML_DSA_65_PK])))
        .collect()
}

fn setup(deadline: u64) -> (ChainSpec, SwitchQuery) {
    let mut spec = xone_chainspec::apothem();
    spec.pq_v05_deadline1_block = deadline;
    let v2 = spec.xdpos.v2.clone().unwrap();
    let base = (v2.switch_block / spec.xdpos.epoch + 10) * spec.xdpos.epoch;
    let q = SwitchQuery {
        number: base + 3,
        parent: B256::ZERO,
        round: v2.switch_block + 1,
        parent_round: 0,
        parent_masternodes: pool(),
    };
    (spec, q)
}

fn set(
    spec: &ChainSpec,
    q: &SwitchQuery,
    k: Option<&BTreeMap<Address, Bytes>>,
) -> Result<Vec<Address>, xone_consensus::v2::Error> {
    let snap = SnapshotV2 {
        number: q.number - spec.xdpos.gap,
        candidates: pool(),
    };
    epoch_switch::lists(spec, q, &snap, k, |_| Ok(vec![])).map(|e| e.validators)
}

#[test]
fn deadline_zero_changes_nothing() {
    let (spec, q) = setup(0);
    let k = keys(&[1]);
    assert_eq!(set(&spec, &q, Some(&k)).unwrap(), pool());
    assert_eq!(set(&spec, &q, None).unwrap(), pool());
}

#[test]
fn before_and_at_the_deadline_nothing_changes_after_it_unregistered_leave() {
    let (_, q0) = setup(0);
    let n = q0.number;
    let k = keys(&[1, 3]);
    for deadline in [n, n + 1] {
        let (spec, q) = setup(deadline);
        assert_eq!(
            set(&spec, &q, Some(&k)).unwrap(),
            pool(),
            "deadline {deadline}"
        );
        assert_eq!(set(&spec, &q, None).unwrap(), pool(), "deadline {deadline}");
    }
    let (spec, q) = setup(n - 1);
    assert_eq!(set(&spec, &q, Some(&k)).unwrap(), vec![addr(1), addr(3)]);
}

#[test]
fn after_the_deadline_missing_keys_are_an_error_and_an_empty_result_keeps_the_set() {
    let (_, q0) = setup(0);
    let (spec, q) = setup(q0.number - 1);
    assert!(set(&spec, &q, None).is_err());
    let none = keys(&[]);
    assert_eq!(set(&spec, &q, Some(&none)).unwrap(), pool());
    // a revoked key (empty) does not count as a valid key
    let mut revoked = keys(&[1, 2]);
    revoked.insert(addr(2), Bytes::new());
    assert_eq!(set(&spec, &q, Some(&revoked)).unwrap(), vec![addr(1)]);
}

#[test]
fn built_in_networks_have_no_deadline() {
    for net in xone_chainspec::Network::ALL {
        if net == xone_chainspec::Network::Qnet {
            // QNet is the v0.5 chain: its genesis registry slot 0 carries deadline1Block 6300
            // since the canonical reset genesis, read in a pq-devnet build only
            let want = if cfg!(feature = "pq-devnet") { 6300 } else { 0 };
            assert_eq!(net.spec().pq_v05_deadline1_block, want, "{net:?}");
            continue;
        }
        assert_eq!(net.spec().pq_v05_deadline1_block, 0, "{net:?}");
    }
}

#[test]
fn hunt_h35_deadline1_unkeyed_top_candidate_seat_is_filled_by_a_keyed_standby() {
    let (_, q0) = setup(0);
    let (spec, mut q) = setup(q0.number - 1);
    let max = usize::try_from(
        spec.xdpos
            .v2
            .as_ref()
            .unwrap()
            .config_at_round(q.round)
            .unwrap()
            .max_masternodes,
    )
    .unwrap();
    let n = u8::try_from(max + 2).unwrap();
    let big: Vec<Address> = (1..=n).map(addr).collect();
    q.parent_masternodes = big[..max].to_vec();
    // Every candidate has a valid key except the top-ranked addr(1).
    let k: BTreeMap<Address, Bytes> = (2..=n)
        .map(|i| (addr(i), Bytes::from(vec![i; ML_DSA_65_PK])))
        .collect();
    let snap = SnapshotV2 {
        number: q.number - spec.xdpos.gap,
        candidates: big,
    };
    let got = epoch_switch::lists(&spec, &q, &snap, Some(&k), |_| Ok(vec![]))
        .unwrap()
        .validators;
    assert_eq!(
        got.len(),
        max,
        "Deadline 1 must exclude unkeyed candidates from the pool before cutting to {max}"
    );
    assert!(
        !got.contains(&addr(1)),
        "unkeyed top candidate must be excluded"
    );
    assert!(
        got.contains(&addr(u8::try_from(max + 1).unwrap())),
        "keyed standby at rank max+1 must fill the vacated seat"
    );
}

/// The committee and its quorum after Deadline 1 when the first `backups` of four
/// candidates also hold a backup key, through the registry reader of the chain.
#[cfg(feature = "pq-devnet")]
fn committee_with_backups(backups: u8) -> (Vec<Address>, usize) {
    use alloy_primitives::U256;
    use xone_chainspec::ForkBlock;
    use xone_consensus::v2::{
        cert::min_signers,
        hybrid::registry_keys,
        pq_registry_a1::{
            candidate_genesis_writes, key_hash, mapping_address_slot, solidity_bytes_writes,
            struct_field_slot, PQ_REGISTRY_A1_ADDRESS, SLOT_CANDIDATE_BACKUP_KEY,
        },
    };
    use xone_primitives::pq_registry::Role;
    use xone_state::testkit::MemState;

    const ALG: u16 = 0x0002;
    let (_, q0) = setup(0);
    let (mut spec, q) = setup(q0.number - 1);
    spec.pq_consensus_block = ForkBlock::At(0);
    spec.pq_v05_stage1_block = ForkBlock::At(1);
    spec.pq_v05_stage2_block = ForkBlock::At(1);

    let mut state = MemState::default();
    for n in 1..=4u8 {
        for (slot, v) in candidate_genesis_writes(addr(n), ALG, 0, &[n; ML_DSA_65_PK]) {
            state = state.with_slot(PQ_REGISTRY_A1_ADDRESS, slot, v);
        }
    }
    for n in 1..=backups {
        let pk = [0x80 | n; ML_DSA_65_PK];
        let base = mapping_address_slot(addr(n), SLOT_CANDIDATE_BACKUP_KEY);
        let head = [
            (base, U256::from(ALG)),
            (
                struct_field_slot(base, 1),
                U256::from_be_bytes(key_hash(ALG, &pk).0),
            ),
        ];
        for (slot, v) in head
            .into_iter()
            .chain(solidity_bytes_writes(struct_field_slot(base, 2), &pk))
        {
            state = state.with_slot(PQ_REGISTRY_A1_ADDRESS, slot, v);
        }
    }
    let epoch = q.number / spec.xdpos.epoch;
    let k = registry_keys(&spec, &state, &pool(), Role::Vote, epoch).unwrap();
    for n in 1..=4u8 {
        let want = if n <= backups { 2 } else { 1 } * ML_DSA_65_PK;
        assert_eq!(k[&addr(n)].len(), want, "setup: key bytes of candidate {n}");
    }
    let got = set(&spec, &q, Some(&k)).unwrap();
    let quorum = min_signers(got.len(), 0.667).unwrap();
    (got, quorum)
}

#[cfg(feature = "pq-devnet")]
#[test]
fn a_registered_backup_key_does_not_cost_the_candidate_its_seat() {
    for backups in 0..=4 {
        assert_eq!(
            committee_with_backups(backups),
            (pool(), 3),
            "{backups} candidates with a backup key"
        );
    }
}

/// Early rotation: after the deadline, a pool member whose effective key is leanSig
/// `0x0017` in an ML-DSA epoch stays in the set: membership never depends on the key scheme. A
/// member with no key still leaves.
#[test]
fn early_rotation_key_of_another_scheme_keeps_its_seat() {
    let (_, q0) = setup(0);
    let (spec, q) = setup(q0.number - 1);
    let mut k = keys(&[1, 3]);
    k.insert(addr(2), Bytes::from(vec![0x17; 52]));
    assert_eq!(
        set(&spec, &q, Some(&k)).unwrap(),
        vec![addr(1), addr(2), addr(3)]
    );
}

/// The shared vectors `spec/pq/vectors/early_rotation_v06.json`: the masternode set of
/// each switch. The member map holds a key of the listed scheme's size, an empty key when revoked,
/// and no entry without a key. `can_sign` is checked by the `v2::hybrid` early-rotation tests.
#[test]
fn early_rotation_v06_vectors() {
    let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/pq/vectors/early_rotation_v06.json"
    )))
    .unwrap();
    assert_eq!(doc["format"], "xone-pq-early-rotation-vectors/1");
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());
    for v in vectors {
        let id = v["id"].as_str().unwrap();
        let a = |x: &serde_json::Value| x.as_str().unwrap().parse::<Address>().unwrap();
        let mut pool = Vec::new();
        let mut k = BTreeMap::new();
        for c in v["pool"].as_array().unwrap() {
            let who = a(&c["address"]);
            pool.push(who);
            let key = match c["key"].as_str() {
                None => continue,
                Some("revoked") => Bytes::new(),
                Some("0x0002") => Bytes::from(vec![2; ML_DSA_65_PK]),
                Some("0x0017") => Bytes::from(vec![0x17; 52]),
                Some(other) => panic!("{id}: scheme {other}"),
            };
            k.insert(who, key);
        }
        let (_, q0) = setup(0);
        let deadline = if v["deadline1_active"].as_bool().unwrap() {
            q0.number - 1
        } else {
            0
        };
        let (spec, mut q) = setup(deadline);
        q.parent_masternodes = pool.clone();
        let snap = SnapshotV2 {
            number: q.number - spec.xdpos.gap,
            candidates: pool,
        };
        let got = epoch_switch::lists(&spec, &q, &snap, Some(&k), |_| Ok(vec![]))
            .unwrap()
            .validators;
        let want: Vec<Address> = v["expect"]["masternodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(a)
            .collect();
        assert_eq!(got, want, "{id}");
    }
}
