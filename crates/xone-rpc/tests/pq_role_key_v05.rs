#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `eth_getPqRoleKey` on a chain that schedules `pqV05Stage1Block` reads the candidate key of
//! `PQRegistry` 0x...009b, and never the legacy role-key registry 0x...5051.

mod common;
use common::{ask, req, Chain, Cons, Net, Pool};

use alloy_primitives::{Address, Bytes, U256};
use serde_json::{json, Value};
use std::sync::Arc;
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_consensus::v2::pq_registry_a1::{candidate_genesis_writes, PQ_REGISTRY_A1_ADDRESS};
use xone_primitives::pq_registry::{writes, Role, RoleKey, PQ_ROLE_REGISTRY_ADDRESS};
use xone_rpc::{
    api::{Backend, CallOutput, CallRequest, StateApi, TraceOut, Tracer},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::{testkit::MemState, StateRead};

const V: Address = Address::repeat_byte(0x42);
const W: Address = Address::repeat_byte(0x43);

struct Registry(MemState);

impl StateApi for Registry {
    fn state(
        &self,
        _: alloy_primitives::B256,
        f: &mut dyn FnMut(&dyn StateRead),
    ) -> Result<(), xone_sync::bootstrap::retention::Missing> {
        f(&self.0);
        Ok(())
    }
    fn code(&self, _: alloy_primitives::B256) -> Option<Bytes> {
        None
    }
    fn call(
        &self,
        _: alloy_primitives::B256,
        _: &CallRequest,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<CallOutput, RpcError> {
        unreachable!()
    }
    fn estimate_gas(
        &self,
        _: alloy_primitives::B256,
        _: &CallRequest,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<u64, RpcError> {
        unreachable!()
    }
    fn trace(
        &self,
        _: alloy_primitives::B256,
        _: Option<usize>,
        _: &Tracer,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        unreachable!()
    }
}

/// V's candidate key (0x...009b) is 0x22..; V and W also have legacy vote keys (0x...5051) of
/// 0x11.. and 0x33...
fn rpc(v05: bool) -> Arc<Rpc> {
    let mut spec: ChainSpec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    if v05 {
        spec.pq_v05_stage1_block = ForkBlock::At(0);
    }
    let mut slots = Vec::new();
    for (slot, v) in candidate_genesis_writes(V, 0x0002, 3, &vec![0x22; 1_952]) {
        slots.push(((PQ_REGISTRY_A1_ADDRESS, slot), v));
    }
    for (who, n) in [(V, 0x11u8), (W, 0x33u8)] {
        let rk = RoleKey {
            alg_id: 2,
            public_key: vec![n; 1_952].into(),
            valid_from_epoch: 0,
            valid_to_epoch: 0,
        };
        for (s, v) in writes(who, Role::Vote, 0, &rk) {
            slots.push(((PQ_ROLE_REGISTRY_ADDRESS, s), v));
        }
    }
    let _ = U256::ZERO;
    Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(spec)),
            state: Arc::new(Registry(MemState::slots(slots))),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    )
}

fn get(r: &Rpc, params: Value) -> Value {
    ask(r, req(1, "eth_getPqRoleKey", params))["result"].clone()
}

#[test]
fn v05_chain_reads_009b_and_never_falls_back_to_5051() {
    let r = rpc(true);
    let (v, w) = (format!("{V:#x}"), format!("{W:#x}"));
    for role in [0, 1, 2] {
        let a = get(&r, json!([v, role, 4]));
        assert_eq!(a["state"], "active", "role {role}");
        assert_eq!(a["algId"], "0x2");
        assert_eq!(a["validFromEpoch"], "0x3");
        let pk = a["publicKey"].as_str().unwrap();
        assert_eq!(pk.len(), 2 + 2 * 1_952);
        assert!(pk.starts_with("0x2222"), "role {role}: {pk:.10}");
    }
    // before activation
    assert_eq!(get(&r, json!([v, 1, 2]))["state"], "unregistered");
    // W is registered only in the legacy registry: not visible on the v0.5 chain
    assert_eq!(get(&r, json!([w, 1, 4]))["state"], "unregistered");
    // SignTx has no v0.5 key
    assert_eq!(get(&r, json!([v, 3, 4]))["state"], "unregistered");
}

#[test]
fn chain_without_stage1_keeps_the_legacy_registry() {
    let r = rpc(false);
    let (v, w) = (format!("{V:#x}"), format!("{W:#x}"));
    let a = get(&r, json!([v, 1, 4]));
    assert!(a["publicKey"].as_str().unwrap().starts_with("0x1111"));
    let b = get(&r, json!([w, 1, 4]));
    assert!(b["publicKey"].as_str().unwrap().starts_with("0x3333"));
}

#[test]
fn v05_role_key_enforces_0x88_owner_check_and_exposes_backup_key() {
    use alloy_primitives::{keccak256, B256};
    use xone_consensus::v2::pq_registry_a1::{
        key_hash, mapping_address_slot, struct_field_slot, SLOT_CANDIDATE_BACKUP_KEY,
        SLOT_CANDIDATE_REGISTERED_OWNER,
    };
    use xone_state::system_contracts::validator_0x88;

    let mut spec: ChainSpec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    spec.pq_v05_stage1_block = ForkBlock::At(0);

    let owner = Address::repeat_byte(0xAA);
    let other_owner = Address::repeat_byte(0xBB);
    let mut slots = Vec::new();
    for (slot, val) in candidate_genesis_writes(V, 0x0002, 3, &vec![0x22; 1_952]) {
        slots.push(((PQ_REGISTRY_A1_ADDRESS, slot), val));
    }
    // Record registered owner = owner in slot 14 and backup key in slot 15.
    slots.push((
        (
            PQ_REGISTRY_A1_ADDRESS,
            mapping_address_slot(V, SLOT_CANDIDATE_REGISTERED_OWNER),
        ),
        U256::from_be_bytes(owner.into_word().0),
    ));
    let bak_pk = vec![0x44u8; 1_952];
    let bak_base = mapping_address_slot(V, SLOT_CANDIDATE_BACKUP_KEY);
    slots.push((
        (PQ_REGISTRY_A1_ADDRESS, bak_base),
        U256::from(2u64) | (U256::from(3u64) << 16),
    ));
    slots.push((
        (PQ_REGISTRY_A1_ADDRESS, struct_field_slot(bak_base, 1)),
        U256::from_be_bytes(key_hash(2, &bak_pk).0),
    ));
    let pk_slot = struct_field_slot(bak_base, 2);
    slots.push((
        (PQ_REGISTRY_A1_ADDRESS, pk_slot),
        U256::from(bak_pk.len() * 2 + 1),
    ));
    let data_base = U256::from_be_bytes(keccak256(pk_slot.as_slice()).0);
    for (i, chunk) in bak_pk.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        slots.push((
            (
                PQ_REGISTRY_A1_ADDRESS,
                B256::from(data_base.wrapping_add(U256::from(i))),
            ),
            U256::from_be_bytes(word),
        ));
    }

    // 0x88 validatorsState[V].owner slot (mapping(address => struct) at slot 1, offset 0).
    let mut key_buf = [0u8; 64];
    key_buf[12..32].copy_from_slice(V.as_slice());
    key_buf[32..64]
        .copy_from_slice(&U256::from(validator_0x88::VALIDATORS_STATE).to_be_bytes::<32>());
    let val_owner_slot = keccak256(key_buf);

    let make_rpc = |owner_on_0x88: Address| {
        let mut s = slots.clone();
        s.push((
            (validator_0x88::ADDRESS, val_owner_slot),
            U256::from_be_bytes(owner_on_0x88.into_word().0),
        ));
        Rpc::new(
            Backend {
                chain: Arc::new(Chain::new(spec.clone())),
                state: Arc::new(Registry(MemState::slots(s))),
                pool: Arc::new(Pool),
                net: Arc::new(Net),
                consensus: Arc::new(Cons),
            },
            Limits::default(),
        )
    };

    let v = format!("{V:#x}");
    // Matching owner: active primary + backupKey returned.
    let ok_rpc = make_rpc(owner);
    let res = get(&ok_rpc, json!([v, 1, 4]));
    assert_eq!(res["state"], "active");
    assert!(res["publicKey"].as_str().unwrap().starts_with("0x2222"));
    assert!(res["backupKey"]["publicKey"]
        .as_str()
        .unwrap()
        .starts_with("0x4444"));

    // Mismatched 0x88 owner: treated as unregistered (matching consensus).
    let stale_rpc = make_rpc(other_owner);
    let stale = get(&stale_rpc, json!([v, 1, 4]));
    assert_eq!(stale["state"], "unregistered");
}

/// A v0.5 chain whose candidate `who` holds an active `scheme` key of `pk` in `PQRegistry`
/// 0x...009b from epoch 3, plus a slot-15 backup key of `backup` when given.
fn registry_rpc(who: Address, scheme: u16, pk: &[u8], backup: Option<(u16, Vec<u8>)>) -> Arc<Rpc> {
    use xone_consensus::v2::pq_registry_a1::{
        key_hash, mapping_address_slot, solidity_bytes_writes, struct_field_slot,
        SLOT_CANDIDATE_BACKUP_KEY,
    };
    let mut spec: ChainSpec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    spec.pq_v05_stage1_block = ForkBlock::At(0);
    let mut slots = Vec::new();
    for (slot, val) in candidate_genesis_writes(who, scheme, 3, pk) {
        slots.push(((PQ_REGISTRY_A1_ADDRESS, slot), val));
    }
    if let Some((bak_scheme, bak_pk)) = backup {
        let base = mapping_address_slot(who, SLOT_CANDIDATE_BACKUP_KEY);
        slots.push((
            (PQ_REGISTRY_A1_ADDRESS, base),
            U256::from(bak_scheme) | (U256::from(3u64) << 16),
        ));
        slots.push((
            (PQ_REGISTRY_A1_ADDRESS, struct_field_slot(base, 1)),
            U256::from_be_bytes(key_hash(bak_scheme, &bak_pk).0),
        ));
        for (slot, val) in solidity_bytes_writes(struct_field_slot(base, 2), &bak_pk) {
            slots.push(((PQ_REGISTRY_A1_ADDRESS, slot), val));
        }
    }
    Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(spec)),
            state: Arc::new(Registry(MemState::slots(slots))),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    )
}

fn v05_account_key(r: &Rpc, who: &str) -> Value {
    ask(r, req(2, "eth_getPqV05Account", json!([who, 4])))["result"]["candidate"]["effective"]
        .clone()
}

fn hex_of(byte: u8, len: usize) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(len))
}

#[test]
fn v05_leansig_0x17_role_returns_the_52_byte_key_of_pq_v05_account() {
    let r = registry_rpc(V, 0x0017, &[0x55; 52], None);
    let v = format!("{V:#x}");
    let account = v05_account_key(&r, &v);
    assert_eq!(account["schemeId"], "0x17");
    assert_eq!(account["publicKey"], hex_of(0x55, 52));
    for role in [0, 1, 2] {
        let a = get(&r, json!([v, role, 4]));
        assert_eq!(a["state"], "active", "role {role}");
        assert_eq!(a["algId"], "0x17", "role {role}");
        assert_eq!(a["validFromEpoch"], "0x3", "role {role}");
        let pk = a["publicKey"].as_str().unwrap();
        assert_eq!(pk.len(), 2 + 2 * 52, "role {role}");
        assert_eq!(a["publicKey"], account["publicKey"], "role {role}");
    }
    // before activation, and SignTx, stay unregistered
    assert_eq!(get(&r, json!([v, 1, 2]))["state"], "unregistered");
    assert_eq!(get(&r, json!([v, 3, 4]))["state"], "unregistered");
}

#[test]
fn v05_ml_dsa_and_slh_dsa_roles_keep_their_keys() {
    // ML-DSA-65 primary (1,952 B) with an SLH-DSA-SHA2-128s backup (32 B).
    let r = registry_rpc(V, 0x0002, &[0x22; 1_952], Some((0x0004, vec![0x66; 32])));
    let v = format!("{V:#x}");
    for role in [0, 1, 2] {
        let a = get(&r, json!([v, role, 4]));
        assert_eq!(a["state"], "active", "role {role}");
        assert_eq!(a["algId"], "0x2", "role {role}");
        assert_eq!(a["publicKey"], hex_of(0x22, 1_952), "role {role}");
        assert_eq!(a["backupKey"]["algId"], "0x4", "role {role}");
        assert_eq!(a["backupKey"]["publicKey"], hex_of(0x66, 32), "role {role}");
    }
    // ML-DSA-87 primary (2,592 B).
    let r87 = registry_rpc(W, 0x0003, &[0x77; 2_592], None);
    let w = format!("{W:#x}");
    let a = get(&r87, json!([w, 1, 4]));
    assert_eq!(a["state"], "active");
    assert_eq!(a["algId"], "0x3");
    assert_eq!(a["publicKey"], hex_of(0x77, 2_592));
}

#[test]
fn v05_key_of_the_wrong_length_for_its_scheme_stays_blank() {
    let r = registry_rpc(V, 0x0017, &[0x55; 51], None);
    let v = format!("{V:#x}");
    let a = get(&r, json!([v, 1, 4]));
    assert_eq!(a["state"], "active");
    assert_eq!(a["publicKey"], "0x");
}
