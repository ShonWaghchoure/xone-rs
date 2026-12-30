#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! The `exclude`-mode PQ equivocation penalty map of `PQRegistry` (`0x...009b`) must not share
//! a storage slot with any `PQRegistry` state variable. `registerOwnerPQ` sets
//! `legacyOwnerBound[msg.sender]` (slot 10) to `true`, so a penalty map at slot 10 made every
//! self-owned validator that registered its owner key look like an equivocation offender.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::{ChainSpec, Network, PqEquivocationPenalty, PqEquivocationPolicy};
use xone_consensus::v2::pq_equivocation::{
    is_penalised, penalty_slot, penalty_writes, VerifiedEquivocation, SLOT_PQ_EQUIVOCATION_PENALTY,
};
use xone_consensus::v2::pq_registry_a1::{
    framed_digest, key_hash, mapping_address_slot, pq_registry_a1_runtime_bytes,
    PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
};
use xone_evm::{
    api::{run_tx, AccountView, State, StateDiff, TxInput},
    spec::XdcBlock,
};

const PQ_REGISTRY_SOL: &str = include_str!("../contracts/PQRegistry.sol");
const VALIDATOR_0X88: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
]);
const SCHEME_MLDSA_65: u16 = 0x0002;
const MOCK_0X88_CODE: [u8; 12] = [
    0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
];

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    storage: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn fund(&mut self, a: Address) {
        self.accounts.insert(
            a,
            AccountView {
                balance: U256::from(10u64).pow(U256::from(21)),
                code_hash: KECCAK256_EMPTY,
                ..Default::default()
            },
        );
    }

    fn deploy(&mut self, a: Address, bytecode: &[u8]) {
        let code = Bytes::copy_from_slice(bytecode);
        let code_hash = keccak256(&code);
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
                code_hash,
                ..Default::default()
            },
        );
    }

    fn apply_diff(&mut self, diff: &StateDiff) {
        for (addr, acc) in diff {
            let entry = self.accounts.entry(*addr).or_default();
            entry.balance = acc.balance;
            entry.nonce = acc.nonce;
            for (k, v) in &acc.slots {
                self.storage.insert((*addr, *k), *v);
            }
        }
    }

    fn sload_registry(&self) -> impl Fn(B256) -> U256 + '_ {
        move |slot| {
            self.storage
                .get(&(PQ_REGISTRY_A1_ADDRESS, U256::from_be_bytes(slot.0)))
                .copied()
                .unwrap_or(U256::ZERO)
        }
    }
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

fn pad32(data: &[u8]) -> Vec<u8> {
    let padded = data.len().div_ceil(32).saturating_mul(32);
    let mut out = Vec::with_capacity(32 + padded);
    out.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
    out.extend_from_slice(data);
    out.resize(32 + padded, 0u8);
    out
}

fn encode_register_owner(scheme_id: u16, pk: &[u8], pop_sig: &[u8]) -> Vec<u8> {
    let sel = keccak256(b"registerOwnerPQ(uint16,bytes,bytes)");
    let pk_enc = pad32(pk);
    let sig_enc = pad32(pop_sig);
    let mut out = Vec::new();
    out.extend_from_slice(&sel[..4]);
    out.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96 + pk_enc.len()).to_be_bytes::<32>());
    out.extend_from_slice(&pk_enc);
    out.extend_from_slice(&sig_enc);
    out
}

fn setup() -> (Mem, u64) {
    let spec = Network::Devnet.spec();
    let mut mem = Mem::default();
    let runtime = pq_registry_a1_runtime_bytes().expect("pinned runtime decodes");
    mem.deploy(PQ_REGISTRY_A1_ADDRESS, &runtime);
    mem.deploy(VALIDATOR_0X88, &MOCK_0X88_CODE);
    let cfg = U256::from(900u64)
        | (U256::from(450u64) << 64)
        | (U256::from(10_000u64) << 128)
        | (U256::from(5_000u64) << 192);
    mem.storage
        .insert((PQ_REGISTRY_A1_ADDRESS, U256::from(SLOT_CONFIG)), cfg);
    (mem, spec.chain_id)
}

fn register_owner_pq(mem: &mut Mem, chain_id: u64, owner: Address, seed: u8) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    let pk = pk.into_bytes().to_vec();
    let mut payload = Vec::new();
    payload.extend_from_slice(&U256::from(SCHEME_MLDSA_65).to_be_bytes::<32>());
    payload.extend_from_slice(key_hash(SCHEME_MLDSA_65, &pk).as_slice());
    let digest = framed_digest(
        "XDC-PQ-V05-REG-OWNER",
        chain_id,
        PQ_REGISTRY_A1_ADDRESS,
        owner,
        0,
        &payload,
    )
    .expect("owner digest builds");
    let pop = sk
        .try_sign_with_seed(&[0u8; 32], digest.as_slice(), &[])
        .expect("ML-DSA-65 sign succeeds")
        .to_vec();
    let spec = Network::Devnet.spec();
    let mut rules = xone_evm::spec::rules(&spec, 100).expect("devnet rules build");
    rules.pq_verify = true;
    rules.fee_to_owner = false;
    let block = XdcBlock {
        number: 100,
        timestamp: 1_700_000_100,
        gas_limit: 30_000_000,
        beneficiary: Address::repeat_byte(0xfe),
        base_fee: Some(1_000_000_000),
        ..Default::default()
    };
    let tx = TxInput {
        caller: owner,
        to: Some(PQ_REGISTRY_A1_ADDRESS),
        nonce: 0,
        gas_limit: 10_000_000,
        gas_price: 1_000_000_000,
        data: Bytes::from(encode_register_owner(SCHEME_MLDSA_65, &pk, &pop)),
        ..Default::default()
    };
    let res = run_tx(&mut *mem, &spec, rules, &block, None, [], &tx).expect("no EVM fault");
    assert!(res.0.success, "registerOwnerPQ must succeed");
    mem.apply_diff(&res.1);
}

/// Storage slots that `PQRegistry.sol` declares, read from the `// slot N` annotation that
/// every state-variable declaration carries.
fn contract_slots() -> Vec<u64> {
    PQ_REGISTRY_SOL
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .filter(|line| line.contains(';'))
        .filter_map(|line| line.split_once("// slot ").map(|(_, tail)| tail))
        .map(|tail| {
            let n: String = tail.chars().take_while(char::is_ascii_digit).collect();
            n.parse().expect("slot number")
        })
        .collect()
}

#[test]
fn penalty_slot_does_not_collide_with_any_pq_registry_state_variable() {
    let slots = contract_slots();
    let mut sorted = slots.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        (0..=15).collect::<Vec<u64>>(),
        "PQRegistry declares slots 0..=15"
    );
    assert!(slots.contains(&10), "legacyOwnerBound is slot 10");
    let highest = *slots.iter().max().expect("contract has state variables");
    assert!(
        !slots.contains(&SLOT_PQ_EQUIVOCATION_PENALTY),
        "penalty slot {SLOT_PQ_EQUIVOCATION_PENALTY} is a PQRegistry state variable"
    );
    assert!(
        SLOT_PQ_EQUIVOCATION_PENALTY > highest,
        "penalty slot {SLOT_PQ_EQUIVOCATION_PENALTY} must be above the highest contract slot {highest}"
    );
}

#[test]
fn register_owner_pq_never_marks_a_validator_penalised() {
    let (mut mem, chain_id) = setup();
    // A self-owned validator: the candidate address is also the 0x88 owner that registers.
    let validator = Address::repeat_byte(0xa4);
    mem.fund(validator);
    register_owner_pq(&mut mem, chain_id, validator, 0x01);

    // The contract wrote legacyOwnerBound[validator] = true at slot 10 ...
    let legacy = mapping_address_slot(validator, 10);
    assert_eq!(mem.sload_registry()(legacy), U256::from(1u64));
    // ... and the penalty check must not read that word.
    assert_ne!(penalty_slot(validator), legacy);
    assert!(
        !is_penalised(validator, mem.sload_registry()),
        "registerOwnerPQ must never flag a validator as an equivocation offender"
    );

    // A real penalty written by the policy is still recorded and read back.
    let mut spec: ChainSpec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    let policy = PqEquivocationPolicy {
        activation_block: Some(1),
        penalty: PqEquivocationPenalty::Exclude,
        retire_key: false,
    };
    let offence = VerifiedEquivocation {
        signer: validator,
        round: 1,
        gap: 0,
    };
    let writes = penalty_writes(&policy, &spec, 10, &offence, mem.sload_registry());
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].slot, penalty_slot(validator));
    mem.storage.insert(
        (
            PQ_REGISTRY_A1_ADDRESS,
            U256::from_be_bytes(writes[0].slot.0),
        ),
        writes[0].value,
    );
    assert!(is_penalised(validator, mem.sload_registry()));
}
