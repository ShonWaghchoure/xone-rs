#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test
//! Scheduled fork upgrades of standalone `PQRegistry` (`0x009b`), on the QNet (chain 5051) genesis:
//!
//! 1. The block 0 hash stays that of live 5051 (`0x49c4c492...`), whose `0x009b` code is the
//!    19,102-byte v2 runtime.
//! 2. On 5051 both registry rows fire at block 5400 and the v2 row wins. It writes the same
//!    19,102-byte runtime, so the 18,938-byte v1 runtime is never installed there.
//! 3. On a synthetic chain with split rows, `0x009b` keeps its code before the first row, then
//!    changes in place to the 18,938-byte v1 runtime and, at the v2 row, to the 22,267-byte v0.6
//!    runtime. Storage and other contracts are preserved, and calls to `ownerNonces(address)` and
//!    `voterNonces(address)` succeed after the v2 row.

use std::sync::atomic::AtomicBool;

use alloy_primitives::{address, b256, keccak256, Address, Bytes, B256, U256};
use xone_chainspec::{ForkBlock, Network};
use xone_consensus::{v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS, verify::Body};
use xone_executor::{
    call::{call_cancellable, CallMsg, CallStatus},
    execute_unsealed, pq_registry_upgrade_code, pq_registry_v06_pinned_code,
    pq_registry_v1_upgrade_code, pq_registry_v2_pinned_code, pq_registry_v2_upgrade_code,
    BlockOutcome, Env,
};
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, StateRead};

mod support;
use support::World;

const OTHER_CONTRACT: Address = address!("1111111111111111111111111111111111111111");

fn header_at(number: u64, parent_hash: B256, timestamp: u64) -> Header {
    Header {
        parent_hash,
        number,
        gas_limit: 30_000_000,
        timestamp,
        base_fee: Some(U256::from(12_500_000_000u64)),
        ..Header::default()
    }
}

/// A header below the EIP-1559 row, which carries no base fee (blocks 538 to 540 on QNet).
fn header_at_no_base_fee(number: u64, parent_hash: B256) -> Header {
    Header {
        base_fee: None,
        ..header_at(number, parent_hash, 0)
    }
}

fn apply_outcome(world: &mut World, out: &BlockOutcome) {
    for (addr, acc) in &out.diff.accounts {
        match acc {
            Some(a) => {
                world.accounts.insert(*addr, a.clone());
            }
            None => {
                world.accounts.remove(addr);
            }
        }
    }
    for ((addr, slot), val) in &out.diff.storage {
        world.slots.insert((*addr, *slot), *val);
    }
    for (hash, code) in &out.codes {
        world.codes.insert(*hash, code.clone());
    }
}

#[test]
fn qnet_5051_scheduled_fork_upgrades_pq_registry_in_place_and_preserves_state() {
    let genesis = Network::Qnet.genesis().unwrap();
    let mut spec = Network::Qnet.spec();
    assert_eq!(
        genesis.hash(&spec).unwrap(),
        b256!("49c4c4928a2cda5bb846c4e12b36f916812b5d81bc6247a75f8a7f5baebcb294")
    );
    // Cargo can enable pq-devnet for the chainspec through another workspace member.
    let scheduled = |height| {
        if xone_chainspec::PQ_DEVNET_BUILD {
            ForkBlock::At(height)
        } else {
            ForkBlock::Never
        }
    };
    assert_eq!(spec.pq_registry_upgrade_block, scheduled(5400));
    assert_eq!(spec.pq_registry_v2_upgrade_block, scheduled(5400));
    assert_eq!(spec.pq_leansig_v06_block, scheduled(107_100));

    // Synthetic split schedule at small blocks (no V2 QC headers): pre-fork, v1 row (18,938 bytes),
    // then v2 row (22,267 bytes, v0.6 lifecycle). Live 5051 has both rows at 5400.
    let fork_block = 2000u64;
    let v2_fork_block = 2001u64;
    spec.pq_registry_upgrade_block = ForkBlock::At(fork_block);
    spec.pq_registry_v2_upgrade_block = ForkBlock::At(v2_fork_block);
    spec.xdpos.v2 = None;
    // A chain that activates the v0.6 runtime at its v2 row (as 5150 does at block 540); live
    // 5051 keeps the pinned v2 runtime there (see the test below).
    spec.genesis_hash = B256::ZERO;

    let old_code = genesis
        .alloc
        .get(&PQ_REGISTRY_A1_ADDRESS)
        .expect("0x009b in qnet genesis")
        .code
        .clone();
    assert_eq!(old_code.len(), 19_102);
    let old_hash = keccak256(&old_code);

    let v1_code = pq_registry_v1_upgrade_code().unwrap();
    assert_eq!(v1_code.len(), 18_938);
    let v1_hash = keccak256(&v1_code);
    assert_ne!(old_hash, v1_hash);

    let new_code = pq_registry_upgrade_code().unwrap();
    assert_eq!(new_code.len(), 22_267);
    let new_hash = keccak256(&new_code);
    assert_eq!(
        new_hash,
        b256!("be312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e")
    );
    assert_ne!(v1_hash, new_hash);

    let mut world = World::default();
    let slot0_val: U256 = genesis
        .alloc
        .get(&PQ_REGISTRY_A1_ADDRESS)
        .unwrap()
        .storage
        .get(&B256::ZERO)
        .copied()
        .unwrap_or(B256::ZERO)
        .into();
    let sentinel_slot = B256::from(U256::from(77u64));
    let sentinel_val: U256 =
        b256!("abcdef0000000000000000000000000000000000000000000000000000001234").into();

    world.accounts.insert(
        PQ_REGISTRY_A1_ADDRESS,
        Account {
            nonce: 1,
            balance: WideBalance::from(U256::from(42u64)),
            storage_root: B256::ZERO,
            code_hash: old_hash,
        },
    );
    world.codes.insert(old_hash, old_code.clone());
    world
        .slots
        .insert((PQ_REGISTRY_A1_ADDRESS, B256::ZERO), slot0_val);
    world
        .slots
        .insert((PQ_REGISTRY_A1_ADDRESS, sentinel_slot), sentinel_val);

    // Seed an unrelated contract to prove existing contracts and storage are untouched.
    let other_code =
        Bytes::from_static(&[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    let other_hash = keccak256(&other_code);
    world.accounts.insert(
        OTHER_CONTRACT,
        Account {
            nonce: 5,
            balance: WideBalance::from(U256::from(999u64)),
            storage_root: B256::ZERO,
            code_hash: other_hash,
        },
    );
    world.codes.insert(other_hash, other_code.clone());
    world
        .slots
        .insert((OTHER_CONTRACT, B256::ZERO), sentinel_val);

    let parent = header_at(fork_block - 2, B256::ZERO, 1_797_700_000);
    let parent_hash = parent.hash();

    // 1. Pre-fork block (fork_block - 1): 0x009b keeps old bytecode and untouched storage.
    let pre_hdr = header_at(fork_block - 1, parent_hash, 1_797_700_002);
    let pre_out = execute_unsealed(
        &spec,
        &world,
        &pre_hdr,
        Address::ZERO,
        &Body::default(),
        &parent,
        &world,
    )
    .expect("pre-fork execute");
    apply_outcome(&mut world, &pre_out);

    assert_eq!(
        world.account(PQ_REGISTRY_A1_ADDRESS).unwrap().code_hash,
        old_hash
    );
    assert_eq!(
        world.storage(PQ_REGISTRY_A1_ADDRESS, sentinel_slot),
        sentinel_val
    );

    // 2. Fork block (fork_block): 0x009b is upgraded in place; storage, balance, nonce, and other contracts stay.
    let fork_hdr = header_at(fork_block, pre_hdr.hash(), 1_797_700_004);
    let fork_out = execute_unsealed(
        &spec,
        &world,
        &fork_hdr,
        Address::ZERO,
        &Body::default(),
        &pre_hdr,
        &world,
    )
    .expect("fork execute");
    apply_outcome(&mut world, &fork_out);

    let upgraded_v1 = world.account(PQ_REGISTRY_A1_ADDRESS).unwrap();
    assert_eq!(upgraded_v1.code_hash, v1_hash);
    assert_eq!(upgraded_v1.nonce, 1);
    assert_eq!(upgraded_v1.balance, WideBalance::from(U256::from(42u64)));
    assert_eq!(world.code(v1_hash).unwrap().unwrap().len(), 18_938);
    assert_eq!(world.storage(PQ_REGISTRY_A1_ADDRESS, B256::ZERO), slot0_val);
    assert_eq!(
        world.storage(PQ_REGISTRY_A1_ADDRESS, sentinel_slot),
        sentinel_val
    );

    // 3. V2 fork block (v2_fork_block): 0x009b upgrades in place to the 22,267-byte v0.6 runtime while
    //    preserving all storage slots, balance, nonce, and unrelated contracts.
    let v2_hdr = header_at(v2_fork_block, fork_hdr.hash(), 1_797_700_006);
    let v2_out = execute_unsealed(
        &spec,
        &world,
        &v2_hdr,
        Address::ZERO,
        &Body::default(),
        &fork_hdr,
        &world,
    )
    .expect("v2 fork execute");
    apply_outcome(&mut world, &v2_out);

    let upgraded = world.account(PQ_REGISTRY_A1_ADDRESS).unwrap();
    assert_eq!(upgraded.code_hash, new_hash);
    assert_eq!(upgraded.nonce, 1);
    assert_eq!(upgraded.balance, WideBalance::from(U256::from(42u64)));
    assert_eq!(world.code(new_hash).unwrap().unwrap().len(), 22_267);
    assert_eq!(world.storage(PQ_REGISTRY_A1_ADDRESS, B256::ZERO), slot0_val);
    assert_eq!(
        world.storage(PQ_REGISTRY_A1_ADDRESS, sentinel_slot),
        sentinel_val
    );

    // Other contract untouched.
    let other_acc = world.account(OTHER_CONTRACT).unwrap();
    assert_eq!(other_acc.code_hash, other_hash);
    assert_eq!(other_acc.nonce, 5);
    assert_eq!(other_acc.balance, WideBalance::from(U256::from(999u64)));
    assert_eq!(world.storage(OTHER_CONTRACT, B256::ZERO), sentinel_val);

    // 4. Post-v2-fork calls to ownerNonces(address) and voterNonces(address) (slot 13) succeed.
    let cancel = AtomicBool::new(false);
    for sig in [
        b"ownerNonces(address)".as_slice(),
        b"voterNonces(address)".as_slice(),
    ] {
        let selector = &keccak256(sig)[..4];
        let mut calldata = Vec::with_capacity(36);
        calldata.extend_from_slice(selector);
        calldata.extend_from_slice(&[0u8; 32]);
        let msg = CallMsg {
            to: Some(PQ_REGISTRY_A1_ADDRESS),
            data: Bytes::from(calldata),
            gas: 500_000,
            ..CallMsg::default()
        };
        let res = call_cancellable(&spec, &world, &v2_hdr, &world, &msg, &cancel)
            .expect("post-v2-fork nonce call");
        assert_eq!(res.status, CallStatus::Success);
        assert_eq!(res.output.as_ref(), &[0u8; 32]);
    }
}

/// Live QNet 5051 (genesis `0x49c4c492...b294`) wrote the 19,102-byte v2 runtime
/// (`0xeca256fd...e263`, the same as its genesis code) at `pqRegistryV2UpgradeBlock` 5400, header
/// `0x9e95b0ea...8bc9`, state root `0x08382cef...8b82`; `eth_getCode(0x...009b)` at the live head
/// still returns it. A build that wrote the v0.6 runtime there changed the `0x009b` code hash and
/// so the block 5400 state root. State below the RPC's retained window is pruned, so the pin is
/// checked on the `0x009b` account, the only account the row writes.
#[test]
fn qnet_5051_v2_row_writes_the_code_live_5051_holds() {
    const LIVE_5051_V2: B256 =
        b256!("eca256fd298e5f67bf718b914477cc3bb6e9a6acb440ed768e69a9bce928e263");
    let genesis = Network::Qnet.genesis().unwrap();
    let mut spec = Network::Qnet.spec();
    assert_eq!(
        spec.genesis_hash,
        b256!("49c4c4928a2cda5bb846c4e12b36f916812b5d81bc6247a75f8a7f5baebcb294")
    );
    let genesis_code = genesis.alloc[&PQ_REGISTRY_A1_ADDRESS].code.clone();
    assert_eq!(keccak256(&genesis_code), LIVE_5051_V2);

    // every historical upgrade runtime stays pinned: a contract change cannot move them
    assert_eq!(
        keccak256(pq_registry_v1_upgrade_code().unwrap()),
        b256!("999fb7f8cba8b61cd0d0af428063b5653563f21faf7af15a984af13119684db8")
    );
    assert_eq!(
        keccak256(pq_registry_v2_pinned_code().unwrap()),
        LIVE_5051_V2
    );
    assert_eq!(
        keccak256(pq_registry_v2_upgrade_code(&spec).unwrap()),
        LIVE_5051_V2
    );
    let mut other = spec.clone();
    other.genesis_hash = B256::ZERO;
    assert_eq!(
        pq_registry_v2_upgrade_code(&other).unwrap(),
        pq_registry_upgrade_code().unwrap()
    );

    // both rows at one block (5400 on 5051; moved to 2000 so the header needs no V2 QC): v2 wins
    spec.pq_registry_upgrade_block = ForkBlock::At(2000);
    spec.pq_registry_v2_upgrade_block = ForkBlock::At(2000);
    spec.xdpos.v2 = None;
    let mut world = World::default();
    world.accounts.insert(
        PQ_REGISTRY_A1_ADDRESS,
        Account {
            nonce: 1,
            balance: WideBalance::from(U256::ZERO),
            storage_root: B256::ZERO,
            code_hash: LIVE_5051_V2,
        },
    );
    world.codes.insert(LIVE_5051_V2, genesis_code);
    let parent = header_at(1999, B256::ZERO, 1_797_700_000);
    let hdr = header_at(2000, parent.hash(), 1_797_700_002);
    let out = execute_unsealed(
        &spec,
        &world,
        &hdr,
        Address::ZERO,
        &Body::default(),
        &parent,
        &world,
    )
    .expect("upgrade block executes");
    apply_outcome(&mut world, &out);
    assert_eq!(
        world.account(PQ_REGISTRY_A1_ADDRESS).unwrap().code_hash,
        LIVE_5051_V2
    );
}

/// Chain 5150 (genesis `0x898f71c6...4b88`) holds the 19,102-byte v2 runtime at `0x009b` in its
/// genesis and at block 539, and the 22,267-byte WP v0.6 runtime from block 540
/// (`pqRegistryV2UpgradeBlock`), keccak `0xbe312ced...ef7e`. Read-only `eth_getCode` on the
/// public chain 5150 RPC: block 0 and 539 `0xeca256fd...e263`, block 540 and the head
/// `0xbe312ced...ef7e` (22,267 bytes).
#[test]
fn chain_5150_v2_row_writes_the_pinned_v06_runtime_at_block_540() {
    const GENESIS_5150: B256 =
        b256!("898f71c64f51b2b8ecf73f5b641e9fa654649a857a4c33171d5838d44cb74b88");
    const LIVE_5150_GENESIS_CODE: B256 =
        b256!("eca256fd298e5f67bf718b914477cc3bb6e9a6acb440ed768e69a9bce928e263");
    const LIVE_5150_AT_540: B256 =
        b256!("be312cedfc41afc81ac6a5f9ec5103663f338fb2f95f24d1a327021ba3c3ef7e");
    let genesis = Network::Qnet.genesis().unwrap();
    let mut spec = Network::Qnet.spec();
    // The chain 5150 genesis holds the same v2 runtime at `0x009b` as the QNet genesis.
    let genesis_code = genesis.alloc[&PQ_REGISTRY_A1_ADDRESS].code.clone();
    assert_eq!(genesis_code.len(), 19_102);
    assert_eq!(keccak256(&genesis_code), LIVE_5150_GENESIS_CODE);
    spec.genesis_hash = GENESIS_5150;

    // The selector returns the pinned historical file, compared with the live digest.
    let pinned = pq_registry_v06_pinned_code().unwrap();
    assert_eq!(pinned.len(), 22_267);
    assert_eq!(keccak256(&pinned), LIVE_5150_AT_540);
    assert_eq!(
        keccak256(pq_registry_v2_upgrade_code(&spec).unwrap()),
        LIVE_5150_AT_540
    );
    let mut other = spec.clone();
    other.genesis_hash = B256::ZERO;
    assert_eq!(
        pq_registry_v2_upgrade_code(&other).unwrap(),
        pq_registry_upgrade_code().unwrap()
    );

    // Chain 5150 schedule: both registry rows at block 540, as on the live chain.
    spec.pq_registry_upgrade_block = ForkBlock::At(540);
    spec.pq_registry_v2_upgrade_block = ForkBlock::At(540);
    spec.xdpos.v2 = None;

    let sentinel_slot = B256::from(U256::from(77u64));
    let sentinel_val: U256 =
        b256!("abcdef0000000000000000000000000000000000000000000000000000001234").into();
    let mut world = World::default();
    world.accounts.insert(
        PQ_REGISTRY_A1_ADDRESS,
        Account {
            nonce: 1,
            balance: WideBalance::from(U256::from(42u64)),
            storage_root: B256::ZERO,
            code_hash: LIVE_5150_GENESIS_CODE,
        },
    );
    world
        .codes
        .insert(LIVE_5150_GENESIS_CODE, genesis_code.clone());
    world
        .slots
        .insert((PQ_REGISTRY_A1_ADDRESS, sentinel_slot), sentinel_val);

    // Block 539: `0x009b` still holds the genesis v2 runtime.
    let parent = header_at_no_base_fee(538, B256::ZERO);
    let hdr_539 = header_at_no_base_fee(539, parent.hash());
    let out = execute_unsealed(
        &spec,
        &world,
        &hdr_539,
        Address::ZERO,
        &Body::default(),
        &parent,
        &world,
    )
    .expect("block 539 executes");
    apply_outcome(&mut world, &out);
    assert_eq!(
        world.account(PQ_REGISTRY_A1_ADDRESS).unwrap().code_hash,
        LIVE_5150_GENESIS_CODE
    );

    // Block 540: the v2 row wins over the v1 row and writes the pinned v0.6 runtime.
    let hdr_540 = header_at_no_base_fee(540, hdr_539.hash());
    let out = execute_unsealed(
        &spec,
        &world,
        &hdr_540,
        Address::ZERO,
        &Body::default(),
        &hdr_539,
        &world,
    )
    .expect("block 540 executes");
    apply_outcome(&mut world, &out);
    let acc = world.account(PQ_REGISTRY_A1_ADDRESS).unwrap();
    assert_eq!(acc.code_hash, LIVE_5150_AT_540);
    assert_eq!(world.code(LIVE_5150_AT_540).unwrap().unwrap(), pinned);
    assert_eq!(acc.nonce, 1);
    assert_eq!(acc.balance, WideBalance::from(U256::from(42u64)));
    assert_eq!(
        world.storage(PQ_REGISTRY_A1_ADDRESS, sentinel_slot),
        sentinel_val
    );
}

/// `pqLeanSigV06Block` installs the leanSig-aware runtime (22,282 bytes) at `0x009b` in place, at
/// its own block and after a v2 row of the same block; storage, balance and nonce stay. Mainnet
/// and Apothem have no such row, so their `0x009b` code never changes from it.
#[test]
fn leansig_row_installs_the_leansig_registry_runtime_in_place() {
    use xone_executor::pq_registry_leansig_code;
    let leansig = pq_registry_leansig_code().unwrap();
    assert_eq!(leansig.len(), 22_282);
    assert_ne!(leansig, pq_registry_upgrade_code().unwrap());
    for net in [Network::Mainnet, Network::Apothem] {
        assert_eq!(net.spec().pq_leansig_v06_block, ForkBlock::Never, "{net:?}");
    }
    let genesis = Network::Qnet.genesis().unwrap();
    let old_code = genesis.alloc[&PQ_REGISTRY_A1_ADDRESS].code.clone();
    let old_hash = keccak256(&old_code);
    let sentinel = (B256::from(U256::from(77u64)), U256::from(0x1234u64));
    let world_at = || {
        let mut w = World::default();
        w.accounts.insert(
            PQ_REGISTRY_A1_ADDRESS,
            Account {
                nonce: 1,
                balance: WideBalance::from(U256::from(42u64)),
                storage_root: B256::ZERO,
                code_hash: old_hash,
            },
        );
        w.codes.insert(old_hash, old_code.clone());
        w.slots
            .insert((PQ_REGISTRY_A1_ADDRESS, sentinel.0), sentinel.1);
        w
    };
    let run = |spec: &xone_chainspec::ChainSpec, n: u64| {
        let mut w = world_at();
        let parent = header_at_no_base_fee(n - 1, B256::ZERO);
        let hdr = header_at_no_base_fee(n, parent.hash());
        let out = execute_unsealed(spec, &w, &hdr, Address::ZERO, &Body::default(), &parent, &w)
            .expect("execute");
        apply_outcome(&mut w, &out);
        w
    };
    let mut spec = Network::Qnet.spec();
    spec.xdpos.v2 = None;
    spec.genesis_hash = B256::ZERO;
    spec.pq_registry_upgrade_block = ForkBlock::Never;
    spec.pq_registry_v2_upgrade_block = ForkBlock::At(540);
    spec.pq_leansig_v06_block = ForkBlock::At(540);
    for (n, want) in [(539, old_hash), (540, keccak256(&leansig))] {
        let w = run(&spec, n);
        let acc = w.account(PQ_REGISTRY_A1_ADDRESS).unwrap();
        assert_eq!(acc.code_hash, want, "block {n}");
        assert_eq!(
            (acc.nonce, acc.balance),
            (1, WideBalance::from(U256::from(42u64)))
        );
        assert_eq!(w.storage(PQ_REGISTRY_A1_ADDRESS, sentinel.0), sentinel.1);
    }
    // without the row the v2 row writes the current runtime, as before
    spec.pq_leansig_v06_block = ForkBlock::Never;
    let w = run(&spec, 540);
    assert_eq!(
        w.account(PQ_REGISTRY_A1_ADDRESS).unwrap().code_hash,
        keccak256(pq_registry_upgrade_code().unwrap())
    );
}

/// `pqLeanSigP2Block` installs the `0x0018`-aware runtime (22,297 bytes) at `0x009b` in place, at its
/// own block, and wins over a `pqLeanSigV06Block` of the same block; storage, balance and nonce stay.
/// No built-in network has the row.
#[test]
fn leansig_p2_row_installs_the_leansig_p2_registry_runtime_in_place() {
    use xone_executor::{pq_registry_leansig_code, pq_registry_leansig_p2_code};
    let p2 = pq_registry_leansig_p2_code().unwrap();
    assert_eq!(p2.len(), 22_297);
    assert_ne!(p2, pq_registry_leansig_code().unwrap());
    for net in [Network::Mainnet, Network::Apothem, Network::Qnet] {
        assert_eq!(net.spec().pq_leansig_p2_block, ForkBlock::Never, "{net:?}");
    }
    let genesis = Network::Qnet.genesis().unwrap();
    let old_code = genesis.alloc[&PQ_REGISTRY_A1_ADDRESS].code.clone();
    let old_hash = keccak256(&old_code);
    let sentinel = (B256::from(U256::from(77u64)), U256::from(0x1234u64));
    let run = |spec: &xone_chainspec::ChainSpec, n: u64| {
        let mut w = World::default();
        w.accounts.insert(
            PQ_REGISTRY_A1_ADDRESS,
            Account {
                nonce: 1,
                balance: WideBalance::from(U256::from(42u64)),
                storage_root: B256::ZERO,
                code_hash: old_hash,
            },
        );
        w.codes.insert(old_hash, old_code.clone());
        w.slots
            .insert((PQ_REGISTRY_A1_ADDRESS, sentinel.0), sentinel.1);
        let parent = header_at_no_base_fee(n - 1, B256::ZERO);
        let hdr = header_at_no_base_fee(n, parent.hash());
        let out = execute_unsealed(spec, &w, &hdr, Address::ZERO, &Body::default(), &parent, &w)
            .expect("execute");
        apply_outcome(&mut w, &out);
        w
    };
    let mut spec = Network::Qnet.spec();
    spec.xdpos.v2 = None;
    spec.genesis_hash = B256::ZERO;
    spec.pq_registry_upgrade_block = ForkBlock::Never;
    spec.pq_registry_v2_upgrade_block = ForkBlock::Never;
    spec.pq_leansig_v06_block = ForkBlock::At(540);
    spec.pq_leansig_p2_block = ForkBlock::At(630);
    for (n, want) in [(629, old_hash), (630, keccak256(&p2))] {
        let acc = run(&spec, n).account(PQ_REGISTRY_A1_ADDRESS).unwrap();
        assert_eq!(acc.code_hash, want, "block {n}");
        assert_eq!(
            (acc.nonce, acc.balance),
            (1, WideBalance::from(U256::from(42u64)))
        );
    }
    assert_eq!(
        run(&spec, 630).storage(PQ_REGISTRY_A1_ADDRESS, sentinel.0),
        sentinel.1
    );
    // both rows at one block: the 0x0018 runtime is the one left
    spec.pq_leansig_p2_block = ForkBlock::At(540);
    let acc = run(&spec, 540).account(PQ_REGISTRY_A1_ADDRESS).unwrap();
    assert_eq!(acc.code_hash, keccak256(&p2));
}
