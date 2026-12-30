#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! The pool refuses a classical transaction from `pqV05Stage3Block`, whatever the
//! `pqEcdsaFreezeBlock` row: that row moves only block validity.
mod common;

use alloy_primitives::{Address, Bytes, B256, U256};
use common::account;
use std::sync::Arc;
use xone_builder::txpool::{special::Authority, Config, Error, Pool, PoolTx};
use xone_chainspec::{ForkBlock, Network};
use xone_executor::tx::Tx;
use xone_state::testkit::MemState;

const HEAD: u64 = 85_000_000;
const NOW: u64 = 1_700_000_000;
const GAS_LIMIT: u64 = 50_000_000;

fn tx(from: Address) -> Arc<PoolTx> {
    Arc::new(PoolTx {
        hash: B256::repeat_byte(1),
        size: 120,
        tx: Tx {
            ty: 0,
            chain_id: Some(51),
            nonce: 0,
            gas_price: U256::from(625_000_000_000u128),
            priority_fee: None,
            gas: 21_000,
            to: Some(Address::repeat_byte(9)),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            authorities: vec![],
            frame: None,
        },
        pq: None,
    })
}

#[test]
fn the_pool_refuses_classical_transactions_from_stage3_whatever_the_block_row() {
    let from = Address::repeat_byte(2);
    let mut s = MemState::default();
    s.accounts
        .insert(from, account(0, U256::from(10u64).pow(U256::from(24)), &[]));
    // the next block is Stage 3 (refused) or the last block before it (taken)
    for (stage3, refused) in [(HEAD + 1, true), (HEAD + 2, false)] {
        for row in [ForkBlock::Never, ForkBlock::At(HEAD + 100)] {
            let mut spec = Network::Apothem.spec();
            spec.pq_v05_stage3_block = ForkBlock::At(stage3);
            spec.pq_ecdsa_freeze_block = row;
            let mut p = Pool::new(
                spec,
                &Config::default(),
                Authority::Syncing,
                HEAD,
                GAS_LIMIT,
            )
            .unwrap();
            p.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
            let r = p.add_batch(&s, NOW, &[tx(from)]);
            if refused {
                assert!(
                    matches!(&r[0], Err(Error::EcdsaFrozen(0))),
                    "{row:?}: {r:?}"
                );
            } else {
                assert!(r[0].is_ok(), "{row:?}: {r:?}");
            }
        }
    }
}
