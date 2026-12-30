#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use xone_consensus::{
    chain::{BlockReader, HeaderView, SignTx},
    verify::Body,
};
use xone_executor::{
    execute_simulated, set_parallel_execution, tx::Tx, Env, ExecError, OverlayError, ReadError,
    SimFlags,
};
use xone_primitives::{Header, HeaderLayout, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const SENDER: Address = Address::repeat_byte(0x5e);
const OUTER: Address = Address::repeat_byte(0xa1);
const INNER: Address = Address::repeat_byte(0xa2);
const HASHER: Address = Address::repeat_byte(0xa3);
const QUIET: Address = Address::repeat_byte(0xa4);
const SYSTEM: [Address; 4] = [
    address!("000F3df6D732807Ef1319fB7B8bB8522d0Beac02"),
    address!("0000F90827F1C53a10cb7A02335B175320002935"),
    address!("00000961Ef480Eb55e80D19ad83579A64c007002"),
    address!("0000BBdDc7CE488642fb579F8B00f3a590007251"),
];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    None,
    CodeRead(B256),
    CodeMissing(B256),
    HashRead,
    HashMissing,
}

struct Store {
    world: World,
    fault: Fault,
}

impl BlockReader for Store {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for Store {
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        self.world.parallel_view.then_some(self)
    }
    fn hash_of(&self, n: u64) -> Result<Option<B256>, ReadError> {
        match self.fault {
            Fault::HashRead => Err(ReadError("injected".into())),
            Fault::HashMissing => Ok(None),
            _ => Ok(Some(keccak256(n.to_be_bytes()))),
        }
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Result<Option<Bytes>, ReadError> {
        match self.fault {
            Fault::CodeRead(x) if x == h => Err(ReadError("injected".into())),
            Fault::CodeMissing(x) if x == h => Ok(None),
            _ => self.world.code(h),
        }
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

fn call_and_ignore(op: u8, to: Address) -> Vec<u8> {
    let mut code = vec![0x5f; if op == 0xf1 { 5 } else { 4 }];
    code.push(0x73);
    code.extend_from_slice(to.as_slice());
    code.extend_from_slice(&[0x5a, op, 0x50, 0x00]);
    code
}

fn world(parallel: bool) -> World {
    let genesis = xone_chainspec::EthereumNetwork::Hoodi.genesis().unwrap();
    let mut w = World {
        parallel_view: parallel,
        ..World::default()
    };
    let mut deploy = |a: Address, code: Vec<u8>| {
        let code_hash = keccak256(&code);
        w.codes.insert(code_hash, code.into());
        w.accounts.insert(
            a,
            Account {
                nonce: 1,
                code_hash,
                ..Account::default()
            },
        );
    };
    for a in SYSTEM {
        deploy(a, genesis.alloc[&a].code.to_vec());
    }
    deploy(OUTER, call_and_ignore(0xf1, INNER));
    deploy(INNER, vec![0x60, 0x01, 0x60, 0x00, 0x55, 0x00]);
    deploy(HASHER, vec![0x60, 200, 0x43, 0x03, 0x40, 0x5f, 0x55, 0x00]);
    deploy(QUIET, vec![0x5b, 0x00]);
    for i in 0..4 {
        w.accounts.insert(
            Address::with_last_byte(SENDER.0[0] + i),
            Account {
                balance: U256::from(10u128.pow(21)).into(),
                ..Account::default()
            },
        );
    }
    w
}

fn run(to: [Address; 4], parallel: bool, fault: Fault) -> Result<usize, ExecError> {
    let spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    let store = Store {
        world: world(parallel),
        fault,
    };
    let parent = Header {
        number: 1_000_000,
        timestamp: 1_750_000_000,
        gas_limit: 36_000_000,
        gas_used: 18_000_000,
        base_fee: Some(U256::from(1_000_000_000u64)),
        layout: HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_root: Some(B256::ZERO),
        ..Header::default()
    };
    let header = Header {
        number: parent.number + 1,
        parent_hash: parent.hash(),
        timestamp: parent.timestamp + 12,
        gas_used: 0,
        ..parent.clone()
    };
    let senders: Vec<Address> = (0..4)
        .map(|i| Address::with_last_byte(SENDER.0[0] + i))
        .collect();
    let txs = senders.iter().zip(to).map(|(from, to)| Tx {
        ty: 2,
        chain_id: Some(spec.chain_id),
        nonce: 0,
        gas_price: U256::from(2_000_000_000u64),
        priority_fee: Some(U256::from(1)),
        gas: 200_000,
        to: Some(to),
        value: U256::ZERO,
        data: Bytes::new(),
        access_list: vec![],
        from: *from,
        blob_fee_cap: None,
        blob_hashes: vec![],
        authorizations: vec![],
        authorities: vec![],
        frame: None,
    });
    let body = Body {
        transactions: txs.map(|t| t.unsigned_raw()).collect(),
        uncles: vec![],
        withdrawals: Some(vec![]),
        epoch_proof: None,
    };
    set_parallel_execution(parallel);
    let out = execute_simulated(
        &spec,
        &store.world,
        &header,
        header.coinbase,
        &body,
        &senders,
        &parent,
        &store,
        SimFlags::default(),
    );
    set_parallel_execution(false);
    out.map(|o| o.receipts.iter().filter(|r| r.success).count())
}

fn check(modes: &[bool]) {
    let hash_of = |a: Address| world(false).accounts[&a].code_hash;
    let to = [QUIET, QUIET, OUTER, HASHER];
    for &parallel in modes {
        let before = xone_executor::speculative_parallel_blocks();
        assert_eq!(run(to, parallel, Fault::None).unwrap(), 4);
        let ran = xone_executor::speculative_parallel_blocks() - before;
        assert_eq!(ran > 0, parallel);
        for a in [OUTER, INNER, QUIET, HASHER].into_iter().chain(SYSTEM) {
            let h = hash_of(a);
            let e = run(to, parallel, Fault::CodeRead(h)).unwrap_err();
            assert!(
                matches!(e, ExecError::State(OverlayError::Read(_))),
                "{a}, parallel {parallel}: {e:?}"
            );
            assert!(!e.is_verdict());
            let e = run(to, parallel, Fault::CodeMissing(h)).unwrap_err();
            assert!(
                matches!(e, ExecError::State(OverlayError::MissingCode(x)) if x == h),
                "{a}, parallel {parallel}: {e:?}"
            );
            assert!(!e.is_verdict());
            assert!(e.to_string().contains("the store is damaged or incomplete"));
        }
        let e = run(to, parallel, Fault::HashRead).unwrap_err();
        assert!(
            matches!(e, ExecError::State(OverlayError::Read(_))),
            "{e:?}"
        );
        assert!(!e.is_verdict());
        let e = run(to, parallel, Fault::HashMissing).unwrap_err();
        assert!(
            matches!(e, ExecError::State(OverlayError::MissingHash(999_801))),
            "{e:?}"
        );
        assert!(!e.is_verdict());
    }
}

#[test]
fn a_failed_code_or_hash_read_is_an_error_of_the_store() {
    #[cfg(feature = "evm2-backend")]
    {
        use xone_evm::api::Engine;
        xone_executor::set_exec_backend(Engine::Evm2).unwrap();
        check(&[false, true]);
        xone_executor::set_exec_backend(Engine::Revm).unwrap();
    }
    check(&[false, true]);
}
