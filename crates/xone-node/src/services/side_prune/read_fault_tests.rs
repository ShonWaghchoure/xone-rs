#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::super::super::core::{CoreError, Refusal};
use super::*;
use alloy_primitives::{keccak256, U256};
use alloy_rlp::Encodable;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use xone_chainspec::GenesisAccount;
use xone_consensus::verify::BodyError;
use xone_sync::{chain::InsertError, store::StoreError};

const CONTRACT: Address = Address::repeat_byte(0xc7);
const PAYEE: Address = Address::repeat_byte(0xd4);

fn tx(k: &secp256k1::SecretKey, to: Address, wei: u64) -> Bytes {
    let chain = crate::dev::CHAIN_ID;
    let encode = |v: u64, r: U256, s: U256| {
        let mut p = vec![];
        0u64.encode(&mut p);
        1_000_000_000_000u64.encode(&mut p);
        60_000u64.encode(&mut p);
        to.encode(&mut p);
        wei.encode(&mut p);
        Bytes::new().encode(&mut p);
        v.encode(&mut p);
        r.encode(&mut p);
        s.encode(&mut p);
        let mut out = vec![];
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&p);
        out
    };
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        secp256k1::Message::from_digest(keccak256(encode(chain, U256::ZERO, U256::ZERO)).0),
        k,
    );
    let (id, rs) = sig.serialize_compact();
    encode(
        35 + 2 * chain + u64::from(u8::from(id)),
        U256::from_be_slice(&rs[..32]),
        U256::from_be_slice(&rs[32..]),
    )
    .into()
}

fn seal(net: &Net, core: &Core, h: &mut Header, round: u64) {
    let bind = net.spec.xdpos.v2.as_ref().unwrap().is_bal_seal(h.number);
    h.validator = net
        .leader(core, round)
        .sign(Domain::SealV2, &h.v2_sig_hash_with(bind))
        .unwrap()
        .bytes;
}

struct Case {
    net: Net,
    body: Body,
    block: Header,
    other: Header,
}

impl Case {
    fn new(to: Address) -> Self {
        let mut net = Net::new(3);
        let k = secp256k1::SecretKey::from_secret_bytes([5; 32]).unwrap();
        let pk = k.public_key().serialize_uncompressed();
        let rich = GenesisAccount {
            balance: U256::from(10u64).pow(U256::from(21u64)).into(),
            ..Default::default()
        };
        let sender = Address::from_slice(&keccak256(&pk[1..])[12..]);
        net.genesis.alloc.insert(sender, rich);
        let stop_invalid = GenesisAccount {
            code: Bytes::from_static(&[0x00, 0xfe]),
            nonce: 1,
            ..Default::default()
        };
        net.genesis.alloc.insert(CONTRACT, stop_invalid);
        let body = Body {
            transactions: vec![tx(&k, to, 7)],
            ..Body::default()
        };
        let block = valid(&net, &body, 0);
        let other = valid(&net, &body, 1);
        let case = Self {
            net,
            body,
            block,
            other,
        };
        drop(case.open());
        case
    }

    fn open(&self) -> Core {
        let n = &self.net;
        Core::open_full(n.spec.clone(), &n.genesis, &n.path(), 2, false, false, true).unwrap()
    }

    fn warm(&self, core: &Core) {
        let mut all: Vec<Address> = self.net.genesis.alloc.keys().copied().collect();
        all.extend(self.net.keys.iter().map(LocalSigner::address));
        all.extend([PAYEE, Address::ZERO, self.block.coinbase]);
        core.chain.with_store(|s| {
            let v = s.state_at(self.block.parent_hash).unwrap();
            for a in &all {
                let _ = v.account(*a);
            }
            for (a, g) in &self.net.genesis.alloc {
                for k in g.storage.keys() {
                    let _ = v.storage(*a, *k);
                }
            }
        });
    }

    fn import(&self, core: &Core, h: &Header) -> Result<Outcome, CoreError> {
        core.import(h.clone(), self.body.clone(), now())
    }

    fn follows(&self, core: &Core) {
        assert_eq!(core.chain.invalid_blocks().0, 0);
        let first = self.import(core, &self.block);
        assert_eq!(first.unwrap(), Outcome::Extended);
        let sibling = self.import(core, &self.other);
        assert_eq!(sibling.unwrap(), Outcome::Side);
        let child = self.net.child(core, &self.block, 2, 0);
        let next = core.import(child, Body::default(), now());
        assert_eq!(next.unwrap(), Outcome::Extended);
        assert_eq!((core.head().0, core.chain.invalid_blocks().0), (2, 0));
    }
}

fn valid(net: &Net, body: &Body, salt: u64) -> Header {
    let t = tempfile::tempdir().unwrap();
    let core = net.open_at(&t.path().join("xone"));
    let mut h = net.child(&core, &head(&core), 1, salt);
    let mut root = alloy_trie::HashBuilder::default();
    root.add_leaf(alloy_trie::Nibbles::unpack([0x80]), &body.transactions[0]);
    h.tx_root = root.root();
    for _ in 0..8 {
        seal(net, &core, &mut h, 1);
        let error = match core.import(h.clone(), body.clone(), now()) {
            Ok(_) => return h,
            Err(CoreError::Insert { error, .. }) => error,
            Err(e) => panic!("{e}"),
        };
        match error {
            InsertError::Body(BodyError::ReceiptRootMismatch { computed, .. }) => {
                h.receipt_root = computed
            }
            InsertError::GasUsed { executed, .. } => h.gas_used = executed,
            InsertError::StateRoot { executed, .. } => h.state_root = executed,
            e => panic!("{e}"),
        }
    }
    panic!("no valid block")
}

fn is_local(core: &Core, h: &Header, r: Result<Outcome, CoreError>) -> String {
    let e = r.unwrap_err();
    assert_eq!(
        core.refusal(&e, &[(h.number, h.hash())]),
        Refusal::Local,
        "{e}"
    );
    assert_eq!(core.chain.invalid_blocks().0, 0, "{e}");
    e.to_string()
}

macro_rules! fill_readers {
    ($env:expr) => {{
        let mut held = Vec::new();
        let e = loop {
            match $env.read() {
                Ok(r) => held.push(r),
                Err(e) => break e,
            }
        };
        assert!(e.to_string().contains("READERS_FULL"), "{e}");
        held
    }};
}

#[test]
fn a_block_follows_a_missing_code_reader() {
    let case = Case::new(CONTRACT);
    let core = case.open();
    let src = core.hist.write().src.take();
    let r = case.import(&core, &case.block);
    core.hist.write().src = src;
    let e = is_local(&core, &case.block, r);
    assert!(e.contains("the store is damaged or incomplete"), "{e}");
    case.follows(&core);
}

#[test]
fn a_block_follows_a_failed_code_read() {
    let case = Case::new(CONTRACT);
    let core = case.open();
    case.warm(&core);
    let env = core.chain.with_store(|s| s.env());
    let held = fill_readers!(env);
    let r = {
        let h = core.hist.read();
        xone_executor::Env::code(&*h, keccak256([0x00, 0xfe]))
    };
    assert!(r.unwrap_err().to_string().contains("READERS_FULL"));
    let r = case.import(&core, &case.block);
    drop(held);
    is_local(&core, &case.block, r);
    case.follows(&core);
}

#[test]
fn a_block_follows_a_failed_trie_read() {
    for full in [false, true] {
        let case = Case::new(PAYEE);
        let core = case.open();
        case.warm(&core);
        let env = core.chain.with_store(|s| s.env());
        if full {
            let held = fill_readers!(env);
            let r = case.import(&core, &case.block);
            is_local(&core, &case.block, r);
            let r = case.import(&core, &case.other);
            is_local(&core, &case.other, r);
            drop(held);
        }
        case.follows(&core);
        drop((env, core));
        assert_eq!(case.open().head().0, 2);
    }
}

#[test]
fn a_sibling_follows_a_failed_read() {
    let case = Case::new(PAYEE);
    let core = case.open();
    case.import(&core, &case.block).unwrap();
    drop(core);
    let core = case.open();
    let env = core.chain.with_store(|s| s.env());
    let held = fill_readers!(env);
    let r = case.import(&core, &case.other);
    drop(held);
    is_local(&core, &case.other, r);
    assert_eq!(case.import(&core, &case.other).unwrap(), Outcome::Side);
    let child = case.net.child(&core, &case.block, 2, 0);
    core.import(child, Body::default(), now()).unwrap();
    assert_eq!((core.head().0, core.chain.invalid_blocks().0), (2, 0));
}

#[test]
fn a_wrong_state_root_is_still_recorded_after_a_failed_read() {
    let case = Case::new(PAYEE);
    let core = case.open();
    case.warm(&core);
    let mut bad = case.block.clone();
    bad.state_root = B256::repeat_byte(9);
    seal(&case.net, &core, &mut bad, 1);
    let env = core.chain.with_store(|s| s.env());
    let held = fill_readers!(env);
    let r = case.import(&core, &bad);
    drop(held);
    is_local(&core, &bad, r);
    let e = case.import(&core, &bad).unwrap_err();
    let wrong_root = |e: &CoreError| {
        matches!(
            e,
            CoreError::Insert {
                error: InsertError::StateRoot { .. },
                ..
            }
        )
    };
    assert!(wrong_root(&e), "{e}");
    assert_eq!(core.refusal(&e, &[(1, bad.hash())]), Refusal::Block);
    assert_eq!(core.chain.invalid_blocks().0, 1);
    let e = case.import(&core, &bad).unwrap_err();
    assert!(e.to_string().contains("is known invalid"), "{e}");
    assert_eq!(case.import(&core, &case.block).unwrap(), Outcome::Extended);
}

#[test]
fn nothing_is_built_on_a_failed_read() {
    let case = Case::new(PAYEE);
    let core = case.open();
    case.warm(&core);
    let parent = head(&core);
    let build = || {
        let mut out = None;
        let read = core.chain.reader().with_state(parent.hash(), &mut |s| {
            out = Some(xone_executor::execute_unsealed(
                &core.spec,
                &super::super::super::core::Dyn(s),
                &case.block,
                case.block.coinbase,
                &case.body,
                &parent,
                &*core.hist.read(),
            ));
        });
        read.map_err(|e| e.to_string())?;
        out.unwrap()
            .map(|o| o.state_root)
            .map_err(|e| e.to_string())
    };
    let env = core.chain.with_store(|s| s.env());
    let held = fill_readers!(env);
    let e = build().unwrap_err();
    assert!(e.contains("a read of the state store failed"), "{e}");
    drop(held);
    assert_eq!(build().unwrap(), case.block.state_root);
    case.follows(&core);
}

#[test]
fn full_reader_slots_never_record_a_valid_block() {
    let mut case = Case::new(PAYEE);
    let (mut imported, mut local, mut stopped) = (0, 0, 0);
    let end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < end {
        let core = case.open();
        let env = core.chain.with_store(|s| s.env());
        let mut held = fill_readers!(env);
        held.pop();
        let stop = Arc::new(AtomicBool::new(false));
        let (other, done) = (env.clone(), stop.clone());
        let churn = std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                if let Ok(r) = other.read() {
                    std::thread::sleep(Duration::from_micros(20));
                    drop(r);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        });
        let r = case.import(&core, &case.block);
        stop.store(true, Ordering::Relaxed);
        churn.join().unwrap();
        drop(held);
        match r {
            Err(CoreError::Insert { error, .. }) => {
                local += 1;
                assert_eq!(core.chain.invalid_blocks().0, 0, "{error}");
                match case.import(&core, &case.block) {
                    Ok(_) => {}
                    Err(CoreError::Insert {
                        error: InsertError::Store(StoreError::Degraded(_)),
                        ..
                    }) => stopped += 1,
                    Err(e) => panic!("{error}, then {e}"),
                }
            }
            Err(e) => panic!("{e}"),
            Ok(_) => imported += 1,
        }
        let grown = core.head().0 > 0;
        drop((env, core));
        if grown {
            case.net.dir = tempfile::tempdir().unwrap();
            drop(case.open());
        }
    }
    println!("imported {imported}, local errors {local}, stores stopped {stopped}");
    assert!(local > 0, "no read failed in {imported} runs");
    assert_eq!(stopped, 0);
}
