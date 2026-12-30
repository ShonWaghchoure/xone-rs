#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn now() -> u64 {
    super::super::super::core::now()
}

struct Payloads {
    spec: xone_chainspec::ChainSpec,
    genesis: xone_chainspec::Genesis,
    dir: tempfile::TempDir,
    deploy: EngineBuilt,
    call: EngineBuilt,
}

impl Payloads {
    fn new(tag: &str) -> Self {
        let ((k, a), (kb, b)) = (key(1), key(2));
        let json = genesis(&[a, b], 6);
        let producer = eth_chain(&format!("read-fault-{tag}"), &[a, b], 6);
        let root = producer.core.head().1;
        let init = [0x60, 0x00, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3];
        let add = |raw: Vec<u8>| {
            producer.pool.add_raws(&[&raw])[0].as_ref().unwrap();
        };
        add(legacy_call(&k, 0, 100_000, None, &init));
        let (_, deploy) = engine_build_payload(&producer, root, attrs()).unwrap();
        let h1 = store(&producer, &deploy);
        producer.core.engine_set_canonical(h1, now()).unwrap();
        add(legacy_call(&kb, 0, 50_000, Some(a.create(0)), &[]));
        let (_, call) = engine_build_payload(&producer, h1, attrs_at(13)).unwrap();
        assert_eq!(call.transactions.len(), 1);
        let p = Self {
            spec: xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap(),
            genesis: xone_chainspec::Genesis::from_json(&json).unwrap(),
            dir: tempfile::tempdir().unwrap(),
            deploy,
            call,
        };
        let node = p.open();
        p.send(&node, &p.deploy).unwrap();
        node.engine_set_canonical(h1, now()).unwrap();
        p
    }

    fn open(&self) -> Arc<Core> {
        let dir = self.dir.path();
        Arc::new(
            Core::open_full(self.spec.clone(), &self.genesis, dir, 2, false, false, true).unwrap(),
        )
    }

    fn send(
        &self,
        node: &Core,
        b: &EngineBuilt,
    ) -> Result<Outcome, super::super::super::core::CoreError> {
        node.engine_store_new_payload(b.header.clone(), body_of(b), now())
    }

    fn status(&self, node: &Core, b: &EngineBuilt) -> String {
        match self.send(node, b) {
            Ok(_) => "stored".into(),
            Err(e) => match engine_insert_status(node, b.header.parent_hash, &e) {
                Ok(EngineStatus::Invalid { error, .. }) => format!("INVALID: {error}"),
                Ok(s) => format!("{s:?}"),
                Err(e) => format!("internal error {}: {}", e.code, e.message),
            },
        }
    }
}

#[test]
fn a_failed_code_read_does_not_mark_a_payload_invalid() {
    for fault in [false, true] {
        let p = Payloads::new(&format!("code-{fault}"));
        let node = p.open();
        let src = fault.then(|| node.hist.write().src.take());
        let first = p.status(&node, &p.call);
        if let Some(s) = src {
            node.hist.write().src = s;
            assert!(first.starts_with("internal error -32000"), "{first}");
        }
        assert_eq!(p.status(&node, &p.call), "stored", "{first}");
        assert_eq!(node.chain.invalid_blocks().0, 0);
        node.engine_set_canonical(p.call.header.hash(), now())
            .unwrap();
        assert_eq!(node.head().0, 2);
    }
}

#[test]
fn a_payload_with_an_invalid_transaction_is_still_recorded() {
    let p = Payloads::new("nonce");
    let node = p.open();
    let mut bad = p.call.clone();
    let (k, _) = key(2);
    let to = Address::repeat_byte(0x77);
    bad.transactions = vec![legacy_call(&k, 5, 50_000, Some(to), &[]).into()];
    bad.header.tx_root = alloy_trie::root::ordered_trie_root_encoded(&bad.transactions);
    let first = p.status(&node, &bad);
    assert!(
        first.starts_with("INVALID") && first.contains("nonce 5 too high"),
        "{first}"
    );
    assert_eq!(node.chain.invalid_blocks().0, 1);
    let again = p.status(&node, &bad);
    assert!(again.contains("is known invalid"), "{again}");
    assert_eq!(p.status(&node, &p.call), "stored");
}

#[test]
fn a_payload_with_a_wrong_root_is_still_recorded_after_a_failed_read() {
    let p = Payloads::new("wrong-root");
    let node = p.open();
    let mut bad = p.call.clone();
    bad.header.state_root = B256::repeat_byte(9);
    let src = node.hist.write().src.take();
    assert!(p.status(&node, &bad).starts_with("internal error"));
    assert_eq!(node.chain.invalid_blocks().0, 0);
    node.hist.write().src = src;
    let first = p.status(&node, &bad);
    assert!(first.starts_with("INVALID"), "{first}");
    assert!(first.contains("invalid state root"), "{first}");
    assert_eq!(node.chain.invalid_blocks().0, 1);
    let again = p.status(&node, &bad);
    assert!(again.contains("is known invalid"), "{again}");
    assert_eq!(p.status(&node, &p.call), "stored");
}

#[test]
fn full_reader_slots_never_record_a_valid_payload() {
    let p = Payloads::new("full");
    let (mut stored, mut local) = (0, 0);
    let end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < end {
        let node = p.open();
        let env = node.chain.with_store(|s| s.env());
        let mut held = Vec::new();
        while let Ok(r) = env.read() {
            held.push(r);
        }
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
        let first = p.status(&node, &p.call);
        stop.store(true, Ordering::Relaxed);
        churn.join().unwrap();
        drop(held);
        match first == "stored" {
            true => stored += 1,
            false => local += 1,
        }
        assert!(!first.starts_with("INVALID"), "{first}");
        assert_eq!(node.chain.invalid_blocks().0, 0, "{first}");
        assert_eq!(p.status(&node, &p.call), "stored", "{first}");
    }
    assert!(local > 0, "no read failed in {stored} runs");
}

#[test]
fn no_payload_is_built_on_a_failed_read() {
    let ((k, a), (_, b)) = (key(1), key(2));
    let json = genesis(&[a, b], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let core = Arc::new(Core::open_full(spec, &g, dir.path(), 2, false, false, true).unwrap());
    let st = EngineBuilder::new(
        core.clone(),
        Arc::new(PoolShared::new(core).unwrap()),
        super::super::super::producer::GasTargets::new(60_000_000, None),
        Bytes::from_static(b"xone-test"),
    );
    st.pool
        .add_raws(&[&legacy_call(&k, 0, 30_000, Some(b), &[])])[0]
        .as_ref()
        .unwrap();
    let parent = st.core.head().1;
    let env = st.core.chain.with_store(|s| s.env());
    let mut held = Vec::new();
    while let Ok(r) = env.read() {
        held.push(r);
    }
    for free in 0..4 {
        let built = engine_build_payload(&st, parent, attrs());
        assert!(built.is_err(), "built with {free} free reader slots");
        held.pop();
        if engine_build_payload(&st, parent, attrs()).is_ok() {
            break;
        }
    }
    drop(held);
    let (_, built) = engine_build_payload(&st, parent, attrs()).unwrap();
    assert_eq!(built.transactions.len(), 1);
    let check = eth_chain("read-fault-check", &[a, b], 6);
    store(&check, &built);
    let hash = store(&st, &built);
    st.core.engine_set_canonical(hash, now()).unwrap();
    assert_eq!(st.core.head().0, 1);
}

#[test]
fn a_failed_block_hash_read_does_not_mark_a_payload_invalid() {
    let (k, a) = key(1);
    let json = genesis(&[a], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let node = Core::open_full(spec, &g, dir.path(), 2, false, false, true).unwrap();
    let producer = eth_chain("read-fault-hash", &[a], 6);
    let mut parent = producer.core.head().1;
    let send = |b: &EngineBuilt| node.engine_store_new_payload(b.header.clone(), body_of(b), now());
    for n in 1..136u64 {
        let (_, b) = engine_build_payload(&producer, parent, attrs_at(12 * n)).unwrap();
        parent = store(&producer, &b);
        producer.core.engine_set_canonical(parent, now()).unwrap();
        send(&b).unwrap();
        node.engine_set_canonical(parent, now()).unwrap();
    }
    let block_hash_133_back = [0x60, 133, 0x43, 0x03, 0x40, 0x50, 0x00];
    producer
        .pool
        .add_raws(&[&legacy_call(&k, 0, 100_000, None, &block_hash_133_back)])[0]
        .as_ref()
        .unwrap();
    let (_, b) = engine_build_payload(&producer, parent, attrs_at(12 * 136)).unwrap();
    assert_eq!(b.transactions.len(), 1);
    let src = node.hist.write().src.take();
    let e = send(&b).unwrap_err();
    node.hist.write().src = src;
    let env = node.chain.with_store(|s| s.env());
    let hash_of_3 = || xone_executor::Env::hash_of(&*node.hist.read(), 3);
    let mut held = Vec::new();
    while let Ok(r) = env.read() {
        held.push(r);
    }
    assert!(hash_of_3().is_err());
    drop(held);
    assert!(hash_of_3().unwrap().is_some());
    assert!(e.to_string().contains("the hash of block 3"), "{e}");
    assert!(engine_insert_status(&node, parent, &e).is_err());
    assert_eq!(node.chain.invalid_blocks().0, 0);
    assert_eq!(send(&b).unwrap(), Outcome::Side);
}

#[test]
fn a_backfilled_body_is_refused_for_a_bad_block_only() {
    use super::super::super::engine_sync::{BackfillForTest, StepForTest};
    let p = Payloads::new("backfill");
    for bad in [false, true] {
        let node = p.open();
        let mut header = p.call.header.clone();
        if bad {
            header.state_root = B256::repeat_byte(9);
        }
        let hash = header.hash();
        let asked = std::cell::Cell::new(0);
        let mut walk = BackfillForTest::new(&node);
        let mut until = |stop: &dyn Fn(&StepForTest) -> bool| {
            for _ in 0..20 {
                let headers = |_| vec![header.clone()];
                let bodies = |_| {
                    asked.set(asked.get() + 1);
                    Some(body_of(&p.call))
                };
                let s = walk.step(&node, headers, bodies);
                if stop(&s) {
                    return (walk.refused(), node.head().0);
                }
            }
            panic!("no end after {} bodies", asked.get());
        };
        node.engine_request_backfill(hash);
        let src = (!bad).then(|| node.hist.write().src.take());
        let first = until(&|s| matches!(s, StepForTest::Err(_)));
        assert_eq!(first, (bad.then_some(hash), 1));
        if let Some(src) = src {
            node.hist.write().src = src;
            assert_eq!(until(&|s| matches!(s, StepForTest::Idle)), (None, 2));
            assert_eq!(asked.get(), 1);
        }
    }
}
