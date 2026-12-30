#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{keccak256, Address, Bytes, U256};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_executor::{
    call::{call_traced, CallMsg},
    trace::{Frame, TraceKind, TxTrace},
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const SLOT: i64 = 97_920;

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn spec(amsterdam: ForkBlock) -> ChainSpec {
    let mut s = xone_chainspec::mainnet();
    s.prague = ForkBlock::At(2);
    s.osaka = ForkBlock::At(2);
    s.amsterdam = amsterdam;
    s
}

fn from() -> Address {
    Address::repeat_byte(0x11)
}

fn to() -> Address {
    Address::with_last_byte(0xfe)
}

fn world() -> World {
    let mut w = World::default();
    w.accounts.insert(
        from(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(18))),
            ..Account::default()
        },
    );
    let codes: [(Address, &str); 5] = [
        (
            to(),
            "60016001555f5f5f5f60dd5af4505f5f5f5f5f60bb5af1505f5f5f5f5f60cc5af1505f5f5f5f5f60ee62020000f15000",
        ),
        (Address::with_last_byte(0xdd), "5f60015500"),
        (Address::with_last_byte(0xbb), "600160015500"),
        (Address::with_last_byte(0xcc), "60016001555f5ffd"),
        (Address::with_last_byte(0xee), "6001600155600160025500"),
    ];
    for (a, hex) in codes {
        let code = Bytes::from(alloy_primitives::hex::decode(hex).unwrap());
        w.accounts.insert(
            a,
            Account {
                nonce: 1,
                code_hash: keccak256(&code),
                ..Account::default()
            },
        );
        w.codes.insert(keccak256(&code), code);
    }
    w
}

fn trace(spec: &ChainSpec, w: &World) -> Frame {
    let header = Header {
        number: 120_000_000,
        gas_limit: 60_000_000,
        timestamp: 20,
        difficulty: U256::from(1),
        ..Header::default()
    };
    let m = CallMsg {
        from: from(),
        to: Some(to()),
        gas: 0x10_0000,
        ..CallMsg::default()
    };
    let kind = TraceKind::Call {
        only_top_call: false,
        with_log: false,
    };
    let (_, t) = call_traced(spec, w, &header, w, &m, kind).unwrap();
    let TxTrace::Call(f) = t else {
        panic!("a call trace: {t:?}");
    };
    f
}

fn dims(f: &Frame) -> (u64, Option<u64>, Option<i64>, Option<&str>) {
    (
        f.gas_used,
        f.regular_gas_used,
        f.state_gas_used,
        f.error.as_deref(),
    )
}

fn assert_amsterdam_dims(root: &Frame) {
    let slot = u64::try_from(SLOT).unwrap();
    assert_eq!(root.calls.len(), 4, "{root:?}");
    let c = &root.calls;
    assert_eq!(
        dims(&c[0]),
        (c[0].gas_used, Some(c[0].gas_used), Some(-SLOT), None)
    );
    assert_eq!(
        dims(&c[1]),
        (c[1].gas_used, Some(c[1].gas_used - slot), Some(SLOT), None)
    );
    assert_eq!(
        dims(&c[2]),
        (
            c[2].gas_used,
            Some(c[2].gas_used),
            Some(0),
            Some("execution reverted")
        )
    );
    assert_eq!(
        dims(&c[3]),
        (0x2_0000, Some(0x2_0000), Some(0), Some("out of gas"))
    );
    assert_eq!(c[0].gas_used, 0x69);
    assert_eq!(c[1].gas_used, 0x1_adca);
    assert_eq!(c[2].gas_used, 0x2f4e);
    assert_eq!(root.state_gas_used, Some(SLOT));
    assert!(root.regular_gas_used.is_some_and(|r| r > 0), "{root:?}");
}

#[test]
fn from_amsterdam_every_frame_carries_its_regular_and_signed_state_gas_on_revm() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = trace(&spec(ForkBlock::At(10)), &world());
    assert_amsterdam_dims(&root);
}

#[test]
fn before_amsterdam_no_frame_carries_the_gas_dimensions() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    fn walk(f: &Frame) {
        assert_eq!(
            (f.regular_gas_used, f.state_gas_used),
            (None, None),
            "{f:?}"
        );
        f.calls.iter().for_each(walk);
    }
    let root = trace(&spec(ForkBlock::Never), &world());
    assert_eq!(root.calls.len(), 4, "{root:?}");
    walk(&root);
}

#[cfg(feature = "evm2-backend")]
#[test]
fn evm2_reports_the_gas_dimensions_revm_reports() {
    use xone_evm::api::Engine;
    use xone_executor::{evm2_counts, set_exec_backend};
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let w = world();
    for s in [spec(ForkBlock::At(10)), spec(ForkBlock::Never)] {
        set_exec_backend(Engine::Revm).unwrap();
        let on_revm = trace(&s, &w);
        let before = evm2_counts().evm2;
        set_exec_backend(Engine::Evm2).unwrap();
        let on_evm2 = trace(&s, &w);
        set_exec_backend(Engine::Revm).unwrap();
        assert_eq!(evm2_counts().evm2, before + 1, "{:?}", evm2_counts());
        assert_eq!(format!("{on_evm2:?}"), format!("{on_revm:?}"));
    }
    assert_amsterdam_dims(&trace(&spec(ForkBlock::At(10)), &w));
}
