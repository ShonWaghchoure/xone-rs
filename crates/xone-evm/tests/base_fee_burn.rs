#![allow(
    clippy::unwrap_used,
    reason = "test code: a panic is the failure signal"
)]

use alloy_primitives::Address;
use serde_json::Value;
use xone_chainspec::{ChainSpec, Network};
use xone_evm::{fees::credit, spec::rules};

const AUTHOR: Address = Address::repeat_byte(0xcb);
const OWNER: Address = Address::repeat_byte(0x0e);
const GAS: u64 = 21_000;

fn spec(trc21: u64, burn: Option<u64>) -> ChainSpec {
    let mut g: Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    let c = &mut g["config"];
    c["tipTRC21FeeBlock"] = trc21.into();
    c["gas50xBlock"] = trc21.into();
    c["eip1559Block"] = 50.into();
    if let Some(n) = burn {
        c["tipBaseFeeBurnBlock"] = n.into();
    }
    ChainSpec::from_genesis_json(&g.to_string()).unwrap()
}

fn pay(s: &ChainSpec, n: u64, price: u128, base: u128) -> Option<(Address, u64)> {
    let r = rules(s, n).unwrap();
    credit(
        &r,
        Some(Address::ZERO),
        AUTHOR,
        Some(OWNER),
        price,
        base,
        GAS,
    )
    .map(|(a, v)| (a, v.to::<u64>()))
}

#[test]
fn the_owner_keeps_only_the_tip_from_the_burn_block() {
    let (with, without) = (spec(50, Some(100)), spec(50, None));
    for (n, want) in [(99, 273_000), (100, 63_000), (101, 63_000)] {
        assert_eq!(pay(&with, n, 13, 10), Some((OWNER, want)), "{n}");
        assert_eq!(pay(&without, n, 13, 10), Some((OWNER, 273_000)), "{n}");
    }
}

#[test]
fn with_both_rows_on_one_block_the_owner_starts_one_block_later() {
    let s = spec(100, Some(100));
    assert_eq!(pay(&s, 99, 13, 10), Some((AUTHOR, 63_000)));
    assert_eq!(pay(&s, 100, 13, 10), Some((AUTHOR, 63_000)));
    assert_eq!(pay(&s, 101, 13, 10), Some((OWNER, 63_000)));
}

#[test]
fn a_zero_tip_writes_no_owner_only_under_the_burn() {
    let s = spec(50, Some(100));
    for price in [10, 9] {
        assert_eq!(pay(&s, 100, price, 10), None, "{price}");
        assert_eq!(
            pay(&s, 99, price, 10),
            Some((OWNER, u64::try_from(price).unwrap() * GAS)),
            "{price}"
        );
    }
}

#[test]
fn apothem_burns_the_base_fee_from_block_87065000() {
    let s = Network::Apothem.spec();
    assert_eq!(
        s.tip_base_fee_burn,
        xone_chainspec::ForkBlock::At(87_065_000)
    );
    for (n, want) in [
        (87_064_999, 273_000),
        (87_065_000, 63_000),
        (87_065_001, 63_000),
    ] {
        assert_eq!(pay(&s, n, 13, 10), Some((OWNER, want)), "{n}");
        assert_eq!(rules(&s, n).unwrap().owner_tip_only, n >= 87_065_000, "{n}");
    }
    assert_eq!(pay(&s, 87_065_000, 10, 10), None);
    assert_eq!(pay(&s, 87_064_999, 10, 10), Some((OWNER, 210_000)));
}

#[test]
fn no_header_base_fee_no_owner_and_special_transactions_keep_their_rules() {
    let s = spec(50, Some(100));
    let r = rules(&s, 100).unwrap();
    let to = |a: u8| Some(Address::with_last_byte(a));
    assert_eq!(credit(&r, to(1), AUTHOR, None, 13, 10, GAS), None);
    for special in [0x89, 0x90] {
        assert_eq!(
            credit(&r, to(special), AUTHOR, Some(OWNER), 13, 10, GAS),
            None
        );
    }
    let mut late = s;
    late.eip1559 = xone_chainspec::ForkBlock::Never;
    assert_eq!(pay(&late, 100, 13, 0), Some((OWNER, 273_000)));
}
