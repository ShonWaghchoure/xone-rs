#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The optional BN254 deprecation row (`bn254DeprecationBlock`, `ChainSpec::bn254_deprecation`).
//!
//! - Never (the default on every built-in network): 0x06 ecAdd, 0x07 ecMul and 0x08 ecPairing run
//!   byte for byte as before, with the same gas, on revm and on evm2;
//! - from the row, under XDC rules: each call to 0x06, 0x07 and 0x08 halts and burns the gas it was
//!   given. The addresses stay precompiles (warm, no code), so a verifier never reads an empty
//!   success as a result;
//! - an Ethereum-rules spec never takes the row.

use alloy_primitives::{hex, Address, Bytes};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    precompiles::{row, Outcome, PrecompileRow},
    spec::rules,
};

const ADD: Address = Address::with_last_byte(0x06);
const MUL: Address = Address::with_last_byte(0x07);
const PAIR: Address = Address::with_last_byte(0x08);
/// First block of the row in the tests; net2040 is past Istanbul and Prague well before it.
const F: u64 = 30_000;

const G1: &str = "0000000000000000000000000000000000000000000000000000000000000001\
                  0000000000000000000000000000000000000000000000000000000000000002";
/// 2 * G1 (EIP-196 test vector).
const G1X2: &str = "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3\
                    15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4";

fn spec(at: ForkBlock) -> ChainSpec {
    let mut s = Network::Net2040.spec();
    s.bn254_deprecation = at;
    s
}

fn row_at(s: &ChainSpec, n: u64) -> PrecompileRow {
    row(s, &rules(s, n).unwrap(), n)
}

/// `(address, input, gas, output)` of each precompile with the Istanbul prices.
fn cases() -> Vec<(Address, Vec<u8>, u64, Vec<u8>)> {
    let g1 = hex::decode(G1).unwrap();
    let two = hex::decode(G1X2).unwrap();
    let mut mul = g1.clone();
    mul.extend_from_slice(&[0u8; 31]);
    mul.push(2);
    let mut one = vec![0u8; 32];
    one[31] = 1;
    vec![
        (ADD, [g1.clone(), g1].concat(), 150, two.clone()),
        (MUL, mul, 6_000, two),
        // the empty pairing is true
        (PAIR, Vec::new(), 45_000, one),
    ]
}

fn calls(r: &PrecompileRow) -> Vec<Option<Outcome>> {
    cases()
        .into_iter()
        .map(|(a, input, _, _)| r.call(&a, &input, 100_000))
        .collect()
}

#[test]
fn never_is_the_default_of_every_built_in_network() {
    for net in Network::ALL {
        assert_eq!(net.spec().bn254_deprecation, ForkBlock::Never, "{net:?}");
    }
}

#[test]
fn while_never_bn254_runs_byte_for_byte_as_before() {
    let before = Network::Net2040.spec();
    let never = spec(ForkBlock::Never);
    let later = spec(ForkBlock::At(u64::MAX));
    for n in [F - 1, F, F + 1, 1_000_000] {
        let r = row_at(&never, n);
        assert!(!r.bn254_deprecated, "block {n}");
        assert_eq!(r, row_at(&before, n), "block {n}: the same row");
        assert_eq!(r, row_at(&later, n), "block {n}: a row not yet reached");
        for (a, input, gas, out) in cases() {
            assert_eq!(
                r.call(&a, &input, 100_000),
                Some(Outcome::Success(gas, Bytes::from(out))),
                "{a} at {n}"
            );
            assert!(r.executing().contains(&a));
        }
    }
}

#[test]
fn from_the_row_every_bn254_call_halts() {
    let s = spec(ForkBlock::At(F));
    let pre = row_at(&s, F - 1);
    assert!(!pre.bn254_deprecated);
    assert_eq!(calls(&pre), calls(&row_at(&Network::Net2040.spec(), F - 1)));
    for n in [F, F + 1] {
        let r = row_at(&s, n);
        assert!(r.bn254_deprecated, "block {n}");
        for (a, input, _, _) in cases() {
            assert_eq!(
                r.call(&a, &input, 100_000),
                Some(Outcome::Halt),
                "{a} at {n}"
            );
            assert_eq!(
                r.call(&a, &[], 0),
                Some(Outcome::Halt),
                "{a} at {n}, no gas"
            );
            // still a precompile: warm, never an empty account
            assert!(r.executing().contains(&a), "{a} at {n}");
        }
        // nothing else changes
        let mut on = r;
        on.bn254_deprecated = false;
        assert_eq!(on, row_at(&Network::Net2040.spec(), n));
    }
}

#[test]
fn ethereum_rules_never_take_the_row() {
    let mut s = spec(ForkBlock::At(F));
    s.ethereum_rules = true;
    if let Ok(r) = rules(&s, F) {
        assert!(!row(&s, &r, F).bn254_deprecated);
    }
}

#[cfg(feature = "evm2-backend")]
#[test]
fn evm2_matches_revm_before_and_from_the_row() {
    use xone_evm::evm2_precompiles::call;
    let s = spec(ForkBlock::At(F));
    for n in [F - 1, F, F + 1] {
        let r = row_at(&s, n);
        for (a, input, _, _) in cases() {
            for gas in [0, 100, 100_000] {
                assert_eq!(
                    call(&r, &a, &input, gas),
                    r.call(&a, &input, gas),
                    "{a} at {n} with {gas} gas"
                );
            }
        }
    }
}
