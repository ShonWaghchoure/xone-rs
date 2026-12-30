#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::as_conversions
)]
//! Paired release microbenchmark for the post-quantum verify gas: measures each WP v0.5 post-quantum verify
//! precompile scheme against ECRECOVER (3,000 gas) using the paired-ratio method of
//! `docs/pq/precompile-lab.md` sections 9 & 10 (1,000 rounds of 1 verify + 8 ECRECOVER calls,
//! taking median ratio * 3,000).
//!
//! Run three fresh release processes:
//! `cargo test --release --locked --features pq-devnet -p xone-evm --test pq_verify_gas_bench -- --ignored --nocapture`

use std::hint::black_box;
use std::time::Instant;

use alloy_primitives::{hex, Address};
use xone_chainspec::{ForkBlock, Network};
use xone_evm::precompiles::{row, Outcome};
use xone_evm::spec::rules;

const WYCHEPROOF: &str = include_str!("../../../labs/pq/testdata/mldsa_wycheproof.tsv");
const SLH_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv");
const ETHLIB: &str = include_str!("data/ethlib.tsv");

fn addr(n: u16) -> Address {
    let mut a = [0u8; 20];
    a[18..].copy_from_slice(&n.to_be_bytes());
    Address::from(a)
}

fn abi_encode(scheme_id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut head = Vec::with_capacity(128);
    head.extend_from_slice(&[0u8; 30]);
    head.extend_from_slice(&scheme_id.to_be_bytes());
    let mut tail = Vec::new();
    for part in [pk, msg, sig] {
        let off = 128 + tail.len();
        head.extend_from_slice(&[0u8; 24]);
        head.extend_from_slice(&u64::try_from(off).unwrap().to_be_bytes());
        tail.extend_from_slice(&[0u8; 24]);
        tail.extend_from_slice(&u64::try_from(part.len()).unwrap().to_be_bytes());
        tail.extend_from_slice(part);
        tail.resize(tail.len().next_multiple_of(32), 0);
    }
    [head, tail].concat()
}

fn wycheproof_valid(set: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let cols: Vec<&str> = WYCHEPROOF
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|c| c[0] == set && c[5] == "valid")
        .unwrap();
    (
        hex::decode(cols[2]).unwrap(),
        hex::decode(cols[3]).unwrap(),
        hex::decode(cols[4]).unwrap(),
    )
}

fn slhdsa_valid() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let cols: Vec<&str> = SLH_TSV
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .next()
        .unwrap();
    let raw = hex::decode(cols[2]).unwrap();
    (
        raw[..32].to_vec(),
        raw[32 + 7856..].to_vec(),
        raw[32..32 + 7856].to_vec(),
    )
}

fn leanxmss_valid() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let cols: Vec<&str> = ETHLIB
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|c| c[0] == "verify" && c[1] == "verify_valid_known_answer")
        .unwrap();
    (
        hex::decode(cols[5]).unwrap(),
        hex::decode(cols[4]).unwrap(),
        hex::decode(cols[6]).unwrap(),
    )
}

/// Valid 128-byte ECRECOVER input (hash, v=27, r, s) from Ethereum yellow-paper vector.
fn ecrecover_input() -> Vec<u8> {
    hex::decode(concat!(
        "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3",
        "000000000000000000000000000000000000000000000000000000000000001c",
        "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608",
        "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"
    ))
    .unwrap()
}

fn median_f64(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.total_cmp(b));
    xs[xs.len() / 2]
}

fn median_u128(mut xs: Vec<u128>) -> u128 {
    xs.sort_unstable();
    xs[xs.len() / 2]
}

#[test]
#[ignore = "manual release benchmark for the post-quantum verify gas"]
fn paired_ecrecover_rate_bench() {
    let mut s = Network::Net2040.spec();
    s.pq_verify_block = ForkBlock::At(1802);
    s.pq_verify_extended_block = ForkBlock::At(1802);
    let r = row(&s, &rules(&s, 19_800).unwrap(), 19_800);
    let ec_addr = addr(0x0001);
    let pq_addr = addr(0x0101);
    let ec_in = ecrecover_input();

    // Sanity check ECRECOVER
    match r.call(&ec_addr, &ec_in, 100_000) {
        Some(Outcome::Success(_, out)) if out.len() == 32 && out.iter().any(|&b| b != 0) => {}
        other => panic!("ECRECOVER sanity failed: {other:?}"),
    }

    let (pk44, msg44, sig44) = wycheproof_valid("44");
    let (pk65, msg65, sig65) = wycheproof_valid("65");
    let (pk87, msg87, sig87) = wycheproof_valid("87");
    let (pk_slh, msg_slh, sig_slh) = slhdsa_valid();
    let (pk_xmss, msg_xmss, sig_xmss) = leanxmss_valid();

    let cases: [(&str, u16, Vec<u8>); 5] = [
        (
            "ML-DSA-44",
            0x0008,
            abi_encode(0x0008, &pk44, &msg44, &sig44),
        ),
        (
            "ML-DSA-65",
            0x0002,
            abi_encode(0x0002, &pk65, &msg65, &sig65),
        ),
        (
            "ML-DSA-87",
            0x0003,
            abi_encode(0x0003, &pk87, &msg87, &sig87),
        ),
        (
            "SLH-DSA-SHA2-128s",
            0x0004,
            abi_encode(0x0004, &pk_slh, &msg_slh, &sig_slh),
        ),
        (
            "leanXMSS-2L16",
            0x0006,
            abi_encode(0x0006, &pk_xmss, &msg_xmss, &sig_xmss),
        ),
    ];

    // leanSig 0x0017 through 0x0101, from pqLeanSigV06Block (upstream leanSig vectors).
    s.pq_leansig_v06_block = ForkBlock::At(1802);
    let r = row(&s, &rules(&s, 19_800).unwrap(), 19_800);
    let ls: serde_json::Value =
        serde_json::from_str(include_str!("vectors/leansig_0017.json")).unwrap();
    let lsv = &ls["vectors"][0];
    let ls_sig = [
        &u32::try_from(lsv["leaf"].as_u64().unwrap())
            .unwrap()
            .to_le_bytes()[..],
        &hex::decode(lsv["signature"].as_str().unwrap()).unwrap()[..],
    ]
    .concat();
    let ls_input = abi_encode(
        0x0017,
        &hex::decode(ls["public_key"].as_str().unwrap()).unwrap(),
        &hex::decode(lsv["message"].as_str().unwrap()).unwrap(),
        &ls_sig,
    );
    match r.call(&pq_addr, &ls_input, 10_000_000) {
        Some(Outcome::Success(g, out)) if out.len() == 32 && out[31] == 1 => {
            println!("BENCH\t0x0017\t0x0101 gas charged now={g}");
        }
        other => panic!("leanSig sanity failed: {other:?}"),
    }
    let mut cases = cases.to_vec();
    cases.push(("leanSig-0x0017", 0x0017, ls_input));

    let rounds = 1_000usize;
    let ec_batch = 8u32;

    for (name, id, input) in cases {
        // Sanity check valid verify returns 1
        match r.call(&pq_addr, &input, 10_000_000) {
            Some(Outcome::Success(_, out)) if out.len() == 32 && out[31] == 1 => {}
            other => panic!("{name} sanity failed: {other:?}"),
        }
        // Warmup
        for _ in 0..20 {
            black_box(r.call(&pq_addr, black_box(&input), 10_000_000));
            black_box(r.call(&ec_addr, black_box(&ec_in), 100_000));
        }
        let mut pq_ns = Vec::with_capacity(rounds);
        let mut ec_ns = Vec::with_capacity(rounds);
        let mut ratios = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let t0 = Instant::now();
            black_box(r.call(&pq_addr, black_box(&input), 10_000_000));
            let dt_pq = t0.elapsed().as_nanos();

            let t1 = Instant::now();
            for _ in 0..ec_batch {
                black_box(r.call(&ec_addr, black_box(&ec_in), 100_000));
            }
            let dt_ec = t1.elapsed().as_nanos();

            let ec_one = dt_ec as f64 / f64::from(ec_batch);
            pq_ns.push(dt_pq);
            ec_ns.push((dt_ec / u128::from(ec_batch)).max(1));
            ratios.push(dt_pq as f64 / ec_one.max(1.0));
        }
        let p50_pq = median_u128(pq_ns);
        let p50_ec = median_u128(ec_ns);
        let p50_ratio = median_f64(ratios);
        let gas_raw = (p50_ratio * 3000.0).ceil() as u64;
        println!(
            "BENCH\t0x{id:04x}\t{name}\tp50_pq_ns={p50_pq}\tp50_ec_ns={p50_ec}\tratio={p50_ratio:.3}\tgas_ecrecover_rate={gas_raw}"
        );
    }
}
