#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // integration test: a panic is the failure report
//! The NIST category 3+ SLH-DSA verify precompiles of the row `slhDsaCat3Block`
//! (`ChainSpec::slh_dsa_cat3`): 0x0116 SLH-DSA-SHA2-192s and 0x0117 SLH-DSA-SHA2-256s, beside
//! 0x0115 (SLH-DSA-SHA2-128s, category 1).
//!
//! - absent while the row is Never (every built-in network) and before the row; present from it;
//! - input `pk ++ sig ++ msg`, pure mode, empty context; output one word, 1 or 0, never a revert;
//! - gas: the measured base of the set (154,000 and 213,000) plus 6 per message word, charged
//!   first; one gas short halts;
//! - listed by `pq_verify_precompiles` with that gas, not as a placeholder;
//! - the same on evm2 (feature `evm2-backend`).
//!
//! The NIST ACVP vectors run through both addresses in `acvp_fips204_fips205.rs`.

use alloy_primitives::{hex, Address, Bytes};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    precompiles::{row, Outcome, PrecompileRow},
    spec::rules,
};

const F: u64 = 30_000;
const A192: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x16,
]);
const A256: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x17,
]);

fn spec(at: ForkBlock) -> ChainSpec {
    let mut s = Network::Net2040.spec();
    s.slh_dsa_cat3 = at;
    s
}

fn row_at(s: &ChainSpec, n: u64) -> PrecompileRow {
    row(s, &rules(s, n).unwrap(), n)
}

/// A deterministic signer draws nothing; any draw is a test failure.
struct NoDraw;

impl fips205::RngCore for NoDraw {
    fn next_u32(&mut self) -> u32 {
        unreachable!("deterministic signing")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("deterministic signing")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        unreachable!("deterministic signing")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), fips205::RngError> {
        unreachable!("deterministic signing")
    }
}

impl fips205::CryptoRng for NoDraw {}

/// `(address, pk ++ sig, base gas)` of a deterministic signature over `msg`, one per set.
fn signed(msg: &[u8]) -> Vec<(Address, Vec<u8>, u64)> {
    use fips205::{slh_dsa_sha2_192s as s192, slh_dsa_sha2_256s as s256};
    let (pk192, sk192) = s192::KG::keygen_from_seed(&[1; 24], &[2; 24], &[3; 24]);
    let sig192 = sk192
        .try_sign_with_rng(&mut NoDraw, msg, &[], false)
        .unwrap();
    let (pk256, sk256) = s256::KG::keygen_from_seed(&[1; 32], &[2; 32], &[3; 32]);
    let sig256 = sk256
        .try_sign_with_rng(&mut NoDraw, msg, &[], false)
        .unwrap();
    vec![
        (
            A192,
            [&pk192.into_bytes()[..], &sig192[..]].concat(),
            154_000,
        ),
        (
            A256,
            [&pk256.into_bytes()[..], &sig256[..]].concat(),
            213_000,
        ),
    ]
}

fn word(ok: bool) -> Bytes {
    let mut w = [0u8; 32];
    w[31] = u8::from(ok);
    Bytes::copy_from_slice(&w)
}

#[test]
fn absent_while_never_and_before_the_row() {
    for net in Network::ALL {
        let s = net.spec();
        assert_eq!(s.slh_dsa_cat3, ForkBlock::Never, "{net:?}");
    }
    let never = spec(ForkBlock::Never);
    let at = spec(ForkBlock::At(F));
    for n in [F - 1, F, F + 1] {
        let r = row_at(&never, n);
        assert!(!r.slh_dsa_cat3);
        assert_eq!(
            r,
            row_at(&Network::Net2040.spec(), n),
            "the same row at {n}"
        );
        assert!(!r.executing().contains(&A192) && !r.executing().contains(&A256));
    }
    let pre = row_at(&at, F - 1);
    assert!(!pre.slh_dsa_cat3 && pre.call(&A192, &[], 1 << 30).is_none());
    for n in [F, F + 1] {
        let r = row_at(&at, n);
        assert!(r.slh_dsa_cat3, "block {n}");
        assert!(r.executing().contains(&A192) && r.executing().contains(&A256));
        assert!(r.warm().contains(&A192) && r.warm().contains(&A256));
        let mut off = r;
        off.slh_dsa_cat3 = false;
        assert_eq!(
            off,
            row_at(&Network::Net2040.spec(), n),
            "nothing else changes"
        );
    }
    let mut eth = at.clone();
    eth.ethereum_rules = true;
    if let Ok(ru) = rules(&eth, F) {
        assert!(
            !row(&eth, &ru, F).slh_dsa_cat3,
            "never under Ethereum rules"
        );
    }
}

#[test]
fn verify_gas_and_halts() {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(|| {
            let r = row_at(&spec(ForkBlock::At(F)), F);
            let msg = b"category 3+ slh-dsa precompile, 33 bytes";
            let words = u64::try_from(msg.len().div_ceil(32)).unwrap();
            for (a, pksig, base) in signed(msg) {
                let gas = base + 6 * words;
                let input = [&pksig[..], msg].concat();
                assert_eq!(r.call(&a, &input, gas), Some(Outcome::Success(gas, word(true))), "{a}");
                assert_eq!(r.call(&a, &input, gas - 1), Some(Outcome::Halt), "{a}: one short");
                let mut bad = input.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert_eq!(r.call(&a, &bad, gas), Some(Outcome::Success(gas, word(false))), "{a}: other message");
                // shorter than pk ++ sig: malformed, 0, base gas
                assert_eq!(
                    r.call(&a, &pksig[..pksig.len() - 1], base),
                    Some(Outcome::Success(base, word(false))),
                    "{a}: short"
                );
                // the other set's verifier refuses it
                let other = if a == A192 { A256 } else { A192 };
                assert!(matches!(r.call(&other, &input, 1 << 30), Some(Outcome::Success(_, w)) if w == word(false)));
                #[cfg(feature = "evm2-backend")]
                for g in [0, gas - 1, gas, 1 << 30] {
                    assert_eq!(
                        xone_evm::evm2_precompiles::call(&r, &a, &input, g),
                        r.call(&a, &input, g),
                        "{a} with {g} gas on evm2"
                    );
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn listed_with_measured_gas() {
    let r = row_at(&spec(ForkBlock::At(F)), F);
    let list = r.pq_verify_precompiles();
    for (a, name, id, pk, sig, base) in [
        (A192, "VERIFY_SLHDSA_SHA2_192S", 0x000c, 48, 16_224, 154_000),
        (A256, "VERIFY_SLHDSA_SHA2_256S", 0x000e, 64, 29_792, 213_000),
    ] {
        let e = list.iter().find(|e| e.address == a).expect("listed");
        assert_eq!(
            (
                e.name,
                e.scheme_id,
                e.public_key,
                e.signature,
                e.base_gas,
                e.word_gas
            ),
            (name, id, pk, sig, base, 6)
        );
        assert!(!e.gas_is_placeholder);
        assert_eq!(e.input, "publicKey || signature || message");
    }
    let off = row_at(&spec(ForkBlock::Never), F).pq_verify_precompiles();
    assert!(off.iter().all(|e| e.address != A192 && e.address != A256));
}

/// The cross-client file `spec/pq/vectors/slhdsa-cat3-bn254.json`: every vector gives the same
/// result on the row of this client. `XONE_WRITE_VECTORS=1` rewrites the file (deterministic).
#[test]
#[allow(clippy::disallowed_methods)] // XONE_WRITE_VECTORS, as UPDATE_GOLDEN elsewhere
fn cross_client_vectors_file() {
    use serde_json::{json, Value};
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/pq/vectors/slhdsa-cat3-bn254.json"
    );
    let g1 = "00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002";
    let g1x2 = "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd315ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4";
    let one = format!("{:0>64}", "1");
    let mul = format!("{g1}{:0>64}", "2");
    if std::env::var_os("XONE_WRITE_VECTORS").is_some() {
        let msg = b"category 3+ slh-dsa precompile, 33 bytes";
        let slh: Vec<Value> = signed(msg)
            .into_iter()
            .map(|(a, pksig, base)| {
                let (n, name) = if a == A192 { (48, "SLH-DSA-SHA2-192s") } else { (64, "SLH-DSA-SHA2-256s") };
                json!({"address": format!("{a}"), "set": name, "publicKey": hex::encode(&pksig[..2 * n]),
                       "signature": hex::encode(&pksig[2 * n..]), "message": hex::encode(msg), "baseGas": base})
            })
            .collect();
        let doc = json!({
            "format": "xone-pq-slhdsa-cat3-bn254-vectors/1",
            "note": "Rows slhDsaCat3Block and bn254DeprecationBlock, both set to block 30000 here. Public keys are the first 2n bytes of publicKey (pk.seed, pk.root; n = 24 or 32). Key seeds: skSeed 0x01.., skPrf 0x02.., pkSeed 0x03.. (n bytes each); deterministic FIPS 205 pure signing, empty context. Input of 0x0116 and 0x0117 is publicKey ++ signature ++ message; output one 32-byte word, 1 valid and 0 else, never a revert; gas is baseGas + 6 per message word, charged first; below it the call halts. Cases per vector: valid -> 1; message with its last bit flipped -> 0 (same gas); input one byte short of publicKey ++ signature -> 0 at baseGas. Both addresses are absent (empty success, no gas) before the block and on every row while the key is absent. NIST ACVP sigVer vectors for both sets run in crates/xone-evm/tests/acvp_fips204_fips205.rs.",
            "forkBlock": F, "wordGas": 6,
            "slhdsa": slh,
            "bn254": {
                "note": "From bn254DeprecationBlock every call to 0x06, 0x07 and 0x08 halts and uses all gas, at any gas limit. Before it the Istanbul prices and outputs below hold.",
                "before": [
                    {"address": "0x06", "input": format!("{g1}{g1}"), "gas": 150, "output": g1x2},
                    {"address": "0x07", "input": mul, "gas": 6000, "output": g1x2},
                    {"address": "0x08", "input": "", "gas": 45000, "output": one},
                ],
            },
        });
        std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    }
    let doc: Value = serde_json::from_slice(&std::fs::read(path).expect("vector file")).unwrap();
    assert_eq!(doc["format"], "xone-pq-slhdsa-cat3-bn254-vectors/1");
    let f = doc["forkBlock"].as_u64().unwrap();
    let mut s = spec(ForkBlock::At(f));
    s.bn254_deprecation = ForkBlock::At(f);
    let (pre, on) = (row_at(&s, f - 1), row_at(&s, f));
    let h = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
    let arr = |v: &Value| {
        Address::from_slice(&{
            let mut a = [0u8; 20];
            let b = hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
            a[20 - b.len()..].copy_from_slice(&b);
            a
        })
    };
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            for v in doc["slhdsa"].as_array().unwrap() {
                let (a, base) = (arr(&v["address"]), v["baseGas"].as_u64().unwrap());
                let (pksig, msg) = (
                    [h(&v["publicKey"]), h(&v["signature"])].concat(),
                    h(&v["message"]),
                );
                let gas = base + 6 * u64::try_from(msg.len().div_ceil(32)).unwrap();
                let input = [&pksig[..], &msg].concat();
                assert!(
                    pre.call(&a, &input, 1 << 30).is_none(),
                    "{a} before the row"
                );
                assert_eq!(
                    on.call(&a, &input, gas),
                    Some(Outcome::Success(gas, word(true))),
                    "{a} valid"
                );
                assert_eq!(
                    on.call(&a, &input, gas - 1),
                    Some(Outcome::Halt),
                    "{a} one gas short"
                );
                let mut bad = input.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert_eq!(
                    on.call(&a, &bad, gas),
                    Some(Outcome::Success(gas, word(false))),
                    "{a} flipped"
                );
                assert_eq!(
                    on.call(&a, &pksig[..pksig.len() - 1], base),
                    Some(Outcome::Success(base, word(false))),
                    "{a} short"
                );
            }
            for v in doc["bn254"]["before"].as_array().unwrap() {
                let (a, input, gas) = (
                    arr(&v["address"]),
                    h(&v["input"]),
                    v["gas"].as_u64().unwrap(),
                );
                assert_eq!(
                    pre.call(&a, &input, 100_000),
                    Some(Outcome::Success(gas, Bytes::from(h(&v["output"])))),
                    "{a} before"
                );
                assert_eq!(
                    on.call(&a, &input, 100_000),
                    Some(Outcome::Halt),
                    "{a} from the row"
                );
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
