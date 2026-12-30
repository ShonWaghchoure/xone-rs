//! Two real blocks of chain 5151 epoch 360 (22 leanSig signatures): native check, proof round trip,
//! and the rejections a verifier relies on.
#![cfg(feature = "pq-devnet")]
use pq_lab_stark_epoch::*;
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("../testdata/epoch360-2blocks.json")).unwrap()
}

#[test]
fn real_signatures_verify_natively_and_a_flipped_one_does_not() {
    let e = Epoch::from_json(&fixture()).unwrap();
    assert_eq!((e.blocks, e.signatures(), e.components.len()), (2, 22, 4));
    e.verify_native().unwrap();
    let mut v = fixture();
    let s = v["blocks"][0]["sigs"][1]["sig"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = format!(
        "{}{}",
        &s[..200],
        if &s[200..201] == "0" { "1" } else { "0" }
    ) + &s[201..];
    v["blocks"][0]["sigs"][1]["sig"] = Value::String(flipped);
    assert!(Epoch::from_json(&v).map_or(true, |e| e.verify_native().is_err()));
}

#[test]
fn leaf_off_the_rule_is_refused() {
    let mut v = fixture();
    let r = v["blocks"][0]["sigs"][0]["round"].as_u64().unwrap();
    v["blocks"][0]["sigs"][0]["round"] = Value::from(r + 1);
    assert!(Epoch::from_json(&v).is_err());
}

#[test]
fn proof_round_trip_and_rejections() {
    let e = Epoch::from_json(&fixture()).unwrap();
    setup_prover();
    let (proof, _) = prove(&e, 1, 2).unwrap();
    let want = e.expected();
    verify(&want, &proof, 2).unwrap();

    let mut bad = proof.clone();
    let mid = bad[0].len() / 2;
    bad[0][mid] ^= 1;
    assert!(verify(&want, &bad, 2).is_err(), "tampered proof");

    let mut other = want.clone();
    other[1].message[0] ^= 1;
    assert!(verify(&other, &proof, 2).is_err(), "other message");

    let mut other = want.clone();
    other[1].slot += 4;
    assert!(verify(&other, &proof, 2).is_err(), "other leaf");

    let mut other = want.clone();
    other[1].keys.pop();
    assert!(verify(&other, &proof, 2).is_err(), "missing signer key");

    assert!(verify(&want, &[], 2).is_err(), "no chunk");
}
