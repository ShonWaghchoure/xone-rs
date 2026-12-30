#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)] // test: a panic is the failure report
//! `leansig_verify` accepts every signature of `spec/pq/vectors/leansig_consensus_v06.json` at its
//! leaf and refuses a wrong leaf, message, key or byte, and null arguments.

use leansig_signer::leansig_verify;

fn h(v: &serde_json::Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn verifies_the_consensus_golden_vectors() {
    let d: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/pq/vectors/leansig_consensus_v06.json"
    ))
    .unwrap();
    let pk: [u8; 52] = h(&d["public_key"]).try_into().unwrap();
    let rows = d["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let v = |pk: &[u8; 52], leaf: u32, msg: &[u8; 32], sig: &[u8; 2540]| unsafe {
        leansig_verify(pk, leaf, msg, sig)
    };
    for r in rows {
        let msg: [u8; 32] = h(&r["message"]).try_into().unwrap();
        let sig: [u8; 2540] = h(&r["signature"]).try_into().unwrap();
        let leaf = r["leaf"].as_u64().unwrap() as u32;
        assert_eq!(v(&pk, leaf, &msg, &sig), 1, "{}", r["type"]);
        assert_eq!(v(&pk, leaf + 1, &msg, &sig), 0, "wrong leaf");
        let mut m2 = msg;
        m2[0] ^= 1;
        assert_eq!(v(&pk, leaf, &m2, &sig), 0, "wrong message");
        let mut pk2 = pk;
        pk2[0] ^= 1;
        assert_eq!(v(&pk2, leaf, &msg, &sig), 0, "wrong key");
        let mut s2 = sig;
        s2[2000] ^= 1;
        assert_eq!(v(&pk, leaf, &msg, &s2), 0, "flipped byte");
    }
    let (msg, sig) = ([0u8; 32], [0u8; 2540]);
    unsafe {
        assert_eq!(leansig_verify(std::ptr::null(), 0, &msg, &sig), -1);
        assert_eq!(leansig_verify(&pk, 0, std::ptr::null(), &sig), -1);
        assert_eq!(leansig_verify(&pk, 0, &msg, std::ptr::null()), -1);
    }
}

/// Per-signature verify time, right key and wrong key (`cargo test --release -- --ignored
/// --nocapture`): the numbers of the verify-speed table.
#[test]
#[ignore]
fn verify_timing() {
    let d: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/pq/vectors/leansig_consensus_v06.json"
    ))
    .unwrap();
    let pk: [u8; 52] = h(&d["public_key"]).try_into().unwrap();
    let r = &d["rows"][1];
    let msg: [u8; 32] = h(&r["message"]).try_into().unwrap();
    let sig: [u8; 2540] = h(&r["signature"]).try_into().unwrap();
    let leaf = r["leaf"].as_u64().unwrap() as u32;
    let mut other = pk;
    other[40] ^= 1; // another parameter: a well-formed key of no signer
    for (name, k, want) in [("right key", pk, 1), ("wrong key", other, 0)] {
        let n = 200;
        let t = std::time::Instant::now();
        for _ in 0..n {
            assert_eq!(unsafe { leansig_verify(&k, leaf, &msg, &sig) }, want);
        }
        println!("{name}: {:?} per verify", t.elapsed() / n);
    }
}
