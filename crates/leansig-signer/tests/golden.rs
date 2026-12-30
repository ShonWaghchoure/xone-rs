#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)] // test: a panic is the failure report
//! The C ABI signs byte-identically to `spec/pq/vectors/leansig_consensus_v06.json` (seed, range,
//! leaf and message), and refuses null arguments and leaves outside the key.

use leansig_signer::*;

fn h(v: &serde_json::Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn signs_the_consensus_golden_vectors_byte_identically() {
    let d: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/pq/vectors/leansig_consensus_v06.json"
    ))
    .unwrap();
    let seed: [u8; 32] = h(&d["seed"]).try_into().unwrap();
    let (first, last) = (
        d["first_leaf"].as_u64().unwrap(),
        d["last_leaf"].as_u64().unwrap(),
    );
    let key = unsafe { leansig_key_new(&seed, first as u32, last as u32) };
    assert!(!key.is_null());
    let mut pk = [0u8; 52];
    assert_eq!(unsafe { leansig_public_key(key, &mut pk) }, 0);
    assert_eq!(pk.to_vec(), h(&d["public_key"]));
    let rows = d["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for r in rows {
        let msg: [u8; 32] = h(&r["message"]).try_into().unwrap();
        let mut sig = [0u8; 2540];
        let leaf = r["leaf"].as_u64().unwrap() as u32;
        assert_eq!(unsafe { leansig_sign(key, leaf, &msg, &mut sig) }, 0);
        assert_eq!(sig.to_vec(), h(&r["signature"]), "{}", r["type"]);
    }
    // below the prepared window, past the range, and null arguments are refused
    let mut sig = [0u8; 2540];
    let msg = [0u8; 32];
    assert_eq!(unsafe { leansig_sign(key, 1 << 20, &msg, &mut sig) }, -2);
    assert_eq!(
        unsafe { leansig_sign(key, 0, std::ptr::null(), &mut sig) },
        -1
    );
    assert_eq!(
        unsafe { leansig_sign(std::ptr::null_mut(), 0, &msg, &mut sig) },
        -1
    );
    unsafe { leansig_key_free(key) };
    assert!(unsafe { leansig_key_new(std::ptr::null(), 0, 10) }.is_null());
    assert!(unsafe { leansig_key_new(&seed, 10, 9) }.is_null());
}
