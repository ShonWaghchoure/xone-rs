#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)] // test: a panic is the failure report
//! The `0x0018` calls of the C ABI against `spec/pq/vectors/leansig_p2_v06.json`: seed to key, every
//! signature byte for byte, verify of the valid and negative rows, the paper leaf rule, the cache, and
//! the refusals (unknown id, wrong scheme, null arguments). The `0x0017` calls are unchanged.

use leansig_signer::*;

fn h(v: &serde_json::Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

const P2: u16 = 0x0018;

#[test]
fn the_0x0018_calls_reproduce_the_cross_client_vectors() {
    let d: serde_json::Value =
        serde_json::from_str(include_str!("../../../spec/pq/vectors/leansig_p2_v06.json")).unwrap();
    let seed: [u8; 32] = h(&d["seed"]).try_into().unwrap();
    let (first, last) = (
        d["first_leaf"].as_u64().unwrap() as u32,
        d["last_leaf"].as_u64().unwrap() as u32,
    );
    let key = unsafe { leansig_key_new_scheme(P2, &seed, first, last) };
    assert!(!key.is_null());
    let mut pk = [0u8; 52];
    assert_eq!(unsafe { leansig_public_key(key, &mut pk) }, 0);
    assert_eq!(pk.to_vec(), h(&d["public_key"]));
    let rows = |k: &str| d[k].as_array().unwrap().clone();
    for r in rows("kat").iter().chain(rows("consensus").iter()) {
        let msg: [u8; 32] = h(&r["message"]).try_into().unwrap();
        let leaf = r["leaf"].as_u64().unwrap() as u32;
        let mut sig = [0u8; 2540];
        assert_eq!(unsafe { leansig_sign(key, leaf, &msg, &mut sig) }, 0);
        assert_eq!(sig.to_vec(), h(&r["signature"]), "leaf {leaf}");
        assert_eq!(
            unsafe { leansig_verify_scheme(P2, &pk, leaf, &msg, &sig) },
            1
        );
        // not a 0x0017 signature, and not one at another leaf
        assert_eq!(unsafe { leansig_verify(&pk, leaf, &msg, &sig) }, 0);
        assert_eq!(
            unsafe { leansig_verify_scheme(P2, &pk, leaf + 1, &msg, &sig) },
            0
        );
        assert_eq!(
            unsafe { leansig_verify_scheme(0x0019, &pk, leaf, &msg, &sig) },
            0
        );
    }
    for r in rows("negative") {
        let msg: [u8; 32] = h(&r["message"]).try_into().unwrap();
        let sig: [u8; 2540] = h(&r["signature"]).try_into().unwrap();
        let leaf = u32::from_le_bytes(sig[..4].try_into().unwrap());
        assert_eq!(
            unsafe { leansig_verify_scheme(P2, &pk, leaf, &msg, &sig) },
            0,
            "{}",
            r["case"]
        );
    }
    for r in rows("consensus")
        .iter()
        .chain(rows("leaf_rule_rows").iter())
    {
        let mut out = 0u32;
        let got = unsafe {
            leansig_consensus_leaf(
                P2,
                r["round"].as_u64().unwrap(),
                r["activation_round"].as_u64().unwrap(),
                r["msg_type"].as_u64().unwrap() as u8,
                &mut out,
            )
        };
        match r["leaf"].as_u64() {
            Some(l) => assert_eq!((got, u64::from(out)), (0, l), "{r}"),
            None => assert_eq!(got, -2, "{r}"),
        }
    }
    // 0x0017 keeps its own rule: 1 + 4 x (round - r0) + type
    let mut out = 0u32;
    assert_eq!(
        unsafe { leansig_consensus_leaf(0x0017, 1_001, 1_000, 2, &mut out) },
        0
    );
    assert_eq!(out, 7);
    assert_eq!(
        unsafe { leansig_consensus_leaf(0x0019, 1_001, 1_000, 2, &mut out) },
        -2
    );
    assert_eq!(
        unsafe { leansig_consensus_leaf(P2, 1, 0, 0, std::ptr::null_mut()) },
        -1
    );
    unsafe { leansig_key_free(key) };
    assert!(unsafe { leansig_key_new_scheme(0x0019, &seed, 0, 10) }.is_null());
    assert!(unsafe { leansig_key_new_scheme(P2, std::ptr::null(), 0, 10) }.is_null());
    assert!(unsafe { leansig_key_new_scheme(P2, &seed, 10, 9) }.is_null());
}

#[test]
fn the_cached_0x0018_key_reloads_with_the_same_public_key() {
    let dir = std::env::temp_dir().join(format!("leansig-signer-p2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = std::ffi::CString::new(dir.join("k.tree").to_str().unwrap()).unwrap();
    let seed = [0x52u8; 32];
    let pk = |k| {
        let mut out = [0u8; 52];
        assert_eq!(unsafe { leansig_public_key(k, &mut out) }, 0);
        out
    };
    let a = unsafe { leansig_key_new_cached_scheme(P2, &seed, 0, 10, path.as_ptr()) };
    let b = unsafe { leansig_key_new_cached_scheme(P2, &seed, 0, 10, path.as_ptr()) };
    assert!(!a.is_null() && !b.is_null());
    assert_eq!(pk(a), pk(b));
    let plain = unsafe { leansig_key_new_scheme(P2, &seed, 0, 10) };
    assert_eq!(pk(a), pk(plain));
    assert!(unsafe { leansig_key_new_cached_scheme(P2, &seed, 0, 10, std::ptr::null()) }.is_null());
    unsafe {
        leansig_key_free(a);
        leansig_key_free(b);
        leansig_key_free(plain);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
