#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)] // test: a panic is the failure report
//! `leansig_key_new_cached`: the first call builds and writes the cache, the second loads it;
//! both sign the golden vectors byte-identically, and a null path is refused.

use leansig_signer::*;

fn h(v: &serde_json::Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn cached_key_signs_the_golden_vectors_after_a_reopen() {
    let d: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/pq/vectors/leansig_consensus_v06.json"
    ))
    .unwrap();
    let seed: [u8; 32] = h(&d["seed"]).try_into().unwrap();
    let (first, last) = (
        d["first_leaf"].as_u64().unwrap() as u32,
        d["last_leaf"].as_u64().unwrap() as u32,
    );
    let dir = std::env::temp_dir().join(format!("leansig-abi-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("leansig.json.tree");
    let _ = std::fs::remove_file(&path);
    let cpath = std::ffi::CString::new(path.to_str().unwrap()).unwrap();

    for pass in ["build", "load"] {
        let t = std::time::Instant::now();
        let key = unsafe { leansig_key_new_cached(&seed, first, last, cpath.as_ptr()) };
        assert!(!key.is_null(), "{pass}");
        if pass == "load" {
            assert!(
                t.elapsed() < std::time::Duration::from_secs(2),
                "{:?}",
                t.elapsed()
            );
        }
        assert!(path.is_file(), "{pass}: the cache is written");
        let mut pk = [0u8; 52];
        assert_eq!(unsafe { leansig_public_key(key, &mut pk) }, 0);
        assert_eq!(pk.to_vec(), h(&d["public_key"]), "{pass}");
        for r in d["rows"].as_array().unwrap() {
            let msg: [u8; 32] = h(&r["message"]).try_into().unwrap();
            let mut sig = [0u8; 2540];
            let leaf = r["leaf"].as_u64().unwrap() as u32;
            assert_eq!(unsafe { leansig_sign(key, leaf, &msg, &mut sig) }, 0);
            assert_eq!(sig.to_vec(), h(&r["signature"]), "{pass} {}", r["type"]);
        }
        unsafe { leansig_key_free(key) };
    }
    assert!(unsafe { leansig_key_new_cached(&seed, first, last, std::ptr::null()) }.is_null());
    assert!(
        unsafe { leansig_key_new_cached(std::ptr::null(), first, last, cpath.as_ptr()) }.is_null()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
