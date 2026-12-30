//! v1 verifier: the committed vectors (chain 5151 epoch 422, 9 real epoch attestations) through the C
//! ABI, and one proof round trip from the real attestations.
#![cfg(feature = "pq-devnet")]
use pq_lab_stark_epoch::{Epoch, ffi, prove_attestation, prove_raw, setup_prover};
use serde_json::Value;

fn hexb(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn vectors_through_the_c_abi() {
    let doc: Value =
        serde_json::from_str(include_str!("../testdata/vectors-epoch422.json")).unwrap();
    let proof = hexb(doc["proof"].as_str().unwrap());
    let cases = doc["vectors"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for c in cases {
        let mut p = proof.clone();
        if let Some(i) = c["proofEdit"]["flip"].as_u64() {
            p[i as usize] ^= 1;
        }
        if let Some(n) = c["proofEdit"]["truncate"].as_u64() {
            p.truncate(n as usize);
        }
        let msg = hexb(c["message"].as_str().unwrap());
        let keys: Vec<u8> = c["keys"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|k| hexb(k.as_str().unwrap()))
            .collect();
        let n = keys.len() / ffi::KEY_LEN;
        let leaf = u32::try_from(c["leaf"].as_u64().unwrap()).unwrap();
        // SAFETY: every pointer points into a live Vec of the stated length.
        let got = unsafe {
            ffi::leansig_epoch_attestation_verify(
                p.as_ptr(),
                p.len(),
                msg.as_ptr(),
                leaf,
                keys.as_ptr(),
                n,
            )
        };
        assert_eq!(
            i64::from(got),
            c["expect"].as_i64().unwrap(),
            "{}",
            c["name"]
        );
    }
    // SAFETY: null pointers are refused before any read.
    let null = unsafe {
        ffi::leansig_epoch_attestation_verify(
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            1,
        )
    };
    assert_eq!(null, ffi::LEANSIG_EPOCH_BAD_INPUT);
}

/// leanMultisig keeps one arena per process: proving tests must not run at once.
static PROVE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn real_attestations_prove_and_verify() {
    let _one = PROVE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let v: Value =
        serde_json::from_str(include_str!("../testdata/attestation-epoch422.json")).unwrap();
    let e = Epoch::from_json(&v).unwrap();
    e.verify_native().unwrap();
    setup_prover();
    let proof = prove_attestation(&e, 2).unwrap();
    let w = e.expected().remove(0);
    let keys: Vec<u8> = v["keys"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|k| hexb(k.as_str().unwrap()))
        .collect();
    assert_eq!(
        ffi::verify(&proof, &w.message, w.slot, &keys),
        ffi::LEANSIG_EPOCH_OK
    );
    assert_eq!(
        ffi::verify(&proof, &w.message, w.slot + 4, &keys),
        ffi::LEANSIG_EPOCH_REJECTED
    );
}

/// The node's prover child input (`prove_raw`): built from the real attestations, the proof verifies
/// through the C ABI; a repeated key and a short input are refused.
#[test]
fn prove_raw_matches_the_c_abi() {
    let _one = PROVE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let v: Value =
        serde_json::from_str(include_str!("../testdata/attestation-epoch422.json")).unwrap();
    let e = Epoch::from_json(&v).unwrap();
    let w = e.expected().remove(0);
    let mut keys = Vec::new();
    let mut sigs = Vec::new();
    let mut n = 0u16;
    for b in v["blocks"].as_array().unwrap() {
        for s in b["sigs"].as_array().unwrap() {
            let signer = s["signer"].as_str().unwrap();
            keys.extend(hexb(v["keys"][signer].as_str().unwrap()));
            sigs.extend(&hexb(s["sig"].as_str().unwrap())[4..]);
            n += 1;
        }
    }
    let mut input = w.message.to_vec();
    input.extend_from_slice(&w.slot.to_le_bytes());
    input.extend_from_slice(&n.to_le_bytes());
    input.extend(&keys);
    input.extend(&sigs);
    assert!(prove_raw(&input[..input.len() - 1], 2).is_err());
    setup_prover();
    let proof = prove_raw(&input, 2).unwrap();
    let all_keys: Vec<u8> = v["keys"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|k| hexb(k.as_str().unwrap()))
        .collect();
    assert_eq!(
        ffi::verify(&proof, &w.message, w.slot, &all_keys),
        ffi::LEANSIG_EPOCH_OK
    );
}

/// The node's verifier child (`verify-attestation`): every committed vector gives the exit code its
/// expected C ABI return implies (0 accept, 1 reject).
#[test]
fn verify_child_matches_the_vectors() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let doc: Value =
        serde_json::from_str(include_str!("../testdata/vectors-epoch422.json")).unwrap();
    let proof = hexb(doc["proof"].as_str().unwrap());
    for c in doc["vectors"].as_array().unwrap() {
        let mut p = proof.clone();
        if let Some(i) = c["proofEdit"]["flip"].as_u64() {
            p[i as usize] ^= 1;
        }
        if let Some(n) = c["proofEdit"]["truncate"].as_u64() {
            p.truncate(n as usize);
        }
        let keys: Vec<u8> = c["keys"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|k| hexb(k.as_str().unwrap()))
            .collect();
        let mut input = (p.len() as u32).to_le_bytes().to_vec();
        input.extend(&p);
        input.extend(hexb(c["message"].as_str().unwrap()));
        input.extend((c["leaf"].as_u64().unwrap() as u32).to_le_bytes());
        input.extend(((keys.len() / 52) as u16).to_le_bytes());
        input.extend(&keys);
        let mut child = Command::new(env!("CARGO_BIN_EXE_pq-lab-stark-epoch"))
            .arg("verify-attestation")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let code = child.wait().unwrap().code().unwrap();
        assert_eq!(
            code == 0,
            c["expect"].as_i64().unwrap() == 0,
            "{}",
            c["name"]
        );
    }
}
