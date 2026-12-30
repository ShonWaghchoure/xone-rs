//! `pq-lab-stark-epoch EPOCH.json [LOG_INV_RATE] [PER_CHUNK]`: native check, epoch proof, verification and two
//! negative checks of one exported epoch; prints one result line per measure.
//! `pq-lab-stark-epoch attest ATT.json [LOG_INV_RATE] [VECTORS_OUT.json]`: the v1 epoch-attestation
//! proof of an `export_attestation.py` file, through the C ABI verifier, and optionally its vectors.
#[cfg(not(feature = "pq-devnet"))]
fn main() {
    eprintln!("build with --features pq-devnet");
    std::process::exit(2);
}

#[cfg(feature = "pq-devnet")]
fn main() {
    use pq_lab_stark_epoch::*;
    use std::time::Instant;
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "verify-attestation") {
        return verify_attestation_stdio();
    }
    if args.get(1).is_some_and(|a| a == "prove-attestation") {
        return prove_attestation_stdio();
    }
    if args.get(1).is_some_and(|a| a == "attest") {
        return attest(&args[2..]);
    }
    let path = args
        .get(1)
        .expect("usage: pq-lab-stark-epoch EPOCH.json [LOG_INV_RATE] [PER_CHUNK]");
    let rate: usize = args.get(2).map_or(1, |r| r.parse().expect("LOG_INV_RATE"));
    let per_chunk: usize = args.get(3).map_or(8, |r| r.parse().expect("PER_CHUNK"));
    let v = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
    let e = Epoch::from_json(&v).expect("epoch");
    println!(
        "epoch {}: {} blocks, {} signatures, {} components, log_inv_rate {rate}, {per_chunk} per chunk",
        e.epoch,
        e.blocks,
        e.signatures(),
        e.components.len()
    );

    let t = Instant::now();
    e.verify_native().expect("native");
    println!(
        "native leanSig verify, all signatures: {:.3} s",
        t.elapsed().as_secs_f64()
    );

    setup_prover();
    let t = Instant::now();
    let (proof, st) = prove(&e, rate, per_chunk).expect("prove");
    let wire = encode(&proof);
    println!(
        "prove: {:.2} s (aggregate {:.2} s, merge {:.2} s)",
        t.elapsed().as_secs_f64(),
        st.aggregate.as_secs_f64(),
        st.merge.as_secs_f64()
    );
    let sizes: Vec<usize> = proof.iter().map(Vec::len).collect();
    println!(
        "proof: {} chunks, {} bytes on the wire (cap {MAX_EPOCH_PROOF_BYTES}), chunk bytes {sizes:?}",
        proof.len(),
        wire.len()
    );

    let want = e.expected();
    let t = Instant::now();
    verify(&want, &proof, per_chunk).expect("verify");
    println!("verify: {:.1} ms", t.elapsed().as_secs_f64() * 1e3);

    let mut bad = proof.clone();
    let mid = bad[0].len() / 2;
    bad[0][mid] ^= 1;
    println!(
        "tampered proof byte: {}",
        if verify(&want, &bad, per_chunk).is_err() {
            "rejected"
        } else {
            "ACCEPTED"
        }
    );
    let mut other = want.clone();
    other[0].message[0] ^= 1;
    println!(
        "other message: {}",
        if verify(&other, &proof, per_chunk).is_err() {
            "rejected"
        } else {
            "ACCEPTED"
        }
    );
    println!("peak RSS: {} MiB", peak_rss_kib() / 1024);
}

#[cfg(feature = "pq-devnet")]
fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// The node's verifier child: `proof_len u32_le | proof | message[32] | leaf u32_le | n u16_le | n x key[52]`
/// on stdin; exit 0 only when the C ABI verifier accepts, 1 otherwise.
#[cfg(feature = "pq-devnet")]
fn verify_attestation_stdio() {
    use std::io::Read;
    let mut b = Vec::new();
    std::io::stdin().read_to_end(&mut b).expect("stdin");
    let ok = (|| {
        let len = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
        let proof = b.get(4..4 + len)?;
        let r = b.get(4 + len..)?;
        let message = r.get(..32)?;
        let leaf = u32::from_le_bytes(r.get(32..36)?.try_into().ok()?);
        let n = usize::from(u16::from_le_bytes(r.get(36..38)?.try_into().ok()?));
        let keys = r.get(38..)?;
        (keys.len() == n * 52).then(|| pq_lab_stark_epoch::ffi::verify(proof, message, leaf, keys))
    })();
    std::process::exit(i32::from(ok != Some(pq_lab_stark_epoch::ffi::LEANSIG_EPOCH_OK)));
}

/// The node's prover child: input on stdin (see `prove_raw`), the proof on stdout, exit 2 on failure.
#[cfg(feature = "pq-devnet")]
fn prove_attestation_stdio() {
    use std::io::{Read, Write};
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).expect("stdin");
    pq_lab_stark_epoch::setup_prover();
    match pq_lab_stark_epoch::prove_raw(&input, 2) {
        Ok(proof) => std::io::stdout().write_all(&proof).expect("stdout"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    }
}

/// v1: prove the epoch attestation, verify it through the C ABI path, write vectors.
#[cfg(feature = "pq-devnet")]
fn attest(args: &[String]) {
    use pq_lab_stark_epoch::{ffi, *};
    use serde_json::{Value, json};
    use std::time::Instant;
    let path = args
        .first()
        .expect("usage: attest ATT.json [LOG_INV_RATE] [VECTORS_OUT.json]");
    let rate: usize = args.get(1).map_or(2, |r| r.parse().expect("LOG_INV_RATE"));
    let v: Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
    let e = Epoch::from_json(&v).expect("epoch");
    let want = e.expected().remove(0);
    println!(
        "epoch {} attestation: {} signers, leaf {}, log_inv_rate {rate}",
        e.epoch,
        e.signatures(),
        want.slot
    );
    let t = Instant::now();
    e.verify_native().expect("native");
    println!(
        "native leanSig verify: {:.1} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
    setup_prover();
    let t = Instant::now();
    let proof = prove_attestation(&e, rate).expect("prove");
    println!(
        "prove: {:.2} s, proof {} bytes (cap {MAX_EPOCH_PROOF_BYTES})",
        t.elapsed().as_secs_f64(),
        proof.len()
    );
    let keys: Vec<u8> = v["keys"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|k| hexb(k.as_str().unwrap()))
        .collect();
    let t = Instant::now();
    assert_eq!(
        ffi::verify(&proof, &want.message, want.slot, &keys),
        ffi::LEANSIG_EPOCH_OK
    );
    println!(
        "verify (C ABI path): {:.1} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
    println!("peak RSS: {} MiB", peak_rss_kib() / 1024);
    let Some(out) = args.get(2) else { return };
    // Negative cases: each is the valid vector with one edit; `expect` is the C ABI return code.
    let key_list: Vec<String> = v["keys"]
        .as_object()
        .unwrap()
        .values()
        .map(|k| k.as_str().unwrap().to_string())
        .collect();
    let msg = hex(&want.message);
    let mut other_msg = want.message;
    other_msg[0] ^= 1;
    let extra = v["extraKey"].as_str().map(str::to_string);
    let mut cases = vec![
        (
            "valid",
            json!(null),
            msg.clone(),
            want.slot,
            key_list.clone(),
            ffi::LEANSIG_EPOCH_OK,
        ),
        (
            "flipped proof byte",
            json!({"flip": proof.len() / 2}),
            msg.clone(),
            want.slot,
            key_list.clone(),
            ffi::LEANSIG_EPOCH_REJECTED,
        ),
        (
            "truncated proof",
            json!({"truncate": proof.len() - 1}),
            msg.clone(),
            want.slot,
            key_list.clone(),
            ffi::LEANSIG_EPOCH_REJECTED,
        ),
        (
            "empty proof",
            json!({"truncate": 0}),
            msg.clone(),
            want.slot,
            key_list.clone(),
            ffi::LEANSIG_EPOCH_REJECTED,
        ),
        (
            "other message",
            json!(null),
            hex(&other_msg),
            want.slot,
            key_list.clone(),
            ffi::LEANSIG_EPOCH_REJECTED,
        ),
        (
            "other leaf",
            json!(null),
            msg.clone(),
            want.slot + 4,
            key_list.clone(),
            ffi::LEANSIG_EPOCH_REJECTED,
        ),
        (
            "missing signer key",
            json!(null),
            msg.clone(),
            want.slot,
            key_list[1..].to_vec(),
            ffi::LEANSIG_EPOCH_REJECTED,
        ),
        (
            "repeated key",
            json!(null),
            msg.clone(),
            want.slot,
            [key_list.clone(), vec![key_list[0].clone()]].concat(),
            ffi::LEANSIG_EPOCH_BAD_INPUT,
        ),
    ];
    if let Some(k) = extra {
        cases.push((
            "extra non-signer key",
            json!(null),
            msg.clone(),
            want.slot,
            [key_list.clone(), vec![k]].concat(),
            ffi::LEANSIG_EPOCH_REJECTED,
        ));
    }
    let vectors: Vec<Value> = cases
        .into_iter()
        .map(|(name, edit, m, leaf, keys, expect)| {
            let p = apply_edit(&proof, &edit);
            let kb: Vec<u8> = keys.iter().flat_map(|k| hexb(k)).collect();
            assert_eq!(ffi::verify(&p, &hexb(&m), leaf, &kb), expect, "{name}");
            json!({"name": name, "proofEdit": edit, "message": m, "leaf": leaf, "keys": keys, "expect": expect})
        })
        .collect();
    let doc = json!({"scheme": "0x0103 v1 epoch attestation", "aggregator": "leanMultisig e2592df4", "chainId": v["chainId"],
        "epoch": e.epoch, "logInvRate": rate, "proof": hex(&proof), "vectors": vectors});
    std::fs::write(out, serde_json::to_vec_pretty(&doc).unwrap()).expect("write");
    println!(
        "vectors: {} cases checked and written",
        doc["vectors"].as_array().unwrap().len()
    );
}

#[cfg(feature = "pq-devnet")]
fn apply_edit(proof: &[u8], edit: &serde_json::Value) -> Vec<u8> {
    let mut p = proof.to_vec();
    if let Some(i) = edit["flip"].as_u64() {
        p[i as usize] ^= 1;
    }
    if let Some(n) = edit["truncate"].as_u64() {
        p.truncate(n as usize);
    }
    p
}

#[cfg(feature = "pq-devnet")]
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(feature = "pq-devnet")]
fn hexb(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
