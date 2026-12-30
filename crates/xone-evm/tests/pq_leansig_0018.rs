//! Scheme `0x0018` (WP v0.6 as written: leanSig `SIGAbortingTargetSumLifetime32Dim46Base8` over
//! Poseidon2, leanSig `f4773484`) against the cross-client vectors
//! `spec/pq/vectors/leansig_p2_v06.json`, made by upstream leanSig alone
//! (`labs/pq/leansig-p2-vectors`). The xOne signer rebuilds the same key from the seed and signs
//! the same bytes; the verifier accepts them and refuses every tampered form; the paper leaf rule
//! matches the table; `0x0017` and `0x0018` never accept each other's signatures; `0x0101` takes
//! `0x0018` only from `pqLeanSigP2Block`.
#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report

use xone_evm::pq_leansig_p2::{
    consensus_leaf, consensus_message, signature_leaf, verify, verify_consensus, SigningKey,
    PUBLIC_KEY_LEN, SCHEME_ID, SIGNATURE_LEN,
};

fn h(v: &serde_json::Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../spec/pq/vectors/leansig_p2_v06.json")).unwrap()
}

fn rows<'a>(d: &'a serde_json::Value, k: &str) -> &'a Vec<serde_json::Value> {
    d[k].as_array().unwrap()
}

#[test]
fn the_vectors_name_this_scheme() {
    let d = vectors();
    assert_eq!(d["scheme_id"].as_u64(), Some(u64::from(SCHEME_ID)));
    assert_eq!(SCHEME_ID, 0x0018);
    assert_eq!(
        xone_primitives::pq_scheme::scheme(SCHEME_ID).map(|s| (s.public_key, s.signature)),
        Some((PUBLIC_KEY_LEN, SIGNATURE_LEN))
    );
}

/// Seed to key, and every signature byte for byte, from the xOne signer.
#[test]
fn the_signer_reproduces_the_upstream_vectors_byte_for_byte() {
    let d = vectors();
    let seed: [u8; 32] = h(&d["seed"]).try_into().unwrap();
    let (first, last) = (
        u32::try_from(d["first_leaf"].as_u64().unwrap()).unwrap(),
        u32::try_from(d["last_leaf"].as_u64().unwrap()).unwrap(),
    );
    let mut k = SigningKey::from_seed(seed, first, last).unwrap();
    let pk = k.public_key();
    assert_eq!(pk, h(&d["public_key"]));
    for r in rows(&d, "kat").iter().chain(rows(&d, "consensus")) {
        let leaf = u32::try_from(r["leaf"].as_u64().unwrap()).unwrap();
        let msg: [u8; 32] = h(&r["message"]).try_into().unwrap();
        let sig = k.sign(leaf, &msg).unwrap();
        assert_eq!(sig, h(&r["signature"]), "leaf {leaf}");
        assert_eq!(signature_leaf(&sig), Some(leaf));
        assert!(verify(&pk, &msg, &sig), "leaf {leaf}");
    }
}

#[test]
fn the_verifier_accepts_the_valid_rows_and_refuses_the_negative_ones() {
    let d = vectors();
    let pk = h(&d["public_key"]);
    let mut n = 0;
    for r in rows(&d, "kat")
        .iter()
        .chain(rows(&d, "consensus"))
        .chain(rows(&d, "negative"))
    {
        let (msg, sig) = (h(&r["message"]), h(&r["signature"]));
        assert_eq!(
            verify(&pk, &msg, &sig),
            r["valid"].as_bool().unwrap(),
            "{r}"
        );
        // the Poseidon1 scheme 0x0017 accepts none of them
        assert!(!xone_evm::pq_leansig::verify(&pk, &msg, &sig), "{r}");
        n += 1;
    }
    assert_eq!(n, 5 + 8 + 3);
    let sig = h(&rows(&d, "kat")[1]["signature"]);
    let msg = h(&rows(&d, "kat")[1]["message"]);
    assert!(!verify(&pk[..51], &msg, &sig));
    assert!(!verify(&pk, &msg[..31], &sig));
    assert!(!verify(&pk, &msg, &sig[..SIGNATURE_LEN - 1]));
    let mut big_pk = pk.clone();
    big_pk[..4].copy_from_slice(&0x7f00_0001u32.to_le_bytes()); // the KoalaBear prime: not canonical
    assert!(!verify(&big_pk, &msg, &sig));
}

/// The consensus rows: the paper leaf, the chain-bound message, and `verify_consensus`.
#[test]
fn consensus_rows_follow_the_paper_leaf_rule() {
    let d = vectors();
    let pk = h(&d["public_key"]);
    for r in rows(&d, "consensus") {
        let (chain_id, round, act) = (
            r["chain_id"].as_u64().unwrap(),
            r["round"].as_u64().unwrap(),
            r["activation_round"].as_u64().unwrap(),
        );
        let t = u8::try_from(r["msg_type"].as_u64().unwrap()).unwrap();
        let hash: [u8; 32] = h(&r["hash"]).try_into().unwrap();
        let sig = h(&r["signature"]);
        assert_eq!(
            consensus_leaf(round, act, t).map(u64::from),
            r["leaf"].as_u64()
        );
        assert_eq!(
            consensus_message(chain_id, t, &hash).to_vec(),
            h(&r["message"])
        );
        assert!(verify_consensus(
            &pk,
            chain_id,
            (round, act),
            t,
            &hash,
            &sig
        ));
        assert!(!verify_consensus(
            &pk,
            chain_id + 1,
            (round, act),
            t,
            &hash,
            &sig
        ));
        assert!(!verify_consensus(
            &pk,
            chain_id,
            (round + 1, act),
            t,
            &hash,
            &sig
        ));
    }
    for r in rows(&d, "leaf_rule_rows") {
        let t = u8::try_from(r["msg_type"].as_u64().unwrap()).unwrap();
        let got = consensus_leaf(
            r["round"].as_u64().unwrap(),
            r["activation_round"].as_u64().unwrap(),
            t,
        );
        assert_eq!(got.map(u64::from), r["leaf"].as_u64(), "{r}");
    }
}

/// The encrypted key cache of `0x0018` reloads the same key and is not a `0x0017` cache.
#[test]
fn the_cached_key_reloads_and_is_separate_from_0x0017() {
    let dir = std::env::temp_dir().join(format!("xone-leansig-p2-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("k.tree");
    let seed = [0x31; 32];
    let a = SigningKey::open_cached(seed, 0, 10, &path, None).unwrap();
    assert!(a.is_cached() && path.exists());
    let raw = std::fs::read(&path).unwrap();
    assert!(raw.starts_with(xone_evm::pq_leansig_p2::CACHE_LABEL));
    let mut b = SigningKey::open_cached(seed, 0, 10, &path, Some(&a.public_key())).unwrap();
    assert_eq!(b.public_key(), a.public_key());
    let sig = b.sign(5, &[7; 32]).unwrap();
    assert!(verify(&a.public_key(), &[7; 32], &sig));
    // a 0x0017 key of the same seed cannot read the file: it builds its own key
    let c = xone_evm::pq_leansig::SigningKey::open_cached(seed, 0, 10, &path, None).unwrap();
    assert_ne!(c.public_key(), a.public_key());
    std::fs::remove_dir_all(&dir).unwrap();
}

fn encode_0101(scheme_id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    let word = |v: usize| alloy_primitives::U256::from(v).to_be_bytes::<32>();
    let padded = |n: usize| 32 + n.div_ceil(32) * 32;
    let (off_pk, off_msg) = (128, 128 + padded(pk.len()));
    let off_sig = off_msg + padded(msg.len());
    let mut out = [
        word(usize::from(scheme_id)),
        word(off_pk),
        word(off_msg),
        word(off_sig),
    ]
    .concat();
    for b in [pk, msg, sig] {
        out.extend_from_slice(&word(b.len()));
        out.extend_from_slice(b);
        out.resize(out.len() + (32 - b.len() % 32) % 32, 0);
    }
    out
}

/// `0x0101` takes `0x0018` only from `pqLeanSigP2Block`: before it (with the `0x0017` row
/// active) and on a chain without it the signature is a flat 5,000-gas reject; from it the
/// signature verifies at the placeholder gas plus one word, and a tampered one returns 0.
#[test]
fn precompile_0101_accepts_0x0018_only_from_its_row() {
    use xone_chainspec::{ForkBlock, Network};
    use xone_evm::precompiles::{row, Outcome};
    use xone_evm::spec::rules;
    const ROW: u64 = 120_000;
    let mut a = [0u8; 20];
    a[18] = 0x01;
    a[19] = 0x01;
    let pq_verify = alloy_primitives::Address::from(a);
    let d = vectors();
    let pk = h(&d["public_key"]);
    let r = &rows(&d, "kat")[1];
    let (msg, sig) = (h(&r["message"]), h(&r["signature"]));
    let good = encode_0101(SCHEME_ID, &pk, &msg, &sig);
    let mut tampered = sig.clone();
    tampered[100] ^= 1;
    let bad = encode_0101(SCHEME_ID, &pk, &msg, &tampered);

    let live = Network::Qnet.spec();
    assert_eq!(live.pq_leansig_v06_block, ForkBlock::At(107_100));
    assert_eq!(live.pq_leansig_p2_block, ForkBlock::Never);
    let mut spec = live.clone();
    spec.pq_leansig_p2_block = ForkBlock::At(ROW);
    let call = |s: &xone_chainspec::ChainSpec, n: u64, input: &[u8]| {
        row(s, &rules(s, n).unwrap(), n).call(&pq_verify, input, 10_000_000)
    };
    let reject = |o: Option<Outcome>| matches!(o, Some(Outcome::Success(5_000, ref out)) if out.as_ref() == [0; 32]);
    assert!(reject(call(&spec, ROW - 1, &good)));
    assert!(reject(call(&live, ROW, &good)));
    let accept = call(&spec, ROW, &good);
    assert!(
        matches!(accept, Some(Outcome::Success(50_006, ref out)) if out[31] == 1 && out[..31] == [0; 31]),
        "{accept:?}"
    );
    let refused = call(&spec, ROW + 1, &bad);
    assert!(
        matches!(refused, Some(Outcome::Success(50_006, ref out)) if out.as_ref() == [0; 32]),
        "{refused:?}"
    );
    // 0x0017 still verifies on the same row, under its own id only
    let as_0017 = encode_0101(0x0017, &pk, &msg, &sig);
    let o = call(&spec, ROW, &as_0017);
    assert!(
        matches!(o, Some(Outcome::Success(50_006, ref out)) if out.as_ref() == [0; 32]),
        "{o:?}"
    );
}
