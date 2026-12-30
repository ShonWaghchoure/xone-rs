//! Scheme `0x0017` (leanSig `c08a3bae`, `SIGAbortingTargetSumLifetime32Dim46Base8`) against
//! known-answer vectors made by upstream leanSig (`labs/pq/leansig-vectors`, the same pin) and
//! verified by a second implementation, leanSpec `657c740f` `PROD_CONFIG`
//! (`labs/pq/leansig-vectors/leanspec_check.py`). The upstream signatures verify through the xOne
//! wire; every tampered form is refused.
#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report

use xone_evm::pq_leansig::{
    consensus_message, signature_leaf, verify, verify_consensus, PUBLIC_KEY_LEN, SIGNATURE_LEN,
    SSZ_SIGNATURE_LEN,
};

struct Row {
    leaf: u32,
    msg: Vec<u8>,
    ssz: Vec<u8>,
}

fn h(v: &serde_json::Value) -> Vec<u8> {
    alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

fn load() -> (Vec<u8>, Vec<Row>, serde_json::Value) {
    let d: serde_json::Value =
        serde_json::from_str(include_str!("vectors/leansig_0017.json")).unwrap();
    let rows = d["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(d["consensus"].as_array().unwrap())
        .map(|v| Row {
            leaf: u32::try_from(v["leaf"].as_u64().unwrap()).unwrap(),
            msg: h(&v["message"]),
            ssz: h(&v["signature"]),
        })
        .collect();
    (h(&d["public_key"]), rows, d)
}

fn wire(leaf: u32, ssz: &[u8]) -> Vec<u8> {
    [&leaf.to_le_bytes()[..], ssz].concat()
}

#[test]
fn upstream_signatures_verify_on_the_xone_wire() {
    let (pk, rows, _) = load();
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);
    assert_eq!(rows.len(), 12);
    for r in &rows {
        assert_eq!(r.ssz.len(), SSZ_SIGNATURE_LEN);
        let sig = wire(r.leaf, &r.ssz);
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert_eq!(signature_leaf(&sig), Some(r.leaf));
        assert!(verify(&pk, &r.msg, &sig), "leaf {}", r.leaf);
    }
}

#[test]
fn tampered_signatures_keys_and_messages_are_refused() {
    let (pk, rows, _) = load();
    let r = &rows[1];
    let good = wire(r.leaf, &r.ssz);
    // a flipped bit in the leaf, the co-path, the randomness and the chain ends
    for at in [
        0,
        4 + 40,
        4 + 1_000,
        4 + 1_040,
        4 + 1_060,
        4 + 1_100,
        SIGNATURE_LEN - 1,
    ] {
        let mut s = good.clone();
        s[at] ^= 1;
        assert!(!verify(&pk, &r.msg, &s), "byte {at}");
    }
    // another leaf's signature under this leaf, and this signature under another leaf
    assert!(!verify(&pk, &r.msg, &wire(r.leaf + 1, &r.ssz)));
    assert!(!verify(&pk, &rows[2].msg, &good));
    // wrong key, message or lengths
    let mut bad_pk = pk.clone();
    bad_pk[0] ^= 1;
    assert!(!verify(&bad_pk, &r.msg, &good));
    let mut bad_msg = r.msg.clone();
    bad_msg[31] ^= 1;
    assert!(!verify(&pk, &bad_msg, &good));
    assert!(!verify(&pk[..51], &r.msg, &good));
    assert!(!verify(&pk, &r.msg[..31], &good));
    assert!(!verify(&pk, &[r.msg.clone(), vec![0]].concat(), &good));
    assert!(!verify(&pk, &r.msg, &good[..SIGNATURE_LEN - 1]));
    assert!(!verify(&pk, &r.msg, &[good.clone(), vec![0]].concat()));
    assert!(
        !verify(&pk, &r.msg, &r.ssz),
        "the SSZ signature without the leaf prefix"
    );
    // an SSZ offset that moves a node between the co-path and the chain ends
    for at in [0usize, 32, 36] {
        let mut s = good.clone();
        s[4 + at] = s[4 + at].wrapping_add(32);
        assert!(!verify(&pk, &r.msg, &s), "offset {at}");
    }
    // a non-canonical field element (the KoalaBear prime itself) in the key and the signature
    let p = 0x7f00_0001u32.to_le_bytes();
    let mut s = good.clone();
    s[4 + 40..4 + 44].copy_from_slice(&p);
    assert!(!verify(&pk, &r.msg, &s));
    let mut k = pk.clone();
    k[..4].copy_from_slice(&p);
    assert!(!verify(&k, &r.msg, &good));
}

#[test]
fn consensus_vectors_verify_only_at_their_v06_leaf() {
    let (pk, _, d) = load();
    for c in d["consensus"].as_array().unwrap() {
        let n = |k: &str| c[k].as_u64().unwrap();
        let (chain, round, act) = (n("chain_id"), n("round"), n("activation_round"));
        let t = u8::try_from(n("msg_type")).unwrap();
        let hash: [u8; 32] = h(&c["hash"]).try_into().unwrap();
        assert_eq!(
            consensus_message(chain, t, &hash).to_vec(),
            h(&c["message"])
        );
        let sig = wire(u32::try_from(n("leaf")).unwrap(), &h(&c["signature"]));
        assert!(verify_consensus(&pk, chain, (round, act), t, &hash, &sig));
        // another chain, round, type, activation or hash
        assert!(!verify_consensus(
            &pk,
            chain + 1,
            (round, act),
            t,
            &hash,
            &sig
        ));
        assert!(!verify_consensus(
            &pk,
            chain,
            (round + 1, act),
            t,
            &hash,
            &sig
        ));
        assert!(!verify_consensus(
            &pk,
            chain,
            (round, act),
            (t + 1) % 3,
            &hash,
            &sig
        ));
        assert!(!verify_consensus(
            &pk,
            chain,
            (round, act + 1),
            t,
            &hash,
            &sig
        ));
        let mut other = hash;
        other[0] ^= 1;
        assert!(!verify_consensus(&pk, chain, (round, act), t, &other, &sig));
    }
}

/// Verify time against ECRECOVER on the same host, for the `0x0101` base gas
/// (`3,000 x t_verify / t_ecrecover`, floored at 5,000). Run by hand:
/// `cargo test --release -p xone-evm --features pq-devnet --test pq_leansig_0017 -- --ignored --nocapture`.
#[test]
#[ignore = "timing, run by hand"]
fn verify_timing() {
    use secp256k1::{ecdsa::RecoverableSignature, Message, SecretKey};
    let (pk, rows, _) = load();
    let sigs: Vec<_> = rows
        .iter()
        .map(|r| (r.msg.clone(), wire(r.leaf, &r.ssz)))
        .collect();
    let n = 2_000;
    let t = std::time::Instant::now();
    for i in 0..n {
        let (m, s) = &sigs[i % sigs.len()];
        assert!(verify(&pk, m, s));
    }
    let leansig = t.elapsed().as_secs_f64() / f64::from(u32::try_from(n).unwrap());
    let sk = SecretKey::from_secret_bytes([7; 32]).unwrap();
    let msg = Message::from_digest([9; 32]);
    let rs = RecoverableSignature::sign_ecdsa_recoverable(msg, &sk);
    let t = std::time::Instant::now();
    for _ in 0..n {
        std::hint::black_box(rs.recover_ecdsa(msg).unwrap());
    }
    let ec = t.elapsed().as_secs_f64() / f64::from(u32::try_from(n).unwrap());
    println!(
        "leanSig 0x0017 verify {:.1} us, ECRECOVER {:.1} us, ratio gas {:.0}",
        leansig * 1e6,
        ec * 1e6,
        3_000.0 * leansig / ec
    );
}

/// The signer: a key rebuilt from a stored seed and leaf range signs a proof of possession at
/// leaf 0 and a v0.6 consensus vote at its leaf, and both verify; the same seed gives the same key,
/// and a leaf outside the range is refused.
#[test]
fn a_key_from_a_stored_seed_signs_what_the_verifier_accepts() {
    use xone_evm::pq_leansig::{consensus_leaf, SigningKey};
    let seed = [0x17; 32];
    let mut k = SigningKey::from_seed(seed, 0, 1_000).unwrap();
    let pk = k.public_key();
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);
    let pop = k.sign(0, &[0xab; 32]).unwrap();
    assert!(verify(&pk, &[0xab; 32], &pop));
    let hash = [0x42; 32];
    let leaf = consensus_leaf(7, 5, 1).unwrap();
    let vote = k.sign(leaf, &consensus_message(5051, 1, &hash)).unwrap();
    assert!(verify_consensus(&pk, 5051, (7, 5), 1, &hash, &vote));
    assert!(!verify_consensus(&pk, 5150, (7, 5), 1, &hash, &vote));
    // leanSig widens 0..=1000 to two bottom trees: 0..2^17
    assert!(k.sign(1 << 17, &[0; 32]).is_none());
    assert!(k.sign((1 << 16) + 1, &[1; 32]).is_some());
    assert!(SigningKey::from_seed(seed, 5, 4).is_none());
    assert_eq!(
        SigningKey::from_seed(seed, 0, 1_000).unwrap().public_key(),
        pk
    );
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

/// QNet sets `pqLeanSigV06Block` to 107,100. This test replaces it with an absent row
/// and a synthetic fork. Before activation, `0x0101` rejects `0x0017` for 5,000 gas.
/// From activation, both the valid and tampered cases pay the base plus one message word.
/// The revm and evm2 rows register the same `PQ_VERIFY`.
#[test]
fn precompile_0101_accepts_0x0017_only_from_the_leansig_row() {
    use xone_chainspec::{ForkBlock, Network};
    use xone_evm::precompiles::{row, Outcome};
    use xone_evm::spec::rules;
    const ROW: u64 = 60_000;
    let mut a = [0u8; 20];
    a[18] = 0x01;
    a[19] = 0x01;
    let pq_verify = alloy_primitives::Address::from(a);
    let (pk, rows, _) = load();
    let r = &rows[0];
    let good = encode_0101(0x0017, &pk, &r.msg, &wire(r.leaf, &r.ssz));
    let mut tampered_sig = wire(r.leaf, &r.ssz);
    tampered_sig[100] ^= 1;
    let bad = encode_0101(0x0017, &pk, &r.msg, &tampered_sig);

    let mut live = Network::Qnet.spec();
    assert_eq!(live.pq_leansig_v06_block, ForkBlock::At(107_100));
    // a chain without the row: 0x0017 stays refused whatever the height
    live.pq_leansig_v06_block = ForkBlock::Never;
    let mut spec = live.clone();
    spec.pq_leansig_v06_block = ForkBlock::At(ROW);
    let call = |s: &xone_chainspec::ChainSpec, n: u64, input: &[u8]| {
        row(s, &rules(s, n).unwrap(), n).call(&pq_verify, input, 10_000_000)
    };
    let reject = |o: Option<Outcome>| matches!(o, Some(Outcome::Success(5_000, ref out)) if out.as_ref() == [0; 32]);
    assert!(reject(call(&spec, ROW - 1, &good)));
    assert!(reject(call(&live, ROW, &good)));
    assert!(reject(call(&live, 10 * ROW, &good)));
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
}
