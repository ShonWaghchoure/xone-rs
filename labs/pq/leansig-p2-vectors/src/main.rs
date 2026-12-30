//! Known-answer vectors for xOne scheme 0x0018: the WP v0.6 consensus signature as written. It is the
//! `lifetime_2_to_the_32` instance of leanSig `a7bf5a31` (base 8, dimension 46, target sum 200, z 8, Q 127)
//! built at leanSig `f4773484`, the last commit over Poseidon2 (KoalaBear, Plonky3 `d421e32`).
//!
//! Key: `ChaCha20Rng::from_seed(SEED)` (rand_chacha 0.9), `key_gen(rng, FIRST, LAST - FIRST + 1)`, the
//! same call as `xone_evm::pq_leansig_p2::SigningKey::from_seed`. leanSig widens the range to whole
//! bottom trees of 2^16 leaves, at least two.
//! `kat`: raw leaves; the message of a leaf is `keccak256("xone/leansig-0018/kat" || leaf_be4)`.
//! `consensus`: message `keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 || msg_type || hash)`,
//! `hash = keccak256("xone/leansig-0018/block")`, at the paper leaf
//! `(round - activation_round) * 3 + msg_type` (seal 0, vote 1, timeout 2). Leaf 0 is the proof of
//! possession, so the seal of the activation round has no leaf.
//! `negative`: tampered forms that every verifier refuses. Output: JSON on stdout.
use leansig::serialization::Serializable;
use leansig::signature::generalized_xmss::{
    GeneralizedXMSSPublicKey, GeneralizedXMSSSignature, GeneralizedXMSSSignatureScheme,
};
use leansig::inc_encoding::target_sum::TargetSumEncoding;
use leansig::symmetric::{
    message_hash::aborting::AbortingHypercubeMessageHash, prf::shake_to_field::ShakePRFtoF,
    tweak_hash::poseidon::PoseidonTweakHash,
};
use leansig::signature::{SignatureScheme, SignatureSchemeSecretKey};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Keccak256};

// leanSig a7bf5a31 instantiations_aborting::lifetime_2_to_the_32, verbatim.
type MH = AbortingHypercubeMessageHash<5, 7, 8, 46, 8, 8, 127, 2, 9>;
type TH = PoseidonTweakHash<5, 8, 2, 9, 46>;
type PRF = ShakePRFtoF<8, 7>;
type IE = TargetSumEncoding<MH, 200>;
type S = GeneralizedXMSSSignatureScheme<PRF, IE, TH, 32>;
type Pk = GeneralizedXMSSPublicKey<TH>;
type Sig = GeneralizedXMSSSignature<IE, TH>;

const SEED: [u8; 32] = [0x18; 32];
const FIRST: u32 = 0;
const LAST: u32 = 4_000;
const KAT_LEAVES: [u32; 5] = [0, 2_000, 4_000, 65_535, 65_536];
const ACTIVATION_ROUND: u64 = 1_000;
const CONSENSUS: [(u64, u64, u8); 8] = [
    (5051, 1_000, 1),
    (5051, 1_000, 2),
    (5051, 1_001, 0),
    (5051, 1_001, 1),
    (5051, 1_001, 2),
    (5150, 1_002, 0),
    (5150, 1_002, 1),
    (5150, 1_333, 2),
];
/// (round, activation_round, msg_type) of the leaf-rule table; `null` = no leaf.
const LEAF_RULE: [(u64, u64, u64); 12] = [
    (1_000, 1_000, 0),
    (1_000, 1_000, 1),
    (1_000, 1_000, 2),
    (1_001, 1_000, 0),
    (1_001, 1_000, 2),
    (1_000, 1_000, 3),
    (999, 1_000, 1),
    (0, 0, 1),
    (1_431_655_765, 0, 0),
    (1_431_655_765, 0, 1),
    (1_431_655_765, 0, 2),
    (1_431_655_766, 0, 0),
];

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn paper_leaf(round: u64, act: u64, t: u64) -> Option<u32> {
    if t > 2 {
        return None;
    }
    let leaf = round.checked_sub(act)?.checked_mul(3)?.checked_add(t)?;
    u32::try_from(leaf).ok().filter(|&l| l != 0)
}

fn wire(leaf: u32, ssz: &[u8]) -> Vec<u8> {
    [&leaf.to_le_bytes()[..], ssz].concat()
}

fn verify_wire(pk: &Pk, msg: &[u8; 32], w: &[u8]) -> bool {
    let leaf = u32::from_le_bytes(w[..4].try_into().unwrap());
    Sig::from_bytes(&w[4..]).is_ok_and(|s| S::verify(pk, leaf, msg, &s))
}

fn main() {
    let (pk, mut sk) = S::key_gen(
        &mut ChaCha20Rng::from_seed(SEED),
        FIRST as usize,
        (LAST - FIRST + 1) as usize,
    );
    assert_eq!(pk.to_bytes().len(), 52);
    let mut sign = |leaf: u32, msg: [u8; 32]| {
        while !sk.get_prepared_interval().contains(&u64::from(leaf)) {
            sk.advance_preparation();
        }
        let sig = S::sign(&sk, leaf, &msg).expect("sign");
        assert!(S::verify(&pk, leaf, &msg, &sig));
        let w = wire(leaf, &sig.to_bytes());
        assert_eq!(w.len(), 2_540);
        w
    };
    let mut kat = Vec::new();
    let mut first_sig = None;
    for leaf in KAT_LEAVES {
        let msg = keccak(&[b"xone/leansig-0018/kat", &leaf.to_be_bytes()]);
        let w = sign(leaf, msg);
        first_sig.get_or_insert_with(|| (msg, w.clone()));
        kat.push(format!(
            "    {{\"leaf\": {leaf}, \"message\": \"0x{}\", \"signature\": \"0x{}\", \"valid\": true}}",
            hex::encode(msg),
            hex::encode(&w)
        ));
    }
    let block = keccak(&[b"xone/leansig-0018/block"]);
    let mut cons = Vec::new();
    for (chain_id, round, t) in CONSENSUS {
        let leaf = paper_leaf(round, ACTIVATION_ROUND, u64::from(t)).expect("leaf");
        let msg = keccak(&[b"XDPoS-PQ-consensus/v1", &chain_id.to_be_bytes(), &[t], &block]);
        cons.push(format!(
            "    {{\"chain_id\": {chain_id}, \"round\": {round}, \"activation_round\": {ACTIVATION_ROUND}, \"msg_type\": {t}, \"hash\": \"0x{}\", \"leaf\": {leaf}, \"message\": \"0x{}\", \"signature\": \"0x{}\", \"valid\": true}}",
            hex::encode(block),
            hex::encode(msg),
            hex::encode(sign(leaf, msg))
        ));
    }
    // negative forms of the first KAT row (leaf 0)
    let (msg, w) = first_sig.unwrap();
    let mut flip_sig = w.clone();
    flip_sig[100] ^= 1;
    let mut wrong_leaf = w.clone();
    wrong_leaf[0] = 1;
    let mut flip_msg = msg;
    flip_msg[0] ^= 1;
    let mut neg = Vec::new();
    for (name, m, s) in [
        ("signature byte 100 flipped", msg, &flip_sig),
        ("leaf prefix 0 -> 1", msg, &wrong_leaf),
        ("message byte 0 flipped", flip_msg, &w),
    ] {
        assert!(!verify_wire(&pk, &m, s), "{name}");
        neg.push(format!(
            "    {{\"case\": \"{name}\", \"message\": \"0x{}\", \"signature\": \"0x{}\", \"valid\": false}}",
            hex::encode(m),
            hex::encode(s)
        ));
    }
    let rule: Vec<String> = LEAF_RULE
        .iter()
        .map(|&(r, a, t)| {
            let l = paper_leaf(r, a, t).map_or("null".into(), |l| l.to_string());
            format!("    {{\"round\": {r}, \"activation_round\": {a}, \"msg_type\": {t}, \"leaf\": {l}}}")
        })
        .collect();
    println!("{{");
    println!("  \"scheme_id\": 24,");
    println!("  \"name\": \"leanSig-Poseidon2-KoalaBear-B8D46\",");
    println!("  \"source\": \"leanSig f47734844ed1a125d2eb22e693132701893ab400 (Poseidon2, Plonky3 d421e32) with the lifetime_2_to_the_32 instance of leanSig a7bf5a314d73cd45c911d16231beb749f8415be6: GeneralizedXMSSSignatureScheme<ShakePRFtoF<8,7>, TargetSumEncoding<AbortingHypercubeMessageHash<5,7,8,46,8,8,127,2,9>,200>, PoseidonTweakHash<5,8,2,9,46>, 32>\",");
    println!("  \"keygen\": \"key_gen(ChaCha20Rng::from_seed(seed) [rand_chacha 0.9], first_leaf, last_leaf - first_leaf + 1)\",");
    println!("  \"wire\": \"public key: 52-byte SSZ; signature: leaf (u32 little endian) || 2,536-byte SSZ; message: 32 bytes\",");
    println!("  \"leaf_rule\": \"leaf = (round - activation_round) * 3 + msg_type; msg_type seal 0, vote 1, timeout 2; leaf 0 is the proof of possession, never a consensus leaf\",");
    println!("  \"seed\": \"0x{}\",", hex::encode(SEED));
    println!("  \"first_leaf\": {FIRST},");
    println!("  \"last_leaf\": {LAST},");
    println!("  \"public_key\": \"0x{}\",", hex::encode(pk.to_bytes()));
    println!("  \"kat\": [\n{}\n  ],", kat.join(",\n"));
    println!("  \"consensus\": [\n{}\n  ],", cons.join(",\n"));
    println!("  \"negative\": [\n{}\n  ],", neg.join(",\n"));
    println!("  \"leaf_rule_rows\": [\n{}\n  ]", rule.join(",\n"));
    println!("}}");
}
