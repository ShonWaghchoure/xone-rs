//! Known-answer vectors for xOne scheme 0x0017: leanSig `SIGAbortingTargetSumLifetime32Dim46Base8`
//! at `c08a3bae`, Poseidon1 over KoalaBear. One key from a fixed seed, active over leaves
//! `0..2^17` (leanSig rounds the range to whole bottom trees), signed at the listed leaves.
//! `vectors`: the message of each leaf is `keccak256("xone/leansig-0017/kat" || leaf_be4)`.
//! `consensus`: the v0.6 consensus message `keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 ||
//! msg_type || hash)` with `hash = keccak256("xone/leansig-0017/block")`, signed at the v0.6 leaf
//! `1 + 4 x (round - activation_round) + msg_type` (activation round 1000; rounds 1000 and 1001).
//! Output is JSON on stdout: the 52-byte SSZ public key, and per row the 2,536-byte SSZ signature.
use leansig::serialization::Serializable;
use leansig::signature::generalized_xmss::instantiations_aborting::lifetime_2_to_the_32::SIGAbortingTargetSumLifetime32Dim46Base8 as S;
use leansig::signature::{SignatureScheme, SignatureSchemeSecretKey};
use rand::{rngs::StdRng, SeedableRng};
use sha3::{Digest, Keccak256};

const SEED: u64 = 0x0017;
const LEAVES: [u32; 6] = [0, 7, 8, 65_535, 65_536, 100_000];
const ACTIVATION_ROUND: u64 = 1_000;
const CONSENSUS: [(u64, u64, u8); 6] = [
    (5051, 1_000, 0),
    (5051, 1_000, 1),
    (5051, 1_000, 2),
    (5150, 1_001, 0),
    (5150, 1_001, 1),
    (5150, 1_001, 2),
];

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn main() {
    let mut rng = StdRng::seed_from_u64(SEED);
    let (pk, mut sk) = S::key_gen(&mut rng, 0, 1 << 17);
    let mut sign = |leaf: u32, msg: [u8; 32]| {
        while !sk.get_prepared_interval().contains(&u64::from(leaf)) {
            sk.advance_preparation();
        }
        let sig = S::sign(&sk, leaf, &msg).expect("sign");
        assert!(S::verify(&pk, leaf, &msg, &sig));
        hex::encode(sig.to_bytes())
    };
    let mut cons = Vec::new();
    let block = keccak(&[b"xone/leansig-0017/block"]);
    for (chain_id, round, t) in CONSENSUS {
        let leaf = u32::try_from(1 + 4 * (round - ACTIVATION_ROUND) + u64::from(t)).unwrap();
        let msg = keccak(&[b"XDPoS-PQ-consensus/v1", &chain_id.to_be_bytes(), &[t], &block]);
        cons.push(format!(
            "    {{\"chain_id\": {chain_id}, \"round\": {round}, \"activation_round\": {ACTIVATION_ROUND}, \"msg_type\": {t}, \"hash\": \"{}\", \"leaf\": {leaf}, \"message\": \"{}\", \"signature\": \"{}\"}}",
            hex::encode(block),
            hex::encode(msg),
            sign(leaf, msg)
        ));
    }
    let mut rows = Vec::new();
    for leaf in LEAVES {
        let msg = keccak(&[b"xone/leansig-0017/kat", &leaf.to_be_bytes()]);
        rows.push(format!(
            "    {{\"leaf\": {leaf}, \"message\": \"{}\", \"signature\": \"{}\"}}",
            hex::encode(msg),
            sign(leaf, msg)
        ));
    }
    println!("{{");
    println!("  \"source\": \"leanSig c08a3bae74b0d85379cab72dcbefa4091546ecbb SIGAbortingTargetSumLifetime32Dim46Base8, StdRng::seed_from_u64({SEED}), key_gen(0, 2^17)\",");
    println!("  \"public_key\": \"{}\",", hex::encode(pk.to_bytes()));
    println!("  \"vectors\": [\n{}\n  ],", rows.join(",\n"));
    println!("  \"consensus\": [\n{}\n  ]", cons.join(",\n"));
    println!("}}");
}
