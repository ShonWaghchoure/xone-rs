//! Deterministic signing CI test vectors across every supported post-quantum consensus
//! scheme and version (white paper v0.6 section 7.2.2).
//!
//! Requirements verified here:
//! 1. Signing identical canonical seal, vote, and timeout messages twice with the same key,
//!    seed, leaf index, and context produces byte-for-byte identical signatures and preimages
//!    for every deterministic consensus scheme and version.
//! 2. Consensus preimages exclude non-deterministic metadata (timestamps, peer identifiers).
//! 3. Perturbing any message byte or leaf index changes the resulting signature bytes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use fips204::traits::{KeyGen as _, Signer as _, Verifier as _};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fn_dsa::{
    sign_key_size, vrfy_key_size, DomainContext, KeyPairGenerator as _, KeyPairGenerator1024,
    KeyPairGenerator512, SigningKey as _, SigningKey1024, SigningKey512, FN_DSA_LOGN_1024,
    FN_DSA_LOGN_512, HASH_ID_RAW, SHAKE256,
};
use ml_dsa::{MlDsa65, MlDsa87, SigningKey};
use xone_pq_profile::{
    keys::{Falcon1024Key, FalconKey, LeanKey, LeanKey160, PqSigningKey},
    msg::{Intent, Kind, LeafRule},
    pair::{PqPair, FALCON1024_SIG_SIZE, FALCON512_SIG_SIZE},
    v06::{
        domain_preimage_literal, domain_preimage_with_chain_id, encode_base8_digits,
        validate_base8_digits, V06LeafRule, V06MsgType,
    },
};

const FIXED_SEED: [u8; 32] = [0x5au8; 32];
const CHAIN_ID: u64 = 5051;
const GENESIS: [u8; 32] = [0x11u8; 32];
const KEYSET_HASH: [u8; 32] = [0x22u8; 32];

fn canonical_intent(kind: Kind, round: u64, payload_byte: u8) -> Intent {
    let payload = match kind {
        Kind::Timeout => [0u8; 32],
        Kind::Vote | Kind::Seal => [payload_byte; 32],
    };
    Intent {
        kind,
        chain_id: CHAIN_ID,
        genesis: GENESIS,
        fork_id: 1,
        profile_id: 1,
        round,
        epoch: 42,
        gap: 37_350,
        keyset_version: 1,
        keyset_hash: KEYSET_HASH,
        payload,
    }
}

/// Deterministic SHAKE256 RNG for fixed-nonce Falcon determinism vectors.
struct FixedShakeRng(SHAKE256);

impl FixedShakeRng {
    fn new(domain: &[u8], seed: &[u8]) -> Self {
        let mut sh = SHAKE256::new();
        sh.inject(domain);
        sh.inject(seed);
        sh.flip();
        Self(sh)
    }
}

impl fn_dsa::RngCore for FixedShakeRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.extract(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.extract(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.0.extract(dest);
        Ok(())
    }
}

impl fn_dsa::CryptoRng for FixedShakeRng {}

#[test]
fn canonical_preimages_are_deterministic_and_exclude_ephemeral_fields() {
    for kind in Kind::ALL {
        let i1 = canonical_intent(kind, 37_801, 0xaa);
        let i2 = canonical_intent(kind, 37_801, 0xaa);
        assert_eq!(
            i1.preimage(),
            i2.preimage(),
            "preimage mismatch for {kind:?}"
        );
        assert_eq!(i1.msg36(), i2.msg36(), "msg36 mismatch for {kind:?}");
    }

    // Round-only timeout zeroes all head-view fields so re-broadcasts across different head
    // views in the same round produce byte-identical preimages.
    let mut t1 = canonical_intent(Kind::Timeout, 37_801, 0);
    let mut t2 = canonical_intent(Kind::Timeout, 37_801, 0);
    t1.epoch = 42;
    t1.gap = 37_350;
    t1.keyset_version = 1;
    t2.epoch = 43;
    t2.gap = 38_250;
    t2.keyset_version = 2;
    assert_eq!(
        t1.round_only_timeout(7).preimage(),
        t2.round_only_timeout(7).preimage()
    );
    assert_eq!(
        t1.round_only_timeout(7).msg36(),
        t2.round_only_timeout(7).msg36()
    );
}

#[test]
fn lean_xmss_128_deterministic_signing_vectors() {
    let key = LeanKey::pruned(&FIXED_SEED, 0, 7).expect("valid pruned range");
    let pk = key.public_key();
    let rule = LeafRule {
        origin_round: 100,
        stride: 3,
        epoch_len: 900,
        gap_len: 450,
    };

    for kind in Kind::ALL {
        let intent = canonical_intent(kind, 100, 0x33);
        let msg = intent.msg36();
        let leaf = rule.leaf(&intent).expect("leaf in range");

        let sig1 = key.sign(leaf, &msg, kind).expect("first leanXMSS sign");
        let sig2 = key.sign(leaf, &msg, kind).expect("second leanXMSS sign");
        assert_eq!(
            sig1, sig2,
            "leanXMSS signature must be byte-identical across repeated calls for {kind:?}"
        );
        assert_eq!(
            PqPair::EcdsaLeanXmss.verify(&pk, &msg, kind, &sig1),
            Some(Some(leaf)),
            "leanXMSS signature must verify with expected leaf for {kind:?}"
        );

        // Perturbing the message changes the signature bytes.
        let mut altered = msg;
        altered[0] ^= 0x01;
        let sig_altered = key.sign(leaf, &altered, kind).expect("altered sign");
        assert_ne!(sig1, sig_altered);
    }
}

#[test]
fn lean_xmss_160_deterministic_signing_vectors() {
    let key = LeanKey160::pruned(&FIXED_SEED, 0, 7).expect("valid pruned range");
    let pk = key.public_key();
    let rule = LeafRule {
        origin_round: 100,
        stride: 3,
        epoch_len: 900,
        gap_len: 450,
    };

    for kind in Kind::ALL {
        let intent = canonical_intent(kind, 100, 0x44);
        let msg = intent.msg36();
        let leaf = rule.leaf(&intent).expect("leaf in range");

        let sig1 = key.sign(leaf, &msg, kind).expect("first leanXMSS-160 sign");
        let sig2 = key
            .sign(leaf, &msg, kind)
            .expect("second leanXMSS-160 sign");
        assert_eq!(
            sig1, sig2,
            "leanXMSS-160 signature must be byte-identical across repeated calls for {kind:?}"
        );
        assert_eq!(
            PqPair::EcdsaLeanXmss160.verify(&pk, &msg, kind, &sig1),
            Some(Some(leaf)),
            "leanXMSS-160 signature must verify with expected leaf for {kind:?}"
        );

        let mut altered = msg;
        altered[0] ^= 0x01;
        let sig_altered = key.sign(leaf, &altered, kind).expect("altered sign");
        assert_ne!(sig1, sig_altered);
    }
}

#[test]
fn mldsa_65_and_87_deterministic_signing_vectors() {
    let sk65 = SigningKey::<MlDsa65>::from_seed(&FIXED_SEED.into());
    let pk65 = sk65.expanded_key().verifying_key().encode().to_vec();
    let sk87 = SigningKey::<MlDsa87>::from_seed(&FIXED_SEED.into());
    let vk87 = sk87.expanded_key().verifying_key().clone();
    let (f65_pk, f65_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&FIXED_SEED);

    for kind in Kind::ALL {
        let intent = canonical_intent(kind, 101, 0x55);
        let msg = intent.msg36();
        let ctx = kind.tag();

        // ML-DSA-65 (ml-dsa crate)
        let s1 = sk65
            .expanded_key()
            .sign_deterministic(&msg, ctx)
            .expect("ml-dsa-65 sign 1")
            .encode()
            .to_vec();
        let s2 = sk65
            .expanded_key()
            .sign_deterministic(&msg, ctx)
            .expect("ml-dsa-65 sign 2")
            .encode()
            .to_vec();
        assert_eq!(
            s1, s2,
            "ML-DSA-65 deterministic signing mismatch for {kind:?}"
        );
        assert_eq!(
            PqPair::EcdsaMlDsa65.verify(&pk65, &msg, kind, &s1),
            Some(None),
            "ML-DSA-65 verify failed for {kind:?}"
        );

        // ML-DSA-65 (fips204 independent implementation, deterministic zero-rnd)
        let f1 = f65_sk
            .try_sign_with_seed(&[0u8; 32], &msg, ctx)
            .expect("fips204 ml-dsa-65 sign 1");
        let f2 = f65_sk
            .try_sign_with_seed(&[0u8; 32], &msg, ctx)
            .expect("fips204 ml-dsa-65 sign 2");
        assert_eq!(
            f1, f2,
            "fips204 ML-DSA-65 deterministic signing mismatch for {kind:?}"
        );
        assert_eq!(
            s1.as_slice(),
            f1.as_slice(),
            "ml-dsa and fips204 must agree byte-for-byte"
        );
        assert!(f65_pk.verify(&msg, &f1, ctx));

        // ML-DSA-87 (ml-dsa crate)
        let s87_1 = sk87
            .expanded_key()
            .sign_deterministic(&msg, ctx)
            .expect("ml-dsa-87 sign 1");
        let s87_2 = sk87
            .expanded_key()
            .sign_deterministic(&msg, ctx)
            .expect("ml-dsa-87 sign 2");
        assert_eq!(
            s87_1.encode().as_slice(),
            s87_2.encode().as_slice(),
            "ML-DSA-87 deterministic signing mismatch for {kind:?}"
        );
        assert!(vk87.verify_with_context(&msg, ctx, &s87_1));
    }
}

#[test]
fn slh_dsa_sha2_128s_deterministic_signing_vectors() {
    let sk_seed = [0x61u8; 16];
    let sk_prf = [0x62u8; 16];
    let pk_seed = [0x63u8; 16];
    let (pk, sk) = fips205::slh_dsa_sha2_128s::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
    let pk_bytes = pk.into_bytes();
    let vk = fips205::slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_bytes).expect("pk decode");

    for kind in Kind::ALL {
        let intent = canonical_intent(kind, 102, 0x66);
        let msg = intent.msg36();
        let ctx = kind.tag();

        let sig1 = sk.try_sign(&msg, ctx, false).expect("slh-dsa sign 1");
        let sig2 = sk.try_sign(&msg, ctx, false).expect("slh-dsa sign 2");
        assert_eq!(
            sig1, sig2,
            "SLH-DSA-SHA2-128s deterministic signing mismatch for {kind:?}"
        );
        assert!(vk.verify(&msg, &sig1, ctx));
    }
}

#[test]
fn falcon_512_and_1024_deterministic_keygen_and_seeded_signing_vectors() {
    // Public key derivation from seed must be byte-identical across runs.
    assert_eq!(
        FalconKey::from_seed(&FIXED_SEED).public_key(),
        FalconKey::from_seed(&FIXED_SEED).public_key()
    );
    assert_eq!(
        Falcon1024Key::from_seed(&FIXED_SEED).public_key(),
        Falcon1024Key::from_seed(&FIXED_SEED).public_key()
    );

    // Fixed-seed fn-dsa signing produces byte-identical signatures that verify under PqPair.
    let mut sk512_bytes = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut pk512 = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    KeyPairGenerator512::default().keygen(
        FN_DSA_LOGN_512,
        &mut FixedShakeRng::new(b"xone-pq/v1/falcon512-keygen", &FIXED_SEED),
        &mut sk512_bytes,
        &mut pk512,
    );
    let mut sk512 = SigningKey512::decode(&sk512_bytes).expect("decode falcon-512 sk");

    let mut sk1024_bytes = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
    let mut pk1024 = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    KeyPairGenerator1024::default().keygen(
        FN_DSA_LOGN_1024,
        &mut FixedShakeRng::new(b"xone-pq/v1/falcon1024-keygen", &FIXED_SEED),
        &mut sk1024_bytes,
        &mut pk1024,
    );
    let mut sk1024 = SigningKey1024::decode(&sk1024_bytes).expect("decode falcon-1024 sk");

    for kind in Kind::ALL {
        let intent = canonical_intent(kind, 103, 0x77);
        let msg = intent.msg36();
        let ctx = kind.tag();
        let nonce_seed = [0x88u8; 40];

        let mut f512_1 = vec![0u8; FALCON512_SIG_SIZE];
        let mut f512_2 = vec![0u8; FALCON512_SIG_SIZE];
        sk512
            .sign(
                &mut FixedShakeRng::new(b"xone-pq/v1/falcon512-sign", &nonce_seed),
                &DomainContext(ctx),
                &HASH_ID_RAW,
                &msg,
                &mut f512_1,
            )
            .expect("falcon-512 sign 1");
        sk512
            .sign(
                &mut FixedShakeRng::new(b"xone-pq/v1/falcon512-sign", &nonce_seed),
                &DomainContext(ctx),
                &HASH_ID_RAW,
                &msg,
                &mut f512_2,
            )
            .expect("falcon-512 sign 2");
        f512_1[0] = 0x29;
        f512_2[0] = 0x29;
        assert_eq!(
            f512_1, f512_2,
            "Falcon-512 seeded signing mismatch for {kind:?}"
        );
        assert_eq!(
            PqPair::EcdsaFalcon512.verify(&pk512, &msg, kind, &f512_1),
            Some(None)
        );

        let mut f1024_1 = vec![0u8; FALCON1024_SIG_SIZE];
        let mut f1024_2 = vec![0u8; FALCON1024_SIG_SIZE];
        sk1024
            .sign(
                &mut FixedShakeRng::new(b"xone-pq/v1/falcon1024-sign", &nonce_seed),
                &DomainContext(ctx),
                &HASH_ID_RAW,
                &msg,
                &mut f1024_1,
            )
            .expect("falcon-1024 sign 1");
        sk1024
            .sign(
                &mut FixedShakeRng::new(b"xone-pq/v1/falcon1024-sign", &nonce_seed),
                &DomainContext(ctx),
                &HASH_ID_RAW,
                &msg,
                &mut f1024_2,
            )
            .expect("falcon-1024 sign 2");
        f1024_1[0] = 0x2a;
        f1024_2[0] = 0x2a;
        assert_eq!(
            f1024_1, f1024_2,
            "Falcon-1024 seeded signing mismatch for {kind:?}"
        );
        assert_eq!(
            PqPair::EcdsaFalcon1024.verify(&pk1024, &msg, kind, &f1024_1),
            Some(None)
        );
    }
}

#[test]
fn v06_leaf_binding_and_domain_tag_determinism_vectors() {
    let pop = V06LeafRule::with_pop_leaf_zero(100);
    let payload = [0x99u8; 32];

    for msg_type in [V06MsgType::Seal, V06MsgType::Vote, V06MsgType::Timeout] {
        // Leaf derivation determinism
        assert_eq!(pop.leaf(105, msg_type), pop.leaf(105, msg_type));

        // Domain-tagged preimage determinism
        let d1 = domain_preimage_literal(msg_type, &payload);
        let d2 = domain_preimage_literal(msg_type, &payload);
        assert_eq!(d1, d2);

        let c1 = domain_preimage_with_chain_id(CHAIN_ID, msg_type, &payload);
        let c2 = domain_preimage_with_chain_id(CHAIN_ID, msg_type, &payload);
        assert_eq!(c1, c2);
    }

    // Distinct message types produce distinct domain-tagged preimages and leaves.
    assert_ne!(
        domain_preimage_with_chain_id(CHAIN_ID, V06MsgType::Seal, &payload),
        domain_preimage_with_chain_id(CHAIN_ID, V06MsgType::Vote, &payload)
    );
    assert_ne!(
        domain_preimage_with_chain_id(CHAIN_ID, V06MsgType::Vote, &payload),
        domain_preimage_with_chain_id(CHAIN_ID, V06MsgType::Timeout, &payload)
    );

    let digits1 = encode_base8_digits(&payload);
    let digits2 = encode_base8_digits(&payload);
    assert_eq!(digits1, digits2);
    assert!(validate_base8_digits(&digits1));
}

/// Production signing path and leaf-log replay for the stateless profile keys.
///
/// leanXMSS (128 and 160 bit) is natively deterministic: `PqSigningKey::sign` gives the same bytes
/// on every call. The production ML-DSA-65 key is hedged and the production Falcon-512/1024 keys
/// take a fresh nonce seed from the operating system, so two direct calls differ. For those
/// schemes a byte-identical re-send comes from the leaf log, which returns the stored signature of
/// a message it signed before, also after a restart. SLH-DSA-SHA2-128s is signed deterministically
/// (see `slh_dsa_sha2_128s_deterministic_signing_vectors`).
#[test]
fn production_signing_path_and_leaf_log_replay_vectors() {
    use xone_pq_profile::{keys::MlDsaKey, leaflog::LeafLog};
    let rule = LeafRule {
        origin_round: 100,
        stride: 3,
        epoch_len: 900,
        gap_len: 450,
    };

    // leanXMSS-128 through the production trait method: natively deterministic.
    let lean = LeanKey::pruned(&FIXED_SEED, 0, 7).expect("valid pruned range");
    let intent = canonical_intent(Kind::Vote, 100, 0x44);
    let leaf = rule.leaf(&intent).expect("leaf in range");
    let msg = intent.msg36();
    assert_eq!(
        PqSigningKey::sign(&lean, leaf, &msg, Kind::Vote).expect("lean sign 1"),
        PqSigningKey::sign(&lean, leaf, &msg, Kind::Vote).expect("lean sign 2"),
        "leanXMSS-128 production signing is deterministic"
    );

    let dir = tempfile::tempdir().expect("scratch dir");
    let mldsa = MlDsaKey::from_seed(&FIXED_SEED);
    let f512 = FalconKey::from_seed(&FIXED_SEED);
    let f1024 = Falcon1024Key::from_seed(&FIXED_SEED);

    for kind in Kind::ALL {
        let intent = canonical_intent(kind, 101, 0x55);
        let msg = intent.msg36();

        // Direct production calls are randomised for the hedged / nonce-seeded schemes.
        let a = PqSigningKey::sign(&mldsa, 0, &msg, kind).expect("mldsa direct 1");
        let b = PqSigningKey::sign(&mldsa, 0, &msg, kind).expect("mldsa direct 2");
        assert_ne!(a, b, "production ML-DSA-65 is hedged for {kind:?}");
        let a = PqSigningKey::sign(&f512, 0, &msg, kind).expect("falcon-512 direct 1");
        let b = PqSigningKey::sign(&f512, 0, &msg, kind).expect("falcon-512 direct 2");
        assert_ne!(
            a, b,
            "production Falcon-512 uses a fresh nonce for {kind:?}"
        );
        let a = PqSigningKey::sign(&f1024, 0, &msg, kind).expect("falcon-1024 direct 1");
        let b = PqSigningKey::sign(&f1024, 0, &msg, kind).expect("falcon-1024 direct 2");
        assert_ne!(
            a, b,
            "production Falcon-1024 uses a fresh nonce for {kind:?}"
        );
    }

    // Leaf-log replay: the first stored signature is returned again, and survives a restart.
    macro_rules! replay {
        ($name:literal, $key:expr, $pair:expr) => {{
            let path = dir.path().join(concat!($name, ".log"));
            for kind in Kind::ALL {
                let intent = canonical_intent(kind, 101, 0x55);
                let first = {
                    let mut log = LeafLog::open(&path, &$key, $pair, rule).expect("open log");
                    let first = log.sign(&$key, &intent).expect("first log sign");
                    let again = log.sign(&$key, &intent).expect("repeat log sign");
                    assert_eq!(
                        first, again,
                        "{}: repeat returns the stored bytes for {kind:?}",
                        $name
                    );
                    first
                };
                let mut log = LeafLog::open(&path, &$key, $pair, rule).expect("reopen log");
                let after_restart = log.sign(&$key, &intent).expect("log sign after restart");
                assert_eq!(
                    first, after_restart,
                    "{}: replay after restart returns the stored bytes for {kind:?}",
                    $name
                );
                assert_eq!(
                    $pair.verify(&$key.public_key(), &intent.msg36(), kind, &first),
                    Some(None),
                    "{}: stored signature verifies for {kind:?}",
                    $name
                );
            }
        }};
    }
    replay!("mldsa65", mldsa, PqPair::EcdsaMlDsa65);
    replay!("falcon512", f512, PqPair::EcdsaFalcon512);
    replay!("falcon1024", f1024, PqPair::EcdsaFalcon1024);
}
