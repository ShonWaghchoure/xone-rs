//! The encrypted cache of a built leanSig key (`SigningKey::open_cached`). A cached reopen
//! signs byte-identically to a fresh build; a tampered, foreign or mismatched cache is refused and
//! rebuilt; a cache from an earlier prepared window still signs a later leaf; the file never holds
//! the secret in the clear; a 2^20-leaf key loads in under 2 s (ignored test, run by hand).
#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use xone_evm::pq_leansig::{verify, SigningKey, CACHE_LABEL};

const SEED: [u8; 32] = [0x61; 32];
const C: u32 = 1 << 16;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("leansig-cache-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open(seed: [u8; 32], (first, last): (u32, u32), path: &Path, pk: Option<&[u8]>) -> SigningKey {
    SigningKey::open_cached(seed, first, last, path, pk).unwrap()
}

#[test]
fn cached_reopen_signs_the_same_next_leaf() {
    let d = dir("reopen");
    let path = d.join("leansig.json.tree");
    let mut built = open(SEED, (0, 4_000), &path, None);
    let file = std::fs::read(&path).unwrap();
    assert!(file.starts_with(CACHE_LABEL));
    assert!(
        !file.windows(32).any(|w| w == SEED),
        "the seed is never written"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(
        !d.join("leansig.json.tree.tmp").exists(),
        "the temp file is renamed"
    );

    let t = Instant::now();
    let mut cached = open(SEED, (0, 4_000), &path, Some(&built.public_key()));
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    assert_eq!(cached.public_key(), built.public_key());
    let msg = [0x42u8; 32];
    let a = built.sign(5, &msg).unwrap();
    let b = cached.sign(5, &msg).unwrap();
    assert_eq!(a, b, "the same leaf, the same bytes");
    assert!(verify(&built.public_key(), &msg, &b));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn tampered_foreign_or_mismatched_cache_is_refused_and_rebuilt() {
    let d = dir("refuse");
    let path = d.join("k.tree");
    let reference = open(SEED, (0, 4_000), &path, None).public_key();
    let good = std::fs::read(&path).unwrap();
    let msg = [0x24u8; 32];
    let want = SigningKey::from_seed(SEED, 0, 4_000)
        .unwrap()
        .sign(9, &msg)
        .unwrap();

    // Each case writes a bad cache; opening must rebuild the right key and rewrite the file.
    let mut flipped = good.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let mut wrong_pk = good.clone();
    wrong_pk[CACHE_LABEL.len()] ^= 1;
    let cases = [
        ("tampered ciphertext", flipped, None),
        ("tampered public key", wrong_pk, None),
        ("truncated", good[..good.len() / 2].to_vec(), None),
        (
            "keystore names another public key",
            good.clone(),
            Some(vec![0u8; 52]),
        ),
    ];
    for (what, bytes, pk) in cases {
        std::fs::write(&path, &bytes).unwrap();
        let mut k = open(SEED, (0, 4_000), &path, pk.as_deref());
        assert_eq!(k.public_key(), reference, "{what}");
        assert_eq!(k.sign(9, &msg).unwrap(), want, "{what}");
        assert_ne!(
            std::fs::read(&path).unwrap(),
            bytes,
            "{what}: the cache is rewritten"
        );
    }

    // A cache of another seed or another range does not authenticate: rebuilt for this one.
    std::fs::write(&path, &good).unwrap();
    let other = open([0x62; 32], (0, 4_000), &path, None);
    assert_eq!(
        other.public_key(),
        SigningKey::from_seed([0x62; 32], 0, 4_000)
            .unwrap()
            .public_key()
    );
    std::fs::write(&path, &good).unwrap();
    let wider = open(SEED, (0, 5_000), &path, None);
    assert_ne!(std::fs::read(&path).unwrap(), good, "rebuilt for 0..=5000");
    assert_eq!(wider.public_key(), reference, "same trees, other range");
    let _ = std::fs::remove_dir_all(&d);
}

/// The prepared window moves forward when a later leaf signs, and the cache follows it. A cache of
/// the earlier window still signs the later leaf (it advances again) with the same bytes.
#[test]
fn a_cache_of_an_earlier_window_still_signs_a_later_leaf() {
    let d = dir("window");
    let path = d.join("k.tree");
    let range = (0, 3 * C - 1);
    let mut k = open(SEED, range, &path, None);
    let stale = std::fs::read(&path).unwrap();
    let msg = [0x33u8; 32];
    let late = 2 * C + 1;
    let sig = k.sign(late, &msg).unwrap();
    assert_ne!(
        std::fs::read(&path).unwrap(),
        stale,
        "rewritten after the advance"
    );
    let mut advanced = open(SEED, range, &path, None);
    assert!(
        advanced.sign(5, &msg).is_none(),
        "the rewritten cache holds the later window"
    );
    assert_eq!(advanced.sign(late, &msg).unwrap(), sig);

    std::fs::write(&path, &stale).unwrap();
    let mut old = open(SEED, range, &path, None);
    assert_eq!(
        old.sign(late, &msg).unwrap(),
        sig,
        "an earlier window signs the later leaf"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Load time of a 2^20-leaf key from its cache: under 2 s. The build takes minutes, so run by hand:
/// `cargo test -p xone-evm --features pq-devnet --release --test pq_leansig_cache -- --ignored`.
#[test]
#[ignore = "builds a 2^20-leaf key (minutes)"]
fn a_2_pow_20_leaf_key_loads_from_its_cache_in_under_2s() {
    let d = dir("timing");
    let path = d.join("k.tree");
    let t = Instant::now();
    let built = open(SEED, (0, (1 << 20) - 1), &path, None);
    let build = t.elapsed();
    let t = Instant::now();
    let mut cached = open(SEED, (0, (1 << 20) - 1), &path, Some(&built.public_key()));
    let load = t.elapsed();
    eprintln!(
        "2^20 leaves: build {build:?}, cached load {load:?}, cache {} bytes",
        std::fs::metadata(&path).unwrap().len()
    );
    assert!(load < Duration::from_secs(2), "{load:?}");
    let msg = [1u8; 32];
    assert!(verify(
        &built.public_key(),
        &msg,
        &cached.sign(7, &msg).unwrap()
    ));
    let _ = std::fs::remove_dir_all(&d);
}
