//! Verifier of scheme `0x0017`: leanSig `SIGAbortingTargetSumLifetime32Dim46Base8` at leanSig
//! `c08a3bae` (WP v0.6; Poseidon1 over KoalaBear, base 8, dimension 46, target sum 200, tree
//! height 2^32), feature `pq-devnet`. Plan: `docs/plans/pq/leansig-v06-migration-plan.md`.
//!
//! UNAUDITED and devnet only. Upstream leanSig "is not audited and is not meant to be used in
//! production". The scheme is inert until a chain sets `pqLeanSigV06Block`; chains 50 and 51 and
//! Ethereum mode never do.
//!
//! xOne wire (plan section 5):
//! - public key: the 52-byte leanSig SSZ key, `root[8 x u32 LE] || parameter[5 x u32 LE]`;
//! - signature: `leaf_le4 || leanSig SSZ signature` (4 + 2,536 = 2,540 bytes). The SSZ part has
//!   exactly 32 co-path nodes and 46 chain ends: its three offsets are pinned (36, 1,064 and 4);
//! - message: exactly 32 bytes (leanSig `MESSAGE_LENGTH`). A consensus message is
//!   `keccak256("XDPoS-PQ-consensus/v1" || chain_id_be8 || msg_type || hash)` ([`consensus_message`]).
//!
//! Every byte string is canonical: it must re-encode to itself, so a field element at or above
//! the KoalaBear prime is refused. Side-channel note: all inputs are public.

use alloy_primitives::keccak256;
use leansig::serialization::Serializable;
use leansig::signature::generalized_xmss::instantiations_aborting::lifetime_2_to_the_32::{
    PubKeyAbortingTargetSumLifetime32Dim46Base8 as PublicKey,
    SIGAbortingTargetSumLifetime32Dim46Base8 as Scheme,
    SigAbortingTargetSumLifetime32Dim46Base8 as Signature,
};
use leansig::signature::{SignatureScheme, SignatureSchemeSecretKey};
use rand::{rngs::ChaCha20Rng, SeedableRng};

/// Scheme id of leanSig in the xOne PQ registry.
pub const SCHEME_ID: u16 = 0x0017;
/// leanSig SSZ public key: 8 + 5 KoalaBear elements of 4 bytes.
pub const PUBLIC_KEY_LEN: usize = 52;
/// leanSig SSZ signature: `32 x 8 x 4` co-path + `7 x 4` randomness + `46 x 8 x 4` chain ends +
/// `3 x 4` SSZ offsets (leanSpec `SIGNATURE_LENGTH_BYTES` of `PROD_CONFIG`).
pub const SSZ_SIGNATURE_LEN: usize = 2_536;
/// The xOne signature: the 4-byte little-endian leaf, then the SSZ signature.
pub const SIGNATURE_LEN: usize = LEAF_LEN + SSZ_SIGNATURE_LEN;
/// leanSig signs exactly 32 bytes.
pub const MESSAGE_LEN: usize = 32;
/// Domain prefix of a v0.6 consensus message.
pub const CONSENSUS_DOMAIN: &[u8] = b"XDPoS-PQ-consensus/v1";

const LEAF_LEN: usize = 4;
/// SSZ offsets: the path (after the 4-byte path offset, 28-byte randomness and 4-byte hashes
/// offset), the chain ends (after the 4 + 32 x 32-byte path) and the co-path inside the path.
const OFFSETS: [(usize, u32); 3] = [(0, 36), (32, 1_064), (36, 4)];

const _: () = assert!(32 * 8 * 4 + 7 * 4 + 46 * 8 * 4 + 3 * 4 == SSZ_SIGNATURE_LEN);
const _: () = assert!(SIGNATURE_LEN == 2_540);

fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Decodes a canonical SSZ value: the bytes must re-encode to themselves.
fn decode<T: Serializable>(b: &[u8]) -> Option<T> {
    T::from_bytes(b).ok().filter(|v| v.to_bytes() == b)
}

/// The leaf a well-formed `0x0017` signature names, `None` for a wrong length.
pub fn signature_leaf(sig: &[u8]) -> Option<u32> {
    (sig.len() == SIGNATURE_LEN)
        .then(|| u32_le(sig, 0))
        .flatten()
}

/// Whether `sig` (xOne wire) is a valid `0x0017` signature of `msg` under `pk`, at the leaf its
/// first four bytes name. Any other length or a non-canonical encoding is refused.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(msg), true, Some(leaf)) = (
        <&[u8; MESSAGE_LEN]>::try_from(msg),
        pk.len() == PUBLIC_KEY_LEN,
        signature_leaf(sig),
    ) else {
        return false;
    };
    let ssz = &sig[LEAF_LEN..];
    if OFFSETS.iter().any(|&(at, v)| u32_le(ssz, at) != Some(v)) {
        return false;
    }
    let (Some(pk), Some(sig)) = (decode::<PublicKey>(pk), decode::<Signature>(ssz)) else {
        return false;
    };
    Scheme::verify(&pk, leaf, msg, &sig)
}

/// The 32 bytes a v0.6 consensus signature signs (plan section 5.2).
pub fn consensus_message(chain_id: u64, msg_type: u8, hash: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(CONSENSUS_DOMAIN.len() + 8 + 1 + 32);
    pre.extend_from_slice(CONSENSUS_DOMAIN);
    pre.extend_from_slice(&chain_id.to_be_bytes());
    pre.push(msg_type);
    pre.extend_from_slice(hash);
    keccak256(pre).0
}

/// Consensus message types of the leaf rule: seal, vote, timeout and the epoch attestation (signed
/// at the round of its epoch's last block).
pub const MSG_SEAL: u8 = 0;
/// See [`MSG_SEAL`].
pub const MSG_VOTE: u8 = 1;
/// See [`MSG_SEAL`].
pub const MSG_TIMEOUT: u8 = 2;
/// See [`MSG_SEAL`].
pub const MSG_EPOCH_ATTESTATION: u8 = 3;
/// Leaves per round, one per message type.
pub const LEAVES_PER_ROUND: u64 = 4;

/// The v0.6 leaf of `(round, msg_type)` for a key active from `activation_round`:
/// `1 + 4 x (round - activation_round) + msg_type` (seal 0, vote 1, timeout 2, epoch attestation
/// 3; leaf 0 is the proof of possession). `None` before activation, for another type or past the
/// last leaf.
pub fn consensus_leaf(round: u64, activation_round: u64, msg_type: u8) -> Option<u32> {
    if u64::from(msg_type) >= LEAVES_PER_ROUND {
        return None;
    }
    let leaf = round
        .checked_sub(activation_round)?
        .checked_mul(LEAVES_PER_ROUND)?
        .checked_add(1 + u64::from(msg_type))?;
    u32::try_from(leaf).ok()
}

/// Consensus path: whether `sig` signs the v0.6 message `(chain_id, msg_type, hash)` at exactly
/// the leaf [`consensus_leaf`] assigns to `round`.
pub fn verify_consensus(
    pk: &[u8],
    chain_id: u64,
    (round, activation_round): (u64, u64),
    msg_type: u8,
    hash: &[u8; 32],
    sig: &[u8],
) -> bool {
    consensus_leaf(round, activation_round, msg_type).is_some_and(|leaf| {
        signature_leaf(sig) == Some(leaf)
            && verify(pk, &consensus_message(chain_id, msg_type, hash), sig)
    })
}

/// A `0x0017` signing key rebuilt from its stored secret: a 32-byte seed (expanded by ChaCha20)
/// and the first and last leaf (the `xone-signer` keystore row, 40 bytes). leanSig widens the
/// range to whole bottom trees of `2^16` leaves, at least two, so a build hashes at least `2^17`
/// one-time keys. The caller keeps the one-use-per-leaf rule (leaf log); signing never reuses state.
pub struct SigningKey {
    pk: PublicKey,
    sk: <Scheme as SignatureScheme>::SecretKey,
    cache: Option<Cache>,
}

/// HKDF info of the cache key and the magic of a cache file.
pub const CACHE_LABEL: &[u8] = b"xone-leansig-tree-cache/v1";
const NONCE_LEN: usize = 12;

/// Where a key keeps its encrypted cache, and the key that seals it. Shared with
/// [`crate::pq_leansig_p2`], which passes its own label, so one scheme never opens the other's file.
pub(crate) struct Cache {
    path: std::path::PathBuf,
    key: zeroize::Zeroizing<[u8; 32]>,
    label: &'static [u8],
    first: u32,
    last: u32,
}

impl Cache {
    pub(crate) fn new(
        label: &'static [u8],
        seed: &[u8; 32],
        first: u32,
        last: u32,
        path: &std::path::Path,
    ) -> Option<Self> {
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2_011::Sha256>::new(None, seed)
            .expand(label, &mut key[..])
            .ok()?;
        Some(Self {
            path: path.to_path_buf(),
            key,
            label,
            first,
            last,
        })
    }

    /// The associated data: the label, the public key and the leaf range.
    fn aad(&self, pk: &[u8]) -> Vec<u8> {
        [
            self.label,
            pk,
            &self.first.to_be_bytes(),
            &self.last.to_be_bytes(),
        ]
        .concat()
    }

    /// Whether a decoded key with `act` (activation) and `prep` (prepared) leaf intervals is a key of
    /// exactly this cache's range.
    pub(crate) fn fits(&self, act: std::ops::Range<u64>, prep: std::ops::Range<u64>) -> bool {
        act.start <= u64::from(self.first)
            && u64::from(self.last) < act.end
            && act.start <= prep.start
            && prep.end <= act.end
    }

    fn cipher(&self) -> chacha20poly1305::ChaCha20Poly1305 {
        use chacha20poly1305::KeyInit as _;
        chacha20poly1305::ChaCha20Poly1305::new(&(*self.key).into())
    }

    /// The public key and the secret-key SSZ in the cache file, or `None` when the file is missing
    /// or fails authentication. File: `label || pk || nonce || sealed SSZ`.
    pub(crate) fn load_raw(&self) -> Option<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> {
        use chacha20poly1305::aead::{Aead as _, Payload};
        let b = std::fs::read(&self.path).ok()?;
        let rest = b.strip_prefix(self.label)?;
        let (pk, rest) = rest.split_at_checked(PUBLIC_KEY_LEN)?;
        let (nonce, ct) = rest.split_at_checked(NONCE_LEN)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let ssz = zeroize::Zeroizing::new(
            self.cipher()
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: ct,
                        aad: &self.aad(pk),
                    },
                )
                .ok()?,
        );
        Some((pk.to_vec(), ssz))
    }

    /// The key in the cache file, or `None` when the file is missing, fails authentication, or
    /// does not decode to a key of exactly this range.
    fn load(&self) -> Option<SigningKey> {
        let (pk, ssz) = self.load_raw()?;
        let sk = <Scheme as SignatureScheme>::SecretKey::from_bytes(&ssz).ok()?;
        self.fits(sk.get_activation_interval(), sk.get_prepared_interval())
            .then_some(())?;
        Some(SigningKey {
            pk: decode(&pk)?,
            sk,
            cache: None,
        })
    }

    fn store(&self, key: &SigningKey) -> std::io::Result<()> {
        self.store_raw(
            &key.public_key(),
            &zeroize::Zeroizing::new(key.sk.to_bytes()),
        )
    }

    /// Seals `ssz` (a secret key) under `pk` and replaces the cache file atomically: a 0600 temp
    /// file, fsync, rename, then fsync of the directory. The secret is never written unencrypted.
    pub(crate) fn store_raw(&self, pk: &[u8], ssz: &[u8]) -> std::io::Result<()> {
        use chacha20poly1305::aead::{Aead as _, Generate as _, Nonce, Payload};
        use std::io::Write as _;
        let nonce = Nonce::<chacha20poly1305::ChaCha20Poly1305>::try_generate()
            .map_err(std::io::Error::other)?;
        let ct = self
            .cipher()
            .encrypt(
                &nonce,
                Payload {
                    msg: ssz,
                    aad: &self.aad(pk),
                },
            )
            .map_err(|_| std::io::Error::other("leanSig cache: seal failed"))?;
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        #[cfg(unix)]
        f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        f.write_all(self.label)?;
        f.write_all(pk)?;
        f.write_all(&nonce)?;
        f.write_all(&ct)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}

impl SigningKey {
    /// Builds the key of `seed` over leaves `first..=last`; `None` for an empty range.
    pub fn from_seed(seed: [u8; 32], first: u32, last: u32) -> Option<Self> {
        let n = usize::try_from(last.checked_sub(first)?)
            .ok()?
            .checked_add(1)?;
        let first = usize::try_from(first).ok()?;
        let (pk, sk) = Scheme::key_gen(&mut ChaCha20Rng::from_seed(seed), first, n);
        Some(Self {
            pk,
            sk,
            cache: None,
        })
    }

    /// [`Self::from_seed`] through the encrypted cache `path`: the cached key when the
    /// file authenticates under the seed and is bound to this range (and to `expected_pk` when
    /// given), else a fresh build, written to `path`. The key then rewrites the cache each time its
    /// prepared window moves forward. A cache from an earlier window only signs leaves the caller's
    /// leaf log still allows: the key holds no per-leaf state, the one-use rule is the caller's.
    /// A cache that cannot be written is not an error: the next start builds again.
    pub fn open_cached(
        seed: [u8; 32],
        first: u32,
        last: u32,
        path: &std::path::Path,
        expected_pk: Option<&[u8]>,
    ) -> Option<Self> {
        let cache = Cache::new(CACHE_LABEL, &seed, first, last, path)?;
        let loaded = cache
            .load()
            .filter(|k| expected_pk.is_none_or(|pk| k.public_key() == pk));
        let mut key = match loaded {
            Some(k) => k,
            None => {
                let k = Self::from_seed(seed, first, last)?;
                let _ = cache.store(&k);
                k
            }
        };
        key.cache = Some(cache);
        Some(key)
    }

    /// Whether this key came with an encrypted cache ([`Self::open_cached`]).
    pub fn is_cached(&self) -> bool {
        self.cache.is_some()
    }

    /// The 52-byte SSZ public key.
    pub fn public_key(&self) -> Vec<u8> {
        self.pk.to_bytes()
    }

    /// The xOne wire signature (`leaf_le4 || SSZ`) of `msg` at `leaf`. `None` for a leaf outside
    /// the key's range, below the prepared window (the window only moves forward), or when the
    /// encoding aborts after leanSig's retries.
    pub fn sign(&mut self, leaf: u32, msg: &[u8; MESSAGE_LEN]) -> Option<Vec<u8>> {
        let at = u64::from(leaf);
        if !self.sk.get_activation_interval().contains(&at)
            || at < self.sk.get_prepared_interval().start
        {
            return None;
        }
        let window = self.sk.get_prepared_interval();
        while !self.sk.get_prepared_interval().contains(&at) {
            self.sk.advance_preparation();
        }
        if let Some(c) = self
            .cache
            .as_ref()
            .filter(|_| self.sk.get_prepared_interval() != window)
        {
            let _ = c.store(self);
        }
        let sig = Scheme::sign(&self.sk, leaf, msg).ok()?;
        Some([&leaf.to_le_bytes()[..], &sig.to_bytes()].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_leanspec_prod_config() {
        // leanSpec 657c740f constants.py: LOG_LIFETIME 32, HASH_LENGTH_FIELD_ELEMENTS 8,
        // RAND_LENGTH_FIELD_ELEMENTS 7, DIMENSION 46, P_BYTES 4, 3 SSZ offsets.
        let (log_lifetime, hash_fe, rand_fe, dim, p_bytes) = (32, 8, 7, 46, 4);
        let leanspec =
            log_lifetime * hash_fe * p_bytes + rand_fe * p_bytes + dim * hash_fe * p_bytes + 3 * 4;
        assert_eq!(leanspec, SSZ_SIGNATURE_LEN);
        assert_eq!(PUBLIC_KEY_LEN, (8 + 5) * p_bytes);
    }

    /// `spec/pq/vectors/leaf_rule_v06.tsv`, column `expected_pop_reserved`.
    #[test]
    fn consensus_leaf_matches_the_v06_leaf_rule_vectors() {
        let tsv = include_str!("../../../spec/pq/vectors/leaf_rule_v06.tsv");
        let mut n = 0;
        for line in tsv.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let f: Vec<&str> = line.split('\t').collect();
            let (round, act, slot) = (
                f[0].parse().unwrap(),
                f[1].parse().unwrap(),
                f[2].parse::<u64>().unwrap(),
            );
            let got = u8::try_from(slot)
                .ok()
                .and_then(|s| consensus_leaf(round, act, s));
            assert_eq!(got, f[4].parse::<u32>().ok(), "{line}");
            n += 1;
        }
        assert!(n >= 10);
    }
}
