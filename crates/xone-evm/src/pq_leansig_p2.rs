//! Verifier and signer of scheme `0x0018`: the WP v0.6 consensus signature as the paper writes it,
//! feature `pq-devnet`. It is the `lifetime_2_to_the_32` instance of leanSig `a7bf5a31` (base 8,
//! dimension 46, target sum 200, z 8, Q 127, tree height 2^32) over **Poseidon2** KoalaBear, built
//! from leanSig `f4773484`, the last upstream commit before Poseidon2 was replaced by Poseidon1
//! (`82db5278`; that change also moved the sponge to replacement mode and reordered the chain-hash
//! input). `0x0017` ([`crate::pq_leansig`]) is the Poseidon1 instance and is unchanged.
//! Vectors: `spec/pq/vectors/leansig_p2_v06.json` (upstream code, `labs/pq/leansig-p2-vectors`).
//!
//! UNAUDITED and devnet only. The scheme is inert until a chain sets `pqLeanSigP2Block`; chains
//! 50 and 51 and Ethereum mode never do.
//!
//! The wire is the one of `0x0017`: a 52-byte SSZ public key, a `leaf_le4 || SSZ` signature of
//! 2,540 bytes, a 32-byte message, every encoding canonical. The consensus message is
//! [`crate::pq_leansig::consensus_message`]. The leaf rule is the paper's (section 5.5):
//! `leaf = (round - activation_round) * 3 + msg_type`, seal 0, vote 1, timeout 2. The registry takes
//! the proof of possession at leaf 0, which is also the seal leaf of the activation round, so leaf 0
//! is never a consensus leaf: the key does not seal at its activation round.

use leansig_p2::inc_encoding::target_sum::TargetSumEncoding;
use leansig_p2::serialization::Serializable;
use leansig_p2::signature::generalized_xmss::{
    GeneralizedXMSSPublicKey, GeneralizedXMSSSignature, GeneralizedXMSSSignatureScheme,
};
use leansig_p2::signature::{SignatureScheme, SignatureSchemeSecretKey};
use leansig_p2::symmetric::{
    message_hash::aborting::AbortingHypercubeMessageHash, prf::shake_to_field::ShakePRFtoF,
    tweak_hash::poseidon::PoseidonTweakHash,
};
use rand_chacha_09::{rand_core::SeedableRng, ChaCha20Rng};

pub use crate::pq_leansig::{
    consensus_message, MESSAGE_LEN, MSG_SEAL, MSG_TIMEOUT, MSG_VOTE, PUBLIC_KEY_LEN, SIGNATURE_LEN,
    SSZ_SIGNATURE_LEN,
};

// leanSig a7bf5a31 `instantiations_aborting::lifetime_2_to_the_32`, parameter for parameter.
type Mh = AbortingHypercubeMessageHash<5, 7, 8, 46, 8, 8, 127, 2, 9>;
type Th = PoseidonTweakHash<5, 8, 2, 9, 46>;
type Prf = ShakePRFtoF<8, 7>;
type Ie = TargetSumEncoding<Mh, 200>;
type Scheme = GeneralizedXMSSSignatureScheme<Prf, Ie, Th, 32>;
type PublicKey = GeneralizedXMSSPublicKey<Th>;
type Signature = GeneralizedXMSSSignature<Ie, Th>;

/// Scheme id in the xOne PQ registry.
pub const SCHEME_ID: u16 = 0x0018;
/// Leaves per round in the paper rule, one per message type.
pub const LEAVES_PER_ROUND: u64 = 3;
/// The proof-of-possession leaf (`PQRegistry` `_checkPopLeaf`); never a consensus leaf.
pub const POP_LEAF: u32 = 0;
/// HKDF info of the cache key and the magic of a cache file; differs from `0x0017`'s.
pub const CACHE_LABEL: &[u8] = b"xone-leansig-p2-tree-cache/v1";

const LEAF_LEN: usize = 4;
/// SSZ offsets of the signature, as for `0x0017` (same container, same sizes).
const OFFSETS: [(usize, u32); 3] = [(0, 36), (32, 1_064), (36, 4)];

fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Decodes a canonical SSZ value: the bytes must re-encode to themselves.
fn decode<T: Serializable>(b: &[u8]) -> Option<T> {
    T::from_bytes(b).ok().filter(|v| v.to_bytes() == b)
}

/// The leaf a well-formed `0x0018` signature names, `None` for a wrong length.
pub fn signature_leaf(sig: &[u8]) -> Option<u32> {
    crate::pq_leansig::signature_leaf(sig)
}

/// Whether `sig` (xOne wire) is a valid `0x0018` signature of `msg` under `pk`, at the leaf its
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

/// The paper leaf of `(round, msg_type)` for a key active from `activation_round`:
/// `(round - activation_round) * 3 + msg_type`. `None` for another type, before activation, past
/// the last leaf, and for leaf [`POP_LEAF`] (the seal of the activation round).
pub fn consensus_leaf(round: u64, activation_round: u64, msg_type: u8) -> Option<u32> {
    if u64::from(msg_type) >= LEAVES_PER_ROUND {
        return None;
    }
    let leaf = round
        .checked_sub(activation_round)?
        .checked_mul(LEAVES_PER_ROUND)?
        .checked_add(u64::from(msg_type))?;
    u32::try_from(leaf).ok().filter(|&l| l != POP_LEAF)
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

/// A `0x0018` signing key rebuilt from its stored secret: a 32-byte seed (expanded by ChaCha20,
/// rand_chacha 0.9) and the first and last leaf. Same contract as
/// [`crate::pq_leansig::SigningKey`]: leanSig widens the range to whole bottom trees of `2^16`
/// leaves, at least two; the caller keeps the one-use-per-leaf rule.
pub struct SigningKey {
    pk: PublicKey,
    sk: <Scheme as SignatureScheme>::SecretKey,
    cache: Option<crate::pq_leansig::Cache>,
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

    /// [`Self::from_seed`] through the encrypted cache `path`, as
    /// [`crate::pq_leansig::SigningKey::open_cached`] (its own [`CACHE_LABEL`]).
    pub fn open_cached(
        seed: [u8; 32],
        first: u32,
        last: u32,
        path: &std::path::Path,
        expected_pk: Option<&[u8]>,
    ) -> Option<Self> {
        let cache = crate::pq_leansig::Cache::new(CACHE_LABEL, &seed, first, last, path)?;
        let loaded = cache
            .load_raw()
            .and_then(|(pk, ssz)| {
                let sk = <Scheme as SignatureScheme>::SecretKey::from_bytes(&ssz).ok()?;
                cache
                    .fits(sk.get_activation_interval(), sk.get_prepared_interval())
                    .then_some(())?;
                Some(Self {
                    pk: decode(&pk)?,
                    sk,
                    cache: None,
                })
            })
            .filter(|k| expected_pk.is_none_or(|pk| k.public_key() == pk));
        let mut key = match loaded {
            Some(k) => k,
            None => {
                let k = Self::from_seed(seed, first, last)?;
                let _ = k.store(&cache);
                k
            }
        };
        key.cache = Some(cache);
        Some(key)
    }

    fn store(&self, cache: &crate::pq_leansig::Cache) -> std::io::Result<()> {
        cache.store_raw(
            &self.public_key(),
            &zeroize::Zeroizing::new(self.sk.to_bytes()),
        )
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
    /// the key's range, below the prepared window, or when the encoding aborts.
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
            let _ = self.store(c);
        }
        let sig = Scheme::sign(&self.sk, leaf, msg).ok()?;
        Some([&leaf.to_le_bytes()[..], &sig.to_bytes()].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The paper rule, with leaf 0 kept for the proof of possession.
    #[test]
    fn consensus_leaf_is_the_paper_rule_without_leaf_0() {
        assert_eq!(consensus_leaf(1_000, 1_000, MSG_SEAL), None);
        assert_eq!(consensus_leaf(1_000, 1_000, MSG_VOTE), Some(1));
        assert_eq!(consensus_leaf(1_000, 1_000, MSG_TIMEOUT), Some(2));
        assert_eq!(consensus_leaf(1_001, 1_000, MSG_SEAL), Some(3));
        assert_eq!(consensus_leaf(1_001, 1_000, 3), None);
        assert_eq!(consensus_leaf(999, 1_000, MSG_VOTE), None);
        assert_eq!(consensus_leaf(1_431_655_765, 0, MSG_SEAL), Some(u32::MAX));
        assert_eq!(consensus_leaf(1_431_655_765, 0, MSG_VOTE), None);
        assert_eq!(consensus_leaf(u64::MAX, 0, MSG_VOTE), None);
    }
}
