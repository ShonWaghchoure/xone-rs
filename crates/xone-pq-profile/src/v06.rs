//! XDPoS post-quantum consensus white paper v0.6 parameter profile and leaf-binding rules.
//!
//! This module lives alongside the v0.5 profile ([`crate::msg`]) without altering any existing
//! scheme id, v0.5 leaf rule, or live devnet verification path. It encodes the fixed v0.6
//! parameters (Poseidon1 over KoalaBear, Winternitz base 8 and dimension 46, tree height 2^32,
//! and leaf slot order `seal = 0, vote = 1, timeout = 2`) and provides deterministic leaf
//! binding, domain-tag formatting, and base-8/dimension-46 digit encoding.
//!
//! Normative v0.6 alignment: leaf `0` is reserved for proof of possession, so every consensus
//! leaf is `1 + (round - activation_round) * 4 + msg_type` ([`V06LeafRule::with_pop_leaf_zero`]
//! is the only constructor). The canonical consensus signing input binds `chain_id`
//! ([`domain_preimage_with_chain_id`]). See `spec/consensus/pq-v06-normative-alignment.md`.
//!
//! The instance is leanSig `SIGAbortingTargetSumLifetime32Dim46Base8` at commit
//! [`V06_LEANSIG_COMMIT`]. Its hash is Poseidon1 (leanSig replaced Poseidon2 at `82db5278`, before
//! this instance first appeared at `a7bf5a31`); the white paper's "Poseidon2" is an error.
//!
//! Cryptographic backend status: leanSig `c08a3bae` is pinned in `xone-evm` behind `pq-devnet`
//! (`xone_evm::pq_leansig`, unaudited, devnet only). This lab crate is never built together with
//! `pq-devnet`, so [`verify_v06_placeholder`] still returns
//! [`V06BackendError::BackendNotVendored`] here rather than substituting another hash function.

use crate::msg::{Kind, LeafError};

/// Scheme id of `leanSig-Poseidon1-KoalaBear-B8D46` (owner decision 24 Dec 2026, option A): the
/// row `xone_primitives::pq_scheme::LEAN_SIG_V06`.
pub const V06_PROVISIONAL_SCHEME_ID: u16 = 0x0017;

/// Hash function of the pinned leanSig instance. White paper v0.6 (Appendix B, Section 2.3) says
/// Poseidon2; upstream has this instance only over Poseidon1.
pub const V06_HASH_NAME: &str = "Poseidon1-KoalaBear";

/// leanSig commit the v0.6 parameters are pinned to (`leanEthereum/leanSig`, "Devnet 4").
pub const V06_LEANSIG_COMMIT: &str = "c08a3bae74b0d85379cab72dcbefa4091546ecbb";

/// leanSig type name of the v0.6 instance (module `lifetime_2_to_the_32` of
/// `src/signature/generalized_xmss/instantiations_aborting.rs`).
pub const V06_LEANSIG_INSTANCE: &str = "SIGAbortingTargetSumLifetime32Dim46Base8";

/// Target sum of the aborting target-sum encoding (`TARGET_SUM`).
pub const V06_TARGET_SUM: usize = 200;

/// Base-8 digits taken from one field element (`Z`).
pub const V06_DIGITS_PER_FE: usize = 8;

/// Rejection bound of the aborting encoding (`Q`, with `Q * 8^Z = p - 1`).
pub const V06_Q: u32 = 127;

/// Message length leanSig signs (`MESSAGE_LENGTH`).
pub const V06_MESSAGE_LEN: usize = 32;

/// KoalaBear prime field modulus: p = 2^31 - 2^24 + 1 = 2,130,706,433.
pub const V06_KOALABEAR_PRIME: u32 = 0x7f00_0001;

/// Winternitz base (3 bits per digit, chain length `V06_WINTERNITZ_BASE - 1 = 7`).
pub const V06_WINTERNITZ_BASE: u8 = 8;

/// Winternitz chain count (dimension) fixed by white paper v0.6 Appendix B.
pub const V06_WINTERNITZ_DIMENSION: usize = 46;

/// Log2 of the XMSS tree height (`2^32` leaves, ~90 years at 2-second rounds).
pub const V06_LOG_LIFETIME: u8 = 32;

/// Leaves consumed per consensus round (seal, vote, timeout, epoch attestation).
pub const V06_LEAVES_PER_ROUND: u64 = 4;

/// Maximum active/pending PQ consensus keys per candidate (Appendix B, proposed).
pub const V06_MAX_KEYS_PER_CANDIDATE: usize = 2;

/// Proposed domain tag prefix from white paper v0.6 Appendix B.
pub const V06_DOMAIN_TAG_PREFIX: &[u8] = b"XDPoS-PQ-consensus/v1";

/// Consensus message type codes in white paper v0.6 (`seal = 0, vote = 1, timeout = 2`).
///
/// Note: v0.5 stride-3 ([`crate::msg::LeafRule`]) assigns `vote = 0, timeout = 1, seal = 2` and
/// adds a `+1` offset so leaf `0` stays reserved for proof of possession.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum V06MsgType {
    Seal = 0,
    Vote = 1,
    Timeout = 2,
}

impl V06MsgType {
    pub const ALL: [Self; 3] = [Self::Seal, Self::Vote, Self::Timeout];

    /// Numeric slot code used in `leaf = (round - activation_round) * 4 + msg_type`.
    pub const fn code(self) -> u8 {
        match self {
            Self::Seal => 0,
            Self::Vote => 1,
            Self::Timeout => 2,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Seal),
            1 => Some(Self::Vote),
            2 => Some(Self::Timeout),
            _ => None,
        }
    }

    /// Maps a v0.5 [`Kind`] to its v0.6 [`V06MsgType`].
    pub const fn from_kind(kind: Kind) -> Self {
        match kind {
            Kind::Seal => Self::Seal,
            Kind::Vote => Self::Vote,
            Kind::Timeout => Self::Timeout,
        }
    }

    /// Maps back to the v0.5 [`Kind`].
    pub const fn to_kind(self) -> Kind {
        match self {
            Self::Seal => Kind::Seal,
            Self::Vote => Kind::Vote,
            Self::Timeout => Kind::Timeout,
        }
    }

    /// The corresponding slot in v0.5 stride-3 (`vote = 0, timeout = 1, seal = 2`),
    /// making the slot-order difference explicit for cross-version diagnostics.
    pub const fn v05_stride3_slot(self) -> u64 {
        match self {
            Self::Vote => 0,
            Self::Timeout => 1,
            Self::Seal => 2,
        }
    }
}

/// Leaf index reserved for proof of possession; no consensus message may use it.
pub const V06_POP_LEAF: u32 = 0;

/// Offset that keeps leaf [`V06_POP_LEAF`] reserved: the first consensus leaf is `1`.
pub const V06_CONSENSUS_LEAF_OFFSET: u64 = 1;

/// Normative v0.6 leaf-binding rule: `leaf = 1 + (round - activation_round) * 4 + msg_type`.
///
/// The literal white paper v0.6 Section 5.5 / Appendix B formula has no `+1` and would assign
/// leaf `0` to `(activation_round, seal)`, the same leaf that `PQRegistry` requires for the
/// XMSS proof of possession (`PQRegistry.sol` `_checkPopLeaf`). Reusing leaf `0` would be an
/// immediate one-time-key reuse, so the normative rule reserves leaf `0` for proof of
/// possession, as v0.5 does (`spec/consensus/pq-v05-params.md` section 3.3). The fields are
/// private and [`Self::with_pop_leaf_zero`] is the only constructor, so no caller can build a
/// rule without the offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V06LeafRule {
    activation_round: u64,
}

impl V06LeafRule {
    /// The only v0.6 leaf rule: `leaf = 1 + (round - activation_round) * 4 + msg_type`.
    pub const fn with_pop_leaf_zero(activation_round: u64) -> Self {
        Self { activation_round }
    }

    /// The round at which this key's v0.6 consensus leaves start.
    pub const fn activation_round(&self) -> u64 {
        self.activation_round
    }

    const fn base_offset(&self) -> u64 {
        V06_CONSENSUS_LEAF_OFFSET
    }

    /// Accepts a leaf a peer claims for a v0.6 consensus message at `(round, msg_type)`.
    ///
    /// Rejects leaf [`V06_POP_LEAF`] (reserved for proof of possession) and any leaf that is not
    /// exactly the leaf this rule assigns to `(round, msg_type)`.
    pub fn check_consensus_leaf(
        &self,
        leaf: u32,
        round: u64,
        msg_type: V06MsgType,
    ) -> Result<(), LeafError> {
        if leaf == V06_POP_LEAF {
            return Err(LeafError::BeforeOrigin);
        }
        let want = self.leaf(round, msg_type)?;
        if leaf != want {
            return Err(LeafError::UnassignedSlot);
        }
        Ok(())
    }

    /// Computes the leaf index for a raw numeric slot (`0 = seal, 1 = vote, 2 = timeout`).
    /// The result is always at least `1`; leaf `0` is never returned.
    pub fn leaf_for_slot(&self, round: u64, slot: u64) -> Result<u32, LeafError> {
        if slot >= V06_LEAVES_PER_ROUND {
            return Err(LeafError::UnassignedSlot);
        }
        let delta = round
            .checked_sub(self.activation_round)
            .ok_or(LeafError::BeforeOrigin)?;
        let leaf = delta
            .checked_mul(V06_LEAVES_PER_ROUND)
            .and_then(|x| x.checked_add(self.base_offset()))
            .and_then(|x| x.checked_add(slot))
            .ok_or(LeafError::Overflow)?;
        u32::try_from(leaf).map_err(|_| LeafError::PastLastLeaf)
    }

    /// Computes the leaf index for a typed v0.6 consensus message.
    pub fn leaf(&self, round: u64, msg_type: V06MsgType) -> Result<u32, LeafError> {
        self.leaf_for_slot(round, u64::from(msg_type.code()))
    }

    /// Exact inverse of [`Self::leaf`]: recovers `(round, msg_type)` from a consensus leaf index.
    pub fn round_and_msg_type(&self, leaf: u32) -> Result<(u64, V06MsgType), LeafError> {
        let leaf_u64 = u64::from(leaf);
        let shifted = leaf_u64
            .checked_sub(self.base_offset())
            .ok_or(LeafError::BeforeOrigin)?;
        let delta = shifted / V06_LEAVES_PER_ROUND;
        let rem = shifted % V06_LEAVES_PER_ROUND;
        let slot_u8 = u8::try_from(rem).map_err(|_| LeafError::UnassignedSlot)?;
        let msg_type = V06MsgType::from_code(slot_u8).ok_or(LeafError::UnassignedSlot)?;
        let round = self
            .activation_round
            .checked_add(delta)
            .ok_or(LeafError::Overflow)?;
        Ok((round, msg_type))
    }

    /// Returns the last round whose four slots (`seal`, `vote`, `timeout`, attestation) all fit at or below
    /// `last_leaf`, or `None` if not even `activation_round` fits.
    pub fn last_round(&self, last_leaf: u32) -> Option<u64> {
        let available = u64::from(last_leaf).checked_sub(self.base_offset())?;
        let full_rounds = available.checked_add(1)? / V06_LEAVES_PER_ROUND;
        let last_delta = full_rounds.checked_sub(1)?;
        self.activation_round.checked_add(last_delta)
    }
}

/// Builds the literal Appendix B domain-separated input, which omits `chain_id`:
/// `"XDPoS-PQ-consensus/v1" || msg_type_u8 || hash_32`.
///
/// Not canonical: kept only to compare against the paper text. Consensus signing and
/// verification use [`domain_preimage_with_chain_id`].
pub fn domain_preimage_literal(msg_type: V06MsgType, hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(V06_DOMAIN_TAG_PREFIX.len() + 1 + 32);
    out.extend_from_slice(V06_DOMAIN_TAG_PREFIX);
    out.push(msg_type.code());
    out.extend_from_slice(hash);
    out
}

/// The canonical v0.6 consensus signing input, binding `chain_id` (Operational Considerations
/// section 3): `"XDPoS-PQ-consensus/v1" || chain_id_be8 || msg_type_u8 || hash_32`.
///
/// Binding the big-endian 8-byte `chain_id` stops a signature made on one chain (mainnet 50,
/// Apothem 51, or a devnet such as 5051) from verifying on another.
pub fn domain_preimage_with_chain_id(
    chain_id: u64,
    msg_type: V06MsgType,
    hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(V06_DOMAIN_TAG_PREFIX.len() + 8 + 1 + 32);
    out.extend_from_slice(V06_DOMAIN_TAG_PREFIX);
    out.extend_from_slice(&chain_id.to_be_bytes());
    out.push(msg_type.code());
    out.extend_from_slice(hash);
    out
}

/// Encodes a 32-byte digest into base-8 (3-bit) digits for the 46 Winternitz chains
/// (dimension 46, base 8).
///
/// The 46 digits cover 138 bits in LSB-first 3-bit packing; full leanSig target-sum rejection
/// sampling over Poseidon1-KoalaBear field elements requires the upstream leanSig crate once
/// vendored. This helper pins base-8 digit extraction and bounds validation today.
pub fn encode_base8_digits(input: &[u8; 32]) -> [u8; V06_WINTERNITZ_DIMENSION] {
    let mut digits = [0u8; V06_WINTERNITZ_DIMENSION];
    for (i, slot) in digits.iter_mut().enumerate() {
        let bit_pos = i * 3;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        let lo = u16::from(input[byte_idx]);
        let hi = if byte_idx + 1 < input.len() {
            u16::from(input[byte_idx + 1])
        } else {
            0
        };
        let word = lo | (hi << 8);
        let d = (word >> bit_off) & 0x07;
        *slot = u8::try_from(d).unwrap_or(0);
    }
    digits
}

/// Validates that every Winternitz digit lies in `0..V06_WINTERNITZ_BASE` (0..=7).
pub fn validate_base8_digits(digits: &[u8; V06_WINTERNITZ_DIMENSION]) -> bool {
    digits.iter().all(|&d| d < V06_WINTERNITZ_BASE)
}

/// Static description of the white paper v0.6 parameter profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V06ParameterProfile {
    pub provisional_scheme_id: u16,
    pub hash_name: &'static str,
    pub koalabear_prime: u32,
    pub winternitz_base: u8,
    pub winternitz_dimension: usize,
    pub log_lifetime: u8,
    pub leaves_per_round: u64,
    pub max_keys_per_candidate: usize,
    pub domain_tag_prefix: &'static [u8],
    pub backend_vendored: bool,
}

/// Frozen white paper v0.6 parameter profile constant.
pub const V06_PROFILE: V06ParameterProfile = V06ParameterProfile {
    provisional_scheme_id: V06_PROVISIONAL_SCHEME_ID,
    hash_name: V06_HASH_NAME,
    koalabear_prime: V06_KOALABEAR_PRIME,
    winternitz_base: V06_WINTERNITZ_BASE,
    winternitz_dimension: V06_WINTERNITZ_DIMENSION,
    log_lifetime: V06_LOG_LIFETIME,
    leaves_per_round: V06_LEAVES_PER_ROUND,
    max_keys_per_candidate: V06_MAX_KEYS_PER_CANDIDATE,
    domain_tag_prefix: V06_DOMAIN_TAG_PREFIX,
    backend_vendored: false,
};

/// Errors returned when invoking the v0.6 cryptographic backend before an audited
/// Poseidon1-KoalaBear `leanSig` crate is vendored into `Cargo.lock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V06BackendError {
    BackendNotVendored,
}

/// Placeholder boundary for the v0.6 Poseidon1-KoalaBear `leanSig` verifier.
///
/// Refuses verification honestly until an upstream Poseidon1-over-KoalaBear crate is vendored
/// offline; never silently falls back to Keccak-256 or SHA-256.
pub fn verify_v06_placeholder(
    _pk: &[u8],
    _leaf: u32,
    _preimage: &[u8],
    _sig: &[u8],
) -> Result<(), V06BackendError> {
    Err(V06BackendError::BackendNotVendored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v06_profile_matches_whitepaper_appendix_b() {
        assert_eq!(V06_PROFILE.hash_name, "Poseidon1-KoalaBear");
        assert_eq!(V06_PROFILE.koalabear_prime, (1u32 << 31) - (1u32 << 24) + 1);
        assert_eq!(V06_PROFILE.winternitz_base, 8);
        assert_eq!(V06_PROFILE.winternitz_dimension, 46);
        assert_eq!(V06_PROFILE.log_lifetime, 32);
        assert_eq!(V06_PROFILE.leaves_per_round, 4);
        assert_eq!(V06_PROFILE.max_keys_per_candidate, 2);
        assert_eq!(V06_PROFILE.domain_tag_prefix, b"XDPoS-PQ-consensus/v1");
        const {
            assert!(!V06_PROFILE.backend_vendored);
        }
    }

    /// Pins the v0.6 instance to leanSig `c08a3bae` (`instantiations_aborting.rs`,
    /// `lifetime_2_to_the_32`; `src/lib.rs` `Poseidon1KoalaBear`, `MESSAGE_LENGTH`) and to leanSpec
    /// `657c740f` `PROD_CONFIG`. If upstream changes the instance, redo the instance pin check.
    #[test]
    fn v06_instance_is_pinned_to_leansig_poseidon1() {
        assert_eq!(V06_HASH_NAME, "Poseidon1-KoalaBear");
        assert_eq!(
            V06_LEANSIG_COMMIT,
            "c08a3bae74b0d85379cab72dcbefa4091546ecbb"
        );
        assert_eq!(
            V06_LEANSIG_INSTANCE,
            "SIGAbortingTargetSumLifetime32Dim46Base8"
        );
        assert_eq!(V06_LOG_LIFETIME, 32);
        assert_eq!(V06_WINTERNITZ_DIMENSION, 46);
        assert_eq!(V06_WINTERNITZ_BASE, 8);
        assert_eq!(V06_TARGET_SUM, 200);
        assert_eq!(V06_DIGITS_PER_FE, 8);
        assert_eq!(V06_Q, 127);
        assert_eq!(V06_MESSAGE_LEN, 32);
        // Q * BASE^Z = p - 1 (aborting encoding covers the field exactly).
        assert_eq!(
            u64::from(V06_Q) * u64::from(V06_WINTERNITZ_BASE).pow(8),
            u64::from(V06_KOALABEAR_PRIME) - 1
        );
    }

    #[test]
    fn v06_slot_order_differs_explicitly_from_v05_stride3() {
        assert_eq!(V06MsgType::Seal.code(), 0);
        assert_eq!(V06MsgType::Vote.code(), 1);
        assert_eq!(V06MsgType::Timeout.code(), 2);

        assert_eq!(V06MsgType::Seal.v05_stride3_slot(), 2);
        assert_eq!(V06MsgType::Vote.v05_stride3_slot(), 0);
        assert_eq!(V06MsgType::Timeout.v05_stride3_slot(), 1);

        for t in V06MsgType::ALL {
            assert_eq!(V06MsgType::from_code(t.code()), Some(t));
            assert_eq!(V06MsgType::from_kind(t.to_kind()), t);
        }
        assert_eq!(V06MsgType::from_code(3), None);
    }

    #[test]
    fn leaf_round_trip_pop_reserved() {
        for rule in [V06LeafRule::with_pop_leaf_zero(100)] {
            for round in [100u64, 101, 1_000, 1_000_000] {
                for msg_type in V06MsgType::ALL {
                    let leaf = rule.leaf(round, msg_type).ok();
                    assert!(leaf.is_some());
                    if let Some(l) = leaf {
                        assert_eq!(rule.round_and_msg_type(l), Ok((round, msg_type)));
                    }
                }
            }
        }
        assert_eq!(
            V06LeafRule::with_pop_leaf_zero(100).round_and_msg_type(0),
            Err(LeafError::BeforeOrigin)
        );
    }

    #[test]
    fn last_round_bounds_are_exact() {
        let pop = V06LeafRule::with_pop_leaf_zero(10);
        assert_eq!(pop.last_round(3), None);
        assert_eq!(pop.last_round(4), Some(10));
        assert_eq!(pop.last_round(7), Some(10));
        assert_eq!(pop.last_round(8), Some(11));
    }

    #[test]
    fn consensus_leaves_never_use_pop_leaf_zero() {
        let rule = V06LeafRule::with_pop_leaf_zero(0);
        assert_eq!(rule.activation_round(), 0);
        assert_eq!(V06_POP_LEAF, 0);
        assert_eq!(V06_CONSENSUS_LEAF_OFFSET, 1);
        // (activation_round, seal) is leaf 1, not the PoP leaf 0 of the literal formula.
        assert_eq!(rule.leaf(0, V06MsgType::Seal), Ok(1));
        for round in 0..64u64 {
            for msg_type in V06MsgType::ALL {
                let leaf = rule.leaf(round, msg_type);
                assert!(matches!(leaf, Ok(l) if l >= 1));
            }
        }
    }

    #[test]
    fn check_consensus_leaf_rejects_leaf_zero_and_mismatches() {
        let rule = V06LeafRule::with_pop_leaf_zero(100);
        assert_eq!(
            rule.check_consensus_leaf(0, 100, V06MsgType::Seal),
            Err(LeafError::BeforeOrigin)
        );
        assert_eq!(rule.check_consensus_leaf(1, 100, V06MsgType::Seal), Ok(()));
        assert_eq!(rule.check_consensus_leaf(2, 100, V06MsgType::Vote), Ok(()));
        assert_eq!(
            rule.check_consensus_leaf(3, 100, V06MsgType::Timeout),
            Ok(())
        );
        // The vote leaf offered as a seal, or a leaf from another round, is refused.
        assert_eq!(
            rule.check_consensus_leaf(2, 100, V06MsgType::Seal),
            Err(LeafError::UnassignedSlot)
        );
        assert_eq!(
            rule.check_consensus_leaf(1, 101, V06MsgType::Seal),
            Err(LeafError::UnassignedSlot)
        );
        assert_eq!(
            rule.check_consensus_leaf(1, 99, V06MsgType::Seal),
            Err(LeafError::BeforeOrigin)
        );
    }

    #[test]
    fn domain_preimage_separates_msg_type_and_chain_id() {
        let h = [0xabu8; 32];
        let a = domain_preimage_literal(V06MsgType::Seal, &h);
        let b = domain_preimage_literal(V06MsgType::Vote, &h);
        assert_ne!(a, b);
        assert!(a.starts_with(V06_DOMAIN_TAG_PREFIX));

        let c50 = domain_preimage_with_chain_id(50, V06MsgType::Vote, &h);
        let c51 = domain_preimage_with_chain_id(51, V06MsgType::Vote, &h);
        assert_ne!(c50, c51);
        assert_eq!(c50.len(), V06_DOMAIN_TAG_PREFIX.len() + 8 + 1 + 32);
    }

    #[test]
    fn base8_dim46_encoding_is_deterministic_and_in_range() {
        let digest_a = [0x5au8; 32];
        let digest_b = [0xa5u8; 32];
        let da1 = encode_base8_digits(&digest_a);
        let da2 = encode_base8_digits(&digest_a);
        let db = encode_base8_digits(&digest_b);
        assert_eq!(da1, da2);
        assert_ne!(da1, db);
        assert!(validate_base8_digits(&da1));
        assert!(validate_base8_digits(&db));
    }

    #[test]
    fn verifier_placeholder_reports_missing_offline_backend() {
        assert_eq!(
            verify_v06_placeholder(&[], 0, &[], &[]),
            Err(V06BackendError::BackendNotVendored)
        );
    }
}
