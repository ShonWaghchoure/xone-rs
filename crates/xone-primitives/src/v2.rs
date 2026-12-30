//! XDPoS V2 consensus types (geth-XDC `core/types/consensus_v2.go`). Each is an
//! RLP list of its fields in struct order; the decoders reject a list with a
//! missing or extra element and any non-canonical integer.

use alloy_primitives::{keccak256, Bytes, B256};
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use thiserror::Error;

/// A signature is an opaque byte string at this level; the V2 vote path checks it.
type Signature = Bytes;

/// `BlockInfo`: block reference used by votes and certificates.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BlockInfo {
    pub hash: B256,
    pub round: u64,
    pub number: u64,
}

/// `Vote`: the unexported `signer` field is not part of the encoding.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Vote {
    pub proposed_block_info: BlockInfo,
    pub signature: Signature,
    pub gap_number: u64,
}

/// `Timeout`.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Timeout {
    pub round: u64,
    pub signature: Signature,
    pub gap_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct QuorumCert {
    pub proposed_block_info: BlockInfo,
    pub signatures: Vec<Signature>,
    pub gap_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct TimeoutCert {
    pub round: u64,
    pub signatures: Vec<Signature>,
    pub gap_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct SyncInfo {
    pub highest_quorum_cert: QuorumCert,
    pub highest_timeout_cert: TimeoutCert,
}

/// `ExtraFields_v2`. In a header, `extra_data` is the version byte `2` followed
/// by this struct's RLP.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct ExtraFieldsV2 {
    pub round: u64,
    pub quorum_cert: QuorumCert,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExtraV2Error {
    #[error("extra data is empty")]
    Empty,
    #[error("extra field is too long: {0} bytes")]
    TooLong(usize),
    #[error("consensus version {0} is not 2")]
    Version(u8),
    #[error("{0} trailing bytes after the V2 extra fields")]
    TrailingBytes(usize),
    #[error("invalid V2 extra fields: {0}")]
    Rlp(#[from] alloy_rlp::Error),
    /// PQ devnet only: the QC has more signatures or signature bytes than the active limits.
    #[error("quorum certificate over the PQ limits: {0} signatures")]
    CertTooLarge(usize),
}

/// Longest V2 extra field the canonical client decodes (`utils.go`, 20 KiB).
pub const MAX_V2_EXTRA_SIZE: usize = 20 * 1024;

/// The least V2 extra cap of a chain with a PQ row, 200 KiB (204,800 B), the value every
/// client of a PQ network applies. It holds a hybrid ML-DSA-65 QC of up to 60 signatures, so a
/// small masternode set (7 and more) is not held to the classical 20 KiB. Active limits for a
/// larger set raise it ([`crate::pq_limits::Limits::v2_extra`]); a chain without a PQ row keeps
/// [`MAX_V2_EXTRA_SIZE`].
pub const MIN_PQ_V2_EXTRA_SIZE: usize = 200 * 1024;

impl ExtraFieldsV2 {
    /// `DecodeBytesExtraFields`: version byte, then exactly one RLP value. Under active PQ
    /// limits ([`crate::pq_limits::active`]) the size cap and the QC checks are theirs.
    pub fn decode_extra(extra: &[u8]) -> Result<Self, ExtraV2Error> {
        Self::decode_extra_with(extra, crate::pq_limits::active().as_ref())
    }

    /// [`Self::decode_extra`] for the header of block `number`: the PQ limits apply only from
    /// their first block ([`crate::pq_limits::active_at`]), so below it the cap is 20 KiB.
    pub fn decode_extra_at(extra: &[u8], number: u64) -> Result<Self, ExtraV2Error> {
        Self::decode_extra_with(extra, crate::pq_limits::active_at(number).as_ref())
    }

    /// [`Self::decode_extra`] under `pq` limits (`None`: classical, `MAX_V2_EXTRA_SIZE`; with
    /// limits, their `v2_extra` and at least `MIN_PQ_V2_EXTRA_SIZE`). With limits, the QC item
    /// count and signature bytes are checked here, before any verification.
    pub fn decode_extra_with(
        extra: &[u8],
        pq: Option<&crate::pq_limits::Limits>,
    ) -> Result<Self, ExtraV2Error> {
        let (&version, mut rlp) = extra.split_first().ok_or(ExtraV2Error::Empty)?;
        let cap = pq.map_or(MAX_V2_EXTRA_SIZE, |l| l.v2_extra.max(MIN_PQ_V2_EXTRA_SIZE));
        if extra.len() > cap {
            return Err(ExtraV2Error::TooLong(extra.len()));
        }
        if version != 2 {
            return Err(ExtraV2Error::Version(version));
        }
        let decoded = Self::decode(&mut rlp)?;
        if let Some(l) = pq {
            let sigs = &decoded.quorum_cert.signatures;
            if !l.cert_fits(sigs) {
                return Err(ExtraV2Error::CertTooLarge(sigs.len()));
            }
        }
        match rlp.len() {
            0 => Ok(decoded),
            n => Err(ExtraV2Error::TrailingBytes(n)),
        }
    }

    /// `EncodeToBytes`: the `extra_data` of a V2 header.
    pub fn encode_extra(&self) -> Vec<u8> {
        let mut out = vec![2];
        self.encode(&mut out);
        out
    }
}

/// Version byte for WP v0.6 compact header `Extra v3`.
pub const EXTRA_V3_VERSION: u8 = 3;
/// Signer bitmap width in bytes (108 masternode slots; top 4 bits of byte 13 must be 0).
pub const SIGNER_BITMAP_BYTES: usize = 14;
/// Maximum number of masternode signer slots represented in a v0.6 signer bitmap.
pub const MAX_SIGNER_SLOTS: usize = 108;
/// Mask of the 4 unused top bits in byte 13 of a 108-slot signer bitmap.
pub const SIGNER_BITMAP_UNUSED_MASK: u8 = 0xF0;
/// Maximum encoded size of an `ExtraFieldsV3` header extra field.
pub const MAX_V3_EXTRA_SIZE: usize = 512;

const SIGS_ROOT_DOMAIN: &[u8] = b"XDC-PQ-V06-SIGS-ROOT-V1";
const SIGS_ROOT_HYBRID_DOMAIN: &[u8] = b"XDC-PQ-V06-SIGS-ROOT-P1-V1";
const VALIDATOR_SEAL_HYBRID_DOMAIN: &[u8] = b"XDC-PQ-V06-SEAL-P1-V1";
const TC_SIGS_ROOT_DOMAIN: &[u8] = b"XDC-PQ-V06-TC-SIGS-ROOT-V1";
const QC_HASH_DOMAIN: &[u8] = b"XDC-PQ-V06-QC-HASH-V1";
const TC_HASH_DOMAIN: &[u8] = b"XDC-PQ-V06-TC-HASH-V1";

/// Compact WP v0.6 `SyncInfo` (section 5.4): references the highest QC and TC by hash instead of
/// inlining ~454 KB of post-quantum signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct SyncInfoRef {
    pub highest_qc_round: u64,
    pub highest_qc_hash: B256,
    pub highest_tc_round: u64,
    pub highest_tc_hash: B256,
}

/// Domain-separated hash identifying a `QuorumCert` in `SyncInfoRef`.
pub fn quorum_cert_hash(qc: &QuorumCert) -> B256 {
    let encoded = alloy_rlp::encode(qc);
    let mut buf = Vec::with_capacity(QC_HASH_DOMAIN.len() + encoded.len());
    buf.extend_from_slice(QC_HASH_DOMAIN);
    buf.extend_from_slice(&encoded);
    keccak256(&buf)
}

/// Domain-separated hash identifying a `TimeoutCert` in `SyncInfoRef`.
/// Returns `B256::ZERO` for a blank TC (round 0, gap 0, no signatures).
///
/// The signatures are hashed in byte order, so one certificate has one hash whether its
/// signatures come in arrival order (inline `SyncInfo`) or in signer-slot order (the `0xe5`
/// TC sidecar). A node can then resolve a `SyncInfoRef` from a TC sidecar without a fetch.
pub fn timeout_cert_hash(tc: &TimeoutCert) -> B256 {
    if tc.round == 0 && tc.gap_number == 0 && tc.signatures.is_empty() {
        return B256::ZERO;
    }
    let mut canonical = tc.clone();
    canonical.signatures.sort_unstable();
    let encoded = alloy_rlp::encode(&canonical);
    let mut buf = Vec::with_capacity(TC_HASH_DOMAIN.len() + encoded.len());
    buf.extend_from_slice(TC_HASH_DOMAIN);
    buf.extend_from_slice(&encoded);
    keccak256(&buf)
}

/// Compute the WP v0.6 TC sidecar commitment over `(round, gap_number, tc_sigs)`.
pub fn compute_tc_sigs_root(round: u64, gap_number: u64, tc_sigs: &[Bytes]) -> B256 {
    let mut buf = Vec::with_capacity(
        TC_SIGS_ROOT_DOMAIN.len() + 16 + 4 + tc_sigs.iter().map(|s| 4 + s.len()).sum::<usize>(),
    );
    buf.extend_from_slice(TC_SIGS_ROOT_DOMAIN);
    buf.extend_from_slice(&round.to_be_bytes());
    buf.extend_from_slice(&gap_number.to_be_bytes());
    buf.extend_from_slice(
        &u32::try_from(tc_sigs.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for sig in tc_sigs {
        buf.extend_from_slice(&u32::try_from(sig.len()).unwrap_or(u32::MAX).to_be_bytes());
        buf.extend_from_slice(sig);
    }
    keccak256(&buf)
}

/// Compact WP v0.6 QuorumCert stored in `ExtraFieldsV3`; signatures move to the `0xe5` sidecar.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct QuorumCertV3 {
    pub proposed_block_info: BlockInfo,
    pub gap_number: u64,
    pub signer_bitmap: [u8; SIGNER_BITMAP_BYTES],
    pub sigs_root: B256,
}

impl QuorumCertV3 {
    /// Validate that unused top bits of the 108-slot bitmap are zero.
    pub fn validate_bitmap(&self) -> Result<(), ExtraV3Error> {
        validate_signer_bitmap(&self.signer_bitmap)
    }

    /// Number of set signer bits in `signer_bitmap`.
    pub fn signer_count(&self) -> usize {
        signer_bitmap_count(&self.signer_bitmap)
    }
}

/// `ExtraFields_v3` (WP v0.6 section 5.2). Encoded in `header.extra_data` as version byte `3`
/// followed by this struct's canonical RLP.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct ExtraFieldsV3 {
    pub round: u64,
    pub quorum_cert: QuorumCertV3,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExtraV3Error {
    #[error("extra data is empty")]
    Empty,
    #[error("extra v3 field is too long: {0} bytes")]
    TooLong(usize),
    #[error("consensus version {0} is not 3")]
    Version(u8),
    #[error("{0} trailing bytes after the V3 extra fields")]
    TrailingBytes(usize),
    #[error("invalid V3 extra fields: {0}")]
    Rlp(#[from] alloy_rlp::Error),
    #[error("signer bitmap sets reserved bits above slot 107")]
    InvalidBitmap,
}

/// Check that the 4 unused top bits of byte 13 in a 108-slot signer bitmap are zero.
pub fn validate_signer_bitmap(bitmap: &[u8; SIGNER_BITMAP_BYTES]) -> Result<(), ExtraV3Error> {
    if bitmap[SIGNER_BITMAP_BYTES - 1] & SIGNER_BITMAP_UNUSED_MASK != 0 {
        return Err(ExtraV3Error::InvalidBitmap);
    }
    Ok(())
}

/// Count set bits in a 108-slot signer bitmap.
pub fn signer_bitmap_count(bitmap: &[u8; SIGNER_BITMAP_BYTES]) -> usize {
    bitmap
        .iter()
        .map(|b| usize::try_from(b.count_ones()).unwrap_or(0))
        .sum()
}

/// Build a 14-byte signer bitmap from slot indices in `0..108`.
pub fn encode_signer_bitmap(slots: &[usize]) -> Result<[u8; SIGNER_BITMAP_BYTES], ExtraV3Error> {
    let mut bm = [0u8; SIGNER_BITMAP_BYTES];
    for &slot in slots {
        if slot >= MAX_SIGNER_SLOTS {
            return Err(ExtraV3Error::InvalidBitmap);
        }
        bm[slot / 8] |= 1u8 << (slot % 8);
    }
    Ok(bm)
}

/// Compute the WP v0.6 `SigsRoot` committing to the sidecar's QC signatures and seal signature.
pub fn compute_sigs_root(qc_sigs: &[Bytes], seal_sig: &[u8]) -> B256 {
    let mut buf = Vec::with_capacity(
        SIGS_ROOT_DOMAIN.len()
            + 4
            + qc_sigs.iter().map(|s| 4 + s.len()).sum::<usize>()
            + 4
            + seal_sig.len(),
    );
    buf.extend_from_slice(SIGS_ROOT_DOMAIN);
    buf.extend_from_slice(
        &u32::try_from(qc_sigs.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for sig in qc_sigs {
        buf.extend_from_slice(&u32::try_from(sig.len()).unwrap_or(u32::MAX).to_be_bytes());
        buf.extend_from_slice(sig);
    }
    buf.extend_from_slice(
        &u32::try_from(seal_sig.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    buf.extend_from_slice(seal_sig);
    keccak256(&buf)
}

/// Compute the WP v0.6 Stage P1 (Hybrid) `SigsRoot` committing to the post-quantum QC and seal
/// signatures together with their 65-byte ECDSA counterparts (sections 5.4, 5.6).
pub fn compute_sigs_root_hybrid(
    qc_sigs: &[Bytes],
    seal_sig: &[u8],
    ecdsa_qc_sigs: &[[u8; crate::EXTRA_SEAL]],
    ecdsa_seal_sig: &[u8; crate::EXTRA_SEAL],
) -> B256 {
    let mut buf = Vec::with_capacity(
        SIGS_ROOT_HYBRID_DOMAIN.len()
            + 4
            + qc_sigs.iter().map(|s| 4 + s.len()).sum::<usize>()
            + 4
            + seal_sig.len()
            + 4
            + ecdsa_qc_sigs.len() * crate::EXTRA_SEAL
            + crate::EXTRA_SEAL,
    );
    buf.extend_from_slice(SIGS_ROOT_HYBRID_DOMAIN);
    buf.extend_from_slice(
        &u32::try_from(qc_sigs.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for sig in qc_sigs {
        buf.extend_from_slice(&u32::try_from(sig.len()).unwrap_or(u32::MAX).to_be_bytes());
        buf.extend_from_slice(sig);
    }
    buf.extend_from_slice(
        &u32::try_from(seal_sig.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    buf.extend_from_slice(seal_sig);
    buf.extend_from_slice(
        &u32::try_from(ecdsa_qc_sigs.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for sig in ecdsa_qc_sigs {
        buf.extend_from_slice(sig);
    }
    buf.extend_from_slice(ecdsa_seal_sig);
    keccak256(&buf)
}

/// Compute the 32-byte WP v0.6 header `Validator` field: `keccak256(seal_sig)`.
pub fn compute_validator_seal_hash(seal_sig: &[u8]) -> B256 {
    keccak256(seal_sig)
}

/// Compute the 32-byte WP v0.6 Stage P1 (Hybrid) header `Validator` field committing to both
/// the post-quantum proposer seal signature and its 65-byte ECDSA counterpart.
pub fn compute_validator_seal_hash_hybrid(
    seal_sig: &[u8],
    ecdsa_seal_sig: &[u8; crate::EXTRA_SEAL],
) -> B256 {
    let mut buf = Vec::with_capacity(
        VALIDATOR_SEAL_HYBRID_DOMAIN.len() + 4 + seal_sig.len() + crate::EXTRA_SEAL,
    );
    buf.extend_from_slice(VALIDATOR_SEAL_HYBRID_DOMAIN);
    buf.extend_from_slice(
        &u32::try_from(seal_sig.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    buf.extend_from_slice(seal_sig);
    buf.extend_from_slice(ecdsa_seal_sig);
    keccak256(&buf)
}

impl ExtraFieldsV3 {
    /// Encode as version byte `3` followed by canonical RLP.
    pub fn encode_extra(&self) -> Bytes {
        let mut out = Vec::with_capacity(1 + self.length());
        out.push(EXTRA_V3_VERSION);
        self.encode(&mut out);
        Bytes::from(out)
    }

    /// Strictly decode `ExtraFieldsV3` from `header.extra_data`.
    pub fn decode_extra(extra: &[u8]) -> Result<Self, ExtraV3Error> {
        let (&version, mut body) = extra.split_first().ok_or(ExtraV3Error::Empty)?;
        if extra.len() > MAX_V3_EXTRA_SIZE {
            return Err(ExtraV3Error::TooLong(extra.len()));
        }
        if version != EXTRA_V3_VERSION {
            return Err(ExtraV3Error::Version(version));
        }
        let decoded = Self::decode(&mut body)?;
        if !body.is_empty() {
            return Err(ExtraV3Error::TrailingBytes(body.len()));
        }
        decoded.quorum_cert.validate_bitmap()?;
        Ok(decoded)
    }
}

#[cfg(test)]
mod v3_tests {
    use super::*;

    fn sample_v3() -> (ExtraFieldsV3, Vec<Bytes>, Bytes) {
        let slots: Vec<usize> = (0..73).collect();
        let bitmap = encode_signer_bitmap(&slots).unwrap();
        let qc_sigs: Vec<Bytes> = (0..73u8).map(|i| Bytes::from(vec![i; 64])).collect();
        let seal_sig = Bytes::from(vec![0xab; 96]);
        let sigs_root = compute_sigs_root(&qc_sigs, &seal_sig);
        let extra = ExtraFieldsV3 {
            round: 42,
            quorum_cert: QuorumCertV3 {
                proposed_block_info: BlockInfo {
                    hash: B256::repeat_byte(0x11),
                    round: 41,
                    number: 1000,
                },
                gap_number: 450,
                signer_bitmap: bitmap,
                sigs_root,
            },
        };
        (extra, qc_sigs, seal_sig)
    }

    #[test]
    fn extra_v3_round_trip_and_bitmap_checks() {
        let (extra, qc_sigs, seal_sig) = sample_v3();
        let raw = extra.encode_extra();
        assert!(raw.len() <= MAX_V3_EXTRA_SIZE);
        assert_eq!(raw[0], EXTRA_V3_VERSION);

        let decoded = ExtraFieldsV3::decode_extra(&raw).unwrap();
        assert_eq!(decoded, extra);
        assert_eq!(decoded.quorum_cert.signer_count(), 73);
        assert_eq!(
            compute_sigs_root(&qc_sigs, &seal_sig),
            decoded.quorum_cert.sigs_root
        );

        // V2 extra is rejected by V3 decoder and vice versa.
        assert_eq!(
            ExtraFieldsV2::decode_extra(&raw),
            Err(ExtraV2Error::Version(3))
        );
        let mut wrong_ver = raw.to_vec();
        wrong_ver[0] = 2;
        assert_eq!(
            ExtraFieldsV3::decode_extra(&wrong_ver),
            Err(ExtraV3Error::Version(2))
        );

        // Trailing bytes rejected.
        let mut trailing = raw.to_vec();
        trailing.push(0x00);
        assert_eq!(
            ExtraFieldsV3::decode_extra(&trailing),
            Err(ExtraV3Error::TrailingBytes(1))
        );

        // Reserved top 4 bits of byte 13 rejected.
        assert_eq!(
            encode_signer_bitmap(&[108]),
            Err(ExtraV3Error::InvalidBitmap)
        );
        let mut bad = extra.clone();
        bad.quorum_cert.signer_bitmap[13] = 0x10;
        let bad_raw = bad.encode_extra();
        assert_eq!(
            ExtraFieldsV3::decode_extra(&bad_raw),
            Err(ExtraV3Error::InvalidBitmap)
        );
    }

    #[test]
    fn hybrid_sigs_root_and_seal_hash_bind_ecdsa_counterparts() {
        let (_, qc_sigs, seal_sig) = sample_v3();
        let ecdsa_qc: Vec<[u8; crate::EXTRA_SEAL]> =
            (0..73u8).map(|i| [i; crate::EXTRA_SEAL]).collect();
        let ecdsa_seal = [0x55u8; crate::EXTRA_SEAL];

        let pq_only_root = compute_sigs_root(&qc_sigs, &seal_sig);
        let hybrid_root = compute_sigs_root_hybrid(&qc_sigs, &seal_sig, &ecdsa_qc, &ecdsa_seal);
        assert_ne!(pq_only_root, hybrid_root);

        let mut flipped_qc = ecdsa_qc.clone();
        flipped_qc[0][64] ^= 0x01;
        assert_ne!(
            hybrid_root,
            compute_sigs_root_hybrid(&qc_sigs, &seal_sig, &flipped_qc, &ecdsa_seal)
        );

        let mut flipped_seal = ecdsa_seal;
        flipped_seal[0] ^= 0x01;
        assert_ne!(
            hybrid_root,
            compute_sigs_root_hybrid(&qc_sigs, &seal_sig, &ecdsa_qc, &flipped_seal)
        );

        let pq_only_seal_hash = compute_validator_seal_hash(&seal_sig);
        let hybrid_seal_hash = compute_validator_seal_hash_hybrid(&seal_sig, &ecdsa_seal);
        assert_ne!(pq_only_seal_hash, hybrid_seal_hash);
        assert_ne!(
            hybrid_seal_hash,
            compute_validator_seal_hash_hybrid(&seal_sig, &flipped_seal)
        );
    }
}
