//! SyncInfo: what a node sends so that a peer that is behind catches up, and what it does with one
//! it receives.
//!
//! Origination: after a TC (`timeout.go:214-216`) and every `TimeoutSyncThreshold` timeouts of a round
//! (`timeout.go:321-326`).
//!
//! Handling (geth `VerifySyncInfoMessage`, `utils.go:672-733`, then `SyncInfoHandler`, `:744`): a message
//! that is not newer than the local highest QC and TC is dropped; one with more signatures than
//! `maxPeerSigCap` is refused before any signature work; the QC and the TC are verified in full. Only
//! after that is any state changed. A forged or under-threshold certificate changes nothing and the
//! sender is scored.
//!
//! A TC this node cannot place (its gap does not fit the epoch, or its snapshot is not here) is no verdict on
//! the sender (geth v3 `VerifySyncInfoMessage`, `engine.go:861-887` at `c320c211`): the message is judged on its
//! QC alone, nobody is scored, and a newer QC is relayed with a blank TC ([`Bft::tc_dropped`]).

use alloy_primitives::B256;
use xone_primitives::{
    pq_registry::Role, quorum_cert_hash, timeout_cert_hash, BlockInfo, QuorumCert, SyncInfo,
    SyncInfoRef, TimeoutCert,
};

use crate::v2::{
    bft::{score, Bft, Chain, Effect, Peer},
    cert::{
        is_blank_tc, timeout_payload, verify_qc_with, verify_sync_info_tc_with, vote_payload,
        Scheme, TcContext,
    },
    Error,
};

/// geth `maxPeerSigCap` (`utils.go:28`).
pub const MAX_PEER_SIGNATURES: usize = 150;

/// geth `getSyncInfo` (`engine.go:3212`).
pub fn originate<S: Scheme>(m: &Bft<S>) -> SyncInfo {
    SyncInfo {
        highest_quorum_cert: m.highest_qc.clone(),
        highest_timeout_cert: m.highest_tc.clone(),
    }
}

pub(crate) fn on_sync_info<S: Scheme, C: Chain>(
    m: &mut Bft<S>,
    c: &C,
    info: SyncInfo,
    from: Option<Peer>,
    fx: &mut Vec<Effect>,
) {
    let (qc, tc) = (&info.highest_quorum_cert, &info.highest_timeout_cert);
    if from.is_none() {
        return on_saved(m, c, qc, tc, fx);
    }
    let newer_qc = m.highest_qc.proposed_block_info.round < qc.proposed_block_info.round
        || m.signs_highest_qc(qc);
    if !newer_qc
        && (m.highest_tc.round >= tc.round
            || within_cap(tc.signatures.len()).is_ok()
                && !c.timeout_gap_ok(tc.round, tc.gap_number))
    {
        return; // not newer
    }
    if let Err(e) = verify(m, c, qc, tc) {
        if !newer_qc || !cannot_place(&e) || verify_qc(m, c, qc).is_err() {
            return score(from, &e, fx);
        }
        m.tc_dropped = true;
    }
    m.verified = true;
    // verified: now the state may change
    if m.process_qc(c, qc, fx).is_ok() && !m.tc_dropped {
        let _ = m.process_tc(tc, fx);
    }
}

fn cannot_place(e: &Error) -> bool {
    matches!(
        e,
        Error::GapMismatch { .. }
            | Error::SnapshotEmpty
            | Error::Missing { .. }
            | Error::MissingHeader { .. }
    )
}

fn on_saved<S: Scheme, C: Chain>(
    m: &mut Bft<S>,
    c: &C,
    qc: &QuorumCert,
    tc: &TimeoutCert,
    fx: &mut Vec<Effect>,
) {
    let newer = qc.proposed_block_info.round > m.highest_qc.proposed_block_info.round
        || m.signs_highest_qc(qc);
    if newer && verify_qc(m, c, qc).is_ok() {
        m.verified = true;
        let _ = m.process_qc(c, qc, fx);
    }
    if tc.round > m.highest_tc.round && verify_tc(m, c, tc).is_ok() {
        m.verified = true;
        let _ = m.process_tc(tc, fx);
    }
}

fn within_cap(n: usize) -> Result<(), Error> {
    let cap = MAX_PEER_SIGNATURES;
    let over = (n > MAX_PEER_SIGNATURES).then_some(Error::TooManySignatures { n, cap });
    over.map_or(Ok(()), Err)
}

pub(crate) fn verify<S: Scheme, C: Chain>(
    m: &Bft<S>,
    c: &C,
    qc: &QuorumCert,
    tc: &TimeoutCert,
) -> Result<(), Error> {
    verify_qc(m, c, qc)?;
    if is_blank_tc(tc) {
        return Ok(()); // the sender has seen no timeout yet (`utils.go:714`)
    }
    verify_tc(m, c, tc)
}

fn verify_tc<S: Scheme, C: Chain>(m: &Bft<S>, c: &C, tc: &TimeoutCert) -> Result<(), Error> {
    within_cap(tc.signatures.len())?;
    let row = m
        .cfg
        .v2
        .config_at_round(tc.round)
        .ok_or(Error::NoV2Config(tc.round))?;
    let epoch = c.epoch_of_round(tc.round)?;
    // geth `verifyTC` calls `timeoutGapMatchesEpoch` before it reads a signature
    if !c.timeout_gap_ok(tc.round, tc.gap_number) {
        return Err(Error::GapMismatch {
            expected: epoch.gap,
            got: tc.gap_number,
        });
    }
    let ctx = TcContext {
        snapshot_candidates: c.candidates(tc.gap_number).map_or(0, |l| l.len()),
        masternodes: &epoch.masternodes,
        threshold: row.cert_threshold,
    };
    // lab only: a chain with a profile row checks the TC by the profile, against the committee the profile
    // names for a timeout; a missing input is pending and the TC is not counted
    #[cfg(feature = "pq-profiles-lab")]
    if let Some(spec) = c.pq_profile() {
        let p = spec.pq_profile().ok_or(Error::NoV2)?;
        let com = crate::v2::profile::timeout_committee(c, spec, p, tc.round)?;
        let ctx = TcContext {
            masternodes: &com.facts.masternodes,
            ..ctx
        };
        return crate::v2::profile::verify_tc(spec, p, tc, &ctx, com.epoch);
    }
    let scheme = m.pick(c, Role::Timeout, tc.gap_number, || {
        timeout_payload(tc.round, tc.gap_number)
    })?;
    verify_sync_info_tc_with(&scheme, tc, &ctx)
}

/// geth `verifyQC` (`utils.go:315-460`): the signatures against the masternodes of the epoch of the
/// QC's block, the threshold of the config at the QC's round, the gap number of that epoch, and the
/// block. The check of the gap against a matching snapshot instead (`utils.go:373-396`, a bulk-sync
/// device of the fork) is not made: a mismatch is refused.
fn verify_qc<S: Scheme, C: Chain>(m: &Bft<S>, c: &C, qc: &QuorumCert) -> Result<(), Error> {
    within_cap(qc.signatures.len())?;
    let info: &BlockInfo = &qc.proposed_block_info;
    let epoch = c.epoch(&info.hash)?;
    let row = m
        .cfg
        .v2
        .config_at_round(info.round)
        .ok_or(Error::NoV2Config(info.round))?;
    // lab only: a chain with a profile row checks the QC by the profile, then the same gap and block rules
    #[cfg(feature = "pq-profiles-lab")]
    if let Some(spec) = c.pq_profile() {
        let p = spec.pq_profile().ok_or(Error::NoV2)?;
        crate::v2::profile::verify_qc(spec, p, qc, &epoch.masternodes, row.cert_threshold)?;
        if epoch.gap != qc.gap_number {
            return Err(Error::GapMismatch {
                expected: epoch.gap,
                got: qc.gap_number,
            });
        }
        return m.verify_block_info(c, info).map(|_| ());
    }
    let scheme = m.pick(c, Role::Vote, qc.gap_number, || {
        vote_payload(info, qc.gap_number)
    })?;
    verify_qc_with(&scheme, qc, &epoch.masternodes, row.cert_threshold)?;
    if epoch.gap != qc.gap_number {
        return Err(Error::GapMismatch {
            expected: epoch.gap,
            got: qc.gap_number,
        });
    }
    m.verify_block_info(c, info).map(|_| ())
}

/// Originate a WP v0.6 hash-referenced `SyncInfoRef` from the local BFT state.
pub fn originate_ref<S: Scheme>(m: &Bft<S>) -> SyncInfoRef {
    SyncInfoRef {
        highest_qc_round: m.highest_qc.proposed_block_info.round,
        highest_qc_hash: quorum_cert_hash(&m.highest_qc),
        highest_tc_round: m.highest_tc.round,
        highest_tc_hash: timeout_cert_hash(&m.highest_tc),
    }
}

/// Decision after inspecting a WP v0.6 `SyncInfoRef` against local BFT state and known certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncInfoRefAction {
    /// Neither the advertised QC nor TC is newer than local state.
    IgnoreNotNewer,
    /// Both referenced certificates are already available locally and ready to verify.
    Ready,
    /// One or both referenced certificates are missing locally and should be fetched once.
    FetchMissing {
        need_qc: Option<B256>,
        need_tc: Option<B256>,
    },
}

/// Decide whether a received `SyncInfoRef` is newer and which referenced certificates must be fetched.
pub fn evaluate_sync_info_ref<S: Scheme>(
    m: &Bft<S>,
    info: &SyncInfoRef,
    has_qc: impl Fn(B256) -> bool,
    has_tc: impl Fn(B256) -> bool,
) -> SyncInfoRefAction {
    if m.highest_qc.proposed_block_info.round >= info.highest_qc_round
        && m.highest_tc.round >= info.highest_tc_round
    {
        return SyncInfoRefAction::IgnoreNotNewer;
    }
    let need_qc = (!info.highest_qc_hash.is_zero() && !has_qc(info.highest_qc_hash))
        .then_some(info.highest_qc_hash);
    let need_tc = (!info.highest_tc_hash.is_zero() && !has_tc(info.highest_tc_hash))
        .then_some(info.highest_tc_hash);
    if need_qc.is_none() && need_tc.is_none() {
        SyncInfoRefAction::Ready
    } else {
        SyncInfoRefAction::FetchMissing { need_qc, need_tc }
    }
}

#[cfg(test)]
mod v06_syncinfo_ref_tests {
    use alloy_primitives::Bytes;
    use alloy_rlp::Decodable;

    use super::*;

    #[test]
    fn sync_info_ref_is_compact_and_round_trips() {
        let qc = QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(0x11),
                round: 50,
                number: 900,
            },
            signatures: (0..73u8).map(|i| Bytes::from(vec![i; 64])).collect(),
            gap_number: 450,
        };
        let tc = TimeoutCert {
            round: 51,
            signatures: (0..73u8).map(|i| Bytes::from(vec![i; 64])).collect(),
            gap_number: 450,
        };
        let info = SyncInfoRef {
            highest_qc_round: qc.proposed_block_info.round,
            highest_qc_hash: quorum_cert_hash(&qc),
            highest_tc_round: tc.round,
            highest_tc_hash: timeout_cert_hash(&tc),
        };
        let raw = alloy_rlp::encode(info);
        assert!(
            raw.len() < 128,
            "SyncInfoRef must stay compact, got {} B",
            raw.len()
        );
        let decoded = SyncInfoRef::decode(&mut raw.as_slice()).unwrap();
        assert_eq!(decoded, info);

        // Blank TC hashes to zero.
        let blank_tc = TimeoutCert {
            round: 0,
            signatures: Vec::new(),
            gap_number: 0,
        };
        assert_eq!(timeout_cert_hash(&blank_tc), B256::ZERO);
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn epoch_proof_sidecar_commitment_is_unchanged_by_ephemeral_tcs() {
        let h1 = B256::repeat_byte(0x01);
        let h2 = B256::repeat_byte(0x02);
        let headers_root = crate::v2::pq_epoch_prover::compute_headers_root(&[h1, h2]);
        let before =
            crate::v2::pq_epoch_prover::compute_epoch_sidecar_commitment(4, h2, headers_root);
        // Producing a TC hash for a timed-out round does not alter epoch proof inputs.
        let tc = TimeoutCert {
            round: 99,
            signatures: vec![Bytes::from(vec![0xaa; 64])],
            gap_number: 450,
        };
        assert!(!timeout_cert_hash(&tc).is_zero());
        let after =
            crate::v2::pq_epoch_prover::compute_epoch_sidecar_commitment(4, h2, headers_root);
        assert_eq!(before, after);
    }
}
