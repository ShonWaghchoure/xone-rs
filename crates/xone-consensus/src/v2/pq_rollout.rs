//! Operational rollout helpers for XDPoS post-quantum consensus white paper v0.6.
//!
//! Pure, deterministic functions with no I/O and no live-network activation:
//! * P1 hybrid-stage size, bandwidth, and verification CPU accounting ([`HybridOverheadModel`]);
//! * parameterized stake-registration readiness and fallback evaluation ([`evaluate_registration_readiness`]);
//! * external verifier (`eth_getProof` + `PQKeysRoot`) quorum key-set verification
//!   ([`pq_keys_root_storage_slot`], [`verify_external_checkpoint_keys`]).

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256};

use crate::v2::pq_keys_root::{verify_inclusion, ActiveKeyLeaf, InclusionProof};
use crate::v2::pq_registry_a1::{mapping_u64_slot, SLOT_PQ_KEYS_ROOT};

/// Basis-point denominator (100.00% = 10,000 bps).
pub const BPS_DENOMINATOR: u16 = 10_000;

/// Blocks per XDPoS V2 epoch (900 blocks at 2-second rounds = 1,800 s).
pub const EPOCH_BLOCKS: u64 = 900;

/// Blocks per day at 2-second rounds (43,200 blocks).
pub const BLOCKS_PER_DAY: u64 = 43_200;

/// Seconds in one day, used to derive blocks per day from `round_seconds`.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Input parameters for modeling P1 hybrid-stage (ECDSA + PQ) message size, bandwidth,
/// and verification CPU overhead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridOverheadModel {
    /// Active masternode committee size (e.g. 108).
    pub masternodes: u64,
    /// Quorum signatures carried in a QC (e.g. 73 for 108 masternodes).
    pub quorum_sigs: u64,
    /// Round duration in seconds (2 on XDPoS).
    pub round_seconds: u64,
    /// Classical ECDSA recoverable signature size in bytes (65).
    pub ecdsa_sig_bytes: u64,
    /// Post-quantum signature size in bytes (e.g. 3,309 for ML-DSA-65, 2,264 for 160-bit leanXMSS).
    pub pq_sig_bytes: u64,
    /// Base header bytes excluding the consensus signature payload.
    pub base_header_bytes: u64,
    /// Per-vote / per-timeout fixed metadata bytes (block info, round, signer index, framing).
    pub vote_metadata_bytes: u64,
    /// Sidecar envelope overhead bytes (bitmap, root, RLP framing).
    pub sidecar_framing_bytes: u64,
    /// Single ECDSA verification time in microseconds.
    pub ecdsa_verify_us: u64,
    /// Single PQ signature verification time in microseconds.
    pub pq_verify_us: u64,
}

/// Computed P1 hybrid-stage overhead figures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridOverheadReport {
    /// Size of one hybrid vote or timeout message (ECDSA + PQ + metadata) in bytes.
    pub hybrid_vote_bytes: u64,
    /// Size of one hybrid block seal (ECDSA + PQ) in bytes.
    pub hybrid_seal_bytes: u64,
    /// Size of one block sidecar carrying 1 seal + `quorum_sigs` QC votes + framing in bytes.
    pub sidecar_bytes: u64,
    /// Total header + sidecar bytes per block.
    pub block_consensus_bytes: u64,
    /// Total inbound vote gossip bytes per validator per round (all `masternodes` voting).
    pub round_vote_gossip_bytes: u64,
    /// Steady-state inbound vote gossip bandwidth in kilobytes/second (decimal, 1 kB = 1,000 B).
    pub inbound_vote_kbps: u64,
    /// Steady-state block + sidecar bytes per 900-block epoch.
    pub epoch_consensus_bytes: u64,
    /// Steady-state block + sidecar bytes per day (`86,400 / round_seconds` blocks).
    pub daily_consensus_bytes: u64,
    /// Verification CPU time in microseconds for 1 seal + `quorum_sigs` hybrid QC votes.
    pub qc_verify_us: u64,
}

impl HybridOverheadModel {
    /// Computes P1 hybrid-stage size, bandwidth, and verification CPU metrics using checked
    /// arithmetic. Returns `None` if `round_seconds == 0` or any multiplication overflows `u64`.
    pub fn compute(&self) -> Option<HybridOverheadReport> {
        if self.round_seconds == 0 {
            return None;
        }
        let hybrid_seal_bytes = self.ecdsa_sig_bytes.checked_add(self.pq_sig_bytes)?;
        let hybrid_vote_bytes = hybrid_seal_bytes.checked_add(self.vote_metadata_bytes)?;
        let qc_sigs_bytes = self.quorum_sigs.checked_mul(hybrid_seal_bytes)?;
        let sidecar_bytes = self
            .sidecar_framing_bytes
            .checked_add(hybrid_seal_bytes)?
            .checked_add(qc_sigs_bytes)?;
        let block_consensus_bytes = self.base_header_bytes.checked_add(sidecar_bytes)?;
        let round_vote_gossip_bytes = self.masternodes.checked_mul(hybrid_vote_bytes)?;
        let denom = self.round_seconds.checked_mul(1_000)?;
        let inbound_vote_kbps = round_vote_gossip_bytes / denom;
        let epoch_consensus_bytes = block_consensus_bytes.checked_mul(EPOCH_BLOCKS)?;
        // One block per `round_seconds`; `round_seconds == 0` is rejected above.
        let blocks_per_day = SECONDS_PER_DAY / self.round_seconds;
        let daily_consensus_bytes = block_consensus_bytes.checked_mul(blocks_per_day)?;
        let total_sigs = self.quorum_sigs.checked_add(1)?;
        let per_sig_us = self.ecdsa_verify_us.checked_add(self.pq_verify_us)?;
        let qc_verify_us = total_sigs.checked_mul(per_sig_us)?;
        Some(HybridOverheadReport {
            hybrid_vote_bytes,
            hybrid_seal_bytes,
            sidecar_bytes,
            block_consensus_bytes,
            round_vote_gossip_bytes,
            inbound_vote_kbps,
            epoch_consensus_bytes,
            daily_consensus_bytes,
            qc_verify_us,
        })
    }
}

/// Policy describing what happens if registered PQ stake is below the planned P1 threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackPolicy {
    /// Delay P1 activation and stay in P0 (ECDSA-only consensus) until the next readiness check.
    DeferP1,
    /// Activate P1 with registered validators only if at least `min_quorum_validators` are
    /// registered; otherwise defer P1.
    ProceedWithRegisteredOnly { min_quorum_validators: usize },
}

/// Snapshot of candidate PQ key registration at a readiness check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeRegistrationInput {
    pub registered_stake: u128,
    pub total_stake: u128,
    pub registered_validators: usize,
    pub total_validators: usize,
}

/// Result of evaluating PQ key registration against a caller-supplied threshold (in basis points).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationReadinessOutcome {
    /// Registered stake meets or exceeds `threshold_bps`: ready for P1.
    ReadyForP1 {
        registered_bps: u16,
        threshold_bps: u16,
    },
    /// Below `threshold_bps`, but policy permits starting with registered validators only.
    ProceedRegisteredOnly {
        registered_bps: u16,
        threshold_bps: u16,
        registered_validators: usize,
        unregistered_validators: usize,
    },
    /// Below `threshold_bps` (or invalid/zero stake): defer P1 activation.
    Deferred {
        registered_bps: u16,
        threshold_bps: u16,
        unregistered_stake: u128,
    },
}

/// Evaluates stake-weighted PQ key registration against an explicit `threshold_bps` (0..=10,000).
///
/// Does not hardcode any live-network activation threshold; callers supply both `threshold_bps`
/// and `policy` once an owner decision is recorded.
pub fn evaluate_registration_readiness(
    input: StakeRegistrationInput,
    threshold_bps: u16,
    policy: FallbackPolicy,
) -> RegistrationReadinessOutcome {
    let clamped_threshold = threshold_bps.min(BPS_DENOMINATOR);
    if input.total_stake == 0 || input.registered_stake > input.total_stake {
        return RegistrationReadinessOutcome::Deferred {
            registered_bps: 0,
            threshold_bps: clamped_threshold,
            unregistered_stake: input.total_stake.saturating_sub(input.registered_stake),
        };
    }
    let scaled = input
        .registered_stake
        .saturating_mul(u128::from(BPS_DENOMINATOR));
    let bps_u128 = scaled / input.total_stake;
    let registered_bps = u16::try_from(bps_u128).unwrap_or(BPS_DENOMINATOR);
    if registered_bps >= clamped_threshold {
        return RegistrationReadinessOutcome::ReadyForP1 {
            registered_bps,
            threshold_bps: clamped_threshold,
        };
    }
    match policy {
        FallbackPolicy::DeferP1 => RegistrationReadinessOutcome::Deferred {
            registered_bps,
            threshold_bps: clamped_threshold,
            unregistered_stake: input.total_stake.saturating_sub(input.registered_stake),
        },
        FallbackPolicy::ProceedWithRegisteredOnly {
            min_quorum_validators,
        } => {
            // Fail closed: a zero minimum quorum or zero registered validators never proceeds.
            if min_quorum_validators > 0
                && input.registered_validators > 0
                && input.registered_validators >= min_quorum_validators
                && input.registered_validators <= input.total_validators
            {
                RegistrationReadinessOutcome::ProceedRegisteredOnly {
                    registered_bps,
                    threshold_bps: clamped_threshold,
                    registered_validators: input.registered_validators,
                    unregistered_validators: input
                        .total_validators
                        .saturating_sub(input.registered_validators),
                }
            } else {
                RegistrationReadinessOutcome::Deferred {
                    registered_bps,
                    threshold_bps: clamped_threshold,
                    unregistered_stake: input.total_stake.saturating_sub(input.registered_stake),
                }
            }
        }
    }
}

/// Returns the deterministic EVM storage slot of `PQRegistry.pqKeysRoot[epoch]` for use with
/// `eth_getProof` by light clients, bridges, and subnet checkpoint verifiers.
pub fn pq_keys_root_storage_slot(epoch: u64) -> B256 {
    mapping_u64_slot(epoch, SLOT_PQ_KEYS_ROOT)
}

/// One signer's active PQ key and its Merkle inclusion proof against `PQRegistry.pqKeysRoot[epoch]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerKeyProof {
    pub leaf: ActiveKeyLeaf,
    pub proof: InclusionProof,
}

/// Errors returned when an external verifier checks a quorum of PQ signer keys against
/// an `eth_getProof`-authenticated `epoch_keys_root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExternalVerifyError {
    #[error("epoch keys root is zero")]
    ZeroRoot,
    #[error("quorum requirement is zero")]
    ZeroQuorum,
    #[error("duplicate candidate address {0} in checkpoint signer set")]
    DuplicateSigner(Address),
    #[error("signer {0} failed Merkle inclusion proof against epoch keys root")]
    InvalidKeyProof(Address),
    #[error("only {verified} valid distinct signers, need at least {required}")]
    InsufficientQuorum { verified: usize, required: usize },
}

/// Verifies that a set of QC signers presented to a light client, bridge, or subnet checkpoint
/// contract consists of at least `quorum_required` distinct candidates whose active PQ keys are
/// committed in `epoch_keys_root` (proven via `eth_getProof` on [`pq_keys_root_storage_slot`]).
pub fn verify_external_checkpoint_keys(
    epoch_keys_root: B256,
    quorum_required: usize,
    signers: &[SignerKeyProof],
) -> Result<usize, ExternalVerifyError> {
    if epoch_keys_root.is_zero() {
        return Err(ExternalVerifyError::ZeroRoot);
    }
    if quorum_required == 0 {
        return Err(ExternalVerifyError::ZeroQuorum);
    }
    let mut seen = BTreeSet::new();
    for item in signers {
        if !seen.insert(item.leaf.candidate) {
            return Err(ExternalVerifyError::DuplicateSigner(item.leaf.candidate));
        }
        if !verify_inclusion(epoch_keys_root, &item.leaf, &item.proof) {
            return Err(ExternalVerifyError::InvalidKeyProof(item.leaf.candidate));
        }
    }
    if seen.len() < quorum_required {
        return Err(ExternalVerifyError::InsufficientQuorum {
            verified: seen.len(),
            required: quorum_required,
        });
    }
    Ok(seen.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_overhead_scales_monotonically_with_pq_sig_size() {
        let base = HybridOverheadModel {
            masternodes: 108,
            quorum_sigs: 73,
            round_seconds: 2,
            ecdsa_sig_bytes: 65,
            pq_sig_bytes: 0,
            base_header_bytes: 600,
            vote_metadata_bytes: 128,
            sidecar_framing_bytes: 64,
            ecdsa_verify_us: 40,
            pq_verify_us: 0,
        };
        let xmss = HybridOverheadModel {
            pq_sig_bytes: 3_000,
            pq_verify_us: 200,
            ..base
        };
        let mldsa65 = HybridOverheadModel {
            pq_sig_bytes: 3_309,
            pq_verify_us: 150,
            ..base
        };
        let r_base = base.compute().ok_or(()).unwrap_or_else(|()| panic!("base"));
        let r_xmss = xmss.compute().ok_or(()).unwrap_or_else(|()| panic!("xmss"));
        let r_mldsa = mldsa65
            .compute()
            .ok_or(())
            .unwrap_or_else(|()| panic!("mldsa"));

        assert!(r_xmss.sidecar_bytes > r_base.sidecar_bytes);
        assert!(r_mldsa.sidecar_bytes > r_xmss.sidecar_bytes);
        assert_eq!(r_xmss.hybrid_seal_bytes, 3_065);
        assert_eq!(r_xmss.qc_verify_us, 74 * 240);
        assert!(HybridOverheadModel {
            round_seconds: 0,
            ..base
        }
        .compute()
        .is_none());
    }

    #[test]
    fn registration_readiness_enforces_exact_threshold_and_fallback() {
        let at_90 = StakeRegistrationInput {
            registered_stake: 9_000,
            total_stake: 10_000,
            registered_validators: 97,
            total_validators: 108,
        };
        assert_eq!(
            evaluate_registration_readiness(at_90, 9_000, FallbackPolicy::DeferP1),
            RegistrationReadinessOutcome::ReadyForP1 {
                registered_bps: 9_000,
                threshold_bps: 9_000,
            }
        );

        let below_90 = StakeRegistrationInput {
            registered_stake: 8_999,
            total_stake: 10_000,
            registered_validators: 80,
            total_validators: 108,
        };
        assert_eq!(
            evaluate_registration_readiness(below_90, 9_000, FallbackPolicy::DeferP1),
            RegistrationReadinessOutcome::Deferred {
                registered_bps: 8_999,
                threshold_bps: 9_000,
                unregistered_stake: 1_001,
            }
        );
        assert_eq!(
            evaluate_registration_readiness(
                below_90,
                9_000,
                FallbackPolicy::ProceedWithRegisteredOnly {
                    min_quorum_validators: 73,
                }
            ),
            RegistrationReadinessOutcome::ProceedRegisteredOnly {
                registered_bps: 8_999,
                threshold_bps: 9_000,
                registered_validators: 80,
                unregistered_validators: 28,
            }
        );
        assert_eq!(
            evaluate_registration_readiness(
                StakeRegistrationInput {
                    registered_stake: 0,
                    total_stake: 0,
                    registered_validators: 0,
                    total_validators: 0,
                },
                9_000,
                FallbackPolicy::DeferP1
            ),
            RegistrationReadinessOutcome::Deferred {
                registered_bps: 0,
                threshold_bps: 9_000,
                unregistered_stake: 0,
            }
        );
    }

    #[test]
    fn daily_consensus_bytes_scales_with_round_seconds() {
        let base = HybridOverheadModel {
            masternodes: 108,
            quorum_sigs: 73,
            round_seconds: 2,
            ecdsa_sig_bytes: 65,
            pq_sig_bytes: 3_000,
            base_header_bytes: 600,
            vote_metadata_bytes: 128,
            sidecar_framing_bytes: 64,
            ecdsa_verify_us: 40,
            pq_verify_us: 200,
        };
        let two = base.compute().unwrap_or_else(|| panic!("2 s"));
        assert_eq!(two.block_consensus_bytes, 227_474);
        assert_eq!(two.daily_consensus_bytes, 227_474 * BLOCKS_PER_DAY);

        // 4 s rounds halve the blocks per day (21,600).
        let four = HybridOverheadModel {
            round_seconds: 4,
            ..base
        }
        .compute()
        .unwrap_or_else(|| panic!("4 s"));
        assert_eq!(four.block_consensus_bytes, two.block_consensus_bytes);
        assert_eq!(four.daily_consensus_bytes, 227_474 * (SECONDS_PER_DAY / 4));
        assert_eq!(four.daily_consensus_bytes * 2, two.daily_consensus_bytes);

        // 1 s rounds double the blocks per day (86,400).
        let one = HybridOverheadModel {
            round_seconds: 1,
            ..base
        }
        .compute()
        .unwrap_or_else(|| panic!("1 s"));
        assert_eq!(one.daily_consensus_bytes, 227_474 * SECONDS_PER_DAY);
    }

    #[test]
    fn registration_readiness_boundary_inputs_fail_closed() {
        let below_90 = StakeRegistrationInput {
            registered_stake: 8_999,
            total_stake: 10_000,
            registered_validators: 80,
            total_validators: 108,
        };
        let proceed_73 = FallbackPolicy::ProceedWithRegisteredOnly {
            min_quorum_validators: 73,
        };

        // registered_stake > total_stake is invalid input: deferred.
        assert_eq!(
            evaluate_registration_readiness(
                StakeRegistrationInput {
                    registered_stake: 10_001,
                    ..below_90
                },
                9_000,
                proceed_73
            ),
            RegistrationReadinessOutcome::Deferred {
                registered_bps: 0,
                threshold_bps: 9_000,
                unregistered_stake: 0,
            }
        );

        // threshold_bps above 10,000 is clamped to 10,000: 100% registered is ready,
        // and below 100% with DeferP1 is deferred against the clamped threshold.
        let all = StakeRegistrationInput {
            registered_stake: 10_000,
            registered_validators: 108,
            ..below_90
        };
        assert_eq!(
            evaluate_registration_readiness(all, 10_001, FallbackPolicy::DeferP1),
            RegistrationReadinessOutcome::ReadyForP1 {
                registered_bps: 10_000,
                threshold_bps: 10_000,
            }
        );
        assert_eq!(
            evaluate_registration_readiness(below_90, u16::MAX, FallbackPolicy::DeferP1),
            RegistrationReadinessOutcome::Deferred {
                registered_bps: 8_999,
                threshold_bps: 10_000,
                unregistered_stake: 1_001,
            }
        );

        // min_quorum_validators == 0 never proceeds, even with registered validators.
        let zero_min = FallbackPolicy::ProceedWithRegisteredOnly {
            min_quorum_validators: 0,
        };
        assert_eq!(
            evaluate_registration_readiness(below_90, 9_000, zero_min),
            RegistrationReadinessOutcome::Deferred {
                registered_bps: 8_999,
                threshold_bps: 9_000,
                unregistered_stake: 1_001,
            }
        );
        // min_quorum_validators == 0 with zero registered validators fails closed too.
        assert_eq!(
            evaluate_registration_readiness(
                StakeRegistrationInput {
                    registered_stake: 0,
                    registered_validators: 0,
                    ..below_90
                },
                9_000,
                zero_min
            ),
            RegistrationReadinessOutcome::Deferred {
                registered_bps: 0,
                threshold_bps: 9_000,
                unregistered_stake: 10_000,
            }
        );
        // A non-zero minimum with zero registered validators fails closed.
        assert_eq!(
            evaluate_registration_readiness(
                StakeRegistrationInput {
                    registered_stake: 0,
                    registered_validators: 0,
                    ..below_90
                },
                9_000,
                FallbackPolicy::ProceedWithRegisteredOnly {
                    min_quorum_validators: 1,
                }
            ),
            RegistrationReadinessOutcome::Deferred {
                registered_bps: 0,
                threshold_bps: 9_000,
                unregistered_stake: 10_000,
            }
        );
    }

    #[test]
    fn external_verifier_rejects_zero_quorum() {
        let root = B256::repeat_byte(0x11);
        assert_eq!(
            verify_external_checkpoint_keys(root, 0, &[]),
            Err(ExternalVerifyError::ZeroQuorum)
        );
    }
}
