//! Integration tests for WP v0.6 operational rollout helpers:
//! P1 hybrid overhead accounting, registration threshold fallback, and external
//! `eth_getProof` + `PQKeysRoot` quorum key verification.

use alloy_primitives::{keccak256, Address, B256};
use xone_consensus::v2::pq_keys_root::{pq_keys_root, prove_inclusion, ActiveKeyLeaf};
use xone_consensus::v2::pq_rollout::{
    evaluate_registration_readiness, pq_keys_root_storage_slot, verify_external_checkpoint_keys,
    ExternalVerifyError, FallbackPolicy, HybridOverheadModel, RegistrationReadinessOutcome,
    SignerKeyProof, StakeRegistrationInput,
};

fn sample_committee(n: usize) -> Vec<ActiveKeyLeaf> {
    (1..=n)
        .map(|i| {
            let mut addr = [0u8; 20];
            let idx = u16::try_from(i).unwrap_or(0);
            addr[18..20].copy_from_slice(&idx.to_be_bytes());
            ActiveKeyLeaf {
                candidate: Address::from(addr),
                scheme_id: 0x0016,
                active_pk: vec![u8::try_from(i % 251).unwrap_or(1); 40],
            }
        })
        .collect()
}

#[test]
fn external_verifier_checks_73_of_108_quorum_against_pq_keys_root() {
    let committee = sample_committee(108);
    let root = pq_keys_root(&committee).unwrap_or_else(|e| panic!("root: {e}"));
    // Exact storage slot: keccak256(abi.encode(uint256(epoch), uint256(7))).
    let expected_slot = |epoch: u64| {
        let mut buf = [0u8; 64];
        buf[24..32].copy_from_slice(&epoch.to_be_bytes());
        buf[56..64].copy_from_slice(&7u64.to_be_bytes());
        keccak256(buf)
    };
    assert_eq!(pq_keys_root_storage_slot(1), expected_slot(1));
    assert_eq!(pq_keys_root_storage_slot(2), expected_slot(2));

    let quorum_proofs: Vec<SignerKeyProof> = committee
        .iter()
        .take(73)
        .map(|leaf| {
            let (r, proof) = prove_inclusion(&committee, leaf.candidate)
                .unwrap_or_else(|e| panic!("prove: {e}"));
            assert_eq!(r, root);
            SignerKeyProof {
                leaf: leaf.clone(),
                proof,
            }
        })
        .collect();

    assert_eq!(
        verify_external_checkpoint_keys(root, 73, &quorum_proofs),
        Ok(73)
    );

    // 72 signers fails quorum check.
    assert_eq!(
        verify_external_checkpoint_keys(root, 73, &quorum_proofs[..72]),
        Err(ExternalVerifyError::InsufficientQuorum {
            verified: 72,
            required: 73,
        })
    );

    // Duplicate candidate fails closed.
    let mut dup = quorum_proofs.clone();
    dup[72] = quorum_proofs[0].clone();
    assert_eq!(
        verify_external_checkpoint_keys(root, 73, &dup),
        Err(ExternalVerifyError::DuplicateSigner(
            quorum_proofs[0].leaf.candidate
        ))
    );

    // Tampered key fails inclusion proof.
    let mut tampered = quorum_proofs.clone();
    tampered[0].leaf.active_pk[0] ^= 0xff;
    assert_eq!(
        verify_external_checkpoint_keys(root, 73, &tampered),
        Err(ExternalVerifyError::InvalidKeyProof(
            tampered[0].leaf.candidate
        ))
    );

    // Zero root fails closed.
    assert_eq!(
        verify_external_checkpoint_keys(B256::ZERO, 73, &quorum_proofs),
        Err(ExternalVerifyError::ZeroRoot)
    );
}

#[test]
fn p1_hybrid_overhead_models_ml_dsa_65_and_xmss_budgets() {
    let xmss_3k = HybridOverheadModel {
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
    }
    .compute()
    .unwrap_or_else(|| panic!("xmss model"));

    // 1 seal + 73 QC votes = 74 * 3,065 + 64 = 226,874 B sidecar.
    assert_eq!(xmss_3k.sidecar_bytes, 226_874);
    // 108 * (3,065 + 128) = 344,844 B per 2 s round => 172 kB/s inbound vote gossip.
    assert_eq!(xmss_3k.inbound_vote_kbps, 172);
    assert_eq!(xmss_3k.qc_verify_us, 17_760);
}

#[test]
fn below_threshold_fallback_never_activates_without_quorum() {
    let low = StakeRegistrationInput {
        registered_stake: 60_000_000,
        total_stake: 100_000_000,
        registered_validators: 65,
        total_validators: 108,
    };
    assert_eq!(
        evaluate_registration_readiness(
            low,
            9_000,
            FallbackPolicy::ProceedWithRegisteredOnly {
                min_quorum_validators: 73,
            }
        ),
        RegistrationReadinessOutcome::Deferred {
            registered_bps: 6_000,
            threshold_bps: 9_000,
            unregistered_stake: 40_000_000,
        }
    );
}
