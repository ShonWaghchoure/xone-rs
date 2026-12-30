//! Validator signing safety hardening tests (WP v0.6 sections 7.2.3, 8.3 and 10).
//!
//! Covers:
//! - Proactive remaining-leaf exhaustion alerting and pre-exhaustion safety stop margin.
//! - Live inbound double-sign monitor (peer equivocation, self-conflict vs SafetyRecord,
//!   idempotent re-broadcasts, and bounded round eviction).
//! - Post-sign self-verification refusal on corrupted signatures (pq-profiles-lab & pq-devnet).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{Address, B256};
use xone_consensus::v2::cert::timeout_digest;
use xone_consensus::v2::safety::{
    decide, DoubleSignMonitor, Intent, Kind, LeafAlertLevel, LeafAllowancePolicy,
    ObservedConsensusMsg, SafetyRecord, Slot,
};
use xone_primitives::Durability;

#[test]
fn proactive_leaf_exhaustion_policy_crosses_all_tiers_and_stops_before_zero() {
    let policy = LeafAllowancePolicy {
        warn_below_pct_bps: 1_000,          // 10%
        critical_below_pct_bps: 100,        // 1%
        warn_below_seconds: 30 * 86_400,    // 30 days
        critical_below_seconds: 7 * 86_400, // 7 days
        leaves_per_round: 3,
        round_period_secs: 2,
        safety_stop_margin: 1_000,
    };

    let total = 1u64 << 26; // 67,108,864 leaves (~1.4 years at 3 leaves / 2s)
    let healthy = policy.evaluate(total, 1_000_000);
    assert_eq!(healthy.alert_level, LeafAlertLevel::Ok);
    assert!(!healthy.safety_stop_triggered);
    assert!(healthy.estimated_remaining_seconds > 30 * 86_400);

    // 8% remaining -> Warning
    let warn = policy.evaluate(total, total - (total * 8 / 100));
    assert_eq!(warn.alert_level, LeafAlertLevel::Warning);
    assert!(!warn.safety_stop_triggered);

    // 0.5% remaining -> Critical
    let crit = policy.evaluate(total, total - (total / 200));
    assert_eq!(crit.alert_level, LeafAlertLevel::Critical);
    assert!(!crit.safety_stop_triggered);

    // At safety_stop_margin (1,000 leaves left) -> Exhausted + safety_stop_triggered
    let stop = policy.evaluate(total, total - 1_000);
    assert_eq!(stop.alert_level, LeafAlertLevel::Exhausted);
    assert!(stop.safety_stop_triggered);
}

#[test]
fn double_sign_monitor_covers_vote_timeout_seal_and_standby_self_conflict() {
    let self_id = Address::repeat_byte(0x01);
    let peer_id = Address::repeat_byte(0x02);
    let mut monitor = DoubleSignMonitor::new(Some(self_id), 8);

    // Distinct kinds (Vote vs Timeout vs Propose) on the same round do not conflict.
    for kind in [Kind::Vote, Kind::Timeout, Kind::Propose] {
        let m = ObservedConsensusMsg {
            signer: peer_id,
            round: 100,
            kind,
            digest: B256::repeat_byte(0x11),
            payload: vec![1],
        };
        assert!(monitor.observe_verified(m, None).is_none());
    }

    // Conflicting seal on round 100 triggers peer equivocation alarm without self-halt.
    let bad_seal = ObservedConsensusMsg {
        signer: peer_id,
        round: 100,
        kind: Kind::Propose,
        digest: B256::repeat_byte(0x22),
        payload: vec![2],
    };
    let alarm = monitor
        .observe_verified(bad_seal, None)
        .expect("seal conflict");
    assert_eq!(alarm.kind, Kind::Propose);
    assert!(!alarm.is_self);
    assert!(!monitor.halt_recommended());

    // Standby validator signing a conflicting vote with our identity triggers immediate halt.
    let mut rec = SafetyRecord::new(self_id);
    rec.signed[0] = Slot {
        round: 101,
        digest: B256::repeat_byte(0xaa),
    };
    let rogue_vote = ObservedConsensusMsg {
        signer: self_id,
        round: 101,
        kind: Kind::Vote,
        digest: B256::repeat_byte(0xbb),
        payload: vec![9],
    };
    let self_alarm = monitor
        .observe_verified(rogue_vote, Some(&rec))
        .expect("self vote conflict");
    assert!(self_alarm.is_self);
    assert!(self_alarm.conflicts_with_local_record);
    assert!(monitor.halt_recommended());
    assert_eq!(monitor.alarms_emitted(), 2);
    assert_eq!(monitor.self_alarms_emitted(), 1);
}

const GAP_ROUND: u64 = 846_000;

fn observed(signer: Address, kind: Kind, digest: B256) -> ObservedConsensusMsg {
    ObservedConsensusMsg {
        signer,
        round: GAP_ROUND,
        kind,
        digest,
        payload: vec![],
    }
}

/// The records `decide` returns when a late epoch block moves the gap: one per digest, in order.
fn timeouts_signed(me: Address, digests: &[B256]) -> Vec<SafetyRecord> {
    let mut rec = SafetyRecord::new(me);
    digests
        .iter()
        .map(|d| {
            let intent = Intent::new(Kind::Timeout, GAP_ROUND, *d);
            rec = decide(&rec, &intent, Durability::Durable).expect("a gap change is signed");
            rec.clone()
        })
        .collect()
}

#[test]
fn a_relayed_first_timeout_does_not_halt_after_the_gap_changed() {
    let me = Address::repeat_byte(0x11);
    let d1 = timeout_digest(GAP_ROUND, 850_950);
    let d2 = timeout_digest(GAP_ROUND, 851_850);
    assert_ne!(d1, d2, "two gaps give two digests");
    let recs = timeouts_signed(me, &[d1, d2]);

    let mut mon = DoubleSignMonitor::new(Some(me), 256);
    let alarm = mon.observe_verified_at(
        observed(me, Kind::Timeout, d1),
        Some(&recs[1]),
        Some(GAP_ROUND),
    );
    assert!(alarm.is_none(), "honest gap-change timeout must not alarm");
    assert!(!mon.halt_recommended());
}

#[test]
fn timeouts_of_two_gaps_do_not_alarm_when_the_first_returns_before_the_second_is_signed() {
    let me = Address::repeat_byte(0x11);
    let d1 = timeout_digest(GAP_ROUND, 850_950);
    let d2 = timeout_digest(GAP_ROUND, 851_850);
    // three signatures: decide also signs the first gap again after the second
    let recs = timeouts_signed(me, &[d1, d2, d1]);

    for with_record in [true, false] {
        let mut mon = DoubleSignMonitor::new(Some(me), 256);
        for (d, rec) in [d1, d2, d1].into_iter().zip(&recs) {
            let alarm = mon.observe_verified_at(
                observed(me, Kind::Timeout, d),
                with_record.then_some(rec),
                Some(GAP_ROUND),
            );
            assert!(alarm.is_none(), "record given: {with_record}");
        }
        assert!(!mon.halt_recommended());
        assert_eq!(mon.alarms_emitted(), 0);
    }
}

#[test]
fn a_peer_with_timeouts_of_two_gaps_is_not_reported() {
    let peer = Address::repeat_byte(0x22);
    let mut mon = DoubleSignMonitor::new(Some(Address::repeat_byte(0x11)), 256);
    for gap in [850_950, 851_850, 852_750] {
        let m = observed(peer, Kind::Timeout, timeout_digest(GAP_ROUND, gap));
        assert!(mon.observe_verified_at(m, None, Some(GAP_ROUND)).is_none());
    }
    assert_eq!(mon.alarms_emitted(), 0);
    assert_eq!(mon.tracked_rounds(), 0, "timeouts take no window memory");
}

#[test]
fn two_votes_or_two_seals_of_our_key_still_halt_after_gap_change_timeouts() {
    let me = Address::repeat_byte(0x11);
    let (d1, d2) = (
        timeout_digest(GAP_ROUND, 850_950),
        timeout_digest(GAP_ROUND, 851_850),
    );
    let (ours, rogue) = (B256::repeat_byte(0xaa), B256::repeat_byte(0xbb));
    let timed_out = timeouts_signed(me, &[d1, d2]).remove(1);

    for kind in [Kind::Vote, Kind::Propose] {
        let signed = decide(
            &timed_out,
            &Intent::new(kind, GAP_ROUND, ours),
            Durability::Durable,
        )
        .expect("one digest of this kind is signed");
        assert!(decide(
            &signed,
            &Intent::new(kind, GAP_ROUND, rogue),
            Durability::Durable
        )
        .is_err());

        for (first, second) in [(ours, rogue), (rogue, ours)] {
            for rec in [Some(&signed), None] {
                let mut mon = DoubleSignMonitor::new(Some(me), 256);
                for d in [d1, d2] {
                    let m = observed(me, Kind::Timeout, d);
                    assert!(mon.observe_verified_at(m, rec, Some(GAP_ROUND)).is_none());
                }
                let hits = [first, second].map(|d| {
                    mon.observe_verified_at(observed(me, kind, d), rec, Some(GAP_ROUND))
                        .is_some()
                });
                assert!(hits.contains(&true), "{kind:?} record {}", rec.is_some());
                assert!(mon.halt_recommended());
                assert!(mon.self_alarms_emitted() >= 1);
            }
        }
    }
}

#[cfg(feature = "pq-devnet")]
mod pq_devnet_tests {
    use alloy_primitives::{Address, Bytes, B256, U256};
    use xone_chainspec::Network;
    use xone_consensus::v2::{hybrid::BackupKey, pq_equivocation};
    use xone_primitives::{BlockInfo, Vote};

    #[test]
    fn backup_key_self_verification_accepts_valid_and_rejects_corrupted_sig() {
        let key = BackupKey::from_secret(&[0x42u8; 48]);
        let msg = b"xone-v06-post-sign-self-verify-test";
        let mut sig = key.sign(msg).expect("slh-dsa sign");
        assert!(key.verifies(msg, &sig));

        // Flipping a single byte must fail post-sign self-verification.
        sig[0] ^= 0x01;
        assert!(!key.verifies(msg, &sig));
    }

    #[test]
    fn verify_single_vote_rejects_forged_signature_before_monitor() {
        let mut spec = Network::Devnet.spec();
        spec.set_pq_devnet(true);
        let forged = Vote {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(0x11),
                round: 50,
                number: 50,
            },
            signature: Bytes::from(vec![0xdeu8; 100]),
            gap_number: 450,
        };
        let res =
            pq_equivocation::verify_single_vote(&spec, &forged, |_| U256::ZERO, &[Address::ZERO]);
        assert!(res.is_err(), "forged vote must never pass verification");
    }
}

#[cfg(feature = "pq-profiles-lab")]
mod pq_profiles_lab_tests {
    use alloy_primitives::{keccak256, Address, Bytes, B256};
    use k256::ecdsa::SigningKey;
    use std::sync::{Arc, Mutex};
    use xone_chainspec::{
        ChainSpec, LeafRule as RowRule, MissingInputs, Network, PqKeyRow, PqPair, PqProfile,
        RosterCheck, SwitchCommittee, TimeoutForm,
    };
    use xone_consensus::{
        unit::{Authorized, Backend, SafetyUnit, Sealer, SigningMode, UnitError},
        v2::{
            cert::vote_payload,
            pq_metrics,
            profile_sign::{ProfileSignError, ProfileSigner, Typed},
            safety::{Intent as SafetyIntent, LeafAllowancePolicy},
        },
    };
    use xone_pq_profile::{
        keys::{LeanKey, PqSigningKey, SignError},
        leaflog::LogStore,
        msg::Msg36,
    };
    use xone_primitives::{
        Ack, AlgorithmId, BlockInfo, Loaded, SafetyStore, Signature, StoreError,
    };

    #[derive(Clone, Default)]
    struct MemStore(Arc<Mutex<Option<Loaded>>>);

    impl SafetyStore for MemStore {
        fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
            *self.0.lock().unwrap() = Some(Loaded {
                intent: i.to_vec(),
                record: r.to_vec(),
            });
            Ok(Ack { seq: 0 })
        }
    }

    #[derive(Clone, Default)]
    struct MemLog(Arc<Mutex<Option<Vec<u8>>>>);

    impl LogStore for MemLog {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            self.0
                .lock()
                .unwrap()
                .get_or_insert_with(Vec::new)
                .extend_from_slice(bytes);
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn sync_dir(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct LocalEc(SigningKey);

    impl Backend for LocalEc {
        fn address(&self) -> Address {
            let pk = self.0.verifying_key().to_encoded_point(false);
            Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
        }
        fn sign(&self, auth: &Authorized<'_>) -> Result<Signature, UnitError> {
            let (sig, rec) = self
                .0
                .sign_prehash_recoverable(auth.digest().as_slice())
                .map_err(|e| UnitError::Sign(e.to_string()))?;
            let mut out = Vec::with_capacity(65);
            out.extend_from_slice(&sig.to_bytes());
            out.push(rec.to_byte());
            Ok(Signature {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: Bytes::from(out),
            })
        }
    }

    /// Faulty key wrapper that flips one byte of every generated signature to test
    /// post-sign self-verification refusal.
    struct CorruptingKey(LeanKey);

    impl PqSigningKey for CorruptingKey {
        fn key_range(&self) -> (u32, u32) {
            self.0.key_range()
        }
        fn public_key(&self) -> Vec<u8> {
            self.0.public_key()
        }
        fn sign_raw(&self, leaf: u32, m: &Msg36, ctx: &[u8]) -> Result<Vec<u8>, SignError> {
            let mut sig = self.0.sign_raw(leaf, m, ctx)?;
            sig[16] ^= 0xff;
            Ok(sig)
        }
    }

    fn build_spec(addr: Address, key: &LeanKey) -> Arc<ChainSpec> {
        let mut spec = Network::Net2040.spec();
        let chain_id = spec.chain_id;
        let keys = vec![PqKeyRow {
            address: addr,
            public_key: key.public_key().into(),
            leaves: Some((1, 14)),
            pop: Some(
                xone_pq_profile::pop::sign_pop(key, chain_id, 7, &addr.0 .0)
                    .unwrap()
                    .into(),
            ),
        }];
        let profile = PqProfile {
            profile_id: 7,
            fork_id: 11,
            pair: PqPair::EcdsaLeanXmss,
            timeout_form: TimeoutForm::WithGap,
            leaf_rule: RowRule::Fixed {
                origin_round: 1_800,
                stride: 3,
            },
            switch_committee: SwitchCommittee::HeadView,
            roster: RosterCheck::SetOnly,
            missing_inputs: MissingInputs::PendingNotCounted,
            keyset_version: 1,
            keyset_hash: PqProfile::compute_keyset_hash(&keys),
            keys,
            next_keysets: Vec::new(),
        };
        spec.pq_profile = Some(profile);
        Arc::new(spec)
    }

    type DiskState = (Option<Loaded>, Option<Vec<u8>>);

    /// The safety record and the leaf log of one validator, with the state after every write:
    /// each is a kill point.
    #[derive(Clone, Default)]
    struct Disk(Arc<Mutex<(DiskState, Vec<DiskState>)>>);

    struct TracedRecord(Disk);
    struct TracedLog(Disk);

    impl SafetyStore for TracedRecord {
        fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
            Ok(self.0 .0.lock().unwrap().0 .0.clone())
        }
        fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
            let mut d = self.0 .0.lock().unwrap();
            d.0 .0 = Some(Loaded {
                intent: i.to_vec(),
                record: r.to_vec(),
            });
            let now = d.0.clone();
            d.1.push(now);
            Ok(Ack { seq: 0 })
        }
    }

    impl LogStore for TracedLog {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.0 .0.lock().unwrap().0 .1.clone())
        }
        fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            let mut d = self.0 .0.lock().unwrap();
            d.0 .1.get_or_insert_with(Vec::new).extend_from_slice(bytes);
            let now = d.0.clone();
            d.1.push(now);
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn sync_dir(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A kill after any write of a profile signature (safety record or leaf log) leaves a
    /// state the signer starts from without an operator (no LeafLogLost, no LeafLogBehind), and
    /// once the leaf is reserved or the record names the round, another message at that leaf is
    /// refused.
    #[test]
    fn no_kill_point_of_a_profile_signature_leaves_the_record_ahead_of_its_leaf_log() {
        use xone_consensus::v2::safety::SafetyRecord;
        let ec = || LocalEc(SigningKey::from_bytes(&[0x38u8; 32].into()).unwrap());
        let lean = || LeanKey::pruned(&[0x57u8; 32], 0, 14).unwrap();
        let spec = build_spec(ec().address(), &lean());
        let vote = |b: u8| {
            let info = BlockInfo {
                hash: B256::repeat_byte(b),
                round: 1_800,
                number: 1_800,
            };
            let payload = vote_payload(&info, 1_350);
            let intent = SafetyIntent::vote(1_800, keccak256(&payload), 0, true);
            (intent, Typed::Vote { info, gap: 1_350 }, payload)
        };

        let disk = Disk::default();
        let signer = ProfileSigner::new(
            spec.clone(),
            Box::new(lean()),
            Box::new(TracedLog(disk.clone())),
        )
        .unwrap();
        let mut unit = SafetyUnit::open_or_init(TracedRecord(disk.clone()), ec(), 0).unwrap();
        unit.set_profile(signer).unwrap();
        let (i, t, p) = vote(0xab);
        unit.sign_typed(i, &t, &p, None, SigningMode::HybridPrimary)
            .expect("the first vote");

        let states = disk.0.lock().unwrap().1.clone();
        assert!(states.len() >= 4, "{} writes", states.len());
        for (k, (rec, log)) in states.into_iter().enumerate() {
            let reserved = log.as_ref().is_some_and(|l| {
                String::from_utf8_lossy(l)
                    .lines()
                    .any(|x| x.starts_with("R "))
            });
            let recorded = rec
                .as_ref()
                .is_some_and(|l| SafetyRecord::decode(&l.record).unwrap().signed[0].round == 1_800);
            let mut u =
                SafetyUnit::open_or_init(MemStore(Arc::new(Mutex::new(rec))), ec(), 0).unwrap();
            let s = ProfileSigner::new(
                spec.clone(),
                Box::new(lean()),
                Box::new(MemLog(Arc::new(Mutex::new(log)))),
            )
            .unwrap();
            u.set_profile(s).unwrap_or_else(|e| {
                panic!("kill point {k}: no restart without an operator: {e:?}")
            });
            if reserved || recorded {
                let (i2, t2, p2) = vote(0xcd);
                assert!(
                    u.sign_typed(i2, &t2, &p2, None, SigningMode::HybridPrimary)
                        .is_err(),
                    "kill point {k}: a second message at a used leaf"
                );
            }
        }
    }

    #[test]
    fn profile_signer_refuses_corrupted_signature_on_self_verify() {
        let ec = LocalEc(SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap());
        let addr = ec.address();
        let lean = LeanKey::pruned(&[0x55u8; 32], 0, 14).unwrap();
        let spec = build_spec(addr, &lean);

        let signer = ProfileSigner::new(
            spec,
            Box::new(CorruptingKey(lean)),
            Box::new(MemLog::default()),
        )
        .unwrap();
        let mut unit = SafetyUnit::open_or_init(MemStore::default(), ec, 0).unwrap();
        unit.set_profile(signer).unwrap();

        let info = BlockInfo {
            hash: B256::repeat_byte(0xab),
            round: 1_800,
            number: 1_800,
        };
        let gap = 1_350;
        let payload = vote_payload(&info, gap);
        let intent = SafetyIntent::vote(1_800, keccak256(&payload), 0, true);
        let typed = Typed::Vote { info, gap };

        let before = pq_metrics::snapshot().self_verify_failures;
        let err = unit
            .sign_typed(intent, &typed, &payload, None, SigningMode::HybridPrimary)
            .unwrap_err();
        assert!(
            matches!(err, UnitError::Profile(ProfileSignError::SelfVerifyFailed)),
            "expected SelfVerifyFailed, got {err:?}"
        );
        assert!(pq_metrics::snapshot().self_verify_failures > before);
    }

    #[test]
    fn profile_signer_enforces_pre_exhaustion_safety_margin() {
        let ec = LocalEc(SigningKey::from_bytes(&[0x34u8; 32].into()).unwrap());
        let addr = ec.address();
        let lean = LeanKey::pruned(&[0x56u8; 32], 0, 14).unwrap();
        let spec = build_spec(addr, &lean);

        let mut signer =
            ProfileSigner::new(spec, Box::new(lean), Box::new(MemLog::default())).unwrap();
        // 15 leaves total; set safety stop margin to 15 so signing is proactively refused.
        signer.set_leaf_allowance_policy(LeafAllowancePolicy {
            safety_stop_margin: 15,
            ..LeafAllowancePolicy::default()
        });
        let status = signer.leaf_allowance_status();
        assert_eq!(status.len(), 1);
        assert!(status[0].1.safety_stop_triggered);

        let store = MemStore::default();
        let mut unit = SafetyUnit::open_or_init(store.clone(), ec, 0).unwrap();
        unit.set_profile(signer).unwrap();
        let record_before = unit.record().clone();
        let stored_before = store.0.lock().unwrap().clone();

        let info = BlockInfo {
            hash: B256::repeat_byte(0xcd),
            round: 1_800,
            number: 1_800,
        };
        let gap = 1_350;
        let payload = vote_payload(&info, gap);
        let intent = SafetyIntent::vote(1_800, keccak256(&payload), 0, true);
        let typed = Typed::Vote { info, gap };

        let err = unit
            .sign_typed(intent, &typed, &payload, None, SigningMode::HybridPrimary)
            .unwrap_err();
        assert!(
            matches!(
                err,
                UnitError::Profile(ProfileSignError::LeafSafetyMarginReached { .. })
            ),
            "expected LeafSafetyMarginReached, got {err:?}"
        );
        // the margin is checked before the safety record is written
        assert_eq!(*unit.record(), record_before);
        assert_eq!(store.0.lock().unwrap().clone(), stored_before);

        // startup gauges: the status is readable before any signature
        let st = unit.profile().unwrap().leaf_allowance_status();
        assert_eq!(st.len(), 1);
        assert!(st[0].1.safety_stop_triggered);

        // a verified self double-sign stops the profile signer too
        unit.halt_for_equivocation();
        assert!(unit.profile().unwrap().equivocation_halted());
    }
}

#[cfg(feature = "pq-devnet")]
mod unit_self_verification_tests {
    use alloy_primitives::{keccak256, Address, Bytes, B256};
    use k256::ecdsa::SigningKey;
    use std::sync::{Arc, Mutex};
    use xone_chainspec::Network;
    use xone_consensus::v2::safety::Kind;
    use xone_consensus::{
        unit::{Authorized, Backend, SafetyUnit, Sealer, SigningMode, UnitError, NO_KEY_IDS},
        v2::{
            cert::vote_payload,
            hybrid::{BackupKey, PqKey, PqKeys, BACKUP_SIG, HYBRID_SIG},
            safety::Intent,
        },
    };
    use xone_primitives::{
        Ack, AlgorithmId, BlockInfo, Loaded, SafetyStore, Signature, StoreError,
    };

    #[derive(Clone, Default)]
    struct Mem(Arc<Mutex<Option<Loaded>>>);

    impl SafetyStore for Mem {
        fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
            *self.0.lock().unwrap() = Some(Loaded {
                intent: i.to_vec(),
                record: r.to_vec(),
            });
            Ok(Ack { seq: 0 })
        }
    }

    struct LocalEc(SigningKey);

    impl Backend for LocalEc {
        fn address(&self) -> Address {
            let pk = self.0.verifying_key().to_encoded_point(false);
            Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
        }
        fn sign(&self, auth: &Authorized<'_>) -> Result<Signature, UnitError> {
            let (sig, rec) = self
                .0
                .sign_prehash_recoverable(auth.digest().as_slice())
                .map_err(|e| UnitError::Sign(e.to_string()))?;
            let mut out = Vec::with_capacity(65);
            out.extend_from_slice(&sig.to_bytes());
            out.push(rec.to_byte());
            Ok(Signature {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: Bytes::from(out),
            })
        }
    }

    fn vote(round: u64) -> (Intent, Vec<u8>) {
        let info = BlockInfo {
            hash: B256::repeat_byte(0x5a),
            round,
            number: round,
        };
        let payload = vote_payload(&info, 450);
        (Intent::new(Kind::Vote, round, keccak256(&payload)), payload)
    }

    /// leanSig epochs: a bare 2,540-byte signature at the leaf of the round, after the record; a
    /// retry gives the same bytes; a second timeout digest in a signed round is refused (one leaf,
    /// one message), and without r0 nothing is signed.
    #[test]
    fn unit_sign_leansig_one_leaf_one_message() {
        use xone_consensus::v2::hybrid::{LeanSigKey, LEANSIG_SIG};
        let mut spec = Network::Devnet.spec();
        spec.set_pq_devnet(true);
        let ec = || LocalEc(SigningKey::from_bytes(&[0x36u8; 32].into()).unwrap());
        let mut secret = [0x51u8; 40];
        secret[32..36].copy_from_slice(&0u32.to_be_bytes());
        secret[36..40].copy_from_slice(&4_000u32.to_be_bytes());
        let key = LeanSigKey::from_secret(&secret).unwrap();
        let pk = key.public_key().clone();
        let mut u = SafetyUnit::open_or_init(Mem::default(), ec(), 0).unwrap();
        u.set_leansig_key(key, spec.chain_id);

        let (i, payload) = vote(20);
        assert!(
            u.sign_payload(
                i,
                &payload,
                None,
                SigningMode::LeanSig {
                    origin: None,
                    keys: NO_KEY_IDS
                }
            )
            .is_err(),
            "no r0, no signature"
        );

        let origin = 10;
        let ls = SigningMode::LeanSig {
            origin: Some(origin),
            keys: NO_KEY_IDS,
        };
        let sig = u.sign_payload(i, &payload, None, ls).expect("leanSig vote");
        assert_eq!(sig.bytes.len(), LEANSIG_SIG);
        assert!(xone_evm::pq_leansig::verify_consensus(
            &pk,
            spec.chain_id,
            (20, origin),
            1,
            &i.digest.0,
            &sig.bytes
        ));
        let again = u.sign_payload(i, &payload, None, ls).expect("retry");
        assert_eq!(sig.bytes, again.bytes);

        let t1 = Intent::new(
            Kind::Timeout,
            21,
            xone_consensus::v2::cert::timeout_digest(21, 450),
        );
        u.sign_payload(t1, &[], None, ls).expect("timeout");
        let t2 = Intent::new(
            Kind::Timeout,
            21,
            xone_consensus::v2::cert::timeout_digest(21, 540),
        );
        let err = u.sign_payload(t2, &[], None, ls).unwrap_err();
        assert!(matches!(err, UnitError::Refused(_)), "got {err:?}");
        assert!(
            u.sign_payload(t1, &[], None, ls).is_ok(),
            "the first timeout again"
        );
    }

    /// r0 follows the row block, so a reorg across it moves r0. The vote of round 12
    /// from r0 12 lands on leaf 2, which the vote of round 10 from r0 10 already signed. The leaf
    /// mark refuses it, also after a reopen; the same message again and a higher leaf still sign.
    /// The unit holds a `0x0017` and a `0x0018` key at once and signs with the one the
    /// epoch's mode names: `LeanSig` at leaf `1 + 4 (round - r0) + type` with `0x0017`, `LeanSigP2`
    /// at the paper leaf `(round - r0') * 3 + type` with `0x0018`. Neither signature verifies under
    /// the other scheme, the two keys keep separate leaf marks, and without a `0x0018` key or r0'
    /// a `0x0018` epoch signs nothing.
    #[test]
    fn unit_holds_both_leansig_keys_and_signs_with_the_epochs_scheme() {
        use xone_consensus::v2::hybrid::{Lean, LeanSigKey, LEANSIG_SIG};
        let mut spec = Network::Devnet.spec();
        spec.set_pq_devnet(true);
        let ec = || LocalEc(SigningKey::from_bytes(&[0x37u8; 32].into()).unwrap());
        let secret = |b: u8| {
            let mut s = [b; 40];
            s[32..36].copy_from_slice(&0u32.to_be_bytes());
            s[36..40].copy_from_slice(&4_000u32.to_be_bytes());
            s
        };
        let v06 = LeanSigKey::from_secret_of(Lean::V06, &secret(0x61)).unwrap();
        let p2 = LeanSigKey::from_secret_of(Lean::P2, &secret(0x62)).unwrap();
        assert_eq!((v06.lane(), p2.lane()), (Lean::V06, Lean::P2));
        let (pk06, pk2) = (v06.public_key().clone(), p2.public_key().clone());
        let mut u = SafetyUnit::open_or_init(Mem::default(), ec(), 0).unwrap();
        u.set_leansig_key(v06, spec.chain_id);
        let none = xone_consensus::unit::NO_KEY_IDS;

        // a 0x0018 epoch and only a 0x0017 key: nothing is signed
        let (i, payload) = vote(30);
        let p2_mode = SigningMode::LeanSigP2 {
            origin: Some(25),
            keys: none,
        };
        assert!(u.sign_payload(i, &payload, None, p2_mode).is_err());
        u.add_leansig_key(p2);
        assert_eq!(u.leansig_public_keys(), vec![pk06.clone(), pk2.clone()]);
        assert!(u
            .sign_payload(
                i,
                &payload,
                None,
                SigningMode::LeanSigP2 {
                    origin: None,
                    keys: none
                }
            )
            .is_err());

        // round 30 of a 0x0018 epoch from r0' 25: leaf 5 * 3 + 1 = 16
        let sig = u
            .sign_payload(i, &payload, None, p2_mode)
            .expect("0x0018 vote");
        assert_eq!(sig.bytes.len(), LEANSIG_SIG);
        assert_eq!(
            xone_evm::pq_leansig_p2::signature_leaf(&sig.bytes),
            Some(16)
        );
        assert!(Lean::P2.verify_consensus(
            &pk2,
            spec.chain_id,
            (30, 25),
            1,
            &i.digest.0,
            &sig.bytes
        ));
        assert!(!Lean::V06.verify_consensus(
            &pk06,
            spec.chain_id,
            (30, 25),
            1,
            &i.digest.0,
            &sig.bytes
        ));

        // the same unit, a 0x0017 epoch: its own key and leaf rule (1 + 4 * 21 + 1 = 86)
        let (j, payload_j) = vote(31);
        let sig06 = u
            .sign_payload(
                j,
                &payload_j,
                None,
                SigningMode::LeanSig {
                    origin: Some(10),
                    keys: none,
                },
            )
            .expect("0x0017 vote");
        assert_eq!(xone_evm::pq_leansig::signature_leaf(&sig06.bytes), Some(86));
        assert!(Lean::V06.verify_consensus(
            &pk06,
            spec.chain_id,
            (31, 10),
            1,
            &j.digest.0,
            &sig06.bytes
        ));
        assert!(!Lean::P2.verify_consensus(
            &pk2,
            spec.chain_id,
            (31, 10),
            1,
            &j.digest.0,
            &sig06.bytes
        ));

        // the 0x0018 leaf of round 30 from r0' 30 is 1, below the 0x0018 key's mark 16: refused
        let (k, payload_k) = vote(32);
        assert!(u
            .sign_payload(
                k,
                &payload_k,
                None,
                SigningMode::LeanSigP2 {
                    origin: Some(32),
                    keys: none
                }
            )
            .is_err());
    }

    #[test]
    fn unit_leansig_leaf_mark_refuses_a_used_leaf_after_r0_moves() {
        use xone_consensus::v2::hybrid::LeanSigKey;
        let spec = Network::Devnet.spec();
        let ec = || LocalEc(SigningKey::from_bytes(&[0x37u8; 32].into()).unwrap());
        let key = || {
            let mut secret = [0x52u8; 40];
            secret[32..36].copy_from_slice(&0u32.to_be_bytes());
            secret[36..40].copy_from_slice(&4_000u32.to_be_bytes());
            LeanSigKey::from_secret(&secret).unwrap()
        };
        let store = Mem::default();
        let mut u = SafetyUnit::open_or_init(store.clone(), ec(), 0).unwrap();
        u.set_leansig_key(key(), spec.chain_id);
        let ls = SigningMode::LeanSig {
            origin: Some(10),
            keys: NO_KEY_IDS,
        };
        let (a, pa) = vote(10);
        let first = u
            .sign_payload(a, &pa, None, ls)
            .expect("vote r10 at leaf 2");
        assert_eq!(&first.bytes[..4], &2u32.to_le_bytes());
        let ls = SigningMode::LeanSig {
            origin: Some(12),
            keys: NO_KEY_IDS,
        };
        let (b, pb) = vote(12);
        let err = u.sign_payload(b, &pb, None, ls).unwrap_err();
        assert!(
            matches!(err, UnitError::Refused(_)),
            "leaf 2 again: {err:?}"
        );
        let ls = SigningMode::LeanSig {
            origin: Some(10),
            keys: NO_KEY_IDS,
        };
        let again = u
            .sign_payload(a, &pa, None, ls)
            .expect("the same message again");
        assert_eq!(first.bytes, again.bytes);
        drop(u);

        let mut u = SafetyUnit::open_or_init(store, ec(), 0).unwrap();
        u.set_leansig_key(key(), spec.chain_id);
        let ls = SigningMode::LeanSig {
            origin: Some(12),
            keys: NO_KEY_IDS,
        };
        let err = u.sign_payload(b, &pb, None, ls).unwrap_err();
        assert!(
            matches!(err, UnitError::Refused(_)),
            "after a reopen: {err:?}"
        );
        let (c, pc) = vote(13);
        let s = u
            .sign_payload(c, &pc, None, ls)
            .expect("leaf 6 is above the mark");
        assert_eq!(&s.bytes[..4], &6u32.to_le_bytes());
    }

    /// The key cache holds no leaf state, so a stale cache cannot roll the leaf back. A
    /// key reopened from a cache written before the vote at leaf 2 still meets the safety
    /// record's leaf mark: leaf 2 with another message is refused, a leaf above the mark signs.
    #[test]
    fn unit_leansig_stale_key_cache_cannot_reuse_a_leaf() {
        use xone_consensus::v2::hybrid::LeanSigKey;
        let spec = Network::Devnet.spec();
        let ec = || LocalEc(SigningKey::from_bytes(&[0x38u8; 32].into()).unwrap());
        let mut secret = [0x54u8; 40];
        secret[32..36].copy_from_slice(&0u32.to_be_bytes());
        secret[36..40].copy_from_slice(&4_000u32.to_be_bytes());
        let dir = tempfile::tempdir().unwrap();
        let cache = LeanSigKey::cache_path(&dir.path().join("v-leansig.json"));
        let key = LeanSigKey::from_secret_cached(&secret, &cache).unwrap();
        let stale = std::fs::read(&cache).unwrap();

        let store = Mem::default();
        let mut u = SafetyUnit::open_or_init(store.clone(), ec(), 0).unwrap();
        u.set_leansig_key(key, spec.chain_id);
        let (a, pa) = vote(10);
        let s = u
            .sign_payload(
                a,
                &pa,
                None,
                SigningMode::LeanSig {
                    origin: Some(10),
                    keys: NO_KEY_IDS,
                },
            )
            .expect("vote r10 at leaf 2");
        assert_eq!(&s.bytes[..4], &2u32.to_le_bytes());
        drop(u);

        std::fs::write(&cache, &stale).unwrap();
        let mut u = SafetyUnit::open_or_init(store, ec(), 0).unwrap();
        u.set_leansig_key(
            LeanSigKey::from_secret_cached(&secret, &cache).unwrap(),
            spec.chain_id,
        );
        let ls = SigningMode::LeanSig {
            origin: Some(12),
            keys: NO_KEY_IDS,
        };
        let (b, pb) = vote(12);
        let err = u.sign_payload(b, &pb, None, ls).unwrap_err();
        assert!(
            matches!(err, UnitError::Refused(_)),
            "leaf 2 from a stale cache: {err:?}"
        );
        let (c, pc) = vote(13);
        let s = u.sign_payload(c, &pc, None, ls).expect("leaf 6");
        assert_eq!(&s.bytes[..4], &6u32.to_le_bytes());
    }

    /// The unit holds the old and the next leanSig key and signs each message with the key
    /// the epoch's registry entry names: no restart at the activation epoch. A key that no entry
    /// names, an entry that names none of ours, and two keys with no entry known sign nothing and
    /// write nothing.
    #[test]
    fn unit_leansig_signs_with_the_key_the_epoch_registry_names() {
        use xone_consensus::unit::leansig_key_ids;
        use xone_consensus::v2::hybrid::LeanSigKey;
        let spec = Network::Devnet.spec();
        let ec = || LocalEc(SigningKey::from_bytes(&[0x3au8; 32].into()).unwrap());
        let key = |seed: u8| {
            let mut secret = [seed; 40];
            secret[32..36].copy_from_slice(&0u32.to_be_bytes());
            secret[36..40].copy_from_slice(&4_000u32.to_be_bytes());
            LeanSigKey::from_secret(&secret).unwrap()
        };
        let (old, next) = (key(0x61), key(0x62));
        let (old_pk, next_pk) = (old.public_key().clone(), next.public_key().clone());
        let store = Mem::default();
        let mut u = SafetyUnit::open_or_init(store.clone(), ec(), 0).unwrap();
        u.set_leansig_key(old, spec.chain_id);
        u.add_leansig_key(next);
        assert_eq!(
            u.leansig_public_keys(),
            vec![old_pk.clone(), next_pk.clone()]
        );
        let mode = |entry: &[u8]| SigningMode::LeanSig {
            origin: Some(10),
            keys: leansig_key_ids(entry),
        };

        // two keys and no entry known: nothing is signed
        let (a, pa) = vote(10);
        let before = store.0.lock().unwrap().clone().map(|l| l.record);
        assert!(u
            .sign_payload(
                a,
                &pa,
                None,
                SigningMode::LeanSig {
                    origin: Some(10),
                    keys: NO_KEY_IDS
                }
            )
            .is_err());
        // an entry of a key we do not hold
        assert!(u.sign_payload(a, &pa, None, mode(&[7u8; 52])).is_err());
        assert_eq!(store.0.lock().unwrap().clone().map(|l| l.record), before);

        // the old key's epoch, then the next key's epoch (a later round), then the old again
        let s = u.sign_payload(a, &pa, None, mode(&old_pk)).unwrap();
        assert!(xone_evm::pq_leansig::verify_consensus(
            &old_pk,
            spec.chain_id,
            (10, 10),
            1,
            &a.digest.0,
            &s.bytes
        ));
        let (b, pb) = vote(12);
        let s = u.sign_payload(b, &pb, None, mode(&next_pk)).unwrap();
        assert!(xone_evm::pq_leansig::verify_consensus(
            &next_pk,
            spec.chain_id,
            (12, 10),
            1,
            &b.digest.0,
            &s.bytes
        ));
        // an entry with two keys (primary and backup) names the held one
        let both = [old_pk.to_vec(), next_pk.to_vec()].concat();
        let (c, pc) = vote(13);
        let s = u.sign_payload(c, &pc, None, mode(&both)).unwrap();
        assert!(xone_evm::pq_leansig::verify_consensus(
            &old_pk,
            spec.chain_id,
            (13, 10),
            1,
            &c.digest.0,
            &s.bytes
        ));
    }

    /// The last leaf of a key's range is the self-rotation leaf; a consensus message or an
    /// attestation never uses it. Range last = 4,000 is a type 3 leaf; last = 4,001 is the seal leaf
    /// of round r0 + 1,000.
    #[test]
    fn leansig_never_signs_the_last_leaf_of_its_range() {
        use xone_consensus::v2::hybrid::LeanSigKey;
        let digest = B256::repeat_byte(0x44);
        let key = |last: u32| {
            let mut secret = [0x63u8; 40];
            secret[32..36].copy_from_slice(&0u32.to_be_bytes());
            secret[36..40].copy_from_slice(&last.to_be_bytes());
            LeanSigKey::from_secret(&secret).unwrap()
        };
        let mut k = key(4_000);
        assert_eq!(k.rotation_leaf(), 4_000);
        assert!(k.sign_attestation(4_000, &digest).is_err());
        assert!(k.sign_attestation(3_996, &digest).is_ok());
        let mut k = key(4_001);
        assert!(
            k.sign_consensus(1, 0, &digest, (1_010, 10)).is_err(),
            "leaf 4001"
        );
        assert!(
            k.sign_consensus(1, 1, &digest, (1_010, 10)).is_ok(),
            "leaf 4002"
        );
        // the rotation signature is leaf `last`, verifies as one signature of the key and names that leaf
        let sig = k.sign_rotation(&digest).unwrap();
        assert!(xone_evm::pq_leansig::verify(
            k.public_key(),
            digest.as_slice(),
            &sig
        ));
        assert_eq!(xone_evm::pq_leansig::signature_leaf(&sig), Some(4_001));
    }

    /// One step that signs a vote of an ML-DSA epoch and a timeout of the next, leanSig,
    /// epoch signs each in its own family: the mode is per message, not a setting of the unit.
    #[test]
    fn one_step_signs_two_epochs_each_in_its_own_family() {
        use xone_consensus::v2::hybrid::{LeanSigKey, LEANSIG_SIG};
        let mut spec = Network::Devnet.spec();
        spec.set_pq_devnet(true);
        let ec = || LocalEc(SigningKey::from_bytes(&[0x39u8; 32].into()).unwrap());
        let mut u = SafetyUnit::open_or_init(Mem::default(), ec(), 0).unwrap();
        let k = || PqKey::from_seed(&[0x72u8; 32]);
        u.set_pq_keys(PqKeys::new(&spec, k(), k(), k()).unwrap());
        let mut secret = [0x53u8; 40];
        secret[32..36].copy_from_slice(&0u32.to_be_bytes());
        secret[36..40].copy_from_slice(&4_000u32.to_be_bytes());
        u.set_leansig_key(LeanSigKey::from_secret(&secret).unwrap(), spec.chain_id);
        let (v1, payload) = vote(20);
        let v = u
            .sign_payload(v1, &payload, None, SigningMode::HybridPrimary)
            .unwrap();
        assert_eq!(v.bytes.len(), HYBRID_SIG, "the vote of the ML-DSA epoch");
        let tpay = xone_consensus::v2::cert::timeout_payload(21, 900);
        let t = Intent::new(Kind::Timeout, 21, keccak256(&tpay));
        let s = u
            .sign_payload(
                t,
                &tpay,
                None,
                SigningMode::LeanSig {
                    origin: Some(21),
                    keys: NO_KEY_IDS,
                },
            )
            .unwrap();
        assert_eq!(
            s.bytes.len(),
            LEANSIG_SIG,
            "the timeout of the leanSig epoch"
        );
        // and back: a message of the earlier epoch after it is signed in its family again
        let (v2, p2) = vote(22);
        let h = u
            .sign_payload(v2, &p2, None, SigningMode::HybridPrimary)
            .unwrap();
        assert_eq!(h.bytes.len(), HYBRID_SIG);
    }

    #[test]
    fn unit_sign_hybrid_and_sign_backup_self_verify_and_stop_on_equivocation_halt() {
        let mut spec = Network::Devnet.spec();
        spec.set_pq_devnet(true);
        let ec = || LocalEc(SigningKey::from_bytes(&[0x35u8; 32].into()).unwrap());

        // Local ML-DSA-65 hybrid path through the unit.
        let mut u = SafetyUnit::open_or_init(Mem::default(), ec(), 0).unwrap();
        let k = || PqKey::from_seed(&[0x71u8; 32]);
        u.set_pq_keys(PqKeys::new(&spec, k(), k(), k()).unwrap());
        let (i, payload) = vote(20);
        let hybrid_len = HYBRID_SIG;
        let sig = u
            .sign_payload(i, &payload, None, SigningMode::HybridPrimary)
            .expect("hybrid vote");
        assert_eq!(sig.bytes.len(), hybrid_len);
        let again = u
            .sign_payload(i, &payload, None, SigningMode::HybridPrimary)
            .expect("hybrid retry");
        assert_eq!(sig.bytes, again.bytes, "a retry returns the same bytes");

        // The halt set by the live double-sign monitor stops the unit before it signs.
        assert!(!u.equivocation_halted());
        u.halt_for_equivocation();
        assert!(u.equivocation_halted());
        let (i2, payload2) = vote(21);
        let err = u
            .sign_payload(i2, &payload2, None, SigningMode::HybridPrimary)
            .unwrap_err();
        assert!(matches!(err, UnitError::EquivocationHalt), "got {err:?}");

        // SLH-DSA-SHA2-128s backup path through the unit.
        let mut b = SafetyUnit::open_or_init(Mem::default(), ec(), 0).unwrap();
        b.set_pq_keys(PqKeys::new(&spec, k(), k(), k()).unwrap());
        b.set_pq_backup_key(BackupKey::from_secret(&[0x42u8; 48]));
        let (i, payload) = vote(30);
        let sig = b
            .sign_payload(i, &payload, None, SigningMode::HybridBackup)
            .expect("backup vote");
        assert_eq!(sig.bytes.len(), BACKUP_SIG);
        b.halt_for_equivocation();
        let (i2, payload2) = vote(31);
        let err = b
            .sign_payload(i2, &payload2, None, SigningMode::HybridBackup)
            .unwrap_err();
        assert!(matches!(err, UnitError::EquivocationHalt), "got {err:?}");
    }
}
