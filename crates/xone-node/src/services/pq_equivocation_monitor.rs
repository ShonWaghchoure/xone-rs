//! Live inbound post-quantum double-sign (equivocation) monitor (WP v0.6 section 10).
//!
//! Wraps [`xone_consensus::v2::safety::DoubleSignMonitor`] in a bounded sliding round window,
//! verifies inbound consensus messages cryptographically before recording them (so invalid or
//! forged gossip never triggers false-positive alerts), emits structured critical logs and
//! Prometheus counters, and produces `PqEquivocationEvidence` for the on-chain penalty path.

use alloy_primitives::Address;
use xone_consensus::v2::safety::{
    DoubleSignAlarm, DoubleSignMonitor, Kind, ObservedConsensusMsg, SafetyRecord,
    DEFAULT_MONITOR_MAX_ROUNDS,
};

#[cfg(feature = "pq-devnet")]
use alloy_primitives::{B256, U256};
#[cfg(feature = "pq-devnet")]
use alloy_rlp::Decodable as _;
#[cfg(feature = "pq-devnet")]
use xone_chainspec::ChainSpec;
#[cfg(feature = "pq-devnet")]
use xone_consensus::v2::{
    cert::vote_digest,
    pq_equivocation::{verify_single_seal, verify_single_vote, PqEquivocationEvidence},
};
#[cfg(feature = "pq-devnet")]
use xone_primitives::{Header, Vote};

/// Node-side live inbound double-sign monitor.
#[derive(Clone, Debug)]
pub struct PqEquivocationMonitor {
    inner: DoubleSignMonitor,
}

impl Default for PqEquivocationMonitor {
    fn default() -> Self {
        Self::new(None, DEFAULT_MONITOR_MAX_ROUNDS)
    }
}

impl PqEquivocationMonitor {
    pub fn new(local_identity: Option<Address>, max_rounds: usize) -> Self {
        Self {
            inner: DoubleSignMonitor::new(local_identity, max_rounds),
        }
    }

    pub fn halt_recommended(&self) -> bool {
        self.inner.halt_recommended()
    }

    pub fn alarms_emitted(&self) -> u64 {
        self.inner.alarms_emitted()
    }

    pub fn self_alarms_emitted(&self) -> u64 {
        self.inner.self_alarms_emitted()
    }

    pub fn tracked_rounds(&self) -> usize {
        self.inner.tracked_rounds()
    }

    fn emit_alarm_telemetry(alarm: &DoubleSignAlarm) {
        tracing::error!(
            target: "pq_equivocation_monitor",
            signer = %alarm.signer,
            round = alarm.round,
            kind = ?alarm.kind,
            first_digest = %alarm.first_digest,
            second_digest = %alarm.second_digest,
            is_self = alarm.is_self,
            conflicts_with_local_record = alarm.conflicts_with_local_record,
            "CRITICAL: live inbound post-quantum double-sign detected"
        );
        #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
        xone_consensus::v2::pq_metrics::record_double_sign_alarm(alarm.is_self);
    }

    /// Remember a vote, timeout or seal this node signed itself, so a later self-conflict against
    /// the local safety record carries the locally signed payload as evidence.
    pub fn note_local_signed(&mut self, round: u64, kind: Kind, payload: Vec<u8>) {
        self.inner.note_local_signed(round, kind, payload);
    }

    /// Observe an already cryptographically verified consensus message.
    pub fn observe_verified(
        &mut self,
        msg: ObservedConsensusMsg,
        local_record: Option<&SafetyRecord>,
    ) -> Option<DoubleSignAlarm> {
        self.observe_verified_at(msg, local_record, None)
    }

    /// [`Self::observe_verified`] anchored at the node's current consensus round, so rounds far
    /// from it are not tracked and cannot evict the active rounds from the bounded window.
    pub fn observe_verified_at(
        &mut self,
        msg: ObservedConsensusMsg,
        local_record: Option<&SafetyRecord>,
        current_round: Option<u64>,
    ) -> Option<DoubleSignAlarm> {
        let alarm = self
            .inner
            .observe_verified_at(msg, local_record, current_round)?;
        Self::emit_alarm_telemetry(&alarm);
        Some(alarm)
    }

    /// Verify an inbound hybrid/pure-PQ vote and check for live double-signing.
    ///
    /// Unverified or invalid votes are silently ignored so forged gossip can never trigger
    /// a false-positive alert. When two distinct valid votes from the same signer at the
    /// same round are observed, emits a structured critical alert and returns
    /// `(DoubleSignAlarm, Option<PqEquivocationEvidence>)`.
    #[cfg(feature = "pq-devnet")]
    pub fn observe_inbound_vote(
        &mut self,
        spec: &ChainSpec,
        vote: &Vote,
        sload: impl Fn(B256) -> U256,
        candidates: &[Address],
        local_record: Option<&SafetyRecord>,
        current_round: Option<u64>,
    ) -> Option<(DoubleSignAlarm, Option<PqEquivocationEvidence>)> {
        let signer = verify_single_vote(spec, vote, sload, candidates).ok()?;
        let digest = vote_digest(&vote.proposed_block_info, vote.gap_number);
        let payload = alloy_rlp::encode(vote);
        let alarm = self.observe_verified_at(
            ObservedConsensusMsg {
                signer,
                round: vote.proposed_block_info.round,
                kind: Kind::Vote,
                digest,
                payload,
            },
            local_record,
            current_round,
        )?;
        let evidence = if !alarm.first_payload.is_empty() {
            let mut buf = alarm.first_payload.as_slice();
            Vote::decode(&mut buf)
                .ok()
                .filter(|first| first.gap_number == vote.gap_number)
                .map(|first| PqEquivocationEvidence::from_votes(first, vote.clone()))
        } else {
            None
        };
        Some((alarm, evidence))
    }

    /// Verify an inbound hybrid-PQ sealed V2 header and check for live double-proposing.
    #[cfg(feature = "pq-devnet")]
    pub fn observe_inbound_seal(
        &mut self,
        spec: &ChainSpec,
        header: &Header,
        sload: impl Fn(B256) -> U256,
        local_record: Option<&SafetyRecord>,
        current_round: Option<u64>,
    ) -> Option<(DoubleSignAlarm, Option<PqEquivocationEvidence>)> {
        let (signer, round, seal_hash) = verify_single_seal(spec, header, sload).ok()?;
        let encoded = alloy_rlp::encode(header);
        let alarm = self.observe_verified_at(
            ObservedConsensusMsg {
                signer,
                round,
                kind: Kind::Propose,
                digest: seal_hash,
                payload: encoded,
            },
            local_record,
            current_round,
        )?;
        let evidence = if !alarm.first_payload.is_empty() {
            let mut buf = alarm.first_payload.as_slice();
            Header::decode_spec(&mut buf, spec.xdpos.subnet)
                .ok()
                .map(|first| PqEquivocationEvidence::from_seals(&first, header))
        } else {
            None
        };
        Some((alarm, evidence))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use xone_consensus::v2::{
        cert::timeout_digest,
        safety::{Kind, Slot},
    };

    #[test]
    fn monitor_flags_self_conflict_and_recommends_halt() {
        let me = Address::repeat_byte(0x11);
        let mut rec = SafetyRecord::new(me);
        rec.signed[0] = Slot {
            round: 42,
            digest: B256::repeat_byte(0xaa),
        };
        let mut mon = PqEquivocationMonitor::new(Some(me), 16);
        let alarm = mon
            .observe_verified(
                ObservedConsensusMsg {
                    signer: me,
                    round: 42,
                    kind: Kind::Vote,
                    digest: B256::repeat_byte(0xbb),
                    payload: vec![1, 2, 3],
                },
                Some(&rec),
            )
            .expect("self conflict must alarm");
        assert!(alarm.is_self);
        assert!(alarm.conflicts_with_local_record);
        assert!(mon.halt_recommended());
        assert_eq!(mon.self_alarms_emitted(), 1);
    }

    /// A verified vote of our own key that conflicts with the local safety record halts, and the
    /// locally signed vote payload noted earlier is attached as the first payload. A timeout of
    /// another gap in the same round does neither.
    #[test]
    fn vote_self_conflict_halts_with_the_local_payload_and_a_second_gap_timeout_does_not() {
        let me = Address::repeat_byte(0x11);
        let ours = B256::repeat_byte(0xaa);
        let mut rec = SafetyRecord::new(me);
        rec.signed[0] = Slot {
            round: 7,
            digest: ours,
        };
        rec.signed[1] = Slot {
            round: 7,
            digest: timeout_digest(7, 900),
        };
        let mut mon = PqEquivocationMonitor::new(Some(me), 16);
        mon.note_local_signed(7, Kind::Vote, vec![7, 7, 7]);
        let msg = |kind, digest| ObservedConsensusMsg {
            signer: me,
            round: 7,
            kind,
            digest,
            payload: vec![8],
        };
        let old_gap = msg(Kind::Timeout, timeout_digest(7, 0));
        assert!(mon
            .observe_verified_at(old_gap, Some(&rec), Some(7))
            .is_none());
        assert!(!mon.halt_recommended());
        let alarm = mon
            .observe_verified_at(
                msg(Kind::Vote, B256::repeat_byte(0xbb)),
                Some(&rec),
                Some(7),
            )
            .expect("self vote conflict must alarm");
        assert!(alarm.is_self);
        assert!(alarm.conflicts_with_local_record);
        assert_eq!(alarm.first_payload, vec![7, 7, 7]);
        assert_eq!(alarm.second_payload, vec![8]);
        assert!(mon.halt_recommended());
    }
}
