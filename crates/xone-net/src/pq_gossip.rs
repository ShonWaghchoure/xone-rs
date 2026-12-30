//! Peer-session handling of the PQ consensus messages (XDPoS PQ Consensus design paper v0.5,
//! sections 5.7 and 5.8): consensus sidecars (0xe5) with the 10-epoch retention store, epoch
//! proofs (0xe6..=0xe8) with the five ordered relay checks and the 512 KiB cap, and the
//! announce-and-fetch state of PQ vote gossip.
//!
//! Devnet-only, behind the `pq-devnet` feature. Messages are accepted only from peers whose
//! session negotiated the PQ devnet eth version ([`crate::eth::codes::PQ_WIRE_VERSION`]) and only
//! while the PQ fork is active; anything else is ignored, so Ethereum and non-PQ peers are
//! unaffected. Pure state: no I/O and no wall clock; the caller sends the returned messages and
//! supplies logical ticks.
//!
//! Vote gossip: on the announce-and-fetch eth version ([`crate::eth::codes::PQ_AF_WIRE_VERSION`])
//! a vote or timeout is announced by digest (0xe9), fetched once (0xea) and delivered (0xeb), see
//! `spec/consensus/pq-vote-announce-fetch.md`. Full 0xe0/0xe1 bodies keep their existing path and
//! are recorded as known here, so a later announcement of the same body is not fetched.
//!
//! Side-channel note: sidecars, proofs, votes and announcements are public gossip data; no secret
//! key material is handled.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use alloy_primitives::{keccak256, B256};

use crate::eth::codes::{self, PQ_WIRE_RESERVED};
use crate::pq_epoch_proof::{
    EpochChainView, EpochProof, EpochProofCheck, EpochProofRelay, Outbound, ProofOutcome,
    EPOCH_PROOF, GET_EPOCH_PROOF,
};
use crate::pq_sidecar::{
    InsertOutcome, SidecarChunk, SidecarError, SidecarStore, MAX_SIDECAR_FRAME_BYTES, SIDECAR_CODE,
};
use crate::pq_vote_fetch::{AnnounceOutcome, PayloadOutcome, VoteAnnouncement, VoteFetch};
use crate::rlpx::PeerId;
use xone_primitives::limits::Offence;

/// Why an inbound PQ message was ignored or dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// The sender's session did not negotiate the PQ devnet eth version.
    NotPqSession,
    /// The PQ fork is not active.
    ForkInactive,
    /// Not a PQ message code.
    NotPqCode,
}

/// Result of one inbound message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipOutcome {
    pub send: Vec<Outbound>,
    pub disconnect: Vec<PeerId>,
    pub ignored: Option<Ignored>,
    /// The body failed its strict decode or a store rule.
    pub dropped: bool,
    /// A sidecar became complete.
    pub sidecar_complete: bool,
    /// Epoch of a proof accepted into the pool.
    pub proof_accepted: Option<u64>,
    pub proof: Option<ProofOutcome>,
}

/// Invalid, unknown-block, or out-of-window sidecars from one peer before disconnecting it.
pub const MAX_SIDECAR_STRIKES: u8 = 8;
/// 0xe5 chunk bodies remembered (by hash) so that none is relayed twice or pushed to a peer that
/// already has it, even after the store dropped it (settled away, pruned or evicted).
pub const MAX_SEEN_SIDECAR_CHUNKS: usize = 16 * 1024;
/// 0xe5 bytes pushed to one peer in one tick; anything above it is left to the 0xec fetch.
pub const MAX_SIDECAR_PUSH_BYTES_PER_PEER_PER_TICK: usize = 1024 * 1024;

/// Result of one inbound announce-and-fetch message: messages to send, a fetched `(code, body)`
/// for the consensus verifier, and the offence of the sender, if any: `Invalid` for a malformed
/// message or a bad body, `Useless` for a body nobody asked it for.
/// Messages to send as `(peer, code, body)`.
pub type Frames = Vec<(PeerId, u64, Vec<u8>)>;

pub type VoteGossipResult = (
    Vec<(PeerId, u64, Vec<u8>)>,
    Option<(u64, Vec<u8>)>,
    Option<Offence>,
);

/// PQ gossip state of one node.
#[derive(Clone, Debug, Default)]
pub struct PqGossip {
    active: bool,
    current_epoch: u64,
    sidecars: SidecarStore,
    sidecar_strikes: BTreeMap<u64, u8>,
    proofs: EpochProofRelay,
    votes: VoteFetch,
    /// Peers on a PQ devnet session, with their local number.
    peers: BTreeMap<PeerId, u64>,
    ids: BTreeMap<u64, PeerId>,
    next_id: u64,
    tick: u64,
    vote_tick: u64,
    /// Per chunk body hash: whether it was pushed already, and the peers known to have it.
    seen: HashMap<B256, (bool, BTreeSet<u64>)>,
    seen_order: VecDeque<B256>,
    /// 0xe5 bytes pushed to each peer this tick.
    pushed: BTreeMap<u64, usize>,
}

impl PqGossip {
    pub fn new() -> Self {
        Self::default()
    }

    /// Activate or deactivate at the PQ fork.
    pub fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn sidecars(&self) -> &SidecarStore {
        &self.sidecars
    }

    pub fn sidecars_mut(&mut self) -> &mut SidecarStore {
        &mut self.sidecars
    }

    /// Enable or disable archive retention on the sidecar store.
    pub fn set_archive(&mut self, archive: bool) {
        self.sidecars.set_archive(archive);
    }

    /// Keep archive-retained sidecars on disk under `dir` (see [`SidecarStore::set_archive_dir`]).
    pub fn set_archive_dir(&mut self, dir: impl Into<std::path::PathBuf>) {
        self.sidecars.set_archive_dir(dir);
    }

    /// Whether archive sidecar retention is active.
    pub fn is_archive(&self) -> bool {
        self.sidecars.is_archive()
    }

    pub fn proofs(&self) -> &EpochProofRelay {
        &self.proofs
    }

    pub fn proofs_mut(&mut self) -> &mut EpochProofRelay {
        &mut self.proofs
    }

    pub fn votes(&self) -> &VoteFetch {
        &self.votes
    }

    pub fn pq_peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Record a connected peer and the eth version its session negotiated.
    pub fn on_connected(&mut self, peer: PeerId, version: u64) {
        if crate::eth::carries_pq_wire(version) && !self.peers.contains_key(&peer) {
            self.next_id = self.next_id.wrapping_add(1);
            self.peers.insert(peer, self.next_id);
            self.ids.insert(self.next_id, peer);
        }
    }

    pub fn on_disconnected(&mut self, peer: &PeerId) -> Vec<(PeerId, u64, Vec<u8>)> {
        let Some(id) = self.peers.remove(peer) else {
            return Vec::new();
        };
        self.ids.remove(&id);
        self.sidecar_strikes.remove(&id);
        self.pushed.remove(&id);
        self.votes.remove_peer(id, self.vote_tick);
        let out = self.proofs.remove_peer(id, self.tick);
        self.map_out(out)
    }

    pub fn is_pq_peer(&self, peer: &PeerId) -> bool {
        self.peers.contains_key(peer)
    }

    fn pq_ids(&self) -> Vec<u64> {
        self.peers.values().copied().collect()
    }

    fn map_out(&self, out: Vec<Outbound>) -> Vec<(PeerId, u64, Vec<u8>)> {
        out.into_iter()
            .filter_map(|o| self.ids.get(&o.peer).map(|p| (*p, o.code, o.body)))
            .collect()
    }

    fn gate(&self, peer: &PeerId) -> Result<u64, Ignored> {
        let id = self.peers.get(peer).copied().ok_or(Ignored::NotPqSession)?;
        if !self.active {
            return Err(Ignored::ForkInactive);
        }
        Ok(id)
    }

    /// True for 0xe5..=0xe8.
    pub fn is_pq_code(code: u64) -> bool {
        PQ_WIRE_RESERVED.contains(&code)
    }

    /// Handle a PQ message body from `peer`. Returns messages to send as `(peer, code, body)`.
    pub fn on_message<C: EpochChainView, V: EpochProofCheck>(
        &mut self,
        peer: &PeerId,
        code: u64,
        body: &[u8],
        chain: &C,
        verifier: &V,
    ) -> (GossipOutcome, Vec<(PeerId, u64, Vec<u8>)>) {
        let mut out = GossipOutcome::default();
        if !Self::is_pq_code(code) {
            out.ignored = Some(Ignored::NotPqCode);
            return (out, Vec::new());
        }
        let id = match self.gate(peer) {
            Ok(id) => id,
            Err(e) => {
                out.ignored = Some(e);
                return (out, Vec::new());
            }
        };
        let mut send = Vec::new();
        if code == SIDECAR_CODE {
            self.on_sidecar(id, body, chain, &mut out, &mut send);
        } else {
            let r =
                self.proofs
                    .on_message(id, code, body, self.tick, chain, verifier, &self.pq_ids());
            out.dropped = r.malformed;
            out.proof_accepted = r.accepted;
            send.extend(r.send.iter().cloned());
            for p in &r.disconnect {
                if let Some(peer) = self.ids.get(p) {
                    out.disconnect.push(*peer);
                }
            }
            out.proof = Some(r);
        }
        let mapped = self.map_out(send);
        (out, mapped)
    }

    fn strike_sidecar_peer(&mut self, id: u64, out: &mut GossipOutcome) {
        let strikes = self.sidecar_strikes.entry(id).or_insert(0);
        *strikes = strikes.saturating_add(1);
        if *strikes >= MAX_SIDECAR_STRIKES {
            if let Some(&peer) = self.ids.get(&id) {
                out.disconnect.push(peer);
            }
        }
    }

    fn sidecar_epoch_in_window(&self, epoch: u64) -> bool {
        let floor = if self.sidecars.is_archive() {
            0
        } else {
            self.current_epoch
                .saturating_sub(self.sidecars.retention_epochs())
        };
        let ceiling = self.current_epoch.saturating_add(1);
        epoch >= floor && epoch <= ceiling
    }

    fn on_sidecar<C: EpochChainView>(
        &mut self,
        id: u64,
        body: &[u8],
        chain: &C,
        out: &mut GossipOutcome,
        send: &mut Vec<Outbound>,
    ) {
        if body.len() > MAX_SIDECAR_FRAME_BYTES {
            out.dropped = true;
            self.strike_sidecar_peer(id, out);
            return;
        }
        let chunk = match SidecarChunk::decode(body) {
            Ok(c) => c,
            Err(_) => {
                out.dropped = true;
                self.strike_sidecar_peer(id, out);
                return;
            }
        };
        // Out of this node's epoch window, or for a block it has not imported yet: the sender may
        // be an honest relayer that is ahead of us, so drop the chunk without a strike. Strikes
        // stay for oversized frames and decode failures; SidecarError::Conflict (variant cap full
        // or peer already opened a variant while relaying competing variants) is dropped silently
        // so an attacker cannot isolate honest relayers.
        if !self.sidecar_epoch_in_window(chunk.epoch) || !chain.knows_block(chunk.block_hash) {
            out.dropped = true;
            return;
        }
        let digest = keccak256(body);
        self.seen_entry(digest).1.insert(id);
        let epoch = chunk.epoch;
        match self.sidecars.insert_from(Some(id), chunk) {
            Ok(outcome) => {
                out.sidecar_complete = outcome == InsertOutcome::Complete;
                // relay a new chunk of the current or previous epoch once to the other PQ peers
                if self.is_recent_epoch(epoch) {
                    send.extend(self.push_once(digest, body));
                }
            }
            Err(_) => out.dropped = true,
        }
    }

    /// Only chunks of the current or previous epoch are pushed; older ones are fetched over 0xec.
    fn is_recent_epoch(&self, epoch: u64) -> bool {
        epoch.saturating_add(1) >= self.current_epoch
    }

    fn seen_entry(&mut self, digest: B256) -> &mut (bool, BTreeSet<u64>) {
        if !self.seen.contains_key(&digest) {
            if self.seen_order.len() >= MAX_SEEN_SIDECAR_CHUNKS {
                if let Some(old) = self.seen_order.pop_front() {
                    self.seen.remove(&old);
                }
            }
            self.seen_order.push_back(digest);
        }
        self.seen.entry(digest).or_default()
    }

    /// Push `body` to every PQ peer that does not have it yet, the first time only, within each
    /// peer's per-tick budget.
    fn push_once(&mut self, digest: B256, body: &[u8]) -> Vec<Outbound> {
        if std::mem::replace(&mut self.seen_entry(digest).0, true) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for p in self.pq_ids() {
            let used = self.pushed.get(&p).copied().unwrap_or(0);
            if self.seen_entry(digest).1.contains(&p)
                || used.saturating_add(body.len()) > MAX_SIDECAR_PUSH_BYTES_PER_PEER_PER_TICK
            {
                continue;
            }
            self.pushed.insert(p, used.saturating_add(body.len()));
            self.seen_entry(digest).1.insert(p);
            out.push(Outbound {
                peer: p,
                code: SIDECAR_CODE,
                body: body.to_vec(),
            });
        }
        out
    }

    /// Start a new push budget window (see [`MAX_SIDECAR_PUSH_BYTES_PER_PEER_PER_TICK`]).
    pub fn clear_push_budget(&mut self) {
        self.pushed.clear();
    }

    /// Store a local sidecar chunk and relay it to every PQ peer.
    pub fn originate_sidecar(
        &mut self,
        chunk: &SidecarChunk,
    ) -> Result<Vec<(PeerId, u64, Vec<u8>)>, SidecarError> {
        let body = chunk.encode()?;
        if let Err(err) = self.sidecars.insert(chunk.clone()) {
            if matches!(err, SidecarError::BudgetExceeded | SidecarError::StoreFull)
                && self
                    .sidecars
                    .evict_oldest_settled(chunk.block_hash, chunk.payload.len())
                    > 0
            {
                self.sidecars.insert(chunk.clone())?;
            } else {
                return Err(err);
            }
        }
        let send = self.push_once(keccak256(&body), &body);
        Ok(self.map_out(send))
    }

    /// Store a chunk of a block the caller waits to import, without relaying it. The caller has
    /// checked the chunk's epoch and hash against that block's header, so this also works for the
    /// first block of the PQ fork, before the head makes gossip active. A sender whose session
    /// has ended since is charged nothing: the caller settles the chunk against the header at once.
    pub fn store_awaited_sidecar(
        &mut self,
        from: &PeerId,
        chunk: SidecarChunk,
    ) -> Option<Result<InsertOutcome, SidecarError>> {
        let id = self.peers.get(from).copied();
        if let (Some(p), Ok(body)) = (id, chunk.encode()) {
            self.seen_entry(keccak256(&body)).1.insert(p);
        }
        match self.sidecars.insert_from(id, chunk.clone()) {
            Err(SidecarError::BudgetExceeded | SidecarError::StoreFull)
                if self
                    .sidecars
                    .evict_oldest_settled(chunk.block_hash, chunk.payload.len())
                    > 0 =>
            {
                Some(self.sidecars.insert_from(id, chunk))
            }
            res => Some(res),
        }
    }

    /// The frames that pass a stored, checked sidecar on to every PQ peer but `from` and the
    /// peers that already have it, once, and only for the current or previous epoch.
    pub fn relay_sidecar(
        &mut self,
        from: &PeerId,
        chunks: &[SidecarChunk],
    ) -> Vec<(PeerId, u64, Vec<u8>)> {
        let from = self.peers.get(from).copied();
        let mut out = Vec::new();
        for c in chunks {
            let Ok(body) = c.encode() else {
                continue;
            };
            if !self.is_recent_epoch(c.epoch) {
                continue;
            }
            let digest = keccak256(&body);
            if let Some(p) = from {
                self.seen_entry(digest).1.insert(p);
            }
            out.extend(self.push_once(digest, &body));
        }
        self.map_out(out)
    }

    /// Store a locally produced and verified epoch proof and return `0xe6` announcements for PQ peers.
    pub fn insert_local_proof(&mut self, proof: EpochProof) -> Vec<(PeerId, u64, Vec<u8>)> {
        if !self.active {
            return Vec::new();
        }
        let peers = self.pq_ids();
        let out = self.proofs.insert_local(proof, &peers);
        self.map_out(out)
    }

    pub fn store_local_proof(&mut self, proof: EpochProof) {
        if self.active {
            self.proofs.insert_local(proof, &[]);
        }
    }

    /// Epoch switch: advance the head epoch, offer the pooled proofs to every peer again and prune
    /// sidecars outside the retention window.
    pub fn on_epoch_switch(&mut self, current_epoch: u64) -> usize {
        if current_epoch > self.current_epoch {
            self.current_epoch = current_epoch;
        }
        self.proofs.forget_offers();
        self.sidecars.prune(self.current_epoch)
    }

    /// Advance logical time; returns proof requests to retry with another announcer and the
    /// announcements of pooled proofs that a peer was not offered yet. Vote fetch timeouts are
    /// taken by [`Self::on_vote_tick`].
    pub fn on_tick(&mut self) -> Vec<(PeerId, u64, Vec<u8>)> {
        self.tick = self.tick.wrapping_add(1);
        self.clear_push_budget();
        let mut out = self.proofs.on_tick(self.tick);
        out.extend(self.proofs.offer_pooled(&self.pq_ids()));
        self.map_out(out)
    }

    /// A full vote or timeout body arrived on its existing path: record it as known so an
    /// announcement of the same body is not fetched.
    pub fn on_full_vote(&mut self, body: &[u8]) {
        self.votes.mark_known(keccak256(body));
    }

    /// An announce-and-fetch vote announcement from `peer` (once announcement codes exist).
    pub fn on_vote_announce(&mut self, peer: &PeerId, a: VoteAnnouncement) -> AnnounceOutcome {
        match self.gate(peer) {
            Ok(id) => self.votes.on_announce(id, a, self.vote_tick),
            Err(_) => AnnounceOutcome::Invalid,
        }
    }

    /// An announce-and-fetch message (0xe9 announcement or 0xeb body) from `peer`. Returns the
    /// messages to send as `(peer, code, body)` and the fetched `(code, body)` to hand to the
    /// consensus verifier, if a fetch completed with a valid body.
    pub fn on_vote_gossip(&mut self, peer: &PeerId, code: u64, body: &[u8]) -> VoteGossipResult {
        let Ok(id) = self.gate(peer) else {
            return (Vec::new(), None, None);
        };
        let (mut send, deliver, offence) = self.on_vote_message(id, code, body);
        for f in self.votes.drain(id, self.vote_tick) {
            send.extend(self.get_vote(f.peer, f.digest));
        }
        (send, deliver, offence)
    }

    fn on_vote_message(&mut self, id: u64, code: u64, body: &[u8]) -> VoteGossipResult {
        use crate::pq_vote_wire::VoteGossipMessage;
        let invalid = (Vec::new(), None, Some(Offence::Invalid));
        let Ok(msg) = VoteGossipMessage::decode(code, body) else {
            return invalid;
        };
        match msg {
            VoteGossipMessage::Announce { .. } => {
                let Some(a) = msg.to_announcement() else {
                    return invalid;
                };
                match self.votes.on_announce(id, a, self.vote_tick) {
                    AnnounceOutcome::Fetch(f) => (self.get_vote(f.peer, f.digest), None, None),
                    AnnounceOutcome::Invalid => invalid,
                    _ => (Vec::new(), None, None),
                }
            }
            VoteGossipMessage::Body {
                code: c,
                digest: d,
                body: b,
            } => {
                let Some(b) = b else {
                    // the peer does not send it now: try an alternate; not an offence, its cache is
                    // bounded. An answer nobody asked for is useless.
                    return match self.votes.on_missing(id, d, self.vote_tick) {
                        PayloadOutcome::Retry(f) => (self.get_vote(f.peer, f.digest), None, None),
                        PayloadOutcome::Unsolicited => (Vec::new(), None, Some(Offence::Useless)),
                        _ => (Vec::new(), None, None),
                    };
                };
                match self.votes.on_payload(id, d, &b, self.vote_tick) {
                    PayloadOutcome::Accepted { payload, .. } => {
                        let ok = crate::eth::BftMessage::decode_body(c, &payload)
                            .is_ok_and(|m| m.code() == c && m.encode_body() == payload);
                        if ok {
                            (Vec::new(), Some((c, payload)), None)
                        } else {
                            invalid
                        }
                    }
                    PayloadOutcome::Retry(f) => (
                        self.get_vote(f.peer, f.digest),
                        None,
                        Some(Offence::Invalid),
                    ),
                    // a late answer after a timeout looks the same: a light score only
                    PayloadOutcome::Unsolicited => (Vec::new(), None, Some(Offence::Useless)),
                    _ => invalid,
                }
            }
            // requests are answered by the session from the body cache, never routed here
            VoteGossipMessage::Get { .. } => (Vec::new(), None, None),
        }
    }

    fn get_vote(&self, id: u64, digest: alloy_primitives::B256) -> Vec<(PeerId, u64, Vec<u8>)> {
        match self.ids.get(&id) {
            Some(p) => vec![(
                *p,
                crate::eth::codes::GET_VOTE,
                crate::pq_vote_wire::VoteGossipMessage::Get { digest }.encode(),
            )],
            None => Vec::new(),
        }
    }

    /// Advance vote fetch time, also while [`Self::on_tick`] is paused: timed-out fetches retry with
    /// another announcer and queued fetches start. Returns the requests to send and the peers that
    /// announced a body and did not serve it in time.
    pub fn on_vote_tick(&mut self) -> (Frames, Vec<PeerId>) {
        let mut send = Vec::new();
        let mut slow = Vec::new();
        self.vote_tick = self.vote_tick.wrapping_add(1).max(self.tick);
        for (p, o) in self.votes.on_tick(self.vote_tick) {
            if !matches!(o, PayloadOutcome::Retry(f) if f.peer == p) {
                slow.extend(self.ids.get(&p).copied());
            }
            if let PayloadOutcome::Retry(f) = o {
                send.extend(self.get_vote(f.peer, f.digest));
            }
        }
        (send, slow)
    }

    /// Score of a PQ peer in the announce-and-fetch state.
    pub fn vote_score(&self, peer: &PeerId) -> Option<crate::pq_vote_fetch::PeerScore> {
        self.peers.get(peer).map(|id| self.votes.score(*id))
    }

    /// A fetched vote payload from `peer`.
    pub fn on_vote_payload(
        &mut self,
        peer: &PeerId,
        digest: alloy_primitives::B256,
        payload: &[u8],
    ) -> PayloadOutcome {
        match self.gate(peer) {
            Ok(id) => self.votes.on_payload(id, digest, payload, self.vote_tick),
            Err(_) => PayloadOutcome::Unsolicited,
        }
    }
}

const _: () =
    assert!(GET_EPOCH_PROOF == 0xe7 && EPOCH_PROOF == 0xe8 && codes::SIDECAR_RESERVED == 0xe5);

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::eth::codes::PQ_WIRE_VERSION;
    use crate::pq_epoch_proof::{EpochProofMessage, GetEpochProof, NewEpochProof};
    use alloy_primitives::{Bytes, B256};

    struct Chain;
    impl EpochChainView for Chain {
        fn active_circuit_version(&self, _epoch: u64) -> u16 {
            1
        }
        fn epoch_committed(&self, _e: u64) -> bool {
            true
        }
        fn proof_on_chain(&self, _e: u64) -> bool {
            false
        }
        fn epoch_roots(&self, _e: u64) -> Option<(B256, B256, B256)> {
            None
        }
        fn knows_block(&self, hash: B256) -> bool {
            hash == B256::repeat_byte(1)
        }
    }
    struct Yes;
    impl EpochProofCheck for Yes {
        fn verify(&self, _p: &crate::pq_epoch_proof::EpochProof) -> bool {
            true
        }
    }

    fn chunk(epoch: u64, idx: u16, count: u16) -> SidecarChunk {
        SidecarChunk {
            epoch,
            block_hash: B256::repeat_byte(1),
            scheme_id: 6,
            chunk_index: idx,
            chunk_count: count,
            payload: Bytes::from(vec![u8::try_from(idx).unwrap_or(0); 50]),
        }
    }

    fn setup() -> (PqGossip, PeerId, PeerId, PeerId) {
        let mut g = PqGossip::new();
        let (a, b, c) = (
            PeerId::repeat_byte(1),
            PeerId::repeat_byte(2),
            PeerId::repeat_byte(3),
        );
        g.on_connected(a, PQ_WIRE_VERSION);
        g.on_connected(b, PQ_WIRE_VERSION);
        g.on_connected(c, 101);
        g.set_active(true);
        (g, a, b, c)
    }

    #[test]
    fn sidecar_chunks_are_stored_relayed_once_and_served_from_the_store() {
        let (mut g, a, b, _) = setup();
        g.on_epoch_switch(2);
        let c0 = chunk(2, 0, 2).encode().unwrap();
        let (o, send) = g.on_message(&a, SIDECAR_CODE, &c0, &Chain, &Yes);
        assert!(!o.dropped && !o.sidecar_complete);
        assert_eq!(send, vec![(b, SIDECAR_CODE, c0.clone())]);
        // duplicate: dropped, not relayed
        let (o, send) = g.on_message(&b, SIDECAR_CODE, &c0, &Chain, &Yes);
        assert!(o.dropped && send.is_empty());
        let c1 = chunk(2, 1, 2).encode().unwrap();
        let (o, _) = g.on_message(&a, SIDECAR_CODE, &c1, &Chain, &Yes);
        assert!(o.sidecar_complete);
        assert!(g.sidecars().is_complete(2, B256::repeat_byte(1)));
        // malformed body dropped
        let (o, send) = g.on_message(&a, SIDECAR_CODE, &[0xc0], &Chain, &Yes);
        assert!(o.dropped && send.is_empty());
    }

    #[test]
    fn a_dropped_chunk_coming_back_is_not_relayed_again() {
        // An epoch attestation rides 0xe5 under a block's key; settle drops it as a variant that
        // does not match the header, so every copy from another peer used to look new and was
        // pushed to every peer again: a relay loop across the validators.
        let (mut g, a, b, _) = setup();
        let d = PeerId::repeat_byte(4);
        g.on_connected(d, PQ_WIRE_VERSION);
        g.on_epoch_switch(2);
        let body = chunk(1, 0, 1).encode().unwrap();
        let (_, send) = g.on_message(&a, SIDECAR_CODE, &body, &Chain, &Yes);
        assert_eq!(send.len(), 2, "pushed once to b and d");
        assert_eq!(
            g.sidecars_mut().settle(1, B256::repeat_byte(1), |_| false),
            Some(false)
        );
        assert!(g.sidecars().get(1, B256::repeat_byte(1)).is_none());
        for p in [b, d, a] {
            let (_, send) = g.on_message(&p, SIDECAR_CODE, &body, &Chain, &Yes);
            assert!(
                send.is_empty(),
                "a chunk already relayed is never pushed again"
            );
            g.sidecars_mut().settle(1, B256::repeat_byte(1), |_| false);
        }
    }

    #[test]
    fn old_epoch_chunks_are_stored_but_not_pushed() {
        let (mut g, a, b, _) = setup();
        g.on_epoch_switch(5);
        let old = chunk(3, 0, 1);
        let (o, send) = g.on_message(&a, SIDECAR_CODE, &old.encode().unwrap(), &Chain, &Yes);
        assert!(!o.dropped && send.is_empty());
        assert!(g.sidecars().get(3, B256::repeat_byte(1)).is_some());
        assert!(g.relay_sidecar(&a, &[old]).is_empty());
        let recent = chunk(4, 0, 1);
        assert_eq!(g.relay_sidecar(&a, std::slice::from_ref(&recent)).len(), 1);
        // and once only
        assert!(g.relay_sidecar(&b, &[recent]).is_empty());
    }

    #[test]
    fn relay_skips_peers_that_sent_the_chunk_and_is_budgeted() {
        let (mut g, a, b, _) = setup();
        let d = PeerId::repeat_byte(4);
        g.on_connected(d, PQ_WIRE_VERSION);
        g.on_epoch_switch(2);
        let c = chunk(2, 0, 1);
        g.store_awaited_sidecar(&b, c.clone());
        let send = g.relay_sidecar(&a, &[c]);
        assert_eq!(send.iter().map(|s| s.0).collect::<Vec<_>>(), vec![d]);
        // a bulk push stops at the per-peer budget of one tick
        let big = |i: u16| SidecarChunk {
            payload: Bytes::from(vec![7u8; 100_000]),
            ..chunk(2, i, 64)
        };
        let all: Vec<_> = (0..64).map(big).collect();
        let n = g
            .relay_sidecar(&a, &all)
            .iter()
            .filter(|s| s.0 == d)
            .count();
        assert!(n < 64 && n * 100_000 <= MAX_SIDECAR_PUSH_BYTES_PER_PEER_PER_TICK + 200);
    }

    #[test]
    fn non_pq_sessions_and_inactive_fork_ignore_pq_messages() {
        let (mut g, a, _, c) = setup();
        let body = chunk(1, 0, 1).encode().unwrap();
        let (o, send) = g.on_message(&c, SIDECAR_CODE, &body, &Chain, &Yes);
        assert_eq!(o.ignored, Some(Ignored::NotPqSession));
        assert!(send.is_empty());
        g.set_active(false);
        let (o, _) = g.on_message(&a, SIDECAR_CODE, &body, &Chain, &Yes);
        assert_eq!(o.ignored, Some(Ignored::ForkInactive));
        assert!(g.sidecars().is_empty());
        let ann = EpochProofMessage::New(NewEpochProof {
            epoch: 1,
            proof_hash: B256::repeat_byte(2),
            size: 10,
        })
        .encode();
        let (o, send) = g.on_message(&a, 0xe6, &ann, &Chain, &Yes);
        assert_eq!(o.ignored, Some(Ignored::ForkInactive));
        assert!(send.is_empty());
        let (o, _) = g.on_message(&a, 0x04, &ann, &Chain, &Yes);
        assert_eq!(o.ignored, Some(Ignored::NotPqCode));
    }

    #[test]
    fn sidecar_store_keeps_ten_epochs_across_epoch_switches() {
        let (mut g, a, _, _) = setup();
        for e in 0..=15u64 {
            g.on_epoch_switch(e);
            g.on_message(
                &a,
                SIDECAR_CODE,
                &chunk(e, 0, 1).encode().unwrap(),
                &Chain,
                &Yes,
            );
        }
        // Epoch switches keep every unproven epoch, even older than 10.
        assert_eq!(g.sidecars().len(), 16);
        // Unproven epochs older than 10 are retained (prover outage).
        assert_eq!(g.on_epoch_switch(20), 0);
        assert!(g.sidecars().get(0, B256::repeat_byte(1)).is_some());
        for e in 5..10u64 {
            g.sidecars_mut().record_proof_commit(e, e + 1);
        }
        assert_eq!(g.on_epoch_switch(20), 5);
        assert!(g.sidecars().get(10, B256::repeat_byte(1)).is_some());
        assert!(g.sidecars().get(9, B256::repeat_byte(1)).is_none());
        assert_eq!(g.on_epoch_switch(20), 0);
    }

    #[test]
    fn epoch_proof_requests_are_served_and_disconnects_map_to_peer_ids() {
        let (mut g, a, _, _) = setup();
        let get = EpochProofMessage::Get(GetEpochProof {
            request_id: 3,
            epoch: 1,
        })
        .encode();
        let (_, send) = g.on_message(&a, 0xe7, &get, &Chain, &Yes);
        assert_eq!(send.len(), 1);
        assert_eq!((send[0].0, send[0].1), (a, 0xe8));
        let ann = EpochProofMessage::New(NewEpochProof {
            epoch: 1,
            proof_hash: B256::repeat_byte(2),
            size: 10,
        })
        .encode();
        let (_, send) = g.on_message(&a, 0xe6, &ann, &Chain, &Yes);
        assert_eq!(send.len(), 1);
        assert_eq!((send[0].0, send[0].1), (a, 0xe7));
        // disconnecting the peer clears its fetch
        g.on_disconnected(&a);
        assert!(!g.is_pq_peer(&a));
        assert_eq!(g.pq_peer_count(), 1);
    }

    #[test]
    fn vote_announce_and_fetch_state_is_gated_and_full_votes_are_known() {
        let (mut g, a, _, c) = setup();
        let payload = b"vote".to_vec();
        let ann = VoteAnnouncement {
            round: 1,
            block_hash: B256::repeat_byte(1),
            signer: alloy_primitives::Address::repeat_byte(2),
            scheme_id: 6,
            digest: keccak256(&payload),
        };
        assert_eq!(g.on_vote_announce(&c, ann), AnnounceOutcome::Invalid);
        assert!(matches!(
            g.on_vote_announce(&a, ann),
            AnnounceOutcome::Fetch(_)
        ));
        assert!(matches!(
            g.on_vote_payload(&a, ann.digest, &payload),
            PayloadOutcome::Accepted { .. }
        ));
        assert_eq!(g.on_vote_announce(&a, ann), AnnounceOutcome::AlreadyKnown);
        let other = b"vote-2".to_vec();
        let ann2 = VoteAnnouncement {
            digest: keccak256(&other),
            ..ann
        };
        g.on_full_vote(&other);
        assert_eq!(g.on_vote_announce(&a, ann2), AnnounceOutcome::AlreadyKnown);
    }

    fn junk(epoch: u64, hash: B256, idx: u16, count: u16, len: usize) -> Vec<u8> {
        SidecarChunk {
            epoch,
            block_hash: hash,
            scheme_id: 6,
            chunk_index: idx,
            chunk_count: count,
            payload: Bytes::from(vec![0xAB; len]),
        }
        .encode()
        .unwrap()
    }

    fn hash_of(i: u64) -> B256 {
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&i.to_be_bytes());
        h[31] = 0xEE;
        B256::from(h)
    }

    /// A sidecar for an unknown block or out-of-window epoch must not be
    /// stored or relayed, and a peer flooding invalid sidecars must be disconnected.
    #[test]
    fn hunt_h30_unverified_unknown_block_sidecar_is_relayed_and_stored_without_byte_cap() {
        use crate::pq_sidecar::MAX_SIDECAR_CHUNK_BYTES;
        let (mut g, a, b, _) = setup();
        g.on_epoch_switch(5);
        let mut stored_bytes: usize = 0;
        let mut relayed_frames = 0usize;
        let mut disconnected = false;
        // 128 entries x 8 chunks x 128 KiB = 128 MiB from one peer, all junk.
        for e in 0..128u64 {
            for i in 0..8u16 {
                let body = junk(u64::MAX - e, hash_of(e), i, 8, MAX_SIDECAR_CHUNK_BYTES);
                let (o, send) = g.on_message(&a, SIDECAR_CODE, &body, &Chain, &Yes);
                if !o.dropped {
                    stored_bytes += MAX_SIDECAR_CHUNK_BYTES;
                }
                if o.disconnect.contains(&a) {
                    disconnected = true;
                }
                relayed_frames += send.iter().filter(|(p, _, _)| *p == b).count();
            }
        }
        assert_eq!(
            relayed_frames, 0,
            "unverified sidecars for an unknown block in epoch u64::MAX must not be relayed"
        );
        assert!(
            stored_bytes <= 32 * 1024 * 1024,
            "store accepted {} MiB of junk from one peer",
            stored_bytes / (1024 * 1024)
        );
        assert_eq!(g.sidecars().len(), 0);
        // Unknown-block and out-of-window chunks are dropped without a strike,
        // because an honest relayer ahead of this node sends the same chunks.
        let _ = disconnected;
        assert!(
            !disconnected,
            "peer relaying unknown/out-of-window sidecars must not be disconnected"
        );
    }

    /// Far-future-epoch sidecars are refused and penalised on receipt, and
    /// any far-future entry already in the store is pruned at the next epoch switch.
    #[test]
    fn hunt_h31_far_future_sidecars_are_refused_and_pruned() {
        use crate::pq_sidecar::MAX_SIDECAR_ENTRIES;
        let (mut g, a, b, _) = setup();
        g.on_epoch_switch(20);
        let mut accepted = 0usize;
        for i in 0..64u64 {
            let body = junk(u64::MAX - i, hash_of(i), 0, 1, 1);
            let (o, send) = g.on_message(&a, SIDECAR_CODE, &body, &Chain, &Yes);
            if !o.dropped {
                accepted += 1;
            }
            assert!(send.is_empty(), "far-future sidecar relayed");
        }
        assert_eq!(accepted, 0, "far-future sidecars must be refused");
        assert_eq!(g.sidecars().len(), 0);
        // entries that reached the store another way (local insert) are pruned above the window
        for i in 0..8u64 {
            let c = SidecarChunk {
                epoch: u64::MAX - i,
                block_hash: hash_of(i),
                scheme_id: 6,
                chunk_index: 0,
                chunk_count: 1,
                payload: Bytes::from(vec![0xAB; 1]),
            };
            g.sidecars_mut().insert(c).unwrap();
        }
        g.sidecars_mut().insert(chunk(21, 0, 1)).unwrap();
        assert_eq!(g.sidecars().len(), 9);
        assert_eq!(g.on_epoch_switch(20), 8);
        assert_eq!(g.sidecars().len(), 1);
        assert!(g.sidecars().len() < MAX_SIDECAR_ENTRIES);
        let real = chunk(20, 0, 1).encode().unwrap();
        let (o, send) = g.on_message(&b, SIDECAR_CODE, &real, &Chain, &Yes);
        assert!(
            !o.dropped && send.contains(&(a, SIDECAR_CODE, real.clone())),
            "the real current-epoch sidecar must be stored and relayed"
        );
    }

    /// A first unverified writer must not stop the real chunk of the same
    /// `(epoch, block_hash)` from being stored and relayed.
    #[test]
    fn hunt_6299_competing_sidecar_chunk_is_stored_and_relayed() {
        let (mut g, a, b, _c) = setup();
        g.on_epoch_switch(2);
        let mut junk = chunk(2, 0, 1);
        junk.payload = Bytes::from(vec![0xAB; 7]);
        let junk_body = junk.encode().unwrap();
        let (o, _) = g.on_message(&a, SIDECAR_CODE, &junk_body, &Chain, &Yes);
        assert!(!o.dropped);
        let real = chunk(2, 0, 1).encode().unwrap();
        let (o, send) = g.on_message(&b, SIDECAR_CODE, &real, &Chain, &Yes);
        assert!(
            !o.dropped,
            "real chunk refused as a conflict with the first writer"
        );
        assert!(
            send.contains(&(a, SIDECAR_CODE, real.clone())),
            "real chunk not relayed"
        );
        assert_eq!(g.sidecars().variants_of(2, B256::repeat_byte(1)), 2);
        assert_eq!(g.sidecars().get(2, B256::repeat_byte(1)), None);
        // the same peer repeating its junk is a duplicate and is not relayed
        let (o, send) = g.on_message(&a, SIDECAR_CODE, &junk_body, &Chain, &Yes);
        assert!(o.dropped && send.is_empty());
    }
}

#[cfg(test)]
mod sg_gap_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::eth::codes::PQ_WIRE_VERSION;
    use alloy_primitives::{Bytes, B256};

    /// Models `reader.header(h).is_some()`: every hash is a stored header.
    struct AllKnown;
    impl EpochChainView for AllKnown {
        fn active_circuit_version(&self, _epoch: u64) -> u16 {
            1
        }
        fn epoch_committed(&self, _e: u64) -> bool {
            true
        }
        fn proof_on_chain(&self, _e: u64) -> bool {
            false
        }
        fn epoch_roots(&self, _e: u64) -> Option<(B256, B256, B256)> {
            None
        }
        fn knows_block(&self, _h: B256) -> bool {
            true
        }
    }
    /// A node that has not imported the block yet.
    struct NotYetImported;
    impl EpochChainView for NotYetImported {
        fn active_circuit_version(&self, _epoch: u64) -> u16 {
            1
        }
        fn epoch_committed(&self, _e: u64) -> bool {
            true
        }
        fn proof_on_chain(&self, _e: u64) -> bool {
            false
        }
        fn epoch_roots(&self, _e: u64) -> Option<(B256, B256, B256)> {
            None
        }
        fn knows_block(&self, _h: B256) -> bool {
            false
        }
    }
    struct NoV;
    impl EpochProofCheck for NoV {
        fn verify(&self, _p: &crate::pq_epoch_proof::EpochProof) -> bool {
            false
        }
    }

    fn h(i: u64) -> B256 {
        let mut x = [0u8; 32];
        x[..8].copy_from_slice(&i.to_be_bytes());
        x[31] = 0x5A;
        B256::from(x)
    }
    fn body(epoch: u64, hash: B256) -> Vec<u8> {
        SidecarChunk {
            epoch,
            block_hash: hash,
            scheme_id: 6,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from(vec![0x01]),
        }
        .encode()
        .unwrap()
    }

    fn run_relay<CB: EpochChainView>(b_epoch: u64, chunk_epoch: u64, b_chain: &CB, label: &str) {
        let attacker = PeerId::repeat_byte(0xA7);
        let node_a = PeerId::repeat_byte(0x0A);
        let node_b = PeerId::repeat_byte(0x0B);
        let mut ga = PqGossip::new();
        ga.on_connected(attacker, PQ_WIRE_VERSION);
        ga.on_connected(node_b, PQ_WIRE_VERSION);
        ga.set_active(true);
        ga.on_epoch_switch(5);
        let mut gb = PqGossip::new();
        gb.on_connected(node_a, PQ_WIRE_VERSION);
        gb.set_active(true);
        gb.on_epoch_switch(b_epoch);
        let mut relayed = 0;
        for i in 0..u64::from(MAX_SIDECAR_STRIKES) {
            let (o, send) = ga.on_message(
                &attacker,
                SIDECAR_CODE,
                &body(chunk_epoch, h(i)),
                &AllKnown,
                &NoV,
            );
            assert!(!o.dropped, "A must accept chunk {i}");
            for (p, code, b) in send {
                if p == node_b {
                    relayed += 1;
                    let (ob, _) = gb.on_message(&node_a, code, &b, b_chain, &NoV);
                    println!(
                        "[{label}] relay #{relayed}: B dropped={} disconnect_A={}",
                        ob.dropped,
                        ob.disconnect.contains(&node_a)
                    );
                    assert!(!ob.disconnect.contains(&node_a),
                        "[{label}] honest relayer A disconnected by B after {relayed} relayed chunks that A had validly accepted");
                }
            }
        }
    }

    /// G1a: B is one epoch behind (chunk epoch = A.cur+1 = 6, outside B's window [0,5]).
    #[test]
    fn sg_g1_lagging_peer_disconnects_honest_relayer_epoch() {
        run_relay(4, 6, &AllKnown, "epoch-behind");
    }

    /// G1b: same epoch, but B has not imported the block yet when the relayed chunk arrives.
    #[test]
    fn sg_g1_lagging_peer_disconnects_honest_relayer_unimported_block() {
        run_relay(5, 5, &NotYetImported, "not-imported");
    }

    fn h76_body(epoch: u64, hash: B256, payload: u8) -> Vec<u8> {
        SidecarChunk {
            epoch,
            block_hash: hash,
            scheme_id: 6,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from(vec![payload]),
        }
        .encode()
        .unwrap()
    }

    /// (a) four sybils fill the variant cap of each block key before the honest peer's real chunk.
    #[test]
    fn hunt_h76_sybil_variants_do_not_disconnect_honest_relayer() {
        let honest = PeerId::repeat_byte(0x0A);
        let sybils: Vec<PeerId> = (0..4u8).map(|i| PeerId::repeat_byte(0xB0 + i)).collect();
        let mut g = PqGossip::new();
        g.on_connected(honest, PQ_WIRE_VERSION);
        for s in &sybils {
            g.on_connected(*s, PQ_WIRE_VERSION);
        }
        g.set_active(true);
        g.on_epoch_switch(5);
        for i in 0..u64::from(MAX_SIDECAR_STRIKES) {
            for (k, s) in sybils.iter().enumerate() {
                let (o, _) = g.on_message(
                    s,
                    SIDECAR_CODE,
                    &h76_body(5, h(i), 0xE0 + u8::try_from(k).unwrap()),
                    &AllKnown,
                    &NoV,
                );
                assert!(
                    o.disconnect.is_empty(),
                    "sybil {k} block {i}: {:?}",
                    o.disconnect
                );
            }
            let (o, _) = g.on_message(
                &honest,
                SIDECAR_CODE,
                &h76_body(5, h(i), 0x01),
                &AllKnown,
                &NoV,
            );
            assert!(o.dropped, "honest chunk over variant cap is dropped");
            assert!(
                !o.disconnect.contains(&honest),
                "honest peer must not be disconnected when sybils fill the variant cap (block {i})"
            );
        }
    }

    /// (b) an honest relayer forwards both the real chunk and an attacker's variant of the same key.
    #[test]
    fn hunt_h76_honest_relayer_of_two_variants_is_not_struck() {
        let relayer = PeerId::repeat_byte(0x0A);
        let mut g = PqGossip::new();
        g.on_connected(relayer, PQ_WIRE_VERSION);
        g.set_active(true);
        g.on_epoch_switch(5);
        for i in 0..u64::from(MAX_SIDECAR_STRIKES) {
            let (o1, _) = g.on_message(
                &relayer,
                SIDECAR_CODE,
                &h76_body(5, h(i), 0x01),
                &AllKnown,
                &NoV,
            );
            let (o2, _) = g.on_message(
                &relayer,
                SIDECAR_CODE,
                &h76_body(5, h(i), 0xEE),
                &AllKnown,
                &NoV,
            );
            assert!(!o1.disconnect.contains(&relayer));
            assert!(
                o2.dropped,
                "second competing variant from same peer is dropped"
            );
            assert!(
                !o2.disconnect.contains(&relayer),
                "honest relayer must not be disconnected for relaying two variants (block {i})"
            );
        }
    }

    #[test]
    fn archive_gossip_retains_sidecars_across_epoch_switches() {
        let mut g = PqGossip::new();
        g.set_active(true);
        g.set_archive(true);
        assert!(g.is_archive());

        let p = PeerId::repeat_byte(0x42);
        g.on_connected(p, PQ_WIRE_VERSION);

        for epoch in 0..=14u64 {
            let chunk = SidecarChunk {
                epoch,
                block_hash: h(epoch + 1),
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: Bytes::from_static(b"sidecar-payload"),
            };
            let body = chunk.encode().unwrap();
            g.on_epoch_switch(epoch);
            let (out, _) = g.on_message(&p, SIDECAR_CODE, &body, &AllKnown, &NoV);
            assert!(out.sidecar_complete);
        }

        // Advance well past K = 10: archive retains every epoch from 0..=14.
        assert_eq!(g.on_epoch_switch(25), 0);
        assert_eq!(g.sidecars().len(), 15);
        assert!(g.sidecars().is_complete(0, h(1)));

        // Far-future spam (> current_epoch + 1) is still dropped even on an archive node.
        let future = SidecarChunk {
            epoch: 27,
            block_hash: h(99),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from_static(b"future"),
        };
        let (out, _) = g.on_message(&p, SIDECAR_CODE, &future.encode().unwrap(), &AllKnown, &NoV);
        assert!(out.dropped);
        assert_eq!(g.sidecars().len(), 15);
    }

    #[test]
    fn awaited_and_originated_sidecars_never_wedge_on_peer_or_store_budget() {
        let mut g = PqGossip::new();
        // Tight non-archive budgets: 1 KiB per-peer, 2 KiB total store.
        *g.sidecars_mut() = SidecarStore::with_byte_budgets(10, 1024, 2048, 1024);
        let peer = PeerId::repeat_byte(0x50);
        g.on_connected(peer, PQ_WIRE_VERSION);
        g.set_active(true);

        // One peer serves 16 awaited 256 B sidecars (4 KiB total: 4x peer cap, 2x store cap).
        for i in 1..=16u64 {
            let epoch = 18 + i / 4;
            let hash = h(i);
            let payload = Bytes::from(vec![u8::try_from(i).unwrap(); 256]);
            let chunk = SidecarChunk {
                epoch,
                block_hash: hash,
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: payload.clone(),
            };
            assert_eq!(
                g.store_awaited_sidecar(&peer, chunk),
                Some(Ok(InsertOutcome::Complete)),
                "awaited sidecar wedged at block {i}"
            );
            assert_eq!(
                g.sidecars_mut()
                    .settle(epoch, hash, |raw| raw == payload.as_ref()),
                Some(true),
                "settle failed at block {i}"
            );
        }

        // Local origination also evicts oldest settled entries instead of wedging on store cap.
        for i in 17..=24u64 {
            let epoch = 18 + i / 4;
            let hash = h(i);
            let chunk = SidecarChunk {
                epoch,
                block_hash: hash,
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: Bytes::from(vec![u8::try_from(i).unwrap(); 256]),
            };
            assert!(
                g.originate_sidecar(&chunk).is_ok(),
                "local originate_sidecar wedged at block {i}"
            );
            assert!(g.sidecars().is_complete(epoch, hash));
        }
    }
}
