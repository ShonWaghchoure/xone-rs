//! Announce-and-fetch gossip for PQ votes and timeouts (XDPoS PQ Consensus v0.5 section 5.7),
//! replacing full-payload flooding. Pure deterministic state machine: no I/O, no wall clock;
//! time is an explicit logical tick supplied by the caller.
//!
//! Devnet-only, behind the `pq-devnet` feature. Peer sessions drive it through
//! [`crate::pq_gossip::PqGossip`] on the announce-and-fetch eth version. Nothing here activates
//! on any live network without a fork-block decision by the owner.
//!
//! Flow: a peer announces `(round, block_hash, signer, scheme_id, digest)`. If the digest is
//! unknown and not already in flight, the receiver fetches the payload once from one announcer.
//! Further announcers of the same digest are remembered as alternates. If the fetch times out
//! or the payload is invalid, the next alternate is tried. Payloads are accepted only from the
//! peer that was asked, only within the size cap, and only if `keccak256(payload)` equals the
//! digest. Signature verification itself stays with the existing consensus verifier.
//!
//! Side-channel note: announcements, digests and payloads are public gossip data; no secret key
//! material is handled.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{keccak256, Address, B256};
use xone_primitives::MAX_SIGNER_SLOTS;

/// Maximum payload bytes accepted for one vote or timeout body.
pub const MAX_VOTE_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum in-flight fetches per peer.
pub const MAX_INFLIGHT_PER_PEER: usize = 8;
/// Maximum in-flight fetches overall.
pub const MAX_INFLIGHT_TOTAL: usize = 1024;
/// Maximum alternate announcers remembered per digest.
pub const MAX_ANNOUNCERS_PER_DIGEST: usize = 8;
/// Maximum remembered known digests.
pub const MAX_KNOWN_DIGESTS: usize = 131_072;
/// Logical ticks before a fetch times out.
pub const FETCH_TIMEOUT_TICKS: u64 = 4;
/// Maximum fetch attempts (across announcers) per digest.
pub const MAX_FETCH_ATTEMPTS: u8 = 3;
pub const MAX_QUEUED_PER_PEER: usize = 2 * MAX_SIGNER_SLOTS;
pub const MAX_QUEUED_TOTAL: usize = 64 * MAX_QUEUED_PER_PEER;
pub const MAX_QUEUE_AGE_TICKS: u64 = 30;
pub const SAME_PEER_RETRY_DELAY_TICKS: u64 = 2;

/// Compact announcement of a PQ vote or timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteAnnouncement {
    pub round: u64,
    pub block_hash: B256,
    pub signer: Address,
    pub scheme_id: u16,
    pub digest: B256,
}

/// A fetch the caller must send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    pub peer: u64,
    pub digest: B256,
}

/// Outcome of an announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnounceOutcome {
    /// Unknown digest: fetch it from this announcer.
    Fetch(FetchRequest),
    /// Digest already known locally.
    AlreadyKnown,
    /// Digest already being fetched; announcer remembered as an alternate.
    Coalesced,
    Queued,
    /// Neither fetched nor queued because a cap was reached.
    Capped,
    /// Announcement is malformed (zero scheme or zero digest).
    Invalid,
}

/// Outcome of a delivered payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayloadOutcome {
    /// Valid payload for an outstanding fetch; hand to the verifier.
    Accepted {
        announcement: VoteAnnouncement,
        payload: Vec<u8>,
    },
    /// Payload from a peer that was not asked for this digest.
    Unsolicited,
    /// Payload exceeds the size cap.
    Oversized,
    /// Payload hash does not match the digest.
    DigestMismatch,
    /// Fetch failed and was retried with another announcer.
    Retry(FetchRequest),
    Queued,
    /// Fetch failed and no announcer to ask, attempt or queue room remains.
    Dropped,
}

#[derive(Clone, Debug)]
struct Pending {
    announcement: VoteAnnouncement,
    attempts: u8,
    alternates: VecDeque<u64>,
    tried: BTreeSet<u64>,
    same_peer_retried: bool,
    queued_at: u64,
    not_before: u64,
}

#[derive(Clone, Debug)]
struct Inflight {
    pending: Pending,
    requested_from: u64,
    requested_at: u64,
}

/// Per-peer counters for scoring.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerScore {
    pub unsolicited: u32,
    pub oversized: u32,
    pub digest_mismatch: u32,
    pub timeouts: u32,
}

/// Announce-and-fetch state.
#[derive(Clone, Debug, Default)]
pub struct VoteFetch {
    known: BTreeSet<B256>,
    known_order: VecDeque<B256>,
    inflight: BTreeMap<B256, Inflight>,
    per_peer: BTreeMap<u64, usize>,
    waiting: BTreeMap<B256, Pending>,
    queues: BTreeMap<u64, VecDeque<B256>>,
    scores: BTreeMap<u64, PeerScore>,
}

impl VoteFetch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_known(&self, digest: B256) -> bool {
        self.known.contains(&digest)
    }

    /// Digests whose outstanding fetch was sent to `peer`.
    pub fn inflight_digests_from(&self, peer: u64) -> Vec<B256> {
        self.inflight
            .iter()
            .filter(|(_, f)| f.requested_from == peer)
            .map(|(d, _)| *d)
            .collect()
    }

    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    pub fn inflight_for_peer(&self, peer: u64) -> usize {
        self.per_peer.get(&peer).copied().unwrap_or(0)
    }

    pub fn queued_for_peer(&self, peer: u64) -> usize {
        self.queues.get(&peer).map_or(0, VecDeque::len)
    }

    pub fn queued_len(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }

    pub fn score(&self, peer: u64) -> PeerScore {
        self.scores.get(&peer).copied().unwrap_or(PeerScore {
            unsolicited: 0,
            oversized: 0,
            digest_mismatch: 0,
            timeouts: 0,
        })
    }

    /// Mark a digest as known (for example a vote we created or verified through another path).
    pub fn mark_known(&mut self, digest: B256) {
        if self.known.insert(digest) {
            self.known_order.push_back(digest);
            while self.known_order.len() > MAX_KNOWN_DIGESTS {
                if let Some(old) = self.known_order.pop_front() {
                    self.known.remove(&old);
                }
            }
        }
        if let Some(f) = self.inflight.remove(&digest) {
            self.dec_peer(f.requested_from);
        }
        self.take_waiting(digest);
    }

    fn dec_peer(&mut self, peer: u64) {
        if let Some(n) = self.per_peer.get_mut(&peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_peer.remove(&peer);
            }
        }
    }

    fn can_request(&self, peer: u64) -> bool {
        self.inflight.len() < MAX_INFLIGHT_TOTAL
            && self.inflight_for_peer(peer) < MAX_INFLIGHT_PER_PEER
    }

    fn has_queue_room(&self, peer: u64) -> bool {
        self.queued_for_peer(peer) < MAX_QUEUED_PER_PEER && self.queued_len() < MAX_QUEUED_TOTAL
    }

    fn start(&mut self, mut pending: Pending, peer: u64, tick: u64) -> FetchRequest {
        let digest = pending.announcement.digest;
        pending.attempts = pending.attempts.saturating_add(1);
        pending.tried.insert(peer);
        let tried = &pending.tried;
        pending.alternates.retain(|p| !tried.contains(p));
        self.inflight.insert(
            digest,
            Inflight {
                pending,
                requested_from: peer,
                requested_at: tick,
            },
        );
        *self.per_peer.entry(peer).or_insert(0) += 1;
        FetchRequest { peer, digest }
    }

    fn take_waiting(&mut self, digest: B256) -> Option<Pending> {
        let pending = self.waiting.remove(&digest)?;
        for peer in &pending.alternates {
            if let Some(q) = self.queues.get_mut(peer) {
                q.retain(|d| *d != digest);
                if q.is_empty() {
                    self.queues.remove(peer);
                }
            }
        }
        Some(pending)
    }

    fn enqueue(&mut self, mut pending: Pending) -> bool {
        let digest = pending.announcement.digest;
        for peer in std::mem::take(&mut pending.alternates) {
            if self.has_queue_room(peer) {
                self.queues.entry(peer).or_default().push_back(digest);
                pending.alternates.push_back(peer);
            }
        }
        let queued = !pending.alternates.is_empty();
        if queued {
            self.waiting.insert(digest, pending);
        }
        queued
    }

    pub fn drain(&mut self, peer: u64, tick: u64) -> Vec<FetchRequest> {
        let mut out = Vec::new();
        while self.can_request(peer) {
            let next = self.queues.get(&peer).and_then(|q| {
                q.iter()
                    .copied()
                    .find(|d| self.waiting.get(d).is_some_and(|p| p.not_before <= tick))
            });
            let Some(pending) = next.and_then(|d| self.take_waiting(d)) else {
                break;
            };
            out.push(self.start(pending, peer, tick));
        }
        out
    }

    pub fn remove_peer(&mut self, peer: u64, tick: u64) {
        for digest in self.queues.remove(&peer).into_iter().flatten() {
            if let Some(p) = self.waiting.get_mut(&digest) {
                p.alternates.retain(|a| *a != peer);
                if p.alternates.is_empty() {
                    self.waiting.remove(&digest);
                }
            }
        }
        for f in self.inflight.values_mut() {
            f.pending.alternates.retain(|a| *a != peer);
        }
        for digest in self.inflight_digests_from(peer) {
            if let Some(mut f) = self.inflight.remove(&digest) {
                if f.pending.attempts < MAX_FETCH_ATTEMPTS {
                    f.pending.queued_at = tick;
                    self.enqueue(f.pending);
                }
            }
        }
        self.per_peer.remove(&peer);
        self.scores.remove(&peer);
    }

    /// Handle an announcement from `peer` at logical `tick`.
    pub fn on_announce(&mut self, peer: u64, a: VoteAnnouncement, tick: u64) -> AnnounceOutcome {
        if a.scheme_id == 0 || a.digest.is_zero() {
            return AnnounceOutcome::Invalid;
        }
        if self.known.contains(&a.digest) {
            return AnnounceOutcome::AlreadyKnown;
        }
        if let Some(f) = self.inflight.get_mut(&a.digest) {
            let p = &mut f.pending;
            if !p.tried.contains(&peer)
                && !p.alternates.contains(&peer)
                && p.alternates.len() < MAX_ANNOUNCERS_PER_DIGEST
            {
                p.alternates.push_back(peer);
            }
            return AnnounceOutcome::Coalesced;
        }
        let waiting = self.waiting.get(&a.digest);
        if waiting.is_some_and(|p| p.tried.contains(&peer)) {
            return AnnounceOutcome::Coalesced;
        }
        let new = Pending {
            announcement: a,
            attempts: 0,
            alternates: VecDeque::new(),
            tried: BTreeSet::new(),
            same_peer_retried: false,
            queued_at: tick,
            not_before: tick,
        };
        if self.can_request(peer) {
            let pending = self.take_waiting(a.digest).unwrap_or(new);
            return AnnounceOutcome::Fetch(self.start(pending, peer, tick));
        }
        if waiting.is_some_and(|p| p.alternates.contains(&peer)) {
            return AnnounceOutcome::Coalesced;
        }
        if waiting.is_some_and(|p| p.alternates.len() >= MAX_ANNOUNCERS_PER_DIGEST)
            || !self.has_queue_room(peer)
        {
            return AnnounceOutcome::Capped;
        }
        self.queues.entry(peer).or_default().push_back(a.digest);
        self.waiting
            .entry(a.digest)
            .or_insert(new)
            .alternates
            .push_back(peer);
        AnnounceOutcome::Queued
    }

    /// Fail the fetch of `digest` and try the next alternate announcer. Without a free alternate
    /// the digest waits in the queue of each alternate; without any alternate it waits once more
    /// for the same peer if `same_peer` is set.
    fn fail_over(&mut self, digest: B256, tick: u64, same_peer: bool) -> PayloadOutcome {
        let Some(f) = self.inflight.remove(&digest) else {
            return PayloadOutcome::Dropped;
        };
        self.dec_peer(f.requested_from);
        let mut p = f.pending;
        if p.attempts >= MAX_FETCH_ATTEMPTS {
            return PayloadOutcome::Dropped;
        }
        let free = p.alternates.iter().copied().find(|a| self.can_request(*a));
        if let Some(next) = free {
            return PayloadOutcome::Retry(self.start(p, next, tick));
        }
        p.queued_at = tick;
        p.not_before = tick;
        if p.alternates.is_empty() && same_peer && !p.same_peer_retried {
            p.same_peer_retried = true;
            p.not_before = tick.saturating_add(SAME_PEER_RETRY_DELAY_TICKS);
            p.alternates.push_back(f.requested_from);
        }
        if self.enqueue(p) {
            PayloadOutcome::Queued
        } else {
            PayloadOutcome::Dropped
        }
    }

    /// Handle a payload delivered by `peer` for `digest` at logical `tick`.
    pub fn on_payload(
        &mut self,
        peer: u64,
        digest: B256,
        payload: &[u8],
        tick: u64,
    ) -> PayloadOutcome {
        let Some(f) = self.inflight.get(&digest) else {
            if payload.len() > MAX_VOTE_PAYLOAD_BYTES {
                self.scores.entry(peer).or_default().oversized =
                    self.score(peer).oversized.saturating_add(1);
            } else {
                self.scores.entry(peer).or_default().unsolicited =
                    self.score(peer).unsolicited.saturating_add(1);
            }
            return PayloadOutcome::Unsolicited;
        };
        if f.requested_from != peer {
            self.scores.entry(peer).or_default().unsolicited =
                self.score(peer).unsolicited.saturating_add(1);
            return PayloadOutcome::Unsolicited;
        }
        if payload.len() > MAX_VOTE_PAYLOAD_BYTES {
            self.scores.entry(peer).or_default().oversized =
                self.score(peer).oversized.saturating_add(1);
            let out = self.fail_over(digest, tick, false);
            return if matches!(out, PayloadOutcome::Retry(_)) {
                out
            } else {
                PayloadOutcome::Oversized
            };
        }
        if keccak256(payload) != digest {
            self.scores.entry(peer).or_default().digest_mismatch =
                self.score(peer).digest_mismatch.saturating_add(1);
            let out = self.fail_over(digest, tick, false);
            return if matches!(out, PayloadOutcome::Retry(_)) {
                out
            } else {
                PayloadOutcome::DigestMismatch
            };
        }
        let Some(f) = self.inflight.remove(&digest) else {
            return PayloadOutcome::Dropped;
        };
        self.dec_peer(f.requested_from);
        self.mark_known(digest);
        PayloadOutcome::Accepted {
            announcement: f.pending.announcement,
            payload: payload.to_vec(),
        }
    }

    /// The peer asked for `digest` answered that it no longer holds the body: retry with another
    /// announcer, or once more with this one later. An answer from a peer that was not asked is unsolicited.
    pub fn on_missing(&mut self, peer: u64, digest: B256, tick: u64) -> PayloadOutcome {
        match self.inflight.get(&digest) {
            Some(f) if f.requested_from == peer => self.fail_over(digest, tick, true),
            _ => PayloadOutcome::Unsolicited,
        }
    }

    /// Advance logical time: time out stale fetches and retry with alternates, drop stale queued
    /// digests and start queued fetches. A timeout comes with the peer that did not answer in time;
    /// a queued fetch that starts comes as a `Retry` to the peer it is listed with.
    pub fn on_tick(&mut self, tick: u64) -> Vec<(u64, PayloadOutcome)> {
        let expired: Vec<B256> = self
            .inflight
            .iter()
            .filter(|(_, f)| tick.saturating_sub(f.requested_at) >= FETCH_TIMEOUT_TICKS)
            .map(|(d, _)| *d)
            .collect();
        let mut out = Vec::new();
        for d in expired {
            let Some(p) = self.inflight.get(&d).map(|f| f.requested_from) else {
                continue;
            };
            self.scores.entry(p).or_default().timeouts = self.score(p).timeouts.saturating_add(1);
            out.push((p, self.fail_over(d, tick, true)));
        }
        let stale: Vec<B256> = self
            .waiting
            .iter()
            .filter(|(_, p)| tick.saturating_sub(p.queued_at) >= MAX_QUEUE_AGE_TICKS)
            .map(|(d, _)| *d)
            .collect();
        for d in stale {
            self.take_waiting(d);
        }
        let queued: Vec<u64> = self.queues.keys().copied().collect();
        for p in queued {
            out.extend(
                self.drain(p, tick)
                    .into_iter()
                    .map(|f| (p, PayloadOutcome::Retry(f))),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ann(payload: &[u8]) -> VoteAnnouncement {
        VoteAnnouncement {
            round: 7,
            block_hash: B256::repeat_byte(1),
            signer: Address::repeat_byte(2),
            scheme_id: 0x0006,
            digest: keccak256(payload),
        }
    }

    #[test]
    fn fetch_on_miss_and_no_fetch_on_hit() {
        let mut g = VoteFetch::new();
        let body = b"vote-body-1".to_vec();
        let a = ann(&body);
        assert_eq!(
            g.on_announce(10, a, 0),
            AnnounceOutcome::Fetch(FetchRequest {
                peer: 10,
                digest: a.digest
            })
        );
        let out = g.on_payload(10, a.digest, &body, 1);
        assert!(matches!(out, PayloadOutcome::Accepted { .. }));
        assert!(g.is_known(a.digest));
        assert_eq!(g.inflight_len(), 0);
        assert_eq!(g.on_announce(11, a, 2), AnnounceOutcome::AlreadyKnown);
    }

    #[test]
    fn announcements_from_many_peers_coalesce_into_one_fetch() {
        let mut g = VoteFetch::new();
        let a = ann(b"vote-body-2");
        assert!(matches!(g.on_announce(1, a, 0), AnnounceOutcome::Fetch(_)));
        for p in 2..=20 {
            assert_eq!(g.on_announce(p, a, 0), AnnounceOutcome::Coalesced);
        }
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Coalesced);
        assert_eq!(g.inflight_len(), 1);
        assert_eq!(g.inflight_for_peer(1), 1);
    }

    #[test]
    fn timeout_retries_with_alternate_announcer() {
        let mut g = VoteFetch::new();
        let body = b"vote-body-3".to_vec();
        let a = ann(&body);
        g.on_announce(1, a, 0);
        g.on_announce(2, a, 0);
        g.on_announce(3, a, 0);
        assert!(g.on_tick(FETCH_TIMEOUT_TICKS - 1).is_empty());
        let out = g.on_tick(FETCH_TIMEOUT_TICKS);
        assert_eq!(
            out,
            vec![(
                1,
                PayloadOutcome::Retry(FetchRequest {
                    peer: 2,
                    digest: a.digest
                })
            )]
        );
        assert_eq!(g.score(1).timeouts, 1);
        assert_eq!(g.inflight_for_peer(1), 0);
        // late payload from the timed-out peer is unsolicited for this fetch
        assert_eq!(
            g.on_payload(1, a.digest, &body, 5),
            PayloadOutcome::Unsolicited
        );
        let out = g.on_tick(2 * FETCH_TIMEOUT_TICKS);
        assert_eq!(
            out,
            vec![(
                2,
                PayloadOutcome::Retry(FetchRequest {
                    peer: 3,
                    digest: a.digest
                })
            )]
        );
        assert!(matches!(
            g.on_payload(3, a.digest, &body, 9),
            PayloadOutcome::Accepted { .. }
        ));
    }

    #[test]
    fn attempts_are_bounded_and_drop_without_alternates() {
        let mut g = VoteFetch::new();
        let a = ann(b"vote-body-4");
        g.on_announce(1, a, 0);
        for p in 2..=6 {
            g.on_announce(p, a, 0);
        }
        let mut retries = 0;
        let mut t = 0;
        for _ in 0..5 {
            t += FETCH_TIMEOUT_TICKS;
            for (_, o) in g.on_tick(t) {
                if matches!(o, PayloadOutcome::Retry(_)) {
                    retries += 1;
                }
            }
        }
        assert_eq!(retries, usize::from(MAX_FETCH_ATTEMPTS - 1));
        assert_eq!(g.inflight_len(), 0);
        // dropped digest can be fetched again from a fresh announcement
        assert!(matches!(g.on_announce(9, a, t), AnnounceOutcome::Fetch(_)));

        let mut g = VoteFetch::new();
        g.on_announce(1, a, 0);
        assert_eq!(
            g.on_tick(FETCH_TIMEOUT_TICKS),
            vec![(1, PayloadOutcome::Queued)]
        );
        let again = FETCH_TIMEOUT_TICKS + SAME_PEER_RETRY_DELAY_TICKS;
        assert!(g.on_tick(again - 1).is_empty());
        let retry = FetchRequest {
            peer: 1,
            digest: a.digest,
        };
        assert_eq!(g.on_tick(again), vec![(1, PayloadOutcome::Retry(retry))]);
        assert_eq!(
            g.on_tick(again + FETCH_TIMEOUT_TICKS),
            vec![(1, PayloadOutcome::Dropped)]
        );
        assert_eq!((g.inflight_len(), g.queued_len()), (0, 0));
    }

    #[test]
    fn bad_unsolicited_and_oversized_payloads_are_scored() {
        let mut g = VoteFetch::new();
        let body = b"vote-body-5".to_vec();
        let a = ann(&body);
        // unsolicited
        assert_eq!(
            g.on_payload(4, a.digest, &body, 0),
            PayloadOutcome::Unsolicited
        );
        assert_eq!(g.score(4).unsolicited, 1);
        let big = vec![0u8; MAX_VOTE_PAYLOAD_BYTES + 1];
        assert_eq!(
            g.on_payload(4, keccak256(&big), &big, 0),
            PayloadOutcome::Unsolicited
        );
        assert_eq!(g.score(4).oversized, 1);

        g.on_announce(1, a, 0);
        // wrong peer delivering the right body
        assert_eq!(
            g.on_payload(2, a.digest, &body, 0),
            PayloadOutcome::Unsolicited
        );
        assert_eq!(g.inflight_len(), 1);
        // digest mismatch from the requested peer, no alternate: reported
        assert_eq!(
            g.on_payload(1, a.digest, b"other", 0),
            PayloadOutcome::DigestMismatch
        );
        assert_eq!(g.score(1).digest_mismatch, 1);
        assert!(!g.is_known(a.digest));

        // mismatch with an alternate: retried there
        g.on_announce(1, a, 1);
        g.on_announce(3, a, 1);
        assert_eq!(
            g.on_payload(1, a.digest, b"other", 1),
            PayloadOutcome::Retry(FetchRequest {
                peer: 3,
                digest: a.digest
            })
        );
        // oversized from requested peer, no alternate left
        assert_eq!(
            g.on_payload(3, a.digest, &big, 1),
            PayloadOutcome::Oversized
        );
        assert_eq!(g.score(3).oversized, 1);
        assert_eq!(g.inflight_len(), 0);
    }

    #[test]
    fn per_peer_and_total_caps_bound_inflight_fetches() {
        let mut g = VoteFetch::new();
        for i in 0..MAX_INFLIGHT_PER_PEER {
            let a = ann(format!("p{i}").as_bytes());
            assert!(matches!(g.on_announce(1, a, 0), AnnounceOutcome::Fetch(_)));
        }
        let extra = ann(b"extra");
        assert_eq!(g.on_announce(1, extra, 0), AnnounceOutcome::Queued);
        // another peer can still fetch it
        assert!(matches!(
            g.on_announce(2, extra, 0),
            AnnounceOutcome::Fetch(_)
        ));
        assert_eq!(g.queued_len(), 0);

        let mut g = VoteFetch::new();
        let total = u64::try_from(MAX_INFLIGHT_TOTAL).unwrap_or(0);
        for i in 0..total {
            let a = ann(format!("t{i}").as_bytes());
            let peer = i / u64::try_from(MAX_INFLIGHT_PER_PEER).unwrap_or(1);
            assert!(matches!(
                g.on_announce(peer, a, 0),
                AnnounceOutcome::Fetch(_)
            ));
        }
        assert_eq!(g.inflight_len(), MAX_INFLIGHT_TOTAL);
        assert_eq!(
            g.on_announce(10_000, ann(b"overflow"), 0),
            AnnounceOutcome::Queued
        );
        assert!(g.on_tick(0).is_empty());
        assert_eq!(g.inflight_len(), MAX_INFLIGHT_TOTAL);
    }

    fn flood(g: &mut VoteFetch, peer: u64, n: usize, tick: u64) -> Vec<VoteAnnouncement> {
        (0..n)
            .map(|i| {
                let a = ann(format!("{peer}-{tick}-{i}").as_bytes());
                g.on_announce(peer, a, tick);
                a
            })
            .collect()
    }

    #[test]
    fn endless_random_digests_stay_in_bounds_and_delay_no_other_peer() {
        assert_eq!((MAX_QUEUED_PER_PEER, MAX_QUEUED_TOTAL), (216, 13_824));
        let mut g = VoteFetch::new();
        let honest = flood(&mut g, 2, 20, 0);
        flood(&mut g, 1, 5_000, 0);
        assert_eq!(g.queued_for_peer(1), MAX_QUEUED_PER_PEER);
        assert_eq!(
            g.on_announce(1, ann(b"one more"), 0),
            AnnounceOutcome::Capped
        );
        assert_eq!(g.queued_for_peer(2), 20 - MAX_INFLIGHT_PER_PEER);
        for (i, a) in honest.iter().enumerate() {
            assert_eq!(g.inflight[&a.digest].requested_from, 2);
            let body = format!("2-0-{i}");
            assert!(matches!(
                g.on_payload(2, a.digest, body.as_bytes(), 0),
                PayloadOutcome::Accepted { .. }
            ));
            g.drain(2, 0);
            assert!(g.inflight_for_peer(2) <= MAX_INFLIGHT_PER_PEER);
        }
        assert_eq!(g.queued_for_peer(2), 0);

        for peer in 3..200 {
            flood(&mut g, peer, 300, 1);
            assert!(g.queued_for_peer(peer) <= MAX_QUEUED_PER_PEER);
        }
        assert_eq!(g.queued_len(), MAX_QUEUED_TOTAL);
        assert!(g.waiting.len() <= MAX_QUEUED_TOTAL);
        assert_eq!(g.queued_for_peer(1), MAX_QUEUED_PER_PEER, "nothing evicted");
        g.on_tick(1 + MAX_QUEUE_AGE_TICKS);
        assert!(g
            .waiting
            .values()
            .all(|p| p.queued_at == 1 + MAX_QUEUE_AGE_TICKS));
    }

    #[test]
    fn a_queued_digest_goes_to_the_peer_with_a_free_slot_once() {
        let mut g = VoteFetch::new();
        flood(&mut g, 1, MAX_INFLIGHT_PER_PEER, 0);
        let a = ann(b"both");
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Queued);
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Coalesced);
        let get = FetchRequest {
            peer: 2,
            digest: a.digest,
        };
        assert_eq!(g.on_announce(2, a, 0), AnnounceOutcome::Fetch(get));
        assert_eq!((g.queued_len(), g.waiting.len()), (0, 0));
        assert_eq!(
            g.on_missing(2, a.digest, 0),
            PayloadOutcome::Queued,
            "peer 1 is the alternate and has no slot"
        );
        assert_eq!(g.queued_for_peer(1), 1);

        flood(&mut g, 3, MAX_INFLIGHT_PER_PEER, 0);
        assert_eq!(g.on_announce(3, a, 0), AnnounceOutcome::Queued);
        assert_eq!((g.queued_len(), g.waiting.len()), (2, 1));
        g.mark_known(g.inflight_digests_from(3)[0]);
        assert_eq!(g.drain(3, 0).len(), 1);
        assert_eq!((g.queued_len(), g.waiting.len()), (0, 0));
        g.on_payload(3, a.digest, b"both", 0);
        assert!(g.is_known(a.digest));
        g.mark_known(g.inflight_digests_from(1)[0]);
        assert!(g.drain(1, 0).is_empty(), "not fetched again");
    }

    #[test]
    fn an_oversized_body_frees_its_slot_and_is_not_asked_for_again() {
        let mut g = VoteFetch::new();
        let all = flood(&mut g, 1, 9, 0);
        let big = vec![0; MAX_VOTE_PAYLOAD_BYTES + 1];
        assert_eq!(
            g.on_payload(1, all[0].digest, &big, 0),
            PayloadOutcome::Oversized
        );
        let next = FetchRequest {
            peer: 1,
            digest: all[8].digest,
        };
        assert_eq!(g.drain(1, 0), vec![next]);
        assert_eq!(g.queued_len(), 0);
    }

    #[test]
    fn known_stale_and_orphaned_digests_leave_the_queue() {
        let mut g = VoteFetch::new();
        let all = flood(&mut g, 1, 12, 0);
        g.mark_known(all[8].digest);
        assert_eq!((g.queued_len(), g.waiting.len()), (3, 3));
        g.on_announce(2, all[0], 0);
        g.on_announce(3, all[1], 0);
        flood(&mut g, 2, 12, 0);
        g.on_announce(2, all[9], 0);
        g.remove_peer(3, 0);
        g.remove_peer(1, 0);
        assert_eq!(g.inflight_for_peer(1) + g.queued_for_peer(1), 0);
        assert!(g.waiting[&all[0].digest].alternates.iter().eq([&2]));
        assert!(g.waiting[&all[9].digest].alternates.iter().eq([&2]));
        assert!(!g.waiting.contains_key(&all[1].digest));
        assert!(!g.waiting.contains_key(&all[10].digest));
        g.remove_peer(2, 0);
        assert_eq!(
            (g.queued_len(), g.waiting.len(), g.inflight_len()),
            (0, 0, 0)
        );
        assert!(g.scores.is_empty() && g.per_peer.is_empty());

        flood(&mut g, 4, 9, 0);
        g.per_peer.insert(4, usize::MAX);
        g.on_tick(MAX_QUEUE_AGE_TICKS - 1);
        let first = keccak256(b"4-0-8");
        assert!(g.waiting.contains_key(&first));
        g.on_tick(MAX_QUEUE_AGE_TICKS);
        assert!(!g.waiting.contains_key(&first));
    }

    #[test]
    fn invalid_announcements_and_known_cache_bound() {
        let mut g = VoteFetch::new();
        let mut a = ann(b"x");
        a.scheme_id = 0;
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Invalid);
        let mut a = ann(b"x");
        a.digest = B256::ZERO;
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Invalid);
        for i in 0..(MAX_KNOWN_DIGESTS + 10) {
            g.mark_known(keccak256(i.to_be_bytes()));
        }
        assert_eq!(g.known.len(), MAX_KNOWN_DIGESTS);
        assert!(!g.is_known(keccak256(0u64.to_be_bytes())));
        assert!(g.is_known(keccak256(
            u64::try_from(MAX_KNOWN_DIGESTS + 9)
                .unwrap_or(u64::MAX)
                .to_be_bytes()
        )));
    }
}
