//! Sidecar availability for the WP v0.6 consensus sidecar: rules for a block whose sidecar is
//! missing, late or withheld, a bounded sidecar request with timeout and peer fallback, and DoS
//! limits on requests and answers (`spec/consensus/pq-v06-sidecar-availability.md`).
//!
//! Devnet-only, behind the `pq-devnet` feature. Pure codecs and state: no I/O and no wall clock;
//! the caller sends the returned requests, feeds in answers and 0xe5 chunks, and supplies logical
//! ticks. Peer sessions and the node's block import drive it, and nothing activates on any live
//! network without a fork-block decision by the owner.
//!
//! Side-channel note: sidecars, block hashes and requests are public gossip data; no secret key
//! material is handled.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header};

use crate::pq_sidecar::{SidecarChunk, MAX_SIDECAR_FRAME_BYTES};

/// Request the consensus sidecar of one block by reference. Answered with the 0xe5 chunk frames
/// of that sidecar.
pub const GET_SIDECAR_CODE: u64 = 0xec;
/// Largest sidecar request body accepted, checked before decoding.
pub const MAX_SIDECAR_REQUEST_BYTES: usize = 128;
/// Only supported request version.
pub const SIDECAR_REQUEST_VERSION: u8 = 1;
/// Logical ticks (1 s each) before the first outstanding sidecar request times out. Each retry
/// waits 8 ticks, so every candidate is asked within the pending TTL.
pub const SIDECAR_FETCH_TIMEOUT_TICKS: u64 = 4;
/// Peers asked for one sidecar before the fetch gives up: every candidate.
pub const MAX_SIDECAR_FETCH_ATTEMPTS: usize = MAX_SIDECAR_CANDIDATES;
/// Logical ticks a block waits for its sidecar before it is reported withheld to its caller.
pub const SIDECAR_AVAILABILITY_TIMEOUT_TICKS: u64 = 16;
/// Automatic TTL expiry for stale pending or withheld sidecar entries so the pending table never
/// wedges at `MAX_PENDING_SIDECAR_BLOCKS` when blocks are not explicitly forgotten.
pub const SIDECAR_PENDING_TTL_TICKS: u64 = 60;
/// Blocks waiting for a sidecar at once.
pub const MAX_PENDING_SIDECAR_BLOCKS: usize = 1024;
/// Candidate peers remembered per pending block.
pub const MAX_SIDECAR_CANDIDATES: usize = 16;
/// Requests one peer may be served in one logical tick.
pub const MAX_SIDECAR_REQUESTS_SERVED_PER_PEER_PER_TICK: u32 = 8;
/// Answer bytes one peer may be served in one logical tick (4 MiB).
pub const MAX_SIDECAR_SERVE_BYTES_PER_PEER_PER_TICK: usize = 4 * 1024 * 1024;
/// Offences by one peer (bad request, oversized or unrequested or mismatching answer) before the
/// caller disconnects it.
pub const MAX_SIDECAR_AVAIL_OFFENCES: u8 = 8;
/// Withholding points at which a peer is disconnected. A peer that sent or announced a block and
/// then let a request for its sidecar time out gets one point (at most one per tick).
pub const MAX_SIDECAR_WITHHOLD_PENALTY: u32 = 4;
/// Ticks for one withholding point to decay, so an honest peer that is slow now and then stays.
pub const SIDECAR_WITHHOLD_DECAY_TICKS: u64 = 64;

/// Timeout of a request that is attempt number `attempts` (1-based) for its block.
fn fetch_timeout(attempts: u8) -> u64 {
    SIDECAR_FETCH_TIMEOUT_TICKS << attempts.saturating_sub(1).min(1)
}

/// Running counts of the availability tracker, for metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AvailStats {
    /// Sidecar requests that timed out (a late or withheld answer).
    pub fetch_timeouts: u64,
    /// Requests sent to another peer after the first one for the same block.
    pub retries: u64,
    /// Blocks whose sidecar was still missing at the availability timeout (parked).
    pub withheld: u64,
    /// Withholding points given to peers that sent or announced a block.
    pub withhold_penalties: u64,
}

/// Why a sidecar request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SidecarRequestError {
    #[error("sidecar request exceeds the size cap")]
    TooLarge,
    #[error("malformed sidecar request RLP")]
    Malformed,
    #[error("unsupported sidecar request version")]
    BadVersion,
    #[error("zero block hash")]
    ZeroBlockHash,
}

/// One decoded 0xec sidecar request: `[version, epoch, blockHash]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SidecarRequest {
    pub epoch: u64,
    pub block_hash: B256,
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let len: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(len + 4);
    Header {
        list: true,
        payload_length: len,
    }
    .encode(&mut out);
    for i in items {
        out.extend_from_slice(i);
    }
    out
}

fn enc<T: Encodable>(v: &T) -> Vec<u8> {
    let mut b = Vec::new();
    v.encode(&mut b);
    b
}

impl SidecarRequest {
    pub fn new(epoch: u64, block_hash: B256) -> Self {
        Self { epoch, block_hash }
    }

    /// Canonical RLP list `[version, epoch, blockHash]`.
    pub fn encode(&self) -> Vec<u8> {
        list(&[
            enc(&SIDECAR_REQUEST_VERSION),
            enc(&self.epoch),
            enc(&self.block_hash),
        ])
    }

    /// Strict decode; the size cap is checked before RLP decoding.
    pub fn decode(body: &[u8]) -> Result<Self, SidecarRequestError> {
        if body.len() > MAX_SIDECAR_REQUEST_BYTES {
            return Err(SidecarRequestError::TooLarge);
        }
        let mut buf = body;
        let head = Header::decode(&mut buf).map_err(|_| SidecarRequestError::Malformed)?;
        if !head.list || head.payload_length != buf.len() {
            return Err(SidecarRequestError::Malformed);
        }
        let version = u8::decode(&mut buf).map_err(|_| SidecarRequestError::Malformed)?;
        let epoch = u64::decode(&mut buf).map_err(|_| SidecarRequestError::Malformed)?;
        let block_hash = B256::decode(&mut buf).map_err(|_| SidecarRequestError::Malformed)?;
        if !buf.is_empty() {
            return Err(SidecarRequestError::Malformed);
        }
        if version != SIDECAR_REQUEST_VERSION {
            return Err(SidecarRequestError::BadVersion);
        }
        if block_hash == B256::ZERO {
            return Err(SidecarRequestError::ZeroBlockHash);
        }
        let req = Self { epoch, block_hash };
        if req.encode() != body {
            return Err(SidecarRequestError::Malformed);
        }
        Ok(req)
    }
}

/// Split a sidecar payload into 0xe5 chunks of at most 128 KiB (1 to 8 chunks).
pub fn chunk_sidecar(
    epoch: u64,
    block_hash: B256,
    scheme_id: u16,
    payload: &[u8],
) -> Option<Vec<SidecarChunk>> {
    use crate::pq_sidecar::{MAX_SIDECAR_CHUNKS, MAX_SIDECAR_CHUNK_BYTES};
    if payload.is_empty() {
        return None;
    }
    let count = payload.len().div_ceil(MAX_SIDECAR_CHUNK_BYTES);
    if count > usize::from(MAX_SIDECAR_CHUNKS) {
        return None;
    }
    let chunk_count = u16::try_from(count).ok()?;
    payload
        .chunks(MAX_SIDECAR_CHUNK_BYTES)
        .enumerate()
        .map(|(i, p)| {
            Some(SidecarChunk {
                epoch,
                block_hash,
                scheme_id,
                chunk_index: u16::try_from(i).ok()?,
                chunk_count,
                payload: Bytes::copy_from_slice(p),
            })
        })
        .collect()
}

/// Result of checking a sidecar payload against the commitment in its block header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarCheck {
    /// The sidecar matches the header commitment (`SigsRoot`, seal hash, block hash).
    Valid,
    /// The sidecar does not match the header commitment.
    Invalid,
}

/// Availability of one block's consensus sidecar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    /// The block is from before the v0.6 sidecar fork: its sidecar rules do not apply.
    NotRequired,
    /// The sidecar is present and matches the header commitment.
    Available,
    /// The sidecar is missing or incomplete and the availability timeout has not passed.
    Pending,
    /// The sidecar is still missing after the availability timeout. Not invalid: a valid sidecar
    /// that arrives later still makes the block available.
    Withheld,
    /// A complete sidecar is present but does not match the header commitment.
    Invalid,
}

impl Availability {
    /// A node votes for the block only when its sidecar is not needed or is available.
    pub fn may_vote(self) -> bool {
        matches!(self, Self::NotRequired | Self::Available)
    }

    /// Fork choice counts the block only when its sidecar is not needed or is available.
    pub fn counts_for_fork_choice(self) -> bool {
        self.may_vote()
    }

    /// The block is rejected for good only when a present sidecar fails its commitment.
    pub fn is_invalid(self) -> bool {
        matches!(self, Self::Invalid)
    }
}

/// Decide availability. `v06` is false for a block before the v0.6 sidecar fork. `sidecar` is
/// the check of the complete local sidecar, or `None` when no complete sidecar is held.
/// `waited_ticks` is the time since the block arrived.
pub fn decide(v06: bool, sidecar: Option<SidecarCheck>, waited_ticks: u64) -> Availability {
    if !v06 {
        return Availability::NotRequired;
    }
    match sidecar {
        Some(SidecarCheck::Valid) => Availability::Available,
        Some(SidecarCheck::Invalid) => Availability::Invalid,
        None if waited_ticks >= SIDECAR_AVAILABILITY_TIMEOUT_TICKS => Availability::Withheld,
        None => Availability::Pending,
    }
}

/// What the caller should do after one availability event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvailActions {
    /// Sidecar requests to send: `(peer, code, body)`.
    pub send: Vec<(u64, u64, Vec<u8>)>,
    /// Blocks whose sidecar became available (present and valid).
    pub available: Vec<B256>,
    /// Blocks whose present sidecar failed its commitment.
    pub invalid: Vec<B256>,
    /// Blocks whose sidecar was still missing when the availability timeout passed.
    pub withheld: Vec<B256>,
    /// Peers that reached the offence limit and should be disconnected.
    pub disconnect: Vec<u64>,
}

#[derive(Clone, Debug)]
struct Pending {
    epoch: u64,
    since: u64,
    candidates: Vec<u64>,
    /// Candidates that sent or announced the block, so should hold its sidecar.
    announcers: Vec<u64>,
    /// Announcers that got a withholding point for this block (refunded on a late valid answer).
    penalised: Vec<u64>,
    /// Asked peers that sent a frame for this block: a timeout of theirs is no withholding.
    answered: Vec<u64>,
    asked: Vec<u64>,
    requested_from: Option<u64>,
    sent_at: u64,
    attempts: u8,
    withheld_reported: bool,
    invalid: bool,
}

/// Tracks blocks that wait for their sidecar, fetches missing sidecars by reference with timeout
/// and peer fallback, bounds inbound requests per peer, and counts offences per peer.
#[derive(Clone, Debug, Default)]
pub struct SidecarAvailability {
    pending: BTreeMap<B256, Pending>,
    offences: BTreeMap<u64, u8>,
    served: BTreeMap<u64, (u64, u32, usize)>,
    disconnected: BTreeSet<u64>,
    /// Withholding points per peer and the tick of the last change; they decay over time.
    withhold: BTreeMap<u64, (u32, u64)>,
    stats: AvailStats,
}

impl SidecarAvailability {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Number of peers currently tracked in the offence map.
    pub fn offences_peers(&self) -> usize {
        self.offences.len()
    }

    /// Number of peers currently tracked in the serving-budget map.
    pub fn served_peers(&self) -> usize {
        self.served.len()
    }

    /// Number of peers currently tracked in the disconnected set.
    pub fn disconnected_peers(&self) -> usize {
        self.disconnected.len()
    }

    /// Offences counted for `peer`.
    pub fn offences(&self, peer: u64) -> u8 {
        self.offences.get(&peer).copied().unwrap_or(0)
    }

    /// Running counts for metrics.
    pub fn stats(&self) -> AvailStats {
        self.stats
    }

    /// Withholding points of `peer` at `tick`, after decay.
    pub fn withhold_penalty(&self, peer: u64, tick: u64) -> u32 {
        self.withhold.get(&peer).map_or(0, |&(points, at)| {
            let decayed = tick.saturating_sub(at) / SIDECAR_WITHHOLD_DECAY_TICKS;
            points.saturating_sub(u32::try_from(decayed).unwrap_or(u32::MAX))
        })
    }

    fn penalise(&mut self, peer: u64, tick: u64, out: &mut AvailActions) {
        let points = self.withhold_penalty(peer, tick).saturating_add(1);
        self.withhold.insert(peer, (points, tick));
        self.stats.withhold_penalties = self.stats.withhold_penalties.saturating_add(1);
        if points >= MAX_SIDECAR_WITHHOLD_PENALTY && self.disconnected.insert(peer) {
            out.disconnect.push(peer);
        }
    }

    /// A penalised peer served the sidecar after all: it was slow, not withholding.
    fn refund(&mut self, peer: u64, tick: u64) {
        match self.withhold_penalty(peer, tick).saturating_sub(1) {
            0 => self.withhold.remove(&peer),
            points => self.withhold.insert(peer, (points, tick)),
        };
    }

    /// The peer a block's outstanding request was sent to.
    pub fn requested_from(&self, block_hash: B256) -> Option<u64> {
        self.pending.get(&block_hash).and_then(|p| p.requested_from)
    }

    fn offend(&mut self, peer: u64, out: &mut AvailActions) {
        let n = self.offences.entry(peer).or_insert(0);
        *n = n.saturating_add(1);
        if *n >= MAX_SIDECAR_AVAIL_OFFENCES && self.disconnected.insert(peer) {
            out.disconnect.push(peer);
        }
    }

    /// A v0.6 block arrived from `from`, which sent or announced it and so should hold its
    /// sidecar. If its sidecar is already complete, `sidecar` carries its check. Otherwise the
    /// block becomes pending and its sidecar is requested from `from` first, then from the other
    /// `candidates`. Returns false when the pending set is full.
    pub fn on_block(
        &mut self,
        key: (u64, B256),
        from: u64,
        candidates: &[u64],
        sidecar: Option<SidecarCheck>,
        tick: u64,
        out: &mut AvailActions,
    ) -> bool {
        self.track(key, (from, true), true, candidates, sidecar, tick, out)
    }

    /// As [`Self::on_block`] for a block `from` served in sync. A full node may have pruned the
    /// sidecars of a proved epoch, so a timeout of `from` here is no withholding.
    pub fn on_synced_block(
        &mut self,
        key: (u64, B256),
        from: u64,
        candidates: &[u64],
        sidecar: Option<SidecarCheck>,
        tick: u64,
        out: &mut AvailActions,
    ) -> bool {
        self.track(key, (from, false), true, candidates, sidecar, tick, out)
    }

    /// As [`Self::on_block`] (`announced`) or [`Self::on_synced_block`]. `serves` is false for a
    /// sender whose session carries no sidecar requests (below eth/111): it is not asked.
    #[allow(clippy::too_many_arguments)]
    pub fn on_block_from(
        &mut self,
        key: (u64, B256),
        (from, announced): (u64, bool),
        serves: bool,
        candidates: &[u64],
        sidecar: Option<SidecarCheck>,
        tick: u64,
        out: &mut AvailActions,
    ) -> bool {
        self.track(
            key,
            (from, announced),
            serves,
            candidates,
            sidecar,
            tick,
            out,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn track(
        &mut self,
        key: (u64, B256),
        (from, announced): (u64, bool),
        serves: bool,
        candidates: &[u64],
        sidecar: Option<SidecarCheck>,
        tick: u64,
        out: &mut AvailActions,
    ) -> bool {
        match sidecar {
            Some(SidecarCheck::Valid) => {
                self.pending.remove(&key.1);
                out.available.push(key.1);
                return true;
            }
            Some(SidecarCheck::Invalid) => {
                self.pending.remove(&key.1);
                out.invalid.push(key.1);
                self.offend(from, out);
                return true;
            }
            None => {}
        }
        if let Some(p) = self.pending.get_mut(&key.1) {
            let fresh = !p.candidates.contains(&from);
            if serves && fresh && p.candidates.len() < MAX_SIDECAR_CANDIDATES {
                p.candidates.push(from);
            }
            if announced && p.candidates.contains(&from) && !p.announcers.contains(&from) {
                p.announcers.push(from);
            }
            // every peer asked already: a new one is asked at once
            if p.requested_from.is_none() && p.candidates.iter().any(|c| !p.asked.contains(c)) {
                self.request_next(key.1, tick, out);
            }
            return true;
        }
        if self.pending.len() >= MAX_PENDING_SIDECAR_BLOCKS {
            self.expire_stale(tick);
        }
        if self.pending.len() >= MAX_PENDING_SIDECAR_BLOCKS {
            return false;
        }
        let mut cands = if serves { vec![from] } else { Vec::new() };
        for c in candidates {
            if !cands.contains(c) && cands.len() < MAX_SIDECAR_CANDIDATES {
                cands.push(*c);
            }
        }
        self.pending.insert(
            key.1,
            Pending {
                epoch: key.0,
                since: tick,
                candidates: cands,
                announcers: if announced && serves {
                    vec![from]
                } else {
                    Vec::new()
                },
                penalised: Vec::new(),
                answered: Vec::new(),
                asked: Vec::new(),
                requested_from: None,
                sent_at: tick,
                attempts: 0,
                withheld_reported: false,
                invalid: false,
            },
        );
        self.request_next(key.1, tick, out);
        true
    }

    /// Send the next request for `block_hash` to a candidate not yet asked, if attempts remain.
    fn request_next(&mut self, block_hash: B256, tick: u64, out: &mut AvailActions) {
        let Some(p) = self.pending.get_mut(&block_hash) else {
            return;
        };
        p.requested_from = None;
        if usize::from(p.attempts) >= MAX_SIDECAR_FETCH_ATTEMPTS {
            return;
        }
        let Some(next) = p.candidates.iter().copied().find(|c| !p.asked.contains(c)) else {
            return;
        };
        p.asked.push(next);
        if p.attempts > 0 {
            self.stats.retries = self.stats.retries.saturating_add(1);
        }
        p.attempts = p.attempts.saturating_add(1);
        p.requested_from = Some(next);
        p.sent_at = tick;
        out.send.push((
            next,
            GET_SIDECAR_CODE,
            SidecarRequest::new(p.epoch, block_hash).encode(),
        ));
    }

    /// The complete sidecar of `block_hash` is held locally (it arrived as 0xe5 chunks or as an
    /// answer). `check` is its check against the header commitment; `from` is the peer that
    /// delivered the last chunk, if any.
    pub fn on_sidecar(
        &mut self,
        block_hash: B256,
        check: SidecarCheck,
        from: Option<u64>,
        tick: u64,
        out: &mut AvailActions,
    ) {
        let Some(p) = self.pending.get(&block_hash) else {
            return;
        };
        match check {
            SidecarCheck::Valid => {
                if let Some(peer) = from.filter(|f| p.penalised.contains(f)) {
                    self.refund(peer, tick);
                }
                self.pending.remove(&block_hash);
                out.available.push(block_hash);
            }
            SidecarCheck::Invalid => {
                let was_invalid = p.invalid;
                if let Some(peer) = from {
                    self.offend(peer, out);
                }
                if !was_invalid {
                    out.invalid.push(block_hash);
                }
                if let Some(p) = self.pending.get_mut(&block_hash) {
                    p.invalid = true;
                }
                // ask the next candidate: another peer may serve the sidecar the header commits to
                self.request_next(block_hash, tick, out);
            }
        }
    }

    /// One inbound 0xec request from `peer`. Returns the 0xe5 chunk frames to send back, empty
    /// when the request is refused, over budget, or the sidecar is not held complete.
    /// `lookup` returns the stored complete sidecar of `(epoch, block_hash)` as
    /// `(scheme_id, payload)`.
    pub fn on_request<F>(
        &mut self,
        peer: u64,
        body: &[u8],
        tick: u64,
        lookup: F,
        out: &mut AvailActions,
    ) -> Vec<Vec<u8>>
    where
        F: FnOnce(u64, B256) -> Option<(u16, Bytes)>,
    {
        let Some(req) = self.admit_request(peer, body, tick, out) else {
            return Vec::new();
        };
        let Some((scheme, payload)) = lookup(req.epoch, req.block_hash) else {
            return Vec::new();
        };
        self.answer_request(peer, tick, req, scheme, &payload)
    }

    pub(crate) fn admit_request(
        &mut self,
        peer: u64,
        body: &[u8],
        tick: u64,
        out: &mut AvailActions,
    ) -> Option<SidecarRequest> {
        let req = match SidecarRequest::decode(body) {
            Ok(r) => r,
            Err(_) => {
                self.offend(peer, out);
                return None;
            }
        };
        let entry = self.served.entry(peer).or_insert((tick, 0, 0));
        if entry.0 != tick {
            *entry = (tick, 0, 0);
        }
        if entry.1 >= MAX_SIDECAR_REQUESTS_SERVED_PER_PEER_PER_TICK {
            return None;
        }
        entry.1 += 1;
        Some(req)
    }

    /// Encode an admitted request's answer and charge the bytes to its serving tick.
    pub(crate) fn answer_request(
        &mut self,
        peer: u64,
        tick: u64,
        req: SidecarRequest,
        scheme: u16,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        let entry = self.served.entry(peer).or_insert((tick, 0, 0));
        if entry.0 != tick {
            *entry = (tick, 0, 0);
        }
        if entry.2.saturating_add(payload.len()) > MAX_SIDECAR_SERVE_BYTES_PER_PEER_PER_TICK {
            return Vec::new();
        }
        let Some(chunks) = chunk_sidecar(req.epoch, req.block_hash, scheme, payload) else {
            return Vec::new();
        };
        let frames: Option<Vec<Vec<u8>>> = chunks.iter().map(|c| c.encode().ok()).collect();
        let Some(frames) = frames else {
            return Vec::new();
        };
        entry.2 = entry.2.saturating_add(payload.len());
        frames
    }

    /// One inbound 0xe5 frame from `peer` while a fetch is outstanding. Returns the decoded
    /// chunk when the frame is a solicited answer for a pending block, so the caller can store
    /// it. An oversized frame is refused before decoding. A frame for a block that is pending
    /// but was requested from another peer is unsolicited and ignored without an offence.
    pub fn on_answer(
        &mut self,
        peer: u64,
        frame: &[u8],
        out: &mut AvailActions,
    ) -> Option<SidecarChunk> {
        if frame.len() > MAX_SIDECAR_FRAME_BYTES {
            self.offend(peer, out);
            return None;
        }
        let chunk = match SidecarChunk::decode(frame) {
            Ok(c) => c,
            Err(_) => {
                self.offend(peer, out);
                return None;
            }
        };
        let p = self.pending.get_mut(&chunk.block_hash)?;
        if p.epoch != chunk.epoch {
            self.offend(peer, out);
            return None;
        }
        if p.requested_from == Some(peer) || p.asked.contains(&peer) {
            // the peer served: keep the request open for a retry, but give it no withholding point
            if !p.answered.contains(&peer) {
                p.answered.push(peer);
            }
            Some(chunk)
        } else {
            None
        }
    }

    /// Advance logical time: time out requests and move to the next candidate with backoff, give
    /// a withholding point to a timed-out peer that sent or announced the block, and report blocks
    /// whose sidecar is still missing after the availability timeout.
    pub fn on_tick(&mut self, tick: u64, out: &mut AvailActions) {
        let timed_out: Vec<(B256, Option<u64>)> = self
            .pending
            .iter()
            .filter(|(_, p)| {
                p.requested_from.is_some()
                    && tick.saturating_sub(p.sent_at) >= fetch_timeout(p.attempts)
            })
            .map(|(h, p)| {
                let withheld = |f: &u64| p.announcers.contains(f) && !p.answered.contains(f);
                (*h, p.requested_from.filter(withheld))
            })
            .collect();
        let mut penalised = BTreeSet::new();
        for (h, announcer) in timed_out {
            self.stats.fetch_timeouts = self.stats.fetch_timeouts.saturating_add(1);
            if let Some(peer) = announcer.filter(|peer| penalised.insert(*peer)) {
                self.penalise(peer, tick, out);
                if let Some(p) = self.pending.get_mut(&h) {
                    p.penalised.push(peer);
                }
            }
            self.request_next(h, tick, out);
        }
        self.withhold.retain(|_, &mut (points, at)| {
            u64::from(points) > tick.saturating_sub(at) / SIDECAR_WITHHOLD_DECAY_TICKS
        });
        let withheld: Vec<B256> = self
            .pending
            .iter()
            .filter(|(_, p)| {
                !p.withheld_reported
                    && !p.invalid
                    && tick.saturating_sub(p.since) >= SIDECAR_AVAILABILITY_TIMEOUT_TICKS
            })
            .map(|(h, _)| *h)
            .collect();
        for h in withheld {
            if let Some(p) = self.pending.get_mut(&h) {
                p.withheld_reported = true;
            }
            self.stats.withheld = self.stats.withheld.saturating_add(1);
            out.withheld.push(h);
        }
        self.expire_stale(tick);
    }

    /// Drop pending/withheld entries whose age has reached `SIDECAR_PENDING_TTL_TICKS`.
    fn expire_stale(&mut self, tick: u64) {
        self.pending
            .retain(|_, p| tick.saturating_sub(p.since) < SIDECAR_PENDING_TTL_TICKS);
    }

    /// Remove all per-peer state when `peer` disconnects and immediately fail over any pending
    /// sidecar request that was outstanding to `peer` to the next candidate.
    pub fn remove_peer(&mut self, peer: u64, tick: u64, out: &mut AvailActions) {
        self.offences.remove(&peer);
        self.served.remove(&peer);
        self.disconnected.remove(&peer);
        self.withhold.remove(&peer);
        let mut failover = Vec::new();
        for (&hash, p) in &mut self.pending {
            p.candidates.retain(|&c| c != peer);
            p.announcers.retain(|&c| c != peer);
            if p.requested_from == Some(peer) {
                p.requested_from = None;
                failover.push(hash);
            }
        }
        for hash in failover {
            self.request_next(hash, tick, out);
        }
    }

    /// Drop a pending block (for example once it is outside the retention window).
    pub fn forget(&mut self, block_hash: B256) {
        self.pending.remove(&block_hash);
    }

    /// Availability of a pending block at `tick`; `None` when the block is not pending.
    pub fn availability(&self, block_hash: B256, tick: u64) -> Option<Availability> {
        let p = self.pending.get(&block_hash)?;
        Some(if p.invalid {
            Availability::Invalid
        } else {
            decide(true, None, tick.saturating_sub(p.since))
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::pq_sidecar::SidecarStore;

    const A: u64 = 1;
    const B: u64 = 2;
    const C: u64 = 3;

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn frames(epoch: u64, block: B256, payload: &[u8]) -> Vec<Vec<u8>> {
        chunk_sidecar(epoch, block, 6, payload)
            .unwrap()
            .iter()
            .map(|c| c.encode().unwrap())
            .collect()
    }

    /// 5150, 24 Dec: a sender below eth/111 cannot answer 0xec, so it is not asked; every
    /// candidate is asked in turn, and one that turns up after all were asked is asked at once.
    #[test]
    fn a_fetch_skips_a_sender_without_0xec_and_asks_every_candidate() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        let cands: Vec<u64> = (10..15).collect();
        s.on_block_from((1, h(1)), (1, true), false, &cands, None, 0, &mut out);
        assert_eq!(out.send.iter().map(|x| x.0).collect::<Vec<_>>(), vec![10]);
        let mut asked = vec![10];
        let mut tick = 0;
        for _ in 0..10 {
            tick += 8;
            let mut out = AvailActions::default();
            s.on_tick(tick, &mut out);
            asked.extend(out.send.iter().map(|x| x.0));
        }
        assert_eq!(asked, cands, "every candidate asked once, the sender never");
        let mut out = AvailActions::default();
        s.on_block_from((1, h(1)), (20, true), true, &[], None, tick, &mut out);
        assert_eq!(out.send.iter().map(|x| x.0).collect::<Vec<_>>(), vec![20]);
    }

    #[test]
    fn request_round_trips_and_bad_requests_fail_closed() {
        let r = SidecarRequest::new(7, h(9));
        assert_eq!(SidecarRequest::decode(&r.encode()).unwrap(), r);
        assert_eq!(
            SidecarRequest::decode(&[0u8; MAX_SIDECAR_REQUEST_BYTES + 1]),
            Err(SidecarRequestError::TooLarge)
        );
        assert_eq!(
            SidecarRequest::decode(&list(&[enc(&2u8), enc(&7u64), enc(&h(9))])),
            Err(SidecarRequestError::BadVersion)
        );
        assert_eq!(
            SidecarRequest::decode(&SidecarRequest::new(7, B256::ZERO).encode()),
            Err(SidecarRequestError::ZeroBlockHash)
        );
        let mut trailing = r.encode();
        trailing.push(0);
        assert!(SidecarRequest::decode(&trailing).is_err());
        assert!(SidecarRequest::decode(&[0xc0]).is_err());
    }

    #[test]
    fn rules_pending_withheld_invalid_and_pre_fork() {
        assert_eq!(decide(false, None, 0), Availability::NotRequired);
        assert_eq!(
            decide(false, Some(SidecarCheck::Invalid), 99),
            Availability::NotRequired
        );
        assert_eq!(decide(true, None, 0), Availability::Pending);
        assert_eq!(
            decide(true, None, SIDECAR_AVAILABILITY_TIMEOUT_TICKS - 1),
            Availability::Pending
        );
        assert_eq!(
            decide(true, None, SIDECAR_AVAILABILITY_TIMEOUT_TICKS),
            Availability::Withheld
        );
        // a valid sidecar makes a withheld block available: withholding never invalidates
        assert_eq!(
            decide(true, Some(SidecarCheck::Valid), 1000),
            Availability::Available
        );
        assert_eq!(
            decide(true, Some(SidecarCheck::Invalid), 0),
            Availability::Invalid
        );
        for a in [
            Availability::Pending,
            Availability::Withheld,
            Availability::Invalid,
        ] {
            assert!(!a.may_vote() && !a.counts_for_fork_choice());
        }
        assert!(Availability::Available.may_vote());
        assert!(!Availability::Withheld.is_invalid());
        assert!(Availability::Invalid.is_invalid());
    }

    #[test]
    fn delayed_sidecar_then_arrival_makes_the_block_available() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        assert!(s.on_block((3, h(1)), A, &[B], None, 10, &mut out));
        assert_eq!(out.send.len(), 1);
        assert_eq!(out.send[0].0, A);
        assert_eq!(out.send[0].1, GET_SIDECAR_CODE);
        assert_eq!(
            SidecarRequest::decode(&out.send[0].2).unwrap(),
            SidecarRequest::new(3, h(1))
        );
        assert_eq!(s.availability(h(1), 12), Some(Availability::Pending));
        let f = frames(3, h(1), &[7; 300]);
        let chunk = s.on_answer(A, &f[0], &mut AvailActions::default()).unwrap();
        let mut store = SidecarStore::default();
        store.insert_from(Some(A), chunk).unwrap();
        assert!(store.is_complete(3, h(1)));
        let mut out = AvailActions::default();
        s.on_sidecar(h(1), SidecarCheck::Valid, Some(A), 12, &mut out);
        assert_eq!(out.available, vec![h(1)]);
        assert_eq!(s.pending_len(), 0);
    }

    /// An announcer that answers a request for a block we do not import yet (a node that is
    /// behind) gets no withholding point when the request times out, and so is not disconnected.
    #[test]
    fn announcer_that_answered_gets_no_withholding_point() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        for n in 1..=8u8 {
            let tick = u64::from(n) * 2;
            s.on_block((3, h(n)), A, &[], None, tick, &mut out);
            let f = frames(3, h(n), &[7; 300]);
            assert!(s.on_answer(A, &f[0], &mut out).is_some());
            s.on_tick(tick, &mut out);
            s.on_tick(tick + 1, &mut out);
        }
        assert!(s.stats().fetch_timeouts > 0);
        assert_eq!(s.withhold_penalty(A, 17), 0);
        assert!(out.disconnect.is_empty());
        // control: a silent announcer still gets its point
        s.on_block((3, h(99)), B, &[], None, 20, &mut out);
        s.on_tick(20 + fetch_timeout(1), &mut out);
        assert_eq!(s.withhold_penalty(B, 20 + fetch_timeout(1)), 1);
    }

    #[test]
    fn withheld_sidecar_times_out_falls_back_and_is_reported_once() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        s.on_block((3, h(2)), A, &[B, C], None, 0, &mut out);
        assert_eq!(s.requested_from(h(2)), Some(A));
        let mut t = AvailActions::default();
        s.on_tick(SIDECAR_FETCH_TIMEOUT_TICKS - 1, &mut t);
        assert!(t.send.is_empty());
        s.on_tick(SIDECAR_FETCH_TIMEOUT_TICKS, &mut t);
        assert_eq!(t.send.iter().map(|m| m.0).collect::<Vec<_>>(), vec![B]);
        // backoff: the second request waits twice as long before the third peer is asked
        s.on_tick(3 * SIDECAR_FETCH_TIMEOUT_TICKS - 1, &mut t);
        assert_eq!(t.send.len(), 1);
        s.on_tick(3 * SIDECAR_FETCH_TIMEOUT_TICKS, &mut t);
        assert_eq!(t.send.iter().map(|m| m.0).collect::<Vec<_>>(), vec![B, C]);
        assert!(t.withheld.is_empty());
        // attempts exhausted: no more requests
        s.on_tick(SIDECAR_AVAILABILITY_TIMEOUT_TICKS - 1, &mut t);
        assert_eq!(t.send.len(), 2);
        assert!(t.withheld.is_empty());
        s.on_tick(SIDECAR_AVAILABILITY_TIMEOUT_TICKS, &mut t);
        assert_eq!(t.withheld, vec![h(2)]);
        s.on_tick(SIDECAR_AVAILABILITY_TIMEOUT_TICKS + 5, &mut t);
        assert_eq!(t.withheld, vec![h(2)]);
        assert_eq!(
            s.availability(h(2), SIDECAR_AVAILABILITY_TIMEOUT_TICKS),
            Some(Availability::Withheld)
        );
        // late arrival still makes it available
        let mut late = AvailActions::default();
        s.on_sidecar(h(2), SidecarCheck::Valid, Some(C), 30, &mut late);
        assert_eq!(late.available, vec![h(2)]);
    }

    #[test]
    fn bad_peer_answer_is_scored_and_the_next_peer_is_asked() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        s.on_block((3, h(3)), A, &[B], None, 0, &mut out);
        // oversized answer refused before decoding
        let mut o = AvailActions::default();
        assert!(s
            .on_answer(A, &[0u8; MAX_SIDECAR_FRAME_BYTES + 1], &mut o)
            .is_none());
        assert_eq!(s.offences(A), 1);
        // malformed answer
        assert!(s.on_answer(A, &[0xc0], &mut o).is_none());
        assert_eq!(s.offences(A), 2);
        // answer for another epoch of the same block
        let wrong = frames(4, h(3), &[1; 10]);
        assert!(s.on_answer(A, &wrong[0], &mut o).is_none());
        assert_eq!(s.offences(A), 3);
        // complete sidecar that does not match the commitment: invalid, sender scored
        let good = frames(3, h(3), &[1; 10]);
        assert!(s.on_answer(A, &good[0], &mut o).is_some());
        s.on_sidecar(h(3), SidecarCheck::Invalid, Some(A), 1, &mut o);
        assert_eq!(o.invalid, vec![h(3)]);
        assert_eq!(s.offences(A), 4);
        assert_eq!(s.availability(h(3), 0), Some(Availability::Invalid));
        // fallback: the next candidate is asked
        assert_eq!(o.send.iter().map(|m| m.0).collect::<Vec<_>>(), vec![B]);
        assert_eq!(s.requested_from(h(3)), Some(B));
        // a later valid sidecar from another peer still makes the block available
        s.on_sidecar(h(3), SidecarCheck::Valid, Some(B), 2, &mut o);
        assert_eq!(o.available, vec![h(3)]);
    }

    #[test]
    fn unsolicited_answer_is_ignored_without_offence() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        s.on_block((3, h(4)), A, &[], None, 0, &mut out);
        let f = frames(3, h(4), &[1; 10]);
        assert!(s.on_answer(C, &f[0], &mut out).is_none());
        assert_eq!(s.offences(C), 0);
        // unknown block
        let g = frames(3, h(5), &[1; 10]);
        assert!(s.on_answer(A, &g[0], &mut out).is_none());
    }

    #[test]
    fn requests_are_served_from_the_store_within_per_peer_budgets() {
        let mut s = SidecarAvailability::new();
        let mut store = SidecarStore::default();
        let payload = vec![5u8; 200_000];
        for c in chunk_sidecar(3, h(6), 6, &payload).unwrap() {
            store.insert(c).unwrap();
        }
        let lookup = |e: u64, b: B256| store.get(e, b).map(|p| (6u16, p));
        let req = SidecarRequest::new(3, h(6)).encode();
        let mut out = AvailActions::default();
        let got = s.on_request(A, &req, 0, lookup, &mut out);
        assert_eq!(got.len(), 2);
        let mut joined = Vec::new();
        for f in &got {
            joined.extend_from_slice(&SidecarChunk::decode(f).unwrap().payload);
        }
        assert_eq!(joined, payload);
        // unknown sidecar: no answer
        assert!(s
            .on_request(
                A,
                &SidecarRequest::new(3, h(7)).encode(),
                0,
                lookup,
                &mut out
            )
            .is_empty());
        for _ in 2..MAX_SIDECAR_REQUESTS_SERVED_PER_PEER_PER_TICK {
            let _ = s.on_request(A, &req, 0, lookup, &mut out);
        }
        // over the per-tick request count: dropped unanswered
        assert!(s.on_request(A, &req, 0, lookup, &mut out).is_empty());
        // next tick: served again
        assert_eq!(s.on_request(A, &req, 1, lookup, &mut out).len(), 2);
        // another peer has its own budget
        assert_eq!(s.on_request(B, &req, 0, lookup, &mut out).len(), 2);
        // malformed request: offence
        assert!(s.on_request(C, &[0xc0], 0, lookup, &mut out).is_empty());
        assert_eq!(s.offences(C), 1);
    }

    #[test]
    fn immediate_and_deferred_answers_share_the_per_peer_budget() {
        let mut s = SidecarAvailability::new();
        let big = vec![1u8; 1024 * 1024];
        let lookup = |_: u64, _: B256| Some((6u16, Bytes::from(big.clone())));
        let mut out = AvailActions::default();
        for i in 0..MAX_SIDECAR_REQUESTS_SERVED_PER_PEER_PER_TICK {
            let req = SidecarRequest::new(3, h(20 + u8::try_from(i).unwrap())).encode();
            let frames = if i % 2 == 0 {
                s.on_request(A, &req, 0, lookup, &mut out)
            } else {
                let admitted = s.admit_request(A, &req, 0, &mut out).unwrap();
                s.answer_request(A, 0, admitted, 6, &big)
            };
            assert_eq!(!frames.is_empty(), i < 4);
        }
        let req = SidecarRequest::new(3, h(30)).encode();
        assert!(s.admit_request(A, &req, 0, &mut out).is_none());
    }

    #[test]
    fn repeat_offences_disconnect_once_and_pending_set_is_bounded() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        for _ in 0..(MAX_SIDECAR_AVAIL_OFFENCES + 2) {
            let _ = s.on_request(A, &[0xc0], 0, |_, _| None, &mut out);
        }
        assert_eq!(out.disconnect, vec![A]);
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        for i in 0..MAX_PENDING_SIDECAR_BLOCKS {
            let b = B256::left_padding_from(&u64::try_from(i + 1).unwrap().to_be_bytes());
            assert!(s.on_block((1, b), A, &[], None, 0, &mut out));
        }
        assert!(!s.on_block((1, h(0xee)), A, &[], None, 0, &mut out));
        assert_eq!(s.pending_len(), MAX_PENDING_SIDECAR_BLOCKS);
    }

    #[test]
    fn chunking_respects_the_sidecar_limits() {
        assert!(chunk_sidecar(1, h(1), 6, &[]).is_none());
        assert_eq!(chunk_sidecar(1, h(1), 6, &[1; 10]).unwrap().len(), 1);
        assert_eq!(
            chunk_sidecar(1, h(1), 6, &vec![1; 128 * 1024 + 1])
                .unwrap()
                .len(),
            2
        );
        assert!(chunk_sidecar(1, h(1), 6, &vec![1; 8 * 128 * 1024 + 1]).is_none());
    }

    #[test]
    fn remove_peer_clears_maps_and_fails_over_pending_request() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        assert!(s.on_block((3, h(1)), A, &[B, C], None, 0, &mut out));
        assert_eq!(s.requested_from(h(1)), Some(A));

        let lookup = |_: u64, _: B256| Some((6u16, Bytes::from(vec![7u8; 64])));
        let req = SidecarRequest::new(3, h(1)).encode();
        assert!(!s.on_request(A, &req, 0, lookup, &mut out).is_empty());
        for _ in 0..MAX_SIDECAR_AVAIL_OFFENCES {
            let _ = s.on_request(A, &[0xc0], 0, |_, _| None, &mut out);
        }
        assert_eq!(s.offences_peers(), 1);
        assert_eq!(s.served_peers(), 1);
        assert_eq!(s.disconnected_peers(), 1);

        let mut fail_out = AvailActions::default();
        s.remove_peer(A, 1, &mut fail_out);
        assert_eq!(s.offences_peers(), 0);
        assert_eq!(s.served_peers(), 0);
        assert_eq!(s.disconnected_peers(), 0);
        assert_eq!(s.requested_from(h(1)), Some(B));
        assert_eq!(fail_out.send.len(), 1);
        assert_eq!(fail_out.send[0].0, B);
        assert_eq!(fail_out.send[0].1, GET_SIDECAR_CODE);
    }

    #[test]
    fn stale_pending_and_withheld_entries_expire_after_ttl_and_unblock_capacity() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        for i in 0..MAX_PENDING_SIDECAR_BLOCKS {
            let b = B256::left_padding_from(&u64::try_from(i + 1).unwrap().to_be_bytes());
            assert!(s.on_block((1, b), A, &[], None, 0, &mut out));
        }
        assert!(!s.on_block((1, h(0xee)), A, &[], None, 0, &mut out));

        // Still withheld (not expired) at SIDECAR_AVAILABILITY_TIMEOUT_TICKS.
        let mut mid = AvailActions::default();
        s.on_tick(SIDECAR_AVAILABILITY_TIMEOUT_TICKS, &mut mid);
        assert_eq!(mid.withheld.len(), MAX_PENDING_SIDECAR_BLOCKS);
        assert_eq!(s.pending_len(), MAX_PENDING_SIDECAR_BLOCKS);

        // At SIDECAR_PENDING_TTL_TICKS, stale entries automatically expire and new blocks succeed.
        let mut late = AvailActions::default();
        s.on_tick(SIDECAR_PENDING_TTL_TICKS, &mut late);
        assert_eq!(s.pending_len(), 0);
        assert!(s.on_block(
            (2, h(0xee)),
            A,
            &[],
            None,
            SIDECAR_PENDING_TTL_TICKS,
            &mut late
        ));
        assert_eq!(s.pending_len(), 1);
    }

    #[test]
    fn late_sidecar_imports_after_a_retry_and_counts_it() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        s.on_block((3, h(40)), A, &[B], None, 0, &mut out);
        let mut t = AvailActions::default();
        s.on_tick(SIDECAR_FETCH_TIMEOUT_TICKS, &mut t);
        assert_eq!(s.requested_from(h(40)), Some(B));
        let f = frames(3, h(40), &[1; 10]);
        assert!(s.on_answer(B, &f[0], &mut t).is_some());
        s.on_sidecar(h(40), SidecarCheck::Valid, Some(B), 5, &mut t);
        assert_eq!(t.available, vec![h(40)]);
        let st = s.stats();
        assert_eq!((st.fetch_timeouts, st.retries, st.withheld), (1, 1, 0));
        // the sender let its request time out: one withholding point, B none
        assert_eq!((s.withhold_penalty(A, 5), s.withhold_penalty(B, 5)), (1, 0));
    }

    #[test]
    fn withholding_announcer_is_penalised_slow_one_refunded_and_points_decay() {
        let mut s = SidecarAvailability::new();
        let mut t = AvailActions::default();
        // A sends blocks and never serves their sidecars; C serves each one after the retry
        for i in 0..MAX_SIDECAR_WITHHOLD_PENALTY {
            let tick = u64::from(i) * 10;
            let b = h(50 + u8::try_from(i).unwrap());
            s.on_block((3, b), A, &[C], None, tick, &mut t);
            s.on_tick(tick + SIDECAR_FETCH_TIMEOUT_TICKS, &mut t);
            s.on_sidecar(b, SidecarCheck::Valid, Some(C), tick + 5, &mut t);
        }
        assert_eq!(t.disconnect, vec![A]);
        assert_eq!(
            s.stats().withhold_penalties,
            u64::from(MAX_SIDECAR_WITHHOLD_PENALTY)
        );
        assert_eq!(s.withhold_penalty(C, 40), 0);
        // B is slow once: its point is refunded when its own answer arrives late
        let mut o = AvailActions::default();
        s.on_block((3, h(60)), B, &[C], None, 100, &mut o);
        s.on_tick(100 + SIDECAR_FETCH_TIMEOUT_TICKS, &mut o);
        assert_eq!(s.withhold_penalty(B, 104), 1);
        s.on_sidecar(h(60), SidecarCheck::Valid, Some(B), 106, &mut o);
        assert_eq!(s.withhold_penalty(B, 106), 0);
        assert!(o.disconnect.is_empty());
        // points decay
        let mut d = SidecarAvailability::new();
        d.on_block((3, h(61)), B, &[], None, 0, &mut o);
        d.on_tick(SIDECAR_FETCH_TIMEOUT_TICKS, &mut o);
        assert_eq!(d.withhold_penalty(B, SIDECAR_FETCH_TIMEOUT_TICKS), 1);
        let later = SIDECAR_FETCH_TIMEOUT_TICKS + SIDECAR_WITHHOLD_DECAY_TICKS;
        assert_eq!(d.withhold_penalty(B, later), 0);
    }

    #[test]
    fn no_peer_has_it_parks_the_block_and_nobody_is_disconnected() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        // a block served in sync: its supplier may have pruned the sidecar, so no penalty
        s.on_synced_block((3, h(70)), A, &[B, C], None, 0, &mut out);
        let mut all = AvailActions::default();
        for t in 1..=SIDECAR_AVAILABILITY_TIMEOUT_TICKS * 2 {
            s.on_tick(t, &mut all);
        }
        assert_eq!(all.withheld, vec![h(70)]);
        assert!(all.disconnect.is_empty() && all.invalid.is_empty());
        assert_eq!(s.availability(h(70), 32), Some(Availability::Withheld));
        for p in [A, B, C] {
            assert_eq!((s.withhold_penalty(p, 32), s.offences(p)), (0, 0));
        }
        let st = s.stats();
        assert_eq!((st.fetch_timeouts, st.retries, st.withheld), (3, 2, 1));
        assert_eq!(st.withhold_penalties, 0);
    }

    #[test]
    fn many_withheld_blocks_in_one_tick_cost_one_point() {
        let mut s = SidecarAvailability::new();
        let mut out = AvailActions::default();
        for i in 0..32u8 {
            s.on_block((3, h(100 + i)), A, &[], None, 0, &mut out);
        }
        s.on_tick(SIDECAR_FETCH_TIMEOUT_TICKS, &mut out);
        assert_eq!(s.withhold_penalty(A, SIDECAR_FETCH_TIMEOUT_TICKS), 1);
        assert!(out.disconnect.is_empty());
        assert_eq!(s.stats().fetch_timeouts, 32);
    }
}
