//! Who gets which snap request: the queue, the one request each peer has in
//! flight, the deadline of each, and what a timeout, a lost peer or an empty answer does to the
//! request. Like geth's snap syncer, every idle peer is given a request at once and is given the next
//! one as soon as it answers; a peer is sized and timed by what it has shown ([`Rates`]).
//!
//! No socket and no clock here: [`Sched::assign`] says what to send, the driver sends it and feeds
//! back what arrives ([`Sched::reply`]), what is lost ([`Sched::lost`]) and the time
//! ([`Sched::expire`]). A request that timed out, or went to a peer that left or has no data, goes
//! to another peer; nothing the others delivered is lost, and a request that nobody can serve is
//! handed back with the reason.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use xone_net::rlpx::PeerId;
use xone_snap::{
    client::PeerError,
    codec::{storage_end, Message as Snap, StorageEnd},
    rate::Rates,
};

/// A peer that timed out is not given a request for this long while another peer can take it.
pub const BENCH: Duration = Duration::from_secs(5);
/// Times one request is handed to another peer before its failure is returned.
const MAX_TRIES: u32 = 6;
/// Timeouts of one xOne request on one peer after which that peer is not given it again: an
/// xpre peer that is silent for a request twice is not asked a third time, so a lone silent xpre peer
/// fails the request in two timeouts, not [`MAX_TRIES`], and the gap pool can use its RPC. The state
/// download (not xOne) keeps [`MAX_TRIES`].
const PEER_TIMEOUTS: usize = 2;
/// Request ids remembered for [`Sched::peer_of`].
const SERVED: usize = 256;
/// The first wait after an empty answer from a peer that already served the root (a busy server
/// refuses with an empty answer: `xone_snap::server::Admission`); it doubles up to [`REFUSAL_MAX_WAIT`].
pub const REFUSAL_WAIT: Duration = Duration::from_secs(1);
pub const REFUSAL_MAX_WAIT: Duration = Duration::from_secs(30);
/// Empty answers in a row from a peer that served the root before it counts as without the root
/// (about two minutes of waits): a peer that answers empty forever does not stall the sync.
pub const MAX_REFUSALS: u32 = 8;
/// Default maximum concurrent snap requests kept in flight per peer.
pub const DEFAULT_PER_PEER: usize = 8;
/// Maximum concurrent snap requests for a fast, low-latency peer with no refusal clamp.
pub const FAST_PER_PEER: usize = DEFAULT_PER_PEER;
/// Maximum concurrent snap requests for a slow or high-latency peer.
pub const SLOW_PER_PEER: usize = 2;
const FAST_TIER_MIN_BPS: u64 = 10 * 1024 * 1024;
const FAST_TIER_MAX_RTT_MS: u64 = 400;
const SLOW_TIER_MIN_BPS: u64 = 256 * 1024;
const SLOW_TIER_MAX_RTT_MS: u64 = 1500;
/// Concurrent snap requests a peer starts with. Older snap servers admit one request per
/// peer and disconnect (`UselessPeer`) a peer that keeps more in flight, so a peer starts at
/// one and earns more only while it answers overlapping requests.
pub const START_PER_PEER: usize = 1;
/// Consecutive successful answers required before probing a peer window upward.
const WINDOW_GROW_STREAK: u32 = 4;
/// A storage request still unanswered this long after it was sent, while another peer that is at
/// least as fast sits idle with nothing queued, is sent to that peer as well. The first answer
/// finishes the request. Without this a request on a slow peer waits for its deadline (5 to 15 s)
/// and a re-send, while faster peers have nothing to do: at the end of the storage phase, and
/// whenever the requests left are fewer than the peers.
pub const HEDGE_AFTER: Duration = Duration::from_secs(2);

/// What the scheduler needs to know of a connected peer.
#[derive(Debug, Clone, Copy)]
pub struct Cand {
    pub id: PeerId,
    pub snap1: bool,
    pub snap2: bool,
    pub xpre: bool,
    /// Bad answers so far: of equal speed, the peer with fewer goes first.
    pub faults: u32,
}

impl Cand {
    /// May `req` go to this peer? State requests to any snap peer (an xOne request only to an xpre
    /// peer), trie nodes only to a snap/1 one (EIP-8189 removes them from snap/2), access lists only
    /// to a snap/2 one.
    fn serves(&self, req: &Snap, xone: bool) -> bool {
        match req {
            Snap::GetAccessLists(_) => self.snap2,
            Snap::GetTrieNodes(_) => self.snap1 && !self.snap2 && (!xone || self.xpre),
            _ => (self.snap1 || self.snap2) && (!xone || self.xpre),
        }
    }
}

#[derive(Debug, Clone)]
struct Job {
    req: Snap,
    xone: bool,
    /// Peers that already failed it.
    avoid: Vec<PeerId>,
    tries: u32,
    /// Peers it timed out on, once per timeout.
    timeouts: Vec<PeerId>,
}

impl Job {
    /// An xOne request that timed out [`PEER_TIMEOUTS`] times on `peer`.
    fn spent(&self, peer: &PeerId) -> bool {
        self.xone && self.timeouts.iter().filter(|p| *p == peer).count() >= PEER_TIMEOUTS
    }
}

struct Fly {
    job: Job,
    sent: Instant,
    deadline: Instant,
    /// True when this request overlapped another in-flight request on the same peer.
    had_overlap: bool,
    /// True for the second copy of a hedged request.
    hedge: bool,
    /// Byte budget of the request as it was sent, after the cap for this peer.
    sent_bytes: u64,
}

/// What happened, for the log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub timeouts: u64,
    pub reassigned: u64,
    pub no_data: u64,
    /// Empty answers of a peer that served the root, waited out and asked again.
    pub refused: u64,
    /// Storage answers with slots, and their bytes on the wire.
    pub storage_answers: u64,
    pub storage_bytes: u64,
    /// Sum of the byte budgets of the storage requests those answers were sent with.
    pub storage_budget: u64,
    /// Storage answers that reached their byte budget.
    pub storage_end_budget: u64,
    /// Storage answers that ended below their byte budget because their accounts ended.
    pub storage_end_accounts: u64,
    /// Storage answers with no slots and no proof.
    pub storage_end_empty: u64,
}

/// Per-peer snap supply counters recorded during a cold sync.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PeerSupplyStats {
    pub answers: u64,
    pub bytes: u64,
    pub refused: u64,
    pub peak_window: usize,
}

pub struct Sched {
    max_per_peer: usize,
    queue: VecDeque<Job>,
    flying: HashMap<PeerId, Vec<Fly>>,
    /// Adaptive per-peer concurrency window (AIMD): halves on concurrent busy refusal, grows on
    /// sustained clean answers up to `max_per_peer`.
    window: HashMap<PeerId, usize>,
    /// Learned per-peer ceiling on `window`: lowered when a peer refuses an overlapping request
    /// or drops while more than one request is in flight, kept across reconnects, so the ramp-up
    /// never probes a concurrency that the peer already rejected.
    max_window: HashMap<PeerId, usize>,
    good_streak: HashMap<PeerId, u32>,
    done: VecDeque<(u64, Result<Snap, PeerError>)>,
    rates: Rates<PeerId>,
    /// Peers that answered "no data" for a root: not asked for that root again.
    no_data: HashSet<(PeerId, B256)>,
    /// Peers that served data at a root in this run: an empty answer from them at that root is a
    /// refusal of a busy server, not a missing root.
    proven: HashSet<(PeerId, B256)>,
    /// Refusals in a row per peer, the time before which the peer is not asked again, and the
    /// root they were for: only an answer at that root ends the run.
    refused: HashMap<PeerId, (u32, Instant, Option<B256>)>,
    benched: HashMap<PeerId, Instant>,
    /// Request ids hedged once: a request is hedged at most once.
    hedged: HashSet<u64>,
    served: VecDeque<(u64, PeerId)>,
    /// Peers whose storage answer carried slots.
    storage_peers: HashSet<PeerId>,
    /// The pivot root that is past what snap peers without xpre keep, while an xpre peer still
    /// serves it. Snap peers without xpre still get requests for it, so the download keeps
    /// using every peer that still holds the root; one of them that answers empty at this root
    /// is taken as having dropped it (see [`Sched::reply`]). Once no xpre peer is left, a
    /// request for this root is unavailable, so the pivot moves.
    xpre_only: Option<B256>,
    peer_stats: HashMap<PeerId, PeerSupplyStats>,
    pub stats: Stats,
}

impl Default for Sched {
    fn default() -> Self {
        Self::with_per_peer(DEFAULT_PER_PEER)
    }
}

impl Sched {
    pub fn with_per_peer(max_per_peer: usize) -> Self {
        Self {
            max_per_peer: max_per_peer.max(1),
            queue: VecDeque::new(),
            flying: HashMap::new(),
            window: HashMap::new(),
            max_window: HashMap::new(),
            good_streak: HashMap::new(),
            done: VecDeque::new(),
            rates: Rates::default(),
            no_data: HashSet::new(),
            proven: HashSet::new(),
            refused: HashMap::new(),
            benched: HashMap::new(),
            hedged: HashSet::new(),
            served: VecDeque::new(),
            storage_peers: HashSet::new(),
            xpre_only: None,
            peer_stats: HashMap::new(),
            stats: Stats::default(),
        }
    }

    /// Per-peer concurrency cap derived from measured throughput and answer latency.
    fn tier_cap(&self, peer: &PeerId) -> usize {
        let Some(rtt_ms) = self.rates.rtt_ms(peer) else {
            return self.max_per_peer;
        };
        let speed = self.rates.speed(peer);
        if speed < SLOW_TIER_MIN_BPS || rtt_ms >= SLOW_TIER_MAX_RTT_MS {
            return SLOW_PER_PEER.min(self.max_per_peer).max(1);
        }
        if speed >= FAST_TIER_MIN_BPS
            && rtt_ms <= FAST_TIER_MAX_RTT_MS
            && self.max_per_peer >= DEFAULT_PER_PEER
            && !self.max_window.contains_key(peer)
        {
            return FAST_PER_PEER;
        }
        self.max_per_peer
    }

    /// Recorded per-peer answers, bytes, busy refusals, and peak window.
    pub fn peer_supply_stats(&self) -> &HashMap<PeerId, PeerSupplyStats> {
        &self.peer_stats
    }

    /// Compact summary line of per-peer supply counters for cold-sync logs.
    pub fn format_peer_supply_summary(&self) -> Option<String> {
        let stats = self.peer_supply_stats();
        if stats.is_empty() {
            return None;
        }
        let mut entries: Vec<(&PeerId, &PeerSupplyStats)> = stats.iter().collect();
        entries.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then_with(|| a.0.cmp(b.0)));
        let parts: Vec<String> = entries
            .iter()
            .take(8)
            .map(|(id, st)| {
                let hex = format!("{id:x}");
                let short = &hex[..hex.len().min(8)];
                format!(
                    "{short}:ans={}/bytes={}/ref={}/peak={}",
                    st.answers, st.bytes, st.refused, st.peak_window
                )
            })
            .collect();
        Some(format!("peers={} [{}]", entries.len(), parts.join(", ")))
    }

    fn peer_max_window(&self, peer: &PeerId) -> usize {
        let tier = self.tier_cap(peer);
        match self.max_window.get(peer).copied() {
            Some(learned) => learned.min(tier).max(1),
            None => tier.max(1),
        }
    }

    fn peer_window(&self, peer: &PeerId) -> usize {
        self.window
            .get(peer)
            .copied()
            .unwrap_or(START_PER_PEER)
            .clamp(1, self.peer_max_window(peer))
    }

    /// Lowers the learned ceiling of `peer` to at most `ceiling` and keeps its window under it.
    fn clamp_max_window(&mut self, peer: PeerId, ceiling: usize) {
        let max = self.peer_max_window(&peer).min(ceiling.max(1));
        self.max_window.insert(peer, max);
        let window = self.peer_window(&peer).min(max);
        self.window.insert(peer, window);
        self.good_streak.remove(&peer);
    }

    /// Number of requests currently in flight on `peer`.
    pub fn in_flight(&self, peer: &PeerId) -> usize {
        self.flying.get(peer).map_or(0, Vec::len)
    }

    /// Current adaptive concurrency window for `peer`.
    #[cfg(test)]
    pub fn peer_window_of(&self, peer: &PeerId) -> usize {
        self.peer_window(peer)
    }

    /// Learned concurrency ceiling for `peer`.
    #[cfg(test)]
    pub fn peer_max_window_of(&self, peer: &PeerId) -> usize {
        self.peer_max_window(peer)
    }

    pub fn submit(&mut self, req: Snap, xone: bool) {
        self.queue.push_back(Job {
            req,
            xone,
            avoid: Vec::new(),
            tries: 0,
            timeouts: Vec::new(),
        });
    }

    /// Nothing queued, in flight or waiting to be collected.
    pub fn is_idle(&self) -> bool {
        self.queue.is_empty() && !self.has_flying() && self.done.is_empty()
    }

    pub fn has_flying(&self) -> bool {
        self.flying.values().any(|v| !v.is_empty())
    }

    /// The end of the soonest wait of a refusing peer still ahead of `now`, while work is queued.
    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        if self.queue.is_empty() {
            return None;
        }
        self.refused
            .values()
            .map(|r| r.1)
            .filter(|t| *t > now)
            .min()
    }

    /// The next finished request.
    pub fn pop_done(&mut self) -> Option<(u64, Result<Snap, PeerError>)> {
        self.done.pop_front()
    }

    /// Drops everything queued or in flight; answers that come later are not matched.
    pub fn cancel(&mut self) {
        self.queue.clear();
        self.flying.clear();
        self.done.clear();
        self.hedged.clear();
    }

    /// Any request `peer` currently has in flight.
    pub fn request_of(&self, peer: &PeerId) -> Option<&Snap> {
        self.flying
            .get(peer)
            .and_then(|v| v.first())
            .map(|f| &f.job.req)
    }

    /// The specific in-flight request with `id` on `peer`.
    pub fn request_by_id(&self, peer: &PeerId, id: u64) -> Option<&Snap> {
        self.flying
            .get(peer)
            .and_then(|v| v.iter().find(|f| f.job.req.id() == id))
            .map(|f| &f.job.req)
    }

    /// The peers with at least one request in flight.
    pub fn flying_peers(&self) -> Vec<PeerId> {
        self.flying
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(p, _)| *p)
            .collect()
    }

    /// `peer` takes no request but as a last resort for [`BENCH`] from `now`.
    pub fn bench(&mut self, peer: PeerId, now: Instant) {
        self.benched.insert(peer, now + BENCH);
    }

    /// Marks `root` as past what snap peers without xpre keep, while an xpre peer still serves
    /// it (`None`: no such root). Cleared when the root changes or the clock no longer says so.
    pub fn set_xpre_only(&mut self, root: Option<B256>) {
        self.xpre_only = root;
    }

    /// Must `req` go to an xpre peer? An xOne request. A request for the root that is
    /// [`Self::xpre_only`] may still go to a snap peer without xpre that has not answered it
    /// empty.
    fn xpre_only_for(&self, _req: &Snap, xone: bool) -> bool {
        xone
    }

    /// Is `peer` a snap peer without xpre, and is `root` the one past what such peers keep?
    fn past_legacy_window(&self, peer: &PeerId, root: Option<B256>, peers: &[Cand]) -> bool {
        root.is_some() && root == self.xpre_only && peers.iter().any(|c| c.id == *peer && !c.xpre)
    }

    /// Finishes every queued request that nobody took.
    /// Finish request `id` with `why` without sending it (a root known to be gone).
    pub fn refuse(&mut self, id: u64, why: PeerError) {
        self.done.push_back((id, Err(why)));
    }

    pub fn fail_queued(&mut self, why: PeerError) {
        while let Some(j) = self.queue.pop_front() {
            self.done.push_back((j.req.id(), Err(why.clone())));
        }
    }

    /// Finishes every request, queued or in flight (the network is gone).
    pub fn fail_all(&mut self, why: PeerError) {
        self.fail_queued(why.clone());
        let mut seen = HashSet::new();
        for (_, flies) in self.flying.drain() {
            for f in flies {
                let id = f.job.req.id();
                if seen.insert(id) {
                    self.done.push_back((id, Err(why.clone())));
                }
            }
        }
        self.hedged.clear();
    }

    /// Peers whose storage answer carried slots.
    pub fn storage_peers(&self) -> usize {
        self.storage_peers.len()
    }

    /// The peer that served (or last had) request `id`.
    pub fn peer_of(&self, id: u64) -> Option<PeerId> {
        self.served
            .iter()
            .rev()
            .find(|(i, _)| *i == id)
            .map(|(_, p)| *p)
    }

    /// Peers in `peers` that can be asked for `root` (all when `None`): how many requests are
    /// worth keeping in flight.
    pub fn usable(&self, peers: &[Cand], root: Option<B256>) -> usize {
        peers
            .iter()
            .filter(|c| (c.snap1 || c.snap2) && !self.excluded(&c.id, root))
            .count()
    }

    fn excluded(&self, peer: &PeerId, root: Option<B256>) -> bool {
        root.is_some_and(|r| self.no_data.contains(&(*peer, r)))
    }

    fn note(&mut self, id: u64, peer: PeerId) {
        if self.served.len() >= SERVED {
            self.served.pop_front();
        }
        self.served.push_back((id, peer));
    }

    /// Peers that hold a copy of request `id` in flight.
    fn holders(&self, id: u64) -> Vec<PeerId> {
        self.flying
            .iter()
            .filter(|(_, v)| v.iter().any(|f| f.job.req.id() == id))
            .map(|(p, _)| *p)
            .collect()
    }

    /// Drops every copy of request `id` in flight, except on `keep`.
    fn drop_copies(&mut self, id: u64, keep: Option<PeerId>) {
        let peers: Vec<PeerId> = self.flying.keys().copied().collect();
        for p in peers {
            if Some(p) == keep {
                continue;
            }
            if let Some(list) = self.flying.get_mut(&p) {
                list.retain(|f| f.job.req.id() != id);
                if list.is_empty() {
                    self.flying.remove(&p);
                }
            }
        }
        self.hedged.remove(&id);
    }

    /// When the next storage request in flight becomes old enough to hedge, while nothing is
    /// queued. `None` when no request can be hedged later.
    pub fn next_hedge(&self, now: Instant) -> Option<Instant> {
        if !self.queue.is_empty() {
            return None;
        }
        self.flying
            .values()
            .flatten()
            .filter(|f| {
                !f.hedge
                    && !self.hedged.contains(&f.job.req.id())
                    && matches!(
                        f.job.req,
                        Snap::GetStorageRanges(_) | Snap::GetAccountRange(_)
                    )
            })
            .map(|f| f.sent + HEDGE_AFTER)
            .filter(|t| *t > now)
            .min()
    }

    /// Sends a second copy of each storage request that has been out for [`HEDGE_AFTER`] to an
    /// idle peer that is at least as fast as the peer holding it, while nothing is queued.
    /// Returns what to send. The first answer finishes the request.
    pub fn hedge(&mut self, now: Instant, peers: &[Cand]) -> Vec<(PeerId, Snap)> {
        let mut out = Vec::new();
        if !self.queue.is_empty() {
            return out;
        }
        let mut old: Vec<(Instant, PeerId, u64)> = self
            .flying
            .iter()
            .flat_map(|(p, v)| v.iter().map(move |f| (*p, f)))
            .filter(|(_, f)| {
                !f.hedge
                    && !self.hedged.contains(&f.job.req.id())
                    && matches!(
                        f.job.req,
                        Snap::GetStorageRanges(_) | Snap::GetAccountRange(_)
                    )
                    && f.sent + HEDGE_AFTER <= now
                    && self.holders(f.job.req.id()).len() == 1
            })
            .map(|(p, f)| (f.sent, p, f.job.req.id()))
            .collect();
        old.sort();
        for (_, holder, id) in old {
            let Some(job) = self
                .flying
                .get(&holder)
                .and_then(|v| v.iter().find(|f| f.job.req.id() == id))
                .map(|f| f.job.clone())
            else {
                continue;
            };
            let root = job.req.root();
            let pick = peers
                .iter()
                .filter(|c| {
                    c.id != holder
                        && c.serves(&job.req, self.xpre_only_for(&job.req, job.xone))
                        && !self.excluded(&c.id, root)
                        && !job.avoid.contains(&c.id)
                        && !job.spent(&c.id)
                        && self.in_flight(&c.id) < self.peer_window(&c.id)
                        && self.benched.get(&c.id).is_none_or(|t| *t <= now)
                        && self.refused.get(&c.id).is_none_or(|r| r.1 <= now)
                        && self.rates.speed(&c.id) >= self.rates.speed(&holder)
                })
                .min_by_key(|c| (c.faults, std::cmp::Reverse(self.rates.speed(&c.id)), c.id))
                .map(|c| c.id);
            let Some(peer) = pick else {
                continue;
            };
            let req = job.req.clone().capped(self.rates.size(&peer));
            let list = self.flying.entry(peer).or_default();
            let overlap = !list.is_empty();
            if overlap {
                for existing in list.iter_mut() {
                    existing.had_overlap = true;
                }
            }
            list.push(Fly {
                deadline: now + self.rates.timeout(&peer),
                sent: now,
                job,
                had_overlap: overlap,
                hedge: true,
                sent_bytes: req.bytes().unwrap_or(0),
            });
            self.hedged.insert(id);
            out.push((peer, req));
        }
        out
    }

    /// The soonest deadline in flight.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.flying.values().flatten().map(|f| f.deadline).min()
    }

    /// Gives every queued request to an idle peer that can take it, the fastest first, and returns
    /// what to send, each request capped to what that peer carries. A request no peer can ever serve
    /// is finished with the reason.
    pub fn assign(&mut self, now: Instant, peers: &[Cand]) -> Vec<(PeerId, Snap)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.queue.len() {
            let job = &self.queue[i];
            let root = job.req.root();
            let xone = self.xpre_only_for(&job.req, job.xone);
            // peers that could serve it at all, busy or not
            let able: Vec<&Cand> = peers
                .iter()
                .filter(|c| c.serves(&job.req, xone) && !self.excluded(&c.id, root))
                .collect();
            // a request for the root past what snap peers without xpre keep, with no xpre peer
            // left: unavailable even while such peers are connected, so the pivot moves now
            // instead of at the next submit
            let no_xpre = root.is_some()
                && root == self.xpre_only
                && !peers.iter().any(|c| (c.snap1 || c.snap2) && c.xpre);
            if able.is_empty() || no_xpre {
                // nobody has the root's data, or the kind of peer it needs does not exist: unavailable
                let why = if no_xpre
                    || (root.is_some() && self.any_no_data(peers, root))
                    || matches!(job.req, Snap::GetAccessLists(_) | Snap::GetTrieNodes(_))
                {
                    PeerError::Unavailable
                } else {
                    PeerError::Disconnected
                };
                if let Some(j) = self.queue.remove(i) {
                    self.done.push_back((j.req.id(), Err(why)));
                }
                continue;
            }
            // an xpre peer that was silent for this xOne request twice is not asked a third time
            let able: Vec<&Cand> = able.into_iter().filter(|c| !job.spent(&c.id)).collect();
            if able.is_empty() {
                if let Some(j) = self.queue.remove(i) {
                    self.done.push_back((j.req.id(), Err(PeerError::Timeout)));
                }
                continue;
            }
            // every peer that could serve it failed it already: they may have recovered
            if able.iter().all(|c| job.avoid.contains(&c.id)) {
                self.queue[i].avoid.clear();
            }
            let job = &self.queue[i];
            let has_slot = |c: &&&Cand| {
                self.in_flight(&c.id) < self.peer_window(&c.id)
                    && !job.avoid.contains(&c.id)
                    && self.refused.get(&c.id).is_none_or(|r| r.1 <= now)
            };
            let rested = |c: &&&Cand| self.benched.get(&c.id).is_none_or(|t| *t <= now);
            // a benched peer takes a request only when no peer that did not fail it could, busy or not
            let any_rested = able
                .iter()
                .any(|c| rested(&c) && !job.avoid.contains(&c.id));
            let pick = able
                .iter()
                .filter(has_slot)
                .filter(|c| rested(c) || !any_rested)
                .min_by_key(|c| {
                    (
                        self.in_flight(&c.id),
                        c.faults,
                        std::cmp::Reverse(self.rates.speed(&c.id)),
                        c.id,
                    )
                })
                .map(|c| c.id);
            let Some(peer) = pick else {
                i += 1;
                continue;
            };
            let Some(job) = self.queue.remove(i) else {
                continue;
            };
            let req = job.req.clone().capped(self.rates.size(&peer));
            self.note(req.id(), peer);
            let list = self.flying.entry(peer).or_default();
            let overlap = !list.is_empty();
            if overlap {
                for existing in list.iter_mut() {
                    existing.had_overlap = true;
                }
            }
            list.push(Fly {
                deadline: now + self.rates.timeout(&peer),
                sent: now,
                job,
                had_overlap: overlap,
                hedge: false,
                sent_bytes: req.bytes().unwrap_or(0),
            });
            out.push((peer, req));
        }
        out
    }

    fn served_before(&self, peer: &PeerId, root: Option<B256>) -> bool {
        match root {
            Some(r) => self.proven.contains(&(*peer, r)),
            None => self.proven.iter().any(|(p, _)| p == peer),
        }
    }

    fn any_no_data(&self, peers: &[Cand], root: Option<B256>) -> bool {
        peers.iter().any(|c| self.excluded(&c.id, root))
    }

    /// An answer from `peer`, `bytes` long on the wire. `false` when it answers nothing in flight.
    pub fn reply(
        &mut self,
        peer: PeerId,
        now: Instant,
        msg: Snap,
        bytes: usize,
        peers: &[Cand],
    ) -> bool {
        let Some(list) = self.flying.get_mut(&peer) else {
            return false;
        };
        let Some(pos) = list.iter().position(|f| f.job.req.id() == msg.id()) else {
            return false;
        };
        // requests in flight on this peer when the answer arrived, this one included
        let in_flight = list.len();
        let Fly {
            mut job,
            sent,
            had_overlap,
            sent_bytes,
            ..
        } = list.swap_remove(pos);
        if list.is_empty() {
            self.flying.remove(&peer);
        }
        // an empty or refused answer carries no data: it is not scaled by the requests in flight
        let share = if msg.is_no_data() { 1 } else { in_flight };
        self.rates.update_shared(
            peer,
            now.saturating_duration_since(sent),
            u64::try_from(bytes).unwrap_or(0),
            share,
        );
        if let (Snap::GetStorageRanges(_), Snap::StorageRanges(answer)) = (&job.req, &msg) {
            match storage_end(answer, sent_bytes) {
                StorageEnd::Empty => self.stats.storage_end_empty += 1,
                end => {
                    if end == StorageEnd::Budget {
                        self.stats.storage_end_budget += 1;
                    } else {
                        self.stats.storage_end_accounts += 1;
                    }
                    self.stats.storage_answers += 1;
                    self.stats.storage_bytes += u64::try_from(bytes).unwrap_or(0);
                    self.stats.storage_budget += sent_bytes;
                    self.storage_peers.insert(peer);
                }
            }
        }
        let root = job.req.root();
        let copies = self.holders(msg.id());
        if msg.is_no_data() && !copies.is_empty() {
            // another copy of this hedged request is still out: this empty answer ends only
            // this copy, and the other copy's answer stands
            if self.past_legacy_window(&peer, root, peers) {
                // past what this snap peer without xpre keeps, an empty answer means it dropped
                // the root, even if it served the root before, as it does when no other copy is
                // out: it is not asked for this root again, and it is not waited out as busy
                self.stats.no_data += 1;
                if let Some(r) = root {
                    self.no_data.insert((peer, r));
                }
            } else if self.served_before(&peer, root) {
                // the peer served this root before: its empty answer to the hedge copy is a busy
                // refusal, as it is when no other copy is out. Hold the peer off for the doubling
                // wait, reset its streak of clean answers and halve its window, so the next
                // assign() does not hand it a full window of new requests. The other copy stays
                // out and its answer stands, so this copy's job is not queued again.
                self.good_streak.remove(&peer);
                let cur_w = self.peer_window(&peer);
                self.window.insert(peer, (cur_w / 2).max(1));
                let n = self
                    .refused
                    .get(&peer)
                    .filter(|x| x.2 == root)
                    .map_or(0, |x| x.0)
                    + 1;
                if n <= MAX_REFUSALS {
                    let wait = REFUSAL_WAIT
                        .saturating_mul(1 << (n - 1).min(5))
                        .min(REFUSAL_MAX_WAIT);
                    self.refused.insert(peer, (n, now + wait, root));
                    self.stats.refused += 1;
                    self.peer_stats.entry(peer).or_default().refused += 1;
                } else {
                    // empty answers in a row past the bound: the peer no longer has the root
                    self.refused.remove(&peer);
                    self.stats.no_data += 1;
                    if let Some(r) = root {
                        self.proven.remove(&(peer, r));
                        self.no_data.insert((peer, r));
                    }
                }
            } else if let Some(r) = root {
                self.no_data.insert((peer, r));
            }
            return true;
        }
        if !msg.is_no_data() && !copies.is_empty() {
            self.drop_copies(msg.id(), Some(peer));
        }
        // no other copy of this request is out any more
        self.hedged.remove(&msg.id());
        if !msg.is_no_data() {
            // data at another root (bytecodes name none) says nothing about this root: a peer
            // that dropped it keeps refusing it while it serves codes
            if self.refused.get(&peer).is_none_or(|x| x.2 == root) {
                self.refused.remove(&peer);
            }
            if let Some(r) = root {
                self.proven.insert((peer, r));
            }
            let cur_w = self.peer_window(&peer);
            let cap = self.peer_max_window(&peer);
            let next_w = if cur_w < cap {
                let streak = self.good_streak.entry(peer).or_insert(0);
                *streak += 1;
                if *streak >= WINDOW_GROW_STREAK {
                    *streak = 0;
                    let grown = (cur_w + 1).min(cap);
                    self.window.insert(peer, grown);
                    grown
                } else {
                    cur_w
                }
            } else {
                cur_w
            };
            let ps = self.peer_stats.entry(peer).or_default();
            ps.answers += 1;
            ps.bytes = ps.bytes.saturating_add(u64::try_from(bytes).unwrap_or(0));
            ps.peak_window = ps.peak_window.max(next_w);
        } else if self.past_legacy_window(&peer, root, peers) {
            // Past what this peer keeps, an empty answer means it dropped the root, even if it
            // served the root before: it is not asked for this root again, and the request goes
            // to another peer instead of waiting out a busy refusal on this one.
        } else if self.served_before(&peer, root) {
            // If this request overlapped another on the same peer, treat the empty answer as
            // hitting the peer's per-peer concurrency cap: the peer took at most the other
            // requests in flight, so lower its ceiling to that (never above half the window),
            // keep the window under the ceiling, and retry at once without exponential backoff.
            // The ceiling stays across reconnects, so the ramp-up does not probe the rejected
            // concurrency again (older snap servers disconnect after repeated refusals).
            if had_overlap {
                let cur_w = self.peer_window(&peer);
                let halved = (cur_w / 2).max(1);
                let ceiling = if in_flight >= 2 {
                    halved.min(in_flight - 1)
                } else {
                    halved
                };
                self.clamp_max_window(peer, ceiling);
                self.queue.push_front(job);
                return true;
            }
            // the peer served this root (bytecodes name none: any root): a busy server's
            // refusal; wait and ask it again
            let n = self
                .refused
                .get(&peer)
                .filter(|x| x.2 == root)
                .map_or(0, |x| x.0)
                + 1;
            if n <= MAX_REFUSALS {
                let wait = REFUSAL_WAIT
                    .saturating_mul(1 << (n - 1).min(5))
                    .min(REFUSAL_MAX_WAIT);
                self.refused.insert(peer, (n, now + wait, root));
                self.stats.refused += 1;
                self.peer_stats.entry(peer).or_default().refused += 1;
                self.queue.push_front(job);
                return true;
            }
            self.refused.remove(&peer);
            if let Some(r) = root {
                self.proven.remove(&(peer, r));
            }
        }
        if msg.is_no_data() {
            self.stats.no_data += 1;
            if let Some(r) = root {
                self.no_data.insert((peer, r));
            }
            // another peer may have it; only when none is left does the empty answer stand
            let other = job.tries + 1 < MAX_TRIES
                && peers.iter().any(|c| {
                    c.id != peer
                        && c.serves(&job.req, self.xpre_only_for(&job.req, job.xone))
                        && !self.excluded(&c.id, job.req.root())
                        && !job.avoid.contains(&c.id)
                });
            if other {
                job.tries += 1;
                job.avoid.push(peer);
                self.stats.reassigned += 1;
                self.queue.push_front(job);
                return true;
            }
        }
        // the peer whose answer finished the request, which may be the hedge peer
        self.note(msg.id(), peer);
        self.done.push_back((msg.id(), Ok(msg)));
        true
    }

    /// `peer` left, or could not be written to: its requests go to another peer.
    pub fn lost(&mut self, peer: &PeerId) {
        self.rates.forget(peer);
        self.benched.remove(peer);
        self.refused.remove(peer);
        self.good_streak.remove(peer);
        // A drop while requests were in flight is congestion or a per-peer admission limit:
        // halve the window and keep it, so the reconnect does not flood the peer again.
        // A drop with more than one request in flight also lowers the ceiling, so the
        // reconnect never ramps back to the concurrency that got the peer disconnected.
        let flying = self.flying.get(peer).map_or(0, Vec::len);
        if flying > 0 {
            let cur = self.peer_window(peer);
            self.window.insert(*peer, (cur / 2).max(1));
            if flying > 1 {
                self.clamp_max_window(*peer, (cur / 2).max(1));
            }
        }
        if let Some(flies) = self.flying.remove(peer) {
            for Fly { job, .. } in flies {
                // the other copy of a hedged request is still out
                if !self.holders(job.req.id()).is_empty() {
                    continue;
                }
                self.hedged.remove(&job.req.id());
                self.retry(job, *peer, PeerError::Disconnected);
            }
        }
    }

    /// Requests past their deadline: each peer is slowed and benched, its expired requests handed
    /// to another peer. Returns the peers that timed out (the driver counts them as faulty).
    pub fn expire(&mut self, now: Instant) -> Vec<PeerId> {
        let mut expired: Vec<(PeerId, Job)> = Vec::new();
        let mut late: Vec<PeerId> = Vec::new();
        let peers: Vec<PeerId> = self.flying.keys().copied().collect();
        for p in peers {
            let mut timed_out = false;
            if let Some(list) = self.flying.get_mut(&p) {
                let mut i = 0;
                while i < list.len() {
                    if list[i].deadline <= now {
                        let Fly { job, .. } = list.swap_remove(i);
                        expired.push((p, job));
                        timed_out = true;
                    } else {
                        i += 1;
                    }
                }
                if list.is_empty() {
                    self.flying.remove(&p);
                }
            }
            if timed_out {
                late.push(p);
                self.rates.slow(p);
                self.benched.insert(p, now + BENCH);
                let cur_w = self.peer_window(&p);
                self.window.insert(p, (cur_w / 2).max(1));
                self.good_streak.remove(&p);
            }
        }
        // both copies of a hedged request can expire in the same call: retry the request once,
        // with every peer it expired on recorded
        let mut merged: Vec<(Vec<PeerId>, Job)> = Vec::new();
        for (p, job) in expired {
            self.stats.timeouts += 1;
            match merged.iter_mut().find(|(_, j)| j.req.id() == job.req.id()) {
                Some((peers, kept)) => {
                    for t in job.timeouts {
                        if !kept.timeouts.contains(&t) {
                            kept.timeouts.push(t);
                        }
                    }
                    for a in job.avoid {
                        if !kept.avoid.contains(&a) {
                            kept.avoid.push(a);
                        }
                    }
                    peers.push(p);
                }
                None => merged.push((vec![p], job)),
            }
        }
        for (peers, mut job) in merged {
            job.timeouts.extend(peers.iter().copied());
            // the other copy of a hedged request is still out
            if !self.holders(job.req.id()).is_empty() {
                continue;
            }
            self.hedged.remove(&job.req.id());
            let from = peers[0];
            for p in &peers[1..] {
                job.avoid.push(*p);
            }
            self.retry(job, from, PeerError::Timeout);
        }
        late
    }

    fn retry(&mut self, mut job: Job, from: PeerId, why: PeerError) {
        job.tries += 1;
        if job.tries >= MAX_TRIES {
            self.done.push_back((job.req.id(), Err(why)));
            return;
        }
        job.avoid.push(from);
        self.stats.reassigned += 1;
        self.queue.push_front(job);
    }
}

/// Cadence for per-window storage-phase idle diagnostics.
pub const STORAGE_WINDOW_LOG: Duration = Duration::from_secs(30);

/// Why the storage writer was idle or stalled during a 30-second window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageIdleReason {
    /// Writer spent more time waiting for incoming slot batches than committing.
    WaitingForAnswer,
    /// Sync thread waited on the writer byte budget or writer spent the window committing.
    WaitingForCommit,
    /// Writer spent most of the window actively writing without stalling the sync thread.
    ActiveWriting,
}

impl StorageIdleReason {
    /// Compact label printed in storage idle diagnostic log lines.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaitingForAnswer => "waiting_for_answer",
            Self::WaitingForCommit => "waiting_for_commit",
            Self::ActiveWriting => "active_writing",
        }
    }
}

/// Classifies the storage writer's dominant state over a reporting window.
pub fn classify_storage_idle_reason(
    wait_answer_ns: u64,
    commit_ns: u64,
    budget_wait_ns: u64,
    in_commit: bool,
) -> StorageIdleReason {
    if budget_wait_ns > 0 || (in_commit && commit_ns >= wait_answer_ns) {
        StorageIdleReason::WaitingForCommit
    } else if wait_answer_ns > commit_ns {
        StorageIdleReason::WaitingForAnswer
    } else {
        StorageIdleReason::ActiveWriting
    }
}

/// Tracks 30-second storage-phase peer supply and writer-idle deltas without altering scheduling.
#[derive(Debug)]
pub struct StorageWindowTracker {
    last_log: Instant,
    in_storage: bool,
    prev_peers: HashMap<PeerId, (u64, u64, u64)>,
    prev_writer: xone_sync::mdbx::snapstate::WriterIdleCounters,
}

impl Default for StorageWindowTracker {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

impl StorageWindowTracker {
    /// Creates a new tracker anchored at the given instant.
    pub fn new(now: Instant) -> Self {
        Self {
            last_log: now,
            in_storage: false,
            prev_peers: HashMap::new(),
            prev_writer: xone_sync::mdbx::snapstate::WriterIdleCounters::default(),
        }
    }

    fn snapshot_peers(sched: &Sched) -> HashMap<PeerId, (u64, u64, u64)> {
        sched
            .peer_supply_stats()
            .iter()
            .map(|(id, st)| (*id, (st.answers, st.refused, st.bytes)))
            .collect()
    }

    /// Resets the baseline when the sync is outside the storage phase.
    pub fn leave_storage(
        &mut self,
        sched: &Sched,
        writer: xone_sync::mdbx::snapstate::WriterIdleCounters,
        now: Instant,
    ) {
        self.in_storage = false;
        self.last_log = now;
        self.prev_peers = Self::snapshot_peers(sched);
        self.prev_writer = writer;
    }

    /// Records entry into the storage phase and emits one line every 30 seconds.
    pub fn poll_storage(
        &mut self,
        sched: &Sched,
        snap_peers: &[PeerId],
        writer: xone_sync::mdbx::snapstate::WriterIdleCounters,
        now: Instant,
    ) -> Option<String> {
        if !self.in_storage {
            self.in_storage = true;
            self.last_log = now;
            self.prev_peers = Self::snapshot_peers(sched);
            self.prev_writer = writer;
            return None;
        }
        if now.saturating_duration_since(self.last_log) < STORAGE_WINDOW_LOG {
            return None;
        }
        Some(self.format_window_now(sched, snap_peers, writer, now))
    }

    /// Formats the current window delta immediately and advances the baseline.
    pub fn format_window_now(
        &mut self,
        sched: &Sched,
        snap_peers: &[PeerId],
        writer: xone_sync::mdbx::snapstate::WriterIdleCounters,
        now: Instant,
    ) -> String {
        let elapsed = now.saturating_duration_since(self.last_log);
        let wait_answer_ns = writer
            .wait_answer_ns
            .saturating_sub(self.prev_writer.wait_answer_ns);
        let commit_ns = writer.commit_ns.saturating_sub(self.prev_writer.commit_ns);
        let budget_wait_ns = writer
            .budget_wait_ns
            .saturating_sub(self.prev_writer.budget_wait_ns);
        let reason = classify_storage_idle_reason(
            wait_answer_ns,
            commit_ns,
            budget_wait_ns,
            writer.in_commit,
        );

        let cur_stats = sched.peer_supply_stats();
        let mut peer_set: HashSet<PeerId> = snap_peers.iter().copied().collect();
        for p in sched.flying_peers() {
            peer_set.insert(p);
        }
        for p in cur_stats.keys() {
            let prev = self.prev_peers.get(p).copied().unwrap_or((0, 0, 0));
            let st = &cur_stats[p];
            if st.answers > prev.0 || st.refused > prev.1 || st.bytes > prev.2 {
                peer_set.insert(*p);
            }
        }

        let mut rows: Vec<(PeerId, usize, u64, u64, u64)> = peer_set
            .into_iter()
            .map(|p| {
                let flight = sched.in_flight(&p);
                let prev = self.prev_peers.get(&p).copied().unwrap_or((0, 0, 0));
                let (cur_ans, cur_ref, cur_bytes) = cur_stats
                    .get(&p)
                    .map_or((0, 0, 0), |st| (st.answers, st.refused, st.bytes));
                (
                    p,
                    flight,
                    cur_ans.saturating_sub(prev.0),
                    cur_ref.saturating_sub(prev.1),
                    cur_bytes.saturating_sub(prev.2),
                )
            })
            .collect();
        rows.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.0.cmp(&b.0))
        });

        let total_flight: usize = rows.iter().map(|r| r.1).sum();
        let total_ans: u64 = rows.iter().map(|r| r.2).sum();
        let total_ref: u64 = rows.iter().map(|r| r.3).sum();
        let parts: Vec<String> = rows
            .iter()
            .take(8)
            .map(|(id, flight, ans, refused, bytes)| {
                let hex = format!("{id:x}");
                let short = &hex[..hex.len().min(8)];
                format!("{short}:flight={flight}/ans={ans}/ref={refused}/bytes={bytes}")
            })
            .collect();

        self.last_log = now;
        self.prev_peers = Self::snapshot_peers(sched);
        self.prev_writer = writer;

        format!(
            "snap: storage idle ({}s): reason={} wait_answer={:.1}s commit={:.1}s budget_wait={:.1}s in_commit={} answers={} refusals={} in_flight={} snap_peers={} peers=[{}]",
            elapsed.as_secs(),
            reason.as_str(),
            wait_answer_ns as f64 / 1e9,
            commit_ns as f64 / 1e9,
            budget_wait_ns as f64 / 1e9,
            writer.in_commit,
            total_ans,
            total_ref,
            total_flight,
            snap_peers.len(),
            parts.join(", "),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xone_snap::codec::{
        AccountRange, GetAccountRange, GetByteCodes, GetStorageRanges, GetTrieNodes, TrieNodes,
    };

    fn id(n: u8) -> PeerId {
        PeerId::repeat_byte(n)
    }

    fn peer(n: u8) -> Cand {
        Cand {
            id: id(n),
            snap1: true,
            snap2: false,
            xpre: false,
            faults: 0,
        }
    }

    const ROOT: B256 = B256::repeat_byte(7);

    fn storage(n: u64) -> Snap {
        Snap::GetStorageRanges(GetStorageRanges {
            id: n,
            root: ROOT,
            accounts: vec![B256::repeat_byte(n as u8)],
            origin: Default::default(),
            limit: Default::default(),
            bytes: 512 * 1024,
        })
    }

    fn range(n: u64) -> Snap {
        Snap::GetAccountRange(GetAccountRange {
            id: n,
            root: ROOT,
            origin: B256::ZERO,
            limit: B256::repeat_byte(0xff),
            bytes: 512 * 1024,
        })
    }

    fn answer(n: u64) -> Snap {
        Snap::AccountRange(AccountRange {
            id: n,
            accounts: vec![xone_snap::codec::AccountData {
                hash: B256::ZERO,
                body: vec![0xc0].into(),
            }],
            proof: vec![],
        })
    }

    fn empty(n: u64) -> Snap {
        Snap::AccountRange(AccountRange {
            id: n,
            accounts: vec![],
            proof: vec![],
        })
    }

    #[test]
    fn a_refused_request_is_done_with_its_reason_and_never_sent() {
        let mut s = Sched::default();
        s.refuse(9, PeerError::Unavailable);
        assert!(s.assign(Instant::now(), &[peer(1)]).is_empty());
        assert_eq!(s.pop_done(), Some((9, Err(PeerError::Unavailable))));
        assert!(s.is_idle());
    }

    #[test]
    fn requests_go_to_distinct_idle_peers_and_the_next_one_goes_to_the_peer_that_answered() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        let peers = [peer(1), peer(2), peer(3)];
        for n in 1..=5 {
            s.submit(storage(n), false);
        }
        let sent = s.assign(now, &peers);
        let to: HashSet<_> = sent.iter().map(|(p, _)| *p).collect();
        assert_eq!((sent.len(), to.len()), (3, 3), "one request per peer");
        // peer 2 answers: it is given the next queued request, the others keep theirs
        let (p, req) = sent[1].clone();
        assert!(s.reply(
            p,
            now + Duration::from_millis(100),
            answer(req.id()),
            1000,
            &peers
        ));
        assert_eq!(s.pop_done().map(|(i, _)| i), Some(req.id()));
        let next = s.assign(now + Duration::from_millis(100), &peers);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].0, p);
        // an answer that matches nothing in flight is not taken
        assert!(!s.reply(id(9), now, answer(1), 10, &peers));
        assert!(!s.reply(id(1), now, answer(99), 10, &peers));
    }

    #[test]
    fn a_timeout_hands_the_request_to_another_peer_and_keeps_what_the_others_delivered() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        s.submit(storage(2), false);
        let sent = s.assign(now, &peers);
        let slow = sent
            .iter()
            .find(|(_, r)| r.id() == 1)
            .map(|(p, _)| *p)
            .unwrap();
        let fast = sent
            .iter()
            .find(|(_, r)| r.id() == 2)
            .map(|(p, _)| *p)
            .unwrap();
        // the fast peer answers its request in 1 s; the other stays silent
        let t1 = now + Duration::from_secs(1);
        assert!(s.reply(fast, t1, answer(2), 1000, &peers));
        assert!(s.expire(t1).is_empty());
        let t2 = now + Duration::from_secs(16);
        assert_eq!(s.expire(t2), vec![slow]);
        assert_eq!(s.stats.timeouts, 1);
        // the delivered answer is still there, and the late peer's request is re-sent to the fast peer
        assert_eq!(s.pop_done().map(|(i, _)| i), Some(2));
        assert!(
            s.pop_done().is_none(),
            "a timeout of one peer is not a failure of the request"
        );
        let again = s.assign(t2, &peers);
        assert_eq!(again.len(), 1);
        assert_eq!((again[0].0, again[0].1.id()), (fast, 1));
        assert_eq!(s.stats.reassigned, 1);
        assert!(s.reply(
            fast,
            t2 + Duration::from_millis(50),
            answer(1),
            1000,
            &peers
        ));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((1, true)));
    }

    #[test]
    fn a_peer_that_timed_out_rests_while_another_can_take_the_work() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        let sent = s.assign(now, &peers);
        let late = sent[0].0;
        s.expire(now + Duration::from_secs(16));
        // a new request goes to the other peer, not the benched one
        let t = now + Duration::from_secs(17);
        s.submit(storage(2), false);
        let to: Vec<_> = s.assign(t, &peers).iter().map(|(p, _)| *p).collect();
        assert!(!to.contains(&late) || to.len() == 2);
        assert!(to.iter().any(|p| *p != late));
        // alone, the benched peer is used (a source with one peer still works)
        let mut one = Sched::default();
        one.submit(storage(1), false);
        one.assign(now, &[peer(1)]);
        one.expire(now + Duration::from_secs(16));
        let again = one.assign(now + Duration::from_secs(17), &[peer(1)]);
        assert_eq!(again.len(), 1, "the only peer is asked again");
    }

    #[test]
    fn a_request_nobody_answers_is_returned_as_a_timeout_after_its_tries() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        for _ in 0..MAX_TRIES {
            assert!(s.pop_done().is_none());
            let sent = s.assign(now, &peers);
            assert_eq!(sent.len(), 1);
            now += Duration::from_secs(16);
            s.expire(now);
        }
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Timeout))));
        assert!(s.is_idle());
    }

    /// the only peer that can serve an xOne request is silent. The request fails after two
    /// timeouts on it (30 s), not six (90 s), so the gap pool can go to its RPC.
    #[test]
    fn a_lone_silent_peer_fails_the_request_after_two_timeouts() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let mut x = peer(1);
        x.xpre = true;
        let peers = [x, peer(2)];
        s.submit(storage(1), true);
        for _ in 0..PEER_TIMEOUTS {
            assert!(s.pop_done().is_none());
            let sent = s.assign(now, &peers);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, id(1));
            now += Duration::from_secs(16);
            assert_eq!(s.expire(now), vec![id(1)]);
        }
        assert!(s.assign(now, &peers).is_empty());
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Timeout))));
        assert!(s.is_idle());
    }

    proptest::proptest! {
        /// A scripted fake peer set that never answers (`xpre` xpre peers, `plain` others). An xOne
        /// request ends in a timeout after at most `PEER_TIMEOUTS` asks of each xpre peer and no ask
        /// of another; a state request ends after `MAX_TRIES` asks.
        #[test]
        fn a_silent_peer_set_ends_every_request_within_its_ask_bounds(
            xpre in 1u8..5,
            plain in 0u8..4,
            xone in proptest::prelude::any::<bool>(),
        ) {
            let (mut s, mut now) = (Sched::default(), Instant::now());
            let peers: Vec<Cand> = (0..xpre + plain)
                .map(|i| Cand { xpre: i < xpre, ..peer(i + 1) })
                .collect();
            s.submit(storage(1), xone);
            let mut asks: HashMap<PeerId, usize> = HashMap::new();
            for _ in 0..50 {
                for (p, _) in s.assign(now, &peers) {
                    *asks.entry(p).or_default() += 1;
                }
                now += Duration::from_secs(16);
                s.expire(now);
                if s.is_idle() {
                    break;
                }
            }
            proptest::prop_assert_eq!(s.pop_done(), Some((1, Err(PeerError::Timeout))));
            let total: usize = asks.values().sum();
            if xone {
                proptest::prop_assert!(asks.iter().all(|(p, n)| *n <= PEER_TIMEOUTS && p.0[0] <= xpre));
                proptest::prop_assert_eq!(total, (xpre as usize * PEER_TIMEOUTS).min(MAX_TRIES as usize));
            } else {
                proptest::prop_assert_eq!(total, MAX_TRIES as usize);
            }
        }
    }

    /// A peer that timed out once still gets the request again when no other peer can take it: a
    /// slow answer is not a lost one.
    #[test]
    fn a_peer_that_timed_out_once_is_asked_again_and_its_answer_counts() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &peers).len(), 1);
        now += Duration::from_secs(16);
        s.expire(now);
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 1);
        assert!(s.reply(id(1), now, answer(1), 100, &peers));
        assert!(matches!(s.pop_done(), Some((1, Ok(_)))));
    }

    #[test]
    fn a_lost_peer_gives_its_request_to_another() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        let sent = s.assign(now, &peers);
        let gone = sent[0].0;
        s.lost(&gone);
        let left: Vec<Cand> = peers.iter().copied().filter(|c| c.id != gone).collect();
        let again = s.assign(now, &left);
        assert_eq!(again.len(), 1);
        assert_ne!(again[0].0, gone);
        // the last peer lost: the request fails with the reason
        s.lost(&again[0].0);
        assert!(s.assign(now, &[]).is_empty());
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Disconnected))));
    }

    #[test]
    fn a_peer_with_no_data_for_a_root_is_not_asked_for_it_again() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(range(1), false);
        let sent = s.assign(now, &peers);
        let (bare, req) = sent[0].clone();
        // the empty answer is not surfaced: the other peer is asked
        assert!(s.reply(bare, now, empty(req.id()), 100, &peers));
        assert!(s.pop_done().is_none());
        let again = s.assign(now, &peers);
        assert_eq!(again.len(), 1);
        assert_ne!(again[0].0, bare);
        assert!(s.reply(again[0].0, now, answer(1), 100, &peers));
        // and not for the next request of the same root either
        s.submit(range(2), false);
        s.submit(storage(3), false);
        let sent = s.assign(now, &peers);
        assert!(sent.iter().all(|(p, _)| *p != bare));
        assert_eq!(s.stats.no_data, 1);
        // another root is another matter
        let mut other = range(4);
        if let Snap::GetAccountRange(r) = &mut other {
            r.root = B256::repeat_byte(9);
        }
        s.submit(other, false);
        assert_eq!(s.usable(&peers, Some(ROOT)), 1);
        assert_eq!(s.usable(&peers, Some(B256::repeat_byte(9))), 2);
    }

    #[test]
    fn an_empty_answer_of_a_peer_that_served_the_root_is_waited_out_and_asked_again() {
        let (mut s, t0) = (Sched::default(), Instant::now());
        let (one, two) = ([peer(1)], [peer(1), peer(2)]);
        s.submit(range(1), false);
        let sent = s.assign(t0, &one);
        assert!(s.reply(sent[0].0, t0, answer(1), 100, &one));
        assert!(s.pop_done().is_some());
        // busy: the refusal is not surfaced and the peer is not asked before its wait ends
        s.submit(range(2), false);
        let sent = s.assign(t0, &one);
        assert!(s.reply(sent[0].0, t0, empty(2), 100, &one));
        assert!(s.pop_done().is_none());
        assert_eq!(s.next_wake(t0), Some(t0 + REFUSAL_WAIT));
        assert!(s.assign(t0, &one).is_empty());
        // another peer takes the work meanwhile
        assert_eq!(s.assign(t0, &two)[0].0, id(2));
        s.cancel();
        // the waits double: 1 s, then 2 s
        s.submit(range(3), false);
        let t1 = t0 + REFUSAL_WAIT;
        let sent = s.assign(t1, &one);
        assert!(s.reply(sent[0].0, t1, empty(3), 100, &one));
        assert_eq!(s.next_wake(t1), Some(t1 + 2 * REFUSAL_WAIT));
        let t2 = t1 + 2 * REFUSAL_WAIT;
        let sent = s.assign(t2, &one);
        assert!(s.reply(sent[0].0, t2, answer(3), 100, &one));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((3, true)));
        assert_eq!((s.stats.refused, s.stats.no_data), (2, 0));
        assert_eq!(s.usable(&one, Some(ROOT)), 1);
    }

    #[test]
    fn a_peer_that_served_the_root_and_then_answers_empty_forever_gives_up_after_bounded_waits() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        s.submit(range(1), false);
        let sent = s.assign(now, &one);
        assert!(s.reply(sent[0].0, now, answer(1), 100, &one));
        assert!(s.pop_done().is_some());
        s.submit(range(2), false);
        let mut waited = Duration::ZERO;
        loop {
            let sent = s.assign(now, &one);
            assert_eq!(sent.len(), 1);
            assert!(s.reply(sent[0].0, now, empty(2), 100, &one));
            if let Some(done) = s.pop_done() {
                assert_eq!(done.0, 2);
                break;
            }
            let t = s.next_wake(now).expect("a refusal waits");
            assert!(t - now <= REFUSAL_MAX_WAIT);
            waited += t - now;
            now = t;
        }
        assert_eq!(s.stats.refused, u64::from(MAX_REFUSALS));
        assert!(waited <= REFUSAL_MAX_WAIT * MAX_REFUSALS);
        // and today's rule takes over: the root is gone from that peer
        assert_eq!(s.usable(&one, Some(ROOT)), 0);
    }

    #[test]
    fn when_no_peer_is_left_with_the_data_the_empty_answer_stands() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        s.submit(range(1), false);
        let sent = s.assign(now, &peers);
        assert!(s.reply(sent[0].0, now, empty(1), 100, &peers));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((1, true)));
        // a later request for that root has no peer: finished as unavailable, at once
        s.submit(range(2), false);
        assert!(s.assign(now, &peers).is_empty());
        assert_eq!(s.pop_done(), Some((2, Err(PeerError::Unavailable))));
    }

    #[test]
    fn trie_nodes_go_to_snap_1_peers_and_access_lists_to_snap_2_peers() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let mut two = peer(2);
        two.snap1 = false;
        two.snap2 = true;
        let peers = [two, peer(1)];
        let nodes = Snap::GetTrieNodes(GetTrieNodes {
            id: 1,
            root: ROOT,
            paths: vec![],
            bytes: 100,
        });
        s.submit(nodes, false);
        s.submit(range(2), false);
        let sent = s.assign(now, &peers);
        let (p, _) = sent.iter().find(|(_, r)| r.id() == 1).unwrap();
        assert_eq!(*p, id(1));
        // only a snap/2 peer: no node can be asked
        let mut s = Sched::default();
        s.submit(
            Snap::GetTrieNodes(GetTrieNodes {
                id: 5,
                root: ROOT,
                paths: vec![],
                bytes: 1,
            }),
            false,
        );
        assert!(s.assign(now, &[two]).is_empty());
        assert_eq!(s.pop_done(), Some((5, Err(PeerError::Unavailable))));
        let _ = TrieNodes {
            id: 0,
            nodes: vec![],
        };
        // an xOne request only to an xpre peer
        let mut s = Sched::default();
        s.submit(range(6), true);
        assert!(s.assign(now, &[peer(1)]).is_empty());
        let mut x = peer(3);
        x.xpre = true;
        s.submit(range(7), true);
        assert_eq!(s.assign(now, &[peer(1), x]).len(), 1);
    }

    #[test]
    fn a_request_is_sized_and_timed_by_what_its_peer_showed() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        // slow answers: 20 KB/s for 2 s each
        for n in 1..=20u64 {
            s.submit(
                Snap::GetByteCodes(GetByteCodes {
                    id: n,
                    hashes: vec![],
                    bytes: 512 * 1024,
                }),
                false,
            );
            let sent = s.assign(now, &peers);
            assert_eq!(sent.len(), 1);
            assert!(s.reply(
                id(1),
                now + Duration::from_secs(2),
                answer(n),
                40 * 1024,
                &peers
            ));
            s.pop_done();
        }
        s.submit(
            Snap::GetByteCodes(GetByteCodes {
                id: 99,
                hashes: vec![],
                bytes: 512 * 1024,
            }),
            false,
        );
        let sent = s.assign(now, &peers);
        assert_eq!(sent[0].1.bytes(), Some(xone_snap::rate::MIN_REQUEST));
        // its deadline follows its answer time: shorter than the default 15 s
        assert!(s.next_deadline().unwrap() < now + xone_snap::rate::MAX_TIMEOUT);
    }

    #[test]
    fn a_peer_that_answers_codes_but_empty_storage_at_a_served_root_gives_up_after_bounded_waits() {
        let (mut s, mut now) = (Sched::with_per_peer(1), Instant::now());
        let one = [peer(1)];
        s.submit(storage(1), false);
        let sent = s.assign(now, &one);
        assert!(s.reply(sent[0].0, now, answer(1), 100, &one));
        assert!(s.pop_done().is_some());
        s.submit(storage(2), false);
        let mut code = 100;
        let mut rounds = 0;
        loop {
            rounds += 1;
            assert!(
                rounds <= 2 * MAX_REFUSALS,
                "the empty storage answers never ended the request"
            );
            let sent = s.assign(now, &one);
            assert_eq!(sent.len(), 1);
            assert!(s.reply(sent[0].0, now, empty(2), 100, &one));
            if let Some(done) = s.pop_done() {
                assert_eq!(done.0, 2);
                break;
            }
            now = s.next_wake(now).expect("a refusal waits");
            // the peer serves a bytecode request meanwhile: codes name no root
            code += 1;
            s.submit(
                Snap::GetByteCodes(GetByteCodes {
                    id: code,
                    hashes: vec![],
                    bytes: 512 * 1024,
                }),
                false,
            );
            // the code request goes first, as it does when another peer held the storage one
            s.queue.rotate_left(1);
            let sent = s.assign(now, &one);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].1.id(), code);
            assert!(s.reply(sent[0].0, now, answer(code), 100, &one));
            assert_eq!(
                s.pop_done().map(|(i, r)| (i, r.is_ok())),
                Some((code, true))
            );
        }
        assert_eq!(s.stats.refused, u64::from(MAX_REFUSALS));
        assert_eq!(s.usable(&one, Some(ROOT)), 0);
    }

    /// Answers every request in flight on peer 1 with a clean answer, `rounds` times, so the
    /// adaptive window can grow.
    fn warm(s: &mut Sched, now: Instant, peers: &[Cand], rounds: usize, next: &mut u64) {
        for _ in 0..rounds {
            let sent = s.assign(now, peers);
            for (p, req) in sent {
                assert!(s.reply(p, now, answer(req.id()), 1000, peers));
                while s.pop_done().is_some() {}
            }
            for _ in 0..DEFAULT_PER_PEER {
                *next += 1;
                s.submit(storage(*next), false);
            }
        }
    }

    #[test]
    fn a_peer_starts_with_one_request_in_flight_and_ramps_up_on_clean_answers() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        assert_eq!(s.peer_window_of(&id(1)), START_PER_PEER);
        let mut next = 100;
        for n in 1..=DEFAULT_PER_PEER + 3 {
            s.submit(storage(n as u64), false);
        }
        let sent = s.assign(now, &one);
        assert_eq!(sent.len(), 1, "a new peer gets one request");
        assert!(s.reply(id(1), now, answer(sent[0].1.id()), 1000, &one));
        assert!(s.pop_done().is_some());
        // clean answers raise the window by one every WINDOW_GROW_STREAK answers
        let mut seen = 1;
        for _ in 0..(WINDOW_GROW_STREAK as usize) * DEFAULT_PER_PEER {
            warm(&mut s, now, &one, 1, &mut next);
            seen = seen.max(s.peer_window_of(&id(1)));
        }
        assert_eq!(seen, DEFAULT_PER_PEER, "clean answers ramp to the cap");
        for _ in 0..DEFAULT_PER_PEER {
            next += 1;
            s.submit(storage(next), false);
        }
        let sent = s.assign(now, &one);
        assert!(sent.len() <= DEFAULT_PER_PEER);
        assert_eq!(s.in_flight(&id(1)), s.peer_window_of(&id(1)));
    }

    #[test]
    fn a_timeout_halves_the_window_and_a_drop_in_flight_keeps_the_smaller_window() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        let mut next = 100;
        for n in 1..=4 {
            s.submit(storage(n), false);
        }
        for _ in 0..(WINDOW_GROW_STREAK as usize) * 3 {
            warm(&mut s, now, &one, 1, &mut next);
        }
        let grown = s.peer_window_of(&id(1));
        assert!(grown > 1, "window grew to {grown}");
        for _ in 0..DEFAULT_PER_PEER {
            next += 1;
            s.submit(storage(next), false);
        }
        let sent = s.assign(now, &one);
        assert!(!sent.is_empty());
        s.expire(now + Duration::from_secs(16));
        let after = s.peer_window_of(&id(1));
        assert_eq!(after, (grown / 2).max(1));
        // the peer drops while requests are in flight, then reconnects
        while s.pop_done().is_some() {}
        for _ in 0..DEFAULT_PER_PEER {
            next += 1;
            s.submit(storage(next), false);
        }
        let t = now + Duration::from_secs(40);
        let sent = s.assign(t, &one);
        assert!(!sent.is_empty());
        s.lost(&id(1));
        assert_eq!(s.peer_window_of(&id(1)), (after / 2).max(1));
        while s.pop_done().is_some() {}
        let again = s.assign(t, &one);
        assert_eq!(
            again.len(),
            s.peer_window_of(&id(1)),
            "reconnect stays paced"
        );
    }

    #[test]
    fn concurrent_in_flight_per_peer_saturates_window_and_spreads_across_peers() {
        let (mut s, now) = (Sched::default(), Instant::now());
        // Single peer saturates up to DEFAULT_PER_PEER concurrent in-flight requests
        let one = [peer(1)];
        let mut next = 100;
        for n in 1..=DEFAULT_PER_PEER {
            s.submit(storage(n as u64), false);
        }
        for _ in 0..(WINDOW_GROW_STREAK as usize) * DEFAULT_PER_PEER {
            warm(&mut s, now, &one, 1, &mut next);
        }
        assert_eq!(s.peer_window_of(&id(1)), DEFAULT_PER_PEER);
        let count = u64::try_from(DEFAULT_PER_PEER).unwrap() + 3;
        for n in 1..=count {
            s.submit(storage(n), false);
        }
        let sent = s.assign(now, &one);
        assert_eq!(sent.len(), DEFAULT_PER_PEER);
        assert_eq!(s.in_flight(&id(1)), DEFAULT_PER_PEER);
        // Out-of-order reply matches by request id and opens one slot immediately
        let mid_id = sent[3].1.id();
        assert_eq!(s.request_by_id(&id(1), mid_id).map(Snap::id), Some(mid_id));
        assert!(s.reply(
            id(1),
            now + Duration::from_millis(50),
            answer(mid_id),
            1000,
            &one
        ));
        assert_eq!(
            s.pop_done().map(|(i, r)| (i, r.is_ok())),
            Some((mid_id, true))
        );
        assert_eq!(s.in_flight(&id(1)), DEFAULT_PER_PEER - 1);
        let refill = s.assign(now + Duration::from_millis(50), &one);
        assert_eq!(refill.len(), 1);
        assert_eq!(s.in_flight(&id(1)), DEFAULT_PER_PEER);

        // Multiple peers receive evenly spread work before stacking
        let mut s2 = Sched::default();
        let three = [peer(1), peer(2), peer(3)];
        for n in 1..=6 {
            s2.submit(storage(n), false);
        }
        let spread = s2.assign(now, &three);
        assert_eq!(spread.len(), 3, "each new peer starts with one request");
        assert_eq!(s2.in_flight(&id(1)), 1);
        assert_eq!(s2.in_flight(&id(2)), 1);
        assert_eq!(s2.in_flight(&id(3)), 1);
    }

    #[test]
    fn busy_overlap_downshifts_peer_window_without_exponential_backoff() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        // Prove the peer serves ROOT first, and let clean answers open the window
        s.submit(range(1), false);
        let _sent = s.assign(now, &one);
        assert!(s.reply(id(1), now, answer(1), 500, &one));
        assert!(s.pop_done().is_some());
        let mut next = 100;
        for n in 1..=4 {
            s.submit(storage(n), false);
        }
        for _ in 0..(WINDOW_GROW_STREAK as usize) * DEFAULT_PER_PEER {
            warm(&mut s, now, &one, 1, &mut next);
        }
        assert_eq!(s.peer_window_of(&id(1)), DEFAULT_PER_PEER);

        // Send concurrent overlapping requests and simulate busy empty refusal on the 2nd
        s.cancel();
        s.submit(range(2), false);
        s.submit(range(3), false);
        let sent = s.assign(now, &one);
        assert_eq!(sent.len(), 2);
        assert!(s.reply(id(1), now, empty(3), 100, &one));
        // Only 2 requests were in flight, so the peer took at most 1: ceiling and window drop to 1
        // without triggering exponential backoff or refusal strike
        assert_eq!(s.peer_max_window_of(&id(1)), 1);
        assert_eq!(s.peer_window_of(&id(1)), 1);
        assert_eq!(s.stats.refused, 0);
        assert_eq!(s.next_wake(now), None);
        // Clean reply finishes request 2; request 3 was re-queued and can be assigned immediately
        assert!(s.reply(id(1), now, answer(2), 500, &one));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((2, true)));
        let retry = s.assign(now, &one);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].1.id(), 3);
    }

    /// Answers every request in flight on peer 1 with a clean answer until none is left, then
    /// queues more work, `rounds` times.
    fn clean_rounds(s: &mut Sched, now: Instant, peers: &[Cand], rounds: usize, next: &mut u64) {
        for _ in 0..rounds {
            loop {
                let sent = s.assign(now, peers);
                if sent.is_empty() {
                    break;
                }
                for (p, req) in sent {
                    assert!(s.reply(p, now, answer(req.id()), 1000, peers));
                    while s.pop_done().is_some() {}
                }
            }
            for _ in 0..DEFAULT_PER_PEER {
                *next += 1;
                s.submit(storage(*next), false);
            }
        }
    }

    #[test]
    fn one_overlapping_busy_refusal_locks_a_single_slot_peer_at_one() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        let mut next = 100;
        for n in 1..=4 {
            s.submit(storage(n), false);
        }
        // clean answers at window 1 ramp it to 2, the first overlap a single-slot peer refuses
        while s.peer_window_of(&id(1)) < 2 {
            clean_rounds(&mut s, now, &one, 1, &mut next);
        }
        assert_eq!(s.peer_window_of(&id(1)), 2);
        assert_eq!(s.peer_max_window_of(&id(1)), DEFAULT_PER_PEER);
        while s.pop_done().is_some() {}
        s.cancel();
        s.submit(range(2), false);
        s.submit(range(3), false);
        let sent = s.assign(now, &one);
        assert_eq!(sent.len(), 2);
        assert!(s.reply(id(1), now, empty(3), 100, &one));
        assert_eq!(
            s.peer_max_window_of(&id(1)),
            1,
            "first refusal locks the ceiling"
        );
        assert_eq!(s.peer_window_of(&id(1)), 1);
        assert_eq!(s.stats.refused, 0);
        assert!(s.reply(id(1), now, answer(2), 500, &one));
        while s.pop_done().is_some() {}

        // 20+ clean replies never ramp it back to 2, so it never has 2 in flight again
        for _ in 0..24 {
            clean_rounds(&mut s, now, &one, 1, &mut next);
            assert_eq!(s.peer_window_of(&id(1)), 1);
            assert!(s.in_flight(&id(1)) <= 1);
        }
        assert_eq!(s.peer_max_window_of(&id(1)), 1);

        // a reconnect keeps the ceiling
        s.lost(&id(1));
        while s.pop_done().is_some() {}
        for _ in 0..24 {
            clean_rounds(&mut s, now, &one, 1, &mut next);
            assert_eq!(s.peer_window_of(&id(1)), 1);
        }
        assert_eq!(s.peer_max_window_of(&id(1)), 1);
    }

    #[test]
    fn a_drop_with_overlapping_requests_in_flight_locks_the_ceiling_across_reconnects() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        let mut next = 100;
        for n in 1..=4 {
            s.submit(storage(n), false);
        }
        while s.peer_window_of(&id(1)) < 2 {
            clean_rounds(&mut s, now, &one, 1, &mut next);
        }
        assert_eq!(s.peer_window_of(&id(1)), 2);
        s.cancel();
        s.submit(storage(2), false);
        s.submit(storage(3), false);
        let sent = s.assign(now, &one);
        assert_eq!(sent.len(), 2);
        assert_eq!(s.in_flight(&id(1)), 2);
        // the peer disconnects (for example UselessPeer) while 2 requests are in flight
        s.lost(&id(1));
        assert_eq!(s.peer_max_window_of(&id(1)), 1);
        assert_eq!(s.peer_window_of(&id(1)), 1);
        while s.pop_done().is_some() {}
        for _ in 0..24 {
            clean_rounds(&mut s, now, &one, 1, &mut next);
            assert_eq!(s.peer_window_of(&id(1)), 1, "reconnect stays at 1");
            assert!(s.in_flight(&id(1)) <= 1);
        }
    }

    #[test]
    fn a_transient_timeout_halves_the_window_and_it_recovers_to_the_cap() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        let mut next = 100;
        for n in 1..=4 {
            s.submit(storage(n), false);
        }
        clean_rounds(
            &mut s,
            now,
            &one,
            (WINDOW_GROW_STREAK as usize) * DEFAULT_PER_PEER,
            &mut next,
        );
        assert_eq!(s.peer_window_of(&id(1)), DEFAULT_PER_PEER);
        s.cancel();
        for n in 1..=DEFAULT_PER_PEER {
            s.submit(storage(n as u64), false);
        }
        let sent = s.assign(now, &one);
        assert_eq!(sent.len(), DEFAULT_PER_PEER);
        let t = now + Duration::from_secs(16);
        assert_eq!(s.expire(t), vec![id(1)]);
        assert_eq!(s.peer_window_of(&id(1)), DEFAULT_PER_PEER / 2);
        assert_eq!(
            s.peer_max_window_of(&id(1)),
            DEFAULT_PER_PEER,
            "a timeout does not lock the ceiling"
        );
        while s.pop_done().is_some() {}
        // after the bench, clean answers ramp back up to the cap
        let t = t + BENCH + Duration::from_secs(1);
        for _ in 0..DEFAULT_PER_PEER {
            next += 1;
            s.submit(storage(next), false);
        }
        clean_rounds(
            &mut s,
            t,
            &one,
            (WINDOW_GROW_STREAK as usize) * DEFAULT_PER_PEER,
            &mut next,
        );
        assert_eq!(s.peer_window_of(&id(1)), DEFAULT_PER_PEER);
    }

    /// Peer 1 answered fast, peer 2 slowly, so peer 1 is the faster one.
    fn measured(s: &mut Sched) {
        s.rates
            .update(id(1), Duration::from_millis(200), 512 * 1024);
        s.rates.update(id(2), Duration::from_secs(4), 64 * 1024);
    }

    #[test]
    fn an_account_range_request_held_by_a_slow_peer_is_hedged_to_an_idle_faster_peer() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        s.submit(range(7), false);
        let sent = s.assign(now, &[peer(2)]);
        assert_eq!(sent[0].0, id(2));
        assert_eq!(s.next_hedge(now), Some(now + HEDGE_AFTER));
        let hedged = s.hedge(now + HEDGE_AFTER, &peers);
        assert_eq!(hedged.len(), 1);
        assert_eq!((hedged[0].0, hedged[0].1.id()), (id(1), 7));
    }

    #[test]
    fn assign_balances_in_flight_across_peers_even_after_a_prior_fault() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let mut p1 = peer(1);
        let mut p2 = peer(2);
        p1.faults = 0;
        p2.faults = 1;
        let peers = [p1, p2];
        // Grow both peers to window >= 4
        let mut next = 100;
        for p in [p1, p2] {
            for _ in 0..4 {
                next += 1;
                s.submit(storage(next), false);
            }
            clean_rounds(
                &mut s,
                now,
                &[p],
                (WINDOW_GROW_STREAK as usize) * 4,
                &mut next,
            );
            s.cancel();
        }
        for i in 1..=6u64 {
            s.submit(storage(i), false);
        }
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 6);
        let c1 = sent.iter().filter(|(p, _)| *p == id(1)).count();
        let c2 = sent.iter().filter(|(p, _)| *p == id(2)).count();
        assert_eq!(
            (c1, c2),
            (3, 3),
            "busy peers balance by in_flight before faults"
        );
    }

    #[test]
    fn a_storage_request_held_by_a_slow_peer_is_hedged_to_an_idle_faster_peer() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        // peer 2 holds the only request; peer 1 is idle and nothing is queued
        s.submit(storage(1), false);
        let sent = s.assign(now, &[peer(2)]);
        assert_eq!(sent[0].0, id(2));
        // before HEDGE_AFTER nothing is hedged
        assert!(s
            .hedge(now + HEDGE_AFTER - Duration::from_millis(1), &peers)
            .is_empty());
        assert_eq!(
            s.next_hedge(now),
            Some(now + HEDGE_AFTER),
            "the driver wakes when the request is old enough"
        );
        let t = now + HEDGE_AFTER;
        let hedged = s.hedge(t, &peers);
        assert_eq!(hedged.len(), 1);
        assert_eq!((hedged[0].0, hedged[0].1.id()), (id(1), 1));
        // hedged once only
        assert!(s.hedge(t + Duration::from_secs(1), &peers).is_empty());
        // the faster peer answers first: the request is done, the slow copy is dropped
        assert!(s.reply(
            id(1),
            t + Duration::from_millis(300),
            answer(1),
            1000,
            &peers
        ));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((1, true)));
        assert_eq!(s.in_flight(&id(2)), 0);
        // the slow peer's late answer matches nothing
        assert!(!s.reply(id(2), t + Duration::from_secs(4), answer(1), 1000, &peers));
        assert!(s.pop_done().is_none());
        assert!(s.is_idle());
    }

    #[test]
    fn a_hedge_copy_that_fails_leaves_the_original_request_out() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        s.submit(storage(1), false);
        s.assign(now, &[peer(2)]);
        let t = now + HEDGE_AFTER;
        assert_eq!(s.hedge(t, &peers).len(), 1);
        // the hedge copy times out; the original is still out and the request is not re-queued
        // the hedge copy's deadline (5 s) passes before the slow peer's (15 s)
        let late = t + Duration::from_secs(6);
        assert_eq!(s.expire(late), vec![id(1)]);
        assert!(s.pop_done().is_none());
        assert_eq!(s.in_flight(&id(2)), 1);
        assert!(s.assign(late, &peers).is_empty());
        // the original peer answers: done once
        assert!(s.reply(id(2), late, answer(1), 1000, &peers));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((1, true)));
        assert!(s.pop_done().is_none());
    }

    #[test]
    fn nothing_is_hedged_while_requests_are_queued_or_to_a_slower_peer() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        // the fast peer holds the request and the slow peer is idle: no hedge to a slower peer
        s.submit(storage(1), false);
        s.assign(now, &[peer(1)]);
        assert!(s.hedge(now + HEDGE_AFTER, &peers).is_empty());
        // queued work goes to the idle peer before any hedge
        let mut q = Sched::default();
        measured(&mut q);
        q.submit(storage(1), false);
        q.assign(now, &[peer(2)]);
        q.submit(storage(2), false);
        assert!(q.hedge(now + HEDGE_AFTER, &peers).is_empty());
        assert_eq!(q.next_hedge(now), None);
    }

    #[test]
    fn both_copies_of_a_hedged_request_expiring_together_are_retried_once() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        s.submit(storage(1), false);
        s.assign(now, &[peer(2)]);
        let t = now + HEDGE_AFTER;
        assert_eq!(s.hedge(t, &peers).len(), 1);
        // past both deadlines: both copies expire in one call
        let late = t + Duration::from_secs(60);
        let mut late_peers = s.expire(late);
        late_peers.sort();
        assert_eq!(late_peers, vec![id(1), id(2)]);
        assert_eq!(s.queue.len(), 1, "the request is queued once");
        let job = &s.queue[0];
        assert_eq!(job.req.id(), 1);
        for p in [id(1), id(2)] {
            assert!(job.timeouts.contains(&p), "timeout on {p} is recorded");
            assert!(job.avoid.contains(&p), "peer {p} is avoided");
        }
        assert_eq!(s.stats.timeouts, 2);
        assert!(s.pop_done().is_none());
        assert!(s.hedged.is_empty());
    }

    #[test]
    fn the_hedge_peer_that_answered_is_the_peer_of_the_request() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        s.submit(storage(1), false);
        s.assign(now, &[peer(2)]);
        assert_eq!(s.peer_of(1), Some(id(2)));
        let t = now + HEDGE_AFTER;
        assert_eq!(s.hedge(t, &peers).len(), 1);
        assert!(s.reply(
            id(1),
            t + Duration::from_millis(300),
            answer(1),
            1000,
            &peers
        ));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((1, true)));
        assert_eq!(s.peer_of(1), Some(id(1)));
    }

    #[test]
    fn fail_all_finishes_a_hedged_request_once() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        s.submit(storage(1), false);
        s.assign(now, &[peer(2)]);
        assert_eq!(s.hedge(now + HEDGE_AFTER, &peers).len(), 1);
        s.fail_all(PeerError::Disconnected);
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Disconnected))));
        assert!(s.pop_done().is_none());
        assert!(s.hedged.is_empty());
    }

    #[test]
    fn an_empty_answer_of_the_last_copy_clears_the_hedge_mark() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        s.submit(storage(1), false);
        s.assign(now, &[peer(2)]);
        let t = now + HEDGE_AFTER;
        assert_eq!(s.hedge(t, &peers).len(), 1);
        // the hedge copy times out, then the original peer answers empty: no copy is left
        let late = t + Duration::from_secs(6);
        assert_eq!(s.expire(late), vec![id(1)]);
        let empty = Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: 1,
            slots: vec![],
            proof: vec![],
        });
        assert!(s.reply(id(2), late, empty, 10, &peers));
        assert!(!s.hedged.contains(&1));
    }

    fn storage_empty(n: u64) -> Snap {
        Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: n,
            slots: vec![],
            proof: vec![],
        })
    }

    /// Both peers answer one storage request each at ROOT, so both are proven for it, and peer 1
    /// then answers clean requests until its window is above one.
    fn proven_pair_with_grown_window(s: &mut Sched, now: Instant, peers: &[Cand]) {
        s.submit(storage(1), false);
        s.submit(storage(2), false);
        let sent = s.assign(now, peers);
        assert_eq!(sent.len(), 2);
        for (p, req) in sent {
            assert!(s.reply(p, now, storage_answer(req.id()), 1000, peers));
        }
        while s.pop_done().is_some() {}
        assert!(s.proven.contains(&(id(1), ROOT)) && s.proven.contains(&(id(2), ROOT)));
        let mut next = 100;
        for _ in 0..4 * WINDOW_GROW_STREAK as usize {
            if s.peer_window_of(&id(1)) > 1 {
                break;
            }
            clean_rounds(s, now, &[peer(1)], 1, &mut next);
        }
        s.cancel();
        assert!(s.peer_window_of(&id(1)) > 1);
    }

    #[test]
    fn a_proven_peer_that_answers_a_hedge_copy_empty_is_backed_off_and_its_window_halved() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        proven_pair_with_grown_window(&mut s, now, &peers);
        let grown = s.peer_window_of(&id(1));
        // peer 2 holds the request; the idle, faster peer 1 takes the hedge copy
        s.submit(storage(3), false);
        assert_eq!(s.assign(now, &[peer(2)])[0].0, id(2));
        let t = now + HEDGE_AFTER;
        let hedged = s.hedge(t, &peers);
        assert_eq!((hedged.len(), hedged[0].0), (1, id(1)));
        s.good_streak.insert(id(1), 2);
        // peer 1 answers the hedge copy empty while peer 2 still holds the original
        assert!(s.reply(id(1), t, storage_empty(3), 10, &peers));
        assert!(s.pop_done().is_none());
        assert_eq!(s.in_flight(&id(2)), 1);
        assert_eq!(s.in_flight(&id(1)), 0);
        // the refusal is recorded: backoff, streak reset, window halved, peer still proven
        assert_eq!(s.stats.refused, 1);
        assert_eq!(
            s.refused.get(&id(1)).map(|r| (r.0, r.1)),
            Some((1, t + REFUSAL_WAIT))
        );
        assert!(!s.good_streak.contains_key(&id(1)));
        assert_eq!(s.peer_window_of(&id(1)), (grown / 2).max(1));
        assert!(s.proven.contains(&(id(1), ROOT)));
        assert!(!s.no_data.contains(&(id(1), ROOT)));
        // new work is not handed to peer 1 before its wait ends
        s.submit(storage(4), false);
        assert!(s.assign(t, &peers).iter().all(|(p, _)| *p != id(1)));
        assert_eq!(s.next_wake(t), Some(t + REFUSAL_WAIT));
        // the original copy still finishes the request
        assert!(s.reply(id(2), t, storage_answer(3), 1000, &peers));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((3, true)));
        // once the wait ends, peer 1 is asked again
        let later = t + REFUSAL_WAIT;
        assert!(s.assign(later, &peers).iter().any(|(p, _)| *p == id(1)));
    }

    #[test]
    fn a_proven_peer_that_answers_hedge_copies_empty_past_the_bound_loses_the_root() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        proven_pair_with_grown_window(&mut s, now, &peers);
        let mut t = now;
        for k in 0..=MAX_REFUSALS {
            let req = 10 + u64::from(k);
            s.cancel();
            s.submit(storage(req), false);
            assert_eq!(s.assign(t, &[peer(2)])[0].0, id(2));
            t += HEDGE_AFTER;
            let hedged = s.hedge(t, &peers);
            assert_eq!((hedged.len(), hedged[0].0), (1, id(1)), "round {k}");
            assert!(s.reply(id(1), t, storage_empty(req), 10, &peers));
            // the original copy finishes the request with data
            assert!(s.reply(id(2), t, storage_answer(req), 1000, &peers));
            while s.pop_done().is_some() {}
            t += REFUSAL_MAX_WAIT;
        }
        assert_eq!(s.stats.refused, u64::from(MAX_REFUSALS));
        assert!(!s.proven.contains(&(id(1), ROOT)));
        assert!(s.no_data.contains(&(id(1), ROOT)));
    }

    #[test]
    fn a_peer_not_proven_that_answers_a_hedge_copy_empty_is_marked_without_the_root() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        measured(&mut s);
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[peer(2)])[0].0, id(2));
        let t = now + HEDGE_AFTER;
        assert_eq!(s.hedge(t, &peers)[0].0, id(1));
        assert!(s.reply(id(1), t, storage_empty(1), 10, &peers));
        assert!(s.no_data.contains(&(id(1), ROOT)));
        assert_eq!(s.stats.refused, 0);
        assert!(!s.refused.contains_key(&id(1)));
        assert_eq!(s.in_flight(&id(2)), 1);
    }

    /// Past the deadline, a proven legacy peer that answers a hedge copy empty has dropped the
    /// root: it is marked as having no data for it, not backed off as busy.
    #[test]
    fn a_proven_legacy_peer_past_the_deadline_that_answers_a_hedge_copy_empty_loses_the_root() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = mixed();
        measured(&mut s);
        proven_pair_with_grown_window(&mut s, now, &[peer(1), peer(2)]);
        s.set_xpre_only(Some(ROOT));
        // peer 2 holds the request; the idle, faster legacy peer 1 takes the hedge copy
        // the xpre peer is busy, so legacy peer 2 holds the request (with no xpre peer in the
        // list the request would be unavailable past the deadline)
        s.submit(range(5), false);
        assert_eq!(s.assign(now, &[xpre(3)])[0].0, id(3));
        s.submit(storage(3), false);
        assert_eq!(s.assign(now, &[peer(2), xpre(3)])[0].0, id(2));
        let t = now + HEDGE_AFTER;
        let hedged = s.hedge(t, &peers);
        assert!(
            hedged.iter().any(|(p, m)| *p == id(1) && m.id() == 3),
            "legacy peer 1 takes the hedge copy of storage(3): {hedged:?}"
        );
        assert!(s.reply(id(1), t, storage_empty(3), 10, &peers));
        assert_eq!(s.stats.refused, 0, "not a busy refusal");
        assert_eq!(s.stats.no_data, 1);
        assert!(!s.refused.contains_key(&id(1)));
        assert!(s.no_data.contains(&(id(1), ROOT)));
        assert!(s.pop_done().is_none());
        assert_eq!(s.in_flight(&id(2)), 1);
        // the original copy still finishes the request
        assert!(s.reply(id(2), t, storage_answer(3), 1000, &peers));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((3, true)));
    }

    fn xpre(n: u8) -> Cand {
        Cand {
            xpre: true,
            ..peer(n)
        }
    }

    fn codes(n: u64) -> Snap {
        Snap::GetByteCodes(GetByteCodes {
            id: n,
            hashes: vec![B256::repeat_byte(1)],
            bytes: 512 * 1024,
        })
    }

    fn storage_answer(n: u64) -> Snap {
        Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: n,
            slots: vec![vec![xone_snap::codec::StorageData {
                hash: B256::ZERO,
                body: vec![1].into(),
            }]],
            proof: vec![],
        })
    }

    /// Two legacy peers (1, 2) and one xpre peer (3).
    fn mixed() -> [Cand; 3] {
        [peer(1), peer(2), xpre(3)]
    }

    #[test]
    fn a_rooted_request_queued_before_the_deadline_still_goes_to_a_legacy_peer_after_it() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        let peers = mixed();
        // legacy peer 1 is busy with request 1; request 2 waits in the queue
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[peer(1)]).len(), 1);
        s.submit(storage(2), false);
        // the deadline passes and no new request is submitted: the poll assigns the queue
        s.set_xpre_only(Some(ROOT));
        assert!(s.reply(id(1), now, answer(1), 1000, &peers));
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].0, sent[0].1.id()),
            (id(1), 2),
            "a legacy peer that has not dropped the root still takes it"
        );
        // a bytecode request names no root and is not restricted
        let mut b = Sched::with_per_peer(1);
        b.submit(codes(5), false);
        b.set_xpre_only(Some(ROOT));
        let sent = b.assign(now, &[peer(1)]);
        assert_eq!(
            sent.len(),
            1,
            "a bytecode request still goes to a legacy peer"
        );
    }

    #[test]
    fn rooted_requests_submitted_after_the_deadline_spread_over_legacy_and_xpre_peers() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.set_xpre_only(Some(ROOT));
        s.submit(storage(1), false);
        s.submit(range(2), false);
        s.submit(storage(3), false);
        let sent = s.assign(now, &mixed());
        let mut to: Vec<PeerId> = sent.iter().map(|(p, _)| *p).collect();
        to.sort();
        assert_eq!(to, vec![id(1), id(2), id(3)], "every snap peer takes one");
    }

    /// The busy xpre peer refuses (an empty answer after it served the root): the refusal is
    /// waited out on that peer, and the request goes to an idle legacy peer meanwhile.
    #[test]
    fn a_request_refused_by_a_busy_xpre_peer_after_the_deadline_goes_to_an_idle_legacy_peer() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        let peers = mixed();
        s.set_xpre_only(Some(ROOT));
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[xpre(3)])[0].0, id(3));
        assert!(s.reply(id(3), now, storage_answer(1), 1000, &peers));
        assert_eq!(s.pop_done().map(|(i, _)| i), Some(1));
        s.submit(storage(2), false);
        assert_eq!(s.assign(now, &[xpre(3)])[0].0, id(3));
        let empty = Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: 2,
            slots: vec![],
            proof: vec![],
        });
        assert!(s.reply(id(3), now, empty, 10, &peers));
        assert_eq!(s.stats.refused, 1);
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].0,
            id(1),
            "the idle legacy peer takes the refused request"
        );
    }

    /// Past the deadline, a legacy peer that served the root and then answers empty has dropped
    /// it: it is not asked for the root again, and the request is not waited out as a refusal.
    #[test]
    fn a_legacy_peer_that_answers_empty_after_the_deadline_is_not_asked_for_that_root_again() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        let peers = mixed();
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[peer(1)])[0].0, id(1));
        assert!(s.reply(id(1), now, storage_answer(1), 1000, &peers));
        assert_eq!(s.pop_done().map(|(i, _)| i), Some(1));
        s.set_xpre_only(Some(ROOT));
        s.submit(storage(2), false);
        // only legacy peer 1 is offered the request; the xpre peer is connected but busy
        assert_eq!(s.assign(now, &[peer(1), xpre(3)])[0].0, id(1));
        let empty = Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: 2,
            slots: vec![],
            proof: vec![],
        });
        assert!(s.reply(id(1), now, empty.clone(), 10, &peers));
        assert_eq!(s.stats.refused, 0, "not a busy refusal");
        assert_eq!(s.stats.no_data, 1);
        assert!(s.pop_done().is_none(), "another peer can serve it");
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 1);
        assert_ne!(
            sent[0].0,
            id(1),
            "the legacy peer that dropped the root is skipped"
        );
        // before the deadline the same empty answer is a busy refusal, waited out
        let (mut b, now) = (Sched::with_per_peer(1), Instant::now());
        b.submit(storage(1), false);
        assert_eq!(b.assign(now, &[peer(1)])[0].0, id(1));
        assert!(b.reply(id(1), now, storage_answer(1), 1000, &peers));
        b.submit(storage(2), false);
        assert_eq!(b.assign(now, &[peer(1)])[0].0, id(1));
        assert!(b.reply(id(1), now, empty.clone(), 10, &peers));
        assert_eq!(b.stats.refused, 1);
    }

    #[test]
    fn a_rooted_request_in_flight_at_the_deadline_is_retried_to_any_snap_peer() {
        let peers = mixed();
        // timeout on legacy peer 1
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[peer(1)])[0].0, id(1));
        s.set_xpre_only(Some(ROOT));
        let late = now + Duration::from_secs(60);
        assert_eq!(s.expire(late), vec![id(1)]);
        let sent = s.assign(late + BENCH, &peers);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].0,
            id(2),
            "timeout: retried to the other legacy peer"
        );

        // legacy peer 1 leaves with the request
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[peer(1)])[0].0, id(1));
        s.set_xpre_only(Some(ROOT));
        s.lost(&id(1));
        let sent = s.assign(now, &[peer(2), xpre(3)]);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].0,
            id(2),
            "disconnect: retried to the other legacy peer"
        );

        // legacy peer 1 answers empty
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[peer(1)])[0].0, id(1));
        s.set_xpre_only(Some(ROOT));
        let empty = Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: 1,
            slots: vec![],
            proof: vec![],
        });
        assert!(s.reply(id(1), now, empty, 10, &peers));
        assert!(s.pop_done().is_none(), "another peer can serve it");
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].0,
            id(2),
            "empty answer: retried to the other legacy peer"
        );
    }

    #[test]
    fn a_storage_request_in_flight_on_a_legacy_peer_is_hedged_to_an_idle_legacy_peer() {
        let (mut s, now) = (Sched::default(), Instant::now());
        measured(&mut s);
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &[peer(2)])[0].0, id(2));
        // the xpre peer is as fast as peer 1
        s.rates
            .update(id(3), Duration::from_millis(200), 512 * 1024);
        s.set_xpre_only(Some(ROOT));
        let t = now + HEDGE_AFTER;
        // legacy peer 1 is idle and faster: past the deadline it still takes the hedge copy
        let hedged = s.hedge(t, &[peer(1), peer(2)]);
        assert_eq!(hedged.len(), 1, "the idle legacy peer takes the hedge copy");
        assert!(hedged.iter().all(|(p, _)| *p == id(1)));
    }

    #[test]
    fn the_restriction_ends_when_the_root_changes() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.set_xpre_only(Some(B256::repeat_byte(8)));
        s.submit(storage(1), false);
        let sent = s.assign(now, &[peer(1)]);
        assert_eq!(sent.len(), 1, "another root is not restricted");
        s.set_xpre_only(None);
        assert_eq!(s.usable(&mixed(), Some(ROOT)), 3);
        s.set_xpre_only(Some(ROOT));
        assert_eq!(s.usable(&mixed(), Some(ROOT)), 3);
    }

    #[test]
    fn a_request_past_the_deadline_is_unavailable_once_the_last_xpre_peer_left_even_if_queued_behind_busy_peers(
    ) {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.set_xpre_only(Some(ROOT));
        s.submit(storage(1), false);
        assert!(s.assign(now, &[peer(1), peer(2)]).is_empty());
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Unavailable))));
    }

    #[test]
    fn a_restricted_request_is_unavailable_once_the_last_xpre_peer_left() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.submit(storage(1), false);
        s.submit(storage(2), false);
        s.set_xpre_only(Some(ROOT));
        assert!(s.assign(now, &[peer(1), peer(2)]).is_empty());
        let mut done = vec![s.pop_done(), s.pop_done()];
        done.sort_by_key(|d| d.as_ref().map(|(i, _)| *i));
        assert_eq!(
            done,
            vec![
                Some((1, Err(PeerError::Unavailable))),
                Some((2, Err(PeerError::Unavailable)))
            ]
        );
        assert!(s.pop_done().is_none());
    }

    #[test]
    fn an_empty_answer_is_measured_without_scaling_by_the_requests_in_flight() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        s.window.insert(id(1), 2);
        s.submit(storage(1), false);
        s.submit(storage(2), false);
        assert_eq!(s.assign(now, &one).len(), 2);
        let bytes = 64 * 1024;
        let empty = Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: 1,
            slots: vec![],
            proof: vec![],
        });
        assert!(s.reply(id(1), now + Duration::from_secs(3), empty, bytes, &one));
        let mut plain = Rates::<PeerId>::default();
        plain.update(id(1), Duration::from_secs(3), bytes as u64);
        let mut scaled = Rates::<PeerId>::default();
        scaled.update_shared(id(1), Duration::from_secs(3), bytes as u64, 2);
        assert_ne!(plain.size(&id(1)), scaled.size(&id(1)));
        assert_eq!(s.rates.size(&id(1)), plain.size(&id(1)));
    }

    #[test]
    fn a_reply_is_measured_with_the_requests_in_flight_before_it_is_removed() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        s.window.insert(id(1), 2);
        s.submit(storage(1), false);
        s.submit(storage(2), false);
        assert_eq!(s.assign(now, &one).len(), 2);
        assert_eq!(s.in_flight(&id(1)), 2);
        let t = now + Duration::from_secs(3);
        let bytes = 64 * 1024;
        assert!(s.reply(id(1), t, storage_answer(1), bytes, &one));
        assert_eq!(s.in_flight(&id(1)), 1);
        // the same answer measured directly with 2 in flight, and with 1
        let mut two = Rates::<PeerId>::default();
        two.update_shared(id(1), Duration::from_secs(3), bytes as u64, 2);
        let mut single = Rates::<PeerId>::default();
        single.update(id(1), Duration::from_secs(3), bytes as u64);
        assert_ne!(two.size(&id(1)), single.size(&id(1)));
        assert_eq!(s.rates.size(&id(1)), two.size(&id(1)));
        // the last answer on the peer had 1 in flight: the plain measurement
        assert!(s.reply(id(1), t, storage_answer(2), bytes, &one));
        let mut last = two.clone();
        last.update(id(1), Duration::from_secs(3), bytes as u64);
        assert_eq!(s.rates.size(&id(1)), last.size(&id(1)));
    }

    fn storage_slots(n: u64, slots: usize, body: usize) -> Snap {
        Snap::StorageRanges(xone_snap::codec::StorageRanges {
            id: n,
            slots: vec![vec![
                xone_snap::codec::StorageData {
                    hash: B256::ZERO,
                    body: vec![7u8; body].into(),
                };
                slots
            ]],
            proof: vec![],
        })
    }

    #[test]
    fn storage_answers_are_counted_by_why_they_ended() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        // the request asks 512 KiB; a small answer ends by its accounts
        s.submit(storage(1), false);
        let sent = s.assign(now, &peers);
        assert_eq!(sent[0].1.bytes(), Some(512 * 1024));
        assert!(s.reply(id(1), now, storage_slots(1, 4, 32), 300, &peers));
        // an answer whose slots reach the budget it was sent with
        s.submit(storage(2), false);
        s.assign(now, &peers);
        assert!(s.reply(id(1), now, storage_slots(2, 40_000, 32), 2_600_000, &peers));
        // an empty answer
        s.submit(storage(3), false);
        s.assign(now, &peers);
        assert!(s.reply(id(1), now, storage_empty(3), 10, &peers));
        let st = s.stats;
        assert_eq!(st.storage_end_accounts, 1);
        assert_eq!(st.storage_end_budget, 1);
        assert_eq!(st.storage_end_empty, 1);
        assert_eq!(st.storage_answers, 2);
        assert_eq!(st.storage_bytes, 300 + 2_600_000);
        assert_eq!(st.storage_budget, 2 * 512 * 1024);
        assert_eq!(s.storage_peers(), 1);
    }

    #[test]
    fn the_budget_counted_is_the_one_sent_after_the_cap_for_the_peer() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        // a slow peer: 10 KB/s, so its requests are sized at the minimum, 64 KiB
        for _ in 0..30 {
            s.rates.update(id(1), Duration::from_secs(1), 10 * 1024);
        }
        s.submit(storage(1), false);
        let sent = s.assign(now, &peers);
        assert_eq!(sent[0].1.bytes(), Some(64 * 1024));
        // 1100 slots of 64 bytes = 70,400 bytes: at the 64 KiB sent
        assert!(s.reply(id(1), now, storage_slots(1, 1100, 32), 71_000, &peers));
        assert_eq!(s.stats.storage_end_budget, 1);
        assert_eq!(s.stats.storage_budget, 64 * 1024);
    }

    #[test]
    fn a_slow_peer_is_sized_down_and_a_fast_peer_keeps_the_requested_budget() {
        let (mut s, now) = (Sched::default(), Instant::now());
        for _ in 0..30 {
            s.rates
                .update(id(1), Duration::from_millis(200), 512 * 1024);
            s.rates.update(id(2), Duration::from_secs(1), 10 * 1024);
        }
        s.submit(storage(1), false);
        let sent = s.assign(now, &[peer(2)]);
        assert_eq!(sent[0].1.bytes(), Some(64 * 1024));
        s.submit(storage(2), false);
        let sent = s.assign(now, &[peer(1)]);
        assert_eq!(sent[0].1.bytes(), Some(512 * 1024));
    }

    #[test]
    fn every_idle_peer_gets_a_request_before_one_peer_gets_another() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let mut faulty = peer(2);
        faulty.faults = 3;
        let peers = [peer(1), faulty];
        // peer 1 answers clean requests until its window is above one
        let mut next = 1;
        for _ in 0..4 * WINDOW_GROW_STREAK as usize {
            if s.peer_window_of(&id(1)) > 1 {
                break;
            }
            s.submit(storage(next), false);
            next += 1;
            let sent = s.assign(now, &[peer(1)]);
            assert_eq!(sent.len(), 1);
            assert!(s.reply(id(1), now, storage_answer(sent[0].1.id()), 1000, &peers));
            while s.pop_done().is_some() {}
        }
        assert!(s.peer_window_of(&id(1)) > 1);
        s.submit(storage(next), false);
        s.submit(storage(next + 1), false);
        let sent = s.assign(now, &peers);
        let mut to: Vec<PeerId> = sent.iter().map(|(p, _)| *p).collect();
        to.sort();
        assert_eq!(
            to,
            vec![id(1), id(2)],
            "the idle peer with faults gets work first"
        );
    }

    #[test]
    fn a_refused_storage_request_goes_to_another_idle_peer_at_once() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        proven_pair_with_grown_window(&mut s, now, &peers);
        s.submit(storage(50), false);
        let sent = s.assign(now, &[peer(1)]);
        assert_eq!(sent[0].0, id(1));
        // peer 1 served the root before: its empty answer is a busy refusal
        assert!(s.reply(id(1), now, storage_empty(50), 10, &peers));
        assert!(s.pop_done().is_none());
        let again = s.assign(now, &peers);
        assert_eq!(again.len(), 1);
        assert_eq!((again[0].0, again[0].1.id()), (id(2), 50));
    }

    fn nodes(n: u64) -> Snap {
        Snap::GetTrieNodes(GetTrieNodes {
            id: n,
            root: ROOT,
            paths: vec![vec![alloy_primitives::Bytes::from(vec![n as u8])]],
            bytes: 512 * 1024,
        })
    }

    /// Heal node batches split over the pipeline go to different idle snap/1 peers, one each,
    /// so every usable peer heals at once.
    #[test]
    fn heal_node_batches_go_to_different_idle_snap1_peers() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        let peers = [peer(1), peer(2), peer(3)];
        for n in 1..=3 {
            s.submit(nodes(n), false);
        }
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 3);
        let mut to: Vec<PeerId> = sent.iter().map(|(p, _)| *p).collect();
        to.sort();
        to.dedup();
        assert_eq!(to.len(), 3, "each batch went to its own peer: {sent:?}");
    }

    /// A heal node batch whose peer times out, and one a peer answers empty, go to another
    /// snap/1 peer instead of ending the heal.
    #[test]
    fn a_heal_node_batch_that_times_out_or_comes_back_empty_goes_to_another_peer() {
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        let peers = [peer(1), peer(2), peer(3)];
        s.submit(nodes(1), false);
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 1);
        let first = sent[0].0;
        let late = now + Duration::from_secs(600);
        assert_eq!(s.expire(late), vec![first]);
        let again = s.assign(late, &peers);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].1.id(), 1);
        assert_ne!(
            again[0].0, first,
            "the retry avoids the peer that timed out"
        );
        assert!(s.pop_done().is_none(), "a timeout does not end the request");

        // an empty answer: another peer is asked
        let (mut s, now) = (Sched::with_per_peer(1), Instant::now());
        s.submit(nodes(2), false);
        let sent = s.assign(now, &peers);
        let bare = sent[0].0;
        let empty = Snap::TrieNodes(TrieNodes {
            id: 2,
            nodes: Vec::new(),
        });
        assert!(s.reply(bare, now, empty, 10, &peers));
        assert!(s.pop_done().is_none(), "the empty answer is not surfaced");
        let again = s.assign(now, &peers);
        assert_eq!(again.len(), 1);
        assert_ne!(again[0].0, bare);
    }

    #[test]
    fn speed_and_latency_tiers_cap_slow_peers_and_raise_fast_peers_while_keeping_refusal_clamp() {
        let mut s = Sched::default();
        let t0 = Instant::now();
        let fast = id(1);
        let slow = id(2);
        let peers = [peer(1), peer(2)];
        assert_eq!(s.peer_window_of(&fast), START_PER_PEER);
        assert_eq!(s.peer_window_of(&slow), START_PER_PEER);

        let mut next = 1u64;
        for _ in 0..(WINDOW_GROW_STREAK as usize) * 8 {
            next += 1;
            s.submit(storage(next), false);
            let sent = s.assign(t0, &[peer(2)]);
            for (p, req) in sent {
                assert!(s.reply(
                    p,
                    t0 + Duration::from_secs(2),
                    answer(req.id()),
                    100 * 1024,
                    &[peer(2)]
                ));
                while s.pop_done().is_some() {}
            }
        }
        assert_eq!(s.peer_max_window_of(&slow), SLOW_PER_PEER);
        assert!(s.peer_window_of(&slow) <= SLOW_PER_PEER);

        for _ in 0..(WINDOW_GROW_STREAK as usize) * (FAST_PER_PEER + 2) {
            next += 1;
            s.submit(storage(next), false);
            let sent = s.assign(t0, &[peer(1)]);
            for (p, req) in sent {
                assert!(s.reply(
                    p,
                    t0 + Duration::from_millis(100),
                    answer(req.id()),
                    1536 * 1024,
                    &[peer(1)]
                ));
                while s.pop_done().is_some() {}
            }
        }
        assert_eq!(s.peer_max_window_of(&fast), FAST_PER_PEER);
        assert_eq!(s.peer_window_of(&fast), FAST_PER_PEER);
        assert_eq!(
            s.peer_supply_stats().get(&fast).map(|st| st.peak_window),
            Some(FAST_PER_PEER)
        );

        for _ in 0..20 {
            next += 1;
            s.submit(storage(next), false);
        }
        let dispatched = s.assign(t0, &peers);
        let fast_sent = dispatched.iter().filter(|(p, _)| *p == fast).count();
        let slow_sent = dispatched.iter().filter(|(p, _)| *p == slow).count();
        assert_eq!(fast_sent, FAST_PER_PEER);
        assert_eq!(slow_sent, SLOW_PER_PEER);

        let ref_id = dispatched.iter().find(|(p, _)| *p == fast).unwrap().1.id();
        assert!(s.reply(
            fast,
            t0 + Duration::from_millis(100),
            empty(ref_id),
            0,
            &peers
        ));
        assert!(s.peer_max_window_of(&fast) <= FAST_PER_PEER / 2);
    }

    #[test]
    fn storage_window_reports_waiting_for_answer_with_per_peer_flight_answers_and_refusals() {
        let mut s = Sched::default();
        let p1 = id(1);
        let p2 = id(2);
        let peers = vec![peer(1), peer(2)];
        let t0 = Instant::now();

        let mut tracker = StorageWindowTracker::new(t0);
        let w0 = xone_sync::mdbx::snapstate::WriterIdleCounters::default();
        assert!(tracker.poll_storage(&s, &[p1, p2], w0, t0).is_none());

        for id in 1..=6 {
            s.submit(storage(id), false);
        }
        let dispatched = s.assign(t0, &peers);
        let p1_req = dispatched.iter().find(|(p, _)| *p == p1).unwrap().1.id();
        let p2_req = dispatched.iter().find(|(p, _)| *p == p2).unwrap().1.id();

        assert!(s.reply(
            p1,
            t0 + Duration::from_millis(50),
            answer(p1_req),
            4096,
            &peers
        ));
        assert!(s.reply(
            p2,
            t0 + Duration::from_millis(60),
            answer(p2_req),
            4096,
            &peers
        ));
        let more = s.assign(t0 + Duration::from_millis(70), &peers);
        let p2_req2 = more.iter().find(|(p, _)| *p == p2).unwrap().1.id();
        assert!(s.reply(
            p2,
            t0 + Duration::from_millis(80),
            empty(p2_req2),
            0,
            &peers
        ));

        let w1 = xone_sync::mdbx::snapstate::WriterIdleCounters {
            wait_answer_ns: 28_000_000_000,
            commit_ns: 2_000_000_000,
            budget_wait_ns: 0,
            in_commit: false,
        };
        let line = tracker
            .poll_storage(&s, &[p1, p2], w1, t0 + STORAGE_WINDOW_LOG)
            .expect("30s window should emit");
        assert!(line.contains("reason=waiting_for_answer"), "line: {line}");
        assert!(line.contains("answers=2"), "line: {line}");
        assert!(line.contains("refusals=1"), "line: {line}");
        assert!(
            line.contains(&format!(
                "in_flight={}",
                s.in_flight(&p1) + s.in_flight(&p2)
            )),
            "line: {line}"
        );
        let p1_hex = format!("{p1:x}");
        let p2_hex = format!("{p2:x}");
        assert!(
            line.contains(&format!(
                "{}:flight={}/ans=1/ref=0/bytes=4096",
                &p1_hex[..8],
                s.in_flight(&p1)
            )),
            "line: {line}"
        );
        assert!(
            line.contains(&format!(
                "{}:flight={}/ans=1/ref=1/bytes=4096",
                &p2_hex[..8],
                s.in_flight(&p2)
            )),
            "line: {line}"
        );
        assert!(line.contains("snap_peers=2"), "line: {line}");

        let w2 = xone_sync::mdbx::snapstate::WriterIdleCounters {
            wait_answer_ns: 58_000_000_000,
            commit_ns: 2_000_000_000,
            budget_wait_ns: 0,
            in_commit: false,
        };
        let line2 = tracker
            .poll_storage(&s, &[p1, p2], w2, t0 + STORAGE_WINDOW_LOG * 2)
            .expect("second 30s window should emit");
        assert!(line2.contains("answers=0 refusals=0"), "line2: {line2}");
    }

    #[test]
    fn storage_window_reports_waiting_for_commit_and_active_writing() {
        assert_eq!(
            classify_storage_idle_reason(20_000_000_000, 10_000_000_000, 500_000_000, false),
            StorageIdleReason::WaitingForCommit
        );
        assert_eq!(
            classify_storage_idle_reason(5_000_000_000, 25_000_000_000, 0, true),
            StorageIdleReason::WaitingForCommit
        );
        assert_eq!(
            classify_storage_idle_reason(5_000_000_000, 25_000_000_000, 0, false),
            StorageIdleReason::ActiveWriting
        );
        assert_eq!(
            classify_storage_idle_reason(25_000_000_000, 5_000_000_000, 0, false),
            StorageIdleReason::WaitingForAnswer
        );
    }

    #[test]
    fn storage_window_enforces_30s_cadence_and_phase_reset() {
        let s = Sched::default();
        let p1 = id(1);
        let t0 = Instant::now();
        let mut tracker = StorageWindowTracker::new(t0);
        let w0 = xone_sync::mdbx::snapstate::WriterIdleCounters::default();

        assert!(tracker.poll_storage(&s, &[p1], w0, t0).is_none());
        assert!(tracker
            .poll_storage(&s, &[p1], w0, t0 + Duration::from_secs(29))
            .is_none());
        tracker.leave_storage(&s, w0, t0 + Duration::from_secs(29));
        assert!(tracker
            .poll_storage(&s, &[p1], w0, t0 + Duration::from_secs(30))
            .is_none());
        assert!(tracker
            .poll_storage(&s, &[p1], w0, t0 + Duration::from_secs(60))
            .is_some());
    }
}
