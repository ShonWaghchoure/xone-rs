//! snap/1 serving pieces the node and the tests share: the response limits and admission bounds
//! of ADR-007 Q15 (32 sessions, 8 per peer, 64 MiB/s; a rejected request is answered empty and
//! scored `RateExceeded`, a peer that keeps going is disconnected), the bytecode answer over any
//! code source, the empty answer, and the streamed state root.
//!
//! The node serves from its retained state window (`xone-node` `services/snap.rs` over
//! `xone_sync::mdbx::snapserve`). The in-memory [`Server`] over a [`Snapshot`] is test-only
//! (feature `testkit`).

use alloy_primitives::{keccak256, Bytes, B256, B512, KECCAK256_EMPTY, U256};
use alloy_trie::{HashBuilder, Nibbles};
use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};
use xone_state::Account;

use crate::codec::{
    AccessLists, AccountRange, ByteCodes, GetByteCodes, Message, StorageRanges, TrieNodes,
    MAX_LOOKUPS, SOFT_RESPONSE_LIMIT,
};

#[cfg(feature = "testkit")]
mod memory;
#[cfg(feature = "testkit")]
pub use memory::{BadRequest, Server, Snapshot};

/// geth `stateLookupSlack` (`handler.go:41`): a storage response may exceed `bytes` by 10 % so
/// that a contract is not split for a few bytes. Integer form of `uint64(float64(b) * 1.1)`.
pub fn hard_limit(bytes: u64) -> u64 {
    bytes.saturating_add(bytes / 10)
}

/// `ProofSet`: a node appears once, in the order it was first added.
pub fn dedup(nodes: Vec<Bytes>) -> Vec<Bytes> {
    let mut seen = std::collections::HashSet::new();
    nodes
        .into_iter()
        .filter(|n| seen.insert(n.clone()))
        .collect()
}

/// A request bound: empty is `default`, 32 bytes is the key, any other length is malformed.
pub fn bound(b: &Bytes, default: B256) -> Option<B256> {
    match b.len() {
        0 => Some(default),
        32 => Some(B256::from_slice(b)),
        _ => None,
    }
}

/// `ServiceGetByteCodesQuery` over any content-addressed code source: a bytecode request names no
/// root, so it needs no state snapshot. At most `MAX_LOOKUPS` hashes, the response stops
/// once it passes the byte budget, an unknown hash is skipped, the empty-code hash answers empty
/// code, and a code whose hash does not match its key is never sent.
pub fn byte_codes_from(req: &GetByteCodes, code: impl Fn(&B256) -> Option<Bytes>) -> ByteCodes {
    let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
    let (mut codes, mut size) = (Vec::new(), 0u64);
    for h in req.hashes.iter().take(MAX_LOOKUPS) {
        if *h == KECCAK256_EMPTY {
            codes.push(Bytes::new());
        } else if let Some(c) = code(h).filter(|c| !c.is_empty() && keccak256(c) == *h) {
            codes.push(c.clone());
            size = size.saturating_add(u64::try_from(c.len()).unwrap_or(u64::MAX));
        }
        if size > budget {
            break;
        }
    }
    ByteCodes { id: req.id, codes }
}

/// ADR-007 Q15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub sessions: usize,
    pub per_peer: usize,
    pub bytes_per_sec: u64,
    /// Consecutive rejected requests after which the peer is disconnected.
    pub strikes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: 32,
            per_peer: 8,
            bytes_per_sec: 64 * 1024 * 1024,
            strikes: 3,
        }
    }
}

impl Limits {
    /// Dedicated bounds for `xpre/3` state chunks: narrower concurrency than snap/1 so chunk
    /// builds cannot monopolize the serving task, in an isolated rate bucket that cannot starve
    /// or disconnect snap/1 peers.
    pub fn chunks() -> Self {
        Self {
            sessions: 16,
            per_peer: 4,
            bytes_per_sec: Self::default().bytes_per_sec,
            strikes: Self::default().strikes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Sessions,
    PerPeer,
    Rate,
}

impl Reject {
    /// Stable reason name for logs and counters.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sessions => "sessions",
            Self::PerPeer => "per_peer",
            Self::Rate => "rate",
        }
    }
}

/// Snap and xpre/3 serving counters: refusals by reason, and strike disconnects.
#[derive(Debug, Default)]
pub struct ServeStats {
    pub snap_refused_rate: AtomicU64,
    pub snap_refused_sessions: AtomicU64,
    pub snap_refused_per_peer: AtomicU64,
    pub snap_refused_budget: AtomicU64,
    pub snap_disconnects: AtomicU64,
    pub chunk_refused_rate: AtomicU64,
    pub chunk_refused_sessions: AtomicU64,
    pub chunk_refused_per_peer: AtomicU64,
    pub chunk_refused_budget: AtomicU64,
    pub snap_slow: AtomicU64,
    pub chunk_slow: AtomicU64,
}

impl ServeStats {
    pub fn refuse_snap(&self, why: Reject) {
        match why {
            Reject::Rate => self.snap_refused_rate.fetch_add(1, Relaxed),
            Reject::Sessions => self.snap_refused_sessions.fetch_add(1, Relaxed),
            Reject::PerPeer => self.snap_refused_per_peer.fetch_add(1, Relaxed),
        };
    }

    pub fn refuse_chunk(&self, why: Reject) {
        match why {
            Reject::Rate => self.chunk_refused_rate.fetch_add(1, Relaxed),
            Reject::Sessions => self.chunk_refused_sessions.fetch_add(1, Relaxed),
            Reject::PerPeer => self.chunk_refused_per_peer.fetch_add(1, Relaxed),
        };
    }
}

/// Process-wide snap serving counters, exported by the node's metrics endpoint.
pub static SERVE: ServeStats = ServeStats {
    snap_refused_rate: AtomicU64::new(0),
    snap_refused_sessions: AtomicU64::new(0),
    snap_refused_per_peer: AtomicU64::new(0),
    snap_refused_budget: AtomicU64::new(0),
    snap_disconnects: AtomicU64::new(0),
    chunk_refused_rate: AtomicU64::new(0),
    chunk_refused_sessions: AtomicU64::new(0),
    chunk_refused_per_peer: AtomicU64::new(0),
    chunk_refused_budget: AtomicU64::new(0),
    snap_slow: AtomicU64::new(0),
    chunk_slow: AtomicU64::new(0),
};

/// What the caller does with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled {
    Reply(Message),
    /// Over a Q15 bound: send `reply` (empty) and score the peer `RateExceeded`.
    RateExceeded {
        reply: Message,
        why: Reject,
    },
    Disconnect,
}

/// Entries kept in the strike map before old ones go.
pub const MAX_STRIKE_PEERS: usize = 1024;
/// A strike older than this is forgotten when the map is full.
pub const STRIKE_TTL_MS: u64 = 60_000;

/// Refused requests per peer, with the time of the last one. Bounded: a peer that was refused
/// and left does not keep its entry for the life of the process.
#[derive(Debug, Default)]
struct Strikes(HashMap<B512, (u32, u64)>);

impl Strikes {
    /// Counts one refusal of `peer` and returns its count.
    fn hit(&mut self, peer: B512, now_ms: u64) -> u32 {
        if !self.0.contains_key(&peer) && self.0.len() >= MAX_STRIKE_PEERS {
            self.0
                .retain(|_, (_, last)| now_ms.saturating_sub(*last) < STRIKE_TTL_MS);
            if self.0.len() >= MAX_STRIKE_PEERS {
                if let Some(old) = self.0.iter().min_by_key(|(_, (_, l))| *l).map(|(k, _)| *k) {
                    self.0.remove(&old);
                }
            }
        }
        let e = self.0.entry(peer).or_insert((0, now_ms));
        e.0 += 1;
        e.1 = now_ms;
        e.0
    }

    fn clear(&mut self, peer: &B512) {
        self.0.remove(peer);
    }
}

/// One second of serving time costs this many seconds of the byte rate, so the serving
/// task is busy at most about 1 / (1 + WORK_WEIGHT) of the time on answers that send little.
pub const WORK_WEIGHT: i128 = 4;

/// Work weight for non-empty `xpre/3` state chunks: 1 s of chunk building costs 1 s of the chunk
/// byte rate, bounding CPU and disk work while allowing a sequential chunk stream to continue
/// without self-starvation. Empty or failed chunk requests still pay [`WORK_WEIGHT`].
pub const CHUNK_WORK_WEIGHT: i128 = 1;

/// Uncompressed size below which a successful `xpre/3` chunk counts as small. A client asks for
/// [`crate::chunks::CHUNK_BYTES`] (4 MiB) uncompressed per chunk, and a chunk that does not end its
/// span holds about that much; only the last chunk of a span, or a deliberately short range, is
/// smaller. 1 MiB leaves a wide margin under a normal chunk.
pub const CHUNK_SMALL_BYTES: usize = 1024 * 1024;

/// Work weight for a successful small chunk: the same as [`WORK_WEIGHT`], so a peer that repeats
/// small successful chunk requests keeps the serving task busy at most about
/// 1 / (1 + WORK_WEIGHT) of the time.
pub const CHUNK_SMALL_WORK_WEIGHT: i128 = WORK_WEIGHT;

/// Least charge of a successful small chunk, so a small chunk answered in under a millisecond
/// (whose time charge rounds to zero) still pays.
pub const CHUNK_SMALL_MIN_CHARGE: i128 = 1024 * 1024;

/// Rate tokens one successful `xpre/3` chunk costs. `sent` is the larger of the wire bytes and the
/// uncompressed bytes. A normal-size chunk pays `max(sent, time x byte rate)` as before. A chunk
/// with fewer than [`CHUNK_SMALL_BYTES`] uncompressed bytes pays
/// `max(sent, `[`CHUNK_SMALL_WORK_WEIGHT`]` x time x byte rate, `[`CHUNK_SMALL_MIN_CHARGE`]`)`.
pub fn chunk_cost(sent: usize, uncompressed: usize, took: Duration, bytes_per_sec: u64) -> i128 {
    if uncompressed < CHUNK_SMALL_BYTES {
        cost_weighted(sent, took, bytes_per_sec, CHUNK_SMALL_WORK_WEIGHT)
            .max(CHUNK_SMALL_MIN_CHARGE)
    } else {
        cost_weighted(sent, took, bytes_per_sec, CHUNK_WORK_WEIGHT)
    }
}

/// Rate tokens one answer costs with an explicit work weight: `bytes`, or `weight` times the
/// byte rate for the time it took, whichever is larger.
pub fn cost_weighted(sent: usize, took: Duration, bytes_per_sec: u64, weight: i128) -> i128 {
    let bytes = i128::try_from(sent).unwrap_or(i128::MAX);
    let work = i128::try_from(took.as_millis())
        .unwrap_or(i128::MAX)
        .saturating_mul(i128::from(bytes_per_sec))
        .saturating_mul(weight.max(1))
        / 1000;
    bytes.max(work)
}

/// Rate tokens one answer costs: its bytes, or [`WORK_WEIGHT`] times the byte rate for the time it
/// took, whichever is larger.
pub fn cost(sent: usize, took: Duration, bytes_per_sec: u64) -> i128 {
    cost_weighted(sent, took, bytes_per_sec, WORK_WEIGHT)
}

/// The Q15 admission of snap answers: sessions, sessions per peer, a byte-rate bucket charged
/// by [`cost`], and consecutive refusals per peer ([`Limits::strikes`]). The node's snap server and
/// the test server both use this one type. No clock: `now_ms` and the serving time are arguments.
#[derive(Debug)]
pub struct Admission {
    limits: Limits,
    /// Active requests: peer, admit time, and the ticket that names this request.
    active: Vec<(B512, u64, u64)>,
    /// Next admission ticket. Tickets start at 1 so 0 means "no request".
    next_ticket: u64,
    /// Ticket of the request just admitted by [`Self::admit`] or [`Self::check`].
    last_ticket: u64,
    /// Bytes that may still be sent now; negative after a response that went over.
    tokens: i128,
    last_ms: u64,
    /// Per-peer merged wall-clock intervals already charged by successful concurrent answers.
    /// Only intervals that can still overlap an active request of that peer are kept.
    busy: HashMap<B512, Vec<(u64, u64)>>,
    spent_by: Option<B512>,
    /// Serving time of the answer that last emptied the bucket.
    spent_took_ms: u64,
    /// True when that answer spent the bucket by serving time rather than by bytes.
    spent_by_time: bool,
    /// Last rate refusal per peer, so a client that backs off is not struck for server load.
    last_rate_refusal: HashMap<B512, u64>,
    strikes: Strikes,
}

/// Honest snap/1 clients wait this long after an empty answer (`REFUSAL_WAIT` in the client).
/// A rate refusal inside this window after a previous refusal is treated as the peer still
/// requesting; a later refusal is treated as backoff.
pub const REFUSAL_BACKOFF_MS: u64 = 1_000;

/// Milliseconds of `[start, end)` not already covered by `intervals`, then inserts the interval.
fn uncovered_ms(intervals: &mut Vec<(u64, u64)>, start: u64, end: u64) -> u64 {
    if end <= start {
        return 0;
    }
    let mut uncovered = end.saturating_sub(start);
    for &(s, e) in intervals.iter() {
        let lo = start.max(s);
        let hi = end.min(e);
        if hi > lo {
            uncovered = uncovered.saturating_sub(hi.saturating_sub(lo));
        }
    }
    intervals.push((start, end));
    intervals.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals.drain(..) {
        if let Some((_, last_e)) = merged.last_mut() {
            if s <= *last_e {
                *last_e = (*last_e).max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    *intervals = merged;
    uncovered
}

impl Admission {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            active: Vec::new(),
            next_ticket: 1,
            last_ticket: 0,
            tokens: i128::from(limits.bytes_per_sec),
            last_ms: 0,
            busy: HashMap::new(),
            spent_by: None,
            spent_took_ms: 0,
            spent_by_time: false,
            last_rate_refusal: HashMap::new(),
            strikes: Strikes::default(),
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Rate tokens left now (negative after an answer that went over).
    pub fn tokens(&self) -> i128 {
        self.tokens
    }

    /// Serving time of the answer that last emptied the bucket, in milliseconds.
    pub fn spent_took_ms(&self) -> u64 {
        self.spent_took_ms
    }

    /// Ticket of the request just admitted. The matching [`Self::release`], [`Self::release_ok`]
    /// or [`Self::release_chunk`] must pass this ticket so out-of-order completions keep the
    /// start time of the request that actually finished.
    pub fn ticket(&self) -> u64 {
        self.last_ticket
    }

    /// Sets the rate tokens, for a test that needs the bucket full or spent.
    #[cfg(feature = "testkit")]
    pub fn set_tokens(&mut self, tokens: i128) {
        self.tokens = tokens;
    }

    /// Opens a session for `peer`, or says which bound is hit. The rate is a bucket of one
    /// second of bytes that refills in proportion to `now_ms`.
    pub fn admit(&mut self, peer: B512, now_ms: u64) -> Result<(), Reject> {
        let cap = i128::from(self.limits.bytes_per_sec);
        let gained = i128::from(now_ms.saturating_sub(self.last_ms)) * cap / 1000;
        self.tokens = (self.tokens + gained).min(cap);
        self.last_ms = self.last_ms.max(now_ms);
        let mine = self.active.iter().filter(|(p, _, _)| *p == peer).count();
        if mine >= self.limits.per_peer {
            Err(Reject::PerPeer)
        } else if self.active.len() >= self.limits.sessions {
            Err(Reject::Sessions)
        } else if self.tokens <= 0 {
            Err(Reject::Rate)
        } else {
            let ticket = self.next_ticket;
            self.next_ticket = self.next_ticket.saturating_add(1);
            self.last_ticket = ticket;
            self.active.push((peer, self.last_ms, ticket));
            Ok(())
        }
    }

    fn take_active(&mut self, peer: B512, ticket: u64) -> Option<u64> {
        self.active
            .iter()
            .position(|(p, _, t)| *p == peer && *t == ticket)
            .map(|i| self.active.swap_remove(i).1)
    }

    /// Drop charged intervals that cannot overlap a request of `peer` that is still active.
    fn trim_busy(&mut self, peer: B512) {
        let min_start = self
            .active
            .iter()
            .filter(|(p, _, _)| *p == peer)
            .map(|(_, start, _)| *start)
            .min();
        match min_start {
            None => {
                self.busy.remove(&peer);
            }
            Some(min) => {
                if let Some(spans) = self.busy.get_mut(&peer) {
                    spans.retain(|&(_, end)| end > min);
                    if spans.is_empty() {
                        self.busy.remove(&peer);
                    }
                }
            }
        }
        self.busy
            .retain(|k, spans| !spans.is_empty() && self.active.iter().any(|(p, _, _)| p == k));
    }

    fn charge_tokens(&mut self, peer: B512, sent: usize, took: Duration, cost: i128) {
        self.tokens = self.tokens.saturating_sub(cost);
        if self.tokens <= 0 {
            self.spent_by = Some(peer);
            self.spent_took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
            let bytes = i128::try_from(sent).unwrap_or(i128::MAX);
            self.spent_by_time = cost > bytes;
        }
    }

    /// Wall time of this completion that this peer has not already been charged for.
    fn merged_took(&mut self, peer: B512, admitted_ms: Option<u64>, took: Duration) -> Duration {
        let Some(start) = admitted_ms else {
            return took;
        };
        let took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        let end = start.saturating_add(took_ms);
        let uncovered = uncovered_ms(self.busy.entry(peer).or_default(), start, end);
        Duration::from_millis(uncovered)
    }

    /// Ends one admitted request and charges its [`cost`]. Empty, failed and refused answers
    /// keep [`WORK_WEIGHT`] so a slow small reply cannot occupy the server for free.
    pub fn release(&mut self, peer: B512, ticket: u64, sent: usize, took: Duration) {
        self.release_weighted(peer, ticket, sent, took, WORK_WEIGHT);
    }

    /// Ends one admitted request and charges [`cost_weighted`] with `weight`.
    pub fn release_weighted(
        &mut self,
        peer: B512,
        ticket: u64,
        sent: usize,
        took: Duration,
        weight: i128,
    ) {
        let _ = self.take_active(peer, ticket);
        self.trim_busy(peer);
        self.charge_tokens(
            peer,
            sent,
            took,
            cost_weighted(sent, took, self.limits.bytes_per_sec, weight),
        );
    }

    /// Ends one admitted successful snap/1 answer. Concurrent answers of one peer charge
    /// overlapping wall time once, at weight 1, so a loaded host whose range walk takes more
    /// than 250 ms does not empty the 64 MiB bucket on every reply (`WORK_WEIGHT` 4 × 250 ms).
    pub fn release_ok(&mut self, peer: B512, ticket: u64, sent: usize, took: Duration) {
        let admitted = self.take_active(peer, ticket);
        let charge_took = self.merged_took(peer, admitted, took);
        self.trim_busy(peer);
        self.charge_tokens(
            peer,
            sent,
            charge_took,
            cost_weighted(sent, charge_took, self.limits.bytes_per_sec, 1),
        );
    }

    /// Ends one admitted successful chunk request and charges its [`chunk_cost`].
    ///
    /// Normal-size chunks (`uncompressed >= CHUNK_SMALL_BYTES`) charge overlapping wall time
    /// once per peer, so parallel `serve_chunk` tasks do not multiply one peer's work. Distinct
    /// peers still each pay their own wall time against the shared bucket. Small chunks keep
    /// the unmerged small-chunk charge.
    pub fn release_chunk(
        &mut self,
        peer: B512,
        ticket: u64,
        sent: usize,
        uncompressed: usize,
        took: Duration,
    ) {
        let admitted = self.take_active(peer, ticket);
        let charge_took = if uncompressed < CHUNK_SMALL_BYTES {
            took
        } else {
            self.merged_took(peer, admitted, took)
        };
        self.trim_busy(peer);
        self.charge_tokens(
            peer,
            sent,
            charge_took,
            chunk_cost(sent, uncompressed, charge_took, self.limits.bytes_per_sec),
        );
    }

    /// Admission of one snap message. `None`: admitted, the caller answers and then calls
    /// [`Admission::release`]. `Some`: a response message (unsolicited, [`Handled::Disconnect`]),
    /// or a refusal: an empty answer scored `RateExceeded`, or [`Handled::Disconnect`] after more
    /// than [`Limits::strikes`] refusals in a row. A [`Reject::Rate`] refusal strikes only the peer
    /// whose answer spent the shared bucket. A rate refusal caused by serving time is not a
    /// strike on the first refusal or after [`REFUSAL_BACKOFF_MS`]; a peer that keeps requesting
    /// inside that window is still struck.
    pub fn check(&mut self, peer: B512, now_ms: u64, msg: &Message) -> Option<Handled> {
        let Some(empty) = empty_reply(msg) else {
            return Some(Handled::Disconnect);
        };
        if let Err(why) = self.admit(peer, now_ms) {
            if why == Reject::Rate && self.spent_by != Some(peer) {
                return Some(Handled::RateExceeded { reply: empty, why });
            }
            // A loaded server can empty the bucket by serving time. The first such refusal, and
            // a later one after the client backoff, are not strikes. A peer that keeps requesting
            // inside the backoff window is still struck and disconnected.
            let load_backoff = why == Reject::Rate
                && self.spent_by_time
                && self
                    .last_rate_refusal
                    .get(&peer)
                    .is_none_or(|t| now_ms.saturating_sub(*t) >= REFUSAL_BACKOFF_MS);
            if why == Reject::Rate {
                if self.last_rate_refusal.len() >= MAX_STRIKE_PEERS
                    && !self.last_rate_refusal.contains_key(&peer)
                {
                    self.last_rate_refusal
                        .retain(|_, t| now_ms.saturating_sub(*t) < STRIKE_TTL_MS);
                    if self.last_rate_refusal.len() >= MAX_STRIKE_PEERS {
                        if let Some(old) = self
                            .last_rate_refusal
                            .iter()
                            .min_by_key(|(_, t)| *t)
                            .map(|(k, _)| *k)
                        {
                            self.last_rate_refusal.remove(&old);
                        }
                    }
                }
                self.last_rate_refusal.insert(peer, now_ms);
            }
            if load_backoff {
                return Some(Handled::RateExceeded { reply: empty, why });
            }
            let n = self.strikes.hit(peer, now_ms);
            return Some(if n > self.limits.strikes {
                self.strikes.clear(&peer);
                Handled::Disconnect
            } else {
                Handled::RateExceeded { reply: empty, why }
            });
        }
        self.strikes.clear(&peer);
        self.last_rate_refusal.remove(&peer);
        None
    }
}

/// The empty answer to a request (`None` for a response): what a node sends for a root it does not
/// hold, as geth does.
pub fn empty_reply(req: &Message) -> Option<Message> {
    let id = req.id();
    Some(match req {
        Message::GetAccountRange(_) => Message::AccountRange(AccountRange {
            id,
            accounts: vec![],
            proof: vec![],
        }),
        Message::GetStorageRanges(_) => Message::StorageRanges(StorageRanges {
            id,
            slots: vec![],
            proof: vec![],
        }),
        Message::GetByteCodes(_) => Message::ByteCodes(ByteCodes { id, codes: vec![] }),
        Message::GetTrieNodes(_) => Message::TrieNodes(TrieNodes { id, nodes: vec![] }),
        Message::GetAccessLists(r) => Message::AccessLists(AccessLists {
            id,
            lists: vec![Bytes::new(); r.hashes.len()],
        }),
        _ => return None,
    })
}

/// The root of leaves that arrive in ascending key order, in O(depth) memory: the builder
/// hashes and drops a subtree as soon as the stream has moved past it (xOneGo `16f60a4f`: an
/// in-memory trie of 100 M slots was killed for memory after a good download).
fn stream_root(leaves: impl Iterator<Item = (B256, Vec<u8>)>) -> B256 {
    let mut hb = HashBuilder::default();
    for (k, v) in leaves {
        hb.add_leaf(Nibbles::unpack(k), &v);
    }
    hb.root()
}

/// The state root of hashed accounts and storage, streamed: for tests and for the final check of
/// a download. A zero slot is absent.
pub fn hashed_root(
    accounts: &BTreeMap<B256, Account>,
    storage: &BTreeMap<B256, BTreeMap<B256, U256>>,
) -> B256 {
    stream_root(accounts.iter().map(|(h, a)| {
        let mut a = a.clone();
        a.storage_root = stream_root(
            storage
                .get(h)
                .into_iter()
                .flatten()
                .filter(|(_, v)| !v.is_zero())
                .map(|(k, v)| (*k, alloy_rlp::encode(v))),
        );
        (*h, a.rlp())
    }))
}

#[cfg(test)]
mod bytecode_tests {
    use super::*;

    #[test]
    fn bytecodes_need_no_root_and_are_hash_checked() {
        let good = Bytes::from_static(&[0x60, 0x00]);
        let gh = keccak256(&good);
        let liar = B256::repeat_byte(3);
        let req = GetByteCodes {
            id: 7,
            hashes: vec![gh, KECCAK256_EMPTY, B256::repeat_byte(9), liar],
            bytes: 1 << 20,
        };
        let r = byte_codes_from(&req, |h| {
            if *h == gh || *h == liar {
                Some(good.clone())
            } else {
                None
            }
        });
        assert_eq!(r.id, 7);
        assert_eq!(r.codes, vec![good, Bytes::new()]);
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::codec::GetByteCodes;

    fn peer(i: u64) -> B512 {
        let mut k = [0u8; 64];
        k[..8].copy_from_slice(&i.to_be_bytes());
        B512::from(k)
    }

    fn req() -> Message {
        Message::GetByteCodes(GetByteCodes {
            id: 1,
            hashes: vec![],
            bytes: 1,
        })
    }

    /// an empty answer that took a second costs WORK_WEIGHT seconds of the byte rate; a
    /// fast answer of many bytes costs its bytes; a fast empty answer costs almost nothing.
    #[test]
    fn audit_sec1295_slow_small_answers_pay_for_serving_time() {
        let rate = 16 * 1024 * 1024u64;
        let r = i128::from(rate);
        assert_eq!(cost(10, Duration::from_secs(1), rate), r * WORK_WEIGHT);
        assert_eq!(
            cost(0, Duration::from_millis(250), rate),
            r * WORK_WEIGHT / 4
        );
        assert_eq!(cost(1_000_000, Duration::ZERO, rate), 1_000_000);
        assert_eq!(cost(0, Duration::ZERO, rate), 0);
        // the full budget of one second refills in one second, so one second of work locks the
        // server out of new requests for WORK_WEIGHT seconds less the one it already holds
        assert!(cost(0, Duration::from_secs(1), rate) > r);
        assert!(cost(usize::MAX, Duration::MAX, u64::MAX) > 0);
    }

    /// release charges bytes for a fast answer and serving time for a slow small one.
    #[test]
    fn release_charges_bytes_or_serving_time() {
        let limits = Limits::default();
        let full = i128::from(limits.bytes_per_sec);
        let mut a = Admission::new(limits);
        a.admit(peer(1), 0).unwrap();
        a.release(peer(1), a.ticket(), 1000, Duration::ZERO);
        assert_eq!(a.tokens(), full - 1000);
        // a refill of one second fills the bucket again, no more
        a.admit(peer(1), 1000).unwrap();
        assert_eq!(a.tokens(), full);
        a.release(peer(1), a.ticket(), 0, Duration::from_millis(500));
        assert_eq!(a.tokens(), full - full * WORK_WEIGHT / 2);
        // spent: the next request is refused for the rate until time has passed
        assert_eq!(a.admit(peer(2), 1000), Err(Reject::Rate));
    }

    /// sessions and sessions per peer are bounded, and a release frees the session.
    #[test]
    fn sessions_are_bounded() {
        let limits = Limits::default();
        let mut a = Admission::new(limits);
        a.admit(peer(1), 0).unwrap();
        let first = a.ticket();
        for _ in 1..limits.per_peer {
            a.admit(peer(1), 0).unwrap();
        }
        assert_eq!(a.admit(peer(1), 0), Err(Reject::PerPeer));
        let peers_needed = u64::try_from(limits.sessions / limits.per_peer).unwrap();
        for i in 2..=peers_needed {
            for _ in 0..limits.per_peer {
                a.admit(peer(i), 0).unwrap();
            }
        }
        let extra = peers_needed + 1;
        assert_eq!(a.admit(peer(extra), 0), Err(Reject::Sessions));
        a.release(peer(1), first, 0, Duration::ZERO);
        a.admit(peer(extra), 0).unwrap();
    }

    /// a refused peer gets empty answers, then is disconnected after `strikes` refusals in a row;
    /// a response message is a disconnect; an admitted request clears the strikes.
    #[test]
    fn refusals_strike_then_disconnect() {
        let mut a = Admission::new(Limits {
            sessions: 0,
            ..Limits::default()
        });
        for _ in 0..3 {
            assert!(matches!(
                a.check(peer(1), 0, &req()),
                Some(Handled::RateExceeded {
                    why: Reject::Sessions,
                    ..
                })
            ));
        }
        assert_eq!(a.check(peer(1), 0, &req()), Some(Handled::Disconnect));
        // the count starts again after the disconnect
        assert!(matches!(
            a.check(peer(1), 0, &req()),
            Some(Handled::RateExceeded { .. })
        ));
        let answer = Message::ByteCodes(ByteCodes {
            id: 1,
            codes: vec![],
        });
        assert_eq!(a.check(peer(2), 0, &answer), Some(Handled::Disconnect));

        let mut b = Admission::new(Limits::default());
        b.strikes.hit(peer(1), 0);
        assert_eq!(b.check(peer(1), 0, &req()), None);
        assert!(b.strikes.0.is_empty());
    }

    /// peers refused once and gone do not grow the map without bound; counts still add up; when
    /// the map is full, strikes older than the TTL go first.
    #[test]
    fn strikes_count_and_stay_bounded() {
        let mut s = Strikes::default();
        let a = B512::repeat_byte(1);
        assert_eq!(s.hit(a, 0), 1);
        assert_eq!(s.hit(a, 1), 2);
        s.clear(&a);
        assert_eq!(s.hit(a, 2), 1);
        for i in 0..5000u64 {
            s.hit(peer(i), 10 + i);
            assert!(s.0.len() <= MAX_STRIKE_PEERS);
        }
        // a later peer after the TTL still fits, and every stale entry is gone
        s.hit(B512::repeat_byte(9), 10_000 + STRIKE_TTL_MS);
        assert!(s.0.len() <= MAX_STRIKE_PEERS);
        assert_eq!(s.0.len(), 1);
    }

    /// HUNT H70: the rate bucket is shared by all peers. Peer A's one slow (1 s) answer leaves the
    /// bucket about 3 s negative; peer B's refusals in that window are not B's doing, so B is
    /// answered empty and never disconnected. A, which spent the bucket, still is.
    #[test]
    fn hunt_h70_one_peers_slow_answer_does_not_disconnect_another_peer() {
        let mut a = Admission::new(Limits::default());
        assert_eq!(a.check(peer(1), 0, &req()), None);
        a.release(peer(1), a.ticket(), 0, Duration::from_secs(1));
        assert!(a.tokens() < 0);
        for _ in 0..8 {
            assert!(
                matches!(
                    a.check(peer(2), 1000, &req()),
                    Some(Handled::RateExceeded {
                        why: Reject::Rate,
                        ..
                    })
                ),
                "peer B was struck for peer A's spending of the shared bucket"
            );
        }
        // The first load-caused refusal is not a strike. Immediate retries still are.
        for _ in 0..4 {
            assert!(matches!(
                a.check(peer(1), 1000, &req()),
                Some(Handled::RateExceeded { .. })
            ));
        }
        assert_eq!(a.check(peer(1), 1000, &req()), Some(Handled::Disconnect));
    }

    #[test]
    fn chunk_work_weight_streams_while_bounding_cpu_and_empty_work() {
        // Default WORK_WEIGHT=4 starves the next chunk after a 400 ms build.
        let mut work_weighted = Admission::new(Limits::default());
        assert_eq!(work_weighted.admit(peer(1), 0), Ok(()));
        work_weighted.release(
            peer(1),
            work_weighted.ticket(),
            2_200_000,
            Duration::from_millis(400),
        );
        assert_eq!(work_weighted.admit(peer(1), 400), Err(Reject::Rate));

        // Dedicated chunk admission with CHUNK_WORK_WEIGHT=1 allows sequential streaming
        // while still charging elapsed CPU/disk work and uncompressed bytes.
        let mut chunk_adm = Admission::new(Limits::chunks());
        assert_eq!(chunk_adm.admit(peer(1), 0), Ok(()));
        chunk_adm.release_weighted(
            peer(1),
            chunk_adm.ticket(),
            6_200_000,
            Duration::from_millis(400),
            CHUNK_WORK_WEIGHT,
        );
        let expected_work = cost_weighted(
            6_200_000,
            Duration::from_millis(400),
            Limits::chunks().bytes_per_sec,
            CHUNK_WORK_WEIGHT,
        );
        assert_eq!(
            chunk_adm.tokens(),
            i128::from(Limits::chunks().bytes_per_sec) - expected_work
        );
        assert!(chunk_adm.tokens() > 0);
        assert_eq!(chunk_adm.admit(peer(1), 400), Ok(()));

        // A small/compressible slow chunk still pays its full 1x work charge, not just wire bytes.
        let before = chunk_adm.tokens();
        chunk_adm.release_weighted(
            peer(1),
            chunk_adm.ticket(),
            64,
            Duration::from_millis(500),
            CHUNK_WORK_WEIGHT,
        );
        assert_eq!(
            before - chunk_adm.tokens(),
            i128::from(Limits::chunks().bytes_per_sec) / 2
        );

        // Concurrent slow chunk requests exhaust the chunk bucket and are rate-limited.
        assert_eq!(chunk_adm.admit(peer(2), 400), Ok(()));
        let t2 = chunk_adm.ticket();
        assert_eq!(chunk_adm.admit(peer(3), 400), Ok(()));
        let t3 = chunk_adm.ticket();
        chunk_adm.release_weighted(
            peer(2),
            t2,
            64,
            Duration::from_millis(600),
            CHUNK_WORK_WEIGHT,
        );
        chunk_adm.release_weighted(
            peer(3),
            t3,
            64,
            Duration::from_millis(600),
            CHUNK_WORK_WEIGHT,
        );
        assert_eq!(chunk_adm.admit(peer(1), 400), Err(Reject::Rate));

        // Empty/failed chunk requests pay full WORK_WEIGHT and throttle quickly.
        let mut empty_adm = Admission::new(Limits::chunks());
        assert_eq!(empty_adm.admit(peer(1), 0), Ok(()));
        empty_adm.release(peer(1), empty_adm.ticket(), 16, Duration::from_millis(400));
        assert_eq!(empty_adm.admit(peer(1), 400), Err(Reject::Rate));

        // Shared snap/1 admission remains completely untouched by chunk activity.
        let mut shared = Admission::new(Limits::default());
        assert_eq!(shared.check(peer(1), 400, &req()), None);
    }

    /// Sequential requests of one peer: each admitted request takes `took_ms`, the clock advances
    /// by that time (the bucket refills meanwhile), and the answer is charged by `charge`.
    /// Returns how many requests were admitted before the first rate refusal, capped at `n`.
    fn sequential(
        a: &mut Admission,
        n: usize,
        took_ms: u64,
        mut charge: impl FnMut(&mut Admission, B512, u64),
    ) -> usize {
        let mut now = 0u64;
        for i in 0..n {
            if a.admit(peer(1), now).is_err() {
                return i;
            }
            let ticket = a.ticket();
            now += took_ms;
            charge(a, peer(1), ticket);
        }
        n
    }

    #[test]
    fn repeated_small_successful_chunks_are_throttled_with_an_advancing_clock() {
        // Slow small chunks (a short range still opens and reads a state view): weight 1 only
        // breaks even, the small-chunk charge throttles.
        let mut old = Admission::new(Limits::chunks());
        let admitted_old = sequential(&mut old, 200, 300, |a, p, t| {
            a.release_weighted(p, t, 30_000, Duration::from_millis(300), CHUNK_WORK_WEIGHT);
        });
        assert_eq!(
            admitted_old, 200,
            "weight 1 lets repeated slow small chunks through"
        );

        let mut slow = Admission::new(Limits::chunks());
        let admitted = sequential(&mut slow, 200, 300, |a, p, t| {
            a.release_chunk(p, t, 20_000, 30_000, Duration::from_millis(300));
        });
        assert!(admitted < 10, "slow small chunks admitted {admitted} times");

        // Fast small chunks, including answers under 1 ms whose time charge rounds to zero.
        let mut fast = Admission::new(Limits::chunks());
        let admitted = sequential(&mut fast, 500, 1, |a, p, t| {
            a.release_chunk(p, t, 4_000, 8_000, Duration::from_micros(300));
        });
        assert!(
            admitted < 100,
            "fast small chunks admitted {admitted} times"
        );

        // Highly compressible small chunks are judged by their uncompressed size.
        let mut packed = Admission::new(Limits::chunks());
        let admitted = sequential(&mut packed, 200, 250, |a, p, t| {
            a.release_chunk(p, t, 2_000, 900_000, Duration::from_millis(250));
        });
        assert!(
            admitted < 10,
            "compressible small chunks admitted {admitted} times"
        );
    }

    #[test]
    fn normal_size_sequential_chunks_are_not_throttled() {
        // Measured serial stream: about 2.18 MB wire and 3.11 MB decoded per chunk.
        let mut normal = Admission::new(Limits::chunks());
        let admitted = sequential(&mut normal, 300, 400, |a, p, t| {
            a.release_chunk(p, t, 2_178_607, 3_109_858, Duration::from_millis(400));
        });
        assert_eq!(admitted, 300);

        // Full 4 MiB chunks answered quickly: charged by bytes, still not throttled while the
        // byte rate stays under the bucket rate.
        let mut full = Admission::new(Limits::chunks());
        let admitted = sequential(&mut full, 300, 150, |a, p, t| {
            a.release_chunk(p, t, 2_900_000, 4_100_000, Duration::from_millis(150));
        });
        assert_eq!(admitted, 300);

        // A tail chunk at or above the small threshold keeps weight 1.
        let mut tail = Admission::new(Limits::chunks());
        let admitted = sequential(&mut tail, 300, 300, |a, p, t| {
            a.release_chunk(p, t, 700_000, CHUNK_SMALL_BYTES, Duration::from_millis(300));
        });
        assert_eq!(admitted, 300);
    }

    #[test]
    fn concurrent_normal_chunks_charge_wall_time_once_per_peer() {
        // Three concurrent 4 MiB chunks overlapping over 600 ms must charge 600 ms of wall
        // time total (plus bytes), not 3x wall time, and must not starve subsequent admissions.
        for order in [[400u64, 500, 600], [600, 500, 400], [500, 400, 600]] {
            let mut adm = Admission::new(Limits::chunks());
            let p = B512::repeat_byte(0x11);
            let mut tickets = [0u64; 3];
            for ticket in &mut tickets {
                assert_eq!(adm.admit(p, 0), Ok(()));
                *ticket = adm.ticket();
            }
            for (ms, ticket) in order.into_iter().zip(tickets) {
                adm.release_chunk(p, ticket, 2_400_000, 3_200_000, Duration::from_millis(ms));
            }
            // Multiplied 400+500+600 ms charges would leave the bucket empty after refill.
            assert_eq!(adm.admit(p, 600), Ok(()), "failed for order {order:?}");
            assert!(
                adm.tokens() > 0,
                "merged charge must leave tokens for the next chunk, order {order:?}"
            );
        }

        // Without merging, three 600 ms charges empty the bucket even after a 600 ms refill.
        let mut raw = Admission::new(Limits::chunks());
        let p = B512::repeat_byte(0x12);
        let mut raw_tickets = [0u64; 3];
        for ticket in &mut raw_tickets {
            assert_eq!(raw.admit(p, 0), Ok(()));
            *ticket = raw.ticket();
        }
        for ticket in raw_tickets {
            raw.release_weighted(
                p,
                ticket,
                3_200_000,
                Duration::from_millis(600),
                CHUNK_WORK_WEIGHT,
            );
        }
        assert_eq!(raw.admit(p, 600), Err(Reject::Rate));

        // Small chunks must still pay full unmerged work weight even when concurrent.
        let mut small = Admission::new(Limits::chunks());
        let p = B512::repeat_byte(0x22);
        let mut small_tickets = [0u64; 3];
        for ticket in &mut small_tickets {
            assert_eq!(small.admit(p, 0), Ok(()));
            *ticket = small.ticket();
        }
        for ticket in small_tickets {
            small.release_chunk(p, ticket, 2_000, 100_000, Duration::from_millis(250));
        }
        assert_eq!(small.admit(p, 250), Err(Reject::Rate));

        // Distinct peers running concurrent chunks must each pay their own wall time.
        let mut multi = Admission::new(Limits::chunks());
        let p1 = B512::repeat_byte(0x31);
        let p2 = B512::repeat_byte(0x32);
        let p3 = B512::repeat_byte(0x33);
        assert_eq!(multi.admit(p1, 0), Ok(()));
        let t1 = multi.ticket();
        assert_eq!(multi.admit(p2, 0), Ok(()));
        let t2 = multi.ticket();
        assert_eq!(multi.admit(p3, 0), Ok(()));
        let t3 = multi.ticket();
        multi.release_chunk(p1, t1, 2_400_000, 3_200_000, Duration::from_millis(600));
        multi.release_chunk(p2, t2, 2_400_000, 3_200_000, Duration::from_millis(600));
        multi.release_chunk(p3, t3, 2_400_000, 3_200_000, Duration::from_millis(600));
        assert_eq!(multi.admit(p1, 600), Err(Reject::Rate));
    }

    #[test]
    fn sequential_snap_answers_over_250ms_do_not_starve_with_release_ok() {
        // WORK_WEIGHT 4 × 250 ms empties the 64 MiB bucket; the next sequential request is refused.
        let mut heavy = Admission::new(Limits::default());
        let p = peer(1);
        assert_eq!(heavy.admit(p, 0), Ok(()));
        heavy.release(p, heavy.ticket(), 200_000, Duration::from_millis(250));
        assert_eq!(heavy.admit(p, 250), Ok(()));
        heavy.release(p, heavy.ticket(), 200_000, Duration::from_millis(250));
        assert_eq!(
            heavy.admit(p, 500),
            Err(Reject::Rate),
            "weight 4 self-starves once answers take 250 ms"
        );

        let mut ok = Admission::new(Limits::default());
        let admitted = sequential(&mut ok, 20, 250, |a, p, t| {
            a.release_ok(p, t, 200_000, Duration::from_millis(250));
        });
        assert_eq!(admitted, 20);

        // Concurrent successful snap answers of one peer charge overlapping wall time once.
        let mut conc = Admission::new(Limits::default());
        let mut conc_tickets = [0u64; 4];
        for ticket in &mut conc_tickets {
            assert_eq!(conc.admit(p, 0), Ok(()));
            *ticket = conc.ticket();
        }
        for (ms, ticket) in [200u64, 250, 300, 280].into_iter().zip(conc_tickets) {
            conc.release_ok(p, ticket, 200_000, Duration::from_millis(ms));
        }
        assert_eq!(conc.admit(p, 300), Ok(()));
    }

    #[test]
    fn load_caused_rate_refusals_do_not_strike_a_client_that_backs_off() {
        let mut a = Admission::new(Limits::default());
        let p = peer(1);
        assert_eq!(a.admit(p, 0), Ok(()));
        // Empty answers keep WORK_WEIGHT 4, so 1 s of serving time leaves the bucket negative
        // across the 1 s client backoff.
        a.release(p, a.ticket(), 0, Duration::from_secs(1));
        assert!(a.tokens() <= 0);
        assert_eq!(a.spent_took_ms(), 1_000);
        // First load-caused refusal is not a strike.
        assert!(matches!(
            a.check(p, 1_000, &req()),
            Some(Handled::RateExceeded {
                why: Reject::Rate,
                ..
            })
        ));
        // Immediate retries are strikes: the peer kept requesting.
        for t in [1_010, 1_020, 1_030] {
            assert!(matches!(
                a.check(p, t, &req()),
                Some(Handled::RateExceeded { .. })
            ));
        }
        assert_eq!(a.check(p, 1_040, &req()), Some(Handled::Disconnect));

        let mut b = Admission::new(Limits::default());
        assert_eq!(b.admit(p, 0), Ok(()));
        b.release(p, b.ticket(), 0, Duration::from_secs(1));
        assert!(matches!(
            b.check(p, 1_000, &req()),
            Some(Handled::RateExceeded { .. })
        ));
        // After the backoff the bucket is still empty, and that refusal is not a strike.
        assert!(matches!(
            b.check(p, 1_000 + REFUSAL_BACKOFF_MS, &req()),
            Some(Handled::RateExceeded { .. })
        ));
        assert!(b.strikes.0.is_empty());
    }

    #[test]
    fn byte_caused_rate_refusals_still_strike_and_disconnect() {
        let mut a = Admission::new(Limits::default());
        let p = peer(1);
        assert_eq!(a.admit(p, 0), Ok(()));
        a.release_ok(p, a.ticket(), 65 * 1024 * 1024, Duration::ZERO);
        assert!(a.tokens() <= 0);
        for _ in 0..3 {
            assert!(matches!(
                a.check(p, 0, &req()),
                Some(Handled::RateExceeded {
                    why: Reject::Rate,
                    ..
                })
            ));
        }
        assert_eq!(a.check(p, 0, &req()), Some(Handled::Disconnect));
    }

    #[test]
    fn busy_history_keeps_only_intervals_that_can_overlap_active_requests() {
        let mut a = Admission::new(Limits::default());
        let p = peer(1);
        for i in 0..40u64 {
            let start = i * 20;
            assert_eq!(a.admit(p, start), Ok(()));
            a.release_ok(p, a.ticket(), 200_000, Duration::from_millis(10));
            assert!(
                a.busy.get(&p).is_none_or(Vec::is_empty),
                "a finished request left interval history at step {i}"
            );
        }

        assert_eq!(a.admit(p, 1_000), Ok(()));
        let first = a.ticket();
        assert_eq!(a.admit(p, 1_100), Ok(()));
        let second = a.ticket();
        a.release_ok(p, first, 200_000, Duration::from_millis(200));
        assert_eq!(
            a.busy.get(&p).map(Vec::len),
            Some(1),
            "the overlapping interval stays while the later request is active"
        );
        a.release_ok(p, second, 200_000, Duration::from_millis(50));
        assert!(
            a.busy.get(&p).is_none_or(Vec::is_empty),
            "history is dropped once the peer has no active request"
        );
    }

    #[test]
    fn out_of_order_completions_keep_each_requests_start_time() {
        let mut a = Admission::new(Limits::default());
        let p = peer(1);
        assert_eq!(a.admit(p, 0), Ok(()));
        let first = a.ticket();
        assert_eq!(a.admit(p, 500), Ok(()));
        let second = a.ticket();
        // The later request finishes first. Its interval is [500, 550), not [0, 50).
        a.release_ok(p, second, 200_000, Duration::from_millis(50));
        a.release_ok(p, first, 200_000, Duration::from_millis(1_000));
        assert_eq!(a.admit(p, 1_100), Ok(()));
        let before = a.tokens();
        a.release_ok(p, a.ticket(), 1_000, Duration::from_millis(300));
        let charged = before - a.tokens();
        let work = cost_weighted(
            1_000,
            Duration::from_millis(300),
            Limits::default().bytes_per_sec,
            1,
        );
        assert_eq!(
            charged, work,
            "a later request from 1100 to 1400 ms must still pay its own serving time"
        );
    }
}
