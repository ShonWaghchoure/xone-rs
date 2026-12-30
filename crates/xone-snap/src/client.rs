//! The snap/1 client: state download at a root with every range proven, the heal pass that
//! repairs what a moved pivot left stale, and the completeness check against what the first
//! post-pivot block needs (`spec/snap/completeness.md`).
//!
//! Sans-IO: all traffic goes through [`PeerSource::exchange`], one request and one answer. The
//! driver never accepts a range without its proof ([`crate::proof::verify_range`]), never writes
//! data it has not verified, and keeps everything it needs to resume in the [`StateStore`]: a run
//! that dies at any point continues from the store, and a range that was stored is not asked for
//! again.
//!
//! ponytail: the store is memory and keyed by hashed address and slot (a snap response carries no
//! preimages, so the address-keyed `PlainAccountState` of ADR-005 cannot be filled from it).
//! Persistence and the hashed tables are the MDBX binding's job; the driver only needs a store
//! that survives the process.

use alloy_primitives::{keccak256, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rlp::Decodable;
pub use alloy_trie::Nibbles as HealNibbles;
use alloy_trie::{Nibbles, EMPTY_ROOT_HASH};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// One storage request: the origin and the (account hash, storage root) pairs it asks for.
pub type StorageBatch = (B256, Vec<(B256, B256)>);

/// A storage request of the pipeline: the origin, the limit of a chunk of a split account
/// (`None`: to the end), and the accounts with their storage roots.
type StorageJob = (B256, Option<B256>, Vec<(B256, B256)>);

/// A request of the download pipeline: account range, storage range, or bytecodes fetched beside them.
enum Work {
    Account((B256, B256)),
    Storage(StorageJob),
    Codes(Vec<B256>),
}

/// Answers of one account, still part way, after which the rest of it is split.
const CHUNK_AFTER: u32 = 4;

/// The rest of a large account, split into chunks several peers fetch at once: each
/// `(cursor, limit, held)`, the cursor `None` once the chunk is done, `held` while a request has it.
struct Chunked {
    root: B256,
    parts: Vec<(Option<B256>, B256, bool)>,
    /// The proven slots of each part not yet given to the store. A part is given only when every
    /// part below it is done, so the store takes the account in key order and appends it (full
    /// pages; a slot put between two stored ones splits pages half full).
    early: Vec<Vec<(B256, U256)>>,
    /// The slots in `early`.
    held: usize,
    /// The key span one full answer of this account covered last: the width of the narrow
    /// parts the lowest open part is cut into once `early` is at its bound.
    width: Option<U256>,
    /// The memory bound was reached (and said) at least once.
    bounded: bool,
}

/// Most slots the parts above the lowest open part of one account keep in memory (about 64 B
/// each), the default of [`Config::chunk_early_slots`]. Past it the lowest open part is cut into
/// narrow parts of about one answer each that the peers fetch at once; the other wide parts
/// wait until those slots let them go.
pub const CHUNK_EARLY_SLOTS: usize = 500_000;
/// Target fill ratio of a narrow chunk relative to `request_bytes` (90%).
const CHUNK_WIDTH_FILL_NUM: u64 = 9;
const CHUNK_WIDTH_FILL_DEN: u64 = 10;

impl Chunked {
    /// `[from, 2^256)` in `n` even chunks.
    fn split(root: B256, from: B256, n: usize) -> Self {
        let lo = U256::from_be_bytes(from.0);
        let mut n = n.max(1);
        let mut width = (U256::MAX - lo) / U256::from(n);
        if width.is_zero() {
            (n, width) = (1, U256::MAX - lo);
        }
        let parts: Vec<(Option<B256>, B256, bool)> = (0..n)
            .map(|i| {
                let start = lo + width * U256::from(i);
                let limit = if i + 1 == n {
                    U256::MAX
                } else {
                    lo + width * U256::from(i + 1) - U256::from(1u8)
                };
                (
                    Some(B256::from(start.to_be_bytes::<32>())),
                    B256::from(limit.to_be_bytes::<32>()),
                    false,
                )
            })
            .collect();
        let early = vec![Vec::new(); parts.len()];
        Self {
            root,
            parts,
            early,
            held: 0,
            width: None,
            bounded: false,
        }
    }

    /// Is part `i` narrow: at most two answers wide by [`Self::width`]?
    fn narrow(&self, i: usize) -> bool {
        let (Some(w), Some(c)) = (self.width, self.parts[i].0) else {
            return false;
        };
        let span = U256::from_be_bytes(self.parts[i].1 .0) - U256::from_be_bytes(c.0);
        span <= w.saturating_mul(U256::from(2u8))
    }

    /// Cuts the open, idle part `i` into up to `k` narrow parts of one answer's width, followed by
    /// the rest of it. Nothing changes when the width is unknown, the part is in flight or
    /// done, or it is at most two answers wide. Returns the narrow parts made.
    fn refine(&mut self, i: usize, k: usize) -> usize {
        let (Some(c), limit, false) = self.parts[i] else {
            return 0;
        };
        let Some(w) = self.width.filter(|w| !w.is_zero()) else {
            return 0;
        };
        let (lo, hi) = (U256::from_be_bytes(c.0), U256::from_be_bytes(limit.0));
        let answers = (hi - lo).saturating_add(U256::from(1u8)) / w;
        if answers < U256::from(2u8) {
            return 0;
        }
        // at least one answer's width is left for the rest
        let m = usize::try_from(answers - U256::from(1u8))
            .unwrap_or(usize::MAX)
            .min(k);
        if m == 0 {
            return 0;
        }
        let key = |v: U256| B256::from(v.to_be_bytes::<32>());
        let mut cut: Vec<(Option<B256>, B256, bool)> = (0..m)
            .map(|j| {
                let start = lo + w * U256::from(j);
                (Some(key(start)), key(start + w - U256::from(1u8)), false)
            })
            .collect();
        cut.push((Some(key(lo + w * U256::from(m))), limit, false));
        let mut early: Vec<Vec<(B256, U256)>> = vec![Vec::new(); cut.len()];
        early[0] = std::mem::take(&mut self.early[i]);
        self.parts.splice(i..=i, cut);
        self.early.splice(i..=i, early);
        m
    }

    /// When fewer than `depth` open parts remain, cuts idle wide open parts into narrow parts
    /// up to `depth` total open parts so the tail of a split account finishes in parallel.
    fn refine_tail(&mut self, depth: usize) -> usize {
        let mut open = self.parts.iter().filter(|p| p.0.is_some()).count();
        if open >= depth {
            return 0;
        }
        let mut total = 0;
        let mut i = 0;
        while i < self.parts.len() && open < depth {
            let want = depth - open;
            let made = self.refine(i, want);
            if made > 0 {
                open += made;
                total += made;
                i += made + 1;
            } else {
                i += 1;
            }
        }
        total
    }

    /// Cuts open idle wide parts at or immediately above the lowest open narrow run so up to
    /// `depth` narrow parts can stay in flight even when the lowest open part is already in
    /// flight or near its end.
    fn refine_bounded(&mut self, depth: usize) -> usize {
        let Some(lowest) = self.parts.iter().position(|p| p.0.is_some()) else {
            return 0;
        };
        let mut narrow_open = 0usize;
        let mut first_wide: Option<usize> = None;
        for j in lowest..self.parts.len() {
            if self.parts[j].0.is_none() {
                continue;
            }
            if self.narrow(j) {
                narrow_open += 1;
                if narrow_open >= depth {
                    return 0;
                }
            } else {
                first_wide = Some(j);
                break;
            }
        }
        let Some(idx) = first_wide else {
            return 0;
        };
        self.refine(idx, depth.saturating_sub(narrow_open))
    }

    /// Which parts may be asked for now. Below the bound every open part; at it the lowest open part
    /// and the open narrow parts just above it, at most `depth` of them in all, so the slots
    /// held above the lowest part grow by at most `depth` answers past the bound.
    fn window(&self, bound: usize, depth: usize) -> Vec<bool> {
        let mut ok = vec![false; self.parts.len()];
        let Some(lowest) = self.parts.iter().position(|p| p.0.is_some()) else {
            return ok;
        };
        if self.held < bound {
            for (o, p) in ok.iter_mut().zip(&self.parts) {
                *o = p.0.is_some();
            }
            return ok;
        }
        ok[lowest] = true;
        let mut n = 1;
        for (j, o) in ok.iter_mut().enumerate().skip(lowest + 1) {
            if n >= depth {
                break;
            }
            if self.parts[j].0.is_none() {
                continue;
            }
            if !self.narrow(j) {
                break;
            }
            *o = true;
            n += 1;
        }
        ok
    }

    /// Takes `slots` for the part that ends at `limit`, its cursor now `next`, and gives back, in
    /// key order, every slot of the parts that are now in line: the parts from the lowest up to
    /// and with the first one still open.
    fn take(
        &mut self,
        limit: B256,
        next: Option<B256>,
        slots: Vec<(B256, U256)>,
    ) -> Vec<(B256, U256)> {
        if let Some(i) = self.parts.iter().position(|p| p.1 == limit) {
            self.parts[i].0 = next;
            self.parts[i].2 = false;
            self.held += slots.len();
            self.early[i].extend(slots);
        }
        let mut out = Vec::new();
        for (p, e) in self.parts.iter().zip(self.early.iter_mut()) {
            self.held -= e.len();
            // `append` leaves the drained vector's capacity in place. Parts finish out of
            // order, so that capacity would stay until the account ends and grow with every
            // slot already handed to the store. Move the slots out and drop the buffer.
            let mut drained = std::mem::take(e);
            out.append(&mut drained);
            if p.0.is_some() {
                break;
            }
        }
        out
    }

    /// Takes `slots` for the part ending at `limit`, updates its cursor to `next`, and returns
    /// `slots` immediately without holding them in `early`. Used when the store reorders and
    /// bounds slots on its own ([`Backend::streams_chunk_slots`]), so split accounts stay fully
    /// pipelined with zero `early` memory.
    fn take_streaming(
        &mut self,
        limit: B256,
        next: Option<B256>,
        slots: Vec<(B256, U256)>,
    ) -> Vec<(B256, U256)> {
        if let Some(i) = self.parts.iter().position(|p| p.1 == limit) {
            self.parts[i].0 = next;
            self.parts[i].2 = false;
        }
        slots
    }

    /// Updates [`Self::width`] from a chunk answer covering `[origin, last]` (when `more` is true)
    /// or `[origin, limit]` (when `more` is false and the chunk finished below half the budget).
    /// Scaling the observed key span to 90% of `request_bytes` prevents a rate-limited or partial
    /// answer from poisoning `width` downward for fast peers, leaves headroom against key-density
    /// variance so narrow chunks avoid tiny-tail round trips, and lets sparse regions widen back
    /// up after a dense region.
    fn observe_width(
        &mut self,
        origin: B256,
        limit: B256,
        last: Option<B256>,
        more: bool,
        slot_bytes: u64,
        request_bytes: u64,
    ) {
        if slot_bytes == 0 || request_bytes == 0 {
            return;
        }
        let target = request_bytes.saturating_mul(CHUNK_WIDTH_FILL_NUM) / CHUNK_WIDTH_FILL_DEN;
        if target == 0 {
            return;
        }
        let scale_span = |span: U256, bytes: u64| -> U256 {
            let scaled = if bytes < target {
                let ratio = target / bytes;
                let rem = target % bytes;
                let main = span.saturating_mul(U256::from(ratio));
                let frac = (span / U256::from(bytes)).saturating_mul(U256::from(rem));
                main.saturating_add(frac)
            } else {
                let q = span / U256::from(bytes);
                let r = span % U256::from(bytes);
                q.saturating_mul(U256::from(target))
                    .saturating_add(r.saturating_mul(U256::from(target)) / U256::from(bytes))
            };
            scaled.max(U256::from(1u8))
        };
        if more {
            let Some(l) = last else {
                return;
            };
            let span = U256::from_be_bytes(l.0)
                .saturating_sub(U256::from_be_bytes(origin.0))
                .saturating_add(U256::from(1u8));
            self.width = Some(scale_span(span, slot_bytes));
        } else if slot_bytes < request_bytes / 2 {
            let Some(prev) = self.width else {
                return;
            };
            let chunk_span = U256::from_be_bytes(limit.0)
                .saturating_sub(U256::from_be_bytes(origin.0))
                .saturating_add(U256::from(1u8));
            if chunk_span <= prev.saturating_mul(U256::from(2u8)) {
                let est = scale_span(chunk_span, slot_bytes);
                let capped = prev.saturating_mul(U256::from(2u8));
                if est > prev {
                    self.width = Some(est.min(capped));
                }
            }
        }
    }

    /// The store's cursor of the account: the start of its lowest open part.
    fn cursor(&self) -> Option<B256> {
        self.parts.iter().find_map(|p| p.0)
    }
}

/// A bulk storage request of the heal escalation: one run of an account from an origin, or one
/// chunk `[origin, limit]` of a split account.
#[derive(Clone, Copy, Debug)]
enum HealBulkJob {
    Run(B256, B256),
    Chunk(B256, B256, B256),
}

/// A heal front: (account, trie path, node hash) per missing node.
type HealFront = Vec<(Option<B256>, Nibbles, B256)>;

/// One checked answer of an escalated account fetched as one run: its slots and the next
/// origin (absent once the account is complete).
type HealRunAnswer = (Vec<(B256, U256)>, Option<B256>);
use xone_primitives::WideBalanceError;
use xone_state::Account;

use crate::{
    codec::{
        self, GetAccountRange, GetByteCodes, GetStorageRanges, GetTrieNodes, Message,
        MAX_PROOF_NODES,
    },
    mpt::{self, compact, NodeError, Trie},
    proof::{verify_range, ProofError},
    server::hashed_root,
};

/// Why one exchange failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerError {
    #[error("timeout")]
    Timeout,
    #[error("disconnected")]
    Disconnected,
    /// The answer was empty: the peer does not have the state at the requested root (pruned, or
    /// not synced that far). geth marks such a peer stateless (`sync.go:2565`).
    #[error("the peer has no data for the request")]
    Unavailable,
}

/// A bad answer. Reported to the source (which may score or drop the peer) and retried.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error("peer: {0}")]
    Peer(#[from] PeerError),
    #[error("proof: {0}")]
    Proof(#[from] ProofError),
    #[error("bad response: {0}")]
    Bad(&'static str),
    /// A proven leaf above the legal balance (a fatal error, not a retry).
    #[error("account {0} has an illegal balance: {1}")]
    Balance(B256, WideBalanceError),
    /// The backend could not keep a row (a fatal error, not a retry).
    #[error("store: {0}")]
    Store(String),
}

/// A [`Backend`] that could not read or write.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct StoreError(pub String);

impl From<StoreError> for Fault {
    fn from(e: StoreError) -> Self {
        Fault::Store(e.0)
    }
}

impl From<StoreError> for SyncError {
    fn from(e: StoreError) -> Self {
        SyncError::Fault(Fault::Store(e.0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    /// Every attempt got an empty answer: replace the pivot ([`StateStore::set_root`]) and run
    /// again.
    #[error("no peer can serve the state at the pivot root; replace the pivot")]
    Unavailable,
    #[error("peer failed: {0}")]
    Peer(PeerError),
    #[error("{0}")]
    Fault(Fault),
    #[error("trie: {0}")]
    Node(#[from] NodeError),
    #[error("state root {got} after the download, expected {want}")]
    Root { got: B256, want: B256 },
    #[error("sync is not complete: {0}")]
    Incomplete(Incomplete),
}

/// One request and its answer. The source picks the peer, frames the message (the RLPx offset of
/// snap/1 is 16 plus the eth length), applies the timeout, and decodes the answer.
pub trait PeerSource {
    fn exchange(&mut self, req: Message) -> Result<Message, PeerError>;
    /// A bad answer, for scoring. The default ignores it.
    fn report(&mut self, _fault: &Fault) {}
    /// A bad answer to request `shard` of the last [`PeerSource::exchange_many`], for
    /// scoring the peer that request went to. The default is [`PeerSource::report`].
    fn report_shard(&mut self, _shard: usize, fault: &Fault) {
        self.report(fault)
    }
    /// Several requests at once, each to a distinct peer when the source can.
    /// The default runs them one after another.
    fn exchange_many(&mut self, reqs: Vec<Message>) -> Vec<Result<Message, PeerError>> {
        reqs.into_iter().map(|r| self.exchange(r)).collect()
    }
    /// Requests the source keeps in flight at once with [`PeerSource::submit`] and
    /// [`PeerSource::poll`] (one per idle snap peer, geth `sync.go` assigns every idle
    /// peer). 1 (the default) means one request after another through [`PeerSource::exchange`].
    fn depth(&self) -> usize {
        1
    }
    /// Queues `req` for the first idle peer. Called only when [`PeerSource::depth`] is above 1.
    fn submit(&mut self, _req: Message) {}
    /// The next finished request, by its id: an answer, or why there is none (a deadline, a
    /// disconnect, no peer that has the data). Blocks until one is there; `None` when nothing is in
    /// flight. A request that timed out was already handed to another peer when one was left.
    fn poll(&mut self) -> Option<(u64, Result<Message, PeerError>)> {
        None
    }
    /// Non-blocking [`PeerSource::poll`]: dispatches queued requests and returns one finished
    /// request if an answer is already ready. The default returns `None`.
    fn try_poll(&mut self) -> Option<(u64, Result<Message, PeerError>)> {
        None
    }
    /// A bad answer to request `id` of [`PeerSource::submit`], for scoring the peer it came from.
    /// The default is [`PeerSource::report`].
    fn report_request(&mut self, _id: u64, fault: &Fault) {
        self.report(fault)
    }
    /// Drops every request still queued or in flight (a phase ended or failed); late answers to
    /// them are ignored.
    fn cancel(&mut self) {}
    /// Whether a connected peer shares xpre/3 state chunks. The default has none, so the
    /// download is snap/1 only.
    fn has_state_chunks(&self) -> bool {
        false
    }
    /// Maximum concurrent xpre/3 chunk requests this source can keep in flight across peers.
    /// Defaults to 1 when [`Self::has_state_chunks`] is true (serial [`Self::state_chunks`]).
    fn chunk_depth(&self) -> usize {
        usize::from(self.has_state_chunks())
    }
    /// One xpre/3 chunk exchange with a chunk peer that has not failed a chunk check in this
    /// download. The default has no chunk peer.
    fn state_chunks(
        &mut self,
        _req: &crate::chunks::GetStateChunks,
    ) -> Result<crate::chunks::StateChunks, PeerError> {
        Err(PeerError::Unavailable)
    }
    /// Queues one xpre/3 chunk request for parallel dispatch when [`Self::chunk_depth`] > 1.
    fn submit_state_chunks(&mut self, _req: crate::chunks::GetStateChunks) {}
    /// Returns the next completed parallel xpre/3 chunk request `(req_id, result)`, or `None`
    /// when no chunk request is queued or in flight.
    fn poll_state_chunks(
        &mut self,
    ) -> Option<(u64, Result<crate::chunks::StateChunks, PeerError>)> {
        None
    }
    /// Drops any queued or in-flight parallel xpre/3 chunk requests (on completion or fallback).
    fn cancel_state_chunks(&mut self) {}
    /// Scores the peer that answered chunk request `id` with a bad chunk.
    fn chunk_failed_request(&mut self, _id: u64, why: &str) {
        self.chunk_failed(why);
    }
    /// The last chunk answer failed a check: the source gives that peer no further chunk.
    fn chunk_failed(&mut self, _why: &str) {}
    /// A state download attempt starts: the source forgets the chunk peers it set aside in an
    /// earlier attempt, so a peer that was busy or outside its window then is asked again.
    fn chunk_attempt(&mut self) {}
    /// The last request id issued through this source. A driver keeps it for its lifetime,
    /// across pivot moves and restarted downloads.
    fn last_request_id(&self) -> u64 {
        0
    }
    /// Retains the last request id for later calls on this source.
    fn save_last_request_id(&mut self, _id: u64) {}
}

#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// `bytes` of account and storage requests: geth's server answers up to 2 MiB
    /// (`softResponseLimit`, `handler.go:32`; geth's own client asks 512 KiB of each of many peers).
    /// With one request in flight per peer and few snap peers, the larger answer pays the round trip
    /// and the proof a quarter as often.
    pub request_bytes: u64,
    /// Accounts in one storage request (geth: `cap / 1024`, `sync.go:1328`).
    pub storage_accounts: usize,
    /// Chunks the rest of a large account is split into, so several peers fetch it at once (geth
    /// `storageConcurrency`, 16). 1 fetches it in one run of answers.
    pub storage_chunks: usize,
    /// Slots of a split account held above its lowest open part before only narrow parts next to it
    /// are fetched ([`CHUNK_EARLY_SLOTS`]).
    pub chunk_early_slots: usize,
    /// Hashes in one bytecode request: what geth's server looks up at most (`maxCodeLookups`,
    /// `handler.go:36`), within `request_bytes`.
    pub codes: usize,
    /// Paths in one heal request (geth `maxTrieRequestCount`, `sync.go:72`).
    pub nodes: usize,
    /// Consecutive failures of one request after which the run stops.
    pub max_failures: u32,
    /// Consecutive empty answers ("no data") after which the root is given up for a new pivot (two:
    /// the serving peer and the next one, so a slower peer does not carry the download past the
    /// window of a fast one, which a fresh pivot would use again). A
    /// peer that has lost the root gets one request per try from each peer, not eight: some
    /// servers (nethermind) drop a client that keeps asking for a root they no longer hold.
    pub max_empty: u32,
    pub max_heal_rounds: usize,
    /// Independent account ranges in flight at once.
    pub range_workers: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            request_bytes: 2 * 1024 * 1024,
            storage_accounts: 256,
            storage_chunks: 16,
            chunk_early_slots: CHUNK_EARLY_SLOTS,
            codes: 1024,
            nodes: 1024,
            max_failures: 8,
            max_empty: 2,
            max_heal_rounds: 128,
            range_workers: 16,
        }
    }
}

/// Where a run stands. Everything else is derived from the data in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    /// The state root being downloaded.
    pub root: B256,
    /// First account hash not yet downloaded; `None` when the account range is done.
    pub next_account: Option<B256>,
    /// Per account with a storage trie: the next slot hash to ask for, `None` when done. An
    /// account that is absent has not started.
    pub storage_next: BTreeMap<B256, Option<B256>>,
    /// The root the whole download was checked against, once it was.
    pub verified: Option<B256>,
    /// The pivot moved after data was downloaded: the accounts must be reconciled with the new
    /// root before storage is fetched for them.
    pub stale: bool,
    /// Disjoint remaining account ranges `(origin, limit)` downloaded in parallel.
    /// Empty until [`Backend::ensure_account_tasks`] fills it from [`Self::next_account`].
    pub account_ranges: Vec<(B256, B256)>,
}

/// The downloaded state, by hashed key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateStore {
    pub accounts: BTreeMap<B256, Account>,
    /// Slot hash to value, per account hash.
    pub storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    pub codes: BTreeMap<B256, Bytes>,
    pub progress: Progress,
    /// Verified trie nodes and missing-node frontier of the current pivot.
    heal_nodes: HashMap<B256, Bytes>,
    heal_front: Vec<(Option<B256>, Nibbles, B256)>,
}

impl StateStore {
    pub fn new(root: B256) -> Self {
        Self {
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            codes: BTreeMap::new(),
            progress: Progress {
                root,
                next_account: (root != EMPTY_ROOT_HASH).then_some(B256::ZERO),
                storage_next: BTreeMap::new(),
                verified: None,
                stale: false,
                account_ranges: Vec::new(),
            },
            heal_nodes: HashMap::new(),
            heal_front: Vec::new(),
        }
    }

    /// Replaces the pivot. What was downloaded stays: the cursors go on, and the heal pass of the
    /// next run repairs whatever the new root changed (geth does the same, `sync.go:622-700`).
    pub fn set_root(&mut self, root: B256) {
        self.progress.root = root;
        self.progress.verified = None;
        self.progress.stale = !self.accounts.is_empty();
        self.heal_nodes.clear();
        self.heal_front.clear();
        self.progress.account_ranges.clear();
        if root == EMPTY_ROOT_HASH {
            *self = Self::new(root);
        }
    }

    /// The state in a form the test [server](crate::server::Server) answers from.
    #[cfg(feature = "testkit")]
    pub fn snapshot(&self) -> crate::server::Snapshot {
        crate::server::Snapshot::from_hashed(
            self.accounts.clone(),
            &self.storage,
            self.codes.clone(),
        )
    }
}

/// Where a download keeps its rows: [`StateStore`] (memory) or a table store that survives the
/// process and holds a state that does not fit in memory. Every method that changes rows also moves the
/// cursor it belongs to, as one write, so that a store that died between two calls resumes from rows
/// and cursors that agree.
pub trait Backend {
    fn progress(&self) -> &Progress;
    /// What the store holds, for the log.
    fn summary(&self) -> String {
        String::new()
    }
    /// A phase of the run begins (for the log of a store that takes minutes over one).
    fn phase(&mut self, _name: &str) {}
    /// Replaces the pivot (see [`StateStore::set_root`]).
    fn set_root(&mut self, root: B256) -> Result<(), StoreError>;
    /// Stores proven accounts and moves `next_account`.
    fn put_accounts(
        &mut self,
        accounts: Vec<(B256, Account)>,
        next: Option<B256>,
    ) -> Result<(), StoreError>;
    /// Stores proven slots of accounts and moves each account's storage cursor.
    fn put_slots(&mut self, sets: Vec<SlotSet>) -> Result<(), StoreError>;
    fn put_codes(&mut self, codes: Vec<(B256, Bytes)>) -> Result<(), StoreError>;
    /// What the next storage request is about: the origin and up to `max` accounts (account hash and
    /// storage root) whose storage is to download; one partly done account alone, with its origin.
    fn storage_batch(&mut self, max: usize) -> Result<(B256, Vec<(B256, B256)>), StoreError>;
    /// Up to `n` disjoint storage requests for a pipeline: as [`Backend::storage_batch`], each a
    /// `(origin, accounts)`, without any account in `held` (the ones already in flight). The
    /// default gives one request and only when nothing is in flight.
    fn storage_batches(
        &mut self,
        max: usize,
        n: usize,
        held: &HashSet<B256>,
    ) -> Result<Vec<StorageBatch>, StoreError> {
        if n == 0 || !held.is_empty() {
            return Ok(Vec::new());
        }
        let (origin, batch) = self.storage_batch(max)?;
        Ok(if batch.is_empty() {
            Vec::new()
        } else {
            vec![(origin, batch)]
        })
    }
    /// The code hashes some account needs that the store lacks.
    fn missing_codes(&self) -> Result<Vec<B256>, StoreError>;
    /// Rebuild the wanted-code set from the accounts the store holds now. A store that
    /// scans accounts on every lookup can leave this as a no-op.
    fn rebuild_wanted_codes(&self) -> Result<(), StoreError> {
        Ok(())
    }
    /// True when the wanted-code set already matches the accounts the store holds, so a
    /// bytecode failure need not scan again. A store that scans on every lookup is exact.
    fn wanted_codes_exact(&self) -> bool {
        true
    }
    /// Which of `hashes` an effective account still names. The default keeps every hash.
    fn codes_named_by_accounts(&self, hashes: &[B256]) -> Result<Vec<bool>, StoreError> {
        Ok(vec![true; hashes.len()])
    }
    /// Which of `hashes` the store holds.
    fn has_codes(&self, hashes: &[B256]) -> Result<Vec<bool>, StoreError>;
    /// Every downloaded account.
    fn accounts(&self) -> Result<BTreeMap<B256, Account>, StoreError>;
    /// The root of the slots held for `account`; `None` when it has none.
    fn slots_root(&self, account: &B256) -> Result<Option<B256>, StoreError>;
    fn slots(&self, account: &B256) -> Result<BTreeMap<B256, U256>, StoreError>;
    /// After a pivot move: the accounts become `new` (see `Syncer::reconcile`).
    fn reconcile(&mut self, new: BTreeMap<B256, Account>) -> Result<(), StoreError>;
    /// The healed leaves replace the held ones; an account without storage at the root keeps none;
    /// every cursor is done.
    fn heal(
        &mut self,
        accounts: BTreeMap<B256, Account>,
        storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    ) -> Result<(), StoreError>;
    /// snap/2 catch-up: apply block access lists (each already checked against its header)
    /// to the held rows and check the state root against the store's root. `Ok(Some(n))`: `n`
    /// accounts changed and the rows are the state at the root; `Ok(None)`: this store cannot
    /// (the default) or the root did not match and the rows are as they were, so heal instead.
    fn catch_up(&mut self, lists: &[Bytes]) -> Result<Option<usize>, StoreError> {
        let _ = lists;
        Ok(None)
    }
    /// Every cursor is done: the leaves are final.
    fn finish_accounts(&mut self) -> Result<(), StoreError>;
    /// The state root of the held rows.
    fn root(&self) -> Result<B256, StoreError>;
    /// The root of the finished download, for [`Syncer::verify`]. A store that has more to compute
    /// over the same rows (the trie rows of a disk store) does it here, in the one pass that gives
    /// the root, and [`Backend::root`] then answers without another. The default is
    /// [`Backend::root`].
    fn finish_root(&mut self) -> Result<B256, StoreError> {
        self.root()
    }
    /// The held rows are already the state at the pivot root, without hashing every row: the
    /// accounts hash to the root with the storage roots their proofs gave, and every storage range
    /// that was proven (each against its account's storage root) is done. Memory stores hash the rows.
    fn settled(&self) -> Result<bool, StoreError> {
        Ok(self.root()? == self.progress().root)
    }
    /// The held rows hash to `root`.
    fn set_verified(&mut self, root: B256) -> Result<(), StoreError>;
    /// True when the store reorders and bounds storage slots on its own (e.g. a key-order
    /// buffer with sorted disk runs), so split-account chunk slots can stream immediately without
    /// buffering in memory or stalling on the lowest open part.
    fn streams_chunk_slots(&self) -> bool {
        false
    }
    /// Fill [`Progress::account_ranges`] from the remaining account cursor, splitting a fresh
    /// download into `n` disjoint shards.
    fn ensure_account_tasks(&mut self, n: usize) -> Result<(), StoreError> {
        let _ = n;
        Ok(())
    }
    /// Commit a proven account range inside `[origin, limit]`. Keys outside it are refused and
    /// nothing is written. `next` is the next origin of this shard, or `None` when it is done;
    /// `others_done` marks every later shard complete (`verify_range` reported no further entries).
    fn put_account_range(
        &mut self,
        accounts: Vec<(B256, Account)>,
        origin: B256,
        limit: B256,
        next: Option<B256>,
        others_done: bool,
    ) -> Result<(), StoreError> {
        let _ = (origin, limit, others_done);
        self.put_accounts(accounts, next)
    }
    /// Persist verified heal nodes and the missing-node frontier for `root`.
    fn put_heal(
        &mut self,
        _root: B256,
        _nodes: &HashMap<B256, Bytes>,
        _front: &[(Option<B256>, Nibbles, B256)],
    ) -> Result<(), StoreError> {
        Ok(())
    }
    /// Nodes and frontier saved for `root`; empty when none (or a different pivot).
    fn load_heal(&self, _root: B256) -> Result<(HashMap<B256, Bytes>, HealFront), StoreError> {
        Ok((HashMap::new(), Vec::new()))
    }
    fn clear_heal(&mut self) -> Result<(), StoreError> {
        Ok(())
    }

    // ---- bounded heal (a store on disk): reconcile and heal top-down over the held leaves,
    // never the whole state in memory. A memory store keeps the walk of [`Syncer::heal_loop`].

    /// Drops every downloaded row and cursor of this download and starts again at the same root.
    /// Used when state that came from chunks does not hash to the pivot root. The default cannot.
    fn discard_download(&mut self) -> Result<(), StoreError> {
        Err(StoreError("discard: not supported by this store".into()))
    }
    /// The store heals top-down with the methods below.
    fn bounded(&self) -> bool {
        false
    }
    /// The trie root of the held leaves under the nibble path `under` (keys cut to the nibbles after
    /// it): the hash of the node at `under` when the leaves are right. `acct`: a storage trie.
    fn leaf_root(&self, _acct: Option<B256>, _under: &Nibbles) -> Result<B256, StoreError> {
        Err(StoreError("bounded heal: not a disk store".into()))
    }
    /// O(1) cached subtree hash for `(acct, under)` when already known without scanning flat rows.
    fn cached_leaf_root(&self, _acct: Option<B256>, _under: &Nibbles) -> Option<B256> {
        None
    }
    /// Batched [`Self::cached_leaf_root`] for one heal check round. A disk store overrides this
    /// to reuse a single read transaction across the batch.
    fn cached_leaf_roots(&self, paths: &[(Option<B256>, Nibbles)]) -> Vec<Option<B256>> {
        paths
            .iter()
            .map(|(a, p)| self.cached_leaf_root(*a, p))
            .collect()
    }
    /// Whether `account` already holds more than `limit` storage slots locally. Used during heal
    /// to keep trie-node healing instead of wiping and re-downloading a large synced contract.
    fn storage_exceeds_slots(&self, _account: &B256, _limit: usize) -> bool {
        false
    }
    /// Drops held slots and storage cursor for `account` so bulk `GetStorageRanges` can
    /// re-download its storage cleanly during heavy-storage heal escalation.
    fn reset_storage_for_range_sync(&mut self, _account: &B256) -> Result<(), StoreError> {
        Ok(())
    }
    /// Records that `account`'s held storage rows are complete and proven against `storage_root`.
    fn mark_storage_verified(&mut self, _account: &B256, _storage_root: B256) {}
    /// Whether bulk `GetStorageRanges` already downloaded `account` at `storage_root` in this
    /// process. A later heal pass or pivot move then keeps trie-node healing and does not drop
    /// and download that storage again.
    fn bulk_storage_done(&self, _account: &B256, _storage_root: B256) -> bool {
        false
    }
    /// Records a finished bulk storage download of `account` at `storage_root`.
    fn note_bulk_storage_done(&mut self, _account: &B256, _storage_root: B256) {}
    /// A heal pass starts: a store drops what it kept from the checks of an earlier pass,
    /// since the leaves may have changed since.
    fn heal_pass_start(&self) {}
    /// What the store says about the checks of this heal pass, for its last log line.
    fn heal_check_note(&self) -> String {
        String::new()
    }
    /// [`Self::leaf_root`] of each path, in order. A store may hash them on several threads
    /// (one heal pass checked 1.2 M paths in 62 s on one thread).
    fn leaf_roots(&self, paths: &[(Option<B256>, Nibbles)]) -> Result<Vec<B256>, StoreError> {
        paths.iter().map(|(a, p)| self.leaf_root(*a, p)).collect()
    }
    /// The held leaves under `under`, except those under `keep`, become `leaves` (trie leaf values).
    /// An account that goes is dropped with its storage; one whose storage root changes is marked
    /// dirty (its storage is healed at the end).
    fn set_leaves(
        &mut self,
        _acct: Option<B256>,
        _under: &Nibbles,
        _keep: Option<&Nibbles>,
        _leaves: Vec<(B256, Vec<u8>)>,
    ) -> Result<(), StoreError> {
        Err(StoreError("bounded heal: not a disk store".into()))
    }
    /// Many [`Backend::set_leaves`] of one heal round, in order. A disk store writes them in one
    /// transaction (one durable commit per fetched node was 90 s of 129 k nodes); the result
    /// is the one the calls one by one give, as the changed paths of a round do not overlap.
    fn set_leaves_many(&mut self, sets: Vec<LeafSet>) -> Result<(), StoreError> {
        for (acct, under, keep, leaves) in sets {
            self.set_leaves(acct, &under, keep.as_ref(), leaves)?;
        }
        Ok(())
    }
    /// Dirty accounts with their storage root now.
    fn dirty(&self) -> Result<Vec<(B256, B256)>, StoreError> {
        Ok(Vec::new())
    }
    /// The storage of `acct` is healed.
    fn clean(&mut self, _acct: &B256) -> Result<(), StoreError> {
        Ok(())
    }
    /// The storage of every account in `accts` is healed (one write for all in a disk store).
    fn clean_many(&mut self, accts: &[B256]) -> Result<(), StoreError> {
        accts.iter().try_for_each(|a| self.clean(a))
    }
    /// The accounts are the accounts of the root (the pivot move is reconciled).
    fn reconciled(&mut self) -> Result<(), StoreError> {
        Err(StoreError("bounded heal: not a disk store".into()))
    }
}

/// Trie levels the bounded heal fetches without comparing for the account trie (16^3 nodes at
/// most above it).
const BLIND_DEPTH: usize = 4;
/// Blind trie levels for storage tries: depths 1 and 2 are fetched without hashing (at most
/// 16 + 256 nodes), and depth 3 subtrees are compared against local leaves before any heavy
/// storage escalation decision.
const STORAGE_BLIND_DEPTH: usize = 3;
/// Pending storage heal paths for a single account at which top-down trie heal escalates that
/// account to bulk `GetStorageRanges` sync instead of per-node `GetTrieNodes` requests.
pub const HEAVY_STORAGE_HEAL_THRESHOLD: usize = 512;
/// Ratio of locally held slots to differing heal paths above which trie-node healing beats
/// wiping and re-downloading the whole storage trie via bulk `GetStorageRanges`.
const BULK_REDOWNLOAD_SLOT_MULTIPLIER: usize = 32;
/// Minimum local slot probe floor before skipping bulk re-download for a synced contract.
const BULK_REDOWNLOAD_MIN_SLOTS: usize = 16_384;
/// Upper bound on the local slot probe so the check stays O(1) ms even on huge contracts.
const BULK_REDOWNLOAD_MAX_PROBE: usize = 65_536;

/// The slots of one account that a storage response gave, and the cursor after them.
pub type SlotSet = (B256, Vec<(B256, U256)>, Option<B256>);

/// The arguments of one [`Backend::set_leaves`]: the account (`None`: the account trie), the path,
/// the path whose leaves stay, and the new leaves.
pub type LeafSet = (
    Option<B256>,
    HealNibbles,
    Option<HealNibbles>,
    Vec<(B256, Vec<u8>)>,
);

impl Backend for StateStore {
    fn progress(&self) -> &Progress {
        &self.progress
    }

    fn discard_download(&mut self) -> Result<(), StoreError> {
        *self = Self::new(self.progress.root);
        Ok(())
    }

    fn summary(&self) -> String {
        let slots: usize = self.storage.values().map(BTreeMap::len).sum();
        format!(
            "{} accounts, {slots} slots, {} codes",
            self.accounts.len(),
            self.codes.len()
        )
    }

    fn set_root(&mut self, root: B256) -> Result<(), StoreError> {
        StateStore::set_root(self, root);
        Ok(())
    }

    fn put_accounts(
        &mut self,
        accounts: Vec<(B256, Account)>,
        next: Option<B256>,
    ) -> Result<(), StoreError> {
        self.accounts.extend(accounts);
        self.progress.next_account = next;
        if next.is_none() {
            self.progress.account_ranges.clear();
        }
        Ok(())
    }

    fn ensure_account_tasks(&mut self, n: usize) -> Result<(), StoreError> {
        if self.progress.account_ranges.is_empty() {
            if let Some(next) = self.progress.next_account {
                self.progress.account_ranges = init_account_ranges(next, n);
            }
        }
        Ok(())
    }

    fn put_account_range(
        &mut self,
        accounts: Vec<(B256, Account)>,
        origin: B256,
        limit: B256,
        next: Option<B256>,
        others_done: bool,
    ) -> Result<(), StoreError> {
        advance_account_range(&mut self.progress, origin, limit, next, others_done)?;
        self.accounts.extend(accounts);
        Ok(())
    }

    fn put_slots(&mut self, sets: Vec<SlotSet>) -> Result<(), StoreError> {
        for (acct, slots, next) in sets {
            self.storage.entry(acct).or_default().extend(slots);
            self.progress.storage_next.insert(acct, next);
        }
        Ok(())
    }

    fn put_codes(&mut self, codes: Vec<(B256, Bytes)>) -> Result<(), StoreError> {
        self.codes.extend(codes);
        Ok(())
    }

    fn storage_batch(&mut self, max: usize) -> Result<(B256, Vec<(B256, B256)>), StoreError> {
        let mut batch = Vec::new();
        for (h, a) in &self.accounts {
            if a.storage_root == EMPTY_ROOT_HASH {
                continue;
            }
            match self.progress.storage_next.get(h) {
                Some(None) => {}
                Some(Some(o)) if batch.is_empty() => return Ok((*o, vec![(*h, a.storage_root)])),
                Some(Some(_)) => {}
                None => {
                    batch.push((*h, a.storage_root));
                    if batch.len() >= max {
                        break;
                    }
                }
            }
        }
        Ok((B256::ZERO, batch))
    }

    fn storage_batches(
        &mut self,
        max: usize,
        n: usize,
        held: &HashSet<B256>,
    ) -> Result<Vec<StorageBatch>, StoreError> {
        let (mut out, mut batch) = (Vec::new(), Vec::new());
        for (h, a) in &self.accounts {
            if out.len() >= n {
                break;
            }
            if a.storage_root == EMPTY_ROOT_HASH || held.contains(h) {
                continue;
            }
            match self.progress.storage_next.get(h) {
                Some(None) => {}
                Some(Some(o)) => out.push((*o, vec![(*h, a.storage_root)])),
                None => {
                    batch.push((*h, a.storage_root));
                    if batch.len() >= max {
                        out.push((B256::ZERO, std::mem::take(&mut batch)));
                    }
                }
            }
        }
        if !batch.is_empty() && out.len() < n {
            out.push((B256::ZERO, batch));
        }
        Ok(out)
    }

    fn missing_codes(&self) -> Result<Vec<B256>, StoreError> {
        let mut seen = HashSet::new();
        Ok(self
            .accounts
            .values()
            .map(|a| a.code_hash)
            .filter(|h| *h != KECCAK256_EMPTY && !self.codes.contains_key(h) && seen.insert(*h))
            .collect())
    }

    fn has_codes(&self, hashes: &[B256]) -> Result<Vec<bool>, StoreError> {
        Ok(hashes.iter().map(|h| self.codes.contains_key(h)).collect())
    }

    fn accounts(&self) -> Result<BTreeMap<B256, Account>, StoreError> {
        Ok(self.accounts.clone())
    }

    fn slots_root(&self, account: &B256) -> Result<Option<B256>, StoreError> {
        Ok(self.storage.get(account).map(|s| {
            xone_state::trie::root_of_hashed(s.iter().map(|(h, v)| (*h, alloy_rlp::encode(v))))
        }))
    }

    fn slots(&self, account: &B256) -> Result<BTreeMap<B256, U256>, StoreError> {
        // no slots held is an empty map (a typed absence would make the caller test twice)
        Ok(self
            .storage
            .get(account)
            .cloned()
            .unwrap_or_else(BTreeMap::new))
    }

    fn reset_storage_for_range_sync(&mut self, account: &B256) -> Result<(), StoreError> {
        self.storage.remove(account);
        self.progress.storage_next.remove(account);
        Ok(())
    }

    fn reconcile(&mut self, new: BTreeMap<B256, Account>) -> Result<(), StoreError> {
        for (h, a) in &new {
            if self
                .accounts
                .get(h)
                .is_some_and(|o| o.storage_root != a.storage_root)
            {
                self.storage.remove(h);
                self.progress.storage_next.remove(h);
            }
        }
        self.storage.retain(|h, _| new.contains_key(h));
        self.progress
            .storage_next
            .retain(|h, _| new.contains_key(h));
        self.accounts = new;
        self.progress.stale = false;
        Ok(())
    }

    fn heal(
        &mut self,
        accounts: BTreeMap<B256, Account>,
        storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    ) -> Result<(), StoreError> {
        self.accounts = accounts;
        self.storage.extend(storage);
        // an account without storage at the root keeps none
        let accounts = &self.accounts;
        self.storage.retain(|h, _| {
            accounts
                .get(h)
                .is_some_and(|a| a.storage_root != EMPTY_ROOT_HASH)
        });
        self.finish_accounts()
    }

    fn catch_up(&mut self, lists: &[Bytes]) -> Result<Option<usize>, StoreError> {
        let root = self.progress.root;
        match crate::access::catch_up(self, lists, root) {
            Ok(n) => {
                self.progress.stale = false;
                self.heal_nodes.clear();
                self.heal_front.clear();
                Ok(Some(n))
            }
            Err(_) => Ok(None),
        }
    }

    fn finish_accounts(&mut self) -> Result<(), StoreError> {
        let p = &mut self.progress;
        p.next_account = None;
        p.storage_next = self
            .accounts
            .iter()
            .filter(|(_, a)| a.storage_root != EMPTY_ROOT_HASH)
            .map(|(h, _)| (*h, None))
            .collect();
        Ok(())
    }

    fn root(&self) -> Result<B256, StoreError> {
        Ok(hashed_root(&self.accounts, &self.storage))
    }

    fn set_verified(&mut self, root: B256) -> Result<(), StoreError> {
        self.progress.verified = Some(root);
        Ok(())
    }

    fn put_heal(
        &mut self,
        root: B256,
        nodes: &HashMap<B256, Bytes>,
        front: &[(Option<B256>, Nibbles, B256)],
    ) -> Result<(), StoreError> {
        if root != self.progress.root {
            return Ok(());
        }
        self.heal_nodes = nodes.clone();
        self.heal_front = front.to_vec();
        Ok(())
    }

    fn load_heal(
        &self,
        root: B256,
    ) -> Result<(HashMap<B256, Bytes>, Vec<(Option<B256>, Nibbles, B256)>), StoreError> {
        if root != self.progress.root {
            return Ok((HashMap::new(), Vec::new()));
        }
        Ok((self.heal_nodes.clone(), self.heal_front.clone()))
    }

    fn clear_heal(&mut self) -> Result<(), StoreError> {
        self.heal_nodes.clear();
        self.heal_front.clear();
        Ok(())
    }
}

/// The result of one walk of the tries.
struct Walked {
    accounts: BTreeMap<B256, Account>,
    storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    /// The account whose storage trie the node belongs to (`None`: the account trie), its path
    /// and its hash.
    missing: Vec<(Option<B256>, Nibbles, B256)>,
}

/// On-disk frontier of the heal pass, keyed by pivot root.
pub fn enc_heal_front(root: B256, front: &[(Option<B256>, Nibbles, B256)]) -> Vec<u8> {
    let mut v = root.to_vec();
    let n = u32::try_from(front.len()).unwrap_or(u32::MAX);
    v.extend_from_slice(&n.to_be_bytes());
    for (acct, path, h) in front.iter().take(usize::try_from(n).unwrap_or(usize::MAX)) {
        match acct {
            None => v.push(0),
            Some(a) => {
                v.push(1);
                v.extend_from_slice(a.as_slice());
            }
        }
        let c = compact(path);
        let len = u8::try_from(c.len()).unwrap_or(u8::MAX);
        v.push(len);
        v.extend_from_slice(&c[..usize::from(len)]);
        v.extend_from_slice(h.as_slice());
    }
    v
}

pub fn dec_heal_front(b: &[u8]) -> Option<(B256, HealFront)> {
    let root = B256::try_from(b.get(..32)?).ok()?;
    let n = u32::from_be_bytes(b.get(32..36)?.try_into().ok()?);
    let mut at = 36;
    // an entry takes at least 34 bytes (tag, path length, hash), so a corrupt count
    // cannot reserve more than the record holds
    let mut out = Vec::with_capacity(usize::try_from(n).unwrap_or(0).min(b.len() / 34));
    for _ in 0..n {
        let tag = *b.get(at)?;
        at += 1;
        let acct = if tag == 0 {
            None
        } else if tag == 1 {
            let a = B256::try_from(b.get(at..at + 32)?).ok()?;
            at += 32;
            Some(a)
        } else {
            return None;
        };
        let len = usize::from(*b.get(at)?);
        at += 1;
        let path = mpt::from_compact(b.get(at..at + len)?)?;
        at += len;
        let h = B256::try_from(b.get(at..at + 32)?).ok()?;
        at += 32;
        out.push((acct, path, h));
    }
    Some((root, out))
}

/// Paths in one `GetTrieNodes` request of `missing` paths: `nodes` paths, unless batches of
/// that size would leave part of a pipeline of `depth` requests idle. Then the paths are split
/// evenly into `depth` requests (one path at least), so every idle peer gets requests.
fn node_step(missing: usize, nodes: usize, depth: usize) -> usize {
    let nodes = nodes.max(1);
    if missing == 0 || missing.div_ceil(nodes) >= depth.max(1) {
        nodes
    } else {
        missing.div_ceil(depth.max(1)).clamp(1, nodes)
    }
}

struct Syncer<'a, P, B> {
    store: &'a mut B,
    src: &'a mut P,
    cfg: &'a Config,
    id: u64,
    /// Nodes fetched by the heal pass, by hash.
    healed: HashMap<B256, Bytes>,
    /// Accounts in the next storage request: starts at the configured count and doubles, up to
    /// the server lookup bound, after an answer whose accounts ended below the byte budget.
    storage_accounts: usize,
    /// `GetTrieNodes` requests sent, retries included, for the heal log.
    node_reqs: u64,
    /// Scan time, fetch time and missing-code count of the codes pass now running.
    codes_split: std::cell::Cell<Option<(std::time::Duration, std::time::Duration, usize)>>,
    /// Which codes pass is running: 1 after storage, 2 after heal.
    codes_passes: u32,
}

/// Downloads the state at `store.progress.root` from `src`, heals it, and checks the root.
/// Returns once `store.progress.verified` is the root. Run it again after any error: it
/// continues from the store.
pub fn sync<P: PeerSource, B: Backend>(
    store: &mut B,
    src: &mut P,
    cfg: &Config,
) -> Result<(), SyncError> {
    sync_with(store, src, cfg, None)
}

/// The blocks between the oldest row a store holds and its root, in order, as (block hash,
/// `blockAccessListHash` of its header): what snap/2 catch-up fetches (EIP-8189).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessPlan {
    pub blocks: Vec<(B256, B256)>,
}

/// Whether a download is finished and only stale (the pivot moved after the last range was
/// stored): the case where access lists replace reconcile and heal.
pub fn access_ready(p: &Progress) -> bool {
    p.stale
        && p.next_account.is_none()
        && p.account_ranges.is_empty()
        && p.storage_next.values().all(Option::is_none)
}

/// Access lists in one `GetAccessLists` request.
const ACCESS_LISTS_PER_REQUEST: usize = 64;

/// [`sync`] with a snap/2 plan. When the pivot moved over a finished download (the cursors are
/// done, only the rows are stale), the lists of `plan` replace the reconcile and heal passes:
/// fetched from the source, each checked against its header hash, applied, and the root checked.
/// Any failure there falls back to the snap/1 passes over the same rows.
pub fn sync_with<P: PeerSource, B: Backend>(
    store: &mut B,
    src: &mut P,
    cfg: &Config,
    plan: Option<&AccessPlan>,
) -> Result<(), SyncError> {
    // xpre/3: large compressed chunks from peers that share it, before the snap/1 phases. A
    // chunk is not proven, so heal and the root check still run; a root that does not match
    // discards the download and runs snap/1 again without chunks.
    src.chunk_attempt();
    let mut id = src.last_request_id();
    let downloaded = crate::chunksync::download_sharded(store, src, &mut id, cfg.range_workers);
    src.save_last_request_id(id);
    let st = downloaded.map_err(SyncError::from)?;
    let chunked = st.chunks > 0;
    if chunked {
        let suffix = if st.switched_to_snap1 {
            let tenths = st.measured_bps.unwrap_or(0).saturating_mul(10) / (1024 * 1024);
            format!(
                ", switched to snap/1 ({}.{} MiB/s decoded)",
                tenths / 10,
                tenths % 10
            )
        } else if st.complete {
            String::new()
        } else {
            ", the rest over snap/1".into()
        };
        eprintln!(
            "snap: state chunks: {} chunks, {} bytes wire, {} bytes decoded, {} codes fetched, {} fallbacks to snap/1{suffix}",
            st.chunks, st.wire, st.decoded, st.codes_fetched, st.fallbacks
        );
    } else {
        let why = st
            .skip_reason
            .map_or("zero_chunks_downloaded", |r| r.as_str());
        eprintln!(
            "snap: state chunks: skipped ({why}, fallbacks={})",
            st.fallbacks
        );
    }
    let r = sync_phases(store, src, cfg, plan, &mut id);
    if chunked && matches!(r, Err(SyncError::Root { .. })) && store.discard_download().is_ok() {
        eprintln!("snap: state root differs after chunks; downloading again over snap/1");
        return sync_phases(store, src, cfg, plan, &mut id);
    }
    r
}

fn sync_phases<P: PeerSource, B: Backend>(
    store: &mut B,
    src: &mut P,
    cfg: &Config,
    plan: Option<&AccessPlan>,
    id: &mut u64,
) -> Result<(), SyncError> {
    let mut s = Syncer {
        store,
        src,
        cfg,
        // Continue the source counter so a late reply to a cancelled
        // bytecode request cannot match a later request that reused its id.
        id: *id,
        healed: HashMap::new(),
        storage_accounts: cfg.storage_accounts,
        node_reqs: 0,
        codes_split: std::cell::Cell::new(None),
        codes_passes: 0,
    };
    let result = (|| -> Result<(), SyncError> {
        if let Some(plan) = plan {
            s.access_catch_up(plan)?;
        }
        let pipelined = s.depth() > 1 && !s.store.progress().stale;
        crate::gauge::phase("accounts");
        s.store.phase("accounts");
        if pipelined {
            s.download_pipelined()?;
        } else {
            s.accounts()?;
        }
        crate::gauge::phase("reconcile");
        s.store.phase("reconcile");
        s.reconcile()?;
        crate::gauge::phase("storage");
        s.store.phase("storage");
        if !pipelined {
            s.storage()?;
        }
        crate::gauge::phase("codes");
        s.store.phase("codes");
        s.codes()?;
        crate::gauge::phase("heal");
        s.store.phase("heal");
        s.heal()?;
        crate::gauge::phase("codes after heal");
        s.store.phase("codes after heal");
        s.codes()?;
        crate::gauge::phase("verify");
        s.store.phase("verify");
        let done = s.verify();
        if done.is_ok() {
            crate::gauge::idle();
        }
        done
    })();
    *id = s.id;
    s.src.save_last_request_id(s.id);
    result
}

#[cfg(test)]
thread_local! {
    /// Makes the next root check on this test thread fail once, to exercise a discarded download.
    pub(crate) static FAIL_VERIFY_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Slot hash to value.
pub type Slots = BTreeMap<B256, U256>;

/// One account and its whole storage at `root`, every range proven: the account by the range
/// proof of its single key (an absent account is `Ok(None)`, proven absent), then its slots
/// against its storage root, and the root of the slots computed again at the end. Used for the
/// 0x88 state at a gap block (`spec/snap/pivot.md`), where only one contract is needed.
pub fn account_at<P: PeerSource>(
    src: &mut P,
    cfg: &Config,
    root: B256,
    hash: B256,
) -> Result<Option<(Account, Slots)>, SyncError> {
    let mut id = src.last_request_id();
    let result = account_at_with(src, cfg, root, hash, &mut id);
    src.save_last_request_id(id);
    result
}

fn account_at_with<P: PeerSource>(
    src: &mut P,
    cfg: &Config,
    root: B256,
    hash: B256,
    counter: &mut u64,
) -> Result<Option<(Account, Slots)>, SyncError> {
    let mut store = StateStore::new(root);
    store.progress.next_account = None;
    let id = *counter;
    let mut s = Syncer {
        store: &mut store,
        src,
        cfg,
        id,
        healed: HashMap::new(),
        storage_accounts: cfg.storage_accounts,
        node_reqs: 0,
        codes_split: std::cell::Cell::new(None),
        codes_passes: 0,
    };
    let mut found = None;
    let retried = s.retry(|s| {
        found = s.one_account(hash)?;
        Ok(())
    });
    *counter = s.id;
    retried?;
    let Some(acc) = found else { return Ok(None) };
    s.store.accounts.insert(hash, acc.clone());
    let stored = s.storage();
    *counter = s.id;
    stored?;
    // no entry: the account has no storage; the root check below holds either way
    let slots: Slots = store.storage.remove(&hash).into_iter().flatten().collect();
    let got =
        xone_state::trie::root_of_hashed(slots.iter().map(|(k, v)| (*k, alloy_rlp::encode(v))));
    if got != acc.storage_root {
        return Err(SyncError::Root {
            got,
            want: acc.storage_root,
        });
    }
    Ok(Some((acc, slots)))
}

fn inc(h: B256) -> Option<B256> {
    U256::from_be_bytes(h.0)
        .checked_add(U256::from(1u8))
        .map(|v| B256::from(v.to_be_bytes::<32>()))
}

/// Even splits of the 256-bit account-hash space into at most 32 inclusive `[origin, limit]` ranges.
pub fn split_account_space(n: usize) -> Vec<(B256, B256)> {
    let n = n.clamp(1, 32).next_power_of_two();
    if n <= 1 {
        return vec![(B256::ZERO, B256::repeat_byte(0xff))];
    }
    let bits = n.trailing_zeros();
    let step = U256::from(1u8) << (256 - bits);
    (0..n)
        .map(|i| {
            let origin = B256::from((step * U256::from(i)).to_be_bytes::<32>());
            let limit = if i + 1 == n {
                B256::repeat_byte(0xff)
            } else {
                B256::from((step * U256::from(i + 1) - U256::from(1u8)).to_be_bytes::<32>())
            };
            (origin, limit)
        })
        .collect()
}

pub fn enc_account_ranges(ranges: &[(B256, B256)]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + ranges.len() * 64);
    let n = u32::try_from(ranges.len()).unwrap_or(u32::MAX);
    v.extend_from_slice(&n.to_be_bytes());
    for (o, l) in ranges.iter().take(usize::try_from(n).unwrap_or(usize::MAX)) {
        v.extend_from_slice(o.as_slice());
        v.extend_from_slice(l.as_slice());
    }
    v
}

pub fn dec_account_ranges(b: &[u8]) -> Option<Vec<(B256, B256)>> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?);
    let mut at = 4;
    // an entry takes 64 bytes, so a corrupt count cannot reserve more than the record holds
    let mut out = Vec::with_capacity(usize::try_from(n).unwrap_or(0).min(b.len() / 64));
    for _ in 0..n {
        let o = B256::try_from(b.get(at..at + 32)?).ok()?;
        at += 32;
        let l = B256::try_from(b.get(at..at + 32)?).ok()?;
        at += 32;
        out.push((o, l));
    }
    Some(out)
}

fn init_account_ranges(next: B256, n: usize) -> Vec<(B256, B256)> {
    if next == B256::ZERO {
        split_account_space(n)
    } else {
        vec![(next, B256::repeat_byte(0xff))]
    }
}

pub fn advance_account_range(
    p: &mut Progress,
    origin: B256,
    limit: B256,
    next: Option<B256>,
    others_done: bool,
) -> Result<(), StoreError> {
    if p.account_ranges.is_empty() {
        p.next_account =
            next.filter(|n| *n <= limit)
                .or_else(|| if others_done { None } else { inc(limit) });
        return Ok(());
    }
    let mut next_ranges = Vec::new();
    let mut found = false;
    for (o, l) in &p.account_ranges {
        if *o == origin && *l == limit {
            found = true;
            if let Some(n) = next.filter(|n| *n <= *l) {
                next_ranges.push((n, *l));
            }
        } else if others_done && *o > limit {
            // nothing remains above this shard
        } else {
            next_ranges.push((*o, *l));
        }
    }
    if !found {
        return Err(StoreError("account range was not pending".into()));
    }
    p.account_ranges = next_ranges;
    p.next_account = p.account_ranges.first().map(|(o, _)| *o);
    Ok(())
}

fn slot_value(body: &[u8]) -> Result<U256, Fault> {
    let mut b = body;
    let v = U256::decode(&mut b).map_err(|_| Fault::Bad("slot value is not an integer"))?;
    if !b.is_empty() || v.is_zero() || alloy_rlp::encode(v) != body {
        return Err(Fault::Bad("slot value is not canonical or is zero"));
    }
    Ok(v)
}

fn full_account(leaf: &[u8]) -> Result<Account, Fault> {
    let mut b = leaf;
    let a = Account::decode(&mut b).map_err(|_| Fault::Bad("account leaf"))?;
    if !b.is_empty() {
        return Err(Fault::Bad("account leaf has trailing bytes"));
    }
    Ok(a)
}

/// Most requests a pipeline keeps in flight.
const MAX_DEPTH: usize = 64;

/// The requests of one phase that are out, by request id.
struct Flight<J> {
    jobs: HashMap<u64, J>,
    /// For a source that answers one request at a time: sent when reaped.
    local: VecDeque<Message>,
}

impl<J> Default for Flight<J> {
    fn default() -> Self {
        Self {
            jobs: HashMap::new(),
            local: VecDeque::new(),
        }
    }
}

impl<J> Flight<J> {
    fn len(&self) -> usize {
        self.jobs.len()
    }
}

/// Failures in a row, the limits of [`Syncer::retry`] for requests that overlap: an answer that
/// is good starts the count again.
#[derive(Default)]
struct Streak {
    failures: u32,
    empty: u32,
}

impl Streak {
    fn ok(&mut self) {
        *self = Self::default();
    }

    fn fail(&mut self, fault: Fault, cfg: &Config) -> Result<(), SyncError> {
        self.failures += 1;
        self.empty = if matches!(fault, Fault::Peer(PeerError::Unavailable)) {
            self.empty + 1
        } else {
            0
        };
        if self.empty >= cfg.max_empty {
            return Err(SyncError::Unavailable);
        }
        if self.failures >= cfg.max_failures {
            return Err(match fault {
                Fault::Peer(PeerError::Unavailable) => SyncError::Unavailable,
                Fault::Peer(e) => SyncError::Peer(e),
                f => SyncError::Fault(f),
            });
        }
        Ok(())
    }

    /// Whether counting `fault` now would end the pass.
    fn would_end(&self, fault: &Fault, cfg: &Config) -> bool {
        let failures = self.failures + 1;
        let empty = if matches!(fault, Fault::Peer(PeerError::Unavailable)) {
            self.empty + 1
        } else {
            0
        };
        empty >= cfg.max_empty || failures >= cfg.max_failures
    }
}

impl<P: PeerSource, B: Backend> Syncer<'_, P, B> {
    fn ask(&mut self, mk: impl FnOnce(u64) -> Message) -> Result<Message, Fault> {
        self.id += 1;
        let req = mk(self.id);
        let reply = self.src.exchange(req)?;
        if reply.id() == self.id {
            Ok(reply)
        } else {
            Err(Fault::Bad("response id does not match the request"))
        }
    }

    /// Runs `step` until it succeeds or fails `max_failures` times in a row.
    fn retry(
        &mut self,
        mut step: impl FnMut(&mut Self) -> Result<(), Fault>,
    ) -> Result<(), SyncError> {
        let (mut failures, mut empty) = (0, 0);
        loop {
            let fault = match step(self) {
                Ok(()) => return Ok(()),
                Err(f @ (Fault::Balance(..) | Fault::Store(_))) => return Err(SyncError::Fault(f)),
                Err(f) => f,
            };
            self.src.report(&fault);
            failures += 1;
            empty = if matches!(fault, Fault::Peer(PeerError::Unavailable)) {
                empty + 1
            } else {
                0
            };
            if empty >= self.cfg.max_empty {
                return Err(SyncError::Unavailable);
            }
            if failures >= self.cfg.max_failures {
                return Err(match fault {
                    Fault::Peer(PeerError::Unavailable) => SyncError::Unavailable,
                    Fault::Peer(e) => SyncError::Peer(e),
                    f => SyncError::Fault(f),
                });
            }
        }
    }

    // ---- the request pipeline

    /// Requests in flight at once: what the source offers, 1 for a source that answers one at a time.
    fn depth(&self) -> usize {
        self.src.depth().clamp(1, MAX_DEPTH)
    }

    /// Sends `req`, to be answered by [`Self::reap`], and remembers `job` under its id.
    fn launch<J>(&mut self, f: &mut Flight<J>, req: Message, job: J) {
        f.jobs.insert(req.id(), job);
        if self.src.depth() > 1 {
            self.src.submit(req);
        } else {
            f.local.push_back(req);
        }
    }

    /// The next finished request of `f` with its job: the answer, or the fault that took its
    /// place. Never called with nothing in flight.
    fn reap<J>(&mut self, f: &mut Flight<J>) -> Option<(u64, J, Result<Message, Fault>)> {
        loop {
            let (id, reply) = if let Some(req) = f.local.pop_front() {
                (req.id(), self.src.exchange(req))
            } else {
                match self.src.poll() {
                    Some(x) => x,
                    // the source lost them: every request in flight failed
                    None => (*f.jobs.keys().next()?, Err(PeerError::Disconnected)),
                }
            };
            // an answer to a request that is not (or no longer) in flight is not ours
            let Some(job) = f.jobs.remove(&id) else {
                continue;
            };
            let reply = match reply {
                Ok(m) if m.id() != id => Err(Fault::Bad("response id does not match the request")),
                Ok(m) => Ok(m),
                Err(e) => Err(e.into()),
            };
            return Some((id, job, reply));
        }
    }

    /// Ends a phase: nothing stays queued at the source.
    fn flush<J>(&mut self, f: &mut Flight<J>) {
        f.jobs.clear();
        f.local.clear();
        self.src.cancel();
    }

    /// A failed request of a pipeline: reported against the peer it went to, counted like
    /// [`Self::retry`] counts (the same limits), and an error when the run must stop.
    fn failed(&mut self, id: u64, fault: Fault, streak: &mut Streak) -> Result<(), SyncError> {
        if matches!(fault, Fault::Balance(..) | Fault::Store(_)) {
            return Err(SyncError::Fault(fault));
        }
        self.src.report_request(id, &fault);
        streak.fail(fault, self.cfg)
    }

    // ---- snap/2

    /// Whether the downloaded rows are complete and only stale, then fetch and apply `plan`. A bad
    /// answer is reported to the source and the run goes on with the snap/1 passes; only a store
    /// failure ends it.
    fn access_catch_up(&mut self, plan: &AccessPlan) -> Result<(), SyncError> {
        if !access_ready(self.store.progress()) || plan.blocks.is_empty() {
            return Ok(());
        }
        crate::gauge::phase("access lists");
        self.store.phase("access lists");
        let mut lists = Vec::with_capacity(plan.blocks.len());
        let mut failures = 0;
        while lists.len() < plan.blocks.len() {
            let want = &plan.blocks[lists.len()..];
            let want = &want[..want.len().min(ACCESS_LISTS_PER_REQUEST)];
            self.id += 1;
            match crate::access::fetch(self.src, self.id, want, self.cfg.request_bytes) {
                Ok(got) => lists.extend(got),
                Err(f @ (Fault::Store(_) | Fault::Balance(..))) => return Err(SyncError::Fault(f)),
                Err(f) => {
                    self.src.report(&f);
                    failures += 1;
                    if failures >= self.cfg.max_failures {
                        return Ok(()); // heal instead
                    }
                }
            }
        }
        // the rows are only changed when the root matches afterwards
        if self.store.catch_up(&lists)?.is_some() {
            self.store.finish_accounts()?;
        }
        Ok(())
    }

    // ---- accounts

    fn accounts(&mut self) -> Result<(), SyncError> {
        self.store
            .ensure_account_tasks(self.cfg.range_workers)
            .map_err(SyncError::from)?;
        loop {
            let tasks = self.store.progress().account_ranges.clone();
            if tasks.is_empty() {
                if self.store.progress().next_account.is_some() {
                    self.store
                        .ensure_account_tasks(self.cfg.range_workers)
                        .map_err(SyncError::from)?;
                    if self.store.progress().account_ranges.is_empty() {
                        return Ok(());
                    }
                    continue;
                }
                return Ok(());
            }
            let n = tasks.len().min(self.cfg.range_workers.max(1));
            let batch = tasks[..n].to_vec();
            self.retry(|s| s.account_steps(&batch))?;
        }
    }

    /// One or more disjoint `GetAccountRange` requests, issued together when the source can.
    fn account_steps(&mut self, tasks: &[(B256, B256)]) -> Result<(), Fault> {
        if tasks.len() == 1 {
            return self.account_step(tasks[0].0, tasks[0].1);
        }
        let (root, bytes) = (self.store.progress().root, self.cfg.request_bytes);
        let mut reqs = Vec::with_capacity(tasks.len());
        let mut ids = Vec::with_capacity(tasks.len());
        for &(origin, limit) in tasks {
            self.id += 1;
            ids.push(self.id);
            reqs.push(Message::GetAccountRange(GetAccountRange {
                id: self.id,
                root,
                origin,
                limit,
                bytes,
            }));
        }
        let replies = self.src.exchange_many(reqs);
        let mut failed: Vec<(usize, Fault)> = Vec::new();
        let mut ok = 0u32;
        for (shard, ((&(origin, limit), id), reply)) in
            tasks.iter().zip(ids).zip(replies).enumerate()
        {
            let fault = match reply {
                // the same check as `ask`: a reply that carries another request's id is not an answer to this one
                Ok(Message::AccountRange(r)) if r.id != id => {
                    Fault::Bad("response id does not match the request")
                }
                Ok(Message::AccountRange(r)) => match self.commit_account_range(origin, limit, r) {
                    Ok(_) => {
                        ok += 1;
                        continue;
                    }
                    Err(e) => e,
                },
                Ok(_) => Fault::Bad("not an AccountRange"),
                Err(e) => e.into(),
            };
            // a local store or balance fault ends the sync whatever the other shards did
            if matches!(fault, Fault::Balance(..) | Fault::Store(_)) {
                return Err(fault);
            }
            failed.push((shard, fault));
        }
        if ok == 0 {
            // `retry` reports the returned fault, once per attempt
            return Err(failed
                .pop()
                .map_or(Fault::Bad("no account range"), |(_, f)| f));
        }
        // the round goes on with the committed shards; each failed one is still charged to its
        // peer
        for (shard, f) in &failed {
            self.src.report_shard(*shard, f);
        }
        Ok(())
    }

    /// `OnAccounts`, `sync.go:2516-2620` (the proof check at 2586-2589).
    fn account_step(&mut self, origin: B256, limit: B256) -> Result<(), Fault> {
        let (root, bytes) = (self.store.progress().root, self.cfg.request_bytes);
        let Message::AccountRange(r) = self.ask(|id| {
            Message::GetAccountRange(GetAccountRange {
                id,
                root,
                origin,
                limit,
                bytes,
            })
        })?
        else {
            return Err(Fault::Bad("not an AccountRange"));
        };
        self.commit_account_range(origin, limit, r).map(|_| ())
    }

    fn commit_account_range(
        &mut self,
        origin: B256,
        limit: B256,
        r: crate::codec::AccountRange,
    ) -> Result<Vec<B256>, Fault> {
        if r.accounts.is_empty() && r.proof.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        if r.proof.len() > MAX_PROOF_NODES {
            return Err(Fault::Bad("too many proof nodes"));
        }
        let mut accounts = Vec::with_capacity(r.accounts.len());
        for a in &r.accounts {
            let acc = Account::from_slim_rlp(&a.body).map_err(|_| Fault::Bad("slim account"))?;
            accounts.push((a.hash, acc));
        }
        let keys: Vec<B256> = accounts.iter().map(|(h, _)| *h).collect();
        let values: Vec<Bytes> = accounts.iter().map(|(_, a)| a.rlp().into()).collect();
        let more = verify_range(self.store.progress().root, origin, &keys, &values, &r.proof)?;
        for (h, a) in &accounts {
            a.balance.check_legal().map_err(|e| Fault::Balance(*h, e))?;
        }
        if keys.iter().any(|k| *k < origin) {
            return Err(Fault::Bad(
                "account range starts before the assigned origin",
            ));
        }
        let past = keys.iter().position(|k| *k > limit);
        let (accounts, keys, crossed) = if let Some(i) = past {
            (accounts[..i].to_vec(), keys[..i].to_vec(), true)
        } else {
            (accounts, keys, false)
        };
        let done = crossed || !more;
        let next = keys
            .last()
            .filter(|_| !done)
            .and_then(|k| inc(*k))
            .filter(|k| *k <= limit);
        let mut code_hashes = Vec::new();
        let mut seen_codes = HashSet::new();
        for (_, a) in &accounts {
            if a.code_hash != KECCAK256_EMPTY && seen_codes.insert(a.code_hash) {
                code_hashes.push(a.code_hash);
            }
        }
        let count = accounts.len();
        self.store
            .put_account_range(accounts, origin, limit, next, done && !crossed)?;
        crate::gauge::add_accounts(count);
        Ok(code_hashes)
    }

    /// The account at `hash` alone: a range from `hash` to `hash`, proven.
    fn one_account(&mut self, hash: B256) -> Result<Option<Account>, Fault> {
        let (root, bytes) = (self.store.progress().root, self.cfg.request_bytes);
        let Message::AccountRange(r) = self.ask(|id| {
            Message::GetAccountRange(GetAccountRange {
                id,
                root,
                origin: hash,
                limit: hash,
                bytes,
            })
        })?
        else {
            return Err(Fault::Bad("not an AccountRange"));
        };
        if r.accounts.is_empty() && r.proof.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        if r.proof.len() > MAX_PROOF_NODES {
            return Err(Fault::Bad("too many proof nodes"));
        }
        let mut accounts = Vec::with_capacity(r.accounts.len());
        for a in &r.accounts {
            let acc = Account::from_slim_rlp(&a.body).map_err(|_| Fault::Bad("slim account"))?;
            accounts.push((a.hash, acc));
        }
        let keys: Vec<B256> = accounts.iter().map(|(h, _)| *h).collect();
        let values: Vec<Bytes> = accounts.iter().map(|(_, a)| a.rlp().into()).collect();
        verify_range(root, hash, &keys, &values, &r.proof)?;
        Ok(accounts
            .into_iter()
            .next()
            .filter(|(h, _)| *h == hash)
            .map(|(_, a)| a))
    }

    // ---- storage

    fn download_pipelined(&mut self) -> Result<(), SyncError> {
        let mut f = Flight::default();
        let r = self.storage_flight(&mut f, true);
        self.flush(&mut f);
        r
    }

    fn storage(&mut self) -> Result<(), SyncError> {
        let mut f = Flight::default();
        let r = self.storage_flight(&mut f, false);
        self.flush(&mut f);
        r
    }

    /// Storage requests, up to one per idle peer at once; each answer is proven and stored on its
    /// own, and a request that failed leaves its accounts unstarted for the next one. The rest of a
    /// large account is split into chunks that several peers fetch at once (geth
    /// `storageConcurrency`); the store's cursor of that account is the start of its lowest chunk
    /// still open, so a restart, or the storage trie built below the cursor, never misses a slot.
    ///
    /// Beside them, a quarter of the requests in flight (at least one) fetch the bytecodes, which the
    /// accounts already name (geth fetches both at once): the code phase after it only asks
    /// for what is still missing. A source with one request at a time keeps the phases apart.
    fn storage_flight(
        &mut self,
        f: &mut Flight<Work>,
        overlap_accounts: bool,
    ) -> Result<(), SyncError> {
        let mut streak = Streak::default();
        let mut answers: HashMap<B256, u32> = HashMap::new();
        let mut chunked: BTreeMap<B256, Chunked> = BTreeMap::new();
        let mut accounts_open = if overlap_accounts {
            self.store
                .ensure_account_tasks(self.cfg.range_workers)
                .map_err(SyncError::from)?;
            let open = !self.store.progress().account_ranges.is_empty()
                || self.store.progress().next_account.is_some();
            if !open {
                let phase = "storage";
                crate::gauge::phase(phase);
                self.store.phase(phase);
            }
            open
        } else {
            false
        };
        let mut codes: VecDeque<B256> = if self.depth() > 1 && self.cfg.codes > 0 {
            self.store.missing_codes()?.into()
        } else {
            VecDeque::new()
        };
        let mut known_codes: HashSet<B256> = codes.iter().copied().collect();
        // bad code answers beside the storage: past the limit the code phase takes the rest
        let mut code_faults = 0u32;
        let mut storage_open = true;
        loop {
            let depth = self.depth();
            let bound = self.cfg.chunk_early_slots;
            if accounts_open {
                if self.store.progress().account_ranges.is_empty()
                    && self.store.progress().next_account.is_some()
                {
                    self.store
                        .ensure_account_tasks(self.cfg.range_workers)
                        .map_err(SyncError::from)?;
                }
                let held_accounts: HashSet<(B256, B256)> = f
                    .jobs
                    .values()
                    .filter_map(|w| match w {
                        Work::Account(r) => Some(*r),
                        _ => None,
                    })
                    .collect();
                let max_acct = self.cfg.range_workers.max(1);
                let mut acct_out = held_accounts.len();
                let root = self.store.progress().root;
                let tasks = self.store.progress().account_ranges.clone();
                for (origin, limit) in tasks {
                    if acct_out >= max_acct || f.len() >= depth {
                        break;
                    }
                    if held_accounts.contains(&(origin, limit)) {
                        continue;
                    }
                    self.id += 1;
                    let req = Message::GetAccountRange(GetAccountRange {
                        id: self.id,
                        root,
                        origin,
                        limit,
                        bytes: self.cfg.request_bytes,
                    });
                    self.launch(f, req, Work::Account((origin, limit)));
                    acct_out += 1;
                }
                if self.store.progress().account_ranges.is_empty()
                    && self.store.progress().next_account.is_none()
                    && acct_out == 0
                {
                    accounts_open = false;
                    let phase = "storage";
                    crate::gauge::phase(phase);
                    self.store.phase(phase);
                }
            }
            if (accounts_open || storage_open) && code_faults < self.cfg.max_failures {
                let share = (depth / 4).max(1);
                while f
                    .jobs
                    .values()
                    .filter(|w| matches!(w, Work::Codes(_)))
                    .count()
                    < share
                    && f.len() < depth
                    && !codes.is_empty()
                {
                    let n = codes.len().min(self.cfg.codes);
                    let chunk: Vec<B256> = codes.drain(..n).collect();
                    self.id += 1;
                    let req = Message::GetByteCodes(GetByteCodes {
                        id: self.id,
                        hashes: chunk.clone(),
                        bytes: self.cfg.request_bytes,
                    });
                    self.launch(f, req, Work::Codes(chunk));
                }
            }
            let mut room = depth.saturating_sub(f.len());
            let mut launched = false;
            // the chunks first: they are what the end of the phase waits for
            let stream_chunks = self.store.streams_chunk_slots();
            for (acct, c) in &mut chunked {
                if stream_chunks {
                    c.refine_tail(depth);
                } else if c.held >= bound {
                    // past the memory bound, cut open idle wide parts into narrow parts that the
                    // peers fetch at once; the wide parts above them wait
                    let made = c.refine_bounded(depth);
                    if made > 0 && !c.bounded {
                        c.bounded = true;
                        self.store.phase(&format!(
                            "storage: account {acct}: {} slots held above its lowest open part (bound {bound}); \
                             the next {made} answers of it are fetched at once",
                            c.held
                        ));
                    }
                }
                let ok = c.window(bound, depth);
                for (i, (cursor, limit, held)) in c.parts.iter_mut().enumerate() {
                    if room == 0 {
                        break;
                    }
                    if !ok[i] {
                        continue;
                    }
                    if let (Some(o), false) = (*cursor, *held) {
                        *held = true;
                        room -= 1;
                        let batch = vec![(*acct, c.root)];
                        let req = self.storage_request(o, Some(*limit), &batch);
                        self.launch(f, req, Work::Storage((o, Some(*limit), batch)));
                        launched = true;
                    }
                }
            }
            if room > 0 {
                let mut held: HashSet<B256> = f
                    .jobs
                    .values()
                    .filter_map(|w| match w {
                        Work::Storage((_, _, b)) => Some(b.iter().map(|(a, _)| *a)),
                        Work::Account(_) | Work::Codes(_) => None,
                    })
                    .flatten()
                    .collect();
                held.extend(chunked.keys().copied());
                for (origin, batch) in
                    self.store
                        .storage_batches(self.storage_accounts, room, &held)?
                {
                    let req = self.storage_request(origin, None, &batch);
                    self.launch(f, req, Work::Storage((origin, None, batch)));
                    launched = true;
                }
            }
            // the storage is done when accounts are finished and nothing of storage is out: the
            // codes still out may land, no new ones are asked for
            if !accounts_open
                && !launched
                && !f.jobs.values().any(|w| matches!(w, Work::Storage(_)))
            {
                storage_open = false;
            }
            if !accounts_open && f.len() == 0 {
                return Ok(());
            }
            let Some((id, work, reply)) = self.reap(f) else {
                return Ok(());
            };
            let job = match work {
                Work::Account((origin, limit)) => {
                    let res = reply.and_then(|m| match m {
                        Message::AccountRange(r) => self.commit_account_range(origin, limit, r),
                        _ => Err(Fault::Bad("not an AccountRange")),
                    });
                    match res {
                        Ok(new_codes) => {
                            streak.ok();
                            if self.cfg.codes > 0 && !new_codes.is_empty() {
                                let unseen: Vec<B256> = new_codes
                                    .into_iter()
                                    .filter(|h| known_codes.insert(*h))
                                    .collect();
                                if !unseen.is_empty() {
                                    let have = self.store.has_codes(&unseen)?;
                                    for (h, has) in unseen.into_iter().zip(have) {
                                        if !has {
                                            codes.push_back(h);
                                        }
                                    }
                                }
                            }
                        }
                        Err(fault) => self.failed(id, fault, &mut streak)?,
                    }
                    continue;
                }
                Work::Storage(job) => job,
                Work::Codes(chunk) => {
                    let got = reply.and_then(|m| self.check_codes(&chunk, m));
                    let gave: HashSet<B256> = match got {
                        Ok(got) => {
                            let gave = got.iter().map(|(h, _)| *h).collect();
                            let n = got.len();
                            self.store.put_codes(got)?;
                            crate::gauge::add_codes(n);
                            gave
                        }
                        Err(fault) => {
                            if matches!(fault, Fault::Balance(..) | Fault::Store(_)) {
                                return Err(SyncError::Fault(fault));
                            }
                            // reported, not counted against the storage: the code phase retries
                            self.src.report_request(id, &fault);
                            code_faults += 1;
                            HashSet::new()
                        }
                    };
                    for h in chunk.into_iter().rev().filter(|h| !gave.contains(h)) {
                        codes.push_front(h);
                    }
                    continue;
                }
            };
            let grow_bytes = if job.1.is_none() {
                match &reply {
                    Ok(Message::StorageRanges(a))
                        if self.accounts_ended_below_budget(job.0, job.2.len(), a) =>
                    {
                        Some(codec::storage_slot_bytes(a))
                    }
                    _ => None,
                }
            } else {
                None
            };
            let r = reply.and_then(|m| match job.1 {
                Some(limit) => self.commit_chunk(&job, limit, m, &mut chunked),
                None => self.commit_storage(&job, m, &mut answers, &mut chunked),
            });
            match r {
                Ok(()) => {
                    streak.ok();
                    if let Some(slot_bytes) = grow_bytes {
                        let cap = self.cfg.storage_accounts.max(codec::MAX_LOOKUPS);
                        let factor =
                            usize::try_from((self.cfg.request_bytes / slot_bytes.max(1)).max(2))
                                .unwrap_or(usize::MAX);
                        self.storage_accounts =
                            self.storage_accounts.saturating_mul(factor).min(cap);
                    }
                }
                Err(fault) => {
                    if let (Some(limit), Some((acct, _))) = (job.1, job.2.first()) {
                        if let Some(c) = chunked.get_mut(acct) {
                            for p in c.parts.iter_mut().filter(|p| p.1 == limit) {
                                p.2 = false;
                            }
                        }
                    }
                    self.failed(id, fault, &mut streak)?
                }
            }
        }
    }

    /// A batch that starts at the first slot and ends without a proof had every account it
    /// returned served whole. When such an answer stays below the byte budget and returned as
    /// many slot sets as the request named accounts, the accounts ended the answer, not the
    /// budget: the next request names twice as many accounts, up to the lookup bound of the
    /// server. A proof means the last range was cut or started late, and fewer sets than
    /// accounts can mean accounts the budget left out, so neither grows the count.
    fn accounts_ended_below_budget(
        &self,
        origin: B256,
        accounts: usize,
        answer: &codec::StorageRanges,
    ) -> bool {
        origin == B256::ZERO
            && answer.proof.is_empty()
            && answer.slots.len() == accounts
            && codec::storage_end(answer, self.cfg.request_bytes) == codec::StorageEnd::AccountsDone
    }

    fn storage_request(
        &mut self,
        origin: B256,
        limit: Option<B256>,
        batch: &[(B256, B256)],
    ) -> Message {
        self.id += 1;
        let late = origin != B256::ZERO || limit.is_some();
        Message::GetStorageRanges(GetStorageRanges {
            id: self.id,
            root: self.store.progress().root,
            accounts: batch.iter().map(|(h, _)| *h).collect(),
            origin: if late {
                origin.0.to_vec().into()
            } else {
                Bytes::new()
            },
            limit: match (late, limit) {
                (_, Some(l)) => l.0.to_vec().into(),
                (true, None) => vec![0xff; 32].into(),
                (false, None) => Bytes::new(),
            },
            bytes: self.cfg.request_bytes,
        })
    }

    /// `OnStorage`, `sync.go:2735-2885`: every range checked as before, then stored. A large
    /// account that is still part way after [`CHUNK_AFTER`] answers is split into chunks.
    fn commit_storage(
        &mut self,
        job: &StorageJob,
        reply: Message,
        answers: &mut HashMap<B256, u32>,
        chunked: &mut BTreeMap<B256, Chunked>,
    ) -> Result<(), Fault> {
        let (origin, batch) = (job.0, &job.2);
        let Message::StorageRanges(r) = reply else {
            return Err(Fault::Bad("not a StorageRanges"));
        };
        if r.slots.is_empty() && r.proof.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        if r.slots.len() > batch.len() {
            return Err(Fault::Bad("more slot sets than accounts"));
        }
        if r.proof.len() > MAX_PROOF_NODES {
            return Err(Fault::Bad("too many proof nodes"));
        }
        // a proof with no slots: the range that was asked for is empty (`sync.go:2822-2830`)
        let empty = vec![vec![]];
        let sets = if r.slots.is_empty() { &empty } else { &r.slots };
        let mut done = Vec::new();
        for (i, set) in sets.iter().enumerate() {
            let (acct, sroot) = batch[i];
            let keys: Vec<B256> = set.iter().map(|s| s.hash).collect();
            let values: Vec<Bytes> = set.iter().map(|s| s.body.clone()).collect();
            let slots = set
                .iter()
                .map(|s| Ok((s.hash, slot_value(&s.body)?)))
                .collect::<Result<Vec<_>, Fault>>()?;
            // only the last set can be partial, and only it has a proof (`handlers.go:257-290`)
            let more = if i + 1 == sets.len() && !r.proof.is_empty() {
                let o = if i == 0 { origin } else { B256::ZERO };
                verify_range(sroot, o, &keys, &values, &r.proof)?
            } else {
                verify_range(sroot, B256::ZERO, &keys, &values, &[])?
            };
            let next = more.then(|| keys.last().and_then(|k| inc(*k))).flatten();
            if let Some(n) = next {
                let a = answers.entry(acct).or_default();
                *a += 1;
                if *a >= CHUNK_AFTER && self.cfg.storage_chunks > 1 {
                    chunked
                        .entry(acct)
                        .or_insert_with(|| Chunked::split(sroot, n, self.cfg.storage_chunks));
                }
            }
            done.push((acct, slots, next));
        }
        let stored: usize = done.iter().map(|(_, s, _)| s.len()).sum();
        self.store.put_slots(done)?;
        crate::gauge::add_slots(stored);
        Ok(())
    }

    /// One answer for a chunk `[origin, limit]` of a split account: proven like any range, the
    /// slots past `limit` (the next chunk's) left to that chunk, and the store's cursor moved to
    /// the lowest chunk still open (`None` once all are done).
    fn commit_chunk(
        &mut self,
        job: &StorageJob,
        limit: B256,
        reply: Message,
        chunked: &mut BTreeMap<B256, Chunked>,
    ) -> Result<(), Fault> {
        let (origin, (acct, sroot)) = (job.0, job.2[0]);
        let Message::StorageRanges(r) = reply else {
            return Err(Fault::Bad("not a StorageRanges"));
        };
        if r.slots.is_empty() && r.proof.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        if r.slots.len() > 1 {
            return Err(Fault::Bad("more slot sets than accounts"));
        }
        if r.proof.len() > MAX_PROOF_NODES {
            return Err(Fault::Bad("too many proof nodes"));
        }
        let set = r.slots.first().map_or(&[][..], Vec::as_slice);
        let keys: Vec<B256> = set.iter().map(|s| s.hash).collect();
        let values: Vec<Bytes> = set.iter().map(|s| s.body.clone()).collect();
        let more = verify_range(sroot, origin, &keys, &values, &r.proof)?;
        let mut slots = Vec::with_capacity(set.len());
        for s in set.iter().filter(|s| s.hash <= limit) {
            slots.push((s.hash, slot_value(&s.body)?));
        }
        let next = match keys.last() {
            Some(l) if more && *l < limit => inc(*l),
            _ => None,
        };
        let Some(c) = chunked.get_mut(&acct) else {
            return Ok(());
        };
        let slot_bytes = codec::storage_slot_bytes(&r);
        c.observe_width(
            origin,
            limit,
            keys.last().copied(),
            more,
            slot_bytes,
            self.cfg.request_bytes,
        );
        let slots = if self.store.streams_chunk_slots() {
            c.take_streaming(limit, next, slots)
        } else {
            c.take(limit, next, slots)
        };
        let cursor = c.cursor();
        if cursor.is_none() {
            chunked.remove(&acct);
        }
        let stored = slots.len();
        self.store.put_slots(vec![(acct, slots, cursor)])?;
        crate::gauge::add_slots(stored);
        Ok(())
    }

    // ---- code

    fn codes(&mut self) -> Result<(), SyncError> {
        let mut f = Flight::default();
        self.codes_split.set(None);
        self.codes_passes += 1;
        let started = std::time::Instant::now();
        let r = self.codes_flight(&mut f);
        let before_flush = started.elapsed();
        if let Some((scan, _, missing)) = self.codes_split.get() {
            self.codes_split
                .set(Some((scan, before_flush.saturating_sub(scan), missing)));
        }
        self.flush(&mut f);
        if let Some((scan, fetch, missing)) = self.codes_split.get() {
            let flush = started.elapsed().saturating_sub(before_flush);
            eprintln!(
                "snap: codes split: pass {}, scan {} ms, fetch {} ms, flush {} ms, missing {}",
                self.codes_passes,
                scan.as_millis(),
                fetch.as_millis(),
                flush.as_millis(),
                missing
            );
        }
        r
    }

    /// Bytecode requests, up to one per idle peer at once. A request that failed, and the codes a
    /// peer left out of its answer, are asked for again, first.
    fn codes_flight(&mut self, f: &mut Flight<Vec<B256>>) -> Result<(), SyncError> {
        let scan_started = std::time::Instant::now();
        let mut need: VecDeque<B256> = self.store.missing_codes()?.into();
        let scan = scan_started.elapsed();
        // a phase that runs for hours says how far it is: held, still missing and the rate
        let (total, start) = (need.len(), std::time::Instant::now());
        self.codes_split
            .set(Some((scan, std::time::Duration::ZERO, total)));
        let mut said = start;
        let mut streak = Streak::default();
        let mut wanted_rebuilt = false;
        let mut dropped: HashSet<B256> = HashSet::new();
        loop {
            while f.len() < self.depth() && !need.is_empty() {
                let n = need.len().min(self.cfg.codes);
                let chunk: Vec<B256> = need.drain(..n).collect();
                self.id += 1;
                let req = Message::GetByteCodes(GetByteCodes {
                    id: self.id,
                    hashes: chunk.clone(),
                    bytes: self.cfg.request_bytes,
                });
                self.launch(f, req, chunk);
            }
            if f.len() == 0 {
                return Ok(());
            }
            if said.elapsed().as_secs() >= 30 {
                said = std::time::Instant::now();
                let left = need.len() + f.jobs.values().map(Vec::len).sum::<usize>();
                let held = total.saturating_sub(left);
                let secs = start.elapsed().as_secs().max(1);
                self.store.phase(&format!(
                    "codes progress: {held} fetched, {left} remaining, {}/s",
                    u64::try_from(held).unwrap_or(u64::MAX) / secs
                ));
            }
            let Some((id, chunk, reply)) = self.reap(f) else {
                return Ok(());
            };
            let got = reply.and_then(|m| self.check_codes(&chunk, m));
            let stored = match got {
                Ok(got) => {
                    let n = got.len();
                    // what the answer gave is held now; the rest is asked for again, first. The
                    // chunk holds only codes the store lacked (`missing_codes`), so the answer says
                    // which are held: the store is not asked, and a store that writes behind
                    // is not waited for
                    let gave: HashSet<B256> = got.iter().map(|(h, _)| *h).collect();
                    self.store.put_codes(got)?;
                    crate::gauge::add_codes(n);
                    streak.ok();
                    chunk.iter().map(|h| gave.contains(h)).collect()
                }
                Err(fault) => {
                    let unavailable = matches!(fault, Fault::Peer(PeerError::Unavailable));
                    if unavailable && wanted_rebuilt {
                        need.retain(|h| !dropped.contains(h));
                        let held: Vec<bool> = chunk.iter().map(|h| dropped.contains(h)).collect();
                        if held.iter().all(|done| *done) {
                            continue;
                        }
                        self.failed(id, fault, &mut streak)?;
                        held
                    } else if unavailable && streak.would_end(&fault, self.cfg) {
                        // Earlier empty answers stay on the retry path. Rebuild only when
                        // this failure would end the pass, and only when the cache may
                        // still name a superseded hash.
                        if !self.store.wanted_codes_exact() {
                            let mut watch: HashSet<B256> = need.iter().copied().collect();
                            watch.extend(chunk.iter().copied());
                            for job in f.jobs.values() {
                                watch.extend(job.iter().copied());
                            }
                            self.store.rebuild_wanted_codes()?;
                            wanted_rebuilt = true;
                            let watch: Vec<B256> = watch.into_iter().collect();
                            let named = self.store.codes_named_by_accounts(&watch)?;
                            for (h, named) in watch.into_iter().zip(named) {
                                if !named {
                                    dropped.insert(h);
                                }
                            }
                            need.retain(|h| !dropped.contains(h));
                            let held: Vec<bool> =
                                chunk.iter().map(|h| dropped.contains(h)).collect();
                            if held.iter().all(|done| *done) {
                                continue;
                            }
                        }
                        self.failed(id, fault, &mut streak)?;
                        vec![false; chunk.len()]
                    } else {
                        self.failed(id, fault, &mut streak)?;
                        vec![false; chunk.len()]
                    }
                }
            };
            for (h, _) in chunk
                .into_iter()
                .zip(stored)
                .rev()
                .filter(|(_, held)| !held)
            {
                need.push_front(h);
            }
        }
    }

    /// `onByteCodes`, `sync.go:2635-2735` (matching at 2698): the answer skips what the peer lacks, so each code is
    /// matched to the next requested hash it hashes to.
    fn check_codes(&self, need: &[B256], reply: Message) -> Result<Vec<(B256, Bytes)>, Fault> {
        let Message::ByteCodes(r) = reply else {
            return Err(Fault::Bad("not a ByteCodes"));
        };
        if r.codes.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        let mut j = 0;
        let mut got = Vec::new();
        for c in r.codes {
            let h = keccak256(&c);
            while j < need.len() && need[j] != h {
                j += 1;
            }
            if j == need.len() {
                return Err(Fault::Bad("code that was not requested"));
            }
            got.push((h, c));
            j += 1;
        }
        Ok(got)
    }

    // ---- heal

    /// Nodes available locally or fetched by this heal, for both account and storage tries.
    fn known_nodes(&self, storage: bool) -> Result<HashMap<B256, Bytes>, SyncError> {
        let mut known = self.healed.clone();
        let accounts = self.store.accounts()?;
        if storage {
            for h in accounts.keys() {
                let leaves = self
                    .store
                    .slots(h)?
                    .into_iter()
                    .map(|(s, v)| (s, alloy_rlp::encode(v)))
                    .collect();
                known.extend(
                    Trie::build(&leaves)
                        .nodes_by_hash()
                        .map(|(h, n)| (h, n.clone())),
                );
            }
        }
        known.extend(
            Trie::build(&accounts.iter().map(|(h, a)| (*h, a.rlp())).collect())
                .nodes_by_hash()
                .map(|(h, n)| (h, n.clone())),
        );
        Ok(known)
    }

    /// One walk of the account trie (and, with `storage`, of the storage tries that differ from
    /// the local slots) from the root, over the nodes that can be built from the local data plus the
    /// nodes fetched so far. `Walked::storage` holds only the tries that were walked: a storage trie
    /// whose root the local slots already hash to is left as it is, and no node of it is built (a
    /// network's state does not fit in memory as nodes, `spec/snap/pivot.md`).
    fn walk_state(&self, storage: bool) -> Result<Walked, SyncError> {
        let known = self.known_nodes(storage)?;
        let w = mpt::walk(self.store.progress().root, &known)?;
        let mut out = Walked {
            missing: w.missing.into_iter().map(|(p, h)| (None, p, h)).collect(),
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
        };
        for (k, leaf) in w.leaves {
            let acc = full_account(&leaf).map_err(SyncError::Fault)?;
            acc.balance
                .check_legal()
                .map_err(|e| SyncError::Fault(Fault::Balance(k, e)))?;
            if storage
                && acc.storage_root != EMPTY_ROOT_HASH
                && self.store.slots_root(&k)? != Some(acc.storage_root)
            {
                let sw = mpt::walk(acc.storage_root, &known)?;
                out.missing
                    .extend(sw.missing.into_iter().map(|(p, h)| (Some(k), p, h)));
                let slots = sw
                    .leaves
                    .iter()
                    .map(|(s, v)| Ok((*s, slot_value(v)?)))
                    .collect::<Result<BTreeMap<_, _>, Fault>>()
                    .map_err(SyncError::Fault)?;
                out.storage.insert(k, slots);
            }
            out.accounts.insert(k, acc);
        }
        Ok(out)
    }

    /// Fetches the missing nodes, by path, in requests of `nodes` paths, up to one per idle peer
    /// at once (trie nodes only from snap/1 peers).
    fn fetch_nodes(&mut self, missing: &[(Option<B256>, Nibbles, B256)]) -> Result<(), SyncError> {
        let mut f = Flight::default();
        let r = self.nodes_flight(&mut f, missing);
        self.flush(&mut f);
        r
    }

    fn nodes_flight(
        &mut self,
        f: &mut Flight<(usize, usize)>,
        missing: &[(Option<B256>, Nibbles, B256)],
    ) -> Result<(), SyncError> {
        let step = node_step(missing.len(), self.cfg.nodes, self.depth());
        let mut todo: VecDeque<(usize, usize)> = (0..missing.len())
            .step_by(step)
            .map(|at| (at, (at + step).min(missing.len())))
            .collect();
        let mut streak = Streak::default();
        loop {
            while f.len() < self.depth() {
                let Some((from, to)) = todo.pop_front() else {
                    break;
                };
                let req = self.nodes_request(&missing[from..to]);
                self.node_reqs += 1;
                self.launch(f, req, (from, to));
            }
            if f.len() == 0 {
                return Ok(());
            }
            let Some((id, (from, to), reply)) = self.reap(f) else {
                return Ok(());
            };
            match reply.and_then(|m| self.check_nodes(&missing[from..to], m)) {
                Ok(got) => {
                    self.healed.extend(got);
                    crate::gauge::add_heal_nodes(to - from);
                    streak.ok();
                }
                Err(fault) => {
                    self.failed(id, fault, &mut streak)?;
                    todo.push_front((from, to));
                }
            }
        }
    }

    fn expand_front(
        front: &[(Option<B256>, Nibbles, B256)],
        known: &HashMap<B256, Bytes>,
    ) -> Result<Vec<(Option<B256>, Nibbles, B256)>, SyncError> {
        let mut out = Vec::new();
        for (acct, path, h) in front {
            let next = mpt::expand(&[(*path, *h)], known).map_err(SyncError::from)?;
            out.extend(next.into_iter().map(|(p, x)| (*acct, p, x)));
        }
        Ok(out)
    }

    fn save_heal(&mut self, front: &[(Option<B256>, Nibbles, B256)]) -> Result<(), SyncError> {
        let root = self.store.progress().root;
        self.store
            .put_heal(root, &self.healed, front)
            .map_err(SyncError::from)
    }

    /// Incremental heal or reconcile: seed a frontier once, then fetch and expand only
    /// those missing nodes. A restart reloads verified nodes and the frontier for this pivot.
    fn heal_loop(&mut self, storage: bool) -> Result<Walked, SyncError> {
        let root = self.store.progress().root;
        let (nodes, mut front) = self.store.load_heal(root).map_err(SyncError::from)?;
        self.healed.extend(nodes);
        if front.is_empty() {
            let w = self.walk_state(storage)?;
            if w.missing.is_empty() {
                return Ok(w);
            }
            front = w.missing;
            self.save_heal(&front)?;
        }
        for _ in 0..self.cfg.max_heal_rounds {
            if front.is_empty() {
                let w = self.walk_state(storage)?;
                if w.missing.is_empty() {
                    return Ok(w);
                }
                front = w.missing;
            }
            self.fetch_nodes(&front)?;
            let known = self.known_nodes(true)?;
            front = Self::expand_front(&front, &known)?;
            self.save_heal(&front)?;
            if front.is_empty() {
                let w = self.walk_state(storage)?;
                if w.missing.is_empty() {
                    return Ok(w);
                }
                front = w.missing;
                self.save_heal(&front)?;
            }
        }
        Err(SyncError::Fault(Fault::Bad(if storage {
            "heal did not converge"
        } else {
            "reconcile did not converge"
        })))
    }

    /// After a pivot move: makes the downloaded accounts the accounts of the trie at the new root.
    /// An account that is gone is dropped with its storage; one whose storage root changed starts
    /// its storage over. Without this, a storage request would name an account the new state
    /// does not have, and be answered empty.
    fn reconcile(&mut self) -> Result<(), SyncError> {
        if !self.store.progress().stale {
            return Ok(());
        }
        if self.store.bounded() {
            let root = self.store.progress().root;
            // the pivot moved, so the held accounts hash to the old root: hashing all of them
            // to find that out was minutes of every move on a large state
            self.heal_top_down(vec![(None, Nibbles::default(), root)], true)?;
            return Ok(self.store.reconciled()?);
        }
        let w = self.heal_loop(false)?;
        self.store.reconcile(w.accounts)?;
        self.store.clear_heal().map_err(SyncError::from)?;
        Ok(())
    }

    /// Makes the downloaded leaves the leaves of the tries at the root. When the data already hashes
    /// to the root there is nothing to do. Otherwise the tries are walked from the root over the
    /// nodes that can be built from the local data plus the nodes fetched so far; every missing node
    /// is asked for by path (`GetTrieNodes`) and checked by its hash, until the walk is complete and
    /// its leaves replace the local data. Rounds are bounded by the depth of the tries.
    ///
    /// Missing nodes are kept as a frontier and expanded after each fetch, so a small
    /// gap is not a full rescan of every stored leaf. Verified nodes and the frontier are
    /// persisted for this pivot so a restart continues.
    fn heal(&mut self) -> Result<(), SyncError> {
        if self.store.bounded() {
            let root = self.store.progress().root;
            self.heal_top_down(vec![(None, Nibbles::default(), root)], false)?;
            // The storage tries of every dirty account go in one queue: a request carries the paths of
            // many accounts, and the requests of a level overlap across peers. One walk per account
            // was four to six round trips each, for thousands of contracts.
            let dirty = self.store.dirty()?;
            if !dirty.is_empty() {
                let start: HealFront = dirty
                    .iter()
                    .map(|(a, r)| (Some(*a), Nibbles::default(), *r))
                    .collect();
                self.heal_top_down(start, false)?;
                let done: Vec<B256> = dirty.into_iter().map(|(a, _)| a).collect();
                self.store.clean_many(&done)?;
            }
            return Ok(self.store.finish_accounts()?);
        }
        if self.store.settled()? {
            self.store.finish_accounts()?;
            return Ok(());
        }
        let w = self.heal_loop(true)?;
        self.store.heal(w.accounts, w.storage)?;
        self.store.clear_heal().map_err(SyncError::from)?;
        Ok(())
    }

    /// Bounded heal (geth trie heal over the held leaves): a node whose held leaves already hash to
    /// it is done; any other is fetched by path, checked by its hash, and its children are queued.
    /// A leaf, an absent branch child and the part an extension skips are written to the store.
    /// Memory: the queue and one batch of nodes.
    ///
    /// A disk store keeps the roots it computes for the upper paths, so a pivot that moves
    /// or a restart re-hashes only the subtrees whose leaves changed since.
    ///
    /// With `blind_root` the root of the account trie is fetched without hashing the held
    /// leaves under it (the reconcile after a pivot move, where it differs).
    fn heal_top_down(&mut self, start: HealFront, blind_root: bool) -> Result<(), SyncError> {
        let is_blind = |acct: &Option<B256>, p: &Nibbles| {
            let limit = if acct.is_some() {
                STORAGE_BLIND_DEPTH
            } else {
                BLIND_DEPTH
            };
            (1..limit).contains(&p.len()) || (blind_root && acct.is_none() && p.is_empty())
        };
        let storage_roots: HashMap<B256, B256> = start
            .iter()
            .filter_map(|(a, p, h)| (*a).filter(|_| p.is_empty()).map(|acct| (acct, *h)))
            .collect();
        let mut escalated: HashSet<B256> = HashSet::new();
        let mut diff_counts: BTreeMap<B256, usize> = BTreeMap::new();
        self.store.heal_pass_start();
        let mut queue: std::collections::VecDeque<_> = start.into();
        let (mut checked, mut fetched, mut said) = (0u64, 0u64, std::time::Instant::now());
        // where the time goes: hashing the held leaves, waiting for the peers, writing the leaves
        let t0 = said;
        let (mut t_check, mut t_fetch, mut t_apply) = (
            std::time::Duration::ZERO,
            std::time::Duration::ZERO,
            std::time::Duration::ZERO,
        );
        // the bulk storage fetch of escalated accounts, outside the three timers above
        let mut t_bulk = std::time::Duration::ZERO;
        let (reqs0, moves0) = (self.node_reqs, crate::gauge::snapshot().moves);
        while !queue.is_empty() {
            if said.elapsed().as_secs() >= 30 {
                said = std::time::Instant::now();
                // the key space walks from f to 0 (depth first takes the last child first)
                let at: String = queue.back().map_or(String::new(), |(_, p, _)| {
                    p.iter().take(6).map(|n| format!("{n:x}")).collect()
                });
                self.store.phase(&format!(
                    "heal progress: {checked} paths checked ({} s), {fetched} nodes fetched ({} s), {} s applying, {} queued, at {at}",
                    t_check.as_secs(),
                    t_fetch.as_secs(),
                    t_apply.as_secs(),
                    queue.len()
                ));
            }
            // depth first (the newest paths): a subtree is finished, leaves written, before its
            // siblings start, so the work of a pivot that goes stale is kept as finished subtrees
            // the next root skips by their hash; breadth first wrote no leaf before the window closed
            let n = queue.len().min(self.cfg.nodes.max(1) * self.depth());
            let mut differ = Vec::new();
            let t = std::time::Instant::now();
            // Check O(1) cached upper subtree hashes first so unchanged subtrees are skipped
            // without scanning flat rows or fetching nodes, and dirty cached subtrees go straight
            // to node fetch without scanning flat rows.
            let batch: Vec<_> = queue.drain(queue.len() - n..).collect();
            let batch_keys: Vec<(Option<B256>, Nibbles)> =
                batch.iter().map(|(a, p, _)| (*a, *p)).collect();
            let cached_roots = self.store.cached_leaf_roots(&batch_keys);
            let mut resolved: Vec<Option<bool>> = Vec::with_capacity(batch.len());
            let mut look: Vec<(Option<B256>, Nibbles)> = Vec::new();
            for ((acct, path, h), cached) in batch.iter().zip(cached_roots) {
                if let Some(cached) = cached {
                    resolved.push(Some(cached != *h));
                } else if is_blind(acct, path) {
                    resolved.push(Some(true));
                } else {
                    resolved.push(None);
                    look.push((*acct, *path));
                }
            }
            let mut roots = if look.is_empty() {
                Vec::new().into_iter()
            } else {
                self.store.leaf_roots(&look)?.into_iter()
            };
            for ((acct, path, h), state) in batch.into_iter().zip(resolved) {
                let differs = match state {
                    Some(d) => d,
                    None => roots.next() != Some(h),
                };
                if differs {
                    differ.push((acct, path, h));
                }
            }
            t_check += t.elapsed();
            checked += u64::try_from(n).unwrap_or(u64::MAX);
            if !storage_roots.is_empty() && !differ.is_empty() {
                for (acct, path, _) in &differ {
                    if let Some(a) = acct {
                        if !is_blind(acct, path)
                            && storage_roots.contains_key(a)
                            && !escalated.contains(a)
                        {
                            *diff_counts.entry(*a).or_default() += 1;
                        }
                    }
                }
                let heavy: Vec<(B256, usize)> = diff_counts
                    .iter()
                    .filter(|(a, c)| **c >= HEAVY_STORAGE_HEAL_THRESHOLD && !escalated.contains(*a))
                    .map(|(a, c)| (*a, *c))
                    .collect();
                // Every heavy account of this round is escalated together: their bulk storage
                // ranges share the request pipeline, so idle peers fetch different accounts and
                // different chunks of one large account at once.
                let mut bulk: Vec<(B256, B256)> = Vec::new();
                for (acct, count) in heavy {
                    escalated.insert(acct);
                    if let Some(&sroot) = storage_roots.get(&acct) {
                        // Already downloaded in bulk at this storage root, or the held slots
                        // already hash to it: trie-node healing is cheaper than dropping the
                        // slots and fetching the whole storage trie again.
                        let slot_probe = count
                            .saturating_mul(BULK_REDOWNLOAD_SLOT_MULTIPLIER)
                            .clamp(BULK_REDOWNLOAD_MIN_SLOTS, BULK_REDOWNLOAD_MAX_PROBE);
                        let keep_trie_heal = self.store.bulk_storage_done(&acct, sroot)
                            || self.store.cached_leaf_root(Some(acct), &Nibbles::default())
                                == Some(sroot)
                            || self.store.storage_exceeds_slots(&acct, slot_probe);
                        if keep_trie_heal {
                            continue;
                        }
                    }
                    differ.retain(|(a, _, _)| *a != Some(acct));
                    queue.retain(|(a, _, _)| *a != Some(acct));
                    if let Some(&sroot) = storage_roots.get(&acct) {
                        self.store.phase(&format!(
                            "heal: escalating heavy storage account {acct} ({count} differing paths) to bulk GetStorageRanges"
                        ));
                        bulk.push((acct, sroot));
                    }
                }
                if !bulk.is_empty() {
                    let t = std::time::Instant::now();
                    self.heal_storage_ranges(&bulk)?;
                    t_bulk += t.elapsed();
                }
            }
            if differ.is_empty() {
                continue;
            }
            fetched += u64::try_from(differ.len()).unwrap_or(u64::MAX);
            let t = std::time::Instant::now();
            self.fetch_nodes(&differ)?;
            t_fetch += t.elapsed();
            let t = std::time::Instant::now();
            let got = std::mem::take(&mut self.healed);
            // the leaves of the whole round are written at once: nothing reads them before the
            // next round, and a commit of a disk store is durable
            let mut sets = Vec::new();
            for (acct, path, h) in differ {
                match got.get(&h) {
                    Some(node) => self.apply_node(acct, path, node, &mut queue, &mut sets)?,
                    // a gap in the answer: asked again
                    None => queue.push_back((acct, path, h)),
                }
            }
            self.store.set_leaves_many(sets)?;
            t_apply += t.elapsed();
        }
        if checked > 0 {
            let g = crate::gauge::snapshot();
            self.store.phase(&format!(
                "heal pass done in {} s: {checked} paths checked ({} ms), {fetched} nodes fetched ({} ms), {} ms applying, {} ms bulk storage; {} GetTrieNodes requests, pipeline depth {}, {} snap peers, {} pivot moves{}",
                t0.elapsed().as_secs(),
                t_check.as_millis(),
                t_fetch.as_millis(),
                t_apply.as_millis(),
                t_bulk.as_millis(),
                self.node_reqs - reqs0,
                self.depth(),
                g.peers,
                g.moves.saturating_sub(moves0),
                self.store.heal_check_note()
            ));
        }
        Ok(())
    }

    /// Downloads and verifies the full storage of every escalated account in `accounts`
    /// (`(account, storage root)`) with bulk `GetStorageRanges` requests, up to one request per
    /// idle peer at once.
    ///
    /// Each account starts as one run of answers from key 0. An account still part way after
    /// [`CHUNK_AFTER`] answers is split into [`Config::storage_chunks`] chunks, as in the storage
    /// phase, and its chunks are fetched at once, beside the other accounts. The slots of a split
    /// account reach the store in key order ([`Chunked::take`]), and the store's cursor is the
    /// start of its lowest open chunk. A source that answers one request at a time fetches them
    /// one after another.
    fn heal_storage_ranges(&mut self, accounts: &[(B256, B256)]) -> Result<(), SyncError> {
        let mut f = Flight::default();
        let r = self.heal_storage_flight(&mut f, accounts);
        self.flush(&mut f);
        r
    }

    fn heal_storage_flight(
        &mut self,
        f: &mut Flight<HealBulkJob>,
        accounts: &[(B256, B256)],
    ) -> Result<(), SyncError> {
        for (acct, _) in accounts {
            self.store.reset_storage_for_range_sync(acct)?;
        }
        // accounts still fetched as one run: (storage root, next origin, answers, in flight)
        let mut runs: BTreeMap<B256, (B256, B256, u32, bool)> = BTreeMap::new();
        for (acct, sroot) in accounts {
            runs.entry(*acct).or_insert((*sroot, B256::ZERO, 0, false));
        }
        let mut chunked: BTreeMap<B256, Chunked> = BTreeMap::new();
        let mut streak = Streak::default();
        loop {
            let depth = self.depth();
            let bound = self.cfg.chunk_early_slots;
            // the chunks first: they are what a large account waits for
            for (acct, c) in &mut chunked {
                if f.len() >= depth {
                    break;
                }
                if c.held >= bound {
                    if let Some(lowest) = c.parts.iter().position(|p| p.0.is_some()) {
                        c.refine(lowest, depth);
                    }
                }
                let ok = c.window(bound, depth);
                for (i, (cursor, limit, held)) in c.parts.iter_mut().enumerate() {
                    if f.len() >= depth {
                        break;
                    }
                    if !ok[i] {
                        continue;
                    }
                    if let (Some(o), false) = (*cursor, *held) {
                        *held = true;
                        let batch = vec![(*acct, c.root)];
                        let req = self.storage_request(o, Some(*limit), &batch);
                        self.launch(f, req, HealBulkJob::Chunk(*acct, o, *limit));
                    }
                }
            }
            for (acct, (sroot, origin, _, held)) in &mut runs {
                if f.len() >= depth {
                    break;
                }
                if *held {
                    continue;
                }
                *held = true;
                let batch = vec![(*acct, *sroot)];
                let req = self.storage_request(*origin, None, &batch);
                self.launch(f, req, HealBulkJob::Run(*acct, *origin));
            }
            if f.len() == 0 {
                return Ok(());
            }
            let Some((id, job, reply)) = self.reap(f) else {
                return Ok(());
            };
            match job {
                HealBulkJob::Run(acct, origin) => {
                    let Some(&(sroot, _, _, _)) = runs.get(&acct) else {
                        continue;
                    };
                    match reply.and_then(|m| Self::heal_run_answer(sroot, origin, m)) {
                        Ok((slots, next)) => {
                            streak.ok();
                            let stored = slots.len();
                            self.store.put_slots(vec![(acct, slots, next)])?;
                            crate::gauge::add_slots(stored);
                            match next {
                                None => {
                                    runs.remove(&acct);
                                    self.store.mark_storage_verified(&acct, sroot);
                                    self.store.note_bulk_storage_done(&acct, sroot);
                                }
                                Some(n) => {
                                    let mut split = false;
                                    if let Some(run) = runs.get_mut(&acct) {
                                        run.1 = n;
                                        run.2 += 1;
                                        run.3 = false;
                                        split = run.2 >= CHUNK_AFTER && self.cfg.storage_chunks > 1;
                                    }
                                    if split {
                                        let chunks = self.cfg.storage_chunks;
                                        chunked.insert(acct, Chunked::split(sroot, n, chunks));
                                        runs.remove(&acct);
                                    }
                                }
                            }
                        }
                        Err(fault) => {
                            if let Some(run) = runs.get_mut(&acct) {
                                run.3 = false;
                            }
                            self.failed(id, fault, &mut streak)?;
                        }
                    }
                }
                HealBulkJob::Chunk(acct, origin, limit) => {
                    let job: StorageJob = (origin, Some(limit), {
                        let root = chunked.get(&acct).map_or(B256::ZERO, |c| c.root);
                        vec![(acct, root)]
                    });
                    let r = reply.and_then(|m| self.commit_chunk(&job, limit, m, &mut chunked));
                    match r {
                        Ok(()) => {
                            streak.ok();
                            if !chunked.contains_key(&acct) {
                                let sroot = job.2[0].1;
                                self.store.mark_storage_verified(&acct, sroot);
                                self.store.note_bulk_storage_done(&acct, sroot);
                            }
                        }
                        Err(fault) => {
                            if let Some(c) = chunked.get_mut(&acct) {
                                for p in c.parts.iter_mut().filter(|p| p.1 == limit) {
                                    p.2 = false;
                                }
                            }
                            self.failed(id, fault, &mut streak)?;
                        }
                    }
                }
            }
        }
    }

    /// One answer of an account fetched as one run from `origin`: checked like the serial
    /// download, giving its slots and the next origin (`None` once the account is complete).
    fn heal_run_answer(sroot: B256, origin: B256, reply: Message) -> Result<HealRunAnswer, Fault> {
        let Message::StorageRanges(r) = reply else {
            return Err(Fault::Bad("not a StorageRanges"));
        };
        if r.slots.is_empty() && r.proof.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        if r.slots.len() > 1 {
            return Err(Fault::Bad("more slot sets than accounts"));
        }
        if r.proof.len() > MAX_PROOF_NODES {
            return Err(Fault::Bad("too many proof nodes"));
        }
        let set = r.slots.first().map_or(&[][..], Vec::as_slice);
        let keys: Vec<B256> = set.iter().map(|slot| slot.hash).collect();
        let values: Vec<Bytes> = set.iter().map(|slot| slot.body.clone()).collect();
        let slots = set
            .iter()
            .map(|slot| Ok((slot.hash, slot_value(&slot.body)?)))
            .collect::<Result<Vec<_>, Fault>>()?;
        let more = verify_range(sroot, origin, &keys, &values, &r.proof)?;
        let next = more.then(|| keys.last().and_then(|k| inc(*k))).flatten();
        Ok((slots, next))
    }

    fn apply_node(
        &mut self,
        acct: Option<B256>,
        path: Nibbles,
        node: &[u8],
        queue: &mut std::collections::VecDeque<(Option<B256>, Nibbles, B256)>,
        sets: &mut Vec<LeafSet>,
    ) -> Result<(), SyncError> {
        use alloy_trie::nodes::{RlpNode, TrieNode};
        let shape = || SyncError::from(NodeError::Shape);
        let mut child =
            |s: &mut Self, p: Nibbles, c: &RlpNode, sets: &mut Vec<LeafSet>| match c.as_hash() {
                Some(h) => {
                    queue.push_back((acct, p, h));
                    Ok(())
                }
                None => s.apply_node(acct, p, c.as_slice(), queue, sets),
            };
        match TrieNode::decode(&mut &node[..]).map_err(NodeError::from)? {
            TrieNode::EmptyRoot => sets.push((acct, path, None, vec![])),
            TrieNode::Branch(b) => {
                if path.len() >= mpt::KEY_NIBBLES {
                    return Err(shape());
                }
                let mut stack = b.stack.iter();
                for i in 0..16u8 {
                    let mut p = path;
                    p.push(i);
                    if b.state_mask.is_bit_set(i) {
                        child(self, p, stack.next().ok_or_else(shape)?, sets)?;
                    } else {
                        sets.push((acct, p, None, vec![]));
                    }
                }
            }
            TrieNode::Extension(e) => {
                let p = path.join(&e.key);
                if p.len() >= mpt::KEY_NIBBLES {
                    return Err(shape());
                }
                sets.push((acct, path, Some(p), vec![]));
                child(self, p, &e.child, sets)?;
            }
            TrieNode::Leaf(l) => {
                let full = path.join(&l.key);
                if full.len() != mpt::KEY_NIBBLES {
                    return Err(shape());
                }
                let mut key = [0u8; 32];
                full.pack_to(&mut key);
                sets.push((acct, path, None, vec![(B256::from(key), l.value)]));
            }
        }
        Ok(())
    }

    fn nodes_request(&mut self, chunk: &[(Option<B256>, Nibbles, B256)]) -> Message {
        let mut paths: Vec<Vec<Bytes>> = Vec::new();
        let mut last: Option<B256> = None;
        for (acct, path, _) in chunk {
            match (acct, last) {
                (None, _) => paths.push(vec![compact(path)]),
                (Some(a), Some(l)) if *a == l => {
                    if let Some(set) = paths.last_mut() {
                        set.push(compact(path));
                    }
                }
                (Some(a), _) => paths.push(vec![a.0.to_vec().into(), compact(path)]),
            }
            last = *acct;
        }
        self.id += 1;
        Message::GetTrieNodes(GetTrieNodes {
            id: self.id,
            root: self.store.progress().root,
            paths,
            bytes: self.cfg.request_bytes,
        })
    }

    /// `OnTrieNodes`, `sync.go:2886-2990` (matching at 2951).
    fn check_nodes(
        &self,
        chunk: &[(Option<B256>, Nibbles, B256)],
        reply: Message,
    ) -> Result<Vec<(B256, Bytes)>, Fault> {
        let Message::TrieNodes(r) = reply else {
            return Err(Fault::Bad("not a TrieNodes"));
        };
        let want: Vec<B256> = chunk.iter().map(|(_, _, h)| *h).collect();
        if r.nodes.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        let mut j = 0;
        let mut got = Vec::new();
        for n in r.nodes {
            if n.is_empty() {
                continue; // a gap: the peer has no node for that path
            }
            let h = keccak256(&n);
            while j < want.len() && want[j] != h {
                j += 1;
            }
            if j == want.len() {
                return Err(Fault::Bad("trie node that was not requested"));
            }
            got.push((h, n));
            j += 1;
        }
        if got.is_empty() {
            return Err(PeerError::Unavailable.into());
        }
        Ok(got)
    }

    fn verify(&mut self) -> Result<(), SyncError> {
        let want = self.store.progress().root;
        let got = self.store.finish_root()?;
        #[cfg(test)]
        let got = if FAIL_VERIFY_ONCE.with(|f| f.replace(false)) {
            B256::ZERO
        } else {
            got
        };
        if got != want {
            return Err(SyncError::Root { got, want });
        }
        self.store.set_verified(want)?;
        Ok(())
    }
}

// ---- completeness

/// A kind of data below the pivot that the first post-pivot block needs
/// (`xone_sync::bootstrap::Class`, same variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Header,
    Body,
    Receipt,
    GapSnapshot,
    /// The state of the pivot block: held when the download is verified.
    State,
}

/// An inclusive range of one kind (`xone_sync::bootstrap::Need`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Need {
    pub kind: Kind,
    pub first: u64,
    pub last: u64,
}

/// The pre-pivot data a node holds, and how to get more of it (eth `GetBlockHeaders`,
/// `GetBlockBodies`, `GetReceipts`; geth `PrimeAncestorHeaders` and `PrimeAncestorBodies`,
/// `eth/downloader/downloader.go:658,714`).
pub trait History {
    fn has(&self, kind: Kind, number: u64) -> bool;
    /// Fetches, verifies and stores `first..=last` of `kind`. The caller checks the outcome with
    /// [`History::has`]; an error here is reported, not trusted.
    fn fetch(&mut self, kind: Kind, first: u64, last: u64) -> Result<(), PeerError>;
}

/// What is missing, as inclusive ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incomplete(pub Vec<Need>);

impl std::fmt::Display for Incomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, n) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{:?} {}..={}", n.kind, n.first, n.last)?;
        }
        Ok(())
    }
}

fn gaps(needs: &[Need], store: &impl Backend, state_root: B256, h: &impl History) -> Vec<Need> {
    let mut out = Vec::new();
    for n in needs {
        if n.kind == Kind::State {
            if store.progress().verified != Some(state_root) {
                out.push(*n);
            }
            continue;
        }
        let mut open: Option<u64> = None;
        for b in n.first..=n.last {
            match (h.has(n.kind, b), open) {
                (false, None) => open = Some(b),
                (true, Some(a)) => {
                    out.push(Need {
                        kind: n.kind,
                        first: a,
                        last: b - 1,
                    });
                    open = None;
                }
                _ => {}
            }
        }
        if let Some(a) = open {
            out.push(Need {
                kind: n.kind,
                first: a,
                last: n.last,
            });
        }
    }
    out
}

/// Calls the sync complete only when everything in `needs` is held: the pivot state verified
/// against `state_root` (the state root of the pivot header) and every other range present. A
/// missing range is fetched first; what is still missing afterwards is [`SyncError::Incomplete`].
pub fn finish(
    store: &impl Backend,
    state_root: B256,
    needs: &[Need],
    history: &mut impl History,
) -> Result<(), SyncError> {
    for g in gaps(needs, store, state_root, history) {
        if g.kind != Kind::State {
            // an error here shows up as a gap below
            let _ = history.fetch(g.kind, g.first, g.last);
        }
    }
    let rest = gaps(needs, store, state_root, history);
    if rest.is_empty() {
        Ok(())
    } else {
        Err(SyncError::Incomplete(Incomplete(rest)))
    }
}

#[cfg(test)]
mod chunk_window {
    use super::*;

    fn key(v: u64) -> B256 {
        B256::from(U256::from(v).to_be_bytes::<32>())
    }

    /// at the memory bound the lowest open part is cut into narrow parts of one answer's
    /// width that are fetched at once, not one request after another; the wide part above waits.
    #[test]
    fn at_the_bound_the_lowest_part_is_cut_into_parts_fetched_at_once() {
        let mut c = Chunked::split(B256::ZERO, B256::ZERO, 4);
        // part 1 done and held above the open part 0
        c.parts[1].0 = None;
        c.early[1] = vec![(B256::ZERO, U256::ZERO); 10];
        c.held = 10;
        let w = U256::from_be_bytes(c.parts[0].1 .0) / U256::from(100u8);
        c.width = Some(w);
        // below the bound: every open part
        assert_eq!(c.window(11, 4), vec![true, false, true, true]);
        // at it, before the cut: the lowest part alone (the old behaviour)
        assert_eq!(c.window(10, 4), vec![true, false, false, false]);
        let made = c.refine(0, 4);
        assert_eq!(made, 4);
        assert_eq!(c.parts.len(), 4 + 1 + 3);
        assert_eq!(c.early.len(), c.parts.len());
        // the cut parts tile the old part 0 in key order, each one answer wide
        for j in 0..made {
            let lo = U256::from_be_bytes(c.parts[j].0.unwrap().0);
            let hi = U256::from_be_bytes(c.parts[j].1 .0);
            assert_eq!(hi - lo + U256::from(1u8), w);
            assert_eq!(
                U256::from_be_bytes(c.parts[j + 1].0.unwrap().0),
                hi + U256::from(1u8)
            );
        }
        assert!(!c.narrow(made), "the rest of the old part is wide");
        // four requests at once, the wide rest and the parts above wait
        let ok = c.window(10, 4);
        assert_eq!(ok.iter().filter(|o| **o).count(), 4);
        assert!(ok[..4].iter().all(|o| *o) && !ok[4]);
        // a depth of 2 asks for two
        assert_eq!(c.window(10, 2).iter().filter(|o| **o).count(), 2);
    }

    #[test]
    fn a_part_is_not_cut_in_flight_without_a_width_or_when_narrow() {
        let mut c = Chunked::split(B256::ZERO, B256::ZERO, 2);
        assert_eq!(c.refine(0, 4), 0, "no width yet");
        c.width = Some(U256::from_be_bytes(c.parts[0].1 .0));
        assert_eq!(c.refine(0, 4), 0, "one answer wide");
        c.width = Some(U256::from(1000u64));
        c.parts[0].2 = true;
        assert_eq!(c.refine(0, 4), 0, "in flight");
        c.parts[0].2 = false;
        // three answers wide: two narrow parts and a rest of one answer
        c.parts[0] = (Some(key(0)), key(2999), false);
        assert_eq!(c.refine(0, 8), 2);
        assert_eq!(c.parts[0], (Some(key(0)), key(999), false));
        assert_eq!(c.parts[1], (Some(key(1000)), key(1999), false));
        assert_eq!(c.parts[2], (Some(key(2000)), key(2999), false));
    }

    /// Slots handed in, in any order of answers, come out once each and in key order.
    #[test]
    fn cut_parts_give_their_slots_in_key_order() {
        let mut c = Chunked::split(B256::ZERO, B256::ZERO, 1);
        c.parts[0] = (Some(key(0)), key(3999), false);
        c.width = Some(U256::from(1000u64));
        assert_eq!(c.refine(0, 8), 3);
        let slot = |v: u64| (key(v), U256::from(v));
        assert!(c.take(key(2999), None, vec![slot(2500)]).is_empty());
        assert!(c.take(key(1999), None, vec![slot(1500)]).is_empty());
        let out = c.take(key(999), None, vec![slot(5)]);
        assert_eq!(out, vec![slot(5), slot(1500), slot(2500)]);
        assert_eq!(c.held, 0);
        assert_eq!(c.cursor(), Some(key(3000)));
        assert_eq!(c.take(key(3999), None, vec![slot(3001)]), vec![slot(3001)]);
        assert_eq!(c.cursor(), None);
    }

    /// Slots held above the lowest open part are released in key order, and the buffers that
    /// held them give their capacity back. Keeping that capacity lets a large account retain
    /// every slot it has already handed to the store.
    #[test]
    fn drained_early_parts_release_their_slot_capacity() {
        let mut c = Chunked::split(B256::ZERO, B256::ZERO, 4);
        let slot = |v: u64| (key(v), U256::from(v + 1));
        let held: Vec<_> = (2_000..6_096).map(slot).collect();
        let limit1 = c.parts[1].1;
        assert!(c.take(limit1, None, held).is_empty());
        assert_eq!(c.held, 4_096);
        assert!(c.early[1].capacity() >= 4_096);

        let limit0 = c.parts[0].1;
        let out = c.take(limit0, None, vec![slot(1)]);
        assert_eq!(out.len(), 4_097);
        assert_eq!(out[0], slot(1));
        assert_eq!(out[1], slot(2_000));
        assert_eq!(c.held, 0);
        let kept: usize = c.early.iter().map(Vec::capacity).sum();
        assert_eq!(
            kept, 0,
            "drained early parts kept capacity for {kept} slots"
        );

        // the next open part repeats the hold; released capacity must not accumulate
        let limit3 = c.parts[3].1;
        let held: Vec<_> = (8_000..12_096).map(slot).collect();
        assert!(c.take(limit3, None, held).is_empty());
        let limit2 = c.parts[2].1;
        let out = c.take(limit2, None, vec![slot(7_000)]);
        assert_eq!(out.len(), 4_097);
        assert_eq!(c.held, 0);
        let kept: usize = c.early.iter().map(Vec::capacity).sum();
        assert_eq!(kept, 0, "a later drain kept capacity for {kept} slots");
    }

    #[test]
    fn streaming_chunked_delivers_out_of_order_with_zero_held_and_refines_tail() {
        let mut c = Chunked::split(B256::ZERO, B256::ZERO, 4);
        let slot = |v: u64| (key(v), U256::from(v));
        let lim3 = c.parts[3].1;
        let lim2 = c.parts[2].1;
        let lim1 = c.parts[1].1;
        let out3 = c.take_streaming(lim3, None, vec![slot(300)]);
        assert_eq!(out3, vec![slot(300)]);
        assert_eq!(c.held, 0, "streaming never holds slots in early");
        assert!(c.early.iter().all(Vec::is_empty));
        assert_eq!(c.cursor(), Some(B256::ZERO));
        let _ = c.take_streaming(lim2, None, vec![slot(200)]);
        let _ = c.take_streaming(lim1, None, vec![slot(100)]);
        // Only part 0 remains open; tail refinement cuts it up to depth
        c.width = Some(U256::from_be_bytes(c.parts[0].1 .0) / U256::from(100u8));
        let made = c.refine_tail(4);
        assert_eq!(
            made, 3,
            "tail refinement opens up to depth total open parts"
        );
        assert_eq!(c.parts.iter().filter(|p| p.0.is_some()).count(), 4);
    }

    #[test]
    fn refine_bounded_splits_next_idle_wide_part_when_lowest_is_in_flight() {
        let mut c = Chunked::split(B256::ZERO, B256::ZERO, 4);
        c.parts[0] = (Some(key(0)), key(999), true);
        c.parts[1] = (Some(key(1000)), key(100_999), false);
        c.width = Some(U256::from(1000u64));
        c.held = 10;
        let made = c.refine_bounded(4);
        assert_eq!(made, 3, "refines the next idle wide part to fill depth");
        let ok = c.window(10, 4);
        assert_eq!(ok.iter().filter(|o| **o).count(), 4);
    }

    #[test]
    fn split_account_space_scales_up_to_32_and_default_range_workers_is_16() {
        assert_eq!(Config::default().range_workers, 16);
        for n in [16usize, 32] {
            let ranges = split_account_space(n);
            assert_eq!(ranges.len(), n);
            assert_eq!(ranges[0].0, B256::ZERO);
            assert_eq!(ranges[n - 1].1, B256::repeat_byte(0xff));
            for w in ranges.windows(2) {
                let prev_hi = U256::from_be_bytes(w[0].1 .0);
                let next_lo = U256::from_be_bytes(w[1].0 .0);
                assert_eq!(prev_hi + U256::from(1u8), next_lo);
            }
        }
    }

    /// A rate-limited or partial chunk answer (`more == true` with slot_bytes << request_bytes)
    /// scales its key span up to 90% of `request_bytes` instead of poisoning narrow chunk width
    /// downward for fast peers; a sparse narrow chunk finishing below half the budget widens back.
    #[test]
    fn observe_width_normalizes_small_answers_and_widens_on_sparse_chunks() {
        let mut c = Chunked::split(B256::ZERO, B256::ZERO, 2);
        let budget = 2 * 1024 * 1024;
        c.observe_width(
            key(0),
            key(100_000),
            Some(key(999)),
            true,
            256 * 1024,
            budget,
        );
        let w = c.width.expect("width recorded");
        assert!(
            w >= U256::from(7_000u64) && w <= U256::from(7_300u64),
            "expected budget-normalized width ~7200, got {w}"
        );

        c.observe_width(key(0), key(100_000), Some(key(9_999)), true, budget, budget);
        assert_eq!(c.width, Some(U256::from(8_999u64)));

        c.observe_width(
            key(0),
            key(8_999),
            Some(key(8_500)),
            false,
            128 * 1024,
            budget,
        );
        assert_eq!(c.width, Some(U256::from(17_998u64)));
    }
}

#[cfg(test)]
mod disk_lengths {
    use super::*;

    /// a corrupt count in a stored cursor is refused without reserving memory for it.
    #[test]
    fn audit_gap1308_a_corrupt_count_reserves_nothing_and_is_refused() {
        let mut b = vec![0u8; 32];
        b.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(dec_heal_front(&b).is_none());
        assert!(dec_account_ranges(&u32::MAX.to_be_bytes()).is_none());
        let ok = enc_account_ranges(&[(B256::ZERO, B256::repeat_byte(0xff))]);
        assert_eq!(
            dec_account_ranges(&ok),
            Some(vec![(B256::ZERO, B256::repeat_byte(0xff))])
        );
    }
}

#[cfg(test)]
mod node_batches {
    use super::*;

    /// Full batches already fill the pipeline: the batch size stays `nodes`.
    #[test]
    fn full_batches_that_fill_the_pipeline_keep_the_batch_size() {
        assert_eq!(node_step(20_000, 1024, 16), 1024);
        assert_eq!(node_step(16 * 1024, 1024, 16), 1024);
        // a source that answers one request at a time
        assert_eq!(node_step(500, 1024, 1), 1024);
        assert_eq!(node_step(0, 1024, 1), 1024);
    }

    /// Fewer full batches than the pipeline holds: the paths are split so up to `depth`
    /// requests go out, one per idle peer.
    #[test]
    fn few_batches_are_split_across_the_pipeline() {
        let step = node_step(2_000, 1024, 16);
        assert_eq!(step, 125);
        assert_eq!(2_000usize.div_ceil(step), 16);
        // one full batch over 8 slots
        assert_eq!(node_step(1024, 1024, 8), 128);
        // fewer paths than slots: one path per request
        assert_eq!(node_step(5, 1024, 16), 1);
        // never above `nodes`
        assert!(node_step(3_000, 1024, 2) <= 1024);
    }
}
