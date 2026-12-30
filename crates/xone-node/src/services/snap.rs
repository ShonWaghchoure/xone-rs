//! snap/1 and xpre/1 served from the node's retained state window (`spec/snap/`).
//!
//! A request names a state root. The node answers it when the root is the state root of a canonical
//! block inside its retained window. Ranges, proofs and trie nodes are read from paged table walks
//! and streamed path proofs: serving a small range does not allocate memory proportional to
//! the whole state, and the chain lock is held only long enough to clone the environment. Any other
//! root is answered empty, as geth answers a root it does not hold. xpre/1 answers the address or
//! slot behind a hashed key from the preimage table.
//!
//! snap/1 range walks and xpre/3 chunk builds run concurrently up to the admission bounds.

use std::{
    collections::HashMap,
    sync::{atomic::Ordering::Relaxed, Arc},
    time::{Duration, Instant},
};

use alloy_primitives::{Bytes, B256};
use tokio::sync::mpsc::Receiver;
use xone_net::{eth::Message as Eth, peers::Peers, rlpx::PeerId, rlpx::Sub};
use xone_snap::{
    chunks,
    codec::Message,
    preimage::{self, Preimages},
    server::{byte_codes_from, empty_reply, Admission, Handled, Limits, SERVE},
};

/// Client snap/1 request timeout. Answers slower than this are counted so a saturated host
/// can be told apart from a silent refusal.
const SNAP_SLOW: Duration = Duration::from_secs(10);
/// Client xpre/3 chunk timeout.
const CHUNK_SLOW: Duration = Duration::from_secs(120);
/// One refusal log line per peer in this window. Counters still count every event.
/// Disconnect lines are not rate-limited.
const REFUSE_LOG_EVERY_MS: u64 = 1_000;
/// Entries kept in the refusal-log map before old ones go.
const MAX_REFUSE_LOG_PEERS: usize = 1024;

fn log_snap_refusal(
    logged: &mut HashMap<PeerId, u64>,
    peer: PeerId,
    now_ms: u64,
    why: &str,
    tokens: i128,
    spent_ms: u64,
) {
    if logged
        .get(&peer)
        .is_some_and(|t| now_ms.saturating_sub(*t) < REFUSE_LOG_EVERY_MS)
    {
        return;
    }
    if logged.len() >= MAX_REFUSE_LOG_PEERS && !logged.contains_key(&peer) {
        logged.retain(|_, t| now_ms.saturating_sub(*t) < REFUSE_LOG_EVERY_MS.saturating_mul(60));
        if logged.len() >= MAX_REFUSE_LOG_PEERS {
            if let Some(old) = logged.iter().min_by_key(|(_, t)| *t).map(|(k, _)| *k) {
                logged.remove(&old);
            }
        }
    }
    logged.insert(peer, now_ms);
    eprintln!(
        "snap: refused peer {}: {why} tokens={tokens} spent_ms={spent_ms}",
        super::short(&peer)
    );
}

fn log_snap_disconnect(peer: PeerId, why: &str, tokens: i128, spent_ms: u64) {
    SERVE.snap_disconnects.fetch_add(1, Relaxed);
    eprintln!(
        "snap: disconnect peer {}: {why} tokens={tokens} spent_ms={spent_ms}",
        super::short(&peer)
    );
}

/// Successful answers with returned data use weight 1. Empty answers keep weight 4.
fn release_snap_answer(
    adm: &mut Admission,
    peer: PeerId,
    ticket: u64,
    has_data: bool,
    sent: usize,
    took: Duration,
) {
    if has_data {
        adm.release_ok(peer, ticket, sent, took);
    } else {
        adm.release(peer, ticket, sent, took);
    }
}

fn preimages_have_data(preimages: &[Bytes]) -> bool {
    preimages.iter().any(|p| !p.is_empty())
}

fn note_slow(kind: &str, peer: PeerId, took: Duration, limit: Duration) {
    if took >= limit {
        if kind == "chunk" {
            SERVE.chunk_slow.fetch_add(1, Relaxed);
        } else {
            SERVE.snap_slow.fetch_add(1, Relaxed);
        }
        eprintln!(
            "snap: {kind} peer {} took {} ms (timeout {} ms)",
            super::short(&peer),
            took.as_millis(),
            limit.as_millis()
        );
    }
}
use xone_sync::mdbx::{rowsnap, snapserve};
use xone_sync::store::Store;

use super::core::Core;

pub struct SnapServer {
    core: Arc<Core>,
    peers: Peers,
    admission: Arc<std::sync::Mutex<Admission>>,
    chunk_admission: Arc<std::sync::Mutex<Admission>>,
    start: Instant,
    /// `--p2p.maxupload`: snap answers count against it.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
    /// A peer refused more than [`Limits::strikes`] times in a row: its session is closed once
    /// the empty answer of that request is sent ([`Self::run`]).
    close: Option<PeerId>,
    /// Last refusal log time per peer, so a burst writes one line per second.
    refuse_logged: HashMap<PeerId, u64>,
}

/// Blocks below the head a node on disk state serves snap/1 for: a mainnet pivot stays in
/// it for about 15 minutes; the window of a request is built once per head from the changesets.
pub(crate) const DISK_WINDOW: u64 = 448;

/// One request of a peer: the capability, the code relative to it and the body.
pub type Request = (PeerId, Sub, u64, Bytes);

fn root_of(m: &Message) -> Option<B256> {
    match m {
        Message::GetAccountRange(r) => Some(r.root),
        Message::GetStorageRanges(r) => Some(r.root),
        Message::GetTrieNodes(r) => Some(r.root),
        _ => None,
    }
}

/// The block whose state root `root` is, among the blocks a node serves snap/1 for: the last
/// `window` blocks below `tip` and, on an XDPoS V2 chain (`gap` is its `(epoch, gap)`), the gap
/// blocks (`k * epoch - gap`) within `retention`. A gap block holds the candidate pool and, on a PQ
/// chain, the vote keys a joiner needs to verify the QCs of its epoch; it is older than the window
/// by the time the epoch ends, and a pivot lies up to an epoch beyond it, so no peer could serve
/// it before. `header` gives `(state_root, hash)` of a block.
fn served_block(
    tip: u64,
    window: u64,
    retention: u64,
    gap: Option<(u64, u64)>,
    root: B256,
    header: impl Fn(u64) -> Option<(B256, B256)>,
) -> Option<(u64, B256)> {
    let at = |n: u64| header(n).filter(|(r, _)| *r == root).map(|(_, h)| (n, h));
    (tip.saturating_sub(window)..=tip)
        .rev()
        .find_map(at)
        .or_else(|| {
            let (epoch, gap) = gap.filter(|(e, _)| *e > 0)?;
            let first = tip.saturating_sub(retention);
            let last = tip.saturating_sub(window);
            let mut n = (first + gap).next_multiple_of(epoch) - gap;
            while n <= last {
                if let Some(found) = at(n) {
                    return Some(found);
                }
                n += epoch;
            }
            None
        })
}

#[cfg(test)]
mod served_block_tests {
    use super::served_block;
    use alloy_primitives::B256;

    /// the root of block `n` is `n` as a hash
    fn root(n: u64) -> B256 {
        B256::left_padding_from(&n.to_be_bytes())
    }

    fn find(tip: u64, retention: u64, gap: Option<(u64, u64)>, n: u64) -> Option<u64> {
        served_block(tip, 127, retention, gap, root(n), |b| {
            (b <= tip).then(|| (root(b), root(b)))
        })
        .map(|(b, _)| b)
    }

    #[test]
    fn a_gap_block_below_the_window_is_served_while_it_is_retained() {
        let v2 = Some((90, 45));
        // inside the window: every block, as before
        assert_eq!(find(2000, 4096, v2, 1900), Some(1900));
        // gap blocks 1845 and 1755 (k * 90 - 45) are below the window
        assert_eq!(find(2000, 4096, v2, 1845), Some(1845));
        assert_eq!(find(2000, 4096, v2, 1755), Some(1755));
        // other blocks below the window are not
        assert_eq!(find(2000, 4096, v2, 1846), None);
        assert_eq!(find(2000, 4096, v2, 1800), None);
        // a gap block past the retained state is not
        assert_eq!(find(2000, 1000, v2, 855), None);
        assert_eq!(find(2000, 1000, v2, 1035), Some(1035));
        // a chain without V2 keeps the window alone
        assert_eq!(find(2000, 4096, None, 1845), None);
    }

    #[test]
    fn refusal_logs_are_rate_limited_per_peer() {
        let mut logged = std::collections::HashMap::new();
        let peer = alloy_primitives::B512::repeat_byte(1);
        super::log_snap_refusal(&mut logged, peer, 0, "rate", -1, 300);
        assert_eq!(logged.get(&peer), Some(&0));
        super::log_snap_refusal(&mut logged, peer, 500, "rate", -1, 300);
        assert_eq!(logged.get(&peer), Some(&0));
        super::log_snap_refusal(&mut logged, peer, 1_000, "sessions", 0, 300);
        assert_eq!(logged.get(&peer), Some(&1_000));
    }
}

impl SnapServer {
    pub fn new(core: Arc<Core>, peers: Peers) -> Self {
        Self {
            core,
            peers,
            admission: Arc::new(std::sync::Mutex::new(Admission::new(Limits::default()))),
            chunk_admission: Arc::new(std::sync::Mutex::new(Admission::new(Limits::chunks()))),
            start: Instant::now(),
            budget: None,
            close: None,
            refuse_logged: HashMap::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn log_refuse(&mut self, peer: PeerId, why: &str, chunk: bool) {
        let now = self.now_ms();
        let (tokens, spent) = if chunk {
            let a = self.chunk_admission();
            (a.tokens(), a.spent_took_ms())
        } else {
            let a = self.admission();
            (a.tokens(), a.spent_took_ms())
        };
        log_snap_refusal(&mut self.refuse_logged, peer, now, why, tokens, spent);
    }

    fn log_disconnect(&self, peer: PeerId, why: &str) {
        let a = self.admission();
        log_snap_disconnect(peer, why, a.tokens(), a.spent_took_ms());
    }

    fn admission(&self) -> std::sync::MutexGuard<'_, Admission> {
        self.admission.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn chunk_admission(&self) -> std::sync::MutexGuard<'_, Admission> {
        self.chunk_admission
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The canonical block in the snap window whose state root is `root`.
    ///
    /// geth's snap server only holds the last 128 states (the tip and 127
    /// ancestors). A root older than that is answered empty (Hive AccountRange
    /// test 11: genesis after 128+ blocks). `--history.state` may be larger;
    /// this protocol limit stays at 127.
    fn block_of(&self, root: B256) -> Option<(u64, B256)> {
        let h = self.core.hist.read();
        let tip = h.tip_number();
        // a node on disk state serves a block below its head from its changesets: a client
        // keeps its pivot while it downloads, minutes and hundreds of blocks, as geth-XDC serves it
        let window = if self.core.disk_state && !self.core.archive {
            self.core.retention.min(DISK_WINDOW)
        } else {
            self.core.retention.min(127)
        };
        let x = &self.core.spec.xdpos;
        let gap = x.v2.is_some().then_some((x.epoch, x.gap));
        served_block(tip, window, self.core.retention, gap, root, |n| {
            let x = h.header_at(n)?;
            Some((x.state_root, x.hash()))
        })
    }

    /// Block hash used to open a snap view for the root of `msg`. A storage-trie root of
    /// `GetTrieNodes` is served from the tip, where the account that owns it lives. An account or
    /// storage range for a root outside the window has no view: it is answered empty without
    /// a state copy.
    fn view_hash_of(&self, msg: &Message) -> Option<B256> {
        let root = root_of(msg)?;
        if let Some((_, hash)) = self.block_of(root) {
            return Some(hash);
        }
        if !matches!(msg, Message::GetTrieNodes(_)) {
            return None;
        }
        let h = self.core.hist.read();
        let x = h.header_at(h.tip_number())?;
        Some(x.hash())
    }

    /// xpre/3 GetStateChunks: a compressed chunk of the state at a root of the retained window.
    /// A root outside the window, a refused request, or a spent upload budget is answered empty,
    /// which sends the client to snap/1.
    #[allow(clippy::too_many_arguments)]
    async fn serve_chunk(
        core: Arc<Core>,
        chunk_admission: Arc<std::sync::Mutex<Admission>>,
        budget: Option<Arc<super::upload_budget::UploadBudget>>,
        peer: PeerId,
        sub: Sub,
        req: chunks::GetStateChunks,
        hash: Option<B256>,
        t0: Instant,
        ticket: u64,
    ) -> Eth {
        let empty = chunks::Message::Answer(chunks::StateChunks::empty(req.id));
        let start = req.start_key();
        let (reply_code, out, raw_bytes) = match (hash, start) {
            (Some(hash), Ok((start, from_slot))) if start <= req.end => {
                let chunk_budget = usize::try_from(req.bytes)
                    .unwrap_or(chunks::MAX_CHUNK)
                    .clamp(64 * 1024, chunks::MAX_CHUNK);
                let (req_id, root, end, codecs) = (req.id, req.root, req.end, req.codecs);
                let res = tokio::task::spawn_blocking(move || {
                    let (header, disk) =
                        core.chain.with_store(|s| (s.header(hash), s.disk_state()));
                    let rows = match header {
                        Some(h) if !disk => core.state_view(hash, h.state_root).ok(),
                        _ => None,
                    };
                    let view = match rows {
                        Some(v) => SnapAnswer::Rows(v),
                        None => {
                            SnapAnswer::Disk(core.chain.with_store(|s| snapserve::view(s, hash))?)
                        }
                    };
                    let Some(body) = view.state_chunk(root, start, from_slot, end, chunk_budget)?
                    else {
                        return Ok(None);
                    };
                    let ans = chunks::StateChunks::seal(req_id, &body, &codecs);
                    let raw = usize::try_from(ans.len).unwrap_or(usize::MAX);
                    let msg = chunks::Message::Answer(ans);
                    let code = msg.code();
                    let out = msg.encode();
                    Ok::<_, xone_state::Missing>(Some((code, out, raw)))
                })
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
                match res {
                    Some((c, out, raw)) if out.len() <= xone_snap::codec::MAX_MESSAGE => {
                        (c, out, Some(raw))
                    }
                    _ => (empty.code(), empty.encode(), None),
                }
            }
            _ => (empty.code(), empty.encode(), None),
        };
        let took = t0.elapsed();
        note_slow("chunk", peer, took, CHUNK_SLOW);
        match raw_bytes {
            Some(raw) => {
                chunk_admission
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .release_chunk(peer, ticket, out.len().max(raw), raw, took);
            }
            None => {
                chunk_admission
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .release(peer, ticket, out.len(), took);
            }
        }
        super::upload_budget::charge(budget.as_deref(), out.len());
        Eth::Sub {
            sub,
            code: reply_code,
            body: out.into(),
        }
    }

    async fn answer_chunks(
        &mut self,
        peer: PeerId,
        sub: Sub,
        code: u64,
        body: &[u8],
        now: u64,
    ) -> Option<Eth> {
        if sub != Sub::Xpre3 {
            return None;
        }
        let Ok(chunks::Message::Get(req)) = chunks::Message::decode(code, body) else {
            return None;
        };
        let empty = chunks::Message::Answer(chunks::StateChunks::empty(req.id));
        if !super::upload_budget::allows(self.budget.as_deref()) {
            SERVE.chunk_refused_budget.fetch_add(1, Relaxed);
            self.log_refuse(peer, "chunk upload budget", true);
            return Some(Eth::Sub {
                sub,
                code: empty.code(),
                body: empty.encode().into(),
            });
        }
        let chunk_admit = self.chunk_admission().admit(peer, now);
        if let Err(why) = chunk_admit {
            SERVE.refuse_chunk(why);
            self.log_refuse(peer, &format!("chunk {}", why.as_str()), true);
            return Some(Eth::Sub {
                sub,
                code: empty.code(),
                body: empty.encode().into(),
            });
        }
        let ticket = self.chunk_admission().ticket();
        let t0 = Instant::now();
        let hash = self.block_of(req.root).map(|(_, h)| h);
        Some(
            Self::serve_chunk(
                self.core.clone(),
                self.chunk_admission.clone(),
                self.budget.clone(),
                peer,
                sub,
                req,
                hash,
                t0,
                ticket,
            )
            .await,
        )
    }

    /// `--p2p.maxupload`.
    pub fn with_budget(mut self, b: Option<Arc<super::upload_budget::UploadBudget>>) -> Self {
        self.budget = b;
        self
    }

    async fn answer(&mut self, peer: PeerId, sub: Sub, code: u64, body: &[u8]) -> Option<Eth> {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (code, body) = match sub {
            Sub::Snap | Sub::Snap2 => {
                // EIP-8189: GetTrieNodes is removed on snap/2; drop the peer.
                if sub == Sub::Snap2
                    && (code == xone_snap::codec::GET_TRIE_NODES
                        || code == xone_snap::codec::TRIE_NODES)
                {
                    let _ = self
                        .peers
                        .disconnect(&peer, xone_net::rlpx::DisconnectReason::ProtocolError);
                    return None;
                }
                let msg = Message::decode(code, body).ok()?;
                let empty = empty_reply(&msg)?;
                if !super::upload_budget::allows(self.budget.as_deref()) {
                    // the budget is spent; the empty answer sends the peer elsewhere
                    SERVE.snap_refused_budget.fetch_add(1, Relaxed);
                    self.log_refuse(peer, "upload budget", false);
                    return Some(Eth::Sub {
                        sub,
                        code: empty.code(),
                        body: empty.encode().into(),
                    });
                }
                let checked = self.admission().check(peer, now, &msg);
                if let Some(h) = checked {
                    let m = match h {
                        Handled::Reply(m) => m,
                        Handled::RateExceeded { reply: m, why } => {
                            SERVE.refuse_snap(why);
                            self.log_refuse(peer, why.as_str(), false);
                            m
                        }
                        // ADR-007 Q15: repeated refusals disconnect; the empty answer still goes
                        // first, so the peer moves on at once
                        Handled::Disconnect => {
                            self.log_disconnect(peer, "consecutive snap refusals");
                            self.close = Some(peer);
                            empty
                        }
                    };
                    return Some(Eth::Sub {
                        sub,
                        code: m.code(),
                        body: m.encode().into(),
                    });
                }
                // bytecodes pay the rate budget like every other snap answer
                let ticket = self.admission().ticket();
                if let Message::GetByteCodes(r) = &msg {
                    let t0 = Instant::now();
                    let reply = Message::ByteCodes(byte_codes_from(r, |h| self.core.code(*h)));
                    let body = reply.encode();
                    let took = t0.elapsed();
                    note_slow("snap", peer, took, SNAP_SLOW);
                    release_snap_answer(
                        &mut self.admission(),
                        peer,
                        ticket,
                        !reply.is_no_data(),
                        body.len(),
                        took,
                    );
                    super::upload_budget::charge(self.budget.as_deref(), body.len());
                    return Some(Eth::Sub {
                        sub,
                        code: reply.code(),
                        body: body.into(),
                    });
                }
                // the state copy of an in-memory view is part of the work the request costs
                let t0 = Instant::now();
                let (reply_code, body) = match self.view_hash_of(&msg) {
                    Some(hash) => {
                        Self::serve_view(
                            self.core.clone(),
                            self.admission.clone(),
                            self.budget.clone(),
                            peer,
                            hash,
                            msg,
                            empty,
                            t0,
                            ticket,
                        )
                        .await
                    }
                    None => {
                        self.admission().release(peer, ticket, 0, t0.elapsed());
                        self.log_refuse(peer, "root not served", false);
                        let body = empty.encode();
                        super::upload_budget::charge(self.budget.as_deref(), body.len());
                        (empty.code(), body)
                    }
                };
                (reply_code, body)
            }
            Sub::Xpre | Sub::Xpre3 if code >= chunks::GET_STATE_CHUNKS => {
                return self.answer_chunks(peer, sub, code, body, now).await;
            }
            Sub::Xpre | Sub::Xpre3 => {
                let preimage::Message::Get(req) = preimage::Message::decode(code, body).ok()?
                else {
                    return None;
                };
                // preimage lookups pay the snap rate budget and the upload budget;
                // over either the request is dropped
                if !super::upload_budget::allows(self.budget.as_deref()) {
                    SERVE.snap_refused_budget.fetch_add(1, Relaxed);
                    self.log_refuse(peer, "preimage upload budget", false);
                    return None;
                }
                let preimage_admit = self.admission().admit(peer, now);
                if let Err(why) = preimage_admit {
                    SERVE.refuse_snap(why);
                    self.log_refuse(peer, &format!("preimage {}", why.as_str()), false);
                    return None;
                }
                let ticket = self.admission().ticket();
                let t0 = Instant::now();
                let reply = Preimages {
                    id: req.id,
                    preimages: self.core.chain.with_store(|st| {
                        req.hashes
                            .iter()
                            .take(preimage::MAX_PREIMAGES)
                            .filter_map(|h| st.preimage(*h))
                            .collect()
                    }),
                };
                let has_data = preimages_have_data(&reply.preimages);
                let m = preimage::Message::Answer(reply);
                let body = m.encode();
                let took = t0.elapsed();
                note_slow("snap", peer, took, SNAP_SLOW);
                release_snap_answer(
                    &mut self.admission(),
                    peer,
                    ticket,
                    has_data,
                    body.len(),
                    took,
                );
                super::upload_budget::charge(self.budget.as_deref(), body.len());
                (m.code(), body)
            }
        };
        Some(Eth::Sub {
            sub,
            code,
            body: body.into(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_view(
        core: Arc<Core>,
        admission: Arc<std::sync::Mutex<Admission>>,
        budget: Option<Arc<super::upload_budget::UploadBudget>>,
        peer: PeerId,
        hash: B256,
        msg: Message,
        empty: Message,
        t0: Instant,
        ticket: u64,
    ) -> (u64, Vec<u8>) {
        // the view (a state copy, or a disk walk) and the answer are blocking work
        let answer = tokio::task::spawn_blocking(move || {
            // Prefer the in-memory retained state (changesets already rewound). Disk table
            // walks of a non-head root can return the head tables.
            // An in-memory view is shared by every request at this block (`Core::state_view`):
            // no state copy per request.
            let (header, disk) = core.chain.with_store(|s| (s.header(hash), s.disk_state()));
            let rows = match header {
                Some(h) if !disk => core.state_view(hash, h.state_root).ok(),
                _ => None,
            };
            let view = match rows {
                Some(v) => SnapAnswer::Rows(v),
                None => SnapAnswer::Disk(core.chain.with_store(|s| snapserve::view(s, hash))?),
            };
            view.handle(&msg)
        })
        .await;
        let (reply, charged) = match answer {
            Ok(Ok(m)) if !m.is_no_data() => (m, true),
            Ok(Ok(m)) => (m, false),
            _ => (empty, false),
        };
        let body = reply.encode();
        let took = t0.elapsed();
        note_slow("snap", peer, took, SNAP_SLOW);
        let mut adm = admission.lock().unwrap_or_else(|e| e.into_inner());
        if charged {
            adm.release_ok(peer, ticket, body.len(), took);
        } else {
            adm.release(peer, ticket, body.len(), took);
        }
        super::upload_budget::charge(budget.as_deref(), body.len());
        (reply.code(), body)
    }

    /// Serves admitted snap/1 range and trie-node requests concurrently up to `Limits::sessions`
    /// and `Limits::per_peer`, so one slow disk walk does not stall other in-flight requests.
    pub async fn run(mut self, mut rx: Receiver<Request>) {
        while let Some((peer, sub, code, body)) = rx.recv().await {
            if matches!(sub, Sub::Snap | Sub::Snap2) {
                if sub == Sub::Snap2
                    && (code == xone_snap::codec::GET_TRIE_NODES
                        || code == xone_snap::codec::TRIE_NODES)
                {
                    let _ = self
                        .peers
                        .disconnect(&peer, xone_net::rlpx::DisconnectReason::ProtocolError);
                    continue;
                }
                let Ok(msg) = Message::decode(code, &body) else {
                    continue;
                };
                let Some(empty) = empty_reply(&msg) else {
                    continue;
                };
                if !super::upload_budget::allows(self.budget.as_deref()) {
                    SERVE.snap_refused_budget.fetch_add(1, Relaxed);
                    self.log_refuse(peer, "upload budget", false);
                    let _ = self.peers.send(
                        &peer,
                        Eth::Sub {
                            sub,
                            code: empty.code(),
                            body: empty.encode().into(),
                        },
                    );
                    continue;
                }
                let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let checked = self.admission().check(peer, now, &msg);
                if let Some(h) = checked {
                    let m = match h {
                        Handled::Reply(m) => m,
                        Handled::RateExceeded { reply: m, why } => {
                            SERVE.refuse_snap(why);
                            self.log_refuse(peer, why.as_str(), false);
                            m
                        }
                        Handled::Disconnect => {
                            self.log_disconnect(peer, "consecutive snap refusals");
                            self.close = Some(peer);
                            empty
                        }
                    };
                    let _ = self.peers.send(
                        &peer,
                        Eth::Sub {
                            sub,
                            code: m.code(),
                            body: m.encode().into(),
                        },
                    );
                    if let Some(p) = self.close.take() {
                        let _ = self
                            .peers
                            .disconnect(&p, xone_net::rlpx::DisconnectReason::UselessPeer);
                    }
                    continue;
                }
                let ticket = self.admission().ticket();
                if let Message::GetByteCodes(r) = &msg {
                    let t0 = Instant::now();
                    let reply = Message::ByteCodes(byte_codes_from(r, |h| self.core.code(*h)));
                    let out = reply.encode();
                    let took = t0.elapsed();
                    note_slow("snap", peer, took, SNAP_SLOW);
                    release_snap_answer(
                        &mut self.admission(),
                        peer,
                        ticket,
                        !reply.is_no_data(),
                        out.len(),
                        took,
                    );
                    super::upload_budget::charge(self.budget.as_deref(), out.len());
                    let _ = self.peers.send(
                        &peer,
                        Eth::Sub {
                            sub,
                            code: reply.code(),
                            body: out.into(),
                        },
                    );
                    continue;
                }
                let t0 = Instant::now();
                let Some(hash) = self.view_hash_of(&msg) else {
                    self.admission().release(peer, ticket, 0, t0.elapsed());
                    self.log_refuse(peer, "root not served", false);
                    let out = empty.encode();
                    super::upload_budget::charge(self.budget.as_deref(), out.len());
                    let _ = self.peers.send(
                        &peer,
                        Eth::Sub {
                            sub,
                            code: empty.code(),
                            body: out.into(),
                        },
                    );
                    continue;
                };
                let core = self.core.clone();
                let admission = self.admission.clone();
                let budget = self.budget.clone();
                let peers = self.peers.clone();
                tokio::spawn(async move {
                    let (reply_code, out) = Self::serve_view(
                        core, admission, budget, peer, hash, msg, empty, t0, ticket,
                    )
                    .await;
                    let _ = peers.send(
                        &peer,
                        Eth::Sub {
                            sub,
                            code: reply_code,
                            body: out.into(),
                        },
                    );
                });
                continue;
            }
            if sub == Sub::Xpre3 && code >= chunks::GET_STATE_CHUNKS {
                if let Ok(chunks::Message::Get(req)) = chunks::Message::decode(code, &body) {
                    let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if !super::upload_budget::allows(self.budget.as_deref()) {
                        SERVE.chunk_refused_budget.fetch_add(1, Relaxed);
                        self.log_refuse(peer, "chunk upload budget", true);
                        let empty = chunks::Message::Answer(chunks::StateChunks::empty(req.id));
                        let _ = self.peers.send(
                            &peer,
                            Eth::Sub {
                                sub,
                                code: empty.code(),
                                body: empty.encode().into(),
                            },
                        );
                        continue;
                    }
                    let chunk_admit = self.chunk_admission().admit(peer, now);
                    if let Err(why) = chunk_admit {
                        SERVE.refuse_chunk(why);
                        self.log_refuse(peer, &format!("chunk {}", why.as_str()), true);
                        let empty = chunks::Message::Answer(chunks::StateChunks::empty(req.id));
                        let _ = self.peers.send(
                            &peer,
                            Eth::Sub {
                                sub,
                                code: empty.code(),
                                body: empty.encode().into(),
                            },
                        );
                        continue;
                    }
                    let ticket = self.chunk_admission().ticket();
                    let t0 = Instant::now();
                    let hash = self.block_of(req.root).map(|(_, h)| h);
                    let core = self.core.clone();
                    let chunk_admission = self.chunk_admission.clone();
                    let budget = self.budget.clone();
                    let peers = self.peers.clone();
                    tokio::spawn(async move {
                        let reply = Self::serve_chunk(
                            core,
                            chunk_admission,
                            budget,
                            peer,
                            sub,
                            req,
                            hash,
                            t0,
                            ticket,
                        )
                        .await;
                        let _ = peers.send(&peer, reply);
                    });
                }
                continue;
            }
            if let Some(reply) = self.answer(peer, sub, code, &body).await {
                let _ = self.peers.send(&peer, reply);
            }
            if let Some(p) = self.close.take() {
                let _ = self
                    .peers
                    .disconnect(&p, xone_net::rlpx::DisconnectReason::UselessPeer);
            }
        }
    }
}

enum SnapAnswer {
    Rows(std::sync::Arc<rowsnap::RowSnap>),
    Disk(snapserve::DiskSnap),
}

impl SnapAnswer {
    fn state_chunk(
        &self,
        root: B256,
        start: B256,
        from_slot: Option<B256>,
        end: B256,
        budget: usize,
    ) -> Result<Option<chunks::ChunkBody>, xone_state::Missing> {
        match self {
            Self::Rows(v) => Ok(v.state_chunk(root, start, from_slot, end, budget)),
            Self::Disk(v) => v.state_chunk(root, start, from_slot, end, budget),
        }
    }

    fn handle(
        &self,
        msg: &xone_snap::codec::Message,
    ) -> Result<xone_snap::codec::Message, xone_state::Missing> {
        match self {
            Self::Rows(v) => v.handle(msg),
            Self::Disk(v) => v.handle(msg),
        }
    }
}

#[cfg(test)]
mod budget_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::{keccak256, B512, KECCAK256_EMPTY};
    use xone_snap::{codec::GetByteCodes, preimage::GetPreimages};

    fn server(tag: &str) -> (SnapServer, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("xone-snap-budget-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let (spec, g) = (net.spec().unwrap(), net.genesis().unwrap());
        let core = Arc::new(Core::open(spec, &g, &d.join("xone"), 0).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("snap-budget", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        (SnapServer::new(core, peers), d)
    }

    fn codes(n: usize) -> Message {
        Message::GetByteCodes(GetByteCodes {
            id: 7,
            hashes: vec![KECCAK256_EMPTY; n],
            bytes: 1 << 20,
        })
    }

    /// bytecode and preimage answers take from the snap rate budget, and a peer over it
    /// gets an empty bytecode answer and no preimage answer.
    #[test]
    fn audit_sec1314_bytecodes_and_preimages_pay_the_rate_budget() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("rate");
        let peer = B512::repeat_byte(3);
        let full = s.admission().tokens();
        let req = codes(4);
        let ask = |s: &mut SnapServer, m: &Message| {
            rt.block_on(s.answer(peer, Sub::Snap, m.code(), &m.encode()))
        };
        let reply = |e: Option<Eth>| match e {
            Some(Eth::Sub { code, body, .. }) => Message::decode(code, &body).unwrap(),
            other => panic!("no snap answer: {other:?}"),
        };
        match reply(ask(&mut s, &req)) {
            Message::ByteCodes(b) => assert_eq!(b.codes.len(), 4),
            m => panic!("{m:?}"),
        }
        assert!(
            s.admission().tokens() < full,
            "a served bytecode answer is charged"
        );
        // far below zero, so the refill between two calls does not lift it
        s.admission().set_tokens(-(1 << 50));
        match reply(ask(&mut s, &req)) {
            Message::ByteCodes(b) => assert!(b.codes.is_empty(), "over the budget: empty"),
            m => panic!("{m:?}"),
        }
        // preimages: refused over the budget, answered and charged under it
        let pre = preimage::Message::Get(GetPreimages {
            id: 1,
            hashes: vec![keccak256(b"x")],
        });
        let ask_pre =
            |s: &mut SnapServer| rt.block_on(s.answer(peer, Sub::Xpre, pre.code(), &pre.encode()));
        assert!(ask_pre(&mut s).is_none());
        s.admission().set_tokens(full);
        assert!(ask_pre(&mut s).is_some());
        assert!(
            s.admission().tokens() < full,
            "a served preimage answer is charged"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// empty bytecode and preimage answers keep WORK_WEIGHT 4, so a 250 ms empty reply still
    /// empties the bucket; an answer with data uses weight 1 and does not.
    #[test]
    fn empty_bytecode_and_preimage_answers_keep_work_weight() {
        let p = B512::repeat_byte(4);
        let empty_codes = Message::ByteCodes(xone_snap::codec::ByteCodes {
            id: 1,
            codes: vec![],
        });
        let mut empty = Admission::new(Limits::default());
        empty.admit(p, 0).unwrap();
        let empty_ticket = empty.ticket();
        super::release_snap_answer(
            &mut empty,
            p,
            empty_ticket,
            !empty_codes.is_no_data(),
            16,
            std::time::Duration::from_millis(400),
        );
        assert_eq!(empty.admit(p, 400), Err(xone_snap::server::Reject::Rate));

        let filled = Message::ByteCodes(xone_snap::codec::ByteCodes {
            id: 1,
            codes: vec![Bytes::from(vec![0x60, 0x00])],
        });
        let mut ok = Admission::new(Limits::default());
        ok.admit(p, 0).unwrap();
        let ok_ticket = ok.ticket();
        super::release_snap_answer(
            &mut ok,
            p,
            ok_ticket,
            !filled.is_no_data(),
            16,
            std::time::Duration::from_millis(250),
        );
        assert_eq!(ok.admit(p, 250), Ok(()));

        assert!(!super::preimages_have_data(&[]));
        assert!(super::preimages_have_data(&[Bytes::from(vec![1])]));
        let mut pre = Admission::new(Limits::default());
        pre.admit(p, 0).unwrap();
        let pre_ticket = pre.ticket();
        super::release_snap_answer(
            &mut pre,
            p,
            pre_ticket,
            super::preimages_have_data(&[]),
            16,
            std::time::Duration::from_millis(400),
        );
        assert_eq!(pre.admit(p, 400), Err(xone_snap::server::Reject::Rate));
    }

    /// a peer that spent the rate bucket and is refused more than `strikes` times in a row still
    /// gets the empty answer, and the refusal that passes the limit closes its session.
    #[test]
    fn repeated_refusals_disconnect_the_peer() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("strikes");
        let peer = B512::repeat_byte(5);
        let req = codes(1);
        let mut silent = 0;
        for _ in 0..4 {
            s.admission()
                .release(peer, 0, 1 << 50, std::time::Duration::ZERO);
            if rt
                .block_on(s.answer(peer, Sub::Snap, req.code(), &req.encode()))
                .is_none()
            {
                silent += 1;
            }
        }
        assert_eq!(
            silent, 0,
            "a refused request was dropped silently instead of answered empty"
        );
        assert_eq!(s.close, Some(peer), "the fourth refusal closes the session");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// an account range for a root that no block of the window has is answered
    /// empty. (The state-copy counter is `#[cfg(test)]` inside xone-sync, so this crate
    /// cannot read it.)
    #[test]
    fn audit_xor_hunt_334_an_unknown_root_copies_no_state() {
        use xone_snap::codec::GetAccountRange;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("unknown-root");
        let req = Message::GetAccountRange(GetAccountRange {
            id: 3,
            root: B256::repeat_byte(0xab),
            origin: B256::ZERO,
            limit: B256::repeat_byte(0xff),
            bytes: 1 << 20,
        });
        match rt.block_on(s.answer(B512::repeat_byte(4), Sub::Snap, req.code(), &req.encode())) {
            Some(Eth::Sub { code, body, .. }) => match Message::decode(code, &body).unwrap() {
                Message::AccountRange(a) => assert!(a.accounts.is_empty() && a.proof.is_empty()),
                m => panic!("{m:?}"),
            },
            other => panic!("no snap answer: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// snap/1 requests at one block of an in-memory state share one read view: three account
    /// range requests copy the whole state once, and every answer is the same.
    #[test]
    fn snap_requests_at_one_block_copy_the_state_once() {
        use xone_snap::codec::GetAccountRange;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("copies");
        let peer = B512::repeat_byte(4);
        let (_, head) = s.core.head();
        let root = s
            .core
            .chain
            .with_store(|st| st.header(head))
            .unwrap()
            .state_root;
        let req = Message::GetAccountRange(GetAccountRange {
            id: 3,
            root,
            origin: B256::ZERO,
            limit: B256::repeat_byte(0xff),
            bytes: 1 << 20,
        });
        assert!(s.core.held_state_view().is_none());
        let mut answers = Vec::new();
        let mut first_view = None;
        for _ in 0..3 {
            match rt.block_on(s.answer(peer, Sub::Snap, req.code(), &req.encode())) {
                Some(Eth::Sub { code, body, .. }) => match Message::decode(code, &body).unwrap() {
                    Message::AccountRange(a) => answers.push(a.accounts.len()),
                    m => panic!("{m:?}"),
                },
                other => panic!("no snap answer: {other:?}"),
            }
            let (h, view) = s
                .core
                .held_state_view()
                .expect("a served request keeps the view of its block");
            assert_eq!((h, view.root()), (head, root));
            // A request that built its own copy would replace the held view.
            match &first_view {
                None => first_view = Some(view),
                Some(v) => assert!(
                    std::sync::Arc::ptr_eq(v, &view),
                    "three requests at one block copy the state once, not once per request"
                ),
            }
        }
        assert!(answers[0] > 0, "the genesis state is served");
        assert!(answers.iter().all(|n| *n == answers[0]));
        let _ = std::fs::remove_dir_all(&d);
    }
}
