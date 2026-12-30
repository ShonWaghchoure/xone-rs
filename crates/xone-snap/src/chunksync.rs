//! Client side of xpre/3 state chunks (`spec/snap/state-chunks.md`): download accounts and their
//! storage as large compressed chunks from peers that share xpre/3, check every chunk, write the
//! rows through the snap store paths, and leave the rest to snap/1.
//!
//! When multiple peers or per-peer streams are available (`PeerSource::chunk_depth() > 1`), the
//! account hash space is split into disjoint shards (`Backend::ensure_account_tasks`) and chunks
//! stream concurrently across peers and shards. Realized decoded throughput is monitored: if the
//! chunk path cannot outpace snap/1, remaining shards are handed to snap/1 automatically with no
//! lost progress.
//!
//! A chunk is not proven state. The snap/1 heal and the final state root check still run over the
//! rows; when the root does not match, [`crate::client::sync_with`] discards the download and runs
//! snap/1 again without chunks.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use alloy_primitives::{Bytes, B256};

use crate::chunks::{self, ChunkBody, GetStateChunks, StateChunks, CHUNK_BYTES, CODECS};
use crate::client::{Backend, PeerSource, StoreError};

/// Why the xpre/3 compressed state-chunk download did not run or downloaded no chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkSkipReason {
    NoXpre3Peers,
    StaleProgress,
    ShardedAccountRanges,
    NoNextAccount,
    ZeroChunks,
}

impl ChunkSkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoXpre3Peers => "no_xpre3_peers",
            Self::StaleProgress => "stale_progress",
            Self::ShardedAccountRanges => "sharded_account_ranges",
            Self::NoNextAccount => "no_next_account",
            Self::ZeroChunks => "zero_chunks_downloaded",
        }
    }
}

/// What one chunk download did, for the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChunkStats {
    pub chunks: u64,
    /// Payload bytes on the wire.
    pub wire: u64,
    /// Uncompressed payload bytes.
    pub decoded: u64,
    /// Chunk peers given up (empty, timeout, lost, or a chunk that failed a check).
    pub fallbacks: u64,
    /// The account span is complete.
    pub complete: bool,
    /// Set when measured decoded throughput was too low to beat snap/1, so remaining shards were
    /// handed to snap/1 automatically.
    pub switched_to_snap1: bool,
    /// Measured decoded bytes per second when [`Self::switched_to_snap1`] triggered.
    pub measured_bps: Option<u64>,
    /// Set when no chunks were downloaded, stating why the chunk path was skipped or yielded none.
    pub skip_reason: Option<ChunkSkipReason>,
    /// Bytecodes fetched alongside chunks over snap/1.
    pub codes_fetched: u64,
}

/// Consecutive failed answers of one chunk download before it gives the rest to snap/1.
const MAX_FAILURES: u32 = 3;

fn note_fallback(st: &mut ChunkStats, why: &str) {
    st.fallbacks += 1;
    eprintln!("snap: state chunks: fallback: {why}");
}

/// Default minimum decoded throughput (12 MiB/s) required to stay on xpre/3 instead of switching
/// automatically to snap/1.
pub const DEFAULT_MIN_CHUNK_BPS: u64 = 12 * 1024 * 1024;

/// Automatic path-selection policy comparing measured xpre/3 decoded throughput against the
/// minimum rate needed to beat snap/1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThroughputPolicy {
    /// Minimum chunks received before the fast warmup threshold applies.
    pub min_chunks: u64,
    /// Minimum elapsed time before evaluating throughput once `min_chunks` have arrived.
    pub min_elapsed: Duration,
    /// Upper warmup bound: evaluate throughput even if fewer than `min_chunks` arrived.
    pub max_warmup: Duration,
    /// Minimum decoded bytes/sec required to stay on xpre/3 (0 disables automatic fallback).
    pub min_bytes_per_sec: u64,
}

impl Default for ThroughputPolicy {
    fn default() -> Self {
        Self {
            min_chunks: 8,
            min_elapsed: Duration::from_secs(8),
            max_warmup: Duration::from_secs(15),
            min_bytes_per_sec: DEFAULT_MIN_CHUNK_BPS,
        }
    }
}

impl ThroughputPolicy {
    /// Returns `Some(measured_bps)` when measured decoded throughput is below
    /// `self.min_bytes_per_sec` after warmup and the client should switch to snap/1.
    pub fn should_switch(&self, chunks: u64, decoded: u64, elapsed: Duration) -> Option<u64> {
        if self.min_bytes_per_sec == 0 || chunks == 0 {
            return None;
        }
        let ready = (chunks >= self.min_chunks && elapsed >= self.min_elapsed)
            || elapsed >= self.max_warmup;
        if !ready {
            return None;
        }
        let ms = elapsed.as_millis().max(1);
        let bps = u64::try_from(u128::from(decoded).saturating_mul(1000) / ms).unwrap_or(u64::MAX);
        (bps < self.min_bytes_per_sec).then_some(bps)
    }
}

#[derive(Debug, Clone, Copy)]
struct ShardJob {
    origin: B256,
    limit: B256,
    slot: Option<B256>,
}

fn log_switch(bps: u64, chunks: u64, elapsed: Duration, threshold: u64) {
    let mib_tenths = bps.saturating_mul(10) / (1024 * 1024);
    let thr_tenths = threshold.saturating_mul(10) / (1024 * 1024);
    let sec_tenths = u64::try_from(elapsed.as_millis() / 100).unwrap_or(u64::MAX);
    eprintln!(
        "snap: state chunks: switching to snap/1 (measured {}.{} MiB/s decoded over {} chunks in {}.{}s < {}.{} MiB/s threshold; remaining shards handed to snap/1)",
        mib_tenths / 10,
        mib_tenths % 10,
        chunks,
        sec_tenths / 10,
        sec_tenths % 10,
        thr_tenths / 10,
        thr_tenths % 10,
    );
}

/// Downloads the state at the store's root in chunks while `src` has a chunk peer. Returns the
/// stats, also when it stopped early: the cursors then say where snap/1 continues. Store errors
/// are returned.
pub fn download<P: PeerSource, B: Backend>(
    store: &mut B,
    src: &mut P,
    id: &mut u64,
) -> Result<ChunkStats, StoreError> {
    download_sharded(store, src, id, 16)
}

/// Like [`download`], splitting fresh downloads into up to `range_workers` disjoint shards when
/// `src.chunk_depth() > 1`.
pub fn download_sharded<P: PeerSource, B: Backend>(
    store: &mut B,
    src: &mut P,
    id: &mut u64,
    range_workers: usize,
) -> Result<ChunkStats, StoreError> {
    download_with_clock(
        store,
        src,
        id,
        range_workers,
        ThroughputPolicy::default(),
        Instant::now,
    )
}

fn download_with_clock<P: PeerSource, B: Backend, C: FnMut() -> Instant>(
    store: &mut B,
    src: &mut P,
    id: &mut u64,
    range_workers: usize,
    policy: ThroughputPolicy,
    mut now: C,
) -> Result<ChunkStats, StoreError> {
    let mut st = ChunkStats::default();
    let root = store.progress().root;
    if !src.has_state_chunks() {
        st.skip_reason = Some(ChunkSkipReason::NoXpre3Peers);
        return Ok(st);
    }
    if store.progress().stale {
        st.skip_reason = Some(ChunkSkipReason::StaleProgress);
        return Ok(st);
    }
    let Some(at) = store.progress().next_account else {
        st.skip_reason = Some(ChunkSkipReason::NoNextAccount);
        return Ok(st);
    };

    let depth = src.chunk_depth().max(1);
    if depth > 1 && store.progress().account_ranges.is_empty() && at == B256::ZERO {
        store.ensure_account_tasks(range_workers.clamp(1, 32))?;
    }

    if depth <= 1 && store.progress().account_ranges.is_empty() {
        return download_serial(store, src, id, root, at, policy, &mut now);
    }

    let ranges: Vec<(B256, B256)> = if store.progress().account_ranges.is_empty() {
        vec![(at, B256::repeat_byte(0xff))]
    } else {
        store.progress().account_ranges.clone()
    };
    let mut pending: VecDeque<ShardJob> = ranges
        .into_iter()
        .map(|(origin, limit)| {
            let slot = match store.progress().storage_next.get(&origin) {
                Some(Some(s)) => Some(*s),
                _ => None,
            };
            ShardJob {
                origin,
                limit,
                slot,
            }
        })
        .collect();

    if depth <= 1 {
        return download_shards_serial(store, src, id, root, pending, policy, &mut now);
    }

    let started = now();
    let mut flight: HashMap<u64, ShardJob> = HashMap::new();
    let mut failures = 0u32;
    let mut codes = crate::chunkcodes::ChunkCodeFetcher::new(src);

    loop {
        let target = src.chunk_depth().min(32);
        while flight.len() < target {
            let Some(job) = pending.pop_front() else {
                break;
            };
            *id += 1;
            let req = make_request(*id, root, job);
            src.submit_state_chunks(req);
            flight.insert(*id, job);
        }

        if flight.is_empty() {
            if pending.is_empty() {
                st.complete = true;
            }
            break;
        }

        let Some((req_id, res)) = src.poll_state_chunks() else {
            for (_, job) in flight.drain() {
                pending.push_front(job);
            }
            break;
        };
        let Some(job) = flight.remove(&req_id) else {
            continue;
        };

        let answer = match res {
            Ok(a) if a.id == req_id => a,
            Ok(_) => {
                src.chunk_failed_request(req_id, "the answer id does not match the request");
                note_fallback(&mut st, "the answer id does not match the request");
                failures += 1;
                pending.push_front(job);
                if failures >= MAX_FAILURES || !src.has_state_chunks() {
                    src.cancel_state_chunks();
                    break;
                }
                continue;
            }
            Err(_) => {
                note_fallback(&mut st, "the chunk request timed out or was lost");
                failures += 1;
                pending.push_front(job);
                if failures >= MAX_FAILURES || !src.has_state_chunks() {
                    src.cancel_state_chunks();
                    break;
                }
                continue;
            }
        };

        if answer.is_empty() {
            note_fallback(&mut st, "empty chunk answer");
            failures += 1;
            pending.push_front(job);
            if failures >= MAX_FAILURES || !src.has_state_chunks() {
                src.cancel_state_chunks();
                break;
            }
            continue;
        }

        let body = match check(&answer, job.origin, job.slot, job.limit) {
            Ok(b) => b,
            Err(why) => {
                src.chunk_failed_request(req_id, why);
                note_fallback(&mut st, why);
                failures += 1;
                pending.push_front(job);
                if failures >= MAX_FAILURES || !src.has_state_chunks() {
                    src.cancel_state_chunks();
                    break;
                }
                continue;
            }
        };

        let is_full_span = job.origin == B256::ZERO && job.limit == B256::repeat_byte(0xff);
        if body.accounts.is_empty() && (!body.done || is_full_span) {
            src.chunk_failed_request(req_id, "a chunk with no account");
            note_fallback(&mut st, "a chunk with no account");
            failures += 1;
            pending.push_front(job);
            if failures >= MAX_FAILURES || !src.has_state_chunks() {
                src.cancel_state_chunks();
                break;
            }
            continue;
        }

        failures = 0;
        st.chunks += 1;
        st.wire += u64::try_from(answer.payload.len()).unwrap_or(u64::MAX);
        st.decoded += answer.len;

        let (next_at, next_slot, done) = match write_shard(store, &body, job.origin, job.limit) {
            Ok(v) => v,
            Err(e) => {
                src.cancel_state_chunks();
                codes.abort(src);
                return Err(e);
            }
        };
        if !done {
            pending.push_back(ShardJob {
                origin: next_at,
                limit: job.limit,
                slot: next_slot,
            });
        }
        let flush_tail = pending.is_empty() && flight.is_empty();
        if let Err(e) = codes.note_accounts(store, &body.accounts) {
            src.cancel_state_chunks();
            codes.abort(src);
            return Err(e);
        }
        if let Err(e) = codes.pump(store, src, id, flush_tail) {
            src.cancel_state_chunks();
            codes.abort(src);
            return Err(e);
        }

        let elapsed = now().saturating_duration_since(started);
        if let Some(bps) = policy.should_switch(st.chunks, st.decoded, elapsed) {
            if !pending.is_empty() || !flight.is_empty() {
                src.cancel_state_chunks();
                st.switched_to_snap1 = true;
                st.measured_bps = Some(bps);
                log_switch(bps, st.chunks, elapsed, policy.min_bytes_per_sec);
                break;
            }
        }
    }

    if let Err(e) = codes.pump(store, src, id, true) {
        src.cancel_state_chunks();
        codes.abort(src);
        return Err(e);
    }
    if let Err(e) = codes.finish(store, src) {
        src.cancel_state_chunks();
        codes.abort(src);
        return Err(e);
    }
    st.codes_fetched = codes.fetched();
    if st.chunks == 0 && st.skip_reason.is_none() {
        st.skip_reason = Some(ChunkSkipReason::ZeroChunks);
    }
    Ok(st)
}

fn download_serial<P: PeerSource, B: Backend, C: FnMut() -> Instant>(
    store: &mut B,
    src: &mut P,
    id: &mut u64,
    root: B256,
    mut at: B256,
    policy: ThroughputPolicy,
    now: &mut C,
) -> Result<ChunkStats, StoreError> {
    let mut st = ChunkStats::default();
    let mut slot = match store.progress().storage_next.get(&at) {
        Some(Some(s)) => Some(*s),
        _ => None,
    };
    let end = B256::repeat_byte(0xff);
    let mut failures = 0u32;
    let mut codes = crate::chunkcodes::ChunkCodeFetcher::new(src);
    let started = now();
    while src.has_state_chunks() {
        *id += 1;
        let req = make_request(
            *id,
            root,
            ShardJob {
                origin: at,
                limit: end,
                slot,
            },
        );
        let answer = match src.state_chunks(&req) {
            Ok(a) if a.id == req.id => a,
            Ok(_) => {
                src.chunk_failed("the answer id does not match the request");
                note_fallback(&mut st, "the answer id does not match the request");
                failures += 1;
                if failures >= MAX_FAILURES {
                    break;
                }
                continue;
            }
            Err(_) => {
                src.chunk_failed("the chunk request timed out or was lost");
                note_fallback(&mut st, "the chunk request timed out or was lost");
                failures += 1;
                if failures >= MAX_FAILURES {
                    break;
                }
                continue;
            }
        };
        if answer.is_empty() {
            note_fallback(&mut st, "empty chunk answer");
            failures += 1;
            if failures >= MAX_FAILURES {
                break;
            }
            continue;
        }
        let body = match check(&answer, at, slot, end) {
            Ok(b) => b,
            Err(why) => {
                src.chunk_failed(why);
                note_fallback(&mut st, why);
                failures += 1;
                if failures >= MAX_FAILURES {
                    break;
                }
                continue;
            }
        };
        if body.accounts.is_empty() {
            src.chunk_failed("a chunk with no account");
            note_fallback(&mut st, "a chunk with no account");
            failures += 1;
            if failures >= MAX_FAILURES {
                break;
            }
            continue;
        }
        failures = 0;
        st.chunks += 1;
        st.wire += u64::try_from(answer.payload.len()).unwrap_or(u64::MAX);
        st.decoded += answer.len;
        let (next_at, next_slot, done) = match write_shard(store, &body, at, end) {
            Ok(v) => v,
            Err(e) => {
                codes.abort(src);
                return Err(e);
            }
        };
        if let Err(e) = codes.note_accounts(store, &body.accounts) {
            codes.abort(src);
            return Err(e);
        }
        if let Err(e) = codes.pump(store, src, id, done) {
            codes.abort(src);
            return Err(e);
        }
        if done {
            st.complete = true;
            break;
        }
        at = next_at;
        slot = next_slot;
        let elapsed = now().saturating_duration_since(started);
        if let Some(bps) = policy.should_switch(st.chunks, st.decoded, elapsed) {
            st.switched_to_snap1 = true;
            st.measured_bps = Some(bps);
            log_switch(bps, st.chunks, elapsed, policy.min_bytes_per_sec);
            break;
        }
    }
    if let Err(e) = codes.finish(store, src) {
        codes.abort(src);
        return Err(e);
    }
    st.codes_fetched = codes.fetched();
    if st.chunks == 0 && st.skip_reason.is_none() {
        st.skip_reason = Some(ChunkSkipReason::ZeroChunks);
    }
    Ok(st)
}

fn download_shards_serial<P: PeerSource, B: Backend, C: FnMut() -> Instant>(
    store: &mut B,
    src: &mut P,
    id: &mut u64,
    root: B256,
    mut pending: VecDeque<ShardJob>,
    policy: ThroughputPolicy,
    now: &mut C,
) -> Result<ChunkStats, StoreError> {
    let mut st = ChunkStats::default();
    let mut failures = 0u32;
    let started = now();
    let mut codes = crate::chunkcodes::ChunkCodeFetcher::new(src);
    while let Some(job) = pending.pop_front() {
        if !src.has_state_chunks() {
            pending.push_front(job);
            break;
        }
        *id += 1;
        let req = make_request(*id, root, job);
        let answer = match src.state_chunks(&req) {
            Ok(a) if a.id == req.id => a,
            Ok(_) => {
                src.chunk_failed("the answer id does not match the request");
                note_fallback(&mut st, "the answer id does not match the request");
                failures += 1;
                pending.push_front(job);
                if failures >= MAX_FAILURES {
                    break;
                }
                continue;
            }
            Err(_) => {
                src.chunk_failed("the chunk request timed out or was lost");
                note_fallback(&mut st, "the chunk request timed out or was lost");
                failures += 1;
                pending.push_front(job);
                if failures >= MAX_FAILURES {
                    break;
                }
                continue;
            }
        };
        if answer.is_empty() {
            note_fallback(&mut st, "empty chunk answer");
            failures += 1;
            pending.push_front(job);
            if failures >= MAX_FAILURES {
                break;
            }
            continue;
        }
        let body = match check(&answer, job.origin, job.slot, job.limit) {
            Ok(b) => b,
            Err(why) => {
                src.chunk_failed(why);
                note_fallback(&mut st, why);
                failures += 1;
                pending.push_front(job);
                if failures >= MAX_FAILURES {
                    break;
                }
                continue;
            }
        };
        let is_full_span = job.origin == B256::ZERO && job.limit == B256::repeat_byte(0xff);
        if body.accounts.is_empty() && (!body.done || is_full_span) {
            src.chunk_failed("a chunk with no account");
            note_fallback(&mut st, "a chunk with no account");
            failures += 1;
            pending.push_front(job);
            if failures >= MAX_FAILURES {
                break;
            }
            continue;
        }
        failures = 0;
        st.chunks += 1;
        st.wire += u64::try_from(answer.payload.len()).unwrap_or(u64::MAX);
        st.decoded += answer.len;
        let (next_at, next_slot, done) = match write_shard(store, &body, job.origin, job.limit) {
            Ok(v) => v,
            Err(e) => {
                codes.abort(src);
                return Err(e);
            }
        };
        if !done {
            pending.push_back(ShardJob {
                origin: next_at,
                limit: job.limit,
                slot: next_slot,
            });
        }
        let flush_tail = done && pending.is_empty();
        if let Err(e) = codes.note_accounts(store, &body.accounts) {
            codes.abort(src);
            return Err(e);
        }
        if let Err(e) = codes.pump(store, src, id, flush_tail) {
            codes.abort(src);
            return Err(e);
        }
        let elapsed = now().saturating_duration_since(started);
        if let Some(bps) = policy.should_switch(st.chunks, st.decoded, elapsed) {
            if !pending.is_empty() {
                st.switched_to_snap1 = true;
                st.measured_bps = Some(bps);
                log_switch(bps, st.chunks, elapsed, policy.min_bytes_per_sec);
                break;
            }
        }
    }
    if let Err(e) = codes.pump(store, src, id, true) {
        codes.abort(src);
        return Err(e);
    }
    if let Err(e) = codes.finish(store, src) {
        codes.abort(src);
        return Err(e);
    }
    st.codes_fetched = codes.fetched();
    if pending.is_empty() {
        st.complete = true;
    }
    if st.chunks == 0 && st.skip_reason.is_none() {
        st.skip_reason = Some(ChunkSkipReason::ZeroChunks);
    }
    Ok(st)
}

fn make_request(id: u64, root: B256, job: ShardJob) -> GetStateChunks {
    GetStateChunks {
        id,
        root,
        start: match job.slot {
            Some(s) => Bytes::from([job.origin.as_slice(), s.as_slice()].concat()),
            None => Bytes::copy_from_slice(job.origin.as_slice()),
        },
        end: job.limit,
        bytes: CHUNK_BYTES,
        codecs: CODECS.to_vec(),
    }
}

fn check(
    answer: &StateChunks,
    at: B256,
    slot: Option<B256>,
    end: B256,
) -> Result<ChunkBody, &'static str> {
    let body = answer.open().map_err(|e| match e {
        chunks::ChunkError::Codec(_) => "unknown codec",
        chunks::ChunkError::TooLarge(_) => "length out of bounds",
        chunks::ChunkError::Length => "length mismatch",
        chunks::ChunkError::Hash => "content hash mismatch",
        chunks::ChunkError::Body(w) => w,
    })?;
    body.check(at, slot, end).map_err(|e| match e {
        chunks::ChunkError::Body(w) => w,
        _ => "bad chunk",
    })?;
    for a in &body.accounts {
        if a.account.balance.check_legal().is_err() {
            return Err("illegal balance");
        }
    }
    Ok(body)
}

fn write_shard<B: Backend>(
    store: &mut B,
    body: &ChunkBody,
    at: B256,
    limit: B256,
) -> Result<(B256, Option<B256>, bool), StoreError> {
    let accounts: Vec<(B256, _)> = body
        .accounts
        .iter()
        .map(|a| (a.hash, a.account.clone()))
        .collect();
    let (next, done) = if body.done {
        (None, true)
    } else {
        (Some(body.next_account), false)
    };
    let others_done = done && store.progress().account_ranges.is_empty();
    store.put_account_range(accounts, at, limit, next, others_done)?;
    let sets: Vec<_> = body
        .accounts
        .iter()
        .filter(|a| {
            a.account.storage_root != alloy_trie::EMPTY_ROOT_HASH
                || !a.slots.is_empty()
                || !a.slots_done
        })
        .map(|a| {
            let next = if a.slots_done { None } else { body.next_slot };
            (a.hash, a.slots.clone(), next)
        })
        .collect();
    if !sets.is_empty() {
        store.put_slots(sets)?;
    }
    Ok((body.next_account, body.next_slot, body.done))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use alloy_primitives::{keccak256, Address, Bytes, B256, B512, U256};
    use xone_state::{trie::flat_root, Account, FlatWrite, MemFlat};

    use crate::chunks::{ChunkAccount, ChunkBody, GetStateChunks, StateChunks, CODEC_ZSTD};
    use crate::client::{sync_with, Config, PeerError, PeerSource, StateStore};
    use crate::codec::Message;
    use crate::server::{Handled, Limits, Server, Snapshot};

    type HashedState = BTreeMap<B256, (Account, BTreeMap<B256, U256>)>;

    fn fixture_state() -> (MemFlat, BTreeMap<B256, Bytes>, HashedState, B256) {
        let mut flat = MemFlat::default();
        let mut codes = BTreeMap::new();
        let mut hashed: BTreeMap<B256, (Account, BTreeMap<B256, U256>)> = BTreeMap::new();
        for i in 1u8..=12 {
            let mut raw_addr = [0u8; 20];
            raw_addr[19] = i;
            let addr = Address::from(raw_addr);
            let mut a = Account {
                nonce: u64::from(i),
                balance: U256::from(1_000_000u64 * u64::from(i)).into(),
                ..Account::default()
            };
            if i % 3 == 0 {
                let code = Bytes::from(vec![0x60, i, 0x00]);
                a.code_hash = keccak256(&code);
                codes.insert(a.code_hash, code);
            }
            let mut slots = BTreeMap::new();
            if i % 2 == 0 {
                for j in 1u8..=10 {
                    let mut k = [0u8; 32];
                    k[31] = j;
                    let key = B256::from(k);
                    let val = U256::from(u64::from(i) * 100 + u64::from(j));
                    flat.set_slot(addr, key, val);
                    slots.insert(keccak256(key), val);
                }
            }
            a.storage_root = if slots.is_empty() {
                alloy_trie::EMPTY_ROOT_HASH
            } else {
                xone_state::trie::root_of_hashed(
                    slots.iter().map(|(k, v)| (*k, alloy_rlp::encode(v))),
                )
            };
            flat.set_account(addr, Some(a.clone()));
            hashed.insert(keccak256(addr), (a, slots));
        }
        let root = flat_root(&flat);
        (flat, codes, hashed, root)
    }

    fn build_chunk(
        hashed: &BTreeMap<B256, (Account, BTreeMap<B256, U256>)>,
        req: &GetStateChunks,
        max_accounts: usize,
        max_slots_per_chunk: usize,
    ) -> StateChunks {
        let (start, from_slot) = req.start_key().unwrap();
        let mut body = ChunkBody::default();
        let mut slots_emitted = 0usize;
        let mut cut: Option<(B256, Option<B256>)> = None;
        let mut iter = hashed.range(start..=req.end).peekable();
        let mut first = true;
        while let Some((h, (acc, slots))) = iter.next() {
            let resume = if first && *h == start {
                from_slot
            } else {
                None
            };
            first = false;
            let mut row = ChunkAccount {
                hash: *h,
                account: acc.clone(),
                slots_done: true,
                slots: Vec::new(),
            };
            let lo = resume.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Included);
            for (k, v) in slots.range((lo, std::ops::Bound::Unbounded)) {
                if slots_emitted >= max_slots_per_chunk && !row.slots.is_empty() {
                    row.slots_done = false;
                    cut = Some((*h, Some(*k)));
                    break;
                }
                row.slots.push((*k, *v));
                slots_emitted += 1;
            }
            let unfinished = !row.slots_done;
            body.accounts.push(row);
            if unfinished {
                break;
            }
            if body.accounts.len() >= max_accounts {
                if let Some((n, _)) = iter.peek() {
                    cut = Some((**n, None));
                }
                break;
            }
        }
        match cut {
            Some((a, s)) => {
                body.done = false;
                body.next_account = a;
                body.next_slot = s;
            }
            None => {
                body.done = true;
                body.next_account = req.end;
            }
        }
        StateChunks::seal(req.id, &body, &[CODEC_ZSTD])
    }

    enum ChunkMode {
        None,
        Good {
            max_accounts: usize,
            max_slots: usize,
        },
        CorruptHash,
        Empty,
        WrongState(BTreeMap<B256, (Account, BTreeMap<B256, U256>)>),
        /// The chunk request times out or the peer is lost.
        Lost,
        /// The answer carries another request id.
        WrongId,
        /// A chunk with no account that says the span is done.
        EmptyDone,
        /// Chunks with no account that move the cursor by one each time, for ever.
        EmptyForever,
    }

    struct MockPeer {
        server: Server,
        hashed: BTreeMap<B256, (Account, BTreeMap<B256, U256>)>,
        mode: ChunkMode,
        chunk_calls: usize,
        chunk_failures: usize,
        snap_account_calls: usize,
        chunk_disabled: bool,
        /// Peers set aside in an earlier download attempt: no chunk peer until the next attempt.
        set_aside: bool,
        attempts: usize,
        now_ms: u64,
    }

    impl MockPeer {
        fn new(
            flat: &MemFlat,
            codes: BTreeMap<B256, Bytes>,
            hashed: BTreeMap<B256, (Account, BTreeMap<B256, U256>)>,
            mode: ChunkMode,
        ) -> Self {
            let server = Server::new(Snapshot::from_flat(flat, codes), Limits::default());
            Self {
                server,
                hashed,
                mode,
                chunk_calls: 0,
                chunk_failures: 0,
                snap_account_calls: 0,
                chunk_disabled: false,
                set_aside: false,
                attempts: 0,
                now_ms: 1,
            }
        }
    }

    impl PeerSource for MockPeer {
        fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
            if matches!(req, Message::GetAccountRange(_)) {
                self.snap_account_calls += 1;
            }
            self.now_ms += 1;
            match self.server.handle(B512::ZERO, self.now_ms, &req) {
                Handled::Reply(m) => Ok(m),
                _ => Err(PeerError::Unavailable),
            }
        }

        fn has_state_chunks(&self) -> bool {
            !self.chunk_disabled && !self.set_aside && !matches!(self.mode, ChunkMode::None)
        }

        fn chunk_attempt(&mut self) {
            self.attempts += 1;
            self.set_aside = false;
        }

        fn state_chunks(&mut self, req: &GetStateChunks) -> Result<StateChunks, PeerError> {
            self.chunk_calls += 1;
            match &self.mode {
                ChunkMode::None => Err(PeerError::Unavailable),
                ChunkMode::Good {
                    max_accounts,
                    max_slots,
                } => Ok(build_chunk(&self.hashed, req, *max_accounts, *max_slots)),
                ChunkMode::CorruptHash => {
                    let mut c = build_chunk(&self.hashed, req, 4, 4);
                    c.hash.0[0] ^= 0xaa;
                    Ok(c)
                }
                ChunkMode::Empty => {
                    self.chunk_disabled = true;
                    Ok(StateChunks::empty(req.id))
                }
                ChunkMode::WrongState(wrong) => Ok(build_chunk(wrong, req, 100, 100)),
                ChunkMode::Lost => Err(PeerError::Timeout),
                ChunkMode::EmptyDone | ChunkMode::EmptyForever => {
                    let forever = matches!(self.mode, ChunkMode::EmptyForever);
                    if self.chunk_calls > 1000 {
                        self.chunk_disabled = true;
                    }
                    let (start, _) = req.start_key().unwrap();
                    let body = ChunkBody {
                        done: !forever,
                        next_account: if forever {
                            B256::from(U256::from_be_bytes(start.0) + U256::from(1u8))
                        } else {
                            req.end
                        },
                        ..ChunkBody::default()
                    };
                    Ok(StateChunks::seal(req.id, &body, &[CODEC_ZSTD]))
                }
                ChunkMode::WrongId => {
                    let mut c = build_chunk(&self.hashed, req, 4, 4);
                    c.id = req.id + 1;
                    Ok(c)
                }
            }
        }

        fn chunk_failed(&mut self, _why: &str) {
            self.chunk_failures += 1;
            self.chunk_disabled = true;
        }
    }

    #[test]
    fn multi_chunk_download_with_mid_account_storage_resume_matches_pivot_root() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut peer = MockPeer::new(
            &flat,
            codes,
            hashed,
            ChunkMode::Good {
                max_accounts: 3,
                max_slots: 4,
            },
        );
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert!(peer.chunk_calls > 3, "expected multi-chunk stream");
        assert_eq!(
            peer.snap_account_calls, 0,
            "chunks should satisfy all accounts without snap/1 GetAccountRange"
        );
    }

    #[test]
    fn a_chunk_with_no_account_is_a_failure_not_progress() {
        for mode in [ChunkMode::EmptyDone, ChunkMode::EmptyForever] {
            let (flat, codes, hashed, root) = fixture_state();
            let mut peer = MockPeer::new(&flat, codes, hashed, mode);
            let mut store = StateStore::new(root);
            sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
            assert_eq!(store.progress.verified, Some(root));
            assert_eq!(peer.chunk_failures, 1, "the empty chunk is reported");
            assert_eq!(peer.chunk_calls, 1, "and the peer is not asked again");
            assert!(peer.snap_account_calls > 0, "snap/1 takes over");
        }
    }

    #[test]
    fn corrupt_chunk_falls_back_to_snap1_and_reaches_pivot_root() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut peer = MockPeer::new(&flat, codes, hashed, ChunkMode::CorruptHash);
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert_eq!(peer.chunk_failures, 1);
        assert!(peer.snap_account_calls > 0, "expected snap/1 fallback");
    }

    #[test]
    fn empty_chunk_answer_falls_back_to_snap1() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut peer = MockPeer::new(&flat, codes, hashed, ChunkMode::Empty);
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert_eq!(peer.chunk_calls, 1);
        assert!(peer.snap_account_calls > 0);
    }

    #[test]
    fn wrong_state_chunk_discards_and_recovers_via_snap1() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut wrong = hashed.clone();
        // Tamper one account balance so chunk hash is valid but state root differs
        let first_key = *wrong.keys().next().unwrap();
        wrong.get_mut(&first_key).unwrap().0.nonce += 1;

        let mut peer = MockPeer::new(&flat, codes, hashed, ChunkMode::WrongState(wrong));
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert_eq!(peer.chunk_calls, 1);
    }

    #[test]
    fn timed_out_or_lost_chunk_peer_is_set_aside_after_one_request() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut peer = MockPeer::new(&flat, codes, hashed, ChunkMode::Lost);
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert_eq!(peer.chunk_calls, 1, "a lost chunk peer is not asked again");
        assert_eq!(peer.chunk_failures, 1);
        assert!(peer.snap_account_calls > 0, "expected snap/1 fallback");
    }

    #[test]
    fn chunk_answer_with_another_id_sets_that_peer_aside() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut peer = MockPeer::new(&flat, codes, hashed, ChunkMode::WrongId);
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert_eq!(
            peer.chunk_calls, 1,
            "a mismatched chunk peer is not asked again"
        );
        assert_eq!(peer.chunk_failures, 1);
        assert!(peer.snap_account_calls > 0, "expected snap/1 fallback");
    }

    #[test]
    fn a_new_download_attempt_asks_chunk_peers_set_aside_before_again() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut peer = MockPeer::new(
            &flat,
            codes,
            hashed,
            ChunkMode::Good {
                max_accounts: 3,
                max_slots: 4,
            },
        );
        // an earlier attempt in the same process set the chunk peer aside
        peer.set_aside = true;
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert_eq!(peer.attempts, 1);
        assert!(
            peer.chunk_calls > 0,
            "the new attempt asks the chunk peer again"
        );
        assert_eq!(peer.snap_account_calls, 0);
    }

    #[test]
    fn no_chunk_peer_uses_snap1_unchanged() {
        let (flat, codes, hashed, root) = fixture_state();
        let mut peer = MockPeer::new(&flat, codes, hashed, ChunkMode::None);
        let mut store = StateStore::new(root);
        sync_with(&mut store, &mut peer, &Config::default(), None).unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert_eq!(peer.chunk_calls, 0);
        assert!(peer.snap_account_calls > 0);
    }

    #[test]
    fn chunk_skip_reason_recorded_when_no_xpre3_or_sharded() {
        use super::{download, ChunkSkipReason};
        use crate::rate::Rates;
        use std::time::Duration;

        let (flat, codes, hashed, root) = fixture_state();
        let mut id = 0;
        let mut store = StateStore::new(root);
        let mut no_peer = MockPeer::new(&flat, codes.clone(), hashed.clone(), ChunkMode::None);
        let st = download(&mut store, &mut no_peer, &mut id).unwrap();
        assert_eq!(st.chunks, 0);
        assert_eq!(st.skip_reason, Some(ChunkSkipReason::NoXpre3Peers));

        store
            .progress
            .account_ranges
            .push((B256::ZERO, B256::repeat_byte(0xff)));
        let mut yes_peer = MockPeer::new(
            &flat,
            codes,
            hashed,
            ChunkMode::Good {
                max_accounts: 3,
                max_slots: 4,
            },
        );
        let st2 = download(&mut store, &mut yes_peer, &mut id).unwrap();
        assert!(
            st2.complete,
            "sharded account_ranges now download via xpre/3"
        );
        assert_eq!(st2.skip_reason, None);
        assert!(st2.chunks > 0);

        let mut rates = Rates::<u8>::default();
        assert_eq!(rates.rtt_ms(&1), None);
        rates.update(1, Duration::from_millis(250), 1024 * 1024);
        assert_eq!(rates.rtt_ms(&1), Some(250));
    }

    /// A source that lives across download attempts, like the node driver.
    struct RestartPeer {
        inner: MockPeer,
        counter: u64,
        ids: Vec<u64>,
        held: Vec<crate::codec::ByteCodes>,
        late: Vec<crate::codec::ByteCodes>,
        ready: std::collections::VecDeque<(u64, Result<Message, PeerError>)>,
        hold: bool,
        pipeline: bool,
        fail: bool,
        deliver_late: bool,
        matched_late: Vec<u64>,
        ignored_late: usize,
    }

    impl RestartPeer {
        fn new(inner: MockPeer, pipeline: bool, fail: bool) -> Self {
            Self {
                inner,
                counter: 0,
                ids: Vec::new(),
                held: Vec::new(),
                late: Vec::new(),
                ready: std::collections::VecDeque::new(),
                hold: pipeline,
                pipeline,
                fail,
                deliver_late: false,
                matched_late: Vec::new(),
                ignored_late: 0,
            }
        }

        /// Delivers replies to cancelled requests while `req` is waiting, matching by id as
        /// the driver does.
        fn answer(&mut self, req: Message) -> Result<Message, PeerError> {
            let id = req.id();
            self.ids.push(id);
            if self.deliver_late {
                let mut matched = None;
                for reply in std::mem::take(&mut self.late) {
                    if reply.id == id {
                        self.matched_late.push(id);
                        matched = Some(Message::ByteCodes(reply));
                    } else {
                        self.ignored_late += 1;
                    }
                }
                if let Some(reply) = matched {
                    return Ok(reply);
                }
            }
            if self.fail {
                return Err(PeerError::Unavailable);
            }
            self.inner.exchange(req)
        }

        fn assert_unique(&self) {
            let mut seen = std::collections::HashSet::new();
            let repeated: Vec<u64> = self
                .ids
                .iter()
                .copied()
                .filter(|id| !seen.insert(*id))
                .collect();
            assert!(
                repeated.is_empty(),
                "request ids repeated on the same source: {repeated:?}; all ids: {:?}",
                self.ids
            );
        }
    }

    impl PeerSource for RestartPeer {
        fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
            self.answer(req)
        }

        fn depth(&self) -> usize {
            if self.pipeline {
                4
            } else {
                1
            }
        }

        fn submit(&mut self, req: Message) {
            if let Message::GetByteCodes(r) = &req {
                if self.hold {
                    self.ids.push(r.id);
                    self.held.push(crate::codec::ByteCodes {
                        id: r.id,
                        codes: Vec::new(),
                    });
                    return;
                }
            }
            let id = req.id();
            let reply = self.answer(req);
            self.ready.push_back((id, reply));
        }

        fn poll(&mut self) -> Option<(u64, Result<Message, PeerError>)> {
            self.ready.pop_front()
        }

        fn try_poll(&mut self) -> Option<(u64, Result<Message, PeerError>)> {
            self.ready.pop_front()
        }

        fn cancel(&mut self) {
            self.late.append(&mut self.held);
            self.ready.clear();
        }

        fn has_state_chunks(&self) -> bool {
            self.inner.has_state_chunks()
        }

        fn state_chunks(&mut self, req: &GetStateChunks) -> Result<StateChunks, PeerError> {
            self.ids.push(req.id);
            self.inner.state_chunks(req)
        }

        fn chunk_failed(&mut self, why: &str) {
            self.inner.chunk_failed(why);
        }

        fn last_request_id(&self) -> u64 {
            self.counter
        }

        fn save_last_request_id(&mut self, id: u64) {
            self.counter = self.counter.max(id);
        }
    }

    struct ParallelChunkSource {
        hashed: HashedState,
        server: Server,
        depth: usize,
        max_chunks: Option<u64>,
        served: u64,
        queue: VecDeque<GetStateChunks>,
        max_in_flight: usize,
    }

    impl ParallelChunkSource {
        fn new(hashed: HashedState, server: Server, depth: usize, max_chunks: Option<u64>) -> Self {
            Self {
                hashed,
                server,
                depth,
                max_chunks,
                served: 0,
                queue: VecDeque::new(),
                max_in_flight: 0,
            }
        }
    }

    impl PeerSource for ParallelChunkSource {
        fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
            match self.server.handle(B512::ZERO, 0, &req) {
                Handled::Reply(m) | Handled::RateExceeded { reply: m, .. } => Ok(m),
                Handled::Disconnect => Err(PeerError::Disconnected),
            }
        }

        fn has_state_chunks(&self) -> bool {
            self.max_chunks.is_none_or(|m| self.served < m)
        }

        fn chunk_depth(&self) -> usize {
            if self.has_state_chunks() {
                self.depth
            } else {
                0
            }
        }

        fn submit_state_chunks(&mut self, req: GetStateChunks) {
            self.queue.push_back(req);
            self.max_in_flight = self.max_in_flight.max(self.queue.len());
        }

        fn poll_state_chunks(&mut self) -> Option<(u64, Result<StateChunks, PeerError>)> {
            let req = self.queue.pop_back()?;
            if self.max_chunks.is_some_and(|m| self.served >= m) {
                return Some((req.id, Ok(StateChunks::empty(req.id))));
            }
            self.served += 1;
            let ans = build_chunk(&self.hashed, &req, 2, 2);
            Some((req.id, Ok(ans)))
        }

        fn cancel_state_chunks(&mut self) {
            self.queue.clear();
        }
    }

    #[test]
    fn request_ids_continue_after_pivot_move_and_ignore_late_cancelled_replies() {
        let (flat, codes, hashed, root) = fixture_state();
        let inner = MockPeer::new(
            &flat,
            codes.clone(),
            hashed.clone(),
            ChunkMode::Good {
                max_accounts: 3,
                max_slots: 20,
            },
        );
        let mut peer = RestartPeer::new(inner, true, true);
        let mut store = StateStore::new(root);
        let first = sync_with(&mut store, &mut peer, &Config::default(), None);
        assert!(first.is_err(), "the first attempt must fail after chunks");
        assert!(
            !peer.late.is_empty(),
            "chunk download cancelled bytecode requests"
        );
        let first_count = peer.ids.len();
        let first_chunks = peer.inner.chunk_calls;

        // The same driver moves to another pivot and starts the download again.
        let next_root = B256::repeat_byte(0x77);
        store.set_root(next_root);
        store = StateStore::new(next_root);
        peer.inner = MockPeer::new(
            &flat,
            codes,
            hashed,
            ChunkMode::Good {
                max_accounts: 3,
                max_slots: 20,
            },
        );
        peer.hold = false;
        peer.deliver_late = true;
        let second = sync_with(&mut store, &mut peer, &Config::default(), None);
        assert!(second.is_err());
        assert!(first_chunks > 0 && peer.inner.chunk_calls > 0);
        assert!(
            peer.ids.len() > first_count + peer.inner.chunk_calls,
            "the restarted attempt sent snap requests after its chunks"
        );
        assert!(
            peer.matched_late.is_empty(),
            "late replies to cancelled requests matched new requests: {:?}",
            peer.matched_late
        );
        assert!(
            peer.ignored_late > 0,
            "late replies were delivered after the pivot move"
        );

        let _ =
            crate::client::account_at(&mut peer, &Config::default(), root, B256::repeat_byte(1));
        peer.assert_unique();
        assert_eq!(peer.counter, *peer.ids.iter().max().unwrap());
    }

    #[test]
    fn request_ids_continue_after_discarding_a_download_with_a_wrong_root() {
        let (flat, codes, hashed, root) = fixture_state();
        let inner = MockPeer::new(
            &flat,
            codes,
            hashed,
            ChunkMode::Good {
                max_accounts: 100,
                max_slots: 100,
            },
        );
        let mut peer = RestartPeer::new(inner, false, false);
        let mut store = StateStore::new(root);
        crate::client::FAIL_VERIFY_ONCE.with(|f| f.set(true));
        let result = sync_with(&mut store, &mut peer, &Config::default(), None);
        crate::client::FAIL_VERIFY_ONCE.with(|f| f.set(false));
        result.unwrap();
        assert_eq!(store.progress.verified, Some(root));
        assert!(
            peer.inner.snap_account_calls > 0,
            "the discarded download restarted over snap/1"
        );
        peer.assert_unique();
        assert_eq!(peer.counter, *peer.ids.iter().max().unwrap());
    }

    #[test]
    fn parallel_sharded_chunks_complete_out_of_order_and_match_root() {
        let (_flat, codes, hashed, root) = fixture_state();
        let snap = Snapshot::from_hashed(
            hashed.iter().map(|(h, (a, _))| (*h, a.clone())).collect(),
            &hashed.iter().map(|(h, (_, s))| (*h, s.clone())).collect(),
            codes,
        );
        let server = Server::new(snap, Limits::default());
        let mut src = ParallelChunkSource::new(hashed, server, 4, None);
        let mut store = StateStore::new(root);
        let mut id = 0u64;
        let st = download_sharded(&mut store, &mut src, &mut id, 8).unwrap();
        assert!(
            st.complete,
            "parallel sharded chunks must finish full state"
        );
        assert!(st.chunks >= 4);
        assert!(
            src.max_in_flight >= 2,
            "must pipeline multiple shards in flight"
        );
        assert_eq!(st.fallbacks, 0);
        assert!(!st.switched_to_snap1);
        assert!(store.progress().account_ranges.is_empty());
        assert_eq!(store.progress().next_account, None);
        sync_with(&mut store, &mut src, &Config::default(), None).unwrap();
        assert_eq!(store.progress().verified, Some(root));
    }

    #[test]
    fn parallel_sharded_chunks_fallback_to_snap1_preserves_progress() {
        let (_flat, codes, hashed, root) = fixture_state();
        let snap = Snapshot::from_hashed(
            hashed.iter().map(|(h, (a, _))| (*h, a.clone())).collect(),
            &hashed.iter().map(|(h, (_, s))| (*h, s.clone())).collect(),
            codes,
        );
        let server = Server::new(snap, Limits::default());
        let mut src = ParallelChunkSource::new(hashed, server, 4, Some(3));
        let mut store = StateStore::new(root);
        let mut id = 0u64;
        let st = download_sharded(&mut store, &mut src, &mut id, 8).unwrap();
        assert!(!st.complete);
        assert_eq!(st.chunks, 3);
        assert!(!store.progress().account_ranges.is_empty());
        sync_with(&mut store, &mut src, &Config::default(), None).unwrap();
        assert_eq!(store.progress().verified, Some(root));
    }

    #[test]
    fn slow_chunk_stream_switches_automatically_to_snap1_and_completes() {
        let (_flat, codes, hashed, root) = fixture_state();
        let snap = Snapshot::from_hashed(
            hashed.iter().map(|(h, (a, _))| (*h, a.clone())).collect(),
            &hashed.iter().map(|(h, (_, s))| (*h, s.clone())).collect(),
            codes,
        );
        let server = Server::new(snap, Limits::default());
        let mut src = ParallelChunkSource::new(hashed, server, 4, None);
        let mut store = StateStore::new(root);
        let mut id = 0u64;
        let base = Instant::now();
        let mut tick = 0u64;
        let policy = ThroughputPolicy {
            min_chunks: 2,
            min_elapsed: Duration::from_secs(2),
            max_warmup: Duration::from_secs(5),
            min_bytes_per_sec: 10 * 1024 * 1024,
        };
        let st = download_with_clock(&mut store, &mut src, &mut id, 8, policy, || {
            let t = base + Duration::from_secs(tick);
            tick += 1;
            t
        })
        .unwrap();
        assert!(
            st.switched_to_snap1,
            "slow chunk stream must switch to snap/1"
        );
        assert!(st.measured_bps.is_some());
        assert!(!st.complete);
        sync_with(&mut store, &mut src, &Config::default(), None).unwrap();
        assert_eq!(store.progress().verified, Some(root));
    }

    #[test]
    fn throughput_policy_stays_on_xpre3_above_threshold_and_switches_below() {
        let p = ThroughputPolicy::default();
        assert_eq!(p.should_switch(4, 1_000, Duration::from_secs(4)), None);
        assert_eq!(
            p.should_switch(8, 160 * 1024 * 1024, Duration::from_secs(8)),
            None
        );
        let bps = p
            .should_switch(8, 32 * 1024 * 1024, Duration::from_secs(8))
            .expect("4 MiB/s must trigger switch to snap/1");
        assert_eq!(bps, 4 * 1024 * 1024);
    }
}
