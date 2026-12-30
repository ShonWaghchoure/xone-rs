//! Persistent address/topic-to-block log index.
//!
//! Two key kinds, `0 || address(20)` and `1 || topic(32)`, in one of two layouts:
//! - v1, table `LogIndex`: `key || block u64 BE` to one byte; coverage in `Meta` `logindex`.
//! - v2, table `LogBitmaps`: `key || chunk u32 BE` to the set of the block offsets in the chunk
//!   of [`CHUNK`] blocks (see [`Bits`]); `Meta` `logindex2` = `2 [|| coverage]`, its presence
//!   publishes v2. A new datadir is v2; a v1 datadir stays v1 until [`migrate`] publishes.
//!
//! Coverage is the inclusive contiguous range `(from, to)`. Rows may exist outside it; queries
//! use the coverage, never treat a missing coverage as "no matches", and the RPC falls back to
//! a full scan for uncovered retained blocks. v2 has its own coverage row so that a build that
//! knows only v1 never reads v2 coverage over an empty v1 table.

use super::{be, be_u64, R};
use alloy_primitives::{Address, Bytes, B256};
use xone_consensus::verify::Receipt;
use xone_db::mdbx::{Env, MdbxError, Rd, Wr, T};

/// v1 `Meta` row: `from u64 BE || to u64 BE` (inclusive coverage).
pub const META_KEY: &[u8] = b"logindex";
/// v2 `Meta` row: `[2]`, or `2 || from u64 BE || to u64 BE`.
const V2_KEY: &[u8] = b"logindex2";
/// In-flight v1 to v2 migration: `guard len u16 BE || guard || last v1 key done`.
const MIG_KEY: &[u8] = b"logindex2_mig";
/// A row of `LogBitmaps` that is there as long as the table was not lost (a copy made by a build
/// that does not know the table drops it and keeps the `Meta` rows). Sorts after every shard key.
const PRESENT: &[u8] = &[0xff];
/// Blocks in one bitmap shard.
pub const CHUNK: u64 = 1 << 16;
const ADDR: u8 = 0;
const TOPIC: u8 = 1;

fn addr_key(addr: &Address, n: u64) -> [u8; 29] {
    let mut k = [0u8; 29];
    k[0] = ADDR;
    k[1..21].copy_from_slice(addr.as_slice());
    k[21..].copy_from_slice(&be(n));
    k
}

fn topic_key(topic: &B256, n: u64) -> [u8; 41] {
    let mut k = [0u8; 41];
    k[0] = TOPIC;
    k[1..33].copy_from_slice(topic.as_slice());
    k[33..].copy_from_slice(&be(n));
    k
}

fn block_of_key(k: &[u8]) -> Option<u64> {
    if k.len() == 29 && k[0] == ADDR {
        be_u64(&k[21..])
    } else if k.len() == 41 && k[0] == TOPIC {
        be_u64(&k[33..])
    } else {
        None
    }
}

fn parse_cov(v: &[u8]) -> Option<(u64, u64)> {
    if v.len() != 16 {
        return None;
    }
    be_u64(&v[..8]).zip(be_u64(&v[8..]))
}

/// `(is v2, coverage)` from the two `Meta` rows.
fn state_of(
    v2: Option<Vec<u8>>,
    v1: impl FnOnce() -> R<Option<Vec<u8>>>,
) -> R<(bool, Option<(u64, u64)>)> {
    Ok(match v2 {
        Some(v) => (true, v.get(1..).and_then(parse_cov)),
        None => (false, v1()?.as_deref().and_then(parse_cov)),
    })
}

fn state(tx: &Rd<'_>) -> R<(bool, Option<(u64, u64)>)> {
    state_of(tx.get(T::Meta, V2_KEY)?, || tx.get(T::Meta, META_KEY))
}

fn state_wr(tx: &Wr<'_>) -> R<(bool, Option<(u64, u64)>)> {
    state_of(tx.get(T::Meta, V2_KEY)?, || tx.get(T::Meta, META_KEY))
}

/// The rollback warning for a datadir whose log index is v2 (`Meta` `logindex2`) while the v1
/// `LogIndex` table and its coverage row are empty: a build from before v2 reads only v1, finds
/// no coverage, and answers every `eth_getLogs` by scanning receipts block by block. `None` when
/// the datadir is v1 or still holds v1 rows.
pub fn rollback_warning(tx: &Rd<'_>) -> R<Option<String>> {
    if tx.get(T::Meta, V2_KEY)?.is_none() {
        return Ok(None);
    }
    let v1_empty = tx.is_empty(T::LogIndex)? && tx.get(T::Meta, META_KEY)?.is_none();
    Ok(v1_empty.then(|| {
        "the log index is LogBitmaps v2 and the v1 LogIndex is empty: a build from before LogBitmaps v2 opens this datadir but answers eth_getLogs by scanning receipts block by block; stay on this build, or rebuild the v1 index before rolling back".to_owned()
    }))
}

/// The layout version (1 or 2) and the coverage.
pub fn status(tx: &Rd<'_>) -> R<(u8, Option<(u64, u64)>)> {
    let (v2, cov) = state(tx)?;
    Ok((if v2 { 2 } else { 1 }, cov))
}

/// The block offsets set in one stored `LogBitmaps` shard, rising.
pub(crate) fn bitmap_offsets(v: &[u8]) -> R<Vec<u16>> {
    Ok(Bits::decode(v)?.iter().collect())
}

#[cfg(test)]
fn coverage(tx: &Rd<'_>) -> R<Option<(u64, u64)>> {
    Ok(state(tx)?.1)
}

fn coverage_wr(tx: &Wr<'_>) -> R<Option<(u64, u64)>> {
    Ok(state_wr(tx)?.1)
}

fn is_v2(tx: &Wr<'_>) -> R<bool> {
    Ok(state_wr(tx)?.0)
}

fn cov_bytes(from: u64, to: u64) -> [u8; 16] {
    let mut v = [0u8; 16];
    v[..8].copy_from_slice(&be(from));
    v[8..].copy_from_slice(&be(to));
    v
}

fn set_coverage(tx: &Wr, from: u64, to: u64) -> R<()> {
    if is_v2(tx)? {
        tx.put(
            T::Meta,
            V2_KEY,
            &[&[2u8][..], &cov_bytes(from, to)].concat(),
        )
    } else {
        tx.put(T::Meta, META_KEY, &cov_bytes(from, to))
    }
}

fn clear_coverage(tx: &Wr) -> R<()> {
    if is_v2(tx)? {
        tx.put(T::Meta, V2_KEY, &[2])
    } else {
        tx.del(T::Meta, META_KEY)?;
        Ok(())
    }
}

/// Publishes v2 with the coverage `cov` and drops the v1 rows.
fn publish(tx: &Wr, cov: Option<(u64, u64)>) -> R<()> {
    let mut v = vec![2u8];
    if let Some((f, t)) = cov {
        v.extend_from_slice(&cov_bytes(f, t));
    }
    tx.put(T::Meta, V2_KEY, &v)?;
    tx.put(T::LogBitmaps, PRESENT, &[1])?;
    tx.clear(T::LogIndex)?;
    tx.del(T::Meta, META_KEY)?;
    tx.del(T::Meta, MIG_KEY)?;
    Ok(())
}

/// Empties the index: both layouts, coverage, a migration in flight. What is left is v2.
pub fn reset(tx: &Wr) -> R<()> {
    tx.clear(T::LogBitmaps)?;
    publish(tx, None)
}

/// At open: publishes v2 on a datadir with no v1 index. On a v2 datadir, empties the index when a
/// build that knows only v1 has written one (it committed blocks the bitmaps do not have) or has
/// dropped the table.
pub fn init(env: &Env) -> Result<(), MdbxError> {
    let stale = {
        let rd = env.read()?;
        let v1 = rd.get(T::Meta, META_KEY)?.is_some();
        match rd.get(T::Meta, V2_KEY)? {
            Some(_) => v1 || rd.get(T::LogBitmaps, PRESENT)?.is_none(),
            None => !v1 && rd.is_empty(T::LogIndex)?,
        }
    };
    if stale {
        let tx = env.write()?;
        reset(&tx)?;
        tx.commit()?;
    }
    Ok(())
}

/// The set of the block offsets of one chunk. Stored as the shortest of: `0 || offsets u16 BE`,
/// `1 || 8 KiB bitset`, `2 || (first u16 BE, last u16 BE) runs`.
#[derive(Clone)]
struct Bits(Box<[u64; 1024]>);

impl Bits {
    fn new() -> Self {
        Bits(Box::new([0; 1024]))
    }
    fn set(&mut self, i: u16) {
        self.0[usize::from(i >> 6)] |= 1 << (i & 63);
    }
    fn unset(&mut self, i: u16) {
        self.0[usize::from(i >> 6)] &= !(1 << (i & 63));
    }
    fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }
    fn or(&mut self, o: &Bits) {
        self.0.iter_mut().zip(o.0.iter()).for_each(|(a, b)| *a |= b);
    }
    fn and(&mut self, o: &Bits) {
        self.0.iter_mut().zip(o.0.iter()).for_each(|(a, b)| *a &= b);
    }
    /// The set offsets, rising.
    fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        (0u16..1024).zip(self.0.iter()).flat_map(|(i, &word)| {
            let mut w = word;
            std::iter::from_fn(move || {
                let bit = u16::try_from(w.trailing_zeros()).ok().filter(|b| *b < 64)?;
                w &= w - 1;
                Some(i * 64 + bit)
            })
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut runs: Vec<(u16, u16)> = Vec::new();
        let mut n = 0usize;
        for i in self.iter() {
            n += 1;
            match runs.last_mut() {
                Some((_, last)) if *last + 1 == i => *last = i,
                _ => runs.push((i, i)),
            }
        }
        let (array, run) = (n * 2, runs.len() * 4);
        if run < array && run < 8192 {
            let mut v = vec![2u8];
            for (a, b) in runs {
                v.extend_from_slice(&a.to_be_bytes());
                v.extend_from_slice(&b.to_be_bytes());
            }
            v
        } else if array <= 8192 {
            let mut v = vec![0u8];
            self.iter()
                .for_each(|i| v.extend_from_slice(&i.to_be_bytes()));
            v
        } else {
            let mut v = vec![1u8];
            self.0
                .iter()
                .for_each(|w| v.extend_from_slice(&w.to_le_bytes()));
            v
        }
    }

    fn decode(v: &[u8]) -> R<Bits> {
        let mut out = Bits::new();
        match v.split_first() {
            Some((0, b)) if b.len().is_multiple_of(2) => {
                for c in b.as_chunks::<2>().0 {
                    out.set(u16::from_be_bytes(*c));
                }
            }
            Some((1, b)) if b.len() == 8192 => {
                for (w, c) in out.0.iter_mut().zip(b.as_chunks::<8>().0) {
                    *w = u64::from_le_bytes(*c);
                }
            }
            Some((2, b)) if b.len().is_multiple_of(4) => {
                for c in b.as_chunks::<4>().0 {
                    let (a, z) = (
                        u16::from_be_bytes([c[0], c[1]]),
                        u16::from_be_bytes([c[2], c[3]]),
                    );
                    if a > z {
                        return Err(MdbxError::corrupted());
                    }
                    (a..=z).for_each(|i| out.set(i));
                }
            }
            _ => return Err(MdbxError::corrupted()),
        }
        Ok(out)
    }
}

fn chunk_of(n: u64) -> R<(u32, u16)> {
    let c = u32::try_from(n / CHUNK).map_err(|_| MdbxError::corrupted())?;
    let o = u16::try_from(n % CHUNK).map_err(|_| MdbxError::corrupted())?;
    Ok((c, o))
}

fn shard_key(prefix: &[u8], chunk: u32) -> Vec<u8> {
    [prefix, &chunk.to_be_bytes()[..]].concat()
}

/// A v1 key as `(prefix, block)`.
fn split(k: &[u8]) -> R<(&[u8], u64)> {
    let at = k.len().checked_sub(8).ok_or_else(MdbxError::corrupted)?;
    let n = be_u64(&k[at..]).ok_or_else(MdbxError::corrupted)?;
    Ok((&k[..at], n))
}

/// Adds the v1 keys `keys`, in key order, to their shards: one rewrite per shard.
fn add_shards<'a>(tx: &Wr, keys: impl IntoIterator<Item = &'a [u8]>) -> R<()> {
    let mut open: Option<(Vec<u8>, Bits)> = None;
    for k in keys {
        let (prefix, n) = split(k)?;
        let (chunk, off) = chunk_of(n)?;
        let key = shard_key(prefix, chunk);
        if open.as_ref().is_none_or(|(k, _)| *k != key) {
            if let Some((k, b)) = open.take() {
                tx.put(T::LogBitmaps, &k, &b.encode())?;
            }
            let bits = match tx.get(T::LogBitmaps, &key)? {
                Some(v) => Bits::decode(&v)?,
                None => Bits::new(),
            };
            open = Some((key, bits));
        }
        if let Some((_, b)) = open.as_mut() {
            b.set(off);
        }
    }
    if let Some((k, b)) = open {
        tx.put(T::LogBitmaps, &k, &b.encode())?;
    }
    Ok(())
}

/// Removes block `n` from the shard of `prefix`; an empty shard goes.
fn remove_bit(tx: &Wr, prefix: &[u8], n: u64) -> R<()> {
    let (chunk, off) = chunk_of(n)?;
    let key = shard_key(prefix, chunk);
    let Some(v) = tx.get(T::LogBitmaps, &key)? else {
        return Ok(());
    };
    let mut b = Bits::decode(&v)?;
    b.unset(off);
    if b.is_empty() {
        tx.del(T::LogBitmaps, &key)?;
    } else {
        tx.put(T::LogBitmaps, &key, &b.encode())?;
    }
    Ok(())
}

/// Rows one [`migrate`] transaction converts.
const MIG_BATCH: usize = 100_000;

/// One batch of the v1 to v2 rewrite; `true` when v2 is published. `guard` is a value that changes
/// with every commit of a block, an unwind or a prune (the manifest row): when it or the v1
/// coverage differs from the last batch, a node ran in between and the rewrite starts over.
/// Until the last batch every read and write goes to v1.
pub fn migrate_step(tx: &Wr, guard: &[u8], batch: usize) -> R<bool> {
    if is_v2(tx)? {
        return Ok(true);
    }
    let cov = coverage_wr(tx)?;
    let v1 = tx.get(T::Meta, META_KEY)?;
    #[allow(
        clippy::unwrap_or_default,
        reason = "no v1 coverage row is an empty guard part; a changed row changes the guard"
    )]
    let guard = [guard, &v1.unwrap_or(Vec::new())].concat();
    let len = u16::try_from(guard.len()).map_err(|_| MdbxError::corrupted())?;
    let head = [&len.to_be_bytes()[..], &guard].concat();
    let cur = match tx.get(T::Meta, MIG_KEY)? {
        Some(v) if v.starts_with(&head) => v[head.len()..].to_vec(),
        _ => {
            tx.clear(T::LogBitmaps)?;
            Vec::new()
        }
    };
    let from = if cur.is_empty() {
        cur
    } else {
        [&cur[..], &[0]].concat() // the first key after the last one done
    };
    let rows = tx.range_limit(T::LogIndex, &from, None, batch.max(1))?;
    add_shards(tx, rows.iter().map(|(k, _)| k.as_slice()))?;
    match rows.last() {
        Some((k, _)) if rows.len() == batch.max(1) => {
            tx.put(T::Meta, MIG_KEY, &[&head[..], k].concat())?;
            Ok(false)
        }
        _ => {
            publish(tx, cov)?;
            Ok(true)
        }
    }
}

/// Batched, resume-safe v1 to v2 migration (see [`migrate_step`]); returns the batches run.
pub fn migrate(env: &Env, guard_key: &[u8]) -> Result<u64, MdbxError> {
    let mut batches = 0;
    loop {
        let tx = env.write()?;
        #[allow(
            clippy::unwrap_or_default,
            reason = "a datadir with no manifest has committed no block: an empty guard"
        )]
        let guard = tx.get(T::Meta, guard_key)?.unwrap_or(Vec::new());
        let done = migrate_step(&tx, &guard, MIG_BATCH)?;
        tx.commit()?;
        batches += 1;
        if done {
            return Ok(batches);
        }
    }
}

/// Index the receipts of canonical block `n` and extend coverage when contiguous.
pub fn put(tx: &Wr, n: u64, receipts: &[Bytes]) -> R<()> {
    let mut keys = Vec::new();
    keys_of(n, receipts, &mut keys);
    put_sorted(tx, keys, n, n)
}

/// The v1 keys of block `n`, the input of [`put_sorted`].
pub fn keys_of(n: u64, receipts: &[Bytes], out: &mut Vec<Vec<u8>>) {
    for raw in receipts {
        let Ok(r) = Receipt::decode(raw) else {
            continue;
        };
        for lg in &r.logs {
            out.push(addr_key(&lg.address, n).to_vec());
            for t in lg.data.topics() {
                out.push(topic_key(t, n).to_vec());
            }
        }
    }
}

/// Indexes `keys` (of the blocks `from..=to`, from [`keys_of`]) and extends coverage.
pub fn put_sorted(tx: &Wr, mut keys: Vec<Vec<u8>>, from: u64, to: u64) -> R<()> {
    keys.sort_unstable();
    keys.dedup();
    if is_v2(tx)? {
        add_shards(tx, keys.iter().map(Vec::as_slice))?;
    } else {
        for k in &keys {
            tx.put(T::LogIndex, k, &[1])?;
        }
    }
    extend_coverage(tx, from, to)
}

/// Coverage takes in the indexed blocks `from..=to` when they touch or overlap it (or there is none).
fn extend_coverage(tx: &Wr, from: u64, to: u64) -> R<()> {
    match coverage_wr(tx)? {
        None => set_coverage(tx, from, to),
        Some((f, t)) if from <= t.saturating_add(1) && to.saturating_add(1) >= f => {
            set_coverage(tx, f.min(from), t.max(to))
        }
        Some(_) => Ok(()),
    }
}

/// Drop the index rows of block `n` (unwind or prune) and shrink coverage.
pub fn del(tx: &Wr, n: u64, receipts: &[Bytes]) -> R<()> {
    let mut keys = Vec::new();
    keys_of(n, receipts, &mut keys);
    keys.sort_unstable();
    keys.dedup();
    let v2 = is_v2(tx)?;
    for k in &keys {
        if v2 {
            remove_bit(tx, split(k)?.0, n)?;
        } else {
            tx.del(T::LogIndex, k)?;
        }
    }
    if let Some((f, t)) = coverage_wr(tx)? {
        if n < f {
            // already below the window
        } else if n == f && n == t {
            clear_coverage(tx)?;
        } else if n == f {
            set_coverage(tx, n.saturating_add(1), t)?;
        } else if n > t {
        } else {
            // a hole at the tip (unwind) or inside: cut the tip to n-1 when n is the new head+1
            set_coverage(tx, f, n.saturating_sub(1))?;
        }
    }
    Ok(())
}

/// Cut coverage to `head` after an unwind (canonical tip is `head`).
pub fn unwind_coverage(tx: &Wr, head: u64) -> R<()> {
    match coverage_wr(tx)? {
        None => Ok(()),
        Some((f, _)) if f > head => clear_coverage(tx),
        Some((f, t)) if t > head => set_coverage(tx, f, head),
        Some(_) => Ok(()),
    }
}

/// Raise the covered floor after receipt pruning (`records_from` is the new first retained block).
pub fn prune_floor(tx: &Wr, records_from: u64) -> R<()> {
    match coverage_wr(tx)? {
        None => Ok(()),
        Some((_, t)) if t < records_from => clear_coverage(tx),
        Some((f, t)) if f < records_from => set_coverage(tx, records_from, t),
        Some(_) => Ok(()),
    }
}

fn blocks_for(tx: &Rd<'_>, from_key: &[u8], to_key: &[u8], from: u64, to: u64) -> R<Vec<u64>> {
    let mut out = Vec::new();
    // exclusive end is to_key, which is the first key past `to`
    let rows = tx.range_limit(T::LogIndex, from_key, Some(to_key), usize::MAX)?;
    for (k, _) in rows {
        if let Some(n) = block_of_key(&k) {
            if n >= from && n <= to {
                out.push(n);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn addr_blocks(tx: &Rd<'_>, addr: &Address, from: u64, to: u64) -> R<Vec<u64>> {
    let start = addr_key(addr, from);
    let end = if to == u64::MAX {
        let mut e = addr_key(addr, to);
        // bump past this address prefix: first byte 0, then addr, then all 0xff already
        // use a key just past the 29-byte prefix
        let mut past = [0u8; 29];
        past.copy_from_slice(&e);
        // exclusive: next prefix after this address
        if let Some(i) = (1..21).rev().find(|&i| past[i] != 0xff) {
            past[i] = past[i].saturating_add(1);
            for b in past[i + 1..21].iter_mut() {
                *b = 0;
            }
            past[21..].fill(0);
            return blocks_for(tx, &start, &past, from, to);
        }
        e[0] = 1; // past all addresses
        e[1..].fill(0);
        e
    } else {
        addr_key(addr, to.saturating_add(1))
    };
    blocks_for(tx, &start, &end, from, to)
}

fn topic_blocks(tx: &Rd<'_>, topic: &B256, from: u64, to: u64) -> R<Vec<u64>> {
    let start = topic_key(topic, from);
    let end = if to == u64::MAX {
        let mut e = [0u8; 41];
        e[0] = TOPIC + 1;
        e
    } else {
        topic_key(topic, to.saturating_add(1))
    };
    blocks_for(tx, &start, &end, from, to)
}

fn intersect(a: Vec<u64>, b: Vec<u64>) -> Vec<u64> {
    let sb: std::collections::BTreeSet<u64> = b.into_iter().collect();
    a.into_iter().filter(|n| sb.contains(n)).collect()
}

fn union(mut a: Vec<u64>, b: Vec<u64>) -> Vec<u64> {
    a.extend(b);
    a.sort_unstable();
    a.dedup();
    a
}

/// The union of the shards of `prefixes` in `chunk`.
fn union_bits(tx: &Rd<'_>, prefixes: &[Vec<u8>], chunk: u32) -> R<Bits> {
    let mut acc = Bits::new();
    for p in prefixes {
        if let Some(v) = tx.get(T::LogBitmaps, &shard_key(p, chunk))? {
            acc.or(&Bits::decode(&v)?);
        }
    }
    Ok(acc)
}

/// v2 candidates of `lo..=hi`: chunk by chunk, OR within a filter position, AND across positions.
/// `groups` is not empty.
fn bitmap_blocks(tx: &Rd<'_>, groups: &[Vec<Vec<u8>>], lo: u64, hi: u64) -> R<Vec<u64>> {
    let mut out = Vec::new();
    for chunk in chunk_of(lo)?.0..=chunk_of(hi)?.0 {
        let mut acc: Option<Bits> = None;
        for g in groups {
            if acc.as_ref().is_some_and(Bits::is_empty) {
                break;
            }
            let b = union_bits(tx, g, chunk)?;
            match acc.as_mut() {
                Some(a) => a.and(&b),
                None => acc = Some(b),
            }
        }
        let base = u64::from(chunk) * CHUNK;
        if let Some(a) = acc {
            out.extend(
                a.iter()
                    .map(|o| base + u64::from(o))
                    .filter(|n| (lo..=hi).contains(n)),
            );
        }
    }
    Ok(out)
}

/// Candidate block numbers in `[from, to]` that the index covers, plus the covered range.
/// The blocks to scan and the covered range.
pub type Hint = (Vec<u64>, (u64, u64));

/// `None` when there is no usable coverage overlapping the query (the caller must fall back).
pub fn hint(
    tx: &Rd<'_>,
    from: u64,
    to: u64,
    addrs: &[Address],
    topics: &[Vec<B256>],
) -> R<Option<Hint>> {
    let (v2, Some((cf, ct))) = state(tx)? else {
        return Ok(None);
    };
    let lo = from.max(cf);
    let hi = to.min(ct);
    if lo > hi {
        return Ok(None);
    }
    // A filter with no address and only wildcard topics would select every covered block;
    // the caller already skips the index in that case. Still return the covered window.
    if v2 {
        let mut groups: Vec<Vec<Vec<u8>>> = Vec::new();
        if !addrs.is_empty() {
            let prefix = |a: &Address| split(&addr_key(a, 0)).map(|(p, _)| p.to_vec());
            groups.push(addrs.iter().map(prefix).collect::<R<_>>()?);
        }
        for pos in topics.iter().filter(|p| !p.is_empty()) {
            let prefix = |t: &B256| split(&topic_key(t, 0)).map(|(p, _)| p.to_vec());
            groups.push(pos.iter().map(prefix).collect::<R<_>>()?);
        }
        let cands = if groups.is_empty() {
            (lo..=hi).collect()
        } else {
            bitmap_blocks(tx, &groups, lo, hi)?
        };
        return Ok(Some((cands, (cf, ct))));
    }
    let mut cands: Option<Vec<u64>> = None;
    if !addrs.is_empty() {
        let mut acc = Vec::new();
        for a in addrs {
            acc = union(acc, addr_blocks(tx, a, lo, hi)?);
        }
        cands = Some(acc);
    }
    for pos in topics {
        if pos.is_empty() {
            continue; // wildcard position
        }
        let mut acc = Vec::new();
        for t in pos {
            acc = union(acc, topic_blocks(tx, t, lo, hi)?);
        }
        cands = Some(match cands {
            Some(prev) => intersect(prev, acc),
            None => acc,
        });
    }
    let cands = cands.unwrap_or_else(|| (lo..=hi).collect());
    Ok(Some((cands, (cf, ct))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn env_at() -> (tempfile::TempDir, Env) {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_geometry(
            &dir.path().join("chain.mdbx"),
            &names,
            true,
            Default::default(),
        )
        .unwrap();
        (dir, env)
    }

    fn rng(seed: u64) -> impl FnMut(u64) -> u64 {
        let mut z = seed;
        move |n| {
            z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let x = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            ((x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB) >> 7) % n
        }
    }

    fn addr(i: u64) -> Address {
        Address::repeat_byte(u8::try_from(i + 1).unwrap())
    }

    fn topic(i: u64) -> B256 {
        B256::repeat_byte(u8::try_from(i + 100).unwrap())
    }

    type Logs = Vec<(Address, Vec<B256>)>;

    /// Address 0 is in every block (runs), 1 in about half (bitset), 5 is rare (array).
    fn block(r: &mut impl FnMut(u64) -> u64) -> Logs {
        let mut logs = vec![(addr(0), vec![topic(0)])];
        if r(2) == 0 {
            logs.push((addr(1), vec![topic(1), topic(2 + r(3))]));
        }
        if r(9) == 0 {
            let n = r(5);
            logs.push((addr(2 + r(3)), (0..n).map(|_| topic(r(8))).collect()));
        }
        if r(500) == 0 {
            logs.push((addr(5), vec![topic(7), topic(6), topic(5), topic(4)]));
        }
        logs
    }

    fn receipts(logs: &Logs) -> Vec<Bytes> {
        let logs = logs
            .iter()
            .map(|(a, t)| alloy_primitives::Log {
                address: *a,
                data: alloy_primitives::LogData::new_unchecked(t.clone(), Bytes::new()),
            })
            .collect();
        vec![Receipt {
            tx_type: 0,
            post_state_or_status: Bytes::from_static(&[1]),
            cumulative_gas_used: 21_000,
            logs,
            frame: None,
        }
        .encode_consensus()
        .into()]
    }

    /// Puts `blocks` in one transaction per `per` blocks.
    fn put_all(env: &Env, blocks: &BTreeMap<u64, Logs>, per: usize) {
        let all: Vec<_> = blocks.iter().collect();
        for part in all.chunks(per) {
            let tx = env.write().unwrap();
            let mut keys = Vec::new();
            for (n, l) in part {
                keys_of(**n, &receipts(l), &mut keys);
            }
            put_sorted(&tx, keys, *part[0].0, *part[part.len() - 1].0).unwrap();
            tx.commit().unwrap();
        }
    }

    type Query = (u64, u64, Vec<Address>, Vec<Vec<B256>>);

    fn queries(seed: u64, lo: u64, hi: u64) -> Vec<Query> {
        let mut r = rng(seed);
        (0..300)
            .map(|i| {
                let a = lo.saturating_sub(10) + r(hi - lo + 20);
                // every tenth query takes the whole range
                let (a, b) = if i % 10 == 0 {
                    (0, u64::MAX)
                } else {
                    (a, a + r(3000))
                };
                let addrs = (0..r(3)).map(|_| addr(r(7))).collect();
                let topics = (0..r(5))
                    .map(|_| (0..r(3)).map(|_| topic(r(9))).collect())
                    .collect();
                (a, b, addrs, topics)
            })
            .collect()
    }

    /// What the index must answer: the blocks of `chain` in the covered overlap with a log of one
    /// of the addresses and, per filter position, of one of the topics (at any position).
    fn oracle(chain: &BTreeMap<u64, Logs>, cov: (u64, u64), q: &Query) -> Option<Hint> {
        let (lo, hi) = (q.0.max(cov.0), q.1.min(cov.1));
        if lo > hi {
            return None;
        }
        let cands = chain
            .range(lo..=hi)
            .filter(|(_, l)| {
                (q.2.is_empty() || l.iter().any(|(a, _)| q.2.contains(a)))
                    && q.3
                        .iter()
                        .filter(|p| !p.is_empty())
                        .all(|p| l.iter().any(|(_, t)| t.iter().any(|t| p.contains(t))))
            })
            .map(|(n, _)| *n)
            .collect();
        Some((cands, cov))
    }

    fn check(env: &Env, chain: &BTreeMap<u64, Logs>, cov: (u64, u64), seed: u64, what: &str) {
        let rd = env.read().unwrap();
        for q in queries(seed, cov.0, cov.1) {
            let got = hint(&rd, q.0, q.1, &q.2, &q.3).unwrap();
            assert_eq!(got, oracle(chain, cov, &q), "{what}: {q:?}");
        }
    }

    fn version(env: &Env) -> u8 {
        status(&env.read().unwrap()).unwrap().0
    }

    /// The same blocks, unwind, reorg and prune on a v1 and a v2 index answer alike, and as the
    /// blocks themselves do, over 12,000 blocks across a chunk edge.
    #[test]
    fn v2_answers_as_v1_across_reorg_and_prune() {
        let (_d1, v1) = env_at();
        let (_d2, v2) = env_at();
        init(&v2).unwrap();
        {
            // a v1 datadir: it has a coverage row when `init` sees it
            let tx = v1.write().unwrap();
            tx.put(T::Meta, META_KEY, &cov_bytes(60_000, 60_000))
                .unwrap();
            tx.commit().unwrap();
        }
        init(&v1).unwrap();
        assert_eq!((version(&v1), version(&v2)), (1, 2));

        let mut r = rng(6810);
        let mut chain: BTreeMap<u64, Logs> = (60_000..72_000).map(|n| (n, block(&mut r))).collect();
        for env in [&v1, &v2] {
            put_all(env, &chain, 700);
            check(env, &chain, (60_000, 71_999), 1, "built");
        }
        // a reorg across the chunk edge: 65_000.. unwound, other blocks take their place
        let dropped = chain.split_off(&65_000);
        for env in [&v1, &v2] {
            let tx = env.write().unwrap();
            for (n, l) in &dropped {
                del(&tx, *n, &receipts(l)).unwrap();
            }
            unwind_coverage(&tx, 64_999).unwrap();
            tx.commit().unwrap();
            check(env, &chain, (60_000, 64_999), 2, "unwound");
        }
        let side: BTreeMap<u64, Logs> = (65_000..65_300).map(|n| (n, block(&mut r))).collect();
        chain.extend(side.clone());
        for env in [&v1, &v2] {
            // one commit per block, as a node at the head
            for (n, l) in &side {
                let tx = env.write().unwrap();
                put(&tx, *n, &receipts(l)).unwrap();
                tx.commit().unwrap();
            }
            check(env, &chain, (60_000, 65_299), 3, "reorged");
        }
        // prune below 62_000
        let kept = chain.split_off(&62_000);
        for env in [&v1, &v2] {
            let tx = env.write().unwrap();
            for (n, l) in &chain {
                del(&tx, *n, &receipts(l)).unwrap();
            }
            prune_floor(&tx, 62_000).unwrap();
            tx.commit().unwrap();
            check(env, &kept, (62_000, 65_299), 4, "pruned");
        }
        let rd = v2.read().unwrap();
        assert!(rd.is_empty(T::LogIndex).unwrap());
        // no shard is left that holds nothing but pruned or unwound blocks
        for (k, v) in rd
            .range_limit(T::LogBitmaps, &[], Some(PRESENT), usize::MAX)
            .unwrap()
        {
            assert!(!Bits::decode(&v).unwrap().is_empty(), "{k:?}");
        }
        drop(rd);
    }

    /// Catch-up below and above the coverage keeps it one exact range.
    #[test]
    fn catch_up_extends_coverage_only_over_indexed_blocks() {
        let (_dir, env) = env_at();
        init(&env).unwrap();
        let mut r = rng(1);
        let chain: BTreeMap<u64, Logs> = (65_000..66_000).map(|n| (n, block(&mut r))).collect();
        let part = |a: u64, b: u64| chain.range(a..b).map(|(n, l)| (*n, l.clone())).collect();
        put_all(&env, &part(65_600, 65_700), 100);
        // not next to the coverage: rows, no claim
        put_all(&env, &part(65_000, 65_100), 100);
        check(&env, &chain, (65_600, 65_699), 5, "apart");
        put_all(&env, &part(65_500, 65_600), 100);
        check(&env, &chain, (65_500, 65_699), 6, "below");
        put_all(&env, &part(65_700, 66_000), 100);
        put_all(&env, &part(65_100, 65_500), 400);
        check(&env, &chain, (65_100, 65_999), 7, "all but the first part");
    }

    /// An interrupted migration leaves reads on v1 and resumes; a commit by a node in between
    /// restarts it, so no row written behind the cursor is lost.
    #[test]
    fn migration_resumes_and_restarts_after_a_commit() {
        let (_dir, env) = env_at();
        {
            let tx = env.write().unwrap();
            tx.put(T::Meta, META_KEY, &cov_bytes(65_000, 65_000))
                .unwrap();
            tx.commit().unwrap();
        }
        let mut r = rng(2);
        let mut chain: BTreeMap<u64, Logs> = (65_000..66_200).map(|n| (n, block(&mut r))).collect();
        put_all(&env, &chain, 500);
        let step = |guard: &[u8], commit: bool| {
            let tx = env.write().unwrap();
            let done = migrate_step(&tx, guard, 97).unwrap();
            if commit {
                tx.commit().unwrap();
            }
            done
        };
        for i in 0..9 {
            // every third step is lost, as by a kill before its commit
            assert!(!step(b"a", i % 3 != 2));
        }
        assert_eq!(version(&env), 1);
        check(&env, &chain, (65_000, 66_199), 8, "mid-migration reads v1");
        // the node runs: a reorg at the tip writes rows behind the cursor, then a new head
        {
            let tx = env.write().unwrap();
            for (n, l) in chain.split_off(&66_100) {
                del(&tx, n, &receipts(&l)).unwrap();
            }
            unwind_coverage(&tx, 66_099).unwrap();
            for n in 66_100..=66_200 {
                let other = vec![(addr(5), vec![topic(8)])];
                put(&tx, n, &receipts(&other)).unwrap();
                chain.insert(n, other);
            }
            tx.commit().unwrap();
        }
        while !step(b"b", true) {}
        assert_eq!(version(&env), 2);
        check(&env, &chain, (65_000, 66_200), 9, "migrated");
        let rd = env.read().unwrap();
        assert!(rd.is_empty(T::LogIndex).unwrap());
        assert!(rd.get(T::Meta, META_KEY).unwrap().is_none());
        assert!(rd.get(T::Meta, MIG_KEY).unwrap().is_none());
        drop(rd);
        assert!(step(b"c", true));
        check(
            &env,
            &chain,
            (65_000, 66_200),
            10,
            "a second run changes nothing",
        );
    }

    /// An older build that wrote its own rows, or dropped the new table, empties v2 at the next
    /// open: coverage never claims blocks the bitmaps do not have.
    #[test]
    fn a_v2_index_touched_by_an_older_build_is_emptied() {
        let (_dir, env) = env_at();
        init(&env).unwrap();
        let mut r = rng(3);
        let chain: BTreeMap<u64, Logs> = (1..50).map(|n| (n, block(&mut r))).collect();
        put_all(&env, &chain, 50);
        init(&env).unwrap();
        check(&env, &chain, (1, 49), 11, "a second open keeps it");
        let none = |env: &Env| coverage(&env.read().unwrap()).unwrap().is_none();
        for drop_table in [false, true] {
            put_all(&env, &chain, 50);
            let tx = env.write().unwrap();
            if drop_table {
                tx.clear(T::LogBitmaps).unwrap();
            } else {
                tx.put(T::Meta, META_KEY, &cov_bytes(50, 50)).unwrap();
            }
            tx.commit().unwrap();
            init(&env).unwrap();
            assert!(none(&env) && version(&env) == 2);
        }
    }

    #[test]
    fn bitmap_codec_round_trips_every_form() {
        let sets: [Vec<u16>; 5] = [
            vec![7],
            vec![0, 2, 4, u16::MAX],
            (0..=u16::MAX).collect(),
            (0..=u16::MAX).step_by(2).collect(),
            (10..5000).collect(),
        ];
        for (set, len) in sets.iter().zip([3, 9, 5, 8193, 5]) {
            let mut b = Bits::new();
            set.iter().for_each(|i| b.set(*i));
            let v = b.encode();
            assert_eq!(v.len(), len);
            assert!(Bits::decode(&v).unwrap().iter().eq(set.iter().copied()));
        }
        for bad in [&[][..], &[3], &[0, 1], &[1, 0], &[2, 0, 5, 0, 4]] {
            assert!(Bits::decode(bad).is_err(), "{bad:?}");
        }
    }

    /// 10 logs a block: 2,000 contracts (a few take most logs), three topics of which two are one
    /// of 200,000 accounts, so most topic rows are rare keys.
    fn busy_blocks(
        r: &mut impl FnMut(u64) -> u64,
        range: std::ops::Range<u64>,
    ) -> BTreeMap<u64, Logs> {
        let word = |i: u64| B256::left_padding_from(&(i + 1).to_be_bytes());
        range
            .map(|n| {
                let logs = (0..10)
                    .map(|_| {
                        let c = r(2000) * r(2000) / 2000 * r(2000) / 2000;
                        let a = Address::left_padding_from(&(c + 1).to_be_bytes());
                        let kind = word(r(4));
                        let from = word(1000 + r(200_000) * r(200_000) / 200_000);
                        let to = word(1000 + r(200_000) * r(200_000) / 200_000);
                        (a, vec![kind, from, to])
                    })
                    .collect();
                (n, logs)
            })
            .collect()
    }

    /// The time of a one-block commit at the head of a natively built index of 100,000 blocks.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn logindex_commit_bench() {
        for v2 in [false, true] {
            let (_dir, env) = env_at();
            if v2 {
                init(&env).unwrap();
            } else {
                let tx = env.write().unwrap();
                tx.put(T::Meta, META_KEY, &cov_bytes(0, 0)).unwrap();
                tx.commit().unwrap();
            }
            let mut r = rng(4);
            for part in 0..100u64 {
                put_all(
                    &env,
                    &busy_blocks(&mut r, part * 1000..(part + 1) * 1000),
                    1000,
                );
            }
            let blocks: Vec<_> = busy_blocks(&mut r, 100_000..100_500)
                .iter()
                .map(|(n, l)| (*n, receipts(l)))
                .collect();
            let mut us: Vec<u128> = blocks
                .iter()
                .map(|(n, rc)| {
                    let at = std::time::Instant::now();
                    let tx = env.write().unwrap();
                    put(&tx, *n, rc).unwrap();
                    tx.commit().unwrap();
                    at.elapsed().as_micros()
                })
                .collect();
            us.sort_unstable();
            println!(
                "v{}: one-block commit of 10 logs p50 {} us p95 {} us",
                version(&env),
                us[us.len() / 2],
                us[us.len() * 95 / 100]
            );
        }
    }

    /// Size and candidate-lookup latency, v1 against v2. With `XONE_LOGIDX_BENCH_DB` naming the
    /// `chain.mdbx` of a scratch copy of a v1 datadir (it is migrated in place), else over
    /// 100,000 synthetic blocks. `cargo test --release -p xone-sync --lib logindex_bench --
    /// --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not a check"]
    #[allow(clippy::disallowed_methods)] // names the input of a manual benchmark
    fn logindex_bench() {
        let (dir, env) = match std::env::var_os("XONE_LOGIDX_BENCH_DB") {
            Some(p) => {
                let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
                (None, Env::open(std::path::Path::new(&p), &names).unwrap())
            }
            None => {
                let (dir, env) = env_at();
                let tx = env.write().unwrap();
                tx.put(T::Meta, META_KEY, &cov_bytes(0, 0)).unwrap();
                tx.commit().unwrap();
                let mut r = rng(4);
                for part in 0..100u64 {
                    put_all(
                        &env,
                        &busy_blocks(&mut r, part * 1000..(part + 1) * 1000),
                        1000,
                    );
                }
                (Some(dir), env)
            }
        };
        let (_, cov) = status(&env.read().unwrap()).unwrap();
        let (lo, hi) = cov.expect("a covered v1 index");
        // the keys of the most rows: what a wide query names
        let mut count: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        let mut rows = 0u64;
        env.read()
            .unwrap()
            .scan_pages(T::LogIndex, &[], None, 4096, |k, _| {
                *count.entry(split(k).unwrap().0.to_vec()).or_default() += 1;
                rows += 1;
                Ok(())
            })
            .unwrap();
        let mut hot: Vec<_> = count.into_iter().collect();
        hot.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let pick = |kind: u8| -> Vec<Vec<u8>> {
            hot.iter()
                .filter(|(k, _)| k[0] == kind)
                .take(8)
                .map(|(k, _)| k[1..].to_vec())
                .collect()
        };
        let addrs: Vec<Address> = pick(ADDR).iter().map(|k| Address::from_slice(k)).collect();
        let topics: Vec<B256> = pick(TOPIC).iter().map(|k| B256::from_slice(k)).collect();
        let mut r = rng(5);
        let span = 10_000u64.min(hi - lo);
        let qs: Vec<Query> = (0..400)
            .map(|i| {
                let a = lo + r(hi - lo - span + 1);
                let n = u64::try_from(addrs.len()).unwrap();
                let m = u64::try_from(topics.len()).unwrap();
                let at = |x: u64| usize::try_from(x).unwrap();
                let ad = vec![addrs[at(r(n))]];
                let tp = if i % 2 == 0 {
                    vec![]
                } else {
                    vec![vec![topics[at(r(m))], topics[at(r(m))]]]
                };
                (a, a + span, ad, tp)
            })
            .collect();
        let run = |what: &str| {
            let rd = env.read().unwrap();
            let (mut us, mut out) = (Vec::new(), Vec::new());
            for q in &qs {
                let at = std::time::Instant::now();
                out.push(hint(&rd, q.0, q.1, &q.2, &q.3).unwrap());
                us.push(at.elapsed().as_micros());
            }
            us.sort_unstable();
            let table = if what == "v1" {
                T::LogIndex
            } else {
                T::LogBitmaps
            };
            let s = rd.stat_in(table.name()).unwrap();
            println!(
                "{what}: blocks {} rows {} bytes {} ({} per 100k blocks); hint over {span} blocks p50 {} us p95 {} us",
                hi - lo + 1,
                s.entries,
                s.bytes(),
                s.bytes() * 100_000 / (hi - lo + 1),
                us[us.len() / 2],
                us[us.len() * 95 / 100],
            );
            out
        };
        println!("v1 rows {rows}");
        let before = run("v1");
        let at = std::time::Instant::now();
        let batches = migrate(&env, b"manifest").unwrap();
        println!("migrated in {:?}, {batches} batches", at.elapsed());
        assert!(run("v2") == before, "v1 and v2 candidates differ");
        drop(dir);
    }
}
