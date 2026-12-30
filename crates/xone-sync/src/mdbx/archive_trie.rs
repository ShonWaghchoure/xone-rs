//! `--state.archive-proofs`: every version of the `TrieNodes` rows, so `eth_getProof` reads the
//! trie of any recorded block by position instead of undoing the changesets above it.
//!
//! [`T::ArchiveTrie`] holds two kinds of row:
//!
//! * `1 || packed path key || block u64 BE` to the node as `block` wrote it: `0 || RLP` (a
//!   checkpoint) or `1 || base block u64 BE || runs` (the bytes that differ from the checkpoint of
//!   the same path at `base`; a run is `offset u16 BE || len u16 BE || bytes`). A diff is always
//!   against a checkpoint, never against another diff, so a read costs at most two seeks.
//! * `2 || block u64 BE` to the path keys `block` wrote (`len u8 || key` each), for the unwind.
//!
//! The node of a path after block `n` is its newest version at or below `n`, else the `TrieNodes`
//! row, which no recorded block has written. Before a recorded block first overwrites or deletes a
//! row, the old row is saved as a version at the start block. Deletions need no tombstone: a proof
//! only reads a path its parent references, and every node is checked against that reference
//! ([`xone_state::rowproof`]), so a stale row is an error, never a wrong proof.
//!
//! The `Meta` row `archiveproofs` is `start u64 || tip u64 || tip hash`: blocks `start..=tip` are
//! recorded. A head that is not the tip means blocks were committed without recording.

use alloy_primitives::B256;
use xone_db::mdbx::{prefix_end, MdbxError, Rd, TransactionKind, Tx, Wr, T};
use xone_state::{pathpack, Flush};

use super::{
    be,
    trierows::{omitted_paths, trienode},
};

type R<V> = Result<V, MdbxError>;

pub(super) const META_KEY: &[u8] = b"archiveproofs";
/// The `Meta` row `checkpoints u64 BE || diffs u64 BE || bytes u64 BE` of [`Stats`], kept by every
/// write of this module. Absent on a datadir written before it: [`stats`] then scans the table.
const STATS_KEY: &[u8] = b"archiveproofs-stats";
const NODE: u8 = 1;
const JOURNAL: u8 = 2;
const FULL: u8 = 0;
const DIFF: u8 = 1;
/// Paths of fewer nibbles than this are the shallow ones: they change in almost every block.
const SHALLOW_NIBBLES: usize = 3;
/// Rows read at a time while a range is walked.
const PAGE: usize = 1_000;

/// The most blocks between two checkpoints of one path (`--state.archive-proofs.*-interval`).
/// A diff that reaches half the node's size is written as a checkpoint too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intervals {
    pub shallow: u64,
    pub deep: u64,
}

impl Default for Intervals {
    fn default() -> Self {
        Self {
            shallow: 32,
            deep: 256,
        }
    }
}

/// What is recorded: blocks `start..=tip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub tip: u64,
    pub tip_hash: B256,
}

pub fn range<K: TransactionKind>(rd: &Tx<'_, K>) -> R<Option<Range>> {
    Ok(rd.get(T::Meta, META_KEY)?.and_then(|v| {
        Some(Range {
            start: u64::from_be_bytes(v.get(..8)?.try_into().ok()?),
            tip: u64::from_be_bytes(v.get(8..16)?.try_into().ok()?),
            tip_hash: B256::from(<[u8; 32]>::try_from(v.get(16..)?).ok()?),
        })
    }))
}

fn put_range(tx: &Wr, r: Range) -> R<()> {
    let v = [&be(r.start)[..], &be(r.tip), r.tip_hash.as_slice()].concat();
    tx.put(T::Meta, META_KEY, &v)
}

/// Empties the store (`xone db clear ArchiveTrie`).
pub fn clear(tx: &Wr) -> R<()> {
    tx.clear(T::ArchiveTrie)?;
    tx.del(T::Meta, STATS_KEY)?;
    tx.del(T::Meta, META_KEY)
}

fn node_key(path: &[u8], block: u64) -> Vec<u8> {
    [&[NODE], path, &be(block)].concat()
}

/// The newest version of `path` at or below `block`: the block that wrote it and its value.
fn newest<K: TransactionKind>(
    rd: &Tx<'_, K>,
    path: &[u8],
    block: u64,
) -> R<Option<(u64, Vec<u8>)>> {
    let below = node_key(path, block.saturating_add(1));
    let Some((k, v)) = rd.last_below(T::ArchiveTrie, &below)? else {
        return Ok(None);
    };
    let Some(at) = k
        .strip_prefix(&[NODE])
        .and_then(|k| k.strip_prefix(path))
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
    else {
        return Ok(None);
    };
    Ok(Some((u64::from_be_bytes(at), v)))
}

/// The runs that turn `base` into `node` (same length), or `None` when a checkpoint is smaller.
fn diff(base: &[u8], node: &[u8]) -> Option<Vec<u8>> {
    if base.len() != node.len() || node.len() > usize::from(u16::MAX) {
        return None;
    }
    let differs = |i: usize| base.get(i) != node.get(i);
    let mut out = Vec::new();
    let mut i = 0;
    while i < node.len() {
        if !differs(i) {
            i += 1;
            continue;
        }
        // a gap below a run header's 4 bytes is cheaper inside the run
        let (start, mut end) = (i, i + 1);
        while let Some(next) = (end..node.len().min(end + 4)).find(|&j| differs(j)) {
            end = next + 1;
        }
        out.extend_from_slice(&u16::try_from(start).ok()?.to_be_bytes());
        out.extend_from_slice(&u16::try_from(end - start).ok()?.to_be_bytes());
        out.extend_from_slice(node.get(start..end)?);
        i = end;
    }
    (out.len() < node.len() / 2).then_some(out)
}

fn patch(mut base: Vec<u8>, mut runs: &[u8]) -> Option<Vec<u8>> {
    while !runs.is_empty() {
        let at = usize::from(u16::from_be_bytes(runs.get(..2)?.try_into().ok()?));
        let len = usize::from(u16::from_be_bytes(runs.get(2..4)?.try_into().ok()?));
        base.get_mut(at..at + len)?
            .copy_from_slice(runs.get(4..4 + len)?);
        runs = runs.get(4 + len..)?;
    }
    Some(base)
}

/// The node a version value stands for; `None` for a damaged one (the proof then fails).
fn decode(rd: &Rd<'_>, path: &[u8], v: &[u8]) -> Option<Vec<u8>> {
    match v.split_first()? {
        (&FULL, node) => Some(node.to_vec()),
        (&DIFF, rest) => {
            let base = u64::from_be_bytes(rest.get(..8)?.try_into().ok()?);
            let full = rd.get(T::ArchiveTrie, &node_key(path, base)).ok()??;
            patch(full.strip_prefix(&[FULL])?.to_vec(), rest.get(8..)?)
        }
        _ => None,
    }
}

/// The row of `path` after `block`, for a `block` inside [`range`].
pub(super) fn node_at(rd: &Rd<'_>, path: &[u8], block: u64) -> Option<Vec<u8>> {
    match newest(rd, path, block).ok()? {
        Some((_, v)) => decode(rd, path, &v),
        None => trienode(rd, path),
    }
}

/// Saves the row of `path` as the start block's version, if no version of it exists yet.
fn keep(tx: &Wr, path: &[u8], start: u64) -> R<()> {
    if newest(tx, path, u64::MAX - 1)?.is_none() {
        if let Some(old) = trienode(tx, path) {
            put_row(
                tx,
                &node_key(path, start),
                &[&[FULL][..], &old[..]].concat(),
            )?;
        }
    }
    Ok(())
}

/// Records the rows block `n` writes. Call before the block's flat rows and `write_flush`: it reads
/// the rows being replaced.
pub(super) fn record(tx: &Wr, n: u64, hash: B256, parent: B256, f: &Flush, iv: Intervals) -> R<()> {
    let parent_n = n.saturating_sub(1);
    let start = match range(tx)? {
        Some(r) if (r.tip, r.tip_hash) == (parent_n, parent) => r.start,
        other => {
            if other.is_some() {
                // only a state install gets here: a start with the flag refuses any other gap
                tracing::warn!(
                    "state.archive-proofs: block {n} does not follow the recorded tip; recording restarts at block {parent_n}"
                );
                clear(tx)?;
            }
            parent_n
        }
    };
    ensure_stats(tx)?;
    // the rows this block deletes: kept for the blocks before it
    for prefix in &f.del_prefix {
        let end = prefix_end(prefix);
        let mut from = prefix.clone();
        loop {
            let rows = tx.range_limit(T::TrieNodes, &from, end.as_deref(), PAGE)?;
            let Some((last, _)) = rows.last() else { break };
            from = [&last[..], &[0]].concat();
            for (k, _) in &rows {
                match pathpack::unpack_legacy(k) {
                    Some((p, nibs)) => keep(tx, &pathpack::pack_key_nibs(&p, &nibs), start)?,
                    None => keep(tx, k, start)?,
                }
            }
        }
    }
    // a leafless datadir: the leaf rows of those tries are not among the stored ones
    for prefix in &f.del_prefix {
        for k in omitted_paths(tx, prefix)? {
            keep(tx, &k, start)?;
        }
    }
    for k in &f.del {
        keep(tx, k, start)?;
    }
    let mut journal = Vec::new();
    for (path, node) in &f.put {
        keep(tx, path, start)?;
        let nibbles = pathpack::unpack_packed(path).map_or(0, |(_, nibs)| nibs.len());
        let interval = if nibbles < SHALLOW_NIBBLES {
            iv.shallow
        } else {
            iv.deep
        };
        // the checkpoint of this path that the version before block `n` is, or points to
        let base = match newest(tx, path, parent_n)? {
            Some((at, v)) => match v.split_first() {
                Some((&FULL, full)) => Some((at, full.to_vec())),
                Some((&DIFF, rest)) => match rest.get(..8).and_then(|b| b.try_into().ok()) {
                    Some(b) => {
                        let at = u64::from_be_bytes(b);
                        tx.get(T::ArchiveTrie, &node_key(path, at))?
                            .and_then(|v| Some((at, v.strip_prefix(&[FULL])?.to_vec())))
                    }
                    None => None,
                },
                _ => None,
            },
            None => None,
        };
        let value = base
            .filter(|(at, _)| n.saturating_sub(*at) < interval)
            .and_then(|(at, full)| Some([&[DIFF][..], &be(at)[..], &diff(&full, node)?].concat()))
            .unwrap_or_else(|| [&[FULL][..], &node[..]].concat());
        put_row(tx, &node_key(path, n), &value)?;
        // a packed key is at most 1 + 32 + 35 bytes
        journal.push(u8::try_from(path.len()).unwrap_or(0));
        journal.extend_from_slice(path);
    }
    if !journal.is_empty() {
        put_row(tx, &[&[JOURNAL], &be(n)[..]].concat(), &journal)?;
    }
    put_range(
        tx,
        Range {
            start,
            tip: n,
            tip_hash: hash,
        },
    )
}

/// The unwind of the head `(head_n, head_hash)` to block `number` of hash `hash`: the versions of
/// the removed blocks go. A store whose tip is not the head is left as it is: its blocks are those
/// of its tip's chain.
pub(super) fn truncate(
    tx: &Wr,
    (head_n, head_hash): (u64, B256),
    number: u64,
    hash: B256,
) -> R<()> {
    let Some(r) = range(tx)? else { return Ok(()) };
    if (r.tip, r.tip_hash) != (head_n, head_hash) {
        return Ok(());
    }
    if number < r.start {
        return clear(tx);
    }
    ensure_stats(tx)?;
    let from = [&[JOURNAL], &be(number.saturating_add(1))[..]].concat();
    loop {
        let rows = tx.range_limit(T::ArchiveTrie, &from, Some(&[JOURNAL + 1]), PAGE)?;
        if rows.is_empty() {
            break;
        }
        for (k, paths) in rows {
            let block = k.get(1..).and_then(super::be_u64).unwrap_or(u64::MAX);
            let mut rest = &paths[..];
            while let Some((&len, tail)) = rest.split_first() {
                let Some((path, tail)) = tail.split_at_checked(usize::from(len)) else {
                    break;
                };
                del_row(tx, &node_key(path, block))?;
                rest = tail;
            }
            del_row(tx, &k)?;
        }
    }
    put_range(
        tx,
        Range {
            tip: number,
            tip_hash: hash,
            ..r
        },
    )
}

/// Adds the row `k` = `v` to `s` (or takes it away when `add` is false).
fn tally(s: &mut Stats, k: &[u8], v: &[u8], add: bool) {
    let bytes = u64::try_from(k.len() + v.len()).unwrap_or(0);
    let (checkpoints, diffs) = match (k.first(), v.first()) {
        (Some(&NODE), Some(&FULL)) => (1, 0),
        (Some(&NODE), Some(&DIFF)) => (0, 1),
        _ => (0, 0),
    };
    if add {
        s.bytes = s.bytes.saturating_add(bytes);
        s.checkpoints += checkpoints;
        s.diffs += diffs;
    } else {
        s.bytes = s.bytes.saturating_sub(bytes);
        s.checkpoints = s.checkpoints.saturating_sub(checkpoints);
        s.diffs = s.diffs.saturating_sub(diffs);
    }
}

fn load_stats<K: TransactionKind>(rd: &Tx<'_, K>) -> R<Option<Stats>> {
    Ok(rd.get(T::Meta, STATS_KEY)?.and_then(|v| {
        let word = |i: usize| Some(u64::from_be_bytes(v.get(i..i + 8)?.try_into().ok()?));
        if v.len() != 24 {
            return None;
        }
        Some(Stats {
            checkpoints: word(0)?,
            diffs: word(8)?,
            bytes: word(16)?,
        })
    }))
}

fn store_stats(tx: &Wr, s: Stats) -> R<()> {
    let v = [&be(s.checkpoints)[..], &be(s.diffs), &be(s.bytes)].concat();
    tx.put(T::Meta, STATS_KEY, &v)
}

/// Before a write: a datadir without the counters (written before them) gets them from one scan,
/// so the writes that follow keep them exact.
fn ensure_stats(tx: &Wr) -> R<()> {
    if load_stats(tx)?.is_none() {
        let s = scan_stats(tx)?;
        store_stats(tx, s)?;
    }
    Ok(())
}

/// Writes a row of `T::ArchiveTrie` and updates the counters, if they exist.
fn put_row(tx: &Wr, k: &[u8], v: &[u8]) -> R<()> {
    if let Some(mut s) = load_stats(tx)? {
        if let Some(old) = tx.get(T::ArchiveTrie, k)? {
            tally(&mut s, k, &old, false);
        }
        tally(&mut s, k, v, true);
        store_stats(tx, s)?;
    }
    tx.put(T::ArchiveTrie, k, v)
}

/// Deletes a row of `T::ArchiveTrie` and updates the counters, if they exist.
fn del_row(tx: &Wr, k: &[u8]) -> R<()> {
    if let Some(mut s) = load_stats(tx)? {
        if let Some(old) = tx.get(T::ArchiveTrie, k)? {
            tally(&mut s, k, &old, false);
            store_stats(tx, s)?;
        }
    }
    tx.del(T::ArchiveTrie, k)
}

/// What the store holds, for `xone db stats`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub checkpoints: u64,
    pub diffs: u64,
    /// Key and value bytes of all rows, journal included (not page overhead).
    pub bytes: u64,
}

pub fn stats(rd: &Rd<'_>) -> R<Stats> {
    if let Some(s) = load_stats(rd)? {
        return Ok(s);
    }
    scan_stats(rd)
}

fn scan_stats<K: TransactionKind>(rd: &Tx<'_, K>) -> R<Stats> {
    let mut s = Stats::default();
    let mut from = Vec::new();
    loop {
        let rows = rd.range_limit(T::ArchiveTrie, &from, None, 10_000)?;
        let Some((last, _)) = rows.last() else {
            return Ok(s);
        };
        from = [&last[..], &[0]].concat();
        for (k, v) in &rows {
            s.bytes += u64::try_from(k.len() + v.len()).unwrap_or(0);
            match (k.first(), v.first()) {
                (Some(&NODE), Some(&FULL)) => s.checkpoints += 1,
                (Some(&NODE), Some(&DIFF)) => s.diffs += 1,
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{diff, patch};

    #[test]
    fn a_diff_patches_its_base_back_to_the_node() {
        let base: Vec<u8> = (0..=255).cycle().take(532).collect();
        for changed in [
            vec![],
            vec![0],
            vec![5, 6, 9, 40],
            vec![531],
            vec![100, 300],
        ] {
            let mut node = base.clone();
            for i in &changed {
                node[*i] ^= 0xff;
            }
            let runs = diff(&base, &node).unwrap();
            assert_eq!(patch(base.clone(), &runs).unwrap(), node, "{changed:?}");
        }
        // another length, or most bytes changed: a checkpoint
        assert_eq!(diff(&base, &base[1..]), None);
        let other: Vec<u8> = base.iter().map(|b| !b).collect();
        assert_eq!(diff(&base, &other), None);
        assert_eq!(patch(vec![0; 4], &[0, 3, 0, 2, 1, 1]), None, "past the end");
    }

    use super::*;
    use xone_db::mdbx::Env;
    use xone_state::Flush;

    fn open(name: &str) -> (tempfile::TempDir, Env) {
        let d = tempfile::tempdir().unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&d.path().join(name), &names).unwrap();
        (d, env)
    }

    fn hash(n: u64) -> B256 {
        B256::with_last_byte(u8::try_from(n % 251).unwrap())
    }

    /// Records block `n` writing `paths`, each with a node that changes a little every block.
    fn record_block(env: &Env, n: u64, paths: &[Vec<u8>]) {
        let tx = env.write().unwrap();
        let f = Flush {
            put: paths
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let mut node = vec![0xc0 | u8::try_from(i).unwrap()];
                    node.extend((0..40u8).map(|b| b.wrapping_mul(3)));
                    node[usize::try_from(n % 40).unwrap() + 1] = u8::try_from(n % 256).unwrap();
                    (p.clone(), node)
                })
                .collect(),
            del: vec![],
            del_prefix: vec![],
        };
        let parent = if n == 0 { B256::ZERO } else { hash(n - 1) };
        record(
            &tx,
            n,
            hash(n),
            parent,
            &f,
            Intervals {
                shallow: 3,
                deep: 5,
            },
        )
        .unwrap();
        tx.commit().unwrap();
    }

    fn stored(env: &Env) -> Option<Stats> {
        load_stats(&env.read().unwrap()).unwrap()
    }

    fn scanned(env: &Env) -> Stats {
        scan_stats(&env.read().unwrap()).unwrap()
    }

    fn check(env: &Env) -> Stats {
        let s = stats(&env.read().unwrap()).unwrap();
        assert_eq!(s, scanned(env), "counters match the scan");
        s
    }

    #[test]
    fn stats_counters_match_the_scan_across_records_unwinds_and_clear() {
        let (_d, env) = open("counters");
        let paths: Vec<Vec<u8>> = (0..6u8)
            .map(|i| {
                [
                    &[if i < 2 { 0u8 } else { 1u8 }][..],
                    &[i; 32],
                    &[i, i + 1, 3, 4],
                ]
                .concat()
            })
            .collect();
        assert_eq!(stored(&env), None);
        for n in 1..=40 {
            record_block(&env, n, &paths);
            let s = check(&env);
            assert_eq!(stored(&env), Some(s), "block {n}: counters are stored");
        }
        let full = check(&env);
        assert!(full.checkpoints > 0 && full.diffs > 0, "{full:?}");

        // unwind to 25, then below the start
        let tx = env.write().unwrap();
        truncate(&tx, (40, hash(40)), 25, hash(25)).unwrap();
        tx.commit().unwrap();
        let after = check(&env);
        assert!(after.bytes < full.bytes);
        assert_eq!(stored(&env), Some(after));

        // an unwind whose head is not the tip changes nothing
        let tx = env.write().unwrap();
        truncate(&tx, (39, hash(39)), 10, hash(10)).unwrap();
        tx.commit().unwrap();
        assert_eq!(check(&env), after);

        let tx = env.write().unwrap();
        clear(&tx).unwrap();
        tx.commit().unwrap();
        assert_eq!(stored(&env), None);
        assert_eq!(check(&env), Stats::default());
    }

    #[test]
    fn a_datadir_without_counters_scans_until_its_next_write_adds_them() {
        let (_d, env) = open("older");
        let paths: Vec<Vec<u8>> = (0..4u8)
            .map(|i| [&[0u8][..], &[i; 32], &[i, 1, 2]].concat())
            .collect();
        for n in 1..=12 {
            record_block(&env, n, &paths);
        }
        // as a datadir written before the counters: rows, but no counter row
        let tx = env.write().unwrap();
        tx.del(T::Meta, STATS_KEY).unwrap();
        tx.commit().unwrap();
        assert_eq!(stored(&env), None);
        let before = check(&env);
        assert!(before.bytes > 0);

        // the next record takes the counters from one scan and keeps them
        record_block(&env, 13, &paths);
        let s = check(&env);
        assert_eq!(stored(&env), Some(s));
        assert!(s.bytes > before.bytes);

        // so does the next unwind
        let tx = env.write().unwrap();
        tx.del(T::Meta, STATS_KEY).unwrap();
        tx.commit().unwrap();
        let tx = env.write().unwrap();
        truncate(&tx, (13, hash(13)), 8, hash(8)).unwrap();
        tx.commit().unwrap();
        let s = check(&env);
        assert_eq!(stored(&env), Some(s));
    }
}
