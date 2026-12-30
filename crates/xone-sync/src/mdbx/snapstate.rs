//! [`SnapState`]: the snap/1 download kept in the store's own state tables (`--state.disk`).
//!
//! The rows the client proves go straight into `HashedAccounts`, `HashedStorages` and `Bytecodes` of
//! `chain.mdbx`, and the cursors into `SnapProgress`, each write in one transaction with the cursor it
//! belongs to. A run that dies resumes from them: a stored range is not asked for again, and the
//! pivot of the next run goes through `set_root`, as a pivot that moved does. Nothing holds the
//! state in memory except the accounts for one heal walk (they are hashed into a trie there) and the
//! slots of one account whose storage trie is healed.
//!
//! The install is then not a copy: [`crate::store::Install::rows_in_tables`] says the rows are
//! where they belong, and `install_snapshot` checks the root by streaming them and writes the
//! headers, the manifest and the trie rows.
//!
//! The accounts keep the storage root the proof gave them (the flat state never reads it; the trie
//! rebuild computes the real one from the slots).

use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    sync::{mpsc, Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use super::{
    acctpre::AccountPrebuild,
    codec::enc_slot_value,
    coderec,
    prebuild::{self, Prebuild},
    shardruns, trierows,
};
use alloy_primitives::b256;
use alloy_primitives::{keccak256, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rlp::Decodable;
use xone_db::mdbx::{prefix_end, Env, MdbxError, Rd, Wr, T};
use xone_snap::client::{
    dec_account_ranges, dec_heal_front, enc_account_ranges, enc_heal_front, Backend, HealNibbles,
    LeafSet, Progress, SlotSet, StorageBatch, StoreError,
};
use xone_state::{
    trie::{state_root_sorted, storage_root_sorted},
    Account,
};

/// The root of an empty trie.
const EMPTY_ROOT_HASH: B256 =
    b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

type R<V> = Result<V, StoreError>;

const PROGRESS_KEY: &[u8] = b"p";
const PAGE: usize = 20_000;
/// Accounts read at a time when looking for the next storage batch.
const STORAGE_SCAN_PAGE: usize = 2_048;

fn db(e: MdbxError) -> StoreError {
    StoreError(e.to_string())
}

fn skey(ha: &B256) -> Vec<u8> {
    [&[1u8][..], ha.as_slice()].concat()
}

fn hnode(h: &B256) -> Vec<u8> {
    [&[2u8][..], h.as_slice()].concat()
}

const HEAL_FRONT: &[u8] = &[3];
/// `SnapProgress` key prefix of the answer count of a large account.
const LARGE: u8 = 9;

fn large_key(ha: &B256) -> Vec<u8> {
    [&[LARGE][..], ha.as_slice()].concat()
}

/// Answers of one account from which its storage trie is built in parts: fewer go in one piece.
const LARGE_ANSWERS: u32 = 4;
/// Slots in a full storage answer of 2 MiB (about 52 bytes a slot on the wire).
const ANSWER_SLOTS: u64 = 40_000;

/// The leading nibbles a storage trie of `answers` answers is built in parts by (parts of about
/// 8,000 slots); 0 for one built whole.
fn parts_depth(answers: u32) -> usize {
    if answers < LARGE_ANSWERS {
        return 0;
    }
    match u64::from(answers) * ANSWER_SLOTS / 8_000 {
        0..=16 => 1,
        17..=256 => 2,
        _ => 3,
    }
}
/// The leading nibbles a large account's storage trie is built in parts by while it downloads (256
/// parts: about 100,000 slots each for the largest mainnet contract).
const STREAM_DEPTH: usize = 2;

/// The parts of 16^`depth` that lie wholly below the slot key `next`.
fn part_of(next: &B256, depth: usize) -> usize {
    (0..depth).fold(0usize, |acc, i| {
        let b = next[i / 2];
        let nib = if i % 2 == 0 { b >> 4 } else { b & 0x0f };
        (acc << 4) | usize::from(nib)
    })
}
const ACCOUNT_RANGES: &[u8] = &[4];

/// An account whose storage root changed under the bounded heal: its storage is healed at the end.
fn dkey(ha: &B256) -> Vec<u8> {
    [&[5u8][..], ha.as_slice()].concat()
}

/// A cached root of the held leaves under a path: `6`, then `0` (accounts) or `1` and the
/// account (its storage), then one byte per nibble. A path's descendants share its key as a prefix.
fn rkey(acct: Option<B256>, under: &HealNibbles) -> Vec<u8> {
    let mut k = match acct {
        None => vec![6, 0],
        Some(a) => [&[6u8, 1][..], a.as_slice()].concat(),
    };
    k.extend(under.iter());
    k
}

/// Paths up to this many nibbles keep their root. ponytail: deeper subtrees hold a few leaves
/// (16^6 paths over 56M accounts) and re-hash cheaply; raise it for a much larger state.
const CACHED_DEPTH: usize = 6;

/// The cached roots of `under` and every path above and below it go (their leaves change).
fn forget_roots(tx: &Wr, acct: Option<B256>, under: &HealNibbles) -> Result<(), MdbxError> {
    let k = rkey(acct, under);
    for i in k.len() - under.len()..k.len() {
        tx.del(T::SnapProgress, &k[..i])?;
    }
    tx.del_range(T::SnapProgress, &k, prefix_end(&k).as_deref())
}

/// A check hashes the leaves under a path once and keeps the hashes of the branch nodes this many
/// nibbles below it, for the checks of the next rounds: a heal at a moved pivot checked
/// 1.2 M paths, the children of each fetched node, by hashing the same leaves again level by level.
const BELOW_LEVELS: usize = 4;
/// At most this many kept branch hashes (about 100 bytes each); past it a check keeps none.
const BELOW_MAX: usize = 1 << 20;

/// The kept branch hashes ([`BELOW_LEVELS`]) of `under`, and of every path above and below it, go.
fn forget_below(below: &mut BTreeMap<Vec<u8>, B256>, acct: Option<B256>, under: &HealNibbles) {
    let k = rkey(acct, under);
    for i in k.len() - under.len()..k.len() {
        below.remove(&k[..i]);
    }
    let gone: Vec<Vec<u8>> = below
        .range(k.clone()..)
        .take_while(|(x, _)| x.starts_with(&k))
        .map(|(x, _)| x.clone())
        .collect();
    for x in gone {
        below.remove(&x);
    }
}

/// Maximum nibble depth kept in the in-memory subtree hash index (depths 1..=4 for accounts,
/// 0..=4 for storage tries).
const SUBTREE_INDEX_MAX_DEPTH: usize = 4;
/// Upper bound on entries kept in the in-memory subtree hash index.
const SUBTREE_INDEX_MAX_ENTRIES: usize = 1 << 19;

fn rkey_depth(key: &[u8]) -> Option<usize> {
    if key.len() >= 2 && key[0] == 6 && key[1] == 0 {
        Some(key.len() - 2)
    } else if key.len() >= 34 && key[0] == 6 && key[1] == 1 {
        Some(key.len() - 34)
    } else {
        None
    }
}

/// In-memory index of verified upper-level subtree hashes over the MDBX flat state tables.
///
/// Entries are keyed by [`rkey`] so mutating any leaf or prefix invalidates the path, every
/// ancestor prefix, and every descendant prefix cleanly.
#[derive(Default)]
struct SubtreeHashIndex {
    entries: BTreeMap<Vec<u8>, B256>,
}

impl SubtreeHashIndex {
    fn get(&self, acct: Option<B256>, under: &HealNibbles) -> Option<B256> {
        if under.len() > SUBTREE_INDEX_MAX_DEPTH {
            return None;
        }
        self.entries.get(&rkey(acct, under)).copied()
    }

    fn insert(&mut self, acct: Option<B256>, under: &HealNibbles, hash: B256) {
        if under.len() <= SUBTREE_INDEX_MAX_DEPTH {
            self.insert_rkey(rkey(acct, under), hash);
        }
    }

    fn insert_rkey(&mut self, key: Vec<u8>, hash: B256) {
        if rkey_depth(&key).is_some_and(|d| d <= SUBTREE_INDEX_MAX_DEPTH)
            && (self.entries.contains_key(&key) || self.entries.len() < SUBTREE_INDEX_MAX_ENTRIES)
        {
            self.entries.insert(key, hash);
        }
    }

    fn invalidate(&mut self, acct: Option<B256>, under: &HealNibbles) {
        forget_below(&mut self.entries, acct, under);
    }

    fn invalidate_account_key(&mut self, ha: &B256) {
        let full = HealNibbles::unpack(ha);
        for d in 0..=SUBTREE_INDEX_MAX_DEPTH {
            let p = full.slice(..d);
            self.entries.remove(&rkey(None, &p));
        }
    }

    fn invalidate_account_range(&mut self, origin: B256, limit: B256) {
        if origin == B256::ZERO && limit == B256::repeat_byte(0xff) {
            self.invalidate(None, &HealNibbles::default());
            return;
        }
        let prefix = vec![6u8, 0];
        let gone: Vec<Vec<u8>> = self
            .entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(k, _)| {
                let nibs = HealNibbles::from_nibbles_unchecked(&k[2..]);
                let (lo, hi) = xone_snap::mpt::key_range(&nibs);
                lo <= limit && hi >= origin
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            self.entries.remove(&k);
        }
    }

    fn has_any_child(&self, acct: Option<B256>, under: &HealNibbles) -> bool {
        if under.len() >= SUBTREE_INDEX_MAX_DEPTH {
            return false;
        }
        let mut child = rkey(acct, under);
        child.push(0);
        for nib in 0..16u8 {
            if let Some(last) = child.last_mut() {
                *last = nib;
            }
            if self.entries.contains_key(&child) {
                return true;
            }
        }
        false
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Computes exact depth 1..=[`SUBTREE_INDEX_MAX_DEPTH`] account subtree hashes for every prefix
/// wholly contained inside `[origin, effective_hi]` directly from the proven in-memory `accounts`
/// slice (zero MDBX reads).
fn index_account_range(
    accounts: &[(B256, Account)],
    origin: B256,
    limit: B256,
    next: Option<B256>,
    others_done: bool,
) -> Vec<(Vec<u8>, B256)> {
    let effective_hi = match next {
        Some(n) if n == B256::ZERO => return Vec::new(),
        Some(n) => B256::from((U256::from_be_bytes(n.0) - U256::from(1u8)).to_be_bytes::<32>()),
        None if others_done => B256::repeat_byte(0xff),
        None => limit,
    };
    if origin > effective_hi {
        return Vec::new();
    }
    fn visit(
        accounts: &[(B256, Account)],
        origin: B256,
        effective_hi: B256,
        prefix: HealNibbles,
        out: &mut Vec<(Vec<u8>, B256)>,
    ) {
        let (lo, hi) = xone_snap::mpt::key_range(&prefix);
        if hi < origin || lo > effective_hi {
            return;
        }
        let d = prefix.len();
        if lo >= origin && hi <= effective_hi {
            let start = accounts.partition_point(|(h, _)| *h < lo);
            let end = accounts.partition_point(|(h, _)| *h <= hi);
            let sub = &accounts[start..end];
            if sub.is_empty() {
                out.push((rkey(None, &prefix), EMPTY_ROOT_HASH));
                return;
            }
            let kept = xone_snap::mpt::suffix_root_kept(
                d,
                SUBTREE_INDEX_MAX_DEPTH - d,
                sub.iter().map(|(h, a)| (*h, a.rlp())),
            );
            out.push((rkey(None, &prefix), kept.root));
            for (rel, h) in kept.below {
                let full = prefix.join(&rel);
                if full.len() <= SUBTREE_INDEX_MAX_DEPTH {
                    out.push((rkey(None, &full), h));
                }
            }
            return;
        }
        if d < SUBTREE_INDEX_MAX_DEPTH {
            for nib in 0..16u8 {
                let mut child = prefix;
                child.push(nib);
                visit(accounts, origin, effective_hi, child, out);
            }
        }
    }
    let mut out = Vec::new();
    for nib in 0..16u8 {
        let mut p = HealNibbles::default();
        p.push(nib);
        visit(accounts, origin, effective_hi, p, &mut out);
    }
    out
}

/// Deletes persisted account subtree roots in `T::SnapProgress` whose key range overlaps
/// `[origin, limit]`.
fn forget_account_range_tx(tx: &Wr, origin: B256, limit: B256) -> Result<(), MdbxError> {
    if origin == B256::ZERO && limit == B256::repeat_byte(0xff) {
        return forget_roots(tx, None, &HealNibbles::default());
    }
    let prefix = [6u8, 0];
    let end = prefix_end(&prefix);
    let gone: Vec<Vec<u8>> = tx
        .range(T::SnapProgress, &prefix, end.as_deref())?
        .into_iter()
        .filter(|(k, _)| {
            let nibs = HealNibbles::from_nibbles_unchecked(&k[2..]);
            let (lo, hi) = xone_snap::mpt::key_range(&nibs);
            lo <= limit && hi >= origin
        })
        .map(|(k, _)| k)
        .collect();
    for k in gone {
        tx.del(T::SnapProgress, &k)?;
    }
    Ok(())
}

/// The table and the key range of the leaves under the nibble path `under` (of `acct`'s storage).
fn leaf_bounds(acct: Option<B256>, under: &HealNibbles) -> (T, Vec<u8>, Option<Vec<u8>>) {
    let (lo, hi) = xone_snap::mpt::key_range(under);
    let pre: &[u8] = acct.as_ref().map_or(&[], |a| a.as_slice());
    let t = if acct.is_some() {
        T::HashedStorages
    } else {
        T::HashedAccounts
    };
    (
        t,
        [pre, lo.as_slice()].concat(),
        prefix_end(&[pre, hi.as_slice()].concat()),
    )
}

/// A row of the account or the storage table as (32-byte trie key, trie leaf value).
/// A root a heal check computed, its cache key when it is to be kept, and the branch hashes below
/// it ([`BELOW_LEVELS`]) by their cache key.
type Checked = (B256, Option<Vec<u8>>, Vec<(Vec<u8>, B256)>);

/// What one heal check cost (heal profile): a storage trie or the account trie, the depth of the
/// path, the rows it hashed, its time, and whether a kept root answered it.
#[derive(Clone, Copy)]
struct Probe {
    storage: bool,
    depth: usize,
    rows: u64,
    took: std::time::Duration,
    cached: bool,
    /// Read past [`SPLIT_ROWS`] and checked as its children (counted with them).
    split: bool,
}

/// The heal checks of a pass by the kind of subtree they hashed, written to the log with the
/// heal pass line (where the time of the final heal goes).
#[derive(Default)]
struct HealProf {
    calls: u64,
    parallel: u64,
    paths: u64,
    wall: std::time::Duration,
    copy: std::time::Duration,
    cached: (u64, std::time::Duration),
    /// Checks read past [`SPLIT_ROWS`] and checked as their children, and their time.
    split: (u64, std::time::Duration),
    /// (storage, depth, rows class) -> (checks, rows, summed thread time)
    kinds: BTreeMap<(bool, usize, u8), (u64, u64, std::time::Duration)>,
}

impl HealProf {
    fn add(&mut self, p: Probe) {
        if p.split {
            self.split.0 += 1;
            self.split.1 += p.took;
            return;
        }
        if p.cached {
            self.cached.0 += 1;
            self.cached.1 += p.took;
            return;
        }
        let class = match p.rows {
            0 => 0,
            1 => 1,
            2..=16 => 2,
            17..=256 => 3,
            257..=4096 => 4,
            _ => 5,
        };
        let e = self
            .kinds
            .entry((p.storage, p.depth.min(9), class))
            .or_default();
        e.0 += 1;
        e.1 += p.rows;
        e.2 += p.took;
    }

    fn note(&self) -> String {
        const CLASS: [&str; 6] = ["0", "1", "2-16", "17-256", "257-4096", ">4096"];
        let thread: std::time::Duration = self.kinds.values().map(|k| k.2).sum();
        let mut s = format!(
            "heal check profile: {} calls ({} on threads), {} paths, {} ms in the calls, {} ms copying roots, {} ms summed check time, {} kept roots ({} ms), {} split into children ({} ms)",
            self.calls,
            self.parallel,
            self.paths,
            self.wall.as_millis(),
            self.copy.as_millis(),
            thread.as_millis(),
            self.cached.0,
            self.cached.1.as_millis(),
            self.split.0,
            self.split.1.as_millis()
        );
        let mut ks: Vec<_> = self.kinds.iter().collect();
        ks.sort_by_key(|k| std::cmp::Reverse(k.1 .2));
        for ((st, d, c), (n, rows, t)) in ks.into_iter().take(24) {
            s.push_str(&format!(
                "; {} d{}{} rows {}: {n} checks, {rows} rows, {} ms",
                if *st { "storage" } else { "account" },
                d,
                if *d == 9 { "+" } else { "" },
                CLASS[usize::from(*c)],
                t.as_millis()
            ));
        }
        s
    }
}

/// A heal check that reads more rows than this under a path above [`SPLIT_DEPTH`] hashes the path
/// as its 16 children instead: the children on several threads, each child's root kept,
/// and the path's root joined from the children's hashes. A big storage trie at depth 0 was one
/// thread's work (the final heal of mainnet: 20 checks, 8.3 M rows, 23.5 s), and the next check of
/// it, after a few of its slots changed, hashed it whole again.
const SPLIT_ROWS: usize = 4_096;
/// Paths shorter than this split ([`SPLIT_ROWS`]): 256 parts of a trie at most.
const SPLIT_DEPTH: usize = 2;
// Invariant 42: `join_children` only sees jobs shorter than SPLIT_DEPTH, and its child-hash
// argument needs a depth below 8.
const _: () = assert!(SPLIT_DEPTH < 8);
/// A thread's read transaction for its run of small checks is renewed after this long (a heal check
/// does not hold old pages from the writer for long).
const CHECK_TXN: Duration = Duration::from_millis(100);

/// One path to check: whose trie, the path, and how many nibbles below it to keep hashes for.
#[derive(Clone, Copy)]
struct Check {
    acct: Option<B256>,
    under: HealNibbles,
    levels: usize,
}

/// What a check of one [`Check`] gave.
enum Outcome {
    /// The root, its cache key, the kept hashes below; `true` when the node is inline (shorter than
    /// 32 bytes: its hash is not what a parent branch holds, so it does not join).
    Done(Checked, bool),
    /// More than [`SPLIT_ROWS`] rows: checked as its 16 children.
    Split,
}

/// Exact subtree hash of `(ha, under)` from prebuilt `TrieNodes`, when `ha` is at its current
/// prebuild generation. Checks the direct node row first; under schema 10+ (leafless / small-subtree
/// omission), falls back to the parent branch row so omitted small or empty children also resolve
/// in O(1) without scanning `HashedStorages`.
fn prebuilt_trie_hash(rd: &Rd<'_>, ha: &B256, under: &HealNibbles) -> R<Option<B256>> {
    let pfx = prebuild::prefix(ha);
    let key = xone_state::pathpack::pack_key(&pfx, under);
    if let Some(h) = rd
        .get_with(T::TrieNodes, &key, |v| keccak256(v))
        .map_err(db)?
    {
        return Ok(Some(h));
    }
    if under.is_empty() {
        return Ok(None);
    }
    let parent_path = under.slice(..under.len() - 1);
    let parent_key = xone_state::pathpack::pack_key(&pfx, &parent_path);
    let child_nib = under.get_unchecked(under.len() - 1);
    let from_parent = rd
        .get_with(T::TrieNodes, &parent_key, |v| {
            let mut slice = v;
            match alloy_trie::nodes::TrieNode::decode(&mut slice).ok()? {
                alloy_trie::nodes::TrieNode::Branch(branch) => {
                    if !branch.state_mask.is_bit_set(child_nib) {
                        Some(EMPTY_ROOT_HASH)
                    } else {
                        let idx = usize::try_from(
                            (branch.state_mask.get() & ((1u16 << child_nib) - 1)).count_ones(),
                        )
                        .ok()?;
                        branch.stack.get(idx).and_then(|n| n.as_hash())
                    }
                }
                _ => None,
            }
        })
        .map_err(db)?
        .flatten();
    Ok(from_parent)
}

/// Promotes depth `0..=3` hashes of a prebuilt storage trie into `idx` using at most
/// `1 + 16 + 256` point lookups in `T::TrieNodes`, before `touch(ha)` deletes `ha`'s prebuilt
/// trie rows on its first heal mutation. Subsequent invalidation removes only the mutated paths.
fn promote_prebuilt_upper_hashes(rd: &Rd<'_>, ha: &B256, idx: &mut SubtreeHashIndex) -> R<()> {
    let pfx = prebuild::prefix(ha);
    let mut frontier = vec![HealNibbles::default()];
    for depth in 0..=2usize {
        let mut next = Vec::new();
        for path in frontier {
            let key = xone_state::pathpack::pack_key(&pfx, &path);
            let decoded = rd
                .get_with(T::TrieNodes, &key, |v| {
                    let h = keccak256(v);
                    let mut slice = v;
                    let children = match alloy_trie::nodes::TrieNode::decode(&mut slice).ok() {
                        Some(alloy_trie::nodes::TrieNode::Branch(branch)) => {
                            let mut kids = Vec::with_capacity(16);
                            let mut pos = 0usize;
                            for nib in 0..16u8 {
                                if branch.state_mask.is_bit_set(nib) {
                                    let child_h = branch.stack.get(pos).and_then(|n| n.as_hash());
                                    pos += 1;
                                    kids.push((nib, child_h));
                                } else {
                                    kids.push((nib, Some(EMPTY_ROOT_HASH)));
                                }
                            }
                            Some(kids)
                        }
                        _ => None,
                    };
                    (h, children)
                })
                .map_err(db)?;
            let Some((h, children)) = decoded else {
                continue;
            };
            idx.insert(Some(*ha), &path, h);
            if let Some(kids) = children {
                for (nib, child_h) in kids {
                    let mut child_path = path;
                    child_path.push(nib);
                    if let Some(ch) = child_h {
                        idx.insert(Some(*ha), &child_path, ch);
                        if depth < 2 && ch != EMPTY_ROOT_HASH {
                            next.push(child_path);
                        }
                    }
                }
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    Ok(())
}

/// [`Backend::leaf_root`] against `env` (through `rd` when given: the read transaction of a run of
/// checks) and the roots `pending` not yet written, for a thread of [`Backend::leaf_roots`].
fn leaf_root_in(
    env: &Env,
    rd: Option<&Rd<'_>>,
    pending: &HashMap<Vec<u8>, B256>,
    job: Check,
    split: bool,
) -> R<(Outcome, Probe)> {
    let Check {
        acct,
        under,
        levels,
    } = job;
    let t0 = std::time::Instant::now();
    let mut probe = Probe {
        storage: acct.is_some(),
        depth: under.len(),
        rows: 0,
        took: std::time::Duration::ZERO,
        cached: true,
        split: false,
    };
    let own;
    let rd = match rd {
        Some(r) => r,
        None => {
            own = env.read().map_err(db)?;
            &own
        }
    };
    let key = (under.len() <= CACHED_DEPTH).then(|| rkey(acct, &under));
    if let Some(k) = &key {
        if let Some(r) = pending.get(k) {
            probe.took = t0.elapsed();
            return Ok((Outcome::Done((*r, None, Vec::new()), false), probe));
        }
        if let Some(r) = rd
            .get_with(T::SnapProgress, k, |v| B256::try_from(v).ok())
            .map_err(db)?
            .flatten()
        {
            probe.took = t0.elapsed();
            return Ok((Outcome::Done((r, None, Vec::new()), false), probe));
        }
    }
    probe.cached = false;
    let (t, from, end) = leaf_bounds(acct, &under);
    let first = rd
        .range_limit(t, &from, end.as_deref(), SPLIT_ROWS + 1)
        .map_err(db)?;
    let more = first.len() > SPLIT_ROWS;
    if more && split && under.len() < SPLIT_DEPTH {
        probe.split = true;
        probe.took = t0.elapsed();
        return Ok((Outcome::Split, probe));
    }
    let failed = Rc::new(Cell::new(false));
    let rest = match (more, first.last()) {
        (true, Some((k, _))) => Some(Scan::new(
            env,
            t,
            [k.as_slice(), &[0]].concat(),
            end.clone(),
            failed.clone(),
        )),
        _ => None,
    };
    let rows = Cell::new(0u64);
    let kept = xone_snap::mpt::suffix_root_kept(
        under.len(),
        levels,
        first
            .into_iter()
            .chain(rest.into_iter().flatten())
            .filter_map(|(k, v)| {
                rows.set(rows.get() + 1);
                leaf_of(&k, &v)
            }),
    );
    if failed.get() {
        return Err(StoreError("a read of the state tables failed".into()));
    }
    let below = kept
        .below
        .into_iter()
        .map(|(p, h)| (rkey(acct, &under.join(&p)), h))
        .collect();
    let inline = kept.node.as_ref().is_some_and(|n| !n.is_hash());
    probe.rows = rows.get();
    probe.took = t0.elapsed();
    Ok((Outcome::Done((kept.root, key, below), inline), probe))
}

/// The checks of `jobs` in order, through one read transaction renewed every [`CHECK_TXN`]: a run of
/// small checks costs a seek each, not a transaction each (48 k one-row checks of the mainnet
/// final heal took 240 µs apiece).
fn run_jobs(
    env: &Env,
    pending: &HashMap<Vec<u8>, B256>,
    jobs: &[Check],
) -> R<Vec<(Outcome, Probe)>> {
    let mut out = Vec::with_capacity(jobs.len());
    let mut rd = env.read().map_err(db)?;
    let mut since = Instant::now();
    for j in jobs {
        if since.elapsed() >= CHECK_TXN {
            rd = env.read().map_err(db)?;
            since = Instant::now();
        }
        out.push(leaf_root_in(env, Some(&rd), pending, *j, true)?);
    }
    Ok(out)
}

/// The root of `job`'s path from its 16 children's checks, the children's roots kept below
/// it when `job` keeps any. `None` when fewer than two children hold leaves (the node at the path is
/// not a branch) or a child is inline: the path is then hashed whole.
///
/// The parent holds each child by its hash: a node at most 8 nibbles deep under 64-nibble keys is
/// 32 bytes or more (a lone leaf there has a key of 56 nibbles or more), so the hash a child's check
/// gives, kept or computed, is what the branch holds. [`SPLIT_DEPTH`] keeps the children far above
/// that depth.
fn join_children(job: &Check, kids: &[(Check, Checked, bool)]) -> Option<Checked> {
    use alloy_trie::{nodes::BranchNodeRef, nodes::RlpNode, TrieMask};
    debug_assert!(job.under.len() < 8);
    let (mut stack, mut mask, mut below) = (Vec::new(), TrieMask::default(), Vec::new());
    for (i, (kid, (root, _, under), inline)) in kids.iter().enumerate() {
        if *root == EMPTY_ROOT_HASH {
            continue;
        }
        if *inline {
            return None;
        }
        stack.push(RlpNode::word_rlp(root));
        mask.set_bit(u8::try_from(i).ok()?);
        below.extend(under.iter().cloned());
        if job.levels > 0 {
            below.push((rkey(kid.acct, &kid.under), *root));
        }
    }
    if stack.len() < 2 {
        return None;
    }
    let mut buf = Vec::new();
    BranchNodeRef::new(&stack, mask).rlp(&mut buf);
    let key = (job.under.len() <= CACHED_DEPTH).then(|| rkey(job.acct, &job.under));
    Some((keccak256(&buf), key, below))
}

fn leaf_of(k: &[u8], v: &[u8]) -> Option<(B256, Vec<u8>)> {
    let key = B256::try_from(k.get(k.len().checked_sub(32)?..)?).ok()?;
    if k.len() == 32 {
        Some((key, v.to_vec()))
    } else {
        (v.len() <= 32).then(|| (key, alloy_rlp::encode(U256::from_be_slice(v))))
    }
}

fn enc_progress(p: &Progress) -> Vec<u8> {
    let mut v = p.root.to_vec();
    let flags = u8::from(p.next_account.is_some())
        | u8::from(p.verified.is_some()) << 1
        | u8::from(p.stale) << 2;
    v.push(flags);
    if let Some(n) = p.next_account {
        v.extend_from_slice(n.as_slice());
    }
    if let Some(n) = p.verified {
        v.extend_from_slice(n.as_slice());
    }
    v
}

fn dec_progress(b: &[u8]) -> Option<Progress> {
    let root = B256::try_from(b.get(..32)?).ok()?;
    let flags = *b.get(32)?;
    let mut at = 33;
    let mut take = |present: bool| -> Option<Option<B256>> {
        if !present {
            return Some(None);
        }
        let h = B256::try_from(b.get(at..at + 32)?).ok()?;
        at += 32;
        Some(Some(h))
    };
    let next_account = take(flags & 1 != 0)?;
    let verified = take(flags & 2 != 0)?;
    Some(Progress {
        root,
        next_account,
        storage_next: BTreeMap::new(),
        verified,
        stale: flags & 4 != 0,
        account_ranges: Vec::new(),
    })
}

fn dec_account(v: &[u8]) -> R<Account> {
    Account::decode(&mut &v[..]).map_err(|e| StoreError(format!("account row: {e}")))
}

enum ScanSrc<'a, 'tx> {
    Env(&'a Env),
    Rd(&'a Rd<'tx>),
}

/// Rows of `t` from `from` below `to`, paged from either a fresh read transaction per page or a
/// single borrowed read transaction. A failed read ends the scan and sets `failed`.
struct Scan<'a, 'tx> {
    src: ScanSrc<'a, 'tx>,
    t: T,
    next: Option<Vec<u8>>,
    end: Option<Vec<u8>>,
    page: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    /// Rows per page.
    size: usize,
    failed: Rc<Cell<bool>>,
}

impl<'a> Scan<'a, 'a> {
    fn new(
        env: &'a Env,
        t: T,
        from: Vec<u8>,
        end: Option<Vec<u8>>,
        failed: Rc<Cell<bool>>,
    ) -> Self {
        Self {
            src: ScanSrc::Env(env),
            t,
            next: Some(from),
            end,
            page: Default::default(),
            size: PAGE,
            failed,
        }
    }
}

impl<'a, 'tx> Scan<'a, 'tx> {
    fn new_in(
        rd: &'a Rd<'tx>,
        t: T,
        from: Vec<u8>,
        end: Option<Vec<u8>>,
        failed: Rc<Cell<bool>>,
    ) -> Self {
        Self {
            src: ScanSrc::Rd(rd),
            t,
            next: Some(from),
            end,
            page: Default::default(),
            size: PAGE,
            failed,
        }
    }

    /// Reads `size` rows at a time: a scan that stops after a few hundred rows (the next storage
    /// batch) does not read 20,000.
    fn paged(mut self, size: usize) -> Self {
        self.size = size;
        self
    }
}

impl Iterator for Scan<'_, '_> {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.page.is_empty() {
            let from = self.next.take()?;
            let rows = match match self.src {
                ScanSrc::Env(env) => env
                    .read()
                    .and_then(|rd| rd.range_limit(self.t, &from, self.end.as_deref(), self.size)),
                ScanSrc::Rd(rd) => rd.range_limit(self.t, &from, self.end.as_deref(), self.size),
            } {
                Ok(r) => r,
                Err(_) => {
                    self.failed.set(true);
                    return None;
                }
            };
            if rows.len() == self.size {
                self.next = rows.last().map(|(k, _)| [k.as_slice(), &[0]].concat());
            }
            self.page = rows.into();
        }
        self.page.pop_front()
    }
}

pub struct SnapState {
    env: Arc<Env>,
    progress: Progress,
    /// Accounts whose storage is partly downloaded, with the origin to go on from.
    partial: BTreeMap<B256, B256>,
    /// Accounts below it all have their storage started or done (a scan for the next batch starts here).
    cursor: B256,
    /// Roots computed by `leaf_root` and not yet written; the next write transaction writes them
    /// first, so a change it makes forgets them like the written ones.
    pending: std::sync::Mutex<HashMap<Vec<u8>, B256>>,
    /// Branch hashes a heal check computed below the path it checked ([`BELOW_LEVELS`]), by their
    /// cache key, taken by the check of that path. A heal write forgets those of the paths it
    /// changes; any other write, and the start of a heal pass, forgets all.
    below: std::sync::Mutex<BTreeMap<Vec<u8>, B256>>,
    /// In-memory index of verified depth 0..=4 subtree hashes that persists across heal passes
    /// and pivot moves until invalidated by a leaf mutation.
    subtree_index: Arc<Mutex<SubtreeHashIndex>>,
    /// (account, storage root) pairs whose storage bulk `GetStorageRanges` already downloaded.
    bulk_done: std::sync::Mutex<HashSet<(B256, B256)>>,
    /// Checks of this heal pass: taken from `below`, taken from `subtree_index`, hashed from
    /// leaves, and flat rows scanned from MDBX.
    below_hits: std::sync::atomic::AtomicU64,
    index_hits: std::sync::atomic::AtomicU64,
    hashed: std::sync::atomic::AtomicU64,
    rows_scanned: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    peak_account_scan_rows: std::sync::atomic::AtomicUsize,
    prof: std::sync::Mutex<HealProf>,
    /// The root of the state rows as they are now, once [`Backend::finish_root`] or
    /// [`Backend::root`] has computed it; any write to the rows forgets it (the root is
    /// computed once, not once per caller).
    built: std::sync::Mutex<Option<B256>>,
    /// The thread that commits the slots of the storage phase (see [`Writer`]); started by the
    /// first slots of that phase.
    writer: Option<Writer>,
    /// In the storage phase: [`Backend::put_slots`] hands the slots to the writer and returns.
    behind: bool,
    /// Answers each part-way account took so far ([`large_key`]): the verify step builds the
    /// storage trie of a large one in parts on several threads.
    answers: HashMap<B256, u32>,
    /// The builders of the storage tries while the slots download, when a file for them
    /// was given ([`SnapState::open_with_prebuild`]).
    pre: Option<Arc<Prebuild>>,
    /// The account trie built on one thread while storage downloads, on the same path.
    acct: Option<Arc<AccountPrebuild>>,
    /// Accounts whose built storage-trie rows the next write transaction deletes (see [`Self::touch`]).
    forget: Mutex<Vec<B256>>,
    /// Large accounts whose storage trie is built in parts while they download, with their
    /// generation: their next answers append above the cursor and keep it.
    streams: Mutex<HashMap<B256, u64>>,
    /// Highest slot boundary seen per account during storage ingestion, to detect out-of-order
    /// parallel chunks for the same split account.
    stream_cursor: Mutex<HashMap<B256, B256>>,
    /// Accounts that received storage chunks out of slot order and therefore must not use
    /// incremental streaming prebuild.
    unordered_accounts: Mutex<HashSet<B256>>,
    /// The phase the download is in and when it started (every phase line gives its time).
    phase_at: Option<(String, Instant)>,
    /// Logical slots in `HashedStorages`, kept across pivot moves. `None` means the next
    /// count scans the table. The packed layout stores many slots in one row, so a scan
    /// walks every bucket; doing that twice on every pivot move grew with the stored slots.
    slots_held: Arc<Mutex<Option<usize>>>,
    /// Proven storage slots held back to be written in key order (see [`OrderBuf`]).
    order: Mutex<OrderBuf>,
    /// Proven account and bytecode rows of the bulk-load sessions held back to be written in key
    /// order (see [BulkHold]). Storage slots are held by [`OrderBuf`] only.
    bulk: Mutex<BulkHold>,
    /// Set by a test to make the next flush of held rows fail before it writes.
    #[cfg(test)]
    fail_held_flush: std::sync::atomic::AtomicBool,
    /// `--snap.shard-build`: rows above the frontier that pass the byte bound go to sorted
    /// runs on disk instead of into `chain.mdbx`, and a pivot move keeps the bulk-load sessions.
    shard_build: bool,
    /// The sorted runs of this download (see [`shardruns::Runs`]).
    runs: Arc<Mutex<shardruns::Runs>>,
    /// Slot shard runs that the streaming flush read to the end, unlinked once the slot jobs
    /// that hold their rows are committed.
    release: Arc<ShardRelease>,
    /// Account hashes whose rows are in a run: they count as held for the stored progress.
    spilled_accounts: Mutex<std::collections::BTreeSet<B256>>,
    /// Slot keys that are in a run.
    spilled_slots: Mutex<SpilledSlots>,
    /// Code hashes that are in a run.
    spilled_codes: Mutex<std::collections::BTreeSet<B256>>,
    /// Code hashes named by accounts written since this store started empty, or since the
    /// last full account scan. None means the set is not known and the next lookup scans.
    wanted_codes: Mutex<Option<HashSet<B256>>>,
    /// Set by an account write. Cleared when a full scan or rebuild fills the wanted set.
    /// A clear flag means the cache is exact and a bytecode failure need not scan again.
    wanted_codes_dirty: AtomicBool,
    /// Full account scans done by missing_codes and by rebuild_wanted_codes.
    #[cfg(test)]
    missing_codes_scans: std::sync::atomic::AtomicUsize,
    /// Read transactions opened through [`SnapState::read`].
    #[cfg(test)]
    env_reads: std::sync::atomic::AtomicUsize,
    /// MDBX probes done by has_codes.
    #[cfg(test)]
    has_codes_probes: std::sync::atomic::AtomicUsize,
    /// A test lowers the held-row byte bound, so a spill happens with a few rows.
    #[cfg(test)]
    hold_bound: std::sync::atomic::AtomicUsize,
    /// A test lowers the slot byte bound, so a storage spill happens with a few slots.
    #[cfg(test)]
    order_bound: std::sync::atomic::AtomicUsize,
    /// A test lowers the streamed chunk byte bound, so multi-chunk streaming is exercised with a
    /// few hundred slots.
    #[cfg(test)]
    order_chunk_bound: std::sync::atomic::AtomicUsize,
    /// Peak slot count emitted in a single streamed unspill `SlotJob` (test instrumentation).
    #[cfg(test)]
    peak_stream_job_slots: std::sync::atomic::AtomicUsize,
    /// Spilled account rows decoded by the storage-batch scan (test instrumentation).
    #[cfg(test)]
    storage_scan_spilled_decoded: std::sync::atomic::AtomicUsize,
    /// Slot keys handed to the slot writer, in dispatch order (test instrumentation).
    #[cfg(test)]
    slot_write_log: Mutex<Vec<[u8; 64]>>,
}

/// Bytes of proven rows held for key-ordered writes before the lowest held rows are written even
/// if lower keys can still arrive.
const BULK_HOLD_BYTES: usize = 32 << 20;
/// Memory counted for one held account.
const HELD_ROW_BYTES: usize = 128;

/// One proven account range answer, held until every account below it is final.
#[derive(Default)]
struct HeldAccounts {
    rows: BTreeMap<B256, Account>,
    /// Per range limit: the origin of the earliest held answer of that range. The stored progress
    /// keeps that origin, so a stored range never passes accounts that are not committed.
    rewind: BTreeMap<B256, B256>,
    /// Subtree roots computed from held answers, written once no account is held.
    indexed: Vec<(Vec<u8>, B256)>,
    /// Account ranges whose stored subtree roots the flush forgets.
    forget: Vec<(B256, B256)>,
    bytes: usize,
}

/// Bytecodes held to be written in hash order.
#[derive(Default)]
struct HeldCodes {
    rows: BTreeMap<B256, Bytes>,
    bytes: usize,
}

/// Rows held for the bulk-load sessions of `HashedAccounts` and `Bytecodes`. Held rows stay here
/// until the transaction that writes them commits (or the writer takes them), so a failed write
/// loses none of them. Storage slots are not held here: [`OrderBuf`] already writes them in key
/// order.
#[derive(Default)]
struct BulkHold {
    /// This download began on an empty datadir and started bulk-load sessions.
    active: bool,
    accounts: HeldAccounts,
    codes: HeldCodes,
}

/// Bytes of proven slots held for key-ordered writes before all held accounts are written
/// even if lower accounts can still arrive.
const ORDER_BUF_BYTES: usize = 32 << 20;
/// Memory counted for one held slot: its key, value and tree node.
/// Slot-level storage flush boundary: every slot key strictly below `(acct, slot)` is final
/// for this download and can be flushed in strict key order.
///
/// When `slot == B256::ZERO` this is an account-level boundary (all accounts `< acct`).
/// When `slot > B256::ZERO` the lowest active partial account `acct` is strictly below the
/// account scan cursor, so its own proven slots `< slot` can stream straight into
/// `HashedStorages` while the rest of `acct` downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlotFrontier {
    acct: B256,
    slot: B256,
}

impl SlotFrontier {
    fn account(acct: B256) -> Self {
        Self {
            acct,
            slot: B256::ZERO,
        }
    }

    fn key(self) -> [u8; 64] {
        slot_key(&self.acct, &self.slot)
    }

    fn covers_account(self, acct: &B256) -> bool {
        *acct < self.acct || (self.slot > B256::ZERO && *acct == self.acct)
    }
}

/// Live spilled storage accounts and the first run sequence written since their last unspill.
///
/// Tracking `(account -> first_live_seq)` instead of individual 64-byte slot keys keeps
/// metadata O(accounts) rather than O(slots) while still ignoring stale records from earlier runs
/// if an account is ever re-spilled in the same shard.
#[derive(Default)]
struct SpilledSlots {
    accounts: BTreeMap<B256, u64>,
    /// Slot-level frontier already streamed for its account. Spilled records of that account
    /// whose slot is below this cursor were written by an earlier flush, so a later flush
    /// must not stream them again. The account itself stays tracked while slots at or above
    /// the cursor can still be in runs.
    streamed: Option<(B256, B256)>,
}

impl SpilledSlots {
    fn insert_account(&mut self, acct: B256, seq: u64) {
        self.accounts.entry(acct).or_insert(seq);
    }

    fn remove_below(&mut self, frontier: Option<SlotFrontier>) {
        match frontier {
            // A slot-level frontier writes only the proven prefix of its account. The slots of
            // that account at or above the frontier can still be in runs, so the account stays
            // tracked until a later flush moves past it. Remember the streamed cursor so those
            // already written prefix slots are not streamed again.
            Some(f) => {
                self.accounts = self.accounts.split_off(&f.acct);
                if f.slot > B256::ZERO {
                    self.streamed = Some((f.acct, f.slot));
                } else {
                    self.streamed = None;
                }
            }
            None => {
                self.accounts.clear();
                self.streamed = None;
            }
        }
    }

    fn streamed(&self) -> Option<(B256, B256)> {
        self.streamed
    }

    fn snapshot_below(&self, frontier: Option<SlotFrontier>) -> BTreeMap<B256, u64> {
        match frontier {
            Some(f) if f.slot > B256::ZERO => self
                .accounts
                .range(..=f.acct)
                .map(|(a, seq)| (*a, *seq))
                .collect(),
            Some(f) => self
                .accounts
                .range(..f.acct)
                .map(|(a, seq)| (*a, *seq))
                .collect(),
            None => self.accounts.clone(),
        }
    }

    fn clear(&mut self) {
        self.accounts.clear();
        self.streamed = None;
    }

    fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    fn min_account(&self) -> Option<B256> {
        self.accounts.keys().next().copied()
    }

    fn has_account(&self, ha: &B256) -> bool {
        self.accounts.contains_key(ha)
    }

    fn has_shard(&self, shard: u8) -> bool {
        let mut lo = [0u8; 32];
        lo[0] = shard;
        let mut hi = [0xffu8; 32];
        hi[0] = shard;
        self.accounts
            .range(B256::from(lo)..=B256::from(hi))
            .next()
            .is_some()
    }

    #[cfg(test)]
    fn len_accounts(&self) -> usize {
        self.accounts.len()
    }
}

fn set_has_shard(set: &std::collections::BTreeSet<B256>, shard: u8) -> bool {
    let mut lo = [0u8; 32];
    lo[0] = shard;
    let mut hi = [0xffu8; 32];
    hi[0] = shard;
    set.range(B256::from(lo)..=B256::from(hi)).next().is_some()
}

/// Only the entries removed from [`OrderBuf`] by [`OrderBuf::take_with_undo`], so a failed write
/// can restore them without cloning untouched rows above the frontier.
struct OrderUndo {
    rows: Vec<([u8; 64], U256)>,
    cursors: Vec<(B256, Option<B256>)>,
    answers: Vec<(B256, u32)>,
    complete: Vec<(B256, u64, usize, usize)>,
    forget: Vec<B256>,
    roots: HashMap<Vec<u8>, B256>,
    flushed_slots: u64,
    forced: u64,
}

const SLOT_BUF_BYTES: usize = 128;
/// Bytes of slots in one streamed write transaction of the key-order buffer.
const ORDER_CHUNK_BYTES: usize = 32 << 20;

/// Proven storage slots of the download, held until every account below them is final, so they
/// are written in key order across accounts and take the append path. Each account keeps its
/// latest cursor, written only with its last held slot, so a stored cursor never passes slots
/// that are not committed. Bounded by [`ORDER_BUF_BYTES`].
#[derive(Clone, Default)]
struct OrderBuf {
    /// Encoded slot rows by `(account, slot)` key.
    rows: BTreeMap<[u8; 64], U256>,
    /// Latest cursor of each account whose slots or cursor are held.
    cursors: BTreeMap<B256, Option<B256>>,
    answers: Vec<(B256, u32)>,
    complete: Vec<(B256, u64, usize, usize)>,
    forget: Vec<B256>,
    roots: HashMap<Vec<u8>, B256>,
    bytes: usize,
    /// Accounts and slots written from the buffer, and flushes forced by the byte bound.
    flushed_slots: u64,
    forced: u64,
    /// Shard build: a flush past the byte bound leaves the rows above the frontier held.
    keep_above: bool,
    /// The byte bound of the held slots; 0 means [`ORDER_BUF_BYTES`] (a test lowers it).
    bound: usize,
    /// Peak `bytes` ever held in this buffer (test instrumentation).
    #[cfg(test)]
    peak_bytes: usize,
}

impl OrderBuf {
    fn bound(&self) -> usize {
        if self.bound == 0 {
            ORDER_BUF_BYTES
        } else {
            self.bound
        }
    }
}

impl OrderBuf {
    fn add(
        &mut self,
        sets: Vec<SlotSet>,
        answers: Vec<(B256, u32)>,
        complete: Vec<(B256, u64, usize, usize)>,
        forget: Vec<B256>,
        roots: HashMap<Vec<u8>, B256>,
    ) {
        for (acct, slots, next) in sets {
            for (hs, v) in slots {
                self.add_row(slot_key(&acct, &hs), v);
            }
            self.cursors.insert(acct, next);
        }
        self.answers.extend(answers);
        self.complete.extend(complete);
        self.forget.extend(forget);
        self.roots.extend(roots);
    }

    fn has_account_rows(&self, ha: &B256) -> bool {
        self.rows
            .range(slot_key(ha, &B256::ZERO)..=slot_key(ha, &B256::repeat_byte(0xff)))
            .next()
            .is_some()
    }

    /// Takes the slots to write now as jobs of at most [`ORDER_CHUNK_BYTES`] each, in key order.
    #[cfg(test)]
    fn take(&mut self, frontier: Option<SlotFrontier>) -> Vec<SlotJob> {
        self.take_with_undo(frontier).0
    }

    /// Takes the slots to write now as jobs of at most [`ORDER_CHUNK_BYTES`] each, in key order,
    /// along with a targeted rollback record of only the taken entries.
    fn take_with_undo(
        &mut self,
        frontier: Option<SlotFrontier>,
    ) -> (Vec<SlotJob>, Option<OrderUndo>) {
        let prev_flushed = self.flushed_slots;
        let prev_forced = self.forced;
        // slots below the frontier go; past the byte bound all held accounts go
        let mut limit = frontier;
        if let Some(f) = frontier {
            if !self.keep_above {
                let safe_bytes: usize = self.rows.range(..f.key()).map(|_| SLOT_BUF_BYTES).sum();
                if self.bytes.saturating_sub(safe_bytes) > self.bound() {
                    limit = None;
                    self.forced += 1;
                }
            }
        }
        let picked_map: BTreeMap<[u8; 64], U256> = match limit {
            Some(l) => {
                let rest = self.rows.split_off(&l.key());
                std::mem::replace(&mut self.rows, rest)
            }
            None => std::mem::take(&mut self.rows),
        };
        self.bytes = self
            .bytes
            .saturating_sub(picked_map.len().saturating_mul(SLOT_BUF_BYTES));
        let picked: Vec<([u8; 64], U256)> = picked_map.into_iter().collect();
        // an account below the limit with a held cursor and no held slots (an empty answer)
        let cursor_only: Vec<B256> = match limit {
            Some(l) => {
                let mut v: Vec<B256> = self.cursors.range(..l.acct).map(|(a, _)| *a).collect();
                if l.slot > B256::ZERO
                    && self.cursors.contains_key(&l.acct)
                    && !self.has_account_rows(&l.acct)
                {
                    v.push(l.acct);
                }
                v
            }
            None => self.cursors.keys().copied().collect(),
        };
        if picked.is_empty() && cursor_only.is_empty() && limit.is_some() {
            return (Vec::new(), None);
        }
        self.flushed_slots += u64::try_from(picked.len()).unwrap_or(u64::MAX);

        // split into chunks; an account's cursor goes with the chunk that writes its last slot
        let mut jobs: Vec<SlotJob> = Vec::new();
        let mut sets: Vec<SlotSet> = Vec::new();
        let mut defer: HashSet<B256> = HashSet::new();
        let mut chunk = 0usize;
        let mut i = 0usize;
        while i < picked.len() {
            let (k, v) = &picked[i];
            let acct = B256::from_slice(&k[..32]);
            let hs = B256::from_slice(&k[32..]);
            let val = *v;
            match sets.last_mut() {
                Some((a, slots, _)) if *a == acct => slots.push((hs, val)),
                _ => sets.push((acct, vec![(hs, val)], None)),
            }
            chunk += SLOT_BUF_BYTES;
            let last_of_acct = picked.get(i + 1).is_none_or(|(n, _)| n[..32] != k[..32]);
            i += 1;
            if chunk >= ORDER_CHUNK_BYTES && i < picked.len() {
                if !last_of_acct {
                    defer.insert(acct);
                }
                jobs.push(Self::job(
                    std::mem::take(&mut sets),
                    std::mem::take(&mut defer),
                ));
                chunk = 0;
            }
        }
        // the last job: the slots left over, and the cursors of accounts with no held slots
        for acct in &cursor_only {
            if !sets.iter().any(|(a, _, _)| a == acct) {
                sets.push((*acct, Vec::new(), None));
            }
        }
        if !sets.is_empty() || jobs.is_empty() {
            jobs.push(Self::job(sets, defer));
        }
        // an account's cursor goes with the job that writes its last held slot, in whichever
        // chunk that is; a chunk that ends before the account's last held slot leaves the stored
        // cursor alone, so it never says done while later slots of the account are unwritten
        let mut last_job: HashMap<B256, usize> = HashMap::new();
        for (i, j) in jobs.iter().enumerate() {
            for (acct, _, _) in &j.sets {
                last_job.insert(*acct, i);
            }
        }
        for (i, j) in jobs.iter_mut().enumerate() {
            for (acct, _, next) in &mut j.sets {
                if last_job.get(acct) == Some(&i) && !self.has_account_rows(acct) {
                    *next = self.cursors.get(acct).copied().flatten();
                    j.defer_cursor.remove(acct);
                } else {
                    j.defer_cursor.insert(*acct);
                }
            }
        }
        let mut removed_cursors = Vec::with_capacity(last_job.len());
        for acct in last_job.keys() {
            if !self.has_account_rows(acct) {
                if let Some(c) = self.cursors.remove(acct) {
                    removed_cursors.push((*acct, c));
                }
            }
        }
        // metadata goes with the first job
        let (undo_answers, undo_forget, undo_roots) = if let Some(first) = jobs.first_mut() {
            first.answers = std::mem::take(&mut self.answers);
            first.forget = std::mem::take(&mut self.forget);
            first.roots = std::mem::take(&mut self.roots);
            (
                first.answers.clone(),
                first.forget.clone(),
                first.roots.clone(),
            )
        } else {
            (Vec::new(), Vec::new(), HashMap::new())
        };
        // a prebuild completion waits until none of the account's slots is held
        let (done, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.complete)
            .into_iter()
            .partition(|(ha, ..)| !self.has_account_rows(ha));
        self.complete = later;
        if let Some(last) = jobs.last_mut() {
            last.complete = done;
        }
        let undo = OrderUndo {
            rows: picked,
            cursors: removed_cursors,
            answers: undo_answers,
            complete: Vec::new(),
            forget: undo_forget,
            roots: undo_roots,
            flushed_slots: prev_flushed,
            forced: prev_forced,
        };
        (jobs, Some(undo))
    }

    fn add_row(&mut self, key: [u8; 64], val: U256) {
        if self.rows.insert(key, val).is_none() {
            self.bytes = self.bytes.saturating_add(SLOT_BUF_BYTES);
            #[cfg(test)]
            {
                self.peak_bytes = self.peak_bytes.max(self.bytes);
            }
        }
    }

    fn restore_row(&mut self, key: [u8; 64], val: U256) {
        if let std::collections::btree_map::Entry::Vacant(e) = self.rows.entry(key) {
            e.insert(val);
            self.bytes = self.bytes.saturating_add(SLOT_BUF_BYTES);
            #[cfg(test)]
            {
                self.peak_bytes = self.peak_bytes.max(self.bytes);
            }
        }
    }

    /// Restores entries removed by [`Self::take_with_undo`] after a failed write.
    fn restore(&mut self, mut undo: OrderUndo) {
        for (k, v) in undo.rows {
            self.restore_row(k, v);
        }
        for (a, c) in undo.cursors {
            self.cursors.entry(a).or_insert(c);
        }
        undo.answers.extend(std::mem::take(&mut self.answers));
        self.answers = undo.answers;
        undo.complete.extend(std::mem::take(&mut self.complete));
        self.complete = undo.complete;
        undo.forget.extend(std::mem::take(&mut self.forget));
        self.forget = undo.forget;
        for (k, v) in undo.roots {
            self.roots.entry(k).or_insert(v);
        }
        self.flushed_slots = undo.flushed_slots;
        self.forced = undo.forced;
    }

    fn job(sets: Vec<SlotSet>, defer_cursor: HashSet<B256>) -> SlotJob {
        SlotJob {
            sets,
            answers: Vec::new(),
            complete: Vec::new(),
            forget: Vec::new(),
            roots: HashMap::new(),
            defer_cursor,
        }
    }
}

/// Slots of one answer for the [`Writer`], with what its transaction writes besides them.
struct SlotJob {
    sets: Vec<SlotSet>,
    /// The answer counts of large accounts that changed (see [`write_slots`]).
    answers: Vec<(B256, u32)>,
    /// Accounts whose slots this job writes all of, or up to a part: (account, generation, part
    /// nibbles, parts written), handed to the prebuild after the commit.
    complete: Vec<(B256, u64, usize, usize)>,
    /// Accounts whose built storage-trie rows go first (their slots change).
    forget: Vec<B256>,
    /// The roots `leaf_root` computed and no write took yet (they go first, as in [`SnapState::write`]).
    roots: HashMap<Vec<u8>, B256>,
    /// Accounts whose slots are written but whose cursor is not: later slots of theirs are still
    /// held in the key-order buffer, so the stored cursor stays behind them.
    defer_cursor: HashSet<B256>,
}

impl SlotJob {
    fn estimated_bytes(&self) -> usize {
        let sets_bytes: usize = self
            .sets
            .iter()
            .map(|(_, slots, _)| 64usize.saturating_add(slots.len().saturating_mul(64)))
            .sum();
        let roots_bytes: usize = self.roots.keys().map(|k| k.len().saturating_add(64)).sum();
        sets_bytes
            .saturating_add(self.answers.len().saturating_mul(36))
            .saturating_add(self.complete.len().saturating_mul(56))
            .saturating_add(self.forget.len().saturating_mul(32))
            .saturating_add(roots_bytes)
    }
}

fn codes_estimated_bytes(codes: &[(B256, Bytes)]) -> usize {
    codes
        .iter()
        .map(|(_, c)| 48usize.saturating_add(c.len()))
        .sum()
}

#[cfg(test)]
static WRITER_COMMIT_DELAY_MS: AtomicU64 = AtomicU64::new(0);

/// Default byte budget for decoded snap payloads queued for the background writer (`128 MiB`).
const DEFAULT_WRITER_BUDGET_BYTES: usize = 192 << 20;

/// Byte-budgeted backpressure semaphore for in-flight snap writer jobs.
struct ByteBudget {
    limit: usize,
    used: Mutex<usize>,
    changed: std::sync::Condvar,
    /// Time `acquire` waited for room, and how often it waited.
    waited: AtomicU64,
    waits: AtomicU64,
}

struct BytePermit {
    budget: Arc<ByteBudget>,
    bytes: usize,
}

impl ByteBudget {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.max(1),
            used: Mutex::new(0),
            changed: std::sync::Condvar::new(),
            waited: AtomicU64::new(0),
            waits: AtomicU64::new(0),
        })
    }

    fn acquire(self: &Arc<Self>, bytes: usize) -> BytePermit {
        let need = bytes.max(1);
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let mut since = None;
        // Allow a single oversized job when the queue is empty so it never deadlocks.
        while *used > 0 && used.saturating_add(need) > self.limit {
            since.get_or_insert_with(Instant::now);
            used = self.changed.wait(used).unwrap_or_else(|e| e.into_inner());
        }
        if let Some(t) = since {
            let ns = nanos(t.elapsed());
            self.waits.fetch_add(1, Ordering::Relaxed);
            self.waited.fetch_add(ns, Ordering::Relaxed);
            WRITER_BUDGET_WAIT_NS.fetch_add(ns, Ordering::Relaxed);
        }
        *used = used.saturating_add(need);
        BytePermit {
            budget: Arc::clone(self),
            bytes: need,
        }
    }

    #[cfg(test)]
    fn in_flight(&self) -> usize {
        *self.used.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for BytePermit {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap_or_else(|e| e.into_inner());
        *used = used.saturating_sub(self.bytes);
        self.budget.changed.notify_all();
    }
}

enum Job {
    Slots(SlotJob),
    /// Codes of the codes phase, written behind as the slots are.
    Codes(Vec<(B256, Bytes)>),
    /// Answered once every job sent before it is committed.
    /// Acked once everything sent before is committed; `true`: every built storage trie handed
    /// over too (only the verify step waits for those).
    Settle(mpsc::SyncSender<()>, bool),
}

struct QueuedJob {
    job: Job,
    _permit: Option<BytePermit>,
    /// Sequence of a slot job, in send order; `0` for any other job.
    seq: u64,
}

/// Answers the writer holds before the sync thread waits to hand over the next. The byte budget
/// bounds the queued payload; this bound only keeps a flood of tiny answers from filling the
/// channel before the budget does (32 answers of about 222 KB, the Wave 6 average, were 7 MiB).
const WRITER_QUEUE: usize = 4096;
/// Slots the writer puts in one transaction when answers have queued.
const WRITER_GROUP: usize = 200_000;
/// How often the writer logs the storage writes.
const WRITER_LOG: Duration = Duration::from_secs(30);

/// Nanoseconds of `d`, for the wait counters.
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// How long the sync thread waited for the slot writer: in [`ByteBudget::acquire`], in
/// [`Writer::send`] on a full queue, and in [`Writer::settle`]. A settle that waits for a full
/// queue counts in both `queue` and `settle`.
#[derive(Default)]
struct Waits {
    queue: AtomicU64,
    queue_waits: AtomicU64,
    settle: AtomicU64,
    settles: AtomicU64,
}

impl Waits {
    fn add(total: &AtomicU64, count: &AtomicU64, d: Duration) {
        count.fetch_add(1, Ordering::Relaxed);
        total.fetch_add(nanos(d), Ordering::Relaxed);
    }
}

/// Slot shard runs read to the end by a streaming flush, each with the run sequence it held
/// then and the slot job that must be committed before its files go.
struct ShardRelease {
    runs: Arc<Mutex<shardruns::Runs>>,
    pending: Mutex<Vec<(u8, u64, u64)>>,
    /// Segments of a shard that is still being read, each with the slot job that must be
    /// committed before it goes.
    segments: Mutex<Vec<(PathBuf, u64)>>,
    next_job: AtomicU64,
    committed_job: AtomicU64,
    /// Shard run files unlinked while the streaming flush was still reading a later shard.
    #[cfg(test)]
    early_unlinks: AtomicU64,
    /// Set while a streaming flush reads shards.
    #[cfg(test)]
    streaming: std::sync::atomic::AtomicBool,
}

impl ShardRelease {
    fn note_job(&self) -> u64 {
        self.next_job.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn committed(&self, job: u64) {
        self.committed_job.fetch_max(job, Ordering::Relaxed);
    }

    /// Snapshots the latest run sequence of each finished shard under `runs`, releases `runs`,
    /// and queues the non-empty shards under `pending` so `runs` and `pending` are never held
    /// at the same time.
    fn schedule_shards(&self, shards: &[u8], after_job: u64) {
        if shards.is_empty() {
            return;
        }
        let entries: Vec<(u8, u64, u64)> = {
            let runs = self.runs.lock().unwrap_or_else(|e| e.into_inner());
            shards
                .iter()
                .filter_map(|&shard| {
                    let through = runs.shard_last_seq(shardruns::Kind::Slots, shard);
                    (through > 0).then_some((shard, through, after_job))
                })
                .collect()
        };
        if entries.is_empty() {
            return;
        }
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(entries);
    }

    /// Queues the run segments whose rows, up to the key `through`, are all in slot jobs up to
    /// `after_job`. Without this a large account keeps its runs until its last slot is
    /// written, and all its slots are on disk twice.
    fn schedule_segments(&self, through: &[u8], after_job: u64) {
        let taken = self
            .runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_consumed(shardruns::Kind::Slots, through);
        self.segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(taken.into_iter().map(|path| (path, after_job)));
    }

    fn empty() -> Self {
        Self {
            runs: Arc::new(Mutex::default()),
            pending: Mutex::default(),
            segments: Mutex::default(),
            next_job: AtomicU64::new(0),
            committed_job: AtomicU64::new(0),
            #[cfg(test)]
            early_unlinks: AtomicU64::new(0),
            #[cfg(test)]
            streaming: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Unlinks every scheduled shard whose slot jobs are committed. Drains ready entries under
    /// `pending` and releases `pending` before acquiring `runs`, so `runs` and `pending` are
    /// never nested in either order.
    fn release_committed(&self) {
        let done = self.committed_job.load(Ordering::Relaxed);
        let mut written = Vec::new();
        self.segments
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(path, after_job)| {
                if *after_job > done {
                    return true;
                }
                written.push(path.clone());
                false
            });
        for path in &written {
            shardruns::remove(path, false);
            #[cfg(test)]
            if self.streaming.load(Ordering::Relaxed) {
                self.early_unlinks.fetch_add(1, Ordering::Relaxed);
            }
        }
        let ready: Vec<(u8, u64)> = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if pending.is_empty() {
                return;
            }
            let mut ready = Vec::new();
            pending.retain(|&(shard, through, after_job)| {
                if after_job > done {
                    return true;
                }
                ready.push((shard, through));
                false
            });
            ready
        };
        if ready.is_empty() {
            return;
        }
        let mut runs = self.runs.lock().unwrap_or_else(|e| e.into_inner());
        for (shard, through) in ready {
            #[cfg(test)]
            let before = runs.shard_files_now(shardruns::Kind::Slots, shard);
            runs.remove_shard_through(shardruns::Kind::Slots, shard, through);
            #[cfg(test)]
            {
                let after = runs.shard_files_now(shardruns::Kind::Slots, shard);
                if before > after && self.streaming.load(Ordering::Relaxed) {
                    self.early_unlinks.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

/// The slot writes of the storage phase, on a thread of their own. The sync thread proves
/// an answer, hands its slots over and sends the next request at once; the writer commits what has
/// queued in one transaction. The write is never on the path of the next request: one request is
/// in flight per peer, and a write that waited for the writer lock held up the request turnover
/// (round-2 storage: 75 k slots/s against 214 k).
///
/// A write that fails stops the writer: the jobs after it are not written (their cursors would pass
/// rows that are not there), and every later call returns the failure. Whatever reads or writes the
/// tables another way settles first ([`SnapState::settle`]).
struct Writer {
    tx: Option<mpsc::SyncSender<QueuedJob>>,
    thread: Option<JoinHandle<()>>,
    failed: Arc<Mutex<Option<String>>>,
    budget: Arc<ByteBudget>,
    waits: Waits,
    release: Arc<ShardRelease>,
    #[cfg(test)]
    idle_timeouts: Arc<std::sync::atomic::AtomicUsize>,
}

impl Writer {
    fn start(
        env: Arc<Env>,
        pre: Option<Arc<Prebuild>>,
        subtree_index: Arc<Mutex<SubtreeHashIndex>>,
        slots_held: Arc<Mutex<Option<usize>>>,
        release: Arc<ShardRelease>,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel(WRITER_QUEUE);
        let failed = Arc::new(Mutex::new(None));
        let mine = failed.clone();
        let budget = ByteBudget::new(DEFAULT_WRITER_BUDGET_BYTES);
        let release_for_writer = Arc::clone(&release);
        #[cfg(test)]
        let idle_timeouts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        #[cfg(test)]
        let idle_timeouts_for_writer = Arc::clone(&idle_timeouts);
        let thread = std::thread::Builder::new()
            .name("snap-slot-writer".into())
            .spawn(move || {
                write_loop(
                    &env,
                    pre.as_ref(),
                    &subtree_index,
                    &slots_held,
                    &rx,
                    &mine,
                    &release_for_writer,
                    #[cfg(test)]
                    &idle_timeouts_for_writer,
                )
            });
        match thread {
            Ok(t) => Self {
                tx: Some(tx),
                thread: Some(t),
                failed,
                budget,
                waits: Waits::default(),
                release,
                #[cfg(test)]
                idle_timeouts,
            },
            Err(e) => Self {
                tx: None,
                thread: None,
                failed: Arc::new(Mutex::new(Some(format!("no slot writer thread: {e}")))),
                budget,
                waits: Waits::default(),
                release: Arc::clone(&release),
                #[cfg(test)]
                idle_timeouts,
            },
        }
    }

    fn failure(&self) -> R<()> {
        match &*self.failed.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(e) => Err(StoreError(e.clone())),
            None => Ok(()),
        }
    }

    fn send(&self, job: Job) -> R<()> {
        self.failure()?;
        let permit = match &job {
            Job::Slots(j) => Some(self.budget.acquire(j.estimated_bytes())),
            Job::Codes(c) => Some(self.budget.acquire(codes_estimated_bytes(c))),
            Job::Settle(_, _) => None,
        };
        let gone = || StoreError("the slot writer stopped".into());
        let tx = self.tx.as_ref().ok_or_else(gone)?;
        let seq = if matches!(job, Job::Slots(_)) {
            self.release.note_job()
        } else {
            0
        };
        let queued = QueuedJob {
            job,
            _permit: permit,
            seq,
        };
        match tx.try_send(queued) {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(gone()),
            Err(mpsc::TrySendError::Full(queued)) => {
                let t = Instant::now();
                let sent = tx.send(queued).map_err(|_| gone());
                Waits::add(&self.waits.queue, &self.waits.queue_waits, t.elapsed());
                sent
            }
        }
    }

    /// Waits until everything sent is committed; `tries`: and every storage trie built until now.
    fn settle(&self, tries: bool) -> R<()> {
        let t = Instant::now();
        let r = self.settle_now(tries);
        Waits::add(&self.waits.settle, &self.waits.settles, t.elapsed());
        r
    }

    fn settle_now(&self, tries: bool) -> R<()> {
        let (ack, acked) = mpsc::sync_channel(1);
        self.send(Job::Settle(ack, tries))?;
        let _ = acked.recv();
        self.failure()
    }

    /// Starts the wait counters again (the storage phase begins).
    fn reset_waits(&self) {
        for c in [
            &self.budget.waited,
            &self.budget.waits,
            &self.waits.queue,
            &self.waits.queue_waits,
            &self.waits.settle,
            &self.waits.settles,
        ] {
            c.store(0, Ordering::Relaxed);
        }
    }

    /// The wait counters: (total, count) for the budget, the queue and settle, in nanoseconds.
    fn waits(&self) -> [(u64, u64); 3] {
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        [
            (get(&self.budget.waited), get(&self.budget.waits)),
            (get(&self.waits.queue), get(&self.waits.queue_waits)),
            (get(&self.waits.settle), get(&self.waits.settles)),
        ]
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // what is queued is written, then the thread ends
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn slot_key(acct: &B256, hs: &B256) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(acct.as_slice());
    key[32..].copy_from_slice(hs.as_slice());
    key
}

fn add_slots(held: &Mutex<Option<usize>>, delta: usize) {
    let mut g = held.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = g.as_mut() {
        *n = n.saturating_add(delta);
    }
}

fn sub_slots(held: &Mutex<Option<usize>>, delta: usize) {
    let mut g = held.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = g.as_mut() {
        *n = n.saturating_sub(delta);
    }
}

fn forget_slot_count(held: &Mutex<Option<usize>>) {
    *held.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Writes the slots of `sets` with their cursors in `tx`, and the answer counts of large accounts.
/// All `HashedStorages` rows in the batch are written in a single ascending `(account, slot)` pass
/// so append-ordered writes pack main-tree and duplicate-tree leaf pages.
fn write_slots(
    tx: &Wr,
    answers: &[(B256, u32)],
    sets: &[SlotSet],
    held: &Mutex<Option<usize>>,
    defer_cursor: &HashSet<B256>,
) -> Result<usize, MdbxError> {
    for (a, n) in answers {
        tx.put(T::SnapProgress, &large_key(a), &n.to_be_bytes())?;
    }
    let mut rows: Vec<([u8; 64], Vec<u8>)> = Vec::new();
    for (acct, slots, _) in sets {
        rows.reserve(slots.len());
        for (hs, v) in slots {
            rows.push((slot_key(acct, hs), enc_slot_value(*v)));
        }
    }
    let kept = held.lock().unwrap_or_else(|e| e.into_inner()).is_some();
    // the write itself reports how many distinct slots were not stored yet, so no key is looked
    // up before it; with no kept count the next `counts` scans the table
    let added = if rows.is_empty() {
        0
    } else if kept {
        tx.put_sorted_new(T::HashedStorages, rows)?
    } else {
        tx.put_sorted(T::HashedStorages, rows)?;
        0
    };
    for (acct, _, next) in sets {
        if defer_cursor.contains(acct) {
            continue;
        }
        let row = match next {
            Some(o) => [&[1u8][..], o.as_slice()].concat(),
            None => vec![0],
        };
        tx.put(T::SnapProgress, &skey(acct), &row)?;
        forget_roots(tx, Some(*acct), &HealNibbles::default())?;
    }
    // the caller adds `added` to the kept count once the transaction is committed
    Ok(added)
}

/// The code rows, written in ascending hash order for append-packed pages.
fn write_codes(tx: &Wr, codes: &[(B256, Bytes)]) -> Result<(), MdbxError> {
    if codes.is_empty() {
        return Ok(());
    }
    let zstd = trierows::omits_subtree(tx)?;
    tx.put_sorted(
        T::Bytecodes,
        codes
            .iter()
            .map(|(h, c)| (h.as_slice(), coderec::encode_with(c, zstd))),
    )?;
    Ok(())
}

/// The `TrieNodes` rows of the storage tries of `owners` go (their slots change).
fn forget_tries(tx: &Wr, owners: &[B256]) -> Result<(), MdbxError> {
    for ha in owners {
        let p = super::prebuild::prefix(ha);
        tx.del_range(T::TrieNodes, &p, prefix_end(&p).as_deref())?;
    }
    Ok(())
}

/// Rows of built storage tries the writer puts in a transaction that carries slots or codes (a
/// few tens of ms): the download's writes stay short.
const BUSY_TRIE_ROWS: usize = 50_000;
/// Rows of built storage tries in a transaction of their own, while no slot or code waits.
const IDLE_TRIE_ROWS: usize = 500_000;

/// How long the writer waits for slots before it writes the built storage tries that came in.
const WRITER_IDLE: Duration = Duration::from_millis(50);

/// Inserts prebuilt storage roots into `subtree_index` only if their prebuild generation is still
/// current under the same lock that [`Prebuild::touch`] acquires, preventing a racing `touch` /
/// `delete_slots` from being overwritten with a stale root.
fn insert_prebuilt_roots(
    pre: Option<&Arc<Prebuild>>,
    subtree_index: &Arc<Mutex<SubtreeHashIndex>>,
    built_roots: Vec<(B256, u64, B256)>,
) {
    for (ha, gen, root) in built_roots {
        match pre {
            Some(p) => {
                p.if_current(&ha, gen, || {
                    subtree_index
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(Some(ha), &HealNibbles::default(), root);
                });
            }
            None => {
                subtree_index
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(Some(ha), &HealNibbles::default(), root);
            }
        }
    }
}

static WRITER_WAIT_ANSWER_NS: AtomicU64 = AtomicU64::new(0);
static WRITER_COMMIT_NS: AtomicU64 = AtomicU64::new(0);
static WRITER_BUDGET_WAIT_NS: AtomicU64 = AtomicU64::new(0);
static WRITER_IN_COMMIT: AtomicBool = AtomicBool::new(false);

/// Cumulative storage-writer timing counters for idle-reason diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriterIdleCounters {
    /// Nanoseconds spent by the storage writer waiting for incoming slot jobs.
    pub wait_answer_ns: u64,
    /// Nanoseconds spent by the storage writer writing and committing batches.
    pub commit_ns: u64,
    /// Nanoseconds spent by the sync thread blocked on the writer byte budget.
    pub budget_wait_ns: u64,
    /// Whether the storage writer is currently inside a write/commit transaction.
    pub in_commit: bool,
}

/// Reads the cumulative storage-writer idle and commit timing counters.
pub fn writer_idle_counters() -> WriterIdleCounters {
    WriterIdleCounters {
        wait_answer_ns: WRITER_WAIT_ANSWER_NS.load(Ordering::Relaxed),
        commit_ns: WRITER_COMMIT_NS.load(Ordering::Relaxed),
        budget_wait_ns: WRITER_BUDGET_WAIT_NS.load(Ordering::Relaxed),
        in_commit: WRITER_IN_COMMIT.load(Ordering::Relaxed),
    }
}

#[cfg_attr(test, allow(clippy::too_many_arguments))]
fn write_loop(
    env: &Env,
    pre: Option<&Arc<Prebuild>>,
    subtree_index: &Arc<Mutex<SubtreeHashIndex>>,
    slots_held: &Mutex<Option<usize>>,
    rx: &mpsc::Receiver<QueuedJob>,
    failed: &Mutex<Option<String>>,
    release: &ShardRelease,
    #[cfg(test)] idle_timeouts: &std::sync::atomic::AtomicUsize,
) {
    let (mut said, mut slots, mut commits, mut busy, mut most) =
        (Instant::now(), 0u64, 0u64, Duration::ZERO, 0usize);
    let (mut tries, mut tries_time) = (0usize, Duration::ZERO);
    // the slot writer is the store's one writer: the built storage tries go in through it too
    let mut sink = pre.and_then(|p| p.sink());
    let mut drain_fast = false;
    loop {
        let first = if drain_fast {
            match rx.try_recv() {
                Ok(j) => Some(j),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        } else {
            let wait_start = Instant::now();
            let got = rx.recv_timeout(WRITER_IDLE);
            WRITER_WAIT_ANSWER_NS.fetch_add(nanos(wait_start.elapsed()), Ordering::Relaxed);
            match got {
                Ok(j) => Some(j),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    #[cfg(test)]
                    idle_timeouts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    None
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        };
        let ok = failed.lock().unwrap_or_else(|e| e.into_inner()).is_none();
        let Some(first) = first else {
            drain_fast = false;
            // idle: the tries built meanwhile
            if let (Some(sk), true) = (sink.as_mut(), ok) {
                let t = Instant::now();
                let w = (|| {
                    let tx = env.write()?;
                    let (n, built_roots) = sk.write(&tx, Some(IDLE_TRIE_ROWS))?;
                    for (ha, _gen, root) in &built_roots {
                        tx.put(
                            T::SnapProgress,
                            &rkey(Some(*ha), &HealNibbles::default()),
                            root.as_slice(),
                        )?;
                    }
                    if n > 0 {
                        tx.commit()?;
                    }
                    Ok::<_, MdbxError>((n, built_roots))
                })();
                match w {
                    Ok((n, built_roots)) => {
                        if !built_roots.is_empty() {
                            insert_prebuilt_roots(pre, subtree_index, built_roots);
                        }
                        if n > 0 {
                            let est = u64::try_from(n).unwrap_or(u64::MAX).saturating_mul(128);
                            let _ = env.maybe_release_pages(est, Env::RELEASE_THRESHOLD_BYTES);
                            drain_fast = true;
                        } else if pre.is_some_and(|p| p.has_work()) {
                            std::thread::sleep(Duration::from_millis(1));
                            drain_fast = true;
                        }
                        tries += n;
                        tries_time += t.elapsed();
                    }
                    Err(e) => {
                        *failed.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(format!("slot writer: {e}"));
                    }
                }
            }
            continue;
        };
        let mut jobs = vec![first];
        let mut n = 0usize;
        while n < WRITER_GROUP {
            n += match jobs.last().map(|q| &q.job) {
                Some(Job::Slots(j)) => j.sets.iter().map(|(_, s, _)| s.len()).sum::<usize>(),
                Some(Job::Codes(c)) => c.len() * 64,
                _ => break,
            };
            match rx.try_recv() {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }
        most = most.max(jobs.len());
        let mut acks = Vec::new();
        let mut group = Vec::new();
        let mut codes = Vec::new();
        let mut permits = Vec::with_capacity(jobs.len());
        let mut last_slot_seq = 0u64;
        // a settle of the verify step takes every built trie handed over until then; any other
        // waits only for the slots and the codes, so a phase change does not wait for the large
        // tries the builders finish last
        let mut all = false;
        for q in jobs {
            if let Some(p) = q._permit {
                permits.push(p);
            }
            last_slot_seq = last_slot_seq.max(q.seq);
            match q.job {
                Job::Slots(j) => group.push(j),
                Job::Codes(c) => codes.extend(c),
                Job::Settle(a, tries) => {
                    acks.push(a);
                    all |= tries;
                }
            }
        }
        if ok && (!group.is_empty() || !codes.is_empty() || (all && sink.is_some())) {
            let t = Instant::now();
            WRITER_IN_COMMIT.store(true, Ordering::Relaxed);
            let mut took = 0;
            let mut built_roots = Vec::new();
            let mut added = 0usize;
            let mut committed = false;
            let had_rows = !group.is_empty() || !codes.is_empty();
            let mut completes = Vec::new();
            let mut est_slots = 0u64;
            let mut est_codes = 0u64;
            let written: Result<(), MdbxError> = (|| {
                let tx = env.write()?;
                if !group.is_empty() {
                    // slots change: the trie rows are no longer known to be those of the root
                    tx.del(T::Meta, trierows::TRIEROOT_KEY)?;
                }
                for j in &group {
                    for (k, r) in &j.roots {
                        tx.put(T::SnapProgress, k, r.as_slice())?;
                    }
                    forget_tries(&tx, &j.forget)?;
                    added += write_slots(&tx, &j.answers, &j.sets, slots_held, &j.defer_cursor)?;
                }
                write_codes(&tx, &codes)?;
                if let Some(sk) = sink.as_mut() {
                    // slots and codes first: a settle takes every built trie, else a few
                    let budget = if all {
                        None
                    } else if group.is_empty() && codes.is_empty() {
                        Some(IDLE_TRIE_ROWS)
                    } else {
                        Some(BUSY_TRIE_ROWS)
                    };
                    let (n, roots) = sk.write(&tx, budget)?;
                    took = n;
                    for (ha, _gen, root) in &roots {
                        tx.put(
                            T::SnapProgress,
                            &rkey(Some(*ha), &HealNibbles::default()),
                            root.as_slice(),
                        )?;
                    }
                    built_roots = roots;
                }
                // The rows are in the transaction now: the decoded jobs and their byte-budget
                // permits go before the commit, so the sync thread can hand over the next
                // answers while this commit finishes. The budget still bounds what is queued.
                for j in &group {
                    for (_, sl, _) in &j.sets {
                        slots += u64::try_from(sl.len()).unwrap_or(u64::MAX);
                    }
                    completes.extend(j.complete.iter().copied());
                    est_slots = est_slots.saturating_add(
                        j.sets
                            .iter()
                            .map(|(_, sl, _)| {
                                u64::try_from(sl.len())
                                    .unwrap_or(u64::MAX)
                                    .saturating_mul(96)
                            })
                            .sum::<u64>(),
                    );
                }
                est_codes = codes
                    .iter()
                    .map(|(_, c)| {
                        u64::try_from(c.len())
                            .unwrap_or(u64::MAX)
                            .saturating_add(48)
                    })
                    .sum();
                drop(std::mem::take(&mut group));
                drop(std::mem::take(&mut codes));
                drop(std::mem::take(&mut permits));
                #[cfg(test)]
                {
                    let ms = WRITER_COMMIT_DELAY_MS.load(Ordering::Relaxed);
                    if ms > 0 {
                        std::thread::sleep(Duration::from_millis(ms));
                    }
                }
                // a settle with nothing to write writes nothing (after the verify step the marker
                // of the trie rows must stay)
                if !had_rows && took == 0 {
                    return Ok(());
                }
                tx.commit()?;
                committed = true;
                Ok(())
            })();
            WRITER_IN_COMMIT.store(false, Ordering::Relaxed);
            WRITER_COMMIT_NS.fetch_add(nanos(t.elapsed()), Ordering::Relaxed);
            match written {
                Ok(()) => {
                    add_slots(slots_held, added);
                    if !built_roots.is_empty() {
                        insert_prebuilt_roots(pre, subtree_index, built_roots);
                    }
                    // committed: the builders may read these accounts now
                    for (ha, gen, depth, upto) in completes {
                        if let Some(p) = pre {
                            p.complete(ha, gen, depth, upto);
                        }
                    }
                    if committed && last_slot_seq > 0 {
                        release.committed(last_slot_seq);
                        release.release_committed();
                    }
                    let est_tries = u64::try_from(took).unwrap_or(u64::MAX).saturating_mul(128);
                    let est = est_slots
                        .saturating_add(est_codes)
                        .saturating_add(est_tries);
                    if est > 0 {
                        let _ = env.maybe_release_pages(est, Env::RELEASE_THRESHOLD_BYTES);
                    }
                    commits += 1;
                    tries += took;
                    busy += t.elapsed();
                }
                Err(e) => {
                    *failed.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("slot writer: {e}"));
                }
            }
        }
        drop(group);
        drop(codes);
        drop(permits);
        for a in acks {
            let _ = a.send(());
        }
        if said.elapsed() >= WRITER_LOG {
            let (appended, overlapped) = Wr::hashed_storage_write_paths();
            eprintln!(
                "snap: storage writes: {slots} slots in {commits} commits in the last {} s ({:.1} s writing, at most {most} answers queued); {tries} storage tries built and written ({:.1} s writing them alone); HashedStorages batches since start: {appended} appended, {overlapped} overlapped",
                said.elapsed().as_secs(),
                busy.as_secs_f64(),
                tries_time.as_secs_f64(),
            );
            (said, slots, commits, busy, most) = (Instant::now(), 0, 0, Duration::ZERO, 0);
            (tries, tries_time) = (0, Duration::ZERO);
        }
    }
}

impl Drop for SnapState {
    fn drop(&mut self) {
        // slots held for key order are written before the store closes
        if let Err(e) = self.flush_ordered(None) {
            eprintln!("snap: held storage slots not written: {}", e.0);
        }
        // accounts and bytecodes held for key order are written before the store closes; a phase
        // change and every settle already tried to write them and returned the error, so this is
        // never the only flush of rows that progress treats as committed
        if let Err(e) = self.flush_bulk_held() {
            eprintln!("snap: held bulk rows not written: {}", e.0);
        }
    }
}

impl SnapState {
    /// [`run_jobs`] for `jobs`, on several threads when there are many or when they are the children
    /// of split checks. The threads share one copy of the roots not yet written, taken once
    /// per [`Backend::leaf_roots`] call into `snapshot`. `true` when it ran on threads.
    fn check_jobs(
        &self,
        jobs: &[Check],
        children: bool,
        snapshot: &mut Option<HashMap<Vec<u8>, B256>>,
        copy: &mut Duration,
    ) -> R<(Vec<(Outcome, Probe)>, bool)> {
        const MIN_PARALLEL: usize = 64;
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(16));
        let wide = threads >= 2 && (jobs.len() >= MIN_PARALLEL || (children && jobs.len() >= 2));
        if !wide {
            let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            return Ok((run_jobs(&self.env, &pending, jobs)?, false));
        }
        let pending: &HashMap<Vec<u8>, B256> = match snapshot {
            Some(p) => p,
            None => {
                let tc = Instant::now();
                let p = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                *copy += tc.elapsed();
                snapshot.insert(p)
            }
        };
        let env = &*self.env;
        let per = jobs.len().div_ceil(threads);
        let parts: Vec<R<Vec<(Outcome, Probe)>>> = std::thread::scope(|sc| {
            let hs: Vec<_> = jobs
                .chunks(per)
                .map(|chunk| sc.spawn(move || run_jobs(env, pending, chunk)))
                .collect();
            hs.into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(StoreError("a heal check thread panicked".into())))
                })
                .collect()
        });
        let mut out = Vec::with_capacity(jobs.len());
        for p in parts {
            out.extend(p?);
        }
        Ok((out, true))
    }

    /// The download at `root` in the tables of `env`: the cursors of an earlier run, with the pivot
    /// replaced when it was another one (what a pivot that moved does), else a new one.
    /// [`Self::open`], with the storage tries built while the slots download.
    pub fn open_with_prebuild(env: Arc<Env>, root: B256) -> R<Self> {
        let mut s = Self::open(env.clone(), root)?;
        let workers = trierows::workers().saturating_sub(2).max(1);
        s.pre = Some(Arc::new(Prebuild::start(env, workers)));
        s.acct = Some(Arc::new(AccountPrebuild::new(s.env.clone())));
        Ok(s)
    }

    /// Account `ha` changed: its account-trie prefix is built again at verify.
    fn touch_acct(&self, ha: &B256) {
        if let Some(a) = &self.acct {
            a.touch(ha);
        }
    }

    /// Every account-trie prefix is void.
    fn touch_acct_all(&self) {
        if let Some(a) = &self.acct {
            a.touch_all();
        }
    }

    /// Starts the one account-trie builder once the accounts (and reconcile) are in.
    fn start_acct_trie(&self) {
        if let Some(a) = &self.acct {
            a.start();
        }
    }

    /// Ensures the background slot/trie writer thread is running so `Prebuild::sink()` is drained
    /// continuously (including during xpre/3 chunk ingestion and before `Prebuild::drain()`).
    fn ensure_writer(&mut self) {
        if self.writer.is_none() {
            self.writer = Some(Writer::start(
                self.env.clone(),
                self.pre.clone(),
                self.subtree_index.clone(),
                self.slots_held.clone(),
                Arc::clone(&self.release),
            ));
        }
    }

    /// Voids what was built of the storage trie of `ha` (its slots change): the next write
    /// transaction deletes its rows first ([`Self::write`]).
    fn touch(&self, ha: &B256) {
        if let Some(p) = &self.pre {
            p.touch(ha);
            self.streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(ha);
            self.stream_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(ha);
            self.unordered_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(ha);
            self.forget
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(*ha);
        }
    }

    pub fn open(env: Arc<Env>, root: B256) -> R<Self> {
        let rd = env.read().map_err(db)?;
        let row = rd.get(T::SnapProgress, PROGRESS_KEY).map_err(db)?;
        let held = !rd.is_empty(T::HashedAccounts).map_err(db)?;
        let mut progress = match row.as_deref().map(dec_progress) {
            Some(Some(p)) => p,
            Some(None) => return Err(StoreError("snap progress row is damaged".into())),
            None => Progress {
                root,
                next_account: (root != EMPTY_ROOT_HASH).then_some(B256::ZERO),
                storage_next: BTreeMap::new(),
                verified: None,
                stale: false,
                account_ranges: Vec::new(),
            },
        };
        if let Some(b) = rd.get(T::SnapProgress, ACCOUNT_RANGES).map_err(db)? {
            if let Some(r) = dec_account_ranges(&b) {
                progress.account_ranges = r;
            }
        }
        let mut partial = BTreeMap::new();
        for (k, v) in rd.prefix(T::SnapProgress, &[1]).map_err(db)? {
            let ha = B256::try_from(
                k.get(1..33)
                    .ok_or_else(|| StoreError("cursor key".into()))?,
            )
            .map_err(|_| StoreError("cursor key".into()))?;
            let next = match v.split_first() {
                Some((0, _)) => None,
                Some((1, o)) => {
                    Some(B256::try_from(o).map_err(|_| StoreError("storage cursor".into()))?)
                }
                _ => return Err(StoreError("storage cursor".into())),
            };
            if let Some(o) = next {
                partial.insert(ha, o);
            }
            progress.storage_next.insert(ha, next);
        }
        let mut answers = HashMap::new();
        for (k, v) in rd.prefix(T::SnapProgress, &[LARGE]).map_err(db)? {
            if let (Some(h), Ok(n)) = (k.get(1..33), <[u8; 4]>::try_from(v.as_slice())) {
                if let Ok(h) = B256::try_from(h) {
                    answers.insert(h, u32::from_be_bytes(n));
                }
            }
        }
        let mut subtree_index = SubtreeHashIndex::default();
        for (k, v) in rd.prefix(T::SnapProgress, &[6]).map_err(db)? {
            if let Ok(h) = B256::try_from(v.as_slice()) {
                subtree_index.insert_rkey(k, h);
            }
        }
        drop(rd);
        let runs: Arc<Mutex<shardruns::Runs>> = Arc::new(Mutex::default());
        let mut s = Self {
            env,
            progress,
            partial,
            cursor: B256::ZERO,
            pending: Default::default(),
            below: Default::default(),
            subtree_index: Arc::new(Mutex::new(subtree_index)),
            bulk_done: std::sync::Mutex::new(HashSet::new()),
            below_hits: Default::default(),
            index_hits: Default::default(),
            hashed: Default::default(),
            rows_scanned: Default::default(),
            #[cfg(test)]
            peak_account_scan_rows: std::sync::atomic::AtomicUsize::new(0),
            prof: Default::default(),
            built: Default::default(),
            writer: None,
            behind: false,
            answers,
            pre: None,
            acct: None,
            forget: Mutex::default(),
            streams: Mutex::default(),
            stream_cursor: Mutex::default(),
            unordered_accounts: Mutex::default(),
            phase_at: None,
            slots_held: Arc::new(Mutex::new(None)),
            order: Mutex::default(),
            bulk: Mutex::default(),
            #[cfg(test)]
            fail_held_flush: std::sync::atomic::AtomicBool::new(false),
            shard_build: false,
            runs: Arc::clone(&runs),
            release: Arc::new(ShardRelease {
                runs,
                ..ShardRelease::empty()
            }),
            spilled_accounts: Mutex::default(),
            spilled_slots: Mutex::default(),
            spilled_codes: Mutex::default(),
            wanted_codes: Mutex::new(if held { None } else { Some(HashSet::new()) }),
            wanted_codes_dirty: AtomicBool::new(held),
            #[cfg(test)]
            missing_codes_scans: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            env_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            has_codes_probes: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            hold_bound: std::sync::atomic::AtomicUsize::new(BULK_HOLD_BYTES),
            #[cfg(test)]
            order_bound: std::sync::atomic::AtomicUsize::new(ORDER_BUF_BYTES),
            #[cfg(test)]
            order_chunk_bound: std::sync::atomic::AtomicUsize::new(ORDER_CHUNK_BYTES),
            #[cfg(test)]
            peak_stream_job_slots: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            storage_scan_spilled_decoded: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            slot_write_log: Mutex::default(),
        };
        shardruns::Runs::clear_stale(s.env.path());
        // read scans of heal, verify and the root rebuild fault mapped pages in without writes;
        // the thread drops them while the resident file memory is high, until the install
        s.env.watch_scan_pages();
        if s.progress.root != root {
            s.set_root(root)?;
        } else if row.is_none() && held {
            // rows without cursors: not a download of ours
            return Err(StoreError(
                "the state tables hold rows but no snap progress".into(),
            ));
        }
        if row.is_none() && !held {
            // a fresh download on an empty datadir: bulk-load the empty snap tables
            let began = s.env.begin_snap_bulk_load().map_err(db)?;
            s.bulk.lock().unwrap_or_else(|e| e.into_inner()).active = !began.is_empty();
        }
        Ok(s)
    }

    /// The held-row byte bound of the bulk-load sessions.
    fn hold_bound(&self) -> usize {
        #[cfg(test)]
        {
            self.hold_bound.load(Ordering::Relaxed)
        }
        #[cfg(not(test))]
        {
            BULK_HOLD_BYTES
        }
    }

    /// Turns the shard build on or off (`--snap.shard-build`, default off).
    pub fn set_shard_build(&mut self, on: bool) {
        self.shard_build = on;
    }

    fn runs(&self) -> std::sync::MutexGuard<'_, shardruns::Runs> {
        self.runs.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn spilled(&self, kind: shardruns::Kind) -> bool {
        self.shard_build && self.runs().any(kind)
    }

    fn run_err(e: std::io::Error) -> StoreError {
        StoreError(format!("shard run: {e}"))
    }

    /// Moves held account rows at or above `from` (all when `None`) into sorted runs.
    fn spill_accounts(&self, from: Option<B256>) -> R<()> {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = {
            let b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
            b.accounts
                .rows
                .iter()
                .filter(|(h, _)| from.is_none_or(|f| **h >= f))
                .map(|(h, a)| (h.to_vec(), a.rlp()))
                .collect()
        };
        if rows.is_empty() {
            return Ok(());
        }
        self.runs()
            .spill(self.env.path(), shardruns::Kind::Accounts, &rows)
            .map_err(Self::run_err)?;
        let mut spilled = self
            .spilled_accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
        for (k, _) in &rows {
            let h = B256::from_slice(k);
            spilled.insert(h);
            b.accounts.rows.remove(&h);
        }
        b.accounts.bytes = b.accounts.rows.len().saturating_mul(HELD_ROW_BYTES);
        Ok(())
    }

    /// The spilled accounts at or above `from`, decoded; a run that does not decode is an error.
    fn spilled_account_rows(&self, from: B256) -> R<Vec<(B256, Account)>> {
        if !self.spilled(shardruns::Kind::Accounts) {
            return Ok(Vec::new());
        }
        {
            let live = self
                .spilled_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if live.range(from..).next().is_none() {
                return Ok(Vec::new());
            }
        }
        let rows = self
            .runs()
            .load_from(shardruns::Kind::Accounts, from.as_slice())
            .map_err(Self::run_err)?;
        let live = self
            .spilled_accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        rows.into_iter()
            .filter_map(|(k, v)| {
                let h = B256::try_from(k.as_slice()).ok()?;
                live.contains(&h).then_some((h, v))
            })
            .map(|(h, v)| Ok((h, dec_account(&v)?)))
            .collect()
    }

    /// Spilled accounts strictly below `limit` (all when `None`), decoded; skips disk reads in
    /// O(1) when the lowest live spilled account is at or above `limit`.
    fn spilled_account_rows_below(&self, limit: Option<B256>) -> R<Vec<(B256, Account)>> {
        if !self.spilled(shardruns::Kind::Accounts) {
            return Ok(Vec::new());
        }
        {
            let live = self
                .spilled_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(min_acct) = live.first().copied() else {
                return Ok(Vec::new());
            };
            if limit.is_some_and(|l| min_acct >= l) {
                return Ok(Vec::new());
            }
        }
        let rows = match limit {
            Some(l) => self
                .runs()
                .load_shards_up_to(shardruns::Kind::Accounts, l[0])
                .map_err(Self::run_err)?,
            None => self
                .runs()
                .load(shardruns::Kind::Accounts)
                .map_err(Self::run_err)?,
        };
        let live = self
            .spilled_accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        rows.into_iter()
            .filter_map(|(k, v)| {
                let h = B256::try_from(k.as_slice()).ok()?;
                (limit.is_none_or(|l| h < l) && live.contains(&h)).then_some((h, v))
            })
            .map(|(h, v)| Ok((h, dec_account(&v)?)))
            .collect()
    }

    /// Looks up a single spilled account by reading only shard `ha[0]`, skipping disk entirely
    /// when `ha` is not in the live spilled set.
    fn spilled_account(&self, ha: &B256) -> R<Option<Account>> {
        if !self.spilled(shardruns::Kind::Accounts) {
            return Ok(None);
        }
        let present = self
            .spilled_accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(ha);
        if !present {
            return Ok(None);
        }
        let shard_rows = self
            .runs()
            .load_shard(shardruns::Kind::Accounts, ha[0])
            .map_err(Self::run_err)?;
        match shard_rows.get(ha.as_slice()) {
            Some(v) => Ok(Some(dec_account(v)?)),
            None => Ok(None),
        }
    }

    fn bulk_active(&self) -> bool {
        self.bulk.lock().unwrap_or_else(|e| e.into_inner()).active
    }

    /// Whether account range answers are held for key-ordered writes.
    fn holding_accounts(&self) -> bool {
        self.bulk_active() && self.env.snap_bulk_load_on(T::HashedAccounts)
    }

    /// The slot byte bound of the key-order buffer.
    fn order_bound(&self) -> usize {
        #[cfg(test)]
        {
            self.order_bound.load(Ordering::Relaxed)
        }
        #[cfg(not(test))]
        {
            ORDER_BUF_BYTES
        }
    }

    fn order_chunk_bytes(&self) -> usize {
        #[cfg(test)]
        {
            self.order_chunk_bound.load(Ordering::Relaxed)
        }
        #[cfg(not(test))]
        {
            ORDER_CHUNK_BYTES
        }
    }

    /// Whether storage slots go through the key-order buffer ([`OrderBuf`]) while the storage
    /// bulk-load session is on.
    #[cfg(test)]
    fn holding_slots(&self) -> bool {
        self.bulk_active() && self.env.snap_bulk_load_on(T::HashedStorages) && self.ordering_slots()
    }

    fn holding_codes(&self) -> bool {
        self.bulk_active() && self.env.snap_bulk_load_on(T::Bytecodes)
    }

    /// A test asked the next flush of held rows to fail before it writes.
    fn held_flush_fails(&self) -> bool {
        #[cfg(test)]
        {
            self.fail_held_flush.swap(false, Ordering::Relaxed)
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// The progress as it may be stored: every range with held account answers keeps the origin
    /// of its earliest held answer, so a resumed run asks for the held accounts again.
    fn disk_progress(&self, p: &Progress) -> Progress {
        let b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
        let mut d = p.clone();
        if b.accounts.rewind.is_empty() {
            return d;
        }
        for (limit, origin) in &b.accounts.rewind {
            match d.account_ranges.iter_mut().find(|(_, l)| l == limit) {
                Some(r) => {
                    if *origin < r.0 {
                        r.0 = *origin;
                    }
                }
                None => d.account_ranges.push((*origin, *limit)),
            }
        }
        d.account_ranges.sort();
        d.next_account = d.account_ranges.first().map(|(o, _)| *o);
        d
    }

    /// The lowest account hash that can still arrive from an account range: the lowest open range
    /// origin. None once every range is done.
    fn account_frontier(&self) -> Option<B256> {
        if let Some(o) = self.progress.account_ranges.iter().map(|(o, _)| *o).min() {
            return Some(o);
        }
        self.progress.next_account
    }

    /// Writes held accounts below `limit` (all when `None`), in key order, with the stored
    /// progress rewound to the accounts still held. The held rows leave memory only after the
    /// transaction that writes them commits; on an error they stay held and the error is returned.
    /// When nothing below `limit` is held, the rewound progress is stored all the same, so the
    /// stored progress never passes a held account.
    fn flush_accounts(&self, limit: Option<B256>) -> R<()> {
        // (rows to write, limit used, indexed roots, forgotten ranges, progress to store)
        type Plan = (
            Vec<(B256, Account)>,
            Option<B256>,
            Vec<(Vec<u8>, B256)>,
            Vec<(B256, B256)>,
            Progress,
        );
        let plan: Option<Plan> = {
            let b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
            let a = &b.accounts;
            let has_spilled = self.shard_build
                && !self
                    .spilled_accounts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
            if a.rows.is_empty() && a.rewind.is_empty() && !has_spilled {
                None
            } else {
                let mut limit = limit;
                let mut spill_above = false;
                if let Some(l) = limit {
                    let above: usize = a.rows.range(l..).map(|_| HELD_ROW_BYTES).sum();
                    if above > self.hold_bound() {
                        if self.shard_build {
                            // the rows above the frontier are not final: they go to runs
                            spill_above = true;
                        } else {
                            limit = None;
                        }
                    }
                }
                let spilled_rows = self.spilled_account_rows_below(limit)?;
                let mut below_merged: BTreeMap<B256, Account> = spilled_rows.into_iter().collect();
                match limit {
                    Some(l) => {
                        for (h, v) in a.rows.range(..l) {
                            below_merged.insert(*h, v.clone());
                        }
                    }
                    None => {
                        for (h, v) in &a.rows {
                            below_merged.insert(*h, v.clone());
                        }
                    }
                }
                let rows: Vec<(B256, Account)> = below_merged.into_iter().collect();
                // the accounts still held or in a run once these rows are written
                let remaining: Vec<B256> = match limit {
                    Some(l) => {
                        let mut rem: Vec<B256> = a.rows.range(l..).map(|(h, _)| *h).collect();
                        if has_spilled {
                            rem.extend(
                                self.spilled_accounts
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .range(l..)
                                    .copied(),
                            );
                        }
                        rem
                    }
                    None => Vec::new(),
                };
                if rows.is_empty() && !remaining.is_empty() {
                    // nothing below the frontier is held: only the rewound progress is stored
                    let d = {
                        drop(b);
                        self.disk_progress(&self.progress)
                    };
                    if spill_above {
                        self.spill_accounts(limit)?;
                    }
                    let tx = self.env.write().map_err(db)?;
                    self.write_progress(&tx, &d).map_err(db)?;
                    return tx.commit().map_err(db);
                }
                let rewind_left = a
                    .rewind
                    .iter()
                    .any(|(limit, _)| remaining.iter().any(|h| h <= limit));
                let (indexed, forget) = if remaining.is_empty() {
                    (a.indexed.clone(), a.forget.clone())
                } else {
                    (Vec::new(), Vec::new())
                };
                // the stored progress keeps the origin of every range that still has held accounts
                let mut d = self.progress.clone();
                if rewind_left {
                    for (limit, origin) in &a.rewind {
                        if !remaining.iter().any(|h| h <= limit) {
                            continue;
                        }
                        match d.account_ranges.iter_mut().find(|(_, l)| l == limit) {
                            Some(r) => {
                                if *origin < r.0 {
                                    r.0 = *origin;
                                }
                            }
                            None => d.account_ranges.push((*origin, *limit)),
                        }
                    }
                    d.account_ranges.sort();
                    d.next_account = d.account_ranges.first().map(|(o, _)| *o);
                }
                Some((rows, limit, indexed, forget, d))
            }
        };
        let Some((rows, limit, indexed, forget, p)) = plan else {
            return Ok(());
        };
        if self.held_flush_fails() {
            return Err(StoreError("held account rows not written (test)".into()));
        }
        let tx = self.env.write().map_err(db)?;
        tx.del(T::Meta, trierows::TRIEROOT_KEY).map_err(db)?;
        for (origin, limit) in &forget {
            forget_account_range_tx(&tx, *origin, *limit).map_err(db)?;
        }
        if !rows.is_empty() {
            tx.put_ordered(
                T::HashedAccounts,
                rows.iter().map(|(h, a)| (h.as_slice(), a.rlp())),
            )
            .map_err(db)?;
        }
        for (k, r) in &indexed {
            tx.put(T::SnapProgress, k, r.as_slice()).map_err(db)?;
        }
        self.write_progress(&tx, &p).map_err(db)?;
        tx.commit().map_err(db)?;
        for (h, _) in &rows {
            self.touch_acct(h);
        }
        // committed: the written rows leave memory now
        let mut b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
        let a = &mut b.accounts;
        match limit {
            Some(l) => a.rows.retain(|h, _| *h >= l),
            None => a.rows.clear(),
        }
        a.bytes = a.rows.len().saturating_mul(HELD_ROW_BYTES);
        drop(b);
        // spilled accounts that this flush wrote are on disk now
        let (spill_left, limit_shard_empty) = {
            let mut spilled = self
                .spilled_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match limit {
                Some(l) => spilled.retain(|h| *h >= l),
                None => spilled.clear(),
            }
            (
                !spilled.is_empty(),
                limit.is_some_and(|l| !set_has_shard(&spilled, l[0])),
            )
        };
        if !spill_left {
            self.runs().forget(shardruns::Kind::Accounts);
        } else if let Some(l) = limit {
            let mut runs = self.runs();
            runs.remove_shards_below(shardruns::Kind::Accounts, l[0]);
            if limit_shard_empty {
                runs.remove_shard(shardruns::Kind::Accounts, l[0]);
            }
        }
        {
            let mut b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
            let a = &mut b.accounts;
            let mut remaining: Vec<B256> = a.rows.keys().copied().collect();
            remaining.extend(
                self.spilled_accounts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .copied(),
            );
            a.rewind
                .retain(|limit, _| remaining.iter().any(|h| h <= limit));
            if a.rows.is_empty() && !spill_left {
                a.rewind.clear();
                a.indexed.clear();
                a.forget.clear();
            }
        }
        // rows above the frontier past the byte bound go to runs, not into the table
        if self.shard_build {
            if let Some(l) = limit {
                let above: usize = self
                    .bulk
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .accounts
                    .rows
                    .range(l..)
                    .map(|_| HELD_ROW_BYTES)
                    .sum();
                if above > self.hold_bound() {
                    self.spill_accounts(Some(l))?;
                }
            }
        }
        Ok(())
    }

    /// Writes held bytecodes in hash order: all of them when `all`, else only once the held
    /// bytes pass the bound. They leave memory only after the commit, or once the writer has
    /// taken them; on an error they stay held and the error is returned.
    fn flush_codes(&self, all: bool) -> R<()> {
        // shard build: codes past the bound go to runs instead of into the table, where a
        // later code with a lower hash would split pages
        if self.shard_build && !all {
            let rows: Vec<(Vec<u8>, Vec<u8>)> = {
                let b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
                if b.codes.bytes <= self.hold_bound() {
                    return Ok(());
                }
                b.codes
                    .rows
                    .iter()
                    .map(|(h, c)| (h.to_vec(), c.to_vec()))
                    .collect()
            };
            if rows.is_empty() {
                return Ok(());
            }
            self.runs()
                .spill(self.env.path(), shardruns::Kind::Codes, &rows)
                .map_err(Self::run_err)?;
            let mut spilled = self.spilled_codes.lock().unwrap_or_else(|e| e.into_inner());
            let mut b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
            for (k, v) in &rows {
                let h = B256::from_slice(k);
                spilled.insert(h);
                if b.codes
                    .rows
                    .get(&h)
                    .is_some_and(|c| c.as_ref() == v.as_slice())
                {
                    b.codes.rows.remove(&h);
                    b.codes.bytes = b.codes.bytes.saturating_sub(v.len()).saturating_sub(48);
                }
            }
            return Ok(());
        }
        let mut rows: Vec<(B256, Bytes)> = {
            let b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
            if (b.codes.rows.is_empty() && !(all && self.spilled(shardruns::Kind::Codes)))
                || (!all && b.codes.bytes <= self.hold_bound())
            {
                return Ok(());
            }
            b.codes.rows.iter().map(|(h, c)| (*h, c.clone())).collect()
        };
        if all && self.spilled(shardruns::Kind::Codes) {
            let live = self
                .spilled_codes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let held: std::collections::HashSet<B256> = rows.iter().map(|(h, _)| *h).collect();
            for (k, v) in self
                .runs()
                .load(shardruns::Kind::Codes)
                .map_err(Self::run_err)?
            {
                let h = B256::from_slice(&k);
                if live.contains(&h) && !held.contains(&h) {
                    rows.push((h, Bytes::from(v)));
                }
            }
            rows.sort_by_key(|(h, _)| *h);
        }
        if self.held_flush_fails() {
            return Err(StoreError("held bytecodes not written (test)".into()));
        }
        if self.behind {
            if let Some(w) = &self.writer {
                w.send(Job::Codes(rows.clone()))?;
                self.forget_held_codes(&rows);
                self.forget_spilled_codes(all);
                return Ok(());
            }
        }
        let tx = self.env.write().map_err(db)?;
        write_codes(&tx, &rows).map_err(db)?;
        tx.commit().map_err(db)?;
        self.forget_held_codes(&rows);
        self.forget_spilled_codes(all);
        Ok(())
    }

    fn forget_spilled_codes(&self, all: bool) {
        if all && self.shard_build {
            self.spilled_codes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.runs().forget(shardruns::Kind::Codes);
        }
    }

    /// Drops written bytecodes from the held rows, unless a newer code of the hash replaced one.
    fn forget_held_codes(&self, rows: &[(B256, Bytes)]) {
        let mut b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
        for (h, c) in rows {
            if b.codes.rows.get(h).is_some_and(|held| held == c) {
                b.codes.rows.remove(h);
                b.codes.bytes = b.codes.bytes.saturating_sub(c.len()).saturating_sub(48);
            }
        }
    }

    /// Writes every held account and bytecode, in key order. Held storage slots are written by
    /// [`Self::flush_ordered`].
    fn flush_bulk_held(&self) -> R<()> {
        let accounts = self.flush_accounts(None);
        let codes = self.flush_codes(true);
        accounts.and(codes)
    }

    fn log_bulk_load(&self) {
        if !self.bulk_active() {
            return;
        }
        for r in self.env.snap_bulk_load_report() {
            if !r.began {
                continue;
            }
            eprintln!(
                "snap: bulk append {}: {} rows appended in {} batches, {} batches on the upsert path, session {}",
                r.table,
                r.appended_rows,
                r.appended_batches,
                r.other_batches,
                match (&r.ended, r.on) {
                    (Some(why), _) => format!("ended: {why}"),
                    (None, true) => "still on".to_string(),
                    (None, false) => "off".to_string(),
                }
            );
        }
    }

    /// Accounts stored in the table and accounts still held, in key order. `paged`: rows per
    /// read transaction of the stored scan. A stored row that does not decode sets `failed`, as
    /// the account scan did before the held rows were merged in.
    fn merged_accounts(
        &self,
        from: B256,
        failed: &Rc<Cell<bool>>,
        paged: Option<usize>,
    ) -> Vec<(B256, Account)> {
        let scan = self.scan(T::HashedAccounts, from.to_vec(), None, failed);
        let scan = match paged {
            Some(n) => scan.paged(n),
            None => scan,
        };
        let mut out: BTreeMap<B256, Account> = scan
            .filter_map(|(k, v)| {
                let ha = B256::try_from(k.as_slice()).ok()?;
                match Account::decode(&mut &v[..]) {
                    Ok(a) => Some((ha, a)),
                    Err(_) => {
                        failed.set(true);
                        None
                    }
                }
            })
            .collect();
        let b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
        for (h, a) in b.accounts.rows.range(from..) {
            out.entry(*h).or_insert_with(|| a.clone());
        }
        drop(b);
        // a spilled account that a later answer holds again is older than the held copy
        match self.spilled_account_rows(from) {
            Ok(rows) => {
                for (h, a) in rows {
                    out.entry(h).or_insert(a);
                }
            }
            Err(_) => failed.set(true),
        }
        #[cfg(test)]
        self.peak_account_scan_rows
            .fetch_max(out.len(), std::sync::atomic::Ordering::Relaxed);
        out.into_iter().collect()
    }

    /// Whether `put_slots` holds slots for key-ordered writes: while the accounts and their
    /// storage download. Heal writes slots of its own and is not reordered.
    fn ordering_slots(&self) -> bool {
        matches!(
            self.phase_at.as_ref().map(|(n, _)| n.as_str()),
            Some("accounts" | "storage")
        )
    }

    /// The lowest `(account, slot)` key whose storage slots can still arrive: an unfinished
    /// account range can still bring lower accounts, an account not started or in flight is at or
    /// above the scan cursor, and the lowest part-way account `a` (when strictly below the scan
    /// cursor) still expects slots at or above its partial cursor `next_slot`. Every held slot
    /// strictly below the returned [`SlotFrontier`] is final and in strict key order.
    fn storage_frontier(&self) -> SlotFrontier {
        let mut acct_bound = B256::repeat_byte(0xff);
        // while the accounts download (the pipelined download stores storage beside them);
        // once they are done `next_account` is `None`, and a fresh progress starts at `Some(0)`
        if self.phase_at.as_ref().is_some_and(|(n, _)| n == "accounts") {
            if let Some(o) = self
                .progress
                .account_ranges
                .iter()
                .map(|(o, _)| *o)
                .chain(self.progress.next_account)
                .min()
            {
                acct_bound = acct_bound.min(o);
            }
        }
        acct_bound = acct_bound.min(self.cursor);
        if let Some((&a, &next_slot)) = self.partial.iter().next() {
            if a < acct_bound {
                return SlotFrontier {
                    acct: a,
                    slot: next_slot,
                };
            }
        }
        SlotFrontier::account(acct_bound)
    }

    /// Writes held slots in key order: every slot below `frontier`, or all of them when
    /// `frontier` is `None` (settle, another phase, drop). When the held slots pass
    /// [`ORDER_BUF_BYTES`], all held accounts go too, so the buffer stays bounded.
    fn flush_ordered(&self, frontier: Option<SlotFrontier>) -> R<()> {
        // O(1) gate: when spilled slots exist below `frontier` (or `frontier` is `None`), stream
        // them shard-by-shard merged with the bounded in-memory `OrderBuf` slice directly into
        // `ORDER_CHUNK_BYTES` jobs so peak memory never scales with total spilled slots.
        // A tracked account can have no run file left once its last segment is unlinked; it still
        // goes through the stream, which ends its tracking.
        let tracked = !self
            .spilled_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        if tracked || self.spilled(shardruns::Kind::Slots) {
            let needs_stream = {
                let spilled = self.spilled_slots.lock().unwrap_or_else(|e| e.into_inner());
                match spilled.min_account() {
                    None => {
                        drop(spilled);
                        self.runs().forget(shardruns::Kind::Slots);
                        false
                    }
                    Some(min_acct) => frontier.is_none_or(|f| f.covers_account(&min_acct)),
                }
            };
            if needs_stream {
                return self.flush_ordered_streaming(frontier);
            }
        }
        let bound = self.order_bound();
        let (mut jobs, mut undo) = {
            let mut buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
            buf.keep_above = self.shard_build;
            buf.bound = bound;
            if buf.rows.is_empty() && buf.cursors.is_empty() {
                return Ok(());
            }
            buf.take_with_undo(frontier)
        };
        if jobs.is_empty() {
            return self.spill_slots_over_bound(frontier);
        }
        // a prebuild completion of an account whose slots are in a run waits until they are back
        // in the buffer and written, so the storage trie is never built from `chain.mdbx` before
        // the spilled slots are settled
        if self.shard_build && jobs.last().is_some_and(|j| !j.complete.is_empty()) {
            let later: Vec<_> = {
                let spilled = self.spilled_slots.lock().unwrap_or_else(|e| e.into_inner());
                if spilled.is_empty() {
                    Vec::new()
                } else if let Some(last) = jobs.last_mut() {
                    let (done, later): (Vec<_>, Vec<_>) = std::mem::take(&mut last.complete)
                        .into_iter()
                        .partition(|(ha, ..)| !spilled.has_account(ha));
                    last.complete = done;
                    later
                } else {
                    Vec::new()
                }
            };
            if !later.is_empty() {
                self.order
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .complete
                    .extend(later);
            }
        }
        if let (Some(u), Some(last)) = (undo.as_mut(), jobs.last()) {
            u.complete = last.complete.clone();
        }
        #[cfg(test)]
        for job in &jobs {
            self.note_slot_writes(job);
        }
        let written = if self.held_flush_fails() {
            Err(StoreError("held storage slots not written (test)".into()))
        } else if self.behind && self.writer.is_some() {
            self.forget_root();
            let mut sent = Ok(());
            for job in jobs {
                sent = match &self.writer {
                    Some(w) => w.send(Job::Slots(job)),
                    None => Err(StoreError("no slot writer".into())),
                };
                if sent.is_err() {
                    break;
                }
            }
            sent
        } else {
            self.commit_slot_jobs(jobs)
        };
        if written.is_err() {
            // nothing of this flush is committed (or taken by the writer): hold it again
            if let Some(u) = undo {
                self.order
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .restore(u);
            }
            return written;
        }
        self.spill_slots_over_bound(frontier)
    }

    #[cfg(test)]
    fn note_slot_writes(&self, job: &SlotJob) {
        let mut log = self
            .slot_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (acct, slots, _) in &job.sets {
            for (slot, _) in slots {
                log.push(slot_key(acct, slot));
            }
        }
    }

    fn dispatch_slot_job(&self, job: SlotJob) -> R<()> {
        #[cfg(test)]
        self.note_slot_writes(&job);
        if self.held_flush_fails() {
            return Err(StoreError("held storage slots not written (test)".into()));
        }
        #[cfg(test)]
        {
            let slots: usize = job.sets.iter().map(|(_, s, _)| s.len()).sum();
            self.peak_stream_job_slots
                .fetch_max(slots, std::sync::atomic::Ordering::Relaxed);
        }
        if self.behind && self.writer.is_some() {
            self.forget_root();
            match &self.writer {
                Some(w) => w.send(Job::Slots(job)),
                None => Err(StoreError("no slot writer".into())),
            }
        } else {
            let seq = self.release.note_job();
            self.commit_slot_jobs(vec![job])?;
            self.release.committed(seq);
            Ok(())
        }
    }

    /// Streams spilled slots below `frontier` (all when `None`) shard-by-shard, merged in key
    /// order with the bounded in-memory `OrderBuf` slice below `frontier`, emitting one
    /// `ORDER_CHUNK_BYTES` [`SlotJob`] at a time to the writer or commit loop.
    fn flush_ordered_streaming(&self, frontier: Option<SlotFrontier>) -> R<()> {
        let (live_spilled, streamed) = {
            let spilled = self.spilled_slots.lock().unwrap_or_else(|e| e.into_inner());
            (spilled.snapshot_below(frontier), spilled.streamed())
        };
        let max_shard = frontier.map_or(0xff, |f| f.acct[0]);
        let shards = {
            let mut runs = self.runs();
            runs.reset_consumed();
            runs.shards_up_to(shardruns::Kind::Slots, max_shard)
        };
        let shard_list = shards.clone();
        let mut scheduled = HashSet::<u8>::new();
        #[cfg(test)]
        self.release.streaming.store(true, Ordering::Relaxed);

        let (mem_rows, mut mem_cursors, answers, forget, roots, done_complete) = {
            let mut buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
            buf.keep_above = self.shard_build;
            buf.bound = self.order_bound();
            let mem_rows: BTreeMap<[u8; 64], U256> = match frontier {
                Some(f) => {
                    let rest = buf.rows.split_off(&f.key());
                    std::mem::replace(&mut buf.rows, rest)
                }
                None => std::mem::take(&mut buf.rows),
            };
            buf.bytes = buf
                .bytes
                .saturating_sub(mem_rows.len().saturating_mul(SLOT_BUF_BYTES));
            let mem_cursors: BTreeMap<B256, Option<B256>> = match frontier {
                Some(f) => {
                    let mut rest = buf.cursors.split_off(&f.acct);
                    let mut taken = std::mem::take(&mut buf.cursors);
                    if f.slot > B256::ZERO && !buf.has_account_rows(&f.acct) {
                        if let Some(c) = rest.remove(&f.acct) {
                            taken.insert(f.acct, c);
                        }
                    }
                    buf.cursors = rest;
                    taken
                }
                None => std::mem::take(&mut buf.cursors),
            };
            let answers = std::mem::take(&mut buf.answers);
            let forget = std::mem::take(&mut buf.forget);
            let roots = std::mem::take(&mut buf.roots);
            let spilled = self.spilled_slots.lock().unwrap_or_else(|e| e.into_inner());
            let (done, later): (Vec<_>, Vec<_>) = std::mem::take(&mut buf.complete)
                .into_iter()
                .partition(|(ha, ..)| {
                    !buf.has_account_rows(ha)
                        && !(frontier.is_some_and(|f| !f.covers_account(ha))
                            && spilled.has_account(ha))
                });
            buf.complete = later;
            (mem_rows, mem_cursors, answers, forget, roots, done)
        };

        // Snapshot small metadata for rollback; `mem_rows` is borrowed during streaming so it stays
        // intact with zero extra allocation and can be restored on any read or dispatch error.
        let undo_cursors: Vec<(B256, Option<B256>)> =
            mem_cursors.iter().map(|(&a, &c)| (a, c)).collect();
        let mut undo_answers = answers.clone();
        let mut undo_forget = forget.clone();
        let undo_roots = roots.clone();
        let mut undo_complete = done_complete.clone();
        let mut meta_sent = false;

        struct SpillStream<'a> {
            state: &'a SnapState,
            shards: std::vec::IntoIter<u8>,
            cur: Option<(u8, shardruns::ShardIter)>,
            live_spilled: BTreeMap<B256, u64>,
            frontier: Option<SlotFrontier>,
            streamed: Option<(B256, B256)>,
        }

        impl Iterator for SpillStream<'_> {
            type Item = R<([u8; 64], U256)>;

            fn next(&mut self) -> Option<Self::Item> {
                loop {
                    if let Some((_shard, iter)) = self.cur.as_mut() {
                        // Keys come out of ShardIter in strictly ascending order: stop at the
                        // frontier without popping or draining the remainder of the shard, and
                        // park the iterator so the next flush resumes from this exact position.
                        if let Some(f) = self.frontier {
                            if iter.peek_key().is_some_and(|k| k >= f.key().as_slice()) {
                                if let Some((sh, it)) = self.cur.take() {
                                    self.state.runs().park_shard(shardruns::Kind::Slots, sh, it);
                                }
                                continue;
                            }
                        }
                        match iter.next() {
                            Some(Ok((k, v, seq))) => {
                                let Ok(key) = <[u8; 64]>::try_from(k.as_slice()) else {
                                    return Some(Err(StoreError("shard run: slot key".into())));
                                };
                                let acct = B256::from_slice(&key[..32]);
                                if self.frontier.is_some_and(|f| key >= f.key()) {
                                    continue;
                                }
                                if let Some((sa, ss)) = self.streamed {
                                    let slot = B256::from_slice(&key[32..]);
                                    if acct == sa && slot < ss {
                                        continue;
                                    }
                                }
                                if self
                                    .live_spilled
                                    .get(&acct)
                                    .is_none_or(|&min_seq| seq < min_seq)
                                {
                                    continue;
                                }
                                return Some(Ok((key, U256::from_be_slice(&v))));
                            }
                            Some(Err(e)) => return Some(Err(SnapState::run_err(e))),
                            None => {
                                if let Some((sh, it)) = self.cur.take() {
                                    // Keep the exhausted frontier-shard iterator parked with its
                                    // max_seq so later flushes do not reopen already-consumed runs.
                                    if self.frontier.is_some_and(|f| sh == f.acct[0]) {
                                        self.state.runs().park_shard(
                                            shardruns::Kind::Slots,
                                            sh,
                                            it,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    let shard = self.shards.next()?;
                    let mut lo = [0u8; 32];
                    lo[0] = shard;
                    let mut hi = [0xffu8; 32];
                    hi[0] = shard;
                    if self
                        .live_spilled
                        .range(B256::from(lo)..=B256::from(hi))
                        .next()
                        .is_none()
                    {
                        continue;
                    }
                    match self
                        .state
                        .runs()
                        .take_or_open_shard(shardruns::Kind::Slots, shard)
                    {
                        Ok(iter) => self.cur = Some((shard, iter)),
                        Err(e) => return Some(Err(SnapState::run_err(e))),
                    }
                }
            }
        }

        struct MergedSlots<'a> {
            spill: std::iter::Peekable<SpillStream<'a>>,
            mem: std::iter::Peekable<std::collections::btree_map::Iter<'a, [u8; 64], U256>>,
        }

        impl Iterator for MergedSlots<'_> {
            type Item = R<([u8; 64], U256)>;

            fn next(&mut self) -> Option<Self::Item> {
                match (self.spill.peek(), self.mem.peek()) {
                    (Some(Err(_)), _) => self.spill.next(),
                    (Some(Ok((sk, _))), Some((mk, _))) => match (*mk).cmp(sk) {
                        std::cmp::Ordering::Less => self.mem.next().map(|(&k, &v)| Ok((k, v))),
                        std::cmp::Ordering::Greater => self.spill.next(),
                        std::cmp::Ordering::Equal => {
                            // In-memory OrderBuf row is newer than any spilled copy.
                            let _ = self.spill.next();
                            self.mem.next().map(|(&k, &v)| Ok((k, v)))
                        }
                    },
                    (Some(Ok(_)), None) => self.spill.next(),
                    (None, Some(_)) => self.mem.next().map(|(&k, &v)| Ok((k, v))),
                    (None, None) => None,
                }
            }
        }

        let stream_res: R<u64> = (|| {
            let mut merged = MergedSlots {
                spill: SpillStream {
                    state: self,
                    shards: shards.into_iter(),
                    cur: None,
                    live_spilled,
                    frontier,
                    streamed,
                }
                .peekable(),
                mem: mem_rows.iter().peekable(),
            }
            .peekable();

            let chunk_limit = self.order_chunk_bytes();
            let mut first_meta = Some((answers, forget, roots));
            let mut sets: Vec<SlotSet> = Vec::new();
            let mut defer: HashSet<B256> = HashSet::new();
            let mut chunk_bytes = 0usize;
            let mut flushed_count = 0u64;
            let mut highest_shard = None::<u8>;

            while let Some(item) = merged.next() {
                let (k, val) = item?;
                let acct = B256::from_slice(&k[..32]);
                highest_shard = Some(highest_shard.map_or(acct[0], |h| h.max(acct[0])));
                let hs = B256::from_slice(&k[32..]);
                match sets.last_mut() {
                    Some((a, slots, _)) if *a == acct => slots.push((hs, val)),
                    _ => sets.push((acct, vec![(hs, val)], None)),
                }
                chunk_bytes += SLOT_BUF_BYTES;
                flushed_count += 1;

                if chunk_bytes >= chunk_limit {
                    if let Some(peeked) = merged.peek() {
                        if peeked.is_err() {
                            if let Some(Err(e)) = merged.next() {
                                return Err(e);
                            }
                        }
                        let next_acct = match merged.peek() {
                            Some(Ok((nk, _))) => Some(B256::from_slice(&nk[..32])),
                            _ => None,
                        };
                        for (a, _, next_cursor) in &mut sets {
                            if next_acct == Some(*a) {
                                defer.insert(*a);
                            } else {
                                *next_cursor = mem_cursors.remove(a).flatten();
                            }
                        }
                        let mut job =
                            OrderBuf::job(std::mem::take(&mut sets), std::mem::take(&mut defer));
                        let had_meta = if let Some((a, f, r)) = first_meta.take() {
                            job.answers = a;
                            job.forget = f;
                            job.roots = r;
                            true
                        } else {
                            false
                        };
                        self.dispatch_slot_job(job)?;
                        if had_meta {
                            meta_sent = true;
                        }
                        if let Some(high) = highest_shard {
                            let after_job = self.release.next_job.load(Ordering::Relaxed);
                            let mut to_schedule = Vec::new();
                            for shard in shard_list.iter().copied().filter(|sh| *sh < high) {
                                if scheduled.contains(&shard) {
                                    continue;
                                }
                                let finished = match frontier {
                                    None => true,
                                    Some(f) => shard < f.acct[0],
                                };
                                if !finished {
                                    continue;
                                }
                                scheduled.insert(shard);
                                to_schedule.push(shard);
                            }
                            self.release.schedule_shards(&to_schedule, after_job);
                            // a row read ahead of this job is above `k`, so its segment stays
                            self.release.schedule_segments(&k, after_job);
                            self.release.release_committed();
                        }
                        chunk_bytes = 0;
                    }
                }
            }

            for (a, _, next_cursor) in &mut sets {
                *next_cursor = mem_cursors.remove(a).flatten();
            }
            for (a, cursor) in mem_cursors {
                sets.push((a, Vec::new(), cursor));
            }
            if !sets.is_empty() || first_meta.is_some() || !done_complete.is_empty() {
                let mut job = OrderBuf::job(sets, defer);
                let had_meta = if let Some((a, f, r)) = first_meta.take() {
                    job.answers = a;
                    job.forget = f;
                    job.roots = r;
                    true
                } else {
                    false
                };
                job.complete = done_complete;
                self.dispatch_slot_job(job)?;
                if had_meta {
                    meta_sent = true;
                }
            }
            Ok(flushed_count)
        })();

        let flushed_count = match stream_res {
            Ok(n) => n,
            Err(e) => {
                #[cfg(test)]
                self.release.streaming.store(false, Ordering::Relaxed);
                // Restore taken OrderBuf entries so newer in-memory overwrites survive any error
                // and win over spilled runs on retry. SpilledSlots and run files stay intact.
                let mut buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
                for (k, v) in mem_rows {
                    buf.restore_row(k, v);
                }
                for (a, c) in undo_cursors {
                    buf.cursors.entry(a).or_insert(c);
                }
                if !meta_sent {
                    undo_answers.extend(std::mem::take(&mut buf.answers));
                    buf.answers = undo_answers;
                    undo_forget.extend(std::mem::take(&mut buf.forget));
                    buf.forget = undo_forget;
                    for (k, v) in undo_roots {
                        buf.roots.entry(k).or_insert(v);
                    }
                }
                undo_complete.extend(std::mem::take(&mut buf.complete));
                buf.complete = undo_complete;
                return Err(e);
            }
        };

        {
            let mut buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
            buf.flushed_slots = buf.flushed_slots.saturating_add(flushed_count);
        }

        let (empty, frontier_shard_empty) = {
            let mut spilled = self.spilled_slots.lock().unwrap_or_else(|e| e.into_inner());
            spilled.remove_below(frontier);
            (
                spilled.is_empty(),
                frontier.is_some_and(|f| !spilled.has_shard(f.acct[0])),
            )
        };
        // Unlink only after the slot jobs of this flush are committed. Snapshot the run
        // sequences now, before later spills of the same shard, and let the writer (or this
        // thread, when the jobs were committed inline) remove those files.
        let after_job = self.release.next_job.load(Ordering::Relaxed);
        let mut to_schedule = Vec::new();
        for shard in &shard_list {
            if scheduled.contains(shard) {
                continue;
            }
            let finished = match frontier {
                None => true,
                Some(f) if *shard < f.acct[0] => true,
                Some(f) if *shard == f.acct[0] => frontier_shard_empty || empty,
                Some(_) => false,
            };
            if !finished {
                continue;
            }
            to_schedule.push(*shard);
        }
        self.release.schedule_shards(&to_schedule, after_job);
        self.release.schedule_segments(&[0xff; 64], after_job);
        let _ = (empty, frontier_shard_empty);
        #[cfg(test)]
        self.release.streaming.store(false, Ordering::Relaxed);
        self.release.release_committed();
        self.spill_slots_over_bound(frontier)
    }

    /// Moves held slots of accounts at or above the frontier into sorted runs when they pass
    /// the byte bound. Their cursors stay held until the slots are written.
    fn spill_slots_over_bound(&self, frontier: Option<SlotFrontier>) -> R<()> {
        let Some(f) = frontier else {
            if self.shard_build {
                self.runs().forget(shardruns::Kind::Slots);
                self.spilled_slots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
            }
            return Ok(());
        };
        if !self.shard_build {
            return Ok(());
        }
        let rows: Vec<(Vec<u8>, Vec<u8>)> = {
            let buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
            if buf.bytes <= self.order_bound() {
                return Ok(());
            }
            buf.rows
                .range(f.key()..)
                .map(|(k, v)| (k.to_vec(), v.to_be_bytes::<32>().to_vec()))
                .collect()
        };
        if rows.is_empty() {
            return Ok(());
        }
        let seq = {
            let mut runs = self.runs();
            runs.spill(self.env.path(), shardruns::Kind::Slots, &rows)
                .map_err(Self::run_err)?;
            runs.last_seq()
        };
        let mut spilled = self.spilled_slots.lock().unwrap_or_else(|e| e.into_inner());
        let mut buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
        for (k, _) in &rows {
            let Ok(key) = <[u8; 64]>::try_from(k.as_slice()) else {
                return Err(StoreError("shard run: slot key".into()));
            };
            if buf.rows.remove(&key).is_some() {
                buf.bytes = buf.bytes.saturating_sub(SLOT_BUF_BYTES);
            }
            spilled.insert_account(B256::from_slice(&key[..32]), seq);
        }
        Ok(())
    }

    /// Commits `jobs` in order, one transaction per job, as the writer does.
    fn commit_slot_jobs(&self, jobs: Vec<SlotJob>) -> R<()> {
        for j in &jobs {
            self.forget_root();
            let tx = self.env.write().map_err(db)?;
            tx.del(T::Meta, trierows::TRIEROOT_KEY).map_err(db)?;
            for (k, r) in &j.roots {
                tx.put(T::SnapProgress, k, r.as_slice()).map_err(db)?;
            }
            forget_tries(&tx, &j.forget).map_err(db)?;
            let added = write_slots(&tx, &j.answers, &j.sets, &self.slots_held, &j.defer_cursor)
                .map_err(db)?;
            tx.commit().map_err(db)?;
            add_slots(&self.slots_held, added);
            if let Some(p) = &self.pre {
                for (ha, gen, depth, upto) in &j.complete {
                    p.complete(*ha, *gen, *depth, *upto);
                }
            }
        }
        Ok(())
    }

    /// A write transaction with the pending roots written.
    fn write(&self) -> R<Wr<'_>> {
        self.write_after(self.settle())
    }

    /// [`Self::write`] for a write that does not read storage slots (accounts, account ranges,
    /// codes). While slots are held for key order, the held accounts at or above the frontier stay
    /// held, so they are still written in key order; the jobs already handed to the writer are
    /// still waited for, so this write comes after them.
    fn write_keep_order(&self) -> R<Wr<'_>> {
        if !self.ordering_slots() {
            return self.write();
        }
        let written = match &self.writer {
            Some(w) => w.settle(false),
            None => Ok(()),
        };
        self.write_after(written)
    }

    /// The write transaction of [`Self::write`], once `settled` says the writes before it are done.
    fn write_after(&self, settled: R<()>) -> R<Wr<'_>> {
        settled?;
        self.forget_root();
        self.below.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let tx = self.env.write().map_err(db)?;
        // a row of the state may change in this transaction: the trie rows are no longer known to be
        // those of the root (set again by `finish_root`; a cursor write that is no state row, as
        // `set_verified`, goes through `txn_keep`)
        tx.del(T::Meta, trierows::TRIEROOT_KEY).map_err(db)?;
        let pending = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        for (k, r) in &pending {
            tx.put(T::SnapProgress, k, r.as_slice()).map_err(db)?;
        }
        let forget = std::mem::take(&mut *self.forget.lock().unwrap_or_else(|e| e.into_inner()));
        forget_tries(&tx, &forget).map_err(db)?;
        Ok(tx)
    }

    fn forget_root(&self) {
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Logs how long the sync thread waited for the slot writer since the storage phase began.
    fn log_writer_waits(&self) {
        let [(budget, bw), (queue, qw), (settle, sw)] =
            self.writer.as_ref().map_or([(0, 0); 3], Writer::waits);
        let secs = |ns: u64| Duration::from_nanos(ns).as_secs_f64();
        eprintln!(
            "snap: storage writer waits: budget {:.3} s ({bw} waits), queue {:.3} s ({qw} waits), settle {:.3} s ({sw} calls)",
            secs(budget),
            secs(queue),
            secs(settle),
        );
    }

    /// Waits until the slots handed to the writer are committed: every other write, and every read
    /// that needs the slots, comes after them.
    fn settle(&self) -> R<()> {
        // held rows first: they were handed over before anything that settles now
        let bulk = self.flush_bulk_held();
        let held = self.flush_ordered(None);
        let written = match &self.writer {
            Some(w) => w.settle(false),
            None => Ok(()),
        };
        let res = bulk.and(held).and(written);
        if res.is_err() {
            self.forget_wanted_codes();
        }
        res
    }

    /// The large accounts of the download (at least [`LARGE_ANSWERS`] answers), each with the number
    /// of leading nibbles its storage trie is built in parts by: parts of about 8,000 slots, 16 to
    /// 4,096 of them.
    fn large(&self) -> BTreeMap<B256, usize> {
        self.answers
            .iter()
            .map(|(a, n)| (*a, parts_depth(*n)))
            .filter(|(_, d)| *d > 0)
            .collect()
    }

    /// The storage cursor of `acct` in memory: `next` to go on from, `None` when done.
    fn cursor_to(&mut self, acct: B256, next: Option<B256>) {
        self.progress.storage_next.insert(acct, next);
        match next {
            Some(o) => {
                self.partial.insert(acct, o);
            }
            None => {
                self.partial.remove(&acct);
            }
        }
    }

    fn txn(&self, f: impl FnOnce(&Wr) -> Result<(), MdbxError>) -> R<()> {
        let tx = self.write()?;
        f(&tx).map_err(db)?;
        tx.commit().map_err(db)
    }

    /// [`Self::txn`] through [`Self::write_keep_order`].
    fn txn_keep_order(&self, f: impl FnOnce(&Wr) -> Result<(), MdbxError>) -> R<()> {
        let tx = self.write_keep_order()?;
        f(&tx).map_err(db)?;
        tx.commit().map_err(db)
    }

    /// [`Self::txn`] for a write that changes no row of the state: the root that was computed and the
    /// mark on the trie rows stay good.
    fn txn_keep(&self, f: impl FnOnce(&Wr) -> Result<(), MdbxError>) -> R<()> {
        let built = *self.built.lock().unwrap_or_else(|e| e.into_inner());
        let marked = self
            .env
            .read()
            .map_err(db)?
            .get(T::Meta, trierows::TRIEROOT_KEY)
            .map_err(db)?;
        let tx = self.write()?;
        f(&tx).map_err(db)?;
        if let Some(m) = marked {
            tx.put(T::Meta, trierows::TRIEROOT_KEY, &m).map_err(db)?;
        }
        tx.commit().map_err(db)?;
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = built;
        Ok(())
    }

    fn clear_heal_tx(tx: &Wr) -> Result<(), MdbxError> {
        let end = prefix_end(&[2u8]);
        tx.del_range(T::SnapProgress, &[2u8], end.as_deref())?;
        tx.del(T::SnapProgress, HEAL_FRONT)
    }

    fn write_progress(&self, tx: &Wr, p: &Progress) -> Result<(), MdbxError> {
        tx.put(T::SnapProgress, PROGRESS_KEY, &enc_progress(p))?;
        tx.put(
            T::SnapProgress,
            ACCOUNT_RANGES,
            &enc_account_ranges(&p.account_ranges),
        )
    }

    fn scan(
        &self,
        t: T,
        from: Vec<u8>,
        end: Option<Vec<u8>>,
        failed: &Rc<Cell<bool>>,
    ) -> Scan<'_, '_> {
        Scan::new(&self.env, t, from, end, failed.clone())
    }

    fn account_rows(&self, failed: &Rc<Cell<bool>>) -> impl Iterator<Item = (B256, Account)> + '_ {
        // stored accounts and accounts still held for key order, merged in key order
        self.merged_accounts(B256::ZERO, failed, None).into_iter()
    }

    /// Streams all accounts (MDBX merged with held and spilled rows, matching [`Self::merged_accounts`]
    /// precedence: MDBX > held > spilled) in paged chunks without materializing the full table.
    fn for_each_account(&self, mut f: impl FnMut(B256, Account)) -> R<()> {
        let mut overlay: BTreeMap<B256, Account> = {
            let b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
            b.accounts
                .rows
                .iter()
                .map(|(h, a)| (*h, a.clone()))
                .collect()
        };
        for (h, a) in self.spilled_account_rows(B256::ZERO)? {
            overlay.entry(h).or_insert(a);
        }
        #[cfg(test)]
        let overlay_len = overlay.len();
        #[cfg(test)]
        let mut mdb_seen = 0usize;
        let mut overlay_iter = overlay.into_iter().peekable();
        let failed = Rc::new(Cell::new(false));
        let scan = self
            .scan(T::HashedAccounts, Vec::new(), None, &failed)
            .paged(STORAGE_SCAN_PAGE);
        for (k, v) in scan {
            #[cfg(test)]
            {
                mdb_seen += 1;
            }
            let Ok(ha) = B256::try_from(k.as_slice()) else {
                continue;
            };
            let acc = match Account::decode(&mut &v[..]) {
                Ok(a) => a,
                Err(_) => {
                    failed.set(true);
                    continue;
                }
            };
            while overlay_iter.peek().is_some_and(|(oh, _)| *oh < ha) {
                if let Some((oh, oa)) = overlay_iter.next() {
                    f(oh, oa);
                }
            }
            if overlay_iter.peek().is_some_and(|(oh, _)| *oh == ha) {
                let _ = overlay_iter.next();
            }
            f(ha, acc);
        }
        for (oh, oa) in overlay_iter {
            f(oh, oa);
        }
        #[cfg(test)]
        self.peak_account_scan_rows.fetch_max(
            mdb_seen.min(STORAGE_SCAN_PAGE) + overlay_len,
            std::sync::atomic::Ordering::Relaxed,
        );
        let _ = self.env.release_pages();
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        Ok(())
    }

    fn account(&self, ha: &B256) -> R<Option<Account>> {
        if let Some(a) = self
            .bulk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accounts
            .rows
            .get(ha)
        {
            return Ok(Some(a.clone()));
        }
        if let Some(a) = self.spilled_account(ha)? {
            return Ok(Some(a));
        }
        let rd = self.read().map_err(db)?;
        match rd
            .get_with(T::HashedAccounts, ha.as_slice(), dec_account)
            .map_err(db)?
        {
            Some(Ok(a)) => Ok(Some(a)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    /// Flat state rows scanned from the store during the last heal pass.
    pub fn heal_rows_scanned(&self) -> u64 {
        self.rows_scanned.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Subtree checks answered in O(1) by the in-memory subtree hash index during the last heal pass.
    pub fn heal_index_hits(&self) -> u64 {
        self.index_hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the cached subtree root for `(acct, under)` from the in-memory subtree index, if any.
    pub fn cached_subtree_root(&self, acct: Option<B256>, under: &HealNibbles) -> Option<B256> {
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(acct, under)
    }

    /// Deletes the slots of `ha`, in transactions of at most 100,000 rows.
    fn delete_slots(&self, ha: &B256) -> R<()> {
        self.touch(ha);
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate(Some(*ha), &HealNibbles::default());
        let end = prefix_end(ha.as_slice());
        self.settle()?;
        self.txn(|tx| forget_roots(tx, Some(*ha), &HealNibbles::default()))?;
        loop {
            self.forget_root();
            let tx = self.env.write().map_err(db)?;
            tx.del(T::Meta, trierows::TRIEROOT_KEY).map_err(db)?;
            let rows = tx
                .range_limit(T::HashedStorages, ha.as_slice(), end.as_deref(), 100_000)
                .map_err(db)?;
            if rows.is_empty() {
                self.subtree_index
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .invalidate(Some(*ha), &HealNibbles::default());
                return Ok(());
            }
            let removed = rows.len();
            if removed < 100_000 {
                tx.del_range(T::HashedStorages, ha.as_slice(), end.as_deref())
                    .map_err(db)?;
            } else {
                let last = &rows[removed - 1].0;
                let stop = [last.as_slice(), &[0]].concat();
                tx.del_range(T::HashedStorages, ha.as_slice(), Some(&stop))
                    .map_err(db)?;
            }
            tx.commit().map_err(db)?;
            sub_slots(&self.slots_held, removed);
        }
    }

    fn drop_account(&mut self, ha: &B256) -> R<()> {
        self.touch_acct(ha);
        self.delete_slots(ha)?;
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate_account_key(ha);
        self.partial.remove(ha);
        self.progress.storage_next.remove(ha);
        self.txn(|tx| {
            forget_roots(tx, None, &HealNibbles::unpack(ha))?;
            tx.del(T::HashedAccounts, ha.as_slice())?;
            tx.del(T::SnapProgress, &dkey(ha))?;
            tx.del(T::SnapProgress, &skey(ha))
        })
    }

    fn forget_storage(&mut self, ha: &B256) -> R<()> {
        self.delete_slots(ha)?;
        self.partial.remove(ha);
        self.progress.storage_next.remove(ha);
        self.txn(|tx| tx.del(T::SnapProgress, &skey(ha)))
    }

    /// Rows of the whole state read from one MDBX snapshot (`rd`): accounts and slots, for
    /// [`Self::state_root_of`] and snapshot-consistent verification against a live writer.
    pub fn state_root_of_rd(rd: &Rd<'_>) -> R<B256> {
        let failed = Rc::new(Cell::new(false));
        let accounts = Scan::new_in(rd, T::HashedAccounts, Vec::new(), None, failed.clone())
            .filter_map(|(k, v)| {
                Some((
                    B256::try_from(k.as_slice()).ok()?,
                    Account::decode(&mut &v[..]).ok()?,
                ))
            });
        let storage = Scan::new_in(rd, T::HashedStorages, Vec::new(), None, failed.clone())
            .filter_map(|(k, v)| {
                (v.len() <= 32).then(|| {
                    Some((
                        B256::try_from(k.get(..32)?).ok()?,
                        B256::try_from(k.get(32..64)?).ok()?,
                        U256::from_be_slice(&v),
                    ))
                })?
            });
        let root = state_root_sorted(accounts, storage);
        if failed.get() {
            return Err(StoreError("a read of the state tables failed".into()));
        }
        Ok(root)
    }

    /// Rows of the whole state: accounts and slots, for [`Backend::root`] and the install check.
    /// Opens a single read transaction so accounts and storage belong to one consistent snapshot.
    pub fn state_root_of(env: &Env) -> R<B256> {
        let rd = env.read().map_err(|e| StoreError(e.to_string()))?;
        Self::state_root_of_rd(&rd)
    }

    /// The accounts whose balance is above 2^256 (their addresses are asked for at the install).
    /// Streams the account table and keeps only the wide hashes. An account row that does not
    /// decode is an error, as it is for [`Self::for_each_account`].
    pub fn wide_accounts(&self) -> R<Vec<B256>> {
        let mut out = Vec::new();
        self.for_each_account(|h, a| {
            if a.balance.is_wide() {
                out.push(h);
            }
        })?;
        Ok(out)
    }

    /// Every code held.
    pub fn codes(&self) -> R<BTreeMap<B256, Bytes>> {
        let failed = Rc::new(Cell::new(false));
        let out = self
            .scan(T::Bytecodes, Vec::new(), None, &failed)
            .filter_map(|(k, v)| {
                let h = B256::try_from(k.as_slice()).ok()?;
                Some((h, Bytes::from(coderec::decode(&h, &v).ok()?)))
            })
            .collect();
        if failed.get() {
            return Err(StoreError("a read of the codes failed".into()));
        }
        Ok(out)
    }

    /// Rows held: accounts, slots, codes.
    pub fn counts(&self) -> R<(usize, usize, usize)> {
        self.settle()?;
        let slots = {
            let cached = *self.slots_held.lock().unwrap_or_else(|e| e.into_inner());
            match cached {
                Some(n) => n,
                None => {
                    let rd = self.read().map_err(db)?;
                    let n = rd.hs_logical_entries().map_err(db)?;
                    *self.slots_held.lock().unwrap_or_else(|e| e.into_inner()) = Some(n);
                    n
                }
            }
        };
        let rd = self.read().map_err(db)?;
        Ok((
            rd.entries(T::HashedAccounts).map_err(db)?,
            slots,
            rd.entries(T::Bytecodes).map_err(db)?,
        ))
    }
}

fn note_line(name: &str) -> bool {
    name.contains("progress") || name.starts_with("storage:") || name.starts_with("heal:")
}

/// The log line of phase `name`: the unix time in ms, and how long the phase before it took
/// (`at` holds that phase and its start; a progress line is reported against the phase it is in
/// and does not end it).
fn phase_line(name: &str, at: &mut Option<(String, Instant)>) -> String {
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut line = format!("snap: phase {name} (at {unix_ms} ms");
    match at.as_ref() {
        Some((prev, t)) if note_line(name) => {
            line.push_str(&format!(", {prev} for {} ms", t.elapsed().as_millis()));
        }
        Some((prev, t)) => {
            line.push_str(&format!(", {prev} took {} ms", t.elapsed().as_millis()));
        }
        None => {}
    }
    line.push(')');
    if !note_line(name) {
        // a long line (a heal pass) names the phase by its first words
        let short: String = name
            .split(':')
            .next()
            .unwrap_or(name)
            .chars()
            .take(40)
            .collect();
        *at = Some((short, Instant::now()));
    }
    line
}

/// One source of the storage-batch account scan, advanced one account at a time.
struct StoredHead<'a> {
    scan: Scan<'a, 'a>,
    head: Option<(B256, Account)>,
    done: bool,
}

impl StoredHead<'_> {
    fn fill(&mut self, failed: &Rc<Cell<bool>>) {
        while self.head.is_none() && !self.done {
            let Some((k, v)) = self.scan.next() else {
                self.done = true;
                break;
            };
            let Ok(ha) = B256::try_from(k.as_slice()) else {
                continue;
            };
            match Account::decode(&mut &v[..]) {
                Ok(a) => self.head = Some((ha, a)),
                Err(_) => failed.set(true),
            }
        }
    }
}

/// Held accounts from a start key, one row per lock of the held rows.
struct HeldHead {
    /// Inclusive lower bound of the next held row. `None` once the key space is exhausted.
    next: Option<B256>,
    head: Option<(B256, Account)>,
    done: bool,
}

/// Live spilled accounts from a start key, streamed shard by shard.
struct SpilledHead {
    stream: Option<shardruns::RunsFrom>,
    head: Option<(B256, Account)>,
    done: bool,
}

fn key_after(h: B256) -> Option<B256> {
    let mut b = h.0;
    for i in (0..32).rev() {
        if b[i] != 0xff {
            b[i] += 1;
            b[i + 1..].fill(0);
            return Some(B256::from(b));
        }
    }
    None
}

/// Accounts stored, held, and spilled, merged in key order from `from`.
///
/// Same precedence as [`SnapState::merged_accounts`]: a stored row wins over a held row, and a
/// held row wins over a spilled row. The scan keeps one account per source, plus the read buffer
/// of the shard runs of one shard, and stops when the caller stops.
struct StorageAccountScan<'a> {
    state: &'a SnapState,
    failed: Rc<Cell<bool>>,
    stored: StoredHead<'a>,
    held: HeldHead,
    spilled: SpilledHead,
}

impl StorageAccountScan<'_> {
    fn fill_held(&mut self) {
        while self.held.head.is_none() && !self.held.done {
            let Some(from) = self.held.next else {
                self.held.done = true;
                break;
            };
            let found = {
                let b = self.state.bulk.lock().unwrap_or_else(|e| e.into_inner());
                b.accounts
                    .rows
                    .range(from..)
                    .next()
                    .map(|(h, a)| (*h, a.clone()))
            };
            match found {
                Some((h, a)) => {
                    self.held.next = key_after(h);
                    self.held.head = Some((h, a));
                }
                None => self.held.done = true,
            }
        }
    }

    fn fill_spilled(&mut self) {
        while self.spilled.head.is_none() && !self.spilled.done {
            let Some(stream) = self.spilled.stream.as_mut() else {
                self.spilled.done = true;
                break;
            };
            match stream.next() {
                Some(Ok((k, v))) => {
                    let Ok(h) = B256::try_from(k.as_slice()) else {
                        continue;
                    };
                    let live = self
                        .state
                        .spilled_accounts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains(&h);
                    if !live {
                        continue;
                    }
                    #[cfg(test)]
                    self.state
                        .storage_scan_spilled_decoded
                        .fetch_add(1, Ordering::Relaxed);
                    match dec_account(&v) {
                        Ok(a) => self.spilled.head = Some((h, a)),
                        Err(_) => {
                            // A spilled row that does not decode drops the spilled rows, as
                            // `spilled_account_rows` did, and the caller reports the failure.
                            self.failed.set(true);
                            self.spilled.done = true;
                            self.spilled.stream = None;
                        }
                    }
                }
                Some(Err(_)) => {
                    self.failed.set(true);
                    self.spilled.done = true;
                    self.spilled.stream = None;
                }
                None => {
                    self.spilled.done = true;
                    self.spilled.stream = None;
                }
            }
        }
    }
}

impl Iterator for StorageAccountScan<'_> {
    type Item = (B256, Account);

    fn next(&mut self) -> Option<Self::Item> {
        self.stored.fill(&self.failed);
        self.fill_held();
        self.fill_spilled();
        let stored_k = self.stored.head.as_ref().map(|(h, _)| *h);
        let held_k = self.held.head.as_ref().map(|(h, _)| *h);
        let spilled_k = self.spilled.head.as_ref().map(|(h, _)| *h);
        let min = [stored_k, held_k, spilled_k].into_iter().flatten().min()?;
        if stored_k == Some(min) {
            let row = self.stored.head.take();
            if held_k == Some(min) {
                self.held.head = None;
            }
            if spilled_k == Some(min) {
                self.spilled.head = None;
            }
            return row;
        }
        if held_k == Some(min) {
            let row = self.held.head.take();
            if spilled_k == Some(min) {
                self.spilled.head = None;
            }
            return row;
        }
        self.spilled.head.take()
    }
}

impl SnapState {
    /// The storage-batch account scan from `from`, streamed in key order.
    fn storage_account_scan<'a>(
        &'a self,
        from: B256,
        failed: &Rc<Cell<bool>>,
    ) -> StorageAccountScan<'a> {
        let scan = self
            .scan(T::HashedAccounts, from.to_vec(), None, failed)
            .paged(STORAGE_SCAN_PAGE);
        let mut stream = None;
        if self.spilled(shardruns::Kind::Accounts) {
            let any_live = self
                .spilled_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .range(from..)
                .next()
                .is_some();
            if any_live {
                match self
                    .runs()
                    .stream_from(shardruns::Kind::Accounts, from.as_slice())
                {
                    Ok(s) => stream = Some(s),
                    Err(_) => failed.set(true),
                }
            }
        }
        StorageAccountScan {
            state: self,
            failed: failed.clone(),
            stored: StoredHead {
                scan,
                head: None,
                done: false,
            },
            held: HeldHead {
                next: Some(from),
                head: None,
                done: false,
            },
            spilled: SpilledHead {
                done: stream.is_none(),
                stream,
                head: None,
            },
        }
    }
}

impl SnapState {
    fn read(&self) -> Result<Rd<'_>, MdbxError> {
        #[cfg(test)]
        self.env_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.env.read()
    }

    /// Record code hashes of accounts just written. The download path only inserts: it does
    /// not read the previous row and does not copy the batch.
    fn note_wanted_codes<'a>(&self, accounts: impl IntoIterator<Item = &'a Account>) {
        self.wanted_codes_dirty.store(true, Ordering::Relaxed);
        let mut wanted = self.wanted_codes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(set) = wanted.as_mut() else {
            return;
        };
        for a in accounts {
            if a.code_hash != KECCAK256_EMPTY {
                set.insert(a.code_hash);
            }
        }
    }

    fn account_overlays_present(&self) -> bool {
        !self
            .bulk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accounts
            .rows
            .is_empty()
            || !self
                .spilled_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
    }

    /// Rebuild the wanted set from a map the caller already holds. Held or spilled rows can
    /// hide a stored code, so the set is marked unknown and the next lookup scans once.
    fn set_wanted_codes_from_accounts<'a>(&self, accounts: impl IntoIterator<Item = &'a Account>) {
        if self.account_overlays_present() {
            self.forget_wanted_codes();
            return;
        }
        let mut wanted = self.wanted_codes.lock().unwrap_or_else(|e| e.into_inner());
        if wanted.is_none() {
            return;
        }
        let mut set = HashSet::new();
        for a in accounts {
            if a.code_hash != KECCAK256_EMPTY {
                set.insert(a.code_hash);
            }
        }
        *wanted = Some(set);
        self.wanted_codes_dirty.store(false, Ordering::Relaxed);
    }

    fn forget_wanted_codes(&self) {
        *self.wanted_codes.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.wanted_codes_dirty.store(true, Ordering::Relaxed);
    }

    fn mark_codes_stored(&self, hashes: impl IntoIterator<Item = B256>) {
        let mut wanted = self.wanted_codes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(set) = wanted.as_mut() else {
            return;
        };
        for h in hashes {
            set.remove(&h);
        }
    }
}

impl Backend for SnapState {
    fn progress(&self) -> &Progress {
        &self.progress
    }

    fn discard_download(&mut self) -> R<()> {
        // Unknown until the clear commits: a failed settle or clear leaves the old accounts.
        self.forget_wanted_codes();
        self.settle()?;
        let root = self.progress.root;
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if let Some(p) = &self.pre {
            p.touch_all();
            self.streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.stream_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.unordered_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        self.touch_acct_all();
        let p = Progress {
            root,
            next_account: (root != EMPTY_ROOT_HASH).then_some(B256::ZERO),
            storage_next: BTreeMap::new(),
            verified: None,
            stale: false,
            account_ranges: Vec::new(),
        };
        // the clears and the reset progress commit together: a crash cannot leave empty tables
        // with the cursors of the download before the discard
        self.txn(|tx| {
            tx.clear(T::HashedAccounts)?;
            tx.clear(T::HashedStorages)?;
            tx.clear(T::TrieNodes)?;
            tx.clear(T::SnapProgress)?;
            self.write_progress(tx, &p)
        })?;
        *self.wanted_codes.lock().unwrap_or_else(|e| e.into_inner()) = Some(HashSet::new());
        self.wanted_codes_dirty.store(false, Ordering::Relaxed);
        self.partial.clear();
        self.answers.clear();
        self.cursor = B256::ZERO;
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.below.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.forget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        *self.order.lock().unwrap_or_else(|e| e.into_inner()) = OrderBuf::default();
        self.bulk_done
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        *self.slots_held.lock().unwrap_or_else(|e| e.into_inner()) = Some(0);
        self.forget_root();
        self.progress = p;
        Ok(())
    }

    fn phase(&mut self, name: &str) {
        // a progress line, and a note inside a phase (`storage: ...`, `heal: ...`), is no phase change
        if !note_line(name) {
            // the slots and the codes are written behind; every other phase reads what it writes
            let behind = matches!(name, "storage" | "codes" | "codes after heal");
            let storage = self.phase_at.as_ref().is_some_and(|(p, _)| p == "storage");
            // the codes phase writes behind too and reads only accounts and codes: the storage
            // writes still queued go on while it downloads, in the order they were handed over
            // a phase change writes every held row first; when the codes phase follows the
            // storage phase the queued storage writes go on, but the held accounts and
            // bytecodes are written all the same
            let settled = if !(self.behind && behind) {
                self.settle()
            } else {
                self.flush_bulk_held()
            };
            if let Err(e) = settled {
                // held rows stay in memory on an error; the error is returned by the next
                // settle, which every later write and read of the store goes through
                eprintln!("snap: held rows not written at a phase change: {}", e.0);
            }
            if storage {
                self.log_writer_waits();
            }
            if name == "storage" {
                if let Some(w) = &self.writer {
                    w.reset_waits();
                }
                // accounts and reconcile are done: build the account trie while storage downloads
                self.start_acct_trie();
            }
            self.behind = behind;
            if name == "reconcile" {
                // reconcile writes accounts in any order (plain puts), so the accounts session
                // ends here. It writes no storage slot and no bytecode, and a slot delete of an
                // account it drops or changes ends the storage session by itself, so the storage
                // and bytecode sessions stay on for the storage and codes phases that follow on
                // the depth-1 download, where reconcile comes before them.
                self.env.end_snap_bulk_load_of(T::HashedAccounts, name);
            }
            if matches!(name, "heal" | "verify") {
                // heal and the root check write or read rows in any order
                self.log_bulk_load();
                self.env.end_snap_bulk_load(name);
            }
            if matches!(name, "reconcile" | "codes") {
                let (appended, overlapped) = Wr::hashed_storage_write_paths();
                let (held, forced) = {
                    let buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
                    (buf.flushed_slots, buf.forced)
                };
                eprintln!(
                    "snap: storage ingest: {held} slots written in key order, {forced} flushes forced by the byte bound; HashedStorages batches since start: {appended} appended, {overlapped} overlapped"
                );
            }
        }
        eprintln!("{}", phase_line(name, &mut self.phase_at));
    }

    fn summary(&self) -> String {
        match self.counts() {
            Ok((a, s, c)) => format!("{a} accounts, {s} slots, {c} codes"),
            Err(e) => format!("(unreadable: {e})"),
        }
    }

    fn set_root(&mut self, root: B256) -> R<()> {
        self.forget_wanted_codes();
        if self.shard_build
            && root != EMPTY_ROOT_HASH
            && (self.account_frontier().is_some() || self.ordering_slots())
        {
            // shard build: the download goes on after the move, so rows above the frontier stay
            // held or in runs and the bulk-load sessions stay on; the jobs handed to the writer
            // are still waited for
            self.flush_accounts(self.account_frontier())?;
            self.flush_ordered(Some(self.storage_frontier()))?;
            if let Some(w) = &self.writer {
                w.settle(false)?;
            }
        } else {
            self.settle()?;
            // a pivot move: rows are already stored, so no bulk-load session goes on
            self.env.end_snap_bulk_load("pivot move");
            self.bulk.lock().unwrap_or_else(|e| e.into_inner()).active = false;
        }
        let held = {
            let rd = self.read().map_err(db)?;
            !rd.is_empty(T::HashedAccounts).map_err(db)?
        };
        let mut p = self.progress.clone();
        p.root = root;
        p.verified = None;
        p.stale = held;
        if root == EMPTY_ROOT_HASH {
            self.subtree_index
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            if let Some(p) = &self.pre {
                p.touch_all();
                self.streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                self.stream_cursor
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                self.unordered_accounts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
            }
            self.touch_acct_all();
            self.txn(|tx| {
                tx.clear(T::HashedAccounts)?;
                tx.clear(T::HashedStorages)?;
                tx.clear(T::TrieNodes)?;
                tx.clear(T::SnapProgress)
            })?;
            *self.slots_held.lock().unwrap_or_else(|e| e.into_inner()) = Some(0);
            p = Progress {
                root,
                next_account: None,
                storage_next: BTreeMap::new(),
                verified: None,
                stale: false,
                account_ranges: Vec::new(),
            };
            self.partial.clear();
        }
        self.txn(|tx| {
            self.write_progress(tx, &p)?;
            Self::clear_heal_tx(tx)
        })?;
        self.progress = p;
        self.cursor = B256::ZERO;
        self.touch_acct_all();
        Ok(())
    }

    fn put_accounts(&mut self, accounts: Vec<(B256, Account)>, next: Option<B256>) -> R<()> {
        self.note_wanted_codes(accounts.iter().map(|(_, a)| a));
        let prev_origin = self.progress.next_account;
        let stale = self.progress.stale;
        let mut p = self.progress.clone();
        p.next_account = next;
        if next.is_none() {
            p.account_ranges.clear();
        }
        let indexed = match (stale, prev_origin) {
            (false, Some(origin)) => {
                index_account_range(&accounts, origin, B256::repeat_byte(0xff), next, false)
            }
            _ => Vec::new(),
        };
        if let Some(origin) = prev_origin {
            self.subtree_index
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .invalidate_account_range(origin, B256::repeat_byte(0xff));
        } else {
            self.subtree_index
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .invalidate(None, &HealNibbles::default());
        }
        let est = u64::try_from(accounts.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(160);
        self.txn_keep_order(|tx| {
            // a proven range: ascending by hash, appended in one pass
            tx.put_ordered(
                T::HashedAccounts,
                accounts.iter().map(|(h, a)| (h.as_slice(), a.rlp())),
            )?;
            match prev_origin {
                Some(origin) => forget_account_range_tx(tx, origin, B256::repeat_byte(0xff))?,
                None => forget_roots(tx, None, &HealNibbles::default())?,
            }
            for (k, r) in &indexed {
                tx.put(T::SnapProgress, k, r.as_slice())?;
            }
            self.write_progress(tx, &p)
        })?;
        if !indexed.is_empty() {
            let mut idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
            for (k, r) in indexed {
                idx.insert_rkey(k, r);
            }
        }
        let _ = self
            .env
            .maybe_release_pages(est, Env::RELEASE_THRESHOLD_BYTES);
        self.progress = p;
        for (h, _) in &accounts {
            self.touch_acct(h);
        }
        Ok(())
    }

    fn ensure_account_tasks(&mut self, n: usize) -> R<()> {
        if self.progress.account_ranges.is_empty() {
            if let Some(next) = self.progress.next_account {
                let mut p = self.progress.clone();
                p.account_ranges = if next == B256::ZERO {
                    xone_snap::client::split_account_space(n)
                } else {
                    vec![(next, B256::repeat_byte(0xff))]
                };
                let d = self.disk_progress(&p);
                self.txn_keep_order(|tx| self.write_progress(tx, &d))?;
                self.progress = p;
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
    ) -> R<()> {
        self.note_wanted_codes(accounts.iter().map(|(_, a)| a));
        let stale = self.progress.stale;
        let mut p = self.progress.clone();
        xone_snap::client::advance_account_range(&mut p, origin, limit, next, others_done)
            .map_err(|e| StoreError(e.0))?;
        let indexed = if !stale {
            index_account_range(&accounts, origin, limit, next, others_done)
        } else {
            Vec::new()
        };
        if !accounts.is_empty() {
            self.subtree_index
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .invalidate_account_range(origin, limit);
        }
        let est = u64::try_from(accounts.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(160);
        let first_account = accounts.first().map(|(h, _)| *h);
        let has_held = !self
            .bulk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accounts
            .rows
            .is_empty()
            || !self
                .spilled_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
        if self.holding_accounts() && !stale && (!accounts.is_empty() || has_held) {
            {
                let mut b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
                for (h, acc) in &accounts {
                    if b.accounts.rows.insert(*h, acc.clone()).is_none() {
                        b.accounts.bytes = b.accounts.bytes.saturating_add(HELD_ROW_BYTES);
                    }
                }
                if !accounts.is_empty() {
                    let e = b.accounts.rewind.entry(limit).or_insert(origin);
                    if origin < *e {
                        *e = origin;
                    }
                    b.accounts.forget.push((origin, limit));
                }
                b.accounts.indexed.extend(indexed.iter().cloned());
            }
            if !indexed.is_empty() {
                let mut idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
                for (k, r) in indexed {
                    idx.insert_rkey(k, r);
                }
            }
            if let Some(h) = first_account {
                if h < self.cursor {
                    self.cursor = h;
                }
            }
            self.progress = p;
            let frontier = self.account_frontier();
            return self.flush_accounts(frontier);
        }
        // the accounts session ended while accounts were held: they go first, in key order
        if has_held {
            self.flush_accounts(None)?;
        }
        self.txn_keep_order(|tx| {
            if !accounts.is_empty() {
                tx.put_ordered(
                    T::HashedAccounts,
                    accounts.iter().map(|(h, a)| (h.as_slice(), a.rlp())),
                )?;
                forget_account_range_tx(tx, origin, limit)?;
            }
            for (k, r) in &indexed {
                tx.put(T::SnapProgress, k, r.as_slice())?;
            }
            self.write_progress(tx, &p)
        })?;
        if !indexed.is_empty() {
            let mut idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
            for (k, r) in indexed {
                idx.insert_rkey(k, r);
            }
        }
        if est > 0 {
            let _ = self
                .env
                .maybe_release_pages(est, Env::RELEASE_THRESHOLD_BYTES);
        }
        if let Some(h) = first_account {
            if h < self.cursor {
                self.cursor = h;
            }
        }
        self.progress = p;
        for (h, _) in &accounts {
            self.touch_acct(h);
        }
        Ok(())
    }

    fn streams_chunk_slots(&self) -> bool {
        self.shard_build && self.ordering_slots()
    }

    fn put_slots(&mut self, sets: Vec<SlotSet>) -> R<()> {
        {
            let mut idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
            for (a, _, _) in &sets {
                idx.invalidate(Some(*a), &HealNibbles::default());
            }
        }
        // an account that is part way, or now goes on, counts its answers
        let mut answers = Vec::new();
        for (a, _, next) in &sets {
            if next.is_some() || self.partial.contains_key(a) {
                let n = self.answers.entry(*a).or_default();
                *n = n.saturating_add(1);
                answers.push((*a, *n));
            }
        }
        // Every account written to gets a new generation; a finished one is built. A large one
        // downloading in key order keeps its generation and builds each part below its cursor while
        // the rest downloads. If parallel chunks arrive out of slot order for the same account, we
        // invalidate any partial prebuild and let verify rebuild that account from its full slots.
        let (mut complete, mut forget) = (Vec::new(), Vec::new());
        if self.pre.is_some() {
            // Start the writer even when `behind` is false (e.g. xpre/3 chunk ingestion) so built
            // storage tries are drained to `TrieNodes` while chunks arrive instead of blocking the
            // bounded prebuild channel.
            self.ensure_writer();
        }
        if let Some(p) = &self.pre {
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            let mut stream_cursor = self.stream_cursor.lock().unwrap_or_else(|e| e.into_inner());
            let mut unordered = self
                .unordered_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (a, slots, next) in &sets {
                let min_slot = slots.iter().map(|(k, _)| *k).min();
                let max_slot = slots.iter().map(|(k, _)| *k).max();
                let prev_cursor = stream_cursor.get(a).copied();
                let was_finished = self.progress.storage_next.get(a) == Some(&None);
                let out_of_order = (was_finished && next.is_some())
                    || prev_cursor.is_some_and(|prev| {
                        min_slot.is_some_and(|m| m < prev) || next.is_some_and(|nx| nx < prev)
                    });
                if out_of_order {
                    unordered.insert(*a);
                    streams.remove(a);
                }
                if let Some(hi) = (*next).or(max_slot) {
                    stream_cursor
                        .entry(*a)
                        .and_modify(|cur| {
                            if hi > *cur {
                                *cur = hi;
                            }
                        })
                        .or_insert(hi);
                }
                let is_unordered = unordered.contains(a);
                let n = self.answers.get(a).copied().unwrap_or(0);
                let streaming = !is_unordered && n >= LARGE_ANSWERS;
                let gen = match streams.get(a) {
                    Some(g) if streaming => *g,
                    _ => {
                        let g = p.touch(a);
                        forget.push(*a);
                        if streaming {
                            streams.insert(*a, g);
                        }
                        g
                    }
                };
                match (streaming, next) {
                    (true, Some(nx)) => {
                        complete.push((*a, gen, STREAM_DEPTH, part_of(nx, STREAM_DEPTH)));
                    }
                    (true, None) => {
                        complete.push((*a, gen, STREAM_DEPTH, usize::MAX));
                        streams.remove(a);
                        stream_cursor.remove(a);
                    }
                    (false, None) if !is_unordered => {
                        complete.push((*a, gen, parts_depth(n), usize::MAX));
                        stream_cursor.remove(a);
                    }
                    (false, None) => {
                        stream_cursor.remove(a);
                    }
                    (false, Some(_)) => {}
                }
            }
        }
        // the cursors move now: the next request goes out before this answer is written
        let cursors: Vec<(B256, Option<B256>)> =
            sets.iter().map(|(a, _, next)| (*a, *next)).collect();
        if self.ordering_slots() {
            if self.behind {
                self.ensure_writer();
            }
            self.forget_root();
            let roots =
                std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
            {
                let mut buf = self.order.lock().unwrap_or_else(|e| e.into_inner());
                buf.add(sets, answers, complete, forget, roots);
            }
            for (acct, next) in cursors {
                self.cursor_to(acct, next);
            }
            let frontier = self.storage_frontier();
            return self.flush_ordered(Some(frontier));
        }
        // slots of another phase (heal) go after the held ones, as they arrived
        self.flush_ordered(None)?;
        let roots = if self.behind {
            HashMap::new()
        } else {
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()))
        };
        let job = SlotJob {
            sets,
            answers,
            complete,
            forget,
            roots,
            defer_cursor: HashSet::new(),
        };
        if self.behind {
            if self.writer.is_none() {
                self.writer = Some(Writer::start(
                    self.env.clone(),
                    self.pre.clone(),
                    self.subtree_index.clone(),
                    self.slots_held.clone(),
                    Arc::clone(&self.release),
                ));
            }
            self.forget_root();
            let mut job = job;
            job.roots =
                std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
            match &self.writer {
                Some(w) => w.send(Job::Slots(job))?,
                None => return Err(StoreError("no slot writer".into())),
            }
            for (acct, next) in cursors {
                self.cursor_to(acct, next);
            }
            return Ok(());
        }
        self.commit_slot_jobs(vec![job])?;
        for (acct, next) in cursors {
            self.cursor_to(acct, next);
        }
        Ok(())
    }

    fn put_codes(&mut self, codes: Vec<(B256, Bytes)>) -> R<()> {
        let stored: Vec<B256> = codes.iter().map(|(h, _)| *h).collect();
        let res = if self.holding_codes() {
            {
                let mut b = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
                for (h, c) in codes {
                    b.codes.bytes = b.codes.bytes.saturating_add(c.len()).saturating_add(48);
                    b.codes.rows.insert(h, c);
                }
            }
            self.flush_codes(false)
        } else {
            // the bytecode session ended while codes were held: they go first, in hash order
            self.flush_codes(true).and_then(|()| {
                if self.behind {
                    if self.writer.is_none() {
                        self.writer = Some(Writer::start(
                            self.env.clone(),
                            self.pre.clone(),
                            self.subtree_index.clone(),
                            self.slots_held.clone(),
                            Arc::clone(&self.release),
                        ));
                    }
                    match &self.writer {
                        Some(w) => w.send(Job::Codes(codes)),
                        None => Err(StoreError("no slot writer".into())),
                    }
                } else {
                    self.txn_keep_order(|tx| write_codes(tx, &codes))
                }
            })
        };
        if res.is_ok() {
            self.mark_codes_stored(stored);
        } else {
            self.forget_wanted_codes();
        }
        res
    }

    fn storage_batch(&mut self, max: usize) -> R<(B256, Vec<(B256, B256)>)> {
        if let Some((a, o)) = self.partial.iter().next() {
            let acc = self
                .account(a)?
                .ok_or_else(|| StoreError("a storage cursor of an account that is gone".into()))?;
            return Ok((*o, vec![(*a, acc.storage_root)]));
        }
        let failed = Rc::new(Cell::new(false));
        let mut batch = Vec::new();
        let mut last = None;
        for (ha, acc) in self.storage_account_scan(self.cursor, &failed) {
            last = Some(ha);
            if acc.storage_root == EMPTY_ROOT_HASH || self.progress.storage_next.contains_key(&ha) {
                continue;
            }
            batch.push((ha, acc.storage_root));
            if batch.len() >= max {
                break;
            }
        }
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        // The next scan starts at the first account of this batch: a response that answers fewer
        // accounts than were asked leaves the rest unstarted, and they are at or after it.
        if let Some((first, _)) = batch.first() {
            self.cursor = *first;
        } else if let Some(l) = last {
            self.cursor = l;
        }
        Ok((B256::ZERO, batch))
    }

    fn storage_batches(
        &mut self,
        max: usize,
        n: usize,
        held: &HashSet<B256>,
    ) -> R<Vec<StorageBatch>> {
        let mut out = Vec::new();
        // an account that is part way through goes alone, from where it stopped
        let partial: Vec<(B256, B256)> = self
            .partial
            .iter()
            .filter(|(a, _)| !held.contains(*a))
            .take(n)
            .map(|(a, o)| (*a, *o))
            .collect();
        for (a, o) in partial {
            let acc = self
                .account(&a)?
                .ok_or_else(|| StoreError("a storage cursor of an account that is gone".into()))?;
            out.push((o, vec![(a, acc.storage_root)]));
        }
        if out.len() >= n {
            return Ok(out);
        }
        let failed = Rc::new(Cell::new(false));
        let (mut batch, mut first, mut last) = (Vec::new(), None, None);
        for (ha, acc) in self.storage_account_scan(self.cursor, &failed) {
            last = Some(ha);
            if acc.storage_root == EMPTY_ROOT_HASH || self.progress.storage_next.contains_key(&ha) {
                continue;
            }
            // not started, whether or not a request holds it: a request that fails leaves it here
            first.get_or_insert(ha);
            if held.contains(&ha) {
                continue;
            }
            batch.push((ha, acc.storage_root));
            if batch.len() >= max {
                out.push((B256::ZERO, std::mem::take(&mut batch)));
                if out.len() >= n {
                    break;
                }
            }
        }
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        if !batch.is_empty() && out.len() < n {
            out.push((B256::ZERO, batch));
        }
        // The next scan starts at the first account that is not started: a response that answers
        // fewer accounts than were asked leaves the rest unstarted, and they are at or after it.
        if let Some(c) = first.or(last) {
            self.cursor = c;
        }
        Ok(out)
    }

    fn missing_codes(&self) -> R<Vec<B256>> {
        let cached = self
            .wanted_codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let want = if let Some(set) = cached {
            set.into_iter().collect::<Vec<_>>()
        } else {
            #[cfg(test)]
            self.missing_codes_scans
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut seen = HashSet::new();
            let mut want = Vec::new();
            self.for_each_account(|_, a| {
                if a.code_hash != KECCAK256_EMPTY && seen.insert(a.code_hash) {
                    want.push(a.code_hash);
                }
            })?;
            *self.wanted_codes.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(want.iter().copied().collect());
            self.wanted_codes_dirty.store(false, Ordering::Relaxed);
            want
        };
        if want.is_empty() {
            return Ok(Vec::new());
        }
        let have = self.has_codes(&want)?;
        let mut present = Vec::new();
        let mut missing = Vec::new();
        for (c, h) in want.into_iter().zip(have) {
            if h {
                present.push(c);
            } else {
                missing.push(c);
            }
        }
        if !present.is_empty() {
            self.mark_codes_stored(present);
        }
        Ok(missing)
    }

    fn wanted_codes_exact(&self) -> bool {
        !self.wanted_codes_dirty.load(Ordering::Relaxed)
            && self
                .wanted_codes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
    }

    fn rebuild_wanted_codes(&self) -> R<()> {
        #[cfg(test)]
        self.missing_codes_scans
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut seen = HashSet::new();
        self.for_each_account(|_, a| {
            if a.code_hash != KECCAK256_EMPTY {
                seen.insert(a.code_hash);
            }
        })?;
        *self.wanted_codes.lock().unwrap_or_else(|e| e.into_inner()) = Some(seen);
        self.wanted_codes_dirty.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn codes_named_by_accounts(&self, hashes: &[B256]) -> R<Vec<bool>> {
        let wanted = self
            .wanted_codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(set) = wanted else {
            return Ok(vec![true; hashes.len()]);
        };
        Ok(hashes.iter().map(|h| set.contains(h)).collect())
    }

    fn has_codes(&self, hashes: &[B256]) -> R<Vec<bool>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let rd = self.read().map_err(db)?;
        let held = self.bulk.lock().unwrap_or_else(|e| e.into_inner());
        let spilled = self.spilled_codes.lock().unwrap_or_else(|e| e.into_inner());
        hashes
            .iter()
            .map(|h| {
                if held.codes.rows.contains_key(h) || spilled.contains(h) {
                    return Ok(true);
                }
                #[cfg(test)]
                self.has_codes_probes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                rd.get_with(T::Bytecodes, h.as_slice(), |_| ())
                    .map(|v| v.is_some())
                    .map_err(db)
            })
            .collect()
    }

    fn accounts(&self) -> R<BTreeMap<B256, Account>> {
        let failed = Rc::new(Cell::new(false));
        let out = self.account_rows(&failed).collect();
        if failed.get() {
            return Err(StoreError("a read of the accounts failed".into()));
        }
        Ok(out)
    }

    fn slots_root(&self, account: &B256) -> R<Option<B256>> {
        let failed = Rc::new(Cell::new(false));
        let mut any = false;
        let root = storage_root_sorted(
            self.scan(
                T::HashedStorages,
                account.to_vec(),
                prefix_end(account.as_slice()),
                &failed,
            )
            .filter_map(|(k, v)| {
                (v.len() <= 32).then(|| {
                    Some((
                        B256::try_from(k.get(32..64)?).ok()?,
                        U256::from_be_slice(&v),
                    ))
                })?
            })
            .inspect(|_| any = true),
        );
        if failed.get() {
            return Err(StoreError("a read of the slots failed".into()));
        }
        Ok(any.then_some(root))
    }

    fn slots(&self, account: &B256) -> R<BTreeMap<B256, U256>> {
        let failed = Rc::new(Cell::new(false));
        let out = self
            .scan(
                T::HashedStorages,
                account.to_vec(),
                prefix_end(account.as_slice()),
                &failed,
            )
            .filter_map(|(k, v)| {
                (v.len() <= 32).then(|| {
                    Some((
                        B256::try_from(k.get(32..64)?).ok()?,
                        U256::from_be_slice(&v),
                    ))
                })?
            })
            .collect();
        if failed.get() {
            return Err(StoreError("a read of the slots failed".into()));
        }
        Ok(out)
    }

    fn reconcile(&mut self, new: BTreeMap<B256, Account>) -> R<()> {
        let old = self.accounts()?;
        for (h, o) in &old {
            match new.get(h) {
                None => self.drop_account(h)?,
                Some(a) if a.storage_root != o.storage_root => self.forget_storage(h)?,
                Some(_) => {}
            }
        }
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate(None, &HealNibbles::default());
        let mut p = self.progress.clone();
        p.stale = false;
        self.txn(|tx| {
            for (h, a) in &new {
                tx.put(T::HashedAccounts, h.as_slice(), &a.rlp())?;
            }
            forget_roots(tx, None, &HealNibbles::default())?;
            self.write_progress(tx, &p)
        })?;
        self.progress.stale = false;
        self.cursor = B256::ZERO;
        self.touch_acct_all();
        self.set_wanted_codes_from_accounts(new.values());
        Ok(())
    }

    fn heal(
        &mut self,
        accounts: BTreeMap<B256, Account>,
        storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    ) -> R<()> {
        let old = self.accounts()?;
        for h in old.keys().filter(|h| !accounts.contains_key(*h)) {
            self.drop_account(h)?;
        }
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate(None, &HealNibbles::default());
        self.txn(|tx| {
            for (h, a) in &accounts {
                tx.put(T::HashedAccounts, h.as_slice(), &a.rlp())?;
            }
            forget_roots(tx, None, &HealNibbles::default())
        })?;
        self.set_wanted_codes_from_accounts(accounts.values());
        forget_slot_count(&self.slots_held);
        for (h, slots) in &storage {
            self.delete_slots(h)?;
            for chunk in slots.iter().collect::<Vec<_>>().chunks(100_000) {
                self.txn(|tx| {
                    forget_roots(tx, Some(*h), &HealNibbles::default())?;
                    for (hs, v) in chunk {
                        tx.put(
                            T::HashedStorages,
                            &[h.as_slice(), hs.as_slice()].concat(),
                            &enc_slot_value(**v),
                        )?;
                    }
                    Ok(())
                })?;
            }
        }
        // an account without storage at the root keeps none
        for (h, a) in &accounts {
            if a.storage_root == EMPTY_ROOT_HASH {
                self.delete_slots(h)?;
            }
        }
        self.touch_acct_all();
        self.finish_accounts()
    }

    /// snap/2 catch-up on the tables: the final values of the lists are written (slots, then the
    /// account rows with the storage roots the tables give), the state root is checked against the
    /// pivot's, and on a mismatch the touched rows are written back as they were.
    fn catch_up(&mut self, lists: &[Bytes]) -> R<Option<usize>> {
        self.forget_wanted_codes();
        forget_slot_count(&self.slots_held);
        let Ok(all) = xone_snap::access::merged(lists) else {
            return Ok(None);
        };
        self.settle()?;
        for (addr, d) in &all {
            if !d.storage.is_empty() {
                self.touch(&keccak256(addr));
            }
        }
        let slot_key = |ha: &B256, k: &B256| [ha.as_slice(), keccak256(k).as_slice()].concat();
        // the rows to put back: each touched account row and slot, as the tables hold it
        type Slot = (Vec<u8>, Option<Vec<u8>>);
        let mut before: Vec<(B256, Option<Account>, Vec<Slot>)> = Vec::new();
        {
            let rd = self.read().map_err(db)?;
            for (addr, d) in &all {
                let ha = keccak256(addr);
                let account = self.account(&ha)?;
                let mut slots = Vec::new();
                for k in d.storage.keys() {
                    let key = slot_key(&ha, k);
                    let old = rd.get(T::HashedStorages, &key).map_err(db)?;
                    slots.push((key, old));
                }
                before.push((ha, account, slots));
            }
        }
        let codes: Vec<(B256, Bytes)> = all
            .values()
            .filter_map(|d| d.code.as_ref().filter(|c| !c.is_empty()))
            .map(|c| (keccak256(c), c.clone()))
            .collect();
        self.put_codes(codes)?;
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.txn(|tx| {
            let end = prefix_end(&[6u8]);
            tx.del_range(T::SnapProgress, &[6u8], end.as_deref())?;
            for (addr, d) in &all {
                let ha = keccak256(addr);
                for (k, v) in &d.storage {
                    let key = slot_key(&ha, k);
                    if v.is_zero() {
                        tx.del(T::HashedStorages, &key)?;
                    } else {
                        tx.put(T::HashedStorages, &key, &enc_slot_value(*v))?;
                    }
                }
            }
            Ok(())
        })?;
        let mut rows = Vec::with_capacity(all.len());
        for ((addr, d), (ha, old, _)) in all.iter().zip(&before) {
            debug_assert_eq!(*ha, keccak256(addr));
            let root = self.slots_root(ha)?.unwrap_or(EMPTY_ROOT_HASH);
            rows.push((*ha, xone_snap::access::account_after(old.clone(), d, root)));
        }
        self.txn(|tx| {
            for (ha, a) in &rows {
                match a {
                    Some(a) => tx.put(T::HashedAccounts, ha.as_slice(), &a.rlp())?,
                    None => tx.del(T::HashedAccounts, ha.as_slice())?,
                }
            }
            Ok(())
        })?;
        if Self::state_root_of(&self.env)? == self.progress.root {
            let mut p = self.progress.clone();
            p.stale = false;
            self.txn(|tx| {
                Self::clear_heal_tx(tx)?;
                self.write_progress(tx, &p)
            })?;
            self.progress = p;
            for (ha, _) in &rows {
                self.touch_acct(ha);
            }
            return Ok(Some(all.len()));
        }
        self.txn(|tx| {
            for (ha, account, slots) in &before {
                match account {
                    Some(a) => tx.put(T::HashedAccounts, ha.as_slice(), &a.rlp())?,
                    None => tx.del(T::HashedAccounts, ha.as_slice())?,
                }
                for (key, old) in slots {
                    match old {
                        Some(v) => tx.put(T::HashedStorages, key, v)?,
                        None => tx.del(T::HashedStorages, key)?,
                    }
                }
            }
            Ok(())
        })?;
        for (ha, _, _) in &before {
            self.touch_acct(ha);
        }
        Ok(None)
    }

    fn finish_accounts(&mut self) -> R<()> {
        let mut with_storage = Vec::new();
        self.for_each_account(|h, a| {
            if a.storage_root != EMPTY_ROOT_HASH {
                with_storage.push(h);
            }
        })?;
        let mut p = self.progress.clone();
        p.next_account = None;
        self.txn(|tx| {
            // everything but the kept subtree roots (the leaves did not change)
            tx.del_range(T::SnapProgress, &[], Some(&[6u8]))?;
            // and what follows, but the answer counts of the large accounts
            tx.del_range(T::SnapProgress, &[7u8], Some(&[LARGE]))?;
            for h in &with_storage {
                tx.put(T::SnapProgress, &skey(h), &[0])?;
            }
            self.write_progress(tx, &p)
        })?;
        p.storage_next = with_storage.into_iter().map(|h| (h, None)).collect();
        self.progress = p;
        self.partial.clear();
        self.cursor = B256::ZERO;
        Ok(())
    }

    fn root(&self) -> R<B256> {
        if let Some(r) = *self.built.lock().unwrap_or_else(|e| e.into_inner()) {
            return Ok(r);
        }
        let r = Self::state_root_of(&self.env)?;
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
        Ok(r)
    }

    /// One pass over the rows on several threads builds the trie rows and gives the state root; a
    /// large storage trie is built in parts. When the root is the pivot's, the rows are
    /// marked as the rows of that root: the install does not hash the state again, and the node does
    /// not rebuild the rows when it starts. Any other root leaves no marker (and the
    /// caller refuses the state).
    fn finish_root(&mut self) -> R<B256> {
        let want = self.progress.root;
        let t = std::time::Instant::now();
        let workers = trierows::workers();
        self.settle()?;
        let large = self.large();
        eprintln!(
            "snap: building the trie rows and the state root on {workers} threads ({} large storage tries in parts)",
            large.len()
        );
        // the storage tries built while the slots downloaded: their rows are in the
        // table already; ensure the writer is running before draining so `p.drain()` can never
        // block on a full channel with no consumer.
        if self.pre.is_some() {
            self.ensure_writer();
        }
        let t_drain = std::time::Instant::now();
        let prebuilt = match self.pre.take() {
            Some(p) => {
                p.drain();
                if let Some(w) = &self.writer {
                    w.settle(true)?;
                }
                let roots = p.finish();
                eprintln!(
                    "snap: {} storage tries were built while the slots downloaded",
                    roots.len()
                );
                Some(trierows::Prebuilt { roots })
            }
            None => None,
        };
        let account = self.acct.take().and_then(|a| a.finish());
        let drain_ms = t_drain.elapsed().as_millis();
        let _ = self.env.release_pages();
        let t_rebuild = std::time::Instant::now();
        let got = trierows::rebuild_parallel_snap(
            &self.env,
            workers,
            &large,
            prebuilt.as_ref(),
            account.as_ref(),
        )
        .map_err(db)?;
        eprintln!(
            "snap: verify drained pending tries in {drain_ms} ms and rebuilt rows in {} ms",
            t_rebuild.elapsed().as_millis()
        );
        if got == want {
            let tx = self.env.write().map_err(db)?;
            tx.put(T::Meta, trierows::TRIEROOT_KEY, want.as_slice())
                .map_err(db)?;
            // every row was written by this node, packed: the start has nothing to migrate
            trierows::mark_packed(&tx).map_err(db)?;
            tx.commit().map_err(db)?;
        }
        let _ = self.env.release_pages();
        eprintln!(
            "snap: trie rows built and state root {got} computed in {} s",
            t.elapsed().as_secs()
        );
        *self.built.lock().unwrap_or_else(|e| e.into_inner()) = Some(got);
        Ok(got)
    }

    fn settled(&self) -> R<bool> {
        let t0 = std::time::Instant::now();
        let accounts = self.accounts()?;
        let pending = accounts
            .iter()
            .filter(|(h, a)| {
                a.storage_root != EMPTY_ROOT_HASH
                    && self.progress.storage_next.get(*h) != Some(&None)
            })
            .count();
        let root = xone_state::trie::state_root_hashed(accounts);
        eprintln!(
            "snap: settled? {pending} accounts with storage not done, accounts hash to the pivot root: {} ({} ms)",
            root == self.progress.root,
            t0.elapsed().as_millis()
        );
        Ok(pending == 0 && root == self.progress.root)
    }

    fn set_verified(&mut self, root: B256) -> R<()> {
        let mut p = self.progress.clone();
        p.verified = Some(root);
        // the cursor is not a state row: the root that was computed stays good
        self.txn_keep(|tx| self.write_progress(tx, &p))?;
        self.progress = p;
        Ok(())
    }

    fn put_heal(
        &mut self,
        root: B256,
        nodes: &HashMap<B256, Bytes>,
        front: &[(Option<B256>, HealNibbles, B256)],
    ) -> R<()> {
        let est: u64 = nodes
            .values()
            .map(|n| {
                u64::try_from(n.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(48)
            })
            .sum();
        self.txn(|tx| {
            Self::clear_heal_tx(tx)?;
            for (h, n) in nodes {
                tx.put(T::SnapProgress, &hnode(h), n)?;
            }
            tx.put(T::SnapProgress, HEAL_FRONT, &enc_heal_front(root, front))
        })?;
        if est > 0 {
            let _ = self
                .env
                .maybe_release_pages(est, Env::RELEASE_THRESHOLD_BYTES);
        }
        Ok(())
    }

    fn load_heal(
        &self,
        root: B256,
    ) -> R<(HashMap<B256, Bytes>, Vec<(Option<B256>, HealNibbles, B256)>)> {
        let rd = self.read().map_err(db)?;
        let end = prefix_end(&[2u8]);
        let mut nodes = HashMap::new();
        for (k, v) in rd
            .range(T::SnapProgress, &[2u8], end.as_deref())
            .map_err(db)?
        {
            if k.len() == 33 {
                if let Ok(h) = B256::try_from(&k[1..]) {
                    nodes.insert(h, Bytes::from(v));
                }
            }
        }
        let front = match rd.get(T::SnapProgress, HEAL_FRONT).map_err(db)? {
            Some(b) => match dec_heal_front(&b) {
                Some((r, f)) if r == root => f,
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
        Ok((nodes, front))
    }

    fn clear_heal(&mut self) -> R<()> {
        self.txn(Self::clear_heal_tx)
    }

    fn bounded(&self) -> bool {
        true
    }

    fn leaf_root(&self, acct: Option<B256>, under: &HealNibbles) -> R<B256> {
        self.leaf_roots(&[(acct, *under)])?
            .pop()
            .ok_or_else(|| StoreError("a heal check gave no root".into()))
    }

    fn cached_leaf_root(&self, acct: Option<B256>, under: &HealNibbles) -> Option<B256> {
        if let Some(h) = self
            .subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(acct, under)
        {
            self.index_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Some(h);
        }
        if let (Some(ha), Some(pre)) = (acct, &self.pre) {
            if pre.is_built_current(&ha) {
                if let Ok(rd) = self.read() {
                    if let Ok(Some(h)) = prebuilt_trie_hash(&rd, &ha, under) {
                        self.index_hits
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Some(h);
                    }
                }
            }
        }
        None
    }

    fn cached_leaf_roots(&self, paths: &[(Option<B256>, HealNibbles)]) -> Vec<Option<B256>> {
        let mut hits = 0u64;
        let mut out: Vec<Option<B256>> = {
            let idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
            paths
                .iter()
                .map(|(a, p)| {
                    let h = idx.get(*a, p);
                    if h.is_some() {
                        hits += 1;
                    }
                    h
                })
                .collect()
        };
        if let Some(pre) = &self.pre {
            let mut built_cache: HashMap<B256, bool> = HashMap::new();
            let mut rd: Option<Rd<'_>> = None;
            for (slot, (acct, under)) in out.iter_mut().zip(paths.iter()) {
                if slot.is_some() {
                    continue;
                }
                let Some(ha) = *acct else {
                    continue;
                };
                let is_built = *built_cache
                    .entry(ha)
                    .or_insert_with(|| pre.is_built_current(&ha));
                if !is_built {
                    continue;
                }
                let r = match &rd {
                    Some(r) => r,
                    None => match self.read() {
                        Ok(r) => rd.insert(r),
                        Err(_) => break,
                    },
                };
                if let Ok(Some(h)) = prebuilt_trie_hash(r, &ha, under) {
                    *slot = Some(h);
                    hits += 1;
                }
            }
        }
        if hits > 0 {
            self.index_hits
                .fetch_add(hits, std::sync::atomic::Ordering::Relaxed);
        }
        out
    }

    fn storage_exceeds_slots(&self, account: &B256, limit: usize) -> bool {
        let Ok(rd) = self.read() else {
            return false;
        };
        let from = account.as_slice().to_vec();
        let end = prefix_end(&from);
        rd.range_limit(
            T::HashedStorages,
            &from,
            end.as_deref(),
            limit.saturating_add(1),
        )
        .is_ok_and(|rows| rows.len() > limit)
    }

    fn reset_storage_for_range_sync(&mut self, account: &B256) -> R<()> {
        self.forget_storage(account)
    }

    fn bulk_storage_done(&self, account: &B256, storage_root: B256) -> bool {
        self.bulk_done
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(*account, storage_root))
    }

    fn note_bulk_storage_done(&mut self, account: &B256, storage_root: B256) {
        self.bulk_done
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((*account, storage_root));
    }

    fn mark_storage_verified(&mut self, account: &B256, storage_root: B256) {
        let key = rkey(Some(*account), &HealNibbles::default());
        self.subtree_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(Some(*account), &HealNibbles::default(), storage_root);
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, storage_root);
    }

    fn heal_pass_start(&self) {
        self.below.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.below_hits
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.index_hits
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.hashed.store(0, std::sync::atomic::Ordering::Relaxed);
        self.rows_scanned
            .store(0, std::sync::atomic::Ordering::Relaxed);
        *self.prof.lock().unwrap_or_else(|e| e.into_inner()) = HealProf::default();
    }

    fn heal_check_note(&self) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        let mut s = format!(
            " ({} checks from kept branch hashes, {} from subtree index, {} hashed, {} rows scanned)",
            self.below_hits.load(Relaxed),
            self.index_hits.load(Relaxed),
            self.hashed.load(Relaxed),
            self.rows_scanned.load(Relaxed)
        );
        s.push_str(" | ");
        s.push_str(&self.prof.lock().unwrap_or_else(|e| e.into_inner()).note());
        s
    }

    /// A path whose hash is in the subtree index or was kept by an earlier check is not
    /// hashed again; the others are hashed, on several threads when there are many.
    fn leaf_roots(&self, paths: &[(Option<B256>, HealNibbles)]) -> R<Vec<B256>> {
        let call = std::time::Instant::now();
        let mut idx_hits = 0u64;
        let mut below_hits = 0u64;
        let kept: Vec<Option<B256>> = {
            let mut b = self.below.lock().unwrap_or_else(|e| e.into_inner());
            let idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
            paths
                .iter()
                .map(|(a, p)| {
                    if let Some(h) = b.remove(&rkey(*a, p)) {
                        below_hits += 1;
                        Some(h)
                    } else if let Some(h) = idx.get(*a, p) {
                        idx_hits += 1;
                        Some(h)
                    } else {
                        None
                    }
                })
                .collect()
        };
        if idx_hits > 0 {
            self.index_hits
                .fetch_add(idx_hits, std::sync::atomic::Ordering::Relaxed);
        }
        // the paths to hash, in key order by trie: a thread's run of them reads forward
        let mut miss: Vec<(usize, Check)> = paths
            .iter()
            .zip(&kept)
            .enumerate()
            .filter(|(_, (_, k))| k.is_none())
            .map(|(i, ((a, p), _))| {
                (
                    i,
                    Check {
                        acct: *a,
                        under: *p,
                        levels: BELOW_LEVELS,
                    },
                )
            })
            .collect();
        miss.sort_by(|(_, x), (_, y)| {
            x.acct
                .cmp(&y.acct)
                .then_with(|| xone_snap::mpt::cmp(&x.under, &y.under))
        });
        {
            use std::sync::atomic::Ordering::Relaxed;
            let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
            self.below_hits.fetch_add(below_hits, Relaxed);
            self.hashed.fetch_add(n(miss.len()), Relaxed);
        }
        let mut copy = std::time::Duration::ZERO;
        let mut parallel = 0u64;
        let mut probes = Vec::new();
        // level by level: the checks of a level, then the children of those that split
        let mut levels: Vec<Vec<Check>> = vec![miss.iter().map(|(_, j)| *j).collect()];
        let mut outs: Vec<Vec<Outcome>> = Vec::new();
        let mut snapshot: Option<HashMap<Vec<u8>, B256>> = None;
        loop {
            let jobs = levels.last().map_or(&[][..], Vec::as_slice);
            let children = !outs.is_empty();
            // Answer any job already in the subtree index in O(1) and split upper paths whose
            // children are already indexed so unchanged subtrees are never re-scanned from MDBX.
            let mut pre_out: Vec<Option<Outcome>> = (0..jobs.len()).map(|_| None).collect();
            let mut uncached_idx: Vec<usize> = Vec::new();
            let mut uncached_jobs: Vec<Check> = Vec::new();
            let mut lvl_hits = 0u64;
            {
                let idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
                for (j_i, job) in jobs.iter().enumerate() {
                    if let Some(h) = idx.get(job.acct, &job.under) {
                        lvl_hits += 1;
                        probes.push(Probe {
                            storage: job.acct.is_some(),
                            depth: job.under.len(),
                            rows: 0,
                            took: Duration::ZERO,
                            cached: true,
                            split: false,
                        });
                        pre_out[j_i] = Some(Outcome::Done((h, None, Vec::new()), false));
                    } else if idx.has_any_child(job.acct, &job.under) {
                        probes.push(Probe {
                            storage: job.acct.is_some(),
                            depth: job.under.len(),
                            rows: 0,
                            took: Duration::ZERO,
                            cached: false,
                            split: true,
                        });
                        pre_out[j_i] = Some(Outcome::Split);
                    } else {
                        uncached_idx.push(j_i);
                        uncached_jobs.push(*job);
                    }
                }
            }
            if lvl_hits > 0 {
                self.index_hits
                    .fetch_add(lvl_hits, std::sync::atomic::Ordering::Relaxed);
            }
            if !uncached_jobs.is_empty() {
                let (got, par) =
                    self.check_jobs(&uncached_jobs, children, &mut snapshot, &mut copy)?;
                parallel += u64::from(par);
                for (j_i, (o, probe)) in uncached_idx.into_iter().zip(got) {
                    probes.push(probe);
                    pre_out[j_i] = Some(o);
                }
            }
            let mut next = Vec::new();
            let mut out = Vec::with_capacity(jobs.len());
            for (job, o) in jobs.iter().zip(pre_out) {
                let o = o.ok_or_else(|| StoreError("missing heal check outcome".into()))?;
                if matches!(o, Outcome::Split) {
                    for i in 0..16u8 {
                        let mut under = job.under;
                        under.push(i);
                        next.push(Check {
                            acct: job.acct,
                            under,
                            levels: job.levels.saturating_sub(1),
                        });
                    }
                }
                out.push(o);
            }
            outs.push(out);
            if next.is_empty() {
                break;
            }
            levels.push(next);
        }
        // the roots of the paths that split, from their children's, deepest level first
        let mut new = Vec::new();
        for lvl in (0..outs.len()).rev() {
            let deeper: Vec<(Check, Checked, bool)> = match outs.get_mut(lvl + 1) {
                Some(o) => levels[lvl + 1]
                    .iter()
                    .zip(std::mem::take(o))
                    .map(|(j, o)| match o {
                        Outcome::Done(c, inline) => Ok((*j, c, inline)),
                        Outcome::Split => {
                            Err(StoreError("a split heal check was not joined".into()))
                        }
                    })
                    .collect::<R<_>>()?,
                None => Vec::new(),
            };
            let mut kids = deeper.chunks(16);
            for (job, o) in levels[lvl].iter().zip(outs[lvl].iter_mut()) {
                if !matches!(o, Outcome::Split) {
                    continue;
                }
                let k = kids
                    .next()
                    .ok_or_else(|| StoreError("a split heal check lost its children".into()))?;
                for (_, (root, key, _), _) in k {
                    if let Some(key) = key {
                        new.push((key.clone(), *root));
                    }
                }
                *o = match join_children(job, k) {
                    Some(c) => Outcome::Done(c, false),
                    None => {
                        // not a branch at the path: hashed whole
                        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                        let (o, probe) = leaf_root_in(&self.env, None, &pending, *job, false)?;
                        probes.push(probe);
                        o
                    }
                };
            }
        }
        let mut computed: Vec<Option<B256>> = vec![None; paths.len()];
        let mut below = Vec::new();
        let top = outs
            .into_iter()
            .next()
            .ok_or_else(|| StoreError("no heal check level".into()))?;
        for ((i, _), o) in miss.iter().zip(top) {
            let Outcome::Done((root, key, under), _) = o else {
                return Err(StoreError("a split heal check was not joined".into()));
            };
            computed[*i] = Some(root);
            if let Some(k) = key {
                new.push((k, root));
            }
            below.extend(under);
        }
        let scanned: u64 = probes.iter().map(|p| p.rows).sum();
        if scanned > 0 {
            self.rows_scanned
                .fetch_add(scanned, std::sync::atomic::Ordering::Relaxed);
        }
        {
            let mut pf = self.prof.lock().unwrap_or_else(|e| e.into_inner());
            pf.calls += 1;
            pf.parallel += parallel;
            pf.paths += u64::try_from(paths.len()).unwrap_or(u64::MAX);
            pf.copy += copy;
            for p in probes {
                pf.add(p);
            }
            pf.wall += call.elapsed();
        }
        if !below.is_empty() || !new.is_empty() {
            let mut idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
            for (k, h) in &new {
                idx.insert_rkey(k.clone(), *h);
            }
            for (k, h) in &below {
                idx.insert_rkey(k.clone(), *h);
            }
        }
        if !below.is_empty() {
            let mut b = self.below.lock().unwrap_or_else(|e| e.into_inner());
            for (k, h) in below {
                if b.len() >= BELOW_MAX {
                    break;
                }
                b.insert(k, h);
            }
        }
        if !new.is_empty() {
            let full = {
                let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                p.extend(new);
                p.len() >= 4096
            };
            if full {
                // the roots are written; no state row changes, so the kept branch hashes stay
                let below =
                    std::mem::take(&mut *self.below.lock().unwrap_or_else(|e| e.into_inner()));
                self.txn(|_| Ok(()))?;
                *self.below.lock().unwrap_or_else(|e| e.into_inner()) = below;
            }
        }
        kept.into_iter()
            .zip(computed)
            .map(|(k, c)| {
                k.or(c)
                    .ok_or_else(|| StoreError("a heal check gave no root".into()))
            })
            .collect()
    }

    fn set_leaves(
        &mut self,
        acct: Option<B256>,
        under: &HealNibbles,
        keep: Option<&HealNibbles>,
        leaves: Vec<(B256, Vec<u8>)>,
    ) -> R<()> {
        self.set_leaves_many(vec![(acct, *under, keep.copied(), leaves)])
    }

    /// The leaves of a whole heal round in one write transaction (one durable commit per
    /// node was 90 s for 129 k nodes). The held leaves under every path are read in one read
    /// transaction first; the paths of a round do not overlap, so the result is the one the calls one by
    /// one give.
    fn set_leaves_many(&mut self, sets: Vec<LeafSet>) -> R<()> {
        self.forget_wanted_codes();
        /// One path that changes: the held keys that go and the leaves that come.
        struct Op {
            acct: Option<B256>,
            under: HealNibbles,
            gone: Vec<B256>,
            new: BTreeMap<B256, Vec<u8>>,
        }
        self.settle()?;
        let mut ops = Vec::new();
        {
            let rd = self.read().map_err(db)?;
            for (acct, under, keep, leaves) in sets {
                let (t, from, end) = leaf_bounds(acct, &under);
                let kept = keep.as_ref().map(xone_snap::mpt::key_range);
                let new: BTreeMap<B256, Vec<u8>> = leaves.into_iter().collect();
                // ponytail: the keys that go are collected; a trie heal removes few at a time.
                // The subtree an extension keeps is not read: it was read whole and
                // dropped, every held slot under an extension near a large storage root.
                let pre: &[u8] = acct.as_ref().map_or(&[], |a| a.as_slice());
                let spans: Vec<(Vec<u8>, Option<Vec<u8>>)> = match kept {
                    None => vec![(from, end)],
                    Some((lo, hi)) => {
                        let mut v = vec![(from, Some([pre, lo.as_slice()].concat()))];
                        if let Some(after) = prefix_end(&[pre, hi.as_slice()].concat()) {
                            if end.as_ref().is_none_or(|e| after < *e) {
                                v.push((after, end));
                            }
                        }
                        v
                    }
                };
                let mut gone: Vec<B256> = Vec::new();
                for (a, b) in &spans {
                    gone.extend(
                        rd.range(t, a, b.as_deref())
                            .map_err(db)?
                            .iter()
                            .filter_map(|(k, v)| leaf_of(k, v))
                            .map(|(k, _)| k)
                            .filter(|k| {
                                !kept.is_some_and(|(lo, hi)| *k >= lo && *k <= hi)
                                    && !new.contains_key(k)
                            }),
                    );
                }
                // nothing held under the path and nothing to put there (an empty child of a branch):
                // no transaction, no root to forget (one commit per empty child of every node)
                if gone.is_empty() && new.is_empty() {
                    continue;
                }
                ops.push(Op {
                    acct,
                    under,
                    gone,
                    new,
                });
            }
        }
        if ops.is_empty() {
            return Ok(());
        }
        // Promote upper prebuilt TrieNodes hashes into subtree_index before `touch` invalidates
        // each actually-mutated storage account, so unchanged sibling subtrees remain O(1).
        {
            let mut touched: HashSet<B256> = HashSet::new();
            for op in &ops {
                if let Some(a) = op.acct {
                    touched.insert(a);
                }
            }
            if !touched.is_empty() {
                if let Some(pre) = &self.pre {
                    let mut to_promote: Vec<B256> = touched
                        .iter()
                        .copied()
                        .filter(|a| pre.is_built_current(a))
                        .collect();
                    to_promote.sort_unstable();
                    if !to_promote.is_empty() {
                        let rd = self.read().map_err(db)?;
                        let mut idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
                        for a in to_promote {
                            promote_prebuilt_upper_hashes(&rd, &a, &mut idx)?;
                        }
                    }
                }
                for a in touched {
                    self.touch(&a);
                }
            }
        }
        // Inspect updated accounts first so we only invalidate storage hashes for accounts whose
        // storage_root actually changed; unchanged storage roots are preserved across pivot moves.
        let mut accounts: Vec<(B256, Vec<u8>, bool)> = Vec::new();
        let mut forgotten = Vec::new();
        {
            let rd = self.read().map_err(db)?;
            for op in ops.iter().filter(|o| o.acct.is_none()) {
                for (h, v) in &op.new {
                    let acc = dec_account(v)?;
                    let old = match rd
                        .get_with(T::HashedAccounts, h.as_slice(), dec_account)
                        .map_err(db)?
                    {
                        Some(Ok(o)) => Some(o.storage_root),
                        Some(Err(e)) => return Err(e),
                        None => None,
                    };
                    if acc.storage_root == EMPTY_ROOT_HASH
                        && old.is_some_and(|r| r != EMPTY_ROOT_HASH)
                    {
                        forgotten.push(*h);
                    }
                    let dirty =
                        acc.storage_root != EMPTY_ROOT_HASH && old != Some(acc.storage_root);
                    accounts.push((*h, v.clone(), dirty));
                }
            }
        }
        // the kept branch hashes and subtree index entries of the paths that change go; the others
        // stay for the next round (the writes below forget `below`, so it is set aside and put back)
        let mut below = std::mem::take(&mut *self.below.lock().unwrap_or_else(|e| e.into_inner()));
        {
            let mut idx = self.subtree_index.lock().unwrap_or_else(|e| e.into_inner());
            for op in &ops {
                forget_below(&mut below, op.acct, &op.under);
                idx.invalidate(op.acct, &op.under);
                if op.acct.is_none() {
                    for h in &op.gone {
                        forget_below(&mut below, Some(*h), &HealNibbles::default());
                        idx.invalidate(Some(*h), &HealNibbles::default());
                    }
                }
            }
            // Note: a `dirty` account only has a new target `storage_root` in `HashedAccounts`;
            // its locally held `HashedStorages` rows did not change yet, so its cached storage
            // subtree hashes remain valid for the upcoming storage heal pass.
            for h in &forgotten {
                forget_below(&mut below, Some(*h), &HealNibbles::default());
                idx.invalidate(Some(*h), &HealNibbles::default());
            }
        }
        // accounts that go, and storage that starts over: each is its own transactions, and rare
        for op in ops.iter().filter(|o| o.acct.is_none()) {
            for h in &op.gone {
                self.drop_account(h)?;
            }
        }
        for h in &forgotten {
            self.forget_storage(h)?;
        }
        // the slots of the storage paths
        let mut slots: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for op in ops.iter().filter(|o| o.acct.is_some()) {
            let Some(a) = op.acct else { continue };
            for (k, v) in &op.new {
                let x =
                    U256::decode(&mut &v[..]).map_err(|e| StoreError(format!("slot leaf: {e}")))?;
                slots.push(([a.as_slice(), k.as_slice()].concat(), enc_slot_value(x)));
            }
        }
        let mut added_slots = 0usize;
        let mut removed_slots = 0usize;
        self.txn(|tx| {
            for op in &ops {
                match op.acct {
                    None => forget_roots(tx, None, &op.under)?,
                    Some(a) => {
                        forget_roots(tx, Some(a), &op.under)?;
                        for k in &op.gone {
                            tx.del(T::HashedStorages, &[a.as_slice(), k.as_slice()].concat())?;
                            removed_slots += 1;
                        }
                    }
                }
            }
            for (h, v, dirty) in &accounts {
                tx.put(T::HashedAccounts, h.as_slice(), v)?;
                if *dirty {
                    tx.put(T::SnapProgress, &dkey(h), &[])?;
                }
            }
            for (k, v) in &slots {
                if tx.get(T::HashedStorages, k)?.is_none() {
                    added_slots += 1;
                }
                tx.put(T::HashedStorages, k, v)?;
            }
            Ok(())
        })?;
        add_slots(&self.slots_held, added_slots);
        sub_slots(&self.slots_held, removed_slots);
        *self.below.lock().unwrap_or_else(|e| e.into_inner()) = below;
        for (h, _, _) in &accounts {
            self.touch_acct(h);
        }
        Ok(())
    }

    fn dirty(&self) -> R<Vec<(B256, B256)>> {
        let keys = {
            let rd = self.read().map_err(db)?;
            rd.prefix(T::SnapProgress, &[5]).map_err(db)?
        };
        let mut out = Vec::new();
        for (k, _) in keys {
            let h = k
                .get(1..33)
                .and_then(|b| B256::try_from(b).ok())
                .ok_or_else(|| StoreError("dirty key".into()))?;
            if let Some(a) = self.account(&h)? {
                if a.storage_root != EMPTY_ROOT_HASH {
                    out.push((h, a.storage_root));
                }
            }
        }
        Ok(out)
    }

    fn clean(&mut self, acct: &B256) -> R<()> {
        self.txn(|tx| tx.del(T::SnapProgress, &dkey(acct)))
    }

    fn clean_many(&mut self, accts: &[B256]) -> R<()> {
        self.txn(|tx| {
            for a in accts {
                tx.del(T::SnapProgress, &dkey(a))?;
            }
            Ok(())
        })
    }

    fn reconciled(&mut self) -> R<()> {
        let mut p = self.progress.clone();
        p.stale = false;
        self.txn(|tx| self.write_progress(tx, &p))?;
        self.progress = p;
        self.cursor = B256::ZERO;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// every phase line gives its unix time and the time of the phase before it; a progress
    /// line gives the time so far and does not end the phase.
    #[test]
    fn phase_lines_give_the_time_of_the_phase_before() {
        let mut at = None;
        let first = phase_line("accounts", &mut at);
        assert!(first.starts_with("snap: phase accounts (at "), "{first}");
        assert!(!first.contains("took"), "{first}");
        std::thread::sleep(Duration::from_millis(20));
        let p = phase_line("heal progress: 10 paths checked", &mut at);
        assert!(p.contains(", accounts for "), "{p}");
        let next = phase_line("heal pass done in 3 s: 84010 paths checked", &mut at);
        let took: u64 = next
            .split(", accounts took ")
            .nth(1)
            .and_then(|r| r.split(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{next}"));
        assert!(took >= 20, "{next}");
        let last = phase_line("storage", &mut at);
        assert!(last.contains(", heal pass done in 3 s took "), "{last}");
    }

    #[test]
    fn byte_budget_blocks_until_permits_drop_and_allows_oversized_when_empty() {
        let budget = ByteBudget::new(1024);
        let p1 = budget.acquire(700);
        assert_eq!(budget.in_flight(), 700);

        let b2 = Arc::clone(&budget);
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (acquired_tx, acquired_rx) = mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            let _ = started_tx.send(());
            let p2 = b2.acquire(600);
            let _ = acquired_tx.send(b2.in_flight());
            drop(p2);
        });
        started_rx.recv().unwrap();
        // Waiter must stay blocked while 700 + 600 > 1024.
        assert!(acquired_rx.recv_timeout(Duration::from_millis(40)).is_err());

        // Dropping p1 frees the budget and unblocks the waiter.
        drop(p1);
        let in_flight = acquired_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(in_flight, 600);
        waiter.join().unwrap();
        assert_eq!(budget.in_flight(), 0);

        // A single oversized job when empty must not deadlock.
        let big = budget.acquire(4096);
        assert_eq!(budget.in_flight(), 4096);
        drop(big);
        assert_eq!(budget.in_flight(), 0);
    }

    /// A prebuild accepted before `touch(ha)` / `delete_slots(ha)` must never re-insert its
    /// stale storage root into `SubtreeHashIndex` after `touch` advances the generation.
    #[test]
    fn stale_prebuilt_root_after_touch_is_never_inserted_into_subtree_index() {
        let dir = std::env::temp_dir().join(format!(
            "xone-snapstate-r1b1-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(&dir, &names).expect("open env"));
        let mut s = SnapState::open_with_prebuild(env, B256::repeat_byte(0x11)).expect("open");

        let ha = keccak256(b"raced-contract");
        let stale_root = B256::repeat_byte(0xaa);
        let fresh_root = B256::repeat_byte(0xbb);

        // Put a slot and acquire generation g1 for a prebuild that starts before delete_slots.
        s.put_slots(vec![(
            ha,
            vec![(keccak256(b"slot-0"), U256::from(1u64))],
            None,
        )])
        .expect("put_slots");
        let pre = s.pre.clone().expect("prebuild enabled");
        let g1 = pre.touch(&ha);

        // delete_slots calls touch(&ha) (advancing generation past g1), invalidates subtree_index,
        // and deletes all storage rows of `ha`.
        s.delete_slots(&ha).expect("delete_slots");

        // Now the writer thread finishes committing the prebuild from generation g1 and attempts to
        // insert `stale_root` into `subtree_index`. Because g1 is stale, it must be rejected.
        insert_prebuilt_roots(Some(&pre), &s.subtree_index, vec![(ha, g1, stale_root)]);
        assert_eq!(
            s.cached_subtree_root(Some(ha), &HealNibbles::default()),
            None,
            "stale prebuilt root from pre-touch generation must not re-enter SubtreeHashIndex"
        );

        // A build matching the current generation is still accepted.
        let g_cur = pre.touch(&ha);
        insert_prebuilt_roots(Some(&pre), &s.subtree_index, vec![(ha, g_cur, fresh_root)]);
        assert_eq!(
            s.cached_subtree_root(Some(ha), &HealNibbles::default()),
            Some(fresh_root),
            "current-generation prebuilt root should be cached"
        );

        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    pub(super) fn test_state(tag: &str) -> (std::path::PathBuf, SnapState) {
        let dir = std::env::temp_dir().join(format!(
            "xone-snapstate-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(&dir, &names).expect("open env"));
        let s = SnapState::open(env, B256::repeat_byte(0x11)).expect("open");
        (dir, s)
    }

    fn test_state_packed(tag: &str) -> (std::path::PathBuf, SnapState) {
        let dir = std::env::temp_dir().join(format!(
            "xone-snapstate-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open_packed_hs(&dir, &names).expect("open env"));
        let s = SnapState::open(env, B256::repeat_byte(0x11)).expect("open");
        (dir, s)
    }

    /// The kept slot count matches a full scan after new slots, an overwrite, and a delete.
    #[test]
    fn kept_slot_count_matches_a_scan_after_writes_and_deletes() {
        let (dir, mut s) = test_state("slots");
        let ha = keccak256(b"counted-contract");
        let slot = |i: u8| {
            let mut h = [0u8; 32];
            h[31] = i;
            B256::from(h)
        };
        s.put_slots(vec![(
            ha,
            (1..=8u64)
                .map(|i| (slot(u8::try_from(i).unwrap()), U256::from(i)))
                .collect(),
            None,
        )])
        .expect("put");
        assert_eq!(s.counts().expect("counts").1, 8);
        assert_eq!(held_slots(&s), Some(8), "the first count is kept");
        // overwrite does not add a slot
        s.put_slots(vec![(ha, vec![(slot(1), U256::from(9u64))], None)])
            .expect("overwrite");
        assert_eq!(s.counts().expect("counts").1, 8);
        assert_eq!(held_slots(&s), Some(8), "an overwrite keeps the count");
        s.put_slots(vec![(ha, vec![(slot(9), U256::from(9u64))], None)])
            .expect("new");
        assert_eq!(s.counts().expect("counts").1, 9);
        assert_eq!(held_slots(&s), Some(9), "a new slot adds to the kept count");
        // a kept count is answered as it is: a value the table does not hold comes back
        set_held_slots(&s, Some(1234));
        assert_eq!(
            s.counts().expect("counts").1,
            1234,
            "a kept count is answered without a scan"
        );
        set_held_slots(&s, Some(9));
        let scanned = {
            let rd = s.env.read().expect("read");
            rd.hs_logical_entries().expect("scan")
        };
        assert_eq!(scanned, 9);
        s.delete_slots(&ha).expect("delete");
        assert_eq!(s.counts().expect("counts").1, 0);
        assert_eq!(held_slots(&s), Some(0), "a delete lowers the kept count");
        // the background writer keeps the count too
        s.phase("storage");
        assert!(s.behind);
        s.put_slots(vec![(ha, vec![(slot(1), U256::from(1u64))], None)])
            .expect("behind put");
        assert_eq!(s.counts().expect("counts").1, 1);
        assert_eq!(held_slots(&s), Some(1), "the writer adds to the kept count");
        s.put_slots(vec![
            (ha, vec![(slot(1), U256::from(2u64))], None),
            (ha, vec![(slot(2), U256::from(2u64))], None),
        ])
        .expect("behind overwrite and new");
        assert_eq!(s.counts().expect("counts").1, 2);
        assert_eq!(held_slots(&s), Some(2));
        let scanned = {
            let rd = s.env.read().expect("read");
            rd.hs_logical_entries().expect("scan")
        };
        assert_eq!(scanned, 2);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn held_slots(s: &SnapState) -> Option<usize> {
        *s.slots_held.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_held_slots(s: &SnapState, v: Option<usize>) {
        *s.slots_held.lock().unwrap_or_else(|e| e.into_inner()) = v;
    }

    /// A note inside storage does not stop writing slots behind the download.
    #[test]
    fn a_storage_note_keeps_slot_writes_behind() {
        let (dir, mut s) = test_state("behind");
        s.phase("storage");
        assert!(s.behind);
        s.phase("storage: account 0x01: 4 slots held above its lowest open part");
        assert!(
            s.behind,
            "a note inside storage must not switch writes onto the download thread"
        );
        s.phase("heal: escalating to a full pass");
        assert!(
            s.behind,
            "a heal note inside storage must not switch writes onto the download thread"
        );
        s.phase("heal");
        assert!(!s.behind);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `delete_slots` removes every slot of one account in chunks of at most 100,000 rows, also
    /// when the account holds more than one chunk, and lowers the kept slot count by exactly the
    /// removed rows while other accounts stay untouched.
    #[test]
    fn delete_slots_removes_a_multi_chunk_account_and_counts_exactly() {
        let (dir, mut s) = test_state_packed("del-chunks");
        let slot = |i: u64| {
            let mut h = [0u8; 32];
            h[24..].copy_from_slice(&i.to_be_bytes());
            B256::from(h)
        };
        let big = keccak256(b"multi-chunk-contract");
        let small = keccak256(b"neighbour-contract");
        let big_n = 100_000u64 + 2_345;
        let small_n = 50u64;
        s.put_slots(vec![
            (
                big,
                (0..big_n).map(|i| (slot(i), U256::from(i + 1))).collect(),
                None,
            ),
            (
                small,
                (0..small_n).map(|i| (slot(i), U256::from(i + 1))).collect(),
                None,
            ),
        ])
        .expect("put");
        let total = usize::try_from(big_n + small_n).unwrap();
        assert_eq!(s.counts().expect("counts").1, total);
        assert_eq!(held_slots(&s), Some(total));
        assert!(s.env.read().expect("read").hs_packed());

        s.env.hs_reset_whole_bucket_deletes();
        s.delete_slots(&big).expect("delete big");
        let whole_big = s.env.hs_whole_bucket_deletes();
        assert!(
            whole_big > 0,
            "delete_slots deletes the interior buckets of the account whole, saw {whole_big}"
        );
        let left = {
            let rd = s.env.read().expect("read");
            rd.range(T::HashedStorages, &[], None).expect("range")
        };
        assert_eq!(left.len(), usize::try_from(small_n).unwrap());
        assert!(
            left.iter().all(|(k, _)| k.starts_with(small.as_slice())),
            "only the neighbour account keeps its slots"
        );
        assert_eq!(
            held_slots(&s),
            Some(usize::try_from(small_n).unwrap()),
            "the kept count drops by exactly the removed rows"
        );
        assert_eq!(
            s.counts().expect("counts").1,
            usize::try_from(small_n).unwrap()
        );

        s.env.hs_reset_whole_bucket_deletes();
        s.delete_slots(&small).expect("delete small");
        let whole_small = s.env.hs_whole_bucket_deletes();
        assert!(
            whole_small > 0,
            "delete_slots deletes the buckets of a small account whole, saw {whole_small}"
        );
        assert_eq!(held_slots(&s), Some(0));
        let left = {
            let rd = s.env.read().expect("read");
            rd.hs_logical_entries().expect("scan")
        };
        assert_eq!(left, 0);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn order_set(a: u8, slots: u16) -> SlotSet {
        (
            B256::repeat_byte(a),
            (0..slots)
                .map(|i| {
                    let mut h = [0u8; 32];
                    h[..2].copy_from_slice(&(i.wrapping_mul(40503)).to_be_bytes());
                    h[31] = a;
                    (B256::from(h), U256::from(u64::from(i) + 1))
                })
                .collect(),
            None,
        )
    }

    fn stored_cursor(s: &SnapState, a: u8) -> Option<Vec<u8>> {
        let rd = s.env.read().expect("read");
        rd.get(T::SnapProgress, &skey(&B256::repeat_byte(a)))
            .expect("cursor row")
    }

    fn stored_slots(s: &SnapState) -> usize {
        let rd = s.env.read().expect("read");
        rd.range(T::HashedStorages, &[], None).expect("range").len()
    }

    /// Accounts answered out of order are held and written in key order at settle: the same rows
    /// as in-order writes, and their cursors are stored only with their rows.
    #[test]
    fn out_of_order_storage_answers_are_written_in_key_order_with_their_cursors() {
        let (dir, mut s) = test_state("order-held");
        s.phase("accounts");
        for a in [9u8, 3, 7, 1, 5] {
            s.put_slots(vec![order_set(a, 150)]).expect("put");
        }
        assert_eq!(
            stored_slots(&s),
            0,
            "held while lower accounts can still arrive"
        );
        for a in [1u8, 3, 5, 7, 9] {
            assert_eq!(stored_cursor(&s, a), None, "no cursor before its rows");
            assert_eq!(
                s.progress().storage_next.get(&B256::repeat_byte(a)),
                Some(&None),
                "the cursor moves in memory"
            );
        }
        s.phase("reconcile");
        assert_eq!(stored_slots(&s), 750);
        for a in [1u8, 3, 5, 7, 9] {
            assert_eq!(
                stored_cursor(&s, a),
                Some(vec![0]),
                "cursor stored with its rows"
            );
        }
        let got = {
            let rd = s.env.read().expect("read");
            rd.range(T::HashedStorages, &[], None).expect("range")
        };
        drop(s);

        let (dir2, mut t) = test_state("order-direct");
        for a in [1u8, 3, 5, 7, 9] {
            t.put_slots(vec![order_set(a, 150)]).expect("put");
        }
        let want = {
            let rd = t.env.read().expect("read");
            rd.range(T::HashedStorages, &[], None).expect("range")
        };
        assert_eq!(got, want);
        drop(t);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// Accounts below the frontier (every account that can still bring slots) are written as
    /// soon as they are held; accounts at or above it wait.
    #[test]
    fn storage_below_the_frontier_is_written_and_the_rest_waits() {
        let (dir, mut s) = test_state("order-frontier");
        // the accounts are done, and the writes are on this thread
        s.phase("accounts");
        s.progress.next_account = None;
        s.cursor = B256::repeat_byte(6);
        s.put_slots(vec![order_set(8, 10)]).expect("put 8");
        s.put_slots(vec![order_set(2, 10)]).expect("put 2");
        assert_eq!(stored_slots(&s), 10, "account 2 is below the frontier");
        assert_eq!(stored_cursor(&s, 2), Some(vec![0]));
        assert_eq!(stored_cursor(&s, 8), None, "account 8 waits");
        // a part-way account below the scan cursor holds the frontier
        s.cursor_to(B256::repeat_byte(4), Some(B256::repeat_byte(1)));
        s.cursor = B256::repeat_byte(9);
        s.put_slots(vec![order_set(5, 10)]).expect("put 5");
        assert_eq!(
            stored_slots(&s),
            10,
            "account 5 is above the part-way account 4"
        );
        s.cursor_to(B256::repeat_byte(4), None);
        s.put_slots(vec![order_set(3, 0)]).expect("empty answer");
        assert_eq!(
            stored_slots(&s),
            30,
            "accounts 5 and 8 are below the frontier now"
        );
        assert_eq!(stored_cursor(&s, 8), Some(vec![0]));
        s.settle().expect("settle");
        assert_eq!(stored_slots(&s), 30);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A part-way account whose last held slot ends a streamed chunk before the last chunk keeps
    /// its partial cursor: the stored cursor never says done while slots are still to come.
    #[test]
    fn a_part_way_account_keeps_its_cursor_when_it_ends_a_streamed_chunk() {
        let per_chunk = ORDER_CHUNK_BYTES / SLOT_BUF_BYTES;
        let (dir, mut s) = test_state("order-chunk-cursor");
        s.phase("accounts");
        let big = |a: u8, n: usize, next: Option<B256>| -> SlotSet {
            (
                B256::repeat_byte(a),
                (0..u64::try_from(n).expect("slot count"))
                    .map(|i| {
                        let mut h = [0u8; 32];
                        h[..8].copy_from_slice(&i.to_be_bytes());
                        (B256::from(h), U256::from(i + 1))
                    })
                    .collect(),
                next,
            )
        };
        s.put_slots(vec![big(1, per_chunk, Some(B256::repeat_byte(7)))])
            .expect("put 1");
        s.put_slots(vec![big(2, 10, None)]).expect("put 2");
        s.settle().expect("settle");
        let mut want = vec![1u8];
        want.extend_from_slice(B256::repeat_byte(7).as_slice());
        assert_eq!(stored_cursor(&s, 1), Some(want), "account 1 is part way");
        assert_eq!(stored_cursor(&s, 2), Some(vec![0]));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Checked on the jobs themselves, before any commit: the chunk that ends with the last held
    /// slot of a part-way account carries its partial cursor, and no earlier chunk writes a cursor
    /// for it. A later job must not be needed to repair a cursor that said done.
    #[test]
    fn the_chunk_with_the_last_held_slot_carries_the_part_way_cursor() {
        let per_chunk = ORDER_CHUNK_BYTES / SLOT_BUF_BYTES;
        let a1 = B256::repeat_byte(1);
        let next = B256::repeat_byte(7);
        let slots = (0..u64::try_from(per_chunk).expect("slot count"))
            .map(|i| {
                let mut h = [0u8; 32];
                h[..8].copy_from_slice(&i.to_be_bytes());
                (B256::from(h), U256::from(i + 1))
            })
            .collect();
        let mut buf = OrderBuf::default();
        buf.add(
            vec![(a1, slots, Some(next))],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            HashMap::new(),
        );
        buf.add(
            vec![order_set(2, 10)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            HashMap::new(),
        );
        let jobs = buf.take(None);
        assert!(jobs.len() >= 2, "the flush is split into streamed chunks");
        let mut seen = 0;
        for (i, j) in jobs.iter().enumerate() {
            for (acct, _, n) in &j.sets {
                if *acct != a1 {
                    continue;
                }
                seen += 1;
                if j.defer_cursor.contains(&a1) {
                    continue;
                }
                assert_eq!(
                    *n,
                    Some(next),
                    "job {i} writes the partial cursor of account 1"
                );
            }
        }
        assert!(seen > 0);
        let last = jobs
            .iter()
            .rfind(|j| j.sets.iter().any(|(a, _, _)| *a == a1))
            .expect("account 1 written");
        assert!(
            !last.defer_cursor.contains(&a1),
            "the cursor is written with the last held slot"
        );
    }

    /// Account and code answers of the pipelined download arrive while the phase is `accounts`.
    /// They do not read storage slots, so they leave the slots held above the frontier held;
    /// only the frontier moving on, settle, or a phase change writes them.
    #[test]
    fn account_and_code_writes_keep_storage_held_above_the_frontier() {
        for packed in [false, true] {
            let tag = if packed {
                "order-keep-packed"
            } else {
                "order-keep"
            };
            let (dir, mut s) = if packed {
                test_state_packed(tag)
            } else {
                test_state(tag)
            };
            let stored = |s: &SnapState| {
                let rd = s.env.read().expect("read");
                rd.hs_logical_entries().expect("slots")
            };
            s.phase("accounts");
            for a in [9u8, 3, 7] {
                s.put_slots(vec![order_set(a, 150)]).expect("put");
            }
            assert_eq!(stored(&s), 0, "held while lower accounts can still arrive");
            s.put_account_range(Vec::new(), B256::ZERO, B256::repeat_byte(0xff), None, false)
                .expect("account range");
            assert_eq!(stored(&s), 0, "an account range keeps the held slots");
            s.ensure_account_tasks(4).expect("account tasks");
            assert_eq!(stored(&s), 0, "account tasks keep the held slots");
            s.put_codes(vec![(
                B256::repeat_byte(0x42),
                Bytes::from(vec![0x60, 0x00]),
            )])
            .expect("codes");
            assert_eq!(stored(&s), 0, "a code answer keeps the held slots");
            s.put_accounts(Vec::new(), Some(B256::ZERO))
                .expect("accounts");
            assert_eq!(stored(&s), 0, "an accounts answer keeps the held slots");
            for a in [9u8, 3, 7] {
                assert_eq!(stored_cursor(&s, a), None, "no cursor before its rows");
            }
            // the accounts are done: the held slots below the scan cursor are written in order
            s.progress.next_account = None;
            s.progress.account_ranges.clear();
            s.cursor = B256::repeat_byte(8);
            s.put_slots(vec![order_set(1, 150)]).expect("put 1");
            assert_eq!(
                stored(&s),
                450,
                "accounts 1, 3 and 7 are below the frontier, account 9 waits"
            );
            assert_eq!(stored_cursor(&s, 9), None, "account 9 waits");
            s.settle().expect("settle");
            assert_eq!(stored(&s), 600, "settle writes the rest");
            for a in [1u8, 3, 7, 9] {
                assert_eq!(stored_cursor(&s, a), Some(vec![0]));
            }
            drop(s);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    const PATHS_MARK: &str = "write-paths-child";

    /// On the packed layout, storage answers that arrive out of order in the accounts phase,
    /// interleaved with account-range and code answers, are written above the table tail.
    /// The write-path counters of the storage table are process-wide, so the check runs in a
    /// child process that runs only this test and starts with both counters at zero. The child
    /// runs with a directory that holds the mark file as its working directory.
    #[test]
    fn packed_storage_interleaved_with_account_and_code_writes_is_appended() {
        let cwd = std::env::current_dir().expect("cwd");
        if cwd.join(PATHS_MARK).exists() {
            packed_interleaved_write_paths();
            return;
        }
        let dir = tempfile::Builder::new()
            .prefix("xone-snapstate-order-paths")
            .tempdir()
            .expect("child dir");
        std::fs::write(dir.path().join(PATHS_MARK), b"").expect("mark");
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "mdbx::snapstate::tests::packed_storage_interleaved_with_account_and_code_writes_is_appended",
                "--nocapture",
            ])
            .current_dir(dir.path())
            .output()
            .expect("run the child");
        drop(dir);
        assert!(
            out.status.success(),
            "child: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn packed_interleaved_write_paths() {
        let code = || vec![(B256::repeat_byte(0x42), Bytes::from(vec![0x60, 0x00]))];
        let (dir, mut s) = test_state_packed("order-interleaved-packed");
        s.phase("accounts");
        for a in [9u8, 3, 7, 1, 5] {
            s.put_slots(vec![order_set(a, 150)]).expect("put");
            s.put_account_range(Vec::new(), B256::ZERO, B256::repeat_byte(0xff), None, false)
                .expect("account range");
            s.put_codes(code()).expect("codes");
        }
        assert_eq!(
            s.env
                .read()
                .expect("read")
                .hs_logical_entries()
                .expect("slots"),
            0,
            "held through the interleaved account and code answers"
        );
        assert_eq!(
            Wr::hashed_storage_write_paths(),
            (0, 0),
            "no storage batch is written while the slots are held"
        );
        s.phase("reconcile");
        let (appended, overlapped) = Wr::hashed_storage_write_paths();
        assert!(appended > 0, "the held slots are written as appends");
        assert_eq!(overlapped, 0, "no storage batch overlaps stored rows");
        assert_eq!(
            s.env
                .read()
                .expect("read")
                .hs_logical_entries()
                .expect("slots"),
            750
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The background writer of the storage phase writes the held slots in key order too, and
    /// heal writes go after them.
    #[test]
    fn the_slot_writer_gets_held_storage_in_key_order() {
        let (dir, mut s) = test_state("order-writer");
        s.phase("storage");
        assert!(s.behind);
        for a in [6u8, 2, 4] {
            s.put_slots(vec![order_set(a, 20)]).expect("put");
        }
        s.phase("heal");
        assert_eq!(s.counts().expect("counts").1, 60);
        for a in [2u8, 4, 6] {
            assert_eq!(stored_cursor(&s, a), Some(vec![0]));
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn bulk_account(n: u64) -> Account {
        Account {
            nonce: n,
            storage_root: KECCAK256_EMPTY,
            code_hash: KECCAK256_EMPTY,
            ..Account::default()
        }
    }

    fn stored_accounts(s: &SnapState) -> Vec<u8> {
        let rd = s.env.read().expect("read");
        rd.range(T::HashedAccounts, &[], None)
            .expect("range")
            .iter()
            .map(|(k, _)| k[0])
            .collect()
    }

    fn stored_ranges(s: &SnapState) -> Vec<(u8, u8)> {
        let rd = s.env.read().expect("read");
        let b = rd
            .get(T::SnapProgress, ACCOUNT_RANGES)
            .expect("ranges")
            .expect("ranges row");
        dec_account_ranges(&b)
            .expect("decode ranges")
            .iter()
            .map(|(o, l)| (o[0], l[0]))
            .collect()
    }

    fn bulk_report(s: &SnapState, t: T) -> xone_db::mdbx::BulkLoadReport {
        s.env
            .snap_bulk_load_report()
            .into_iter()
            .find(|r| r.table == t.name())
            .expect("report")
    }

    fn held_account_count(s: &SnapState) -> usize {
        s.bulk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .accounts
            .rows
            .len()
    }

    /// A fresh download starts bulk-load sessions. Account ranges answered out of order are held
    /// until the ranges below them are done, written in key order, and the stored progress keeps
    /// the held ranges open.
    #[test]
    fn out_of_order_account_ranges_are_held_and_appended_in_key_order() {
        let (dir, mut s) = test_state("bulk-accounts");
        assert!(s.bulk_active(), "fresh datadir");
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let ranges = s.progress.account_ranges.clone();
        assert_eq!(ranges.len(), 2);
        let (hi_o, hi_l) = ranges[1];
        let (lo_o, lo_l) = ranges[0];
        // the upper range answers first: held
        s.put_account_range(
            vec![(B256::repeat_byte(0x90), bulk_account(1))],
            hi_o,
            hi_l,
            None,
            false,
        )
        .expect("upper");
        assert!(
            stored_accounts(&s).is_empty(),
            "held while the lower range is open"
        );
        assert_eq!(held_account_count(&s), 1);
        assert_eq!(
            s.accounts().expect("accounts").len(),
            1,
            "held accounts are visible to readers"
        );
        let stored = stored_ranges(&s);
        assert!(
            stored.iter().any(|(o, _)| *o == hi_o[0]),
            "stored progress keeps the held upper range open: {stored:?}"
        );
        // the lower range finishes: both are written, lower keys first
        s.put_account_range(
            vec![(B256::repeat_byte(0x10), bulk_account(2))],
            lo_o,
            lo_l,
            None,
            true,
        )
        .expect("lower");
        assert_eq!(stored_accounts(&s), vec![0x10, 0x90]);
        assert_eq!(held_account_count(&s), 0);
        let r = bulk_report(&s, T::HashedAccounts);
        assert_eq!(
            r.other_batches, 0,
            "no account batch overlapped stored rows"
        );
        assert_eq!(r.appended_rows, 2);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Storage answers out of account order are held by the key-order buffer and appended in key
    /// order; heal ends the sessions after the held rows are written.
    #[test]
    fn out_of_order_storage_is_appended_and_heal_ends_the_session() {
        let (dir, mut s) = test_state("bulk-slots");
        s.phase("storage");
        let set = |a: u8| -> SlotSet {
            (
                B256::repeat_byte(a),
                (1..=4u8)
                    .map(|i| (B256::repeat_byte(i), U256::from(u64::from(i))))
                    .collect(),
                None,
            )
        };
        s.cursor = B256::ZERO;
        s.put_slots(vec![set(7)]).expect("put 7");
        s.cursor = B256::repeat_byte(4);
        s.put_slots(vec![set(3)]).expect("put 3");
        s.cursor = B256::repeat_byte(6);
        s.put_slots(vec![set(5)]).expect("put 5");
        s.phase("heal");
        let n = {
            let rd = s.env.read().expect("read");
            rd.hs_logical_entries().expect("slots")
        };
        assert_eq!(n, 12);
        let r = bulk_report(&s, T::HashedStorages);
        assert!(!r.on, "heal ends the session");
        assert_eq!(r.other_batches, 0, "storage batches were appended: {r:?}");
        assert_eq!(r.appended_rows, 12);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A resumed download (stored progress) starts no bulk-load session.
    #[test]
    fn a_resumed_download_starts_no_bulk_session() {
        let (dir, mut s) = test_state("bulk-resume");
        s.phase("accounts");
        s.put_accounts(
            vec![(B256::repeat_byte(0x20), bulk_account(1))],
            Some(B256::repeat_byte(0x21)),
        )
        .expect("accounts");
        let env = s.env.clone();
        drop(s);
        let s = SnapState::open(env, B256::repeat_byte(0x11)).expect("reopen");
        assert!(!s.bulk_active(), "resumed: session off");
        assert!(!s.holding_accounts() && !s.holding_slots() && !s.holding_codes());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stored account row that does not decode sets the failure flag, with or without held
    /// accounts, and the readers that check the flag return an error.
    #[test]
    fn a_corrupt_account_row_sets_failed_and_is_caught_by_readers() {
        for held in [false, true] {
            let (dir, mut s) = test_state(if held {
                "bulk-corrupt-held"
            } else {
                "bulk-corrupt"
            });
            s.phase("accounts");
            if held {
                s.ensure_account_tasks(2).expect("tasks");
                let (hi_o, hi_l) = s.progress.account_ranges[1];
                s.put_account_range(
                    vec![(B256::repeat_byte(0x90), bulk_account(1))],
                    hi_o,
                    hi_l,
                    None,
                    false,
                )
                .expect("upper");
                assert_eq!(held_account_count(&s), 1, "upper range held");
            }
            // a raw write that does not settle, so held accounts stay held; it ends the
            // accounts session, and the decode check must still see the corrupt row
            let tx = s.env.write().expect("write");
            tx.put(
                T::HashedAccounts,
                B256::repeat_byte(0x30).as_slice(),
                &[0xff, 0x00, 0x01],
            )
            .expect("corrupt row");
            tx.commit().expect("commit");
            let failed = Rc::new(Cell::new(false));
            let rows: Vec<_> = s.account_rows(&failed).collect();
            assert!(
                failed.get(),
                "corrupt account row sets failed (held {held})"
            );
            assert!(rows.iter().all(|(h, _)| *h != B256::repeat_byte(0x30)));
            assert!(
                s.accounts().is_err(),
                "accounts() catches the corrupt row (held {held})"
            );
            drop(s);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// `wide_accounts` walks the table in pages and keeps only wide-balance hashes. Loading every
    /// account first would hold the whole table between verify and install.
    #[test]
    fn wide_accounts_streams_and_keeps_only_wide_balances() {
        let (dir, mut s) = test_state("wide-stream");
        let n = super::STORAGE_SCAN_PAGE + 64;
        let mut rows = Vec::with_capacity(n);
        let mut want = Vec::new();
        for i in 0..n {
            let mut key = [0u8; 32];
            key[30] = u8::try_from(i >> 8).expect("account index fits in 16 bits");
            key[31] = u8::try_from(i & 0xff).expect("low byte");
            let ha = B256::from(key);
            let mut acc = bulk_account(1);
            if i % 500 == 0 {
                let mut wide = vec![1u8];
                wide.extend_from_slice(&[0u8; 31]);
                wide.push(5);
                acc.balance = xone_primitives::WideBalance::from_be_bytes(&wide);
                want.push(ha);
            }
            rows.push((ha, acc));
        }
        s.put_accounts(rows, None).expect("accounts");
        s.peak_account_scan_rows
            .store(0, std::sync::atomic::Ordering::Relaxed);
        let got = s.wide_accounts().expect("wide_accounts");
        assert_eq!(got, want, "only wide-balance hashes");
        let peak = s
            .peak_account_scan_rows
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            peak <= super::STORAGE_SCAN_PAGE + 16,
            "wide_accounts held {peak} account rows at once (expected <= {})",
            super::STORAGE_SCAN_PAGE + 16
        );

        let tx = s.env.write().expect("write");
        tx.put(
            T::HashedAccounts,
            B256::repeat_byte(0x30).as_slice(),
            &[0xff, 0x00, 0x01],
        )
        .expect("corrupt row");
        tx.commit().expect("commit");
        assert!(
            s.wide_accounts().is_err(),
            "wide_accounts must fail on an account row that does not decode"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed flush keeps the held account rows and bytecodes in memory and returns the error;
    /// the next flush writes them.
    #[test]
    fn a_failed_flush_keeps_held_rows_and_returns_the_error() {
        let (dir, mut s) = test_state("bulk-failed-flush");
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let (hi_o, hi_l) = s.progress.account_ranges[1];
        s.put_account_range(
            vec![(B256::repeat_byte(0x90), bulk_account(1))],
            hi_o,
            hi_l,
            None,
            false,
        )
        .expect("upper");
        assert_eq!(held_account_count(&s), 1);
        s.fail_held_flush.store(true, Ordering::Relaxed);
        let err = s.settle().expect_err("the flush fails");
        assert!(err.0.contains("not written"), "{}", err.0);
        assert_eq!(held_account_count(&s), 1, "held accounts stay in memory");
        assert!(stored_accounts(&s).is_empty(), "nothing was committed");
        let stored = stored_ranges(&s);
        assert!(
            stored.iter().any(|(o, _)| *o == hi_o[0]),
            "stored progress still keeps the held range open: {stored:?}"
        );
        s.settle().expect("the next flush writes them");
        assert_eq!(held_account_count(&s), 0);
        assert_eq!(stored_accounts(&s), vec![0x90]);

        // held slots of the key-order buffer stay held too
        s.phase("storage");
        s.cursor = B256::ZERO;
        s.progress.next_account = None;
        s.put_slots(vec![order_set(7, 4)]).expect("put 7");
        let buffered = |s: &SnapState| s.order.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
        let before = buffered(&s);
        if before > 0 {
            s.fail_held_flush.store(true, Ordering::Relaxed);
            assert!(s.settle().is_err(), "the slot flush fails");
            assert_eq!(buffered(&s), before, "held slots stay in memory");
            s.settle().expect("slots written");
            assert_eq!(buffered(&s), 0);
        }

        // held bytecodes
        s.phase("codes");
        s.put_codes(vec![(keccak256(b"held code"), Bytes::from_static(b"\x01"))])
            .expect("code");
        let held_codes = |s: &SnapState| {
            s.bulk
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .codes
                .rows
                .len()
        };
        if s.env.snap_bulk_load_on(T::Bytecodes) {
            assert_eq!(held_codes(&s), 1, "code held under the byte bound");
            s.fail_held_flush.store(true, Ordering::Relaxed);
            assert!(s.settle().is_err(), "the code flush fails");
            assert_eq!(held_codes(&s), 1, "held bytecode stays in memory");
            s.settle().expect("code written");
            assert_eq!(held_codes(&s), 0);
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Depth-1 order: accounts, reconcile, storage, codes. Reconcile ends only the accounts
    /// session, so storage and bytecodes written after it still append in their sessions.
    #[test]
    fn reconcile_ends_only_the_accounts_session_before_storage_and_codes() {
        let (dir, mut s) = test_state("bulk-reconcile-order");
        s.phase("accounts");
        s.put_accounts(
            vec![
                (B256::repeat_byte(0x10), bulk_account(1)),
                (B256::repeat_byte(0x20), bulk_account(2)),
            ],
            None,
        )
        .expect("accounts");
        s.phase("reconcile");
        s.reconciled().expect("reconciled");
        assert!(
            !s.env.snap_bulk_load_on(T::HashedAccounts),
            "reconcile ends the accounts session"
        );
        assert!(
            s.env.snap_bulk_load_on(T::HashedStorages),
            "the storage session stays on through reconcile"
        );
        assert!(
            s.env.snap_bulk_load_on(T::Bytecodes),
            "the bytecode session stays on through reconcile"
        );
        s.phase("storage");
        s.progress.next_account = None;
        for a in [1u8, 2] {
            s.cursor = B256::repeat_byte(a + 1);
            s.put_slots(vec![order_set(a, 4)]).expect("slots");
        }
        s.phase("codes");
        for c in [b"code a".as_slice(), b"code b".as_slice()] {
            s.put_codes(vec![(keccak256(c), Bytes::copy_from_slice(c))])
                .expect("code");
        }
        s.settle().expect("settle");
        let slots = bulk_report(&s, T::HashedStorages);
        assert!(slots.appended_rows >= 8, "storage appended: {slots:?}");
        assert_eq!(slots.other_batches, 0, "{slots:?}");
        let codes = bulk_report(&s, T::Bytecodes);
        assert_eq!(codes.appended_rows, 2, "bytecodes appended: {codes:?}");
        assert_eq!(codes.other_batches, 0, "{codes:?}");
        s.phase("heal");
        assert!(!s.env.snap_bulk_load_on(T::HashedStorages));
        assert!(!s.env.snap_bulk_load_on(T::Bytecodes));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A discarded download leaves no hashed rows, and the stored progress is the fresh one for
    /// the same root: both are written by one transaction.
    #[test]
    fn discard_download_clears_the_rows_and_resets_the_stored_progress() {
        let (dir, mut s) = test_state("discard-reset");
        let root = s.progress.root;
        let accounts: Vec<(B256, Account)> = (1u64..=4)
            .map(|n| (keccak256(n.to_be_bytes()), bulk_account(n)))
            .collect();
        let mut accounts = accounts;
        accounts.sort_by_key(|(h, _)| *h);
        s.put_account_range(accounts, B256::ZERO, B256::repeat_byte(0xff), None, true)
            .expect("accounts");
        s.settle().expect("settle");
        assert!(!stored_accounts(&s).is_empty());
        assert_ne!(s.progress.next_account, Some(B256::ZERO));
        s.discard_download().expect("discard");
        assert!(stored_accounts(&s).is_empty());
        let rd = s.env.read().expect("read");
        assert_eq!(
            rd.range(T::HashedStorages, &[], None).expect("range").len(),
            0
        );
        assert_eq!(rd.range(T::TrieNodes, &[], None).expect("range").len(), 0);
        let row = rd
            .get(T::SnapProgress, PROGRESS_KEY)
            .expect("progress")
            .expect("progress row");
        drop(rd);
        let stored = dec_progress(&row).expect("decode progress");
        assert_eq!(stored.root, root);
        assert_eq!(stored.next_account, Some(B256::ZERO));
        assert!(stored.storage_next.is_empty());
        assert_eq!(s.progress.next_account, Some(B256::ZERO));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build: upper account ranges answered first and past the byte bound go to sorted
    /// runs, not into the table; the lower range is appended after them in key order, the runs
    /// stay visible to readers, and the stored progress keeps the spilled ranges open.
    #[test]
    fn shard_build_spills_rows_above_the_frontier_and_appends_them_in_key_order() {
        let (dir, mut s) = test_state("shard-accounts");
        s.set_shard_build(true);
        s.hold_bound.store(2 * HELD_ROW_BYTES, Ordering::Relaxed);
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let ranges = s.progress.account_ranges.clone();
        assert_eq!(ranges.len(), 2);
        let (hi_o, hi_l) = ranges[1];
        let (lo_o, lo_l) = ranges[0];
        let upper: Vec<(B256, Account)> = [0x90u8, 0xa0, 0xb0, 0xc0]
            .iter()
            .map(|b| (B256::repeat_byte(*b), bulk_account(1)))
            .collect();
        s.put_account_range(upper, hi_o, hi_l, None, false)
            .expect("upper");
        assert!(
            stored_accounts(&s).is_empty(),
            "rows above the frontier are not written early"
        );
        assert!(
            s.runs().files(shardruns::Kind::Accounts) > 0,
            "rows above the frontier past the bound go to runs"
        );
        assert_eq!(
            s.accounts().expect("accounts").len(),
            4,
            "spilled accounts are visible to readers"
        );
        let stored = stored_ranges(&s);
        assert!(
            stored.iter().any(|(o, _)| *o == hi_o[0]),
            "stored progress keeps the spilled upper range open: {stored:?}"
        );
        s.put_account_range(
            vec![(B256::repeat_byte(0x10), bulk_account(2))],
            lo_o,
            lo_l,
            None,
            true,
        )
        .expect("lower");
        s.settle().expect("settle");
        assert_eq!(stored_accounts(&s), vec![0x10, 0x90, 0xa0, 0xb0, 0xc0]);
        let r = bulk_report(&s, T::HashedAccounts);
        assert_eq!(
            r.other_batches, 0,
            "no account batch overlapped stored rows: {r:?}"
        );
        assert_eq!(r.appended_rows, 5);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build with prebuild: the slots of a finished account above the frontier go to runs,
    /// and a later write below the frontier must not hand its prebuild completion over while
    /// they are there. Its prebuilt storage root is the root of its slots, not the empty trie.
    #[test]
    fn shard_build_streams_out_of_order_split_account_chunks_in_key_order() {
        let _dir = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(_dir.path(), &names).expect("open env"));
        let mut s = SnapState::open_with_prebuild(env, B256::repeat_byte(0x01)).expect("open");
        assert!(!s.streams_chunk_slots(), "off without shard_build");
        s.set_shard_build(true);
        s.phase("storage");
        assert!(
            s.streams_chunk_slots(),
            "on with shard_build in storage phase"
        );
        s.order_bound.store(1024, Ordering::Relaxed);
        s.progress.next_account = None;
        let ha = B256::repeat_byte(0x42);
        s.cursor = B256::repeat_byte(0x50);
        let slots_hi: Vec<(B256, U256)> = (200u64..260)
            .map(|i| (B256::from(U256::from(i).to_be_bytes::<32>()), U256::from(i)))
            .collect();
        let slots_lo: Vec<(B256, U256)> = (1u64..60)
            .map(|i| (B256::from(U256::from(i).to_be_bytes::<32>()), U256::from(i)))
            .collect();
        // High chunk arrives first while lowest open cursor is still 0x00..01
        s.put_slots(vec![(
            ha,
            slots_hi,
            Some(B256::from(U256::from(1u64).to_be_bytes::<32>())),
        )])
        .expect("put high chunk");
        assert!(
            s.runs().files(shardruns::Kind::Slots) > 0,
            "out-of-order chunk spilled to disk"
        );
        // Low chunk finishes the account (cursor = None) -> streams merged in key order
        s.put_slots(vec![(ha, slots_lo, None)])
            .expect("put low chunk");
        s.settle().expect("settle");
        let pre = s.pre.clone().expect("prebuild enabled");
        pre.drain();
        if let Some(w) = &s.writer {
            w.settle(true).expect("writer settle");
        }
        assert_eq!(stored_slots(&s), 119);
        let real = s.slots_root(&ha).expect("slots root").expect("root");
        assert_ne!(real, EMPTY_ROOT_HASH);
        assert_eq!(
            s.cached_subtree_root(Some(ha), &HealNibbles::default()),
            Some(real),
            "prebuilt root matches merged out-of-order split-account slots"
        );
    }

    #[test]
    fn shard_build_storage_spill_keeps_the_prebuilt_storage_root() {
        let _dir = tempfile::tempdir().expect("tempdir");
        let dir = _dir.path();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir, &names).expect("open env"));
        let mut s = SnapState::open_with_prebuild(env, B256::repeat_byte(0x11)).expect("open");
        s.set_shard_build(true);
        s.order_bound.store(64 << 10, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(5);
        let nine = B256::repeat_byte(9);
        s.put_slots(vec![order_set(9, 520)]).expect("put 9");
        assert!(
            s.runs().files(shardruns::Kind::Slots) > 0,
            "slots of account 9 above the frontier past the bound go to runs"
        );
        assert!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_account(&nine),
            "account 9 has spilled slots"
        );
        // lower accounts are written below the frontier; account 9 stays in its runs
        s.put_slots(vec![order_set(2, 2), order_set(3, 2)])
            .expect("put 2 and 3");
        let pre = s.pre.clone().expect("prebuild enabled");
        let built = |s: &SnapState| {
            pre.drain();
            if let Some(w) = &s.writer {
                w.settle(true).expect("writer settle");
            }
            s.cached_subtree_root(Some(nine), &HealNibbles::default())
        };
        let early = built(&s);
        assert_ne!(
            early,
            Some(EMPTY_ROOT_HASH),
            "account 9 is not prebuilt as the empty storage trie while its slots are spilled"
        );
        s.settle().expect("settle");
        let cached = built(&s);
        let real = s.slots_root(&nine).expect("slots root").expect("root");
        assert_ne!(real, EMPTY_ROOT_HASH, "account 9 has slots");
        assert_eq!(
            cached,
            Some(real),
            "the prebuilt storage root of account 9 is the root of its slots"
        );
        assert_eq!(stored_slots(&s), 524);
        drop(s);
    }

    /// Shard build: an account spilled to a run and held again by a later answer reads as the
    /// newer held copy.
    #[test]
    fn shard_build_newer_held_account_wins_over_its_spilled_copy() {
        let (dir, mut s) = test_state("shard-newer-held");
        s.set_shard_build(true);
        s.hold_bound.store(2 * HELD_ROW_BYTES, Ordering::Relaxed);
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let ranges = s.progress.account_ranges.clone();
        assert_eq!(ranges.len(), 2);
        let (hi_o, hi_l) = ranges[1];
        let upper: Vec<(B256, Account)> = [0x90u8, 0xa0, 0xb0, 0xc0]
            .iter()
            .map(|b| (B256::repeat_byte(*b), bulk_account(1)))
            .collect();
        s.put_account_range(upper, hi_o, hi_l, None, false)
            .expect("upper");
        assert!(s.runs().files(shardruns::Kind::Accounts) > 0, "spilled");
        let nine = B256::repeat_byte(0x90);
        // a later answer for the same account holds it again, newer than its spilled copy
        {
            let mut b = s.bulk.lock().unwrap_or_else(|e| e.into_inner());
            b.accounts.rows.insert(nine, bulk_account(7));
        }
        assert!(
            s.bulk
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .accounts
                .rows
                .contains_key(&nine),
            "the newer answer is held"
        );
        assert!(
            s.spilled_accounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&nine),
            "the older copy is still in a run"
        );
        let got = s.accounts().expect("accounts");
        assert_eq!(
            got.get(&nine).map(|a| a.nonce),
            Some(7),
            "the newer held account wins over its older spilled copy"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build: unspill_slots performs zero run-file reads while all spilled keys are at or
    /// above the frontier, and immediately unlinks drained shards below the frontier while keeping
    /// higher shards untouched on disk.
    #[test]
    fn shard_build_unspill_slots_gates_in_o1_and_unlinks_drained_shards() {
        let (dir, mut s) = test_state("shard-unspill-o1");
        s.set_shard_build(true);
        s.order_bound.store(64 << 10, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x10);

        // Spill accounts across three shards (0x20, 0x40, 0x80), all above frontier 0x10.
        s.put_slots(vec![
            order_set(0x20, 200),
            order_set(0x40, 200),
            order_set(0x80, 200),
        ])
        .expect("spill three shards");
        assert_eq!(s.runs().shard_files(shardruns::Kind::Slots, 0x20), 1);
        assert_eq!(s.runs().shard_files(shardruns::Kind::Slots, 0x40), 1);
        assert_eq!(s.runs().shard_files(shardruns::Kind::Slots, 0x80), 1);
        let reads_after_spill = s.runs().read_files();

        // Repeated put_slots with frontier still <= 0x20 must do ZERO shard file reads.
        s.put_slots(vec![order_set(0x02, 2)]).expect("put 0x02");
        s.put_slots(vec![order_set(0x03, 2)]).expect("put 0x03");
        s.cursor = B256::repeat_byte(0x20);
        s.put_slots(vec![order_set(0x04, 2)]).expect("put 0x04");
        assert_eq!(
            s.runs().read_files(),
            reads_after_spill,
            "unspill_slots must read zero shard files when min_spilled >= frontier"
        );

        // Advance frontier to 0x50: shards 0x20 and 0x40 are read and immediately unlinked;
        // shard 0x80 stays on disk and is never read.
        s.cursor = B256::repeat_byte(0x50);
        s.put_slots(vec![order_set(0x05, 2)]).expect("put 0x05");
        if let Some(w) = &s.writer {
            w.settle(false).expect("writer commits the streamed slots");
        }
        assert_eq!(
            s.runs().read_files() - reads_after_spill,
            2,
            "only shards <= 0x50 (0x20 and 0x40) may be read"
        );
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x20),
            0,
            "drained shard 0x20 is unlinked immediately"
        );
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x40),
            0,
            "drained shard 0x40 is unlinked immediately"
        );
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x80),
            1,
            "shard 0x80 above frontier stays on disk"
        );

        // Final settle drains shard 0x80 and produces exact slot count and non-empty roots.
        s.settle().expect("settle");
        assert_eq!(s.runs().files(shardruns::Kind::Slots), 0);
        assert_eq!(stored_slots(&s), 608);
        for b in [0x20u8, 0x40, 0x80] {
            let root = s
                .slots_root(&B256::repeat_byte(b))
                .expect("slots_root")
                .expect("root present");
            assert_ne!(root, EMPTY_ROOT_HASH);
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build: account() skips disk reads when the key is not spilled and reads only shard
    /// ha[0] when present; flush_accounts skips disk reads below min_spilled and unlinks drained
    /// shards immediately.
    #[test]
    fn shard_build_account_lookup_and_flush_read_only_needed_shards() {
        let (dir, mut s) = test_state("shard-acct-o1");
        s.set_shard_build(true);
        s.hold_bound.store(2 * HELD_ROW_BYTES, Ordering::Relaxed);
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let ranges = s.progress.account_ranges.clone();
        let (hi_o, hi_l) = ranges[1];
        let (lo_o, lo_l) = ranges[0];
        let upper: Vec<(B256, Account)> = [0x90u8, 0xa0, 0xb0, 0xc0]
            .iter()
            .map(|b| (B256::repeat_byte(*b), bulk_account(u64::from(*b))))
            .collect();
        s.put_account_range(upper, hi_o, hi_l, None, false)
            .expect("upper spill");
        assert_eq!(s.runs().files(shardruns::Kind::Accounts), 4);
        let base_reads = s.runs().read_files();

        // Lookup for a non-spilled account reads zero shard files.
        assert!(s
            .account(&B256::repeat_byte(0x10))
            .expect("absent")
            .is_none());
        assert_eq!(s.runs().read_files(), base_reads);

        // Lookup for a spilled account reads only its single shard file.
        let got = s
            .account(&B256::repeat_byte(0xa0))
            .expect("present")
            .expect("account 0xa0");
        assert_eq!(got.nonce, 0xa0);
        assert_eq!(s.runs().read_files() - base_reads, 1);

        // Flushing accounts below 0x80 (where min spilled is 0x90) reads zero shard files.
        let reads_before_lo = s.runs().read_files();
        s.put_account_range(
            vec![(B256::repeat_byte(0x10), bulk_account(0x10))],
            lo_o,
            lo_l,
            Some(B256::repeat_byte(0x20)),
            false,
        )
        .expect("lower range");
        assert_eq!(s.runs().read_files(), reads_before_lo);

        // Advancing limit to 0xa5 reads shards 0x90 and 0xa0 and immediately unlinks them.
        s.flush_accounts(Some(B256::repeat_byte(0xa5)))
            .expect("flush 0xa5");
        assert_eq!(s.runs().read_files() - reads_before_lo, 2);
        assert_eq!(s.runs().shard_files(shardruns::Kind::Accounts, 0x90), 0);
        assert_eq!(s.runs().shard_files(shardruns::Kind::Accounts, 0xa0), 0);
        assert_eq!(s.runs().shard_files(shardruns::Kind::Accounts, 0xb0), 1);
        assert_eq!(s.runs().shard_files(shardruns::Kind::Accounts, 0xc0), 1);

        s.settle().expect("settle");
        assert_eq!(s.runs().files(shardruns::Kind::Accounts), 0);
        assert_eq!(stored_accounts(&s), vec![0x10, 0x90, 0xa0, 0xb0, 0xc0]);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build: a failed flush_ordered restores taken rows and metadata without cloning
    /// untouched rows above the frontier, and a retry commits every slot cleanly.
    #[test]
    fn shard_build_flush_ordered_error_rollback_restores_taken_rows() {
        let (dir, mut s) = test_state("shard-order-rollback");
        s.set_shard_build(true);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x10);

        // Hold rows above the frontier (0x50) and fail the flush that tries to write 0x05.
        s.put_slots(vec![order_set(0x50, 5)]).expect("hold 0x50");
        s.fail_held_flush.store(true, Ordering::Relaxed);
        let err = s.put_slots(vec![order_set(0x05, 4)]);
        assert!(err.is_err(), "injected flush failure must surface");
        assert_eq!(stored_slots(&s), 0, "failed flush wrote nothing");

        // Both taken rows (0x05) and untouched upper rows (0x50) remain in OrderBuf.
        {
            let buf = s.order.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(buf.rows.len(), 9);
            assert_eq!(buf.bytes, 9 * SLOT_BUF_BYTES);
            assert_eq!(buf.flushed_slots, 0);
            assert!(buf.cursors.contains_key(&B256::repeat_byte(0x05)));
            assert!(buf.cursors.contains_key(&B256::repeat_byte(0x50)));
        }

        // Next settle commits all 9 slots cleanly.
        s.settle().expect("settle after rollback");
        assert_eq!(stored_slots(&s), 9);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build: streaming unspill bounds OrderBuf peak bytes and emits bounded SlotJob chunks
    /// across multiple shards while preserving newer in-memory overwrites, deferred cursors, and
    /// rollback on injected failure.
    #[test]
    fn shard_build_streaming_unspill_bounds_order_buf_and_chunks() {
        let (dir, mut s) = test_state("shard-stream-unspill-bound");
        s.set_shard_build(true);
        // 128-slot spill bound (16 KiB) and 64-slot streaming chunk bound (8 KiB).
        s.order_bound.store(128 * SLOT_BUF_BYTES, Ordering::Relaxed);
        s.order_chunk_bound
            .store(64 * SLOT_BUF_BYTES, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x05);

        // Spill 4 shards (200 slots each = 800 slots >> 128-slot order_bound).
        for shard in [0x10u8, 0x20, 0x30, 0x80] {
            s.put_slots(vec![order_set(shard, 200)])
                .expect("put spilled shard");
        }
        assert_eq!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len_accounts(),
            4,
            "SpilledSlots tracks only spilled accounts, not individual slot keys"
        );
        let peak_before_unspill = s.order.lock().unwrap_or_else(|e| e.into_inner()).peak_bytes;

        // Hold a newer in-memory overwrite for slot 0 of account 0x20 (which is spilled).
        let acct20 = B256::repeat_byte(0x20);
        let slot0 = order_set(0x20, 1).1[0].0;
        let newer_val = U256::from(999_999u64);
        s.put_slots(vec![(acct20, vec![(slot0, newer_val)], None)])
            .expect("hold newer overwrite for 0x20");

        // Advance frontier to 0x50: shards 0x10, 0x20, 0x30 (600 slots) stream out in <= 64-slot
        // chunks without ever reloading spilled slots into OrderBuf::rows; shard 0x80 stays spilled.
        s.cursor = B256::repeat_byte(0x50);
        s.fail_held_flush.store(true, Ordering::Relaxed);
        assert!(
            s.flush_ordered(Some(s.storage_frontier())).is_err(),
            "injected failure must abort and restore OrderBuf without mutating runs"
        );
        assert_eq!(stored_slots(&s), 0);
        {
            let buf = s.order.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                buf.rows.get(&slot_key(&acct20, &slot0)),
                Some(&newer_val),
                "taken overwrite must be restored after dispatch failure"
            );
            assert_eq!(buf.rows.len(), 1);
        }
        s.fail_held_flush.store(false, Ordering::Relaxed);

        s.flush_ordered(Some(s.storage_frontier()))
            .expect("streaming flush up to 0x50");
        if let Some(w) = &s.writer {
            w.settle(false).expect("writer settle");
        }
        assert_eq!(stored_slots(&s), 600);
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x10),
            0,
            "drained shard 0x10 unlinked"
        );
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x20),
            0,
            "drained shard 0x20 unlinked"
        );
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x30),
            0,
            "drained shard 0x30 unlinked"
        );
        assert!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x80) > 0,
            "shard 0x80 above frontier stays spilled"
        );

        // Peak OrderBuf bytes must never spike to hold all 600 unspilled slots.
        let peak_after_unspill = s.order.lock().unwrap_or_else(|e| e.into_inner()).peak_bytes;
        assert!(
            peak_after_unspill <= peak_before_unspill + SLOT_BUF_BYTES,
            "streaming unspill must not reload spilled slots into OrderBuf (before={peak_before_unspill}, after={peak_after_unspill})"
        );
        let max_job_slots = s.peak_stream_job_slots.load(Ordering::Relaxed);
        assert!(
            max_job_slots > 0 && max_job_slots <= 64,
            "each streamed SlotJob must respect order_chunk_bound (got {max_job_slots} slots)"
        );

        // Settle drains remaining shard 0x80 (200 slots) and verifies newer overwrite won.
        s.settle().expect("settle remaining 0x80");
        assert_eq!(stored_slots(&s), 800);
        let rd = s.env.read().expect("read env");
        let got = rd
            .get(T::HashedStorages, &slot_key(&acct20, &slot0))
            .expect("get slot");
        assert_eq!(
            got.as_deref(),
            Some(enc_slot_value(newer_val).as_slice()),
            "in-memory row must win over spilled copy"
        );
        drop(rd);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build: a real writer failure after streaming flush takes rows out of OrderBuf must
    /// restore the taken in-memory overwrite so it survives and wins over the stale spilled value
    /// on retry.
    #[test]
    fn shard_build_streaming_flush_writer_error_preserves_newer_overwrite() {
        let (dir, mut s) = test_state("shard-stream-writer-rollback");
        s.set_shard_build(true);
        s.order_bound.store(128 * SLOT_BUF_BYTES, Ordering::Relaxed);
        s.order_chunk_bound
            .store(64 * SLOT_BUF_BYTES, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x05);

        for shard in [0x10u8, 0x20, 0x30, 0x80] {
            s.put_slots(vec![order_set(shard, 200)])
                .expect("put spilled shard");
        }

        let acct20 = B256::repeat_byte(0x20);
        let slot0 = order_set(0x20, 1).1[0].0;
        let newer_val = U256::from(999_999u64);
        s.put_slots(vec![(acct20, vec![(slot0, newer_val)], None)])
            .expect("hold newer overwrite for 0x20");

        // Fail Writer::send after flush_ordered_streaming has already taken OrderBuf entries.
        *s.writer
            .as_ref()
            .expect("writer")
            .failed
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some("test: writer failed".into());

        s.cursor = B256::repeat_byte(0x50);
        let err = s
            .flush_ordered(Some(s.storage_frontier()))
            .expect_err("writer failure must propagate");
        assert!(err.to_string().contains("test: writer failed"));

        {
            let buf = s.order.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(buf.rows.len(), 1, "held overwrite must be restored");
            assert_eq!(buf.rows.get(&slot_key(&acct20, &slot0)), Some(&newer_val));
            assert_eq!(buf.bytes, SLOT_BUF_BYTES);
            assert_eq!(buf.flushed_slots, 0);
            assert!(buf.cursors.contains_key(&acct20));
        }
        assert_eq!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len_accounts(),
            4,
            "SpilledSlots must remain intact on failure"
        );
        for shard in [0x10u8, 0x20, 0x30, 0x80] {
            assert!(s.runs().shard_files(shardruns::Kind::Slots, shard) > 0);
        }

        // Clear the writer failure and settle: all 800 slots commit and newer overwrite wins.
        *s.writer
            .as_ref()
            .expect("writer")
            .failed
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        s.settle().expect("settle after writer recovery");
        assert_eq!(stored_slots(&s), 800);
        let rd = s.env.read().expect("read env");
        let got = rd
            .get(T::HashedStorages, &slot_key(&acct20, &slot0))
            .expect("get slot");
        assert_eq!(
            got.as_deref(),
            Some(enc_slot_value(newer_val).as_slice()),
            "newer in-memory overwrite must survive writer failure and win over spilled value"
        );
        drop(rd);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shard build: a mid-stream run-file read error (truncated shard 0x30 run) after taking
    /// OrderBuf entries must propagate the error and restore held in-memory overwrites while
    /// keeping SpilledSlots and every run file with rows not handed over. The next flush then
    /// writes every slot.
    #[test]
    fn shard_build_streaming_flush_run_read_error_preserves_held_overwrites() {
        let (dir, mut s) = test_state("shard-stream-run-read-rollback");
        s.set_shard_build(true);
        s.order_bound.store(128 * SLOT_BUF_BYTES, Ordering::Relaxed);
        s.order_chunk_bound
            .store(64 * SLOT_BUF_BYTES, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x05);

        for shard in [0x10u8, 0x20, 0x30, 0x80] {
            s.put_slots(vec![order_set(shard, 200)])
                .expect("put spilled shard");
        }

        let acct20 = B256::repeat_byte(0x20);
        let acct30 = B256::repeat_byte(0x30);
        let slot0_20 = order_set(0x20, 1).1[0].0;
        let slot0_30 = order_set(0x30, 1).1[0].0;
        let newer_20 = U256::from(999_999u64);
        let newer_30 = U256::from(888_888u64);
        s.put_slots(vec![
            (acct20, vec![(slot0_20, newer_20)], None),
            (acct30, vec![(slot0_30, newer_30)], None),
        ])
        .expect("hold newer overwrites for 0x20 and 0x30");

        // Truncate the last byte of shard 0x30's run file to trigger a mid-stream read error.
        let paths_30 = s.runs().shard_file_paths(shardruns::Kind::Slots, 0x30);
        assert_eq!(paths_30.len(), 1);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&paths_30[0])
            .expect("open shard 0x30 run");
        let whole = std::fs::read(&paths_30[0]).expect("read shard 0x30 run");
        let len = f.metadata().expect("metadata").len();
        f.set_len(len - 1).expect("truncate last byte");
        drop(f);

        s.cursor = B256::repeat_byte(0x50);
        let err = s
            .flush_ordered(Some(s.storage_frontier()))
            .expect_err("truncated shard run must fail streaming flush");
        assert!(
            err.to_string().contains("short shard run"),
            "unexpected error: {err}"
        );

        {
            let buf = s.order.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(buf.rows.len(), 2, "both held overwrites must be restored");
            assert_eq!(buf.rows.get(&slot_key(&acct20, &slot0_20)), Some(&newer_20));
            assert_eq!(buf.rows.get(&slot_key(&acct30, &slot0_30)), Some(&newer_30));
            assert_eq!(buf.bytes, 2 * SLOT_BUF_BYTES);
            assert_eq!(buf.flushed_slots, 0);
            assert!(buf.cursors.contains_key(&acct20));
            assert!(buf.cursors.contains_key(&acct30));
        }
        assert_eq!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len_accounts(),
            4,
            "SpilledSlots must remain intact on mid-stream read error"
        );
        // the slots of 0x10 are all in slot jobs; the last ones of 0x20 were not handed over
        for shard in [0x20u8, 0x30, 0x80] {
            assert!(s.runs().shard_files(shardruns::Kind::Slots, shard) > 0);
        }

        std::fs::write(&paths_30[0], whole).expect("repair shard 0x30 run");
        s.settle()
            .expect("the next flush reads the runs that are left");
        assert_eq!(stored_slots(&s), 800);
        let rd = s.env.read().expect("read");
        for (acct, slot, value) in [(acct20, slot0_20, newer_20), (acct30, slot0_30, newer_30)] {
            assert_eq!(
                rd.get(T::HashedStorages, &slot_key(&acct, &slot))
                    .expect("get")
                    .as_deref(),
                Some(enc_slot_value(value).as_slice())
            );
        }
        drop(rd);

        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn acct_with(nonce: u64, root: B256) -> Account {
        Account {
            nonce,
            storage_root: root,
            code_hash: KECCAK256_EMPTY,
            ..Account::default()
        }
    }

    fn put_stored_accounts(s: &SnapState, rows: &[(B256, Account)]) {
        let tx = s.write().expect("write");
        for (h, a) in rows {
            tx.put(T::HashedAccounts, h.as_slice(), &a.rlp())
                .expect("put account");
        }
        tx.commit().expect("commit");
    }

    /// The batch selection `storage_batches` made before the scan was streamed.
    fn reference_storage_batches(
        s: &SnapState,
        max: usize,
        n: usize,
        held: &HashSet<B256>,
    ) -> (Vec<StorageBatch>, B256) {
        let mut out = Vec::new();
        let partial: Vec<(B256, B256)> = s
            .partial
            .iter()
            .filter(|(a, _)| !held.contains(*a))
            .take(n)
            .map(|(a, o)| (*a, *o))
            .collect();
        for (a, o) in partial {
            let acc = s.account(&a).expect("account").expect("present");
            out.push((o, vec![(a, acc.storage_root)]));
        }
        let mut cursor = s.cursor;
        if out.len() >= n {
            return (out, cursor);
        }
        let failed = Rc::new(Cell::new(false));
        let (mut batch, mut first, mut last) = (Vec::new(), None, None);
        for (ha, acc) in s.merged_accounts(s.cursor, &failed, None) {
            last = Some(ha);
            if acc.storage_root == EMPTY_ROOT_HASH || s.progress.storage_next.contains_key(&ha) {
                continue;
            }
            first.get_or_insert(ha);
            if held.contains(&ha) {
                continue;
            }
            batch.push((ha, acc.storage_root));
            if batch.len() >= max {
                out.push((B256::ZERO, std::mem::take(&mut batch)));
                if out.len() >= n {
                    break;
                }
            }
        }
        if !batch.is_empty() && out.len() < n {
            out.push((B256::ZERO, batch));
        }
        if let Some(c) = first.or(last) {
            cursor = c;
        }
        (out, cursor)
    }

    fn spill_rows(s: &SnapState, rows: &[(B256, Account)]) {
        let raw: Vec<(Vec<u8>, Vec<u8>)> =
            rows.iter().map(|(h, a)| (h.to_vec(), a.rlp())).collect();
        s.runs()
            .spill(s.env.path(), shardruns::Kind::Accounts, &raw)
            .expect("spill");
        let mut live = s.spilled_accounts.lock().unwrap_or_else(|e| e.into_inner());
        for (h, _) in rows {
            live.insert(*h);
        }
    }

    /// Storage batches see stored, held, and spilled accounts in key order, with the stored row
    /// winning over a held row and the newer held row winning over its spilled copy.
    #[test]
    fn storage_batches_stream_stored_held_and_spilled_accounts_with_the_same_precedence() {
        let (dir, mut s) = test_state("stream-batches-precedence");
        s.set_shard_build(true);
        let key = |b: u8| B256::repeat_byte(b);
        let root = |b: u8| B256::repeat_byte(b);
        put_stored_accounts(
            &s,
            &[
                (key(0x10), acct_with(1, root(0x11))),
                (key(0x30), acct_with(1, EMPTY_ROOT_HASH)),
                (key(0x50), acct_with(1, root(0x51))),
            ],
        );
        {
            let mut b = s.bulk.lock().unwrap_or_else(|e| e.into_inner());
            // older than the stored row of the same hash: the stored root must be chosen
            b.accounts.rows.insert(key(0x10), acct_with(9, root(0x19)));
            // newer than the spilled copy of the same hash: this root must be chosen
            b.accounts.rows.insert(key(0x20), acct_with(7, root(0x27)));
            b.accounts.rows.insert(key(0x40), acct_with(2, root(0x42)));
            b.accounts.bytes = b.accounts.rows.len() * HELD_ROW_BYTES;
        }
        spill_rows(
            &s,
            &[
                (key(0x20), acct_with(1, root(0x21))),
                (key(0x60), acct_with(3, root(0x63))),
                (key(0x70), acct_with(3, root(0x73))),
            ],
        );
        // a newer spilled run replaces the older spilled copy
        spill_rows(&s, &[(key(0x60), acct_with(4, root(0x64)))]);

        let held = HashSet::from([key(0x40)]);
        s.cursor = key(0x10);
        let (want, want_cursor) = reference_storage_batches(&s, 2, 3, &held);
        let got = s.storage_batches(2, 3, &held).expect("batches");
        assert_eq!(got, want, "streamed batches match the full merged scan");
        assert_eq!(s.cursor, want_cursor, "scan start moves the same way");
        let roots: Vec<B256> = got
            .iter()
            .flat_map(|(_, b)| b.iter().map(|(_, r)| *r))
            .collect();
        assert!(
            roots.contains(&root(0x11)),
            "stored row wins over held: {roots:?}"
        );
        assert!(
            !roots.contains(&root(0x19)),
            "held copy of a stored row is ignored"
        );
        assert!(
            roots.contains(&root(0x27)),
            "newer held row wins over spilled: {roots:?}"
        );
        assert!(
            !roots.contains(&root(0x21)),
            "older spilled copy is ignored"
        );
        assert!(
            roots.contains(&root(0x64)),
            "newer spilled run wins: {roots:?}"
        );
        assert!(!roots.contains(&root(0x63)), "older spilled run is ignored");

        let failed = Rc::new(Cell::new(false));
        let mut want_batch = Vec::new();
        let mut last = None;
        for (ha, acc) in s.merged_accounts(s.cursor, &failed, Some(STORAGE_SCAN_PAGE)) {
            last = Some(ha);
            if acc.storage_root == EMPTY_ROOT_HASH || s.progress.storage_next.contains_key(&ha) {
                continue;
            }
            want_batch.push((ha, acc.storage_root));
            if want_batch.len() >= 2 {
                break;
            }
        }
        let want_cursor = want_batch
            .first()
            .map(|(h, _)| *h)
            .or(last)
            .unwrap_or(s.cursor);
        let one = s.storage_batch(2).expect("batch");
        assert_eq!(
            one.1, want_batch,
            "single storage batch matches the full merged scan"
        );
        assert_eq!(s.cursor, want_cursor);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A request for the next storage batches stops once those batches are full, so it does not
    /// decode the spilled accounts past that point.
    #[test]
    fn storage_batches_stop_before_decoding_every_spilled_account() {
        let (dir, mut s) = test_state("stream-batches-early");
        s.set_shard_build(true);
        let n_acct = 4_000u32;
        let mut rows = Vec::new();
        for i in 0..n_acct {
            let mut h = [0u8; 32];
            h[0] = u8::try_from(i >> 8).expect("shard byte");
            h[1] = u8::try_from(i & 0xff).expect("key byte");
            h[31] = 1;
            rows.push((B256::from(h), acct_with(1, B256::repeat_byte(0x55))));
        }
        rows.sort_by_key(|(h, _)| *h);
        spill_rows(&s, &rows);
        let files = s.runs().files(shardruns::Kind::Accounts);
        assert!(
            files > 1,
            "the spilled accounts span several shards: {files}"
        );
        let held = HashSet::new();

        s.cursor = B256::ZERO;
        s.storage_scan_spilled_decoded.store(0, Ordering::Relaxed);
        let opened_before = s.runs().read_files();
        let got = s.storage_batches(4, 1, &held).expect("batches");
        let decoded = s.storage_scan_spilled_decoded.load(Ordering::Relaxed);
        let opened = s.runs().read_files() - opened_before;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.len(), 4);
        assert!(
            decoded > 0 && decoded < 64,
            "storage_batches decoded {decoded} spilled accounts for one batch of 4 out of {n_acct}"
        );
        assert!(
            opened > 0 && opened < u64::try_from(files).expect("file count"),
            "storage_batches opened {opened} of {files} spilled account run files"
        );

        s.cursor = B256::ZERO;
        s.storage_scan_spilled_decoded.store(0, Ordering::Relaxed);
        let opened_before = s.runs().read_files();
        let one = s.storage_batch(4).expect("batch");
        let decoded = s.storage_scan_spilled_decoded.load(Ordering::Relaxed);
        let opened = s.runs().read_files() - opened_before;
        assert_eq!(one.1.len(), 4);
        assert!(
            decoded > 0 && decoded < 64,
            "storage_batch decoded {decoded} spilled accounts for one batch of 4 out of {n_acct}"
        );
        assert!(
            opened > 0 && opened < u64::try_from(files).expect("file count"),
            "storage_batch opened {opened} of {files} spilled account run files"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// A finished slot shard is unlinked while the streaming flush still reads later shards,
    /// once the jobs that hold its rows are committed inline.
    #[test]
    fn finished_slot_shard_is_unlinked_before_the_streaming_flush_ends() {
        let (dir, mut s) = test_state("shard-early-unlink");
        s.set_shard_build(true);
        s.order_bound.store(64 << 10, Ordering::Relaxed);
        s.order_chunk_bound.store(4 << 10, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x10);
        s.put_slots(vec![
            order_set(0x20, 200),
            order_set(0x40, 200),
            order_set(0x80, 200),
        ])
        .expect("spill");
        assert!(s.runs().shard_files(shardruns::Kind::Slots, 0x20) > 0);
        assert!(s.runs().shard_files(shardruns::Kind::Slots, 0x40) > 0);
        // Commit each streamed job inline so a finished shard is durable before the next shard.
        s.behind = false;
        s.cursor = B256::repeat_byte(0x50);
        s.flush_ordered(Some(s.storage_frontier()))
            .expect("stream below 0x50");
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x20),
            0,
            "drained shard 0x20 unlinked"
        );
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x40),
            0,
            "drained shard 0x40 unlinked"
        );
        assert!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x80) > 0,
            "shard 0x80 above the frontier stays"
        );
        assert!(
            s.release.early_unlinks.load(Ordering::Relaxed) > 0,
            "a finished shard must be unlinked while a later shard is still read"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Slot shard runs stay on disk until the background writer commits the jobs that hold them.
    #[test]
    fn slot_shard_runs_stay_until_the_writer_commits() {
        let (dir, mut s) = test_state("shard-unlink-after-commit");
        s.set_shard_build(true);
        s.order_bound.store(64 << 10, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x10);
        s.put_slots(vec![
            order_set(0x20, 200),
            order_set(0x40, 200),
            order_set(0x80, 200),
        ])
        .expect("spill");
        assert!(s.runs().shard_files(shardruns::Kind::Slots, 0x20) > 0);
        // Start the writer while the frontier is still 0x10, then hold the write lock so
        // queued slot jobs cannot commit.
        s.put_slots(vec![order_set(0x01, 1)]).expect("start writer");
        s.writer
            .as_ref()
            .expect("writer")
            .settle(false)
            .expect("settle");
        s.cursor = B256::repeat_byte(0x50);
        let run_20 = s.runs().shard_file_paths(shardruns::Kind::Slots, 0x20);
        let held = s.env.write().expect("hold write lock");
        s.flush_ordered(Some(s.storage_frontier()))
            .expect("queue streamed slots");
        assert!(
            run_20.iter().all(|p| p.exists()),
            "shard 0x20 stays on disk until its slot jobs commit"
        );
        drop(held);
        s.writer
            .as_ref()
            .expect("writer")
            .settle(false)
            .expect("commit");
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x20),
            0,
            "shard 0x20 is unlinked after the commit"
        );
        assert!(!run_20.iter().any(|p| p.exists()));
        assert!(s.runs().shard_files(shardruns::Kind::Slots, 0x80) > 0);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Bytes of the run files on disk, whether or not the runs still list them.
    fn run_dir_bytes(env: &Env) -> u64 {
        std::fs::read_dir(env.path().join("snap-shard-runs")).map_or(0, |dir| {
            dir.map(|f| f.expect("entry").metadata().expect("metadata").len())
                .sum()
        })
    }

    /// A shard-build store in the storage phase with one large account part way at slot 1, whose
    /// slots `1..=n` are in two runs, odd and even slots, so a merge reads both side by side.
    fn split_account_in_runs(env: &Arc<Env>, root: B256, acct: B256, n: u64) -> SnapState {
        let mut s = SnapState::open(Arc::clone(env), root).expect("open");
        s.set_shard_build(true);
        s.phase("storage");
        s.progress.next_account = None;
        s.order_bound.store(1024, Ordering::Relaxed);
        s.cursor = B256::repeat_byte(0x50);
        for first in [1u64, 2] {
            let rows = (first..=n)
                .step_by(2)
                .map(|i| (slot_no(i), U256::from(i)))
                .collect();
            s.put_slots(vec![(acct, rows, Some(slot_no(1)))])
                .expect("spill");
        }
        assert!(
            s.runs().files(shardruns::Kind::Slots) >= 6,
            "each run is several segments"
        );
        s
    }

    fn slot_no(i: u64) -> B256 {
        B256::from(U256::from(i).to_be_bytes::<32>())
    }

    fn settle_writer(s: &SnapState) {
        if let Some(w) = &s.writer {
            w.settle(false).expect("writer settle");
        }
    }

    fn assert_slots_stored(env: &Env, acct: &B256, n: u64) {
        let rd = env.read().expect("read");
        for i in 1..=n {
            let got = rd
                .get(T::HashedStorages, &slot_key(acct, &slot_no(i)))
                .expect("get");
            assert_eq!(got.map(|v| U256::from_be_slice(&v)), Some(U256::from(i)));
        }
    }

    /// The runs of one large account shrink while the frontier moves through it, and each segment
    /// stays on disk until the slots it holds are committed. Were the runs kept until the account
    /// is done, all its slots would be on disk twice at the end.
    #[test]
    fn slot_run_segments_of_a_part_way_account_go_after_their_commit() {
        const N: u64 = 160_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).expect("open env"));
        let acct = B256::repeat_byte(0x42);
        let mut s = split_account_in_runs(&env, B256::repeat_byte(0x9b), acct, N);
        settle_writer(&s);
        let full = run_dir_bytes(&env);

        // The slot jobs up to the middle are handed over but cannot commit.
        s.cursor_to(acct, Some(slot_no(N / 2)));
        let held = env.write().expect("hold write lock");
        s.flush_ordered(Some(s.storage_frontier())).expect("flush");
        assert_eq!(run_dir_bytes(&env), full, "nothing goes before the commit");
        drop(held);
        settle_writer(&s);
        let half = run_dir_bytes(&env);
        assert!(
            half * 100 <= full * 70,
            "written segments of a part-way account are unlinked: {half} of {full} bytes left"
        );

        // A merge that starts again, as after a failed flush, does not need the unlinked segments.
        s.runs().drop_parked_shard(shardruns::Kind::Slots, acct[0]);
        s.order_chunk_bound
            .store(1024 * SLOT_BUF_BYTES, Ordering::Relaxed);
        s.cursor_to(acct, Some(slot_no(N)));
        s.flush_ordered(Some(s.storage_frontier())).expect("flush");
        settle_writer(&s);
        let last = run_dir_bytes(&env);
        assert!(last * 100 <= full * 40, "{last} of {full} bytes left");

        s.put_slots(vec![(acct, Vec::new(), None)]).expect("done");
        s.cursor = B256::repeat_byte(0x60);
        s.settle().expect("settle");
        assert_eq!(run_dir_bytes(&env), 0);
        assert_eq!(stored_slots(&s), usize::try_from(N).expect("count"));
        assert_slots_stored(&env, &acct, N);
        let log = s.slot_write_log.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            log.windows(2).all(|w| w[0] < w[1]),
            "each slot is written once, in key order"
        );
    }

    /// Every segment of an account can be unlinked before the account is done. The account is still
    /// tracked then, and the flush that passes it ends that, so its completion is handed over.
    #[test]
    fn an_account_without_run_files_left_ends_its_tracking() {
        const N: u64 = 80_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).expect("open env"));
        let acct = B256::repeat_byte(0x42);
        let mut s = split_account_in_runs(&env, B256::repeat_byte(0x9c), acct, N);
        s.cursor_to(acct, Some(slot_no(N + 1)));
        s.flush_ordered(Some(s.storage_frontier())).expect("flush");
        settle_writer(&s);
        assert_eq!(s.runs().files(shardruns::Kind::Slots), 0);
        assert_eq!(run_dir_bytes(&env), 0);
        s.put_slots(vec![(
            acct,
            vec![(slot_no(N + 1), U256::from(N + 1))],
            None,
        )])
        .expect("done");
        settle_writer(&s);
        assert!(s
            .spilled_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty());
        assert!(s
            .order
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .complete
            .is_empty());
        assert_slots_stored(&env, &acct, N + 1);
    }

    /// A process that stops after some segments are unlinked resumes from a cursor at or below the
    /// first slot that is not stored, drops the runs left, and gets the same slots.
    #[test]
    fn a_restart_after_segments_are_unlinked_asks_for_the_rest_again() {
        const N: u64 = 80_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).expect("open env"));
        let (acct, root) = (B256::repeat_byte(0x42), B256::repeat_byte(0x9d));
        let mut s = split_account_in_runs(&env, root, acct, N);
        let full = run_dir_bytes(&env);
        // the cursor reaches the store with the answer that moves it, as in a download
        s.put_slots(vec![(acct, Vec::new(), Some(slot_no(N / 2)))])
            .expect("move the cursor");
        settle_writer(&s);
        let left = run_dir_bytes(&env);
        assert!(left > 0 && left < full, "{left} of {full} bytes left");
        // no drop: a stopped process does not write what it holds
        std::mem::forget(s);

        let mut s = SnapState::open(Arc::clone(&env), root).expect("reopen");
        assert_eq!(run_dir_bytes(&env), 0, "old runs are dropped");
        let from = s.partial.get(&acct).copied().unwrap_or(B256::ZERO);
        assert!(
            from <= slot_no(N / 2),
            "the cursor is not past the frontier"
        );
        s.set_shard_build(true);
        s.phase("storage");
        let first = U256::from_be_bytes(from.0).to::<u64>().max(1);
        let rows = (first..=N).map(|i| (slot_no(i), U256::from(i))).collect();
        s.put_slots(vec![(acct, rows, None)]).expect("the rest");
        s.settle().expect("settle");
        assert_eq!(stored_slots(&s), usize::try_from(N).expect("count"));
        assert_slots_stored(&env, &acct, N);
    }

    /// The byte budget of a slot job is released before the commit finishes, so the sync thread
    /// can hand over the next answers while the commit runs.
    #[test]
    fn writer_budget_is_released_before_the_commit_finishes() {
        let (dir, mut s) = test_state("budget-before-commit");
        s.phase("storage");
        s.cursor = B256::repeat_byte(0xff);
        s.put_slots(vec![order_set(1, 1)]).expect("start writer");
        s.settle().expect("settle");
        WRITER_COMMIT_DELAY_MS.store(400, Ordering::Relaxed);
        s.put_slots(vec![order_set(2, 2)]).expect("queue");
        let budget = Arc::clone(&s.writer.as_ref().expect("writer").budget);
        let start = Instant::now();
        while budget.in_flight() == 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(budget.in_flight() > 0, "the queued job holds the budget");
        while budget.in_flight() > 0 && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(budget.in_flight(), 0, "the budget is released");
        let released = Instant::now();
        s.settle().expect("commit done");
        let after = released.elapsed();
        WRITER_COMMIT_DELAY_MS.store(0, Ordering::Relaxed);
        assert!(
            after >= Duration::from_millis(150),
            "settle still waits for the commit after the budget is released (waited {after:?})"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `release_committed` must release `pending` before acquiring `runs`, so a concurrent
    /// caller holding `runs` can never form an AB-BA deadlock with the slot writer.
    #[test]
    fn set_leaves_many_maintains_cached_slot_count_across_inserts_updates_and_deletes() {
        let (dir, mut s) = test_state("heal-slot-count");
        assert_eq!(s.counts().unwrap().1, 0);
        let acct = B256::repeat_byte(0x22);
        let make_slot = |tail: u8| {
            let mut b = [0u8; 32];
            b[0] = 0x10;
            b[31] = tail;
            B256::from(b)
        };
        let (s1, s2, s3) = (make_slot(1), make_slot(2), make_slot(3));
        s.put_slots(vec![(
            acct,
            vec![(s1, U256::from(1)), (s2, U256::from(2))],
            None,
        )])
        .unwrap();
        assert_eq!(held_slots(&s), Some(2));

        let under = HealNibbles::from_nibbles([0x1, 0x0]);
        let v1 = alloy_rlp::encode(U256::from(10));
        let v3 = alloy_rlp::encode(U256::from(30));
        // Overwrites s1, deletes s2, inserts s3 -> net slot count stays 2.
        s.set_leaves_many(vec![(Some(acct), under, None, vec![(s1, v1), (s3, v3)])])
            .unwrap();
        assert_eq!(
            held_slots(&s),
            Some(2),
            "set_leaves_many must maintain slots_held incrementally instead of clearing it"
        );
        assert_eq!(s.counts().unwrap().1, 2);

        // Deleting all leaves under 0x10 drops slot count to 0 without forgetting the cache.
        s.set_leaves_many(vec![(Some(acct), under, None, Vec::new())])
            .unwrap();
        assert_eq!(held_slots(&s), Some(0));
        assert_eq!(s.counts().unwrap().1, 0);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shard_release_never_holds_pending_while_waiting_for_runs() {
        let (dir, mut s) = test_state("shard-release-no-nested-lock");
        s.set_shard_build(true);
        s.order_bound.store(64 << 10, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x10);
        s.put_slots(vec![
            order_set(0x20, 200),
            order_set(0x40, 200),
            order_set(0x80, 200),
        ])
        .expect("spill");
        assert!(s.runs().shard_files(shardruns::Kind::Slots, 0x20) > 0);

        // Hold `pending` while a background thread calls `schedule_shards`. If `schedule_shards`
        // kept `runs` locked while waiting for `pending`, `runs.try_lock()` would stay contended.
        let job_seq = s.release.note_job();
        let pending_guard = s.release.pending.lock().unwrap_or_else(|e| e.into_inner());
        let release_sched = Arc::clone(&s.release);
        let sched_handle =
            std::thread::spawn(move || release_sched.schedule_shards(&[0x20], job_seq));
        // Give the scheduling thread time to snapshot `runs` and block on `pending`.
        std::thread::sleep(Duration::from_millis(50));
        let runs_free_while_pending_held = s.runs.try_lock().is_ok();
        drop(pending_guard);
        sched_handle.join().expect("schedule_shards thread");
        assert!(
            runs_free_while_pending_held,
            "schedule_shards must release runs before acquiring pending"
        );
        s.release.committed(job_seq);

        // Hold `runs` while a background thread calls `release_committed`. If `release_committed`
        // kept `pending` locked while waiting for `runs`, `pending.try_lock()` would stay
        // contended until `runs` is released.
        let runs_guard = s.runs();
        let release = Arc::clone(&s.release);
        let handle = std::thread::spawn(move || release.release_committed());

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut drained_while_runs_held = false;
        while Instant::now() < deadline {
            if let Ok(pending) = s.release.pending.try_lock() {
                if pending.is_empty() {
                    drained_while_runs_held = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(runs_guard);
        handle.join().expect("release_committed thread");

        assert!(
            drained_while_runs_held,
            "release_committed must drain and unlock pending before acquiring runs"
        );
        assert_eq!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x20),
            0,
            "committed shard 0x20 must be unlinked once runs is released"
        );
        assert!(
            s.runs().shard_files(shardruns::Kind::Slots, 0x80) > 0,
            "unscheduled shard 0x80 must stay"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Concurrent shard scheduling and commit-ordered unlinking across two threads never deadlocks
    /// and unlinks all committed shard files.
    #[test]
    fn concurrent_shard_schedule_and_release_never_deadlocks() {
        let (dir, mut s) = test_state("shard-release-concurrent");
        s.set_shard_build(true);
        s.order_bound.store(64 << 10, Ordering::Relaxed);
        s.phase("accounts");
        s.progress.next_account = None;
        s.phase("storage");
        s.cursor = B256::repeat_byte(0x01);
        s.put_slots(vec![
            order_set(0x10, 200),
            order_set(0x20, 200),
            order_set(0x30, 200),
            order_set(0x40, 200),
        ])
        .expect("spill");
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_w = Arc::clone(&done);
        let release_w = Arc::clone(&s.release);
        let writer = std::thread::spawn(move || {
            while !done_w.load(Ordering::Relaxed) {
                release_w.release_committed();
                std::thread::yield_now();
            }
            release_w.release_committed();
        });
        for _ in 0..500 {
            let seq = s.release.note_job();
            s.release.schedule_shards(&[0x10, 0x20, 0x30, 0x40], seq);
            s.release.committed(seq);
        }
        done.store(true, Ordering::Relaxed);
        writer.join().expect("writer thread");
        s.release.release_committed();
        for shard in [0x10u8, 0x20, 0x30, 0x40] {
            assert_eq!(
                s.runs().shard_files(shardruns::Kind::Slots, shard),
                0,
                "shard {shard:#x} must be unlinked"
            );
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slot_level_frontier_streams_lowest_partial_account_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
        s.phase("storage");
        let a1 = B256::repeat_byte(0x10);
        let a2 = B256::repeat_byte(0x20);
        s.cursor = B256::repeat_byte(0x30);

        // Deliver part 1 of large account a1 (cursor -> 0x05) and full account a2 > a1.
        let c1 = B256::repeat_byte(0x05);
        s.put_slots(vec![
            (
                a1,
                vec![
                    (B256::repeat_byte(0x01), U256::from(11u64)),
                    (B256::repeat_byte(0x02), U256::from(22u64)),
                ],
                Some(c1),
            ),
            (a2, vec![(B256::repeat_byte(0x01), U256::from(99u64))], None),
        ])
        .unwrap();

        if let Some(w) = &s.writer {
            w.settle(false).unwrap();
        }
        // a1's proven slots below c1 must already be in HashedStorages while a2 stays held.
        {
            let rd = env.read().unwrap();
            let a1_rows = rd.prefix(T::HashedStorages, a1.as_slice()).unwrap();
            assert_eq!(
                a1_rows.len(),
                2,
                "lowest partial account slots must flush immediately below its slot cursor"
            );
            let a2_rows = rd.prefix(T::HashedStorages, a2.as_slice()).unwrap();
            assert_eq!(
                a2_rows.len(),
                0,
                "higher account a2 must stay held until a1 completes"
            );
            drop(rd);
            let reopened = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
            assert_eq!(
                reopened.progress().storage_next.get(&a1),
                Some(&Some(c1)),
                "partial cursor of a1 must be durably persisted"
            );
        }

        // Deliver part 2 of a1 (completing a1): remaining a1 slots and held a2 slots both flush.
        s.put_slots(vec![(
            a1,
            vec![(B256::repeat_byte(0x06), U256::from(66u64))],
            None,
        )])
        .unwrap();
        if let Some(w) = &s.writer {
            w.settle(false).unwrap();
        }

        {
            let rd = env.read().unwrap();
            assert_eq!(
                rd.prefix(T::HashedStorages, a1.as_slice()).unwrap().len(),
                3
            );
            assert_eq!(
                rd.prefix(T::HashedStorages, a2.as_slice()).unwrap().len(),
                1
            );
            drop(rd);
            let reopened = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
            assert_eq!(
                reopened.progress().storage_next.get(&a1),
                Some(&None),
                "completed cursor of a1 must be marked done"
            );
        }
    }

    /// Shard build: the upper slots of the lowest partial account spill to runs while the
    /// slot-level frontier streams its proven prefix. Those upper slots must stay tracked and
    /// end up stored once the account finishes.
    #[test]
    fn slot_level_frontier_keeps_spilled_upper_slots_of_lowest_partial_account() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
        s.set_shard_build(true);
        s.phase("storage");
        s.progress.next_account = None;
        s.order_bound.store(8 * SLOT_BUF_BYTES, Ordering::Relaxed);
        let a1 = B256::repeat_byte(0x10);
        let a2 = B256::repeat_byte(0x20);
        s.cursor = B256::repeat_byte(0x30);
        let slot = |i: u64| B256::from(U256::from(i).to_be_bytes::<32>());
        let c1 = slot(100);
        let settle_writer = |s: &SnapState| {
            if let Some(w) = &s.writer {
                w.settle(true).unwrap();
            }
        };
        let stored = |a: B256| {
            env.read()
                .unwrap()
                .prefix(T::HashedStorages, a.as_slice())
                .unwrap()
                .len()
        };

        // Proven prefix of a1, still partial at c1.
        let prefix: Vec<(B256, U256)> = (1u64..5).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, prefix, Some(c1))]).unwrap();
        settle_writer(&s);

        // Upper slots of a1 (at or above c1) arrive early, a1 stays partial at c1, and a
        // higher account arrives too. Together they pass the byte bound and spill.
        let upper: Vec<(B256, U256)> = (100u64..140).map(|i| (slot(i), U256::from(i))).collect();
        let hi: Vec<(B256, U256)> = (1u64..40).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, upper, Some(c1)), (a2, hi, None)])
            .unwrap();
        settle_writer(&s);
        assert!(
            s.runs().files(shardruns::Kind::Slots) > 0,
            "upper slots of the partial account must spill to runs"
        );
        assert!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_account(&a1),
            "lowest partial account must stay tracked while its upper slots are in runs"
        );
        assert_eq!(stored(a1), 4, "only the proven prefix of a1 is stored yet");

        // A later flush at the same slot-level frontier must not drop a1 either.
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);
        assert!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_account(&a1),
            "a repeated slot-level flush must keep a1 tracked"
        );

        // Finish a1 and settle: every slot of a1 and a2 must be stored.
        s.put_slots(vec![(a1, vec![(slot(140), U256::from(140))], None)])
            .unwrap();
        s.settle().unwrap();
        settle_writer(&s);
        assert_eq!(
            stored(a1),
            45,
            "every slot of the lowest partial account must be stored"
        );
        assert_eq!(
            stored(a2),
            39,
            "every slot of the higher account must be stored"
        );
    }

    /// Repeated slot-level flushes must not stream the already written spilled prefix of the
    /// lowest partial account again. Every slot is written once, and the writes stay in key
    /// order so HashedStorages can keep appending. The upper slots still in runs must be stored.
    #[test]
    fn slot_level_frontier_does_not_rewrite_spilled_prefix_of_lowest_partial_account() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
        s.set_shard_build(true);
        s.phase("storage");
        s.progress.next_account = None;
        s.order_bound.store(8 * SLOT_BUF_BYTES, Ordering::Relaxed);
        let a1 = B256::repeat_byte(0x10);
        let a2 = B256::repeat_byte(0x20);
        s.cursor = B256::repeat_byte(0x30);
        let slot = |i: u64| B256::from(U256::from(i).to_be_bytes::<32>());
        let c1 = slot(100);
        let settle_writer = |s: &SnapState| {
            if let Some(w) = &s.writer {
                w.settle(true).unwrap();
            }
        };
        let stored = |a: B256| {
            env.read()
                .unwrap()
                .prefix(T::HashedStorages, a.as_slice())
                .unwrap()
                .len()
        };

        let c0 = slot(50);
        let prefix: Vec<(B256, U256)> = (1u64..5).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, prefix, Some(c0))]).unwrap();
        settle_writer(&s);

        // Slots at or above the partial cursor spill, including slots that a later cursor
        // advance will prove and stream.
        let upper: Vec<(B256, U256)> = (50u64..140).map(|i| (slot(i), U256::from(i))).collect();
        let hi: Vec<(B256, U256)> = (1u64..40).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, upper, Some(c0)), (a2, hi, None)])
            .unwrap();
        settle_writer(&s);
        assert!(
            s.runs().files(shardruns::Kind::Slots) > 0,
            "upper slots of the partial account must spill to runs"
        );
        assert_eq!(stored(a1), 4, "only the proven prefix of a1 is stored yet");

        // Advance the partial cursor so spilled slots 50..100 become proven and stream once.
        s.put_slots(vec![(a1, Vec::new(), Some(c1))]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);
        assert_eq!(
            stored(a1),
            54,
            "prefix plus spilled slots below the advanced cursor are stored"
        );

        for _ in 0..3 {
            s.flush_ordered(Some(s.storage_frontier())).unwrap();
            settle_writer(&s);
        }
        assert!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_account(&a1),
            "repeated slot-level flushes must keep a1 tracked while its upper slots are in runs"
        );

        s.put_slots(vec![(a1, vec![(slot(140), U256::from(140))], None)])
            .unwrap();
        s.settle().unwrap();
        settle_writer(&s);
        assert_eq!(
            stored(a1),
            95,
            "every slot of the lowest partial account must be stored"
        );
        assert_eq!(
            stored(a2),
            39,
            "every slot of the higher account must be stored"
        );

        let log = s
            .slot_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut seen = std::collections::BTreeSet::new();
        for key in &log {
            assert!(seen.insert(*key), "a slot must not be written twice");
        }
        assert!(
            log.windows(2).all(|w| w[0] <= w[1]),
            "slot writes must stay in key order"
        );
        assert_eq!(log.len(), 95 + 39, "each stored slot is written once");
    }

    fn scans(s: &SnapState) -> usize {
        s.missing_codes_scans
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn wanted_len(s: &SnapState) -> Option<usize> {
        s.wanted_codes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(HashSet::len)
    }

    fn coded(code: B256) -> Account {
        Account {
            code_hash: code,
            ..Account::default()
        }
    }

    #[test]
    fn wanted_codes_are_unknown_after_restart_with_stored_rows() {
        let (dir, mut s) = test_state("wanted-restart");
        let code = B256::repeat_byte(0xa1);
        s.put_accounts(vec![(B256::repeat_byte(0x21), coded(code))], None)
            .expect("put");
        s.settle().expect("settle");
        let root = s.progress.root;
        let env = Arc::clone(&s.env);
        drop(s);
        let s = SnapState::open(env, root).expect("reopen");
        assert_eq!(
            wanted_len(&s),
            None,
            "stored rows start with an unknown set"
        );
        let before = scans(&s);
        assert_eq!(s.missing_codes().expect("missing"), vec![code]);
        assert_eq!(scans(&s), before + 1, "the first lookup scans");
        assert_eq!(s.missing_codes().expect("missing again"), vec![code]);
        assert_eq!(scans(&s), before + 1, "the scan result is kept");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wanted_codes_are_forgotten_on_a_pivot_move() {
        let (dir, mut s) = test_state("wanted-pivot");
        let code = B256::repeat_byte(0xa2);
        s.put_accounts(vec![(B256::repeat_byte(0x22), coded(code))], None)
            .expect("put");
        assert_eq!(s.missing_codes().expect("missing"), vec![code]);
        let before = scans(&s);
        s.set_root(B256::repeat_byte(0x33)).expect("pivot move");
        assert_eq!(wanted_len(&s), None);
        assert_eq!(s.missing_codes().expect("after move"), vec![code]);
        assert_eq!(
            scans(&s),
            before + 1,
            "a pivot move makes the next lookup scan"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wanted_codes_follow_heal_writes() {
        let (dir, mut s) = test_state("wanted-heal");
        let code = B256::repeat_byte(0xa3);
        let healed = B256::repeat_byte(0xa4);
        s.put_accounts(vec![(B256::repeat_byte(0x23), coded(code))], None)
            .expect("put");
        assert_eq!(s.missing_codes().expect("missing"), vec![code]);
        let mut accounts = BTreeMap::new();
        accounts.insert(B256::repeat_byte(0x23), coded(code));
        accounts.insert(B256::repeat_byte(0x24), coded(healed));
        s.heal(accounts, BTreeMap::new()).expect("heal");
        let before = scans(&s);
        let mut got = s.missing_codes().expect("after heal");
        got.sort();
        let mut want = vec![code, healed];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(scans(&s), before, "heal records the code hashes it writes");

        s.set_leaves_many(Vec::new()).expect("bounded heal write");
        assert_eq!(wanted_len(&s), None);
        let before = scans(&s);
        let mut got = s.missing_codes().expect("after leaves");
        got.sort();
        assert_eq!(got, want);
        assert_eq!(
            scans(&s),
            before + 1,
            "a bounded heal write makes the next lookup scan"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wanted_codes_include_accounts_written_by_reconcile() {
        let (dir, mut s) = test_state("wanted-reconcile");
        let code = B256::repeat_byte(0xa5);
        let next = B256::repeat_byte(0xa6);
        s.put_accounts(vec![(B256::repeat_byte(0x25), coded(code))], None)
            .expect("put");
        assert_eq!(s.missing_codes().expect("missing"), vec![code]);
        let mut accounts = BTreeMap::new();
        accounts.insert(B256::repeat_byte(0x25), coded(code));
        accounts.insert(B256::repeat_byte(0x26), coded(next));
        s.reconcile(accounts).expect("reconcile");
        let before = scans(&s);
        let mut got = s.missing_codes().expect("after reconcile");
        got.sort();
        let mut want = vec![code, next];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(scans(&s), before, "reconcile records the new code hashes");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wanted_codes_require_only_codes_of_effective_accounts() {
        let (dir, mut s) = test_state("wanted-effective");
        let account = B256::repeat_byte(0x31);
        let old = B256::repeat_byte(0xb1);
        let new = B256::repeat_byte(0xb2);
        s.put_accounts(vec![(account, coded(old))], None)
            .expect("put");
        assert_eq!(s.missing_codes().expect("missing"), vec![old]);
        let mut accounts = BTreeMap::new();
        accounts.insert(account, coded(new));
        s.heal(accounts, BTreeMap::new()).expect("heal");
        let before = scans(&s);
        assert_eq!(
            s.missing_codes().expect("after heal"),
            vec![new],
            "a superseded code must not stay in the wanted set"
        );
        assert_eq!(
            scans(&s),
            before,
            "heal keeps the wanted set without a scan"
        );
        assert_eq!(wanted_len(&s), Some(1));

        let kept = B256::repeat_byte(0x32);
        let kept_code = B256::repeat_byte(0xb3);
        s.put_accounts(vec![(account, coded(new)), (kept, coded(kept_code))], None)
            .expect("second account");
        let mut dropped = BTreeMap::new();
        dropped.insert(kept, coded(kept_code));
        s.heal(dropped, BTreeMap::new()).expect("drop");
        let mut got = s.missing_codes().expect("after drop");
        got.sort();
        assert_eq!(got, vec![kept_code]);
        assert_eq!(wanted_len(&s), Some(1));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);

        let (dir, mut s) = test_state("wanted-overlay");
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let (hi_o, hi_l) = s.progress.account_ranges[1];
        let overlay = B256::repeat_byte(0x90);
        let stored = B256::repeat_byte(0xb4);
        let held = B256::repeat_byte(0xb5);
        s.put_account_range(vec![(overlay, coded(held))], hi_o, hi_l, None, false)
            .expect("held overlay");
        assert_eq!(s.missing_codes().expect("held"), vec![held]);
        s.put_accounts(
            vec![(overlay, coded(stored))],
            Some(B256::repeat_byte(0xff)),
        )
        .expect("stored row");
        let after_write = s.missing_codes().expect("overlay");
        assert!(
            after_write.contains(&stored),
            "a code an effective account still names must stay required"
        );
        s.rebuild_wanted_codes().expect("rebuild");
        assert_eq!(
            s.missing_codes().expect("after rebuild"),
            vec![stored],
            "the stored row wins, so only its code is required"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn env_reads(s: &SnapState) -> usize {
        s.env_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[test]
    fn normal_account_write_does_not_read_each_account() {
        let (dir, mut s) = test_state("wanted-no-read");
        let batch: Vec<_> = (0..=255u8)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[31] = i;
                (B256::from(hash), coded(B256::repeat_byte(0xc1)))
            })
            .collect();
        let before = env_reads(&s);
        s.put_accounts(batch, None).expect("put");
        assert_eq!(
            env_reads(&s),
            before,
            "put_accounts must not open a read per account"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);

        let (dir, mut s) = test_state("wanted-no-read-range");
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let (hi_o, hi_l) = s.progress.account_ranges[1];
        let before = env_reads(&s);
        s.put_account_range(
            vec![(B256::repeat_byte(0x90), coded(B256::repeat_byte(0xc2)))],
            hi_o,
            hi_l,
            None,
            false,
        )
        .expect("range");
        assert_eq!(
            env_reads(&s),
            before,
            "a range write and its flush must not open a read per account"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebuild_wanted_codes_drops_only_unnamed_hashes() {
        let (dir, mut s) = test_state("wanted-rebuild");
        let kept_account = B256::repeat_byte(0x41);
        let changed = B256::repeat_byte(0x42);
        let kept = B256::repeat_byte(0xd1);
        let old = B256::repeat_byte(0xd2);
        let new = B256::repeat_byte(0xd3);
        s.put_accounts(
            vec![(kept_account, coded(kept)), (changed, coded(old))],
            None,
        )
        .expect("put");
        s.put_accounts(vec![(changed, coded(new))], Some(B256::repeat_byte(0xff)))
            .expect("overwrite");
        let before = s.missing_codes().expect("before rebuild");
        assert!(before.contains(&kept), "a named code stays before rebuild");
        assert!(before.contains(&new), "the new code is required");
        s.rebuild_wanted_codes().expect("rebuild");
        let mut got = s.missing_codes().expect("after rebuild");
        got.sort();
        let mut want = vec![kept, new];
        want.sort();
        assert_eq!(got, want, "rebuild drops only a hash no account names");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wanted_codes_stay_unknown_when_discard_fails_and_empty_after_it_commits() {
        let (dir, mut s) = test_state("wanted-discard");
        s.phase("accounts");
        s.ensure_account_tasks(2).expect("tasks");
        let (hi_o, hi_l) = s.progress.account_ranges[1];
        let code = B256::repeat_byte(0xa7);
        s.put_account_range(
            vec![(B256::repeat_byte(0x90), coded(code))],
            hi_o,
            hi_l,
            None,
            false,
        )
        .expect("upper");
        assert_eq!(s.missing_codes().expect("missing"), vec![code]);
        s.fail_held_flush.store(true, Ordering::Relaxed);
        assert!(
            s.discard_download().is_err(),
            "discard fails before the clear"
        );
        assert_eq!(
            wanted_len(&s),
            None,
            "a failed discard leaves the set unknown"
        );
        let before = scans(&s);
        assert_eq!(s.missing_codes().expect("after failed discard"), vec![code]);
        assert_eq!(
            scans(&s),
            before + 1,
            "the unknown set is rebuilt by a scan"
        );

        s.discard_download().expect("discard");
        assert_eq!(
            wanted_len(&s),
            Some(0),
            "a committed discard leaves an empty set"
        );
        let before = scans(&s);
        assert!(s.missing_codes().expect("after discard").is_empty());
        assert_eq!(scans(&s), before, "the empty set is known");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct CodePeer {
        codes: BTreeMap<B256, Bytes>,
        empty_left: usize,
        always_empty: bool,
    }

    impl xone_snap::client::PeerSource for CodePeer {
        fn exchange(
            &mut self,
            req: xone_snap::codec::Message,
        ) -> Result<xone_snap::codec::Message, xone_snap::client::PeerError> {
            let xone_snap::codec::Message::GetByteCodes(r) = req else {
                return Err(xone_snap::client::PeerError::Unavailable);
            };
            if self.always_empty || self.empty_left > 0 {
                self.empty_left = self.empty_left.saturating_sub(1);
                return Ok(xone_snap::codec::Message::ByteCodes(
                    xone_snap::codec::ByteCodes {
                        id: r.id,
                        codes: Vec::new(),
                    },
                ));
            }
            let codes = r
                .hashes
                .iter()
                .filter_map(|h| self.codes.get(h).cloned())
                .collect();
            Ok(xone_snap::codec::Message::ByteCodes(
                xone_snap::codec::ByteCodes { id: r.id, codes },
            ))
        }
    }

    fn ready_code_store(
        tag: &str,
        writes: &[Vec<(B256, Account)>],
    ) -> (tempfile::TempDir, SnapState) {
        let last = writes.last().expect("writes");
        let root = xone_state::trie::state_root_hashed(last.iter().cloned());
        let dir = tempfile::Builder::new()
            .prefix(tag)
            .tempdir()
            .expect("temp");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).expect("open env"));
        let mut s = SnapState::open(env, root).expect("open");
        for (i, batch) in writes.iter().enumerate() {
            let next = if i + 1 == writes.len() {
                None
            } else {
                Some(B256::repeat_byte(0xff))
            };
            s.put_accounts(batch.clone(), next).expect("put");
        }
        s.finish_accounts().expect("finish");
        (dir, s)
    }

    #[test]
    fn first_empty_bytecode_answer_then_success_does_not_rebuild() {
        let code_bytes = Bytes::from_static(b"code-one");
        let code = keccak256(&code_bytes);
        let account = B256::repeat_byte(0x51);
        let (dir, mut s) = ready_code_store("codes-first-empty", &[vec![(account, coded(code))]]);
        let before = scans(&s);
        let mut peer = CodePeer {
            codes: BTreeMap::from([(code, code_bytes)]),
            empty_left: 1,
            always_empty: false,
        };
        xone_snap::client::sync(&mut s, &mut peer, &xone_snap::client::Config::default())
            .expect("sync");
        assert_eq!(
            scans(&s),
            before,
            "a first empty answer followed by success must not rebuild"
        );
        drop(s);
        drop(dir);
    }

    #[test]
    fn repeated_empty_answers_for_a_superseded_code_rebuild_once() {
        let old_bytes = Bytes::from_static(b"code-old");
        let new_bytes = Bytes::from_static(b"code-new");
        let old = keccak256(&old_bytes);
        let new = keccak256(&new_bytes);
        let account = B256::repeat_byte(0x52);
        let (dir, mut s) = ready_code_store(
            "codes-superseded",
            &[vec![(account, coded(old))], vec![(account, coded(new))]],
        );
        let before = scans(&s);
        let mut peer = CodePeer {
            codes: BTreeMap::from([(new, new_bytes)]),
            empty_left: 0,
            always_empty: false,
        };
        xone_snap::client::sync(&mut s, &mut peer, &xone_snap::client::Config::default())
            .expect("sync");
        assert_eq!(
            scans(&s),
            before + 1,
            "repeated empty answers for a superseded code rebuild once"
        );
        assert!(
            s.missing_codes().expect("missing").is_empty(),
            "the pass fetched the code the account still names"
        );
        drop(s);
        drop(dir);
    }

    #[test]
    fn exact_wanted_code_cache_is_not_rebuilt() {
        let code_bytes = Bytes::from_static(b"code-exact");
        let code = keccak256(&code_bytes);
        let account = B256::repeat_byte(0x53);
        let (dir, mut s) = ready_code_store("codes-exact", &[vec![(account, coded(code))]]);
        s.forget_wanted_codes();
        assert_eq!(s.missing_codes().expect("scan"), vec![code]);
        let before = scans(&s);
        assert_eq!(before, 1, "the lookup filled the cache with one scan");
        let mut peer = CodePeer {
            codes: BTreeMap::new(),
            empty_left: 0,
            always_empty: true,
        };
        let err = xone_snap::client::sync(&mut s, &mut peer, &xone_snap::client::Config::default())
            .expect_err("needed code stays unavailable");
        assert!(
            matches!(err, xone_snap::client::SyncError::Unavailable),
            "{err:?}"
        );
        assert_eq!(
            scans(&s),
            before,
            "an exact cache is not rebuilt on a terminal empty answer"
        );
        drop(s);
        drop(dir);
    }

    #[test]
    fn wanted_codes_skip_mdbx_probes_after_put_codes() {
        let (dir, mut s) = test_state("wanted-prune-after-put");
        let c1 = keccak256(b"code-one");
        let c2 = keccak256(b"code-two");
        s.put_accounts(
            vec![
                (B256::repeat_byte(0x31), coded(c1)),
                (B256::repeat_byte(0x32), coded(c2)),
            ],
            None,
        )
        .expect("put accounts");
        let mut first = s.missing_codes().expect("first missing");
        first.sort();
        let mut want = vec![c1, c2];
        want.sort();
        assert_eq!(first, want);

        s.put_codes(vec![
            (c1, Bytes::from_static(b"code-one")),
            (c2, Bytes::from_static(b"code-two")),
        ])
        .expect("put codes");
        s.settle().expect("settle");
        assert_eq!(
            wanted_len(&s),
            Some(0),
            "put_codes must remove stored hashes from wanted_codes"
        );
        let scans_before = scans(&s);
        let probes_before = s.has_codes_probes.load(Ordering::Relaxed);
        assert!(s.missing_codes().expect("second missing").is_empty());
        assert_eq!(
            scans(&s),
            scans_before,
            "second pass must not scan HashedAccounts"
        );
        assert_eq!(
            s.has_codes_probes.load(Ordering::Relaxed),
            probes_before,
            "second pass must not probe Bytecodes in MDBX once codes are stored"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wanted_codes_are_forgotten_when_code_flush_fails() {
        let (dir, mut s) = test_state("wanted-code-flush-fail");
        let code = keccak256(b"held-code-fail");
        s.put_accounts(vec![(B256::repeat_byte(0x33), coded(code))], None)
            .expect("put account");
        s.phase("codes");
        s.put_codes(vec![(code, Bytes::from_static(b"held-code-fail"))])
            .expect("put code");
        if s.env.snap_bulk_load_on(T::Bytecodes) {
            s.fail_held_flush.store(true, Ordering::Relaxed);
            assert!(s.settle().is_err(), "settle must fail");
            assert_eq!(
                wanted_len(&s),
                None,
                "a failed settle must forget wanted_codes so no code is skipped"
            );
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod writer_wait_tests {
    use super::*;

    fn slot_set(acct: u8, slot: u8, next: Option<u8>) -> SlotSet {
        (
            B256::repeat_byte(acct),
            vec![(B256::repeat_byte(slot), U256::from(slot))],
            next.map(B256::repeat_byte),
        )
    }

    fn waits(s: &SnapState) -> [(u64, u64); 3] {
        s.writer.as_ref().map_or([(0, 0); 3], Writer::waits)
    }

    /// A job that finds the byte budget full waits, and the wait is counted.
    #[test]
    fn a_budget_wait_is_counted() {
        let budget = ByteBudget::new(1024);
        let held = budget.acquire(1024);
        assert_eq!(budget.waits.load(Ordering::Relaxed), 0);
        let b = Arc::clone(&budget);
        let waiter = std::thread::spawn(move || drop(b.acquire(1)));
        std::thread::sleep(Duration::from_millis(60));
        drop(held);
        waiter.join().unwrap();
        assert_eq!(budget.waits.load(Ordering::Relaxed), 1);
        assert!(budget.waited.load(Ordering::Relaxed) >= 20_000_000);
        // a job that finds room does not count a wait
        drop(budget.acquire(1));
        assert_eq!(budget.waits.load(Ordering::Relaxed), 1);
    }

    /// While the writer cannot commit, the queue takes `WRITER_QUEUE` answers without a wait, the
    /// next one waits and is counted, and the byte budget still bounds what is queued.
    #[test]
    fn a_full_writer_queue_waits_and_the_wait_is_counted() {
        let (dir, mut s) = super::tests::test_state("queue-wait");
        s.phase("storage");
        // the storage scan is past every account here and no account is part way, so each answer
        // is below the frontier and goes to the writer at once, not into the key-order buffer
        s.cursor = B256::repeat_byte(0xff);
        // the first answer starts the writer
        s.put_slots(vec![slot_set(1, 1, None)]).unwrap();
        s.settle().unwrap();
        let env = s.env.clone();
        let held = env.write().expect("hold the write lock");
        // the writer takes this answer and blocks on the write lock, so it holds no queue slot
        s.put_slots(vec![slot_set(2, 0, None)]).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        for i in 0..WRITER_QUEUE {
            s.put_slots(vec![slot_set(2, u8::try_from(i % 251).unwrap(), None)])
                .unwrap();
        }
        let [(_, _), (_, qw), _] = waits(&s);
        assert_eq!(
            qw, 0,
            "the queue holds {WRITER_QUEUE} answers without a wait"
        );
        let in_flight = s.writer.as_ref().unwrap().budget.in_flight();
        assert!(in_flight > 0 && in_flight <= DEFAULT_WRITER_BUDGET_BYTES);
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let w = {
            // send from this thread: the queue is full, so it waits for the writer
            let t = Instant::now();
            std::thread::scope(|sc| {
                sc.spawn(|| {
                    std::thread::sleep(Duration::from_millis(80));
                    drop(held);
                    let _ = done_tx.send(());
                });
                s.put_slots(vec![slot_set(3, 3, None)]).unwrap();
            });
            t.elapsed()
        };
        done_rx.recv().unwrap();
        let [(_, _), (queue, qw), _] = waits(&s);
        assert_eq!(qw, 1, "the answer after a full queue waits once");
        assert!(queue >= 20_000_000, "{queue} ns waited, {w:?} in all");
        s.settle().unwrap();
        let distinct: std::collections::HashSet<u8> = (0..WRITER_QUEUE)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        // account 1 slot 1, account 2 slot 0 and its distinct slots, account 3 slot 3
        let want = 1 + 1 + distinct.len() - usize::from(distinct.contains(&0)) + 1;
        assert_eq!(
            s.counts().unwrap().1,
            want,
            "every queued answer is committed"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The storage phase ends into the codes phase without waiting for the queued slot writes;
    /// the codes phase keeps writing behind, and heal settles every write before it reads.
    #[test]
    fn storage_hands_over_to_codes_without_settling_and_heal_settles() {
        let (dir, mut s) = super::tests::test_state("handover");
        s.phase("storage");
        s.put_slots(vec![slot_set(1, 1, None)]).unwrap();
        s.settle().unwrap();
        let env = s.env.clone();
        let held = env.write().expect("hold the write lock");
        s.put_slots(vec![slot_set(2, 2, Some(7))]).unwrap();
        let t = Instant::now();
        s.phase("codes");
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "codes waited for the writer"
        );
        assert!(s.behind, "codes keeps writing behind");
        assert_eq!(waits(&s)[2].1, 1, "only the settle above ran");
        s.put_codes(vec![(keccak256(b"code"), Bytes::from_static(b"\x00"))])
            .unwrap();
        drop(held);
        s.phase("heal");
        assert!(!s.behind);
        let rd = s.env.read().unwrap();
        assert_eq!(
            rd.prefix(T::HashedStorages, B256::repeat_byte(2).as_slice())
                .unwrap()
                .len(),
            1,
            "heal sees the slots queued in storage"
        );
        assert!(rd
            .get(T::Bytecodes, keccak256(b"code").as_slice())
            .unwrap()
            .is_some());
        drop(rd);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A settle returns only after every job sent before it is committed, in order.
    #[test]
    fn settle_returns_after_every_queued_job_is_committed() {
        let (dir, mut s) = super::tests::test_state("settle-order");
        s.phase("storage");
        let env = s.env.clone();
        let held = env.write().expect("hold the write lock");
        for i in 1..=20u8 {
            s.put_slots(vec![slot_set(i, i, None)]).unwrap();
        }
        s.put_codes(vec![(keccak256(b"c"), Bytes::from_static(b"\x01"))])
            .unwrap();
        std::thread::scope(|sc| {
            sc.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                drop(held);
            });
            s.settle().unwrap();
        });
        let rd = s.env.read().unwrap();
        for i in 1..=20u8 {
            let a = B256::repeat_byte(i);
            assert_eq!(rd.prefix(T::HashedStorages, a.as_slice()).unwrap().len(), 1);
            assert_eq!(
                rd.get(T::SnapProgress, &[&[1u8][..], a.as_slice()].concat())
                    .unwrap()
                    .as_deref(),
                Some(&[0u8][..]),
                "the stored cursor is committed with its slots"
            );
        }
        assert!(rd
            .get(T::Bytecodes, keccak256(b"c").as_slice())
            .unwrap()
            .is_some());
        drop(rd);
        assert!(waits(&s)[2].1 >= 1);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const KILL_MARK: &str = "kill-child";

    /// A kill in the storage phase while slot writes are queued: the stored cursors do not pass
    /// the committed rows, and the reopened store asks for the lost slots again.
    #[test]
    fn a_kill_with_queued_slot_writes_keeps_stored_cursors_behind_committed_rows() {
        // the child runs with the store directory as its working directory
        let cwd = std::env::current_dir().expect("cwd");
        if cwd.join(KILL_MARK).exists() {
            let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Arc::new(Env::open(&cwd, &names).expect("open env"));
            let mut s = SnapState::open(env.clone(), B256::repeat_byte(0x11)).expect("open");
            s.phase("storage");
            // committed: account 1 is done
            s.put_slots(vec![slot_set(1, 1, None)]).unwrap();
            s.settle().unwrap();
            let held = env.write().expect("hold the write lock");
            // queued, not committed: accounts 2 and 3 move their cursors in memory only
            s.put_slots(vec![slot_set(2, 2, Some(5))]).unwrap();
            s.put_slots(vec![slot_set(3, 3, None)]).unwrap();
            assert_eq!(
                s.progress().storage_next.get(&B256::repeat_byte(3)),
                Some(&None)
            );
            std::mem::forget(held);
            std::process::exit(9);
        }
        let (dir, s) = super::tests::test_state("kill-queued");
        drop(s);
        std::fs::write(dir.join(KILL_MARK), b"").expect("mark");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "mdbx::snapstate::writer_wait_tests::a_kill_with_queued_slot_writes_keeps_stored_cursors_behind_committed_rows",
            ])
            .current_dir(&dir)
            .status()
            .expect("run the child");
        assert_eq!(status.code(), Some(9), "the child ends as a kill");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(&dir, &names).expect("reopen env"));
        let s = SnapState::open(env.clone(), B256::repeat_byte(0x11)).expect("reopen");
        let next = &s.progress().storage_next;
        assert_eq!(
            next.get(&B256::repeat_byte(1)),
            Some(&None),
            "committed cursor"
        );
        assert_eq!(
            next.get(&B256::repeat_byte(2)),
            None,
            "queued cursor not stored"
        );
        assert_eq!(
            next.get(&B256::repeat_byte(3)),
            None,
            "queued cursor not stored"
        );
        let rd = env.read().unwrap();
        for a in 1..=3u8 {
            let rows = rd
                .prefix(T::HashedStorages, B256::repeat_byte(a).as_slice())
                .unwrap()
                .len();
            let done = next.get(&B256::repeat_byte(a)) == Some(&None);
            assert!(
                !done || rows == 1,
                "account {a}: cursor done without its rows"
            );
        }
        drop(rd);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slot_level_frontier_streams_lowest_partial_account_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
        s.phase("storage");
        let a1 = B256::repeat_byte(0x10);
        let a2 = B256::repeat_byte(0x20);
        s.cursor = B256::repeat_byte(0x30);

        // Deliver part 1 of large account a1 (cursor -> 0x05) and full account a2 > a1.
        let c1 = B256::repeat_byte(0x05);
        s.put_slots(vec![
            (
                a1,
                vec![
                    (B256::repeat_byte(0x01), U256::from(11u64)),
                    (B256::repeat_byte(0x02), U256::from(22u64)),
                ],
                Some(c1),
            ),
            (a2, vec![(B256::repeat_byte(0x01), U256::from(99u64))], None),
        ])
        .unwrap();

        if let Some(w) = &s.writer {
            w.settle(false).unwrap();
        }
        // a1's proven slots below c1 must already be in HashedStorages while a2 stays held.
        {
            let rd = env.read().unwrap();
            let a1_rows = rd.prefix(T::HashedStorages, a1.as_slice()).unwrap();
            assert_eq!(
                a1_rows.len(),
                2,
                "lowest partial account slots must flush immediately below its slot cursor"
            );
            let a2_rows = rd.prefix(T::HashedStorages, a2.as_slice()).unwrap();
            assert_eq!(
                a2_rows.len(),
                0,
                "higher account a2 must stay held until a1 completes"
            );
            drop(rd);
            let reopened = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
            assert_eq!(
                reopened.progress().storage_next.get(&a1),
                Some(&Some(c1)),
                "partial cursor of a1 must be durably persisted"
            );
        }

        // Deliver part 2 of a1 (completing a1): remaining a1 slots and held a2 slots both flush.
        s.put_slots(vec![(
            a1,
            vec![(B256::repeat_byte(0x06), U256::from(66u64))],
            None,
        )])
        .unwrap();
        if let Some(w) = &s.writer {
            w.settle(false).unwrap();
        }

        {
            let rd = env.read().unwrap();
            assert_eq!(
                rd.prefix(T::HashedStorages, a1.as_slice()).unwrap().len(),
                3
            );
            assert_eq!(
                rd.prefix(T::HashedStorages, a2.as_slice()).unwrap().len(),
                1
            );
            drop(rd);
            let reopened = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
            assert_eq!(
                reopened.progress().storage_next.get(&a1),
                Some(&None),
                "completed cursor of a1 must be marked done"
            );
        }
    }

    /// Shard build: the upper slots of the lowest partial account spill to runs while the
    /// slot-level frontier streams its proven prefix. Those upper slots must stay tracked and
    /// end up stored once the account finishes.
    #[test]
    fn slot_level_frontier_keeps_spilled_upper_slots_of_lowest_partial_account() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
        s.set_shard_build(true);
        s.phase("storage");
        s.progress.next_account = None;
        s.order_bound.store(8 * SLOT_BUF_BYTES, Ordering::Relaxed);
        let a1 = B256::repeat_byte(0x10);
        let a2 = B256::repeat_byte(0x20);
        s.cursor = B256::repeat_byte(0x30);
        let slot = |i: u64| B256::from(U256::from(i).to_be_bytes::<32>());
        let c1 = slot(100);
        let settle_writer = |s: &SnapState| {
            if let Some(w) = &s.writer {
                w.settle(true).unwrap();
            }
        };
        let stored = |a: B256| {
            env.read()
                .unwrap()
                .prefix(T::HashedStorages, a.as_slice())
                .unwrap()
                .len()
        };

        // Proven prefix of a1, still partial at c1.
        let prefix: Vec<(B256, U256)> = (1u64..5).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, prefix, Some(c1))]).unwrap();
        settle_writer(&s);

        // Upper slots of a1 (at or above c1) arrive early, a1 stays partial at c1, and a
        // higher account arrives too. Together they pass the byte bound and spill.
        let upper: Vec<(B256, U256)> = (100u64..140).map(|i| (slot(i), U256::from(i))).collect();
        let hi: Vec<(B256, U256)> = (1u64..40).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, upper, Some(c1)), (a2, hi, None)])
            .unwrap();
        settle_writer(&s);
        assert!(
            s.runs().files(shardruns::Kind::Slots) > 0,
            "upper slots of the partial account must spill to runs"
        );
        assert!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_account(&a1),
            "lowest partial account must stay tracked while its upper slots are in runs"
        );
        assert_eq!(stored(a1), 4, "only the proven prefix of a1 is stored yet");

        // A later flush at the same slot-level frontier must not drop a1 either.
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);
        assert!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_account(&a1),
            "a repeated slot-level flush must keep a1 tracked"
        );

        // Finish a1 and settle: every slot of a1 and a2 must be stored.
        s.put_slots(vec![(a1, vec![(slot(140), U256::from(140))], None)])
            .unwrap();
        s.settle().unwrap();
        settle_writer(&s);
        assert_eq!(
            stored(a1),
            45,
            "every slot of the lowest partial account must be stored"
        );
        assert_eq!(
            stored(a2),
            39,
            "every slot of the higher account must be stored"
        );
    }

    /// Repeated slot-level flushes must not stream the already written spilled prefix of the
    /// lowest partial account again. Every slot is written once, and the writes stay in key
    /// order so HashedStorages can keep appending. The upper slots still in runs must be stored.
    #[test]
    fn slot_level_frontier_does_not_rewrite_spilled_prefix_of_lowest_partial_account() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
        s.set_shard_build(true);
        s.phase("storage");
        s.progress.next_account = None;
        s.order_bound.store(8 * SLOT_BUF_BYTES, Ordering::Relaxed);
        let a1 = B256::repeat_byte(0x10);
        let a2 = B256::repeat_byte(0x20);
        s.cursor = B256::repeat_byte(0x30);
        let slot = |i: u64| B256::from(U256::from(i).to_be_bytes::<32>());
        let c1 = slot(100);
        let settle_writer = |s: &SnapState| {
            if let Some(w) = &s.writer {
                w.settle(true).unwrap();
            }
        };
        let stored = |a: B256| {
            env.read()
                .unwrap()
                .prefix(T::HashedStorages, a.as_slice())
                .unwrap()
                .len()
        };

        let c0 = slot(50);
        let prefix: Vec<(B256, U256)> = (1u64..5).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, prefix, Some(c0))]).unwrap();
        settle_writer(&s);

        // Slots at or above the partial cursor spill, including slots that a later cursor
        // advance will prove and stream.
        let upper: Vec<(B256, U256)> = (50u64..140).map(|i| (slot(i), U256::from(i))).collect();
        let hi: Vec<(B256, U256)> = (1u64..40).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, upper, Some(c0)), (a2, hi, None)])
            .unwrap();
        settle_writer(&s);
        assert!(
            s.runs().files(shardruns::Kind::Slots) > 0,
            "upper slots of the partial account must spill to runs"
        );
        assert_eq!(stored(a1), 4, "only the proven prefix of a1 is stored yet");

        // Advance the partial cursor so spilled slots 50..100 become proven and stream once.
        s.put_slots(vec![(a1, Vec::new(), Some(c1))]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);
        assert_eq!(
            stored(a1),
            54,
            "prefix plus spilled slots below the advanced cursor are stored"
        );

        for _ in 0..3 {
            s.flush_ordered(Some(s.storage_frontier())).unwrap();
            settle_writer(&s);
        }
        assert!(
            s.spilled_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .has_account(&a1),
            "repeated slot-level flushes must keep a1 tracked while its upper slots are in runs"
        );

        s.put_slots(vec![(a1, vec![(slot(140), U256::from(140))], None)])
            .unwrap();
        s.settle().unwrap();
        settle_writer(&s);
        assert_eq!(
            stored(a1),
            95,
            "every slot of the lowest partial account must be stored"
        );
        assert_eq!(
            stored(a2),
            39,
            "every slot of the higher account must be stored"
        );

        let log = s
            .slot_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut seen = std::collections::BTreeSet::new();
        for key in &log {
            assert!(seen.insert(*key), "a slot must not be written twice");
        }
        assert!(
            log.windows(2).all(|w| w[0] <= w[1]),
            "slot writes must stay in key order"
        );
        assert_eq!(log.len(), 95 + 39, "each stored slot is written once");
    }

    #[test]
    fn prebuild_drain_does_not_stall_on_writer_idle_timeout() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(tmp.path(), &names).expect("open env"));
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x33)).expect("open");
        let pre = Arc::new(super::super::prebuild::Prebuild::start(Arc::clone(&env), 1));
        s.pre = Some(Arc::clone(&pre));
        s.phase("storage");
        s.writer = Some(Writer::start(
            Arc::clone(&s.env),
            Some(Arc::clone(&pre)),
            Arc::clone(&s.subtree_index),
            Arc::clone(&s.slots_held),
            Arc::clone(&s.release),
        ));

        const ACCOUNTS: usize = 320;
        const SLOTS_PER_ACCT: usize = 60;
        let tx = s.env.write().expect("write");
        let mut accounts = Vec::with_capacity(ACCOUNTS);
        for i in 0..ACCOUNTS {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&u64::try_from(i).expect("idx").to_be_bytes());
            let ha = B256::from(key);
            let mut sk = [0u8; 64];
            sk[..32].copy_from_slice(ha.as_slice());
            for j in 0..SLOTS_PER_ACCT {
                sk[56..64].copy_from_slice(&u64::try_from(j).expect("slot").to_be_bytes());
                tx.put(T::HashedStorages, &sk, &[1]).expect("put slot");
            }
            accounts.push(ha);
        }
        tx.commit().expect("commit");

        let writer_timeouts = Arc::clone(&s.writer.as_ref().expect("writer").idle_timeouts);
        writer_timeouts.store(0, std::sync::atomic::Ordering::Relaxed);
        for ha in &accounts {
            let g = pre.touch(ha);
            pre.complete(*ha, g, 0, usize::MAX);
        }
        pre.drain();
        if let Some(w) = &s.writer {
            w.settle(true).expect("settle");
        }
        let idle_timeouts = writer_timeouts.load(std::sync::atomic::Ordering::Relaxed);
        let built = pre.finish();
        assert_eq!(built.len(), ACCOUNTS, "all accounts prebuilt");
        assert!(
            idle_timeouts <= 3,
            "writer hit {idle_timeouts} WRITER_IDLE timeouts while draining {ACCOUNTS} accounts (expected <= 3)"
        );
    }

    #[test]
    fn missing_codes_and_finish_accounts_stream_without_full_table_materialization() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(tmp.path(), &names).expect("open env"));
        let mut s = SnapState::open(env, B256::repeat_byte(0x22)).expect("open");

        const ACCOUNTS: u32 = 10_000;
        let code_a = B256::repeat_byte(0xaa);
        let code_b = B256::repeat_byte(0xbb);
        let code_mdbx_wins = B256::repeat_byte(0xc1);
        let code_held_only = B256::repeat_byte(0xc2);
        let code_spilled_only = B256::repeat_byte(0xc3);
        let code_held_wins = B256::repeat_byte(0xc4);
        let code_spilled_loses = B256::repeat_byte(0xd1);
        let code_held_loses = B256::repeat_byte(0xd2);
        let non_empty_root = B256::repeat_byte(0x77);

        let key_of = |n: u32| -> B256 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&n.to_be_bytes());
            B256::from(key)
        };

        let tx = s.env.write().expect("write");
        for i in 0..ACCOUNTS {
            let key = key_of(i);
            let mut acc = Account::default();
            if i == 5 {
                acc.code_hash = code_mdbx_wins;
            } else if i == 100 {
                acc.code_hash = code_a;
            } else if i == 200 {
                acc.code_hash = code_b;
            }
            if i == 10 {
                acc.storage_root = non_empty_root;
            }
            let enc = acc.rlp();
            tx.put(T::HashedAccounts, key.as_slice(), &enc)
                .expect("put");
        }
        tx.commit().expect("commit");

        let k_spilled_only = key_of(ACCOUNTS + 1);
        let k_both = key_of(ACCOUNTS + 2);
        let k_held_only = key_of(ACCOUNTS + 3);
        let k_mdbx = key_of(5);
        {
            let mut b = s.bulk.lock().unwrap_or_else(|e| e.into_inner());
            b.accounts.rows.insert(
                k_spilled_only,
                Account {
                    code_hash: code_spilled_only,
                    storage_root: non_empty_root,
                    ..Account::default()
                },
            );
            b.accounts.rows.insert(
                k_both,
                Account {
                    code_hash: code_spilled_loses,
                    ..Account::default()
                },
            );
            b.accounts.rows.insert(
                k_mdbx,
                Account {
                    code_hash: code_spilled_loses,
                    ..Account::default()
                },
            );
        }
        s.shard_build = true;
        s.spill_accounts(None).expect("spill accounts");

        {
            let mut b = s.bulk.lock().unwrap_or_else(|e| e.into_inner());
            b.accounts.rows.insert(
                k_held_only,
                Account {
                    code_hash: code_held_only,
                    storage_root: non_empty_root,
                    ..Account::default()
                },
            );
            b.accounts.rows.insert(
                k_both,
                Account {
                    code_hash: code_held_wins,
                    storage_root: non_empty_root,
                    ..Account::default()
                },
            );
            b.accounts.rows.insert(
                k_mdbx,
                Account {
                    code_hash: code_held_loses,
                    storage_root: non_empty_root,
                    ..Account::default()
                },
            );
        }

        s.peak_account_scan_rows
            .store(0, std::sync::atomic::Ordering::Relaxed);
        // The rows above were written to the tables and overlays directly, so the wanted-code
        // set from open is stale. Forget it so missing_codes scans MDBX, held, and spilled rows.
        s.forget_wanted_codes();
        let missing = s.missing_codes().expect("missing_codes");
        s.finish_accounts().expect("finish_accounts");

        let mut expected_codes = vec![
            code_a,
            code_b,
            code_mdbx_wins,
            code_held_only,
            code_spilled_only,
            code_held_wins,
        ];
        expected_codes.sort();
        let mut got_codes = missing;
        got_codes.sort();
        assert_eq!(
            got_codes, expected_codes,
            "missing_codes must honor MDBX > held > spilled precedence"
        );
        assert!(
            !got_codes.contains(&code_spilled_loses) && !got_codes.contains(&code_held_loses),
            "overridden overlay codes must not be emitted"
        );

        assert_eq!(s.progress.storage_next.len(), 4);
        for k in [key_of(10), k_spilled_only, k_both, k_held_only] {
            assert!(
                s.progress.storage_next.contains_key(&k),
                "expected {k} in storage_next"
            );
        }
        assert!(
            !s.progress.storage_next.contains_key(&k_mdbx),
            "MDBX row with empty storage_root must override held row with non-empty storage_root"
        );

        let peak = s
            .peak_account_scan_rows
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            peak <= super::STORAGE_SCAN_PAGE + 16,
            "streaming missing_codes + finish_accounts held {peak} rows at once (expected <= {})",
            super::STORAGE_SCAN_PAGE + 16
        );
    }

    #[test]
    fn slot_level_frontier_resumes_shard_runs_without_rereading_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x99)).unwrap();
        s.set_shard_build(true);
        s.phase("storage");
        s.progress.next_account = None;
        s.order_bound.store(16 * SLOT_BUF_BYTES, Ordering::Relaxed);

        let a1 = B256::repeat_byte(0x10);
        let mut a2_bytes = [0x10u8; 32];
        a2_bytes[31] = 0x11;
        let a2 = B256::from(a2_bytes);
        s.cursor = B256::repeat_byte(0x30);
        let slot = |i: u64| B256::from(U256::from(i).to_be_bytes::<32>());
        let settle_writer = |s: &SnapState| {
            if let Some(w) = &s.writer {
                w.settle(true).unwrap();
            }
        };
        let stored = |a: B256| {
            env.read()
                .unwrap()
                .prefix(T::HashedStorages, a.as_slice())
                .unwrap()
                .len()
        };

        let prefix: Vec<(B256, U256)> = (1u64..=5).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, prefix, Some(slot(10)))]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);

        for chunk in 0u64..3 {
            let lo = 20 + chunk * 100;
            let batch: Vec<(B256, U256)> =
                (lo..lo + 100).map(|i| (slot(i), U256::from(i))).collect();
            s.put_slots(vec![(a1, batch, Some(slot(10)))]).unwrap();
            s.flush_ordered(Some(s.storage_frontier())).unwrap();
            settle_writer(&s);
        }
        let a2_slots: Vec<(B256, U256)> = (1u64..=80).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a2, a2_slots, None)]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);

        let shard = a1[0];
        let run_paths = s.runs().shard_file_paths(shardruns::Kind::Slots, shard);
        assert!(
            !run_paths.is_empty(),
            "upper slots of a1 must spill to runs"
        );
        let total_run_bytes: u64 = run_paths
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().len())
            .sum();
        let num_run_files = u64::try_from(run_paths.len()).unwrap_or(u64::MAX);
        assert!(total_run_bytes > 0);

        let bytes_before = s.runs().read_bytes();
        let files_before = s.runs().read_files();

        for step in 1u64..=10 {
            let next_cur = slot(20 + step * 30);
            s.put_slots(vec![(a1, Vec::new(), Some(next_cur))]).unwrap();
            s.flush_ordered(Some(s.storage_frontier())).unwrap();
            settle_writer(&s);
        }

        s.put_slots(vec![(a1, vec![(slot(400), U256::from(400))], None)])
            .unwrap();
        s.settle().unwrap();
        settle_writer(&s);

        let _ = (bytes_before, files_before);
        let bytes_read = s.runs().read_bytes();
        let files_read = s.runs().read_files();

        assert_eq!(stored(a1), 5 + 300 + 1, "every slot of a1 must be stored");
        assert_eq!(stored(a2), 80, "every slot of a2 must be stored");
        assert_eq!(
            files_read, num_run_files,
            "each spilled run file must be opened once across 10 slot-level flushes"
        );
        assert!(
            bytes_read <= total_run_bytes,
            "repeated slot-level flushes must not reread shard run bytes (read {bytes_read} B vs {total_run_bytes} B)"
        );

        let log = s
            .slot_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut seen = std::collections::BTreeSet::new();
        for key in &log {
            assert!(seen.insert(*key), "a slot must not be written twice");
        }
        assert!(
            log.windows(2).all(|w| w[0] <= w[1]),
            "slot writes must stay in key order"
        );
        assert_eq!(log.len(), 5 + 300 + 1 + 80);
    }
    #[test]
    fn slot_level_frontier_retries_cleanly_after_dropped_mid_stream_flush() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let mut s = SnapState::open(Arc::clone(&env), B256::repeat_byte(0x9a)).unwrap();
        s.set_shard_build(true);
        s.phase("storage");
        s.progress.next_account = None;
        s.order_bound.store(16 * SLOT_BUF_BYTES, Ordering::Relaxed);

        let a1 = B256::repeat_byte(0x10);
        let mut a2_bytes = [0x10u8; 32];
        a2_bytes[31] = 0x11;
        let a2 = B256::from(a2_bytes);
        s.cursor = B256::repeat_byte(0x30);
        let slot = |i: u64| B256::from(U256::from(i).to_be_bytes::<32>());
        let settle_writer = |s: &SnapState| {
            if let Some(w) = &s.writer {
                w.settle(true).unwrap();
            }
        };
        let stored_val = |a: B256, sl: B256| -> Option<U256> {
            let mut k = [0u8; 64];
            k[..32].copy_from_slice(a.as_slice());
            k[32..].copy_from_slice(sl.as_slice());
            env.read()
                .unwrap()
                .get(T::HashedStorages, &k)
                .unwrap()
                .map(|raw| U256::from_be_slice(&raw))
        };

        // Flush a small prefix of a1, then spill upper slots of a1 and a2 into shard runs.
        let prefix: Vec<(B256, U256)> = (1u64..=5).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, prefix, Some(slot(10)))]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);

        let upper: Vec<(B256, U256)> = (20u64..120).map(|i| (slot(i), U256::from(i))).collect();
        s.put_slots(vec![(a1, upper, Some(slot(10)))]).unwrap();
        let a2_slots: Vec<(B256, U256)> = (1u64..=60)
            .map(|i| (slot(i), U256::from(1000 + i)))
            .collect();
        s.put_slots(vec![(a2, a2_slots, None)]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);

        // Advance frontier to slot(60): streams 20..60 and parks the shard iterator.
        s.put_slots(vec![(a1, Vec::new(), Some(slot(60)))]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);
        for i in 20u64..60 {
            assert_eq!(stored_val(a1, slot(i)), Some(U256::from(i)));
        }
        assert_eq!(stored_val(a1, slot(60)), None);

        // Simulate a failed mid-stream flush that dropped its in-progress iterator instead of
        // parking it. The retry must reopen from byte 0, skip already-streamed prefix slots
        // via the streamed cursor, and write every remaining row cleanly.
        s.runs().drop_parked_shard(shardruns::Kind::Slots, a1[0]);
        let files_before = s.runs().read_files();

        s.put_slots(vec![(a1, Vec::new(), Some(slot(90)))]).unwrap();
        s.flush_ordered(Some(s.storage_frontier())).unwrap();
        settle_writer(&s);
        assert!(
            s.runs().read_files() > files_before,
            "retry after dropped iterator must reopen shard run"
        );
        for i in 20u64..90 {
            assert_eq!(stored_val(a1, slot(i)), Some(U256::from(i)));
        }

        // Complete a1 and settle all remaining slots of a1 and a2.
        s.put_slots(vec![(a1, vec![(slot(200), U256::from(200))], None)])
            .unwrap();
        s.settle().unwrap();
        settle_writer(&s);

        for i in 1u64..=5 {
            assert_eq!(stored_val(a1, slot(i)), Some(U256::from(i)));
        }
        for i in 20u64..120 {
            assert_eq!(stored_val(a1, slot(i)), Some(U256::from(i)));
        }
        assert_eq!(stored_val(a1, slot(200)), Some(U256::from(200)));
        for i in 1u64..=60 {
            assert_eq!(stored_val(a2, slot(i)), Some(U256::from(1000 + i)));
        }
    }

    #[test]
    fn wanted_codes_skip_the_second_account_scan() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(tmp.path(), &names).expect("open env"));
        let mut s = SnapState::open(env, B256::repeat_byte(0x22)).expect("open");
        let code = B256::repeat_byte(0xab);
        let acc = Account {
            code_hash: code,
            ..Account::default()
        };
        let ha = B256::repeat_byte(0x11);
        s.put_accounts(vec![(ha, acc)], None).expect("put accounts");
        let first = s.missing_codes().expect("first");
        assert_eq!(first, vec![code]);
        let scans = s
            .missing_codes_scans
            .load(std::sync::atomic::Ordering::Relaxed);
        let second = s.missing_codes().expect("second");
        assert_eq!(second, vec![code]);
        assert_eq!(
            s.missing_codes_scans
                .load(std::sync::atomic::Ordering::Relaxed),
            scans,
            "the second bytecode pass must not scan every account again"
        );
    }
    #[test]
    fn chunk_put_slots_prebuilds_storage_tries_and_finish_root_does_not_deadlock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).expect("open env"));
        // More than BUILT_QUEUE (16) accounts with storage so an undrained Sink would fill the
        // bounded prebuild channel and deadlock finish_root() -> Prebuild::drain().
        const ACCOUNTS: usize = 40;
        let mut acct_rows = Vec::with_capacity(ACCOUNTS);
        let mut slot_sets = Vec::with_capacity(ACCOUNTS);
        for i in 1..=ACCOUNTS {
            let mut ha_bytes = [0u8; 32];
            ha_bytes[0] = u8::try_from((i - 1) % 16).unwrap_or(0) * 16 + 1;
            ha_bytes[31] = u8::try_from(i).unwrap_or(0);
            let ha = B256::from(ha_bytes);
            let mut slots = Vec::new();
            let mut leaves = Vec::new();
            for j in 1u64..=4 {
                let mut sk = [0u8; 32];
                sk[31] = u8::try_from(j).unwrap_or(0);
                let s = B256::from(sk);
                let v = U256::from(u64::try_from(i).unwrap_or(0) * 100 + j);
                slots.push((s, v));
                leaves.push((alloy_trie::Nibbles::unpack(s), alloy_rlp::encode(v)));
            }
            leaves.sort_by_key(|a| a.0);
            let mut tmp_rows = Vec::new();
            let sroot = xone_state::rowbuild::root_of(
                xone_state::rowbuild::subtrie_rows_min_leaves(
                    &super::super::prebuild::prefix(&ha),
                    &alloy_trie::Nibbles::default(),
                    &leaves,
                    0,
                    &mut tmp_rows,
                )
                .as_ref(),
            );
            let acct = Account {
                nonce: u64::try_from(i).unwrap_or(0),
                balance: U256::from(u64::try_from(i).unwrap_or(0) * 10).into(),
                storage_root: sroot,
                ..Account::default()
            };
            acct_rows.push((ha, acct));
            slot_sets.push((ha, slots, None));
        }
        acct_rows.sort_by_key(|a| a.0);
        let mut s =
            SnapState::open_with_prebuild(env.clone(), B256::repeat_byte(0x99)).expect("open");
        // Chunk download writes before phase("accounts") / phase("storage"), so behind == false.
        assert!(!s.behind);
        s.put_account_range(acct_rows, B256::ZERO, B256::repeat_byte(0xff), None, true)
            .expect("put_account_range");
        s.put_slots(slot_sets).expect("put_slots");
        assert!(
            s.writer.is_some(),
            "chunk put_slots must start Writer so Prebuild::sink() drains while chunks arrive"
        );
        let expected = SnapState::state_root_of(&env).expect("expected state root");
        s.progress.root = expected;
        let got = s.finish_root().expect("finish_root must not deadlock");
        assert_eq!(got, expected, "finish_root matches exact state root");
    }

    #[test]
    fn out_of_order_parallel_chunks_prebuild_safely_and_match_state_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).expect("open env"));

        let mk_account = |first_byte: u8, id: u8, slots: &[(B256, U256)]| -> (B256, Account) {
            let mut ha_bytes = [0u8; 32];
            ha_bytes[0] = first_byte;
            ha_bytes[31] = id;
            let ha = B256::from(ha_bytes);
            let mut leaves: Vec<_> = slots
                .iter()
                .map(|(s, v)| (alloy_trie::Nibbles::unpack(*s), alloy_rlp::encode(*v)))
                .collect();
            leaves.sort_by_key(|a| a.0);
            let mut tmp = Vec::new();
            let sroot = xone_state::rowbuild::root_of(
                xone_state::rowbuild::subtrie_rows_min_leaves(
                    &super::super::prebuild::prefix(&ha),
                    &alloy_trie::Nibbles::default(),
                    &leaves,
                    0,
                    &mut tmp,
                )
                .as_ref(),
            );
            (
                ha,
                Account {
                    nonce: u64::from(id),
                    balance: U256::from(1000u64).into(),
                    storage_root: sroot,
                    ..Account::default()
                },
            )
        };

        let slot_key = |k: u8| {
            let mut b = [0u8; 32];
            b[0] = k;
            B256::from(b)
        };
        // Account A (high hash) arrives before Account B (low hash) — complete accounts out of order.
        let slots_a = vec![
            (slot_key(1), U256::from(11u64)),
            (slot_key(2), U256::from(22u64)),
        ];
        let slots_b = vec![
            (slot_key(3), U256::from(33u64)),
            (slot_key(4), U256::from(44u64)),
        ];
        // Account C is split across chunks arriving out of slot order.
        let mut slots_c_all = Vec::new();
        for k in 1u8..=12 {
            slots_c_all.push((slot_key(k * 10), U256::from(u64::from(k) * 7)));
        }
        let (ha_a, acct_a) = mk_account(0xd0, 1, &slots_a);
        let (ha_b, acct_b) = mk_account(0x20, 2, &slots_b);
        let (ha_c, acct_c) = mk_account(0x70, 3, &slots_c_all);

        let mut s =
            SnapState::open_with_prebuild(env.clone(), B256::repeat_byte(0xaa)).expect("open");
        let mut accounts = vec![(ha_b, acct_b), (ha_c, acct_c), (ha_a, acct_a)];
        accounts.sort_by_key(|a| a.0);
        s.put_account_range(accounts, B256::ZERO, B256::repeat_byte(0xff), None, true)
            .expect("put_account_range");

        // Complete accounts out of hash order.
        s.put_slots(vec![(ha_a, slots_a, None)]).expect("put A");
        s.put_slots(vec![(ha_b, slots_b, None)]).expect("put B");

        // Split account C: deliver chunks out of slot order (middle, then high/final, then low).
        s.put_slots(vec![(ha_c, slots_c_all[4..8].to_vec(), Some(slot_key(80)))])
            .expect("put C mid");
        s.put_slots(vec![(ha_c, slots_c_all[8..12].to_vec(), None)])
            .expect("put C hi");
        s.put_slots(vec![(ha_c, slots_c_all[0..4].to_vec(), Some(slot_key(40)))])
            .expect("put C lo");

        let expected = SnapState::state_root_of(&env).expect("expected root");
        s.progress.root = expected;
        let got = s.finish_root().expect("finish_root");
        assert_eq!(
            got, expected,
            "out-of-order split and whole chunks match state root"
        );
    }
}
