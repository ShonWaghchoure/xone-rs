//! The trie node rows of `--state.disk`: `TrieNodes` as a [`NodeRows`], the writes of a [`Flush`],
//! and the rebuild of the rows from the flat tables in one streamed pass.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

use alloy_primitives::{b256, B256, U256};
use alloy_rlp::Decodable;
use alloy_trie::{
    nodes::{BranchNodeRef, LeafNodeRef, RlpNode},
    Nibbles, TrieMask,
};
use xone_db::mdbx::{prefix_end, Env, MdbxError, Rd, TransactionKind, Tx, Wr, T};
use xone_state::{
    mpt::{ACCOUNT_PREFIX, PRUNE_DEPTH, STORAGE_PREFIX},
    pathpack,
    rowbuild::{self, Row},
    Account, Flush, NodeRows, RowReadFailed, Trie,
};

use super::diskflat::DiskFlat;
use xone_state::FlatRead;

/// The root of an empty trie.
const EMPTY_ROOT_HASH: B256 =
    b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

type R<V> = Result<V, MdbxError>;

/// `Meta` row: the state root that the rows of `TrieNodes` are. Written in the transaction that
/// writes the rows; absent while a rebuild runs.
pub const TRIEROOT_KEY: &[u8] = b"trieroot";

/// Rows of a rebuild that are written in one transaction.
const CHUNK_ROWS: usize = 100_000;
const CHUNK_ACCOUNTS: usize = 100_000;
/// Slots of one account that a rebuild holds before it writes the rows and prunes.
const CHUNK_SLOTS: usize = 200_000;
static CHUNK_SLOTS_SET: AtomicUsize = AtomicUsize::new(0);

pub(super) fn chunk_slots() -> usize {
    match CHUNK_SLOTS_SET.load(Ordering::Relaxed) {
        0 => CHUNK_SLOTS,
        n => n,
    }
}

/// Sets the slots of one account a rebuild holds before it writes and prunes (tests; 0 restores).
#[doc(hidden)]
pub fn set_chunk_slots(n: usize) {
    CHUNK_SLOTS_SET.store(n, Ordering::Relaxed);
}

pub struct MdbxRows(pub Arc<Env>);

/// The `Meta` schema marker of a datadir whose `TrieNodes` does not hold the leaf rows that the
/// flat tables give byte for byte.
pub const LEAFLESS_SCHEMA: u64 = 8;

/// The `Meta` schema marker of a datadir that is leafless and also omits a branch whose
/// children are all leaves. That branch is rebuilt from the flat tables when it is read.
pub const BOTTOM_OMIT_SCHEMA: u64 = 9;

/// The `Meta` schema marker of a new datadir: omits every `TrieNodes` row whose subtree holds at
/// most [`SUBTREE_OMIT_MAX_LEAVES`] flat leaves (rebuilt on demand from the flat tables) and
/// encodes `Bytecodes` with Zstd.
pub const SUBTREE_OMIT_SCHEMA: u64 = 10;

/// Maximum number of flat leaves in a subtree omitted from `TrieNodes` on schema 10.
/// Bounds every read-side derivation to at most `SUBTREE_OMIT_MAX_LEAVES + 1` contiguous flat rows.
pub const SUBTREE_OMIT_MAX_LEAVES: usize = 64;

/// Whether the `Meta` schema marker is `min` or newer. Every schema from 8 on is leafless, and
/// every schema from [`SUBTREE_OMIT_SCHEMA`] on omits small subtrees.
fn schema_at_least<K: TransactionKind>(tx: &Tx<'_, K>, min: u64) -> R<bool> {
    let v = tx.get_with(T::Meta, b"schema", |v| {
        <[u8; 8]>::try_from(v).is_ok_and(|a| u64::from_le_bytes(a) >= min)
    })?;
    Ok(v == Some(true))
}

fn schema_is<K: TransactionKind>(tx: &Tx<'_, K>, want: u64) -> R<bool> {
    let v = tx.get_with(T::Meta, b"schema", |v| v == want.to_le_bytes())?;
    Ok(v == Some(true))
}

fn leafless<K: TransactionKind>(tx: &Tx<'_, K>) -> R<bool> {
    schema_at_least(tx, LEAFLESS_SCHEMA)
}

fn omits_bottom<K: TransactionKind>(tx: &Tx<'_, K>) -> R<bool> {
    schema_is(tx, BOTTOM_OMIT_SCHEMA)
}

pub(super) fn omits_subtree<K: TransactionKind>(tx: &Tx<'_, K>) -> R<bool> {
    // schema 10 and every newer schema (11 packs HashedStorages on top of the schema-10 layout)
    schema_at_least(tx, SUBTREE_OMIT_SCHEMA)
}

pub(super) fn min_leaves_for<K: TransactionKind>(tx: &Tx<'_, K>) -> R<usize> {
    Ok(if omits_subtree(tx)? {
        SUBTREE_OMIT_MAX_LEAVES + 1
    } else {
        0
    })
}

/// The leaf row of the position `key`, made from the flat row under it. `None` when the trie of
/// the flat tables has no leaf row there: no key or several keys under the position, a parent that
/// is not a branch (the leaf is higher up), or a leaf short enough to be inline in its parent.
fn derived_leaf<K: TransactionKind>(tx: &Tx<'_, K>, key: &[u8]) -> R<Option<Vec<u8>>> {
    let Some((prefix, nibs)) = pathpack::unpack_packed(key) else {
        return Ok(None);
    };
    let (table, owner) = match prefix.split_first() {
        Some((&ACCOUNT_PREFIX, [])) => (T::HashedAccounts, &prefix[1..]),
        Some((&STORAGE_PREFIX, ha)) if ha.len() == 32 => (T::HashedStorages, ha),
        _ => return Ok(None),
    };
    // the first two flat rows of this trie whose hashed key starts with the nibbles `path`
    let under = |path: &[u8]| -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut low = [0u8; 32];
        for (i, n) in path.iter().enumerate() {
            low[i / 2] |= n << (4 * (1 - i % 2));
        }
        let mut rows = tx.range_limit(table, &[owner, &low[..]].concat(), None, 2)?;
        rows.retain(|(k, _)| {
            k.len() == owner.len() + 32
                && k.starts_with(owner)
                && Nibbles::unpack(&k[owner.len()..])
                    .to_vec()
                    .starts_with(path)
        });
        Ok(rows)
    };
    let mut found = under(&nibs)?;
    if found.len() != 1 {
        return Ok(None);
    }
    if let Some((_, parent)) = nibs.split_last() {
        if under(parent)?.len() < 2 {
            return Ok(None);
        }
    }
    let Some((k, v)) = found.pop() else {
        return Ok(None);
    };
    let value = if table == T::HashedAccounts {
        v
    } else {
        if v.len() > 32 {
            return Err(MdbxError::corrupted());
        }
        alloy_rlp::encode(U256::from_be_slice(&v))
    };
    let path = Nibbles::unpack(&k[owner.len()..]).slice(nibs.len()..);
    let mut rlp = Vec::new();
    LeafNodeRef::new(&path, &value).rlp(&mut rlp);
    Ok((rlp.len() >= 32).then_some(rlp))
}

/// Whether the node RLP is a leaf: two items, the first a path with the leaf flag.
fn is_leaf(rlp: &[u8]) -> bool {
    let mut b = rlp;
    let Ok(alloy_rlp::Header { list: true, .. }) = alloy_rlp::Header::decode(&mut b) else {
        return false;
    };
    let Ok(path) = alloy_rlp::Header::decode_bytes(&mut b, false) else {
        return false;
    };
    path.first().is_some_and(|f| f & 0x20 != 0)
        && alloy_rlp::Header::decode_bytes(&mut b, false).is_ok()
        && b.is_empty()
}

/// The flat leaves of this trie whose hashed key starts with `path`, at most `limit` of them.
type FlatLeaves = Vec<(Nibbles, Vec<u8>)>;

#[cfg(test)]
static TEST_SUBTREE_DERIVATIONS: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static TEST_FLAT_RANGE_SCANS: AtomicUsize = AtomicUsize::new(0);

fn nib_prefix_matches(key_tail: &[u8], path: &[u8]) -> bool {
    for (i, &n) in path.iter().enumerate() {
        let b = key_tail[i / 2];
        let kn = if i % 2 == 0 { b >> 4 } else { b & 0x0f };
        if kn != n {
            return false;
        }
    }
    true
}

fn nibble_prefix_bounds(owner: &[u8], path: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut low = [0u8; 32];
    for (i, &n) in path.iter().enumerate() {
        low[i / 2] |= n << (4 * (1 - i % 2));
    }
    let mut from = Vec::with_capacity(owner.len() + 32);
    from.extend_from_slice(owner);
    from.extend_from_slice(&low);
    let to = if let Some(j) = path.iter().rposition(|&n| n < 0x0f) {
        let mut high = [0u8; 32];
        for (i, &n) in path[..j].iter().enumerate() {
            high[i / 2] |= n << (4 * (1 - i % 2));
        }
        high[j / 2] |= (path[j] + 1) << (4 * (1 - j % 2));
        let mut end = Vec::with_capacity(owner.len() + 32);
        end.extend_from_slice(owner);
        end.extend_from_slice(&high);
        Some(end)
    } else if owner.is_empty() {
        None
    } else {
        prefix_end(owner)
    };
    (from, to)
}

#[allow(dead_code)]
fn count_leaves_gt<K: TransactionKind>(
    tx: &Tx<'_, K>,
    table: T,
    owner: &[u8],
    path: &[u8],
    limit: usize,
) -> R<bool> {
    #[cfg(test)]
    TEST_FLAT_RANGE_SCANS.fetch_add(1, Ordering::Relaxed);
    let (from, to) = nibble_prefix_bounds(owner, path);
    tx.count_gt(table, &from, to.as_deref(), limit, |k, v| {
        if k.len() != owner.len() + 32
            || !k.starts_with(owner)
            || !nib_prefix_matches(&k[owner.len()..], path)
        {
            return Ok(false);
        }
        if table == T::HashedStorages {
            if v.len() > 32 {
                return Err(MdbxError::corrupted());
            }
            return Ok(!U256::from_be_slice(v).is_zero());
        }
        Ok(true)
    })
}

fn leaves_under<K: TransactionKind>(
    tx: &Tx<'_, K>,
    prefix: &[u8],
    path: &[u8],
    limit: usize,
) -> R<Option<FlatLeaves>> {
    #[cfg(test)]
    TEST_FLAT_RANGE_SCANS.fetch_add(1, Ordering::Relaxed);
    let (table, owner) = match prefix.split_first() {
        Some((&ACCOUNT_PREFIX, [])) => (T::HashedAccounts, &prefix[1..]),
        Some((&STORAGE_PREFIX, ha)) if ha.len() == 32 => (T::HashedStorages, ha),
        _ => return Ok(None),
    };
    let (from, to) = nibble_prefix_bounds(owner, path);
    let rows = tx.range_limit(table, &from, to.as_deref(), limit)?;
    let mut out = Vec::with_capacity(rows.len());
    for (k, v) in rows {
        if k.len() != owner.len() + 32
            || !k.starts_with(owner)
            || !nib_prefix_matches(&k[owner.len()..], path)
        {
            break;
        }
        let value = if table == T::HashedAccounts {
            v
        } else {
            if v.len() > 32 {
                return Err(MdbxError::corrupted());
            }
            let value = U256::from_be_slice(&v);
            if value.is_zero() {
                continue;
            }
            alloy_rlp::encode(value)
        };
        let nibs = Nibbles::unpack(&k[owner.len()..]);
        out.push((nibs, value));
    }
    Ok(Some(out))
}

/// Scans matching non-zero flat leaves under `(owner, path)` up to `max_leaves + 1`.
/// Pages past any zero-valued storage rows so the heavy-subtree decision matches
/// `count_leaves_gt`. Returns `Ok(None)` when more than `max_leaves` non-zero leaves exist
/// (without unpacking nibbles or RLP-encoding storage values), and `Ok(Some(leaves))` otherwise
/// so callers reuse the scanned leaves.
fn leaves_under_if_le<K: TransactionKind>(
    tx: &Tx<'_, K>,
    table: T,
    owner: &[u8],
    path: &[u8],
    max_leaves: usize,
) -> R<Option<FlatLeaves>> {
    let (mut from, to) = nibble_prefix_bounds(owner, path);
    let page_limit = max_leaves + 1;
    let mut kept: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    loop {
        #[cfg(test)]
        TEST_FLAT_RANGE_SCANS.fetch_add(1, Ordering::Relaxed);
        let rows = tx.range_limit(table, &from, to.as_deref(), page_limit)?;
        let more = rows.len() == page_limit;
        let next_from = rows.last().map(|(k, _)| [k.as_slice(), &[0]].concat());
        let mut stopped = false;
        for (k, v) in rows {
            if k.len() != owner.len() + 32
                || !k.starts_with(owner)
                || !nib_prefix_matches(&k[owner.len()..], path)
            {
                stopped = true;
                break;
            }
            if table == T::HashedStorages {
                if v.len() > 32 {
                    return Err(MdbxError::corrupted());
                }
                if U256::from_be_slice(&v).is_zero() {
                    continue;
                }
            }
            if kept.len() >= max_leaves {
                return Ok(None);
            }
            kept.push((k, v));
        }
        if stopped || !more {
            break;
        }
        let Some(next) = next_from else {
            break;
        };
        from = next;
    }
    let mut out = Vec::with_capacity(kept.len());
    for (k, v) in kept {
        let value = if table == T::HashedAccounts {
            v
        } else {
            alloy_rlp::encode(U256::from_be_slice(&v))
        };
        let nibs = Nibbles::unpack(&k[owner.len()..]);
        out.push((nibs, value));
    }
    Ok(Some(out))
}

/// The branch at `key`, rebuilt from the flat tables, when every child of that branch is a leaf.
/// `None` when the position is not such a branch: fewer than two leaves, an extension, a child
/// that is itself a branch or an extension, or a node shorter than 32 bytes (inline in its parent).
fn derived_bottom<K: TransactionKind>(tx: &Tx<'_, K>, key: &[u8]) -> R<Option<Vec<u8>>> {
    let Some((prefix, nibs)) = pathpack::unpack_packed(key) else {
        return Ok(None);
    };
    let d = nibs.len();
    if d >= 64 {
        return Ok(None);
    }
    // A bottom branch has at most 16 leaves, one per child. 17 means some child is not a leaf.
    let Some(leaves) = leaves_under(tx, &prefix, &nibs, 17)? else {
        return Ok(None);
    };
    if leaves.len() < 2 || leaves.len() == 17 {
        return Ok(None);
    }
    let first = &leaves[0].0;
    let last = &leaves[leaves.len() - 1].0;
    if first.common_prefix_length(last) > d {
        return Ok(None);
    }
    let mut stack = Vec::new();
    let mut mask = TrieMask::default();
    let mut rest = leaves.as_slice();
    while let Some((k, _)) = rest.first() {
        let Some(nib) = k.get(d) else {
            return Ok(None);
        };
        let n = rest.partition_point(|(x, _)| x.get(d) == Some(nib));
        if n != 1 {
            return Ok(None);
        }
        let (leaf_key, value) = &rest[0];
        let mut buf = Vec::new();
        LeafNodeRef::new(&leaf_key.slice(d + 1..), value).rlp(&mut buf);
        stack.push(RlpNode::from_rlp(&buf));
        mask.set_bit(nib);
        rest = &rest[n..];
    }
    if stack.len() < 2 {
        return Ok(None);
    }
    let mut buf = Vec::new();
    BranchNodeRef::new(&stack, mask).rlp(&mut buf);
    Ok((buf.len() >= 32).then_some(buf))
}

/// Whether `nibs[..d-1]` is a branch in the trie (there exists at least one non-zero flat leaf
/// under `parent = nibs[..d-1]` outside `nibs`). Uses at most two `O(1)` single-row range probes.
fn has_sibling_at_parent<K: TransactionKind>(
    tx: &Tx<'_, K>,
    prefix: &[u8],
    nibs: &[u8],
    first_leaf: &Nibbles,
) -> R<bool> {
    let Some((&last_nib, parent)) = nibs.split_last() else {
        return Ok(false);
    };
    if let Some(first_under_parent) = leaves_under(tx, prefix, parent, 1)? {
        if first_under_parent
            .first()
            .is_some_and(|(k, _)| k != first_leaf)
        {
            return Ok(true);
        }
    }
    if last_nib >= 0x0f {
        return Ok(false);
    }
    let (table, owner) = match prefix.split_first() {
        Some((&ACCOUNT_PREFIX, [])) => (T::HashedAccounts, &prefix[1..]),
        Some((&STORAGE_PREFIX, ha)) if ha.len() == 32 => (T::HashedStorages, ha),
        _ => return Ok(false),
    };
    let mut low = [0u8; 32];
    for (i, n) in parent.iter().enumerate() {
        low[i / 2] |= n << (4 * (1 - i % 2));
    }
    let d = parent.len();
    low[d / 2] |= (last_nib + 1) << (4 * (1 - d % 2));
    let rows = tx.range_limit(table, &[owner, &low[..]].concat(), None, 1)?;
    if let Some((k, v)) = rows.into_iter().next() {
        if k.len() != owner.len() + 32 || !k.starts_with(owner) {
            return Ok(false);
        }
        let k_nibs = Nibbles::unpack(&k[owner.len()..]);
        if !k_nibs.to_vec().starts_with(parent) {
            return Ok(false);
        }
        if table == T::HashedStorages {
            if v.len() > 32 {
                return Err(MdbxError::corrupted());
            }
            if U256::from_be_slice(&v).is_zero() {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    Ok(false)
}

/// The node at `key`, rebuilt from the flat tables, when its subtree holds between 1 and
/// `max_leaves` flat leaves and `key` is a valid node position of the whole trie.
/// `None` when the subtree is empty, exceeds `max_leaves`, is not a node position, or encodes
/// to fewer than 32 bytes (inline in its parent).
fn derived_subtree<K: TransactionKind>(
    tx: &Tx<'_, K>,
    key: &[u8],
    max_leaves: usize,
) -> R<Option<Vec<u8>>> {
    let Some((prefix, nibs)) = pathpack::unpack_packed(key) else {
        return Ok(None);
    };
    let d = nibs.len();
    if d > 64 {
        return Ok(None);
    }
    let Some(leaves) = leaves_under(tx, &prefix, &nibs, max_leaves + 1)? else {
        return Ok(None);
    };
    if leaves.is_empty() || leaves.len() > max_leaves {
        return Ok(None);
    }
    if d > 0 {
        let is_branch_at_d = leaves.len() >= 2
            && leaves[0]
                .0
                .common_prefix_length(&leaves[leaves.len() - 1].0)
                == d;
        if !is_branch_at_d && !has_sibling_at_parent(tx, &prefix, &nibs, &leaves[0].0)? {
            return Ok(None);
        }
    }
    #[cfg(test)]
    TEST_SUBTREE_DERIVATIONS.fetch_add(1, Ordering::Relaxed);
    let buf = rowbuild::encode_node_at(d, &leaves);
    Ok((buf.len() >= 32).then_some(buf))
}

/// Whether the row `key` = `node` is one that a leafless datadir does not store; if so, whatever
/// is stored at `key` is deleted. A node that differs from what the flat tables give stays stored.
/// Schema 8 omits leaves; schema 9 also omits bottom branches; schema 10 omits every node whose
/// subtree has at most [`SUBTREE_OMIT_MAX_LEAVES`] flat leaves.
#[cfg(test)]
fn omitted(tx: &Wr, key: &[u8], node: &[u8]) -> R<bool> {
    let omit = if omits_subtree(tx)? {
        derived_subtree(tx, key, SUBTREE_OMIT_MAX_LEAVES)?.as_deref() == Some(node)
    } else {
        omitted_legacy_check(tx, key, node, omits_bottom(tx)?)?
    };
    if !omit {
        return Ok(false);
    }
    tx.del(T::TrieNodes, key)?;
    Ok(true)
}

fn omitted_legacy_check(tx: &Wr, key: &[u8], node: &[u8], bottom: bool) -> R<bool> {
    let leaf = is_leaf(node) && derived_leaf(tx, key)?.as_deref() == Some(node);
    Ok(leaf || (bottom && !is_leaf(node) && derived_bottom(tx, key)?.as_deref() == Some(node)))
}

/// Evaluates the schema-10 subtree omission rule across a batch of `(key, node)` rows without
/// re-reading flat leaves or re-encoding subtrees for every row along the same path.
fn omitted_subtree_batch(tx: &Wr, rows: &[(&[u8], &[u8])]) -> R<Vec<bool>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NodeState {
        Unknown,
        Heavy,
        Covered,
    }

    let mut omit = vec![false; rows.len()];
    if rows.is_empty() {
        return Ok(omit);
    }

    let mut by_prefix: BTreeMap<Vec<u8>, Vec<(Vec<u8>, usize)>> = BTreeMap::new();
    for (idx, (k, _)) in rows.iter().enumerate() {
        let Some((prefix, nibs)) = pathpack::unpack_packed(k) else {
            continue;
        };
        if nibs.len() > 64 {
            continue;
        }
        let valid_prefix = match prefix.split_first() {
            Some((&ACCOUNT_PREFIX, [])) => true,
            Some((&STORAGE_PREFIX, ha)) => ha.len() == 32,
            _ => false,
        };
        if !valid_prefix {
            continue;
        }
        by_prefix.entry(prefix).or_default().push((nibs, idx));
    }

    let mut derived_rows: Vec<Row> = Vec::new();
    let mut chain: Vec<usize> = Vec::new();

    for (prefix, mut entries) in by_prefix {
        let (table, owner) = match prefix.split_first() {
            Some((&ACCOUNT_PREFIX, [])) => (T::HashedAccounts, &prefix[1..]),
            Some((&STORAGE_PREFIX, ha)) if ha.len() == 32 => (T::HashedStorages, ha),
            _ => continue,
        };
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut paths: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut spans: Vec<(usize, usize)> = Vec::with_capacity(entries.len());
        let mut pos = 0usize;
        while pos < entries.len() {
            let start = pos;
            pos += 1;
            while pos < entries.len() && entries[pos].0 == entries[start].0 {
                pos += 1;
            }
            paths.push(entries[start].0.clone());
            spans.push((start, pos));
        }

        let m = paths.len();
        let mut parent: Vec<Option<usize>> = vec![None; m];
        let mut has_child: Vec<bool> = vec![false; m];
        let mut stack: Vec<usize> = Vec::new();
        for i in 0..m {
            while let Some(&top) = stack.last() {
                if paths[i].starts_with(&paths[top]) {
                    break;
                }
                stack.pop();
            }
            if let Some(&p) = stack.last() {
                parent[i] = Some(p);
                has_child[p] = true;
            }
            stack.push(i);
        }

        let mut state = vec![NodeState::Unknown; m];
        for leaf_i in 0..m {
            if has_child[leaf_i] || state[leaf_i] != NodeState::Unknown {
                continue;
            }
            chain.clear();
            let mut cur = Some(leaf_i);
            while let Some(u) = cur {
                chain.push(u);
                cur = parent[u];
            }
            chain.reverse();

            let mut lo = 0usize;
            while lo < chain.len() && state[chain[lo]] == NodeState::Heavy {
                lo += 1;
            }
            let mut hi = chain.len();
            let mut root_leaves: Option<FlatLeaves> = None;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                match leaves_under_if_le(
                    tx,
                    table,
                    owner,
                    &paths[chain[mid]],
                    SUBTREE_OMIT_MAX_LEAVES,
                )? {
                    None => {
                        for &u in &chain[lo..=mid] {
                            state[u] = NodeState::Heavy;
                        }
                        lo = mid + 1;
                    }
                    Some(found) => {
                        root_leaves = Some(found);
                        hi = mid;
                    }
                }
            }
            if lo == chain.len() {
                continue;
            }

            let root_idx = chain[lo];
            let root_path = &paths[root_idx];
            let mut end_idx = root_idx + 1;
            while end_idx < m && paths[end_idx].starts_with(root_path) {
                end_idx += 1;
            }
            for s in &mut state[root_idx..end_idx] {
                *s = NodeState::Covered;
            }

            let Some(leaves) = root_leaves else {
                continue;
            };
            if leaves.is_empty() || leaves.len() > SUBTREE_OMIT_MAX_LEAVES {
                continue;
            }

            let d_root = root_path.len();
            let root_valid = if d_root == 0 {
                true
            } else {
                let is_branch_at_d = leaves.len() >= 2
                    && leaves[0]
                        .0
                        .common_prefix_length(&leaves[leaves.len() - 1].0)
                        == d_root;
                is_branch_at_d || has_sibling_at_parent(tx, &prefix, root_path, &leaves[0].0)?
            };

            derived_rows.clear();
            #[cfg(test)]
            TEST_SUBTREE_DERIVATIONS.fetch_add(1, Ordering::Relaxed);
            let at = Nibbles::from_nibbles_unchecked(root_path);
            rowbuild::subtrie_rows(&prefix, &at, &leaves, &mut derived_rows);

            for (u, &(s, e)) in spans.iter().enumerate().take(end_idx).skip(root_idx) {
                if u == root_idx && !root_valid {
                    continue;
                }
                let key_u = rows[entries[s].1].0;
                if let Ok(found) = derived_rows.binary_search_by(|(dk, _)| dk.as_slice().cmp(key_u))
                {
                    let derived_val = &derived_rows[found].1;
                    for &(_, row_idx) in &entries[s..e] {
                        if rows[row_idx].1 == derived_val.as_slice() {
                            omit[row_idx] = true;
                        }
                    }
                }
            }
        }
    }

    Ok(omit)
}

/// The positions of the rows of the storage trie under `prefix`, made from its slots, on a
/// leafless datadir (its leaf rows are not in `TrieNodes`); none on any other.
pub(super) fn omitted_paths(tx: &Wr, prefix: &[u8]) -> R<Vec<Vec<u8>>> {
    let Some((&STORAGE_PREFIX, ha)) = prefix.split_first() else {
        return Ok(Vec::new());
    };
    if !leafless(tx)? {
        return Ok(Vec::new());
    }
    let mut from = ha.to_vec();
    let end = prefix_end(ha);
    let mut leaves = Vec::new();
    loop {
        let page = tx.range_limit(T::HashedStorages, &from, end.as_deref(), SLOT_PAGE)?;
        let more = page.len() == SLOT_PAGE;
        if let Some((k, _)) = page.last() {
            from = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in &page {
            leaves.extend(slot_leaf(k, v)?);
        }
        if !more {
            break;
        }
    }
    let mut rows = Vec::new();
    rowbuild::subtrie_rows(prefix, &Nibbles::default(), &leaves, &mut rows);
    Ok(rows.into_iter().map(|(k, _)| k).collect())
}

/// Appends rows in key order; a leafless datadir stores only what [`omitted`] keeps. The flat rows
/// of the trie must be in `tx` (or committed) already.
pub(super) fn put_rows(tx: &Wr, rows: &[(Vec<u8>, Vec<u8>)]) -> R<()> {
    let leafless = leafless(tx)?;
    let mut kept = Vec::with_capacity(rows.len());
    if !leafless {
        for (k, v) in rows {
            kept.push((k, v));
        }
    } else if omits_subtree(tx)? {
        let refs: Vec<(&[u8], &[u8])> = rows
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let omit = omitted_subtree_batch(tx, &refs)?;
        for (i, (k, v)) in rows.iter().enumerate() {
            if omit[i] {
                tx.del(T::TrieNodes, k)?;
            } else {
                kept.push((k, v));
            }
        }
    } else {
        let bottom = omits_bottom(tx)?;
        for (k, v) in rows {
            if omitted_legacy_check(tx, k, v, bottom)? {
                tx.del(T::TrieNodes, k)?;
            } else {
                kept.push((k, v));
            }
        }
    }
    if !kept.is_empty() {
        tx.put_ordered(T::TrieNodes, kept)?;
    }
    Ok(())
}

pub(crate) fn trienode<K: TransactionKind>(rd: &Tx<'_, K>, key: &[u8]) -> Option<Vec<u8>> {
    if let Some(v) = rd.get(T::TrieNodes, key).ok()? {
        return Some(v);
    }
    if omits_subtree(rd).ok()? {
        return derived_subtree(rd, key, SUBTREE_OMIT_MAX_LEAVES).ok()?;
    }
    if omits_bottom(rd).ok()? {
        if let Some(leaf) = derived_leaf(rd, key).ok()? {
            return Some(leaf);
        }
        return derived_bottom(rd, key).ok()?;
    }
    if schema_is(rd, LEAFLESS_SCHEMA).ok()? {
        return derived_leaf(rd, key).ok()?;
    }
    // packed lookup misses: try the legacy key of the same position (packed-path migration)
    let (prefix, nibs) = pathpack::unpack_packed(key)?;
    rd.get(T::TrieNodes, &pathpack::legacy_key(&prefix, &nibs))
        .ok()?
}

/// [`trienode`] with the row lent to `f` from its page, not copied: answers whether a row was found.
pub(crate) fn trienode_with(rd: &Rd<'_>, key: &[u8], f: &mut dyn FnMut(&[u8])) -> R<bool> {
    if rd.get_with(T::TrieNodes, key, &mut *f)?.is_some() {
        return Ok(true);
    }
    if omits_subtree(rd)? {
        let node = derived_subtree(rd, key, SUBTREE_OMIT_MAX_LEAVES)?;
        return Ok(node.map(|v| f(&v)).is_some());
    }
    if omits_bottom(rd)? {
        if let Some(leaf) = derived_leaf(rd, key)? {
            f(&leaf);
            return Ok(true);
        }
        let bottom = derived_bottom(rd, key)?;
        return Ok(bottom.map(|v| f(&v)).is_some());
    }
    if schema_is(rd, LEAFLESS_SCHEMA)? {
        let leaf = derived_leaf(rd, key)?;
        return Ok(leaf.map(|v| f(&v)).is_some());
    }
    let Some((prefix, nibs)) = pathpack::unpack_packed(key) else {
        return Ok(false);
    };
    let legacy = pathpack::legacy_key(&prefix, &nibs);
    Ok(rd.get_with(T::TrieNodes, &legacy, &mut *f)?.is_some())
}

impl NodeRows for MdbxRows {
    fn node_with(&self, key: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool, RowReadFailed> {
        self.0
            .read()
            .and_then(|rd| trienode_with(&rd, key, f))
            .map_err(|e| {
                tracing::error!("xone-db: a trie node row cannot be read: {e}");
                RowReadFailed
            })
    }

    fn node(&self, key: &[u8]) -> Option<Vec<u8>> {
        trienode(&self.0.read().ok()?, key)
    }

    /// One read transaction for the batch: the rows are those of one committed state, and the
    /// cost of opening a transaction is paid once. A transaction that cannot open answers every
    /// key `None`, as `node` does.
    fn nodes(&self, keys: &[Vec<u8>]) -> Vec<Option<Vec<u8>>> {
        let Ok(rd) = self.0.read() else {
            return vec![None; keys.len()];
        };
        xone_state::sorted_batch(keys, |k| trienode(&rd, k))
    }
}

/// Writes `f` into `tx`: the storage tries of deleted accounts, the rows of nodes that went away,
/// then the new rows.
pub fn write_flush(tx: &Wr, f: &Flush) -> R<()> {
    for p in &f.del_prefix {
        let end = prefix_end(p);
        loop {
            let rows = tx.range_limit(T::TrieNodes, p, end.as_deref(), 10_000)?;
            if rows.is_empty() {
                break;
            }
            for (k, _) in rows {
                tx.del(T::TrieNodes, &k)?;
            }
        }
    }
    if f.del.len() <= 1 {
        for k in &f.del {
            tx.del(T::TrieNodes, k)?;
        }
    } else {
        let mut dels: Vec<&[u8]> = f.del.iter().map(Vec::as_slice).collect();
        dels.sort_unstable();
        dels.dedup();
        for k in dels {
            tx.del(T::TrieNodes, k)?;
        }
    }
    if f.put.is_empty() {
        return Ok(());
    }
    let mut order: Vec<usize> = (0..f.put.len()).collect();
    order.sort_by(|&a, &b| f.put[a].0.cmp(&f.put[b].0));
    let mut rows: Vec<(&[u8], &[u8])> = Vec::with_capacity(order.len());
    for idx in order {
        let kv = (f.put[idx].0.as_slice(), f.put[idx].1.as_slice());
        match rows.last_mut() {
            Some(last) if last.0 == kv.0 => *last = kv,
            _ => rows.push(kv),
        }
    }
    let leafless = leafless(tx)?;
    if !leafless {
        tx.put_ordered(T::TrieNodes, rows)?;
    } else if omits_subtree(tx)? {
        let omit = omitted_subtree_batch(tx, &rows)?;
        let mut kept: Vec<(&[u8], &[u8])> = Vec::with_capacity(rows.len());
        for (i, (k, v)) in rows.into_iter().enumerate() {
            if omit[i] {
                tx.del(T::TrieNodes, k)?;
            } else {
                kept.push((k, v));
            }
        }
        if !kept.is_empty() {
            tx.put_ordered(T::TrieNodes, kept)?;
        }
    } else {
        let bottom = omits_bottom(tx)?;
        let mut kept: Vec<(&[u8], &[u8])> = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            if omitted_legacy_check(tx, k, v, bottom)? {
                tx.del(T::TrieNodes, k)?;
            } else {
                kept.push((k, v));
            }
        }
        if !kept.is_empty() {
            tx.put_ordered(T::TrieNodes, kept)?;
        }
    }
    Ok(())
}

/// Writes the rows of a rebuild: the deletions as [`write_flush`], then the new rows in key order,
/// the account trie and the storage tries apart. A rebuild goes through the accounts in key order,
/// so the storage rows of one commit lie above those of the one before and are appended (no page
/// search); rows that overlap are upserted, with the same result.
pub(super) fn write_sorted(tx: &Wr, f: &mut Flush) -> R<()> {
    for p in &f.del_prefix {
        let end = prefix_end(p);
        loop {
            let rows = tx.range_limit(T::TrieNodes, p, end.as_deref(), 10_000)?;
            if rows.is_empty() {
                break;
            }
            for (k, _) in rows {
                tx.del(T::TrieNodes, &k)?;
            }
        }
    }
    for k in &f.del {
        tx.del(T::TrieNodes, k)?;
    }
    // stable: of a key written twice the later row stays
    f.put.sort_by(|a, b| a.0.cmp(&b.0));
    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(f.put.len());
    for kv in std::mem::take(&mut f.put) {
        match rows.last_mut() {
            Some(last) if last.0 == kv.0 => *last = kv,
            _ => rows.push(kv),
        }
    }
    let split = rows.partition_point(|(k, _)| k.first() == Some(&ACCOUNT_PREFIX));
    let (accounts, storage) = rows.split_at(split);
    for part in [accounts, storage] {
        put_rows(tx, part)?;
    }
    Ok(())
}

fn commit(env: &Env, f: &mut Flush) -> R<()> {
    let est: u64 = f
        .put
        .iter()
        .map(|(k, v)| {
            u64::try_from(k.len().saturating_add(v.len()))
                .unwrap_or(u64::MAX)
                .saturating_add(16)
        })
        .sum();
    let tx = env.write()?;
    write_sorted(&tx, f)?;
    tx.commit()?;
    if est > 0 {
        let _ = env.maybe_release_pages(est, Env::RELEASE_THRESHOLD_BYTES);
    }
    *f = Flush::default();
    Ok(())
}

/// Meta row of a trie rebuild in progress: `source_root || cursor || accounts_root`.
const REBUILD_KEY: &[u8] = b"trierebuild";

fn rebuild_progress(env: &Env) -> R<Option<(B256, B256, B256)>> {
    let rd = env.read()?;
    let Some(v) = rd.get(T::Meta, REBUILD_KEY)? else {
        return Ok(None);
    };
    if v.len() != 96 {
        return Ok(None);
    }
    Ok(Some((
        B256::from_slice(&v[..32]),
        B256::from_slice(&v[32..64]),
        B256::from_slice(&v[64..96]),
    )))
}

fn put_rebuild_progress(tx: &Wr, source: B256, cursor: B256, accounts_root: B256) -> R<()> {
    let mut v = Vec::with_capacity(96);
    v.extend_from_slice(source.as_slice());
    v.extend_from_slice(cursor.as_slice());
    v.extend_from_slice(accounts_root.as_slice());
    tx.put(T::Meta, REBUILD_KEY, &v)
}

fn cancelled(flag: Option<&AtomicBool>) -> bool {
    flag.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// Meta: TrieNodes keys are packed nibble paths. Absent: legacy one-byte-per-nibble keys.
const TRIEPATHS_KEY: &[u8] = b"triepaths";
const TRIEPATHS_PACKED: u8 = 2;

/// Marks every `TrieNodes` row as packed, in `tx`: for a datadir whose rows this node wrote itself in
/// the packed layout (the snap download), so that [`migrate_packed_paths`] does not walk them.
pub fn mark_packed(tx: &Wr) -> R<()> {
    tx.put(T::Meta, TRIEPATHS_KEY, &[TRIEPATHS_PACKED])
}

/// Rewrites legacy one-byte-per-nibble `TrieNodes` keys to packed keys, once. The trie root is
/// unchanged. A datadir that already has the marker is left alone.
pub fn migrate_packed_paths(env: &Env) -> R<()> {
    let rd = env.read()?;
    if rd.get(T::Meta, TRIEPATHS_KEY)?.as_deref() == Some(&[TRIEPATHS_PACKED]) {
        return Ok(());
    }
    drop(rd);
    let mut from = Vec::new();
    loop {
        let tx = env.write()?;
        let rows = tx.range_limit(T::TrieNodes, &from, None, 4_096)?;
        if rows.is_empty() {
            tx.put(T::Meta, TRIEPATHS_KEY, &[TRIEPATHS_PACKED])?;
            tx.commit()?;
            break;
        }
        let last = rows.last().map(|(k, _)| k.clone()).unwrap_or(Vec::new());
        for (k, v) in rows {
            if pathpack::is_packed(&k) {
                continue;
            }
            let Some((prefix, nibs)) = pathpack::unpack_legacy(&k) else {
                continue;
            };
            let nk = pathpack::pack_key_nibs(&prefix, &nibs);
            if nk != k {
                tx.del(T::TrieNodes, &k)?;
                if tx.get(T::TrieNodes, &nk)?.is_none() {
                    tx.put(T::TrieNodes, &nk, &v)?;
                }
            }
        }
        tx.commit()?;
        from = [last.as_slice(), &[0]].concat();
        if from.is_empty() {
            break;
        }
    }
    Ok(())
}

/// Rebuilds `TrieNodes` from the flat tables behind `flat` and returns the state root. The marker is
/// not written here: the caller checks the root against the header, then writes it.
///
/// Progress is checkpointed with the source root and the last finished account. A kill or
/// cancel leaves that checkpoint; a later call with the same `source_root` continues after it, and
/// a different source root discards the stale rows. Memory is bounded: the trie is written and
/// pruned every [`CHUNK_ACCOUNTS`] accounts, and a storage trie every [`CHUNK_SLOTS`] slots.
pub fn rebuild(env: &Arc<Env>, flat: &DiskFlat, source_root: B256) -> R<B256> {
    // an interrupted serial rebuild left a checkpoint for this root: go on from it
    match rebuild_progress(env)? {
        Some((src, cur, _)) if src == source_root && cur != B256::ZERO => {
            rebuild_cancellable(env, flat, source_root, None)
        }
        _ => rebuild_parallel(env, workers()),
    }
}

/// Threads of [`rebuild_parallel`]: the cores less one for the writer, at most 10 (the writer is one
/// MDBX transaction at a time, more hashers than it can drain only hold memory).
pub fn workers() -> usize {
    xone_primitives::cpus::cpus().saturating_sub(1).clamp(1, 10)
}

/// Key prefix bits that split the hashed key space into the tasks of [`rebuild_parallel`]: 4,096
/// ranges of about 600 accounts each on a mainnet-sized state.
const TASK_BITS: u32 = 12;
/// Finished tasks a worker may run ahead of the one the writer is at (memory: each holds its rows,
/// a few MB): enough that a slow task or a slow commit does not idle the others.
const WINDOW: usize = 16;
/// Release clean mapped pages after every N verify commits so verify RSS stays bounded.
const VERIFY_RELEASE_PAGES_EVERY: usize = 4;

/// Maximum top-level account-trie nibbles built concurrently by [`stream_account_trie`].
const ACCOUNT_TRIE_WORKERS: usize = 4;

/// One top-level nibble of the account trie built during storage ([`super::acctpre`]).
#[derive(Clone)]
pub struct AccountNibble {
    /// Generation of this prefix when it was built.
    pub gen: u64,
    /// Node at this nibble (`None` when the prefix holds no account).
    pub node: Option<RlpNode>,
    /// Leaves under this nibble.
    pub leaves: usize,
}

/// Account trie built during the storage download, handed to verify.
#[derive(Clone)]
pub struct AccountPrebuilt {
    /// Root when every prefix is still at the generation it was built at.
    pub root: Option<B256>,
    /// Per top-level nibble.
    pub nibbles: [Option<AccountNibble>; 16],
    /// Current generation of each prefix.
    pub gens: [u64; 16],
}

impl AccountPrebuilt {
    /// Prefixes whose generation moved after they were built, or that were never built.
    pub fn dirty(&self) -> [bool; 16] {
        std::array::from_fn(|i| match &self.nibbles[i] {
            Some(n) => n.gen != self.gens[i],
            None => true,
        })
    }

    /// Whether every prefix was built and none has moved.
    pub fn all_clean(&self) -> bool {
        self.root.is_some() && self.dirty().iter().all(|d| !*d)
    }
}

/// `TrieNodes` keys of account-trie rows under top-level nibble `nib`.
fn account_nibble_trie_range(nib: u8) -> (Vec<u8>, Vec<u8>) {
    let lo = pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], &[nib]);
    let hi = if nib < 15 {
        pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], &[nib + 1])
    } else {
        vec![STORAGE_PREFIX]
    };
    (lo, hi)
}

/// Writes the rows of one account-trie nibble, replacing any rows already stored under it.
pub(crate) fn write_account_nibble(env: &Env, nib: u8, rows: &[Row]) -> R<()> {
    let (lo, hi) = account_nibble_trie_range(nib);
    let tx = env.write()?;
    tx.del_range(T::TrieNodes, &lo, Some(&hi))?;
    let mut rows = rows.to_vec();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    put_rows(&tx, &rows)?;
    tx.commit()?;
    Ok(())
}

/// Joins the 16 top-level nibble nodes into the account-trie root and writes the root rows
/// (or the whole trie when fewer than two nibbles hold accounts).
pub(crate) fn join_account_nibbles(
    env: &Env,
    refs: &[Option<RlpNode>; 16],
    counts: &[usize; 16],
    acct_min: usize,
    overrides: &BTreeMap<B256, B256>,
    root_rows: &mut Vec<Row>,
) -> R<B256> {
    let total_leaves: usize = counts.iter().sum();
    let non_empty = counts.iter().filter(|c| **c > 0).count();
    if total_leaves == 0 {
        return Ok(EMPTY_ROOT_HASH);
    }
    match rowbuild::branch_rows(&[ACCOUNT_PREFIX], &Nibbles::default(), refs, root_rows) {
        Some(root) => {
            if total_leaves < acct_min {
                root_rows.clear();
            }
            Ok(rowbuild::root_of(Some(&root)))
        }
        None => {
            debug_assert_eq!(non_empty, 1);
            let nib = counts
                .iter()
                .position(|c| *c > 0)
                .and_then(|i| u8::try_from(i).ok())
                .ok_or_else(MdbxError::corrupted)?;
            let leaves = account_nibble_leaves(env, nib, overrides)?;
            root_rows.clear();
            let r = rowbuild::subtrie_rows_min_leaves(
                &[ACCOUNT_PREFIX],
                &Nibbles::default(),
                &leaves,
                acct_min,
                root_rows,
            );
            let tx = env.write()?;
            tx.del_range(T::TrieNodes, &[ACCOUNT_PREFIX], Some(&[STORAGE_PREFIX]))?;
            let mut rows = root_rows.clone();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            put_rows(&tx, &rows)?;
            tx.commit()?;
            root_rows.clear();
            Ok(rowbuild::root_of(r.as_ref()))
        }
    }
}

/// Rebuilds only the dirty prefixes of a background account-trie build and joins the root.
/// Gives the root and how many prefixes were rebuilt.
pub fn rebuild_dirty_account_prefixes(env: &Env, pre: &AccountPrebuilt) -> R<(B256, usize)> {
    let acct_min = min_leaves_for(&env.read()?)?;
    let empty = BTreeMap::new();
    let dirty = pre.dirty();
    let mut refs: [Option<RlpNode>; 16] = std::array::from_fn(|_| None);
    let mut counts = [0usize; 16];
    let mut rebuilt = 0usize;
    {
        let tx = env.write()?;
        tx.del(
            T::TrieNodes,
            &pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], &[]),
        )?;
        tx.commit()?;
    }
    for nib in 0u8..16 {
        let i = usize::from(nib);
        if dirty[i] {
            let (count, node, rows) = build_account_nibble(env, nib, acct_min, &empty)?;
            write_account_nibble(env, nib, &rows)?;
            refs[i] = node;
            counts[i] = count;
            rebuilt += 1;
        } else if let Some(n) = &pre.nibbles[i] {
            refs[i] = n.node.clone();
            counts[i] = n.leaves;
        }
    }
    let mut root_rows = Vec::new();
    let root = join_account_nibbles(env, &refs, &counts, acct_min, &empty, &mut root_rows)?;
    if !root_rows.is_empty() {
        let tx = env.write()?;
        let mut rows = root_rows;
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        put_rows(&tx, &rows)?;
        tx.commit()?;
    }
    Ok((root, rebuilt))
}

/// One task of [`rebuild_parallel_with`]: the accounts of a key range, or one part of the storage
/// trie of a large account (the node at the `depth`-nibble position `part`).
enum Task {
    Range(Vec<u8>, Option<Vec<u8>>),
    Part { ha: B256, part: usize, depth: usize },
}

/// What one task gives the writer.
enum Built {
    /// The storage trie rows of a key range and any account whose recomputed storage root differed
    /// from the one stored in `HashedAccounts`.
    Range {
        overrides: Vec<(B256, B256)>,
        rows: Flush,
    },
    /// The node of a part and the rows under it; the last part also carries the account.
    Part {
        node: Option<RlpNode>,
        rows: Vec<Row>,
        account: Option<Account>,
    },
}

/// The first key of task `i` and the end of its range (`None` for the last).
fn task_range(i: usize) -> (Vec<u8>, Option<Vec<u8>>) {
    let shift = 16 - TASK_BITS;
    let at = |i: usize| {
        let v = u16::try_from(i << shift).unwrap_or(u16::MAX);
        v.to_be_bytes().to_vec()
    };
    let lo = if i == 0 { Vec::new() } else { at(i) };
    let hi = (i + 1 < (1usize << TASK_BITS)).then(|| at(i + 1));
    (lo, hi)
}

/// The tasks of a rebuild: the key ranges, with each large account (and its number of part nibbles)
/// cut out of its range and given as its parts, in key order.
fn tasks(large: &BTreeMap<B256, usize>) -> Vec<Task> {
    let mut out = Vec::new();
    let mut large = large.iter().peekable();
    for i in 0..(1usize << TASK_BITS) {
        let (mut lo, hi) = task_range(i);
        while let Some((ha, depth)) =
            large.next_if(|(ha, _)| hi.as_deref().is_none_or(|h| ha.as_slice() < h))
        {
            out.push(Task::Range(lo, Some(ha.to_vec())));
            for part in 0..(1usize << (4 * depth)) {
                out.push(Task::Part {
                    ha: *ha,
                    part,
                    depth: *depth,
                });
            }
            // the first key above `ha`
            lo = [ha.as_slice(), &[0]].concat();
        }
        out.push(Task::Range(lo, hi));
    }
    out
}

/// The `depth` nibbles of `part`, most significant first.
pub(crate) fn part_nibbles(part: usize, depth: usize) -> Nibbles {
    Nibbles::from_nibbles(
        (0..depth)
            .rev()
            .map(|i| u8::try_from((part >> (4 * i)) & 0xf).unwrap_or(0))
            .collect::<Vec<u8>>(),
    )
}

fn storage_prefix(ha: &B256) -> Vec<u8> {
    [&[STORAGE_PREFIX][..], ha.as_slice()].concat()
}

/// The leaf of a stored slot, `None` for a zero (absent) slot.
fn slot_leaf(k: &[u8], v: &[u8]) -> R<Option<(Nibbles, Vec<u8>)>> {
    if v.len() > 32 {
        return Err(MdbxError::corrupted());
    }
    let value = U256::from_be_slice(v);
    if value.is_zero() {
        return Ok(None);
    }
    let hs = B256::try_from(k.get(32..).ok_or(MdbxError::corrupted())?)
        .map_err(|_| MdbxError::corrupted())?;
    Ok(Some((Nibbles::unpack(hs), alloy_rlp::encode(value))))
}

/// Builds the node of one part of the storage trie of `ha`: the slots whose first `depth` nibbles
/// are `part`, read in one read transaction.
fn build_part(env: &Arc<Env>, ha: &B256, part: usize, depth: usize) -> R<Built> {
    let at = part_nibbles(part, depth);
    let bound = |p: usize| [ha.as_slice(), &part_nibbles(p, depth).pack()].concat();
    let mut from = bound(part);
    let end = if part + 1 < (1usize << (4 * depth)) {
        Some(bound(part + 1))
    } else {
        prefix_end(ha.as_slice())
    };
    let rd = env.read()?;
    let mut leaves = Vec::new();
    loop {
        let page = rd.range_limit(T::HashedStorages, &from, end.as_deref(), SLOT_PAGE)?;
        let last = page.len() == SLOT_PAGE;
        if let Some((k, _)) = page.last() {
            from = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in &page {
            leaves.extend(slot_leaf(k, v)?);
        }
        if !last {
            break;
        }
    }
    let mut rows = Vec::new();
    let min_leaves = min_leaves_for(&rd)?;
    let node =
        rowbuild::subtrie_rows_min_leaves(&storage_prefix(ha), &at, &leaves, min_leaves, &mut rows);
    let account = if part + 1 == 1usize << (4 * depth) {
        let v = rd
            .get(T::HashedAccounts, ha.as_slice())?
            .ok_or_else(MdbxError::corrupted)?;
        Some(Account::decode(&mut v.as_slice()).map_err(|_| MdbxError::corrupted())?)
    } else {
        None
    };
    Ok(Built::Part {
        node,
        rows,
        account,
    })
}

/// Joins the nodes of the parts of a large account (`depth` nibbles, in order) into its storage
/// trie: the branches above the parts, their rows pushed to `out`, and the root. `None` when a
/// position above the parts is not a branch (fewer than two of its children hold slots): the parts
/// are then not nodes of the trie, and the account is built whole.
pub(crate) fn join_parts(
    ha: &B256,
    mut level: Vec<Option<RlpNode>>,
    depth: usize,
    out: &mut Vec<Row>,
) -> Option<B256> {
    let prefix = storage_prefix(ha);
    for d in (0..depth).rev() {
        let mut up = Vec::with_capacity(level.len() / 16);
        for (q, c) in level.chunks(16).enumerate() {
            if c.iter().all(Option::is_none) {
                up.push(None);
                continue;
            }
            let refs: [Option<RlpNode>; 16] = std::array::from_fn(|i| c.get(i).cloned().flatten());
            up.push(Some(rowbuild::branch_rows(
                &prefix,
                &part_nibbles(q, d),
                &refs,
                out,
            )?));
        }
        level = up;
    }
    out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Some(rowbuild::root_of(level.first().cloned().flatten().as_ref()))
}

/// One-key lookahead over one table of a rebuild task. Only the owner of the next row at or
/// after the current position is kept. While the current account is below that owner it has no
/// rows and needs no read. A new single-key read happens only after the walk has passed that
/// owner.
struct PrefixWalk<'a> {
    rd: &'a Rd<'a>,
    table: T,
    from: Vec<u8>,
    end: Option<Vec<u8>>,
    owner_at: fn(&[u8]) -> R<B256>,
    next: Lookahead,
    #[cfg(test)]
    path: std::path::PathBuf,
}

#[derive(Clone, Copy)]
enum Lookahead {
    Unread,
    Owner(B256),
    Done,
}

impl<'a> PrefixWalk<'a> {
    fn slots(rd: &'a Rd<'a>, lo: &[u8], hi: Option<&[u8]>) -> Self {
        Self {
            rd,
            table: T::HashedStorages,
            from: lo.to_vec(),
            end: hi.map(<[u8]>::to_vec),
            owner_at: slot_owner,
            next: Lookahead::Unread,
            #[cfg(test)]
            path: std::path::PathBuf::new(),
        }
    }

    fn storage_rows(rd: &'a Rd<'a>, lo: &[u8], hi: Option<&[u8]>) -> Self {
        let from = [&[STORAGE_PREFIX][..], lo].concat();
        let end = match hi {
            Some(h) => Some([&[STORAGE_PREFIX][..], h].concat()),
            None => prefix_end(&[STORAGE_PREFIX]),
        };
        Self {
            rd,
            table: T::TrieNodes,
            from,
            end,
            owner_at: storage_row_owner,
            next: Lookahead::Unread,
            #[cfg(test)]
            path: std::path::PathBuf::new(),
        }
    }

    fn ensure_next(&mut self) -> R<()> {
        if !matches!(self.next, Lookahead::Unread) {
            return Ok(());
        }
        #[cfg(test)]
        note_prefix_walk_read(&self.path);
        // The store has no key-only seek: one row is enough to learn the next owner.
        let page = self
            .rd
            .range_limit(self.table, &self.from, self.end.as_deref(), 1)?;
        #[cfg(test)]
        note_prefix_walk_rows(&self.path, page.len());
        self.next = match page.first() {
            Some((k, _)) => Lookahead::Owner((self.owner_at)(k)?),
            None => Lookahead::Done,
        };
        Ok(())
    }

    fn peek_owner(&mut self) -> R<Option<B256>> {
        self.ensure_next()?;
        Ok(match self.next {
            Lookahead::Owner(owner) => Some(owner),
            Lookahead::Unread | Lookahead::Done => None,
        })
    }

    fn seek_past_prefix(&mut self, prefix: &[u8]) {
        let next = prefix_end(prefix);
        let Some(next) = next else {
            self.next = Lookahead::Done;
            return;
        };
        if self
            .end
            .as_deref()
            .is_some_and(|end| next.as_slice() >= end)
        {
            self.next = Lookahead::Done;
            return;
        }
        if self.from.as_slice() < next.as_slice() {
            self.from = next;
        }
        self.next = Lookahead::Unread;
    }

    /// Moves past every slot or storage-trie row of `ha`. The next owner is kept when it is
    /// already past `ha`; otherwise the walk has passed that owner and must read again.
    fn seek_past_account(&mut self, ha: &B256, storage_rows: bool) {
        if let Lookahead::Owner(owner) = self.next {
            if owner > *ha {
                return;
            }
        }
        if matches!(self.next, Lookahead::Done) {
            return;
        }
        if storage_rows {
            self.seek_past_prefix(&storage_prefix(ha));
        } else {
            self.seek_past_prefix(ha.as_slice());
        }
    }

    /// Sequential walk for a run of accounts whose rows are inspected. Stops at the first row of
    /// `ha` and then seeks past the rest of that account.
    fn account_has_rows(&mut self, ha: &B256, storage_rows: bool) -> R<bool> {
        loop {
            match self.peek_owner()? {
                Some(owner) if owner < *ha => self.seek_past_account(&owner, storage_rows),
                Some(owner) if owner == *ha => {
                    self.seek_past_account(ha, storage_rows);
                    return Ok(true);
                }
                _ => return Ok(false),
            }
        }
    }
}

fn slot_owner(k: &[u8]) -> R<B256> {
    if k.len() < 32 {
        return Err(MdbxError::corrupted());
    }
    Ok(B256::from_slice(&k[..32]))
}

fn storage_row_owner(k: &[u8]) -> R<B256> {
    if k.len() < 33 || k[0] != STORAGE_PREFIX {
        return Err(MdbxError::corrupted());
    }
    Ok(B256::from_slice(&k[1..33]))
}

#[cfg(test)]
static TEST_PREBUILD_EMPTY_SKIPS: std::sync::Mutex<BTreeMap<std::path::PathBuf, usize>> =
    std::sync::Mutex::new(BTreeMap::new());

#[cfg(test)]
fn note_prebuild_empty_skip(env: &Env) {
    let mut skips = TEST_PREBUILD_EMPTY_SKIPS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *skips.entry(env.path().to_path_buf()).or_insert(0) += 1;
}

#[cfg(test)]
fn take_prebuild_empty_skips(env: &Env) -> usize {
    TEST_PREBUILD_EMPTY_SKIPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(env.path())
        .unwrap_or(0)
}

#[cfg(test)]
static TEST_PREFIX_WALK_READS: std::sync::Mutex<BTreeMap<std::path::PathBuf, usize>> =
    std::sync::Mutex::new(BTreeMap::new());

#[cfg(test)]
fn note_prefix_walk_read(path: &std::path::Path) {
    let mut reads = TEST_PREFIX_WALK_READS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *reads.entry(path.to_path_buf()).or_insert(0) += 1;
}

#[cfg(test)]
fn take_prefix_walk_reads(env: &Env) -> usize {
    TEST_PREFIX_WALK_READS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(env.path())
        .unwrap_or(0)
}

#[cfg(test)]
static TEST_PREFIX_WALK_ROWS: std::sync::Mutex<BTreeMap<std::path::PathBuf, usize>> =
    std::sync::Mutex::new(BTreeMap::new());

#[cfg(test)]
fn note_prefix_walk_rows(path: &std::path::Path, n: usize) {
    let mut rows = TEST_PREFIX_WALK_ROWS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *rows.entry(path.to_path_buf()).or_insert(0) += n;
}

#[cfg(test)]
fn take_prefix_walk_rows(env: &Env) -> usize {
    TEST_PREFIX_WALK_ROWS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(env.path())
        .unwrap_or(0)
}

/// Builds the storage tries of the accounts in `[lo, hi)`: one read transaction, the accounts and
/// their slots scanned together in key order. An account of at most [`CHUNK_SLOTS`] slots is built
/// in one pass ([`rowbuild`]); a larger one that is not built in parts by inserts, writing
/// its rows as it goes and pruning, so that one huge contract does not sit in memory whole.
///
/// When storage tries were prebuilt, an account missing from that map is usually an account with
/// no slots. Verify then takes the empty storage root and leaves `TrieNodes` unchanged, unless
/// leftover rows or a non-empty stored root still need a delete. An account that still has slots
/// is rebuilt as before. The walk keeps only the owner of the next slot or storage-trie row, so
/// prebuilt rows are not copied.
fn build_task(
    env: &Arc<Env>,
    rows: &Arc<dyn NodeRows>,
    lo: &[u8],
    hi: Option<&[u8]>,
    pre: Option<&Prebuilt>,
) -> R<Built> {
    let rd = env.read()?;
    let accounts = rd.range(T::HashedAccounts, lo, hi)?;
    let mut overrides = Vec::new();
    let mut out_rows = Flush::default();
    let mut slots = pre.map(|_| {
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut walk = PrefixWalk::slots(&rd, lo, hi);
        #[cfg(test)]
        {
            walk.path = env.path().to_path_buf();
        }
        walk
    });
    let mut storage_rows = pre.map(|_| {
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut walk = PrefixWalk::storage_rows(&rd, lo, hi);
        #[cfg(test)]
        {
            walk.path = env.path().to_path_buf();
        }
        walk
    });
    for (k, v) in accounts {
        let ha = B256::try_from(k.as_slice()).map_err(|_| MdbxError::corrupted())?;
        let acc = Account::decode(&mut v.as_slice()).map_err(|_| MdbxError::corrupted())?;
        let prebuilt = pre.and_then(|p| p.roots.get(&ha)).copied();
        if prebuilt.is_some() {
            if let Some(walk) = slots.as_mut() {
                walk.seek_past_account(&ha, false);
            }
            if let Some(walk) = storage_rows.as_mut() {
                walk.seek_past_account(&ha, true);
            }
        }
        let has_slots = match (prebuilt, slots.as_mut()) {
            (None, Some(walk)) => walk.account_has_rows(&ha, false)?,
            _ => false,
        };
        let computed = match (pre, prebuilt) {
            // built while the slots downloaded: its rows are in the table
            (_, Some(root)) => root,
            // the table keeps prebuilt rows: whatever else this account has there goes first
            (Some(_), None) => {
                if has_slots {
                    if let Some(walk) = storage_rows.as_mut() {
                        walk.seek_past_account(&ha, true);
                    }
                    out_rows.del_prefix.push(storage_prefix(&ha));
                    build_storage(env, &rd, rows, &ha, &mut out_rows)?
                } else {
                    #[cfg(test)]
                    note_prebuild_empty_skip(env);
                    let leftover = match storage_rows.as_mut() {
                        Some(walk) => walk.account_has_rows(&ha, true)?,
                        None => false,
                    };
                    if acc.storage_root != EMPTY_ROOT_HASH || leftover {
                        out_rows.del_prefix.push(storage_prefix(&ha));
                    }
                    EMPTY_ROOT_HASH
                }
            }
            (None, None) => build_storage(env, &rd, rows, &ha, &mut out_rows)?,
        };
        if computed != acc.storage_root {
            overrides.push((ha, computed));
        }
    }
    Ok(Built::Range {
        overrides,
        rows: out_rows,
    })
}

/// The storage trie of `ha` from its slots: its rows into `out` and its root. Up to [`CHUNK_SLOTS`]
/// slots in one pass; past that by inserts into a [`Trie`] that writes and prunes every
/// [`CHUNK_SLOTS`].
fn build_storage(
    env: &Arc<Env>,
    rd: &Rd<'_>,
    rows: &Arc<dyn NodeRows>,
    ha: &B256,
    out: &mut Flush,
) -> R<B256> {
    let mut from = ha.to_vec();
    let end = prefix_end(ha.as_slice());
    let mut leaves: Vec<(Nibbles, Vec<u8>)> = Vec::new();
    let mut trie: Option<Trie> = None;
    let mut n = 0usize;
    loop {
        let page = rd.range_limit(T::HashedStorages, &from, end.as_deref(), SLOT_PAGE)?;
        let last = page.len() == SLOT_PAGE;
        if let Some((k, _)) = page.last() {
            from = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in &page {
            let Some(leaf) = slot_leaf(k, v)? else {
                continue;
            };
            if trie.is_none() && leaves.len() < chunk_slots() {
                leaves.push(leaf);
                continue;
            }
            let st = trie.get_or_insert_with(|| {
                Trie::persisted(rows.clone(), storage_prefix(ha), EMPTY_ROOT_HASH)
            });
            for (key, value) in leaves.drain(..).chain(std::iter::once(leaf)) {
                st.set(B256::from_slice(&key.pack()), Some(value));
                n += 1;
                if n.is_multiple_of(chunk_slots()) {
                    st.collect(out);
                    commit(env, out)?;
                    st.finish(PRUNE_DEPTH);
                }
            }
        }
        if !last {
            break;
        }
    }
    Ok(match trie {
        Some(mut st) => {
            let root = st.root();
            st.collect(out);
            root
        }
        None => {
            let min_leaves = min_leaves_for(rd)?;
            let mut built = Vec::new();
            let r = rowbuild::subtrie_rows_min_leaves(
                &storage_prefix(ha),
                &Nibbles::default(),
                &leaves,
                min_leaves,
                &mut built,
            );
            out.put.extend(built);
            rowbuild::root_of(r.as_ref())
        }
    })
}

#[cfg(test)]
static TEST_ACCOUNT_PEAK_LEAVES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Sub-nibbles processed per worker before advising the OS to release scanned `HashedAccounts`
/// mmap pages during account-trie streaming.
const ACCOUNT_SUBNIBBLE_RELEASE_EVERY: u8 = 4;

/// Reads `HashedAccounts` rows in `[from, end)` in key order, with any `overrides` applied to
/// `storage_root`.
fn account_range_leaves(
    env: &Env,
    mut from: Vec<u8>,
    end: Option<&[u8]>,
    overrides: &BTreeMap<B256, B256>,
) -> R<Vec<(Nibbles, Vec<u8>)>> {
    let rd = env.read()?;
    let mut out = Vec::new();
    loop {
        let page = rd.range_limit(T::HashedAccounts, &from, end, 65_536)?;
        let last = page.len() == 65_536;
        if let Some((k, _)) = page.last() {
            from = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in page {
            let ha = B256::try_from(k.as_slice()).map_err(|_| MdbxError::corrupted())?;
            let mut a = Account::decode(&mut v.as_slice()).map_err(|_| MdbxError::corrupted())?;
            if let Some(&root) = overrides.get(&ha) {
                a.storage_root = root;
            }
            out.push((Nibbles::unpack(ha), a.rlp()));
        }
        if !last {
            #[cfg(test)]
            TEST_ACCOUNT_PEAK_LEAVES.fetch_max(out.len(), std::sync::atomic::Ordering::SeqCst);
            return Ok(out);
        }
    }
}

/// The leaves of the account trie under top-level nibble `nib` (`0..16`), in key order, with any
/// `overrides` applied to `storage_root`.
fn account_nibble_leaves(
    env: &Env,
    nib: u8,
    overrides: &BTreeMap<B256, B256>,
) -> R<Vec<(Nibbles, Vec<u8>)>> {
    let from = if nib == 0 { Vec::new() } else { vec![nib << 4] };
    let end = (nib + 1 < 16).then(|| vec![(nib + 1) << 4]);
    account_range_leaves(env, from, end.as_deref(), overrides)
}

/// The leaves of the account trie under first byte `byte` (`0x00..=0xFF`), in key order, with any
/// `overrides` applied to `storage_root`.
fn account_byte_leaves(
    env: &Env,
    byte: u8,
    overrides: &BTreeMap<B256, B256>,
) -> R<Vec<(Nibbles, Vec<u8>)>> {
    let from = if byte == 0 { Vec::new() } else { vec![byte] };
    let end = byte.checked_add(1).map(|next| vec![next]);
    account_range_leaves(env, from, end.as_deref(), overrides)
}

/// Builds one top-level account nibble by streaming its 16 second-level nibbles sequentially so
/// each worker holds at most ~1/256th of `HashedAccounts` at a time and releases scanned mmap
/// pages incrementally.
pub(crate) fn build_account_nibble(
    env: &Env,
    nib: u8,
    acct_min: usize,
    overrides: &BTreeMap<B256, B256>,
) -> R<(usize, Option<RlpNode>, Vec<Row>)> {
    let mut sub_refs: [Option<RlpNode>; 16] = std::array::from_fn(|_| None);
    let mut rows = Vec::new();
    let mut count = 0usize;
    let mut non_empty = 0usize;
    let mut sole_sub: Option<u8> = None;

    for sub in 0u8..16 {
        let byte = (nib << 4) | sub;
        let leaves = account_byte_leaves(env, byte, overrides)?;
        if !leaves.is_empty() {
            count += leaves.len();
            non_empty += 1;
            sole_sub = Some(sub);
            let at = Nibbles::from_nibbles([nib, sub]);
            sub_refs[usize::from(sub)] = rowbuild::subtrie_rows_min_leaves(
                &[ACCOUNT_PREFIX],
                &at,
                &leaves,
                acct_min,
                &mut rows,
            );
        }
        if (sub + 1).is_multiple_of(ACCOUNT_SUBNIBBLE_RELEASE_EVERY) {
            let _ = env.release_pages();
        }
    }

    if count == 0 {
        return Ok((0, None, Vec::new()));
    }

    let at = Nibbles::from_nibbles([nib]);
    let mut branch_rows = Vec::new();
    match rowbuild::branch_rows(&[ACCOUNT_PREFIX], &at, &sub_refs, &mut branch_rows) {
        Some(node) => {
            if count >= acct_min {
                rows.extend(branch_rows);
            }
            Ok((count, Some(node), rows))
        }
        None => {
            debug_assert_eq!(non_empty, 1);
            let sub = sole_sub.ok_or_else(MdbxError::corrupted)?;
            let leaves = account_byte_leaves(env, (nib << 4) | sub, overrides)?;
            let mut single_rows = Vec::new();
            let node = rowbuild::subtrie_rows_min_leaves(
                &[ACCOUNT_PREFIX],
                &at,
                &leaves,
                acct_min,
                &mut single_rows,
            );
            Ok((count, node, single_rows))
        }
    }
}

/// Builds the account trie from `HashedAccounts` by streaming the 16 top-level nibble ranges in
/// bounded batches of at most [`ACCOUNT_TRIE_WORKERS`] concurrent nibbles (each internally
/// streamed by second-level nibble), flushing each nibble's rows via `send` as soon as it
/// completes so the full account table is never materialized at once.
fn stream_account_trie<F>(
    env: &Env,
    workers: usize,
    acct_min: usize,
    overrides: &BTreeMap<B256, B256>,
    clear_first: bool,
    mut send: F,
) -> R<B256>
where
    F: FnMut(Flush) -> R<()>,
{
    let par = workers.clamp(1, ACCOUNT_TRIE_WORKERS);
    let mut refs: [Option<RlpNode>; 16] = std::array::from_fn(|_| None);
    let mut total_leaves = 0usize;
    let mut sole_nib: Option<u8> = None;
    let mut non_empty = 0usize;
    let mut cleared = !clear_first;

    struct NibbleBuilt {
        nib: u8,
        count: usize,
        node: Option<RlpNode>,
        rows: Vec<Row>,
    }

    let mut base = 0u8;
    while base < 16 {
        let end = base.saturating_add(u8::try_from(par).unwrap_or(16)).min(16);
        let batch: Vec<R<NibbleBuilt>> = std::thread::scope(|s| {
            let hs: Vec<_> = (base..end)
                .map(|nib| {
                    s.spawn(move || {
                        let (count, node, rows) =
                            build_account_nibble(env, nib, acct_min, overrides)?;
                        Ok(NibbleBuilt {
                            nib,
                            count,
                            node,
                            rows,
                        })
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect()
        });
        for item in batch {
            let NibbleBuilt {
                nib,
                count,
                node,
                rows,
            } = item?;
            if count > 0 {
                total_leaves += count;
                non_empty += 1;
                sole_nib = Some(nib);
            }
            refs[usize::from(nib)] = node;
            if !rows.is_empty() || !cleared {
                let mut flush = Flush {
                    put: rows,
                    ..Flush::default()
                };
                if !cleared {
                    flush.del_prefix.push(vec![ACCOUNT_PREFIX]);
                    cleared = true;
                }
                send(flush)?;
            }
        }
        let _ = env.release_pages();
        base = end;
    }

    if total_leaves == 0 {
        if !cleared {
            send(Flush {
                del_prefix: vec![vec![ACCOUNT_PREFIX]],
                ..Flush::default()
            })?;
        }
        return Ok(EMPTY_ROOT_HASH);
    }

    let mut root_rows = Vec::new();
    match rowbuild::branch_rows(
        &[ACCOUNT_PREFIX],
        &Nibbles::default(),
        &refs,
        &mut root_rows,
    ) {
        Some(root) => {
            if total_leaves < acct_min {
                root_rows.clear();
            }
            if !root_rows.is_empty() {
                send(Flush {
                    put: root_rows,
                    ..Flush::default()
                })?;
            }
            Ok(rowbuild::root_of(Some(&root)))
        }
        None => {
            // Fewer than two top-level nibbles hold accounts: the root is not a branch, so replace
            // any depth-1 rows written for the sole nibble with the whole trie built at depth 0.
            debug_assert_eq!(non_empty, 1);
            let nib = sole_nib.ok_or_else(MdbxError::corrupted)?;
            let leaves = account_nibble_leaves(env, nib, overrides)?;
            let mut whole_rows = Vec::new();
            let r = rowbuild::subtrie_rows_min_leaves(
                &[ACCOUNT_PREFIX],
                &Nibbles::default(),
                &leaves,
                acct_min,
                &mut whole_rows,
            );
            send(Flush {
                del_prefix: vec![vec![ACCOUNT_PREFIX]],
                put: whole_rows,
                ..Flush::default()
            })?;
            Ok(rowbuild::root_of(r.as_ref()))
        }
    }
}

/// Slot rows read per page of an account's storage.
const SLOT_PAGE: usize = 8_192;

/// [`rebuild`] on `workers` threads: the key space is cut into [`TASK_BITS`]-bit ranges, each worker
/// builds the storage tries of the accounts in a range, and the writer takes the finished ranges in
/// key order, writes their rows and builds the account trie over the accounts as they come. Every
/// row and the root are those of the serial rebuild: a node's reference depends on its subtree only.
/// No checkpoint: a stop leaves no marker, and the next start builds again from the beginning.
pub fn rebuild_parallel(env: &Arc<Env>, workers: usize) -> R<B256> {
    rebuild_parallel_with(env, workers, &BTreeMap::new(), None)
}

/// Storage tries built before the verify step ([`super::prebuild`]): each account's
/// storage root; their rows are in `TrieNodes` already.
pub struct Prebuilt {
    pub roots: std::collections::HashMap<B256, B256>,
}

/// [`rebuild_parallel`], with the storage tries of the `large` accounts built in parts on several
/// threads: an account and the number of leading nibbles of its parts (16^n parts), each
/// the node at that position, joined by the writer. The rows are those of the whole build; parts
/// that do not join (a position above them is not a branch) give way to the whole build. A storage
/// trie in `pre` is not built again: its rows are read from there.
pub fn rebuild_parallel_with(
    env: &Arc<Env>,
    workers: usize,
    large: &BTreeMap<B256, usize>,
    pre: Option<&Prebuilt>,
) -> R<B256> {
    rebuild_parallel_snap(env, workers, large, pre, None)
}

/// [`rebuild_parallel_with`], keeping account-trie rows built during storage when their
/// prefixes did not change.
pub fn rebuild_parallel_snap(
    env: &Arc<Env>,
    workers: usize,
    large: &BTreeMap<B256, usize>,
    pre: Option<&Prebuilt>,
    account: Option<&AccountPrebuilt>,
) -> R<B256> {
    // Account trie built during storage: keep it when every prefix is current, else rebuild
    // only the prefixes whose generation moved. A missing or empty build falls through to the
    // full stream below.
    let reused_root = if let Some(a) = account {
        if a.all_clean() {
            eprintln!("snap: verify rebuilt 0 account-trie prefixes");
            a.root
        } else if a.nibbles.iter().any(Option::is_some) {
            let (root, n) = rebuild_dirty_account_prefixes(env, a)?;
            eprintln!("snap: verify rebuilt {n} account-trie prefixes");
            Some(root)
        } else {
            None
        }
    } else {
        None
    };
    {
        let tx = env.write()?;
        tx.del(T::Meta, TRIEROOT_KEY)?;
        tx.del(T::Meta, REBUILD_KEY)?;
        if pre.is_some() {
            // the prebuilt storage tries stay; the account trie is kept when it was reused
            if reused_root.is_none() {
                tx.del_range(T::TrieNodes, &[ACCOUNT_PREFIX], Some(&[STORAGE_PREFIX]))?;
            }
        } else if reused_root.is_none() {
            tx.clear(T::TrieNodes)?;
        } else {
            // storage tries still rebuilt; account rows stay
            tx.del_range(T::TrieNodes, &[STORAGE_PREFIX], None)?;
        }
        tx.commit()?;
    }
    // a large account already built is read like any other, not cut into parts
    let large: BTreeMap<B256, usize> = large
        .iter()
        .filter(|(ha, _)| pre.is_none_or(|p| !p.roots.contains_key(*ha)))
        .map(|(h, d)| (*h, *d))
        .collect();
    let tasks = tasks(&large);
    let rows: Arc<dyn NodeRows> = Arc::new(MdbxRows(env.clone()));
    let shared = Mutex::new(Shared {
        done: BTreeMap::new(),
        next_write: 0,
        failed: None,
    });
    let (ready, room) = (Condvar::new(), Condvar::new());
    let next_task = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        // The commits run on a thread of their own, so that the account trie and the hand-over of
        // the finished tasks go on while a transaction is written.
        let (tx_rows, rx_rows) = std::sync::mpsc::sync_channel::<Commit>(COMMITS_QUEUED);
        let committer = scope.spawn(|| -> R<()> {
            let mut commits = 0usize;
            for Commit { mut rows, ack } in rx_rows {
                let r = commit(env, &mut rows);
                if r.is_err() {
                    let mut g = lock(&shared);
                    g.failed.get_or_insert_with(MdbxError::busy);
                    drop(g);
                    ready.notify_all();
                    room.notify_all();
                }
                r?;
                commits += 1;
                if commits.is_multiple_of(VERIFY_RELEASE_PAGES_EVERY) {
                    let _ = env.release_pages();
                }
                if let Some(ack) = ack {
                    let _ = ack.send(());
                }
            }
            Ok(())
        });
        // the writer: streams the initial account trie before spawning the storage workers so
        // account-trie allocations and storage-worker allocations never overlap
        let write = || -> R<B256> {
            let mut batch = Flush::default();
            let gone = || MdbxError::busy();
            let send = |rows: Flush, wait: bool| -> R<()> {
                let (ack, acked) = std::sync::mpsc::sync_channel(1);
                tx_rows
                    .send(Commit {
                        rows,
                        ack: wait.then_some(ack),
                    })
                    .map_err(|_| gone())?;
                if wait {
                    acked.recv().map_err(|_| gone())?;
                }
                Ok(())
            };
            // The account trie first, streamed per top-level nibble from the accounts as stored:
            // its rows are the first of the table and go in as appends. Each storage root computed
            // below is checked against the stored one; where any differs, only the mismatched
            // roots are recorded in `overrides` and the account trie is re-streamed at the end.
            let t = Instant::now();
            let acct_min = min_leaves_for(&env.read()?)?;
            let empty_overrides = BTreeMap::new();
            let mut root = if let Some(r) = reused_root {
                r
            } else {
                stream_account_trie(env, workers, acct_min, &empty_overrides, false, |f| {
                    send(f, false)
                })?
            };
            send(Flush::default(), true)?;
            let _ = env.release_pages();
            let mut hashed = t.elapsed();

            // Now spawn the storage-trie worker threads with the account trie already committed.
            for _ in 0..workers.max(1) {
                scope.spawn(|| loop {
                    let i = next_task.fetch_add(1, Ordering::Relaxed);
                    let Some(task) = tasks.get(i) else {
                        return;
                    };
                    // not too far ahead of the writer
                    let mut g = lock(&shared);
                    while i >= g.next_write + WINDOW && g.failed.is_none() {
                        g = room.wait(g).unwrap_or_else(|e| e.into_inner());
                    }
                    if g.failed.is_some() {
                        return;
                    }
                    drop(g);
                    let r = match task {
                        Task::Range(lo, hi) => build_task(env, &rows, lo, hi.as_deref(), pre),
                        Task::Part { ha, part, depth } => build_part(env, ha, *part, *depth),
                    };
                    let mut g = lock(&shared);
                    match r {
                        Ok(b) => {
                            g.done.insert(i, b);
                        }
                        Err(e) => g.failed = Some(e),
                    }
                    drop(g);
                    ready.notify_all();
                });
            }

            let mut overrides: BTreeMap<B256, B256> = BTreeMap::new();
            // the nodes of the parts of the large account being joined
            let mut parts: Vec<Option<RlpNode>> = Vec::new();
            // where the writer's time goes: waiting for the workers, the account trie, the commits
            let (mut waited, mut barred) = (Duration::ZERO, Duration::ZERO);
            for (i, task) in tasks.iter().enumerate() {
                let t = Instant::now();
                let b = {
                    let mut g = lock(&shared);
                    loop {
                        if let Some(e) = g.failed.take() {
                            return Err(e);
                        }
                        if let Some(b) = g.done.remove(&i) {
                            g.next_write = i + 1;
                            break b;
                        }
                        g = ready.wait(g).unwrap_or_else(|e| e.into_inner());
                    }
                };
                waited += t.elapsed();
                room.notify_all();
                let t = Instant::now();
                let mut stalled = Duration::ZERO;
                match (task, b) {
                    (
                        Task::Range(..),
                        Built::Range {
                            overrides: task_overrides,
                            rows: r,
                        },
                    ) => {
                        batch.put.extend(r.put);
                        batch.del.extend(r.del);
                        batch.del_prefix.extend(r.del_prefix);
                        overrides.extend(task_overrides);
                    }
                    (
                        Task::Part { ha, depth, part },
                        Built::Part {
                            node,
                            rows: part_rows,
                            account,
                        },
                    ) => {
                        if *part == 0 && pre.is_some() {
                            // what the table holds of this account goes before its first part
                            batch.del_prefix.push(storage_prefix(ha));
                        }
                        parts.push(node);
                        batch.put.extend(part_rows);
                        let Some(acc) = account else {
                            if batch.put.len() >= CHUNK_ROWS {
                                let c = Instant::now();
                                send(std::mem::take(&mut batch), false)?;
                                stalled += c.elapsed();
                            }
                            hashed += t.elapsed().saturating_sub(stalled);
                            barred += stalled;
                            continue;
                        };
                        let mut top = Vec::new();
                        let c = Instant::now();
                        // the parts' rows lie above every row before them: they go first, as
                        // appends; the branches above them lie below and go on their own
                        send(std::mem::take(&mut batch), false)?;
                        let computed =
                            match join_parts(ha, std::mem::take(&mut parts), *depth, &mut top) {
                                Some(root) => {
                                    send(
                                        Flush {
                                            put: top,
                                            ..Flush::default()
                                        },
                                        false,
                                    )?;
                                    root
                                }
                                None => {
                                    // not a branch above the parts: the account is built whole
                                    send(
                                        Flush {
                                            del_prefix: vec![storage_prefix(ha)],
                                            ..Flush::default()
                                        },
                                        true,
                                    )?;
                                    let rd = env.read()?;
                                    let mut whole = Flush::default();
                                    let root = build_storage(env, &rd, &rows, ha, &mut whole)?;
                                    drop(rd);
                                    send(whole, true)?;
                                    root
                                }
                            };
                        stalled += c.elapsed();
                        if acc.storage_root != computed {
                            overrides.insert(*ha, computed);
                        }
                    }
                    (Task::Range(..), Built::Part { .. })
                    | (Task::Part { .. }, Built::Range { .. }) => {
                        return Err(MdbxError::corrupted());
                    }
                }
                if batch.put.len() >= CHUNK_ROWS {
                    let c = Instant::now();
                    send(std::mem::take(&mut batch), false)?;
                    stalled += c.elapsed();
                }
                hashed += t.elapsed().saturating_sub(stalled);
                barred += stalled;
            }
            send(batch, false)?;
            let moved = overrides.len();
            if moved > 0 {
                let t = Instant::now();
                // overrides holds computed storage roots that differed from HashedAccounts on
                // disk; emit all account trie rows (min_leaves = 0) so put_rows -> omitted()
                // keeps any row that differs from the flat table.
                root = stream_account_trie(env, workers, 0, &overrides, true, |f| send(f, false))?;
                hashed += t.elapsed();
            }
            tracing::info!(
                // info-ok: once per rebuild
                "state: trie rebuild writer: {waited:?} waiting for the workers, {hashed:?} on the account trie ({moved} stored storage roots differed), {barred:?} waiting for commits"
            );
            Ok(root)
        };
        let r = write();
        drop(tx_rows);
        let committed = committer.join().unwrap_or_else(|_| Err(MdbxError::busy()));
        if r.is_err() || committed.is_err() {
            // let the workers go
            lock(&shared).failed.get_or_insert_with(MdbxError::busy);
            room.notify_all();
        }
        // the committer's error is the cause when the writer only found its channel closed
        committed?;
        r
    })
}

/// Rows for the committer thread of [`rebuild_parallel`]; `ack` answers once they are committed.
struct Commit {
    rows: Flush,
    ack: Option<std::sync::mpsc::SyncSender<()>>,
}

/// Commits that wait for the committer before the writer stops (each holds up to [`CHUNK_ROWS`]).
const COMMITS_QUEUED: usize = 2;

fn lock(m: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Shared {
    done: BTreeMap<usize, Built>,
    /// The task the writer is waiting for or has just taken.
    next_write: usize,
    failed: Option<MdbxError>,
}

/// [`rebuild`], stopping at the next account checkpoint when `cancel` is set. The checkpoint is
/// already committed, so the next start with the same source root resumes.
pub fn rebuild_cancellable(
    env: &Arc<Env>,
    flat: &DiskFlat,
    source_root: B256,
    cancel: Option<&AtomicBool>,
) -> R<B256> {
    let progress = rebuild_progress(env)?;
    let (cursor, accounts_root) = match progress {
        Some((src, cur, acc_root)) if src == source_root && cur != B256::ZERO => {
            (Some(cur), acc_root)
        }
        _ => {
            let tx = env.write()?;
            tx.del(T::Meta, TRIEROOT_KEY)?;
            tx.clear(T::TrieNodes)?;
            put_rebuild_progress(&tx, source_root, B256::ZERO, EMPTY_ROOT_HASH)?;
            tx.commit()?;
            (None, EMPTY_ROOT_HASH)
        }
    };
    let rows: Arc<dyn NodeRows> = Arc::new(MdbxRows(env.clone()));
    let mut accounts = Trie::persisted(rows.clone(), vec![ACCOUNT_PREFIX], accounts_root);
    let mut batch = Flush::default();
    let mut n = 0usize;
    let from = match cursor {
        Some(c) => {
            let mut k = c.to_vec();
            k.push(0);
            k
        }
        None => Vec::new(),
    };
    let mut first = cursor.is_some();
    for (ha, mut acc) in flat.hashed_accounts_from(from) {
        if cancelled(cancel) {
            // the last committed checkpoint is already restartable
            return Err(xone_db::mdbx::MdbxError::busy());
        }
        if first {
            // leftover storage rows of an account interrupted mid-slots
            batch
                .del_prefix
                .push([&[STORAGE_PREFIX][..], ha.as_slice()].concat());
            first = false;
        }
        let mut slots = flat.hashed_slots(ha).peekable();
        if slots.peek().is_some() {
            let prefix = [&[STORAGE_PREFIX][..], ha.as_slice()].concat();
            let mut st = Trie::persisted(rows.clone(), prefix, EMPTY_ROOT_HASH);
            let mut k = 0usize;
            for (hs, v) in slots {
                st.set(hs, Some(alloy_rlp::encode(v)));
                k += 1;
                if k.is_multiple_of(chunk_slots()) {
                    st.collect(&mut batch);
                    commit(env, &mut batch)?;
                    st.finish(PRUNE_DEPTH);
                }
            }
            acc.storage_root = st.root();
            st.collect(&mut batch);
        }
        accounts.set(ha, Some(acc.rlp()));
        n += 1;
        if n.is_multiple_of(CHUNK_ACCOUNTS) || batch.put.len() >= CHUNK_ROWS {
            accounts.collect(&mut batch);
            let acc_root = accounts.root();
            let tx = env.write()?;
            write_flush(&tx, &batch)?;
            put_rebuild_progress(&tx, source_root, ha, acc_root)?;
            tx.commit()?;
            batch = Flush::default();
            accounts.finish(PRUNE_DEPTH);
        }
    }
    let root = accounts.root();
    accounts.collect(&mut batch);
    let tx = env.write()?;
    write_flush(&tx, &batch)?;
    tx.del(T::Meta, REBUILD_KEY)?;
    tx.commit()?;
    Ok(root)
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use alloy_primitives::keccak256;
    use xone_state::mpt::plan_prefetch;

    #[test]
    fn the_batch_read_equals_one_by_one_reads_including_missing_rows() {
        let dir = std::env::temp_dir().join(format!("xone-trierows-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        // raw two-byte keys: the unique-key layout of an older datadir
        let env = Arc::new(Env::open_unique_trie_nodes(&dir, &names).unwrap());
        let tx = env.write().unwrap();
        for i in 0..50u8 {
            tx.put(T::TrieNodes, &[0, i], &[i; 40]).unwrap();
        }
        tx.commit().unwrap();
        let rows = MdbxRows(env);
        let keys: Vec<Vec<u8>> = vec![vec![0, 3], vec![9, 9], vec![0, 49], vec![0, 3], vec![]];
        let one: Vec<_> = keys.iter().map(|k| rows.node(k)).collect();
        assert_eq!(rows.nodes(&keys), one);
        assert_eq!(one[1], None);
        assert_eq!(one[0], Some(vec![3; 40]));
        assert!(rows.nodes(&[]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_with_lends_the_same_bytes_as_node_and_reports_a_missing_row() {
        let dir = std::env::temp_dir().join(format!("xone-trierows-with-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open_unique_trie_nodes(&dir, &names).unwrap());
        let tx = env.write().unwrap();
        tx.put(T::TrieNodes, &[0, 7], &[7; 40]).unwrap();
        tx.commit().unwrap();
        let rows = MdbxRows(env);
        let mut seen = Vec::new();
        assert_eq!(
            rows.node_with(&[0, 7], &mut |b| seen = b.to_vec()),
            Ok(true)
        );
        assert_eq!(Some(seen), rows.node(&[0, 7]));
        let mut called = false;
        assert_eq!(rows.node_with(&[9, 9], &mut |_| called = true), Ok(false));
        assert!(!called);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_row_that_cannot_be_read_is_not_a_missing_row() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open_unique_trie_nodes(dir.path(), &names).unwrap());
        let rows = MdbxRows(env.clone());
        let mut held = Vec::new();
        while let Ok(r) = env.read() {
            held.push(r);
        }
        assert_eq!(rows.node_with(&[0, 7], &mut |_| {}), Err(RowReadFailed));
        drop(held);
        assert_eq!(rows.node_with(&[0, 7], &mut |_| {}), Ok(false));
    }

    #[test]
    fn the_plan_is_sorted_deduplicated_and_capped() {
        let keys = vec![vec![2], vec![1, 5], vec![2], vec![1], vec![1, 5]];
        assert_eq!(
            plan_prefetch(keys.clone(), 10),
            vec![vec![1], vec![1, 5], vec![2]]
        );
        assert_eq!(plan_prefetch(keys, 2), vec![vec![1], vec![1, 5]]);
        assert!(plan_prefetch(Vec::new(), 4).is_empty());
        assert!(plan_prefetch(vec![vec![1]], 0).is_empty());
    }

    /// The flat tables of two datadirs, one of schema 6 and one leafless: the same root, the leaf
    /// rows gone from the second, and every row of the first still read from it.
    #[test]
    fn a_leafless_datadir_reads_every_row_of_a_full_one() {
        let build = |schema: u64| {
            let dir = tempfile::tempdir().unwrap();
            let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Arc::new(Env::open(dir.path(), &names).unwrap());
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"schema", &schema.to_le_bytes()).unwrap();
            for i in 0..600u64 {
                let ha = keccak256(i.to_be_bytes());
                // contracts of 1, 2, 40 and 700 slots among plain accounts
                let slots = [1u64, 2, 40, 700].get(usize::try_from(i).unwrap());
                for s in 0..slots.copied().unwrap_or(0) {
                    let hs = keccak256([s.to_be_bytes(), i.to_be_bytes()].concat());
                    let v = if s % 2 == 0 {
                        U256::from(s + 1)
                    } else {
                        U256::MAX
                    };
                    tx.put(
                        T::HashedStorages,
                        &[ha.as_slice(), hs.as_slice()].concat(),
                        &super::super::codec::enc_slot_value(v),
                    )
                    .unwrap();
                }
                let a = Account {
                    nonce: i,
                    ..Account::default()
                };
                tx.put(T::HashedAccounts, ha.as_slice(), &a.rlp()).unwrap();
            }
            tx.commit().unwrap();
            // the account rows hold the storage roots, as a commit leaves them
            for _ in 0..2 {
                rebuild_parallel(&env, 2).unwrap();
                let rd = env.read().unwrap();
                let roots: Vec<_> = rd
                    .range(T::HashedAccounts, &[], None)
                    .unwrap()
                    .into_iter()
                    .map(|(k, v)| {
                        let mut a = Account::decode(&mut v.as_slice()).unwrap();
                        let ha = B256::from_slice(&k);
                        let rows: Arc<dyn NodeRows> = Arc::new(MdbxRows(env.clone()));
                        let mut out = Flush::default();
                        a.storage_root = build_storage(&env, &rd, &rows, &ha, &mut out).unwrap();
                        (k, a.rlp())
                    })
                    .collect();
                drop(rd);
                let tx = env.write().unwrap();
                for (k, v) in roots {
                    tx.put(T::HashedAccounts, &k, &v).unwrap();
                }
                tx.commit().unwrap();
            }
            let root = rebuild_parallel(&env, 2).unwrap();
            (dir, env, root)
        };
        let (_a, full, full_root) = build(6);
        let (_b, lean, lean_root) = build(LEAFLESS_SCHEMA);
        assert_eq!(full_root, lean_root);
        let rows = |e: &Env| e.read().unwrap().range(T::TrieNodes, &[], None).unwrap();
        let (all, kept) = (rows(&full), rows(&lean));
        assert!(kept.len() < all.len());
        assert!(kept.iter().all(|r| !is_leaf(&r.1) && all.contains(r)));
        let rd = lean.read().unwrap();
        for (k, v) in &all {
            assert_eq!(trienode(&rd, k).as_ref(), Some(v), "{k:?}");
            // one nibble below a leaf there is no node
            if is_leaf(v) {
                let (prefix, mut nibs) = pathpack::unpack_packed(k).unwrap();
                nibs.push(0);
                for n in 0..16 {
                    *nibs.last_mut().unwrap() = n;
                    assert_eq!(
                        trienode(&rd, &pathpack::pack_key_nibs(&prefix, &nibs)),
                        None
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod bottom_tests {
    use super::*;
    use alloy_primitives::keccak256;

    fn build(schema: u64) -> (tempfile::TempDir, Arc<Env>, B256) {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"schema", &schema.to_le_bytes()).unwrap();
        for i in 0..400u64 {
            let ha = keccak256(i.to_be_bytes());
            let slots = [1u64, 2, 8, 40, 200].get(usize::try_from(i % 5).unwrap());
            for s in 0..slots.copied().unwrap_or(0) {
                let hs = keccak256([s.to_be_bytes(), i.to_be_bytes()].concat());
                tx.put(
                    T::HashedStorages,
                    &[ha.as_slice(), hs.as_slice()].concat(),
                    &super::super::codec::enc_slot_value(U256::from(s + 1)),
                )
                .unwrap();
            }
            let a = Account {
                nonce: i,
                ..Account::default()
            };
            tx.put(T::HashedAccounts, ha.as_slice(), &a.rlp()).unwrap();
        }
        tx.commit().unwrap();
        for _ in 0..2 {
            rebuild_parallel(&env, 2).unwrap();
            let rd = env.read().unwrap();
            let roots: Vec<_> = rd
                .range(T::HashedAccounts, &[], None)
                .unwrap()
                .into_iter()
                .map(|(k, v)| {
                    let mut a = Account::decode(&mut v.as_slice()).unwrap();
                    let ha = B256::from_slice(&k);
                    let rows: Arc<dyn NodeRows> = Arc::new(MdbxRows(env.clone()));
                    let mut out = Flush::default();
                    a.storage_root = build_storage(&env, &rd, &rows, &ha, &mut out).unwrap();
                    (k, a.rlp())
                })
                .collect();
            drop(rd);
            let tx = env.write().unwrap();
            for (k, v) in roots {
                tx.put(T::HashedAccounts, &k, &v).unwrap();
            }
            tx.commit().unwrap();
        }
        let root = rebuild_parallel(&env, 2).unwrap();
        (dir, env, root)
    }

    #[test]
    fn schema_9_omits_bottom_branches_and_reads_them_back() {
        let (_a, lean, lean_root) = build(LEAFLESS_SCHEMA);
        let (_b, bottom, bottom_root) = build(BOTTOM_OMIT_SCHEMA);
        assert_eq!(lean_root, bottom_root);
        let rows = |e: &Env| e.read().unwrap().range(T::TrieNodes, &[], None).unwrap();
        let (kept, omitted_rows) = (rows(&lean), rows(&bottom));
        assert!(
            omitted_rows.len() < kept.len(),
            "schema 9 stored {} rows, schema 8 stored {}",
            omitted_rows.len(),
            kept.len()
        );
        assert!(omitted_rows.iter().all(|r| kept.contains(r)));
        let rd = bottom.read().unwrap();
        for (k, v) in &kept {
            assert_eq!(trienode(&rd, k).as_ref(), Some(v), "{k:?}");
        }
        let lean_bytes = lean
            .read()
            .unwrap()
            .stat_in(T::TrieNodes.name())
            .unwrap()
            .bytes();
        let bottom_bytes = bottom
            .read()
            .unwrap()
            .stat_in(T::TrieNodes.name())
            .unwrap()
            .bytes();
        assert!(
            bottom_bytes < lean_bytes,
            "schema 9 TrieNodes {bottom_bytes} bytes, schema 8 {lean_bytes} bytes"
        );

        // Mutate flat state and rebuild: roots stay equal and every schema-8 row still reads back.
        for env in [&lean, &bottom] {
            let tx = env.write().unwrap();
            for i in 0..80u64 {
                let ha = keccak256(i.to_be_bytes());
                let hs = keccak256([3u64.to_be_bytes(), i.to_be_bytes()].concat());
                tx.put(
                    T::HashedStorages,
                    &[ha.as_slice(), hs.as_slice()].concat(),
                    &super::super::codec::enc_slot_value(U256::from(99u64)),
                )
                .unwrap();
                if i % 7 == 0 {
                    tx.del(T::HashedAccounts, ha.as_slice()).unwrap();
                }
            }
            tx.commit().unwrap();
            rebuild_parallel(env, 2).unwrap();
        }
        let lean_root2 = rebuild_parallel(&lean, 2).unwrap();
        let bottom_root2 = rebuild_parallel(&bottom, 2).unwrap();
        assert_eq!(lean_root2, bottom_root2);
        assert_ne!(lean_root, lean_root2);
        let kept2 = rows(&lean);
        let rd = bottom.read().unwrap();
        for (k, v) in &kept2 {
            assert_eq!(trienode(&rd, k).as_ref(), Some(v), "after mutation {k:?}");
        }

        let payload = |rows: &[(Vec<u8>, Vec<u8>)]| -> usize {
            rows.iter().map(|(k, v)| k.len() + v.len()).sum()
        };
        eprintln!(
            "schema8 rows {} bytes {} payload {}; schema9 rows {} bytes {} payload {}",
            kept.len(),
            lean_bytes,
            payload(&kept),
            omitted_rows.len(),
            bottom_bytes,
            payload(&omitted_rows)
        );
    }

    #[test]
    fn schema_10_omits_small_subtrees_and_reads_them_back_with_latency_and_size_metrics() {
        let (_a, full, full_root) = build(6);
        let (_b, lean, lean_root) = build(LEAFLESS_SCHEMA);
        let (_c, bottom, bottom_root) = build(BOTTOM_OMIT_SCHEMA);
        let (_d, sub, sub_root) = build(SUBTREE_OMIT_SCHEMA);
        assert_eq!(full_root, lean_root);
        assert_eq!(lean_root, bottom_root);
        assert_eq!(bottom_root, sub_root);

        let rows = |e: &Env| e.read().unwrap().range(T::TrieNodes, &[], None).unwrap();
        let (all, kept_v8, kept_v9, kept_v10) =
            (rows(&full), rows(&lean), rows(&bottom), rows(&sub));
        assert!(
            kept_v10.len() < kept_v9.len(),
            "schema 10 stored {} rows, schema 9 stored {}",
            kept_v10.len(),
            kept_v9.len()
        );
        assert!(kept_v10.iter().all(|r| kept_v9.contains(r)));

        // Every single row from schema 6 (including leaves, bottom branches, extensions, and
        // small subtrees) reads back bit-for-bit identically through trienode and trienode_with.
        let rd = sub.read().unwrap();
        let mut derived_latencies_ns = Vec::new();
        let mut stored_set = std::collections::HashSet::new();
        for (k, _) in &kept_v10 {
            stored_set.insert(k.clone());
        }
        for (k, v) in &all {
            let t0 = Instant::now();
            let got = trienode(&rd, k);
            let dt = t0.elapsed().as_nanos();
            assert_eq!(got.as_ref(), Some(v), "trienode mismatch for {k:?}");
            let mut via_with = None;
            assert!(trienode_with(&rd, k, &mut |b| via_with = Some(b.to_vec())).unwrap());
            assert_eq!(
                via_with.as_ref(),
                Some(v),
                "trienode_with mismatch for {k:?}"
            );
            if !stored_set.contains(k) {
                derived_latencies_ns.push(dt);
            }
        }
        // Absent paths below leaves and for unknown storage owners return None.
        for (k, v) in &all {
            if is_leaf(v) {
                let (prefix, mut nibs) = pathpack::unpack_packed(k).unwrap();
                if nibs.len() < 64 {
                    nibs.push(0);
                    for n in 0..16 {
                        *nibs.last_mut().unwrap() = n;
                        assert_eq!(
                            trienode(&rd, &pathpack::pack_key_nibs(&prefix, &nibs)),
                            None
                        );
                    }
                }
            }
        }
        let unknown_owner = [&[STORAGE_PREFIX][..], &[0xffu8; 32]].concat();
        assert_eq!(
            trienode(&rd, &pathpack::pack_key_nibs(&unknown_owner, &[])),
            None
        );

        let bytes_of = |e: &Env| {
            e.read()
                .unwrap()
                .stat_in(T::TrieNodes.name())
                .unwrap()
                .bytes()
        };
        let (b8, b9, b10) = (bytes_of(&lean), bytes_of(&bottom), bytes_of(&sub));
        assert!(b10 < b9, "schema 10 TrieNodes {b10}B vs schema 9 {b9}B");

        derived_latencies_ns.sort_unstable();
        let n_lat = derived_latencies_ns.len();
        let to_us = |ns: u128| f64::from(u32::try_from(ns).unwrap_or(u32::MAX)) / 1000.0;
        let p50_us = to_us(derived_latencies_ns[n_lat / 2]);
        let p99_us = to_us(derived_latencies_ns[(n_lat * 99) / 100]);
        let max_us = to_us(*derived_latencies_ns.last().unwrap());
        eprintln!(
            "schema8={}rows/{}B schema9={}rows/{}B schema10={}rows/{}B derived_reads={} p50={:.1}us p99={:.1}us max={:.1}us",
            kept_v8.len(), b8, kept_v9.len(), b9, kept_v10.len(), b10, n_lat, p50_us, p99_us, max_us
        );
        drop(rd);

        // Mutate flat state (inserts, updates, account deletes) and verify roots & reads stay identical.
        for env in [&bottom, &sub] {
            let tx = env.write().unwrap();
            for i in 0..80u64 {
                let ha = keccak256(i.to_be_bytes());
                let hs = keccak256([3u64.to_be_bytes(), i.to_be_bytes()].concat());
                tx.put(
                    T::HashedStorages,
                    &[ha.as_slice(), hs.as_slice()].concat(),
                    &super::super::codec::enc_slot_value(U256::from(99u64)),
                )
                .unwrap();
                if i % 7 == 0 {
                    tx.del(T::HashedAccounts, ha.as_slice()).unwrap();
                }
            }
            tx.commit().unwrap();
            rebuild_parallel(env, 2).unwrap();
        }
        let r9_2 = rebuild_parallel(&bottom, 2).unwrap();
        let r10_2 = rebuild_parallel(&sub, 2).unwrap();
        assert_eq!(r9_2, r10_2);
        let rd = sub.read().unwrap();
        for (k, v) in rows(&bottom) {
            assert_eq!(trienode(&rd, &k).as_ref(), Some(&v), "after mutation {k:?}");
        }
    }

    #[test]
    fn rebuild_parallel_matches_serial_across_empty_single_nibble_and_multi_nibble() {
        type AccountFixture = (B256, Account, Vec<(B256, U256)>);
        let check = |accounts: Vec<AccountFixture>, schema: u64| {
            let make = || {
                let dir = tempfile::tempdir().unwrap();
                let env = Arc::new(
                    Env::open(
                        dir.path(),
                        &T::ALL.iter().map(|t| t.name()).collect::<Vec<_>>(),
                    )
                    .unwrap(),
                );
                let tx = env.write().unwrap();
                tx.put(T::Meta, b"schema", &schema.to_be_bytes()).unwrap();
                for (ha, acc, slots) in &accounts {
                    tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                        .unwrap();
                    for (hs, v) in slots {
                        tx.put(
                            T::HashedStorages,
                            &[ha.as_slice(), hs.as_slice()].concat(),
                            &super::super::codec::enc_slot_value(*v),
                        )
                        .unwrap();
                    }
                }
                tx.commit().unwrap();
                (dir, env)
            };
            let (_d1, e_par) = make();
            let (_d2, e_ser) = make();
            let r_par = rebuild_parallel(&e_par, 4).unwrap();
            let flat = DiskFlat::new(e_ser.clone());
            let r_ser = rebuild_cancellable(&e_ser, &flat, B256::ZERO, None).unwrap();
            assert_eq!(
                r_par,
                r_ser,
                "root mismatch for schema {schema} n={}",
                accounts.len()
            );
            let rows_par = e_par
                .read()
                .unwrap()
                .range(T::TrieNodes, &[], None)
                .unwrap();
            let rows_ser = e_ser
                .read()
                .unwrap()
                .range(T::TrieNodes, &[], None)
                .unwrap();
            assert_eq!(
                rows_par,
                rows_ser,
                "TrieNodes mismatch for schema {schema} n={}",
                accounts.len()
            );
        };

        // 0 accounts (empty)
        check(Vec::new(), 6);
        check(Vec::new(), SUBTREE_OMIT_SCHEMA);

        // 1 account
        let one = (
            B256::from([0x5au8; 32]),
            Account {
                nonce: 1,
                balance: U256::from(100u64).into(),
                storage_root: EMPTY_ROOT_HASH,
                code_hash: alloy_primitives::KECCAK256_EMPTY,
            },
            Vec::new(),
        );
        check(vec![one], 6);

        // 4 accounts all sharing top-level nibble 0x5 (tests < 2 non-empty nibbles fallback)
        let single_nib: Vec<_> = (0u8..4)
            .map(|i| {
                let mut key = [0u8; 32];
                key[0] = 0x50 | i;
                key[31] = i + 1;
                (
                    B256::from(key),
                    Account {
                        nonce: u64::from(i),
                        balance: U256::from(u64::from(i) * 10 + 1).into(),
                        storage_root: EMPTY_ROOT_HASH,
                        code_hash: alloy_primitives::KECCAK256_EMPTY,
                    },
                    Vec::new(),
                )
            })
            .collect();
        check(single_nib.clone(), 6);
        check(single_nib, SUBTREE_OMIT_SCHEMA);

        // 64 accounts spread across all 16 top-level nibbles with storage slots
        let multi: Vec<_> = (0u64..64)
            .map(|i| {
                let ha = keccak256(i.to_be_bytes());
                let slots: Vec<_> = (0u64..3)
                    .map(|j| {
                        (
                            keccak256([i.to_be_bytes(), j.to_be_bytes()].concat()),
                            U256::from(i * 100 + j + 1),
                        )
                    })
                    .collect();
                let mut st_leaves: Vec<_> = slots
                    .iter()
                    .map(|(hs, v)| (Nibbles::unpack(hs), alloy_rlp::encode(*v)))
                    .collect();
                st_leaves.sort_by_key(|a| a.0);
                let mut tmp = Vec::new();
                let sr = rowbuild::root_of(
                    rowbuild::subtrie_rows(
                        &storage_prefix(&ha),
                        &Nibbles::default(),
                        &st_leaves,
                        &mut tmp,
                    )
                    .as_ref(),
                );
                (
                    ha,
                    Account {
                        nonce: i,
                        balance: U256::from(i + 1).into(),
                        storage_root: sr,
                        code_hash: alloy_primitives::KECCAK256_EMPTY,
                    },
                    slots,
                )
            })
            .collect();
        check(multi.clone(), 6);
        check(multi, SUBTREE_OMIT_SCHEMA);
    }

    #[test]
    fn rebuild_parallel_rebuilds_account_trie_when_stored_storage_root_differs() {
        let dir_par = tempfile::tempdir().unwrap();
        let dir_ser = tempfile::tempdir().unwrap();
        let e_par = Arc::new(
            Env::open(
                dir_par.path(),
                &T::ALL.iter().map(|t| t.name()).collect::<Vec<_>>(),
            )
            .unwrap(),
        );
        let e_ser = Arc::new(
            Env::open(
                dir_ser.path(),
                &T::ALL.iter().map(|t| t.name()).collect::<Vec<_>>(),
            )
            .unwrap(),
        );

        let mut large = BTreeMap::new();
        for env in [&e_par, &e_ser] {
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"schema", &SUBTREE_OMIT_SCHEMA.to_be_bytes())
                .unwrap();
            for i in 0u64..32 {
                let ha = keccak256(i.to_be_bytes());
                // Deliberately store a stale storage_root on both a normal Range account (i == 1)
                // and a large Part account (i == 2).
                let stale = if i == 1 || i == 2 {
                    B256::repeat_byte(0xab)
                } else {
                    EMPTY_ROOT_HASH
                };
                if i == 2 {
                    large.insert(ha, 1usize);
                }
                let acc = Account {
                    nonce: i,
                    balance: U256::from(i + 10).into(),
                    storage_root: stale,
                    code_hash: alloy_primitives::KECCAK256_EMPTY,
                };
                tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                    .unwrap();
                if i == 1 || i == 2 {
                    let count = if i == 2 { 40u64 } else { 5u64 };
                    for j in 0..count {
                        let hs = keccak256([i.to_be_bytes(), j.to_be_bytes()].concat());
                        tx.put(
                            T::HashedStorages,
                            &[ha.as_slice(), hs.as_slice()].concat(),
                            &super::super::codec::enc_slot_value(U256::from(j + 1)),
                        )
                        .unwrap();
                    }
                }
            }
            tx.commit().unwrap();
        }

        let r_par = rebuild_parallel_with(&e_par, 4, &large, None).unwrap();
        let flat = DiskFlat::new(e_ser.clone());
        let r_ser = rebuild_cancellable(&e_ser, &flat, B256::ZERO, None).unwrap();
        assert_eq!(r_par, r_ser);
        let rd_par = e_par.read().unwrap();
        let rows_ser = e_ser
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        for (k, v) in &rows_ser {
            assert_eq!(trienode(&rd_par, k).as_ref(), Some(v), "row mismatch {k:?}");
        }
    }

    #[test]
    fn verify_window_and_release_interval_match_serial_root() {
        const {
            assert!(WINDOW <= 16);
            assert!(VERIFY_RELEASE_PAGES_EVERY >= 1 && VERIFY_RELEASE_PAGES_EVERY <= 4);
        }
        let dir = tempfile::tempdir().unwrap();
        let env = Arc::new(
            Env::open(
                dir.path(),
                &T::ALL.iter().map(|t| t.name()).collect::<Vec<_>>(),
            )
            .unwrap(),
        );
        let tx = env.write().unwrap();
        for i in 0u64..256 {
            let ha = keccak256(i.to_be_bytes());
            let acc = Account {
                nonce: i,
                balance: U256::from(i + 1).into(),
                storage_root: EMPTY_ROOT_HASH,
                code_hash: alloy_primitives::KECCAK256_EMPTY,
            };
            tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                .unwrap();
        }
        tx.commit().unwrap();
        let flat = DiskFlat::new(env.clone());
        let root_par = rebuild_parallel(&env, 4).unwrap();
        let root_ser = rebuild(&env, &flat, EMPTY_ROOT_HASH).unwrap();
        assert_eq!(root_par, root_ser);
    }

    /// After storage tries are prebuilt, verify skips hashing accounts that have no slots and
    /// still writes the same rows and root as a full rebuild. An account whose slots were not
    /// prebuilt is still hashed.
    #[test]
    fn prebuilt_verify_skips_empty_storage_and_keeps_rows() {
        let dir_full = tempfile::tempdir().unwrap();
        let dir_pre = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env_full = Arc::new(Env::open(dir_full.path(), &names).unwrap());
        let env_pre = Arc::new(Env::open(dir_pre.path(), &names).unwrap());
        let mut roots = std::collections::HashMap::new();
        let empty = 240usize - 240usize / 8;
        for env in [&env_full, &env_pre] {
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"schema", &SUBTREE_OMIT_SCHEMA.to_le_bytes())
                .unwrap();
            for i in 0..240u64 {
                let ha = keccak256(i.to_be_bytes());
                let mut storage_root = EMPTY_ROOT_HASH;
                if i % 8 == 0 {
                    let mut leaves = Vec::new();
                    for s in 0..6u64 {
                        let hs = keccak256([i.to_be_bytes(), s.to_be_bytes()].concat());
                        let val = U256::from(s + 1);
                        tx.put(
                            T::HashedStorages,
                            &[ha.as_slice(), hs.as_slice()].concat(),
                            &super::super::codec::enc_slot_value(val),
                        )
                        .unwrap();
                        leaves.push((Nibbles::unpack(hs), alloy_rlp::encode(val)));
                    }
                    leaves.sort_by_key(|a| a.0);
                    let mut built = Vec::new();
                    let node = rowbuild::subtrie_rows_min_leaves(
                        &storage_prefix(&ha),
                        &Nibbles::default(),
                        &leaves,
                        SUBTREE_OMIT_MAX_LEAVES + 1,
                        &mut built,
                    );
                    storage_root = rowbuild::root_of(node.as_ref());
                    built.sort_by(|a, b| a.0.cmp(&b.0));
                    for (k, v) in built {
                        tx.put(T::TrieNodes, &k, &v).unwrap();
                    }
                    roots.insert(ha, storage_root);
                }
                // one storage account is left out of the prebuild map and must be hashed
                if i == 16 {
                    roots.remove(&ha);
                }
                let acc = Account {
                    nonce: i,
                    balance: U256::from(i + 1).into(),
                    storage_root,
                    code_hash: alloy_primitives::KECCAK256_EMPTY,
                };
                tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                    .unwrap();
            }
            // leftover storage-trie rows of an empty account must still be deleted
            let empty_ha = keccak256(1u64.to_be_bytes());
            let leftover = pathpack::pack_key(&storage_prefix(&empty_ha), &Nibbles::default());
            tx.put(T::TrieNodes, &leftover, &[0x80]).unwrap();
            tx.commit().unwrap();
        }
        let want = rebuild_parallel(&env_full, 3).unwrap();
        roots.clear();
        {
            let rd = env_pre.read().unwrap();
            for (k, v) in rd.range(T::HashedAccounts, &[], None).unwrap() {
                let ha = B256::from_slice(&k);
                let acc = Account::decode(&mut v.as_slice()).unwrap();
                if acc.storage_root != EMPTY_ROOT_HASH && ha != keccak256(16u64.to_be_bytes()) {
                    roots.insert(ha, acc.storage_root);
                }
            }
        }
        let _ = take_prebuild_empty_skips(&env_pre);
        let got = rebuild_parallel_snap(
            &env_pre,
            3,
            &BTreeMap::new(),
            Some(&Prebuilt { roots }),
            None,
        )
        .unwrap();
        assert_eq!(got, want);
        let skipped = take_prebuild_empty_skips(&env_pre);
        assert_eq!(
            skipped, empty,
            "verify hashed empty storage tries that the prebuild path can skip"
        );
        let rows_full = env_full
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        let rows_pre = env_pre
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        assert_eq!(rows_pre, rows_full);
    }

    /// Interleaved prebuilt, missing-storage, and empty accounts spanning several slot pages.
    /// The walk keeps only the next owner, so table reads stay near the accounts that own rows
    /// rather than growing with the slot count or the number of accounts.
    #[test]
    fn prebuilt_verify_looks_ahead_one_key_across_interleaved_accounts() {
        let dir_full = tempfile::tempdir().unwrap();
        let dir_pre = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env_full = Arc::new(Env::open(dir_full.path(), &names).unwrap());
        let env_pre = Arc::new(Env::open(dir_pre.path(), &names).unwrap());
        let accounts = 1_200u64;
        let slots_each = 80u64;
        for env in [&env_full, &env_pre] {
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"schema", &SUBTREE_OMIT_SCHEMA.to_le_bytes())
                .unwrap();
            for i in 0..accounts {
                let ha = keccak256(i.to_be_bytes());
                let mut storage_root = EMPTY_ROOT_HASH;
                if i % 3 != 2 {
                    let mut leaves = Vec::new();
                    for s in 0..slots_each {
                        let hs = keccak256([i.to_be_bytes(), s.to_be_bytes()].concat());
                        let val = U256::from(s + 1);
                        tx.put(
                            T::HashedStorages,
                            &[ha.as_slice(), hs.as_slice()].concat(),
                            &super::super::codec::enc_slot_value(val),
                        )
                        .unwrap();
                        leaves.push((Nibbles::unpack(hs), alloy_rlp::encode(val)));
                    }
                    leaves.sort_by_key(|a| a.0);
                    let mut built = Vec::new();
                    let node = rowbuild::subtrie_rows_min_leaves(
                        &storage_prefix(&ha),
                        &Nibbles::default(),
                        &leaves,
                        SUBTREE_OMIT_MAX_LEAVES + 1,
                        &mut built,
                    );
                    storage_root = rowbuild::root_of(node.as_ref());
                    built.sort_by(|a, b| a.0.cmp(&b.0));
                    for (k, v) in built {
                        tx.put(T::TrieNodes, &k, &v).unwrap();
                    }
                }
                let acc = Account {
                    nonce: i,
                    balance: U256::from(i + 1).into(),
                    storage_root,
                    code_hash: alloy_primitives::KECCAK256_EMPTY,
                };
                tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        let want = rebuild_parallel(&env_full, 3).unwrap();
        let mut roots = std::collections::HashMap::new();
        let slot_rows;
        let trie_rows;
        {
            let rd = env_pre.read().unwrap();
            slot_rows = rd.range(T::HashedStorages, &[], None).unwrap().len();
            for i in 0..accounts {
                if i % 3 != 0 {
                    continue;
                }
                let ha = keccak256(i.to_be_bytes());
                let v = rd.get(T::HashedAccounts, ha.as_slice()).unwrap().unwrap();
                let acc = Account::decode(&mut v.as_slice()).unwrap();
                roots.insert(ha, acc.storage_root);
            }
            trie_rows = rd
                .range(T::TrieNodes, &[STORAGE_PREFIX], Some(&[STORAGE_PREFIX + 1]))
                .unwrap()
                .len();
        }
        let _ = take_prefix_walk_reads(&env_pre);
        let _ = take_prefix_walk_rows(&env_pre);
        let rows: Arc<dyn NodeRows> = Arc::new(MdbxRows(env_pre.clone()));
        let built = build_task(
            &env_pre,
            &rows,
            &[],
            None,
            Some(&Prebuilt {
                roots: roots.clone(),
            }),
        )
        .unwrap();
        let reads = take_prefix_walk_reads(&env_pre);
        let copied = take_prefix_walk_rows(&env_pre);
        let storage_accounts = (0..accounts).filter(|i| i % 3 != 2).count();
        assert!(
            slot_rows > SLOT_PAGE * 2,
            "the fixture must span several slot pages"
        );
        assert!(trie_rows > 0, "the fixture must store storage-trie rows");
        // One lookahead per storage account on each table, plus the first read of each walk.
        assert!(
            reads <= storage_accounts * 2 + 4,
            "table reads {reads} grew past the accounts that own rows ({storage_accounts})"
        );
        assert!(
            copied <= storage_accounts * 2 + 4,
            "copied rows {copied} grew past the accounts that own rows ({storage_accounts})"
        );
        assert!(
            copied < slot_rows,
            "copied rows {copied} grew with the {slot_rows} slot rows"
        );
        let Built::Range { rows: out, .. } = built else {
            panic!("full-range build_task must return a range");
        };
        let tx = env_pre.write().unwrap();
        write_flush(&tx, &out).unwrap();
        tx.commit().unwrap();
        let got = rebuild_parallel_snap(
            &env_pre,
            3,
            &BTreeMap::new(),
            Some(&Prebuilt { roots }),
            None,
        )
        .unwrap();
        assert_eq!(got, want);
        let rows_full = env_full
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        let rows_pre = env_pre
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        assert_eq!(rows_pre, rows_full);
    }

    #[test]
    fn stream_account_trie_bounds_in_flight_nibble_batches_and_worker_window() {
        const {
            assert!(WINDOW <= 16);
            assert!(VERIFY_RELEASE_PAGES_EVERY <= 4);
            assert!(COMMITS_QUEUED <= 3);
            assert!(ACCOUNT_TRIE_WORKERS <= 4);
        }

        let dir = tempfile::tempdir().unwrap();
        let env = Arc::new(
            Env::open(
                dir.path(),
                &T::ALL.iter().map(|t| t.name()).collect::<Vec<_>>(),
            )
            .unwrap(),
        );
        let tx = env.write().unwrap();
        let mut leaves = Vec::new();
        for i in 0u64..128 {
            let ha = keccak256(i.to_be_bytes());
            let acc = Account {
                nonce: i,
                balance: U256::from(i + 1).into(),
                storage_root: EMPTY_ROOT_HASH,
                code_hash: alloy_primitives::KECCAK256_EMPTY,
            };
            tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                .unwrap();
            leaves.push((Nibbles::unpack(ha), acc.rlp()));
        }
        tx.commit().unwrap();
        leaves.sort_by_key(|a| a.0);

        let mut flushes = 0usize;
        let mut collected = Vec::new();
        let root = stream_account_trie(&env, 4, 0, &BTreeMap::new(), false, |f| {
            flushes += 1;
            collected.extend(f.put);
            Ok(())
        })
        .unwrap();
        collected.sort_by(|a, b| a.0.cmp(&b.0));

        let (want_root, mut want_rows) =
            rowbuild::trie_rows_parallel_min_leaves(&[ACCOUNT_PREFIX], &leaves, 0);
        want_rows.sort_by(|a, b| a.0.cmp(&b.0));

        assert_eq!(root, want_root);
        assert_eq!(collected, want_rows);
        assert!(
            flushes >= 16,
            "expected incremental per-nibble flushes, got {flushes}"
        );
    }

    #[test]
    fn write_flush_subtree_batch_matches_single_row_omitted_bit_for_bit() {
        let setup_env = || {
            let dir = tempfile::tempdir().unwrap();
            let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Arc::new(Env::open(dir.path(), &names).unwrap());
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"schema", &SUBTREE_OMIT_SCHEMA.to_le_bytes())
                .unwrap();
            let mut storage_roots = BTreeMap::new();
            for &(acct_id, slot_count) in &[(0u64, 96u64), (1u64, 18u64)] {
                let ha = keccak256(acct_id.to_be_bytes());
                let mut slot_leaves = Vec::new();
                for s in 0..slot_count {
                    let hs = keccak256([acct_id.to_be_bytes(), s.to_be_bytes()].concat());
                    let val = U256::from(s + 1);
                    tx.put(
                        T::HashedStorages,
                        &[ha.as_slice(), hs.as_slice()].concat(),
                        &super::super::codec::enc_slot_value(val),
                    )
                    .unwrap();
                    slot_leaves.push((Nibbles::unpack(hs), alloy_rlp::encode(val)));
                }
                slot_leaves.sort_by_key(|a| a.0);
                let (sroot, _) =
                    rowbuild::trie_rows_parallel_min_leaves(&storage_prefix(&ha), &slot_leaves, 0);
                storage_roots.insert(ha, sroot);
            }
            for i in 0u64..220 {
                let ha = keccak256(i.to_be_bytes());
                let acc = Account {
                    nonce: i,
                    balance: U256::from(i + 10).into(),
                    storage_root: storage_roots.get(&ha).copied().unwrap_or(EMPTY_ROOT_HASH),
                    code_hash: alloy_primitives::KECCAK256_EMPTY,
                };
                tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                    .unwrap();
            }
            tx.commit().unwrap();
            let root = rebuild_parallel(&env, 2).unwrap();
            (dir, env, root, storage_roots)
        };

        let (_d1, env_batch, root1, sroots1) = setup_env();
        let (_d2, env_ref, root2, _sroots2) = setup_env();
        assert_eq!(root1, root2);

        let mut flush = Flush::default();
        let mut updated_acc_leaves = Vec::new();
        let mut updated_sroots = sroots1;

        for env in [&env_batch, &env_ref] {
            let tx = env.write().unwrap();
            for &(acct_id, slot_count) in &[(0u64, 96u64), (1u64, 18u64)] {
                let ha = keccak256(acct_id.to_be_bytes());
                let mut slot_leaves = Vec::new();
                for s in 0..slot_count {
                    let hs = keccak256([acct_id.to_be_bytes(), s.to_be_bytes()].concat());
                    let val = if s < 5 {
                        U256::from(s + 1000)
                    } else {
                        U256::from(s + 1)
                    };
                    tx.put(
                        T::HashedStorages,
                        &[ha.as_slice(), hs.as_slice()].concat(),
                        &super::super::codec::enc_slot_value(val),
                    )
                    .unwrap();
                    slot_leaves.push((Nibbles::unpack(hs), alloy_rlp::encode(val)));
                }
                slot_leaves.sort_by_key(|a| a.0);
                let (sroot, srows) =
                    rowbuild::trie_rows_parallel_min_leaves(&storage_prefix(&ha), &slot_leaves, 0);
                updated_sroots.insert(ha, sroot);
                if Arc::ptr_eq(env, &env_batch) {
                    flush.put.extend(srows);
                }
            }
            for i in 0u64..220 {
                let ha = keccak256(i.to_be_bytes());
                let nonce = if i < 40 { i + 1 } else { i };
                let acc = Account {
                    nonce,
                    balance: U256::from(i + 10).into(),
                    storage_root: updated_sroots.get(&ha).copied().unwrap_or(EMPTY_ROOT_HASH),
                    code_hash: alloy_primitives::KECCAK256_EMPTY,
                };
                tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                    .unwrap();
                if Arc::ptr_eq(env, &env_batch) {
                    updated_acc_leaves.push((Nibbles::unpack(ha), acc.rlp()));
                }
            }
            tx.commit().unwrap();
        }
        updated_acc_leaves.sort_by_key(|a| a.0);
        let (new_root, acc_rows) =
            rowbuild::trie_rows_parallel_min_leaves(&[ACCOUNT_PREFIX], &updated_acc_leaves, 0);
        flush.put.extend(acc_rows);

        let mismatched_key = pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], &[0x0a, 0x0b]);
        flush.put.push((mismatched_key.clone(), vec![0xaa; 48]));
        let leaf_nibs: Vec<u8> = updated_acc_leaves[0].0.iter().collect();
        let invalid_pos_key = pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], &leaf_nibs[..32]);
        flush.put.push((invalid_pos_key, vec![0xbb; 48]));
        flush.put.push((mismatched_key, vec![0xcc; 48]));

        let stale_key = flush.put.last().unwrap().0.clone();
        let omitted_candidate = flush
            .put
            .iter()
            .find(|(k, _)| {
                pathpack::unpack_packed(k)
                    .is_some_and(|(p, n)| p == [ACCOUNT_PREFIX] && n.len() >= 3)
            })
            .unwrap()
            .0
            .clone();
        for env in [&env_batch, &env_ref] {
            let tx = env.write().unwrap();
            tx.put(T::TrieNodes, &omitted_candidate, &[0xdd; 40])
                .unwrap();
            tx.put(T::TrieNodes, &stale_key, &[0xee; 40]).unwrap();
            tx.commit().unwrap();
        }

        {
            let tx = env_batch.write().unwrap();
            write_flush(&tx, &flush).unwrap();
            tx.commit().unwrap();
        }
        {
            let tx = env_ref.write().unwrap();
            for (k, v) in &flush.put {
                if !omitted(&tx, k, v).unwrap() {
                    tx.put(T::TrieNodes, k, v).unwrap();
                }
            }
            tx.commit().unwrap();
        }

        let got = env_batch
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        let want = env_ref
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        assert_eq!(
            got, want,
            "batch write_flush TrieNodes differ from single-row omitted"
        );

        let rd = env_batch.read().unwrap();
        let root_key = pathpack::pack_key_nibs(&[ACCOUNT_PREFIX], &[]);
        let root_rlp = trienode(&rd, &root_key).unwrap();
        assert_eq!(keccak256(&root_rlp), new_root);
    }

    #[test]
    fn write_flush_reuses_subtree_derivation_and_skips_heavy_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Arc::new(Env::open(dir.path(), &names).unwrap());
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"schema", &SUBTREE_OMIT_SCHEMA.to_le_bytes())
            .unwrap();
        let mut leaves = Vec::new();
        for i in 0u64..320 {
            let ha = keccak256(i.to_be_bytes());
            let acc = Account {
                nonce: i,
                balance: U256::from(i + 1).into(),
                storage_root: EMPTY_ROOT_HASH,
                code_hash: alloy_primitives::KECCAK256_EMPTY,
            };
            tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                .unwrap();
            leaves.push((Nibbles::unpack(ha), acc.rlp()));
        }
        tx.commit().unwrap();
        leaves.sort_by_key(|a| a.0);

        let (_root, all_rows) =
            rowbuild::trie_rows_parallel_min_leaves(&[ACCOUNT_PREFIX], &leaves, 0);
        let total_rows = all_rows.len();
        assert!(total_rows > 200, "expected > 200 rows, got {total_rows}");

        let flush = Flush {
            put: all_rows,
            ..Flush::default()
        };
        TEST_SUBTREE_DERIVATIONS.store(0, Ordering::SeqCst);
        let tx = env.write().unwrap();
        write_flush(&tx, &flush).unwrap();
        tx.commit().unwrap();
        let derivations = TEST_SUBTREE_DERIVATIONS.load(Ordering::SeqCst);

        assert!(
            derivations <= 16,
            "expected <= 16 subtree derivations across {total_rows} rows, got {derivations}"
        );
    }

    #[test]
    fn stream_account_trie_matches_single_pass_and_bounds_subnibble_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(dir.path(), &names).unwrap();

        let mut all_leaves: Vec<(Nibbles, Vec<u8>)> = Vec::new();
        let mut overrides = BTreeMap::new();
        let tx = env.write().unwrap();
        let mut add_acct = |first_byte: u8, tag: u8, nonce: u64, ov: Option<B256>| {
            let mut key = [0u8; 32];
            key[0] = first_byte;
            key[1] = tag;
            key[31] = nonce.to_be_bytes()[7];
            let ha = B256::from(key);
            let mut acct = Account {
                nonce,
                balance: alloy_primitives::U256::from(nonce * 10 + 1).into(),
                ..Account::default()
            };
            tx.put(T::HashedAccounts, ha.as_slice(), &acct.rlp())
                .unwrap();
            if let Some(r) = ov {
                overrides.insert(ha, r);
                acct.storage_root = r;
            }
            all_leaves.push((Nibbles::unpack(ha), acct.rlp()));
        };

        for sub in 0u8..16 {
            let byte = 0x30 | sub;
            for i in 0u8..8 {
                let ov = (sub == 5 && i == 2).then_some(B256::repeat_byte(0x42));
                add_acct(byte, i + 1, u64::from(sub) * 10 + u64::from(i) + 1, ov);
            }
        }
        for i in 0u8..3 {
            add_acct(0x7a, i + 1, 500 + u64::from(i), None);
        }
        add_acct(0xb4, 1, 900, None);
        tx.commit().unwrap();
        all_leaves.sort_by_key(|a| a.0);

        for acct_min in [0usize, 1, 2, 5, 20] {
            let mut expected_rows = Vec::new();
            let expected_node = rowbuild::subtrie_rows_min_leaves(
                &[ACCOUNT_PREFIX],
                &Nibbles::default(),
                &all_leaves,
                acct_min,
                &mut expected_rows,
            );
            let expected_root = rowbuild::root_of(expected_node.as_ref());
            expected_rows.sort_by(|a, b| a.0.cmp(&b.0));

            TEST_ACCOUNT_PEAK_LEAVES.store(0, Ordering::SeqCst);
            let mut streamed_rows = Vec::new();
            let streamed_root = stream_account_trie(&env, 4, acct_min, &overrides, true, |f| {
                streamed_rows.extend(f.put);
                Ok(())
            })
            .unwrap();
            streamed_rows.sort_by(|a, b| a.0.cmp(&b.0));

            assert_eq!(
                streamed_root, expected_root,
                "root mismatch for acct_min={acct_min}"
            );
            assert_eq!(
                streamed_rows, expected_rows,
                "rows mismatch for acct_min={acct_min}"
            );

            let peak = TEST_ACCOUNT_PEAK_LEAVES.load(Ordering::SeqCst);
            assert!(
                peak <= 8,
                "expected sub-nibble leaf buffer <= 8 (max single-byte bucket), got {peak}"
            );
        }
    }

    #[test]
    fn write_flush_omitted_subtree_avoids_redundant_flat_scans_and_matches_rows() {
        let dir_opt = tempfile::tempdir().unwrap();
        let dir_ref = tempfile::tempdir().unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env_opt = Arc::new(Env::open(dir_opt.path(), &names).unwrap());
        let env_ref = Arc::new(Env::open(dir_ref.path(), &names).unwrap());

        let mut leaves = Vec::new();
        for env in [&env_opt, &env_ref] {
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"schema", &SUBTREE_OMIT_SCHEMA.to_le_bytes())
                .unwrap();
            for i in 0u64..320 {
                let ha = keccak256(i.to_be_bytes());
                let acc = Account {
                    nonce: i,
                    balance: U256::from(i + 1).into(),
                    storage_root: EMPTY_ROOT_HASH,
                    code_hash: alloy_primitives::KECCAK256_EMPTY,
                };
                tx.put(T::HashedAccounts, ha.as_slice(), &acc.rlp())
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        for i in 0u64..320 {
            let ha = keccak256(i.to_be_bytes());
            let acc = Account {
                nonce: i,
                balance: U256::from(i + 1).into(),
                storage_root: EMPTY_ROOT_HASH,
                code_hash: alloy_primitives::KECCAK256_EMPTY,
            };
            leaves.push((Nibbles::unpack(ha), acc.rlp()));
        }
        leaves.sort_by_key(|a| a.0);

        let (_root, all_rows) =
            rowbuild::trie_rows_parallel_min_leaves(&[ACCOUNT_PREFIX], &leaves, 0);

        let mut unsorted_put = Vec::with_capacity(all_rows.len() + 16);
        for (k, _) in all_rows.iter().take(16) {
            unsorted_put.push((k.clone(), vec![0xde, 0xad, 0xbe, 0xef]));
        }
        for kv in all_rows.iter().rev() {
            unsorted_put.push(kv.clone());
        }
        let flush = Flush {
            put: unsorted_put,
            ..Flush::default()
        };

        TEST_SUBTREE_DERIVATIONS.store(0, Ordering::SeqCst);
        TEST_FLAT_RANGE_SCANS.store(0, Ordering::SeqCst);
        {
            let tx = env_opt.write().unwrap();
            write_flush(&tx, &flush).unwrap();
            tx.commit().unwrap();
        }
        let derivations = TEST_SUBTREE_DERIVATIONS.load(Ordering::SeqCst);
        let scans = TEST_FLAT_RANGE_SCANS.load(Ordering::SeqCst);

        {
            let tx = env_ref.write().unwrap();
            for (k, v) in &flush.put {
                if !omitted(&tx, k, v).unwrap() {
                    tx.put(T::TrieNodes, k, v).unwrap();
                }
            }
            tx.commit().unwrap();
        }

        let got = env_opt
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        let want = env_ref
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        assert_eq!(
            got, want,
            "sorted dedup write_flush must match single-row omitted"
        );

        assert!(
            derivations >= 10,
            "expected >= 10 derivations, got {derivations}"
        );
        eprintln!("trierows work: derivations={derivations} flat_range_scans={scans}");
        let max_scans = derivations * 2 + 2;
        assert!(
            scans <= max_scans,
            "expected <= {max_scans} flat range scans for {derivations} derivations, got {scans}"
        );
    }

    #[test]
    fn write_flush_storage_subtree_with_zero_rows_matches_legacy_omission() {
        let open_schema = |schema: u64| {
            let dir = tempfile::tempdir().unwrap();
            let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Arc::new(Env::open(dir.path(), &names).unwrap());
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"schema", &schema.to_le_bytes()).unwrap();
            tx.commit().unwrap();
            (dir, env)
        };
        let (_a, env_opt) = open_schema(SUBTREE_OMIT_SCHEMA);
        let (_b, env_ref) = open_schema(SUBTREE_OMIT_SCHEMA);

        let ha = keccak256(b"storage-zero-rows-account");
        let mut prefix = Vec::with_capacity(33);
        prefix.push(STORAGE_PREFIX);
        prefix.extend_from_slice(ha.as_slice());

        // Construct deterministic storage keys under nibble 0x1 (> SUBTREE_OMIT_MAX_LEAVES
        // non-zero leaves with interleaved zero-valued rows inside the first 65 keys) and
        // under nibble 0x2 (<= SUBTREE_OMIT_MAX_LEAVES non-zero leaves with zero rows).
        let mut non_zero_leaves: Vec<(Nibbles, Vec<u8>)> = Vec::new();
        let mut flat_rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        // Heavy subtree under nibble 0x1: 72 non-zero rows + 15 zero rows interleaved early.
        let mut heavy_nonzero = 0usize;
        for idx in 0u16..87 {
            let mut hs = [0u8; 32];
            hs[0] = 0x10;
            let [hi, lo] = idx.to_be_bytes();
            hs[1] = hi;
            hs[2] = lo;
            let key = [ha.as_slice(), &hs[..]].concat();
            if idx < 48 && (idx & 0x0f) >= 2 && idx % 2 == 0 {
                flat_rows.push((key, super::super::codec::enc_slot_value(U256::ZERO)));
            } else {
                let val = U256::from(u64::from(idx) + 1);
                flat_rows.push((key, super::super::codec::enc_slot_value(val)));
                non_zero_leaves.push((Nibbles::unpack(B256::from(hs)), alloy_rlp::encode(val)));
                heavy_nonzero += 1;
            }
        }
        assert!(heavy_nonzero > SUBTREE_OMIT_MAX_LEAVES);

        // Light subtree under nibble 0x2: <= SUBTREE_OMIT_MAX_LEAVES non-zero rows + interleaved zero rows.
        let mut light_nonzero = 0usize;
        for idx in 0u16..30 {
            let mut hs = [0u8; 32];
            hs[0] = 0x20;
            let [hi, lo] = idx.to_be_bytes();
            hs[1] = hi;
            hs[2] = lo;
            let key = [ha.as_slice(), &hs[..]].concat();
            if (idx & 0x0f) >= 2 && idx % 3 == 2 {
                flat_rows.push((key, super::super::codec::enc_slot_value(U256::ZERO)));
            } else {
                let val = U256::from(u64::from(idx) + 101);
                flat_rows.push((key, super::super::codec::enc_slot_value(val)));
                non_zero_leaves.push((Nibbles::unpack(B256::from(hs)), alloy_rlp::encode(val)));
                light_nonzero += 1;
            }
        }

        for env in [&env_opt, &env_ref] {
            let tx = env.write().unwrap();
            for (k, v) in &flat_rows {
                tx.put(T::HashedStorages, k, v).unwrap();
            }
            tx.commit().unwrap();
        }

        // Direct probe equivalence check against count_leaves_gt on both subtrees.
        {
            let rd = env_opt.read().unwrap();
            assert!(count_leaves_gt(
                &rd,
                T::HashedStorages,
                ha.as_slice(),
                &[1],
                SUBTREE_OMIT_MAX_LEAVES
            )
            .unwrap());
            assert!(
                leaves_under_if_le(&rd, T::HashedStorages, ha.as_slice(), &[1], SUBTREE_OMIT_MAX_LEAVES)
                    .unwrap()
                    .is_none(),
                "leaves_under_if_le must keep paging past zero rows and return None when > max_leaves non-zero rows exist"
            );
            let light = leaves_under_if_le(
                &rd,
                T::HashedStorages,
                ha.as_slice(),
                &[2],
                SUBTREE_OMIT_MAX_LEAVES,
            )
            .unwrap()
            .expect("light storage subtree should return Some(leaves)");
            assert_eq!(light.len(), light_nonzero);
        }

        non_zero_leaves.sort_by_key(|a| a.0);
        let (_root, all_rows) =
            rowbuild::trie_rows_parallel_min_leaves(&prefix, &non_zero_leaves, 0);
        let flush = Flush {
            put: all_rows,
            ..Flush::default()
        };

        {
            let tx = env_opt.write().unwrap();
            write_flush(&tx, &flush).unwrap();
            tx.commit().unwrap();
        }
        {
            let tx = env_ref.write().unwrap();
            for (k, v) in &flush.put {
                if !omitted(&tx, k, v).unwrap() {
                    tx.put(T::TrieNodes, k, v).unwrap();
                }
            }
            tx.commit().unwrap();
        }

        let got = env_opt
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        let want = env_ref
            .read()
            .unwrap()
            .range(T::TrieNodes, &[], None)
            .unwrap();
        assert_eq!(
            got, want,
            "storage subtree write_flush with zero rows must match legacy single-row omitted()"
        );
    }
}
