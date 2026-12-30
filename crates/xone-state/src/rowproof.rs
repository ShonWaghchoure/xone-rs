//! `eth_getProof` from the path-keyed trie node rows of `--state.disk` ([`crate::mpt`]): the
//! nodes on the path of one key are read by position, without loading the state. The memory
//! state proves from the whole table instead ([`crate::trie::account_and_storage_proofs`]),
//! which a node on disk state cannot do (it holds no rows in memory).
//!
//! The proof is the one [`crate::trie::prove_hashed`] gives: every node on the path, root first,
//! including a node below 32 bytes that lives inside its parent.

use alloy_primitives::{keccak256, Bytes, B256};
use alloy_rlp::Header;
use alloy_trie::EMPTY_ROOT_HASH;

/// A row is missing or does not hash to its parent's reference.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RowProofError {
    #[error("trie row at depth {0} is missing")]
    Missing(usize),
    #[error("trie row at depth {0} does not hash to its parent's reference")]
    Hash(usize),
    #[error("trie node at depth {0} does not decode")]
    Decode(usize),
}

/// The proof of `key` in the trie of `root` whose rows `row(nibbles)` answers, and the leaf
/// value when the key is in the trie (`None`: the proof is an exclusion proof).
pub fn prove_from_rows(
    root: B256,
    key: B256,
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<(Vec<Bytes>, Option<Vec<u8>>), RowProofError> {
    if root == EMPTY_ROOT_HASH {
        return Ok((Vec::new(), None));
    }
    let nibs: Vec<u8> = key.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect();
    let mut proof = Vec::new();
    // (depth, node, reference in its parent): checked together once the walk ends, so the nodes
    // of one proof are hashed as one batch. A failed check is reported before any later error,
    // as checking each node when it is read does.
    let mut checks: Vec<(usize, Vec<u8>, B256)> = Vec::new();
    let walked = (|| {
        let mut pos = 0usize;
        let mut node = row(&[]).ok_or(RowProofError::Missing(0))?;
        checks.push((0, node.clone(), root));
        // A node is walked before its hash is checked, so a damaged row could hold an extension
        // with an empty path whose child is the row at the same position, and the walk would not
        // end. A path has 64 nibbles, so a walk of more than 128 nodes cannot be a valid trie:
        // stop it. The hash checks below still report a node that does not match first.
        let mut steps = 0usize;
        loop {
            steps += 1;
            if steps > 128 {
                return Err(RowProofError::Decode(pos));
            }
            proof.push(Bytes::from(node.clone()));
            let items = list_items(&node).ok_or(RowProofError::Decode(pos))?;
            let child = match items.len() {
                17 => {
                    let Some(&n) = nibs.get(pos) else {
                        return Ok(None);
                    };
                    pos += 1;
                    items.get(usize::from(n)).copied()
                }
                2 => {
                    let (path, leaf) = compact(string(items[0]).ok_or(RowProofError::Decode(pos))?)
                        .ok_or(RowProofError::Decode(pos))?;
                    let end = pos + path.len();
                    if nibs.get(pos..end) != Some(path.as_slice()) {
                        return Ok(None);
                    }
                    if leaf {
                        let value = string(items[1]).ok_or(RowProofError::Decode(pos))?;
                        return Ok((end == nibs.len()).then(|| value.to_vec()));
                    }
                    pos = end;
                    Some(items[1])
                }
                _ => return Err(RowProofError::Decode(pos)),
            };
            let Some(child) = child else {
                return Ok(None);
            };
            node = match child.first() {
                // an empty child: the key is not in the trie
                Some(0x80) | None => return Ok(None),
                // a node below 32 bytes, inside its parent
                Some(b) if *b >= 0xc0 => child.to_vec(),
                _ => {
                    let h = string(child)
                        .filter(|h| h.len() == 32)
                        .ok_or(RowProofError::Decode(pos))?;
                    let n = row(&nibs[..pos]).ok_or(RowProofError::Missing(pos))?;
                    checks.push((pos, n.clone(), B256::from_slice(h)));
                    n
                }
            };
        }
    })();
    let nodes: Vec<&[u8]> = checks.iter().map(|(_, n, _)| n.as_slice()).collect();
    for ((depth, _, want), got) in checks.iter().zip(crate::mpt::hash_proof_nodes(&nodes)) {
        if got != *want {
            return Err(RowProofError::Hash(*depth));
        }
    }
    walked.map(|value| (proof, value))
}

/// The account proof path, encoded leaf, decoded account, and storage root, built once per
/// account and block from the account trie of a given state root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAccountProof {
    /// Nodes on the account path, root first.
    pub proof: Vec<Bytes>,
    /// The encoded account leaf when the account is in the trie (`None`: an exclusion proof).
    pub leaf: Option<Vec<u8>>,
    /// The decoded account when the account is in the trie (`None`: absent account).
    pub account: Option<crate::Account>,
    /// The account's storage trie root (`EMPTY_ROOT_HASH` when the account is absent).
    pub storage_root: B256,
}

/// Prepares the account proof of `hashed_address` in the account trie of `root`.
///
/// Walks the account trie once, checks every node hash, and decodes the account leaf when
/// present so its `storage_root` is ready for a batched storage proof walk.
pub fn prepare_account_proof(
    root: B256,
    hashed_address: B256,
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<PreparedAccountProof, RowProofError> {
    let (proof, leaf) = prove_from_rows(root, hashed_address, row)?;
    let account = leaf
        .as_deref()
        .map(|v| {
            alloy_rlp::decode_exact::<crate::Account>(v).map_err(|_| RowProofError::Decode(64))
        })
        .transpose()?;
    let storage_root = account.as_ref().map_or(EMPTY_ROOT_HASH, |a| a.storage_root);
    Ok(PreparedAccountProof {
        proof,
        leaf,
        account,
        storage_root,
    })
}

/// One requested key of [`prove_many_from_rows`]: its place in the request and its 64 nibbles.
struct Target {
    idx: usize,
    nibs: [u8; 64],
}

type SlotProof = (Vec<Bytes>, Option<Vec<u8>>);

/// [`prove_from_rows`] for several keys in one shared walk of the trie of `root`.
///
/// Returns one `(proof, leaf)` per key in the order of `keys`, duplicates included, each equal
/// to what `prove_from_rows` returns for that key. The keys are sorted by nibble path, shared
/// prefixes are walked and decoded once, rows are read in ascending nibble-path traversal order
/// (matching [`crate::pathpack`] key order), and every read row is hash-checked once in one
/// [`crate::mpt::hash_proof_nodes`] batch. When the walk fails, the keys are proven serially in
/// request order so the error matches the first failing key of `prove_from_rows`.
pub fn prove_many_from_rows(
    root: B256,
    keys: &[B256],
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<SlotProof>, RowProofError> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    if root == EMPTY_ROOT_HASH {
        return Ok(vec![(Vec::new(), None); keys.len()]);
    }
    match walk_many(root, keys, row) {
        Ok(out) => Ok(out),
        Err(_) => keys
            .iter()
            .map(|k| prove_from_rows(root, *k, row))
            .collect(),
    }
}

fn walk_many(
    root: B256,
    keys: &[B256],
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<SlotProof>, RowProofError> {
    let mut targets: Vec<Target> = keys
        .iter()
        .enumerate()
        .map(|(idx, k)| {
            let mut nibs = [0u8; 64];
            for (i, b) in k.iter().enumerate() {
                nibs[2 * i] = b >> 4;
                nibs[2 * i + 1] = b & 0x0f;
            }
            Target { idx, nibs }
        })
        .collect();
    targets.sort_by_key(|t| t.nibs);
    let node = row(&[]).ok_or(RowProofError::Missing(0))?;
    let mut checks: Vec<(usize, Vec<u8>, B256)> = vec![(0, node.clone(), root)];
    let mut out: Vec<Option<SlotProof>> = vec![None; keys.len()];
    let mut walk = ManyWalk {
        row,
        checks: &mut checks,
    };
    walk.node(&node, 0, &mut Vec::new(), &targets, &mut out)?;
    let nodes: Vec<&[u8]> = checks.iter().map(|(_, n, _)| n.as_slice()).collect();
    for ((depth, _, want), got) in checks.iter().zip(crate::mpt::hash_proof_nodes(&nodes)) {
        if got != *want {
            return Err(RowProofError::Hash(*depth));
        }
    }
    out.into_iter()
        .map(|o| o.ok_or(RowProofError::Decode(0)))
        .collect()
}

struct ManyWalk<'a> {
    row: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
    checks: &'a mut Vec<(usize, Vec<u8>, B256)>,
}

impl ManyWalk<'_> {
    /// Ends every target of `group` with the proof built so far and `leaf`.
    fn finish(
        group: &[Target],
        proof: &[Bytes],
        leaf: Option<&[u8]>,
        out: &mut [Option<SlotProof>],
    ) {
        for t in group {
            out[t.idx] = Some((proof.to_vec(), leaf.map(<[u8]>::to_vec)));
        }
    }

    /// Resolves `child` at `path`, as in [`prove_from_rows`]; `None` for an empty child.
    /// External row references are recorded in `self.checks` for batched hashing after the walk.
    fn child(
        &mut self,
        child: &[u8],
        pos: usize,
        path: &[u8],
    ) -> Result<Option<Vec<u8>>, RowProofError> {
        match child.first() {
            Some(0x80) | None => Ok(None),
            Some(b) if *b >= 0xc0 => Ok(Some(child.to_vec())),
            _ => {
                let h = string(child)
                    .filter(|h| h.len() == 32)
                    .ok_or(RowProofError::Decode(pos))?;
                let n = (self.row)(path).ok_or(RowProofError::Missing(pos))?;
                self.checks.push((pos, n.clone(), B256::from_slice(h)));
                Ok(Some(n))
            }
        }
    }

    /// Walks `node` at nibble `pos` for `group`, whose keys all followed the path to it.
    /// `proof` holds the nodes above `node`.
    fn node(
        &mut self,
        node: &[u8],
        pos: usize,
        proof: &mut Vec<Bytes>,
        group: &[Target],
        out: &mut [Option<SlotProof>],
    ) -> Result<(), RowProofError> {
        // Same 128-node walk cap as `prove_from_rows`: stops a damaged cyclic empty-path
        // extension before hash checks run.
        if proof.len() >= 128 {
            return Err(RowProofError::Decode(pos));
        }
        proof.push(Bytes::copy_from_slice(node));
        let items = list_items(node).ok_or(RowProofError::Decode(pos))?;
        let result = match items.len() {
            17 => self.branch(&items, pos, proof, group, out),
            2 => self.short(&items, pos, proof, group, out),
            _ => Err(RowProofError::Decode(pos)),
        };
        proof.pop();
        result
    }

    fn branch(
        &mut self,
        items: &[&[u8]],
        pos: usize,
        proof: &mut Vec<Bytes>,
        group: &[Target],
        out: &mut [Option<SlotProof>],
    ) -> Result<(), RowProofError> {
        if pos >= 64 {
            Self::finish(group, proof, None, out);
            return Ok(());
        }
        // `group` is sorted, so the keys of each next nibble form one contiguous run in
        // ascending nibble order, matching `pathpack` key order.
        let mut start = 0;
        while start < group.len() {
            let n = group[start].nibs[pos];
            let mut end = start + 1;
            while end < group.len() && group[end].nibs[pos] == n {
                end += 1;
            }
            let run = &group[start..end];
            start = end;
            let Some(child) = items.get(usize::from(n)).copied() else {
                Self::finish(run, proof, None, out);
                continue;
            };
            match self.child(child, pos + 1, &run[0].nibs[..pos + 1])? {
                Some(next) => self.node(&next, pos + 1, proof, run, out)?,
                None => Self::finish(run, proof, None, out),
            }
        }
        Ok(())
    }

    fn short(
        &mut self,
        items: &[&[u8]],
        pos: usize,
        proof: &mut Vec<Bytes>,
        group: &[Target],
        out: &mut [Option<SlotProof>],
    ) -> Result<(), RowProofError> {
        let (path, leaf) = compact(string(items[0]).ok_or(RowProofError::Decode(pos))?)
            .ok_or(RowProofError::Decode(pos))?;
        let Some(end) = pos.checked_add(path.len()).filter(|&e| e <= 64) else {
            Self::finish(group, proof, None, out);
            return Ok(());
        };
        // `group` is sorted and shares `nibs[..pos]`, so matching targets are contiguous.
        let m_start = group.partition_point(|t| &t.nibs[pos..end] < path.as_slice());
        let m_end =
            m_start + group[m_start..].partition_point(|t| &t.nibs[pos..end] == path.as_slice());
        if m_start > 0 {
            Self::finish(&group[..m_start], proof, None, out);
        }
        if m_end < group.len() {
            Self::finish(&group[m_end..], proof, None, out);
        }
        let matched = &group[m_start..m_end];
        if matched.is_empty() {
            return Ok(());
        }
        if leaf {
            let value = string(items[1]).ok_or(RowProofError::Decode(pos))?;
            let full = (end == 64).then_some(value);
            Self::finish(matched, proof, full, out);
            return Ok(());
        }
        match self.child(items[1], end, &matched[0].nibs[..end])? {
            Some(next) => self.node(&next, end, proof, matched, out),
            None => {
                Self::finish(matched, proof, None, out);
                Ok(())
            }
        }
    }
}

/// [`crate::trie::neighbours`] over rows: the keys of the leaves nearest to `key` below and above
/// it that `skip` does not name, in the trie of `root` whose rows `row(nibbles)` answers. The walk
/// leaves out each subtree whose keys are all on the wrong side, so it reads the rows along
/// `key`'s path and one path down each side, plus the subtrees of skipped leaves.
pub fn neighbours_from_rows(
    root: B256,
    key: B256,
    skip: &dyn Fn(&B256) -> bool,
    row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<B256>, RowProofError> {
    if root == EMPTY_ROOT_HASH {
        return Ok(Vec::new());
    }
    let node = row(&[]).ok_or(RowProofError::Missing(0))?;
    if keccak256(&node) != root {
        return Err(RowProofError::Hash(0));
    }
    let nibs: Vec<u8> = key.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect();
    let mut out = Vec::new();
    for up in [false, true] {
        let w = Walk {
            key: &nibs,
            up,
            skip,
            row,
        };
        out.extend(w.nearest(&node, &mut Vec::new())?);
    }
    Ok(out)
}

struct Walk<'a> {
    key: &'a [u8],
    up: bool,
    skip: &'a dyn Fn(&B256) -> bool,
    row: &'a dyn Fn(&[u8]) -> Option<Vec<u8>>,
}

impl Walk<'_> {
    /// Every key under `path` is on the side away from the one searched (or equal to `key`).
    fn wrong_side(&self, path: &[u8]) -> bool {
        let Some(pre) = self.key.get(..path.len()) else {
            return true;
        };
        match path.cmp(pre) {
            std::cmp::Ordering::Less => self.up,
            std::cmp::Ordering::Greater => !self.up,
            std::cmp::Ordering::Equal => path.len() == self.key.len(),
        }
    }

    /// The body of the child reference `child` at `path`; `None` for an empty child.
    fn child(&self, child: &[u8], path: &[u8]) -> Result<Option<Vec<u8>>, RowProofError> {
        match child.first() {
            Some(0x80) | None => Ok(None),
            Some(b) if *b >= 0xc0 => Ok(Some(child.to_vec())),
            _ => {
                let d = path.len();
                let h = string(child)
                    .filter(|h| h.len() == 32)
                    .ok_or(RowProofError::Decode(d))?;
                let n = (self.row)(path).ok_or(RowProofError::Missing(d))?;
                if keccak256(&n).as_slice() != h {
                    return Err(RowProofError::Hash(d));
                }
                Ok(Some(n))
            }
        }
    }

    /// The first leaf under `node` at `path`, in the search direction, beyond `key` and not skipped.
    fn nearest(&self, node: &[u8], path: &mut Vec<u8>) -> Result<Option<B256>, RowProofError> {
        let d = path.len();
        let items = list_items(node).ok_or(RowProofError::Decode(d))?;
        match items.len() {
            17 => {
                for i in 0..16u8 {
                    let n = if self.up { i } else { 15 - i };
                    path.push(n);
                    let found = if self.wrong_side(path) {
                        None
                    } else if let Some(c) = self.child(items[usize::from(n)], path)? {
                        self.nearest(&c, path)?
                    } else {
                        None
                    };
                    path.pop();
                    if found.is_some() {
                        return Ok(found);
                    }
                }
                Ok(None)
            }
            2 => {
                let (p, leaf) = compact(string(items[0]).ok_or(RowProofError::Decode(d))?)
                    .ok_or(RowProofError::Decode(d))?;
                path.extend_from_slice(&p);
                let found = if path.len() > 64 || (leaf && path.len() != 64) {
                    Err(RowProofError::Decode(d))
                } else if self.wrong_side(path) {
                    Ok(None)
                } else if leaf {
                    let k = B256::from_slice(
                        &path
                            .chunks(2)
                            .map(|c| c[0] << 4 | c[1])
                            .collect::<Vec<u8>>(),
                    );
                    Ok((!(self.skip)(&k)).then_some(k))
                } else {
                    match self.child(items[1], path)? {
                        Some(c) => self.nearest(&c, path),
                        None => Ok(None),
                    }
                };
                path.truncate(d);
                found
            }
            _ => Err(RowProofError::Decode(d)),
        }
    }
}

/// The raw items (each with its own RLP header) of the list `rlp`.
fn list_items(rlp: &[u8]) -> Option<Vec<&[u8]>> {
    let mut b = rlp;
    let h = Header::decode(&mut b).ok()?;
    if !h.list || h.payload_length != b.len() {
        return None;
    }
    let mut out = Vec::with_capacity(17);
    while !b.is_empty() {
        let mut probe = b;
        let ih = Header::decode(&mut probe).ok()?;
        let len = (b.len() - probe.len()).checked_add(ih.payload_length)?;
        let (item, rest) = b.split_at_checked(len)?;
        out.push(item);
        b = rest;
    }
    Some(out)
}

/// The payload of the RLP string `item`.
fn string(item: &[u8]) -> Option<&[u8]> {
    let mut b = item;
    let h = Header::decode(&mut b).ok()?;
    (!h.list && h.payload_length == b.len()).then_some(b)
}

/// Hex-prefix (compact) path: its nibbles and whether it is a leaf.
fn compact(path: &[u8]) -> Option<(Vec<u8>, bool)> {
    let (&first, rest) = path.split_first()?;
    let flag = first >> 4;
    let leaf = flag & 2 != 0;
    let mut out = Vec::with_capacity(rest.len() * 2 + 1);
    if flag & 1 != 0 {
        out.push(first & 0x0f);
    }
    out.extend(rest.iter().flat_map(|b| [b >> 4, b & 0x0f]));
    Some((out, leaf))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_trie::{proof::ProofRetainer, HashBuilder, Nibbles};
    use std::collections::{BTreeMap, HashMap};

    /// Rows as `--state.disk` keeps them: every node of 32 bytes or more by position, and the
    /// root. Built from a retainer of every key, which keeps every node of the trie.
    fn rows_of(leaves: &BTreeMap<B256, Vec<u8>>) -> (B256, HashMap<Vec<u8>, Vec<u8>>) {
        let keys: Vec<Nibbles> = leaves.keys().map(Nibbles::unpack).collect();
        let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::new(keys));
        for (k, v) in leaves {
            hb.add_leaf(Nibbles::unpack(k), v);
        }
        let root = hb.root();
        let rows = hb
            .take_proof_nodes()
            .into_inner()
            .into_iter()
            .filter(|(p, n)| n.len() >= 32 || p.is_empty())
            .map(|(p, n)| (p.to_vec(), n.to_vec()))
            .collect();
        (root, rows)
    }

    #[test]
    fn row_proofs_equal_the_table_proofs_for_present_and_absent_keys() {
        let mut leaves = BTreeMap::new();
        for i in 0u64..300 {
            // short values give nodes below 32 bytes inside their parents
            let v = if i % 3 == 0 { vec![1u8] } else { vec![7u8; 40] };
            leaves.insert(keccak256(i.to_be_bytes()), alloy_rlp::encode(v.as_slice()));
        }
        let (root, rows) = rows_of(&leaves);
        let row = |p: &[u8]| rows.get(p).cloned();
        for i in 0u64..320 {
            let k = keccak256(i.to_be_bytes());
            let (want_root, want) = crate::trie::prove_hashed(&leaves, k);
            assert_eq!(want_root, root);
            let (got, value) = prove_from_rows(root, k, &row).unwrap();
            assert_eq!(got, want, "key {i}");
            assert_eq!(value.as_ref(), leaves.get(&k), "key {i}");
        }
    }

    #[test]
    fn a_missing_or_wrong_row_is_an_error_and_the_empty_trie_proves_nothing() {
        let leaves: BTreeMap<B256, Vec<u8>> = (0u64..50)
            .map(|i| (keccak256(i.to_be_bytes()), vec![0x82, 1, 2]))
            .collect();
        let (root, mut rows) = rows_of(&leaves);
        let k = keccak256(7u64.to_be_bytes());
        let deep = rows
            .keys()
            .filter(|p| !p.is_empty())
            .max_by_key(|p| p.len())
            .cloned();
        assert_eq!(
            prove_from_rows(B256::repeat_byte(1), k, &|p| rows.get(p).cloned()),
            Err(RowProofError::Hash(0))
        );
        if let Some(d) = deep {
            rows.remove(&d);
            let all: Vec<_> = (0u64..50)
                .map(|i| {
                    prove_from_rows(root, keccak256(i.to_be_bytes()), &|p| rows.get(p).cloned())
                })
                .collect();
            assert!(all
                .iter()
                .any(|r| matches!(r, Err(RowProofError::Missing(_)))));
        }
        assert_eq!(
            prove_from_rows(EMPTY_ROOT_HASH, k, &|_| None),
            Ok((Vec::new(), None))
        );
    }

    /// The walk over rows finds the keys [`crate::trie::neighbours`] finds over the sorted leaves,
    /// with skipped keys passed over (a run of 40 adjacent keys skipped as one deletion).
    #[test]
    fn neighbours_from_rows_match_the_sorted_leaves() {
        let leaves: BTreeMap<B256, Vec<u8>> = (0u64..300)
            .map(|i| {
                let v = if i % 3 == 0 { vec![1u8] } else { vec![7u8; 40] };
                (keccak256(i.to_be_bytes()), alloy_rlp::encode(v.as_slice()))
            })
            .collect();
        let (root, rows) = rows_of(&leaves);
        let row = |p: &[u8]| rows.get(p).cloned();
        let keys: Vec<B256> = leaves.keys().copied().collect();
        let mut sets: Vec<std::collections::BTreeSet<B256>> = (0u64..320)
            .map(|i| [keccak256(i.to_be_bytes())].into())
            .collect();
        sets.push(keys[100..140].iter().copied().collect());
        sets.push(keys[..5].iter().chain(&keys[295..]).copied().collect());
        for gone in sets {
            let want = crate::trie::neighbours(&leaves, &gone);
            let mut got = std::collections::BTreeSet::new();
            for k in &gone {
                got.extend(neighbours_from_rows(root, *k, &|x| gone.contains(x), &row).unwrap());
            }
            assert_eq!(got.into_iter().collect::<Vec<_>>(), want);
        }
    }

    proptest::proptest! {
        /// For a generated trie and a generated set of written keys (deleted leaves and
        /// keys the trie does not hold), the walk over rows finds the nearest kept leaf below and
        /// above each written key, as [`crate::trie::neighbours`] does over the sorted leaves.
        #[test]
        fn generated_neighbours_from_rows_match_the_sorted_leaves(
            seed in proptest::prelude::any::<u64>(),
            long in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..120),
            gone_ix in proptest::collection::vec(proptest::prelude::any::<proptest::sample::Index>(), 1..12),
            absent in proptest::collection::vec(proptest::prelude::any::<u64>(), 0..4),
        ) {
            let key = |i: u64| keccak256([seed.to_be_bytes(), i.to_be_bytes()].concat());
            let leaves: BTreeMap<B256, Vec<u8>> = long
                .iter()
                .zip(0u64..)
                .map(|(l, i)| {
                    let v = if *l { vec![7u8; 40] } else { vec![1u8] };
                    (key(i), alloy_rlp::encode(v.as_slice()))
                })
                .collect();
            let (root, rows) = rows_of(&leaves);
            let row = |p: &[u8]| rows.get(p).cloned();
            let keys: Vec<B256> = leaves.keys().copied().collect();
            let gone: std::collections::BTreeSet<B256> = gone_ix
                .iter()
                .map(|ix| keys[ix.index(keys.len())])
                .chain(absent.iter().map(|a| keccak256(a.to_be_bytes())))
                .collect();
            let want = crate::trie::neighbours(&leaves, &gone);
            let mut got = std::collections::BTreeSet::new();
            for k in &gone {
                got.extend(neighbours_from_rows(root, *k, &|x| gone.contains(x), &row).unwrap());
            }
            proptest::prop_assert_eq!(got.into_iter().collect::<Vec<_>>(), want);
        }

        /// For a generated trie and an unsorted list of present, absent and duplicate keys,
        /// [`prove_many_from_rows`] returns the exact byte-for-byte output of serial
        /// [`prove_from_rows`].
        #[test]
        fn generated_batched_proofs_equal_serial_proofs(
            seed in proptest::prelude::any::<u64>(),
            long in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..150),
            pick in proptest::collection::vec(proptest::prelude::any::<proptest::sample::Index>(), 0..64),
            absent in proptest::collection::vec(proptest::prelude::any::<u64>(), 0..16),
        ) {
            let key = |i: u64| keccak256([seed.to_be_bytes(), i.to_be_bytes()].concat());
            let leaves: BTreeMap<B256, Vec<u8>> = long
                .iter()
                .zip(0u64..)
                .map(|(l, i)| {
                    let v = if *l { vec![7u8; 40] } else { vec![1u8] };
                    (key(i), alloy_rlp::encode(v.as_slice()))
                })
                .collect();
            let (root, rows) = rows_of(&leaves);
            let row = |p: &[u8]| rows.get(p).cloned();
            let present: Vec<B256> = leaves.keys().copied().collect();
            let mut keys: Vec<B256> = pick
                .iter()
                .map(|ix| present[ix.index(present.len())])
                .collect();
            for a in absent {
                keys.push(keccak256([0xffu8; 8].into_iter().chain(a.to_be_bytes()).collect::<Vec<_>>()));
            }
            let want = serial(root, &keys, &row).unwrap();
            let got = prove_many_from_rows(root, &keys, &row).unwrap();
            proptest::prop_assert_eq!(got, want);
        }
    }

    #[allow(clippy::type_complexity)]
    fn serial(
        root: B256,
        keys: &[B256],
        row: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<(Vec<Bytes>, Option<Vec<u8>>)>, RowProofError> {
        keys.iter()
            .map(|k| prove_from_rows(root, *k, row))
            .collect()
    }

    fn storage_leaves(n: u64, seed: u64) -> BTreeMap<B256, Vec<u8>> {
        (0..n)
            .map(|i| {
                let v = if i % 3 == 0 { vec![1u8] } else { vec![7u8; 40] };
                (
                    keccak256([seed.to_be_bytes(), i.to_be_bytes()].concat()),
                    alloy_rlp::encode(v.as_slice()),
                )
            })
            .collect()
    }

    #[test]
    fn batched_proofs_equal_serial_proofs_for_present_absent_duplicate_and_unsorted_keys() {
        for (n, seed) in [(1u64, 1u64), (2, 2), (40, 3), (300, 4), (2000, 5)] {
            let leaves = storage_leaves(n, seed);
            let (root, rows) = rows_of(&leaves);
            let row = |p: &[u8]| rows.get(p).cloned();
            let present: Vec<B256> = leaves.keys().copied().collect();
            let mut keys: Vec<B256> = Vec::new();
            for (j, k) in present.iter().enumerate().rev() {
                keys.push(*k);
                if j % 4 == 0 {
                    keys.push(keccak256([9u8, u8::try_from(j % 251).unwrap()].as_slice()));
                }
                if j % 5 == 0 {
                    keys.push(*k);
                }
            }
            keys.push(present[0]);
            keys.push(B256::ZERO);
            keys.push(B256::repeat_byte(0xff));
            let want = serial(root, &keys, &row).unwrap();
            let got = prove_many_from_rows(root, &keys, &row).unwrap();
            assert_eq!(got, want, "{n} leaves");
            assert_eq!(got.len(), keys.len());
            for (k, (_, leaf)) in keys.iter().zip(&got) {
                assert_eq!(leaf.as_ref(), leaves.get(k));
            }
            assert_eq!(
                prove_many_from_rows(EMPTY_ROOT_HASH, &keys, &row).unwrap(),
                serial(EMPTY_ROOT_HASH, &keys, &row).unwrap()
            );
            assert!(prove_many_from_rows(root, &[], &row).unwrap().is_empty());
        }
    }

    #[test]
    fn batched_proofs_read_each_shared_row_once_in_key_order() {
        use std::cell::RefCell;

        let leaves = storage_leaves(4000, 7);
        let (root, rows) = rows_of(&leaves);
        let present: Vec<B256> = leaves.keys().copied().collect();
        // 256 requested slots (MAX_MULTI_PROOF_SLOTS): present, absent, and duplicates.
        let mut keys: Vec<B256> = Vec::with_capacity(256);
        for i in 0..200 {
            keys.push(present[(i * 19) % present.len()]);
        }
        for i in 0..32u64 {
            keys.push(keccak256(
                [0xeeu8; 8]
                    .into_iter()
                    .chain(i.to_be_bytes())
                    .collect::<Vec<_>>(),
            ));
        }
        for i in 0..24 {
            keys.push(keys[i * 3]);
        }
        assert_eq!(keys.len(), 256);

        let serial_reads = RefCell::new(0usize);
        let want = serial(root, &keys, &|p| {
            *serial_reads.borrow_mut() += 1;
            rows.get(p).cloned()
        })
        .unwrap();

        let counts: RefCell<BTreeMap<Vec<u8>, usize>> = RefCell::new(BTreeMap::new());
        let order: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
        let got = prove_many_from_rows(root, &keys, &|p| {
            *counts.borrow_mut().entry(p.to_vec()).or_default() += 1;
            order.borrow_mut().push(crate::pathpack::pack_path(p));
            rows.get(p).cloned()
        })
        .unwrap();

        assert_eq!(got, want);
        let counts = counts.into_inner();
        let batched_reads: usize = counts.values().sum();
        let serial_reads = serial_reads.into_inner();
        // Root and every shared upper node are read once per request, never once per slot.
        assert_eq!(counts.get(&Vec::<u8>::new()).copied(), Some(1));
        assert!(
            counts.values().all(|&c| c == 1),
            "every row must be read at most once: max={}",
            counts.values().copied().max().unwrap_or(0)
        );
        assert!(
            batched_reads * 2 < serial_reads,
            "expected batched reads ({batched_reads}) < half of serial reads ({serial_reads})"
        );
        // Every row read is in strictly ascending `pathpack` B-tree key order.
        let order = order.into_inner();
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "batched row reads must follow strictly ascending pathpack key order"
        );
    }

    #[test]
    fn batched_proofs_match_serial_errors_on_damaged_rows() {
        let leaves = storage_leaves(200, 11);
        let (root, rows) = rows_of(&leaves);
        let present: Vec<B256> = leaves.keys().copied().collect();
        let keys = vec![present[150], present[10], present[90], present[0]];

        // Wrong root hash.
        let bad_root = B256::repeat_byte(0x42);
        assert_eq!(
            prove_many_from_rows(bad_root, &keys, &|p| rows.get(p).cloned()),
            serial(bad_root, &keys, &|p| rows.get(p).cloned())
        );

        // Missing root.
        assert_eq!(
            prove_many_from_rows(root, &keys, &|_| None),
            serial(root, &keys, &|_| None)
        );

        // Missing and damaged internal nodes.
        let non_root: Vec<Vec<u8>> = rows
            .keys()
            .filter(|p| !p.is_empty())
            .take(12)
            .cloned()
            .collect();
        for victim in &non_root {
            let mut missing = rows.clone();
            missing.remove(victim);
            assert_eq!(
                prove_many_from_rows(root, &keys, &|p| missing.get(p).cloned()),
                serial(root, &keys, &|p| missing.get(p).cloned()),
                "missing node {victim:?}"
            );

            let mut flipped = rows.clone();
            if let Some(v) = flipped.get_mut(victim) {
                v[0] ^= 0xff;
            }
            assert_eq!(
                prove_many_from_rows(root, &keys, &|p| flipped.get(p).cloned()),
                serial(root, &keys, &|p| flipped.get(p).cloned()),
                "damaged hash at {victim:?}"
            );
        }

        // Damaged cyclic empty-path extension: must terminate and match serial Hash(0).
        let mut ext = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: 2 + 33,
        }
        .encode(&mut ext);
        alloy_rlp::Encodable::encode(&[0x00u8].as_slice(), &mut ext);
        alloy_rlp::Encodable::encode(&[0x11u8; 32].as_slice(), &mut ext);
        let cycle_root = B256::repeat_byte(0x22);
        assert_eq!(
            prove_many_from_rows(cycle_root, &keys, &|_| Some(ext.clone())),
            Err(RowProofError::Hash(0))
        );
    }

    #[test]
    fn prepare_account_proof_decodes_present_absent_and_damaged_accounts() {
        let storage_root = keccak256(b"storage-root");
        let acc = crate::Account {
            nonce: 7,
            balance: alloy_primitives::U256::from(12345u64).into(),
            storage_root,
            code_hash: keccak256(b"code"),
        };
        let mut leaves = BTreeMap::new();
        let present = keccak256(b"present");
        let bad = keccak256(b"bad-account");
        leaves.insert(present, alloy_rlp::encode(&acc));
        leaves.insert(bad, vec![0x01, 0x02, 0x03]);
        let (root, rows) = rows_of(&leaves);
        let row = |p: &[u8]| rows.get(p).cloned();

        let p = prepare_account_proof(root, present, &row).unwrap();
        let (want_proof, want_leaf) = prove_from_rows(root, present, &row).unwrap();
        assert_eq!(p.proof, want_proof);
        assert_eq!(p.leaf, want_leaf);
        assert_eq!(p.account, Some(acc));
        assert_eq!(p.storage_root, storage_root);

        let absent = keccak256(b"absent");
        let a = prepare_account_proof(root, absent, &row).unwrap();
        let (want_proof, want_leaf) = prove_from_rows(root, absent, &row).unwrap();
        assert_eq!(a.proof, want_proof);
        assert_eq!(a.leaf, want_leaf);
        assert_eq!(a.account, None);
        assert_eq!(a.storage_root, EMPTY_ROOT_HASH);

        assert_eq!(
            prepare_account_proof(root, bad, &row),
            Err(RowProofError::Decode(64))
        );
    }
}
