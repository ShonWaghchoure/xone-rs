//! Hash rules of a TrieDB state subtree, as stored in its nodes, and a verifier that recomputes them.
//!
//! The database keeps, in each parent, the 32-byte reference of every child, and on a node that is both a leaf
//! and a trie root (an account with storage) or a table node, a cached 32-byte `data`. Rules verified against a
//! database built from a real snapshot shard (tests/state_hashes.rs):
//! - child reference = keccak of the classic Ethereum node encoding (inline when shorter than 32 bytes);
//! - a node with one child and no value collapses into an extension: the path grows by the branch nibble and the
//!   child's path;
//! - storage page leaf: `[hex_prefix(path, leaf), rlp_string(0xa0 || page_commit)]` (the value is the RLP string
//!   of the commit and is wrapped again);
//! - account leaf: `[hex_prefix(path, leaf), rlp_string(rlp([nonce, balance, storage_root, code_hash]))]` where
//!   the storage root is the node's cached `data` (the empty root when it has no children);
//! - a trie root (storage root of an account, state root under a table node) is always the keccak of its node.
//!
//! Which table a node belongs to is known from the position: the state table's children are account leaves,
//! and an account's children are storage page leaves.

use crate::node::{scan_at, Node};
use crate::page::{decode_page, page_commit};
use alloy_primitives::{keccak256, Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable, Header};
use alloy_trie::{TrieAccount, EMPTY_ROOT_HASH, KECCAK_EMPTY};
use std::collections::HashMap;

/// Records of one chunk by byte offset (a child's `fnext.offset()`).
pub struct ChunkStore(HashMap<u64, Node>);

impl ChunkStore {
    pub fn from_chunk(buf: &[u8]) -> Self {
        Self(
            scan_at(buf)
                .into_iter()
                .filter_map(|(p, n)| Some((u64::try_from(p).ok()?, n)))
                .collect(),
        )
    }
    pub fn get(&self, offset: u64) -> Option<&Node> {
        self.0.get(&offset)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Children are account leaves.
    State,
    /// Children are storage page leaves.
    Storage,
}

#[derive(Debug, Default)]
pub struct Report {
    pub account_leaves: u64,
    pub page_leaves: u64,
    pub branches: u64,
    pub storage_roots: u64,
    pub unreadable: u64,
    pub mismatches: Vec<String>,
}

fn rlp_str(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    b.encode(&mut o);
    o
}

fn rlp_list(payload: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut o);
    o.extend_from_slice(payload);
    o
}

fn hex_prefix(nibs: &[u8], leaf: bool) -> Vec<u8> {
    let f = if leaf { 2 } else { 0 };
    let mut v = if nibs.len() % 2 == 1 {
        vec![f + 1]
    } else {
        vec![f, 0]
    };
    v.extend_from_slice(nibs);
    v.chunks(2).map(|c| c[0] << 4 | c[1]).collect()
}

fn nibbles(n: &Node) -> Vec<u8> {
    let all: Vec<u8> = n.path.iter().flat_map(|b| [b >> 4, b & 15]).collect();
    all.get(usize::from(n.path_nibble_start)..usize::from(n.path_nibble_end))
        .map(<[u8]>::to_vec)
        .unwrap_or_else(Vec::new)
}

/// The child reference as it sits in a parent: a 32-byte hash, or the whole encoding when shorter than 32 bytes.
fn reference(enc: Vec<u8>) -> Vec<u8> {
    if enc.len() < 32 {
        enc
    } else {
        keccak256(&enc).to_vec()
    }
}

/// Reference as written into a branch (a hash is an RLP string, an inline node is already RLP).
fn in_branch(r: &[u8], inline: bool) -> Vec<u8> {
    if inline {
        r.to_vec()
    } else {
        rlp_str(r)
    }
}

pub(crate) fn account_rlp(value: &[u8], storage_root: B256) -> Option<Vec<u8>> {
    let mut b = value;
    let h = Header::decode(&mut b).ok()?;
    if !h.list {
        return None;
    }
    let _address = Bytes::decode(&mut b).ok()?;
    let _incarnation = Bytes::decode(&mut b).ok()?;
    let nonce = u64::decode(&mut b).ok()?;
    let balance = U256::decode(&mut b).ok()?;
    let code_hash = if b.is_empty() {
        KECCAK_EMPTY
    } else {
        B256::decode(&mut b).ok()?
    };
    let mut o = Vec::new();
    TrieAccount {
        nonce,
        balance,
        storage_root,
        code_hash,
    }
    .encode(&mut o);
    Some(o)
}

pub(crate) fn page_value(value: &[u8]) -> Option<Vec<u8>> {
    let mut b = value;
    let h = Header::decode(&mut b).ok()?;
    if !h.list {
        return None;
    }
    let _key = Bytes::decode(&mut b).ok()?;
    let page = Bytes::decode(&mut b).ok()?;
    let (bitmap, vals) = decode_page(&page)?;
    let commit = page_commit(bitmap, &vals)?;
    let mut s = vec![0xa0u8];
    s.extend_from_slice(commit.as_slice());
    Some(s)
}

pub struct Verifier<'a> {
    store: &'a ChunkStore,
    pub report: Report,
}

impl<'a> Verifier<'a> {
    pub fn new(store: &'a ChunkStore) -> Self {
        Self {
            store,
            report: Report::default(),
        }
    }

    fn bad(&mut self, what: String) {
        if self.report.mismatches.len() < 20 {
            self.report.mismatches.push(what);
        }
    }

    /// Encoding of node `n` as a trie node, with `pre` nibbles inherited from collapsed single-child parents.
    fn encode(&mut self, n: &Node, pre: &[u8], level: Level) -> Option<Vec<u8>> {
        let mut nibs = pre.to_vec();
        nibs.extend(nibbles(n));
        if n.children.is_empty() {
            let val = match level {
                Level::State => {
                    self.report.account_leaves += 1;
                    match account_rlp(&n.value, EMPTY_ROOT_HASH) {
                        Some(v) => v,
                        None => {
                            self.bad(format!(
                                "account value does not parse: {}",
                                alloy_primitives::hex::encode(&n.value)
                            ));
                            return None;
                        }
                    }
                }
                Level::Storage => {
                    self.report.page_leaves += 1;
                    match page_value(&n.value) {
                        Some(v) => v,
                        None => {
                            self.bad(format!(
                                "page leaf does not parse: {}",
                                alloy_primitives::hex::encode(&n.value)
                            ));
                            return None;
                        }
                    }
                }
            };
            return Some(rlp_list(
                &[rlp_str(&hex_prefix(&nibs, true)), rlp_str(&val)].concat(),
            ));
        }
        if level == Level::State && n.has_value {
            // Account with storage: its children form the storage trie.
            let root = self.trie_root(n, Level::Storage)?;
            self.report.storage_roots += 1;
            if n.data.as_slice() != root.as_slice() {
                self.bad(format!(
                    "account storage root: cached {} computed {root}",
                    alloy_primitives::hex::encode(&n.data)
                ));
            }
            let val = account_rlp(&n.value, root)?;
            return Some(rlp_list(
                &[rlp_str(&hex_prefix(&nibs, true)), rlp_str(&val)].concat(),
            ));
        }
        let child_level = level;
        if n.children.len() == 1 {
            let idx = u8::try_from(n.mask.trailing_zeros()).ok()?;
            let child = self.store.get(n.children[0].fnext.offset())?;
            let mut pre2 = nibs;
            pre2.push(idx);
            return self.encode(child, &pre2, child_level);
        }
        self.report.branches += 1;
        let branch = self.branch(n, child_level)?;
        if nibs.is_empty() {
            return Some(branch);
        }
        let r = reference(branch);
        let inline = r.len() != 32;
        Some(rlp_list(
            &[rlp_str(&hex_prefix(&nibs, false)), in_branch(&r, inline)].concat(),
        ))
    }

    /// RLP of the 17-item branch over the children of `n`, checking each stored child reference.
    fn branch(&mut self, n: &Node, level: Level) -> Option<Vec<u8>> {
        let mut items = Vec::new();
        let mut ci = 0usize;
        for nib in 0..16u8 {
            if n.mask >> nib & 1 == 0 {
                items.push(0x80);
                continue;
            }
            let child = self.store.get(n.children[ci].fnext.offset());
            let Some(child) = child else {
                self.report.unreadable += 1;
                return None;
            };
            let enc = self.encode(child, &[], level)?;
            let r = reference(enc);
            let stored = n.child_data_of(ci)?;
            if stored != r.as_slice() {
                self.bad(format!(
                    "child {ci} (nibble {nib}) at {}: stored {} computed {}",
                    n.children[ci].fnext.offset(),
                    alloy_primitives::hex::encode(stored),
                    alloy_primitives::hex::encode(&r)
                ));
            }
            items.extend(in_branch(&r, r.len() != 32));
            ci += 1;
        }
        items.push(0x80);
        Some(rlp_list(&items))
    }

    /// Root of the trie whose top-level children are those of `n` (the node's own path is not part of it).
    pub fn trie_root(&mut self, n: &Node, level: Level) -> Option<B256> {
        let enc = if n.children.len() == 1 {
            let idx = u8::try_from(n.mask.trailing_zeros()).ok()?;
            let child = self.store.get(n.children[0].fnext.offset())?;
            self.encode(child, &[idx], level)?
        } else {
            self.branch(n, level)?
        };
        Some(keccak256(&enc))
    }

    /// Verify a state table node (the node whose child nibble 0 starts the account trie): recompute the state
    /// root from the leaves and compare every stored reference and cached root on the way.
    pub fn state_root(&mut self, table: &Node) -> Option<B256> {
        let root = self.trie_root(table, Level::State)?;
        if table.data.as_slice() != root.as_slice() {
            self.bad(format!(
                "state root: cached {} computed {root}",
                alloy_primitives::hex::encode(&table.data)
            ));
        }
        Some(root)
    }
}
