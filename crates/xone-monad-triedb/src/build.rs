//! Bottom-up writer of one chunk of TrieDB nodes from sorted state, byte-exact against the chunk the execution
//! side's loader writes from the same snapshot shard (tests/build_shard0.rs).
//!
//! Layout rules, all read off a real database chunk: records are written post-order, siblings in ascending
//! nibble order, back to back from offset 0 of the chunk; the top is `root(value 8 zero bytes, one child:
//! nibble 1) -> finalized node (children: 0 state table, 1 code table) -> tables`. All nodes carry `has_value`
//! (the tables and the finalized node with an empty value). A node's path is stored as the nibbles after its
//! parent's branch nibble, preceded by that branch nibble as padding when the start depth is odd
//! (`path_nibble_index_start` = 1); an empty path is stored as nothing. `path_nibble_index_end` = padding + path
//! length. Child words: 28-bit offset, 20-bit chunk id, 15-bit spare (the 512-byte sectors the child spans, as
//! count and shift), format bit. Min offset fast is the invalid value; min offset slow is the least `offset >> 16`
//! over the child's subtree; min version is the block number. Hashes follow `trie`.
//!
//! Open points (not guessed): the virtual-offset count bits of `min_offset_slow` on a chunk with a non-zero
//! insertion count (0 in the reference), and the meaning of the 8-byte root value (zero in the reference).

use crate::node::{Child, ChunkOffset, Node};
use alloy_primitives::{keccak256, B256};
use alloy_rlp::{Encodable, Header};
use std::collections::{HashMap, VecDeque};

/// Bytes of one sequential chunk.
pub const CHUNK: u64 = 1 << 28;

/// One leaf to store: its nibble key, the stored value, and an optional storage subtrie under it.
pub struct Item {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    /// Account leaves: the storage page leaves (key = nibbles of keccak(page key)) and the hash input.
    pub storage: Vec<Item>,
    /// `Some(rlp of the account with a zero storage root)` marks a state account; its storage root is patched in.
    pub account: Option<Box<dyn Fn(B256) -> Vec<u8>>>,
}

/// What a parent needs from a finished child.
#[derive(Clone)]
pub struct Built {
    pub chunk: u32,
    /// Oldest version among the nodes of the subtree.
    pub min_version: i64,
    pub offset: u64,
    pub len: usize,
    pub min_slow: u32,
    /// Hash reference (empty when the table does not carry hashes).
    pub reference: Vec<u8>,
    body: Body,
}

enum Group<'a> {
    Kept(Built),
    New(Vec<u8>, Pending<'a>),
}

struct Pending<'a> {
    item: Option<&'a Item>,
    path: Vec<u8>,
    ps: bool,
    pe: u8,
    pbytes: Vec<u8>,
    kids: Vec<(u8, Built)>,
}

#[derive(Clone)]
enum Body {
    Leaf { path: Vec<u8>, val: Vec<u8> },
    Branch { path: Vec<u8>, branch: Vec<u8> },
}

/// Records appended to one sequential chunk.
pub struct Segment {
    pub chunk_id: u32,
    /// Position in the chunk of the first byte.
    pub from: u64,
    pub bytes: Vec<u8>,
}

/// Where a version's records go: the database's write position and the free chunks it may move on to.
#[derive(Debug, Clone, Default)]
pub struct Position {
    pub chunk_id: u32,
    /// The chunk's insertion count in its list (part of the virtual offset).
    pub insertion_count: u32,
    pub offset: u64,
    /// Free chunks in the order they are taken, each with the insertion count it gets.
    pub free: Vec<(u32, u32)>,
}

/// Subtrees already on disk, keyed by table, account (for storage) and key prefix. A version built with the
/// cache of the one before writes only the nodes on the paths that changed, once those are [`Cache::forget`]ten.
#[derive(Default)]
pub struct Cache(HashMap<Vec<u8>, Built>);

/// Table part of a cache key.
const STATE_SCOPE: u8 = 0;
const CODE_SCOPE: u8 = 1;
const STORAGE_SCOPE: u8 = 2;

impl Cache {
    fn forget_path(&mut self, mut scope: Vec<u8>, key: B256) {
        for n in nibbles(key) {
            scope.push(n);
            self.0.remove(&scope);
        }
    }
    /// The account (or its storage) changed.
    pub fn forget_account(&mut self, account: B256) {
        self.forget_path(vec![STATE_SCOPE], account);
    }
    /// One storage page of the account changed.
    pub fn forget_page(&mut self, account: B256, page: B256) {
        self.forget_account(account);
        self.forget_path([vec![STORAGE_SCOPE], nibbles(account)].concat(), page);
    }
    pub fn forget_code(&mut self, hash: B256) {
        self.forget_path(vec![CODE_SCOPE], hash);
    }
}

pub struct Builder {
    /// Records of the current chunk, from `from` on.
    pub out: Vec<u8>,
    pub chunk_id: u32,
    pub version: i64,
    from: u64,
    insertion_count: u32,
    free: VecDeque<(u32, u32)>,
    done: Vec<Segment>,
    /// A record did not fit and no free chunk was left.
    full: bool,
    pub cache: Cache,
    last: (u64, usize),
    /// State and code table nodes written by [`Builder::finish`], kept for [`Builder::header`].
    tables: Option<(Built, Built)>,
}

impl Item {
    /// Account leaf: `value` is the stored account record, `storage` its page leaves sorted by key.
    pub fn account(key: B256, value: Vec<u8>, storage: Vec<Item>) -> Option<Self> {
        crate::trie::account_rlp(&value, B256::ZERO)?;
        let v = value.clone();
        Some(Self {
            key: nibbles(key),
            value,
            storage,
            account: Some(Box::new(move |root| {
                crate::trie::account_rlp(&v, root)
                    .into_iter()
                    .flatten()
                    .collect()
            })),
        })
    }

    /// Storage page leaf: `value` is the stored `[page key, entries]` record.
    pub fn page(key: B256, value: Vec<u8>) -> Option<Self> {
        let hashed = crate::trie::page_value(&value)?;
        Some(Self {
            key: nibbles(key),
            value,
            storage: Vec::new(),
            account: Some(Box::new(move |_| hashed.clone())),
        })
    }

    pub fn code(key: B256, code: Vec<u8>) -> Self {
        Self {
            key: nibbles(key),
            value: code,
            storage: Vec::new(),
            account: None,
        }
    }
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

fn reference(enc: Vec<u8>) -> Vec<u8> {
    if enc.len() < 32 {
        enc
    } else {
        keccak256(&enc).to_vec()
    }
}

fn in_branch(r: &[u8]) -> Vec<u8> {
    if r.len() == 32 {
        rlp_str(r)
    } else {
        r.to_vec()
    }
}

fn node_enc(body: &Body, pre: &[u8]) -> Vec<u8> {
    match body {
        Body::Leaf { path, val } => {
            let p = [pre, path].concat();
            rlp_list(&[rlp_str(&hex_prefix(&p, true)), rlp_str(val)].concat())
        }
        Body::Branch { path, branch } => {
            let p = [pre, path].concat();
            if p.is_empty() {
                branch.clone()
            } else {
                rlp_list(
                    &[
                        rlp_str(&hex_prefix(&p, false)),
                        in_branch(&reference(branch.clone())),
                    ]
                    .concat(),
                )
            }
        }
    }
}

/// Spare word for a child spanning `pages` sectors (node_disk_pages_spare_15).
fn spare(pages: u64) -> u64 {
    let exp = pages >> 10;
    let mut shift = u64::from(64 - exp.leading_zeros());
    let mut count = (pages >> shift) + u64::from(pages & ((1u64 << shift) - 1) != 0);
    if count > 1023 {
        count >>= 1;
        shift += 1;
    }
    count | shift << 10
}

fn common_prefix(items: &[Item], depth: usize) -> usize {
    let first = &items[0].key;
    let mut n = first.len() - depth;
    for it in &items[1..] {
        let k = first[depth..]
            .iter()
            .zip(&it.key[depth..])
            .take_while(|(a, b)| a == b)
            .count();
        n = n.min(k);
    }
    n
}

impl Builder {
    /// A first version at the start of an empty chunk.
    pub fn new(chunk_id: u32, version: i64) -> Self {
        Self::at(
            Position {
                chunk_id,
                ..Position::default()
            },
            version,
        )
    }

    /// A version appended at `pos`.
    pub fn at(pos: Position, version: i64) -> Self {
        Self {
            out: Vec::new(),
            chunk_id: pos.chunk_id,
            version,
            from: pos.offset,
            insertion_count: pos.insertion_count,
            free: pos.free.into(),
            done: Vec::new(),
            full: false,
            cache: Cache::default(),
            last: (0, 0),
            tables: None,
        }
    }

    /// Position in the chunk one past the last byte.
    fn end(&self) -> u64 {
        self.from + u64::try_from(self.out.len()).unwrap_or(u64::MAX / 2)
    }

    /// Append a node record, moving to the next free chunk when it does not fit; returns its offset in the
    /// current chunk and its length.
    fn emit(&mut self, n: &Node) -> (u64, usize) {
        let enc = n.encode();
        // the last sector is left free: the write position after a version is rounded up to one
        if self.end() + u64::try_from(enc.len()).unwrap_or(u64::MAX / 2) > CHUNK - 512 {
            match self.free.pop_front() {
                Some((id, count)) => {
                    self.done.push(Segment {
                        chunk_id: self.chunk_id,
                        from: self.from,
                        bytes: std::mem::take(&mut self.out),
                    });
                    (self.chunk_id, self.insertion_count, self.from) = (id, count, 0);
                }
                None => self.full = true,
            }
        }
        let off = self.end();
        self.out.extend_from_slice(&enc);
        self.last = (off, enc.len());
        self.last
    }

    /// The part of the virtual offset the node format keeps: insertion count and 64 KiB page.
    fn virtual_offset(&self, offset: u64) -> u32 {
        self.insertion_count << 12 | u32::try_from(offset >> 16).unwrap_or(u32::MAX)
    }

    /// The written records, one segment per chunk touched; `None` if the free chunks ran out.
    pub fn take_segments(&mut self) -> Option<Vec<Segment>> {
        let mut s = std::mem::take(&mut self.done);
        s.push(Segment {
            chunk_id: self.chunk_id,
            from: self.from,
            bytes: std::mem::take(&mut self.out),
        });
        (!self.full).then_some(s)
    }

    fn child(&self, b: &Built, hashed: bool, data_end: u16) -> Child {
        let first = b.offset / 512;
        let last = (b.offset + u64::try_from(b.len).unwrap_or(0)).div_ceil(512);
        let word = b.offset | u64::from(b.chunk) << 28 | spare(last - first) << 48 | 1 << 63;
        let _ = hashed;
        Child {
            fnext: ChunkOffset(word),
            min_offset_fast: u32::MAX,
            min_offset_slow: b.min_slow,
            min_version: b.min_version,
            data_end,
        }
    }

    fn path_fields(path: &[u8], start_depth: usize, branch: u8, next: u8) -> (bool, u8, Vec<u8>) {
        if path.is_empty() {
            return (false, 0, Vec::new());
        }
        let ps = start_depth % 2 == 1;
        let mut nibs = Vec::new();
        if ps {
            nibs.push(branch);
        }
        nibs.extend_from_slice(path);
        if nibs.len() % 2 == 1 {
            // the odd half byte holds the key's next nibble (the lowest child nibble of a branch)
            nibs.push(next);
        }
        let end = u8::try_from(path.len() + usize::from(ps)).unwrap_or(u8::MAX);
        (ps, end, nibs.chunks(2).map(|c| c[0] << 4 | c[1]).collect())
    }

    /// Children of a (sub)trie root: groups `items` by the nibble at `depth`. Pass 1 prepares every group in
    /// nibble order (writing the descendants of multi-item groups, and the storage of accounts); pass 2 writes the
    /// groups' own nodes in nibble order. This is the order the loader's recursive update completes nodes in.
    fn children(
        &mut self,
        items: &[Item],
        depth: usize,
        hashed: bool,
        scope: &[u8],
    ) -> Vec<(u8, Built)> {
        let mut pending = Vec::new();
        let mut i = 0;
        while i < items.len() {
            let nib = items[i].key[depth];
            let mut j = i;
            while j < items.len() && items[j].key[depth] == nib {
                j += 1;
            }
            let key = [scope, &items[i].key[..=depth]].concat();
            let group = match self.cache.0.get(&key) {
                Some(b) => Group::Kept(b.clone()),
                None => {
                    let p = self.prepare(&items[i..j], depth + 1, nib, hashed, scope);
                    Group::New(key, p)
                }
            };
            pending.push((nib, group));
            i = j;
        }
        pending
            .into_iter()
            .map(|(nib, group)| match group {
                Group::Kept(b) => (nib, b),
                Group::New(key, p) => {
                    let b = self.write(p, hashed);
                    self.cache.0.insert(key, b.clone());
                    (nib, b)
                }
            })
            .collect()
    }

    /// Reference data and cached root of a trie root made of `kids` (no own path).
    fn root_of(kids: &[(u8, Built)]) -> (Vec<u8>, B256) {
        let enc = if kids.len() == 1 {
            let (nib, k) = &kids[0];
            node_enc(&k.body, &[*nib])
        } else {
            branch_of(kids)
        };
        (enc.clone(), keccak256(&enc))
    }

    /// Prepare the subtree of `items` (sorted, all sharing the first `depth` nibbles) under a branch nibble.
    fn prepare<'a>(
        &mut self,
        items: &'a [Item],
        depth: usize,
        branch: u8,
        hashed: bool,
        scope: &[u8],
    ) -> Pending<'a> {
        let cp = if items.len() == 1 {
            items[0].key.len() - depth
        } else {
            common_prefix(items, depth)
        };
        let path = items[0].key[depth..depth + cp].to_vec();
        let next = items[0].key.get(depth + cp).copied().unwrap_or(0);
        let (ps, pe, pbytes) = Self::path_fields(&path, depth, branch, next);
        let kids = if items.len() == 1 {
            if items[0].storage.is_empty() {
                Vec::new()
            } else {
                let scope = [&[STORAGE_SCOPE][..], &items[0].key].concat();
                self.children(&items[0].storage, 0, true, &scope)
            }
        } else {
            self.children(items, depth + cp, hashed, scope)
        };
        Pending {
            item: if items.len() == 1 {
                Some(&items[0])
            } else {
                None
            },
            path,
            ps,
            pe,
            pbytes,
            kids,
        }
    }

    /// Write a prepared node; its children are already written.
    fn write(&mut self, p: Pending<'_>, hashed: bool) -> Built {
        let Pending {
            item,
            path,
            ps,
            pe,
            pbytes,
            kids,
        } = p;
        let mut node = Node {
            mask: 0,
            has_value: item.is_some(),
            path_nibble_start: ps,
            path_nibble_end: pe,
            version: self.version,
            children: Vec::new(),
            path: pbytes,
            value: item.map(|i| i.value.clone()).unwrap_or_else(Vec::new),
            data: Vec::new(),
            child_data: Vec::new(),
        };
        let child_hashed = hashed || item.is_some_and(|i| !i.storage.is_empty());
        let mut cd = Vec::new();
        let mut min_kids = u32::MAX;
        let mut min_version = self.version;
        for (nib, k) in &kids {
            min_version = min_version.min(k.min_version);
            node.mask |= 1 << nib;
            if child_hashed {
                cd.extend_from_slice(&k.reference);
            }
            let end = u16::try_from(cd.len()).unwrap_or(u16::MAX);
            node.children.push(self.child(k, child_hashed, end));
            min_kids = min_kids.min(k.min_slow);
        }
        node.child_data = cd;
        let mut storage_root = alloy_trie::EMPTY_ROOT_HASH;
        if item.is_some_and(|i| !i.storage.is_empty()) {
            storage_root = Self::root_of(&kids).1;
            node.data = storage_root.to_vec();
        }
        let (offset, len) = self.emit(&node);
        let min_slow = min_kids.min(self.virtual_offset(offset));
        let body = match item {
            Some(it) => {
                let val = match &it.account {
                    Some(f) => f(storage_root),
                    None => it.value.clone(),
                };
                Body::Leaf { path, val }
            }
            None => Body::Branch {
                path,
                branch: if hashed { branch_of(&kids) } else { Vec::new() },
            },
        };
        let reference = if hashed {
            reference(node_enc(&body, &[]))
        } else {
            Vec::new()
        };
        Built {
            chunk: self.chunk_id,
            min_version,
            offset,
            len,
            min_slow,
            reference,
            body,
        }
    }

    /// A table node: empty path, a cached root when `hashed`, children grouped by the first key nibble.
    pub fn table(&mut self, items: &[Item], hashed: bool) -> Built {
        let scope = [if hashed { STATE_SCOPE } else { CODE_SCOPE }];
        let kids = self.children(items, 0, hashed, &scope);
        self.table_node(kids, hashed)
    }

    /// Write the table node over already written children.
    fn table_node(&mut self, kids: Vec<(u8, Built)>, hashed: bool) -> Built {
        let mut node = Node {
            mask: 0,
            has_value: true,
            path_nibble_start: false,
            path_nibble_end: 0,
            version: self.version,
            children: Vec::new(),
            path: Vec::new(),
            value: Vec::new(),
            data: Vec::new(),
            child_data: Vec::new(),
        };
        let mut cd = Vec::new();
        let mut min_kids = u32::MAX;
        let mut min_version = self.version;
        for (nib, k) in &kids {
            min_version = min_version.min(k.min_version);
            node.mask |= 1 << nib;
            if hashed {
                cd.extend_from_slice(&k.reference);
            }
            let end = u16::try_from(cd.len()).unwrap_or(u16::MAX);
            node.children.push(self.child(k, hashed, end));
            min_kids = min_kids.min(k.min_slow);
        }
        node.child_data = cd;
        if hashed && !kids.is_empty() {
            node.data = Self::root_of(&kids).1.to_vec();
        }
        let (offset, len) = self.emit(&node);
        let min_slow = min_kids.min(self.virtual_offset(offset));
        Built {
            chunk: self.chunk_id,
            min_version,
            offset,
            len,
            min_slow,
            reference: Vec::new(),
            body: Body::Branch {
                path: Vec::new(),
                branch: Vec::new(),
            },
        }
    }

    /// Write the whole top: state table, code table, finalized node, root. Returns the state root.
    pub fn finish(&mut self, state: &[Item], code: &[Item]) -> B256 {
        // Both tables' subtrees are written first (the update completes the leaves below before the table
        // nodes), then the state table node, then the code table node.
        let sk = self.children(state, 0, true, &[STATE_SCOPE]);
        let ck = self.children(code, 0, false, &[CODE_SCOPE]);
        let root = if sk.is_empty() {
            alloy_trie::EMPTY_ROOT_HASH
        } else {
            Self::root_of(&sk).1
        };
        let s = self.table_node(sk, true);
        let c = self.table_node(ck, false);
        let f = self.top(0, &[(0, &s), (1, &c)]);
        let (offset, len) = self.emit(&f);
        let f_min = s.min_slow.min(c.min_slow).min(self.virtual_offset(offset));
        let f_built = Built {
            chunk: self.chunk_id,
            min_version: s.min_version.min(c.min_version),
            offset,
            len,
            min_slow: f_min,
            reference: Vec::new(),
            body: Body::Branch {
                path: Vec::new(),
                branch: Vec::new(),
            },
        };
        let r = self.top(8, &[(1, &f_built)]);
        self.emit(&r);
        self.tables = Some((s, c));
        root
    }

    /// The second update of a version: the block header under the finalized prefix (table 4), written after the
    /// state as a new header leaf, finalized node and root, starting on the next 512-byte sector. `None` before
    /// [`Builder::finish`].
    pub fn header(&mut self, header_rlp: &[u8]) -> Option<()> {
        let (s, c) = self.tables.take()?;
        let pad = self.end().next_multiple_of(512) - self.end();
        self.out
            .resize(self.out.len() + usize::try_from(pad).ok()?, 0);
        let mut leaf = self.top(0, &[]);
        leaf.value = header_rlp.to_vec();
        let (offset, len) = self.emit(&leaf);
        let h = Built {
            chunk: self.chunk_id,
            min_version: self.version,
            offset,
            len,
            min_slow: self.virtual_offset(offset),
            reference: Vec::new(),
            body: Body::Branch {
                path: Vec::new(),
                branch: Vec::new(),
            },
        };
        let f = self.top(0, &[(0, &s), (1, &c), (4, &h)]);
        let (offset, len) = self.emit(&f);
        let f_built = Built {
            chunk: self.chunk_id,
            min_version: s.min_version.min(c.min_version),
            offset,
            len,
            min_slow: s
                .min_slow
                .min(c.min_slow)
                .min(h.min_slow)
                .min(self.virtual_offset(offset)),
            reference: Vec::new(),
            body: h.body,
        };
        let r = self.top(8, &[(1, &f_built)]);
        self.emit(&r);
        self.tables = Some((s, c));
        Some(())
    }

    /// Offset in the current chunk and length of the newest record, which after `finish` or `header` is the root.
    pub fn root_record(&self) -> (u64, usize) {
        self.last
    }

    fn top(&self, value_len: usize, kids: &[(u8, &Built)]) -> Node {
        let mut n = Node {
            mask: 0,
            has_value: true,
            path_nibble_start: false,
            path_nibble_end: 0,
            version: self.version,
            children: Vec::new(),
            path: Vec::new(),
            value: vec![0; value_len],
            data: Vec::new(),
            child_data: Vec::new(),
        };
        for (nib, k) in kids {
            n.mask |= 1 << nib;
            n.children.push(self.child(k, false, 0));
        }
        n
    }
}

fn branch_of(kids: &[(u8, Built)]) -> Vec<u8> {
    let mut items = Vec::new();
    for nib in 0..16u8 {
        match kids.iter().find(|(n, _)| *n == nib) {
            Some((_, k)) => items.extend(in_branch(&k.reference)),
            None => items.push(0x80),
        }
    }
    items.push(0x80);
    rlp_list(&items)
}

fn nibbles(h: B256) -> Vec<u8> {
    h.iter().flat_map(|b| [b >> 4, b & 15]).collect()
}

/// One snapshot shard as database records: what the state and code tables store.
pub struct ShardEntries {
    pub accounts: Vec<AccountEntry>,
    pub code: Vec<Vec<u8>>,
}

pub struct AccountEntry {
    pub address: alloy_primitives::Address,
    pub value: Vec<u8>,
    /// `(page key, stored page leaf value)`, non-empty pages only.
    pub pages: Vec<(B256, Vec<u8>)>,
}

pub fn shard_entries(
    s: &crate::snapshot::Shard,
) -> Result<ShardEntries, crate::snapshot::SnapshotError> {
    use crate::snapshot::{accounts, codes, storage_groups, strip_header, Kind};
    use std::collections::BTreeMap;
    let (acc, _) = strip_header(&s.account, Kind::Account)?;
    let (st, shift) = strip_header(&s.storage, Kind::Storage)?;
    let mut by_offset: BTreeMap<u64, Vec<(B256, B256)>> = BTreeMap::new();
    for g in storage_groups(st, shift)? {
        by_offset
            .entry(g.account_offset)
            .or_default()
            .extend(g.slots.iter().map(|x| (x.key, x.value)));
    }
    let mut out = Vec::new();
    for r in accounts(acc) {
        let r = r?;
        let mut slots: Vec<_> = by_offset.remove(&r.offset).into_iter().flatten().collect();
        slots.sort_unstable_by_key(|x| x.0);
        let mut pages: BTreeMap<B256, Vec<u8>> = BTreeMap::new();
        for (k, v) in &slots {
            if v.is_zero() {
                continue;
            }
            let pk = B256::from(alloy_primitives::U256::from_be_bytes(k.0) >> 7usize);
            let enc = pages.entry(pk).or_default();
            enc.push(k.0[31] & 0x7f);
            let z = v.iter().take_while(|b| **b == 0).count();
            v[z..].encode(enc);
        }
        out.push(AccountEntry {
            address: r.account.address,
            value: r.raw.to_vec(),
            pages: pages
                .into_iter()
                .map(|(pk, enc)| (pk, page_record(pk, &enc)))
                .collect(),
        });
    }
    let (cd, _) = strip_header(&s.code, Kind::Code)?;
    Ok(ShardEntries {
        accounts: out,
        code: codes(cd)?.into_iter().map(<[u8]>::to_vec).collect(),
    })
}

/// The stored leaf value of a page: `[page key without leading zeros, entries]`.
pub fn page_record(page_key: B256, entries: &[u8]) -> Vec<u8> {
    let z = page_key.iter().take_while(|b| **b == 0).count();
    rlp_list(&[rlp_str(&page_key[z..]), rlp_str(entries)].concat())
}

/// Items for the state and code tables from one snapshot shard (sorted by key).
pub fn items_from_shard(
    s: &crate::snapshot::Shard,
) -> Result<(Vec<Item>, Vec<Item>), crate::snapshot::SnapshotError> {
    use crate::snapshot::SnapshotError;
    let e = shard_entries(s)?;
    let mut state = Vec::new();
    for a in e.accounts {
        let mut storage = a
            .pages
            .into_iter()
            .map(|(pk, v)| Item::page(keccak256(pk), v).ok_or(SnapshotError::Stream("empty page")))
            .collect::<Result<Vec<_>, _>>()?;
        storage.sort_by(|a, b| a.key.cmp(&b.key));
        state.push(
            Item::account(keccak256(a.address), a.value, storage)
                .ok_or(SnapshotError::Stream("account record"))?,
        );
    }
    state.sort_by(|a, b| a.key.cmp(&b.key));
    let mut code: Vec<Item> = e
        .code
        .into_iter()
        .map(|c| Item::code(keccak256(&c), c))
        .collect();
    code.sort_by(|a, b| a.key.cmp(&b.key));
    Ok((state, code))
}
