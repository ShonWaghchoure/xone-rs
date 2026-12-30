//! Online pruning of `TrieNodes`: deletes the rows that the current trie does not reach.
//!
//! The rows are keyed by trie position and a block commit rewrites them in place, so a row is
//! dead only when its position is no longer a node of the trie whose root is the `trieroot`
//! marker. [`sweep`] takes one batch of rows: it judges them in a read transaction, then judges
//! the dead ones again in a write transaction and deletes those. The write transaction sees the
//! committed rows and root of one state, so block import and reorgs need no coordination, and a
//! crash leaves a whole batch done or not done. A row is deleted only when hash-checked nodes
//! above it prove that the trie does not reach it; a missing or wrong node ends the prune.

use std::{collections::HashMap, rc::Rc};

use alloy_primitives::{keccak256, B256};
use alloy_rlp::Decodable;
use alloy_trie::{nodes::TrieNode, Nibbles};
use xone_db::mdbx::{Env, MdbxError, T};
use xone_state::{
    mpt::{ACCOUNT_PREFIX, STORAGE_PREFIX},
    pathpack, Account,
};

use super::trierows::{trienode, TRIEROOT_KEY};

#[derive(Debug, thiserror::Error)]
pub enum SweepError {
    #[error("the trie rows are not marked for a state root (rebuild or snap sync in progress)")]
    NotReady,
    #[error("the trie row at {0} is missing or does not match its hash; run admin_verifyTrie")]
    Corrupt(String),
    #[error(transparent)]
    Db(#[from] MdbxError),
}

/// What one batch did.
#[derive(Debug, Default)]
pub struct Swept {
    pub scanned: u64,
    pub deleted: u64,
    /// Key and value bytes of the deleted rows.
    pub bytes: u64,
    /// Where the next batch starts; `None`: the table is done.
    pub next: Option<Vec<u8>>,
    /// The batch of the persistence buffer was open, so the dead rows of this batch were not
    /// deleted: `next` is `from` again, and the caller tries the same batch later.
    pub deferred: bool,
}

/// Whether the marker that [`sweep`] needs is there.
pub fn ready(env: &Env) -> Result<bool, MdbxError> {
    Ok(env.read()?.get(T::Meta, TRIEROOT_KEY)?.is_some())
}

/// Nodes and storage roots kept between the rows of one transaction.
const CACHE_NODES: usize = 4_096;

/// A bounded cache of two generations of at most `cap` entries each. When the current generation
/// is full it becomes the previous one and the previous one is dropped, so at most `2 * cap`
/// entries are kept and the recently used half survives, unlike a clear of the whole cache.
struct Generations<V> {
    cur: HashMap<Vec<u8>, V>,
    prev: HashMap<Vec<u8>, V>,
    cap: usize,
}

impl<V> Generations<V> {
    fn new(cap: usize) -> Self {
        Self {
            cur: HashMap::new(),
            prev: HashMap::new(),
            cap: cap.max(1),
        }
    }

    /// The value of `key`, moved up to the current generation when it is in the previous one.
    fn get(&mut self, key: &[u8]) -> Option<&V> {
        if !self.cur.contains_key(key) {
            let v = self.prev.remove(key)?;
            self.rotate_if_full();
            self.cur.insert(key.to_vec(), v);
        }
        self.cur.get(key)
    }

    fn insert(&mut self, key: Vec<u8>, value: V) {
        if let Some(slot) = self.cur.get_mut(&key) {
            *slot = value;
            return;
        }
        self.prev.remove(&key);
        self.rotate_if_full();
        self.cur.insert(key, value);
    }

    fn rotate_if_full(&mut self) {
        if self.cur.len() >= self.cap {
            self.prev = std::mem::take(&mut self.cur);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.cur.len() + self.prev.len()
    }
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

type Get<'a> = dyn Fn(T, &[u8]) -> Result<Option<Vec<u8>>, MdbxError> + 'a;

/// What the trie has at a path.
enum At {
    /// A node with a row of its own starts at the path.
    Node,
    /// The leaf of the path (a key), stored above it.
    Leaf(Vec<u8>),
    Nothing,
}

/// The trie of one committed state, read through one transaction.
struct Judge<'a> {
    get: &'a Get<'a>,
    root: B256,
    nodes: Generations<(B256, Rc<TrieNode>)>,
    storage_roots: Generations<Option<B256>>,
}

impl<'a> Judge<'a> {
    fn new(get: &'a Get<'a>) -> Result<Self, SweepError> {
        let root = get(T::Meta, TRIEROOT_KEY)?
            .filter(|v| v.len() == 32)
            .ok_or(SweepError::NotReady)?;
        Ok(Self {
            get,
            root: B256::from_slice(&root),
            nodes: Generations::new(CACHE_NODES / 2),
            storage_roots: Generations::new(CACHE_NODES / 2),
        })
    }

    /// The node at `pos` of the trie of `prefix`, whose parent says it hashes to `want`.
    fn node(&mut self, prefix: &[u8], pos: &[u8], want: B256) -> Result<Rc<TrieNode>, SweepError> {
        let key = pathpack::pack_key_nibs(prefix, pos);
        if let Some((h, n)) = self.nodes.get(&key) {
            if *h == want {
                return Ok(n.clone());
            }
        }
        let corrupt = || SweepError::Corrupt(alloy_primitives::hex::encode(&key));
        let row = match (self.get)(T::TrieNodes, &key)? {
            Some(v) => v,
            None => {
                (self.get)(T::TrieNodes, &pathpack::legacy_key(prefix, pos))?.ok_or_else(corrupt)?
            }
        };
        if keccak256(&row) != want {
            return Err(corrupt());
        }
        let node = Rc::new(TrieNode::decode(&mut row.as_slice()).map_err(|_| corrupt())?);
        self.nodes.insert(key, (want, node.clone()));
        Ok(node)
    }

    /// What the trie of `prefix` with root `root` has at the nibbles `path`.
    fn walk(&mut self, prefix: &[u8], root: B256, path: &[u8]) -> Result<At, SweepError> {
        if root == alloy_trie::EMPTY_ROOT_HASH {
            return Ok(At::Nothing);
        }
        let mut node = self.node(prefix, &[], root)?;
        let mut depth = 0;
        // whether `node` has a row (a node embedded in its parent has none)
        let mut stored = true;
        loop {
            if depth == path.len() && stored && !matches!(*node, TrieNode::EmptyRoot) {
                return Ok(At::Node);
            }
            let rest = &path[depth..];
            let child = match &*node {
                TrieNode::Branch(b) => {
                    let Some(&i) = rest.first() else {
                        return Ok(At::Nothing);
                    };
                    if !b.state_mask.is_bit_set(i) {
                        return Ok(At::Nothing);
                    }
                    let below = b.state_mask.get() & ((1u16 << i) - 1);
                    depth += 1;
                    b.stack
                        .get(usize::try_from(below.count_ones()).unwrap_or(usize::MAX))
                        .cloned()
                }
                TrieNode::Extension(e) => {
                    let ext = e.key.to_vec();
                    if !rest.starts_with(&ext) {
                        return Ok(At::Nothing);
                    }
                    depth += ext.len();
                    Some(e.child.clone())
                }
                TrieNode::Leaf(l) => {
                    return Ok(if l.key.to_vec() == rest {
                        At::Leaf(l.value.clone())
                    } else {
                        At::Nothing
                    });
                }
                TrieNode::EmptyRoot => return Ok(At::Nothing),
            };
            let Some(child) = child else {
                return Err(SweepError::Corrupt(alloy_primitives::hex::encode(
                    pathpack::pack_key_nibs(prefix, &path[..depth]),
                )));
            };
            match child.as_hash() {
                Some(h) => {
                    node = self.node(prefix, &path[..depth], h)?;
                    stored = true;
                }
                None => {
                    node =
                        Rc::new(TrieNode::decode(&mut child.as_slice()).map_err(|_| {
                            SweepError::Corrupt(alloy_primitives::hex::encode(prefix))
                        })?);
                    stored = false;
                }
            }
        }
    }

    /// The storage root of the account `owner`, from its leaf in the account trie (the flat row's
    /// copy is not kept current); `None`: no such account.
    fn storage_root(&mut self, owner: &[u8]) -> Result<Option<B256>, SweepError> {
        if let Some(r) = self.storage_roots.get(owner) {
            return Ok(*r);
        }
        let path = Nibbles::unpack(owner).to_vec();
        let found = match self.walk(&[ACCOUNT_PREFIX], self.root, &path)? {
            At::Leaf(v) => Some(
                Account::decode(&mut v.as_slice())
                    .map_err(|_| SweepError::Corrupt(alloy_primitives::hex::encode(owner)))?
                    .storage_root,
            ),
            At::Node | At::Nothing => None,
        };
        self.storage_roots.insert(owner.to_vec(), found);
        Ok(found)
    }

    /// Whether the row at `key` is not part of the trie. A key of another layout is kept.
    fn dead(&mut self, key: &[u8]) -> Result<bool, SweepError> {
        let Some((prefix, path)) = pathpack::unpack_packed(key) else {
            return Ok(false);
        };
        let root = match prefix.split_first() {
            Some((&ACCOUNT_PREFIX, [])) => self.root,
            Some((&STORAGE_PREFIX, owner)) if owner.len() == 32 => {
                match self.storage_root(owner)? {
                    Some(r) => r,
                    None => return Ok(true),
                }
            }
            _ => return Ok(false),
        };
        Ok(!matches!(self.walk(&prefix, root, &path)?, At::Node))
    }
}

/// Judges up to `limit` rows from the key `from` on and deletes the dead ones.
pub fn sweep(env: &Env, from: &[u8], limit: usize) -> Result<Swept, SweepError> {
    let mut out = Swept::default();
    let mut dead = Vec::new();
    {
        let rd = env.read()?;
        // a leafless datadir does not store every leaf row: derive it as any other reader does
        let get = |t: T, k: &[u8]| {
            if t == T::TrieNodes {
                Ok(trienode(&rd, k))
            } else {
                rd.get(t, k)
            }
        };
        let mut judge = Judge::new(&get)?;
        let page = rd.range_limit(T::TrieNodes, from, None, limit)?;
        out.scanned = count(page.len());
        if page.len() == limit {
            out.next = page.last().map(|(k, _)| [k.as_slice(), &[0]].concat());
        }
        for (k, _) in page {
            if judge.dead(&k)? {
                dead.push(k);
            }
        }
    }
    if dead.is_empty() {
        return Ok(out);
    }
    // a block may have committed since: judge again where nothing else can write. While the
    // persistence buffer is open, a commit here would land in its overlay, between the marks of
    // buffered blocks, so this batch waits for the buffer to close.
    let Some(tx) = env.write_outside_batch()? else {
        out.next = Some(from.to_vec());
        out.deferred = true;
        return Ok(out);
    };
    let mut gone = Vec::new();
    {
        let get = |t: T, k: &[u8]| {
            if t == T::TrieNodes {
                Ok(trienode(&tx, k))
            } else {
                tx.get(t, k)
            }
        };
        let mut judge = Judge::new(&get)?;
        for k in dead {
            if let Some(v) = tx.get(T::TrieNodes, &k)? {
                if judge.dead(&k)? {
                    out.bytes += count(k.len() + v.len());
                    gone.push(k);
                }
            }
        }
    }
    for k in &gone {
        tx.del(T::TrieNodes, k)?;
    }
    out.deleted = count(gone.len());
    tx.commit()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::Generations;

    fn key(i: usize) -> Vec<u8> {
        i.to_be_bytes().to_vec()
    }

    #[test]
    fn a_full_generation_drops_only_the_older_half() {
        let mut c = Generations::new(4);
        for i in 0..4 {
            c.insert(key(i), i);
        }
        // the fifth entry starts a new generation; the four before it stay
        c.insert(key(4), 4);
        for i in 0..5 {
            assert_eq!(c.get(&key(i)).copied(), Some(i), "{i}");
        }
        assert_eq!(c.len(), 5);
        // filling the current generation again drops the generation before the previous one
        for i in 5..8 {
            c.insert(key(i), i);
        }
        assert!(c.len() <= 8);
        for i in 4..8 {
            assert_eq!(c.get(&key(i)).copied(), Some(i), "{i}");
        }
    }

    #[test]
    fn the_cache_stays_bounded_and_keeps_recent_entries() {
        let mut c = Generations::new(4);
        for i in 0..1_000 {
            c.insert(key(i), i);
            assert!(c.len() <= 8, "{i}: {}", c.len());
            // the entry just written and the one before it are still there
            assert_eq!(c.get(&key(i)).copied(), Some(i));
            if i > 0 {
                assert_eq!(c.get(&key(i - 1)).copied(), Some(i - 1));
            }
        }
        // an entry used again is kept while unused older ones go
        let mut c = Generations::new(2);
        for i in 0..2 {
            c.insert(key(i), i);
        }
        c.insert(key(2), 2);
        assert_eq!(c.get(&key(0)).copied(), Some(0));
        c.insert(key(3), 3);
        c.insert(key(4), 4);
        assert_eq!(c.get(&key(0)).copied(), Some(0), "used again, kept");
        assert_eq!(c.get(&key(1)), None, "unused, dropped");
        // replacing a present key does not grow the cache
        let before = c.len();
        c.insert(key(0), 10);
        assert_eq!(c.len(), before);
        assert_eq!(c.get(&key(0)).copied(), Some(10));
    }
}
