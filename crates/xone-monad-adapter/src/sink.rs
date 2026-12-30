//! [`StateSink`] over a database file in the node's own format: collects the finalized state, block header and
//! code, and on `set_head(Finalized, ..)` writes the node records and publishes them (`xone_monad_triedb::store`).
//!
//! Each version appends only the nodes on changed paths and keeps the rest of the version before, moving to a
//! free chunk when one fills. The state is held in memory, so a restarted sink starts from an empty one and its
//! first version is a full write. Not yet: proposed and voted versions, freeing old chunks. Those are refused,
//! never written in a guessed form.
//! Storage is keyed by page: `Key::Storage(address, page key)` with the stored page record as value.

use crate::triedb::{HeadKind, StateSink, TrieKey, BLOCK_HEADER, CODE, STATE};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::{Decodable, Header};
use std::collections::BTreeMap;
use std::fs::File;
use xone_monad_triedb::build::{Builder, Cache, Item};
use xone_monad_triedb::page::decode_page;
use xone_monad_triedb::store::{position, publish, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("not supported by the database sink: {0}")]
    Unsupported(&'static str),
    #[error("bad record: {0}")]
    Record(&'static str),
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Default)]
struct Account {
    value: Option<Vec<u8>>,
    pages: BTreeMap<B256, Vec<u8>>,
}

/// What a version removed: an account, or (with a key) one storage slot of it.
pub type Deletion = (Address, Option<B256>);

/// Deletions by version, for the versions this sink published after its first one (statesync sends them).
pub type Deletions = BTreeMap<u64, Vec<Deletion>>;

pub struct DbSink {
    db: File,
    cache: Cache,
    state: BTreeMap<B256, Account>,
    code: BTreeMap<B256, Vec<u8>>,
    header: Option<Vec<u8>>,
    removed: Vec<Deletion>,
    pub deletions: Deletions,
    /// State root of the last published version.
    pub state_root: Option<B256>,
}

enum Slot {
    Account(B256),
    Page(B256, B256),
    Code(B256),
    Header,
}

/// Decode a finalized key made by [`crate::triedb::trie_key`].
fn slot(key: &TrieKey) -> Result<Slot, SinkError> {
    let n: Vec<u8> = key
        .bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .take(usize::from(key.nibbles))
        .collect();
    let hash = |at: usize| {
        let mut h = [0u8; 32];
        for (i, x) in h.iter_mut().enumerate() {
            *x = n[at + 2 * i] << 4 | n[at + 2 * i + 1];
        }
        B256::from(h)
    };
    if n.first() != Some(&1) {
        return Err(SinkError::Unsupported("proposed versions"));
    }
    match (n.get(1).copied(), n.len()) {
        (Some(STATE), 66) => Ok(Slot::Account(hash(2))),
        (Some(STATE), 130) => Ok(Slot::Page(hash(2), hash(66))),
        (Some(CODE), 66) => Ok(Slot::Code(hash(2))),
        (Some(BLOCK_HEADER), 2) => Ok(Slot::Header),
        _ => Err(SinkError::Unsupported("table")),
    }
}

/// The address a stored account record names (its first field).
pub fn address(record: &[u8]) -> Option<Address> {
    let mut p = record;
    let h = Header::decode(&mut p).ok()?;
    let a = Bytes::decode(&mut p).ok()?;
    (h.list && a.len() == 20).then(|| Address::from_slice(&a))
}

/// The page key of a stored page record (`[page key without leading zeros, entries]`) and its entries.
pub fn page_parts(record: &[u8]) -> Option<(B256, Bytes)> {
    let mut p = record;
    Header::decode(&mut p).ok().filter(|h| h.list)?;
    let key = Bytes::decode(&mut p).ok()?;
    let entries = Bytes::decode(&mut p).ok()?;
    (key.len() <= 32).then(|| (B256::left_padding_from(&key), entries))
}

/// The slot keys a page record holds: `page key << 7 | index`.
fn slots(record: &[u8]) -> Option<Vec<B256>> {
    let (key, entries) = page_parts(record)?;
    let (bitmap, _) = decode_page(&entries)?;
    let base = U256::from_be_bytes(key.0) << 7;
    Some(
        (0..128u8)
            .filter(|i| bitmap >> i & 1 == 1)
            .map(|i| B256::from(base | U256::from(i)))
            .collect(),
    )
}

impl DbSink {
    /// `db` is a database made by the node's tool.
    pub fn new(db: File) -> Self {
        Self {
            db,
            cache: Cache::default(),
            state: BTreeMap::new(),
            code: BTreeMap::new(),
            header: None,
            removed: Vec::new(),
            deletions: Deletions::new(),
            state_root: None,
        }
    }

    fn items(&self) -> Result<(Vec<Item>, Vec<Item>), SinkError> {
        let mut state = Vec::with_capacity(self.state.len());
        for (k, a) in &self.state {
            let value = a
                .value
                .clone()
                .ok_or(SinkError::Record("storage without its account"))?;
            let pages = a
                .pages
                .iter()
                .map(|(k, v)| Item::page(*k, v.clone()).ok_or(SinkError::Record("storage page")))
                .collect::<Result<Vec<_>, _>>()?;
            state.push(Item::account(*k, value, pages).ok_or(SinkError::Record("account"))?);
        }
        let code = self
            .code
            .iter()
            .map(|(k, v)| Item::code(*k, v.clone()))
            .collect();
        Ok((state, code))
    }
}

impl StateSink for DbSink {
    type Error = SinkError;

    fn put(&mut self, key: TrieKey, value: &[u8]) -> Result<(), SinkError> {
        let value = value.to_vec();
        match slot(&key)? {
            Slot::Account(a) => {
                self.cache.forget_account(a);
                self.state.entry(a).or_default().value = Some(value);
            }
            Slot::Page(a, p) => {
                self.cache.forget_page(a, p);
                self.state.entry(a).or_default().pages.insert(p, value);
            }
            Slot::Code(h) => {
                self.cache.forget_code(h);
                self.code.insert(h, value);
            }
            Slot::Header => self.header = Some(value),
        }
        Ok(())
    }

    fn delete(&mut self, key: &TrieKey) -> Result<(), SinkError> {
        match slot(key)? {
            Slot::Account(a) => {
                self.cache.forget_account(a);
                // its pages go with it: a later account at this address starts empty
                if let Some(old) = self.state.remove(&a) {
                    for p in old.pages.keys() {
                        self.cache.forget_page(a, *p);
                    }
                    if let Some(addr) = old.value.as_deref().and_then(address) {
                        self.removed.push((addr, None));
                    }
                }
            }
            Slot::Page(a, p) => {
                self.cache.forget_page(a, p);
                if let Some(a) = self.state.get_mut(&a) {
                    let addr = a.value.as_deref().and_then(address);
                    if let (Some(addr), Some(old)) = (addr, a.pages.remove(&p)) {
                        let slots = slots(&old).ok_or(SinkError::Record("storage page"))?;
                        self.removed
                            .extend(slots.into_iter().map(|s| (addr, Some(s))));
                    }
                }
            }
            Slot::Code(h) => {
                self.cache.forget_code(h);
                self.code.remove(&h);
            }
            Slot::Header => self.header = None,
        }
        Ok(())
    }

    fn set_head(&mut self, kind: HeadKind, number: u64, _block_id: B256) -> Result<(), SinkError> {
        if kind != HeadKind::Finalized {
            return Err(SinkError::Unsupported("proposed and voted heads"));
        }
        let version = i64::try_from(number).map_err(|_| SinkError::Record("block number"))?;
        let (state, code) = self.items()?;
        let mut b = Builder::at(position(&self.db)?, version);
        // the cache goes back only once the records it points at are published; an error drops it
        b.cache = std::mem::take(&mut self.cache);
        let root = b.finish(&state, &code);
        if let Some(h) = &self.header {
            b.header(h).ok_or(SinkError::Record("header"))?;
        }
        let (at, len) = b.root_record();
        let chunk = b.chunk_id;
        let segments = b
            .take_segments()
            .ok_or(SinkError::Unsupported("no free chunk left"))?;
        publish(&self.db, &segments, (chunk, at, len), number)?;
        self.cache = b.cache;
        let removed = std::mem::take(&mut self.removed);
        // the first version of a sink has nothing to compare with
        if self.state_root.is_some() {
            self.deletions.insert(number, removed);
        }
        self.state_root = Some(root);
        Ok(())
    }
}
