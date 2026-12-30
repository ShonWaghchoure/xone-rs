//! Logical layer of Monad's TrieDB: the key scheme and the sink interface the adapter writes through.
//!
//! Source (public, read for layout only, nothing copied): category-labs/monad-bft `monad-triedb-utils/src/key.rs`
//! (what the consensus node reads). A key is a nibble string: a version prefix (`0` + the 32-byte block id as 64
//! nibbles for a proposal, `1` for finalized), a table nibble, then the table key (keccak-hashed address and slot
//! for state, the code hash, RLP of the index for receipts and transactions, the hash for the lookup tables).
//! Odd nibble counts are padded with a zero nibble; the nibble count travels with the bytes.
//!
//! NOT verified here: the value encodings (account, storage, receipt, header) and the head pointers; those are
//! the on-disk slice and need conformance against real database files. Values are opaque bytes in this layer.

use alloy_primitives::{keccak256, B256};
use alloy_rlp::Encodable;
use std::collections::BTreeMap;

pub const STATE: u8 = 0;
pub const CODE: u8 = 1;
pub const RECEIPT: u8 = 2;
pub const TRANSACTION: u8 = 3;
pub const BLOCK_HEADER: u8 = 4;
pub const TRANSACTION_HASH: u8 = 7;
pub const BLOCK_HASH: u8 = 8;
pub const CALL_FRAME: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// A proposed block, by consensus block id.
    Proposal(B256),
    Finalized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key<'a> {
    State,
    Address(&'a [u8; 20]),
    Storage(&'a [u8; 20], &'a [u8; 32]),
    CodeHash(&'a [u8; 32]),
    Receipt(Option<u64>),
    Tx(Option<u64>),
    BlockHeader,
    TxHash(&'a [u8; 32]),
    BlockHash(&'a [u8; 32]),
    CallFrame,
}

/// An encoded key: packed nibbles and how many of them are real.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrieKey {
    pub bytes: Vec<u8>,
    pub nibbles: u8,
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    for x in b {
        out.push(x >> 4);
        out.push(x & 0xf);
    }
}

/// `None` when the key would exceed 255 nibbles (not reachable with the variants above).
pub fn trie_key(version: Version, key: Key<'_>) -> Option<TrieKey> {
    let mut n: Vec<u8> = Vec::new();
    match version {
        Version::Proposal(id) => {
            n.push(0);
            push_bytes(&mut n, id.as_slice());
        }
        Version::Finalized => n.push(1),
    }
    let index = |i: u64| {
        let mut b = Vec::new();
        i.encode(&mut b);
        b
    };
    match key {
        Key::State => n.push(STATE),
        Key::Address(a) => {
            n.push(STATE);
            push_bytes(&mut n, keccak256(a).as_slice());
        }
        Key::Storage(a, s) => {
            n.push(STATE);
            push_bytes(&mut n, keccak256(a).as_slice());
            push_bytes(&mut n, keccak256(s).as_slice());
        }
        Key::CodeHash(h) => {
            n.push(CODE);
            push_bytes(&mut n, h);
        }
        Key::Receipt(i) => {
            n.push(RECEIPT);
            if let Some(i) = i {
                push_bytes(&mut n, &index(i));
            }
        }
        Key::Tx(i) => {
            n.push(TRANSACTION);
            if let Some(i) = i {
                push_bytes(&mut n, &index(i));
            }
        }
        Key::BlockHeader => n.push(BLOCK_HEADER),
        Key::TxHash(h) => {
            n.push(TRANSACTION_HASH);
            push_bytes(&mut n, h);
        }
        Key::BlockHash(h) => {
            n.push(BLOCK_HASH);
            push_bytes(&mut n, h);
        }
        Key::CallFrame => n.push(CALL_FRAME),
    }
    let nibbles = u8::try_from(n.len()).ok()?;
    if n.len() % 2 == 1 {
        n.push(0);
    }
    let bytes = n.chunks(2).map(|c| (c[0] << 4) | c[1]).collect();
    Some(TrieKey { bytes, nibbles })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HeadKind {
    Proposed,
    Voted,
    Finalized,
}

/// Where the adapter writes execution results so the consensus node can read them. The on-disk TrieDB store
/// is one implementation (next slice); [`MemSink`] is the reference for tests.
pub trait StateSink {
    type Error: std::error::Error + 'static;
    fn put(&mut self, key: TrieKey, value: &[u8]) -> Result<(), Self::Error>;
    fn delete(&mut self, key: &TrieKey) -> Result<(), Self::Error>;
    /// Move a head pointer. The block's data must already be written.
    fn set_head(&mut self, kind: HeadKind, number: u64, block_id: B256) -> Result<(), Self::Error>;
}

#[derive(Debug, Default)]
pub struct MemSink {
    pub map: BTreeMap<TrieKey, Vec<u8>>,
    pub heads: BTreeMap<HeadKind, (u64, B256)>,
}

impl StateSink for MemSink {
    type Error = std::convert::Infallible;
    fn put(&mut self, key: TrieKey, value: &[u8]) -> Result<(), Self::Error> {
        self.map.insert(key, value.to_vec());
        Ok(())
    }
    fn delete(&mut self, key: &TrieKey) -> Result<(), Self::Error> {
        self.map.remove(key);
        Ok(())
    }
    fn set_head(&mut self, kind: HeadKind, number: u64, block_id: B256) -> Result<(), Self::Error> {
        self.heads.insert(kind, (number, block_id));
        Ok(())
    }
}
