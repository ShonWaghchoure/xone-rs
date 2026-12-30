//! State root of a snapshot, shard by shard, in bounded memory.
//!
//! The account trie is keyed by `keccak(address)`; snapshot shard `s` holds the accounts whose hashed key starts
//! with byte `s`. Each account's storage trie is keyed by `keccak(page key)` with leaf value `0xa0 || page_commit`,
//! page key = slot >> 7 (MIP-8). Leaves are fed to one [`HashBuilder`] in ascending key order, shard 0 to 255, so
//! only one shard is held at a time. Rules match the node hashes verified in `trie` and the state-root lab.

use crate::page::page_commit;
use crate::snapshot::{accounts, stream_storage, strip_header, Kind, Shard, SnapshotError};
use alloy_primitives::{keccak256, B256, U256};
use alloy_rlp::Encodable;
use alloy_trie::{HashBuilder, Nibbles, TrieAccount, EMPTY_ROOT_HASH, KECCAK_EMPTY};
use std::collections::HashMap;
use std::io::Read;

/// `slot >> 7` as 32 big-endian bytes.
fn page_key(slot: &B256) -> B256 {
    B256::from(U256::from_be_bytes(slot.0) >> 7usize)
}

/// One kept slot: account offset, `keccak(page key)`, slot index in the page, value.
type Kept = (u64, B256, u8, B256);

/// Add the storage leaves of one pass to each account's trie. Passes must run in ascending `keccak(page key)`
/// order, which keeps the keys fed to every builder ascending.
fn add_pages(
    kept: &mut [Kept],
    tries: &mut HashMap<u64, HashBuilder>,
) -> Result<(), SnapshotError> {
    kept.sort_unstable_by_key(|k| (k.0, k.1, k.2));
    let mut v = [0u8; 33];
    v[0] = 0xa0;
    let mut vals = Vec::new();
    for page in kept.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
        let mut bitmap = 0u128;
        vals.clear();
        for k in page {
            bitmap |= 1u128 << k.2;
            vals.push(k.3 .0);
        }
        let commit = page_commit(bitmap, &vals).ok_or(SnapshotError::Stream("duplicate slot"))?;
        v[1..].copy_from_slice(commit.as_slice());
        tries
            .entry(page[0].0)
            .or_default()
            .add_leaf(Nibbles::unpack(page[0].1), &v);
    }
    Ok(())
}

/// Account leaves of one shard: `(keccak(address), RLP account)`, sorted by key.
pub fn shard_leaves(s: &Shard) -> Result<Vec<(B256, Vec<u8>)>, SnapshotError> {
    shard_leaves_streamed(&s.account, 1, || Ok(s.storage.as_slice()))
}

/// As [`shard_leaves`], reading the storage stream `passes` times (1 to 256) from `storage`, each pass keeping
/// the pages whose hashed key starts in its range: memory is about one `passes`-th of the slots. A storage
/// stream can be far larger than the rest of its shard. Verifying its checksum is up to the reader.
pub fn shard_leaves_streamed<R: Read>(
    account: &[u8],
    passes: u32,
    mut storage: impl FnMut() -> Result<R, SnapshotError>,
) -> Result<Vec<(B256, Vec<u8>)>, SnapshotError> {
    if !(1..=256).contains(&passes) {
        return Err(SnapshotError::Stream("passes"));
    }
    let (acc, _) = strip_header(account, Kind::Account)?;
    let recs: Vec<_> = accounts(acc).collect::<Result<_, _>>()?;
    let mut tries: HashMap<u64, HashBuilder> = HashMap::new();
    for pass in 0..passes {
        let mut kept: Vec<Kept> = Vec::new();
        // the slots of a page often follow each other: keep the last hash
        let mut last = (B256::ZERO, keccak256(B256::ZERO));
        stream_storage(storage()?, |account_offset, slot| {
            if slot.value.is_zero() {
                return;
            }
            let pk = page_key(&slot.key);
            if pk != last.0 {
                last = (pk, keccak256(pk));
            }
            if u32::from(last.1[0]) * passes / 256 == pass {
                kept.push((account_offset, last.1, slot.key.0[31] & 0x7f, slot.value));
            }
        })?;
        add_pages(&mut kept, &mut tries)?;
    }
    let mut out = Vec::with_capacity(recs.len());
    for r in &recs {
        let a = TrieAccount {
            nonce: r.account.nonce,
            balance: r.account.balance,
            storage_root: tries
                .remove(&r.offset)
                .map_or(EMPTY_ROOT_HASH, |mut t| t.root()),
            code_hash: r.account.code_hash.unwrap_or(KECCAK_EMPTY),
        };
        let mut rlp = Vec::new();
        a.encode(&mut rlp);
        out.push((keccak256(r.account.address), rlp));
    }
    if !tries.is_empty() {
        return Err(SnapshotError::Stream("storage without an account"));
    }
    out.sort_unstable_by_key(|l| l.0);
    Ok(out)
}

/// Feeds shards in order to one trie builder.
#[derive(Default)]
pub struct StateRoot {
    hb: HashBuilder,
    last: Option<B256>,
    pub accounts: u64,
}

impl StateRoot {
    /// Add the leaves of the next shard; keys must ascend across calls.
    pub fn add_shard(&mut self, leaves: &[(B256, Vec<u8>)]) -> Result<(), SnapshotError> {
        for (k, v) in leaves {
            if self.last.is_some_and(|l| l >= *k) {
                return Err(SnapshotError::Stream(
                    "account keys do not ascend across shards",
                ));
            }
            self.last = Some(*k);
            self.hb.add_leaf(Nibbles::unpack(k), v);
            self.accounts += 1;
        }
        Ok(())
    }

    pub fn root(mut self) -> B256 {
        self.hb.root()
    }
}
