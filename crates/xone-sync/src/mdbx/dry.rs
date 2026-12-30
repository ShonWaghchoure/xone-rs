//! Read-only access to a datadir for `xone dry-run upgrade`: canonical blocks from the segments
//! and the state after an earlier block, rebuilt in memory from the changesets. Nothing here
//! opens a write transaction or a writable file.
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use alloy_primitives::{keccak256, Address, B256, U256};
use xone_db::segments::{OsDir, Segs, BLOCKS_PER_FILE, DEFAULT_CHUNK_BYTES};
use xone_state::{Account, StateRead};

use super::*;

/// Bytes counted per remembered row on top of its key and value.
const ROW_COST: u64 = 64;

impl StoreReader<OsDir> {
    /// A reader of the store directory `store` (`<datadir>/xone`) and the head its manifest names.
    pub fn open_read_only(
        store: &Path,
        pq_v06_sidecar_from: Option<u64>,
    ) -> Result<(Self, Arc<Env>, u64), StoreError> {
        let db = |e: MdbxError| StoreError::Damaged(e.to_string());
        let env = Arc::new(Env::open_read_only(&store.join("chain.mdbx")).map_err(db)?);
        let (manifest, frozen) = {
            let rd = env.read().map_err(db)?;
            let manifest = rd
                .get(T::Meta, MANIFEST_KEY)
                .map_err(db)?
                .and_then(|b| Manifest::decode(&b).ok())
                .ok_or_else(|| StoreError::Damaged("no manifest row".into()))?;
            (manifest, rd.get(T::Meta, FROZEN_KEY).map_err(db)?)
        };
        let dir = OsDir::open_read_only(store).map_err(|e| StoreError::Read(e.to_string()))?;
        let mut segs = Segs::new_with(dir, BLOCKS_PER_FILE, DEFAULT_CHUNK_BYTES);
        if let Some(rows) = frozen.as_deref().and_then(decode_frozen) {
            segs.load_frozen(&rows);
        }
        segs.publish(&manifest);
        let reader = StoreReader {
            env: env.clone(),
            code_lens: Arc::new(super::codelen::CodeLens::new(
                super::codelen::DEFAULT_CODE_LENS_BYTES,
            )),
            tx_cache: Arc::new(super::txcache::TxLocCache::new(0)),
            segs: std::sync::RwLock::new(segs),
            frozen_seen: std::sync::Mutex::new(None),
            pq_v06_sidecar_from: Arc::new(std::sync::atomic::AtomicU64::new(
                pq_v06_sidecar_from.unwrap_or(u64::MAX),
            )),
        };
        Ok((reader, env, manifest.head_number))
    }
}

/// The state after block `n`: the head tables under an in-memory copy of the values the blocks
/// above `n` replaced.
pub struct PriorState<'r, 'e> {
    rd: &'r Rd<'e>,
    accounts: HashMap<B256, Option<Account>>,
    storage: HashMap<(B256, B256), U256>,
    bytes: u64,
    bad: std::cell::RefCell<Option<String>>,
}

impl<'r, 'e> PriorState<'r, 'e> {
    /// Fails when the overlay would hold more than `max_bytes`.
    pub fn new(rd: &'r Rd<'e>, n: u64, head: u64, max_bytes: u64) -> Result<Self, String> {
        let mut s = Self {
            rd,
            accounts: HashMap::new(),
            storage: HashMap::new(),
            bytes: 0,
            bad: Default::default(),
        };
        let db = |e: MdbxError| e.to_string();
        // retired changesets are not in `chain.mdbx`: an overlay without them would be the head's
        let retired = history::retired_end(rd)?;
        if n.saturating_add(1) < retired {
            return Err(format!(
                "block {n} is below the retired history (blocks below {retired})"
            ));
        }
        // ascending: the first change above `n` holds the value as of `n`
        for block in n.saturating_add(1)..=head {
            let (from, to) = (be(block), be(block.saturating_add(1)));
            for (k, v) in rd
                .range(T::AccountChangeSets, &from, Some(&to))
                .map_err(db)?
            {
                let bad = || format!("account changeset of block {block}");
                let hash = k.get(8..).and_then(|h| B256::try_from(h).ok());
                let hash = hash.ok_or_else(bad)?;
                if s.accounts.contains_key(&hash) {
                    continue;
                }
                let prior = match history::account_change(&v)? {
                    None => None,
                    Some(rlp) => Some(dec_account(rlp).ok_or_else(bad)?),
                };
                s.accounts.insert(hash, prior);
                s.bytes += ROW_COST + u64::try_from(v.len()).unwrap_or(u64::MAX);
            }
            for (k, v) in rd.range(slotcs::TABLE, &from, Some(&to)).map_err(db)? {
                let bad = || format!("storage changeset of block {block}");
                let (_, account, slot) = slotcs::split(&k).ok_or_else(bad)?;
                let prior = slotcs::prior(&v).ok_or_else(bad)?;
                s.storage.entry((account, slot)).or_insert_with(|| {
                    s.bytes += ROW_COST + 32;
                    prior
                });
            }
            if s.bytes > max_bytes {
                return Err(format!(
                    "the overlay of blocks {}..={head} needs more than {max_bytes} bytes: \
                     replay fewer blocks or raise --max-overlay-mb",
                    n + 1
                ));
            }
        }
        Ok(s)
    }

    /// The first damaged or unreadable row, if a read met one.
    pub fn failed(&self) -> Option<String> {
        self.bad.borrow().clone()
    }

    fn keep<V: Default>(&self, r: Result<V, String>) -> V {
        r.unwrap_or_else(|e| {
            self.bad.borrow_mut().get_or_insert(e);
            V::default()
        })
    }
}

impl StateRead for PriorState<'_, '_> {
    fn account(&self, address: Address) -> Option<Account> {
        let hash = keccak256(address);
        if let Some(a) = self.accounts.get(&hash) {
            return a.clone();
        }
        self.keep(
            match self
                .rd
                .get_with(T::HashedAccounts, hash.as_slice(), dec_account)
            {
                Ok(None) => Ok(None),
                Ok(Some(Some(a))) => Ok(Some(a)),
                Ok(Some(None)) => Err(format!("account row of {hash}")),
                Err(e) => Err(e.to_string()),
            },
        )
    }

    fn storage(&self, address: Address, slot: B256) -> U256 {
        let key = (keccak256(address), keccak256(slot));
        if let Some(v) = self.storage.get(&key) {
            return *v;
        }
        let row = [key.0.as_slice(), key.1.as_slice()].concat();
        self.keep(
            match self
                .rd
                .get_with(T::HashedStorages, &row, history::storage_value)
            {
                Ok(None) => Ok(U256::ZERO),
                Ok(Some(v)) => v,
                Err(e) => Err(e.to_string()),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_overlay_holds_the_first_prior_value_above_the_block() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&dir.path().join("chain.mdbx"), &names).unwrap();
        let (address, slot) = (Address::repeat_byte(1), B256::repeat_byte(2));
        let (ha, hs) = (keccak256(address), keccak256(slot));
        let tx = env.write().unwrap();
        let row = [ha.as_slice(), hs.as_slice()].concat();
        tx.put(T::HashedStorages, &row, &[30]).unwrap();
        // blocks 2 and 3 wrote the slot: its value was 10 before block 2 and 20 before block 3;
        // block 3 created the account
        for (block, prior) in [(2u64, 10u8), (3, 20)] {
            let key = slotcs::key(block, &ha, &hs);
            tx.put(slotcs::TABLE, &key, &[prior]).unwrap();
        }
        let key = [&be(3)[..], ha.as_slice()].concat();
        tx.put(T::AccountChangeSets, &key, &[0]).unwrap();
        tx.commit().unwrap();
        let rd = env.read().unwrap();
        for (n, want) in [(1, 10u64), (2, 20), (3, 30)] {
            let s = PriorState::new(&rd, n, 3, 1 << 20).unwrap();
            assert_eq!(s.storage(address, slot), U256::from(want), "after {n}");
            assert_eq!(s.account(address), None);
            assert_eq!(s.failed(), None);
        }
        assert!(PriorState::new(&rd, 1, 3, 0).is_err());
    }
}
