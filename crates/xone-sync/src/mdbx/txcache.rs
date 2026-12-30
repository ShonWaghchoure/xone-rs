//! Bounded table of recent canonical transaction locations in memory (`tx hash -> (block, index)`).
//!
//! `StoreReader::tx` otherwise opens an MDBX read transaction and performs a B-tree lookup in
//! `T::TxLookup` on every `eth_getTransactionByHash` and `eth_getTransactionReceipt` call.
//! Entries are populated only from committed canonical `TxLookup` rows and are invalidated when
//! canonical blocks are unwound (`invalidate_above`) or pruned (`invalidate_below`).
//!
//! The table is bounded by a byte budget: the oldest entries leave first once the budget is
//! passed. It is shared by the store and its in-process readers.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex, PoisonError,
    },
};

use alloy_primitives::B256;

/// Default budget of the table: 4 MiB, about 52,000 transaction locations.
pub const DEFAULT_TX_LOC_CACHE_BYTES: usize = 4 << 20;

/// Bytes counted per entry: the hash, block number, tx index, map slot, and order entry.
const ENTRY_BYTES: usize = 80;

/// Hits, misses, and resident size of the transaction-location cache.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TxLocCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub bytes: usize,
}

#[derive(Default)]
struct Inner {
    map: HashMap<B256, (u64, u32)>,
    order: VecDeque<B256>,
    /// Monotonically incremented on every invalidation so concurrent readers that read
    /// `TxLookup` before an unwind or prune cannot insert stale locations afterwards.
    gen: u64,
}

/// Bounded in-memory cache of canonical `tx_hash -> (block_number, tx_index)`.
#[derive(Default)]
pub struct TxLocCache {
    limit: usize,
    inner: Mutex<Inner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl TxLocCache {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the cached `(block_number, tx_index)` for `hash`, if present.
    pub fn get(&self, hash: &B256) -> Option<(u64, u32)> {
        self.get_or_gen(hash).ok()
    }

    /// Returns `Ok(loc)` on a cache hit, or `Err(gen)` carrying the invalidation generation
    /// observed before the caller reads MDBX. Pass `gen` to [`Self::insert_if_gen`] so an
    /// invalidation between the MDBX read and the insert drops the stale value.
    pub fn get_or_gen(&self, hash: &B256) -> Result<(u64, u32), u64> {
        if self.limit < ENTRY_BYTES {
            return Err(0);
        }
        let g = self.lock();
        if let Some(loc) = g.map.get(hash).copied() {
            drop(g);
            self.hits.fetch_add(1, Relaxed);
            Ok(loc)
        } else {
            let gen = g.gen;
            drop(g);
            self.misses.fetch_add(1, Relaxed);
            Err(gen)
        }
    }

    /// Inserts or updates the canonical location of `hash`, evicting the oldest entries when
    /// the byte budget is exceeded.
    pub fn insert(&self, hash: B256, loc: (u64, u32)) {
        if self.limit < ENTRY_BYTES {
            return;
        }
        let mut g = self.lock();
        let gen = g.gen;
        Self::insert_locked(&mut g, self.limit / ENTRY_BYTES, hash, loc, gen);
    }

    /// Inserts `(hash, loc)` only if no invalidation occurred since `expected_gen` was observed.
    pub fn insert_if_gen(&self, hash: B256, loc: (u64, u32), expected_gen: u64) {
        if self.limit < ENTRY_BYTES {
            return;
        }
        let mut g = self.lock();
        Self::insert_locked(&mut g, self.limit / ENTRY_BYTES, hash, loc, expected_gen);
    }

    fn insert_locked(g: &mut Inner, cap: usize, hash: B256, loc: (u64, u32), expected_gen: u64) {
        if g.gen != expected_gen {
            return;
        }
        if let Some(prev) = g.map.get_mut(&hash) {
            *prev = loc;
            return;
        }
        while g.map.len() >= cap {
            let Some(old) = g.order.pop_front() else {
                break;
            };
            g.map.remove(&old);
        }
        g.map.insert(hash, loc);
        g.order.push_back(hash);
    }

    /// Drops every cached entry at a block strictly above `number` (reorg / unwind).
    pub fn invalidate_above(&self, number: u64) {
        if self.limit < ENTRY_BYTES {
            return;
        }
        let mut g = self.lock();
        g.gen = g.gen.wrapping_add(1);
        if g.map.is_empty() {
            return;
        }
        let before = g.map.len();
        g.map.retain(|_, (n, _)| *n <= number);
        if g.map.len() != before {
            let Inner { map, order, .. } = &mut *g;
            order.retain(|h| map.contains_key(h));
        }
    }

    /// Drops every cached entry at a block strictly below `floor` (history pruning).
    pub fn invalidate_below(&self, floor: u64) {
        if self.limit < ENTRY_BYTES {
            return;
        }
        let mut g = self.lock();
        g.gen = g.gen.wrapping_add(1);
        if g.map.is_empty() {
            return;
        }
        let before = g.map.len();
        g.map.retain(|_, (n, _)| *n >= floor);
        if g.map.len() != before {
            let Inner { map, order, .. } = &mut *g;
            order.retain(|h| map.contains_key(h));
        }
    }

    /// Clears all cached entries.
    pub fn clear(&self) {
        let mut g = self.lock();
        g.gen = g.gen.wrapping_add(1);
        g.map.clear();
        g.order.clear();
    }

    /// Current hit/miss counters and resident size.
    pub fn stats(&self) -> TxLocCacheStats {
        let entries = self.lock().map.len();
        TxLocCacheStats {
            hits: self.hits.load(Relaxed),
            misses: self.misses.load(Relaxed),
            entries,
            bytes: entries.saturating_mul(ENTRY_BYTES),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    #[test]
    fn bounded_eviction_and_invalidation() {
        let c = TxLocCache::new(ENTRY_BYTES * 3);
        c.insert(h(1), (10, 0));
        c.insert(h(2), (11, 1));
        c.insert(h(3), (12, 2));
        assert_eq!(c.get(&h(1)), Some((10, 0)));
        // 4th insert evicts oldest (h(1))
        c.insert(h(4), (13, 0));
        assert_eq!(c.get(&h(1)), None);
        assert_eq!(c.stats().entries, 3);
        assert!(c.stats().bytes <= ENTRY_BYTES * 3);

        // Reorg above block 11 drops blocks 12 and 13
        c.invalidate_above(11);
        assert_eq!(c.get(&h(2)), Some((11, 1)));
        assert_eq!(c.get(&h(3)), None);
        assert_eq!(c.get(&h(4)), None);

        // Prune below block 12 drops block 11
        c.invalidate_below(12);
        assert_eq!(c.get(&h(2)), None);
        assert_eq!(c.stats().entries, 0);
    }
    #[test]
    fn insert_if_gen_rejects_stale_insert_after_invalidation() {
        let cache = TxLocCache::new(1024);
        let h_unwind = B256::repeat_byte(0x11);
        let h_prune = B256::repeat_byte(0x22);
        let h_clear = B256::repeat_byte(0x33);

        // Reader misses and captures generation before an unwind invalidates.
        let gen_before_unwind = cache.get_or_gen(&h_unwind).unwrap_err();
        cache.invalidate_above(100);
        cache.insert_if_gen(h_unwind, (105, 0), gen_before_unwind);
        assert_eq!(
            cache.get(&h_unwind),
            None,
            "stale insert after invalidate_above must be rejected"
        );

        // Same race against invalidate_below (pruning).
        let gen_before_prune = cache.get_or_gen(&h_prune).unwrap_err();
        cache.invalidate_below(50);
        cache.insert_if_gen(h_prune, (40, 1), gen_before_prune);
        assert_eq!(
            cache.get(&h_prune),
            None,
            "stale insert after invalidate_below must be rejected"
        );

        // Same race against clear().
        let gen_before_clear = cache.get_or_gen(&h_clear).unwrap_err();
        cache.clear();
        cache.insert_if_gen(h_clear, (75, 2), gen_before_clear);
        assert_eq!(
            cache.get(&h_clear),
            None,
            "stale insert after clear must be rejected"
        );

        // A fresh reader observing the post-invalidation generation caches normally.
        let gen_fresh = cache.get_or_gen(&h_unwind).unwrap_err();
        cache.insert_if_gen(h_unwind, (101, 0), gen_fresh);
        assert_eq!(cache.get(&h_unwind), Some((101, 0)));
    }
}
