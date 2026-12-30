//! Bounded table of contract-code lengths in memory (`code hash -> u32`).
//!
//! A length query (`EXTCODESIZE` checks, `codeSize` of an account) otherwise reads the
//! `Bytecodes` row and decodes or copies the whole code. The table is filled only from code that
//! was decoded and checked against its hash, or from code the store writes, so it never answers a
//! length for code that is not stored at the time it was filled. Code is immutable by hash, so an
//! entry goes stale only when the row is removed ([`CodeLens::remove`]).
//!
//! The table is bounded by a byte budget: the oldest entries leave first once the budget is
//! passed. It is shared by the store and its readers.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex, PoisonError,
    },
};

use alloy_primitives::B256;

/// Default budget of the table: 4 MiB, about 65,000 lengths.
pub const DEFAULT_CODE_LENS_BYTES: usize = 4 << 20;

/// Bytes counted per entry: the hash, the length, the map slot and the order entry.
const ENTRY_BYTES: usize = 64;

/// Hits and misses of the table, and its size.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CodeLenStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub bytes: usize,
}

#[derive(Default)]
struct Inner {
    map: HashMap<B256, u32>,
    order: VecDeque<B256>,
}

/// See the module docs.
#[derive(Default)]
pub struct CodeLens {
    limit: usize,
    inner: Mutex<Inner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl CodeLens {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The stored length of `hash`, if the table holds it.
    pub fn get(&self, hash: &B256) -> Option<u32> {
        let found = self.lock().map.get(hash).copied();
        match found {
            Some(_) => self.hits.fetch_add(1, Relaxed),
            None => self.misses.fetch_add(1, Relaxed),
        };
        found
    }

    /// Records the length of stored code `hash`.
    pub fn insert(&self, hash: B256, len: usize) {
        let Ok(len) = u32::try_from(len) else {
            return;
        };
        if self.limit < ENTRY_BYTES {
            return;
        }
        let mut g = self.lock();
        if g.map.insert(hash, len).is_some() {
            return;
        }
        g.order.push_back(hash);
        while g.map.len() * ENTRY_BYTES > self.limit {
            let Some(old) = g.order.pop_front() else {
                break;
            };
            g.map.remove(&old);
        }
    }

    /// Forgets `hash`: its row was removed.
    pub fn remove(&self, hash: &B256) {
        let mut g = self.lock();
        if g.map.remove(hash).is_some() {
            g.order.retain(|h| h != hash);
        }
    }

    pub fn stats(&self) -> CodeLenStats {
        let g = self.lock();
        CodeLenStats {
            hits: self.hits.load(Relaxed),
            misses: self.misses.load(Relaxed),
            entries: g.map.len(),
            bytes: g.map.len() * ENTRY_BYTES,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_stays_within_its_budget_and_forgets_removed_code() {
        let t = CodeLens::new(ENTRY_BYTES * 3);
        for i in 0..10u8 {
            t.insert(B256::repeat_byte(i), usize::from(i) * 100);
        }
        let s = t.stats();
        assert!(s.bytes <= ENTRY_BYTES * 3, "{s:?}");
        assert_eq!(s.entries, 3);
        assert_eq!(t.get(&B256::repeat_byte(9)), Some(900));
        assert_eq!(t.get(&B256::repeat_byte(0)), None, "the oldest left first");
        t.remove(&B256::repeat_byte(9));
        assert_eq!(t.get(&B256::repeat_byte(9)), None);
        let off = CodeLens::new(0);
        off.insert(B256::repeat_byte(1), 5);
        assert_eq!(off.get(&B256::repeat_byte(1)), None);
    }
}
