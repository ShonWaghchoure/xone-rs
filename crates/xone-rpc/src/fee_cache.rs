//! `eth_feeHistory` inputs by block hash: each transaction's effective tip and the gas it
//! used, pre-sorted stably by effective tip so repeated requests neither decode receipts nor
//! re-sort rows.
//!
//! The key is the block hash: a block's rows never change, and which block is canonical at a height
//! is looked up for every request (`hash_by_number`), apart from this cache. A block a reorg
//! displaced is simply never asked for again and leaves first in, first out. Bounded by both total
//! rows held ([`FEE_ROWS`]) and total blocks held ([`FEE_BLOCKS`]), so neither large blocks nor
//! runs of empty blocks can grow it without bound.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use alloy_primitives::{Bytes, B256, U256};
use xone_chainspec::ChainSpec;
use xone_consensus::verify::Receipt;
use xone_primitives::Header;

use crate::types::RpcError;

/// Transaction rows held across all cached blocks.
pub const FEE_ROWS: usize = 1 << 18;

/// Maximum number of blocks held in the cache (covers > 8x the 1,024-block query window).
pub const FEE_BLOCKS: usize = 1 << 13;

/// `(effective tip, gas used)` of each transaction of one block, sorted stably by effective tip.
pub type Rows = Arc<Vec<(U256, u64)>>;

/// Empty rows allocation for blocks with no transactions.
pub fn empty_rows() -> Rows {
    Arc::new(Vec::new())
}

/// Computes pre-sorted `(effective tip, gas used)` rows from raw transactions and decoded receipts.
pub fn compute_fee_rows(
    spec: &ChainSpec,
    header: &Header,
    txs: &[Bytes],
    receipts: &[Receipt],
) -> Result<Rows, RpcError> {
    if txs.is_empty() {
        return Ok(empty_rows());
    }
    let n = header.number;
    if receipts.len() != txs.len() {
        return Err(RpcError::server(format!(
            "receipts of block {n} do not match its transactions"
        )));
    }
    let base = header.base_fee;
    let blob_price = U256::from(
        crate::json::loc_blob_fee(spec, header.timestamp, header.excess_blob_gas).unwrap_or(0),
    );
    let mut rows: Vec<(U256, u64)> = Vec::with_capacity(txs.len());
    let mut prev = 0u64;
    for (t, r) in txs.iter().zip(receipts.iter()) {
        let tx = xone_executor::tx::decode_stored(t, spec.chain_id, None)
            .map_err(|e| RpcError::internal(e.to_string()))?;
        let used =
            crate::json::tx_gas_of_receipt(spec, n, header.timestamp, r.cumulative_gas_used, prev)?;
        prev = r.cumulative_gas_used;
        rows.push((crate::eth::tx_effective_tip(&tx, base, blob_price), used));
    }
    rows.sort_by_key(|a| a.0);
    Ok(Arc::new(rows))
}

#[derive(Debug, Default)]
pub struct FeeCache {
    map: HashMap<B256, Rows>,
    order: VecDeque<B256>,
    rows: usize,
    empty: Rows,
    hits: u64,
    misses: u64,
}

impl FeeCache {
    pub fn get(&self, hash: &B256) -> Option<Rows> {
        self.map.get(hash).cloned()
    }

    /// Looks up cached rows for `hash` and records a cache hit or miss.
    pub fn lookup(&mut self, hash: &B256) -> Option<Rows> {
        match self.map.get(hash).cloned() {
            Some(r) => {
                self.hits = self.hits.saturating_add(1);
                Some(r)
            }
            None => {
                self.misses = self.misses.saturating_add(1);
                None
            }
        }
    }

    /// Returns `(hits, misses)`.
    pub fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn put(&mut self, hash: B256, rows: Rows) {
        if rows.len() > FEE_ROWS {
            return;
        }
        let rows = if rows.is_empty() {
            self.empty.clone()
        } else if rows.windows(2).all(|w| w[0].0 <= w[1].0) {
            rows
        } else {
            let mut sorted = (*rows).clone();
            sorted.sort_by_key(|a| a.0);
            Arc::new(sorted)
        };
        self.rows += rows.len();
        if let Some(old) = self.map.insert(hash, rows) {
            self.rows -= old.len();
        } else {
            self.order.push_back(hash);
        }
        while self.rows > FEE_ROWS || self.map.len() > FEE_BLOCKS {
            let Some(h) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.map.remove(&h) {
                self.rows -= old.len();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_by_rows() {
        let mut c = FeeCache::default();
        let h = |i: u64| B256::from(U256::from(i));
        let big = Arc::new(vec![(U256::ZERO, 1u64); FEE_ROWS / 2]);
        c.put(h(1), big.clone());
        c.put(h(2), big.clone());
        assert!(c.get(&h(1)).is_some());
        c.put(h(3), Arc::new(vec![(U256::ZERO, 1)]));
        assert!(c.get(&h(1)).is_none(), "the oldest block left");
        assert!(c.get(&h(3)).is_some());
        assert_eq!((c.map.len(), c.rows), (2, FEE_ROWS / 2 + 1));
        c.put(h(4), Arc::new(vec![(U256::ZERO, 1); FEE_ROWS + 1]));
        assert!(
            c.get(&h(4)).is_none(),
            "a block above the bound is not held"
        );
    }

    #[test]
    fn bounded_by_blocks_for_empty_blocks() {
        let mut c = FeeCache::default();
        let h = |i: u64| B256::from(U256::from(i));
        for i in 0..=(u64::try_from(FEE_BLOCKS).unwrap() + 5) {
            c.put(h(i), empty_rows());
        }
        assert_eq!(c.len(), FEE_BLOCKS);
        assert_eq!(c.rows(), 0);
        assert!(c.get(&h(0)).is_none(), "oldest empty block evicted");
        assert!(c.get(&h(u64::try_from(FEE_BLOCKS).unwrap() + 5)).is_some());
    }

    #[test]
    fn put_sorts_rows_stably_by_tip() {
        let mut c = FeeCache::default();
        let h = B256::from(U256::from(7));
        c.put(
            h,
            Arc::new(vec![
                (U256::from(30), 100),
                (U256::from(10), 200),
                (U256::from(10), 300),
                (U256::from(20), 400),
            ]),
        );
        let got = c.lookup(&h).unwrap();
        assert_eq!(
            *got,
            vec![
                (U256::from(10), 200),
                (U256::from(10), 300),
                (U256::from(20), 400),
                (U256::from(30), 100),
            ]
        );
        assert_eq!(c.stats(), (1, 0));
    }
}
