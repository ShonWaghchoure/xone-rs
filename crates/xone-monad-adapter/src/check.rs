//! Delayed-result comparison: our own execution against what the network committed to.
//!
//! A header carries the full Ethereum headers of earlier blocks as executed by the proposer's node
//! (`delayed_execution_results`; the delay D is 3 on Mainnet and Testnet, docs.monad.xyz asynchronous
//! execution). Their keccak256 must equal our own block hash for that number. The source requires the list
//! to be contiguous and increasing (`validate_delayed_execution_results`); a mismatch halts us for good,
//! because going on from a state that disagrees with the network would only hide it.

use crate::codec::DelayedResult;
use alloy_primitives::B256;
use std::collections::BTreeMap;

/// Our own result for one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Own {
    pub block_hash: B256,
    pub state_root: B256,
    pub receipts_root: B256,
    pub gas_used: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    #[error("block {number}: network says hash {theirs}, we computed {ours}; first differing field: {field}")]
    Block {
        number: u64,
        ours: B256,
        theirs: B256,
        field: &'static str,
    },
    #[error(
        "delayed results are not contiguous and increasing: expected block {expected}, got {got}"
    )]
    NotContiguous { expected: u64, got: u64 },
    #[error(
        "halted after an earlier mismatch; stop and alert, do not continue on a guessed state"
    )]
    Halted,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Checked {
    pub verified: Vec<u64>,
    /// Blocks we have not executed yet; check again after executing them.
    pub pending: Vec<u64>,
}

#[derive(Debug, Default)]
pub struct Checker {
    own: BTreeMap<u64, Own>,
    halted: bool,
}

impl Checker {
    pub fn record(&mut self, number: u64, own: Own) {
        self.own.insert(number, own);
    }

    pub fn is_halted(&self) -> bool {
        self.halted
    }

    pub fn check(&mut self, results: &[DelayedResult]) -> Result<Checked, Mismatch> {
        if self.halted {
            return Err(Mismatch::Halted);
        }
        let mut out = Checked::default();
        let mut expected = results.first().map(|r| r.number);
        for r in results {
            if expected != Some(r.number) {
                self.halted = true;
                return Err(Mismatch::NotContiguous {
                    expected: expected.unwrap_or(r.number),
                    got: r.number,
                });
            }
            expected = r.number.checked_add(1);
            let Some(own) = self.own.get(&r.number) else {
                out.pending.push(r.number);
                continue;
            };
            if own.block_hash != r.hash {
                self.halted = true;
                let field = if own.state_root != r.state_root {
                    "stateRoot"
                } else if own.receipts_root != r.receipts_root {
                    "receiptsRoot"
                } else if own.gas_used != r.gas_used {
                    "gasUsed"
                } else {
                    "other header field"
                };
                return Err(Mismatch::Block {
                    number: r.number,
                    ours: own.block_hash,
                    theirs: r.hash,
                    field,
                });
            }
            out.verified.push(r.number);
        }
        // Keep the newest verified block so a repeated header still checks; drop the older ones.
        if let Some(&top) = out.verified.last() {
            self.own.retain(|n, _| *n >= top);
        }
        Ok(out)
    }
}
