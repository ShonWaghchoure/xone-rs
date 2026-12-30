//! Block intake, execution and result path of the Phase 1 adapter.
//!
//! Only the finalized chain is executed here. Proposed blocks can have siblings at one height and need
//! fork-aware state (the execution side keys proposals by block id); that is a follow-up, the executor trait
//! already receives the block id and parent id for it.

use crate::check::{Checked, Checker, Mismatch, Own};
use crate::codec::{Body, ConsensusHeader};
use crate::ledger::{Head, Ledger, LedgerError};
use alloy_primitives::B256;
use alloy_trie::root::ordered_trie_root_encoded;

/// One block as the consensus node delivers it.
pub struct Block<'a> {
    pub id: B256,
    pub parent_id: B256,
    pub header: &'a ConsensusHeader,
    pub body: &'a Body,
}

/// Executes one block on the Monad rules (C2, C3, C5) against the xOne state and returns
/// our own results. Blocks arrive in order, once each.
pub trait BlockExecutor {
    type Error: std::error::Error + 'static;
    fn execute(&mut self, block: &Block<'_>) -> Result<Own, Self::Error>;
}

#[derive(Debug, thiserror::Error)]
pub enum AdapterError<E: std::error::Error + 'static> {
    #[error("block {got} arrived, next to execute is {expected}")]
    OutOfOrder { expected: u64, got: u64 },
    #[error("block {0}: transactions root in the header does not match the body")]
    TxRoot(u64),
    #[error("block {0}: execution failed: {1}")]
    Exec(u64, #[source] E),
    #[error(transparent)]
    Mismatch(#[from] Mismatch),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pumped {
    pub executed: u64,
    pub verified: u64,
}

pub struct Adapter<E> {
    exec: E,
    head: u64,
    checker: Checker,
}

impl<E: BlockExecutor> Adapter<E> {
    /// `head` is the last block the executor has already committed (0 = genesis); resume starts above it.
    pub fn new(exec: E, head: u64) -> Self {
        Self {
            exec,
            head,
            checker: Checker::default(),
        }
    }

    pub fn head(&self) -> u64 {
        self.head
    }

    pub fn executor(&self) -> &E {
        &self.exec
    }

    /// Execute one finalized block, then check every delayed result its header carries.
    pub fn on_finalized(
        &mut self,
        id: B256,
        header: &ConsensusHeader,
        body: &Body,
    ) -> Result<Checked, AdapterError<E::Error>> {
        let number = header.inputs.number;
        let expected = self.head.saturating_add(1);
        if number != expected {
            return Err(AdapterError::OutOfOrder {
                expected,
                got: number,
            });
        }
        if ordered_trie_root_encoded(&body.transactions) != header.inputs.transactions_root {
            return Err(AdapterError::TxRoot(number));
        }
        let own = self
            .exec
            .execute(&Block {
                id,
                parent_id: header.parent_id(),
                header,
                body,
            })
            .map_err(|e| AdapterError::Exec(number, e))?;
        self.head = number;
        self.checker.record(number, own);
        Ok(self.checker.check(&header.delayed)?)
    }

    /// Read what the consensus node has finalized since our head and run it. Call again on a timer.
    pub fn pump(&mut self, ledger: &Ledger) -> Result<Pumped, AdapterError<E::Error>> {
        let mut out = Pumped::default();
        for (id, h) in ledger.chain_after(Head::Finalized, self.head)? {
            let body = ledger.body(h.body_id)?;
            let c = self.on_finalized(id, &h, &body)?;
            out.executed += 1;
            out.verified += u64::try_from(c.verified.len()).unwrap_or(u64::MAX);
        }
        Ok(out)
    }
}
