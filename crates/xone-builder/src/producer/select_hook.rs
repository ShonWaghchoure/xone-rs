//! A hook that can skip transactions while a block is filled. With no selector nothing changes:
//! the caller does not wrap the commit.
//!
//! The crate has no clock, so the caller says when the time budget is over (`expired`). After that
//! the selector is not called again and the fill goes on with the default fee order. Special
//! transactions (sign and randomize) are never offered to the selector, so a selector cannot
//! stop a validator from signing.

use crate::{producer::build::Commit, txpool::PoolTx};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxDecision {
    Take,
    /// Leave the transaction out; the rest of its sender's queue (higher nonces) goes too.
    Skip,
}

pub trait TxSelector: Send {
    fn evaluate(&mut self, tx: &PoolTx) -> TxDecision;
    /// A transaction this selector let through was executed and took `gas`.
    fn on_selected(&mut self, _tx: &PoolTx, _gas: u64) {}
}

/// `commit` with `sel` in front of it. `timed_out` is set once `expired` first returns true.
pub fn hook<'a>(
    sel: &'a mut dyn TxSelector,
    expired: &'a mut dyn FnMut() -> bool,
    timed_out: &'a mut bool,
    xdc: bool,
    mut commit: impl FnMut(&PoolTx) -> Commit + 'a,
) -> impl FnMut(&PoolTx) -> Commit + 'a {
    move |t| {
        if (xdc && t.is_special()) || *timed_out {
            return commit(t);
        }
        if expired() {
            *timed_out = true;
            return commit(t);
        }
        if sel.evaluate(t) == TxDecision::Skip {
            return Commit::Invalid;
        }
        let c = commit(t);
        if let Commit::Used(g) = c {
            sel.on_selected(t, g);
        }
        c
    }
}
