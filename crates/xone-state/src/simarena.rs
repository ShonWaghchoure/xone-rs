//! A bounded Merkle arena for one simulation request (`eth_simulateV1`).
//!
//! The arena is a [`StateTrie::scratch`] copy placed at the anchor block of the simulation. It
//! moves forward with every simulated block, so the nodes and branch references (RLP or hash)
//! of earlier simulated blocks stay in memory, and a change clears the references only along
//! the path it walks. The root of one simulated block is computed on a scratch copy of the
//! arena with that block's own diff, so its work follows that block's writes, not the writes
//! of all earlier simulated blocks. Nothing is written back: the arena is dropped with the
//! request.

use alloy_primitives::B256;

use crate::{Missing, StateDiff, StateTrie};

/// Bytes of nodes an arena may hold for itself before the simulation drops it and computes
/// the remaining roots from the full merged overlay.
pub const SIMULATION_ARENA_BYTES: usize = 64 << 20;

/// Trie nodes of one simulation anchor, kept across the simulated blocks of one request.
pub trait SimulationArena {
    /// The root of the arena state with `diff` on top. The arena itself does not change.
    fn root_over(&mut self, diff: &StateDiff) -> Result<B256, Missing>;
    /// Moves the arena state forward by `diff`.
    fn apply(&mut self, diff: &StateDiff) -> Result<(), Missing>;
    /// Approximate bytes of the nodes only this arena holds.
    fn owned_bytes(&self) -> usize;
}

/// [`SimulationArena`] on a scratch copy of the incremental state trie.
pub struct TrieArena {
    trie: StateTrie,
}

impl TrieArena {
    pub fn new(trie: StateTrie) -> Self {
        Self { trie }
    }

    fn sound(&self) -> Result<(), Missing> {
        match self.trie.fault().cloned() {
            Some(f) => Err(f.into()),
            None => Ok(()),
        }
    }
}

impl SimulationArena for TrieArena {
    fn root_over(&mut self, diff: &StateDiff) -> Result<B256, Missing> {
        let h = diff.hashed();
        let mut t = self.trie.scratch();
        let root = t.root_after(&h.accounts, &h.storage, &h.wiped);
        let fault = t.fault().cloned();
        drop(t);
        fault.map_or(Ok(root), |f| Err(f.into()))
    }

    fn apply(&mut self, diff: &StateDiff) -> Result<(), Missing> {
        let h = diff.hashed();
        self.trie.root_after(&h.accounts, &h.storage, &h.wiped);
        self.sound()
    }

    fn owned_bytes(&self) -> usize {
        self.trie.owned_bytes()
    }
}
