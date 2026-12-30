use std::{
    collections::{BTreeMap, HashSet},
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256};
use xone_consensus::v2::{bft::Bft, cert::Scheme};
use xone_sync::chain::side_prune::SIDE_PRUNE_STEP;

use super::core::{Core, CoreError};

const VOTERS_KEPT: usize = 1024;
const START_STEPS: usize = 64;
const START_TIME: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Named {
    votes: BTreeMap<Address, (u64, B256)>,
    qc: Option<B256>,
}

#[derive(Default)]
pub struct SidesNamed(Mutex<Named>);

impl SidesNamed {
    pub(super) fn note<S: Scheme>(&self, bft: &Bft<S>, vote: Option<(u64, B256)>) {
        let mut n = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if bft.initialized() {
            n.qc = Some(bft.highest_qc().proposed_block_info.hash);
        }
        let Some((round, hash)) = vote.filter(|_| bft.verified()) else {
            return;
        };
        for (voter, v) in bft.votes_at(round) {
            if v.proposed_block_info.hash == hash {
                n.vote(*voter, round, hash);
            }
        }
    }

    fn hashes(&self) -> Option<HashSet<B256>> {
        let n = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let qc = n.qc?;
        Some(
            n.votes
                .values()
                .map(|(_, hash)| *hash)
                .chain([qc])
                .collect(),
        )
    }
}

impl Named {
    fn vote(&mut self, voter: Address, round: u64, hash: B256) {
        if self.votes.get(&voter).is_some_and(|(r, _)| *r > round) {
            return;
        }
        self.votes.insert(voter, (round, hash));
        if self.votes.len() > VOTERS_KEPT {
            let oldest = self.votes.iter().min_by_key(|(_, (r, _))| *r);
            if let Some(a) = oldest.map(|(a, _)| *a) {
                self.votes.remove(&a);
            }
        }
    }
}

impl Core {
    pub(super) fn prune_sides(
        &self,
        stored: Option<B256>,
        wait: bool,
    ) -> Result<Option<usize>, CoreError> {
        if self.spec.ethereum_rules {
            return Ok(Some(0));
        }
        let needed = self.sides_named.hashes().map(|mut n| {
            n.extend(stored);
            n.extend(self.siblings_waiting());
            n
        });
        Ok(self
            .chain
            .prune_sides(needed.as_ref(), SIDE_PRUNE_STEP, wait)?)
    }

    pub(super) fn prune_sides_at_start(&self) -> Result<usize, CoreError> {
        let since = Instant::now();
        let mut gone = 0;
        for _ in 0..START_STEPS {
            let n = self.prune_sides(None, true)?.unwrap_or(0);
            gone += n;
            if n < SIDE_PRUNE_STEP || since.elapsed() > START_TIME {
                break;
            }
        }
        Ok(gone)
    }
}

#[cfg(test)]
pub(super) mod tests;
