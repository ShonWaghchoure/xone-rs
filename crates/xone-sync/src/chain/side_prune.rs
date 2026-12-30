use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashSet},
    sync::TryLockError,
};

use alloy_primitives::{Address, B256};
use xone_primitives::Header;

use super::{Chain, HeaderCheck};
use crate::{
    executor::BlockExecutor,
    store::{Store, StoreError},
};

pub const SIDE_SERVE_DEPTH: u64 = 64;
pub const SIDES_PER_HEIGHT: usize = 128;
pub const SIDES_KEPT: usize = 512;
pub const SIDE_PRUNE_STEP: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct SideRules<'a> {
    pub head: u64,
    pub committed: Option<u64>,
    pub unwind_floor: u64,
    pub v2_switch: Option<u64>,
    pub needed: Option<&'a HashSet<B256>>,
}

impl SideRules<'_> {
    pub fn settled(&self) -> u64 {
        self.committed
            .map_or(self.unwind_floor, |c| c.max(self.unwind_floor))
            .min(self.head)
    }

    fn surplus(&self, sides: &[(B256, &Header, bool)], max: usize) -> Vec<B256> {
        let settled = self.settled();
        let floor = settled.saturating_sub(SIDE_SERVE_DEPTH);
        let mut old: Vec<(u64, B256)> = sides
            .iter()
            .filter(|(_, h, _)| h.number <= floor)
            .map(|(hash, h, _)| (h.number, *hash))
            .collect();
        old.sort_unstable();
        let mut gone: Vec<B256> = old.into_iter().map(|(_, hash)| hash).take(max).collect();
        let (Some(needed), Some(switch)) = (self.needed, self.v2_switch) else {
            return gone;
        };
        if gone.len() == max {
            return gone;
        }
        let mut heights: BTreeMap<u64, Vec<(B256, &Header)>> = BTreeMap::new();
        for (hash, h, _) in sides
            .iter()
            .filter(|(_, h, executed)| *executed && h.number > floor.max(switch))
        {
            heights.entry(h.number).or_default().push((*hash, h));
        }
        for at in heights.values_mut() {
            let over = spare(at, at.len().saturating_sub(SIDES_PER_HEIGHT), needed);
            at.retain(|(hash, _)| !over.contains(hash));
            gone.extend(over);
        }
        let kept: usize = heights.values().map(Vec::len).sum();
        let over = kept.saturating_sub(SIDES_KEPT);
        let open = heights.split_off(&settled.saturating_add(1));
        let mut settled: Vec<(u64, B256)> = heights
            .into_iter()
            .flat_map(|(n, at)| at.into_iter().map(move |(hash, _)| (n, hash)))
            .collect();
        settled.sort_unstable();
        gone.extend(settled.iter().take(over).map(|(_, hash)| *hash));
        let open: Vec<(B256, &Header)> = open.into_values().flatten().collect();
        gone.extend(spare(&open, over.saturating_sub(settled.len()), needed));
        gone.truncate(max);
        gone
    }
}

fn spare(from: &[(B256, &Header)], count: usize, needed: &HashSet<B256>) -> HashSet<B256> {
    let mut out = HashSet::new();
    if count == 0 {
        return out;
    }
    let mut leaders: BTreeMap<Address, Vec<(u64, B256)>> = BTreeMap::new();
    for (hash, h) in from {
        leaders
            .entry(h.coinbase)
            .or_default()
            .push((h.v2_or_v3_round().unwrap_or(0), *hash));
    }
    for own in leaders.values_mut() {
        own.sort_unstable();
    }
    while out.len() < count {
        let most = leaders
            .values_mut()
            .filter_map(|own| {
                let older = own.len().saturating_sub(1);
                let at = own
                    .iter()
                    .take(older)
                    .position(|(_, hash)| !needed.contains(hash))?;
                Some((own.len(), Reverse(own[at]), at, own))
            })
            .max_by_key(|(held, oldest, _, _)| (*held, *oldest));
        let Some((_, _, at, own)) = most else {
            break;
        };
        out.insert(own.remove(at).1);
    }
    out
}

impl<S: Store + Send + Sync + 'static, E: BlockExecutor, H: HeaderCheck> Chain<S, E, H> {
    pub fn prune_sides(
        &self,
        needed: Option<&HashSet<B256>>,
        max: usize,
        wait: bool,
    ) -> Result<Option<usize>, StoreError> {
        let _import = if wait {
            self.lock_import()
        } else {
            match self.import.try_lock() {
                Ok(g) => g,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => return Ok(None),
            }
        };
        if wait {
            self.flush_pipeline()?;
        } else if self
            .started_pipeline()
            .is_some_and(|p| p.inflight_header().is_some())
        {
            return Ok(None);
        }
        let surplus = |s: &S| {
            if s.side_count() == 0 {
                return Vec::new();
            }
            SideRules {
                head: s.head().0,
                committed: s.committed().map(|l| l.number),
                unwind_floor: s.unwind_floor(),
                v2_switch: self.spec.xdpos.v2.as_ref().map(|v| v.switch_block),
                needed,
            }
            .surplus(&s.sides(), max)
        };
        let gone = if wait {
            surplus(&self.rd())
        } else {
            let Some(gone) = self.try_with_store(surplus) else {
                return Ok(None);
            };
            gone
        };
        if gone.is_empty() {
            return Ok(Some(0));
        }
        if wait {
            self.wr().drop_sides(&gone)?;
        } else {
            let Some(mut w) = self.try_wr() else {
                return Ok(None);
            };
            w.drop_sides(&gone)?;
        }
        Ok(Some(gone.len()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use proptest::prelude::*;
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};

    fn header(number: u64, leader: u8, round: u64) -> Header {
        let quorum_cert = QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::ZERO,
                round: 0,
                number: number - 1,
            },
            signatures: vec![],
            gap_number: 0,
        };
        Header {
            number,
            coinbase: Address::repeat_byte(leader),
            extra_data: ExtraFieldsV2 { round, quorum_cert }.encode_extra().into(),
            ..Header::default()
        }
    }

    fn gone(headers: &[Header], rules: &SideRules<'_>, max: usize) -> Vec<Header> {
        let sides: Vec<_> = headers.iter().map(|h| (h.hash(), h, true)).collect();
        let hashes = rules.surplus(&sides, max);
        let unique: HashSet<_> = hashes.iter().collect();
        assert_eq!(unique.len(), hashes.len());
        hashes
            .iter()
            .map(|x| headers.iter().find(|h| h.hash() == *x).unwrap().clone())
            .collect()
    }

    fn rules(needed: Option<&HashSet<B256>>) -> SideRules<'_> {
        SideRules {
            head: 1000,
            committed: Some(998),
            unwind_floor: 0,
            v2_switch: Some(0),
            needed,
        }
    }

    #[test]
    fn a_block_goes_only_once_it_is_settled_and_out_of_the_serving_depth() {
        let all: Vec<Header> = (900..=1001).map(|n| header(n, 1, n)).collect();
        let last = |r: &SideRules<'_>| gone(&all, r, 1000).iter().map(|h| h.number).max();
        let r = rules(None);
        assert_eq!(last(&r), Some(998 - SIDE_SERVE_DEPTH));
        let halted = SideRules {
            committed: Some(970),
            ..r
        };
        assert_eq!(last(&halted), Some(970 - SIDE_SERVE_DEPTH));
        let replaying = SideRules { head: 980, ..r };
        assert_eq!(last(&replaying), Some(980 - SIDE_SERVE_DEPTH));
        let uncommitted = SideRules {
            committed: None,
            v2_switch: None,
            ..r
        };
        assert_eq!(last(&uncommitted), None);
        let window = SideRules {
            unwind_floor: 975,
            ..uncommitted
        };
        assert_eq!(last(&window), Some(975 - SIDE_SERVE_DEPTH));
        let first: Vec<u64> = gone(&all, &r, 3).iter().map(|h| h.number).collect();
        assert_eq!(first, [900, 901, 902]);
    }

    #[test]
    fn a_flood_of_one_leader_takes_no_place_of_another_and_not_the_needed_block() {
        let mut all: Vec<Header> = (1..=100).map(|l| header(1000, l, u64::from(l))).collect();
        let voted = header(1000, 200, 101);
        all.push(voted.clone());
        all.extend((0..400).map(|k| header(1000, 200, 200 + k)));
        let needed = HashSet::from([voted.hash()]);
        let out = gone(&all, &rules(Some(&needed)), 1000);
        assert_eq!(all.len() - out.len(), SIDES_PER_HEIGHT);
        assert!(out.iter().all(|h| h.coinbase == voted.coinbase));
        assert!(!out.contains(&voted));
        assert!(!out.contains(all.last().unwrap()));
        assert!(gone(&all, &rules(None), 1000).is_empty());
    }

    #[test]
    fn the_newest_block_of_each_leader_stays_when_all_are_over_the_limit() {
        let all: Vec<Header> = (1..=200)
            .flat_map(|l| [header(1000, l, 1), header(1000, l, 2)])
            .collect();
        let none = HashSet::new();
        let out = gone(&all, &rules(Some(&none)), 1000);
        assert_eq!(out.len(), 200);
        assert!(out.iter().all(|h| h.v2_or_v3_round().unwrap() == 1));
    }

    #[test]
    fn the_total_takes_settled_blocks_first() {
        let all: Vec<Header> = (990..=1000)
            .flat_map(|n| (0..100u8).map(move |k| header(n, 1 + k % 50, n * 10 + u64::from(k))))
            .collect();
        let none = HashSet::new();
        let out = gone(&all, &rules(Some(&none)), 5000);
        assert_eq!(all.len() - out.len(), SIDES_KEPT);
        assert!(out.iter().all(|h| h.number <= 995));
        let halted = SideRules {
            committed: Some(989),
            ..rules(Some(&none))
        };
        assert_eq!(all.len() - gone(&all, &halted, 5000).len(), SIDES_KEPT);
    }

    #[test]
    fn a_block_at_or_below_the_switch_is_not_counted() {
        let all: Vec<Header> = (0..300).map(|k| header(1000, 1, k)).collect();
        let none = HashSet::new();
        let v1 = SideRules {
            committed: None,
            v2_switch: Some(1000),
            ..rules(Some(&none))
        };
        assert!(gone(&all, &v1, 1000).is_empty());
    }

    proptest! {
        #[test]
        fn the_limits_hold_and_no_needed_or_newest_block_goes(
            at in prop::collection::vec((995u64..1003, 1u8..12, 0u64..500), 1..900),
            marks in prop::collection::vec(any::<prop::sample::Index>(), 0..20),
        ) {
            let all: Vec<Header> = at
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(|(n, l, r)| header(n, l, r))
                .collect();
            let needed: HashSet<B256> = marks.iter().map(|m| m.get(&all).hash()).collect();
            let out = gone(&all, &rules(Some(&needed)), usize::MAX);
            let left: Vec<&Header> = all.iter().filter(|h| !out.contains(h)).collect();
            prop_assert!(left.len() <= SIDES_KEPT + needed.len());
            for n in 995..1003 {
                let here = left.iter().filter(|h| h.number == n).count();
                prop_assert!(here <= SIDES_PER_HEIGHT);
            }
            for h in out.iter().filter(|h| h.number > 998) {
                prop_assert!(!needed.contains(&h.hash()));
                prop_assert!(left.iter().any(|k| k.coinbase == h.coinbase
                    && k.number > 998
                    && k.v2_or_v3_round().unwrap() >= h.v2_or_v3_round().unwrap()));
            }
            if all.len() <= SIDES_PER_HEIGHT {
                prop_assert!(out.is_empty());
            }
        }
    }
}
