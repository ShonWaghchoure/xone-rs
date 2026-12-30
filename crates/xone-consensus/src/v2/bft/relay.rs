use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256};

pub const RELAY_ROUNDS_AHEAD: u64 = 10;

#[derive(Debug, Default)]
pub struct Relayed {
    rounds: BTreeMap<u64, BTreeMap<(Address, u64), B256>>,
}

impl Relayed {
    pub(super) fn admit(
        &mut self,
        current: u64,
        round: u64,
        signer: Address,
        scope: u64,
        msg: &[u8],
    ) -> bool {
        self.rounds = self.rounds.split_off(&current);
        if round < current || round > current.saturating_add(RELAY_ROUNDS_AHEAD) {
            return false;
        }
        let hash = keccak256(msg);
        *self
            .rounds
            .entry(round)
            .or_default()
            .entry((signer, scope))
            .or_insert(hash)
            == hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(r: &Relayed) -> usize {
        r.rounds.values().map(BTreeMap::len).sum()
    }

    #[test]
    fn one_message_per_signer_round_and_scope() {
        let mut r = Relayed::default();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        assert!(r.admit(5, 5, a, 450, b"x"));
        assert!(r.admit(5, 5, a, 450, b"x"), "the same message again");
        assert!(!r.admit(5, 5, a, 450, b"y"));
        assert!(r.admit(5, 5, b, 450, b"y"), "another signer");
        assert!(r.admit(5, 6, a, 450, b"y"), "another round");
        assert!(r.admit(5, 5, a, 1350, b"y"), "another scope");
    }

    #[test]
    fn the_window_bounds_what_one_signer_can_fill() {
        let mut r = Relayed::default();
        let a = Address::repeat_byte(1);
        for i in 0..10_000u64 {
            r.admit(5, i, a, 0, &i.to_be_bytes());
            r.admit(5, 5, a, 0, &i.to_be_bytes());
        }
        assert_eq!(held(&r), 11);
        assert!(!r.admit(5, 4, a, 0, b"old"));
        assert!(!r.admit(5, 16, a, 0, b"far"));
        assert!(r.admit(14, 24, a, 0, b"edge"));
        assert_eq!(held(&r), 3, "rounds 14, 15 and 24");
        assert!(!r.admit(u64::MAX, 24, a, 0, b"late"));
        assert_eq!(held(&r), 0);
    }
}
