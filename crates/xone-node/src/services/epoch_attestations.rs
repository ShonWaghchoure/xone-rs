//! Option B epoch attestations that peers send over `0xe5`, for the epoch prover.
//!
//! Only an attestation whose signature verifies under the epoch's committed key leaves is stored, so
//! a peer can neither replace an honest one nor add entries beyond the roster. One that comes
//! before this node recorded the epoch cannot be checked yet, and one of a peer that sent too many
//! bad ones is not checked at once; both wait in a queue bounded in bytes.
//! Gossip acceptance is not the test here: a valid attestation can come in a chunk that gossip
//! dropped as a duplicate or over budget.

use alloy_primitives::{Address, B256};
use std::collections::{BTreeMap, VecDeque};
use xone_consensus::v2::pq_keys_root::ActiveKeyLeaf;
use xone_net::rlpx::PeerId;

/// Epochs held at once; the oldest goes first. Only epochs this node committed itself are held.
const EPOCHS: usize = 16;
/// Signature bytes that wait for their epoch, all peers together. One peer may relay the
/// attestations of a whole roster (128 of ML-DSA-65: 0.4 MiB).
const EARLY_BYTES: usize = 4 << 20;
/// The share of one peer in [`EARLY_BYTES`].
const EARLY_PEER_BYTES: usize = 1 << 20;

/// One attestation as it came off the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub epoch: u64,
    pub candidate: Address,
    pub scheme_id: u16,
    pub signature: Vec<u8>,
}

impl Attestation {
    /// Whether the signature has the exact length of its scheme.
    fn sized(&self) -> bool {
        xone_primitives::pq_scheme::scheme(self.scheme_id)
            .is_some_and(|s| s.signature == self.signature.len())
    }
}

/// Verified signatures by candidate.
pub type Signatures = BTreeMap<Address, Vec<u8>>;

/// What the attestations of one committed epoch are checked against, and those that passed.
struct Open {
    last_block_hash: B256,
    digest: B256,
    leaves: Vec<ActiveKeyLeaf>,
    /// The leaf a leanSig `0x0017` attestation of this epoch must use (`1 + 4 * (round_last - r0) +
    /// 3`); `None` refuses every leanSig attestation.
    leansig_leaf: Option<u32>,
    verified: Signatures,
}

#[derive(Default)]
pub struct EpochAttestations {
    epochs: BTreeMap<u64, Open>,
    /// Sender and attestation not checked yet, oldest first.
    early: VecDeque<(PeerId, Attestation)>,
    /// Signature bytes in [`Self::early`], and those of each peer in it.
    early_total_bytes: usize,
    early_peer_bytes: BTreeMap<PeerId, usize>,
}

impl EpochAttestations {
    /// Whether `epoch` is open for the chain that ends in `last_block_hash`.
    pub fn is_open(&self, epoch: u64, last_block_hash: B256) -> bool {
        self.epochs
            .get(&epoch)
            .is_some_and(|o| o.last_block_hash == last_block_hash)
    }

    /// Whether [`Self::open`] would keep `epoch`: it is not older than all of a full set.
    pub fn has_room(&self, epoch: u64) -> bool {
        self.epochs.len() < EPOCHS || self.epochs.keys().next().is_some_and(|e| *e <= epoch)
    }

    /// Whether an attestation for `epoch` waits.
    #[cfg(test)]
    pub fn waiting(&self, epoch: u64) -> bool {
        self.early.iter().any(|(_, a)| a.epoch == epoch)
    }

    /// Takes all that wait, oldest first. Those not checked now go back with [`Self::put_back`].
    pub fn take_waiting(&mut self) -> VecDeque<(PeerId, Attestation)> {
        self.early_total_bytes = 0;
        self.early_peer_bytes.clear();
        std::mem::take(&mut self.early)
    }

    /// Puts back a part of what [`Self::take_waiting`] gave, so within the bounds and in order.
    pub fn put_back(&mut self, waiting: VecDeque<(PeerId, Attestation)>) {
        self.early = waiting;
        self.early_total_bytes = 0;
        self.early_peer_bytes.clear();
        for i in 0..self.early.len() {
            let (p, size) = {
                let (p, a) = &self.early[i];
                (*p, a.signature.len())
            };
            self.count_early(p, size);
        }
    }

    fn count_early(&mut self, peer: PeerId, size: usize) {
        self.early_total_bytes += size;
        *self.early_peer_bytes.entry(peer).or_default() += size;
    }

    /// Drops the entry at `i` and its bytes from the counts.
    fn drop_early(&mut self, i: usize) {
        let Some((peer, a)) = self.early.remove(i) else {
            return;
        };
        let size = a.signature.len();
        self.early_total_bytes -= size;
        if let Some(n) = self.early_peer_bytes.get_mut(&peer) {
            *n -= size;
            if *n == 0 {
                self.early_peer_bytes.remove(&peer);
            }
        }
    }

    /// Opens a committed epoch. `leaves` is empty when the key leaves cannot be read: then nothing
    /// verifies.
    pub fn open(
        &mut self,
        epoch: u64,
        last_block_hash: B256,
        digest: B256,
        leaves: Vec<ActiveKeyLeaf>,
        leansig_leaf: Option<u32>,
    ) {
        let verified = BTreeMap::new();
        let open = Open {
            last_block_hash,
            digest,
            leaves,
            leansig_leaf,
            verified,
        };
        self.epochs.insert(epoch, open);
        while self.epochs.len() > EPOCHS {
            self.epochs.pop_first();
        }
    }

    /// Stores `a` when its epoch is open, nothing is stored for its candidate and it verifies.
    /// Returns whether its signature is good, `None` when that was not checked.
    pub fn add(&mut self, a: Attestation) -> Option<bool> {
        let open = self.epochs.get_mut(&a.epoch)?;
        if open.verified.contains_key(&a.candidate) || !a.sized() {
            return None;
        }
        let leaf = open
            .leaves
            .iter()
            .find(|l| l.candidate == a.candidate && l.scheme_id == a.scheme_id)?;
        let ok = if leaf.scheme_id == xone_evm::pq_leansig::SCHEME_ID {
            open.leansig_leaf.is_some_and(|want| {
                xone_evm::pq_leansig::signature_leaf(&a.signature) == Some(want)
                    && xone_evm::pq_leansig::verify(
                        &leaf.active_pk,
                        open.digest.as_slice(),
                        &a.signature,
                    )
            })
        } else {
            xone_evm::precompiles::pq_devnet_verify(
                leaf.scheme_id,
                &leaf.active_pk,
                open.digest.as_slice(),
                &a.signature,
            )
        };
        if ok {
            open.verified.insert(a.candidate, a.signature);
        }
        Some(ok)
    }

    /// Keeps `a` until it can be checked. A peer over its share loses its own oldest entries. When
    /// the queue is full the peer that holds the most loses its oldest, so that several peers
    /// together do not push out the few entries of an honest one.
    pub fn keep_early(&mut self, peer: PeerId, a: Attestation) {
        if !a.sized() || a.signature.len() > EARLY_PEER_BYTES {
            return;
        }
        // the same one from another peer is kept too: the first may be pushed out by its sender's junk
        if self.early.iter().any(|(p, b)| *p == peer && *b == a) {
            return;
        }
        let size = a.signature.len();
        while self.early_peer_bytes.get(&peer).copied().unwrap_or(0) + size > EARLY_PEER_BYTES {
            let Some(i) = self.early.iter().position(|(p, _)| *p == peer) else {
                break;
            };
            self.drop_early(i);
        }
        while self.early_total_bytes + size > EARLY_BYTES {
            // on a tie the last peer in order, as before
            let most = self
                .early_peer_bytes
                .iter()
                .max_by_key(|(_, n)| **n)
                .map(|(p, _)| *p);
            let Some(i) = self.early.iter().position(|(p, _)| Some(*p) == most) else {
                break;
            };
            self.drop_early(i);
        }
        self.early.push_back((peer, a));
        self.count_early(peer, size);
    }

    #[cfg(test)]
    fn early_bytes(&self, of: Option<PeerId>) -> usize {
        let theirs = self
            .early
            .iter()
            .filter(|(p, _)| of.is_none_or(|o| o == *p));
        theirs.map(|(_, a)| a.signature.len()).sum()
    }

    /// The key leaves, the signed digest and the verified signatures of an open epoch.
    pub fn verified(&self, epoch: u64) -> Option<(&[ActiveKeyLeaf], &Signatures)> {
        self.epochs
            .get(&epoch)
            .map(|o| (o.leaves.as_slice(), &o.verified))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use xone_consensus::v2::hybrid::PqKey;

    const HONEST: PeerId = PeerId::repeat_byte(1);
    const BAD: PeerId = PeerId::repeat_byte(2);
    const DIGEST: B256 = B256::repeat_byte(7);
    const LAST: B256 = B256::repeat_byte(8);

    fn key(i: u8) -> PqKey {
        PqKey::from_seed(&[i; 32])
    }

    fn leaves(n: u8) -> Vec<ActiveKeyLeaf> {
        (1..=n)
            .map(|i| ActiveKeyLeaf {
                candidate: Address::repeat_byte(i),
                scheme_id: key(i).id(),
                active_pk: key(i).public_key().to_vec(),
            })
            .collect()
    }

    fn signed(epoch: u64, i: u8) -> Attestation {
        Attestation {
            epoch,
            candidate: Address::repeat_byte(i),
            scheme_id: key(i).id(),
            signature: key(i).sign(DIGEST.as_slice()).unwrap(),
        }
    }

    /// The right length for the scheme, but not a signature.
    fn junk(epoch: u64, candidate: Address, fill: u8) -> Attestation {
        Attestation {
            epoch,
            candidate,
            // the id of key(1), without making the key again for every call
            scheme_id: xone_consensus::v2::hybrid::ML_DSA_65,
            signature: vec![fill; 3_309],
        }
    }

    /// Opens `epoch` and checks what waits for it, as the follower does.
    fn open_and_check(e: &mut EpochAttestations, epoch: u64, leaves: Vec<ActiveKeyLeaf>) {
        e.open(epoch, LAST, DIGEST, leaves, None);
        let (now, later) = e
            .take_waiting()
            .into_iter()
            .partition::<VecDeque<_>, _>(|(_, a)| a.epoch == epoch);
        e.put_back(later);
        for (_, a) in now {
            e.add(a);
        }
    }

    fn held(e: &EpochAttestations, epoch: u64) -> usize {
        e.verified(epoch).map_or(0, |v| v.1.len())
    }

    /// A leanSig attestation counts only at the epoch's attestation leaf, and not at all when that
    /// leaf is unknown.
    #[test]
    fn a_leansig_attestation_counts_at_its_leaf_only() {
        let mut secret = [0x61u8; 40];
        secret[32..36].copy_from_slice(&0u32.to_be_bytes());
        secret[36..40].copy_from_slice(&4_000u32.to_be_bytes());
        let mut k = xone_consensus::v2::hybrid::LeanSigKey::from_secret(&secret).unwrap();
        let leaf = vec![ActiveKeyLeaf {
            candidate: Address::repeat_byte(1),
            scheme_id: xone_evm::pq_leansig::SCHEME_ID,
            active_pk: k.public_key().to_vec(),
        }];
        let at = |l: u32, k: &mut xone_consensus::v2::hybrid::LeanSigKey| Attestation {
            epoch: 5,
            candidate: Address::repeat_byte(1),
            scheme_id: xone_evm::pq_leansig::SCHEME_ID,
            signature: k.sign_attestation(l, &DIGEST).unwrap(),
        };
        let (a8, a12) = (at(8, &mut k), at(12, &mut k));
        let mut e = EpochAttestations::default();
        e.open(5, LAST, DIGEST, leaf.clone(), None);
        assert_eq!(e.add(a12.clone()), Some(false), "no leaf known");
        let mut e = EpochAttestations::default();
        e.open(5, LAST, DIGEST, leaf, Some(12));
        assert_eq!(e.add(a8), Some(false), "another round's leaf");
        assert_eq!(e.add(a12), Some(true));
    }

    /// Junk neither replaces a verified attestation nor takes the place of one that comes later.
    #[test]
    fn junk_does_not_displace_an_honest_attestation() {
        let mut e = EpochAttestations::default();
        e.open(5, LAST, DIGEST, leaves(3), None);
        assert_eq!(e.add(signed(5, 1)), Some(true));
        assert_ne!(e.add(junk(5, Address::repeat_byte(1), 0)), Some(true));
        assert_ne!(e.add(junk(5, Address::repeat_byte(2), 0)), Some(true));
        assert_eq!(e.add(signed(5, 2)), Some(true));
        for i in 0..200_u64 {
            let stranger = Address::from_word(B256::from(alloy_primitives::U256::from(i + 1000)));
            assert_ne!(e.add(junk(5, stranger, 0)), Some(true));
        }
        let (_, v) = e.verified(5).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[&Address::repeat_byte(1)], signed(5, 1).signature);
    }

    /// Attestations that came before the epoch count once it is open. The junk of one peer pushes
    /// out only its own, and junk for the same candidate does not hide the honest one.
    #[test]
    fn early_attestations_wait_within_a_byte_bound() {
        let mut e = EpochAttestations::default();
        e.keep_early(BAD, junk(5, Address::repeat_byte(1), 0));
        for i in 1..=3 {
            e.keep_early(HONEST, signed(5, i));
        }
        for i in 0..2_000_u64 {
            let c = Address::from_word(B256::from(alloy_primitives::U256::from(i + 1000)));
            e.keep_early(BAD, junk(5, c, 0));
        }
        assert!(e.early_bytes(Some(BAD)) <= 1 << 20);
        assert_eq!(e.early_bytes(Some(HONEST)), 3 * 3_309);
        for p in 10..30_u8 {
            for i in 0..400_u64 {
                let c = Address::from_word(B256::from(alloy_primitives::U256::from(i)));
                e.keep_early(PeerId::repeat_byte(p), junk(6, c, p));
            }
        }
        assert!(e.early_bytes(None) <= 4 << 20);
        assert_eq!(
            e.early_bytes(Some(HONEST)),
            3 * 3_309,
            "pushed out by other peers"
        );

        // a copy sent first and then pushed out by its sender does not cost the honest one
        let mut e = EpochAttestations::default();
        e.keep_early(BAD, signed(5, 1));
        e.keep_early(HONEST, signed(5, 1));
        for i in 0..400_u64 {
            let c = Address::from_word(B256::from(alloy_primitives::U256::from(i + 1000)));
            e.keep_early(BAD, junk(5, c, 0));
        }
        open_and_check(&mut e, 5, leaves(1));
        assert_eq!(held(&e, 5), 1);

        let mut e = EpochAttestations::default();
        e.keep_early(BAD, junk(5, Address::repeat_byte(1), 0));
        e.keep_early(HONEST, signed(5, 1));
        e.keep_early(HONEST, signed(6, 2));
        assert!(e.waiting(5) && !e.waiting(4));
        open_and_check(&mut e, 5, leaves(3));
        assert_eq!(held(&e, 5), 1);
        assert!(!e.waiting(5) && e.waiting(6));
    }

    /// A signature that has not the length of its scheme is not kept anywhere.
    #[test]
    fn a_signature_of_the_wrong_length_is_dropped() {
        let mut e = EpochAttestations::default();
        let mut a = signed(5, 1);
        a.signature.push(0);
        e.keep_early(HONEST, a.clone());
        assert!(!e.waiting(5));
        e.open(5, LAST, DIGEST, leaves(1), None);
        assert_ne!(e.add(a), Some(true));
    }

    /// 16 epochs are held, the newest ones, and a reorg opens an epoch again from nothing.
    #[test]
    fn the_oldest_epoch_goes_first_and_a_reorg_starts_over() {
        let mut e = EpochAttestations::default();
        for epoch in 1..=17 {
            assert!(e.has_room(epoch));
            e.open(epoch, LAST, DIGEST, leaves(1), None);
        }
        assert!(!e.is_open(1, LAST) && e.is_open(2, LAST) && e.is_open(17, LAST));
        assert!(!e.has_room(1));
        assert_eq!(e.add(signed(17, 1)), Some(true));
        assert!(!e.is_open(17, B256::ZERO));
        e.open(17, B256::ZERO, DIGEST, leaves(1), None);
        assert_eq!(held(&e, 17), 0);
    }
}
