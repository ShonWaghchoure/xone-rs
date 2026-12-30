//! Devnet only (feature `pq-devnet`): hybrid ECDSA + ML-DSA-65 votes, timeouts, QC/TC and
//! proposer seal. Every entry refuses a chain spec without `pq_devnet`, which no named network sets,
//! and `bin/xone` does not enable the feature. Format and rules: `docs/pq/qc-format.md`; the lab
//! model is `labs/pq/src/qc.rs`.
//!
//! The PQ half is ML-DSA-65 unless the chain PQ policy row names `ecdsa+mldsa87`: then it is
//! ML-DSA-87 (4,627 B) and `M'` carries id `0x0003` ([`pq_id`], [`hybrid_sig`]); a key, signature
//! or certificate of the other size is refused before any verification.
//!
//! A hybrid signature is `r || s || v` (65 B) then ML-DSA-65 (3,309 B). Both parts sign
//! `M' = hybrid_message(domain, secp256k1, ML-DSA-65, preimage)` (secp256k1 over `keccak256(M')`),
//! with `preimage = u8(len(tag)) || tag || u64be(chain_id) || genesis_hash || payload` and the tags
//! `VoteV2`, `TimeoutV2`, `SealV2`. ECDSA recovers the signer (low-S as today); the PQ part is then
//! checked against that masternode's registered key. A masternode with no registered key signs as
//! today (65 bytes over today's digest); one with a key must sign hybrid. Any bad signature refuses
//! the certificate and a signer counts once, as in [`super::cert`].
//!
//! Kill switch (`docs/pq/proposals/validators-qc-tc.md` section 3.7): from the epoch whose
//! switch block is at or after the chain spec's `pqBackupSwitchBlock`, the vote and timeout key map
//! holds each validator's SLH-DSA-SHA2-128s backup commitment instead of its ML-DSA-65 key
//! ([`registry_keys`]). A vote or timeout then counts only as `r || s || v` (65 B), the revealed
//! backup key (32 B) and SLH-DSA-SHA2-128s (7,856 B) over `M'` with PQ id 4; the key must open the
//! registered commitment. ML-DSA-65 and ECDSA-only votes count for nothing in such an epoch, and a
//! validator without a backup has no counted vote. Seals stay ML-DSA-65.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use xone_chainspec::ChainSpec;
use xone_evm::precompiles::pq_devnet_verify;
use xone_primitives::pq_registry::{self, KeyState, Role, BACKUP_ALG, PQ_ROLE_REGISTRY_ADDRESS};
use xone_primitives::{Domain, QuorumCert, TimeoutCert, CLASSICAL_SIG};
use xone_state::StateRead;
use zeroize::Zeroizing;

use super::cert::{self, Scheme, Secp, TcContext};
use super::safety::Kind;
use super::Error;

/// ML-DSA-65, the only PQ id allowed for votes (SLH-DSA signs too slowly for a 2 s round).
pub const ML_DSA_65: u16 = 0x0002;
/// Bytes of one hybrid signature: 65 + 3,309.
pub const HYBRID_SIG: usize = CLASSICAL_SIG + 3_309;
/// V-B7: the signature bytes of a certificate are at most 108 hybrid signatures (the limits model).
pub const BYTE_CAP: usize = 108 * HYBRID_SIG;
/// leanSig (XMSS over KoalaBear), WP v0.6: the only consensus scheme from `pqLeanSigConsensusBlock`.
pub use xone_evm::pq_leansig::SCHEME_ID as LEANSIG;
/// Bytes of one leanSig consensus signature (`leaf_le4 || ssz`); no ECDSA half.
pub const LEANSIG_SIG: usize = xone_evm::pq_leansig::SIGNATURE_LEN;
/// V-B7 for leanSig epochs: 108 signatures.
pub const LEANSIG_BYTE_CAP: usize = 108 * LEANSIG_SIG;
/// leanSig as WP v0.6 writes it (Poseidon2, leaf `(round - r0') * 3 + type`): the only consensus
/// scheme from `pqLeanSigP2ConsensusBlock`. Same signature size as [`LEANSIG`].
pub use xone_evm::pq_leansig_p2::SCHEME_ID as LEANSIG_P2;
const _: () = assert!(xone_evm::pq_leansig_p2::SIGNATURE_LEN == LEANSIG_SIG);

/// The leanSig scheme an epoch signs consensus with: [`LEANSIG`] from `pqLeanSigConsensusBlock`,
/// [`LEANSIG_P2`] from `pqLeanSigP2ConsensusBlock`. Each has its own r0, from its own activation
/// switch block (activation rule 2), and its own leaf rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lean {
    /// `0x0017`: leaf `1 + 4 * (round - r0) + type`.
    V06,
    /// `0x0018`: leaf `(round - r0') * 3 + type`, leaf 0 excluded.
    P2,
}

impl Lean {
    /// The scheme of the epoch whose epoch-switch block is `switch`; `None` outside leanSig.
    pub fn of_window(spec: &ChainSpec, switch: u64) -> Option<Self> {
        if spec.is_pq_leansig_p2_consensus_window(switch) {
            Some(Self::P2)
        } else if spec.is_pq_leansig_consensus_window(switch) {
            Some(Self::V06)
        } else {
            None
        }
    }

    /// [`Self::of_window`] of the epoch whose pool gap block is `gap`.
    pub fn of_gap(spec: &ChainSpec, gap: u64) -> Option<Self> {
        Self::of_window(spec, gap.saturating_add(spec.xdpos.gap))
    }

    /// The registry scheme id.
    pub const fn id(self) -> u16 {
        match self {
            Self::V06 => LEANSIG,
            Self::P2 => LEANSIG_P2,
        }
    }

    /// The consensus leaf of `(round, msg_type)` from `origin`.
    pub fn leaf(self, round: u64, origin: u64, msg_type: u8) -> Option<u32> {
        match self {
            Self::V06 => xone_evm::pq_leansig::consensus_leaf(round, origin, msg_type),
            Self::P2 => xone_evm::pq_leansig_p2::consensus_leaf(round, origin, msg_type),
        }
    }

    /// Whether `sig` is a valid signature of this scheme of `msg` under `pk`.
    pub fn verify(self, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        match self {
            Self::V06 => xone_evm::pq_leansig::verify(pk, msg, sig),
            Self::P2 => xone_evm::pq_leansig_p2::verify(pk, msg, sig),
        }
    }

    /// Whether `sig` signs the consensus message of `(msg_type, hash)` at exactly its leaf.
    pub fn verify_consensus(
        self,
        pk: &[u8],
        chain_id: u64,
        at: (u64, u64),
        msg_type: u8,
        hash: &[u8; 32],
        sig: &[u8],
    ) -> bool {
        match self {
            Self::V06 => {
                xone_evm::pq_leansig::verify_consensus(pk, chain_id, at, msg_type, hash, sig)
            }
            Self::P2 => {
                xone_evm::pq_leansig_p2::verify_consensus(pk, chain_id, at, msg_type, hash, sig)
            }
        }
    }

    /// r0 named by header `h` when it is an epoch-switch block at or above this scheme's row.
    pub fn switch_origin(self, spec: &ChainSpec, h: &xone_primitives::Header) -> Option<u64> {
        match self {
            Self::V06 => super::epoch_switch::leansig_switch_origin(spec, h),
            Self::P2 => super::epoch_switch::leansig_p2_switch_origin(spec, h),
        }
    }
}

/// r0 of each chain id: the round from which leanSig leaves count. leanSig applies from the first
/// epoch-switch block whose number is at or above `pqLeanSigConsensusBlock` (the activation switch
/// block), and r0 is the round of that block's quorum certificate plus one ([`leansig_switch_origin`]):
/// the switch block's own round when no round timed out before it, and the same value for every
/// switch block proposed on that parent. The node records it when that block joins its canonical
/// chain and drops it on a reorg below it; before that block exists the node publishes the same
/// value from its tip, for the timeouts of the rounds that open the epoch. Unset, every
/// leanSig-epoch signature is refused.
// ponytail: one process-wide value per chain id, as the activation switch block is one per chain; pass
// it explicitly (verify_qc_at, verify_tc_at) where a caller holds it
static LEANSIG_ORIGIN: std::sync::RwLock<BTreeMap<(u64, Lean), u64>> =
    std::sync::RwLock::new(BTreeMap::new());

/// Sets (or clears, with `None`) r0 of `chain_id` ([`LEANSIG_ORIGIN`]) for `0x0017`.
pub fn set_leansig_origin(chain_id: u64, origin: Option<u64>) {
    set_lean_origin(chain_id, Lean::V06, origin);
}

/// Sets (or clears) r0 of `lane` on `chain_id`: each leanSig scheme counts its leaves from its own
/// activation switch block.
pub fn set_lean_origin(chain_id: u64, lane: Lean, origin: Option<u64>) {
    let mut m = LEANSIG_ORIGIN
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match origin {
        Some(o) => m.insert((chain_id, lane), o),
        None => m.remove(&(chain_id, lane)),
    };
}

/// r0 of `0x0017` on `chain_id`, if the node has recorded it ([`set_leansig_origin`]).
pub fn leansig_origin_of(chain_id: u64) -> Option<u64> {
    lean_origin_of(chain_id, Lean::V06)
}

/// r0 of `lane` on `chain_id`, if the node has recorded it ([`set_lean_origin`]).
pub fn lean_origin_of(chain_id: u64, lane: Lean) -> Option<u64> {
    LEANSIG_ORIGIN
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&(chain_id, lane))
        .copied()
}

pub use super::epoch_switch::leansig_switch_origin;

/// The leanSig decision for the seal of `h`, whose parent's epoch-switch block is `parent_switch`.
/// `None`: the epoch of `h` (the one its own switch block opens) is of an earlier family.
/// `Some(r0)`: a leanSig epoch; r0 is the activation switch block's own when `h` is that block,
/// else `recorded` or the node's record, and `Some(None)` refuses the seal (no r0 known).
pub fn seal_leansig(
    spec: &ChainSpec,
    h: &xone_primitives::Header,
    parent_switch: u64,
    recorded: Option<u64>,
) -> Option<Option<u64>> {
    seal_lean(spec, h, parent_switch, (recorded, None)).map(|s| s.origin)
}

/// The leanSig decision for a seal: the scheme of its epoch and the r0 its leaf counts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealLean {
    pub lane: Lean,
    /// `None` refuses the seal (no r0 known).
    pub origin: Option<u64>,
}

/// [`seal_leansig`] for both leanSig schemes: `recorded` is the caller's r0 of `0x0017` and of
/// `0x0018`. The block that opens the first epoch of a scheme names that scheme's r0 itself.
pub fn seal_lean(
    spec: &ChainSpec,
    h: &xone_primitives::Header,
    parent_switch: u64,
    (v06, p2): (Option<u64>, Option<u64>),
) -> Option<SealLean> {
    if !matches!(
        spec.pq_leansig_consensus_block,
        xone_chainspec::ForkBlock::At(_)
    ) {
        return None;
    }
    let Ok(own) = super::epoch_switch::seal_switch(spec, h, parent_switch) else {
        let lane = Lean::of_window(spec, parent_switch).unwrap_or(Lean::V06);
        return Some(SealLean { lane, origin: None });
    };
    let lane = Lean::of_window(spec, own)?;
    // on a chain born at v0.6 the V2 switch block is the row, yet it is the V1 block that ends the
    // old chain: the epoch that block 'switch + 1' opens is the activation epoch
    let parent_lane = Lean::of_window(spec, parent_switch)
        .filter(|_| spec.pq_v06_native_block != xone_chainspec::ForkBlock::At(parent_switch));
    let origin = if own == h.number && parent_lane != Some(lane) {
        lane.switch_origin(spec, h)
    } else {
        let recorded = match lane {
            Lean::V06 => v06,
            Lean::P2 => p2,
        };
        recorded.or_else(|| lean_origin_of(spec.chain_id, lane))
    };
    Some(SealLean { lane, origin })
}

/// The leanSig message type of a consensus domain: seal 0, vote 1, timeout 2.
fn leansig_type(domain: Domain) -> Option<u8> {
    match domain {
        Domain::SealV2 => Some(xone_evm::pq_leansig::MSG_SEAL),
        Domain::VoteV2 => Some(xone_evm::pq_leansig::MSG_VOTE),
        Domain::TimeoutV2 => Some(xone_evm::pq_leansig::MSG_TIMEOUT),
        _ => None,
    }
}

/// Whether `sig` is a leanSig `0x0017` signature of the registry entry `entry` (one or more keys,
/// as the epoch snapshot holds them) over the consensus message of `(msg_type, digest)` at exactly
/// the leaf of `(round, origin)`.
pub fn leansig_entry_verifies(
    spec: &ChainSpec,
    entry: &[u8],
    msg_type: u8,
    digest: &B256,
    at: (u64, u64),
    sig: &[u8],
) -> bool {
    lean_entry_verifies(spec, Lean::V06, entry, msg_type, digest, at, sig)
}

/// [`leansig_entry_verifies`] for the scheme `lane`.
pub fn lean_entry_verifies(
    spec: &ChainSpec,
    lane: Lean,
    entry: &[u8],
    msg_type: u8,
    digest: &B256,
    (round, origin): (u64, u64),
    sig: &[u8],
) -> bool {
    if sig.len() != LEANSIG_SIG || entry.is_empty() {
        return false;
    }
    super::pq_keys_root::split_candidate_keys(lane.id(), entry)
        .into_iter()
        .flatten()
        .any(|key| {
            lane.verify_consensus(
                key,
                spec.chain_id,
                (round, origin),
                msg_type,
                &digest.0,
                sig,
            )
        })
}

/// ML-DSA-87, the PQ id of the `ecdsa+mldsa87` policy pair (FIPS 204 category 5).
pub const ML_DSA_87: u16 = 0x0003;
/// Bytes of one ML-DSA-87 hybrid signature: 65 + 4,627.
pub const HYBRID_SIG_87: usize = CLASSICAL_SIG + 4_627;
/// V-B7 for the ML-DSA-87 pair: 108 ML-DSA-87 hybrid signatures.
pub const BYTE_CAP_87: usize = 108 * HYBRID_SIG_87;

/// The PQ id of the hybrid half on the chain of `spec`: [`ML_DSA_65`], or [`ML_DSA_87`] for an
/// `ecdsa+mldsa87` policy row. It is [`xone_evm::fees::hybrid_pq_id`], the one mapping that the
/// block author's recovery uses too. `None` for any other id: no role key is taken and no hybrid
/// signature counts on such a chain (the policy loader refuses every other pair).
pub fn pq_id(spec: &ChainSpec) -> Option<u16> {
    xone_evm::fees::hybrid_pq_id(spec)
}

/// Bytes of one hybrid signature on the chain of `spec` ([`HYBRID_SIG`] or [`HYBRID_SIG_87`]);
/// `None` where [`pq_id`] is `None`.
pub fn hybrid_sig(spec: &ChainSpec) -> Option<usize> {
    match pq_id(spec)? {
        ML_DSA_65 => Some(HYBRID_SIG),
        ML_DSA_87 => Some(HYBRID_SIG_87),
        _ => None,
    }
}
/// Bytes of one backup-family signature after the kill switch: 65 + the revealed 32-byte
/// SLH-DSA-SHA2-128s key + 7,856 (FIPS 205 Table 2).
pub const BACKUP_SIG: usize = CLASSICAL_SIG + 32 + 7_856;
/// The certificate byte cap of a backup-family epoch: 108 backup signatures.
pub const BACKUP_BYTE_CAP: usize = 108 * BACKUP_SIG;
/// The key-map value of a validator with a backup in a backup-family epoch: `BACKUP_ALG (u16 BE) || C`.
pub const BACKUP_ENTRY: usize = 2 + 32;

// the node's decode limits (`pq_limits`) are sized from the same item bytes
const _: () = assert!(HYBRID_SIG == xone_primitives::pq_limits::HYBRID_MLDSA65.sig_len);
const _: () = assert!(HYBRID_SIG_87 == xone_primitives::pq_limits::HYBRID_MLDSA87.sig_len);
const _: () = assert!(BACKUP_SIG == xone_primitives::pq_limits::BACKUP_SLH128S.sig_len);

/// The signature family that counts for votes and timeouts in one epoch. It is fixed by the chain
/// spec and the epoch index alone ([`Family::of_epoch`]), never read back from the shape of a key map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// ML-DSA-65 hybrid signatures ([`HYBRID_SIG`]), before the switch row.
    MlDsa,
    /// The SLH-DSA-SHA2-128s backup ([`BACKUP_SIG`]), from the epoch of `pqBackupSwitchBlock`.
    Backup,
    /// leanSig `0x0017` only ([`LEANSIG_SIG`]), from the epoch of `pqLeanSigConsensusBlock`.
    LeanSig,
    /// leanSig `0x0018` only (same size), from the epoch of `pqLeanSigP2ConsensusBlock`.
    LeanSigP2,
}

impl Family {
    /// The family of the epoch with registry index `epoch` ([`pq_registry::epoch_index`] of its
    /// epoch-switch block): its window starts at `epoch` times the epoch length.
    pub fn of_epoch(spec: &ChainSpec, epoch: u64) -> Self {
        let start = epoch.saturating_mul(spec.xdpos.epoch);
        match Lean::of_window(spec, start) {
            Some(Lean::P2) => return Self::LeanSigP2,
            Some(Lean::V06) => return Self::LeanSig,
            None => {}
        }
        match spec.is_pq_backup_epoch(start) {
            true => Self::Backup,
            false => Self::MlDsa,
        }
    }

    /// V-B7: the most signature bytes a certificate of this family may carry (ML-DSA-65 pair).
    pub const fn byte_cap(self) -> usize {
        match self {
            Self::MlDsa => BYTE_CAP,
            Self::Backup => BACKUP_BYTE_CAP,
            Self::LeanSig | Self::LeanSigP2 => LEANSIG_BYTE_CAP,
        }
    }

    /// [`Self::byte_cap`] on the chain of `spec`: [`BYTE_CAP_87`] for an ML-DSA family epoch of the
    /// `ecdsa+mldsa87` pair.
    pub fn byte_cap_on(self, spec: &ChainSpec) -> usize {
        match (self, pq_id(spec)) {
            (Self::MlDsa, Some(ML_DSA_87)) => BYTE_CAP_87,
            _ => self.byte_cap(),
        }
    }
}

/// `M'` for `payload` in `domain` on the chain of `spec` (shared with the block author's recovery,
/// `xone_evm::fees::hybrid_message`).
/// The PQ id in `M'` is the chain's pair ([`pq_id`]): `0x0002` unless the policy names ML-DSA-87.
pub fn message(domain: Domain, spec: &ChainSpec, payload: &[u8]) -> Vec<u8> {
    xone_evm::fees::hybrid_message(spec, domain, payload)
}

/// Passing PQ verdicts, one process-wide set read and written only by [`HybridScheme::pq_counts`].
/// It widens the per-certificate dedupe: a vote checked on arrival is a lookup when the same
/// signature is checked again inside a certificate or a seal. The key is the signer, the domain,
/// the message, the PQ half and the key-map bytes the verify reads. A failed verify is not stored.
/// Two generations of [`verdict_cache::CAPACITY`] entries, and the two newest epoch gaps, bound it.
/// Epoch tag `None` (a seal, which has no gap) does not move that window.
mod verdict_cache {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use alloy_primitives::{Address, B256};
    use xone_primitives::Domain;

    /// Entries in the current generation. The previous generation holds the same number, so a
    /// certificate that arrives after the generation turns still finds the votes it carries.
    pub(super) const CAPACITY: usize = 2048;

    /// Signer, domain, `keccak256` of the message, of the PQ half, and of the key-map bytes.
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    pub(super) struct Key {
        pub who: Address,
        pub domain: Domain,
        pub msg: B256,
        pub pq: B256,
        pub key: B256,
    }

    struct Cache {
        cur: HashMap<Key, Option<u64>>,
        old: HashMap<Key, Option<u64>>,
        /// The key-map hash last seen for a signer. A different hash drops that signer's entries.
        signer_key: HashMap<Address, B256>,
        /// The two newest epoch gaps, newest first. `None` until a gap is seen.
        window: [Option<u64>; 2],
    }

    impl Cache {
        fn new() -> Self {
            Self {
                cur: HashMap::with_capacity(CAPACITY),
                old: HashMap::with_capacity(CAPACITY),
                signer_key: HashMap::new(),
                window: [None, None],
            }
        }

        fn observe_key(&mut self, who: Address, key_hash: B256) {
            match self.signer_key.get(&who).copied() {
                Some(prev) if prev != key_hash => {
                    self.cur.retain(|k, _| k.who != who);
                    self.old.retain(|k, _| k.who != who);
                    self.signer_key.insert(who, key_hash);
                }
                Some(_) => {}
                None => {
                    self.signer_key.insert(who, key_hash);
                }
            }
        }

        /// `epoch` is the certificate gap, or `None` for a seal. A gap older than the newest one
        /// does not move the window: a late check must not drop a newer epoch.
        fn note_epoch(&mut self, epoch: Option<u64>) {
            let Some(epoch) = epoch else {
                return;
            };
            if self.window[0] == Some(epoch) || self.window[1] == Some(epoch) {
                return;
            }
            if self.window[0].is_some_and(|cur| epoch < cur) {
                return;
            }
            self.window = [Some(epoch), self.window[0]];
            self.cur.retain(|_, e| kept(e, self.window));
            self.old.retain(|_, e| kept(e, self.window));
        }

        fn contains(&mut self, key: &Key, cap: usize) -> bool {
            if self.cur.contains_key(key) {
                return true;
            }
            let Some(epoch) = self.old.remove(key) else {
                return false;
            };
            self.insert_cur(*key, epoch, cap);
            true
        }

        fn insert(&mut self, key: Key, epoch: Option<u64>, cap: usize) {
            self.observe_key(key.who, key.key);
            self.note_epoch(epoch);
            if self.cur.contains_key(&key) {
                self.trim_signers(cap);
                return;
            }
            self.old.remove(&key);
            self.insert_cur(key, epoch, cap);
            self.signer_key.insert(key.who, key.key);
            self.trim_signers(cap);
        }

        fn insert_cur(&mut self, key: Key, epoch: Option<u64>, cap: usize) {
            if self.cur.len() >= cap && !self.cur.contains_key(&key) {
                self.old = std::mem::take(&mut self.cur);
            }
            self.cur.insert(key, epoch);
        }

        /// The signer table is rebuilt from the entries still held once it passes two generations.
        fn trim_signers(&mut self, cap: usize) {
            if self.signer_key.len() <= cap.saturating_mul(2) {
                return;
            }
            self.signer_key.clear();
            for k in self.cur.keys().chain(self.old.keys()) {
                self.signer_key.insert(k.who, k.key);
            }
        }

        #[cfg(test)]
        fn len(&self) -> usize {
            self.cur.len() + self.old.len()
        }
    }

    /// An entry with no epoch (a seal) stays. The two gaps in `window` stay. Any older gap goes.
    fn kept(epoch: &Option<u64>, window: [Option<u64>; 2]) -> bool {
        epoch.is_none() || *epoch == window[0] || *epoch == window[1]
    }

    fn with_cache<R>(f: impl FnOnce(&mut Cache) -> R) -> R {
        let mut slot = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        f(slot.get_or_insert_with(Cache::new))
    }

    static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

    /// A passing verdict for `key` is already stored. A changed key for the signer drops that
    /// signer's entries first, so the lookup cannot hit them.
    pub(super) fn get(key: &Key, epoch: Option<u64>) -> bool {
        with_cache(|g| {
            g.observe_key(key.who, key.key);
            g.note_epoch(epoch);
            g.contains(key, CAPACITY)
        })
    }

    /// Stores a passing verdict. A failed verify never calls this.
    pub(super) fn insert(key: Key, epoch: Option<u64>) {
        with_cache(|g| g.insert(key, epoch, CAPACITY));
    }

    /// How many times the PQ verify ran for this message hash. Test builds only, so a counter
    /// test can name its own message and ignore every other test in the process.
    #[cfg(test)]
    static VERIFIES: Mutex<Option<HashMap<B256, usize>>> = Mutex::new(None);

    #[cfg(test)]
    pub(super) fn note_verify(msg: B256) {
        let mut g = VERIFIES.lock().unwrap_or_else(|e| e.into_inner());
        *g.get_or_insert_with(HashMap::new).entry(msg).or_insert(0) += 1;
    }

    #[cfg(test)]
    pub(super) fn verifies_of(msg: &B256) -> usize {
        VERIFIES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|m| m.get(msg).copied())
            .unwrap_or(0)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn key(who: u8, pq: u8, key_byte: u8) -> Key {
            Key {
                who: Address::repeat_byte(who),
                domain: Domain::VoteV2,
                msg: B256::repeat_byte(0x11),
                pq: B256::repeat_byte(pq),
                key: B256::repeat_byte(key_byte),
            }
        }

        #[test]
        fn an_older_epoch_is_dropped_and_a_seal_tag_is_kept() {
            let mut c = Cache::new();
            let cap = 8;
            c.insert(key(1, 1, 1), Some(0), cap);
            c.insert(key(1, 2, 1), None, cap);
            c.insert(key(1, 3, 1), Some(900), cap);
            c.insert(key(1, 4, 1), Some(1_800), cap);
            assert!(c.contains(&key(1, 4, 1), cap));
            assert!(c.contains(&key(1, 3, 1), cap));
            assert!(c.contains(&key(1, 2, 1), cap));
            assert!(!c.contains(&key(1, 1, 1), cap));
        }

        #[test]
        fn a_late_older_gap_does_not_evict_the_newer_window() {
            let mut c = Cache::new();
            c.insert(key(1, 1, 1), Some(900), 8);
            c.insert(key(1, 2, 1), Some(50), 8);
            assert!(c.contains(&key(1, 1, 1), 8));
            assert!(c.contains(&key(1, 2, 1), 8));
        }

        #[test]
        fn a_full_generation_keeps_at_most_two_and_drops_the_oldest() {
            let mut c = Cache::new();
            for i in 0..5u8 {
                c.insert(key(1, i, 1), Some(50), 2);
            }
            assert!(c.len() <= 4);
            assert!(c.contains(&key(1, 4, 1), 2));
            assert!(!c.contains(&key(1, 0, 1), 2));
        }

        #[test]
        fn a_changed_key_drops_that_signers_entries_only() {
            let mut c = Cache::new();
            c.insert(key(1, 1, 1), Some(50), 8);
            c.insert(key(2, 1, 1), Some(50), 8);
            c.observe_key(Address::repeat_byte(1), B256::repeat_byte(9));
            assert!(!c.contains(&key(1, 1, 1), 8));
            assert!(c.contains(&key(2, 1, 1), 8));
        }
    }
}

/// The hybrid [`Scheme`] for one message: `keys` are the registered public keys of the chain's
/// pair ([`pq_id`]) by masternode address.
pub struct HybridScheme<'a> {
    pub keys: &'a BTreeMap<Address, Bytes>,
    /// The PQ id of the pair and the bytes of one hybrid signature under it; `None` on a chain
    /// whose pair has no hybrid id ([`pq_id`]), where every hybrid-sized signature is refused.
    pair: Option<(u16, usize)>,
    domain: Domain,
    /// The certificate gap, when the caller has one ([`Self::with_epoch`]). A seal leaves this
    /// unset. It bounds the verdict cache; it is not part of the verdict.
    epoch: Option<u64>,
    /// Block number of a seal ([`Self::with_block`]), used for the Stage 4 decision when no gap
    /// is set.
    block: Option<u64>,
    /// Chain spec, for the v0.5 migration stage of this message.
    spec: &'a ChainSpec,
    msg: Vec<u8>,
    /// `M'` with PQ id 4, the bytes a backup-family signature signs.
    backup_msg: Vec<u8>,
    /// `(round, activation_round)` of the signed message, for the leanSig leaf rule.
    leansig: Option<(u64, u64)>,
    /// The leanSig scheme of a seal ([`Self::with_lean`]); a message with a gap reads it from there.
    seal_lane: Option<Lean>,
    /// `(round, gap)` read from a vote or timeout payload, so every caller of a leanSig epoch gets
    /// the leaf rule without passing them ([`payload_round_gap`]).
    payload_at: Option<(u64, u64)>,
    /// The signer the message names, when it names one ([`Self::with_signer`]): a leanSig
    /// signature is then checked against that masternode's key only.
    signer: Option<Address>,
}

/// `(round, gap)` of a vote (`rlp([[hash, round, number], gap])`) or timeout (`rlp([round, gap])`)
/// payload; `None` for another domain or bytes that are not that shape.
fn payload_round_gap(domain: Domain, payload: &[u8]) -> Option<(u64, u64)> {
    use alloy_rlp::Decodable as _;
    let buf = &mut &payload[..];
    let outer = alloy_rlp::Header::decode(buf).ok().filter(|h| h.list)?;
    if outer.payload_length != buf.len() {
        return None;
    }
    let round = match domain {
        Domain::VoteV2 => {
            alloy_rlp::Header::decode(buf).ok().filter(|h| h.list)?;
            B256::decode(buf).ok()?;
            let r = u64::decode(buf).ok()?;
            u64::decode(buf).ok()?;
            r
        }
        Domain::TimeoutV2 => u64::decode(buf).ok()?,
        _ => return None,
    };
    let gap = u64::decode(buf).ok()?;
    buf.is_empty().then_some((round, gap))
}

impl<'a> HybridScheme<'a> {
    /// `None` unless the chain spec sets `pq_devnet`.
    pub fn new(
        spec: &'a ChainSpec,
        keys: &'a BTreeMap<Address, Bytes>,
        domain: Domain,
        payload: &[u8],
    ) -> Option<Self> {
        (spec.pq_devnet() || matches!(spec.pq_v05_stage2_block, xone_chainspec::ForkBlock::At(_)))
            .then(|| Self {
                spec,
                block: None,
                keys,
                pair: pq_id(spec).zip(hybrid_sig(spec)),
                domain,
                epoch: None,
                msg: message(domain, spec, payload),
                backup_msg: xone_evm::fees::hybrid_message_for(spec, domain, BACKUP_ALG, payload),
                leansig: None,
                seal_lane: None,
                payload_at: payload_round_gap(domain, payload),
                signer: None,
            })
    }

    /// The epoch gap of the certificate this scheme checks. Votes, quorum certificates and timeout
    /// certificates of one gap share it, so a later gap can drop the one before the previous.
    pub fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = Some(epoch);
        self
    }

    /// The round of the signed message and the round from which the signers' leanSig keys count
    /// (`activation_round` of the leaf rule `1 + 4 * (round - activation_round) + msg_type`).
    /// Needed only in a leanSig epoch; without it every signature there is refused.
    pub fn with_leansig(mut self, round: u64, activation_round: u64) -> Self {
        self.leansig = Some((round, activation_round));
        self
    }

    /// The leanSig scheme of a seal's epoch ([`seal_lean`]): a seal has no gap to read it from.
    pub fn with_lean(mut self, lane: Lean) -> Self {
        self.seal_lane = Some(lane);
        self
    }

    /// The signer the message claims (a seal: the header's coinbase). In a leanSig epoch only its
    /// key is tried; a signature it does not verify is refused.
    pub fn with_signer(mut self, signer: Address) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Whether this message is of a leanSig-only epoch: by the gap when one is set. A seal has no
    /// gap and its block number says nothing (epochs switch by round): its caller decides from the
    /// block's epoch-switch block ([`seal_leansig`]) and hands the leaf rule ([`Self::with_leansig`]).
    fn leansig_epoch(&self) -> bool {
        self.lane().is_some()
    }

    /// The leanSig scheme of this message's epoch: by the gap when one is set, else the seal's.
    fn lane(&self) -> Option<Lean> {
        match self.epoch.or(self.payload_at.map(|(_, g)| g)) {
            Some(gap) => Lean::of_gap(self.spec, gap),
            None if self.domain == Domain::SealV2 && self.leansig.is_some() => {
                Some(self.seal_lane.unwrap_or(Lean::V06))
            }
            None => None,
        }
    }

    /// leanSig `0x0017` consensus signer: the unique registered key that verifies `sig` over the
    /// v0.6 message at exactly the leaf of `(round, msg_type)`. Any other scheme or size, a
    /// wrong leaf (leaf 0 included) or a missing round is refused.
    fn leansig_signer(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        use xone_evm::pq_leansig as ls;
        let lane = self.lane().ok_or(Error::SignatureUnrecoverable)?;
        // a vote or timeout names its round; r0 is the node's record of the epoch's scheme
        let at = self.leansig.or_else(|| {
            Some((
                self.payload_at?.0,
                lean_origin_of(self.spec.chain_id, lane)?,
            ))
        });
        let (Some((round, origin)), true) = (at, sig.len() == LEANSIG_SIG) else {
            return Err(Error::SignatureUnrecoverable);
        };
        let msg_type = match self.domain {
            Domain::SealV2 => 0,
            Domain::VoteV2 => 1,
            Domain::TimeoutV2 => 2,
            _ => return Err(Error::SignatureUnrecoverable),
        };
        let m = ls::consensus_message(self.spec.chain_id, msg_type, &digest.0);
        let _leaf = lane
            .leaf(round, origin, msg_type)
            .filter(|l| ls::signature_leaf(sig) == Some(*l))
            .ok_or(Error::SignatureUnrecoverable)?;
        let mut found = None;
        // A claimed signer (a seal's coinbase) is checked against its key alone. A vote, timeout,
        // QC or TC signature names no signer on the V2 wire: every snapshot key is tried. A wrong
        // key fails at the message encoding, about 1/70 of a full verify.
        let claimed = |who: &Address| self.signer.is_none_or(|s| s == *who);
        for (&who, entry) in self.keys.iter().filter(|(w, _)| claimed(w)) {
            let hit = super::pq_keys_root::split_candidate_keys(lane.id(), entry)
                .into_iter()
                .flatten()
                .any(|key| self.pq_counts(who, sig, &m, key, || lane.verify(key, &m, sig)));
            if hit && found.replace(who).is_some() {
                return Err(Error::PqSignature(who));
            }
        }
        found.ok_or(Error::SignatureUnrecoverable)
    }

    /// The block of a seal ([`Self::with_block`]), used for the Stage 4 decision.
    pub(crate) fn with_block(mut self, block: u64) -> Self {
        self.block = Some(block);
        self
    }

    /// Whether this message is verified under v0.5 Stage 4 (pure PQ): the PQ signature alone
    /// names and authenticates the signer, and ECDSA is not required. Decided by the epoch of
    /// the gap when one is set, otherwise by the seal's block.
    fn pure_pq(&self) -> bool {
        match (self.epoch, self.block) {
            (Some(gap), _) => self.spec.is_pq_v05_pure_pq_gap(gap),
            (None, Some(block)) => {
                self.spec.pq_migration_stage(block)
                    == xone_chainspec::PqMigrationStage::Stage4PurePq
            }
            (None, None) => false,
        }
    }

    /// Stage 4: the masternode whose registered PQ key verifies `pq` over `M'`. The signer is the
    /// unique registered address whose key passes; none, or more than one, is a refusal.
    fn pure_pq_signer(&self, pq: &[u8]) -> Result<Address, Error> {
        let Some((id, hybrid_len)) = self.pair else {
            return Err(Error::SignatureUnrecoverable);
        };
        let pq_len = hybrid_len - CLASSICAL_SIG;
        if pq.len() != pq_len && pq.len() != hybrid_len {
            return Err(Error::SignatureUnrecoverable);
        }
        let pq = if pq.len() == hybrid_len {
            &pq[CLASSICAL_SIG..]
        } else {
            pq
        };
        let mut found = None;
        for (&who, entry) in self.keys {
            if entry.is_empty() {
                continue;
            }
            let matched = super::pq_keys_root::split_candidate_keys(id, entry)
                .into_iter()
                .flatten()
                .any(|key| {
                    self.pq_counts(who, pq, &self.msg, key, || {
                        pq_devnet_verify(id, key, &self.msg, pq)
                    })
                });
            if matched {
                if found.is_some() {
                    return Err(Error::PqSignature(who));
                }
                found = Some(who);
            }
        }
        found.ok_or(Error::SignatureUnrecoverable)
    }

    /// Whether `pq` (the part after the ECDSA half) of `who` passes `verify`. `msg` and `key_mat`
    /// are the bytes `verify` reads. A pass already stored for this signer, domain, message, PQ
    /// half and key is a lookup; `verify` runs at most once for that tuple, and a failure is not
    /// stored.
    fn pq_counts(
        &self,
        who: Address,
        pq: &[u8],
        msg: &[u8],
        key_mat: &[u8],
        verify: impl FnOnce() -> bool,
    ) -> bool {
        let key = verdict_cache::Key {
            who,
            domain: self.domain,
            msg: keccak256(msg),
            pq: keccak256(pq),
            key: keccak256(key_mat),
        };
        if verdict_cache::get(&key, self.epoch) {
            return true;
        }
        #[cfg(test)]
        verdict_cache::note_verify(key.msg);
        let ok = verify();
        if ok {
            verdict_cache::insert(key, self.epoch);
        }
        ok
    }
}

impl Scheme for HybridScheme<'_> {
    /// `digest` is today's digest, used only by a masternode with no registered key.
    fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        // From `pqLeanSigConsensusBlock` only leanSig counts; before it leanSig never does (its
        // size matches no other family).
        if self.leansig_epoch() {
            return self.leansig_signer(digest, sig);
        }
        // Stage 4 pure-PQ signatures are allowed for BFT votes/timeouts/sync-info, whose bytes
        // are not hashed into a block hash. For proposer seals (`Domain::SealV2`), `Header::hash()`
        // covers `validator`, so accepting PQ-only or an unverified ECDSA half lets any relayer
        // derive distinct block hashes for the same signed seal payload. Seals
        // therefore accept only the single canonical hybrid encoding with a low-S ECDSA half that
        // recovers to the same registered PQ signer.
        if self.pure_pq() && self.domain != Domain::SealV2 && sig.len() != BACKUP_SIG {
            return self.pure_pq_signer(sig);
        }
        if sig.len() == CLASSICAL_SIG {
            if self.pure_pq() {
                return Err(Error::SignatureUnrecoverable);
            }
            let who = Secp.recover(digest, sig)?;
            return match self.keys.contains_key(&who) {
                true => Err(Error::PqSignature(who)),
                false => Ok(who),
            };
        }
        if sig.len() == BACKUP_SIG {
            let (ec, rest) = sig.split_at(CLASSICAL_SIG);
            let (pk, pq) = rest.split_at(32);
            let who = Secp.recover(&keccak256(&self.backup_msg), ec)?;
            return match self.keys.get(&who) {
                Some(e)
                    if self.pq_counts(who, rest, &self.backup_msg, e, || {
                        backup_counts(e, pk, &self.backup_msg, pq)
                    }) =>
                {
                    Ok(who)
                }
                _ => Err(Error::PqSignature(who)),
            };
        }
        // a hybrid signature of the other ML-DSA size, or any on a chain whose pair has no hybrid
        // id, is refused here, before any verification
        let Some((id, _)) = self.pair.filter(|&(_, len)| len == sig.len()) else {
            return Err(Error::SignatureUnrecoverable);
        };
        let (ec, pq) = sig.split_at(CLASSICAL_SIG);
        let who = Secp.recover(&keccak256(&self.msg), ec)?;
        match self.keys.get(&who) {
            Some(entry)
                if super::pq_keys_root::split_candidate_keys(id, entry)
                    .into_iter()
                    .flatten()
                    .any(|key| {
                        self.pq_counts(who, pq, &self.msg, key, || {
                            pq_devnet_verify(id, key, &self.msg, pq)
                        })
                    }) =>
            {
                Ok(who)
            }
            _ => Err(Error::PqSignature(who)),
        }
    }
}

/// Whether `pq` by the revealed key `pk` counts for the key-map value `entry`: a backup entry whose
/// commitment `pk` opens, and a valid SLH-DSA-SHA2-128s signature over `msg`.
fn backup_counts(entry: &[u8], pk: &[u8], msg: &[u8], pq: &[u8]) -> bool {
    let Some((id, c)) = entry.split_first_chunk::<2>() else {
        return false;
    };
    entry.len() == BACKUP_ENTRY
        && u16::from_be_bytes(*id) == BACKUP_ALG
        && pq_registry::reveals(B256::from_slice(c), BACKUP_ALG, pk)
        && pq_devnet_verify(BACKUP_ALG, pk, msg, pq)
}

/// Whether gap `gap` must be verified with its loaded key set. A gap at or after
/// `pqConsensusBlock` must, when the gap block itself is above the V2 switch: import reads
/// the keys only for such a block. A gap at or below the switch has no V2 gap block, so
/// that epoch stays classical. The legacy `pqDevnet` switch puts `pqConsensusBlock` at 0,
/// and the first V2 epoch's gap is still below the switch.
///
/// One exception: on a chain born at v0.6 (`pqV06NativeBlock`) the first V2 epoch has its gap block
/// inside the V1 segment ([`ChainSpec::pq_v06_native_first_gap`]), and its keys are required like
/// any other epoch's.
pub fn keys_required(spec: &ChainSpec, gap: u64) -> bool {
    let Some(switch) = spec.xdpos.v2.as_ref().map(|v| v.switch_block) else {
        return false;
    };
    (gap > switch || spec.pq_v06_native_first_gap() == Some(gap)) && spec.is_pq_consensus_gap(gap)
}

/// The refusal when [`keys_required`] holds and the epoch's key set is not loaded.
pub fn missing_keys(gap: u64) -> Error {
    Error::Missing {
        what: "PQ keys of the epoch",
        number: gap,
    }
}

/// The [`HybridScheme`] key map of `role` in `epoch`: each of `validators` with a key,
/// read from the role-key registry in `state`, the post-state of the gap block that fixes the
/// epoch's pool, so every node reads the same set. A revoked role maps to an empty key, so none of
/// its signatures counts. `None`, with no read, unless the chain spec sets `pq_devnet`. `epoch` is
/// [`pq_registry::epoch_index`] of the epoch-switch block, not the v2 round epoch.
///
/// In a backup-family epoch ([`ChainSpec::is_pq_backup_epoch`]) the vote and timeout maps hold
/// every validator: `BACKUP_ALG || C` ([`BACKUP_ENTRY`]) for one with a backup commitment, an empty
/// value (nothing counts) for one without.
pub fn registry_keys<S: StateRead + ?Sized>(
    spec: &ChainSpec,
    state: &S,
    validators: &[Address],
    role: Role,
    epoch: u64,
) -> Option<BTreeMap<Address, Bytes>> {
    if !spec.pq_devnet() && !matches!(spec.pq_v05_stage2_block, xone_chainspec::ForkBlock::At(_)) {
        return None;
    }
    // a chain that schedules the v0.5 migration reads PQRegistry 0x...009b only (no legacy fallback)
    if super::pq_registry_a1::v05_registry_scheduled(spec) {
        return Some(v05_registry_keys(spec, state, validators, role, epoch));
    }
    let sload = |slot| state.storage(PQ_ROLE_REGISTRY_ADDRESS, slot);
    let backup = matches!(role, Role::Vote | Role::Timeout)
        && Family::of_epoch(spec, epoch) == Family::Backup;
    if backup {
        return Some(
            validators
                .iter()
                .map(|&v| match pq_registry::read_backup(v, epoch, sload) {
                    Some(c) => (
                        v,
                        [&BACKUP_ALG.to_be_bytes()[..], c.as_slice()]
                            .concat()
                            .into(),
                    ),
                    None => (v, Bytes::new()),
                })
                .collect(),
        );
    }
    // from `pqStrictBlock` an unregistered masternode maps to an empty key, as a revoked one does:
    // its classical-only signature no longer counts (no classical fallback)
    let strict = spec.is_pq_strict_switch(epoch.saturating_mul(spec.xdpos.epoch));
    Some(
        validators
            .iter()
            .filter_map(|&v| match pq_registry::read(v, role, epoch, sload) {
                KeyState::Unregistered if strict => Some((v, Bytes::new())),
                KeyState::Unregistered => None,
                KeyState::Active(k) => Some((v, k.public_key)),
                KeyState::Revoked => Some((v, Bytes::new())),
            })
            .collect(),
    )
}

/// [`registry_keys`] on a chain that schedules `pqV05Stage1Block`: each validator's candidate
/// key from slot 3 of `PQRegistry` at `0x...009b`, the same key for the seal, vote and timeout
/// roles ([`super::pq_registry_a1::candidate_role_state`]). The legacy registry at `0x...5051` is
/// not read, so a key registered only there does not count.
///
/// In a backup-family epoch the vote and timeout maps hold every validator, as on the legacy
/// registry: `BACKUP_ALG || C` ([`BACKUP_ENTRY`]) for one whose slot 15 backup key
/// (`candidateBackupKeys`) is registered with [`BACKUP_ALG`], active in the epoch, not retired in
/// slot 6, and whose candidate is not retired and still has its registered `0x88` owner; an empty
/// value (nothing counts) otherwise. Seals stay on the candidate key.
fn v05_registry_keys<S: StateRead + ?Sized>(
    spec: &ChainSpec,
    state: &S,
    validators: &[Address],
    role: Role,
    epoch: u64,
) -> BTreeMap<Address, Bytes> {
    let backup = matches!(role, Role::Vote | Role::Timeout)
        && Family::of_epoch(spec, epoch) == Family::Backup;
    if backup {
        return validators
            .iter()
            .map(|&v| {
                let entry = match v05_backup_entry(state, v, epoch) {
                    Some(entry) => entry,
                    None => Bytes::new(),
                };
                (v, entry)
            })
            .collect();
    }
    // the scheme id of the epoch's snapshot: leanSig from the consensus row, else the chain pair
    let scheme = match Family::of_epoch(spec, epoch) {
        Family::LeanSig => Some(LEANSIG),
        Family::LeanSigP2 => Some(LEANSIG_P2),
        _ => pq_id(spec),
    };
    v05_candidate_keys(spec, state, validators, role, epoch, scheme)
}

/// The masternode-set input of the epoch switch: each validator's effective `PQRegistry`
/// candidate key at `0x...009b` in `epoch`, of any post-quantum scheme. Membership never depends
/// on the scheme of a registered key: a `0x0017` key in an ML-DSA epoch, or an ML-DSA key in a
/// leanSig epoch, keeps its holder in the set. Signatures still verify only against
/// [`registry_keys`], where such a key counts as empty, so the holder misses its turns like an
/// offline masternode. `None` on a chain without the v0.5 registry.
pub fn member_keys<S: StateRead + ?Sized>(
    spec: &ChainSpec,
    state: &S,
    validators: &[Address],
    epoch: u64,
) -> Option<BTreeMap<Address, Bytes>> {
    super::pq_registry_a1::v05_registry_scheduled(spec)
        .then(|| v05_candidate_keys(spec, state, validators, Role::Vote, epoch, None))
}

/// The candidate keys of `validators` in `epoch`; a key whose scheme is not `scheme` (when
/// given), or whose length is wrong, counts as empty.
fn v05_candidate_keys<S: StateRead + ?Sized>(
    spec: &ChainSpec,
    state: &S,
    validators: &[Address],
    role: Role,
    epoch: u64,
    scheme: Option<u16>,
) -> BTreeMap<Address, Bytes> {
    use super::pq_registry_a1::{
        candidate_role_keys_for_owner, CandidateRoleKeys, PQ_REGISTRY_A1_ADDRESS,
    };
    let strict = spec.is_pq_strict_switch(epoch.saturating_mul(spec.xdpos.epoch));
    validators
        .iter()
        .filter_map(|&v| {
            let owner_slot = super::pq_registry_a1::mapping_address_slot(
                v,
                xone_state::system_contracts::validator_0x88::VALIDATORS_STATE,
            );
            let owner_word = state.storage(
                xone_state::system_contracts::validator_0x88::ADDRESS,
                owner_slot,
            );
            let owner_addr = Address::from_word(B256::from(owner_word.to_be_bytes::<32>()));
            let current_owner = (!owner_addr.is_zero()).then_some(owner_addr);
            let st = candidate_role_keys_for_owner(v, role, epoch, scheme, current_owner, |slot| {
                state.storage(PQ_REGISTRY_A1_ADDRESS, slot)
            });
            match st {
                CandidateRoleKeys::Unregistered if strict => Some((v, Bytes::new())),
                CandidateRoleKeys::Unregistered => None,
                CandidateRoleKeys::Revoked => Some((v, Bytes::new())),
                CandidateRoleKeys::Active(keys) => {
                    let mut buf = Vec::new();
                    for k in &keys {
                        if !k.public_key.is_empty() {
                            buf.extend_from_slice(&k.public_key);
                        }
                    }
                    Some((v, Bytes::from(buf)))
                }
            }
        })
        .collect()
}

/// The backup entry `BACKUP_ALG || C` of validator `v` in a backup-family epoch, from its
/// `PQRegistry` slot 15 backup key at `0x...009b`; `None` when no valid active backup key is
/// registered: none in slot 15, another scheme, not yet active in `epoch`, a key retired in slot 6,
/// a retired candidate, or a registered `0x88` owner that no longer matches.
fn v05_backup_entry<S: StateRead + ?Sized>(state: &S, v: Address, epoch: u64) -> Option<Bytes> {
    use super::pq_registry_a1 as reg;
    let sload = |slot| state.storage(reg::PQ_REGISTRY_A1_ADDRESS, slot);
    let rec = reg::read_candidate_record(v, sload);
    if rec.retired {
        return None;
    }
    let owner_slot = reg::mapping_address_slot(
        v,
        xone_state::system_contracts::validator_0x88::VALIDATORS_STATE,
    );
    let owner_word = state.storage(
        xone_state::system_contracts::validator_0x88::ADDRESS,
        owner_slot,
    );
    let owner_addr = Address::from_word(B256::from(owner_word.to_be_bytes::<32>()));
    let current_owner = (!owner_addr.is_zero()).then_some(owner_addr);
    if !rec.owner_matches(current_owner) {
        return None;
    }
    let bak = rec
        .backup
        .as_ref()
        .filter(|b| b.scheme_id == BACKUP_ALG && b.activation_epoch <= epoch)?;
    if reg::is_key_retired(bak.key_hash, sload) {
        return None;
    }
    Some(
        [
            &BACKUP_ALG.to_be_bytes()[..],
            pq_registry::backup_commitment(BACKUP_ALG, &bak.public_key).as_slice(),
        ]
        .concat()
        .into(),
    )
}

/// V-B7, before any verification: the byte cap of `family` on the chain of `spec`.
fn byte_cap(spec: &ChainSpec, family: Family, signatures: &[Bytes]) -> Result<(), Error> {
    let cap = family.byte_cap_on(spec);
    let bytes = signatures.iter().map(|s| s.len()).sum();
    if bytes > cap {
        return Err(Error::SignatureBytes { bytes, cap });
    }
    Ok(())
}

/// [`cert::verify_qc`] with hybrid votes (`VoteV2`).
pub fn verify_qc(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
) -> Result<(), Error> {
    let r = verify_qc_unrecorded(spec, family, keys, qc, masternodes, threshold, None);
    #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
    super::pq_metrics::record_qc(&r, &qc.signatures);
    r
}

/// [`verify_qc`] for a chain that may be in a leanSig epoch: `leansig_origin` is the round from
/// which leanSig leaves count. [`verify_qc`] passes `None`, so a leanSig-epoch certificate is refused.
pub fn verify_qc_at(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
    leansig_origin: Option<u64>,
) -> Result<(), Error> {
    verify_qc_unrecorded(
        spec,
        family,
        keys,
        qc,
        masternodes,
        threshold,
        leansig_origin,
    )
}

fn verify_qc_unrecorded(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
    leansig_origin: Option<u64>,
) -> Result<(), Error> {
    byte_cap(spec, family, &qc.signatures)?;
    let lane = Lean::of_gap(spec, qc.gap_number).unwrap_or(Lean::V06);
    let leansig_origin = leansig_origin.or_else(|| lean_origin_of(spec.chain_id, lane));
    let payload = cert::vote_payload(&qc.proposed_block_info, qc.gap_number);
    let mut scheme = HybridScheme::new(spec, keys, Domain::VoteV2, &payload)
        .map(|s| s.with_epoch(qc.gap_number))
        .ok_or(Error::PqDevnetOff)?;
    if let Some(o) = leansig_origin {
        scheme = scheme.with_leansig(qc.proposed_block_info.round, o);
    }
    if masternodes.is_empty() {
        return Err(Error::NoMasternodes);
    }
    cert::verify_qc_batched(&scheme, qc, masternodes, threshold)
}

/// [`cert::verify_tc`] with hybrid timeouts (`TimeoutV2`).
pub fn verify_tc(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
) -> Result<(), Error> {
    let r = verify_tc_unrecorded(spec, family, keys, tc, ctx, None);
    #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
    super::pq_metrics::record_tc(&r, &tc.signatures, cert::is_blank_tc(tc));
    r
}

/// [`verify_tc`] with the leanSig leaf origin, as [`verify_qc_at`].
pub fn verify_tc_at(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
    leansig_origin: Option<u64>,
) -> Result<(), Error> {
    verify_tc_unrecorded(spec, family, keys, tc, ctx, leansig_origin)
}

fn verify_tc_unrecorded(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
    leansig_origin: Option<u64>,
) -> Result<(), Error> {
    byte_cap(spec, family, &tc.signatures)?;
    let lane = Lean::of_gap(spec, tc.gap_number).unwrap_or(Lean::V06);
    let leansig_origin = leansig_origin.or_else(|| lean_origin_of(spec.chain_id, lane));
    let payload = cert::timeout_payload(tc.round, tc.gap_number);
    let mut scheme = HybridScheme::new(spec, keys, Domain::TimeoutV2, &payload)
        .map(|s| s.with_epoch(tc.gap_number))
        .ok_or(Error::PqDevnetOff)?;
    if let Some(o) = leansig_origin {
        scheme = scheme.with_leansig(tc.round, o);
    }
    cert::verify_tc_with(&scheme, tc, ctx)
}

/// The proposer of a block whose seal hash is `seal_hash`, from a hybrid seal (`SealV2`).
pub fn seal_signer(
    spec: &ChainSpec,
    keys: &BTreeMap<Address, Bytes>,
    seal_hash: &B256,
    sig: &[u8],
) -> Result<Address, Error> {
    seal_signer_at(spec, keys, seal_hash, sig, None)
}

/// [`seal_signer`] for the seal of block `block`, so v0.5 Stage 4 is decided by that block.
pub fn seal_signer_at(
    spec: &ChainSpec,
    keys: &BTreeMap<Address, Bytes>,
    seal_hash: &B256,
    sig: &[u8],
    block: Option<u64>,
) -> Result<Address, Error> {
    let scheme = HybridScheme::new(spec, keys, Domain::SealV2, seal_hash.as_slice())
        .ok_or(Error::PqDevnetOff)?;
    match block {
        Some(b) => scheme.with_block(b),
        None => scheme,
    }
    .recover(seal_hash, sig)
}

/// [`seal_signer_at`] in a leanSig epoch ([`seal_leansig`]): `round` is the block's V2 round and
/// `origin` the round from which leanSig leaves count. Only a leanSig seal counts there.
/// `claimed` is the signer the header names (its coinbase): only that masternode's key is tried,
/// and a seal that does not verify under it is refused.
pub fn seal_signer_leansig(
    spec: &ChainSpec,
    keys: &BTreeMap<Address, Bytes>,
    seal_hash: &B256,
    sig: &[u8],
    block: u64,
    at: (u64, u64),
    claimed: Address,
) -> Result<Address, Error> {
    seal_signer_lean(spec, Lean::V06, keys, seal_hash, sig, block, at, claimed)
}

/// [`seal_signer_leansig`] for a seal of the scheme `lane` ([`seal_lean`]).
#[allow(clippy::too_many_arguments)]
pub fn seal_signer_lean(
    spec: &ChainSpec,
    lane: Lean,
    keys: &BTreeMap<Address, Bytes>,
    seal_hash: &B256,
    sig: &[u8],
    block: u64,
    (round, origin): (u64, u64),
    claimed: Address,
) -> Result<Address, Error> {
    HybridScheme::new(spec, keys, Domain::SealV2, seal_hash.as_slice())
        .ok_or(Error::PqDevnetOff)?
        .with_block(block)
        .with_leansig(round, origin)
        .with_lean(lane)
        .with_signer(claimed)
        .recover(seal_hash, sig)
}

/// WP v0.6 sidecar QC signature of `expected` (the masternode of the signer-bitmap slot) over the
/// vote of `info` in the epoch of `gap`. `sig` is the sidecar's `qc_sigs[i]`: a hybrid signature
/// (`ecdsa || pq`), a bare post-quantum signature (pure-PQ stage), or a classical one; `ecdsa` is
/// the Stage P1 ECDSA counterpart when the sidecar carries the two halves separately. With `keys`
/// (the epoch's registered vote keys) the check is the hybrid scheme's, both halves included;
/// without keys the epoch is classical and only a 65-byte ECDSA signature counts.
#[allow(clippy::too_many_arguments)]
pub fn sidecar_qc_signer_ok(
    spec: &ChainSpec,
    keys: Option<&BTreeMap<Address, Bytes>>,
    info: &xone_primitives::BlockInfo,
    gap: u64,
    expected: Address,
    sig: &[u8],
    ecdsa: Option<&[u8]>,
) -> bool {
    let digest = cert::vote_digest(info, gap);
    sidecar_signer_ok(
        spec,
        keys,
        Domain::VoteV2,
        &cert::vote_payload(info, gap),
        &digest,
        (Some(gap), None, info.round),
        None,
        expected,
        sig,
        ecdsa,
    )
}

/// WP v0.6 sidecar proposer seal of `expected` (the block's coinbase) over
/// `header.hash_no_validator()` of block `block` in V2 round `round`. Same encodings as
/// [`sidecar_qc_signer_ok`]. `leansig` is [`seal_leansig`] of the header.
/// Unlike a V2 header seal, a v0.6 header commits `keccak256(seal_sig)` in `validator`, so a
/// pure-PQ seal is bound to one block hash and is accepted when the proposer's registered key
/// verifies it.
#[allow(clippy::too_many_arguments)]
pub fn sidecar_seal_signer_ok(
    spec: &ChainSpec,
    keys: Option<&BTreeMap<Address, Bytes>>,
    seal_hash: &B256,
    (block, round): (u64, u64),
    leansig: Option<Option<u64>>,
    expected: Address,
    sig: &[u8],
    ecdsa: Option<&[u8]>,
) -> bool {
    let leansig = leansig.map(|origin| SealLean {
        lane: Lean::V06,
        origin,
    });
    sidecar_seal_signer_ok_lean(
        spec,
        keys,
        seal_hash,
        (block, round),
        leansig,
        expected,
        sig,
        ecdsa,
    )
}

/// [`sidecar_seal_signer_ok`] with the seal's leanSig scheme and r0 ([`seal_lean`]).
#[allow(clippy::too_many_arguments)]
pub fn sidecar_seal_signer_ok_lean(
    spec: &ChainSpec,
    keys: Option<&BTreeMap<Address, Bytes>>,
    seal_hash: &B256,
    (block, round): (u64, u64),
    leansig: Option<SealLean>,
    expected: Address,
    sig: &[u8],
    ecdsa: Option<&[u8]>,
) -> bool {
    sidecar_signer_ok(
        spec,
        keys,
        Domain::SealV2,
        seal_hash.as_slice(),
        seal_hash,
        (None, Some(block), round),
        leansig,
        expected,
        sig,
        ecdsa,
    )
}

#[allow(clippy::too_many_arguments)]
fn sidecar_signer_ok(
    spec: &ChainSpec,
    keys: Option<&BTreeMap<Address, Bytes>>,
    domain: Domain,
    payload: &[u8],
    digest: &B256,
    (gap, block, round): (Option<u64>, Option<u64>, u64),
    seal_leansig: Option<SealLean>,
    expected: Address,
    sig: &[u8],
    ecdsa: Option<&[u8]>,
) -> bool {
    // In a leanSig epoch: a bare leanSig signature of the expected signer's registered key at the
    // leaf of `round`, no ECDSA half. A QC item is of the epoch of its gap; a seal of the epoch of
    // its block's switch block, with the r0 its caller found.
    let leansig = match gap {
        Some(g) => Lean::of_gap(spec, g).map(|lane| SealLean {
            lane,
            origin: lean_origin_of(spec.chain_id, lane),
        }),
        None => seal_leansig,
    };
    if let Some(SealLean { lane, origin }) = leansig {
        let (Some(keys), None, Some(origin), Some(t)) = (keys, ecdsa, origin, leansig_type(domain))
        else {
            return false;
        };
        return keys.get(&expected).is_some_and(|entry| {
            lean_entry_verifies(spec, lane, entry, t, digest, (round, origin), sig)
        });
    }
    // Stage P1: the post-quantum half and its ECDSA counterpart are carried separately. Both
    // halves must verify, so the pair is checked as the concatenated hybrid signature.
    let joined;
    let sig = match ecdsa {
        Some(ec) => {
            if ec.len() != CLASSICAL_SIG
                || hybrid_sig(spec).map(|n| n - CLASSICAL_SIG) != Some(sig.len())
            {
                return false;
            }
            joined = [ec, sig].concat();
            joined.as_slice()
        }
        None => sig,
    };
    let Some(keys) = keys.filter(|_| spec.pq_devnet()) else {
        if ecdsa.is_some() || sig.len() != CLASSICAL_SIG {
            return false;
        }
        return Secp.recover(digest, sig).is_ok_and(|who| who == expected);
    };
    let Some(scheme) = HybridScheme::new(spec, keys, domain, payload) else {
        return false;
    };
    let scheme = match gap {
        Some(g) => scheme.with_epoch(g),
        None => scheme,
    };
    let scheme = match block {
        Some(b) => scheme.with_block(b),
        None => scheme,
    };
    // Pure-PQ stage: a bare PQ signature names its signer by the registered key that verifies it.
    let pq_len = hybrid_sig(spec).map(|n| n - CLASSICAL_SIG);
    if domain == Domain::SealV2 && scheme.pure_pq() && pq_len == Some(sig.len()) {
        let m = message(domain, spec, payload);
        return keys.get(&expected).is_some_and(|key| {
            !key.is_empty() && pq_id(spec).is_some_and(|id| pq_devnet_verify(id, key, &m, sig))
        });
    }
    scheme.recover(digest, sig).is_ok_and(|who| who == expected)
}

/// A producer's ML-DSA-65 (or, for the `ecdsa+mldsa87` pair, ML-DSA-87) key of one registry role,
/// from an `xone-pq-2` or `xone-pq-1` keystore file
/// (`xone_signer::pq_keystore`), or held by the remote signer behind the safety unit
/// ([`Self::remote`]). It signs only inside the safety unit, after the intent is on
/// disk ([`crate::unit::SafetyUnit::set_pq_keys`]); its `Debug` prints nothing of the key. The seed
/// and the expanded key are wiped from memory when it is dropped (ml-dsa feature `zeroize`).
pub struct PqKey(Held);

/// Where the key of a role is.
enum Held {
    /// In this process.
    Local(ml_dsa::SigningKey<ml_dsa::MlDsa65>),
    /// In this process, ML-DSA-87 (`ecdsa+mldsa87` pair).
    Local87(ml_dsa::SigningKey<ml_dsa::MlDsa87>),
    /// In the remote signer; only the encoded public key is here.
    Remote(Bytes),
}

impl std::fmt::Debug for PqKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            Held::Local(_) => "PqKey(ML-DSA-65)",
            Held::Local87(_) => "PqKey(ML-DSA-87)",
            Held::Remote(_) => "PqKey(ML-DSA-65, remote)",
        })
    }
}

/// The pairwise check of `decrypt_checked`: the public key the stored seed derives.
struct Pair;

impl xone_signer::pq_keystore::PairCheck for Pair {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        if secret.len() != 32 {
            return None;
        }
        // Filled in place: no unwiped copy of the seed is left on the stack.
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(secret);
        PqKey::from_seed_for(id, &seed).map(|k| k.public_key().to_vec())
    }
}

/// Rewrites an `xone-pq-1` (GP5 geth) or `xone-pq-2` keystore file as `xone-pq-2` under the same
/// password, after the pair check (`xone pq convert`). Errors never name the key.
pub fn convert_key_file(
    json: &[u8],
    password: &xone_signer::Password,
    kdf: xone_signer::keystore_dir::Kdf,
) -> Result<String, String> {
    xone_signer::pq_keystore::convert(json, password, &Pair, kdf).map_err(|e| e.to_string())
}

/// A new ML-DSA-65 `xone-pq-2` keystore file of the FIPS 204 seed `xi` under `password`
/// (`xone pq keygen`), and the key's encoded public key. Errors never name the key.
pub fn new_key_file(
    xi: &[u8; 32],
    password: &xone_signer::Password,
    kdf: xone_signer::keystore_dir::Kdf,
) -> Result<(String, Bytes), String> {
    new_key_file_for(ML_DSA_65, xi, password, kdf)
}

/// [`new_key_file`] for the PQ id `id`: [`ML_DSA_65`] or [`ML_DSA_87`]; any other id is refused.
pub fn new_key_file_for(
    id: u16,
    xi: &[u8; 32],
    password: &xone_signer::Password,
    kdf: xone_signer::keystore_dir::Kdf,
) -> Result<(String, Bytes), String> {
    let public_key = PqKey::from_seed_for(id, xi)
        .ok_or_else(|| format!("PQ id {id:#06x} is not a hybrid consensus scheme"))?
        .public_key();
    let json = xone_signer::pq_keystore::encrypt(id, xi, &public_key, password, kdf)
        .map_err(|e| e.to_string())?;
    Ok((json, public_key))
}

impl PqKey {
    /// The key of the FIPS 204 seed `xi`. `xi` is borrowed as the seed array, not copied.
    pub fn from_seed(xi: &[u8; 32]) -> Self {
        Self(Held::Local(ml_dsa::SigningKey::from_seed(xi.into())))
    }

    /// The key of PQ id `id` ([`ML_DSA_65`] or [`ML_DSA_87`]) from the FIPS 204 seed `xi`; `None`
    /// for any other id.
    pub fn from_seed_for(id: u16, xi: &[u8; 32]) -> Option<Self> {
        match id {
            ML_DSA_65 => Some(Self::from_seed(xi)),
            ML_DSA_87 => Some(Self(Held::Local87(ml_dsa::SigningKey::from_seed(
                xi.into(),
            )))),
            _ => None,
        }
    }

    /// The PQ id of the key: [`ML_DSA_87`] for an ML-DSA-87 key, else [`ML_DSA_65`] (a remote key
    /// is always ML-DSA-65).
    pub fn id(&self) -> u16 {
        match self.0 {
            Held::Local87(_) => ML_DSA_87,
            Held::Local(_) | Held::Remote(_) => ML_DSA_65,
        }
    }

    /// The role key that the remote signer behind the safety unit holds, by its encoded public key
    /// (`xone_signer::remote::RemoteSigner::pq_public_keys`). The unit asks that signer for each
    /// signature ([`crate::unit::Backend::sign_pq`]) and checks the answer against this key.
    pub fn remote(public_key: Bytes) -> Result<Self, String> {
        if public_key.len() != xone_signer::remote::ML_DSA_65_PK {
            return Err(format!(
                "an ML-DSA-65 public key is {} bytes, not {}",
                public_key.len(),
                xone_signer::remote::ML_DSA_65_PK
            ));
        }
        Ok(Self(Held::Remote(public_key)))
    }

    /// Whether the remote signer holds this key.
    pub(crate) fn is_remote(&self) -> bool {
        matches!(self.0, Held::Remote(_))
    }

    /// Whether `sig` is a signature of this key's scheme over `m` by this key.
    pub fn verifies(&self, m: &[u8], sig: &[u8]) -> bool {
        pq_devnet_verify(self.id(), &self.public_key(), m, sig)
    }

    /// Opens an ML-DSA-65 or ML-DSA-87 `xone-pq-2` or `xone-pq-1` keystore file. On unix the file must not be readable or
    /// writable by group or others (0600 or tighter). Errors name the file, never the key.
    pub fn open(path: &std::path::Path, password: &xone_signer::Password) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{}: mode {:o}, a PQ key file must be 0600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
        let json = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let s = xone_signer::pq_keystore::decrypt_checked(&json, password, &Pair)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if s.secret.len() != 32 {
            return Err(format!(
                "{}: not an ML-DSA-65 or ML-DSA-87 key",
                path.display()
            ));
        }
        // Filled in place: no unwiped copy of the seed is left on the stack.
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&s.secret);
        Self::from_seed_for(s.algorithm, &seed)
            .ok_or_else(|| format!("{}: not an ML-DSA-65 or ML-DSA-87 key", path.display()))
    }

    /// The encoded public key (1,952 B; ML-DSA-87 2,592 B), as the registry holds it.
    pub fn public_key(&self) -> Bytes {
        match &self.0 {
            Held::Local(k) => k.expanded_key().verifying_key().encode().to_vec().into(),
            Held::Local87(k) => k.expanded_key().verifying_key().encode().to_vec().into(),
            Held::Remote(pk) => pk.clone(),
        }
    }

    /// ML-DSA-65 over `m`, empty context, deterministic: a retry of a persisted intent signs the
    /// same bytes, as the ECDSA half does.
    pub fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        match &self.0 {
            Held::Local(k) => k
                .expanded_key()
                .sign_deterministic(m, &[])
                .map(|s| s.encode().to_vec())
                .map_err(|_| "ML-DSA-65 signing failed".into()),
            Held::Local87(k) => k
                .expanded_key()
                .sign_deterministic(m, &[])
                .map(|s| s.encode().to_vec())
                .map_err(|_| "ML-DSA-87 signing failed".into()),
            Held::Remote(_) => Err("the remote signer holds this ML-DSA-65 key".into()),
        }
    }
}

/// The PQ keys of a producer, one per registry role, and the chain they sign for.
#[derive(Debug)]
pub struct PqKeys {
    pub(crate) spec: ChainSpec,
    pub(crate) vote: PqKey,
    pub(crate) timeout: PqKey,
    pub(crate) seal: PqKey,
}

impl PqKeys {
    /// `None` unless the chain spec sets `pq_devnet` (so never on a named network), and unless
    /// every key is of the chain's pair ([`pq_id`]): an ML-DSA-65 key on an `ecdsa+mldsa87` chain,
    /// or the reverse, would sign nothing that counts. `None` too on a chain whose pair has no
    /// hybrid id ([`pq_id`]).
    pub fn new(spec: &ChainSpec, vote: PqKey, timeout: PqKey, seal: PqKey) -> Option<Self> {
        let id = pq_id(spec);
        let same = [&vote, &timeout, &seal].iter().all(|k| Some(k.id()) == id);
        (spec.pq_devnet() && same).then(|| Self {
            spec: spec.clone(),
            vote,
            timeout,
            seal,
        })
    }

    /// The domain and `M'` of a vote, timeout or proposal whose today's digest is `digest` and
    /// whose payload is `payload` (`keccak256(payload)` for a vote or timeout, the seal hash
    /// itself for a proposal). `None` for a V1 seal, which stays classical. A payload that is not
    /// the digest's is refused, so the hybrid signature binds the persisted intent.
    pub(crate) fn prepare(
        &self,
        kind: Kind,
        digest: &B256,
        payload: &[u8],
    ) -> Option<Result<(Domain, Vec<u8>), ()>> {
        let (domain, bound) = match kind {
            Kind::Vote => (Domain::VoteV2, keccak256(payload) == *digest),
            Kind::Timeout => (Domain::TimeoutV2, keccak256(payload) == *digest),
            Kind::Propose => (Domain::SealV2, payload == digest.as_slice()),
            Kind::SealV1 => return None,
        };
        Some(match bound {
            true => Ok((domain, message(domain, &self.spec, payload))),
            false => Err(()),
        })
    }

    /// The keys of a producer whose three role keys its remote signer holds; `keys` is that
    /// signer's list. Refused unless the chain spec sets `pq_devnet` and the list has a key for each
    /// of `VoteV2`, `TimeoutV2` and `SealV2`.
    pub fn remote(spec: &ChainSpec, keys: &[(Domain, Bytes)]) -> Result<Self, String> {
        let key = |d: Domain| {
            let (_, pk) = keys.iter().find(|(k, _)| *k == d).ok_or_else(|| {
                format!("the remote signer holds no ML-DSA-65 key for {}", d.tag())
            })?;
            PqKey::remote(pk.clone()).map_err(|e| format!("{}: {e}", d.tag()))
        };
        Self::new(
            spec,
            key(Domain::VoteV2)?,
            key(Domain::TimeoutV2)?,
            key(Domain::SealV2)?,
        )
        .ok_or_else(|| {
            "the chain spec does not set pqDevnet, or its policy pair is not ML-DSA-65 (the remote signer holds ML-DSA-65 keys only)".into()
        })
    }

    /// The key of the role that signs `kind`.
    pub(crate) fn key(&self, kind: Kind) -> &PqKey {
        match kind {
            Kind::Vote => &self.vote,
            Kind::Timeout => &self.timeout,
            Kind::Propose | Kind::SealV1 => &self.seal,
        }
    }
}

/// The three local role keys of the reference remote signer (`xone pq signer`), served to a node
/// that holds none of them (`xone_signer::custody::Custody::with_pq`).
pub struct RoleKeys {
    vote: PqKey,
    timeout: PqKey,
    seal: PqKey,
}

impl RoleKeys {
    /// Refused for a key that is itself remote: the reference signer holds the keys it serves.
    pub fn new(vote: PqKey, timeout: PqKey, seal: PqKey) -> Result<Self, String> {
        if [&vote, &timeout, &seal].iter().any(|k| k.is_remote()) {
            return Err("the reference signer serves only keys it holds".into());
        }
        Ok(Self {
            vote,
            timeout,
            seal,
        })
    }

    fn key(&self, domain: Domain) -> Option<&PqKey> {
        match domain {
            Domain::VoteV2 => Some(&self.vote),
            Domain::TimeoutV2 => Some(&self.timeout),
            Domain::SealV2 => Some(&self.seal),
            _ => None,
        }
    }
}

impl xone_signer::custody::PqKeyBackend for RoleKeys {
    fn public_key(&self, domain: Domain) -> Option<Bytes> {
        self.key(domain).map(PqKey::public_key)
    }
    fn sign(
        &self,
        domain: Domain,
        message: &[u8],
    ) -> Result<Vec<u8>, xone_primitives::CryptoError> {
        self.key(domain)
            .ok_or(xone_primitives::CryptoError::Sign)?
            .sign(message)
            .map_err(|_| xone_primitives::CryptoError::Sign)
    }
}

/// A producer's SLH-DSA-SHA2-128s backup key ([`BACKUP_ALG`]), from an `xone-pq-2` keystore file
/// beside its role keys (`<prefix>-backup.json`). From the epoch of `pqBackupSwitchBlock` it signs
/// the producer's votes and timeouts in the backup family ([`BACKUP_SIG`]), inside the safety unit
/// after the intent is on disk ([`crate::unit::SafetyUnit::set_pq_backup_key`]). Its `Debug` prints
/// nothing of the key; fips205 wipes the key when it is dropped.
/// A producer's leanSig consensus key (WP v0.6), `0x0017` or `0x0018`, from an `xone-pq-2`
/// keystore whose secret is the 32-byte seed and the first and last leaf as big-endian `u32`. It
/// signs only inside the safety unit, after the intent is on disk
/// ([`crate::unit::SafetyUnit::set_leansig_key`]), at the leaf of its scheme's rule ([`Lean::leaf`]);
/// one leaf never signs two messages (the unit's record).
pub struct LeanSigKey {
    key: LeanSigning,
    public_key: Bytes,
    /// The last leaf of the key's range: reserved for the self-rotation signature ([`Self::sign_rotation`]);
    /// no consensus message or attestation is ever signed at it.
    last: u32,
}

/// The signing key of one leanSig scheme.
enum LeanSigning {
    V06(xone_evm::pq_leansig::SigningKey),
    P2(xone_evm::pq_leansig_p2::SigningKey),
}

impl LeanSigning {
    fn lane(&self) -> Lean {
        match self {
            Self::V06(_) => Lean::V06,
            Self::P2(_) => Lean::P2,
        }
    }

    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::V06(k) => k.public_key(),
            Self::P2(k) => k.public_key(),
        }
    }

    fn sign(&mut self, leaf: u32, msg: &[u8; 32]) -> Option<Vec<u8>> {
        match self {
            Self::V06(k) => k.sign(leaf, msg),
            Self::P2(k) => k.sign(leaf, msg),
        }
    }
}

impl std::fmt::Debug for LeanSigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LeanSigKey({:#06x})", self.key.lane().id())
    }
}

/// Removes a scratch key cache when it drops.
struct ScratchGuard(std::path::PathBuf);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let mut tmp = self.0.clone().into_os_string();
        tmp.push(".tmp");
        let _ = std::fs::remove_file(tmp);
    }
}

/// A leanSig key on a scratch copy of its cache ([`LeanSigKey::open_scratch`]).
pub struct ScratchLeanSigKey {
    pub key: LeanSigKey,
    _guard: ScratchGuard,
}

/// The pair check of a leanSig keystore: builds the key through its encrypted cache and keeps it,
/// so the file is expanded at most once.
struct LeanSigPair {
    cache: std::path::PathBuf,
    expected: Option<Vec<u8>>,
    key: std::cell::RefCell<Option<LeanSigning>>,
    last: std::cell::Cell<u32>,
}

impl xone_signer::pq_keystore::PairCheck for LeanSigPair {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        let lane = [Lean::V06, Lean::P2].into_iter().find(|l| l.id() == id)?;
        let k = LeanSigKey::key_of_secret(
            lane,
            secret,
            Some((self.cache.as_path(), self.expected.as_deref())),
        )?;
        let pk = k.public_key();
        self.last
            .set(u32::from_be_bytes(secret.get(36..40)?.try_into().ok()?));
        *self.key.borrow_mut() = Some(k);
        Some(pk)
    }
}

impl LeanSigKey {
    /// The key of `lane` of a 40-byte stored secret, through the encrypted cache `(path, expected
    /// public key)` when one is given.
    fn key_of_secret(
        lane: Lean,
        secret: &[u8],
        cache: Option<(&std::path::Path, Option<&[u8]>)>,
    ) -> Option<LeanSigning> {
        use xone_evm::{pq_leansig as v06, pq_leansig_p2 as p2};
        let secret: &[u8; 40] = secret.try_into().ok()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&secret[..32]);
        let first = u32::from_be_bytes(secret[32..36].try_into().ok()?);
        let last = u32::from_be_bytes(secret[36..40].try_into().ok()?);
        Some(match (lane, cache) {
            (Lean::V06, Some((path, pk))) => {
                LeanSigning::V06(v06::SigningKey::open_cached(*seed, first, last, path, pk)?)
            }
            (Lean::V06, None) => LeanSigning::V06(v06::SigningKey::from_seed(*seed, first, last)?),
            (Lean::P2, Some((path, pk))) => {
                LeanSigning::P2(p2::SigningKey::open_cached(*seed, first, last, path, pk)?)
            }
            (Lean::P2, None) => LeanSigning::P2(p2::SigningKey::from_seed(*seed, first, last)?),
        })
    }

    /// The `0x0017` key of a 40-byte stored secret (`seed || first_be4 || last_be4`). Slow: builds
    /// at least `2^17` one-time keys.
    pub fn from_secret(secret: &[u8]) -> Option<Self> {
        Self::from_secret_of(Lean::V06, secret)
    }

    /// [`Self::from_secret`] for the scheme `lane`.
    pub fn from_secret_of(lane: Lean, secret: &[u8]) -> Option<Self> {
        Self::key_of_secret(lane, secret, None).map(|k| Self::with_key(k, secret))
    }

    /// [`Self::from_secret`] through the encrypted cache file `cache`: loaded in seconds
    /// when it authenticates and matches the range, else built and written.
    pub fn from_secret_cached(secret: &[u8], cache: &std::path::Path) -> Option<Self> {
        Self::from_secret_cached_of(Lean::V06, secret, cache)
    }

    /// [`Self::from_secret_cached`] for the scheme `lane` (each scheme seals its cache under its own
    /// label).
    pub fn from_secret_cached_of(
        lane: Lean,
        secret: &[u8],
        cache: &std::path::Path,
    ) -> Option<Self> {
        Self::key_of_secret(lane, secret, Some((cache, None))).map(|k| Self::with_key(k, secret))
    }

    fn with_key(key: LeanSigning, secret: &[u8]) -> Self {
        let public_key = key.public_key().into();
        let last = secret
            .get(36..40)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_be_bytes);
        Self {
            key,
            public_key,
            last,
        }
    }

    /// The scheme of this key.
    pub fn lane(&self) -> Lean {
        self.key.lane()
    }

    /// The cache file of a leanSig key file: `<key file>.tree`.
    pub fn cache_path(key_file: &std::path::Path) -> std::path::PathBuf {
        let mut p = key_file.as_os_str().to_owned();
        p.push(".tree");
        p.into()
    }

    /// Opens a leanSig `xone-pq-2` keystore file (0600, as every PQ key file) of `0x0017` or
    /// `0x0018`, with its built key from the encrypted cache [`Self::cache_path`] when that is valid
    /// for the stored public key and range; otherwise the key is built and the cache written. Errors
    /// name the file, never the key.
    pub fn open(path: &std::path::Path, password: &xone_signer::Password) -> Result<Self, String> {
        Self::open_with_cache(path, password, Self::cache_path(path))
    }

    /// [`Self::open`] with the key cache at `cache` instead of [`Self::cache_path`].
    fn open_with_cache(
        path: &std::path::Path,
        password: &xone_signer::Password,
        cache: std::path::PathBuf,
    ) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{}: mode {:o}, a PQ key file must be 0600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
        let json = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        // The stored public key only selects the cache; decrypt_checked then checks the key it
        // yields against the MAC-checked public key.
        let pair = LeanSigPair {
            cache,
            expected: xone_signer::pq_keystore::stored_public_key(&json).ok(),
            key: std::cell::RefCell::new(None),
            last: std::cell::Cell::new(0),
        };
        let s = xone_signer::pq_keystore::decrypt_checked(&json, password, &pair)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        match pair.key.into_inner() {
            Some(key) if s.algorithm == key.lane().id() => Ok(Self {
                key,
                public_key: s.public_key.into(),
                last: pair.last.get(),
            }),
            _ => Err(format!("{}: not a leanSig key", path.display())),
        }
    }

    /// The 52-byte public key, as the registry holds it.
    pub fn public_key(&self) -> &Bytes {
        &self.public_key
    }

    /// The leaf of a self-rotation signature: the last leaf of the key's range. No seal, vote,
    /// timeout or attestation is signed there ([`Self::sign_consensus`], [`Self::sign_attestation`]
    /// refuse it), and a key that rotates stops signing consensus messages long before it.
    pub fn rotation_leaf(&self) -> u32 {
        self.last
    }

    /// The signature of a self-rotation: `digest` at [`Self::rotation_leaf`], checked against the
    /// public key. It moves the key's prepared window to its last bottom tree and the window only
    /// moves forward: call this on a scratch key ([`Self::open_scratch`]), never on the key a node
    /// signs with.
    pub fn sign_rotation(&mut self, digest: &B256) -> Result<Vec<u8>, String> {
        let sig = self
            .key
            .sign(self.last, &digest.0)
            .ok_or("leanSig refused the last leaf of its range")?;
        if !self
            .lane()
            .verify(&self.public_key, digest.as_slice(), &sig)
        {
            return Err("leanSig signature failed post-sign self-verification".into());
        }
        Ok(sig)
    }

    /// [`Self::open`] on a scratch copy of the key cache (`<cache>.scratch-<pid>`, 0600): the key
    /// may move its prepared window and the cache of a running node stays where it is. The copy is
    /// removed when the returned guard drops.
    pub fn open_scratch(
        path: &std::path::Path,
        password: &xone_signer::Password,
    ) -> Result<ScratchLeanSigKey, String> {
        let live = Self::cache_path(path);
        let mut scratch = live.as_os_str().to_owned();
        scratch.push(format!(".scratch-{}", std::process::id()));
        let scratch = std::path::PathBuf::from(scratch);
        let guard = ScratchGuard(scratch.clone());
        match std::fs::read(&live) {
            Ok(bytes) => {
                use std::io::Write as _;
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create(true).truncate(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
                o.open(&scratch)
                    .and_then(|mut f| f.write_all(&bytes))
                    .map_err(|e| format!("{}: {e}", scratch.display()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", live.display())),
        }
        let key = Self::open_with_cache(path, password, scratch)?;
        Ok(ScratchLeanSigKey { key, _guard: guard })
    }

    /// The proof of possession of a registration or rotation: `digest` at leaf 0, which no consensus
    /// message uses. Checked against the public key before it is returned.
    pub fn sign_pop(&mut self, digest: &B256) -> Result<Vec<u8>, String> {
        let sig = self
            .key
            .sign(0, &digest.0)
            .ok_or("leanSig refused leaf 0 (the key's range starts above it)")?;
        if !self
            .lane()
            .verify(&self.public_key, digest.as_slice(), &sig)
        {
            return Err("leanSig signature failed post-sign self-verification".into());
        }
        Ok(sig)
    }

    /// The epoch attestation of a `0x0017` key: the 32-byte Option B attestation `digest` itself at
    /// `leaf` (type 3 of the leaf rule), checked against the public key before it is returned. The
    /// caller keeps the (epoch, digest) record. A `0x0018` key has no attestation leaf and refuses.
    pub fn sign_attestation(&mut self, leaf: u32, digest: &B256) -> Result<Vec<u8>, String> {
        use xone_evm::pq_leansig as ls;
        if self.lane() != Lean::V06 {
            return Err("a leanSig 0x0018 key has no epoch-attestation leaf".into());
        }
        if leaf < 4 || !leaf.is_multiple_of(4) {
            return Err(format!("leaf {leaf} is not an epoch-attestation leaf"));
        }
        if leaf == self.last {
            return Err(format!(
                "leaf {leaf} is reserved for the key's self-rotation"
            ));
        }
        let sig = self
            .key
            .sign(leaf, &digest.0)
            .ok_or_else(|| format!("leanSig refused leaf {leaf}"))?;
        if !ls::verify(&self.public_key, digest.as_slice(), &sig) {
            return Err("leanSig signature failed post-sign self-verification".into());
        }
        Ok(sig)
    }

    /// The 2,540-byte signature of `(msg_type, digest)` at the leaf of `(round, origin)` under this
    /// key's scheme, checked against the public key before it is returned.
    pub fn sign_consensus(
        &mut self,
        chain_id: u64,
        msg_type: u8,
        digest: &B256,
        (round, origin): (u64, u64),
    ) -> Result<Vec<u8>, String> {
        use xone_evm::pq_leansig as ls;
        let lane = self.lane();
        let leaf = lane
            .leaf(round, origin, msg_type)
            .ok_or_else(|| format!("no leanSig leaf for round {round} from r0 {origin}"))?;
        if leaf == self.last {
            return Err(format!(
                "leaf {leaf} is reserved for the key's self-rotation"
            ));
        }
        let m = ls::consensus_message(chain_id, msg_type, &digest.0);
        let sig = self
            .key
            .sign(leaf, &m)
            .ok_or_else(|| format!("leanSig refused leaf {leaf}"))?;
        if !lane.verify_consensus(
            &self.public_key,
            chain_id,
            (round, origin),
            msg_type,
            &digest.0,
            &sig,
        ) {
            return Err("leanSig signature failed post-sign self-verification".into());
        }
        Ok(sig)
    }
}

pub struct BackupKey(fips205::slh_dsa_sha2_128s::PrivateKey);

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKey(SLH-DSA-SHA2-128s)")
    }
}

/// The pairwise check of a backup keystore: the public key that FIPS 205 key generation derives
/// from the stored `SK.seed || SK.prf || PK.seed` (the root is computed again, not read back).
struct BackupPair;

impl xone_signer::pq_keystore::PairCheck for BackupPair {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        let seeds = <&[u8; 48]>::try_from(secret.get(..48).filter(|_| secret.len() == 64)?).ok()?;
        (id == BACKUP_ALG).then(|| BackupKey::from_secret(seeds).public_key().to_vec())
    }
}

impl BackupKey {
    /// The key of `SK.seed || SK.prf || PK.seed` (16 bytes each, FIPS 205 Algorithm 18): fresh
    /// seeds, or the first 48 bytes of a stored secret key, whose `PK.root` is computed again.
    pub fn from_secret(seeds: &[u8; 48]) -> Self {
        use fips205::traits::KeyGen as _;
        let mut s = Zeroizing::new([[0u8; 16]; 3]);
        for (i, part) in s.iter_mut().enumerate() {
            part.copy_from_slice(&seeds[16 * i..16 * (i + 1)]);
        }
        let (_, sk) = fips205::slh_dsa_sha2_128s::KG::keygen_from_seed(&s[0], &s[1], &s[2]);
        Self(sk)
    }

    /// Opens an SLH-DSA-SHA2-128s `xone-pq-2` keystore file (0600 on unix). Errors name the file,
    /// never the key.
    pub fn open(path: &std::path::Path, password: &xone_signer::Password) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{}: mode {:o}, a PQ key file must be 0600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
        let json = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let s = xone_signer::pq_keystore::decrypt_checked(&json, password, &BackupPair)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if s.algorithm != BACKUP_ALG || s.secret.len() != 64 {
            return Err(format!("{}: not an SLH-DSA-SHA2-128s key", path.display()));
        }
        let seeds = <&[u8; 48]>::try_from(&s.secret[..48])
            .map_err(|_| format!("{}: not an SLH-DSA-SHA2-128s key", path.display()))?;
        Ok(Self::from_secret(seeds))
    }

    /// The 64-byte secret key, as an `xone-pq-2` keystore stores it (`xone network init --pq-backup`).
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        use fips205::traits::SerDes as _;
        Zeroizing::new(self.0.clone().into_bytes())
    }

    /// The 32-byte public key `PK.seed || PK.root`, whose commitment the registry holds
    /// ([`pq_registry::backup_commitment`]).
    pub fn public_key(&self) -> Bytes {
        use fips205::traits::{SerDes as _, Signer as _};
        self.0.get_public_key().into_bytes().to_vec().into()
    }

    /// SLH-DSA-SHA2-128s over `m`, empty context, deterministic (`opt_rand = PK.seed`): a retry of
    /// a persisted intent signs the same bytes, as the ECDSA half does.
    pub fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        use fips205::traits::Signer as _;
        self.0
            .try_sign(m, &[], false)
            .map(|s| s.to_vec())
            .map_err(|_| "SLH-DSA-SHA2-128s signing failed".into())
    }

    /// Whether a signature is a valid SLH-DSA-SHA2-128s signature of this key over a message.
    pub fn verifies(&self, m: &[u8], sig: &[u8]) -> bool {
        use fips205::traits::{Signer as _, Verifier as _};
        let Ok(sig_arr) = <&[u8; fips205::slh_dsa_sha2_128s::SIG_LEN]>::try_from(sig) else {
            return false;
        };
        self.0.get_public_key().verify(m, sig_arr, &[])
    }
}

#[cfg(test)]
mod tests {
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    use k256::ecdsa::SigningKey;
    use xone_chainspec::Network;
    use xone_primitives::BlockInfo;

    use super::*;

    struct Node {
        ec: SigningKey,
        pq: ml_dsa_65::PrivateKey,
        pk: Bytes,
        who: Address,
    }

    fn node(i: u8) -> Node {
        let ec = SigningKey::from_slice(&[i + 1; 32]).unwrap();
        let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[i + 1; 32]);
        let p = ec.verifying_key().to_encoded_point(false);
        let who = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
        Node {
            ec,
            pq,
            pk: pk.into_bytes().to_vec().into(),
            who,
        }
    }

    fn ecdsa(n: &Node, digest: &B256) -> Vec<u8> {
        let (s, id) = n.ec.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut b = s.to_bytes().to_vec();
        b.push(id.to_byte());
        b
    }

    /// A hybrid signature over `M'`, with ML-DSA randomness `rnd`.
    fn hybrid(n: &Node, m: &[u8], rnd: u8) -> Bytes {
        let pq = n.pq.try_sign_with_seed(&[rnd; 32], m, &[]).unwrap();
        [ecdsa(n, &keccak256(m)), pq.to_vec()].concat().into()
    }

    fn devnet() -> ChainSpec {
        let mut s = Network::Devnet.spec();
        s.set_pq_devnet(true);
        s
    }

    struct Set {
        nodes: Vec<Node>,
        keys: BTreeMap<Address, Bytes>,
        list: Vec<Address>,
    }

    /// Four masternodes, all with a registered key.
    fn set() -> Set {
        let nodes: Vec<Node> = (0..4).map(node).collect();
        let keys = nodes.iter().map(|n| (n.who, n.pk.clone())).collect();
        let list = nodes.iter().map(|n| n.who).collect();
        Set { nodes, keys, list }
    }

    fn info() -> BlockInfo {
        BlockInfo {
            hash: B256::repeat_byte(7),
            round: 9,
            number: 100,
        }
    }

    fn qc(spec: &ChainSpec, s: &Set, signers: &[usize]) -> QuorumCert {
        let m = message(Domain::VoteV2, spec, &cert::vote_payload(&info(), 50));
        QuorumCert {
            proposed_block_info: info(),
            signatures: signers
                .iter()
                .map(|&i| hybrid(&s.nodes[i], &m, 9))
                .collect(),
            gap_number: 50,
        }
    }

    fn tc(spec: &ChainSpec, s: &Set, signers: &[usize]) -> TimeoutCert {
        let m = message(Domain::TimeoutV2, spec, &cert::timeout_payload(9, 50));
        TimeoutCert {
            round: 9,
            signatures: signers
                .iter()
                .map(|&i| hybrid(&s.nodes[i], &m, 9))
                .collect(),
            gap_number: 50,
        }
    }

    fn ctx(list: &[Address]) -> TcContext<'_> {
        TcContext {
            snapshot_candidates: 4,
            masternodes: list,
            threshold: 0.667,
        }
    }

    #[test]
    fn a_hybrid_qc_and_tc_at_the_threshold_pass_and_a_signer_counts_once() {
        let (spec, s) = (devnet(), set());
        assert_eq!(
            verify_qc(
                &spec,
                Family::MlDsa,
                &s.keys,
                &qc(&spec, &s, &[0, 1, 2]),
                &s.list,
                0.667
            ),
            Ok(())
        );
        assert_eq!(
            verify_tc(
                &spec,
                Family::MlDsa,
                &s.keys,
                &tc(&spec, &s, &[1, 2, 3]),
                &ctx(&s.list)
            ),
            Ok(())
        );
        // a second valid signature of node 0 (other ML-DSA randomness, other bytes) counts once
        let mut q = qc(&spec, &s, &[0, 1]);
        let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        q.signatures.push(hybrid(&s.nodes[0], &m, 3));
        assert_ne!(q.signatures[0], q.signatures[2]);
        assert!(matches!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::BelowThreshold { unique: 2, .. })
        ));
    }

    /// V-B2: an ECDSA-only vote over today's digest from a masternode with a registered key; a
    /// masternode with no registered key still votes as today.
    #[test]
    fn v_b2_ecdsa_only_vote_of_a_keyed_masternode_is_refused() {
        let (spec, mut s) = (devnet(), set());
        let mut q = qc(&spec, &s, &[0, 1]);
        let legacy = ecdsa(&s.nodes[2], &cert::qc_digest(&q));
        q.signatures.push(legacy.into());
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::PqSignature(s.nodes[2].who))
        );
        s.keys.remove(&s.nodes[2].who);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
        // and a hybrid signature from a masternode without a registered key is refused
        let q = qc(&spec, &s, &[0, 1, 2]);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::PqSignature(s.nodes[2].who))
        );
    }

    /// V-B3: q-1 valid votes and one with a valid ECDSA part and a wrong PQ part.
    #[test]
    fn v_b3_a_wrong_pq_part_is_not_counted() {
        let (spec, s) = (devnet(), set());
        let mut q = qc(&spec, &s, &[0, 1, 2]);
        let mut bad = q.signatures[2].to_vec();
        bad[CLASSICAL_SIG + 10] ^= 1;
        q.signatures[2] = bad.into();
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::PqSignature(s.nodes[2].who))
        );
    }

    /// V-B5: a TC of chain A on chain B (other chain id, or same id and other genesis hash).
    #[test]
    fn v_b5_a_timeout_of_another_chain_is_refused() {
        let (spec, s) = (devnet(), set());
        let t = tc(&spec, &s, &[0, 1, 2]);
        let mut other_id = devnet();
        other_id.chain_id += 1;
        let mut other_genesis = devnet();
        other_genesis.genesis_hash = B256::repeat_byte(1);
        for b in [other_id, other_genesis] {
            assert!(matches!(
                verify_tc(&b, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
                Err(Error::PqSignature(_) | Error::SignerNotMasternode(_))
            ));
        }
    }

    /// V-B6: a vote signature replayed as a timeout and as a seal.
    #[test]
    fn v_b6_a_vote_is_neither_a_timeout_nor_a_seal() {
        let (spec, s) = (devnet(), set());
        // the timeout payload equal to the vote payload: only the tag tells them apart
        let payload = cert::vote_payload(&info(), 50);
        let vote = hybrid(&s.nodes[0], &message(Domain::VoteV2, &spec, &payload), 9);
        for domain in [Domain::TimeoutV2, Domain::SealV2] {
            let scheme = HybridScheme::new(&spec, &s.keys, domain, &payload).unwrap();
            assert!(scheme.recover(&B256::ZERO, &vote).is_err(), "{domain:?}");
        }
        let scheme = HybridScheme::new(&spec, &s.keys, Domain::VoteV2, &payload).unwrap();
        assert_eq!(scheme.recover(&B256::ZERO, &vote), Ok(s.nodes[0].who));
    }

    /// V-B7: over the byte cap is refused before any signature is looked at (these would not recover).
    #[test]
    fn v_b7_byte_cap_comes_before_verification() {
        let (spec, s) = (devnet(), set());
        let junk = |n: usize| vec![Bytes::from(vec![0u8; HYBRID_SIG]); n];
        let big = QuorumCert {
            proposed_block_info: info(),
            signatures: junk(109),
            gap_number: 50,
        };
        let refused = Err(Error::SignatureBytes {
            bytes: 109 * HYBRID_SIG,
            cap: BYTE_CAP,
        });
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &big, &s.list, 0.667),
            refused
        );
        let t = TimeoutCert {
            round: 9,
            signatures: junk(109),
            gap_number: 50,
        };
        assert_eq!(
            verify_tc(&spec, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
            refused
        );
        let at_cap = QuorumCert {
            signatures: junk(108),
            ..big
        };
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &at_cap, &s.list, 0.667),
            Err(Error::SignatureUnrecoverable)
        );
        assert_eq!(
            Some(HYBRID_SIG),
            xone_primitives::hybrid_signature_len(ML_DSA_65)
        );
    }

    /// The devnet with the `ecdsa+mldsa87` policy pair. Only the pair is read by the
    /// consensus code; the row's other fields are those of the issue.
    fn devnet87() -> ChainSpec {
        use xone_chainspec::{
            PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyMode,
            PolicyPair, PqPolicy,
        };
        let mut s = devnet();
        s.pq_policy = Some(PqPolicy {
            version: 1,
            consensus: PolicyConsensus {
                pair: PolicyPair::EcdsaMlDsa87,
                mode: PolicyMode::Hybrid,
                aggregate: PolicyAggregate::None,
            },
            accounts: PolicyAccounts {
                schemes: vec![3],
                mode: PolicyMode::Hybrid,
            },
            min_category: 5,
            activation: PolicyActivation {
                registration: 1800,
                hybrid: 3600,
                pq_only: None,
            },
        });
        s
    }

    /// The nodes with their ML-DSA-87 keys, the key map and the masternode list of [`set87`].
    type Set87 = (Vec<(Node, PqKey)>, BTreeMap<Address, Bytes>, Vec<Address>);

    /// Four masternodes with ML-DSA-87 keys (`PqKey::from_seed_for`), and their hybrid signature
    /// over `m`: ECDSA over keccak256(M') then deterministic ML-DSA-87 (4,627 B).
    fn set87() -> Set87 {
        let nodes: Vec<(Node, PqKey)> = (0..4)
            .map(|i| {
                (
                    node(i),
                    PqKey::from_seed_for(ML_DSA_87, &[i + 40; 32]).unwrap(),
                )
            })
            .collect();
        let keys = nodes.iter().map(|(n, k)| (n.who, k.public_key())).collect();
        let list = nodes.iter().map(|(n, _)| n.who).collect();
        (nodes, keys, list)
    }

    fn hybrid87(n: &(Node, PqKey), m: &[u8]) -> Bytes {
        [ecdsa(&n.0, &keccak256(m)), n.1.sign(m).unwrap()]
            .concat()
            .into()
    }

    /// On an `ecdsa+mldsa87` chain a QC, a TC and a seal of 65 + 4,627-byte hybrid
    /// signatures verify; `M'` carries id 3, so the same keys over the ML-DSA-65 `M'` do not count;
    /// a 4,626 or 4,628-byte PQ half and an ML-DSA-65-sized item are refused before verification;
    /// and the ML-DSA-87 byte cap is 108 items of 4,692 bytes.
    #[test]
    fn the_mldsa87_pair_verifies_its_own_size_only() {
        let (spec, spec65) = (devnet87(), devnet());
        assert_eq!(
            (pq_id(&spec), hybrid_sig(&spec)),
            (Some(ML_DSA_87), Some(4_692))
        );
        assert_eq!(
            (pq_id(&spec65), hybrid_sig(&spec65)),
            (Some(ML_DSA_65), Some(HYBRID_SIG))
        );
        assert_eq!(
            Some(HYBRID_SIG_87),
            xone_primitives::hybrid_signature_len(ML_DSA_87)
        );
        let (nodes, keys, list) = set87();
        assert!(keys.values().all(|k| k.len() == 2_592));
        let vm = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        assert_ne!(
            vm,
            message(Domain::VoteV2, &spec65, &cert::vote_payload(&info(), 50))
        );
        let q = QuorumCert {
            proposed_block_info: info(),
            signatures: nodes[..3].iter().map(|n| hybrid87(n, &vm)).collect(),
            gap_number: 50,
        };
        assert!(q.signatures.iter().all(|s| s.len() == HYBRID_SIG_87));
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &keys, &q, &list, 0.667),
            Ok(())
        );
        let tm = message(Domain::TimeoutV2, &spec, &cert::timeout_payload(9, 50));
        let t = TimeoutCert {
            round: 9,
            signatures: nodes[1..].iter().map(|n| hybrid87(n, &tm)).collect(),
            gap_number: 50,
        };
        assert_eq!(
            verify_tc(&spec, Family::MlDsa, &keys, &t, &ctx(&list)),
            Ok(())
        );
        let h = B256::repeat_byte(0x33);
        let seal = hybrid87(&nodes[2], &message(Domain::SealV2, &spec, h.as_slice()));
        assert_eq!(seal_signer(&spec, &keys, &h, &seal), Ok(nodes[2].0.who));
        // the same keys signing the ML-DSA-65 `M'` (id 2): the ECDSA half recovers another
        // address or the PQ half fails, never a counted vote
        let m65 = xone_evm::fees::hybrid_message_for(
            &spec,
            Domain::VoteV2,
            ML_DSA_65,
            &cert::vote_payload(&info(), 50),
        );
        let wrong = QuorumCert {
            signatures: nodes[..3].iter().map(|n| hybrid87(n, &m65)).collect(),
            ..q.clone()
        };
        assert!(verify_qc(&spec, Family::MlDsa, &keys, &wrong, &list, 0.667).is_err());
        // a PQ half one byte short or long, and an ML-DSA-65-sized item: refused before verification
        let scheme = HybridScheme::new(
            &spec,
            &keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap();
        let good = q.signatures[0].to_vec();
        let short = good[..good.len() - 1].to_vec();
        let long = [&good[..], &[0u8]].concat();
        assert_eq!((short.len(), long.len()), (65 + 4_626, 65 + 4_628));
        for bad in [short, long, vec![0u8; HYBRID_SIG]] {
            assert_eq!(
                scheme.recover(&B256::ZERO, &bad),
                Err(Error::SignatureUnrecoverable),
                "{} bytes",
                bad.len()
            );
            assert!(!xone_evm::precompiles::pq_devnet_verify(
                ML_DSA_87,
                &keys[&nodes[0].0.who],
                &vm,
                &bad[CLASSICAL_SIG.min(bad.len())..]
            ));
        }
        assert_eq!(scheme.recover(&B256::ZERO, &good), Ok(nodes[0].0.who));
        // an ML-DSA-65 chain refuses the ML-DSA-87 item by size
        let s65 = HybridScheme::new(
            &spec65,
            &keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap();
        assert_eq!(
            s65.recover(&B256::ZERO, &good),
            Err(Error::SignatureUnrecoverable)
        );
        // V-B7 under the ML-DSA-87 cap
        assert_eq!(BYTE_CAP_87, 108 * 4_692);
        assert_eq!(Family::MlDsa.byte_cap_on(&spec), BYTE_CAP_87);
        assert_eq!(Family::MlDsa.byte_cap_on(&spec65), BYTE_CAP);
        assert_eq!(Family::Backup.byte_cap_on(&spec), BACKUP_BYTE_CAP);
        let junk = QuorumCert {
            signatures: vec![Bytes::from(vec![0u8; HYBRID_SIG_87]); 109],
            ..q
        };
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &keys, &junk, &list, 0.667),
            Err(Error::SignatureBytes {
                bytes: 109 * HYBRID_SIG_87,
                cap: BYTE_CAP_87
            })
        );
    }

    /// One mapping of the policy pair to the hybrid PQ id, shared with the block author's recovery
    /// (`xone_evm::fees::hybrid_pq_id`): ids 2 and 3 map to themselves, and a pair with no hybrid
    /// id (the `ecdsa+leanxmss` row, which the policy loader refuses) maps to none. On such a chain
    /// no role key is taken, and every hybrid-sized signature, a real ML-DSA-65 one too, is refused
    /// before verification.
    #[test]
    fn a_pair_without_a_hybrid_id_is_refused() {
        let (spec, spec65) = (devnet87(), devnet());
        assert_eq!(pq_id(&spec), xone_evm::fees::hybrid_pq_id(&spec));
        assert_eq!(pq_id(&spec65), xone_evm::fees::hybrid_pq_id(&spec65));
        let mut lean = devnet87();
        lean.pq_policy.as_mut().unwrap().consensus.pair = xone_chainspec::PolicyPair::EcdsaLeanXmss;
        assert_eq!(lean.pq_consensus_id(), 0x0006);
        assert_eq!((pq_id(&lean), hybrid_sig(&lean)), (None, None));
        assert_eq!(xone_evm::fees::hybrid_pq_id(&lean), None);
        let k65 = || PqKey::from_seed(&[9; 32]);
        let k87 = || PqKey::from_seed_for(ML_DSA_87, &[9; 32]).unwrap();
        assert!(PqKeys::new(&lean, k65(), k65(), k65()).is_none());
        assert!(PqKeys::new(&lean, k87(), k87(), k87()).is_none());
        let s = set();
        let payload = cert::vote_payload(&info(), 50);
        let scheme = HybridScheme::new(&lean, &s.keys, Domain::VoteV2, &payload).unwrap();
        for len in [HYBRID_SIG, HYBRID_SIG_87] {
            assert_eq!(
                scheme.recover(&B256::ZERO, &vec![0u8; len]),
                Err(Error::SignatureUnrecoverable),
                "{len} bytes"
            );
        }
        let sig = hybrid(&s.nodes[0], &message(Domain::VoteV2, &lean, &payload), 9);
        assert_eq!(
            scheme.recover(&B256::ZERO, &sig),
            Err(Error::SignatureUnrecoverable)
        );
    }

    /// `PqKeys` takes role keys of the chain's pair only, and an ML-DSA-87 key file round
    /// trips through the keystore with id 3.
    #[test]
    fn role_keys_must_be_of_the_chain_pair() {
        let (spec, spec65) = (devnet87(), devnet());
        let k87 = || PqKey::from_seed_for(ML_DSA_87, &[9; 32]).unwrap();
        let k65 = || PqKey::from_seed(&[9; 32]);
        assert!(PqKeys::new(&spec, k87(), k87(), k87()).is_some());
        assert!(PqKeys::new(&spec, k87(), k65(), k87()).is_none());
        assert!(PqKeys::new(&spec65, k65(), k65(), k65()).is_some());
        assert!(PqKeys::new(&spec65, k87(), k87(), k87()).is_none());
        assert!(PqKey::from_seed_for(0x0004, &[9; 32]).is_none());
        let m = b"m";
        assert!(k87().verifies(m, &k87().sign(m).unwrap()));
        assert_eq!(k87().sign(m).unwrap().len(), 4_627);
        let pw = xone_signer::Password::new(b"pw".to_vec());
        let (json, pk) = new_key_file_for(
            ML_DSA_87,
            &[9; 32],
            &pw,
            xone_signer::keystore_dir::Kdf::Light,
        )
        .unwrap();
        assert_eq!(pk, k87().public_key());
        let s = xone_signer::pq_keystore::decrypt_checked(json.as_bytes(), &pw, &Pair).unwrap();
        assert_eq!(s.algorithm, ML_DSA_87);
        assert!(
            new_key_file_for(0x0004, &[9; 32], &pw, xone_signer::keystore_dir::Kdf::Light).is_err()
        );
    }

    #[test]
    fn the_seal_is_bound_to_chain_header_and_domain() {
        let (spec, s) = (devnet(), set());
        let h = B256::repeat_byte(0x33);
        let seal = hybrid(
            &s.nodes[1],
            &message(Domain::SealV2, &spec, h.as_slice()),
            9,
        );
        assert_eq!(seal_signer(&spec, &s.keys, &h, &seal), Ok(s.nodes[1].who));
        assert!(seal_signer(&spec, &s.keys, &B256::repeat_byte(0x34), &seal).is_err());
        let mut other = devnet();
        other.chain_id += 1;
        assert!(seal_signer(&other, &s.keys, &h, &seal).is_err());
    }

    /// No named network reaches the hybrid scheme, even with valid hybrid signatures.
    #[test]
    fn hybrid_is_unreachable_on_every_named_network() {
        let s = set();
        for n in classical_networks() {
            let spec = n.spec();
            assert!(!spec.pq_devnet());
            let mut on = spec.clone();
            on.set_pq_devnet(true);
            let q = qc(&on, &s, &[0, 1, 2]);
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
                Err(Error::PqDevnetOff),
                "{n:?}"
            );
            let t = tc(&on, &s, &[0, 1, 2]);
            assert_eq!(
                verify_tc(&spec, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
                Err(Error::PqDevnetOff)
            );
            assert_eq!(
                seal_signer(&spec, &s.keys, &B256::ZERO, &q.signatures[0]),
                Err(Error::PqDevnetOff)
            );
            assert!(HybridScheme::new(
                &spec,
                &s.keys,
                Domain::VoteV2,
                &cert::vote_payload(&info(), 50)
            )
            .is_none());
        }
    }

    // The key map read from the role-key registry.

    use xone_primitives::pq_registry::{writes, RoleKey};
    use xone_state::testkit::MemState;

    /// `(validator, role, record, key, valid_from_epoch, valid_to_epoch)`
    type Rec = (Address, Role, u8, Bytes, u64, u64);

    /// A registry state with record `k` of `(validator, role)` set to `key`, `from..to` epochs.
    fn registry(records: &[Rec]) -> MemState {
        MemState::slots(records.iter().flat_map(|(v, role, k, key, from, to)| {
            let rk = RoleKey {
                alg_id: ML_DSA_65,
                public_key: key.clone(),
                valid_from_epoch: *from,
                valid_to_epoch: *to,
            };
            writes(*v, *role, *k, &rk)
                .into_iter()
                .map(|(slot, val)| ((PQ_ROLE_REGISTRY_ADDRESS, slot), val))
        }))
    }

    const E: u64 = 7;

    /// V-B1: seal, vote and timeout keys registered during epoch E count from E + 1, not before.
    #[test]
    fn v_b1_registration_counts_from_the_next_epoch_boundary() {
        let (spec, s) = (devnet(), set());
        let n = &s.nodes[0];
        let st = registry(&[
            (n.who, Role::Seal, 0, n.pk.clone(), E + 1, 0),
            (n.who, Role::Vote, 0, n.pk.clone(), E + 1, 0),
            (n.who, Role::Timeout, 0, n.pk.clone(), E + 1, 0),
        ]);
        let keys = |role, e| registry_keys(&spec, &st, &s.list, role, e).unwrap();
        let h = B256::repeat_byte(0x33);
        let classical = ecdsa(n, &h);
        let hy = hybrid(n, &message(Domain::SealV2, &spec, h.as_slice()), 9);
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            assert!(keys(role, E).is_empty(), "{role:?}");
            assert_eq!(keys(role, E + 1), BTreeMap::from([(n.who, n.pk.clone())]));
        }
        // epoch E: node 0 still signs classical; a hybrid seal has no key to check against
        assert_eq!(
            seal_signer(&spec, &keys(Role::Seal, E), &h, &classical),
            Ok(n.who)
        );
        assert!(seal_signer(&spec, &keys(Role::Seal, E), &h, &hy).is_err());
        // epoch E + 1: hybrid only
        assert_eq!(
            seal_signer(&spec, &keys(Role::Seal, E + 1), &h, &hy),
            Ok(n.who)
        );
        assert_eq!(
            seal_signer(&spec, &keys(Role::Seal, E + 1), &h, &classical),
            Err(Error::PqSignature(n.who))
        );
    }

    /// L3: from `pqStrictBlock` a masternode with no registered key counts like a revoked
    /// one, so its classical-only seal is refused; in an earlier epoch it is still accepted, and a
    /// registered node's hybrid seal is unaffected.
    #[test]
    fn strict_epoch_refuses_a_classical_seal_from_an_unregistered_masternode() {
        let mut spec = devnet();
        let s = set();
        let (reg, bare) = (&s.nodes[0], &s.nodes[1]);
        let st = registry(&[(reg.who, Role::Seal, 0, reg.pk.clone(), 0, 0)]);
        spec.pq_strict_block = xone_chainspec::ForkBlock::At((E + 1) * spec.xdpos.epoch);
        let keys = |e| registry_keys(&spec, &st, &s.list, Role::Seal, e).unwrap();
        let h = B256::repeat_byte(0x44);
        let classical = ecdsa(bare, &h);
        let hy = hybrid(reg, &message(Domain::SealV2, &spec, h.as_slice()), 9);
        assert!(!keys(E).contains_key(&bare.who));
        assert_eq!(seal_signer(&spec, &keys(E), &h, &classical), Ok(bare.who));
        assert_eq!(keys(E + 1).get(&bare.who), Some(&Bytes::new()));
        assert_eq!(
            seal_signer(&spec, &keys(E + 1), &h, &classical),
            Err(Error::PqSignature(bare.who))
        );
        assert_eq!(seal_signer(&spec, &keys(E + 1), &h, &hy), Ok(reg.who));
    }

    /// Node 0 with its ECDSA key and the ML-DSA-65 key of `node(10)`.
    fn rotated() -> Node {
        let mut r = node(0);
        let fresh = node(10);
        r.pq = fresh.pq;
        r.pk = fresh.pk;
        r
    }

    /// The registry after node 0 rotated its vote key at the E + 1 boundary.
    fn rotation(old: &Bytes, new: &Bytes, who: Address) -> Vec<Rec> {
        vec![
            (who, Role::Vote, 0, old.clone(), 0, E + 1),
            (who, Role::Vote, 1, new.clone(), E + 1, 0),
        ]
    }

    /// V-B8: across a vote-key rotation at an epoch switch, two nodes reading the same gap state
    /// compute the same key map, and a QC counts the old key in E and the new one from E + 1.
    #[test]
    fn v_b8_rotation_at_the_epoch_switch_gives_every_node_the_same_set() {
        let spec = devnet();
        let s = set();
        let new = rotated();
        let recs = rotation(&s.nodes[0].pk, &new.pk, s.nodes[0].who);
        let a = registry(&recs);
        let mut rev = recs.clone();
        rev.reverse();
        let b = registry(&rev);
        let read = |st: &MemState, e| registry_keys(&spec, st, &s.list, Role::Vote, e).unwrap();
        for e in [E - 1, E, E + 1, E + 2] {
            assert_eq!(read(&a, e), read(&b, e), "epoch {e}");
        }
        assert_eq!(read(&a, E)[&s.nodes[0].who], s.nodes[0].pk);
        assert_eq!(read(&a, E + 1)[&s.nodes[0].who], new.pk);

        // every node's key in the registry, node 0 rotated
        let mut recs = recs;
        for n in &s.nodes[1..] {
            recs.push((n.who, Role::Vote, 0, n.pk.clone(), 0, 0));
        }
        let st = registry(&recs);
        let after = Set {
            nodes: vec![rotated(), node(1), node(2), node(3)],
            keys: BTreeMap::new(),
            list: s.list.clone(),
        };
        let old_qc = qc(&spec, &s, &[0, 1, 2]);
        let new_qc = qc(&spec, &after, &[0, 1, 2]);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &read(&st, E), &old_qc, &s.list, 0.667),
            Ok(())
        );
        assert!(verify_qc(&spec, Family::MlDsa, &read(&st, E), &new_qc, &s.list, 0.667).is_err());
        assert_eq!(
            verify_qc(
                &spec,
                Family::MlDsa,
                &read(&st, E + 1),
                &new_qc,
                &s.list,
                0.667
            ),
            Ok(())
        );
        assert!(verify_qc(
            &spec,
            Family::MlDsa,
            &read(&st, E + 1),
            &old_qc,
            &s.list,
            0.667
        )
        .is_err());
    }

    /// V-B9 (stale state): the map is a pure function of the gap state and the epoch. A node that
    /// restarts and rebuilds its state from the same slots gets the same map, and after the
    /// rotation the old key never comes back, also once revoked or when record 0 is reused.
    #[test]
    fn v_b9_a_restart_never_restores_the_older_key() {
        let spec = devnet();
        let s = set();
        let (who, old, new) = (s.nodes[0].who, s.nodes[0].pk.clone(), rotated().pk);
        let recs = rotation(&old, &new, who);
        let live = registry(&recs);
        let restarted = MemState::slots(live.slots.clone().into_iter().rev());
        let read = |st: &MemState, e| registry_keys(&spec, st, &s.list, Role::Vote, e).unwrap();
        for e in E + 1..E + 64 {
            assert_eq!(read(&live, e), read(&restarted, e));
            assert_ne!(read(&live, e)[&who], old, "epoch {e}");
        }
        // a second rotation reuses record 0 for a third key; then a revocation
        let third = node(11).pk;
        let mut recs = recs;
        recs[1].5 = E + 3;
        recs[0] = (who, Role::Vote, 0, third.clone(), E + 3, E + 5);
        let st = registry(&recs);
        assert_eq!(read(&st, E + 2)[&who], new);
        assert_eq!(read(&st, E + 3)[&who], third);
        for e in E + 5..E + 64 {
            assert_eq!(read(&st, e)[&who], Bytes::new(), "revoked at {e}");
        }
        // revoked: neither a classical nor an old-key vote counts
        let h = B256::repeat_byte(1);
        let keys = read(&st, E + 5);
        assert!(seal_signer(&spec, &keys, &h, &ecdsa(&s.nodes[0], &h)).is_err());
    }

    /// S13 (key-specific revocation, R-1 and R-3 of validators-qc-tc.md section 3.1.1): node 0's
    /// vote key is revoked from E + 1 and its timeout key stays. In E its vote counts. From E + 1 a
    /// QC that carries its vote, hybrid or classical, is refused as a whole, also when the other
    /// votes reach the threshold. Node 0 stays in the masternode list, the other three still form a
    /// QC, and its timeout still counts.
    #[test]
    fn s13_a_revoked_vote_key_refuses_a_qc_from_its_epoch() {
        let spec = devnet();
        let s = set();
        let n0 = &s.nodes[0];
        let mut recs = vec![
            (n0.who, Role::Vote, 0, n0.pk.clone(), 0, E + 1),
            (n0.who, Role::Timeout, 0, n0.pk.clone(), 0, 0),
        ];
        for n in &s.nodes[1..] {
            recs.push((n.who, Role::Vote, 0, n.pk.clone(), 0, 0));
            recs.push((n.who, Role::Timeout, 0, n.pk.clone(), 0, 0));
        }
        let st = registry(&recs);
        let keys = |role, e| registry_keys(&spec, &st, &s.list, role, e).unwrap();
        let refused = Err(Error::PqSignature(n0.who));
        assert_eq!(
            verify_qc(
                &spec,
                Family::MlDsa,
                &keys(Role::Vote, E),
                &qc(&spec, &s, &[0, 1, 2]),
                &s.list,
                0.667
            ),
            Ok(())
        );
        for e in [E + 1, E + 2, E + 30] {
            let vote = keys(Role::Vote, e);
            assert_eq!(vote[&n0.who], Bytes::new(), "epoch {e}");
            for signers in [&[0, 1, 2][..], &[0, 1, 2, 3]] {
                let q = qc(&spec, &s, signers);
                assert_eq!(
                    verify_qc(&spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                    refused,
                    "epoch {e}"
                );
            }
            let mut q = qc(&spec, &s, &[1, 2]);
            q.signatures.push(ecdsa(n0, &cert::qc_digest(&q)).into());
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                refused,
                "epoch {e}"
            );
            let q = qc(&spec, &s, &[1, 2, 3]);
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                Ok(())
            );
            let t = tc(&spec, &s, &[0, 1, 2]);
            assert_eq!(
                verify_tc(
                    &spec,
                    Family::MlDsa,
                    &keys(Role::Timeout, e),
                    &t,
                    &ctx(&s.list)
                ),
                Ok(())
            );
        }
    }

    /// The named networks without the PQ rows: every one but QNet (5051), whose spec reads its
    /// `pqBlock` and `pqConsensusBlock` in a `pq-devnet` build.
    fn classical_networks() -> impl Iterator<Item = Network> {
        Network::ALL.into_iter().filter(|n| *n != Network::Qnet)
    }

    struct NoState;

    impl StateRead for NoState {
        fn account(&self, _: Address) -> Option<xone_state::Account> {
            panic!("the registry was read")
        }
        fn storage(&self, _: Address, _: B256) -> alloy_primitives::U256 {
            panic!("the registry was read")
        }
    }

    /// The registry read never runs for a named network.
    #[test]
    fn the_registry_is_never_read_on_a_named_network() {
        let s = set();
        for n in classical_networks() {
            for role in [Role::Seal, Role::Vote, Role::Timeout, Role::SignTx] {
                assert_eq!(
                    registry_keys(&n.spec(), &NoState, &s.list, role, 1),
                    None,
                    "{n:?}"
                );
            }
        }
        assert!(
            registry_keys(&devnet(), &MemState::default(), &s.list, Role::Vote, 1)
                .unwrap()
                .is_empty()
        );
    }

    /// The BFT machine (node wiring): a vote, a timeout and a SyncInfo QC verify with the hybrid
    /// scheme where the chain has the registry keys of their epoch; there today's bytes of a registered
    /// signer are refused, and without the keys a hybrid signature is refused.
    mod machine {
        use std::sync::Arc;

        use xone_primitives::{Durability, SyncInfo, Timeout, Vote};

        use super::*;
        use crate::v2::bft::{Bft, Chain, Config, Effect, EpochFacts, Event, HeaderFacts};
        use crate::v2::safety::SafetyRecord;

        const SWITCH: B256 = B256::repeat_byte(1);
        const B1: B256 = B256::repeat_byte(2);

        struct C {
            spec: ChainSpec,
            s: Set,
            keyed: bool,
            /// A hybrid gap with no loaded set is `Error::Missing`.
            enforce: bool,
            /// When `keyed`, only this role has a loaded set. `None` loads every role.
            only: Option<Role>,
        }

        fn facts(hash: B256, number: u64, round: u64) -> Arc<HeaderFacts> {
            Arc::new(HeaderFacts {
                number,
                hash,
                parent: B256::ZERO,
                round,
                qc: None,
            })
        }

        impl Chain for C {
            fn header(&self, h: &B256) -> Option<Arc<HeaderFacts>> {
                match *h {
                    SWITCH => Some(facts(SWITCH, 100, 0)),
                    B1 => Some(facts(B1, 101, 1)),
                    _ => None,
                }
            }
            fn head(&self) -> Option<Arc<HeaderFacts>> {
                self.header(&SWITCH)
            }
            fn epoch(&self, _: &B256) -> Result<Arc<EpochFacts>, Error> {
                Ok(Arc::new(EpochFacts {
                    masternodes: self.s.list.clone(),
                    gap: 50,
                    switch: SWITCH,
                }))
            }
            fn epoch_of_round(&self, _: u64) -> Result<Arc<EpochFacts>, Error> {
                self.epoch(&SWITCH)
            }
            fn candidates(&self, _: u64) -> Option<Arc<[Address]>> {
                Some(self.s.list.clone().into())
            }
            fn timeout_gap(&self, _: u64) -> Result<u64, Error> {
                Ok(50)
            }
            fn pq_keys(
                &self,
                role: Role,
                gap: u64,
            ) -> Option<(&ChainSpec, &BTreeMap<Address, Bytes>)> {
                if !self.keyed || gap != 50 || self.only.is_some_and(|r| r != role) {
                    return None;
                }
                Some((&self.spec, &self.s.keys))
            }
            fn pq_spec(&self) -> Option<&ChainSpec> {
                self.enforce.then_some(&self.spec)
            }
        }

        fn chain(spec: ChainSpec, keyed: bool, enforce: bool, only: Option<Role>) -> C {
            C {
                spec,
                s: set(),
                keyed,
                enforce,
                only,
            }
        }

        fn blank_tc() -> TimeoutCert {
            TimeoutCert {
                round: 0,
                signatures: vec![],
                gap_number: 0,
            }
        }

        fn classical_qc(c: &C) -> QuorumCert {
            let q = QuorumCert {
                proposed_block_info: b1(),
                signatures: vec![],
                gap_number: 50,
            };
            let digest = cert::qc_digest(&q);
            QuorumCert {
                signatures: (0..3)
                    .map(|i| ecdsa(&c.s.nodes[i], &digest).into())
                    .collect(),
                ..q
            }
        }

        fn hybrid_qc(c: &C) -> QuorumCert {
            let m = message(Domain::VoteV2, &c.spec, &cert::vote_payload(&b1(), 50));
            QuorumCert {
                proposed_block_info: b1(),
                signatures: (0..3).map(|i| hybrid(&c.s.nodes[i], &m, 1)).collect(),
                gap_number: 50,
            }
        }

        fn classical_tc(c: &C) -> TimeoutCert {
            let digest = cert::timeout_digest(1, 50);
            TimeoutCert {
                round: 1,
                signatures: (0..3)
                    .map(|i| ecdsa(&c.s.nodes[i], &digest).into())
                    .collect(),
                gap_number: 50,
            }
        }

        fn missing(gap: u64) -> Error {
            Error::Missing {
                what: "PQ keys of the epoch",
                number: gap,
            }
        }

        fn assert_missing<T>(r: Result<T, Error>, gap: u64) {
            match r {
                Err(e) => assert_eq!(e, missing(gap)),
                Ok(_) => panic!("accepted without the key set"),
            }
        }

        fn machine() -> Bft {
            let row = xone_chainspec::V2Config {
                timeout_period: 10,
                cert_threshold: 0.667,
                max_masternodes: 108,
                ..Default::default()
            };
            let v2 = xone_chainspec::V2 {
                switch_block: 100,
                switch_epoch: 1,
                bal_seal_block: None,
                configs: [(0, row)].into_iter().collect(),
            };
            let cfg = Config {
                v2,
                gap: 50,
                me: None,
            };
            Bft::new(cfg, cert::Secp, SafetyRecord::new(Address::ZERO)).unwrap()
        }

        fn b1() -> BlockInfo {
            BlockInfo {
                hash: B1,
                round: 1,
                number: 101,
            }
        }

        /// (verified, scored) of one event on a fresh machine.
        fn run(c: &C, ev: Event) -> (bool, bool) {
            let mut m = machine();
            let fx = m.step(c, Durability::Durable, ev);
            let scored = fx.iter().any(|e| matches!(e, Effect::ScorePeer { .. }));
            (m.verified(), scored)
        }

        fn vote(c: &C, i: usize, hybrid_sig: bool) -> Event {
            let payload = cert::vote_payload(&b1(), 50);
            let signature = match hybrid_sig {
                true => hybrid(
                    &c.s.nodes[i],
                    &message(Domain::VoteV2, &c.spec, &payload),
                    1,
                ),
                false => ecdsa(&c.s.nodes[i], &keccak256(&payload)).into(),
            };
            Event::Vote(
                Vote {
                    proposed_block_info: b1(),
                    signature,
                    gap_number: 50,
                },
                Some(7),
            )
        }

        fn timeout(c: &C, i: usize, hybrid_sig: bool) -> Event {
            timeout_at(c, i, 1, hybrid_sig)
        }

        fn timeout_at(c: &C, i: usize, round: u64, hybrid_sig: bool) -> Event {
            let payload = cert::timeout_payload(round, 50);
            let signature = match hybrid_sig {
                true => hybrid(
                    &c.s.nodes[i],
                    &message(Domain::TimeoutV2, &c.spec, &payload),
                    1,
                ),
                false => ecdsa(&c.s.nodes[i], &keccak256(&payload)).into(),
            };
            Event::Timeout(
                Timeout {
                    round,
                    signature,
                    gap_number: 50,
                },
                Some(7),
            )
        }

        #[test]
        fn hybrid_timeouts_of_the_next_round_are_kept_and_make_its_tc() {
            let c = chain(devnet(), true, true, None);
            let mut m = machine();
            for (round, who) in [(2, 0), (2, 1), (2, 2), (1, 0), (1, 1)] {
                m.step(&c, Durability::Durable, timeout_at(&c, who, round, true));
                assert!(m.relayable());
            }
            m.step(&c, Durability::Durable, timeout_at(&c, 0, 2, false));
            assert!(!m.verified() && !m.relayable());
            assert_eq!((m.round(), m.pooled().1), (1, 5));
            m.step(&c, Durability::Durable, timeout(&c, 2, true));
            assert_eq!((m.round(), m.pooled().1), (3, 0));
            assert_eq!(m.highest_tc().round, 2);
            assert_eq!(m.highest_tc().signatures.len(), 3);
        }

        fn sync_info(c: &C) -> Event {
            let m = message(Domain::VoteV2, &c.spec, &cert::vote_payload(&b1(), 50));
            Event::SyncInfo(
                SyncInfo {
                    highest_quorum_cert: QuorumCert {
                        proposed_block_info: b1(),
                        signatures: (0..3).map(|i| hybrid(&c.s.nodes[i], &m, 1)).collect(),
                        gap_number: 50,
                    },
                    highest_timeout_cert: TimeoutCert {
                        round: 0,
                        signatures: vec![],
                        gap_number: 0,
                    },
                },
                Some(7),
            )
        }

        #[test]
        fn votes_timeouts_and_sync_info_verify_with_the_keys_of_their_epoch() {
            let keyed = C {
                spec: devnet(),
                s: set(),
                keyed: true,
                enforce: false,
                only: None,
            };
            assert_eq!(run(&keyed, vote(&keyed, 0, true)), (true, false));
            assert_eq!(run(&keyed, timeout(&keyed, 1, true)), (true, false));
            assert_eq!(run(&keyed, sync_info(&keyed)), (true, false));
            // a registered signer must sign hybrid in a keyed epoch
            assert!(!run(&keyed, vote(&keyed, 0, false)).0);
            assert!(!run(&keyed, timeout(&keyed, 1, false)).0);
            // an epoch without keys is today's check: classical passes, hybrid is refused and scored
            let classical = C {
                keyed: false,
                ..keyed
            };
            assert_eq!(run(&classical, vote(&classical, 0, false)), (true, false));
            assert_eq!(
                run(&classical, timeout(&classical, 1, false)),
                (true, false)
            );
            assert_eq!(run(&classical, vote(&classical, 0, true)), (false, true));
            assert_eq!(run(&classical, sync_info(&classical)), (false, true));
        }

        /// After `pqStrictBlock`, an epoch with no loaded key set refuses a classical vote, QC and TC.
        #[test]
        fn a_strict_epoch_with_no_key_set_refuses_classical_messages() {
            use crate::v2::syncinfo;
            let mut spec = gap_can_be_loaded(devnet());
            spec.pq_strict_block = xone_chainspec::ForkBlock::At(0);
            assert!(spec.is_pq_consensus_gap(50) && spec.is_pq_strict_switch(0));
            assert!(keys_required(&spec, 50));
            assert!(!keys_required(&spec, 0), "gap 0 stays classical");
            let c = chain(spec, false, true, None);
            let (verified, scored) = run(&c, vote(&c, 0, false));
            assert!(!verified && !scored, "classical vote");
            let (verified, scored) = run(&c, timeout(&c, 0, false));
            assert!(!verified && !scored, "classical timeout");
            let m = machine();
            assert_missing(
                m.pick(&c, Role::Vote, 50, || cert::vote_payload(&b1(), 50)),
                50,
            );
            assert_missing(
                m.pick(&c, Role::Timeout, 50, || cert::timeout_payload(1, 50)),
                50,
            );
            assert_missing(syncinfo::verify(&m, &c, &classical_qc(&c), &blank_tc()), 50);
            let keyed = chain(devnet_strict(), true, true, Some(Role::Vote));
            assert_missing(
                syncinfo::verify(
                    &machine(),
                    &keyed,
                    &hybrid_qc(&keyed),
                    &classical_tc(&keyed),
                ),
                50,
            );
        }

        /// The harness signs gap 50. That number is a V2 gap block only when the spec's
        /// switch is below it. The Devnet switch is 2700, which would leave gap 50 classical.
        fn gap_can_be_loaded(mut spec: ChainSpec) -> ChainSpec {
            spec.xdpos.v2.as_mut().expect("devnet has V2").switch_block = 0;
            spec
        }

        fn devnet_strict() -> ChainSpec {
            let mut spec = gap_can_be_loaded(devnet());
            spec.pq_strict_block = xone_chainspec::ForkBlock::At(0);
            spec
        }

        /// S13: a classical QC that carries the revoked signer's vote is Missing when the epoch
        /// has no PqGap. The loaded vote map still refuses that vote.
        #[test]
        fn s13_classical_qc_is_refused_when_the_epoch_has_no_key_set() {
            use crate::v2::syncinfo;
            let spec = gap_can_be_loaded(devnet());
            assert!(keys_required(&spec, 50));
            assert!(spec.is_pq_consensus_gap(50));
            assert!(!spec.is_pq_strict_switch(0));
            let s = set();
            let n0 = &s.nodes[0];
            let mut recs = vec![(n0.who, Role::Vote, 0, n0.pk.clone(), 0, E + 1)];
            for n in &s.nodes[1..] {
                recs.push((n.who, Role::Vote, 0, n.pk.clone(), 0, 0));
            }
            let vote = registry_keys(&spec, &registry(&recs), &s.list, Role::Vote, E + 1).unwrap();
            assert_eq!(vote[&n0.who], Bytes::new());
            let c = chain(spec, false, true, None);
            let q = classical_qc(&c);
            assert_eq!(
                verify_qc(&c.spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                Err(Error::PqSignature(n0.who))
            );
            assert_missing(syncinfo::verify(&machine(), &c, &q, &blank_tc()), 50);
        }

        /// A backup-family epoch with no PqGap refuses a classical vote.
        #[test]
        fn a_backup_epoch_with_no_key_set_refuses_a_classical_vote() {
            let mut spec = gap_can_be_loaded(devnet());
            spec.pq_backup_switch_block = xone_chainspec::ForkBlock::At(0);
            assert_eq!(Family::of_epoch(&spec, 0), Family::Backup);
            assert!(spec.is_pq_consensus_gap(50));
            assert!(!spec.is_pq_strict_switch(0));
            let c = chain(spec, false, true, None);
            let (verified, scored) = run(&c, vote(&c, 0, false));
            assert!(!verified && !scored);
            assert_missing(
                machine().pick(&c, Role::Vote, 50, || cert::vote_payload(&b1(), 50)),
                50,
            );
        }

        /// Before `pqConsensusBlock` the same classical vote and QC still verify.
        #[test]
        fn before_pq_consensus_block_an_epoch_verifies_classically() {
            use crate::v2::syncinfo;
            let mut spec = devnet();
            spec.pq_consensus_block = xone_chainspec::ForkBlock::At(spec.xdpos.epoch);
            assert!(!spec.is_pq_consensus_gap(50));
            let c = chain(spec, false, true, None);
            assert_eq!(run(&c, vote(&c, 0, false)), (true, false));
            assert_eq!(
                syncinfo::verify(&machine(), &c, &classical_qc(&c), &blank_tc()),
                Ok(())
            );
        }
    }

    /// The signing side: the safety unit of a producer with PQ keys.
    mod signing {
        use xone_primitives::{Ack, AlgorithmId, Loaded, SafetyStore, Signature, StoreError};

        use super::*;
        use crate::unit::{Authorized, Backend, SafetyUnit, Sealer, SigningMode, UnitError};
        use crate::v2::safety::Intent;

        #[derive(Default)]
        struct Mem(Option<Loaded>);

        impl SafetyStore for Mem {
            fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
                Ok(self.0.clone())
            }
            fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
                self.0 = Some(Loaded {
                    intent: i.to_vec(),
                    record: r.to_vec(),
                });
                Ok(Ack { seq: 0 })
            }
        }

        struct Key(SigningKey);

        impl Backend for Key {
            fn address(&self) -> Address {
                let p = self.0.verifying_key().to_encoded_point(false);
                Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
            }
            fn sign(&self, a: &Authorized<'_>) -> Result<Signature, UnitError> {
                let (s, id) = self
                    .0
                    .sign_prehash_recoverable(a.digest().as_slice())
                    .unwrap();
                let mut b = s.to_bytes().to_vec();
                b.push(id.to_byte());
                Ok(Signature {
                    algorithm: AlgorithmId::Secp256k1Keccak,
                    bytes: b.into(),
                })
            }
        }

        fn unit(i: u8) -> SafetyUnit<Mem, Key> {
            SafetyUnit::open_or_init(Mem::default(), Key(node(i).ec), 0).unwrap()
        }

        /// The unit of node `i` with its seed as all three role keys.
        fn hybrid_unit(spec: &ChainSpec, i: u8) -> SafetyUnit<Mem, Key> {
            let mut u = unit(i);
            let k = || PqKey::from_seed(&[i + 1; 32]);
            u.set_pq_keys(PqKeys::new(spec, k(), k(), k()).unwrap());
            u
        }

        /// A dropped PQ key wipes its seed and expanded key: this only builds when the
        /// ml-dsa `zeroize` feature is on.
        #[test]
        fn a_pq_key_is_wiped_on_drop() {
            fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
            wiped_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
            wiped_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>();
        }

        /// The key the unit signs with is the one the registry holds (fips204 derives the same).
        #[test]
        fn a_pq_key_has_the_registered_public_key() {
            assert_eq!(PqKey::from_seed(&[3; 32]).public_key(), node(2).pk);
        }

        /// A 4-signer hybrid QC, TC and seal made by four safety units verify with the verifier.
        #[test]
        fn hybrid_qc_tc_and_seal_signed_by_the_unit_verify() {
            let (spec, s) = (devnet(), set());
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let tpay = cert::timeout_payload(9, 50);
            let timeout = Intent::new(Kind::Timeout, 9, keccak256(&tpay));
            let (mut votes, mut timeouts) = (vec![], vec![]);
            for i in 0..4 {
                let mut u = hybrid_unit(&spec, i);
                let v = u
                    .sign_payload(vote, &payload, None, SigningMode::HybridPrimary)
                    .unwrap()
                    .bytes;
                assert_eq!(v.len(), HYBRID_SIG);
                // a retry of the persisted intent signs the same bytes
                assert_eq!(
                    u.sign_payload(vote, &payload, None, SigningMode::HybridPrimary)
                        .unwrap()
                        .bytes,
                    v
                );
                votes.push(v);
                timeouts.push(
                    u.sign_payload(timeout, &tpay, None, SigningMode::HybridPrimary)
                        .unwrap()
                        .bytes,
                );
            }
            let q = QuorumCert {
                proposed_block_info: info(),
                signatures: votes,
                gap_number: 50,
            };
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
                Ok(())
            );
            let t = TimeoutCert {
                round: 9,
                signatures: timeouts,
                gap_number: 50,
            };
            assert_eq!(
                verify_tc(&spec, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
                Ok(())
            );
            let seal = B256::repeat_byte(5);
            let sig = hybrid_unit(&spec, 1)
                .sign_payload(
                    Intent::new(Kind::Propose, 9, seal),
                    seal.as_slice(),
                    None,
                    SigningMode::HybridPrimary,
                )
                .unwrap();
            assert_eq!(
                seal_signer(&spec, &s.keys, &seal, &sig.bytes),
                Ok(s.list[1])
            );
        }

        /// A payload that is not the bytes of the intent's digest is refused before any write.
        #[test]
        fn a_payload_of_another_intent_is_refused() {
            let mut u = hybrid_unit(&devnet(), 0);
            let vote = Intent::new(Kind::Vote, 9, keccak256(cert::vote_payload(&info(), 50)));
            assert!(matches!(
                u.sign_payload(
                    vote,
                    &cert::vote_payload(&info(), 51),
                    None,
                    SigningMode::HybridPrimary
                ),
                Err(UnitError::Sign(_))
            ));
            assert_eq!(u.signed_up_to(Kind::Vote), 0);
        }

        /// A unit set inactive signs today's bytes again (an epoch without our registry key).
        #[test]
        fn an_inactive_unit_signs_classical_bytes() {
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let mut u = hybrid_unit(&devnet(), 0);
            let a = u
                .sign_payload(vote, &payload, None, SigningMode::Classical)
                .unwrap();
            assert_eq!(a, unit(0).sign(vote).unwrap());
        }

        /// Without PQ keys the unit signs exactly what it signs today, and no named network
        /// takes PQ keys.
        #[test]
        fn a_unit_without_pq_keys_signs_classical_bytes() {
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let a = unit(0)
                .sign_payload(vote, &payload, None, SigningMode::HybridPrimary)
                .unwrap();
            assert_eq!(a, unit(0).sign(vote).unwrap());
            assert_eq!(a.bytes.len(), CLASSICAL_SIG);
            for n in classical_networks() {
                let k = || PqKey::from_seed(&[1; 32]);
                assert!(PqKeys::new(&n.spec(), k(), k(), k()).is_none(), "{n:?}");
            }
        }

        /// A unit with a backup key signs votes in the backup family only while it is set to
        /// it (from the switch epoch), deterministically; its proposal stays ML-DSA-65. Four units'
        /// backup QC is refused in the epoch before the switch and counts from it, where the ML-DSA-65
        /// QC no longer counts; the vote of a validator without a registered backup is not counted.
        #[test]
        fn backup_votes_signed_by_the_unit_count_only_from_the_switch_epoch() {
            use xone_chainspec::ForkBlock;
            use xone_primitives::pq_registry::{backup_commitment, backup_writes};
            let mut spec = devnet();
            spec.pq_backup_switch_block = ForkBlock::At((E + 1) * spec.xdpos.epoch);
            let s = set();
            let backup = |i: u8| BackupKey::from_secret(&[i + 1; 48]);
            let mut recs: Vec<Rec> = vec![];
            for n in &s.nodes {
                for role in [Role::Seal, Role::Vote, Role::Timeout] {
                    recs.push((n.who, role, 0, n.pk.clone(), 0, 0));
                }
            }
            // nodes 0..3 register a backup, node 3 none
            let backups = (0..3u8).flat_map(|i| {
                let c = backup_commitment(BACKUP_ALG, &backup(i).public_key());
                backup_writes(s.nodes[usize::from(i)].who, BACKUP_ALG, c, 0, 0)
                    .into_iter()
                    .map(|(k, v)| ((PQ_ROLE_REGISTRY_ADDRESS, k), v))
            });
            let st = MemState::slots(registry(&recs).slots.into_iter().chain(backups));
            let pre = registry_keys(&spec, &st, &s.list, Role::Vote, E).unwrap();
            let post = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let seal = B256::repeat_byte(5);
            let (mut before, mut after) = (vec![], vec![]);
            for i in 0..4u8 {
                let unit_with_backup = |on: bool| {
                    let mut u = hybrid_unit(&spec, i);
                    u.set_pq_backup_key(backup(i));
                    (
                        u,
                        if on {
                            SigningMode::HybridBackup
                        } else {
                            SigningMode::HybridPrimary
                        },
                    )
                };
                let (mut u, m) = unit_with_backup(false);
                let v = u.sign_payload(vote, &payload, None, m).unwrap().bytes;
                assert_eq!(v.len(), HYBRID_SIG, "no backup item before the switch");
                before.push(v);
                let (mut u, m) = unit_with_backup(true);
                let v = u.sign_payload(vote, &payload, None, m).unwrap().bytes;
                assert_eq!(v.len(), BACKUP_SIG);
                assert_eq!(u.sign_payload(vote, &payload, None, m).unwrap().bytes, v);
                after.push(v);
                let (mut u, m) = unit_with_backup(true);
                let p = u
                    .sign_payload(
                        Intent::new(Kind::Propose, 9, seal),
                        seal.as_slice(),
                        None,
                        m,
                    )
                    .unwrap();
                assert_eq!(p.bytes.len(), HYBRID_SIG, "seals stay ML-DSA-65");
            }
            let q = |sigs: Vec<Bytes>| QuorumCert {
                proposed_block_info: info(),
                signatures: sigs,
                gap_number: 50,
            };
            assert!(matches!(
                verify_qc(
                    &spec,
                    Family::MlDsa,
                    &pre,
                    &q(after[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Err(Error::PqSignature(_))
            ));
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::MlDsa,
                    &pre,
                    &q(before[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Ok(())
            );
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &post,
                    &q(after[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Ok(())
            );
            assert!(verify_qc(
                &spec,
                Family::Backup,
                &post,
                &q(before[..3].to_vec()),
                &s.list,
                0.667
            )
            .is_err());
            let no_backup = vec![after[0].clone(), after[1].clone(), after[3].clone()];
            assert_eq!(
                verify_qc(&spec, Family::Backup, &post, &q(no_backup), &s.list, 0.667),
                Err(Error::PqSignature(s.list[3]))
            );
        }
    }

    /// The kill switch (`docs/pq/proposals/validators-qc-tc.md` section 3.7, drill S19):
    /// the SLH-DSA-SHA2-128s backup counts only from the epoch of `pqBackupSwitchBlock`.
    mod kill_switch {
        use fips205::slh_dsa_sha2_128s as slh;
        use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
        use xone_chainspec::ForkBlock;
        use xone_primitives::pq_registry::{backup_commitment, backup_writes};

        use super::*;

        /// Node `i`'s backup key pair (fixed seeds, the ACVP keyGen call).
        fn backup_key(i: u8) -> (Vec<u8>, slh::PrivateKey) {
            let (pk, sk) =
                slh::KG::keygen_from_seed(&[i + 1; 16], &[i ^ 0xff; 16], &[i ^ 0x55; 16]);
            (pk.into_bytes().to_vec(), sk)
        }

        /// `r || s || v` of node `n`, the backup key and SLH-DSA over `M'` with PQ id `pq_id`.
        fn backup_sig(n: &Node, key: &(Vec<u8>, slh::PrivateKey), m: &[u8]) -> Bytes {
            let pq = key.1.try_sign(m, &[], false).unwrap();
            [ecdsa(n, &keccak256(m)), key.0.clone(), pq.to_vec()]
                .concat()
                .into()
        }

        fn vote_m(pq_id: u16) -> Vec<u8> {
            let payload = cert::vote_payload(&info(), 50);
            xone_evm::fees::hybrid_message_for(&devnet(), Domain::VoteV2, pq_id, &payload)
        }

        fn timeout_m() -> Vec<u8> {
            let payload = cert::timeout_payload(9, 50);
            xone_evm::fees::hybrid_message_for(&devnet(), Domain::TimeoutV2, BACKUP_ALG, &payload)
        }

        /// The backup signatures of one test.
        struct Fx {
            backups: Vec<Vec<u8>>,
            votes: Vec<Bytes>,
            timeouts: Vec<Bytes>,
            /// Node 0's ECDSA half with node 4's backup key.
            wrong_key: Bytes,
            /// Node 0's backup over `M'` with the ML-DSA-65 id.
            wrong_id: Bytes,
        }

        fn fx() -> Fx {
            let keys: Vec<_> = (0..5).map(backup_key).collect();
            let nodes: Vec<Node> = (0..4).map(node).collect();
            Fx {
                backups: keys.iter().map(|k| k.0.clone()).collect(),
                votes: (0..4)
                    .map(|i| backup_sig(&nodes[i], &keys[i], &vote_m(BACKUP_ALG)))
                    .collect(),
                timeouts: (0..3)
                    .map(|i| backup_sig(&nodes[i], &keys[i], &timeout_m()))
                    .collect(),
                wrong_key: backup_sig(&nodes[0], &keys[4], &vote_m(BACKUP_ALG)),
                wrong_id: backup_sig(&nodes[0], &keys[0], &vote_m(ML_DSA_65)),
            }
        }

        /// The devnet with the switch row at the first block of epoch window E + 1.
        fn switched() -> ChainSpec {
            let mut s = devnet();
            assert!(s.xdpos.epoch > 0);
            s.pq_backup_switch_block = ForkBlock::At((E + 1) * s.xdpos.epoch);
            s
        }

        /// Every node with ML-DSA-65 seal, vote and timeout keys from epoch 0, and a backup
        /// commitment of id `alg` for the nodes in `with_backup`.
        fn state(s: &Set, with_backup: &[usize], alg: u16) -> MemState {
            let mut recs: Vec<Rec> = vec![];
            for n in &s.nodes {
                for role in [Role::Seal, Role::Vote, Role::Timeout] {
                    recs.push((n.who, role, 0, n.pk.clone(), 0, 0));
                }
            }
            let backups = with_backup.iter().flat_map(|&i| {
                let c = backup_commitment(BACKUP_ALG, &backup_key(u8::try_from(i).unwrap()).0);
                backup_writes(s.nodes[i].who, alg, c, 0, 0)
                    .into_iter()
                    .map(|(k, v)| ((PQ_ROLE_REGISTRY_ADDRESS, k), v))
            });
            MemState::slots(registry(&recs).slots.into_iter().chain(backups))
        }

        fn backup_qc(signatures: Vec<Bytes>) -> QuorumCert {
            QuorumCert {
                proposed_block_info: info(),
                signatures,
                gap_number: 50,
            }
        }

        /// S19: ML-DSA-65 counts up to the switch epoch and the backup family from it, for votes and
        /// timeouts, with the same commitments for both roles; seals stay ML-DSA-65; without the row
        /// a stored backup never counts.
        #[test]
        fn s19_the_backup_family_counts_only_from_the_switch_epoch() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let keys =
                |spec: &ChainSpec, role, e| registry_keys(spec, &st, &s.list, role, e).unwrap();
            assert!(!spec.is_pq_backup_epoch(E * spec.xdpos.epoch));
            assert!(spec.is_pq_backup_epoch((E + 1) * spec.xdpos.epoch));
            assert_eq!(keys(&spec, Role::Vote, E), s.keys);
            for e in E + 1..E + 6 {
                let vote = keys(&spec, Role::Vote, e);
                assert!(vote.values().all(|k| k.len() == BACKUP_ENTRY), "epoch {e}");
                assert_eq!(
                    keys(&spec, Role::Timeout, e),
                    vote,
                    "one backup for both roles"
                );
                assert_eq!(keys(&spec, Role::Seal, e), s.keys, "seals stay ML-DSA-65");
            }
            let (pre, post) = (keys(&spec, Role::Vote, E), keys(&spec, Role::Vote, E + 1));
            let ml = qc(&spec, &s, &[0, 1, 2]);
            let bk = backup_qc(f.votes[..3].to_vec());
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &pre, &ml, &s.list, 0.667),
                Ok(())
            );
            assert_eq!(
                verify_qc(&spec, Family::Backup, &post, &bk, &s.list, 0.667),
                Ok(())
            );
            assert!(matches!(
                verify_qc(&spec, Family::Backup, &post, &ml, &s.list, 0.667),
                Err(Error::PqSignature(_))
            ));
            assert!(matches!(
                verify_qc(&spec, Family::MlDsa, &pre, &bk, &s.list, 0.667),
                Err(Error::PqSignature(_))
            ));
            let post_t = keys(&spec, Role::Timeout, E + 1);
            let bt = TimeoutCert {
                round: 9,
                signatures: f.timeouts.clone(),
                gap_number: 50,
            };
            assert_eq!(
                verify_tc(&spec, Family::Backup, &post_t, &bt, &ctx(&s.list)),
                Ok(())
            );
            assert!(verify_tc(
                &spec,
                Family::Backup,
                &post_t,
                &tc(&spec, &s, &[0, 1, 2]),
                &ctx(&s.list)
            )
            .is_err());
            // no row: the stored backups change nothing
            let plain = devnet();
            assert_eq!(keys(&plain, Role::Vote, E + 1), s.keys);
            assert!(verify_qc(
                &plain,
                Family::Backup,
                &keys(&plain, Role::Vote, E + 1),
                &bk,
                &s.list,
                0.667
            )
            .is_err());
        }

        /// After the switch a validator without a backup has no counted vote: a QC that carries any
        /// signature of it (ML-DSA-65 hybrid or ECDSA only) is refused as a whole.
        #[test]
        fn a_validator_without_a_backup_has_no_counted_vote_after_the_switch() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2], BACKUP_ALG);
            let post = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
            assert_eq!(post[&s.list[3]], Bytes::new());
            assert_eq!(post.len(), 4);
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &post,
                    &backup_qc(f.votes[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Ok(())
            );
            let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
            let digest = keccak256(cert::vote_payload(&info(), 50));
            for third in [
                hybrid(&s.nodes[3], &m, 9),
                ecdsa(&s.nodes[3], &digest).into(),
                f.votes[3].clone(),
            ] {
                let q = backup_qc(vec![f.votes[0].clone(), f.votes[1].clone(), third]);
                assert_eq!(
                    verify_qc(&spec, Family::Backup, &post, &q, &s.list, 0.667),
                    Err(Error::PqSignature(s.list[3]))
                );
            }
        }

        /// A key that does not open the commitment, a signature over `M'` of another PQ id or of the
        /// timeout domain, a flipped signature byte and a backup record of another id never count.
        #[test]
        fn a_wrong_key_id_or_domain_is_refused() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let post = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
            let mut flipped = f.votes[0].to_vec();
            *flipped.last_mut().unwrap() ^= 1;
            let mut other_c = f.votes[0].to_vec();
            other_c[CLASSICAL_SIG..CLASSICAL_SIG + 32].copy_from_slice(&f.backups[1]);
            for bad in [
                f.wrong_key.clone(),
                f.wrong_id.clone(),
                f.timeouts[0].clone(),
                flipped.into(),
                other_c.into(),
            ] {
                let q = backup_qc(vec![bad, f.votes[1].clone(), f.votes[2].clone()]);
                assert!(verify_qc(&spec, Family::Backup, &post, &q, &s.list, 0.667).is_err());
            }
            // a backup record of id 6 (stateful) or of the primary family reads as no backup
            for id in [0x0006, ML_DSA_65] {
                let st = state(&s, &[0, 1, 2, 3], id);
                let keys = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
                assert!(keys.values().all(|k| k.is_empty()), "id {id}");
                let q = backup_qc(f.votes[..3].to_vec());
                assert!(verify_qc(&spec, Family::Backup, &keys, &q, &s.list, 0.667).is_err());
            }
        }

        /// The byte cap comes before any verification: 108 backup signatures in a backup epoch, and
        /// the ML-DSA-65 cap before it.
        #[test]
        fn the_backup_byte_cap_comes_before_verification() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let keys = |e| registry_keys(&spec, &st, &s.list, Role::Vote, e).unwrap();
            assert_eq!((BACKUP_SIG, BACKUP_BYTE_CAP), (7_953, 858_924));
            let many = |n: usize| backup_qc(vec![f.votes[0].clone(); n]);
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &keys(E + 1),
                    &many(109),
                    &s.list,
                    0.667
                ),
                Err(Error::SignatureBytes {
                    bytes: 109 * BACKUP_SIG,
                    cap: BACKUP_BYTE_CAP
                })
            );
            assert!(matches!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &keys(E + 1),
                    &many(108),
                    &s.list,
                    0.667
                ),
                Err(Error::BelowThreshold { unique: 1, .. })
            ));
            let n = BYTE_CAP / BACKUP_SIG + 1;
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &keys(E), &many(n), &s.list, 0.667),
                Err(Error::SignatureBytes {
                    bytes: n * BACKUP_SIG,
                    cap: BYTE_CAP
                })
            );
        }

        /// The cap follows the family of the epoch, not the shape of the key map: in a backup epoch in
        /// which no validator has a backup (every value empty) the backup cap still applies.
        #[test]
        fn the_byte_cap_follows_the_family_not_the_key_map() {
            let (spec, s, f) = (switched(), set(), fx());
            assert_eq!(Family::of_epoch(&spec, E), Family::MlDsa);
            assert_eq!(Family::of_epoch(&spec, E + 1), Family::Backup);
            assert_eq!(
                (Family::MlDsa.byte_cap(), Family::Backup.byte_cap()),
                (BYTE_CAP, BACKUP_BYTE_CAP)
            );
            let none = state(&s, &[], BACKUP_ALG);
            let keys = registry_keys(&spec, &none, &s.list, Role::Vote, E + 1).unwrap();
            assert!(keys.values().all(|k| k.is_empty()));
            let q = backup_qc(vec![f.votes[0].clone(); 108]);
            assert!(matches!(
                verify_qc(&spec, Family::Backup, &keys, &q, &s.list, 0.667),
                Err(Error::PqSignature(_))
            ));
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &keys, &q, &s.list, 0.667),
                Err(Error::SignatureBytes {
                    bytes: 108 * BACKUP_SIG,
                    cap: BYTE_CAP
                })
            );
        }

        /// The row need not sit on a multiple of the epoch in the epoch-switch block: the switch is by
        /// round, and the registry index is the switch block divided by the epoch. With the row at
        /// 4 epochs, a switch block one below it reads index 3 (ML-DSA-65), and the row itself, five
        /// past it and the last block of that epoch read index 4 (backup). Votes of the other family
        /// never count.
        #[test]
        fn the_family_follows_the_registry_index_of_a_switch_block_off_the_epoch() {
            use xone_primitives::pq_registry::epoch_index;
            let (mut spec, s, f) = (devnet(), set(), fx());
            let ep = spec.xdpos.epoch;
            let row = 4 * ep;
            spec.pq_backup_switch_block = ForkBlock::At(row);
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let ml = qc(&spec, &s, &[0, 1, 2]);
            let bk = backup_qc(f.votes[..3].to_vec());
            let cases = [
                (row - ep, false),
                (row - 1, false),
                (row, true),
                (row + 5, true),
                (row + ep - 1, true),
                (row + ep, true),
            ];
            for (switch_block, backup) in cases {
                let index = epoch_index(switch_block, ep);
                let family = Family::of_epoch(&spec, index);
                let keys = registry_keys(&spec, &st, &s.list, Role::Vote, index).unwrap();
                let (right, wrong) = if backup { (&bk, &ml) } else { (&ml, &bk) };
                assert_eq!(
                    family == Family::Backup,
                    backup,
                    "switch block {switch_block}"
                );
                assert_eq!(
                    keys.values().all(|k| k.len() == BACKUP_ENTRY),
                    backup,
                    "switch block {switch_block}"
                );
                assert_eq!(
                    verify_qc(&spec, family, &keys, right, &s.list, 0.667),
                    Ok(()),
                    "switch block {switch_block}"
                );
                assert!(
                    matches!(
                        verify_qc(&spec, family, &keys, wrong, &s.list, 0.667),
                        Err(Error::PqSignature(_))
                    ),
                    "switch block {switch_block}"
                );
            }
        }

        /// A [`Scheme`] that counts the signatures it is asked to recover: each one that gets here runs
        /// one PQ verification.
        struct Counting<'a>(HybridScheme<'a>, std::sync::atomic::AtomicUsize);

        impl Scheme for Counting<'_> {
            fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
                self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.0.recover(digest, sig)
            }
        }

        /// One signature repeated in a certificate costs one PQ verification, not one per copy: the
        /// certificate drops byte-identical copies before it recovers any (a QC and a TC, both
        /// families), and the scheme runs the PQ check at most once for one signer and one PQ half
        /// (the copy of a signer whose ECDSA half differs). A check that fails is never remembered.
        #[test]
        fn a_repeated_signature_is_verified_once() {
            use std::sync::atomic::Ordering::Relaxed;
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let keys = |e| registry_keys(&spec, &st, &s.list, Role::Vote, e).unwrap();
            let (pre, post) = (keys(E), keys(E + 1));
            let vote = cert::vote_payload(&info(), 50);
            let counting = |keys, domain, payload: &[u8]| {
                Counting(
                    HybridScheme::new(&spec, keys, domain, payload).unwrap(),
                    Default::default(),
                )
            };
            // a QC, in the batched path: 108 copies, then two signers with 50 copies each
            let c = counting(&post, Domain::VoteV2, &vote);
            let q = backup_qc(vec![f.votes[0].clone(); 108]);
            assert!(matches!(
                cert::verify_qc_batched(&c, &q, &s.list, 0.667),
                Err(Error::BelowThreshold { unique: 1, .. })
            ));
            assert_eq!(c.1.load(Relaxed), 1);
            let c = counting(&post, Domain::VoteV2, &vote);
            let two = [vec![f.votes[0].clone(); 50], vec![f.votes[1].clone(); 50]].concat();
            assert!(cert::verify_qc_batched(&c, &backup_qc(two), &s.list, 0.667).is_err());
            assert_eq!(c.1.load(Relaxed), 2);
            // a TC, in signature order
            let c = counting(&post, Domain::TimeoutV2, &cert::timeout_payload(9, 50));
            let t = TimeoutCert {
                round: 9,
                signatures: vec![f.timeouts[0].clone(); 108],
                gap_number: 50,
            };
            assert!(cert::verify_tc_with(&c, &t, &ctx(&s.list)).is_err());
            assert_eq!(c.1.load(Relaxed), 1);
            // ML-DSA-65, the same
            let c = counting(&pre, Domain::VoteV2, &vote);
            let m = message(Domain::VoteV2, &spec, &vote);
            let ml = backup_qc(vec![hybrid(&s.nodes[0], &m, 1); 108]);
            assert!(cert::verify_qc_batched(&c, &ml, &s.list, 0.667).is_err());
            assert_eq!(c.1.load(Relaxed), 1);
            // the scheme: the same signer and PQ half runs the check once, a failure never sticks
            let scheme = HybridScheme::new(&spec, &post, Domain::VoteV2, &vote).unwrap();
            let (who, half, other) = (s.list[0], [1u8; 8], [2u8; 8]);
            let runs = std::cell::Cell::new(0usize);
            let run = |who, half: &[u8], ok| {
                scheme.pq_counts(who, half, &scheme.msg, b"dedupe-key", || {
                    runs.set(runs.get() + 1);
                    ok
                })
            };
            assert!(run(who, &half, true) && run(who, &half, true));
            assert_eq!(runs.get(), 1);
            assert!(run(who, &other, true) && run(s.list[1], &half, true));
            assert_eq!(runs.get(), 3);
            assert!(!run(who, &[3u8; 8], false) && !run(who, &[3u8; 8], false));
            assert_eq!(runs.get(), 5);
        }
    }

    /// Each vote is checked on a fresh scheme, as `Bft::pick` does, and the quorum certificate is
    /// checked on another, as header import does. The count is the PQ verifies of this message.
    #[test]
    fn a_qc_whose_votes_were_already_verified_runs_no_new_pq_verify() {
        let (spec, s) = (devnet(), set());
        let info = BlockInfo {
            hash: B256::repeat_byte(0x61),
            round: 9,
            number: 100,
        };
        let payload = cert::vote_payload(&info, 77);
        let signed = message(Domain::VoteV2, &spec, &payload);
        let msg = keccak256(&signed);
        let signatures: Vec<_> = (0..3).map(|i| hybrid(&s.nodes[i], &signed, 9)).collect();
        let before = verdict_cache::verifies_of(&msg);
        for (i, sig) in signatures.iter().enumerate() {
            let scheme = HybridScheme::new(&spec, &s.keys, Domain::VoteV2, &payload)
                .unwrap()
                .with_epoch(77);
            assert_eq!(scheme.recover(&B256::ZERO, sig), Ok(s.nodes[i].who));
        }
        let after_votes = verdict_cache::verifies_of(&msg);
        let q = QuorumCert {
            proposed_block_info: info,
            signatures,
            gap_number: 77,
        };
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
        let votes = after_votes - before;
        let qc = verdict_cache::verifies_of(&msg) - after_votes;
        assert_eq!(votes, 3, "vote_pq_verifies={votes} qc_pq_verifies={qc}");
        assert_eq!(qc, 0, "vote_pq_verifies={votes} qc_pq_verifies={qc}");
    }

    /// A pass is stored for one signer, domain, message, PQ half and key. Changing any of those
    /// runs the verify again, and a new key drops the signer's earlier entries.
    #[test]
    fn a_changed_message_domain_key_or_signature_never_hits_the_pq_cache() {
        let spec = devnet();
        let keys = BTreeMap::new();
        let who = Address::repeat_byte(0xE1);
        let payload = b"pq-cache-negative-6209";
        let vote = HybridScheme::new(&spec, &keys, Domain::VoteV2, payload).unwrap();
        let runs = std::cell::Cell::new(0usize);
        let check = |scheme: &HybridScheme<'_>, msg: &[u8], pq: &[u8], key: &[u8]| {
            scheme.pq_counts(who, pq, msg, key, || {
                runs.set(runs.get() + 1);
                true
            })
        };
        let (msg, pq, key) = (b"msg-a", b"sig-a", b"key-a");
        assert!(check(&vote, msg, pq, key));
        assert!(check(&vote, msg, pq, key));
        assert_eq!(runs.get(), 1);
        assert!(check(&vote, b"msg-b", pq, key));
        assert!(check(&vote, msg, b"sig-b", key));
        assert!(check(&vote, msg, pq, b"key-b"));
        assert_eq!(runs.get(), 4);
        // the signer's entries under key-a were dropped when key-b was seen
        assert!(check(&vote, msg, pq, key));
        assert_eq!(runs.get(), 5);
        let timeout = HybridScheme::new(&spec, &keys, Domain::TimeoutV2, payload).unwrap();
        assert!(check(&timeout, msg, pq, key));
        assert_eq!(runs.get(), 6);
    }

    /// A verify that returns false is run again the next time. Only the following pass is stored.
    #[test]
    fn a_failed_pq_verify_is_never_cached() {
        let spec = devnet();
        let keys = BTreeMap::new();
        let scheme =
            HybridScheme::new(&spec, &keys, Domain::SealV2, b"pq-cache-failure-6209").unwrap();
        let who = Address::repeat_byte(0xE2);
        let runs = std::cell::Cell::new(0usize);
        let check = |ok| {
            scheme.pq_counts(who, b"bad-sig", b"same-msg", b"same-key", || {
                runs.set(runs.get() + 1);
                ok
            })
        };
        assert!(!check(false) && !check(false));
        assert_eq!(runs.get(), 2);
        assert!(check(true));
        assert_eq!(runs.get(), 3);
        assert!(check(true));
        assert_eq!(runs.get(), 3);
    }

    fn stage4_spec() -> ChainSpec {
        let mut spec = devnet();
        let switch = 50 + spec.xdpos.gap;
        spec.pq_v05_stage1_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage2_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage3_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage4_block = xone_chainspec::ForkBlock::At(switch);
        spec
    }

    #[test]
    fn stage4_accepts_the_pq_signature_alone_and_hybrid_but_not_ecdsa_alone() {
        let s = set();
        let before = devnet();
        let spec = stage4_spec();
        assert!(spec.is_pq_v05_pure_pq_gap(50));
        assert!(!before.is_pq_v05_pure_pq_gap(50));
        let scheme = HybridScheme::new(
            &spec,
            &s.keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap()
        .with_epoch(50);
        let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        let h = hybrid(&s.nodes[0], &m, 1);
        // hybrid signature still passes
        assert_eq!(scheme.recover(&B256::ZERO, &h), Ok(s.nodes[0].who));
        // the PQ part alone passes and names the same signer
        assert_eq!(
            scheme.recover(&B256::ZERO, &h[CLASSICAL_SIG..]),
            Ok(s.nodes[0].who)
        );
        // ECDSA alone is refused in Stage 4
        let classical = ecdsa(&s.nodes[0], &keccak256(cert::vote_payload(&info(), 50)));
        assert!(scheme.recover(&B256::ZERO, &classical).is_err());
        // a PQ signature that does not verify is refused
        let mut bad = h[CLASSICAL_SIG..].to_vec();
        bad[10] ^= 1;
        assert!(scheme.recover(&B256::ZERO, &bad).is_err());
        // before Stage 4 the PQ part alone is refused and the hybrid form passes
        let old = HybridScheme::new(
            &before,
            &s.keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap()
        .with_epoch(50);
        assert!(old.recover(&B256::ZERO, &h[CLASSICAL_SIG..]).is_err());
        assert_eq!(old.recover(&B256::ZERO, &h), Ok(s.nodes[0].who));
    }

    #[test]
    fn stage4_qc_with_pq_only_votes_passes() {
        let s = set();
        let spec = stage4_spec();
        let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        let mut q = qc(&spec, &s, &[0, 1, 2]);
        for sig in &mut q.signatures {
            *sig = sig[CLASSICAL_SIG..].to_vec().into();
        }
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
        let mut q = qc(&spec, &s, &[0, 1, 2]);
        q.signatures[0] = hybrid(&s.nodes[0], &m, 2);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
    }

    #[test]
    fn stage4_seal_uses_the_block_number() {
        let s = set();
        let spec = stage4_spec();
        let hash = B256::repeat_byte(3);
        let m = message(Domain::SealV2, &spec, hash.as_slice());
        let h = hybrid(&s.nodes[1], &m, 4);
        let pq = &h[CLASSICAL_SIG..];
        let at4 = spec.pq_v05_stage4_block;
        let xone_chainspec::ForkBlock::At(b4) = at4 else {
            panic!("stage 4 scheduled")
        };
        // Stage 4 seals accept only the canonical hybrid encoding (low-S ECDSA + matching PQ);
        // stripped PQ-only seals and classical-only seals are rejected.
        assert!(seal_signer_at(&spec, &s.keys, &hash, pq, Some(b4)).is_err());
        assert!(seal_signer_at(&spec, &s.keys, &hash, pq, Some(b4 - 1)).is_err());
        let classical = ecdsa(&s.nodes[1], &hash);
        assert!(seal_signer_at(&spec, &s.keys, &hash, &classical, Some(b4)).is_err());
        assert_eq!(
            seal_signer_at(&spec, &s.keys, &hash, &h, Some(b4)),
            Ok(s.nodes[1].who)
        );
    }

    /// A v0.5 chain: PQ devnet rows plus `pqV05Stage1Block`.
    fn v05() -> ChainSpec {
        let mut s = devnet();
        s.pq_v05_stage1_block = xone_chainspec::ForkBlock::At(0);
        s
    }

    /// State with `slots` of `PQRegistry` 0x...009b and, when given, legacy records at 0x...5051.
    fn v05_state(cands: &[(Address, u16, u64, Bytes)], legacy: &[Rec]) -> MemState {
        use super::super::pq_registry_a1::{candidate_genesis_writes, PQ_REGISTRY_A1_ADDRESS};
        let mut all: Vec<((Address, B256), alloy_primitives::U256)> = Vec::new();
        for (a, scheme, from, pk) in cands {
            for (slot, v) in candidate_genesis_writes(*a, *scheme, *from, pk) {
                all.push(((PQ_REGISTRY_A1_ADDRESS, slot), v));
            }
        }
        for (v, role, k, key, from, to) in legacy {
            let rk = RoleKey {
                alg_id: ML_DSA_65,
                public_key: key.clone(),
                valid_from_epoch: *from,
                valid_to_epoch: *to,
            };
            for (slot, val) in writes(*v, *role, *k, &rk) {
                all.push(((PQ_ROLE_REGISTRY_ADDRESS, slot), val));
            }
        }
        MemState::slots(all)
    }

    /// On a chain that schedules `pqV05Stage1Block`, the BFT key reader takes each validator's
    /// candidate key from `PQRegistry` 0x...009b for the seal, vote and timeout roles, and never
    /// falls back to a key that is only in the legacy registry 0x...5051. A chain without the row
    /// keeps reading 0x...5051.
    #[test]
    fn v05_registry_keys_read_009b_and_never_fall_back_to_5051() {
        use super::super::pq_registry_a1::v05_registry_scheduled;
        let s = set();
        let legacy_only = s.nodes[1].pk.clone();
        let st = v05_state(
            &[
                (s.nodes[0].who, ML_DSA_65, 0, s.nodes[0].pk.clone()),
                (s.nodes[2].who, ML_DSA_65, E + 1, s.nodes[2].pk.clone()),
            ],
            &[
                (
                    s.nodes[0].who,
                    Role::Vote,
                    0,
                    Bytes::from(vec![0xee; 1_952]),
                    0,
                    0,
                ),
                (s.nodes[1].who, Role::Vote, 0, legacy_only.clone(), 0, 0),
                (s.nodes[1].who, Role::Seal, 0, legacy_only.clone(), 0, 0),
            ],
        );
        let (spec, plain) = (v05(), devnet());
        assert!(v05_registry_scheduled(&spec));
        assert!(!v05_registry_scheduled(&plain));
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            let keys = registry_keys(&spec, &st, &s.list, role, E).unwrap();
            assert_eq!(keys.get(&s.nodes[0].who), Some(&s.nodes[0].pk), "{role:?}");
            // registered only on 0x...5051: not found on the v0.5 chain
            assert_eq!(keys.get(&s.nodes[1].who), None, "{role:?}");
            // activates at E + 1
            assert_eq!(keys.get(&s.nodes[2].who), None, "{role:?}");
            let next = registry_keys(&spec, &st, &s.list, role, E + 1).unwrap();
            assert_eq!(next.get(&s.nodes[2].who), Some(&s.nodes[2].pk), "{role:?}");
        }
        assert_eq!(
            registry_keys(&spec, &st, &s.list, Role::SignTx, E).unwrap(),
            BTreeMap::new()
        );
        // the same state on a chain without the v0.5 row: the legacy registry answers
        let old = registry_keys(&plain, &st, &s.list, Role::Vote, E).unwrap();
        assert_eq!(old.get(&s.nodes[1].who), Some(&legacy_only));
        assert_eq!(
            old.get(&s.nodes[0].who),
            Some(&Bytes::from(vec![0xee; 1_952]))
        );
    }

    /// A v0.5 candidate key of another scheme (or a wrong length) maps to an empty key: none of
    /// its signatures counts, and it is not treated as unregistered (no classical fallback).
    #[test]
    fn v05_candidate_key_of_another_scheme_counts_for_nothing() {
        let s = set();
        let st = v05_state(
            &[(s.nodes[0].who, 0x0004, 0, Bytes::from(vec![7u8; 32]))],
            &[],
        );
        let keys = registry_keys(&v05(), &st, &s.list, Role::Vote, E).unwrap();
        assert_eq!(keys.get(&s.nodes[0].who), Some(&Bytes::new()));
    }

    /// Early rotation: in an ML-DSA epoch a masternode whose effective key is leanSig
    /// `0x0017` keeps its place in the masternode-set input ([`member_keys`]), and its ML-DSA
    /// seal is still refused: its signing key counts as empty.
    #[test]
    fn early_rotation_leansig_key_in_an_ml_dsa_epoch_keeps_membership_not_signing() {
        let s = set();
        let spec = stage4_spec();
        let leansig_pk = Bytes::from(vec![0x17u8; 52]);
        let st = v05_state(
            &[
                (s.nodes[0].who, ML_DSA_65, 0, s.nodes[0].pk.clone()),
                (s.nodes[1].who, LEANSIG, 0, leansig_pk.clone()),
            ],
            &[],
        );
        assert_eq!(Family::of_epoch(&spec, E), Family::MlDsa);
        let member = member_keys(&spec, &st, &s.list, E).unwrap();
        assert_eq!(member.get(&s.nodes[0].who), Some(&s.nodes[0].pk));
        assert_eq!(member.get(&s.nodes[1].who), Some(&leansig_pk));
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            let keys = registry_keys(&spec, &st, &s.list, role, E).unwrap();
            assert_eq!(keys.get(&s.nodes[1].who), Some(&Bytes::new()), "{role:?}");
        }
        let keys = registry_keys(&spec, &st, &s.list, Role::Seal, E).unwrap();
        let xone_chainspec::ForkBlock::At(b4) = spec.pq_v05_stage4_block else {
            panic!("stage 4 scheduled")
        };
        let hash = B256::repeat_byte(3);
        let m = message(Domain::SealV2, &spec, hash.as_slice());
        let seal = hybrid(&s.nodes[1], &m, 4);
        assert!(seal_signer_at(&spec, &keys, &hash, &seal, Some(b4)).is_err());
        let seal0 = hybrid(&s.nodes[0], &m, 4);
        assert_eq!(
            seal_signer_at(&spec, &keys, &hash, &seal0, Some(b4)),
            Ok(s.nodes[0].who)
        );
    }

    /// Early rotation, mirror case: in a leanSig epoch an ML-DSA key keeps membership and cannot sign.
    #[test]
    fn early_rotation_ml_dsa_key_in_a_leansig_epoch_keeps_membership_not_signing() {
        let s = set();
        let mut spec = v05();
        spec.pq_leansig_consensus_block = xone_chainspec::ForkBlock::At(0);
        let leansig_pk = Bytes::from(vec![0x17u8; 52]);
        let st = v05_state(
            &[
                (s.nodes[0].who, ML_DSA_65, 0, s.nodes[0].pk.clone()),
                (s.nodes[1].who, LEANSIG, 0, leansig_pk.clone()),
            ],
            &[],
        );
        assert_eq!(Family::of_epoch(&spec, E), Family::LeanSig);
        let member = member_keys(&spec, &st, &s.list, E).unwrap();
        assert_eq!(member.get(&s.nodes[0].who), Some(&s.nodes[0].pk));
        assert_eq!(member.get(&s.nodes[1].who), Some(&leansig_pk));
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            let keys = registry_keys(&spec, &st, &s.list, role, E).unwrap();
            assert_eq!(keys.get(&s.nodes[0].who), Some(&Bytes::new()), "{role:?}");
            assert_eq!(keys.get(&s.nodes[1].who), Some(&leansig_pk), "{role:?}");
        }
    }

    /// In v0.5 Stage 4, a proposer seal must accept only one canonical
    /// encoding (hybrid with a low-S ECDSA half recovering to the same PQ signer). Stripping
    /// the ECDSA half, replacing it with junk, swapping in another signer's ECDSA half, or
    /// flipping the ECDSA half to high-S must all be rejected so one signed seal payload gives
    /// exactly one valid block hash.
    #[test]
    fn hunt_h48_stage4_seal_twins_have_distinct_hashes_and_all_verify() {
        let s = set();
        let spec = stage4_spec();
        let xone_chainspec::ForkBlock::At(b4) = spec.pq_v05_stage4_block else {
            panic!("stage 4 scheduled")
        };
        let leader = s.nodes[1].who;
        let mut h = xone_primitives::Header {
            number: b4 + 1,
            coinbase: leader,
            ..Default::default()
        };
        let sh = spec.v2_sig_hash(&h);
        let m = message(Domain::SealV2, &spec, sh.as_slice());
        let seal = hybrid(&s.nodes[1], &m, 4);
        h.validator = seal.clone();

        // twin 1: the ECDSA half stripped (PQ-only form, 3,309 B)
        let mut strip = h.clone();
        strip.validator = seal[CLASSICAL_SIG..].to_vec().into();

        // twin 2: the ECDSA half replaced by junk
        let mut junk = h.clone();
        let mut j = seal.to_vec();
        for b in &mut j[..CLASSICAL_SIG] {
            *b = 0xAB;
        }
        junk.validator = j.into();

        // twin 3: high-S malleable ECDSA half (r, N-s, v^1)
        let mut high_s = h.clone();
        let mut hs = seal.to_vec();
        let n = alloy_primitives::U256::from_be_slice(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
            0xD0, 0x36, 0x41, 0x41,
        ]);
        let s_val = alloy_primitives::U256::from_be_slice(&hs[32..64]);
        let flipped = n - s_val;
        hs[32..64].copy_from_slice(&flipped.to_be_bytes::<32>());
        hs[64] ^= 1;
        high_s.validator = hs.into();

        // twin 4: another validator's valid ECDSA half paired with the leader's PQ half
        let mut wrong_ec = h.clone();
        let other = hybrid(&s.nodes[0], &m, 4);
        let mut we = seal.to_vec();
        we[..CLASSICAL_SIG].copy_from_slice(&other[..CLASSICAL_SIG]);
        wrong_ec.validator = we.into();

        let mut ok_hashes = std::collections::BTreeSet::new();
        for (name, x) in [
            ("hybrid", &h),
            ("stripped", &strip),
            ("junk-ecdsa", &junk),
            ("high-s-ecdsa", &high_s),
            ("wrong-ecdsa", &wrong_ec),
        ] {
            let sig_hash = spec.v2_sig_hash(x);
            let who = seal_signer_at(&spec, &s.keys, &sig_hash, &x.validator, Some(x.number));
            assert_eq!(sig_hash, sh, "the seal hash does not cover validator");
            if who == Ok(leader) {
                ok_hashes.insert(x.hash());
            } else {
                assert_ne!(name, "hybrid", "canonical hybrid seal must verify: {who:?}");
            }
        }
        assert_eq!(
            ok_hashes.len(),
            1,
            "one signed seal payload must give one valid block hash"
        );
    }

    /// Storage writes of a slot 15 backup key for `candidate`: scheme, activation epoch, key hash
    /// and public key, as `registerBackupCandidatePQ` stores them.
    fn v05_backup_writes(
        candidate: Address,
        scheme: u16,
        from: u64,
        pk: &[u8],
    ) -> Vec<(B256, alloy_primitives::U256)> {
        use super::super::pq_registry_a1::{
            key_hash, mapping_address_slot, solidity_bytes_writes, struct_field_slot,
            SLOT_CANDIDATE_BACKUP_KEY,
        };
        let base = mapping_address_slot(candidate, SLOT_CANDIDATE_BACKUP_KEY);
        let mut out = vec![
            (
                base,
                alloy_primitives::U256::from(scheme) | (alloy_primitives::U256::from(from) << 16),
            ),
            (
                struct_field_slot(base, 1),
                alloy_primitives::U256::from_be_bytes(key_hash(scheme, pk).0),
            ),
        ];
        out.extend(solidity_bytes_writes(struct_field_slot(base, 2), pk));
        out
    }

    /// A v0.5 chain with the backup switch row at the first block of epoch window E + 1.
    fn v05_switched() -> ChainSpec {
        let mut s = v05();
        s.pq_backup_switch_block = xone_chainspec::ForkBlock::At((E + 1) * s.xdpos.epoch);
        s
    }

    /// The `BACKUP_ALG || C` entry of backup public key `pk`.
    fn backup_entry(pk: &[u8]) -> Bytes {
        [
            &BACKUP_ALG.to_be_bytes()[..],
            pq_registry::backup_commitment(BACKUP_ALG, pk).as_slice(),
        ]
        .concat()
        .into()
    }

    /// On a v0.5 chain, a backup-family epoch reads each validator's slot 15 backup key from
    /// `PQRegistry` 0x...009b for the vote and timeout maps: an active `BACKUP_ALG` key maps to
    /// `BACKUP_ALG || C`, so its backup votes and timeouts verify. Seals and the epoch before the
    /// switch stay on the candidate key.
    #[test]
    fn v05_backup_family_reads_the_slot_15_backup_key() {
        use fips205::slh_dsa_sha2_128s as slh;
        use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};

        let s = set();
        let spec = v05_switched();
        assert_eq!(Family::of_epoch(&spec, E), Family::MlDsa);
        assert_eq!(Family::of_epoch(&spec, E + 1), Family::Backup);
        let backup = |i: u8| {
            let (pk, sk) =
                slh::KG::keygen_from_seed(&[i + 1; 16], &[i ^ 0xff; 16], &[i ^ 0x55; 16]);
            (pk.into_bytes().to_vec(), sk)
        };
        let keys: Vec<_> = (0..4).map(backup).collect();
        let reg = super::super::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS;
        let mut slots: Vec<((Address, B256), alloy_primitives::U256)> = Vec::new();
        for (i, n) in s.nodes.iter().enumerate() {
            for (slot, v) in
                super::super::pq_registry_a1::candidate_genesis_writes(n.who, ML_DSA_65, 0, &n.pk)
            {
                slots.push(((reg, slot), v));
            }
            // nodes 0..3 register a backup key, node 3 none
            if i < 3 {
                for (slot, v) in v05_backup_writes(n.who, BACKUP_ALG, 0, &keys[i].0) {
                    slots.push(((reg, slot), v));
                }
            }
        }
        let st = MemState::slots(slots);
        let map = |role, e| registry_keys(&spec, &st, &s.list, role, e).unwrap();

        for role in [Role::Vote, Role::Timeout] {
            let post = map(role, E + 1);
            for i in 0..3 {
                assert_eq!(
                    post.get(&s.nodes[i].who),
                    Some(&backup_entry(&keys[i].0)),
                    "{role:?} node {i}"
                );
                assert_eq!(post[&s.nodes[i].who].len(), BACKUP_ENTRY);
            }
            assert_eq!(post.get(&s.nodes[3].who), Some(&Bytes::new()), "{role:?}");
            // before the switch: the candidate ML-DSA-65 key
            let pre = map(role, E);
            assert_eq!(pre.get(&s.nodes[0].who), Some(&s.nodes[0].pk), "{role:?}");
        }
        assert_eq!(
            map(Role::Seal, E + 1).get(&s.nodes[0].who),
            Some(&s.nodes[0].pk)
        );

        let sign = |i: usize, domain, payload: &[u8]| -> Bytes {
            let m = xone_evm::fees::hybrid_message_for(&spec, domain, BACKUP_ALG, payload);
            let pq = keys[i].1.try_sign(&m, &[], false).unwrap();
            [
                ecdsa(&s.nodes[i], &keccak256(&m)),
                keys[i].0.clone(),
                pq.to_vec(),
            ]
            .concat()
            .into()
        };
        let vote = cert::vote_payload(&info(), 50);
        let q = QuorumCert {
            proposed_block_info: info(),
            signatures: (0..3).map(|i| sign(i, Domain::VoteV2, &vote)).collect(),
            gap_number: 50,
        };
        let post = map(Role::Vote, E + 1);
        assert_eq!(
            verify_qc(&spec, Family::Backup, &post, &q, &s.list, 0.667),
            Ok(())
        );
        let tout = cert::timeout_payload(9, 50);
        let t = TimeoutCert {
            round: 9,
            signatures: (0..3).map(|i| sign(i, Domain::TimeoutV2, &tout)).collect(),
            gap_number: 50,
        };
        assert_eq!(
            verify_tc(
                &spec,
                Family::Backup,
                &map(Role::Timeout, E + 1),
                &t,
                &ctx(&s.list)
            ),
            Ok(())
        );
        // node 3 has no backup key: its backup vote does not make up a missing one
        let q3 = QuorumCert {
            proposed_block_info: info(),
            signatures: [0, 1, 3]
                .iter()
                .map(|&i| sign(i, Domain::VoteV2, &vote))
                .collect(),
            gap_number: 50,
        };
        assert!(matches!(
            verify_qc(&spec, Family::Backup, &post, &q3, &s.list, 0.667),
            Err(Error::PqSignature(_))
        ));
    }

    /// On a v0.5 chain, a slot 15 backup key that is missing, of another scheme, not yet active in
    /// the epoch, retired in slot 6, or held by a retired candidate maps to an empty value in a
    /// backup-family epoch, so none of its signatures counts.
    #[test]
    fn v05_backup_family_maps_an_invalid_backup_key_to_an_empty_value() {
        use super::super::pq_registry_a1::{
            candidate_genesis_writes, key_hash, mapping_address_slot, mapping_bytes32_slot,
            PQ_REGISTRY_A1_ADDRESS as REG, SLOT_CANDIDATE_RECORD, SLOT_RETIRED_KEY,
        };
        use alloy_primitives::U256;
        let s = set();
        let spec = v05_switched();
        // a distinct backup key per validator: slot 6 retires a key by its hash
        let bpk = |i: u8| Bytes::from(vec![0x50 + i; 32]);
        // node 0 active; 1 another scheme; 2 activates at E + 2; 3 no backup key; two extra
        // validators: 4 key retired in slot 6, 5 candidate retired
        let extra: Vec<Address> = (4..6u8).map(|i| Address::repeat_byte(0x40 + i)).collect();
        let all: Vec<Address> = s
            .list
            .iter()
            .copied()
            .chain(extra.iter().copied())
            .collect();
        let mut slots: Vec<((Address, B256), U256)> = Vec::new();
        let mut put = |w: Vec<(B256, U256)>| {
            for (slot, v) in w {
                slots.push(((REG, slot), v));
            }
        };
        for a in &all {
            put(candidate_genesis_writes(*a, ML_DSA_65, 0, &s.nodes[0].pk));
        }
        put(v05_backup_writes(all[0], BACKUP_ALG, 0, &bpk(0)));
        put(v05_backup_writes(all[1], ML_DSA_65, 0, &bpk(1)));
        put(v05_backup_writes(all[2], BACKUP_ALG, E + 2, &bpk(2)));
        put(v05_backup_writes(all[4], BACKUP_ALG, 0, &bpk(4)));
        put(vec![(
            mapping_bytes32_slot(key_hash(BACKUP_ALG, &bpk(4)), SLOT_RETIRED_KEY),
            U256::from(1u64),
        )]);
        put(v05_backup_writes(all[5], BACKUP_ALG, 0, &bpk(5)));
        put(vec![(
            mapping_address_slot(all[5], SLOT_CANDIDATE_RECORD),
            U256::from(ML_DSA_65) | (U256::from(1u64) << 80),
        )]);
        let st = MemState::slots(slots);

        for role in [Role::Vote, Role::Timeout] {
            let post = registry_keys(&spec, &st, &all, role, E + 1).unwrap();
            assert_eq!(post.get(&all[0]), Some(&backup_entry(&bpk(0))), "{role:?}");
            for (i, why) in [
                (1, "another scheme"),
                (2, "activates later"),
                (3, "no backup key"),
                (4, "key retired"),
                (5, "candidate retired"),
            ] {
                assert_eq!(post.get(&all[i]), Some(&Bytes::new()), "{role:?}: {why}");
            }
            // once active, node 2's backup key counts
            let later = registry_keys(&spec, &st, &all, role, E + 2).unwrap();
            assert_eq!(later.get(&all[2]), Some(&backup_entry(&bpk(2))), "{role:?}");
        }
    }

    /// Chain 5150 regression: at pqV05Stage4Block (810, epoch 90, gap 45, round 720,
    /// gap 765), validators without a non-empty registered PQ key in the Stage 4 gap snapshot
    /// must NOT authorize classical 65-byte ECDSA Timeout or Vote signatures (which peers reject
    /// under HybridScheme::pure_pq() with Offence::Invalid -> Offence::Malformed mutual bans),
    /// while registered Stage 4 validators and pre-Stage 4 unregistered validators continue
    /// signing normally.
    #[test]
    fn stage4_unregistered_and_empty_key_validators_refuse_bft_timeout_and_vote_signing() {
        use crate::v2::bft::{
            Bft, Chain, Config, Effect, EpochFacts, Event, HeaderFacts, Offence, Outbound,
        };
        use crate::v2::safety::SafetyRecord;
        use std::sync::Arc;
        use xone_chainspec::ForkBlock;
        use xone_primitives::{BlockInfo, Durability, QuorumCert, Timeout};

        const B_808: B256 = B256::repeat_byte(0x88);
        const SW_810_PARENT: B256 = B256::repeat_byte(0x89);
        const B_810: B256 = B256::repeat_byte(0x8a);
        const GAP_STAGE4: u64 = 765; // 810 - 45
        const GAP_STAGE3: u64 = 675; // 720 - 45

        let s = set();
        let mut spec = xone_chainspec::Network::Qnet.spec();
        spec.xdpos.epoch = 90;
        spec.xdpos.gap = 45;
        spec.pq_block = ForkBlock::At(540);
        spec.pq_consensus_block = ForkBlock::At(630);
        spec.pq_v05_stage1_block = ForkBlock::At(540);
        spec.pq_v05_stage2_block = ForkBlock::At(630);
        spec.pq_v05_stage3_block = ForkBlock::At(720);
        spec.pq_v05_stage4_block = ForkBlock::At(810);
        assert!(spec.is_pq_v05_pure_pq_gap(GAP_STAGE4));
        assert!(!spec.is_pq_v05_pure_pq_gap(GAP_STAGE3));

        struct Stage4Chain {
            spec: ChainSpec,
            nodes: Vec<Address>,
            gap: u64,
            keys: BTreeMap<Address, Bytes>,
        }
        impl Stage4Chain {
            fn b808_facts(&self) -> Arc<HeaderFacts> {
                Arc::new(HeaderFacts {
                    hash: B_808,
                    parent: B256::ZERO,
                    number: 808,
                    round: 719,
                    qc: None,
                })
            }
            fn parent_facts(&self) -> Arc<HeaderFacts> {
                Arc::new(HeaderFacts {
                    hash: SW_810_PARENT,
                    parent: B_808,
                    number: 809,
                    round: 719,
                    qc: Some(QuorumCert {
                        proposed_block_info: BlockInfo {
                            hash: B_808,
                            round: 719,
                            number: 808,
                        },
                        signatures: vec![],
                        gap_number: GAP_STAGE3,
                    }),
                })
            }
            fn b810_facts(&self) -> Arc<HeaderFacts> {
                Arc::new(HeaderFacts {
                    hash: B_810,
                    parent: SW_810_PARENT,
                    number: 810,
                    round: 720,
                    qc: Some(QuorumCert {
                        proposed_block_info: BlockInfo {
                            hash: SW_810_PARENT,
                            round: 719,
                            number: 809,
                        },
                        signatures: vec![],
                        gap_number: GAP_STAGE3,
                    }),
                })
            }
        }
        impl Chain for Stage4Chain {
            fn header(&self, h: &B256) -> Option<Arc<HeaderFacts>> {
                match *h {
                    B_808 => Some(self.b808_facts()),
                    SW_810_PARENT => Some(self.parent_facts()),
                    B_810 => Some(self.b810_facts()),
                    _ => None,
                }
            }
            fn head(&self) -> Option<Arc<HeaderFacts>> {
                Some(self.parent_facts())
            }
            fn epoch(&self, _: &B256) -> Result<Arc<EpochFacts>, Error> {
                Ok(Arc::new(EpochFacts {
                    masternodes: self.nodes.clone(),
                    gap: self.gap,
                    switch: SW_810_PARENT,
                }))
            }
            fn epoch_of_round(&self, _: u64) -> Result<Arc<EpochFacts>, Error> {
                self.epoch(&SW_810_PARENT)
            }
            fn candidates(&self, _: u64) -> Option<Arc<[Address]>> {
                Some(self.nodes.clone().into())
            }
            fn timeout_gap(&self, _: u64) -> Result<u64, Error> {
                Ok(self.gap)
            }
            fn pq_keys(
                &self,
                _: Role,
                gap: u64,
            ) -> Option<(&ChainSpec, &BTreeMap<Address, Bytes>)> {
                (gap == self.gap).then_some((&self.spec, &self.keys))
            }
            fn pq_spec(&self) -> Option<&ChainSpec> {
                Some(&self.spec)
            }
        }

        let mut v2_cfg = spec.xdpos.v2.clone().expect("qnet v2 config");
        v2_cfg.switch_block = 808;
        let make_bft = |me: Address| {
            Bft::new(
                Config {
                    v2: v2_cfg.clone(),
                    gap: 45,
                    me: Some(me),
                },
                crate::v2::cert::Secp,
                SafetyRecord::new(me),
            )
            .expect("bft init")
        };

        // 1. Unregistered validator in Stage 4 (gap 765, empty PQ key map):
        //    Timer must NOT authorize a classical Timeout, and Proposal must NOT authorize a Vote.
        let unreg_chain = Stage4Chain {
            spec: spec.clone(),
            nodes: s.list.clone(),
            gap: GAP_STAGE4,
            keys: BTreeMap::new(),
        };
        let mut bft = make_bft(s.list[0]);
        let init_fx = bft.step(&unreg_chain, Durability::Durable, Event::Synced);
        let token = init_fx
            .iter()
            .find_map(|e| match *e {
                Effect::SetTimer { token, .. } => Some(token),
                _ => None,
            })
            .expect("initial timer set");
        let timer_fx = bft.step(&unreg_chain, Durability::Durable, Event::Timer(token));
        assert!(
            timer_fx
                .iter()
                .any(|e| matches!(e, Effect::SetTimer { .. })),
            "countdown timer must keep ticking"
        );
        assert!(
            !timer_fx
                .iter()
                .any(|e| matches!(e, Effect::Sign(_) | Effect::Send(Outbound::Timeout { .. }))),
            "unregistered validator must NOT sign/send classical Timeout in Stage 4: {timer_fx:?}"
        );
        assert_eq!(bft.round(), 720, "bft must be at round 720 (block 810)");
        assert!(
            bft.record().signed.iter().all(|slot| slot.round == 0),
            "safety record signed slots must remain clean: {:?}",
            bft.record().signed
        );

        let prop_fx = bft.step(&unreg_chain, Durability::Durable, Event::Proposal(B_810));
        assert!(
            !prop_fx
                .iter()
                .any(|e| matches!(e, Effect::Sign(_) | Effect::Send(Outbound::Vote { .. }))),
            "unregistered validator must NOT sign/send classical Vote in Stage 4: {prop_fx:?}"
        );
        assert_eq!(bft.record().highest_voted_round, 0);

        // Confirm that a peer receiving a classical 65-byte timeout in Stage 4 scores Offence::Invalid.
        let bad_sig: Bytes = ecdsa(&s.nodes[1], &cert::timeout_digest(720, GAP_STAGE4)).into();
        let recv_fx = bft.step(
            &unreg_chain,
            Durability::Durable,
            Event::Timeout(
                Timeout {
                    round: 720,
                    signature: bad_sig,
                    gap_number: GAP_STAGE4,
                },
                Some(7),
            ),
        );
        assert!(
            recv_fx.iter().any(|e| matches!(
                e,
                Effect::ScorePeer {
                    peer: 7,
                    offence: Offence::Invalid
                }
            )),
            "Stage 4 peer must still score a classical 65-byte timeout as Offence::Invalid"
        );

        // 2. Empty-entry validator (revoked / strict-unregistered / backup-unregistered):
        //    must NOT authorize Timeout.
        let mut empty_entry_keys = BTreeMap::new();
        empty_entry_keys.insert(s.list[0], Bytes::new());
        let empty_chain = Stage4Chain {
            spec: spec.clone(),
            nodes: s.list.clone(),
            gap: GAP_STAGE4,
            keys: empty_entry_keys,
        };
        let mut bft_empty = make_bft(s.list[0]);
        let tok_empty = bft_empty
            .step(&empty_chain, Durability::Durable, Event::Synced)
            .iter()
            .find_map(|e| match *e {
                Effect::SetTimer { token, .. } => Some(token),
                _ => None,
            })
            .unwrap();
        let fx_empty = bft_empty.step(&empty_chain, Durability::Durable, Event::Timer(tok_empty));
        assert!(
            !fx_empty
                .iter()
                .any(|e| matches!(e, Effect::Sign(_) | Effect::Send(Outbound::Timeout { .. }))),
            "empty-entry validator must NOT sign/send Timeout: {fx_empty:?}"
        );

        // 3. Registered Stage 4 validator: MUST authorize Timeout normally.
        let reg_chain = Stage4Chain {
            spec: spec.clone(),
            nodes: s.list.clone(),
            gap: GAP_STAGE4,
            keys: s.keys.clone(),
        };
        let mut bft_reg = make_bft(s.list[0]);
        let tok_reg = bft_reg
            .step(&reg_chain, Durability::Durable, Event::Synced)
            .iter()
            .find_map(|e| match *e {
                Effect::SetTimer { token, .. } => Some(token),
                _ => None,
            })
            .unwrap();
        let fx_reg = bft_reg.step(&reg_chain, Durability::Durable, Event::Timer(tok_reg));
        assert!(
            fx_reg.iter().any(|e| matches!(
                e,
                Effect::Send(Outbound::Timeout {
                    gap: GAP_STAGE4,
                    ..
                })
            )),
            "registered Stage 4 validator must still authorize Timeout: {fx_reg:?}"
        );

        // 4. Pre-Stage 4 unregistered validator (gap 675, switch block 720 < 810):
        //    classical fallback MUST still authorize Timeout.
        let pre_stage4_chain = Stage4Chain {
            spec: spec.clone(),
            nodes: s.list.clone(),
            gap: GAP_STAGE3,
            keys: BTreeMap::new(),
        };
        let mut bft_pre = make_bft(s.list[0]);
        let tok_pre = bft_pre
            .step(&pre_stage4_chain, Durability::Durable, Event::Synced)
            .iter()
            .find_map(|e| match *e {
                Effect::SetTimer { token, .. } => Some(token),
                _ => None,
            })
            .unwrap();
        let fx_pre = bft_pre.step(
            &pre_stage4_chain,
            Durability::Durable,
            Event::Timer(tok_pre),
        );
        assert!(
            fx_pre.iter().any(|e| matches!(
                e,
                Effect::Send(Outbound::Timeout {
                    gap: GAP_STAGE3,
                    ..
                })
            )),
            "pre-Stage 4 unregistered validator must preserve classical fallback: {fx_pre:?}"
        );

        // 5. a leanSig epoch (no Stage 4, no strict row) counts only a registered leanSig
        //    key, so an unregistered validator must NOT authorize a timeout there either: the
        //    signature is refused by every peer and the round is burnt in the safety record.
        let mut lean = spec;
        lean.pq_v05_stage4_block = ForkBlock::Never;
        lean.pq_leansig_consensus_block = ForkBlock::At(810);
        assert!(lean.is_pq_leansig_consensus_gap(GAP_STAGE4) && !lean.is_pq_strict_switch(810));
        let lean_chain = Stage4Chain {
            spec: lean,
            nodes: s.list.clone(),
            gap: GAP_STAGE4,
            keys: BTreeMap::new(),
        };
        let mut bft_lean = make_bft(s.list[0]);
        let tok_lean = bft_lean
            .step(&lean_chain, Durability::Durable, Event::Synced)
            .iter()
            .find_map(|e| match *e {
                Effect::SetTimer { token, .. } => Some(token),
                _ => None,
            })
            .unwrap();
        let fx_lean = bft_lean.step(&lean_chain, Durability::Durable, Event::Timer(tok_lean));
        assert!(
            !fx_lean
                .iter()
                .any(|e| matches!(e, Effect::Sign(_) | Effect::Send(Outbound::Timeout { .. }))),
            "unregistered validator must NOT sign a timeout in a leanSig epoch: {fx_lean:?}"
        );
    }

    /// G3 known signer: a leanSig seal is checked against the claimed signer's key alone. One
    /// verify with 13 snapshot keys, and a seal of another masternode under the claim is refused.
    #[test]
    fn leansig_seal_checks_only_the_claimed_signer_key() {
        let d: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../spec/pq/vectors/leansig_consensus_v06.json"
        ))
        .unwrap();
        let hex = |v: &serde_json::Value| -> Vec<u8> {
            alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
        };
        let row = &d["rows"][0];
        assert_eq!(row["type"], "seal");
        let (round, origin) = (
            row["round"].as_u64().unwrap(),
            row["activation_round"].as_u64().unwrap(),
        );
        let mut spec = devnet();
        spec.chain_id = row["chain_id"].as_u64().unwrap();
        spec.xdpos.epoch = 90;
        spec.xdpos.gap = 45;
        spec.pq_leansig_consensus_block = xone_chainspec::ForkBlock::At(900);
        let pk = hex(&d["public_key"]);
        let signer = Address::repeat_byte(0xc7);
        // 12 other masternodes with well-formed keys of other parameters, the signer last
        let mut keys: BTreeMap<Address, Bytes> = (0..12u8)
            .map(|i| {
                let mut k = pk.clone();
                k[40] ^= i + 1;
                (Address::repeat_byte(0x10 + i), Bytes::from(k))
            })
            .collect();
        keys.insert(signer, pk.into());
        let digest = B256::from_slice(&hex(&row["digest"]));
        let sig = hex(&row["signature"]);
        let m = keccak256(hex(&row["message"]));
        let at = |claimed| {
            seal_signer_leansig(&spec, &keys, &digest, &sig, 900, (round, origin), claimed)
        };
        let before = verdict_cache::verifies_of(&m);
        assert_eq!(at(signer).unwrap(), signer);
        assert_eq!(verdict_cache::verifies_of(&m) - before, 1, "one key tried");
        // the same seal claimed by another masternode, or by one with no key, is refused
        assert!(at(Address::repeat_byte(0x10)).is_err());
        assert!(at(Address::repeat_byte(0xee)).is_err());
    }
}
