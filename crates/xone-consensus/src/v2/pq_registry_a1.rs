//! Consensus state reader for the standalone Option A1 `PQRegistry` at `0x0000…009b`
//! (`spec/consensus/pq-registry-a1.md`, XDPoS PQ Consensus v0.5 Section 6.5).
//!
//! Pure functions over an `sload` closure: no I/O, no global state, no new dependencies.
//! Side-channel note: reads public on-chain storage slots only; no secret material is handled.

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};

/// Fixed fork-injected address of standalone `PQRegistry` (Option A1), beside untouched `0x88`.
pub const PQ_REGISTRY_A1_ADDRESS: Address = address!("000000000000000000000000000000000000009b");

/// Hard safety cap on a stored PQ public key read from Solidity `bytes` storage (24 KiB).
pub const MAX_STORED_KEY_BYTES: usize = 24 * 1024;

pub const DEFAULT_EPOCH_LEN: u64 = 900;
pub const DEFAULT_GAP_LEN: u64 = 450;

/// Fixed storage slots `0..=9` of `PQRegistry`.
pub const SLOT_CONFIG: u64 = 0;
pub const SLOT_OWNER_PQ_HASH: u64 = 1;
pub const SLOT_VOTER_PQ_HASH: u64 = 2;
pub const SLOT_CANDIDATE_RECORD: u64 = 3;
pub const SLOT_NONCE: u64 = 4;
pub const SLOT_VAULT: u64 = 5;
pub const SLOT_RETIRED_KEY: u64 = 6;
pub const SLOT_PQ_KEYS_ROOT: u64 = 7;
pub const SLOT_LATEST_COMMITTED_EPOCH: u64 = 8;
pub const SLOT_EXIT_BRIDGE_NONCE: u64 = 9;
pub const SLOT_OWNER_NONCE: u64 = 12;
pub const SLOT_VOTER_NONCE: u64 = 13;
pub const SLOT_CANDIDATE_REGISTERED_OWNER: u64 = 14;
pub const SLOT_CANDIDATE_BACKUP_KEY: u64 = 15;

/// Unpacked slot 0 configuration of `PQRegistry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryConfig {
    pub epoch_len: u64,
    pub gap_len: u64,
    pub freeze_block: u64,
    pub deadline1_block: u64,
}

/// One active or pending candidate PQ key entry in slot 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateKey {
    pub scheme_id: u16,
    pub activation_epoch: u64,
    pub key_hash: B256,
    pub public_key: Bytes,
}

/// Full `CandidateRecord` read from slot 3 (plus slot 14 owner and slot 15 backup key)
/// for a candidate address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateRecord {
    pub active: Option<CandidateKey>,
    pub pending: Option<CandidateKey>,
    pub retired: bool,
    /// Optional second simultaneously active (backup) PQ key from slot 15 (WP v0.6 section 6.1).
    pub backup: Option<CandidateKey>,
    /// `0x88` owner address recorded at registration in slot 14 (WP v0.6 section 7.5).
    pub registered_owner: Option<Address>,
}

impl CandidateRecord {
    /// Effective primary PQ key for `epoch`: retired candidates always return `None`; otherwise a
    /// pending rotation whose `activation_epoch <= epoch` takes precedence over `active`.
    pub fn effective_at(&self, epoch: u64) -> Option<&CandidateKey> {
        if self.retired {
            return None;
        }
        if let Some(p) = &self.pending {
            if p.activation_epoch <= epoch {
                return Some(p);
            }
        }
        self.active.as_ref().filter(|a| a.activation_epoch <= epoch)
    }

    /// Up to two simultaneously active PQ keys (primary + optional backup) for `epoch`
    /// (WP v0.6 sections 5.6, 6.1, Appendix B). Retired candidates always return an empty vector.
    pub fn effective_keys(&self, epoch: u64) -> Vec<&CandidateKey> {
        if self.retired {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(2);
        if let Some(primary) = self.effective_at(epoch) {
            out.push(primary);
        }
        if let Some(bak) = self.backup.as_ref().filter(|b| b.activation_epoch <= epoch) {
            if out.first().is_none_or(|p| p.key_hash != bak.key_hash) {
                out.push(bak);
            }
        }
        out
    }

    /// Consensus owner check (WP v0.6 section 7.5): when `candidateRegisteredOwner` (slot 14) is
    /// recorded, it must match `0x88`'s current `validatorsState[candidate].owner`. Pre-slot-14
    /// records with `registered_owner == None` remain accepted for backwards compatibility.
    pub fn owner_matches(&self, current_0x88_owner: Option<Address>) -> bool {
        match self.registered_owner {
            Some(reg) => current_0x88_owner == Some(reg),
            None => true,
        }
    }

    /// Up to two simultaneously active PQ keys for `epoch`, gated on the `0x88` owner check.
    /// Returns empty (treating the candidate as unregistered) whenever `registered_owner` does not
    /// match `current_0x88_owner`.
    pub fn effective_keys_for_owner(
        &self,
        epoch: u64,
        current_0x88_owner: Option<Address>,
    ) -> Vec<&CandidateKey> {
        if !self.owner_matches(current_0x88_owner) {
            return Vec::new();
        }
        self.effective_keys(epoch)
    }

    /// Every key whose signatures [`Self::effective_keys_for_owner`] counts in some epoch: the
    /// union of that set over all epochs. The set changes only at an activation epoch, so it is
    /// enough to take the union at each key's activation epoch. A key that activates in a later
    /// epoch is included, so a node can start before its key takes effect. A retired candidate, a
    /// `0x88` owner mismatch and a revoked backup key (slot 15 cleared) give no key.
    pub fn signing_keys_for_owner(
        &self,
        current_0x88_owner: Option<Address>,
    ) -> Vec<&CandidateKey> {
        let mut out: Vec<&CandidateKey> = Vec::new();
        for k in [&self.active, &self.pending, &self.backup]
            .into_iter()
            .flatten()
        {
            for e in self.effective_keys_for_owner(k.activation_epoch, current_0x88_owner) {
                if !out.iter().any(|o| std::ptr::eq(*o, e)) {
                    out.push(e);
                }
            }
        }
        out
    }
}

/// Standard Solidity mapping slot `keccak256(key_word || base_slot_word)`.
pub fn mapping_word_slot(key_word: B256, base_slot: u64) -> B256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(key_word.as_slice());
    buf[32..].copy_from_slice(&U256::from(base_slot).to_be_bytes::<32>());
    keccak256(buf)
}

pub fn mapping_address_slot(key: Address, base_slot: u64) -> B256 {
    mapping_word_slot(key.into_word(), base_slot)
}

pub fn mapping_bytes32_slot(key: B256, base_slot: u64) -> B256 {
    mapping_word_slot(key, base_slot)
}

pub fn mapping_u64_slot(key: u64, base_slot: u64) -> B256 {
    mapping_word_slot(B256::from(U256::from(key)), base_slot)
}

/// Storage slot at `base + offset` (wrapping mod 2^256, matching EVM storage arithmetic).
pub fn struct_field_slot(base: B256, offset: u64) -> B256 {
    B256::from(U256::from_be_bytes(base.0).wrapping_add(U256::from(offset)))
}

fn u64_at(word: U256, shift: usize) -> u64 {
    let bytes = word.to_be_bytes::<32>();
    // Little-endian bit shift into big-endian byte offset: shift in {0, 16, 64, 128, 192}.
    let shifted: U256 = word >> shift;
    let b = shifted.to_be_bytes::<32>();
    let _ = bytes;
    u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]])
}

fn u16_low(word: U256) -> u16 {
    let b = word.to_be_bytes::<32>();
    u16::from_be_bytes([b[30], b[31]])
}

/// Read slot 0 packed configuration; zero `epoch_len` / `gap_len` fall back to 900 / 450.
pub fn read_config(sload: impl Fn(B256) -> U256) -> RegistryConfig {
    let w = sload(B256::from(U256::from(SLOT_CONFIG)));
    let raw_epoch = u64_at(w, 0);
    let raw_gap = u64_at(w, 64);
    RegistryConfig {
        epoch_len: if raw_epoch == 0 {
            DEFAULT_EPOCH_LEN
        } else {
            raw_epoch
        },
        gap_len: if raw_gap == 0 {
            DEFAULT_GAP_LEN
        } else {
            raw_gap
        },
        freeze_block: u64_at(w, 128),
        deadline1_block: u64_at(w, 192),
    }
}

/// Read slot 1 `ownerPqHash[owner]`; `None` if unset (zero).
pub fn read_owner_pq_hash(owner: Address, sload: impl Fn(B256) -> U256) -> Option<B256> {
    let v = B256::from(sload(mapping_address_slot(owner, SLOT_OWNER_PQ_HASH)));
    (!v.is_zero()).then_some(v)
}

/// Read slot 2 `voterPqHash[voter]`; `None` if unset (zero).
pub fn read_voter_pq_hash(voter: Address, sload: impl Fn(B256) -> U256) -> Option<B256> {
    let v = B256::from(sload(mapping_address_slot(voter, SLOT_VOTER_PQ_HASH)));
    (!v.is_zero()).then_some(v)
}

/// Decode a standard Solidity `bytes` storage slot (short <= 31 B or long >= 32 B), capped at 24 KiB.
pub fn read_solidity_bytes(slot: B256, sload: &impl Fn(B256) -> U256) -> Option<Bytes> {
    let head = sload(slot).to_be_bytes::<32>();
    if head[31] & 1 == 0 {
        let len = usize::from(head[31] >> 1);
        if len > 31 {
            return None;
        }
        return Some(Bytes::copy_from_slice(&head[..len]));
    }
    let len_u256 = sload(slot) >> 1;
    let len = usize::try_from(len_u256).ok()?;
    if len > MAX_STORED_KEY_BYTES {
        return None;
    }
    let data_base = keccak256(slot.as_slice());
    let words = len.div_ceil(32);
    let mut out = Vec::with_capacity(words.saturating_mul(32));
    for i in 0..words {
        let idx = u64::try_from(i).ok()?;
        let w = sload(struct_field_slot(data_base, idx)).to_be_bytes::<32>();
        out.extend_from_slice(&w);
    }
    out.truncate(len);
    Some(Bytes::from(out))
}

fn read_key_entry(
    hdr_slot: B256,
    hash_slot: B256,
    pk_slot: B256,
    sload: &impl Fn(B256) -> U256,
) -> (Option<CandidateKey>, bool) {
    let hdr = sload(hdr_slot);
    let retired = ((hdr >> 80) & U256::from(1u64)) != U256::ZERO;
    let scheme_id = u16_low(hdr);
    let key_hash = B256::from(sload(hash_slot));
    if scheme_id == 0 || key_hash.is_zero() {
        return (None, retired);
    }
    let Some(public_key) = read_solidity_bytes(pk_slot, sload) else {
        return (None, retired);
    };
    if public_key.is_empty() {
        return (None, retired);
    }
    let entry = CandidateKey {
        scheme_id,
        activation_epoch: u64_at(hdr, 16),
        key_hash,
        public_key,
    };
    (Some(entry), retired)
}

/// Read slot 14 `candidateRegisteredOwner[candidate]`; `None` if zero (unset).
pub fn read_candidate_registered_owner(
    candidate: Address,
    sload: impl Fn(B256) -> U256,
) -> Option<Address> {
    let w = B256::from(sload(mapping_address_slot(
        candidate,
        SLOT_CANDIDATE_REGISTERED_OWNER,
    )));
    let a = Address::from_word(w);
    (!a.is_zero()).then_some(a)
}

/// Read slot 15 optional backup PQ key for `candidate`; `None` if unset.
pub fn read_candidate_backup_key(
    candidate: Address,
    sload: impl Fn(B256) -> U256,
) -> Option<CandidateKey> {
    let base = mapping_address_slot(candidate, SLOT_CANDIDATE_BACKUP_KEY);
    let (backup, _) = read_key_entry(
        base,
        struct_field_slot(base, 1),
        struct_field_slot(base, 2),
        &sload,
    );
    backup
}

/// Read slot 3 `CandidateRecord` (plus slot 14 registered owner and slot 15 backup key)
/// for `candidate`.
pub fn read_candidate_record(candidate: Address, sload: impl Fn(B256) -> U256) -> CandidateRecord {
    let base = mapping_address_slot(candidate, SLOT_CANDIDATE_RECORD);
    let (active, retired) = read_key_entry(
        base,
        struct_field_slot(base, 1),
        struct_field_slot(base, 4),
        &sload,
    );
    let (pending, _) = read_key_entry(
        struct_field_slot(base, 2),
        struct_field_slot(base, 3),
        struct_field_slot(base, 5),
        &sload,
    );
    let backup = read_candidate_backup_key(candidate, &sload);
    let registered_owner = read_candidate_registered_owner(candidate, &sload);
    CandidateRecord {
        active,
        pending,
        retired,
        backup,
        registered_owner,
    }
}

/// Read slot 4 monotonic candidate replay nonce for `subject`.
pub fn read_nonce(subject: Address, sload: impl Fn(B256) -> U256) -> u64 {
    u64_at(sload(mapping_address_slot(subject, SLOT_NONCE)), 0)
}

/// Read slot 12 monotonic owner replay nonce for `subject`.
pub fn read_owner_nonce(subject: Address, sload: impl Fn(B256) -> U256) -> u64 {
    u64_at(sload(mapping_address_slot(subject, SLOT_OWNER_NONCE)), 0)
}

/// Read slot 13 monotonic voter replay nonce for `subject`.
pub fn read_voter_nonce(subject: Address, sload: impl Fn(B256) -> U256) -> u64 {
    u64_at(sload(mapping_address_slot(subject, SLOT_VOTER_NONCE)), 0)
}

/// Read slot 5 Stage-3 `PQOwnerVault` address for `candidate`; `None` if zero.
pub fn read_vault(candidate: Address, sload: impl Fn(B256) -> U256) -> Option<Address> {
    let w = B256::from(sload(mapping_address_slot(candidate, SLOT_VAULT)));
    let a = Address::from_word(w);
    (!a.is_zero()).then_some(a)
}

/// Read slot 6 `retiredKeys[key_hash]`.
pub fn is_key_retired(key_hash: B256, sload: impl Fn(B256) -> U256) -> bool {
    !sload(mapping_bytes32_slot(key_hash, SLOT_RETIRED_KEY)).is_zero()
}

/// Read slot 7 `pqKeysRoot[epoch]`; `None` if zero.
pub fn read_pq_keys_root(epoch: u64, sload: impl Fn(B256) -> U256) -> Option<B256> {
    let v = B256::from(sload(mapping_u64_slot(epoch, SLOT_PQ_KEYS_ROOT)));
    (!v.is_zero()).then_some(v)
}

/// Read slot 8 `latestCommittedEpoch`.
pub fn read_latest_committed_epoch(sload: impl Fn(B256) -> U256) -> u64 {
    u64_at(
        sload(B256::from(U256::from(SLOT_LATEST_COMMITTED_EPOCH))),
        0,
    )
}

/// Read slot 9 Exit Path 2 consumed request nonce for `legacy_owner`.
pub fn read_exit_bridge_nonce(legacy_owner: Address, sload: impl Fn(B256) -> U256) -> u64 {
    u64_at(
        sload(mapping_address_slot(legacy_owner, SLOT_EXIT_BRIDGE_NONCE)),
        0,
    )
}

/// Whether the chain schedules the v0.5 migration (`pqV05Stage1Block` is a block number). On such
/// a chain `PQRegistry` at [`PQ_REGISTRY_A1_ADDRESS`] is the single source of truth for PQ keys:
/// the BFT key reader, the network generator, `xone pq` and `eth_getPqRoleKey` use it, and the
/// legacy role-key registry at `0x…5051` is not read. A chain that does not schedule the row keeps
/// the legacy registry. There is no fallback from `0x…009b` to `0x…5051`.
pub fn v05_registry_scheduled(spec: &xone_chainspec::ChainSpec) -> bool {
    matches!(spec.pq_v05_stage1_block, xone_chainspec::ForkBlock::At(_))
}

/// The candidate PQ key of `candidate` in registry `epoch`, as the role-key state the BFT key
/// reader, `xone pq status` and `eth_getPqRoleKey` report. `PQRegistry` keeps one key per
/// candidate, so the seal, vote and timeout roles all answer with it; `SignTx` has no v0.5 key and
/// is always `Unregistered`. A retired candidate is `Revoked`. A candidate with no record, or
/// whose key activates only after `epoch`, is `Unregistered`. A key whose scheme is not
/// `expected_scheme` (the chain's hybrid PQ id) or whose length is not that scheme's stays
/// `Active` with an empty key, so none of its signatures counts and it never falls back to
/// classical signing.
///
/// Side-channel note: reads public on-chain storage only; no secret material is handled.
pub fn candidate_role_state(
    candidate: Address,
    role: xone_primitives::pq_registry::Role,
    epoch: u64,
    expected_scheme: Option<u16>,
    sload: impl Fn(B256) -> U256,
) -> xone_primitives::pq_registry::KeyState {
    use xone_primitives::pq_registry::{KeyState, Role, RoleKey};
    if role == Role::SignTx {
        return KeyState::Unregistered;
    }
    let rec = read_candidate_record(candidate, &sload);
    if rec.retired {
        return KeyState::Revoked;
    }
    let Some(k) = rec.effective_at(epoch) else {
        return KeyState::Unregistered;
    };
    let size_ok =
        xone_primitives::pq_sizes(k.scheme_id).is_some_and(|s| s.public_key == k.public_key.len());
    let scheme_ok = expected_scheme.is_none_or(|e| e == k.scheme_id);
    KeyState::Active(RoleKey {
        alg_id: k.scheme_id,
        public_key: if size_ok && scheme_ok {
            k.public_key.clone()
        } else {
            Bytes::new()
        },
        valid_from_epoch: k.activation_epoch,
        valid_to_epoch: 0,
    })
}

/// Multi-key role state of a candidate in `PQRegistry` (WP v0.6 sections 5.6, 6.1, 7.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidateRoleKeys {
    Unregistered,
    Revoked,
    /// Up to two simultaneously active role keys (primary + optional backup).
    Active(Vec<xone_primitives::pq_registry::RoleKey>),
}

/// Up to two simultaneously active PQ keys of `candidate` in `epoch`, enforcing the `0x88`
/// consensus owner check (WP v0.6 section 7.5). A candidate whose `candidateRegisteredOwner`
/// (slot 14) does not match `current_0x88_owner` is treated as `Unregistered`.
pub fn candidate_role_keys_for_owner(
    candidate: Address,
    role: xone_primitives::pq_registry::Role,
    epoch: u64,
    expected_scheme: Option<u16>,
    current_0x88_owner: Option<Address>,
    sload: impl Fn(B256) -> U256,
) -> CandidateRoleKeys {
    use xone_primitives::pq_registry::{Role, RoleKey};
    if role == Role::SignTx {
        return CandidateRoleKeys::Unregistered;
    }
    let rec = read_candidate_record(candidate, &sload);
    if !rec.owner_matches(current_0x88_owner) {
        return CandidateRoleKeys::Unregistered;
    }
    if rec.retired {
        return CandidateRoleKeys::Revoked;
    }
    let eff = rec.effective_keys(epoch);
    if eff.is_empty() {
        return CandidateRoleKeys::Unregistered;
    }
    let keys = eff
        .into_iter()
        .map(|k| {
            let size_ok = xone_primitives::pq_sizes(k.scheme_id)
                .is_some_and(|s| s.public_key == k.public_key.len());
            let scheme_ok = expected_scheme.is_none_or(|e| e == k.scheme_id);
            RoleKey {
                alg_id: k.scheme_id,
                public_key: if size_ok && scheme_ok {
                    k.public_key.clone()
                } else {
                    Bytes::new()
                },
                valid_from_epoch: k.activation_epoch,
                valid_to_epoch: 0,
            }
        })
        .collect();
    CandidateRoleKeys::Active(keys)
}

/// Storage writes that clear a Solidity `bytes` slot (short or long, capped at 24 KiB).
fn clear_solidity_bytes_writes(slot: B256, sload: &impl Fn(B256) -> U256) -> Vec<(B256, U256)> {
    let head = sload(slot);
    if head.is_zero() {
        return Vec::new();
    }
    let mut out = vec![(slot, U256::ZERO)];
    let head_bytes = head.to_be_bytes::<32>();
    if head_bytes[31] & 1 == 1 {
        if let Ok(len) = usize::try_from(head >> 1) {
            let words = len.min(MAX_STORED_KEY_BYTES).div_ceil(32);
            let data_base = keccak256(slot.as_slice());
            for i in 0..words {
                if let Ok(idx) = u64::try_from(i) {
                    out.push((struct_field_slot(data_base, idx), U256::ZERO));
                }
            }
        }
    }
    out
}

/// Deterministic storage writes to clear a resigned candidate's `PQRegistry` state and retire
/// its active, pending, and backup key hashes in slot 6 (`retiredKeys`), used by the `0x88.resign`
/// post-transaction execution hook (WP v0.6 section 7.5).
///
/// Clears slot 3 (`candidates[candidate]`), slot 14 (`candidateRegisteredOwner[candidate]`), and
/// slot 15 (`candidateBackupKeys[candidate]`) without setting `CandidateRetired`, so a future
/// owner re-proposing the candidate on `0x88` can register a fresh key.
pub fn candidate_resign_clear_writes(
    candidate: Address,
    sload: impl Fn(B256) -> U256,
) -> Vec<(B256, U256)> {
    let base = mapping_address_slot(candidate, SLOT_CANDIDATE_RECORD);
    let bak_base = mapping_address_slot(candidate, SLOT_CANDIDATE_BACKUP_KEY);
    let owner_slot = mapping_address_slot(candidate, SLOT_CANDIDATE_REGISTERED_OWNER);

    let active_hdr = sload(base);
    let active_kh = B256::from(sload(struct_field_slot(base, 1)));
    let pending_hdr = sload(struct_field_slot(base, 2));
    let pending_kh = B256::from(sload(struct_field_slot(base, 3)));
    let active_pk_head = sload(struct_field_slot(base, 4));
    let pending_pk_head = sload(struct_field_slot(base, 5));
    let bak_hdr = sload(bak_base);
    let bak_kh = B256::from(sload(struct_field_slot(bak_base, 1)));
    let bak_pk_head = sload(struct_field_slot(bak_base, 2));
    let reg_owner = sload(owner_slot);

    let mut out = Vec::new();
    for kh in [active_kh, pending_kh, bak_kh] {
        if !kh.is_zero() {
            out.push((mapping_bytes32_slot(kh, SLOT_RETIRED_KEY), U256::from(1u64)));
        }
    }
    if !active_hdr.is_zero() {
        out.push((base, U256::ZERO));
    }
    if !active_kh.is_zero() {
        out.push((struct_field_slot(base, 1), U256::ZERO));
    }
    if !pending_hdr.is_zero() {
        out.push((struct_field_slot(base, 2), U256::ZERO));
    }
    if !pending_kh.is_zero() {
        out.push((struct_field_slot(base, 3), U256::ZERO));
    }
    if !active_pk_head.is_zero() {
        out.extend(clear_solidity_bytes_writes(
            struct_field_slot(base, 4),
            &sload,
        ));
    }
    if !pending_pk_head.is_zero() {
        out.extend(clear_solidity_bytes_writes(
            struct_field_slot(base, 5),
            &sload,
        ));
    }
    if !reg_owner.is_zero() {
        out.push((owner_slot, U256::ZERO));
    }
    if !bak_hdr.is_zero() {
        out.push((bak_base, U256::ZERO));
    }
    if !bak_kh.is_zero() {
        out.push((struct_field_slot(bak_base, 1), U256::ZERO));
    }
    if !bak_pk_head.is_zero() {
        out.extend(clear_solidity_bytes_writes(
            struct_field_slot(bak_base, 2),
            &sload,
        ));
    }
    out
}

/// The storage writes of a genesis-prefilled active candidate key of `candidate` in slot 3:
/// header `scheme_id | activation_epoch << 16`, the key hash, and the public key as Solidity
/// `bytes`. Used by the network generator for a v0.5 network.
pub fn candidate_genesis_writes(
    candidate: Address,
    scheme_id: u16,
    activation_epoch: u64,
    public_key: &[u8],
) -> Vec<(B256, U256)> {
    let base = mapping_address_slot(candidate, SLOT_CANDIDATE_RECORD);
    let header = U256::from(scheme_id) | (U256::from(activation_epoch) << 16);
    let mut out = vec![
        (base, header),
        (
            struct_field_slot(base, 1),
            U256::from_be_bytes(key_hash(scheme_id, public_key).0),
        ),
    ];
    out.extend(solidity_bytes_writes(
        struct_field_slot(base, 4),
        public_key,
    ));
    out
}

/// The storage writes of a genesis-prefilled slot 15 backup key of `candidate`, as
/// `registerBackupCandidatePQ` stores it: header `scheme_id | activation_epoch << 16`, the key
/// hash, and the public key. Used by the network generator for a v0.5 Bunker Mode rehearsal.
pub fn candidate_backup_genesis_writes(
    candidate: Address,
    scheme_id: u16,
    activation_epoch: u64,
    public_key: &[u8],
) -> Vec<(B256, U256)> {
    let base = mapping_address_slot(candidate, SLOT_CANDIDATE_BACKUP_KEY);
    let mut out = vec![
        (
            base,
            U256::from(scheme_id) | (U256::from(activation_epoch) << 16),
        ),
        (
            struct_field_slot(base, 1),
            U256::from_be_bytes(key_hash(scheme_id, public_key).0),
        ),
    ];
    out.extend(solidity_bytes_writes(
        struct_field_slot(base, 2),
        public_key,
    ));
    out
}

/// The storage writes of `data` stored as a Solidity `bytes` value at `slot`.
pub fn solidity_bytes_writes(slot: B256, data: &[u8]) -> Vec<(B256, U256)> {
    if data.len() <= 31 {
        let mut word = [0u8; 32];
        word[..data.len()].copy_from_slice(data);
        word[31] = u8::try_from(data.len() * 2).unwrap_or(0);
        return vec![(slot, U256::from_be_bytes(word))];
    }
    let mut out = vec![(slot, U256::from(data.len() * 2 + 1))];
    let data_base = keccak256(slot.as_slice());
    for (i, chunk) in data.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        out.push((
            struct_field_slot(data_base, u64::try_from(i).unwrap_or(0)),
            U256::from_be_bytes(word),
        ));
    }
    out
}

/// Pinned Solidity compiler version used to produce `PQRegistry.bin-runtime`.
pub const PQ_REGISTRY_A1_SOLC_VERSION: &str = "0.8.28+commit.7893614a";

/// Pinned historical v1 runtime bytecode hex (18,938 bytes), the code of `pqRegistryUpgradeBlock`.
/// The earlier chain 5051 had that row at the legacy height 46,500. The current QNet has both
/// registry rows at 5400, where the v2 row wins, so it does not install v1.
pub const PQ_REGISTRY_A1_V1_RUNTIME_HEX: &str =
    include_str!("../../contracts/PQRegistry.v1.bin-runtime");

/// Expected byte length of the historical v1 `PQRegistry.sol` runtime bytecode.
pub const PQ_REGISTRY_A1_V1_RUNTIME_BYTES_LEN: usize = 18938;

/// Decode the historical v1 `PQRegistry.sol` runtime bytecode into raw EVM bytes.
pub fn pq_registry_a1_v1_runtime_bytes() -> Option<Vec<u8>> {
    alloy_primitives::hex::decode(PQ_REGISTRY_A1_V1_RUNTIME_HEX.trim()).ok()
}

/// Pinned current (WP v0.6) runtime bytecode hex of `PQRegistry.sol` compiled with
/// `solc 0.8.28 --optimize --optimize-runs 200 --evm-version paris --bin-runtime --metadata-hash none`
/// (22,267 bytes). This is not the historical 19,102-byte v2 runtime.
pub const PQ_REGISTRY_A1_RUNTIME_HEX: &str = include_str!("../../contracts/PQRegistry.bin-runtime");

/// Expected byte length of the pinned current (WP v0.6) `PQRegistry.sol` runtime bytecode.
pub const PQ_REGISTRY_A1_RUNTIME_BYTES_LEN: usize = 22267;

/// Decode the pinned current (WP v0.6) `PQRegistry.sol` runtime bytecode into raw EVM bytes.
pub fn pq_registry_a1_runtime_bytes() -> Option<Vec<u8>> {
    alloy_primitives::hex::decode(PQ_REGISTRY_A1_RUNTIME_HEX.trim()).ok()
}

/// Canonical key hash `keccak256(abi.encode(uint16(scheme_id), bytes(pk)))`.
pub fn key_hash(scheme_id: u16, pk: &[u8]) -> B256 {
    let padded_len = pk.len().div_ceil(32).saturating_mul(32);
    let mut buf = Vec::with_capacity(96 + padded_len);
    buf.extend_from_slice(&U256::from(scheme_id).to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(64u64).to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(pk.len()).to_be_bytes::<32>());
    buf.extend_from_slice(pk);
    buf.resize(96 + padded_len, 0u8);
    keccak256(&buf)
}

/// Domain-separated framed preimage digest matching `PQRegistry._digest`:
/// `keccak256(u8(len(tag)) || tag || u64(chain_id) || registry || abi.encode(subject, nonce, payload))`.
pub fn framed_digest(
    tag: &str,
    chain_id: u64,
    registry: Address,
    subject: Address,
    nonce: u64,
    payload: &[u8],
) -> Option<B256> {
    let tag_bytes = tag.as_bytes();
    let tag_len = u8::try_from(tag_bytes.len()).ok()?;
    let padded_len = payload.len().div_ceil(32).saturating_mul(32);
    let mut preimage = Vec::with_capacity(1 + tag_bytes.len() + 8 + 20 + 128 + padded_len);
    preimage.push(tag_len);
    preimage.extend_from_slice(tag_bytes);
    preimage.extend_from_slice(&chain_id.to_be_bytes());
    preimage.extend_from_slice(registry.as_slice());
    // abi.encode(address subject, uint64 nonce, bytes payload)
    preimage.extend_from_slice(subject.into_word().as_slice());
    preimage.extend_from_slice(&U256::from(nonce).to_be_bytes::<32>());
    preimage.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
    preimage.extend_from_slice(&U256::from(payload.len()).to_be_bytes::<32>());
    preimage.extend_from_slice(payload);
    preimage.resize(preimage.len() + (padded_len - payload.len()), 0u8);
    Some(keccak256(&preimage))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn put_solidity_bytes(store: &mut HashMap<B256, U256>, slot: B256, data: &[u8]) {
        if data.len() <= 31 {
            let mut word = [0u8; 32];
            word[..data.len()].copy_from_slice(data);
            word[31] = u8::try_from(data.len() * 2).unwrap();
            store.insert(slot, U256::from_be_bytes(word));
        } else {
            store.insert(slot, U256::from(data.len() * 2 + 1));
            let base = keccak256(slot.as_slice());
            for (i, chunk) in data.chunks(32).enumerate() {
                let mut word = [0u8; 32];
                word[..chunk.len()].copy_from_slice(chunk);
                store.insert(
                    struct_field_slot(base, u64::try_from(i).unwrap()),
                    U256::from_be_bytes(word),
                );
            }
        }
    }

    #[test]
    fn signing_keys_for_owner_is_the_union_of_effective_keys_over_epochs() {
        let key = |b: u8, epoch: u64| CandidateKey {
            scheme_id: 0x0016,
            activation_epoch: epoch,
            key_hash: key_hash(0x0016, &[b; 40]),
            public_key: Bytes::from(vec![b; 40]),
        };
        let owner = Address::repeat_byte(0x07);
        let mut rec = CandidateRecord {
            active: Some(key(1, 1)),
            pending: Some(key(2, 10)),
            retired: false,
            backup: Some(key(3, 4)),
            registered_owner: Some(owner),
        };
        let union = |rec: &CandidateRecord| {
            let mut v: Vec<B256> = (0..20)
                .flat_map(|e| rec.effective_keys_for_owner(e, Some(owner)))
                .map(|k| k.key_hash)
                .collect();
            v.sort();
            v.dedup();
            v
        };
        let got = |rec: &CandidateRecord, o| {
            let mut v: Vec<B256> = rec
                .signing_keys_for_owner(o)
                .iter()
                .map(|k| k.key_hash)
                .collect();
            v.sort();
            v
        };
        assert_eq!(got(&rec, Some(owner)).len(), 3);
        assert_eq!(got(&rec, Some(owner)), union(&rec));
        // a pending key active no later than the active key hides the active key in consensus
        rec.pending = Some(key(2, 1));
        assert_eq!(got(&rec, Some(owner)).len(), 2);
        assert_eq!(got(&rec, Some(owner)), union(&rec));
        // revoked backup, owner mismatch, retired
        rec.backup = None;
        assert_eq!(got(&rec, Some(owner)), union(&rec));
        assert!(got(&rec, Some(Address::repeat_byte(0x08))).is_empty());
        rec.retired = true;
        assert!(got(&rec, Some(owner)).is_empty());
    }

    #[test]
    fn address_and_fixed_slots_0_to_9_are_pinned() {
        assert_eq!(PQ_REGISTRY_A1_ADDRESS.as_slice()[19], 0x9b);
        assert!(PQ_REGISTRY_A1_ADDRESS.as_slice()[..19]
            .iter()
            .all(|&b| b == 0));
        assert_eq!(
            [
                SLOT_CONFIG,
                SLOT_OWNER_PQ_HASH,
                SLOT_VOTER_PQ_HASH,
                SLOT_CANDIDATE_RECORD,
                SLOT_NONCE,
                SLOT_VAULT,
                SLOT_RETIRED_KEY,
                SLOT_PQ_KEYS_ROOT,
                SLOT_LATEST_COMMITTED_EPOCH,
                SLOT_EXIT_BRIDGE_NONCE,
            ],
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
        );
    }

    #[test]
    fn config_slot_defaults_and_packed_values() {
        let empty = |_: B256| U256::ZERO;
        assert_eq!(
            read_config(empty),
            RegistryConfig {
                epoch_len: 900,
                gap_len: 450,
                freeze_block: 0,
                deadline1_block: 0,
            }
        );
        let packed = U256::from(1800u64)
            | (U256::from(900u64) << 64)
            | (U256::from(50_000u64) << 128)
            | (U256::from(25_000u64) << 192);
        let mut store = HashMap::new();
        store.insert(B256::from(U256::from(SLOT_CONFIG)), packed);
        let cfg = read_config(|s| store.get(&s).copied().unwrap_or(U256::ZERO));
        assert_eq!(
            cfg,
            RegistryConfig {
                epoch_len: 1800,
                gap_len: 900,
                freeze_block: 50_000,
                deadline1_block: 25_000,
            }
        );
    }

    #[test]
    fn all_ten_slots_and_candidate_rotation_cutover_decode() {
        let owner = Address::repeat_byte(0x11);
        let voter = Address::repeat_byte(0x22);
        let cand = Address::repeat_byte(0x33);
        let vault = Address::repeat_byte(0x44);
        let owner_hash = B256::repeat_byte(0xaa);
        let voter_hash = B256::repeat_byte(0xbb);
        let root_e7 = B256::repeat_byte(0xcc);
        let retired_h = B256::repeat_byte(0xdd);
        let active_pk = vec![0x55u8; 64]; // long Solidity bytes
        let pending_pk = vec![0x66u8; 20]; // short Solidity bytes

        let mut store = HashMap::new();
        store.insert(
            mapping_address_slot(owner, SLOT_OWNER_PQ_HASH),
            U256::from_be_bytes(owner_hash.0),
        );
        store.insert(
            mapping_address_slot(voter, SLOT_VOTER_PQ_HASH),
            U256::from_be_bytes(voter_hash.0),
        );
        let base = mapping_address_slot(cand, SLOT_CANDIDATE_RECORD);
        store.insert(base, U256::from(0x0006u64) | (U256::from(5u64) << 16));
        store.insert(
            struct_field_slot(base, 1),
            U256::from_be_bytes(keccak256(&active_pk).0),
        );
        put_solidity_bytes(&mut store, struct_field_slot(base, 4), &active_pk);
        store.insert(
            struct_field_slot(base, 2),
            U256::from(0x0006u64) | (U256::from(8u64) << 16),
        );
        store.insert(
            struct_field_slot(base, 3),
            U256::from_be_bytes(keccak256(&pending_pk).0),
        );
        put_solidity_bytes(&mut store, struct_field_slot(base, 5), &pending_pk);
        store.insert(mapping_address_slot(cand, SLOT_NONCE), U256::from(7u64));
        store.insert(
            mapping_address_slot(cand, SLOT_VAULT),
            U256::from_be_bytes(vault.into_word().0),
        );
        store.insert(
            mapping_bytes32_slot(retired_h, SLOT_RETIRED_KEY),
            U256::from(1u64),
        );
        store.insert(
            mapping_u64_slot(7, SLOT_PQ_KEYS_ROOT),
            U256::from_be_bytes(root_e7.0),
        );
        store.insert(
            B256::from(U256::from(SLOT_LATEST_COMMITTED_EPOCH)),
            U256::from(7u64),
        );
        store.insert(
            mapping_address_slot(owner, SLOT_EXIT_BRIDGE_NONCE),
            U256::from(2u64),
        );

        let sload = |s: B256| store.get(&s).copied().unwrap_or(U256::ZERO);
        assert_eq!(read_owner_pq_hash(owner, sload), Some(owner_hash));
        assert_eq!(read_voter_pq_hash(voter, sload), Some(voter_hash));
        assert_eq!(read_nonce(cand, sload), 7);
        assert_eq!(read_vault(cand, sload), Some(vault));
        assert!(is_key_retired(retired_h, sload));
        assert!(!is_key_retired(owner_hash, sload));
        assert_eq!(read_pq_keys_root(7, sload), Some(root_e7));
        assert_eq!(read_pq_keys_root(8, sload), None);
        assert_eq!(read_latest_committed_epoch(sload), 7);
        assert_eq!(read_exit_bridge_nonce(owner, sload), 2);

        let rec = read_candidate_record(cand, sload);
        assert!(!rec.retired);
        assert!(rec.effective_at(4).is_none());
        assert_eq!(
            rec.effective_at(5).unwrap().public_key.as_ref(),
            active_pk.as_slice()
        );
        assert_eq!(
            rec.effective_at(7).unwrap().public_key.as_ref(),
            active_pk.as_slice()
        );
        assert_eq!(
            rec.effective_at(8).unwrap().public_key.as_ref(),
            pending_pk.as_slice()
        );

        // Setting retired bit (bit 80) disables the candidate for every epoch
        store.insert(
            base,
            U256::from(0x0006u64) | (U256::from(5u64) << 16) | (U256::from(1u64) << 80),
        );
        let rec_ret = read_candidate_record(cand, |s| store.get(&s).copied().unwrap_or(U256::ZERO));
        assert!(rec_ret.retired);
        assert!(rec_ret.effective_at(8).is_none());
    }

    #[test]
    fn pinned_runtime_bytecode_decodes_with_solc_0828_footer() {
        let Some(bytes) = pq_registry_a1_runtime_bytes() else {
            panic!("pinned runtime hex must decode");
        };
        assert_eq!(bytes.len(), PQ_REGISTRY_A1_RUNTIME_BYTES_LEN);
        // solc 0.8.28 --metadata-hash none CBOR footer: a164736f6c634300081c000a
        let footer: [u8; 12] = [
            0xa1, 0x64, 0x73, 0x6f, 0x6c, 0x63, 0x43, 0x00, 0x08, 0x1c, 0x00, 0x0a,
        ];
        assert!(bytes.ends_with(&footer));
        let kh = key_hash(0x0002, b"pk-sample");
        assert_ne!(kh, B256::ZERO);
        let d = framed_digest(
            "XDC-PQ-V05-REG-OWNER",
            551,
            PQ_REGISTRY_A1_ADDRESS,
            Address::repeat_byte(0x11),
            0,
            &[1, 2, 3],
        );
        assert!(d.is_some());
    }

    fn store_of(writes: Vec<(B256, U256)>) -> HashMap<B256, U256> {
        writes.into_iter().collect()
    }

    /// Genesis-prefilled candidate keys read back through `read_candidate_record`, for a long
    /// (ML-DSA-65, 1,952 B) and a short key, and `candidate_role_state` maps them per role.
    #[test]
    fn candidate_genesis_writes_round_trip_and_role_state() {
        use xone_primitives::pq_registry::{KeyState, Role};
        let c = Address::repeat_byte(0x42);
        let pk: Vec<u8> = (0..1_952u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let st = store_of(candidate_genesis_writes(c, 0x0002, 3, &pk));
        let load = |s: B256| st.get(&s).copied().unwrap_or(U256::ZERO);
        let rec = read_candidate_record(c, load);
        let a = rec.active.clone().unwrap();
        assert_eq!((a.scheme_id, a.activation_epoch), (0x0002, 3));
        assert_eq!(a.public_key.as_ref(), &pk[..]);
        assert_eq!(a.key_hash, key_hash(0x0002, &pk));
        // before activation: unregistered
        assert_eq!(
            candidate_role_state(c, Role::Vote, 2, Some(0x0002), load),
            KeyState::Unregistered
        );
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            match candidate_role_state(c, role, 3, Some(0x0002), load) {
                KeyState::Active(k) => {
                    assert_eq!(k.public_key.as_ref(), &pk[..]);
                    assert_eq!((k.alg_id, k.valid_from_epoch), (0x0002, 3));
                }
                other => panic!("{role:?}: {other:?}"),
            }
        }
        assert_eq!(
            candidate_role_state(c, Role::SignTx, 3, Some(0x0002), load),
            KeyState::Unregistered
        );
        // unknown candidate
        let other = Address::repeat_byte(0x43);
        assert_eq!(
            candidate_role_state(other, Role::Vote, 3, Some(0x0002), load),
            KeyState::Unregistered
        );
        // short key stored inline
        let short = vec![9u8; 20];
        let st = store_of(candidate_genesis_writes(c, 0x0004, 0, &short));
        let load = |s: B256| st.get(&s).copied().unwrap_or(U256::ZERO);
        assert_eq!(
            read_candidate_record(c, load)
                .active
                .unwrap()
                .public_key
                .as_ref(),
            &short[..]
        );
    }

    /// A retired candidate is `Revoked`.
    #[test]
    fn retired_candidate_is_revoked() {
        use xone_primitives::pq_registry::{KeyState, Role};
        let c = Address::repeat_byte(0x44);
        let mut st = store_of(candidate_genesis_writes(c, 0x0002, 0, &[1u8; 1_952]));
        let base = mapping_address_slot(c, SLOT_CANDIDATE_RECORD);
        let h = st[&base] | (U256::from(1u64) << 80);
        st.insert(base, h);
        let load = |s: B256| st.get(&s).copied().unwrap_or(U256::ZERO);
        assert_eq!(
            candidate_role_state(c, Role::Seal, 5, Some(0x0002), load),
            KeyState::Revoked
        );
    }

    /// Only a scheduled `pqV05Stage1Block` selects the v0.5 registry.
    #[test]
    fn v05_registry_is_selected_only_when_stage1_is_scheduled() {
        use xone_chainspec::{ForkBlock, Network};
        let mut s = Network::Devnet.spec();
        assert!(!v05_registry_scheduled(&s));
        s.pq_v05_stage1_block = ForkBlock::Unscheduled;
        assert!(!v05_registry_scheduled(&s));
        s.pq_v05_stage1_block = ForkBlock::At(120);
        assert!(v05_registry_scheduled(&s));
    }
}
