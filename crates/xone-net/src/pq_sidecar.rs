//! Consensus sidecar (eth code 0xe5) wire format, bounded store, and 10-epoch retention
//! (`spec/consensus/pq-sidecar-e5.md`; XDPoS PQ Consensus v0.5 sections 5.3, 5.4 and 5.7).
//!
//! Devnet-only library behind the `pq-devnet` feature. No protocol version decodes or sends
//! 0xe5 yet (the PQ eth version is still open), so every existing version keeps refusing 0xe5 as
//! unknown. Nothing here activates on any live network without a fork-block decision by the owner.
//!
//! Side-channel note: frames and the store hold public signatures and public block identifiers
//! only; no secret key material is handled.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header};

use crate::eth::codes::SIDECAR_RESERVED;

/// Eth message code of the consensus sidecar.
pub const SIDECAR_CODE: u64 = SIDECAR_RESERVED;
/// Only supported frame version.
pub const SIDECAR_VERSION: u8 = 1;
/// Maximum payload bytes per chunk (128 KiB).
pub const MAX_SIDECAR_CHUNK_BYTES: usize = 128 * 1024;
/// Maximum chunks per sidecar.
pub const MAX_SIDECAR_CHUNKS: u16 = 8;
/// Maximum encoded frame size: chunk payload plus RLP framing headroom.
pub const MAX_SIDECAR_FRAME_BYTES: usize = MAX_SIDECAR_CHUNK_BYTES + 128;
/// Maximum stored sidecars.
pub const MAX_SIDECAR_ENTRIES: usize = 16 * 1024;
/// Maximum total payload bytes held in the sidecar store (32 MiB).
pub const MAX_SIDECAR_STORE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum payload bytes attributed to any single peer (4 MiB).
pub const MAX_SIDECAR_PEER_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SIDECAR_DISK_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_SIDECAR_DISK_ENTRIES: usize = 64 * 1024;
/// Default retention window in epochs (about 5 hours at 900-block 2 s epochs).
pub const DEFAULT_SIDECAR_RETENTION_EPOCHS: u64 = 10;

/// One decoded 0xe5 sidecar chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarChunk {
    pub epoch: u64,
    pub block_hash: B256,
    pub scheme_id: u16,
    pub chunk_index: u16,
    pub chunk_count: u16,
    pub payload: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SidecarError {
    #[error("sidecar frame exceeds the size cap")]
    TooLarge,
    #[error("malformed sidecar RLP")]
    Malformed,
    #[error("trailing bytes after sidecar frame")]
    Trailing,
    #[error("unsupported sidecar version")]
    BadVersion,
    #[error("sidecar scheme id is zero")]
    BadScheme,
    #[error("invalid sidecar chunk index or count")]
    BadChunk,
    #[error("empty sidecar chunk payload")]
    EmptyPayload,
    #[error("duplicate sidecar chunk")]
    DuplicateChunk,
    #[error("sidecar chunk conflicts with the stored entry")]
    Conflict,
    #[error("sidecar store is full")]
    StoreFull,
    #[error("sidecar byte budget exceeded")]
    BudgetExceeded,
}

fn check_rules(
    version: u8,
    scheme_id: u16,
    chunk_index: u16,
    chunk_count: u16,
    payload_len: usize,
) -> Result<(), SidecarError> {
    if version != SIDECAR_VERSION {
        return Err(SidecarError::BadVersion);
    }
    if scheme_id == 0 {
        return Err(SidecarError::BadScheme);
    }
    if chunk_count == 0 || chunk_count > MAX_SIDECAR_CHUNKS || chunk_index >= chunk_count {
        return Err(SidecarError::BadChunk);
    }
    if payload_len == 0 {
        return Err(SidecarError::EmptyPayload);
    }
    if payload_len > MAX_SIDECAR_CHUNK_BYTES {
        return Err(SidecarError::TooLarge);
    }
    Ok(())
}

impl SidecarChunk {
    /// Encode as the canonical RLP list of the spec.
    pub fn encode(&self) -> Result<Vec<u8>, SidecarError> {
        check_rules(
            SIDECAR_VERSION,
            self.scheme_id,
            self.chunk_index,
            self.chunk_count,
            self.payload.len(),
        )?;
        let mut inner = Vec::new();
        SIDECAR_VERSION.encode(&mut inner);
        self.epoch.encode(&mut inner);
        self.block_hash.encode(&mut inner);
        self.scheme_id.encode(&mut inner);
        self.chunk_index.encode(&mut inner);
        self.chunk_count.encode(&mut inner);
        self.payload.as_ref().encode(&mut inner);
        let mut out = Vec::with_capacity(inner.len() + 4);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        if out.len() > MAX_SIDECAR_FRAME_BYTES {
            return Err(SidecarError::TooLarge);
        }
        Ok(out)
    }

    /// Strictly decode one 0xe5 message body; any deviation fails closed.
    pub fn decode(body: &[u8]) -> Result<Self, SidecarError> {
        if body.len() > MAX_SIDECAR_FRAME_BYTES {
            return Err(SidecarError::TooLarge);
        }
        let mut buf = body;
        let head = Header::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        if !head.list || head.payload_length != buf.len() {
            return Err(SidecarError::Malformed);
        }
        let version = u8::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let epoch = u64::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let block_hash = B256::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let scheme_id = u16::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let chunk_index = u16::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let chunk_count = u16::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        let payload = Bytes::decode(&mut buf).map_err(|_| SidecarError::Malformed)?;
        if !buf.is_empty() {
            return Err(SidecarError::Trailing);
        }
        check_rules(version, scheme_id, chunk_index, chunk_count, payload.len())?;
        let chunk = Self {
            epoch,
            block_hash,
            scheme_id,
            chunk_index,
            chunk_count,
            payload,
        };
        // Reject non-canonical encodings by re-encoding and comparing.
        if chunk.encode()? != body {
            return Err(SidecarError::Malformed);
        }
        Ok(chunk)
    }
}

/// Result of inserting a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Stored; the sidecar still misses chunks.
    Partial,
    /// Stored; every chunk of the sidecar is now present.
    Complete,
}

#[derive(Clone, Debug)]
struct StoredChunk {
    peer: Option<u64>,
    payload: Bytes,
}

/// One unverified view of a sidecar: chunks that agree on `scheme_id` and `chunk_count`.
#[derive(Clone, Debug)]
struct Variant {
    scheme_id: u16,
    chunk_count: u16,
    chunks: BTreeMap<u16, StoredChunk>,
    /// Peer that opened this variant (`None` for a local insert).
    opener: Option<u64>,
}

/// Competing views of one `(epoch, block_hash)`. No sidecar verifier exists yet, so the first
/// writer must not lock the key: later chunks that disagree are kept as another variant
/// until a verifier can pick the real one. Bounded per key, and one peer may open at most one
/// variant per key, so a single peer cannot fill the variants of a key.
#[derive(Clone, Debug, Default)]
struct Entry {
    variants: Vec<Variant>,
    matched: bool,
}

/// Most competing variants kept for one `(epoch, block_hash)`.
pub const MAX_SIDECAR_VARIANTS: usize = 4;

impl Variant {
    fn complete(&self) -> bool {
        self.chunks.len() == usize::from(self.chunk_count)
    }

    fn joined(&self) -> Bytes {
        let mut out = Vec::new();
        for c in self.chunks.values() {
            out.extend_from_slice(&c.payload);
        }
        Bytes::from(out)
    }

    /// True when this variant has the chunk's scheme and count and does not hold a different
    /// payload at the chunk's index.
    fn accepts(&self, chunk: &SidecarChunk) -> bool {
        self.scheme_id == chunk.scheme_id
            && self.chunk_count == chunk.chunk_count
            && self
                .chunks
                .get(&chunk.chunk_index)
                .is_none_or(|c| c.payload == chunk.payload)
    }
}

impl Entry {
    fn chunks(&self) -> impl Iterator<Item = &StoredChunk> {
        self.variants.iter().flat_map(|v| v.chunks.values())
    }

    /// Index of the complete variant when exactly one variant is complete; `None` while no
    /// variant is complete or two or more are (disputed).
    fn settled(&self) -> Option<usize> {
        let mut done = self
            .variants
            .iter()
            .enumerate()
            .filter(|(_, v)| v.complete());
        let (i, _) = done.next()?;
        if done.next().is_some() {
            return None;
        }
        Some(i)
    }
}

/// Write one retained archive sidecar: magic, variant count, then per variant `scheme_id`,
/// `chunk_count`, and chunks (`chunk_index`, peer, payload). Written to a temp file and renamed.
fn write_retained(path: &Path, entry: &Entry) -> std::io::Result<u64> {
    let mut out = Vec::new();
    out.extend_from_slice(ARCHIVE_SIDECAR_MAGIC);
    out.extend_from_slice(
        &u32::try_from(entry.variants.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for v in &entry.variants {
        out.extend_from_slice(&v.scheme_id.to_le_bytes());
        out.extend_from_slice(&v.chunk_count.to_le_bytes());
        match v.opener {
            Some(p) => {
                out.push(1);
                out.extend_from_slice(&p.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
        }
        out.extend_from_slice(
            &u32::try_from(v.chunks.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for (idx, c) in &v.chunks {
            out.extend_from_slice(&idx.to_le_bytes());
            match c.peer {
                Some(p) => {
                    out.push(1);
                    out.extend_from_slice(&p.to_le_bytes());
                }
                None => {
                    out.push(0);
                    out.extend_from_slice(&0u64.to_le_bytes());
                }
            }
            out.extend_from_slice(
                &u32::try_from(c.payload.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend_from_slice(&c.payload);
        }
    }
    let tmp = path.with_extension("tmp");
    if let Err(e) = std::fs::write(&tmp, &out).and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(u64::try_from(out.len()).unwrap_or(u64::MAX))
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = buf.split_at_checked(n)?;
    *buf = rest;
    Some(head)
}

fn take_u16(buf: &mut &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes(take(buf, 2)?.try_into().ok()?))
}

fn take_u32(buf: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(take(buf, 4)?.try_into().ok()?))
}

fn take_peer(buf: &mut &[u8]) -> Option<Option<u64>> {
    let present = take(buf, 1)?[0];
    let id = u64::from_le_bytes(take(buf, 8)?.try_into().ok()?);
    match present {
        0 => Some(None),
        1 => Some(Some(id)),
        _ => None,
    }
}

/// Read a retained archive sidecar written by [`write_retained`]; `None` if missing or malformed.
fn read_retained(path: &Path) -> Option<Entry> {
    let data = std::fs::read(path).ok()?;
    let mut buf = data.as_slice();
    if take(&mut buf, 8)? != ARCHIVE_SIDECAR_MAGIC {
        return None;
    }
    let variants = take_u32(&mut buf)?;
    if usize::try_from(variants).ok()? > MAX_SIDECAR_VARIANTS {
        return None;
    }
    let mut entry = Entry::default();
    for _ in 0..variants {
        let scheme_id = take_u16(&mut buf)?;
        let chunk_count = take_u16(&mut buf)?;
        let opener = take_peer(&mut buf)?;
        let n = take_u32(&mut buf)?;
        let mut chunks = BTreeMap::new();
        for _ in 0..n {
            let idx = take_u16(&mut buf)?;
            let peer = take_peer(&mut buf)?;
            let len = usize::try_from(take_u32(&mut buf)?).ok()?;
            if len > MAX_SIDECAR_FRAME_BYTES {
                return None;
            }
            let payload = Bytes::copy_from_slice(take(&mut buf, len)?);
            chunks.insert(idx, StoredChunk { peer, payload });
        }
        entry.variants.push(Variant {
            scheme_id,
            chunk_count,
            chunks,
            opener,
        });
    }
    buf.is_empty().then_some(entry)
}

/// Why sidecars were dropped, in the order of [`SidecarStore::evictions`]: a memory or disk cap
/// before retention ended, the retention window, or an explicitly proved epoch.
pub const SIDECAR_EVICTION_REASONS: [&str; 3] = ["cap", "retention", "proved"];

/// Sidecar store keyed by `(epoch, block_hash)`: a bounded in-memory window over a bounded disk copy.
#[derive(Clone, Debug)]
pub struct SidecarStore {
    entries: BTreeMap<(u64, B256), Entry>,
    retention_epochs: u64,
    archive: bool,
    max_entries: usize,
    max_total_bytes: usize,
    max_peer_bytes: usize,
    total_bytes: usize,
    peer_bytes: BTreeMap<u64, usize>,
    /// Archive backing: settled sidecars moved out of the bounded in-memory window so archive
    /// intake never wedges on the entry, store-byte, or per-peer caps. Served by lookups.
    retained: BTreeMap<(u64, B256), Retained>,
    /// Directory holding one file per persisted sidecar. Archive nodes retain all entries here
    /// lazily; non-archive nodes index their files in `disk`. `None` keeps sidecars in memory only.
    archive_dir: Option<PathBuf>,
    disk: BTreeMap<(u64, B256), DiskCopy>,
    disk_bytes: u64,
    max_disk_bytes: u64,
    max_disk_entries: usize,
    current_epoch: Option<u64>,
    warned_epoch: Option<u64>,
    /// Epoch `E` -> epoch in which a block carrying `EpochProof(E)` was committed on chain.
    proof_commit_epochs: BTreeMap<u64, u64>,
    /// Entries evicted so far, by [`SIDECAR_EVICTION_REASONS`].
    evictions: [u64; 3],
    /// Epochs a proved epoch is kept past its `K`-epoch countdown: the node's retain-blocks
    /// window (`--pq.sidecar.retain-blocks`), so a lagging peer can still fetch its sidecars.
    retain_epochs: u64,
}

/// One sidecar retained by an archive node outside the in-memory budgets.
#[derive(Clone, Debug)]
enum Retained {
    /// Held in memory (no archive directory, or the disk write failed).
    Memory(Entry),
    /// Spilled to `<archive_dir>/<epoch:020>-<block hash hex>.sidecar`; read back on lookup.
    Disk,
}

#[derive(Clone, Debug)]
struct DiskCopy {
    bytes: u64,
    retained: bool,
}

fn epochs_in<V>(map: &BTreeMap<(u64, B256), V>) -> impl Iterator<Item = u64> + '_ {
    let first = map.keys().next().map(|(e, _)| *e);
    std::iter::successors(first, |e| {
        let next = (e.checked_add(1)?, B256::ZERO);
        map.range(next..).next().map(|((e, _), _)| *e)
    })
}

const ARCHIVE_SIDECAR_MAGIC: &[u8; 8] = b"XONEARS1";
const ARCHIVE_SIDECAR_EXT: &str = "sidecar";

/// Read and reassemble one persisted settled sidecar payload from `dir` for `(epoch, block_hash)`.
/// Returns `None` if the file is missing, malformed, or unsettled.
pub fn read_persisted_sidecar(dir: &Path, epoch: u64, block_hash: B256) -> Option<Bytes> {
    let path = dir.join(format!(
        "{:020}-{:x}.{ARCHIVE_SIDECAR_EXT}",
        epoch, block_hash
    ));
    let entry = read_retained(&path)?;
    let settled = entry.settled()?;
    Some(entry.variants[settled].joined())
}

impl Default for SidecarStore {
    fn default() -> Self {
        Self::new(DEFAULT_SIDECAR_RETENTION_EPOCHS, MAX_SIDECAR_ENTRIES)
    }
}

impl SidecarStore {
    pub fn new(retention_epochs: u64, max_entries: usize) -> Self {
        Self::with_byte_budgets(
            retention_epochs,
            max_entries,
            MAX_SIDECAR_STORE_BYTES,
            MAX_SIDECAR_PEER_BYTES,
        )
    }

    pub fn with_byte_budgets(
        retention_epochs: u64,
        max_entries: usize,
        max_total_bytes: usize,
        max_peer_bytes: usize,
    ) -> Self {
        Self {
            entries: BTreeMap::new(),
            retention_epochs,
            archive: false,
            max_entries: max_entries.min(MAX_SIDECAR_ENTRIES),
            max_total_bytes: max_total_bytes.min(MAX_SIDECAR_STORE_BYTES),
            max_peer_bytes: max_peer_bytes.min(MAX_SIDECAR_PEER_BYTES),
            total_bytes: 0,
            peer_bytes: BTreeMap::new(),
            retained: BTreeMap::new(),
            archive_dir: None,
            disk: BTreeMap::new(),
            disk_bytes: 0,
            max_disk_bytes: MAX_SIDECAR_DISK_BYTES,
            max_disk_entries: MAX_SIDECAR_DISK_ENTRIES,
            current_epoch: None,
            warned_epoch: None,
            proof_commit_epochs: BTreeMap::new(),
            evictions: [0; 3],
            retain_epochs: 0,
        }
    }

    /// Keep a proved epoch `epochs` more epochs past its `K`-epoch countdown.
    pub fn set_retain_epochs(&mut self, epochs: u64) {
        self.retain_epochs = epochs;
    }

    pub fn with_disk_budget(mut self, max_bytes: u64, max_entries: usize) -> Self {
        self.set_disk_budget(max_bytes, max_entries);
        self
    }

    /// Set the disk budget in place (`--pq.sidecar.disk-bytes`, `--pq.sidecar.disk-entries`).
    pub fn set_disk_budget(&mut self, max_bytes: u64, max_entries: usize) {
        self.max_disk_bytes = max_bytes;
        self.max_disk_entries = max_entries;
    }

    /// Persist settled sidecars on disk under `dir` (created if missing) and reload entries from
    /// a previous run across restarts. Archive nodes index all files lazily with no eviction;
    /// non-archive nodes read the newest settled entries that fit the memory caps, index the
    /// others without reading them, and drop the oldest files over the disk budget.
    /// A directory that cannot be read leaves persistence disabled.
    pub fn with_archive_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.set_archive_dir(dir);
        self
    }

    /// See [`Self::with_archive_dir`].
    pub fn set_archive_dir(&mut self, dir: impl Into<PathBuf>) {
        let dir = dir.into();
        let read = match std::fs::create_dir_all(&dir).and_then(|()| std::fs::read_dir(&dir)) {
            Ok(read) => read,
            Err(e) => {
                tracing::warn!(
                    target: "pq_gossip",
                    dir = %dir.display(),
                    error = %e,
                    "sidecar directory is not usable; sidecars are kept in memory only"
                );
                return;
            }
        };
        let mut found: Vec<((u64, B256), PathBuf)> = Vec::new();
        for item in read.flatten() {
            let path = item.path();
            let (Some(stem), Some(ext)) = (
                path.file_stem().and_then(|s| s.to_str()),
                path.extension().and_then(|s| s.to_str()),
            ) else {
                continue;
            };
            let Some((epoch, hash)) = stem.split_once('-') else {
                continue;
            };
            let (Ok(epoch), Ok(hash)) = (epoch.parse::<u64>(), hash.parse::<B256>()) else {
                continue;
            };
            if ext == ARCHIVE_SIDECAR_EXT {
                found.push(((epoch, hash), path));
            } else if ext == "tmp" && !self.archive {
                let _ = std::fs::remove_file(&path);
            }
        }
        self.archive_dir = Some(dir);
        if self.archive {
            for (key, _) in found {
                if !self.entries.contains_key(&key) {
                    self.retained.entry(key).or_insert(Retained::Disk);
                }
            }
            return;
        }
        found.sort_by_key(|a| std::cmp::Reverse(a.0));
        let mut loading = true;
        for (key, path) in found {
            let Ok(bytes) = std::fs::metadata(&path).map(|m| m.len()) else {
                continue;
            };
            if loading && !self.entries.contains_key(&key) {
                let Some(mut entry) = read_retained(&path).filter(|e| e.settled().is_some()) else {
                    let _ = std::fs::remove_file(&path);
                    continue;
                };
                for v in &mut entry.variants {
                    v.opener = None;
                    for c in v.chunks.values_mut() {
                        c.peer = None;
                    }
                }
                let entry_bytes: usize = entry.chunks().map(|c| c.payload.len()).sum();
                loading = self.entries.len() < self.max_entries
                    && self.total_bytes.saturating_add(entry_bytes) <= self.max_total_bytes;
                if loading {
                    self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
                    self.entries.insert(key, entry);
                }
            }
            self.index_disk_file(key, bytes, false);
        }
        self.enforce_disk_budget();
    }

    fn archive_path(&self, key: (u64, B256)) -> Option<PathBuf> {
        let dir = self.archive_dir.as_ref()?;
        Some(dir.join(format!("{:020}-{:x}.{ARCHIVE_SIDECAR_EXT}", key.0, key.1)))
    }

    fn index_disk_file(&mut self, key: (u64, B256), bytes: u64, retained: bool) {
        let old = self.disk.insert(key, DiskCopy { bytes, retained });
        self.disk_bytes = self
            .disk_bytes
            .saturating_sub(old.map_or(0, |c| c.bytes))
            .saturating_add(bytes);
    }

    fn remove_disk_file(&mut self, key: (u64, B256)) {
        let Some(copy) = self.disk.remove(&key) else {
            return;
        };
        self.disk_bytes = self.disk_bytes.saturating_sub(copy.bytes);
        if let Some(path) = self.archive_path(key) {
            let _ = std::fs::remove_file(path);
        }
    }

    fn persist(&mut self, key: (u64, B256), retained: bool) -> std::io::Result<()> {
        if self.disk.get(&key).is_some_and(|c| c.retained) {
            return Ok(());
        }
        let (Some(path), Some(entry)) = (
            self.archive_path(key),
            self.entries.get(&key).filter(|e| e.settled().is_some()),
        ) else {
            return Ok(());
        };
        let bytes = write_retained(&path, entry)?;
        if !self.archive {
            self.index_disk_file(key, bytes, retained);
            self.enforce_disk_budget();
        }
        Ok(())
    }

    fn keeps_epoch(&self, epoch: u64, current_epoch: u64) -> bool {
        let floor = current_epoch.saturating_sub(self.retention_epochs);
        let countdown_done = self.proof_commit_epochs.get(&epoch).is_some_and(|&c| {
            let kept = self.retention_epochs.saturating_add(self.retain_epochs);
            current_epoch >= c.saturating_add(kept)
        });
        epoch <= current_epoch.saturating_add(1) && (epoch >= floor || !countdown_done)
    }

    fn enforce_disk_budget(&mut self) {
        if self.disk_bytes <= self.max_disk_bytes && self.disk.len() <= self.max_disk_entries {
            return;
        }
        for rank in 0..3u8 {
            let (mut bytes, mut files) = (self.disk_bytes, self.disk.len());
            for key in self.entries.keys() {
                if let Some(mirror) = self.disk.get(key).filter(|c| !c.retained) {
                    bytes = bytes.saturating_sub(mirror.bytes);
                    files = files.saturating_sub(1);
                }
            }
            if bytes <= self.max_disk_bytes && files <= self.max_disk_entries {
                return;
            }
            let victims: Vec<(u64, B256)> = self
                .disk
                .iter()
                .filter(|(key, copy)| copy.retained || !self.entries.contains_key(key))
                .filter(|((epoch, _), copy)| {
                    let expired = self
                        .current_epoch
                        .is_some_and(|now| !self.keeps_epoch(*epoch, now));
                    rank == if expired {
                        0
                    } else {
                        1 + u8::from(copy.retained)
                    }
                })
                .take_while(|(_, copy)| {
                    let over = bytes > self.max_disk_bytes || files > self.max_disk_entries;
                    bytes = bytes.saturating_sub(copy.bytes);
                    files = files.saturating_sub(1);
                    over
                })
                .map(|(key, _)| *key)
                .collect();
            let mut gone = 0usize;
            for key in &victims {
                self.remove_disk_file(*key);
                gone += usize::from(!self.entries.contains_key(key));
            }
            self.count_evictions(usize::from(rank == 0), gone);
            if let Some((epoch, hash)) = victims.last().filter(|_| rank == 2) {
                if self.warned_epoch != Some(*epoch) {
                    self.warned_epoch = Some(*epoch);
                    tracing::warn!(
                        target: "pq_gossip",
                        epoch,
                        block = %hash,
                        files = self.disk.len(),
                        bytes = self.disk_bytes,
                        "sidecar disk budget is full; dropped sidecars inside the retention window"
                    );
                }
            }
        }
    }

    pub fn disk_len(&self) -> usize {
        self.disk.len()
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes
    }

    pub fn is_retained(&self, epoch: u64, block_hash: B256) -> bool {
        self.disk
            .get(&(epoch, block_hash))
            .is_some_and(|c| c.retained)
    }

    pub fn unretained(&self) -> Vec<(u64, B256)> {
        if self.archive || self.archive_dir.is_none() {
            return Vec::new();
        }
        let in_memory = self
            .entries
            .iter()
            .filter(|(k, e)| {
                e.variants.iter().any(Variant::complete) && !self.is_retained(k.0, k.1)
            })
            .map(|(k, _)| *k);
        let on_disk = self
            .disk
            .iter()
            .filter(|(k, c)| !c.retained && !self.entries.contains_key(k))
            .map(|(k, _)| *k);
        in_memory.chain(on_disk).collect()
    }

    pub fn retain(
        &mut self,
        epoch: u64,
        block_hash: B256,
        matches: impl Fn(&[u8]) -> bool,
    ) -> std::io::Result<bool> {
        let key = (epoch, block_hash);
        if self.archive || self.archive_dir.is_none() {
            return Ok(false);
        }
        if let Some(entry) = self.entries.get(&key) {
            let known = entry.matched && entry.settled().is_some();
            if !known && self.settle(epoch, block_hash, matches) != Some(true) {
                return Ok(false);
            }
        }
        if let Some(copy) = self.disk.get_mut(&key) {
            copy.retained = true;
            self.enforce_disk_budget();
            return Ok(true);
        }
        if !self.entries.contains_key(&key) {
            return Ok(false);
        }
        self.persist(key, true)?;
        Ok(true)
    }

    pub fn discard(&mut self, epoch: u64, block_hash: B256) {
        let key = (epoch, block_hash);
        if let Some(entry) = self.entries.remove(&key) {
            self.release_budgets(&entry);
        }
        self.remove_disk_file(key);
    }

    fn drop_epochs(&mut self, epochs: impl IntoIterator<Item = u64>) -> usize {
        let mut removed = 0usize;
        for epoch in epochs {
            let all = (epoch, B256::ZERO)..=(epoch, B256::repeat_byte(0xff));
            let mut keys: BTreeSet<(u64, B256)> =
                self.entries.range(all.clone()).map(|(k, _)| *k).collect();
            keys.extend(self.disk.range(all).map(|(k, _)| *k));
            removed += keys.len();
            for (epoch, hash) in keys {
                self.discard(epoch, hash);
            }
        }
        removed
    }

    /// Number of sidecars retained by archive backing outside the in-memory budgets.
    pub fn retained_len(&self) -> usize {
        self.retained.len()
    }

    /// Entry for `key` from the in-memory window, or read back from disk or archive retention.
    fn lookup(&self, key: &(u64, B256)) -> Option<std::borrow::Cow<'_, Entry>> {
        let held = self.entries.get(key);
        let retained = self.is_retained(key.0, key.1);
        if let Some(e) = held.filter(|e| !retained || (e.matched && e.settled().is_some())) {
            return Some(std::borrow::Cow::Borrowed(e));
        }
        if self.disk.contains_key(key) {
            if let Some(e) = self.archive_path(*key).and_then(|p| read_retained(&p)) {
                return Some(std::borrow::Cow::Owned(e));
            }
        }
        if let Some(e) = held {
            return Some(std::borrow::Cow::Borrowed(e));
        }
        match self.retained.get(key)? {
            Retained::Memory(e) => Some(std::borrow::Cow::Borrowed(e)),
            Retained::Disk => {
                let path = self.archive_path(*key)?;
                read_retained(&path).map(std::borrow::Cow::Owned)
            }
        }
    }

    /// Release the byte budgets charged by `entry`.
    fn release_budgets(&mut self, entry: &Entry) {
        for c in entry.chunks() {
            let len = c.payload.len();
            self.total_bytes = self.total_bytes.saturating_sub(len);
            if let Some(p) = c.peer {
                if let Some(used) = self.peer_bytes.get_mut(&p) {
                    *used = used.saturating_sub(len);
                    if *used == 0 {
                        self.peer_bytes.remove(&p);
                    }
                }
            }
        }
    }

    /// Move one settled in-memory sidecar into archive retention, releasing its budgets.
    /// Returns `false` when no settled sidecar is left to move.
    fn retain_one(&mut self, prefer_peer: Option<u64>) -> bool {
        let settled = |e: &Entry| e.settled().is_some();
        let from_peer = |e: &Entry, p: u64| e.chunks().any(|c| c.peer == Some(p));
        let key = prefer_peer
            .and_then(|p| {
                self.entries
                    .iter()
                    .find(|(_, e)| settled(e) && from_peer(e, p))
                    .map(|(k, _)| *k)
            })
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|(_, e)| settled(e))
                    .map(|(k, _)| *k)
            });
        let Some(key) = key else {
            return false;
        };
        let Some(entry) = self.entries.remove(&key) else {
            return false;
        };
        self.release_budgets(&entry);
        let on_disk = self
            .archive_path(key)
            .is_some_and(|path| write_retained(&path, &entry).is_ok());
        self.retained.insert(
            key,
            if on_disk {
                Retained::Disk
            } else {
                Retained::Memory(entry)
            },
        );
        true
    }

    /// Archive nodes: before refusing `chunk` for lack of room, move settled sidecars into
    /// archive retention until the insert fits. Incomplete or disputed sidecars are never moved,
    /// so the per-peer budget still bounds a peer that floods unfinished sidecars.
    fn relieve_archive_pressure(&mut self, peer: Option<u64>, chunk: &SidecarChunk) {
        if !self.archive {
            return;
        }
        let key = (chunk.epoch, chunk.block_hash);
        loop {
            let new_key = !self.entries.contains_key(&key);
            let full = new_key && self.entries.len() >= self.max_entries;
            let added = chunk.payload.len().saturating_mul(MAX_SIDECAR_VARIANTS);
            let store_full = self.total_bytes.saturating_add(added) > self.max_total_bytes;
            let peer_full = peer.is_some_and(|p| {
                self.peer_bytes
                    .get(&p)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(added)
                    > self.max_peer_bytes
            });
            if !(full || store_full || peer_full) {
                return;
            }
            let prefer = if peer_full && !full && !store_full {
                peer
            } else {
                None
            };
            if !self.retain_one(prefer) && !(prefer.is_some() && self.retain_one(None)) {
                return;
            }
        }
    }

    /// Archive nodes: bring a retained sidecar back into the in-memory window before a chunk for
    /// its key is inserted, so duplicates and competing variants are judged as usual.
    fn restore_retained(&mut self, key: (u64, B256)) {
        if !self.archive || self.entries.contains_key(&key) {
            return;
        }
        let entry = match self.retained.get(&key) {
            None => return,
            Some(Retained::Memory(_)) => match self.retained.remove(&key) {
                Some(Retained::Memory(e)) => e,
                _ => return,
            },
            Some(Retained::Disk) => {
                let Some(entry) = self.archive_path(key).and_then(|p| read_retained(&p)) else {
                    return;
                };
                self.retained.remove(&key);
                entry
            }
        };
        for c in entry.chunks() {
            self.total_bytes = self.total_bytes.saturating_add(c.payload.len());
            if let Some(p) = c.peer {
                *self.peer_bytes.entry(p).or_insert(0) += c.payload.len();
            }
        }
        self.entries.insert(key, entry);
    }

    /// Enable or disable archive retention (WP v0.6 section 5.2): archive nodes skip sidecar
    /// pruning across epoch switches.
    pub fn with_archive(mut self, archive: bool) -> Self {
        self.archive = archive;
        self
    }

    /// Set archive retention mode. When `true`, [`Self::prune`] keeps all stored sidecars.
    pub fn set_archive(&mut self, archive: bool) {
        self.archive = archive;
    }

    /// Whether archive retention is enabled (sidecar pruning bypassed).
    pub fn is_archive(&self) -> bool {
        self.archive
    }

    pub fn len(&self) -> usize {
        self.entries.len() + self.retained.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.retained.is_empty()
    }

    pub fn retention_epochs(&self) -> u64 {
        self.retention_epochs
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Distinct epochs that hold at least one stored sidecar entry.
    pub fn epochs(&self) -> std::collections::BTreeSet<u64> {
        epochs_in(&self.entries)
            .chain(epochs_in(&self.retained))
            .chain(epochs_in(&self.disk))
            .collect()
    }

    pub fn peer_bytes(&self, peer: u64) -> usize {
        self.peer_bytes.get(&peer).copied().unwrap_or(0)
    }

    /// Bytes charged to all peers: chunks of sidecars that are not settled yet.
    pub fn peer_bytes_total(&self) -> usize {
        self.peer_bytes.values().sum()
    }

    /// Entries evicted so far, by [`SIDECAR_EVICTION_REASONS`].
    pub fn evictions(&self) -> [u64; 3] {
        self.evictions
    }

    fn count_evictions(&mut self, reason: usize, n: usize) {
        if let Some(c) = self.evictions.get_mut(reason) {
            *c = c.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        }
    }

    /// Insert one locally originated decoded chunk (enforces the total byte budget).
    pub fn insert(&mut self, chunk: SidecarChunk) -> Result<InsertOutcome, SidecarError> {
        self.insert_from(None, chunk)
    }

    /// Insert one decoded chunk attributed to `peer` (enforces total and per-peer byte budgets).
    pub fn insert_from(
        &mut self,
        peer: Option<u64>,
        chunk: SidecarChunk,
    ) -> Result<InsertOutcome, SidecarError> {
        check_rules(
            SIDECAR_VERSION,
            chunk.scheme_id,
            chunk.chunk_index,
            chunk.chunk_count,
            chunk.payload.len(),
        )?;
        let key = (chunk.epoch, chunk.block_hash);
        self.restore_retained(key);
        self.relieve_archive_pressure(peer, &chunk);
        // Where the chunk goes: every existing variant that accepts it and lacks this index,
        // or a new competing variant when none accepts it.
        let mut targets: Vec<usize> = Vec::new();
        if let Some(existing) = self.entries.get(&key) {
            let mut any_accepts = false;
            for (i, v) in existing.variants.iter().enumerate() {
                if v.accepts(&chunk) {
                    any_accepts = true;
                    if !v.chunks.contains_key(&chunk.chunk_index) {
                        targets.push(i);
                    }
                }
            }
            if any_accepts && targets.is_empty() {
                return Err(SidecarError::DuplicateChunk);
            }
            if !any_accepts {
                // Competing chunk: keep it beside the stored one instead of letting the first
                // unverified writer lock the key.
                let opened_by_peer =
                    peer.is_some() && existing.variants.iter().any(|v| v.opener == peer);
                if existing.variants.len() >= MAX_SIDECAR_VARIANTS || opened_by_peer {
                    return Err(SidecarError::Conflict);
                }
            }
        } else if self.entries.len() >= self.max_entries {
            return Err(SidecarError::StoreFull);
        }
        let copies = targets.len().max(1);
        let added_bytes = chunk.payload.len().saturating_mul(copies);
        if self.total_bytes.saturating_add(added_bytes) > self.max_total_bytes {
            return Err(SidecarError::BudgetExceeded);
        }
        if let Some(p) = peer {
            let used = self.peer_bytes.get(&p).copied().unwrap_or(0);
            if used.saturating_add(added_bytes) > self.max_peer_bytes {
                return Err(SidecarError::BudgetExceeded);
            }
        }
        let entry = self.entries.entry(key).or_default();
        if targets.is_empty() {
            entry.variants.push(Variant {
                scheme_id: chunk.scheme_id,
                chunk_count: chunk.chunk_count,
                chunks: BTreeMap::new(),
                opener: peer,
            });
            targets.push(entry.variants.len() - 1);
        }
        let mut complete = false;
        for idx in targets {
            let variant = &mut entry.variants[idx];
            variant.chunks.insert(
                chunk.chunk_index,
                StoredChunk {
                    peer,
                    payload: chunk.payload.clone(),
                },
            );
            if variant.complete() {
                complete = true;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(added_bytes);
        if let Some(p) = peer {
            *self.peer_bytes.entry(p).or_insert(0) += added_bytes;
        }
        if complete && self.archive_dir.is_some() {
            // Mirror every settled sidecar to disk as soon as it completes, so both archive and
            // non-archive nodes keep recent sidecars across restarts.
            let _ = self.persist(key, false);
        }
        Ok(if complete {
            InsertOutcome::Complete
        } else {
            InsertOutcome::Partial
        })
    }

    /// True when every chunk of the sidecar is stored and no competing variant is held.
    pub fn is_complete(&self, epoch: u64, block_hash: B256) -> bool {
        let key = (epoch, block_hash);
        let on_disk = self.disk.get(&key);
        if on_disk.is_some_and(|c| c.retained || !self.entries.contains_key(&key)) {
            return true;
        }
        self.lookup(&key).is_some_and(|e| e.settled().is_some())
    }

    pub fn get_in_memory(&self, epoch: u64, block_hash: B256) -> Option<Bytes> {
        if self.archive {
            return self.get(epoch, block_hash);
        }
        let entry = self.entries.get(&(epoch, block_hash))?;
        Some(entry.variants[entry.settled()?].joined())
    }

    /// Reassembled sidecar payload, only when complete and undisputed. A key that holds
    /// competing variants returns `None` until a verifier settles it.
    pub fn get(&self, epoch: u64, block_hash: B256) -> Option<Bytes> {
        self.get_with_scheme(epoch, block_hash)
            .map(|(_, payload)| payload)
    }

    /// The scheme and reassembled payload of a complete, undisputed sidecar.
    pub fn get_with_scheme(&self, epoch: u64, block_hash: B256) -> Option<(u16, Bytes)> {
        let e = self.lookup(&(epoch, block_hash))?;
        let v = &e.variants[e.settled()?];
        Some((v.scheme_id, v.joined()))
    }

    /// Judge the complete variants of `(epoch, block_hash)`: the first that `matches` accepts is
    /// kept alone and the others are dropped, with their byte budgets. When none matches, every
    /// complete one is dropped. `Some(true)` when one matched, `Some(false)` when all complete ones failed, `None` when none is complete.
    pub fn settle(
        &mut self,
        epoch: u64,
        block_hash: B256,
        matches: impl Fn(&[u8]) -> bool,
    ) -> Option<bool> {
        let key = (epoch, block_hash);
        let entry = self.entries.get_mut(&key)?;
        if !entry.variants.iter().any(Variant::complete) {
            return None;
        }
        let good = entry
            .variants
            .iter()
            .position(|v| v.complete() && matches(&v.joined()));
        let (keep, dropped): (Vec<_>, Vec<_>) = std::mem::take(&mut entry.variants)
            .into_iter()
            .enumerate()
            .partition(|(i, v)| good.map_or(!v.complete(), |g| *i == g));
        entry.variants = keep.into_iter().map(|(_, v)| v).collect();
        entry.matched = good.is_some();
        if good.is_some() {
            // Once a variant matches the block header commitment it is a verified chain artifact,
            // not unverified per-peer gossip spam; release its per-peer byte attribution while
            // keeping total_bytes charged until pruned or evicted.
            for v in &mut entry.variants {
                for c in v.chunks.values_mut() {
                    if let Some(p) = c.peer.take() {
                        if let Some(used) = self.peer_bytes.get_mut(&p) {
                            *used = used.saturating_sub(c.payload.len());
                            if *used == 0 {
                                self.peer_bytes.remove(&p);
                            }
                        }
                    }
                }
            }
        }
        let removed_entry = if entry.variants.is_empty() {
            self.entries.remove(&key);
            true
        } else {
            false
        };
        for c in dropped.iter().flat_map(|(_, v)| v.chunks.values()) {
            let len = c.payload.len();
            self.total_bytes = self.total_bytes.saturating_sub(len);
            if let Some(p) = c.peer {
                if let Some(used) = self.peer_bytes.get_mut(&p) {
                    *used = used.saturating_sub(len);
                    if *used == 0 {
                        self.peer_bytes.remove(&p);
                    }
                }
            }
        }
        if good.is_some() {
            let _ = self.persist(key, false);
        } else if removed_entry && !self.is_retained(epoch, block_hash) {
            self.remove_disk_file(key);
        }
        Some(good.is_some())
    }

    /// Non-archive nodes: free memory for one more entry of `needed_bytes`, so an unproven-epoch
    /// backlog (for example during a prover outage) cannot wedge live-tip import or local sidecar
    /// origination. The oldest sidecar with a retained disk copy leaves memory first and stays
    /// readable; without one, the oldest settled sidecar other than `keep_hash` is dropped.
    /// Returns the entries that left memory. Archive nodes spill settled entries to retention
    /// instead, so this is a no-op for them.
    pub fn evict_oldest_settled(&mut self, keep_hash: B256, needed_bytes: usize) -> usize {
        if self.archive {
            return 0;
        }
        let (mut freed, mut dropped) = (0usize, 0usize);
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(needed_bytes) > self.max_total_bytes
        {
            let mut others = self.entries.iter().filter(|(k, _)| k.1 != keep_hash);
            let Some(key) = others
                .clone()
                .find(|(k, _)| self.is_retained(k.0, k.1))
                .or_else(|| others.find(|(_, e)| e.settled().is_some()))
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(entry) = self.entries.remove(&key) {
                self.release_budgets(&entry);
                freed += 1;
            }
            if !self.is_retained(key.0, key.1) {
                self.remove_disk_file(key);
                dropped += 1;
            }
        }
        self.count_evictions(0, dropped);
        freed
    }

    /// Number of competing variants held for `(epoch, block_hash)`.
    pub fn variants_of(&self, epoch: u64, block_hash: B256) -> usize {
        self.lookup(&(epoch, block_hash))
            .map_or(0, |e| e.variants.len())
    }

    /// Epochs that hold `block_hash` (usually one).
    pub fn epochs_of(&self, block_hash: B256) -> Vec<u64> {
        self.entries
            .keys()
            .chain(self.retained.keys())
            .chain(self.disk.keys())
            .filter(|(_, h)| *h == block_hash)
            .map(|(e, _)| *e)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Record that a block committed in epoch `commit_epoch` carried `EpochProof(epoch)` on chain.
    ///
    /// The first commit wins; later duplicates do not restart the pruning countdown. Commits for
    /// an epoch at or after `commit_epoch` are ignored (an epoch is proved only after it ends).
    pub fn record_proof_commit(&mut self, epoch: u64, commit_epoch: u64) {
        if epoch >= commit_epoch {
            return;
        }
        self.proof_commit_epochs
            .entry(epoch)
            .or_insert(commit_epoch);
    }

    /// Epoch in which `EpochProof(epoch)` was committed on chain, if recorded.
    pub fn proof_commit_epoch(&self, epoch: u64) -> Option<u64> {
        self.proof_commit_epochs.get(&epoch).copied()
    }

    /// Forget proof commits that a reorg may have orphaned: every commit whose proved epoch or
    /// committing epoch is `>= from_epoch`. Returns the proved epochs whose commits were
    /// forgotten, so the caller can clear their on-chain proof markers too.
    pub fn forget_proof_commits_from(&mut self, from_epoch: u64) -> Vec<u64> {
        let mut forgotten = Vec::new();
        self.proof_commit_epochs.retain(|&epoch, commit| {
            let keep = epoch < from_epoch && *commit < from_epoch;
            if !keep {
                forgotten.push(epoch);
            }
            keep
        });
        forgotten
    }

    /// Distinct epochs older than `current_epoch - retention_epochs` that are still stored
    /// because `EpochProof(E)` is not committed on chain (prover outage indicator).
    pub fn unproven_overdue_epochs(&self, current_epoch: u64) -> usize {
        let floor = current_epoch.saturating_sub(self.retention_epochs);
        epochs_in(&self.entries)
            .chain(epochs_in(&self.disk))
            .filter(|&e| e < floor && !self.proof_commit_epochs.contains_key(&e))
            .collect::<BTreeSet<u64>>()
            .len()
    }

    /// Drop sidecars and release their byte budgets; returns the number of entries removed.
    ///
    /// Far-future sidecars (`epoch > current_epoch + 1`) are always dropped. An older sidecar
    /// (`epoch < current_epoch - retention_epochs`) is dropped only once `EpochProof(epoch)` is
    /// committed on chain and `retention_epochs` epochs have passed since that commit (WP v0.6
    /// sections 5.2 and 5.8). Unproven epochs are retained through prover outages, within the
    /// store's memory and disk budgets.
    pub fn prune(&mut self, current_epoch: u64) -> usize {
        if self.archive {
            return 0;
        }
        self.current_epoch = Some(current_epoch);
        let mut expired = self.epochs();
        expired.retain(|&epoch| !self.keeps_epoch(epoch, current_epoch));
        let removed = self.drop_epochs(expired);
        self.count_evictions(1, removed);
        removed
    }

    /// Drop sidecars belonging to explicitly proved epochs (proof-gated K = 10 pruning) and
    /// release their byte budgets; epochs not in proved_epochs are never pruned here.
    pub fn prune_proved_epochs(&mut self, proved_epochs: &[u64]) -> usize {
        if self.archive || proved_epochs.is_empty() {
            return 0;
        }
        let proved: BTreeSet<u64> = proved_epochs.iter().copied().collect();
        let removed = self.drop_epochs(proved);
        self.count_evictions(2, removed);
        removed
    }
}

/// Default per-generation entry cap for PqVerifiedSigCache.
pub const DEFAULT_PQ_VERIFIED_SIG_CACHE_CAP: usize = 4096;

#[derive(Debug)]
struct SigCacheInner {
    cur: HashSet<B256>,
    old: HashSet<B256>,
    cap: usize,
    hits: u64,
    misses: u64,
}

/// Bounded shared verified-signature cache for WP v0.6 (sections 5.6 and 8.3), keyed by
/// keccak256(sig || msg_hash).
///
/// Shared between vote gossip verification and ConsensusSidecarPayload QC verification so live
/// block validation reuses vote-arrival verification work without re-verifying the same PQ
/// signature. Failed verifications are never inserted.
#[derive(Debug)]
pub struct PqVerifiedSigCache {
    inner: Mutex<SigCacheInner>,
}

impl Default for PqVerifiedSigCache {
    fn default() -> Self {
        Self::new(DEFAULT_PQ_VERIFIED_SIG_CACHE_CAP)
    }
}

impl PqVerifiedSigCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(SigCacheInner {
                cur: HashSet::with_capacity(cap.min(DEFAULT_PQ_VERIFIED_SIG_CACHE_CAP)),
                old: HashSet::new(),
                cap,
                hits: 0,
                misses: 0,
            }),
        }
    }

    /// Cache key keccak256(sig || msg_hash).
    pub fn key(sig: &[u8], msg_hash: B256) -> B256 {
        let mut buf = Vec::with_capacity(sig.len() + 32);
        buf.extend_from_slice(sig);
        buf.extend_from_slice(msg_hash.as_slice());
        keccak256(&buf)
    }

    /// True when (sig, msg_hash) is cached as verified; promotes an entry from the previous
    /// generation into the current generation.
    pub fn contains(&self, sig: &[u8], msg_hash: B256) -> bool {
        let k = Self::key(sig, msg_hash);
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.cur.contains(&k) {
            return true;
        }
        if g.old.remove(&k) {
            Self::insert_locked(&mut g, k);
            return true;
        }
        false
    }

    /// Record a verified (sig, msg_hash) pair in the cache.
    pub fn insert(&self, sig: &[u8], msg_hash: B256) {
        let k = Self::key(sig, msg_hash);
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::insert_locked(&mut g, k);
    }

    /// Check the cache first; on a miss run verify(), caching the key only when verify()
    /// returns true.
    pub fn verify_or_cache(
        &self,
        sig: &[u8],
        msg_hash: B256,
        verify: impl FnOnce() -> bool,
    ) -> bool {
        let k = Self::key(sig, msg_hash);
        {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.cur.contains(&k) {
                g.hits = g.hits.saturating_add(1);
                return true;
            }
            if g.old.remove(&k) {
                Self::insert_locked(&mut g, k);
                g.hits = g.hits.saturating_add(1);
                return true;
            }
            g.misses = g.misses.saturating_add(1);
        }
        let ok = verify();
        if ok {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Self::insert_locked(&mut g, k);
        }
        ok
    }

    /// Return (hits, misses) recorded by verify_or_cache.
    pub fn stats(&self) -> (u64, u64) {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (g.hits, g.misses)
    }

    /// Total cached entries across both generations.
    pub fn len(&self) -> usize {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.cur.len().saturating_add(g.old.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn insert_locked(g: &mut SigCacheInner, k: B256) {
        if g.cur.contains(&k) {
            return;
        }
        if g.cur.len() >= g.cap {
            g.old = std::mem::take(&mut g.cur);
        }
        g.cur.insert(k);
    }
}

/// Magic prefix identifying a WP v0.6 `ConsensusSidecarPayload` inside a `0xe5` chunk payload.
pub const CONSENSUS_SIDECAR_MAGIC: &[u8; 8] = b"XONESC06";
/// Maximum decoded/encoded byte size of one `ConsensusSidecarPayload` (1 MiB): the most that
/// [`MAX_SIDECAR_CHUNKS`] chunks carry. It holds a QC of [`MAX_SIDECAR_QC_SIGS`] signatures of the
/// largest family, the backup family (7,953 bytes each), with its seal. It was 512 KiB,
/// which held only 65 backup signatures.
#[allow(clippy::as_conversions)] // u16 to usize, exact
pub const MAX_CONSENSUS_SIDECAR_BYTES: usize =
    MAX_SIDECAR_CHUNKS as usize * MAX_SIDECAR_CHUNK_BYTES;
const _: () = assert!(
    MAX_SIDECAR_QC_SIGS * (xone_primitives::pq_limits::BACKUP_SLH128S.sig_len + 3)
        + 2 * xone_primitives::pq_limits::BACKUP_SLH128S.sig_len
        + MAX_SIDECAR_QC_SIGS * 68
        + 1024
        <= MAX_CONSENSUS_SIDECAR_BYTES
);
/// Maximum number of QC signatures in one `ConsensusSidecarPayload` (108 masternodes).
pub const MAX_SIDECAR_QC_SIGS: usize = xone_primitives::MAX_SIGNER_SLOTS;
/// Maximum byte size of an on-chain epoch proof carried in a block body (512 KiB).
pub const MAX_BODY_EPOCH_PROOF_BYTES: usize = 512 * 1024;

/// Consensus signature stage governing WP v0.6 sidecar encoding and verification
/// (sections 5.4, 5.6, and 9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarStage {
    /// Stage P1 (Hybrid): every QC vote and proposer seal carries both a post-quantum signature
    /// and its 65-byte ECDSA counterpart (`verifyPQ && ecrecover == signer`).
    P1Hybrid,
    /// Stage P2+ (ECDSA freeze / PQ-only): post-quantum signatures only; ECDSA counterparts are
    /// forbidden on the wire and in header commitments.
    P2PqOnly,
}

impl SidecarStage {
    /// Map a chain's [`xone_chainspec::PqMigrationStage`] to the corresponding WP v0.6 sidecar
    /// stage, returning `None` before hybrid consensus activates.
    pub fn from_migration_stage(stage: xone_chainspec::PqMigrationStage) -> Option<Self> {
        match stage {
            xone_chainspec::PqMigrationStage::Inactive
            | xone_chainspec::PqMigrationStage::Stage1Registration => None,
            xone_chainspec::PqMigrationStage::Stage2Hybrid => Some(Self::P1Hybrid),
            xone_chainspec::PqMigrationStage::Stage3EcdsaFreeze
            | xone_chainspec::PqMigrationStage::Stage4PurePq => Some(Self::P2PqOnly),
        }
    }
}

/// 65-byte secp256k1 (`r || s || v`) ECDSA counterparts carried alongside post-quantum signatures
/// in a WP v0.6 Stage P1 (Hybrid) `ConsensusSidecarPayload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridEcdsaSigs {
    pub qc_sigs: Vec<[u8; xone_primitives::EXTRA_SEAL]>,
    pub seal_sig: [u8; xone_primitives::EXTRA_SEAL],
}

/// Caller-supplied ECDSA digests and expected signer identities for Stage P1 sidecar verification.
pub struct P1EcdsaVerifyContext<'a> {
    /// Digest signed by each ECDSA QC vote (XDPoS v2 vote signing hash).
    pub qc_digest: B256,
    /// Digest signed by the ECDSA proposer seal (`header.hash_no_validator()`).
    pub seal_digest: B256,
    /// Expected ECDSA address of the block proposer.
    pub proposer: Address,
    /// Lookup mapping a signer bitmap slot (`0..108`) to its expected ECDSA address.
    pub slot_signer: &'a dyn Fn(usize) -> Option<Address>,
}

/// WP v0.6 consensus sidecar payload carrying a block's QC signatures, proposer seal signature,
/// and (during Stage P1 Hybrid only) their 65-byte ECDSA counterparts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusSidecarPayload {
    pub block_hash: B256,
    pub qc_sigs: Vec<Bytes>,
    pub seal_sig: Bytes,
    pub ecdsa: Option<HybridEcdsaSigs>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConsensusSidecarError {
    #[error("consensus sidecar payload exceeds the 1 MiB cap")]
    TooLarge,
    #[error("malformed consensus sidecar payload")]
    Malformed,
    #[error("consensus sidecar has too many QC signatures")]
    TooManySignatures,
    #[error("consensus sidecar seal signature is empty")]
    EmptySeal,
    #[error("consensus sidecar Extra v3 does not match header extra_data")]
    ExtraMismatch,
    #[error("consensus sidecar block hash does not match header")]
    BlockHashMismatch,
    #[error("consensus sidecar QC signature count does not match Extra v3 signer bitmap")]
    BitmapCountMismatch,
    #[error("consensus sidecar SigsRoot does not match Extra v3")]
    SigsRootMismatch,
    #[error("consensus sidecar seal signature hash does not match header Validator field")]
    ValidatorSealHashMismatch,
    #[error("consensus sidecar QC signature of signer slot {0} is invalid")]
    QcSignatureInvalid(usize),
    #[error("consensus sidecar signer slot {0} has no registered masternode address")]
    UnknownSignerSlot(usize),
    #[error("consensus sidecar contains duplicate QC signatures for masternode {0}")]
    DuplicateSignerAddress(Address),
    #[error("consensus sidecar quorum too small: got {got} distinct signers, need {need}")]
    InsufficientQuorum { got: usize, need: usize },
    #[error("consensus sidecar proposer seal signature is invalid")]
    SealSignatureInvalid,
    #[error("consensus sidecar missing required ECDSA counterparts in Stage P1")]
    MissingEcdsaInP1,
    #[error("consensus sidecar carries forbidden ECDSA counterparts in Stage P2")]
    UnexpectedEcdsaInP2,
    #[error("consensus sidecar ECDSA QC signature count does not match PQ QC signature count")]
    EcdsaCountMismatch,
    #[error("consensus sidecar ECDSA signature must be 65 bytes")]
    BadEcdsaSignatureLength,
    #[error("Stage P1 sidecar verification requires an ECDSA verification context")]
    MissingEcdsaContextInP1,
    #[error("consensus sidecar ECDSA QC signature of signer slot {0} is invalid or high-S")]
    QcEcdsaSignatureInvalid(usize),
    #[error(
        "consensus sidecar ECDSA QC signature of signer slot {0} does not match expected signer"
    )]
    QcEcdsaSignerMismatch(usize),
    #[error("consensus sidecar ECDSA proposer seal signature is invalid or high-S")]
    SealEcdsaSignatureInvalid,
    #[error("consensus sidecar ECDSA proposer seal signature does not match expected proposer")]
    SealEcdsaSignerMismatch,
}

impl ConsensusSidecarPayload {
    /// Encode as `"XONESC06" || rlp([block_hash, qc_sigs, seal_sig])` (P2 / PQ-only) or
    /// `"XONESC06" || rlp([block_hash, qc_sigs, seal_sig, ecdsa_qc_sigs, ecdsa_seal_sig])`
    /// (P1 / Hybrid when `self.ecdsa` is `Some`).
    pub fn encode(&self) -> Result<Bytes, ConsensusSidecarError> {
        if self.qc_sigs.len() > MAX_SIDECAR_QC_SIGS {
            return Err(ConsensusSidecarError::TooManySignatures);
        }
        if self.seal_sig.is_empty() {
            return Err(ConsensusSidecarError::EmptySeal);
        }
        if let Some(ecdsa) = &self.ecdsa {
            if ecdsa.qc_sigs.len() != self.qc_sigs.len() {
                return Err(ConsensusSidecarError::EcdsaCountMismatch);
            }
        }
        let mut inner = Vec::new();
        self.block_hash.encode(&mut inner);
        self.qc_sigs.encode(&mut inner);
        self.seal_sig.encode(&mut inner);
        if let Some(ecdsa) = &self.ecdsa {
            ecdsa.qc_sigs.encode(&mut inner);
            ecdsa.seal_sig.encode(&mut inner);
        }

        let mut out = Vec::with_capacity(CONSENSUS_SIDECAR_MAGIC.len() + inner.len() + 9);
        out.extend_from_slice(CONSENSUS_SIDECAR_MAGIC);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        if out.len() > MAX_CONSENSUS_SIDECAR_BYTES {
            return Err(ConsensusSidecarError::TooLarge);
        }
        Ok(Bytes::from(out))
    }

    /// Encode with strict fork-stage gating: Stage P1 requires `self.ecdsa.is_some()`, and Stage
    /// P2+ forbids `self.ecdsa`.
    pub fn encode_for_stage(&self, stage: SidecarStage) -> Result<Bytes, ConsensusSidecarError> {
        match stage {
            SidecarStage::P1Hybrid if self.ecdsa.is_none() => {
                return Err(ConsensusSidecarError::MissingEcdsaInP1);
            }
            SidecarStage::P2PqOnly if self.ecdsa.is_some() => {
                return Err(ConsensusSidecarError::UnexpectedEcdsaInP2);
            }
            _ => {}
        }
        self.encode()
    }

    /// Strictly decode `ConsensusSidecarPayload` (either P1 hybrid or P2 PQ-only canonical form),
    /// enforcing bounds before allocation.
    pub fn decode(raw: &[u8]) -> Result<Self, ConsensusSidecarError> {
        Self::decode_inner(raw, None)
    }

    /// Strictly decode `ConsensusSidecarPayload` under a specific fork stage: Stage P1 requires
    /// ECDSA counterparts and Stage P2+ refuses them before allocation.
    pub fn decode_for_stage(
        raw: &[u8],
        stage: SidecarStage,
    ) -> Result<Self, ConsensusSidecarError> {
        Self::decode_inner(raw, Some(stage))
    }

    fn decode_inner(
        raw: &[u8],
        stage: Option<SidecarStage>,
    ) -> Result<Self, ConsensusSidecarError> {
        if raw.len() > MAX_CONSENSUS_SIDECAR_BYTES {
            return Err(ConsensusSidecarError::TooLarge);
        }
        let mut rest = raw
            .strip_prefix(CONSENSUS_SIDECAR_MAGIC)
            .ok_or(ConsensusSidecarError::Malformed)?;
        let h = Header::decode(&mut rest).map_err(|_| ConsensusSidecarError::Malformed)?;
        if !h.list || h.payload_length != rest.len() {
            return Err(ConsensusSidecarError::Malformed);
        }
        let block_hash = B256::decode(&mut rest).map_err(|_| ConsensusSidecarError::Malformed)?;
        // The 108-signature cap is checked from the list header and a count of its items,
        // before any signature is copied into a `Vec`.
        if count_list_items(rest)? > MAX_SIDECAR_QC_SIGS {
            return Err(ConsensusSidecarError::TooManySignatures);
        }
        let qc_sigs =
            Vec::<Bytes>::decode(&mut rest).map_err(|_| ConsensusSidecarError::Malformed)?;
        let seal_sig = Bytes::decode(&mut rest).map_err(|_| ConsensusSidecarError::Malformed)?;
        if qc_sigs.len() > MAX_SIDECAR_QC_SIGS {
            return Err(ConsensusSidecarError::TooManySignatures);
        }
        if seal_sig.is_empty() {
            return Err(ConsensusSidecarError::EmptySeal);
        }

        let ecdsa = if rest.is_empty() {
            if stage == Some(SidecarStage::P1Hybrid) {
                return Err(ConsensusSidecarError::MissingEcdsaInP1);
            }
            None
        } else {
            if stage == Some(SidecarStage::P2PqOnly) {
                return Err(ConsensusSidecarError::UnexpectedEcdsaInP2);
            }
            if count_list_items(rest)? > MAX_SIDECAR_QC_SIGS {
                return Err(ConsensusSidecarError::TooManySignatures);
            }
            let ecdsa_qc_sigs = decode_ecdsa_sig_list(&mut rest)?;
            let ecdsa_seal_sig = decode_ecdsa_sig(&mut rest)?;
            if !rest.is_empty() {
                return Err(ConsensusSidecarError::Malformed);
            }
            if ecdsa_qc_sigs.len() != qc_sigs.len() {
                return Err(ConsensusSidecarError::EcdsaCountMismatch);
            }
            Some(HybridEcdsaSigs {
                qc_sigs: ecdsa_qc_sigs,
                seal_sig: ecdsa_seal_sig,
            })
        };

        Ok(Self {
            block_hash,
            qc_sigs,
            seal_sig,
            ecdsa,
        })
    }

    /// Verify this sidecar against an `Extra v3` header in Stage P2 (PQ-only): block hash,
    /// signer-bitmap count, `SigsRoot`, and `Validator = hash(seal_sig)`.
    pub fn verify_against_header(
        &self,
        header: &xone_primitives::Header,
        extra: &xone_primitives::ExtraFieldsV3,
    ) -> Result<(), ConsensusSidecarError> {
        self.verify_against_header_for_stage(header, extra, SidecarStage::P2PqOnly)
    }

    /// Stage-gated structural verification against an `Extra v3` header.
    ///
    /// - In [`SidecarStage::P1Hybrid`], requires `self.ecdsa`, verifies matching counts, and
    ///   checks the hybrid `SigsRoot` and `Validator` seal commitments that bind both PQ and
    ///   ECDSA signatures.
    /// - In [`SidecarStage::P2PqOnly`], forbids `self.ecdsa` and checks the PQ-only commitments.
    pub fn verify_against_header_for_stage(
        &self,
        header: &xone_primitives::Header,
        extra: &xone_primitives::ExtraFieldsV3,
        stage: SidecarStage,
    ) -> Result<(), ConsensusSidecarError> {
        if self.block_hash != header.hash() {
            return Err(ConsensusSidecarError::BlockHashMismatch);
        }
        if self.qc_sigs.len() != extra.quorum_cert.signer_count() {
            return Err(ConsensusSidecarError::BitmapCountMismatch);
        }
        match stage {
            SidecarStage::P1Hybrid => {
                let Some(ecdsa) = &self.ecdsa else {
                    return Err(ConsensusSidecarError::MissingEcdsaInP1);
                };
                if ecdsa.qc_sigs.len() != self.qc_sigs.len() {
                    return Err(ConsensusSidecarError::EcdsaCountMismatch);
                }
                let root = xone_primitives::compute_sigs_root_hybrid(
                    &self.qc_sigs,
                    &self.seal_sig,
                    &ecdsa.qc_sigs,
                    &ecdsa.seal_sig,
                );
                if root != extra.quorum_cert.sigs_root {
                    return Err(ConsensusSidecarError::SigsRootMismatch);
                }
                if !header.v3_validator_seal_matches_hybrid(&self.seal_sig, &ecdsa.seal_sig) {
                    return Err(ConsensusSidecarError::ValidatorSealHashMismatch);
                }
            }
            SidecarStage::P2PqOnly => {
                if self.ecdsa.is_some() {
                    return Err(ConsensusSidecarError::UnexpectedEcdsaInP2);
                }
                let root = xone_primitives::compute_sigs_root(&self.qc_sigs, &self.seal_sig);
                if root != extra.quorum_cert.sigs_root {
                    return Err(ConsensusSidecarError::SigsRootMismatch);
                }
                if !header.v3_validator_seal_matches(&self.seal_sig) {
                    return Err(ConsensusSidecarError::ValidatorSealHashMismatch);
                }
            }
        }
        Ok(())
    }

    /// [`Self::verify_against_header`] plus the QC and seal signatures themselves (Stage P2+).
    ///
    /// `qc_sigs[i]` belongs to the `i`-th set bit of the Extra v3 signer bitmap, counted from
    /// slot 0. `verify_qc(slot, sig)` checks one QC signature against that slot's key for the
    /// certified block and round, and `verify_seal(sig)` checks the proposer seal over
    /// `header.hash_no_validator()`. The scheme verifier is supplied by the caller at import.
    pub fn verify_signatures_against_header(
        &self,
        header: &xone_primitives::Header,
        extra: &xone_primitives::ExtraFieldsV3,
        verify_qc: impl Fn(usize, &[u8]) -> bool,
        verify_seal: impl Fn(&[u8]) -> bool,
    ) -> Result<(), ConsensusSidecarError> {
        self.verify_signatures_against_header_for_stage(
            header,
            extra,
            SidecarStage::P2PqOnly,
            None,
            verify_qc,
            verify_seal,
        )
    }

    /// Stage-gated header and signature verification for WP v0.6 sidecars.
    ///
    /// - In [`SidecarStage::P1Hybrid`], enforces AND-composition
    ///   (`verifyPQ && ecrecover(sig.ecdsa) == signer`) for every QC vote and the proposer seal,
    ///   reusing [`xone_primitives::signer_cache`] and requiring low-S secp256k1 signatures.
    /// - In [`SidecarStage::P2PqOnly`], forbids ECDSA counterparts and verifies only PQ signatures.
    pub fn verify_signatures_against_header_for_stage(
        &self,
        header: &xone_primitives::Header,
        extra: &xone_primitives::ExtraFieldsV3,
        stage: SidecarStage,
        ecdsa_ctx: Option<&P1EcdsaVerifyContext<'_>>,
        verify_qc: impl Fn(usize, &[u8]) -> bool,
        verify_seal: impl Fn(&[u8]) -> bool,
    ) -> Result<(), ConsensusSidecarError> {
        self.verify_against_header_for_stage(header, extra, stage)?;
        let bitmap = &extra.quorum_cert.signer_bitmap;
        let slots =
            (0..xone_primitives::MAX_SIGNER_SLOTS).filter(|&i| (bitmap[i / 8] >> (i % 8)) & 1 == 1);
        match stage {
            SidecarStage::P1Hybrid => {
                let ecdsa = self
                    .ecdsa
                    .as_ref()
                    .ok_or(ConsensusSidecarError::MissingEcdsaInP1)?;
                let ctx = ecdsa_ctx.ok_or(ConsensusSidecarError::MissingEcdsaContextInP1)?;
                for (slot, (pq_sig, ecdsa_sig)) in
                    slots.zip(self.qc_sigs.iter().zip(&ecdsa.qc_sigs))
                {
                    if !verify_qc(slot, pq_sig) {
                        return Err(ConsensusSidecarError::QcSignatureInvalid(slot));
                    }
                    if !xone_primitives::is_low_s(ecdsa_sig) {
                        return Err(ConsensusSidecarError::QcEcdsaSignatureInvalid(slot));
                    }
                    let recovered =
                        xone_primitives::signer_cache::recover(&ctx.qc_digest, ecdsa_sig)
                            .map_err(|_| ConsensusSidecarError::QcEcdsaSignatureInvalid(slot))?;
                    let expected = (ctx.slot_signer)(slot)
                        .ok_or(ConsensusSidecarError::QcEcdsaSignerMismatch(slot))?;
                    if recovered != expected {
                        return Err(ConsensusSidecarError::QcEcdsaSignerMismatch(slot));
                    }
                }
                if !verify_seal(&self.seal_sig) {
                    return Err(ConsensusSidecarError::SealSignatureInvalid);
                }
                if !xone_primitives::is_low_s(&ecdsa.seal_sig) {
                    return Err(ConsensusSidecarError::SealEcdsaSignatureInvalid);
                }
                let recovered_proposer =
                    xone_primitives::signer_cache::recover(&ctx.seal_digest, &ecdsa.seal_sig)
                        .map_err(|_| ConsensusSidecarError::SealEcdsaSignatureInvalid)?;
                if recovered_proposer != ctx.proposer {
                    return Err(ConsensusSidecarError::SealEcdsaSignerMismatch);
                }
            }
            SidecarStage::P2PqOnly => {
                for (slot, sig) in slots.zip(&self.qc_sigs) {
                    if !verify_qc(slot, sig) {
                        return Err(ConsensusSidecarError::QcSignatureInvalid(slot));
                    }
                }
                if !verify_seal(&self.seal_sig) {
                    return Err(ConsensusSidecarError::SealSignatureInvalid);
                }
            }
        }
        Ok(())
    }
}

/// Digest the WP v0.6 proposer seal signs. The seal is made on the V2 header before its
/// `extra_data` is rewritten to `ExtraFieldsV3`, so it signs `v2_sig_hash` of that V2 header. The
/// V2 header is rebuilt from the v0.6 header and its sidecar: same fields, `extra_data` =
/// `ExtraFieldsV2` with the QC signatures as the V2 QC carried them (Stage P1 halves joined back
/// to `ecdsa || pq`). `hash_no_validator()` of the v0.6 header cannot be the signed digest: it
/// covers `sigs_root`, which commits to the seal.
pub fn v06_proposer_seal_digest(
    spec: &xone_chainspec::ChainSpec,
    header: &xone_primitives::Header,
    extra: &xone_primitives::ExtraFieldsV3,
    sidecar: &ConsensusSidecarPayload,
) -> B256 {
    let signatures = sidecar
        .qc_sigs
        .iter()
        .enumerate()
        .map(
            |(i, sig)| match sidecar.ecdsa.as_ref().and_then(|e| e.qc_sigs.get(i)) {
                Some(e) => Bytes::from([e.as_slice(), sig.as_ref()].concat()),
                None => sig.clone(),
            },
        )
        .collect();
    let mut v2 = header.clone();
    v2.extra_data = Bytes::from(
        xone_primitives::ExtraFieldsV2 {
            round: extra.round,
            quorum_cert: xone_primitives::QuorumCert {
                proposed_block_info: extra.quorum_cert.proposed_block_info.clone(),
                signatures,
                gap_number: extra.quorum_cert.gap_number,
            },
        }
        .encode_extra(),
    );
    v06_seal_binds_proof(spec, header, spec.v2_sig_hash(&v2))
}

/// From `pqV06SealProofBlock` the v0.6 seal digest is `keccak256(digest || epoch_proof_hash)`, so
/// the seal also covers the body's epoch proof; before it, and without the field, `digest`.
pub fn v06_seal_binds_proof(
    spec: &xone_chainspec::ChainSpec,
    header: &xone_primitives::Header,
    digest: B256,
) -> B256 {
    match header.epoch_proof_hash {
        Some(proof) if spec.pq_v06_seal_proof_block.is_active(header.number) => {
            alloy_primitives::keccak256([digest.as_slice(), proof.as_slice()].concat())
        }
        _ => digest,
    }
}

/// Verify a WP v0.6 `Extra v3` header against its consensus sidecar without node state: the
/// rule block import applies, for light clients, bridges and subnet checkpoints.
///
/// The caller supplies what a node reads from its own history: `masternodes`, the signer list of
/// the epoch switch of the QC's block (bitmap slot `i` is `masternodes[i]`), and two signature
/// checks. `verify_qc(slot, signer, pq_sig, ecdsa_half)` checks one QC vote over the vote digest
/// of `extra.quorum_cert` (`proposed_block_info`, `gap_number`) against `signer`'s registered key
/// of that gap block; `verify_seal(seal_digest, pq_sig, ecdsa_half)` checks the proposer seal of
/// `header.coinbase` over [`v06_proposer_seal_digest`]. With `xone-consensus`, these are
/// `v2::hybrid::sidecar_qc_signer_ok` and `sidecar_seal_signer_ok` over registry keys authenticated
/// with `verify_external_checkpoint_keys`.
///
/// Checks, in order: `extra` matches the `ExtraFieldsV3` decoded from `header.extra_data`; the
/// sidecar's stage (P1 hybrid when it carries ECDSA halves, P2 otherwise), its block hash, the
/// signer-bitmap count, `SigsRoot` and the `Validator` seal hash; then every set bit names a
/// known, distinct masternode whose signature verifies; then at least
/// `ceil(len(masternodes) * certificate threshold of the QC's round)` (at least 1) signers; last
/// the proposer seal.
#[allow(clippy::too_many_arguments)]
pub fn verify_extra_v3_sidecar(
    spec: &xone_chainspec::ChainSpec,
    header: &xone_primitives::Header,
    extra: &xone_primitives::ExtraFieldsV3,
    sidecar: &ConsensusSidecarPayload,
    masternodes: &[Address],
    mut verify_qc: impl FnMut(usize, Address, &[u8], Option<&[u8]>) -> bool,
    verify_seal: impl FnOnce(&B256, &[u8], Option<&[u8]>) -> bool,
) -> Result<(), ConsensusSidecarError> {
    let decoded = header
        .extra_fields_v3()
        .map_err(|_| ConsensusSidecarError::ExtraMismatch)?;
    if decoded != *extra {
        return Err(ConsensusSidecarError::ExtraMismatch);
    }
    let stage = match sidecar.ecdsa {
        Some(_) => SidecarStage::P1Hybrid,
        None => SidecarStage::P2PqOnly,
    };
    sidecar.verify_against_header_for_stage(header, extra, stage)?;
    let threshold = spec
        .xdpos
        .v2
        .as_ref()
        .and_then(|v2| v2.config_at_round(extra.quorum_cert.proposed_block_info.round))
        .map_or(2.0 / 3.0, |c| c.cert_threshold);
    // The import rule as it has always been computed; at most 108 masternodes, so exact.
    #[allow(clippy::as_conversions)]
    let min_quorum = ((masternodes.len() as f64) * threshold).ceil().max(1.0) as usize;
    let bitmap = &extra.quorum_cert.signer_bitmap;
    let slots =
        (0..xone_primitives::MAX_SIGNER_SLOTS).filter(|&i| (bitmap[i / 8] >> (i % 8)) & 1 == 1);
    let ecdsa_qc = |i: usize| -> Option<&[u8]> {
        sidecar
            .ecdsa
            .as_ref()
            .and_then(|e| e.qc_sigs.get(i))
            .map(|s| s.as_slice())
    };
    let mut seen = BTreeSet::new();
    for (i, (slot, sig)) in slots.zip(&sidecar.qc_sigs).enumerate() {
        let addr = masternodes
            .get(slot)
            .copied()
            .ok_or(ConsensusSidecarError::UnknownSignerSlot(slot))?;
        if !seen.insert(addr) {
            return Err(ConsensusSidecarError::DuplicateSignerAddress(addr));
        }
        if !verify_qc(slot, addr, sig, ecdsa_qc(i)) {
            return Err(ConsensusSidecarError::QcSignatureInvalid(slot));
        }
    }
    // the QC of the first V2 block certifies the V2 switch block (round 0): it has no voters, so a
    // chain that starts its sidecars there (`pqV06NativeBlock`) has an empty list, nothing to count
    let switch_qc = spec.xdpos.v2.as_ref().is_some_and(|v2| {
        let info = &extra.quorum_cert.proposed_block_info;
        info.number == v2.switch_block && info.round == 0
    });
    if seen.len() < min_quorum && !(switch_qc && seen.is_empty()) {
        return Err(ConsensusSidecarError::InsufficientQuorum {
            got: seen.len(),
            need: min_quorum,
        });
    }
    let seal_msg = v06_proposer_seal_digest(spec, header, extra, sidecar);
    let ecdsa_seal = sidecar.ecdsa.as_ref().map(|e| e.seal_sig.as_slice());
    if !verify_seal(&seal_msg, &sidecar.seal_sig, ecdsa_seal) {
        return Err(ConsensusSidecarError::SealSignatureInvalid);
    }
    Ok(())
}

fn decode_ecdsa_sig(
    buf: &mut &[u8],
) -> Result<[u8; xone_primitives::EXTRA_SEAL], ConsensusSidecarError> {
    let h = Header::decode(buf).map_err(|_| ConsensusSidecarError::Malformed)?;
    if h.list {
        return Err(ConsensusSidecarError::Malformed);
    }
    let bytes = buf
        .get(..h.payload_length)
        .ok_or(ConsensusSidecarError::Malformed)?;
    *buf = &buf[h.payload_length..];
    if bytes.len() != xone_primitives::EXTRA_SEAL {
        return Err(ConsensusSidecarError::BadEcdsaSignatureLength);
    }
    let mut out = [0u8; xone_primitives::EXTRA_SEAL];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn decode_ecdsa_sig_list(
    buf: &mut &[u8],
) -> Result<Vec<[u8; xone_primitives::EXTRA_SEAL]>, ConsensusSidecarError> {
    let h = Header::decode(buf).map_err(|_| ConsensusSidecarError::Malformed)?;
    if !h.list {
        return Err(ConsensusSidecarError::Malformed);
    }
    let mut payload = buf
        .get(..h.payload_length)
        .ok_or(ConsensusSidecarError::Malformed)?;
    *buf = &buf[h.payload_length..];
    let mut out = Vec::new();
    while !payload.is_empty() {
        out.push(decode_ecdsa_sig(&mut payload)?);
    }
    Ok(out)
}

/// Number of items in the RLP list at the front of `buf`, counted without decoding them.
fn count_list_items(buf: &[u8]) -> Result<usize, ConsensusSidecarError> {
    let mut p = buf;
    let h = Header::decode(&mut p).map_err(|_| ConsensusSidecarError::Malformed)?;
    if !h.list {
        return Err(ConsensusSidecarError::Malformed);
    }
    let mut payload = p
        .get(..h.payload_length)
        .ok_or(ConsensusSidecarError::Malformed)?;
    let mut count = 0usize;
    while !payload.is_empty() {
        let ih = Header::decode(&mut payload).map_err(|_| ConsensusSidecarError::Malformed)?;
        payload = payload
            .get(ih.payload_length..)
            .ok_or(ConsensusSidecarError::Malformed)?;
        count += 1;
        if count > MAX_SIDECAR_QC_SIGS {
            break;
        }
    }
    Ok(count)
}

/// One epoch proof carried in a WP v0.6 block body (at most one per block).
///
/// In the body RLP it is the optional last item, after `withdrawals`, encoded as
/// `rlp([epoch, proof_bytes])` and omitted when absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEpochProof {
    pub epoch: u64,
    pub proof_bytes: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlockEpochProofError {
    #[error("block body epoch proof is empty or exceeds 512 KiB")]
    BadSize,
    #[error("header epoch_proof_hash does not match block body proof")]
    HashMismatch,
    #[error("header commits to an epoch proof but block body carries none")]
    MissingBodyProof,
    #[error("block body carries an epoch proof but header epoch_proof_hash is absent or zero")]
    UnexpectedBodyProof,
    #[error("block carries more than one epoch proof")]
    MultipleProofs,
    #[error("v0.6 block omits epoch_proof_hash; it must be Some(0) when no proof is carried")]
    NonCanonicalAbsent,
    #[error("block body carries an epoch proof field before pqV06SidecarBlock")]
    BeforeFork,
}

impl BlockEpochProof {
    /// Commitment hash placed in `header.epoch_proof_hash`.
    pub fn proof_hash(&self) -> B256 {
        keccak256(&self.proof_bytes)
    }

    /// Validate a block's optional epoch proofs slice (0 or 1 proof) against `header.epoch_proof_hash`.
    pub fn validate_for_header(
        header: &xone_primitives::Header,
        body_proofs: &[BlockEpochProof],
    ) -> Result<Option<B256>, BlockEpochProofError> {
        if body_proofs.len() > 1 {
            return Err(BlockEpochProofError::MultipleProofs);
        }
        match (header.epoch_proof_hash, body_proofs.first()) {
            (None, None) => Ok(None),
            (Some(h), None) if h.is_zero() => Ok(None),
            (Some(_), None) => Err(BlockEpochProofError::MissingBodyProof),
            (None, Some(_)) => Err(BlockEpochProofError::UnexpectedBodyProof),
            (Some(h), Some(_)) if h.is_zero() => Err(BlockEpochProofError::UnexpectedBodyProof),
            (Some(expected), Some(proof)) => {
                if proof.proof_bytes.is_empty()
                    || proof.proof_bytes.len() > MAX_BODY_EPOCH_PROOF_BYTES
                {
                    return Err(BlockEpochProofError::BadSize);
                }
                let actual = proof.proof_hash();
                if actual != expected {
                    return Err(BlockEpochProofError::HashMismatch);
                }
                Ok(Some(actual))
            }
        }
    }
}

impl BlockEpochProof {
    /// Encode as `rlp([epoch, proof_bytes])`.
    pub fn encode_body_item(&self) -> Bytes {
        let mut inner = Vec::new();
        self.epoch.encode(&mut inner);
        self.proof_bytes.encode(&mut inner);
        let mut out = Vec::new();
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        Bytes::from(out)
    }

    /// Decode `rlp([epoch, proof_bytes])`, refusing empty or over 512 KiB proof bytes.
    pub fn decode_body_item(raw: &[u8]) -> Result<Self, BlockEpochProofError> {
        let mut p = raw;
        let h = Header::decode(&mut p).map_err(|_| BlockEpochProofError::BadSize)?;
        if !h.list || h.payload_length != p.len() {
            return Err(BlockEpochProofError::BadSize);
        }
        let epoch = u64::decode(&mut p).map_err(|_| BlockEpochProofError::BadSize)?;
        let proof_bytes = Bytes::decode(&mut p).map_err(|_| BlockEpochProofError::BadSize)?;
        if !p.is_empty() || proof_bytes.is_empty() || proof_bytes.len() > MAX_BODY_EPOCH_PROOF_BYTES
        {
            return Err(BlockEpochProofError::BadSize);
        }
        Ok(Self { epoch, proof_bytes })
    }

    /// [`Self::validate_for_header`] under the fork row. `v06_active` is whether
    /// `pqV06SidecarBlock` applies at the header's number. Before the fork no body proof and no
    /// `epoch_proof_hash` are allowed. From the fork, `epoch_proof_hash` must be present
    /// (`Some(0)` when no proof is carried), so there is one canonical encoding.
    pub fn validate_for_header_at(
        header: &xone_primitives::Header,
        body_proofs: &[BlockEpochProof],
        v06_active: bool,
    ) -> Result<Option<B256>, BlockEpochProofError> {
        if !v06_active {
            if !body_proofs.is_empty() {
                return Err(BlockEpochProofError::BeforeFork);
            }
            if header.epoch_proof_hash.is_some() {
                return Err(BlockEpochProofError::BeforeFork);
            }
            return Ok(None);
        }
        if header.epoch_proof_hash.is_none() {
            return Err(BlockEpochProofError::NonCanonicalAbsent);
        }
        Self::validate_for_header(header, body_proofs)
    }
}

/// On-chain epoch proof index: selects the oldest unproven epoch for block inclusion,
/// records committed proofs, and tracks which proved epochs are eligible for sidecar pruning.
#[derive(Clone, Debug, Default)]
pub struct EpochProofInclusionIndex {
    proved: BTreeMap<u64, (u64, B256)>,
    retention_epochs: u64,
}

impl EpochProofInclusionIndex {
    pub fn new(retention_epochs: u64) -> Self {
        Self {
            proved: BTreeMap::new(),
            retention_epochs,
        }
    }

    /// Select the oldest unproven epoch among `available_epochs` that is `< current_epoch`.
    pub fn select_oldest_unproven_epoch(
        &self,
        available_epochs: impl IntoIterator<Item = u64>,
        current_epoch: u64,
    ) -> Option<u64> {
        available_epochs
            .into_iter()
            .filter(|&e| e < current_epoch && !self.proved.contains_key(&e))
            .min()
    }

    /// Record that `epoch`'s proof was committed on-chain in `block_number`. The first record of
    /// an epoch is kept; a reorg that moves the proof to another block is not reflected.
    pub fn record_committed_proof(&mut self, epoch: u64, block_number: u64, proof_hash: B256) {
        self.proved
            .entry(epoch)
            .or_insert((block_number, proof_hash));
    }

    /// Look up the block number and proof hash that committed `epoch`.
    pub fn committed_proof(&self, epoch: u64) -> Option<(u64, B256)> {
        self.proved.get(&epoch).copied()
    }

    /// True if epoch already has a committed proof recorded on the canonical chain.
    pub fn is_proved(&self, epoch: u64) -> bool {
        self.proved.contains_key(&epoch)
    }

    /// Drop any proof records committed at blocks strictly above fork_block after a chain reorg
    /// so those epochs become eligible for re-inclusion and are not pruned prematurely.
    pub fn reorg_above(&mut self, fork_block: u64) -> Vec<u64> {
        let mut invalidated = Vec::new();
        self.proved.retain(|&epoch, &mut (block_number, _)| {
            if block_number > fork_block {
                invalidated.push(epoch);
                false
            } else {
                true
            }
        });
        invalidated
    }

    /// Proved epochs whose proof is committed in a block at or below `finalized_block` (the
    /// XDPoS committed block). Their proof can no longer be reorged out, so a non-archive node may
    /// drop their sidecars.
    pub fn final_proved_epochs(&self, finalized_block: u64) -> Vec<u64> {
        self.proved
            .iter()
            .filter(|(_, &(block, _))| block <= finalized_block)
            .map(|(&epoch, _)| epoch)
            .collect()
    }

    /// Return all proved epochs whose sidecars are eligible for pruning at `current_epoch`
    /// (i.e., `current_epoch >= epoch + retention_epochs`).
    pub fn prunable_proved_epochs(&self, current_epoch: u64) -> Vec<u64> {
        let Some(cutoff) = current_epoch.checked_sub(self.retention_epochs) else {
            return Vec::new();
        };
        self.proved
            .keys()
            .copied()
            .filter(|&e| e <= cutoff)
            .collect()
    }
}

/// Magic prefix identifying a WP v0.6 ephemeral TC sidecar payload inside a `0xe5` frame.
pub const TC_SIDECAR_MAGIC: &[u8; 8] = b"XONETC06";
/// Magic prefix identifying a WP v0.6 `GetCertByHash` request inside a `0xec` frame.
pub const CERT_REQ_MAGIC: &[u8; 8] = b"XONECQ06";
/// Magic prefix identifying a WP v0.6 `CertByHashMsg` response inside a `0xe5` frame.
pub const CERT_RESP_MAGIC: &[u8; 8] = b"XONECR06";
/// Magic prefix identifying one chunk of a `CertByHashMsg` larger than one `0xe5` frame.
pub const CERT_CHUNK_MAGIC: &[u8; 8] = b"XONECC06";
/// Maximum encoded/decoded size of one `TcSidecarPayload`: one `0xe5` frame. A larger TC is fetched by hash.
pub const MAX_TC_SIDECAR_BYTES: usize = MAX_SIDECAR_FRAME_BYTES;
/// Maximum byte size of a fetched QC/TC certificate payload (1 MiB): what the chunks of one answer carry.
#[allow(clippy::as_conversions)]
pub const MAX_CERT_FETCH_BYTES: usize = MAX_SIDECAR_CHUNKS as usize * MAX_SIDECAR_CHUNK_BYTES;
/// Maximum bytes of one certificate cache.
pub const MAX_CERT_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum concurrent in-flight certificate fetches for hash-referenced `SyncInfoRef`.
pub const MAX_INFLIGHT_CERT_FETCHES: usize = 32;
/// Logical ticks before a missing-certificate fetch times out without stalling consensus. A new chunk
/// starts the wait again, up to [`MAX_CERT_FETCH_TICKS`].
pub const CERT_FETCH_TIMEOUT_TICKS: u64 = 4;
/// Logical ticks one certificate fetch may take in all, whatever chunks arrive.
pub const MAX_CERT_FETCH_TICKS: u64 = 12;

const _: () = {
    assert!(MAX_CERT_FETCH_BYTES >= xone_primitives::MAX_SIGNER_SLOTS * MAX_CERT_SIG_ITEM + 128);
    assert!(MAX_CERT_FETCH_BYTES <= MAX_CERT_CACHE_BYTES);
    assert!(MAX_SIDECAR_CHUNK_BYTES + CERT_CHUNK_FRAMING <= MAX_SIDECAR_FRAME_BYTES);
};
const MAX_CERT_SIG_ITEM: usize = xone_primitives::pq_limits::BACKUP_SLH128S.sig_len + 3;
const CERT_CHUNK_FRAMING: usize = 8 + 4 + 9 + 1 + 33 + 1 + 1 + 4;

/// WP v0.6 section 5.4 ephemeral timeout certificate sidecar payload.
///
/// Verified via [`Self::verify_and_drop`] and immediately discarded: TC signatures are never
/// retained in [`SidecarStore`] and never covered by epoch proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcSidecarPayload {
    pub round: u64,
    pub gap_number: u64,
    pub tc_hash: B256,
    pub signer_bitmap: [u8; xone_primitives::SIGNER_BITMAP_BYTES],
    pub tc_sigs: Vec<Bytes>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TcSidecarError {
    #[error("TC sidecar payload exceeds one 0xe5 frame")]
    TooLarge,
    #[error("malformed TC sidecar payload")]
    Malformed,
    #[error("TC sidecar has too many signatures")]
    TooManySignatures,
    #[error("TC sidecar signer bitmap sets reserved bits above slot 107")]
    InvalidBitmap,
    #[error("TC sidecar signature count does not match signer bitmap")]
    BitmapCountMismatch,
    #[error("TC sidecar tc_hash does not match computed commitment")]
    HashMismatch,
    #[error("TC sidecar failed cryptographic verification")]
    VerificationFailed,
}

impl TcSidecarPayload {
    /// Encode as `"XONETC06" || rlp([round, gap_number, tc_hash, signer_bitmap, tc_sigs])`.
    pub fn encode(&self) -> Result<Bytes, TcSidecarError> {
        if self.tc_sigs.len() > MAX_SIDECAR_QC_SIGS {
            return Err(TcSidecarError::TooManySignatures);
        }
        xone_primitives::validate_signer_bitmap(&self.signer_bitmap)
            .map_err(|_| TcSidecarError::InvalidBitmap)?;
        let mut inner = Vec::new();
        self.round.encode(&mut inner);
        self.gap_number.encode(&mut inner);
        self.tc_hash.encode(&mut inner);
        self.signer_bitmap.encode(&mut inner);
        self.tc_sigs.encode(&mut inner);

        let mut out = Vec::with_capacity(TC_SIDECAR_MAGIC.len() + inner.len() + 9);
        out.extend_from_slice(TC_SIDECAR_MAGIC);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        if out.len() > MAX_TC_SIDECAR_BYTES {
            return Err(TcSidecarError::TooLarge);
        }
        Ok(Bytes::from(out))
    }

    /// Strictly decode `TcSidecarPayload`, enforcing size and bitmap bounds before allocation.
    pub fn decode(raw: &[u8]) -> Result<Self, TcSidecarError> {
        if raw.len() > MAX_TC_SIDECAR_BYTES {
            return Err(TcSidecarError::TooLarge);
        }
        let mut rest = raw
            .strip_prefix(TC_SIDECAR_MAGIC)
            .ok_or(TcSidecarError::Malformed)?;
        let h = Header::decode(&mut rest).map_err(|_| TcSidecarError::Malformed)?;
        if !h.list || h.payload_length != rest.len() {
            return Err(TcSidecarError::Malformed);
        }
        let round = u64::decode(&mut rest).map_err(|_| TcSidecarError::Malformed)?;
        let gap_number = u64::decode(&mut rest).map_err(|_| TcSidecarError::Malformed)?;
        let tc_hash = B256::decode(&mut rest).map_err(|_| TcSidecarError::Malformed)?;
        let signer_bitmap = <[u8; xone_primitives::SIGNER_BITMAP_BYTES]>::decode(&mut rest)
            .map_err(|_| TcSidecarError::Malformed)?;
        let tc_sigs = Vec::<Bytes>::decode(&mut rest).map_err(|_| TcSidecarError::Malformed)?;
        if !rest.is_empty() {
            return Err(TcSidecarError::Malformed);
        }
        if tc_sigs.len() > MAX_SIDECAR_QC_SIGS {
            return Err(TcSidecarError::TooManySignatures);
        }
        xone_primitives::validate_signer_bitmap(&signer_bitmap)
            .map_err(|_| TcSidecarError::InvalidBitmap)?;
        Ok(Self {
            round,
            gap_number,
            tc_hash,
            signer_bitmap,
            tc_sigs,
        })
    }

    /// Verify the TC sidecar's bitmap, commitment, and signatures, then consume and drop `self`
    /// so TC signatures are never retained after verification.
    pub fn verify_and_drop(
        self,
        verify_sigs: impl FnOnce(
            u64,
            u64,
            &[u8; xone_primitives::SIGNER_BITMAP_BYTES],
            &[Bytes],
        ) -> bool,
    ) -> Result<(u64, B256), TcSidecarError> {
        xone_primitives::validate_signer_bitmap(&self.signer_bitmap)
            .map_err(|_| TcSidecarError::InvalidBitmap)?;
        if self.tc_sigs.len() != xone_primitives::signer_bitmap_count(&self.signer_bitmap) {
            return Err(TcSidecarError::BitmapCountMismatch);
        }
        let computed =
            xone_primitives::compute_tc_sigs_root(self.round, self.gap_number, &self.tc_sigs);
        if computed != self.tc_hash {
            return Err(TcSidecarError::HashMismatch);
        }
        if !verify_sigs(
            self.round,
            self.gap_number,
            &self.signer_bitmap,
            &self.tc_sigs,
        ) {
            return Err(TcSidecarError::VerificationFailed);
        }
        let out = (self.round, self.tc_hash);
        drop(self);
        Ok(out)
    }
}

/// Kind of certificate referenced by a WP v0.6 `SyncInfoRef`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CertKind {
    Qc,
    Tc,
}

/// Bounded request for a missing certificate referenced in `SyncInfoRef`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetCertByHash {
    pub request_id: u64,
    pub kind: CertKind,
    pub cert_hash: B256,
}

/// Bounded response carrying a requested certificate payload (or `None` if the peer lacks it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertByHashMsg {
    pub request_id: u64,
    pub kind: CertKind,
    pub cert_hash: B256,
    pub payload: Option<Bytes>,
}

/// One chunk of a [`CertByHashMsg`] whose payload does not fit one `0xe5` frame. Every chunk but the last
/// carries [`MAX_SIDECAR_CHUNK_BYTES`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertChunkMsg {
    pub request_id: u64,
    pub kind: CertKind,
    pub cert_hash: B256,
    pub index: u8,
    pub count: u8,
    pub payload: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CertFetchError {
    #[error("certificate hash is zero")]
    ZeroHash,
    #[error("certificate payload exceeds the 1 MiB cap")]
    TooLarge,
    #[error("malformed certificate fetch message")]
    Malformed,
    #[error("unsolicited or unknown certificate response")]
    UnknownResponse,
    #[error("certificate response payload hash does not match requested cert_hash")]
    HashMismatch,
}

impl CertKind {
    fn to_byte(self) -> u8 {
        match self {
            Self::Qc => 0,
            Self::Tc => 1,
        }
    }

    fn from_byte(b: u8) -> Result<Self, CertFetchError> {
        match b {
            0 => Ok(Self::Qc),
            1 => Ok(Self::Tc),
            _ => Err(CertFetchError::Malformed),
        }
    }
}

impl GetCertByHash {
    /// Encode as `CERT_REQ_MAGIC || rlp([request_id, kind, cert_hash])` (<= 128 B).
    pub fn encode(&self) -> Vec<u8> {
        let mut inner = Vec::with_capacity(48);
        self.request_id.encode(&mut inner);
        self.kind.to_byte().encode(&mut inner);
        self.cert_hash.encode(&mut inner);
        let mut out = Vec::with_capacity(CERT_REQ_MAGIC.len() + inner.len() + 4);
        out.extend_from_slice(CERT_REQ_MAGIC);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    }

    /// Decode a bounded `GetCertByHash` request, rejecting oversized or malformed payloads.
    pub fn decode(raw: &[u8]) -> Result<Self, CertFetchError> {
        if raw.len() > 128 {
            return Err(CertFetchError::TooLarge);
        }
        let Some(mut rest) = raw.strip_prefix(CERT_REQ_MAGIC) else {
            return Err(CertFetchError::Malformed);
        };
        let hdr = Header::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?;
        if !hdr.list || rest.len() != hdr.payload_length {
            return Err(CertFetchError::Malformed);
        }
        let request_id = u64::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?;
        let kind =
            CertKind::from_byte(u8::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?)?;
        let cert_hash = B256::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?;
        if !rest.is_empty() {
            return Err(CertFetchError::Malformed);
        }
        if cert_hash.is_zero() {
            return Err(CertFetchError::ZeroHash);
        }
        Ok(Self {
            request_id,
            kind,
            cert_hash,
        })
    }
}

impl CertChunkMsg {
    fn check(&self) -> Result<(), CertFetchError> {
        let len = self.payload.len();
        let last = self.index.checked_add(1) == Some(self.count);
        if self.cert_hash.is_zero() {
            return Err(CertFetchError::ZeroHash);
        }
        if self.count < 2
            || u16::from(self.count) > MAX_SIDECAR_CHUNKS
            || self.index >= self.count
            || len == 0
            || len > MAX_SIDECAR_CHUNK_BYTES
            || (!last && len != MAX_SIDECAR_CHUNK_BYTES)
        {
            return Err(CertFetchError::Malformed);
        }
        Ok(())
    }

    /// Encode as `CERT_CHUNK_MAGIC || rlp([request_id, kind, cert_hash, index, count, payload])`.
    pub fn encode(&self) -> Vec<u8> {
        let mut inner = Vec::with_capacity(self.payload.len() + 64);
        self.request_id.encode(&mut inner);
        self.kind.to_byte().encode(&mut inner);
        self.cert_hash.encode(&mut inner);
        self.index.encode(&mut inner);
        self.count.encode(&mut inner);
        self.payload.encode(&mut inner);
        let mut out = Vec::with_capacity(CERT_CHUNK_MAGIC.len() + inner.len() + 8);
        out.extend_from_slice(CERT_CHUNK_MAGIC);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, CertFetchError> {
        if raw.len() > MAX_SIDECAR_FRAME_BYTES {
            return Err(CertFetchError::TooLarge);
        }
        let malformed = |_| CertFetchError::Malformed;
        let mut rest = raw
            .strip_prefix(CERT_CHUNK_MAGIC)
            .ok_or(CertFetchError::Malformed)?;
        let hdr = Header::decode(&mut rest).map_err(malformed)?;
        if !hdr.list || rest.len() != hdr.payload_length {
            return Err(CertFetchError::Malformed);
        }
        let msg = Self {
            request_id: u64::decode(&mut rest).map_err(malformed)?,
            kind: CertKind::from_byte(u8::decode(&mut rest).map_err(malformed)?)?,
            cert_hash: B256::decode(&mut rest).map_err(malformed)?,
            index: u8::decode(&mut rest).map_err(malformed)?,
            count: u8::decode(&mut rest).map_err(malformed)?,
            payload: Bytes::decode(&mut rest).map_err(malformed)?,
        };
        if !rest.is_empty() {
            return Err(CertFetchError::Malformed);
        }
        msg.check()?;
        Ok(msg)
    }
}

impl CertByHashMsg {
    /// The `0xe5` bodies of this answer: [`Self::encode`] when it fits one frame, else one
    /// [`CertChunkMsg`] for each [`MAX_SIDECAR_CHUNK_BYTES`] of the payload.
    pub fn encode_frames(&self) -> Result<Vec<Vec<u8>>, CertFetchError> {
        let whole = self.encode()?;
        let Some(payload) = self
            .payload
            .as_ref()
            .filter(|_| whole.len() > MAX_SIDECAR_FRAME_BYTES)
        else {
            return Ok(vec![whole]);
        };
        let parts = payload.chunks(MAX_SIDECAR_CHUNK_BYTES);
        let count = u8::try_from(parts.len()).map_err(|_| CertFetchError::TooLarge)?;
        Ok((0..count)
            .zip(parts)
            .map(|(index, part)| {
                CertChunkMsg {
                    request_id: self.request_id,
                    kind: self.kind,
                    cert_hash: self.cert_hash,
                    index,
                    count,
                    payload: Bytes::copy_from_slice(part),
                }
                .encode()
            })
            .collect())
    }

    /// Encode as `CERT_RESP_MAGIC || rlp([request_id, kind, cert_hash, payload_or_empty])`.
    pub fn encode(&self) -> Result<Vec<u8>, CertFetchError> {
        if let Some(p) = &self.payload {
            if p.is_empty() || p.len() > MAX_CERT_FETCH_BYTES {
                return Err(CertFetchError::TooLarge);
            }
        }
        let body: &[u8] = self.payload.as_ref().map_or(&[], |v| v.as_ref());
        let mut inner = Vec::with_capacity(64 + body.len());
        self.request_id.encode(&mut inner);
        self.kind.to_byte().encode(&mut inner);
        self.cert_hash.encode(&mut inner);
        Bytes::copy_from_slice(body).encode(&mut inner);
        let mut out = Vec::with_capacity(CERT_RESP_MAGIC.len() + inner.len() + 8);
        out.extend_from_slice(CERT_RESP_MAGIC);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        Ok(out)
    }

    /// Decode a bounded `CertByHashMsg` response, rejecting oversized or malformed payloads.
    pub fn decode(raw: &[u8]) -> Result<Self, CertFetchError> {
        if raw.len() > MAX_CERT_FETCH_BYTES + 128 {
            return Err(CertFetchError::TooLarge);
        }
        let Some(mut rest) = raw.strip_prefix(CERT_RESP_MAGIC) else {
            return Err(CertFetchError::Malformed);
        };
        let hdr = Header::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?;
        if !hdr.list || rest.len() != hdr.payload_length {
            return Err(CertFetchError::Malformed);
        }
        let request_id = u64::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?;
        let kind =
            CertKind::from_byte(u8::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?)?;
        let cert_hash = B256::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?;
        let bytes = Bytes::decode(&mut rest).map_err(|_| CertFetchError::Malformed)?;
        if !rest.is_empty() {
            return Err(CertFetchError::Malformed);
        }
        if cert_hash.is_zero() {
            return Err(CertFetchError::ZeroHash);
        }
        if bytes.len() > MAX_CERT_FETCH_BYTES {
            return Err(CertFetchError::TooLarge);
        }
        let payload = if bytes.is_empty() { None } else { Some(bytes) };
        Ok(Self {
            request_id,
            kind,
            cert_hash,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seal proof row is inert by default; once active it binds `epoch_proof_hash`.
    #[test]
    fn v06_seal_binds_the_epoch_proof_hash_only_from_its_row() {
        let mut spec = xone_chainspec::devnet();
        let d = B256::repeat_byte(7);
        let mut h = xone_primitives::Header {
            number: 10,
            epoch_proof_hash: Some(B256::repeat_byte(1)),
            ..Default::default()
        };
        assert_eq!(v06_seal_binds_proof(&spec, &h, d), d);
        spec.pq_v06_seal_proof_block = xone_chainspec::ForkBlock::At(10);
        let bound = v06_seal_binds_proof(&spec, &h, d);
        assert_ne!(bound, d);
        h.epoch_proof_hash = Some(B256::ZERO);
        assert_ne!(v06_seal_binds_proof(&spec, &h, d), bound);
        h.number = 9;
        assert_eq!(v06_seal_binds_proof(&spec, &h, d), d);
    }

    fn chunk(epoch: u64, h: u8, idx: u16, count: u16) -> SidecarChunk {
        SidecarChunk {
            epoch,
            block_hash: B256::repeat_byte(h),
            scheme_id: 0x0006,
            chunk_index: idx,
            chunk_count: count,
            payload: Bytes::from(vec![h ^ u8::try_from(idx).unwrap_or(0); 300]),
        }
    }

    #[test]
    fn settle_keeps_the_variant_that_matches_and_frees_the_others() {
        let key = |c: &SidecarChunk| (c.epoch, c.block_hash);
        let (bad, mut good) = (chunk(1, 0x11, 0, 1), chunk(1, 0x11, 0, 1));
        good.payload = Bytes::from(vec![7; 200]);
        let (e, h) = key(&good);
        let is_good = |raw: &[u8]| raw == good.payload.as_ref();
        let mut s = SidecarStore::default();
        assert_eq!(s.settle(e, h, is_good), None);
        // a complete one that fails is dropped, so its key and its peer's budget are free again
        s.insert_from(Some(1), bad.clone()).unwrap();
        assert_eq!(s.settle(e, h, is_good), Some(false));
        assert_eq!((s.len(), s.total_bytes(), s.peer_bytes(1)), (0, 0, 0));
        // an incomplete one stays
        s.insert_from(Some(1), chunk(1, 0x11, 0, 2)).unwrap();
        assert_eq!(s.settle(e, h, is_good), None);
        s.insert_from(Some(2), bad).unwrap();
        s.insert_from(Some(3), good.clone()).unwrap();
        assert_eq!(s.get(e, h), None);
        assert_eq!(s.settle(e, h, is_good), Some(true));
        assert_eq!(s.get(e, h), Some(good.payload.clone()));
        assert_eq!((s.variants_of(e, h), s.total_bytes()), (1, 200));
        // Verified settled sidecars release the delivering peer's unverified-chunk budget while
        // total_bytes still accounts for the stored payload.
        assert_eq!((s.peer_bytes(2), s.peer_bytes(3)), (0, 0));
    }

    #[test]
    fn settle_releases_peer_bytes_so_honest_peer_never_hits_per_peer_cap() {
        // 1 KiB per-peer cap, 16 KiB total cap; one peer delivers 12 valid 256 B sidecars (3 KiB).
        let mut s = SidecarStore::with_byte_budgets(10, 1024, 16 * 1024, 1024);
        for i in 0..12u8 {
            let mut c = chunk(18 + u64::from(i / 4), i.wrapping_add(1), 0, 1);
            c.payload = Bytes::from(vec![i; 256]);
            assert_eq!(
                s.insert_from(Some(7), c.clone()),
                Ok(InsertOutcome::Complete),
                "honest peer wedged on block {i}"
            );
            assert_eq!(
                s.settle(c.epoch, c.block_hash, |raw| raw == c.payload.as_ref()),
                Some(true)
            );
            assert_eq!(s.peer_bytes(7), 0);
        }
        assert_eq!(s.total_bytes(), 12 * 256);

        // Unverified / incomplete chunks from a peer still hit the 1 KiB per-peer cap.
        for i in 0..4u8 {
            let mut c = chunk(30, 100 + i, 0, 2);
            c.payload = Bytes::from(vec![0xaa; 256]);
            assert_eq!(s.insert_from(Some(9), c), Ok(InsertOutcome::Partial));
        }
        assert_eq!(s.peer_bytes(9), 1024);
        assert_eq!(s.peer_bytes_total(), 1024);
        let mut extra = chunk(30, 200, 0, 2);
        extra.payload = Bytes::from(vec![0xaa; 256]);
        assert_eq!(
            s.insert_from(Some(9), extra),
            Err(SidecarError::BudgetExceeded)
        );
    }

    #[test]
    fn evict_oldest_settled_unblocks_non_archive_live_tip_past_store_cap() {
        let mut s = SidecarStore::with_byte_budgets(10, 4, 1024, 1024);
        for i in 0..4u8 {
            let mut c = chunk(18 + u64::from(i), i + 1, 0, 1);
            c.payload = Bytes::from(vec![i; 256]);
            assert_eq!(s.insert(c), Ok(InsertOutcome::Complete));
        }
        let mut live = chunk(22, 99, 0, 1);
        live.payload = Bytes::from(vec![99; 256]);
        assert_eq!(s.insert(live.clone()), Err(SidecarError::StoreFull));

        assert_eq!(
            s.evict_oldest_settled(live.block_hash, live.payload.len()),
            1
        );
        assert_eq!(s.get(18, B256::repeat_byte(1)), None);
        assert!(s.get(19, B256::repeat_byte(2)).is_some());
        assert_eq!(s.insert(live.clone()), Ok(InsertOutcome::Complete));
        assert_eq!(s.get(22, live.block_hash), Some(live.payload));
        assert_eq!(s.evictions(), [1, 0, 0]);
        assert_eq!(s.prune_proved_epochs(&[19]), 1);
        s.record_proof_commit(20, 21);
        assert_eq!(s.prune(40), 1);
        assert_eq!(s.evictions(), [1, 1, 1]);

        // Archive stores never drop sidecars here.
        let mut arch = SidecarStore::with_byte_budgets(10, 4, 1024, 1024).with_archive(true);
        let mut a = chunk(18, 1, 0, 1);
        a.payload = Bytes::from(vec![1; 256]);
        arch.insert(a).unwrap();
        assert_eq!(arch.evict_oldest_settled(B256::repeat_byte(99), 2048), 0);
        assert!(arch.get(18, B256::repeat_byte(1)).is_some());
    }

    #[test]
    fn round_trip_encode_decode() {
        for (i, n) in [(0u16, 1u16), (1, 3), (7, 8)] {
            let c = chunk(42, 0x11, i, n);
            let enc = c.encode().unwrap();
            assert_eq!(SidecarChunk::decode(&enc).unwrap(), c);
        }
        let mut big = chunk(1, 2, 0, 1);
        big.payload = Bytes::from(vec![7u8; MAX_SIDECAR_CHUNK_BYTES]);
        let enc = big.encode().unwrap();
        assert!(enc.len() <= MAX_SIDECAR_FRAME_BYTES);
        assert_eq!(SidecarChunk::decode(&enc).unwrap(), big);
    }

    fn raw_list(items: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for i in items {
            inner.extend_from_slice(i);
        }
        let mut out = Vec::new();
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    }

    fn enc_of<T: Encodable>(v: T) -> Vec<u8> {
        let mut b = Vec::new();
        v.encode(&mut b);
        b
    }

    #[test]
    fn malformed_and_oversize_frames_fail_closed() {
        let good = chunk(5, 9, 0, 2).encode().unwrap();
        // truncated
        assert!(SidecarChunk::decode(&good[..good.len() - 1]).is_err());
        // trailing bytes
        let mut t = good.clone();
        t.push(0);
        assert!(matches!(
            SidecarChunk::decode(&t),
            Err(SidecarError::Malformed | SidecarError::Trailing)
        ));
        // oversize body rejected before decode
        assert_eq!(
            SidecarChunk::decode(&vec![0u8; MAX_SIDECAR_FRAME_BYTES + 1]),
            Err(SidecarError::TooLarge)
        );
        let base = |v: u8, scheme: u16, idx: u16, count: u16, payload: Vec<u8>| {
            raw_list(&[
                enc_of(v),
                enc_of(5u64),
                enc_of(B256::repeat_byte(9)),
                enc_of(scheme),
                enc_of(idx),
                enc_of(count),
                enc_of(Bytes::from(payload)),
            ])
        };
        assert_eq!(
            SidecarChunk::decode(&base(2, 6, 0, 2, vec![1])),
            Err(SidecarError::BadVersion)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 0, 0, 2, vec![1])),
            Err(SidecarError::BadScheme)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 2, 2, vec![1])),
            Err(SidecarError::BadChunk)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 0, vec![1])),
            Err(SidecarError::BadChunk)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 9, vec![1])),
            Err(SidecarError::BadChunk)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 2, vec![])),
            Err(SidecarError::EmptyPayload)
        );
        assert_eq!(
            SidecarChunk::decode(&base(1, 6, 0, 2, vec![1; MAX_SIDECAR_CHUNK_BYTES + 1])),
            Err(SidecarError::TooLarge)
        );
        // extra list item
        let extra = vec![
            enc_of(1u8),
            enc_of(5u64),
            enc_of(B256::repeat_byte(9)),
            enc_of(6u16),
            enc_of(0u16),
            enc_of(2u16),
            enc_of(Bytes::from(vec![1u8])),
            enc_of(0u8),
        ];
        let extra_frame = raw_list(&extra);
        assert_eq!(
            SidecarChunk::decode(&extra_frame),
            Err(SidecarError::Trailing)
        );
        // non-canonical integer (epoch 5 encoded with a leading zero)
        let noncanon = raw_list(&[
            enc_of(1u8),
            vec![0x82, 0x00, 0x05],
            enc_of(B256::repeat_byte(9)),
            enc_of(6u16),
            enc_of(0u16),
            enc_of(2u16),
            enc_of(Bytes::from(vec![1u8])),
        ]);
        assert!(SidecarChunk::decode(&noncanon).is_err());
    }

    #[test]
    fn store_reassembles_and_rejects_duplicates_and_conflicts() {
        let mut s = SidecarStore::default();
        assert_eq!(s.insert(chunk(3, 1, 1, 2)), Ok(InsertOutcome::Partial));
        assert_eq!(s.get(3, B256::repeat_byte(1)), None);
        assert_eq!(
            s.insert(chunk(3, 1, 1, 2)),
            Err(SidecarError::DuplicateChunk)
        );
        // chunks that disagree on chunk_count or scheme_id are kept as competing variants
        // instead of being refused; the key stays one entry
        let mut conflict = chunk(3, 1, 0, 3);
        conflict.chunk_count = 3;
        assert_eq!(s.insert(conflict), Ok(InsertOutcome::Partial));
        let mut scheme = chunk(3, 1, 0, 2);
        scheme.scheme_id = 2;
        assert_eq!(s.insert(scheme), Ok(InsertOutcome::Partial));
        assert_eq!(s.variants_of(3, B256::repeat_byte(1)), 3);
        assert_eq!(s.insert(chunk(3, 1, 0, 2)), Ok(InsertOutcome::Complete));
        // one complete variant and two incomplete competitors: settled
        assert!(s.is_complete(3, B256::repeat_byte(1)));
        let mut expect = chunk(3, 1, 0, 2).payload.to_vec();
        expect.extend_from_slice(&chunk(3, 1, 1, 2).payload);
        assert_eq!(s.get(3, B256::repeat_byte(1)), Some(Bytes::from(expect)));
        assert_eq!(s.epochs_of(B256::repeat_byte(1)), vec![3]);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn store_entry_cap_is_enforced() {
        let mut s = SidecarStore::new(10, 2);
        assert!(s.insert(chunk(1, 1, 0, 1)).is_ok());
        assert!(s.insert(chunk(1, 2, 0, 1)).is_ok());
        assert_eq!(s.insert(chunk(1, 3, 0, 1)), Err(SidecarError::StoreFull));
        // existing entries still accept nothing new but are not evicted
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn ten_epoch_retention_boundary_and_idempotent_prune() {
        let mut s = SidecarStore::default();
        for e in 0..=25u64 {
            s.insert(chunk(e, u8::try_from(e).unwrap_or(0), 0, 1))
                .unwrap();
            // every epoch proved in the next epoch
            s.record_proof_commit(e, e + 1);
        }
        // current 20: floor 10, ceiling 21; epoch 10 (e-10) and 21 (e+1) kept,
        // epoch 9 (e-11) and epoch 22 (e+2) pruned
        assert_eq!(s.prune(20), 14);
        assert!(s.get(10, B256::repeat_byte(10)).is_some());
        assert!(s.get(9, B256::repeat_byte(9)).is_none());
        assert!(s.get(21, B256::repeat_byte(21)).is_some());
        assert!(s.get(22, B256::repeat_byte(22)).is_none());
        assert_eq!(s.prune(20), 0);
        assert_eq!(s.len(), 12);
        // what is left (epochs 10..=21) is above the ceiling of current 5 and is pruned;
        // a fresh store keeps epochs 0..=6 at current 5 (saturating floor)
        assert_eq!(s.prune(5), 12);
        assert_eq!(s.len(), 0);
        let mut early = SidecarStore::default();
        for e in 0..=8u64 {
            early
                .insert(chunk(e, u8::try_from(e).unwrap_or(0), 0, 1))
                .unwrap();
        }
        assert_eq!(early.prune(5), 2);
        assert!(early.get(6, B256::repeat_byte(6)).is_some());
        assert!(early.get(7, B256::repeat_byte(7)).is_none());
    }

    #[test]
    fn byte_budgets_bound_total_and_per_peer_memory_and_prune_frees_them() {
        let mut s = SidecarStore::with_byte_budgets(10, 1024, 1000, 600);
        let mk = |epoch: u64, h: u8| SidecarChunk {
            epoch,
            block_hash: B256::repeat_byte(h),
            scheme_id: 6,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from(vec![h; 300]),
        };
        assert_eq!(
            s.insert_from(Some(1), mk(1, 1)),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(
            s.insert_from(Some(1), mk(1, 2)),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.peer_bytes(1), 600);
        assert_eq!(s.total_bytes(), 600);
        // Peer 1 hits its 600 B per-peer cap
        assert_eq!(
            s.insert_from(Some(1), mk(1, 3)),
            Err(SidecarError::BudgetExceeded)
        );
        // Peer 2 can still store 300 B (total 900 <= 1000)
        assert_eq!(
            s.insert_from(Some(2), mk(1, 3)),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.total_bytes(), 900);
        // Peer 2 cannot exceed total 1000 B cap
        assert_eq!(
            s.insert_from(Some(2), mk(1, 4)),
            Err(SidecarError::BudgetExceeded)
        );
        // Pruning releases both total and per-peer byte budgets
        s.record_proof_commit(1, 2);
        assert_eq!(s.prune(20), 3);
        assert_eq!(s.total_bytes(), 0);
        assert_eq!(s.peer_bytes(1), 0);
        assert_eq!(s.peer_bytes(2), 0);
    }

    #[test]
    fn hunt_6299_prune_drops_far_future_entries_and_frees_their_bytes() {
        let mut s = SidecarStore::default();
        s.insert(chunk(5, 1, 0, 1)).unwrap();
        s.insert(chunk(6, 2, 0, 1)).unwrap();
        let before = s.total_bytes();
        s.insert(chunk(u64::MAX, 3, 0, 1)).unwrap();
        s.insert(chunk(u64::MAX - 1, 4, 0, 1)).unwrap();
        assert!(s.total_bytes() > before);
        assert_eq!(s.len(), 4);
        assert_eq!(s.prune(5), 2);
        assert_eq!(s.len(), 2);
        assert_eq!(s.total_bytes(), before);
        assert!(s.get(6, B256::repeat_byte(2)).is_some());
    }

    #[test]
    fn hunt_6299_first_writer_does_not_lock_a_key_and_one_peer_opens_one_variant() {
        let mut s = SidecarStore::default();
        let h = B256::repeat_byte(1);
        // peer 1 writes a one-chunk sidecar with a junk payload first
        let mut junk = chunk(3, 1, 0, 1);
        junk.payload = Bytes::from(vec![0xAB; 10]);
        assert_eq!(
            s.insert_from(Some(1), junk.clone()),
            Ok(InsertOutcome::Complete)
        );
        assert!(s.get(3, h).is_some());
        // the real chunk from peer 2 has the same index but other bytes: kept beside it
        let real = chunk(3, 1, 0, 1);
        assert_eq!(
            s.insert_from(Some(2), real.clone()),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.variants_of(3, h), 2);
        // disputed: two complete variants, so nothing is served as the sidecar
        assert_eq!(s.get(3, h), None);
        assert!(!s.is_complete(3, h));
        // exact repeats are still duplicates
        assert_eq!(
            s.insert_from(Some(3), real),
            Err(SidecarError::DuplicateChunk)
        );
        assert_eq!(
            s.insert_from(Some(3), junk),
            Err(SidecarError::DuplicateChunk)
        );
        // peer 1 cannot open more variants of the same key
        let mut junk2 = chunk(3, 1, 0, 1);
        junk2.payload = Bytes::from(vec![0xCD; 10]);
        assert_eq!(
            s.insert_from(Some(1), junk2.clone()),
            Err(SidecarError::Conflict)
        );
        // other peers can, up to MAX_SIDECAR_VARIANTS
        junk2.payload = Bytes::from(vec![0xCE; 10]);
        assert_eq!(
            s.insert_from(Some(4), junk2.clone()),
            Ok(InsertOutcome::Complete)
        );
        junk2.payload = Bytes::from(vec![0xCF; 10]);
        assert_eq!(
            s.insert_from(Some(5), junk2.clone()),
            Ok(InsertOutcome::Complete)
        );
        assert_eq!(s.variants_of(3, h), MAX_SIDECAR_VARIANTS);
        junk2.payload = Bytes::from(vec![0xD0; 10]);
        assert_eq!(s.insert_from(Some(6), junk2), Err(SidecarError::Conflict));
        assert_eq!(s.len(), 1);
        // pruning the key releases every variant's bytes
        assert!(s.total_bytes() > 0);
        s.record_proof_commit(3, 4);
        assert_eq!(s.prune(30), 1);
        assert_eq!(s.total_bytes(), 0);
        assert_eq!(s.peer_bytes(1), 0);
    }

    #[test]
    fn hunt_h75_variant_routing_does_not_serve_forged_variant_as_settled() {
        let mut s = SidecarStore::default();
        let h = B256::repeat_byte(1);
        let honest0 = chunk(3, 1, 0, 2);
        let honest1 = chunk(3, 1, 1, 2);
        let mut junk0 = chunk(3, 1, 0, 2);
        junk0.payload = Bytes::from(vec![0xEE; 10]);

        // Attacker (peer 1) sends one forged chunk; honest peer 2 sends the real sidecar.
        s.insert_from(Some(1), junk0.clone()).unwrap();
        let r0 = s.insert_from(Some(2), honest0.clone());
        assert_eq!(r0, Ok(InsertOutcome::Partial));
        let r1 = s.insert_from(Some(2), honest1.clone());
        assert_eq!(r1, Ok(InsertOutcome::Complete));
        // A second honest relayer (peer 3) re-sending chunk 1 is a duplicate because every
        // accepting variant (including the honest one) already received chunk 1.
        assert_eq!(
            s.insert_from(Some(3), honest1.clone()),
            Err(SidecarError::DuplicateChunk)
        );
        assert_eq!(s.variants_of(3, h), 2);
        // Key is disputed: never serve junk0 || honest1 as the settled sidecar.
        assert!(!s.is_complete(3, h));
        assert_eq!(s.get(3, h), None);
        // Both variants received honest1 and byte accounting stays consistent through prune.
        s.record_proof_commit(3, 4);
        assert_eq!(
            s.total_bytes(),
            junk0.payload.len() + honest0.payload.len() + 2 * honest1.payload.len()
        );
        assert_eq!(s.prune(30), 1);
        assert_eq!(s.total_bytes(), 0);
        assert_eq!(s.peer_bytes(1), 0);
        assert_eq!(s.peer_bytes(2), 0);
    }

    #[test]
    fn proof_gated_prune_retains_unproven_epochs_through_a_prover_outage() {
        let mut s = SidecarStore::default();
        for e in 0..=5u64 {
            s.insert(chunk(e, u8::try_from(e).unwrap_or(0), 0, 1))
                .unwrap();
        }
        // No EpochProof committed: nothing older than current - 10 is dropped, however old.
        assert_eq!(s.prune(20), 0);
        assert_eq!(s.prune(500), 0);
        for e in 0..=5u64 {
            assert!(s
                .get(e, B256::repeat_byte(u8::try_from(e).unwrap_or(0)))
                .is_some());
        }
        assert_eq!(s.unproven_overdue_epochs(500), 6);
        // Negative: a commit recorded for the epoch itself or a later "commit" is ignored.
        s.record_proof_commit(3, 3);
        s.record_proof_commit(4, 2);
        assert_eq!(s.proof_commit_epoch(3), None);
        assert_eq!(s.proof_commit_epoch(4), None);
        assert_eq!(s.prune(500), 0);
    }

    #[test]
    fn proof_gated_prune_starts_the_countdown_at_the_proof_commit_epoch() {
        let mut s = SidecarStore::default();
        for e in 0..=3u64 {
            s.insert(chunk(e, u8::try_from(e).unwrap_or(0), 0, 1))
                .unwrap();
        }
        // Late proof: EpochProof(1) lands in epoch 30 after a long prover outage.
        s.record_proof_commit(1, 30);
        assert_eq!(s.proof_commit_epoch(1), Some(30));
        // First commit wins.
        s.record_proof_commit(1, 35);
        assert_eq!(s.proof_commit_epoch(1), Some(30));
        // Epochs 0, 2, 3 stay unproven and retained; epoch 1 waits for 30 + 10.
        assert_eq!(s.prune(39), 0);
        assert!(s.get(1, B256::repeat_byte(1)).is_some());
        assert_eq!(s.unproven_overdue_epochs(39), 3);
        assert_eq!(s.prune(40), 1);
        assert!(s.get(1, B256::repeat_byte(1)).is_none());
        for e in [0u8, 2, 3] {
            assert!(s.get(u64::from(e), B256::repeat_byte(e)).is_some());
        }
        assert_eq!(s.prune(40), 0);
    }

    #[test]
    fn proof_gated_prune_keeps_proved_epochs_inside_the_retention_window() {
        let mut s = SidecarStore::default();
        s.insert(chunk(15, 1, 0, 1)).unwrap();
        s.record_proof_commit(15, 16);
        // Inside [current - 10, current + 1] even a proved epoch is kept.
        assert_eq!(s.prune(20), 0);
        assert!(s.get(15, B256::repeat_byte(1)).is_some());
        assert_eq!(s.prune(26), 1);
    }

    #[test]
    fn reorg_forgets_proof_commits_of_orphaned_epochs() {
        let mut s = SidecarStore::default();
        s.insert(chunk(2, 1, 0, 1)).unwrap();
        s.insert(chunk(4, 2, 0, 1)).unwrap();
        s.record_proof_commit(2, 3);
        s.record_proof_commit(4, 12);
        // Reorg from epoch 10 orphans the block that committed EpochProof(4) in epoch 12.
        assert_eq!(s.forget_proof_commits_from(10), vec![4]);
        assert_eq!(s.proof_commit_epoch(2), Some(3));
        assert_eq!(s.proof_commit_epoch(4), None);
        assert_eq!(s.prune(40), 1);
        assert!(s.get(2, B256::repeat_byte(1)).is_none());
        assert!(s.get(4, B256::repeat_byte(2)).is_some());
    }

    #[test]
    fn v06_consensus_sidecar_verifies_73_qc_and_seal_and_rejects_tampering() {
        let slots: Vec<usize> = (0..73).collect();
        let bitmap = xone_primitives::encode_signer_bitmap(&slots).unwrap();
        let qc_sigs: Vec<Bytes> = (0..73u8).map(|i| Bytes::from(vec![i; 64])).collect();
        let seal_sig = Bytes::from(vec![0xef; 96]);
        let sigs_root = xone_primitives::compute_sigs_root(&qc_sigs, &seal_sig);
        let extra = xone_primitives::ExtraFieldsV3 {
            round: 99,
            quorum_cert: xone_primitives::QuorumCertV3 {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: B256::repeat_byte(0x10),
                    round: 98,
                    number: 900,
                },
                gap_number: 450,
                signer_bitmap: bitmap,
                sigs_root,
            },
        };
        let header = xone_primitives::Header {
            number: 900,
            extra_data: extra.encode_extra(),
            validator: Bytes::copy_from_slice(
                xone_primitives::compute_validator_seal_hash(&seal_sig).as_slice(),
            ),
            ..Default::default()
        };
        let sidecar = ConsensusSidecarPayload {
            block_hash: header.hash(),
            qc_sigs: qc_sigs.clone(),
            seal_sig: seal_sig.clone(),
            ecdsa: None,
        };
        let wire = sidecar.encode().unwrap();
        let decoded = ConsensusSidecarPayload::decode(&wire).unwrap();
        assert_eq!(decoded, sidecar);
        decoded.verify_against_header(&header, &extra).unwrap();

        // Wrong SigsRoot (tampered QC signature).
        let mut bad_qc = decoded.clone();
        bad_qc.qc_sigs[0] = Bytes::from(vec![0xff; 64]);
        assert_eq!(
            bad_qc.verify_against_header(&header, &extra),
            Err(ConsensusSidecarError::SigsRootMismatch)
        );

        // Wrong QC signature count vs bitmap.
        let mut short_qc = decoded.clone();
        short_qc.qc_sigs.pop();
        assert_eq!(
            short_qc.verify_against_header(&header, &extra),
            Err(ConsensusSidecarError::BitmapCountMismatch)
        );

        // Wrong seal hash (Validator mismatch when SigsRoot matches tampered seal).
        let alt_seal = Bytes::from(vec![0x11; 96]);
        let mut alt_extra = extra.clone();
        alt_extra.quorum_cert.sigs_root = xone_primitives::compute_sigs_root(&qc_sigs, &alt_seal);
        let alt_header = xone_primitives::Header {
            extra_data: alt_extra.encode_extra(),
            ..header.clone()
        };
        let bad_seal = ConsensusSidecarPayload {
            block_hash: alt_header.hash(),
            qc_sigs,
            seal_sig: alt_seal,
            ecdsa: None,
        };
        assert_eq!(
            bad_seal.verify_against_header(&alt_header, &alt_extra),
            Err(ConsensusSidecarError::ValidatorSealHashMismatch)
        );

        // Oversized sidecar refused before decoding.
        let huge = vec![0u8; MAX_CONSENSUS_SIDECAR_BYTES + 1];
        assert_eq!(
            ConsensusSidecarPayload::decode(&huge),
            Err(ConsensusSidecarError::TooLarge)
        );
    }

    fn sidecar_wire(qc_sigs: &[Bytes], seal: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        B256::repeat_byte(1).encode(&mut inner);
        qc_sigs.to_vec().encode(&mut inner);
        Bytes::copy_from_slice(seal).encode(&mut inner);
        let mut out = CONSENSUS_SIDECAR_MAGIC.to_vec();
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    }

    #[test]
    fn v06_consensus_sidecar_refuses_more_than_108_qc_signatures_from_the_list_header() {
        let sigs: Vec<Bytes> = (0..109u8).map(|i| Bytes::from(vec![i; 8])).collect();
        assert_eq!(
            ConsensusSidecarPayload::decode(&sidecar_wire(&sigs, &[1; 8])),
            Err(ConsensusSidecarError::TooManySignatures)
        );
        let ok = ConsensusSidecarPayload::decode(&sidecar_wire(&sigs[..108], &[1; 8])).unwrap();
        assert_eq!(ok.qc_sigs.len(), 108);
        // A truncated list is still malformed.
        let mut cut = sidecar_wire(&sigs[..3], &[1; 8]);
        cut.truncate(cut.len() - 12);
        assert_eq!(
            ConsensusSidecarPayload::decode(&cut),
            Err(ConsensusSidecarError::Malformed)
        );
    }

    #[test]
    fn v06_consensus_sidecar_verifies_qc_and_seal_signatures_in_bitmap_slot_order() {
        // Slots 2, 5 and 9 signed the QC; signature bytes name their slot.
        let slots = [2u8, 5, 9];
        let bitmap = xone_primitives::encode_signer_bitmap(&slots.map(usize::from)).unwrap();
        let qc_sigs: Vec<Bytes> = slots.iter().map(|&s| Bytes::from(vec![s; 16])).collect();
        let seal_sig = Bytes::from(vec![0x77; 32]);
        let extra = xone_primitives::ExtraFieldsV3 {
            round: 5,
            quorum_cert: xone_primitives::QuorumCertV3 {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: B256::repeat_byte(0x10),
                    round: 4,
                    number: 900,
                },
                gap_number: 0,
                signer_bitmap: bitmap,
                sigs_root: xone_primitives::compute_sigs_root(&qc_sigs, &seal_sig),
            },
        };
        let header = xone_primitives::Header {
            number: 900,
            extra_data: extra.encode_extra(),
            validator: Bytes::copy_from_slice(
                xone_primitives::compute_validator_seal_hash(&seal_sig).as_slice(),
            ),
            ..Default::default()
        };
        let sidecar = ConsensusSidecarPayload {
            block_hash: header.hash(),
            qc_sigs: qc_sigs.clone(),
            seal_sig: seal_sig.clone(),
            ecdsa: None,
        };
        let qc_ok = |slot: usize, sig: &[u8]| u8::try_from(slot).is_ok_and(|s| sig == [s; 16]);
        let seal_ok = |sig: &[u8]| sig == [0x77u8; 32];
        assert_eq!(
            sidecar.verify_signatures_against_header(&header, &extra, qc_ok, seal_ok),
            Ok(())
        );

        // Signatures in the wrong order still match SigsRoot only if recomputed; here the
        // header commits to the swapped order, so the structural checks pass and the
        // per-slot signature check catches it.
        let swapped_sigs = vec![qc_sigs[1].clone(), qc_sigs[0].clone(), qc_sigs[2].clone()];
        let mut swapped_extra = extra.clone();
        swapped_extra.quorum_cert.sigs_root =
            xone_primitives::compute_sigs_root(&swapped_sigs, &seal_sig);
        let swapped_header = xone_primitives::Header {
            extra_data: swapped_extra.encode_extra(),
            ..header.clone()
        };
        let swapped = ConsensusSidecarPayload {
            block_hash: swapped_header.hash(),
            qc_sigs: swapped_sigs,
            seal_sig: seal_sig.clone(),
            ecdsa: None,
        };
        swapped
            .verify_against_header(&swapped_header, &swapped_extra)
            .unwrap();
        assert_eq!(
            swapped.verify_signatures_against_header(
                &swapped_header,
                &swapped_extra,
                qc_ok,
                seal_ok
            ),
            Err(ConsensusSidecarError::QcSignatureInvalid(2))
        );

        // One invalid QC signature is refused.
        assert_eq!(
            sidecar.verify_signatures_against_header(
                &header,
                &extra,
                |slot, sig| slot != 5 && qc_ok(slot, sig),
                seal_ok
            ),
            Err(ConsensusSidecarError::QcSignatureInvalid(5))
        );
        // An invalid seal is refused.
        assert_eq!(
            sidecar.verify_signatures_against_header(&header, &extra, qc_ok, |_| false),
            Err(ConsensusSidecarError::SealSignatureInvalid)
        );
    }

    #[test]
    fn v06_block_epoch_proof_body_item_round_trip_and_fork_canonical_form() {
        let proof = BlockEpochProof {
            epoch: 7,
            proof_bytes: Bytes::from_static(b"epoch-7-proof"),
        };
        let raw = proof.encode_body_item();
        assert_eq!(BlockEpochProof::decode_body_item(&raw).unwrap(), proof);
        let empty = BlockEpochProof {
            epoch: 7,
            proof_bytes: Bytes::new(),
        };
        assert_eq!(
            BlockEpochProof::decode_body_item(&empty.encode_body_item()),
            Err(BlockEpochProofError::BadSize)
        );

        let mut header = xone_primitives::Header {
            number: 900,
            ..Default::default()
        };
        // Before the fork: no slot 9 and no body proof.
        assert_eq!(
            BlockEpochProof::validate_for_header_at(&header, &[], false),
            Ok(None)
        );
        assert_eq!(
            BlockEpochProof::validate_for_header_at(&header, std::slice::from_ref(&proof), false),
            Err(BlockEpochProofError::BeforeFork)
        );
        header.epoch_proof_hash = Some(B256::ZERO);
        assert_eq!(
            BlockEpochProof::validate_for_header_at(&header, &[], false),
            Err(BlockEpochProofError::BeforeFork)
        );
        // From the fork: omitted slot 9 is not canonical.
        header.epoch_proof_hash = None;
        assert_eq!(
            BlockEpochProof::validate_for_header_at(&header, &[], true),
            Err(BlockEpochProofError::NonCanonicalAbsent)
        );
        header.epoch_proof_hash = Some(B256::ZERO);
        assert_eq!(
            BlockEpochProof::validate_for_header_at(&header, &[], true),
            Ok(None)
        );
        header.epoch_proof_hash = Some(proof.proof_hash());
        assert_eq!(
            BlockEpochProof::validate_for_header_at(&header, std::slice::from_ref(&proof), true),
            Ok(Some(proof.proof_hash()))
        );
    }

    #[test]
    fn v06_block_epoch_proof_inclusion_oldest_unproven_and_pruning_countdown() {
        let proof_e1 = BlockEpochProof {
            epoch: 1,
            proof_bytes: Bytes::from_static(b"epoch-1-stark-proof"),
        };
        let mut header = xone_primitives::Header {
            number: 2705,
            epoch_proof_hash: Some(proof_e1.proof_hash()),
            ..Default::default()
        };
        assert_eq!(
            BlockEpochProof::validate_for_header(&header, std::slice::from_ref(&proof_e1)),
            Ok(Some(proof_e1.proof_hash()))
        );

        // Multiple proofs in one block are refused.
        assert_eq!(
            BlockEpochProof::validate_for_header(&header, &[proof_e1.clone(), proof_e1.clone()]),
            Err(BlockEpochProofError::MultipleProofs)
        );

        // Mismatching EpochProofHash is refused.
        let wrong_proof = BlockEpochProof {
            epoch: 1,
            proof_bytes: Bytes::from_static(b"tampered-proof"),
        };
        assert_eq!(
            BlockEpochProof::validate_for_header(&header, &[wrong_proof]),
            Err(BlockEpochProofError::HashMismatch)
        );

        // Zero EpochProofHash allows empty body and rejects a carried proof.
        header.epoch_proof_hash = Some(B256::ZERO);
        assert_eq!(BlockEpochProof::validate_for_header(&header, &[]), Ok(None));
        assert_eq!(
            BlockEpochProof::validate_for_header(&header, std::slice::from_ref(&proof_e1)),
            Err(BlockEpochProofError::UnexpectedBodyProof)
        );

        // Index selects oldest unproven epoch first and starts K=10 pruning countdown on commit.
        let mut idx = EpochProofInclusionIndex::new(DEFAULT_SIDECAR_RETENTION_EPOCHS);
        assert_eq!(idx.select_oldest_unproven_epoch([3, 1, 2], 4), Some(1));
        idx.record_committed_proof(1, 2705, proof_e1.proof_hash());
        assert_eq!(idx.committed_proof(1), Some((2705, proof_e1.proof_hash())));
        assert_eq!(idx.select_oldest_unproven_epoch([3, 1, 2], 4), Some(2));
        assert!(idx.prunable_proved_epochs(10).is_empty());
        assert_eq!(idx.prunable_proved_epochs(11), vec![1]);
    }

    #[test]
    fn v06_tc_sidecar_is_verified_dropped_and_never_retained_in_store() {
        let slots: Vec<usize> = (0..73).collect();
        let bitmap = xone_primitives::encode_signer_bitmap(&slots).unwrap();
        let tc_sigs: Vec<Bytes> = (0..73u8).map(|i| Bytes::from(vec![i; 64])).collect();
        let tc_hash = xone_primitives::compute_tc_sigs_root(55, 450, &tc_sigs);
        let payload = TcSidecarPayload {
            round: 55,
            gap_number: 450,
            tc_hash,
            signer_bitmap: bitmap,
            tc_sigs: tc_sigs.clone(),
        };
        let wire = payload.encode().unwrap();
        let decoded = TcSidecarPayload::decode(&wire).unwrap();
        assert_eq!(decoded, payload);

        // Verify ephemerally and drop; SidecarStore stays completely untouched (0 entries, 0 bytes).
        let store = SidecarStore::new(DEFAULT_SIDECAR_RETENTION_EPOCHS, MAX_SIDECAR_ENTRIES);
        let (round, verified_hash) = decoded
            .verify_and_drop(|r, g, _bm, sigs| r == 55 && g == 450 && sigs.len() == 73)
            .unwrap();
        assert_eq!((round, verified_hash), (55, tc_hash));
        assert_eq!(store.len(), 0);
        assert_eq!(store.total_bytes(), 0);

        // Tampered TC signature fails commitment check.
        let mut bad = payload.clone();
        bad.tc_sigs[0] = Bytes::from(vec![0xff; 64]);
        assert_eq!(
            bad.verify_and_drop(|_, _, _, _| true),
            Err(TcSidecarError::HashMismatch)
        );

        // Oversized TC sidecar is refused before decoding.
        let huge = vec![0u8; MAX_TC_SIDECAR_BYTES + 1];
        assert_eq!(
            TcSidecarPayload::decode(&huge),
            Err(TcSidecarError::TooLarge)
        );
    }

    #[test]
    fn v06_cert_ref_fetcher_fetches_once_rejects_bad_and_expires_timeouts() {
        let mut fetcher = crate::pq_cert_fetch::CertRefFetcher::new();
        let from = Some((1, false));
        let cert_bytes = Bytes::from_static(b"encoded-quorum-cert");
        let cert_hash = keccak256(&cert_bytes);

        // Missing certificate is fetched once; duplicate request is deduplicated.
        assert_eq!(fetcher.request(from, CertKind::Qc, cert_hash), Ok(true));
        let (_, req) = fetcher.drain(10)[0];
        assert_eq!(fetcher.inflight_len(), 1);
        assert_eq!(fetcher.request(from, CertKind::Qc, cert_hash), Ok(false));
        assert!(fetcher.drain(11).is_empty());

        // Zero hash is refused.
        assert_eq!(
            fetcher.request(from, CertKind::Tc, B256::ZERO),
            Err(CertFetchError::ZeroHash)
        );

        // Unknown / unsolicited response is refused.
        assert_eq!(
            fetcher.on_response(
                1,
                CertByHashMsg {
                    request_id: 999,
                    kind: CertKind::Qc,
                    cert_hash,
                    payload: Some(cert_bytes.clone()),
                },
                |b| keccak256(b),
            ),
            Err(CertFetchError::UnknownResponse)
        );

        // Oversized response is refused.
        assert_eq!(
            fetcher.on_response(
                1,
                CertByHashMsg {
                    request_id: req.request_id,
                    kind: CertKind::Qc,
                    cert_hash,
                    payload: Some(Bytes::from(vec![1u8; MAX_CERT_FETCH_BYTES + 1])),
                },
                |b| keccak256(b),
            ),
            Err(CertFetchError::TooLarge)
        );

        // Hash-mismatching response is refused.
        assert_eq!(
            fetcher.on_response(
                1,
                CertByHashMsg {
                    request_id: req.request_id,
                    kind: CertKind::Qc,
                    cert_hash,
                    payload: Some(Bytes::from_static(b"wrong-cert")),
                },
                |b| keccak256(b),
            ),
            Err(CertFetchError::HashMismatch)
        );

        // Valid response completes and clears the in-flight entry.
        assert_eq!(
            fetcher.on_response(
                1,
                CertByHashMsg {
                    request_id: req.request_id,
                    kind: CertKind::Qc,
                    cert_hash,
                    payload: Some(cert_bytes.clone()),
                },
                |b| keccak256(b),
            ),
            Ok(Some(cert_bytes))
        );
        assert_eq!(fetcher.inflight_len(), 0);

        // Timed-out TC fetch expires cleanly without stalling consensus.
        let tc_hash = B256::repeat_byte(0x44);
        assert_eq!(fetcher.request(from, CertKind::Tc, tc_hash), Ok(true));
        assert_eq!(fetcher.drain(20).len(), 1);
        assert!(fetcher.expire_timeouts(23).given_up.is_empty());
        assert_eq!(
            fetcher.expire_timeouts(24).given_up,
            vec![(CertKind::Tc, tc_hash)]
        );
        assert_eq!(fetcher.inflight_len(), 0);
    }

    fn sign_ecdsa_low_s(seed: u8, digest: &B256) -> ([u8; xone_primitives::EXTRA_SEAL], Address) {
        let key = secp256k1::SecretKey::from_secret_bytes([seed; 32]).unwrap();
        let (id, rs) = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
            secp256k1::Message::from_digest(digest.0),
            &key,
        )
        .serialize_compact();
        let mut sig = [0u8; xone_primitives::EXTRA_SEAL];
        sig[..64].copy_from_slice(&rs);
        sig[64] = u8::from(id);
        let addr = xone_primitives::ecrecover(digest, &sig).unwrap();
        assert!(xone_primitives::is_low_s(&sig));
        (sig, addr)
    }

    fn flip_to_high_s(
        sig: &[u8; xone_primitives::EXTRA_SEAL],
    ) -> [u8; xone_primitives::EXTRA_SEAL] {
        let s = alloy_primitives::U256::from_be_slice(&sig[32..64]);
        let high_s = xone_primitives::SECP256K1_N - s;
        let mut out = *sig;
        out[32..64].copy_from_slice(&high_s.to_be_bytes::<32>());
        out[64] ^= 1;
        assert!(!xone_primitives::is_low_s(&out));
        out
    }

    fn build_p1_fixture(
        slots: &[usize],
    ) -> (
        xone_primitives::Header,
        xone_primitives::ExtraFieldsV3,
        ConsensusSidecarPayload,
        B256,
        B256,
        Address,
        std::collections::BTreeMap<usize, Address>,
    ) {
        let qc_digest = keccak256(b"wp-v06-p1-qc-vote-digest");
        let bitmap = xone_primitives::encode_signer_bitmap(slots).unwrap();
        let mut qc_sigs = Vec::with_capacity(slots.len());
        let mut ecdsa_qc_sigs = Vec::with_capacity(slots.len());
        let mut slot_addrs = std::collections::BTreeMap::new();
        for (idx, &slot) in slots.iter().enumerate() {
            let tag = u8::try_from(slot + 1).unwrap();
            qc_sigs.push(Bytes::from(vec![tag; 16]));
            let (ecdsa_sig, addr) = sign_ecdsa_low_s(u8::try_from(idx + 1).unwrap(), &qc_digest);
            ecdsa_qc_sigs.push(ecdsa_sig);
            slot_addrs.insert(slot, addr);
        }
        let seal_sig = Bytes::from(vec![0x77; 32]);
        let seal_digest = keccak256(b"wp-v06-p1-seal-digest");
        let (ecdsa_seal_sig, proposer) = sign_ecdsa_low_s(200, &seal_digest);

        let extra = xone_primitives::ExtraFieldsV3 {
            round: 19,
            quorum_cert: xone_primitives::QuorumCertV3 {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: B256::repeat_byte(0x42),
                    round: 18,
                    number: 1800,
                },
                gap_number: 900,
                signer_bitmap: bitmap,
                sigs_root: xone_primitives::compute_sigs_root_hybrid(
                    &qc_sigs,
                    &seal_sig,
                    &ecdsa_qc_sigs,
                    &ecdsa_seal_sig,
                ),
            },
        };
        let header = xone_primitives::Header {
            number: 1801,
            extra_data: extra.encode_extra(),
            validator: Bytes::copy_from_slice(
                xone_primitives::compute_validator_seal_hash_hybrid(&seal_sig, &ecdsa_seal_sig)
                    .as_slice(),
            ),
            ..Default::default()
        };
        let sidecar = ConsensusSidecarPayload {
            block_hash: header.hash(),
            qc_sigs,
            seal_sig,
            ecdsa: Some(HybridEcdsaSigs {
                qc_sigs: ecdsa_qc_sigs,
                seal_sig: ecdsa_seal_sig,
            }),
        };
        (
            header,
            extra,
            sidecar,
            qc_digest,
            seal_digest,
            proposer,
            slot_addrs,
        )
    }

    #[test]
    fn p1_hybrid_sidecar_accept_and_signer_cache_reuse() {
        let slots = [1, 4, 17];
        let (header, extra, sidecar, qc_digest, seal_digest, proposer, slot_addrs) =
            build_p1_fixture(&slots);

        let wire = sidecar.encode_for_stage(SidecarStage::P1Hybrid).unwrap();
        let decoded =
            ConsensusSidecarPayload::decode_for_stage(&wire, SidecarStage::P1Hybrid).unwrap();
        assert_eq!(decoded, sidecar);
        assert_eq!(ConsensusSidecarPayload::decode(&wire).unwrap(), sidecar);

        let slot_lookup = |slot: usize| slot_addrs.get(&slot).copied();
        let ctx = P1EcdsaVerifyContext {
            qc_digest,
            seal_digest,
            proposer,
            slot_signer: &slot_lookup,
        };
        let qc_ok = |slot: usize, sig: &[u8]| u8::try_from(slot + 1).is_ok_and(|t| sig == [t; 16]);
        let seal_ok = |sig: &[u8]| sig == [0x77u8; 32];

        assert_eq!(
            decoded.verify_signatures_against_header_for_stage(
                &header,
                &extra,
                SidecarStage::P1Hybrid,
                Some(&ctx),
                qc_ok,
                seal_ok,
            ),
            Ok(())
        );
        let (_, hits_before) = xone_primitives::signer_cache::stats();
        assert_eq!(
            decoded.verify_signatures_against_header_for_stage(
                &header,
                &extra,
                SidecarStage::P1Hybrid,
                Some(&ctx),
                qc_ok,
                seal_ok,
            ),
            Ok(())
        );
        let (_, hits_after) = xone_primitives::signer_cache::stats();
        assert!(
            hits_after > hits_before + u64::try_from(slots.len()).unwrap(),
            "expected signer_cache hits for all QC + seal ECDSA recoveries"
        );
    }

    #[test]
    fn p1_hybrid_rejects_missing_bad_and_mismatched_ecdsa_or_pq() {
        let slots = [2, 5, 9];
        let (header, extra, sidecar, qc_digest, seal_digest, proposer, slot_addrs) =
            build_p1_fixture(&slots);
        let slot_lookup = |slot: usize| slot_addrs.get(&slot).copied();
        let ctx = P1EcdsaVerifyContext {
            qc_digest,
            seal_digest,
            proposer,
            slot_signer: &slot_lookup,
        };
        let qc_ok = |slot: usize, sig: &[u8]| u8::try_from(slot + 1).is_ok_and(|t| sig == [t; 16]);
        let seal_ok = |sig: &[u8]| sig == [0x77u8; 32];

        // Missing ECDSA context in P1 is refused.
        assert_eq!(
            sidecar.verify_signatures_against_header_for_stage(
                &header,
                &extra,
                SidecarStage::P1Hybrid,
                None,
                qc_ok,
                seal_ok,
            ),
            Err(ConsensusSidecarError::MissingEcdsaContextInP1)
        );

        // Missing ECDSA counterparts in P1 are refused on encode, decode, and verify.
        let pq_only = ConsensusSidecarPayload {
            ecdsa: None,
            ..sidecar.clone()
        };
        assert_eq!(
            pq_only.encode_for_stage(SidecarStage::P1Hybrid),
            Err(ConsensusSidecarError::MissingEcdsaInP1)
        );
        let pq_only_wire = pq_only.encode_for_stage(SidecarStage::P2PqOnly).unwrap();
        assert_eq!(
            ConsensusSidecarPayload::decode_for_stage(&pq_only_wire, SidecarStage::P1Hybrid),
            Err(ConsensusSidecarError::MissingEcdsaInP1)
        );
        assert_eq!(
            pq_only.verify_against_header_for_stage(&header, &extra, SidecarStage::P1Hybrid),
            Err(ConsensusSidecarError::MissingEcdsaInP1)
        );

        // AND-composition: valid ECDSA with invalid PQ QC or seal is refused.
        assert_eq!(
            sidecar.verify_signatures_against_header_for_stage(
                &header,
                &extra,
                SidecarStage::P1Hybrid,
                Some(&ctx),
                |slot, sig| slot != 5 && qc_ok(slot, sig),
                seal_ok,
            ),
            Err(ConsensusSidecarError::QcSignatureInvalid(5))
        );
        assert_eq!(
            sidecar.verify_signatures_against_header_for_stage(
                &header,
                &extra,
                SidecarStage::P1Hybrid,
                Some(&ctx),
                qc_ok,
                |_| false,
            ),
            Err(ConsensusSidecarError::SealSignatureInvalid)
        );

        // Wrong QC ECDSA signer identity (valid sig from another key) is refused.
        let wrong_slot_lookup = |slot: usize| {
            if slot == 5 {
                Some(Address::repeat_byte(0xee))
            } else {
                slot_addrs.get(&slot).copied()
            }
        };
        let wrong_qc_ctx = P1EcdsaVerifyContext {
            qc_digest,
            seal_digest,
            proposer,
            slot_signer: &wrong_slot_lookup,
        };
        assert_eq!(
            sidecar.verify_signatures_against_header_for_stage(
                &header,
                &extra,
                SidecarStage::P1Hybrid,
                Some(&wrong_qc_ctx),
                qc_ok,
                seal_ok,
            ),
            Err(ConsensusSidecarError::QcEcdsaSignerMismatch(5))
        );

        // Wrong proposer ECDSA signer identity is refused.
        let wrong_proposer_ctx = P1EcdsaVerifyContext {
            qc_digest,
            seal_digest,
            proposer: Address::repeat_byte(0xdd),
            slot_signer: &slot_lookup,
        };
        assert_eq!(
            sidecar.verify_signatures_against_header_for_stage(
                &header,
                &extra,
                SidecarStage::P1Hybrid,
                Some(&wrong_proposer_ctx),
                qc_ok,
                seal_ok,
            ),
            Err(ConsensusSidecarError::SealEcdsaSignerMismatch)
        );

        // Unrecoverable ECDSA QC sig (even if committed in SigsRoot) is refused.
        let mut bad_qc_ecdsa = sidecar.ecdsa.clone().unwrap();
        bad_qc_ecdsa.qc_sigs[1][64] = 9;
        let mut bad_extra = extra.clone();
        bad_extra.quorum_cert.sigs_root = xone_primitives::compute_sigs_root_hybrid(
            &sidecar.qc_sigs,
            &sidecar.seal_sig,
            &bad_qc_ecdsa.qc_sigs,
            &bad_qc_ecdsa.seal_sig,
        );
        let bad_header = xone_primitives::Header {
            extra_data: bad_extra.encode_extra(),
            ..header.clone()
        };
        let bad_sidecar = ConsensusSidecarPayload {
            block_hash: bad_header.hash(),
            ecdsa: Some(bad_qc_ecdsa),
            ..sidecar.clone()
        };
        assert_eq!(
            bad_sidecar.verify_signatures_against_header_for_stage(
                &bad_header,
                &bad_extra,
                SidecarStage::P1Hybrid,
                Some(&ctx),
                qc_ok,
                seal_ok,
            ),
            Err(ConsensusSidecarError::QcEcdsaSignatureInvalid(5))
        );

        // High-S malleable ECDSA QC signature is refused.
        let mut high_s_qc_ecdsa = sidecar.ecdsa.clone().unwrap();
        high_s_qc_ecdsa.qc_sigs[0] = flip_to_high_s(&high_s_qc_ecdsa.qc_sigs[0]);
        let mut high_s_extra = extra.clone();
        high_s_extra.quorum_cert.sigs_root = xone_primitives::compute_sigs_root_hybrid(
            &sidecar.qc_sigs,
            &sidecar.seal_sig,
            &high_s_qc_ecdsa.qc_sigs,
            &high_s_qc_ecdsa.seal_sig,
        );
        let high_s_header = xone_primitives::Header {
            extra_data: high_s_extra.encode_extra(),
            ..header.clone()
        };
        let high_s_sidecar = ConsensusSidecarPayload {
            block_hash: high_s_header.hash(),
            ecdsa: Some(high_s_qc_ecdsa),
            ..sidecar.clone()
        };
        assert_eq!(
            high_s_sidecar.verify_signatures_against_header_for_stage(
                &high_s_header,
                &high_s_extra,
                SidecarStage::P1Hybrid,
                Some(&ctx),
                qc_ok,
                seal_ok,
            ),
            Err(ConsensusSidecarError::QcEcdsaSignatureInvalid(2))
        );

        // High-S malleable ECDSA seal signature is refused.
        let mut high_s_seal_ecdsa = sidecar.ecdsa.clone().unwrap();
        high_s_seal_ecdsa.seal_sig = flip_to_high_s(&high_s_seal_ecdsa.seal_sig);
        let mut high_s_seal_extra = extra.clone();
        high_s_seal_extra.quorum_cert.sigs_root = xone_primitives::compute_sigs_root_hybrid(
            &sidecar.qc_sigs,
            &sidecar.seal_sig,
            &high_s_seal_ecdsa.qc_sigs,
            &high_s_seal_ecdsa.seal_sig,
        );
        let high_s_seal_header = xone_primitives::Header {
            extra_data: high_s_seal_extra.encode_extra(),
            validator: Bytes::copy_from_slice(
                xone_primitives::compute_validator_seal_hash_hybrid(
                    &sidecar.seal_sig,
                    &high_s_seal_ecdsa.seal_sig,
                )
                .as_slice(),
            ),
            ..header.clone()
        };
        let high_s_seal_sidecar = ConsensusSidecarPayload {
            block_hash: high_s_seal_header.hash(),
            ecdsa: Some(high_s_seal_ecdsa),
            ..sidecar.clone()
        };
        assert_eq!(
            high_s_seal_sidecar.verify_signatures_against_header_for_stage(
                &high_s_seal_header,
                &high_s_seal_extra,
                SidecarStage::P1Hybrid,
                Some(&ctx),
                qc_ok,
                seal_ok,
            ),
            Err(ConsensusSidecarError::SealEcdsaSignatureInvalid)
        );

        // Tampering with an ECDSA signature without updating SigsRoot fails SigsRootMismatch.
        let mut tampered = sidecar.clone();
        tampered.ecdsa.as_mut().unwrap().qc_sigs[0][0] ^= 0x01;
        assert_eq!(
            tampered.verify_against_header_for_stage(&header, &extra, SidecarStage::P1Hybrid),
            Err(ConsensusSidecarError::SigsRootMismatch)
        );
    }

    #[test]
    fn p2_rejects_trailing_ecdsa_and_codec_enforces_strict_bounds() {
        let slots = [0, 3];
        let (header, extra, sidecar, _, _, _, _) = build_p1_fixture(&slots);

        // Stage P2 refuses ECDSA counterparts on encode, decode, and verify.
        assert_eq!(
            sidecar.encode_for_stage(SidecarStage::P2PqOnly),
            Err(ConsensusSidecarError::UnexpectedEcdsaInP2)
        );
        let p1_wire = sidecar.encode_for_stage(SidecarStage::P1Hybrid).unwrap();
        assert_eq!(
            ConsensusSidecarPayload::decode_for_stage(&p1_wire, SidecarStage::P2PqOnly),
            Err(ConsensusSidecarError::UnexpectedEcdsaInP2)
        );
        assert_eq!(
            sidecar.verify_against_header_for_stage(&header, &extra, SidecarStage::P2PqOnly),
            Err(ConsensusSidecarError::UnexpectedEcdsaInP2)
        );
        assert_eq!(
            sidecar.verify_against_header(&header, &extra),
            Err(ConsensusSidecarError::UnexpectedEcdsaInP2)
        );

        // Bad ECDSA signature length (64 bytes / 66 bytes instead of 65) is rejected at decode time.
        let build_raw_p1 = |qc_ecdsa: &[Vec<u8>], seal_ecdsa: &[u8]| -> Vec<u8> {
            let mut inner = Vec::new();
            sidecar.block_hash.encode(&mut inner);
            sidecar.qc_sigs.encode(&mut inner);
            sidecar.seal_sig.encode(&mut inner);
            let qc_bytes: Vec<Bytes> = qc_ecdsa.iter().cloned().map(Bytes::from).collect();
            qc_bytes.encode(&mut inner);
            Bytes::copy_from_slice(seal_ecdsa).encode(&mut inner);
            let mut out = Vec::from(CONSENSUS_SIDECAR_MAGIC.as_slice());
            Header {
                list: true,
                payload_length: inner.len(),
            }
            .encode(&mut out);
            out.extend_from_slice(&inner);
            out
        };
        assert_eq!(
            ConsensusSidecarPayload::decode(&build_raw_p1(
                &[vec![1u8; 64], vec![2u8; 65]],
                &[3u8; 65]
            )),
            Err(ConsensusSidecarError::BadEcdsaSignatureLength)
        );
        assert_eq!(
            ConsensusSidecarPayload::decode(&build_raw_p1(
                &[vec![1u8; 65], vec![2u8; 65]],
                &[3u8; 66]
            )),
            Err(ConsensusSidecarError::BadEcdsaSignatureLength)
        );
        // ECDSA QC count mismatch against PQ QC count is rejected.
        assert_eq!(
            ConsensusSidecarPayload::decode(&build_raw_p1(&[vec![1u8; 65]], &[3u8; 65])),
            Err(ConsensusSidecarError::EcdsaCountMismatch)
        );
        // More than 108 ECDSA QC signatures is rejected before allocation.
        let too_many_ecdsa = vec![vec![1u8; 65]; MAX_SIDECAR_QC_SIGS + 1];
        assert_eq!(
            ConsensusSidecarPayload::decode(&build_raw_p1(&too_many_ecdsa, &[3u8; 65])),
            Err(ConsensusSidecarError::TooManySignatures)
        );

        // Stage mapping from PqMigrationStage.
        use xone_chainspec::PqMigrationStage;
        assert_eq!(
            SidecarStage::from_migration_stage(PqMigrationStage::Inactive),
            None
        );
        assert_eq!(
            SidecarStage::from_migration_stage(PqMigrationStage::Stage1Registration),
            None
        );
        assert_eq!(
            SidecarStage::from_migration_stage(PqMigrationStage::Stage2Hybrid),
            Some(SidecarStage::P1Hybrid)
        );
        assert_eq!(
            SidecarStage::from_migration_stage(PqMigrationStage::Stage3EcdsaFreeze),
            Some(SidecarStage::P2PqOnly)
        );
        assert_eq!(
            SidecarStage::from_migration_stage(PqMigrationStage::Stage4PurePq),
            Some(SidecarStage::P2PqOnly)
        );
    }

    #[test]
    fn p1_hybrid_ecdsa_overhead_stays_compact_within_512k_cap() {
        for count in [73usize, MAX_SIDECAR_QC_SIGS] {
            let pq_only = ConsensusSidecarPayload {
                block_hash: B256::repeat_byte(0x99),
                qc_sigs: (0..count).map(|_| Bytes::from(vec![0xaa; 3_000])).collect(),
                seal_sig: Bytes::from(vec![0xbb; 3_000]),
                ecdsa: None,
            };
            let hybrid = ConsensusSidecarPayload {
                ecdsa: Some(HybridEcdsaSigs {
                    qc_sigs: vec![[0x11u8; xone_primitives::EXTRA_SEAL]; count],
                    seal_sig: [0x22u8; xone_primitives::EXTRA_SEAL],
                }),
                ..pq_only.clone()
            };
            let pq_wire = pq_only.encode_for_stage(SidecarStage::P2PqOnly).unwrap();
            let p1_wire = hybrid.encode_for_stage(SidecarStage::P1Hybrid).unwrap();
            let overhead = p1_wire.len() - pq_wire.len();
            assert!(
                p1_wire.len() <= MAX_CONSENSUS_SIDECAR_BYTES,
                "count={count} size={} exceeds 512 KiB",
                p1_wire.len()
            );
            // 74 x 65 B + RLP framing ~= 4,961 B; 109 x 65 B + framing ~= 7,306 B.
            assert!(
                overhead <= (count + 1) * (xone_primitives::EXTRA_SEAL + 3) + 16,
                "unexpected ECDSA wire overhead {overhead} for count={count}"
            );
        }
    }

    #[test]
    fn sidecar_cap_holds_108_signatures_of_every_family() {
        use xone_primitives::pq_limits::{BACKUP_SLH128S, HYBRID_MLDSA65, HYBRID_MLDSA87};
        let encode = |sig: usize, seal: usize, count: usize| {
            ConsensusSidecarPayload {
                block_hash: B256::repeat_byte(0x99),
                qc_sigs: vec![Bytes::from(vec![0xaa; sig]); count],
                seal_sig: Bytes::from(vec![0xbb; seal]),
                ecdsa: None,
            }
            .encode()
        };
        for pair in [HYBRID_MLDSA65, HYBRID_MLDSA87] {
            let (sig, backup) = (pair.sig_len, BACKUP_SLH128S.sig_len);
            assert!(encode(sig, sig, MAX_SIDECAR_QC_SIGS).is_ok());
            // 66 or more backup signatures did not fit in 512 KiB
            for count in [65, 66, 73, MAX_SIDECAR_QC_SIGS] {
                let wire = encode(backup, backup, count).unwrap();
                let back = ConsensusSidecarPayload::decode(&wire).unwrap();
                assert_eq!(back.qc_sigs.len(), count);
            }
            // a payload over the cap is still refused
            assert_eq!(
                encode(10_000, sig, MAX_SIDECAR_QC_SIGS),
                Err(ConsensusSidecarError::TooLarge)
            );
        }
    }

    /// Proves ConsensusSidecarPayload::decode rejects >108 QC signatures at the pre-decode
    /// RLP header scan (count_list_items), BEFORE Vec::<Bytes>::decode allocates or decodes
    /// any signature item.
    ///
    /// Item 0 of qc_sigs is intentionally an RLP list (0xc0) instead of a byte string:
    /// count_list_items skips item headers and rejects with TooManySignatures at count 109,
    /// whereas removing the pre-decode scan would hit Vec::<Bytes>::decode on item 0 and fail
    /// with Malformed instead.
    #[test]
    fn v06_sidecar_rejects_over_108_qc_sigs_before_allocation() {
        let mut qc_payload = Vec::new();
        // First item is a nested empty list (0xc0), invalid for Vec<Bytes>::decode.
        qc_payload.push(0xc0);
        // Remaining 108 items are 1-byte strings (total = 109 items > MAX_SIDECAR_QC_SIGS).
        qc_payload.extend(std::iter::repeat_n(0x01, MAX_SIDECAR_QC_SIGS));
        let mut inner = Vec::new();
        B256::repeat_byte(0xab).encode(&mut inner);
        Header {
            list: true,
            payload_length: qc_payload.len(),
        }
        .encode(&mut inner);
        inner.extend_from_slice(&qc_payload);
        Bytes::from_static(&[0xde; 8]).encode(&mut inner);

        let mut raw = Vec::new();
        raw.extend_from_slice(CONSENSUS_SIDECAR_MAGIC);
        Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut raw);
        raw.extend_from_slice(&inner);

        assert_eq!(
            ConsensusSidecarPayload::decode(&raw),
            Err(ConsensusSidecarError::TooManySignatures)
        );
    }

    #[test]
    fn v06_verified_sig_cache_keeps_accepted_checks_only() {
        let cache = PqVerifiedSigCache::new(64);
        let (sig, msg) = ([0x01u8; 48], B256::repeat_byte(0x55));
        assert!(!cache.verify_or_cache(&sig, msg, || false));
        assert!(!cache.contains(&sig, msg));
        assert!(cache.verify_or_cache(&sig, msg, || true));
        assert!(cache.verify_or_cache(&sig, msg, || unreachable!()));
        assert!(!cache.contains(&sig, B256::repeat_byte(0x56)));
        assert!(!cache.contains(&[0x02u8; 48], msg));
        assert_eq!(cache.stats(), (1, 2));
    }

    #[test]
    fn v06_proof_gated_pruning_never_drops_unproven_epochs_and_reorg_invalidates() {
        let mut store = SidecarStore::new(10, 64);
        for epoch in [1u64, 2, 3] {
            let chunk = SidecarChunk {
                epoch,
                block_hash: B256::repeat_byte(u8::try_from(epoch).unwrap()),
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: Bytes::from_static(b"sidecar-payload"),
            };
            store.insert_from(None, chunk).unwrap();
        }
        let mut idx = EpochProofInclusionIndex::new(10);
        idx.record_committed_proof(1, 1000, B256::repeat_byte(0x11));
        idx.record_committed_proof(3, 2800, B256::repeat_byte(0x33));
        // Epoch 2 has NO committed proof.
        assert_eq!(idx.prunable_proved_epochs(13), vec![1, 3]);
        // Reorg above block 2000 invalidates epoch 3's proof record.
        assert_eq!(idx.reorg_above(2000), vec![3]);
        assert!(!idx.is_proved(3));
        assert_eq!(idx.prunable_proved_epochs(13), vec![1]);
        // Proof-gated prune removes ONLY epoch 1; epochs 2 and 3 remain intact.
        assert_eq!(
            store.prune_proved_epochs(&idx.prunable_proved_epochs(13)),
            1
        );
        assert_eq!(store.get(1, B256::repeat_byte(1)), None);
        assert!(store.get(2, B256::repeat_byte(2)).is_some());
        assert!(store.get(3, B256::repeat_byte(3)).is_some());
    }

    #[test]
    fn cert_fetch_wire_round_trip_and_fail_closed() {
        let req = GetCertByHash {
            request_id: 42,
            kind: CertKind::Qc,
            cert_hash: B256::repeat_byte(0xab),
        };
        let encoded_req = req.encode();
        assert!(encoded_req.len() <= 128);
        assert!(encoded_req.starts_with(CERT_REQ_MAGIC));
        assert_eq!(GetCertByHash::decode(&encoded_req).unwrap(), req);
        assert_eq!(
            GetCertByHash::decode(&[0u8; 129]),
            Err(CertFetchError::TooLarge)
        );
        assert_eq!(
            GetCertByHash::decode(b"BADMAGIC\xc0"),
            Err(CertFetchError::Malformed)
        );
        let zero_req = GetCertByHash {
            request_id: 1,
            kind: CertKind::Tc,
            cert_hash: B256::ZERO,
        };
        assert_eq!(
            GetCertByHash::decode(&zero_req.encode()),
            Err(CertFetchError::ZeroHash)
        );

        let resp = CertByHashMsg {
            request_id: 42,
            kind: CertKind::Qc,
            cert_hash: B256::repeat_byte(0xab),
            payload: Some(Bytes::from(vec![0x55; 256])),
        };
        let encoded_resp = resp.encode().unwrap();
        assert!(encoded_resp.starts_with(CERT_RESP_MAGIC));
        assert_eq!(CertByHashMsg::decode(&encoded_resp).unwrap(), resp);

        let empty_resp = CertByHashMsg {
            request_id: 42,
            kind: CertKind::Tc,
            cert_hash: B256::repeat_byte(0xcd),
            payload: None,
        };
        assert_eq!(
            CertByHashMsg::decode(&empty_resp.encode().unwrap()).unwrap(),
            empty_resp
        );
        assert_eq!(
            CertByHashMsg::decode(&vec![0u8; MAX_CERT_FETCH_BYTES + 129]),
            Err(CertFetchError::TooLarge)
        );
    }

    fn answer(len: usize) -> CertByHashMsg {
        CertByHashMsg {
            request_id: 42,
            kind: CertKind::Qc,
            cert_hash: B256::repeat_byte(0xab),
            payload: Some(vec![0x55; len].into()),
        }
    }

    #[test]
    fn a_certificate_answer_that_fits_one_frame_keeps_its_bytes() {
        let mut wire = b"XONECR06\xe7\x2a\x80\xa0".to_vec();
        wire.extend_from_slice(&[0xab; 32]);
        wire.extend_from_slice(b"\x83\x55\x55\x55");
        assert_eq!(answer(3).encode_frames().unwrap(), [wire]);
        let framing = answer(100_000).encode().unwrap().len() - 100_000;
        let most = MAX_SIDECAR_FRAME_BYTES - framing;
        let whole = answer(most);
        assert_eq!(whole.encode_frames().unwrap(), [whole.encode().unwrap()]);
        let frames = answer(most + 1).encode_frames().unwrap();
        assert_eq!(frames.len(), 2);
        assert!(frames.iter().all(|f| f.starts_with(CERT_CHUNK_MAGIC)));
    }

    #[test]
    fn a_certificate_of_108_signers_of_every_scheme_fits_the_chunks() {
        use xone_primitives::pq_limits::{BACKUP_SLH128S, HYBRID_MLDSA65, HYBRID_MLDSA87};
        use xone_primitives::pq_scheme::{LEAN_SIG_V06, LEAN_XMSS_160};
        let ecdsa = xone_primitives::EXTRA_SEAL;
        let tc = |sig: usize, signers: usize| {
            let tc = xone_primitives::TimeoutCert {
                round: u64::MAX,
                signatures: vec![vec![0x11; sig].into(); signers],
                gap_number: u64::MAX,
            };
            let mut msg = answer(1);
            msg.request_id = u64::MAX;
            msg.payload = Some(alloy_rlp::encode(tc).into());
            msg.encode_frames().unwrap()
        };
        for (sig, one_frame, frames) in [
            (HYBRID_MLDSA65.sig_len, 38, 3),
            (HYBRID_MLDSA87.sig_len, 27, 4),
            (BACKUP_SLH128S.sig_len, 16, 7),
            (ecdsa + LEAN_XMSS_160.signature, 56, 2),
            (ecdsa + LEAN_SIG_V06.signature, 50, 3),
        ] {
            assert_eq!(tc(sig, one_frame).len(), 1, "{sig}");
            assert_eq!(tc(sig, one_frame + 1).len(), 2, "{sig}");
            let all = tc(sig, xone_primitives::MAX_SIGNER_SLOTS);
            assert_eq!(all.len(), frames, "{sig}");
            assert!(all.iter().all(|f| f.len() <= MAX_SIDECAR_FRAME_BYTES));
        }
        let over = answer(MAX_CERT_FETCH_BYTES + 1);
        assert_eq!(over.encode_frames(), Err(CertFetchError::TooLarge));
    }

    #[test]
    fn a_certificate_chunk_outside_the_rules_is_refused() {
        let good = CertChunkMsg {
            request_id: u64::MAX,
            kind: CertKind::Tc,
            cert_hash: B256::repeat_byte(0xcd),
            index: 0,
            count: 8,
            payload: vec![7; MAX_SIDECAR_CHUNK_BYTES].into(),
        };
        let wire = good.encode();
        assert!(wire.len() <= MAX_SIDECAR_FRAME_BYTES);
        assert_eq!(CertChunkMsg::decode(&wire), Ok(good.clone()));
        type Edit = fn(&mut CertChunkMsg);
        let edits: [(&str, Edit); 7] = [
            ("an empty last chunk", |c| {
                c.index = 7;
                c.payload = Bytes::new();
            }),
            ("a short chunk before the last", |c| {
                c.payload = vec![7; 10].into();
            }),
            ("a chunk that is too long", |c| {
                c.payload = vec![7; MAX_SIDECAR_CHUNK_BYTES + 1].into();
            }),
            ("one chunk", |c| c.count = 1),
            ("no chunk", |c| c.count = 0),
            ("nine chunks", |c| c.count = 9),
            ("an index past the count", |c| c.index = 8),
        ];
        for (name, edit) in edits {
            let mut c = good.clone();
            edit(&mut c);
            let got = CertChunkMsg::decode(&c.encode());
            assert_eq!(got, Err(CertFetchError::Malformed), "{name}");
        }
        let mut long = wire;
        long.push(0);
        assert!(CertChunkMsg::decode(&long).is_err());
    }

    /// Epoch 0 waits the full `K = 10` epochs like every other epoch; epoch 1 is the control.
    #[test]
    fn epoch_zero_is_not_prunable_before_the_retention_window_ends() {
        let mut idx = EpochProofInclusionIndex::new(10);
        idx.record_committed_proof(0, 900, B256::repeat_byte(0xa0));
        idx.record_committed_proof(1, 1_800, B256::repeat_byte(0xa1));
        let at = |epoch| idx.prunable_proved_epochs(epoch);
        assert_eq!(
            [at(1), at(9), at(10), at(11)],
            [vec![], vec![], vec![0], vec![0, 1]]
        );
    }

    #[test]
    fn archive_mode_skips_sidecar_pruning_across_epochs() {
        let mut archive_store = SidecarStore::default().with_archive(true);
        let mut pruned_store = SidecarStore::default();
        assert!(archive_store.is_archive());
        assert!(!pruned_store.is_archive());

        for epoch in 0..=15u64 {
            let chunk = SidecarChunk {
                epoch,
                block_hash: B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]),
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: Bytes::from(vec![0xaa; 64]),
            };
            assert_eq!(
                archive_store.insert(chunk.clone()),
                Ok(InsertOutcome::Complete)
            );
            assert_eq!(pruned_store.insert(chunk), Ok(InsertOutcome::Complete));
        }

        // Since proof-gated pruning, an old sidecar is dropped only once its epoch proof is
        // committed on chain and K epochs have passed since that commit.
        for epoch in 0..10u64 {
            pruned_store.record_proof_commit(epoch, epoch + 1);
        }
        // At epoch 20 with K = 10, floor is 10: non-archive prunes epochs 0..10 (10 entries),
        // while archive keeps every single sidecar and its byte accounting intact.
        assert_eq!(archive_store.prune(20), 0);
        assert_eq!(archive_store.len(), 16);
        assert_eq!(archive_store.total_bytes(), 16 * 64);
        for epoch in 0..=15u64 {
            let bh = B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]);
            assert!(archive_store.is_complete(epoch, bh));
        }

        assert_eq!(pruned_store.prune(20), 10);
        assert_eq!(pruned_store.len(), 6);
        for epoch in 0..10u64 {
            let bh = B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]);
            assert!(!pruned_store.is_complete(epoch, bh));
        }
        for epoch in 10..=15u64 {
            let bh = B256::from_slice(&[u8::try_from(epoch + 1).unwrap(); 32]);
            assert!(pruned_store.is_complete(epoch, bh));
        }
    }

    fn archive_chunk(epoch: u64, payload_len: usize) -> SidecarChunk {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&epoch.to_be_bytes());
        hash[8] = 0xa5;
        SidecarChunk {
            epoch,
            block_hash: B256::from(hash),
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: Bytes::from(vec![0xaa; payload_len]),
        }
    }

    /// An archive store keeps accepting `0xe5` sidecars past the in-memory entry cap: settled
    /// sidecars move into archive retention and stay readable.
    #[test]
    fn archive_store_intake_does_not_wedge_past_in_memory_entry_cap() {
        let mut archive = SidecarStore::new(DEFAULT_SIDECAR_RETENTION_EPOCHS, 8).with_archive(true);
        let mut full = SidecarStore::new(DEFAULT_SIDECAR_RETENTION_EPOCHS, 8);
        let total = 40u64;
        let mut full_refused = false;
        for epoch in 0..total {
            let r = archive.insert(archive_chunk(epoch, 64));
            assert_eq!(
                r,
                Ok(InsertOutcome::Complete),
                "archive refused epoch {epoch}"
            );
            if full.insert(archive_chunk(epoch, 64)).is_err() {
                full_refused = true;
            }
        }
        assert!(
            full_refused,
            "non-archive store still enforces the entry cap"
        );
        assert!(archive.retained_len() > 0);
        assert_eq!(archive.len(), usize::try_from(total).unwrap());
        for epoch in 0..total {
            let c = archive_chunk(epoch, 64);
            assert!(
                archive.is_complete(epoch, c.block_hash),
                "epoch {epoch} lost"
            );
            assert_eq!(archive.get(epoch, c.block_hash), Some(c.payload));
        }
        // A duplicate of a retained sidecar is still refused as a duplicate.
        assert_eq!(
            archive.insert(archive_chunk(0, 64)),
            Err(SidecarError::DuplicateChunk)
        );
        assert!(archive.is_complete(0, archive_chunk(0, 64).block_hash));
    }

    /// Archive retention spills to disk when a directory is set, survives reopening the store,
    /// and keeps the per-peer budget from wedging a peer that served many settled sidecars.
    #[test]
    fn archive_store_spills_retained_sidecars_to_disk_and_reloads_them() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pq-sidecars");
        let budget = |archive: bool| {
            let s = SidecarStore::with_byte_budgets(
                DEFAULT_SIDECAR_RETENTION_EPOCHS,
                MAX_SIDECAR_ENTRIES,
                4096,
                1024,
            );
            if archive {
                s.with_archive(true).with_archive_dir(&dir)
            } else {
                s
            }
        };
        let mut archive = budget(true);
        let mut full = budget(false);
        let mut full_refused = false;
        // One peer serves 12 settled sidecars of 256 bytes: 3 KiB, past its 1 KiB budget.
        for epoch in 0..12u64 {
            assert_eq!(
                archive.insert_from(Some(7), archive_chunk(epoch, 256)),
                Ok(InsertOutcome::Complete),
                "archive refused epoch {epoch}"
            );
            if full
                .insert_from(Some(7), archive_chunk(epoch, 256))
                .is_err()
            {
                full_refused = true;
            }
        }
        assert!(
            full_refused,
            "non-archive store still enforces the per-peer budget"
        );
        assert!(archive.peer_bytes(7) <= 1024);
        assert!(archive.retained_len() > 0);
        assert!(std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.path().extension().is_some_and(|x| x == "sidecar")));
        drop(archive);

        let mut reopened = SidecarStore::default()
            .with_archive(true)
            .with_archive_dir(&dir);
        for epoch in 0..12u64 {
            let c = archive_chunk(epoch, 256);
            assert!(
                reopened.is_complete(epoch, c.block_hash),
                "epoch {epoch} not reloaded"
            );
            assert_eq!(reopened.get(epoch, c.block_hash), Some(c.payload));
        }
        assert_eq!(
            reopened.insert_from(Some(7), archive_chunk(3, 256)),
            Err(SidecarError::DuplicateChunk)
        );
    }

    /// Non-archive stores persist settled sidecars to disk, reload them across restarts while
    /// ignoring corrupt/partial files, delete evicted and pruned files from disk, and keep the
    /// files that do not fit in memory on startup.
    #[test]
    fn read_persisted_sidecar_returns_settled_payload_and_rejects_missing_or_corrupt() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("pq-sidecars");
        let mut store =
            SidecarStore::new(DEFAULT_SIDECAR_RETENTION_EPOCHS, 8).with_archive_dir(&dir);
        let hash = B256::repeat_byte(0x42);
        let payload = Bytes::from_static(b"settled-sidecar-bytes");
        store
            .insert(SidecarChunk {
                epoch: 7,
                block_hash: hash,
                scheme_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                payload: payload.clone(),
            })
            .expect("insert settled sidecar");
        assert_eq!(read_persisted_sidecar(&dir, 7, hash), Some(payload));
        assert_eq!(
            read_persisted_sidecar(&dir, 7, B256::repeat_byte(0x43)),
            None
        );
        let corrupt = dir.join(format!("{:020}-{:x}.{ARCHIVE_SIDECAR_EXT}", 8, hash));
        std::fs::write(&corrupt, b"not-a-sidecar").expect("write corrupt file");
        assert_eq!(read_persisted_sidecar(&dir, 8, hash), None);
    }

    #[test]
    fn non_archive_store_persists_reloads_and_evicts_sidecars_on_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pq-sidecars");
        let sidecar_files = |d: &std::path::Path| -> usize {
            std::fs::read_dir(d)
                .unwrap()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "sidecar"))
                .count()
        };

        // 1. Persist settled sidecars on a non-archive node.
        let mut store =
            SidecarStore::with_byte_budgets(DEFAULT_SIDECAR_RETENTION_EPOCHS, 4, 4 * 256, 4 * 256)
                .with_archive_dir(&dir);
        for epoch in 10..14u64 {
            assert_eq!(
                store.insert_from(Some(7), archive_chunk(epoch, 256)),
                Ok(InsertOutcome::Complete)
            );
        }
        assert_eq!(sidecar_files(&dir), 4);
        assert_eq!(store.retained_len(), 0);
        drop(store);

        // Plant a corrupt .sidecar file and a partial .tmp file; startup must ignore both.
        std::fs::write(
            dir.join(format!(
                "{:020}-{:x}.sidecar",
                99u64,
                B256::repeat_byte(0xee)
            )),
            b"not-a-valid-sidecar",
        )
        .unwrap();
        std::fs::write(dir.join("partial.tmp"), b"truncated").unwrap();

        // 2. Reopen into a fresh non-archive store: all 4 valid sidecars reload with zero peer debt.
        let mut reopened =
            SidecarStore::with_byte_budgets(DEFAULT_SIDECAR_RETENTION_EPOCHS, 4, 4 * 256, 4 * 256)
                .with_archive_dir(&dir);
        assert_eq!(reopened.len(), 4);
        assert_eq!(reopened.total_bytes(), 4 * 256);
        assert_eq!(reopened.peer_bytes_total(), 0);
        for epoch in 10..14u64 {
            let c = archive_chunk(epoch, 256);
            assert!(reopened.is_complete(epoch, c.block_hash));
            assert_eq!(reopened.get(epoch, c.block_hash), Some(c.payload));
        }

        // 3. Bounded eviction removes the evicted entry's file from disk as well as memory.
        let live = archive_chunk(14, 256);
        assert_eq!(reopened.evict_oldest_settled(live.block_hash, 256), 1);
        assert!(!reopened.is_complete(10, archive_chunk(10, 256).block_hash));
        assert!(!dir
            .join(format!(
                "{:020}-{:x}.sidecar",
                10u64,
                archive_chunk(10, 256).block_hash
            ))
            .exists());
        assert_eq!(reopened.insert(live.clone()), Ok(InsertOutcome::Complete));
        assert!(dir
            .join(format!("{:020}-{:x}.sidecar", 14u64, live.block_hash))
            .exists());

        // 4. Proof-gated pruning and retention pruning remove dropped files from disk too.
        assert_eq!(reopened.prune_proved_epochs(&[11]), 1);
        assert!(!dir
            .join(format!(
                "{:020}-{:x}.sidecar",
                11u64,
                archive_chunk(11, 256).block_hash
            ))
            .exists());
        reopened.record_proof_commit(12, 13);
        assert_eq!(reopened.prune(13 + DEFAULT_SIDECAR_RETENTION_EPOCHS), 1);
        assert!(!dir
            .join(format!(
                "{:020}-{:x}.sidecar",
                12u64,
                archive_chunk(12, 256).block_hash
            ))
            .exists());
        drop(reopened);

        // 5. Startup reload keeps the newest entry in memory and the other one on disk.
        let capped = SidecarStore::with_byte_budgets(DEFAULT_SIDECAR_RETENTION_EPOCHS, 1, 256, 256)
            .with_archive_dir(&dir);
        assert_eq!(capped.len(), 1);
        assert!(capped.is_complete(14, live.block_hash));
        let older = archive_chunk(13, 256);
        assert_eq!(capped.disk_len(), 2);
        assert!(capped.is_complete(13, older.block_hash));
        assert_eq!(capped.get(13, older.block_hash), Some(older.payload));
    }

    fn files_and_bytes(dir: &Path) -> (usize, u64) {
        let sizes: Vec<u64> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().metadata().unwrap().len())
            .collect();
        (sizes.len(), sizes.iter().sum())
    }

    fn keep(s: &mut SidecarStore, c: &SidecarChunk) {
        if s.insert_from(Some(7), c.clone()).is_err() {
            assert!(s.evict_oldest_settled(c.block_hash, c.payload.len()) > 0);
            assert_eq!(
                s.insert_from(Some(7), c.clone()),
                Ok(InsertOutcome::Complete)
            );
        }
        let is_good = |raw: &[u8]| raw == c.payload.as_ref();
        assert!(s.retain(c.epoch, c.block_hash, is_good).unwrap());
    }

    #[test]
    fn retained_sidecars_outlive_memory_eviction_and_a_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let open =
            || SidecarStore::with_byte_budgets(10, 4, 1024, 1024).with_archive_dir(tmp.path());
        let mut s = open();
        for epoch in 0..12 {
            keep(&mut s, &archive_chunk(epoch, 256));
            assert!(s.len() <= 4 && s.total_bytes() <= 1024);
        }
        assert_eq!((s.disk_len(), s.evictions()), (12, [0; 3]));
        assert_eq!(s.prune(11), 0);
        drop(s);

        std::fs::write(
            tmp.path().join(format!("{:020}-{:x}.tmp", 3, B256::ZERO)),
            b"x",
        )
        .unwrap();
        let mut s = open();
        assert_eq!((s.len(), s.total_bytes()), (4, 1024));
        assert_eq!((s.disk_len(), s.disk_bytes()), files_and_bytes(tmp.path()));
        assert_eq!((s.disk_len(), s.epochs().len()), (12, 12));
        for epoch in 0..12 {
            let c = archive_chunk(epoch, 256);
            assert!(s.is_complete(epoch, c.block_hash));
            assert_eq!(
                read_persisted_sidecar(tmp.path(), epoch, c.block_hash).as_ref(),
                Some(&c.payload)
            );
            assert_eq!(s.get(epoch, c.block_hash), Some(c.payload), "epoch {epoch}");
        }
        s.record_proof_commit(0, 1);
        assert_eq!((s.prune(11), s.prune_proved_epochs(&[1, 11])), (1, 2));
        assert_eq!(files_and_bytes(tmp.path()).0, 9);
        assert_eq!(s.evictions(), [0, 1, 2]);
        assert_eq!(s.get(0, archive_chunk(0, 256).block_hash), None);
    }

    #[test]
    fn the_disk_budget_drops_expired_then_unverified_then_the_oldest_retained() {
        let one = {
            let tmp = tempfile::tempdir().unwrap();
            let mut s = SidecarStore::default().with_archive_dir(tmp.path());
            keep(&mut s, &archive_chunk(0, 256));
            s.disk_bytes()
        };
        for by_bytes in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let (bytes, files) = if by_bytes {
                (6 * one, 1000)
            } else {
                (u64::MAX, 6)
            };
            let mut s = SidecarStore::with_byte_budgets(10, 2, 1024, 1024)
                .with_disk_budget(bytes, files)
                .with_archive_dir(tmp.path());
            let held = |s: &SidecarStore| -> Vec<u64> {
                (0..40)
                    .filter(|&e| s.get(e, archive_chunk(e, 256).block_hash).is_some())
                    .collect()
            };
            for epoch in 10..16 {
                keep(&mut s, &archive_chunk(epoch, 256));
            }
            assert_eq!(s.evictions(), [0; 3]);

            let stray = archive_chunk(9, 256);
            s.evict_oldest_settled(stray.block_hash, 256);
            s.insert_from(Some(8), stray.clone()).unwrap();
            assert!(!s.is_retained(9, stray.block_hash));
            assert_eq!(
                read_persisted_sidecar(tmp.path(), 9, stray.block_hash).as_ref(),
                Some(&stray.payload),
                "a sidecar in memory has its file for a restart"
            );
            s.discard(9, stray.block_hash);
            assert_eq!(held(&s), [10, 11, 12, 13, 14, 15], "unverified took space");

            assert_eq!(s.prune(22), 0);
            s.record_proof_commit(11, 12);
            keep(&mut s, &archive_chunk(16, 256));
            assert_eq!(
                held(&s),
                [10, 12, 13, 14, 15, 16],
                "the expired one goes first"
            );
            assert_eq!(s.evictions(), [0, 1, 0]);

            for epoch in 17..20 {
                keep(&mut s, &archive_chunk(epoch, 256));
                assert_eq!((s.disk_len(), s.disk_bytes()), files_and_bytes(tmp.path()));
                assert_eq!(s.disk_len(), 6);
            }
            assert_eq!(held(&s), [14, 15, 16, 17, 18, 19]);
            assert_eq!(s.evictions(), [3, 1, 0], "broken retention is counted");
            drop(s);

            let s = SidecarStore::with_byte_budgets(10, 2, 1024, 1024)
                .with_disk_budget(if by_bytes { 3 * one } else { u64::MAX }, 3)
                .with_archive_dir(tmp.path());
            assert_eq!(held(&s), [15, 16, 17, 18, 19], "3 files and the memory");
            let mut s = s;
            for epoch in 15..20 {
                let hash = archive_chunk(epoch, 256).block_hash;
                assert!(s.retain(epoch, hash, |_| true).unwrap());
            }
            assert_eq!(held(&s), [17, 18, 19]);
            assert_eq!(files_and_bytes(tmp.path()).0, 3);
        }
    }

    #[test]
    fn a_set_disk_budget_is_honoured_and_unproven_sidecars_stay_under_it() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = SidecarStore::with_byte_budgets(10, 2, 1024, 1024).with_archive_dir(tmp.path());
        s.set_disk_budget(u64::MAX, 8);
        let held = |s: &SidecarStore| -> Vec<u64> {
            (0..40)
                .filter(|&e| s.get(e, archive_chunk(e, 256).block_hash).is_some())
                .collect()
        };
        for epoch in 10..15 {
            keep(&mut s, &archive_chunk(epoch, 256));
        }
        // Far past the retention window, with no proof committed: nothing is dropped.
        assert_eq!(s.prune(30), 0);
        assert_eq!(held(&s), [10, 11, 12, 13, 14]);
        assert_eq!(s.evictions(), [0; 3]);
        assert_eq!(s.unproven_overdue_epochs(30), 5);
        // Over the budget, the oldest go and the store stays at the budget.
        for epoch in 15..20 {
            keep(&mut s, &archive_chunk(epoch, 256));
        }
        assert_eq!(s.disk_len(), 8);
        assert_eq!(held(&s), [12, 13, 14, 15, 16, 17, 18, 19]);
    }

    #[test]
    fn unverified_files_leave_the_disk_before_older_retained_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let open = |files| {
            SidecarStore::with_byte_budgets(10, 2, 1024, 1024)
                .with_disk_budget(u64::MAX, files)
                .with_archive_dir(tmp.path())
        };
        let mut s = open(6);
        for epoch in 0..6 {
            keep(&mut s, &archive_chunk(epoch, 256));
        }
        drop(s);

        let mut s = open(4);
        for epoch in 0..2 {
            let hash = archive_chunk(epoch, 256).block_hash;
            assert!(s.retain(epoch, hash, |_| true).unwrap());
        }
        keep(&mut s, &archive_chunk(6, 256));
        keep(&mut s, &archive_chunk(7, 256));
        let held: Vec<u64> = (0..8)
            .filter(|&e| s.get(e, archive_chunk(e, 256).block_hash).is_some())
            .collect();
        assert_eq!(held, [0, 1, 5, 6, 7]);
    }

    #[test]
    fn a_retained_sidecar_is_not_replaced_by_what_a_peer_sends_later() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = SidecarStore::with_byte_budgets(10, 1, 1024, 1024).with_archive_dir(tmp.path());
        let (old, new) = (archive_chunk(1, 256), archive_chunk(2, 256));
        keep(&mut s, &old);
        keep(&mut s, &new);
        assert_eq!(s.get_in_memory(1, old.block_hash), None);

        s.evict_oldest_settled(old.block_hash, 256);
        let mut bad = old.clone();
        bad.payload = Bytes::from(vec![1; 200]);
        assert_eq!(s.insert_from(Some(8), bad), Ok(InsertOutcome::Complete));
        assert_eq!(s.get(1, old.block_hash), Some(old.payload.clone()));
        assert_eq!(s.settle(1, old.block_hash, |_| false), Some(false));
        assert!(s.is_retained(1, old.block_hash) && s.is_retained(2, new.block_hash));
        assert_eq!(s.get(1, old.block_hash), Some(old.payload));

        let forged = archive_chunk(3, 256);
        s.insert_from(Some(8), forged.clone()).unwrap();
        assert_eq!(s.unretained(), [(3, forged.block_hash)]);
        assert!(!s.retain(3, forged.block_hash, |_| false).unwrap());
        assert!(!s.is_complete(3, forged.block_hash));
        assert_eq!(files_and_bytes(tmp.path()).0, 2);
    }

    #[test]
    fn a_sidecar_that_cannot_be_written_does_not_stop_the_live_tip() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gone");
        let mut s = SidecarStore::with_byte_budgets(10, 2, 1024, 1024).with_archive_dir(&dir);
        std::fs::remove_dir(&dir).unwrap();
        for epoch in 0..6 {
            let c = archive_chunk(epoch, 256);
            s.evict_oldest_settled(c.block_hash, 256);
            assert_eq!(s.insert(c.clone()), Ok(InsertOutcome::Complete));
            assert!(s.retain(epoch, c.block_hash, |_| true).is_err());
            assert_eq!(s.get(epoch, c.block_hash), Some(c.payload));
        }
        assert_eq!((s.disk_len(), s.evictions()), (0, [4, 0, 0]));
    }
}
