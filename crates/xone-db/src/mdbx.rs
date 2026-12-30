//! The MDBX environment of ADR-005 (section 4). `libmdbx` holds the FFI `unsafe` for this (the audit row is in `docs/assurance/`).
//! This module additionally reconstructs a `Table` from a cached DBI so point reads do not
//! call `mdbx_dbi_open` on every access. A DBI is valid for the life of the environment
//! and may be shared across transactions (libmdbx `open_table`).
//!
//! Open mode: `SyncMode::Durable`, WRITEMAP on (Reth's default): a commit updates the map in
//! place, so the kernel writes a page dirtied by many commits once instead of MDBX writing it per
//! commit (net 2040 blocks 1..20000: commit 86 s -> 65 s). A commit that returned is on the device, so the
//! commit is the publication point of a generation. Tables are created once, at open; a table
//! name is part of the on-disk contract. A follower that does not sign may open it in group-commit
//! mode instead ([`Env::open_with`]): its commits become steady at [`Env::sync`].
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fs, mem,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::{Duration, Instant},
};

use libmdbx::{
    Database, DatabaseOptions, Mode, ReadWriteOptions, SyncMode, Table, TableFlags, Transaction,
    WriteFlags, WriteMap, RO, RW,
};

use crate::{
    migrations,
    slotfilter::{self, SlotFilter, Stamp},
    Cause,
};
use alloy_primitives::B256;

/// The bound of a function that reads through a read or a write transaction ([`Tx`]).
pub use libmdbx::TransactionKind;

mod batch;
mod hsdup;
mod hspack;
mod reclaim;
mod reclaim_layout;
mod sorted;
pub use reclaim::{
    reclaim, reclaim_pending, reclaim_with, recover_reclaim_geometry, ReclaimLimits, Reclaimed,
};
pub use sorted::SortedReader;

/// The tables of `chain.mdbx`. Block-keyed tables put the block number first (big endian), so an
/// unwind deletes a key range; the others carry a changeset (ADR-005 section 1, unwind rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum T {
    /// `gen` u64 LE, `manifest` 257 bytes, `committed` (the committed V2 block).
    Meta,
    /// u64 BE to hash.
    CanonicalHeaders,
    /// hash to u64 BE.
    HeaderNumbers,
    /// `segment u8 || block u64 BE` to frame start offset u64 LE: headers, bodies and receipts.
    SegIdx,
    /// Schema 1 only (address to account RLP): read and emptied by the migration, never written.
    PlainAccounts,
    /// Schema 1 only (`address || slot` to 32 bytes): see [`T::PlainAccounts`].
    PlainStorage,
    /// code hash to code.
    Bytecodes,
    /// keccak(address) to account RLP: the canonical account state (what snap serves and heals from).
    HashedAccounts,
    /// Canonical storage state: MDBX DUP_SORT on `keccak(address)`, each duplicate
    /// `keccak(slot) || value`. The `Tx` API still uses the logical key `keccak(address) || keccak(slot)`.
    HashedStorages,
    /// hash to the address (20 bytes) or slot (32 bytes) it came from. Optional: filled by execution
    /// and installs, used only to show an address; no read of state needs it.
    Preimages,
    /// `block || keccak(address)` to `0` (absent) or `1 || account RLP`: the whole prior record.
    AccountChangeSets,
    /// `block || keccak(address) || keccak(slot)` to the prior 32 bytes.
    StorageChangeSets,
    /// block to the new values the block wrote (kept for a reorg that re-adopts it).
    BlockDiffs,
    /// block to the executor's own rows (`Record::aux`).
    Aux,
    /// hash to an executed block that is not canonical.
    SideBlocks,
    /// hash to a block stored without parent state.
    Stateless,
    ConsensusEpoch,
    ConsensusSnapshot,
    /// stage name to the checkpoint, u64 BE.
    Stages,
    StagedHeaders,
    StagedBodies,
    /// transaction hash to `block u64 BE || index u32 BE`, for every canonical block's transactions.
    TxLookup,
    /// `--state.disk`: the nodes of the state tries of 32 bytes or more, by position: `0 ||
    /// nibbles` for the account trie, `1 || keccak(address) || nibbles` for a storage trie (one byte
    /// per nibble), to the node's RLP. The `Meta` row `trieroot` says which state root they are.
    TrieNodes,
    /// A snap download in progress: `p` to the pivot root and the cursors, `1 || keccak(address)` to
    /// the storage cursor of that account (see `xone_sync::mdbx::snapstate`). Emptied by the install.
    SnapProgress,
    /// `--gcmode archive` only: `keccak(address) || block u64 BE` to the account before `block` changed
    /// it (the [`T::AccountChangeSets`] value). The state of account `a` after block `n` is the first
    /// row of `a` above `n`, else `HashedAccounts`: one cursor seek. An unwind deletes the rows of the
    /// blocks it removes.
    AccountHistory,
    /// `--gcmode archive` only: `keccak(address) || keccak(slot) || block u64 BE` to the prior 32
    /// bytes, read as [`T::AccountHistory`] over `HashedStorages`.
    StorageHistory,
    /// `--gcmode archive` after histidx publication: sharded change-height lists that locate
    /// the prior value in [`T::AccountChangeSets`]. Key `keccak(address) || last block u64 BE`.
    AccountHistIdx,
    /// Storage twin of [`T::AccountHistIdx`]: `keccak(address) || keccak(slot) || last block u64 BE`.
    StorageHistIdx,
    /// block u64 BE to the total difficulty after that canonical block (big-endian, no leading
    /// zeros), as geth's td rows. Written with each block from the parent's row, so a datadir
    /// starts the index at genesis or where the node first knew its exact total difficulty.
    TotalDifficulty,
    /// Address/topic-to-block log index: `0 || address(20) || block u64 BE` or
    /// `1 || topic(32) || block u64 BE`. Coverage lives in `Meta` key `logindex`.
    LogIndex,
    /// The v2 layout of the log index: `0 || address(20) || chunk u32 BE` or
    /// `1 || topic(32) || chunk u32 BE` to the block offsets in that chunk of 65,536 blocks.
    /// `Meta` key `logindex2` publishes it (see `xone_sync::mdbx::logindex`).
    LogBitmaps,
    /// Receipts kept below the receipt floor for selected contracts:
    /// `block u64 BE || index u32 BE` to the receipt's `MarshalBinary` bytes.
    SelectiveReceipts,
    /// Old derived jumpdest analysis keyed by code hash. No longer read or written:
    /// the node analyses code when it loads it. Kept so old datadirs open.
    CodeAnalysis,
    /// Optional per-transaction state diffs of a canonical block. Key: block u64 BE.
    /// Value: versioned list of incremental `StateDiff`s, one per transaction. Absent when
    /// `--history.tx-state` is off. Dropped when the block is unwound.
    TxStateHist,
    /// Raw consensus-RLP block access list (EIP-7928) of an executed Amsterdam block.
    /// Key: `block u64 BE || block hash`. Created empty by schema 3; dropped with the block on
    /// an unwind and with the state window on a prune.
    BlockAccessLists,
    /// `--witness.keep`: the execution witnesses of the last heads, in the RPC form
    /// (`WIT1 ||` the JSON of `debug_executionWitness`). Key: `block u64 BE || block hash`. Created
    /// empty on open, so an older datadir gets it on its first open with this build (no schema
    /// change; an older build ignores the table). A cache keyed by block hash: each write drops
    /// the rows above its height and those below its window; no unwind or prune touches it.
    Witnesses,
    /// `--store-reward`: epoch-switch block u64 BE to `block hash || JSON` of the reward record
    /// (geth `--store-reward` file; amounts as decimal strings). Written after the block's state is
    /// final, dropped with the block on an unwind, kept by history pruning.
    Rewards,
    /// `--state.archive-proofs`: the versions of the [`T::TrieNodes`] rows (key and value in
    /// `xone_sync::mdbx::archive_trie`). Created empty on open (no schema change; an older build
    /// ignores the table).
    ArchiveTrie,
    /// Segment id (u8) to the prune mode and the first block the segment still holds
    /// (`xone_sync::mdbx::prune`). Created empty on open; an older build ignores it.
    PruneCheckpoints,
}

static HS_APPEND_BATCHES: AtomicU64 = AtomicU64::new(0);
static HS_OVERLAP_BATCHES: AtomicU64 = AtomicU64::new(0);

/// Counts one `HashedStorages` batch by the path it took ([`Tx::hashed_storage_write_paths`]).
fn count_hs_write_path(t: T, append: bool) {
    if t == T::HashedStorages {
        let c = if append {
            &HS_APPEND_BATCHES
        } else {
            &HS_OVERLAP_BATCHES
        };
        c.fetch_add(1, Ordering::Relaxed);
    }
}

impl T {
    pub const ALL: [T; 39] = [
        T::Meta,
        T::CanonicalHeaders,
        T::HeaderNumbers,
        T::SegIdx,
        T::PlainAccounts,
        T::PlainStorage,
        T::Bytecodes,
        T::CodeAnalysis,
        T::HashedAccounts,
        T::HashedStorages,
        T::Preimages,
        T::AccountChangeSets,
        T::StorageChangeSets,
        T::BlockDiffs,
        T::Aux,
        T::SideBlocks,
        T::Stateless,
        T::ConsensusEpoch,
        T::ConsensusSnapshot,
        T::Stages,
        T::StagedHeaders,
        T::StagedBodies,
        T::TxLookup,
        T::TrieNodes,
        T::SnapProgress,
        T::AccountHistory,
        T::StorageHistory,
        T::TotalDifficulty,
        T::LogIndex,
        T::LogBitmaps,
        T::SelectiveReceipts,
        T::AccountHistIdx,
        T::StorageHistIdx,
        T::TxStateHist,
        T::BlockAccessLists,
        T::Witnesses,
        T::Rewards,
        T::ArchiveTrie,
        T::PruneCheckpoints,
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            T::Meta => "Meta",
            T::CanonicalHeaders => "CanonicalHeaders",
            T::HeaderNumbers => "HeaderNumbers",
            T::SegIdx => "SegIdx",
            T::PlainAccounts => "PlainAccountState",
            T::PlainStorage => "PlainStorageState",
            T::Bytecodes => "Bytecodes",
            T::HashedAccounts => "HashedAccounts",
            T::HashedStorages => "HashedStorages",
            T::Preimages => "Preimages",
            T::AccountChangeSets => "AccountChangeSets",
            T::StorageChangeSets => "StorageChangeSets",
            T::BlockDiffs => "BlockDiffs",
            T::Aux => "Aux",
            T::SideBlocks => "SideBlocks",
            T::Stateless => "Stateless",
            T::ConsensusEpoch => "ConsensusEpoch",
            T::ConsensusSnapshot => "ConsensusSnapshot",
            T::Stages => "Stages",
            T::StagedHeaders => "StagedHeaders",
            T::StagedBodies => "StagedBodies",
            T::TxLookup => "TxLookup",
            T::TrieNodes => "TrieNodes",
            T::SnapProgress => "SnapProgress",
            T::AccountHistory => "AccountHistory",
            T::StorageHistory => "StorageHistory",
            T::TotalDifficulty => "TotalDifficulty",
            T::LogIndex => "LogIndex",
            T::LogBitmaps => "LogBitmaps",
            T::SelectiveReceipts => "SelectiveReceipts",
            T::CodeAnalysis => "CodeAnalysis",
            T::AccountHistIdx => "AccountHistIdx",
            T::StorageHistIdx => "StorageHistIdx",
            T::TxStateHist => "TxStateHist",
            T::BlockAccessLists => "BlockAccessLists",
            T::Witnesses => "Witnesses",
            T::Rewards => "Rewards",
            T::ArchiveTrie => "ArchiveTrie",
            T::PruneCheckpoints => "PruneCheckpoints",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("mdbx: {0}{hint}", hint = capacity_hint(.0))]
pub struct MdbxError(#[from] pub libmdbx::Error);

impl MdbxError {
    /// A row the store cannot decode.
    pub fn corrupted() -> Self {
        Self(libmdbx::Error::Corrupted)
    }

    /// A cooperative cancel or a contended environment.
    pub fn busy() -> Self {
        Self(libmdbx::Error::Busy)
    }

    /// The map reached its maximum size.
    pub fn map_full() -> Self {
        Self(libmdbx::Error::MapFull)
    }
}

/// What an operator does about a full map.
fn capacity_hint(e: &libmdbx::Error) -> &'static str {
    match e {
        libmdbx::Error::MapFull => {
            " (chain.mdbx reached its maximum size: restart with a larger --db.max-size; committed data is intact)"
        }
        libmdbx::Error::ReadersFull => {
            " (every MDBX reader slot is held: long or leaked read transactions; see Env::readers and the `mdbx: long reader` log lines, then retry)"
        }
        libmdbx::Error::WannaRecovery => {
            " (the database was not closed cleanly; run `xone db recover --datadir <datadir>` with the node stopped and some free disk space, then retry)"
        }
        _ => "",
    }
}

/// Reader slots of the environment: an explicit bound instead of MDBX's CPU-derived default.
/// RPC workers, the follower, snap serving and the scrape each hold one per open read.
pub const MAX_READERS: u32 = 1024;
/// A read transaction open longer than this is reported by [`Env::long_readers`] and logged once.
pub const LONG_READER: Duration = Duration::from_secs(60);

/// The read transactions this process holds, for diagnosis. Never used to end a reader: a read
/// transaction ends only when its owner drops it, so a page it borrowed stays valid while used.
#[derive(Default)]
struct Readers {
    next: u64,
    /// id -> (opened, thread name, already logged as long, snapshot txn id)
    open: BTreeMap<u64, (Instant, String, bool, u64)>,
}

/// What [`Env::readers`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderStats {
    /// Read transactions this process holds now.
    pub open: usize,
    /// The slot bound ([`MAX_READERS`]).
    pub max: u32,
    /// Age of the oldest open read transaction.
    pub oldest: Option<Duration>,
    /// Newest transaction id minus the oldest snapshot a reader of this process holds.
    pub lag_txns: u64,
    /// Reader slots in use in the environment, other processes included.
    pub slots_all: usize,
    /// Bytes of free pages that `xone db compact` would give back; 0 when unreadable.
    pub freelist_bytes: u64,
    /// Bytes up to the last used page (free pages included); 0 when unreadable.
    pub used_bytes: u64,
}

/// Lag in transactions at which a reader is logged as one that blocks page reuse.
pub const READER_LAG_WARN: u64 = 10_000;

/// Deregisters a read transaction when it drops.
struct ReaderGuard {
    id: u64,
    readers: Arc<Mutex<Readers>>,
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        self.readers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .open
            .remove(&self.id);
    }
}

// The MDBX map geometry (`--db.max-size`, `--db.growth-step`): the largest the database may grow
// to and the step it grows by. Durability (`SyncMode`) is independent of it.

/// MDBX kernel readahead policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReadAhead {
    /// Random-read default: disable kernel readahead.
    #[default]
    Auto,
    /// Enable kernel readahead (bulk / sequential scans).
    On,
    /// Disable kernel readahead (the same as `Auto`).
    Off,
}

impl ReadAhead {
    /// `auto`, `on`, or `off`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            _ => Err(format!("db.readahead: {s:?} is not auto, on or off")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// `MDBX_NORDAHEAD` when kernel readahead should stay off.
    pub fn no_rdahead(self) -> bool {
        !matches!(self, Self::On)
    }
}

/// The MDBX map geometry (`--db.max-size`, `--db.growth-step`): the largest the database may grow
/// to and the step it grows by. Durability (`SyncMode`) is independent of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    pub max_size: usize,
    pub growth_step: usize,
    /// `--db.page-size`: the MDBX page size of a database created by this open; `None` is
    /// MDBX's default, the OS page size (4 KiB on most hosts, 16 KiB on Apple Silicon). It is fixed at creation: an existing database keeps its own, and a
    /// request for another one is refused by [`Geometry::check_existing`].
    pub page_size: Option<usize>,
}

/// 1 TiB and 64 MiB: the geometry before these settings existed.
pub const DEFAULT_MAX_SIZE: usize = 1 << 40;
pub const DEFAULT_GROWTH_STEP: usize = 64 << 20;
/// Bounds that hold for the default 4 KiB page: MDBX addresses at most 2^31 pages (8 TiB).
pub const MIN_MAX_SIZE: usize = 16 << 20;
pub const MAX_MAX_SIZE: usize = 8 << 40;
pub const MIN_GROWTH_STEP: usize = 1 << 20;
/// Page sizes accepted for a new database: powers of two from 4 KiB (the default) to 64 KiB, the
/// largest MDBX supports.
pub const MIN_PAGE_SIZE: usize = 4 << 10;
pub const MAX_PAGE_SIZE: usize = 64 << 10;
const DEFAULT_PAGE_SIZE: usize = 4 << 10;
/// MDBX addresses at most 2^31 pages: the largest map is that many pages of the page size.
const MAX_PAGES: usize = 1 << 31;

impl Default for Geometry {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_MAX_SIZE,
            growth_step: DEFAULT_GROWTH_STEP,
            page_size: None,
        }
    }
}

impl Geometry {
    /// The bounds MDBX takes with the page size (8 TiB for the default 4 KiB page, 2^31 pages in
    /// general), a supported page size, and a step no larger than the map.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(p) = self.page_size {
            if !p.is_power_of_two() || !(MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&p) {
                return Err(format!(
                    "db.page-size {p} must be a power of two from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE} bytes"
                ));
            }
        }
        let page = self.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
        let max = if page == DEFAULT_PAGE_SIZE {
            MAX_MAX_SIZE
        } else {
            page.saturating_mul(MAX_PAGES)
        };
        if !(MIN_MAX_SIZE..=max).contains(&self.max_size) {
            return Err(format!(
                "db.max-size {} is outside {MIN_MAX_SIZE}..={max} bytes for a {page} byte page",
                self.max_size
            ));
        }
        if self.growth_step < MIN_GROWTH_STEP || self.growth_step > self.max_size {
            return Err(format!(
                "db.growth-step {} must be at least {MIN_GROWTH_STEP} bytes and at most db.max-size",
                self.growth_step
            ));
        }
        Ok(())
    }

    /// An existing database at `path` (the `chain.mdbx` directory) must fit the maximum: MDBX
    /// would otherwise refuse to open it, or keep its own larger geometry.
    pub fn check_existing(&self, path: &Path) -> Result<(), String> {
        let data = path.join("mdbx.dat");
        let size = match fs::metadata(&data) {
            Ok(m) => m.len(),
            Err(_) => return Ok(()),
        };
        if size > u64::try_from(self.max_size).unwrap_or(u64::MAX) {
            return Err(format!(
                "{} holds {size} bytes, above db.max-size {}: raise --db.max-size",
                data.display(),
                self.max_size
            ));
        }
        // the page size is fixed when the database is created: another one cannot apply
        if let Some(want) = self.page_size {
            let have = Env::open_read_only(path)
                .and_then(|e| e.page_size())
                .map_err(|e| format!("{}: reading its page size: {e}", data.display()))?;
            if have != want {
                return Err(format!(
                    "{} was created with a {have} byte page, not the {want} of --db.page-size: \
                     drop the flag, or create a new datadir",
                    data.display()
                ));
            }
        }
        Ok(())
    }
}

/// The layout of `HashedStorages` is recorded in its own small table, written when `HashedStorages` is made
/// or migrated. It is not in `Meta` or `Aux`: callers count the rows of those.
/// The layout of `HashedStorages`: one of three mutually exclusive layouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum HsMode {
    /// Unique-key rows of 64-byte keys, as a datadir written before DUP_SORT keeps them.
    LegacyUnique = 0,
    /// DUP_SORT account keys plus slot subkeys.
    DupSort = 1,
    /// Unique-key packed multi-slot buckets (schema 11+).
    Packed = 2,
}

impl HsMode {
    /// The mode a stored byte stands for; an unknown byte reads as [`HsMode::LegacyUnique`].
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DupSort,
            2 => Self::Packed,
            _ => Self::LegacyUnique,
        }
    }
}

const HS_LAYOUT_TABLE: &str = "_HashedStoragesLayout";
const HS_LAYOUT: &[u8] = b"layout";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HsLayout {
    Dup,
    Packed,
}

fn hs_layout_table<'t>(tx: &'t Transaction<'_, RW, WriteMap>) -> R<Table<'t>> {
    Ok(match tx.open_table(Some(HS_LAYOUT_TABLE)) {
        Ok(tb) => tb,
        Err(_) => tx.create_table(Some(HS_LAYOUT_TABLE), TableFlags::default())?,
    })
}

fn hs_record(tx: &Transaction<'_, RW, WriteMap>) -> R<()> {
    hs_record_layout(tx, HsLayout::Dup)
}

fn hs_record_layout(tx: &Transaction<'_, RW, WriteMap>, layout: HsLayout) -> R<()> {
    let tb = hs_layout_table(tx)?;
    let val: &[u8] = match layout {
        HsLayout::Dup => b"dup",
        HsLayout::Packed => b"packed",
    };
    tx.put(&tb, HS_LAYOUT, val, WriteFlags::UPSERT)?;
    Ok(())
}

fn hs_recorded_layout<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
) -> R<Option<HsLayout>> {
    Ok(tx
        .get::<Cow<'_, [u8]>>(tb, HS_LAYOUT)?
        .and_then(|v| match &*v {
            b"dup" => Some(HsLayout::Dup),
            b"packed" => Some(HsLayout::Packed),
            _ => None,
        }))
}

/// The layout of `TrieNodes`: a database created by this version keeps it DUP_SORT by owner
/// and records so here, in the transaction that creates the table. A database without
/// the record (made by an older version) keeps its unique-key table and is read as such.
const TN_LAYOUT_TABLE: &str = "_TrieNodesLayout";

/// The layout record table, made when missing (empty: the unique-key layout). A failed table open
/// in a write transaction that then commits trips an MDBX assertion, so the table is opened or made,
/// never only tried.
fn tn_layout_table<'t>(tx: &'t Transaction<'_, RW, WriteMap>) -> R<Table<'t>> {
    Ok(match tx.open_table(Some(TN_LAYOUT_TABLE)) {
        Ok(tb) => tb,
        Err(_) => tx.create_table(Some(TN_LAYOUT_TABLE), TableFlags::default())?,
    })
}

fn tn_record(tx: &Transaction<'_, RW, WriteMap>, dup: bool) -> R<()> {
    let tb = tn_layout_table(tx)?;
    let v: &[u8] = if dup { b"dup" } else { b"unique" };
    tx.put(&tb, HS_LAYOUT, v, WriteFlags::UPSERT)?;
    Ok(())
}

fn tn_dup_in<K: TransactionKind>(tx: &Transaction<'_, K, WriteMap>, tb: &Table<'_>) -> R<bool> {
    Ok(tx
        .get::<Cow<'_, [u8]>>(tb, HS_LAYOUT)?
        .is_some_and(|v| &*v == b"dup"))
}

fn hs_recorded(tx: &Transaction<'_, RW, WriteMap>) -> R<Option<HsLayout>> {
    let Ok(tb) = tx.open_table(Some(HS_LAYOUT_TABLE)) else {
        return Ok(None);
    };
    hs_recorded_layout(tx, &tb)
}

/// The layout of `HashedStorages`, read without writing: the recorded layout, else what libmdbx
/// says about the table, else what its rows say (a DUP_SORT row is keyed by the 32-byte account).
/// A missing table whose rows wait in TMP (an interrupted migration) is DUP_SORT.
fn hs_mode_in<K: TransactionKind>(tx: &Transaction<'_, K, WriteMap>) -> R<HsMode> {
    if let Ok(tb) = tx.open_table(Some(HS_LAYOUT_TABLE)) {
        match hs_recorded_layout(tx, &tb)? {
            Some(HsLayout::Packed) => return Ok(HsMode::Packed),
            Some(HsLayout::Dup) => return Ok(HsMode::DupSort),
            None => {}
        }
    }
    let Ok(tb) = tx.open_table(Some(hsdup::NAME)) else {
        return Ok(if tx.open_table(Some(hsdup::TMP)).is_ok() {
            HsMode::DupSort
        } else {
            HsMode::LegacyUnique
        });
    };
    let dup = match tx.table_flags(&tb) {
        Ok(f) => f.contains(TableFlags::DUP_SORT),
        Err(_) => {
            let mut cur = tx.cursor(&tb)?;
            cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
                .is_some_and(|(k, _)| k.len() != 64)
        }
    };
    Ok(if dup {
        HsMode::DupSort
    } else {
        HsMode::LegacyUnique
    })
}

impl MdbxError {
    /// A full map or disk is `NoSpace`; every other failure is `Io`.
    pub fn cause(&self) -> Cause {
        use libmdbx::Error as E;
        match &self.0 {
            E::MapFull | E::UnableExtendMapsize | E::Other(28) => Cause::NoSpace,
            _ => Cause::Io,
        }
    }
}

type R<V> = Result<V, MdbxError>;

fn options(sync_mode: SyncMode, g: Geometry, readahead: ReadAhead) -> DatabaseOptions {
    DatabaseOptions {
        no_rdahead: readahead.no_rdahead(),
        max_tables: Some(64),
        mode: Mode::ReadWrite(ReadWriteOptions {
            sync_mode,
            max_size: Some(isize::try_from(g.max_size).unwrap_or(isize::MAX)),
            growth_step: Some(isize::try_from(g.growth_step).unwrap_or(isize::MAX)),
            ..Default::default()
        }),
        page_size: g.page_size.map(libmdbx::PageSize::Set),
        max_readers: Some(MAX_READERS),
        ..Default::default()
    }
}

/// The page counts of one table (MDBX `mdbx_dbi_stat`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableStat {
    pub entries: u64,
    pub depth: u32,
    pub branch_pages: u64,
    pub leaf_pages: u64,
    pub overflow_pages: u64,
    pub page_size: u32,
}

impl TableStat {
    /// Bytes of the table's pages.
    pub fn bytes(&self) -> u64 {
        self.branch_pages
            .saturating_add(self.leaf_pages)
            .saturating_add(self.overflow_pages)
            .saturating_mul(u64::from(self.page_size))
    }
}

fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The snap tables a bulk-load session covers, in [BulkLoad::slots] order.
pub const BULK_TABLES: [T; 3] = [T::HashedAccounts, T::HashedStorages, T::Bytecodes];

/// One table's bulk-load session.
#[derive(Debug, Default, Clone)]
struct BulkSlot {
    /// The session is on: the table was empty when it began and every write since was appended.
    on: bool,
    /// A session began on this table at some point.
    began: bool,
    appended_rows: u64,
    appended_batches: u64,
    /// Batches written by the upsert path after the session ended, or while it never began.
    other_batches: u64,
    ended: Option<String>,
}

/// Bulk-load sessions of [BULK_TABLES]: while a table's session is on, its ordered writes that
/// lie strictly above the last stored key go in with MDBX_APPEND (dense pages); the first
/// ordered write that overlaps stored rows, or the first plain put, delete or clear of the table,
/// ends the session for good and later writes use the current paths.
#[derive(Debug, Default)]
pub struct BulkLoad {
    slots: [BulkSlot; 3],
}

/// What one table's bulk-load session did ([Env::snap_bulk_load_report]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkLoadReport {
    pub table: &'static str,
    pub on: bool,
    pub began: bool,
    pub appended_rows: u64,
    pub appended_batches: u64,
    pub other_batches: u64,
    pub ended: Option<String>,
}

fn bulk_index(t: T) -> Option<usize> {
    BULK_TABLES.iter().position(|b| *b == t)
}

impl BulkLoad {
    /// Notes an ordered write of t that took the append path (append) or not.
    fn note_ordered(&mut self, t: T, append: bool, rows: usize) {
        let Some(i) = bulk_index(t) else { return };
        let s = &mut self.slots[i];
        if append && s.on {
            s.appended_rows += rows as u64;
            s.appended_batches += 1;
        } else {
            s.other_batches += 1;
            if s.on && !append {
                s.on = false;
                s.ended = Some("a write overlapped stored rows".into());
            }
        }
    }

    /// Ends the session of t for good, if it is on.
    fn end(&mut self, t: T, reason: &str) {
        let Some(i) = bulk_index(t) else { return };
        let s = &mut self.slots[i];
        if s.on {
            s.on = false;
            s.ended = Some(reason.to_string());
        }
    }
}

impl Env {
    /// Begins a bulk-load session on each empty table of [BULK_TABLES]. A table that holds rows
    /// (a resumed download) gets none. Returns the tables whose session began.
    pub fn begin_snap_bulk_load(&self) -> R<Vec<T>> {
        let rd = self.read()?;
        let mut empty = Vec::new();
        for t in BULK_TABLES {
            if rd.is_empty(t)? {
                empty.push(t);
            }
        }
        drop(rd);
        let mut b = self.bulk.lock().unwrap_or_else(PoisonError::into_inner);
        for t in &empty {
            if let Some(i) = bulk_index(*t) {
                let s = &mut b.slots[i];
                *s = BulkSlot {
                    on: true,
                    began: true,
                    ..BulkSlot::default()
                };
            }
        }
        Ok(empty)
    }

    /// Ends every bulk-load session for good (heal, reconcile, catch-up, a pivot move).
    pub fn end_snap_bulk_load(&self, reason: &str) {
        let mut b = self.bulk.lock().unwrap_or_else(PoisonError::into_inner);
        for t in BULK_TABLES {
            b.end(t, reason);
        }
    }

    /// Ends the bulk-load session of one table of [BULK_TABLES] for good.
    pub fn end_snap_bulk_load_of(&self, t: T, reason: &str) {
        let mut b = self.bulk.lock().unwrap_or_else(PoisonError::into_inner);
        b.end(t, reason);
    }

    /// Whether the bulk-load session of t is on.
    pub fn snap_bulk_load_on(&self, t: T) -> bool {
        let b = self.bulk.lock().unwrap_or_else(PoisonError::into_inner);
        bulk_index(t).is_some_and(|i| b.slots[i].on)
    }

    /// Per table of [BULK_TABLES]: its bulk-load session.
    pub fn snap_bulk_load_report(&self) -> Vec<BulkLoadReport> {
        let b = self.bulk.lock().unwrap_or_else(PoisonError::into_inner);
        BULK_TABLES
            .iter()
            .zip(b.slots.iter())
            .map(|(t, s)| BulkLoadReport {
                table: t.name(),
                on: s.on,
                began: s.began,
                appended_rows: s.appended_rows,
                appended_batches: s.appended_batches,
                other_batches: s.other_batches,
                ended: s.ended.clone(),
            })
            .collect()
    }
}

/// An open `chain.mdbx`.
pub struct Env {
    db: Database<WriteMap>,
    /// The directory `open` was given.
    path: std::path::PathBuf,
    readers: Arc<Mutex<Readers>>,
    /// Cached MDBX table handles. Valid for the life of this environment.
    dbis: RwLock<HashMap<String, u32>>,
    /// `--db.readahead`.
    pub readahead: ReadAhead,
    /// The layout of `HashedStorages` ([`HsMode`]). Recorded in [`HS_LAYOUT_TABLE`] because
    /// libmdbx `table_flags` fails with `InvalidValue` on a table opened in a fresh write transaction.
    hs_mode: std::sync::atomic::AtomicU8,
    /// The layout of `TrieNodes`: true for DUP_SORT ([`TN_LAYOUT_TABLE`]).
    tn_dup: std::sync::atomic::AtomicBool,
    /// The open batch ([`Env::begin_batch`]); `None`: every write transaction commits to MDBX.
    batch: RwLock<Option<Arc<batch::Overlay>>>,
    /// Held by a write transaction of a batch and by a flush ([`batch::Gate`]).
    gate: batch::Gate,
    /// Used database bytes observed at the last [`Env::release_pages`] call.
    last_release_used: std::sync::atomic::AtomicU64,
    /// Estimated bytes written since the last [`Env::release_pages`] call.
    written_since_release: std::sync::atomic::AtomicU64,
    /// The database page size, read once at open ([`read_page_bytes`]). [`Env::release_pages`],
    /// [`Env::maybe_release_pages`], [`Env::size`], [`Env::page_size`] and [`Env::readers`] use it
    /// instead of `mdbx_env_stat_ex`, which can borrow a write transaction that another thread owns
    /// (`MDBX_NOTLS`) and walk its dirty page list.
    page_bytes: u64,
    /// [`Env::attach_slot_filter`].
    slot_filter: std::sync::OnceLock<SlotFilter>,
    /// The bulk-load sessions of the snap tables ([`Env::begin_snap_bulk_load`]).
    bulk: Mutex<BulkLoad>,
    /// Stops the snap page-release thread ([`Env::watch_scan_pages`]); `true` while none runs.
    scan_watch_stop: Arc<std::sync::atomic::AtomicBool>,
    /// The snap page-release thread, while it runs.
    scan_watch: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// `RssFile` cap of [`Env::release_clean_pages_above_cap`]: [`Self::SCAN_RELEASE_RSS_FILE_BYTES`].
    /// A test lowers it so it does not depend on the `RssFile` of the whole test process.
    post_sync_release_cap: std::sync::atomic::AtomicU64,
}

/// A transaction. [`Rd`] reads, [`Wr`] also writes; dropping a `Wr` without `commit` aborts it.
pub struct Tx<'e, K: TransactionKind> {
    tx: Transaction<'e, K, WriteMap>,
    /// Set for a read transaction: its entry in [`Env::readers`]. Declared after `tx`, so the
    /// transaction ends before the entry goes.
    _reader: Option<ReaderGuard>,
    /// Environment-scoped DBI cache.
    dbis: &'e RwLock<HashMap<String, u32>>,
    /// [`Env::hs_mode`].
    hs_mode: &'e std::sync::atomic::AtomicU8,
    /// [`Env::tn_dup`].
    tn_dup: &'e std::sync::atomic::AtomicBool,
    /// [`Env::path`].
    env_path: &'e Path,
    /// [`Env::slot_filter`].
    slot_filter: &'e std::sync::OnceLock<SlotFilter>,
    /// [`Env::bulk`].
    bulk: &'e Mutex<BulkLoad>,
    /// The batch this transaction reads (and, for a write transaction, writes) through.
    ov: batch::Ov<'e>,
}
pub type Rd<'e> = Tx<'e, RO>;
pub type Wr<'e> = Tx<'e, RW>;

/// The page size of an open environment, from `mdbx_dbi_stat` on the main table in a read
/// transaction of its own. Unlike `mdbx_env_stat_ex`, this reads only that transaction, so it
/// never borrows a write transaction that another thread owns (`MDBX_NOTLS`). A failure is
/// returned, not replaced by a default page size.
fn read_page_bytes(db: &Database<WriteMap>) -> R<u64> {
    let tx = db.begin_ro_txn()?;
    let main = tx.open_table(None)?;
    Ok(u64::from(tx.table_stat(&main)?.page_size()))
}

impl Env {
    pub fn open(path: &Path, tables: &[&str]) -> R<Env> {
        Self::open_with(path, tables, true)
    }

    /// [`Env::open`]; with `durable` false the environment is `SyncMode::SafeNoSync`: a commit is not
    /// flushed, a crash of the system rolls the database back to the last steady commit (never to a
    /// torn one), and [`Env::sync`] makes the last commit steady. For group commit only.
    pub fn open_with(path: &Path, tables: &[&str], durable: bool) -> R<Env> {
        Self::open_geometry(path, tables, durable, Geometry::default())
    }

    /// [`Env::open_with`] with the map geometry `g` (validate it first, [`Geometry::validate`]).
    pub fn open_geometry(path: &Path, tables: &[&str], durable: bool, g: Geometry) -> R<Env> {
        Self::open_geometry_with(path, tables, durable, g, ReadAhead::Auto)
    }

    /// [`Env::open_geometry`] with a measured readahead policy.
    pub fn open_geometry_with(
        path: &Path,
        tables: &[&str],
        durable: bool,
        g: Geometry,
        readahead: ReadAhead,
    ) -> R<Env> {
        Self::open_layout(path, tables, durable, g, readahead, true, false)
    }

    /// [`Env::open_geometry_with`], creating a missing `HashedStorages` in the schema-11 packed
    /// bucket layout. An existing `HashedStorages` table keeps its layout either way.
    pub fn open_geometry_packed(
        path: &Path,
        tables: &[&str],
        durable: bool,
        g: Geometry,
        readahead: ReadAhead,
    ) -> R<Env> {
        Self::open_layout(path, tables, durable, g, readahead, true, true)
    }

    /// [`Env::open_geometry_packed`] for a new datadir kept at the previous layout
    /// (`--db.compat-schema previous`): a missing `HashedStorages` is created in the DUP_SORT
    /// layout of schema 10 and earlier, which a build that reads up to schema 10 reads. An
    /// existing `HashedStorages` table keeps its layout.
    pub fn open_geometry_previous(
        path: &Path,
        tables: &[&str],
        durable: bool,
        g: Geometry,
        readahead: ReadAhead,
    ) -> R<Env> {
        Self::open_geometry_with(path, tables, durable, g, readahead)
    }

    /// [`Env::open`], creating a missing `HashedStorages` in the schema-11 packed bucket layout.
    pub fn open_packed_hs(path: &Path, tables: &[&str]) -> R<Env> {
        Self::open_layout(
            path,
            tables,
            true,
            Geometry::default(),
            ReadAhead::Auto,
            true,
            true,
        )
    }

    /// [`Env::open`], creating a missing `TrieNodes` in the unique-key layout of older versions: a
    /// copy of an older database keeps its layout (its rows may have legacy keys), and tests open
    /// such a database. An existing table keeps its layout either way.
    pub fn open_unique_trie_nodes(path: &Path, tables: &[&str]) -> R<Env> {
        Self::open_layout(
            path,
            tables,
            true,
            Geometry::default(),
            ReadAhead::Auto,
            false,
            false,
        )
    }

    fn open_layout(
        path: &Path,
        tables: &[&str],
        durable: bool,
        g: Geometry,
        readahead: ReadAhead,
        trie_dup: bool,
        hs_packed: bool,
    ) -> R<Env> {
        fs::create_dir_all(path).map_err(|_| libmdbx::Error::Access)?;
        if reclaim::reclaim_pending(path) {
            reclaim::recover_reclaim_geometry(path).map_err(|_| libmdbx::Error::Incompatible)?;
        }
        let mode = if durable {
            SyncMode::Durable
        } else {
            SyncMode::SafeNoSync
        };
        let db = Database::<WriteMap>::open_with_options(path, options(mode, g, readahead))?;
        let page_bytes = read_page_bytes(&db)?;
        let env = Env {
            db,
            path: path.to_owned(),
            readers: Arc::default(),
            dbis: RwLock::default(),
            readahead,
            hs_mode: std::sync::atomic::AtomicU8::new(HsMode::LegacyUnique as u8),
            tn_dup: std::sync::atomic::AtomicBool::new(false),
            batch: RwLock::default(),
            gate: batch::Gate::default(),
            last_release_used: std::sync::atomic::AtomicU64::new(0),
            written_since_release: std::sync::atomic::AtomicU64::new(0),
            page_bytes,
            slot_filter: std::sync::OnceLock::new(),
            bulk: Mutex::default(),
            scan_watch_stop: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            scan_watch: Mutex::new(None),
            post_sync_release_cap: std::sync::atomic::AtomicU64::new(
                Self::SCAN_RELEASE_RSS_FILE_BYTES,
            ),
        };
        let tx = env.db.begin_rw_txn()?;
        {
            let mut dbis = env.dbis.write().unwrap_or_else(PoisonError::into_inner);
            for t in tables {
                let tb = match tx.open_table(Some(t)) {
                    Ok(tb) => tb,
                    // an interrupted migration dropped the old table and keeps its rows in TMP:
                    // migrate_hashed_storages creates the table from them
                    Err(_) if *t == hsdup::NAME && tx.open_table(Some(hsdup::TMP)).is_ok() => {
                        continue
                    }
                    Err(_) => {
                        let flags = if (*t == hsdup::TRIE && !trie_dup)
                            || (*t == hsdup::NAME && hs_packed)
                        {
                            TableFlags::default()
                        } else {
                            hsdup::flags_for(t)
                        };
                        let tb = tx.create_table(Some(t), flags)?;
                        if *t == hsdup::NAME {
                            if hs_packed {
                                hs_record_layout(&tx, HsLayout::Packed)?;
                                env.set_hs_mode(HsMode::Packed);
                            } else {
                                hs_record(&tx)?;
                                env.set_hs_mode(HsMode::DupSort);
                            }
                        }
                        if *t == hsdup::TRIE {
                            tn_record(&tx, trie_dup)?;
                        }
                        tb
                    }
                };
                dbis.insert((*t).to_string(), tb.dbi());
            }
        }
        if tables.contains(&hsdup::TRIE) {
            let tb = tn_layout_table(&tx)?;
            let tn = tn_dup_in(&tx, &tb)?;
            env.tn_dup.store(tn, std::sync::atomic::Ordering::Relaxed);
        }
        if tables.contains(&hsdup::NAME) {
            let tb = hs_layout_table(&tx)?;
            if hs_recorded_layout(&tx, &tb)? == Some(HsLayout::Packed) {
                env.set_hs_mode(HsMode::Packed);
            }
        }
        tx.commit()?;
        env.migrate_hashed_storages()?;
        Ok(env)
    }

    /// Rewrites a unique-key `HashedStorages` table to DUP_SORT account keys plus slot
    /// subkeys. A datadir already in that layout is left alone. The logical 64-byte
    /// keys and slot values are unchanged, so the state root is preserved.
    #[allow(unsafe_code)]
    fn migrate_hashed_storages(&self) -> R<()> {
        let tx = self.db.begin_rw_txn()?;
        let Ok(tb) = tx.open_table(Some(hsdup::NAME)) else {
            if tx.open_table(Some(hsdup::TMP)).is_ok() {
                drop(tx);
                return self.hs_fill_from_tmp();
            }
            return Ok(());
        };
        // the layout: the recorded one, else what libmdbx says, else what the rows say
        let recorded = hs_recorded(&tx)?;
        if recorded == Some(HsLayout::Packed) {
            self.set_hs_mode(HsMode::Packed);
            return Ok(());
        }
        let dup = match recorded {
            Some(HsLayout::Dup) => true,
            Some(HsLayout::Packed) => unreachable!(),
            None => match tx.table_flags(&tb) {
                Ok(f) => f.contains(TableFlags::DUP_SORT),
                Err(_) => {
                    let mut cur = tx.cursor(&tb)?;
                    match cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                        Some((k, _)) => k.len() != 64,
                        // an empty table of unknown layout: make it DUP_SORT, there is nothing to move
                        None => {
                            drop(cur);
                            // libmdbx aborts a table open or create that follows a drop in one transaction
                            unsafe { tx.drop_table(tb)? };
                            hsdup::forget(&self.dbis, hsdup::NAME);
                            tx.commit()?;
                            let tx = self.db.begin_rw_txn()?;
                            let new = tx.create_table(Some(hsdup::NAME), TableFlags::DUP_SORT)?;
                            hsdup::remember(&self.dbis, hsdup::NAME, new.dbi());
                            hs_record(&tx)?;
                            tx.commit()?;
                            self.set_hs_mode(HsMode::DupSort);
                            return Ok(());
                        }
                    }
                }
            },
        };
        if dup {
            if recorded.is_none() {
                hs_record(&tx)?;
            }
            self.set_hs_mode(HsMode::DupSort);
            if let Ok(tmp) = tx.open_table(Some(hsdup::TMP)) {
                // leftover of a finished migration
                unsafe { tx.drop_table(tmp)? };
                hsdup::forget(&self.dbis, hsdup::TMP);
            }
            tx.commit()?;
            return Ok(());
        }
        let tmp = tx.create_table(Some(hsdup::TMP), TableFlags::DUP_SORT)?;
        tx.clear_table(&tmp)?;
        let mut cur = tx.cursor(&tb)?;
        let mut row = cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
        while let Some((k, v)) = row {
            if k.len() == 64 {
                let mut data = Vec::with_capacity(32 + v.len());
                data.extend_from_slice(&k[32..]);
                data.extend_from_slice(&v);
                tx.put(&tmp, &k[..32], data, WriteFlags::UPSERT)?;
            } else if k.len() == 32 {
                tx.put(&tmp, &k, &v, WriteFlags::UPSERT)?;
            }
            row = cur.next()?;
        }
        tx.commit()?;

        // libmdbx aborts (MDBX_PROBLEM; an assertion in debug builds) a table open or create
        // that follows a drop in one transaction, so the drop commits on its own; a crash after it resumes from TMP at the next open
        let tx = self.db.begin_rw_txn()?;
        let old = tx.open_table(Some(hsdup::NAME))?;
        unsafe { tx.drop_table(old)? };
        hsdup::forget(&self.dbis, hsdup::NAME);
        tx.commit()?;
        self.hs_fill_from_tmp()
    }

    /// Last step of [`Env::migrate_hashed_storages`]: creates the DUP_SORT table from the
    /// rows in TMP, drops TMP and records the layout, in one transaction.
    #[allow(unsafe_code)]
    fn hs_fill_from_tmp(&self) -> R<()> {
        let tx = self.db.begin_rw_txn()?;
        let new = tx.create_table(Some(hsdup::NAME), TableFlags::DUP_SORT)?;
        let tmp = tx.open_table(Some(hsdup::TMP))?;
        let mut cur = tx.cursor(&tmp)?;
        let mut row = cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
        while let Some((k, v)) = row {
            tx.put(&new, &k, &v, WriteFlags::UPSERT)?;
            row = cur.next()?;
        }
        // the layout first: libmdbx aborts a table open that follows a drop in one transaction
        hs_record(&tx)?;
        drop(cur);
        unsafe { tx.drop_table(tmp)? };
        hsdup::forget(&self.dbis, hsdup::TMP);
        hsdup::remember(&self.dbis, hsdup::NAME, new.dbi());
        tx.commit()?;
        self.set_hs_mode(HsMode::DupSort);
        Ok(())
    }

    /// Opens an existing environment read-only: no table is created, nothing is written, and a
    /// running node may hold the same environment (MDBX readers do not block its writer).
    pub fn open_read_only(path: &Path) -> R<Env> {
        let db = Database::<WriteMap>::open_with_options(
            path,
            DatabaseOptions {
                max_tables: Some(64),
                mode: Mode::ReadOnly,
                max_readers: Some(MAX_READERS),
                ..Default::default()
            },
        )?;
        let (tn, hs_mode) = {
            let tx = db.begin_ro_txn()?;
            let tn = match tx.open_table(Some(TN_LAYOUT_TABLE)) {
                Ok(tb) => tn_dup_in(&tx, &tb)?,
                Err(_) => false,
            };
            (tn, hs_mode_in(&tx)?)
        };
        let page_bytes = read_page_bytes(&db)?;
        Ok(Env {
            db,
            path: path.to_owned(),
            readers: Arc::default(),
            dbis: RwLock::default(),
            readahead: ReadAhead::Auto,
            hs_mode: std::sync::atomic::AtomicU8::new(hs_mode as u8),
            tn_dup: std::sync::atomic::AtomicBool::new(tn),
            batch: RwLock::default(),
            gate: batch::Gate::default(),
            last_release_used: std::sync::atomic::AtomicU64::new(0),
            written_since_release: std::sync::atomic::AtomicU64::new(0),
            page_bytes,
            slot_filter: std::sync::OnceLock::new(),
            bulk: Mutex::default(),
            scan_watch_stop: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            scan_watch: Mutex::new(None),
            post_sync_release_cap: std::sync::atomic::AtomicU64::new(
                Self::SCAN_RELEASE_RSS_FILE_BYTES,
            ),
        })
    }

    /// Whether `TrieNodes` is the DUP_SORT layout of this version; false for a database
    /// made by an older version, read in its unique-key layout.
    pub fn trie_nodes_dup(&self) -> bool {
        self.tn_dup.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The layout of `HashedStorages` on this environment.
    fn hs_mode(&self) -> HsMode {
        HsMode::from_u8(self.hs_mode.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn set_hs_mode(&self, mode: HsMode) {
        self.hs_mode
            .store(mode as u8, std::sync::atomic::Ordering::Relaxed);
    }

    /// Physical packed buckets this thread has deleted whole in `del_range` of
    /// `HashedStorages`. Tests use it to tell a range delete from per-slot deletes.
    #[doc(hidden)]
    pub fn hs_whole_bucket_deletes(&self) -> usize {
        hspack::WHOLE_BUCKET_DELETES.with(|c| c.get())
    }

    /// Restarts the count read by [`Env::hs_whole_bucket_deletes`] on this thread.
    #[doc(hidden)]
    pub fn hs_reset_whole_bucket_deletes(&self) {
        hspack::WHOLE_BUCKET_DELETES.with(|c| c.set(0));
    }

    /// Stored `HashedStorages` rows this thread deleted to rewrite them in the non-append
    /// merge of `put_ordered`. Tests use it to check that a sparse update rewrites only the
    /// buckets that hold its slots.
    #[doc(hidden)]
    pub fn hs_merged_row_rewrites(&self) -> usize {
        hspack::MERGED_ROW_REWRITES.with(|c| c.get())
    }

    /// Restarts the count read by [`Env::hs_merged_row_rewrites`] on this thread.
    #[doc(hidden)]
    pub fn hs_reset_merged_row_rewrites(&self) {
        hspack::MERGED_ROW_REWRITES.with(|c| c.set(0));
    }

    /// Whether `HashedStorages` uses unique-key packed multi-slot buckets on this environment.
    pub fn hs_packed(&self) -> bool {
        self.hs_mode() == HsMode::Packed
    }

    /// The directory of the environment (`<store>/chain.mdbx`).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The page size the database was created with, read once at open. Does not call
    /// `mdbx_env_stat_ex`, so it is safe while another thread holds or commits a write transaction.
    pub fn page_size(&self) -> R<usize> {
        Ok(self.page_bytes as usize)
    }

    /// (map size, bytes up to the last used page) of the environment, from `mdbx_env_info_ex` and
    /// the page size read at open. Does not call `mdbx_env_stat_ex`, so it is safe while another
    /// thread holds or commits a write transaction.
    pub fn size(&self) -> R<(u64, u64)> {
        let info = self.db.info()?;
        let page = self.page_bytes;
        Ok((
            wide(info.map_size()),
            wide(info.last_pgno())
                .saturating_add(1)
                .saturating_mul(page),
        ))
    }

    /// Default write threshold (`256 MiB`) between automatic page-release calls during bulk loads.
    pub const RELEASE_THRESHOLD_BYTES: u64 = 256 << 20;

    /// Resident file-backed memory (`RssFile`) above which the snap page-release thread drops the
    /// mapped pages of `mdbx.dat` (`512 MiB`).
    pub const SCAN_RELEASE_RSS_FILE_BYTES: u64 = 512 << 20;

    /// How often the snap page-release thread reads `RssFile`.
    const SCAN_RELEASE_PERIOD: Duration = Duration::from_millis(500);

    /// What a slot filter taken now must be stamped with.
    fn filter_stamp(&self, head: B256) -> R<Stamp> {
        Ok(Stamp {
            txnid: self.db.info()?.last_txnid() as u64,
            entries: self.read()?.entries(T::HashedStorages)? as u64,
            head,
        })
    }

    /// Attaches the absent-slot filter of `bytes` bytes kept at `path`, for the head `head`: empty
    /// over an empty `HashedStorages`, else the file, if it was saved at exactly this state. `Err`
    /// is why the file was refused; reads then go to the table. Call it while nothing writes.
    pub fn attach_slot_filter(&self, path: &Path, bytes: u64, head: B256) -> Result<(), String> {
        let stamp = self.filter_stamp(head).map_err(|e| e.to_string())?;
        let filter = if stamp.entries == 0 {
            SlotFilter::new(bytes, path)
        } else {
            SlotFilter::load(path, bytes, stamp)?
        };
        if self.slot_filter.set(filter).is_ok() {
            slotfilter::ENABLED.store(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    /// Builds the filter of the rows `HashedStorages` holds, in one pass, and saves it
    /// (`xone db build-slot-filter`). Returns the rows. Call it while nothing writes.
    pub fn build_slot_filter(&self, path: &Path, bytes: u64, head: B256) -> Result<u64, String> {
        let filter = SlotFilter::new(bytes, path);
        self.read()
            .and_then(|rd| {
                rd.scan_pages(T::HashedStorages, &[], None, 4096, |k, _| {
                    filter.insert_key(k);
                    Ok(())
                })
            })
            .map_err(|e| e.to_string())?;
        // A read-only environment wrote nothing, so there is nothing to flush, and the sync
        // call is refused on it.
        match self.sync() {
            Err(e) if matches!(e.0, libmdbx::Error::Access) => {}
            other => other.map_err(|e| e.to_string())?,
        }
        let stamp = self.filter_stamp(head).map_err(|e| e.to_string())?;
        filter.save(stamp).map_err(|e| e.to_string())?;
        Ok(stamp.entries)
    }

    /// After compaction copied every row into a new environment with a new transaction id: makes
    /// an existing `slot-filter.bin` usable again. `before_txnid` is the last transaction id of
    /// the source database, read before it was compacted. A whole file stamped with exactly that
    /// id was current before the rewrite, and compaction copies every row, so its bits still
    /// describe the rows: it is re-stamped with the new transaction id. Any other file is rebuilt
    /// from the rows. The entry count cannot stand in for the transaction id: on the packed
    /// `HashedStorages` layout it counts buckets, and slots added inside a bucket leave it as is.
    /// `Ok(None)` when there is no file. Call it while nothing writes.
    pub fn refresh_slot_filter(
        &self,
        path: &Path,
        head: B256,
        before_txnid: u64,
    ) -> Result<Option<String>, String> {
        let Ok(len) = std::fs::metadata(path).map(|m| m.len()) else {
            return Ok(None);
        };
        let stamp = self.filter_stamp(head).map_err(|e| e.to_string())?;
        if let Ok(got) = SlotFilter::file_stamp(path) {
            if got.txnid == before_txnid {
                if got.txnid != stamp.txnid {
                    SlotFilter::restamp_txnid(path, stamp.txnid)?;
                }
                return Ok(Some("absent-slot filter re-stamped".into()));
            }
        }
        let bytes = len.saturating_sub(68) / 64 * 64;
        if bytes == 0 {
            return Ok(None);
        }
        let n = self.build_slot_filter(path, bytes, head)?;
        Ok(Some(format!(
            "absent-slot filter rebuilt over {n} storage rows"
        )))
    }

    /// Writes the attached filter to its file, after the last write of the process. No-op without
    /// one. The environment is synced first, so the database cannot roll back below the file.
    pub fn save_slot_filter(&self, head: B256) -> Result<(), String> {
        let Some(filter) = self.slot_filter.get() else {
            return Ok(());
        };
        self.sync().map_err(|e| e.to_string())?;
        let stamp = self.filter_stamp(head).map_err(|e| e.to_string())?;
        filter.save(stamp).map_err(|e| e.to_string())
    }

    pub fn slot_filter(&self) -> Option<&SlotFilter> {
        self.slot_filter.get()
    }

    /// Flushes the environment: the last commit is on the device and steady.
    pub fn sync(&self) -> R<()> {
        self.db.sync(true)?;
        Ok(())
    }

    /// Bytes up to the last used page, from `mdbx_env_info_ex` and the page size read at open.
    /// Does not call `mdbx_env_stat_ex`, so it is safe on a thread while another thread holds or
    /// commits a write transaction. `0` if `mdbx_env_info_ex` fails.
    fn used_bytes(&self) -> u64 {
        self.db.info().map_or(0, |info| {
            wide(info.last_pgno())
                .saturating_add(1)
                .saturating_mul(self.page_bytes)
        })
    }

    /// Advises the kernel to release resident page-table entries and clean page-cache pages for
    /// `mdbx.dat`. Does not sync the environment: a forced `mdbx_env_sync_ex` from this call can
    /// race a write transaction that commits on another thread (`WriteMap` + `SafeNoSync`) and
    /// abort in `dxb_sync_locked` (`legal4overwrite`). Steady syncs stay on [`Env::sync`].
    ///
    /// Returns the number of mapped bytes advised (`0` on non-Linux targets or if no matching
    /// `MAP_SHARED` mapping is found). Safe to call while read or write transactions run on other
    /// threads: on Linux, `MADV_DONTNEED` on a `MAP_SHARED` file-backed mapping only zaps PTEs of
    /// clean pages, and dirty pages stay in the mapping, so later accesses fault the file contents
    /// back in without losing data.
    pub fn release_pages(&self) -> R<u64> {
        let used = self.used_bytes();
        self.last_release_used
            .store(used, std::sync::atomic::Ordering::Relaxed);
        self.written_since_release
            .store(0, std::sync::atomic::Ordering::Relaxed);
        Ok(release_mdbx_pages(&self.path))
    }

    /// Starts a thread that, every [`Self::SCAN_RELEASE_PERIOD`], drops the mapped pages of
    /// `mdbx.dat` while the resident file-backed memory of the process is above
    /// [`Self::SCAN_RELEASE_RSS_FILE_BYTES`]. The release calls that follow writes do not see the
    /// pages that read scans of heal, verify and the root rebuild fault in, and those pages stay
    /// resident until something else releases them. A second call while the thread runs does
    /// nothing. [`Self::stop_scan_page_watch`] ends it. Linux only; nothing starts elsewhere.
    pub fn watch_scan_pages(self: &Arc<Self>) {
        self.watch_scan_pages_with(Self::SCAN_RELEASE_RSS_FILE_BYTES, Self::SCAN_RELEASE_PERIOD);
    }

    fn watch_scan_pages_with(self: &Arc<Self>, cap: u64, period: Duration) {
        if !cfg!(target_os = "linux") {
            return;
        }
        use std::sync::atomic::Ordering::Relaxed;
        let mut slot = self
            .scan_watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slot.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        self.scan_watch_stop.store(false, Relaxed);
        let weak = Arc::downgrade(self);
        let stop = Arc::clone(&self.scan_watch_stop);
        let t = std::thread::Builder::new()
            .name("snap-page-release".into())
            .spawn(move || {
                while !stop.load(Relaxed) {
                    std::thread::sleep(period);
                    if stop.load(Relaxed) {
                        break;
                    }
                    let Some(env) = weak.upgrade() else {
                        break;
                    };
                    if rss_file_bytes() > cap {
                        let _ = env.release_pages();
                    }
                }
            });
        *slot = t.ok();
    }

    /// Ends the snap page-release thread ([`Self::watch_scan_pages`]) and waits for it.
    pub fn stop_scan_page_watch(&self) {
        self.scan_watch_stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let t = self
            .scan_watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = t {
            let _ = t.join();
        }
    }

    /// Calls [`Env::release_pages`] when the resident file-backed memory of the process
    /// (`RssFile`) is above [`Self::SCAN_RELEASE_RSS_FILE_BYTES`], and returns the advised bytes
    /// (`0` when it does not advise). The caller must have synced the environment on its own
    /// thread just before, so the `WriteMap` pages are clean and `MADV_DONTNEED` can drop them.
    /// This call does not sync: a sync here could race a commit on another thread.
    /// Below the cap it does nothing, so a small warm mapping stays resident.
    pub fn release_clean_pages_above_cap(&self) -> R<u64> {
        if rss_file_bytes() <= self.post_sync_release_cap.load(Ordering::Relaxed) {
            return Ok(0);
        }
        self.release_pages()
    }

    /// Whether a deferred group should end before its time period because its mapped database
    /// pages have grown large. Faster commits otherwise accumulate more mapped pages between the
    /// timed steady points. The caller syncs on its own thread before releasing the pages.
    pub fn group_commit_pages_above_cap(&self) -> bool {
        const CAP: u64 = 960 << 20;
        cfg!(target_os = "linux") && rss_file_bytes() > CAP
    }

    /// Sets the `RssFile` cap of [`Env::release_clean_pages_above_cap`]. Only tests call this.
    #[doc(hidden)]
    pub fn set_post_sync_release_cap(&self, cap: u64) {
        self.post_sync_release_cap.store(cap, Ordering::Relaxed);
    }

    /// Records `written_bytes` since the last page release and calls [`Env::release_pages`] once
    /// either the accumulated written bytes or the growth in used database bytes reaches
    /// `threshold`.
    pub fn maybe_release_pages(&self, written_bytes: u64, threshold: u64) -> R<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        if threshold == 0 {
            return self.release_pages();
        }
        let acc = self
            .written_since_release
            .fetch_add(written_bytes, Relaxed)
            .saturating_add(written_bytes);
        if acc >= threshold {
            return self.release_pages();
        }
        let used = self.used_bytes();
        let prev = self.last_release_used.load(Relaxed);
        if used.saturating_sub(prev) >= threshold {
            return self.release_pages();
        }
        Ok(0)
    }

    pub fn read(&self) -> R<Rd<'_>> {
        // the overlay and the snapshot under one read lock: a flush commits and installs the next
        // overlay under its write side, so this reader sees a flushed row in one of the two
        let b = self.batch.read().unwrap_or_else(PoisonError::into_inner);
        let ov = match b.clone() {
            Some(o) => {
                let seq = o.seq();
                batch::Ov::Read(o, seq)
            }
            None => batch::Ov::None,
        };
        #[cfg(test)]
        batch::READ_HOOK.with_borrow_mut(|h| h.as_mut().map(|f| f()));
        let tx = self.db.begin_ro_txn().inspect_err(|e| {
            if matches!(e, libmdbx::Error::ReadersFull) {
                let s = self.readers();
                eprintln!(
                    "mdbx: reader slots full: {} open here (max {}), oldest {:?}",
                    s.open, s.max, s.oldest
                );
            }
        })?;
        drop(b);
        let mut g = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
        g.next += 1;
        let id = g.next;
        let name = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_owned();
        g.open.insert(id, (Instant::now(), name, false, tx.id()));
        drop(g);
        Ok(Tx {
            tx,
            _reader: Some(ReaderGuard {
                id,
                readers: self.readers.clone(),
            }),
            dbis: &self.dbis,
            hs_mode: &self.hs_mode,
            tn_dup: &self.tn_dup,
            env_path: &self.path,
            slot_filter: &self.slot_filter,
            bulk: &self.bulk,
            ov,
        })
    }

    /// The one write transaction. A second caller blocks until the first commits or aborts. While a
    /// batch is open ([`Env::begin_batch`]) its commit puts its rows in the batch, not in MDBX.
    pub fn write(&self) -> R<Wr<'_>> {
        // every write transaction holds the gate: a batch opens and flushes between them
        let gate = self.gate.lock();
        let ov = self
            .batch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let ov = match ov {
            Some(o) => batch::Ov::Write(o, batch::Own::default(), gate),
            None => batch::Ov::Direct { _gate: gate },
        };
        Ok(Tx {
            tx: self.db.begin_rw_txn()?,
            _reader: None,
            dbis: &self.dbis,
            hs_mode: &self.hs_mode,
            tn_dup: &self.tn_dup,
            env_path: &self.path,
            slot_filter: &self.slot_filter,
            bulk: &self.bulk,
            ov,
        })
    }

    /// The one write transaction, only while no batch is open: `None` while a batch is open
    /// ([`Env::begin_batch`]), so a writer outside the store never puts its rows in the batch.
    /// The check and the start of the transaction hold the gate, so no batch opens between them.
    pub fn write_outside_batch(&self) -> R<Option<Wr<'_>>> {
        let gate = self.gate.lock();
        if self
            .batch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
        {
            return Ok(None);
        }
        Ok(Some(Tx {
            tx: self.db.begin_rw_txn()?,
            _reader: None,
            dbis: &self.dbis,
            hs_mode: &self.hs_mode,
            tn_dup: &self.tn_dup,
            env_path: &self.path,
            slot_filter: &self.slot_filter,
            bulk: &self.bulk,
            ov: batch::Ov::Direct { _gate: gate },
        }))
    }

    /// A write transaction that commits to MDBX, batch or not (the flush).
    fn write_direct(&self) -> R<Wr<'_>> {
        Ok(Tx {
            tx: self.db.begin_rw_txn()?,
            _reader: None,
            dbis: &self.dbis,
            hs_mode: &self.hs_mode,
            tn_dup: &self.tn_dup,
            env_path: &self.path,
            slot_filter: &self.slot_filter,
            bulk: &self.bulk,
            ov: batch::Ov::None,
        })
    }

    /// Opens a batch: from now on a write transaction's commit puts its rows in an
    /// in-memory overlay that every later transaction reads, until [`Env::flush_batch`] writes them
    /// to MDBX in one transaction. A crash of the process loses the rows not flushed. No-op when a
    /// batch is open.
    pub fn begin_batch(&self) {
        let _g = self.gate.lock();
        let mut b = self.batch.write().unwrap_or_else(PoisonError::into_inner);
        if b.is_none() {
            *b = Some(Arc::default());
        }
    }

    /// Whether a batch is open.
    pub fn batch_open(&self) -> bool {
        self.batch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Bytes the open batch holds (an estimate); 0 without one.
    pub fn batch_bytes(&self) -> u64 {
        self.batch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |o| o.bytes())
    }

    /// Writes the open batch to MDBX in one transaction, each table's rows in key order, and keeps
    /// the batch open, empty. On an error nothing is written and the batch keeps its rows.
    pub fn flush_batch(&self) -> R<()> {
        self.flush(true)
    }

    /// The sequence number of the last commit that entered the open batch; 0 without one.
    pub fn batch_seq(&self) -> u64 {
        self.batch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |o| o.seq())
    }

    /// The id of the last transaction MDBX committed. A commit into a batch does not move it.
    pub fn last_txn_id(&self) -> R<u64> {
        Ok(self.db.info()?.last_txnid() as u64)
    }

    /// Writes to MDBX, in one transaction, what the open batch held at sequence `upto`
    /// ([`Env::batch_seq`]); the later changes stay in the batch. On an error nothing is written
    /// and the batch keeps its rows.
    pub fn flush_batch_through(&self, upto: u64) -> R<()> {
        let _g = self.gate.lock();
        let Some(ov) = self
            .batch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Ok(());
        };
        let tx = self.write_direct()?;
        let mut rest = std::collections::HashMap::new();
        let mut bytes = 0;
        {
            let tables = ov.tables.read().unwrap_or_else(PoisonError::into_inner);
            let mut names: Vec<&String> = tables.keys().collect();
            names.sort();
            for name in names {
                let (head, tail, n) = tables[name].split(upto);
                tx.write_batch_table(name, &head)?;
                bytes += n;
                rest.insert(name.clone(), tail);
            }
        }
        // as `flush`: a reader sees the flushed rows in MDBX or in the batch it holds
        let mut b = self.batch.write().unwrap_or_else(PoisonError::into_inner);
        tx.commit()?;
        *b = Some(Arc::new(batch::Overlay::rest(rest, ov.seq(), bytes)));
        Ok(())
    }

    /// [`Env::flush_batch`], then closes the batch: write transactions commit to MDBX again.
    pub fn end_batch(&self) -> R<()> {
        self.flush(false)
    }

    fn flush(&self, keep: bool) -> R<()> {
        let _g = self.gate.lock();
        let Some(ov) = self
            .batch
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return Ok(());
        };
        if ov.seq() > 0 {
            let tx = self.write_direct()?;
            {
                let tables = ov.tables.read().unwrap_or_else(PoisonError::into_inner);
                let mut names: Vec<&String> = tables.keys().collect();
                names.sort();
                for name in names {
                    tx.write_batch_table(name, &tables[name])?;
                }
            }
            let batch_bytes = ov.bytes();
            let mut b = self.batch.write().unwrap_or_else(PoisonError::into_inner);
            tx.commit()?;
            *b = keep.then(Arc::default);
            drop(b);
            let _ = self.maybe_release_pages(batch_bytes, Self::RELEASE_THRESHOLD_BYTES);
            return Ok(());
        }
        *self.batch.write().unwrap_or_else(PoisonError::into_inner) = keep.then(Arc::default);
        Ok(())
    }

    /// The read transactions this process holds.
    pub fn readers(&self) -> ReaderStats {
        let g = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
        ReaderStats {
            open: g.open.len(),
            max: MAX_READERS,
            oldest: g.open.values().map(|(t, ..)| t.elapsed()).max(),
            lag_txns: match (self.db.info(), g.open.values().map(|r| r.3).min()) {
                (Ok(i), Some(old)) => (i.last_txnid() as u64).saturating_sub(old),
                _ => 0,
            },
            slots_all: self.db.info().map_or(0, |i| i.num_readers()),
            freelist_bytes: self.freelist_bytes().unwrap_or(0),
            used_bytes: self.used_bytes(),
        }
    }

    /// Free pages in the database.
    pub fn freelist_pages(&self) -> R<usize> {
        Ok(self.db.freelist()?)
    }

    /// [`Self::freelist_pages`] times the page size.
    pub fn freelist_bytes(&self) -> R<u64> {
        Ok(self.freelist_pages()? as u64 * self.page_size()? as u64)
    }

    /// The read transactions open longer than `older_than`: (age, thread name), oldest first.
    /// Each is logged once (`mdbx: long reader`), when first seen here. They are not ended:
    /// their owners still read pages through them.
    pub fn long_readers(&self, older_than: Duration) -> Vec<(Duration, String)> {
        let mut g = self.readers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::new();
        let last = self.db.info().map_or(0, |i| i.last_txnid() as u64);
        for (t, name, logged, txn) in g.open.values_mut() {
            let age = t.elapsed();
            let lag = last.saturating_sub(*txn);
            if age >= older_than || lag >= READER_LAG_WARN {
                if !*logged {
                    *logged = true;
                    eprintln!(
                        "mdbx: long reader: a read transaction of thread {name} open for {age:?}, {lag} transactions behind; it blocks page reuse"
                    );
                }
                out.push((age, name.clone()));
            }
        }
        out.sort_by_key(|e| std::cmp::Reverse(e.0));
        out
    }
}

/// Opens the existing environment at `path` read-write with the geometry `g` and closes it
/// (`xone db recover`): MDBX finishes the recovery a read-only open refuses after an unclean stop
/// of a `SafeNoSync` store (`MDBX_WANNA_RECOVERY`). No table is created and no transaction runs.
/// Pass the geometry the node opens with: MDBX's own defaults are RAM-derived and would shrink the
/// file and change its maximum. The caller holds the datadir lock.
pub fn recover(path: &Path, g: Geometry) -> R<()> {
    // An interrupted in-place reclamation left its geometry in a separate record: restore it
    // and remove the record before recovering, as every other writable open does.
    if reclaim::reclaim_pending(path) {
        reclaim::recover_reclaim_geometry(path).map_err(|_| libmdbx::Error::Incompatible)?;
    }
    let db = Database::<WriteMap>::open_with_options(
        path,
        options(SyncMode::Durable, g, ReadAhead::Auto),
    )?;
    db.sync(true)?;
    Ok(())
}

/// The newest `Meta` schema marker this build reads (`SCHEMA` in `xone-sync`'s `mdbx` module;
/// a test there keeps the two equal). Every opener of `chain.mdbx` in this build refuses a
/// datadir above it: a table layout this build does not know would be read through the wrong
/// shape, and a compact or recover could then rewrite or delete it.
/// 7 is the version 6 layout of a datadir whose archive history has retired into
/// `static/history/`: a build that reads up to 6 refuses it. 8 is a datadir whose `TrieNodes`
/// omits the leaf rows that the flat tables give; a build that reads up to 7 refuses it.
/// 9 is a datadir that also omits a branch whose children are all leaves; a build that
/// reads up to 8 refuses it. 10 is a datadir that omits every `TrieNodes` row whose subtree
/// has at most 64 leaves and encodes `Bytecodes` with Zstd; a build that reads up to 9 refuses it.
/// 11 is a new datadir with the schema-10 `TrieNodes` and `Bytecodes` layout whose
/// `HashedStorages` packs slots into bounded unique-key multi-slot buckets with optional Zstd
/// value compression; a build that reads up to 10 refuses it.
pub const PACKED_HS_SCHEMA: u64 = 11;

/// 12 is a datadir that holds at least one packed body or receipt chunk (payloads behind the
/// XPK1 header); a build that reads up to 11 refuses it.
pub const PACKED_STATIC_SCHEMA: u64 = 12;

pub const KNOWN_SCHEMA: u64 = PACKED_STATIC_SCHEMA;

/// The `Meta` schema marker row, as `parse_schema` in `xone-sync` reads it: no row, a version, or
/// a row that is not exactly 8 bytes or is 0 (`parse_schema` refuses both at open).
#[derive(Debug, PartialEq, Eq)]
enum Marker {
    /// No row: a version-1 datadir, or one that holds nothing yet.
    Absent,
    Version(u64),
    /// Present but not accepted by the node open; the text says why.
    Malformed(String),
}

/// The schema marker of an open database.
fn schema_marker(rd: &Rd<'_>) -> R<Marker> {
    Ok(match rd.get(T::Meta, b"schema")? {
        None => Marker::Absent,
        Some(v) => match <[u8; 8]>::try_from(v.as_slice()).map(u64::from_le_bytes) {
            Ok(0) => Marker::Malformed("value 0".into()),
            Ok(n) => Marker::Version(n),
            Err(_) => Marker::Malformed(format!("{} bytes, expected 8", v.len())),
        },
    })
}

/// The refusal text for a datadir whose marker is `found`, above [`KNOWN_SCHEMA`].
fn newer_schema_message(found: u64) -> String {
    format!(
        "chain.mdbx has schema {found}, newer than the schema {KNOWN_SCHEMA} this build reads: \
         this build refused to open it and left chain.mdbx as it is (it could lose or misread \
         data); use the build that wrote it (or one that reads schema {found})"
    )
}

/// The refusal text for a marker the node open does not accept either (`parse_schema`).
fn malformed_schema_message(what: &str) -> String {
    format!(
        "chain.mdbx has a schema marker this build does not accept ({what}): this build refused \
         to touch it and left chain.mdbx as it is (the node refuses it at open as well)"
    )
}

/// Why the `schema_version` rows of an open database keep this build out ([`migrations`]).
fn check_version(rd: &Rd<'_>, strict: bool) -> Result<(), String> {
    let s = migrations::status(rd).map_err(|e| e.to_string())?;
    migrations::refusal(s, migrations::CURRENT, strict).map_or(Ok(()), Err)
}

/// Refuses only a newer or malformed `schema` marker: the guard of `xone db migrate`, which must
/// open a database whose `schema_version` rows the other openers refuse.
pub(crate) fn refuse_newer_layout(db: &Path) -> Result<(), String> {
    check_marker(read_schema(&open_to_check(db)?)?, true)
}

/// The schema marker of an open environment.
fn read_schema(env: &Env) -> Result<Marker, String> {
    let rd = env.read().map_err(|e| e.to_string())?;
    schema_marker(&rd).map_err(|e| e.to_string())
}

/// Both guards of one database: the `schema` marker and the `schema_version` rows.
fn check_env(env: &Env, strict: bool) -> Result<(), String> {
    check_marker(read_schema(env)?, strict)?;
    check_version(&env.read().map_err(|e| e.to_string())?, strict)
}

fn open_to_check(db: &Path) -> Result<Env, String> {
    Env::open_read_only(db).map_err(|e| e.to_string())
}

/// `strict`: also refuse a marker that is present but not 8 bytes or is 0, as `parse_schema` does.
fn check_marker(m: Marker, strict: bool) -> Result<(), String> {
    match m {
        Marker::Version(n) if n > KNOWN_SCHEMA => Err(newer_schema_message(n)),
        Marker::Malformed(what) if strict => Err(malformed_schema_message(&what)),
        _ => Ok(()),
    }
}

/// Refuses (`Err` with the reason) a database at `db` whose schema marker is newer than this
/// build reads, or is present but not accepted by the node open (not 8 bytes, or 0), the same
/// way `parse_schema` refuses it. Read-only. For every opener that writes or copies through
/// this build's table shapes (compact, copy, autocompact, compact-code, analyze-code,
/// preimages import, stage-run).
pub fn refuse_newer_schema(db: &Path) -> Result<(), String> {
    check_env(&open_to_check(db)?, true)
}

/// Like [`refuse_newer_schema`] for the read-only tools (`stats`, `get`, `inspect`, `orphans`,
/// ...): a newer schema is refused, but a present-and-malformed marker is not, so the tools
/// that could show the bad row (`db get Meta schema`) still work on a datadir the node refuses.
pub fn refuse_newer_schema_read_only(db: &Path) -> Result<(), String> {
    check_env(&open_to_check(db)?, false)
}

/// Like [`refuse_newer_schema_read_only`], but an unreadable database is allowed too: `db
/// recover` still has to run when the file is damaged. A readable newer schema is refused.
pub fn refuse_newer_schema_if_readable(db: &Path) -> Result<(), String> {
    match open_to_check(db) {
        Ok(env) if read_schema(&env).is_ok() => check_env(&env, false),
        _ => Ok(()),
    }
}

/// Copies every table of the environment at `src` into a new environment at `dst`, omitting
/// free pages (`xone db compact`). The node must not be using `dst`. Refuses a source whose
/// schema marker is above [`KNOWN_SCHEMA`] or malformed (`Incompatible`; the callers that report to an
/// operator call [`refuse_newer_schema`] first for the full text).
pub fn compact(src: &Path, dst: &Path) -> R<u64> {
    compact_with(src, dst, COMPACT_BATCH, COMPACT_COMMIT_ROWS).map(|(written, _)| written)
}

/// Rows read from the source per range read in [`compact`].
const COMPACT_BATCH: usize = 4096;
/// Rows written per destination transaction in [`compact`].
const COMPACT_COMMIT_ROWS: u64 = 250_000;
/// Copied key and value bytes between page releases during [`compact`].
const COMPACT_RELEASE_BYTES: u64 = 32 << 20;

/// [`compact`] with its batch and commit sizes; returns the rows written and the commits made.
/// The commit counts rows since the last commit, not a multiple of the total, so it runs every
/// `commit_rows` rows whatever the batch length.
fn compact_with(src: &Path, dst: &Path, batch_rows: usize, commit_rows: u64) -> R<(u64, u64)> {
    let src = Env::open_read_only(src)?;
    let rd = src.read()?;
    compact_rd(&rd, dst, batch_rows, commit_rows)
}

/// [`compact`] from a read transaction the caller holds, so the copy is the database as
/// of that transaction (a hot copy beside a running node; erigon `backup.Kv2kv` in one `BeginRo`).
pub fn compact_from(rd: &Rd<'_>, dst: &Path) -> R<u64> {
    compact_rd(rd, dst, COMPACT_BATCH, COMPACT_COMMIT_ROWS).map(|(written, _)| written)
}

fn compact_rd(rd: &Rd<'_>, dst: &Path, batch_rows: usize, commit_rows: u64) -> R<(u64, u64)> {
    // before the destination is created: a newer layout is not copied through this build's shapes
    if check_marker(schema_marker(rd)?, true).is_err() || check_version(rd, true).is_err() {
        return Err(MdbxError(libmdbx::Error::Incompatible));
    }
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    // the copy keeps the page size of the source (`--db.page-size` refuses another one at the
    // next start) and may grow at least as large as the source's map, so a database above the
    // 1 TiB default fits; the next open of the node sets its own maximum and step again
    let db = rd.tx.db();
    // the page size from the caller's read transaction (`mdbx_dbi_stat`), not `mdbx_env_stat_ex`
    let main = rd.tx.open_table(None)?;
    let page_size = rd.tx.table_stat(&main)?.page_size() as usize;
    let g = Geometry {
        max_size: DEFAULT_MAX_SIZE.max(db.info()?.map_size()),
        page_size: Some(page_size),
        ..Geometry::default()
    };
    // the copy keeps the layout of TrieNodes and HashedStorages of the source database
    let trie_dup = rd.trie_nodes_dup()?;
    let hs_packed = rd.hs_packed();
    let dst = Env::open_layout(dst, &names, true, g, ReadAhead::Auto, trie_dup, hs_packed)?;
    let mut written = 0u64;
    let mut since_commit = 0u64;
    let mut commits = 0u64;
    let mut since_release = 0u64;
    let mut wr = dst.write()?;
    for t in T::ALL {
        let mut from = Vec::new();
        loop {
            let batch = match rd.range_limit(t, &from, None, batch_rows) {
                // a table of this build that the source, made by an older one, does not have yet
                Err(MdbxError(libmdbx::Error::NotFound)) => break,
                r => r?,
            };
            let Some((last, _)) = batch.last() else {
                break;
            };
            from = last.clone();
            from.push(0);
            let batch_bytes: u64 = batch.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
            let (n, _) = wr.put_ordered(t, batch.iter().map(|(k, v)| (k, v)))?;
            written += n as u64;
            since_commit += n as u64;
            since_release = since_release.saturating_add(batch_bytes);
            if since_commit >= commit_rows {
                wr.commit()?;
                commits += 1;
                since_commit = 0;
                wr = dst.write()?;
            }
            if since_release >= COMPACT_RELEASE_BYTES {
                // Commit the open destination transaction before advising its pages away.
                if since_commit > 0 {
                    wr.commit()?;
                    commits += 1;
                    since_commit = 0;
                }
                dst.sync()?;
                let _ = release_mdbx_pages(dst.path());
                let _ = release_mdbx_pages(rd.env_path());
                wr = dst.write()?;
                since_release = 0;
            }
        }
    }
    wr.commit()?;
    commits += 1;
    dst.sync()?;
    let _ = release_mdbx_pages(dst.path());
    let _ = release_mdbx_pages(rd.env_path());
    Ok((written, commits))
}

/// Up to `limit` rows of `table` whose key starts with `prefix` (`xone db inspect`).
pub fn inspect(env: &Env, table: &str, prefix: &[u8], limit: usize) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
    let t = T::from_name(table).ok_or(libmdbx::Error::NotFound)?;
    let to = prefix_end(prefix);
    env.read()?.range_limit(t, prefix, to.as_deref(), limit)
}

/// The smallest key above every key that starts with `prefix`; `None` when there is none.
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut e = prefix.to_vec();
    while let Some(last) = e.pop() {
        if last != 0xff {
            e.push(last + 1);
            return Some(e);
        }
    }
    None
}

/// Rebuild a `Table` from a cached DBI. libmdbx keeps `Table::new_from_ptr` crate-private;
/// the handle is `{ dbi, PhantomData }` and is documented as shareable across transactions
/// in the same environment.
#[allow(unsafe_code)]
fn table_from_dbi<'txn>(dbi: u32) -> Table<'txn> {
    const _: () = assert!(mem::size_of::<Table<'static>>() == mem::size_of::<u32>());
    const _: () = assert!(mem::align_of::<Table<'static>>() == mem::align_of::<u32>());
    // SAFETY: `Table` is a DBI plus a lifetime ZST. The DBI was obtained from this
    // environment and stays valid until the `Env` is dropped. The lifetime only ties the
    // handle to the transaction used with it, which the caller provides.
    unsafe { mem::transmute_copy(&dbi) }
}

impl<K: TransactionKind> Tx<'_, K> {
    /// DUP_SORT or not, for `HashedStorages`: libmdbx when it answers, else the layout the environment recorded.
    fn hs_is_dup(&self, tb: &Table<'_>) -> R<bool> {
        Ok(hsdup::is_dup(&self.tx, tb).unwrap_or_else(|_| self.hs_mode() == HsMode::DupSort))
    }

    /// Whether `t` is `HashedStorages` in the schema-11 unique-key packed bucket layout.
    fn is_hs_packed(&self, t: T) -> bool {
        t == T::HashedStorages && self.hs_packed()
    }

    fn is_hs_packed_name(&self, name: &str) -> bool {
        name == hsdup::NAME && self.hs_packed()
    }

    /// The layout of `HashedStorages` on this environment.
    fn hs_mode(&self) -> HsMode {
        HsMode::from_u8(self.hs_mode.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Whether `HashedStorages` uses unique-key packed multi-slot buckets on this environment.
    pub fn hs_packed(&self) -> bool {
        self.hs_mode() == HsMode::Packed
    }

    /// Logical slot count of `HashedStorages` (accounts for packed multi-slot buckets).
    pub fn hs_logical_entries(&self) -> R<usize> {
        let tb = self.table(T::HashedStorages.name())?;
        if self.hs_packed() {
            return hspack::logical_entries(&self.tx, &tb);
        }
        Ok(self.tx.table_stat(&tb)?.entries())
    }

    /// The DUP_SORT layout `t` is kept in, if any: `HashedStorages` (schema <= 9), and `TrieNodes`
    /// of a database made by this version.
    fn dup_of(&self, t: T, tb: &Table<'_>) -> R<Option<hsdup::Shape>> {
        Ok(match t {
            T::HashedStorages => {
                (!self.hs_packed() && self.hs_is_dup(tb)?).then_some(hsdup::Shape::Hs)
            }
            T::TrieNodes => hsdup::is_dup(&self.tx, tb)
                .unwrap_or_else(|_| self.tn_dup.load(std::sync::atomic::Ordering::Relaxed))
                .then_some(hsdup::Shape::Tn),
            _ => None,
        })
    }

    /// Whether `TrieNodes` is the DUP_SORT layout of this version ([`Env::trie_nodes_dup`]).
    /// `TrieNodes` as stored: rows, packed branches, and the bytes of the stored values.
    pub fn trie_nodes_stored(&self) -> R<(u64, u64, u64)> {
        let tb = self.table(T::TrieNodes.name())?;
        let dup = self.dup_of(T::TrieNodes, &tb)?.is_some();
        hsdup::stored(&self.tx, &tb, dup)
    }

    pub fn trie_nodes_dup(&self) -> R<bool> {
        let tb = self.table(T::TrieNodes.name())?;
        Ok(self.dup_of(T::TrieNodes, &tb)?.is_some())
    }

    fn dup_of_name(&self, name: &str, tb: &Table<'_>) -> R<Option<hsdup::Shape>> {
        match T::from_name(name) {
            Some(t) => self.dup_of(t, tb),
            None => Ok(None),
        }
    }

    fn table(&self, name: &str) -> R<Table<'_>> {
        {
            let g = self.dbis.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(&dbi) = g.get(name) {
                return Ok(table_from_dbi(dbi));
            }
        }
        let tb = self.tx.open_table(Some(name))?;
        self.dbis
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_string(), tb.dbi());
        Ok(tb)
    }

    pub fn get(&self, t: T, key: &[u8]) -> R<Option<Vec<u8>>> {
        self.get_in(t.name(), key)
    }

    /// Runs `f` on the value of `key` while it is still borrowed from the database page, and returns what
    /// `f` made of it: a decoded row needs no owned copy of its bytes first. The result type `R` cannot
    /// carry the borrow out of the transaction:
    ///
    /// ```compile_fail
    /// # use xone_db::mdbx::{Rd, T};
    /// fn escape<'a>(rd: &'a Rd<'_>) {
    ///     let _held: Option<&[u8]> = rd.get_with(T::Meta, b"k", |bytes| bytes).unwrap();
    /// }
    /// ```
    pub fn get_with<X>(&self, t: T, key: &[u8], f: impl FnOnce(&[u8]) -> X) -> R<Option<X>> {
        self.with_ov(t.name(), |v| match v.and_then(|v| v.hit(key)) {
            Some(Some(b)) => Ok(Some(f(b))),
            Some(None) => Ok(None),
            None => self.base_get_with(t, key, f),
        })
    }

    fn base_get_with<X>(&self, t: T, key: &[u8], f: impl FnOnce(&[u8]) -> X) -> R<Option<X>> {
        let tb = self.table(t.name())?;
        if self.is_hs_packed(t) {
            return hspack::get_with(&self.tx, &tb, key, f);
        }
        if let Some(sh) = self.dup_of(t, &tb)? {
            return hsdup::get_with(sh, &self.tx, &tb, key, f);
        }
        Ok(self.tx.get::<Cow<'_, [u8]>>(&tb, key)?.map(|v| f(&v)))
    }

    pub fn get_in(&self, table: &str, key: &[u8]) -> R<Option<Vec<u8>>> {
        self.with_ov(table, |v| match v.and_then(|v| v.hit(key)) {
            Some(b) => Ok(b.map(<[u8]>::to_vec)),
            None => self.base_get_in(table, key),
        })
    }

    fn base_get_in(&self, table: &str, key: &[u8]) -> R<Option<Vec<u8>>> {
        let tb = self.table(table)?;
        if self.is_hs_packed_name(table) {
            return hspack::get_val(&self.tx, &tb, key);
        }
        if let Some(sh) = self.dup_of_name(table, &tb)? {
            return hsdup::get_val(sh, &self.tx, &tb, key);
        }
        Ok(self.tx.get::<Cow<'_, [u8]>>(&tb, key)?.map(Cow::into_owned))
    }

    /// Rows with `from <= key < to` (no upper bound for `None`), ascending.
    pub fn range(&self, t: T, from: &[u8], to: Option<&[u8]>) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        self.range_limit(t, from, to, usize::MAX)
    }

    /// [`Self::range`], at most `limit` rows: one page of a scan that must not hold a transaction
    /// (and a copy of the table) for its whole length.
    pub fn range_limit(
        &self,
        t: T,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        self.with_ov(t.name(), |v| match v {
            None => self.base_range_limit(t, from, to, limit),
            Some(v) => v.merged(from, to, limit, false, &mut |lo, hi, n| {
                self.base_range_limit(t, lo, hi, n)
            }),
        })
    }

    fn base_range_limit(
        &self,
        t: T,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        let tb = self.table(t.name())?;
        if self.is_hs_packed(t) {
            return hspack::range_limit(&self.tx, &tb, from, to, limit);
        }
        if let Some(sh) = self.dup_of(t, &tb)? {
            return hsdup::range_limit(sh, &self.tx, &tb, from, to, limit);
        }
        let mut cur = self.tx.cursor(&tb)?;
        let mut out = Vec::new();
        for kv in cur.iter_from::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from) {
            let (k, v) = kv?;
            if &*k < from {
                // `iter_from` past the last key answers the last row: it is not in the range
                continue;
            }
            if out.len() >= limit || to.is_some_and(|to| &*k >= to) {
                break;
            }
            out.push((k.into_owned(), v.into_owned()));
        }
        Ok(out)
    }

    /// Whether `t` holds strictly more than `limit` rows with `from <= key < to` for which
    /// `pred(key, value)` returns `true`. Avoids copying keys and values on plain tables when no
    /// write overlay is active.
    pub fn count_gt(
        &self,
        t: T,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
        mut pred: impl FnMut(&[u8], &[u8]) -> R<bool>,
    ) -> R<bool> {
        let has_ov = self.with_ov(t.name(), |v| v.is_some());
        if !has_ov {
            let tb = self.table(t.name())?;
            if !self.is_hs_packed(t) && self.dup_of(t, &tb)?.is_none() {
                let mut cur = self.tx.cursor(&tb)?;
                let mut count = 0usize;
                for kv in cur.iter_from::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from) {
                    let (k, v) = kv?;
                    if &*k < from {
                        continue;
                    }
                    if to.is_some_and(|to| &*k >= to) {
                        break;
                    }
                    if pred(&k, &v)? {
                        count += 1;
                        if count > limit {
                            return Ok(true);
                        }
                    }
                }
                return Ok(false);
            }
        }
        let page = limit.saturating_add(1).max(64);
        let mut at = from.to_vec();
        let mut count = 0usize;
        loop {
            let rows = self.range_limit(t, &at, to, page)?;
            for (k, v) in &rows {
                if pred(k, v)? {
                    count += 1;
                    if count > limit {
                        return Ok(true);
                    }
                }
            }
            if rows.len() < page {
                return Ok(false);
            }
            match rows.last() {
                Some((k, _)) => at = [k.as_slice(), &[0]].concat(),
                None => return Ok(false),
            }
        }
    }

    /// Visits the rows with `from <= key < to` in pages of at most `page` rows: one page is copied
    /// at a time, so `f` may delete the rows it is given (the next page starts above the last key).
    pub fn scan_pages(
        &self,
        t: T,
        from: &[u8],
        to: Option<&[u8]>,
        page: usize,
        mut f: impl FnMut(&[u8], &[u8]) -> R<()>,
    ) -> R<()> {
        let page = page.max(1);
        let mut at = from.to_vec();
        loop {
            let rows = self.range_limit(t, &at, to, page)?;
            for (k, v) in &rows {
                f(k, v)?;
            }
            match rows.last() {
                Some((k, _)) if rows.len() == page => at = [k.as_slice(), &[0]].concat(),
                _ => return Ok(()),
            }
        }
    }

    /// [`Self::scan_pages`] over the rows whose key starts with `prefix`.
    pub fn scan_prefix(
        &self,
        t: T,
        prefix: &[u8],
        page: usize,
        f: impl FnMut(&[u8], &[u8]) -> R<()>,
    ) -> R<()> {
        self.scan_pages(t, prefix, prefix_end(prefix).as_deref(), page, f)
    }

    /// Rows whose key starts with `prefix`. The scan stops at the end of the prefix: it does not read
    /// (and copy) the rest of the table.
    pub fn prefix(&self, t: T, prefix: &[u8]) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        let to = prefix_end(prefix);
        Ok(self
            .range(t, prefix, to.as_deref())?
            .into_iter()
            .take_while(|(k, _)| k.starts_with(prefix))
            .collect())
    }

    pub fn first(&self, t: T) -> R<Option<(Vec<u8>, Vec<u8>)>> {
        if self.ov_holds(t.name()) {
            return Ok(self.range_limit(t, &[], None, 1)?.into_iter().next());
        }
        let tb = self.table(t.name())?;
        if self.is_hs_packed(t) {
            return hspack::first(&self.tx, &tb);
        }
        if let Some(sh) = self.dup_of(t, &tb)? {
            return hsdup::first(sh, &self.tx, &tb);
        }
        let mut cur = self.tx.cursor(&tb)?;
        Ok(cur
            .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            .map(|(k, v)| (k.into_owned(), v.into_owned())))
    }

    pub fn last(&self, t: T) -> R<Option<(Vec<u8>, Vec<u8>)>> {
        let tb = self.table(t.name())?;
        let packed = self.is_hs_packed(t);
        let dup = self.dup_of(t, &tb)?;
        if self.ov_holds(t.name()) {
            if dup.is_some() || packed {
                // no reverse walk over packed/dup rows: the last row of a forward one
                return Ok(self.range(t, &[], None)?.pop());
            }
            return Ok(self.rev_merged(t.name(), &[], None, 1)?.pop());
        }
        if packed {
            return hspack::last(&self.tx, &tb);
        }
        if let Some(sh) = dup {
            return hsdup::last(sh, &self.tx, &tb);
        }
        let mut cur = self.tx.cursor(&tb)?;
        Ok(cur
            .last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            .map(|(k, v)| (k.into_owned(), v.into_owned())))
    }

    /// At most `limit` rows of the named table with `from <= key < to`, lowest key first; the
    /// cursor stops after `limit` rows (paging of a hot address in the `--ots.index`).
    pub fn range_limit_in(
        &self,
        table: &str,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        self.with_ov(table, |v| match v {
            None => self.base_range_limit_in(table, from, to, limit),
            Some(v) => v.merged(from, to, limit, false, &mut |lo, hi, n| {
                self.base_range_limit_in(table, lo, hi, n)
            }),
        })
    }

    fn base_range_limit_in(
        &self,
        table: &str,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        let tb = self.table(table)?;
        let mut cur = self.tx.cursor(&tb)?;
        let mut out = Vec::new();
        for kv in cur.iter_from::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from) {
            let (k, v) = kv?;
            if &*k < from {
                continue;
            }
            if out.len() >= limit || to.is_some_and(|to| &*k >= to) {
                break;
            }
            out.push((k.into_owned(), v.into_owned()));
        }
        Ok(out)
    }

    /// At most `limit` rows of the named table with `from <= key < to`, highest key first: the
    /// cursor starts below `to` and walks down.
    pub fn range_rev_limit_in(
        &self,
        table: &str,
        from: &[u8],
        to: &[u8],
        limit: usize,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        if self.ov_holds(table) {
            return self.rev_merged(table, from, Some(to), limit);
        }
        self.base_rev(table, from, Some(to), limit)
    }

    /// At most `limit` rows of a table that is not DUP_SORT with `from <= key < to` (no upper
    /// bound for `None`), highest key first, as MDBX holds them.
    fn base_rev(
        &self,
        table: &str,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        let tb = self.table(table)?;
        let mut cur = self.tx.cursor(&tb)?;
        let mut out = Vec::new();
        let mut kv = match to {
            Some(to) if cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(to)?.is_some() => {
                cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            }
            _ => cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?,
        };
        while let Some((k, v)) = kv {
            if out.len() >= limit || &*k < from {
                break;
            }
            if to.is_none_or(|to| &*k < to) {
                out.push((k.into_owned(), v.into_owned()));
            }
            kv = cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
        }
        Ok(out)
    }

    /// [`Self::base_rev`] with the batch over it.
    fn rev_merged(
        &self,
        table: &str,
        from: &[u8],
        to: Option<&[u8]>,
        limit: usize,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        self.with_ov(table, |v| match v {
            None => self.base_rev(table, from, to, limit),
            Some(v) => v.merged(from, to, limit, true, &mut |lo, hi, n| {
                self.base_rev(table, lo, hi, n)
            }),
        })
    }

    /// Whether the batch this transaction reads holds rows (or deletes) of `table`.
    fn ov_holds(&self, table: &str) -> bool {
        self.with_ov(table, |v| v.is_some())
    }

    /// Runs `f` on the batch layers of `table` this transaction reads, newest first: its own rows,
    /// then the overlay. `None`: no batch, or it holds nothing of `table`.
    fn with_ov<X>(&self, table: &str, f: impl FnOnce(Option<&batch::View<'_>>) -> X) -> X {
        match &self.ov {
            batch::Ov::None | batch::Ov::Direct { .. } => f(None),
            batch::Ov::Read(o, seq) => {
                let g = o.tables.read().unwrap_or_else(PoisonError::into_inner);
                let v = g.get(table).and_then(|t| batch::View::new(vec![(t, *seq)]));
                f(v.as_ref())
            }
            batch::Ov::Write(o, own, _) => {
                let mine = own.tables.lock().unwrap_or_else(PoisonError::into_inner);
                let g = o.tables.read().unwrap_or_else(PoisonError::into_inner);
                let layers = [mine.get(table), g.get(table)]
                    .into_iter()
                    .flatten()
                    .map(|t| (t, u64::MAX))
                    .collect();
                f(batch::View::new(layers).as_ref())
            }
        }
    }

    /// The last row with key `< to`, if any (history shard appends).
    pub fn last_below(&self, t: T, to: &[u8]) -> R<Option<(Vec<u8>, Vec<u8>)>> {
        if self.ov_holds(t.name()) {
            return Ok(self.rev_merged(t.name(), &[], Some(to), 1)?.pop());
        }
        let tb = self.table(t.name())?;
        let mut cur = self.tx.cursor(&tb)?;
        Ok(
            if cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(to)?.is_some() {
                cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            } else {
                cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            }
            .map(|(k, v)| (k.into_owned(), v.into_owned())),
        )
    }

    /// The number of rows of a table (from its metadata, no row is visited).
    /// The directory of the environment this transaction reads ([`Env::path`]).
    pub fn env_path(&self) -> &Path {
        self.env_path
    }

    pub fn entries(&self, t: T) -> R<usize> {
        let tb = self.table(t.name())?;
        Ok(self.tx.table_stat(&tb)?.entries())
    }

    /// The page counts of table `name`.
    pub fn stat_in(&self, name: &str) -> R<TableStat> {
        let tb = self.table(name)?;
        let s = self.tx.table_stat(&tb)?;
        Ok(TableStat {
            entries: wide(s.entries()),
            depth: s.depth(),
            branch_pages: wide(s.branch_pages()),
            leaf_pages: wide(s.leaf_pages()),
            overflow_pages: wide(s.overflow_pages()),
            page_size: s.page_size(),
        })
    }

    pub fn is_empty(&self, t: T) -> R<bool> {
        if self.ov_holds(t.name()) {
            return Ok(self.first(t)?.is_none());
        }
        let tb = self.table(t.name())?;
        let mut cur = self.tx.cursor(&tb)?;
        Ok(cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?.is_none())
    }
}

impl Tx<'_, RW> {
    pub fn put(&self, t: T, key: &[u8], val: &[u8]) -> R<()> {
        // a plain put (heal, reconcile, catch-up) may land below the last key
        if bulk_index(t).is_some() {
            self.bulk
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .end(t, "a plain write");
        }
        self.put_in(t.name(), key, val)
    }

    pub fn put_in(&self, table: &str, key: &[u8], val: &[u8]) -> R<()> {
        let tb = self.table(table)?;
        // before the write and for a batch row too: a reader must never see a row without its bits
        if table == hsdup::NAME {
            if let Some(f) = self.slot_filter.get() {
                f.insert_key(key);
            }
        }
        if let batch::Ov::Write(_, own, _) = &self.ov {
            // a key the layout cannot hold is refused here, as MDBX would at the flush
            if self.is_hs_packed_name(table) && !hspack::holds(key) {
                return Err(libmdbx::Error::Corrupted.into());
            }
            if let Some(sh) = self.dup_of_name(table, &tb)? {
                if !hsdup::holds(sh, key) {
                    return Err(libmdbx::Error::Corrupted.into());
                }
            }
            own.put(table, key, val);
            return Ok(());
        }
        if self.is_hs_packed_name(table) {
            return hspack::put(&self.tx, &tb, key, val);
        }
        if let Some(sh) = self.dup_of_name(table, &tb)? {
            return hsdup::put(sh, &self.tx, &tb, key, val);
        }
        Ok(self.tx.put(&tb, key, val, WriteFlags::UPSERT)?)
    }

    /// Deletes `key` from a named table (a side environment; the chain tables use [`Self::del`]).
    pub fn del_in(&self, table: &str, key: &[u8]) -> R<()> {
        let tb = self.table(table)?;
        if let batch::Ov::Write(_, own, _) = &self.ov {
            let sh = if self.is_hs_packed_name(table) {
                Some(hsdup::Shape::Hs)
            } else {
                self.dup_of_name(table, &tb)?
            };
            self.own_del(own, table, sh, key);
            return Ok(());
        }
        if self.is_hs_packed_name(table) {
            return hspack::del(&self.tx, &tb, key);
        }
        if let Some(sh) = self.dup_of_name(table, &tb)? {
            return hsdup::del(sh, &self.tx, &tb, key);
        }
        self.tx.del(&tb, key, None)?;
        Ok(())
    }

    /// Rows with `from <= key < to` (no upper bound for `None`) of a named table, ascending.
    pub fn range_in(
        &self,
        table: &str,
        from: &[u8],
        to: Option<&[u8]>,
    ) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
        if self.ov_holds(table) {
            return self.range_limit_in(table, from, to, usize::MAX);
        }
        let tb = self.table(table)?;
        let mut cur = self.tx.cursor(&tb)?;
        let mut out = Vec::new();
        for kv in cur.iter_from::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from) {
            let (k, v) = kv?;
            if &*k < from {
                continue;
            }
            if to.is_some_and(|to| &*k >= to) {
                break;
            }
            out.push((k.into_owned(), v.into_owned()));
        }
        Ok(out)
    }

    /// Writes `rows` in key order into `t`. The keys must rise strictly: the first
    /// key that does not is refused with [`libmdbx::Error::KeyMismatch`] and writes nothing more
    /// (the caller drops the transaction). When every key lies above the last key of the table,
    /// each row goes in with `MDBX_APPEND` (no page search, packed pages); when the input overlaps
    /// the existing rows, the rows are upserted one by one, as [`Self::put`] does. Both paths give
    /// the same rows. Returns the number of rows written and whether the append path was used.
    pub fn put_ordered<K: AsRef<[u8]>, V: AsRef<[u8]>>(
        &self,
        t: T,
        rows: impl IntoIterator<Item = (K, V)>,
    ) -> R<(usize, bool)> {
        let (n, append, _) = self.put_ordered_counted(t, rows, false)?;
        Ok((n, append))
    }

    /// `HashedStorages` batches written above the table tail (the append path) and batches that
    /// overlapped stored rows, since the process started.
    pub fn hashed_storage_write_paths() -> (u64, u64) {
        (
            HS_APPEND_BATCHES.load(Ordering::Relaxed),
            HS_OVERLAP_BATCHES.load(Ordering::Relaxed),
        )
    }

    /// [`Self::put_ordered`], and the number of rows whose key `t` did not hold before this write.
    /// The count is only computed when `count_new` is set.
    fn put_ordered_counted<K: AsRef<[u8]>, V: AsRef<[u8]>>(
        &self,
        t: T,
        rows: impl IntoIterator<Item = (K, V)>,
        count_new: bool,
    ) -> R<(usize, bool, usize)> {
        let tb = self.table(t.name())?;
        let overlay = matches!(&self.ov, batch::Ov::Write(..));
        if let batch::Ov::Write(..) = &self.ov {
            let mut prev: Option<Vec<u8>> = None;
            let mut n = 0;
            let mut inserted_new = 0;
            for (k, v) in rows {
                let k = k.as_ref();
                if prev.as_deref().is_some_and(|p| k <= p) {
                    return Err(libmdbx::Error::KeyMismatch.into());
                }
                // a batch keeps logical rows, so the read sees the batch as `get` does
                if count_new && self.get(t, k)?.is_none() {
                    inserted_new += 1;
                }
                self.put(t, k, v.as_ref())?;
                prev = Some(k.to_vec());
                n += 1;
            }
            return Ok((n, false, inserted_new));
        }
        let filter = (t == T::HashedStorages)
            .then(|| self.slot_filter.get())
            .flatten();
        let rows = rows.into_iter().inspect(move |(k, _)| {
            if let Some(f) = filter {
                f.insert_key(k.as_ref());
            }
        });
        if self.is_hs_packed(t) {
            let r = hspack::put_ordered(&self.tx, &tb, rows)?;
            if r.0 > 0 {
                self.bulk
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .note_ordered(t, r.1, r.0);
            }
            count_hs_write_path(t, r.1);
            return Ok(r);
        }
        if let Some(sh) = self.dup_of(t, &tb)? {
            let r = hsdup::put_ordered(sh, &self.tx, &tb, rows)?;
            if r.0 > 0 {
                self.bulk
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .note_ordered(t, r.1, r.0);
            }
            count_hs_write_path(t, r.1);
            return Ok(r);
        }
        let mut last = self.last(t)?.map(|(k, _)| k);
        let mut rows = rows.peekable();
        let append = match (rows.peek(), &last) {
            (Some((k, _)), Some(l)) => k.as_ref() > l.as_slice(),
            _ => true,
        };
        let flags = if append {
            WriteFlags::APPEND
        } else {
            WriteFlags::UPSERT
        };
        // the table's last key bounds the first row of an append; then each row the one before it
        // (kept as given: no copy of every key)
        let first: Option<Vec<u8>> = if append { last.take() } else { None };
        let mut prev: Option<K> = None;
        let mut n = 0;
        let mut inserted_new = 0;
        for (k, v) in rows {
            let kr = k.as_ref();
            let low = match &prev {
                Some(p) => kr <= p.as_ref(),
                None => first.as_deref().is_some_and(|p| kr <= p),
            };
            if low {
                return Err(libmdbx::Error::KeyMismatch.into());
            }
            if count_new && !append && self.tx.get::<Cow<'_, [u8]>>(&tb, kr)?.is_none() {
                inserted_new += 1;
            }
            self.tx.put(&tb, kr, v.as_ref(), flags)?;
            prev = Some(k);
            n += 1;
        }
        if append {
            inserted_new = n;
        }
        if !overlay && n > 0 {
            self.bulk
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .note_ordered(t, append, n);
        }
        count_hs_write_path(t, append);
        Ok((n, append, inserted_new))
    }

    /// Sorts `rows` ascending by key (keeping the last value when a key appears more than once)
    /// and writes them via [`Self::put_ordered`]. Strictly ascending keys above the table tail use
    /// `MDBX_APPEND` / `MDBX_APPENDDUP`; overlapping keys fall back to safe upserts, so unsorted,
    /// resumed, or overlapping batches never fail with `KeyMismatch` or `KeyExist`.
    pub fn put_sorted<K: AsRef<[u8]>, V: AsRef<[u8]>>(
        &self,
        t: T,
        rows: impl IntoIterator<Item = (K, V)>,
    ) -> R<(usize, bool)> {
        let mut sorted: Vec<(K, V)> = rows.into_iter().collect();
        if sorted.is_empty() {
            return Ok((0, true));
        }
        sorted.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
        let mut dedup: Vec<(K, V)> = Vec::with_capacity(sorted.len());
        for kv in sorted {
            match dedup.last_mut() {
                Some(last) if last.0.as_ref() == kv.0.as_ref() => *last = kv,
                _ => dedup.push(kv),
            }
        }
        self.put_ordered(t, dedup)
    }

    /// [`Self::put_sorted`], returning how many distinct keys of `rows` `t` did not hold before
    /// this write. A key repeated in `rows` counts once. The count comes from the write itself,
    /// so a caller that needs it does not look every key up first.
    pub fn put_sorted_new<K: AsRef<[u8]>, V: AsRef<[u8]>>(
        &self,
        t: T,
        rows: impl IntoIterator<Item = (K, V)>,
    ) -> R<usize> {
        let mut sorted: Vec<(K, V)> = rows.into_iter().collect();
        if sorted.is_empty() {
            return Ok(0);
        }
        sorted.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
        let mut dedup: Vec<(K, V)> = Vec::with_capacity(sorted.len());
        for kv in sorted {
            match dedup.last_mut() {
                Some(last) if last.0.as_ref() == kv.0.as_ref() => *last = kv,
                _ => dedup.push(kv),
            }
        }
        let (_, _, inserted_new) = self.put_ordered_counted(t, dedup, true)?;
        Ok(inserted_new)
    }

    pub fn del(&self, t: T, key: &[u8]) -> R<()> {
        if bulk_index(t).is_some() {
            self.bulk
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .end(t, "a delete");
        }
        let tb = self.table(t.name())?;
        if let batch::Ov::Write(_, own, _) = &self.ov {
            let sh = if self.is_hs_packed(t) {
                Some(hsdup::Shape::Hs)
            } else {
                self.dup_of(t, &tb)?
            };
            self.own_del(own, t.name(), sh, key);
            return Ok(());
        }
        if self.is_hs_packed(t) {
            return hspack::del(&self.tx, &tb, key);
        }
        if let Some(sh) = self.dup_of(t, &tb)? {
            return hsdup::del(sh, &self.tx, &tb, key);
        }
        self.tx.del(&tb, key, None)?;
        Ok(())
    }

    /// Empties a named table of a side environment (see [`Self::clear`]).
    pub fn clear_in(&self, table: &str) -> R<()> {
        if let batch::Ov::Write(_, own, _) = &self.ov {
            own.del_range(table, &[], None);
            return Ok(());
        }
        let tb = self.table(table)?;
        self.tx.clear_table(&tb)?;
        Ok(())
    }

    /// Empties a table (fast: its pages are freed, no row is visited).
    pub fn clear(&self, t: T) -> R<()> {
        if bulk_index(t).is_some() {
            self.bulk
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .end(t, "the table was cleared");
        }
        if let batch::Ov::Write(_, own, _) = &self.ov {
            own.del_range(t.name(), &[], None);
            return Ok(());
        }
        let tb = self.table(t.name())?;
        self.tx.clear_table(&tb)?;
        Ok(())
    }

    /// Deletes rows with `from <= key < to` through one cursor: only the current key is copied,
    /// so the temporary memory does not grow with the range. After each delete the cursor seeks
    /// again from the deleted key (`set_range`), which does not depend on where MDBX leaves a
    /// cursor after `mdbx_cursor_del` at the end of a page or of the table.
    pub fn del_range(&self, t: T, from: &[u8], to: Option<&[u8]>) -> R<()> {
        if bulk_index(t).is_some() {
            self.bulk
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .end(t, "a range delete");
        }
        if let batch::Ov::Write(_, own, _) = &self.ov {
            own.del_range(t.name(), from, to);
            return Ok(());
        }
        self.del_range_in(t.name(), from, to)
    }

    fn del_range_in(&self, table: &str, from: &[u8], to: Option<&[u8]>) -> R<()> {
        let tb = self.table(table)?;
        if self.is_hs_packed_name(table) {
            return hspack::del_range(&self.tx, &tb, from, to);
        }
        if let Some(sh) = self.dup_of_name(table, &tb)? {
            return hsdup::del_range(sh, &self.tx, &tb, from, to);
        }
        let mut cur = self.tx.cursor(&tb)?;
        let mut at: Vec<u8> = from.to_vec();
        while let Some((k, ())) = cur.set_range::<Cow<'_, [u8]>, ()>(&at)? {
            if &*k < from || to.is_some_and(|to| &*k >= to) {
                break;
            }
            at = k.into_owned();
            cur.del(WriteFlags::empty())?;
        }
        Ok(())
    }

    /// A delete in a batch. `HashedStorages` keeps its MDBX meaning: an account key alone deletes
    /// every slot of the account.
    fn own_del(&self, own: &batch::Own, table: &str, sh: Option<hsdup::Shape>, key: &[u8]) {
        match sh {
            Some(hsdup::Shape::Hs) if key.len() == hsdup::SLOT => {
                own.del_range(table, key, prefix_end(key).as_deref());
            }
            _ => own.del(table, key),
        }
    }

    /// Writes the rows of one table of a batch: its range deletes, then each key's last version in
    /// key order (appended when the table has no row above the first, [`Self::put_ordered`]).
    fn write_batch_table(&self, table: &str, rows: &batch::Table) -> R<()> {
        for (from, to) in rows.cuts() {
            self.del_range_in(table, from, to)?;
        }
        match T::from_name(table) {
            Some(t) if !rows.has_deletes() => {
                let puts = rows.latest().filter_map(|(k, v)| v.map(|v| (k, v)));
                self.put_ordered(t, puts)?;
            }
            _ => {
                for (k, v) in rows.latest() {
                    match v {
                        Some(v) => self.put_in(table, k, v)?,
                        None => self.del_in(table, k)?,
                    }
                }
            }
        }
        Ok(())
    }

    /// The commit. When it returns `Ok` the transaction is on the device (`Durable`). In a batch
    /// ([`Env::begin_batch`]) its rows go to the batch instead, and MDBX is not written.
    pub fn commit(self) -> R<()> {
        let Tx { tx, ov, .. } = self;
        if let batch::Ov::Write(o, own, gate) = ov {
            drop(tx);
            o.merge(own.take());
            drop(gate);
            return Ok(());
        }
        let t = std::time::Instant::now();
        tx.commit()?;
        commit_stats::record(t.elapsed());
        Ok(())
    }
}

/// write-transaction commits of this process (every environment), for the metrics: how
/// many, their total time and the slowest. Counted at the commit itself, so reading them takes no
/// transaction.
pub mod commit_stats {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static COMMITS: AtomicU64 = AtomicU64::new(0);
    static NANOS: AtomicU64 = AtomicU64::new(0);
    static MAX_NANOS: AtomicU64 = AtomicU64::new(0);

    pub(super) fn record(d: Duration) {
        let n = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        COMMITS.fetch_add(1, Ordering::Relaxed);
        NANOS.fetch_add(n, Ordering::Relaxed);
        MAX_NANOS.fetch_max(n, Ordering::Relaxed);
    }

    /// `(commits, total nanoseconds, slowest nanoseconds)` since the start.
    pub fn get() -> (u64, u64, u64) {
        (
            COMMITS.load(Ordering::Relaxed),
            NANOS.load(Ordering::Relaxed),
            MAX_NANOS.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("xone-db-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// an environment that lists `HashedStorages` opens, reopens, and keeps a logical 64-byte key readable:
    /// libmdbx `table_flags` fails with `InvalidValue` on a table opened in a fresh write transaction, so the layout
    /// is recorded when the table is made and read from there.
    /// A datadir that an older build made lacks this build's newer tables: it is still copied.
    #[test]
    fn compact_copies_a_database_that_lacks_a_newer_table() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let names: Vec<&str> = T::ALL
            .iter()
            .filter(|t| **t != T::LogBitmaps)
            .map(|t| t.name())
            .collect();
        let env = Env::open(&dir.join("old"), &names).unwrap();
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"k", b"v").unwrap();
        tx.commit().unwrap();
        drop(env);
        assert_eq!(compact(&dir.join("old"), &dir.join("new")).unwrap(), 1);
    }

    #[test]
    fn hashed_storages_opens_and_reopens_without_table_flags() {
        let d = tmp("hs-new");
        let key = [7u8; 64];
        {
            let env = Env::open(&d, &["HashedStorages"]).unwrap();
            let w = env.write().unwrap();
            w.put(T::HashedStorages, &key, b"slot").unwrap();
            w.commit().unwrap();
        }
        let env = Env::open(&d, &["HashedStorages"]).unwrap();
        let r = env.read().unwrap();
        assert_eq!(
            r.get(T::HashedStorages, &key).unwrap(),
            Some(b"slot".to_vec())
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// A datadir written before DUP_SORT hashed storage keeps HashedStorages as a plain table of 64-byte keys.
    fn legacy_hs(d: &Path, rows: &[([u8; 64], &[u8])], dropped: bool) {
        let db = Database::<WriteMap>::open_with_options(
            d,
            options(SyncMode::Durable, Geometry::default(), ReadAhead::Auto),
        )
        .unwrap();
        let tx = db.begin_rw_txn().unwrap();
        let name = if dropped { hsdup::TMP } else { hsdup::NAME };
        let flags = if dropped {
            TableFlags::DUP_SORT
        } else {
            TableFlags::default()
        };
        let tb = tx.create_table(Some(name), flags).unwrap();
        for (k, v) in rows {
            if dropped {
                let mut data = k[32..].to_vec();
                data.extend_from_slice(v);
                tx.put(&tb, &k[..32], data, WriteFlags::UPSERT).unwrap();
            } else {
                tx.put(&tb, k, v, WriteFlags::UPSERT).unwrap();
            }
        }
        tx.commit().unwrap();
    }

    /// A datadir from before DUP_SORT hashed storage opens (it aborted with MDBX_PROBLEM) and keeps every slot, and so does
    /// one whose migration stopped after the old table was dropped.
    #[test]
    fn legacy_hashed_storages_migrates_and_resumes() {
        let mut a = [1u8; 64];
        let mut b = [1u8; 64];
        a[63] = 2;
        b[63] = 3;
        let c = [9u8; 64];
        let rows = [(a, &b"x"[..]), (b, &b"yy"[..]), (c, &b"z"[..])];
        for dropped in [false, true] {
            let d = tmp(if dropped { "hs-resume" } else { "hs-legacy" });
            legacy_hs(&d, &rows, dropped);
            for _ in 0..2 {
                let env = Env::open(&d, &["HashedStorages"]).unwrap();
                let r = env.read().unwrap();
                for (k, v) in &rows {
                    assert_eq!(r.get(T::HashedStorages, k).unwrap(), Some(v.to_vec()));
                }
            }
            let _ = fs::remove_dir_all(&d);
        }
    }

    use xone_state::pathpack::pack_key_nibs as tn_key;

    /// branches of hashes are stored packed, and the same rows in fewer value bytes and
    /// leaf pages than rows of the same length the packing does not take. The page size is fixed
    /// at 4 KiB: MDBX's default is the OS page, 16 KiB on Apple Silicon, where each owner's
    /// ~20 KB of duplicates rounds up to the same two leaf pages in both layouts.
    #[test]
    fn packed_branches_take_fewer_bytes_and_pages() {
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for o in 0..400u32 {
            let mut owner = [0u8; 33];
            owner[0] = 1;
            owner[1..5].copy_from_slice(&o.to_be_bytes());
            let mut keys = std::collections::BTreeSet::new();
            while keys.len() < 150 {
                let d = 1 + (rnd() % 6) as usize;
                let nibs: Vec<u8> = (0..d).map(|_| (rnd() % 16) as u8).collect();
                keys.insert(tn_key(&owner, &nibs));
            }
            for k in keys {
                let kids = 2 + (rnd() % 5) as usize;
                let mut mask = 0u16;
                while (mask.count_ones() as usize) < kids {
                    mask |= 1 << (rnd() % 16);
                }
                let payload = 33 * kids + (16 - kids) + 1;
                let mut v = vec![0xf8, payload as u8];
                for i in 0..16 {
                    if mask & (1 << i) != 0 {
                        v.push(0xa0);
                        v.extend((0..32).map(|_| rnd() as u8));
                    } else {
                        v.push(0x80);
                    }
                }
                v.push(0x80);
                rows.push((k, v));
            }
        }
        let g = Geometry {
            page_size: Some(4096),
            ..Geometry::default()
        };
        let run = |tag: &str, spoil: bool| {
            let d = tmp(tag);
            let env = Env::open_geometry(&d, &names, true, g).unwrap();
            let w = env.write().unwrap();
            let vals: Vec<(Vec<u8>, Vec<u8>)> = rows
                .iter()
                .map(|(k, v)| {
                    let mut v = v.clone();
                    if spoil {
                        // same length, not a branch the packing recognises
                        let at = v.iter().position(|&b| b == 0x80).unwrap();
                        v[at] = 0x7f;
                    }
                    (k.clone(), v)
                })
                .collect();
            w.put_ordered(T::TrieNodes, vals.iter().map(|(k, v)| (k, v)))
                .unwrap();
            w.commit().unwrap();
            let rd = env.read().unwrap();
            let st = rd.stat_in("TrieNodes").unwrap();
            assert_eq!(st.page_size, 4096);
            let (n, packed, bytes) = rd.trie_nodes_stored().unwrap();
            drop(rd);
            drop(env);
            let _ = std::fs::remove_dir_all(&d);
            (n, packed, bytes, st.leaf_pages)
        };
        let (n, packed, bytes, pages) = run("tn-packed", false);
        let (n2, _, bytes2, pages2) = run("tn-unpacked", true);
        assert_eq!((n, n2), (60_000, 60_000));
        assert_eq!(packed, n, "every branch of hashes is stored packed");
        assert!(bytes < bytes2, "{bytes} value bytes packed, {bytes2} not");
        assert!(pages < pages2, "{pages} leaf pages packed, {pages2} not");
    }

    /// the length of a packed path is read from the duplicate itself, for every depth.
    #[test]
    fn trie_path_lengths_are_read_from_the_bytes() {
        for n in 0..=64usize {
            let nibs: Vec<u8> = (0..n)
                .map(|i| u8::try_from((i * 7 + 3) % 16).unwrap())
                .collect();
            let k = tn_key(&[0], &nibs);
            assert_eq!(k.len(), 1 + 1 + 2 * (n / 3 + 1));
            let mut dup = k[1..].to_vec();
            assert_eq!(hsdup::path_len(&dup), Some(k.len() - 1), "depth {n}");
            dup.extend_from_slice(&[0xf8, 0x44, 0x01]);
            assert_eq!(
                hsdup::path_len(&dup),
                Some(k.len() - 1),
                "depth {n} with a node"
            );
            assert_eq!(
                hsdup::path_len(&k[1..k.len() - 1]),
                None,
                "cut path, depth {n}"
            );
        }
        // the fixed-width layout of schema 4 is not a path of this one
        let mut fixed = vec![0x80];
        fixed.extend_from_slice(&[0; 32]);
        fixed.push(2);
        assert_eq!(hsdup::path_len(&fixed), None);
    }

    /// `hsdup` keeps its own copy of the packed-path layout of `xone_state::pathpack` (xone-db does
    /// not depend on xone-state outside tests): both read the same length, and refuse the same bytes.
    #[test]
    fn hsdup_and_pathpack_read_the_same_path_lengths() {
        use xone_state::pathpack as pp;
        for n in 0..=64usize {
            let nibs: Vec<u8> = (0..n)
                .map(|i| u8::try_from((i * 11 + 5) % 16).unwrap())
                .collect();
            let mut b = pp::pack_path(&nibs);
            assert_eq!(b.len(), pp::packed_len(n));
            let len = b.len();
            let want = Some(len);
            assert_eq!(hsdup::path_len(&b), want, "depth {n}");
            assert_eq!(pp::path_len(&b), want, "depth {n}");
            b.extend_from_slice(&[0xf8, 0x44, 0x01]);
            assert_eq!(hsdup::path_len(&b), want, "depth {n} with a node");
            assert_eq!(pp::path_len(&b), want, "depth {n} with a node");
            b.truncate(len - 1);
            assert_eq!(hsdup::path_len(&b), None, "cut path, depth {n}");
            assert_eq!(pp::path_len(&b), None, "cut path, depth {n}");
        }
        // the fixed-width layout of schema 4, a chunk above the largest value, a path of 65 nibbles
        let mut fixed = vec![pp::PACK_VER_FIXED];
        fixed.extend_from_slice(&[0; 32]);
        fixed.push(2);
        let mut bad_chunk = vec![pp::PACK_VER];
        bad_chunk.extend_from_slice(&4369u16.to_be_bytes());
        let mut long = vec![pp::PACK_VER];
        long.extend_from_slice(&[0x11, 0x10].repeat(22)); // 22 full chunks, 66 nibbles
        long.extend_from_slice(&[0, 0]);
        for b in [fixed, bad_chunk, long] {
            assert_eq!(hsdup::path_len(&b), None, "{b:02x?}");
            assert_eq!(pp::path_len(&b), None, "{b:02x?}");
        }
    }

    /// every `Tx` operation on `TrieNodes` gives the same answers in the DUP_SORT layout
    /// of this version as in the unique-key layout of older ones: point reads, ranges from every kind
    /// of bound, prefixes, pages, first and last, deletes (a legacy key or an owner alone deletes
    /// nothing in either), ordered writes that append and that do not, range deletes, counts.
    #[test]
    fn trie_nodes_answer_the_same_in_both_layouts() {
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let dup = Env::open(
            &tmp(&format!("tn-dup-{:?}", std::thread::current().id())),
            &names,
        )
        .unwrap();
        let uni = Env::open_unique_trie_nodes(
            &tmp(&format!("tn-uni-{:?}", std::thread::current().id())),
            &names,
        )
        .unwrap();
        assert!(dup.trie_nodes_dup() && !uni.trie_nodes_dup());
        let packed = |owner: &[u8], nibs: &[u8]| -> Vec<u8> { tn_key(owner, nibs) };
        let acct = |b: u8| [&[1u8][..], &[b; 32]].concat();
        let owners = [vec![0u8], acct(0x11), acct(0x22), acct(0xee)];
        let mut keys = Vec::new();
        let mut seed = 7u64;
        let mut rnd = |m: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % m
        };
        for o in &owners {
            for _ in 0..40 {
                let n = usize::try_from(rnd(9)).unwrap();
                let nibs: Vec<u8> = (0..n).map(|_| u8::try_from(rnd(16)).unwrap()).collect();
                keys.push(packed(o, &nibs));
            }
        }
        keys.sort();
        keys.dedup();
        let val = |k: &[u8], r: u64| -> Vec<u8> {
            let len = 1 + usize::try_from(r % 300).unwrap();
            (0..len)
                .map(|i| k[i % k.len()] ^ u8::try_from(i % 251).unwrap())
                .collect()
        };
        type Out = Vec<String>;
        let run = |env: &Env| -> Out {
            let mut out = Vec::new();
            let mut r = 3u64;
            let mut next = || {
                r = r.wrapping_mul(2862933555777941757).wrapping_add(3037000493);
                r >> 20
            };
            let w = env.write().unwrap();
            // in an order that is not the key order, then overwrites
            for (i, k) in keys.iter().enumerate().rev() {
                if i % 3 != 0 {
                    w.put(T::TrieNodes, k, &val(k, next())).unwrap();
                }
            }
            for k in keys.iter().step_by(7) {
                w.put(T::TrieNodes, k, &val(k, next())).unwrap();
            }
            // deletes: rows, a legacy key, an owner alone, an absent row
            for k in keys.iter().step_by(11) {
                w.del(T::TrieNodes, k).unwrap();
            }
            w.del(T::TrieNodes, &acct(0x11)).unwrap();
            w.del(T::TrieNodes, &[&acct(0x22)[..], &[1, 2, 3]].concat())
                .unwrap();
            w.del(T::TrieNodes, &packed(&acct(0x33), &[4])).unwrap();
            // ordered writes: overlapping (upserts), then above every row (appends)
            let overl: Vec<_> = keys
                .iter()
                .step_by(3)
                .map(|k| (k.clone(), val(k, 99)))
                .collect();
            out.push(format!(
                "{:?}",
                w.put_ordered(T::TrieNodes, overl.iter().map(|(k, v)| (k, v)))
                    .unwrap()
                    .0
            ));
            let tail: Vec<_> = (0..20u8)
                .map(|i| (packed(&acct(0xf0 + i / 8), &[i % 16, 3]), vec![i; 50]))
                .collect();
            // owners in the middle of the table: one not there yet, one with rows below these
            let mid: Vec<_> = [acct(0x15), acct(0x15), acct(0x22), acct(0x22)]
                .iter()
                .enumerate()
                .map(|(i, o)| {
                    let n = u8::try_from(i).unwrap();
                    (packed(o, &[0xf, 0xf, n]), vec![n; 60])
                })
                .collect();
            out.push(format!(
                "{:?}",
                w.put_ordered(T::TrieNodes, mid.iter().map(|(k, v)| (k, v)))
                    .unwrap()
                    .0
            ));
            out.push(format!(
                "{:?}",
                w.put_ordered(T::TrieNodes, tail.iter().map(|(k, v)| (k, v)))
                    .unwrap()
            ));
            w.commit().unwrap();
            let rd = env.read().unwrap();
            for k in keys
                .iter()
                .chain([acct(0x11), vec![0], vec![], packed(&acct(0x44), &[1])].iter())
            {
                out.push(format!("{:?}", rd.get(T::TrieNodes, k).unwrap()));
                out.push(format!(
                    "{:?}",
                    rd.get_with(T::TrieNodes, k, <[u8]>::len).unwrap()
                ));
            }
            let mut froms: Vec<Vec<u8>> =
                vec![vec![], vec![0], vec![0, 0x81], vec![1], vec![2], vec![0xff]];
            for o in &owners {
                froms.push(o.clone());
                froms.push([&o[..], &[0x80]].concat());
                froms.push([&o[..], &[0x81]].concat());
                froms.push([&o[..], &[0x81, 0x05]].concat());
                froms.push([&o[..], &[0x81, 0x05, 0x55]].concat());
                froms.extend(prefix_end(o));
            }
            for k in keys.iter().step_by(5) {
                froms.push(k.clone());
                froms.push([&k[..], &[0]].concat());
                froms.push(k[..k.len() - 3].to_vec());
                froms.push(k[..k.len() - 1].to_vec());
            }
            for f in &froms {
                for to in [None, Some(prefix_end(f).unwrap_or_default())] {
                    for lim in [1usize, 5, usize::MAX] {
                        out.push(format!(
                            "{:?}",
                            rd.range_limit(T::TrieNodes, f, to.as_deref(), lim).unwrap()
                        ));
                    }
                }
                out.push(format!("{:?}", rd.prefix(T::TrieNodes, f).unwrap()));
            }
            let mut pages = Vec::new();
            rd.scan_pages(T::TrieNodes, &[1], None, 3, |k, v| {
                pages.push((k.to_vec(), v.len()));
                Ok(())
            })
            .unwrap();
            out.push(format!("{pages:?}"));
            out.push(format!(
                "{:?} {:?}",
                rd.first(T::TrieNodes).unwrap(),
                rd.last(T::TrieNodes).unwrap()
            ));
            out.push(format!(
                "{} {}",
                rd.entries(T::TrieNodes).unwrap(),
                rd.is_empty(T::TrieNodes).unwrap()
            ));
            drop(rd);
            // a storage trie deleted by range, then part of the account trie
            let w = env.write().unwrap();
            let o = acct(0x22);
            w.del_range(T::TrieNodes, &o, prefix_end(&o).as_deref())
                .unwrap();
            w.del_range(
                T::TrieNodes,
                &tn_key(&[0], &[4]),
                Some(&tn_key(&[0], &[0xa])),
            )
            .unwrap();
            w.commit().unwrap();
            let rd = env.read().unwrap();
            out.push(format!("{:?}", rd.range(T::TrieNodes, &[], None).unwrap()));
            out.push(format!("{}", rd.entries(T::TrieNodes).unwrap()));
            drop(rd);
            let w = env.write().unwrap();
            w.clear(T::TrieNodes).unwrap();
            w.commit().unwrap();
            out.push(format!(
                "{}",
                env.read().unwrap().is_empty(T::TrieNodes).unwrap()
            ));
            out
        };
        let (a, b) = (run(&uni), run(&dup));
        assert_eq!(a.len(), b.len());
        for (i, (x, y)) in a.iter().zip(&b).enumerate() {
            assert_eq!(x, y, "answer {i} differs");
        }
        // the layout refuses a legacy key instead of storing it under another one
        let w = dup.write().unwrap();
        assert!(w
            .put(T::TrieNodes, &[&acct(1)[..], &[1, 2]].concat(), b"x")
            .is_err());
        // and both layouts survive a reopen
        drop(w);
        drop(dup);
        assert!(Env::open(
            &tmp(&format!("tn-dup-again-{:?}", std::thread::current().id())),
            &names
        )
        .unwrap()
        .trie_nodes_dup());
    }

    /// Trie-layout import benchmark (`cargo test --release -p xone-db -- --ignored trie_layout_import
    /// --nocapture`): a TrieNodes table of 2,000 storage tries (3 M rows), then 200 "blocks", each
    /// what a block commit writes: 1,500 node rows put (each with the delete of its legacy key, as
    /// `write_flush` does) and 200 deleted, then 20,000 point reads. Both layouts, same rows.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn trie_layout_import_benchmark() {
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let key = |a: u32, p: u32, n: u8| -> Vec<u8> {
            let mut k = vec![1u8];
            k.extend_from_slice(&[0x5a; 28]);
            k.extend_from_slice(&a.to_be_bytes());
            let nibs: Vec<u8> = p
                .to_be_bytes()
                .iter()
                .flat_map(|b| [b >> 4, b & 0x0f])
                .take(usize::from(n.min(8)))
                .collect();
            tn_key(&k, &nibs)
        };
        for dup in [false, true] {
            let d = tmp(&format!("tn-bench-{dup}"));
            let env = if dup {
                Env::open_with(&d, &names, false).unwrap()
            } else {
                let e = Env::open_unique_trie_nodes(&d, &names).unwrap();
                drop(e);
                Env::open_with(&d, &names, false).unwrap()
            };
            assert_eq!(env.trie_nodes_dup(), dup);
            let t = Instant::now();
            for a in 0..2_000u32 {
                let w = env.write().unwrap();
                let rows: Vec<_> = (0..1_500u32)
                    .map(|p| (key(a, p * 7919, 8), vec![0xc0u8; 80]))
                    .collect();
                let mut rows = rows;
                rows.sort();
                w.put_ordered(T::TrieNodes, rows.iter().map(|(k, v)| (k, v)))
                    .unwrap();
                w.commit().unwrap();
            }
            let load = t.elapsed();
            let (_, after_load) = env.size().unwrap();
            let st = env.read().unwrap().stat_in(T::TrieNodes.name()).unwrap();
            eprintln!(
                "dup={dup}: after the load {} MiB used, TrieNodes {} leaf + {} branch pages, depth {}",
                after_load >> 20,
                st.leaf_pages,
                st.branch_pages,
                st.depth
            );
            let mut x = 1u64;
            let mut next = |m: u32| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                u32::try_from((x >> 33) % u64::from(m)).unwrap()
            };
            let t = Instant::now();
            for _ in 0..200 {
                let w = env.write().unwrap();
                for _ in 0..1_500 {
                    let (a, p) = (next(2_000), next(1_500) * 7919);
                    let mut legacy = key(a, 0, 0)[..33].to_vec();
                    legacy.extend_from_slice(&[1, 2, 3]);
                    w.del(T::TrieNodes, &legacy).unwrap();
                    w.put(T::TrieNodes, &key(a, p, 8), &[0xc1; 90]).unwrap();
                }
                for _ in 0..200 {
                    w.del(T::TrieNodes, &key(next(2_000), next(1_500) * 7919, 8))
                        .unwrap();
                }
                w.commit().unwrap();
            }
            let blocks = t.elapsed();
            let t = Instant::now();
            let rd = env.read().unwrap();
            let mut found = 0;
            for _ in 0..20_000 {
                found += usize::from(
                    rd.get(T::TrieNodes, &key(next(2_000), next(1_500) * 7919, 8))
                        .unwrap()
                        .is_some(),
                );
            }
            let reads = t.elapsed();
            let (_, used) = env.size().unwrap();
            eprintln!(
                "dup={dup}: load 3 M rows {load:?}; 200 block commits {blocks:?} ({:?} each); 20,000 reads {reads:?} ({found} found); {} MiB used",
                blocks / 200,
                used >> 20
            );
        }
    }

    /// A database made in the unique-key layout keeps it when opened again, and a copy keeps it.
    #[test]
    fn an_older_trie_layout_is_kept_on_open_and_on_copy() {
        let d = tmp(&format!("mk-unique-{:?}", std::thread::current().id()));
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_unique_trie_nodes(&d, &names).unwrap();
        assert!(!env.trie_nodes_dup());
        let w = env.write().unwrap();
        w.put(T::TrieNodes, &[0, 1], &[1; 40]).unwrap();
        w.commit().unwrap();
        drop(env);
        let env = Env::open(&d, &names).unwrap();
        assert!(!env.trie_nodes_dup());
        assert_eq!(
            env.read().unwrap().get(T::TrieNodes, &[0, 1]).unwrap(),
            Some(vec![1; 40])
        );
        let c = tmp(&format!("mk-unique-copy-{:?}", std::thread::current().id()));
        compact_from(&env.read().unwrap(), &c).unwrap();
        let copy = Env::open(&c, &names).unwrap();
        assert!(!copy.trie_nodes_dup());
        assert_eq!(
            copy.read().unwrap().get(T::TrieNodes, &[0, 1]).unwrap(),
            Some(vec![1; 40])
        );
    }

    #[test]
    fn get_with_sees_the_stored_bytes_and_returns_only_the_closures_value() {
        let d = tmp("get-with");
        let env = Env::open(&d, &["Meta"]).unwrap();
        let w = env.write().unwrap();
        w.put(T::Meta, b"k", &[7u8; 300]).unwrap();
        w.put(T::Meta, b"empty", b"").unwrap();
        w.commit().unwrap();
        let rd = env.read().unwrap();
        for key in [&b"k"[..], b"empty", b"absent"] {
            let owned = rd.get(T::Meta, key).unwrap();
            let seen = rd.get_with(T::Meta, key, <[u8]>::to_vec).unwrap();
            assert_eq!(seen, owned, "key {key:?}");
        }
        assert_eq!(rd.get_with(T::Meta, b"k", <[u8]>::len).unwrap(), Some(300));
        assert_eq!(
            rd.get_with(T::Meta, b"k", |b| b.iter().all(|x| *x == 7))
                .unwrap(),
            Some(true)
        );
    }

    /// a cached DBI opens the same table as `open_table`, and point reads go through it.
    #[test]
    fn table_handles_are_cached_and_reusable() {
        let d = tmp("dbi-cache");
        let env = Env::open(&d, &["Meta", "Aux"]).unwrap();
        {
            let g = env.dbis.read().unwrap();
            assert_eq!(g.len(), 2);
            assert!(g.contains_key("Meta"));
            assert!(g.contains_key("Aux"));
        }
        let w = env.write().unwrap();
        w.put_in("Aux", b"k", b"v").unwrap();
        // evict and refill through the lazy path, then read with the cached handle
        env.dbis.write().unwrap().clear();
        assert_eq!(w.get_in("Aux", b"k").unwrap().as_deref(), Some(&b"v"[..]));
        assert!(env.dbis.read().unwrap().contains_key("Aux"));
        let dbi = *env.dbis.read().unwrap().get("Aux").unwrap();
        let tb = table_from_dbi(dbi);
        assert_eq!(tb.dbi(), dbi);
        w.commit().unwrap();
        let rd = env.read().unwrap();
        assert_eq!(rd.get_in("Aux", b"k").unwrap().as_deref(), Some(&b"v"[..]));
        let _ = fs::remove_dir_all(&d);
    }

    /// sorted input appends, overlapping input falls back to upserts, both leave the same
    /// rows; unsorted or repeated keys are refused and an aborted transaction leaves no row.
    #[test]
    fn ordered_puts_append_fall_back_and_refuse_disorder() {
        let d = tmp("ordered");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&d, &names).unwrap();
        let row = |i: u32| (i.to_be_bytes().to_vec(), vec![(i % 251) as u8; 40]);
        let w = env.write().unwrap();
        // append path, in two batches in one transaction
        assert_eq!(
            w.put_ordered(T::Aux, (0..500).map(row)).unwrap(),
            (500, true)
        );
        assert_eq!(
            w.put_ordered(T::Aux, (500..1000).map(row)).unwrap(),
            (500, true)
        );
        // overlap: rewrites 900..1100 with other values, fallback path
        let new = |i: u32| (i.to_be_bytes().to_vec(), vec![9u8; 8]);
        assert_eq!(
            w.put_ordered(T::Aux, (900..1100).map(new)).unwrap(),
            (200, false)
        );
        w.commit().unwrap();
        // the same rows as one-by-one puts
        let ref_dir = tmp("ordered-ref");
        let r = Env::open(&ref_dir, &names).unwrap();
        let rw = r.write().unwrap();
        for i in 0..900 {
            let (k, v) = row(i);
            rw.put(T::Aux, &k, &v).unwrap();
        }
        for i in 900..1100 {
            let (k, v) = new(i);
            rw.put(T::Aux, &k, &v).unwrap();
        }
        rw.commit().unwrap();
        let all = |e: &Env| e.read().unwrap().range(T::Aux, &[], None).unwrap();
        assert_eq!(all(&env), all(&r));
        assert_eq!(all(&env).len(), 1100);
        // disorder inside the input, and a repeated key, are refused; the abort leaves no row
        let before = all(&env);
        for bad in [vec![5u32, 3], vec![7, 7]] {
            let w = env.write().unwrap();
            let e = w
                .put_ordered(T::SegIdx, bad.into_iter().map(row))
                .unwrap_err();
            assert!(matches!(e.0, libmdbx::Error::KeyMismatch));
        }
        assert!(env.read().unwrap().is_empty(T::SegIdx).unwrap());
        assert_eq!(all(&env), before);
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&ref_dir);
    }

    /// `put_ordered` is a `BTreeMap` insert of its rows. For any run of batches (sorted or
    /// not, overlapping the table's last key or not) a batch that rises is written whole with the
    /// append path exactly when its first key lies above the table's last key; the first key that
    /// does not rise gives `KeyMismatch` and no row after it is written.
    mod ordered_model {
        use super::*;
        use proptest::prelude::*;
        use std::collections::BTreeMap;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]
            #[test]
            fn put_ordered_equals_a_btreemap(
                batches in prop::collection::vec(
                    (prop::collection::vec((0u8..24, 0u8..4, any::<u8>()), 0..12), any::<bool>(), any::<bool>()),
                    1..5,
                ),
            ) {
                let d = tmp("ordered-model");
                let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
                let env = Env::open(&d, &names).unwrap();
                let w = env.write().unwrap();
                let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
                for (rows, sorted, on_last) in batches {
                    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = rows
                        .into_iter()
                        .map(|(a, b, v)| (vec![a, b], vec![v; 3]))
                        .collect();
                    // a batch that starts on the table's last key: the edge of append against upsert
                    if let (true, Some((l, _))) = (on_last, model.last_key_value()) {
                        rows.insert(0, (l.clone(), vec![9; 3]));
                    }
                    if sorted {
                        rows.sort();
                        rows.dedup_by(|a, b| a.0 == b.0);
                    }
                    let append = rows.first().is_none_or(|(k, _)| model.last_key_value().is_none_or(|(l, _)| k > l));
                    let bad = rows.windows(2).any(|p| p[1].0 <= p[0].0);
                    let r = w.put_ordered(T::Aux, rows.iter().map(|(k, v)| (k, v)));
                    if bad {
                        let e = r.unwrap_err();
                        prop_assert!(matches!(e.0, libmdbx::Error::KeyMismatch));
                        // the rows before the first key that does not rise are written, none after
                        let cut = 1 + rows.windows(2).position(|p| p[1].0 <= p[0].0).unwrap();
                        model.extend(rows.into_iter().take(cut));
                        prop_assert_eq!(w.range(T::Aux, &[], None).unwrap(), model.into_iter().collect::<Vec<_>>());
                        let _ = fs::remove_dir_all(&d);
                        return Ok(());
                    }
                    prop_assert_eq!(r.unwrap(), (rows.len(), append));
                    model.extend(rows);
                    prop_assert_eq!(w.range(T::Aux, &[], None).unwrap(), model.clone().into_iter().collect::<Vec<_>>());
                }
                let _ = fs::remove_dir_all(&d);
            }
        }
    }

    /// readers are counted and aged while open and gone when dropped; past the slot bound a
    /// read fails with ReadersFull and an actionable message, and the slots come back once the
    /// holders drop their transactions.
    #[test]
    fn readers_are_bounded_visible_and_released() {
        let d = tmp("readers");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&d, &names).unwrap();
        assert_eq!(env.readers().open, 0);
        let r1 = env.read().unwrap();
        let r2 = env.read().unwrap();
        let s = env.readers();
        assert_eq!((s.open, s.max), (2, MAX_READERS));
        assert!(s.oldest.is_some());
        let long = env.long_readers(Duration::ZERO);
        assert_eq!(long.len(), 2);
        assert!(env.long_readers(Duration::from_secs(3600)).is_empty());
        // a reader still reads while it is reported
        assert!(r1.get(T::ALL[0], b"k").unwrap().is_none());
        drop((r1, r2));
        let s = env.readers();
        assert_eq!(
            (s.open, s.max, s.oldest, s.lag_txns),
            (0, MAX_READERS, None, 0)
        );

        let mut held = Vec::new();
        let err = loop {
            match env.read() {
                Ok(r) => held.push(r),
                Err(e) => break e,
            }
            assert!(held.len() <= MAX_READERS as usize + 8, "no bound");
        };
        assert!(matches!(err.0, libmdbx::Error::ReadersFull), "{err}");
        assert!(err.to_string().contains("reader slot"), "{err}");
        assert!(held.len() <= MAX_READERS as usize);
        held.clear();
        assert!(env.read().is_ok());
        let _ = fs::remove_dir_all(&d);
    }

    /// the freelist grows after deletes; a reader pinned in an old snapshot is
    /// behind by the transactions committed since, and the lag is gone when it ends.
    #[test]
    fn freelist_and_reader_lag_are_reported() {
        let d = tmp("lag");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&d, &names).unwrap();
        let t = T::ALL[0];
        let w = env.write().unwrap();
        for i in 0..10_000u32 {
            w.put(t, &i.to_be_bytes(), &[7u8; 100]).unwrap();
        }
        w.commit().unwrap();
        let pinned = env.read().unwrap();
        assert_eq!(env.readers().lag_txns, 0);
        for i in 0..10_000u32 {
            let w = env.write().unwrap();
            w.del(t, &i.to_be_bytes()).unwrap();
            w.commit().unwrap();
            if i == 2 {
                break;
            }
        }
        let s = env.readers();
        assert!(s.lag_txns >= 3, "{s:?}");
        assert!(s.slots_all >= 1);
        assert!(s.freelist_bytes > 0 || env.freelist_pages().unwrap() > 0);
        assert_eq!(
            env.freelist_bytes().unwrap(),
            env.freelist_pages().unwrap() as u64 * env.page_size().unwrap() as u64
        );
        drop(pinned);
        assert_eq!(env.readers().lag_txns, 0);
        let _ = fs::remove_dir_all(&d);
    }

    /// throughput and file size of sorted installation by `put_ordered` against one-by-one
    /// `put`, on the same rows. Run with `--ignored --nocapture`; the numbers are the ones the PR
    /// reports. The rows must be identical.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn ordered_install_against_plain_puts_on_one_dataset() {
        const N: u32 = 500_000;
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let row = |i: u32| {
            let mut k = vec![0u8; 64];
            k[..32].copy_from_slice(keccak256_of(i / 64).as_slice());
            k[32..36].copy_from_slice(&i.to_be_bytes());
            (k, [i as u8; 32].to_vec())
        };
        fn keccak256_of(i: u32) -> [u8; 32] {
            // a cheap sorted-by-i spread: the account part rises with i / 64
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            b
        }
        let run = |ordered: bool| {
            let d = tmp(if ordered { "bench-ord" } else { "bench-put" });
            let env = Env::open(&d, &names).unwrap();
            let t0 = std::time::Instant::now();
            for chunk in 0..(N / 10_000) {
                let w = env.write().unwrap();
                let rows = (chunk * 10_000..(chunk + 1) * 10_000).map(row);
                if ordered {
                    w.put_ordered(T::HashedStorages, rows).unwrap();
                } else {
                    for (k, v) in rows {
                        w.put(T::HashedStorages, &k, &v).unwrap();
                    }
                }
                w.commit().unwrap();
            }
            let el = t0.elapsed();
            let (_, used) = env.size().unwrap();
            let all = env
                .read()
                .unwrap()
                .range(T::HashedStorages, &[], None)
                .unwrap();
            let _ = fs::remove_dir_all(&d);
            (el, used, all)
        };
        let (t_put, used_put, rows_put) = run(false);
        let (t_ord, used_ord, rows_ord) = run(true);
        assert_eq!(rows_put, rows_ord, "the same rows");
        println!(
            "{N} rows of 64+32 bytes: put {t_put:?} ({:.0} rows/s), {used_put} bytes used; put_ordered {t_ord:?} ({:.0} rows/s), {used_ord} bytes used; logical {} bytes",
            f64::from(N) / t_put.as_secs_f64(),
            f64::from(N) / t_ord.as_secs_f64(),
            u64::from(N) * 96
        );
    }

    #[test]
    fn rows_ranges_and_abort() {
        let d = tmp("env");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&d, &names).unwrap();
        {
            let w = env.write().unwrap();
            for i in 0u8..5 {
                w.put(T::SegIdx, &[1, i], &[i]).unwrap();
            }
            w.commit().unwrap();
        }
        {
            let w = env.write().unwrap();
            w.del_range(T::SegIdx, &[1, 2], None).unwrap();
            // dropped: aborted
        }
        {
            // deletion and paged scans over many rows, with a bound inside and at the end
            let w = env.write().unwrap();
            for i in 0u16..3000 {
                w.put(T::Aux, &i.to_be_bytes(), &[0; 64]).unwrap();
            }
            w.del_range(T::Aux, &100u16.to_be_bytes(), Some(&2900u16.to_be_bytes()))
                .unwrap();
            assert_eq!(w.range(T::Aux, &[], None).unwrap().len(), 200);
            let mut seen = 0;
            w.scan_pages(T::Aux, &[], None, 7, |k, _| {
                seen += 1;
                w.del(T::Aux, k)
            })
            .unwrap();
            assert_eq!(seen, 200);
            assert!(w.first(T::Aux).unwrap().is_none());
            w.put(T::Aux, &[9, 1], &[1]).unwrap();
            w.put(T::Aux, &[9, 2], &[1]).unwrap();
            w.put(T::Aux, &[10], &[1]).unwrap();
            let mut n = 0;
            w.scan_prefix(T::Aux, &[9], 1, |_, _| {
                n += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(n, 2);
            w.del_range(T::Aux, &[], None).unwrap();
            assert!(w.first(T::Aux).unwrap().is_none());
        }
        let r = env.read().unwrap();
        assert_eq!(r.range(T::SegIdx, &[1, 1], Some(&[1, 4])).unwrap().len(), 3);
        assert_eq!(r.prefix(T::SegIdx, &[1]).unwrap().len(), 5);
        assert_eq!(r.prefix(T::SegIdx, &[1, 3]).unwrap().len(), 1);
        assert!(r.prefix(T::SegIdx, &[2]).unwrap().is_empty());
        assert_eq!(prefix_end(&[1, 0xff]), Some(vec![2]));
        assert_eq!(prefix_end(&[0xff]), None);
        // a start above the last key holds no row (it must not answer the last one)
        assert!(r.range(T::SegIdx, &[1, 9], None).unwrap().is_empty());
        assert!(r.range(T::SegIdx, &[2], Some(&[3])).unwrap().is_empty());
        assert_eq!(r.last(T::SegIdx).unwrap().unwrap().1, vec![4]);
        assert!(r.is_empty(T::Aux).unwrap());
        drop(r);
        drop(env);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn geometry_bounds_are_checked() {
        assert_eq!(Geometry::default().validate(), Ok(()));
        let g = |max_size, growth_step| Geometry {
            max_size,
            growth_step,
            page_size: None,
        };
        assert!(g(MIN_MAX_SIZE - 1, MIN_GROWTH_STEP).validate().is_err());
        assert!(g(MAX_MAX_SIZE + 1, MIN_GROWTH_STEP).validate().is_err());
        assert!(g(MIN_MAX_SIZE, MIN_GROWTH_STEP - 1).validate().is_err());
        assert!(g(MIN_MAX_SIZE, MIN_MAX_SIZE + 1).validate().is_err());
        assert_eq!(g(MIN_MAX_SIZE, MIN_MAX_SIZE).validate(), Ok(()));
    }

    #[test]
    fn a_full_map_names_the_flag_and_a_larger_one_keeps_the_rows() {
        let d = tmp("geometry");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let small = Geometry {
            max_size: MIN_MAX_SIZE,
            growth_step: MIN_GROWTH_STEP,
            page_size: None,
        };
        let env = Env::open_geometry(&d, &names, false, small).unwrap();
        let val = vec![7u8; 4096];
        let mut committed = 0u32;
        let full = loop {
            let w = env.write().unwrap();
            let r = (0..64u32)
                .try_for_each(|i| w.put(T::SegIdx, &(committed * 64 + i).to_be_bytes(), &val));
            match r.and_then(|()| w.commit()) {
                Ok(()) => committed += 1,
                Err(e) => break e,
            }
            assert!(committed < 1000, "a 16 MiB map never filled");
        };
        assert!(matches!(full.0, libmdbx::Error::MapFull), "{full}");
        assert!(full.to_string().contains("--db.max-size"), "{full}");
        assert!(committed > 0);
        drop(env);
        // the database on disk is above a smaller maximum: refused before opening
        let tiny = Geometry {
            max_size: MIN_MAX_SIZE / 2,
            growth_step: MIN_GROWTH_STEP,
            page_size: None,
        };
        assert!(tiny.check_existing(&d).is_err());
        let large = Geometry {
            max_size: MIN_MAX_SIZE * 4,
            growth_step: MIN_GROWTH_STEP,
            page_size: None,
        };
        assert_eq!(large.check_existing(&d), Ok(()));
        let env = Env::open_geometry(&d, &names, false, large).unwrap();
        let r = env.read().unwrap();
        assert_eq!(
            r.get(T::SegIdx, &0u32.to_be_bytes()).unwrap(),
            Some(val.clone())
        );
        drop(r);
        let w = env.write().unwrap();
        for i in 0..64u32 {
            w.put(T::SegIdx, &(committed * 64 + i).to_be_bytes(), &val)
                .unwrap();
        }
        w.commit().unwrap();
        drop(env);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn read_only_stats() {
        let d = tmp("stat");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&d, &names).unwrap();
        {
            let w = env.write().unwrap();
            for i in 0u16..300 {
                w.put(T::Aux, &i.to_be_bytes(), &[7u8; 100]).unwrap();
            }
            w.commit().unwrap();
        }
        // MDBX opens one environment once per process; another process (a running node) may
        // hold it while this one reads
        drop(env);
        let ro = Env::open_read_only(&d).unwrap();
        let r = ro.read().unwrap();
        let s = r.stat_in(T::Aux.name()).unwrap();
        assert_eq!(s.entries, 300);
        assert!(s.leaf_pages > 0 && s.depth >= 1 && s.page_size >= 4096);
        assert_eq!(
            s.bytes(),
            (s.branch_pages + s.leaf_pages + s.overflow_pages) * u64::from(s.page_size)
        );
        assert_eq!(r.stat_in(T::SideBlocks.name()).unwrap().entries, 0);
        let (map, used) = ro.size().unwrap();
        assert!(used > 0 && used <= map);
        drop(r);
        drop(ro);
        // a missing environment is an error, not a new one
        assert!(Env::open_read_only(&d.join("absent")).is_err());
        let _ = fs::remove_dir_all(&d);
    }
    /// `put_sorted_new` reports exactly the distinct logical slots that were not stored before
    /// the write: fresh inserts, overwrites, repeats in one batch, and slots inside packed buckets.
    #[test]
    fn put_sorted_new_counts_only_slots_not_stored_yet() {
        let names = [T::HashedStorages.name()];
        let key = |a: u8, s: u16| {
            let mut k = [0u8; 64];
            k[..32].copy_from_slice(&[a; 32]);
            k[62..].copy_from_slice(&s.to_be_bytes());
            k
        };
        for packed in [false, true] {
            for batch in [false, true] {
                let d = tmp(&format!("sorted-new-{packed}-{batch}"));
                let env = if packed {
                    Env::open_packed_hs(&d, &names).unwrap()
                } else {
                    Env::open_with(&d, &names, true).unwrap()
                };
                assert_eq!(env.read().unwrap().hs_packed(), packed);
                if batch {
                    env.begin_batch();
                }
                let logical = || {
                    env.read()
                        .unwrap()
                        .range(T::HashedStorages, &[], None)
                        .unwrap()
                        .len()
                };
                let write = |rows: Vec<([u8; 64], Vec<u8>)>| {
                    let before = logical();
                    let w = env.write().unwrap();
                    let n = w.put_sorted_new(T::HashedStorages, rows).unwrap();
                    w.commit().unwrap();
                    (n, logical() - before)
                };
                // fresh inserts above the tail, appended and packed into buckets
                let fresh: Vec<_> = (0..300u16).map(|s| (key(1, s * 2), vec![1u8; 8])).collect();
                assert_eq!(
                    write(fresh),
                    (300, 300),
                    "fresh packed={packed} batch={batch}"
                );
                // a second account above the tail
                let fresh2: Vec<_> = (0..100u16).map(|s| (key(2, s), vec![2u8; 32])).collect();
                assert_eq!(
                    write(fresh2),
                    (100, 100),
                    "second account packed={packed} batch={batch}"
                );
                // overlap below the tail: odd slots are new gaps, even slots overwrite,
                // and some keys repeat inside the batch (unsorted input)
                let mut mixed: Vec<_> = (0..300u16)
                    .map(|s| (key(1, s * 2 + 1), vec![3u8; 16]))
                    .collect();
                mixed.extend((0..300u16).map(|s| (key(1, s * 2), vec![4u8; 4])));
                mixed.extend((0..50u16).map(|s| (key(1, s * 2 + 1), vec![5u8; 2])));
                mixed.extend((10..20u16).map(|s| (key(2, s), vec![6u8; 1])));
                mixed.reverse();
                assert_eq!(
                    write(mixed),
                    (300, 300),
                    "mixed packed={packed} batch={batch}"
                );
                // pure overwrites add nothing
                let over: Vec<_> = (0..100u16).map(|s| (key(2, s), vec![7u8; 3])).collect();
                assert_eq!(
                    write(over),
                    (0, 0),
                    "overwrite packed={packed} batch={batch}"
                );
                // overwrites of slots the overlapping write stored one by one, plus new gaps
                let mut again: Vec<_> = (0..600u16).map(|s| (key(1, s), vec![1u8; 5])).collect();
                again.extend((0..20u16).map(|s| (key(1, 1000 + s), vec![1u8; 5])));
                assert_eq!(
                    write(again),
                    (20, 20),
                    "after overlap packed={packed} batch={batch}"
                );
                // repeats of a brand-new key count once
                let rep = vec![
                    (key(3, 1), vec![8u8; 1]),
                    (key(3, 1), vec![9u8; 1]),
                    (key(3, 2), vec![9u8; 1]),
                ];
                assert_eq!(write(rep), (2, 2), "repeats packed={packed} batch={batch}");
                assert_eq!(logical(), 722);
                for (a, s) in [(1u8, 1u16), (1, 0), (2, 15), (3, 1)] {
                    assert!(env
                        .read()
                        .unwrap()
                        .get(T::HashedStorages, &key(a, s))
                        .unwrap()
                        .is_some());
                }
                assert_eq!(
                    env.read()
                        .unwrap()
                        .get(T::HashedStorages, &key(3, 1))
                        .unwrap()
                        .as_deref(),
                    Some(&[9u8; 1][..]),
                    "a repeated key keeps its last value"
                );
                drop(env);
                let _ = fs::remove_dir_all(&d);
            }
        }
    }
    /// Packed del_range deletes fully covered interior buckets whole (one physical delete per
    /// bucket) instead of decoding and rewriting them, finds a bucket that starts before from
    /// through its last slot hash, and keeps the logical result of a BTreeMap model.
    #[test]
    fn packed_del_range_deletes_interior_buckets_whole() {
        let names = [T::HashedStorages.name()];
        let key = |a: u8, s: u16| {
            let mut k = [0u8; 64];
            k[..32].copy_from_slice(&[a; 32]);
            k[62..].copy_from_slice(&s.to_be_bytes());
            k
        };
        let d = tmp("del-range-whole");
        let env = Env::open_packed_hs(&d, &names).unwrap();
        assert!(env.read().unwrap().hs_packed());
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for a in 1..=3u8 {
            let rows: Vec<_> = (0..640u16).map(|s| (key(a, s), vec![a; 8])).collect();
            let w = env.write().unwrap();
            w.put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
            w.commit().unwrap();
            model.extend(rows.into_iter().map(|(k, v)| (k.to_vec(), v)));
        }
        let phys_before = env.read().unwrap().entries(T::HashedStorages).unwrap();
        assert!(phys_before < 1920 / 4, "slots are packed: {phys_before}");

        // from lies inside the first bucket of account 2 (after its first slot), to lies inside
        // a later bucket of account 2, so whole buckets between them are interior buckets.
        let mut from = key(2, 1).to_vec();
        from.push(0);
        let to = key(2, 600).to_vec();
        hspack::WHOLE_BUCKET_DELETES.with(|c| c.set(0));
        {
            let w = env.write().unwrap();
            w.del_range(T::HashedStorages, &from, Some(&to)).unwrap();
            w.commit().unwrap();
        }
        let whole = hspack::WHOLE_BUCKET_DELETES.with(|c| c.get());
        model.retain(|k, _| k.as_slice() < from.as_slice() || k.as_slice() >= to.as_slice());
        let got = env
            .read()
            .unwrap()
            .range(T::HashedStorages, &[], None)
            .unwrap();
        let want: Vec<_> = model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(got, want);
        assert!(
            whole >= 5,
            "interior buckets are deleted whole, saw {whole} whole-bucket deletes"
        );
        let phys_after = env.read().unwrap().entries(T::HashedStorages).unwrap();
        assert!(phys_after <= phys_before - whole);

        // the slot before from stays, the slot at to stays
        let rd = env.read().unwrap();
        assert!(rd.get(T::HashedStorages, &key(2, 1)).unwrap().is_some());
        assert!(rd.get(T::HashedStorages, &key(2, 600)).unwrap().is_some());
        assert!(rd.get(T::HashedStorages, &key(2, 2)).unwrap().is_none());
        assert!(rd.get(T::HashedStorages, &key(2, 599)).unwrap().is_none());
        drop(rd);
        drop(env);
        let _ = fs::remove_dir_all(&d);
    }

    /// The three `HashedStorages` layouts round-trip through the one `HsMode` byte, and every open
    /// path (read-write, and read-only without migrating) records the layout the datadir has.
    #[test]
    fn hs_mode_round_trips_and_every_open_records_the_layout() {
        for mode in [HsMode::LegacyUnique, HsMode::DupSort, HsMode::Packed] {
            assert_eq!(HsMode::from_u8(mode as u8), mode);
        }
        assert_eq!(HsMode::from_u8(3), HsMode::LegacyUnique);

        let names: &[&str] = &["HashedStorages", "TrieNodes", "Meta"];
        let key = [7u8; 64];

        // DUP_SORT: a new datadir
        let d = tmp("hs-mode-dup");
        {
            let env = Env::open_with(&d, names, true).unwrap();
            assert_eq!(env.hs_mode(), HsMode::DupSort);
            let w = env.write().unwrap();
            assert_eq!(w.hs_mode(), HsMode::DupSort);
            w.put(T::HashedStorages, &key, b"slot").unwrap();
            w.commit().unwrap();
        }
        let ro = Env::open_read_only(&d).unwrap();
        assert_eq!(ro.hs_mode(), HsMode::DupSort);
        assert!(!ro.hs_packed());
        assert_eq!(
            ro.read().unwrap().get(T::HashedStorages, &key).unwrap(),
            Some(b"slot".to_vec())
        );
        drop(ro);
        let _ = fs::remove_dir_all(&d);

        // packed buckets
        let d = tmp("hs-mode-packed");
        {
            let env = Env::open_packed_hs(&d, names).unwrap();
            assert_eq!(env.hs_mode(), HsMode::Packed);
            let w = env.write().unwrap();
            w.put(T::HashedStorages, &key, b"slot").unwrap();
            w.commit().unwrap();
        }
        let env = Env::open_with(&d, names, true).unwrap();
        assert_eq!(env.hs_mode(), HsMode::Packed);
        drop(env);
        let ro = Env::open_read_only(&d).unwrap();
        assert_eq!(ro.hs_mode(), HsMode::Packed);
        assert!(ro.read().unwrap().hs_packed());
        drop(ro);
        let _ = fs::remove_dir_all(&d);

        // unique-key rows of a datadir written before DUP_SORT: read-only keeps them as they are
        let d = tmp("hs-mode-legacy");
        legacy_hs(&d, &[(key, &b"slot"[..])], false);
        let ro = Env::open_read_only(&d).unwrap();
        assert_eq!(ro.hs_mode(), HsMode::LegacyUnique);
        let r = ro.read().unwrap();
        assert!(!r.hs_packed());
        assert_eq!(
            r.get(T::HashedStorages, &key).unwrap(),
            Some(b"slot".to_vec())
        );
        drop(r);
        drop(ro);
        // the read-write open migrates it to DUP_SORT
        let env = Env::open_with(&d, &["HashedStorages"], true).unwrap();
        assert_eq!(env.hs_mode(), HsMode::DupSort);
        drop(env);
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod page_size_tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("xone-pagesize-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn page_sizes_are_validated() {
        let g = |p| Geometry {
            page_size: p,
            ..Geometry::default()
        };
        assert!(g(None).validate().is_ok());
        for ok in [4096, 8192, 16384, 65536] {
            assert!(g(Some(ok)).validate().is_ok(), "{ok}");
        }
        for bad in [0, 1024, 2048, 5000, 131072] {
            assert!(g(Some(bad)).validate().is_err(), "{bad}");
        }
        // a larger page allows a larger map
        let big = Geometry {
            max_size: 16 << 40,
            page_size: Some(16384),
            ..Geometry::default()
        };
        assert!(big.validate().is_ok());
        assert!(Geometry {
            page_size: None,
            ..big
        }
        .validate()
        .is_err());
    }

    #[test]
    fn a_new_store_takes_the_page_size_and_a_conflicting_reopen_fails() {
        let dir = tmp("create");
        let g = Geometry {
            max_size: 64 << 20,
            growth_step: 1 << 20,
            page_size: Some(16384),
        };
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open_geometry(&dir, &names, true, g).unwrap();
            assert_eq!(env.page_size().unwrap(), 16384);
            let w = env.write().unwrap();
            w.put(T::SegIdx, b"k", b"v").unwrap();
            w.commit().unwrap();
        }
        // the same size, or none, reopens and reads
        assert!(g.check_existing(&dir).is_ok());
        assert!(Geometry {
            page_size: None,
            ..g
        }
        .check_existing(&dir)
        .is_ok());
        let env = Env::open_read_only(&dir).unwrap();
        assert_eq!(env.page_size().unwrap(), 16384);
        assert_eq!(
            env.read().unwrap().get(T::SegIdx, b"k").unwrap(),
            Some(b"v".to_vec())
        );
        drop(env);
        // another size is refused with both sizes named
        let e = Geometry {
            page_size: Some(4096),
            ..g
        }
        .check_existing(&dir)
        .unwrap_err();
        assert!(e.contains("16384") && e.contains("4096"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Compaction and copy refuse a schema newer than this build reads, before the
    /// destination exists; a known or absent marker compacts as before.
    #[test]
    fn compact_and_copy_refuse_a_newer_schema() {
        let d = tmp("newer-schema");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let mk = |name: &str, schema: Option<u64>| {
            let src = d.join(name);
            let env = Env::open_geometry(&src, &names, true, Geometry::default()).unwrap();
            let w = env.write().unwrap();
            w.put(T::Meta, b"gen", &[1]).unwrap();
            if let Some(n) = schema {
                w.put(T::Meta, b"schema", &n.to_le_bytes()).unwrap();
            }
            w.commit().unwrap();
            src
        };
        let new = mk("new", Some(KNOWN_SCHEMA + 1));
        let dst = d.join("new-dst");
        let e = refuse_newer_schema(&new).unwrap_err();
        assert!(
            e.contains(&format!("schema {}", KNOWN_SCHEMA + 1))
                && e.contains("left chain.mdbx as it is"),
            "{e}"
        );
        assert_eq!(refuse_newer_schema_if_readable(&new), Err(e.clone()));
        // a missing or unreadable path is allowed: recover still has to run
        assert_eq!(refuse_newer_schema_if_readable(&d.join("absent")), Ok(()));
        assert!(refuse_newer_schema(&d.join("absent")).is_err());
        assert!(compact(&new, &dst).is_err());
        let dst2 = d.join("new-dst2");
        {
            let env = Env::open_read_only(&new).unwrap();
            assert!(compact_from(&env.read().unwrap(), &dst2).is_err());
        }
        assert!(
            !dst.exists() && !dst2.exists(),
            "no destination was created"
        );
        // the known schema and a missing marker compact
        for (name, schema) in [("known", Some(KNOWN_SCHEMA)), ("none", None)] {
            let src = mk(name, schema);
            assert_eq!(refuse_newer_schema(&src), Ok(()));
            assert_eq!(refuse_newer_schema_if_readable(&src), Ok(()));
            assert!(compact(&src, &d.join(format!("{name}-dst"))).unwrap() >= 1);
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// A marker that is present but not 8 bytes, or is 0, is refused the way
    /// `parse_schema` refuses it at open, by the destructive guard and by `compact`/`compact_from`;
    /// the read-only and recover variants refuse only a newer schema. An 8-byte marker of 1..=6
    /// is accepted by all of them, and an absent marker too.
    #[test]
    fn a_malformed_marker_is_refused_like_parse_schema() {
        let d = tmp("bad-marker");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let mk = |name: &str, row: &[u8]| {
            let src = d.join(name);
            let env = Env::open_geometry(&src, &names, true, Geometry::default()).unwrap();
            let w = env.write().unwrap();
            w.put(T::Meta, b"gen", &[1]).unwrap();
            w.put(T::Meta, b"schema", row).unwrap();
            w.commit().unwrap();
            src
        };
        let zero = 0u64.to_le_bytes();
        let nine = [6, 0, 0, 0, 0, 0, 0, 0, 0];
        for (name, row, what) in [
            ("short", &[6u8, 0, 0][..], "3 bytes, expected 8"),
            ("long", &nine[..], "9 bytes, expected 8"),
            ("empty", &[][..], "0 bytes, expected 8"),
            ("zero", &zero[..], "value 0"),
        ] {
            let src = mk(name, row);
            let e = refuse_newer_schema(&src).unwrap_err();
            assert!(
                e.contains(what) && e.contains("schema marker"),
                "{name}: {e}"
            );
            let dst = d.join(format!("{name}-dst"));
            assert!(compact(&src, &dst).is_err(), "{name}");
            assert!(!dst.exists(), "{name}: no destination was created");
            // the read-only tools and recover are not blocked by it
            assert_eq!(refuse_newer_schema_read_only(&src), Ok(()), "{name}");
            assert_eq!(refuse_newer_schema_if_readable(&src), Ok(()), "{name}");
        }
        // a newer schema is refused by all three; 1 and KNOWN_SCHEMA by none
        let new = mk("newer", &(KNOWN_SCHEMA + 1).to_le_bytes());
        assert!(refuse_newer_schema_read_only(&new).is_err());
        assert!(refuse_newer_schema_if_readable(&new).is_err());
        for (name, n) in [("one", 1u64), ("known", KNOWN_SCHEMA)] {
            let src = mk(name, &n.to_le_bytes());
            assert_eq!(refuse_newer_schema(&src), Ok(()), "{name}");
            assert!(
                compact(&src, &d.join(format!("{name}-dst"))).is_ok(),
                "{name}"
            );
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// The copy keeps the source's page size, so a start with the same `--db.page-size` opens
    /// it again.
    #[test]
    fn compact_keeps_the_page_size_of_the_source() {
        let d = tmp("compact-geometry");
        let src = d.join("src");
        let g = Geometry {
            max_size: 64 << 20,
            growth_step: 1 << 20,
            page_size: Some(16384),
        };
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open_geometry(&src, &names, true, g).unwrap();
            let w = env.write().unwrap();
            w.put(T::Meta, b"gen", &[1]).unwrap();
            w.commit().unwrap();
        }
        let dst = d.join("dst");
        assert_eq!(compact(&src, &dst).unwrap(), 1);
        let dst2 = d.join("dst2");
        {
            let env = Env::open_read_only(&src).unwrap();
            compact_from(&env.read().unwrap(), &dst2).unwrap();
        }
        for p in [&dst, &dst2] {
            assert_eq!(g.check_existing(p), Ok(()));
            let env = Env::open_read_only(p).unwrap();
            assert_eq!(env.page_size().unwrap(), 16384);
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// compact copies every row into a fresh environment; inspect and get see the same keys.
    #[test]
    fn compact_copies_rows_and_inspect_lists_a_prefix() {
        let d = tmp("compact");
        let src = d.join("src");
        let dst = d.join("dst");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&src, &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::Meta, b"gen", &[1]).unwrap();
            w.put(T::Meta, b"zz", &[2]).unwrap();
            w.put(T::Aux, b"aa", b"v").unwrap();
            w.commit().unwrap();
        }
        assert_eq!(compact(&src, &dst).unwrap(), 3);
        let env = Env::open_read_only(&dst).unwrap();
        assert_eq!(
            inspect(&env, "Meta", b"g", 10).unwrap(),
            vec![(b"gen".to_vec(), vec![1])]
        );
        assert!(T::from_name("nope").is_none());
        let rd = env.read().unwrap();
        assert_eq!(rd.get(T::Aux, b"aa").unwrap().as_deref(), Some(&b"v"[..]));
        let _ = fs::remove_dir_all(&d);
    }

    /// compact commits every `commit_rows` rows, whatever the batch length.
    #[test]
    fn compact_commits_on_rows_since_the_last_commit() {
        let d = tmp("compact-cadence");
        let src = d.join("src");
        let dst = d.join("dst");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&src, &names).unwrap();
            let w = env.write().unwrap();
            for i in 0..350u32 {
                w.put(T::Aux, &i.to_be_bytes(), b"v").unwrap();
            }
            w.commit().unwrap();
        }
        // batches of 64 never land on a multiple of 100, so the old cadence committed only at the end;
        // rows since the last commit commit at 128 and 256, then the final commit
        let (written, commits) = compact_with(&src, &dst, 64, 100).unwrap();
        assert_eq!(written, 350);
        assert_eq!(commits, 3);
        let env = Env::open_read_only(&dst).unwrap();
        assert_eq!(inspect(&env, "Aux", b"", 1000).unwrap().len(), 350);
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(target_os = "linux")]
    fn status_kib(field: &str) -> u64 {
        let text = fs::read_to_string("/proc/self/status").unwrap_or_default();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix(field) {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(v) = num.parse::<u64>() {
                        return v;
                    }
                }
            }
        }
        0
    }

    #[cfg(target_os = "linux")]
    fn dir_bytes(path: &Path) -> u64 {
        let mut total = 0u64;
        let Ok(rd) = fs::read_dir(path) else {
            return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                total = total.saturating_add(dir_bytes(&p));
            } else {
                total = total.saturating_add(e.metadata().map(|m| m.len()).unwrap_or(0));
            }
        }
        total
    }

    /// Compaction of a few-hundred-MiB database must not raise this process's VmHWM by the
    /// size of the mapped source and destination. The child is a fresh process so the
    /// high-water mark starts from this test alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn compact_keeps_peak_rss_bounded() {
        const CHILD: &str = "XONE_COMPACT_RSS_CHILD";
        if std::env::var_os(CHILD).is_some() {
            compact_rss_child();
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "mdbx::page_size_tests::compact_keeps_peak_rss_bounded",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        eprintln!("{stdout}{stderr}");
        assert!(
            out.status.success(),
            "compaction RSS child failed: {stdout}{stderr}"
        );
    }

    #[cfg(target_os = "linux")]
    fn compact_rss_child() {
        let d = tmp("compact-rss");
        let src = d.join("src");
        let dst = d.join("dst");
        fs::create_dir_all(&d).unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        // 384 MiB of 4 KiB values.
        let rows = 98_304u32;
        let payload = vec![0x5Au8; 4096];
        {
            let env = Env::open(&src, &names).unwrap();
            let mut i = 0u32;
            while i < rows {
                let tx = env.write().unwrap();
                let end = (i + 2048).min(rows);
                for n in i..end {
                    let mut key = [0u8; 32];
                    key[..4].copy_from_slice(&n.to_be_bytes());
                    let mut val = payload.clone();
                    val[..4].copy_from_slice(&n.to_be_bytes());
                    tx.put(T::Bytecodes, &key, &val).unwrap();
                }
                tx.commit().unwrap();
                i = end;
            }
            env.sync().unwrap();
        }
        let src_bytes = dir_bytes(&src);
        // Drop the build's resident pages, then reset the lifetime high-water mark.
        let _ = release_mdbx_pages(&src);
        let _ = fs::write("/proc/self/clear_refs", b"5");
        let hwm_before = status_kib("VmHWM:");
        let rss_before = status_kib("VmRSS:");

        let peak_disk = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(dir_bytes(&d)));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sampler = {
            let peak_disk = peak_disk.clone();
            let stop = stop.clone();
            let d = d.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let n = dir_bytes(&d);
                    peak_disk.fetch_max(n, std::sync::atomic::Ordering::Relaxed);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                let n = dir_bytes(&d);
                peak_disk.fetch_max(n, std::sync::atomic::Ordering::Relaxed);
            })
        };
        let written = compact(&src, &dst).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        sampler.join().unwrap();
        let hwm_after = status_kib("VmHWM:");
        let rss_after = status_kib("VmRSS:");
        let dst_bytes = dir_bytes(&dst);
        let peak = peak_disk.load(std::sync::atomic::Ordering::Relaxed);
        let delta_kib = hwm_after.saturating_sub(hwm_before);
        eprintln!(
            "compact rss: rows={written} src={} MiB dst={} MiB peak_dir={} MiB VmHWM {hwm_before} -> {hwm_after} KiB (delta {delta_kib} KiB) VmRSS {rss_before} -> {rss_after} KiB",
            src_bytes >> 20,
            dst_bytes >> 20,
            peak >> 20,
        );
        assert_eq!(written, u64::from(rows));
        {
            let env = Env::open_read_only(&dst).unwrap();
            let rd = env.read().unwrap();
            for n in [0u32, 1, 4096, rows / 2, rows - 1] {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&n.to_be_bytes());
                let v = rd.get(T::Bytecodes, &key).unwrap().unwrap();
                assert_eq!(v.len(), 4096);
                assert_eq!(&v[..4], &n.to_be_bytes());
                assert_eq!(v[4], 0x5A);
            }
        }
        // The mapped copy must stay well below the database size. A scan that faults the
        // whole source and destination raises VmHWM by hundreds of MiB.
        let db_kib = src_bytes / 1024;
        assert!(
            delta_kib < db_kib / 2,
            "compaction raised VmHWM by {delta_kib} KiB, half the {db_kib} KiB source is the bound"
        );
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod readahead_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp() -> std::path::PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("xone-rdahead-{n}"));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn parse_and_kernel_flag() {
        assert_eq!(ReadAhead::parse("auto").unwrap(), ReadAhead::Auto);
        assert_eq!(ReadAhead::parse("on").unwrap(), ReadAhead::On);
        assert_eq!(ReadAhead::parse("off").unwrap(), ReadAhead::Off);
        assert!(ReadAhead::parse("random").is_err());
        assert!(ReadAhead::Auto.no_rdahead());
        assert!(ReadAhead::Off.no_rdahead());
        assert!(!ReadAhead::On.no_rdahead());
    }

    #[test]
    fn readahead_policy_reaches_the_env() {
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let d = tmp();
        for (p, no_rdahead) in [
            (ReadAhead::Auto, true),
            (ReadAhead::Off, true),
            (ReadAhead::On, false),
        ] {
            let env = Env::open_geometry_with(&d, &names, true, Geometry::default(), p).unwrap();
            assert_eq!(env.readahead, p);
            assert_eq!(env.readahead.no_rdahead(), no_rdahead);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(target_os = "linux")]
    fn proc_status_kib(field: &str) -> u64 {
        let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix(field) {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(v) = num.parse::<u64>() {
                        return v;
                    }
                }
            }
        }
        0
    }

    /// Writing 64 MiB into a WriteMap environment faults file pages into `RssFile`; calling
    /// `Env::release_pages` drops resident file pages without losing any committed data.
    #[test]
    fn release_pages_drops_resident_mmap_and_preserves_data() {
        let names = ["Bytecodes"];
        let d = tmp();
        let env = Env::open_with(&d, &names, false).unwrap();
        // 16,384 rows x 4 KiB value = 64 MiB of payload across 8 commits.
        let rows = 16_384u32;
        let payload = vec![0xA5u8; 4096];
        for chunk in 0..8u32 {
            let tx = env.write().unwrap();
            for i in (chunk * 2048)..((chunk + 1) * 2048) {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_be_bytes());
                let mut val = payload.clone();
                val[..4].copy_from_slice(&i.to_be_bytes());
                tx.put(T::Bytecodes, &key, &val).unwrap();
            }
            tx.commit().unwrap();
        }
        // Fault all pages in with a read pass.
        {
            let rd = env.read().unwrap();
            for i in 0..rows {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_be_bytes());
                let v = rd.get(T::Bytecodes, &key).unwrap().unwrap();
                assert_eq!(&v[..4], &i.to_be_bytes());
            }
        }

        #[cfg(target_os = "linux")]
        let rss_file_before = proc_status_kib("RssFile:");
        #[cfg(target_os = "linux")]
        let vm_rss_before = proc_status_kib("VmRSS:");

        let advised = env.release_pages().unwrap();

        #[cfg(target_os = "linux")]
        {
            let rss_file_after = proc_status_kib("RssFile:");
            let vm_rss_after = proc_status_kib("VmRSS:");
            eprintln!(
                "mdbx release_pages test: advised={} MiB, RssFile {} -> {} KiB (drop {} KiB), VmRSS {} -> {} KiB",
                advised >> 20,
                rss_file_before,
                rss_file_after,
                rss_file_before.saturating_sub(rss_file_after),
                vm_rss_before,
                vm_rss_after,
            );
            assert!(
                advised >= (64 << 20),
                "expected >= 64 MiB advised, got {advised}"
            );
            assert!(
                rss_file_before.saturating_sub(rss_file_after) >= 32 * 1024,
                "expected RssFile drop >= 32 MiB, got {rss_file_before} -> {rss_file_after} KiB"
            );
        }
        #[cfg(not(target_os = "linux"))]
        let _ = advised;

        // Verify zero data loss on the live mapping right after release_pages().
        {
            let rd = env.read().unwrap();
            for i in [0u32, 1, 1024, 8192, rows - 1] {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_be_bytes());
                let v = rd.get(T::Bytecodes, &key).unwrap().unwrap();
                assert_eq!(v.len(), 4096);
                assert_eq!(&v[..4], &i.to_be_bytes());
                assert_eq!(v[4], 0xA5);
            }
        }
        drop(env);
        // Reopen and verify full durability after release_pages().
        {
            let reopened = Env::open_with(&d, &names, true).unwrap();
            let rd = reopened.read().unwrap();
            for i in [0u32, 1, 1024, 8192, rows - 1] {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_be_bytes());
                let v = rd.get(T::Bytecodes, &key).unwrap().unwrap();
                assert_eq!(v.len(), 4096);
                assert_eq!(&v[..4], &i.to_be_bytes());
                assert_eq!(v[4], 0xA5);
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn maybe_release_pages_triggers_at_threshold() {
        let names = ["Meta"];
        let d = tmp();
        let env = Env::open_with(&d, &names, false).unwrap();
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"k", b"v").unwrap();
        tx.commit().unwrap();
        // Below threshold: does not release yet.
        assert_eq!(env.maybe_release_pages(1024, 64 << 20).unwrap(), 0);
        // Reaching threshold triggers release and resets accumulator.
        let r = env.maybe_release_pages(64 << 20, 64 << 20).unwrap();
        #[cfg(target_os = "linux")]
        assert!(r > 0);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(r, 0);
        assert_eq!(env.maybe_release_pages(1024, 64 << 20).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A read scan faults file pages in and writes nothing, so no write-driven release runs.
    /// The snap page-release thread drops those pages while `RssFile` is above its cap, and the
    /// rows read the same afterwards.
    #[test]
    fn scan_page_watch_drops_pages_a_read_scan_faulted_in() {
        let names = ["Bytecodes"];
        let d = tmp();
        let env = Arc::new(Env::open_with(&d, &names, false).unwrap());
        let rows = 16_384u32;
        let payload = vec![0x5Au8; 4096];
        for chunk in 0..8u32 {
            let tx = env.write().unwrap();
            for i in (chunk * 2048)..((chunk + 1) * 2048) {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&i.to_be_bytes());
                tx.put(T::Bytecodes, &key, &payload).unwrap();
            }
            tx.commit().unwrap();
        }
        let scan = |env: &Env| {
            let rd = env.read().unwrap();
            let mut n = 0u32;
            rd.scan_pages(T::Bytecodes, &[], None, 1024, |_, v| {
                assert_eq!(v.len(), 4096);
                n += 1;
                Ok(())
            })
            .unwrap();
            n
        };
        let _ = env.release_pages().unwrap();
        assert_eq!(scan(&env), rows);
        #[cfg(target_os = "linux")]
        let before = proc_status_kib("RssFile:");
        // a cap of 0: every check releases
        env.watch_scan_pages_with(0, Duration::from_millis(20));
        env.watch_scan_pages_with(0, Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(300));
        env.stop_scan_page_watch();
        #[cfg(target_os = "linux")]
        {
            let after = proc_status_kib("RssFile:");
            eprintln!("scan page watch test: RssFile {before} -> {after} KiB");
            assert!(
                before.saturating_sub(after) >= 32 * 1024,
                "expected RssFile drop >= 32 MiB, got {before} -> {after} KiB"
            );
        }
        assert_eq!(scan(&env), rows);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// One thread commits `WriteMap` + `SafeNoSync` transactions while another calls
    /// [`Env::release_pages`], as the `snap-page-release` thread and `snap-slot-writer` do during
    /// snap heal. A forced environment sync inside `release_pages` races those commits and aborts
    /// in `dxb_sync_locked` (`legal4overwrite`). Every row committed before the threads stop must
    /// read back the same after the environment is closed and opened again.
    #[test]
    fn release_pages_beside_commits_keeps_committed_rows() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_path_buf();
        let names = ["Bytecodes"];
        let env = Arc::new(Env::open_with(&d, &names, false).unwrap());
        let writer = {
            let env = Arc::clone(&env);
            std::thread::spawn(move || {
                let payload = vec![7u8; 1024];
                let start = Instant::now();
                let mut i = 0u64;
                while start.elapsed() < Duration::from_secs(2) {
                    let tx = env.write().unwrap();
                    for j in 0..64u64 {
                        let n = (i * 64 + j) % 20_000;
                        let mut val = payload.clone();
                        val[..8].copy_from_slice(&i.to_be_bytes());
                        tx.put(T::Bytecodes, &n.to_be_bytes(), &val).unwrap();
                    }
                    if i.is_multiple_of(7) {
                        for j in 0..16u64 {
                            let n = (i * 13 + j) % 20_000;
                            let _ = tx.del(T::Bytecodes, &n.to_be_bytes());
                        }
                    }
                    tx.commit().unwrap();
                    i += 1;
                }
                i
            })
        };
        let releaser = {
            let env = Arc::clone(&env);
            std::thread::spawn(move || {
                let start = Instant::now();
                let mut n = 0u64;
                while start.elapsed() < Duration::from_secs(2) {
                    env.release_pages().unwrap();
                    n += 1;
                }
                n
            })
        };
        let commits = writer.join().expect("writer thread");
        let releases = releaser.join().expect("release thread");
        assert!(commits > 0, "writer committed nothing");
        assert!(releases > 0, "release_pages ran nothing");

        let mut before = Vec::new();
        {
            let rd = env.read().unwrap();
            for n in 0..20_000u64 {
                before.push(rd.get(T::Bytecodes, &n.to_be_bytes()).unwrap());
            }
        }
        let present = before.iter().filter(|v| v.is_some()).count();
        assert!(present > 0, "no committed rows left to check");
        env.sync().unwrap();
        drop(env);

        let reopened = Env::open_with(&d, &names, false).unwrap();
        let rd = reopened.read().unwrap();
        for n in 0..20_000u64 {
            let got = rd.get(T::Bytecodes, &n.to_be_bytes()).unwrap();
            assert_eq!(got, before[n as usize], "row {n} changed across reopen");
        }
    }

    /// One thread commits WriteMap + SafeNoSync transactions while other threads call
    /// [`Env::size`], [`Env::page_size`], [`Env::readers`] and [`Env::freelist_bytes`], as the
    /// metrics snapshot and the disk-guard thread do during snap download. A call to
    /// `mdbx_env_stat_ex` there borrows the writer's transaction under `MDBX_NOTLS` and aborts in
    /// `page_get_inline` or crashes. The page size read at open is the one the database was
    /// created with (16 KiB here), and the used bytes stay a multiple of it.
    #[test]
    fn size_and_readers_beside_commits_keep_committed_rows() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_path_buf();
        let names = ["Bytecodes"];
        let page = 16_384usize;
        let env = Arc::new(
            Env::open_geometry(
                &d,
                &names,
                false,
                Geometry {
                    page_size: Some(page),
                    ..Geometry::default()
                },
            )
            .unwrap(),
        );
        assert_eq!(env.page_size().unwrap(), page);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let env = Arc::clone(&env);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let payload = vec![7u8; 1024];
                let mut i = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let tx = env.write().unwrap();
                    for j in 0..64u64 {
                        let n = (i * 64 + j) % 20_000;
                        let mut val = payload.clone();
                        val[..8].copy_from_slice(&i.to_be_bytes());
                        tx.put(T::Bytecodes, &n.to_be_bytes(), &val).unwrap();
                    }
                    if i.is_multiple_of(7) {
                        for j in 0..16u64 {
                            let n = (i * 13 + j) % 20_000;
                            let _ = tx.del(T::Bytecodes, &n.to_be_bytes());
                        }
                    }
                    tx.commit().unwrap();
                    i += 1;
                }
                i
            })
        };
        let observers: Vec<_> = (0..3)
            .map(|_| {
                let env = Arc::clone(&env);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let start = Instant::now();
                    let mut n = 0u64;
                    while start.elapsed() < Duration::from_secs(3) {
                        assert_eq!(env.page_size().unwrap(), page);
                        let (map, used) = env.size().unwrap();
                        assert!(map >= used, "map {map} below used {used}");
                        assert_eq!(used % page as u64, 0, "used {used} is not whole pages");
                        let r = env.readers();
                        assert_eq!(r.used_bytes % page as u64, 0);
                        let _ = env.freelist_bytes().unwrap();
                        n += 1;
                    }
                    stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    n
                })
            })
            .collect();
        let mut reads = 0;
        for o in observers {
            reads += o.join().expect("observer thread");
        }
        let commits = writer.join().expect("writer thread");
        assert!(commits > 0, "writer committed nothing");
        assert!(reads > 0, "no size or reader call ran");

        let mut before = Vec::new();
        {
            let rd = env.read().unwrap();
            for n in 0..20_000u64 {
                before.push(rd.get(T::Bytecodes, &n.to_be_bytes()).unwrap());
            }
        }
        assert!(
            before.iter().any(|v| v.is_some()),
            "no committed rows left to check"
        );
        env.sync().unwrap();
        drop(env);

        let reopened = Env::open_with(&d, &names, false).unwrap();
        assert_eq!(reopened.page_size().unwrap(), page);
        let rd = reopened.read().unwrap();
        for n in 0..20_000u64 {
            let got = rd.get(T::Bytecodes, &n.to_be_bytes()).unwrap();
            assert_eq!(got, before[n as usize], "row {n} changed across reopen");
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_makedev(maj: u64, min: u64) -> u64 {
    ((maj & 0xffff_f000) << 32)
        | ((maj & 0x0fff) << 8)
        | ((min & 0xffff_ff00) << 12)
        | (min & 0x00ff)
}

/// Resident file-backed memory of this process in bytes (`RssFile`); `0` where unknown.
fn rss_file_bytes() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("RssFile:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(0, |kib| kib.saturating_mul(1024))
}

impl Drop for Env {
    fn drop(&mut self) {
        // Only the flag: the thread may hold the last reference and drop it itself, and a join
        // from there would wait for itself.
        self.scan_watch_stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Unmaps clean resident pages of the existing `mdbx.dat` mappings. Does not open the file and
/// does not discard the OS page cache.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(super) fn unmap_mdbx_mapping(env_dir: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let dat = env_dir.join("mdbx.dat");
    let Ok(meta) = fs::metadata(&dat) else {
        return 0;
    };
    let want_dev = meta.dev();
    let want_ino = meta.ino();
    let Ok(maps) = fs::read_to_string("/proc/self/maps") else {
        return 0;
    };
    let mut advised = 0u64;
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let (Some(range), Some(perms), Some(_off), Some(dev_str), Some(ino_str)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        // Only touch MAP_SHARED file-backed mappings (never MAP_PRIVATE or anonymous memory).
        if perms.as_bytes().get(3) != Some(&b's') {
            continue;
        }
        let Ok(ino) = ino_str.parse::<u64>() else {
            continue;
        };
        if ino != want_ino {
            continue;
        }
        let Some((maj_s, min_s)) = dev_str.split_once(':') else {
            continue;
        };
        let (Ok(maj), Ok(min)) = (
            u64::from_str_radix(maj_s, 16),
            u64::from_str_radix(min_s, 16),
        ) else {
            continue;
        };
        if linux_makedev(maj, min) != want_dev {
            continue;
        }
        let Some((start_s, end_s)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start_s, 16),
            usize::from_str_radix(end_s, 16),
        ) else {
            continue;
        };
        if start == 0 || end <= start {
            continue;
        }
        let len = end - start;
        // SAFETY: `start..end` is a verified `MAP_SHARED` file-backed VMA of `mdbx.dat` from
        // `/proc/self/maps`. On Linux, `MADV_DONTNEED` on a shared file mapping only unmaps PTEs
        // of clean pages and does not discard dirty pages; future reads/writes fault the file
        // pages back in transparently without discarding data.
        if unsafe {
            rustix::mm::madvise(
                start as *mut std::ffi::c_void,
                len,
                rustix::mm::Advice::LinuxDontNeed,
            )
        }
        .is_ok()
        {
            advised = advised.saturating_add(wide(len));
        }
    }
    advised
}

#[cfg(not(target_os = "linux"))]
pub(super) fn unmap_mdbx_mapping(_env_dir: &Path) -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn release_mdbx_pages(env_dir: &Path) -> u64 {
    let advised = unmap_mdbx_mapping(env_dir);
    let dat = env_dir.join("mdbx.dat");
    if let Ok(file) = fs::File::open(&dat) {
        let _ = rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed);
    }
    advised
}

#[cfg(not(target_os = "linux"))]
fn release_mdbx_pages(_env_dir: &Path) -> u64 {
    0
}
