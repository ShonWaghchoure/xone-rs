//! What the executor and the header verifier read about the blocks below the one they work on, and
//! what the RPC serves of them: the canonical chain with its bodies, receipts, sign transactions,
//! deployed code, V1 snapshots, V2 gap pools and epoch switches. It is the logic of the replay
//! harness's `chain.rs` plus the V2 context, kept by the node itself and never read from a peer.
//!
//! Memory is bounded by a window, not by the chain: headers, seals and sign transactions of the last
//! [`window_of`] blocks (eight epochs, above the deepest consensus read), bodies and receipts of the
//! last [`MEMORY_WINDOW`]. Below the window a header, a canonical hash or a number is read from the
//! store ([`Src`], without the store's lock), a transaction location from `TxLookup`, an epoch switch
//! from `ConsensusEpoch` (all of them are also in memory, 56 bytes an epoch) and a gap pool from
//! `ConsensusSnapshot`. Sign transactions are kept for the window only: a read below it is `None`,
//! which the consensus code turns into its typed `Missing` error, never into an empty list.
//!
//! ponytail: one canonical chain, the parent of a block must be the tip. A block on a side branch is
//! refused by the executor (`InsertError::Exec`), so no reorg ever reaches the store. A
//! branch-aware reader replaces it.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::{
    chain::{BlockReader, HeaderView, PenaltyHistory, SignTx},
    v1::{
        checkpoint::{self, addresses, masternodes_of},
        penalty::{creator_penalties, penalty_era},
        snapshot::Snapshot,
    },
    v2::{
        self,
        epoch_switch::{self, SwitchQuery},
        gap_snapshot::{self, SnapshotV2},
        subnet_snapshot::{self, SnapshotStore, SubnetSnapshot},
    },
    verify::{Body, Context, HeaderError, PqKeys, V1Context, V2Context},
};
use xone_db::{mdbx::T, segments::OsDir};
use xone_executor::{code_cache::CodeCache, Env};
use xone_primitives::pq_registry::Role;
use xone_primitives::{Header, WideBalance};
use xone_state::{system_contracts::validator_0x88 as v88, Account, StateRead};
use xone_sync::{mdbx::StoreReader, store::StoreError};

/// The store read below the window.
pub type Src = StoreReader<OsDir>;

/// Blocks at the tip whose bodies and receipts the history keeps in memory, as geth's `TriesInMemory`
/// (`core/state/statedb.go:47`): on a chain of 10,000-transaction blocks each one costs megabytes.
/// Older bodies and receipts are read from the store (`Core::records`).
pub const MEMORY_WINDOW: u64 = 128;

/// Epochs of headers and sign transactions kept in memory. The deepest consensus read is five epoch
/// switches back (the V2 penalty of `TIPUpgradePenalty` with Apothem's `limitPenaltyEpoch` 5) or five
/// epochs of blocks (the V1 penalty, `LIMIT_PENALTY_EPOCH + 1`); an epoch holds at most `epoch`
/// blocks (`xone_sync::bootstrap::retention`). `tests::window_covers_every_rule` checks it against
/// the derived retention of every network.
pub const EPOCHS_IN_MEMORY: u64 = 8;

/// Blocks whose headers and sign transactions the history keeps in memory.
pub fn window_of(spec: &ChainSpec) -> u64 {
    (EPOCHS_IN_MEMORY * spec.xdpos.epoch).max(MEMORY_WINDOW)
}

/// `ConsensusEpoch` row of a V2 epoch switch: hash, round u64 BE, epoch u64 BE.
pub fn switch_row(w: &Switch) -> Vec<u8> {
    [&w.hash[..], &w.round.to_be_bytes(), &w.epoch.to_be_bytes()].concat()
}

pub fn switch_of_row(number: u64, b: &[u8]) -> Option<Switch> {
    Some(Switch {
        number,
        hash: B256::from_slice(b.get(..32)?),
        round: u64::from_be_bytes(b.get(32..40)?.try_into().ok()?),
        epoch: u64::from_be_bytes(b.get(40..48)?.try_into().ok()?),
    })
}

/// `ConsensusSnapshot` row of a V2 gap pool: the candidates, 20 bytes each.
pub fn gap_row(g: &SnapshotV2) -> Vec<u8> {
    g.candidates.iter().flat_map(|a| a.0 .0).collect()
}

/// A stored gap pool. A row with no candidate is not a pool: it reads as missing, the same as no row, so
/// a damaged or truncated row cannot become an empty pool that refuses every vote and timeout of its
/// epoch and is never replaced (CertiK XDC-35). `gap_snapshot::build` never writes one.
pub(crate) fn gap_of_row(number: u64, b: &[u8]) -> Option<SnapshotV2> {
    (!b.is_empty() && b.len().is_multiple_of(20)).then(|| SnapshotV2 {
        number,
        candidates: b.chunks(20).map(Address::from_slice).collect(),
    })
}

#[derive(Clone)]
pub struct Stored {
    pub hash: B256,
    pub header: Header,
    /// The seal signer (V1) or the coinbase (V2); zero for the genesis block.
    pub miner: Address,
    pub signs: Vec<SignTx>,
    pub body: Body,
    pub receipts: Vec<Bytes>,
}

/// An epoch switch block of V2 (the V1 switch block included, it opens the first V2 epoch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    pub number: u64,
    pub hash: B256,
    pub round: u64,
    pub epoch: u64,
}

/// What an epoch number names, see [`HistInner::epoch_lookup`].
#[derive(Debug, PartialEq, Eq)]
pub enum EpochLookup {
    /// The switch and the number of the next switch block, if there is one.
    Found(Switch, Option<u64>),
    /// Below the first epoch known: the history is pruned or not backfilled yet.
    Pruned,
    /// Above the last epoch known (its number).
    Above(u64),
    Missing,
}

/// [`HistInner::epoch_lookup`] on the whole list of switches.
pub fn lookup_in(all: &[Switch], epoch: u64) -> EpochLookup {
    let Some(i) = all.iter().position(|w| w.epoch == epoch) else {
        return if all.first().is_some_and(|w| epoch < w.epoch) {
            EpochLookup::Pruned
        } else if let Some(cur) = all.last().filter(|w| epoch > w.epoch) {
            EpochLookup::Above(cur.epoch)
        } else {
            EpochLookup::Missing
        };
    };
    EpochLookup::Found(all[i].clone(), all.get(i + 1).map(|w| w.number))
}

/// A sized view of a `dyn StateRead`, for readers that take `&impl StateRead`.
#[cfg(feature = "pq-devnet")]
struct EqState<'a>(&'a dyn StateRead);

#[cfg(feature = "pq-devnet")]
impl StateRead for EqState<'_> {
    fn account(&self, address: Address) -> Option<xone_state::Account> {
        self.0.account(address)
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.0.storage(address, slot)
    }
}

/// Devnet only: the role-key registry of each epoch, by gap block number, read with
/// `v2::hybrid::registry_keys` at the gap block's post-state while that block was the tip (the node keeps
/// no older state) and kept in `<datadir>/xone/pq-keys/<gap>-<hash>.json`, so a restart reads the same set
/// (V-B9). Empty without the `pq-devnet` feature or on a spec without `pq_devnet`.
#[derive(Default)]
pub struct PqStore {
    pub dir: Option<std::path::PathBuf>,
    pub by_gap: BTreeMap<u64, PqGap>,
    /// The `exclude`-mode equivocation offenders recorded in the `0x...009b` penalty map
    /// at the post-state of each block, by block number, with that block's hash. The epoch
    /// switch reads the entry of its parent block. Kept in
    /// `<datadir>/xone/pq-keys/eqpen-<number>-<hash>.json`.
    pub eq_penalties: BTreeMap<u64, (B256, Vec<Address>)>,
    /// The leanSig activation switch block of the canonical chain and its r0 ([`LeanSigOrigin`]).
    /// Kept in `<datadir>/xone/pq-keys/leansig-origin.json`, written and synced when that block
    /// joins the canonical chain, so it survives restart and pruning. Mirrored into
    /// `v2::hybrid::set_leansig_origin` for the verifiers.
    pub leansig_origin: Option<LeanSigOrigin>,
    /// The same record for leanSig `0x0018` (`pqLeanSigP2ConsensusBlock`): its own activation switch
    /// block and r0', in `leansig-p2-origin.json`.
    pub leansig_p2_origin: Option<LeanSigOrigin>,
}

/// Which leanSig scheme an origin record is of (`v2::hybrid::Lean` in a `pq-devnet` build).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeanLane {
    /// `0x0017`, row `pqLeanSigConsensusBlock`.
    V06,
    /// `0x0018`, row `pqLeanSigP2ConsensusBlock`.
    P2,
}

impl LeanLane {
    const ALL: [Self; 2] = [Self::V06, Self::P2];

    fn file(self) -> &'static str {
        match self {
            Self::V06 => "leansig-origin.json",
            Self::P2 => "leansig-p2-origin.json",
        }
    }

    fn row(self, spec: &ChainSpec) -> Option<u64> {
        match match self {
            Self::V06 => spec.pq_leansig_consensus_block,
            Self::P2 => spec.pq_leansig_p2_consensus_block,
        } {
            xone_chainspec::ForkBlock::At(n) => Some(n),
            _ => None,
        }
    }

    fn switch_origin(self, spec: &ChainSpec, h: &Header) -> Option<u64> {
        match self {
            Self::V06 => epoch_switch::leansig_switch_origin(spec, h),
            Self::P2 => epoch_switch::leansig_p2_switch_origin(spec, h),
        }
    }
}

/// The activation switch block of leanSig consensus: the first epoch-switch block of the canonical
/// chain at or above `pqLeanSigConsensusBlock`, and r0, the round of its quorum certificate plus one
/// (`epoch_switch::leansig_switch_origin`). Every later node reads the same r0 from that one header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeanSigOrigin {
    pub number: u64,
    pub hash: B256,
    pub r0: u64,
}

/// What the canonical chain says about the leanSig activation switch block
/// ([`HistInner::leansig_scan`]).
#[derive(Debug, PartialEq, Eq)]
pub enum LeanSigScan {
    Found(LeanSigOrigin),
    /// Every header from the row to the tip is held and none is an epoch switch (or the tip is
    /// below the row): the next epoch-switch block is the one.
    NotYet,
    /// A header of the range is not held here, or no row is scheduled.
    Unknown,
}

/// The keys of one epoch by role, and the gap block they were read at.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PqGap {
    pub hash: B256,
    pub seal: BTreeMap<Address, Bytes>,
    pub vote: BTreeMap<Address, Bytes>,
    pub timeout: BTreeMap<Address, Bytes>,
    /// The masternode-set input of the epoch switch: each candidate's effective key of any
    /// post-quantum scheme (`v2::hybrid::member_keys`). `None` in a file written before it and on a
    /// chain without the v0.5 registry: the vote map stands in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<BTreeMap<Address, Bytes>>,
}

#[cfg(feature = "pq-devnet")]
pub struct SidecarCtx {
    pub masternodes: Vec<Address>,
    /// The epoch-switch block of the parent's epoch (`v2::hybrid::seal_leansig`).
    pub parent_switch: u64,
    pub vote_gap: u64,
    pub keys: PqKeys,
}

/// Runs the callback on the state after a block and says whether that state exists.
#[cfg(feature = "pq-devnet")]
pub type PqOpen<'a> = dyn FnMut(B256, &mut dyn FnMut(&dyn StateRead)) -> bool + 'a;

/// A gap block whose keys [`HistInner::pq_plan`] found missing.
#[cfg(feature = "pq-devnet")]
pub struct PqTodo {
    pub gap: u64,
    pub hash: B256,
    pub candidates: Vec<Address>,
    /// The tip, whose state stands in when the gap block state is missing; `None` past the next gap block.
    pub tip: Option<B256>,
}

impl PqStore {
    fn file(dir: &std::path::Path, gap: u64, hash: B256) -> std::path::PathBuf {
        dir.join(format!("{gap}-{hash}.json"))
    }

    /// Records the activation switch block and its r0: on disk first (synced), then in memory and
    /// in the verifiers. `None` clears it (that block left the canonical chain).
    pub fn set_leansig_origin(
        &mut self,
        chain_id: u64,
        origin: Option<LeanSigOrigin>,
    ) -> Result<(), String> {
        self.set_lean_origin(LeanLane::V06, chain_id, origin)
    }

    /// The record of `lane`.
    pub fn lean_origin(&self, lane: LeanLane) -> Option<LeanSigOrigin> {
        match lane {
            LeanLane::V06 => self.leansig_origin,
            LeanLane::P2 => self.leansig_p2_origin,
        }
    }

    /// [`Self::set_leansig_origin`] for the scheme `lane`, in its own file.
    pub fn set_lean_origin(
        &mut self,
        lane: LeanLane,
        chain_id: u64,
        origin: Option<LeanSigOrigin>,
    ) -> Result<(), String> {
        if let Some(dir) = &self.dir {
            let f = dir.join(lane.file());
            match origin {
                Some(o) => {
                    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                    let body = serde_json::to_vec(&o).map_err(|e| e.to_string())?;
                    let tmp = f.with_extension("tmp");
                    (|| {
                        use std::io::Write as _;
                        let mut w = std::fs::File::create(&tmp)?;
                        w.write_all(&body)?;
                        w.sync_all()?;
                        std::fs::rename(&tmp, &f)?;
                        std::fs::File::open(dir)?.sync_all()
                    })()
                    .map_err(|e| format!("{}: {e}", f.display()))?;
                }
                None => match std::fs::remove_file(&f) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("{}: {e}", f.display())),
                },
            }
        }
        match lane {
            LeanLane::V06 => self.leansig_origin = origin,
            LeanLane::P2 => self.leansig_p2_origin = origin,
        }
        Self::publish_lean_origin(lane, chain_id, origin.map(|o| o.r0));
        Ok(())
    }

    /// Hands r0 of `lane` to the verifiers and the signer (`v2::hybrid::lean_origin_of`).
    fn publish_lean_origin(lane: LeanLane, chain_id: u64, r0: Option<u64>) {
        #[cfg(feature = "pq-devnet")]
        v2::hybrid::set_lean_origin(
            chain_id,
            match lane {
                LeanLane::V06 => v2::hybrid::Lean::V06,
                LeanLane::P2 => v2::hybrid::Lean::P2,
            },
            r0,
        );
        #[cfg(not(feature = "pq-devnet"))]
        let _ = (lane, chain_id, r0);
    }

    /// Keeps the keys of gap block `gap`, on disk first (synced), then in memory.
    pub fn put(&mut self, gap: u64, k: PqGap) -> Result<(), String> {
        if let Some(dir) = &self.dir {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let f = Self::file(dir, gap, k.hash);
            let body = serde_json::to_vec(&k).map_err(|e| e.to_string())?;
            let tmp = f.with_extension("tmp");
            (|| {
                use std::io::Write as _;
                let mut w = std::fs::File::create(&tmp)?;
                w.write_all(&body)?;
                w.sync_all()?;
                std::fs::rename(&tmp, &f)
            })()
            .map_err(|e| format!("{}: {e}", f.display()))?;
        }
        self.by_gap.insert(gap, k);
        Ok(())
    }
}

pub struct HistInner {
    pub spec: ChainSpec,
    /// The canonical blocks from number `base` to the tip, consecutive, at most `window` of them.
    pub base: u64,
    pub blocks: VecDeque<Stored>,
    /// [`window_of`] the spec; a test may set a smaller one.
    pub window: u64,
    /// The store, for what is below the window. `None` in a history that is not over a store.
    pub src: Option<Src>,
    pub codes: BTreeMap<B256, Bytes>,
    /// Accounts above 2^256 in the state of the tip, kept in step with every committed diff.
    pub wide: BTreeMap<Address, WideBalance>,
    /// Per block, the accounts above 2^256 it changed with their value before it (`None`: not wide
    /// before), for [`HistInner::pop_to`] to restore. Blocks without such a change have no entry.
    pub wide_undo: BTreeMap<u64, Vec<(Address, Option<WideBalance>)>>,
    /// The first block pushed by this history: from it on every block has its undo recorded. The
    /// blocks below came from the store with the wide accounts of the tip only.
    pub undo_from: Option<u64>,
    pub wide_unknown: bool,
    /// V1 snapshots after each of the last [`MEMORY_WINDOW`] blocks.
    pub snaps: BTreeMap<u64, Snapshot>,
    /// V2 candidate pools by gap block number, inside the window; every one is in `ConsensusSnapshot`.
    pub gaps: BTreeMap<u64, SnapshotV2>,
    /// Every V2 epoch switch of the chain (`ConsensusEpoch`).
    pub switches: Vec<Switch>,
    /// Total difficulty of the tip: the rank that peers see in our Status.
    pub td: U256,
    /// Analysed bytecode across blocks (and `eth_call`s).
    pub code_cache: std::sync::Arc<CodeCache>,
    /// `--dev.fork` source, for code hashes fetched while serving a pinned remote state.
    pub fork: Option<std::sync::Arc<crate::fork::Fork>>,
    /// Official XDC-Subnet gap snapshots, keyed by gap-block hash. Empty on
    /// mainnet and Apothem: nothing is written when `spec.xdpos.subnet` is false,
    /// and the packed `ConsensusSnapshot` rows are unchanged.
    pub subnet_snaps: SnapshotStore,
    /// Devnet only: the registry keys of each epoch.
    pub pq: PqStore,
    pub records_from: u64,
}

/// geth `XDPoS.IsEpochSwitch` (`consensus/XDPoS/xdpos_api.go:228-235`) at or below the V2 switch block, which
/// the V2 reward walks with (`eth/hooks/engine_v2_hooks.go:688-718`): a multiple of the epoch, **the genesis
/// block included** (`0 % Epoch == 0`). On a chain whose V2 switch is at its first checkpoint the walk of the
/// first V2 reward ends there: the window is `1..=switch - 1` and its masternodes are the genesis list.
fn v1_epoch_switch(number: u64, switch_block: u64, epoch: u64) -> bool {
    number <= switch_block && number.is_multiple_of(epoch)
}

impl BlockReader for HistInner {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        let (parent_hash, miner) = match self.at(number) {
            Some(s) => (s.hash == hash).then_some((s.header.parent_hash, s.miner))?,
            None => {
                let h = self.header_at(number)?;
                (h.hash() == hash).then_some(())?;
                (h.parent_hash, super::core::miner_of(&self.spec, &h).ok()?)
            }
        };
        Some(HeaderView {
            number,
            hash,
            parent_hash,
            miner,
            epoch_switch: self.switches.iter().any(|w| w.hash == hash)
                || self.spec.xdpos.subnet && self.spec.xdpos.is_subnet_epoch_switch(number)
                || self.v2_cfg().is_some_and(|v| {
                    v1_epoch_switch(number, v.switch_block, self.spec.xdpos.epoch)
                }),
        })
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        let s = self.at(number)?;
        (s.hash == hash).then(|| s.signs.clone())
    }
}

impl PenaltyHistory for HistInner {
    fn penalties(&self, hash: B256, back: usize) -> Option<Vec<Address>> {
        let number = self.number_of(hash)?;
        let at = self.switches.iter().rposition(|w| w.number <= number)?;
        // Canonical looks the switch up by epoch NUMBER (`epochNum - back`): an epoch that had no switch
        // block (a whole epoch of missed rounds) has an empty list, it is not the next older switch.
        let cur = &self.switches[at];
        let want = cur.epoch.wrapping_sub(back as u64);
        match self.switches.iter().find(|w| w.epoch == want) {
            // Canonical `binarySearchBlockByEpochNumber(start = switch - epoch * back, end = switch - 1)`
            // never reads `end`, and a `start` that underflows skips the search: either way the lookup
            // fails and gives an empty list (`engine_v2/engine.go` `GetPreviousPenaltyByHash`).
            Some(w)
                if back > 0
                    && (w.number + 1 == cur.number
                        || cur.number < self.spec.xdpos.epoch.saturating_mul(back as u64)) =>
            {
                Some(vec![])
            }
            Some(w) => self.switch_penalties(w.number),
            // Older than every kept switch: the data is gone, not skipped.
            None if self.switches.first().is_none_or(|f| want < f.epoch) => None,
            None => Some(vec![]),
        }
    }
}

impl Env for HistInner {
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        Some(self)
    }
    fn hash_of(&self, number: u64) -> Result<Option<B256>, xone_executor::ReadError> {
        self.read_hash_at(number)
            .map_err(|e| xone_executor::ReadError(format!("the hash of block {number}: {e}")))
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.list_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.wide.iter().map(|(a, w)| (*a, w.clone())).collect()
    }
    fn code(&self, hash: B256) -> Result<Option<Bytes>, xone_executor::ReadError> {
        if let Some(c) = self.codes.get(&hash) {
            return Ok(Some(c.clone()));
        }
        if let Some(c) = self.fork.as_ref().and_then(|f| f.code(hash)) {
            return Ok(Some(c));
        }
        let Some(src) = &self.src else {
            return Ok(None);
        };
        src.code(hash)
            .map_err(|e| xone_executor::ReadError(format!("the code {hash}: {e}")))
    }
    /// The standby candidates of the epoch that switch block `switch` opens: its gap pool less the
    /// switch's masternodes and penalties (the replay harness's `Chain::standby_pool`).
    ///
    /// A switch in the first V2 epoch has no stored gap pool: that epoch's gap block is a V1 block
    /// (or genesis), so the pool is the masternode list of the V2 switch block, as geth's
    /// `getSnapshot` rebuilds it (`rebuildBootstrapSnapshot`) when no snapshot is stored. On a chain
    /// whose V2 switch is block 0 the genesis switch itself is covered: geth gives it an empty
    /// standby set, and a pool equal to its own masternode list yields the same.
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        let h = self.header_at(switch)?;
        let x = &self.spec.xdpos;
        let stored = self.gap(gap_snapshot::gap_number(switch, x.epoch, x.gap).ok()?);
        let list = self.list_at(switch)?;
        let bootstrap;
        let candidates = match &stored {
            Some(pool) => &pool.candidates,
            // A V1 epoch switch below the V2 switch block (the genesis block, with the switch at 900) has
            // no V2 pool; its own masternode list stands in, so its standby set is empty, as geth's (the pin's
            // `getEpochSwitchInfo` genesis branch, and `GetStandbynodes` with candidates equal to masternodes)
            None if self.v2_cfg().is_some_and(|v| switch < v.switch_block) => &list,
            None => {
                bootstrap = self.first_epoch_pool(switch)?;
                &bootstrap.candidates
            }
        };
        Some(gap_snapshot::standby(
            candidates,
            &list,
            &addresses(&h.penalties),
        ))
    }
    /// The base fee burnt by block `number`: base fee times gas used.
    fn burn(&self, number: u64) -> Option<alloy_primitives::U256> {
        let h = self.header_at(number)?;
        Some(
            h.base_fee
                .map_or(U256::ZERO, |f| f * U256::from(h.gas_used)),
        )
    }
    fn code_cache(&self) -> Option<&CodeCache> {
        Some(&self.code_cache)
    }
}

/// The history as an [`Env`] that holds no lock across a call: each lookup takes the
/// `History.inner` read lock for itself only, so an `eth_call` running on an owned state view
/// does not keep a block import from staging its history. A lookup sees the history as it
/// is then; the block hashes and headers of a call's past do not change unless a reorg moves them.
pub struct HistEnv<'a> {
    hist: &'a super::core::History,
    code_cache: std::sync::Arc<CodeCache>,
}

impl<'a> HistEnv<'a> {
    pub fn new(hist: &'a super::core::History) -> Self {
        let code_cache = hist.read().code_cache.clone();
        Self { hist, code_cache }
    }
}

impl BlockReader for HistEnv<'_> {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        self.hist.read().header(hash, number)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.hist.read().sign_txs(hash, number)
    }
}

impl PenaltyHistory for HistEnv<'_> {
    fn penalties(&self, hash: B256, back: usize) -> Option<Vec<Address>> {
        self.hist.read().penalties(hash, back)
    }
}

impl Env for HistEnv<'_> {
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        Some(self)
    }
    fn hash_of(&self, number: u64) -> Result<Option<B256>, xone_executor::ReadError> {
        self.hist.read().hash_of(number)
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.hist.read().masternodes_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.hist.read().wide_balances()
    }
    fn code(&self, hash: B256) -> Result<Option<Bytes>, xone_executor::ReadError> {
        self.hist.read().code(hash)
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.hist.read().standby_pool(switch)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.hist.read().burn(number)
    }
    fn code_cache(&self) -> Option<&CodeCache> {
        Some(&self.code_cache)
    }
}

pub(super) fn at_gap(spec: &ChainSpec, n: u64) -> bool {
    let x = &spec.xdpos;
    x.gap != 0 && x.gap <= x.epoch && n % x.epoch == x.epoch - x.gap
}

/// geth `updateM1At` (`core/blockchain.go:3963-3990`) and `UpdateMasternodesV1`
/// (`consensus/XDPoS/xdpos.go:2135-2150`, `:2156-2174`): at a V1 gap block the snapshot's signers
/// become the cap-sorted candidates of 0x88 in that block's state.
pub fn reseed(
    spec: &ChainSpec,
    snap: &mut Snapshot,
    state: &impl StateRead,
    n: u64,
) -> Result<(), String> {
    // Public Ethereum chains have no 0x88 validator contract.
    if spec.ethereum_rules {
        return Ok(());
    }
    let x = &spec.xdpos;
    let v1 = x.v2.as_ref().is_none_or(|v| n <= v.switch_block);
    if !(at_gap(spec, n) && v1) {
        return Ok(());
    }
    let cands: Vec<_> = v88::candidates(state)
        .into_iter()
        .map(|a| (a, v88::candidate_cap(state, a)))
        .collect();
    let tip = match spec.tip_increase_masternodes {
        ForkBlock::At(b) => Some(b),
        _ => None,
    };
    let max = checkpoint::max_masternodes(
        n,
        tip,
        x.v2.as_ref().map(|v| v.switch_block),
        x.max_masternodes_v2,
    );
    snap.reseed(checkpoint::select_candidates(&cands, max).map_err(|e| e.to_string())?);
    Ok(())
}

impl HistInner {
    pub fn tip(&self) -> &Stored {
        // the window always holds the tip
        &self.blocks[self.blocks.len() - 1]
    }

    pub fn tip_number(&self) -> u64 {
        self.base + self.blocks.len() as u64 - 1
    }

    /// Block `number` of the window, `None` below it or above the tip.
    pub fn at(&self, number: u64) -> Option<&Stored> {
        self.blocks
            .get(usize::try_from(number.checked_sub(self.base)?).ok()?)
    }

    /// The canonical header `number`: from the window, else from the store.
    pub fn header_at(&self, number: u64) -> Option<Cow<'_, Header>> {
        if let Some(s) = self.at(number) {
            return Some(Cow::Borrowed(&s.header));
        }
        if number > self.tip_number() {
            return None;
        }
        Some(Cow::Owned(self.src.as_ref()?.header(number).ok()??))
    }

    /// The canonical hash of block `number`: from the window, else from the store.
    pub fn hash_at(&self, number: u64) -> Option<B256> {
        self.read_hash_at(number).ok()?
    }

    fn read_hash_at(&self, number: u64) -> Result<Option<B256>, StoreError> {
        if let Some(s) = self.at(number) {
            return Ok(Some(s.hash));
        }
        match &self.src {
            Some(src) if number <= self.tip_number() => src.hash(number),
            _ => Ok(None),
        }
    }

    /// The number of canonical block `hash`: from the window, else from the store.
    pub fn number_of(&self, hash: B256) -> Option<u64> {
        if let Some(s) = self.by_hash(hash) {
            return Some(s.header.number);
        }
        self.src
            .as_ref()?
            .number(hash)
            .ok()?
            .filter(|n| *n <= self.tip_number())
    }

    /// The canonical header `hash`.
    pub fn header_by_hash(&self, hash: B256) -> Option<Cow<'_, Header>> {
        let n = self.number_of(hash)?;
        // a window slot keeps its hash: no keccak of the header per call
        if let Some(s) = self.at(n) {
            return (s.hash == hash).then_some(Cow::Borrowed(&s.header));
        }
        let h = self.header_at(n)?;
        (h.hash() == hash).then_some(h)
    }

    /// Block number and index of canonical transaction `hash` (`TxLookup`).
    pub fn tx(&self, hash: B256) -> Option<(u64, u32)> {
        self.src
            .as_ref()?
            .tx(hash)
            .ok()?
            .filter(|(n, _)| *n <= self.tip_number())
    }

    /// The gap pool of gap block `number`: from the window, else from `ConsensusSnapshot`.
    /// Store an official subnet gap snapshot. A no-op on a non-subnet chain, so
    /// mainnet and Apothem never grow this map.
    pub fn put_subnet_snap(&mut self, snap: SubnetSnapshot) {
        if self.spec.xdpos.subnet {
            self.subnet_snaps.put(snap);
        }
    }

    /// The subnet snapshot of gap-block `hash`, if this history is a subnet and one was stored.
    pub fn subnet_snap(&self, hash: B256) -> Option<&SubnetSnapshot> {
        self.subnet_snaps.get(hash)
    }

    /// Official `UpdateMasternodes` at a gap block: store NextEpochMasterNodes and
    /// HookPenalty results, keyed by the gap header hash. Mainnet never calls this.
    pub fn record_subnet_gap(&mut self, number: u64, hash: B256) -> Result<(), String> {
        if !self.spec.xdpos.subnet || !self.is_gap_block(number) {
            return Ok(());
        }
        let epoch = self.spec.xdpos.epoch;
        let prev_hash = self
            .subnet_snap_hash(number)
            .ok_or_else(|| format!("subnet snapshot parent of gap {number} is missing"))?;
        let candidates = self
            .subnet_snap(prev_hash)
            .map(|s| s.next_masters.clone())
            .ok_or_else(|| format!("subnet snapshot {prev_hash} is missing"))?;
        let stop = if number <= epoch {
            1
        } else {
            number.saturating_sub(epoch)
        };
        let mut walk = Vec::new();
        let mut recent = Vec::new();
        // Official `HookPenalty`: sign transactions of the walk blocks from `gap - 150 + 1` up
        // release their senders from the penalties.
        let from = (number + 1).saturating_sub(xone_consensus::chain::RANGE_RETURN_SIGNER as u64);
        let mut at = number.saturating_sub(1);
        let mut cur = self
            .header_at(number)
            .ok_or_else(|| format!("gap header {number} is missing"))?
            .parent_hash;
        loop {
            let h = self
                .header_at(at)
                .ok_or_else(|| format!("header {at} is missing for the penalty walk"))?;
            if h.hash() != cur {
                return Err(format!("header {at} is not the parent chain of the gap"));
            }
            let masters = self
                .subnet_snap_at(&h)
                .map(|s| s.validators())
                .unwrap_or_default();
            if at >= from {
                recent.push((at, cur));
            }
            walk.push(subnet_snapshot::MinedBlock {
                number: at,
                coinbase: h.coinbase,
                penalties: addresses(&h.penalties),
                masternodes: masters,
            });
            if at <= stop.saturating_sub(1) || at == 0 {
                break;
            }
            cur = h.parent_hash;
            at -= 1;
        }
        recent.reverse();
        let mut signed = xone_consensus::penalty::comeback::Tally::new(false);
        xone_consensus::penalty::comeback::scan(self, &recent, &mut signed)
            .map_err(|e| format!("subnet comeback scan at gap {number}: {e}"))?;
        let comebacks: BTreeSet<Address> = signed.counts.into_keys().collect();
        let pens = subnet_snapshot::penalties_at_gap(
            &walk,
            number,
            epoch,
            subnet_snapshot::SUBNET_MIN_MINER_BLOCKS,
            &comebacks,
        );
        self.put_subnet_snap(SubnetSnapshot::new(number, hash, candidates, pens));
        Ok(())
    }

    pub(super) fn gap(&self, number: u64) -> Option<Cow<'_, SnapshotV2>> {
        if let Some(g) = self.gaps.get(&number) {
            return Some(Cow::Borrowed(g));
        }
        let row = self
            .src
            .as_ref()?
            .row(T::ConsensusSnapshot, number)
            .ok()??;
        gap_of_row(number, &row).map(Cow::Owned)
    }

    /// Minimal mode: drops what the store dropped. Headers below `headers_from` go, bodies and
    /// receipts below `records_from` are cleared (the RPC refuses them by class, `Held`), the V1
    /// snapshots and the transaction index follow, gap pools below `gaps_from` go, and so do the
    /// switches below the last one at or under `headers_from` (the epoch of the first header).
    pub fn prune(
        &mut self,
        headers_from: u64,
        bodies_from: u64,
        receipts_from: u64,
        gaps_from: u64,
    ) {
        let drop = usize::try_from(headers_from.saturating_sub(self.base)).unwrap_or(usize::MAX);
        let drop = drop.min(self.blocks.len().saturating_sub(1));
        self.blocks.drain(..drop);
        self.base += drop as u64;
        let base = self.base;
        for b in self.blocks.iter_mut() {
            if b.header.number < bodies_from {
                b.body = Body::default();
                b.signs.clear();
            }
            if b.header.number < receipts_from {
                b.receipts.clear();
            }
        }
        self.records_from = self.records_from.max(bodies_from).max(receipts_from);
        self.snaps = self.snaps.split_off(&base);
        self.gaps = self.gaps.split_off(&gaps_from);
        let keep = self
            .switches
            .iter()
            .rposition(|w| w.number <= base)
            .unwrap_or(0);
        self.switches.drain(..keep);
    }

    /// Block `hash` of the window.
    pub fn by_hash(&self, hash: B256) -> Option<&Stored> {
        // ponytail: linear in the window (eight epochs); below it [`HistInner::number_of`] reads
        // `HeaderNumbers`
        self.blocks.iter().rev().find(|b| b.hash == hash)
    }

    /// The masternode list a checkpoint or epoch-switch header carries (geth
    /// `GetMasternodesFromEpochSwitchHeader`, `engine_v2/engine.go:1656-1705`): `extraData` up to and
    /// including the V2 switch block, `validators` above it.
    fn list_at(&self, number: u64) -> Option<Vec<Address>> {
        let h = self.header_at(number)?;
        if h.is_ethereum_layout() {
            Some(Vec::new())
        } else if self.v2_cfg().is_none_or(|v| number <= v.switch_block) {
            masternodes_of(&h.extra_data).ok()
        } else {
            Some(addresses(&h.validators))
        }
    }

    /// A V2 block at the height of the tip whose parent is the tip's parent (geth `keepsV2Head`: a sibling is stored
    /// beside the head, not instead of it).
    pub fn is_head_sibling(&self, header: &Header) -> bool {
        let t = self.tip();
        header.number == t.header.number
            && header.parent_hash == t.header.parent_hash
            && header.hash() != t.hash
            && self
                .v2_cfg()
                .is_some_and(|v| header.number > v.switch_block)
    }

    fn v2_cfg(&self) -> Option<&xone_chainspec::V2> {
        self.spec.xdpos.v2.as_ref()
    }

    /// geth `GetMasternodesWithParents` (`consensus/XDPoS/xdpos.go:2062-2083`): the list of the epoch
    /// of block `x`, from its checkpoint header; `own` is `x`'s header when it is not stored yet.
    fn epoch_list(&self, x: u64, own: &Header) -> Result<Vec<Address>, String> {
        let cp = x - x % self.spec.xdpos.epoch;
        let h = if cp == x && x == own.number {
            Cow::Borrowed(own)
        } else {
            self.header_at(cp).ok_or(format!("no checkpoint {cp}"))?
        };
        if h.is_ethereum_layout() {
            // Ethereum headers have no XDPoS vanity+seal.
            return Ok(Vec::new());
        }
        masternodes_of(&h.extra_data).map_err(|e| e.to_string())
    }

    /// The list a V1 checkpoint must carry: the snapshot's signers minus the penalties of this
    /// epoch and of the previous `LIMIT_PENALTY_EPOCH` checkpoints (geth `checkSignersOnCheckpoint`,
    /// `consensus/XDPoS/xdpos.go:1014-1062`; canonical `engine_v1/engine.go:300-345`). A penalised
    /// masternode is a signer of the snapshot but not of the list (mainnet 469,800 drops
    /// 0xa0caec45...3b74).
    ///
    /// ponytail: this epoch's penalties are read from the header, which is geth's own fallback when
    /// it cannot compute them (`ErrPenaltyDataUnavailable`, `xdpos.go:1029-1037`); computing them
    /// before TIPSigning needs the 0x89 state, which this context does not hold. Compute and compare
    /// them when the executor feeds the V1 sign counts to the verifier.
    fn checkpoint_signers(&self, header: &Header, snap: &Snapshot) -> Result<Vec<Address>, String> {
        let (n, epoch) = (header.number, self.spec.xdpos.epoch);
        if n % epoch != 0 {
            return Ok(snap.get_signers()); // not read: only a checkpoint is checked against it
        }
        // F-2026-19621: geth refuses a checkpoint whose `Penalties` differ from the computed list
        // (`errInvalidCheckpointPenalties`, `xdpos.go:1069-1079`), except on a pinned block or where the
        // data is missing. The creator part of the list is computed here; the comebacks are not.
        if !checkpoint::is_ignore_signer_check_block(self.spec.chain_id, n) {
            let eff = &self.spec.effective;
            let era = penalty_era(eff.tip_signing.is_active(n), eff.tip_randomize.is_active(n));
            let tip2019 = match eff.tip2019 {
                ForkBlock::At(b) => b,
                _ => u64::MAX,
            };
            let prev = self.epoch_list(n - 1, header)?;
            let creator = |i: u64| match self.at(i) {
                Some(s) => Some(s.miner),
                None => super::core::miner_of(&self.spec, &*self.header_at(i)?).ok(),
            };
            if let Some(c) = creator_penalties(era, n, epoch, tip2019, &prev, creator) {
                checkpoint::verify_penalties_cover(&header.penalties, &c)
                    .map_err(|e| e.to_string())?;
            }
        }
        // geth skips a checkpoint it cannot find (`removePenaltiesFromBlock`, `xdpos.go:2543-2550`)
        let earlier = (1..=checkpoint::LIMIT_PENALTY_EPOCH)
            .filter_map(|i| n.checked_sub(epoch * i).filter(|k| *k > 0))
            .map(|k| {
                (
                    k,
                    self.header_at(k)
                        .map_or(vec![], |h| addresses(&h.penalties)),
                )
            })
            .collect();
        checkpoint::checkpoint_signers(
            &snap.get_signers(),
            n,
            epoch,
            &addresses(&header.penalties),
            &earlier,
        )
        .map_err(|e| e.to_string())
    }

    /// The header verifier's V1 inputs for `header`, whose parent is the tip.
    fn v1_context(&self, header: &Header, snap: &Snapshot) -> Result<Context, String> {
        let n = header.number;
        let cp = n - n % self.spec.xdpos.epoch;
        let checkpoint = if cp != n {
            Some(
                self.header_at(cp)
                    .ok_or(format!("no checkpoint {cp}"))?
                    .into_owned(),
            )
        } else {
            None
        };
        Ok(Context::V1(Box::new(V1Context {
            masternodes: self.epoch_list(n, header)?,
            parent_masternodes: self.epoch_list(n - 1, header)?,
            signers: snap.get_signers(),
            checkpoint,
            // geth runs the full V1 verification off Apothem (`xdpos.go:1210`, `:1371`)
            checkpoint_signers: if self.spec.chain_id == 51 {
                vec![]
            } else {
                self.checkpoint_signers(header, snap)?
            },
        })))
    }

    fn switch_list(&self, w: &Switch) -> Vec<Address> {
        self.header_at(w.number)
            .map(|h| self.header_list(&h))
            .unwrap_or_default()
    }

    fn header_list(&self, h: &Header) -> Vec<Address> {
        if self.v2_cfg().is_some_and(|v| v.switch_block == h.number) {
            masternodes_of(&h.extra_data).unwrap_or_default()
        } else {
            addresses(&h.validators)
        }
    }

    fn switch_penalties(&self, number: u64) -> Option<Vec<Address>> {
        let of = |h: &Header| addresses(&h.penalties);
        Some(match (self.at(number), &self.src) {
            (Some(s), _) => of(&s.header),
            (None, Some(src)) if number <= self.tip_number() => src
                .header(number)
                .ok()?
                .as_ref()
                .map(of)
                .unwrap_or_default(),
            _ => Vec::new(),
        })
    }

    /// Every epoch switch known: the `ConsensusEpoch` rows below the memory window, then the window's.
    /// The pruner keeps these rows (48 bytes an epoch), so the RPC answers an old epoch.
    // reads the whole table (about 6 MB on mainnet): not for a per-call path, see [`Self::epoch_lookup`].
    pub fn all_switches(&self) -> Vec<Switch> {
        let first = self.switches.first().map_or(u64::MAX, |w| w.number);
        let mut v: Vec<Switch> = self
            .src
            .as_ref()
            .and_then(|s| s.rows(T::ConsensusEpoch).ok())
            .unwrap_or_default()
            .iter()
            .take_while(|(n, _)| *n < first)
            .filter_map(|(n, r)| switch_of_row(*n, r))
            .collect();
        v.extend(self.switches.iter().cloned());
        v
    }

    /// The switch of `epoch` and the switch block after it, from one binary search of the table below the
    /// memory window (one-row seeks) and the window: the same answer as scanning [`Self::all_switches`]
    /// ([`lookup_in`]), without reading the whole table (about 6 MB on mainnet). A window or a store
    /// that is missing falls back to the scan.
    pub fn epoch_lookup(&self, epoch: u64) -> EpochLookup {
        let (Some(src), Some(win)) = (&self.src, self.switches.first()) else {
            return lookup_in(&self.all_switches(), epoch);
        };
        let seek = |from: u64| {
            src.rows_from(T::ConsensusEpoch, from, 1)
                .ok()
                .and_then(|r| r.into_iter().next())
                .filter(|(n, _)| *n < win.number)
                .and_then(|(n, r)| switch_of_row(n, &r))
        };
        // the first table row with `epoch` or more: `lo` only moves past rows below `epoch`
        let (mut lo, mut hi) = (0, win.number);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match seek(mid) {
                Some(w) if w.epoch < epoch => lo = w.number + 1,
                _ => hi = mid,
            }
        }
        let c = seek(lo).or_else(|| {
            let i = self.switches.partition_point(|w| w.epoch < epoch);
            self.switches.get(i).cloned()
        });
        let Some(c) = c else {
            // every switch is below `epoch`
            return match self.switches.last() {
                Some(w) => EpochLookup::Above(w.epoch),
                None => EpochLookup::Missing,
            };
        };
        if c.epoch == epoch {
            let next = seek(c.number + 1)
                .or_else(|| self.switches.iter().find(|w| w.number > c.number).cloned());
            return EpochLookup::Found(c, next.map(|w| w.number));
        }
        // `epoch` is not a switch: below the first one it is pruned
        let first = seek(0).unwrap_or_else(|| win.clone());
        if epoch < first.epoch {
            EpochLookup::Pruned
        } else {
            EpochLookup::Missing
        }
    }

    /// The epoch switch block numbers in `[begin, end]`, both ends included: a ranged read of the
    /// `ConsensusEpoch` rows below the memory window, not [`Self::all_switches`].
    pub fn switch_numbers_between(&self, begin: u64, end: u64) -> Vec<u64> {
        if begin > end {
            return vec![];
        }
        let first = self.switches.first().map_or(u64::MAX, |w| w.number);
        let mut v: Vec<u64> = match &self.src {
            Some(s) if begin < first => s
                .rows_in(
                    T::ConsensusEpoch,
                    begin,
                    Some(end.saturating_add(1).min(first)),
                )
                .unwrap_or_default()
                .iter()
                .filter_map(|(n, r)| switch_of_row(*n, r))
                .map(|w| w.number)
                .collect(),
            _ => vec![],
        };
        v.extend(
            self.switches
                .iter()
                .map(|w| w.number)
                .filter(|n| (begin..=end).contains(n)),
        );
        v
    }

    /// The epoch switch of the epoch that holds block `number` of the tip's chain.
    pub fn switch_of(&self, number: u64) -> Option<&Switch> {
        self.switches.iter().rev().find(|w| w.number <= number)
    }

    fn round_of(&self, h: &Header) -> u64 {
        h.v2_or_v3_round().unwrap_or(0)
    }

    /// The pool of a switch block `number` in the first V2 epoch, from the V2 switch block's own
    /// masternode list; `None` for any other switch block.
    fn first_epoch_pool(&self, number: u64) -> Option<SnapshotV2> {
        let sw = self.v2_cfg()?.switch_block;
        if !gap_snapshot::uses_v1_list(number, self.spec.xdpos.epoch, sw).ok()? {
            return None;
        }
        gap_snapshot::bootstrap(&self.header_at(sw)?.extra_data, sw).ok()
    }

    /// The pool of the epoch whose switch block is `number` (geth `getSnapshot`).
    pub fn pool(&self, number: u64) -> Result<SnapshotV2, v2::Error> {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let sw = self.v2_cfg().ok_or(v2::Error::NoV2)?.switch_block;
        if gap_snapshot::uses_v1_list(number, epoch, sw)? {
            let h = self.header_at(sw).ok_or(v2::Error::Missing {
                what: "V1 switch block",
                number: sw,
            })?;
            return gap_snapshot::bootstrap(&h.extra_data, sw);
        }
        let g = gap_snapshot::gap_number(number, epoch, gap)?;
        self.gap(g).map(Cow::into_owned).ok_or(v2::Error::Missing {
            what: "gap snapshot",
            number: g,
        })
    }

    /// Devnet only: whether the chain's equivocation policy is `exclude` and active at `number`.
    #[cfg(feature = "pq-devnet")]
    pub fn eq_exclude_active(&self, number: u64) -> bool {
        let p = &self.spec.pq_v05_equivocation_policy;
        self.spec.pq_devnet()
            && p.active_at(&self.spec, number)
            && p.penalty == xone_chainspec::PqEquivocationPenalty::Exclude
    }

    /// Devnet only: the candidates whose penalty flag (reserved slot 1024) is set in `s`, the post-state of
    /// block `number` (`hash`).
    #[cfg(feature = "pq-devnet")]
    pub fn eq_read(s: &dyn StateRead, number: u64, hash: B256) -> (u64, B256, Vec<Address>) {
        use xone_consensus::v2::pq_equivocation::penalty_slot;
        let reg = xone_consensus::v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS;
        let who = v88::candidates(&EqState(s))
            .into_iter()
            .filter(|c| !s.storage(reg, penalty_slot(*c)).is_zero())
            .collect();
        (number, hash, who)
    }

    /// Devnet only: keeps the offenders recorded after block `number`.
    #[cfg(feature = "pq-devnet")]
    pub fn eq_put(&mut self, number: u64, hash: B256, who: Vec<Address>) -> Result<(), String> {
        if let Some(dir) = &self.pq.dir {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let f = dir.join(format!("eqpen-{number}-{hash}.json"));
            let body = serde_json::to_vec(&(hash, &who)).map_err(|e| e.to_string())?;
            let tmp = f.with_extension("tmp");
            (|| {
                use std::io::Write as _;
                let mut w = std::fs::File::create(&tmp)?;
                w.write_all(&body)?;
                w.sync_all()?;
                std::fs::rename(&tmp, &f)
            })()
            .map_err(|e: std::io::Error| format!("{}: {e}", f.display()))?;
        }
        self.pq.eq_penalties.insert(number, (hash, who));
        Ok(())
    }

    /// Devnet only: the registry keys of `role` of the epoch whose gap block is `gap`.
    pub fn pq_keys(&self, role: Role, gap: u64) -> Option<&BTreeMap<Address, Bytes>> {
        let k = self.pq.by_gap.get(&gap)?;
        match role {
            Role::Seal => Some(&k.seal),
            Role::Vote => Some(&k.vote),
            Role::Timeout => Some(&k.timeout),
            Role::SignTx => None,
        }
    }

    /// Devnet only: the registry keys of the epoch whose gap block is `gap` (block hash `hash`), read
    /// from `s` for the candidates of its pool; `None` unless the spec sets `pq_devnet` and the epoch is hybrid
    /// ([`ChainSpec::is_pq_consensus_gap`]). The state must be the
    /// one after the gap block: a later rotation can overwrite a record.
    #[cfg(feature = "pq-devnet")]
    pub fn pq_read(
        spec: &ChainSpec,
        s: &dyn StateRead,
        gap: u64,
        hash: B256,
        candidates: &[Address],
    ) -> Option<PqGap> {
        use xone_consensus::v2::hybrid::{member_keys, registry_keys};
        // An epoch whose switch block is before `pqConsensusBlock` stays classical, keys or not
        if !spec.is_pq_consensus_gap(gap) {
            return None;
        }
        let x = &spec.xdpos;
        // the epoch-switch block whose pool this gap block fixes
        let index = xone_primitives::pq_registry::epoch_index(gap + x.gap, x.epoch);
        let keys = |role| registry_keys(spec, s, candidates, role, index);
        Some(PqGap {
            hash,
            seal: keys(Role::Seal)?,
            vote: keys(Role::Vote)?,
            timeout: keys(Role::Timeout)?,
            member: member_keys(spec, s, candidates, index),
        })
    }

    /// Devnet only: a node that starts from a state checkpoint past a gap block never saw that block
    /// as the tip, so it has no keys for the epoch of the tip (nor for the next one, when its gap block is
    /// already below the tip). This plans the backfill: the gap blocks whose keys are missing. The keys are
    /// read strictly from the post-state of the gap block itself ([`HistInner::pq_fetch`], with no history
    /// guard held: store before history). Because `revokeCandidatePQ` and pending-key rotations can mutate
    /// registry records immediately after the gap block, a later tip state must never stand in when the gap
    /// block's state is missing. A set that cannot be read is named in the returned notes:
    /// that epoch is refused until the keys are backfilled.
    #[cfg(feature = "pq-devnet")]
    pub fn pq_plan(&self) -> (Vec<PqTodo>, Vec<String>) {
        self.pq_plan_at(self.tip_number(), self.tip().hash)
    }

    #[cfg(feature = "pq-devnet")]
    pub(super) fn pq_plan_at(&self, tip: u64, tip_hash: B256) -> (Vec<PqTodo>, Vec<String>) {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let Some(sw) = self.switch_of(tip).map(|w| w.number) else {
            return (vec![], vec![]);
        };
        let (mut todo, mut notes) = (vec![], vec![]);
        for g in [
            gap_snapshot::gap_number(sw, epoch, gap),
            gap_snapshot::gap_number(sw.saturating_add(epoch), epoch, gap),
        ] {
            let Ok(g) = g else { continue };
            // above the tip: not reached yet. A gap that is not a V2 gap block, or whose
            // switch is before `pqConsensusBlock`, stays classical.
            if g > tip
                || self.pq.by_gap.contains_key(&g)
                || !v2::hybrid::keys_required(&self.spec, g)
            {
                continue;
            }
            let hash = self.hash_at(g);
            let pool = self.gap(g).map(Cow::into_owned);
            let Some((hash, pool)) = hash.zip(pool) else {
                notes.push(format!("gap block {g}: no pool or hash"));
                continue;
            };
            todo.push(PqTodo {
                gap: g,
                hash,
                candidates: pool.candidates,
                tip: (tip == g).then_some(tip_hash),
            });
        }
        (todo, notes)
    }

    /// Devnet only: reads the keys of each planned gap block. `open(hash, f)` runs `f` on the state
    /// after block `hash` and says whether that state exists. Call it with no history guard held.
    #[cfg(feature = "pq-devnet")]
    pub fn pq_fetch(
        spec: &ChainSpec,
        todo: Vec<PqTodo>,
        open: &mut PqOpen,
    ) -> (Vec<(u64, PqGap)>, Vec<String>) {
        let (mut got, mut notes) = (vec![], vec![]);
        for t in todo {
            let mut read = None;
            let found = {
                let mut f = |s: &dyn StateRead| {
                    read = Self::pq_read(spec, s, t.gap, t.hash, &t.candidates);
                };
                open(t.hash, &mut f) || t.tip.is_some_and(|tip| open(tip, &mut f))
            };
            match read {
                Some(k) => got.push((t.gap, k)),
                None if !found => notes.push(format!(
                    "gap block {}: no state to read the keys from",
                    t.gap
                )),
                None => notes.push(format!("gap block {}: no registry", t.gap)),
            }
        }
        (got, notes)
    }

    /// Devnet only: keeps the fetched keys. A gap block that a reorg replaced, or whose keys came in
    /// meanwhile, while no guard was held is skipped.
    #[cfg(feature = "pq-devnet")]
    pub fn pq_apply(&mut self, got: Vec<(u64, PqGap)>) -> Vec<String> {
        let mut notes = vec![];
        for (g, k) in got {
            if self.pq.by_gap.contains_key(&g) || self.hash_at(g) != Some(k.hash) {
                continue;
            }
            if let Err(e) = self.pq.put(g, k) {
                notes.push(format!("gap block {g}: {e}"));
            }
        }
        notes
    }

    /// Devnet only: the keys kept in `dir` whose gap block is canonical here, and `dir` for the
    /// next ones. A file of a gap block that a reorg replaced is not read.
    pub fn pq_load(&mut self, dir: std::path::PathBuf) {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = e.file_name();
            if let Some(rest) = name.to_str().and_then(|n| n.strip_prefix("eqpen-")) {
                let Some(Ok(number)) = rest.split_once('-').map(|(n, _)| n.parse::<u64>()) else {
                    continue;
                };
                if let Some((hash, who)) = std::fs::read(e.path())
                    .ok()
                    .and_then(|b| serde_json::from_slice::<(B256, Vec<Address>)>(&b).ok())
                {
                    if self.hash_at(number) == Some(hash) {
                        self.pq.eq_penalties.insert(number, (hash, who));
                    }
                }
                continue;
            }
            let Some((gap, _)) = name.to_str().and_then(|n| n.split_once('-')) else {
                continue;
            };
            let Ok(gap) = gap.parse::<u64>() else {
                continue;
            };
            let Some(k) = std::fs::read(e.path())
                .ok()
                .and_then(|b| serde_json::from_slice::<PqGap>(&b).ok())
            else {
                continue;
            };
            if self.hash_at(gap) == Some(k.hash) {
                self.pq.by_gap.insert(gap, k);
            }
        }
        let stored = LeanLane::ALL.map(|lane| {
            std::fs::read(dir.join(lane.file()))
                .ok()
                .and_then(|b| serde_json::from_slice::<LeanSigOrigin>(&b).ok())
        });
        self.pq.dir = Some(dir);
        // a stored record counts while its block is canonical or below what this node still holds;
        // a record of another rule or another branch is dropped and read again from the chain
        let tip = self.tip_number();
        for (lane, stored) in LeanLane::ALL.into_iter().zip(stored) {
            let keep = stored.filter(|o| {
                lane.row(&self.spec).is_some_and(|r| o.number >= r)
                    && o.number <= tip
                    && self.hash_at(o.number).is_none_or(|c| c == o.hash)
            });
            if let Err(e) = self.pq.set_lean_origin(lane, self.spec.chain_id, keep) {
                tracing::error!(target: "pq", "leanSig r0 of {lane:?} not recorded: {e}");
            }
        }
        self.leansig_refresh();
    }

    /// The first epoch-switch block of the canonical chain at or above the row, read from the
    /// headers this node holds. An epoch has at most `epoch` blocks (one a round), so that block is
    /// below `row + epoch`.
    pub fn leansig_scan(&self) -> LeanSigScan {
        self.lean_scan(LeanLane::V06)
    }

    /// [`Self::leansig_scan`] for the row of `lane`.
    pub fn lean_scan(&self, lane: LeanLane) -> LeanSigScan {
        let Some(row) = lane.row(&self.spec) else {
            return LeanSigScan::Unknown;
        };
        let next = self.tip_number().saturating_add(1);
        let end = row.saturating_add(self.spec.xdpos.epoch);
        for number in row..end.min(next) {
            let Some(h) = self.header_at(number) else {
                return LeanSigScan::Unknown;
            };
            if let Some(r0) = lane.switch_origin(&self.spec, &h) {
                let hash = h.hash();
                return LeanSigScan::Found(LeanSigOrigin { number, hash, r0 });
            }
        }
        match next < end {
            true => LeanSigScan::NotYet,
            false => LeanSigScan::Unknown,
        }
    }

    /// Keeps r0 in step with the tip. With no record, the activation switch block is read from the
    /// chain and recorded (synced). While the chain has none yet and the next block may be it, the
    /// r0 that block will name (the tip's round plus one, the round of its quorum certificate plus
    /// one) is published without a record, so the timeouts of the rounds that open the epoch are
    /// signed and verified before the block exists. Anything else leaves r0 unset (fail closed).
    fn leansig_refresh(&mut self) {
        for lane in LeanLane::ALL {
            self.lean_refresh(lane);
        }
    }

    fn lean_refresh(&mut self, lane: LeanLane) {
        let Some(row) = lane.row(&self.spec) else {
            return;
        };
        let mut next = None;
        if self.pq.lean_origin(lane).is_none() {
            match self.lean_scan(lane) {
                LeanSigScan::Found(o) => {
                    if let Err(e) = self.pq.set_lean_origin(lane, self.spec.chain_id, Some(o)) {
                        // fail closed: unset r0 refuses every leanSig signature
                        tracing::error!(target: "pq", "leanSig r0 of block {} not recorded: {e}", o.number);
                    }
                }
                LeanSigScan::NotYet if self.tip_number().saturating_add(1) >= row => {
                    // the V2 switch block is round 0 (it has no V2 fields)
                    let switch = self.v2_cfg().map(|v| v.switch_block);
                    let tip = self.tip();
                    next = tip
                        .header
                        .v2_or_v3_round()
                        .ok()
                        .or_else(|| (Some(tip.header.number) == switch).then_some(0))
                        .map(|r| r + 1);
                }
                _ => {}
            }
        }
        let r0 = self.pq.lean_origin(lane).map(|o| o.r0).or(next);
        PqStore::publish_lean_origin(lane, self.spec.chain_id, r0);
    }

    /// Devnet only: whether a block `header` on the tip is sealed with the hybrid seal by `me`: the seal
    /// keys of its epoch hold `me`.
    pub fn pq_seals(&self, header: &Header, me: Address) -> bool {
        self.pq_seal_entry(header, me)
            .is_some_and(|e| !e.is_empty())
    }

    /// Devnet only: the seal-key entry of `me` in the registry keys of the epoch of `header`.
    pub fn pq_seal_entry(&self, header: &Header, me: Address) -> Option<Bytes> {
        self.switch_of(header.number.saturating_sub(1))
            .and_then(|w| epoch_switch::seal_gap(&self.spec, header, w.number).ok())
            .and_then(|g| self.pq_keys(Role::Seal, g))
            .and_then(|k| k.get(&me).cloned())
    }

    /// Devnet only: the vote keys of the parent's epoch (switch block `parent_switch`) and the seal
    /// keys of the header's (switch block `own_switch`), each read at its epoch's gap block. An epoch with no
    /// gap block of V2 (its pool is the V1 list) has none: its votes and seals are classical. A hybrid
    /// epoch whose set is not loaded is [`v2::Error::Missing`]: it is not verified classically.
    fn pq_ctx(&self, parent_switch: u64, own_switch: u64) -> Result<PqKeys, v2::Error> {
        #[cfg(feature = "pq-devnet")]
        {
            let (e, g) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
            let at = |sw: u64, role| -> Result<Option<BTreeMap<Address, Bytes>>, v2::Error> {
                let gap = gap_snapshot::gap_number(sw, e, g)?;
                match self.pq_keys(role, gap) {
                    Some(k) => Ok(Some(k.clone())),
                    None if v2::hybrid::keys_required(&self.spec, gap) => {
                        Err(v2::hybrid::missing_keys(gap))
                    }
                    None => Ok(None),
                }
            };
            Ok(PqKeys {
                vote_keys: at(parent_switch, Role::Vote)?,
                seal_keys: at(own_switch, Role::Seal)?,
                // r0 of the recorded activation switch block (`PqStore::leansig_origin`)
                leansig_origin: self.pq.leansig_origin.map(|o| o.r0),
                leansig_p2_origin: self.pq.leansig_p2_origin.map(|o| o.r0),
            })
        }
        #[cfg(not(feature = "pq-devnet"))]
        {
            let _ = (parent_switch, own_switch);
            Ok(PqKeys::default())
        }
    }

    #[cfg(feature = "pq-devnet")]
    pub fn sidecar_ctx(
        &self,
        header: &Header,
        ahead: &[(Header, Body)],
    ) -> Result<Option<SidecarCtx>, v2::Error> {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let first = ahead.first().map_or(header, |(h, _)| h);
        let fork = first.number.saturating_sub(1);
        let opened = ahead
            .iter()
            .rev()
            .map(|(h, _)| h)
            .find(|h| epoch_switch::of_header_spec(&self.spec, h).is_ok_and(|s| s.0));
        let (parent_switch, masternodes) = match opened {
            Some(h) => (h.number, self.header_list(h)),
            None => self
                .switch_of(fork)
                .map(|w| (w.number, self.switch_list(w)))
                .filter(|(_, list)| !list.is_empty())
                .ok_or(v2::Error::Missing {
                    what: "epoch switch of the parent",
                    number: fork,
                })?,
        };
        let own = epoch_switch::seal_switch(&self.spec, header, parent_switch)?;
        let vote_gap = gap_snapshot::gap_number(parent_switch, epoch, gap)?;
        let seal_gap = gap_snapshot::gap_number(own, epoch, gap)?;
        if [vote_gap, seal_gap]
            .iter()
            .any(|g| *g > fork && v2::hybrid::keys_required(&self.spec, *g))
        {
            return Ok(None);
        }
        let mut keys = self.pq_ctx(parent_switch, own)?;
        // a branch not adopted yet that holds the activation switch block names its own r0
        #[cfg(feature = "pq-devnet")]
        if keys.leansig_origin.is_none() {
            keys.leansig_origin = ahead
                .iter()
                .find_map(|(h, _)| epoch_switch::leansig_switch_origin(&self.spec, h));
        }
        #[cfg(feature = "pq-devnet")]
        if keys.leansig_p2_origin.is_none() {
            keys.leansig_p2_origin = ahead
                .iter()
                .find_map(|(h, _)| epoch_switch::leansig_p2_switch_origin(&self.spec, h));
        }
        Ok(Some(SidecarCtx {
            masternodes,
            parent_switch,
            vote_gap,
            keys,
        }))
    }

    fn subnet_snap_hash(&self, number: u64) -> Option<alloy_primitives::B256> {
        let g = subnet_snapshot::snapshot_gap(number, self.spec.xdpos.epoch, self.spec.xdpos.gap)
            .unwrap_or(0);
        if g == 0 {
            self.blocks.front().map(|s| s.hash)
        } else {
            self.header_at(g).map(|h| h.hash())
        }
    }

    fn subnet_snap_at(&self, header: &Header) -> Result<&SubnetSnapshot, HeaderError> {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let hash = if subnet_snapshot::is_gap_plus_one(header.number, epoch, gap) {
            header.parent_hash
        } else {
            self.subnet_snap_hash(header.number)
                .ok_or(HeaderError::SwitchDerivation(v2::Error::Missing {
                    what: "subnet snapshot block",
                    number: header.number,
                }))?
        };
        self.subnet_snap(hash)
            .ok_or(HeaderError::SwitchDerivation(v2::Error::Missing {
                what: "subnet snapshot",
                number: header.number,
            }))
    }

    /// Official subnet lists and signing set for `header` on the tip.
    fn subnet_context(&self, header: &Header, parent: &Header) -> Result<Context, HeaderError> {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let snap = self.subnet_snap_at(header)?;
        let lists = subnet_snapshot::lists_for(header.number, epoch, gap, Some(snap));
        let masternodes = if subnet_snapshot::is_epoch_switch(header.number, epoch) {
            lists.validators.clone()
        } else {
            snap.validators()
        };
        let parent_masters = if parent.number == 0 {
            None
        } else {
            self.subnet_snap_at(parent).ok().map(|s| s.validators())
        };
        Ok(Context::V2(V2Context {
            masternodes,
            penalties: lists.penalties,
            next_validators: lists.next_validators,
            parent_masternodes: parent_masters,
            parent_epoch_switch: parent.number - (parent.number % epoch.max(1)),
            // None until hybrid signing: a classical pq_devnet chain would refuse its own blocks
            pq_keys: Default::default(),
        }))
    }

    /// The V2 inputs for `header` on the tip: the lists of its epoch, or at a switch the lists derived
    /// from the gap pool and the penalty engine, never read from the header being checked.
    fn v2_context(&self, header: &Header, parent: &Header) -> Result<Context, HeaderError> {
        if self.spec.xdpos.subnet {
            return self.subnet_context(header, parent);
        }
        let v2c = self.v2_cfg().ok_or(HeaderError::NoV2Section)?;
        let derr = HeaderError::SwitchDerivation;
        if let (Err(e), Err(_)) = (header.extra_fields_v2(), header.extra_fields_v3()) {
            return Err(e.into());
        }
        let epoch = self.spec.xdpos.epoch;
        let psw = self
            .switch_of(parent.number)
            .ok_or(derr(v2::Error::Missing {
                what: "epoch switch of the parent",
                number: parent.number,
            }))?;
        let plist = self.switch_list(psw);
        let parent_masternodes = (parent.number != v2c.switch_block).then(|| plist.clone());
        let own = epoch_switch::seal_switch(&self.spec, header, psw.number).map_err(derr)?;
        let is_switch = own == header.number;
        let pq_keys = self.pq_ctx(psw.number, own).map_err(derr)?;
        let (masternodes, penalties) = if is_switch {
            let q = SwitchQuery {
                number: header.number,
                parent: header.parent_hash,
                round: self.round_of(header),
                parent_round: self.round_of(parent),
                parent_masternodes: plist,
            };
            let pool = self.pool(header.number).map_err(derr)?;
            // the keys of the gap block's pool: the PQ readiness gate and Deadline 1 read them
            let gap = gap_snapshot::gap_number(header.number, epoch, self.spec.xdpos.gap)
                .map_err(derr)?;
            // (pq-devnet only); membership never depends on the key scheme
            let keys = self
                .pq
                .by_gap
                .get(&gap)
                .map(|k| k.member.as_ref().unwrap_or(&k.vote));
            // Under policy `exclude`, every offender recorded in the
            // post-state of the parent block joins the switch penalties before masternode
            // calculation so the offender is excluded from both validators and penalties.
            #[cfg(feature = "pq-devnet")]
            let eq_recorded = if self.eq_exclude_active(header.number) {
                // No record of a parent before the policy activation is an empty record: no
                // offence could be recorded before the activation.
                let recorded = match self
                    .pq
                    .eq_penalties
                    .get(&parent.number)
                    .filter(|(h, _)| *h == parent.hash())
                    .map(|(_, who)| who.clone())
                {
                    Some(who) => Some(who),
                    None if !self.eq_exclude_active(parent.number) => Some(vec![]),
                    None => None,
                }
                .ok_or_else(|| {
                    derr(v2::Error::Missing {
                        what: "recorded equivocation penalties of the parent block",
                        number: parent.number,
                    })
                })?;
                Some(recorded)
            } else {
                None
            };
            let e = epoch_switch::lists(&self.spec, &q, &pool, keys, |candidates| {
                #[allow(unused_mut)]
                let mut penalties = xone_consensus::penalty::v2::penalties(
                    &self.spec,
                    self,
                    &xone_consensus::penalty::v2::Input {
                        number: q.number,
                        parent: q.parent,
                        round: q.parent_round,
                        parent_masternodes: &q.parent_masternodes,
                        candidates,
                    },
                )?;
                #[cfg(feature = "pq-devnet")]
                if let Some(ref recorded) = eq_recorded {
                    penalties = xone_consensus::v2::pq_equivocation::with_recorded_penalties(
                        &self.spec.pq_v05_equivocation_policy,
                        &self.spec,
                        header.number,
                        candidates,
                        penalties,
                        |slot| {
                            let hit = candidates.iter().any(|c| {
                                recorded.contains(c)
                                    && xone_consensus::v2::pq_equivocation::penalty_slot(*c) == slot
                            });
                            U256::from(u64::from(hit))
                        },
                    );
                }
                Ok(penalties)
            })
            .map_err(derr)?;
            (e.validators, e.penalties)
        } else {
            (
                plist,
                self.switch_penalties(psw.number)
                    .ok_or(HeaderError::MissingPenaltyHeader(psw.number))?,
            )
        };
        Ok(Context::V2(V2Context {
            masternodes,
            penalties,
            next_validators: Vec::new(),
            parent_masternodes,
            parent_epoch_switch: psw.number,
            pq_keys,
        }))
    }

    /// The verifier context of `header` whose parent is the tip, V1 or V2 by its number.
    pub fn context(
        &self,
        header: &Header,
        parent: &Header,
        snap: Option<&Snapshot>,
    ) -> Result<Context, HeaderError> {
        let n = header.number;
        if self.v2_cfg().is_some_and(|v| n > v.switch_block) {
            return self.v2_context(header, parent);
        }
        let snap = snap.ok_or(HeaderError::UnknownAncestor(n - 1))?;
        self.v1_context(header, snap)
            .map_err(|_| HeaderError::UnknownAncestor(n - 1))
    }

    /// Adds block `s` on the tip, with what its execution produced. Returns the epoch switch it is,
    /// if it is one (the caller stores it with the gap pool).
    pub fn push(
        &mut self,
        s: Stored,
        codes: BTreeMap<B256, Bytes>,
        wide: Vec<(Address, Option<WideBalance>)>,
        snap: Option<Snapshot>,
        gap: Option<SnapshotV2>,
    ) -> Option<Switch> {
        let n = s.header.number;
        let switch = self.index(&s, n);
        self.td += s.header.difficulty;
        self.codes.extend(codes);
        let mut undo = Vec::new();
        for (a, w) in wide {
            let before = self.wide.get(&a).cloned();
            if before != w {
                undo.push((a, before));
            }
            match w {
                Some(w) => self.wide.insert(a, w),
                None => self.wide.remove(&a),
            };
        }
        if !undo.is_empty() {
            self.wide_undo.insert(n, undo);
        }
        self.undo_from.get_or_insert(n);
        if let Some(sn) = snap {
            self.snaps.insert(n, sn);
        }
        if let Some(g) = gap {
            self.gaps.insert(g.number, g);
        }
        self.blocks.push_back(s);
        self.leansig_refresh();
        // the body and receipts that leave the memory window are read from the store from now on
        if let Some(old) = n
            .checked_sub(MEMORY_WINDOW)
            .and_then(|o| usize::try_from(o.checked_sub(self.base)?).ok())
            .and_then(|i| self.blocks.get_mut(i))
        {
            old.body = Body::default();
            old.receipts = Vec::new();
        }
        self.records_from = self.records_from.max((n + 1).saturating_sub(MEMORY_WINDOW));
        self.trim();
        switch
    }

    /// Takes the blocks above `number` off the tip, with what they added (epoch switches, snapshots, gap
    /// pools, difficulty), for a branch switch (`Core::adopt`). Returns them, lowest first.
    ///
    /// The accounts above 2^256 go back to their values at `number` through the per-block undo.
    pub fn pop_to(&mut self, number: u64) -> Result<Vec<Stored>, String> {
        self.can_pop_to(number)?;
        let mut out = Vec::new();
        while self.tip_number() > number {
            let Some(s) = self.blocks.pop_back() else {
                break;
            };
            self.td = self.td.saturating_sub(s.header.difficulty);
            // in reverse of `push`: the value before the block
            for (a, before) in self.wide_undo.remove(&s.header.number).unwrap_or_default() {
                match before {
                    Some(w) => self.wide.insert(a, w),
                    None => self.wide.remove(&a),
                };
            }
            out.push(s);
        }
        self.records_from = self.records_from.min(number + 1);
        self.switches.retain(|w| w.number <= number);
        self.snaps.retain(|n, _| *n <= number);
        self.gaps.retain(|n, _| *n <= number);
        self.pq.by_gap.retain(|n, _| *n <= number);
        self.pq.eq_penalties.retain(|n, _| *n <= number);
        for lane in LeanLane::ALL {
            if self.pq.lean_origin(lane).is_some_and(|o| o.number > number) {
                self.pq.set_lean_origin(lane, self.spec.chain_id, None)?;
            }
        }
        self.leansig_refresh();
        out.reverse();
        Ok(out)
    }

    pub fn rebuild_wide_undo(
        &mut self,
        committed: Option<u64>,
        mut rows: impl FnMut(u64) -> Option<Vec<(B256, Option<Account>)>>,
        address: impl Fn(B256) -> Option<Address>,
    ) -> u64 {
        let tip = self.tip_number();
        let lowest = committed.unwrap_or(0).max(self.base).saturating_add(1);
        let mut held: BTreeMap<B256, (Address, WideBalance)> = self
            .wide
            .iter()
            .map(|(a, w)| (keccak256(a), (*a, w.clone())))
            .collect();
        let mut from = tip.saturating_add(1);
        for n in (lowest..=tip).rev() {
            let Some(undo) = rows(n).and_then(|r| undo_of(r, &mut held, &address)) else {
                break;
            };
            if !undo.is_empty() {
                self.wide_undo.insert(n, undo);
            }
            from = n;
        }
        self.undo_from = Some(from);
        self.wide_unknown = from > lowest;
        tip.saturating_add(1) - from
    }

    /// Whether [`HistInner::pop_to`] can go back to `number` and the history then verify its child: inside the
    /// window, every popped block's undo of the balances above 2^256 kept (or none held), and for a V1 child the V1 snapshot of `number` in memory (a start
    /// from a state checkpoint holds the checkpoint's snapshot only).
    pub fn can_pop_to(&self, number: u64) -> Result<(), String> {
        if number < self.base || number > self.tip_number() {
            return Err(format!(
                "block {number} is outside the history ({}..={})",
                self.base,
                self.tip_number()
            ));
        }
        // every block taken off needs its undo, unless no account above 2^256 is held at all
        let undone = self
            .undo_from
            .is_some_and(|f| number >= f.saturating_sub(1));
        if !undone && (self.wide_unknown || !self.wide.is_empty()) {
            return Err(format!(
                "accounts above 2^256 are held and block {} has no undo of them (blocks from {} have); a restart does not add it, `xone db unwind --below-committed --to <block>` rewinds from a state checkpoint",
                number + 1,
                self.undo_from.map_or_else(|| "none".into(), |f| f.to_string())
            ));
        }
        // Ethereum rules have no XDPoS V1 signer snapshots to restore
        let v1_child =
            !self.spec.ethereum_rules && self.v2_cfg().is_none_or(|v| number < v.switch_block);
        if v1_child && !self.snaps.contains_key(&number) {
            return Err(format!("no V1 snapshot of block {number} in memory"));
        }
        Ok(())
    }

    /// Drops what has left the windows: blocks below `window`, snapshots below [`MEMORY_WINDOW`],
    /// gap pools below `window` (they are in `ConsensusSnapshot`).
    pub fn trim(&mut self) {
        while self.blocks.len() as u64 > self.window.max(1) {
            self.blocks.pop_front();
            self.base += 1;
        }
        let base = self.base;
        while self
            .wide_undo
            .first_key_value()
            .is_some_and(|(k, _)| *k <= base)
        {
            self.wide_undo.pop_first();
        }
        let tip = self.tip_number();
        let snaps_from = tip.saturating_sub(MEMORY_WINDOW);
        while self
            .snaps
            .first_key_value()
            .is_some_and(|(k, _)| *k < snaps_from)
        {
            self.snaps.pop_first();
        }
        let gaps_from = tip.saturating_sub(self.window);
        while self
            .gaps
            .first_key_value()
            .is_some_and(|(k, _)| *k < gaps_from)
        {
            self.gaps.pop_first();
        }
    }

    /// True when block `n`'s body and receipts are in memory; below the window they are in the store
    /// only ([`MEMORY_WINDOW`]), also after the tip moved back.
    pub fn in_memory(&self, n: u64) -> bool {
        n >= self.records_from
    }

    pub(super) fn refill(&mut self, n: u64, body: Body, receipts: Vec<Bytes>) {
        let slot = n
            .checked_sub(self.base)
            .and_then(|i| usize::try_from(i).ok());
        if let Some(s) = slot.and_then(|i| self.blocks.get_mut(i)) {
            (s.body, s.receipts) = (body, receipts);
        }
    }

    /// The epoch switch of a block about to be appended, added to `switches`.
    pub fn index(&mut self, s: &Stored, n: u64) -> Option<Switch> {
        let v = self
            .spec
            .xdpos
            .v2
            .as_ref()
            .filter(|v| n >= v.switch_block)?;
        let (is_switch, epoch) = if self.spec.xdpos.subnet {
            epoch_switch::of_header_spec(&self.spec, &s.header).ok()?
        } else {
            epoch_switch::of_header(v, self.spec.xdpos.epoch, &s.header).ok()?
        };
        if !is_switch {
            return None;
        }
        let w = Switch {
            number: n,
            hash: s.hash,
            round: self.round_of(&s.header),
            epoch,
        };
        self.switches.push(w.clone());
        Some(w)
    }

    pub fn is_gap_block(&self, n: u64) -> bool {
        // the first V2 epoch of a chain born at v0.6 has its gap block in the V1 segment
        (self.v2_cfg().is_some_and(|v| n > v.switch_block)
            || self.spec.pq_v06_native_first_gap() == Some(n))
            && at_gap(&self.spec, n)
    }

    pub fn switch_masternodes(&self, w: &Switch) -> Vec<Address> {
        self.switch_list(w)
    }

    /// The candidates of the head's epoch: who may send a special transaction (to 0x89 or 0x90) at gas price 0.
    /// geth's pool admits one from a signer of the head (`hasKnownSpecialCalldata`, `legacypool.go:924-939`,
    /// with the signer set the backend keeps for the head, `eth/backend.go:474-485`): V2 the epoch's masternodes and
    /// its candidate pool (standby and penalised included), V1 the masternodes of the snapshot.
    pub fn special_senders(&self) -> Vec<Address> {
        let n = self.tip_number();
        if self.v2_cfg().is_some_and(|v| n >= v.switch_block) {
            self.switch_of(n).map_or(vec![], |w| {
                let mut v = self.switch_masternodes(w);
                if let Ok(p) = self.pool(w.number) {
                    v.extend(p.candidates);
                }
                v
            })
        } else {
            self.snaps.get(&n).map_or(vec![], |s| s.get_signers())
        }
    }

    pub fn switch_pen(&self, w: &Switch) -> Vec<Address> {
        self.switch_penalties(w.number).unwrap_or_default()
    }
}

fn undo_of(
    rows: Vec<(B256, Option<Account>)>,
    held: &mut BTreeMap<B256, (Address, WideBalance)>,
    address: &impl Fn(B256) -> Option<Address>,
) -> Option<Vec<(Address, Option<WideBalance>)>> {
    let mut undo = Vec::new();
    for (ha, prior) in rows {
        let before = prior.map(|a| a.balance).filter(WideBalance::is_wide);
        let now = held.get(&ha);
        if before.as_ref() == now.map(|(_, w)| w) {
            continue;
        }
        let addr = match now {
            Some((a, _)) => *a,
            None => address(ha)?,
        };
        match &before {
            Some(w) => held.insert(ha, (addr, w.clone())),
            None => held.remove(&ha),
        };
        undo.push((addr, before));
    }
    Some(undo)
}

#[cfg(test)]
mod tests {
    use xone_chainspec::Network;
    use xone_sync::bootstrap::{Class, Retention};

    use super::*;

    /// Canonical `GetPreviousPenaltyByHash` reads the epoch `epochNum - back` by number: a skipped epoch
    /// (no switch block) gives an empty list, not the next older switch (GETH-AUDIT-2066).
    #[test]
    fn audit_2066_penalties_by_epoch_number() {
        let (h, last) = switch_chain(6, &[(1, 5), (3, 6), (6, 8)]);
        let a = |b: u8| Some(vec![Address::repeat_byte(b)]);
        assert_eq!(h.penalties(last, 0), a(6));
        assert_eq!(h.penalties(last, 1), Some(vec![]), "epoch 7 had no switch");
        assert_eq!(h.penalties(last, 2), a(3));
        assert_eq!(h.penalties(last, 3), a(1));
        assert_eq!(h.penalties(last, 4), None, "below the kept switches");
    }

    /// canonical's binary search never reads the block just below the current switch,
    /// so a one-block previous epoch gives an empty list; so does a search start below block 0.
    #[test]
    fn one_block_previous_epoch_has_no_penalties() {
        let (mut h, last) = switch_chain(4, &[(1, 5), (3, 6), (4, 7)]);
        let a = |b: u8| Some(vec![Address::repeat_byte(b)]);
        assert_eq!(h.penalties(last, 0), a(4));
        assert_eq!(
            h.penalties(last, 1),
            Some(vec![]),
            "epoch 6 is block 3 only"
        );
        assert_eq!(h.penalties(last, 2), a(1));
        h.spec.xdpos.epoch = 3;
        assert_eq!(h.penalties(last, 2), Some(vec![]), "4 - 3 * 2 underflows");
    }

    /// at a subnet gap, a masternode that signed a block of the last 150 (a multiple of
    /// 15) is released from the penalties, as the official `HookPenalty` does.
    #[test]
    fn subnet_gap_releases_comeback_signers() {
        let (a, b) = (Address::repeat_byte(0xa), Address::repeat_byte(0xb));
        let gap_pens = |signer: Option<Address>| {
            let mut h = bare();
            h.spec.xdpos.subnet = true;
            h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
            let (epoch, gap) = (h.spec.xdpos.epoch, h.spec.xdpos.gap);
            let genesis = h.tip().hash;
            h.put_subnet_snap(SubnetSnapshot::new(0, genesis, vec![a, b], vec![]));
            let mut hashes = BTreeMap::new();
            for n in 1..=epoch - gap {
                let header = Header {
                    number: n,
                    parent_hash: h.tip().hash,
                    coinbase: a,
                    ..Header::default()
                };
                let hash = header.hash();
                hashes.insert(n, hash);
                // b signs block 420 in block 430: inside `gap - 150 + 1..gap`.
                let signs = match signer {
                    Some(s) if n == 430 => vec![SignTx {
                        sender: s,
                        signed: hashes[&420],
                        ok: true,
                    }],
                    _ => vec![],
                };
                h.blocks.push_back(Stored {
                    hash,
                    header,
                    miner: a,
                    signs,
                    body: Body::default(),
                    receipts: vec![],
                });
            }
            let n = epoch - gap;
            h.record_subnet_gap(n, hashes[&n]).unwrap();
            h.subnet_snap(hashes[&n]).unwrap().next_penalties.clone()
        };
        assert_eq!(gap_pens(None), vec![b], "b mined nothing");
        assert_eq!(gap_pens(Some(b)), Vec::<Address>::new(), "b came back");
    }

    /// A sign transaction of the property, by where it sits against the comeback window
    /// `gap - 150 + 1..gap` of the first subnet gap (block 450 of Apothem's numbers, window from 301).
    #[derive(Debug, Clone, Copy)]
    enum Sign {
        /// In a block of the window, for a multiple of 15 of the window: the signer comes back.
        Inside { signer: usize, at: u64, of: u64 },
        /// In a block below the window.
        Early { signer: usize, at: u64, of: u64 },
        /// In a block of the window, for a multiple of 15 below it.
        Stale { signer: usize, at: u64, of: u64 },
    }

    fn sign() -> impl proptest::strategy::Strategy<Value = Sign> {
        use proptest::prelude::*;
        // multiples of 15: 315..=435 inside the window, 15..=285 below it
        prop_oneof![
            (1usize..4, 21u64..30, 0u64..14).prop_map(|(signer, k, d)| Sign::Inside {
                signer,
                at: (k * 15 + d).min(448),
                of: k * 15,
            }),
            (1usize..4, 1u64..19, 0u64..14).prop_map(|(signer, k, d)| Sign::Early {
                signer,
                at: k * 15 + d,
                of: k * 15,
            }),
            (1usize..4, 1u64..20, 302u64..449).prop_map(|(signer, k, at)| Sign::Stale {
                signer,
                at,
                of: k * 15,
            }),
        ]
    }

    // Candidates 0..4 of a subnet, candidate 0 mines every block of the first epoch, and any mix of
    // sign transactions inside, below and beside the comeback window. The gap snapshot's next penalties are
    // the candidates that mined nothing, less every one that signed a multiple of 15 of the window inside it.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn a_subnet_gap_releases_exactly_the_window_signers(
            signs in proptest::collection::vec(sign(), 0..8),
        ) {
            let who: Vec<Address> = (0..4u8).map(|i| Address::repeat_byte(0xa0 + i)).collect();
            let mut h = bare();
            h.spec.xdpos.subnet = true;
            h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
            let (epoch, gap) = (h.spec.xdpos.epoch, h.spec.xdpos.gap);
            proptest::prop_assert_eq!(epoch - gap, 450);
            let genesis = h.tip().hash;
            h.put_subnet_snap(SubnetSnapshot::new(0, genesis, who.clone(), vec![]));
            let mut hashes = BTreeMap::new();
            for n in 1..=epoch - gap {
                let header = Header {
                    number: n,
                    parent_hash: h.tip().hash,
                    coinbase: who[0],
                    ..Header::default()
                };
                let hash = header.hash();
                hashes.insert(n, hash);
                let here: Vec<SignTx> = signs
                    .iter()
                    .filter_map(|s| match *s {
                        Sign::Inside { signer, at, of }
                        | Sign::Early { signer, at, of }
                        | Sign::Stale { signer, at, of } => (at == n).then(|| SignTx {
                            sender: who[signer],
                            signed: hashes[&of],
                            ok: true,
                        }),
                    })
                    .collect();
                h.blocks.push_back(Stored {
                    hash,
                    header,
                    miner: who[0],
                    signs: here,
                    body: Body::default(),
                    receipts: vec![],
                });
            }
            let n = epoch - gap;
            h.record_subnet_gap(n, hashes[&n]).unwrap();
            let got = h.subnet_snap(hashes[&n]).unwrap().next_penalties.clone();
            let back: BTreeSet<usize> = signs
                .iter()
                .filter_map(|s| match *s {
                    Sign::Inside { signer, .. } => Some(signer),
                    _ => None,
                })
                .collect();
            let mut want: Vec<Address> =
                (1..4).filter(|i| !back.contains(i)).map(|i| who[i]).collect();
            want.sort_by_key(|x| x.to_checksum(None));
            proptest::prop_assert_eq!(got, want);
        }
    }

    /// V2 switches for the property, as `(epoch length, [(number, epoch number)], tip)`: an epoch holds
    /// at most `epoch` blocks (a round makes at most one block), so a switch `k` epoch numbers after the one
    /// before is at most `epoch * k` blocks after it.
    fn switches() -> impl proptest::strategy::Strategy<Value = (u64, Vec<(u64, u64)>, u64)> {
        use proptest::prelude::*;
        (1u64..5).prop_flat_map(|epoch| {
            (
                Just(epoch),
                1..=epoch,
                0u64..3,
                proptest::collection::vec((1u64..3, 1u64..=2 * epoch), 1..7),
                0..epoch,
            )
                .prop_map(|(epoch, first, e0, steps, after)| {
                    let mut at = vec![(first, e0 + 1)];
                    for (jump, dist) in steps {
                        let (n, e) = *at.last().unwrap();
                        at.push((n + dist.min(epoch * jump), e + jump));
                    }
                    let tip = at.last().unwrap().0 + after;
                    (epoch, at, tip)
                })
        })
    }

    // Canonical `GetPreviousPenaltyByHash(back)` searches the switch of epoch `epochNum - back` in the
    // numbers `[switch - epoch * back, switch - 1)` (the end is never read; a start below 0 skips the search).
    // On any chain of switches, the penalties are the list of that switch when it lies in the range, empty
    // when it does not or when the epoch had no switch, and unknown below the oldest kept switch.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]
        #[test]
        fn previous_penalties_follow_the_canonical_search_range((epoch, at, tip) in switches()) {
            let (mut h, last) = switch_chain(tip, &at);
            h.spec.xdpos.epoch = epoch;
            let (cur, cur_epoch) = *at.last().unwrap();
            let first_epoch = at[0].1;
            let byte = |n: u64| Address::repeat_byte(u8::try_from(n).unwrap());
            for b in 0..=cur_epoch {
                let want_epoch = cur_epoch - b;
                let want = if b == 0 {
                    Some(vec![byte(cur)])
                } else if want_epoch < first_epoch {
                    None
                } else {
                    match at.iter().find(|w| w.1 == want_epoch) {
                        None => Some(vec![]),
                        Some(&(n, _)) => match cur.checked_sub(epoch * b) {
                            Some(start) if start <= n && n + 1 < cur => Some(vec![byte(n)]),
                            _ => Some(vec![]),
                        },
                    }
                };
                let back = usize::try_from(b).unwrap();
                proptest::prop_assert_eq!(h.penalties(last, back), want, "back {}", b);
            }
        }
    }

    /// Blocks `1..=tip`, each with its own number as penalty, and V2 switches at `(number, epoch)`.
    /// The spec epoch is 1, so no canonical search start underflows.
    fn switch_chain(tip: u64, switches: &[(u64, u64)]) -> (HistInner, B256) {
        let mut h = bare();
        h.spec.xdpos.epoch = 1;
        let mut last = B256::ZERO;
        for n in 1..=tip {
            let header = Header {
                number: n,
                penalties: Address::repeat_byte(n as u8).to_vec().into(),
                ..Header::default()
            };
            last = header.hash();
            if let Some(&(_, epoch)) = switches.iter().find(|w| w.0 == n) {
                h.switches.push(Switch {
                    number: n,
                    hash: last,
                    round: 0,
                    epoch,
                });
            }
            h.blocks.push_back(Stored {
                hash: last,
                header,
                miner: Address::ZERO,
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            });
        }
        (h, last)
    }

    /// A chain with V2 from block 0 and both tiered reward forks at 0 (a devnet genesis): at each of the
    /// epoch switches 1794, 2694 and 3594 the reward walk finds a window, and the standby pool of the
    /// switch it names is available, so the checkpoint block builds. The switch of the first walk is
    /// the genesis block, the second is block 894 (the first V2 epoch has no gap block, its pool is the
    /// genesis list), the third has a stored gap pool.
    #[test]
    fn a_v2_from_genesis_chain_has_a_standby_pool_at_every_reward_switch() {
        use xone_consensus::reward::{self, v2::Location, Rule};
        let mn = |i: u8| Address::repeat_byte(0x10 + i);
        let list = |n: u8| -> Vec<u8> { (0..n).flat_map(|i| mn(i).to_vec()).collect() };
        let mut h = bare();
        assert_eq!((h.spec.xdpos.epoch, h.spec.xdpos.gap), (900, 450));
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        h.spec.tip_fixed_reward = ForkBlock::At(0);
        h.spec.tip_proportional_reward = ForkBlock::At(0);
        // genesis: vanity, four masternodes, seal
        let mut extra = vec![0u8; 32];
        extra.extend(list(4));
        extra.extend([0u8; 65]);
        let g = Header {
            extra_data: extra.into(),
            ..Header::default()
        };
        h.blocks[0] = Stored {
            hash: g.hash(),
            header: g,
            miner: Address::ZERO,
            signs: vec![],
            body: Body::default(),
            receipts: vec![],
        };
        // the pool of the gap block 450 of the second epoch: the four masternodes and two standby
        h.gaps.insert(
            450,
            SnapshotV2 {
                number: 450,
                candidates: (0..6).map(mn).collect(),
            },
        );
        for n in 1..=3593u64 {
            let switch = [894, 1794, 2694].contains(&n);
            let header = Header {
                number: n,
                parent_hash: h.tip().hash,
                validators: if switch { list(4).into() } else { Bytes::new() },
                ..Header::default()
            };
            let hash = header.hash();
            if switch {
                h.switches.push(Switch {
                    number: n,
                    hash,
                    round: n + 6,
                    epoch: 1 + n / 900,
                });
            }
            h.blocks.push_back(Stored {
                hash,
                header,
                miner: Address::ZERO,
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            });
        }
        for (checkpoint, switch) in [(1794, 0), (2694, 894), (3594, 1794)] {
            assert!(
                matches!(reward::rule(&h.spec, checkpoint), Rule::Tiered { .. }),
                "{checkpoint}"
            );
            let parent = h.hash_at(checkpoint - 1).unwrap();
            let Location::Found(at) = reward::v2::locate(&h.spec, &h, checkpoint, parent).unwrap()
            else {
                panic!("no window at {checkpoint}")
            };
            assert_eq!(
                at.switch.1, switch,
                "the switch of the walk at {checkpoint}"
            );
            let pool = Env::standby_pool(&h, at.switch.1);
            let want = if switch == 1794 {
                vec![mn(4), mn(5)]
            } else {
                // as many masternodes as candidates: none stand by (geth gives the genesis switch an
                // empty standby set outright)
                vec![]
            };
            assert_eq!(pool, Some(want), "standby pool of switch {switch}");
        }
        // a switch outside the first epoch with no stored pool still has none
        assert_eq!(Env::standby_pool(&h, 2694), None);
    }

    /// The chain of the test above with V1 to block 900 and the V2 switch at 900. The reward walk at
    /// 1794 names the genesis block, a V1 epoch switch below the V2 switch block with no V2 pool: its own
    /// masternode list stands in, so its standby set is empty (as geth's). At 2694 and 3594 it names the
    /// switches 900 and 1794 (blocks 900 to 1799 take the V1 list), at 4494 the switch 2694 (the stored pool
    /// of gap block 1350).
    #[test]
    fn a_chain_switching_to_v2_at_900_has_a_standby_pool_at_every_reward_switch() {
        use xone_consensus::reward::{self, v2::Location, Rule};
        let mn = |i: u8| Address::repeat_byte(0x10 + i);
        let list = |n: u8| -> Vec<u8> { (0..n).flat_map(|i| mn(i).to_vec()).collect() };
        let v1_extra = || -> Bytes {
            let mut extra = vec![0u8; 32];
            extra.extend(list(4));
            extra.extend([0u8; 65]);
            extra.into()
        };
        let mut h = bare();
        assert_eq!((h.spec.xdpos.epoch, h.spec.xdpos.gap), (900, 450));
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 900;
        h.spec.tip_fixed_reward = ForkBlock::At(0);
        h.spec.tip_proportional_reward = ForkBlock::At(0);
        let g = Header {
            extra_data: v1_extra(),
            ..Header::default()
        };
        h.blocks[0] = Stored {
            hash: g.hash(),
            header: g,
            miner: Address::ZERO,
            signs: vec![],
            body: Body::default(),
            receipts: vec![],
        };
        // V1 gap block 450 stores no V2 pool. The pool of the V2 gap block 1350, which fixes the epoch from
        // 2694: the four masternodes and two standby
        h.gaps.insert(
            1350,
            SnapshotV2 {
                number: 1350,
                candidates: (0..6).map(mn).collect(),
            },
        );
        for n in 1..=4493u64 {
            let v2_switch = [1794, 2694, 3594].contains(&n);
            let header = Header {
                number: n,
                parent_hash: h.tip().hash,
                // block 900 is the last V1 block, a checkpoint with the masternodes in its extra data
                extra_data: if n == 900 { v1_extra() } else { Bytes::new() },
                validators: if v2_switch {
                    list(4).into()
                } else {
                    Bytes::new()
                },
                ..Header::default()
            };
            let hash = header.hash();
            if n == 900 || v2_switch {
                h.switches.push(Switch {
                    number: n,
                    hash,
                    round: if n == 900 { 0 } else { n - 894 },
                    epoch: n / 900,
                });
            }
            h.blocks.push_back(Stored {
                hash,
                header,
                miner: Address::ZERO,
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            });
        }
        for (checkpoint, switch) in [(1794, 0), (2694, 900), (3594, 1794), (4494, 2694)] {
            assert!(
                matches!(reward::rule(&h.spec, checkpoint), Rule::Tiered { .. }),
                "{checkpoint}"
            );
            let parent = h.hash_at(checkpoint - 1).unwrap();
            let Location::Found(at) = reward::v2::locate(&h.spec, &h, checkpoint, parent).unwrap()
            else {
                panic!("no window at {checkpoint}")
            };
            assert_eq!(
                at.switch.1, switch,
                "the switch of the walk at {checkpoint}"
            );
            let want = if switch == 2694 {
                vec![mn(4), mn(5)]
            } else {
                vec![]
            };
            assert_eq!(
                Env::standby_pool(&h, switch),
                Some(want),
                "standby pool of switch {switch}"
            );
        }
        // a V2 switch outside the first epoch with no stored pool still has none
        assert_eq!(Env::standby_pool(&h, 3594), None);
    }

    /// CertiK XDC-35: an empty or misaligned stored row is no gap pool, a whole row is one.
    #[test]
    fn audit_xdc35_an_empty_gap_row_is_not_a_pool() {
        assert!(gap_of_row(450, &[]).is_none());
        assert!(gap_of_row(450, &[1u8; 19]).is_none());
        assert!(gap_of_row(450, &[1u8; 21]).is_none());
        let g = gap_of_row(450, &[[1u8; 20], [2u8; 20]].concat()).unwrap();
        assert_eq!(g.number, 450);
        assert_eq!(
            g.candidates,
            vec![Address::repeat_byte(1), Address::repeat_byte(2)]
        );
    }

    /// The window holds every header, body and receipt a consensus rule reads below the block it runs
    /// on, on every network, at genesis, around the V2 switch and far above it.
    #[test]
    fn window_covers_every_rule() {
        for net in Network::ALL {
            let spec = net.spec();
            let w = window_of(&spec);
            let sw = spec.xdpos.v2.as_ref().map_or(0, |v| v.switch_block);
            let e = spec.xdpos.epoch;
            for pivot in [
                e,
                sw.saturating_sub(e),
                sw,
                sw + 5 * e,
                sw + 100_000,
                100_000_000,
            ] {
                let r = Retention::derive(&spec, pivot).unwrap();
                for c in [Class::Header, Class::Body, Class::Receipt] {
                    // the window counts the block being imported, the retention its pivot
                    assert!(
                        r.window(c).0 < w,
                        "{net:?} {pivot} {c:?} {:?} {w}",
                        r.window(c)
                    );
                }
            }
        }
    }

    #[test]
    fn rows_round_trip() {
        let w = Switch {
            number: 7,
            hash: B256::repeat_byte(3),
            round: 1 << 40,
            epoch: 9,
        };
        let back = switch_of_row(7, &switch_row(&w)).unwrap();
        assert_eq!(
            (back.hash, back.round, back.epoch),
            (w.hash, w.round, w.epoch)
        );
        let g = SnapshotV2 {
            number: 5,
            candidates: vec![Address::repeat_byte(1), Address::repeat_byte(2)],
        };
        assert_eq!(
            gap_of_row(5, &gap_row(&g)).unwrap().candidates,
            g.candidates
        );
        assert!(gap_of_row(5, &[0; 21]).is_none());
    }

    #[test]
    fn subnet_snapshots_are_stored_only_on_a_subnet_spec() {
        let mut h = bare();
        assert!(!h.spec.xdpos.subnet);
        let hash = B256::repeat_byte(7);
        let snap = SubnetSnapshot::new(0, hash, vec![Address::repeat_byte(1)], vec![]);
        h.put_subnet_snap(snap.clone());
        assert!(
            h.subnet_snap(hash).is_none(),
            "mainnet/Apothem must not store a subnet snapshot"
        );

        h.spec.xdpos.subnet = true;
        h.put_subnet_snap(snap.clone());
        assert_eq!(h.subnet_snap(hash), Some(&snap));
        // Packed ConsensusSnapshot encoding is unchanged.
        let g = SnapshotV2 {
            number: 5,
            candidates: vec![Address::repeat_byte(1), Address::repeat_byte(2)],
        };
        assert_eq!(
            gap_of_row(5, &gap_row(&g)).unwrap().candidates,
            g.candidates
        );
    }

    /// The first V2 reward of a chain that switches at its first checkpoint (epoch 30, switch 30) walks down
    /// to the genesis block; geth counts it as an epoch switch, and a reader that did not left the reward
    /// with no window (`no second epoch switch below block 60`, the gate D devnet).
    #[test]
    fn genesis_is_a_v1_epoch_switch() {
        assert!(v1_epoch_switch(0, 30, 30));
        assert!(v1_epoch_switch(30, 30, 30));
        assert!(!v1_epoch_switch(15, 30, 30));
        assert!(
            !v1_epoch_switch(60, 30, 30),
            "above the switch the V2 rule decides"
        );
        assert!(v1_epoch_switch(900, 2700, 900));
    }

    /// A V1 history from a genesis block, over no store.
    fn bare() -> HistInner {
        let spec = Network::Apothem.spec();
        let g = Header::default();
        HistInner {
            spec,
            base: 0,
            blocks: VecDeque::from([Stored {
                hash: g.hash(),
                header: g,
                miner: Address::ZERO,
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            }]),
            window: 1000,
            src: None,
            codes: BTreeMap::new(),
            wide: BTreeMap::new(),
            wide_undo: BTreeMap::new(),
            undo_from: None,
            wide_unknown: false,
            snaps: BTreeMap::from([(0, Snapshot::new(0, B256::ZERO, []))]),
            gaps: BTreeMap::new(),
            switches: vec![],
            td: U256::ZERO,
            code_cache: Default::default(),
            fork: None,
            subnet_snaps: SnapshotStore::default(),
            pq: Default::default(),
            records_from: 0,
        }
    }

    /// The start backfill in its three steps, as `Core` runs it.
    #[cfg(feature = "pq-devnet")]
    fn backfill(h: &mut HistInner, open: &mut PqOpen) -> Vec<String> {
        let (todo, mut notes) = h.pq_plan();
        let (got, more) = HistInner::pq_fetch(&h.spec, todo, open);
        notes.extend(more);
        notes.extend(h.pq_apply(got));
        notes
    }

    fn push_on(h: &mut HistInner, salt: u8, wide: Vec<(Address, Option<WideBalance>)>) {
        let header = Header {
            number: h.tip_number() + 1,
            parent_hash: h.tip().hash,
            difficulty: U256::from(1),
            extra_data: vec![salt].into(),
            ..Header::default()
        };
        let n = header.number;
        let s = Stored {
            hash: header.hash(),
            header,
            miner: Address::ZERO,
            signs: vec![],
            body: Body::default(),
            receipts: vec![],
        };
        let snap = Snapshot::new(n, s.hash, []);
        h.push(s, BTreeMap::new(), wide, Some(snap), None);
    }

    /// A chain born at v0.6 has the gap block of its first V2 epoch inside the V1 segment: its pool
    /// is recorded there like any other gap block; without the row only gap blocks above the V2
    /// switch block count.
    #[test]
    fn native_first_epoch_gap_block_is_a_gap_block() {
        let mut h = bare();
        h.spec.xdpos.epoch = 90;
        h.spec.xdpos.gap = 45;
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 90;
        assert!(!h.is_gap_block(45), "no native row");
        assert!(h.is_gap_block(135));
        h.spec.pq_v06_native_block = ForkBlock::At(90);
        assert!(h.is_gap_block(45));
        assert!(h.is_gap_block(135));
        assert!(!h.is_gap_block(44) && !h.is_gap_block(46));
    }

    /// A leanSig test chain: epoch 10, V2 from block 0, the row at block 20, its own chain id (r0 is
    /// published per chain id and other tests run in this process).
    fn leansig_hist(chain_id: u64, dir: &std::path::Path) -> HistInner {
        let mut h = bare();
        h.spec.chain_id = chain_id;
        h.spec.xdpos.epoch = 10;
        h.spec.xdpos.gap = 5;
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        h.spec.pq_leansig_consensus_block = ForkBlock::At(20);
        let _ = std::fs::remove_dir_all(dir);
        h.pq.dir = Some(dir.to_path_buf());
        h
    }

    /// Pushes the next block in V2 round `round`; its quorum certificate is for the tip (round
    /// `qc_round`). `salt` tells siblings apart.
    fn push_v2(h: &mut HistInner, round: u64, qc_round: u64, salt: u8) -> B256 {
        let tip = h.tip();
        let extra = xone_primitives::ExtraFieldsV2 {
            round,
            quorum_cert: xone_primitives::QuorumCert {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: tip.hash,
                    round: qc_round,
                    number: tip.header.number,
                },
                signatures: vec![],
                gap_number: 0,
            },
        };
        let header = Header {
            number: tip.header.number + 1,
            parent_hash: tip.hash,
            difficulty: U256::from(1),
            mix_digest: B256::repeat_byte(salt),
            extra_data: extra.encode_extra().into(),
            ..Header::default()
        };
        let hash = header.hash();
        h.push(
            Stored {
                hash,
                header,
                miner: Address::ZERO,
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            },
            BTreeMap::new(),
            vec![],
            None,
            None,
        );
        hash
    }

    /// Blocks `2..=to` on a chain where block `n` has round `n + drift`: with epoch 10 the epoch
    /// switches are the blocks `10k - drift`.
    fn grow(h: &mut HistInner, to: u64, drift: u64) {
        while h.tip_number() < to {
            let n = h.tip_number() + 1;
            push_v2(h, n + drift, n - 1 + drift, 0);
        }
    }

    #[cfg(feature = "pq-devnet")]
    fn published(h: &HistInner) -> Option<u64> {
        v2::hybrid::leansig_origin_of(h.spec.chain_id)
    }

    /// The row (block 20) falls inside an epoch: epochs switch by round, three rounds ahead of the
    /// block numbers, so the switch blocks are 17 and 27. Blocks 20 to 26 stay in the epoch of
    /// block 17 and nothing is recorded for them; the activation switch block is 27 and r0 is the
    /// round of its quorum certificate plus one. Before block 27 exists the same r0 is published
    /// from the tip (the timeouts of the rounds that open the epoch need it) but not recorded.
    #[test]
    fn leansig_a_row_inside_an_epoch_activates_at_the_next_epoch_switch() {
        let dir = std::env::temp_dir().join(format!("xone-leansig-mid-{}", std::process::id()));
        let mut h = leansig_hist(990_018, &dir);
        push_v2(&mut h, 1, 0, 0);
        grow(&mut h, 18, 3);
        assert_eq!(h.switch_of(18).map(|w| w.number), Some(17));
        assert_eq!(h.leansig_scan(), LeanSigScan::NotYet);
        #[cfg(feature = "pq-devnet")]
        assert_eq!(published(&h), None, "the next block is below the row");
        grow(&mut h, 26, 3);
        assert_eq!(
            h.pq.leansig_origin, None,
            "the row block is no epoch switch"
        );
        assert_eq!(h.leansig_scan(), LeanSigScan::NotYet);
        assert!(!dir.join(LeanLane::V06.file()).exists());
        #[cfg(feature = "pq-devnet")]
        assert_eq!(published(&h), Some(30), "the tip's round plus one");
        let switch = push_v2(&mut h, 30, 29, 0);
        let want = LeanSigOrigin {
            number: 27,
            hash: switch,
            r0: 30,
        };
        assert_eq!(h.pq.leansig_origin, Some(want));
        #[cfg(feature = "pq-devnet")]
        assert_eq!(published(&h), Some(30));
        // later epoch switches change nothing
        grow(&mut h, 40, 3);
        assert_eq!(h.pq.leansig_origin, Some(want));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The row is itself an epoch-switch block (rounds equal block numbers): it is the activation
    /// switch block and r0 is its own round.
    #[test]
    fn leansig_a_row_on_an_epoch_switch_activates_there() {
        let dir = std::env::temp_dir().join(format!("xone-leansig-on-{}", std::process::id()));
        let mut h = leansig_hist(990_019, &dir);
        push_v2(&mut h, 1, 0, 0);
        grow(&mut h, 19, 0);
        assert_eq!(h.pq.leansig_origin, None);
        let switch = push_v2(&mut h, 20, 19, 0);
        let want = LeanSigOrigin {
            number: 20,
            hash: switch,
            r0: 20,
        };
        assert_eq!(h.pq.leansig_origin, Some(want));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `0x0018` row (block 40, inside an epoch as the block numbers drift three rounds)
    /// gets its own record in its own file, from the first epoch-switch block at or above it (block
    /// 47, r0' 50), beside the `0x0017` record (block 27, r0 30); a reorg below block 47 drops the
    /// `0x0018` record only.
    #[test]
    fn leansig_p2_has_its_own_activation_record() {
        let dir = std::env::temp_dir().join(format!("xone-leansig-p2-{}", std::process::id()));
        let mut h = leansig_hist(990_030, &dir);
        h.spec.pq_leansig_p2_consensus_block = ForkBlock::At(40);
        push_v2(&mut h, 1, 0, 0);
        grow(&mut h, 46, 3);
        assert_eq!(
            h.pq.leansig_origin.map(|o| (o.number, o.r0)),
            Some((27, 30))
        );
        assert_eq!(h.pq.leansig_p2_origin, None, "block 40 is no epoch switch");
        assert_eq!(h.lean_scan(LeanLane::P2), LeanSigScan::NotYet);
        let switch = push_v2(&mut h, 50, 49, 0);
        let want = LeanSigOrigin {
            number: 47,
            hash: switch,
            r0: 50,
        };
        assert_eq!(h.pq.leansig_p2_origin, Some(want));
        assert!(dir.join(LeanLane::P2.file()).exists());
        assert!(dir.join(LeanLane::V06.file()).exists());
        #[cfg(feature = "pq-devnet")]
        {
            assert_eq!(published(&h), Some(30));
            assert_eq!(
                v2::hybrid::lean_origin_of(h.spec.chain_id, v2::hybrid::Lean::P2),
                Some(50)
            );
        }
        grow(&mut h, 60, 3);
        assert_eq!(h.pq.leansig_p2_origin, Some(want));
        h.pop_to(46).unwrap();
        assert_eq!(h.pq.leansig_p2_origin, None);
        assert!(!dir.join(LeanLane::P2.file()).exists());
        assert_eq!(h.pq.leansig_origin.map(|o| o.number), Some(27));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reorg across the activation switch block: the record goes (on disk too), and a sibling
    /// switch block proposed on the same parent in a later round (the first one got no quorum
    /// certificate and two rounds timed out) names the same r0, so no round gets a leaf it had under
    /// the first. A restart reads the record even when the block is below what the node holds.
    #[test]
    fn leansig_r0_is_the_same_for_sibling_switch_blocks_and_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("xone-leansig-r0-{}", std::process::id()));
        let mut h = leansig_hist(990_020, &dir);
        push_v2(&mut h, 1, 0, 0);
        grow(&mut h, 26, 3);
        let first = push_v2(&mut h, 30, 29, 0);
        assert_eq!(
            h.pq.leansig_origin.map(|o| (o.hash, o.r0)),
            Some((first, 30))
        );

        let restart = |tip: u64| {
            let mut r = leansig_hist(990_021, &std::env::temp_dir().join("xone-leansig-unused"));
            r.base = tip;
            r.pq_load(dir.clone());
            r.pq.leansig_origin
        };
        assert_eq!(restart(500).map(|o| (o.number, o.r0)), Some((27, 30)));

        h.pop_to(26).unwrap();
        assert_eq!(h.pq.leansig_origin, None);
        assert_eq!(restart(500), None, "dropped on disk");
        #[cfg(feature = "pq-devnet")]
        assert_eq!(published(&h), Some(30), "from the tip again");
        let second = push_v2(&mut h, 32, 29, 1);
        assert_ne!(first, second);
        assert_eq!(
            h.pq.leansig_origin.map(|o| (o.hash, o.r0)),
            Some((second, 30))
        );
        assert_eq!(restart(500).map(|o| (o.hash, o.r0)), Some((second, 30)));
        // a record above the tip (the chain was unwound while the node was down) is dropped
        assert_eq!(restart(26), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A node that starts above the activation switch block (snap sync) and has no record reads r0
    /// from the headers it holds from the row on. When it does not hold them r0 stays unset: it is
    /// never guessed from the tip.
    #[test]
    fn leansig_r0_is_read_from_the_headers_after_a_sync_past_the_switch() {
        let dir = std::env::temp_dir().join(format!("xone-leansig-snap-{}", std::process::id()));
        let mut full = leansig_hist(990_022, &dir);
        push_v2(&mut full, 1, 0, 0);
        grow(&mut full, 60, 3);
        let want = full.pq.leansig_origin.unwrap();
        assert_eq!((want.number, want.r0), (27, 30));

        // the synced node: no record, its headers start at `from`
        let synced = |from: u64, chain_id: u64| {
            let d = dir.join(format!("synced-{from}"));
            let mut s = leansig_hist(chain_id, &d);
            s.pq.dir = None;
            let skip = usize::try_from(from).unwrap();
            s.blocks = full.blocks.iter().skip(skip).cloned().collect();
            s.base = from;
            s.pq_load(d);
            s
        };
        let s = synced(20, 990_023);
        assert_eq!(s.pq.leansig_origin, Some(want));
        #[cfg(feature = "pq-devnet")]
        assert_eq!(published(&s), Some(30));
        let s = synced(28, 990_024);
        assert_eq!(s.leansig_scan(), LeanSigScan::Unknown);
        assert_eq!(s.pq.leansig_origin, None);
        #[cfg(feature = "pq-devnet")]
        assert_eq!(published(&s), None, "fail closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// V-B9: the registry keys of a gap block come back after a restart from their file, only
    /// while that block is canonical; a reorg below it drops them.
    #[test]
    fn pq_keys_survive_a_restart_for_the_canonical_gap_block_only() {
        let dir = std::env::temp_dir().join(format!("xone-pq-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut h = bare();
        push_on(&mut h, 0, vec![]);
        let k = PqGap {
            member: None,
            hash: h.hash_at(1).unwrap(),
            seal: BTreeMap::from([(Address::repeat_byte(1), Bytes::from(vec![1; 1952]))]),
            vote: BTreeMap::from([(Address::repeat_byte(2), Bytes::from(vec![2; 1952]))]),
            timeout: BTreeMap::from([(Address::repeat_byte(3), Bytes::new())]),
        };
        h.pq.dir = Some(dir.clone());
        // the keys of a block of another branch at the same height, read before a reorg
        h.pq.put(
            1,
            PqGap {
                member: None,
                hash: B256::repeat_byte(9),
                ..k.clone()
            },
        )
        .unwrap();
        h.pq.put(1, k.clone()).unwrap();
        let mut r = bare();
        push_on(&mut r, 0, vec![]);
        assert_eq!(r.pq_keys(Role::Vote, 1), None);
        r.pq_load(dir.clone());
        assert_eq!(r.pq.by_gap.get(&1), Some(&k));
        assert_eq!(r.pq_keys(Role::Seal, 1), Some(&k.seal));
        assert_eq!(r.pq_keys(Role::Timeout, 1), Some(&k.timeout));
        assert_eq!(r.pq_keys(Role::SignTx, 1), None);
        // a branch switch below the gap block drops its keys
        r.pop_to(0).unwrap();
        assert_eq!(r.pq_keys(Role::Vote, 1), None);
        // a history whose block 1 is another one reads none
        let mut o = bare();
        push_on(&mut o, 7, vec![]);
        o.pq_load(dir.clone());
        assert!(o.pq.by_gap.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A registry state with one masternode's ML-DSA-65 key for the seal, vote and timeout roles, valid
    /// from epoch 0 on.
    #[cfg(feature = "pq-devnet")]
    fn registry_with_one_key() -> (Address, Bytes, xone_state::testkit::MemState) {
        use xone_consensus::v2::hybrid::ML_DSA_65;
        use xone_primitives::pq_registry::{writes, RoleKey, PQ_ROLE_REGISTRY_ADDRESS};
        let who = Address::repeat_byte(5);
        let key = Bytes::from(vec![7; 1952]);
        let mut slots = vec![];
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            let rk = RoleKey {
                alg_id: ML_DSA_65,
                public_key: key.clone(),
                valid_from_epoch: 0,
                valid_to_epoch: 0,
            };
            slots.extend(writes(who, role, 0, &rk));
        }
        let st = xone_state::testkit::MemState::slots(
            slots
                .into_iter()
                .map(|(k, v)| ((PQ_ROLE_REGISTRY_ADDRESS, k), v)),
        );
        (who, key, st)
    }

    /// With every key registered and `pqConsensusBlock` 2700 (epoch 900, gap 450), the epoch whose
    /// switch block a timeout moved to 2694 stays classical and the one whose switch block is 2700 is
    /// hybrid: the gap block of each switch decides, so no epoch changes scheme inside it. `pqDevnet: true`
    /// (both rows at 0) keeps every epoch hybrid, as before.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_consensus_block_is_decided_by_the_epoch_switch_block() {
        let (who, _, st) = registry_with_one_key();
        let mut spec = bare().spec.clone();
        (spec.xdpos.epoch, spec.xdpos.gap) = (900, 450);
        spec.pq_block = ForkBlock::At(1800);
        spec.pq_consensus_block = ForkBlock::At(2700);
        let read = |spec: &ChainSpec, switch: u64| {
            let g = gap_snapshot::gap_number(switch, 900, 450).unwrap();
            HistInner::pq_read(spec, &st, g, B256::ZERO, &[who]).is_some()
        };
        assert!(!read(&spec, 1800), "switch 1800");
        assert!(!read(&spec, 2694), "switch 2694 stays classical");
        assert!(read(&spec, 2700), "switch 2700 is hybrid");
        assert!(read(&spec, 3594), "switch 3594 is hybrid");
        spec.set_pq_devnet(true);
        assert!(
            read(&spec, 2694),
            "pqDevnet: every epoch with keys is hybrid"
        );
    }

    /// A node that starts past a gap block reads the keys of the tip's epoch from the gap block's
    /// post-state, once; with no pool of the gap block the keys stay unread.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_keys_are_read_for_a_start_past_the_gap_block() {
        use xone_state::testkit::MemState;
        let (who, key, st) = registry_with_one_key();
        let mut h = bare();
        h.spec.set_pq_devnet(true);
        h.spec.xdpos.epoch = 10;
        h.spec.xdpos.gap = 4;
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        // gap block 16 fixes the epoch whose switch block is 20; the node starts at 22
        for _ in 0..22 {
            push_on(&mut h, 0, vec![]);
        }
        h.switches = vec![Switch {
            number: 20,
            hash: h.hash_at(20).unwrap(),
            round: 0,
            epoch: 1,
        }];
        // the tip state is past a rotation that overwrote the record: V reads as unregistered there
        let late = MemState::slots(vec![]);
        let g16 = h.hash_at(16).unwrap();
        let mut open = |hash: B256, f: &mut dyn FnMut(&dyn StateRead)| {
            if hash == g16 {
                f(&st);
                true
            } else {
                f(&late);
                true
            }
        };
        let notes = backfill(&mut h, &mut open);
        assert_eq!(notes.len(), 1, "no pool of gap block 16: {notes:?}");
        assert!(h.pq.by_gap.is_empty());
        h.gaps.insert(
            16,
            SnapshotV2 {
                number: 16,
                candidates: vec![who],
            },
        );
        assert!(backfill(&mut h, &mut open).is_empty());
        let want = BTreeMap::from([(who, key)]);
        assert_eq!(h.pq_keys(Role::Seal, 16), Some(&want));
        assert_eq!(h.pq_keys(Role::Vote, 16), Some(&want));
        assert_eq!(h.pq.by_gap[&16].hash, g16);
    }

    /// No state after the gap block, and the tip is past the next gap block: the keys are not
    /// read, and the epoch is refused until they are backfilled.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn pq_keys_stay_classical_when_only_a_later_state_is_left() {
        use xone_state::testkit::MemState;
        let mut h = bare();
        h.spec.set_pq_devnet(true);
        h.spec.xdpos.epoch = 10;
        h.spec.xdpos.gap = 4;
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        for _ in 0..28 {
            push_on(&mut h, 0, vec![]);
        }
        h.switches = vec![Switch {
            number: 20,
            hash: h.hash_at(20).unwrap(),
            round: 0,
            epoch: 1,
        }];
        h.gaps.insert(
            16,
            SnapshotV2 {
                number: 16,
                candidates: vec![Address::repeat_byte(5)],
            },
        );
        let st = MemState::slots(vec![]);
        let g16 = h.hash_at(16).unwrap();
        // tip 28 is past the next gap block 26
        let notes = backfill(&mut h, &mut |hash, f| {
            hash != g16 && {
                f(&st);
                true
            }
        });
        assert!(notes.iter().any(|n| n.contains("no state")), "{notes:?}");
        assert!(h.pq.by_gap.is_empty());
        let gap = gap_snapshot::gap_number(20, h.spec.xdpos.epoch, h.spec.xdpos.gap).unwrap();
        assert!(
            matches!(
                h.pq_ctx(20, 20),
                Err(v2::Error::Missing { number, .. }) if number == gap
            ),
            "the epoch is refused until its keys are backfilled"
        );
    }

    /// When the gap block's state is missing and only a later tip state (within the
    /// same epoch, where a candidate was revoked after the gap block) is available, backfill must
    /// refuse the epoch rather than persisting the mutated tip-state keys as the gap block's set.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn hunt_h45_backfill_does_not_read_tip_state_when_gap_state_is_missing() {
        use xone_consensus::v2::hybrid::ML_DSA_65;
        use xone_consensus::v2::pq_registry_a1::{
            candidate_genesis_writes, PQ_REGISTRY_A1_ADDRESS,
        };
        use xone_state::testkit::MemState;
        let who = Address::repeat_byte(5);
        let key = Bytes::from(vec![7; 1952]);
        let writes = candidate_genesis_writes(who, ML_DSA_65, 0, &key);
        let base = writes[0].0;
        // Tip state after revokeCandidatePQ between gap block 16 and tip 22 (within g + epoch = 26).
        let at_tip = MemState::slots(writes.iter().map(|&(k, v)| {
            let v = if k == base {
                v | (U256::from(1u64) << 80)
            } else {
                v
            };
            ((PQ_REGISTRY_A1_ADDRESS, k), v)
        }));
        let mut h = bare();
        h.spec.set_pq_devnet(true);
        h.spec.pq_v05_stage1_block = ForkBlock::At(0);
        h.spec.xdpos.epoch = 10;
        h.spec.xdpos.gap = 4;
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        for _ in 0..22 {
            push_on(&mut h, 0, vec![]);
        }
        h.switches = vec![Switch {
            number: 20,
            hash: h.hash_at(20).unwrap(),
            round: 0,
            epoch: 1,
        }];
        h.gaps.insert(
            16,
            SnapshotV2 {
                number: 16,
                candidates: vec![who],
            },
        );
        let g16 = h.hash_at(16).unwrap();
        let tip22 = h.hash_at(22).unwrap();
        // Gap block 16 state is missing; only tip 22 state exists.
        let notes = backfill(&mut h, &mut |hash, f| {
            if hash == tip22 && hash != g16 {
                f(&at_tip);
                true
            } else {
                false
            }
        });
        assert!(
            notes.iter().any(|n| n.contains("no state")),
            "missing gap state must be refused with a note: {notes:?}"
        );
        assert!(
            h.pq.by_gap.is_empty(),
            "backfill must not persist keys read from a post-gap tip state"
        );
    }

    /// Legacy `pqDevnet` puts `pqConsensusBlock` at 0. On Devnet the epoch of switch 2700
    /// has gap 2250, which is not above the V2 switch, so it has no V2 gap block and stays
    /// classical. The epoch of switch 3600 has gap 3150, which is a V2 gap block, and is
    /// refused until its keys are loaded.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn a_legacy_pq_devnet_epoch_without_a_v2_gap_block_stays_classical() {
        let mut h = bare();
        h.spec = Network::Devnet.spec();
        h.spec.set_pq_devnet(true);
        let switch = h.spec.xdpos.v2.as_ref().unwrap().switch_block;
        assert_eq!(
            (h.spec.xdpos.epoch, h.spec.xdpos.gap, switch),
            (900, 450, 2700)
        );
        match h.pq_ctx(2700, 2700) {
            Ok(k) => assert!(k.vote_keys.is_none() && k.seal_keys.is_none(), "{k:?}"),
            other => panic!("switch 2700 stays classical: {other:?}"),
        }
        match h.pq_ctx(3600, 3600) {
            Err(v2::Error::Missing { number: 3150, .. }) => {}
            other => panic!("switch 3600 is refused: {other:?}"),
        }
    }

    /// The node hands the readiness gate the vote keys of the switch's own gap block. At a
    /// gated switch a pool member without a key there is left out, though the previous epoch's gap
    /// block held one for it; with no keys stored for this gap block the switch cannot be derived.
    #[test]
    fn a_gated_switch_reads_the_vote_keys_of_its_own_gap_block() {
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let mn = |i: u8| Address::repeat_byte(0x10 + i);
        let mut h = bare();
        let (epoch, gap) = (h.spec.xdpos.epoch, h.spec.xdpos.gap);
        assert_eq!((epoch, gap), (900, 450));
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        h.spec.tip_upgrade_penalty = ForkBlock::Never;
        h.spec.pq_readiness = Some(xone_chainspec::PqReadiness {
            block: 2 * epoch,
            min_registered: None,
            floor: xone_chainspec::PqReadiness::DEFAULT_FLOOR,
            last_start_block: None,
        });
        // epoch 1 opens at block 900 with five masternodes, each of which mines blocks in it
        let five: Vec<u8> = (0..5).flat_map(|i| mn(i).to_vec()).collect();
        for n in 1..2 * epoch {
            let header = Header {
                number: n,
                parent_hash: h.tip().hash,
                validators: if n == epoch {
                    five.clone().into()
                } else {
                    Bytes::new()
                },
                ..Header::default()
            };
            let hash = header.hash();
            if n == epoch {
                h.switches.push(Switch {
                    number: n,
                    hash,
                    round: n,
                    epoch: 1,
                });
            }
            h.blocks.push_back(Stored {
                hash,
                header,
                miner: mn(u8::try_from(n % 5).unwrap_or(0)),
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            });
        }
        let gap_block = 2 * epoch - gap;
        h.gaps.insert(
            gap_block,
            SnapshotV2 {
                number: gap_block,
                candidates: (0..5).map(mn).collect(),
            },
        );
        let pk = xone_primitives::pq_sizes(0x0002)
            .map(|s| s.public_key)
            .unwrap();
        let vote = |who: &[u8]| PqGap {
            member: None,
            hash: B256::ZERO,
            seal: BTreeMap::new(),
            vote: who
                .iter()
                .map(|&i| (mn(i), Bytes::from(vec![i; pk])))
                .collect(),
            timeout: BTreeMap::new(),
        };
        h.pq.by_gap
            .insert(gap_block - epoch, vote(&[0, 1, 2, 3, 4]));
        let parent = h.tip().header.clone();
        let header = Header {
            number: 2 * epoch,
            parent_hash: h.tip().hash,
            extra_data: ExtraFieldsV2 {
                round: 2 * epoch,
                quorum_cert: QuorumCert {
                    proposed_block_info: BlockInfo {
                        hash: h.tip().hash,
                        round: 2 * epoch - 1,
                        number: 2 * epoch - 1,
                    },
                    signatures: vec![],
                    gap_number: gap_block - epoch,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        let missing = h.context(&header, &parent, None);
        assert!(
            matches!(&missing, Err(HeaderError::SwitchDerivation(v2::Error::Missing { number, .. })) if *number == gap_block),
            "no keys for this gap block: {missing:?}"
        );
        h.pq.by_gap.insert(gap_block, vote(&[0, 1, 2, 3]));
        match h.context(&header, &parent, None) {
            Ok(Context::V2(c)) => {
                assert_eq!(c.masternodes, (0..4).map(mn).collect::<Vec<_>>());
                assert!(c.penalties.is_empty(), "{:?}", c.penalties);
            }
            other => panic!("{other:?}"),
        }
    }

    /// With policy `exclude`, an offender recorded in the `0x...009b` penalty map
    /// at the post-state of the parent block must be in the epoch-switch penalties that the
    /// history derives for the switch header.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn hunt_h37_exclude_mode_offender_is_in_epoch_switch_penalties() {
        use xone_chainspec::{PqEquivocationPenalty, PqEquivocationPolicy};
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let mn = |i: u8| Address::repeat_byte(0x10 + i);
        let mut h = bare();
        let (epoch, gap) = (h.spec.xdpos.epoch, h.spec.xdpos.gap);
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        h.spec.tip_upgrade_penalty = ForkBlock::Never;
        h.spec.set_pq_devnet(true);
        h.spec.pq_v05_equivocation_policy = PqEquivocationPolicy {
            activation_block: Some(1),
            penalty: PqEquivocationPenalty::Exclude,
            retire_key: false,
        };
        let five: Vec<u8> = (0..5).flat_map(|i| mn(i).to_vec()).collect();
        for n in 1..2 * epoch {
            let header = Header {
                number: n,
                parent_hash: h.tip().hash,
                validators: if n == epoch {
                    five.clone().into()
                } else {
                    Bytes::new()
                },
                ..Header::default()
            };
            let hash = header.hash();
            if n == epoch {
                h.switches.push(Switch {
                    number: n,
                    hash,
                    round: n,
                    epoch: 1,
                });
            }
            h.blocks.push_back(Stored {
                hash,
                header,
                miner: mn(u8::try_from(n % 5).unwrap_or(0)),
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            });
        }
        let gap_block = 2 * epoch - gap;
        h.gaps.insert(
            gap_block,
            SnapshotV2 {
                number: gap_block,
                candidates: (0..5).map(mn).collect(),
            },
        );
        let keys = PqGap {
            member: None,
            hash: B256::ZERO,
            seal: BTreeMap::new(),
            vote: BTreeMap::new(),
            timeout: BTreeMap::new(),
        };
        for g in [gap_block - epoch, gap_block] {
            h.pq.by_gap.insert(g, keys.clone());
        }
        let parent = h.tip().header.clone();
        let header = Header {
            number: 2 * epoch,
            parent_hash: h.tip().hash,
            extra_data: ExtraFieldsV2 {
                round: 2 * epoch,
                quorum_cert: QuorumCert {
                    proposed_block_info: BlockInfo {
                        hash: h.tip().hash,
                        round: 2 * epoch - 1,
                        number: 2 * epoch - 1,
                    },
                    signatures: vec![],
                    gap_number: gap_block - epoch,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        // before any record: the derived penalties
        for n in 0..2 * epoch {
            let hash = h.blocks[n as usize].hash;
            h.pq.eq_penalties.insert(n, (hash, vec![]));
        }
        let before = match h.context(&header, &parent, None) {
            Ok(Context::V2(c)) => c.penalties,
            other => panic!("{other:?}"),
        };
        let offender = (0..5).map(mn).find(|c| !before.contains(c)).unwrap();
        // the executor recorded the offender in a block of this epoch, before the parent
        h.pq.eq_penalties
            .insert(parent.number, (parent.hash(), vec![offender]));
        let after = match h.context(&header, &parent, None) {
            Ok(Context::V2(c)) => c.penalties,
            other => panic!("{other:?}"),
        };
        assert!(
            after.contains(&offender),
            "exclude-mode offender must be in the epoch-switch penalties"
        );
        // a record of another block hash (a replaced parent) is not used
        h.pq.eq_penalties
            .insert(parent.number, (B256::repeat_byte(0xee), vec![offender]));
        assert!(h.context(&header, &parent, None).is_err());
        // a parent before the activation has no record and counts as an empty record
        h.pq.eq_penalties.remove(&parent.number);
        h.spec.pq_v05_equivocation_policy.activation_block = Some(header.number);
        assert!(h.context(&header, &parent, None).is_ok());
        // a parent at or after the activation without a record is refused
        h.spec.pq_v05_equivocation_policy.activation_block = Some(1);
        assert!(h.context(&header, &parent, None).is_err());
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn hunt_h73_exclude_mode_offender_is_excluded_from_masternodes_at_the_switch() {
        use xone_chainspec::{PqEquivocationPenalty, PqEquivocationPolicy};
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let mn = |i: u8| Address::repeat_byte(0x10 + i);
        let mut h = bare();
        let (epoch, gap) = (h.spec.xdpos.epoch, h.spec.xdpos.gap);
        h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
        h.spec.tip_upgrade_penalty = ForkBlock::Never;
        h.spec.set_pq_devnet(true);
        h.spec.pq_v05_equivocation_policy = PqEquivocationPolicy {
            activation_block: Some(1),
            penalty: PqEquivocationPenalty::Exclude,
            retire_key: false,
        };
        let five: Vec<u8> = (0..5).flat_map(|i| mn(i).to_vec()).collect();
        for n in 1..2 * epoch {
            let header = Header {
                number: n,
                parent_hash: h.tip().hash,
                validators: if n == epoch {
                    five.clone().into()
                } else {
                    Bytes::new()
                },
                ..Header::default()
            };
            let hash = header.hash();
            if n == epoch {
                h.switches.push(Switch {
                    number: n,
                    hash,
                    round: n,
                    epoch: 1,
                });
            }
            h.blocks.push_back(Stored {
                hash,
                header,
                miner: mn(u8::try_from(n % 5).unwrap_or(0)),
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            });
        }
        let gap_block = 2 * epoch - gap;
        h.gaps.insert(
            gap_block,
            SnapshotV2 {
                number: gap_block,
                candidates: (0..5).map(mn).collect(),
            },
        );
        let keys = PqGap {
            member: None,
            hash: B256::ZERO,
            seal: BTreeMap::new(),
            vote: BTreeMap::new(),
            timeout: BTreeMap::new(),
        };
        for g in [gap_block - epoch, gap_block] {
            h.pq.by_gap.insert(g, keys.clone());
        }
        let parent = h.tip().header.clone();
        let header = Header {
            number: 2 * epoch,
            parent_hash: h.tip().hash,
            extra_data: ExtraFieldsV2 {
                round: 2 * epoch,
                quorum_cert: QuorumCert {
                    proposed_block_info: BlockInfo {
                        hash: h.tip().hash,
                        round: 2 * epoch - 1,
                        number: 2 * epoch - 1,
                    },
                    signatures: vec![],
                    gap_number: gap_block - epoch,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        for n in 0..2 * epoch {
            let hash = h.blocks[n as usize].hash;
            h.pq.eq_penalties.insert(n, (hash, vec![]));
        }
        let (before_mn, before_pen) = match h.context(&header, &parent, None) {
            Ok(Context::V2(c)) => (c.masternodes, c.penalties),
            other => panic!("{other:?}"),
        };
        let offender = (0..5)
            .map(mn)
            .find(|c| !before_pen.contains(c) && before_mn.contains(c))
            .unwrap();
        h.pq.eq_penalties
            .insert(parent.number, (parent.hash(), vec![offender]));
        let (after_mn, after_pen) = match h.context(&header, &parent, None) {
            Ok(Context::V2(c)) => (c.masternodes, c.penalties),
            other => panic!("{other:?}"),
        };
        assert!(
            after_pen.contains(&offender),
            "exclude-mode offender must be in the epoch-switch penalties"
        );
        assert!(
            !after_mn.contains(&offender),
            "exclude-mode offender must be removed from the epoch-switch masternode set"
        );
    }

    fn w(b: u8) -> WideBalance {
        WideBalance::from_be_bytes(&[b; 33])
    }

    /// a branch switch across blocks that changed balances above 2^256 restores them from the
    /// per-block undo, then the node takes the other branch; without the undo it is refused.
    #[test]
    fn a_reorg_across_wide_balances_restores_them() {
        let (a, b) = (Address::repeat_byte(0xa), Address::repeat_byte(0xb));
        let mut h = bare();
        push_on(&mut h, 0, vec![(a, Some(w(1)))]);
        push_on(&mut h, 0, vec![(a, Some(w(2))), (b, Some(w(3)))]);
        push_on(&mut h, 0, vec![(a, None), (b, Some(w(3)))]);
        assert_eq!(h.wide, BTreeMap::from([(b, w(3))]));

        // a one-block reorg
        let dropped = h.pop_to(2).unwrap();
        assert_eq!(dropped.len(), 1);
        assert_eq!(h.wide, BTreeMap::from([(a, w(2)), (b, w(3))]));
        push_on(&mut h, 1, vec![(a, Some(w(4)))]);
        assert_eq!(h.tip_number(), 3);
        assert_eq!(h.wide, BTreeMap::from([(a, w(4)), (b, w(3))]));
        push_on(&mut h, 1, vec![]);

        // deeper: back to before any wide account
        h.pop_to(1).unwrap();
        assert_eq!(h.wide, BTreeMap::from([(a, w(1))]));
        h.pop_to(0).unwrap();
        assert!(h.wide.is_empty());
        assert!(h.wide_undo.is_empty());

        // wide accounts held from a start, with no undo of the blocks below the first push
        let mut h = bare();
        push_on(&mut h, 0, vec![]);
        h.undo_from = None;
        h.wide.insert(a, w(9));
        push_on(&mut h, 0, vec![(a, Some(w(8)))]);
        assert_eq!(h.undo_from, Some(2));
        assert!(h.can_pop_to(1).is_ok(), "block 2 has its undo");
        let e = h.can_pop_to(0).unwrap_err();
        assert!(e.contains("no undo"), "{e}");
        h.pop_to(1).unwrap();
        assert_eq!(h.wide, BTreeMap::from([(a, w(9))]));
    }

    #[test]
    fn a_rebuilt_wide_undo_stops_at_the_first_block_it_cannot_read() {
        let a = Address::repeat_byte(1);
        let w = |n| {
            let mut be = [0u8; 33];
            be[0] = 1;
            be[32] = n;
            WideBalance::from_be_bytes(&be)
        };
        let row = |balance| {
            vec![(
                keccak256(a),
                Some(Account {
                    balance,
                    ..Account::default()
                }),
            )]
        };
        let built = |committed, pruned: u64, preimage: bool| {
            let mut h = bare();
            for _ in 0..4 {
                push_on(&mut h, 0, vec![]);
            }
            h.wide.insert(a, w(9));
            let walked = h.rebuild_wide_undo(
                committed,
                |n| match n {
                    _ if n == pruned => None,
                    4 => Some(row(w(8))),
                    3 => Some(vec![]),
                    _ => Some(row(w(7))),
                },
                |_| preimage.then_some(a),
            );
            (h, walked)
        };

        let (mut h, walked) = built(None, 0, true);
        assert_eq!((walked, h.undo_from, h.wide_unknown), (4, Some(1), false));
        h.pop_to(2).unwrap();
        assert_eq!(h.wide, BTreeMap::from([(a, w(8))]));
        h.pop_to(0).unwrap();
        assert_eq!(h.wide, BTreeMap::from([(a, w(7))]));

        let mut never = bare();
        for _ in 0..4 {
            push_on(&mut never, 0, vec![]);
        }
        never.undo_from = None;
        assert!(never.can_pop_to(0).is_ok(), "no wide balance was ever held");
        never.rebuild_wide_undo(None, |_| Some(vec![]), |_| None);
        assert!(!never.wide_unknown && never.wide.is_empty());
        assert!(never.can_pop_to(0).is_ok());

        let (h, walked) = built(Some(2), 0, true);
        assert_eq!((walked, h.undo_from, h.wide_unknown), (2, Some(3), false));

        let (mut h, walked) = built(None, 2, true);
        assert_eq!((walked, h.undo_from, h.wide_unknown), (2, Some(3), true));
        assert!(h.can_pop_to(2).is_ok());
        assert!(h.can_pop_to(1).unwrap_err().contains("no undo"));
        h.wide.clear();
        assert!(
            h.can_pop_to(1).is_err(),
            "nothing held does not make it safe"
        );

        let (_, walked) = built(None, 0, false);
        assert_eq!(walked, 4, "a held account needs no preimage");

        let mut gone = bare();
        push_on(&mut gone, 0, vec![]);
        assert_eq!(
            gone.rebuild_wide_undo(None, |_| Some(row(w(7))), |_| None),
            0
        );
        assert!(
            gone.wide_unknown && gone.can_pop_to(0).is_err(),
            "no preimage"
        );
    }

    /// CertiK XDC-30: `begin == end` at a switch block gives that block, not an empty list; the ends of a
    /// longer range are both included, a range below the first switch is empty.
    #[test]
    fn audit_xdc30_begin_equal_to_end_at_a_switch_block_returns_it() {
        let mut h = bare();
        let sw = [900u64, 1800, 2700, 3600];
        h.switches = sw
            .iter()
            .map(|&number| Switch {
                number,
                hash: B256::ZERO,
                round: 0,
                epoch: 0,
            })
            .collect();
        let run = |b, e| h.switch_numbers_between(b, e);
        assert_eq!(run(1800, 1800), vec![1800]);
        assert_eq!(run(1801, 1801), Vec::<u64>::new());
        assert_eq!(run(900, 3600), sw.to_vec());
        assert_eq!(run(901, 3599), vec![1800, 2700]);
        assert_eq!(run(0, 899), Vec::<u64>::new());
        assert_eq!(run(2700, 1800), Vec::<u64>::new(), "begin above end");
    }

    /// The penalty map must not alias `legacyOwnerBound` (slot 10), which `registerOwnerPQ`
    /// sets to `1` for a self-owned validator: `eq_read` must list only candidates whose
    /// reserved penalty flag (slot 1024) is set.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn register_owner_pq_legacy_bound_is_not_an_eq_read_penalty() {
        use alloy_primitives::keccak256;
        use xone_consensus::v2::pq_equivocation::penalty_slot;
        use xone_consensus::v2::pq_registry_a1::{mapping_address_slot, PQ_REGISTRY_A1_ADDRESS};
        use xone_state::system_contracts::validator_0x88;

        struct MapState(BTreeMap<(Address, B256), U256>);
        impl StateRead for MapState {
            fn account(&self, _: Address) -> Option<xone_state::Account> {
                None
            }
            fn storage(&self, address: Address, slot: B256) -> U256 {
                self.0.get(&(address, slot)).copied().unwrap_or(U256::ZERO)
            }
        }
        let word = |n: u64| B256::from(U256::from(n).to_be_bytes::<32>());
        let bound = Address::repeat_byte(0xa4); // registered its owner key, never equivocated
        let offender = Address::repeat_byte(0xb5); // recorded by a real exclude-mode penalty
        let mut st = MapState(BTreeMap::new());
        let v88 = validator_0x88::ADDRESS;
        st.0.insert((v88, word(8)), U256::from(2u64)); // candidates.length
        let base = keccak256(word(8));
        st.0.insert((v88, base), U256::from_be_slice(bound.as_slice()));
        st.0.insert(
            (
                v88,
                B256::from((U256::from_be_bytes(base.0) + U256::from(1u64)).to_be_bytes::<32>()),
            ),
            U256::from_be_slice(offender.as_slice()),
        );
        // registerOwnerPQ wrote legacyOwnerBound[bound] = true at slot 10.
        st.0.insert(
            (PQ_REGISTRY_A1_ADDRESS, mapping_address_slot(bound, 10)),
            U256::from(1u64),
        );
        let (_, _, who) = HistInner::eq_read(&st, 719, B256::repeat_byte(0x07));
        assert!(
            who.is_empty(),
            "a validator that only called registerOwnerPQ must not be read as penalised"
        );
        // A real penalty in the reserved slot is still read.
        st.0.insert(
            (PQ_REGISTRY_A1_ADDRESS, penalty_slot(offender)),
            U256::from(1u64),
        );
        let (_, _, who) = HistInner::eq_read(&st, 719, B256::repeat_byte(0x07));
        assert_eq!(who, vec![offender]);
    }
}
