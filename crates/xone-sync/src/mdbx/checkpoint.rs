//! Sparse archive state checkpoints: writes immutable `XCKP` state snapshots every
//! [`xone_db::segments::checkpoint::INTERVAL`] (4,096) finalized blocks under `static/history/`
//! and publishes them in one `Meta` manifest row (`hist_checkpoints`).
//!
//! Crash-safety follows ADR-005: stage to `<block>.ckpt.tmp`, fsync, rename to `<block>.ckpt`,
//! fsync the directory, read back and verify digest/frames, and only then update
//! `Meta/hist_checkpoints` in one MDBX transaction + `env.sync()`. Any crash before publication
//! leaves the manifest unchanged and the staged file ignored.

use std::cell::RefCell;
use std::sync::Arc;

use alloy_primitives::B256;
use xone_db::{
    mdbx::{Env, MdbxError, Rd, T},
    segments::{
        checkpoint::{self, CheckpointInfo, Checkpoints, CkptFile, Writer},
        OsFile, Probe, SegDir,
    },
};

use super::{
    be,
    history::{self, account_change, is_archive, storage_value},
    retire,
};
use crate::store::StoreError;

/// `Meta` row: the published [`Checkpoints`] manifest.
pub const CHECKPOINTS_KEY: &[u8] = b"hist_checkpoints";

/// Blocks below head kept before background checkpointing writes a new checkpoint.
pub const BACKGROUND_MARGIN: u64 = checkpoint::INTERVAL;

const EXPORT_PAGE: usize = 4096;

/// A built, verified checkpoint file waiting to be published in `Meta/hist_checkpoints`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub interval: u64,
    pub info: CheckpointInfo,
    pub canonical_hash: B256,
}

/// Next background checkpoint action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Idle,
    Export { interval: u64, block: u64 },
}

/// Summary of an offline [`build_all`] run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub written: u64,
    pub rows: u64,
    pub bytes: u64,
    pub latest: u64,
}

/// Read-only status of published checkpoints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub archive: bool,
    pub interval: u64,
    pub files: u64,
    pub bytes: u64,
    pub latest: u64,
}

fn db(e: MdbxError) -> StoreError {
    StoreError::Damaged(e.to_string())
}

fn seg(e: impl std::fmt::Display) -> StoreError {
    StoreError::Damaged(format!("history checkpoint: {e}"))
}

fn probe<D: SegDir>(dir: &D, point: &'static str) -> Result<(), StoreError> {
    match dir.probe(point) {
        None | Some(Probe::Full) => Ok(()),
        Some(_) => Err(seg(format!("stopped at {point}"))),
    }
}

/// Reads the published [`Checkpoints`] manifest from `Meta`, if any.
pub fn published(rd: &Rd<'_>) -> Result<Option<Checkpoints>, String> {
    let Some(row) = rd
        .get(T::Meta, CHECKPOINTS_KEY)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    Checkpoints::decode(&row)
        .map(Some)
        .ok_or_else(|| "bad history checkpoints manifest row".into())
}

/// Opens the nearest published checkpoint at or above block `n`, if one exists.
pub type OpenCheckpoint = (u64, Arc<CkptFile<OsFile>>);

/// Current head block from the chain manifest, if the row is present and decodes.
fn head_block(rd: &Rd<'_>) -> Result<Option<u64>, String> {
    let Some(row) = rd
        .get(T::Meta, xone_db::MANIFEST_KEY)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    Ok(xone_db::Manifest::decode(&row).ok().map(|m| m.head_number))
}

/// Whether the published checkpoint `info` still describes canonical state: its block is at or
/// below the head and the canonical index still holds that block. An unwind deletes the
/// canonical headers above the new head, so a checkpoint left above it fails this check.
fn checkpoint_is_canonical(
    rd: &Rd<'_>,
    head: Option<u64>,
    info: &CheckpointInfo,
) -> Result<bool, String> {
    if head.is_some_and(|h| info.block > h) {
        return Ok(false);
    }
    let canonical = rd
        .get(T::CanonicalHeaders, &be(info.block))
        .map_err(|e| e.to_string())?;
    Ok(canonical.is_some_and(|b| b.len() == 32))
}

pub fn nearest_checkpoint(rd: &Rd<'_>, n: u64) -> Result<Option<OpenCheckpoint>, String> {
    let Some(manifest) = published(rd)? else {
        return Ok(None);
    };
    // Backstop behind the unwind pruning: skip entries above the head or no longer canonical,
    // and take the next published checkpoint above those.
    let head = head_block(rd)?;
    let mut info = None;
    let mut from = n;
    while let Some(cand) = manifest.nearest_at_or_above(from) {
        if checkpoint_is_canonical(rd, head, cand)? {
            info = Some(cand);
            break;
        }
        let Some(next) = cand.block.checked_add(1) else {
            break;
        };
        from = next;
    }
    let Some(info) = info else {
        return Ok(None);
    };
    let store = rd.env_path().parent().ok_or("chain.mdbx has no parent")?;
    let file = checkpoint::open_at(store, info).map_err(|e| e.to_string())?;
    Ok(Some((info.block, file)))
}

/// Decides the next checkpoint to write on an archive datadir (at multiples of `interval` up to
/// the finalized/margin-bounded limit). Returns `Ok(None)` when the datadir is not an archive.
pub fn plan(env: &Env, interval: u64, margin: u64) -> Result<Option<Plan>, StoreError> {
    if interval == 0 {
        return Err(seg("checkpoint interval must be at least 1"));
    }
    let rd = env.read().map_err(db)?;
    if !is_archive(&rd) {
        return Ok(None);
    }
    let existing = match rd.get(T::Meta, CHECKPOINTS_KEY).map_err(db)? {
        Some(b) => Some(Checkpoints::decode(&b).ok_or_else(|| seg("bad checkpoints row"))?),
        None => None,
    };
    let interval = match &existing {
        Some(c) => {
            if c.interval != interval {
                return Err(seg(format!(
                    "checkpoint interval is {}, not {interval}",
                    c.interval
                )));
            }
            c.interval
        }
        None => interval,
    };
    let Some(limit) = retire::retire_limit(&rd, margin)? else {
        return Ok(Some(Plan::Idle));
    };
    let latest = existing
        .as_ref()
        .and_then(Checkpoints::latest)
        .map_or(0, |e| e.block);
    let next = latest.saturating_add(interval);
    if next > 0 && next <= limit {
        Ok(Some(Plan::Export {
            interval,
            block: next,
        }))
    } else {
        Ok(Some(Plan::Idle))
    }
}

fn check<D: SegDir>(dir: &D, info: &CheckpointInfo) -> Result<(), StoreError> {
    let name = checkpoint::path(info.block);
    let f = dir
        .open(&name)
        .map_err(seg)?
        .ok_or_else(|| seg(format!("{name} is missing")))?;
    checkpoint::verify(f, info).map_err(|e| seg(format!("{name}: {e}")))
}

/// Exports the state at canonical `block` into `static/history/<block>.ckpt`, synced and
/// verified, without holding the store write lock.
pub fn export_checkpoint<D: SegDir>(
    env: &Env,
    dir: &D,
    interval: u64,
    block: u64,
) -> Result<Built, StoreError> {
    if interval == 0 || block == 0 || !block.is_multiple_of(interval) {
        return Err(seg(format!(
            "checkpoint block {block} is not a positive multiple of {interval}"
        )));
    }
    let rd = env.read().map_err(db)?;
    if !is_archive(&rd) {
        return Err(seg("not an archive datadir"));
    }
    // The canonical hash is required: publication compares it again, and a checkpoint of a
    // block that is not canonical is never exported.
    let canonical_hash = rd
        .get(T::CanonicalHeaders, &be(block))
        .map_err(db)?
        .and_then(|b| B256::try_from(b.as_slice()).ok())
        .ok_or_else(|| seg(format!("block {block} has no canonical header")))?;
    let state_root = history::root_at(&rd, block)?;
    let name = checkpoint::path(block);
    let tmp = format!("{name}.tmp");
    let mut w = Writer::new(dir.create(&tmp).map_err(seg)?, block, state_root).map_err(seg)?;
    let err = RefCell::new(None);
    for (k, v) in history::rows_at_raw(
        &rd,
        T::AccountHistory,
        T::HashedAccounts,
        block,
        32,
        &[],
        EXPORT_PAGE,
        &err,
        |v| Ok(account_change(v)?.map(<[u8]>::to_vec)),
    ) {
        w.push(0, &k, &v).map_err(seg)?;
    }
    if let Some(e) = err.borrow_mut().take() {
        return Err(e);
    }
    for (k, v) in history::rows_at_raw(
        &rd,
        T::StorageHistory,
        T::HashedStorages,
        block,
        64,
        &[],
        EXPORT_PAGE,
        &err,
        |v| {
            storage_value(v)?;
            Ok(Some(v.to_vec()).filter(|v| v.iter().any(|b| *b != 0)))
        },
    ) {
        w.push(1, &k, &v).map_err(seg)?;
    }
    if let Some(e) = err.borrow_mut().take() {
        return Err(e);
    }
    probe(dir, "checkpoint.staged")?;
    let info = w.finish().map_err(seg)?;
    probe(dir, "checkpoint.synced")?;
    dir.rename(&tmp, &name).map_err(seg)?;
    dir.sync(checkpoint::DIR).map_err(seg)?;
    probe(dir, "checkpoint.durable")?;
    check(dir, &info)?;
    Ok(Built {
        interval,
        info,
        canonical_hash,
    })
}

/// Reason a publication is refused when the checkpoint block is no longer canonical.
pub const CANONICAL_CHANGED: &str = "canonical hash at checkpoint block changed before publication";

/// Whether `e` is the benign refusal of [`publish_built`] after a reorg or unwind raced the
/// export. The next plan runs against the new canonical chain.
#[must_use]
pub fn is_canonical_race(e: &StoreError) -> bool {
    matches!(e, StoreError::Damaged(m) if m.ends_with(CANONICAL_CHANGED))
}

/// Removes every published checkpoint above `new_head` from `Meta/hist_checkpoints`, inside the
/// caller's unwind transaction. Returns the removed block numbers, whose `.ckpt` files the
/// caller unlinks after the transaction commits.
pub fn prune_above(tx: &xone_db::mdbx::Wr<'_>, new_head: u64) -> Result<Vec<u64>, MdbxError> {
    let Some(row) = tx.get(T::Meta, CHECKPOINTS_KEY)? else {
        return Ok(Vec::new());
    };
    let Some(mut manifest) = Checkpoints::decode(&row) else {
        // A damaged row is left for `check-db` to report; the unwind itself does not depend on it.
        return Ok(Vec::new());
    };
    let keep = manifest.entries.partition_point(|e| e.block <= new_head);
    if keep == manifest.entries.len() {
        return Ok(Vec::new());
    }
    let removed: Vec<u64> = manifest.entries[keep..].iter().map(|e| e.block).collect();
    manifest.entries.truncate(keep);
    if manifest.entries.is_empty() {
        tx.del(T::Meta, CHECKPOINTS_KEY)?;
    } else {
        tx.put(T::Meta, CHECKPOINTS_KEY, &manifest.encode())?;
    }
    Ok(removed)
}

/// Unlinks the `.ckpt` files of checkpoints that [`prune_above`] removed. Best effort: a file
/// left behind is unindexed, and reads never open an unindexed file.
pub fn remove_files<D: SegDir>(dir: &D, blocks: &[u64]) {
    for &b in blocks {
        let _ = dir.remove(&checkpoint::path(b));
    }
    if !blocks.is_empty() {
        let _ = dir.sync(checkpoint::DIR);
    }
}

/// Publishes a previously exported [`Built`] checkpoint in `Meta/hist_checkpoints`.
/// Returns `Ok(true)` if newly published, `Ok(false)` if already published identically.
pub fn publish_built<D: SegDir>(env: &Env, dir: &D, built: &Built) -> Result<bool, StoreError> {
    check(dir, &built.info)?;
    let tx = env.write().map_err(db)?;
    if tx.get(T::Meta, super::GCMODE_KEY).map_err(db)?.as_deref() != Some(b"archive") {
        return Err(seg("not an archive datadir"));
    }
    let have = tx
        .get(T::CanonicalHeaders, &be(built.info.block))
        .map_err(db)?
        .and_then(|b| B256::try_from(b.as_slice()).ok());
    if have != Some(built.canonical_hash) {
        return Err(seg(CANONICAL_CHANGED));
    }
    let mut manifest = match tx.get(T::Meta, CHECKPOINTS_KEY).map_err(db)? {
        Some(b) => Checkpoints::decode(&b).ok_or_else(|| seg("bad checkpoints row"))?,
        None => Checkpoints {
            interval: built.interval,
            entries: Vec::new(),
        },
    };
    if manifest.interval != built.interval {
        return Err(seg(format!(
            "checkpoint interval is {}, not {}",
            manifest.interval, built.interval
        )));
    }
    let added = manifest.insert(built.info).map_err(seg)?;
    if added {
        tx.put(T::Meta, CHECKPOINTS_KEY, &manifest.encode())
            .map_err(db)?;
        tx.commit().map_err(db)?;
        env.sync().map_err(db)?;
    }
    Ok(added)
}

/// Offline/migration helper: writes and publishes every checkpoint at multiples of `interval`
/// up to `limit` that is not yet in `Meta/hist_checkpoints`.
pub fn build_all<D: SegDir>(
    env: &Env,
    dir: &D,
    interval: u64,
    limit: u64,
) -> Result<Report, StoreError> {
    if interval == 0 {
        return Err(seg("checkpoint interval must be at least 1"));
    }
    let existing = {
        let rd = env.read().map_err(db)?;
        if !is_archive(&rd) {
            return Err(seg("not an archive datadir"));
        }
        match rd.get(T::Meta, CHECKPOINTS_KEY).map_err(db)? {
            Some(b) => Some(Checkpoints::decode(&b).ok_or_else(|| seg("bad checkpoints row"))?),
            None => None,
        }
    };
    if let Some(c) = &existing {
        if c.interval != interval {
            return Err(seg(format!(
                "checkpoint interval is {}, not {interval}",
                c.interval
            )));
        }
        for info in &c.entries {
            check(dir, info)?;
        }
    }
    let mut latest = existing
        .as_ref()
        .and_then(Checkpoints::latest)
        .map_or(0, |e| e.block);
    let mut report = Report {
        latest,
        ..Report::default()
    };
    while let Some(next) = latest.checked_add(interval).filter(|&b| b <= limit) {
        let built = export_checkpoint(env, dir, interval, next)?;
        if publish_built(env, dir, &built)? {
            report.written += 1;
            report.rows += built.info.rows[0] + built.info.rows[1];
            report.bytes += built.info.len;
        }
        latest = next;
        report.latest = latest;
    }
    Ok(report)
}

/// Read-only status of published checkpoints.
pub fn status(env: &Env, default_interval: u64) -> Result<Status, StoreError> {
    let rd = env.read().map_err(db)?;
    let archive = is_archive(&rd);
    let manifest = match rd.get(T::Meta, CHECKPOINTS_KEY).map_err(db)? {
        Some(b) => Some(Checkpoints::decode(&b).ok_or_else(|| seg("bad checkpoints row"))?),
        None => None,
    };
    Ok(Status {
        archive,
        interval: manifest.as_ref().map_or(default_interval, |c| c.interval),
        files: manifest
            .as_ref()
            .map_or(0, |c| u64::try_from(c.entries.len()).unwrap_or(u64::MAX)),
        bytes: manifest
            .as_ref()
            .map_or(0, |c| c.entries.iter().map(|e| e.len).sum()),
        latest: manifest
            .as_ref()
            .and_then(Checkpoints::latest)
            .map_or(0, |e| e.block),
    })
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io};

    use alloy_primitives::{keccak256, Address, B256, U256};
    use xone_db::{
        segments::{
            checkpoint::{CheckpointInfo, Checkpoints, INTERVAL},
            OsDir, OsFile,
        },
        Manifest, Segment, SegmentEntry, MANIFEST_KEY,
    };
    use xone_state::{Account, StateRead};

    use super::*;
    use crate::mdbx::{
        histidx,
        history::{replay_span, root_at_paged, rows_after, HistState},
        slotcs, GCMODE_KEY,
    };

    struct Stop {
        dir: OsDir,
        at: &'static str,
        skip: Cell<u32>,
    }

    impl SegDir for Stop {
        type File = OsFile;
        fn create(&self, name: &str) -> io::Result<OsFile> {
            self.dir.create(name)
        }
        fn open(&self, name: &str) -> io::Result<Option<OsFile>> {
            self.dir.open(name)
        }
        fn list(&self, d: &str) -> io::Result<Vec<String>> {
            self.dir.list(d)
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.dir.rename(from, to)
        }
        fn remove(&self, name: &str) -> io::Result<()> {
            self.dir.remove(name)
        }
        fn sync(&self, d: &str) -> io::Result<()> {
            self.dir.sync(d)
        }
        fn boot_id(&self) -> String {
            self.dir.boot_id()
        }
        fn probe(&self, point: &'static str) -> Option<Probe> {
            if point != self.at {
                return None;
            }
            let left = self.skip.get();
            self.skip.set(left.saturating_sub(1));
            (left == 0).then_some(Probe::Crash)
        }
    }

    const HEAD: u64 = 40;
    const ACCOUNTS: u8 = 7;

    fn addr(i: u8) -> Address {
        Address::repeat_byte(i)
    }

    fn acc(n: u64) -> Vec<u8> {
        Account {
            nonce: n,
            balance: U256::from(n).into(),
            ..Account::default()
        }
        .rlp()
    }

    fn archive_at() -> (tempfile::TempDir, OsDir, Env) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dir = OsDir::open(root).unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&root.join("chain.mdbx"), &names).unwrap();
        let tx = env.write().unwrap();
        tx.put(T::Meta, GCMODE_KEY, b"archive").unwrap();
        histidx::mark_published(&tx).unwrap();
        for n in 1..=HEAD {
            tx.put(T::CanonicalHeaders, &be(n), keccak256(be(n)).as_slice())
                .unwrap();
            for i in (1..ACCOUNTS).filter(|i| n % u64::from(*i) == 0) {
                let ha = keccak256(addr(i));
                let hs = keccak256(B256::repeat_byte(i));
                let prior = match tx.get(T::HashedAccounts, ha.as_slice()).unwrap() {
                    Some(r) => [&[1][..], &r].concat(),
                    None => vec![0],
                };
                tx.put(
                    T::AccountChangeSets,
                    &[&be(n)[..], &ha[..]].concat(),
                    &prior,
                )
                .unwrap();
                histidx::append_height(&tx, T::AccountHistIdx, ha.as_slice(), n).unwrap();
                let key = [ha.as_slice(), hs.as_slice()].concat();
                let slot = tx
                    .get(T::HashedStorages, &key)
                    .unwrap()
                    .unwrap_or_else(|| vec![0]);
                tx.put(slotcs::TABLE, &slotcs::key(n, &ha, &hs), &slot)
                    .unwrap();
                histidx::append_height(&tx, T::StorageHistIdx, &key, n).unwrap();
                if n % 5 == 0 {
                    tx.del(T::HashedAccounts, ha.as_slice()).unwrap();
                    tx.del(T::HashedStorages, &key).unwrap();
                } else {
                    tx.put(
                        T::HashedAccounts,
                        ha.as_slice(),
                        &acc(n * 10 + u64::from(i)),
                    )
                    .unwrap();
                    let v = U256::from(n * 100 + u64::from(i)).to_be_bytes::<32>();
                    let trim = v.iter().position(|b| *b != 0).unwrap_or(32);
                    tx.put(T::HashedStorages, &key, &v[trim..]).unwrap();
                }
            }
        }
        let seg = |segment| SegmentEntry {
            segment,
            first_block: 0,
            last_block: HEAD,
            len: 0,
            tail_digest: B256::ZERO,
        };
        let m = Manifest {
            generation: 1,
            head_number: HEAD,
            head_hash: keccak256(be(HEAD)),
            entries: [
                seg(Segment::Headers),
                seg(Segment::Bodies),
                seg(Segment::Receipts),
            ],
        };
        tx.put(T::Meta, MANIFEST_KEY, &m.encode()).unwrap();
        tx.commit().unwrap();
        (tmp, dir, env)
    }

    type Snapshot = (
        Vec<Option<Account>>,
        Vec<U256>,
        B256,
        crate::store::StateRows,
    );

    fn capture(env: &Env, n: u64) -> Snapshot {
        let rd = env.read().unwrap();
        let s = HistState::new(&rd, n);
        let accts = (1..ACCOUNTS).map(|i| s.account(addr(i))).collect();
        let slots = (1..ACCOUNTS)
            .map(|i| s.storage(addr(i), B256::repeat_byte(i)))
            .collect();
        assert_eq!(s.failed(), None, "HistState failed at block {n}");
        let root = root_at_paged(&rd, n, 2).unwrap();
        let rows = rows_after(&rd, n).unwrap();
        (accts, slots, root, rows)
    }

    #[test]
    fn checkpoints_match_baseline_across_all_blocks_and_bound_replay() {
        let (_tmp, dir, env) = archive_at();
        let baseline: Vec<Snapshot> = (0..=HEAD).map(|n| capture(&env, n)).collect();

        let rep = build_all(&env, &dir, 8, HEAD).unwrap();
        assert_eq!(rep.written, 5);
        assert_eq!(rep.latest, 40);

        let rd = env.read().unwrap();
        for n in 0..=HEAD {
            let span = replay_span(&rd, n, HEAD).unwrap();
            assert!(span <= 8, "block {n} span {span} exceeded 8");
            if n > 0 && n % 8 == 0 {
                assert_eq!(span, 0);
            }
        }
        drop(rd);

        for (n, want) in (0u64..).zip(&baseline) {
            let got = capture(&env, n);
            assert_eq!(&got, want, "mismatch at block {n} after checkpoints");
        }

        // Also verify exact parity when retired .hist files cross checkpoint boundaries.
        retire::retire(&env, &dir, 10, 30).unwrap();
        for (n, want) in (0u64..).zip(&baseline) {
            let got = capture(&env, n);
            assert_eq!(
                &got, want,
                "mismatch at block {n} after retire + checkpoints"
            );
        }
    }

    #[test]
    fn checkpoint_read_isolates_from_corrupted_head_and_diffs_above_checkpoint() {
        let (_tmp, dir, env) = archive_at();
        let baseline: Vec<Snapshot> = (0..=16).map(|n| capture(&env, n)).collect();

        let rep = build_all(&env, &dir, 8, 24).unwrap();
        assert_eq!(rep.written, 3);

        // Wipe head flat state and delete changesets above block 16: reads for blocks 0..=16
        // MUST still succeed from checkpoints 8 and 16 + reverse diffs in (n, C].
        let tx = env.write().unwrap();
        for i in 1..ACCOUNTS {
            let ha = keccak256(addr(i));
            let hs = keccak256(B256::repeat_byte(i));
            let key = [ha.as_slice(), hs.as_slice()].concat();
            tx.del(T::HashedAccounts, ha.as_slice()).unwrap();
            tx.del(T::HashedStorages, &key).unwrap();
            for n in 17..=HEAD {
                tx.del(T::AccountChangeSets, &[&be(n)[..], &ha[..]].concat())
                    .unwrap();
                tx.del(slotcs::TABLE, &slotcs::key(n, &ha, &hs)).unwrap();
            }
        }
        tx.commit().unwrap();

        for (n, want) in (0u64..).zip(&baseline) {
            let got = capture(&env, n);
            assert_eq!(
                &got, want,
                "block {n} did not stay isolated to checkpoint + bounded diffs"
            );
        }
    }

    #[test]
    fn background_plan_export_publish_and_crash_safety() {
        let (_tmp, dir, env) = archive_at();
        let baseline: Vec<Snapshot> = (0..=HEAD).map(|n| capture(&env, n)).collect();

        for point in [
            "checkpoint.staged",
            "checkpoint.synced",
            "checkpoint.durable",
        ] {
            let stop = Stop {
                dir: dir.clone(),
                at: point,
                skip: Cell::new(0),
            };
            assert!(export_checkpoint(&env, &stop, 8, 8).is_err());
            let rd = env.read().unwrap();
            assert!(published(&rd).unwrap().is_none());
        }

        let p = plan(&env, 8, 8).unwrap().unwrap();
        assert_eq!(
            p,
            Plan::Export {
                interval: 8,
                block: 8
            }
        );
        let built = export_checkpoint(&env, &dir, 8, 8).unwrap();
        assert!(publish_built(&env, &dir, &built).unwrap());
        assert!(!publish_built(&env, &dir, &built).unwrap());

        let st = status(&env, 8).unwrap();
        assert!(st.archive);
        assert_eq!(st.files, 1);
        assert_eq!(st.latest, 8);

        for (n, want) in (0u64..).zip(&baseline) {
            assert_eq!(&capture(&env, n), want);
        }
    }

    #[test]
    fn corrupt_published_checkpoint_is_an_error() {
        let (tmp, dir, env) = archive_at();
        build_all(&env, &dir, 8, 16).unwrap();

        let p = tmp.path().join(checkpoint::path(8));
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[55] ^= 0xff;
        std::fs::write(&p, bytes).unwrap();

        let rd = env.read().unwrap();
        let s = HistState::new(&rd, 8);
        let _ = s.account(addr(1));
        assert!(s.failed().is_some());
        assert!(root_at_paged(&rd, 4, 2).is_err());
    }

    #[test]
    fn replay_span_bounded_at_4096_blocks_across_multi_checkpoint_archive() {
        let (_tmp, _dir, env) = archive_at();
        let mut manifest = Checkpoints {
            interval: INTERVAL,
            entries: Vec::new(),
        };
        for k in 1..=4u8 {
            manifest
                .insert(CheckpointInfo {
                    block: u64::from(k) * INTERVAL,
                    state_root: B256::repeat_byte(k),
                    len: 64,
                    rows: [1, 1],
                    digest: B256::repeat_byte(k + 10),
                })
                .unwrap();
        }
        let tx = env.write().unwrap();
        tx.put(T::Meta, CHECKPOINTS_KEY, &manifest.encode())
            .unwrap();
        tx.commit().unwrap();

        let rd = env.read().unwrap();
        for n in 0..=(4 * INTERVAL) {
            let span = replay_span(&rd, n, 4 * INTERVAL).unwrap();
            assert!(span <= INTERVAL, "block {n} span {span} > {INTERVAL}");
            if n > 0 && n % INTERVAL == 0 {
                assert_eq!(span, 0);
            }
        }
    }
    /// Replays what an unwind to `to` writes: every block above `to` is reverted, its canonical
    /// header is deleted, and the manifest head moves down. Then the unwind's checkpoint pruning.
    fn unwind_fixture_to(env: &Env, to: u64) -> Vec<u64> {
        let tx = env.write().unwrap();
        for k in (to + 1..=HEAD).rev() {
            super::super::revert_block(&tx, k).unwrap();
            tx.del(T::CanonicalHeaders, &be(k)).unwrap();
        }
        let mut m = Manifest::decode(&tx.get(T::Meta, MANIFEST_KEY).unwrap().unwrap()).unwrap();
        m.head_number = to;
        m.head_hash = keccak256(be(to));
        tx.put(T::Meta, MANIFEST_KEY, &m.encode()).unwrap();
        let removed = prune_above(&tx, to).unwrap();
        tx.commit().unwrap();
        removed
    }

    fn manifest_blocks(env: &Env) -> Vec<u64> {
        let rd = env.read().unwrap();
        match published(&rd).unwrap() {
            Some(c) => c.entries.iter().map(|e| e.block).collect(),
            None => Vec::new(),
        }
    }

    #[test]
    fn unwind_past_published_checkpoint_prunes_manifest_and_preserves_historical_reads() {
        let (tmp, dir, env) = archive_at();
        let baseline: Vec<Snapshot> = (0..=HEAD).map(|n| capture(&env, n)).collect();
        let rep = build_all(&env, &dir, 8, 32).unwrap();
        assert_eq!(rep.written, 4);
        assert_eq!(manifest_blocks(&env), vec![8, 16, 24, 32]);

        let removed = unwind_fixture_to(&env, 20);
        remove_files(&dir, &removed);
        assert_eq!(removed, vec![24, 32]);
        assert_eq!(manifest_blocks(&env), vec![8, 16]);
        for b in [24, 32] {
            assert!(!tmp.path().join(checkpoint::path(b)).exists());
        }
        for b in [8, 16] {
            assert!(tmp.path().join(checkpoint::path(b)).exists());
        }

        // Blocks 18, 19 and 20 sat under checkpoint 24, which described the abandoned fork.
        // Block 20 deleted accounts 1, 2 and 4, which checkpoint 24 held.
        for (n, want) in (0u64..=20).zip(&baseline) {
            let got = capture(&env, n);
            assert_eq!(&got, want, "mismatch at block {n} after unwind to 20");
        }
        let rd = env.read().unwrap();
        let s = HistState::new(&rd, 20);
        for i in [1u8, 2, 4] {
            assert_eq!(
                s.account(addr(i)),
                None,
                "account {i} was deleted at block 20"
            );
        }
        assert_eq!(s.failed(), None);
    }

    #[test]
    fn nearest_checkpoint_skips_entries_above_head_or_not_canonical() {
        let (_tmp, dir, env) = archive_at();
        build_all(&env, &dir, 8, 32).unwrap();
        // Leave the stale entries in place, as a datadir unwound without pruning would.
        let tx = env.write().unwrap();
        for k in (21..=HEAD).rev() {
            super::super::revert_block(&tx, k).unwrap();
            tx.del(T::CanonicalHeaders, &be(k)).unwrap();
        }
        let mut m = Manifest::decode(&tx.get(T::Meta, MANIFEST_KEY).unwrap().unwrap()).unwrap();
        m.head_number = 20;
        tx.put(T::Meta, MANIFEST_KEY, &m.encode()).unwrap();
        tx.commit().unwrap();
        assert_eq!(manifest_blocks(&env), vec![8, 16, 24, 32]);

        let rd = env.read().unwrap();
        for n in 0..=16 {
            let want = if n <= 8 { 8 } else { 16 };
            assert_eq!(
                nearest_checkpoint(&rd, n).unwrap().map(|(b, _)| b),
                Some(want)
            );
        }
        for n in 17..=20 {
            assert_eq!(
                nearest_checkpoint(&rd, n).unwrap().map(|(b, _)| b),
                None,
                "block {n} must not read checkpoint 24 above the head"
            );
        }
    }

    #[test]
    fn export_refuses_a_block_without_a_canonical_header() {
        let (_tmp, dir, env) = archive_at();
        let tx = env.write().unwrap();
        tx.del(T::CanonicalHeaders, &be(8)).unwrap();
        tx.commit().unwrap();
        let err = export_checkpoint(&env, &dir, 8, 8).unwrap_err();
        assert!(err.to_string().contains("no canonical header"), "{err}");

        let (_tmp, dir, env) = archive_at();
        let mut built = export_checkpoint(&env, &dir, 8, 8).unwrap();
        built.canonical_hash = B256::repeat_byte(0xee);
        let err = publish_built(&env, &dir, &built).unwrap_err();
        assert!(is_canonical_race(&err), "{err}");
    }
}
