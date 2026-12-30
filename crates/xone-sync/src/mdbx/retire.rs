//! `xone db retire-history`: moves finalized archive changesets and change heights out of
//! `chain.mdbx` into one immutable file per epoch ([`xone_db::segments::history`]).
//!
//! The order of an epoch is ADR-005's: write and sync the file under a temporary name, rename it,
//! sync the directory, read it back, publish it in the `Meta` row, and only then delete its rows,
//! in batches. A stop before the publication leaves the rows and an ignored file; a stop after it
//! leaves rows that readers no longer use and that the next run deletes.

use std::collections::BTreeSet;

use xone_db::{
    mdbx::{Env, MdbxError, Rd, T},
    segments::{
        history::{self, FileInfo, Retired, Writer},
        Probe, SegDir,
    },
    Manifest, MANIFEST_KEY,
};

use super::{
    be, be_u64,
    codec::dec_link,
    histidx,
    history::{account_change, spill_changes, storage_value, RETIRED_KEY},
    slotcs, COMMITTED_KEY, FINALIZED_KEY, GCMODE_KEY,
};
use crate::store::StoreError;

/// Changeset rows deleted in one write transaction.
const PRUNE_BATCH: usize = 4096;
/// Records sorted in memory at once while an epoch is exported.
const SORT_PAGE: usize = 1 << 16;

/// The changeset table, index table, key length of each file section.
const SECTIONS: [(T, T, usize); 2] = [
    (T::AccountChangeSets, T::AccountHistIdx, 32),
    (slotcs::TABLE, T::StorageHistIdx, 64),
];

/// What one [`retire`] run did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Epochs published by this run, their records and file bytes.
    pub epochs: u64,
    pub records: u64,
    pub bytes: u64,
    /// Changeset rows deleted, including those a stopped run had left.
    pub pruned: u64,
    /// Blocks `0..end` are retired.
    pub end: u64,
}

fn db(e: MdbxError) -> StoreError {
    StoreError::Damaged(e.to_string())
}

fn seg(e: impl std::fmt::Display) -> StoreError {
    StoreError::Damaged(format!("history retirement: {e}"))
}

fn probe<D: SegDir>(dir: &D, point: &'static str) -> Result<(), StoreError> {
    match dir.probe(point) {
        None | Some(Probe::Full) => Ok(()),
        Some(_) => Err(seg(format!("stopped at {point}"))),
    }
}

/// The highest block that may retire: `margin` below the head, and not above the consensus
/// client's finalized block or the committed block where there is one. `None`: nothing may.
pub fn retire_limit(rd: &Rd<'_>, margin: u64) -> Result<Option<u64>, StoreError> {
    let row = |k: &[u8]| rd.get(T::Meta, k).map_err(db);
    let head = row(MANIFEST_KEY)?
        .and_then(|b| Manifest::decode(&b).ok())
        .ok_or_else(|| seg("no manifest in chain.mdbx"))?
        .head_number;
    let Some(mut limit) = head.checked_sub(margin) else {
        return Ok(None);
    };
    if let Some(b) = row(COMMITTED_KEY)? {
        limit = limit.min(dec_link(&b).ok_or_else(|| seg("bad committed row"))?.number);
    }
    if let Some(hash) = row(FINALIZED_KEY)? {
        let n = rd
            .get(T::HeaderNumbers, &hash)
            .map_err(db)?
            .and_then(|b| be_u64(&b));
        // the zero hash before the first finalization names no block
        limit = limit.min(n.unwrap_or(0));
    }
    Ok(Some(limit))
}

/// Retires every whole epoch of `width` blocks at or below block `limit`, after deleting the rows
/// a stopped run left. `dir` is the datadir of `env`; no node may have it open. A datadir that
/// has retired keeps its first width.
pub fn retire<D: SegDir>(env: &Env, dir: &D, width: u64, limit: u64) -> Result<Report, StoreError> {
    let mut retired = {
        let rd = env.read().map_err(db)?;
        if rd.get(T::Meta, GCMODE_KEY).map_err(db)?.as_deref() != Some(b"archive")
            || !histidx::published(&rd)
        {
            return Err(seg("not an archive datadir with a published history index"));
        }
        match rd.get(T::Meta, RETIRED_KEY).map_err(db)? {
            Some(b) => Retired::decode(&b).ok_or_else(|| seg("bad retirement row"))?,
            None => Retired {
                width,
                ..Retired::default()
            },
        }
    };
    if width == 0 || retired.width != width {
        return Err(seg(format!(
            "the epoch width is {}, not {width}",
            retired.width
        )));
    }
    // a datadir retired before the marker was raised takes it now, before anything is pruned
    if !retired.files.is_empty() {
        let tx = env.write().map_err(db)?;
        mark_retired_schema(&tx)?;
        tx.commit().map_err(db)?;
    }
    // rows are deleted only for files that read back as published
    for (i, info) in (0u64..).zip(&retired.files) {
        check(dir, i * width, info)?;
    }
    let mut report = Report {
        pruned: prune(env, dir, retired.end)?,
        ..Report::default()
    };
    while let Some(end) = retired
        .end
        .checked_add(width)
        .filter(|end| end - 1 <= limit)
    {
        let info = export(env, dir, retired.end, end)?;
        probe(dir, "history.durable")?;
        check(dir, retired.end, &info)?;
        retired.files.push(info);
        retired.end = end;
        let tx = env.write().map_err(db)?;
        tx.put(T::Meta, RETIRED_KEY, &retired.encode())
            .map_err(db)?;
        // the same transaction marks the datadir too new for a build that reads up to schema 6
        mark_retired_schema(&tx)?;
        tx.commit().map_err(db)?;
        env.sync().map_err(db)?;
        probe(dir, "history.published")?;
        report.pruned += prune(env, dir, end)?;
        report.epochs += 1;
        report.records += info.rows[0] + info.rows[1];
        report.bytes += info.len;
    }
    report.end = retired.end;
    Ok(report)
}

/// Raises the `schema` marker of a datadir that has retired to [`super::SCHEMA_RETIRED`]. An
/// absent marker (a version 1 datadir) is raised too; a malformed one, or one already at or above
/// it, is left as it is.
fn mark_retired_schema(tx: &xone_db::mdbx::Wr<'_>) -> Result<(), StoreError> {
    let row = tx.get(T::Meta, super::SCHEMA_KEY).map_err(db)?;
    let raise = match &row {
        None => true,
        Some(b) => <[u8; 8]>::try_from(b.as_slice())
            .is_ok_and(|a| u64::from_le_bytes(a) < super::SCHEMA_RETIRED),
    };
    if raise {
        tracing::warn!(
            "storage: raising the schema marker to 7 (archive history retired); a build that reads up to schema 6 refuses this datadir from now on"
        );
        tx.put(
            T::Meta,
            super::SCHEMA_KEY,
            &super::SCHEMA_RETIRED.to_le_bytes(),
        )
        .map_err(db)?;
    }
    Ok(())
}

fn check<D: SegDir>(dir: &D, first: u64, info: &FileInfo) -> Result<(), StoreError> {
    let name = history::path(first);
    let f = dir
        .open(&name)
        .map_err(seg)?
        .ok_or_else(|| seg(format!("{name} is missing")))?;
    history::verify(f, info).map_err(|e| seg(format!("{name}: {e}")))
}

/// Writes the file of blocks `first..end`, durable under its final name.
fn export<D: SegDir>(env: &Env, dir: &D, first: u64, end: u64) -> Result<FileInfo, StoreError> {
    let name = history::path(first);
    let tmp = format!("{name}.tmp");
    let mut w = Writer::new(dir.create(&tmp).map_err(seg)?, first, end).map_err(seg)?;
    let rd = env.read().map_err(db)?;
    let err = std::cell::RefCell::new(None);
    for (section, (sets, _, key_len)) in SECTIONS.into_iter().enumerate() {
        // a damaged value stops the export before anything is published
        let checked = |v: &[u8]| {
            if section == 0 {
                account_change(v)?;
            } else {
                storage_value(v)?;
            }
            Ok(Some(v.to_vec()))
        };
        for r in spill_changes(&rd, sets, (first, end), key_len, SORT_PAGE, &err, checked)? {
            w.push(section, &r.key, r.block, r.val.as_deref().unwrap_or(&[]))
                .map_err(seg)?;
        }
        if let Some(e) = err.borrow_mut().take() {
            return Err(e);
        }
    }
    probe(dir, "history.staged")?;
    let info = w.finish().map_err(seg)?;
    probe(dir, "history.synced")?;
    dir.rename(&tmp, &name).map_err(seg)?;
    probe(dir, "history.renamed")?;
    dir.sync(history::DIR).map_err(seg)?;
    Ok(info)
}

/// Deletes the changeset rows below `end` and their index heights, one transaction a batch: a row
/// and its height go together, so a stop between batches leaves no index without its row.
fn prune<D: SegDir>(env: &Env, dir: &D, end: u64) -> Result<u64, StoreError> {
    prune_batches(env, dir, end, usize::MAX).map(|(n, _)| n)
}

/// [`prune`], stopping after `max_batches` delete transactions. The flag says no row is left.
fn prune_batches<D: SegDir>(
    env: &Env,
    dir: &D,
    end: u64,
    max_batches: usize,
) -> Result<(u64, bool), StoreError> {
    let mut pruned = 0;
    let mut batches = 0;
    for (sets, idx, key_len) in SECTIONS {
        loop {
            let tx = env.write().map_err(db)?;
            let rows = tx
                .range_limit(sets, &[], Some(&be(end)), PRUNE_BATCH)
                .map_err(db)?;
            if rows.is_empty() {
                break;
            }
            if batches == max_batches {
                env.sync().map_err(db)?;
                return Ok((pruned, false));
            }
            batches += 1;
            let mut keys = BTreeSet::new();
            for (k, _) in &rows {
                if k.len() != key_len + 8 {
                    return Err(seg(format!("{} key of {} bytes", sets.name(), k.len())));
                }
                tx.del(sets, k).map_err(db)?;
                keys.insert(&k[8..]);
            }
            for key in keys {
                histidx::trim_below(&tx, idx, key, end).map_err(db)?;
            }
            tx.commit().map_err(db)?;
            pruned += u64::try_from(rows.len()).unwrap_or(u64::MAX);
            probe(dir, "history.pruning")?;
        }
    }
    env.sync().map_err(db)?;
    Ok((pruned, true))
}

/// Blocks below the head that background retirement leaves in `chain.mdbx`: the default margin of
/// `xone db retire-history`.
pub const BACKGROUND_MARGIN: u64 = 90_000;
/// Delete transactions one background step spends on the rows of published epochs.
pub const PRUNE_BATCHES_PER_STEP: usize = 4;

/// What the background step does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    /// Not an archive datadir, or nothing finalized to retire and no rows left to delete.
    Idle,
    /// Published epochs still have rows in `chain.mdbx`: delete them, in batches.
    Prune { end: u64 },
    /// The epoch `first..end` is finalized and not yet retired: write its file off the store lock.
    Export { first: u64, end: u64, width: u64 },
}

/// An epoch file written and synced under its final name, not yet published.
#[derive(Clone, Copy, Debug)]
pub struct Built {
    pub first: u64,
    pub end: u64,
    pub info: FileInfo,
}

/// Retirement state of a datadir, for `xone db retire-history --status`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub archive: bool,
    /// Blocks per epoch file; the default before the first retirement.
    pub width: u64,
    /// Blocks `0..end` are retired.
    pub end: u64,
    pub files: usize,
    pub bytes: u64,
    /// Changeset rows below `end` still in `chain.mdbx`: a stopped run left them.
    pub rows_left: u64,
}

fn read_retired(rd: &Rd<'_>, width: u64) -> Result<Retired, StoreError> {
    match rd.get(T::Meta, RETIRED_KEY).map_err(db)? {
        Some(b) => Retired::decode(&b).ok_or_else(|| seg("bad retirement row")),
        None => Ok(Retired {
            width,
            ..Retired::default()
        }),
    }
}

fn is_archive(rd: &Rd<'_>) -> Result<bool, StoreError> {
    Ok(
        rd.get(T::Meta, GCMODE_KEY).map_err(db)?.as_deref() == Some(b"archive")
            && histidx::published(rd),
    )
}

/// Rows of the changeset tables below `end`.
fn rows_below(rd: &Rd<'_>, end: u64) -> Result<u64, StoreError> {
    if end == 0 {
        return Ok(0);
    }
    let mut n = 0;
    for (sets, ..) in SECTIONS {
        n += rd
            .range_limit(sets, &[], Some(&be(end)), usize::MAX)
            .map_err(db)?
            .len()
            .try_into()
            .unwrap_or(u64::MAX);
    }
    Ok(n)
}

/// Whether any changeset row below the end is still stored. Reads at most one row per table,
/// so a tidy round does not copy every row a stopped prune left.
fn any_row_below(rd: &Rd<'_>, end: u64) -> Result<bool, StoreError> {
    if end == 0 {
        return Ok(false);
    }
    for (sets, ..) in SECTIONS {
        if !rd
            .range_limit(sets, &[], Some(&be(end)), 1)
            .map_err(db)?
            .is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The next background step of an archive datadir whose epochs are `width` blocks, `margin`
/// blocks below the head kept live. Read-only.
pub fn plan(env: &Env, width: u64, margin: u64) -> Result<Plan, StoreError> {
    let rd = env.read().map_err(db)?;
    if !is_archive(&rd)? {
        return Ok(Plan::Idle);
    }
    let retired = read_retired(&rd, width)?;
    if retired.width == 0 {
        return Ok(Plan::Idle);
    }
    if any_row_below(&rd, retired.end)? {
        return Ok(Plan::Prune { end: retired.end });
    }
    let Some(limit) = retire_limit(&rd, margin)? else {
        return Ok(Plan::Idle);
    };
    match retired
        .end
        .checked_add(retired.width)
        .filter(|end| end - 1 <= limit)
    {
        Some(end) => Ok(Plan::Export {
            first: retired.end,
            end,
            width: retired.width,
        }),
        None => Ok(Plan::Idle),
    }
}

/// Writes the file of the epoch `first..end`, durable under its final name. Runs off the store
/// lock: the epoch is finalized, so no commit or unwind changes its rows meanwhile.
pub fn export_epoch<D: SegDir>(
    env: &Env,
    dir: &D,
    first: u64,
    end: u64,
) -> Result<Built, StoreError> {
    let info = export(env, dir, first, end)?;
    Ok(Built { first, end, info })
}

/// Publishes a built epoch: reads the file back, then names it in the `Meta` row. `Ok(false)`
/// when the retirement moved on since the export started (another epoch was published).
pub fn publish_built<D: SegDir>(env: &Env, dir: &D, built: &Built) -> Result<bool, StoreError> {
    let mut retired = {
        let rd = env.read().map_err(db)?;
        if !is_archive(&rd)? {
            return Ok(false);
        }
        read_retired(&rd, built.end - built.first)?
    };
    if retired.end != built.first || retired.width != built.end - built.first {
        return Ok(false);
    }
    if !retired.files.is_empty() {
        let tx = env.write().map_err(db)?;
        mark_retired_schema(&tx)?;
        tx.commit().map_err(db)?;
    }
    probe(dir, "history.durable")?;
    check(dir, built.first, &built.info)?;
    retired.files.push(built.info);
    retired.end = built.end;
    let tx = env.write().map_err(db)?;
    tx.put(T::Meta, RETIRED_KEY, &retired.encode())
        .map_err(db)?;
    mark_retired_schema(&tx)?;
    tx.commit().map_err(db)?;
    env.sync().map_err(db)?;
    probe(dir, "history.published")?;
    Ok(true)
}

/// Deletes at most `batches` batches of the rows below `end` that published epochs left.
/// Returns the rows deleted and whether none are left. Every published file is read back first:
/// rows are never deleted for a file that does not read back as published.
pub fn prune_step<D: SegDir>(
    env: &Env,
    dir: &D,
    end: u64,
    batches: usize,
) -> Result<(u64, bool), StoreError> {
    let retired = {
        let rd = env.read().map_err(db)?;
        read_retired(&rd, 0)?
    };
    if retired.end < end {
        return Err(seg("rows below an epoch that is not published"));
    }
    // only the epochs of the rows this step can delete: reading every older file back under the
    // store lock made each step as slow as the whole history
    let (lo, hi) = {
        let rd = env.read().map_err(db)?;
        let mut span: Option<(u64, u64)> = None;
        for (sets, ..) in SECTIONS {
            let rows = rd
                .range_limit(sets, &[], Some(&be(end)), batches.max(1) * PRUNE_BATCH)
                .map_err(db)?;
            let block = |k: &[u8]| {
                k.get(..8)
                    .and_then(|b| b.try_into().ok())
                    .map(u64::from_be_bytes)
            };
            if let (Some(a), Some(b)) = (
                rows.first().and_then(|r| block(&r.0)),
                rows.last().and_then(|r| block(&r.0)),
            ) {
                span = Some(span.map_or((a, b), |(x, y)| (x.min(a), y.max(b))));
            }
        }
        span.unwrap_or((end, end))
    };
    for (i, info) in (0u64..).zip(&retired.files) {
        let first = i * retired.width;
        if first < end && first + retired.width > lo && first <= hi {
            check(dir, first, info)?;
        }
    }
    prune_batches(env, dir, end, batches)
}

/// The retirement state of `env`. Read-only.
pub fn status(env: &Env, default_width: u64) -> Result<Status, StoreError> {
    let rd = env.read().map_err(db)?;
    let row = rd.get(T::Meta, RETIRED_KEY).map_err(db)?;
    let retired = read_retired(&rd, default_width)?;
    Ok(Status {
        archive: is_archive(&rd)?,
        width: retired.width,
        end: retired.end,
        files: retired.files.len(),
        bytes: retired.files.iter().map(|f| f.len).sum(),
        rows_left: if row.is_some() {
            rows_below(&rd, retired.end)?
        } else {
            0
        },
    })
}

/// The published retirement row of `env`, if it retired.
pub fn published_row(env: &Env) -> Result<Option<Vec<u8>>, StoreError> {
    env.read()
        .map_err(db)?
        .get(T::Meta, RETIRED_KEY)
        .map_err(db)
}

/// Publishes verified retired history fetched from a seed: `row` is the [`Retired`] encoding the
/// seed published, and every file it names must be under `static/history/` with the length and
/// keccak256 it records. An archive datadir only. A datadir that already retired must hold the
/// same row. Returns the retired end, or `None` when the datadir is not an archive.
pub fn adopt<D: SegDir>(env: &Env, dir: &D, row: &[u8]) -> Result<Option<u64>, StoreError> {
    let want = Retired::decode(row).ok_or_else(|| seg("bad retirement row"))?;
    {
        let rd = env.read().map_err(db)?;
        if rd.get(T::Meta, GCMODE_KEY).map_err(db)?.as_deref() != Some(b"archive") {
            return Ok(None);
        }
        if let Some(have) = rd.get(T::Meta, RETIRED_KEY).map_err(db)? {
            return if have == row {
                Ok(Some(want.end))
            } else {
                Err(seg("the datadir already retired other epochs"))
            };
        }
    }
    for (i, info) in (0u64..).zip(&want.files) {
        check(dir, i * want.width, info)?;
    }
    let tx = env.write().map_err(db)?;
    tx.put(T::Meta, RETIRED_KEY, row).map_err(db)?;
    mark_retired_schema(&tx)?;
    tx.commit().map_err(db)?;
    env.sync().map_err(db)?;
    Ok(Some(want.end))
}

/// The verified retirement row a seed bootstrap leaves under `static/history/`.
pub const SEEDED_ROW_FILE: &str = "retired.row";

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io};

    use alloy_primitives::{keccak256, Address, B256, U256};
    use xone_db::segments::{OsDir, OsFile};
    use xone_state::{Account, StateRead};

    use super::*;
    use crate::mdbx::{
        codec::dec_account,
        history::{account_changes, root_at_paged, rows_after, storage_changes, HistState},
    };

    /// An [`OsDir`] that stops at the named point, the `skip`th time it is reached.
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
    const WIDTH: u64 = 8;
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

    /// An archive datadir of `HEAD` blocks: account `i` changes every `i`th block, and one of its
    /// slots with it, going absent now and then.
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
                // every fifth block deletes what it touches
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
                    tx.put(T::HashedStorages, &key, &U256::from(n).to_be_bytes::<32>())
                        .unwrap();
                }
            }
        }
        tx.commit().unwrap();
        (tmp, dir, env)
    }

    /// Every answer the history gives, at every block.
    fn answers(env: &Env) -> Vec<String> {
        let rd = env.read().unwrap();
        let mut out = Vec::new();
        for n in 0..=HEAD {
            let s = HistState::new(&rd, n);
            // one account more than exists: absent keys must stay absent
            for i in 1..=ACCOUNTS {
                out.push(format!(
                    "{n} {i} {:?} {}",
                    s.account(addr(i)),
                    s.storage(addr(i), B256::repeat_byte(i))
                ));
            }
            assert_eq!(s.failed(), None);
            out.push(format!("{n} {}", root_at_paged(&rd, n, 3).unwrap()));
            let rows = rows_after(&rd, n).unwrap();
            out.push(format!("{n} {:?} {:?}", rows.accounts, rows.storage));
        }
        for i in 1..=ACCOUNTS {
            for (from, to) in [(0, HEAD), (3, 17), (9, 9), (20, HEAD)] {
                for limit in [0, 1, 3, 100] {
                    let a = account_changes(&rd, addr(i), from, to, limit).unwrap();
                    let s = storage_changes(&rd, addr(i), B256::repeat_byte(i), from, to, limit)
                        .unwrap();
                    out.push(format!("{i} {from} {to} {limit} {a:?} {s:?}"));
                }
            }
        }
        // the decoder of the values is the live one
        assert!(rd
            .prefix(T::HashedAccounts, &[])
            .unwrap()
            .iter()
            .all(|(_, v)| dec_account(v).is_some()));
        out
    }

    fn rows_left(env: &Env, end: u64) -> usize {
        let rd = env.read().unwrap();
        SECTIONS
            .iter()
            .map(|(sets, ..)| {
                rd.range_limit(*sets, &[], Some(&be(end)), usize::MAX)
                    .unwrap()
                    .len()
            })
            .sum()
    }

    #[test]
    fn retirement_and_pruning_change_no_answer() {
        let (root, dir, env) = archive_with_manifest();
        let want = answers(&env);
        // two epochs, then the rest: blocks 0..32 retired, 32..=40 in chain.mdbx
        let first = retire(&env, &dir, WIDTH, 20).unwrap();
        assert_eq!((first.epochs, first.end), (2, 16));
        assert_eq!(answers(&env), want);
        let second = retire(&env, &dir, WIDTH, HEAD - 2).unwrap();
        assert_eq!((second.epochs, second.end), (2, 32));
        assert_eq!(rows_left(&env, 32), 0);
        assert!(first.pruned > 0 && second.records == second.pruned);
        assert_eq!(answers(&env), want);
        assert_eq!(retire(&env, &dir, WIDTH, HEAD - 2).unwrap().epochs, 0);
        assert!(retire(&env, &dir, WIDTH * 2, HEAD).is_err(), "other width");
        // a damaged published file is an error, never the head's value
        let file = root.path().join("static/history/0000000000.hist");
        let mut b = std::fs::read(&file).unwrap();
        b[40] ^= 1;
        std::fs::write(&file, b).unwrap();
        let rd = env.read().unwrap();
        let s = HistState::new(&rd, 0);
        for i in 1..ACCOUNTS {
            s.account(addr(i));
        }
        assert!(s.failed().is_some());
        assert!(retire(&env, &dir, WIDTH, HEAD).is_err());
    }

    #[test]
    fn a_stop_at_any_step_loses_nothing() {
        for (at, skip) in [
            ("history.staged", 0),
            ("history.synced", 0),
            ("history.renamed", 1),
            ("history.durable", 0),
            ("history.published", 0),
            ("history.published", 2),
            ("history.pruning", 0),
            ("history.pruning", 3),
        ] {
            let (root, dir, env) = archive_with_manifest();
            let want = answers(&env);
            let stop = Stop {
                dir: dir.clone(),
                at,
                skip: Cell::new(skip),
            };
            assert!(retire(&env, &stop, WIDTH, HEAD - 2).is_err(), "{at} {skip}");
            assert_eq!(answers(&env), want, "stopped at {at} {skip}");
            // the process is gone: the next one finishes
            drop(env);
            let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Env::open(&root.path().join("chain.mdbx"), &names).unwrap();
            let done = retire(&env, &dir, WIDTH, HEAD - 2).unwrap();
            assert_eq!(done.end, 32, "{at} {skip}");
            assert_eq!(rows_left(&env, 32), 0, "{at} {skip}");
            assert_eq!(answers(&env), want, "resumed after {at} {skip}");
        }
    }

    /// [`archive_at`] with the manifest a node keeps, head `HEAD`.
    fn archive_with_manifest() -> (tempfile::TempDir, OsDir, Env) {
        let (root, dir, env) = archive_at();
        let m = Manifest {
            generation: 1,
            head_number: HEAD,
            head_hash: keccak256(be(HEAD)),
            entries: [
                xone_db::Segment::Headers,
                xone_db::Segment::Bodies,
                xone_db::Segment::Receipts,
            ]
            .map(|segment| xone_db::SegmentEntry {
                segment,
                first_block: 0,
                last_block: 0,
                len: 0,
                tail_digest: B256::ZERO,
            }),
        };
        let tx = env.write().unwrap();
        tx.put(T::Meta, MANIFEST_KEY, &m.encode()).unwrap();
        tx.commit().unwrap();
        (root, dir, env)
    }

    /// Drives the background steps as the node does: plan, export, publish, bounded prune.
    fn background_until_idle(env: &Env, dir: &OsDir, margin: u64) -> (u64, usize) {
        let (mut epochs, mut steps) = (0, 0);
        loop {
            steps += 1;
            assert!(steps < 1000, "background retirement does not finish");
            match plan(env, WIDTH, margin).unwrap() {
                Plan::Idle => return (epochs, steps),
                Plan::Prune { end } => {
                    prune_step(env, dir, end, 1).unwrap();
                }
                Plan::Export { first, end, .. } => {
                    let built = export_epoch(env, dir, first, end).unwrap();
                    assert!(publish_built(env, dir, &built).unwrap());
                    epochs += 1;
                }
            }
        }
    }

    #[test]
    fn background_steps_retire_like_the_offline_command() {
        let (_r1, d1, e1) = archive_with_manifest();
        let (_r2, d2, e2) = archive_with_manifest();
        let before = answers(&e1);
        let (epochs, _) = background_until_idle(&e1, &d1, 2);
        let r = retire(&e2, &d2, WIDTH, HEAD - 2).unwrap();
        assert_eq!(epochs, r.epochs);
        assert!(epochs > 0);
        assert_eq!(published_row(&e1).unwrap(), published_row(&e2).unwrap());
        assert_eq!(answers(&e1), before);
        let st = status(&e1, WIDTH).unwrap();
        assert_eq!(
            (
                st.archive,
                st.end,
                u64::try_from(st.files).unwrap(),
                st.rows_left
            ),
            (true, r.end, epochs, 0)
        );
        assert_eq!(rows_left(&e1, r.end), 0);
        assert_eq!(plan(&e1, WIDTH, 2).unwrap(), Plan::Idle);
    }

    #[test]
    fn a_bounded_prune_step_deletes_one_batch_and_keeps_reads() {
        let (_root, dir, env) = archive_with_manifest();
        let want = answers(&env);
        let Plan::Export { first, end, .. } = plan(&env, WIDTH, 2).unwrap() else {
            panic!("first epoch ready")
        };
        let built = export_epoch(&env, &dir, first, end).unwrap();
        assert!(publish_built(&env, &dir, &built).unwrap());
        // published again: the retirement moved on
        assert!(!publish_built(&env, &dir, &built).unwrap());
        assert_eq!(plan(&env, WIDTH, 2).unwrap(), Plan::Prune { end });
        let all = rows_left(&env, end);
        let (n, done) = prune_step(&env, &dir, end, 0).unwrap();
        assert_eq!((n, done), (0, false));
        assert_eq!(rows_left(&env, end), all);
        assert_eq!(answers(&env), want);
    }

    #[test]
    fn a_stop_at_any_background_step_loses_nothing() {
        for (at, skip) in [
            ("history.staged", 0),
            ("history.synced", 0),
            ("history.renamed", 1),
            ("history.durable", 0),
            ("history.published", 0),
            ("history.published", 2),
            ("history.pruning", 0),
            ("history.pruning", 3),
        ] {
            let (root, dir, env) = archive_with_manifest();
            let want = answers(&env);
            let stop = Stop {
                dir: dir.clone(),
                at,
                skip: Cell::new(skip),
            };
            let mut stopped = false;
            for _ in 0..1000 {
                let r = match plan(&env, WIDTH, 2).unwrap() {
                    Plan::Idle => break,
                    Plan::Prune { end } => prune_step(&env, &stop, end, 1).map(|_| ()),
                    Plan::Export { first, end, .. } => export_epoch(&env, &stop, first, end)
                        .and_then(|b| publish_built(&env, &stop, &b).map(|_| ())),
                };
                if r.is_err() {
                    stopped = true;
                    break;
                }
            }
            assert!(stopped, "{at} {skip} never reached");
            assert_eq!(answers(&env), want, "stopped at {at} {skip}");
            drop(env);
            let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Env::open(&root.path().join("chain.mdbx"), &names).unwrap();
            background_until_idle(&env, &dir, 2);
            let (_r2, d2, e2) = archive_with_manifest();
            let r = retire(&e2, &d2, WIDTH, HEAD - 2).unwrap();
            assert_eq!(
                published_row(&env).unwrap(),
                published_row(&e2).unwrap(),
                "{at} {skip}"
            );
            assert_eq!(rows_left(&env, r.end), 0, "{at} {skip}");
            assert_eq!(answers(&env), want, "resumed after {at} {skip}");
        }
    }

    #[test]
    fn a_prune_step_does_not_read_back_epochs_with_no_rows_left() {
        let (root, dir, env) = archive_with_manifest();
        let want = answers(&env);
        assert_eq!(retire(&env, &dir, WIDTH, 20).unwrap().end, 16);
        // epoch 0 is fully pruned: a damaged copy must not stop the next prune steps
        let file = root.path().join("static/history/0000000000.hist");
        let mut b = std::fs::read(&file).unwrap();
        b[40] ^= 1;
        std::fs::write(&file, b).unwrap();
        background_until_idle(&env, &dir, 2);
        assert_eq!(rows_left(&env, 32), 0);
        let _ = want;
    }

    #[test]
    fn adopt_publishes_only_verified_files() {
        let (root, dir, env) = archive_with_manifest();
        let want = answers(&env);
        retire(&env, &dir, WIDTH, HEAD - 2).unwrap();
        let row = published_row(&env).unwrap().unwrap();
        // a fresh archive datadir with the same files, as a seed bootstrap leaves it
        let (root2, dir2, env2) = archive_at();
        std::fs::create_dir_all(root2.path().join("static/history")).unwrap();
        for f in std::fs::read_dir(root.path().join("static/history")).unwrap() {
            let f = f.unwrap().path();
            std::fs::copy(
                &f,
                root2
                    .path()
                    .join("static/history")
                    .join(f.file_name().unwrap()),
            )
            .unwrap();
        }
        assert_eq!(
            adopt(&env2, &dir2, &row).unwrap(),
            Some(status(&env, WIDTH).unwrap().end)
        );
        assert_eq!(answers(&env2), want);
        assert_eq!(
            adopt(&env2, &dir2, &row).unwrap(),
            Some(status(&env, WIDTH).unwrap().end)
        );
        let (root3, dir3, env3) = archive_at();
        std::fs::create_dir_all(root3.path().join("static/history")).unwrap();
        for f in std::fs::read_dir(root.path().join("static/history")).unwrap() {
            let f = f.unwrap().path();
            std::fs::copy(
                &f,
                root3
                    .path()
                    .join("static/history")
                    .join(f.file_name().unwrap()),
            )
            .unwrap();
        }
        let file = root3.path().join("static/history/0000000000.hist");
        let mut b = std::fs::read(&file).unwrap();
        b[40] ^= 1;
        std::fs::write(&file, b).unwrap();
        assert!(adopt(&env3, &dir3, &row).is_err(), "changed file");
        assert_eq!(published_row(&env3).unwrap(), None);
        assert_eq!(answers(&env3), want);
    }

    #[test]
    fn a_fresh_archive_adopts_seeded_history_once_its_gcmode_is_set() {
        use crate::mdbx::{Config, MdbxStore};
        let (root, dir, env) = archive_with_manifest();
        retire(&env, &dir, WIDTH, HEAD - 2).unwrap();
        let row = published_row(&env).unwrap().unwrap();
        // a fresh datadir as a seed bootstrap leaves it: files and the row, no gcmode yet
        let fresh = tempfile::tempdir().unwrap();
        let hist = fresh.path().join("static/history");
        std::fs::create_dir_all(&hist).unwrap();
        for f in std::fs::read_dir(root.path().join("static/history")).unwrap() {
            let f = f.unwrap().path();
            std::fs::copy(&f, hist.join(f.file_name().unwrap())).unwrap();
        }
        std::fs::write(hist.join(SEEDED_ROW_FILE), &row).unwrap();
        let open = || {
            MdbxStore::open(
                &fresh.path().join("chain.mdbx"),
                OsDir::open(fresh.path()).unwrap(),
                Config {
                    retention: 8,
                    per_file: 4,
                    max_chunk_bytes: 0,
                    preimages: Default::default(),
                    readahead: Default::default(),
                    group_commit: None,
                    disk_state: false,
                    cache_mb: 0,
                    trie_cache_mb: 0,
                    geometry: Default::default(),
                },
            )
            .unwrap()
        };
        // the open comes before the gcmode: nothing is published, and the row file stays
        let mut store = open();
        assert_eq!(published_row(&store.env()).unwrap(), None);
        assert!(hist.join(SEEDED_ROW_FILE).exists());
        assert_eq!(store.adopt_seeded_history().unwrap(), None);
        store.set_archive(true).unwrap();
        assert_eq!(
            store.adopt_seeded_history().unwrap(),
            Some(status(&env, WIDTH).unwrap().end)
        );
        assert_eq!(published_row(&store.env()).unwrap(), Some(row.clone()));
        assert!(!hist.join(SEEDED_ROW_FILE).exists());
        drop(store);
        // a later open finds the published row and nothing left to adopt
        let store = open();
        assert_eq!(published_row(&store.env()).unwrap(), Some(row));
    }
}
