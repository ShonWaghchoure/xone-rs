//! Bounded in-place reclamation of a closed database.
//!
//! Rows near the end of the file are rewritten with their original stored bytes, so the database
//! places them in free pages below. Every committed transaction contains the same logical rows:
//! temporary rows used to direct allocation are removed, and checked absent, before commit.
//! The geometry saved before the pass lives in a separate file until it has been restored.

use super::reclaim_layout::{self as layout, meta, scan as scan_file, Meta, Op, Scan, LIVE};
use libmdbx::*;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type Db = Database<WriteMap>;
type WTx<'a> = Transaction<'a, RW, WriteMap>;
type R<T> = layout::R<T>;

const MARKER: &str = "reclaim-geometry";
const MARKER_TMP: &str = "reclaim-geometry.tmp";
const MAGIC: &[u8; 8] = b"XONERCL1";
const MAX_ROUNDS: usize = 4;
const MAX_PASSES: usize = 8;
/// Temporary rows of one transaction that directs a large value, in bytes.
const BLOCKER_BYTES: usize = 64 << 20;
/// Total temporary probe rows written by one transaction, in bytes.
/// The Mainnet free tail that had to be read was about 300-460 MiB, so 1 GiB leaves
/// headroom while keeping one transaction bounded. If free space exceeds this bound,
/// one transaction may stop before the free-list records at the end of the file are
/// read. Those records stay in the free list, that transaction does not truncate the
/// file, and the pass reports an incomplete result if later attempts cannot move them.
const PROBE_BYTES: usize = 1 << 30;
/// Heap buffer of one temporary row that makes the database read its free list, in bytes.
const PROBE_ROW_BYTES: usize = 64 << 20;
/// How far past its length before the pass the file may grow during temporary rows.
const GROWTH_ALLOWANCE: u64 = 64 << 20;

/// Limits of one automatic reclamation.
#[derive(Clone, Copy, Debug)]
pub struct ReclaimLimits {
    pub time: Duration,
    /// None derives a write limit from the initial size of the database.
    pub write_bytes: Option<u64>,
    pub commits: usize,
}

impl Default for ReclaimLimits {
    fn default() -> Self {
        Self {
            // Below the slowest previous clean stop and well below the service stop extension.
            time: Duration::from_secs(120),
            write_bytes: None,
            commits: 4096,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reclaimed {
    pub before: u64,
    pub after: u64,
    pub commits: usize,
    pub rewritten_bytes: u64,
    pub complete: bool,
    pub stopped: Option<String>,
}

fn file_len(dir: &Path) -> R<u64> {
    Ok(fs::metadata(dir.join("mdbx.dat"))?.len())
}

fn sync_dir(dir: &Path) -> R<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn signed(n: usize) -> R<isize> {
    Ok(isize::try_from(n)?)
}

fn open(dir: &Path, g: Meta, reclaim: bool) -> R<Db> {
    open_ordered(dir, g, reclaim, false)
}

fn open_ordered(dir: &Path, g: Meta, reclaim: bool, lifo: bool) -> R<Db> {
    let shrink = if reclaim {
        (1usize << 20).min(if g.shrink == 0 { 1 << 20 } else { g.shrink })
    } else {
        g.shrink
    };
    Ok(Db::open_with_options(
        dir,
        DatabaseOptions {
            max_tables: Some(64),
            max_readers: Some(super::MAX_READERS),
            rp_augment_limit: reclaim.then_some(4_000_000),
            liforeclaim: lifo,
            mode: Mode::ReadWrite(ReadWriteOptions {
                sync_mode: SyncMode::Durable,
                min_size: Some(signed(g.lower)?),
                max_size: Some(signed(g.upper)?),
                growth_step: Some(signed(g.grow)?),
                shrink_threshold: Some(signed(shrink)?),
            }),
            ..Default::default()
        },
    )
    .map_err(|e| format!("opening database (reclaim={reclaim}, geometry={g:?}): {e}"))?)
}

fn save_geometry(dir: &Path, g: Meta) -> R<()> {
    let mut b = MAGIC.to_vec();
    for v in [g.ps, g.lower, g.upper, g.grow, g.shrink] {
        b.extend_from_slice(&(v as u64).to_le_bytes());
    }
    let tmp = dir.join(MARKER_TMP);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&b)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(MARKER))?;
    sync_dir(dir)
}

fn load_geometry(dir: &Path) -> R<Meta> {
    let b = fs::read(dir.join(MARKER))?;
    if b.len() != 48 || &b[..8] != MAGIC {
        return Err(format!("{}: invalid saved geometry", dir.join(MARKER).display()).into());
    }
    let mut v = [0usize; 5];
    for (i, c) in b[8..].as_chunks::<8>().0.iter().enumerate() {
        let mut a = [0u8; 8];
        a.copy_from_slice(c);
        v[i] = usize::try_from(u64::from_le_bytes(a))?;
    }
    Ok(Meta {
        ps: v[0],
        txn: 0,
        next: 0,
        gc: 0,
        main: 0,
        lower: v[1],
        upper: v[2],
        grow: v[3],
        shrink: v[4],
    })
}

fn same_geometry(a: Meta, b: Meta) -> bool {
    a.ps == b.ps
        && a.lower == b.lower
        && a.upper == b.upper
        && a.grow == b.grow
        && a.shrink == b.shrink
}

fn read_meta(dir: &Path) -> R<Meta> {
    let f = File::open(dir.join("mdbx.dat"))?;
    meta(&f)
}

/// Whether an interrupted reclamation left geometry to restore.
pub fn reclaim_pending(dir: &Path) -> bool {
    dir.join(MARKER).exists()
}

/// Restores the geometry from before an interrupted reclamation. The caller must make sure that
/// this process does not already have the database open. Returns true if a record was restored.
pub fn recover_reclaim_geometry(dir: &Path) -> std::result::Result<bool, String> {
    recover_inner(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

fn recover_inner(dir: &Path) -> R<bool> {
    if !reclaim_pending(dir) {
        return Ok(false);
    }
    let g = load_geometry(dir)?;
    {
        // Opening with the saved geometry persists it, without rewriting any row.
        let db = open(dir, g, false)?;
        db.sync(true)?;
    }
    let now = read_meta(dir)?;
    if !same_geometry(now, g) {
        return Err("database geometry was not restored".into());
    }
    crash_point("restored", 0);
    fs::remove_file(dir.join(MARKER))?;
    sync_dir(dir)?;
    Ok(true)
}

struct ValueAddr(usize);
impl libmdbx::Decodable<'_> for ValueAddr {
    fn decode(data: &[u8]) -> libmdbx::Result<Self> {
        Ok(ValueAddr(data.as_ptr() as usize))
    }
}

fn address_page(addr: usize, file: &Path, ps: usize) -> R<usize> {
    let maps = fs::read_to_string("/proc/self/maps")?;
    for line in maps.lines() {
        let mut parts = line.splitn(6, char::is_whitespace);
        let (Some(range), Some(_), Some(off), _, _, Some(name)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if Path::new(name.trim_start()) != file {
            continue;
        }
        let Some((a, b)) = range.split_once('-') else {
            continue;
        };
        let a = usize::from_str_radix(a, 16)?;
        let b = usize::from_str_radix(b, 16)?;
        if addr >= a && addr < b {
            let off = usize::from_str_radix(off, 16)?;
            return Ok((off + addr - a) / ps);
        }
    }
    Err("large value is not in the database mapping".into())
}

struct Runner {
    // Fields drop in declaration order. Closing another descriptor of an open database file
    // can release the process's file locks, so the database closes first.
    db: Option<Db>,
    file: File,
    dir: PathBuf,
    geometry: Meta,
    tables: Vec<(String, u16)>,
    commits: usize,
    written: u64,
    deadline: Instant,
    limits: ReclaimLimits,
    write_limit: u64,
    /// File length before the pass. Temporary rows may reuse free pages. A transaction that
    /// writes them is aborted when the check after a write finds the file more than
    /// [`GROWTH_ALLOWANCE`] longer than this; one write can exceed that threshold before the
    /// check, and an aborted transaction does not shorten the file.
    before: u64,
    /// Bytes committed since the write mapping was last advised away.
    written_since_unmap: u64,
}

/// Unmap the write mapping once this many committed bytes have accumulated.
const WRITE_UNMAP_BYTES: u64 = 16 << 20;

impl Runner {
    fn db(&self) -> R<&Db> {
        self.db.as_ref().ok_or_else(|| "database is closed".into())
    }

    fn reopen(&mut self) -> R<()> {
        self.db = None;
        self.db = Some(open(&self.dir, self.geometry, true)?);
        Ok(())
    }

    fn scan(&mut self) -> R<Scan> {
        let s = scan_file(&self.file, Some(self.deadline))?;
        let id = self.db()?.info()?.last_txnid();
        if u64::try_from(id).ok() != Some(s.l.txn) {
            return Err("page inventory does not match the committed database".into());
        }
        // Every scan must refer to the same tables because earlier operations can be reused.
        if self.tables.is_empty() {
            self.tables = s.l.tables.clone();
        } else if self.tables != s.l.tables {
            return Err("database tables changed during reclamation".into());
        }
        // The scan mapping is dropped by the caller. The write mapping can still hold the
        // pages that earlier commits faulted in.
        self.release_mapped_pages();
        Ok(s)
    }

    /// Drops clean resident pages of the write mapping. Does not sync, does not open
    /// `mdbx.dat`, and does not discard the OS page cache. Dirty pages stay until an
    /// existing sync makes them clean.
    fn release_mapped_pages(&mut self) {
        let _ = super::unmap_mdbx_mapping(&self.dir);
        self.written_since_unmap = 0;
        #[cfg(test)]
        note_write_mapping_release();
    }

    fn limit(&self) -> Option<&'static str> {
        if Instant::now() >= self.deadline {
            Some("time limit reached")
        } else if self.written >= self.write_limit {
            Some("write limit reached")
        } else if self.commits >= self.limits.commits {
            Some("transaction limit reached")
        } else {
            None
        }
    }

    fn name(&self, t: usize) -> R<Option<&str>> {
        if t == 0 {
            Ok(None)
        } else {
            Ok(Some(
                self.tables
                    .get(t - 1)
                    .ok_or("unknown table in page inventory")?
                    .0
                    .as_str(),
            ))
        }
    }

    /// Whether the file is longer than it was before the pass by more than the allowed
    /// transient growth. Copy-on-write commits can extend the file by part of a growth step
    /// and the file is truncated again later, so a small excess is not a reason to stop.
    fn grew(&self) -> R<bool> {
        Ok(file_len(&self.dir)? > self.before.saturating_add(GROWTH_ALLOWANCE))
    }

    fn committed(&mut self, phase: &str, pages: usize) {
        self.commits += 1;
        let bytes = (pages as u64).saturating_mul(self.geometry.ps as u64);
        self.written = self.written.saturating_add(bytes);
        self.written_since_unmap = self.written_since_unmap.saturating_add(bytes);
        crash_point(phase, self.commits);
        // Relocation and probe commits dirty the write mapping. Drop pages that are already
        // clean, without an extra sync.
        if self.written_since_unmap >= WRITE_UNMAP_BYTES {
            self.release_mapped_pages();
        }
    }
}

fn temporary_key(tx: &WTx<'_>, main: &Table<'_>, base: &[u8]) -> R<Vec<u8>> {
    let mut k = base.to_vec();
    for _ in 0..64 {
        if tx.get::<()>(main, &k)?.is_none() {
            return Ok(k);
        }
        k.push(0xff);
    }
    Err("no unused key for a temporary row".into())
}

/// Removes every temporary row and verifies that none remains. An error aborts the transaction.
fn remove_temporary(tx: &WTx<'_>, main: &Table<'_>, keys: &[Vec<u8>]) -> R<()> {
    remove_temporary_before(tx, main, keys, None).map(|_| ())
}

/// Removes temporary rows. If a deadline is given and has passed, stops and reports that
/// the transaction must be aborted instead of finishing the deletions and the commit.
fn remove_temporary_before(
    tx: &WTx<'_>,
    main: &Table<'_>,
    keys: &[Vec<u8>],
    deadline: Option<Instant>,
) -> R<bool> {
    for k in keys.iter().rev() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(false);
        }
        if !tx.del(main, k, None)? {
            return Err("temporary row missing".into());
        }
    }
    for k in keys {
        if tx.get::<()>(main, k)?.is_some() {
            return Err("temporary row remains before commit".into());
        }
    }
    Ok(true)
}

/// Touches a tree page by inserting and removing a neighboring row, leaving a large value that
/// is already below the cutoff where it is.
fn touch_neighbor(tx: &WTx<'_>, t: &Table<'_>, key: &[u8], flags: TableFlags) -> R<bool> {
    if flags.intersects(TableFlags::INTEGER_KEY | TableFlags::DUP_FIXED) {
        return Ok(false);
    }
    let mut k = key.to_vec();
    if flags.contains(TableFlags::REVERSE_KEY) {
        k.insert(0, 0);
    } else {
        k.push(0);
    }
    let mut found = false;
    for _ in 0..256 {
        if tx.get::<()>(t, &k)?.is_none() {
            found = true;
            break;
        }
        if flags.contains(TableFlags::REVERSE_KEY) {
            k[0] = k[0].wrapping_add(1);
        } else {
            let n = k.len() - 1;
            k[n] = k[n].wrapping_add(1);
        }
    }
    if !found {
        return Ok(false);
    }
    let value: &[u8] = b"x";
    match tx.put(t, &k, value, WriteFlags::NO_OVERWRITE) {
        Ok(()) => {}
        Err(libmdbx::Error::BadValSize) => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    let deleted = if flags.contains(TableFlags::DUP_SORT) {
        tx.del(t, &k, Some(value))?
    } else {
        tx.del(t, &k, None)?
    };
    if !deleted || tx.get::<()>(t, &k)?.is_some() {
        return Err("temporary neighboring row remains before commit".into());
    }
    crash_point("temporary", 0);
    Ok(true)
}

fn read_row(tx: &WTx<'_>, t: &Table<'_>, op: &Op) -> R<Vec<u8>> {
    let v: Option<Vec<u8>> = match &op.dup {
        Some(d) => tx.cursor(t)?.get_both(&op.key, d)?,
        None => tx.get(t, &op.key)?,
    };
    v.ok_or_else(|| "relocation row missing".into())
}

fn replace_row(tx: &WTx<'_>, t: &Table<'_>, op: &Op, v: &[u8]) -> R<()> {
    if !tx.del(t, &op.key, op.dup.as_deref())? {
        return Err("relocation row missing at delete".into());
    }
    tx.put(t, &op.key, v, WriteFlags::UPSERT)?;
    if read_row(tx, t, op)? != v {
        return Err("relocated row differs from the stored row".into());
    }
    Ok(())
}

impl Runner {
    /// Validates that a raw rewrite cannot remove a table or the other duplicates of a key.
    fn validate(&self, op: &Op) -> R<TableFlags> {
        let flags = if op.table == 0 {
            TableFlags::empty()
        } else {
            let raw = self
                .tables
                .get(op.table - 1)
                .ok_or("unknown table in page inventory")?
                .1;
            TableFlags::from_bits_truncate(u32::from(raw))
        };
        if flags.contains(TableFlags::DUP_SORT) != op.dup.is_some() {
            return Err("relocation row does not match the table kind".into());
        }
        if op.table == 0 {
            let key = std::str::from_utf8(&op.key).ok();
            if key.is_some_and(|k| self.tables.iter().any(|(n, _)| n == k)) {
                return Err("refusing to rewrite a table descriptor directly".into());
            }
        }
        Ok(flags)
    }

    /// A duplicate table stores a key with a single value as an ordinary entry. Turn such an
    /// operation into one that names that value, and refuse it if the key has several values.
    fn normalized(&self, tx: &WTx<'_>, t: &Table<'_>, op: &Op) -> R<Op> {
        let dup_table = op.table != 0
            && self.tables.get(op.table - 1).is_some_and(|(_, f)| {
                TableFlags::from_bits_truncate(u32::from(*f)).contains(TableFlags::DUP_SORT)
            });
        let mut out = op.clone();
        if dup_table && op.dup.is_none() {
            let mut c = tx.cursor(t)?;
            let (k, v): (Vec<u8>, Vec<u8>) = c.set_key(&op.key)?.ok_or("relocation row missing")?;
            if k != op.key {
                return Err("relocation row missing".into());
            }
            let next: Option<(Vec<u8>, Vec<u8>)> = c.next()?;
            if next.is_some_and(|(nk, _)| nk == op.key) {
                return Err("relocation would remove several duplicate values".into());
            }
            out.dup = Some(v);
        }
        Ok(out)
    }

    fn rewrite(&self, tx: &WTx<'_>, original: &Op) -> R<()> {
        let t = tx.open_table(self.name(original.table)?)?;
        let normalized = self.normalized(tx, &t, original)?;
        let op = &normalized;
        let flags = self.validate(op)?;
        let v = read_row(tx, &t, op)?;
        let ps = self.geometry.ps;
        if op.tree_touch
            && op.dup.is_none()
            && v.len() + op.key.len() + 8 >= (ps - 20) / 2 - 4
            && touch_neighbor(tx, &t, &op.key, flags)?
        {
            return Ok(());
        }
        replace_row(tx, &t, op, &v)
    }

    fn apply(&mut self, ops: &[Op], phase: &str) -> R<()> {
        if ops.is_empty() {
            return Ok(());
        }
        {
            let tx = self.db()?.begin_rw_txn()?;
            let mut seen = HashSet::new();
            for op in ops {
                if !seen.insert((op.table, op.key.as_slice(), op.dup.as_deref())) {
                    continue;
                }
                if Instant::now() >= self.deadline {
                    // Dropping the transaction aborts it.
                    return Err("time limit reached".into());
                }
                self.rewrite(&tx, op)?;
            }
            crash_point("before-commit", self.commits);
            tx.commit()?;
        }
        let pages = ops.iter().map(|o| o.pages).sum();
        self.committed(phase, pages);
        Ok(())
    }

    fn touch_low(&self, s: &Scan, limit: usize) -> R<Op> {
        for p in 3..limit.min(s.l.next) {
            if s.l.state[p] == LIVE && s.l.start[p] as usize == p && s.l.len[p] == 1 {
                if let Some(op) = s.op(p)? {
                    return Ok(op);
                }
            }
        }
        Err("no row to touch".into())
    }

    fn find(&self, s: &Scan, want: &Op) -> R<Option<Op>> {
        let l = &s.l;
        let mut p = 3;
        while p < l.next {
            if l.state[p] == LIVE && l.start[p] as usize == p {
                if l.len[p] > 1 {
                    if let Some(op) = s.op(p)? {
                        if same(&op, want) {
                            return Ok(Some(op));
                        }
                    }
                }
                p += (l.len[p] as usize).max(1);
            } else {
                p += 1;
            }
        }
        Ok(None)
    }

    /// Tries alternate transactions and commits only one that places the value below the cutoff.
    fn place_large(&mut self, want: &Op, cut: usize) -> R<bool> {
        let s = self.scan()?;
        let Some(cur) = self.find(&s, want)? else {
            return Ok(false);
        };
        let ps = s.l.ps;
        if cur.page + cur.pages <= cut {
            return Ok(true);
        }
        if cur.dup.is_some() || cur.pages.saturating_mul(ps) > 64 << 20 {
            return Ok(false);
        }
        let competing =
            s.l.free_runs(s.l.next)
                .iter()
                .filter(|&&(a, n)| a >= cut && n >= cur.pages)
                .count();
        drop(s);
        let max_blockers = (competing + 3).min(24);
        // Temporary rows that do not fit in free pages extend the file. Bound their total size,
        // and never try more of them once one transaction extended the file.
        let blocker_bytes = cur.pages.saturating_mul(ps).max(1);
        let max_blockers = max_blockers.min(BLOCKER_BYTES / blocker_bytes);
        let file = fs::canonicalize(self.dir.join("mdbx.dat"))?;
        for variant in 0..2 {
            for blockers in 0..=max_blockers {
                if variant == 1 && blockers == 0 {
                    continue;
                }
                if self.limit().is_some() {
                    return Ok(false);
                }
                if self.grew()? {
                    return Ok(false);
                }
                let tx = self.db()?.begin_rw_txn()?;
                let mut temporary: Vec<Vec<u8>> = Vec::new();
                {
                    let main = tx.open_table(None)?;
                    let t = tx.open_table(self.name(cur.table)?)?;
                    self.validate(&cur)?;
                    let v = read_row(&tx, &t, &cur)?;
                    if variant == 1 && !tx.del(&t, &cur.key, None)? {
                        return Err("large value missing at delete".into());
                    }
                    for i in 0..blockers {
                        let mut base = b"~xone-reclaim-block".to_vec();
                        base.extend_from_slice(&(i as u32).to_be_bytes());
                        let k = temporary_key(&tx, &main, &base)?;
                        tx.put(
                            &main,
                            &k,
                            vec![0u8; cur.pages * ps - 20],
                            WriteFlags::NO_OVERWRITE,
                        )?;
                        temporary.push(k);
                    }
                    if variant == 0 && !tx.del(&t, &cur.key, None)? {
                        return Err("large value missing at delete".into());
                    }
                    tx.put(&t, &cur.key, &v, WriteFlags::UPSERT)?;
                    let a: ValueAddr = tx.get(&t, &cur.key)?.ok_or("missing rewritten value")?;
                    let page = address_page(a.0, &file, ps);
                    crash_point("temporary", self.commits);
                    remove_temporary(&tx, &main, &temporary)?;
                    let page = match page {
                        Ok(p) => p,
                        Err(_) => return Ok(false),
                    };
                    if page + cur.pages > cut {
                        if self.grew()? {
                            return Ok(false);
                        }
                        continue;
                    }
                    if read_row(&tx, &t, &cur)? != v {
                        return Err("relocated large value differs from the stored row".into());
                    }
                }
                if self.grew()? {
                    // Dropping the transaction aborts it.
                    return Ok(false);
                }
                tx.commit()?;
                self.committed("relocate", cur.pages);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Frees a contiguous window below the cutoff, then moves the large value into it.
    fn defragment(&mut self, want: &Op, cut: usize) -> R<()> {
        for attempt in 0..2 {
            if self.limit().is_some() {
                return Ok(());
            }
            let s = self.scan()?;
            let Some(cur) = self.find(&s, want)? else {
                return Ok(());
            };
            if cur.page + cur.pages <= cut {
                return Ok(());
            }
            if cur.dup.is_some() {
                self.apply(&[cur], "relocate")?;
                return Ok(());
            }
            let exists = s.l.free_runs(cut).iter().any(|&(_, n)| n >= cur.pages);
            if !exists || attempt > 0 {
                let width = cur.pages + if attempt == 0 { 0 } else { 16 };
                let Some((w, _)) = s.l.window(width, cut) else {
                    return Ok(());
                };
                let blockers: Vec<Op> = s
                    .ops(w, w + width)?
                    .into_iter()
                    .filter(|o| !same(o, &cur))
                    .collect();
                drop(s);
                self.apply_batches(blockers)?;
            } else {
                drop(s);
            }
            if self.place_large(want, cut)? {
                return Ok(());
            }
        }
        Ok(())
    }

    fn batch_pages(&self) -> usize {
        ((16usize << 20) / self.geometry.ps).max(16)
    }

    fn apply_batches(&mut self, ops: Vec<Op>) -> R<()> {
        let limit = self.batch_pages();
        let mut pending = ops.into_iter().peekable();
        while pending.peek().is_some() {
            if self.limit().is_some() {
                break;
            }
            let mut batch = Vec::new();
            let mut n = 0;
            while let Some(op) = pending.peek() {
                if !batch.is_empty() && n + op.pages > limit {
                    break;
                }
                n += op.pages;
                if let Some(op) = pending.next() {
                    batch.push(op);
                }
            }
            self.apply(&batch, "relocate")?;
        }
        Ok(())
    }

    fn done(&self, cut: usize) -> R<bool> {
        let m = meta(&self.file)?;
        let allowed = file_limit(cut, m.ps, self.geometry);
        Ok(m.next <= cut && file_len(&self.dir)? <= (allowed * m.ps) as u64)
    }

    fn round(&mut self, cut: usize) -> R<()> {
        self.reopen()?;
        let mut previous_remaining = usize::MAX;
        for pass in 1..=MAX_PASSES {
            if self.limit().is_some() {
                break;
            }
            let s = self.scan()?;
            let remaining = s.l.live_range(cut, s.l.next);
            if remaining == 0 {
                break;
            }
            if pass >= 3 && remaining >= previous_remaining {
                break;
            }
            previous_remaining = remaining;
            let mut tail = s.ops(cut, s.l.next)?;
            tail.sort_by(|a, b| b.pages.cmp(&a.pages).then(b.page.cmp(&a.page)));
            let mut deferred = Vec::new();
            let mut runs = s.l.free_runs(cut);
            for op in tail.iter().filter(|o| o.pages > 1) {
                if pass > 1 && op.pages > 1 && op.dup.is_none() {
                    deferred.push(op.clone());
                    continue;
                }
                if let Some(run) = runs.iter_mut().find(|x| x.1 >= op.pages) {
                    run.0 += op.pages;
                    run.1 -= op.pages;
                } else if pass > 1 || !runs.iter().any(|x| x.1 >= op.pages) {
                    deferred.push(op.clone());
                }
            }
            drop(s);
            deferred.sort_by_key(|a| std::cmp::Reverse(a.page));
            deferred.truncate(16);
            for op in &deferred {
                self.defragment(op, cut)?;
            }
            let ids: HashSet<_> = deferred
                .iter()
                .map(|o| (o.table, o.key.clone(), o.dup.clone()))
                .collect();
            tail.retain(|o| !ids.contains(&(o.table, o.key.clone(), o.dup.clone())));
            self.apply_batches(tail)?;

            // A further commit moves free-list pages away from the end.
            for _ in 0..3 {
                if self.limit().is_some() {
                    break;
                }
                let s = self.scan()?;
                let tail_user = (cut.min(s.l.next)..s.l.next)
                    .filter(|&p| s.l.state[p] == LIVE)
                    .count();
                let tail_all = s.l.live_range(cut, s.l.next);
                if tail_all == 0 || tail_user > 8 {
                    break;
                }
                let low = self.touch_low(&s, cut)?;
                drop(s);
                self.apply(&[low], "relocate")?;
            }
        }
        self.db()?.sync(true)?;
        self.release_mapped_pages();
        if self.done(cut)? {
            return Ok(());
        }
        self.reopen()?;
        for attempt in 0..5 {
            // Final shrinking is allowed after the write limit, but not after the time limit.
            if Instant::now() >= self.deadline {
                break;
            }
            self.final_attempt(cut, attempt)?;
            crash_point("shrunk", self.commits);
            if self.done(cut)? {
                break;
            }
            if meta(&self.file)?.next <= cut {
                let s = self.scan()?;
                let low = self.touch_low(&s, cut)?;
                drop(s);
                self.apply(&[low], "shrink")?;
                break;
            }
        }
        if !self.done(cut)? {
            let s = self.scan()?;
            let user = (cut.min(s.l.next)..s.l.next)
                .filter(|&p| s.l.state[p] == LIVE)
                .count();
            drop(s);
            if user == 0 {
                for lifo in [true, false] {
                    if self.limit().is_some() || self.done(cut)? {
                        break;
                    }
                    self.move_free_list(cut, lifo)?;
                }
            }
        }
        self.db()?.sync(true)?;
        Ok(())
    }

    /// Makes the database read its free list, so that a free tail is returned and truncated.
    fn final_attempt(&mut self, cut: usize, attempt: usize) -> R<()> {
        let s = self.scan()?;
        if s.l.next <= cut {
            let low = self.touch_low(&s, cut)?;
            drop(s);
            return self.apply(&[low], "shrink");
        }
        let ps = s.l.ps;
        let low = self.touch_low(&s, cut)?;
        let max_probe_pages = (PROBE_ROW_BYTES / ps).saturating_add(1).max(2);
        if attempt == 4 {
            // The free list itself can occupy the end of the file. Use up existing free runs
            // with bounded temporary values so that the database reads the remaining
            // free-list records, then remove every temporary row before committing.
            if (cut.min(s.l.next)..s.l.next).any(|p| s.l.state[p] == LIVE) {
                drop(s);
                return Ok(());
            }
            let free = s.l.state.iter().filter(|&&x| x == layout::FREE).count();
            let target = free * 4 / 5;
            let mut free_runs: Vec<usize> =
                s.l.free_runs(s.l.next)
                    .into_iter()
                    .map(|(_, n)| n)
                    .filter(|&n| n >= 2)
                    .collect();
            free_runs.sort_unstable_by(|a, b| b.cmp(a));
            let mut widths = Vec::new();
            let mut planned = 0usize;
            let mut planned_bytes = 0usize;
            for mut rem in free_runs {
                while rem >= 2 && planned < target && widths.len() < 512 {
                    let w = rem.min(max_probe_pages);
                    let bytes = w.saturating_mul(ps);
                    if planned_bytes.saturating_add(bytes) > PROBE_BYTES {
                        break;
                    }
                    widths.push(w);
                    planned = planned.saturating_add(w);
                    planned_bytes = planned_bytes.saturating_add(bytes);
                    rem -= w;
                }
                if planned >= target
                    || widths.len() >= 512
                    || planned_bytes.saturating_add(2 * ps) > PROBE_BYTES
                {
                    break;
                }
            }
            drop(s);
            let max_w = widths.iter().copied().max().unwrap_or(2);
            let buf = vec![0u8; max_w * ps - ps];
            let file_before = file_len(&self.dir)?;
            let mut grew = self.grew()?;
            let mut aborted = false;
            {
                let tx = self.db()?.begin_rw_txn()?;
                self.rewrite(&tx, &low)?;
                {
                    let main = tx.open_table(None)?;
                    let base = temporary_key(&tx, &main, b"~xone-reclaim-fill")?;
                    let mut keys = Vec::new();
                    let mut used = 0usize;
                    for (i, n) in widths.into_iter().enumerate() {
                        if grew || Instant::now() >= self.deadline {
                            break;
                        }
                        if file_len(&self.dir)? > file_before {
                            break;
                        }
                        let bytes = n.saturating_mul(ps);
                        if used.saturating_add(bytes) > PROBE_BYTES {
                            break;
                        }
                        let mut k = base.clone();
                        k.extend_from_slice(&(i as u32).to_be_bytes());
                        let k = temporary_key(&tx, &main, &k)?;
                        tx.put(&main, &k, &buf[..n * ps - ps], WriteFlags::NO_OVERWRITE)?;
                        keys.push(k);
                        used = used.saturating_add(bytes);
                        grew = self.grew()?;
                    }
                    note_probe_bytes(used);
                    crash_point("temporary", self.commits);
                    let removed = remove_temporary_before(&tx, &main, &keys, Some(self.deadline))?;
                    grew = grew || self.grew()?;
                    if !removed || Instant::now() >= self.deadline {
                        aborted = true;
                        // Dropping the transaction aborts it.
                    } else if !grew {
                        tx.commit()?;
                    }
                }
            }
            if aborted {
                return Ok(());
            }
            if grew {
                return self.apply(&[low], "shrink");
            }
            self.committed("shrink", low.pages);
            return Ok(());
        }
        if attempt >= 2 {
            drop(s);
            return self.apply(&[low], "shrink");
        }
        let mut end = s.l.next;
        while end > 3 && s.l.state[end - 1] == layout::FREE {
            end -= 1;
        }
        if end == s.l.next {
            // No free tail to return: a probe would only add a temporary row.
            drop(s);
            return self.apply(&[low], "shrink");
        }
        let file_before = file_len(&self.dir)?;
        let file_pages = usize::try_from(file_before)? / ps;
        let all_runs = s.l.free_runs(s.l.next);
        let all = all_runs.iter().map(|x| x.1).max().unwrap_or(0);
        let lower = s.l.free_runs(end).iter().map(|x| x.1).max().unwrap_or(0);
        let tail = s.l.next - end;
        let (width, mut count) = if end + all + 1 + 128 <= file_pages && all < max_probe_pages {
            ((all + 1).max(2), 1usize)
        } else if lower >= max_probe_pages && tail >= max_probe_pages {
            // A free run below the tail exceeds the single-row heap cap. Probe at the cap
            // across every existing free run of that width so the free tail is still reached.
            let w = max_probe_pages;
            let fit: usize = all_runs.iter().map(|&(_, n)| n / w).sum();
            (w, fit.clamp(1, 512))
        } else {
            let w = (lower + 1).clamp(2, max_probe_pages);
            let w = if w * 2 > tail { (tail / 2).max(2) } else { w };
            (w, (tail / w).clamp(1, 512))
        };
        let row_bytes = width.saturating_mul(ps).max(1);
        count = count.min((PROBE_BYTES / row_bytes).max(1));
        drop(s);
        let mut aborted = false;
        {
            let tx = self.db()?.begin_rw_txn()?;
            self.rewrite(&tx, &low)?;
            {
                let main = tx.open_table(None)?;
                let key = temporary_key(&tx, &main, b"~xone-reclaim-probe")?;
                let mut keys = Vec::new();
                let mut grew = self.grew()?;
                // Reuse one bounded heap buffer; probes fit in existing free runs and stop
                // before a row once the file is longer than it was before this attempt.
                let len = width * ps - ps;
                let probe = vec![0u8; len];
                let mut used = 0usize;
                for _ in 0..count {
                    if grew || Instant::now() >= self.deadline {
                        break;
                    }
                    if file_len(&self.dir)? > file_before {
                        break;
                    }
                    if used.saturating_add(row_bytes) > PROBE_BYTES {
                        break;
                    }
                    let mut k = key.clone();
                    k.extend_from_slice(&(keys.len() as u32).to_be_bytes());
                    let k = temporary_key(&tx, &main, &k)?;
                    tx.put(&main, &k, &probe, WriteFlags::NO_OVERWRITE)?;
                    keys.push(k);
                    used = used.saturating_add(row_bytes);
                    grew = self.grew()?;
                }
                note_probe_bytes(used);
                crash_point("temporary", self.commits);
                let removed = remove_temporary_before(&tx, &main, &keys, Some(self.deadline))?;
                grew = grew || self.grew()?;
                if grew {
                    // Dropping the transaction aborts it: the file is not left longer.
                    return Ok(());
                }
                if !removed || Instant::now() >= self.deadline {
                    aborted = true;
                    // Dropping the transaction aborts it.
                }
            }
            if !aborted {
                tx.commit()?;
            }
        }
        if aborted {
            return Ok(());
        }
        self.committed("shrink", low.pages);
        Ok(())
    }
}

impl Runner {
    /// Combines sparse adjacent storage leaves without changing any stored row.
    fn merge_sparse(&mut self) -> R<()> {
        self.reopen()?;
        let s = self.scan()?;
        let groups = s.sparse_groups("HashedStorages")?;
        let saved: usize = groups.iter().map(|(_, n)| *n).sum();
        drop(s);
        if saved * self.geometry.ps < (4 << 20) {
            return Ok(());
        }
        let started = Instant::now();
        let merge_time = (self.limits.time / 3).max(Duration::from_secs(1));
        // One transaction rewrites at most one batch of pages, so its copy-on-write pages fit
        // in the free pages of a database that is not nearly full.
        let mut first = 0;
        while first < groups.len() {
            let mut n = 0;
            let mut cost_pages = 0;
            while first + n < groups.len() && n < 256 {
                let (keys, saved) = &groups[first + n];
                let cost = (keys.len() / 2).max(saved + 1);
                if n > 0 && cost_pages + cost > self.batch_pages() {
                    break;
                }
                cost_pages += cost;
                n += 1;
            }
            let batch = &groups[first..first + n];
            first += n;
            if self.limit().is_some() || started.elapsed() >= merge_time || self.grew()? {
                break;
            }
            let mut pages = 0;
            let grew = {
                let tx = self.db()?.begin_rw_txn()?;
                let t = tx.open_table(Some("HashedStorages"))?;
                for (keys, saved) in batch {
                    if Instant::now() >= self.deadline {
                        return Err("time limit reached".into());
                    }
                    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(keys.len());
                    for k in keys {
                        let v: Vec<u8> =
                            tx.get(&t, k)?.ok_or("storage row missing during merge")?;
                        rows.push((k.clone(), v));
                    }
                    for (k, _) in &rows {
                        if !tx.del(&t, k, None)? {
                            return Err("storage row missing at merge deletion".into());
                        }
                    }
                    for (k, v) in &rows {
                        tx.put(&t, k, v, WriteFlags::NO_OVERWRITE)?;
                    }
                    for (k, v) in &rows {
                        let now: Vec<u8> =
                            tx.get(&t, k)?.ok_or("storage row missing after merge")?;
                        if &now != v {
                            return Err("merged storage row differs from the stored row".into());
                        }
                    }
                    pages += (keys.len() / 2).max(saved + 1);
                }
                crash_point("before-commit", self.commits);
                let grew = self.grew()?;
                if !grew {
                    tx.commit()?;
                }
                grew
            };
            if grew {
                // The aborted transaction may have extended the file; stop merging.
                break;
            }
            self.committed("relocate", pages);
        }
        Ok(())
    }

    /// Reopens the database with another allocation order and makes small commits so that the
    /// remaining free-list pages leave the end of the file.
    fn move_free_list(&mut self, cut: usize, lifo: bool) -> R<()> {
        self.db = None;
        self.db = Some(open_ordered(&self.dir, self.geometry, true, lifo)?);
        let mut result = Ok(());
        for _ in 0..3 {
            if self.done(cut)? || self.limit().is_some() {
                break;
            }
            let attempt = (|| -> R<()> {
                let s = self.scan()?;
                let low = self.touch_low(&s, cut)?;
                drop(s);
                self.apply(&[low], "shrink")
            })();
            if let Err(e) = attempt {
                result = Err(e);
                break;
            }
        }
        self.reopen()?;
        result
    }
}

fn same(a: &Op, b: &Op) -> bool {
    a.table == b.table && a.key == b.key && a.dup == b.dup
}

/// Target length in pages. A finer temporary growth step leaves some free pages for the
/// copy-on-write transactions that move the tail, but never aims above the configured step.
fn cutoff(live: usize, ps: usize, g: Meta, original: Meta) -> usize {
    let min_slack = ((256usize << 10) / ps).max(4);
    let lower = original.lower.div_ceil(ps);
    let coarse_step = (original.grow / ps).max(1);
    let coarse = (live + min_slack)
        .div_ceil(coarse_step)
        .saturating_mul(coarse_step)
        .max(lower);
    let step = (g.grow / ps).max(1);
    if step >= coarse_step {
        return coarse;
    }
    let slack = min_slack.max((live / 256).min((32usize << 20) / ps));
    let aligned = (live + slack)
        .div_ceil(step)
        .saturating_mul(step)
        .max(lower)
        .min(coarse);
    // The engine rounds the last page plus a small reserve up to the next growth step.
    // Keep that reserve below the boundary so the file can shrink to this step.
    let margin = 64;
    if aligned.is_multiple_of(step) && aligned > live + margin + 4 && aligned > lower + margin {
        aligned - margin
    } else {
        aligned
    }
}

/// File length in pages allowed for a relocation cutoff.
fn file_limit(cut: usize, ps: usize, g: Meta) -> usize {
    let step = (g.grow / ps).max(1);
    if step > 64 && cut % step == step - 64 {
        cut + 64
    } else {
        cut
    }
}

/// Reclaims free pages of the closed database at dir in place. The caller holds the datadir
/// lock. A pass that stops at a limit leaves every committed row intact and reports an
/// incomplete result. It never writes a second copy of the database.
pub fn reclaim(dir: &Path) -> std::result::Result<Reclaimed, String> {
    reclaim_with(dir, ReclaimLimits::default())
}

pub fn reclaim_with(dir: &Path, limits: ReclaimLimits) -> std::result::Result<Reclaimed, String> {
    reclaim_inner(dir, limits).map_err(|e| e.to_string())
}

fn reclaim_inner(dir: &Path, limits: ReclaimLimits) -> R<Reclaimed> {
    recover_inner(dir)?;
    let started = Instant::now();
    let canonical = fs::canonicalize(dir)?;
    let dir = canonical.as_path();
    if !dir.join("mdbx.dat").is_file() {
        return Err(format!("{}: no database", dir.display()).into());
    }
    // Let the database itself decide whether the file is readable before trusting its metadata.
    {
        let ro = Db::open_with_options(
            dir,
            DatabaseOptions {
                max_tables: Some(64),
                mode: Mode::ReadOnly,
                ..Default::default()
            },
        )?;
        let id = ro.info()?.last_txnid();
        drop(ro);
        let m = read_meta(dir)?;
        if u64::try_from(id).ok() != Some(m.txn) {
            return Err("database metadata does not match the committed transaction".into());
        }
    }
    let geometry = read_meta(dir)?;
    let before = file_len(dir)?;
    let original_geometry = geometry;
    let mut geometry = geometry;
    // Truncate in smaller steps during reclamation. The saved marker restores the geometry
    // from before the pass, including after an interruption.
    if geometry.grow > (1 << 20) {
        geometry.grow = if before <= geometry.grow as u64 {
            1 << 20
        } else {
            geometry.grow.min(4 << 20)
        };
    }
    let mut report = Reclaimed {
        before,
        after: before,
        ..Reclaimed::default()
    };
    let deadline = started
        .checked_add(limits.time)
        .unwrap_or_else(|| started + Duration::from_secs(120));

    let initial_cut = {
        let f = File::open(dir.join("mdbx.dat"))?;
        let s = scan_file(&f, Some(deadline))?;
        let ps = s.l.ps;
        let cut = cutoff(s.l.live(), ps, geometry, original_geometry);
        let allowed = file_limit(cut, ps, geometry);
        if s.l.next <= cut && before <= (allowed * ps) as u64 {
            report.complete = true;
            return Ok(report);
        }
        (
            cut,
            cutoff(s.l.live(), ps, original_geometry, original_geometry),
        )
    };
    let (initial_cut, mut coarse_cut) = initial_cut;

    save_geometry(dir, original_geometry)?;
    crash_point("saved", 0);
    let write_limit = limits
        .write_bytes
        .unwrap_or_else(|| before.saturating_mul(2).max(1 << 30));
    let mut runner = Runner {
        db: None,
        file: File::open(dir.join("mdbx.dat"))?,
        dir: dir.to_owned(),
        geometry,
        tables: Vec::new(),
        commits: 0,
        written: 0,
        deadline,
        limits,
        write_limit,
        before,
        written_since_unmap: 0,
    };
    let mut cut = initial_cut;
    let mut result: R<()> = Ok(());
    match runner.merge_sparse() {
        Ok(()) => {
            let f = &runner.file;
            match scan_file(f, Some(deadline)) {
                Ok(s) => {
                    let next_cut = cutoff(s.l.live(), s.l.ps, runner.geometry, original_geometry);
                    cut = cut.min(next_cut);
                    coarse_cut = coarse_cut.min(cutoff(
                        s.l.live(),
                        s.l.ps,
                        original_geometry,
                        original_geometry,
                    ));
                }
                Err(_) if Instant::now() >= deadline => {
                    report.stopped = Some("time limit reached".into());
                }
                Err(e) => result = Err(e),
            }
        }
        Err(_) if Instant::now() >= deadline => {
            report.stopped = Some("time limit reached".into());
        }
        Err(e) => result = Err(e),
    }
    for _ in 0..MAX_ROUNDS {
        if result.is_err() || report.stopped.is_some() {
            break;
        }
        if let Some(l) = runner.limit() {
            report.stopped = Some(l.to_owned());
            break;
        }
        if let Err(e) = runner.round(cut) {
            match runner.limit() {
                Some(l) => report.stopped = Some(l.to_owned()),
                None => result = Err(e),
            }
            break;
        }
        match runner.done(cut) {
            Ok(true) => break,
            Ok(false) => {
                let near = (|| -> R<bool> {
                    let m = meta(&runner.file)?;
                    let len = file_len(dir)?;
                    Ok(geometry.grow < original_geometry.grow
                        && m.next <= cut
                        && len <= ((file_limit(cut, m.ps, geometry) * m.ps + geometry.grow) as u64)
                        && runner.done(coarse_cut)?)
                })();
                match near {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
            }
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    report.commits = runner.commits;
    report.rewritten_bytes = runner.written;
    if report.stopped.is_none() {
        report.stopped = runner.limit().map(str::to_owned);
    }
    // Drop resident mapping pages before the environment closes, then restore geometry.
    runner.release_mapped_pages();
    drop(runner);
    recover_inner(dir)?;
    result?;
    report.after = file_len(dir)?;
    let m = read_meta(dir)?;
    // Reaching the boundary of the configured growth step is sufficient even when the
    // finer target could not be reached.
    let fine = m.next <= cut && report.after <= (file_limit(cut, m.ps, geometry) * m.ps) as u64;
    let coarse = m.next <= coarse_cut && report.after <= (coarse_cut * m.ps) as u64;
    report.complete = fine || coarse;
    if report.complete {
        report.stopped = None;
    } else if report.stopped.is_none() {
        report.stopped = Some("remaining pages could not be moved within the pass limit".into());
    }
    Ok(report)
}

#[cfg(test)]
static PROBE_TXN_PEAK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn note_probe_bytes(bytes: usize) {
    PROBE_TXN_PEAK.fetch_max(bytes, std::sync::atomic::Ordering::Relaxed);
}

// Per thread: reclaim runs on its caller's thread, so parallel tests cannot share the count.
#[cfg(test)]
thread_local! {
    static WRITE_MAPPING_RELEASES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_write_mapping_release() {
    WRITE_MAPPING_RELEASES.with(|n| n.set(n.get().saturating_add(1)));
}

#[cfg(test)]
pub(super) fn write_mapping_releases() -> u64 {
    WRITE_MAPPING_RELEASES.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn reset_write_mapping_releases() {
    WRITE_MAPPING_RELEASES.with(|n| n.set(0));
}

#[cfg(not(test))]
fn note_probe_bytes(_bytes: usize) {}

#[cfg(not(test))]
fn crash_point(_phase: &str, _commits: usize) {}

#[cfg(test)]
fn crash_point(phase: &str, commits: usize) {
    tests::crash_point(phase, commits);
}

#[cfg(test)]
#[path = "reclaim_tests.rs"]
mod tests;
