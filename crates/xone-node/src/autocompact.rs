//! Opt-in automatic compaction after a safe checkpoint.
//! A live node never replaces an open database; due work runs at a clean stop, at the next start,
//! or in the foreground with `xone db compact`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

/// 1 while `chain.mdbx.old` sits beside `chain.mdbx` after the start repair
/// (`xone_db_orphaned_old`).
pub static ORPHANED_OLD: AtomicU64 = AtomicU64::new(0);

/// Notes a `chain.mdbx.old` left beside `chain.mdbx` once [`repair`] has run: the swap is
/// finished, so the copy is no longer needed and only takes disk space.
pub fn note_orphaned_old(store: &Path) -> bool {
    let orphan = store.join("chain.mdbx").exists() && store.join("chain.mdbx.old").exists();
    ORPHANED_OLD.store(u64::from(orphan), Relaxed);
    if orphan {
        tracing::warn!(
            path = %store.join("chain.mdbx.old").display(),
            "db: chain.mdbx.old is left beside chain.mdbx after compaction; it is not needed and takes disk space"
        );
    }
    orphan
}

/// Default minimum interval between automatic compactions (24 hours).
pub const DEFAULT_INTERVAL_SECS: u64 = 24 * 60 * 60;

pub fn stamp_path(store: &Path) -> PathBuf {
    store.join("last-compact")
}

pub fn last_compact_secs(store: &Path) -> Option<u64> {
    let t = std::fs::read_to_string(stamp_path(store)).ok()?;
    t.trim().parse().ok()
}

pub fn record_compact(store: &Path) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    std::fs::create_dir_all(store).map_err(|e| format!("{}: {e}", store.display()))?;
    std::fs::write(stamp_path(store), format!("{now}\n"))
        .map_err(|e| format!("{}: {e}", stamp_path(store).display()))
}

pub fn is_due(store: &Path, interval_secs: u64) -> bool {
    match last_compact_secs(store) {
        None => store.join("chain.mdbx").exists(),
        Some(t) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(t);
            now.saturating_sub(t) >= interval_secs.max(1)
        }
    }
}

/// Mark that prune or finalization happened so a later start can compact if due.
pub fn note_work(store: &Path) -> Result<(), String> {
    let p = store.join("compact-work");
    std::fs::create_dir_all(store).map_err(|e| format!("{}: {e}", store.display()))?;
    std::fs::write(&p, b"1").map_err(|e| format!("{}: {e}", p.display()))
}

pub fn has_work(store: &Path) -> bool {
    store.join("compact-work").exists()
}

/// Cleared only after a compaction has succeeded, so a failed rewrite keeps the work due.
pub fn clear_work(store: &Path) {
    let _ = std::fs::remove_file(store.join("compact-work"));
}

/// Present from just before the first swap rename until after the second: the compacted
/// copy is complete while it exists.
const SWAP_MARKER: &str = "compact-swap";

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Present while a swap that does not keep the previous database (`--keep-old`) is under way,
/// until `chain.mdbx.old` is removed: a `chain.mdbx.old` beside it is an orphan of a stop.
const DISCARD_OLD: &str = "compact-discard-old";

/// Bytes held by a directory tree, for the log of a removed orphan.
fn dir_bytes(dir: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_bytes(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// Removes `chain.mdbx.old` left by a swap that a stop interrupted after the compacted database
/// was in place, once `chain.mdbx` holds a database. Only a swap that meant to discard it leaves
/// [`DISCARD_OLD`], so a previous database kept on purpose (`--keep-old`) stays.
fn discard_orphan_old(store: &Path) -> Result<Option<String>, String> {
    let discard = store.join(DISCARD_OLD);
    let src = store.join("chain.mdbx");
    let bak = store.join("chain.mdbx.old");
    if !discard.exists() || !src.join("mdbx.dat").exists() {
        return Ok(None);
    }
    let mut msg = None;
    if bak.exists() {
        let bytes = dir_bytes(&bak);
        std::fs::remove_dir_all(&bak).map_err(|e| format!("{}: {e}", bak.display()))?;
        msg = Some(format!(
            "removed orphaned {} ({bytes} bytes)",
            bak.display()
        ));
    }
    remove_discard_record(&discard)?;
    sync_dir(store);
    Ok(msg)
}

/// Removes the [`DISCARD_OLD`] record. A record that is already gone is fine; any other failure
/// is an error, so a record left behind cannot make a later `repair` delete a `chain.mdbx.old`
/// that `--keep-old` kept.
fn remove_discard_record(discard: &Path) -> Result<(), String> {
    match std::fs::remove_file(discard) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {e}", discard.display()))
        }
        _ => Ok(()),
    }
}

/// The head hash a slot filter is stamped with: the manifest's, or zero without one.
fn slot_filter_head(env: &xone_db::mdbx::Env) -> xone_db::B256 {
    env.read()
        .ok()
        .and_then(|rd| rd.get(xone_db::mdbx::T::Meta, xone_db::MANIFEST_KEY).ok()?)
        .and_then(|b| xone_db::Manifest::decode(&b).ok())
        .map_or(xone_db::B256::ZERO, |m| m.head_hash)
}

fn open_db(store: &Path) -> Result<xone_db::mdbx::Env, String> {
    let names: Vec<&str> = xone_db::mdbx::T::ALL.iter().map(|t| t.name()).collect();
    xone_db::mdbx::Env::open(&store.join("chain.mdbx"), &names).map_err(|e| e.to_string())
}

/// Opens `chain.mdbx` for reading only: nothing is written, so the stored geometry, the
/// transaction id and the file length stay as they are.
fn open_db_read_only(store: &Path) -> Result<xone_db::mdbx::Env, String> {
    xone_db::mdbx::Env::open_read_only(&store.join("chain.mdbx")).map_err(|e| e.to_string())
}

/// After a compaction gave `chain.mdbx` a new transaction id: re-stamps (or rebuilds) an existing
/// `slot-filter.bin` so the next open still attaches it. A failure only leaves the filter off.
fn refresh_slot_filter(store: &Path, before_txnid: Option<u64>) {
    let file = store.join(xone_db::slotfilter::FILE_NAME);
    if !file.exists() {
        return;
    }
    // A read-write open applies the geometry of its caller and commits, which would replace the
    // geometry the database had (and append pages to a file that was just truncated).
    let r = open_db_read_only(store).and_then(|env| {
        let head = slot_filter_head(&env);
        match before_txnid {
            Some(before) => env.refresh_slot_filter(&file, head, before),
            // the source transaction id was not read: the file cannot be shown current, rebuild
            None => rebuild_slot_filter(&env, &file, head),
        }
    });
    match r {
        Ok(Some(m)) => eprintln!("db: {m} after compaction"),
        Ok(None) => {}
        Err(e) => eprintln!("db: absent-slot filter not refreshed after compaction: {e}"),
    }
}

/// Rebuilds an existing `slot-filter.bin` from the rows, at the size the file has now.
fn rebuild_slot_filter(
    env: &xone_db::mdbx::Env,
    file: &Path,
    head: xone_db::B256,
) -> Result<Option<String>, String> {
    let len = std::fs::metadata(file).map_or(0, |m| m.len());
    let bytes = len.saturating_sub(68) / 64 * 64;
    if bytes == 0 {
        return Ok(None);
    }
    let n = env.build_slot_filter(file, bytes, head)?;
    Ok(Some(format!(
        "absent-slot filter rebuilt over {n} storage rows"
    )))
}

/// Builds `slot-filter.bin` (`--state.slot-filter-mb`) over the storage rows `chain.mdbx` holds
/// now, after a snap install and its compaction. Returns the rows.
pub fn build_slot_filter(store: &Path, mb: u32) -> Result<u64, String> {
    let env = open_db(store)?;
    let head = slot_filter_head(&env);
    let file = store.join(xone_db::slotfilter::FILE_NAME);
    env.build_slot_filter(&file, u64::from(mb) << 20, head)
}

/// Whether [`repair`] has something to finish, restore or remove in `store`.
fn repair_pending(store: &Path) -> bool {
    // A fresh datadir, or a database kept elsewhere, has no chain.mdbx and no leftovers.
    (!store.join("chain.mdbx").exists() && store.join("chain.mdbx.compact").exists())
        || store.join(SWAP_MARKER).exists()
        || store.join(DISCARD_OLD).exists()
        || store.join("chain.mdbx.old").exists()
        || xone_db::mdbx::reclaim_pending(&store.join("chain.mdbx"))
}

/// Finishes or undoes a swap that a stop interrupted. The caller must hold the datadir lock:
/// restoring the geometry of an interrupted in-place reclamation opens `chain.mdbx`
/// read-write, which must not race with a reclamation running in another process. With no `chain.mdbx`: a complete
/// compacted copy (marker present) is put in place, else the previous database is put back. A
/// stale marker next to a `chain.mdbx` is removed. A `chain.mdbx.old` orphaned by a stop after
/// the compacted database was in place is removed when that swap meant to discard it.
pub fn repair(store: &Path) -> Result<Option<String>, String> {
    let src = store.join("chain.mdbx");
    let dst = store.join("chain.mdbx.compact");
    let bak = store.join("chain.mdbx.old");
    let marker = store.join(SWAP_MARKER);
    let rename = |a: &Path, b: &Path| {
        std::fs::rename(a, b).map_err(|e| format!("{} -> {}: {e}", a.display(), b.display()))
    };
    let mut msg = if src.exists() {
        marker
            .exists()
            .then(|| "compaction swap had finished; marker removed".to_owned())
    } else if marker.exists() && dst.exists() {
        rename(&dst, &src)?;
        Some("finished an interrupted compaction swap".to_owned())
    } else if bak.exists() {
        rename(&bak, &src)?;
        Some("restored the previous database after an interrupted compaction".to_owned())
    } else {
        None
    };
    if msg.is_some() && marker.exists() {
        sync_dir(store);
        let _ = std::fs::remove_file(&marker);
        sync_dir(store);
    }
    // Geometry of an interrupted in-place reclamation is restored whether or not autocompact
    // is still enabled. Swap recovery above runs first, so this acts on the installed database.
    if xone_db::mdbx::recover_reclaim_geometry(&src)? {
        let m = "restored database geometry after an interrupted in-place reclamation".to_owned();
        msg = Some(match msg {
            Some(prev) => format!("{prev}; {m}"),
            None => m,
        });
    }
    if let Some(cleaned) = discard_orphan_old(store)? {
        msg = Some(match msg {
            Some(m) => format!("{m}; {cleaned}"),
            None => cleaned,
        });
    }
    Ok(msg)
}

/// Compact `store/chain.mdbx` into a replacement directory and swap it in.
/// The caller must already hold the datadir lock and no other compact may run.
pub fn run(store: &Path, keep_old: bool) -> Result<String, String> {
    use xone_db::mdbx;
    // an interrupted swap is repaired first, so `.old` is never removed while it is the only copy
    if let Some(m) = repair(store)? {
        eprintln!("db: {m}");
    }
    let src = store.join("chain.mdbx");
    if !src.exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    // before anything is created or removed: a schema this build does not read is left as it is
    mdbx::refuse_newer_schema(&src)?;
    let dst = store.join("chain.mdbx.compact");
    if dst.exists() {
        std::fs::remove_dir_all(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    }
    // the transaction id a current slot-filter.bin carries; read before the copy, while nothing
    // writes. If it cannot be read, the filter is rebuilt after the swap.
    let before_txnid = open_db(store).and_then(|env| env.last_txn_id().map_err(|e| e.to_string()));
    let before_txnid = match before_txnid {
        Ok(t) => Some(t),
        Err(e) => {
            eprintln!("db: transaction id before compaction not read: {e}");
            None
        }
    };
    let n = mdbx::compact(&src, &dst).map_err(|e| e.to_string())?;
    let bak = store.join("chain.mdbx.old");
    if bak.exists() {
        std::fs::remove_dir_all(&bak).map_err(|e| format!("{}: {e}", bak.display()))?;
    }
    let marker = store.join(SWAP_MARKER);
    let discard = store.join(DISCARD_OLD);
    // before the swap: a stop after the compacted database is in place leaves an orphan that
    // repair removes, unless the previous database is kept on purpose
    if keep_old {
        // a record an earlier swap could not remove must not outlive this kept copy
        remove_discard_record(&discard)?;
    } else {
        let f =
            std::fs::File::create(&discard).map_err(|e| format!("{}: {e}", discard.display()))?;
        f.sync_all()
            .map_err(|e| format!("{}: {e}", discard.display()))?;
    }
    {
        let f = std::fs::File::create(&marker).map_err(|e| format!("{}: {e}", marker.display()))?;
        f.sync_all()
            .map_err(|e| format!("{}: {e}", marker.display()))?;
    }
    sync_dir(store);
    std::fs::rename(&src, &bak).map_err(|e| format!("rename old database: {e}"))?;
    sync_dir(store);
    std::fs::rename(&dst, &src).map_err(|e| format!("install compacted database: {e}"))?;
    sync_dir(store);
    // a stamp that cannot be written only makes the next run due sooner
    if let Err(e) = record_compact(store) {
        eprintln!("db: compaction stamp not written: {e}");
    }
    refresh_slot_filter(store, before_txnid);
    let msg = if keep_old {
        format!(
            "compacted {n} row(s); previous database left at {}",
            bak.display()
        )
    } else {
        std::fs::remove_dir_all(&bak).map_err(|e| format!("remove previous database: {e}"))?;
        remove_discard_record(&discard)?;
        format!("compacted {n} row(s)")
    };
    // last: while it exists, repair finishes the swap and removes an orphaned previous database
    let _ = std::fs::remove_file(&marker);
    sync_dir(store);
    Ok(msg)
}

/// Reclaims free pages inside the existing database, without a second copy or a swap.
/// The caller must already hold the datadir lock and the database must be closed.
pub fn run_in_place(store: &Path) -> Result<String, String> {
    use xone_db::mdbx;
    if let Some(m) = repair(store)? {
        eprintln!("db: {m}");
    }
    let src = store.join("chain.mdbx");
    if !src.exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    mdbx::refuse_newer_schema(&src)?;
    let filter = store.join(xone_db::slotfilter::FILE_NAME).exists();
    let before_txnid = if filter {
        Some(
            mdbx::Env::open_read_only(&src)
                .and_then(|env| env.last_txn_id())
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let started = std::time::Instant::now();
    let result = mdbx::reclaim(&src);
    if filter && matches!(&result, Ok(r) if r.commits > 0) {
        // The refresh only reads the database, so it keeps the geometry and the file length.
        // A failed pass keeps its own error.
        refresh_slot_filter(store, before_txnid);
    }
    let r = result?;
    let msg = format!(
        "reclaimed in place: {} -> {} bytes, {} transaction(s), {} bytes rewritten, {:.1} s",
        r.before,
        r.after,
        r.commits,
        r.rewritten_bytes,
        started.elapsed().as_secs_f64()
    );
    if !r.complete {
        return Err(format!(
            "{msg}; incomplete: {}; database kept, pending work retained",
            r.stopped.as_deref().unwrap_or("limit reached")
        ));
    }
    if let Err(e) = record_compact(store) {
        eprintln!("db: compaction stamp not written: {e}");
    }
    Ok(msg)
}

/// What [`after_import`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum AfterImport {
    /// `chain.mdbx` was rewritten and swapped in: its size in bytes before and after, and the
    /// message of [`run`].
    Compacted {
        before: u64,
        after: u64,
        message: String,
    },
    /// Nothing was changed, and why.
    Skipped(String),
}

/// Free pages below which a compaction after an import is not worth the rewrite (64 MiB).
pub const MIN_RECLAIM_BYTES: u64 = 64 << 20;

/// Freelist ratio (percent of used bytes) above which post-snap-sync compaction runs.
pub const SNAP_COMPACT_FREELIST_PCT: u64 = 5;

fn db_file_len(db: &Path) -> u64 {
    std::fs::metadata(db.join("mdbx.dat")).map_or(0, |m| m.len())
}

/// Compacts `store/chain.mdbx` once a one-shot import has finished and its `Core` is dropped (so
/// the last blocks are steady and the datadir lock is free). `free_bytes` is the free space of the
/// volume. It swaps the database exactly as `xone db compact` does ([`run`]: marker, two renames,
/// [`repair`] at the next start), so a stop at any point leaves the previous or the compacted
/// database whole. A bulk import commits one block at a time, and the pages each commit rewrites
/// stay as free pages until compaction; the datadir is then mostly free pages.
///
/// Skipped, with nothing changed, when fewer than `min_reclaim` bytes are free pages, or when the
/// volume cannot hold the copy (the live rows, an eighth more, and one growth step) beside the
/// old database. The old database is removed only after the compacted one is in place.
pub fn after_import(
    store: &Path,
    free_bytes: u64,
    min_reclaim: u64,
) -> Result<AfterImport, String> {
    use xone_db::mdbx;
    if let Some(m) = repair(store)? {
        eprintln!("db: {m}");
    }
    let db = store.join("chain.mdbx");
    if !db.exists() {
        return Ok(AfterImport::Skipped("no chain database".into()));
    }
    // exclusive: a running node holds this lock
    let _lock = match xone_db::segments::OsDir::open(store) {
        Ok(l) => l,
        Err(e) => return Ok(AfterImport::Skipped(format!("datadir lock: {e}"))),
    };
    let (live, reclaim) = {
        let env = mdbx::Env::open_read_only(&db).map_err(|e| e.to_string())?;
        let (_, used) = env.size().map_err(|e| e.to_string())?;
        let free = env.freelist_bytes().map_err(|e| e.to_string())?;
        (used.saturating_sub(free), free)
    };
    if reclaim < min_reclaim {
        return Ok(AfterImport::Skipped(format!(
            "{reclaim} bytes of free pages, below {min_reclaim}"
        )));
    }
    let need = live
        .saturating_add(live / 8)
        .saturating_add(mdbx::DEFAULT_GROWTH_STEP as u64);
    if free_bytes < need {
        return Ok(AfterImport::Skipped(format!(
            "{free_bytes} bytes free, the copy needs about {need}"
        )));
    }
    let before = db_file_len(&db);
    let message = run(store, false)?;
    Ok(AfterImport::Compacted {
        before,
        after: db_file_len(&db),
        message,
    })
}

/// What [`defer_after_snap_sync`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum DeferredCompact {
    /// Free pages exceeded the threshold: `compact-work` was written so a clean stop or the next
    /// start with `--db.autocompact` (or `xone db compact`) reclaims them without blocking follower start.
    Deferred { used: u64, reclaim: u64 },
    /// Compaction is not needed (or no database exists), and why.
    Skipped(String),
}

/// Checks `store/chain.mdbx` free pages after a snap sync install and records `compact-work`
/// instead of blocking follower startup with a synchronous rewrite.
pub fn defer_after_snap_sync(
    store: &Path,
    min_freelist_pct: u64,
) -> Result<DeferredCompact, String> {
    use xone_db::mdbx;
    if let Some(m) = repair(store)? {
        eprintln!("db: {m}");
    }
    let db = store.join("chain.mdbx");
    if !db.exists() {
        return Ok(DeferredCompact::Skipped("no chain database".into()));
    }
    let (used, reclaim) = {
        let env = mdbx::Env::open_read_only(&db).map_err(|e| e.to_string())?;
        let (_, used) = env.size().map_err(|e| e.to_string())?;
        let free = env.freelist_bytes().map_err(|e| e.to_string())?;
        (used, free)
    };
    let exceeds_pct = used > 0
        && u128::from(reclaim).saturating_mul(100)
            >= u128::from(used).saturating_mul(u128::from(min_freelist_pct));
    if reclaim == 0 || (!exceeds_pct && reclaim < MIN_RECLAIM_BYTES) {
        return Ok(DeferredCompact::Skipped(format!(
            "{reclaim} bytes of free pages out of {used} used (below {min_freelist_pct}% and {MIN_RECLAIM_BYTES} bytes)"
        )));
    }
    note_work(store)?;
    Ok(DeferredCompact::Deferred { used, reclaim })
}

/// Compacts `store/chain.mdbx` after a snap sync finishes and drops its store, when free pages
/// exceed `min_freelist_pct` percent of used bytes (or [`MIN_RECLAIM_BYTES`]) and the volume has
/// space for the compacted copy beside the old database. Reuses the crash-safe swap of [`run`].
pub fn after_snap_sync(
    store: &Path,
    free_bytes: u64,
    min_freelist_pct: u64,
) -> Result<AfterImport, String> {
    use xone_db::mdbx;
    if let Some(m) = repair(store)? {
        eprintln!("db: {m}");
    }
    let db = store.join("chain.mdbx");
    if !db.exists() {
        return Ok(AfterImport::Skipped("no chain database".into()));
    }
    let _lock = match xone_db::segments::OsDir::open(store) {
        Ok(l) => l,
        Err(e) => return Ok(AfterImport::Skipped(format!("datadir lock: {e}"))),
    };
    let (used, live, reclaim) = {
        let env = mdbx::Env::open_read_only(&db).map_err(|e| e.to_string())?;
        let (_, used) = env.size().map_err(|e| e.to_string())?;
        let free = env.freelist_bytes().map_err(|e| e.to_string())?;
        (used, used.saturating_sub(free), free)
    };
    let exceeds_pct = used > 0
        && u128::from(reclaim).saturating_mul(100)
            >= u128::from(used).saturating_mul(u128::from(min_freelist_pct));
    if reclaim == 0 || (!exceeds_pct && reclaim < MIN_RECLAIM_BYTES) {
        return Ok(AfterImport::Skipped(format!(
            "{reclaim} bytes of free pages out of {used} used (below {min_freelist_pct}% and {MIN_RECLAIM_BYTES} bytes)"
        )));
    }
    let need = live
        .saturating_add(live / 8)
        .saturating_add(mdbx::DEFAULT_GROWTH_STEP as u64);
    if free_bytes < need {
        return Ok(AfterImport::Skipped(format!(
            "{free_bytes} bytes free, the copy needs about {need}"
        )));
    }
    let before = db_file_len(&db);
    let message = run(store, false)?;
    Ok(AfterImport::Compacted {
        before,
        after: db_file_len(&db),
        message,
    })
}

/// At node start: if autocompact is on, work was noted, and the interval has passed,
/// compact before the live environment is opened.
pub fn maybe_at_start(
    store: &Path,
    enabled: bool,
    interval_secs: u64,
) -> Result<Option<String>, String> {
    let r = maybe_at_start_inner(store, enabled, interval_secs);
    if r.is_err() {
        crate::observe::metrics::AUTOCOMPACT_SKIPS.fetch_add(1, Relaxed);
    }
    r
}

/// Start-time wrapper for `services::build`: when a snap install just deferred compaction in
/// this same process (`deferred_in_process`), runs crash repair and orphan cleanup without
/// rewriting `chain.mdbx` so the follower starts immediately and [`maybe_at_stop`] (or a later
/// process start) performs the reclaim.
pub fn maybe_at_start_after_snap(
    store: &Path,
    enabled: bool,
    interval_secs: u64,
    deferred_in_process: bool,
) -> Result<Option<String>, String> {
    if deferred_in_process {
        return maybe_at_start(store, false, interval_secs);
    }
    maybe_at_start(store, enabled, interval_secs)
}

/// At a clean stop, with the node's store closed: reclaims the free pages a snap sync left (the
/// compact-work note) when `--db.autocompact` is set, so a running node never replaces its open
/// database. A failure keeps the note for the next start and is only reported.
pub fn maybe_at_stop(store: &Path, enabled: bool, interval_secs: u64) -> Option<String> {
    if enabled && has_work(store) {
        crate::services::watchdog::wait_for_read();
    }
    maybe_at_stop_with(
        store,
        enabled,
        interval_secs,
        crate::services::watchdog::extend_compaction_stop,
    )
}

fn maybe_at_stop_with<G>(
    store: &Path,
    enabled: bool,
    interval_secs: u64,
    before_compaction: impl FnOnce() -> G,
) -> Option<String> {
    if !enabled || !has_work(store) {
        return None;
    }
    // Held until the compaction returns, including on an error.
    let _guard = if is_due(store, interval_secs) {
        let guard = before_compaction();
        eprintln!(
            "db: stopping with pending compaction; reclaiming space in place for up to 120 s"
        );
        Some(guard)
    } else {
        None
    };
    match maybe_at_start(store, true, interval_secs) {
        Ok(msg) => msg,
        Err(e) => Some(format!("automatic compaction at stop skipped: {e}")),
    }
}

/// Repairs interrupted work at start, autocompact on or off, only while this process holds the
/// datadir lock: another process may be reclaiming in place or swapping a compacted copy.
/// `pending` is the earlier, unlocked observation. When nothing was pending then, repair is
/// skipped, because another process may have started to change the datadir since.
fn repair_at_start(store: &Path, pending: bool) -> Result<Option<String>, String> {
    if !pending {
        return Ok(None);
    }
    let _repair_lock = xone_db::segments::OsDir::open(store)
        .map_err(|e| format!("automatic compaction repair skipped: datadir lock: {e}"))?;
    // Another start may have finished the repair before this one took the lock.
    if repair_pending(store) {
        repair(store)
    } else {
        Ok(None)
    }
}

fn maybe_at_start_inner(
    store: &Path,
    enabled: bool,
    interval_secs: u64,
) -> Result<Option<String>, String> {
    let repaired = repair_at_start(store, repair_pending(store))?;
    note_orphaned_old(store);
    if !enabled {
        return Ok(repaired);
    }
    // pending work and an elapsed interval are both required: the interval alone never rewrites
    if !has_work(store) || !is_due(store, interval_secs) {
        return Ok(repaired);
    }
    // compact at start is only safe if nothing else holds the datadir: take the exclusive lock
    let _lock = xone_db::segments::OsDir::open(store)
        .map_err(|e| format!("automatic compaction skipped: datadir lock: {e}"))?;
    // the same check again under the lock: another start may have compacted meanwhile
    if !has_work(store) || !is_due(store, interval_secs) {
        return Ok(repaired);
    }
    // a schema this build does not read is refused before anything is rewritten
    let src = store.join("chain.mdbx");
    if src.exists() {
        xone_db::mdbx::refuse_newer_schema(&src)?;
    }
    let msg = run_in_place(store)?;
    clear_work(store);
    Ok(Some(msg))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("xone-autocompact-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// each interrupted swap state is repaired without deleting a database.
    #[test]
    fn an_interrupted_swap_is_repaired() {
        let mk = |d: &Path, name: &str, tag: &str| {
            std::fs::create_dir_all(d.join(name)).unwrap();
            std::fs::write(d.join(name).join("data"), tag).unwrap();
        };
        let tag = |d: &Path| std::fs::read_to_string(d.join("chain.mdbx").join("data")).unwrap();
        // stop between the renames: the compacted copy is complete
        let d = scratch("swap-mid");
        mk(&d, "chain.mdbx.old", "old");
        mk(&d, "chain.mdbx.compact", "new");
        std::fs::write(d.join(SWAP_MARKER), b"").unwrap();
        assert!(repair(&d).unwrap().is_some());
        assert_eq!(tag(&d), "new");
        assert!(d.join("chain.mdbx.old").exists());
        assert!(!d.join(SWAP_MARKER).exists());
        // no marker: the compacted copy may be partial; the previous database goes back
        let d2 = scratch("swap-nomarker");
        mk(&d2, "chain.mdbx.old", "old");
        mk(&d2, "chain.mdbx.compact", "partial");
        assert!(repair(&d2).unwrap().is_some());
        assert_eq!(tag(&d2), "old");
        // a finished swap with a stale marker
        let d3 = scratch("swap-done");
        mk(&d3, "chain.mdbx", "new");
        std::fs::write(d3.join(SWAP_MARKER), b"").unwrap();
        assert!(repair(&d3).unwrap().is_some());
        assert_eq!(tag(&d3), "new");
        // nothing to repair
        assert!(repair(&d3).unwrap().is_none());
        // maybe_at_start repairs even with autocompact off
        let d4 = scratch("swap-off");
        mk(&d4, "chain.mdbx.old", "old");
        assert!(maybe_at_start(&d4, false, 10).unwrap().is_some());
        assert_eq!(tag(&d4), "old");
        for x in [d, d2, d3, d4] {
            let _ = std::fs::remove_dir_all(&x);
        }
    }

    #[test]
    fn due_when_never_compacted_and_after_the_interval() {
        let d = scratch("due");
        // no database: not due
        assert!(!is_due(&d, 10));
        std::fs::create_dir_all(d.join("chain.mdbx")).unwrap();
        assert!(is_due(&d, 10));
        record_compact(&d).unwrap();
        assert!(!is_due(&d, 10_000));
        // a stamp in the past is due
        std::fs::write(stamp_path(&d), "1\n").unwrap();
        assert!(is_due(&d, 10));
        note_work(&d).unwrap();
        assert!(has_work(&d));
        clear_work(&d);
        assert!(!has_work(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Automatic compaction needs pending work as well as an elapsed interval, and the work
    /// note is cleared only once the rewrite has succeeded.
    #[test]
    fn autocompact_needs_work_and_keeps_the_note_on_failure() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("at-start");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&db, &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        // due by interval (no stamp), but no work noted: untouched, no stamp written
        assert_eq!(maybe_at_start(&store, true, 1).unwrap(), None);
        assert!(!stamp_path(&store).exists());
        assert!(!has_work(&store));
        // a failed rewrite keeps the note: an unreadable geometry record stops the pass
        note_work(&store).unwrap();
        let blocker = db.join("reclaim-geometry");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(maybe_at_start(&store, true, 1).is_err());
        assert!(has_work(&store));
        std::fs::remove_file(&blocker).unwrap();
        // work noted, due: compacted, and only then the note is cleared
        let m = maybe_at_start(&store, true, 1).unwrap();
        assert!(m.is_some());
        assert!(!has_work(&store));
        assert!(stamp_path(&store).exists());
        // not due any more: a new note waits for the interval
        note_work(&store).unwrap();
        assert_eq!(maybe_at_start(&store, true, 10_000).unwrap(), None);
        assert!(has_work(&store));
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn defer_after_snap_sync_records_work_without_rewriting_and_next_start_compacts() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("defer-snap");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let val = vec![9u8; 4096];
        {
            let env = Env::open_packed_hs(&db, &names).unwrap();
            for chunk in 0..8u32 {
                let w = env.write().unwrap();
                for i in 0..256u32 {
                    w.put(T::SegIdx, &(chunk * 256 + i).to_be_bytes(), &val)
                        .unwrap();
                }
                w.commit().unwrap();
            }
            let w = env.write().unwrap();
            w.del_range(T::SegIdx, &[], Some(&(1900u32).to_be_bytes()))
                .unwrap();
            w.commit().unwrap();
        }
        // Deferred check records compact-work without rewriting chain.mdbx synchronously.
        let r = defer_after_snap_sync(&store, SNAP_COMPACT_FREELIST_PCT).unwrap();
        assert!(
            matches!(r, DeferredCompact::Deferred { reclaim, .. } if reclaim > 0),
            "expected DeferredCompact::Deferred, got {r:?}"
        );
        assert!(has_work(&store), "deferred compaction must note work");
        assert!(
            last_compact_secs(&store).is_none(),
            "deferred compaction must not rewrite chain.mdbx synchronously"
        );
        let before = db_file_len(&db);
        // Next start with autocompact enabled performs the compaction and clears compact-work.
        let m = maybe_at_start(&store, true, DEFAULT_INTERVAL_SECS).unwrap();
        assert!(
            m.is_some(),
            "next autocompact start must compact deferred work"
        );
        assert!(!has_work(&store));
        assert!(last_compact_secs(&store).is_some());
        // In-place reclamation keeps the remaining free pages inside the final growth step.
        // The database must still have lost most of the space its deleted rows used.
        let after = db_file_len(&db);
        assert!(after < before / 2, "{before} -> {after}");
        let r2 = defer_after_snap_sync(&store, SNAP_COMPACT_FREELIST_PCT).unwrap();
        match r2 {
            DeferredCompact::Skipped(_) => {}
            DeferredCompact::Deferred { reclaim, .. } => {
                assert!(
                    reclaim < 2 * xone_db::mdbx::MIN_GROWTH_STEP as u64,
                    "too many free pages remain after compaction: {reclaim}"
                );
                clear_work(&store);
            }
        }
        assert!(!has_work(&store));
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn a_clean_stop_reclaims_the_deferred_work_and_a_stop_without_work_does_nothing() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("at-stop");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&db, &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        assert_eq!(maybe_at_stop(&store, true, 1), None);
        note_work(&store).unwrap();
        assert_eq!(
            maybe_at_stop(&store, false, 1),
            None,
            "off without the flag"
        );
        assert!(has_work(&store));
        assert!(maybe_at_stop(&store, true, 1).is_some());
        assert!(!has_work(&store));
        let _ = std::fs::remove_dir_all(&store);
    }

    /// A database with free pages is compacted after an import; one that cannot hold the copy,
    /// or has too little to reclaim, is left as it was.
    #[test]
    fn after_import_compacts_only_when_it_pays_and_fits() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("after-import");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let val = vec![7u8; 4096];
        {
            let env = Env::open(&db, &names).unwrap();
            // fill past one 64 MiB growth step (a copy is never allocated below one step),
            // commit, then delete most of it: the freed pages stay in the file
            for chunk in 0..24u32 {
                let w = env.write().unwrap();
                for i in 0..1024u32 {
                    w.put(T::SegIdx, &(chunk * 1024 + i).to_be_bytes(), &val)
                        .unwrap();
                }
                w.commit().unwrap();
            }
            let w = env.write().unwrap();
            w.del_range(T::SegIdx, &[], Some(&(24000u32).to_be_bytes()))
                .unwrap();
            w.commit().unwrap();
        }
        // bytes allocated on disk: the file is sparse and its apparent size is a 64 MiB step
        let len = |d: &Path| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(d.join("mdbx.dat")).unwrap().blocks() * 512
        };
        let before = len(&db);
        // after_snap_sync: skips when disk space is insufficient
        let r = after_snap_sync(&store, 0, SNAP_COMPACT_FREELIST_PCT).unwrap();
        assert!(matches!(r, AfterImport::Skipped(_)), "{r:?}");
        assert_eq!(len(&db), before);
        // too little free space for the copy: untouched
        let r = after_import(&store, 0, 0).unwrap();
        assert!(matches!(r, AfterImport::Skipped(_)), "{r:?}");
        assert_eq!(len(&db), before);
        // too little to reclaim: untouched
        let r = after_import(&store, u64::MAX, u64::MAX).unwrap();
        assert!(matches!(r, AfterImport::Skipped(_)), "{r:?}");
        assert_eq!(len(&db), before);
        // compacted: the rows are all there, the file is smaller, nothing is left beside it
        let r = after_import(&store, u64::MAX, 0).unwrap();
        let AfterImport::Compacted { after, .. } = r else {
            panic!("{r:?}")
        };
        assert!(after < before, "{after} >= {before}");
        assert!(!store.join("chain.mdbx.old").exists());
        assert!(!store.join("chain.mdbx.compact").exists());
        assert!(!store.join(SWAP_MARKER).exists());
        let env = Env::open(&db, &names).unwrap();
        let rd = env.read().unwrap();
        assert_eq!(
            rd.get(T::SegIdx, &24000u32.to_be_bytes()).unwrap(),
            Some(val.clone())
        );
        assert_eq!(rd.get(T::SegIdx, &23999u32.to_be_bytes()).unwrap(), None);
        drop(rd);
        drop(env);
        // after compaction, freelist is below threshold so after_snap_sync skips cleanly
        let r = after_snap_sync(&store, u64::MAX, SNAP_COMPACT_FREELIST_PCT).unwrap();
        assert!(matches!(r, AfterImport::Skipped(_)), "{r:?}");
        // an interrupted swap is finished or undone first, never skipped over
        let s2 = scratch("after-import-repair");
        std::fs::create_dir_all(s2.join("chain.mdbx.old")).unwrap();
        std::fs::write(s2.join("chain.mdbx.old").join("data"), "old").unwrap();
        let _ = after_import(&s2, u64::MAX, 0);
        assert!(s2.join("chain.mdbx").join("data").exists());
        assert!(!s2.join("chain.mdbx.old").exists());
        for x in [store, s2] {
            let _ = std::fs::remove_dir_all(&x);
        }
    }

    /// `run` (and so `xone db compact`) and autocompact at start refuse a schema
    /// newer than this build reads, before anything is created, swapped or deleted.
    #[test]
    fn a_newer_schema_is_not_compacted() {
        use xone_db::mdbx::{Env, KNOWN_SCHEMA, T};
        let store = scratch("newer-schema");
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"gen", &[1]).unwrap();
            tx.put(T::Meta, b"schema", &(KNOWN_SCHEMA + 1).to_le_bytes())
                .unwrap();
            tx.commit().unwrap();
        }
        let files = |d: &Path| {
            let mut v: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            v.sort();
            v
        };
        let before = files(&store);
        let e = run(&store, false).unwrap_err();
        assert!(e.contains(&format!("schema {}", KNOWN_SCHEMA + 1)), "{e}");
        assert_eq!(
            files(&store),
            before,
            "nothing was created, swapped or removed"
        );
        // at start (it takes the datadir lock first, which may add a lock file); the compact-work
        // note is not consumed, because the refusal comes before take_work
        note_work(&store).unwrap();
        let e = maybe_at_start(&store, true, 1).unwrap_err();
        assert!(e.contains("newer than"), "{e}");
        assert!(
            store.join("compact-work").exists(),
            "the work note is left in place"
        );
        for gone in [
            "chain.mdbx.old",
            "chain.mdbx.compact",
            SWAP_MARKER,
            "last-compact",
        ] {
            assert!(!store.join(gone).exists(), "{gone}");
        }
        assert!(store.join("chain.mdbx").exists());
        let _ = std::fs::remove_dir_all(&store);
    }

    fn slot_key(a: u8, s: u8) -> [u8; 64] {
        let mut k = [a; 64];
        k[32..].fill(s);
        k
    }

    /// Attaches `slot-filter.bin` as the next node open does; true when it is accepted.
    fn filter_attaches(store: &Path) -> bool {
        use xone_db::mdbx::{Env, T};
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
        xone_db::slotfilter::ENABLED.store(0, std::sync::atomic::Ordering::Relaxed);
        let ok = env
            .attach_slot_filter(
                &store.join(xone_db::slotfilter::FILE_NAME),
                1 << 20,
                xone_db::B256::ZERO,
            )
            .is_ok();
        ok && xone_db::slotfilter::ENABLED.load(std::sync::atomic::Ordering::Relaxed) == 1
    }

    fn store_with_slots(name: &str) -> PathBuf {
        use xone_db::mdbx::{Env, T};
        let store = scratch(name);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
        let w = env.write().unwrap();
        for i in 0..64u8 {
            w.put(T::HashedStorages, &slot_key(i, i), &[1u8; 32])
                .unwrap();
        }
        w.commit().unwrap();
        // more commits than the compacted copy makes, so the copy gets a lower transaction id
        for _ in 0..8 {
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        store
    }

    /// A filter built before a compaction (as a snap install used to) is stale after it; one
    /// built after the compaction, and one re-stamped by `run`, attach at the next open.
    #[test]
    fn compaction_keeps_the_slot_filter_attached() {
        let store = store_with_slots("slot-filter");
        let file = store.join(xone_db::slotfilter::FILE_NAME);
        // built before the compaction: stale once the compacted database is in place
        build_slot_filter(&store, 1).unwrap();
        assert!(filter_attaches(&store));
        // the old order: compact after the build, and nothing refreshes the file
        let stale = store_with_slots("slot-filter-stale");
        build_slot_filter(&stale, 1).unwrap();
        let saved = std::fs::read(stale.join(xone_db::slotfilter::FILE_NAME)).unwrap();
        run(&stale, false).unwrap();
        std::fs::write(stale.join(xone_db::slotfilter::FILE_NAME), &saved).unwrap();
        assert!(
            !filter_attaches(&stale),
            "a filter built before compaction is stale"
        );
        let _ = std::fs::remove_dir_all(&stale);
        let before = xone_db::slotfilter::SlotFilter::file_stamp(&file).unwrap();
        run(&store, false).unwrap();
        let after = xone_db::slotfilter::SlotFilter::file_stamp(&file).unwrap();
        assert_ne!(before.txnid, after.txnid, "compaction writes a new txnid");
        assert_eq!(before.entries, after.entries);
        assert!(filter_attaches(&store), "run re-stamps the filter");
        // built after the compaction (snap install order): attaches as well
        std::fs::remove_file(&file).unwrap();
        run(&store, false).unwrap();
        assert!(!file.exists(), "no filter is created when none exists");
        build_slot_filter(&store, 1).unwrap();
        assert!(filter_attaches(&store));
        // a filter whose rows changed is rebuilt rather than re-stamped
        {
            use xone_db::mdbx::{Env, T};
            let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::HashedStorages, &slot_key(200, 1), &[1u8; 32])
                .unwrap();
            w.commit().unwrap();
        }
        run(&store, false).unwrap();
        assert!(filter_attaches(&store), "a changed filter is rebuilt");
        let _ = std::fs::remove_dir_all(&store);
    }

    /// A stop after the compacted database was renamed in place, before `chain.mdbx.old` was
    /// removed, leaves an orphan that the next start removes; a previous database kept with
    /// `--keep-old` stays.
    #[test]
    fn repair_removes_an_orphaned_previous_database() {
        let store = store_with_slots("orphan-old");
        let old = store.join("chain.mdbx.old");
        // finished swap, stopped before the previous database was removed: swap marker still there
        run(&store, true).unwrap();
        assert!(old.exists());
        std::fs::remove_dir_all(&old).unwrap();
        // simulate the crash state of a swap without --keep-old
        std::fs::create_dir_all(old.join("sub")).unwrap();
        std::fs::write(old.join("sub").join("mdbx.dat"), vec![0u8; 4096]).unwrap();
        std::fs::write(store.join(DISCARD_OLD), b"").unwrap();
        std::fs::write(store.join(SWAP_MARKER), b"").unwrap();
        let m = repair(&store).unwrap().unwrap();
        assert!(m.contains("removed orphaned"), "{m}");
        assert!(!old.exists());
        assert!(!store.join(DISCARD_OLD).exists());
        assert!(!store.join(SWAP_MARKER).exists());
        assert!(store.join("chain.mdbx").join("mdbx.dat").exists());
        // stopped after the swap marker was removed, before the previous database was removed
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("mdbx.dat"), b"x").unwrap();
        std::fs::write(store.join(DISCARD_OLD), b"").unwrap();
        assert!(maybe_at_start(&store, false, 10).unwrap().is_some());
        assert!(!old.exists());
        // --keep-old: the previous database is kept across starts
        run(&store, true).unwrap();
        assert!(old.exists());
        assert_eq!(repair(&store).unwrap(), None);
        assert!(maybe_at_start(&store, false, 10).unwrap().is_none());
        assert!(old.exists(), "--keep-old is kept");
        // a finished swap that was interrupted between the renames is finished and cleaned
        let s2 = store_with_slots("orphan-mid");
        std::fs::rename(s2.join("chain.mdbx"), s2.join("chain.mdbx.old")).unwrap();
        let names: Vec<_> = xone_db::mdbx::T::ALL.iter().map(|t| t.name()).collect();
        drop(xone_db::mdbx::Env::open(&s2.join("chain.mdbx.compact"), &names).unwrap());
        std::fs::write(s2.join(SWAP_MARKER), b"").unwrap();
        std::fs::write(s2.join(DISCARD_OLD), b"").unwrap();
        let m = repair(&s2).unwrap().unwrap();
        assert!(m.contains("finished an interrupted compaction swap"), "{m}");
        assert!(m.contains("removed orphaned"), "{m}");
        assert!(!s2.join("chain.mdbx.old").exists());
        assert!(s2.join("chain.mdbx").join("mdbx.dat").exists());
        for x in [store, s2] {
            let _ = std::fs::remove_dir_all(&x);
        }
    }

    /// Packed `HashedStorages`: one account, slots `from..to`, in one commit.
    fn put_packed_slots(store: &Path, from: u8, to: u8) {
        use xone_db::mdbx::{Env, T};
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_packed_hs(&store.join("chain.mdbx"), &names).unwrap();
        assert!(env.read().unwrap().hs_packed(), "packed layout");
        let w = env.write().unwrap();
        w.put(
            T::Meta,
            b"schema",
            &xone_db::mdbx::PACKED_HS_SCHEMA.to_le_bytes(),
        )
        .unwrap();
        if from == 0 {
            // even slot ids first, so later odd ids fall inside the bucket's hash range
            let rows: Vec<_> = (from..to)
                .map(|s| (slot_key(7, 2 * s), [1u8; 32]))
                .collect();
            w.put_ordered(T::HashedStorages, rows.iter().map(|(k, v)| (k, v)))
                .unwrap();
        } else {
            // single puts merge into the existing bucket of the account
            for s in from..to {
                w.put(
                    T::HashedStorages,
                    &slot_key(7, 2 * (s - 20) + 1),
                    &[1u8; 32],
                )
                .unwrap();
            }
        }
        w.commit().unwrap();
    }

    fn packed_entries(store: &Path) -> usize {
        use xone_db::mdbx::{Env, T};
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_packed_hs(&store.join("chain.mdbx"), &names).unwrap();
        let rd = env.read().unwrap();
        rd.entries(T::HashedStorages).unwrap()
    }

    /// Stored slots of the account that the attached filter reports absent.
    fn packed_slots_reported_absent(store: &Path, slots: u8) -> usize {
        use xone_db::mdbx::{Env, T};
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open_packed_hs(&store.join("chain.mdbx"), &names).unwrap();
        env.attach_slot_filter(
            &store.join(xone_db::slotfilter::FILE_NAME),
            1 << 20,
            xone_db::B256::ZERO,
        )
        .unwrap();
        let filter = env.slot_filter().expect("the filter attaches");
        let ha = xone_db::B256::from([7u8; 32]);
        let ids = (0..20u8)
            .map(|s| 2 * s)
            .chain((0..slots - 20).map(|s| 2 * s + 1));
        let absent: Vec<_> = ids
            .filter(|&s| !filter.may_contain(&ha, &xone_db::B256::from([s; 32])))
            .collect();
        absent.len()
    }

    /// On the packed layout the entry count is the bucket count: slots added inside an existing
    /// bucket leave it unchanged. A filter saved before those slots were added must be rebuilt by
    /// `run`, not re-stamped, or it reports stored slots absent.
    #[test]
    fn compaction_rebuilds_a_filter_made_stale_inside_packed_buckets() {
        let store = scratch("slot-filter-packed");
        let file = store.join(xone_db::slotfilter::FILE_NAME);
        put_packed_slots(&store, 0, 20);
        let entries = packed_entries(&store);
        build_slot_filter(&store, 1).unwrap();
        // more commits than the compacted copy makes, so the copy gets a lower transaction id
        for _ in 0..8 {
            use xone_db::mdbx::{Env, T};
            let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
            let env = Env::open_packed_hs(&store.join("chain.mdbx"), &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        put_packed_slots(&store, 20, 30);
        assert_eq!(
            packed_entries(&store),
            entries,
            "slots added inside the bucket leave the entry count unchanged"
        );
        run(&store, false).unwrap();
        assert_eq!(
            packed_slots_reported_absent(&store, 30),
            0,
            "a stored slot is reported absent"
        );
        assert!(file.exists());
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn an_orphaned_old_copy_and_a_skipped_compaction_are_reported() {
        let d = scratch("orphan-metrics");
        std::fs::create_dir_all(d.join("chain.mdbx")).unwrap();
        assert!(!note_orphaned_old(&d));
        assert_eq!(ORPHANED_OLD.load(Relaxed), 0);
        std::fs::create_dir_all(d.join("chain.mdbx.old")).unwrap();
        assert!(note_orphaned_old(&d));
        assert_eq!(ORPHANED_OLD.load(Relaxed), 1);
        std::fs::remove_dir_all(d.join("chain.mdbx.old")).unwrap();
        assert!(!note_orphaned_old(&d));
        assert_eq!(ORPHANED_OLD.load(Relaxed), 0);

        // another holder of the datadir lock makes the start skip compaction with an error
        let store = scratch("skip-metrics");
        std::fs::create_dir_all(store.join("chain.mdbx")).unwrap();
        note_work(&store).unwrap();
        let held = xone_db::segments::OsDir::open(&store).unwrap();
        let before = crate::observe::metrics::AUTOCOMPACT_SKIPS.load(Relaxed);
        assert!(maybe_at_start(&store, true, 1).is_err());
        assert!(crate::observe::metrics::AUTOCOMPACT_SKIPS.load(Relaxed) > before);
        drop(held);
        let _ = std::fs::remove_dir_all(&store);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn maybe_at_start_after_snap_defers_rewrite_for_clean_stop_reclaim() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("defer-in-process");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&db, &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        note_work(&store).unwrap();
        // In-process transition right after snap install must not rewrite chain.mdbx
        assert_eq!(
            maybe_at_start_after_snap(&store, true, DEFAULT_INTERVAL_SECS, true).unwrap(),
            None
        );
        assert!(has_work(&store), "compact-work must remain for clean stop");
        assert!(last_compact_secs(&store).is_none());
        // Clean stop now reclaims the deferred work
        assert!(maybe_at_stop(&store, true, DEFAULT_INTERVAL_SECS).is_some());
        assert!(!has_work(&store));
        assert!(last_compact_secs(&store).is_some());
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn maybe_at_start_after_snap_still_repairs_and_later_start_compacts() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("defer-repair-and-later-start");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&db, &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        // Simulate an interrupted swap with chain.mdbx.old + DISCARD_OLD left behind beside chain.mdbx
        std::fs::create_dir_all(store.join("chain.mdbx.old")).unwrap();
        std::fs::write(store.join(DISCARD_OLD), b"1").unwrap();
        note_work(&store).unwrap();
        // deferred_in_process=true still repairs the leftover temp dir without compacting
        assert!(
            maybe_at_start_after_snap(&store, true, DEFAULT_INTERVAL_SECS, true)
                .unwrap()
                .is_some()
        );
        assert!(!store.join("chain.mdbx.old").exists());
        assert!(has_work(&store));
        // A later process start (deferred_in_process=false) still compacts
        assert!(
            maybe_at_start_after_snap(&store, true, DEFAULT_INTERVAL_SECS, false)
                .unwrap()
                .is_some()
        );
        assert!(!has_work(&store));
        let _ = std::fs::remove_dir_all(&store);
    }
    #[test]
    fn clean_stop_extends_service_timeout_only_for_due_compaction() {
        use std::os::unix::net::UnixDatagram;
        use xone_db::mdbx::{Env, T};

        let store = scratch("stop-notify");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        let path = store.join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 128];
        let send = || {
            crate::services::watchdog::extend_compaction_stop_to(path.to_str().unwrap());
            // The service manager must receive the extension before the database is swapped.
            assert!(has_work(&store));
        };

        assert_eq!(maybe_at_stop_with(&store, true, 0, send), None);
        note_work(&store).unwrap();
        assert_eq!(maybe_at_stop_with(&store, false, 0, send), None);
        record_compact(&store).unwrap();
        assert_eq!(
            maybe_at_stop_with(&store, true, DEFAULT_INTERVAL_SECS, send),
            None
        );
        assert_eq!(
            rx.recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(has_work(&store));

        std::fs::remove_file(stamp_path(&store)).unwrap();
        assert!(maybe_at_stop_with(&store, true, 0, send).is_some());
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"EXTEND_TIMEOUT_USEC=900000000");
        assert!(!has_work(&store));
        let _ = std::fs::remove_dir_all(&store);
    }

    /// Runs the real stop path in a child process, so the service environment is not changed
    /// for parallel tests.
    #[test]
    fn clean_stop_env_extends_timeout_and_notifies_watchdog() {
        use std::os::unix::net::UnixDatagram;
        use xone_db::mdbx::{Env, T};

        const CHILD: &str = "XONE_TEST_STOP_COMPACT_STORE";
        if let Some(store) = std::env::var_os(CHILD) {
            let store = PathBuf::from(store);
            assert!(maybe_at_stop(&store, true, 0).is_some());
            assert!(!has_work(&store));
            return;
        }

        let store = scratch("stop-notify-env");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        note_work(&store).unwrap();
        let path = store.join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "autocompact::tests::clean_stop_env_extends_timeout_and_notifies_watchdog",
                "--nocapture",
            ])
            .env(CHILD, &store)
            .env("NOTIFY_SOCKET", &path)
            .env("WATCHDOG_USEC", "300000000")
            .env_remove("WATCHDOG_PID")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "child failed: {} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(!has_work(&store));
        let mut messages = Vec::new();
        let mut buf = [0u8; 128];
        while let Ok(n) = rx.recv(&mut buf) {
            messages.push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
        assert_eq!(messages, ["EXTEND_TIMEOUT_USEC=900000000", "WATCHDOG=1"]);
        let _ = std::fs::remove_dir_all(&store);
    }
}

#[cfg(test)]
#[path = "autocompact_reclaim_tests.rs"]
mod reclaim_tests;
