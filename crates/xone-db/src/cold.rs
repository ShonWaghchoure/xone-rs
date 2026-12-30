//! Cold-volume tiering of closed segment chunks (`--cold.datadir`).
//!
//! A closed, finalized chunk file is copied to `<cold>/static/<segment>/<name>`: temporary file,
//! `fsync`, read-back keccak256, rename, directory `fsync`, and only then the row in
//! `<cold>/COLD.manifest` (a [`CopyManifest`] whose `head` is the durable `cold_head`). Eviction
//! replaces the hot file with a symlink to the verified cold file, so every reader of the segment
//! tree reads the hot file first and the cold one when the hot one is gone, with the same frame
//! CRC and canonical-hash checks. State and history tables stay in MDBX on the hot volume.
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{symlink, MetadataExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
};

use alloy_primitives::{Keccak256, B256};

use crate::{
    copymanifest::{hash_file, CopyFile, CopyManifest},
    segments::{self, seg_dir, ID_FILE},
    Segment,
};

/// Highest block whose chunks of all three segments are verified on the cold volume.
pub static COLD_HEAD: AtomicU64 = AtomicU64::new(0);
/// Finalized blocks not yet covered by [`COLD_HEAD`].
pub static COLD_LAG: AtomicU64 = AtomicU64::new(0);
pub static COLD_COPY_ERRORS: AtomicU64 = AtomicU64::new(0);
/// Opens of an evicted chunk, served by the cold volume.
pub static COLD_FALLBACK_READS: AtomicU64 = AtomicU64::new(0);
/// Resume skips of a finalized header whose cold volume is detached.
pub static COLD_OFFLINE_HEADERS: AtomicU64 = AtomicU64::new(0);
/// Set while a cold volume is configured: segment opens then count fallbacks.
pub(crate) static ACTIVE: AtomicBool = AtomicBool::new(false);
/// Bumped by each eviction: readers drop their handles so the hot space is freed.
pub(crate) static EVICTIONS: AtomicU64 = AtomicU64::new(0);

const MANIFEST: &str = "COLD.manifest";
/// In the cold volume: the identity of the datadir that owns it.
pub(crate) const OWNER: &str = "SEGMENTS_ID";
/// In the hot datadir: the cold volume evicted chunks link to.
pub const PATH_FILE: &str = "cold.path";

#[derive(Debug, thiserror::Error)]
pub enum ColdError {
    /// The volume is not there now; the node runs hot-only and tries again.
    #[error("cold volume {0} is not available")]
    Detached(String),
    /// The volume belongs to another chain or datadir; the node must not start with it.
    #[error("cold volume: {0}")]
    Mismatch(String),
    #[error("cold volume i/o: {0}")]
    Io(#[from] io::Error),
}

/// The verified hot file an eviction may replace.
#[derive(Debug)]
pub struct Eviction {
    hot: PathBuf,
    cold: PathBuf,
    stamp: (u64, u64, u64, i64, i64),
}

fn stamp(m: &fs::Metadata) -> (u64, u64, u64, i64, i64) {
    (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec())
}

fn sync_dir(p: &Path) -> io::Result<()> {
    File::open(p)?.sync_all()
}

/// Writes `body` to `path` through a synced temporary file and a rename.
fn write_atomic(path: &Path, body: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(body)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    path.parent().map_or(Ok(()), sync_dir)
}

fn read_trimmed(p: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(p) {
        Ok(s) => Ok(Some(s.trim().to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Copies `from` to `to` and returns its length and digest, only if the bytes read back from the
/// destination are the bytes read from the source.
fn copy_verified(from: &Path, to: &Path, stop: &AtomicBool) -> io::Result<(u64, B256)> {
    let mut name = to.as_os_str().to_owned();
    name.push(".tmp");
    let tmp = PathBuf::from(name);
    let run = || -> io::Result<(u64, B256)> {
        let mut src = File::open(from)?;
        let mut dst = File::create(&tmp)?;
        let mut h = Keccak256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut len = 0u64;
        loop {
            if stop.load(Relaxed) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "stopped"));
            }
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            dst.write_all(&buf[..n])?;
            len += n as u64;
        }
        dst.sync_all()?;
        // Ask for the read-back to come from the device, not the page cache.
        #[cfg(target_os = "linux")]
        rustix::fs::fadvise(&dst, 0, None, rustix::fs::Advice::DontNeed)?;
        drop(dst);
        let want = (len, h.finalize());
        if hash_file(&tmp).map_err(io::Error::other)? != want {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: read-back differs from the source", tmp.display()),
            ));
        }
        fs::rename(&tmp, to)?;
        to.parent().map_or(Ok(()), sync_dir)?;
        Ok(want)
    };
    run().inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// One chunk of a segment in the hot tree.
struct Chunk {
    /// `static/<segment>/<file>`, as the manifest names it.
    name: String,
    /// The block before the next chunk's first.
    last: u64,
}

/// The chunks of `s` that have a successor (the last file is the active chunk). The list ends at a
/// chunk that is being frozen or rewritten: its files are not settled.
fn closed_chunks(tree: &Path, s: Segment) -> io::Result<Vec<Chunk>> {
    let dir = seg_dir(s).trim_start_matches("static/");
    let rd = match fs::read_dir(tree.join(dir)) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for e in rd {
        let name = e?.file_name().to_string_lossy().into_owned();
        // our own leftovers of a stopped eviction or rewind: the chunk file beside them is whole
        if name.ends_with(".link") || name.ends_with(".hot.tmp") {
            continue;
        }
        if let Some(first) = name.split('.').next().and_then(|n| n.parse().ok()) {
            files.entry(first).or_default().push(name);
        }
    }
    let firsts: Vec<u64> = files.keys().copied().collect();
    let mut out = Vec::new();
    for (i, names) in files.values().enumerate() {
        let Some(&next) = firsts.get(i + 1) else {
            break;
        };
        match names.as_slice() {
            [n] if n.ends_with(".seg") || n.ends_with(".seg.v2") => out.push(Chunk {
                name: format!("{}/{n}", seg_dir(s)),
                last: next.saturating_sub(1),
            }),
            _ => break,
        }
    }
    Ok(out)
}

/// The single writer of a cold volume.
pub struct ColdVolume {
    dir: PathBuf,
    tree: PathBuf,
    manifest: CopyManifest,
    rows: HashMap<String, CopyFile>,
}

impl ColdVolume {
    /// Attaches `cold` to the datadir `root` (`<datadir>/xone`). A volume is taken on its first
    /// use and afterwards only with the same chain, genesis and datadir identity. The directory
    /// is never created: a missing one is an unmounted volume, not a new one.
    pub fn open(root: &Path, cold: &Path, chain_id: u64, genesis: B256) -> Result<Self, ColdError> {
        let marker = read_trimmed(&root.join(PATH_FILE))?;
        let shown = cold.display().to_string();
        let dir = match fs::canonicalize(cold) {
            Ok(d) if d.is_dir() => d,
            Ok(_) => return Err(ColdError::Mismatch(format!("{shown} is not a directory"))),
            Err(_) => return Err(ColdError::Detached(shown)),
        };
        if let Some(m) = marker.as_deref().filter(|m| Path::new(m) != dir) {
            return Err(ColdError::Mismatch(format!(
                "this datadir's cold volume is {m}, not {}; mount it at that path",
                dir.display()
            )));
        }
        let tree = segments::static_root_of(root)?;
        let datadir = fs::canonicalize(root)?;
        if dir.starts_with(&datadir) || dir.starts_with(fs::canonicalize(&tree)?) {
            return Err(ColdError::Mismatch(format!(
                "{shown} is inside the hot datadir"
            )));
        }
        let id = read_trimmed(&root.join(ID_FILE))?
            .ok_or_else(|| ColdError::Mismatch("the datadir has no segment identity".into()))?;
        match read_trimmed(&dir.join(OWNER))? {
            Some(o) if o == id => {}
            Some(_) => {
                return Err(ColdError::Mismatch(format!(
                    "{shown} belongs to another datadir"
                )))
            }
            // an empty mount point where the volume should be
            None if marker.is_some() => return Err(ColdError::Detached(shown)),
            None => write_atomic(&dir.join(OWNER), id.as_bytes())?,
        }
        let fresh = CopyManifest {
            chain_id,
            genesis,
            head: 0,
            head_hash: B256::ZERO,
            schema: 1,
            files: Vec::new(),
        };
        let manifest = match fs::read(dir.join(MANIFEST)) {
            Ok(b) => CopyManifest::decode(&b)
                .map_err(|e| ColdError::Mismatch(format!("{MANIFEST}: {e}")))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                write_atomic(&dir.join(MANIFEST), &fresh.encode())?;
                fresh
            }
            Err(e) => return Err(e.into()),
        };
        if manifest.chain_id != chain_id || manifest.genesis != genesis {
            return Err(ColdError::Mismatch(format!(
                "{shown} holds chain {} genesis {}, this node runs chain {chain_id} genesis {genesis}",
                manifest.chain_id, manifest.genesis
            )));
        }
        if marker.is_none() {
            let p = dir
                .to_str()
                .ok_or_else(|| ColdError::Mismatch("the path is not UTF-8".into()))?;
            write_atomic(&root.join(PATH_FILE), p.as_bytes())?;
        }
        for s in Segment::ALL {
            fs::create_dir_all(dir.join(seg_dir(s)))?;
        }
        sync_dir(&dir.join("static"))?;
        sync_dir(&dir)?;
        ACTIVE.store(true, Relaxed);
        COLD_HEAD.store(manifest.head, Relaxed);
        let rows = manifest
            .files
            .iter()
            .map(|f| (f.name.clone(), f.clone()))
            .collect();
        Ok(Self {
            dir,
            tree,
            manifest,
            rows,
        })
    }

    pub fn head(&self) -> u64 {
        self.manifest.head
    }

    /// False once the volume was unmounted or replaced.
    pub fn attached(&self) -> bool {
        self.dir.join(OWNER).is_file()
    }

    fn hot(&self, name: &str) -> PathBuf {
        self.tree.join(name.trim_start_matches("static/"))
    }

    fn persist(&mut self) -> io::Result<()> {
        self.manifest.files = self.rows.values().cloned().collect();
        self.manifest.files.sort_by(|a, b| a.name.cmp(&b.name));
        write_atomic(&self.dir.join(MANIFEST), &self.manifest.encode())
    }

    /// The cold copy of `name` is recorded and, for a hot file that is still here, of its length.
    fn covered(&self, name: &str) -> bool {
        let Some(row) = self.rows.get(name) else {
            return false;
        };
        fs::metadata(self.hot(name)).is_ok_and(|m| m.len() == row.len)
    }

    /// Copies closed chunks that end at or below `finalized`, oldest first, until `batch` blocks
    /// of progress are made (always at least one chunk per segment), then advances `cold_head`.
    /// True when more is waiting.
    pub fn copy_pass(&mut self, finalized: u64, batch: u64, stop: &AtomicBool) -> io::Result<bool> {
        let mut more = false;
        let mut head = u64::MAX;
        for s in Segment::ALL {
            let mut from = None;
            let mut done = 0u64;
            for c in closed_chunks(&self.tree, s)? {
                if c.last > finalized {
                    break;
                }
                if !self.covered(&c.name) {
                    if from.is_some_and(|f| c.last.saturating_sub(f) > batch) {
                        more = true;
                        break;
                    }
                    from.get_or_insert(done);
                    let (len, digest) =
                        copy_verified(&self.hot(&c.name), &self.dir.join(&c.name), stop)?;
                    self.rows.insert(
                        c.name.clone(),
                        CopyFile {
                            name: c.name.clone(),
                            len,
                            digest,
                        },
                    );
                    self.persist()?;
                    self.drop_superseded(&c.name)?;
                } else {
                    // a crash after the manifest write and before the unlink left the old copy
                    self.drop_superseded(&c.name)?;
                }
                done = c.last;
            }
            head = head.min(done);
        }
        // never lower: pruned history leaves no chunk to count
        let head = head.max(self.manifest.head.min(finalized));
        if head != self.manifest.head {
            self.manifest.head = head;
            self.persist()?;
        }
        COLD_HEAD.store(head, Relaxed);
        COLD_LAG.store(finalized.saturating_sub(head), Relaxed);
        Ok(more)
    }

    /// Removes the cold v1 copy of a chunk whose frozen copy `name` is now recorded.
    fn drop_superseded(&mut self, name: &str) -> io::Result<()> {
        let Some(v1) = name.strip_suffix(".v2") else {
            return Ok(());
        };
        // a hot name of any kind (a link included) still needs the old copy
        if fs::symlink_metadata(self.hot(v1)).is_ok() {
            return Ok(());
        }
        // the manifest drops v1 and is durable (fsync) before the file goes: a crash in between
        // leaves an untracked file that the next pass unlinks, never a row without its file
        if self.rows.remove(v1).is_some() {
            self.persist()?;
        }
        match fs::remove_file(self.dir.join(v1)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Hot files strictly below `cold_head - keep` whose cold copy is verified again now. A cold
    /// copy that differs is forgotten, so the next pass copies it anew; the hot file stays.
    pub fn evictable(&mut self, keep: u64, stop: &AtomicBool) -> io::Result<Vec<Eviction>> {
        let limit = self.manifest.head.saturating_sub(keep);
        let mut out = Vec::new();
        let mut bad = Vec::new();
        for s in Segment::ALL {
            for c in closed_chunks(&self.tree, s)? {
                if c.last >= limit || stop.load(Relaxed) {
                    break;
                }
                let Some(row) = self.rows.get(&c.name) else {
                    continue;
                };
                let hot = self.hot(&c.name);
                let meta = fs::symlink_metadata(&hot)?;
                if !meta.is_file() {
                    continue;
                }
                let want = (row.len, row.digest);
                let cold = self.dir.join(&c.name);
                let same = |p: &Path| hash_file(p).is_ok_and(|got| got == want);
                if same(&hot) && same(&cold) {
                    out.push(Eviction {
                        hot,
                        cold,
                        stamp: stamp(&meta),
                    });
                } else {
                    bad.push(c.name);
                }
            }
        }
        if !bad.is_empty() {
            for name in &bad {
                self.rows.remove(name);
            }
            self.persist()?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cold copy differs from the hot file, copying again: {bad:?}"),
            ));
        }
        Ok(out)
    }
}

impl Eviction {
    /// Atomically replaces the hot file with a link to the cold copy. The caller holds the store's
    /// write lock, so nothing rewrites the file between the check and the rename. False when the
    /// hot file changed since it was verified, or the cold copy is gone.
    pub fn apply(&self) -> io::Result<bool> {
        let unchanged =
            fs::symlink_metadata(&self.hot).is_ok_and(|m| m.is_file() && stamp(&m) == self.stamp);
        if !unchanged || !fs::metadata(&self.cold).is_ok_and(|m| m.len() == self.stamp.2) {
            return Ok(false);
        }
        let mut name = self.hot.as_os_str().to_owned();
        name.push(".link");
        let link = PathBuf::from(name);
        let _ = fs::remove_file(&link);
        symlink(&self.cold, &link)?;
        fs::rename(&link, &self.hot)?;
        self.hot.parent().map_or(Ok(()), sync_dir)?;
        EVICTIONS.fetch_add(1, Relaxed);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segments::{frame, OsDir, Segs, HEADER_LEN};

    const GENESIS: B256 = B256::repeat_byte(7);

    struct Env {
        _t: tempfile::TempDir,
        root: PathBuf,
        cold: PathBuf,
        segs: Segs<OsDir>,
    }

    /// Chunks of 10 blocks, one frame each: blocks 0, 10, 20 closed, 30 active.
    fn env() -> Env {
        let t = tempfile::tempdir().unwrap();
        let (root, cold) = (t.path().join("hot"), t.path().join("cold"));
        fs::create_dir_all(&cold).unwrap();
        let mut segs = Segs::new(OsDir::open(&root).unwrap(), 10);
        for s in Segment::ALL {
            for b in [0, 10, 20, 30] {
                segs.write_chunk(s, b, &frame(b, format!("block {b}").as_bytes()))
                    .unwrap();
            }
        }
        Env {
            _t: t,
            root,
            cold,
            segs,
        }
    }

    fn open(e: &Env) -> Result<ColdVolume, ColdError> {
        ColdVolume::open(&e.root, &e.cold, 1, GENESIS)
    }

    fn evict(v: &mut ColdVolume, keep: u64) -> usize {
        let stop = AtomicBool::new(false);
        let list = v.evictable(keep, &stop).unwrap();
        list.iter().filter(|x| x.apply().unwrap()).count()
    }

    fn links(e: &Env, b: u64) -> bool {
        let p = e.root.join(format!("static/headers/{b:010}.seg"));
        fs::symlink_metadata(p).unwrap().is_symlink()
    }

    fn read(e: &Env, b: u64) -> Result<Vec<u8>, segments::SegError> {
        e.segs.read(Segment::Headers, b, HEADER_LEN)
    }

    #[test]
    fn copies_only_finalized_closed_chunks_then_evicts_and_reads_back() {
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        // block 19 finalized: chunk 20 is not
        assert!(!v.copy_pass(19, 1024, &stop).unwrap());
        assert_eq!(v.head(), 19);
        assert!(!e.cold.join("static/headers/0000000020.seg").exists());
        assert!(!e.cold.join("static/headers/0000000030.seg").exists());
        // a reader that already mapped the chunk
        assert_eq!(read(&e, 0).unwrap(), b"block 0");
        // nothing strictly below cold_head - keep
        assert_eq!(evict(&mut v, 10), 0);
        assert_eq!(evict(&mut v, 0), 3);
        assert!(links(&e, 0) && !links(&e, 10));
        let before = COLD_FALLBACK_READS.load(Relaxed);
        assert_eq!(read(&e, 0).unwrap(), b"block 0");
        assert!(COLD_FALLBACK_READS.load(Relaxed) > before);
        // the watermark is durable
        drop(v);
        assert_eq!(open(&e).unwrap().head(), 19);
    }

    #[test]
    fn a_batch_bounds_one_pass() {
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        assert!(v.copy_pass(100, 10, &stop).unwrap());
        assert!(v.head() < 29);
        while v.copy_pass(100, 10, &stop).unwrap() {}
        assert_eq!(v.head(), 29);
    }

    #[test]
    fn a_corrupt_cold_copy_is_never_linked_and_is_copied_again() {
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        let copy = e.cold.join("static/headers/0000000000.seg");
        let mut b = fs::read(&copy).unwrap();
        *b.last_mut().unwrap() ^= 1;
        fs::write(&copy, b).unwrap();
        assert!(v.evictable(0, &stop).is_err());
        assert!(!links(&e, 0));
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(evict(&mut v, 0) > 0);
        assert_eq!(read(&e, 0).unwrap(), b"block 0");
    }

    #[test]
    fn a_hot_file_rewritten_after_verification_is_kept() {
        let mut e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        let list = v.evictable(0, &stop).unwrap();
        e.segs
            .write_chunk(Segment::Headers, 0, &frame(0, b"rewritten and longer"))
            .unwrap();
        assert!(!list[0].apply().unwrap());
        assert!(!links(&e, 0));
    }

    #[test]
    fn a_write_to_an_evicted_chunk_leaves_the_cold_copy_alone() {
        let mut e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        evict(&mut v, 0);
        let copy = e.cold.join("static/headers/0000000000.seg");
        let want = fs::read(&copy).unwrap();
        e.segs.truncate(Segment::Headers, 0, HEADER_LEN).unwrap();
        assert!(!links(&e, 0));
        assert_eq!(fs::read(&copy).unwrap(), want);
    }

    #[test]
    fn a_full_cold_volume_leaves_hot_and_watermark_alone() {
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        // the kernel's full device behind the temporary name: a real ENOSPC
        symlink(
            "/dev/full",
            e.cold.join("static/headers/0000000000.seg.tmp"),
        )
        .unwrap();
        let err = v.copy_pass(100, 1024, &stop).unwrap_err();
        assert!(segments::is_enospc(&err), "{err}");
        assert_eq!(v.head(), 0);
        assert!(v.evictable(0, &stop).unwrap().is_empty());
        assert_eq!(read(&e, 0).unwrap(), b"block 0");
        // space back: the pass resumes
        v.copy_pass(100, 1024, &stop).unwrap();
        assert_eq!(v.head(), 29);
    }

    #[test]
    fn a_missing_volume_is_detached_and_evicted_reads_fail_without_damage() {
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        evict(&mut v, 0);
        let away = e.cold.with_extension("away");
        fs::rename(&e.cold, &away).unwrap();
        assert!(!v.attached());
        assert!(matches!(open(&e), Err(ColdError::Detached(_))));
        let err = read(&e, 0).unwrap_err().to_string();
        assert!(err.contains("cold"), "{err}");
        assert_eq!(read(&e, 30).unwrap(), b"block 30");
        // an empty mount point is not a new volume
        fs::create_dir(&e.cold).unwrap();
        assert!(matches!(open(&e), Err(ColdError::Detached(_))));
        fs::remove_dir(&e.cold).unwrap();
        fs::rename(&away, &e.cold).unwrap();
        assert!(open(&e).is_ok());
        assert_eq!(read(&e, 0).unwrap(), b"block 0");
    }

    #[test]
    fn read_only_cold_files_are_read_through_the_link() {
        use std::os::unix::fs::PermissionsExt;

        use segments::{SegDir, SegFile};
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(evict(&mut v, 0) > 0);
        for s in ["headers", "bodies", "receipts"] {
            for f in fs::read_dir(e.cold.join("static").join(s)).unwrap() {
                let p = f.unwrap().path();
                fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
            }
        }
        assert_eq!(read(&e, 0).unwrap(), b"block 0");
        // the handle on an evicted chunk is read-only, so nothing can write into the cold copy
        let d = &e.segs.dir;
        let mut f = d
            .open("static/headers/0000000000.seg")
            .unwrap()
            .expect("the evicted chunk opens");
        assert!(
            f.write_at(0, b"x").is_err(),
            "an evicted chunk opened writable"
        );
        drop(f);
        // startup cleanup opens every chunk too
        let mut e = e;
        e.segs.drop_freeze_leftovers().unwrap();
        assert_eq!(read(&e, 0).unwrap(), b"block 0");
    }

    #[test]
    fn create_replaces_an_evicted_link_and_keeps_the_cold_copy() {
        use segments::{SegDir, SegFile};
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(evict(&mut v, 0) > 0);
        assert!(links(&e, 0));
        let copy = e.cold.join("static/headers/0000000000.seg");
        let want = fs::read(&copy).unwrap();
        let d = &e.segs.dir;
        let mut f = d.create("static/headers/0000000000.seg").unwrap();
        let hot = e.root.join("static/headers/0000000000.seg");
        assert!(!fs::symlink_metadata(&hot).unwrap().is_symlink());
        assert_eq!(f.size().unwrap(), 0);
        f.write_at(0, b"fresh").unwrap();
        assert_eq!(fs::read(&hot).unwrap(), b"fresh");
        assert_eq!(fs::read(&copy).unwrap(), want);
        assert!(!e
            .root
            .join("static/headers/0000000000.seg.hot.tmp")
            .exists());
    }

    #[test]
    fn a_crash_between_manifest_write_and_unlink_loses_nothing_and_is_cleaned() {
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        let v1 = e.cold.join("static/headers/0000000000.seg");
        let bytes = fs::read(&v1).unwrap();
        // the chunk is frozen: the hot v1 name becomes v2
        let hot = e.root.join("static/headers");
        fs::rename(hot.join("0000000000.seg"), hot.join("0000000000.seg.v2")).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(!v1.exists());
        // the state a kill leaves after the manifest write: v2 recorded, v1 file still there
        fs::write(&v1, &bytes).unwrap();
        drop(v);
        let mut v = open(&e).unwrap();
        assert!(v.rows.contains_key("static/headers/0000000000.seg.v2"));
        assert!(!v.rows.contains_key("static/headers/0000000000.seg"));
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(!v1.exists(), "the untracked v1 copy leaked");
        assert!(e.cold.join("static/headers/0000000000.seg.v2").exists());
    }

    #[test]
    fn a_lost_cold_file_is_not_a_detached_volume() {
        use segments::SegDir;
        let e = env();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(evict(&mut v, 0) > 0);
        let name = "static/headers/0000000000.seg";
        let d = &e.segs.dir;
        assert!(!d.offline_link(name));
        // one cold copy gone, the volume still mounted
        fs::remove_file(e.cold.join(name)).unwrap();
        assert!(
            !d.offline_link(name),
            "a lost cold file while the volume is present was treated as offline"
        );
        assert!(!e.segs.chunk_offline(Segment::Headers, 0));
        // the whole volume away: the same link is offline
        let away = e.cold.with_extension("away");
        fs::rename(&e.cold, &away).unwrap();
        assert!(d.offline_link(name));
        assert!(e.segs.chunk_offline(Segment::Headers, 0));
        // an empty mount point is the volume away, not a lost file
        fs::create_dir(&e.cold).unwrap();
        assert!(d.offline_link(name));
        fs::remove_dir(&e.cold).unwrap();
        fs::rename(&away, &e.cold).unwrap();
    }

    #[test]
    fn another_genesis_or_datadir_is_refused() {
        let e = env();
        drop(open(&e).unwrap());
        assert!(matches!(
            ColdVolume::open(&e.root, &e.cold, 1, B256::ZERO),
            Err(ColdError::Mismatch(_))
        ));
        fs::write(e.cold.join(OWNER), "other").unwrap();
        assert!(matches!(open(&e), Err(ColdError::Mismatch(_))));
    }

    fn manifest_names(e: &Env) -> Vec<String> {
        let m =
            crate::copymanifest::CopyManifest::decode(&fs::read(e.cold.join(MANIFEST)).unwrap())
                .unwrap();
        m.files.into_iter().map(|f| f.name).collect()
    }

    const V1: &str = "static/headers/0000000000.seg";
    const V2: &str = "static/headers/0000000000.seg.v2";

    /// Records the cold v1 copy of headers chunk 0 again, with its file present, as a pass that
    /// stopped after recording the .v2 copy and before dropping v1 leaves it.
    fn restore_v1_row(e: &Env) -> PathBuf {
        let mut v = open(e).unwrap();
        let v1 = e.cold.join(V1);
        fs::copy(e.root.join(V2), &v1).unwrap();
        let (len, digest) = hash_file(&v1).unwrap();
        v.rows.insert(
            V1.into(),
            CopyFile {
                name: V1.into(),
                len,
                digest,
            },
        );
        v.persist().unwrap();
        v1
    }

    /// Copies the v1 chunks, freezes headers chunk 0 and removes its hot v1 file, then copies the
    /// frozen .v2 file. The pass drops the superseded cold v1 copy; returns its path.
    fn superseded_v1(e: &mut Env) -> PathBuf {
        let stop = AtomicBool::new(false);
        let mut v = open(e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        drop(v);
        e.segs.freeze_chunk(Segment::Headers, 0).unwrap();
        e.segs.set_frozen(Segment::Headers, 0);
        fs::remove_file(e.root.join(V1)).unwrap();
        let mut v = open(e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        let v1 = e.cold.join(V1);
        assert!(e.cold.join(V2).is_file());
        assert!(!v1.exists(), "the superseded cold v1 copy is dropped");
        assert!(!manifest_names(e).contains(&V1.to_owned()));
        v1
    }

    #[test]
    fn a_stop_after_unlinking_the_superseded_v1_copy_is_finished_by_the_next_pass() {
        let mut e = env();
        superseded_v1(&mut e);
        // stopped after the unlink and before the manifest update: the row is still there, the file is gone
        let v1 = restore_v1_row(&e);
        fs::remove_file(&v1).unwrap();
        assert!(manifest_names(&e).contains(&V1.to_owned()));

        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(
            !manifest_names(&e).contains(&V1.to_owned()),
            "the stale v1 row is dropped"
        );
        assert!(!v1.exists());
    }

    #[test]
    fn a_stop_after_recording_v2_still_drops_the_superseded_v1_copy() {
        let mut e = env();
        superseded_v1(&mut e);
        // stopped after recording .v2 and before dropping v1: file and row are both still there
        let v1 = restore_v1_row(&e);

        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(!v1.exists(), "the superseded cold v1 copy is dropped");
        assert!(!manifest_names(&e).contains(&V1.to_owned()));
        // a later pass finds nothing left to drop
        v.drop_superseded(V2).unwrap();
    }

    #[test]
    fn a_hot_v1_name_keeps_the_superseded_cold_v1_copy() {
        let mut e = env();
        superseded_v1(&mut e);
        let v1 = restore_v1_row(&e);
        fs::copy(e.root.join(V2), e.root.join(V1)).unwrap();
        let stop = AtomicBool::new(false);
        let mut v = open(&e).unwrap();
        v.copy_pass(100, 1024, &stop).unwrap();
        assert!(v1.exists());
        assert!(manifest_names(&e).contains(&V1.to_owned()));
    }
}
