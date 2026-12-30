//! Sorted runs of proven snap rows that are held back from `chain.mdbx` (`--snap.shard-build`).
//!
//! The bulk-load sessions append only while every row lands above the last stored key. Rows above
//! the download frontier are not final: lower keys can still arrive. When the held rows pass the
//! byte bound, writing them puts high keys on disk first, and the lower keys that arrive later
//! split pages. Instead, those rows go to sorted runs on disk, one file per run and per shard (the
//! first byte of the hashed key), and memory is freed. The runs are merged in key order with the
//! rows still held when the frontier passes them or the download settles, so every write to the
//! table stays an append. A run is cut into segment files of consecutive keys, so the part of a run
//! that is already in the table can be unlinked while the rest of the run is still waiting: one
//! large account can fill a shard on its own. A run is never trusted as stored: the stored progress
//! stays rewound to the held and spilled ranges, so a restart asks for those ranges again and
//! ignores old runs.

use std::{
    cmp::Ordering as CmpOrdering,
    collections::{BTreeMap, BinaryHeap, HashSet, VecDeque},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex},
};

/// Directory of the runs, inside the `chain.mdbx` directory.
const DIR: &str = "snap-shard-runs";

/// Read buffer per run file during a streaming k-way shard merge when few runs are open.
const STREAM_BUF_NORMAL: usize = 64 << 10;
/// Smaller read buffer per run file when many runs exist in a single shard, keeping total buffer
/// memory bounded to a few MiB.
const STREAM_BUF_COMPACT: usize = 16 << 10;
const STREAM_MANY_FILES: usize = 32;
/// Uncompressed bytes of a run after which its next record starts a new segment file. A merge holds
/// back at most one partly read segment per run.
const SEGMENT_BYTES: usize = 1 << 20;

/// Which snap table a run belongs to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kind {
    Accounts,
    Slots,
    Codes,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Accounts => "accounts",
            Kind::Slots => "slots",
            Kind::Codes => "codes",
        }
    }

    fn key_len(self) -> usize {
        match self {
            Kind::Slots => 64,
            _ => 32,
        }
    }
}

/// The shard of a key: its first byte. Keys are 32 or 64 bytes; an empty key is an error.
fn shard_of(key: &[u8]) -> io::Result<u8> {
    key.first()
        .copied()
        .ok_or_else(|| io::Error::other("shard run: empty key"))
}

/// Reads one `(key, value)` record from a sorted run file, returning `Ok(None)` at clean EOF.
///
/// Guards allocations against `remaining` bytes left in the file so a corrupt length prefix cannot
/// trigger an unbounded allocation.
const MAX_RECORD_VAL_BYTES: usize = 16 << 20;

fn read_record<R: Read>(r: &mut R, kl: usize) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut first = [0u8; 1];
    loop {
        match r.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(io::Error::other("short shard run"));
            }
            Err(e) => return Err(e),
        }
    }
    let mut key = vec![0u8; kl];
    key[0] = first[0];
    if kl > 1 {
        r.read_exact(&mut key[1..])
            .map_err(|_| io::Error::other("short shard run"))?;
    }
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .map_err(|_| io::Error::other("short shard run"))?;
    let n_u32 = u32::from_le_bytes(len_buf);
    let n = usize::try_from(n_u32).map_err(|_| io::Error::other("short shard run value"))?;
    if n > MAX_RECORD_VAL_BYTES {
        return Err(io::Error::other("short shard run value"));
    }
    let mut val = vec![0u8; n];
    r.read_exact(&mut val)
        .map_err(|_| io::Error::other("short shard run value"))?;
    Ok(Some((key, val)))
}

struct MergeEntry {
    key: Vec<u8>,
    seq: u64,
    val: Vec<u8>,
    reader_idx: usize,
}

impl PartialEq for MergeEntry {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.seq == other.seq && self.reader_idx == other.reader_idx
    }
}

impl Eq for MergeEntry {}

impl PartialOrd for MergeEntry {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for MergeEntry {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // BinaryHeap is a max-heap: smallest key pops first; on equal key, largest seq (newest
        // run) pops first so older duplicates are skipped.
        other
            .key
            .cmp(&self.key)
            .then_with(|| self.seq.cmp(&other.seq))
            .then_with(|| self.reader_idx.cmp(&other.reader_idx))
    }
}

struct CountingReader<R> {
    inner: R,
    bytes: Arc<AtomicU64>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes
            .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        Ok(n)
    }
}

type RunDecoder = snap::read::FrameDecoder<io::BufReader<CountingReader<fs::File>>>;

/// Segment files a consuming merge has read to the end, each with the last key it gave.
type Consumed = Arc<Mutex<Vec<(Vec<u8>, PathBuf)>>>;

/// The segments of one run, read one after the other: at most one file is open per run.
struct RunReader {
    seq: u64,
    cap: usize,
    cur: Option<(PathBuf, RunDecoder)>,
    rest: VecDeque<PathBuf>,
}

/// Streaming k-way merge iterator over all run files of a single `(Kind, shard)`.
///
/// Yields `(key, value, seq)` in strictly ascending key order with the newest run winning on
/// duplicate keys, holding only one buffered record per run file in memory. Can be parked at a
/// frontier key and resumed on later flushes without reopening or rereading already-consumed
/// bytes; newly spilled runs with `seq > max_seq` are attached incrementally.
pub struct ShardIter {
    kl: usize,
    readers: Vec<RunReader>,
    heap: BinaryHeap<MergeEntry>,
    max_seq: u64,
    read_files: Arc<AtomicU64>,
    read_bytes: Arc<AtomicU64>,
    /// Set when the rows read leave the runs for the table (see [`Runs::take_or_open_shard`]).
    consumed: Option<Consumed>,
}

impl ShardIter {
    /// Opens every run of a single shard for k-way streaming merge. The open file count is
    /// bounded by the number of spills touching this shard (with compact 16 KiB buffers above
    /// `STREAM_MANY_FILES`).
    fn open(
        kind: Kind,
        files: &[(u64, PathBuf)],
        read_files: &Arc<AtomicU64>,
        read_bytes: &Arc<AtomicU64>,
    ) -> io::Result<Self> {
        let mut iter = Self {
            kl: kind.key_len(),
            readers: Vec::with_capacity(files.len()),
            heap: BinaryHeap::with_capacity(files.len()),
            max_seq: 0,
            read_files: Arc::clone(read_files),
            read_bytes: Arc::clone(read_bytes),
            consumed: None,
        };
        iter.attach_new_runs(files)?;
        Ok(iter)
    }

    /// Attaches any run whose sequence is strictly greater than `self.max_seq`. The segments of a
    /// run are next to each other in `files`, in key order.
    fn attach_new_runs(&mut self, files: &[(u64, PathBuf)]) -> io::Result<()> {
        let first_new = self.readers.len();
        for (seq, path) in files {
            if *seq <= self.max_seq {
                continue;
            }
            match self.readers[first_new..].last_mut() {
                Some(r) if r.seq == *seq => r.rest.push_back(path.clone()),
                _ => self.readers.push(RunReader {
                    seq: *seq,
                    cap: 0,
                    cur: None,
                    rest: VecDeque::from([path.clone()]),
                }),
            }
        }
        let cap = if self.readers.len() > STREAM_MANY_FILES {
            STREAM_BUF_COMPACT
        } else {
            STREAM_BUF_NORMAL
        };
        for idx in first_new..self.readers.len() {
            self.readers[idx].cap = cap;
            self.refill(idx, None)?;
            self.max_seq = self.readers[idx].seq;
        }
        Ok(())
    }

    /// Peeks the next key to be yielded without advancing any run reader.
    pub fn peek_key(&self) -> Option<&[u8]> {
        self.heap.peek().map(|e| e.key.as_slice())
    }

    /// Reads the next record of run `idx`, going on to its next segment at the end of one.
    /// `popped` is the last key this run gave: the one that ends a segment read to its end.
    fn refill(&mut self, idx: usize, popped: Option<&[u8]>) -> io::Result<()> {
        let run = &mut self.readers[idx];
        loop {
            if let Some((_, reader)) = run.cur.as_mut() {
                if let Some((key, val)) = read_record(reader, self.kl)? {
                    self.heap.push(MergeEntry {
                        key,
                        seq: run.seq,
                        val,
                        reader_idx: idx,
                    });
                    return Ok(());
                }
            }
            // Close the file descriptor immediately once this segment reaches EOF.
            if let Some((path, _)) = run.cur.take() {
                if let (Some(list), Some(key)) = (&self.consumed, popped) {
                    list.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((key.to_vec(), path));
                }
            }
            let Some(path) = run.rest.pop_front() else {
                return Ok(());
            };
            self.read_files.fetch_add(1, Ordering::Relaxed);
            let counting = CountingReader {
                inner: fs::File::open(&path)?,
                bytes: Arc::clone(&self.read_bytes),
            };
            let reader =
                snap::read::FrameDecoder::new(io::BufReader::with_capacity(run.cap, counting));
            run.cur = Some((path, reader));
        }
    }
}

impl Iterator for ShardIter {
    type Item = io::Result<(Vec<u8>, Vec<u8>, u64)>;

    fn next(&mut self) -> Option<Self::Item> {
        let top = self.heap.pop()?;
        if let Err(e) = self.refill(top.reader_idx, Some(&top.key)) {
            return Some(Err(e));
        }
        // Skip older runs for the same key.
        while self.heap.peek().is_some_and(|e| e.key == top.key) {
            if let Some(dup) = self.heap.pop() {
                if let Err(e) = self.refill(dup.reader_idx, Some(&dup.key)) {
                    return Some(Err(e));
                }
            }
        }
        Some(Ok((top.key, top.val, top.seq)))
    }
}

/// Streaming key-order merge of the runs of one `kind` from a start key on.
///
/// One shard is open at a time, and that shard is the existing k-way merge of its run files
/// (newest run wins on a repeated key). Only the next shard is opened when the caller asks for
/// the next row, so a scan that stops early does not read later shards.
pub struct RunsFrom {
    kind: Kind,
    shards: std::vec::IntoIter<(u8, Vec<(u64, PathBuf)>)>,
    cur: Option<ShardIter>,
    from: Vec<u8>,
    read_files: Arc<AtomicU64>,
    read_bytes: Arc<AtomicU64>,
}

impl RunsFrom {
    fn open_next_shard(&mut self) -> io::Result<bool> {
        let Some((_, files)) = self.shards.next() else {
            return Ok(false);
        };
        self.cur = Some(ShardIter::open(
            self.kind,
            &files,
            &self.read_files,
            &self.read_bytes,
        )?);
        Ok(true)
    }
}

impl Iterator for RunsFrom {
    type Item = io::Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(iter) = self.cur.as_mut() {
                match iter.next() {
                    Some(Ok((key, val, _seq))) => {
                        if key.as_slice() < self.from.as_slice() {
                            continue;
                        }
                        return Some(Ok((key, val)));
                    }
                    Some(Err(e)) => return Some(Err(e)),
                    None => self.cur = None,
                }
            }
            match self.open_next_shard() {
                Ok(true) => {}
                Ok(false) => return None,
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

/// The runs of one download.
#[derive(Default)]
pub struct Runs {
    dir: Option<PathBuf>,
    seq: u64,
    /// Run files per table and first-byte shard, oldest first: a later run holds the newer value
    /// of a key. The segments of one run share its sequence and follow each other in key order.
    /// Empty shard vectors and empty table maps are removed on unlink.
    files: BTreeMap<Kind, BTreeMap<u8, Vec<(u64, PathBuf)>>>,
    /// Number of run files opened and read across this download.
    read_files: Arc<AtomicU64>,
    /// Compressed bytes read from run files across this download.
    read_bytes: Arc<AtomicU64>,
    /// Resumable shard iterators parked at a slot-level frontier so subsequent flushes resume
    /// from the saved reader position instead of reopening and rereading from byte 0.
    parked: BTreeMap<(Kind, u8), ShardIter>,
    /// Segments read to the end by [`Self::take_or_open_shard`] iterators, not yet taken.
    consumed: Consumed,
    /// Bytes written to runs, and the most bytes held in memory before a spill.
    pub spilled_bytes: u64,
    pub spills: u64,
    pub peak_held_bytes: usize,
}

fn bad(e: io::Error) -> io::Error {
    e
}

/// Removes `path` (a run file, or the runs directory with everything in it). A path that is
/// already gone is fine; any other error is logged, since the leftover runs take disk space.
pub fn remove(path: &Path, dir: bool) {
    let r = if dir {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    if let Err(e) = r {
        if e.kind() != io::ErrorKind::NotFound {
            tracing::warn!("snap: shard run {} not removed: {e}", path.display());
        }
    }
}

impl Runs {
    /// Removes runs an earlier process left: its progress was rewound, so they are asked again.
    pub fn clear_stale(env_dir: &Path) {
        remove(&env_dir.join(DIR), true);
    }

    fn dir(&mut self, env_dir: &Path) -> io::Result<PathBuf> {
        if let Some(d) = &self.dir {
            return Ok(d.clone());
        }
        let d = env_dir.join(DIR);
        fs::create_dir_all(&d)?;
        self.dir = Some(d.clone());
        Ok(d)
    }

    /// The sequence number assigned to the most recent [`Self::spill`].
    pub fn last_seq(&self) -> u64 {
        self.seq
    }

    /// Writes `rows` (sorted by key, unique) as one run per shard, each in segment files of about
    /// [`SEGMENT_BYTES`]. Returns the bytes written.
    pub fn spill(
        &mut self,
        env_dir: &Path,
        kind: Kind,
        rows: &[(Vec<u8>, Vec<u8>)],
    ) -> io::Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let dir = self.dir(env_dir)?;
        self.seq += 1;
        let seq = self.seq;
        let mut written = 0usize;
        let mut i = 0usize;
        let mut last = None;
        while i < rows.len() {
            let shard = shard_of(&rows[i].0)?;
            let mut j = i;
            let mut bytes = 0usize;
            while j < rows.len() && bytes < SEGMENT_BYTES && shard_of(&rows[j].0)? == shard {
                bytes += rows[j].0.len() + 4 + rows[j].1.len();
                j += 1;
            }
            let segment = match last {
                Some((s, n)) if s == shard => n + 1,
                _ => 0u32,
            };
            last = Some((shard, segment));
            let path = dir.join(format!(
                "{}-{seq:08}-{shard:02x}-{segment:04}.run",
                kind.name()
            ));
            let mut out =
                snap::write::FrameEncoder::new(io::BufWriter::new(fs::File::create(&path)?));
            for (k, v) in &rows[i..j] {
                out.write_all(k)?;
                out.write_all(
                    &u32::try_from(v.len())
                        .map_err(io::Error::other)?
                        .to_le_bytes(),
                )?;
                out.write_all(v)?;
                written += k.len() + 4 + v.len();
            }
            out.flush().map_err(bad)?;
            self.files
                .entry(kind)
                .or_default()
                .entry(shard)
                .or_default()
                .push((seq, path));
            i = j;
        }
        self.spilled_bytes += u64::try_from(written).unwrap_or(u64::MAX);
        self.spills += 1;
        Ok(written)
    }

    pub fn any(&self, kind: Kind) -> bool {
        self.files.get(&kind).is_some_and(|s| !s.is_empty())
    }

    /// Sorted list of shards `0..=max_shard` that currently hold run files of `kind`.
    pub fn shards_up_to(&self, kind: Kind, max_shard: u8) -> Vec<u8> {
        self.files.get(&kind).map_or_else(Vec::new, |shards| {
            shards.range(..=max_shard).map(|(s, _)| *s).collect()
        })
    }

    /// Opens a streaming k-way merge iterator over all run files of `(kind, shard)`.
    pub fn stream_shard(&self, kind: Kind, shard: u8) -> io::Result<ShardIter> {
        let files = self
            .files
            .get(&kind)
            .and_then(|s| s.get(&shard))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        ShardIter::open(kind, files, &self.read_files, &self.read_bytes)
    }

    /// Takes a previously parked [`ShardIter`] for `(kind, shard)` (attaching any newly spilled
    /// run files) or opens a fresh one if none is parked. The rows read are on their way to the
    /// table: segments read to the end are given by [`Self::take_consumed`].
    pub fn take_or_open_shard(&mut self, kind: Kind, shard: u8) -> io::Result<ShardIter> {
        let files = self
            .files
            .get(&kind)
            .and_then(|s| s.get(&shard))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if let Some(mut iter) = self.parked.remove(&(kind, shard)) {
            iter.attach_new_runs(files)?;
            return Ok(iter);
        }
        let mut iter = ShardIter::open(kind, files, &self.read_files, &self.read_bytes)?;
        iter.consumed = Some(Arc::clone(&self.consumed));
        Ok(iter)
    }

    /// Takes the segments of `kind` read to the end whose last key is at or below `through` out of
    /// the runs, so no later merge opens them. The caller unlinks them once the rows up to
    /// `through` are committed.
    pub fn take_consumed(&mut self, kind: Kind, through: &[u8]) -> Vec<PathBuf> {
        let mut taken = HashSet::new();
        self.consumed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(key, path)| {
                let keep = key.as_slice() > through;
                if !keep {
                    taken.insert(path.clone());
                }
                keep
            });
        if !taken.is_empty() {
            if let Some(shards) = self.files.get_mut(&kind) {
                shards.retain(|_, files| {
                    files.retain(|(_, path)| !taken.contains(path));
                    !files.is_empty()
                });
                if shards.is_empty() {
                    self.files.remove(&kind);
                }
            }
        }
        taken.into_iter().collect()
    }

    /// Forgets segments a failed merge read to the end: their rows were not handed over, and the
    /// next merge reads the files again.
    pub fn reset_consumed(&mut self) {
        self.consumed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Parks a [`ShardIter`] at its current position so the next flush resumes without rereading.
    #[cfg(test)]
    pub(crate) fn drop_parked_shard(&mut self, kind: Kind, shard: u8) {
        self.parked.remove(&(kind, shard));
    }

    pub fn park_shard(&mut self, kind: Kind, shard: u8, iter: ShardIter) {
        self.parked.insert((kind, shard), iter);
    }

    fn read_run(&self, kind: Kind, path: &Path) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.read_files.fetch_add(1, Ordering::Relaxed);
        let mut buf = Vec::new();
        snap::read::FrameDecoder::new(io::BufReader::new(fs::File::open(path)?))
            .read_to_end(&mut buf)?;
        let mut out = Vec::new();
        let mut at = 0usize;
        let kl = kind.key_len();
        while at < buf.len() {
            if at + kl + 4 > buf.len() {
                return Err(io::Error::other("short shard run"));
            }
            let k = buf[at..at + kl].to_vec();
            let Ok(len) = <[u8; 4]>::try_from(&buf[at + kl..at + kl + 4]) else {
                return Err(io::Error::other("short shard run"));
            };
            let n = usize::try_from(u32::from_le_bytes(len)).unwrap_or(usize::MAX);
            at += kl + 4;
            if at + n > buf.len() {
                return Err(io::Error::other("short shard run value"));
            }
            out.push((k, buf[at..at + n].to_vec()));
            at += n;
        }
        Ok(out)
    }

    fn merge_files(
        &self,
        kind: Kind,
        files: &[(u64, PathBuf)],
        out: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> io::Result<()> {
        for (_, f) in files {
            for (k, v) in self.read_run(kind, f)? {
                out.insert(k, v);
            }
        }
        Ok(())
    }

    /// Every spilled row of `kind`, sorted by key; the newest run wins on a repeated key.
    pub fn load(&self, kind: Kind) -> io::Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut out = BTreeMap::new();
        if let Some(shards) = self.files.get(&kind) {
            for files in shards.values() {
                self.merge_files(kind, files, &mut out)?;
            }
        }
        Ok(out)
    }

    /// Every spilled row of `kind` in `shard`, sorted by key; the newest run wins on a repeated
    /// key. Reads only files belonging to `shard`.
    pub fn load_shard(&self, kind: Kind, shard: u8) -> io::Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut out = BTreeMap::new();
        if let Some(files) = self.files.get(&kind).and_then(|s| s.get(&shard)) {
            self.merge_files(kind, files, &mut out)?;
        }
        Ok(out)
    }

    /// Every spilled row of `kind` in shards `0..=max_shard`, sorted by key; the newest run wins
    /// on a repeated key.
    pub fn load_shards_up_to(
        &self,
        kind: Kind,
        max_shard: u8,
    ) -> io::Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut out = BTreeMap::new();
        if let Some(shards) = self.files.get(&kind) {
            for (_, files) in shards.range(..=max_shard) {
                self.merge_files(kind, files, &mut out)?;
            }
        }
        Ok(out)
    }

    /// Streams the spilled rows of `kind` from `from` on, in key order, newest run winning.
    /// Reads only shards at or above `from[0]`, and only the shards the caller walks.
    pub fn stream_from(&self, kind: Kind, from: &[u8]) -> io::Result<RunsFrom> {
        let min_shard = if from.is_empty() { 0 } else { shard_of(from)? };
        let shards = self.files.get(&kind).map_or_else(Vec::new, |shards| {
            shards
                .range(min_shard..)
                .map(|(s, files)| (*s, files.clone()))
                .collect()
        });
        let read_files = Arc::clone(&self.read_files);
        Ok(RunsFrom {
            kind,
            shards: shards.into_iter(),
            cur: None,
            from: from.to_vec(),
            read_files,
            read_bytes: Arc::clone(&self.read_bytes),
        })
    }

    /// The spilled rows of `kind` from `from` on, merged as [`Self::load`]. Reads only shards
    /// at or above `from[0]`.
    pub fn load_from(&self, kind: Kind, from: &[u8]) -> io::Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        if from.is_empty() {
            return self.load(kind);
        }
        let min_shard = shard_of(from)?;
        let mut out = BTreeMap::new();
        if let Some(shards) = self.files.get(&kind) {
            for (_, files) in shards.range(min_shard..) {
                self.merge_files(kind, files, &mut out)?;
            }
        }
        out.retain(|k, _| k.as_slice() >= from);
        Ok(out)
    }

    /// Drops and unlinks the run files of `(kind, shard)`.
    pub fn remove_shard(&mut self, kind: Kind, shard: u8) {
        self.parked.remove(&(kind, shard));
        let empty = if let Some(shards) = self.files.get_mut(&kind) {
            if let Some(files) = shards.remove(&shard) {
                for (_, f) in files {
                    remove(&f, false);
                }
            }
            shards.is_empty()
        } else {
            false
        };
        if empty {
            self.files.remove(&kind);
        }
    }

    /// Drops and unlinks the run files of `(kind, shard)` whose sequence is `<= through`.
    /// A later spill of the same shard has a higher sequence and stays.
    pub fn remove_shard_through(&mut self, kind: Kind, shard: u8, through: u64) {
        self.parked.remove(&(kind, shard));
        let empty = if let Some(shards) = self.files.get_mut(&kind) {
            let gone = if let Some(files) = shards.get_mut(&shard) {
                let (drop, keep): (Vec<_>, Vec<_>) = std::mem::take(files)
                    .into_iter()
                    .partition(|(seq, _)| *seq <= through);
                for (_, f) in drop {
                    remove(&f, false);
                }
                *files = keep;
                files.is_empty()
            } else {
                false
            };
            if gone {
                shards.remove(&shard);
            }
            shards.is_empty()
        } else {
            false
        };
        if empty {
            self.files.remove(&kind);
        }
    }

    /// Highest run sequence of `(kind, shard)`, or `0` when the shard has no run file.
    pub fn shard_last_seq(&self, kind: Kind, shard: u8) -> u64 {
        self.files
            .get(&kind)
            .and_then(|shards| shards.get(&shard))
            .and_then(|files| files.iter().map(|(seq, _)| *seq).max())
            .unwrap_or(0)
    }

    /// Drops and unlinks all run files of `kind` in shards `< shard_exclusive`.
    pub fn remove_shards_below(&mut self, kind: Kind, shard_exclusive: u8) {
        self.parked
            .retain(|&(k, s), _| k != kind || s >= shard_exclusive);
        let empty = if let Some(shards) = self.files.get_mut(&kind) {
            let keep = shards.split_off(&shard_exclusive);
            let drained = std::mem::replace(shards, keep);
            for files in drained.into_values() {
                for (_, f) in files {
                    remove(&f, false);
                }
            }
            shards.is_empty()
        } else {
            false
        };
        if empty {
            self.files.remove(&kind);
        }
    }

    /// Drops the runs of `kind` once their rows are committed.
    pub fn forget(&mut self, kind: Kind) {
        self.parked.retain(|&(k, _), _| k != kind);
        if let Some(shards) = self.files.remove(&kind) {
            for files in shards.into_values() {
                for (_, f) in files {
                    remove(&f, false);
                }
            }
        }
    }

    /// Number of run files of `kind`.
    #[cfg(test)]
    pub fn files(&self, kind: Kind) -> usize {
        self.files
            .get(&kind)
            .map_or(0, |shards| shards.values().map(Vec::len).sum())
    }

    /// Number of run files of `(kind, shard)`.
    pub fn shard_files_now(&self, kind: Kind, shard: u8) -> usize {
        self.files
            .get(&kind)
            .and_then(|shards| shards.get(&shard))
            .map_or(0, Vec::len)
    }

    /// Number of run files of `(kind, shard)`.
    #[cfg(test)]
    pub fn shard_files(&self, kind: Kind, shard: u8) -> usize {
        self.files
            .get(&kind)
            .and_then(|shards| shards.get(&shard))
            .map_or(0, Vec::len)
    }

    /// Paths of the run files of `(kind, shard)`.
    #[cfg(test)]
    pub fn shard_file_paths(&self, kind: Kind, shard: u8) -> Vec<PathBuf> {
        self.files
            .get(&kind)
            .and_then(|shards| shards.get(&shard))
            .map_or_else(Vec::new, |v| v.iter().map(|(_, p)| p.clone()).collect())
    }

    /// Total run files opened and read so far.
    #[cfg(test)]
    pub fn read_files(&self) -> u64 {
        self.read_files.load(Ordering::Relaxed)
    }

    /// Total compressed bytes read from run files so far.
    #[cfg(test)]
    pub fn read_bytes(&self) -> u64 {
        self.read_bytes.load(Ordering::Relaxed)
    }
}

impl Drop for Runs {
    fn drop(&mut self) {
        if let Some(d) = &self.dir {
            remove(d, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key32(shard: u8, tail: u8) -> Vec<u8> {
        let mut k = vec![0u8; 32];
        k[0] = shard;
        k[31] = tail;
        k
    }

    #[test]
    fn spilled_slot_runs_are_snappy_compressed_and_round_trip_in_key_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut runs = Runs::default();
        let mut rows = Vec::with_capacity(2048);
        let acct = [0x42u8; 32];
        for i in 0u32..2048 {
            let mut k = Vec::with_capacity(64);
            k.extend_from_slice(&acct);
            let mut slot = [0u8; 32];
            slot[28..32].copy_from_slice(&i.to_be_bytes());
            k.extend_from_slice(&slot);
            rows.push((k, vec![0x81, 0x2a, 0x00, 0x00, 0x00, 0x01]));
        }
        let raw_written = runs.spill(dir.path(), Kind::Slots, &rows).unwrap();
        let disk_bytes: u64 = runs
            .files
            .get(&Kind::Slots)
            .unwrap()
            .get(&0x42)
            .unwrap()
            .iter()
            .map(|(_, p)| fs::metadata(p).unwrap().len())
            .sum();
        assert!(
            disk_bytes * 2 < u64::try_from(raw_written).unwrap(),
            "expected Snappy-framed slot run ({disk_bytes} B) to be < 50% of raw ({raw_written} B)"
        );
        let got: Vec<(Vec<u8>, Vec<u8>)> = runs
            .stream_shard(Kind::Slots, 0x42)
            .unwrap()
            .map(|r| {
                let (k, v, _) = r.unwrap();
                (k, v)
            })
            .collect();
        assert_eq!(got, rows);
    }

    #[test]
    fn shard_indexed_load_and_immediate_unlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::default();
        runs.spill(
            dir.path(),
            Kind::Accounts,
            &[
                (key32(0x10, 1), vec![1]),
                (key32(0x20, 1), vec![2]),
                (key32(0x80, 1), vec![3]),
            ],
        )
        .expect("spill 1");
        runs.spill(dir.path(), Kind::Accounts, &[(key32(0x20, 1), vec![22])])
            .expect("spill 2");

        assert_eq!(runs.files(Kind::Accounts), 4);
        assert_eq!(runs.shard_files(Kind::Accounts, 0x20), 2);
        assert_eq!(runs.read_files(), 0);

        // Single-shard load reads only that shard's files and newest run wins.
        let s20 = runs.load_shard(Kind::Accounts, 0x20).expect("load_shard");
        assert_eq!(s20.get(&key32(0x20, 1)), Some(&vec![22]));
        assert_eq!(runs.read_files(), 2);

        // Missing shard reads zero files.
        let s30 = runs.load_shard(Kind::Accounts, 0x30).expect("load empty");
        assert!(s30.is_empty());
        assert_eq!(runs.read_files(), 2);

        // load_shards_up_to(0x20) reads shards 0x10 (1 file) and 0x20 (2 files), skipping 0x80.
        let up = runs
            .load_shards_up_to(Kind::Accounts, 0x20)
            .expect("load_shards_up_to");
        assert_eq!(up.len(), 2);
        assert_eq!(runs.read_files(), 5);

        // load_from(0x80..) reads only shard 0x80 (1 file).
        let hi = runs
            .load_from(Kind::Accounts, &key32(0x80, 0))
            .expect("load_from");
        assert_eq!(hi.len(), 1);
        assert_eq!(runs.read_files(), 6);

        // remove_shards_below(0x80) immediately unlinks 0x10 and 0x20 on disk.
        runs.remove_shards_below(Kind::Accounts, 0x80);
        assert_eq!(runs.files(Kind::Accounts), 1);
        assert_eq!(runs.shard_files(Kind::Accounts, 0x10), 0);
        assert_eq!(runs.shard_files(Kind::Accounts, 0x20), 0);
        assert_eq!(runs.shard_files(Kind::Accounts, 0x80), 1);
        let on_disk: Vec<_> = fs::read_dir(dir.path().join(DIR))
            .expect("read_dir")
            .collect();
        assert_eq!(on_disk.len(), 1);

        // remove_shard(0x80) removes the last shard and clears any(Kind::Accounts).
        runs.remove_shard(Kind::Accounts, 0x80);
        assert!(!runs.any(Kind::Accounts));
        assert_eq!(runs.files(Kind::Accounts), 0);
        let on_disk: Vec<_> = fs::read_dir(dir.path().join(DIR))
            .expect("read_dir")
            .collect();
        assert!(on_disk.is_empty());
    }

    #[test]
    fn stream_shard_merges_runs_in_key_order_newest_wins() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::default();
        let k = |shard: u8, acct: u8, slot: u8| {
            let mut b = vec![0u8; 64];
            b[0] = shard;
            b[31] = acct;
            b[63] = slot;
            b
        };
        runs.spill(
            dir.path(),
            Kind::Slots,
            &[
                (k(0x20, 1, 1), vec![1; 32]),
                (k(0x20, 1, 3), vec![3; 32]),
                (k(0x80, 1, 1), vec![9; 32]),
            ],
        )
        .expect("spill 1");
        let seq1 = runs.last_seq();
        runs.spill(
            dir.path(),
            Kind::Slots,
            &[(k(0x20, 1, 2), vec![2; 32]), (k(0x20, 1, 3), vec![33; 32])],
        )
        .expect("spill 2");
        let seq2 = runs.last_seq();
        assert!(seq2 > seq1);
        assert_eq!(runs.shards_up_to(Kind::Slots, 0x40), vec![0x20]);

        let merged: Vec<_> = runs
            .stream_shard(Kind::Slots, 0x20)
            .expect("stream_shard")
            .collect::<io::Result<Vec<_>>>()
            .expect("iterate");
        assert_eq!(runs.read_files(), 2, "must only open shard 0x20 files");
        assert_eq!(
            merged,
            vec![
                (k(0x20, 1, 1), vec![1; 32], seq1),
                (k(0x20, 1, 2), vec![2; 32], seq2),
                (k(0x20, 1, 3), vec![33; 32], seq2),
            ]
        );
    }

    /// A run cut into segments merges as one run: key order across segment ends, the newest run on a
    /// repeated key, and each segment given back only once the merge has passed its last key.
    #[test]
    fn segments_merge_as_one_run_and_are_consumed_in_key_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::default();
        let key = |i: u32| {
            let mut k = vec![0x20u8; 64];
            k[60..].copy_from_slice(&i.to_be_bytes());
            k
        };
        let old: Vec<_> = (0u32..30_000).map(|i| (key(i), vec![1u8; 32])).collect();
        let new: Vec<_> = (0u32..30_000)
            .step_by(3)
            .map(|i| (key(i), vec![2u8; 32]))
            .collect();
        runs.spill(dir.path(), Kind::Slots, &old).expect("old");
        let old_files = runs.files(Kind::Slots);
        assert!(old_files >= 3, "a run past the bound is several segments");
        runs.spill(dir.path(), Kind::Slots, &new).expect("new");
        let all = runs.files(Kind::Slots);

        let expect: Vec<_> = (0u32..30_000)
            .map(|i| (key(i), vec![if i % 3 == 0 { 2u8 } else { 1 }; 32]))
            .collect();
        let loaded: Vec<_> = runs.load(Kind::Slots).expect("load").into_iter().collect();
        assert_eq!(loaded, expect);
        let streamed: Vec<_> = runs
            .stream_from(Kind::Slots, &[])
            .expect("stream_from")
            .collect::<io::Result<_>>()
            .expect("iterate");
        assert_eq!(streamed, expect);
        assert!(
            runs.take_consumed(Kind::Slots, &[0xff; 64]).is_empty(),
            "a scan consumes nothing"
        );

        let mut iter = runs.take_or_open_shard(Kind::Slots, 0x20).expect("open");
        let mut got = Vec::new();
        for row in iter.by_ref().take(15_000) {
            let (k, v, _) = row.expect("row");
            got.push((k, v));
        }
        assert!(
            runs.take_consumed(Kind::Slots, &key(0)).is_empty(),
            "a segment with a key above the bound stays"
        );
        let taken = runs.take_consumed(Kind::Slots, &key(14_999));
        assert!(!taken.is_empty() && taken.len() < old_files);
        assert!(taken.iter().all(|p| p.exists()), "the caller unlinks them");
        assert_eq!(runs.files(Kind::Slots), all - taken.len());
        for row in iter {
            let (k, v, _) = row.expect("row");
            got.push((k, v));
        }
        assert_eq!(got, expect);
        runs.take_consumed(Kind::Slots, &[0xff; 64]);
        assert!(!runs.any(Kind::Slots));
    }

    #[test]
    fn read_record_rejects_oversized_length_without_allocating() {
        let mut buf = vec![0x20u8; 64];
        buf.extend_from_slice(&u32::MAX.to_le_bytes());
        buf.extend_from_slice(&[1u8; 4]);
        let mut cursor = io::Cursor::new(buf);
        let err = read_record(&mut cursor, 64)
            .expect_err("oversized length prefix must fail against MAX_RECORD_VAL_BYTES");
        assert!(err.to_string().contains("short shard run value"));
    }

    #[test]
    fn stream_from_walks_shards_in_key_order_and_opens_only_visited_shards() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::default();
        runs.spill(
            dir.path(),
            Kind::Accounts,
            &[
                (key32(0x10, 1), vec![1]),
                (key32(0x20, 1), vec![2]),
                (key32(0x20, 3), vec![3]),
                (key32(0x80, 1), vec![4]),
            ],
        )
        .expect("spill 1");
        runs.spill(
            dir.path(),
            Kind::Accounts,
            &[(key32(0x20, 1), vec![22]), (key32(0x80, 1), vec![44])],
        )
        .expect("spill 2");

        let from = key32(0x20, 2);
        let mut stream = runs
            .stream_from(Kind::Accounts, &from)
            .expect("stream_from");
        assert_eq!(
            runs.read_files(),
            0,
            "no shard is opened before the first row"
        );
        let first = stream.next().expect("row").expect("read");
        assert_eq!(first, (key32(0x20, 3), vec![3]));
        assert_eq!(
            runs.read_files(),
            2,
            "only the shard of the start key is opened"
        );
        drop(stream);

        let all: Vec<_> = runs
            .stream_from(Kind::Accounts, &[])
            .expect("stream_from")
            .collect::<io::Result<Vec<_>>>()
            .expect("iterate");
        let loaded = runs.load(Kind::Accounts).expect("load");
        let expect: Vec<_> = loaded.into_iter().collect();
        assert_eq!(all, expect, "stream matches the full load, newest run wins");
    }
}
