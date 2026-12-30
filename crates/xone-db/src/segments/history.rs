//! Retired archive history: one immutable file per finalized epoch under `static/history/`.
//!
//! A file holds two sections, account changes (32-byte keys) and slot changes (64-byte keys). A
//! section is the sorted `(key, height, prior value)` records of the epoch, cut into zstd frames
//! (CRC-32C each), with the first record of every frame and a bloom filter of the keys in the
//! footer:
//!
//! ```text
//! header  "XHIS" | version u16 | 0 u16 | first u64 | end u64 | crc32c u32        (28 bytes)
//! frames  zstd(records); record = key | height u64 BE | len u16 LE | value
//! footer  per section: frames u32, then per frame (offset u64, stored u32, raw u32, crc u32,
//!         first key, first height u64); bloom length u32, bloom bytes
//! trailer footer length u32 | footer crc32c u32 | "XHIS"                          (12 bytes)
//! ```
//!
//! Which files exist is decided by one `Meta` row ([`Retired`]), written only after the file and
//! its directory are synced. A file that row does not name is never read.

use std::{io, sync::Arc};

use alloy_primitives::{Keccak256, B256};

use super::{crc32c, le_u32, le_u64, SegError, SegFile};

pub const DIR: &str = "static/history";
/// Key lengths of the two sections.
pub const KEY_LENS: [usize; 2] = [32, 64];
const MAGIC: &[u8; 4] = b"XHIS";
const VERSION: u16 = 1;
const HEAD: u64 = 28;
const TRAILER: u64 = 12;
/// Raw bytes after which a frame is closed.
const FRAME_TARGET: usize = 16 << 10;
/// A raw frame or footer above this is damage, never allocated.
const MAX_LEN: usize = 256 << 20;
const BLOOM_BITS_PER_KEY: usize = 10;
const BLOOM_PROBES: u64 = 7;

pub fn path(first: u64) -> String {
    format!("{DIR}/{first:010}.hist")
}

fn damaged(why: &str) -> SegError {
    SegError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("history file: {why}"),
    ))
}

/// What the `Meta` row keeps of one published file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileInfo {
    pub len: u64,
    /// Records of the account and of the slot section.
    pub rows: [u64; 2],
    /// Keccak-256 of the whole file.
    pub digest: B256,
}

/// The published retirement: blocks `0..end` are served by `files`, `width` blocks each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Retired {
    pub width: u64,
    pub end: u64,
    pub files: Vec<FileInfo>,
}

impl Retired {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = [self.width.to_le_bytes(), self.end.to_le_bytes()].concat();
        for f in &self.files {
            v.extend_from_slice(&f.len.to_le_bytes());
            v.extend_from_slice(&f.rows[0].to_le_bytes());
            v.extend_from_slice(&f.rows[1].to_le_bytes());
            v.extend_from_slice(f.digest.as_slice());
        }
        v
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 16 || !(b.len() - 16).is_multiple_of(56) {
            return None;
        }
        let (width, end) = (le_u64(&b[..8]), le_u64(&b[8..16]));
        let files: Vec<FileInfo> = b[16..]
            .as_chunks::<56>()
            .0
            .iter()
            .map(|c| FileInfo {
                len: le_u64(&c[..8]),
                rows: [le_u64(&c[8..16]), le_u64(&c[16..24])],
                digest: B256::from_slice(&c[24..]),
            })
            .collect();
        (width > 0 && u64::try_from(files.len()).ok()?.checked_mul(width)? == end).then_some(Self {
            width,
            end,
            files,
        })
    }
}

#[derive(Clone, Debug)]
struct Frame {
    off: u64,
    stored: u32,
    raw: u32,
    crc: u32,
    /// `key || height BE` of the first record: the sort key.
    first: Vec<u8>,
}

#[derive(Default)]
struct Section {
    frames: Vec<Frame>,
    bloom: Vec<u8>,
}

fn bloom_bits(key: &[u8], bits: u64) -> impl Iterator<Item = u64> + '_ {
    // keys are Keccak hashes: their own bytes are the hash
    let word = |at: usize| key.get(at..at + 8).map_or(0, le_u64);
    let h1 = word(0) ^ word(32).rotate_left(17);
    let h2 = word(8) ^ word(40).rotate_left(29) | 1;
    (0..BLOOM_PROBES).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) % bits)
}

/// Writes one epoch file. Records must come section by section, ascending by `(key, height)`.
pub struct Writer<F: SegFile> {
    f: F,
    off: u64,
    hash: Keccak256,
    sections: [Section; 2],
    keys: [Vec<(u64, u64, u64, u64)>; 2],
    at: usize,
    buf: Vec<u8>,
    first: Vec<u8>,
    last: Vec<u8>,
    rows: [u64; 2],
}

impl<F: SegFile> Writer<F> {
    pub fn new(f: F, first: u64, end: u64) -> Result<Self, SegError> {
        let mut head = MAGIC.to_vec();
        head.extend_from_slice(&VERSION.to_le_bytes());
        head.extend_from_slice(&[0, 0]);
        head.extend_from_slice(&first.to_le_bytes());
        head.extend_from_slice(&end.to_le_bytes());
        head.extend_from_slice(&crc32c(&head).to_le_bytes());
        let mut w = Self {
            f,
            off: 0,
            hash: Keccak256::new(),
            sections: Default::default(),
            keys: Default::default(),
            at: 0,
            buf: Vec::new(),
            first: Vec::new(),
            last: Vec::new(),
            rows: [0; 2],
        };
        w.put(&head)?;
        Ok(w)
    }

    fn put(&mut self, b: &[u8]) -> Result<(), SegError> {
        self.f.write_at(self.off, b)?;
        self.hash.update(b);
        self.off += b.len() as u64;
        Ok(())
    }

    fn close_frame(&mut self) -> Result<(), SegError> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let packed = zstd::bulk::compress(&self.buf, 3)?;
        let len = |n: usize| u32::try_from(n).map_err(|_| damaged("frame above 4 GiB"));
        let frame = Frame {
            off: self.off,
            stored: len(packed.len())?,
            raw: len(self.buf.len())?,
            crc: crc32c(&packed),
            first: std::mem::take(&mut self.first),
        };
        self.put(&packed)?;
        self.sections[self.at].frames.push(frame);
        self.buf.clear();
        Ok(())
    }

    pub fn push(
        &mut self,
        section: usize,
        key: &[u8],
        height: u64,
        value: &[u8],
    ) -> Result<(), SegError> {
        if section < self.at || KEY_LENS.get(section) != Some(&key.len()) {
            return Err(damaged("record of the wrong section"));
        }
        if section > self.at {
            self.close_frame()?;
            self.at = section;
            self.last.clear();
        }
        let sort = [key, &height.to_be_bytes()].concat();
        if !self.last.is_empty() && sort <= self.last {
            return Err(damaged("records out of order"));
        }
        let vlen = u16::try_from(value.len()).map_err(|_| damaged("value above 64 KiB"))?;
        if self.last.get(..key.len()) != Some(key) {
            let word = |at: usize| key.get(at..at + 8).map_or(0, le_u64);
            self.keys[section].push((word(0), word(8), word(32), word(40)));
        }
        if self.buf.is_empty() {
            self.first.clone_from(&sort);
        }
        self.buf.extend_from_slice(&sort);
        self.buf.extend_from_slice(&vlen.to_le_bytes());
        self.buf.extend_from_slice(value);
        self.last = sort;
        self.rows[section] += 1;
        if self.buf.len() >= FRAME_TARGET {
            self.close_frame()?;
        }
        Ok(())
    }

    /// Writes the footer and syncs the file. The caller renames it and syncs the directory.
    pub fn finish(mut self) -> Result<FileInfo, SegError> {
        self.close_frame()?;
        let mut foot = Vec::new();
        for s in 0..2 {
            let keys = std::mem::take(&mut self.keys[s]);
            let mut bloom = vec![0u8; (keys.len() * BLOOM_BITS_PER_KEY).div_ceil(8)];
            let bits = bloom.len() as u64 * 8;
            for (a, b, c, d) in keys {
                let k: Vec<u8> = [a, b, 0, 0, c, d]
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .collect();
                // the words `bloom_bits` reads, at their offsets
                for bit in bloom_bits(&k, bits) {
                    bloom[(bit / 8) as usize] |= 1 << (bit % 8);
                }
            }
            let frames = &self.sections[s].frames;
            foot.extend_from_slice(&(frames.len() as u32).to_le_bytes());
            for f in frames {
                foot.extend_from_slice(&f.off.to_le_bytes());
                for n in [f.stored, f.raw, f.crc] {
                    foot.extend_from_slice(&n.to_le_bytes());
                }
                foot.extend_from_slice(&f.first);
            }
            foot.extend_from_slice(&(bloom.len() as u32).to_le_bytes());
            foot.extend_from_slice(&bloom);
        }
        let len = u32::try_from(foot.len()).map_err(|_| damaged("footer above 4 GiB"))?;
        let crc = crc32c(&foot);
        foot.extend_from_slice(&len.to_le_bytes());
        foot.extend_from_slice(&crc.to_le_bytes());
        foot.extend_from_slice(MAGIC);
        self.put(&foot)?;
        self.f.sync_all()?;
        Ok(FileInfo {
            len: self.off,
            rows: self.rows,
            digest: self.hash.finalize(),
        })
    }
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], SegError> {
    if b.len() < n {
        return Err(damaged("short footer or record"));
    }
    let (a, rest) = b.split_at(n);
    *b = rest;
    Ok(a)
}

/// One record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub key: Vec<u8>,
    pub height: u64,
    pub value: Vec<u8>,
}

/// An open epoch file: the footer in memory, frames read on demand.
pub struct HistFile<F: SegFile> {
    f: F,
    pub first: u64,
    pub end: u64,
    sections: [Section; 2],
}

impl<F: SegFile> HistFile<F> {
    pub fn open(f: F) -> Result<Self, SegError> {
        let size = f.size()?;
        if size < HEAD + TRAILER {
            return Err(damaged("short file"));
        }
        let mut head = [0u8; HEAD as usize];
        f.read_at(0, &mut head)?;
        if &head[..4] != MAGIC || le_u32(&head[24..]) != crc32c(&head[..24]) {
            return Err(damaged("bad header"));
        }
        let ver = u16::from_le_bytes([head[4], head[5]]);
        if ver != VERSION {
            return Err(SegError::Format(ver));
        }
        let mut tail = [0u8; TRAILER as usize];
        f.read_at(size - TRAILER, &mut tail)?;
        let len = le_u32(&tail[..4]);
        if &tail[8..] != MAGIC || len as usize > MAX_LEN || u64::from(len) > size - HEAD - TRAILER {
            return Err(damaged("bad trailer"));
        }
        let mut foot = vec![0u8; len as usize];
        f.read_at(size - TRAILER - u64::from(len), &mut foot)?;
        if le_u32(&tail[4..8]) != crc32c(&foot) {
            return Err(damaged("footer CRC mismatch"));
        }
        let mut b = foot.as_slice();
        let mut sections: [Section; 2] = Default::default();
        for (s, sec) in sections.iter_mut().enumerate() {
            let n = le_u32(take(&mut b, 4)?);
            for _ in 0..n {
                sec.frames.push(Frame {
                    off: le_u64(take(&mut b, 8)?),
                    stored: le_u32(take(&mut b, 4)?),
                    raw: le_u32(take(&mut b, 4)?),
                    crc: le_u32(take(&mut b, 4)?),
                    first: take(&mut b, KEY_LENS[s] + 8)?.to_vec(),
                });
            }
            let n = le_u32(take(&mut b, 4)?) as usize;
            sec.bloom = take(&mut b, n)?.to_vec();
        }
        Ok(Self {
            f,
            first: le_u64(&head[8..16]),
            end: le_u64(&head[16..24]),
            sections,
        })
    }

    fn frame(&self, section: usize, i: usize) -> Result<Vec<Record>, SegError> {
        let fr = &self.sections[section].frames[i];
        if fr.stored as usize > MAX_LEN || fr.raw as usize > MAX_LEN {
            return Err(damaged("frame length over the limit"));
        }
        let mut packed = vec![0u8; fr.stored as usize];
        self.f.read_at(fr.off, &mut packed)?;
        if crc32c(&packed) != fr.crc {
            return Err(damaged("frame CRC mismatch"));
        }
        let raw = zstd::bulk::decompress(&packed, fr.raw as usize)?;
        let mut b = raw.as_slice();
        let mut out = Vec::new();
        while !b.is_empty() {
            let key = take(&mut b, KEY_LENS[section])?.to_vec();
            let height = le_u64(take(&mut b, 8)?).swap_bytes();
            let n = take(&mut b, 2)?;
            let value = take(&mut b, usize::from(u16::from_le_bytes([n[0], n[1]])))?.to_vec();
            out.push(Record { key, height, value });
        }
        Ok(out)
    }

    /// The first record of `key` above height `n`.
    pub fn first_above(&self, key: &[u8], n: u64) -> Result<Option<Record>, SegError> {
        let section = usize::from(key.len() == KEY_LENS[1]);
        let sec = &self.sections[section];
        let bits = sec.bloom.len() as u64 * 8;
        if n.saturating_add(1) >= self.end
            || bits == 0
            || bloom_bits(key, bits).any(|b| sec.bloom[(b / 8) as usize] & (1 << (b % 8)) == 0)
        {
            return Ok(None);
        }
        let want = [key, &(n + 1).to_be_bytes()].concat();
        // the last frame that starts at or before `want`; the record may open the next one
        let at = sec
            .frames
            .partition_point(|f| f.first <= want)
            .saturating_sub(1);
        for i in at..sec.frames.len().min(at + 2) {
            if let Some(r) = self
                .frame(section, i)?
                .into_iter()
                .find(|r| (r.key.as_slice(), r.height) > (key, n))
            {
                return Ok((r.key == key).then_some(r));
            }
        }
        Ok(None)
    }

    /// The records of `section` from key `from` on, one frame in memory.
    pub fn iter(self: &Arc<Self>, section: usize, from: &[u8]) -> Iter<F> {
        let next = self.sections[section]
            .frames
            .partition_point(|f| f.first.as_slice() < from)
            .saturating_sub(1);
        Iter {
            file: self.clone(),
            section,
            from: from.to_vec(),
            next,
            buf: Vec::new().into_iter(),
        }
    }
}

pub struct Iter<F: SegFile> {
    file: Arc<HistFile<F>>,
    section: usize,
    from: Vec<u8>,
    next: usize,
    buf: std::vec::IntoIter<Record>,
}

impl<F: SegFile> Iterator for Iter<F> {
    type Item = Result<Record, SegError>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(r) = self.buf.next() {
                if r.key < self.from {
                    continue;
                }
                return Some(Ok(r));
            }
            if self.next >= self.file.sections[self.section].frames.len() {
                return None;
            }
            let i = self.next;
            self.next += 1;
            match self.file.frame(self.section, i) {
                Ok(v) => self.buf = v.into_iter(),
                Err(e) => {
                    self.next = usize::MAX;
                    return Some(Err(e));
                }
            }
        }
    }
}

/// Reads the whole file back: its length and digest are `info`'s, every frame decodes and the
/// record counts match. Run before the publication and before any row is pruned.
pub fn verify<F: SegFile>(f: F, info: &FileInfo) -> Result<(), SegError> {
    if f.size()? != info.len {
        return Err(damaged("length differs from the published one"));
    }
    let mut hash = Keccak256::new();
    let mut buf = vec![0u8; super::RECOVERY_BUF];
    let mut off = 0;
    while off < info.len {
        let n = usize::try_from(info.len - off)
            .unwrap_or(buf.len())
            .min(buf.len());
        f.read_at(off, &mut buf[..n])?;
        hash.update(&buf[..n]);
        off += n as u64;
    }
    if hash.finalize() != info.digest {
        return Err(damaged("digest differs from the published one"));
    }
    let file = HistFile::open(f)?;
    for (s, want) in info.rows.iter().enumerate() {
        let mut rows = 0;
        for i in 0..file.sections[s].frames.len() {
            rows += file.frame(s, i)?.len() as u64;
        }
        if rows != *want {
            return Err(damaged("record count differs from the published one"));
        }
    }
    Ok(())
}

/// The read side of a [`Retired`] row: its files, open.
pub struct Archive {
    pub retired: Retired,
    files: Vec<Arc<HistFile<super::OsFile>>>,
}

/// One entry a datadir: the row it was opened for and the open files.
type Cache =
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, (Vec<u8>, Arc<Archive>)>>;

impl Archive {
    /// The archive `row` publishes under datadir `store` (the directory holding `chain.mdbx`).
    /// Files are immutable, so they are opened once and kept while the row does not change.
    pub fn open(store: &std::path::Path, row: &[u8]) -> Result<Arc<Self>, SegError> {
        static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
        let mut cache = CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = super::static_root_of(store)?;
        if let Some((r, a)) = cache.get(&root) {
            if r == row {
                return Ok(a.clone());
            }
        }
        let retired = Retired::decode(row).ok_or_else(|| damaged("bad retirement row"))?;
        let mut files = Vec::with_capacity(retired.files.len());
        for (i, info) in retired.files.iter().enumerate() {
            let first = i as u64 * retired.width;
            let name = root.join("history").join(format!("{first:010}.hist"));
            let f = std::fs::File::open(&name)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", name.display())))?;
            if f.metadata()?.len() != info.len {
                return Err(damaged("length differs from the published one"));
            }
            let h = HistFile::open(super::OsFile(f))?;
            if (h.first, h.end) != (first, first + retired.width) {
                return Err(damaged("epoch differs from the published one"));
            }
            files.push(Arc::new(h));
        }
        let a = Arc::new(Self { retired, files });
        cache.insert(root, (row.to_vec(), a.clone()));
        Ok(a)
    }

    /// The files that can hold a record above height `n`, oldest first.
    pub fn above(&self, n: u64) -> &[Arc<HistFile<super::OsFile>>] {
        let at = usize::try_from(n.saturating_add(1) / self.retired.width).unwrap_or(usize::MAX);
        self.files.get(at..).unwrap_or(&[])
    }
}

#[cfg(all(test, feature = "fault-injection"))]
mod durability {
    use super::*;
    use crate::{
        fault::{MemDir, Pick},
        segments::SegDir,
    };

    /// A finished and renamed file survives a power loss; the digest and every record with it.
    #[test]
    fn a_published_file_survives_power_loss() {
        let dir = MemDir::new();
        let tmp = format!("{}.tmp", path(0));
        let mut w = Writer::new(dir.create(&tmp).unwrap(), 0, 10).unwrap();
        w.push(0, &[1; 32], 3, &[0]).unwrap();
        let info = w.finish().unwrap();
        dir.rename(&tmp, &path(0)).unwrap();
        dir.sync(DIR).unwrap();
        let after = dir.crash(Pick::Nothing);
        verify(after.open(&path(0)).unwrap().unwrap(), &info).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segments::{OsDir, SegDir};

    #[test]
    fn records_round_trip_across_frames_and_damage_is_found() {
        let root = tempfile::tempdir().unwrap();
        let dir = OsDir::open(root.path()).unwrap();
        let key = |i: u64| {
            let mut k = alloy_primitives::keccak256(i.to_be_bytes()).to_vec();
            k.extend_from_slice(alloy_primitives::keccak256(&k).as_slice());
            k
        };
        let mut want: Vec<(Vec<u8>, u64, Vec<u8>)> = (0..300u64)
            .flat_map(|i| (1..=20u64).map(move |h| (i, h * 3)))
            .map(|(i, h)| (key(i), h, h.to_be_bytes().to_vec()))
            .collect();
        want.sort();
        let mut w = Writer::new(dir.create(&path(0)).unwrap(), 0, 100).unwrap();
        for (k, h, v) in &want {
            w.push(1, k, *h, v).unwrap();
        }
        assert!(w.push(1, &want[0].0, 1, &[]).is_err(), "out of order");
        let info = w.finish().unwrap();
        verify(dir.open(&path(0)).unwrap().unwrap(), &info).unwrap();
        let f = Arc::new(HistFile::open(dir.open(&path(0)).unwrap().unwrap()).unwrap());
        assert!(f.sections[1].frames.len() > 3);
        for i in 0..300 {
            for n in [0, 2, 3, 31, 59, 60, 98] {
                let got = f.first_above(&key(i), n).unwrap().map(|r| r.height);
                let exp = (1..=20u64).map(|h| h * 3).find(|h| *h > n);
                assert_eq!(got, exp, "key {i} above {n}");
            }
        }
        assert_eq!(f.first_above(&key(1000), 0).unwrap(), None);
        let all: Vec<_> = f
            .iter(1, &[])
            .map(|r| r.map(|r| (r.key, r.height, r.value)).unwrap())
            .collect();
        assert_eq!(all, want);
        let mid = &want[3000].0;
        assert_eq!(f.iter(1, mid).next().unwrap().unwrap().key, *mid);
        let p = dir.static_root().join("history/0000000000.hist");
        let mut b = std::fs::read(&p).unwrap();
        b[100] ^= 1;
        std::fs::write(&p, b).unwrap();
        assert!(verify(dir.open(&path(0)).unwrap().unwrap(), &info).is_err());
    }
}
