//! Sparse archive state checkpoints: one immutable file per checkpoint block under
//! `static/history/`.
//!
//! Each file holds the block number, state root, and the flat account (32-byte hashed key) and
//! storage (64-byte hashed key) state after that block, cut into CRC-32C protected zstd frames
//! with a per-frame first-key index and a bloom filter in the footer:
//!
//! ```text
//! header   "XCKP" | version u16 | 0 u16 | block u64 | state_root [32] | crc32c u32   (52 bytes)
//! frames   zstd(records); record = key | len u16 LE | value
//! footer   per section: frames u32, then per frame (offset u64, stored u32, raw u32, crc u32,
//!          first key); bloom length u32, bloom bytes
//! trailer  footer length u32 | footer crc32c u32 | "XCKP"                            (12 bytes)
//! ```
//!
//! Which checkpoints exist is decided by one `Meta` row ([`Checkpoints`]), written only after the
//! file and its directory are synced. A file that row does not name is never read.

use std::{io, path::Path, sync::Arc};

use alloy_primitives::{Keccak256, B256};

use super::{crc32c, le_u32, le_u64, static_root_of, OsFile, SegError, SegFile};

pub const DIR: &str = "static/history";
/// Default blocks between consecutive sparse state checkpoints.
pub const INTERVAL: u64 = 4_096;
/// Key lengths of the two sections (hashed account key, hashed account+slot key).
pub const KEY_LENS: [usize; 2] = [32, 64];
const MAGIC: &[u8; 4] = b"XCKP";
const VERSION: u16 = 1;
const MANIFEST_VERSION: u16 = 1;
const HEAD: u64 = 52;
const TRAILER: u64 = 12;
const FRAME_TARGET: usize = 16 << 10;
const MAX_LEN: usize = 256 << 20;
const BLOOM_BITS_PER_KEY: usize = 10;
const BLOOM_PROBES: u64 = 7;

/// The writer and `open` share this one limit, so a file the writer
/// publishes is always one the reader accepts.
fn footer_len(n: usize) -> Result<u32, SegError> {
    if n > MAX_LEN {
        return Err(damaged("footer above 256 MiB"));
    }
    Ok(n as u32)
}

pub fn path(block: u64) -> String {
    format!("{DIR}/{block:010}.ckpt")
}

fn damaged(why: &str) -> SegError {
    SegError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("checkpoint file: {why}"),
    ))
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], SegError> {
    if b.len() < n {
        return Err(damaged("truncated record"));
    }
    let (head, tail) = b.split_at(n);
    *b = tail;
    Ok(head)
}

/// What the `Meta` manifest row keeps of one published checkpoint file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckpointInfo {
    pub block: u64,
    pub state_root: B256,
    pub len: u64,
    /// Records of the account and of the storage section.
    pub rows: [u64; 2],
    /// Keccak-256 of the whole file.
    pub digest: B256,
}

/// The published sparse checkpoints, ascending by block number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checkpoints {
    pub interval: u64,
    pub entries: Vec<CheckpointInfo>,
}

impl Checkpoints {
    const ENTRY_LEN: usize = 8 + 32 + 8 + 8 + 8 + 32;

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(14 + self.entries.len() * Self::ENTRY_LEN);
        v.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        v.extend_from_slice(&self.interval.to_le_bytes());
        v.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            v.extend_from_slice(&e.block.to_le_bytes());
            v.extend_from_slice(e.state_root.as_slice());
            v.extend_from_slice(&e.len.to_le_bytes());
            v.extend_from_slice(&e.rows[0].to_le_bytes());
            v.extend_from_slice(&e.rows[1].to_le_bytes());
            v.extend_from_slice(e.digest.as_slice());
        }
        v
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 14 {
            return None;
        }
        let ver = u16::from_le_bytes([b[0], b[1]]);
        if ver != MANIFEST_VERSION {
            return None;
        }
        let interval = le_u64(&b[2..10]);
        let count = le_u32(&b[10..14]) as usize;
        if interval == 0 || b.len() != 14 + count.checked_mul(Self::ENTRY_LEN)? {
            return None;
        }
        let mut entries = Vec::with_capacity(count);
        let mut prev: Option<u64> = None;
        for c in b[14..].as_chunks::<{ Self::ENTRY_LEN }>().0 {
            let block = le_u64(&c[0..8]);
            if prev.is_some_and(|p| block <= p) {
                return None;
            }
            prev = Some(block);
            entries.push(CheckpointInfo {
                block,
                state_root: B256::from_slice(&c[8..40]),
                len: le_u64(&c[40..48]),
                rows: [le_u64(&c[48..56]), le_u64(&c[56..64])],
                digest: B256::from_slice(&c[64..96]),
            });
        }
        Some(Self { interval, entries })
    }

    /// Smallest published checkpoint at or above block `n`.
    pub fn nearest_at_or_above(&self, n: u64) -> Option<&CheckpointInfo> {
        let i = self.entries.partition_point(|e| e.block < n);
        self.entries.get(i)
    }

    /// Highest published checkpoint, if any.
    pub fn latest(&self) -> Option<&CheckpointInfo> {
        self.entries.last()
    }

    /// Inserts `info` in ascending block order. Returns `Ok(false)` if an identical entry for
    /// `info.block` already exists, `Err` if a different entry exists for that block.
    pub fn insert(&mut self, info: CheckpointInfo) -> Result<bool, SegError> {
        match self.entries.binary_search_by_key(&info.block, |e| e.block) {
            Ok(i) => {
                if self.entries[i] == info {
                    Ok(false)
                } else {
                    Err(damaged("conflicting checkpoint entry for the same block"))
                }
            }
            Err(i) => {
                self.entries.insert(i, info);
                Ok(true)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Frame {
    off: u64,
    stored: u32,
    raw: u32,
    crc: u32,
    first: Vec<u8>,
}

#[derive(Default)]
struct Section {
    frames: Vec<Frame>,
    bloom: Vec<u8>,
}

fn bloom_bits(key: &[u8], bits: u64) -> impl Iterator<Item = u64> + '_ {
    let word = |at: usize| key.get(at..at + 8).map_or(0, le_u64);
    let h1 = word(0) ^ word(32).rotate_left(17);
    let h2 = word(8) ^ word(40).rotate_left(29) | 1;
    (0..BLOOM_PROBES).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) % bits)
}

/// Writes one sparse state checkpoint file. Records must arrive section by section (0 accounts,
/// then 1 storage), strictly ascending by key.
pub struct Writer<F: SegFile> {
    f: F,
    block: u64,
    state_root: B256,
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
    pub fn new(f: F, block: u64, state_root: B256) -> Result<Self, SegError> {
        let mut head = Vec::with_capacity(HEAD as usize);
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&VERSION.to_le_bytes());
        head.extend_from_slice(&[0, 0]);
        head.extend_from_slice(&block.to_le_bytes());
        head.extend_from_slice(state_root.as_slice());
        head.extend_from_slice(&crc32c(&head).to_le_bytes());
        let mut w = Self {
            f,
            block,
            state_root,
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

    pub fn push(&mut self, section: usize, key: &[u8], value: &[u8]) -> Result<(), SegError> {
        if section < self.at || KEY_LENS.get(section) != Some(&key.len()) {
            return Err(damaged("record of the wrong section"));
        }
        if section > self.at {
            self.close_frame()?;
            self.at = section;
            self.last.clear();
        }
        if !self.last.is_empty() && key <= self.last.as_slice() {
            return Err(damaged("records out of order"));
        }
        let vlen = u16::try_from(value.len()).map_err(|_| damaged("value above 64 KiB"))?;
        let word = |at: usize| key.get(at..at + 8).map_or(0, le_u64);
        self.keys[section].push((word(0), word(8), word(32), word(40)));
        if self.buf.is_empty() {
            self.first.clear();
            self.first.extend_from_slice(key);
        }
        self.buf.extend_from_slice(key);
        self.buf.extend_from_slice(&vlen.to_le_bytes());
        self.buf.extend_from_slice(value);
        self.last.clear();
        self.last.extend_from_slice(key);
        self.rows[section] += 1;
        if self.buf.len() >= FRAME_TARGET {
            self.close_frame()?;
        }
        Ok(())
    }

    /// Writes the footer and syncs the file. The caller renames it and syncs the directory.
    pub fn finish(mut self) -> Result<CheckpointInfo, SegError> {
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
        let len = footer_len(foot.len())?;
        let crc = crc32c(&foot);
        foot.extend_from_slice(&len.to_le_bytes());
        foot.extend_from_slice(&crc.to_le_bytes());
        foot.extend_from_slice(MAGIC);
        self.put(&foot)?;
        self.f.sync_all()?;
        Ok(CheckpointInfo {
            block: self.block,
            state_root: self.state_root,
            len: self.off,
            rows: self.rows,
            digest: self.hash.finalize(),
        })
    }
}

/// An open checkpoint file: the footer in memory, frames read on demand.
type Row = (Vec<u8>, Vec<u8>);

pub struct CkptFile<F: SegFile> {
    f: F,
    block: u64,
    state_root: B256,
    sections: [Section; 2],
}

impl<F: SegFile> CkptFile<F> {
    pub fn open(f: F) -> Result<Self, SegError> {
        let size = f.size()?;
        if size < HEAD + TRAILER {
            return Err(damaged("short file"));
        }
        let mut head = [0u8; HEAD as usize];
        f.read_at(0, &mut head)?;
        if &head[..4] != MAGIC || le_u32(&head[48..52]) != crc32c(&head[..48]) {
            return Err(damaged("bad header"));
        }
        let ver = u16::from_le_bytes([head[4], head[5]]);
        if ver != VERSION {
            return Err(SegError::Format(ver));
        }
        let block = le_u64(&head[8..16]);
        let state_root = B256::from_slice(&head[16..48]);

        let mut tail = [0u8; TRAILER as usize];
        f.read_at(size - TRAILER, &mut tail)?;
        let len = le_u32(&tail[..4]);
        if &tail[8..] != MAGIC
            || footer_len(len as usize).is_err()
            || u64::from(len) > size - HEAD - TRAILER
        {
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
                    first: take(&mut b, KEY_LENS[s])?.to_vec(),
                });
            }
            let bloom_len = le_u32(take(&mut b, 4)?) as usize;
            sec.bloom = take(&mut b, bloom_len)?.to_vec();
        }
        if !b.is_empty() {
            return Err(damaged("trailing bytes in footer"));
        }
        Ok(Self {
            f,
            block,
            state_root,
            sections,
        })
    }

    pub fn block(&self) -> u64 {
        self.block
    }

    pub fn state_root(&self) -> B256 {
        self.state_root
    }

    fn frame(&self, section: usize, i: usize) -> Result<Vec<Row>, SegError> {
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
            let n = take(&mut b, 2)?;
            let value = take(&mut b, usize::from(u16::from_le_bytes([n[0], n[1]])))?.to_vec();
            out.push((key, value));
        }
        Ok(out)
    }

    /// Point lookup for `key` in `section` (0 = accounts, 1 = storage).
    pub fn get(&self, section: usize, key: &[u8]) -> Result<Option<Vec<u8>>, SegError> {
        if KEY_LENS.get(section) != Some(&key.len()) {
            return Err(damaged("lookup key of the wrong section"));
        }
        let sec = &self.sections[section];
        let bits = sec.bloom.len() as u64 * 8;
        if sec.frames.is_empty()
            || bits == 0
            || bloom_bits(key, bits).any(|b| sec.bloom[(b / 8) as usize] & (1 << (b % 8)) == 0)
        {
            return Ok(None);
        }
        let pos = sec.frames.partition_point(|f| f.first.as_slice() <= key);
        if pos == 0 {
            return Ok(None);
        }
        let rows = self.frame(section, pos - 1)?;
        match rows.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
            Ok(i) => Ok(Some(rows[i].1.clone())),
            Err(_) => Ok(None),
        }
    }

    /// Streams `(key, value)` records of `section` starting at `from`, one frame in memory.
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
    file: Arc<CkptFile<F>>,
    section: usize,
    from: Vec<u8>,
    next: usize,
    buf: std::vec::IntoIter<(Vec<u8>, Vec<u8>)>,
}

impl<F: SegFile> Iterator for Iter<F> {
    type Item = Result<(Vec<u8>, Vec<u8>), SegError>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((k, v)) = self.buf.next() {
                if k.as_slice() < self.from.as_slice() {
                    continue;
                }
                return Some(Ok((k, v)));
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

/// Reads the whole file back: its length, digest, block, state root, frames and record counts
/// must match `info`.
pub fn verify<F: SegFile>(f: F, info: &CheckpointInfo) -> Result<(), SegError> {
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
    let file = CkptFile::open(f)?;
    if file.block() != info.block {
        return Err(damaged("block number differs from the published one"));
    }
    if file.state_root() != info.state_root {
        return Err(damaged("state root differs from the published one"));
    }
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

/// Opens a published checkpoint file under `store` read-only and verifies its header matches
/// `info`.
pub fn open_at(store: &Path, info: &CheckpointInfo) -> Result<Arc<CkptFile<OsFile>>, SegError> {
    let root = static_root_of(store)?;
    let p = root.join(format!("history/{:010}.ckpt", info.block));
    let f = OsFile::open_read_only(&p)?;
    let ckpt = CkptFile::open(f)?;
    if ckpt.block() != info.block || ckpt.state_root() != info.state_root {
        return Err(damaged("header differs from the published manifest"));
    }
    Ok(Arc::new(ckpt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segments::{OsDir, SegDir};
    use alloy_primitives::keccak256;

    #[test]
    fn writer_and_reader_share_the_footer_limit() {
        assert!(footer_len(MAX_LEN).is_ok());
        assert!(footer_len(MAX_LEN + 1).is_err());
    }

    #[test]
    fn roundtrip_get_iter_and_verify_across_frames() {
        let td = tempfile::tempdir().unwrap();
        let dir = OsDir::open(td.path()).unwrap();
        let root = B256::repeat_byte(0x42);
        let name = path(INTERVAL);
        let mut w = Writer::new(dir.create(&name).unwrap(), INTERVAL, root).unwrap();

        let mut accts: Vec<([u8; 32], Vec<u8>)> = (0u32..400)
            .map(|i| (*keccak256(i.to_be_bytes()), vec![0xaa; 80]))
            .collect();
        accts.sort_by_key(|a| a.0);
        for (k, v) in &accts {
            w.push(0, k, v).unwrap();
        }

        let mut slots: Vec<([u8; 64], Vec<u8>)> = (0u32..300)
            .map(|i| {
                let mut k = [0u8; 64];
                k[..32].copy_from_slice(keccak256(i.to_be_bytes()).as_slice());
                k[32..].copy_from_slice(keccak256((i + 10_000).to_be_bytes()).as_slice());
                (k, vec![0xbb; 16])
            })
            .collect();
        slots.sort_by_key(|a| a.0);
        for (k, v) in &slots {
            w.push(1, k, v).unwrap();
        }

        let info = w.finish().unwrap();
        assert_eq!(info.block, INTERVAL);
        assert_eq!(info.state_root, root);
        assert_eq!(info.rows, [400, 300]);

        verify(dir.open(&name).unwrap().unwrap(), &info).unwrap();

        let ckpt = open_at(td.path(), &info).unwrap();
        assert_eq!(ckpt.block(), INTERVAL);
        assert_eq!(ckpt.state_root(), root);

        for (k, v) in &accts {
            assert_eq!(ckpt.get(0, k).unwrap().as_deref(), Some(v.as_slice()));
        }
        for (k, v) in &slots {
            assert_eq!(ckpt.get(1, k).unwrap().as_deref(), Some(v.as_slice()));
        }
        assert_eq!(ckpt.get(0, &[0u8; 32]).unwrap(), None);
        assert_eq!(ckpt.get(1, &[0xffu8; 64]).unwrap(), None);

        let got: Vec<_> = ckpt.iter(0, &[]).map(Result::unwrap).collect();
        assert_eq!(got.len(), accts.len());
        assert_eq!(got[0].0.as_slice(), &accts[0].0);

        let mid = &accts[200].0;
        let tail: Vec<_> = ckpt.iter(0, mid).map(Result::unwrap).collect();
        assert_eq!(tail.len(), accts.len() - 200);
        assert_eq!(tail[0].0.as_slice(), mid);
    }

    #[test]
    fn checkpoints_manifest_encode_decode_and_nearest() {
        let mut c = Checkpoints {
            interval: INTERVAL,
            entries: Vec::new(),
        };
        for k in [1u64, 2, 3] {
            let info = CheckpointInfo {
                block: k * INTERVAL,
                state_root: B256::repeat_byte(k as u8),
                len: 100 * k,
                rows: [10 * k, 20 * k],
                digest: B256::repeat_byte((k + 10) as u8),
            };
            assert!(c.insert(info).unwrap());
            assert!(!c.insert(info).unwrap());
        }
        let raw = c.encode();
        let dec = Checkpoints::decode(&raw).unwrap();
        assert_eq!(dec, c);

        assert_eq!(dec.nearest_at_or_above(0).unwrap().block, INTERVAL);
        assert_eq!(dec.nearest_at_or_above(1).unwrap().block, INTERVAL);
        assert_eq!(dec.nearest_at_or_above(INTERVAL).unwrap().block, INTERVAL);
        assert_eq!(
            dec.nearest_at_or_above(INTERVAL + 1).unwrap().block,
            2 * INTERVAL
        );
        assert_eq!(
            dec.nearest_at_or_above(3 * INTERVAL).unwrap().block,
            3 * INTERVAL
        );
        assert!(dec.nearest_at_or_above(3 * INTERVAL + 1).is_none());
    }

    #[test]
    fn verify_detects_corruption() {
        let td = tempfile::tempdir().unwrap();
        let dir = OsDir::open(td.path()).unwrap();
        let name = path(INTERVAL);
        let mut w = Writer::new(dir.create(&name).unwrap(), INTERVAL, B256::ZERO).unwrap();
        w.push(0, &[1u8; 32], &[2u8; 10]).unwrap();
        let info = w.finish().unwrap();

        let p = td.path().join(&name);
        let mut bytes = std::fs::read(&p).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        std::fs::write(&p, bytes).unwrap();
        assert!(verify(dir.open(&name).unwrap().unwrap(), &info).is_err());
    }
}
