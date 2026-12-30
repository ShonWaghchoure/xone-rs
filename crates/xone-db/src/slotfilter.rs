//! [`SlotFilter`]: a blocked Bloom filter over the `(hashed address, hashed slot)` keys of
//! `HashedStorages` (`--state.slot-filter-mb`). "Absent" from it is exact: the key is not in the
//! table, so a read of it answers zero without a B-tree search. "Present" may be wrong.
//!
//! No false negative, by construction:
//! - [`crate::mdbx::Env::attach_slot_filter`] attaches an empty filter only to an empty table, or
//!   loads a file taken at exactly the last transaction of the environment;
//! - every put into `HashedStorages` through this crate sets its bits before the commit, a batch
//!   row included ([`crate::mdbx::Wr::put`], `put_ordered`);
//! - no bit is ever cleared, so deletes, aborted writes and unwinds only add false positives, and
//!   every older read snapshot is covered.
//!
//! The file is an index, never state: without it, or with one that does not match, every read goes
//! to the table.

use std::{
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use alloy_primitives::B256;

use crate::segments::crc32c;

/// The file name beside `chain.mdbx`.
pub const FILE_NAME: &str = "slot-filter.bin";

const MAGIC: &[u8; 8] = b"XSLOTF01";
/// Magic, block count, transaction id, entry count, head hash.
const HEADER: usize = 8 + 8 + 8 + 8 + 32;
/// Words of one block: one cache line.
const WORDS: usize = 8;

/// Reads answered "absent" by the filter (no table read), for the metrics of this process.
pub static HITS: AtomicU64 = AtomicU64::new(0);
/// Reads the filter passed on that found no row.
pub static FALSE_POSITIVES: AtomicU64 = AtomicU64::new(0);
/// 1 while a filter is attached.
pub static ENABLED: AtomicU64 = AtomicU64::new(0);

#[repr(align(64))]
#[derive(Default)]
struct Block([AtomicU64; WORDS]);

/// What a saved filter was taken at; a file is used only when all of it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// The last committed MDBX transaction: any write since makes the file stale.
    pub txnid: u64,
    /// Rows of `HashedStorages`.
    pub entries: u64,
    pub head: B256,
}

pub struct SlotFilter {
    blocks: Vec<Block>,
    /// Where [`Self::save`] writes.
    pub(crate) path: PathBuf,
}

fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn blocks_for(bytes: u64) -> usize {
    usize::try_from(bytes / 64).unwrap_or(usize::MAX).max(1)
}

impl SlotFilter {
    /// An empty filter of `bytes` bytes (rounded down to 64, at least 64).
    pub fn new(bytes: u64, path: &Path) -> Self {
        let mut blocks = Vec::new();
        blocks.resize_with(blocks_for(bytes), Block::default);
        Self {
            blocks,
            path: path.to_owned(),
        }
    }

    pub fn bytes(&self) -> u64 {
        self.blocks.len() as u64 * 64
    }

    /// The block of a key and its one bit in each word. The key halves are hashes already; the mix
    /// spreads keys that are not (tests).
    fn probe(&self, ha: &[u8], hs: &[u8]) -> (&Block, [u64; WORDS]) {
        let mut h = 0u64;
        for w in ha.as_chunks::<8>().0.iter().chain(hs.as_chunks::<8>().0) {
            h = mix(h.wrapping_add(0x9e37_79b9_7f4a_7c15) ^ u64::from_le_bytes(*w));
        }
        let at = (u128::from(h) * self.blocks.len() as u128) >> 64;
        let g = mix(h ^ 0x9e37_79b9_7f4a_7c15);
        let mut bits = [0u64; WORDS];
        for (i, b) in bits.iter_mut().enumerate() {
            *b = 1 << ((g >> (6 * i)) & 63);
        }
        // `at` is below the block count
        (&self.blocks[at as usize], bits)
    }

    pub fn insert(&self, ha: &[u8], hs: &[u8]) {
        let (block, bits) = self.probe(ha, hs);
        for (w, b) in block.0.iter().zip(bits) {
            w.fetch_or(b, Ordering::Release);
        }
    }

    /// Sets the bits of a `HashedStorages` key (64 bytes: account hash, slot hash).
    pub(crate) fn insert_key(&self, key: &[u8]) {
        if key.len() == 64 {
            self.insert(&key[..32], &key[32..]);
        }
    }

    /// False: the key was never put. True: it may have been.
    pub fn may_contain(&self, ha: &B256, hs: &B256) -> bool {
        let (block, bits) = self.probe(ha.as_slice(), hs.as_slice());
        block
            .0
            .iter()
            .zip(bits)
            .all(|(w, b)| w.load(Ordering::Acquire) & b != 0)
    }

    /// Replaces the file, durably: temporary file, sync, rename, directory sync.
    pub(crate) fn save(&self, stamp: Stamp) -> io::Result<()> {
        let mut out = Vec::with_capacity(HEADER + self.blocks.len() * 64 + 4);
        out.extend_from_slice(MAGIC);
        for n in [self.blocks.len() as u64, stamp.txnid, stamp.entries] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(stamp.head.as_slice());
        for w in self.blocks.iter().flat_map(|b| &b.0) {
            out.extend_from_slice(&w.load(Ordering::Acquire).to_le_bytes());
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        let tmp = self.path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&out)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    /// The stamp of a whole file of a valid length, with its checksum, magic and block count
    /// checked; else why not. The length gives the filter size.
    fn read_whole(path: &Path) -> Result<(Vec<u8>, Stamp), String> {
        let raw = std::fs::read(path).map_err(|e| e.to_string())?;
        if raw.len() < HEADER + 4 + 64 || !(raw.len() - HEADER - 4).is_multiple_of(64) {
            return Err(format!("{} bytes is not a filter", raw.len()));
        }
        let (body, crc) = raw.split_at(raw.len() - 4);
        if crc32c(body).to_le_bytes() != *crc {
            return Err("checksum mismatch".into());
        }
        let word = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&body[at..at + 8]);
            u64::from_le_bytes(b)
        };
        if &body[..8] != MAGIC || word(8) != ((body.len() - HEADER) / 64) as u64 {
            return Err("unknown format".into());
        }
        let stamp = Stamp {
            txnid: word(16),
            entries: word(24),
            head: B256::from_slice(&body[32..HEADER]),
        };
        Ok((raw, stamp))
    }

    /// The stamp a whole filter file carries, whatever state it was taken at; else why not.
    pub fn file_stamp(path: &Path) -> Result<Stamp, String> {
        Self::read_whole(path).map(|(_, stamp)| stamp)
    }

    /// Rewrites only the transaction id of a whole filter file, durably, keeping its bits, entry
    /// count and head: for a database rewritten by compaction, which copies every row and so
    /// keeps the stamp's entry count and head but gets a new transaction id.
    pub fn restamp_txnid(path: &Path, txnid: u64) -> Result<(), String> {
        let (mut raw, _) = Self::read_whole(path)?;
        raw[16..24].copy_from_slice(&txnid.to_le_bytes());
        let end = raw.len() - 4;
        let crc = crc32c(&raw[..end]);
        raw[end..].copy_from_slice(&crc.to_le_bytes());
        let tmp = path.with_extension("tmp");
        let write = || -> io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&raw)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)?;
            if let Some(dir) = path.parent() {
                std::fs::File::open(dir)?.sync_all()?;
            }
            Ok(())
        };
        write().map_err(|e| e.to_string())
    }

    /// The filter of the file, if it is whole, of `bytes` bytes and taken at `stamp`; else why not.
    pub(crate) fn load(path: &Path, bytes: u64, stamp: Stamp) -> Result<Self, String> {
        let want = blocks_for(bytes)
            .checked_mul(64)
            .and_then(|n| n.checked_add(HEADER + 4))
            .ok_or("size too large")?;
        // the length is checked first: a wrong file is not read into memory
        let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
        if len != want as u64 {
            return Err(format!("{len} bytes, want {want} (size changed or torn)"));
        }
        let raw = std::fs::read(path).map_err(|e| e.to_string())?;
        if raw.len() != want {
            return Err("size changed while read".into());
        }
        let (body, crc) = raw.split_at(want - 4);
        if crc32c(body).to_le_bytes() != *crc {
            return Err("checksum mismatch".into());
        }
        let word = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&body[at..at + 8]);
            u64::from_le_bytes(b)
        };
        if &body[..8] != MAGIC || word(8) != blocks_for(bytes) as u64 {
            return Err("unknown format".into());
        }
        let got = Stamp {
            txnid: word(16),
            entries: word(24),
            head: B256::from_slice(&body[32..HEADER]),
        };
        if got != stamp {
            return Err(format!(
                "stale: taken at {got:?}, the database is at {stamp:?}"
            ));
        }
        let f = Self::new(bytes, path);
        for (i, w) in f.blocks.iter().flat_map(|b| &b.0).enumerate() {
            w.store(word(HEADER + i * 8), Ordering::Relaxed);
        }
        Ok(f)
    }
}
