//! Publishing one built version into an existing database file (made by the node's own tool, `monad-mpt
//! --create-empty`), so the reader finds the new root. Three durable steps, in this order: the node records in
//! their sequential chunk, the root offset in the version ring, then the file header.
//!
//! Layout read off a loaded database (tests in the adapter compare the result with its bytes): root-offset
//! chunks are the chunks `1..=n` listed in the header's ring; each holds two copies, 128 MiB apart, of 2^24
//! 8-byte slots; version `v` is slot `v % 2^24` of ring entry `(v >> 24) % n`. The header also has two copies,
//! at 0 and 128 MiB. Sequential chunk `id` starts at file chunk `n + 1 + id`.
//!
//! A version that does not fit the current chunk moves on to chunks taken from the end of the free list and
//! appended to the slow list, as the node's writer does. NOT handled: freeing old chunks (compaction; the
//! sink refuses when the free list is empty), and versions below a header (proposed or voted).

use crate::build::{Position, Segment, CHUNK};
use crate::metadata::{ChunkInfo, Metadata, MetadataError, HEADER_LEN, NULL_CHUNK};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

const COPY: u64 = CHUNK / 2;
const SLOTS: u64 = 1 << 24;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Metadata(#[from] MetadataError),
    #[error("database refused: {0}")]
    Refused(&'static str),
}

pub fn read_metadata(db: &File) -> Result<Metadata, StoreError> {
    let mut buf = vec![0; HEADER_LEN];
    db.read_exact_at(&mut buf, 0)?;
    let count = u64::from_le_bytes(
        buf[8..16]
            .try_into()
            .map_err(|_| StoreError::Refused("header"))?,
    ) & 0xfffff;
    let len = HEADER_LEN + 8 * usize::try_from(count).map_err(|_| StoreError::Refused("header"))?;
    buf.resize(len, 0);
    db.read_exact_at(&mut buf, 0)?;
    Ok(Metadata::parse(&buf)?)
}

fn write_header(db: &File, m: &Metadata) -> io::Result<()> {
    let bytes = m.to_bytes();
    db.write_all_at(&bytes, 0)?;
    db.write_all_at(&bytes, COPY)?;
    db.sync_data()
}

fn info(m: &Metadata, id: u32) -> Result<ChunkInfo, StoreError> {
    usize::try_from(id)
        .ok()
        .and_then(|i| m.chunks.get(i).copied())
        .ok_or(StoreError::Refused("chunk id outside the header"))
}

/// Where the next version goes.
pub fn position(db: &File) -> Result<Position, StoreError> {
    let m = read_metadata(db)?;
    let wip = crate::node::ChunkOffset(m.start_of_wip_slow);
    let count = info(&m, wip.id())?.insertion_count();
    let tail = if m.slow_list.1 == NULL_CHUNK {
        count
    } else {
        info(&m, m.slow_list.1)?.insertion_count()
    };
    let mut free = Vec::new();
    let mut next = m.free_list.1;
    // the last few free chunks are all one version can need
    while next != NULL_CHUNK && next != ChunkInfo::INVALID && free.len() < 64 {
        let n = u32::try_from(free.len()).map_err(|_| StoreError::Refused("free list"))?;
        free.push((next, tail + n + 1));
        next = info(&m, next)?.prev();
    }
    Ok(Position {
        chunk_id: wip.id(),
        insertion_count: count,
        offset: wip.offset(),
        free,
    })
}

/// Move chunk `id`, the last of the free list, to the end of the slow list.
fn take(m: &mut Metadata, id: u32) -> Result<(), StoreError> {
    const INVALID: u64 = 0xfffff;
    let set = |m: &mut Metadata, id: u32, f: &dyn Fn(u64) -> u64| -> Result<(), StoreError> {
        let c = usize::try_from(id)
            .ok()
            .and_then(|i| m.chunks.get_mut(i))
            .ok_or(StoreError::Refused("chunk id outside the header"))?;
        c.0 = f(c.0);
        Ok(())
    };
    if m.free_list.1 != id {
        return Err(StoreError::Refused("not the next free chunk"));
    }
    let prev = info(m, id)?.prev();
    if prev == ChunkInfo::INVALID {
        m.free_list = (NULL_CHUNK, NULL_CHUNK);
    } else {
        set(m, prev, &|w| w | INVALID << 32)?;
        m.free_list.1 = prev;
    }
    m.capacity_in_free_list = m.capacity_in_free_list.saturating_sub(CHUNK);
    let tail = m.slow_list.1;
    let (before, count) = if tail == NULL_CHUNK {
        m.slow_list = (id, id);
        (INVALID, 0)
    } else {
        let count = u64::from(info(m, tail)?.insertion_count() + 1);
        set(m, tail, &|w| w & !(INVALID << 32) | u64::from(id) << 32)?;
        m.slow_list.1 = id;
        (u64::from(tail), count)
    };
    // prev, in_slow, count low, next = none, count high
    set(m, id, &|_| {
        before | 1 << 21 | (count & 0x3ff) << 22 | INVALID << 32 | (count >> 10) << 54
    })
}

/// Write the `segments` of one version (from [`crate::build::Builder::take_segments`], the first continuing at
/// [`position`]) and make `version` the finalized one, its root at `root = (chunk id, offset, length)`.
pub fn publish(
    db: &File,
    segments: &[Segment],
    root: (u32, u64, usize),
    version: u64,
) -> Result<(), StoreError> {
    let mut m = read_metadata(db)?;
    let n = u64::from(m.root_offsets.cnv_chunks_len());
    if m.dirty != 0 {
        return Err(StoreError::Refused("header is marked dirty"));
    }
    if n == 0 || n > 31 {
        return Err(StoreError::Refused("root offset ring size"));
    }
    let empty = m.latest_finalized == u64::MAX;
    // a skipped version would leave a ring slot that points nowhere
    if !empty && Some(version) != m.latest_finalized.checked_add(1) {
        return Err(StoreError::Refused("version is not the next one"));
    }
    // Append only: nothing below the write position may change.
    let wip = crate::node::ChunkOffset(m.start_of_wip_slow);
    let first = segments.first().ok_or(StoreError::Refused("no records"))?;
    if (first.chunk_id, first.from) != (wip.id(), wip.offset()) {
        return Err(StoreError::Refused("not at the write position"));
    }
    let mut end = 0;
    for (i, s) in segments.iter().enumerate() {
        end = u64::try_from(s.bytes.len())
            .ok()
            .and_then(|l| s.from.checked_add(l))
            .filter(|e| *e <= CHUNK && (i == 0 || s.from == 0))
            .ok_or(StoreError::Refused("records do not fit the chunk"))?;
    }
    let last = segments.last().ok_or(StoreError::Refused("no records"))?;
    let (chunk, at, len) = root;
    let root_end = u64::try_from(len)
        .ok()
        .and_then(|l| at.checked_add(l))
        .filter(|e| chunk == last.chunk_id && at >= last.from && *e <= end)
        .ok_or(StoreError::Refused("root is not in the appended records"))?;
    let next = end.next_multiple_of(512);
    if next >= CHUNK {
        return Err(StoreError::Refused("chunk ends exactly at its limit"));
    }
    let entry = usize::try_from((version / SLOTS) % n).map_err(|_| StoreError::Refused("ring"))?;
    let id = m
        .root_offsets
        .cnv_chunk_id(entry)
        .ok_or(StoreError::Refused("ring entry"))?;
    // checked on a copy: nothing is written unless the lists allow every new chunk
    let mut after = m.clone();
    for s in &segments[1..] {
        take(&mut after, s.chunk_id)?;
    }

    m.dirty = 1;
    write_header(db, &m)?;
    for s in segments {
        db.write_all_at(&s.bytes, (n + 1 + u64::from(s.chunk_id)) * CHUNK + s.from)?;
    }
    db.sync_data()?;

    let sectors = root_end.div_ceil(512) - at / 512;
    let word = at | u64::from(chunk) << 28 | sectors << 48 | 1 << 63;
    let slot = u64::from(id) * CHUNK + (version % SLOTS) * 8;
    db.write_all_at(&word.to_le_bytes(), slot)?;
    db.write_all_at(&word.to_le_bytes(), slot + COPY)?;
    db.sync_data()?;

    let mut m = after;
    if empty {
        m.root_offsets.version_lower_bound = version;
    }
    m.root_offsets.next_version = version + 1;
    m.latest_finalized = version;
    m.start_of_wip_slow = next | u64::from(last.chunk_id) << 28 | 0xffff << 48;
    m.dirty = 0;
    write_header(db, &m)?;
    Ok(())
}
