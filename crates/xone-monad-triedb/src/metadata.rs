//! The `MONAD008` file header (`db_metadata`, mpt/detail/db_metadata.hpp): 4480 bytes, then `chunk_info_count`
//! 8-byte chunk records. Layout verified byte for byte against a real database file (fixture in tests/).
//!
//! Offsets: magic 0, count/unused/dirty bitfield 8, capacity_in_free_list 16, root offsets ring 24 (272 bytes),
//! its timeline state 296, the two work-in-progress chunk offsets 312, the five latest-version words 328, the
//! voted and proposed block ids 368 and 400, the secondary ring 432, its state 704, ring index and flags 720,
//! pending operation 736, recorded device size 744, unused 752..4456, free, fast and slow lists 4456, chunk
//! records 4480. Chunk offsets inside (`chunk_offset_t`: 28-bit offset, 20-bit chunk id, 15-bit spare, format
//! bit) are kept as raw words here.

use alloy_primitives::B256;

pub const MAGIC: &[u8; 8] = b"MONAD008";
pub const HEADER_LEN: usize = 4480;
const RING_LEN: usize = 272;
const UNUSED_LEN: usize = 3704;
/// End-of-list marker for the free, fast and slow lists.
pub const NULL_CHUNK: u32 = u32::MAX;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MetadataError {
    #[error("not a MONAD008 header")]
    Magic,
    #[error("need {need} bytes, have {have}")]
    Short { need: usize, have: usize },
}

/// One root-offsets ring: version bounds and the 32-slot chunk id list kept as the raw 256 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ring {
    pub version_lower_bound: u64,
    pub next_version: u64,
    pub storage: [u8; 256],
}

impl Ring {
    /// Number of root-offset chunks (`cnv_chunks_len`).
    pub fn cnv_chunks_len(&self) -> u32 {
        u32::from_le_bytes([
            self.storage[4],
            self.storage[5],
            self.storage[6],
            self.storage[7],
        ])
    }

    /// Chunk id of slot `k` (k < 31).
    pub fn cnv_chunk_id(&self, k: usize) -> Option<u32> {
        let o = 8 + 8 * k + 4;
        let b = self.storage.get(o..o + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineState {
    pub auto_expire_version: i64,
    pub state_machine_kind: u8,
    pub reserved: [u8; 7],
}

/// `chunk_info_t`: prev 20 bits, in_fast 1, in_slow 1, insertion_count low 10, next 20, unused 2, count high 10.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkInfo(pub u64);

impl ChunkInfo {
    pub const INVALID: u32 = 0xfffff;
    pub fn prev(self) -> u32 {
        u32::try_from(self.0 & 0xfffff).unwrap_or(Self::INVALID)
    }
    pub fn in_fast(self) -> bool {
        self.0 >> 20 & 1 == 1
    }
    pub fn in_slow(self) -> bool {
        self.0 >> 21 & 1 == 1
    }
    pub fn next(self) -> u32 {
        u32::try_from(self.0 >> 32 & 0xfffff).unwrap_or(Self::INVALID)
    }
    pub fn insertion_count(self) -> u32 {
        u32::try_from((self.0 >> 54 & 0x3ff) << 10 | (self.0 >> 22 & 0x3ff)).unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub chunk_info_count: u32,
    /// The 36 bits between the count and the dirty byte.
    pub unused0: u64,
    pub dirty: u8,
    pub capacity_in_free_list: u64,
    pub root_offsets: Ring,
    pub root_offsets_state: TimelineState,
    pub start_of_wip_fast: u64,
    pub start_of_wip_slow: u64,
    pub history_length: u64,
    pub latest_finalized: u64,
    pub latest_verified: u64,
    pub latest_voted: u64,
    pub latest_proposed: u64,
    pub latest_voted_block_id: B256,
    pub latest_proposed_block_id: B256,
    pub secondary: Ring,
    pub secondary_state: TimelineState,
    pub primary_ring_idx: u8,
    pub secondary_active: u8,
    pub reserved_timeline: [u8; 14],
    pub pending_op_kind: u32,
    pub pending_op_param: u32,
    pub recorded_device_size: u64,
    pub unused: Vec<u8>,
    /// `(begin, end)` chunk ids; [`NULL_CHUNK`] when empty.
    pub free_list: (u32, u32),
    pub fast_list: (u32, u32),
    pub slow_list: (u32, u32),
    pub chunks: Vec<ChunkInfo>,
}

struct Rd<'a>(&'a [u8], usize);

impl Rd<'_> {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        a.copy_from_slice(&self.0[self.1..self.1 + N]);
        self.1 += N;
        a
    }
    fn u8(&mut self) -> u8 {
        self.bytes::<1>()[0]
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes())
    }
    fn ring(&mut self) -> Ring {
        Ring {
            version_lower_bound: self.u64(),
            next_version: self.u64(),
            storage: self.bytes(),
        }
    }
    fn timeline(&mut self) -> TimelineState {
        TimelineState {
            auto_expire_version: i64::from_le_bytes(self.bytes()),
            state_machine_kind: self.u8(),
            reserved: self.bytes(),
        }
    }
    fn pair(&mut self) -> (u32, u32) {
        (self.u32(), self.u32())
    }
}

impl Metadata {
    /// Parse the header and all chunk records from the start of the file.
    pub fn parse(data: &[u8]) -> Result<Self, MetadataError> {
        if data.len() < HEADER_LEN {
            return Err(MetadataError::Short {
                need: HEADER_LEN,
                have: data.len(),
            });
        }
        if &data[..8] != MAGIC {
            return Err(MetadataError::Magic);
        }
        let mut r = Rd(data, 8);
        let bits = r.u64();
        let chunk_info_count = u32::try_from(bits & 0xfffff).unwrap_or(0);
        let need = HEADER_LEN + 8 * usize::try_from(chunk_info_count).unwrap_or(usize::MAX / 16);
        if data.len() < need {
            return Err(MetadataError::Short {
                need,
                have: data.len(),
            });
        }
        let capacity_in_free_list = r.u64();
        let root_offsets = r.ring();
        let root_offsets_state = r.timeline();
        let start_of_wip_fast = r.u64();
        let start_of_wip_slow = r.u64();
        let history_length = r.u64();
        let latest_finalized = r.u64();
        let latest_verified = r.u64();
        let latest_voted = r.u64();
        let latest_proposed = r.u64();
        let latest_voted_block_id = B256::from(r.bytes::<32>());
        let latest_proposed_block_id = B256::from(r.bytes::<32>());
        let secondary = r.ring();
        let secondary_state = r.timeline();
        let primary_ring_idx = r.u8();
        let secondary_active = r.u8();
        let reserved_timeline = r.bytes();
        let pending_op_kind = r.u32();
        let pending_op_param = r.u32();
        let recorded_device_size = r.u64();
        let unused = data[r.1..r.1 + UNUSED_LEN].to_vec();
        r.1 += UNUSED_LEN;
        let (free_list, fast_list, slow_list) = (r.pair(), r.pair(), r.pair());
        debug_assert_eq!(r.1, HEADER_LEN);
        let chunks = (0..chunk_info_count).map(|_| ChunkInfo(r.u64())).collect();
        Ok(Self {
            chunk_info_count,
            unused0: bits >> 20 & 0xf_ffff_ffff,
            dirty: data[15],
            capacity_in_free_list,
            root_offsets,
            root_offsets_state,
            start_of_wip_fast,
            start_of_wip_slow,
            history_length,
            latest_finalized,
            latest_verified,
            latest_voted,
            latest_proposed,
            latest_voted_block_id,
            latest_proposed_block_id,
            secondary,
            secondary_state,
            primary_ring_idx,
            secondary_active,
            reserved_timeline,
            pending_op_kind,
            pending_op_param,
            recorded_device_size,
            unused,
            free_list,
            fast_list,
            slow_list,
            chunks,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(HEADER_LEN + 8 * self.chunks.len());
        o.extend_from_slice(MAGIC);
        let bits =
            u64::from(self.chunk_info_count) | self.unused0 << 20 | u64::from(self.dirty) << 56;
        o.extend_from_slice(&bits.to_le_bytes());
        o.extend_from_slice(&self.capacity_in_free_list.to_le_bytes());
        let ring = |o: &mut Vec<u8>, r: &Ring| {
            o.extend_from_slice(&r.version_lower_bound.to_le_bytes());
            o.extend_from_slice(&r.next_version.to_le_bytes());
            o.extend_from_slice(&r.storage);
        };
        let tl = |o: &mut Vec<u8>, t: &TimelineState| {
            o.extend_from_slice(&t.auto_expire_version.to_le_bytes());
            o.push(t.state_machine_kind);
            o.extend_from_slice(&t.reserved);
        };
        ring(&mut o, &self.root_offsets);
        tl(&mut o, &self.root_offsets_state);
        for w in [
            self.start_of_wip_fast,
            self.start_of_wip_slow,
            self.history_length,
            self.latest_finalized,
            self.latest_verified,
            self.latest_voted,
            self.latest_proposed,
        ] {
            o.extend_from_slice(&w.to_le_bytes());
        }
        o.extend_from_slice(self.latest_voted_block_id.as_slice());
        o.extend_from_slice(self.latest_proposed_block_id.as_slice());
        ring(&mut o, &self.secondary);
        tl(&mut o, &self.secondary_state);
        o.push(self.primary_ring_idx);
        o.push(self.secondary_active);
        o.extend_from_slice(&self.reserved_timeline);
        o.extend_from_slice(&self.pending_op_kind.to_le_bytes());
        o.extend_from_slice(&self.pending_op_param.to_le_bytes());
        o.extend_from_slice(&self.recorded_device_size.to_le_bytes());
        o.extend_from_slice(&self.unused);
        for (a, b) in [self.free_list, self.fast_list, self.slow_list] {
            o.extend_from_slice(&a.to_le_bytes());
            o.extend_from_slice(&b.to_le_bytes());
        }
        debug_assert_eq!(o.len(), HEADER_LEN);
        for c in &self.chunks {
            o.extend_from_slice(&c.0.to_le_bytes());
        }
        o
    }
}

const _: () = assert!(RING_LEN == 16 + 256);
