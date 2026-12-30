//! On-disk node record (mpt/node.{hpp,cpp}): `[u32 total_len][node bytes]`, `total_len` counting its own 4 bytes.
//! Node bytes, little-endian: mask u16 (bit per child nibble), bitpacked u8 (bit 0 has_value, bit 1
//! path_nibble_index_start, bits 2..7 data_len), path_nibble_index_end u8, value_len u32, version i64, then per
//! child (n = popcount(mask)): chunk offset u64, min offset fast u32, min offset slow u32, subtrie min version
//! i64, then n u16 cumulative ends of the children's data, then the path ((path_end + 1) / 2 bytes), the value,
//! the cached `data` (data_len bytes, the node's own hash data) and the children's data back to back.
//! Verified against real nodes of a Testnet database file (a 64 KB slice in tests/fixtures, every complete
//! record re-encodes to the same bytes). A child's `fnext` is a `chunk_offset_t` word (see [`ChunkOffset`]).

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NodeError {
    #[error("record needs {need} bytes, have {have}")]
    Short { need: usize, have: usize },
    #[error("record length {0} does not match its contents")]
    Length(u32),
    #[error("child data ends are not increasing or do not fit the record")]
    ChildData,
}

/// `chunk_offset_t`: 28-bit offset into the chunk, 20-bit chunk id, 15-bit spare (sectors to read), format bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkOffset(pub u64);

impl ChunkOffset {
    pub fn offset(self) -> u64 {
        self.0 & 0x0fff_ffff
    }
    pub fn id(self) -> u32 {
        u32::try_from(self.0 >> 28 & 0xfffff).unwrap_or(0)
    }
    pub fn spare(self) -> u16 {
        u16::try_from(self.0 >> 48 & 0x7fff).unwrap_or(0)
    }
    pub fn format_bit(self) -> bool {
        self.0 >> 63 == 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Child {
    pub fnext: ChunkOffset,
    pub min_offset_fast: u32,
    pub min_offset_slow: u32,
    pub min_version: i64,
    /// Cumulative end of this child's data inside the children data block.
    pub data_end: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub mask: u16,
    pub has_value: bool,
    pub path_nibble_start: bool,
    pub path_nibble_end: u8,
    pub version: i64,
    /// One per set bit of `mask`, lowest nibble first.
    pub children: Vec<Child>,
    pub path: Vec<u8>,
    pub value: Vec<u8>,
    pub data: Vec<u8>,
    pub child_data: Vec<u8>,
}

struct Rd<'a>(&'a [u8], usize);

impl Rd<'_> {
    fn take(&mut self, n: usize) -> &[u8] {
        let s = &self.0[self.1..self.1 + n];
        self.1 += n;
        s
    }
    fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N));
        a
    }
}

impl Node {
    pub fn path_bytes(&self) -> usize {
        usize::from(self.path_nibble_end).div_ceil(2)
    }

    /// Decode the record at the start of `buf`; returns the node and the record length.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), NodeError> {
        let short = |need: usize| NodeError::Short {
            need,
            have: buf.len(),
        };
        let head = buf.get(..4).ok_or_else(|| short(4))?;
        let total = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let len = usize::try_from(total).map_err(|_| NodeError::Length(total))?;
        if len < 4 + 16 {
            return Err(NodeError::Length(total));
        }
        if buf.len() < len {
            return Err(short(len));
        }
        let mut r = Rd(&buf[..len], 4);
        let mask = u16::from_le_bytes(r.arr());
        let [bits] = r.arr::<1>();
        let path_nibble_end = r.arr::<1>()[0];
        let value_len =
            usize::try_from(u32::from_le_bytes(r.arr())).map_err(|_| NodeError::Length(total))?;
        let version = i64::from_le_bytes(r.arr());
        let n = usize::try_from(mask.count_ones()).map_err(|_| NodeError::Length(total))?;
        let data_len = usize::from(bits >> 2);
        let path_len = usize::from(path_nibble_end).div_ceil(2);
        let fixed = 16 + n * (8 + 4 + 4 + 8 + 2) + path_len + value_len + data_len;
        if len < 4 + fixed {
            return Err(NodeError::Length(total));
        }
        let mut children: Vec<Child> = Vec::with_capacity(n);
        let fnext: Vec<u64> = (0..n).map(|_| u64::from_le_bytes(r.arr())).collect();
        let fast: Vec<u32> = (0..n).map(|_| u32::from_le_bytes(r.arr())).collect();
        let slow: Vec<u32> = (0..n).map(|_| u32::from_le_bytes(r.arr())).collect();
        let ver: Vec<i64> = (0..n).map(|_| i64::from_le_bytes(r.arr())).collect();
        let ends: Vec<u16> = (0..n).map(|_| u16::from_le_bytes(r.arr())).collect();
        for i in 0..n {
            children.push(Child {
                fnext: ChunkOffset(fnext[i]),
                min_offset_fast: fast[i],
                min_offset_slow: slow[i],
                min_version: ver[i],
                data_end: ends[i],
            });
        }
        let path = r.take(path_len).to_vec();
        let value = r.take(value_len).to_vec();
        let data = r.take(data_len).to_vec();
        let rest = len - r.1;
        let last = usize::from(ends.last().copied().unwrap_or(0));
        if ends.windows(2).any(|w| w[0] > w[1]) || last != rest {
            return Err(NodeError::ChildData);
        }
        let child_data = r.take(rest).to_vec();
        Ok((
            Self {
                mask,
                has_value: bits & 1 == 1,
                path_nibble_start: bits & 2 == 2,
                path_nibble_end,
                version,
                children,
                path,
                value,
                data,
                child_data,
            },
            len,
        ))
    }

    /// Encode as a record, length prefix included.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = vec![0u8; 4];
        o.extend_from_slice(&self.mask.to_le_bytes());
        let bits = u8::from(self.has_value)
            | u8::from(self.path_nibble_start) << 1
            | u8::try_from(self.data.len()).unwrap_or(0) << 2;
        o.push(bits);
        o.push(self.path_nibble_end);
        o.extend_from_slice(&u32::try_from(self.value.len()).unwrap_or(0).to_le_bytes());
        o.extend_from_slice(&self.version.to_le_bytes());
        for c in &self.children {
            o.extend_from_slice(&c.fnext.0.to_le_bytes());
        }
        for c in &self.children {
            o.extend_from_slice(&c.min_offset_fast.to_le_bytes());
        }
        for c in &self.children {
            o.extend_from_slice(&c.min_offset_slow.to_le_bytes());
        }
        for c in &self.children {
            o.extend_from_slice(&c.min_version.to_le_bytes());
        }
        for c in &self.children {
            o.extend_from_slice(&c.data_end.to_le_bytes());
        }
        o.extend_from_slice(&self.path);
        o.extend_from_slice(&self.value);
        o.extend_from_slice(&self.data);
        o.extend_from_slice(&self.child_data);
        let total = u32::try_from(o.len()).unwrap_or(u32::MAX);
        o[..4].copy_from_slice(&total.to_le_bytes());
        o
    }

    /// Data of child `i` (the `i`-th set bit of the mask).
    pub fn child_data_of(&self, i: usize) -> Option<&[u8]> {
        let end = usize::from(self.children.get(i)?.data_end);
        let start = if i == 0 {
            0
        } else {
            usize::from(self.children[i - 1].data_end)
        };
        self.child_data.get(start..end)
    }
}

/// Decode records back to back from the start of `buf` until the data stops looking like records (a zero or
/// erased length, or a truncated tail). Returns the nodes and the bytes consumed.
pub fn scan(buf: &[u8]) -> (Vec<Node>, usize) {
    let mut pos = 0;
    let mut out = Vec::new();
    while let Ok((n, used)) = Node::decode(&buf[pos..]) {
        out.push(n);
        pos += used;
    }
    (out, pos)
}

/// Like [`scan`], with the byte offset of each record inside `buf`.
pub fn scan_at(buf: &[u8]) -> Vec<(usize, Node)> {
    let mut pos = 0;
    let mut out = Vec::new();
    while let Ok((n, used)) = Node::decode(&buf[pos..]) {
        out.push((pos, n));
        pos += used;
    }
    out
}
