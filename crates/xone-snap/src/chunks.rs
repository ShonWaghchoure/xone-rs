//! xpre/3: compressed, hash-checked bulk state chunks next to xpre/1 (`spec/snap/state-chunks.md`).
//!
//! snap/1 moves state in ranges, each cut range with Merkle proof nodes. A synced peer that shares
//! xpre/3 can instead send large chunks of accounts and their slots in key order, compressed, each
//! with the keccak of its uncompressed payload. A content hash shows that a chunk arrived as the
//! peer sent it, not that its rows belong to the pivot state: the client keeps the final state root
//! check against the pivot root.
//!
//! Four codes, relative to xpre/3: 0x00 GetPreimages and 0x01 Preimages as in xpre/1, then 0x02
//! GetStateChunks and 0x03 StateChunks. Every message is an RLP list that starts with the request
//! id. Decoding is strict, as for xpre/1.

use alloy_primitives::{keccak256, Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable};
use xone_state::Account;

use crate::codec::{CodecError, MAX_MESSAGE};

pub const GET_STATE_CHUNKS: u64 = 0x02;
pub const STATE_CHUNKS: u64 = 0x03;

/// Payload stored as it is.
pub const CODEC_RAW: u8 = 0;
/// Payload in a Zstd frame.
pub const CODEC_ZSTD: u8 = 1;
/// Payload as one LZ4 block.
pub const CODEC_LZ4: u8 = 2;
/// Codecs this build accepts, best first.
pub const CODECS: [u8; 3] = [CODEC_ZSTD, CODEC_LZ4, CODEC_RAW];

/// Largest uncompressed payload of one chunk.
pub const MAX_CHUNK: usize = 8 * 1024 * 1024;
/// Uncompressed bytes a client asks for in one chunk.
pub const CHUNK_BYTES: u64 = 4 * 1024 * 1024;
/// Zstd level: fast, and state rows still shrink well.
const ZSTD_LEVEL: i32 = 1;

/// `GetStateChunks`: `[id, root, start, end, bytes, [codec, ...]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetStateChunks {
    pub id: u64,
    pub root: B256,
    /// 32 bytes: the first account hash. 64 bytes: an account hash and the first slot hash of that
    /// account whose storage the last chunk did not finish.
    pub start: Bytes,
    /// Last account hash of the span, inclusive.
    pub end: B256,
    /// Uncompressed bytes wanted.
    pub bytes: u64,
    pub codecs: Vec<u8>,
}

impl GetStateChunks {
    /// The first account and, to resume its storage, the first slot.
    pub fn start_key(&self) -> Result<(B256, Option<B256>), CodecError> {
        match self.start.len() {
            32 => Ok((B256::from_slice(&self.start), None)),
            64 => Ok((
                B256::from_slice(&self.start[..32]),
                Some(B256::from_slice(&self.start[32..])),
            )),
            _ => Err(CodecError::BadBound("start")),
        }
    }

    fn encode_body(&self) -> Vec<u8> {
        let codecs: Vec<u8> = {
            let mut o = Vec::new();
            let n: usize = self.codecs.iter().map(Encodable::length).sum();
            list_header(n, &mut o);
            for c in &self.codecs {
                c.encode(&mut o);
            }
            o
        };
        let mut o = Vec::new();
        list_header(
            self.id.length()
                + self.root.length()
                + self.start.length()
                + self.end.length()
                + self.bytes.length()
                + codecs.len(),
            &mut o,
        );
        self.id.encode(&mut o);
        self.root.encode(&mut o);
        self.start.encode(&mut o);
        self.end.encode(&mut o);
        self.bytes.encode(&mut o);
        o.extend_from_slice(&codecs);
        o
    }

    fn decode_body(b: &[u8]) -> Result<Self, CodecError> {
        let mut p = one_list(b)?;
        let id = u64::decode(&mut p)?;
        let root = B256::decode(&mut p)?;
        let start = Bytes::decode(&mut p)?;
        let end = B256::decode(&mut p)?;
        let bytes = u64::decode(&mut p)?;
        let mut l = inner_list(&mut p)?;
        let mut codecs = Vec::new();
        while !l.is_empty() {
            codecs.push(u8::decode(&mut l)?);
        }
        if !p.is_empty() {
            return Err(CodecError::Trailing);
        }
        if codecs.len() > 16 {
            return Err(CodecError::TooMany {
                what: "codecs",
                len: codecs.len(),
                max: 16,
            });
        }
        let m = Self {
            id,
            root,
            start,
            end,
            bytes,
            codecs,
        };
        m.start_key()?;
        if m.encode_body() != b {
            return Err(CodecError::Trailing);
        }
        Ok(m)
    }
}

/// `StateChunks`: `[id, codec, uncompressed length, content hash, payload]`. An empty payload means
/// the peer does not serve the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateChunks {
    pub id: u64,
    pub codec: u8,
    pub len: u64,
    pub hash: B256,
    pub payload: Bytes,
}

impl StateChunks {
    /// The answer of a peer that does not serve the root.
    pub fn empty(id: u64) -> Self {
        Self {
            id,
            codec: CODEC_RAW,
            len: 0,
            hash: B256::ZERO,
            payload: Bytes::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut o = Vec::new();
        list_header(
            self.id.length()
                + self.codec.length()
                + self.len.length()
                + self.hash.length()
                + self.payload.length(),
            &mut o,
        );
        self.id.encode(&mut o);
        self.codec.encode(&mut o);
        self.len.encode(&mut o);
        self.hash.encode(&mut o);
        self.payload.encode(&mut o);
        o
    }

    fn decode_body(b: &[u8]) -> Result<Self, CodecError> {
        let mut p = one_list(b)?;
        let m = Self {
            id: u64::decode(&mut p)?,
            codec: u8::decode(&mut p)?,
            len: u64::decode(&mut p)?,
            hash: B256::decode(&mut p)?,
            payload: Bytes::decode(&mut p)?,
        };
        if !p.is_empty() {
            return Err(CodecError::Trailing);
        }
        Ok(m)
    }

    /// Compresses `body` with the first codec of `codecs` that this build knows and that makes it
    /// smaller; raw otherwise.
    pub fn seal(id: u64, body: &ChunkBody, codecs: &[u8]) -> Self {
        let raw = body.encode();
        let mut best = (CODEC_RAW, raw.clone());
        for c in codecs {
            let packed = match *c {
                CODEC_ZSTD => zstd::bulk::compress(&raw, ZSTD_LEVEL).ok(),
                CODEC_LZ4 => Some(lz4_compress(&raw)),
                _ => None,
            };
            if let Some(p) = packed {
                if p.len() < best.1.len() {
                    best = (*c, p);
                    break;
                }
            }
        }
        Self {
            id,
            codec: best.0,
            len: u64::try_from(raw.len()).unwrap_or(u64::MAX),
            hash: keccak256(&raw),
            payload: best.1.into(),
        }
    }

    /// Checks the codec, the length bound, the decompressed length and the content hash, then
    /// decodes the payload. The declared length is checked before anything is allocated for it.
    pub fn open(&self) -> Result<ChunkBody, ChunkError> {
        if self.payload.len() > MAX_MESSAGE {
            return Err(ChunkError::TooLarge(self.payload.len()));
        }
        let len = usize::try_from(self.len).unwrap_or(usize::MAX);
        if len == 0 || len > MAX_CHUNK {
            return Err(ChunkError::TooLarge(len));
        }
        let raw = match self.codec {
            CODEC_RAW => (self.payload.len() == len).then(|| self.payload.to_vec()),
            CODEC_ZSTD => zstd::bulk::decompress(&self.payload, len)
                .ok()
                .filter(|out| out.len() == len),
            CODEC_LZ4 => lz4_decompress(&self.payload, len),
            c => return Err(ChunkError::Codec(c)),
        }
        .ok_or(ChunkError::Length)?;
        if keccak256(&raw) != self.hash {
            return Err(ChunkError::Hash);
        }
        ChunkBody::decode(&raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    #[error("unknown chunk codec {0}")]
    Codec(u8),
    #[error("chunk of {0} bytes is outside the bounds")]
    TooLarge(usize),
    #[error("chunk does not decompress to its declared length")]
    Length,
    #[error("chunk content hash does not match its payload")]
    Hash,
    #[error("chunk payload: {0}")]
    Body(&'static str),
}

/// One account of a chunk and the slots of it that the chunk carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkAccount {
    pub hash: B256,
    pub account: Account,
    /// Every slot of the account from the start of this chunk on is in the chunk.
    pub slots_done: bool,
    pub slots: Vec<(B256, U256)>,
}

/// The uncompressed payload of a [`StateChunks`] answer:
/// `[done, next account, next slot, [[account hash, slim account, slots done, [[slot, value], ...]], ...]]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChunkBody {
    /// The span through `end` is complete.
    pub done: bool,
    /// Where the next chunk starts.
    pub next_account: B256,
    /// Set when the storage of `next_account` is not finished.
    pub next_slot: Option<B256>,
    pub accounts: Vec<ChunkAccount>,
}

fn list_header(n: usize, o: &mut Vec<u8>) {
    alloy_rlp::Header {
        list: true,
        payload_length: n,
    }
    .encode(o);
}

fn header_len(n: usize) -> usize {
    alloy_rlp::Header {
        list: true,
        payload_length: n,
    }
    .length()
}

fn one_list(b: &[u8]) -> Result<&[u8], CodecError> {
    let mut p = b;
    let h = alloy_rlp::Header::decode(&mut p)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString.into());
    }
    if p.len() != h.payload_length {
        return Err(if p.len() < h.payload_length {
            alloy_rlp::Error::InputTooShort.into()
        } else {
            CodecError::Trailing
        });
    }
    Ok(p)
}

fn inner_list<'a>(p: &mut &'a [u8]) -> Result<&'a [u8], CodecError> {
    let h = alloy_rlp::Header::decode(p)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString.into());
    }
    if p.len() < h.payload_length {
        return Err(alloy_rlp::Error::InputTooShort.into());
    }
    let (inner, rest) = p.split_at(h.payload_length);
    *p = rest;
    Ok(inner)
}

impl ChunkBody {
    pub fn encode(&self) -> Vec<u8> {
        // Precompute exact RLP lengths once so the entire chunk encodes into one buffer
        // without per-slot or per-account temporary allocations.
        let mut acc_meta: Vec<(Vec<u8>, usize, usize)> = Vec::with_capacity(self.accounts.len());
        let mut accounts_len = 0usize;
        for a in &self.accounts {
            let slim = a.account.slim_rlp();
            let mut slots_payload = 0usize;
            for (k, v) in &a.slots {
                let item_payload = k.length() + v.length();
                slots_payload += header_len(item_payload) + item_payload;
            }
            let slots_total = header_len(slots_payload) + slots_payload;
            let done = u8::from(a.slots_done);
            let slim_len = alloy_rlp::Header {
                list: false,
                payload_length: slim.len(),
            }
            .length()
                + slim.len()
                - usize::from(slim.len() == 1 && slim[0] < 0x80);
            let acc_payload = a.hash.length() + slim_len + done.length() + slots_total;
            accounts_len += header_len(acc_payload) + acc_payload;
            acc_meta.push((slim, slots_payload, acc_payload));
        }
        let next_slot = self
            .next_slot
            .map_or_else(Bytes::new, |s| Bytes::copy_from_slice(s.as_slice()));
        let done = u8::from(self.done);
        let top_payload = done.length()
            + self.next_account.length()
            + next_slot.length()
            + header_len(accounts_len)
            + accounts_len;
        let mut o = Vec::with_capacity(header_len(top_payload) + top_payload);
        list_header(top_payload, &mut o);
        done.encode(&mut o);
        self.next_account.encode(&mut o);
        next_slot.encode(&mut o);
        list_header(accounts_len, &mut o);
        for (a, (slim, slots_payload, acc_payload)) in self.accounts.iter().zip(acc_meta.iter()) {
            list_header(*acc_payload, &mut o);
            a.hash.encode(&mut o);
            slim.as_slice().encode(&mut o);
            u8::from(a.slots_done).encode(&mut o);
            list_header(*slots_payload, &mut o);
            for (k, v) in &a.slots {
                list_header(k.length() + v.length(), &mut o);
                k.encode(&mut o);
                v.encode(&mut o);
            }
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, ChunkError> {
        let bad = ChunkError::Body;
        let mut p = one_list(b).map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
        let done = flag(&mut p)?;
        let next_account =
            B256::decode(&mut p).map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
        let ns =
            Bytes::decode(&mut p).map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
        let next_slot = match ns.len() {
            0 => None,
            32 => Some(B256::from_slice(&ns)),
            _ => return Err(bad("next slot is neither empty nor 32 bytes")),
        };
        let mut l =
            inner_list(&mut p).map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
        let mut accounts = Vec::new();
        while !l.is_empty() {
            let mut a =
                inner_list(&mut l).map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
            let hash = B256::decode(&mut a)
                .map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
            let body = Bytes::decode(&mut a)
                .map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
            let account = Account::from_slim_rlp(&body).map_err(|_| bad("slim account"))?;
            let slots_done = flag(&mut a)?;
            let mut s =
                inner_list(&mut a).map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
            let mut slots = Vec::new();
            while !s.is_empty() {
                let mut it = inner_list(&mut s)
                    .map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
                let k = B256::decode(&mut it)
                    .map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
                let v = U256::decode(&mut it)
                    .map_err(|_| ChunkError::Body("payload is not canonical RLP"))?;
                if !it.is_empty() {
                    return Err(bad("slot has trailing bytes"));
                }
                slots.push((k, v));
            }
            if !a.is_empty() {
                return Err(bad("account has trailing bytes"));
            }
            accounts.push(ChunkAccount {
                hash,
                account,
                slots_done,
                slots,
            });
        }
        if !p.is_empty() {
            return Err(bad("trailing bytes"));
        }
        Ok(Self {
            done,
            next_account,
            next_slot,
            accounts,
        })
    }

    /// The rows rise strictly and stay in the requested span, and the continuation moves forward.
    pub fn check(&self, start: B256, from_slot: Option<B256>, end: B256) -> Result<(), ChunkError> {
        let bad = ChunkError::Body;
        let mut prev: Option<B256> = None;
        for (i, a) in self.accounts.iter().enumerate() {
            if a.hash < start || a.hash > end {
                return Err(bad("account outside the requested span"));
            }
            if prev.is_some_and(|p| p >= a.hash) {
                return Err(bad("accounts are not in strictly ascending order"));
            }
            prev = Some(a.hash);
            let mut ps: Option<B256> = None;
            if i == 0 && a.hash == start {
                if let Some(f) = from_slot {
                    if a.slots.first().is_some_and(|(k, _)| *k < f) {
                        return Err(bad("slot before the requested slot"));
                    }
                }
            }
            for (k, v) in &a.slots {
                if v.is_zero() {
                    return Err(bad("slot value is zero"));
                }
                if ps.is_some_and(|p| p >= *k) {
                    return Err(bad("slots are not in strictly ascending order"));
                }
                ps = Some(*k);
            }
            if !a.slots_done && i + 1 != self.accounts.len() {
                return Err(bad(
                    "only the last account of a chunk can have unfinished storage",
                ));
            }
        }
        if from_slot.is_some() && self.accounts.first().is_some_and(|a| a.hash != start) {
            return Err(bad("a storage resume starts at its account"));
        }
        let last = self.accounts.last();
        if self.done {
            if self.next_slot.is_some() || last.is_some_and(|a| !a.slots_done) {
                return Err(bad("a finished span has unfinished storage"));
            }
            return Ok(());
        }
        if self.next_account > end {
            return Err(bad("continuation outside the requested span"));
        }
        match (self.next_slot, last) {
            (Some(s), Some(a)) => {
                if a.slots_done || a.hash != self.next_account {
                    return Err(bad(
                        "storage continuation does not name the unfinished account",
                    ));
                }
                if a.slots.last().is_some_and(|(k, _)| *k >= s) {
                    return Err(bad("storage continuation does not move forward"));
                }
                if a.slots.is_empty() && a.hash == start && from_slot.is_some_and(|f| s <= f) {
                    return Err(bad("storage continuation does not move forward"));
                }
            }
            (Some(_), None) => return Err(bad("storage continuation without its account")),
            (None, Some(a)) => {
                if self.next_account <= a.hash {
                    return Err(bad("continuation does not move forward"));
                }
                if !a.slots_done {
                    return Err(bad("unfinished storage without a slot continuation"));
                }
            }
            (None, None) => {
                if self.next_account <= start {
                    return Err(bad("continuation does not move forward"));
                }
            }
        }
        Ok(())
    }
}

fn flag(p: &mut &[u8]) -> Result<bool, ChunkError> {
    let v = u8::decode(p).map_err(|_| ChunkError::Body("flag"))?;
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ChunkError::Body("flag is not 0 or 1")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Get(GetStateChunks),
    Answer(StateChunks),
}

impl Message {
    pub fn code(&self) -> u64 {
        match self {
            Self::Get(_) => GET_STATE_CHUNKS,
            Self::Answer(_) => STATE_CHUNKS,
        }
    }

    pub fn id(&self) -> u64 {
        match self {
            Self::Get(m) => m.id,
            Self::Answer(m) => m.id,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Get(m) => m.encode_body(),
            Self::Answer(m) => m.encode_body(),
        }
    }

    /// Strict: one canonical RLP value, nothing after it, within [`MAX_MESSAGE`].
    pub fn decode(code: u64, body: &[u8]) -> Result<Self, CodecError> {
        if body.len() > MAX_MESSAGE {
            return Err(CodecError::TooLarge(body.len()));
        }
        Ok(match code {
            GET_STATE_CHUNKS => Self::Get(GetStateChunks::decode_body(body)?),
            STATE_CHUNKS => Self::Answer(StateChunks::decode_body(body)?),
            c => return Err(CodecError::UnknownCode(c)),
        })
    }
}

// ---- LZ4 block format (no frame header): sequences of literals and matches.

fn lz4_len(mut n: usize, out: &mut Vec<u8>) {
    while n >= 255 {
        out.push(255);
        n -= 255;
    }
    out.push(u8::try_from(n).unwrap_or(u8::MAX));
}

fn read_lz4_len(src: &[u8], i: &mut usize) -> Option<usize> {
    let mut n = 0usize;
    loop {
        let b = *src.get(*i)?;
        *i += 1;
        n = n.checked_add(usize::from(b))?;
        if b != 255 {
            return Some(n);
        }
    }
}

/// Compresses `src` as one LZ4 block.
pub fn lz4_compress(src: &[u8]) -> Vec<u8> {
    const MIN_MATCH: usize = 4;
    const HASH_LOG: usize = 14;
    let mut table = vec![0u32; 1 << HASH_LOG];
    let mut out = Vec::with_capacity(src.len() / 2 + 16);
    let hash = |s: &[u8], i: usize| -> usize {
        let v = u32::from_le_bytes([s[i], s[i + 1], s[i + 2], s[i + 3]]);
        usize::try_from(v.wrapping_mul(2_654_435_761) >> (32 - HASH_LOG)).unwrap_or(0)
    };
    let (mut anchor, mut i) = (0usize, 0usize);
    let limit = src.len().saturating_sub(12);
    while i < limit {
        let h = hash(src, i);
        let cand = usize::try_from(table[h]).unwrap_or(0);
        table[h] = u32::try_from(i).unwrap_or(u32::MAX);
        let hit =
            i > cand && i - cand <= 65535 && src[cand..cand + MIN_MATCH] == src[i..i + MIN_MATCH];
        if !hit {
            i += 1;
            continue;
        }
        let mut m = MIN_MATCH;
        while i + m < src.len() - 5 && src[cand + m] == src[i + m] {
            m += 1;
        }
        let lits = &src[anchor..i];
        let token_at = out.len();
        out.push(0);
        let mut token = u8::try_from(lits.len().min(15)).unwrap_or(15) << 4;
        if lits.len() >= 15 {
            lz4_len(lits.len() - 15, &mut out);
        }
        out.extend_from_slice(lits);
        let off = u16::try_from(i - cand).unwrap_or(u16::MAX);
        out.extend_from_slice(&off.to_le_bytes());
        let ml = m - MIN_MATCH;
        token |= u8::try_from(ml.min(15)).unwrap_or(15);
        if ml >= 15 {
            lz4_len(ml - 15, &mut out);
        }
        out[token_at] = token;
        i += m;
        anchor = i;
    }
    let lits = &src[anchor..];
    out.push(u8::try_from(lits.len().min(15)).unwrap_or(15) << 4);
    if lits.len() >= 15 {
        lz4_len(lits.len() - 15, &mut out);
    }
    out.extend_from_slice(lits);
    out
}

/// Decompresses one LZ4 block into exactly `len` bytes; `None` on malformed input or when the
/// output would pass `len`.
pub fn lz4_decompress(src: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(len);
    let mut i = 0usize;
    while i < src.len() {
        let token = src[i];
        i += 1;
        let mut lit = usize::from(token >> 4);
        if lit == 15 {
            lit = lit.checked_add(read_lz4_len(src, &mut i)?)?;
        }
        let lits = src.get(i..i.checked_add(lit)?)?;
        i += lit;
        if out.len().checked_add(lit)? > len {
            return None;
        }
        out.extend_from_slice(lits);
        if i == src.len() {
            break;
        }
        let off = usize::from(u16::from_le_bytes([*src.get(i)?, *src.get(i + 1)?]));
        i += 2;
        if off == 0 || off > out.len() {
            return None;
        }
        let mut m = usize::from(token & 15);
        if m == 15 {
            m = m.checked_add(read_lz4_len(src, &mut i)?)?;
        }
        m += 4;
        if out.len().checked_add(m)? > len {
            return None;
        }
        let start = out.len() - off;
        for k in 0..m {
            let b = out[start + k];
            out.push(b);
        }
    }
    (out.len() == len).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::KECCAK256_EMPTY;
    use alloy_trie::EMPTY_ROOT_HASH;

    fn sample_body() -> ChunkBody {
        let mut accounts = Vec::new();
        for i in 1u8..=8 {
            let mut h = [0u8; 32];
            h[0] = i;
            let mut slots = Vec::new();
            for j in 1u8..=16 {
                let mut k = [0u8; 32];
                k[0] = j;
                slots.push((
                    B256::from(k),
                    U256::from(u64::from(i) * 1000 + u64::from(j)),
                ));
            }
            accounts.push(ChunkAccount {
                hash: B256::from(h),
                account: Account {
                    nonce: u64::from(i),
                    balance: U256::from(10_000u64 * u64::from(i)).into(),
                    storage_root: EMPTY_ROOT_HASH,
                    code_hash: KECCAK256_EMPTY,
                },
                slots_done: true,
                slots,
            });
        }
        ChunkBody {
            done: true,
            next_account: B256::repeat_byte(0xff),
            next_slot: None,
            accounts,
        }
    }

    #[test]
    fn get_and_answer_rlp_roundtrip_and_strict_decode() {
        let req = GetStateChunks {
            id: 42,
            root: B256::repeat_byte(0xaa),
            start: Bytes::copy_from_slice(B256::repeat_byte(0x10).as_slice()),
            end: B256::repeat_byte(0xff),
            bytes: CHUNK_BYTES,
            codecs: CODECS.to_vec(),
        };
        let wire = Message::Get(req.clone()).encode();
        assert_eq!(
            Message::decode(GET_STATE_CHUNKS, &wire).unwrap(),
            Message::Get(req.clone())
        );
        assert_eq!(req.start_key().unwrap(), (B256::repeat_byte(0x10), None));

        // 64-byte resume start key
        let mut s64 = Vec::with_capacity(64);
        s64.extend_from_slice(B256::repeat_byte(0x10).as_slice());
        s64.extend_from_slice(B256::repeat_byte(0x20).as_slice());
        let req64 = GetStateChunks {
            start: Bytes::from(s64),
            ..req.clone()
        };
        assert_eq!(
            req64.start_key().unwrap(),
            (B256::repeat_byte(0x10), Some(B256::repeat_byte(0x20)))
        );
        let w64 = Message::Get(req64.clone()).encode();
        assert_eq!(
            Message::decode(GET_STATE_CHUNKS, &w64).unwrap(),
            Message::Get(req64)
        );

        // Trailing byte rejected
        let mut bad_wire = wire.clone();
        bad_wire.push(0x00);
        assert!(Message::decode(GET_STATE_CHUNKS, &bad_wire).is_err());

        // Bad start length rejected
        let bad_start = GetStateChunks {
            start: Bytes::from_static(&[1, 2, 3]),
            ..req.clone()
        };
        let bad_start_wire = Message::Get(bad_start).encode();
        assert!(Message::decode(GET_STATE_CHUNKS, &bad_start_wire).is_err());

        // Empty answer roundtrip
        let empty = StateChunks::empty(9);
        assert!(empty.is_empty());
        let ew = Message::Answer(empty.clone()).encode();
        assert_eq!(
            Message::decode(STATE_CHUNKS, &ew).unwrap(),
            Message::Answer(empty)
        );
    }

    #[test]
    fn seal_and_open_zstd_lz4_raw() {
        let body = sample_body();
        let raw_len = body.encode().len();

        let z = StateChunks::seal(1, &body, &[CODEC_ZSTD]);
        assert_eq!(z.codec, CODEC_ZSTD);
        assert_eq!(usize::try_from(z.len).unwrap(), raw_len);
        assert!(z.payload.len() < raw_len, "zstd should compress state rows");
        assert_eq!(z.open().unwrap(), body);

        let l = StateChunks::seal(2, &body, &[CODEC_LZ4]);
        assert_eq!(l.codec, CODEC_LZ4);
        assert!(l.payload.len() < raw_len, "lz4 should compress state rows");
        assert_eq!(l.open().unwrap(), body);

        let r = StateChunks::seal(3, &body, &[CODEC_RAW]);
        assert_eq!(r.codec, CODEC_RAW);
        assert_eq!(r.payload.len(), raw_len);
        assert_eq!(r.open().unwrap(), body);
    }

    #[test]
    fn bad_chunks_rejected_before_and_after_decompression() {
        let body = sample_body();
        let z = StateChunks::seal(1, &body, &[CODEC_ZSTD]);

        // Unknown codec
        let mut bad = z.clone();
        bad.codec = 99;
        assert_eq!(bad.open(), Err(ChunkError::Codec(99)));

        // Declared length exceeds MAX_CHUNK (rejected before allocation)
        let mut huge = z.clone();
        huge.len = u64::try_from(MAX_CHUNK + 1).unwrap();
        assert_eq!(huge.open(), Err(ChunkError::TooLarge(MAX_CHUNK + 1)));

        // Declared length == 0
        let mut zero = z.clone();
        zero.len = 0;
        assert_eq!(zero.open(), Err(ChunkError::TooLarge(0)));

        // Zstd decompression bomb: payload expands to 64 KiB, declared len is 128 bytes
        let big = vec![0x42u8; 64 * 1024];
        let packed = zstd::bulk::compress(&big, 3).unwrap();
        let bomb_zstd = StateChunks {
            id: 1,
            codec: CODEC_ZSTD,
            len: 128,
            hash: keccak256(&big[..128]),
            payload: packed.into(),
        };
        assert_eq!(bomb_zstd.open(), Err(ChunkError::Length));

        // LZ4 decompression bomb: payload expands to 64 KiB, declared len is 128 bytes
        let bomb_lz4 = StateChunks {
            id: 1,
            codec: CODEC_LZ4,
            len: 128,
            hash: keccak256(&big[..128]),
            payload: lz4_compress(&big).into(),
        };
        assert_eq!(bomb_lz4.open(), Err(ChunkError::Length));

        // Wrong content hash
        let mut wrong_hash = z.clone();
        wrong_hash.hash.0[0] ^= 0xff;
        assert_eq!(wrong_hash.open(), Err(ChunkError::Hash));
    }

    #[test]
    fn body_check_enforces_order_span_and_continuation() {
        let body = sample_body();
        assert!(body
            .check(B256::ZERO, None, B256::repeat_byte(0xff))
            .is_ok());

        // Account outside requested span
        assert!(body
            .check(B256::repeat_byte(0x05), None, B256::repeat_byte(0xff))
            .is_err());
        assert!(body
            .check(B256::ZERO, None, B256::repeat_byte(0x04))
            .is_err());

        // Accounts out of order
        let mut swapped = body.clone();
        swapped.accounts.swap(0, 1);
        assert!(swapped
            .check(B256::ZERO, None, B256::repeat_byte(0xff))
            .is_err());

        // Slots out of order
        let mut bad_slots = body.clone();
        bad_slots.accounts[0].slots.swap(0, 1);
        assert!(bad_slots
            .check(B256::ZERO, None, B256::repeat_byte(0xff))
            .is_err());

        // Zero slot value rejected
        let mut zero_slot = body.clone();
        zero_slot.accounts[0].slots[0].1 = U256::ZERO;
        assert!(zero_slot
            .check(B256::ZERO, None, B256::repeat_byte(0xff))
            .is_err());

        // Continuation past requested end rejected
        let mut past_end = body.clone();
        past_end.done = false;
        past_end.next_account = B256::repeat_byte(0x20);
        assert!(past_end
            .check(B256::ZERO, None, B256::repeat_byte(0x10))
            .is_err());

        // Unfinished storage on non-last account rejected
        let mut mid_unfinished = body.clone();
        mid_unfinished.done = false;
        mid_unfinished.accounts[0].slots_done = false;
        mid_unfinished.next_account = mid_unfinished.accounts[0].hash;
        mid_unfinished.next_slot = Some(B256::repeat_byte(0xff));
        assert!(mid_unfinished
            .check(B256::ZERO, None, B256::repeat_byte(0xff))
            .is_err());

        // Valid mid-account storage continuation
        let mut cont = body;
        cont.done = false;
        let last = cont.accounts.last_mut().unwrap();
        last.slots_done = false;
        cont.next_account = last.hash;
        cont.next_slot = Some(B256::repeat_byte(0xfe));
        assert!(cont
            .check(B256::ZERO, None, B256::repeat_byte(0xff))
            .is_ok());

        // Continuation that does not move forward rejected
        cont.next_slot = Some(cont.accounts.last().unwrap().slots.last().unwrap().0);
        assert!(cont
            .check(B256::ZERO, None, B256::repeat_byte(0xff))
            .is_err());
    }
}
