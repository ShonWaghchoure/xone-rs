//! Reader for the snapshot directory the execution side dumps (`<block>/<shard 0..255>/{eth_header,account,
//! storage,code}` plus a `.blake3` sidecar per file holding the blake3 as `0x` hex).
//!
//! Stream layout (db_snapshot.h): an 8-byte header `"MSGS"`, version (1 ungrouped, 2 grouped), kind
//! (0 header, 1 account, 2 storage, 3 code), group key shift, guard `0xff`; a stream without the magic is the
//! legacy form (no header, ungrouped). Records, scalars little-endian:
//! - account: RLP list `[address(20), incarnation, nonce, balance, code_hash?]` (code hash absent when empty);
//! - storage, ungrouped: `[account_offset u64][RLP list [slot, value]]`; grouped (v2):
//!   `[account_offset u64][payload_len u32][entries...]`, slot and value as compact (leading zeros stripped);
//!   `account_offset` counts from the first account record after the header;
//! - code: `[size u64][bytes]`; eth_header: the RLP block header.
//!
//! One shard is read at a time (about 100 MB at most), so memory stays bounded.

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::{Decodable, Header};
use std::path::{Path, PathBuf};

pub const SHARDS: u32 = 256;
const MAGIC: [u8; 4] = *b"MSGS";

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0}: blake3 does not match the sidecar")]
    Checksum(PathBuf),
    #[error("{0}: sidecar is not a 32-byte hex hash")]
    Sidecar(PathBuf),
    #[error("bad stream: {0}")]
    Stream(&'static str),
    #[error("rlp: {0}")]
    Rlp(#[from] alloy_rlp::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    EthHeader,
    Account,
    Storage,
    Code,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Self::EthHeader => 0,
            Self::Account => 1,
            Self::Storage => 2,
            Self::Code => 3,
        }
    }
}

/// Read a stream file, check it against its sidecar (an empty file has no sidecar check), return its bytes.
pub fn read_verified(path: &Path) -> Result<Vec<u8>, SnapshotError> {
    let io = |source| SnapshotError::Io {
        path: path.to_path_buf(),
        source,
    };
    let data = std::fs::read(path).map_err(io)?;
    if data.is_empty() {
        return Ok(data);
    }
    let mut side = path.as_os_str().to_owned();
    side.push(".blake3");
    let side = PathBuf::from(side);
    let text = std::fs::read_to_string(&side).map_err(|source| SnapshotError::Io {
        path: side.clone(),
        source,
    })?;
    let want = alloy_primitives::hex::decode(text.trim())
        .map_err(|_| SnapshotError::Sidecar(side.clone()))?;
    if want.as_slice() != blake3::hash(&data).as_bytes() {
        return Err(SnapshotError::Checksum(path.to_path_buf()));
    }
    Ok(data)
}

/// Check bytes already in memory against the sidecar text (`0x` hex blake3). Empty data needs no sidecar.
pub fn read_verified_bytes(data: Vec<u8>, sidecar: &[u8]) -> Result<Vec<u8>, SnapshotError> {
    if data.is_empty() {
        return Ok(data);
    }
    let text =
        std::str::from_utf8(sidecar).map_err(|_| SnapshotError::Stream("sidecar is not text"))?;
    let want = alloy_primitives::hex::decode(text.trim())
        .map_err(|_| SnapshotError::Stream("sidecar is not hex"))?;
    if want.as_slice() != blake3::hash(&data).as_bytes() {
        return Err(SnapshotError::Stream("blake3 does not match the sidecar"));
    }
    Ok(data)
}

/// Strip the stream header. Returns the records and the group key shift (0 = ungrouped).
pub fn strip_header(data: &[u8], kind: Kind) -> Result<(&[u8], u8), SnapshotError> {
    if data.len() < 8 || data[..4] != MAGIC {
        return Ok((data, 0)); // legacy stream: no header
    }
    if data[7] != 0xff {
        return Err(SnapshotError::Stream("guard byte"));
    }
    if data[5] != kind.code() {
        return Err(SnapshotError::Stream("stream kind"));
    }
    match data[4] {
        1 => Ok((&data[8..], 0)),
        2 if kind != Kind::Storage || data[6] != 0 => Ok((&data[8..], data[6])),
        _ => Err(SnapshotError::Stream("version")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub address: Address,
    pub incarnation: u64,
    pub nonce: u64,
    pub balance: U256,
    /// `None` when the account has no code.
    pub code_hash: Option<B256>,
}

/// Next account record: its offset from the first record, the decoded fields and the raw bytes as stored
/// (the raw bytes are the value the database keeps for the account).
pub struct AccountRec<'a> {
    pub offset: u64,
    pub account: Account,
    pub raw: &'a [u8],
}

pub fn accounts(records: &[u8]) -> impl Iterator<Item = Result<AccountRec<'_>, SnapshotError>> {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        if pos >= records.len() {
            return None;
        }
        let start = pos;
        let r = decode_account(&records[start..]).map(|(account, used)| {
            pos += used;
            AccountRec {
                offset: u64::try_from(start).unwrap_or(u64::MAX),
                account,
                raw: &records[start..start + used],
            }
        });
        if r.is_err() {
            pos = records.len();
        }
        Some(r)
    })
}

fn decode_account(buf: &[u8]) -> Result<(Account, usize), SnapshotError> {
    let mut b = buf;
    let h = Header::decode(&mut b)?;
    if !h.list || b.len() < h.payload_length {
        return Err(SnapshotError::Stream("account is not a list"));
    }
    let used = buf.len() - b.len() + h.payload_length;
    let mut p = &b[..h.payload_length];
    let address = Address::decode(&mut p)?;
    let incarnation = u64::decode(&mut p)?;
    let nonce = u64::decode(&mut p)?;
    let balance = U256::decode(&mut p)?;
    let code_hash = if p.is_empty() {
        None
    } else {
        Some(B256::decode(&mut p)?)
    };
    if !p.is_empty() {
        return Err(SnapshotError::Stream("account has trailing bytes"));
    }
    Ok((
        Account {
            address,
            incarnation,
            nonce,
            balance,
            code_hash,
        },
        used,
    ))
}

/// One storage slot, key and value as 32-byte big-endian words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub key: B256,
    pub value: B256,
}

fn word(b: &[u8]) -> Result<B256, SnapshotError> {
    if b.len() > 32 {
        return Err(SnapshotError::Stream("slot word longer than 32 bytes"));
    }
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(b);
    Ok(B256::from(w))
}

fn entry(buf: &mut &[u8]) -> Result<Slot, SnapshotError> {
    let h = Header::decode(buf)?;
    if !h.list || buf.len() < h.payload_length {
        return Err(SnapshotError::Stream("storage entry is not a list"));
    }
    let (mut p, rest) = buf.split_at(h.payload_length);
    *buf = rest;
    let key = Bytes::decode(&mut p)?;
    let value = Bytes::decode(&mut p)?;
    if !p.is_empty() {
        return Err(SnapshotError::Stream("storage entry has trailing bytes"));
    }
    Ok(Slot {
        key: word(&key)?,
        value: word(&value)?,
    })
}

/// Slots of one source storage leaf: the account (by offset into the account stream) and its slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub account_offset: u64,
    pub slots: Vec<Slot>,
}

/// Groups of a storage stream (header already stripped). Ungrouped records read as groups of one slot.
pub fn storage_groups(records: &[u8], shift: u8) -> Result<Vec<Group>, SnapshotError> {
    let mut b = records;
    let mut out = Vec::new();
    while !b.is_empty() {
        let (off, rest) = b
            .split_first_chunk::<8>()
            .ok_or(SnapshotError::Stream("short storage record"))?;
        let account_offset = u64::from_le_bytes(*off);
        b = rest;
        let mut slots = Vec::new();
        if shift == 0 {
            slots.push(entry(&mut b)?);
        } else {
            let (len, rest) = b
                .split_first_chunk::<4>()
                .ok_or(SnapshotError::Stream("short group header"))?;
            let len = usize::try_from(u32::from_le_bytes(*len))
                .map_err(|_| SnapshotError::Stream("group length"))?;
            if len == 0 || rest.len() < len {
                return Err(SnapshotError::Stream("group length"));
            }
            let (mut payload, rest) = rest.split_at(len);
            while !payload.is_empty() {
                slots.push(entry(&mut payload)?);
            }
            b = rest;
        }
        out.push(Group {
            account_offset,
            slots,
        });
    }
    Ok(out)
}

/// [`storage_groups`] over a reader, header included, holding one record at a time.
pub fn stream_storage(
    r: impl std::io::Read,
    mut f: impl FnMut(u64, Slot),
) -> Result<(), SnapshotError> {
    use std::io::{BufRead, Read};
    let io = |source| SnapshotError::Io {
        path: PathBuf::from("storage stream"),
        source,
    };
    let mut r = std::io::BufReader::with_capacity(1 << 20, r);
    let mut head = Vec::new();
    r.by_ref().take(8).read_to_end(&mut head).map_err(io)?;
    let (rest, shift) = strip_header(&head, Kind::Storage)?;
    // a legacy stream has no header: the bytes read are records
    let mut r = std::io::Cursor::new(rest.to_vec()).chain(r);
    let mut buf = Vec::new();
    while !r.fill_buf().map_err(io)?.is_empty() {
        let mut off = [0u8; 8];
        r.read_exact(&mut off).map_err(io)?;
        let off = u64::from_le_bytes(off);
        if shift == 0 {
            // one RLP list `[slot, value]`: a short list header carries its own length
            let mut first = [0u8; 1];
            r.read_exact(&mut first).map_err(io)?;
            let len = match first[0] {
                0xc0..=0xf7 => usize::from(first[0] - 0xc0),
                0xf8 => {
                    let mut l = [0u8; 1];
                    r.read_exact(&mut l).map_err(io)?;
                    buf.clear();
                    buf.extend_from_slice(&[0xf8, l[0]]);
                    usize::from(l[0])
                }
                _ => return Err(SnapshotError::Stream("storage entry is not a list")),
            };
            if first[0] != 0xf8 {
                buf.clear();
                buf.push(first[0]);
            }
            let at = buf.len();
            buf.resize(at + len, 0);
            r.read_exact(&mut buf[at..]).map_err(io)?;
            f(off, entry(&mut buf.as_slice())?);
        } else {
            let mut len = [0u8; 4];
            r.read_exact(&mut len).map_err(io)?;
            let len = u64::from(u32::from_le_bytes(len));
            buf.clear();
            r.by_ref().take(len).read_to_end(&mut buf).map_err(io)?;
            if len == 0 || u64::try_from(buf.len()).ok() != Some(len) {
                return Err(SnapshotError::Stream("group length"));
            }
            let mut p = buf.as_slice();
            while !p.is_empty() {
                f(off, entry(&mut p)?);
            }
        }
    }
    Ok(())
}

/// Code records `[size u64][bytes]`.
pub fn codes(records: &[u8]) -> Result<Vec<&[u8]>, SnapshotError> {
    let mut b = records;
    let mut out = Vec::new();
    while !b.is_empty() {
        let (n, rest) = b
            .split_first_chunk::<8>()
            .ok_or(SnapshotError::Stream("short code record"))?;
        let n = usize::try_from(u64::from_le_bytes(*n))
            .map_err(|_| SnapshotError::Stream("code length"))?;
        if rest.len() < n {
            return Err(SnapshotError::Stream("code length"));
        }
        out.push(&rest[..n]);
        b = &rest[n..];
    }
    Ok(out)
}

/// Directory of shard `n` under a snapshot root (`<root>/<n>`).
pub fn shard_dir(root: &Path, n: u32) -> PathBuf {
    root.join(n.to_string())
}

/// Read and verify the four streams of one shard.
pub struct Shard {
    pub eth_header: Vec<u8>,
    pub account: Vec<u8>,
    pub storage: Vec<u8>,
    pub code: Vec<u8>,
}

pub fn read_shard(root: &Path, n: u32) -> Result<Shard, SnapshotError> {
    let d = shard_dir(root, n);
    Ok(Shard {
        eth_header: read_verified(&d.join("eth_header"))?,
        account: read_verified(&d.join("account"))?,
        storage: read_verified(&d.join("storage"))?,
        code: read_verified(&d.join("code"))?,
    })
}
