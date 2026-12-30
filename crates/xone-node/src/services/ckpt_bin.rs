//! The compact binary form of a state checkpoint: `state/ckpt-<number>.bin`.
//!
//! Layout, all integers little endian: the magic `XCK` and a version byte (1); the fixed fields
//! (number, hash, signs_from, td as 32 big-endian bytes); then each list as a `u32` count followed
//! by its rows, a byte string as a `u32` length and its bytes; at the end the keccak256 of
//! everything before it. A reader refuses a wrong magic, an unknown version, a count that cannot
//! fit in the bytes left, a short or trailing byte, and a wrong digest, so a torn file is never
//! half read. Wide balances are the byte strings of [`Ckpt`] and pass unchanged.
//!
//! The file the node writes wraps that form: the magic `XCZ`, a version byte (1) and the gzip of the
//! form above ([`encode_file`]); [`read_file`] refuses any other first bytes. The inner digest still covers the content; the gzip stream adds
//! its own CRC. A reader inflates at most [`MAX_INFLATED`] bytes.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
};

use alloy_primitives::{keccak256, Address, Bytes, Keccak256, B256, U256};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};

use xone_state::FlatRead;

use super::store::Ckpt;

const MAGIC: [u8; 3] = *b"XCK";
pub const VERSION: u8 = 1;
const ZMAGIC: [u8; 3] = *b"XCZ";
/// The most bytes a checkpoint may inflate to: a bound against a hostile or damaged file.
pub const MAX_INFLATED: u64 = 1 << 34;

struct StreamW<W: Write> {
    out: W,
    hasher: Keccak256,
}

impl<W: Write> StreamW<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            hasher: Keccak256::new(),
        }
    }
    fn raw(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.hasher.update(b);
        self.out.write_all(b)
    }
    fn u32(&mut self, n: usize) -> std::io::Result<()> {
        self.raw(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes())
    }
    fn u64(&mut self, n: u64) -> std::io::Result<()> {
        self.raw(&n.to_le_bytes())
    }
    fn bytes(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.u32(b.len())?;
        self.raw(b)
    }
}

struct R<'a>(&'a [u8]);

type Res<T> = Result<T, &'static str>;

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Res<&'a [u8]> {
        if self.0.len() < n {
            return Err("short");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Res<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| "short")?,
        ))
    }
    fn u64(&mut self) -> Res<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| "short")?,
        ))
    }
    fn b256(&mut self) -> Res<B256> {
        Ok(B256::from_slice(self.take(32)?))
    }
    fn addr(&mut self) -> Res<Address> {
        Ok(Address::from_slice(self.take(20)?))
    }
    fn u256(&mut self) -> Res<U256> {
        Ok(U256::from_be_slice(self.take(32)?))
    }
    fn bytes(&mut self) -> Res<Bytes> {
        let n = self.u32()? as usize;
        Ok(Bytes::copy_from_slice(self.take(n)?))
    }
    /// A row count, refused when `min_row` bytes per row cannot fit in what is left.
    fn count(&mut self, min_row: usize) -> Res<usize> {
        let n = self.u32()? as usize;
        if n.checked_mul(min_row).is_none_or(|b| b > self.0.len()) {
            return Err("count");
        }
        Ok(n)
    }
}

fn account_row<W: Write>(
    w: &mut StreamW<W>,
    h: &B256,
    nonce: u64,
    bal: &[u8],
    code: &B256,
) -> std::io::Result<()> {
    w.raw(h.as_slice())?;
    w.u64(nonce)?;
    w.bytes(bal)?;
    w.raw(code.as_slice())
}

fn slot_row<W: Write>(w: &mut StreamW<W>, h: &B256, k: &B256, v: &U256) -> std::io::Result<()> {
    w.raw(h.as_slice())?;
    w.raw(k.as_slice())?;
    w.raw(&v.to_be_bytes::<32>())
}

/// `rows`, when given, is written as the hashed lists in place of those of `c`: straight from the
/// flat tables, with no list of them in memory. The count before each list takes a pass of its own.
fn write_body<W: Write>(
    w: &mut StreamW<W>,
    c: &Ckpt,
    rows: Option<&dyn FlatRead>,
) -> std::io::Result<()> {
    w.raw(&MAGIC)?;
    w.raw(&[VERSION])?;
    w.u64(c.number)?;
    w.raw(c.hash.as_slice())?;
    w.u64(c.signs_from)?;
    w.raw(&c.td.to_be_bytes::<32>())?;
    w.u32(c.accounts.len())?;
    for (a, nonce, bal, code) in &c.accounts {
        w.raw(a.as_slice())?;
        w.u64(*nonce)?;
        w.bytes(bal)?;
        w.raw(code.as_slice())?;
    }
    w.u32(c.storage.len())?;
    for (a, k, v) in &c.storage {
        w.raw(a.as_slice())?;
        w.raw(k.as_slice())?;
        w.raw(&v.to_be_bytes::<32>())?;
    }
    match rows {
        Some(flat) => {
            w.u32(flat.hashed_accounts().count())?;
            for (h, x) in flat.hashed_accounts() {
                account_row(w, &h, x.nonce, &x.balance.to_be_bytes(), &x.code_hash)?;
            }
            let slots = || {
                flat.hashed_accounts()
                    .flat_map(|(h, _)| flat.hashed_slots(h).map(move |(k, v)| (h, k, v)))
            };
            w.u32(slots().count())?;
            for (h, k, v) in slots() {
                slot_row(w, &h, &k, &v)?;
            }
        }
        None => {
            w.u32(c.haccounts.len())?;
            for (h, nonce, bal, code) in &c.haccounts {
                account_row(w, h, *nonce, bal, code)?;
            }
            w.u32(c.hstorage.len())?;
            for (h, k, v) in &c.hstorage {
                slot_row(w, h, k, v)?;
            }
        }
    }
    w.u32(c.codes.len())?;
    for (h, code) in &c.codes {
        w.raw(h.as_slice())?;
        w.bytes(code)?;
    }
    w.u32(c.signers.len())?;
    for a in &c.signers {
        w.raw(a.as_slice())?;
    }
    w.u32(c.recents.len())?;
    for (n, a) in &c.recents {
        w.u64(*n)?;
        w.raw(a.as_slice())?;
    }
    w.u32(c.signs.len())?;
    for (n, rows) in &c.signs {
        w.u64(*n)?;
        w.u32(rows.len())?;
        for (a, h, ok) in rows {
            w.raw(a.as_slice())?;
            w.raw(h.as_slice())?;
            w.raw(&[u8::from(*ok)])?;
        }
    }
    w.u32(c.gaps.len())?;
    for (n, list) in &c.gaps {
        w.u64(*n)?;
        w.u32(list.len())?;
        for a in list {
            w.raw(a.as_slice())?;
        }
    }
    Ok(())
}

pub fn encode(c: &Ckpt) -> Vec<u8> {
    let mut sw = StreamW::new(Vec::new());
    let _ = write_body(&mut sw, c, None);
    let digest = sw.hasher.finalize();
    let mut out = sw.out;
    out.extend_from_slice(digest.as_slice());
    out
}

/// Streams the file form (`XCZ`, version 1, then gzip of the `XCK` stream) into `out`.
pub fn write_file(c: &Ckpt, out: impl Write) -> std::io::Result<()> {
    write_file_of(c, None, out)
}

/// [`write_file`] with the hashed rows read from `rows` as they are written. The bytes are those
/// of a `c` that holds [`Ckpt::of_flat`]'s rows.
pub fn write_file_of(
    c: &Ckpt,
    rows: Option<&dyn FlatRead>,
    mut out: impl Write,
) -> std::io::Result<()> {
    out.write_all(&[ZMAGIC[0], ZMAGIC[1], ZMAGIC[2], 1])?;
    let mut z = GzEncoder::new(out, Compression::fast());
    let mut sw = StreamW::new(&mut z);
    write_body(&mut sw, c, rows)?;
    let digest = sw.hasher.finalize();
    z.write_all(digest.as_slice())?;
    let mut out = z.finish()?;
    out.flush()
}

/// The file form: `XCZ`, version 1, then the gzip of [`encode`].
pub fn encode_file(c: &Ckpt) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = write_file(c, &mut out);
    out
}

/// Reads a checkpoint file from a stream without buffering the compressed file separately.
pub fn read_file(mut r: impl Read) -> Res<Ckpt> {
    let mut head = [0u8; 4];
    let mut filled = 0usize;
    while filled < head.len() {
        match r.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return Err("io"),
        }
    }
    if filled == 4 && head[..3] == ZMAGIC {
        if head[3] != 1 {
            return Err("unknown version");
        }
        let mut inner = Vec::new();
        GzDecoder::new(r)
            .take(MAX_INFLATED + 1)
            .read_to_end(&mut inner)
            .map_err(|_| "gzip")?;
        if inner.len() as u64 > MAX_INFLATED {
            return Err("too large");
        }
        return decode(&inner);
    }
    Err("not a checkpoint")
}

/// Whether `r` is a whole checkpoint file (magic, version, gzip CRC, digest) of block `number`
/// with `hash`, read in chunks: what [`read_file`] checks, without holding the rows.
pub fn verify_file(mut r: impl Read, number: u64, hash: B256) -> bool {
    let mut head = [0u8; 4];
    if r.read_exact(&mut head).is_err() || head != [ZMAGIC[0], ZMAGIC[1], ZMAGIC[2], 1] {
        return false;
    }
    let mut z = GzDecoder::new(r).take(MAX_INFLATED);
    // magic, version, number, hash
    let mut fixed = [0u8; 4 + 8 + 32];
    if z.read_exact(&mut fixed).is_err()
        || fixed[..3] != MAGIC
        || fixed[3] != VERSION
        || fixed[4..12] != number.to_le_bytes()
        || fixed[12..] != hash.0
    {
        return false;
    }
    let mut hasher = Keccak256::new();
    hasher.update(fixed);
    // the last 32 bytes read are held back: at the end they are the digest
    let mut buf = vec![0u8; 1 << 16];
    let mut held = 0;
    loop {
        match z.read(&mut buf[held..]) {
            Ok(0) => break,
            Ok(n) => {
                let have = held + n;
                held = have.min(32);
                hasher.update(&buf[..have - held]);
                buf.copy_within(have - held..have, 0);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    held == 32 && hasher.finalize()[..] == buf[..32]
}

pub fn decode(b: &[u8]) -> Res<Ckpt> {
    if b.len() < MAGIC.len() + 1 + 32 || b[..3] != MAGIC {
        return Err("not a checkpoint");
    }
    if b[3] != VERSION {
        return Err("unknown version");
    }
    let (body, digest) = b.split_at(b.len() - 32);
    if keccak256(body).as_slice() != digest {
        return Err("digest");
    }
    let mut r = R(&body[4..]);
    let number = r.u64()?;
    let hash = r.b256()?;
    let signs_from = r.u64()?;
    let td = r.u256()?;
    let mut accounts = Vec::new();
    for _ in 0..r.count(20 + 8 + 4 + 32)? {
        accounts.push((r.addr()?, r.u64()?, r.bytes()?, r.b256()?));
    }
    let mut storage = Vec::new();
    for _ in 0..r.count(84)? {
        storage.push((r.addr()?, r.b256()?, r.u256()?));
    }
    let mut haccounts = Vec::new();
    for _ in 0..r.count(32 + 8 + 4 + 32)? {
        haccounts.push((r.b256()?, r.u64()?, r.bytes()?, r.b256()?));
    }
    let mut hstorage = Vec::new();
    for _ in 0..r.count(96)? {
        hstorage.push((r.b256()?, r.b256()?, r.u256()?));
    }
    let mut codes = BTreeMap::new();
    for _ in 0..r.count(36)? {
        codes.insert(r.b256()?, r.bytes()?);
    }
    let mut signers = Vec::new();
    for _ in 0..r.count(20)? {
        signers.push(r.addr()?);
    }
    let mut recents = BTreeMap::new();
    for _ in 0..r.count(28)? {
        recents.insert(r.u64()?, r.addr()?);
    }
    let mut signs = BTreeMap::new();
    for _ in 0..r.count(12)? {
        let n = r.u64()?;
        let mut rows = Vec::new();
        for _ in 0..r.count(53)? {
            let (a, h) = (r.addr()?, r.b256()?);
            let ok = match r.take(1)?[0] {
                0 => false,
                1 => true,
                _ => return Err("bool"),
            };
            rows.push((a, h, ok));
        }
        signs.insert(n, rows);
    }
    let mut gaps = Vec::new();
    for _ in 0..r.count(12)? {
        let n = r.u64()?;
        let mut list = Vec::new();
        for _ in 0..r.count(20)? {
            list.push(r.addr()?);
        }
        gaps.push((n, list));
    }
    if !r.0.is_empty() {
        return Err("trailing bytes");
    }
    Ok(Ckpt {
        number,
        hash,
        accounts,
        storage,
        haccounts,
        hstorage,
        codes,
        signers,
        recents,
        signs,
        gaps,
        signs_from,
        td,
    })
}
