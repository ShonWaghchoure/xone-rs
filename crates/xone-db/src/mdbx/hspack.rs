//! Unique-key packed multi-slot bucket codec and cursor operations for `HashedStorages`
//! (schema 11+, `_HashedStoragesLayout = "packed"`).
//!
//! Physical key: `keccak(address) (32) || first_slot_hash (32)` (64 bytes).
//! Physical value:
//! - single-slot (`len <= 32`): raw storage value bytes (`1..=32`).
//! - packed bucket (`len > 32`, `<= 1956`): `flags (1) || count (1, 2..=64) ||
//!   (count - 1) * (32 - prefix_len) sorted slot hash suffixes || raw or Zstd-compressed
//!   (lens[count] || values)`.
//!
//! Keeping `HashedStorages` as a unique-key table keeps MDBX branch separator keys at 64 bytes
//! (~54-way fanout, < 2% branch overhead) while packing up to 64 slots into each inline <= 1956 B
//! leaf value (two buckets per 4 KiB leaf page, zero overflow pages).
use super::{prefix_end, Table, Transaction, TransactionKind, WriteFlags, R};
use libmdbx::{WriteMap, RW};
use std::borrow::Cow;
use std::cell::RefCell;

pub(crate) const SLOT: usize = 32;
pub(crate) const KEY_LEN: usize = SLOT * 2;
/// Maximum byte length of a single-slot value (Ethereum/XDC U256).
/// Any value strictly longer than this is a packed multi-slot bucket.
const MAX_SINGLE_VAL_LEN: usize = 32;
/// Maximum slots packed into a single bucket value.
const MAX_BUCKET_SLOTS: usize = 64;
/// Maximum encoded value size for a packed bucket.
/// With a 64-byte key + 10-byte MDBX node framing, 64 + 1956 + 10 = 2030 B, so two buckets fit
/// on a single 4096-byte leaf page (4060 / 4076 B) with zero overflow pages.
const MAX_BUCKET_VAL_BYTES: usize = 1956;
const BUCKET_FLAG_ZSTD: u8 = 0x01;
const BUCKET_ZSTD_LEVEL: i32 = 3;
const MAX_UNCOMPRESSED_VALS: usize = MAX_BUCKET_SLOTS * (1 + 32);

thread_local! {
    /// One zstd compressor per thread. Packed bucket encodes reuse it instead of building a
    /// context for every bucket.
    static ZSTD_CCTX: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    /// One zstd decompressor per thread, reused across packed bucket reads.
    static ZSTD_DCTX: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static ZSTD_CCTX_CREATES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ZSTD_DCTX_CREATES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Compresses packed bucket values with the thread-local compressor. `None` means the caller
/// stores the uncompressed bytes, matching the previous `zstd::bulk::compress` fallback.
fn compress_bucket_vals(raw_vals: &[u8]) -> Option<Vec<u8>> {
    ZSTD_CCTX.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = zstd::bulk::Compressor::new(BUCKET_ZSTD_LEVEL).ok();
            #[cfg(test)]
            if slot.is_some() {
                ZSTD_CCTX_CREATES.with(|n| n.set(n.get() + 1));
            }
        }
        slot.as_mut().and_then(|c| c.compress(raw_vals).ok())
    })
}

/// Decompresses packed bucket values with the thread-local decompressor.
fn decompress_bucket_vals(payload: &[u8]) -> R<Vec<u8>> {
    ZSTD_DCTX.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = zstd::bulk::Decompressor::new().ok();
            #[cfg(test)]
            if slot.is_some() {
                ZSTD_DCTX_CREATES.with(|n| n.set(n.get() + 1));
            }
        }
        let Some(d) = slot.as_mut() else {
            return Err(libmdbx::Error::Corrupted.into());
        };
        d.decompress(payload, MAX_UNCOMPRESSED_VALS)
            .map_err(|_| libmdbx::Error::Corrupted.into())
    })
}

#[inline]
pub(super) fn is_bucket(val: &[u8]) -> bool {
    val.len() > MAX_SINGLE_VAL_LEN
}

struct BucketMeta<'a> {
    first: &'a [u8],
    count: usize,
    prefix_len: usize,
    suf_len: usize,
    is_zstd: bool,
    suffixes: &'a [u8],
    vals_payload: &'a [u8],
}

fn parse_bucket<'a>(first_hash: &'a [u8], val: &'a [u8]) -> Option<BucketMeta<'a>> {
    if first_hash.len() != SLOT || !is_bucket(val) || val.len() < 2 {
        return None;
    }
    let flags = val[0];
    if flags & 0xc0 != 0 {
        return None;
    }
    let is_zstd = (flags & BUCKET_FLAG_ZSTD) != 0;
    let prefix_len = usize::from((flags >> 1) & 0x1f);
    let count = usize::from(val[1]);
    if !(2..=MAX_BUCKET_SLOTS).contains(&count) {
        return None;
    }
    let suf_len = SLOT - prefix_len;
    let hashes_end = 2usize.checked_add((count - 1).checked_mul(suf_len)?)?;
    if hashes_end > val.len() {
        return None;
    }
    Some(BucketMeta {
        first: first_hash,
        count,
        prefix_len,
        suf_len,
        is_zstd,
        suffixes: &val[2..hashes_end],
        vals_payload: &val[hashes_end..],
    })
}

fn row_last_hash(first_hash: &[u8], val: &[u8]) -> Option<[u8; SLOT]> {
    if first_hash.len() != SLOT {
        return None;
    }
    if !is_bucket(val) {
        let mut h = [0u8; SLOT];
        h.copy_from_slice(first_hash);
        return Some(h);
    }
    let m = parse_bucket(first_hash, val)?;
    let mut h = [0u8; SLOT];
    h[..m.prefix_len].copy_from_slice(&m.first[..m.prefix_len]);
    let last_off = (m.count - 2) * m.suf_len;
    h[m.prefix_len..].copy_from_slice(&m.suffixes[last_off..last_off + m.suf_len]);
    Some(h)
}

/// Binary-searches `hs` inside a packed bucket without decompressing values.
fn bucket_find_slot(m: &BucketMeta<'_>, hs: &[u8]) -> Option<usize> {
    if hs.len() != SLOT {
        return None;
    }
    match hs.cmp(m.first) {
        std::cmp::Ordering::Less => return None,
        std::cmp::Ordering::Equal => return Some(0),
        std::cmp::Ordering::Greater => {}
    }
    if hs[..m.prefix_len] != m.first[..m.prefix_len] {
        return None;
    }
    let target = &hs[m.prefix_len..];
    let n = m.count - 1;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * m.suf_len;
        let cand = &m.suffixes[off..off + m.suf_len];
        match cand.cmp(target) {
            std::cmp::Ordering::Equal => return Some(mid + 1),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

fn decompress_vals<'a>(m: &BucketMeta<'a>) -> R<Cow<'a, [u8]>> {
    if !m.is_zstd {
        return Ok(Cow::Borrowed(m.vals_payload));
    }
    let raw = decompress_bucket_vals(m.vals_payload)?;
    Ok(Cow::Owned(raw))
}

fn bucket_get_val(m: &BucketMeta<'_>, idx: usize) -> R<Vec<u8>> {
    if idx >= m.count {
        return Err(libmdbx::Error::Corrupted.into());
    }
    let raw = decompress_vals(m)?;
    if raw.len() < m.count {
        return Err(libmdbx::Error::Corrupted.into());
    }
    let lens = &raw[..m.count];
    let mut off = m.count;
    for &l in &lens[..idx] {
        off += usize::from(l);
    }
    let end = off + usize::from(lens[idx]);
    if end > raw.len() {
        return Err(libmdbx::Error::Corrupted.into());
    }
    Ok(raw[off..end].to_vec())
}

fn decode_bucket(first_hash: &[u8], val: &[u8]) -> R<Vec<([u8; SLOT], Vec<u8>)>> {
    let m = parse_bucket(first_hash, val).ok_or(libmdbx::Error::Corrupted)?;
    let raw = decompress_vals(&m)?;
    if raw.len() < m.count {
        return Err(libmdbx::Error::Corrupted.into());
    }
    let lens = &raw[..m.count];
    let mut off = m.count;
    let mut out = Vec::with_capacity(m.count);

    let mut h0 = [0u8; SLOT];
    h0.copy_from_slice(m.first);
    let l0 = usize::from(lens[0]);
    if off + l0 > raw.len() {
        return Err(libmdbx::Error::Corrupted.into());
    }
    out.push((h0, raw[off..off + l0].to_vec()));
    off += l0;

    for (i, &len_byte) in lens.iter().enumerate().take(m.count).skip(1) {
        let mut h = [0u8; SLOT];
        h[..m.prefix_len].copy_from_slice(&m.first[..m.prefix_len]);
        let soff = (i - 1) * m.suf_len;
        h[m.prefix_len..].copy_from_slice(&m.suffixes[soff..soff + m.suf_len]);
        let li = usize::from(len_byte);
        if off + li > raw.len() {
            return Err(libmdbx::Error::Corrupted.into());
        }
        out.push((h, raw[off..off + li].to_vec()));
        off += li;
    }
    Ok(out)
}

fn common_prefix_len(a: &[u8; SLOT], b: &[u8; SLOT]) -> usize {
    let mut i = 0;
    while i < SLOT - 1 && a[i] == b[i] {
        i += 1;
    }
    i
}

/// Encodes `2..=MAX_BUCKET_SLOTS` strictly sorted slots into a bucket value guaranteed `> 32 B`.
fn encode_bucket_val(slots: &[([u8; SLOT], Vec<u8>)]) -> Vec<u8> {
    debug_assert!((2..=MAX_BUCKET_SLOTS).contains(&slots.len()));
    let count = slots.len();
    let prefix_len = common_prefix_len(&slots[0].0, &slots[count - 1].0);
    let suf_len = SLOT - prefix_len;

    let total_val_bytes: usize = slots.iter().map(|(_, v)| v.len()).sum();
    let mut raw_vals = Vec::with_capacity(count + total_val_bytes);
    for (_, v) in slots {
        debug_assert!(v.len() <= MAX_SINGLE_VAL_LEN);
        raw_vals.push(v.len() as u8);
    }
    for (_, v) in slots {
        raw_vals.extend_from_slice(v);
    }

    let comp = compress_bucket_vals(&raw_vals);
    let (use_zstd, vals_slice): (bool, &[u8]) = match comp.as_deref() {
        Some(c) if c.len() < raw_vals.len() => (true, c),
        _ => (false, &raw_vals),
    };

    let encoded_len = 2 + (count - 1) * suf_len + vals_slice.len();
    if encoded_len > MAX_SINGLE_VAL_LEN {
        let mut out = Vec::with_capacity(encoded_len);
        out.push(((prefix_len as u8) << 1) | u8::from(use_zstd));
        out.push(count as u8);
        for (h, _) in &slots[1..] {
            out.extend_from_slice(&h[prefix_len..]);
        }
        out.extend_from_slice(vals_slice);
        return out;
    }

    // Degenerate 2-slot case with long shared hash prefix: drop prefix coding & zstd so the
    // value stays strictly longer than MAX_SINGLE_VAL_LEN (2 + 32 + 2 = 36 > 32).
    let mut out = Vec::with_capacity(2 + (count - 1) * SLOT + raw_vals.len());
    out.push(0);
    out.push(count as u8);
    for (h, _) in &slots[1..] {
        out.extend_from_slice(h);
    }
    out.extend_from_slice(&raw_vals);
    out
}

/// Encodes the longest prefix of `slots` (up to `MAX_BUCKET_SLOTS`) that fits in
/// `MAX_BUCKET_VAL_BYTES`. Returns `(consumed_count, (first_slot_hash, encoded_value))`.
fn encode_one_prefix(slots: &[([u8; SLOT], Vec<u8>)]) -> (usize, ([u8; SLOT], Vec<u8>)) {
    debug_assert!(!slots.is_empty());
    if slots.len() == 1 || slots[0].1.len() > MAX_SINGLE_VAL_LEN {
        return (1, (slots[0].0, slots[0].1.clone()));
    }
    let mut take = slots.len().min(MAX_BUCKET_SLOTS);
    if let Some(pos) = slots[..take]
        .iter()
        .position(|(_, v)| v.len() > MAX_SINGLE_VAL_LEN)
    {
        take = pos;
        if take == 1 {
            return (1, (slots[0].0, slots[0].1.clone()));
        }
    }
    let enc = encode_bucket_val(&slots[..take]);
    if enc.len() <= MAX_BUCKET_VAL_BYTES {
        return (take, (slots[0].0, enc));
    }
    let (mut lo, mut hi) = (2usize, take);
    let mut best_take = 1usize;
    let mut best_enc: Option<Vec<u8>> = None;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let cand = encode_bucket_val(&slots[..mid]);
        if cand.len() <= MAX_BUCKET_VAL_BYTES {
            best_take = mid;
            best_enc = Some(cand);
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    match best_enc {
        Some(b) => (best_take, (slots[0].0, b)),
        None => (1, (slots[0].0, slots[0].1.clone())),
    }
}

/// Encodes strictly sorted slots of one account into `(first_slot_hash, value)` rows.
fn encode_rows_bounded(slots: &[([u8; SLOT], Vec<u8>)]) -> Vec<([u8; SLOT], Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < slots.len() {
        let rem = slots.len() - at;
        if rem == 1 || slots[at].1.len() > MAX_SINGLE_VAL_LEN {
            out.push((slots[at].0, slots[at].1.clone()));
            at += 1;
            continue;
        }
        let mut take = rem.min(MAX_BUCKET_SLOTS);
        if let Some(pos) = slots[at..at + take]
            .iter()
            .position(|(_, v)| v.len() > MAX_SINGLE_VAL_LEN)
        {
            take = pos;
            if take == 1 {
                out.push((slots[at].0, slots[at].1.clone()));
                at += 1;
                continue;
            }
        }
        let enc = encode_bucket_val(&slots[at..at + take]);
        if enc.len() <= MAX_BUCKET_VAL_BYTES {
            out.push((slots[at].0, enc));
            at += take;
            continue;
        }
        let (mut lo, mut hi) = (2usize, take);
        let mut best_take = 1usize;
        let mut best_enc: Option<Vec<u8>> = None;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let cand = encode_bucket_val(&slots[at..at + mid]);
            if cand.len() <= MAX_BUCKET_VAL_BYTES {
                best_take = mid;
                best_enc = Some(cand);
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        match best_enc {
            Some(b) => {
                out.push((slots[at].0, b));
                at += best_take;
            }
            None => {
                out.push((slots[at].0, slots[at].1.clone()));
                at += 1;
            }
        }
    }
    out
}

fn make_key(ha: &[u8], hs: &[u8]) -> [u8; KEY_LEN] {
    let mut k = [0u8; KEY_LEN];
    k[..SLOT].copy_from_slice(ha);
    k[SLOT..].copy_from_slice(hs);
    k
}

pub(crate) fn holds(key: &[u8]) -> bool {
    key.len() == KEY_LEN
}

pub(crate) fn logical_entries<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
) -> R<usize> {
    let mut cur = tx.cursor(tb)?;
    let mut total = 0usize;
    let mut row = cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
    while let Some((_, v)) = row {
        if is_bucket(&v) {
            total += usize::from(v[1]);
        } else {
            total += 1;
        }
        row = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
    }
    Ok(total)
}

/// Reads one slot of a packed row held by a sorted reader, keeping decompressed values while
/// consecutive slots come from the same row.
pub(super) fn read_cached<X>(
    row_key: &[u8],
    row_val: &[u8],
    key: &[u8],
    cache: &mut Option<(bool, Vec<u8>)>,
    upper: bool,
    f: impl FnOnce(&[u8]) -> X,
) -> R<Option<X>> {
    let m = parse_bucket(&row_key[SLOT..], row_val).ok_or(libmdbx::Error::Corrupted)?;
    let Some(idx) = bucket_find_slot(&m, &key[SLOT..]) else {
        return Ok(None);
    };
    if !m.is_zstd {
        let val = bucket_get_val(&m, idx)?;
        return Ok(Some(f(&val)));
    }
    if !cache.as_ref().is_some_and(|(at, _)| *at == upper) {
        let raw = decompress_vals(&m)?.into_owned();
        *cache = Some((upper, raw));
    }
    let raw = &cache.as_ref().expect("decompressed bucket").1;
    if idx >= m.count || raw.len() < m.count {
        return Err(libmdbx::Error::Corrupted.into());
    }
    let lens = &raw[..m.count];
    let off = m.count + lens[..idx].iter().map(|&l| usize::from(l)).sum::<usize>();
    let end = off + usize::from(lens[idx]);
    if end > raw.len() {
        return Err(libmdbx::Error::Corrupted.into());
    }
    Ok(Some(f(&raw[off..end])))
}

pub(crate) fn get_val<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    key: &[u8],
) -> R<Option<Vec<u8>>> {
    get_with(tx, tb, key, |v| v.to_vec())
}

pub(crate) fn get_with<K, X>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    key: &[u8],
    f: impl FnOnce(&[u8]) -> X,
) -> R<Option<X>>
where
    K: TransactionKind,
{
    if key.len() != KEY_LEN {
        return Ok(None);
    }
    let ha = &key[..SLOT];
    let hs = &key[SLOT..];
    let mut cur = tx.cursor(tb)?;
    match cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(key)? {
        Some((k, v)) if k.as_ref() == key => {
            if !is_bucket(&v) {
                return Ok(Some(f(&v)));
            }
            let m = parse_bucket(hs, &v).ok_or(libmdbx::Error::Corrupted)?;
            let val = bucket_get_val(&m, 0)?;
            Ok(Some(f(&val)))
        }
        Some(_) => {
            if let Some((pk, pv)) = cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                if pk.len() == KEY_LEN && &pk[..SLOT] == ha && is_bucket(&pv) {
                    let m = parse_bucket(&pk[SLOT..], &pv).ok_or(libmdbx::Error::Corrupted)?;
                    if let Some(idx) = bucket_find_slot(&m, hs) {
                        let val = bucket_get_val(&m, idx)?;
                        return Ok(Some(f(&val)));
                    }
                }
            }
            Ok(None)
        }
        None => {
            if let Some((pk, pv)) = cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                if pk.len() == KEY_LEN && &pk[..SLOT] == ha && is_bucket(&pv) {
                    let m = parse_bucket(&pk[SLOT..], &pv).ok_or(libmdbx::Error::Corrupted)?;
                    if let Some(idx) = bucket_find_slot(&m, hs) {
                        let val = bucket_get_val(&m, idx)?;
                        return Ok(Some(f(&val)));
                    }
                }
            }
            Ok(None)
        }
    }
}

pub(crate) fn range_limit<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    from: &[u8],
    to: Option<&[u8]>,
    limit: usize,
) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut cur = tx.cursor(tb)?;
    type Row<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);
    let mut at: Option<Row<'_>> = if from.is_empty() {
        cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
    } else {
        match cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from)? {
            Some((k, v)) => {
                if from.len() > SLOT && k.as_ref() != from {
                    let ha = &from[..SLOT];
                    if let Some((pk, pv)) = cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                        if pk.len() == KEY_LEN && &pk[..SLOT] == ha && is_bucket(&pv) {
                            Some((pk, pv))
                        } else {
                            cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
                        }
                    } else {
                        cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from)?
                    }
                } else {
                    Some((k, v))
                }
            }
            None => {
                if from.len() > SLOT {
                    let ha = &from[..SLOT];
                    if let Some((pk, pv)) = cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                        if pk.len() == KEY_LEN && &pk[..SLOT] == ha && is_bucket(&pv) {
                            Some((pk, pv))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        }
    };

    let mut out = Vec::new();
    while let Some((k, v)) = at {
        if k.len() != KEY_LEN {
            at = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
            continue;
        }
        if !is_bucket(&v) {
            if to.is_some_and(|to| k.as_ref() >= to) {
                break;
            }
            if k.as_ref() >= from {
                out.push((k.into_owned(), v.into_owned()));
                if out.len() >= limit {
                    break;
                }
            }
        } else {
            let ha = &k[..SLOT];
            let slots = decode_bucket(&k[SLOT..], &v)?;
            for (hs, val) in slots {
                let full_k = make_key(ha, &hs);
                if to.is_some_and(|to| full_k.as_slice() >= to) {
                    return Ok(out);
                }
                if full_k.as_slice() >= from {
                    out.push((full_k.to_vec(), val));
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
            }
        }
        at = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
    }
    Ok(out)
}

pub(crate) fn first<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
) -> R<Option<(Vec<u8>, Vec<u8>)>> {
    Ok(range_limit(tx, tb, &[], None, 1)?.into_iter().next())
}

pub(crate) fn last<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
) -> R<Option<(Vec<u8>, Vec<u8>)>> {
    let mut cur = tx.cursor(tb)?;
    let Some((k, v)) = cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? else {
        return Ok(None);
    };
    if k.len() != KEY_LEN {
        return Ok(None);
    }
    if !is_bucket(&v) {
        return Ok(Some((k.into_owned(), v.into_owned())));
    }
    let slots = decode_bucket(&k[SLOT..], &v)?;
    let Some((hs, val)) = slots.into_iter().last() else {
        return Ok(None);
    };
    Ok(Some((make_key(&k[..SLOT], &hs).to_vec(), val)))
}

pub(crate) fn put(
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    key: &[u8],
    val: &[u8],
) -> R<()> {
    put_new(tx, tb, key, val).map(|_| ())
}

/// [`put`], and whether the logical slot was not stored before this write.
fn put_new(tx: &Transaction<'_, RW, WriteMap>, tb: &Table<'_>, key: &[u8], val: &[u8]) -> R<bool> {
    if key.len() != KEY_LEN {
        return Err(libmdbx::Error::Corrupted.into());
    }
    // a logical slot value is at most 32 bytes; a longer one would be read back as a bucket
    if val.len() > MAX_SINGLE_VAL_LEN {
        return Err(libmdbx::Error::Corrupted.into());
    }
    let ha = &key[..SLOT];
    let hs = &key[SLOT..];
    let mut hs_arr = [0u8; SLOT];
    hs_arr.copy_from_slice(hs);

    let mut cur = tx.cursor(tb)?;
    match cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(key)? {
        Some((k, v)) if k.as_ref() == key => {
            if !is_bucket(&v) {
                drop(cur);
                tx.put(tb, key, val, WriteFlags::UPSERT)?;
                return Ok(false);
            }
            let mut slots = decode_bucket(hs, &v)?;
            slots[0].1 = val.to_vec();
            cur.del(WriteFlags::empty())?;
            drop(cur);
            for (fh, bv) in encode_rows_bounded(&slots) {
                tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
            }
            return Ok(false);
        }
        Some(_) => {
            if let Some((pk, pv)) = cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                if pk.len() == KEY_LEN
                    && &pk[..SLOT] == ha
                    && is_bucket(&pv)
                    && row_last_hash(&pk[SLOT..], &pv).is_some_and(|lh| hs_arr <= lh)
                {
                    let mut slots = decode_bucket(&pk[SLOT..], &pv)?;
                    let existed = match slots.binary_search_by_key(&hs_arr, |(h, _)| *h) {
                        Ok(i) => {
                            slots[i].1 = val.to_vec();
                            true
                        }
                        Err(i) => {
                            slots.insert(i, (hs_arr, val.to_vec()));
                            false
                        }
                    };
                    cur.del(WriteFlags::empty())?;
                    drop(cur);
                    for (fh, bv) in encode_rows_bounded(&slots) {
                        tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
                    }
                    return Ok(!existed);
                }
            }
        }
        None => {
            if let Some((pk, pv)) = cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                if pk.len() == KEY_LEN
                    && &pk[..SLOT] == ha
                    && is_bucket(&pv)
                    && row_last_hash(&pk[SLOT..], &pv).is_some_and(|lh| hs_arr <= lh)
                {
                    let mut slots = decode_bucket(&pk[SLOT..], &pv)?;
                    let existed = match slots.binary_search_by_key(&hs_arr, |(h, _)| *h) {
                        Ok(i) => {
                            slots[i].1 = val.to_vec();
                            true
                        }
                        Err(i) => {
                            slots.insert(i, (hs_arr, val.to_vec()));
                            false
                        }
                    };
                    cur.del(WriteFlags::empty())?;
                    drop(cur);
                    for (fh, bv) in encode_rows_bounded(&slots) {
                        tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
                    }
                    return Ok(!existed);
                }
            }
        }
    }
    drop(cur);
    tx.put(tb, key, val, WriteFlags::UPSERT)?;
    Ok(true)
}

fn row_slots(first_hash: &[u8], val: &[u8]) -> R<Vec<([u8; SLOT], Vec<u8>)>> {
    if !is_bucket(val) {
        if first_hash.len() != SLOT {
            return Err(libmdbx::Error::Corrupted.into());
        }
        let mut h = [0u8; SLOT];
        h.copy_from_slice(first_hash);
        return Ok(vec![(h, val.to_vec())]);
    }
    decode_bucket(first_hash, val)
}

/// Physical rows of `ha` whose slot span intersects the inclusive slot range `[first, last]`.
fn overlapping_rows(
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    ha: &[u8; SLOT],
    first: &[u8; SLOT],
    last: &[u8; SLOT],
) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
    let start = make_key(ha, first);
    let mut cur = tx.cursor(tb)?;
    type Row<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);
    let mut at: Option<Row<'_>> = match cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&start)? {
        Some((k, v)) if k.as_ref() == start.as_slice() => Some((k, v)),
        Some(_) | None => {
            let prev = if cur
                .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&start)?
                .is_some()
            {
                cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            } else {
                cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            };
            let use_prev = if let Some((pk, pv)) = prev.as_ref() {
                pk.len() == KEY_LEN
                    && &pk[..SLOT] == ha.as_slice()
                    && is_bucket(pv)
                    && row_last_hash(&pk[SLOT..], pv).is_some_and(|lh| lh >= *first)
            } else {
                false
            };
            if use_prev {
                prev
            } else {
                cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&start)?
            }
        }
    };
    let mut out = Vec::new();
    while let Some((k, v)) = at {
        if k.len() != KEY_LEN || &k[..SLOT] != ha.as_slice() {
            break;
        }
        if k[SLOT..] > last[..] {
            break;
        }
        out.push((k.into_owned(), v.into_owned()));
        at = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
    }
    Ok(out)
}

thread_local! {
    /// Stored `HashedStorages` rows the non-append merge deleted to rewrite them, on this thread.
    pub(crate) static MERGED_ROW_REWRITES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Cursor walk over the stored rows of one account, moving forward only, used to find runs of
/// written slots that an unchanged stored row separates.
struct AccountRows<'c, 't> {
    cur: &'c mut libmdbx::Cursor<'t, RW>,
    ha: [u8; SLOT],
    /// The row the cursor is on, if it is a row of this account.
    at: Option<(Vec<u8>, Vec<u8>)>,
    started: bool,
}

impl AccountRows<'_, '_> {
    /// Moves to the first row of the account at or after slot `a`, or stays on a later row the
    /// walk already reached.
    fn seek_from(&mut self, a: &[u8; SLOT]) -> R<()> {
        let start = make_key(&self.ha, a);
        let behind = match &self.at {
            Some((k, _)) => k.as_slice() < start.as_slice(),
            None => !self.started,
        };
        if !self.started || behind {
            self.started = true;
            self.at = self
                .cur
                .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&start)?
                .map(|(k, v)| (k.into_owned(), v.into_owned()));
        }
        if let Some((k, _)) = &self.at {
            if k.len() != KEY_LEN || k[..SLOT] != self.ha[..] {
                self.at = None;
            }
        }
        Ok(())
    }

    fn advance(&mut self) -> R<()> {
        self.at = self
            .cur
            .next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            .map(|(k, v)| (k.into_owned(), v.into_owned()));
        if let Some((k, _)) = &self.at {
            if k.len() != KEY_LEN || k[..SLOT] != self.ha[..] {
                self.at = None;
            }
        }
        Ok(())
    }

    /// Whether a stored row of the account lies strictly between the slots `a` and `b` (`a < b`)
    /// and holds neither of them. Such a row is not changed by a write of `a` or `b`, so a merge
    /// of the two must not load it or pack across it. The walk never moves back before `a`.
    fn between(&mut self, a: &[u8; SLOT], b: &[u8; SLOT]) -> R<bool> {
        self.seek_from(a)?;
        if let Some((k, _)) = &self.at {
            if k[SLOT..] == a[..] {
                // a row starts at `a`; the next row of the account is the candidate
                self.advance()?;
            }
        }
        let Some((k, v)) = &self.at else {
            return Ok(false);
        };
        // `k` starts after `a`. It lies between `a` and `b` when it starts before `b` and ends
        // before `b`; if it holds `b`, it is the row of `b`, not a row between.
        if k[SLOT..] >= b[..] {
            return Ok(false);
        }
        let last = row_last_hash(&k[SLOT..], v).ok_or(libmdbx::Error::Corrupted)?;
        Ok(last < *b)
    }
}

fn put_account_merged(
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    ha: &[u8; SLOT],
    inc: &[([u8; SLOT], Vec<u8>)],
    tail: &mut Vec<([u8; SLOT], Vec<u8>)>,
    keep_tail: bool,
) -> R<usize> {
    // Split the carried tail and the incoming slots into runs that no unchanged stored row
    // separates. A sparse live update (a few slots spread over a large account) then merges
    // only the buckets that hold its slots, instead of every bucket between its first and
    // last slot. A dense run has no unchanged row between its slots and stays one merge.
    let mut work: Vec<([u8; SLOT], Vec<u8>)> = tail.clone();
    for (h, v) in inc {
        match work.binary_search_by_key(h, |(e, _)| *e) {
            Ok(i) => work[i].1 = v.clone(),
            Err(i) => work.insert(i, (*h, v.clone())),
        }
    }
    if work.len() < 2 {
        return put_account_span_merged(tx, tb, ha, inc, tail, keep_tail);
    }
    let mut cuts = Vec::new();
    let mut cur = tx.cursor(tb)?;
    let mut walk = AccountRows {
        cur: &mut cur,
        ha: *ha,
        at: None,
        started: false,
    };
    for i in 1..work.len() {
        if walk.between(&work[i - 1].0, &work[i].0)? {
            cuts.push(i);
        }
    }
    if cuts.is_empty() {
        return put_account_span_merged(tx, tb, ha, inc, tail, keep_tail);
    }
    let mut inserted_new = 0usize;
    let mut start = 0usize;
    let bounds: Vec<usize> = cuts
        .iter()
        .copied()
        .chain(std::iter::once(work.len()))
        .collect();
    let mut carried: Vec<([u8; SLOT], Vec<u8>)> = Vec::new();
    for (n, end) in bounds.iter().copied().enumerate() {
        let seg = &work[start..end];
        let last = n + 1 == bounds.len();
        // The carried tail belongs to the first run only; later runs start with no tail.
        let mut seg_tail = if n == 0 {
            std::mem::take(tail)
        } else {
            Vec::new()
        };
        let seg_inc: Vec<([u8; SLOT], Vec<u8>)> = inc
            .iter()
            .filter(|(h, _)| *h >= seg[0].0 && *h <= seg[seg.len() - 1].0)
            .cloned()
            .collect();
        // Only the carried tail slots inside this run go with it: the whole tail can span
        // several runs, and a tail slot an incoming slot overwrites is written from `inc`.
        {
            let inc_hashes: std::collections::BTreeSet<[u8; SLOT]> =
                seg_inc.iter().map(|(h, _)| *h).collect();
            seg_tail.retain(|(h, _)| {
                *h >= seg[0].0 && *h <= seg[seg.len() - 1].0 && !inc_hashes.contains(h)
            });
            if n != 0 {
                // tail slots carried into this run are in `seg`; they were deleted from the table
                for (h, v) in seg {
                    if !inc_hashes.contains(h) && !seg_tail.iter().any(|(t, _)| t == h) {
                        seg_tail.push((*h, v.clone()));
                    }
                }
                seg_tail.sort_by_key(|(h, _)| *h);
            }
        }
        inserted_new +=
            put_account_span_merged(tx, tb, ha, &seg_inc, &mut seg_tail, keep_tail && last)?;
        if keep_tail && last {
            carried = seg_tail;
        }
        start = end;
    }
    tail.clear();
    if keep_tail {
        tail.extend(carried);
    }
    Ok(inserted_new)
}

/// Upserts strictly sorted slots of one account, packing disjoint spans and merging each
/// overlapped bucket once. Returns how many incoming slots were not stored before.
///
/// `tail` holds the slots of rows that an earlier window of this account left unwritten because
/// a later slot of the same account could still join them. With `keep_tail`, the rows that a
/// later window could still change are taken out again and stored in `tail`; otherwise every
/// merged slot is written and `tail` is cleared.
fn put_account_span_merged(
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    ha: &[u8; SLOT],
    inc: &[([u8; SLOT], Vec<u8>)],
    tail: &mut Vec<([u8; SLOT], Vec<u8>)>,
    keep_tail: bool,
) -> R<usize> {
    if inc.is_empty() {
        if !keep_tail && !tail.is_empty() {
            for (fh, bv) in encode_rows_bounded(tail) {
                tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
            }
            tail.clear();
        }
        return Ok(0);
    }
    // Load every stored row that overlaps the incoming window or the carried tail, including
    // rows between them: a row left between the tail and the window would otherwise stay in
    // the table while the merged slots are packed into a bucket that spans it.
    let mut lo = inc[0].0;
    let mut hi = inc[inc.len() - 1].0;
    if let (Some((tail_first, _)), Some((tail_last, _))) = (tail.first(), tail.last()) {
        lo = lo.min(*tail_first);
        hi = hi.max(*tail_last);
    }
    let phys = overlapping_rows(tx, tb, ha, &lo, &hi)?;
    let mut existing = Vec::new();
    for (k, v) in &phys {
        existing.extend(row_slots(&k[SLOT..], v)?);
    }
    if !tail.is_empty() {
        // Tail slots are held in memory only; their rows were not written.
        existing.extend(tail.iter().cloned());
        existing.sort_by_key(|(h, _)| *h);
    }
    let mut inserted_new = 0usize;
    for (h, _) in inc {
        if existing.binary_search_by_key(h, |(e, _)| *e).is_err() {
            inserted_new += 1;
        }
    }
    let mut merged = Vec::with_capacity(existing.len() + inc.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < existing.len() || j < inc.len() {
        if j == inc.len() || (i < existing.len() && existing[i].0 < inc[j].0) {
            merged.push(existing[i].clone());
            i += 1;
        } else if i == existing.len() || inc[j].0 < existing[i].0 {
            merged.push(inc[j].clone());
            j += 1;
        } else {
            merged.push(inc[j].clone());
            i += 1;
            j += 1;
        }
    }
    MERGED_ROW_REWRITES.with(|c| c.set(c.get() + phys.len()));
    for (k, _) in &phys {
        tx.del(tb, k, None)?;
    }
    // Rows before the first row that a later slot could still change are final: every slot of
    // such a row and the slot after it are at or below the last incoming slot, so later slots
    // of this account (all above it) cannot land inside the row or right after it.
    let mut cut = merged.len();
    if keep_tail {
        let frontier = inc[inc.len() - 1].0;
        let mut at = 0usize;
        while at < merged.len() {
            let (take, _) = encode_one_prefix(&merged[at..]);
            let end = at + take;
            let done =
                merged[end - 1].0 <= frontier && end < merged.len() && merged[end].0 <= frontier;
            if !done {
                cut = at;
                break;
            }
            at = end;
        }
    }
    for (fh, bv) in encode_rows_bounded(&merged[..cut]) {
        tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
    }
    tail.clear();
    if keep_tail {
        tail.extend(merged.drain(cut..));
    }
    Ok(inserted_new)
}

pub(crate) fn put_ordered<K: AsRef<[u8]>, V: AsRef<[u8]>>(
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    rows: impl IntoIterator<Item = (K, V)>,
) -> R<(usize, bool, usize)> {
    let tail_end: Option<[u8; KEY_LEN]> = {
        let mut cur = tx.cursor(tb)?;
        match cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
            Some((k, v)) if k.len() == KEY_LEN => {
                let lh = row_last_hash(&k[SLOT..], &v).ok_or(libmdbx::Error::Corrupted)?;
                Some(make_key(&k[..SLOT], &lh))
            }
            _ => None,
        }
    };
    let mut rows = rows.into_iter().peekable();
    let append = match (rows.peek(), &tail_end) {
        (Some((k, _)), Some(last)) => k.as_ref() > last.as_slice(),
        _ => true,
    };

    let (mut n, mut prev) = (0usize, None::<Vec<u8>>);
    let mut inserted_new = 0usize;
    let mut cur_ha: Option<[u8; SLOT]> = None;
    let mut buf: Vec<([u8; SLOT], Vec<u8>)> = Vec::with_capacity(MAX_BUCKET_SLOTS);
    let mut est_raw = 0usize;
    // Slots of the current account that a window flush left unwritten (non-append only).
    let mut tail: Vec<([u8; SLOT], Vec<u8>)> = Vec::new();

    let flush = |tx: &Transaction<'_, RW, WriteMap>,
                 tb: &Table<'_>,
                 ha: &[u8; SLOT],
                 buf: &mut Vec<([u8; SLOT], Vec<u8>)>,
                 est_raw: &mut usize,
                 inserted_new: &mut usize,
                 tail: &mut Vec<([u8; SLOT], Vec<u8>)>|
     -> R<()> {
        if buf.is_empty() && (append || tail.is_empty()) {
            return Ok(());
        }
        if append {
            for (fh, bv) in encode_rows_bounded(buf) {
                tx.put(tb, make_key(ha, &fh), bv, WriteFlags::APPEND)?;
            }
        } else {
            *inserted_new += put_account_merged(tx, tb, ha, buf, tail, false)?;
        }
        buf.clear();
        *est_raw = 0;
        Ok(())
    };

    for (k, v) in rows {
        let k = k.as_ref();
        if prev.as_deref().is_some_and(|p| k <= p) {
            return Err(libmdbx::Error::KeyMismatch.into());
        }
        if k.len() != KEY_LEN {
            return Err(libmdbx::Error::Corrupted.into());
        }
        if v.as_ref().len() > MAX_SINGLE_VAL_LEN {
            return Err(libmdbx::Error::Corrupted.into());
        }
        let ha = &k[..SLOT];
        let hs = &k[SLOT..];
        if cur_ha.as_ref().is_some_and(|cur| cur.as_slice() != ha) {
            let old = cur_ha.unwrap();
            flush(
                tx,
                tb,
                &old,
                &mut buf,
                &mut est_raw,
                &mut inserted_new,
                &mut tail,
            )?;
        }
        let mut ha_arr = [0u8; SLOT];
        ha_arr.copy_from_slice(ha);
        cur_ha = Some(ha_arr);

        let mut hs_arr = [0u8; SLOT];
        hs_arr.copy_from_slice(hs);
        let val = v.as_ref().to_vec();
        est_raw += SLOT + 1 + val.len();
        buf.push((hs_arr, val));

        if buf.len() >= MAX_BUCKET_SLOTS || est_raw >= MAX_BUCKET_VAL_BYTES + 512 {
            let cur = cur_ha.unwrap();
            if append {
                let (consumed, (fh, bv)) = encode_one_prefix(&buf);
                tx.put(tb, make_key(&cur, &fh), bv, WriteFlags::APPEND)?;
                buf.drain(..consumed);
                est_raw = buf.iter().map(|(_, v)| SLOT + 1 + v.len()).sum();
            } else {
                // Bound the buffered run: merge this window now and keep only the rows that a
                // later slot of the same account could still join.
                inserted_new += put_account_merged(tx, tb, &cur, &buf, &mut tail, true)?;
                buf.clear();
                est_raw = 0;
            }
        }

        prev = Some(k.to_vec());
        n += 1;
    }

    if let Some(ha) = cur_ha {
        flush(
            tx,
            tb,
            &ha,
            &mut buf,
            &mut est_raw,
            &mut inserted_new,
            &mut tail,
        )?;
    }
    if append {
        // every key lies above the last stored slot: all of them are new
        inserted_new = n;
    }
    Ok((n, append, inserted_new))
}

pub(crate) fn del(tx: &Transaction<'_, RW, WriteMap>, tb: &Table<'_>, key: &[u8]) -> R<()> {
    // 32-byte account key deletes every slot of that account
    if key.len() == SLOT {
        let to = prefix_end(key);
        let mut cur = tx.cursor(tb)?;
        let mut at = cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(key)?;
        while let Some((k, _)) = at {
            if to.as_deref().is_some_and(|to| k.as_ref() >= to) || !k.starts_with(key) {
                break;
            }
            cur.del(WriteFlags::empty())?;
            at = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
        }
        return Ok(());
    }
    if key.len() != KEY_LEN {
        return Ok(());
    }
    let ha = &key[..SLOT];
    let hs = &key[SLOT..];
    let mut cur = tx.cursor(tb)?;
    match cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(key)? {
        Some((k, v)) if k.as_ref() == key => {
            if !is_bucket(&v) {
                cur.del(WriteFlags::empty())?;
                return Ok(());
            }
            let mut slots = decode_bucket(hs, &v)?;
            slots.remove(0);
            cur.del(WriteFlags::empty())?;
            drop(cur);
            for (fh, bv) in encode_rows_bounded(&slots) {
                tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
            }
            return Ok(());
        }
        Some(_) => {
            if let Some((pk, pv)) = cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                if pk.len() == KEY_LEN && &pk[..SLOT] == ha && is_bucket(&pv) {
                    let m = parse_bucket(&pk[SLOT..], &pv).ok_or(libmdbx::Error::Corrupted)?;
                    if let Some(idx) = bucket_find_slot(&m, hs) {
                        let mut slots = decode_bucket(&pk[SLOT..], &pv)?;
                        slots.remove(idx);
                        cur.del(WriteFlags::empty())?;
                        drop(cur);
                        for (fh, bv) in encode_rows_bounded(&slots) {
                            tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
                        }
                        return Ok(());
                    }
                }
            }
        }
        None => {
            if let Some((pk, pv)) = cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
                if pk.len() == KEY_LEN && &pk[..SLOT] == ha && is_bucket(&pv) {
                    let m = parse_bucket(&pk[SLOT..], &pv).ok_or(libmdbx::Error::Corrupted)?;
                    if let Some(idx) = bucket_find_slot(&m, hs) {
                        let mut slots = decode_bucket(&pk[SLOT..], &pv)?;
                        slots.remove(idx);
                        cur.del(WriteFlags::empty())?;
                        drop(cur);
                        for (fh, bv) in encode_rows_bounded(&slots) {
                            tx.put(tb, make_key(ha, &fh), bv, WriteFlags::UPSERT)?;
                        }
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

fn in_logical_range(key: &[u8], from: &[u8], to: Option<&[u8]>) -> bool {
    key >= from && to.is_none_or(|to| key < to)
}

thread_local! {
    /// Physical bucket rows this thread deleted whole in del_range.
    pub(crate) static WHOLE_BUCKET_DELETES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn del_range(
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    from: &[u8],
    to: Option<&[u8]>,
) -> R<()> {
    let mut cur = tx.cursor(tb)?;
    type Row<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);
    let mut at: Option<Row<'_>> = if from.is_empty() {
        cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
    } else {
        match cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from)? {
            Some((k, v)) if k.as_ref() == from => Some((k, v)),
            found => {
                let prev = if found.is_some() {
                    cur.prev::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
                } else {
                    cur.last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
                };
                let use_prev = if let Some((pk, pv)) = prev.as_ref() {
                    if pk.len() == KEY_LEN
                        && from.len() > SLOT
                        && pk[..SLOT] == from[..SLOT]
                        && is_bucket(pv)
                    {
                        row_last_hash(&pk[SLOT..], pv)
                            .is_some_and(|lh| make_key(&pk[..SLOT], &lh).as_slice() >= from)
                    } else {
                        false
                    }
                } else {
                    false
                };
                if use_prev {
                    prev
                } else if found.is_some() {
                    cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from)?
                } else {
                    None
                }
            }
        }
    };

    while let Some((k, v)) = at {
        if k.len() != KEY_LEN {
            at = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
            continue;
        }
        let pk = k.into_owned();
        let pv = v.into_owned();
        let last_slot = row_last_hash(&pk[SLOT..], &pv).ok_or(libmdbx::Error::Corrupted)?;
        let first_k = pk.clone();
        let last_k = make_key(&pk[..SLOT], &last_slot);
        if to.is_some_and(|to| first_k.as_slice() >= to) {
            break;
        }
        if last_k.as_slice() < from {
            let seek = [pk.as_slice(), &[0]].concat();
            at = cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&seek)?;
            continue;
        }
        let fully = in_logical_range(&first_k, from, to) && in_logical_range(&last_k, from, to);
        if fully {
            // Position on this physical row, then delete it directly.
            match cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&pk)? {
                Some((ck, _)) if ck.as_ref() == pk.as_slice() => {
                    cur.del(WriteFlags::empty())?;
                    WHOLE_BUCKET_DELETES.with(|c| c.set(c.get() + 1));
                }
                _ => return Err(libmdbx::Error::Corrupted.into()),
            }
        } else {
            let slots = row_slots(&pk[SLOT..], &pv)?;
            let before = slots.len();
            let kept: Vec<_> = slots
                .into_iter()
                .filter(|(hs, _)| {
                    let full = make_key(&pk[..SLOT], hs);
                    !in_logical_range(&full, from, to)
                })
                .collect();
            if kept.len() != before {
                tx.del(tb, &pk, None)?;
                for (fh, bv) in encode_rows_bounded(&kept) {
                    tx.put(tb, make_key(&pk[..SLOT], &fh), bv, WriteFlags::UPSERT)?;
                }
            }
        }
        let seek = [pk.as_slice(), &[0]].concat();
        at = cur.set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&seek)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_round_trip_prefix_coding_and_degenerate_two_slot() {
        let mut h0 = [0xaa; 32];
        let mut h1 = [0xaa; 32];
        h0[31] = 0x01;
        h1[31] = 0x02;
        let two = vec![(h0, vec![1]), (h1, vec![2])];
        let enc2 = encode_bucket_val(&two);
        assert!(enc2.len() > MAX_SINGLE_VAL_LEN);
        assert_eq!(decode_bucket(&h0, &enc2).unwrap(), two);
        assert_eq!(row_last_hash(&h0, &enc2), Some(h1));

        let mut slots = Vec::new();
        for i in 0u8..40 {
            let mut h = [0u8; 32];
            h[0] = 0x12;
            h[1] = 0x34;
            h[2] = 0x56;
            h[3] = i;
            h[31] = i.wrapping_mul(7);
            let val = if i % 2 == 0 {
                vec![0x01, 0x6b, 0xcc, 0x41, 0xe9, 0x00, 0x00, 0x00]
            } else {
                vec![0xff; 32]
            };
            slots.push((h, val));
        }
        let enc = encode_bucket_val(&slots);
        assert!(enc.len() > MAX_SINGLE_VAL_LEN);
        assert!(enc.len() <= MAX_BUCKET_VAL_BYTES);
        let m = parse_bucket(&slots[0].0, &enc).unwrap();
        assert_eq!(m.prefix_len, 3);
        assert!(m.is_zstd);
        assert_eq!(decode_bucket(&slots[0].0, &enc).unwrap(), slots);
        for (idx, (h, v)) in slots.iter().enumerate() {
            assert_eq!(bucket_find_slot(&m, h), Some(idx));
            assert_eq!(bucket_get_val(&m, idx).unwrap(), *v);
        }
        let mut miss = slots[5].0;
        miss[31] ^= 0x01;
        assert_eq!(bucket_find_slot(&m, &miss), None);
        assert_eq!(bucket_find_slot(&m, &[0u8; 32]), None);
        assert_eq!(bucket_find_slot(&m, &[0xffu8; 32]), None);
    }

    fn sample_slots(n: u8, compressible: bool) -> Vec<([u8; SLOT], Vec<u8>)> {
        let mut slots = Vec::new();
        for i in 0..n {
            let mut h = [0u8; 32];
            h[0] = 0x21;
            h[1] = 0x43;
            h[2] = i;
            h[31] = i.wrapping_mul(13);
            let val = if compressible {
                vec![0x01, 0x6b, 0xcc, 0x41, 0xe9, 0x00, 0x00, 0x00]
            } else {
                let mut v = vec![0u8; 32];
                for (j, b) in v.iter_mut().enumerate() {
                    *b = i.wrapping_mul(31).wrapping_add(j as u8).wrapping_mul(17);
                }
                v
            };
            slots.push((h, val));
        }
        slots
    }

    /// Rebuilds a packed bucket with a fresh zstd context, the encoding used before reuse.
    fn encode_bucket_val_fresh(slots: &[([u8; SLOT], Vec<u8>)]) -> Vec<u8> {
        let count = slots.len();
        let prefix_len = common_prefix_len(&slots[0].0, &slots[count - 1].0);
        let suf_len = SLOT - prefix_len;
        let mut raw_vals = Vec::new();
        for (_, v) in slots {
            raw_vals.push(v.len() as u8);
        }
        for (_, v) in slots {
            raw_vals.extend_from_slice(v);
        }
        let comp = zstd::bulk::compress(&raw_vals, BUCKET_ZSTD_LEVEL).ok();
        let (use_zstd, vals_slice): (bool, &[u8]) = match comp.as_deref() {
            Some(c) if c.len() < raw_vals.len() => (true, c),
            _ => (false, &raw_vals),
        };
        let encoded_len = 2 + (count - 1) * suf_len + vals_slice.len();
        if encoded_len > MAX_SINGLE_VAL_LEN {
            let mut out = Vec::with_capacity(encoded_len);
            out.push(((prefix_len as u8) << 1) | u8::from(use_zstd));
            out.push(count as u8);
            for (h, _) in &slots[1..] {
                out.extend_from_slice(&h[prefix_len..]);
            }
            out.extend_from_slice(vals_slice);
            return out;
        }
        let mut out = Vec::with_capacity(2 + (count - 1) * SLOT + raw_vals.len());
        out.push(0);
        out.push(count as u8);
        for (h, _) in &slots[1..] {
            out.extend_from_slice(h);
        }
        out.extend_from_slice(&raw_vals);
        out
    }

    #[test]
    fn reused_zstd_contexts_keep_bucket_bytes() {
        for compressible in [true, false] {
            let slots = sample_slots(24, compressible);
            let reused = encode_bucket_val(&slots);
            let fresh = encode_bucket_val_fresh(&slots);
            assert_eq!(reused, fresh, "compressible={compressible}");
            assert_eq!(decode_bucket(&slots[0].0, &reused).unwrap(), slots);
            let m = parse_bucket(&slots[0].0, &reused).unwrap();
            if m.is_zstd {
                let raw = zstd::bulk::decompress(m.vals_payload, MAX_UNCOMPRESSED_VALS).unwrap();
                let reused_raw = decompress_bucket_vals(m.vals_payload).unwrap();
                assert_eq!(raw, reused_raw);
            }
        }
        // Degenerate two-slot prefix path stays byte-identical too.
        let mut h0 = [0xaa; 32];
        let mut h1 = [0xaa; 32];
        h0[31] = 0x01;
        h1[31] = 0x02;
        let two = vec![(h0, vec![1]), (h1, vec![2])];
        assert_eq!(encode_bucket_val(&two), encode_bucket_val_fresh(&two));
    }

    #[test]
    fn reused_zstd_contexts_are_created_once_per_thread() {
        // A reverted change that builds a context per bucket never increments these counters.
        let before_c = ZSTD_CCTX_CREATES.with(|n| n.get());
        let before_d = ZSTD_DCTX_CREATES.with(|n| n.get());
        for i in 0..32u8 {
            let mut slots = sample_slots(20, true);
            let last = slots.len() - 1;
            slots[0].0[3] = i;
            slots[last].0[3] = i;
            let enc = encode_bucket_val(&slots);
            let m = parse_bucket(&slots[0].0, &enc).unwrap();
            assert!(m.is_zstd, "sample bucket {i} must compress");
            assert_eq!(decode_bucket(&slots[0].0, &enc).unwrap(), slots);
        }
        let created_c = ZSTD_CCTX_CREATES.with(|n| n.get()) - before_c;
        let created_d = ZSTD_DCTX_CREATES.with(|n| n.get()) - before_d;
        assert!(
            created_c <= 1,
            "compressor contexts created on this thread: {created_c}"
        );
        assert!(
            created_d <= 1,
            "decompressor contexts created on this thread: {created_d}"
        );
        assert!(
            ZSTD_CCTX_CREATES.with(|n| n.get()) >= 1,
            "encode must create the thread-local compressor"
        );
        assert!(
            ZSTD_DCTX_CREATES.with(|n| n.get()) >= 1,
            "decode must create the thread-local decompressor"
        );
        assert!(ZSTD_CCTX.with(|c| c.borrow().is_some()));
        assert!(ZSTD_DCTX.with(|c| c.borrow().is_some()));
    }
}
