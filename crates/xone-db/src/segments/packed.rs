//! Packed payloads of body and receipt frames.
//!
//! A packed payload starts with a 4-byte magic and a version byte, so a reader tells it from the
//! stored RLP (a list, first byte 0xc0 and up) and from the compact receipt envelope (XRCT).
//! Every field is kept as its original RLP item bytes and written back unchanged, so unpacking
//! returns the stored payload byte for byte. Log addresses and topics are stored once per block
//! in dictionaries and referred to by index. A payload the codec cannot walk, or one that does
//! not get smaller, is kept as it is behind the same header.

use alloy_primitives::Bytes;

/// Start of every packed payload.
pub const MAGIC: &[u8; 4] = b"XPK1";
/// Packed payload version written by this build.
pub const VERSION: u8 = 1;

const KIND_RAW: u8 = 0;
const KIND_RECEIPTS_RLP: u8 = 1;
const KIND_RECEIPTS_COMPACT: u8 = 2;
const KIND_BODY: u8 = 3;
const RECEIPT_MAGIC: &[u8; 4] = b"XRCT";
/// Largest unpacked payload: the frame payload limit ([`super::MAX_PAYLOAD`], 256 MiB). A corrupt
/// frame that refers to one large dictionary entry many times is refused once its output passes it.
const MAX_UNPACKED: usize = super::MAX_PAYLOAD;

/// Appends `b` to `out`. None when `out` would pass [`MAX_UNPACKED`].
fn extend_capped(out: &mut Vec<u8>, b: &[u8]) -> Option<()> {
    if out.len().checked_add(b.len())? > MAX_UNPACKED {
        return None;
    }
    out.extend_from_slice(b);
    Some(())
}

/// Which segment a payload belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bodies,
    Receipts,
}

/// True when the frame payload starts as a packed payload.
pub fn is_packed(b: &[u8]) -> bool {
    b.len() >= 6 && &b[..4] == MAGIC
}
// ---------------------------------------------------------------- RLP walking

struct Item<'a> {
    raw: &'a [u8],
    data: &'a [u8],
    list: bool,
}

fn be(b: &[u8]) -> Option<usize> {
    if b.first() == Some(&0) {
        return None;
    }
    b.iter().try_fold(0usize, |n, &x| {
        n.checked_mul(256)?.checked_add(usize::from(x))
    })
}

/// The item at the start of the buffer. None on a truncated item.
fn item(b: &[u8]) -> Option<Item<'_>> {
    let p = *b.first()?;
    let (head, len, list) = match p {
        0x00..=0x7f => (0, 1, false),
        0x80..=0xb7 => (1, usize::from(p - 0x80), false),
        0xc0..=0xf7 => (1, usize::from(p - 0xc0), true),
        0xb8..=0xbf => {
            let n = usize::from(p - 0xb7);
            (1 + n, be(b.get(1..1 + n)?)?, false)
        }
        _ => {
            let n = usize::from(p - 0xf7);
            (1 + n, be(b.get(1..1 + n)?)?, true)
        }
    };
    let raw = b.get(..head.checked_add(len)?)?;
    Some(Item {
        raw,
        data: &raw[head..],
        list,
    })
}

/// The items of the one list that is all of the buffer.
fn list(b: &[u8]) -> Option<Vec<Item<'_>>> {
    let top = item(b)?;
    if !top.list || top.raw.len() != b.len() {
        return None;
    }
    items(top.data)
}

fn items(mut b: &[u8]) -> Option<Vec<Item<'_>>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let it = item(b)?;
        b = &b[it.raw.len()..];
        out.push(it);
    }
    Some(out)
}

fn list_head(out: &mut Vec<u8>, len: usize) {
    if len < 56 {
        out.push(0xc0 + len as u8);
    } else {
        let b = len.to_be_bytes();
        let b = &b[b.iter().position(|&x| x != 0).unwrap_or(7)..];
        out.push(0xf7 + b.len() as u8);
        out.extend_from_slice(b);
    }
}

// ---------------------------------------------------------------- varints

fn put_var(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_var(out, b.len() as u64);
    out.extend_from_slice(b);
}

struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn var(&mut self) -> Option<u64> {
        let mut n = 0u64;
        for i in 0..10 {
            let (&b, rest) = self.0.split_first()?;
            self.0 = rest;
            n |= u64::from(b & 0x7f).checked_shl(7 * i)?;
            if b & 0x80 == 0 {
                return (i == 0 || b != 0).then_some(n);
            }
        }
        None
    }

    fn len(&mut self) -> Option<usize> {
        usize::try_from(self.var()?)
            .ok()
            .filter(|&n| n <= self.0.len())
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.len()?;
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }

    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

// ---------------------------------------------------------------- dictionaries

#[derive(Default)]
struct Dict<'a> {
    vals: Vec<&'a [u8]>,
    index: std::collections::HashMap<&'a [u8], u64>,
}

impl<'a> Dict<'a> {
    fn id(&mut self, v: &'a [u8]) {
        if !self.index.contains_key(v) {
            self.index.insert(v, self.vals.len() as u64);
            self.vals.push(v);
        }
    }

    fn put(&self, out: &mut Vec<u8>) {
        put_var(out, self.vals.len() as u64);
        for v in &self.vals {
            put_bytes(out, v);
        }
    }
}

fn get_dict<'a>(c: &mut Cur<'a>) -> Option<Vec<&'a [u8]>> {
    let n = c.len()?;
    (0..n).map(|_| c.bytes()).collect()
}

fn dict_id(d: &[&[u8]], c: &mut Cur<'_>) -> Option<usize> {
    let i = usize::try_from(c.var()?).ok()?;
    (i < d.len()).then_some(i)
}

// ---------------------------------------------------------------- receipts

struct LogRef<'a> {
    addr: &'a [u8],
    topics: Vec<&'a [u8]>,
    data: &'a [u8],
}

fn logs_of<'a>(it: &Item<'a>) -> Option<Vec<LogRef<'a>>> {
    if !it.list {
        return None;
    }
    items(it.data)?
        .iter()
        .map(|l| {
            if !l.list {
                return None;
            }
            let f = items(l.data)?;
            let [addr, topics, data] = f.as_slice() else {
                return None;
            };
            if addr.list || !topics.list || data.list {
                return None;
            }
            let topics = items(topics.data)?;
            if topics.iter().any(|t| t.list) {
                return None;
            }
            Some(LogRef {
                addr: addr.raw,
                topics: topics.iter().map(|t| t.raw).collect(),
                data: data.raw,
            })
        })
        .collect()
}

fn put_logs(out: &mut Vec<u8>, logs: &[LogRef<'_>], addr: &Dict, topic: &Dict) {
    put_var(out, logs.len() as u64);
    for l in logs {
        put_var(out, addr.index[l.addr]);
        put_var(out, l.topics.len() as u64);
        for t in &l.topics {
            put_var(out, topic.index[t]);
        }
        put_bytes(out, l.data);
    }
}

fn get_logs(c: &mut Cur<'_>, addr: &[&[u8]], topic: &[&[u8]]) -> Option<Vec<u8>> {
    let n = c.len()?;
    let mut body = Vec::new();
    for _ in 0..n {
        let a = addr[dict_id(addr, c)?];
        let tn = c.len()?;
        let mut tb = Vec::new();
        for _ in 0..tn {
            extend_capped(&mut tb, topic[dict_id(topic, c)?])?;
        }
        let data = c.bytes()?;
        let mut lb = Vec::with_capacity(a.len() + tb.len() + data.len());
        extend_capped(&mut lb, a)?;
        list_head(&mut lb, tb.len());
        extend_capped(&mut lb, &tb)?;
        extend_capped(&mut lb, data)?;
        list_head(&mut body, lb.len());
        extend_capped(&mut body, &lb)?;
    }
    let mut out = Vec::new();
    list_head(&mut out, body.len());
    extend_capped(&mut out, &body)?;
    Some(out)
}

/// Receipts of a consensus list, each with its optional type byte.
fn consensus_groups<'a, 'b>(rs: &'b [Item<'a>]) -> Option<Vec<(Option<u8>, &'b Item<'a>)>> {
    let mut groups = Vec::new();
    let mut pending: Option<u8> = None;
    for r in rs {
        if !r.list && r.raw.len() == 1 && r.raw[0] < 0x80 {
            if pending.is_some() {
                return None;
            }
            pending = Some(r.raw[0]);
            continue;
        }
        if !r.list {
            return None;
        }
        groups.push((pending.take(), r));
    }
    pending.is_none().then_some(groups)
}

fn pack_receipts(b: &[u8]) -> Option<Vec<u8>> {
    let (kind, body) = match b.strip_prefix(RECEIPT_MAGIC) {
        Some(rest) => {
            let (&v, rest) = rest.split_first()?;
            if v != 1 {
                return None;
            }
            (KIND_RECEIPTS_COMPACT, rest)
        }
        None => (KIND_RECEIPTS_RLP, b),
    };
    let rs = list(body)?;
    let groups: Vec<(Option<u8>, &Item)> = if kind == KIND_RECEIPTS_RLP {
        consensus_groups(&rs)?
    } else {
        if rs.iter().any(|r| !r.list) {
            return None;
        }
        rs.iter().map(|r| (None, r)).collect()
    };
    let mut addr = Dict::default();
    let mut topic = Dict::default();
    let mut recs = Vec::with_capacity(groups.len());
    for (ty, r) in groups {
        let f = items(r.data)?;
        if f.is_empty() {
            return None;
        }
        let logs = logs_of(f.last()?)?;
        for lg in &logs {
            addr.id(lg.addr);
            for t in &lg.topics {
                topic.id(t);
            }
        }
        recs.push((ty, f, logs));
    }
    let mut out = header(kind);
    addr.put(&mut out);
    topic.put(&mut out);
    put_var(&mut out, recs.len() as u64);
    for (ty, f, logs) in &recs {
        if kind == KIND_RECEIPTS_RLP {
            out.push(ty.map_or(0, |t| t | 0x80));
        }
        put_var(&mut out, (f.len() - 1) as u64);
        for x in &f[..f.len() - 1] {
            put_bytes(&mut out, x.raw);
        }
        put_logs(&mut out, logs, &addr, &topic);
    }
    Some(out)
}

fn unpack_receipts(kind: u8, c: &mut Cur<'_>) -> Option<Vec<u8>> {
    let addr = get_dict(c)?;
    let topic = get_dict(c)?;
    let n = c.len()?;
    let mut body = Vec::new();
    for _ in 0..n {
        let mut ty = None;
        if kind == KIND_RECEIPTS_RLP {
            let t = c.u8()?;
            if t != 0 {
                if t & 0x80 == 0 {
                    return None;
                }
                ty = Some(t & 0x7f);
            }
        }
        let nf = c.len()?;
        let mut rb = Vec::new();
        for _ in 0..nf {
            extend_capped(&mut rb, c.bytes()?)?;
        }
        extend_capped(&mut rb, &get_logs(c, &addr, &topic)?)?;
        if let Some(t) = ty {
            body.push(t);
        }
        list_head(&mut body, rb.len());
        extend_capped(&mut body, &rb)?;
    }
    let mut out = Vec::new();
    if kind == KIND_RECEIPTS_COMPACT {
        out.extend_from_slice(RECEIPT_MAGIC);
        out.push(1);
    }
    list_head(&mut out, body.len());
    extend_capped(&mut out, &body)?;
    Some(out)
}

// ---------------------------------------------------------------- bodies

fn pack_body(b: &[u8]) -> Option<Vec<u8>> {
    let f = list(b)?;
    if !(2..=4).contains(&f.len()) || !f[0].list || !f[1].list {
        return None;
    }
    let txs = items(f[0].data)?;
    let mut dict = Dict::default();
    for t in &txs {
        dict.id(t.raw);
    }
    let mut out = header(KIND_BODY);
    out.push(f.len() as u8);
    dict.put(&mut out);
    put_var(&mut out, txs.len() as u64);
    for t in &txs {
        put_var(&mut out, dict.index[t.raw]);
    }
    for x in &f[1..] {
        put_bytes(&mut out, x.raw);
    }
    Some(out)
}

fn unpack_body(c: &mut Cur<'_>) -> Option<Vec<u8>> {
    let nf = usize::from(c.u8()?);
    if !(2..=4).contains(&nf) {
        return None;
    }
    let dict = get_dict(c)?;
    let n = c.len()?;
    let mut tb = Vec::new();
    for _ in 0..n {
        extend_capped(&mut tb, dict[dict_id(&dict, c)?])?;
    }
    let mut body = Vec::new();
    list_head(&mut body, tb.len());
    extend_capped(&mut body, &tb)?;
    for _ in 1..nf {
        extend_capped(&mut body, c.bytes()?)?;
    }
    let mut out = Vec::new();
    list_head(&mut out, body.len());
    extend_capped(&mut out, &body)?;
    Some(out)
}

// ---------------------------------------------------------------- entry points

fn header(kind: u8) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(VERSION);
    v.push(kind);
    v
}

fn raw(b: &[u8]) -> Vec<u8> {
    let mut v = header(KIND_RAW);
    v.extend_from_slice(b);
    v
}

/// Packs one stored body or receipt payload.
pub fn pack(kind: Kind, payload: &[u8]) -> Vec<u8> {
    let packed = match kind {
        Kind::Bodies => pack_body(payload),
        Kind::Receipts => pack_receipts(payload),
    };
    match packed {
        Some(p) if p.len() < raw(payload).len() && unpack(&p).as_deref() == Some(payload) => p,
        _ => raw(payload),
    }
}

/// The stored payload of a frame payload: unpacked when packed, else a copy of the payload.
pub fn unpack_or_same(payload: &[u8]) -> Option<Bytes> {
    if is_packed(payload) {
        unpack(payload).map(Bytes::from)
    } else {
        Some(Bytes::copy_from_slice(payload))
    }
}

/// Unpacks a packed payload. None when it is malformed or of an unknown version.
pub fn unpack(b: &[u8]) -> Option<Vec<u8>> {
    if !is_packed(b) || b[4] != VERSION {
        return None;
    }
    let kind = b[5];
    let mut c = Cur(&b[6..]);
    let out = match kind {
        KIND_RAW => {
            return (c.0.len() <= MAX_UNPACKED).then(|| c.0.to_vec());
        }
        KIND_RECEIPTS_RLP | KIND_RECEIPTS_COMPACT => unpack_receipts(kind, &mut c)?,
        KIND_BODY => unpack_body(&mut c)?,
        _ => return None,
    };
    c.done().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Bloom;

    fn s(b: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        if b.len() == 1 && b[0] < 0x80 {
            o.push(b[0]);
        } else if b.len() < 56 {
            o.push(0x80 + b.len() as u8);
            o.extend_from_slice(b);
        } else {
            let l = b.len().to_be_bytes();
            let l = &l[l.iter().position(|&x| x != 0).unwrap()..];
            o.push(0xb7 + l.len() as u8);
            o.extend_from_slice(l);
            o.extend_from_slice(b);
        }
        o
    }

    fn l(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.concat();
        let mut o = Vec::new();
        list_head(&mut o, body.len());
        o.extend_from_slice(&body);
        o
    }

    fn log(addr: u8, topics: &[u8], data: usize) -> Vec<u8> {
        l(&[
            s(&[addr; 20]),
            l(&topics.iter().map(|&t| s(&[t; 32])).collect::<Vec<_>>()),
            s(&vec![0xab; data]),
        ])
    }

    fn receipt(ty: Option<u8>, logs: Vec<Vec<u8>>, cum: u8) -> Vec<u8> {
        let bloom = Bloom::repeat_byte(0x11);
        let mut r = l(&[s(&[1]), s(&[cum]), s(bloom.as_slice()), l(&logs)]);
        if let Some(t) = ty {
            r.insert(0, t);
        }
        r
    }

    fn compact(logs: Vec<Vec<u8>>, cum: u8) -> Vec<u8> {
        l(&[s(&[2]), s(&[0]), s(&[1]), s(&[cum]), l(&logs)])
    }

    fn tx(n: u8, len: usize) -> Vec<u8> {
        s(&vec![n; len])
    }

    #[test]
    fn receipts_round_trip_byte_for_byte_and_shrink() {
        let shared = [log(1, &[7, 8], 40), log(1, &[7, 9], 10)];
        let cases = vec![
            ("empty", l(&[])),
            (
                "multi",
                l(&[
                    receipt(None, vec![], 10),
                    receipt(Some(2), shared.to_vec(), 20),
                    receipt(Some(2), shared.to_vec(), 30),
                    receipt(Some(3), vec![log(2, &[7], 300)], 40),
                ]),
            ),
        ];
        for (name, payload) in cases {
            let p = pack(Kind::Receipts, &payload);
            assert!(is_packed(&p), "{name}");
            assert_eq!(unpack(&p).as_deref(), Some(&payload[..]), "{name}");
            assert_eq!(
                unpack_or_same(&payload).unwrap().as_ref(),
                &payload[..],
                "{name}"
            );
            if name == "multi" {
                assert_eq!(p[5], KIND_RECEIPTS_RLP);
                assert!(p.len() < payload.len(), "{} < {}", p.len(), payload.len());
            }
        }
        let xr: Vec<u8> = [
            RECEIPT_MAGIC.to_vec(),
            vec![1],
            l(&[compact(shared.to_vec(), 1), compact(shared.to_vec(), 2)]),
        ]
        .concat();
        let p = pack(Kind::Receipts, &xr);
        assert_eq!(p[5], KIND_RECEIPTS_COMPACT);
        assert!(p.len() < xr.len(), "{} < {}", p.len(), xr.len());
        assert_eq!(unpack(&p).as_deref(), Some(&xr[..]));
    }

    #[test]
    fn bodies_round_trip_byte_for_byte_with_withdrawals_and_repeats() {
        let cases = vec![
            l(&[l(&[]), l(&[])]),
            l(&[l(&[tx(1, 100), tx(2, 100), tx(1, 100)]), l(&[])]),
            l(&[
                l(&[tx(1, 70)]),
                l(&[l(&[s(&[1]), s(&[2])])]),
                l(&[l(&[s(&[3; 20]), s(&[1]), s(&[5])])]),
            ]),
            l(&[l(&[tx(1, 70)]), l(&[]), l(&[]), s(&[9; 96])]),
        ];
        for payload in cases {
            let p = pack(Kind::Bodies, &payload);
            assert!(is_packed(&p));
            assert_eq!(unpack(&p).as_deref(), Some(&payload[..]));
        }
        let rep = l(&[l(&[tx(1, 100), tx(1, 100), tx(1, 100)]), l(&[])]);
        assert!(pack(Kind::Bodies, &rep).len() < rep.len());
    }

    #[test]
    fn unknown_versions_and_truncation_are_refused() {
        let shared = [log(1, &[7, 8], 40), log(1, &[7, 9], 10)];
        let rlp_payload = l(&[
            receipt(Some(2), shared.to_vec(), 20),
            receipt(Some(2), shared.to_vec(), 30),
        ]);
        let compact_payload: Vec<u8> = [
            RECEIPT_MAGIC.to_vec(),
            vec![1],
            l(&[compact(shared.to_vec(), 1), compact(shared.to_vec(), 2)]),
        ]
        .concat();
        let body_payload = l(&[l(&[tx(1, 100), tx(1, 100), tx(1, 100)]), l(&[])]);

        for (kind, expected_tag, payload) in [
            (Kind::Receipts, KIND_RECEIPTS_RLP, rlp_payload),
            (Kind::Receipts, KIND_RECEIPTS_COMPACT, compact_payload),
            (Kind::Bodies, KIND_BODY, body_payload),
        ] {
            let p = pack(kind, &payload);
            assert_eq!(p[5], expected_tag);
            assert_eq!(unpack(&p).as_deref(), Some(&payload[..]));

            let mut v = p.clone();
            v[4] = 2;
            assert_eq!(unpack(&v), None, "unknown version refused");

            let mut k = p.clone();
            k[5] = 99;
            assert_eq!(unpack(&k), None, "unknown kind refused");

            let mut extra = p.clone();
            extra.push(0);
            assert_eq!(unpack(&extra), None, "trailing byte refused");

            for cut in 0..p.len() {
                assert_eq!(unpack(&p[..cut]), None, "truncation at {cut} refused");
            }
        }

        let junk = vec![0xff, 0x01, 0x02, 0x03];
        let p = pack(Kind::Receipts, &junk);
        assert_eq!(p[5], KIND_RAW);
        assert_eq!(unpack(&p), Some(junk));

        let magic_like = b"XPK1\x99\x00raw".to_vec();
        let p = pack(Kind::Bodies, &magic_like);
        assert_eq!(p[5], KIND_RAW);
        assert_eq!(unpack(&p), Some(magic_like));
    }

    #[test]
    fn an_expansion_past_the_frame_limit_is_refused() {
        // one 1 MiB dictionary entry referred to 300 times: about 300 MiB unpacked
        let big = 1usize << 20;
        let refs = 300u64;
        // body: nf = 2, one dictionary entry, `refs` references to it, empty uncles
        let mut b = header(KIND_BODY);
        b.push(2);
        put_var(&mut b, 1);
        put_bytes(&mut b, &vec![0x11; big]);
        put_var(&mut b, refs);
        for _ in 0..refs {
            put_var(&mut b, 0);
        }
        put_bytes(&mut b, &l(&[]));
        assert!(is_packed(&b));
        assert_eq!(unpack(&b), None, "body expansion past 256 MiB refused");

        // the same entry referred to few enough times stays under the limit and unpacks
        let mut ok = header(KIND_BODY);
        ok.push(2);
        put_var(&mut ok, 1);
        put_bytes(&mut ok, &vec![0x11; big]);
        put_var(&mut ok, 4);
        for _ in 0..4 {
            put_var(&mut ok, 0);
        }
        put_bytes(&mut ok, &l(&[]));
        assert_eq!(unpack(&ok).map(|v| v.len() > 4 * big), Some(true));

        // receipts: one 1 MiB topic in the topic dictionary, referred to by 300 logs
        let mut r = header(KIND_RECEIPTS_COMPACT);
        put_var(&mut r, 0); // address dictionary
        put_var(&mut r, 1); // topic dictionary
        put_bytes(&mut r, &vec![0x22; big]);
        put_var(&mut r, 1); // one receipt
        put_var(&mut r, 0); // no fields before the logs
        put_var(&mut r, refs); // logs
        for _ in 0..refs {
            put_var(&mut r, 0); // address index: no address dictionary, so use an empty one below
            put_var(&mut r, 1); // one topic
            put_var(&mut r, 0);
            put_bytes(&mut r, &[]);
        }
        // an address index into an empty dictionary is refused before expansion; give it one entry
        let mut r2 = header(KIND_RECEIPTS_COMPACT);
        put_var(&mut r2, 1);
        put_bytes(&mut r2, &s(&[0x33; 20]));
        put_var(&mut r2, 1);
        put_bytes(&mut r2, &vec![0x22; big]);
        put_var(&mut r2, 1);
        put_var(&mut r2, 0);
        put_var(&mut r2, refs);
        for _ in 0..refs {
            put_var(&mut r2, 0);
            put_var(&mut r2, 1);
            put_var(&mut r2, 0);
            put_bytes(&mut r2, &[]);
        }
        assert_eq!(unpack(&r), None);
        assert_eq!(unpack(&r2), None, "receipt expansion past 256 MiB refused");
    }
}
