//! Seeded XSEG history distribution: a node may serve closed chunks
//! read-only, and an importer may fetch them from several seeds, verifying
//! each file by keccak256 and the manifest against the pins. Every chunk of
//! the manifest must match a `chunk` line of the pins file (segment, range and
//! keccak256), so the digests come from the pins, not from the seed.
//!
//! Serving is off by default. BitTorrent is out of scope (the rebuild plan B3.7).
//! The active chunk and MDBX are never served. No p99 or throughput figure
//! is claimed.

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
use xone_db::{
    segments::{chunk_path, DEFAULT_CHUNK_BYTES},
    Segment,
};
use xone_primitives::limits::TokenBucket;

use crate::lifecycle::{Service, ServiceError};
use crate::observe::wire::{connect, parse_target};

/// Manifest version tag.
pub const VERSION: &str = "XSM1";

/// Per-IP token bucket (ADR-007 P4): 4 MiB/s with an 8 MiB burst. Off the
/// serving path of the active writer. Not a measured import-p99 bound.
const BURST: u64 = 8 * 1024 * 1024;
const RATE: u64 = 4 * 1024 * 1024;
/// Charged before a `/manifest` is built or served.
const MANIFEST_COST: u64 = 64 * 1024;
/// Live connection threads; a connection above it gets 503.
const MAX_CONNS: usize = 64;
/// Limiter entries kept before idle ones (bucket full again) are removed.
const MAX_BUCKETS: usize = 4096;

/// The (name, size, mtime) of each closed file.
type ManifestKey = Vec<(PathBuf, u64, Option<SystemTime>)>;
/// The last manifest body and the key it was built from.
type ManifestCache = Mutex<Option<(ManifestKey, Arc<Vec<u8>>)>>;

/// State shared by the connection threads.
#[derive(Default)]
struct SeedShared {
    /// Per-IP bucket and the time of its last charge.
    buckets: Mutex<HashMap<SocketAddr, (TokenBucket, u64)>>,
    /// The last manifest body and the (name, size, mtime) list it was built from.
    manifest: ManifestCache,
    live: AtomicUsize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinRef {
    pub number: u64,
    pub hash: B256,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chunk {
    pub segment: String,
    pub first: u64,
    pub last: u64,
    pub keccak: B256,
    pub bytes: u64,
    /// The chunk is frozen (XSEG v2, zstd frames): the seed serves its `.seg.v2` file.
    #[serde(default, skip_serializing_if = "is_false")]
    pub frozen: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    pub pin: PinRef,
    pub chunks: Vec<Chunk>,
    /// Retired archive-history epoch files, oldest first. Absent from a seed that retired none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<HistoryFile>,
    /// The `hist_retired` row of the seed, hex, when it offers history files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SeedError {
    #[error("seed: {0}")]
    Msg(String),
    #[error("manifest is not pinned")]
    NotPinned,
    #[error("chunk {} first {} hash mismatch", .segment, .first)]
    BadHash { segment: String, first: u64 },
    #[error("no seed remains for chunk {} first {}", .segment, .first)]
    NoSeed { segment: String, first: u64 },
    #[error("chunk {} first {} is not in the pins", .segment, .first)]
    ChunkNotPinned { segment: String, first: u64 },
    #[error("chunk {} first {} range or digest does not match its pin", .segment, .first)]
    ChunkPinMismatch { segment: String, first: u64 },
    #[error("chunk {} first {} size does not match its pin", .segment, .first)]
    ChunkSizeMismatch { segment: String, first: u64 },
    #[error("chunk {} first {} claims more than the {} bytes a chunk may hold", .segment, .first, MAX_CHUNK_BYTES)]
    ChunkTooLarge { segment: String, first: u64 },
    #[error("chunk {} first {} already exists in the datadir with another digest; refusing to replace it", .segment, .first)]
    ChunkConflict { segment: String, first: u64 },
}

/// The most bytes one chunk file may hold: the chunk ceiling of the segment writer plus the
/// largest single frame (a frame larger than the ceiling gets its own file, `xone_db::segments`).
/// A seed's claimed size above it is refused, and a download stops once it passes the size.
pub const MAX_CHUNK_BYTES: u64 = DEFAULT_CHUNK_BYTES + (256 << 20) + 16;

/// A `chunk <segment> <first> <last> <0x keccak256> [bytes]` line of the pins file. With
/// `bytes`, the size is pinned too; without it the size is only capped at `MAX_CHUNK_BYTES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkPin {
    pub segment: String,
    pub first: u64,
    pub last: u64,
    pub keccak: B256,
    pub bytes: Option<u64>,
}

/// The `chunk` lines of a pins file; other lines (block pins) are left to
/// `xone_sync::bootstrap::manifest::parse_pins`. `#` starts a comment.
pub fn parse_chunk_pins(text: &str) -> Result<Vec<ChunkPin>, SeedError> {
    let mut out: Vec<ChunkPin> = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.split('#').next().map_or("", str::trim);
        let mut it = l.split_whitespace();
        if it.next() != Some("chunk") {
            continue;
        }
        let bad = || {
            SeedError::Msg(format!(
                "pins line {}: expected chunk <segment> <first> <last> <0x keccak> [bytes]",
                i + 1
            ))
        };
        let (Some(seg), Some(first), Some(last), Some(k)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return Err(bad());
        };
        let bytes = it
            .next()
            .map(|b| b.parse::<u64>().map_err(|_| bad()))
            .transpose()?;
        if it.next().is_some() || bytes.is_some_and(|b| b > MAX_CHUNK_BYTES) {
            return Err(bad());
        }
        if segment_of(seg).is_none() {
            return Err(bad());
        }
        let first: u64 = first.parse().map_err(|_| bad())?;
        let last: u64 = last.parse().map_err(|_| bad())?;
        let keccak: B256 = k.parse().map_err(|_| bad())?;
        if last < first || out.iter().any(|p| p.segment == seg && p.first == first) {
            return Err(bad());
        }
        out.push(ChunkPin {
            segment: seg.into(),
            first,
            last,
            keccak,
            bytes,
        });
    }
    Ok(out)
}

/// The chunk lines that bind `m`, one per chunk, for a pins file (from a node you trust).
pub fn chunk_pin_lines(m: &Manifest) -> String {
    let mut s: String = m
        .chunks
        .iter()
        .map(|c| {
            format!(
                "chunk {} {} {} {} {}\n",
                c.segment, c.first, c.last, c.keccak, c.bytes
            )
        })
        .collect();
    for h in &m.history {
        s.push_str(&format!(
            "history {} {} {} {}\n",
            h.first, h.last, h.keccak, h.bytes
        ));
    }
    s
}

impl From<String> for SeedError {
    fn from(s: String) -> Self {
        Self::Msg(s)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn segment_of(name: &str) -> Option<Segment> {
    match name {
        "headers" => Some(Segment::Headers),
        "bodies" => Some(Segment::Bodies),
        "receipts" => Some(Segment::Receipts),
        _ => None,
    }
}

fn segment_name(s: Segment) -> &'static str {
    match s {
        Segment::Headers => "headers",
        Segment::Bodies => "bodies",
        Segment::Receipts => "receipts",
    }
}

fn file_keccak(path: &Path) -> Result<(B256, u64), SeedError> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = alloy_primitives::Keccak256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        let k = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((B256::from(h.finalize().0), n))
}

/// Closed chunks under `static_root` (`<datadir>/xone/static`): every `.seg`, or the `.seg.v2`
/// of a chunk whose freeze removed its `.seg`, except the highest-numbered chunk of each segment
/// (the active chunk).
pub fn list_closed(static_root: &Path) -> Result<Vec<(Segment, u64, PathBuf)>, SeedError> {
    let mut out = Vec::new();
    for s in Segment::ALL {
        let dir = static_root.join(segment_name(s));
        if !dir.exists() {
            continue;
        }
        let mut files: std::collections::BTreeMap<u64, PathBuf> = Default::default();
        for e in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = e.file_name();
            let name = name.to_string_lossy().into_owned();
            if let Some(stem) = name.strip_suffix(".seg.v2") {
                let first: u64 = stem
                    .parse()
                    .map_err(|_| format!("{}: not a chunk name", e.path().display()))?;
                files.entry(first).or_insert(e.path());
            } else if let Some(stem) = name.strip_suffix(".seg") {
                let first: u64 = stem
                    .parse()
                    .map_err(|_| format!("{}: not a chunk name", e.path().display()))?;
                files.insert(first, e.path());
            }
        }
        // The highest chunk is the active chunk and is never served.
        files.pop_last();
        for (first, path) in files {
            out.push((s, first, path));
        }
    }
    Ok(out)
}

/// Build a manifest for the closed chunks of `static_root`, bound to `pin`.
pub fn build_manifest(static_root: &Path, pin: PinRef) -> Result<Manifest, SeedError> {
    let mut chunks = Vec::new();
    for (s, first, path) in list_closed(static_root)? {
        let (keccak, bytes) = file_keccak(&path)?;
        let last = last_block_of(&path, first)?;
        let frozen = path.extension().is_some_and(|e| e == "v2");
        chunks.push(Chunk {
            segment: segment_name(s).into(),
            first,
            last,
            keccak,
            bytes,
            frozen,
        });
    }
    chunks.sort_by(|a, b| a.segment.cmp(&b.segment).then(a.first.cmp(&b.first)));
    let mut history = Vec::new();
    let mut retired = None;
    if let Some((row, files)) = published_history(static_root) {
        let r = xone_db::segments::history::Retired::decode(&row)
            .ok_or_else(|| SeedError::Msg("bad retirement row".into()))?;
        for (first, path) in files {
            let (keccak, bytes) = file_keccak(&path)?;
            history.push(HistoryFile {
                first,
                last: first + r.width - 1,
                keccak,
                bytes,
            });
        }
        retired = Some(alloy_primitives::hex::encode_prefixed(&row));
    }
    Ok(Manifest {
        version: VERSION.into(),
        pin,
        chunks,
        history,
        retired,
    })
}

fn last_block_of(_path: &Path, first: u64) -> Result<u64, SeedError> {
    // Closed files on the 100,000-block grid end at first+99_999 unless an
    // early cut was recorded; the importer uses keccak, not this range, as
    // the authority. The value is documentary.
    Ok(first.saturating_add(99_999))
}

pub fn parse_pin(s: &str) -> Result<PinRef, SeedError> {
    let s = s.trim();
    let (n, h) = s
        .split_once('=')
        .or_else(|| s.split_once(char::is_whitespace))
        .ok_or_else(|| SeedError::Msg("history.serve-pin: expected <number>=<0x hash>".into()))?;
    let number: u64 = n
        .trim()
        .parse()
        .map_err(|_| SeedError::Msg("history.serve-pin: number".into()))?;
    let hash: B256 = h
        .trim()
        .parse()
        .map_err(|_| SeedError::Msg("history.serve-pin: hash".into()))?;
    Ok(PinRef { number, hash })
}

/// Flag, then `<datadir>/history.pin`, else a zero pin (importers with real pins will refuse).
pub fn resolve_pin(flag: Option<&str>, datadir: &Path) -> Result<PinRef, SeedError> {
    if let Some(s) = flag.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_pin(s);
    }
    let p = datadir.join("history.pin");
    if p.exists() {
        let t = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if let Some(line) = t
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
        {
            return parse_pin(line);
        }
    }
    Ok(PinRef {
        number: 0,
        hash: B256::ZERO,
    })
}

/// The manifest must name a pinned checkpoint, and every chunk must match its
/// `chunk` pin exactly (segment, first, last, keccak256). A chunk with no pin,
/// another range or another digest refuses the whole manifest.
pub fn verify_manifest(
    m: &Manifest,
    pins: &[(u64, B256)],
    chunk_pins: &[ChunkPin],
) -> Result<(), SeedError> {
    if m.version != VERSION {
        return Err(SeedError::Msg(format!(
            "unsupported manifest version {}",
            m.version
        )));
    }
    if !pins
        .iter()
        .any(|(n, h)| *n == m.pin.number && *h == m.pin.hash)
    {
        return Err(SeedError::NotPinned);
    }
    let mut seen: Vec<(&str, u64)> = Vec::with_capacity(m.chunks.len());
    for c in &m.chunks {
        let (segment, first) = (c.segment.clone(), c.first);
        let Some(p) = chunk_pins
            .iter()
            .find(|p| p.segment == c.segment && p.first == c.first)
        else {
            return Err(SeedError::ChunkNotPinned { segment, first });
        };
        if c.bytes > MAX_CHUNK_BYTES {
            return Err(SeedError::ChunkTooLarge { segment, first });
        }
        if p.bytes.is_some_and(|b| b != c.bytes) {
            return Err(SeedError::ChunkSizeMismatch { segment, first });
        }
        if p.last != c.last
            || p.keccak != c.keccak
            || c.last < c.first
            || seen.contains(&(c.segment.as_str(), c.first))
        {
            return Err(SeedError::ChunkPinMismatch { segment, first });
        }
        seen.push((c.segment.as_str(), c.first));
    }
    Ok(())
}

/// Read-only HTTP seed of closed XSEG chunks.
pub struct HistoryServe {
    static_root: PathBuf,
    listen: String,
    pin: PinRef,
    stop: std::sync::Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl HistoryServe {
    pub fn new(static_root: PathBuf, listen: String, pin: PinRef) -> Self {
        Self {
            static_root,
            listen,
            pin,
            stop: std::sync::Arc::new(AtomicBool::new(false)),
            th: None,
        }
    }
}

impl Service for HistoryServe {
    fn name(&self) -> &str {
        "history-seed"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let l = TcpListener::bind(&self.listen)
            .map_err(|e| ServiceError(format!("history.serve {}: {e}", self.listen)))?;
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        let bound = l.local_addr().map_err(|e| ServiceError(e.to_string()))?;
        crate::endpoints::record("history-seed", bound);
        eprintln!("history: serving closed XSEG chunks on http://{bound}/");
        let root = self.static_root.clone();
        let pin = self.pin.clone();
        let stop = self.stop.clone();
        let shared = Arc::new(SeedShared::default());
        let th = thread::Builder::new()
            .name("history-seed".into())
            .spawn(move || loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match crate::endpoints::accept_blocking(&l) {
                    Ok((mut s, peer)) => {
                        if shared.live.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
                            shared.live.fetch_sub(1, Ordering::SeqCst);
                            let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        }
                        let root = root.clone();
                        let pin = pin.clone();
                        let shared = shared.clone();
                        let spawned = thread::Builder::new()
                            .name("history-seed-conn".into())
                            .spawn({
                                let shared = shared.clone();
                                move || {
                                    serve_one(s, peer, &root, &pin, &shared);
                                    shared.live.fetch_sub(1, Ordering::SeqCst);
                                }
                            });
                        if spawned.is_err() {
                            shared.live.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(_) => thread::sleep(Duration::from_millis(50)),
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

fn serve_one(mut s: TcpStream, peer: SocketAddr, root: &Path, pin: &PinRef, shared: &SeedShared) {
    let buckets = &shared.buckets;
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
    let mut buf = [0u8; 4096];
    let n = match s.read(&mut buf) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if method != "GET" {
        let _ = s.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }
    let mut range: Option<ByteRange> = None;
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            break;
        }
        if let Some(v) = line
            .split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("range"))
            .map(|(_, v)| v.trim())
        {
            range = parse_range(v);
            if range.is_none() {
                let _ = s.write_all(RANGE_NOT_SATISFIABLE);
                return;
            }
        }
    }
    if path == "/manifest" {
        // charged before the work
        if !admit(buckets, peer, MANIFEST_COST) {
            let _ = s.write_all(
                b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        let body = match cached_manifest(root, pin, &shared.manifest) {
            Ok(b) => b,
            Err(_) => {
                let _ = s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
        };
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(&body);
        return;
    }
    let Some(file) = resolve_chunk(root, path).or_else(|| resolve_history(root, path)) else {
        let _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    };
    let Some((mut f, total)) = File::open(&file)
        .ok()
        .and_then(|f| f.metadata().ok().map(|m| (f, m.len())))
    else {
        let _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    };
    // the window comes from the file size and the range, before any read
    let window = match byte_window(range, total) {
        Ok(w) => w,
        Err(()) => {
            let _ = s.write_all(RANGE_NOT_SATISFIABLE);
            return;
        }
    };
    let len = window.map_or(0, |(a, b)| b - a + 1);
    if !admit(buckets, peer, len) {
        let _ = s.write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }
    let (start, end_incl) = window.unwrap_or((0, 0));
    let Some(slice) = usize::try_from(len).ok().and_then(|n| {
        let mut buf = vec![0u8; n];
        f.seek(SeekFrom::Start(start)).ok()?;
        f.read_exact(&mut buf).ok()?;
        Some(buf)
    }) else {
        let _ = s.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    };
    let slice = &slice[..];
    if range.is_some() {
        let _ = write!(
            s,
            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end_incl}/{total}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            slice.len()
        );
    } else {
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            slice.len()
        );
    }
    let _ = s.write_all(slice);
}

const RANGE_NOT_SATISFIABLE: &[u8] =
    b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Time after which an unused bucket is full again, so its entry can go.
const IDLE_MS: u64 = BURST * 1000 / RATE;

fn admit(
    buckets: &Mutex<HashMap<SocketAddr, (TokenBucket, u64)>>,
    peer: SocketAddr,
    cost: u64,
) -> bool {
    let ip = SocketAddr::new(peer.ip(), 0);
    let now = now_ms();
    let mut g = match buckets.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if g.len() >= MAX_BUCKETS && !g.contains_key(&ip) {
        g.retain(|_, (_, last)| now.saturating_sub(*last) < IDLE_MS);
    }
    let (b, last) = g
        .entry(ip)
        .or_insert_with(|| (TokenBucket::new(BURST, RATE, now), now));
    *last = now;
    b.try_take(now, cost)
}

/// A parsed `Range: bytes=` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteRange {
    /// `a-` or `a-b`.
    From(u64, Option<u64>),
    /// `-n`: the last `n` bytes.
    Suffix(u64),
}

fn parse_range(v: &str) -> Option<ByteRange> {
    let v = v.strip_prefix("bytes=")?.trim();
    let (a, b) = v.split_once('-')?;
    if a.is_empty() {
        return Some(ByteRange::Suffix(b.parse().ok()?));
    }
    let start: u64 = a.parse().ok()?;
    let end = if b.is_empty() {
        None
    } else {
        Some(b.parse().ok()?)
    };
    Some(ByteRange::From(start, end))
}

/// The inclusive byte window of `range` over a file of `total` bytes: `Ok(None)` for an empty
/// body (empty file, no range), `Err` for 416 (a reversed range or a range over an empty
/// file never indexes).
fn byte_window(range: Option<ByteRange>, total: u64) -> Result<Option<(u64, u64)>, ()> {
    let last = match total.checked_sub(1) {
        Some(l) => l,
        None if range.is_none() => return Ok(None),
        None => return Err(()),
    };
    match range {
        None => Ok(Some((0, last))),
        Some(ByteRange::From(st, en)) => match en {
            _ if st > last => Err(()),
            Some(e) if e < st => Err(()),
            e => Ok(Some((st, e.unwrap_or(last).min(last)))),
        },
        Some(ByteRange::Suffix(0)) => Err(()),
        Some(ByteRange::Suffix(n)) => Ok(Some((total.saturating_sub(n), last))),
    }
}

/// The manifest body, rebuilt only when a closed file's name, size or mtime changed.
fn cached_manifest(
    root: &Path,
    pin: &PinRef,
    cache: &ManifestCache,
) -> Result<Arc<Vec<u8>>, SeedError> {
    let mut listed = list_closed(root)?;
    if let Some((_, files)) = published_history(root) {
        listed.extend(files.into_iter().map(|(f, p)| (Segment::Headers, f, p)));
    }
    let key: ManifestKey = listed
        .into_iter()
        .map(|(_, _, p)| {
            let m = fs::metadata(&p).ok();
            let size = m.as_ref().map_or(0, |m| m.len());
            let mtime = m.and_then(|m| m.modified().ok());
            (p, size, mtime)
        })
        .collect();
    let mut g = match cache.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some((k, body)) = g.as_ref() {
        if *k == key {
            return Ok(body.clone());
        }
    }
    let body = Arc::new(
        serde_json::to_vec_pretty(&build_manifest(root, pin.clone())?)
            .map_err(|e| SeedError::Msg(e.to_string()))?,
    );
    *g = Some((key, body.clone()));
    Ok(body)
}

fn resolve_chunk(root: &Path, path: &str) -> Option<PathBuf> {
    // /chunk/<segment>/<first>.seg
    let rest = path.strip_prefix("/chunk/")?;
    let (seg, file) = rest.split_once('/')?;
    let s = segment_of(seg)?;
    if !file.ends_with(".seg") || file.contains("..") || file.contains('/') {
        return None;
    }
    let first: u64 = file.trim_end_matches(".seg").parse().ok()?;
    let closed = list_closed(root).ok()?;
    closed
        .into_iter()
        .find(|(cs, cf, _)| *cs == s && *cf == first)
        .map(|(_, _, p)| p)
}

/// Fetch every chunk in the first pin-matching manifest, assigning seeds
/// round-robin, resuming with Range, verifying keccak, dropping a seed after
/// one bad chunk. Verified files are renamed into `dest` only after the hash
/// check; a mismatch is never left in the destination.
pub fn fetch_from_seeds(
    seeds: &[String],
    pins: &[(u64, B256)],
    chunk_pins: &[ChunkPin],
    dest: &Path,
) -> Result<Manifest, SeedError> {
    if seeds.is_empty() {
        return Err(SeedError::Msg("at least one --seed is required".into()));
    }
    let mut live: Vec<String> = seeds.to_vec();
    let mut chosen: Option<(String, Manifest)> = None;
    let mut failed = Vec::new();
    for url in &live {
        match fetch_manifest(url) {
            Ok(m) => match verify_manifest(&m, pins, chunk_pins) {
                Ok(()) => {
                    chosen = Some((url.clone(), m));
                    break;
                }
                Err(e) => failed.push(format!("{url}: {e}")),
            },
            Err(e) => failed.push(format!("{url}: {e}")),
        }
    }
    let Some((first_url, manifest)) = chosen else {
        return Err(SeedError::Msg(format!(
            "no seed offered a pinned manifest ({})",
            failed.join("; ")
        )));
    };
    let _ = first_url;
    // A chunk already in the datadir is never replaced: a different digest refuses the import
    // before anything is fetched.
    for ch in &manifest.chunks {
        existing_chunk_ok(ch, dest)?;
    }
    // chunks an earlier, interrupted seed stored as .seg.v2 are listed before more are fetched
    record_seeded_frozen(&manifest, dest)?;
    let mut idx = 0usize;
    for (i, ch) in manifest.chunks.iter().enumerate() {
        let mut left = live.clone();
        let mut last_err: Option<SeedError> = None;
        let mut ok = false;
        // round-robin start
        if !left.is_empty() {
            idx = (idx + i) % left.len();
            left.rotate_left(idx);
        }
        for url in left {
            match fetch_chunk(&url, ch, dest) {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(e) => {
                    if matches!(e, SeedError::ChunkConflict { .. }) {
                        return Err(e);
                    }
                    if matches!(e, SeedError::BadHash { .. }) || is_drop(&e) {
                        live.retain(|s| s != &url);
                    }
                    last_err = Some(e);
                }
            }
        }
        if !ok {
            return Err(last_err.unwrap_or(SeedError::NoSeed {
                segment: ch.segment.clone(),
                first: ch.first,
            }));
        }
        // list each frozen chunk as soon as it is stored, so a crash before the end of the seed
        // leaves no stored .seg.v2 that frozen.seed does not name
        record_seeded_frozen(&manifest, dest)?;
    }
    record_seeded_frozen(&manifest, dest)?;
    Ok(manifest)
}

/// `frozen.seed` in the static root: one `<segment> <first>` line per frozen chunk a seed
/// bootstrap stored as `<first>.seg.v2`. The store adds them to `frozen_xseg` when it opens
/// and removes the file.
pub const SEEDED_FROZEN_FILE: &str = "frozen.seed";

/// Whether the XSEG file at `path` has a version 2 (frozen, zstd) header.
fn file_is_v2(path: &Path) -> Result<bool, SeedError> {
    let f = xone_db::segments::OsFile::open_read_only(path)
        .map_err(|e| SeedError::Msg(format!("{}: {e}", path.display())))?;
    // a file that is not an XSEG file is stored as it is, under the v1 name
    Ok(xone_db::segments::freeze::read_head(&f).is_ok_and(|h| h.is_zstd()))
}

/// Lists every verified frozen chunk of `dest` in `frozen.seed`, merged with an earlier list,
/// through a synced temporary file and rename.
fn record_seeded_frozen(m: &Manifest, dest: &Path) -> Result<(), SeedError> {
    let path = dest.join(SEEDED_FROZEN_FILE);
    let mut rows: Vec<(String, u64)> = Vec::new();
    match fs::read_to_string(&path) {
        Ok(text) => {
            // the same lines the store accepts when it adopts the list: a malformed line is refused
            for (i, l) in text.lines().enumerate() {
                let l = l.trim();
                if l.is_empty() {
                    continue;
                }
                let mut it = l.split_whitespace();
                let parsed = match (it.next(), it.next(), it.next()) {
                    (Some(seg), Some(first), None) => {
                        segment_of(seg).zip(first.parse::<u64>().ok())
                    }
                    _ => None,
                };
                let Some((s, first)) = parsed else {
                    return Err(format!(
                        "{}: line {}: expected <segment> <first>",
                        path.display(),
                        i + 1
                    )
                    .into());
                };
                rows.push((segment_name(s).to_owned(), first));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display()).into()),
    }
    for ch in &m.chunks {
        let Some(s) = segment_of(&ch.segment) else {
            continue;
        };
        let v2 = dest
            .join(segment_name(s))
            .join(format!("{:010}.seg.v2", ch.first));
        if fs::symlink_metadata(&v2).is_ok() {
            rows.push((segment_name(s).to_owned(), ch.first));
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    rows.sort();
    rows.dedup();
    let body: String = rows.iter().map(|(s, f)| format!("{s} {f}\n")).collect();
    let tmp = dest.join(format!("{SEEDED_FROZEN_FILE}.tmp"));
    let write = || -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &path)?;
        File::open(dest)?.sync_all()
    };
    write().map_err(|e| format!("{}: {e}", path.display()).into())
}

fn is_drop(e: &SeedError) -> bool {
    match e {
        SeedError::Msg(s) => {
            s.contains("download")
                || s.contains("interrupted")
                || s.contains("connect")
                || s.contains("Connection")
        }
        _ => false,
    }
}

fn fetch_manifest(seed: &str) -> Result<Manifest, SeedError> {
    let url = format!("{}/manifest", seed.trim_end_matches('/'));
    let bytes = http_get(&url, None)?;
    serde_json::from_slice(&bytes).map_err(|e| SeedError::Msg(format!("{url}: {e}")))
}

fn fetch_chunk(seed: &str, ch: &Chunk, dest: &Path) -> Result<(), SeedError> {
    let s =
        segment_of(&ch.segment).ok_or_else(|| SeedError::Msg(format!("segment {}", ch.segment)))?;
    let rel = chunk_path(s, ch.first);
    // chunk_path is static/<seg>/<first>.seg; dest is the static root
    let name = format!("{:010}.seg", ch.first);
    let url = format!(
        "{}/chunk/{}/{}",
        seed.trim_end_matches('/'),
        ch.segment,
        name
    );
    if ch.bytes > MAX_CHUNK_BYTES {
        return Err(SeedError::ChunkTooLarge {
            segment: ch.segment.clone(),
            first: ch.first,
        });
    }
    // a committed chunk with the pinned digest is kept; one with another digest is refused
    if existing_chunk_ok(ch, dest)? {
        return Ok(());
    }
    let tmp = dest.join(segment_name(s)).join(format!("{name}.part"));
    if let Some(p) = tmp.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    if let Err(e) = http_get_to(&url, &tmp, ch.bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let (got, _) = file_keccak(&tmp)?;
    if got != ch.keccak {
        let _ = fs::remove_file(&tmp);
        return Err(SeedError::BadHash {
            segment: ch.segment.clone(),
            first: ch.first,
        });
    }
    // a frozen chunk is XSEG v2: keep it under its .seg.v2 name, which is the name the frozen
    // set (frozen_xseg) makes the reader open. The header decides, so a seed that does not set
    // the manifest flag is handled the same way.
    let final_name = if file_is_v2(&tmp)? {
        format!("{name}.v2")
    } else {
        name.clone()
    };
    let final_path = dest.join(segment_name(s)).join(&final_name);
    // hard_link fails when the name exists, so a chunk that appeared meanwhile is not replaced
    let linked = fs::hard_link(&tmp, &final_path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            existing_chunk_ok(ch, dest)?;
        }
        Err(e) => return Err(format!("{}: {e}", final_path.display()).into()),
    }
    let _ = rel;
    Ok(())
}

/// `Ok(true)` when `dest` already holds this chunk with the pinned digest, `Ok(false)` when it
/// holds none, and `ChunkConflict` when the file there has another digest.
fn existing_chunk_ok(ch: &Chunk, dest: &Path) -> Result<bool, SeedError> {
    let s =
        segment_of(&ch.segment).ok_or_else(|| SeedError::Msg(format!("segment {}", ch.segment)))?;
    let dir = dest.join(segment_name(s));
    let v1 = dir.join(format!("{:010}.seg", ch.first));
    let v2 = dir.join(format!("{:010}.seg.v2", ch.first));
    let from_v1 = fs::symlink_metadata(&v1).is_ok();
    let path = if from_v1 {
        v1.clone()
    } else if fs::symlink_metadata(&v2).is_ok() {
        v2.clone()
    } else {
        return Ok(false);
    };
    match file_keccak(&path) {
        Ok((k, _)) if k == ch.keccak => {
            // an older seed stored a frozen chunk under the v1 name: move it to its .seg.v2 name,
            // which the frozen set makes the reader open, so a reseed repairs that datadir
            if from_v1 && fs::symlink_metadata(&v2).is_err() && file_is_v2(&v1)? {
                fs::rename(&v1, &v2).map_err(|e| format!("{}: {e}", v2.display()))?;
                File::open(&dir)
                    .and_then(|d| d.sync_all())
                    .map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            Ok(true)
        }
        _ => Err(SeedError::ChunkConflict {
            segment: ch.segment.clone(),
            first: ch.first,
        }),
    }
}

fn allow_plaintext(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn http_get(url: &str, range: Option<(u64, Option<u64>)>) -> Result<Vec<u8>, SeedError> {
    let t = parse_target(url, ["https", "http"], "/").map_err(|e| format!("{url}: {e}"))?;
    if !t.tls && !allow_plaintext(&t.host) {
        return Err(SeedError::Msg(
            "plaintext HTTP is only allowed for a loopback host; use https://".into(),
        ));
    }
    let (mut stream, _) = connect(&t, allow_plaintext(&t.host), Duration::from_secs(10))
        .map_err(|e| format!("connect: {e}"))?;
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xone\r\nAccept: */*\r\nConnection: close\r\n",
        t.path,
        t.authority()
    );
    if let Some((st, en)) = range {
        match en {
            Some(e) => req.push_str(&format!("Range: bytes={st}-{e}\r\n")),
            None => req.push_str(&format!("Range: bytes={st}-\r\n")),
        }
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("request: {e}"))?;
    let (status, prefix) = read_head(&mut *stream)?;
    if status != 200 && status != 206 {
        return Err(SeedError::Msg(format!(
            "{url}: unexpected HTTP status {status}"
        )));
    }
    let mut body = Vec::new();
    copy_capped(&mut *stream, &prefix, &mut body, MAX_MANIFEST)?;
    Ok(body)
}

/// the largest `/manifest` reply read (a mainnet manifest lists a few thousand chunks).
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;

/// Writes `prefix` then the rest of `r` to `w`, failing once more than `max` bytes arrive
/// (a seed cannot make the importer hold or write more than it asked for).
fn copy_capped(
    r: &mut dyn Read,
    prefix: &[u8],
    w: &mut dyn Write,
    max: u64,
) -> Result<u64, SeedError> {
    let over = || SeedError::Msg(format!("reply larger than the {max} bytes expected"));
    let mut n = u64::try_from(prefix.len()).unwrap_or(u64::MAX);
    if n > max {
        return Err(over());
    }
    w.write_all(prefix).map_err(|e| format!("download: {e}"))?;
    let mut tmp = [0u8; 64 * 1024];
    loop {
        let k = match r.read(&mut tmp) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("download: {e}").into()),
        };
        n = n.saturating_add(k as u64);
        if n > max {
            return Err(over());
        }
        w.write_all(&tmp[..k])
            .map_err(|e| format!("download: {e}"))?;
    }
    Ok(n)
}

fn http_get_to(url: &str, dest: &Path, expected: u64) -> Result<(), SeedError> {
    let already = dest.metadata().map(|m| m.len()).unwrap_or(0);
    let t = parse_target(url, ["https", "http"], "/").map_err(|e| format!("{url}: {e}"))?;
    if !t.tls && !allow_plaintext(&t.host) {
        return Err(SeedError::Msg(
            "plaintext HTTP is only allowed for a loopback host; use https://".into(),
        ));
    }
    let (mut stream, _) = connect(&t, allow_plaintext(&t.host), Duration::from_secs(10))
        .map_err(|e| format!("connect: {e}"))?;
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xone\r\nAccept: */*\r\nConnection: close\r\n",
        t.path,
        t.authority()
    );
    if already > 0 {
        req.push_str(&format!("Range: bytes={already}-\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("request: {e}"))?;
    let (status, prefix) = read_head(&mut *stream)?;
    let mut file = if status == 206 && already > 0 {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?
    } else if status == 200 {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?
    } else {
        return Err(SeedError::Msg(format!(
            "{url}: unexpected HTTP status {status}"
        )));
    };
    let left = if status == 206 {
        expected.saturating_sub(already)
    } else {
        expected
    };
    copy_capped(&mut *stream, &prefix, &mut file, left)?;
    file.sync_all()
        .map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(())
}

/// The status of an HTTP reply and the body bytes read with its head.
fn read_head(stream: &mut dyn Read) -> Result<(u16, Vec<u8>), SeedError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("download: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = find_headers(&buf) {
            let header = std::str::from_utf8(&buf[..i]).map_err(|e| format!("headers: {e}"))?;
            let status = header
                .split("\r\n")
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| SeedError::Msg("bad status line".into()))?;
            return Ok((status, buf[i + 4..].to_vec()));
        }
        if buf.len() > 64 * 1024 {
            return Err(SeedError::Msg("response headers too large".into()));
        }
    }
    Err(SeedError::Msg("download interrupted".into()))
}

fn find_headers(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Start a one-shot in-process seed (tests and `xone snapshot import --seed`).
pub fn serve_dir(
    static_root: PathBuf,
    pin: PinRef,
    addr: &str,
) -> Result<(HistoryServe, String), SeedError> {
    let l = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    let bound = l.local_addr().map_err(|e| format!("bind: {e}"))?;
    drop(l);
    let mut svc = HistoryServe::new(static_root, bound.to_string(), pin);
    svc.start().map_err(|e| SeedError::Msg(e.0))?;
    // wait until it accepts
    let url = format!("http://{bound}");
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(2) {
        if fetch_manifest(&url).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok((svc, url))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn pin() -> PinRef {
        PinRef {
            number: 900,
            hash: B256::repeat_byte(0x11),
        }
    }

    fn pins() -> Vec<(u64, B256)> {
        vec![(900, B256::repeat_byte(0x11))]
    }

    fn write_chunks(root: &Path, n: usize, tag: u8) -> Vec<PathBuf> {
        let mut out = Vec::new();
        // two files per segment so the highest is "active" and unserved
        for s in Segment::ALL {
            let dir = root.join(segment_name(s));
            fs::create_dir_all(&dir).unwrap();
            for i in 0..=n {
                let first = (i as u64) * 100_000;
                let p = dir.join(format!("{first:010}.seg"));
                let mut body = vec![tag, s as u8, i as u8];
                body.extend_from_slice(&[0u8; 64]);
                body.extend_from_slice(segment_name(s).as_bytes());
                fs::write(&p, &body).unwrap();
                if i < n {
                    out.push(p);
                }
            }
        }
        out
    }

    fn keccak_of(p: &Path) -> B256 {
        file_keccak(p).unwrap().0
    }

    /// windows for reversed, suffix and empty-file ranges never index out of bounds.
    /// a seed reply larger than the chunk size the manifest names is refused before
    /// more than that is written, and the manifest read is capped.
    #[test]
    fn audit_gap1324_seed_replies_are_capped() {
        let mut out = Vec::new();
        let mut src: &[u8] = &[1u8; 10];
        assert_eq!(copy_capped(&mut src, &[0; 2], &mut out, 12).unwrap(), 12);
        let mut src: &[u8] = &[1u8; 11];
        let mut out = Vec::new();
        assert!(copy_capped(&mut src, &[0; 2], &mut out, 12).is_err());
        assert!(out.len() <= 12);
        assert!(copy_capped(&mut (&[][..]), &[0; 13], &mut Vec::new(), 12).is_err());
        // a live seed that answers a chunk with more bytes than expected
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
            let _ = s.write_all(&vec![7u8; 1 << 20]);
        });
        let d = std::env::temp_dir().join(format!("xone-seed-cap-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let dest = d.join("c.part");
        let e = http_get_to(
            &format!("http://127.0.0.1:{}/chunk", at.port()),
            &dest,
            4096,
        );
        assert!(e.is_err());
        assert!(dest.metadata().map(|m| m.len()).unwrap_or(0) <= 4096);
        let _ = srv.join();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn byte_windows_refuse_reversed_and_empty_ranges() {
        use ByteRange::{From, Suffix};
        assert_eq!(byte_window(Some(From(5, Some(2))), 10), Err(()));
        assert_eq!(byte_window(Some(From(10, None)), 10), Err(()));
        assert_eq!(byte_window(None, 0), Ok(None));
        assert_eq!(byte_window(Some(From(0, None)), 0), Err(()));
        assert_eq!(byte_window(Some(From(0, Some(0))), 10), Ok(Some((0, 0))));
        assert_eq!(byte_window(Some(From(2, Some(99))), 10), Ok(Some((2, 9))));
        assert_eq!(byte_window(Some(Suffix(3)), 10), Ok(Some((7, 9))));
        assert_eq!(byte_window(Some(Suffix(30)), 10), Ok(Some((0, 9))));
        assert_eq!(byte_window(Some(Suffix(0)), 10), Err(()));
        assert_eq!(parse_range("bytes=-4"), Some(Suffix(4)));
        assert_eq!(parse_range("bytes=x-4"), None);
    }

    fn raw_get(url: &str, path: &str, range: Option<&str>) -> String {
        let addr = url.trim_start_matches("http://");
        let mut c = TcpStream::connect(addr).unwrap();
        let extra = range.map(|r| format!("Range: {r}\r\n")).unwrap_or_default();
        write!(c, "GET {path} HTTP/1.1\r\nHost: x\r\n{extra}\r\n").unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// a reversed range gets 416, an empty chunk 200 with no body, bytes=0-0 one byte,
    /// and a second /manifest reuses the first body.
    #[test]
    fn seed_ranges_do_not_panic_and_the_manifest_is_cached() {
        let tmp = std::env::temp_dir().join(format!("xone-seed-1616-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let closed = write_chunks(&tmp, 2, 3);
        // the second closed headers chunk is made empty
        let empty = closed
            .iter()
            .find(|p| p.to_string_lossy().contains("headers") && p.ends_with("0000100000.seg"))
            .unwrap()
            .clone();
        fs::write(&empty, b"").unwrap();
        let (mut svc, url) = serve_dir(tmp.clone(), pin(), "127.0.0.1:0").unwrap();
        let rev = raw_get(&url, "/chunk/headers/0000000000.seg", Some("bytes=5-2"));
        assert!(rev.starts_with("HTTP/1.1 416"), "{rev}");
        let one = raw_get(&url, "/chunk/headers/0000000000.seg", Some("bytes=0-0"));
        assert!(one.starts_with("HTTP/1.1 206"), "{one}");
        assert!(one.contains("Content-Length: 1\r\n"), "{one}");
        let none = raw_get(&url, "/chunk/headers/0000100000.seg", None);
        assert!(none.starts_with("HTTP/1.1 200"), "{none}");
        assert!(none.contains("Content-Length: 0\r\n"), "{none}");
        // the server still answers after the bad ranges
        assert!(fetch_manifest(&url).is_ok());
        svc.stop();
        let cache = Mutex::new(None);
        let a = cached_manifest(&tmp, &pin(), &cache).unwrap();
        let b = cached_manifest(&tmp, &pin(), &cache).unwrap();
        assert!(Arc::ptr_eq(&a, &b), "second manifest was rebuilt");
        fs::write(&closed[0], b"changed").unwrap();
        let c = cached_manifest(&tmp, &pin(), &cache).unwrap();
        assert!(
            !Arc::ptr_eq(&a, &c),
            "a changed file must rebuild the manifest"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn three_seeds_one_bad_one_dropping_match_a_single_source() {
        let tmp = std::env::temp_dir().join(format!("xone-seed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let good = tmp.join("good");
        let dest_a = tmp.join("from-seeds");
        let dest_b = tmp.join("from-one");
        fs::create_dir_all(&good).unwrap();
        let closed = write_chunks(&good, 1, 7);
        assert!(!closed.is_empty());

        let p = pin();
        let (mut s1, url1) = serve_dir(good.clone(), p.clone(), "127.0.0.1:0").unwrap();
        // bad seed: advertises the good manifest but serves flipped bytes
        let bad_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_addr = bad_l.local_addr().unwrap();
        let good_man = build_manifest(&good, p.clone()).unwrap();
        let cp = parse_chunk_pins(&chunk_pin_lines(&good_man)).unwrap();
        let bad_th = thread::spawn(move || {
            for _ in 0..16 {
                let Ok((mut c, _)) = bad_l.accept() else {
                    break;
                };
                let mut b = [0u8; 2048];
                let _ = c.read(&mut b);
                let req = String::from_utf8_lossy(&b);
                if req.contains("/manifest") {
                    let body = serde_json::to_vec(&good_man).unwrap();
                    let _ = write!(
                        c,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = c.write_all(&body);
                } else {
                    let body = vec![0xffu8; 80];
                    let _ = write!(
                        c,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = c.write_all(&body);
                }
            }
        });
        let url2 = format!("http://{bad_addr}");
        // dropping seed: accept and close mid-body
        let drop_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let drop_addr = drop_l.local_addr().unwrap();
        let drop_root = good.clone();
        let drop_pin = p.clone();
        let drop_th = thread::spawn(move || {
            if let Ok((mut c, _)) = drop_l.accept() {
                let mut b = [0u8; 1024];
                let _ = c.read(&mut b);
                let req = String::from_utf8_lossy(&b);
                if req.contains("/manifest") {
                    let body =
                        serde_json::to_vec(&build_manifest(&drop_root, drop_pin).unwrap()).unwrap();
                    let _ = write!(
                        c,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = c.write_all(&body);
                } else {
                    // start a body then hang up
                    let _ = c.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nXXXX",
                    );
                }
            }
        });
        let url3 = format!("http://{drop_addr}");

        fs::create_dir_all(&dest_a).unwrap();
        fs::create_dir_all(&dest_b).unwrap();
        fetch_from_seeds(&[url2, url3, url1.clone()], &pins(), &cp, &dest_a).unwrap();
        fetch_from_seeds(std::slice::from_ref(&url1), &pins(), &cp, &dest_b).unwrap();

        for s in Segment::ALL {
            let name = format!("{:010}.seg", 0);
            let a = dest_a.join(segment_name(s)).join(&name);
            let b = dest_b.join(segment_name(s)).join(&name);
            let src = good.join(segment_name(s)).join(&name);
            assert_eq!(
                fs::read(&a).unwrap(),
                fs::read(&b).unwrap(),
                "{}",
                a.display()
            );
            assert_eq!(fs::read(&a).unwrap(), fs::read(&src).unwrap());
            assert_eq!(keccak_of(&a), keccak_of(&src));
        }

        s1.stop();
        drop(bad_th);
        let _ = drop_th.join();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_mismatched_chunk_is_not_written_into_the_datadir() {
        let tmp = std::env::temp_dir().join(format!("xone-seed-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let good = tmp.join("good");
        let bad = tmp.join("bad");
        let dest = tmp.join("dest");
        fs::create_dir_all(&good).unwrap();
        fs::create_dir_all(&bad).unwrap();
        fs::create_dir_all(&dest).unwrap();
        write_chunks(&good, 1, 1);
        write_chunks(&bad, 1, 2);
        let p = pin();
        let (mut s, url) = serve_dir(bad, p, "127.0.0.1:0").unwrap();
        // Use the good manifest hashes against the bad seed.
        let m = build_manifest(&good, pin()).unwrap();
        // Directly try fetch_chunk against the bad seed
        let err = fetch_chunk(&url, &m.chunks[0], &dest).unwrap_err();
        assert!(matches!(err, SeedError::BadHash { .. }), "{err:?}");
        let name = format!("{:010}.seg", m.chunks[0].first);
        let final_path = dest.join(&m.chunks[0].segment).join(&name);
        assert!(
            !final_path.exists(),
            "bad bytes must not land in the datadir"
        );
        s.stop();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn an_unpinned_manifest_is_refused() {
        let m = Manifest {
            version: VERSION.into(),
            pin: pin(),
            chunks: vec![],
            history: vec![],
            retired: None,
        };
        assert!(matches!(
            verify_manifest(&m, &[(1, B256::ZERO)], &[]),
            Err(SeedError::NotPinned)
        ));
        assert!(verify_manifest(&m, &pins(), &[]).is_ok());
    }

    fn seeded_manifest(tag: u8, name: &str) -> (PathBuf, Manifest) {
        let root = std::env::temp_dir().join(format!("xone-seed-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        write_chunks(&root, 2, tag);
        let m = build_manifest(&root, pin()).unwrap();
        (root, m)
    }

    #[test]
    fn every_chunk_must_match_its_pin() {
        let (root, m) = seeded_manifest(3, "bind");
        let cp = parse_chunk_pins(&chunk_pin_lines(&m)).unwrap();
        assert_eq!(cp.len(), m.chunks.len());
        // a valid manifest is accepted
        assert!(verify_manifest(&m, &pins(), &cp).is_ok());
        // a tampered digest
        let mut t = m.clone();
        t.chunks[1].keccak = B256::repeat_byte(0xee);
        assert!(matches!(
            verify_manifest(&t, &pins(), &cp),
            Err(SeedError::ChunkPinMismatch { .. })
        ));
        // a wrong range: same start, another end
        let mut r = m.clone();
        r.chunks[0].last += 1;
        assert!(matches!(
            verify_manifest(&r, &pins(), &cp),
            Err(SeedError::ChunkPinMismatch { .. })
        ));
        // a wrong range: another start has no pin
        let mut f = m.clone();
        f.chunks[0].first += 1;
        assert!(matches!(
            verify_manifest(&f, &pins(), &cp),
            Err(SeedError::ChunkNotPinned { .. })
        ));
        // a chunk with no pin
        let short: Vec<ChunkPin> = cp[1..].to_vec();
        assert!(matches!(
            verify_manifest(&m, &pins(), &short),
            Err(SeedError::ChunkNotPinned { .. })
        ));
        // the same chunk listed twice
        let mut d = m.clone();
        d.chunks.push(d.chunks[0].clone());
        assert!(matches!(
            verify_manifest(&d, &pins(), &cp),
            Err(SeedError::ChunkPinMismatch { .. })
        ));
        // no chunk pins at all fails closed
        assert!(matches!(
            verify_manifest(&m, &pins(), &[]),
            Err(SeedError::ChunkNotPinned { .. })
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_seed_echoing_the_pin_with_other_chunks_installs_nothing() {
        let (good, gm) = seeded_manifest(4, "echo-good");
        let (bad, _) = seeded_manifest(5, "echo-bad");
        let cp = parse_chunk_pins(&chunk_pin_lines(&gm)).unwrap();
        let dest = good.with_extension("dest");
        let _ = fs::remove_dir_all(&dest);
        fs::create_dir_all(&dest).unwrap();
        // the bad seed names the pinned checkpoint and digests that match its own files
        let (mut sb, url_bad) = serve_dir(bad.clone(), pin(), "127.0.0.1:0").unwrap();
        let err =
            fetch_from_seeds(std::slice::from_ref(&url_bad), &pins(), &cp, &dest).unwrap_err();
        assert!(err.to_string().contains("pinned manifest"), "{err}");
        for c in &gm.chunks {
            let f = dest.join(&c.segment).join(format!("{:010}.seg", c.first));
            assert!(!f.exists(), "unbound chunk installed: {}", f.display());
        }
        // an honest seed still imports, after the bad one is skipped
        let (mut sg, url_good) = serve_dir(good.clone(), pin(), "127.0.0.1:0").unwrap();
        let got = fetch_from_seeds(&[url_bad, url_good], &pins(), &cp, &dest).unwrap();
        assert_eq!(got, gm);
        sb.stop();
        sg.stop();
        for d in [&good, &bad, &dest] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn a_committed_chunk_is_kept_when_its_digest_matches_and_refused_when_not() {
        let (good, gm) = seeded_manifest(6, "keep-good");
        let cp = parse_chunk_pins(&chunk_pin_lines(&gm)).unwrap();
        let dest = good.with_extension("dest");
        let _ = fs::remove_dir_all(&dest);
        let first = &gm.chunks[0];
        let path = dest
            .join(&first.segment)
            .join(format!("{:010}.seg", first.first));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(
            good.join(&first.segment)
                .join(format!("{:010}.seg", first.first)),
            &path,
        )
        .unwrap();
        // same digest: skipped, so no seed is needed for that chunk
        fetch_chunk("http://127.0.0.1:1", first, &dest).unwrap();
        assert!(!path.with_extension("seg.part").exists());
        // another digest: refused, and the committed bytes stay
        fs::write(&path, b"committed state").unwrap();
        let (mut sg, url) = serve_dir(good.clone(), pin(), "127.0.0.1:0").unwrap();
        let err = fetch_chunk(&url, first, &dest).unwrap_err();
        assert!(matches!(err, SeedError::ChunkConflict { .. }), "{err:?}");
        // the whole import refuses before it fetches or installs any other chunk
        let err = fetch_from_seeds(std::slice::from_ref(&url), &pins(), &cp, &dest).unwrap_err();
        assert!(matches!(err, SeedError::ChunkConflict { .. }), "{err:?}");
        assert_eq!(fs::read(&path).unwrap(), b"committed state");
        let installed = gm
            .chunks
            .iter()
            .filter(|c| {
                dest.join(&c.segment)
                    .join(format!("{:010}.seg", c.first))
                    .exists()
            })
            .count();
        assert_eq!(installed, 1, "only the committed chunk is in the datadir");
        sg.stop();
        for d in [&good, &dest] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn the_size_of_a_chunk_is_pinned_or_capped() {
        let (root, m) = seeded_manifest(7, "size");
        let cp = parse_chunk_pins(&chunk_pin_lines(&m)).unwrap();
        assert_eq!(cp[0].bytes, Some(m.chunks[0].bytes));
        assert!(verify_manifest(&m, &pins(), &cp).is_ok());
        // a pinned size that the manifest does not claim
        let mut p = cp.clone();
        p[0].bytes = Some(m.chunks[0].bytes + 1);
        assert!(matches!(
            verify_manifest(&m, &pins(), &p),
            Err(SeedError::ChunkSizeMismatch { .. })
        ));
        // a pin without a size accepts the claimed size up to the chunk limit, not above it
        let mut open = cp.clone();
        open[0].bytes = None;
        assert!(verify_manifest(&m, &pins(), &open).is_ok());
        let mut huge = m.clone();
        huge.chunks[0].bytes = MAX_CHUNK_BYTES + 1;
        assert!(matches!(
            verify_manifest(&huge, &pins(), &open),
            Err(SeedError::ChunkTooLarge { .. })
        ));
        assert!(parse_chunk_pins(&format!(
            "chunk headers 0 9 {} {}",
            B256::ZERO,
            MAX_CHUNK_BYTES + 1
        ))
        .is_err());
        // a seed that sends more than the size stops the download: the file stays within the
        // size and nothing is installed
        let dest = root.with_extension("dest");
        let _ = fs::remove_dir_all(&dest);
        fs::create_dir_all(&dest).unwrap();
        let (mut s, url) = serve_dir(root.clone(), pin(), "127.0.0.1:0").unwrap();
        let mut short = m.chunks[0].clone();
        short.bytes = 8;
        assert!(short.bytes < m.chunks[0].bytes);
        let err = fetch_chunk(&url, &short, &dest).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
        let seg = dest.join(&short.segment);
        let left: Vec<_> = fs::read_dir(&seg).unwrap().collect();
        assert!(left.is_empty(), "no partial file is left: {left:?}");
        // a claim above the limit is refused before any request
        let mut claim = m.chunks[0].clone();
        claim.bytes = u64::MAX;
        assert!(matches!(
            fetch_chunk("http://127.0.0.1:1", &claim, &dest),
            Err(SeedError::ChunkTooLarge { .. })
        ));
        s.stop();
        for d in [&root, &dest] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn chunk_pin_lines_parse_strictly() {
        let k = B256::repeat_byte(0x22);
        let text = format!(
            "# pins\n900 {}\nchunk headers 0 99999 {k} # c\n",
            B256::repeat_byte(0x11)
        );
        let cp = parse_chunk_pins(&text).unwrap();
        assert_eq!(
            cp,
            vec![ChunkPin {
                segment: "headers".into(),
                first: 0,
                last: 99_999,
                keccak: k,
                bytes: None
            }]
        );
        let sized = parse_chunk_pins(&format!("chunk bodies 0 9 {k} 1234")).unwrap();
        assert_eq!(sized[0].bytes, Some(1234));
        for bad in [
            format!("chunk state 0 9 {k}"),
            format!("chunk headers 9 0 {k}"),
            "chunk headers 0 9 0x12".to_owned(),
            format!("chunk headers 0 9 {k} extra"),
            format!("chunk headers 0 9 {k} 12 extra"),
            format!("chunk headers 0 9 {k}\nchunk headers 0 9 {k}"),
        ] {
            assert!(parse_chunk_pins(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn frozen_chunks_are_listed_and_served_once_their_v1_file_is_gone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_chunks(root, 3, 7);
        // chunks 0 and 100000 of headers are frozen: v1 removed, v2 in its place
        let h = root.join("headers");
        for first in [0u64, 100_000] {
            let v1 = h.join(format!("{first:010}.seg"));
            std::fs::rename(&v1, h.join(format!("{first:010}.seg.v2"))).unwrap();
        }
        let listed: Vec<(Segment, u64)> = list_closed(root)
            .unwrap()
            .into_iter()
            .filter(|(s, ..)| *s == Segment::Headers)
            .map(|(s, f, _)| (s, f))
            .collect();
        assert_eq!(
            listed,
            vec![
                (Segment::Headers, 0),
                (Segment::Headers, 100_000),
                (Segment::Headers, 200_000)
            ]
        );
        let m = build_manifest(root, pin()).unwrap();
        assert!(m
            .chunks
            .iter()
            .any(|c| c.segment == "headers" && c.first == 0));
        assert!(resolve_chunk(root, "/chunk/headers/0000000000.seg").is_some());
    }

    #[test]
    fn history_pins_parse_strictly_and_bind_the_retirement_row() {
        use xone_db::segments::{history, OsDir, SegDir};
        let tmp = tempfile::tempdir().unwrap();
        let dir = OsDir::open(tmp.path()).unwrap();
        let mut files = Vec::new();
        for i in 0..2u64 {
            let name = history::path(i * 10);
            let mut w =
                history::Writer::new(dir.create(&name).unwrap(), i * 10, i * 10 + 10).unwrap();
            w.push(0, &[i as u8 + 1; 32], 3 + i * 10, &[1]).unwrap();
            files.push(w.finish().unwrap());
        }
        let row = history::Retired {
            width: 10,
            end: 20,
            files: files.clone(),
        }
        .encode();
        let hist: Vec<HistoryFile> = files
            .iter()
            .enumerate()
            .map(|(i, f)| HistoryFile {
                first: i as u64 * 10,
                last: i as u64 * 10 + 9,
                keccak: f.digest,
                bytes: f.len,
            })
            .collect();
        let m = Manifest {
            version: VERSION.into(),
            pin: pin(),
            chunks: vec![],
            history: hist.clone(),
            retired: Some(alloy_primitives::hex::encode_prefixed(&row)),
        };
        let text = chunk_pin_lines(&m);
        assert!(parse_chunk_pins(&text).unwrap().is_empty());
        let pins = parse_history_pins(&text).unwrap();
        assert_eq!(pins.len(), 2);
        assert_eq!(verify_history(&m, &pins).unwrap(), Some(row.clone()));
        // not pinned
        assert!(verify_history(&m, &pins[..1]).is_err());
        // a changed digest in the manifest
        let mut bad = m.clone();
        bad.history[1].keccak = B256::repeat_byte(9);
        assert!(verify_history(&bad, &pins).is_err());
        // a row that names other files
        let mut bad = m.clone();
        bad.retired = None;
        assert!(verify_history(&bad, &pins).is_err());
        assert!(parse_history_pins("history 0 9").is_err());
        assert!(parse_history_pins("history 9 0 0x00").is_err());
    }

    #[test]
    fn a_seed_serves_published_history_and_the_bootstrap_fetches_and_verifies_it() {
        use xone_db::{
            mdbx::{Env, T},
            segments::{history, OsDir, SegDir},
        };
        let src = tempfile::tempdir().unwrap();
        let store = src.path();
        let dir = OsDir::open(store).unwrap();
        write_chunks(&store.join("static"), 2, 3);
        let mut files = Vec::new();
        for i in 0..2u64 {
            let name = history::path(i * 10);
            let mut w =
                history::Writer::new(dir.create(&name).unwrap(), i * 10, i * 10 + 10).unwrap();
            w.push(1, &[i as u8 + 1; 64], 3 + i * 10, &[2; 32]).unwrap();
            files.push(w.finish().unwrap());
        }
        // a file a stopped retirement left before publication is not served
        std::fs::write(store.join("static/history/0000000020.hist"), b"unpublished").unwrap();
        let row = history::Retired {
            width: 10,
            end: 20,
            files,
        }
        .encode();
        let env = Env::open(&store.join("chain.mdbx"), &["Meta"]).unwrap();
        let tx = env.write().unwrap();
        tx.put(T::Meta, b"hist_retired", &row).unwrap();
        tx.commit().unwrap();
        drop(env);
        let root = store.join("static");
        let m = build_manifest(&root, pin()).unwrap();
        assert_eq!(m.history.len(), 2);
        let text = chunk_pin_lines(&m);
        let (_svc, url) = serve_dir(root.clone(), pin(), "127.0.0.1:0").unwrap();
        let pins = parse_history_pins(&text).unwrap();
        let row2 = verify_history(&m, &pins).unwrap().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let n =
            fetch_history_from_seeds(std::slice::from_ref(&url), &m, &row2, dest.path()).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            std::fs::read(dest.path().join("history/retired.row")).unwrap(),
            row
        );
        for i in 0..2u64 {
            let name = format!("history/{:010}.hist", i * 10);
            assert_eq!(
                std::fs::read(root.join(&name)).unwrap(),
                std::fs::read(dest.path().join(&name)).unwrap()
            );
        }
        assert!(!dest.path().join("history/0000000020.hist").exists());
        // a changed file on the seed is refused and not left in the destination
        let p = root.join("history/0000000010.hist");
        let mut b = std::fs::read(&p).unwrap();
        b[40] ^= 1;
        std::fs::write(&p, b).unwrap();
        let dest2 = tempfile::tempdir().unwrap();
        assert!(fetch_history_from_seeds(&[url], &m, &row2, dest2.path()).is_err());
        assert!(!dest2.path().join("history/0000000010.hist").exists());
        assert!(!dest2.path().join("history/retired.row").exists());
    }

    /// A frozen chunk is seeded as <first>.seg.v2 and listed in frozen.seed; once the store opens
    /// and records it in frozen_xseg, a freeze round skips it instead of failing with "already v2".
    #[test]
    fn a_seeded_frozen_chunk_is_stored_as_v2_and_a_freeze_round_skips_it() {
        use xone_db::segments::{
            chunk_path, frame,
            freeze::{build_frozen, v2_path},
            OsDir, Segs,
        };
        use xone_sync::mdbx::{Config, MdbxStore};
        let src = tempfile::tempdir().unwrap();
        let root = src.path().join("static");
        let dir = OsDir::open(src.path()).unwrap();
        let mut segs = Segs::new(dir.clone(), 100_000);
        // headers chunks 0 and 100000 are closed, 200000 is active; chunk 0 is frozen
        for s in Segment::ALL {
            for c in [0u64, 100_000, 200_000] {
                let mut frames = Vec::new();
                for b in 0..3u64 {
                    frames.extend_from_slice(&frame(c + b, &[s as u8, b as u8, 7]));
                }
                segs.write_chunk(s, c, &frames).unwrap();
            }
        }
        let job = segs.freeze_job(Segment::Headers, 0).unwrap();
        build_frozen(&dir, &job, &Default::default()).unwrap();
        std::fs::remove_file(src.path().join(chunk_path(Segment::Headers, 0))).unwrap();
        assert!(src.path().join(v2_path(Segment::Headers, 0)).exists());
        let m = build_manifest(&root, pin()).unwrap();
        let frozen: Vec<_> = m.chunks.iter().filter(|c| c.frozen).collect();
        assert_eq!(frozen.len(), 1);
        assert_eq!(
            (frozen[0].segment.as_str(), frozen[0].first),
            ("headers", 0)
        );
        let text = chunk_pin_lines(&m);
        let cp = parse_chunk_pins(&text).unwrap();
        let (_svc, url) = serve_dir(root.clone(), pin(), "127.0.0.1:0").unwrap();
        let dest = tempfile::tempdir().unwrap();
        fetch_from_seeds(&[url], &pins(), &cp, dest.path()).unwrap();
        let h = dest.path().join("headers");
        assert!(h.join("0000000000.seg.v2").exists());
        assert!(!h.join("0000000000.seg").exists());
        assert!(h.join("0000100000.seg").exists());
        assert_eq!(
            std::fs::read_to_string(dest.path().join(SEEDED_FROZEN_FILE)).unwrap(),
            "headers 0\n"
        );
        // the seeded tree becomes the static tree of a fresh store
        let store_dir = tempfile::tempdir().unwrap();
        std::fs::rename(dest.path(), store_dir.path().join("static")).unwrap();
        let open = || {
            MdbxStore::open(
                &store_dir.path().join("chain.mdbx"),
                OsDir::open(store_dir.path()).unwrap(),
                Config {
                    retention: 8,
                    per_file: 100_000,
                    max_chunk_bytes: 0,
                    preimages: Default::default(),
                    readahead: Default::default(),
                    group_commit: None,
                    disk_state: false,
                    cache_mb: 0,
                    trie_cache_mb: 0,
                    geometry: Default::default(),
                },
            )
            .unwrap()
        };
        let mut store = open();
        assert!(store.is_frozen(Segment::Headers, 0));
        assert!(!store_dir
            .path()
            .join("static")
            .join(SEEDED_FROZEN_FILE)
            .exists());
        // a freeze round finds no unfrozen closed chunk below the floor and fails nothing
        let mut skip = Vec::new();
        while let Some((job, _)) = store.freeze_next(200_000, &skip).unwrap() {
            assert_ne!((job.segment, job.chunk), (Segment::Headers, 0));
            skip.push((job.segment, job.chunk));
        }
        drop(store);
        // the frozen set is durable
        let store = open();
        assert!(store.is_frozen(Segment::Headers, 0));
    }

    /// A datadir an older seed filled keeps its frozen chunk as <first>.seg: reseeding moves it to
    /// <first>.seg.v2 and lists it in frozen.seed. An earlier frozen.seed with a malformed line is
    /// refused, as the store refuses it.
    #[test]
    fn reseeding_moves_an_old_frozen_chunk_to_v2_and_a_malformed_list_is_refused() {
        use xone_db::segments::{
            chunk_path,
            freeze::{build_frozen, v2_path},
            OsDir, Segs,
        };
        let src = tempfile::tempdir().unwrap();
        let root = src.path().join("static");
        let dir = OsDir::open(src.path()).unwrap();
        let mut segs = Segs::new(dir.clone(), 100_000);
        for s in Segment::ALL {
            for c in [0u64, 100_000, 200_000] {
                let mut frames = Vec::new();
                for b in 0..3u64 {
                    frames.extend_from_slice(&xone_db::segments::frame(
                        c + b,
                        &[s as u8, b as u8, 7],
                    ));
                }
                segs.write_chunk(s, c, &frames).unwrap();
            }
        }
        let job = segs.freeze_job(Segment::Headers, 0).unwrap();
        build_frozen(&dir, &job, &Default::default()).unwrap();
        std::fs::remove_file(src.path().join(chunk_path(Segment::Headers, 0))).unwrap();
        let m = build_manifest(&root, pin()).unwrap();
        let cp = parse_chunk_pins(&chunk_pin_lines(&m)).unwrap();
        let (_svc, url) = serve_dir(root.clone(), pin(), "127.0.0.1:0").unwrap();
        let dest = tempfile::tempdir().unwrap();
        fetch_from_seeds(std::slice::from_ref(&url), &pins(), &cp, dest.path()).unwrap();
        let h = dest.path().join("headers");
        // the layout an older seed left: the frozen bytes under the v1 name, and no list
        std::fs::rename(h.join("0000000000.seg.v2"), h.join("0000000000.seg")).unwrap();
        std::fs::remove_file(dest.path().join(SEEDED_FROZEN_FILE)).unwrap();
        assert!(src.path().join(v2_path(Segment::Headers, 0)).exists());
        fetch_from_seeds(std::slice::from_ref(&url), &pins(), &cp, dest.path()).unwrap();
        assert!(h.join("0000000000.seg.v2").exists());
        assert!(!h.join("0000000000.seg").exists());
        assert_eq!(
            std::fs::read_to_string(dest.path().join(SEEDED_FROZEN_FILE)).unwrap(),
            "headers 0\n"
        );
        for bad in [
            "headers 0\nheaders\n",
            "state 0\n",
            "headers 0 extra\n",
            "headers x\n",
        ] {
            std::fs::write(dest.path().join(SEEDED_FROZEN_FILE), bad).unwrap();
            let e = fetch_from_seeds(std::slice::from_ref(&url), &pins(), &cp, dest.path())
                .unwrap_err()
                .to_string();
            assert!(e.contains("expected <segment> <first>"), "{bad:?}: {e}");
        }
    }
}

/// One retired archive-history epoch file (`static/history/<first>.hist`) a seed offers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryFile {
    pub first: u64,
    /// Last block of the epoch.
    pub last: u64,
    pub keccak: B256,
    pub bytes: u64,
}

/// A `history <first> <last> <0x keccak> [bytes]` line of the pins file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPin {
    pub first: u64,
    pub last: u64,
    pub keccak: B256,
    pub bytes: Option<u64>,
}

/// The most bytes one retired history file may hold.
pub const MAX_HISTORY_BYTES: u64 = 4 << 30;

/// The `history` lines of a pins file; other lines are left to the other parsers.
pub fn parse_history_pins(text: &str) -> Result<Vec<HistoryPin>, SeedError> {
    let mut out: Vec<HistoryPin> = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.split('#').next().map_or("", str::trim);
        let mut it = l.split_whitespace();
        if it.next() != Some("history") {
            continue;
        }
        let bad = || {
            SeedError::Msg(format!(
                "pins line {}: expected history <first> <last> <0x keccak> [bytes]",
                i + 1
            ))
        };
        let (Some(first), Some(last), Some(k)) = (it.next(), it.next(), it.next()) else {
            return Err(bad());
        };
        let bytes = it
            .next()
            .map(|b| b.parse::<u64>().map_err(|_| bad()))
            .transpose()?;
        if it.next().is_some() || bytes.is_some_and(|b| b > MAX_HISTORY_BYTES) {
            return Err(bad());
        }
        let first: u64 = first.parse().map_err(|_| bad())?;
        let last: u64 = last.parse().map_err(|_| bad())?;
        let keccak: B256 = k.parse().map_err(|_| bad())?;
        if last < first || out.iter().any(|p| p.first == first) {
            return Err(bad());
        }
        out.push(HistoryPin {
            first,
            last,
            keccak,
            bytes,
        });
    }
    Ok(out)
}

fn history_name(first: u64) -> String {
    format!("{first:010}.hist")
}

/// The published retirement of the datadir whose segment tree is `static_root`, with the path of
/// each published file. Only files the `hist_retired` row names are offered: a file a stopped
/// retirement left before its publication is not. `None` when the datadir retired nothing or its
/// `chain.mdbx` is not beside the tree.
type PublishedHistory = (Vec<u8>, Vec<(u64, PathBuf)>);

fn published_history(static_root: &Path) -> Option<PublishedHistory> {
    let db = static_root.parent()?.join("chain.mdbx");
    if !db.exists() {
        return None;
    }
    let env = match xone_db::mdbx::Env::open_read_only(&db) {
        Ok(env) => env,
        Err(e) => {
            tracing::warn!(
                "seed: cannot open {} to offer retired history: {e}",
                db.display()
            );
            return None;
        }
    };
    let row = match env.read() {
        Ok(rd) => match rd.get(xone_db::mdbx::T::Meta, b"hist_retired") {
            Ok(row) => row?,
            Err(e) => {
                tracing::warn!(
                    "seed: cannot read the retirement row of {}: {e}",
                    db.display()
                );
                return None;
            }
        },
        Err(e) => {
            tracing::warn!("seed: cannot read {}: {e}", db.display());
            return None;
        }
    };
    let retired = xone_db::segments::history::Retired::decode(&row)?;
    let files = (0..retired.files.len() as u64)
        .map(|i| {
            let first = i * retired.width;
            (first, static_root.join("history").join(history_name(first)))
        })
        .collect();
    Some((row, files))
}

/// Checks the retired history a manifest offers against the pins and its retirement row: every
/// file is pinned with the same range, digest and size, the files are epochs `0..end` of one
/// width, and the row names exactly these files.
pub fn verify_history(m: &Manifest, pins: &[HistoryPin]) -> Result<Option<Vec<u8>>, SeedError> {
    if m.history.is_empty() {
        return Ok(None);
    }
    let row = m
        .retired
        .as_deref()
        .and_then(|h| alloy_primitives::hex::decode(h.trim_start_matches("0x")).ok())
        .ok_or_else(|| SeedError::Msg("manifest history without its retirement row".into()))?;
    let retired = xone_db::segments::history::Retired::decode(&row)
        .ok_or_else(|| SeedError::Msg("manifest retirement row does not decode".into()))?;
    if retired.files.len() != m.history.len() {
        return Err(SeedError::Msg(
            "manifest retirement row names another number of files".into(),
        ));
    }
    let mut next = 0u64;
    for (h, info) in m.history.iter().zip(&retired.files) {
        let segment = "history".to_string();
        let first = h.first;
        let Some(p) = pins.iter().find(|p| p.first == h.first) else {
            return Err(SeedError::ChunkNotPinned { segment, first });
        };
        if h.bytes > MAX_HISTORY_BYTES {
            return Err(SeedError::ChunkTooLarge { segment, first });
        }
        if p.bytes.is_some_and(|b| b != h.bytes) {
            return Err(SeedError::ChunkSizeMismatch { segment, first });
        }
        if p.last != h.last || p.keccak != h.keccak || h.first != next {
            return Err(SeedError::ChunkPinMismatch { segment, first });
        }
        if info.digest != h.keccak
            || info.len != h.bytes
            || h.last.checked_add(1) != Some(h.first + retired.width)
        {
            return Err(SeedError::Msg(format!(
                "history file {first} differs from the retirement row"
            )));
        }
        next = h.first + retired.width;
    }
    if next != retired.end {
        return Err(SeedError::Msg(
            "manifest retirement row ends elsewhere".into(),
        ));
    }
    Ok(Some(row))
}

fn fetch_history(seed: &str, h: &HistoryFile, dest: &Path) -> Result<(), SeedError> {
    let dir = dest.join("history");
    let name = history_name(h.first);
    let final_path = dir.join(&name);
    let url = format!("{}/history/{name}", seed.trim_end_matches('/'));
    let segment = "history".to_string();
    if fs::symlink_metadata(&final_path).is_ok() {
        return match file_keccak(&final_path) {
            Ok((k, _)) if k == h.keccak => Ok(()),
            _ => Err(SeedError::ChunkConflict {
                segment,
                first: h.first,
            }),
        };
    }
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!("{name}.part"));
    let _ = fs::remove_file(&tmp);
    if let Err(e) = http_get_to(&url, &tmp, h.bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let checked = (|| {
        let (got, _) = file_keccak(&tmp)?;
        if got != h.keccak {
            return Err(SeedError::BadHash {
                segment: segment.clone(),
                first: h.first,
            });
        }
        // the file reads as a history epoch of the range the manifest names
        let f = xone_db::segments::OsFile::open_read_only(&tmp)
            .map_err(|e| SeedError::Msg(format!("{}: {e}", tmp.display())))?;
        let hf = xone_db::segments::history::HistFile::open(f)
            .map_err(|e| SeedError::Msg(format!("history file {}: {e}", h.first)))?;
        if (hf.first, hf.end) != (h.first, h.last + 1) {
            return Err(SeedError::Msg(format!(
                "history file {} covers {}..{}, not {}..{}",
                h.first,
                hf.first,
                hf.end,
                h.first,
                h.last + 1
            )));
        }
        Ok(())
    })();
    if let Err(e) = checked {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let linked = fs::hard_link(&tmp, &final_path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match file_keccak(&final_path) {
            Ok((k, _)) if k == h.keccak => Ok(()),
            _ => Err(SeedError::ChunkConflict {
                segment,
                first: h.first,
            }),
        },
        Err(e) => Err(format!("{}: {e}", final_path.display()).into()),
    }
}

/// Fetches the retired history files of a verified manifest, each from the seeds in turn, and
/// writes the verified retirement row beside them (`static/history/retired.row`) so the datadir
/// publishes it when it opens as an archive. Returns the number of files.
pub fn fetch_history_from_seeds(
    seeds: &[String],
    m: &Manifest,
    row: &[u8],
    dest: &Path,
) -> Result<usize, SeedError> {
    for (i, h) in m.history.iter().enumerate() {
        let mut last_err = None;
        let mut ok = false;
        let n = seeds.len().max(1);
        for k in 0..seeds.len() {
            let url = &seeds[(i + k) % n];
            match fetch_history(url, h, dest) {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(e) => {
                    if matches!(e, SeedError::ChunkConflict { .. }) {
                        return Err(e);
                    }
                    last_err = Some(e);
                }
            }
        }
        if !ok {
            return Err(last_err.unwrap_or(SeedError::NoSeed {
                segment: "history".into(),
                first: h.first,
            }));
        }
    }
    let dir = dest.join("history");
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(RETIRED_ROW_FILE);
    let tmp = dir.join(format!("{RETIRED_ROW_FILE}.tmp"));
    let write = || -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(row)?;
        f.sync_all()?;
        fs::rename(&tmp, &path)?;
        File::open(&dir)?.sync_all()
    };
    write().map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(m.history.len())
}

/// The verified retirement row a seed bootstrap leaves under `static/history/`.
pub const RETIRED_ROW_FILE: &str = "retired.row";

/// Checks the header chain of the closed header chunks in `static_root`: every header decodes,
/// carries its frame's block number, and names the hash of the header before it. Frozen (zstd)
/// chunks are read as the node reads them. Returns the headers checked.
pub fn check_header_chain(static_root: &Path) -> Result<u64, SeedError> {
    use xone_db::segments::{freeze, OsFile, SegFile};
    let dir = static_root.join("headers");
    if !dir.exists() {
        return Ok(0);
    }
    let mut chunks: std::collections::BTreeMap<u64, PathBuf> = Default::default();
    for e in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = e.file_name().to_string_lossy().into_owned();
        let (stem, frozen) = match name.strip_suffix(".seg.v2") {
            Some(s) => (s.to_string(), true),
            None => match name.strip_suffix(".seg") {
                Some(s) => (s.to_string(), false),
                None => continue,
            },
        };
        let Ok(first) = stem.parse::<u64>() else {
            continue;
        };
        // the v1 file is authoritative while it exists
        if frozen && chunks.contains_key(&first) {
            continue;
        }
        chunks.insert(first, e.path());
    }
    let mut prev: Option<(u64, B256)> = None;
    let mut checked = 0u64;
    for (_, path) in chunks {
        let f = OsFile::open_read_only(&path)
            .map_err(|e| SeedError::Msg(format!("{}: {e}", path.display())))?;
        let head = freeze::read_head(&f)
            .map_err(|e| SeedError::Msg(format!("{}: {e}", path.display())))?;
        let size = f
            .size()
            .map_err(|e| SeedError::Msg(format!("{}: {e}", path.display())))?;
        let frames = freeze::iter_raw_frames(&f, head.len, size)
            .map_err(|e| SeedError::Msg(format!("{}: {e}", path.display())))?;
        for fr in frames {
            let payload = if head.is_zstd() {
                freeze::unwrap_zstd(&fr.payload, &head.dict)
                    .map_err(|e| SeedError::Msg(format!("{}: {e}", path.display())))?
            } else {
                fr.payload
            };
            let h = xone_sync::mdbx::codec::dec_header(&payload)
                .ok_or_else(|| SeedError::Msg(format!("header {} does not decode", fr.block)))?;
            if h.number != fr.block {
                return Err(SeedError::Msg(format!(
                    "header frame {} holds block {}",
                    fr.block, h.number
                )));
            }
            if let Some((n, hash)) = prev {
                if h.number != n + 1 || h.parent_hash != hash {
                    return Err(SeedError::Msg(format!(
                        "header chain breaks at block {}: parent {} after block {n} {hash}",
                        h.number, h.parent_hash
                    )));
                }
            }
            prev = Some((h.number, h.hash()));
            checked += 1;
        }
    }
    Ok(checked)
}

/// `/history/<first>.hist`: a published retired history file.
fn resolve_history(root: &Path, path: &str) -> Option<PathBuf> {
    let file = path.strip_prefix("/history/")?;
    if !file.ends_with(".hist") || file.contains("..") || file.contains('/') {
        return None;
    }
    let first: u64 = file.trim_end_matches(".hist").parse().ok()?;
    published_history(root)?
        .1
        .into_iter()
        .find(|(f, _)| *f == first)
        .map(|(_, p)| p)
}
