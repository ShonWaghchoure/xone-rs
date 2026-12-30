//! Manifest-driven parallel snapshot download.
//!
//! The piece list is trusted only by its SHA-256 pin. Each piece is fetched with HTTP
//! Range into a staging file, checked against the piece digest and declared length, then
//! assembled. Unverified bytes never land on the destination path. A piece whose hash
//! does not match is retried on another mirror. A local piece whose digest already
//! matches is skipped.

use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Mutex, PoisonError,
    },
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xone_primitives::limits::TokenBucket;

use super::{
    allow_plaintext, checksum_of, chunked, connect, content_range, parse_target, read_headers,
    Checksum,
};

/// Default worker count when the caller does not set one.
pub const DEFAULT_CONCURRENCY: usize = 4;
/// Default piece size used when a piece list is built from a local file.
pub const DEFAULT_PIECE_BYTES: u64 = 64 << 20;
/// Largest piece-list document that is read.
pub const MAX_PIECE_MANIFEST: u64 = 64 << 20;
/// Most pieces a list may name.
const MAX_PIECES: usize = 1 << 20;
/// Write buffer of one range fetch.
const BUF: usize = 64 * 1024;
/// Attempts of one piece across the mirror set, with backoff between rounds.
const MAX_ROUNDS: u32 = 4;

/// One contiguous byte range of the snapshot file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    pub offset: u64,
    pub bytes: u64,
    pub sha256: Checksum,
}

/// Hash-pinned piece list of one snapshot file. Version 1 of this sidecar; it does not
/// change the XSNP container (`spec/bootstrap/snapshot-format.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PieceManifest {
    pub bytes: u64,
    pub sha256: Checksum,
    pub pieces: Vec<Piece>,
}

/// How [`download_chunks`] fetches missing pieces.
#[derive(Debug, Clone)]
pub struct ChunkFetch {
    /// Full URLs of the same snapshot object, tried in order after a failure.
    pub mirrors: Vec<String>,
    /// Parallel piece fetches. At least 1.
    pub concurrency: usize,
    /// Optional sustained cap in bytes per second, shared by every worker.
    pub rate_limit: Option<u64>,
    /// Ceiling on the assembled file, from `--download.max-size`.
    pub max_bytes: u64,
}

/// Bytes moved on this call. `downloaded` is network payload; `skipped` is local bytes
/// whose SHA-256 already matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FetchStats {
    pub downloaded: u64,
    pub skipped: u64,
}

#[derive(Serialize, Deserialize)]
struct RawManifest {
    version: u32,
    bytes: u64,
    sha256: String,
    pieces: Vec<RawPiece>,
}

#[derive(Serialize, Deserialize)]
struct RawPiece {
    offset: u64,
    bytes: u64,
    sha256: String,
}

/// Parse and check a version-1 piece list. Pieces must cover `[0, bytes)` with no gap
/// and no overlap, and every digest must be SHA-256.
pub fn parse_piece_manifest(raw: &[u8]) -> Result<PieceManifest, String> {
    if raw.len() as u64 > MAX_PIECE_MANIFEST {
        return Err(format!(
            "piece list: larger than {MAX_PIECE_MANIFEST} bytes"
        ));
    }
    let raw: RawManifest = serde_json::from_slice(raw).map_err(|e| format!("piece list: {e}"))?;
    if raw.version != 1 {
        return Err(format!(
            "piece list: unsupported version {} (wanted 1)",
            raw.version
        ));
    }
    if raw.bytes == 0 {
        return Err("piece list: empty snapshot".into());
    }
    if raw.pieces.is_empty() {
        return Err("piece list: no pieces".into());
    }
    if raw.pieces.len() > MAX_PIECES {
        return Err(format!("piece list: more than {MAX_PIECES} pieces"));
    }
    let sha256 = Checksum::parse(&raw.sha256).map_err(|e| format!("piece list: {e}"))?;
    let mut pieces = Vec::with_capacity(raw.pieces.len());
    let mut expect = 0u64;
    for (i, p) in raw.pieces.into_iter().enumerate() {
        if p.bytes == 0 {
            return Err(format!("piece list: piece {i} has length 0"));
        }
        if p.offset != expect {
            return Err(format!(
                "piece list: piece {i} starts at {} (wanted {expect})",
                p.offset
            ));
        }
        let end = p
            .offset
            .checked_add(p.bytes)
            .ok_or_else(|| format!("piece list: piece {i} length overflows"))?;
        pieces.push(Piece {
            offset: p.offset,
            bytes: p.bytes,
            sha256: Checksum::parse(&p.sha256)
                .map_err(|e| format!("piece list: piece {i}: {e}"))?,
        });
        expect = end;
    }
    if expect != raw.bytes {
        return Err(format!(
            "piece list: pieces cover {expect} bytes, file is {}",
            raw.bytes
        ));
    }
    Ok(PieceManifest {
        bytes: raw.bytes,
        sha256,
        pieces,
    })
}

/// Build a version-1 piece list of `path` with pieces of `piece_bytes` (the last piece
/// may be shorter).
pub fn piece_manifest_of_path(path: &Path, piece_bytes: u64) -> Result<PieceManifest, String> {
    if piece_bytes == 0 {
        return Err("piece list: piece size must be at least 1".into());
    }
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let total = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if total == 0 {
        return Err(format!("{}: empty snapshot", path.display()));
    }
    let mut whole = Sha256::new();
    let mut pieces = Vec::new();
    let mut offset = 0u64;
    let mut buf = vec![0u8; BUF];
    while offset < total {
        let want = piece_bytes.min(total - offset);
        let mut h = Sha256::new();
        let mut left = want;
        while left > 0 {
            let n = usize::try_from(left.min(BUF as u64)).unwrap_or(BUF);
            let got = f
                .read(&mut buf[..n])
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if got == 0 {
                return Err(format!("{}: ended at byte {offset}", path.display()));
            }
            h.update(&buf[..got]);
            whole.update(&buf[..got]);
            left -= got as u64;
        }
        pieces.push(Piece {
            offset,
            bytes: want,
            sha256: Checksum(h.finalize().into()),
        });
        offset += want;
    }
    Ok(PieceManifest {
        bytes: total,
        sha256: Checksum(whole.finalize().into()),
        pieces,
    })
}

/// Encode `m` as the version-1 JSON a pin covers.
pub fn encode_piece_manifest(m: &PieceManifest) -> Result<Vec<u8>, String> {
    let raw = RawManifest {
        version: 1,
        bytes: m.bytes,
        sha256: m.sha256.hex(),
        pieces: m
            .pieces
            .iter()
            .map(|p| RawPiece {
                offset: p.offset,
                bytes: p.bytes,
                sha256: p.sha256.hex(),
            })
            .collect(),
    };
    serde_json::to_vec_pretty(&raw).map_err(|e| format!("piece list: {e}"))
}

/// Read a local piece list, or download a URL into `staging`, and refuse it unless the
/// bytes match `pin`.
pub fn load_piece_manifest(
    src: &str,
    pin: &Checksum,
    staging: &Path,
) -> Result<PieceManifest, String> {
    let raw = if super::is_url(src) {
        fs::create_dir_all(staging).map_err(|e| format!("{}: {e}", staging.display()))?;
        let dest = staging.join("snapshot.pieces.json");
        super::download_max(src, &dest, Some(pin), MAX_PIECE_MANIFEST)?;
        fs::read(&dest).map_err(|e| format!("{}: {e}", dest.display()))?
    } else {
        let path = Path::new(src);
        let got = Checksum::of_path(path)?;
        if got != *pin {
            return Err(format!(
                "piece list checksum mismatch: expected {}, got {}",
                pin.hex(),
                got.hex()
            ));
        }
        fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?
    };
    let hashed = checksum_of(&raw);
    if hashed != *pin {
        return Err(format!(
            "piece list checksum mismatch: expected {}, got {}",
            pin.hex(),
            hashed.hex()
        ));
    }
    parse_piece_manifest(&raw)
}

/// Fetch every missing piece of `manifest` from `cfg.mirrors` into `dest`.
///
/// The destination is written only after every piece and the whole file match their
/// SHA-256 pins. Staging files sit in `<dest>.pieces/`. A destination that already
/// matches `manifest.sha256` is left unchanged and `downloaded` is 0.
pub fn download_chunks(
    cfg: &ChunkFetch,
    manifest: &PieceManifest,
    dest: &Path,
) -> Result<FetchStats, String> {
    if cfg.mirrors.is_empty() {
        return Err("chunk download: at least one mirror URL is required".into());
    }
    if cfg.concurrency == 0 {
        return Err("chunk download: --concurrency must be at least 1".into());
    }
    if manifest.bytes > cfg.max_bytes {
        return Err(format!(
            "chunk download: file is {} bytes, above the {} byte maximum",
            manifest.bytes, cfg.max_bytes
        ));
    }
    for url in &cfg.mirrors {
        check_mirror(url)?;
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        // Staging holds each piece and assemble writes a second copy before the rename.
        require_space(parent, manifest.bytes.saturating_mul(2))?;
    }
    if dest_matches(dest, manifest)? {
        return Ok(FetchStats {
            downloaded: 0,
            skipped: manifest.bytes,
        });
    }

    let staging = staging_dir(dest);
    fs::create_dir_all(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;

    let mut missing = Vec::new();
    let mut skipped = 0u64;
    for (i, piece) in manifest.pieces.iter().enumerate() {
        let path = piece_path(&staging, i);
        if piece_matches(&path, piece)? {
            skipped += piece.bytes;
        } else {
            missing.push(i);
        }
    }

    let downloaded = AtomicU64::new(0);
    if !missing.is_empty() {
        fetch_missing(cfg, manifest, &staging, missing, &downloaded)?;
    }

    assemble(manifest, &staging, dest)?;
    let _ = fs::remove_dir_all(&staging);
    Ok(FetchStats {
        downloaded: downloaded.load(Ordering::Relaxed),
        skipped,
    })
}

fn dest_matches(dest: &Path, manifest: &PieceManifest) -> Result<bool, String> {
    let Ok(meta) = dest.metadata() else {
        return Ok(false);
    };
    if meta.len() != manifest.bytes {
        return Ok(false);
    }
    Ok(Checksum::of_path(dest)? == manifest.sha256)
}

fn piece_matches(path: &Path, piece: &Piece) -> Result<bool, String> {
    let Ok(meta) = path.metadata() else {
        return Ok(false);
    };
    if meta.len() != piece.bytes {
        return Ok(false);
    }
    Ok(Checksum::of_path(path)? == piece.sha256)
}

fn staging_dir(dest: &Path) -> PathBuf {
    let mut p = dest.as_os_str().to_os_string();
    p.push(".pieces");
    PathBuf::from(p)
}

fn piece_path(staging: &Path, i: usize) -> PathBuf {
    staging.join(format!("{i:08}.part"))
}

fn check_mirror(url: &str) -> Result<(), String> {
    let t = parse_target(url, ["https", "http"], "/").map_err(|e| format!("mirror: {e}"))?;
    if !t.tls && !allow_plaintext(&t) {
        return Err(
            "mirror: plaintext HTTP is only allowed for a loopback host; use https://".into(),
        );
    }
    Ok(())
}

fn require_space(dir: &Path, need: u64) -> Result<(), String> {
    match crate::diskguard::space(dir) {
        Ok((_, avail)) if avail < need => Err(format!(
            "chunk download: need {need} bytes free on {}, have {avail}",
            dir.display()
        )),
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "chunk download: free space of {} could not be read: {e}",
            dir.display()
        )),
    }
}

fn fetch_missing(
    cfg: &ChunkFetch,
    manifest: &PieceManifest,
    staging: &Path,
    missing: Vec<usize>,
    downloaded: &AtomicU64,
) -> Result<(), String> {
    let queue = Mutex::new(VecDeque::from(missing));
    let failed = AtomicBool::new(false);
    let error = Mutex::new(None::<String>);
    let fails = (0..cfg.mirrors.len())
        .map(|_| AtomicUsize::new(0))
        .collect::<Vec<_>>();
    let limit = cfg.rate_limit.map(RateLimit::new);
    let workers = cfg.concurrency.min(
        queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
            .max(1),
    );

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                let Some(i) = queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front()
                else {
                    break;
                };
                if let Err(e) = fetch_one(
                    cfg,
                    &manifest.pieces[i],
                    &piece_path(staging, i),
                    &fails,
                    limit.as_ref(),
                    downloaded,
                ) {
                    failed.store(true, Ordering::Relaxed);
                    *error.lock().unwrap_or_else(PoisonError::into_inner) = Some(e);
                    break;
                }
            });
        }
    });

    if let Some(e) = error.lock().unwrap_or_else(PoisonError::into_inner).take() {
        return Err(e);
    }
    Ok(())
}

fn fetch_one(
    cfg: &ChunkFetch,
    piece: &Piece,
    dest: &Path,
    fails: &[AtomicUsize],
    limit: Option<&RateLimit>,
    downloaded: &AtomicU64,
) -> Result<(), String> {
    let mut last = String::from("no mirror tried");
    for round in 0..MAX_ROUNDS {
        let mut order: Vec<usize> = (0..cfg.mirrors.len()).collect();
        order.sort_by_key(|&i| fails[i].load(Ordering::Relaxed));
        for i in order {
            match fetch_piece_from(&cfg.mirrors[i], piece, dest, limit, downloaded) {
                Ok(()) => return Ok(()),
                Err(PieceFail::Drop(e)) => {
                    fails[i].fetch_add(1, Ordering::Relaxed);
                    last = e;
                    let _ = fs::remove_file(dest);
                }
                Err(PieceFail::Keep(e)) => {
                    fails[i].fetch_add(1, Ordering::Relaxed);
                    last = e;
                }
            }
        }
        if round + 1 < MAX_ROUNDS {
            backoff(round);
        }
    }
    Err(format!(
        "chunk download: piece at byte {} failed on every mirror ({last})",
        piece.offset
    ))
}

enum PieceFail {
    /// Interrupted or short body: keep the partial file for Range resume.
    Keep(String),
    /// Hash mismatch, oversize, or a reply that cannot be appended: drop the file.
    Drop(String),
}

fn fetch_piece_from(
    url: &str,
    piece: &Piece,
    dest: &Path,
    limit: Option<&RateLimit>,
    downloaded: &AtomicU64,
) -> Result<(), PieceFail> {
    let already = dest.metadata().map(|m| m.len()).unwrap_or(0);
    if already > piece.bytes {
        let _ = fs::remove_file(dest);
    }
    let already = dest.metadata().map(|m| m.len()).unwrap_or(0);
    if already == piece.bytes {
        let got = Checksum::of_path(dest).map_err(PieceFail::Drop)?;
        if got == piece.sha256 {
            return Ok(());
        }
        return Err(PieceFail::Drop(format!(
            "chunk download: piece at byte {} checksum mismatch: expected {}, got {}",
            piece.offset,
            piece.sha256.hex(),
            got.hex()
        )));
    }
    let start = piece.offset + already;
    let want = piece.bytes - already;
    let wrote = download_range(url, dest, start, want, already > 0, limit).map_err(|e| {
        if e.contains("interrupted") || e.contains("wanted") {
            PieceFail::Keep(e)
        } else {
            PieceFail::Drop(e)
        }
    })?;
    downloaded.fetch_add(wrote, Ordering::Relaxed);
    let size = dest.metadata().map(|m| m.len()).unwrap_or(0);
    if size != piece.bytes {
        return Err(PieceFail::Keep(format!(
            "chunk download: piece at byte {} is {size} bytes, wanted {}",
            piece.offset, piece.bytes
        )));
    }
    let got = Checksum::of_path(dest).map_err(PieceFail::Drop)?;
    if got != piece.sha256 {
        return Err(PieceFail::Drop(format!(
            "chunk download: piece at byte {} checksum mismatch: expected {}, got {}",
            piece.offset,
            piece.sha256.hex(),
            got.hex()
        )));
    }
    let f = File::open(dest).map_err(|e| PieceFail::Drop(format!("{}: {e}", dest.display())))?;
    f.sync_all()
        .map_err(|e| PieceFail::Drop(format!("{}: {e}", dest.display())))?;
    Ok(())
}

/// Range `start..start+len` of `url` appended to `dest` when `append`, else written
/// from the start. The reply must be 206 from `start` and exactly `len` bytes.
fn download_range(
    url: &str,
    dest: &Path,
    start: u64,
    len: u64,
    append: bool,
    limit: Option<&RateLimit>,
) -> Result<u64, String> {
    if len == 0 {
        return Ok(0);
    }
    let t = parse_target(url, ["https", "http"], "/").map_err(|e| format!("mirror: {e}"))?;
    if !t.tls && !allow_plaintext(&t) {
        return Err(
            "mirror: plaintext HTTP is only allowed for a loopback host; use https://".into(),
        );
    }
    let (mut stream, _) = connect(&t, allow_plaintext(&t), Duration::from_secs(10))
        .map_err(|e| format!("connect: {e}"))?;
    let end = start
        .checked_add(len - 1)
        .ok_or_else(|| "chunk download: range overflows".to_string())?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xone\r\nAccept: */*\r\nAccept-Encoding: identity\r\nRange: bytes={start}-{end}\r\nConnection: close\r\n\r\n",
        t.path,
        t.authority()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("request: {e}"))?;
    let (status, headers, prefix) = read_headers(&mut *stream)?;
    if chunked(&headers)? {
        return Err("chunk download: a chunked reply to a Range request".into());
    }
    if status != 206 || content_range(&headers).map(|(s, _)| s) != Some(Some(start)) {
        return Err(format!(
            "chunk download: expected 206 from byte {start}, got status {status}"
        ));
    }
    if let Some((_, Some(total))) = content_range(&headers) {
        if total < start + len {
            return Err(format!(
                "chunk download: mirror declared {total} bytes, range ends at {}",
                start + len
            ));
        }
    }
    let mut file = if append {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?
    } else {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?
    };
    let mut written = 0u64;
    write_range_bytes(&mut file, dest, &prefix, len, &mut written, limit)?;
    let mut buf = [0u8; BUF];
    loop {
        if written == len {
            break;
        }
        let room = usize::try_from((len - written).min(BUF as u64)).unwrap_or(BUF);
        match stream.read(&mut buf[..room]) {
            Ok(0) => break,
            Ok(n) => write_range_bytes(&mut file, dest, &buf[..n], len, &mut written, limit)?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("download: {e}")),
        }
    }
    if written != len {
        return Err(format!(
            "chunk download: got {written} bytes, wanted {len} (interrupted; rerun to resume)"
        ));
    }
    file.sync_all()
        .map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(written)
}

fn write_range_bytes(
    file: &mut File,
    dest: &Path,
    buf: &[u8],
    len: u64,
    written: &mut u64,
    limit: Option<&RateLimit>,
) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }
    *written = written.saturating_add(buf.len() as u64);
    if *written > len {
        return Err(format!(
            "chunk download: range body longer than the {len} bytes asked"
        ));
    }
    if let Some(limit) = limit {
        limit.take(buf.len() as u64);
    }
    file.write_all(buf)
        .map_err(|e| format!("{}: {e}", dest.display()))
}

fn assemble(manifest: &PieceManifest, staging: &Path, dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("assembling");
    let mut out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut whole = Sha256::new();
    let mut buf = [0u8; BUF];
    for (i, piece) in manifest.pieces.iter().enumerate() {
        let path = piece_path(staging, i);
        if !piece_matches(&path, piece)? {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "chunk download: staged piece {i} failed its SHA-256 check"
            ));
        }
        let mut f = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut left = piece.bytes;
        while left > 0 {
            let n = usize::try_from(left.min(BUF as u64)).unwrap_or(BUF);
            let got = f
                .read(&mut buf[..n])
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if got == 0 {
                let _ = fs::remove_file(&tmp);
                return Err(format!("chunk download: staged piece {i} ended early"));
            }
            whole.update(&buf[..got]);
            out.write_all(&buf[..got])
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            left -= got as u64;
        }
    }
    out.sync_all()
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    drop(out);
    let got = Checksum(whole.finalize().into());
    if got != manifest.sha256 {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "checksum mismatch: expected {}, got {}",
            manifest.sha256.hex(),
            got.hex()
        ));
    }
    fs::rename(&tmp, dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(())
}

fn backoff(round: u32) {
    let shift = round.min(5);
    let ms = 50u64.saturating_mul(1 << shift).min(2_000);
    thread::sleep(Duration::from_millis(ms));
}

struct RateLimit {
    bucket: Mutex<TokenBucket>,
    start: Instant,
    burst: u64,
}

impl RateLimit {
    fn new(per_sec: u64) -> Self {
        let burst = per_sec.max(BUF as u64);
        Self {
            bucket: Mutex::new(TokenBucket::new(burst, per_sec, 0)),
            start: Instant::now(),
            burst,
        }
    }

    fn take(&self, mut n: u64) {
        while n > 0 {
            let chunk = n.min(self.burst);
            loop {
                let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let mut b = self.bucket.lock().unwrap_or_else(PoisonError::into_inner);
                if b.try_take(now, chunk) {
                    break;
                }
                drop(b);
                thread::sleep(Duration::from_millis(5));
            }
            n -= chunk;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::TcpListener,
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        },
        thread,
        time::Duration,
    };

    fn body_of(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    fn manifest_of(body: &[u8], piece: u64) -> PieceManifest {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snap");
        fs::write(&path, body).unwrap();
        piece_manifest_of_path(&path, piece).unwrap()
    }

    struct Mirror {
        url: String,
        served: Arc<AtomicU64>,
        _join: thread::JoinHandle<()>,
    }

    /// Concurrent HTTP Range server. `corrupt` flips the first byte of every reply.
    /// `drop_after` closes the first matching connection after that many body bytes.
    fn spawn_mirror(
        body: Vec<u8>,
        corrupt: bool,
        delay: Duration,
        drop_after: Option<usize>,
    ) -> Mirror {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = Arc::new(AtomicU64::new(0));
        let served2 = served.clone();
        let join = thread::spawn(move || {
            let first_drop = AtomicBool::new(drop_after.is_some());
            for _ in 0..256 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let body = body.clone();
                let served = served2.clone();
                let drop_after = drop_after;
                let first = first_drop.swap(false, Ordering::Relaxed);
                thread::spawn(move || {
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut start = 0usize;
                    let mut end = body.len().saturating_sub(1);
                    let mut ranged = false;
                    for line in req.lines() {
                        if let Some(r) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                            ranged = true;
                            if let Some((a, b)) = r.split_once('-') {
                                start = a.trim().parse().unwrap_or(0);
                                if !b.trim().is_empty() {
                                    end = b.trim().parse().unwrap_or(end);
                                }
                            }
                        }
                    }
                    if start >= body.len() {
                        let _ = s.write_all(
                            b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
                    }
                    end = end.min(body.len() - 1);
                    let mut slice = body[start..=end].to_vec();
                    if corrupt && !slice.is_empty() {
                        slice[0] ^= 0xff;
                    }
                    let (status, extra) = if ranged {
                        (
                            "206 Partial Content",
                            format!("Content-Range: bytes {start}-{end}/{}\r\n", body.len()),
                        )
                    } else {
                        ("200 OK", String::new())
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                        slice.len()
                    );
                    let _ = s.write_all(head.as_bytes());
                    let cut = if first && start == 0 {
                        drop_after
                            .map(|n| n.min(slice.len()))
                            .unwrap_or(slice.len())
                    } else {
                        slice.len()
                    };
                    let _ = s.write_all(&slice[..cut]);
                    served.fetch_add(cut as u64, Ordering::Relaxed);
                });
            }
        });
        Mirror {
            url: format!("http://127.0.0.1:{port}/snap"),
            served,
            _join: join,
        }
    }

    fn fetch_cfg(mirrors: Vec<String>, concurrency: usize) -> ChunkFetch {
        ChunkFetch {
            mirrors,
            concurrency,
            rate_limit: None,
            max_bytes: super::super::Kind::Snapshot.default_max(),
        }
    }

    #[test]
    fn parse_refuses_a_gap_and_an_unknown_version() {
        let bad_ver = br#"{"version":2,"bytes":2,"sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","pieces":[{"offset":0,"bytes":2,"sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#;
        assert!(parse_piece_manifest(bad_ver)
            .unwrap_err()
            .contains("version"));
        let gap = br#"{"version":1,"bytes":4,"sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","pieces":[{"offset":0,"bytes":1,"sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"offset":2,"bytes":2,"sha256":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#;
        assert!(parse_piece_manifest(gap).unwrap_err().contains("starts at"));
    }

    #[test]
    fn a_corrupt_mirror_is_rejected_and_the_healthy_one_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let body = body_of(96);
        let man = manifest_of(&body, 16);
        let bad = spawn_mirror(body.clone(), true, Duration::ZERO, None);
        let slow = spawn_mirror(body.clone(), false, Duration::from_millis(30), None);
        let good = spawn_mirror(body.clone(), false, Duration::ZERO, None);
        let dest = dir.path().join("snap.fetch");
        let stats = download_chunks(
            &fetch_cfg(vec![bad.url, slow.url, good.url], 3),
            &man,
            &dest,
        )
        .unwrap();
        assert!(stats.downloaded > 0, "{stats:?}");
        assert_eq!(fs::read(&dest).unwrap(), body);
        assert_eq!(Checksum::of_path(&dest).unwrap(), man.sha256);
    }

    #[test]
    fn an_incremental_rerun_downloads_zero_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let body = body_of(80);
        let man = manifest_of(&body, 16);
        let m = spawn_mirror(body.clone(), false, Duration::ZERO, None);
        let dest = dir.path().join("snap.fetch");
        let first = download_chunks(&fetch_cfg(vec![m.url.clone()], 2), &man, &dest).unwrap();
        assert_eq!(first.downloaded, body.len() as u64);
        let served_after_first = m.served.load(Ordering::Relaxed);
        let second = download_chunks(&fetch_cfg(vec![m.url.clone()], 2), &man, &dest).unwrap();
        assert_eq!(second.downloaded, 0);
        assert_eq!(second.skipped, body.len() as u64);
        assert_eq!(m.served.load(Ordering::Relaxed), served_after_first);
        assert_eq!(fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn a_cut_piece_resumes_with_range() {
        let dir = tempfile::tempdir().unwrap();
        let body = body_of(64);
        let man = manifest_of(&body, 32);
        let m = spawn_mirror(body.clone(), false, Duration::ZERO, Some(8));
        let dest = dir.path().join("snap.fetch");
        // The first Range of each piece is cut; later connections honour Range, so the
        // same call resumes and finishes. Dest stays empty until every piece hashes.
        let stats = download_chunks(&fetch_cfg(vec![m.url.clone()], 1), &man, &dest).unwrap();
        assert!(stats.downloaded > 0);
        assert_eq!(fs::read(&dest).unwrap(), body);

        // A leftover partial piece from an earlier stop is resumed, not fetched again
        // from byte 0 of that piece.
        let dest2 = dir.path().join("snap2.fetch");
        let staging = {
            let mut p = dest2.as_os_str().to_os_string();
            p.push(".pieces");
            PathBuf::from(p)
        };
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("00000000.part"), &body[..8]).unwrap();
        let before = m.served.load(Ordering::Relaxed);
        download_chunks(&fetch_cfg(vec![m.url], 1), &man, &dest2).unwrap();
        assert_eq!(fs::read(&dest2).unwrap(), body);
        let served = m.served.load(Ordering::Relaxed) - before;
        assert!(
            served < body.len() as u64,
            "resume should skip the bytes already staged, served={served}"
        );
    }

    #[test]
    fn a_local_piece_list_must_match_its_pin() {
        let dir = tempfile::tempdir().unwrap();
        let body = body_of(32);
        let man = manifest_of(&body, 16);
        let raw = encode_piece_manifest(&man).unwrap();
        let path = dir.path().join("pieces.json");
        fs::write(&path, &raw).unwrap();
        let pin = checksum_of(&raw);
        let loaded = load_piece_manifest(path.to_str().unwrap(), &pin, dir.path()).unwrap();
        assert_eq!(loaded, man);
        let wrong = Checksum::parse(
            "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let err = load_piece_manifest(path.to_str().unwrap(), &wrong, dir.path()).unwrap_err();
        assert!(err.contains("checksum mismatch"), "{err}");
    }

    #[test]
    fn dest_is_not_written_when_every_mirror_corrupts_the_piece() {
        let dir = tempfile::tempdir().unwrap();
        let body = body_of(32);
        let man = manifest_of(&body, 16);
        let bad = spawn_mirror(body, true, Duration::ZERO, None);
        let dest = dir.path().join("snap.fetch");
        let err = download_chunks(&fetch_cfg(vec![bad.url], 1), &man, &dest).unwrap_err();
        assert!(
            err.contains("checksum mismatch") || err.contains("every mirror"),
            "{err}"
        );
        assert!(!dest.exists());
    }
}
