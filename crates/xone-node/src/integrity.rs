//! `xone db integrity`: a sampled, repeatable cross-layer check of a datadir. Everything is opened
//! read-only (no lock, no table created), so it runs beside a node; all reads are bounded by the
//! segment manifest committed when it started.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use alloy_primitives::B256;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xone_chainspec::ChainSpec;
use xone_consensus::verify::{Body, BodyVerifier};
use xone_db::{
    mdbx::{Env, Rd, T},
    segments::{self as sg, freeze, OsDir, Segs},
    Manifest, Segment,
};
use xone_sync::mdbx::{codec, history, parity};

/// The checks, in the order they run.
pub const CHECKS: [&str; 6] = [
    "segments",
    "canonical",
    "receipts",
    "logindex",
    "history",
    "state-root",
];
/// Findings listed in a report; all are counted.
const LISTED: usize = 100;
/// State roots recomputed in one run: each one walks the whole state.
const ROOTS: usize = 4;

pub struct Options {
    /// Names of [`CHECKS`] to run.
    pub checks: Vec<String>,
    /// Share of the blocks checked, 0.0 to 1.0. `segments` always reads every file.
    pub sample: f64,
    pub seed: u64,
    /// Where results of closed segment files are kept between runs.
    pub cache: Option<PathBuf>,
}

/// The checks of a default run: all but `state-root`.
pub fn default_checks() -> Vec<String> {
    CHECKS[..5].iter().map(|s| (*s).to_owned()).collect()
}

/// splitmix64 of the seed and the block: block `n` is in the sample or not, whatever the order.
pub fn sampled(seed: u64, sample: f64, n: u64) -> bool {
    let mut z = seed ^ n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    // 53 bits: the value is exact in an f64 and below 1.0
    sample >= 1.0 || ((z >> 11) as f64) / ((1u64 << 53) as f64) < sample
}

#[derive(Default)]
struct Report {
    checks: Vec<Value>,
    findings: Vec<Value>,
    failed: u64,
}

impl Report {
    fn find(&mut self, check: &str, block: Option<u64>, key: Option<String>, detail: String) {
        self.failed += 1;
        if self.findings.len() < LISTED {
            self.findings
                .push(json!({"check": check, "block": block, "key": key, "detail": detail}));
        }
    }
}

struct Ctx {
    env: Env,
    segs: Segs<OsDir>,
    manifest: Manifest,
    spec: ChainSpec,
}

impl Ctx {
    fn head(&self) -> u64 {
        self.manifest.head_number
    }

    /// The lowest block whose frame of `s` is stored.
    fn floor(&self, s: Segment) -> u64 {
        self.manifest.entries[s as usize - 1].first_block
    }

    /// Whether a prune of a running node took block `n` of `s` after the run started.
    fn pruned_since(&self, s: Segment, n: u64) -> bool {
        let now = self.env.read().ok().and_then(|rd| {
            let b = rd.get(T::Meta, xone_db::MANIFEST_KEY).ok()??;
            Manifest::decode(&b).ok()
        });
        now.is_some_and(|m| n < m.entries[s as usize - 1].first_block)
    }

    fn frame(&self, rd: &Rd<'_>, s: Segment, n: u64) -> Result<Vec<u8>, String> {
        let mut key = vec![s.id()];
        key.extend_from_slice(&n.to_be_bytes());
        let start = rd
            .get(T::SegIdx, &key)
            .map_err(|e| e.to_string())?
            .and_then(|b| b.try_into().ok().map(u64::from_le_bytes))
            .ok_or("no SegIdx row")?;
        self.segs.read(s, n, start).map_err(|e| e.to_string())
    }
}

fn hex(b: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(b))
}

fn canonical_hash(rd: &Rd<'_>, n: u64) -> Result<Option<B256>, String> {
    Ok(rd
        .get(T::CanonicalHeaders, &n.to_be_bytes())
        .map_err(|e| e.to_string())?
        .and_then(|v| B256::try_from(v.as_slice()).ok()))
}

/// Canonical row, hash index, stored header and parent link of each sampled block.
fn canonical(c: &Ctx, pick: &dyn Fn(u64) -> bool, r: &mut Report) -> Result<u64, String> {
    let mut checked = 0;
    for n in (c.floor(Segment::Headers)..=c.head()).filter(|n| pick(*n)) {
        checked += 1;
        let rd = c.env.read().map_err(|e| e.to_string())?;
        let mut fail = |key: Option<String>, why: String| {
            if !c.pruned_since(Segment::Headers, n) {
                r.find("canonical", Some(n), key, why);
            }
        };
        let Some(hash) = canonical_hash(&rd, n)? else {
            fail(
                Some(hex(&n.to_be_bytes())),
                "no CanonicalHeaders row".into(),
            );
            continue;
        };
        let number = rd
            .get(T::HeaderNumbers, hash.as_slice())
            .map_err(|e| e.to_string())?;
        if number.as_deref() != Some(&n.to_be_bytes()[..]) {
            fail(
                Some(hex(hash.as_slice())),
                "HeaderNumbers does not name the block".into(),
            );
        }
        let header = match c.frame(&rd, Segment::Headers, n) {
            Ok(b) => codec::dec_header_pq_v06(&b, Some(0)),
            Err(e) => {
                fail(None, format!("header not readable: {e}"));
                continue;
            }
        };
        let Some(header) = header else {
            fail(None, "the stored header does not decode".into());
            continue;
        };
        if header.hash() != hash {
            fail(
                Some(hex(hash.as_slice())),
                format!("stored header hashes to {}", header.hash()),
            );
        }
        if n > 0 && canonical_hash(&rd, n - 1)?.is_some_and(|p| p != header.parent_hash) {
            fail(
                Some(hex(hash.as_slice())),
                format!("parent hash {} is not canonical", header.parent_hash),
            );
        }
    }
    Ok(checked)
}

/// The body and receipts of each sampled block against the roots and bloom of its header.
fn receipts(c: &Ctx, pick: &dyn Fn(u64) -> bool, r: &mut Report) -> Result<u64, String> {
    let mut checked = 0;
    let verifier = BodyVerifier::new(&c.spec);
    let floor = c.floor(Segment::Bodies).max(c.floor(Segment::Receipts));
    // the genesis block has no body to compare
    for n in (floor.max(1)..=c.head()).filter(|n| pick(*n)) {
        checked += 1;
        let rd = c.env.read().map_err(|e| e.to_string())?;
        let read = (|| -> Result<(), String> {
            let header = codec::dec_header_pq_v06(&c.frame(&rd, Segment::Headers, n)?, Some(0))
                .ok_or("the header does not decode")?;
            let body: Body = codec::dec_body(
                &c.frame(&rd, Segment::Bodies, n)
                    .map_err(|e| format!("body: {e}"))?,
            )
            .ok_or("the body does not decode")?;
            let rcpt = codec::dec_receipts(
                &c.frame(&rd, Segment::Receipts, n)
                    .map_err(|e| format!("receipts: {e}"))?,
            )
            .ok_or("the receipts do not decode")?;
            verifier
                .verify(&header, &body, &rcpt)
                .map_err(|e| e.to_string())
        })();
        if let Err(why) = read {
            if !c.pruned_since(Segment::Receipts, n) {
                r.find("receipts", Some(n), None, why);
            }
        }
    }
    Ok(checked)
}

/// The recomputed state root of at most [`ROOTS`] sampled blocks that the history reaches.
fn state_root(c: &Ctx, pick: &dyn Fn(u64) -> bool, r: &mut Report) -> Result<u64, String> {
    let rd = c.env.read().map_err(|e| e.to_string())?;
    // without history rows only the head's state is held
    let low = parity::history_floor(&rd)?.unwrap_or(c.head());
    let mut blocks: Vec<u64> = (low.max(c.floor(Segment::Headers))..=c.head())
        .filter(|n| pick(*n))
        .collect();
    if blocks.len() > ROOTS {
        eprintln!(
            "db integrity: state-root recomputes {ROOTS} of the {} sampled blocks",
            blocks.len()
        );
        // the newest and an even spread below it
        let step = blocks.len() / ROOTS;
        blocks = blocks
            .iter()
            .rev()
            .step_by(step)
            .take(ROOTS)
            .copied()
            .collect();
    }
    // the head of this transaction: a running node has moved since the run started
    let head = xone_db::Manifest::decode(
        &rd.get(T::Meta, xone_db::MANIFEST_KEY)
            .map_err(|e| e.to_string())?
            .unwrap_or_default(),
    )
    .map_err(|e| format!("manifest: {e:?}"))?
    .head_number;
    for &n in &blocks {
        let want = codec::dec_header_pq_v06(&c.frame(&rd, Segment::Headers, n)?, Some(0))
            .ok_or(format!("block {n}: the header does not decode"))?
            .state_root;
        match history::root_of_block(&rd, n, head) {
            Ok(got) if got == want => {}
            Ok(got) => r.find(
                "state-root",
                Some(n),
                None,
                format!("state root {got}, header {want}"),
            ),
            Err(e) => r.find("state-root", Some(n), None, e.to_string()),
        }
    }
    Ok(blocks.len() as u64)
}

/// What the cache holds for one closed file.
fn stamp(path: &Path) -> Result<(u64, u64), String> {
    let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    Ok((m.len(), mtime))
}

fn sha256(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (mut h, mut buf) = (Sha256::new(), vec![0u8; 1 << 20]);
    loop {
        match f.read(&mut buf).map_err(|e| e.to_string())? {
            0 => return Ok(alloy_primitives::hex::encode(h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

/// A header frame against the canonical row of its block.
fn header_matches(env: &Env, n: u64, payload: &[u8]) -> Option<String> {
    let want = env
        .read()
        .ok()
        .and_then(|rd| canonical_hash(&rd, n).ok())??;
    match codec::dec_header_pq_v06(payload, Some(0)) {
        None => Some(format!("block {n}: the header does not decode")),
        Some(h) if h.hash() != want => Some(format!(
            "block {n}: header hash {} is not the canonical {want}",
            h.hash()
        )),
        Some(_) => None,
    }
}

/// Every frame of a zstd (`.seg.v2`) file: CRC, decompression and, for headers, the hash.
fn check_v2(c: &Ctx, s: Segment, path: &Path) -> Result<Option<(u64, String)>, String> {
    let file = xone_db::segments::OsFile::open_read_only(path).map_err(|e| e.to_string())?;
    let head = match freeze::read_head(&file) {
        Ok(h) => h,
        Err(e) => return Ok(Some((0, format!("bad XSEG header: {e}")))),
    };
    let mut r = std::io::BufReader::new(std::fs::File::open(path).map_err(|e| e.to_string())?);
    std::io::Seek::seek_relative(&mut r, i64::try_from(head.len).unwrap_or(i64::MAX))
        .map_err(|e| e.to_string())?;
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    let mut off = head.len;
    while off < size {
        let mut frame = vec![0u8; 12];
        if r.read_exact(&mut frame).is_err() {
            return Ok(Some((off, "torn frame".into())));
        }
        let len = frame
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_le_bytes) as u64;
        if len + 16 > size - off {
            return Ok(Some((off, "frame runs past the end of the file".into())));
        }
        frame.resize(usize::try_from(len + 16).map_err(|e| e.to_string())?, 0);
        r.read_exact(&mut frame[12..]).map_err(|e| e.to_string())?;
        let Some((block, payload, used)) = sg::next_frame(&frame) else {
            return Ok(Some((off, "CRC mismatch".into())));
        };
        let unwrapped = freeze::unwrap_zstd(payload, &head.dict).and_then(|raw| {
            xone_db::segments::packed::unpack_or_same(&raw)
                .map(|b| b.to_vec())
                .ok_or(xone_db::segments::SegError::Corrupt(block))
        });
        match unwrapped {
            Err(e) => return Ok(Some((off, format!("block {block}: {e}")))),
            Ok(raw) if s == Segment::Headers => {
                if let Some(why) = header_matches(&c.env, block, &raw) {
                    return Ok(Some((off, why)));
                }
            }
            Ok(_) => {}
        }
        off += used as u64;
    }
    Ok(None)
}

/// Every frame of every segment file. A closed file whose size and mtime are those of a passed
/// run in the cache is not read again. Returns the files read and the files skipped.
fn segments(
    c: &Ctx,
    root: &Path,
    cache: &mut BTreeMap<String, Value>,
    r: &mut Report,
) -> Result<(u64, u64), String> {
    let (mut checked, mut skipped) = (0, 0);
    for s in Segment::ALL {
        let dir = root.join(sg::seg_dir(s).trim_start_matches("static/"));
        let mut paths: Vec<PathBuf> = match std::fs::read_dir(&dir) {
            Ok(d) => d
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    let p = p.to_string_lossy();
                    p.ends_with(".seg") || p.ends_with(".seg.v2")
                })
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        paths.sort();
        // the file the node appends to: the last chunk, never cached, may end in a torn tail
        let active = c
            .segs
            .chunk(s, c.manifest.entries[s as usize - 1].last_block);
        let active = root.join(sg::chunk_path(s, active).trim_start_matches("static/"));
        for p in paths {
            let name = p.display().to_string();
            let closed = p != active;
            let at = stamp(&p)?;
            let hit = cache.get(&name).is_some_and(|e| {
                closed && e["size"] == at.0 && e["mtime"] == at.1 && e["passed"] == true
            });
            if hit {
                skipped += 1;
                continue;
            }
            checked += 1;
            let bad = if name.ends_with(".v2") {
                check_v2(c, s, &p)?
            } else {
                let f = sg::check_file(&p, true, |n, payload| {
                    (s == Segment::Headers)
                        .then(|| header_matches(&c.env, n, payload))
                        .flatten()
                })
                .map_err(|e| format!("{name}: {e}"))?;
                f.bad.or_else(|| {
                    (closed && f.tail > 0).then(|| {
                        (
                            f.size - f.tail,
                            format!("torn tail of {} bytes in a closed file", f.tail),
                        )
                    })
                })
            };
            let passed = bad.is_none();
            if let Some((off, why)) = bad {
                r.find(
                    "segments",
                    None,
                    Some(name.clone()),
                    format!("offset {off}: {why}"),
                );
            }
            if closed {
                cache.insert(
                    name,
                    json!({"size": at.0, "mtime": at.1, "sha256": sha256(&p)?, "passed": passed}),
                );
            }
        }
    }
    Ok((checked, skipped))
}

/// Runs the selected checks on `<datadir>/xone`. The report's `ok` is false when a check failed;
/// an `Err` is a datadir the checks could not read.
pub fn run(spec: ChainSpec, datadir: &Path, o: &Options) -> Result<Value, String> {
    if !(0.0..=1.0).contains(&o.sample) {
        return Err("--sample: from 0.0 to 1.0".into());
    }
    if let Some(bad) = o.checks.iter().find(|c| !CHECKS.contains(&c.as_str())) {
        return Err(format!("unknown check {bad}; one of {}", CHECKS.join(", ")));
    }
    let store = datadir.join("xone");
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    xone_db::mdbx::refuse_newer_schema_read_only(&path)?;
    let env = Env::open_read_only(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let dir = OsDir::open_read_only(&store).map_err(|e| e.to_string())?;
    let root = dir.static_root().to_owned();
    let mut segs = Segs::new(dir, sg::BLOCKS_PER_FILE);
    let manifest = parity::publish_view(&env.read().map_err(|e| e.to_string())?, &mut segs)?;
    let c = Ctx {
        env,
        segs,
        manifest,
        spec,
    };

    let mut cache: BTreeMap<String, Value> = match &o.cache {
        Some(p) => match std::fs::read(p) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", p.display())),
        },
        None => BTreeMap::new(),
    };

    let (seed, sample) = (o.seed, o.sample);
    let pick = move |n: u64| sampled(seed, sample, n);
    let mut r = Report::default();
    for name in CHECKS {
        if !o.checks.iter().any(|c| c == name) {
            continue;
        }
        let before = r.failed;
        let mut skipped = 0;
        let checked = match name {
            "segments" => {
                let (n, s) = segments(&c, &root, &mut cache, &mut r)?;
                skipped = s;
                n
            }
            "canonical" => canonical(&c, &pick, &mut r)?,
            "receipts" => receipts(&c, &pick, &mut r)?,
            "logindex" => {
                let floor = c.floor(Segment::Receipts);
                parity::log_index(
                    &c.env,
                    &|n| n <= c.head() && pick(n),
                    &mut |rd, n| {
                        if n < floor.max(1) {
                            return Ok(None);
                        }
                        // a block that cannot be read is the `receipts` check's finding
                        Ok(c.frame(rd, Segment::Receipts, n)
                            .ok()
                            .and_then(|b| codec::dec_receipts(&b)))
                    },
                    &mut |b| r.find("logindex", Some(b.block), Some(hex(&b.key)), b.detail),
                )?
            }
            "history" => parity::history(&c.env, c.head(), &pick, &mut |b| {
                r.find("history", Some(b.block), Some(hex(&b.key)), b.detail)
            })?,
            _ => state_root(&c, &pick, &mut r)?,
        };
        let mut row = json!({"check": name, "checked": checked, "failed": r.failed - before});
        if name == "segments" {
            row["cached"] = skipped.into();
        }
        r.checks.push(row);
    }
    if let Some(p) = &o.cache {
        let body = serde_json::to_vec(&cache).map_err(|e| e.to_string())?;
        std::fs::write(p, body).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(json!({
        "ok": r.failed == 0,
        "seed": o.seed,
        "sample": o.sample,
        "head": c.head(),
        "checks": r.checks,
        "failed": r.failed,
        "findings": r.findings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sample_is_repeatable_and_about_its_share() {
        let pick = |seed, s| {
            (0..10_000)
                .filter(|n| sampled(seed, s, *n))
                .collect::<Vec<u64>>()
        };
        assert_eq!(pick(42, 0.1), pick(42, 0.1));
        assert_ne!(pick(42, 0.1), pick(43, 0.1));
        let n = pick(42, 0.1).len();
        assert!((800..1200).contains(&n), "{n}");
        assert_eq!(pick(1, 1.0).len(), 10_000);
        assert!(pick(1, 0.0).is_empty());
    }

    #[test]
    fn check_v2_verifies_packed_and_unpacked_and_catches_corrupt_packed_frames() {
        use xone_db::{
            segments::{packed, SegDir, SegFile},
            SegmentEntry,
        };

        let tmp = tempfile::tempdir().unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&tmp.path().join("chain.mdbx"), &names).unwrap();
        let dir = OsDir::open(tmp.path()).unwrap();
        let empty = |segment| SegmentEntry {
            segment,
            first_block: 0,
            last_block: 0,
            len: 0,
            tail_digest: B256::ZERO,
        };
        let ctx = Ctx {
            env,
            segs: Segs::new(dir.clone(), sg::BLOCKS_PER_FILE),
            manifest: Manifest {
                generation: 0,
                head_number: 0,
                head_hash: B256::ZERO,
                entries: [
                    empty(Segment::Headers),
                    empty(Segment::Bodies),
                    empty(Segment::Receipts),
                ],
            },
            spec: xone_chainspec::Network::Apothem.spec(),
        };

        let write_v2 = |name: &str, payload: &[u8]| -> PathBuf {
            let hdr = freeze::v2_header_bytes(Segment::Receipts, 0, &[]);
            let mut w = dir.create(name).unwrap();
            w.write_at(0, &hdr).unwrap();
            let wrapped = freeze::wrap_zstd(payload, &[]).unwrap();
            let fr = sg::frame(1, &wrapped);
            w.write_at(hdr.len() as u64, &fr).unwrap();
            w.sync_all().unwrap();
            tmp.path().join(name)
        };

        // Unpacked v2 frame (pre-schema-12 format): passes.
        let unpacked_path = write_v2("unpacked.seg.v2", &[0xc0]);
        assert_eq!(
            check_v2(&ctx, Segment::Receipts, &unpacked_path).unwrap(),
            None
        );

        // Packed v2 frame (schema-12 XPK1 format): passes.
        let packed_bytes = packed::pack(packed::Kind::Receipts, &[0xc0]);
        let packed_path = write_v2("packed.seg.v2", &packed_bytes);
        assert_eq!(
            check_v2(&ctx, Segment::Receipts, &packed_path).unwrap(),
            None
        );

        // Corrupted packed v2 frame (unknown XPK1 version byte): detected and reported.
        let mut corrupt_packed = packed_bytes;
        corrupt_packed[4] = 99;
        let corrupt_path = write_v2("corrupt.seg.v2", &corrupt_packed);
        let finding = check_v2(&ctx, Segment::Receipts, &corrupt_path)
            .unwrap()
            .expect("corrupt packed v2 frame must be reported");
        assert!(finding.1.contains("block 1"), "{finding:?}");
    }
}
