#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! In-place upgrade of a schema-11 datadir to packed receipt/body static chunks,
//! atomic forward-only schema bump to 12 on the first packed chunk, byte-identical reads across
//! old and packed chunks, and refusal of a newer schema marker.

use alloy_primitives::Bytes;
use flate2::read::GzDecoder;
use std::{io::Read, path::Path, sync::atomic::AtomicBool};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::{
    mdbx::{Env, KNOWN_SCHEMA, PACKED_HS_SCHEMA, PACKED_STATIC_SCHEMA, T},
    segments::{
        freeze::{build_frozen, read_head, unwrap_zstd, v2_path},
        next_frame, packed, OsDir, SegDir, SegFile,
    },
    Segment,
};
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{Config, MdbxStore, PREVIOUS_SCHEMA},
    store::{Block, Store},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;

fn accept(
    _: &dyn ChainRead,
    _: &xone_primitives::Header,
    _: &xone_primitives::Header,
    _: u64,
) -> Result<(), HeaderError> {
    Ok(())
}

fn cfg() -> Config {
    Config {
        retention: 128,
        per_file: 4,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    }
}

fn schema_of(env: &Env) -> Option<u64> {
    let rd = env.read().unwrap();
    rd.get(T::Meta, b"schema")
        .unwrap()
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

fn commit_blocks(s: MdbxStore<OsDir>, count: usize) -> MdbxStore<OsDir> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    let mut s = s;
    let (g, flat, _) = genesis(NET).unwrap();
    s.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        s,
        XdcExecutor::new(NET).unwrap(),
        accept as fn(&dyn ChainRead, &_, &_, u64) -> Result<(), HeaderError>,
    );
    for l in text.lines().skip(1).take(count) {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        let raw: Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
        let (h, b) = decode_block(raw.as_ref()).unwrap();
        c.insert_open(Block::new(h, b), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    c.into_store()
}

#[test]
fn existing_schema_11_datadir_upgrades_on_first_packed_chunk_with_identical_reads() {
    assert_eq!((PREVIOUS_SCHEMA, KNOWN_SCHEMA), (11, 12));
    assert_eq!(PACKED_HS_SCHEMA, 11);
    assert_eq!(PACKED_STATIC_SCHEMA, 12);

    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    // 1. Create a schema-11 datadir (simulating the previous release) and commit 10 blocks
    //    with per_file = 4 so chunks 0 (blocks 0..4) and 1 (blocks 4..8) are closed.
    let s =
        MdbxStore::open_with_compat(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg(), true)
            .unwrap();
    let s = commit_blocks(s, 10);
    assert_eq!(schema_of(&s.env()), Some(11));

    // Capture exact decoded bodies and receipts before any freeze.
    let before: Vec<_> = (1..=8u64)
        .map(|n| {
            let h = s.canonical_hash(n).expect("hash");
            let rec = s.record(h).expect("record");
            (n, h, format!("{:?}", rec.block.body), rec.receipts)
        })
        .collect();
    drop(s);

    // 2. Reopen without --db.compat-schema previous: existing schema-11 datadir upgrades in place
    //    without resync and keeps schema 11 until a packed body/receipt chunk is published.
    let mut s = MdbxStore::open(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg()).unwrap();
    assert_eq!(schema_of(&s.env()), Some(11));

    let stop = AtomicBool::new(false);
    let mut skip = Vec::new();
    let mut froze_headers = false;
    let mut froze_bodies = false;
    let mut froze_receipts = false;
    while let Some((job, seg_dir)) = s.freeze_next(8, &skip).unwrap() {
        let built = build_frozen(&seg_dir, &job, &stop);
        let published = s.publish_frozen(&job, built).unwrap();
        assert!(published);
        match job.segment {
            Segment::Headers => {
                froze_headers = true;
                if !froze_bodies && !froze_receipts {
                    assert_eq!(
                        schema_of(&s.env()),
                        Some(11),
                        "freezing headers alone must not bump schema to 12"
                    );
                }
            }
            Segment::Bodies => {
                froze_bodies = true;
                assert_eq!(
                    schema_of(&s.env()),
                    Some(12),
                    "first packed body chunk bumps schema to 12"
                );
            }
            Segment::Receipts => {
                froze_receipts = true;
                assert_eq!(
                    schema_of(&s.env()),
                    Some(12),
                    "first packed receipt chunk bumps schema to 12"
                );
            }
        }
        skip.push((job.segment, job.chunk));
    }
    assert!(froze_headers && froze_bodies && froze_receipts);
    assert_eq!(schema_of(&s.env()), Some(12));

    // Verify stored v2 frames for Bodies and Receipts carry the XPK1 packed header.
    drop(s);
    let os_dir = OsDir::open(d).unwrap();
    for seg in [Segment::Bodies, Segment::Receipts] {
        let f = os_dir.open(&v2_path(seg, 0)).unwrap().expect("v2 file");
        let head = read_head(&f).unwrap();
        let tail_len = usize::try_from(f.size().unwrap() - head.len).unwrap();
        let mut buf = vec![0u8; tail_len];
        f.read_at(head.len, &mut buf).unwrap();
        let (_block, payload, _used) = next_frame(&buf).expect("first v2 frame");
        let stored = unwrap_zstd(payload, &head.dict).unwrap();
        assert!(packed::is_packed(&stored), "{seg:?} chunk 0 is packed");
    }

    // 3. Reopen and verify every block's body and receipts are identical after packing.
    drop(os_dir);
    let s = MdbxStore::open(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg()).unwrap();
    for (n, h, exp_body, exp_receipts) in &before {
        let rec = s.record(*h).expect("record after freeze");
        assert_eq!(
            format!("{:?}", rec.block.body),
            exp_body.as_str(),
            "body mismatch at block {n}"
        );
        assert_eq!(
            &rec.receipts, exp_receipts,
            "receipts mismatch at block {n}"
        );
    }
    drop(s);

    // 4. Downgrade / newer-schema refusal: a marker above KNOWN_SCHEMA (13) is refused clearly.
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&d.join("chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    tx.put(T::Meta, b"schema", &(KNOWN_SCHEMA + 1).to_le_bytes())
        .unwrap();
    tx.commit().unwrap();
    drop(env);
    let err = MdbxStore::open(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg())
        .err()
        .expect("newer schema refused");
    let expected = format!("schema {}", KNOWN_SCHEMA + 1);
    assert!(err.to_string().contains(&expected), "{err}");
}

/// Stored payload of the first frame of frozen chunk `chunk` of `seg`.
fn stored_first_frame(d: &Path, seg: Segment, chunk: u64) -> Vec<u8> {
    let os_dir = OsDir::open(d).unwrap();
    let f = os_dir.open(&v2_path(seg, chunk)).unwrap().expect("v2 file");
    let head = read_head(&f).unwrap();
    let tail_len = usize::try_from(f.size().unwrap() - head.len).unwrap();
    let mut buf = vec![0u8; tail_len];
    f.read_at(head.len, &mut buf).unwrap();
    let (_block, payload, _used) = next_frame(&buf).expect("first v2 frame");
    unwrap_zstd(payload, &head.dict).unwrap()
}

#[test]
fn compat_schema_previous_freezes_bodies_and_receipts_unpacked_and_keeps_schema_11() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    // a schema-11 datadir, as the previous release leaves it
    let s =
        MdbxStore::open_with_compat(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg(), true)
            .unwrap();
    let s = commit_blocks(s, 10);
    assert_eq!(schema_of(&s.env()), Some(11));
    let before: Vec<_> = (1..=8u64)
        .map(|n| {
            let h = s.canonical_hash(n).expect("hash");
            let rec = s.record(h).expect("record");
            (n, h, format!("{:?}", rec.block.body), rec.receipts)
        })
        .collect();
    drop(s);

    // reopen with --db.compat-schema previous and freeze every closed chunk
    let mut s =
        MdbxStore::open_with_compat(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg(), true)
            .unwrap();
    assert_eq!(schema_of(&s.env()), Some(11));
    let stop = AtomicBool::new(false);
    let mut skip = Vec::new();
    let (mut froze_bodies, mut froze_receipts) = (false, false);
    while let Some((job, seg_dir)) = s.freeze_next(8, &skip).unwrap() {
        let built = build_frozen(&seg_dir, &job, &stop);
        assert!(s.publish_frozen(&job, built).unwrap());
        froze_bodies |= job.segment == Segment::Bodies;
        froze_receipts |= job.segment == Segment::Receipts;
        assert_eq!(
            schema_of(&s.env()),
            Some(11),
            "freezing {:?} under --db.compat-schema previous keeps schema 11",
            job.segment
        );
        skip.push((job.segment, job.chunk));
    }
    assert!(froze_bodies && froze_receipts);
    assert_eq!(schema_of(&s.env()), Some(11));
    drop(s);

    for seg in [Segment::Bodies, Segment::Receipts] {
        let stored = stored_first_frame(d, seg, 0);
        assert!(
            !packed::is_packed(&stored),
            "{seg:?} chunk 0 frozen under --db.compat-schema previous is not XPK1"
        );
    }

    // the opt-in still opens the datadir, and every body and receipt reads back byte for byte
    let s =
        MdbxStore::open_with_compat(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg(), true)
            .expect("reopen with --db.compat-schema previous after the freeze");
    assert_eq!(schema_of(&s.env()), Some(11));
    for (n, h, exp_body, exp_receipts) in &before {
        let rec = s.record(*h).expect("record after freeze");
        assert_eq!(
            format!("{:?}", rec.block.body),
            exp_body.as_str(),
            "body mismatch at block {n}"
        );
        assert_eq!(
            &rec.receipts, exp_receipts,
            "receipts mismatch at block {n}"
        );
    }
}

#[test]
fn schema_6_datadir_keeps_its_marker_and_unpacked_chunks_after_freeze() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let s =
        MdbxStore::open_with_compat(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg(), true)
            .unwrap();
    drop(commit_blocks(s, 10));
    // make it a datadir an older release left: marker 6
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&d.join("chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    tx.put(T::Meta, b"schema", &6u64.to_le_bytes()).unwrap();
    tx.commit().unwrap();
    drop(env);
    let mut s = MdbxStore::open(&d.join("chain.mdbx"), OsDir::open(d).unwrap(), cfg()).unwrap();
    assert_eq!(schema_of(&s.env()), Some(6));
    let stop = AtomicBool::new(false);
    let mut skip = Vec::new();
    while let Some((job, seg_dir)) = s.freeze_next(8, &skip).unwrap() {
        let built = build_frozen(&seg_dir, &job, &stop);
        assert!(s.publish_frozen(&job, built).unwrap());
        assert_eq!(
            schema_of(&s.env()),
            Some(6),
            "freezing {:?} must not raise the marker",
            job.segment
        );
        skip.push((job.segment, job.chunk));
    }
    drop(s);
    for seg in [Segment::Bodies, Segment::Receipts] {
        assert!(
            !packed::is_packed(&stored_first_frame(d, seg, 0)),
            "{seg:?} stays unpacked"
        );
    }
}
