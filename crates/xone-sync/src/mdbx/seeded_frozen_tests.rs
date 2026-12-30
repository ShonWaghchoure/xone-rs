#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code

use super::*;
use xone_db::segments::{chunk_path, frame, freeze, OsDir};

fn cfg() -> Config {
    Config {
        retention: 8,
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

fn open(d: &Path, compat: bool) -> Result<MdbxStore<OsDir>, OpenError> {
    MdbxStore::open_with_compat(
        &d.join("chain.mdbx"),
        OsDir::open(d).unwrap(),
        cfg(),
        compat,
    )
}

fn env(d: &Path) -> Env {
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    Env::open(&d.join("chain.mdbx"), &names).unwrap()
}

fn meta(d: &Path, key: &[u8]) -> Option<Vec<u8>> {
    let e = env(d);
    let v = e
        .read()
        .unwrap()
        .get(T::Meta, key)
        .unwrap()
        .map(|b| b.to_vec());
    v
}

fn set_meta(d: &Path, key: &[u8], value: Option<&[u8]>) {
    let e = env(d);
    let tx = e.write().unwrap();
    match value {
        Some(v) => tx.put(T::Meta, key, v).unwrap(),
        None => tx.del(T::Meta, key).unwrap(),
    }
    tx.commit().unwrap();
}

fn schema(d: &Path) -> u64 {
    le_u64(&meta(d, SCHEMA_KEY).unwrap()).unwrap()
}

fn initial(d: &Path, version: u64) {
    drop(open(d, true).unwrap());
    set_meta(d, SCHEMA_KEY, Some(&version.to_le_bytes()));
}

fn seed(d: &Path, segment: Segment, packed: bool) {
    let src = tempfile::tempdir().unwrap();
    let dir = OsDir::open(src.path()).unwrap();
    let mut segs = Segs::new(dir.clone(), 4);
    segs.set_pack_static(packed);
    for c in [0u64, 4] {
        let bytes = frame(c, &[0xc2, 0x81, 0x80, 0x80]);
        segs.write_chunk(segment, c, &bytes).unwrap();
    }
    let job = segs.freeze_job(segment, 0).unwrap();
    freeze::build_frozen(&dir, &job, &Default::default()).unwrap();
    let name = freeze::v2_path(segment, 0);
    let f = dir.open(&name).unwrap().unwrap();
    assert_eq!(freeze::frozen_chunk_is_packed(&f).unwrap(), packed);
    drop(f);
    std::fs::copy(src.path().join(&name), d.join(&name)).unwrap();
    let _ = std::fs::remove_file(src.path().join(chunk_path(segment, 0)));
    let seg = xone_db::segments::seg_dir(segment).trim_start_matches("static/");
    std::fs::write(
        d.join("static").join(SEEDED_FROZEN_FILE),
        format!("{seg} 0\n"),
    )
    .unwrap();
}

#[test]
fn seeded_packed_chunks_raise_schema_and_older_builds_refuse_the_datadir() {
    for segment in [Segment::Bodies, Segment::Receipts] {
        for version in [SCHEMA_V10, PREVIOUS_SCHEMA] {
            let tmp = tempfile::tempdir().unwrap();
            let d = tmp.path();
            initial(d, version);
            assert!(check_schema_supported(schema(d), PREVIOUS_SCHEMA).is_ok());
            seed(d, segment, true);

            let s = open(d, true).unwrap();
            assert!(s.is_frozen(segment, 0));
            drop(s);
            let after = schema(d);
            assert_eq!(after, SCHEMA, "{segment:?} from schema {version}");
            assert!(!d.join("static").join(SEEDED_FROZEN_FILE).exists());

            // The check every older build makes before opening a datadir.
            assert!(matches!(
                check_schema_supported(after, PREVIOUS_SCHEMA),
                Err(OpenError::Schema(v)) if v == SCHEMA
            ));
            assert!(matches!(
                open(d, true),
                Err(OpenError::CompatSchema(v)) if v == SCHEMA
            ));
            let s = open(d, false).unwrap();
            assert!(s.is_frozen(segment, 0));
        }
    }
}

#[test]
fn seeded_unpacked_chunks_keep_the_previous_schema() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    initial(d, PREVIOUS_SCHEMA);
    seed(d, Segment::Bodies, false);
    let s = open(d, true).unwrap();
    assert!(s.is_frozen(Segment::Bodies, 0));
    drop(s);
    assert_eq!(schema(d), PREVIOUS_SCHEMA);
    drop(open(d, true).unwrap());
    assert_eq!(schema(d), PREVIOUS_SCHEMA);
}

#[test]
fn previously_adopted_packed_chunks_raise_schema_on_open() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    initial(d, PREVIOUS_SCHEMA);
    seed(d, Segment::Receipts, true);
    // The state an earlier build left: frozen rows published, schema still 11.
    set_meta(
        d,
        FROZEN_KEY,
        Some(&encode_frozen(&[(Segment::Receipts, 0)])),
    );
    std::fs::remove_file(d.join("static").join(SEEDED_FROZEN_FILE)).unwrap();
    assert_eq!(schema(d), PREVIOUS_SCHEMA);

    let s = open(d, false).unwrap();
    assert!(s.is_frozen(Segment::Receipts, 0));
    drop(s);
    assert_eq!(schema(d), SCHEMA);
    assert!(check_schema_supported(schema(d), PREVIOUS_SCHEMA).is_err());
}

#[test]
fn seeded_packed_chunks_are_refused_below_schema_10_without_changing_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    initial(d, SCHEMA_V6);
    seed(d, Segment::Bodies, true);
    match open(d, false) {
        Err(OpenError::Corrupt(why)) => {
            assert!(why.contains("would change its trie layout"), "{why}")
        }
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("packed chunks were adopted below schema 10"),
    }
    assert_eq!(schema(d), SCHEMA_V6);
    assert!(meta(d, FROZEN_KEY).is_none());
    assert!(d.join("static").join(SEEDED_FROZEN_FILE).exists());
}
