#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! A read-only reader of a datadir decodes the slot-9 (WP v0.6) headers above the sidecar block.

use alloy_primitives::B256;
use alloy_trie::EMPTY_ROOT_HASH;
use xone_consensus::verify::Body;
use xone_db::segments::OsDir;
use xone_primitives::Header;
use xone_sync::{
    mdbx::{Config, MdbxStore, StoreReader},
    store::{Block, Install, Record, StateRows, Store},
};

#[test]
fn a_read_only_reader_decodes_v06_headers_above_the_sidecar_block() {
    let dir = std::env::temp_dir().join(format!("xone-reader-v06-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        retention: 128,
        per_file: xone_db::segments::BLOCKS_PER_FILE,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    let mut parent = B256::ZERO;
    let hs: Vec<Header> = (1500..=1502)
        .map(|n| {
            let h = Header {
                number: n,
                parent_hash: parent,
                state_root: EMPTY_ROOT_HASH,
                gas_limit: 8_000_000,
                epoch_proof_hash: Some(B256::repeat_byte(0x99)),
                ..Default::default()
            };
            parent = h.hash();
            h
        })
        .collect();
    {
        let mut s =
            MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(&dir).unwrap(), cfg).unwrap();
        s.set_pq_v06_sidecar_from(Some(1500));
        s.install_snapshot(Install {
            anchor: Default::default(),
            headers: hs.clone(),
            records: hs
                .iter()
                .map(|h| Record {
                    block: Block::new(h.clone(), Body::default()),
                    receipts: vec![],
                    diff: Default::default(),
                    aux: Default::default(),
                    codes: Default::default(),
                })
                .collect(),
            state: StateRows {
                accounts: vec![],
                storage: vec![],
            },
            preimages: vec![],
            retention: 64,
            rows_in_tables: false,
        })
        .unwrap();
    }
    let r = StoreReader::open_live(
        &dir.join("chain.mdbx"),
        OsDir::open_read_only(&dir).unwrap(),
        Some(1500),
    )
    .unwrap();
    assert_eq!(
        r.header(1501).unwrap().unwrap().epoch_proof_hash,
        hs[1].epoch_proof_hash
    );
    let _ = std::fs::remove_dir_all(&dir);
}
