#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `xone db integrity`: an archive datadir of net2040 blocks passes every check; damage in each
//! storage layer is reported with its block or key; a closed segment file that passed is read
//! again only when it changed.

mod common;

use std::path::{Path, PathBuf};

use common::{parts, scratch, vectors_of};
use serde_json::Value;
use xone_chainspec::Network;
use xone_db::mdbx::{Env, T};
use xone_node::integrity::{self, Options, CHECKS};
use xone_node::services::core::{now, Core, Opts};

const HEAD: u64 = 150;

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dest);
        } else if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), dest).unwrap();
        }
    }
}

fn check(dir: &Path, cache: Option<PathBuf>) -> Value {
    integrity::run(
        Network::Net2040.spec(),
        dir,
        &Options {
            checks: CHECKS.map(str::to_owned).to_vec(),
            sample: 1.0,
            seed: 1,
            cache,
        },
    )
    .unwrap()
}

/// `(block, detail)` of the findings of one check.
fn found(r: &Value, check: &str) -> Vec<(Option<u64>, String)> {
    r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["check"] == check)
        .map(|f| {
            (
                f["block"].as_u64(),
                f["detail"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn edit(dir: &Path, f: impl FnOnce(&xone_db::mdbx::Wr<'_>)) {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dir.join("xone/chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    f(&tx);
    tx.commit().unwrap();
}

/// Flips one byte near the middle of the headers or receipts file.
fn flip(file: &Path) {
    let mut b = std::fs::read(file).unwrap();
    let at = b.len() / 2;
    b[at] ^= 0xff;
    std::fs::write(file, b).unwrap();
}

#[test]
fn integrity_passes_a_good_datadir_and_names_the_damage_in_each_layer() {
    let good = scratch("integrity");
    let net = Network::Net2040;
    let blocks = vectors_of("net2040-0-899.jsonl.gz", HEAD as usize);
    {
        let core = Core::open_opts(
            net.spec(),
            &net.genesis().unwrap(),
            &good.join("xone"),
            50,
            Opts {
                archive: true,
                ..Opts::default()
            },
        )
        .unwrap();
        for b in &blocks[1..] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
    }
    let r = check(&good, None);
    assert_eq!(r["ok"], true, "{r}");
    for c in r["checks"].as_array().unwrap() {
        assert!(c["checked"].as_u64().unwrap() > 0, "{r}");
    }

    let copy = |name: &str| {
        let d = scratch(name);
        copy_dir(&good, &d);
        d
    };

    for (file, what) in [("headers", "canonical"), ("receipts", "receipts")] {
        let d = copy(&format!("integrity-{file}"));
        flip(&d.join(format!("xone/static/{file}/0000000000.seg")));
        let r = check(&d, None);
        assert_eq!(r["ok"], false, "{r}");
        assert!(found(&r, "segments")[0].1.contains("CRC"), "{r}");
        assert!(found(&r, what)[0].0.is_some(), "{r}");
        std::fs::remove_dir_all(d).unwrap();
    }

    let d = copy("integrity-canonical");
    edit(&d, |tx| {
        tx.del(T::CanonicalHeaders, &60u64.to_be_bytes()).unwrap();
    });
    let r = check(&d, None);
    assert!(
        found(&r, "canonical")
            .iter()
            .any(|(n, why)| *n == Some(60) && why.contains("no CanonicalHeaders row")),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();

    let d = copy("integrity-logindex");
    let stale = [&[0u8][..], &[0xab; 20], &70u64.to_be_bytes()].concat();
    edit(&d, |tx| {
        if tx.get(T::Meta, b"logindex2").unwrap().is_some() {
            // v2: prefix || chunk u32, one offset stored as `0 || offset u16 BE`
            let shard = [&[0u8][..], &[0xab; 20], &0u32.to_be_bytes()].concat();
            tx.put(T::LogBitmaps, &shard, &[0, 0, 70]).unwrap();
        } else {
            tx.put(T::LogIndex, &stale, &[1]).unwrap();
        }
    });
    let r = check(&d, None);
    assert!(
        found(&r, "logindex")
            .iter()
            .any(|(n, why)| *n == Some(70) && why.contains("stale")),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();

    let d = copy("integrity-history");
    let row = {
        let env = Env::open_read_only(&d.join("xone/chain.mdbx")).unwrap();
        let rd = env.read().unwrap();
        rd.range_limit(T::AccountChangeSets, &80u64.to_be_bytes(), None, 1)
            .unwrap()
            .remove(0)
            .0
    };
    let block = u64::from_be_bytes(row[..8].try_into().unwrap());
    edit(&d, |tx| {
        tx.del(T::AccountChangeSets, &row).unwrap();
    });
    let r = check(&d, None);
    assert!(
        found(&r, "history")
            .iter()
            .any(|(n, why)| *n == Some(block) && why.contains("no changeset row")),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();

    // a datadir that is not an archive keeps changesets and an empty index: nothing to report
    let d = copy("integrity-full");
    edit(&d, |tx| {
        tx.del(T::Meta, b"gcmode").unwrap();
        tx.clear(T::AccountHistIdx).unwrap();
        tx.clear(T::StorageHistIdx).unwrap();
    });
    let r = check(&d, None);
    assert!(found(&r, "history").is_empty(), "{r}");
    std::fs::remove_dir_all(d).unwrap();

    // the cache: a second file of the headers directory is a closed one
    let d = copy("integrity-cache");
    let closed = d.join("xone/static/headers/0000100000.seg");
    std::fs::copy(d.join("xone/static/headers/0000000000.seg"), &closed).unwrap();
    let cache = scratch("integrity-cache.json");
    let segments = |r: &Value| r["checks"][0].clone();
    let first = segments(&check(&d, Some(cache.clone())));
    let second = segments(&check(&d, Some(cache.clone())));
    assert_eq!(second["cached"], 1, "{second}");
    assert_eq!(
        second["checked"].as_u64().unwrap() + 1,
        first["checked"].as_u64().unwrap()
    );
    assert!(std::fs::read_to_string(&cache).unwrap().contains("sha256"));
    // same length, a later mtime: read again, and the damage is found
    std::thread::sleep(std::time::Duration::from_millis(20));
    flip(&closed);
    let r = check(&d, Some(cache.clone()));
    assert_eq!(segments(&r)["cached"], 0, "{r}");
    assert_eq!(found(&r, "segments").len(), 1, "{r}");
    std::fs::remove_file(cache).unwrap();
    std::fs::remove_dir_all(d).unwrap();
    std::fs::remove_dir_all(good).unwrap();
}

fn layout(dir: &Path) -> u8 {
    let env = Env::open_read_only(&dir.join("xone/chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    if rd.get(T::Meta, b"logindex2").unwrap().is_some() {
        2
    } else {
        1
    }
}

/// Offsets stored in one bitmap shard: `0 || offsets u16 BE`, `1 || 8 KiB bitset`, or
/// `2 || (first, last) runs`.
fn offsets(v: &[u8]) -> Vec<u16> {
    let (tag, b) = v.split_first().unwrap();
    match tag {
        0 => b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect(),
        1 => {
            let mut out = Vec::new();
            for (i, c) in b.as_chunks::<8>().0.iter().enumerate() {
                let mut w = u64::from_le_bytes(*c);
                while w != 0 {
                    let bit = w.trailing_zeros() as u16;
                    out.push(i as u16 * 64 + bit);
                    w &= w - 1;
                }
            }
            out
        }
        2 => b
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|c| {
                let a = u16::from_be_bytes([c[0], c[1]]);
                let z = u16::from_be_bytes([c[2], c[3]]);
                a..=z
            })
            .collect(),
        _ => panic!("shard tag {tag}"),
    }
}

/// Rewrites a v2 datadir as the v1 row layout, keeping the same coverage.
fn to_v1(dir: &Path) {
    edit(dir, |tx| {
        let cov = tx.get(T::Meta, b"logindex2").unwrap().unwrap();
        let shards = tx
            .range_limit(T::LogBitmaps, &[], None, usize::MAX)
            .unwrap();
        for (k, v) in shards {
            if k == [0xff] {
                continue;
            }
            let prefix = &k[..k.len() - 4];
            let chunk = u32::from_be_bytes(k[k.len() - 4..].try_into().unwrap());
            for off in offsets(&v) {
                let n = u64::from(chunk) * 65_536 + u64::from(off);
                tx.put(T::LogIndex, &[prefix, &n.to_be_bytes()].concat(), &[1])
                    .unwrap();
            }
        }
        if cov.len() == 17 {
            tx.put(T::Meta, b"logindex", &cov[1..]).unwrap();
        }
        tx.del(T::Meta, b"logindex2").unwrap();
        tx.clear(T::LogBitmaps).unwrap();
    });
}

fn build_good(name: &str) -> PathBuf {
    let good = scratch(name);
    let net = Network::Net2040;
    let blocks = vectors_of("net2040-0-899.jsonl.gz", HEAD as usize);
    let core = Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &good.join("xone"),
        50,
        Opts {
            archive: true,
            ..Opts::default()
        },
    )
    .unwrap();
    for b in &blocks[1..] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    drop(core);
    good
}

#[test]
fn integrity_checks_v2_log_bitmaps_and_v1_log_rows() {
    let good = build_good("integrity-log-layouts");
    assert_eq!(layout(&good), 2);
    let r = check(&good, None);
    assert_eq!(r["ok"], true, "{r}");
    assert!(
        r["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check"] == "logindex" && c["checked"].as_u64().unwrap() > 0),
        "{r}"
    );

    let copy = |name: &str| {
        let d = scratch(name);
        copy_dir(&good, &d);
        d
    };

    // a missing bit: drop one shard that holds a covered block
    let d = copy("integrity-v2-missing");
    let shard = {
        let env = Env::open_read_only(&d.join("xone/chain.mdbx")).unwrap();
        let rd = env.read().unwrap();
        rd.range_limit(T::LogBitmaps, &[], None, usize::MAX)
            .unwrap()
            .into_iter()
            .find(|(k, v)| k.as_slice() != [0xff] && !offsets(v).is_empty())
            .unwrap()
            .0
    };
    edit(&d, |tx| tx.del(T::LogBitmaps, &shard).unwrap());
    let r = check(&d, None);
    assert_eq!(r["ok"], false, "{r}");
    assert!(
        found(&r, "logindex")
            .iter()
            .any(|(_, why)| why.contains("no LogBitmaps bit")),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();

    // a stale bit: a key no log of block 70 has
    let d = copy("integrity-v2-stale");
    let shard = [&[0u8][..], &[0xcd; 20], &0u32.to_be_bytes()].concat();
    edit(&d, |tx| tx.put(T::LogBitmaps, &shard, &[0, 0, 70]).unwrap());
    let r = check(&d, None);
    assert!(
        found(&r, "logindex")
            .iter()
            .any(|(n, why)| *n == Some(70) && why.contains("stale LogBitmaps")),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();

    // a shard that does not decode
    let d = copy("integrity-v2-corrupt");
    let shard = {
        let env = Env::open_read_only(&d.join("xone/chain.mdbx")).unwrap();
        let rd = env.read().unwrap();
        rd.range_limit(T::LogBitmaps, &[], None, usize::MAX)
            .unwrap()
            .into_iter()
            .find(|(k, _)| k.as_slice() != [0xff])
            .unwrap()
            .0
    };
    edit(&d, |tx| tx.put(T::LogBitmaps, &shard, &[9, 1, 2]).unwrap());
    let r = check(&d, None);
    assert!(
        found(&r, "logindex")
            .iter()
            .any(|(_, why)| why.contains("does not decode")),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();

    // the same datadir in the v1 row layout still passes, and a stale v1 row is still reported
    let d = copy("integrity-v1");
    to_v1(&d);
    assert_eq!(layout(&d), 1);
    let r = check(&d, None);
    assert_eq!(r["ok"], true, "{r}");
    let stale = [&[0u8][..], &[0xab; 20], &70u64.to_be_bytes()].concat();
    edit(&d, |tx| tx.put(T::LogIndex, &stale, &[1]).unwrap());
    let r = check(&d, None);
    assert!(
        found(&r, "logindex")
            .iter()
            .any(|(n, why)| *n == Some(70) && why.contains("stale LogIndex")),
        "{r}"
    );
    std::fs::remove_dir_all(d).unwrap();
    std::fs::remove_dir_all(good).unwrap();
}
