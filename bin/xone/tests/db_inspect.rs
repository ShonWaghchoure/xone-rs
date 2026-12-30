//! `xone db inspect-account`, `dumptrie`, `segments index` and `orphans --prune` on the datadir a
//! `--dev --state.disk` node leaves: clean, then damaged; the prune gates and the state root after it.
mod fixture;

use fixture::DevNode;
use serde_json::Value;
use std::{path::Path, process::Command};
use xone_db::mdbx::{Env, T};

const VALIDATORS: &str = "0x0000000000000000000000000000000000000088";

fn db(dd: &Path, args: &[&str]) -> (Option<i32>, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .arg("db")
        .args(args)
        .arg("--datadir")
        .arg(dd)
        .output()
        .unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.code(), s)
}

fn json(dd: &Path, args: &[&str]) -> (Option<i32>, Value) {
    let (code, out) = db(dd, &[args, &["--json"]].concat());
    let v = serde_json::from_str(out.lines().next().unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}: {out}"));
    (code, v)
}

fn edit(dd: &Path, f: impl FnOnce(&xone_db::mdbx::Wr<'_>)) {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dd.join("xone/chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    f(&tx);
    tx.commit().unwrap();
}

/// The first row of `t` at or after `from`.
fn row(dd: &Path, t: T, from: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let env = Env::open_read_only(&dd.join("xone/chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    rd.range_limit(t, from, None, 1).unwrap().remove(0)
}

#[test]
fn inspect_and_prune_a_dev_datadir() {
    let n = DevNode::start(
        "db-inspect",
        &[
            "--dev.seed",
            "db-inspect",
            "--dev.period",
            "1",
            "--state.disk",
        ],
    )
    .unwrap();
    n.rpc("evm_mine", "[6]");
    let dd = n.kill_keep();

    let (code, v) = json(&dd, &["inspect-account", VALIDATORS, "--slots", "2"]);
    assert_eq!(code, Some(0), "{v}");
    assert!(v["slots"].as_u64().unwrap() > 0, "{v}");
    assert!(v["code"]["bytes"].as_u64().unwrap() > 0, "{v}");
    assert!(v["trie"].is_object(), "{v}");
    assert_eq!(v["listed"].as_array().unwrap().len(), 2, "{v}");
    let hash = v["hashedAddress"].as_str().unwrap().to_owned();
    let (code, v) = json(
        &dd,
        &[
            "inspect-account",
            "0x00000000000000000000000000000000000000aa",
        ],
    );
    assert_eq!(code, Some(1), "{v}");

    let (code, v) = json(&dd, &["dumptrie"]);
    assert_eq!(code, Some(0), "{v}");
    assert!(!v["nodes"].as_array().unwrap().is_empty(), "{v}");
    let (code, v) = json(
        &dd,
        &["dumptrie", "--account", VALIDATORS, "--max-depth", "0"],
    );
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["nodes"].as_array().unwrap().len(), 1, "{v}");

    let (code, v) = json(&dd, &["segments", "index", "--verify"]);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(v["segments"].as_array().unwrap().len(), 3, "{v}");

    // a slot that changed under the account: the roots differ
    let account = alloy_primitives::hex::decode(&hash).unwrap();
    let (slot, value) = row(&dd, T::HashedStorages, &account);
    edit(&dd, |tx| {
        tx.put(T::HashedStorages, &slot, &[0x42; 31]).unwrap();
    });
    let (code, v) = json(&dd, &["inspect-account", VALIDATORS]);
    assert_eq!(code, Some(1), "{v}");
    assert!(v["problems"].to_string().contains("storage root"), "{v}");
    edit(&dd, |tx| tx.put(T::HashedStorages, &slot, &value).unwrap());

    // prune: two slots of an account that does not exist
    let orphan = [[0xee; 32], [1; 32]].concat();
    let other = [[0xee; 32], [2; 32]].concat();
    edit(&dd, |tx| {
        tx.put(T::HashedStorages, &orphan, &[7]).unwrap();
        tx.put(T::HashedStorages, &other, &[8]).unwrap();
    });
    {
        // what a running node holds
        let _lock = xone_db::segments::OsDir::open(&dd.join("xone")).unwrap();
        let (code, out) = db(&dd, &["orphans", "--prune", "--yes", "--force"]);
        assert_ne!(code, Some(0), "{out}");
        assert!(out.contains("needs the node stopped"), "{out}");
    }
    // a side branch can still be re-adopted: refused without --force
    edit(&dd, |tx| tx.put(T::SideBlocks, &[0xee; 40], &[1]).unwrap());
    let (code, out) = db(&dd, &["orphans", "--prune", "--yes"]);
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("--force"), "history is retained: {out}");
    let (code, out) = db(&dd, &["orphans", "--prune", "--force"]);
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("--yes"), "{out}");
    let (code, v) = json(
        &dd,
        &["orphans", "--prune", "--force", "--dry-run", "--yes"],
    );
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(
        (&v["deleted"], &v["storageRows"]),
        (&false.into(), &2.into()),
        "{v}"
    );
    assert_eq!(row(&dd, T::HashedStorages, &orphan).0, orphan);
    let (code, v) = json(&dd, &["orphans", "--prune", "--force", "--yes"]);
    assert_eq!(code, Some(0), "{v}");
    assert_eq!(
        (&v["deleted"], &v["storageRows"]),
        (&true.into(), &2.into()),
        "{v}"
    );
    let (code, v) = json(&dd, &["orphans", "--prune", "--force", "--dry-run"]);
    assert_eq!((code, &v["storageRows"]), (Some(0), &0.into()), "{v}");
    let (code, out) = db(&dd, &["verify-state"]);
    assert_eq!(code, Some(0), "{out}");

    // an index row that points one byte off, and a node row that is not a node
    let (key, at) = row(&dd, T::SegIdx, &[1, 0, 0, 0, 0, 0, 0, 0, 3]);
    let off = u64::from_le_bytes(at.clone().try_into().unwrap()) + 1;
    edit(&dd, |tx| {
        tx.put(T::SegIdx, &key, &off.to_le_bytes()).unwrap();
    });
    let (code, v) = json(&dd, &["segments", "index"]);
    assert_eq!(code, Some(1), "{v}");
    assert_eq!(v["segments"][0]["problems"][0]["block"], 3, "{v}");
    edit(&dd, |tx| tx.put(T::SegIdx, &key, &at).unwrap());

    let (node, _) = row(&dd, T::TrieNodes, &[0]);
    edit(&dd, |tx| tx.put(T::TrieNodes, &node, &[0x01]).unwrap());
    let (code, v) = json(&dd, &["dumptrie"]);
    assert_eq!(code, Some(1), "{v}");
    let _ = std::fs::remove_dir_all(dd);
}
