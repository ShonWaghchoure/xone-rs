//! `xone check-db`: a healthy dev datadir passes with exit 0 and no byte changes; a missing
//! datadir exits 2.
mod fixture;

use fixture::DevNode;
use std::{collections::BTreeMap, path::Path, process::Command};

fn files(dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else if p.is_file() && !p.ends_with("mdbx.lck") {
            out.insert(p.display().to_string(), std::fs::read(&p).unwrap());
        }
    }
}

fn run(dd: &Path, extra: &[&str]) -> (Option<i32>, String, String) {
    let (g, f) = (dd.join("dev/genesis.json"), dd.join("dev/forks.json"));
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .arg("check-db")
        .arg("--datadir")
        .arg(dd)
        .arg("--genesis")
        .arg(g)
        .arg("--chainspec")
        .arg(f)
        .args(extra)
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.code(), text(&o.stdout), text(&o.stderr))
}

#[test]
fn check_db_passes_a_healthy_datadir_read_only_and_refuses_a_missing_one() {
    let n = DevNode::start("check-db", &["--dev.seed", "check-db", "--dev.period", "1"]).unwrap();
    n.rpc("evm_mine", "[6]");
    let dd = n.kill_keep();
    let mut before = BTreeMap::new();
    files(&dd, &mut before);
    let (code, out, err) = run(&dd, &["--json"]);
    assert_eq!(code, Some(0), "{out}{err}");
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(r["ok"], true, "{r}");
    let names: Vec<&str> = r["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["check"].as_str().unwrap())
        .collect();
    for want in [
        "integrity.segments",
        "integrity.state-root",
        "scrub",
        "verify-state",
        "cold-history",
    ] {
        assert!(names.contains(&want), "{want} missing: {names:?}");
    }
    let (code, out, err) = run(&dd, &[]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("cold-history"), "{out}");
    let mut after = BTreeMap::new();
    files(&dd, &mut after);
    assert!(before == after, "check-db changed the datadir");

    // the lock files are not recreated: check-db takes no datadir lock and writes nothing
    let locks = [dd.join("xone/LOCK"), dd.join("xone/static/LOCK")];
    for l in &locks {
        let _ = std::fs::remove_file(l);
    }
    let (code, out, err) = run(&dd, &["--json"]);
    assert_eq!(code, Some(0), "{out}{err}");
    for l in &locks {
        assert!(!l.exists(), "{} was created", l.display());
    }

    let (code, _, _) = run(&dd.join("missing"), &[]);
    assert_eq!(code, Some(2));
    // cannot open, with --json: a JSON error object on stdout
    let (code, out, _) = run(&dd.join("missing"), &["--json"]);
    assert_eq!(code, Some(2));
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(r["ok"], false, "{r}");
    assert!(r["error"].is_string(), "{r}");

    // a damaged header segment: exit code 1, and the finding is in the report
    let seg = dd.join("xone/static/headers/0000000000.seg");
    let mut b = std::fs::read(&seg).unwrap();
    let at = b.len() / 2;
    b[at] ^= 0xff;
    std::fs::write(&seg, b).unwrap();
    let (code, out, err) = run(&dd, &["--json"]);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(out.contains("CRC mismatch"), "{out}");
}

#[test]
fn check_db_verifies_published_checkpoints_read_only_and_catches_damage() {
    use xone_db::segments::{checkpoint, OsDir};
    use xone_sync::mdbx::{checkpoint as sync_ckpt, Config, MdbxStore};

    let n = DevNode::start(
        "check-db-ckpt",
        &[
            "--dev.seed",
            "check-db-ckpt",
            "--dev.period",
            "1",
            "--gcmode",
            "archive",
        ],
    )
    .unwrap();
    n.rpc("evm_mine", "[8]");
    let dd = n.kill_keep();

    let store = dd.join("xone");
    let dir = OsDir::open(&store).unwrap();
    let opened = MdbxStore::open(
        &store.join("chain.mdbx"),
        dir.clone(),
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
        },
    )
    .unwrap();
    let rep = sync_ckpt::build_all(&opened.env(), &dir, 4, 8).unwrap();
    assert_eq!(rep.written, 2);
    drop(opened);
    drop(dir);

    let mut before = BTreeMap::new();
    files(&dd, &mut before);
    let (code, out, err) = run(&dd, &["--json"]);
    assert_eq!(code, Some(0), "{out}{err}");
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(r["ok"], true, "{r}");
    let mut after = BTreeMap::new();
    files(&dd, &mut after);
    assert!(before == after, "check-db changed the datadir");

    // Corrupt one published checkpoint file: check-db must exit 1 and leave all bytes untouched.
    let ckpt = store.join(checkpoint::path(4));
    let mut b = std::fs::read(&ckpt).unwrap();
    let at = b.len() / 2;
    b[at] ^= 0xff;
    std::fs::write(&ckpt, b).unwrap();

    let mut before_dmg = BTreeMap::new();
    files(&dd, &mut before_dmg);
    let (code, out, err) = run(&dd, &["--json"]);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(out.contains("0000000004.ckpt"), "{out}");
    let mut after_dmg = BTreeMap::new();
    files(&dd, &mut after_dmg);
    assert!(
        before_dmg == after_dmg,
        "check-db wrote on damaged checkpoint"
    );
}

#[test]
fn check_db_verify_state_passes_on_live_node() {
    let n = DevNode::start(
        "check-db-live",
        &["--dev.seed", "check-db-live", "--dev.period", "1"],
    )
    .unwrap();
    n.rpc("evm_mine", "[4]");
    let dd = n.datadir.clone();
    let (code, out, err) = run(&dd, &["--json"]);
    assert_eq!(code, Some(0), "{out}{err}");
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        r["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == "verify-state")
            .unwrap()["failed"],
        0,
        "{r}"
    );
    drop(n);
}
