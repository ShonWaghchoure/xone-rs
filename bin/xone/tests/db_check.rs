//! `xone db integrity` beside a running node, and `xone db replay-profile` on the datadir it
//! leaves: the report has the table deltas and stage times, and no byte of the source changes.
mod fixture;

use fixture::DevNode;
use std::{collections::BTreeMap, path::Path, process::Command};

fn files(dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else if p.is_file() {
            // the reader table of MDBX is written by every reader
            if !p.ends_with("mdbx.lck") {
                out.insert(p.display().to_string(), std::fs::read(&p).unwrap());
            }
        }
    }
}

fn run(dd: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let (g, f) = (dd.join("dev/genesis.json"), dd.join("dev/forks.json"));
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .arg("db")
        .args(args)
        .arg("--datadir")
        .arg(dd)
        .arg("--genesis")
        .arg(g)
        .arg("--chainspec")
        .arg(f)
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.code(), text(&o.stdout), text(&o.stderr))
}

#[test]
fn integrity_and_replay_profile_on_a_dev_datadir() {
    let n = DevNode::start("db-check", &["--dev.seed", "db-check", "--dev.period", "1"]).unwrap();
    n.rpc("evm_mine", "[6]");

    let integrity = ["integrity", "--sample", "1.0", "--seed", "1", "--json"];
    let (code, out, err) = run(&n.datadir, &integrity);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(err.contains("seed 1"), "{err}");

    let dd = n.kill_keep();
    let mut before = BTreeMap::new();
    files(&dd, &mut before);
    let profile = ["replay-profile", "--from", "2", "--to", "5"];
    let (code, out, err) = run(&dd, &[&profile[..], &["--json"]].concat());
    assert_eq!(code, Some(0), "{out}{err}");
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(r["blocks"], 4, "{r}");
    assert!(r["time_ms"]["total"].as_f64().unwrap() > 0.0, "{r}");
    assert!(r["time_ms"]["trie_commitment"].is_number(), "{r}");
    assert!(r["tables"].as_array().is_some(), "{r}");
    let (code, out, err) = run(&dd, &profile);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("trie_commitment"), "{out}");
    let mut after = BTreeMap::new();
    files(&dd, &mut after);
    let changed: Vec<_> = before
        .iter()
        .filter(|(k, v)| after.get(*k) != Some(v))
        .map(|(k, _)| k)
        .collect();
    assert!(changed.is_empty(), "the source changed: {changed:?}");
    assert_eq!(before.len(), after.len(), "a file appeared in the source");

    // a damaged header frame: exit code 1
    let seg = dd.join("xone/static/headers/0000000000.seg");
    let mut b = std::fs::read(&seg).unwrap();
    let at = b.len() / 2;
    b[at] ^= 0xff;
    std::fs::write(&seg, b).unwrap();
    let (code, out, err) = run(&dd, &integrity);
    assert_eq!(code, Some(1), "{out}{err}");
    let _ = std::fs::remove_dir_all(dd);
}
