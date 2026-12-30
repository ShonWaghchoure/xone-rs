//! `xone stage checkpoints|drop|dump` on the datadir a `--dev --gcmode archive` node leaves, and
//! `xone db tui` without a terminal.
mod fixture;

use fixture::DevNode;
use serde_json::Value;
use std::{collections::BTreeMap, path::Path, process::Command};
use xone_db::mdbx::{Env, T};

fn files(dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else if p.is_file() && !p.ends_with("mdbx.lck") {
            // the reader table of MDBX is written by every reader
            out.insert(p.display().to_string(), std::fs::read(&p).unwrap());
        }
    }
}

fn xone(args: &[&str]) -> (Option<i32>, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.code(), s)
}

fn write(dd: &Path, f: impl FnOnce(&xone_db::mdbx::Wr<'_>)) {
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&dd.join("xone/chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    f(&tx);
    tx.commit().unwrap();
}

fn rows(dd: &Path, t: T) -> usize {
    let env = Env::open_read_only(&dd.join("xone/chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    rd.entries(t).unwrap()
}

#[test]
fn dump_drop_and_checkpoints_on_a_dev_datadir() {
    let n = DevNode::start(
        "stage",
        &[
            "--dev.seed",
            "stage",
            "--dev.period",
            "1",
            "--gcmode",
            "archive",
        ],
    )
    .unwrap();
    n.rpc("evm_mine", "[22]");
    let dd = n.kill_keep();
    let at = dd.display().to_string();
    let (genesis, forks) = (
        format!("{at}/dev/genesis.json"),
        format!("{at}/dev/forks.json"),
    );
    let chain = ["--genesis", &genesis, "--chainspec", &forks];

    let mut before = BTreeMap::new();
    files(&dd, &mut before);
    let out = dd.with_extension("dump");
    let out_s = out.display().to_string();
    let dump = [
        "stage",
        "dump",
        "execution",
        "--datadir",
        &at,
        "--from",
        "1",
        "--to",
        "20",
        "--output",
        &out_s,
    ];
    let (code, text) = xone(&[&dump[..], &chain].concat());
    assert_eq!(code, Some(0), "{text}");
    // the blocks run again on the output alone, twice, with the same result
    let again = [
        "db",
        "re-execute",
        "--datadir",
        &out_s,
        "--from",
        "1",
        "--to",
        "20",
    ];
    let again = [&again[..], &chain].concat();
    let (first, second) = (xone(&again), xone(&again));
    assert_eq!(first.0, Some(0), "{}", first.1);
    assert_eq!(second.0, Some(0), "{}", second.1);
    let summary = |s: &str| {
        s.lines()
            .rfind(|l| l.starts_with('{'))
            .map(str::to_owned)
            .unwrap_or_default()
    };
    assert_eq!(summary(&first.1), r#"{"summary":{"bad":0}}"#, "{}", first.1);
    assert_eq!(summary(&first.1), summary(&second.1));
    let mut after = BTreeMap::new();
    files(&dd, &mut after);
    assert!(before == after, "stage dump changed the source");
    let (code, text) = xone(&[&dump[..], &chain].concat());
    assert_eq!(code, Some(1), "a used output: {text}");
    assert!(text.contains("not empty"), "{text}");

    write(&dd, |tx| {
        tx.put(T::Stages, b"bodies", &5u64.to_be_bytes()).unwrap();
        tx.put(T::StagedBodies, b"row", b"x").unwrap();
    });
    let (code, text) = xone(&["stage", "checkpoints", "--datadir", &at, "--json"]);
    assert_eq!(code, Some(0), "{text}");
    let v: Value = serde_json::from_str(text.trim()).unwrap();
    let head = v["head"].as_u64().unwrap();
    assert_eq!(v["stages"][1]["stage"], "bodies", "{v}");
    assert_eq!(v["stages"][1]["behind"], head - 5, "{v}");
    assert!(v["stages"][3]["checkpoint"].is_null(), "{v}");

    let drop = ["stage", "drop", "bodies", "--datadir", &at, "--yes"];
    {
        // what a running node holds
        let _lock = xone_db::segments::OsDir::open(&dd.join("xone")).unwrap();
        let (code, text) = xone(&drop);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("node stopped"), "{text}");
    }
    let (code, text) = xone(&drop[..5]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("would clear 1 row(s)"), "{text}");
    assert_eq!(rows(&dd, T::StagedBodies), 1);
    let (code, text) = xone(&["stage", "drop", "execution", "--datadir", &at, "--yes"]);
    assert_eq!(code, Some(1), "{text}");
    let (code, text) = xone(&drop);
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(rows(&dd, T::StagedBodies), 0);

    let (code, text) = xone(&["db", "tui", "--datadir", &at]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("needs a terminal"), "{text}");
    let _ = std::fs::remove_dir_all(dd);
    let _ = std::fs::remove_dir_all(out);
}
