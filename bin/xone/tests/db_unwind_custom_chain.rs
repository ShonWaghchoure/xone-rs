//! `xone db unwind` on a datadir of a chain started from its own genesis file and fork table
//! (a `--dev --dev.seed` chain: chain id 1337, not a built-in network, started with
//! `--override.genesis dev/genesis.json --chainspec dev/forks.json`): it needs those files, a
//! genesis of another chain is refused, and the node reopens at the new head.
mod fixture;

use fixture::DevNode;
use std::path::Path;

const SEED: &[&str] = &["--dev.seed", "db-unwind-custom", "--dev.period", "1"];

fn db(dd: &Path, args: &[&str]) -> (bool, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .arg("db")
        .args(args)
        .arg("--datadir")
        .arg(dd)
        .output()
        .unwrap();
    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.status.success(), s)
}

fn hash_of(n: &DevNode, b: u64) -> serde_json::Value {
    n.rpc("eth_getBlockByNumber", &format!(r#"["{b:#x}", false]"#))["hash"].clone()
}

#[test]
fn unwind_a_custom_genesis_chain_with_its_files_and_refuse_another_genesis() {
    let n = DevNode::start("unwind-a", SEED).unwrap();
    n.rpc("evm_mine", "[4]");
    let two = hash_of(&n, 2);
    assert!(two.is_string(), "{two} {}", n.log_tail());
    let dd = n.kill_keep();
    let (genesis, forks) = (dd.join("dev/genesis.json"), dd.join("dev/forks.json"));
    let (g, f) = (genesis.to_str().unwrap(), forks.to_str().unwrap());

    // without the files: chain 1337 has no built-in network, the refusal names the flags
    let (ok, out) = db(&dd, &["unwind", "--to", "2"]);
    assert!(!ok && out.contains("--genesis"), "{out}");

    // the files of another chain with the same chain id (another dev seed) are refused, nothing
    // unwound
    let other = DevNode::start("unwind-o", &["--dev.seed", "db-unwind-other"])
        .unwrap()
        .kill_keep();
    let (og, of) = (other.join("dev/genesis.json"), other.join("dev/forks.json"));
    let (ok, out) = db(
        &dd,
        &[
            "unwind",
            "--to",
            "2",
            "--genesis",
            og.to_str().unwrap(),
            "--chainspec",
            of.to_str().unwrap(),
        ],
    );
    assert!(
        !ok && out.contains("datadir was initialised for chain"),
        "{out}"
    );
    let _ = std::fs::remove_dir_all(other);

    // with the node's files (as the node flag names them): unwound to 2
    let (ok, out) = db(
        &dd,
        &[
            "unwind",
            "--to",
            "2",
            "--override.genesis",
            g,
            "--chainspec",
            f,
        ],
    );
    assert!(ok && out.contains("-> 2 "), "{out}");
    let (ok, out) = db(
        &dd,
        &["unwind", "--to", "2", "--genesis", g, "--chainspec", f],
    );
    assert!(ok && out.starts_with("head is already 2 "), "{out}");

    // the node reopens on it with block 2 unchanged
    let n = DevNode::start_in("unwind-b", SEED, Some(&dd)).unwrap();
    assert_eq!(hash_of(&n, 2), two, "{}", n.log_tail());
    let dd = n.kill_keep();
    let _ = std::fs::remove_dir_all(dd);
}
