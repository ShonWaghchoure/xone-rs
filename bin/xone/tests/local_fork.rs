//! `xone fork`: branches over a datadir, which is not changed.
mod fixture;

use fixture::DevNode;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Command, Stdio},
};

const WHO: &str = "0x00000000000000000000000000000000000000aa";
const CODE: &str = "0x60005460005260206000f3"; // returns slot 0

fn rpc(at: &str, method: &str, params: Value) -> Value {
    loop {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params.clone()})
            .to_string();
        let mut s = TcpStream::connect(at).unwrap();
        write!(
            s,
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let start = out.find('{').unwrap_or_else(|| panic!("{method}: {out:?}"));
        let v: Value = serde_json::from_str(&out[start..=out.rfind('}').unwrap()]).unwrap();
        // the per-client rate bucket
        if v["error"]["code"] != -32005 {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

#[test]
fn branches_are_isolated_and_the_datadir_is_unchanged() {
    let n = DevNode::start("local-fork", &["--dev.seed", "local-fork"]).unwrap();
    n.rpc("evm_mine", "[3]");
    let dd = n.kill_keep();
    let db = dd.join("xone/chain.mdbx/mdbx.dat");
    let before = std::fs::read(&db).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(["fork", "--http.port", "0", "--datadir"])
        .arg(&dd)
        .arg("--genesis")
        .arg(dd.join("dev/genesis.json"))
        .arg("--chainspec")
        .arg(dd.join("dev/forks.json"))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap()).lines();
    let at = loop {
        let line = log.next().expect("the fork stopped").unwrap();
        eprintln!("{line}");
        if let Some((_, at)) = line.split_once("read-only daemon on ") {
            break at.to_owned();
        }
    };
    std::thread::spawn(move || log.map_while(Result::ok).for_each(|l| eprintln!("{l}")));

    let ok = |method: &str, params: Value| {
        let v = rpc(&at, method, params);
        assert!(v.get("error").is_none(), "{method}: {v}");
        v["result"].clone()
    };
    let call = json!({"to": WHO});
    let balance = || ok("eth_getBalance", json!([WHO, "latest"]));

    assert_eq!(balance(), "0x0");
    ok("xone_createBranch", json!(["rich"]));
    ok("xone_switchBranch", json!(["rich"]));
    ok("xone_setBalance", json!([WHO, "0x64"]));
    ok("xone_setCode", json!([WHO, CODE]));
    ok("xone_setStorageAt", json!([WHO, "0x0", "0x2a"]));
    assert_eq!(balance(), "0x64");
    assert_eq!(ok("eth_getCode", json!([WHO, "latest"])), CODE);
    let word = format!("0x{:064x}", 42);
    assert_eq!(ok("eth_call", json!([call, "latest"])), word.as_str());
    ok("xone_switchBranch", json!(["main"]));
    assert_eq!(balance(), "0x0");
    assert_eq!(ok("eth_call", json!([call, "latest"])), "0x");

    let sim = ok("xone_simulateBranches", json!([call, ["main", "rich"]]));
    assert_eq!(sim["main"]["output"], "0x", "{sim}");
    assert_eq!(sim["rich"]["output"], word.as_str(), "{sim}");
    let list = ok("xone_listBranches", json!([]));
    assert_eq!(list.as_array().unwrap().len(), 2, "{list}");

    ok("xone_switchBranch", json!(["rich"]));
    let profile = ok("xone_profileCall", json!([call]));
    assert_eq!(
        profile["opcodes"]["opcodes"]["SLOAD"]["count"], 1,
        "{profile}"
    );
    assert_eq!(profile["calls"]["type"], "CALL", "{profile}");

    let refused = rpc(&at, "eth_sendTransaction", json!([call]));
    assert_eq!(refused["error"]["code"], -32601, "{refused}");

    let _ = child.kill();
    let _ = child.wait();
    assert!(before == std::fs::read(&db).unwrap(), "the source changed");
    let _ = std::fs::remove_dir_all(dd);
}
