//! `xone rpcdaemon --datadir` beside a writing node: the same JSON as the node's own RPC, no
//! writing method, and the node goes on when the daemon is killed.
mod fixture;

use fixture::DevNode;
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Child, Command, Stdio},
};

struct Daemon {
    child: Child,
    at: String,
}

impl Daemon {
    fn start(dd: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(["rpcdaemon", "--http.port", "0", "--datadir"])
            .arg(dd)
            .arg("--genesis")
            .arg(dd.join("dev/genesis.json"))
            .arg("--chainspec")
            .arg(dd.join("dev/forks.json"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut log = BufReader::new(child.stderr.take().unwrap()).lines();
        let at = loop {
            let line = log.next().expect("the daemon stopped").unwrap();
            eprintln!("{line}");
            if let Some((_, at)) = line.split_once("read-only daemon on ") {
                break at.to_owned();
            }
        };
        std::thread::spawn(move || log.map_while(Result::ok).for_each(|l| eprintln!("{l}")));
        Self { child, at }
    }

    /// The whole reply. A `-32005` refusal (the per-client rate bucket) is asked again.
    fn rpc(&self, method: &str, params: &str) -> Value {
        loop {
            let v = self.once(method, params);
            if v["error"]["code"] != -32005 {
                return v;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    fn once(&self, method: &str, params: &str) -> Value {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let mut s = TcpStream::connect(&self.at).unwrap();
        write!(
            s,
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let start = out
            .find('{')
            .unwrap_or_else(|| panic!("{method} {params}: {out:?}"));
        let json = &out[start..=out.rfind('}').unwrap()];
        serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}: {out}"))
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn direct_daemon_answers_as_the_node_does() {
    let n = DevNode::start(
        "rpcdaemon-ro",
        &[
            "--dev.seed",
            "rpcdaemon-ro",
            "--gcmode",
            "archive",
            "--http.api",
            "eth,net,web3,debug,trace,ots",
        ],
    )
    .unwrap();
    let number = |v: Value| u64::from_str_radix(&v.as_str().unwrap()[2..], 16).unwrap();
    let chain = number(n.rpc("eth_chainId", "[]"));
    let price = u128::from(number(n.rpc("eth_gasPrice", "[]"))) * 2;
    // the first developer account of the public test mnemonic
    let from = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
    let key = alloy_primitives::hex::decode(
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    )
    .unwrap();
    let key = secp256k1::SecretKey::from_secret_bytes(key.try_into().unwrap()).unwrap();
    // a creation that emits one log: PUSH1 0, PUSH1 0, LOG0, STOP
    let init = alloy_primitives::Bytes::from_static(&[0x60, 0, 0x60, 0, 0xa0, 0]);
    let raw = xone_node::build_bench::sign(&key, chain, 0, None, price, 100_000, None, &init);
    let raw = alloy_primitives::hex::encode(&raw);
    let hash = n.rpc("eth_sendRawTransaction", &format!(r#"["0x{raw}"]"#));
    let hash = hash.as_str().unwrap_or_else(|| panic!("{hash}")).to_owned();
    n.rpc("evm_mine", "[3]");
    let receipt = n.rpc("eth_getTransactionReceipt", &format!(r#"["{hash}"]"#));
    let block = receipt["blockNumber"]
        .as_str()
        .unwrap_or_else(|| panic!("{receipt}"))
        .to_owned();

    let d = Daemon::start(&n.datadir);
    let call = format!(r#"{{"from":"{from}","to":"{from}","value":"0x1"}}"#);
    for (method, params) in [
        ("eth_chainId", "[]".to_owned()),
        ("eth_blockNumber", "[]".to_owned()),
        ("eth_getBlockByNumber", format!(r#"["{block}",true]"#)),
        ("eth_getTransactionByHash", format!(r#"["{hash}"]"#)),
        ("eth_getTransactionReceipt", format!(r#"["{hash}"]"#)),
        (
            "eth_getLogs",
            r#"[{"fromBlock":"0x0","toBlock":"latest"}]"#.to_owned(),
        ),
        ("eth_getBalance", format!(r#"["{from}","latest"]"#)),
        ("eth_getBalance", format!(r#"["{from}","0x0"]"#)),
        ("eth_call", format!(r#"[{call},"latest"]"#)),
        ("eth_estimateGas", format!(r#"[{call},"latest"]"#)),
        ("trace_transaction", format!(r#"["{hash}"]"#)),
        (
            "debug_traceTransaction",
            format!(r#"["{hash}",{{"tracer":"callTracer"}}]"#),
        ),
        (
            "debug_traceCall",
            format!(r#"[{call},"latest",{{"tracer":"callTracer"}}]"#),
        ),
        ("ots_getBlockDetails", format!(r#"["{block}"]"#)),
    ] {
        let node = n.rpc(method, &params);
        assert!(node.get("error").is_none(), "{method}: {node}");
        let ro = d.rpc(method, &params);
        assert_eq!(ro["result"], node, "{method} {params}: {ro}");
    }
    for method in [
        "eth_sendTransaction",
        "eth_sendRawTransaction",
        "eth_sign",
        "admin_nodeInfo",
        "engine_getPayloadV3",
        "miner_start",
        "debug_setHead",
        "evm_mine",
    ] {
        let r = d.rpc(method, "[]");
        assert_eq!(r["error"]["code"], -32601, "{method}: {r}");
    }
    for _ in 0..1000 {
        assert!(d.rpc("eth_getBlockByNumber", r#"["latest",false]"#)["result"].is_object());
    }
    drop(d);
    // the writer goes on, and a new daemon follows it
    n.rpc("evm_mine", "[2]");
    let d = Daemon::start(&n.datadir);
    let head = n.rpc("eth_blockNumber", "[]");
    assert_eq!(d.rpc("eth_blockNumber", "[]")["result"], head);
}
