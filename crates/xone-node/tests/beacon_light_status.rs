#![allow(clippy::unwrap_used, clippy::expect_used)] // test failures
//! Run the actual follower and admin listener against recorded Hoodi responses.
mod common;

use common::{call, free_port, scratch};
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    sync::mpsc,
    time::{Duration, Instant},
};
use xone_node::{datadir, services, Config};

#[test]
fn beacon_light_status_keeps_verified_headers_on_a_refused_update() {
    let vectors = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/beacon-light");
    let root = std::fs::read_to_string(vectors.join("bootstrap_root.txt")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dir = scratch("beacon-status");
    let mut cfg = Config::default();
    cfg.set("chain", "hoodi").unwrap();
    cfg.datadir = dir.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.authrpc.port = free_port();
    cfg.ipc.disabled = true;
    cfg.http.enabled = true;
    cfg.http.port = free_port();
    cfg.http.api = vec!["admin".into()];
    cfg.sync.beacon_light = Some(format!("http://{}", listener.local_addr().unwrap()));
    cfg.sync.beacon_checkpoint = Some(root.trim().to_owned());
    cfg.sync.beacon_light_head = true;
    let (waiting, ready) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let upstream = std::thread::spawn(move || {
        for (path, file) in [
            ("/beacon/genesis", "genesis.json"),
            ("/config/fork_schedule", "forks.json"),
            ("/bootstrap/", "bootstrap.json"),
            ("/updates?", ""),
            ("/finality_update", ""),
            ("/optimistic_update", "finality.json"),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(&stream).lines();
            assert!(lines.next().unwrap().unwrap().contains(path));
            for line in lines {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            let body = match path {
                "/updates?" => {
                    waiting.send(()).unwrap();
                    paused.recv_timeout(Duration::from_secs(10)).unwrap();
                    "[]".to_owned()
                }
                "/finality_update" => json!({"data":{"signature_slot":"4436142"}}).to_string(),
                // A finality response includes the signed fields of an optimistic update.
                _ => std::fs::read_to_string(vectors.join(file)).unwrap(),
            };
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });

    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(&cfg, &marker, spec, &genesis, "xOne/test").unwrap();
    built.node.start().unwrap();
    let read = || call(cfg.http.port, "admin_beaconLightStatus", json!([]));
    ready.recv_timeout(Duration::from_secs(10)).unwrap();
    // The RPC must return while the follower is blocked in a beacon request.
    let boot = read();
    assert_eq!(boot["enabled"], true);
    assert_eq!(boot["checkpointRoot"], root.trim());
    assert_eq!(boot["finalizedRoot"], root.trim());
    assert_eq!(boot["finalizedSlot"], 4_436_064);
    assert_eq!(boot["finalizedExecutionBlock"], 4_074_056);
    assert_eq!(boot["syncCommitteePeriod"], 541);
    assert!(boot["optimisticSlot"].is_null() && boot["lastError"].is_null());
    assert!(boot["lastUpdateUnix"].as_u64().unwrap() > 0);
    resume.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = read();
        if status["optimisticSlot"] == 4_436_141 {
            assert_ne!(status["optimisticRoot"], boot["finalizedRoot"]);
            assert_eq!(status["finalizedRoot"], boot["finalizedRoot"]);
            assert!(status["lastError"]
                .as_str()
                .unwrap()
                .starts_with("finality update refused"));
            break;
        }
        assert!(Instant::now() < deadline, "{status}");
        std::thread::sleep(Duration::from_millis(50));
    }
    upstream.join().unwrap();
    built.node.stop().unwrap();
    drop(built);
    let _ = std::fs::remove_dir_all(dir);
}
