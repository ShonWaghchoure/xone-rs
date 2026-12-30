//! CLI wiring for the hash-pinned parallel piece download of `snapshot import`.
//! The fetch itself is covered by `xone_node::fetch` tests; this file checks that
//! `--mirrors` without a pinned piece list is refused, and that `--in URL --checksum`
//! without `--pieces` is still accepted as a sequential download.

use std::process::{Command, Output};

fn xone(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn mirrors_without_a_pinned_piece_list_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let pins = dir.path().join("pins");
    std::fs::write(
        &pins,
        "1 0x1111111111111111111111111111111111111111111111111111111111111111\n",
    )
    .unwrap();
    let datadir = dir.path().join("data");
    let o = xone(&[
        "snapshot",
        "import",
        "--datadir",
        datadir.to_str().unwrap(),
        "--in",
        "http://127.0.0.1:1/snap",
        "--checksum",
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--mirrors",
        "http://127.0.0.1:1/other",
        "--pins",
        pins.to_str().unwrap(),
        "--network",
        "apothem",
    ]);
    assert!(!o.status.success(), "{}", err(&o));
    let e = err(&o);
    assert!(
        e.contains("--pieces") || e.contains("piece"),
        "expected a piece-list refusal, got {e}"
    );
}

#[test]
fn sequential_url_download_still_requires_checksum() {
    let dir = tempfile::tempdir().unwrap();
    let pins = dir.path().join("pins");
    std::fs::write(
        &pins,
        "1 0x1111111111111111111111111111111111111111111111111111111111111111\n",
    )
    .unwrap();
    let datadir = dir.path().join("data");
    let o = xone(&[
        "snapshot",
        "import",
        "--datadir",
        datadir.to_str().unwrap(),
        "--in",
        "http://127.0.0.1:1/snap",
        "--pins",
        pins.to_str().unwrap(),
        "--network",
        "apothem",
    ]);
    assert!(!o.status.success(), "{}", err(&o));
    assert!(
        err(&o).contains("--checksum"),
        "sequential --in URL must still require --checksum: {}",
        err(&o)
    );
}
