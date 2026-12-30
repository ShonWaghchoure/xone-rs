//! CLI path for `snapshot import --seed` (a follow-up to binding seeded history chunks to the pins): a populated datadir is refused
//! before any chunk is written, and a failed seed into a fresh datadir leaves no marker or db
//! files it created.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use xone_chainspec::Network;
use xone_node::{
    datadir,
    services::core::Core,
    snapshot::{ensure_empty_datadir, ImportDatadirError},
    Config, Profile,
};

fn xone(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-cli-seed-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    d
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn pins(dir: &Path) -> PathBuf {
    let p = dir.join("pins");
    std::fs::write(
        &p,
        "900 0x1111111111111111111111111111111111111111111111111111111111111111\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    p
}

fn populate_apothem(datadir: &Path) {
    let cfg = Config {
        datadir: datadir.to_owned(),
        profile: Profile::of(Network::Apothem),
        ..Default::default()
    };
    datadir::prepare_chain(&cfg).unwrap_or_else(|e| panic!("{e}"));
    let net = Network::Apothem;
    let _core = Core::open(
        net.spec(),
        &net.genesis().unwrap_or_else(|e| panic!("{e}")),
        &datadir.join("xone"),
        100,
    )
    .unwrap_or_else(|e| panic!("{e}"));
}

/// The `ensure_empty_datadir` call on the `snapshot import --seed` CLI path refuses a datadir
/// that already holds a chain, and does not remove that chain.
#[test]
fn seed_import_refuses_a_populated_datadir() {
    let dir = scratch("populated");
    let data = dir.join("data");
    populate_apothem(&data);
    assert!(matches!(
        ensure_empty_datadir(&data),
        Err(ImportDatadirError::NotEmpty)
    ));
    let marker = data.join(datadir::MARKER);
    assert!(marker.exists());
    let pins = pins(&dir);
    let d = data.to_str().unwrap_or_default();
    let o = xone(&[
        "snapshot",
        "import",
        "--datadir",
        d,
        "--network",
        "apothem",
        "--seed",
        "http://127.0.0.1:1",
        "--pins",
        pins.to_str().unwrap_or_default(),
    ]);
    assert!(
        !o.status.success(),
        "populated datadir must be refused: {}",
        err(&o)
    );
    assert!(err(&o).contains("already holds a chain"), "{}", err(&o));
    assert!(marker.exists(), "the existing chain marker must stay");
    assert!(data.join("xone").exists(), "the existing store must stay");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed `--seed` into a fresh datadir removes the chain marker and db files this run
/// created, and never a file that was already there.
#[test]
fn failed_seed_into_a_fresh_datadir_cleans_up_what_it_created() {
    let dir = scratch("fresh");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap_or_else(|e| panic!("{e}"));
    let keep = data.join("keep-me.txt");
    std::fs::write(&keep, b"prior").unwrap_or_else(|e| panic!("{e}"));
    let pins = pins(&dir);
    let d = data.to_str().unwrap_or_default();
    let o = xone(&[
        "snapshot",
        "import",
        "--datadir",
        d,
        "--network",
        "apothem",
        "--seed",
        "http://127.0.0.1:1",
        "--pins",
        pins.to_str().unwrap_or_default(),
    ]);
    assert!(!o.status.success(), "seed must fail: {}", err(&o));
    assert_eq!(std::fs::read(&keep).unwrap_or_default(), b"prior");
    assert!(
        !data.join(datadir::MARKER).exists(),
        "chain marker left behind"
    );
    assert!(
        !data.join("xone").exists(),
        "db directory left behind: {:?}",
        walk(&data)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![root.to_owned()];
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// A pins file with history lines bootstraps retired history through the CLI: the history files
/// and retired.row land in the datadir.
#[test]
fn seed_import_with_history_pins_lands_retired_history() {
    use xone_db::{
        mdbx::{Env, T},
        segments::{history, OsDir, SegDir},
    };
    let dir = scratch("history");
    let src = dir.join("seed");
    std::fs::create_dir_all(src.join("static/history")).unwrap_or_else(|e| panic!("{e}"));
    let sdir = OsDir::open(&src).unwrap_or_else(|e| panic!("{e}"));
    let mut files = Vec::new();
    for i in 0..2u64 {
        let name = history::path(i * 10);
        let mut w = history::Writer::new(
            sdir.create(&name).unwrap_or_else(|e| panic!("{e}")),
            i * 10,
            i * 10 + 10,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        w.push(1, &[i as u8 + 1; 64], 3 + i * 10, &[2; 32])
            .unwrap_or_else(|e| panic!("{e}"));
        files.push(w.finish().unwrap_or_else(|e| panic!("{e}")));
    }
    let row = history::Retired {
        width: 10,
        end: 20,
        files,
    }
    .encode();
    let env = Env::open(&src.join("chain.mdbx"), &["Meta"]).unwrap_or_else(|e| panic!("{e}"));
    let tx = env.write().unwrap_or_else(|e| panic!("{e}"));
    tx.put(T::Meta, b"hist_retired", &row)
        .unwrap_or_else(|e| panic!("{e}"));
    tx.commit().unwrap_or_else(|e| panic!("{e}"));
    drop(env);
    let root = src.join("static");
    let pin = xone_node::history_seed::PinRef {
        number: 900,
        hash: "0x1111111111111111111111111111111111111111111111111111111111111111"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
    };
    let m = xone_node::history_seed::build_manifest(&root, pin).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(m.history.len(), 2);
    let pins = dir.join("pins");
    std::fs::write(
        &pins,
        format!(
            "900 0x1111111111111111111111111111111111111111111111111111111111111111\n{}",
            xone_node::history_seed::chunk_pin_lines(&m)
        ),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(std::fs::read_to_string(&pins)
        .unwrap_or_default()
        .contains("\nhistory "));
    let (_svc, url) =
        xone_node::history_seed::serve_dir(root.clone(), m.pin.clone(), "127.0.0.1:0")
            .unwrap_or_else(|e| panic!("{e}"));
    let data = dir.join("data");
    let o = xone(&[
        "snapshot",
        "import",
        "--datadir",
        data.to_str().unwrap_or_default(),
        "--network",
        "apothem",
        "--seed",
        &url,
        "--pins",
        pins.to_str().unwrap_or_default(),
    ]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(o.status.success(), "seed failed: {} {out}", err(&o));
    assert!(out.contains("seeded 2 retired history file(s)"), "{out}");
    let tree =
        xone_db::segments::static_root_of(&data.join("xone")).unwrap_or_else(|e| panic!("{e}"));
    for i in 0..2u64 {
        let name = format!("history/{:010}.hist", i * 10);
        assert_eq!(
            std::fs::read(root.join(&name)).unwrap_or_default(),
            std::fs::read(tree.join(&name)).unwrap_or_else(|e| panic!("{name}: {e}"))
        );
    }
    assert_eq!(
        std::fs::read(tree.join("history/retired.row")).unwrap_or_default(),
        row
    );
    let _ = std::fs::remove_dir_all(&dir);
}
