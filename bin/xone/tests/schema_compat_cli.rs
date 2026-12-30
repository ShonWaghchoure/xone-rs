//! The N-1 schema opt-in (`--db.compat-schema previous`) on the command line: a config
//! file value other than `current` or `previous` is refused, and `xone import` into a fresh
//! datadir honours the opt-in wherever it is given (before `import`, in `--config`).

use std::{path::Path, process::Output};

use xone_db::mdbx::{Env, T};

fn run(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_xone"))
        .env_remove("XONE_DB_COMPAT_SCHEMA")
        .env_remove("XDC_DB_COMPAT_SCHEMA")
        .env_remove("GETH_DB_COMPAT_SCHEMA")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn blocks(dir: &Path, n: usize) -> std::path::PathBuf {
    use std::io::Read;
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut s = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(p).unwrap_or_else(|e| panic!("{e}")))
        .read_to_string(&mut s)
        .unwrap_or_else(|e| panic!("{e}"));
    let mut out = Vec::new();
    for l in s.lines().take(n + 1) {
        let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}"));
        let raw: alloy_primitives::Bytes =
            serde_json::from_value(v["raw"].clone()).unwrap_or_else(|e| panic!("{e}"));
        out.extend_from_slice(&raw);
    }
    let f = dir.join("in.rlp");
    std::fs::write(&f, out).unwrap_or_else(|e| panic!("{e}"));
    f
}

/// The `Meta` `schema` marker of the datadir's `chain.mdbx`.
fn schema(datadir: &Path) -> Option<u64> {
    let env =
        Env::open_read_only(&datadir.join("xone/chain.mdbx")).unwrap_or_else(|e| panic!("{e}"));
    let rd = env.read().unwrap_or_else(|e| panic!("{e}"));
    rd.get(T::Meta, b"schema")
        .unwrap_or_else(|e| panic!("{e}"))
        .map(|b| u64::from_le_bytes(b.try_into().unwrap_or_else(|_| panic!("schema width"))))
}

#[test]
fn checkconfig_refuses_a_config_file_db_compat_schema_it_does_not_know() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let cfg = tmp.path().join("c.toml");
    let cfg_s = cfg.to_str().unwrap_or_default();
    for bad in ["prev", "Previous", "10", ""] {
        std::fs::write(&cfg, format!("[sync]\ndb_compat_schema = \"{bad}\"\n"))
            .unwrap_or_else(|e| panic!("{e}"));
        let o = run(&["--config", cfg_s, "checkconfig"]);
        let t = text(&o);
        assert!(!o.status.success(), "{bad:?}: checkconfig accepted it: {t}");
        assert!(t.contains("db_compat_schema"), "{bad:?}: {t}");
    }
    for good in ["current", "previous"] {
        std::fs::write(&cfg, format!("[sync]\ndb_compat_schema = \"{good}\"\n"))
            .unwrap_or_else(|e| panic!("{e}"));
        let o = run(&["--config", cfg_s, "checkconfig"]);
        assert!(o.status.success(), "{good}: {}", text(&o));
    }
}

#[test]
fn import_into_a_fresh_datadir_honours_the_previous_schema_opt_in() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let input = blocks(tmp.path(), 20);
    let input = input.to_str().unwrap_or_default();
    let cfg = tmp.path().join("prev.toml");
    std::fs::write(&cfg, "[sync]\ndb_compat_schema = \"previous\"\n")
        .unwrap_or_else(|e| panic!("{e}"));
    let cfg = cfg.to_str().unwrap_or_default();
    let cases: [(&str, &[&str], &[&str], u64); 4] = [
        ("default", &[], &[], 11),
        ("flag-before", &["--db.compat-schema", "previous"], &[], 10),
        ("config-file", &["--config", cfg], &[], 10),
        (
            "flag-current-over-file",
            &["--config", cfg, "--db.compat-schema", "current"],
            &[],
            11,
        ),
    ];
    for (name, before, after, want) in cases {
        let data = tmp.path().join(name);
        let data_s = data.to_str().unwrap_or_default();
        let mut a = vec!["--apothem", "--datadir", data_s];
        a.extend_from_slice(before);
        a.push("import");
        a.push(input);
        a.push("--no-compact");
        a.extend_from_slice(after);
        let o = run(&a);
        assert!(o.status.success(), "{name}: {}", text(&o));
        assert_eq!(schema(&data), Some(want), "{name}: {}", text(&o));
    }
}

/// `snapshot` runs before any config is read; `snapshot import` still creates the datadir, so
/// the opt-in given before `snapshot` must reach it.
#[test]
fn snapshot_import_into_a_fresh_datadir_honours_the_previous_schema_opt_in() {
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let input = blocks(tmp.path(), 40);
    let src = tmp.path().join("src");
    let o = run(&[
        "--apothem",
        "--datadir",
        src.to_str().unwrap_or_default(),
        "import",
        input.to_str().unwrap_or_default(),
        "--no-compact",
    ]);
    assert!(o.status.success(), "{}", text(&o));
    let snap = tmp.path().join("snap.bin");
    let o = run(&[
        "snapshot",
        "export",
        "--datadir",
        src.to_str().unwrap_or_default(),
        "--out",
        snap.to_str().unwrap_or_default(),
    ]);
    assert!(o.status.success(), "{}", text(&o));
    let log = text(&o);
    let line = log
        .lines()
        .find(|l| l.starts_with("exported block "))
        .unwrap_or_else(|| panic!("no export line: {log}"))
        .to_owned();
    // "exported block <n> <hash prefix>..<hash suffix> root ..."
    let mut it = line.split_whitespace().skip(2);
    let number: u64 = it.next().unwrap_or_default().parse().unwrap_or_default();
    let short = it.next().unwrap_or_default().to_owned();
    let hash = block_hash(number);
    let (head, tail) = short.split_once("..").unwrap_or_else(|| panic!("{short}"));
    assert!(
        hash.starts_with(head) && hash.ends_with(tail),
        "{hash} {short}"
    );
    let pins = tmp.path().join("pins");
    std::fs::write(&pins, format!("{number} {hash}\n")).unwrap_or_else(|e| panic!("{e}"));
    for (name, before, want) in [
        ("snap-default", &[][..], 11u64),
        ("snap-previous", &["--db.compat-schema", "previous"][..], 10),
    ] {
        let data = tmp.path().join(name);
        let mut a: Vec<&str> = before.to_vec();
        a.extend_from_slice(&[
            "snapshot",
            "import",
            "--datadir",
            data.to_str().unwrap_or_default(),
            "--network",
            "apothem",
            "--in",
            snap.to_str().unwrap_or_default(),
            "--pins",
            pins.to_str().unwrap_or_default(),
        ]);
        let o = run(&a);
        assert!(o.status.success(), "{name}: {}", text(&o));
        assert_eq!(schema(&data), Some(want), "{name}: {}", text(&o));
    }
}

/// The hash of vector block `n`: keccak256 of its RLP header, the first item of the block list.
fn block_hash(n: u64) -> String {
    use std::io::Read;
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut s = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(p).unwrap_or_else(|e| panic!("{e}")))
        .read_to_string(&mut s)
        .unwrap_or_else(|e| panic!("{e}"));
    for l in s.lines() {
        let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}"));
        if v["n"].as_u64() != Some(n) {
            continue;
        }
        let raw: alloy_primitives::Bytes =
            serde_json::from_value(v["raw"].clone()).unwrap_or_else(|e| panic!("{e}"));
        let mut buf: &[u8] = raw.as_ref();
        let outer = alloy_rlp::Header::decode(&mut buf).unwrap_or_else(|e| panic!("{e}"));
        assert!(outer.list, "block is a list");
        let start = buf;
        let header = alloy_rlp::Header::decode(&mut buf).unwrap_or_else(|e| panic!("{e}"));
        let header_len = (start.len() - buf.len()) + header.payload_length;
        return format!("{:#x}", alloy_primitives::keccak256(&start[..header_len]));
    }
    panic!("no vector block {n}")
}
