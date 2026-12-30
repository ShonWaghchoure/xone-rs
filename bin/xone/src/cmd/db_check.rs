//! `xone db integrity` and `xone db replay-profile`. Neither writes to the datadir it is given.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::ArgMatches;
use serde_json::Value;
use xone_db::mdbx::{Env, T};
use xone_node::integrity;

use super::db::{copy_online, datadir_chain, open_ro};
use super::fail;

fn datadir_of(s: &ArgMatches) -> PathBuf {
    s.get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from)
}

fn number(s: &ArgMatches, k: &str) -> Result<Option<u64>, String> {
    s.get_one::<String>(k)
        .map(|v| v.parse().map_err(|_| format!("--{k}: not a number")))
        .transpose()
}

/// The chain configuration of the datadir, resolved without writing to it.
fn config(s: &ArgMatches) -> Result<xone_node::Config, String> {
    let mut cfg = xone_node::Config {
        datadir: datadir_of(s),
        ..xone_node::Config::default()
    };
    datadir_chain(s, &mut cfg)?;
    if matches!(s.try_get_one::<bool>("state.disk"), Ok(Some(true))) {
        cfg.sync.state_disk = Some(true);
    }
    Ok(cfg)
}

pub fn integrity_cmd(s: &ArgMatches) -> ExitCode {
    match integrity_run(s) {
        Ok(report) => {
            if s.get_flag("json") {
                println!("{report}");
            } else {
                print!("{}", integrity_text(&report));
            }
            if report["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(format!("db integrity: {e}")),
    }
}

fn integrity_run(s: &ArgMatches) -> Result<Value, String> {
    let list = |k: &str| -> Vec<String> {
        s.get_many::<String>(k)
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    };
    let mut checks = list("check");
    if checks.is_empty() {
        checks = integrity::default_checks();
    } else if checks.iter().any(|c| c == "all") {
        checks = integrity::CHECKS.map(str::to_owned).to_vec();
    }
    let skip = list("skip-check");
    checks.retain(|c| !skip.contains(c));
    let sample = s
        .get_one::<String>("sample")
        .map_or(Ok(0.01), |v| v.parse())
        .map_err(|_| "--sample: not a number")?;
    let seed = number(s, "seed")?.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() ^ u64::from(d.subsec_nanos()) << 32)
    });
    let cfg = config(s)?;
    let (_, spec, _) = xone_node::datadir::resolve(&cfg).map_err(|e| e.to_string())?;
    let cache = s.get_one::<String>("cache").map(PathBuf::from);
    if cache.as_ref().is_some_and(|c| inside(c, &cfg.datadir)) {
        return Err("--cache must be outside the datadir".into());
    }
    eprintln!("db integrity: seed {seed}, sample {sample}");
    integrity::run(
        spec,
        &cfg.datadir,
        &integrity::Options {
            checks,
            sample,
            seed,
            cache,
        },
    )
}

fn integrity_text(r: &Value) -> String {
    let mut out = String::new();
    for c in r["checks"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{:<11} {:>10} checked, {} failed",
            c["check"].as_str().unwrap_or_default(),
            c["checked"],
            c["failed"]
        ));
        if let Some(n) = c["cached"].as_u64() {
            out.push_str(&format!(", {n} file(s) unchanged since the cached pass"));
        }
        out.push('\n');
    }
    for f in r["findings"].as_array().into_iter().flatten() {
        out.push_str(&format!("FAIL {f}\n"));
    }
    out.push_str(&format!(
        "{}: head {}, seed {}, sample {}, {} failure(s)\n",
        if r["ok"] == true { "ok" } else { "FAILED" },
        r["head"],
        r["seed"],
        r["sample"],
        r["failed"]
    ));
    out
}

/// Whether `path` is `dir` or below it, with links resolved as far as they exist.
fn inside(path: &Path, dir: &Path) -> bool {
    let real = |p: &Path| {
        let mut p = std::path::absolute(p).unwrap_or_else(|_| p.to_owned());
        let mut rest = Vec::new();
        loop {
            if let Ok(c) = p.canonicalize() {
                return rest.iter().rev().fold(c, |a, n| a.join(n));
            }
            let Some(name) = p.file_name().map(|n| n.to_owned()) else {
                return p;
            };
            rest.push(name);
            p.pop();
        }
    };
    real(path).starts_with(real(dir))
}

pub fn replay_profile_cmd(s: &ArgMatches) -> ExitCode {
    match replay_profile_run(s) {
        Ok(report) => {
            if s.get_flag("json") {
                println!("{report}");
            } else {
                print!("{}", profile_text(&report));
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db replay-profile: {e}")),
    }
}

/// A directory this run made, removed when it ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            eprintln!("db replay-profile: {}: {e}", self.0.display());
        }
    }
}

fn replay_profile_run(s: &ArgMatches) -> Result<Value, String> {
    let from = number(s, "from")?.ok_or("--from is required")?;
    let to = number(s, "to")?.ok_or("--to is required")?;
    let mut cfg = config(s)?;
    let source = cfg.datadir.clone();
    let store = source.join("xone");
    // a child of --scratch, never the named directory itself: that one is the operator's
    let base = s
        .get_one::<String>("scratch")
        .map_or_else(std::env::temp_dir, PathBuf::from);
    if inside(&base, &source) {
        return Err("--scratch must be outside the source datadir".into());
    }
    let meta = |env: &Env, k: &[u8]| env.read().and_then(|r| r.get(T::Meta, k)).ok().flatten();
    if meta(&open_ro(&store)?, b"gcmode").as_deref() == Some(b"archive") {
        cfg.sync.gcmode = "archive".into();
    }
    std::fs::create_dir_all(&base).map_err(|e| format!("{}: {e}", base.display()))?;
    let scratch = Scratch(base.join(format!("xone-replay-{}", std::process::id())));
    let dest = scratch.0.join("xone");
    std::fs::create_dir(&scratch.0)
        .and_then(|()| std::fs::create_dir(&dest))
        .map_err(|e| format!("{}: {e}", scratch.0.display()))?;
    for name in [
        xone_node::datadir::MARKER,
        xone_node::config::STATE_MODE_FILE,
    ] {
        match std::fs::copy(source.join(name), scratch.0.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", source.join(name).display()))
            }
            _ => {}
        }
    }
    eprintln!(
        "db replay-profile: copying {} to {}",
        store.display(),
        dest.display()
    );
    copy_online(&store, &dest, &scratch.0, 0)?;
    cfg.datadir.clone_from(&scratch.0);
    let core = super::datadir(&cfg)?;
    xone_node::replay_profile::run(&core, from, to)
}

fn profile_text(r: &Value) -> String {
    let mut out = format!(
        "blocks {} to {}: {} transaction(s), {} gas\n",
        r["from"], r["to"], r["transactions"], r["gas"]
    );
    out.push_str("time (ms):\n");
    for k in [
        "sender_recovery",
        "header_verification",
        "evm_execution",
        "trie_commitment",
        "mdbx_commit",
        "other",
        "total",
    ] {
        out.push_str(&format!("  {k:<20} {}\n", r["time_ms"][k]));
    }
    out.push_str(&format!(
        "state diff bytes {}, bytes written {}, write amplification {}\n",
        r["state_diff_bytes"], r["written_bytes"], r["write_amplification"]
    ));
    out.push_str(&format!(
        "{:<20} {:>9} {:>8} {:>8} {:>9} {:>12}\n",
        "table", "entries", "branch", "leaf", "overflow", "bytes delta"
    ));
    for t in r["tables"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{:<20} {:>+9} {:>+8} {:>+8} {:>+9} {:>+12}\n",
            t["table"].as_str().unwrap_or_default(),
            t["entries_delta"].as_i64().unwrap_or_default(),
            t["branch_pages_delta"].as_i64().unwrap_or_default(),
            t["leaf_pages_delta"].as_i64().unwrap_or_default(),
            t["overflow_pages_delta"].as_i64().unwrap_or_default(),
            t["bytes_delta"].as_i64().unwrap_or_default(),
        ));
    }
    out
}
