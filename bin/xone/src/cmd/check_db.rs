//! `xone check-db`: one offline, read-only report over the existing database checks and the
//! retired `static/history/` files.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use alloy_rlp::Decodable;
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_db::mdbx::T;
use xone_db::segments::{
    checkpoint::{self as ckpt_seg, Checkpoints, CkptFile},
    history::{HistFile, Retired},
};
use xone_node::integrity;

use super::db::{datadir_chain, open_chain_ro, verify_state};

/// Exit code when the datadir cannot be opened.
const CANNOT_OPEN: u8 = 2;

pub fn check_db_cmd(s: &ArgMatches) -> ExitCode {
    match check_db(s) {
        Ok(report) => {
            if s.get_flag("json") {
                println!("{report}");
            } else {
                print!("{}", check_db_text(&report));
            }
            if report["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            if s.get_flag("json") {
                println!("{}", json!({"ok": false, "error": e}));
            }
            eprintln!("xone: check-db: {e}");
            ExitCode::from(CANNOT_OPEN)
        }
    }
}

fn check_db(s: &ArgMatches) -> Result<Value, String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let mut cfg = xone_node::Config {
        datadir: datadir.clone(),
        ..xone_node::Config::default()
    };
    datadir_chain(s, &mut cfg)?;
    let (_, spec, _) = xone_node::datadir::resolve(&cfg).map_err(|e| e.to_string())?;
    let store = datadir.join("xone");
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    let mut checks = Vec::new();
    let mut findings: Vec<String> = Vec::new();

    // every integrity check, the whole state root included, with no cache file
    let integ = integrity::run(
        spec,
        &datadir,
        &integrity::Options {
            checks: integrity::CHECKS.map(str::to_owned).to_vec(),
            sample: 1.0,
            seed: 1,
            cache: None,
        },
    )?;
    for c in integ["checks"].as_array().into_iter().flatten() {
        checks.push(json!({"check": format!("integrity.{}", c["check"].as_str().unwrap_or_default()), "checked": c["checked"], "failed": c["failed"]}));
    }
    for f in integ["findings"].as_array().into_iter().flatten() {
        findings.push(format!("integrity: {f}"));
    }

    let (scrub_checked, scrub_errors) = scrub(&path)?;
    checks.push(json!({"check": "scrub", "checked": scrub_checked, "failed": scrub_errors.len()}));
    findings.extend(scrub_errors.into_iter().map(|e| format!("scrub: {e}")));

    let (msg, ok) = verify_state(&store, true)?;
    checks.push(json!({"check": "verify-state", "checked": 1, "failed": u8::from(!ok)}));
    if !ok {
        findings.push(msg);
    }

    let (hist_checked, hist_errors) = retired_history(&store, &path)?;
    checks.push(
        json!({"check": "cold-history", "checked": hist_checked, "failed": hist_errors.len()}),
    );
    findings.extend(
        hist_errors
            .into_iter()
            .map(|e| format!("cold-history: {e}")),
    );

    let failed: u64 = checks
        .iter()
        .map(|c| c["failed"].as_u64().unwrap_or(0))
        .sum();
    Ok(json!({
        "ok": failed == 0 && findings.is_empty(),
        "datadir": datadir.display().to_string(),
        "checks": checks,
        "failed": failed,
        "findings": findings,
    }))
}

/// The scrub of `xone db scrub`: every hashed account and storage row decodes.
fn scrub(path: &Path) -> Result<(u64, Vec<String>), String> {
    let env = open_chain_ro(path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let mut errors = Vec::new();
    let (mut accounts, mut slots) = (0u64, 0u64);
    rd.scan_pages(T::HashedAccounts, &[], None, 1024, |k, v| {
        accounts += 1;
        if k.len() != 32 {
            errors.push(format!("HashedAccounts key length {} (want 32)", k.len()));
        } else if xone_state::Account::decode(&mut &v[..]).is_err() {
            errors.push(format!("HashedAccounts {} is not a valid account", hex(k)));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    rd.scan_pages(T::HashedStorages, &[], None, 1024, |k, v| {
        slots += 1;
        if k.len() != 64 {
            errors.push(format!("HashedStorages key length {} (want 64)", k.len()));
        } else if v.is_empty() || v.len() > 32 {
            errors.push(format!(
                "HashedStorages {} value length {} (want 1 to 32)",
                hex(k),
                v.len()
            ));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    Ok((accounts + slots, errors))
}

fn hex(k: &[u8]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every retired history file the `hist_retired` row names, and every `.hist` file under
/// `static/history/`: the file opens, and every frame of both sections decodes.
fn retired_history(store: &Path, path: &Path) -> Result<(u64, Vec<String>), String> {
    let env = open_chain_ro(path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let row = rd
        .get(T::Meta, b"hist_retired")
        .map_err(|e| e.to_string())?;
    let ckpt_row = rd
        .get(T::Meta, b"hist_checkpoints")
        .map_err(|e| e.to_string())?;
    let root = xone_db::segments::static_root_of(store).map_err(|e| e.to_string())?;
    let dir = root.join("history");
    let mut errors = Vec::new();
    let mut names: Vec<PathBuf> = Vec::new();
    let mut ckpt_names: Vec<PathBuf> = Vec::new();
    match std::fs::read_dir(&dir) {
        Ok(d) => {
            for e in d {
                match e {
                    Ok(e) => {
                        let p = e.path();
                        if p.extension().is_some_and(|x| x == "hist") {
                            names.push(p);
                        } else if p.extension().is_some_and(|x| x == "ckpt") {
                            ckpt_names.push(p);
                        }
                    }
                    Err(e) => errors.push(format!("{}: {e}", dir.display())),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    if let Some(row) = row {
        match Retired::decode(&row) {
            Some(r) => {
                for i in 0..r.files.len() as u64 {
                    let p = dir.join(format!("{:010}.hist", i * r.width));
                    if !p.exists() {
                        errors.push(format!(
                            "{}: named by the retirement row but missing",
                            p.display()
                        ));
                    }
                    if let Some(info) = r.files.get(i as usize) {
                        if let Ok(m) = std::fs::metadata(&p) {
                            if m.len() != info.len {
                                errors.push(format!(
                                    "{}: length differs from the published one",
                                    p.display()
                                ));
                            }
                        }
                    }
                }
            }
            None => errors.push("Meta hist_retired: bad retirement row".into()),
        }
    }
    names.sort();
    let checked = names.len() as u64;
    for p in names {
        let opened = xone_db::segments::OsFile::open_read_only(&p)
            .map_err(|e| e.to_string())
            .and_then(|f| HistFile::open(f).map_err(|e| format!("{e:?}")));
        let file = match opened {
            Ok(f) => Arc::new(f),
            Err(e) => {
                errors.push(format!("{}: {e}", p.display()));
                continue;
            }
        };
        for section in 0..2 {
            if let Some(Err(e)) = file.iter(section, &[]).find(Result::is_err) {
                errors.push(format!("{}: section {section}: {e:?}", p.display()));
            }
        }
    }
    let mut checked = checked;
    let mut verified_ckpts = std::collections::HashSet::new();
    if let Some(row) = ckpt_row {
        match Checkpoints::decode(&row) {
            Some(c) => {
                for info in &c.entries {
                    let p = dir.join(format!("{:010}.ckpt", info.block));
                    checked += 1;
                    verified_ckpts.insert(p.clone());
                    if !p.exists() {
                        errors.push(format!(
                            "{}: named by the checkpoints row but missing",
                            p.display()
                        ));
                        continue;
                    }
                    let res = xone_db::segments::OsFile::open_read_only(&p)
                        .map_err(|e| e.to_string())
                        .and_then(|f| ckpt_seg::verify(f, info).map_err(|e| format!("{e:?}")));
                    if let Err(e) = res {
                        errors.push(format!("{}: {e}", p.display()));
                    }
                }
            }
            None => errors.push("Meta hist_checkpoints: bad checkpoints row".into()),
        }
    }
    ckpt_names.sort();
    for p in ckpt_names {
        if verified_ckpts.contains(&p) {
            continue;
        }
        checked += 1;
        let opened = xone_db::segments::OsFile::open_read_only(&p)
            .map_err(|e| e.to_string())
            .and_then(|f| CkptFile::open(f).map_err(|e| format!("{e:?}")));
        let file = match opened {
            Ok(f) => Arc::new(f),
            Err(e) => {
                errors.push(format!("{}: {e}", p.display()));
                continue;
            }
        };
        for section in 0..2 {
            if let Some(Err(e)) = file.iter(section, &[]).find(Result::is_err) {
                errors.push(format!("{}: section {section}: {e:?}", p.display()));
            }
        }
    }
    Ok((checked, errors))
}

fn check_db_text(r: &Value) -> String {
    let mut out = String::new();
    for c in r["checks"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "{:<22} {:>10} checked, {} failed\n",
            c["check"].as_str().unwrap_or_default(),
            c["checked"],
            c["failed"]
        ));
    }
    for f in r["findings"].as_array().into_iter().flatten() {
        out.push_str(&format!("FAIL {}\n", f.as_str().unwrap_or_default()));
    }
    out.push_str(&format!(
        "{}: {} failure(s)\n",
        if r["ok"] == true { "ok" } else { "FAILED" },
        r["failed"]
    ));
    out
}
