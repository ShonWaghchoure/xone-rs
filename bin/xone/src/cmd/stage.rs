//! `xone stage checkpoints`, `drop` and `dump`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::ArgMatches;
use serde_json::{json, Value};
use xone_db::mdbx::{Env, T};
use xone_sync::store::Stage;

use super::db::{copy_online, datadir_chain, open_ro};
use super::fail;

fn datadir_of(s: &ArgMatches) -> PathBuf {
    s.get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from)
}

fn number(s: &ArgMatches, k: &str) -> Result<u64, String> {
    s.get_one::<String>(k)
        .ok_or(format!("--{k} is required"))?
        .parse()
        .map_err(|_| format!("--{k}: not a number"))
}

pub fn stage(m: &ArgMatches) -> ExitCode {
    let (name, s) = match m.subcommand() {
        Some(x) => x,
        None => return fail("stage: a subcommand is required"),
    };
    let r = match name {
        "checkpoints" => checkpoints_cmd(s),
        "drop" => drop_cmd(s),
        "dump" => dump_cmd(s),
        _ => Err("unknown subcommand".into()),
    };
    match r {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("stage {name}: {e}")),
    }
}

/// The stored checkpoint of each pipeline stage and how far it is behind the head.
pub fn checkpoints(store: &Path) -> Result<Value, String> {
    let env = open_ro(store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let head = rd
        .last(T::CanonicalHeaders)
        .map_err(|e| e.to_string())?
        .and_then(|(k, _)| k.try_into().ok().map(u64::from_be_bytes));
    let stages = Stage::ALL
        .into_iter()
        .map(|stage| {
            let at = rd
                .get(T::Stages, stage.name().as_bytes())
                .map_err(|e| e.to_string())?
                .and_then(|v| v.try_into().ok().map(u64::from_be_bytes));
            Ok(json!({
                "stage": stage.name(),
                "checkpoint": at,
                "behind": head.zip(at).map(|(h, a)| h.saturating_sub(a)),
            }))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(json!({"head": head, "stages": stages}))
}

fn checkpoints_cmd(s: &ArgMatches) -> Result<String, String> {
    let v = checkpoints(&datadir_of(s).join("xone"))?;
    if s.get_flag("json") {
        return Ok(v.to_string());
    }
    let dash = |x: &Value| x.as_u64().map_or_else(|| "-".to_owned(), |n| n.to_string());
    let mut o = format!(
        "head {}\n{:<10} {:>12} {:>12}",
        dash(&v["head"]),
        "stage",
        "checkpoint",
        "behind"
    );
    for r in v["stages"].as_array().into_iter().flatten() {
        o.push_str(&format!(
            "\n{:<10} {:>12} {:>12}",
            r["stage"].as_str().unwrap_or_default(),
            dash(&r["checkpoint"]),
            dash(&r["behind"])
        ));
    }
    o.push_str("\n- : no checkpoint row (the node's own import writes none)");
    Ok(o)
}

/// The stages `drop` clears, and the staged rows of each. A stage's later stages that read its
/// rows are dropped with it.
fn drop_plan(stage: &str) -> Result<(&'static [Stage], &'static [T]), String> {
    Ok(match stage {
        "headers" => (
            &[Stage::Headers, Stage::Bodies],
            &[T::StagedHeaders, T::StagedBodies],
        ),
        "bodies" => (&[Stage::Bodies], &[T::StagedBodies]),
        "senders" => (&[Stage::Senders], &[]),
        "finish" => (&[Stage::Finish], &[]),
        "execution" => return Err(
            "execution has no derived table: its rows are the chain and its state, which nothing can rebuild; use xone db unwind, or xone db drop --chain-data to resync"
                .into(),
        ),
        other => return Err(format!("unknown stage {other:?}: headers, bodies, senders or finish")),
    })
}

/// Clears the staged rows and checkpoints of `stage` on a stopped datadir.
pub fn drop_stage(store: &Path, stage: &str, yes: bool) -> Result<String, String> {
    let (stages, tables) = drop_plan(stage)?;
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    // exclusive: a running node holds this lock
    let _lock = xone_db::segments::OsDir::open(store).map_err(|e| {
        format!(
            "{}: {e} (is the node running? stage drop needs the node stopped)",
            store.display()
        )
    })?;
    xone_db::mdbx::refuse_newer_schema(&path)?;
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&path, &names).map_err(|e| format!("{}: {e}", path.display()))?;
    let e = |x: xone_db::mdbx::MdbxError| x.to_string();
    let mut done = Vec::new();
    {
        let rd = env.read().map_err(e)?;
        for t in tables {
            done.push(format!(
                "{} row(s) of {}",
                rd.entries(*t).map_err(e)?,
                t.name()
            ));
        }
    }
    done.extend(
        stages
            .iter()
            .map(|s| format!("the {} checkpoint", s.name())),
    );
    let list = done.join(", ");
    if !yes {
        return Err(format!("would clear {list}; pass --yes to do it"));
    }
    let tx = env.write().map_err(e)?;
    for t in tables {
        tx.clear(*t).map_err(e)?;
    }
    for s in stages {
        tx.del(T::Stages, s.name().as_bytes()).map_err(e)?;
    }
    tx.commit().map_err(e)?;
    Ok(format!("cleared {list}"))
}

fn drop_cmd(s: &ArgMatches) -> Result<String, String> {
    let stage = s.get_one::<String>("stage").ok_or("a stage is required")?;
    drop_stage(&datadir_of(s).join("xone"), stage, s.get_flag("yes"))
}

/// Whether `path`, which need not exist, is `dir` or below it.
fn inside(path: &Path, dir: &Path) -> bool {
    let real = |p: &Path| {
        let p = std::path::absolute(p).unwrap_or_else(|_| p.to_owned());
        p.ancestors()
            .find_map(|a| Some(a.canonicalize().ok()?.join(p.strip_prefix(a).ok()?)))
            .unwrap_or(p)
    };
    real(path).starts_with(real(dir))
}

/// An archive datadir is only opened as one, and its `gcmode` row says so.
pub(super) fn recorded_gcmode(store: &Path, cfg: &mut xone_node::Config) -> Result<(), String> {
    let env = open_ro(store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    if rd
        .get(T::Meta, b"gcmode")
        .map_err(|e| e.to_string())?
        .as_deref()
        == Some(b"archive")
    {
        cfg.sync.gcmode = "archive".into();
    }
    Ok(())
}

/// A datadir at `--output` whose head is `--to`, made from a read-only copy of the source, so the
/// blocks `--from..=--to` can be run again there.
fn dump_cmd(s: &ArgMatches) -> Result<String, String> {
    let (from, to) = (number(s, "from")?, number(s, "to")?);
    if from == 0 || from > to {
        return Err("--from must be at least 1 and not above --to".into());
    }
    let mut cfg = xone_node::Config {
        datadir: datadir_of(s),
        ..xone_node::Config::default()
    };
    datadir_chain(s, &mut cfg)?;
    let source = cfg.datadir.clone();
    let store = source.join("xone");
    let out = PathBuf::from(
        s.get_one::<String>("output")
            .ok_or("--output is required")?,
    );
    if inside(&out, &source) {
        return Err("--output must be outside the source datadir".into());
    }
    if std::fs::read_dir(&out).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty", out.display()));
    }
    recorded_gcmode(&store, &mut cfg)?;
    let dest = out.join("xone");
    std::fs::create_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    for name in [
        xone_node::datadir::MARKER,
        xone_node::config::STATE_MODE_FILE,
    ] {
        match std::fs::copy(source.join(name), out.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", source.join(name).display()))
            }
            _ => {}
        }
    }
    copy_online(&store, &dest, &out, 0)?;
    cfg.datadir.clone_from(&out);
    let core = super::datadir(&cfg)?;
    let head = core.head().0;
    if to > head {
        return Err(format!("block {to} is above the current head {head}"));
    }
    if to < head {
        core.unwind_to(to)
            .map_err(|e| format!("unwind the copy to {to}: {e}"))?;
    }
    Ok(format!(
        "wrote {} with head {to}; run the range again with: xone db re-execute --datadir {} --from {from} --to {to}",
        out.display(),
        out.display()
    ))
}
