//! `xone dry-run upgrade`: rehearse a fork schedule on a datadir without writing to it.
//!
//! `chain.mdbx` is opened read-only and the segments without a lock. The state before the replay
//! window is the head tables under an in-memory copy of the changeset values ([`PriorState`]).
//! Each block of the window runs under the datadir's spec, which must reproduce the stored
//! receipts, and then under the candidate spec on the same parent state.
//!
//! What it cannot rehearse fails the run, never passes it: a block whose execution needs the
//! consensus history (a reward checkpoint) and a pending schema migration.
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use alloy_primitives::{Address, Bytes, B256, U256};
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_chainspec::ChainSpec;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_db::{mdbx, migrations, segments::OsDir};
use xone_executor::{
    call::{call, CallMsg},
    execute_unsealed, BlockOutcome, Env, ReadError,
};
use xone_node::{
    big_block::{merge_into, Over},
    shadow::same_rules,
};
use xone_primitives::{Header, WideBalance};
use xone_state::{StateDiff, StateRead};
use xone_sync::mdbx::{dry::PriorState, history, StoreReader};

use super::{fail, invariants};

/// Gas of one invariant view call; above what any of them uses.
const CALL_GAS: u64 = 50_000_000;

pub fn dry_run(m: &ArgMatches) -> ExitCode {
    let Some(("upgrade", s)) = m.subcommand() else {
        return fail("dry-run: upgrade is the only rehearsal");
    };
    match run(s) {
        Ok(report) => {
            if s.get_flag("json") {
                println!("{report}");
            } else {
                print!("{}", text(&report));
            }
            if report["pass"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(format!("dry-run upgrade: {e}")),
    }
}

fn text(r: &Value) -> String {
    let mut o = format!(
        "head {} {}\nreplayed {} blocks\n",
        r["head"], r["headStateRoot"], r["replayed"]
    );
    for c in r["checks"].as_array().into_iter().flatten() {
        let verdict = if c["pass"] == true { "PASS" } else { "FAIL" };
        o.push_str(&format!(
            "{verdict} {} {}\n",
            c["id"].as_str().unwrap_or_default(),
            c["detail"].as_str().unwrap_or_default()
        ));
    }
    o.push_str(if r["pass"] == true {
        "result: pass\n"
    } else {
        "result: fail\n"
    });
    o
}

fn check(id: &str, pass: bool, detail: impl Into<String>) -> Value {
    json!({"id": id, "pass": pass, "detail": detail.into()})
}

/// What execution reads below the block it runs, from the store alone.
struct Chain<'a>(&'a StoreReader<OsDir>);

impl BlockReader for Chain<'_> {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for Chain<'_> {
    fn hash_of(&self, number: u64) -> Result<Option<B256>, ReadError> {
        self.0.hash(number).map_err(|e| ReadError(e.to_string()))
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, hash: B256) -> Result<Option<Bytes>, ReadError> {
        self.0.code(hash).map_err(|e| ReadError(e.to_string()))
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, number: u64) -> Option<U256> {
        let h = self.0.header(number).ok().flatten()?;
        Some(
            h.base_fee
                .map_or(U256::ZERO, |f| f * U256::from(h.gas_used)),
        )
    }
}

/// The post-replay head state as `xone invariants` reads a node.
struct View<'a, S: StateRead> {
    spec: &'a ChainSpec,
    state: &'a S,
    header: &'a Header,
    chain: &'a Chain<'a>,
}

impl<S: StateRead> invariants::Reader for View<'_, S> {
    fn call(&self, to: Address, data: &[u8]) -> Result<Vec<u8>, String> {
        let msg = CallMsg {
            to: Some(to),
            gas: CALL_GAS,
            data: Bytes::copy_from_slice(data),
            ..CallMsg::default()
        };
        let r = call(self.spec, self.state, self.header, self.chain, &msg)
            .map_err(|e| e.to_string())?;
        if r.failed() {
            return Err(format!("call to {to:#x}: {:?}", r.status));
        }
        Ok(r.output.to_vec())
    }
    fn balance(&self, a: Address) -> Result<U256, String> {
        Ok(self
            .state
            .account(a)
            .map_or(U256::ZERO, |a| a.balance.low()))
    }
    fn code_len(&self, a: Address) -> Result<usize, String> {
        let Some(acc) = self.state.account(a) else {
            return Ok(0);
        };
        let code = self.chain.code(acc.code_hash).map_err(|e| e.0)?;
        Ok(code.map_or(0, |c| c.len()))
    }
}

/// The candidate: `--chainspec` or the datadir's spec, with each `--override-fork` applied.
fn candidate(s: &ArgMatches, base: &ChainSpec) -> Result<Option<ChainSpec>, String> {
    let file = s.get_one::<String>("chainspec");
    let rows: Vec<&String> = s
        .get_many::<String>("override-fork")
        .into_iter()
        .flatten()
        .collect();
    if file.is_none() && rows.is_empty() {
        return Ok(None);
    }
    let mut spec = match file {
        Some(path) => {
            let json = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            xone_node::shadow::load_candidate(&json, base.chain_id)?
        }
        None => base.clone(),
    };
    for row in rows {
        let (name, block) = row
            .split_once('=')
            .and_then(|(n, b)| Some((n, b.parse::<u64>().ok()?)))
            .ok_or_else(|| format!("--override-fork {row}: want <row>=<block>"))?;
        if spec.ethereum_rules {
            return Err(
                "--override-fork takes block rows of XDC chains; an Ethereum chain forks by time: \
                 give the candidate with --chainspec"
                    .into(),
            );
        }
        spec.override_fork(name, block)
            .map_err(|e| format!("--override-fork {row}: {e}"))?;
    }
    Ok(Some(spec))
}

/// The first difference of the candidate from the control, or `None`.
fn difference(c: &BlockOutcome, s: &BlockOutcome) -> Option<String> {
    if c.gas_used != s.gas_used {
        return Some(format!("gas used {} -> {}", c.gas_used, s.gas_used));
    }
    if let Some(i) = (0..c.receipt_encodings.len())
        .find(|&i| c.receipt_encodings.get(i) != s.receipt_encodings.get(i))
    {
        return Some(format!("receipt of transaction {i}"));
    }
    let a = c
        .diff
        .accounts
        .iter()
        .find(|(k, v)| s.diff.accounts.get(*k) != Some(*v));
    let b = s
        .diff
        .accounts
        .keys()
        .find(|k| !c.diff.accounts.contains_key(*k));
    if let Some(address) = a.map(|(k, _)| k).or(b) {
        return Some(format!("state of account {address:#x}"));
    }
    (c.diff != s.diff).then(|| "storage".to_owned())
}

struct Replay {
    blocks: Vec<Value>,
    checks: Vec<Value>,
    /// The state changes of the window under the candidate (the control without one).
    post: StateDiff,
}

/// Runs blocks `first..=head`. The control carries the state from block to block, so one
/// difference does not cause false ones later.
fn replay(
    spec: &ChainSpec,
    cand: Option<&ChainSpec>,
    reader: &StoreReader<OsDir>,
    base: &PriorState<'_, '_>,
    first: u64,
    head: u64,
) -> Result<Replay, String> {
    let chain = Chain(reader);
    let mut all = StateDiff::default();
    let mut out = Replay {
        blocks: vec![],
        checks: vec![],
        post: StateDiff::default(),
    };
    // whether any block ran other EVM rules under the candidate
    let mut active = false;
    let header = |n: u64| -> Result<Header, String> {
        reader
            .header(n)
            .map_err(|e| e.to_string())?
            .ok_or(format!("block {n}: header not stored"))
    };
    for n in first..=head {
        let (h, parent) = (header(n)?, header(n - 1)?);
        let hash = h.hash();
        let body = reader.body(n, hash).map_err(|e| e.to_string())?;
        let stored = reader.receipts(n, hash).map_err(|e| e.to_string())?;
        let (Some(body), Some(stored)) = (body, stored) else {
            return Err(format!("block {n}: body or receipts not stored"));
        };
        let state = Over { base, diff: &all };
        let author = xone_evm::fees::block_author(spec, &h).unwrap_or(h.coinbase);
        let run = |s: &ChainSpec| execute_unsealed(s, &state, &h, author, &body, &parent, &chain);
        let control = match run(spec) {
            Ok(c) if c.receipt_encodings == stored && c.gas_used == h.gas_used => c,
            Ok(_) => {
                out.checks.push(check(
                    "replay-control",
                    false,
                    format!(
                        "block {n}: the datadir's own rules do not reproduce the stored receipts"
                    ),
                ));
                return Ok(out);
            }
            Err(e) => {
                out.checks.push(check(
                    "replay-control",
                    false,
                    format!("block {n}: cannot be replayed from the datadir alone: {e}"),
                ));
                return Ok(out);
            }
        };
        let mut row = json!({"number": n, "gasUsed": control.gas_used});
        if let Some(cand) = cand {
            active |= !same_rules(spec, cand, &h);
            match run(cand) {
                Err(e) => {
                    out.checks.push(check(
                        "replay-candidate",
                        false,
                        format!("block {n}: the candidate refuses the block: {e}"),
                    ));
                    return Ok(out);
                }
                Ok(s) => {
                    row["candidateGasUsed"] = json!(s.gas_used);
                    if let Some(d) = difference(&control, &s) {
                        row["difference"] = json!(d);
                        out.checks.push(check(
                            "replay-candidate",
                            false,
                            format!("block {n}: the candidate differs: {d}"),
                        ));
                    }
                    merge_into(&mut out.post, &s.diff);
                }
            }
        } else {
            merge_into(&mut out.post, &control.diff);
        }
        merge_into(&mut all, &control.diff);
        out.blocks.push(row);
        if let Some(e) = base.failed() {
            return Err(e);
        }
    }
    // a fork scheduled above the window must not pass for a rehearsed one
    if cand.is_some() && !active && out.checks.is_empty() {
        out.checks.push(check(
            "replay-candidate",
            false,
            format!(
                "blocks {first} to {head} run the same EVM rules under the candidate, so they do \
                 not rehearse it: schedule the fork at or below block {head}"
            ),
        ));
    }
    Ok(out)
}

fn datadir_spec(s: &ArgMatches, datadir: PathBuf) -> Result<ChainSpec, String> {
    let mut cfg = xone_node::Config {
        datadir,
        ..xone_node::Config::default()
    };
    super::db::datadir_chain(s, &mut cfg)?;
    // --chainspec is the candidate here, not the datadir's table
    cfg.chainspec = None;
    xone_node::datadir::check_chain(&cfg).map_err(|e| e.to_string())?;
    xone_executor::set_exec_backend(cfg.exec_engine()?)?;
    let (_, spec, _) = xone_node::datadir::resolve(&cfg).map_err(|e| e.to_string())?;
    Ok(spec)
}

fn run(s: &ArgMatches) -> Result<Value, String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let store = datadir.join("xone");
    let db = store.join("chain.mdbx");
    if !db.exists() {
        return Err(format!("{}: no chain database", db.display()));
    }
    let spec = datadir_spec(s, datadir)?;
    rehearse(s, &spec, &store)
}

fn rehearse(s: &ArgMatches, spec: &ChainSpec, store: &Path) -> Result<Value, String> {
    let db = store.join("chain.mdbx");
    mdbx::refuse_newer_schema_read_only(&db)?;
    let cand = candidate(s, spec)?;
    let count = s.get_one::<u64>("replay-blocks").copied().unwrap_or(16);
    let max = s
        .get_one::<u64>("max-overlay-mb")
        .copied()
        .unwrap_or(2048)
        .saturating_mul(1 << 20);
    let (reader, env, head) = StoreReader::open_read_only(
        store,
        match spec.pq_v06_sidecar_block {
            xone_chainspec::ForkBlock::At(n) => Some(n),
            xone_chainspec::ForkBlock::Never | xone_chainspec::ForkBlock::Unscheduled => None,
        },
    )
    .map_err(|e| format!("{}: {e}", store.display()))?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let header = reader
        .header(head)
        .map_err(|e| e.to_string())?
        .ok_or("head header not stored")?;
    let mut checks = vec![];

    if s.get_flag("check-migrations") {
        let st = migrations::status(&rd).map_err(|e| e.to_string())?;
        let pending = st.version != migrations::CURRENT || st.in_progress.is_some();
        checks.push(check(
            "migrations",
            !pending,
            if pending {
                format!(
                    "schema version {} of {}: a pending migration is not rehearsed by this command",
                    st.version,
                    migrations::CURRENT
                )
            } else {
                format!("schema version {}: nothing pending", st.version)
            },
        ));
    }

    let first = head.saturating_add(1).saturating_sub(count).max(1);
    let base = PriorState::new(&rd, first - 1, head, max)?;
    let r = replay(spec, cand.as_ref(), &reader, &base, first, head)?;
    let complete = r.blocks.len() as u64 == (head + 1).saturating_sub(first);
    if r.blocks.is_empty() && r.checks.is_empty() {
        checks.push(check("replay", false, "no block above genesis to replay"));
    } else if complete && r.checks.is_empty() {
        checks.push(check(
            "replay",
            true,
            format!("blocks {first} to {head} agree"),
        ));
    }
    checks.extend(r.checks);

    if s.get_flag("check-invariants") {
        let root = history::root_at(&rd, head).map_err(|e| e.to_string())?;
        checks.push(check(
            "state-root",
            root == header.state_root,
            format!(
                "tables {root}, header {} of block {head}",
                header.state_root
            ),
        ));
        // the view calls read the state after the whole window
        if spec.ethereum_rules {
            checks.push(check(
                "system-contracts",
                true,
                "not applicable: an Ethereum-rules chain has no XDC system contracts",
            ));
        } else if complete {
            let state = Over {
                base: &base,
                diff: &r.post,
            };
            let chain = Chain(&reader);
            let view = View {
                spec: cand.as_ref().unwrap_or(spec),
                state: &state,
                header: &header,
                chain: &chain,
            };
            let wiped = invariants::signer_wiped(spec.chain_id, head);
            match invariants::check(&view, wiped) {
                Ok(all) => checks.extend(all.into_iter().map(|o| check(o.id, o.pass, o.read))),
                Err(e) => checks.push(check("system-contracts", false, e)),
            }
        }
    }
    if let Some(e) = base.failed() {
        return Err(e);
    }

    let pass = checks.iter().all(|c| c["pass"] == true);
    Ok(json!({
        "pass": pass,
        "head": head,
        "headStateRoot": header.state_root,
        "replayed": r.blocks.len(),
        "blocks": r.blocks,
        "checks": checks,
    }))
}
