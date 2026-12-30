//! `xone fork`: the read-only daemon of [`super::rpc_ro`] with named state branches held in
//! memory over the state of one pinned block. Nothing is written to the datadir.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use serde_json::{json, Map, Value};
use xone_primitives::WideBalance;
use xone_rpc::server::{Cost, Ctx, Registry};
use xone_rpc::types::{Params, RpcError, R};
use xone_state::{Account, StateDiff, StateRead};

/// ponytail: fixed bounds, not flags; a run that reaches one gets an RPC error.
const MAX_BRANCHES: usize = 64;
const MAX_WRITES: usize = 10_000;
const MAX_CODE_BYTES: usize = 64 << 20;

thread_local! {
    /// The branch this thread reads in place of the active one (`xone_simulateBranches`).
    static SELECTED: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The writes of one branch, oldest first. A new branch shares its parent's entries.
type Layers = Vec<Arc<StateDiff>>;

struct Inner {
    map: BTreeMap<String, Layers>,
    active: String,
    codes: BTreeMap<B256, Bytes>,
}

pub(super) struct Branches {
    pub pin: (u64, B256),
    inner: Mutex<Inner>,
}

impl Branches {
    pub fn new(pin: (u64, B256)) -> Self {
        Self {
            pin,
            inner: Mutex::new(Inner {
                map: BTreeMap::from([("main".to_owned(), Vec::new())]),
                active: "main".to_owned(),
                codes: BTreeMap::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The writes this thread's reads see.
    pub fn layers(&self) -> Layers {
        let inner = self.lock();
        let selected = SELECTED.with(|s| s.borrow().clone());
        let name = selected.as_ref().unwrap_or(&inner.active);
        inner.map.get(name).cloned().unwrap_or_default()
    }

    /// Code set on any branch: it is keyed by its own hash.
    pub fn code(&self, hash: B256) -> Option<Bytes> {
        self.lock().codes.get(&hash).cloned()
    }

    fn create(&self, name: &str, from: Option<&str>) -> Result<(), RpcError> {
        let mut inner = self.lock();
        if name.is_empty() || name.len() > 64 {
            return Err(RpcError::invalid_params("a branch name of 1 to 64 bytes"));
        }
        if inner.map.contains_key(name) {
            return Err(RpcError::invalid_params("the branch exists"));
        }
        if inner.map.len() >= MAX_BRANCHES {
            return Err(RpcError::server("branch limit reached"));
        }
        let from = from.unwrap_or(&inner.active);
        let layers = inner
            .map
            .get(from)
            .cloned()
            .ok_or_else(|| RpcError::invalid_params("no such branch"))?;
        inner.map.insert(name.to_owned(), layers);
        Ok(())
    }

    fn switch(&self, name: &str) -> Result<(), RpcError> {
        let mut inner = self.lock();
        if !inner.map.contains_key(name) {
            return Err(RpcError::invalid_params("no such branch"));
        }
        inner.active = name.to_owned();
        Ok(())
    }

    fn list(&self) -> Value {
        let inner = self.lock();
        inner
            .map
            .iter()
            .map(|(n, l)| json!({"name": n, "writes": l.len(), "active": *n == inner.active}))
            .collect()
    }

    fn write(&self, diff: StateDiff, code: Option<Bytes>) -> Result<(), RpcError> {
        let mut inner = self.lock();
        if let Some(code) = code {
            let held: usize = inner.codes.values().map(|c| c.len()).sum();
            if held + code.len() > MAX_CODE_BYTES {
                return Err(RpcError::server("code limit reached"));
            }
            inner.codes.insert(keccak256(&code), code);
        }
        let active = inner.active.clone();
        let layers = inner.map.entry(active).or_default();
        if layers.len() >= MAX_WRITES {
            return Err(RpcError::server("write limit of the branch reached"));
        }
        layers.push(Arc::new(diff));
        Ok(())
    }
}

fn arg<'a>(p: &Params<'a>, i: usize) -> Result<&'a Value, RpcError> {
    p.v.get(i)
        .ok_or_else(|| RpcError::invalid_params(format!("missing argument {i}")))
}

fn text<'a>(p: &Params<'a>, i: usize) -> Result<&'a str, RpcError> {
    arg(p, i)?
        .as_str()
        .ok_or_else(|| RpcError::invalid_params(format!("argument {i}: not a string")))
}

/// A `0x` quantity or word.
fn number(p: &Params<'_>, i: usize) -> Result<U256, RpcError> {
    let s = text(p, i)?;
    s.strip_prefix("0x")
        .and_then(|h| U256::from_str_radix(h, 16).ok())
        .ok_or_else(|| RpcError::invalid_params(format!("argument {i}: not a 0x number")))
}

/// Changes the account row of argument 0 on the active branch.
fn set_account(
    b: &Branches,
    c: &Ctx,
    p: &Params,
    code: Option<Bytes>,
    f: impl FnOnce(&mut Account),
) -> R {
    let who: Address = p.address(0)?;
    let mut account = None;
    c.be.state
        .state(b.pin.1, &mut |view: &dyn StateRead| {
            account = view.account(who);
        })
        .map_err(RpcError::from)?;
    let mut account = account.unwrap_or_default();
    f(&mut account);
    let mut diff = StateDiff::default();
    diff.accounts.insert(who, Some(account));
    b.write(diff, code)?;
    Ok(Value::Bool(true))
}

fn call_request(c: &Ctx, o: &Map<String, Value>) -> Result<xone_rpc::api::CallRequest, RpcError> {
    let spec = c.be.chain.spec();
    xone_rpc::call_args::parse(o, c.limits.call_gas_cap, spec.chain_id, spec.ethereum_rules)
}

/// One `eth_call` on each named branch, one thread a branch.
fn simulate(b: &Branches, c: &Ctx, p: &Params) -> R {
    let req = call_request(c, p.obj(0)?)?;
    let names: Vec<&str> = arg(p, 1)?
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_BRANCHES)
        .and_then(|a| a.iter().map(Value::as_str).collect())
        .ok_or_else(|| RpcError::invalid_params("argument 1: a list of branch names"))?;
    if names.iter().any(|n| !b.lock().map.contains_key(*n)) {
        return Err(RpcError::invalid_params("no such branch"));
    }
    let (state, cancel, pin) = (&c.be.state, c.cancel, b.pin.1);
    let out: Map<String, Value> = std::thread::scope(|s| {
        let runs: Vec<_> = names
            .iter()
            .map(|name| {
                let req = &req;
                s.spawn(move || {
                    SELECTED.with(|v| *v.borrow_mut() = Some((*name).to_owned()));
                    let r = match state.call(pin, req, cancel) {
                        Ok(o) => {
                            json!({"output": o.output, "gasUsed": o.gas_used, "error": o.error})
                        }
                        Err(e) => json!({"error": e.to_value()}),
                    };
                    ((*name).to_owned(), r)
                })
            })
            .collect();
        runs.into_iter().filter_map(|t| t.join().ok()).collect()
    });
    Ok(Value::Object(out))
}

/// Opcode counts and the call frames of one call on the active branch: the two
/// `debug_traceCall` tracers that give them.
fn profile(debug: &Registry, c: &Ctx, p: &Params) -> R {
    let call = arg(p, 0)?.clone();
    let (_, trace_call) = debug
        .get("debug_traceCall")
        .ok_or_else(|| RpcError::internal("debug_traceCall is not registered"))?;
    let run = |tracer: &str| -> R {
        let v = [call.clone(), json!("latest"), json!({"tracer": tracer})];
        let out = trace_call(
            c,
            &Params {
                v: &v,
                head: p.head,
                head_hash: p.head_hash,
                finalized: p.finalized,
                safe: p.safe,
                earliest: p.earliest,
            },
        )?;
        let raw = c
            .raw_result
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match raw {
            Some(b) => serde_json::from_slice(&b).map_err(|e| RpcError::internal(e.to_string())),
            None => Ok(out),
        }
    };
    Ok(json!({"opcodes": run("opcodeSummaryTracer")?, "calls": run("callTracer")?}))
}

/// The branch and profile methods.
pub(super) fn register(reg: &mut Registry, branches: &Arc<Branches>) -> Result<(), String> {
    let debug = xone_rpc::policy::registry(&["debug".to_owned()]).map_err(|e| e.to_string())?;
    let b = branches.clone();
    reg.add("xone_createBranch", Cost::C0, move |_, p| {
        let from = p.v.get(1).and_then(Value::as_str);
        b.create(text(p, 0)?, from)?;
        Ok(json!(text(p, 0)?))
    });
    let b = branches.clone();
    reg.add("xone_switchBranch", Cost::C0, move |_, p| {
        b.switch(text(p, 0)?)?;
        Ok(Value::Bool(true))
    });
    let b = branches.clone();
    reg.add("xone_listBranches", Cost::C0, move |_, _| Ok(b.list()));
    let b = branches.clone();
    reg.add("xone_setBalance", Cost::C1, move |c, p| {
        let value = number(p, 1)?;
        set_account(&b, c, p, None, |a| a.balance = WideBalance::from(value))
    });
    let b = branches.clone();
    reg.add("xone_setNonce", Cost::C1, move |c, p| {
        let nonce = u64::try_from(number(p, 1)?)
            .map_err(|_| RpcError::invalid_params("the nonce does not fit 64 bits"))?;
        set_account(&b, c, p, None, |a| a.nonce = nonce)
    });
    let b = branches.clone();
    reg.add("xone_setCode", Cost::C1, move |c, p| {
        let code: Bytes = text(p, 1)?
            .parse()
            .map_err(|_| RpcError::invalid_params("argument 1: not hex data"))?;
        let hash = keccak256(&code);
        set_account(&b, c, p, Some(code), |a| a.code_hash = hash)
    });
    let b = branches.clone();
    reg.add("xone_setStorageAt", Cost::C1, move |c, p| {
        let slot = B256::from(number(p, 1)?);
        let value = number(p, 2)?;
        // an account that does not exist yet is made, so the slot has an owner
        set_account(&b, c, p, None, |_| {})?;
        let mut diff = StateDiff::default();
        diff.storage.insert((p.address(0)?, slot), value);
        b.write(diff, None)?;
        Ok(Value::Bool(true))
    });
    let b = branches.clone();
    reg.add("xone_simulateBranches", Cost::C3, move |c, p| {
        simulate(&b, c, p)
    });
    reg.add("xone_profileCall", Cost::C3, move |c, p| {
        profile(&debug, c, p)
    });
    Ok(())
}
