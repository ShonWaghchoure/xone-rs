//! Nethermind and Besu operator methods of the `admin` namespace. `admin` is off unless the
//! API list names it.
//!
//! - `admin_pauseBlockProcessing`, `admin_resumeBlockProcessing`, `admin_isBlockProcessingPaused`
//!   (Nethermind): a pause closes the node's import gate, so sync and block production stop as
//!   they do for a disk guard, and readiness reports `paused`. A resume reopens it and the node
//!   catches up.
//! - `admin_verifyTrie(block)` (Nethermind): the block's state root, recomputed from the flat state
//!   on a background thread (one at a time) and compared with its header; the node log has the
//!   result. It holds the store for its whole run, so it starts only while block processing is
//!   paused.
//! - `admin_exportHistory(dir, start, end)` / `admin_importHistory(dir, start, end, accumulatorFile?)`
//!   (Nethermind Era1): era1 archives written or imported by a background task, one of each kind at
//!   a time; Ethereum networks only, and an import only while the node follows no peer. The node log
//!   has the result. `end` 0 is the head (export) or no bound (import).
//! - `admin_exportEraHistory(dir, start, end)` / `admin_importEraHistory(dir, start, end, checksums?)`
//!   (Nethermind EraE): the same rules, but on XDC networks too, for pre- and post-merge `.ere` /
//!   `.erae` `noproofs` files. An export also writes `checksums_sha256.txt`. The optional fourth import argument is a
//!   sha256 list (`<sha256> <filename>` per line); when it is omitted, `checksums_sha256.txt` in
//!   the directory is used if present. Era1 and EraE share the export and import task flags, so
//!   they cannot run in parallel.
//! - `admin_prune` (Nethermind `PruningStatus`): `starting`, `alreadyRunning`, or `disabled`
//!   (archive node, memory state, or snap sync in progress). Deletes the dead trie rows of
//!   `--state.disk` while blocks are imported; history is pruned by `xone db prune`.
//! - Refused with the reason: `admin_setSolc` (deprecated in Nethermind as well), and
//!   Besu's `admin_generateLogBloomCache`, `admin_logsRemoveCache`, `admin_logsRepairCache` (this
//!   node keeps no log bloom cache files; `eth_getLogs` reads its receipts index).

use crate::{
    server::{Cost, Registry},
    types::RpcError,
};
use serde_json::{json, Value};

/// A Nethermind `int` block bound: absent or null is 0; a number or a hex quantity.
fn bound(p: &crate::types::Params, i: usize) -> Result<u64, RpcError> {
    match p.opt(i) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) if n.as_i64().is_some_and(|v| v < 0) => Err(
            RpcError::invalid_params("start and end must be non-negative"),
        ),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("start and end must be integers")),
        Some(Value::String(s)) => crate::types::parse_quantity(s),
        Some(_) => Err(RpcError::invalid_params("start and end must be integers")),
    }
}

fn refuse(r: &mut Registry, name: &'static str, why: &'static str) {
    r.add(name, Cost::C0, move |_, _| {
        Err(RpcError::server(format!("{name} is not supported: {why}")))
    });
}

/// The `name: N entries, M bytes` lines of the store's table report as JSON rows.
fn table_rows(report: &str) -> Vec<Value> {
    report
        .lines()
        .filter_map(|l| {
            let (name, rest) = l.split_once(": ")?;
            let (entries, rest) = rest.split_once(" entries, ")?;
            let bytes = rest.strip_suffix(" bytes")?;
            Some(json!({
                "name": name,
                "entries": entries.parse::<u64>().ok()?,
                "bytes": bytes.parse::<u64>().ok()?,
            }))
        })
        .collect()
}

pub fn register(r: &mut Registry) {
    // the live form of `xone db stats`: the store's tables and the frozen header count
    r.add("admin_storageStats", Cost::C1, |c, _| {
        let report = c.be.chain.chaindb_property("")?;
        Ok(json!({
            "tables": table_rows(&report),
            "frozenHeaders": c.be.chain.ancients()?,
        }))
    });
    r.add("admin_pauseBlockProcessing", Cost::C1, |c, _| {
        c.be.net
            .pause_block_processing(true)
            .map(|paused| json!(paused))
    });
    r.add("admin_resumeBlockProcessing", Cost::C1, |c, _| {
        c.be.net
            .pause_block_processing(false)
            .map(|paused| json!(!paused))
    });
    r.add("admin_isBlockProcessingPaused", Cost::C0, |c, _| {
        c.be.net.block_processing_paused().map(Value::Bool)
    });
    r.add("admin_verifyTrie", Cost::C1, |c, p| {
        let h = crate::eth::header_of(c, p.block_ref_or_latest(0)?)?.ok_or_else(|| {
            RpcError::server("Unable to find block. Unable to know state root to verify.")
        })?;
        if c.be.state.state(h.hash(), &mut |_| {}).is_err() {
            return Err(RpcError::server(
                "Unable to start verify trie. State for block missing.",
            ));
        }
        c.be.net
            .verify_trie(h.hash(), h.number, h.state_root)
            .map(Value::String)
    });
    r.add("admin_exportHistory", Cost::C1, |c, p| {
        let dir = p.str(0)?;
        let (from, to) = (bound(p, 1)?, bound(p, 2)?);
        c.be.net.export_history(dir, from, to).map(Value::String)
    });
    r.add("admin_importHistory", Cost::C1, |c, p| {
        let dir = p.str(0)?;
        let (from, to) = (bound(p, 1)?, bound(p, 2)?);
        let acc = match p.opt(3) {
            None | Some(Value::Null) => None,
            Some(_) => Some(p.str(3)?),
        };
        c.be.net
            .import_history(dir, from, to, acc)
            .map(Value::String)
    });
    r.add("admin_prune", Cost::C1, |c, _| {
        c.be.net.prune_state().map(Value::String)
    });
    r.add("admin_exportEraHistory", Cost::C1, |c, p| {
        let dir = p.str(0)?;
        let (from, to) = (bound(p, 1)?, bound(p, 2)?);
        c.be.net
            .export_era_history(dir, from, to)
            .map(Value::String)
    });
    r.add("admin_importEraHistory", Cost::C1, |c, p| {
        let dir = p.str(0)?;
        let (from, to) = (bound(p, 1)?, bound(p, 2)?);
        let sums = match p.opt(3) {
            None | Some(Value::Null) => None,
            Some(_) => Some(p.str(3)?),
        };
        c.be.net
            .import_era_history(dir, from, to, sums)
            .map(Value::String)
    });
    refuse(r, "admin_setSolc", "deprecated");
    for n in [
        "admin_generateLogBloomCache",
        "admin_logsRemoveCache",
        "admin_logsRepairCache",
    ] {
        refuse(
            r,
            n,
            "this node keeps no log bloom cache files; eth_getLogs reads its receipts index",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_report_becomes_rows() {
        let rows = table_rows(
            "mdbx\nheaders: 12 entries, 4096 bytes\nbad line\nbodies: 3 entries, 8192 bytes\n",
        );
        assert_eq!(
            rows,
            vec![
                json!({"name": "headers", "entries": 12, "bytes": 4096}),
                json!({"name": "bodies", "entries": 3, "bytes": 8192}),
            ]
        );
    }
}
