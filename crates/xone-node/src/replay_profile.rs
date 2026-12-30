//! `xone db replay-profile`: what importing a block range costs. The caller gives a [`Core`] of a
//! scratch copy of the datadir; the range is read from it, unwound, and imported again block by
//! block with the node's own import, so the numbers are those of the node.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use xone_db::mdbx::{commit_stats, Env, TableStat, T};
use xone_sync::chain::insert::Outcome;

use crate::services::core::{now, Core};

fn stats(env: &Env) -> Result<Vec<(T, TableStat)>, String> {
    let rd = env.read().map_err(|e| e.to_string())?;
    // an older database has not every optional table
    Ok(T::ALL
        .into_iter()
        .filter_map(|t| rd.stat_in(t.name()).ok().map(|s| (t, s)))
        .collect())
}

/// Bytes this process caused to be written to storage (Linux; 0 on a RAM file system).
fn written_bytes() -> Option<u64> {
    std::fs::read_to_string("/proc/self/io")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("write_bytes: ")?.parse().ok())
}

/// The bytes of the rows that hold what the blocks changed.
fn diff_bytes(env: &Env, from: u64, to: u64) -> Result<u64, String> {
    let mut sum = 0u64;
    env.read()
        .map_err(|e| e.to_string())?
        .scan_pages(
            T::BlockDiffs,
            &from.to_be_bytes(),
            Some(&to.saturating_add(1).to_be_bytes()),
            256,
            |_, v| {
                sum += v.len() as u64;
                Ok(())
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(sum)
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1e6).round() / 1e3
}

/// Unwinds `core` to `from - 1` and imports `from..=to` again. `core` must be a copy: its state
/// is changed.
pub fn run(core: &Core, from: u64, to: u64) -> Result<Value, String> {
    let head = core.head().0;
    if from == 0 || from > to || to > head {
        return Err(format!(
            "--from must be at least 1, not above --to, and --to not above the head {head}"
        ));
    }
    // ponytail: the whole range is held in memory; unwind and import in slices if ranges grow large
    let blocks = (from..=to)
        .map(|n| {
            let h = core.hist.read();
            let hash = h.hash_at(n).ok_or(format!("block {n}: not stored"))?;
            let header = h
                .header_by_hash(hash)
                .ok_or(format!("block {n}: header not stored"))?
                .into_owned();
            drop(h);
            let body = core
                .body(n, hash)
                .ok_or(format!("block {n}: body not stored"))?;
            Ok((header, body))
        })
        .collect::<Result<Vec<_>, String>>()?;
    core.unwind_to(from - 1)
        .map_err(|e| format!("unwind to {}: {e}", from - 1))?;

    let env = core.chain.with_store(|s| s.env());
    let before = stats(&env)?;
    let written = written_bytes();
    let commits = commit_stats::get();
    let [mut recovery, mut verify, mut exec, mut trie, mut total] = [Duration::ZERO; 5];
    let (mut gas, mut txs) = (0u64, 0usize);
    for (header, body) in blocks {
        let n = header.number;
        let want = header.hash();
        gas += header.gas_used;
        txs += body.transactions.len();
        // on its own, so that the execution time holds no signature recovery
        let t = Instant::now();
        let _ = core.senders.of(&body.transactions);
        recovery += t.elapsed();
        let t = Instant::now();
        // the import checks the gas, receipts and state root of the header
        let out = core
            .import(header, body, now())
            .map_err(|e| format!("block {n}: {e}"))?;
        total += t.elapsed();
        if out != Outcome::Extended || core.head() != (n, want) {
            return Err(format!("block {n}: the import did not extend the head"));
        }
        let p = core.import_phases();
        verify += p.verify;
        trie += p.state_hash;
        exec += p.execute.saturating_sub(p.state_hash);
    }
    env.sync().map_err(|e| e.to_string())?;
    let written = written
        .zip(written_bytes())
        .map(|(a, b)| b.saturating_sub(a));
    let commit = Duration::from_nanos(commit_stats::get().1.saturating_sub(commits.1));
    let after = stats(&env)?;

    let tables: Vec<Value> = after
        .iter()
        .filter_map(|(t, a)| {
            let b = before
                .iter()
                .find(|(x, _)| x == t)
                .map_or_else(TableStat::default, |(_, s)| *s);
            let delta = |x: u64, y: u64| i128::from(x) - i128::from(y);
            let pages = [
                delta(a.branch_pages, b.branch_pages),
                delta(a.leaf_pages, b.leaf_pages),
                delta(a.overflow_pages, b.overflow_pages),
            ];
            let entries = delta(a.entries, b.entries);
            (entries != 0 || pages != [0; 3]).then(|| {
                json!({
                    "table": t.name(),
                    "entries_delta": entries as i64,
                    "branch_pages_delta": pages[0] as i64,
                    "leaf_pages_delta": pages[1] as i64,
                    "overflow_pages_delta": pages[2] as i64,
                    "bytes_delta": (pages.iter().sum::<i128>() * i128::from(a.page_size)) as i64,
                    "bytes": a.bytes(),
                })
            })
        })
        .collect();
    let logical = diff_bytes(&env, from, to)?;
    let spent = recovery + verify + exec + trie + commit;
    let written = written.filter(|w| *w > 0);
    Ok(json!({
        "from": from,
        "to": to,
        "blocks": to - from + 1,
        "transactions": txs,
        "gas": gas,
        "time_ms": {
            "sender_recovery": ms(recovery),
            "header_verification": ms(verify),
            "evm_execution": ms(exec),
            "trie_commitment": ms(trie),
            "mdbx_commit": ms(commit),
            "other": ms((total + recovery).saturating_sub(spent)),
            "total": ms(total + recovery),
        },
        "state_diff_bytes": logical,
        "written_bytes": written,
        "write_amplification": written
            .filter(|_| logical > 0)
            .map(|w| (w as f64 / logical as f64 * 100.0).round() / 100.0),
        "tables": tables,
    }))
}
