//! `logIndex_*`: what the address/topic log index covers and the blocks it names for a filter.

use crate::{
    eth::log_blocks,
    json::q,
    server::{Cost, Ctx, Registry},
    subscriptions::LogFilter,
    types::{Params, R},
};
use serde_json::{json, Value};

pub fn register(r: &mut Registry) {
    r.add("logIndex_status", Cost::C0, status);
    r.add("logIndex_blockNumbers", Cost::C2, block_numbers);
}

/// Layout version, covered blocks, lag behind the head, and the retained blocks below the
/// coverage that the catch-up has still to index. `null` for a store without an index.
fn status(c: &Ctx, _: &Params) -> R {
    let Some(s) = c.be.chain.log_index_status() else {
        return Ok(Value::Null);
    };
    let head = c.be.chain.head().0;
    let (from, to) = s.coverage.unzip();
    Ok(json!({
        "version": q(u64::from(s.version)),
        "coveredFrom": from.map(q),
        "coveredTo": to.map(q),
        "head": q(head),
        "lag": to.map(|t| q(head.saturating_sub(t))),
        "pendingBlocks": from.map(|f| q(f.saturating_sub(s.floor))),
        "chunkSize": q(65_536),
    }))
}

/// The candidate blocks of an `eth_getLogs` filter (with its range checks and limits) within the
/// covered part of the range; `null` when the index covers none of it. A block outside
/// `coveredFrom..=coveredTo` is not judged.
fn block_numbers(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    let filter = LogFilter::parse_with(o, c.limits.log_query_limit)
        .map_err(|e| crate::types::arg_err(0, e))?;
    let (_, blocks) = log_blocks(c, o, &filter)?;
    let lo = blocks.iter().find_map(|(n, _)| *n);
    let hi = blocks.iter().rev().find_map(|(n, _)| *n);
    let hint = lo.zip(hi).and_then(|(lo, hi)| {
        c.be.chain
            .log_index_hint(lo, hi, &filter.addresses, &filter.topics)
            .map(|(cands, (cf, ct))| (cands, lo.max(cf), hi.min(ct)))
    });
    Ok(match hint {
        Some((cands, from, to)) => json!({
            "blocks": cands.into_iter().map(q).collect::<Vec<_>>(),
            "coveredFrom": q(from),
            "coveredTo": q(to),
        }),
        None => Value::Null,
    })
}
