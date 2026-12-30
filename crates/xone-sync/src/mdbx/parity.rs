//! Read-only cross-layer checks of a datadir (`xone db integrity`): what the history rows and the
//! log index must say, and a segment view bounded by the committed manifest.

use std::collections::{BTreeSet, HashMap, VecDeque};

use xone_db::{
    mdbx::{Env, Rd, T},
    segments::{freeze::decode_frozen, SegDir, Segs},
    Manifest, MANIFEST_KEY,
};

use super::{be, be_u64, histidx, history, logindex, slotcs, FROZEN_KEY};

/// Rows per read transaction of a table scan, so a running node's pages are not pinned for long.
const PAGE: usize = 1024;

/// One mismatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bad {
    pub block: u64,
    pub key: Vec<u8>,
    pub detail: String,
}

/// Publishes to `segs` what `rd` committed: nothing past it is read.
pub fn publish_view<D: SegDir>(rd: &Rd<'_>, segs: &mut Segs<D>) -> Result<Manifest, String> {
    let m = rd
        .get(T::Meta, MANIFEST_KEY)
        .map_err(|e| e.to_string())?
        .and_then(|b| Manifest::decode(&b).ok())
        .ok_or("no committed segment manifest in chain.mdbx")?;
    if let Some(b) = rd.get(T::Meta, FROZEN_KEY).map_err(|e| e.to_string())? {
        segs.load_frozen(&decode_frozen(&b).ok_or("damaged frozen-chunk list")?);
    }
    segs.reload_cuts();
    segs.publish(&m);
    Ok(m)
}

/// Every row of `t`, one read transaction per page.
fn pages(
    env: &Env,
    t: T,
    mut f: impl FnMut(&Rd<'_>, &[u8], &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut at = Vec::new();
    loop {
        let rd = env.read().map_err(|e| e.to_string())?;
        let rows = rd
            .range_limit(t, &at, None, PAGE)
            .map_err(|e| format!("{}: {e}", t.name()))?;
        for (k, v) in &rows {
            f(&rd, k, v)?;
        }
        match rows.last() {
            Some((k, _)) if rows.len() == PAGE => at = [k.as_slice(), &[0]].concat(),
            _ => return Ok(()),
        }
    }
}

/// The changeset tables with the key length of each (the history table, then the change index).
fn families() -> [(T, T, T, usize); 2] {
    [
        (
            T::AccountChangeSets,
            T::AccountHistory,
            T::AccountHistIdx,
            32,
        ),
        (slotcs::TABLE, T::StorageHistory, T::StorageHistIdx, 64),
    ]
}

/// The lowest block with a changeset row: history below it was pruned.
pub fn history_floor(rd: &Rd<'_>) -> Result<Option<u64>, String> {
    let mut low = None;
    for (sets, ..) in families() {
        if let Some((k, _)) = rd.first(sets).map_err(|e| e.to_string())? {
            let n = k.get(..8).and_then(be_u64).unwrap_or(0);
            low = Some(low.map_or(n, |l: u64| l.min(n)));
        }
    }
    Ok(low)
}

/// Changeset rows against the archive history of the sampled blocks, both ways: each prior a block
/// recorded is found by the history of its key, and each history row of the block has its prior.
/// Returns the rows checked.
pub fn history(
    env: &Env,
    head: u64,
    sampled: &dyn Fn(u64) -> bool,
    bad: &mut dyn FnMut(Bad),
) -> Result<u64, String> {
    let (floor, published, archive) = {
        let rd = env.read().map_err(|e| e.to_string())?;
        (
            history_floor(&rd)?,
            histidx::published(&rd),
            history::is_archive(&rd),
        )
    };
    let Some(floor) = floor else {
        return Ok(0);
    };
    let mut checked = 0;
    let in_range = |n: u64| n >= floor && n <= head && sampled(n);
    for (sets, hist, idx, len) in families() {
        // block by block: the changeset of one block is one short range
        for n in (floor..=head).filter(|n| sampled(*n)) {
            let rd = env.read().map_err(|e| e.to_string())?;
            let rows = rd
                .prefix(sets, &be(n))
                .map_err(|e| format!("{}: {e}", sets.name()))?;
            for (k, v) in rows {
                checked += 1;
                let key = k.get(8..).unwrap_or(&[]);
                let mut fail = |detail: String| {
                    bad(Bad {
                        block: n,
                        key: key.to_vec(),
                        detail,
                    })
                };
                let value_ok = if len == 32 {
                    history::account_change(&v).map(drop)
                } else {
                    history::storage_value(&v).map(drop)
                };
                if key.len() != len {
                    fail(format!("{}: key of {} bytes", sets.name(), key.len()));
                } else if let Err(e) = value_ok {
                    fail(format!("{}: {e}", sets.name()));
                } else if !archive {
                    // only an archive indexes its changesets (the marker of the index is also
                    // written on a datadir whose index stays empty)
                } else if published {
                    let at = histidx::first_height_above(&rd, idx, key, n.saturating_sub(1))
                        .map_err(|e| format!("{}: {e}", idx.name()))?;
                    if at != Some(n) {
                        fail(format!("{} does not list the block", idx.name()));
                    }
                } else {
                    let row = rd
                        .get(hist, &[key, &be(n)[..]].concat())
                        .map_err(|e| format!("{}: {e}", hist.name()))?;
                    let same = row.as_ref().is_some_and(|h| {
                        if len == 32 {
                            *h == v
                        } else {
                            history::storage_value(h) == history::storage_value(&v)
                        }
                    });
                    if !same {
                        let what = if row.is_some() {
                            "differs from"
                        } else {
                            "is missing for"
                        };
                        fail(format!("{} row {what} the changeset", hist.name()));
                    }
                }
            }
        }
        // the other way: a history row that names a block which recorded no prior of its key
        let has_set = |rd: &Rd<'_>, n: u64, key: &[u8]| {
            rd.get(sets, &[&be(n)[..], key].concat())
                .map(|r| r.is_some())
                .map_err(|e| format!("{}: {e}", sets.name()))
        };
        if published {
            pages(env, idx, |rd, k, v| {
                let key = k.get(..len).unwrap_or(&[]);
                let Some(heights) = histidx::dec_shard(v) else {
                    bad(Bad {
                        block: 0,
                        key: k.to_vec(),
                        detail: format!("{}: shard does not decode", idx.name()),
                    });
                    return Ok(());
                };
                for n in heights.into_iter().filter(|n| in_range(*n)) {
                    checked += 1;
                    if !has_set(rd, n, key)? {
                        bad(Bad {
                            block: n,
                            key: key.to_vec(),
                            detail: format!("{} lists a block with no changeset row", idx.name()),
                        });
                    }
                }
                Ok(())
            })?;
        } else if archive {
            pages(env, hist, |rd, k, _| {
                let Some(n) = k.get(len..).and_then(be_u64) else {
                    return Ok(());
                };
                let key = k.get(..len).unwrap_or(&[]);
                if in_range(n) {
                    checked += 1;
                    if !has_set(rd, n, key)? {
                        bad(Bad {
                            block: n,
                            key: key.to_vec(),
                            detail: format!("{} row with no changeset row", hist.name()),
                        });
                    }
                }
                Ok(())
            })?;
        }
    }
    Ok(checked)
}

/// Blocks whose log keys are held while the index is scanned.
const HELD: usize = 4096;

/// The receipts of a block, `None` when they are not stored.
pub type ReceiptsOf<'a> =
    dyn FnMut(&Rd<'_>, u64) -> Result<Option<Vec<alloy_primitives::Bytes>>, String> + 'a;

/// The log index of the sampled blocks against their receipts: every log has its row or bit, and
/// every row or bit has its log. Both layouts are checked: v1 `LogIndex` rows (`key || block u64
/// BE`) and v2 `LogBitmaps` shards (`key || chunk u32 BE`). `receipts` answers `None` for a block
/// whose receipts are not stored. Returns the rows and bits checked.
pub fn log_index(
    env: &Env,
    sampled: &dyn Fn(u64) -> bool,
    receipts: &mut ReceiptsOf<'_>,
    bad: &mut dyn FnMut(Bad),
) -> Result<u64, String> {
    let (version, cov) = {
        let rd = env.read().map_err(|e| e.to_string())?;
        logindex::status(&rd).map_err(|e| e.to_string())?
    };
    let Some((from, to)) = cov else {
        return Ok(0);
    };
    let mut checked = 0;
    let mut keys_of = |rd: &Rd<'_>, n: u64| -> Result<Option<BTreeSet<Vec<u8>>>, String> {
        Ok(receipts(rd, n)?.map(|r| {
            let mut keys = Vec::new();
            logindex::keys_of(n, &r, &mut keys);
            keys.into_iter().collect()
        }))
    };
    let in_cov = |n: u64| n >= from && n <= to && sampled(n);
    if version == 2 {
        for n in (from..=to).filter(|n| sampled(*n)) {
            let rd = env.read().map_err(|e| e.to_string())?;
            for k in keys_of(&rd, n)?.into_iter().flatten() {
                checked += 1;
                let Some((prefix, block)) = split_v1(&k) else {
                    bad(Bad {
                        block: n,
                        key: k,
                        detail: "a log key of the block is malformed".into(),
                    });
                    continue;
                };
                let chunk = u32::try_from(block / logindex::CHUNK).unwrap_or(u32::MAX);
                let off = u16::try_from(block % logindex::CHUNK).unwrap_or(u16::MAX);
                let shard = [prefix, &chunk.to_be_bytes()[..]].concat();
                let row = rd.get(T::LogBitmaps, &shard).map_err(|e| e.to_string())?;
                let present = match row {
                    None => false,
                    Some(v) => match logindex::bitmap_offsets(&v) {
                        Ok(offs) => offs.contains(&off),
                        Err(e) => {
                            bad(Bad {
                                block: n,
                                key: shard,
                                detail: format!("LogBitmaps shard does not decode: {e}"),
                            });
                            continue;
                        }
                    },
                };
                if !present {
                    bad(Bad {
                        block: n,
                        key: k,
                        detail: "a log of the block has no LogBitmaps bit".into(),
                    });
                }
            }
        }
        let mut held: HashMap<u64, Option<BTreeSet<Vec<u8>>>> = HashMap::new();
        let mut order = VecDeque::new();
        pages(env, T::LogBitmaps, |rd, k, v| {
            if k == [0xff] {
                return Ok(());
            }
            let Some((prefix, chunk)) = split_shard(k) else {
                bad(Bad {
                    block: 0,
                    key: k.to_vec(),
                    detail: "LogBitmaps key is malformed".into(),
                });
                return Ok(());
            };
            let offs = match logindex::bitmap_offsets(v) {
                Ok(offs) => offs,
                Err(e) => {
                    bad(Bad {
                        block: u64::from(chunk) * logindex::CHUNK,
                        key: k.to_vec(),
                        detail: format!("LogBitmaps shard does not decode: {e}"),
                    });
                    return Ok(());
                }
            };
            let base = u64::from(chunk) * logindex::CHUNK;
            for off in offs {
                let n = base + u64::from(off);
                if !in_cov(n) {
                    continue;
                }
                checked += 1;
                if !held.contains_key(&n) {
                    if order.len() == HELD {
                        if let Some(old) = order.pop_front() {
                            held.remove(&old);
                        }
                    }
                    order.push_back(n);
                    held.insert(n, keys_of(rd, n)?);
                }
                let key = [prefix, &be(n)[..]].concat();
                if held
                    .get(&n)
                    .is_some_and(|h| h.as_ref().is_some_and(|h| !h.contains(&key)))
                {
                    bad(Bad {
                        block: n,
                        key,
                        detail: "stale LogBitmaps bit: no log of the block has this key".into(),
                    });
                }
            }
            Ok(())
        })?;
        return Ok(checked);
    }
    for n in (from..=to).filter(|n| sampled(*n)) {
        let rd = env.read().map_err(|e| e.to_string())?;
        for k in keys_of(&rd, n)?.into_iter().flatten() {
            checked += 1;
            if rd
                .get(T::LogIndex, &k)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                bad(Bad {
                    block: n,
                    key: k,
                    detail: "a log of the block has no LogIndex row".into(),
                });
            }
        }
    }
    // ponytail: rows are ordered by address, not block, so the receipts of the last HELD blocks are
    // held; a full-sample run over a long chain decodes receipts again
    let mut held: HashMap<u64, Option<BTreeSet<Vec<u8>>>> = HashMap::new();
    let mut order = VecDeque::new();
    pages(env, T::LogIndex, |rd, k, _| {
        let Some(n) = k.len().checked_sub(8).and_then(|i| be_u64(&k[i..])) else {
            bad(Bad {
                block: 0,
                key: k.to_vec(),
                detail: "LogIndex key too short".into(),
            });
            return Ok(());
        };
        if n < from || n > to || !sampled(n) {
            return Ok(());
        }
        checked += 1;
        if !held.contains_key(&n) {
            if order.len() == HELD {
                if let Some(old) = order.pop_front() {
                    held.remove(&old);
                }
            }
            order.push_back(n);
            held.insert(n, keys_of(rd, n)?);
        }
        if held
            .get(&n)
            .is_some_and(|h| h.as_ref().is_some_and(|h| !h.contains(k)))
        {
            bad(Bad {
                block: n,
                key: k.to_vec(),
                detail: "stale LogIndex row: no log of the block has this key".into(),
            });
        }
        Ok(())
    })?;
    Ok(checked)
}

/// A v1 index key as `(prefix, block)`.
fn split_v1(k: &[u8]) -> Option<(&[u8], u64)> {
    let i = k.len().checked_sub(8)?;
    let n = be_u64(&k[i..])?;
    let prefix = &k[..i];
    prefix_ok(prefix).then_some((prefix, n))
}

/// A v2 shard key as `(prefix, chunk)`.
fn split_shard(k: &[u8]) -> Option<(&[u8], u32)> {
    let i = k.len().checked_sub(4)?;
    let chunk = u32::from_be_bytes(k[i..].try_into().ok()?);
    let prefix = &k[..i];
    prefix_ok(prefix).then_some((prefix, chunk))
}

fn prefix_ok(prefix: &[u8]) -> bool {
    (prefix.len() == 21 && prefix[0] == 0) || (prefix.len() == 33 && prefix[0] == 1)
}
