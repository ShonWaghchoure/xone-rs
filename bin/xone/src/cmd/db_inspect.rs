//! `xone db inspect-account`, `db dumptrie` and `db segments index`: read-only, no lock.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use alloy_primitives::{hex, keccak256, B256, U256};
use alloy_rlp::Decodable;
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_db::{
    mdbx::{prefix_end, Env, Rd, T},
    segments::{self as sg, freeze},
    Manifest, Segment,
};
use xone_state::{
    mpt::{Trie, ACCOUNT_PREFIX, STORAGE_PREFIX},
    pathpack, Account,
};
use xone_sync::mdbx::{coderec, trierows};

use super::db::{node_kind, open_ro};
use super::fail;

fn store_of(s: &ArgMatches) -> PathBuf {
    s.get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from)
        .join("xone")
}

fn number(s: &ArgMatches, k: &str, default: usize) -> Result<usize, String> {
    s.get_one::<String>(k)
        .map_or(Ok(default), |v| v.parse())
        .map_err(|_| format!("--{k}: not a number"))
}

/// Prints the report; exit code 1 when its `ok` is false.
fn finish(
    s: &ArgMatches,
    name: &str,
    r: Result<Value, String>,
    text: fn(&Value) -> String,
) -> ExitCode {
    match r {
        Ok(v) => {
            if s.get_flag("json") {
                println!("{v}");
            } else {
                print!("{}", text(&v));
            }
            if v["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(format!("db {name}: {e}")),
    }
}

/// An address (hashed here) or the hash of one.
fn account_hash(s: &str) -> Result<B256, String> {
    let b = hex::decode(s).map_err(|e| format!("{s}: {e}"))?;
    match b.len() {
        20 => Ok(keccak256(&b)),
        32 => Ok(B256::from_slice(&b)),
        n => Err(format!(
            "{s}: {n} bytes, want an address (20) or its hash (32)"
        )),
    }
}

fn trie_root_marker(rd: &Rd<'_>) -> Result<Option<B256>, String> {
    Ok(rd
        .get(T::Meta, trierows::TRIEROOT_KEY)
        .map_err(|e| e.to_string())?
        .and_then(|v| B256::try_from(v.as_slice()).ok()))
}

/// One account: its flat row, its slots, its code and the two roots that must agree with them.
/// `list` slots are printed; all are hashed.
pub fn inspect_account(store: &Path, hash: B256, list: usize) -> Result<Value, String> {
    let env = Arc::new(open_ro(store)?);
    let rd = env.read().map_err(|e| e.to_string())?;
    let row = rd
        .get(T::HashedAccounts, hash.as_slice())
        .map_err(|e| e.to_string())?;
    let mut problems: Vec<String> = Vec::new();
    let account = match &row {
        None => None,
        Some(v) => match Account::decode(&mut &v[..]) {
            Ok(a) => Some(a),
            Err(e) => {
                problems.push(format!("the account row does not decode: {e}"));
                None
            }
        },
    };
    // ponytail: one account's slots are held for the root and the walk; stream both for a
    // contract whose slots do not fit in memory
    let mut slots: Vec<(B256, U256)> = Vec::new();
    rd.scan_pages(
        T::HashedStorages,
        hash.as_slice(),
        prefix_end(hash.as_slice()).as_deref(),
        4096,
        |k, v| {
            match k.get(32..).map(B256::try_from) {
                Some(Ok(slot)) if v.len() <= 32 => slots.push((slot, U256::from_be_slice(v))),
                _ => problems.push(format!("malformed slot row {}", hex::encode_prefixed(k))),
            }
            Ok(())
        },
    )
    .map_err(|e| e.to_string())?;
    if row.is_none() && !slots.is_empty() {
        problems.push(format!("{} slot row(s) without an account", slots.len()));
    }
    let flat = xone_state::trie::storage_root_sorted(slots.iter().copied());
    let mut code = Value::Null;
    let mut trie = Value::Null;
    if let Some(a) = &account {
        // a datadir with a state trie keeps the storage root in the trie leaf and may leave the
        // flat row's empty
        if a.storage_root != flat && a.storage_root != xone_state::trie::storage_root_sorted([]) {
            problems.push(format!(
                "storage root of the flat slots is {flat}, the account row says {}",
                a.storage_root
            ));
        }
        if a.code_hash != keccak256([]) {
            let read = rd
                .get(T::Bytecodes, a.code_hash.as_slice())
                .map_err(|e| e.to_string())?;
            match read.map(|r| coderec::decode(&a.code_hash, &r)) {
                None => problems.push(format!("no Bytecodes row for code hash {}", a.code_hash)),
                Some(Err(e)) => problems.push(format!("code {}: {e}", a.code_hash)),
                Some(Ok(c)) if keccak256(&c) != a.code_hash => {
                    problems.push(format!("code {} does not hash to its key", a.code_hash));
                }
                Some(Ok(c)) => code = json!({"bytes": c.len()}),
            }
        }
        if let Some(state_root) = trie_root_marker(&rd)? {
            let rows: Arc<trierows::MdbxRows> = Arc::new(trierows::MdbxRows(env.clone()));
            // the account leaf, by the node hashes down from the root the rows are of
            let mut accounts = Trie::persisted(rows.clone(), vec![ACCOUNT_PREFIX], state_root);
            let leaf = accounts
                .get(hash)
                .and_then(|v| Account::decode(&mut &v[..]).ok())
                .filter(|_| !accounts.failed());
            let same = |l: &&Account| {
                (l.nonce, &l.balance, l.code_hash) == (a.nonce, &a.balance, a.code_hash)
            };
            let Some(leaf) = leaf.as_ref().filter(same) else {
                problems.push("the account trie does not hold this account row".into());
                return Ok(report(
                    hash,
                    account.as_ref(),
                    &slots,
                    flat,
                    code,
                    trie,
                    list,
                    problems,
                ));
            };
            if leaf.storage_root != flat {
                problems.push(format!(
                    "storage root of the flat slots is {flat}, the account trie says {}",
                    leaf.storage_root
                ));
            }
            // and every slot, down from the leaf's storage root
            let prefix = [&[STORAGE_PREFIX][..], hash.as_slice()].concat();
            let mut storage = Trie::persisted(rows, prefix, leaf.storage_root);
            let missing = slots
                .iter()
                .filter(|(_, v)| !v.is_zero())
                .filter(|(k, v)| storage.get(*k) != Some(alloy_rlp::encode(v)))
                .count();
            if missing > 0 || storage.failed() {
                problems.push(format!(
                    "the storage trie does not hold the flat slots ({missing} of {} wrong)",
                    slots.len()
                ));
            }
            trie = json!({"stateRoot": state_root, "walkedSlots": slots.len()});
        }
    } else if row.is_none() && slots.is_empty() {
        problems.push("no such account".into());
    }
    Ok(report(
        hash,
        account.as_ref(),
        &slots,
        flat,
        code,
        trie,
        list,
        problems,
    ))
}

#[allow(clippy::too_many_arguments, reason = "the parts of one report")]
fn report(
    hash: B256,
    account: Option<&Account>,
    slots: &[(B256, U256)],
    flat: B256,
    code: Value,
    trie: Value,
    list: usize,
    problems: Vec<String>,
) -> Value {
    json!({
        "ok": problems.is_empty(),
        "hashedAddress": hash,
        "account": account.map(|a| json!({
            "nonce": a.nonce,
            "balance": a.balance.to_u256().map_or_else(
                || format!("0x{}", alloy_primitives::hex::encode(a.balance.to_be_bytes())),
                |v| v.to_string(),
            ),
            "storageRoot": a.storage_root,
            "codeHash": a.code_hash,
        })),
        "slots": slots.len(),
        "flatStorageRoot": flat,
        "code": code,
        "trie": trie,
        "listed": slots.iter().take(list)
            .map(|(k, v)| json!({"hashedSlot": k, "value": format!("{v:#x}")}))
            .collect::<Vec<_>>(),
        "problems": problems,
    })
}

fn account_text(v: &Value) -> String {
    let mut o = format!("hashed address {}\n", v["hashedAddress"]);
    for k in ["account", "slots", "flatStorageRoot", "code", "trie"] {
        o.push_str(&format!("{k}: {}\n", v[k]));
    }
    for s in v["listed"].as_array().into_iter().flatten() {
        o.push_str(&format!("  slot {} = {}\n", s["hashedSlot"], s["value"]));
    }
    for p in v["problems"].as_array().into_iter().flatten() {
        o.push_str(&format!("PROBLEM: {}\n", p.as_str().unwrap_or_default()));
    }
    o.push_str(if v["ok"] == true { "ok\n" } else { "FAILED\n" });
    o
}

pub fn inspect_account_cmd(s: &ArgMatches) -> ExitCode {
    let r = (|| {
        let who = s
            .get_one::<String>("account")
            .ok_or("an address or hash is required")?;
        inspect_account(&store_of(s), account_hash(who)?, number(s, "slots", 0)?)
    })();
    finish(s, "inspect-account", r, account_text)
}

fn nibbles(n: &[u8]) -> String {
    n.iter()
        .filter_map(|x| char::from_digit(u32::from(*x), 16))
        .collect()
}

/// The rows of the account trie, or of one account's storage trie, down to `max_depth` nibbles.
pub fn dump_trie(
    store: &Path,
    account: Option<B256>,
    max_depth: usize,
    limit: usize,
) -> Result<Value, String> {
    let env: Env = open_ro(store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let prefix = match account {
        None => vec![ACCOUNT_PREFIX],
        Some(h) => [&[STORAGE_PREFIX][..], h.as_slice()].concat(),
    };
    let (mut nodes, mut bad, mut truncated) = (Vec::new(), 0u64, false);
    let mut from = prefix.clone();
    let end = prefix_end(&prefix);
    'pages: loop {
        let page = rd
            .range_limit(T::TrieNodes, &from, end.as_deref(), 1024)
            .map_err(|e| e.to_string())?;
        for (k, v) in &page {
            let path = pathpack::unpack_packed(k)
                .or_else(|| pathpack::unpack_legacy(k))
                .map(|(_, n)| n);
            if path.as_ref().is_some_and(|p| p.len() > max_depth) {
                continue;
            }
            if nodes.len() == limit {
                truncated = true;
                break 'pages;
            }
            let kind = node_kind(v);
            bad += u64::from(kind.is_none() || path.is_none());
            let mut row = json!({
                "path": path.as_deref().map(nibbles),
                "kind": match kind { Some((0, _)) => "leaf", Some((1, _)) => "extension", Some(_) => "branch", None => "undecodable" },
                "bytes": v.len(),
                "hash": keccak256(v),
            });
            if let Some((2, c)) = kind {
                row["children"] = json!({"hash": c[0], "inline": c[1], "empty": c[2]});
            }
            nodes.push(row);
        }
        match page.last() {
            Some((k, _)) if page.len() == 1024 => from = [k.as_slice(), &[0]].concat(),
            _ => break,
        }
    }
    Ok(json!({
        "ok": bad == 0,
        "account": account,
        "stateRoot": trie_root_marker(&rd)?,
        "nodes": nodes,
        "undecodable": bad,
        "truncated": truncated,
    }))
}

fn trie_text(v: &Value) -> String {
    let mut o = format!("state root of the rows: {}\n", v["stateRoot"]);
    for n in v["nodes"].as_array().into_iter().flatten() {
        o.push_str(&format!(
            "{:<12} {:<64} {:>5} B {}{}\n",
            n["kind"].as_str().unwrap_or_default(),
            n["path"].as_str().unwrap_or("?"),
            n["bytes"],
            n["hash"].as_str().unwrap_or_default(),
            n.get("children")
                .map_or_else(String::new, |c| format!(" {c}")),
        ));
    }
    if v["truncated"] == true {
        o.push_str("truncated at --limit\n");
    }
    o
}

pub fn dumptrie_cmd(s: &ArgMatches) -> ExitCode {
    let r = (|| {
        let account = s
            .get_one::<String>("account")
            .map(|a| account_hash(a))
            .transpose()?;
        dump_trie(
            &store_of(s),
            account,
            number(s, "max-depth", 64)?,
            number(s, "limit", 1000)?,
        )
    })();
    finish(s, "dumptrie", r, trie_text)
}

/// The frame head at `at` of `path`: (payload length, block); with `crc` the whole frame is read
/// and its CRC-32C checked.
fn frame_at(path: &Path, at: u64, size: u64, crc: bool) -> Result<(u64, u64), String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
    let mut frame = vec![0u8; 12];
    f.read_exact(&mut frame)
        .map_err(|_| "offset past the end of the file")?;
    let mut len = [0u8; 4];
    len.copy_from_slice(&frame[..4]);
    let mut block = [0u8; 8];
    block.copy_from_slice(&frame[4..12]);
    let (len, block) = (
        u64::from(u32::from_le_bytes(len)),
        u64::from_le_bytes(block),
    );
    let end = at.saturating_add(len).saturating_add(16);
    if end > size {
        return Err("the frame runs past the end of the file".into());
    }
    if crc {
        frame.resize(usize::try_from(len + 16).map_err(|e| e.to_string())?, 0);
        f.read_exact(&mut frame[12..]).map_err(|e| e.to_string())?;
        sg::next_frame(&frame).ok_or("CRC mismatch")?;
    }
    Ok((len, block))
}

/// The `SegIdx` table of the committed blocks: one row per block of each segment, offsets rising
/// inside a file and below the committed length, each pointing at the frame of its block.
pub fn segments_index(store: &Path, verify: bool) -> Result<Value, String> {
    let env = open_ro(store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let manifest = rd
        .get(T::Meta, xone_db::MANIFEST_KEY)
        .map_err(|e| e.to_string())?
        .and_then(|b| Manifest::decode(&b).ok())
        .ok_or("no committed segment manifest in chain.mdbx")?;
    let dir = sg::OsDir::open_read_only(store).map_err(|e| e.to_string())?;
    let root = dir.static_root().to_owned();
    let mut segs = sg::Segs::new(dir, sg::BLOCKS_PER_FILE);
    if let Some(b) = rd.get(T::Meta, b"frozen_xseg").map_err(|e| e.to_string())? {
        segs.load_frozen(&freeze::decode_frozen(&b).ok_or("damaged frozen-chunk list")?);
    }
    let mut out = Vec::new();
    let mut ok = true;
    for e in manifest.entries {
        let s: Segment = e.segment;
        let (mut entries, mut problems, mut bad) = (0u64, Vec::new(), 0u64);
        let mut fail = |block: u64, why: String| {
            bad += 1;
            if problems.len() < 20 {
                problems.push(json!({"block": block, "problem": why}));
            }
        };
        let key = |n: u64| [&[s.id()][..], &n.to_be_bytes()].concat();
        let mut want = e.first_block;
        // (chunk, end of its previous frame)
        let mut prev: Option<(u64, u64)> = None;
        let mut file: Option<(u64, PathBuf, u64)> = None;
        rd.scan_pages(
            T::SegIdx,
            &key(0),
            prefix_end(&[s.id()]).as_deref(),
            4096,
            |k, v| {
                let n = k
                    .get(1..)
                    .and_then(|b| b.try_into().ok())
                    .map(u64::from_be_bytes);
                let at = v.try_into().ok().map(u64::from_le_bytes);
                let (Some(n), Some(at)) = (n, at) else {
                    fail(0, format!("malformed row {}", hex::encode_prefixed(k)));
                    return Ok(());
                };
                entries += 1;
                if n < e.first_block || n > e.last_block {
                    fail(n, "entry outside the committed block range".into());
                    return Ok(());
                }
                if n != want {
                    fail(want, format!("no entry: the next one is for block {n}"));
                }
                want = n + 1;
                let chunk = segs.chunk(s, n);
                if prev.is_some_and(|(c, end)| c == chunk && at < end) {
                    fail(
                        n,
                        format!("offset {at} is inside or before the previous frame"),
                    );
                }
                if file.as_ref().is_none_or(|f| f.0 != chunk) {
                    let name = segs.file_path(s, chunk);
                    let path = root.join(name.trim_start_matches("static/"));
                    let size = std::fs::metadata(&path).map_or(0, |m| m.len());
                    file = Some((chunk, path, size));
                }
                let Some((_, path, size)) = &file else {
                    return Ok(());
                };
                match frame_at(path, at, *size, verify) {
                    Ok((len, block)) => {
                        if block != n {
                            fail(n, format!("offset {at} holds the frame of block {block}"));
                        }
                        let end = at + len + 16;
                        if chunk == segs.chunk(s, e.last_block) && end > e.len {
                            fail(
                                n,
                                format!("frame ends at {end}, past the committed {}", e.len),
                            );
                        }
                        prev = Some((chunk, end));
                    }
                    Err(why) => fail(n, format!("offset {at}: {why}")),
                }
                Ok(())
            },
        )
        .map_err(|e| e.to_string())?;
        if want <= e.last_block {
            fail(want, "no entry up to the committed head".into());
        }
        ok &= bad == 0;
        out.push(json!({
            "segment": sg::seg_dir(s).trim_start_matches("static/"),
            "firstBlock": e.first_block,
            "lastBlock": e.last_block,
            "entries": entries,
            "committedBytes": e.len,
            "bad": bad,
            "problems": problems,
        }));
    }
    Ok(json!({"ok": ok, "verified": verify, "segments": out}))
}

fn index_text(v: &Value) -> String {
    let mut o = format!(
        "{:<9} {:>12} {:>12} {:>12} {:>15} {:>6}\n",
        "segment", "first", "last", "entries", "committed", "bad"
    );
    for s in v["segments"].as_array().into_iter().flatten() {
        o.push_str(&format!(
            "{:<9} {:>12} {:>12} {:>12} {:>15} {:>6}\n",
            s["segment"].as_str().unwrap_or_default(),
            s["firstBlock"],
            s["lastBlock"],
            s["entries"],
            s["committedBytes"],
            s["bad"]
        ));
        for p in s["problems"].as_array().into_iter().flatten() {
            o.push_str(&format!("  BAD block {}: {}\n", p["block"], p["problem"]));
        }
    }
    o
}

pub fn segments_index_cmd(s: &ArgMatches) -> ExitCode {
    let r = segments_index(&store_of(s), s.get_flag("verify"));
    finish(s, "segments index", r, index_text)
}
