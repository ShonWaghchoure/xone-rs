#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! an import run that executes and roots each block over the head plus the block whose commit is
//! in flight (`Chain::set_overlap`) ends on the same blocks, roots and head as the sequential import, on
//! an MDBX store with memory state and the real executor (Apothem 0 to 1,800, the replay vectors), and
//! none of the overlapped blocks runs again on the sequential path.

use flate2::read::GzDecoder;
use std::{io::Read, path::Path};
use xone_chainspec::Network;
use xone_consensus::verify::HeaderError;
use xone_db::segments::OsDir;
use xone_primitives::Header;
use xone_sync::{
    chain::{Chain, ChainRead},
    import::decode_block,
    mdbx::{Config, MdbxStore},
    store::{Block, Store},
    xdc::{genesis, XdcExecutor},
};

const NET: Network = Network::Apothem;

fn accept(_: &dyn ChainRead, _: &Header, _: &Header, _: u64) -> Result<(), HeaderError> {
    Ok(())
}

type Accept = fn(&dyn ChainRead, &Header, &Header, u64) -> Result<(), HeaderError>;

fn blocks() -> Vec<Block> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/replay/apothem-0-1800.jsonl.gz");
    let mut text = String::new();
    GzDecoder::new(std::fs::File::open(p).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .skip(1)
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let raw: alloy_primitives::Bytes = serde_json::from_value(v["raw"].clone()).unwrap();
            let (h, b) = decode_block(raw.as_ref()).unwrap();
            Block::new(h, b)
        })
        .collect()
}

fn chain(
    tag: &str,
    disk_state: bool,
) -> (
    Chain<MdbxStore<OsDir>, XdcExecutor, Accept>,
    std::path::PathBuf,
) {
    let dir = std::env::temp_dir().join(format!("xone-overlap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(&dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: Some(std::time::Duration::from_secs(1)),
            disk_state,
            cache_mb: if disk_state { 64 } else { 0 },
            // the disk runs keep hot storage tries across flushes; the other suites run
            // without
            trie_cache_mb: if disk_state { 16 } else { 0 },
            geometry: Default::default(),
        },
    )
    .unwrap();
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    let c = Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    );
    (c, dir)
}

#[test]
fn an_overlapped_run_ends_on_the_sequential_head_with_no_fallback() {
    overlapped_run(false);
}

/// The same on the disk state: the next block reads the committed tables behind the caches plus the
/// diff of the block in flight, and the trie rows are collected before the rows are built.
#[test]
fn an_overlapped_run_on_the_disk_state_ends_on_the_sequential_head() {
    overlapped_run(true);
}

fn overlapped_run(disk: bool) {
    let bs = blocks();
    let (seq, d1) = chain(if disk { "dseq" } else { "seq" }, disk);
    for b in bs.clone() {
        seq.insert_open(b, u64::MAX).unwrap();
        seq.flush_pipeline().unwrap();
    }
    let (ov, d2) = chain(if disk { "dov" } else { "ov" }, disk);
    ov.set_overlap(true);
    let mut it = bs.clone().into_iter();
    ov.insert_open(it.next().unwrap(), u64::MAX).unwrap();
    for b in it {
        let p = ov.prepare_open(b, u64::MAX).unwrap();
        ov.flush_pipeline().unwrap();
        ov.commit_prepared(p).unwrap();
    }
    ov.flush_pipeline().unwrap();
    let (n, r) = ov.overlap_stats();
    assert_eq!(r, 0, "no overlapped block runs again");
    // a commit that published before the next block read the head leaves that block on the sequential
    // path, so how many overlap depends on thread timing (850 of 1800 on a loaded host): some must
    assert!(n > 0, "none of {} blocks overlapped", bs.len());
    assert_eq!(seq.head(), ov.head());
    assert_eq!(seq.head().1, bs.last().unwrap().hash());
    let (a, b) = (seq.into_store(), ov.into_store());
    for blk in &bs {
        let (x, y) = (a.record(blk.hash()), b.record(blk.hash()));
        let (x, y) = (x.unwrap(), y.unwrap());
        assert_eq!(x.diff, y.diff, "block {}", blk.number());
        assert_eq!(x.receipts, y.receipts, "block {}", blk.number());
    }
    drop((a, b));
    if disk {
        // the tables an overlapped run left give the head the sequential run has, trie rows included
        // (the open checks them against the head's state root)
        let store = MdbxStore::open(
            &d2.join("chain.mdbx"),
            OsDir::open(&d2).unwrap(),
            Config {
                retention: 128,
                per_file: 1_000,
                max_chunk_bytes: 0,
                preimages: Default::default(),
                readahead: Default::default(),
                group_commit: Some(std::time::Duration::from_secs(1)),
                disk_state: true,
                cache_mb: 64,
                trie_cache_mb: 0,
                geometry: Default::default(),
            },
        )
        .unwrap();
        assert_eq!(store.head().1, bs.last().unwrap().hash());
    }
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

/// on the disk state the view of the head plus the diff of a block whose commit is in flight reads
/// what the block's own post-state reads, and roots to the block's state root, while the tables still hold
/// the head.
#[test]
fn a_disk_view_over_an_in_flight_diff_reads_and_roots_the_child() {
    use xone_state::{StateDiff, StateRead};
    let bs = blocks();
    let (a, d1) = chain("dview-a", true);
    let (b, d2) = chain("dview-b", true);
    for blk in &bs {
        a.insert_open(blk.clone(), u64::MAX).unwrap();
        a.flush_pipeline().unwrap();
    }
    let a = a.into_store();
    // the last block that changes state, and the chain `b` up to its parent
    let k = (2..=bs.len())
        .rev()
        .find(|i| {
            a.record(bs[i - 1].hash())
                .is_some_and(|r| !r.diff.accounts.is_empty())
        })
        .expect("a block that changes state");
    for blk in &bs[..k - 1] {
        b.insert_open(blk.clone(), u64::MAX).unwrap();
        b.flush_pipeline().unwrap();
    }
    let (child, parent) = (&bs[k - 1], &bs[k - 2]);
    let b = b.into_store();
    let diff = a.record(child.hash()).unwrap().diff;
    assert!(!diff.accounts.is_empty(), "the block changes state");
    assert_eq!(b.head().1, parent.hash());
    let view = b.state_with(parent.hash(), &diff).expect("a disk view");
    let own = a.state_at(child.hash()).unwrap();
    for addr in diff.accounts.keys() {
        assert_eq!(view.account(*addr), own.account(*addr), "{addr}");
    }
    for (addr, slot) in diff.storage.keys() {
        assert_eq!(view.storage(*addr, *slot), own.storage(*addr, *slot));
    }
    let side = xone_state::SideRoots(&*view);
    assert_eq!(
        side.root_with_side(&StateDiff::default()).unwrap(),
        child.header.state_root
    );
    // the tables are not touched: the head is still the parent's
    assert_eq!(b.head().1, parent.hash());
    drop((view, own));
    drop((a, b));
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

/// an RPC view of disk state ([`MdbxStore::owned_state_long`]) taken at a block still answers that
/// block's state after a later block that changes it commits to the tables.
#[test]
fn a_long_disk_view_reads_its_block_after_later_blocks_commit() {
    use xone_state::StateRead;
    let bs = blocks();
    let (a, d1) = chain("lview-a", true);
    for blk in &bs {
        a.insert_open(blk.clone(), u64::MAX).unwrap();
        a.flush_pipeline().unwrap();
    }
    let a = a.into_store();
    let k = (2..=bs.len())
        .rev()
        .find(|i| {
            a.record(bs[i - 1].hash())
                .is_some_and(|r| !r.diff.accounts.is_empty())
        })
        .expect("a block that changes state");
    let (child, parent) = (&bs[k - 1], &bs[k - 2]);
    let diff = a.record(child.hash()).unwrap().diff;
    let (b, d2) = chain("lview-b", true);
    for blk in &bs[..k - 1] {
        b.insert_open(blk.clone(), u64::MAX).unwrap();
        b.flush_pipeline().unwrap();
    }
    let view = b
        .with_store(|s| s.owned_state_long(parent.hash()))
        .expect("a disk view")
        .unwrap();
    b.insert_open(child.clone(), u64::MAX).unwrap();
    b.flush_pipeline().unwrap();
    assert_eq!(b.head().1, child.hash(), "the child committed");
    let (was, now) = (
        a.state_at(parent.hash()).unwrap(),
        a.state_at(child.hash()).unwrap(),
    );
    let mut changed = 0;
    for addr in diff.accounts.keys() {
        assert_eq!(view.account(*addr), was.account(*addr), "{addr}");
        changed += usize::from(was.account(*addr) != now.account(*addr));
    }
    assert!(changed > 0, "the child changes an account");
    assert!(!view.read_failed());
    drop((view, was, now));
    drop((b, a));
    let _ = std::fs::remove_dir_all(d1);
    let _ = std::fs::remove_dir_all(d2);
}

/// a forkchoice reports `safe`/`finalized` only once on disk. Payloads answer VALID from memory,
/// their forkchoice commits them under a deferred group commit; the durable guard syncs before the
/// report, also when the block's commit is still in flight.
#[test]
fn a_forkchoice_reports_safe_and_finalized_only_once_on_disk() {
    let bs = blocks();
    let (c, dir) = chain("fcu", false);
    for b in &bs[..20] {
        c.insert_without_set_head(b.clone(), u64::MAX).unwrap();
        assert!(
            c.is_held(b.hash()),
            "block {} answered from memory",
            b.number()
        );
        assert!(c.with_store(|s| s.record(b.hash())).is_none());
        c.adopt_hash(b.hash()).unwrap();
        assert!(!c.is_held(b.hash()));
    }
    assert_eq!(c.head().1, bs[19].hash());
    let v = c
        .first_volatile()
        .expect("the group commit deferred the commits");
    assert!(v <= 20);
    // finalized below the first volatile block: already on disk, no sync
    assert_eq!(c.ensure_durable_through(Some(v - 1)), Ok(false));
    assert_eq!(c.first_volatile(), Some(v));
    // finalized = head: synced before the report
    assert_eq!(c.ensure_durable_through(Some(20)), Ok(true));
    assert_eq!(c.first_volatile(), None);
    // FCU before the flush: the commit of block 21 is still in flight when the forkchoice asks
    c.insert_open(bs[20].clone(), u64::MAX).unwrap();
    assert_eq!(c.ensure_durable_through(Some(21)), Ok(true));
    assert_eq!(c.first_volatile(), None);
    assert_eq!(c.head().1, bs[20].hash());
    drop(c);
    // reopened, the head is the last block the guard made durable
    let store = MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(&dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: Some(std::time::Duration::from_secs(60)),
            disk_state: false,
            cache_mb: 0,
            trie_cache_mb: 0,
            geometry: Default::default(),
        },
    )
    .unwrap();
    assert_eq!(store.head().1, bs[20].hash());
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// on the disk state a block that changes a contract's slots leaves its `HashedAccounts`
/// row (and the flat cache) with the storage root of the account trie leaf, not the root before
/// the block.
#[test]
fn the_disk_state_account_row_holds_the_trie_storage_root() {
    let bs = blocks();
    let (c, dir) = chain("roots", true);
    for b in bs.clone() {
        c.insert_open(b, u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let store = c.into_store();
    let mut touched = std::collections::BTreeSet::new();
    for blk in &bs {
        if let Some(r) = store.record(blk.hash()) {
            touched.extend(r.diff.storage.keys().map(|(a, _)| *a));
        }
    }
    assert!(!touched.is_empty(), "the range changes some storage");
    let head = bs.last().unwrap();
    let view = store.state_at(head.hash()).unwrap();
    let mut want = Vec::new();
    for a in &touched {
        let Some(acc) = view.account(*a) else {
            continue;
        };
        let proof = store
            .disk_proof(head.header.state_root, *a, &[])
            .unwrap()
            .unwrap();
        assert_eq!(acc.storage_root, proof.storage_root, "account {a}");
        want.push((alloy_primitives::keccak256(a), proof.storage_root));
    }
    drop(view);
    drop(store);
    // the rows themselves, as `xone db dump` reads them
    let env = xone_db::mdbx::Env::open_read_only(&dir.join("chain.mdbx")).unwrap();
    let rd = env.read().unwrap();
    for (ha, root) in want {
        let row = rd
            .get(xone_db::mdbx::T::HashedAccounts, ha.as_slice())
            .unwrap()
            .unwrap();
        let acc = xone_sync::mdbx::codec::dec_account(&row).unwrap();
        assert_eq!(acc.storage_root, root, "row of {ha}");
    }
    drop(rd);
    drop(env);
    let _ = std::fs::remove_dir_all(dir);
}

/// an unwind puts back the account rows of a block's slot changes, so the rows below the
/// head again hold the storage roots of that block's account trie.
#[test]
fn an_unwind_restores_the_trie_storage_root_of_the_account_row() {
    use xone_sync::store::Unwound;
    let bs = blocks();
    let (c, dir) = chain("roots-unwind", true);
    for b in bs.clone() {
        c.insert_open(b, u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let mut store = c.into_store();
    // the last block that changes storage, and the block below it
    let (i, touched) = bs
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, b)| {
            let r = store.record(b.hash())?;
            let t: std::collections::BTreeSet<_> = r.diff.storage.keys().map(|(a, _)| *a).collect();
            (!t.is_empty() && i > 0).then_some((i, t))
        })
        .expect("the range changes some storage");
    let below = &bs[i - 1];
    store.unwind_to(below.number(), Unwound::Drop).unwrap();
    let view = store.state_at(below.hash()).unwrap();
    let mut checked = 0;
    for a in &touched {
        let Some(acc) = view.account(*a) else {
            continue;
        };
        let proof = store
            .disk_proof(below.header.state_root, *a, &[])
            .unwrap()
            .expect("the rows are the unwound head's");
        assert_eq!(acc.storage_root, proof.storage_root, "account {a}");
        checked += 1;
    }
    assert!(checked > 0, "no account of the block existed below it");
    drop(view);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

/// `disk_proofs_at` on the disk state gives the collapse nodes the memory state gives
/// (`StateView::collapse_nodes`) for the same keys removed, at the head and below it.
#[test]
fn disk_collapse_nodes_equal_the_memory_ones() {
    use xone_state::{trie::Gone, FlatRead};
    let bs = blocks();
    let (d, dd) = chain("collapse-d", true);
    let (m, dm) = chain("collapse-m", false);
    for b in bs.clone() {
        d.insert_open(b.clone(), u64::MAX).unwrap();
        d.flush_pipeline().unwrap();
        m.insert_open(b, u64::MAX).unwrap();
        m.flush_pipeline().unwrap();
    }
    let (d, m) = (d.into_store(), m.into_store());
    // every account and slot the last blocks changed, as if the block removed them
    let mut gone = Gone::default();
    let mut slots = std::collections::BTreeMap::<_, Vec<_>>::new();
    for blk in &bs[bs.len() - 20..] {
        let r = d.record(blk.hash()).unwrap();
        gone.accounts.extend(r.diff.accounts.keys().take(3));
        for (a, s) in r.diff.storage.keys() {
            slots.entry(*a).or_default().push(*s);
        }
    }
    gone.slots = slots.into_iter().collect();
    assert!(!gone.slots.is_empty() && !gone.accounts.is_empty());
    for blk in [&bs[bs.len() - 1], &bs[bs.len() - 40]] {
        let (n, root) = (blk.number(), blk.header.state_root);
        let (_, mut got) = d.disk_proofs_at(n, root, &[], &gone).unwrap().unwrap();
        let f = m.mem_flat_at(n, blk.hash()).unwrap();
        let view = xone_state::trie::StateView::new(
            f.hashed_accounts(),
            f.hashed_accounts()
                .flat_map(|(ha, _)| f.hashed_slots(ha).map(move |(hs, v)| (ha, hs, v))),
        );
        let mut want = view.collapse_nodes(&gone);
        for v in [&mut got, &mut want] {
            v.sort();
            v.dedup();
        }
        assert!(!want.is_empty());
        assert_eq!(got, want, "block {n}");
    }
    drop((d, m));
    let _ = std::fs::remove_dir_all(dd);
    let _ = std::fs::remove_dir_all(dm);
}

/// the `TrieNodes` rows a disk-state import writes block by block (the incremental `collect` and
/// `write_flush` path) are the rows `rebuild_parallel` gives from the same hashed state: what
/// `xone db repair-trie` compares, so a healthy disk-state datadir reports no difference.
#[test]
fn disk_state_import_rows_equal_the_rebuilt_rows() {
    use xone_db::mdbx::{Env, T};
    let bs = blocks();
    let (c, d) = chain("rows", true);
    for blk in &bs {
        c.insert_open(blk.clone(), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
    }
    let want = bs.last().unwrap().header.state_root;
    drop(c.into_store());
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&d.join("chain.mdbx"), &names).unwrap();
    let rd = env.read().unwrap();
    let stored = rd.range(T::TrieNodes, &[], None).unwrap();
    assert!(!stored.is_empty(), "the disk-state import wrote trie rows");
    let tmp = std::sync::Arc::new(Env::open(&d.join("rebuilt"), &names).unwrap());
    let w = tmp.write().unwrap();
    for t in [T::HashedAccounts, T::HashedStorages] {
        for (k, v) in rd.range(t, &[], None).unwrap() {
            w.put(t, &k, &v).unwrap();
        }
    }
    // the scratch rows are of the datadir's layout
    let schema = rd.get(T::Meta, b"schema").unwrap().unwrap();
    w.put(T::Meta, b"schema", &schema).unwrap();
    w.commit().unwrap();
    drop(rd);
    let root = xone_sync::mdbx::trierows::rebuild_parallel(&tmp, 2).unwrap();
    assert_eq!(root, want);
    let rebuilt = tmp.read().unwrap().range(T::TrieNodes, &[], None).unwrap();
    assert_eq!(stored.len(), rebuilt.len());
    assert!(
        stored == rebuilt,
        "the stored rows differ from the rebuilt rows"
    );
    drop((env, tmp));
    let _ = std::fs::remove_dir_all(d);
}

/// A proof of a block below the retained window is a typed "outside the retained state
/// window" error (an RPC client tries its next source), not a damaged datadir.
#[test]
fn a_proof_below_the_retained_window_is_outside_the_window() {
    let bs = blocks();
    let (d, dd) = chain("window-d", true);
    for b in bs.clone() {
        d.insert_open(b, u64::MAX).unwrap();
        d.flush_pipeline().unwrap();
    }
    let d = d.into_store();
    let old = &bs[bs.len() - 600];
    let e = d
        .disk_proofs_at(
            old.number(),
            old.header.state_root,
            &[],
            &Default::default(),
        )
        .unwrap_err();
    assert!(
        matches!(e, xone_sync::store::StoreError::OutsideWindow { number, .. } if number == old.number()),
        "{e}"
    );
    assert!(
        e.to_string().contains("outside the retained state window"),
        "{e}"
    );
    // inside the window the proof is served
    let near = &bs[bs.len() - 40];
    assert!(d
        .disk_proofs_at(
            near.number(),
            near.header.state_root,
            &[],
            &Default::default()
        )
        .unwrap()
        .is_some());
    drop(d);
    let _ = std::fs::remove_dir_all(dd);
}

/// Imports `bs` on the disk state the way `import_run` does with overlap: each block is prepared
/// while the block before it commits, then that commit is flushed and the prepared block handed off.
fn import_overlapped_disk_open<D: xone_db::segments::SegDir + Send + Sync + 'static>(
    c: &Chain<MdbxStore<D>, XdcExecutor, Accept>,
    bs: &[Block],
) -> Result<(), String>
where
    D::File: Sync,
{
    let mut it = bs.iter().cloned();
    if let Some(b) = it.next() {
        c.insert_open(b, u64::MAX).map_err(|e| e.to_string())?;
    }
    for b in it {
        let p = c.prepare_open(b, u64::MAX);
        c.flush_pipeline().map_err(|e| e.to_string())?;
        let p = p.map_err(|e| e.to_string())?;
        c.commit_prepared(p).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn import_overlapped_disk<D: xone_db::segments::SegDir + Send + Sync + 'static>(
    c: &Chain<MdbxStore<D>, XdcExecutor, Accept>,
    bs: &[Block],
) -> Result<(), String>
where
    D::File: Sync,
{
    import_overlapped_disk_open(c, bs)?;
    c.flush_pipeline().map_err(|e| e.to_string())
}

fn import_sequential_disk<D: xone_db::segments::SegDir + Send + Sync + 'static>(
    c: &Chain<MdbxStore<D>, XdcExecutor, Accept>,
    bs: &[Block],
) -> Result<(), String>
where
    D::File: Sync,
{
    for b in bs {
        c.insert_open(b.clone(), u64::MAX)
            .map_err(|e| e.to_string())?;
        c.flush_pipeline().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn reopen_disk(dir: &Path) -> MdbxStore<OsDir> {
    MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: Some(std::time::Duration::from_secs(1)),
            disk_state: true,
            cache_mb: 64,
            trie_cache_mb: 0,
            geometry: Default::default(),
        },
    )
    .unwrap()
}

/// On the disk state an invalid block (a body that does not match its header) whose parent is still committing is
/// refused with the error the sequential import gives, is not stored, and the next valid blocks
/// extend the same head as the sequential import.
#[test]
fn an_invalid_block_over_an_in_flight_parent_on_the_disk_state_is_refused_as_sequential() {
    let bs = blocks();
    // a block with transactions, with its last transaction dropped: its body does not match its header
    let bad_at = (900..bs.len())
        .find(|i| !bs[*i].body.transactions.is_empty())
        .unwrap();
    let mut body = bs[bad_at].body.clone();
    body.transactions.pop();
    let bad = Block::new(bs[bad_at].header.clone(), body);
    let run = |overlap: bool, tag: &str| {
        let (c, dir) = chain(tag, true);
        c.set_overlap(overlap);
        let err;
        if overlap {
            import_overlapped_disk_open(&c, &bs[..bad_at]).unwrap();
            // the parent of `bad` is in flight: prepare it before the flush
            let p = c.prepare_open(bad.clone(), u64::MAX);
            c.flush_pipeline().unwrap();
            err = match p.and_then(|p| c.commit_prepared(p)) {
                Ok(o) => panic!("invalid block accepted: {o:?}"),
                Err(e) => Some(e.to_string()),
            };
        } else {
            import_sequential_disk(&c, &bs[..bad_at]).unwrap();
            err = Some(
                c.insert_open(bad.clone(), u64::MAX)
                    .expect_err("invalid block accepted")
                    .to_string(),
            );
            c.flush_pipeline().unwrap();
        }
        let head = c.head();
        if overlap {
            import_overlapped_disk(&c, &bs[bad_at..bad_at + 50]).unwrap();
        } else {
            import_sequential_disk(&c, &bs[bad_at..bad_at + 50]).unwrap();
        }
        let end = c.head();
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
        (err, head, end)
    };
    let seq = run(false, "dbad-seq");
    let ov = run(true, "dbad-ov");
    assert!(
        seq.0.as_deref().unwrap().contains("transaction root"),
        "{:?}",
        seq.0
    );
    assert_eq!(seq.0, ov.0, "same refusal");
    assert_eq!(seq.1, ov.1, "same head after the refusal");
    assert_eq!(seq.2, ov.2, "same head after the blocks that follow");
    assert_eq!(seq.2 .0, bs[bad_at + 49].number());
}

/// On the disk state a rewind (`set_head`) and a re-import over blocks imported with overlap end
/// on the head, records and receipts of the sequential run, and a restart after the rewind opens
/// on that head with its trie rows.
#[test]
fn a_rewind_and_restart_after_an_overlapped_disk_run_match_the_sequential_run() {
    let bs = blocks();
    let back = bs[bs.len() - 40].number();
    let heads = |overlap: bool, tag: &str| {
        let (c, dir) = chain(tag, true);
        c.set_overlap(overlap);
        if overlap {
            // Leave the last block in flight so set_head flushes an active overlapped commit.
            import_overlapped_disk_open(&c, &bs).unwrap();
        } else {
            import_sequential_disk(&c, &bs).unwrap();
        }
        c.set_head(back).unwrap();
        let rewound = c.head();
        drop(c);
        // Restart on the rewound store, restore the executor context, and re-import the tail.
        let store = reopen_disk(&dir);
        assert_eq!(store.head(), rewound, "reopened head after rewind");
        let exec = XdcExecutor::restore(NET, &store).unwrap();
        let c = Chain::new(NET.spec(), store, exec, accept as Accept);
        c.set_overlap(overlap);
        if overlap {
            import_overlapped_disk(&c, &bs[bs.len() - 39..]).unwrap();
        } else {
            import_sequential_disk(&c, &bs[bs.len() - 39..]).unwrap();
        }
        let end = c.head();
        drop(c);
        // Restart again after the re-import: head must match end.
        let store = reopen_disk(&dir);
        let reopened = store.head();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        (rewound, end, reopened)
    };
    let seq = heads(false, "drew-seq");
    let ov = heads(true, "drew-ov");
    assert_eq!(seq.0, ov.0, "same head after the rewind");
    assert_eq!(seq.0 .0, back);
    assert_eq!(seq.1, ov.1, "same head after the re-import");
    assert_eq!(seq.2, ov.2, "same head after the restart");
    assert_eq!(ov.2, ov.1);
}

/// A fresh disk-state chain in a directory of its own.
fn disk_chain_in(dir: &Path) -> Chain<MdbxStore<OsDir>, XdcExecutor, Accept> {
    let mut store = MdbxStore::open(
        &dir.join("chain.mdbx"),
        OsDir::open(dir).unwrap(),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: Some(std::time::Duration::from_secs(1)),
            disk_state: true,
            cache_mb: 64,
            trie_cache_mb: 16,
            geometry: Default::default(),
        },
    )
    .unwrap();
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    )
}

/// On the disk state, while the commit of block `N` cannot write (another writer holds the
/// database's write transaction), block `N+1` is prepared over `N`: it executes on the pinned
/// snapshot of the committed tables plus `N`'s diff, and its state root is computed on a scratch
/// copy of the head trie, so the head trie holds `N`'s diff and not `N+1`'s while `N` is in flight.
#[test]
fn a_disk_block_over_a_parent_held_in_flight_reads_the_pinned_snapshot_and_leaves_the_head_trie() {
    let bs = blocks();
    let dir = tempfile::tempdir().unwrap();
    let seq_dir = tempfile::tempdir().unwrap();
    // the diffs of the sequential run, to look for them among the held diffs
    let seq = disk_chain_in(seq_dir.path());
    for b in &bs[..1200] {
        seq.insert_open(b.clone(), u64::MAX).unwrap();
        seq.flush_pipeline().unwrap();
    }
    let diffs: Vec<_> = seq.with_store(|s| {
        bs[..1200]
            .iter()
            .map(|b| s.record(b.hash()).unwrap().diff)
            .collect()
    });
    drop(seq);
    // a block that changes accounts, whose child also does, with a different diff
    let n = (1..1198)
        .find(|i| {
            !diffs[*i].accounts.is_empty()
                && !diffs[*i + 1].accounts.is_empty()
                && diffs[*i] != diffs[*i + 1]
        })
        .unwrap();

    let ov = disk_chain_in(dir.path());
    ov.set_overlap(true);
    import_overlapped_disk(&ov, &bs[..n]).unwrap();
    let env = ov.with_store(|s| s.env());
    // the database's one write transaction: the commit of block 21 waits for it
    let held = env.write().unwrap();
    ov.insert_open(bs[n].clone(), u64::MAX).unwrap();
    let pinned_before = ov.overlap_pinned();
    let p = ov.prepare_open(bs[n + 1].clone(), u64::MAX).unwrap();
    assert_eq!(
        ov.overlap_pinned(),
        pinned_before + 1,
        "block 22 was prepared on the pinned snapshot while block 21 could not commit"
    );
    assert_eq!(
        ov.head().1,
        bs[n - 1].hash(),
        "block 21 is still in flight: the head is block 20"
    );
    ov.with_store(|s| {
        assert!(
            s.head_holds_diff(&diffs[n]),
            "the head trie holds the diff of block 21, the block in flight"
        );
        assert!(
            !s.head_holds_diff(&diffs[n + 1]),
            "the head trie does not hold the diff of block 22, rooted on a scratch copy"
        );
    });
    drop(held);
    ov.flush_pipeline().unwrap();
    ov.commit_prepared(p).unwrap();
    ov.flush_pipeline().unwrap();
    import_overlapped_disk(&ov, &bs[n + 2..n + 20]).unwrap();
    assert_eq!(ov.head().1, bs[n + 19].hash());
    assert_eq!(ov.overlap_stats().1, 0, "no overlapped block runs again");
    ov.with_store(|s| {
        // older records keep no diff once they leave the retained window
        for b in &bs[n..n + 20] {
            assert_eq!(
                s.record(b.hash()).unwrap().diff,
                diffs[b.number() as usize - 1],
                "block {}",
                b.number()
            );
        }
    });
}

/// An `OsDir` whose kill point `K15` (the commit of a block) fails with an I/O error while armed.
struct FailCommit(OsDir, std::sync::Arc<std::sync::atomic::AtomicBool>);

impl xone_db::segments::SegDir for FailCommit {
    type File = <OsDir as xone_db::segments::SegDir>::File;
    fn create(&self, name: &str) -> std::io::Result<Self::File> {
        xone_db::segments::SegDir::create(&self.0, name)
    }
    fn open(&self, name: &str) -> std::io::Result<Option<Self::File>> {
        xone_db::segments::SegDir::open(&self.0, name)
    }
    fn list(&self, dir: &str) -> std::io::Result<Vec<String>> {
        xone_db::segments::SegDir::list(&self.0, dir)
    }
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        xone_db::segments::SegDir::rename(&self.0, from, to)
    }
    fn remove(&self, name: &str) -> std::io::Result<()> {
        xone_db::segments::SegDir::remove(&self.0, name)
    }
    fn sync(&self, dir: &str) -> std::io::Result<()> {
        xone_db::segments::SegDir::sync(&self.0, dir)
    }
    fn boot_id(&self) -> String {
        "test-boot".into()
    }
    fn probe(&self, point: &'static str) -> Option<xone_db::segments::Probe> {
        (point == "K15" && self.1.swap(false, std::sync::atomic::Ordering::SeqCst))
            .then_some(xone_db::segments::Probe::Io)
    }
}

fn disk_chain_failing(
    dir: &Path,
    fail: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Chain<MdbxStore<FailCommit>, XdcExecutor, Accept> {
    let mut store = MdbxStore::open(
        &dir.join("chain.mdbx"),
        FailCommit(OsDir::open(dir).unwrap(), fail.clone()),
        Config {
            retention: 128,
            per_file: 1_000,
            max_chunk_bytes: 0,
            preimages: Default::default(),
            readahead: Default::default(),
            group_commit: Some(std::time::Duration::from_secs(1)),
            disk_state: true,
            cache_mb: 64,
            trie_cache_mb: 16,
            geometry: Default::default(),
        },
    )
    .unwrap();
    let (g, flat, _) = genesis(NET).unwrap();
    store.init_anchor(g, flat).unwrap();
    Chain::new(
        NET.spec(),
        store,
        XdcExecutor::new(NET).unwrap(),
        accept as Accept,
    )
}

/// On the disk state with overlap, a commit that fails is reported at the flush, the blocks after
/// it are not published past it, and a restart opens the last published head with its trie rows;
/// the re-import from there ends on the head and records of the sequential run.
#[test]
fn a_failed_commit_on_the_disk_state_with_overlap_is_reported_and_the_restart_recovers() {
    let bs = blocks();
    let seq_dir = tempfile::tempdir().unwrap();
    let seq = disk_chain_in(seq_dir.path());
    import_sequential_disk(&seq, &bs[..60]).unwrap();
    let seq_head = seq.head();
    let seq_diffs: Vec<_> = seq.with_store(|s| {
        bs[..60]
            .iter()
            .map(|b| s.record(b.hash()).unwrap().diff)
            .collect()
    });
    drop(seq);

    let dir = tempfile::tempdir().unwrap();
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ov = disk_chain_failing(dir.path(), &fail);
    ov.set_overlap(true);
    import_overlapped_disk(&ov, &bs[..30]).unwrap();
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    // block 31's commit fails; block 32 may be prepared over it before the failure is collected
    let mut failed = ov
        .insert_open(bs[30].clone(), u64::MAX)
        .err()
        .map(|e| e.to_string());
    if failed.is_none() {
        let p = ov.prepare_open(bs[31].clone(), u64::MAX);
        failed = ov.flush_pipeline().err().map(|e| e.to_string());
        if failed.is_none() {
            failed = p.err().map(|e| e.to_string());
        }
    }
    if failed.is_none() {
        failed = ov.flush_pipeline().err().map(|e| e.to_string());
    }
    assert!(failed.is_some(), "the failed commit was not reported");
    let published = ov.head();
    assert!(
        published.0 <= 30,
        "a block whose commit failed, or one after it, was published: {published:?}"
    );
    drop(ov);

    // restart: the last published head, and the tail imported again with overlap
    let store = reopen_disk(dir.path());
    assert_eq!(store.head(), published, "restart opens the published head");
    let exec = XdcExecutor::restore(NET, &store).unwrap();
    let (c, _resumed) = Chain::open(NET.spec(), store, exec, accept as Accept).unwrap();
    c.set_overlap(true);
    let from = c.head().0 as usize;
    import_overlapped_disk(&c, &bs[from..60]).unwrap();
    assert_eq!(c.head(), seq_head);
    c.with_store(|s| {
        for (i, b) in bs[..60].iter().enumerate() {
            assert_eq!(
                s.record(b.hash()).unwrap().diff,
                seq_diffs[i],
                "block {}",
                i + 1
            );
        }
    });
}

mod common;

/// On the disk state with overlap, a side block (a sibling of the head) that arrives while the
/// head's commit is in flight is stored as a side block and leaves the head where the sequential
/// import leaves it, and the canonical blocks after it extend the same head.
#[test]
fn a_side_block_over_an_in_flight_head_on_the_disk_state_is_kept_as_sequential() {
    use xone_sync::chain::Outcome;
    let run = |overlap: bool| {
        let mut w = common::World::new(true, 1);
        for l in ["s1", "m2", "m3", "a2"] {
            w.make(l);
        }
        let spec = w.spec.clone();
        let anchor = w.blocks["s0"].block.header.clone();
        let (s1, m2, m3, a2) = (w.block("s1"), w.block("m2"), w.block("m3"), w.block("a2"));
        let exec = w.exec.clone();
        let dir = tempfile::tempdir().unwrap();
        let mut store = MdbxStore::open(
            &dir.path().join("chain.mdbx"),
            OsDir::open(dir.path()).unwrap(),
            Config {
                retention: 128,
                per_file: 1_000,
                max_chunk_bytes: 0,
                preimages: Default::default(),
                readahead: Default::default(),
                group_commit: Some(std::time::Duration::from_secs(1)),
                disk_state: true,
                cache_mb: 64,
                trie_cache_mb: 16,
                geometry: Default::default(),
            },
        )
        .unwrap();
        store
            .init_anchor(anchor, xone_state::MemFlat::default())
            .unwrap();
        let c = Chain::new(spec, store, exec, accept as Accept);
        c.set_overlap(overlap);
        c.insert_open(s1, u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
        // m2's commit is in flight when its sibling a2 arrives
        c.insert_open(m2.clone(), u64::MAX).unwrap();
        let side = if overlap {
            let p = c.prepare_open(a2.clone(), u64::MAX);
            c.flush_pipeline().unwrap();
            p.and_then(|p| c.commit_prepared(p))
        } else {
            c.flush_pipeline().unwrap();
            c.insert_open(a2.clone(), u64::MAX)
        };
        let side = side.map_err(|e| e.to_string());
        let after_side = c.head();
        let stored_side = c.with_store(|s| Store::record(s, a2.hash()).is_some());
        c.insert_open(m3.clone(), u64::MAX).unwrap();
        c.flush_pipeline().unwrap();
        let end = c.head();
        let known_side = c.insert_open(a2.clone(), u64::MAX);
        c.flush_pipeline().unwrap();
        (
            side,
            after_side,
            stored_side,
            end,
            known_side.map_err(|e| e.to_string()),
            m2.hash(),
            m3.hash(),
        )
    };
    let seq = run(false);
    let ov = run(true);
    assert_eq!(seq.0, Ok(Outcome::Side), "the sibling is a side block");
    assert_eq!(seq.1 .1, seq.5, "the side block leaves the head on m2");
    assert_eq!(seq.3 .1, seq.6);
    assert_eq!(seq.0, ov.0, "same outcome for the side block");
    assert_eq!(seq.1, ov.1, "same head after the side block");
    assert_eq!(seq.2, ov.2, "the side block is stored the same way");
    assert_eq!(seq.3, ov.3, "same head after the next canonical block");
    assert_eq!(seq.4, ov.4, "the side block again answers the same");
}
