#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};

use alloy_primitives::B256;
use common::parts;
use tempfile::TempDir;
use xone_chainspec::{ChainSpec, Genesis};
use xone_consensus::v2::commit::Link;
use xone_db::mdbx::T;
use xone_net::eth::Block;
use xone_node::services::{
    core::{now, Core, CoreError, Opts},
    safety_file::{self, FileSafety},
};
use xone_sync::chain::Outcome;
use xone_sync::store::Store as _;

const HEAD: u64 = 64;

struct Fx {
    dir: TempDir,
    spec: ChainSpec,
    genesis: Genesis,
    blocks: Vec<Block>,
}

impl Fx {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("xone-rewind-")
            .tempdir()
            .unwrap();
        let fx = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sibling");
        let mut json = String::new();
        std::io::Read::read_to_string(
            &mut flate2::read::GzDecoder::new(
                std::fs::File::open(fx.join("genesis.json.gz")).unwrap(),
            ),
            &mut json,
        )
        .unwrap();
        let path = dir.path().join("genesis.json");
        std::fs::write(&path, json).unwrap();
        let cfg = xone_node::Config {
            override_genesis: Some(path),
            datadir: dir.path().to_owned(),
            ..xone_node::Config::default()
        };
        let (_, spec, genesis) = xone_node::datadir::prepare_chain(&cfg).unwrap();
        Self {
            dir,
            spec,
            genesis,
            blocks: common::read_vectors(&fx.join("blocks.jsonl.gz"), 65),
        }
    }

    fn store(&self) -> PathBuf {
        self.dir.path().join("xone")
    }

    fn open(&self, disk_state: bool, every: u64) -> Core {
        self.open_opts(
            every,
            Opts {
                disk_state,
                ..Opts::default()
            },
        )
        .unwrap()
    }

    fn open_opts(&self, every: u64, opts: Opts) -> Result<Core, CoreError> {
        Core::open_opts(self.spec.clone(), &self.genesis, &self.store(), every, opts)
    }

    fn import(&self, core: &Core, from: u64) -> Vec<Option<Link>> {
        self.blocks[usize::try_from(from).unwrap()..=usize::try_from(HEAD).unwrap()]
            .iter()
            .map(|b| {
                let (h, body) = parts(b);
                assert_eq!(core.import(h, body, now()).unwrap(), Outcome::Extended);
                core.chain.committed()
            })
            .collect()
    }

    fn hash(&self, n: u64) -> B256 {
        self.blocks[usize::try_from(n).unwrap()].header.hash()
    }
}

fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            out.extend(files(&e.path()));
        } else if e.path().extension().is_none_or(|x| x != "lck") {
            out.push((e.path(), std::fs::read(e.path()).unwrap()));
        }
    }
    out.sort();
    out
}

fn too_deep(e: CoreError) -> String {
    match e {
        CoreError::TooDeep(why) => why,
        e => panic!("{e:?}"),
    }
}

fn assert_nothing_above(core: &Core, n: u64) {
    core.chain.with_store(|s| {
        for t in [T::ConsensusEpoch, T::ConsensusSnapshot, T::CanonicalHeaders] {
            for (k, _) in s.reader().rows(t).unwrap() {
                assert!(k <= n, "{t:?} row of block {k} above {n}");
            }
        }
        for k in n + 1..=HEAD + 1 {
            assert!(s.side_hashes_at(k).is_empty(), "side block at {k}");
            assert_eq!(s.canonical_hash(k), None);
        }
    });
}

#[test]
fn the_default_unwind_still_stops_at_the_committed_block() {
    let f = Fx::new();
    let core = f.open(false, 0);
    let committed = f.import(&core, 1).pop().unwrap().unwrap();
    assert_eq!(committed.number, HEAD - 3);
    let why = too_deep(core.unwind_to(HEAD - 4).map(|_| ()).unwrap_err());
    assert_eq!(why, "block 60 is below the committed block 61");
    assert_eq!(core.head(), (HEAD, f.hash(HEAD)));
    assert_eq!(core.chain.committed(), Some(committed));
}

#[test]
fn the_block_committed_at_a_height_is_what_the_node_had_there() {
    let f = Fx::new();
    let core = f.open(false, 0);
    let at = f.import(&core, 1);
    for (n, want) in (1..=HEAD).zip(at) {
        assert_eq!(core.chain.committed_at(n).unwrap(), want, "block {n}");
    }
}

#[test]
fn a_rewind_below_the_committed_block_reopens_consistent_and_imports_again() {
    for disk in [false, true] {
        for every in [0, 7] {
            for to in [31, 45, 57, 60] {
                let f = Fx::new();
                let core = f.open(disk, every);
                let at = f.import(&core, 1);
                let want = at[usize::try_from(to).unwrap() - 1];
                let old = core.chain.committed();
                let td = core.td(to, f.hash(to));
                let (h, body) = parts(&f.blocks[65]);
                assert_eq!(core.import(h, body, now()).unwrap(), Outcome::Side);
                core.chain
                    .with_store_mut(|s| s.put_engine_tags(Some(f.hash(HEAD)), Some(f.hash(20))))
                    .unwrap();
                drop(core);

                let r = f.open(disk, every).rewind_below_committed(to).unwrap();
                assert_eq!(r.old_head, (HEAD, f.hash(HEAD)));
                assert_eq!(r.head, (to, f.hash(to)));
                assert_eq!((r.old_committed, r.committed), (old, want));

                let core = f.open(disk, every);
                assert_eq!(core.head(), (to, f.hash(to)), "{disk} {every}");
                assert_eq!(core.chain.committed(), want);
                assert!(want.is_none_or(|c| c.number <= to));
                assert_eq!(core.td(to, f.hash(to)), td);
                assert_eq!(
                    core.chain.with_store(|s| s.engine_tags()),
                    (None, Some(f.hash(20)))
                );
                assert_nothing_above(&core, to);
                assert_eq!(f.import(&core, to + 1), at[usize::try_from(to).unwrap()..]);
                assert_eq!(core.head(), (HEAD, f.hash(HEAD)));
                drop(core);
                assert_eq!(f.open(disk, every).head(), (HEAD, f.hash(HEAD)));
            }
        }
    }
}

#[test]
fn a_target_below_the_v2_switch_is_refused_and_the_named_lowest_block_is_reachable() {
    let f = Fx::new();
    let core = f.open(false, 0);
    f.import(&core, 1);
    drop(core);
    let why = too_deep(f.open(false, 0).rewind_below_committed(29).unwrap_err());
    assert!(why.contains("V2 switch block 30"), "{why}");
    assert!(
        why.contains("the lowest block this datadir can be rewound to is 30"),
        "{why}"
    );
    let core = f.open(false, 0);
    assert_eq!(core.head().0, HEAD);
    let r = core.rewind_below_committed(30).unwrap();
    assert_eq!((r.head.0, r.committed), (30, None));
    let core = f.open(false, 0);
    assert_eq!((core.head().0, core.chain.committed()), (30, None));
    f.import(&core, 31);
}

#[test]
fn a_target_at_or_above_the_head_is_refused() {
    for to in [HEAD, HEAD + 1] {
        let f = Fx::new();
        let core = f.open(false, 0);
        f.import(&core, 1);
        let why = too_deep(core.rewind_below_committed(to).unwrap_err());
        assert!(why.contains("not below the head 64"), "{why}");
        assert_eq!(f.open(false, 0).head().0, HEAD);
    }
}

#[test]
fn a_pruned_target_changes_nothing_and_names_the_lowest_reachable_block() {
    for disk in [false, true] {
        let f = Fx::new();
        let opts = || Opts {
            disk_state: disk,
            retention: 10,
            ..Opts::default()
        };
        let core = f.open_opts(5, opts()).unwrap();
        f.import(&core, 1);
        drop(core);
        drop(f.open_opts(5, opts()).unwrap());
        let before = files(&f.store());
        let core = f.open_opts(5, opts()).unwrap();
        let opened = files(&f.store());
        let why = too_deep(core.rewind_below_committed(45).unwrap_err());
        assert!(why.contains("state"), "{why}");
        assert!(why.contains("nothing was changed"), "{why}");
        let after = files(&f.store());
        for ((path, a), (_, b)) in opened.iter().zip(&after) {
            assert!(a == b, "{} changed", path.display());
        }
        assert_eq!(opened.len(), after.len());
        assert_eq!(before.len(), after.len());
        let low: u64 = why
            .split("rewound to is ")
            .nth(1)
            .and_then(|s| s.split(';').next())
            .unwrap()
            .parse()
            .unwrap();
        assert!((46..61).contains(&low), "{why}");
        let core = f.open_opts(5, opts()).unwrap();
        assert_eq!(core.head(), (HEAD, f.hash(HEAD)));
        assert_eq!(core.rewind_below_committed(low).unwrap().head.0, low);
        let core = f.open_opts(5, opts()).unwrap();
        assert_eq!(core.head(), (low, f.hash(low)));
        f.import(&core, low + 1);
    }
}

#[test]
fn pruned_bodies_refuse_a_target_whose_epoch_rules_read_them() {
    let f = Fx::new();
    let core = f.open(false, 5);
    f.import(&core, 1);
    core.chain
        .with_store_mut(|s| {
            s.set_prune_budget(None);
            s.prune(0, 50)
        })
        .unwrap();
    core.checkpoint().unwrap();
    let head = core.head();
    for to in [49, 45] {
        assert!(core
            .check_rewind(to)
            .unwrap_err()
            .contains("below block 50"));
    }
    let why = too_deep(core.rewind_below_committed(45).unwrap_err());
    assert!(why.contains("bodies below block 50 are pruned"), "{why}");
    assert_eq!(f.open(false, 5).head(), head);
}

#[test]
fn the_signing_safety_record_is_left_byte_identical() {
    use xone_consensus::{
        unit::{SafetyUnit, Sealer as _},
        v2::safety::{Intent, Refusal},
    };
    let f = Fx::new();
    let core = f.open(false, 0);
    f.import(&core, 1);
    drop(core);
    let dir = safety_file::dir(f.dir.path());
    let open = || {
        let key = xone_signer::LocalSigner::from_dev_seed("rewind").unwrap();
        SafetyUnit::open_or_init(FileSafety::open(&dir).unwrap(), key, 0).unwrap()
    };
    open()
        .sign(Intent::vote(500, B256::repeat_byte(1), 499, true))
        .unwrap();
    let before = files(&dir);
    f.open(false, 0).rewind_below_committed(45).unwrap();
    assert_eq!(files(&dir), before);
    let held = safety_file::held_records(f.dir.path());
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].highest_voted_round, 500);
    let again = open()
        .sign(Intent::vote(500, B256::repeat_byte(2), 499, true))
        .unwrap_err();
    assert!(
        matches!(
            again,
            xone_consensus::unit::UnitError::Refused(Refusal::Conflict { round: 500, .. })
        ),
        "{again:?}"
    );
}

#[test]
fn a_crash_around_the_commit_leaves_the_old_head_or_the_whole_rewind() {
    for disk in [false, true] {
        let f = Fx::new();
        let core = f.open(disk, 7);
        let at = f.import(&core, 1);
        drop(core);
        let segs = f.store().join("static");
        let long = files(&segs);
        f.open(disk, 7).rewind_below_committed(45).unwrap();
        let ckpt = f.store().join("state/ckpt-00000045.bin");
        let extra = std::fs::read(&ckpt).unwrap();
        for (path, bytes) in &long {
            std::fs::write(path, bytes).unwrap();
        }
        let core = f.open(disk, 7);
        assert_eq!(core.head(), (45, f.hash(45)));
        assert_eq!(core.chain.committed(), at[44]);
        assert_nothing_above(&core, 45);
        f.import(&core, 46);
        drop(core);

        std::fs::write(&ckpt, &extra).unwrap();
        let core = f.open(disk, 7);
        assert_eq!(core.head(), (HEAD, f.hash(HEAD)));
        assert_eq!(core.chain.committed(), at[63]);
    }
}

#[cfg(feature = "pq-devnet")]
#[test]
fn sidecar_files_survive_a_rewind_and_the_next_start_drops_those_far_above_the_head() {
    use alloy_primitives::Bytes;
    use xone_net::pq_sidecar::SidecarChunk;
    use xone_node::services::pq_gossip::NodePqGossip;
    for archive in [false, true] {
        let f = Fx::new();
        let core = f.open(false, 0);
        f.import(&core, 1);
        drop(core);
        let epoch = f.spec.xdpos.epoch;
        let dir = f.dir.path().join("pq-sidecars");
        let start = || {
            let mut pq = NodePqGossip::new_with_archive(0, epoch, archive);
            pq.set_archive_dir(&dir);
            pq
        };
        let far = B256::repeat_byte(9);
        let held = [
            (20 / epoch, f.hash(20)),
            (31 / epoch, f.hash(31)),
            (HEAD / epoch, f.hash(HEAD)),
            (9, far),
        ];
        let mut pq = start();
        for (epoch, block_hash) in held {
            pq.gossip_mut()
                .sidecars_mut()
                .insert(SidecarChunk {
                    epoch,
                    block_hash,
                    scheme_id: 1,
                    chunk_index: 0,
                    chunk_count: 1,
                    payload: Bytes::copy_from_slice(block_hash.as_slice()),
                })
                .unwrap();
        }
        drop(pq);
        let before = files(&dir);
        assert_eq!(before.len(), held.len());

        f.open(false, 0).rewind_below_committed(31).unwrap();
        assert_eq!(files(&dir), before);

        let mut pq = start();
        pq.on_head(31);
        for (epoch, hash) in held {
            let got = pq.gossip().sidecars().get(epoch, hash);
            let want = archive || hash != far;
            assert_eq!(got.is_some(), want, "epoch {epoch} archive {archive}");
        }
        let left = held.len() - usize::from(!archive);
        assert_eq!(files(&dir).len(), left);
        f.import(&f.open(false, 0), 32);
    }
}

#[cfg(feature = "pq-devnet")]
#[test]
fn a_target_whose_epoch_has_no_post_quantum_keys_is_refused() {
    use xone_node::services::hist::{PqGap, PqStore};
    let mut f = Fx::new();
    let opts = || Opts {
        disk_state: true,
        retention: 10,
        ..Opts::default()
    };
    let core = f.open_opts(5, opts()).unwrap();
    f.import(&core, 1);
    drop(core);
    f.spec.set_pq_devnet(true);
    f.spec.pq_consensus_block = xone_chainspec::ForkBlock::At(60);

    let why = too_deep(
        f.open_opts(5, opts())
            .unwrap()
            .rewind_below_committed(58)
            .unwrap_err(),
    );
    assert!(
        why.contains("post-quantum keys of its epoch are not held: gap block 50"),
        "{why}"
    );
    assert_eq!(f.open_opts(5, opts()).unwrap().head(), (HEAD, f.hash(HEAD)));

    let mut keys = PqStore {
        dir: Some(f.store().join("pq-keys")),
        ..PqStore::default()
    };
    keys.put(
        50,
        PqGap {
            member: None,
            hash: f.hash(50),
            seal: Default::default(),
            vote: Default::default(),
            timeout: Default::default(),
        },
    )
    .unwrap();
    let r = f
        .open_opts(5, opts())
        .unwrap()
        .rewind_below_committed(58)
        .unwrap();
    assert_eq!(r.head, (58, f.hash(58)));
    assert_eq!(f.open_opts(5, opts()).unwrap().head(), r.head);
}
