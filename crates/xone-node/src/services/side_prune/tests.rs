#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::super::{
    core::{now, Core},
    producer::Relay,
};
use super::*;
use alloy_primitives::Bytes;
use std::path::Path;
use xone_builder::producer::{gaslimit, seal_v2};
use xone_consensus::{
    v2::{cert::vote_digest, epoch_switch},
    verify::{Body, Context},
};
use xone_db::mdbx::T;
use xone_net::{eth::BftMessage, peers::Peers, rlpx::PeerId};
use xone_primitives::{BlockInfo, Domain, Header, QuorumCert, Signer, Vote};
use xone_signer::local_keystore::LocalSigner;
use xone_sync::{
    chain::{
        insert::Outcome,
        side_prune::{SIDES_PER_HEIGHT, SIDE_SERVE_DEPTH},
        ChainRead,
    },
    store::{Record, Store},
};

pub(in crate::services) struct Net {
    dir: tempfile::TempDir,
    keys: Vec<LocalSigner>,
    spec: xone_chainspec::ChainSpec,
    genesis: xone_chainspec::Genesis,
}

impl Net {
    pub(in crate::services) fn new(masternodes: usize) -> Self {
        let keys: Vec<LocalSigner> = (0..masternodes)
            .map(|i| LocalSigner::from_dev_seed(&format!("side-{i}")).unwrap())
            .collect();
        let set: Vec<Address> = keys.iter().map(LocalSigner::address).collect();
        let (genesis, table) =
            crate::dev::chain_with_v2(&set, 2, crate::dev::CHAIN_ID, crate::dev::Upgrades::Devnet)
                .unwrap();
        Self {
            dir: tempfile::tempdir().unwrap(),
            keys,
            spec: xone_chainspec::load_custom(&table).unwrap(),
            genesis: xone_chainspec::Genesis::from_json(&genesis).unwrap(),
        }
    }

    pub(in crate::services) fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("xone")
    }

    pub(in crate::services) fn open_at(&self, dir: &Path) -> Core {
        Core::open(self.spec.clone(), &self.genesis, dir, 0).unwrap()
    }

    pub(in crate::services) fn open(&self) -> Core {
        self.open_at(&self.path())
    }

    fn info(h: &Header) -> BlockInfo {
        BlockInfo {
            hash: h.hash(),
            round: if h.number == 0 {
                0
            } else {
                h.v2_or_v3_round().unwrap()
            },
            number: h.number,
        }
    }

    pub(in crate::services) fn leader(&self, core: &Core, round: u64) -> &LocalSigner {
        let epoch = self.spec.xdpos.epoch;
        let genesis = core.hist.read().header_at(0).unwrap().into_owned();
        let list = xone_consensus::v1::checkpoint::masternodes_of(&genesis.extra_data).unwrap();
        let at = usize::try_from(round % epoch).unwrap() % list.len();
        self.keys.iter().find(|k| k.address() == list[at]).unwrap()
    }

    fn relay(&self, core: &Core) -> Relay {
        let peers = Peers::new(
            xone_net::peers::Config::new("side", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        Relay::new(&core.spec, peers).unwrap()
    }

    fn vote(&self, by: usize, h: &Header) -> BftMessage {
        let info = Self::info(h);
        let signature = self.keys[by]
            .sign(Domain::VoteV2, &vote_digest(&info, 0))
            .unwrap()
            .bytes;
        BftMessage::Vote(Vote {
            proposed_block_info: info,
            signature,
            gap_number: 0,
        })
    }

    pub(in crate::services) fn child(
        &self,
        core: &Core,
        parent: &Header,
        round: u64,
        salt: u64,
    ) -> Header {
        let info = Self::info(parent);
        let digest = vote_digest(&info, 0);
        let qc = QuorumCert {
            proposed_block_info: info,
            signatures: if parent.number == 0 {
                Vec::new()
            } else {
                self.keys
                    .iter()
                    .map(|k| k.sign(Domain::VoteV2, &digest).unwrap().bytes)
                    .collect::<Vec<Bytes>>()
            },
            gap_number: 0,
        };
        let number = parent.number + 1;
        let leader = self.leader(core, round);
        let skel = |switch| {
            seal_v2::prepare(&seal_v2::Prepare {
                parent,
                round,
                qc: &qc,
                me: leader.address(),
                gas_limit: parent.gas_limit,
                base_fee: gaslimit::base_fee(&self.spec, number),
                time: parent.timestamp + 2 + salt,
                switch,
            })
            .unwrap()
        };
        let mut h = skel(None);
        if epoch_switch::of_header_spec(&self.spec, &h).unwrap().0 {
            let hist = core.hist.read();
            let Context::V2(c) = hist.context(&h, parent, None).unwrap() else {
                unreachable!()
            };
            h = skel(Some((c.masternodes.clone(), c.penalties.clone())));
        }
        h.state_root = parent.state_root;
        h.tx_root = alloy_trie::EMPTY_ROOT_HASH;
        h.receipt_root = alloy_trie::EMPTY_ROOT_HASH;
        let bind = self
            .spec
            .xdpos
            .v2
            .as_ref()
            .is_some_and(|v| v.is_bal_seal(number));
        h.validator = leader
            .sign(Domain::SealV2, &h.v2_sig_hash_with(bind))
            .unwrap()
            .bytes;
        h
    }
}

pub(in crate::services) fn head(core: &Core) -> Header {
    core.hist.read().tip().header.clone()
}

pub(in crate::services) fn extend(net: &Net, core: &Core, round: u64) -> Header {
    let h = net.child(core, &head(core), round, 0);
    assert_eq!(
        core.import(h.clone(), Body::default(), now()).unwrap(),
        Outcome::Extended
    );
    h
}

pub(in crate::services) fn side(
    net: &Net,
    core: &Core,
    parent: &Header,
    round: u64,
    salt: u64,
) -> Header {
    let h = net.child(core, parent, round, salt);
    assert_eq!(
        core.import(h.clone(), Body::default(), now()).unwrap(),
        Outcome::Side
    );
    h
}

pub(in crate::services) fn held(core: &Core) -> (usize, usize) {
    core.chain.with_store(|s| {
        let rows = s
            .table_stats()
            .unwrap()
            .into_iter()
            .find(|(n, _, _)| *n == T::SideBlocks.name())
            .unwrap()
            .1;
        (s.side_count(), usize::try_from(rows).unwrap())
    })
}

pub(in crate::services) fn known(core: &Core, hash: B256) -> bool {
    core.chain.reader().header(hash).is_some()
}

#[test]
fn siblings_over_many_heights_stay_within_the_limit() {
    const HEIGHTS: u64 = 160;
    let net = Net::new(2);
    let core = net.open();
    for n in 1..=HEIGHTS {
        let parent = head(&core);
        extend(&net, &core, n);
        for k in 1..=3 {
            side(&net, &core, &parent, n + k, 0);
        }
    }
    let committed = core.chain.committed().unwrap().number;
    assert!(committed + 3 >= HEIGHTS, "committed {committed}");
    let (memory, rows) = held(&core);
    eprintln!("{HEIGHTS} heights, 3 siblings each: {memory} in memory, {rows} rows");
    assert_eq!(memory, rows);
    assert!(memory <= 3 * 68, "{memory} side blocks are kept");
    let lowest = core.chain.with_store(|s| {
        let kept = s.sides();
        kept.iter().map(|(_, h, _)| h.number).min()
    });
    assert_eq!(lowest, Some(committed - SIDE_SERVE_DEPTH + 1));
}

fn record(core: &Core, h: &Header) -> Record {
    core.chain.record_any(h.hash()).unwrap()
}

#[test]
fn an_old_datadir_loses_its_side_blocks_at_start_in_bounded_steps() {
    const BLOCKS: u64 = 100;
    let net = Net::new(2);
    let core = net.open();
    let mut recs = Vec::new();
    for n in 1..=BLOCKS {
        let parent = head(&core);
        extend(&net, &core, n);
        recs.push(record(&core, &side(&net, &core, &parent, n + 1, 0)));
    }
    let template = recs[0].clone();
    let fill = |core: &Core, salt: usize, count: usize| {
        let old = (0..count).map(|k| {
            let mut r = template.clone();
            let mut h = r.block.header.clone();
            h.timestamp += 1000 + u64::try_from(salt + k).unwrap();
            r.block = xone_sync::store::Block::new(h, Body::default());
            r
        });
        core.chain.with_store_mut(|s| {
            s.set_batch(None);
            for r in recs.iter().cloned().chain(old) {
                s.put_side(&r).unwrap();
            }
        });
        held(core).0
    };
    let before = fill(&core, 0, START_STEPS * SIDE_PRUNE_STEP + 200);
    let gone = core.prune_sides_at_start().unwrap();
    assert!((1000..=START_STEPS * SIDE_PRUNE_STEP).contains(&gone));
    let left = before - gone;
    assert_eq!(held(&core), (left, left));
    extend(&net, &core, BLOCKS + 1);
    assert_eq!(held(&core).0, left - SIDE_PRUNE_STEP);

    let before = fill(&core, 10_000, 8000);
    let replayed = usize::try_from(core.head().0 - SIDE_SERVE_DEPTH).unwrap() * SIDE_PRUNE_STEP;
    drop(core);
    let core = net.open();
    let (memory, rows) = held(&core);
    assert_eq!(memory, rows);
    eprintln!("start: {before} rows before, {memory} after");
    assert!((1000..=START_STEPS * SIDE_PRUNE_STEP).contains(&(before - memory - replayed)));
    let mut round = BLOCKS + 2;
    while held(&core).0 > 70 {
        extend(&net, &core, round);
        round += 1;
        assert!(round < 200, "the rest does not go with the imports");
    }
    drop(core);
    let core = net.open();
    let committed = core.chain.committed().unwrap().number;
    for r in &recs {
        let h = &r.block.header;
        assert_eq!(
            known(&core, h.hash()),
            h.number > committed - SIDE_SERVE_DEPTH
        );
    }
    assert!(!known(&core, recs[0].block.hash()));
}

#[test]
fn a_flood_on_a_halted_chain_is_bounded_and_the_voted_block_stays() {
    let net = Net::new(4);
    let core = net.open();
    for n in 1..=4 {
        extend(&net, &core, n);
    }
    let parent = core.hist.read().header_at(3).unwrap().into_owned();
    let voted = side(&net, &core, &parent, 5, 0);
    let honest: Vec<Header> = (6..=8).map(|r| side(&net, &core, &parent, r, 0)).collect();
    let mut last = voted.clone();
    for k in 1..=140 {
        last = side(&net, &core, &parent, 5 + 4 * k, 0);
    }
    assert_eq!(held(&core).0, 144, "nothing goes before the votes are read");
    core.take_siblings();

    let mut relay = net.relay(&core);
    let from = PeerId::repeat_byte(7);
    assert!(relay.handle(&core, from, &net.vote(1, &voted)));
    for k in 141..=160 {
        last = side(&net, &core, &parent, 5 + 4 * k, 0);
        let (memory, rows) = held(&core);
        assert_eq!((memory, rows), (SIDES_PER_HEIGHT, SIDES_PER_HEIGHT));
    }
    for h in honest.iter().chain([&voted, &last]) {
        assert!(
            known(&core, h.hash()),
            "round {}",
            h.v2_or_v3_round().unwrap()
        );
        assert!(core.chain.record_any(h.hash()).is_some());
    }
    let mut newest = voted.clone();
    for salt in 1..=140 {
        newest = side(&net, &core, &parent, 7, salt);
    }
    assert_eq!(held(&core).0, SIDES_PER_HEIGHT);
    assert!(known(&core, voted.hash()));
    assert!(honest
        .iter()
        .all(|h| h.v2_or_v3_round().unwrap() == 7 || known(&core, h.hash())));

    assert_eq!(core.chain.committed().unwrap().number, 1);
    let dropped = core.adopt_sibling(newest.hash(), now());
    assert_eq!(dropped.unwrap().len(), 1);
}

fn flood(net: &Net, core: &Core, parent: &Header, from: u64) -> Header {
    let rounds = (from..).step_by(4).take(150);
    let last = rounds
        .map(|r| side(net, core, parent, r, 0))
        .last()
        .unwrap();
    assert_eq!(held(core).0, SIDES_PER_HEIGHT);
    last
}

fn halted(net: &Net) -> (Core, Header, Relay) {
    let core = net.open();
    for n in 1..=4 {
        extend(net, &core, n);
    }
    let parent = core.hist.read().header_at(3).unwrap().into_owned();
    let relay = net.relay(&core);
    (core, parent, relay)
}

#[test]
fn the_newest_vote_of_a_masternode_holds_its_block() {
    let net = Net::new(4);
    let (core, parent, mut relay) = halted(&net);
    let older = side(&net, &core, &parent, 5, 0);
    let newer = side(&net, &core, &parent, 9, 0);
    core.take_siblings();
    let from = PeerId::repeat_byte(7);
    assert!(relay.handle(&core, from, &net.vote(1, &newer)));
    assert!(relay.handle(&core, from, &net.vote(1, &older)));
    flood(&net, &core, &parent, 13);
    assert!(known(&core, newer.hash()));
    assert!(!known(&core, older.hash()));
}

#[test]
fn the_block_of_the_highest_certificate_stays_without_a_vote() {
    let net = Net::new(4);
    let (core, parent, mut relay) = halted(&net);
    let certified = side(&net, &core, &parent, 5, 0);
    let voted = side(&net, &core, &parent, 6, 0);
    core.take_siblings();
    assert!(relay.handle(&core, PeerId::repeat_byte(7), &net.vote(1, &voted)));
    let parent_qc = core.hist.read().header_at(3).unwrap().hash();
    let known_qc = core.sides_named.0.lock().unwrap().qc;
    assert_eq!(known_qc, Some(parent_qc));
    core.sides_named.0.lock().unwrap().qc = Some(certified.hash());
    flood(&net, &core, &parent, 9);
    assert!(known(&core, certified.hash()));
}

#[test]
fn a_block_that_waits_for_our_vote_or_was_just_stored_stays() {
    let net = Net::new(4);
    let (core, parent, mut relay) = halted(&net);
    let voted = side(&net, &core, &parent, 6, 0);
    assert!(relay.handle(&core, PeerId::repeat_byte(7), &net.vote(1, &voted)));
    flood(&net, &core, &parent, 9);
    core.take_siblings();
    let waiting: Vec<Header> = (1..=16)
        .map(|salt| side(&net, &core, &parent, 5, salt))
        .collect();
    let stored = side(&net, &core, &parent, 5, 17);
    assert!(known(&core, stored.hash()));
    side(&net, &core, &parent, 701, 0);
    assert!(!known(&core, stored.hash()));
    assert!(waiting.iter().all(|h| known(&core, h.hash())));
}

#[test]
fn a_reorg_to_a_kept_side_block_and_an_unwind_work_after_pruning() {
    let net = Net::new(2);
    let core = net.open();
    let mut sides = Vec::new();
    for n in 1..=90 {
        let parent = head(&core);
        extend(&net, &core, n);
        sides.push(side(&net, &core, &parent, n + 1, 0));
    }
    let committed = core.chain.committed().unwrap().number;
    let first = sides[0].hash();
    assert!(!known(&core, first));
    assert!(core.chain.record_any(first).is_none());
    assert!(!core.engine_has_block(first));
    assert!(core.hist.side_header(first).is_none());
    assert!(!core.hist.side_was_pruned(first));

    let tip = sides.last().unwrap().clone();
    let next = net.child(&core, &tip, 92, 0);
    let branch = vec![
        (tip.clone(), Body::default()),
        (next.clone(), Body::default()),
    ];
    assert_eq!(core.adopt(branch, now()).unwrap(), (1, 2));
    assert_eq!(core.head(), (91, next.hash()));
    assert!(core.unwind_to(committed - 1).is_err());
    core.unwind_to(committed).unwrap();
    assert!(known(&core, sides[88].hash()));
    drop(core);
    let core = net.open();
    assert_eq!(core.head().0, committed);
    for r in 100..103 {
        extend(&net, &core, r);
    }
}

#[test]
fn an_ethereum_chain_is_not_pruned_here() {
    let net = Net::new(2);
    let mut core = net.open();
    let parent = head(&core);
    extend(&net, &core, 1);
    let rec = record(&core, &side(&net, &core, &parent, 2, 0));
    for n in 2..=80 {
        extend(&net, &core, n);
    }
    core.chain.with_store_mut(|s| s.put_side(&rec)).unwrap();
    core.spec.ethereum_rules = true;
    assert_eq!(core.prune_sides(None, true).unwrap(), Some(0));
    assert_eq!(held(&core).0, 1);
    core.spec.ethereum_rules = false;
    assert_eq!(core.prune_sides(None, true).unwrap(), Some(1));
    assert_eq!(held(&core), (0, 0));
}

#[path = "read_fault_tests.rs"]
mod read_faults;

fn orphan_then_branch(wide: bool, restarts: usize, disk: bool) {
    let mut net = Net::new(2);
    if wide {
        let mut be = [0u8; 33];
        be[0] = 1;
        net.genesis
            .alloc
            .entry(Address::repeat_byte(0xAA))
            .or_default()
            .balance = xone_primitives::WideBalance::from_be_bytes(&be);
        net.spec.genesis_hash = net.genesis.hash(&net.spec).unwrap();
        net.spec.genesis_state_root = net.genesis.state_root();
    }
    let open = || {
        Core::open_full(
            net.spec.clone(),
            &net.genesis,
            &net.path(),
            0,
            false,
            false,
            disk,
        )
        .unwrap()
    };
    let mut core = open();
    for r in 1..=3 {
        extend(&net, &core, r);
    }
    let parent = head(&core);
    let ours = extend(&net, &core, 4);
    let b4 = net.child(&core, &parent, 5, 1);
    let b5 = net.child(&core, &b4, 6, 0);
    for _ in 0..restarts {
        assert_eq!(core.checkpoint().unwrap(), Some(ours.number));
        drop(core);
        core = open();
        assert_eq!(head(&core).hash(), ours.hash());
    }
    let at = now().max(b5.timestamp);
    let branch = vec![(b4, Body::default()), (b5.clone(), Body::default())];
    assert_eq!(core.adopt(branch, at).unwrap(), (1, 2), "disk={disk}");
    assert_eq!(head(&core).hash(), b5.hash());
}

#[test]
fn a_restart_on_an_orphan_with_a_wide_account_can_still_switch() {
    for disk in [false, true] {
        for restarts in [0, 1, 2] {
            orphan_then_branch(true, restarts, disk);
        }
        orphan_then_branch(false, 1, disk);
    }
}
