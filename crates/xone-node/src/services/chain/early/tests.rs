#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::super::super::core::history_fault;
use super::super::siblings::tests::join;
use super::*;
use crate::hooks::{ChainEvent, LiveHooks};
use std::{cell::Cell, path::Path};
use xone_builder::producer::{gaslimit, seal_v2};
use xone_consensus::v2::{cert::vote_digest, epoch_switch};
use xone_consensus::verify::Context;
use xone_primitives::{BlockInfo, Domain, QuorumCert, Signer};
use xone_signer::local_keystore::LocalSigner;
use xone_sync::chain::{ChainRead, Outcome};
use xone_sync::store::Store;

const P: PeerId = PeerId::repeat_byte(0x0a);
const Q: PeerId = PeerId::repeat_byte(0x0b);

thread_local!(static CLOCK: Cell<u64> = const { Cell::new(0) });

fn clock() -> u64 {
    CLOCK.get()
}

struct Net {
    tmp: tempfile::TempDir,
    keys: Vec<LocalSigner>,
    spec: xone_chainspec::ChainSpec,
    genesis: xone_chainspec::Genesis,
}

impl Net {
    fn new() -> Self {
        static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seed = SEED.fetch_add(1, Ordering::SeqCst);
        let keys: Vec<LocalSigner> = (0..2)
            .map(|i| LocalSigner::from_dev_seed(&format!("early-{seed}-{i}")).unwrap())
            .collect();
        let set: Vec<Address> = keys.iter().map(LocalSigner::address).collect();
        let upgrades = crate::dev::Upgrades::Devnet;
        let (genesis, table) =
            crate::dev::chain_with_v2(&set, 2, crate::dev::CHAIN_ID, upgrades).unwrap();
        Self {
            tmp: tempfile::tempdir().unwrap(),
            keys,
            spec: xone_chainspec::load_custom(&table).unwrap(),
            genesis: xone_chainspec::Genesis::from_json(&genesis).unwrap(),
        }
    }

    fn open_at(&self, dir: &Path) -> Arc<Core> {
        Arc::new(Core::open(self.spec.clone(), &self.genesis, dir, 0).unwrap())
    }

    fn open(&self) -> Arc<Core> {
        self.open_at(&self.tmp.path().join("xone"))
    }

    fn on(&self, core: &Core, parent: &Header, round: u64, wait: u64) -> Header {
        let info = BlockInfo {
            hash: parent.hash(),
            round: parent.v2_or_v3_round().unwrap_or(0),
            number: parent.number,
        };
        let digest = vote_digest(&info, 0);
        let voters = if parent.number == 0 { 0 } else { 2 };
        let qc = QuorumCert {
            proposed_block_info: info,
            signatures: self.keys[..voters]
                .iter()
                .map(|k| k.sign(Domain::VoteV2, &digest).unwrap().bytes)
                .collect(),
            gap_number: 0,
        };
        let number = parent.number + 1;
        let first = core.hist.read().header_at(0).unwrap().into_owned();
        let list = xone_consensus::v1::checkpoint::masternodes_of(&first.extra_data).unwrap();
        let turn = usize::try_from(round % self.spec.xdpos.epoch).unwrap() % list.len();
        let leader = self
            .keys
            .iter()
            .find(|k| k.address() == list[turn])
            .unwrap();
        let skeleton = |switch| {
            seal_v2::prepare(&seal_v2::Prepare {
                parent,
                round,
                qc: &qc,
                me: leader.address(),
                gas_limit: parent.gas_limit,
                base_fee: gaslimit::base_fee(&self.spec, number),
                time: parent.timestamp + wait,
                switch,
            })
            .unwrap()
        };
        let mut h = skeleton(None);
        if epoch_switch::of_header_spec(&self.spec, &h).unwrap().0 {
            let hist = core.hist.read();
            let Context::V2(c) = hist.context(&h, parent, None).unwrap() else {
                unreachable!()
            };
            h = skeleton(Some((c.masternodes.clone(), c.penalties.clone())));
        }
        h.state_root = parent.state_root;
        h.tx_root = alloy_trie::EMPTY_ROOT_HASH;
        h.receipt_root = alloy_trie::EMPTY_ROOT_HASH;
        self.seal(h)
    }

    fn seal(&self, mut h: Header) -> Header {
        let v2 = self.spec.xdpos.v2.as_ref().unwrap();
        let digest = h.v2_sig_hash_with(v2.is_bal_seal(h.number));
        let leader = self.keys.iter().find(|k| k.address() == h.coinbase);
        h.validator = leader.unwrap().sign(Domain::SealV2, &digest).unwrap().bytes;
        h
    }
}

fn tip(core: &Core) -> Header {
    core.hist.read().tip().header.clone()
}

fn put(core: &Core, h: &Header, want: Outcome) {
    let out = core.import(h.clone(), Body::default(), h.timestamp);
    assert_eq!(out.unwrap(), want);
}

fn grow(net: &Net, core: &Core, to: u64) {
    for n in core.head().0 + 1..=to {
        put(core, &net.on(core, &tip(core), n, 2), Outcome::Extended);
    }
}

fn with_sibling(net: &Net) -> (Arc<Core>, Header, Header) {
    let core = net.open();
    grow(net, &core, 3);
    let parent = tip(&core);
    let ours = net.on(&core, &parent, 4, 2);
    let sib = net.on(&core, &parent, 5, 4);
    put(&core, &ours, Outcome::Extended);
    put(&core, &sib, Outcome::Side);
    (core, ours, sib)
}

fn held(core: &Core, h: &Header) -> bool {
    core.chain.with_store(|s| s.side_record(h.hash()).is_some())
}

fn at(h: &Header) -> (u64, B256) {
    (h.number, h.hash())
}

fn sound(core: &Core) {
    let t = tip(core);
    assert_eq!(core.chain.head(), at(&t));
    assert_eq!(*core.head.borrow(), at(&t));
    let root = core.chain.with_store(|s| s.state_root());
    assert_eq!(root, t.state_root);
}

fn blocks(headers: &[&Header]) -> Vec<(Header, Body)> {
    headers
        .iter()
        .map(|h| ((*h).clone(), Body::default()))
        .collect()
}

#[test]
fn a_stored_sibling_is_adopted_at_the_first_attempt_after_a_restart() {
    for with_bodies in [false, true] {
        let net = Net::new();
        let (core, ours, sib) = with_sibling(&net);
        drop(core);
        let core = net.open();
        assert_eq!(core.head(), at(&ours));
        assert!(held(&core, &sib));
        let child = net.on(&core, &sib, 6, 2);
        let now = child.timestamp;
        if with_bodies {
            assert_eq!(core.adopt(blocks(&[&sib, &child]), now).unwrap(), (1, 2));
            assert_eq!(core.head(), at(&child));
        } else {
            assert_eq!(core.adopt_sibling(sib.hash(), now).unwrap().len(), 1);
            assert_eq!(core.head(), at(&sib));
            put(&core, &child, Outcome::Extended);
        }
        sound(&core);
        assert!(!held(&core, &sib));
        core.unwind_to(3).unwrap();
        sound(&core);
        drop(core);
        sound(&net.open());
    }
}

#[test]
fn a_stored_sibling_is_adopted_after_many_later_siblings() {
    let net = Net::new();
    let (core, _, sib) = with_sibling(&net);
    let parent = core.hist.read().header_at(3).unwrap().into_owned();
    let mut last = sib.clone();
    for wait in 5..25 {
        last = net.on(&core, &parent, 5, wait);
        put(&core, &last, Outcome::Side);
    }
    core.adopt_sibling(sib.hash(), last.timestamp).unwrap();
    assert_eq!(core.head(), at(&sib));
    sound(&core);
}

#[test]
fn a_stored_block_in_a_staged_run_gets_its_history() {
    for overlap in std::iter::once(false).chain([true; 8]) {
        let net = Net::new();
        let (core, _, sib) = with_sibling(&net);
        let parent = core.hist.read().header_at(3).unwrap().into_owned();
        core.unwind_to(2).unwrap();
        core.chain.set_overlap(overlap);
        let child = net.on(&core, &sib, 6, 2);
        let run = blocks(&[&parent, &sib, &child]);
        assert_eq!(core.import_run(run, child.timestamp).unwrap(), 3);
        assert_eq!(core.head(), at(&child));
        sound(&core);
    }
}

#[test]
fn a_stored_sibling_that_runs_to_another_root_is_refused() {
    let net = Net::new();
    let (core, ours, sib) = with_sibling(&net);
    let mut rec = core.chain.record_any(sib.hash()).unwrap();
    let mut bad = sib.clone();
    bad.state_root = B256::repeat_byte(7);
    let bad = net.seal(bad);
    rec.block = xone_sync::store::Block::new(bad.clone(), Body::default());
    core.chain.with_store_mut(|s| s.put_side(&rec)).unwrap();
    let e = core.adopt_sibling(bad.hash(), bad.timestamp).err().unwrap();
    assert!(e.to_string().contains("invalid state root"), "{e}");
    assert_eq!(core.refusal(&e, &[at(&bad)]), Refusal::Block);
    assert_eq!(core.refusal(&e, &[]), Refusal::Local);
    assert_eq!(core.head(), at(&ours));
    sound(&core);
    assert!(held(&core, &bad) && held(&core, &sib));
}

struct Fault(B256);

impl Fault {
    fn new(h: &Header) -> Self {
        history_fault::AT.lock().unwrap().push(h.hash());
        Self(h.hash())
    }
}

impl Drop for Fault {
    fn drop(&mut self) {
        history_fault::AT.lock().unwrap().retain(|h| *h != self.0);
    }
}

#[test]
fn a_switch_that_fails_here_keeps_the_head_and_the_stored_sibling() {
    for restart in [false, true] {
        let net = Net::new();
        let (mut core, ours, sib) = with_sibling(&net);
        if restart {
            drop(core);
            core = net.open();
        }
        let child = net.on(&core, &sib, 6, 2);
        let now = child.timestamp;
        let fault = Fault::new(&sib);
        let e = core.adopt_sibling(sib.hash(), now).err().unwrap();
        assert_eq!(core.refusal(&e, &[at(&sib)]), Refusal::Local, "{e}");
        assert_eq!(core.head(), at(&ours));
        assert!(held(&core, &sib));
        drop(fault);
        let fault = Fault::new(&child);
        let e = core.adopt(blocks(&[&sib, &child]), now).unwrap_err();
        assert_eq!(core.refusal(&e, &[at(&sib)]), Refusal::Local, "{e}");
        assert_eq!(core.head(), at(&ours));
        assert!(held(&core, &sib));
        sound(&core);
        drop(fault);
        if restart {
            drop(core);
            core = net.open();
            assert_eq!(core.head(), at(&ours));
        }
        core.adopt_sibling(sib.hash(), now).unwrap();
        assert_eq!(core.head(), at(&sib));
        put(&core, &child, Outcome::Extended);
        sound(&core);
    }
}

struct Copies {
    from: std::path::PathBuf,
    to: std::path::PathBuf,
    taken: std::sync::Mutex<Vec<std::path::PathBuf>>,
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let into = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &into);
        } else {
            std::fs::copy(e.path(), into).unwrap();
        }
    }
}

impl LiveHooks for Copies {
    fn on_block(&self, _: ChainEvent<'_>) {
        let mut taken = self.taken.lock().unwrap();
        let to = self.to.join(taken.len().to_string());
        copy_dir(&self.from, &to);
        taken.push(to);
    }
}

#[test]
fn a_datadir_copied_at_any_step_of_a_switch_opens_and_can_switch() {
    for fails in [false, true] {
        let net = Net::new();
        let (core, ours, sib) = with_sibling(&net);
        let parent = core.hist.read().header_at(3).unwrap().into_owned();
        drop(core);
        let core = net.open();
        let child = net.on(&core, &sib, 6, 2);
        let now = child.timestamp;
        let copies = Arc::new(Copies {
            from: net.tmp.path().join("xone"),
            to: net.tmp.path().join("copies"),
            taken: Default::default(),
        });
        core.add_hook(copies.clone());
        let fault = fails.then(|| Fault::new(&child));
        let r = core.adopt(blocks(&[&sib, &child]), now);
        assert_eq!(r.is_err(), fails);
        drop(fault);
        drop(core);
        let taken = copies.taken.lock().unwrap().clone();
        assert!(taken.len() >= 3, "{}", taken.len());
        for dir in taken {
            let core = net.open_at(&dir);
            sound(&core);
            let head = core.head();
            assert!([&parent, &ours, &sib, &child].iter().any(|h| at(h) == head));
            let on_chain = core.hist.read().hash_at(4) == Some(sib.hash());
            assert!(on_chain || held(&core, &sib), "{head:?}");
            if head != at(&child) {
                core.adopt(blocks(&[&sib, &child]), now).unwrap();
            }
            assert_eq!(core.head(), at(&child));
            sound(&core);
        }
    }
}

struct Removed(std::sync::atomic::AtomicUsize);

impl LiveHooks for Removed {
    fn on_block(&self, ev: ChainEvent<'_>) {
        self.0.fetch_add(usize::from(ev.removed), Ordering::SeqCst);
    }
}

fn removed(core: &Core) -> Arc<Removed> {
    let hook = Arc::new(Removed(Default::default()));
    core.add_hook(hook.clone());
    hook
}

#[test]
fn an_early_or_too_deep_switch_takes_nothing_off() {
    let net = Net::new();
    let (core, ours, sib) = with_sibling(&net);
    let hook = removed(&core);
    let e = core.adopt_sibling(sib.hash(), sib.timestamp - 1);
    assert_eq!(core.refusal(&e.err().unwrap(), &[]), Refusal::Early);
    assert_eq!(core.head(), at(&ours));

    grow(&net, &core, 6);
    let committed = core.chain.committed().unwrap().number;
    assert!(committed >= 3);
    let old = core
        .hist
        .read()
        .header_at(committed - 1)
        .unwrap()
        .into_owned();
    let mut branch = vec![net.on(&core, &old, 20, 40)];
    while branch.last().unwrap().number <= core.head().0 {
        let next = net.on(&core, branch.last().unwrap(), 20 + branch.len() as u64, 2);
        branch.push(next);
    }
    let head = core.head();
    let now = branch.last().unwrap().timestamp;
    let e = core.adopt(blocks(&branch.iter().collect::<Vec<_>>()), now);
    let e = e.unwrap_err();
    assert!(matches!(e, CoreError::TooDeep(_)), "{e}");
    assert_eq!(core.head(), head);
    assert_eq!(core.chain.committed().unwrap().number, committed);
    assert_eq!(hook.0.load(Ordering::SeqCst), 0);
}

fn committing(net: &Net) -> (Arc<Core>, Vec<Header>) {
    let core = net.open();
    grow(net, &core, 3);
    let parent = tip(&core);
    put(&core, &net.on(&core, &parent, 4, 2), Outcome::Extended);
    let mut branch = vec![net.on(&core, &parent, 5, 4)];
    for round in 6..11 {
        branch.push(net.on(&core, branch.last().unwrap(), round, 2));
    }
    let last = branch.last_mut().unwrap();
    last.state_root = B256::repeat_byte(9);
    *last = net.seal(last.clone());
    (core, branch)
}

#[test]
fn a_committed_first_part_of_a_failed_branch_stays() {
    let net = Net::new();
    let (core, branch) = committing(&net);
    let now = branch.last().unwrap().timestamp;
    core.take_branch();
    let e = core.adopt(blocks(&branch.iter().collect::<Vec<_>>()), now);
    let e = e.unwrap_err();
    let hashes: Vec<_> = branch.iter().map(at).collect();
    assert_eq!(core.refusal(&e, &hashes), Refusal::Block, "{e}");
    assert_eq!(core.head(), hashes[4]);
    assert!(core.chain.committed().unwrap().number > 3);
    assert_eq!(core.take_branch().unwrap().head, hashes[4].1);
    sound(&core);
}

fn follower(core: &Arc<Core>) -> Follower {
    let mut f = Follower::for_test(core.clone());
    f.clock = clock;
    f
}

fn wire(n: usize) -> Vec<BlockBody> {
    let empty = || BlockBody {
        transactions: Vec::new(),
        uncles: Vec::new(),
        withdrawals: None,
        epoch_proof: None,
    };
    (0..n).map(|_| empty()).collect()
}

async fn answer(f: &mut Follower, peer: PeerId, branch: &[Header]) {
    f.on_branch_bodies(peer, branch.to_vec(), Vec::new(), wire(branch.len()))
        .await;
}

struct Fork {
    core: Arc<Core>,
    ours: Header,
    theirs: Vec<Header>,
}

fn fork(net: &Net, len: u64) -> Fork {
    let core = net.open();
    grow(net, &core, 3);
    let parent = tip(&core);
    let ours = net.on(&core, &parent, 4, 2);
    put(&core, &ours, Outcome::Extended);
    let mut theirs = vec![net.on(&core, &parent, 5, 4)];
    for k in 1..len {
        theirs.push(net.on(&core, theirs.last().unwrap(), 5 + 2 * k, 2));
    }
    Fork { core, ours, theirs }
}

#[tokio::test]
async fn a_branch_with_an_early_tip_waits_and_is_adopted_once_due() {
    let net = Net::new();
    let Fork { core, ours, theirs } = fork(&net, 2);
    let mut f = follower(&core);
    let hook = removed(&core);
    let due = theirs[1].timestamp;
    CLOCK.set(due - 1);
    answer(&mut f, P, &theirs).await;
    assert!(!f.is_aside(&P));
    f.import_parked().await;
    assert_eq!(core.head(), at(&ours));
    assert_eq!(hook.0.load(Ordering::SeqCst), 0);
    answer(&mut f, P, &theirs).await;
    answer(&mut f, Q, &theirs).await;
    assert_eq!(f.future.branches.len(), 1);
    CLOCK.set(due);
    f.batch = Some(BodyBatch::new(Vec::new(), Q));
    f.import_parked().await;
    assert_eq!(f.future.branches.len(), 1);
    f.batch = None;
    f.import_parked().await;
    assert_eq!(core.head(), at(&theirs[1]));
    assert!(!f.is_aside(&P) && !f.is_aside(&Q));
    assert_eq!(f.future.branch_bytes(), 0);
    sound(&core);
}

#[tokio::test]
async fn the_due_part_of_a_branch_is_adopted_and_its_early_block_parked() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 4);
    let mut f = follower(&core);
    CLOCK.set(theirs[2].timestamp - 1);
    answer(&mut f, P, &theirs).await;
    assert_eq!(core.head(), at(&theirs[1]));
    assert!(!f.is_aside(&P));
    assert_eq!(f.future.held.len(), 1);
    CLOCK.set(theirs[2].timestamp);
    f.import_parked().await;
    assert_eq!(core.head(), at(&theirs[2]));
    assert!(!f.is_aside(&P));
    sound(&core);
}

#[tokio::test]
async fn the_kept_part_of_a_failed_branch_is_the_new_head() {
    let net = Net::new();
    let (core, branch) = committing(&net);
    let mut f = follower(&core);
    f.progress.confirmed.store(true, Ordering::Relaxed);
    CLOCK.set(branch[5].timestamp);
    answer(&mut f, P, &branch).await;
    assert!(f.is_aside(&P));
    assert_eq!(core.head(), at(&branch[4]));
    assert!(!f.progress.confirmed.load(Ordering::Relaxed));
}

fn forged(h: &Header) -> Header {
    let mut h = h.clone();
    let mut seal = h.validator.to_vec();
    seal[10] ^= 1;
    h.validator = seal.into();
    h
}

#[tokio::test]
async fn an_invalid_branch_is_refused_and_penalised_early_or_not() {
    for (bad, ahead) in [(0, 0), (1, 0), (0, 1), (1, 1), (2, 1), (2, 0), (1, 31)] {
        let what = format!("block {bad}, {ahead} s early");
        let net = Net::new();
        let Fork { core, ours, theirs } = fork(&net, 3);
        let mut branch = theirs[..=bad.max(1)].to_vec();
        if ahead <= FUTURE_WINDOW {
            branch[bad] = forged(&branch[bad]);
            if bad == 0 {
                branch[1] = net.on(&core, &branch[0], 7, 2);
            }
        }
        let mut f = follower(&core);
        let last = branch.last().unwrap().timestamp;
        CLOCK.set(last - ahead);
        answer(&mut f, P, &branch).await;
        let waits = (bad, ahead) == (1, 1);
        assert_eq!(f.is_aside(&P), !waits, "{what}");
        CLOCK.set(last);
        f.import_parked().await;
        assert!(f.banned[&P] > Instant::now() + NOT_YET, "{what}");
        let kept = (bad, ahead) == (2, 1);
        let want = if kept { &theirs[1] } else { &ours };
        assert_eq!(core.head(), at(want), "{what}");
        assert!(f.future.held.is_empty() && f.future.branches.is_empty());
        assert!(f.future.failed.is_none());
        sound(&core);
    }
}

#[tokio::test]
async fn a_local_error_in_a_switch_is_not_the_fault_of_the_peer() {
    let net = Net::new();
    let Fork { core, ours, theirs } = fork(&net, 2);
    let mut f = follower(&core);
    CLOCK.set(theirs[1].timestamp);
    let fault = Fault::new(&theirs[1]);
    answer(&mut f, P, &theirs).await;
    assert!(!f.is_aside(&P));
    assert_eq!(core.head(), at(&ours));
    assert!(f.future.failed_lately(&theirs[0]));
    assert!(!f.future.failed_lately(&theirs[1]));
    drop(fault);
    answer(&mut f, P, &theirs).await;
    assert_eq!(core.head(), at(&theirs[1]));
    sound(&core);
}

#[tokio::test]
async fn early_branches_are_bounded_in_number_and_bytes() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 1);
    let mut f = follower(&core);
    let first = &theirs[0];
    let branch = |k: u64| blocks(&[first, &net.on(&core, first, 7, 2 + k)]);
    let due = first.timestamp + 2;
    CLOCK.set(first.timestamp);
    for k in 0..6u8 {
        f.park_branch(PeerId::repeat_byte(k), branch(u64::from(k)), due);
        assert!(!f.is_aside(&PeerId::repeat_byte(k)));
    }
    f.park_branch(PeerId::repeat_byte(0), branch(9), due);
    assert_eq!(f.future.branches.len(), EARLY_BRANCHES);
    f.future.branches.clear();
    f.park_branch(P, branch(0), due);
    f.park_branch(P, branch(1), due);
    assert_eq!(f.future.branches.len(), 1);
    f.future.branches.clear();
    let big = |k: u64, bytes: usize| {
        let mut b = branch(k);
        b[1].1.transactions.push(vec![0; bytes].into());
        b
    };
    f.park_branch(P, big(0, EARLY_BYTES), due);
    assert!(f.future.branches.is_empty() && f.is_aside(&P));
    assert!(f.banned[&P] <= Instant::now() + NOT_YET);
    f.park_branch(Q, big(1, EARLY_BYTES / 2), due);
    f.park_branch(PeerId::repeat_byte(3), big(2, EARLY_BYTES / 2), due);
    assert_eq!(f.future.branches.len(), 1);
    assert!(f.future.branch_bytes() <= EARLY_BYTES);
}

#[tokio::test]
async fn a_branch_that_waits_is_not_asked_again() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 2);
    let mut f = follower(&core);
    let c = xone_net::peers::Config::new("early", core.spec.chain_id, core.genesis);
    let key = secp256k1::SecretKey::from_secret_bytes([0x41; 32]).unwrap();
    f.peers = Peers::new(c, key).0;
    let (a, b) = (join(&mut f, 0x51).await, join(&mut f, 0x52).await);
    let from = core.hist.read().header_at(3).unwrap().into_owned();
    let page = [vec![from], theirs.clone()].concat();
    CLOCK.set(theirs[1].timestamp - 1);
    f.on_fork_headers(a.id, page.clone());
    assert!(matches!(f.inflights[&a.id].stage, Stage::Branch(..)));
    f.on_bodies(a.id, wire(2)).await;
    assert_eq!(f.future.branches.len(), 1);
    f.on_fork_headers(a.id, page.clone());
    f.on_fork_headers(b.id, page.clone());
    assert!(f.inflights.is_empty());
    f.future.branches.clear();
    f.future.failed = Some((theirs[0].hash(), Instant::now() + NOT_YET));
    f.on_fork_headers(b.id, page.clone());
    assert!(f.inflights.is_empty());
    f.future.failed = Some((theirs[0].hash(), Instant::now()));
    f.on_fork_headers(b.id, page);
    assert!(f.inflights.contains_key(&b.id));
}

#[tokio::test]
async fn a_stopped_import_keeps_the_parked_branch() {
    let net = Net::new();
    let Fork { core, ours, theirs } = fork(&net, 2);
    let mut f = follower(&core);
    CLOCK.set(theirs[1].timestamp - 1);
    answer(&mut f, P, &theirs).await;
    CLOCK.set(theirs[1].timestamp);
    f.gate.set(true);
    f.adopt_due_branches().await;
    assert_eq!(f.future.branches.len(), 1);
    assert_eq!(core.head(), at(&ours));
    f.gate.set(false);
    f.adopt_due_branches().await;
    assert_eq!(core.head(), at(&theirs[1]));
}

#[tokio::test]
async fn a_parked_branch_counts_in_the_bytes_of_all_branches() {
    let net = Net::new();
    let Fork { core, ours, theirs } = fork(&net, 2);
    let mut f = follower(&core);
    CLOCK.set(theirs[1].timestamp);
    f.future.branches.push(EarlyBranch {
        peer: Q,
        blocks: blocks(&[&theirs[0]]),
        due: u64::MAX,
        bytes: BRANCH_BYTES + 1,
    });
    answer(&mut f, P, &theirs).await;
    assert!(f.is_aside(&P));
    assert_eq!(core.head(), at(&ours));
}

#[test]
fn the_old_head_comes_back_when_its_time_is_after_the_switch() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let parent = tip(&core);
    let ours = net.on(&core, &parent, 4, 9);
    let sib = net.on(&core, &parent, 5, 2);
    put(&core, &ours, Outcome::Extended);
    put(&core, &sib, Outcome::Side);
    let _fault = Fault::new(&sib);
    core.adopt_sibling(sib.hash(), sib.timestamp).err().unwrap();
    assert_eq!(core.head(), at(&ours));
    sound(&core);
}

#[test]
fn only_a_verdict_on_a_block_is_the_fault_of_the_peer() {
    use xone_consensus::verify::HeaderError;
    use xone_sync::chain::insert::InsertError;
    let net = Net::new();
    let core = net.open();
    let of = |number, error: InsertError| core.refusal(&CoreError::Insert { number, error }, &[]);
    let hash = B256::repeat_byte(3);
    let late = |time| InsertError::from(HeaderError::FutureBlock { time, now: 100 });
    assert_eq!(of(4, late(100 + FUTURE_WINDOW)), Refusal::Early);
    assert_eq!(of(4, late(101 + FUTURE_WINDOW)), Refusal::Block);
    let lost = |n| InsertError::from(HeaderError::UnknownAncestor(n));
    assert_eq!(of(4, lost(4)), Refusal::Local);
    assert_eq!(of(0, lost(0)), Refusal::Block);
    let parent = InsertError::UnknownParent {
        number: 4,
        parent: hash,
    };
    assert_eq!(of(4, parent), Refusal::Local);
    let missing = InsertError::MissingRecord(hash);
    assert_eq!(of(4, missing), Refusal::Local);
    let gone = CoreError::Missing("x".into());
    assert_eq!(core.refusal(&gone, &[]), Refusal::Local);
}

async fn sibling_body(f: &mut Follower, h: &Header) {
    f.inflights.insert(
        P,
        Inflight {
            peer: P,
            id: 0,
            stage: Stage::Sibling(Box::new(h.clone())),
            deadline: Instant::now() + REQUEST_TIMEOUT,
            sent: Instant::now(),
        },
    );
    f.on_bodies(P, wire(1)).await;
}

#[tokio::test]
async fn an_early_sibling_body_waits_and_is_stored_once_due() {
    let net = Net::new();
    let Fork { core, ours, theirs } = fork(&net, 1);
    let sib = &theirs[0];
    let mut f = follower(&core);
    CLOCK.set(sib.timestamp - 1);
    sibling_body(&mut f, sib).await;
    f.import_parked().await;
    assert!(!f.is_aside(&P) && !held(&core, sib));
    CLOCK.set(sib.timestamp);
    f.import_parked().await;
    assert!(!f.is_aside(&P) && held(&core, sib));
    assert_eq!(core.head(), at(&ours));
    assert!(f.future.held.is_empty());
}

#[tokio::test]
async fn a_due_sibling_past_the_halt_is_not_stored() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 1);
    let sib = &theirs[0];
    let mut f = follower(&core);
    CLOCK.set(sib.timestamp - 1);
    sibling_body(&mut f, sib).await;
    assert_eq!(f.future.held.len(), 1);
    f.halt = Arc::new(crate::syncstop::Halt::new(Some(3), None));
    CLOCK.set(sib.timestamp);
    f.import_parked().await;
    assert!(f.future.held.is_empty() && !held(&core, sib));
}

#[tokio::test]
async fn an_invalid_sibling_body_is_penalised_and_a_late_one_is_not() {
    let net = Net::new();
    let Fork { core, ours, theirs } = fork(&net, 1);
    let sib = &theirs[0];
    for (h, ahead) in [(forged(sib), 0), (forged(sib), 1), (sib.clone(), 31)] {
        let mut f = follower(&core);
        CLOCK.set(sib.timestamp - ahead);
        sibling_body(&mut f, &h).await;
        assert!(f.is_aside(&P), "{ahead}");
        assert!(f.future.held.is_empty());
        assert!(core.chain.reader().header(h.hash()).is_none());
    }
    let mut f = follower(&core);
    let next = net.on(&core, &ours, 6, 4);
    put(&core, &next, Outcome::Extended);
    CLOCK.set(sib.timestamp);
    sibling_body(&mut f, sib).await;
    assert!(!f.is_aside(&P));
    assert!(!held(&core, sib));
}

fn pushed(h: &Header) -> Box<xone_net::eth::NewBlock> {
    Box::new(xone_net::eth::NewBlock {
        block: xone_net::eth::Block {
            header: h.clone(),
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        },
        td: alloy_primitives::U256::from(1),
    })
}

fn wrong_root(net: &Net, h: &Header) -> Header {
    let mut h = h.clone();
    h.state_root = B256::repeat_byte(7);
    net.seal(h)
}

fn no_extra(h: &Header) -> Header {
    let mut h = h.clone();
    h.extra_data = Bytes::from_static(&[2, 1]);
    h
}

fn banned(f: &Follower, p: &PeerId) -> bool {
    f.banned
        .get(p)
        .is_some_and(|t| *t > Instant::now() + BAN - Duration::from_secs(5))
}

async fn bodies(f: &mut Follower, headers: &[&Header]) {
    let headers: Vec<Header> = headers.iter().map(|h| (*h).clone()).collect();
    let n = headers.len();
    let mut batch = BodyBatch::new(headers, P);
    batch.fill(P, 0, n, wire(n)).unwrap();
    f.batch = Some(batch);
    f.import_ready(P).await;
}

#[tokio::test]
async fn an_early_pushed_sibling_waits_and_is_stored_once_due() {
    let net = Net::new();
    let Fork { core, ours, theirs } = fork(&net, 1);
    let sib = &theirs[0];
    let mut f = follower(&core);
    CLOCK.set(sib.timestamp - 1);
    f.on_new_block(P, pushed(sib)).await;
    f.on_new_block(Q, pushed(sib)).await;
    f.import_parked().await;
    assert!(!f.is_aside(&P) && !f.is_aside(&Q) && !held(&core, sib));
    assert_eq!(f.future.held.len(), 1);
    CLOCK.set(sib.timestamp);
    f.import_parked().await;
    assert!(!f.is_aside(&P) && held(&core, sib));
    assert_eq!(core.head(), at(&ours));
    assert!(f.future.held.is_empty());
}

#[tokio::test]
async fn an_invalid_pushed_sibling_is_penalised_and_one_far_ahead_is_only_dropped() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 1);
    let sib = &theirs[0];
    for (h, ahead, bad) in [
        (forged(sib), 0, true),
        (forged(sib), 1, true),
        (wrong_root(&net, sib), 0, false),
        (no_extra(sib), 0, true),
        (sib.clone(), FUTURE_WINDOW + 1, false),
    ] {
        let mut f = follower(&core);
        CLOCK.set(sib.timestamp - ahead);
        f.on_new_block(P, pushed(&h)).await;
        assert_eq!(banned(&f, &P), bad, "{ahead}");
        assert_eq!(f.is_aside(&P), bad, "{ahead}");
        assert!(f.future.held.is_empty() && !held(&core, &h));
        assert!(!f.rested.contains_key(&P));
    }
}

#[tokio::test]
async fn a_local_error_on_a_sibling_is_not_the_fault_of_the_sender() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 1);
    let sib = &theirs[0];
    let mut f = follower(&core);
    CLOCK.set(sib.timestamp);
    let env = core.chain.with_store(|s| s.env());
    let full: Vec<_> = std::iter::from_fn(|| env.read().ok()).collect();
    f.on_new_block(P, pushed(sib)).await;
    assert!(!f.is_aside(&P));
    assert!(f.rested.contains_key(&P));
    drop(full);
    assert!(!held(&core, sib));
    f.on_new_block(P, pushed(sib)).await;
    assert!(held(&core, sib));
}

#[tokio::test]
async fn a_local_error_on_the_next_block_is_not_the_fault_of_the_sender() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let next = net.on(&core, &tip(&core), 4, 2);
    for unread in [true, false] {
        let mut f = follower(&core);
        CLOCK.set(next.timestamp);
        let env = core.chain.with_store(|s| s.env());
        let full: Vec<_> = std::iter::from_fn(|| env.read().ok().filter(|_| unread)).collect();
        let fault = (!unread).then(|| Fault::new(&next));
        f.on_new_block(P, pushed(&next)).await;
        assert!(!f.is_aside(&P), "{unread}");
        assert!(f.rested.contains_key(&P));
        assert_eq!(core.head().0, 3);
        drop((full, fault));
        sound(&core);
    }
    let mut f = follower(&core);
    f.on_new_block(P, pushed(&next)).await;
    assert_eq!(core.head(), at(&next));
    sound(&core);
}

#[tokio::test]
async fn a_local_error_on_a_due_parked_block_is_not_the_fault_of_the_sender() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let next = net.on(&core, &tip(&core), 4, 2);
    let mut f = follower(&core);
    CLOCK.set(next.timestamp - 1);
    f.on_new_block(P, pushed(&next)).await;
    assert_eq!(f.future.held.len(), 1);
    assert!(!f.rested.contains_key(&P));
    CLOCK.set(next.timestamp);
    let fault = Fault::new(&next);
    f.import_parked().await;
    assert!(!f.is_aside(&P) && f.rested.contains_key(&P));
    assert_eq!(core.head().0, 3);
    drop(fault);
}

#[tokio::test]
async fn a_block_that_failed_here_is_asked_again_after_a_pause() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let from = tip(&core);
    let b4 = net.on(&core, &from, 4, 2);
    let b5 = net.on(&core, &b4, 5, 2);
    let b6 = net.on(&core, &b5, 6, 2);
    let mut f = follower(&core);
    CLOCK.set(b6.timestamp);
    let fault = Fault::new(&b5);
    bodies(&mut f, &[&b4, &b5, &b6]).await;
    assert_eq!(core.head(), at(&b4));
    assert!(!f.is_aside(&P) && f.batch.is_none());
    assert!(f.rested.contains_key(&P));
    sound(&core);
    let page = vec![b4.clone(), b5.clone(), b6.clone()];
    f.on_headers(Q, b4.hash(), page.clone()).await;
    assert!(f.batch.is_none() && !f.is_aside(&Q));
    assert!(f.rested.contains_key(&Q));
    assert_eq!(f.mark.value(), 6);
    drop(fault);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    f.on_headers(Q, b4.hash(), page).await;
    assert!(f.batch.is_some());
    bodies(&mut f, &[&b5, &b6]).await;
    assert_eq!(core.head(), at(&b6));
    assert!(!f.is_aside(&P) && !f.is_aside(&Q));
    sound(&core);
}

#[tokio::test]
async fn a_pause_holds_back_no_other_block() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 1);
    core.unwind_to(3).unwrap();
    let from = tip(&core);
    let next = net.on(&core, &from, 4, 2);
    let mut f = follower(&core);
    CLOCK.set(theirs[0].timestamp);
    let fault = Fault::new(&next);
    f.on_new_block(P, pushed(&next)).await;
    drop(fault);
    f.on_headers(Q, from.hash(), vec![from.clone(), next.clone()])
        .await;
    assert!(f.batch.is_none());
    f.on_headers(Q, from.hash(), vec![from.clone(), theirs[0].clone()])
        .await;
    assert!(f.batch.is_some());
}

#[tokio::test]
async fn an_invalid_next_block_is_penalised_as_before() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let next = net.on(&core, &tip(&core), 4, 2);
    let mut foreign = pushed(&next);
    foreign
        .block
        .transactions
        .push(Raw(Bytes::from_static(&[0xc0])));
    let cases = [
        pushed(&forged(&next)),
        pushed(&wrong_root(&net, &next)),
        pushed(&wrong_root(&net, &next)),
        pushed(&no_extra(&next)),
        foreign,
    ];
    for (i, nb) in cases.into_iter().enumerate() {
        let h = nb.block.header.clone();
        let mut f = follower(&core);
        CLOCK.set(next.timestamp);
        f.on_new_block(P, nb).await;
        // a wrong state root fails in execution: the sender may have relayed the block before its import
        assert_eq!(banned(&f, &P), !matches!(i, 1 | 2), "{i}");
        assert!(!f.rested.contains_key(&P) && f.future.retry.is_none());
        if i < 4 {
            let mut f = follower(&core);
            bodies(&mut f, &[&h]).await;
            assert!(banned(&f, &P), "{i}");
            f.banned.clear();
            f.on_headers(P, h.parent_hash, vec![tip(&core), h]).await;
            assert!(f.batch.is_some(), "{i}");
        }
    }
    let mut f = follower(&core);
    CLOCK.set(next.timestamp - FUTURE_WINDOW - 1);
    f.on_new_block(P, pushed(&next)).await;
    assert!(!f.is_aside(&P) && f.future.held.is_empty());
    assert_eq!(core.head().0, 3);
}

#[tokio::test]
async fn an_invalid_block_in_a_batch_is_the_fault_of_its_sender() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let b4 = net.on(&core, &tip(&core), 4, 2);
    let b5 = wrong_root(&net, &net.on(&core, &b4, 5, 2));
    let mut f = follower(&core);
    CLOCK.set(b5.timestamp);
    let mut batch = BodyBatch::new(vec![b4.clone(), b5], Q);
    batch.fill(Q, 0, 1, wire(1)).unwrap();
    batch.fill(P, 1, 2, wire(1)).unwrap();
    f.batch = Some(batch);
    f.import_ready(Q).await;
    assert_eq!(core.head(), at(&b4));
    assert!(banned(&f, &P) && !f.is_aside(&Q));
}

#[test]
fn the_pause_of_a_block_doubles_up_to_its_limit() {
    let (a, b) = (
        Header::default(),
        Header {
            number: 1,
            ..Header::default()
        },
    );
    let mut q = FutureQueue::default();
    let mut now = Instant::now();
    assert!(!q.delayed(&a, now));
    for secs in [1, 2, 4, 8, 16, 16] {
        q.delay(a.hash(), now);
        let end = now + Duration::from_secs(secs);
        q.delay(a.hash(), end - Duration::from_millis(1));
        assert!(q.delayed(&a, end - Duration::from_millis(1)), "{secs}");
        assert!(!q.delayed(&a, end) && !q.delayed(&b, now), "{secs}");
        now = end;
    }
    q.delay(b.hash(), now);
    assert!(q.delayed(&b, now) && !q.delayed(&a, now));
    assert!(!q.delayed(&b, now + Duration::from_secs(1)));
}

fn recorded(core: &Core, h: &Header) -> bool {
    core.chain
        .bad_blocks()
        .iter()
        .any(|(hash, _, _)| *hash == h.hash())
}

#[tokio::test]
async fn a_relayed_block_that_fails_execution_does_not_set_its_senders_aside() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let next = net.on(&core, &tip(&core), 4, 2);
    let bad = wrong_root(&net, &next);
    let mut f = follower(&core);
    CLOCK.set(next.timestamp);
    f.on_new_block(P, pushed(&bad)).await;
    assert!(!f.is_aside(&P) && !f.rested.contains_key(&P));
    assert!(recorded(&core, &bad));
    assert_eq!(core.head().0, 3);
    let hits = core.chain.invalid_blocks().1;
    f.on_new_block(Q, pushed(&bad)).await;
    assert!(!f.is_aside(&Q) && !f.rested.contains_key(&Q));
    assert_eq!(core.chain.invalid_blocks().1, hits + 1);
    assert_eq!(core.head().0, 3);
    sound(&core);
}

#[tokio::test]
async fn a_relayed_sibling_that_fails_execution_does_not_set_its_senders_aside() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 1);
    let bad = wrong_root(&net, &theirs[0]);
    let mut f = follower(&core);
    CLOCK.set(bad.timestamp);
    f.on_new_block(P, pushed(&bad)).await;
    assert!(!f.is_aside(&P) && recorded(&core, &bad) && !held(&core, &bad));
    let hits = core.chain.invalid_blocks().1;
    f.on_new_block(Q, pushed(&bad)).await;
    assert!(!f.is_aside(&Q));
    assert_eq!(core.chain.invalid_blocks().1, hits + 1);
}

#[tokio::test]
async fn a_relayed_block_with_a_bad_seal_or_body_still_sets_its_sender_aside() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let next = net.on(&core, &tip(&core), 4, 2);
    let mut foreign = pushed(&next);
    foreign
        .block
        .transactions
        .push(Raw(Bytes::from_static(&[0xc0])));
    for (i, nb) in [pushed(&forged(&next)), foreign].into_iter().enumerate() {
        let mut f = follower(&core);
        CLOCK.set(next.timestamp);
        f.on_new_block(P, nb).await;
        assert!(banned(&f, &P), "{i}");
        assert_eq!(core.head().0, 3);
    }
}

#[tokio::test]
async fn a_store_error_does_not_record_the_relayed_block_as_failed() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let next = net.on(&core, &tip(&core), 4, 2);
    let mut f = follower(&core);
    CLOCK.set(next.timestamp);
    let fault = Fault::new(&next);
    f.on_new_block(P, pushed(&next)).await;
    assert!(!f.is_aside(&P));
    assert!(!recorded(&core, &next));
    assert_eq!(core.head().0, 3);
    drop(fault);
    f.on_new_block(Q, pushed(&next)).await;
    assert_eq!(core.head(), at(&next));
    assert!(!f.is_aside(&Q));
    sound(&core);
}

#[tokio::test]
async fn a_parked_relayed_block_that_fails_execution_when_due_does_not_set_its_sender_aside() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let bad = wrong_root(&net, &net.on(&core, &tip(&core), 4, 2));
    let mut f = follower(&core);
    CLOCK.set(bad.timestamp - 1);
    f.on_new_block(P, pushed(&bad)).await;
    assert_eq!(f.future.held.len(), 1);
    assert!(!f.is_aside(&P));
    CLOCK.set(bad.timestamp);
    f.import_parked().await;
    assert!(!f.is_aside(&P) && recorded(&core, &bad));
    assert_eq!(core.head().0, 3);
}

#[tokio::test]
async fn a_parked_relayed_sibling_that_fails_execution_when_due_does_not_set_its_sender_aside() {
    let net = Net::new();
    let Fork { core, theirs, .. } = fork(&net, 1);
    let bad = wrong_root(&net, &theirs[0]);
    let mut f = follower(&core);
    CLOCK.set(bad.timestamp - 1);
    f.on_new_block(P, pushed(&bad)).await;
    assert_eq!(f.future.held.len(), 1);
    CLOCK.set(bad.timestamp);
    f.import_parked().await;
    assert!(!f.is_aside(&P) && recorded(&core, &bad) && !held(&core, &bad));
}

#[tokio::test]
async fn a_block_asked_for_that_fails_execution_still_sets_its_sender_aside() {
    let net = Net::new();
    let core = net.open();
    grow(&net, &core, 3);
    let bad = wrong_root(&net, &net.on(&core, &tip(&core), 4, 2));
    let mut f = follower(&core);
    CLOCK.set(bad.timestamp);
    bodies(&mut f, &[&bad]).await;
    assert!(banned(&f, &P));
    assert_eq!(core.head().0, 3);
}
