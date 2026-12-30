//! A scripted-chain harness for the producer worker. One real [`Worker`] (the producer under test)
//! runs on a two-masternode V2 chain that starts at genesis. The other masternode is the test: it builds
//! and seals its blocks with its own safety record, signs its votes, and puts them on the worker's BFT
//! inbox. Nothing touches a network: there are no peers, and the keys come from public dev seeds. The
//! clock is the `--dev` clock, moved by the test.

use std::sync::mpsc::SyncSender;

use xone_net::eth::Raw;
use xone_primitives::{BlockInfo, Domain, QuorumCert, Vote};

use super::*;
use crate::devctl::DevControl;

/// The mine period of the scripted chain, in seconds.
const PERIOD: u64 = 2;
/// Ticks the harness gives the worker to reach a state before it gives up.
const MAX_TICKS: usize = 400;

/// The free space [`store_root`] asks of `/dev/shm`: room for several four-node runs of the suite at once
/// (one run of the V1-to-V2 test peaked at 262 MiB of datadirs on the build host).
const SHM_FREE: u64 = 2 << 30;

/// Where a multi-node harness puts its datadirs: `/dev/shm` when the host has it, else the temp dir.
/// A producer's store is durable, so each block of each store is synced to the device; on a host whose
/// disk is busy every sync waits for it, and a run of a thousand blocks waits for minutes. A sync on
/// tmpfs returns at once. The test is the same on either. A `/dev/shm` this user cannot write to, or
/// one with less than [`SHM_FREE`] available (a container's is often 64 MiB), is not used.
pub(super) fn store_root() -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let shm = Path::new("/dev/shm");
    let roomy =
        rustix::fs::statvfs(shm).is_ok_and(|v| v.f_bavail.saturating_mul(v.f_frsize) >= SHM_FREE);
    let probe = shm.join(format!(
        "xone-harness-probe-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    if roomy && std::fs::create_dir(&probe).is_ok() && std::fs::remove_dir(&probe).is_ok() {
        shm.to_path_buf()
    } else {
        std::env::temp_dir()
    }
}

/// A peer id for the test's messages.
fn peer() -> PeerId {
    PeerId::repeat_byte(0x42)
}

pub(super) struct Scripted {
    dir: PathBuf,
    pub(super) w: Box<Worker>,
    dev: Arc<DevControl>,
    /// The other masternode: its key and its own safety record.
    other: LocalSigner,
    other_unit: Unit,
    bft_tx: SyncSender<(PeerId, BftMessage)>,
    /// The genesis file of the chain, for a second store on it.
    genesis_json: String,
    keep_dir: bool,
}

impl Drop for Scripted {
    fn drop(&mut self) {
        if !self.keep_dir {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Scripted {
    pub(super) fn new(tag: &str) -> Self {
        Self::with_spec(tag, |_, _| {})
    }

    /// [`Self::new`] with `edit` applied to the chain spec before the store opens, as a custom genesis
    /// row would set it (the rows it changes must not be header fields); `edit` also reads the
    /// genesis file.
    pub(super) fn with_spec(
        tag: &str,
        edit: impl FnOnce(&mut xone_chainspec::ChainSpec, &str),
    ) -> Self {
        Self::with_genesis(tag, |_, _| {}, edit)
    }

    /// [`Self::with_spec`] with `alloc` applied to the genesis file first, given the chain spec.
    pub(super) fn with_genesis(
        tag: &str,
        alloc: impl FnOnce(&xone_chainspec::ChainSpec, &mut serde_json::Value),
        edit: impl FnOnce(&mut xone_chainspec::ChainSpec, &str),
    ) -> Self {
        Self::with_genesis_on(tag, false, alloc, edit)
    }

    /// [`Self::with_genesis`]; `disk`: on `--state.disk`.
    fn with_genesis_on(
        tag: &str,
        disk: bool,
        alloc: impl FnOnce(&xone_chainspec::ChainSpec, &mut serde_json::Value),
        edit: impl FnOnce(&mut xone_chainspec::ChainSpec, &str),
    ) -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xone-scripted-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let me = LocalSigner::from_dev_seed("scripted-producer").unwrap();
        let other = LocalSigner::from_dev_seed("scripted-other").unwrap();
        let (genesis, table) = crate::dev::chain_with_v2(
            &[me.address(), other.address()],
            PERIOD,
            crate::dev::CHAIN_ID,
            crate::dev::Upgrades::Devnet,
        )
        .unwrap();
        let mut spec = xone_chainspec::load_custom(&table).unwrap();
        let mut g: serde_json::Value = serde_json::from_str(&genesis).unwrap();
        alloc(&spec, &mut g);
        let genesis = g.to_string();
        edit(&mut spec, genesis.as_str());
        Self::start_on(dir, spec, genesis, disk)
    }

    #[allow(clippy::type_complexity)]
    fn open_worker(
        dir: &Path,
        spec: xone_chainspec::ChainSpec,
        genesis_json: &str,
        disk: bool,
    ) -> (
        Box<Worker>,
        Arc<DevControl>,
        SyncSender<(PeerId, BftMessage)>,
    ) {
        let me = LocalSigner::from_dev_seed("scripted-producer").unwrap();
        let genesis = xone_chainspec::Genesis::from_json(genesis_json).unwrap();
        let opts = crate::services::core::Opts {
            disk_state: disk,
            ..Default::default()
        };
        let core = Arc::new(Core::open_opts(spec, &genesis, &dir.join("xone"), 0, opts).unwrap());
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("scripted", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let (bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1024);
        let mut cfg = Config {
            datadir: dir.to_path_buf(),
            ..Config::default()
        };
        // `--dev` on chain 1337: the worker is `solo`, so it needs no peer to call itself synced
        cfg.dev.enabled = true;
        let dev = Arc::new(DevControl::default());
        // the worker builds only the blocks the test asks for (`turn`), whatever the wall clock does
        dev.set_automine(false);
        let mut svc = ProducerService::new_standby(
            &cfg,
            core,
            pool,
            peers,
            bft_rx,
            Arc::new(Progress::default()),
            GasTargets::new(30_000_000, None),
            MiningCtl::new(None, crate::diskguard::ImportGate::default()),
            BftPool::new(),
        )
        .unwrap()
        .with_dev(Some(dev.clone()));
        let Some(Runner::Standby(s)) = svc.runner.take() else {
            panic!("a new producer is in standby")
        };
        let w = s
            .into_active(ProdSigner::Local(me), None, true, 0, None, None)
            .map_err(|(_, e)| e)
            .unwrap();
        (w, dev, bft_tx)
    }

    fn start(dir: PathBuf, spec: xone_chainspec::ChainSpec, genesis_json: String) -> Self {
        Self::start_on(dir, spec, genesis_json, false)
    }

    fn start_on(
        dir: PathBuf,
        spec: xone_chainspec::ChainSpec,
        genesis_json: String,
        disk: bool,
    ) -> Self {
        let other = LocalSigner::from_dev_seed("scripted-other").unwrap();
        let (w, dev, bft_tx) = Self::open_worker(&dir, spec, &genesis_json, disk);
        let (_, mut other_unit) = open_swap_unit(
            &dir.join("other"),
            ProdSigner::Local(LocalSigner::from_dev_seed("scripted-other").unwrap()),
            0,
        )
        .unwrap();
        other_unit.set_durability(Durability::Durable);
        let mut s = Self {
            dir,
            w,
            dev,
            other,
            other_unit,
            bft_tx,
            genesis_json,
            keep_dir: false,
        };
        // the first tick starts the BFT machine on the genesis QC
        s.w.tick();
        assert!(s.w.bft.initialized(), "the machine starts at genesis");
        s
    }

    fn sign_tx(&mut self, by_candidate: bool) -> Raw {
        let (n, hash) = self.head();
        let tx = signtx::build(n, hash, 0);
        let chain = self.w.spec.chain_id;
        let raw = if by_candidate {
            signtx::encode_signed(&tx, chain, &mut self.other_unit)
        } else {
            let (_, mut unit) = open_swap_unit(
                &self.dir.join("stranger"),
                ProdSigner::Local(LocalSigner::from_dev_seed("scripted-stranger").unwrap()),
                0,
            )
            .unwrap();
            unit.set_durability(Durability::Durable);
            signtx::encode_signed(&tx, chain, &mut unit)
        };
        to_wire(&raw.unwrap())
    }

    fn stop(mut self) {
        let sealed = self.head_header().timestamp;
        self.keep_dir = true;
        drop(self);
        while crate::services::core::now() < sealed {
            thread::sleep(Duration::from_millis(100));
        }
    }

    pub(super) fn head(&self) -> (u64, B256) {
        self.w.core.head()
    }

    pub(super) fn head_header(&self) -> Header {
        self.w.core.hist.read().tip().header.clone()
    }

    pub(super) fn round(&self) -> u64 {
        self.w.bft.round()
    }

    pub(super) fn highest_qc(&self) -> BlockInfo {
        self.w.bft.highest_qc().proposed_block_info.clone()
    }

    /// The worker's own key.
    pub(super) fn me(&self) -> Address {
        self.w.me
    }

    /// The masternode that leads `round`, by the epoch of the head.
    pub(super) fn leader(&self, round: u64) -> Address {
        let h = self.w.core.hist.read();
        let e = HistChain::new(&h, &HashMap::new(), None)
            .epoch_of_round(round)
            .unwrap();
        let n = e.masternodes.len() as u64;
        e.masternodes[usize::try_from(round % self.w.spec.xdpos.epoch % n).unwrap()]
    }

    /// Moves the producer clock on by `secs`.
    pub(super) fn advance(&self, secs: u64) {
        self.dev.increase_time(secs);
    }

    /// Lets the worker build one block at its next turn, one mine period on.
    pub(super) fn turn(&self) {
        self.dev.request(1);
        self.advance(PERIOD);
    }

    /// One worker tick.
    pub(super) fn tick(&mut self) {
        self.w.tick();
    }

    /// Ticks until `done` holds; false when it did not within [`MAX_TICKS`].
    pub(super) fn tick_until(&mut self, mut done: impl FnMut(&Self) -> bool) -> bool {
        for _ in 0..MAX_TICKS {
            if done(self) {
                return true;
            }
            self.w.tick();
            if done(self) {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        false
    }

    /// The gap number a vote for `hash` carries.
    fn gap_of(&self, hash: B256) -> u64 {
        let h = self.w.core.hist.read();
        HistChain::new(&h, &self.w.side, Some(&self.w.core.hist))
            .epoch(&hash)
            .unwrap()
            .gap
    }

    /// The other masternode's vote for `info`, put on the worker's BFT inbox.
    pub(super) fn other_votes(&self, info: &BlockInfo, gap: u64) {
        let d = vote_digest(info, gap);
        let sig = xone_primitives::Signer::sign(&self.other, Domain::VoteV2, &d).unwrap();
        let v = Vote {
            proposed_block_info: info.clone(),
            signature: sig.bytes,
            gap_number: gap,
        };
        self.bft_tx.send((peer(), BftMessage::Vote(v))).unwrap();
    }

    /// The other masternode's timeout of `round`, put on the worker's BFT inbox.
    pub(super) fn other_times_out(&self, round: u64, gap: u64) {
        let d = timeout_digest(round, gap);
        let sig = xone_primitives::Signer::sign(&self.other, Domain::TimeoutV2, &d).unwrap();
        let t = xone_primitives::Timeout {
            round,
            signature: sig.bytes,
            gap_number: gap,
        };
        self.bft_tx.send((peer(), BftMessage::Timeout(t))).unwrap();
    }

    /// The worker's round timer runs out now (the machine set it; the test does not wait for it).
    pub(super) fn expire_timer(&mut self) {
        if let Some((token, _)) = self.w.timer {
            self.w.timer = Some((token, Instant::now()));
        }
    }

    /// The other masternode's vote for the held block `h`.
    pub(super) fn other_votes_for(&self, h: &Header) {
        let info = info_of(h);
        let gap = self.gap_of(info.hash);
        self.other_votes(&info, gap);
    }

    /// A block of the other masternode on `parent` at `round` with `qc`, executed on the worker's store and
    /// sealed with the other masternode's own record. Not imported.
    pub(super) fn other_builds(
        &mut self,
        parent: &Header,
        round: u64,
        qc: &QuorumCert,
    ) -> (Header, Body) {
        self.other_builds_with(parent, round, qc, Body::default())
            .unwrap()
    }

    /// [`Self::other_builds`] with the transactions of `body`; `Err` when it does not execute.
    fn other_builds_with(
        &mut self,
        parent: &Header,
        round: u64,
        qc: &QuorumCert,
        body: Body,
    ) -> Result<(Header, Body), String> {
        let w = &mut self.w;
        let number = parent.number + 1;
        let me = self.other.address();
        let skel = |switch| {
            seal_v2::prepare(&seal_v2::Prepare {
                parent,
                round,
                qc,
                me,
                gas_limit: gaslimit::gas_limit_with_floor(
                    &w.spec,
                    parent.gas_limit,
                    number,
                    w.gas.ceil(),
                    w.gas.floor(),
                ),
                base_fee: gaslimit::base_fee(&w.spec, number),
                time: timing::v2_block_time(parent.timestamp, PERIOD, w.clock()),
                switch,
            })
            .unwrap()
        };
        let h = skel(None);
        // the first V2 block is an epoch switch: it carries the masternodes, as the worker's own would
        let lists = {
            let hist = w.core.hist.read();
            let switch = epoch_switch::of_header_spec(&w.spec, &h).is_ok_and(|(s, _)| s);
            match hist.context(&h, parent, None) {
                Ok(Context::V2(c)) if switch => Some((c.masternodes.clone(), c.penalties.clone())),
                _ => None,
            }
        };
        let h = if lists.is_some() { skel(lists) } else { h };
        let out = w
            .execute_body(parent, &h, me, &body)?
            .map_err(|e| e.to_string())?;
        let h = assemble(h, &Roots::from(&out));
        let bind_bal = w
            .spec
            .xdpos
            .v2
            .as_ref()
            .is_some_and(|v| v.is_bal_seal(number));
        let h = seal_v2::seal(
            h,
            round,
            &mut self.other_unit,
            bind_bal,
            SigningMode::Classical,
        )
        .unwrap();
        Ok((h, body))
    }

    /// The block reaches the worker's store as a peer's block does (pushed, or fetched by hash).
    pub(super) fn deliver(&self, h: &Header, body: &Body) -> Outcome {
        self.w
            .core
            .import(h.clone(), body.clone(), self.w.clock())
            .unwrap()
    }

    /// One certified block on the head, built by the leader of the worker's round: the worker's own turn
    /// (the clock is moved one period on), or the other's block delivered to the worker. Both votes
    /// follow, so the round ends with the block's QC.
    pub(super) fn certified_block(&mut self) -> Header {
        let round = self.round();
        let parent = self.head_header();
        let block = if self.leader(round) == self.me() {
            self.turn();
            assert!(
                self.tick_until(|s| s.head().0 == parent.number + 1),
                "the worker did not build on {} in round {round}",
                parent.number
            );
            self.head_header()
        } else {
            let qc = self.w.bft.highest_qc().clone();
            self.advance(PERIOD);
            let (h, body) = self.other_builds(&parent, round, &qc);
            self.deliver(&h, &body);
            h
        };
        let hash = block.hash();
        self.other_votes_for(&block);
        assert!(
            self.tick_until(|s| s.highest_qc().hash == hash),
            "no QC for block {} round {round}",
            block.number
        );
        block
    }
}

pub(super) fn info_of(h: &Header) -> BlockInfo {
    BlockInfo {
        hash: h.hash(),
        round: h.v2_or_v3_round().unwrap(),
        number: h.number,
    }
}

/// How the sibling and the other masternode's vote for it reach the worker.
#[derive(Debug, Clone, Copy)]
enum Arrival {
    /// The block, then the vote.
    BlockFirst,
    /// The vote, then the block (a by-hash fetch after the vote named it).
    VoteFirst,
    /// The vote only: the block never comes.
    VoteOnly,
}

fn arrival() -> impl proptest::strategy::Strategy<Value = Arrival> {
    proptest::prop_oneof![
        proptest::strategy::Just(Arrival::BlockFirst),
        proptest::strategy::Just(Arrival::VoteFirst),
        proptest::strategy::Just(Arrival::VoteOnly),
    ]
}

// Net2040 round 915719: the worker's head H is certified in round r. The leader of round r + 1
// built its block S on H's parent instead (a sibling of H, with the parent's QC). The worker gets S and the
// leader's vote for S in either order, or the vote only, after `prefix` certified blocks and `idle` quiet
// ticks. When both votes make a QC on S, the worker makes S its head and builds the next block on S at its
// own turn. Without the block, the head stays H and no QC forms.
proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 12,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]
    #[test]
    fn a_qc_on_a_held_sibling_makes_it_the_head_for_the_next_turn(
        prefix in 1usize..6,
        idle in 0usize..4,
        how in arrival(),
    ) {
        let mut s = Scripted::new("sibling-qc");
        for _ in 0..prefix {
            s.certified_block();
        }
        // the worker must lead round r (its head H) and the other one r + 1 (the sibling S)
        if s.leader(s.round()) != s.me() {
            s.certified_block();
        }
        let parent = s.head_header();
        let r = s.round();
        let parent_qc = s.w.bft.highest_qc().clone();
        // S is built while H's parent is still the head: round r + 1, the parent's QC
        let (sib, sib_body) = s.other_builds(&parent, r + 1, &parent_qc);
        let held = s.certified_block();
        proptest::prop_assert_eq!(held.parent_hash, parent.hash());
        proptest::prop_assert_eq!(s.round(), r + 1);
        for _ in 0..idle {
            s.tick();
        }
        let sib_info = info_of(&sib);
        // the gap of S is the gap of its parent's epoch
        let gap = s.gap_of(parent.hash());
        match how {
            Arrival::BlockFirst => {
                proptest::prop_assert_eq!(format!("{:?}", s.deliver(&sib, &sib_body)), "Side");
                s.tick();
                s.other_votes(&sib_info, gap);
            }
            Arrival::VoteFirst => {
                s.other_votes(&sib_info, gap);
                s.tick();
                proptest::prop_assert_eq!(format!("{:?}", s.deliver(&sib, &sib_body)), "Side");
            }
            Arrival::VoteOnly => s.other_votes(&sib_info, gap),
        }
        if matches!(how, Arrival::VoteOnly) {
            for _ in 0..20 {
                s.tick();
            }
            proptest::prop_assert_eq!(s.head(), (held.number, held.hash()));
            proptest::prop_assert_ne!(s.highest_qc().hash, sib_info.hash);
            return Ok(());
        }
        proptest::prop_assert!(
            s.tick_until(|s| s.highest_qc().hash == sib_info.hash),
            "the worker's vote and the other's make a QC on the sibling"
        );
        // the worker leads round r + 2: the head must be S before that turn, and the turn builds on S
        proptest::prop_assert_eq!(s.leader(r + 2), s.me());
        proptest::prop_assert!(
            s.tick_until(|s| s.head() == (sib.number, sib_info.hash)),
            "the QC is on the held sibling {} but the head stays {:?}",
            sib_info.hash,
            s.head()
        );
        s.turn();
        proptest::prop_assert!(
            s.tick_until(|s| s.head().0 == sib.number + 1),
            "no block at the worker's turn after the sibling became the head"
        );
        let next = s.head_header();
        proptest::prop_assert_eq!(next.parent_hash, sib_info.hash);
        proptest::prop_assert_eq!(next.extra_fields_v2().unwrap().round, r + 2);
    }
}

/// Disk state, a head H whose trie holds part of a contract's storage trie (a block built on H
/// and not committed loaded it), and a sibling of H that writes another slot of that contract.
struct BelowHead {
    s: Scripted,
    parent: Header,
    head: (Header, Body),
    round: u64,
    qc: QuorumCert,
    sibling: (Header, Body),
    child: (Header, Body),
}

impl BelowHead {
    /// `candidate`: build the block on H.
    fn new(tag: &str, candidate: bool) -> Self {
        let slot = |i: u64| alloy_primitives::keccak256(i.to_be_bytes());
        let store = Address::repeat_byte(0x57);
        let key = secp256k1::SecretKey::from_secret_bytes([0x61; 32]).unwrap();
        let public = key.public_key().serialize_uncompressed();
        let from = Address::from_slice(&alloy_primitives::keccak256(&public[1..])[12..]);
        let write = |i: u64, nonce: u64| Body {
            transactions: vec![legacy_tx(
                &key,
                nonce,
                1_000_000_000_000,
                100_000,
                store,
                slot(i).as_slice(),
            )
            .into()],
            ..Body::default()
        };
        let mut s = Scripted::with_genesis_on(
            tag,
            true,
            |_, g| {
                let slots: serde_json::Map<_, _> = (0..500)
                    .map(|i| (slot(i).to_string(), slot(i).to_string().into()))
                    .collect();
                let alloc = &mut g["alloc"];
                // SSTORE(calldata word 0, 1)
                alloc[alloy_primitives::hex::encode(store)] = serde_json::json!({
                    "balance": "0x0", "code": "0x600160003555", "storage": slots
                });
                alloc[alloy_primitives::hex::encode(from)] =
                    serde_json::json!({ "balance": "0xde0b6b3a7640000" });
            },
            |_, _| {},
        );
        s.certified_block();
        s.certified_block();
        s.advance(5 * PERIOD);
        let parent = s.head_header();
        // the other masternode seals every block here: it leads each second round
        let round = s.round();
        let round = round + u64::from(s.leader(round) == s.me());
        let qc = s.w.bft.highest_qc().clone();
        let (head, head_body) = s
            .other_builds_with(&parent, round, &qc, write(3, 0))
            .unwrap();
        let sibling = s
            .other_builds_with(&parent, round + 2, &qc, write(1, 0))
            .unwrap();
        // the child of the sibling is built while the sibling is the head; then H takes its place
        assert_eq!(s.deliver(&sibling.0, &sibling.1), Outcome::Extended);
        let info = info_of(&sibling.0);
        let digest = vote_digest(&info, qc.gap_number);
        let me = LocalSigner::from_dev_seed("scripted-producer").unwrap();
        let sib_qc = QuorumCert {
            signatures: [&me, &s.other]
                .map(|k| {
                    xone_primitives::Signer::sign(k, Domain::VoteV2, &digest)
                        .unwrap()
                        .bytes
                })
                .into(),
            proposed_block_info: info,
            gap_number: qc.gap_number,
        };
        let child = s.other_builds(&sibling.0, round + 4, &sib_qc);
        s.w.core.unwind_to(parent.number).unwrap();
        assert_eq!(s.deliver(&head, &head_body), Outcome::Extended);
        if candidate {
            let head_qc = QuorumCert {
                proposed_block_info: info_of(&head),
                ..qc.clone()
            };
            s.other_builds_with(&head, round + 6, &head_qc, write(2, 1))
                .unwrap();
        }
        // every block above is due
        s.advance(5 * PERIOD);
        Self {
            s,
            parent,
            head: (head, head_body),
            round,
            qc,
            sibling,
            child,
        }
    }
}

#[test]
fn a_sibling_is_imported_while_the_head_holds_part_of_a_storage_trie() {
    let runs = [true, false].map(|candidate| {
        let t = BelowHead::new("disk-sibling", candidate);
        let core = t.s.w.core.clone();
        let now = t.s.w.clock();
        let genesis = xone_chainspec::Genesis::from_json(&t.s.genesis_json).unwrap();
        let dir = t.s.dir.join("memory");
        let memory = Core::open(core.spec.clone(), &genesis, &dir, 0).unwrap();
        for n in 1..=t.parent.number {
            let h = core.hist.read().at(n).unwrap().header.clone();
            let body = core.body(n, h.hash()).unwrap();
            memory.import(h, body, now).unwrap();
        }
        memory.import(t.head.0.clone(), t.head.1, now).unwrap();
        let tries = [0; 3].map(|_| {
            let r = core.import(t.sibling.0.clone(), t.sibling.1.clone(), now);
            r.map_err(|e| e.to_string())
        });
        let side = memory.import(t.sibling.0.clone(), t.sibling.1.clone(), now);
        assert_eq!(side.unwrap(), Outcome::Side);
        // the branch of the sibling wins, whether the sibling was stored or not
        for c in [&core, &memory] {
            let branch = vec![t.sibling.clone(), t.child.clone()];
            assert_eq!(c.adopt(branch, now).unwrap(), (1, 2));
            assert_eq!(c.head(), (t.child.0.number, t.child.0.hash()));
            let root = c.chain.with_store(|s| s.state_root());
            assert_eq!(root, t.child.0.state_root);
        }
        (candidate, tries)
    });
    let want = [true, false].map(|c| (c, [0; 3].map(|_| Ok(Outcome::Side))));
    assert_eq!(runs, want);
}

#[test]
fn a_held_sibling_is_adopted_while_the_head_holds_part_of_a_storage_trie() {
    let t = BelowHead::new("disk-adopt", true);
    assert_eq!(t.s.deliver(&t.sibling.0, &t.sibling.1), Outcome::Side);
    let hash = t.sibling.0.hash();
    let dropped = t.s.w.core.adopt_sibling(hash, t.s.w.clock()).unwrap();
    assert_eq!(dropped[0].hash, t.head.0.hash());
    assert_eq!(t.s.head(), (t.sibling.0.number, hash));
    assert_eq!(t.s.deliver(&t.child.0, &t.child.1), Outcome::Extended);
}

#[test]
fn a_block_is_built_below_a_head_that_holds_part_of_a_storage_trie() {
    let mut t = BelowHead::new("disk-build", true);
    let tries = [8, 10, 12].map(|n| {
        let body = t.sibling.1.clone();
        let built = t.s.other_builds_with(&t.parent, t.round + n, &t.qc, body);
        built.map(|b| b.0.state_root)
    });
    assert_eq!(tries, [0; 3].map(|_| Ok(t.sibling.0.state_root)));
}

struct Removed(std::sync::atomic::AtomicUsize);

impl crate::hooks::LiveHooks for Removed {
    fn on_block(&self, ev: crate::hooks::ChainEvent<'_>) {
        if ev.removed {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

#[test]
fn a_failed_switch_to_the_qc_sibling_is_not_repeated_on_every_tick() {
    use super::super::core::history_fault;
    let mut s = Scripted::new("sibling-qc-fault");
    s.certified_block();
    if s.leader(s.round()) != s.me() {
        s.certified_block();
    }
    let parent = s.head_header();
    let r = s.round();
    let parent_qc = s.w.bft.highest_qc().clone();
    let (sib, sib_body) = s.other_builds(&parent, r + 1, &parent_qc);
    let held = s.certified_block();
    let hash = sib.hash();
    assert_eq!(format!("{:?}", s.deliver(&sib, &sib_body)), "Side");
    s.tick();
    let mut unknown = info_of(&held);
    unknown.hash = B256::repeat_byte(5);
    let round = s.round();
    assert!(!s.w.qc_on_sibling(round, &unknown));
    assert!(s.w.sibling_failed.is_none());
    history_fault::AT.lock().unwrap().push(hash);
    let removed = std::sync::Arc::new(Removed(Default::default()));
    s.w.core.add_hook(removed.clone());
    s.other_votes(&info_of(&sib), s.gap_of(parent.hash()));
    assert!(s.tick_until(|s| s.w.sibling_failed.is_some()));
    let tried = Instant::now();
    let count = || removed.0.load(std::sync::atomic::Ordering::SeqCst);
    let first = count();
    assert!(first >= 1);
    while tried.elapsed() < SIBLING_RETRY / 2 {
        s.tick();
    }
    assert_eq!(count(), first);
    assert_eq!(s.head(), (held.number, held.hash()));
    history_fault::AT.lock().unwrap().retain(|h| *h != hash);
    std::thread::sleep(SIBLING_RETRY);
    assert!(s.tick_until(|s| s.head() == (sib.number, hash)));
}

// The other masternode's block H of round r gets no QC (its leader never votes), round r
// times out, and the worker leads round r + 1 with the highest QC on H's parent. The worker builds its block
// on that parent, not on H, executing it on the parent's state while H stays the head; the block is kept
// beside H and, once the other masternode votes for it, becomes the head. Any prefix, idle ticks, and either
// order of the two timeouts.
proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 12,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]
    #[test]
    fn a_leader_after_an_uncertified_head_builds_on_the_highest_qc_parent(
        prefix in 1usize..6,
        idle in 0usize..4,
        other_first in proptest::prelude::any::<bool>(),
    ) {
        let mut s = Scripted::new("qc-parent");
        for _ in 0..prefix {
            s.certified_block();
        }
        // the other masternode must lead round r (its block H) and the worker r + 1
        if s.leader(s.round()) == s.me() {
            s.certified_block();
        }
        let parent = s.head_header();
        let r = s.round();
        let gap = s.gap_of(parent.hash());
        let qc = s.w.bft.highest_qc().clone();
        s.advance(PERIOD);
        let (head, body) = s.other_builds(&parent, r, &qc);
        proptest::prop_assert_eq!(format!("{:?}", s.deliver(&head, &body)), "Extended");
        for _ in 0..idle.max(1) {
            s.tick();
        }
        // round r ends with a TC, not a QC
        if other_first {
            s.other_times_out(r, gap);
            s.tick();
        }
        s.expire_timer();
        s.tick();
        if !other_first {
            s.other_times_out(r, gap);
        }
        proptest::prop_assert!(s.tick_until(|s| s.round() == r + 1), "round {} times out", r);
        proptest::prop_assert_eq!(s.highest_qc().hash, parent.hash());
        proptest::prop_assert_eq!(s.leader(r + 1), s.me());
        s.turn();
        let built = |s: &Scripted| {
            s.w.side
                .values()
                .find(|h| h.parent_hash == parent.hash() && h.hash() != head.hash())
                .cloned()
        };
        proptest::prop_assert!(
            s.tick_until(|s| built(s).is_some()),
            "the worker built no block on the highest-QC parent {} (head {:?})",
            parent.number,
            s.head()
        );
        let ours = built(&s).unwrap();
        proptest::prop_assert_eq!(ours.extra_fields_v2().unwrap().round, r + 1);
        proptest::prop_assert_eq!(s.head(), (head.number, head.hash()), "H stays the head");
        s.other_votes_for(&ours);
        proptest::prop_assert!(
            s.tick_until(|s| s.head() == (ours.number, ours.hash())),
            "the certified block on the QC parent is not the head"
        );
    }
}

#[test]
fn a_v2_build_and_a_pending_block_each_set_one_build_mark() {
    let mut s = Scripted::new("build-mark");
    for _ in 0..6 {
        let ours = s.leader(s.round()) == s.me();
        let before = s.w.mining.beat.builds();
        s.certified_block();
        assert_eq!(s.w.mining.beat.builds() - before, u64::from(ours));
    }
    assert!(s.w.mining.beat.builds() >= 2);

    let before = s.w.mining.beat.builds();
    let (number, parent_hash) = s.head();
    s.w.pending = Some((
        Header {
            number: number + 1,
            parent_hash,
            ..Header::default()
        },
        vec![],
    ));
    s.w.finish_pending();
    assert!(s.w.pending.is_none());
    assert_eq!(s.w.mining.beat.builds() - before, 1);
}

#[test]
fn a_deliberate_wait_of_the_worker_is_not_lag() {
    let s = Scripted::new("wait-lag");
    let beat = s.w.mining.beat.clone();
    beat.pass_started();
    let sampled = thread::scope(|scope| {
        let sampler = scope.spawn(|| {
            thread::sleep(Duration::from_millis(500));
            beat.lag_now()
        });
        s.w.wait(Duration::from_secs(2));
        sampler.join().unwrap()
    });
    assert_eq!(sampled, Some(0));
    assert!(beat.lag_now() < Some(100), "{:?}", beat.lag_now());
}

// Every V2 block the worker seals raises `xone_built_blocks_total`.
#[test]
fn every_v2_block_the_worker_seals_raises_built_blocks() {
    let mut s = Scripted::new("built-blocks");
    let mut ours = 0;
    for _ in 0..6 {
        let b = s.certified_block();
        if b.coinbase == s.me() {
            ours += 1;
        }
    }
    assert!(ours >= 2, "the worker led {ours} of 6 rounds");
    assert_eq!(s.w.tallies.built_totals().blocks, ours);
}

#[test]
fn a_validator_rewound_below_the_committed_block_never_signs_an_old_round_again() {
    let mut s = Scripted::new("rewind");
    for _ in 0..8 {
        s.certified_block();
    }
    let (head, committed) = (s.head(), s.w.core.chain.committed().unwrap());
    assert_eq!((head.0, committed.number), (8, 5));
    let old_round = s.round();
    let before = s.w.unit.record().clone();
    assert!(before.highest_voted_round >= 7);
    let (dir, spec, json) = (s.dir.clone(), s.w.core.spec.clone(), s.genesis_json.clone());
    let raw = std::fs::read(s.w.dir.join("syncinfo.rlp")).unwrap();
    let kept = SyncInfo::decode(&mut &raw[..]).unwrap();
    assert_eq!(kept.highest_quorum_cert.proposed_block_info.number, 8);
    s.stop();

    let genesis = xone_chainspec::Genesis::from_json(&json).unwrap();
    let core = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
    assert!(core.unwind_to(4).is_err());
    let r = core.rewind_below_committed(4).unwrap();
    assert_eq!((r.old_head, r.head.0), (head, 4));
    assert_eq!(r.committed.map(|c| c.number), Some(1));

    let mut s = Scripted::start(dir, spec, json);
    assert_eq!(s.head(), r.head);
    assert_eq!(s.w.core.chain.committed(), r.committed);
    assert_eq!(s.w.unit.record(), &before);
    assert!(s.round() < old_round);
    assert_eq!(s.highest_qc().number, 3);

    let (round, parent) = (s.round(), s.head_header());
    let info = info_of(&parent);
    let gap = s.gap_of(info.hash);
    s.other_votes(&info, gap);
    s.other_times_out(round, gap);
    s.turn();
    s.expire_timer();
    for _ in 0..20 {
        s.tick();
    }
    assert_eq!((s.round(), s.head()), (round, r.head));
    let after = s.w.unit.record();
    assert_eq!(after.signed, before.signed);
    assert_eq!(after.highest_voted_round, before.highest_voted_round);

    let round = (old_round + 1..).find(|r| s.leader(*r) != s.me()).unwrap();
    let sign = |domain, digest: B256| -> Vec<Bytes> {
        ["scripted-producer", "scripted-other"]
            .iter()
            .map(|k| {
                let k = LocalSigner::from_dev_seed(k).unwrap();
                xone_primitives::Signer::sign(&k, domain, &digest)
                    .unwrap()
                    .bytes
            })
            .collect()
    };
    let qc = QuorumCert {
        signatures: sign(Domain::VoteV2, vote_digest(&info, gap)),
        proposed_block_info: info,
        gap_number: gap,
    };
    let si = SyncInfo {
        highest_quorum_cert: qc.clone(),
        highest_timeout_cert: xone_primitives::TimeoutCert {
            round: round - 1,
            signatures: sign(Domain::TimeoutV2, timeout_digest(round - 1, gap)),
            gap_number: gap,
        },
    };
    s.bft_tx.send((peer(), BftMessage::SyncInfo(si))).unwrap();
    assert!(s.tick_until(|s| s.round() == round));
    s.advance(PERIOD);
    let (h, body) = s.other_builds(&parent, round, &qc);
    assert_eq!(s.deliver(&h, &body), Outcome::Extended);
    for _ in 0..20 {
        s.tick();
    }
    assert_eq!((s.round(), s.head()), (round, (5, h.hash())));
    assert_eq!(s.w.unit.record().signed, before.signed);
}

#[test]
fn a_rewound_validator_refuses_old_rounds_after_its_own_old_timeouts_come_back() {
    use xone_consensus::v2::safety::{Fence, Intent};

    let mut s = Scripted::new("rewind-own-timeout");
    for _ in 0..8 {
        s.certified_block();
    }
    let old_round = s.round();
    let mut timeout = |gap| {
        let i = Intent::new(Kind::Timeout, old_round, timeout_digest(old_round, gap));
        xone_primitives::Timeout {
            round: old_round,
            signature: s.w.unit.sign(i).unwrap().bytes,
            gap_number: gap,
        }
    };
    let (first, last) = (timeout(1), timeout(2));
    let before = s.w.unit.record().clone();
    assert_eq!(before.signed[1].digest, timeout_digest(old_round, 2));
    let (dir, spec, json) = (s.dir.clone(), s.w.core.spec.clone(), s.genesis_json.clone());
    s.stop();
    let genesis = xone_chainspec::Genesis::from_json(&json).unwrap();
    let core = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
    assert_eq!(core.rewind_below_committed(4).unwrap().head.0, 4);

    let open_fence = |s: &mut Scripted| {
        *s.w.unit.fence_mut() = Fence::start(10);
        s.w.unit.fence_mut().set_handover(0);
        assert!(s.w.unit.fence_mut().open());
    };
    let mut s = Scripted::start(dir, spec, json);
    let round = s.round();
    assert!(round < old_round);
    open_fence(&mut s);
    s.bft_tx.send((peer(), BftMessage::Timeout(last))).unwrap();
    s.w.inbound();
    assert!(s.w.unit.fence_mut().open() && !s.w.doppelganger);
    assert_eq!(s.w.unit.record(), &before);

    s.bft_tx.send((peer(), BftMessage::Timeout(first))).unwrap();
    s.w.inbound();
    assert!(!s.w.unit.fence_mut().open() && s.w.doppelganger);
    let seen = s.w.unit.record().clone();
    assert!(seen.dominates(&before));
    assert_eq!(seen.signed[1].round, old_round);
    assert_eq!(seen.signed[1].digest, timeout_digest(old_round, 1));

    open_fence(&mut s);
    for kind in [Kind::Timeout, Kind::Propose] {
        let i = Intent::new(kind, round, B256::repeat_byte(7));
        assert!(s.w.unit.sign(i).is_err());
    }
    let vote = Intent::vote(round, B256::repeat_byte(7), round - 1, true);
    assert!(s.w.unit.sign(vote).is_err());
    s.turn();
    s.expire_timer();
    for _ in 0..20 {
        s.tick();
    }
    assert_eq!((s.round(), s.head().0), (round, 4));
    assert_eq!(s.w.unit.record().signed, seen.signed);
}

#[test]
fn a_rewound_validator_signs_again_once_the_removed_blocks_are_back() {
    let mut s = Scripted::new("rewind-back");
    let removed: Vec<Header> = (0..8).map(|_| s.certified_block()).skip(4).collect();
    let (head, old_round) = (s.head(), s.round());
    let (dir, spec, json) = (s.dir.clone(), s.w.core.spec.clone(), s.genesis_json.clone());
    s.stop();
    let genesis = xone_chainspec::Genesis::from_json(&json).unwrap();
    let core = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
    assert_eq!(core.rewind_below_committed(4).unwrap().head.0, 4);
    let core = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
    for h in removed {
        let r = core.import(h, Body::default(), crate::services::core::now());
        assert_eq!(r.unwrap(), Outcome::Extended);
    }
    drop(core);

    let mut s = Scripted::start(dir, spec, json);
    assert_eq!(s.head(), head);
    loop {
        let round = s.round();
        if round >= old_round && s.leader(round) == s.me() {
            break;
        }
        let gap = s.gap_of(s.highest_qc().hash);
        s.other_times_out(round, gap);
        s.expire_timer();
        assert!(s.tick_until(|s| s.round() == round + 1), "round {round}");
    }
    let parent = s.highest_qc();
    assert_eq!(parent.number, 7);
    s.turn();
    let next = |s: &Scripted| {
        s.w.side
            .values()
            .find(|h| h.parent_hash == parent.hash && h.hash() != head.1)
            .cloned()
    };
    assert!(s.tick_until(|s| next(s).is_some()), "no new block");
    let block = next(&s).unwrap();
    s.other_votes_for(&block);
    assert!(s.tick_until(|s| s.highest_qc().hash == block.hash()));
}

/// Four real workers, one per masternode, on one store: a chain with V1 to block 900 and the V2
/// switch at 900 (`dev::chain_with_switch`). Each block is built by whichever worker's V1 turn it is.
struct FourV1 {
    dir: PathBuf,
    ws: Vec<Box<Worker>>,
    dev: Arc<DevControl>,
}

impl Drop for FourV1 {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl FourV1 {
    fn new(tag: &str) -> Self {
        Self::with_upgrades(tag, crate::dev::Upgrades::Devnet)
    }

    fn with_upgrades(tag: &str, upgrades: crate::dev::Upgrades) -> Self {
        let dir = store_root().join(format!("xone-four-v1-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keys: Vec<LocalSigner> = (0..4)
            .map(|i| LocalSigner::from_dev_seed(&format!("four-v1-{i}")).unwrap())
            .collect();
        let addrs: Vec<Address> = keys.iter().map(LocalSigner::address).collect();
        let (genesis, table) =
            crate::dev::chain_with_switch(&addrs, PERIOD, crate::dev::CHAIN_ID, upgrades, 900)
                .unwrap();
        let spec = xone_chainspec::load_custom(&table).unwrap();
        let genesis = xone_chainspec::Genesis::from_json(&genesis).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let dev = Arc::new(DevControl::default());
        dev.set_automine(false);
        let mut ws = vec![];
        for (i, k) in keys.into_iter().enumerate() {
            let peers = Peers::new(
                xone_net::peers::Config::new("four-v1", core.spec.chain_id, core.genesis),
                secp256k1::SecretKey::from_secret_bytes([u8::try_from(i).unwrap() + 1; 32])
                    .unwrap(),
            )
            .0;
            // the receiving end stays open: no message comes in, V1 has none
            let (_bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1024);
            std::mem::forget(_bft_tx);
            let mut cfg = Config {
                datadir: dir.join(format!("w{i}")),
                ..Config::default()
            };
            cfg.dev.enabled = true;
            let mut svc = ProducerService::new_standby(
                &cfg,
                core.clone(),
                pool.clone(),
                peers,
                bft_rx,
                Arc::new(Progress::default()),
                GasTargets::new(30_000_000, None),
                MiningCtl::new(None, crate::diskguard::ImportGate::default()),
                BftPool::new(),
            )
            .unwrap()
            .with_dev(Some(dev.clone()));
            let Some(Runner::Standby(s)) = svc.runner.take() else {
                panic!("a new producer is in standby")
            };
            ws.push(
                s.into_active(ProdSigner::Local(k), None, true, 0, None, None)
                    .map_err(|(_, e)| e)
                    .unwrap(),
            );
        }
        Self { dir, ws, dev }
    }

    fn head(&self) -> (u64, B256) {
        self.ws[0].core.head()
    }

    /// One more block: one mine period on, every worker ticks until one of them built it.
    fn next_block(&mut self) -> bool {
        let want = self.head().0 + 1;
        self.dev.request(1);
        self.dev.increase_time(PERIOD);
        for _ in 0..MAX_TICKS {
            for w in &mut self.ws {
                w.tick();
                if w.core.head().0 == want {
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        false
    }
}

#[test]
fn a_v1_build_sets_one_build_mark() {
    let mut f = FourV1::new("build-mark");
    let marks = |f: &FourV1| f.ws.iter().map(|w| w.mining.beat.builds()).sum::<u64>();
    assert!(f.ws.iter().all(|w| w.mining.beat.is_solo()));
    assert_eq!(marks(&f), 0);
    assert!(f.next_block());
    assert_eq!(marks(&f), 1);
}

/// Four masternodes take turns through the V1 blocks 1 to 899, seal the checkpoint 900 as V1 with the
/// M2 list import checks, and build block 901 as the first V2 block. On main every worker refused block 900.
#[test]
fn four_masternodes_produce_v1_to_the_switch_at_900_and_the_first_v2_block() {
    let mut f = FourV1::new("to-901");
    let mut creators = std::collections::BTreeSet::new();
    for n in 1..=901u64 {
        assert!(f.next_block(), "no worker built block {n}");
        let h = f.ws[0].core.hist.read();
        let t = h.tip();
        if n <= 900 {
            creators.insert(t.miner);
        }
        assert_eq!(t.header.number, n);
        assert_eq!(f.ws[0].spec.xdpos.is_v2(n), n == 901, "block {n}");
    }
    assert_eq!(creators.len(), 4, "every masternode sealed V1 blocks");
    let h = f.ws[0].core.hist.read();
    let cp = h.header_at(900).unwrap();
    assert_eq!(cp.validators.len(), 4 * 4, "one M2 token per masternode");
    assert!(h.tip().header.extra_fields_v2().is_ok(), "block 901 is V2");
}

/// Four masternodes on the `private-latest` schedule: blocks 1 to 4 under Homestead to Byzantium, every fork
/// row up to 900 (gas50x and tipXDCXMinerDisable on the V1 checkpoint 900), and block 901 as the first V2 block.
#[test]
fn four_masternodes_on_private_latest_produce_v1_to_900_and_the_first_v2_block() {
    let mut f = FourV1::with_upgrades("pl-901", crate::dev::Upgrades::PrivateLatest);
    assert!(f.ws[0].spec.homestead == xone_chainspec::ForkBlock::At(1));
    assert!(f.ws[0].spec.byzantium == xone_chainspec::ForkBlock::At(4));
    for n in 1..=901u64 {
        assert!(f.next_block(), "no worker built block {n}");
        assert_eq!(f.head().0, n);
        assert_eq!(f.ws[0].spec.xdpos.is_v2(n), n == 901, "block {n}");
    }
    let h = f.ws[0].core.hist.read();
    assert_eq!(h.header_at(900).unwrap().validators.len(), 4 * 4);
    assert!(h.tip().header.extra_fields_v2().is_ok(), "block 901 is V2");
}

/// The checkpoint M2 list of four masternodes is `m2::validators` of the parent's 0x90 state and passes
/// import's `verify_checkpoint_validators`; the one-masternode token the producer wrote before does not.
#[test]
fn a_four_masternode_checkpoint_carries_the_m2_list_import_checks() {
    let f = FourV1::new("m2");
    let w = &f.ws[0];
    let genesis = w.core.head().1;
    let mns: Vec<Address> = f.ws.iter().map(|w| w.me).collect();
    let got = w.v1_m2(genesis, &mns).unwrap();
    // no randomize transaction: every value decrypts to 0
    let want = xone_consensus::v1::m2::validators(&vec![(vec![], B256::ZERO); 4]);
    assert_eq!(got.as_ref(), want.as_slice());
    let mut extra = vec![0u8; 32];
    for a in &mns {
        extra.extend_from_slice(a.as_slice());
    }
    extra.extend([0u8; 65]);
    let header = |v: Bytes| Header {
        number: 900,
        extra_data: extra.clone().into(),
        validators: v,
        ..Header::default()
    };
    let mut checked = false;
    w.core
        .chain
        .reader()
        .with_state(genesis, &mut |s| {
            let s = Dyn(s);
            assert!(
                xone_executor::verify_checkpoint_validators(&w.spec, &s, &header(got.clone()))
                    .is_ok()
            );
            assert!(xone_executor::verify_checkpoint_validators(
                &w.spec,
                &s,
                &header(vec![0, 0, 0, b'0'].into())
            )
            .is_err());
            checked = true;
        })
        .unwrap();
    assert!(checked);
}

/// The M2 list of a V1 checkpoint is read from the parent state inside the retryable build step. A read
/// that fails (no state for the parent) is an error of that attempt only: nothing is sealed and the same head
/// builds the checkpoint on the next try, with the M2 list of the parent's 0x90 state. Before, the read ran in
/// the checkpoint lists, where a failure spent the slot, and `v1_build` never filled the list.
#[test]
fn a_failed_m2_state_read_at_the_v1_checkpoint_is_retried_on_the_same_head() {
    let mut f = FourV1::new("m2-retry");
    for n in 1..=899u64 {
        assert!(f.next_block(), "no worker built block {n}");
    }
    let parent = {
        let h = f.ws[0].core.hist.read();
        h.tip().header.clone()
    };
    assert_eq!(parent.number, 899);
    let mns: Vec<Address> = f.ws.iter().map(|w| w.me).collect();
    // the lists the tick passes: the validators are left for the build to fill
    let checkpoint = || seal_v1::Checkpoint {
        masternodes: mns.clone(),
        penalties: vec![],
        validators: Bytes::new(),
    };
    // a parent without state: the same header with another time has an unknown hash
    let mut unknown = parent.clone();
    unknown.timestamp += 1;
    assert_ne!(unknown.hash(), parent.hash());
    for w in &mut f.ws {
        let e = w
            .v1_build(&unknown, 4, 2, Some(checkpoint()))
            .expect_err("the M2 read has no state for the parent");
        assert!(!e.is_empty());
    }
    assert_eq!(f.head().0, 899, "the failed read sealed nothing");
    // the retry on the real head: whichever worker is in turn builds block 900
    f.dev.request(1);
    f.dev.increase_time(PERIOD);
    let mut built = false;
    for w in &mut f.ws {
        if w.v1_build(&parent, 4, 2, Some(checkpoint())).is_ok() {
            built = true;
            break;
        }
    }
    assert!(built, "no worker built the checkpoint on the retry");
    let h = f.ws[0].core.hist.read();
    let cp = h.header_at(900).expect("block 900 is imported");
    let want = xone_consensus::v1::m2::validators(&vec![(vec![], B256::ZERO); 4]);
    assert_eq!(cp.validators.as_ref(), want.as_slice());
}

/// A hegota-devnet-0 frame transaction (type 6) of the dev account on the scripted chain: a
/// secp256k1 proof frame by the account's key, VERIFY by default code (both scopes), and one call.
fn dev_frame_tx() -> Vec<u8> {
    use xone_evm::frame::{Frame, FrameTx, Mode, Profile, APPROVE_SCOPE};
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(crate::dev::DEV_ACCOUNT_KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let frame = |mode, flags, to, gas, data: Vec<u8>| Frame {
        mode,
        flags,
        to,
        execution_gas: gas,
        state_gas: 0,
        value: alloy_primitives::U256::ZERO,
        data: data.into(),
    };
    let mut proof = crate::dev::DEV_ACCOUNT.into_word().to_vec();
    proof.extend_from_slice(&[0; 32 + 65]);
    let mut t = FrameTx {
        chain_id: crate::dev::CHAIN_ID,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender: crate::dev::DEV_ACCOUNT,
        frames: vec![
            frame(
                Mode::Proof,
                0,
                Some(xone_evm::frame_claim::SECP256K1_VERIFIER),
                // proof and VERIFY within the pool's MAX_VERIFY_GAS (100_000); the verifier takes 3_000
                40_000,
                proof,
            ),
            frame(Mode::Verify, APPROVE_SCOPE, None, 50_000, vec![]),
            frame(
                Mode::Default,
                0,
                Some(Address::repeat_byte(0x77)),
                30_000,
                vec![],
            ),
        ],
        // a total of 0.1 XDC and a 10 gwei tip
        max_fee: alloy_primitives::U256::from(10u64)
            .pow(alloy_primitives::U256::from(17))
            .to_be_bytes_trimmed_vec()
            .into(),
        max_priority_fee: alloy_primitives::U256::from(10_000_000_000u64)
            .to_be_bytes_trimmed_vec()
            .into(),
        blob_hashes: vec![],
    };
    let h = t.signature_hash();
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        secp256k1::Message::from_digest(h.0),
        &key,
    );
    let (id, rs) = sig.serialize_compact();
    let mut d = t.frames[0].data[..64].to_vec();
    d.push(u8::from(id));
    d.extend_from_slice(&rs);
    t.frames[0].data = d.into();
    assert_eq!(t.signature_hash(), h);
    t.encode()
}

/// An XDPoS 2.0 producer includes an EIP-8141 frame transaction on an XDC chain whose genesis
/// sets `bogotaTime`, and a second node on its own store imports the same blocks through
/// `Core::import` (a peer's block: header checks, execution, the state root of the header) and ends
/// on the same head. The second node serves the transaction under its one identifying hash, and its
/// receipt as `eth_getTransactionReceipt` writes it. Both fee rules.
#[test]
fn a_frame_tx_is_produced_on_xdpos_and_imported_by_a_second_node() {
    for burn in [false, true] {
        // `bogotaTime` one second after the genesis (signet.py `--bogota-in`), and the fee rule
        let mut s = Scripted::with_spec(&format!("frame-{burn}"), |spec, genesis| {
            let g: serde_json::Value = serde_json::from_str(genesis).unwrap();
            let t = g["timestamp"].as_str().unwrap().trim_start_matches("0x");
            let t = u64::from_str_radix(t, 16).unwrap();
            spec.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
                "bogotaTime".to_string(),
                serde_json::Value::from(t + 1),
            )]));
            spec.frame_fee_burn = burn;
            // a typed tx enters an XDC pool only from the `eip1559` row (and Berlin, London); the dev
            // spec has none of them, a signet genesis (`private-latest`) has all three from early blocks
            spec.berlin = xone_chainspec::ForkBlock::At(0);
            spec.london = xone_chainspec::ForkBlock::At(0);
            spec.eip1559 = xone_chainspec::ForkBlock::At(0);
        });
        let spec = s.w.core.spec.clone();
        assert!(!spec.ethereum_rules && spec.is_bogota_at(1, u64::MAX));

        let mut blocks: Vec<(Header, Body)> = Vec::new();
        let keep = |s: &Scripted, h: &Header, blocks: &mut Vec<(Header, Body)>| {
            let body = s.w.core.body(h.number, h.hash()).expect("the block's body");
            blocks.push((h.clone(), body));
            // the pool service resets the pool on every new head; the harness has none
            s.w.pool.reset();
        };
        let first = s.certified_block();
        keep(&s, &first, &mut blocks);
        let raw = dev_frame_tx();
        let id = xone_executor::tx::tx_hash(&raw);
        assert_ne!(id, alloy_primitives::keccak256(&raw));
        let added = s.w.pool.add_raws(&[raw.as_slice()]).remove(0);
        assert_eq!(
            added,
            Ok(id),
            "the pool takes the frame tx under its identifying hash"
        );
        let mut carried = None;
        for _ in 0..6 {
            let h = s.certified_block();
            keep(&s, &h, &mut blocks);
            let body = &blocks.last().unwrap().1;
            if let Some(i) = body
                .transactions
                .iter()
                .position(|t| t.as_ref() == raw.as_slice())
            {
                assert_eq!(h.coinbase, s.me(), "only the worker's pool holds it");
                carried = Some((h, i));
                break;
            }
        }
        let (h, index) = carried.expect("the worker built a block with the frame tx");

        // node B: the same genesis and spec, its own store, every block as a peer's block
        let dir = store_root().join(format!("xone-frame-b-{burn}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let genesis = xone_chainspec::Genesis::from_json(&s.genesis_json).unwrap();
        let b = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
        for (bh, body) in &blocks {
            b.import(bh.clone(), body.clone(), s.w.clock())
                .unwrap_or_else(|e| panic!("node B refused block {}: {e}", bh.number));
            assert_eq!(
                b.head(),
                (bh.number, bh.hash()),
                "node B at block {}",
                bh.number
            );
        }
        assert_eq!(
            b.head(),
            s.head(),
            "both nodes on one head, so one state root"
        );

        // what node B's RPC serves: the lookup by the identifying hash, the stored bytes, the receipt
        let reader = b.chain.with_store(|st| st.reader());
        let at = u32::try_from(index).unwrap();
        assert_eq!(reader.tx(id).unwrap(), Some((h.number, at)));
        let stored = b.body(h.number, h.hash()).unwrap().transactions[index].clone();
        assert_eq!(stored.as_ref(), raw.as_slice());
        let tx = xone_rpc::json::tx_json(&stored, b.spec.chain_id, None).unwrap();
        assert_eq!(tx["hash"], serde_json::json!(format!("{id:#x}")));
        assert_eq!(tx["type"], serde_json::json!("0x6"));
        let receipts =
            xone_rpc::json::decode_receipts(&b.receipts(h.number, h.hash()).unwrap()).unwrap();
        let loc = xone_rpc::json::Loc {
            block: h.hash(),
            number: h.number,
            time: h.timestamp,
            index: u64::from(at),
            base_fee: h.base_fee,
            blob_base_fee: None,
        };
        let r = xone_rpc::json::receipt_json(&stored, &receipts, index, &loc, &b.spec).unwrap();
        assert_eq!(r["transactionHash"], serde_json::json!(format!("{id:#x}")));
        assert_eq!(r["type"], serde_json::json!("0x6"));
        assert_eq!(r["status"], serde_json::json!("0x1"));
        assert_eq!(
            r["payer"],
            serde_json::json!(format!("{:#x}", crate::dev::DEV_ACCOUNT))
        );
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A signed EIP-155 legacy transaction of `key` on the scripted chain.
fn legacy_tx(
    key: &secp256k1::SecretKey,
    nonce: u64,
    price: u128,
    gas: u64,
    to: Address,
    data: &[u8],
) -> Vec<u8> {
    use alloy_primitives::U256;
    let chain = crate::dev::CHAIN_ID;
    let rlp = |v: u64, r: U256, s: U256| {
        let mut p = vec![];
        nonce.encode(&mut p);
        price.encode(&mut p);
        gas.encode(&mut p);
        to.encode(&mut p);
        U256::ZERO.encode(&mut p);
        Bytes::copy_from_slice(data).encode(&mut p);
        v.encode(&mut p);
        r.encode(&mut p);
        s.encode(&mut p);
        let mut out = vec![];
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&p);
        out
    };
    let digest = alloy_primitives::keccak256(rlp(chain, U256::ZERO, U256::ZERO));
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        secp256k1::Message::from_digest(digest.0),
        key,
    );
    let (id, rs) = sig.serialize_compact();
    rlp(
        35 + 2 * chain + u64::from(u8::from(id)),
        U256::from_be_slice(&rs[..32]),
        U256::from_be_slice(&rs[32..]),
    )
}

/// The worker's `fill` reads the TRC21 capacities at the parent state and skips, at
/// selection, the token calls the capacity left cannot pay, so no execution refuses them.
#[test]
fn a_built_block_skips_the_token_calls_the_parent_capacity_cannot_pay() {
    use alloy_primitives::U256;
    use xone_state::system_contracts::{dyn_array_slot, trc21_issuer};
    const GAS: u64 = 30_000;
    let (token, empty, to) = (
        Address::repeat_byte(0x77),
        Address::repeat_byte(0x78),
        Address::repeat_byte(0xee),
    );
    let keys: Vec<(secp256k1::SecretKey, Address)> = (0..7u8)
        .map(|i| {
            let k = secp256k1::SecretKey::from_secret_bytes([0x61 + i; 32]).unwrap();
            let pk = k.public_key().serialize_uncompressed();
            let a = Address::from_slice(&alloy_primitives::keccak256(&pk[1..])[12..]);
            (k, a)
        })
        .collect();
    let price = std::cell::Cell::new(0u128);
    let hex = |w: U256| format!("{:#x}", B256::from(w));
    let mut s = Scripted::with_genesis(
        "trc21-capacity",
        |spec, g| {
            price.set(xone_evm::fees::trc21_gas_price(spec, 1));
            let cap = U256::from(2 * price.get() * u128::from(GAS));
            let word = |a: Address| U256::from_be_bytes(a.into_word().0);
            let mut storage = serde_json::Map::new();
            for (k, v) in [
                (U256::from(1), U256::from(2)),
                (dyn_array_slot(U256::from(1), 0, 1), word(token)),
                (dyn_array_slot(U256::from(1), 1, 1), word(empty)),
                (
                    U256::from_be_bytes(trc21_issuer::capacity_slot(token).0),
                    cap,
                ),
            ] {
                storage.insert(hex(k), hex(v).into());
            }
            let issuer = trc21_issuer::issuer(spec);
            let alloc = &mut g["alloc"];
            assert!(alloc[alloy_primitives::hex::encode(issuer)].is_null());
            alloc[alloy_primitives::hex::encode(issuer)] =
                serde_json::json!({ "balance": format!("{cap:#x}"), "storage": storage });
            for (_, a) in &keys {
                alloc[alloy_primitives::hex::encode(a)] =
                    serde_json::json!({ "balance": format!("{:#x}", U256::from(10u128.pow(18))) });
            }
        },
        |_, _| {},
    );
    let spec = s.w.spec.clone();
    let head = s.head().0;
    let fee = xone_builder::txpool::validate::min_gas_price(&spec, head).max(u128::from(
        gaslimit::base_fee(&spec, head + 1).unwrap_or_default(),
    ));
    let call = [1u8, 2, 3, 4];
    let paid: Vec<Vec<u8>> = keys[..2]
        .iter()
        .map(|(k, _)| legacy_tx(k, 0, 2 * fee, GAS, token, &call))
        .collect();
    let transfer = legacy_tx(&keys[6].0, 0, fee, 21_000, to, &[]);
    let unpaid: Vec<Vec<u8>> = keys[2..4]
        .iter()
        .map(|(k, _)| legacy_tx(k, 0, fee, GAS, token, &call))
        .chain(
            keys[4..6]
                .iter()
                .map(|(k, _)| legacy_tx(k, 0, fee, GAS, empty, &call)),
        )
        .collect();
    let all: Vec<&[u8]> = paid
        .iter()
        .chain(&unpaid)
        .chain([&transfer])
        .map(Vec::as_slice)
        .collect();
    for r in s.w.pool.add_raws(&all) {
        r.expect("the pool admits every transaction");
    }
    let before = s.w.tallies.built_totals();
    let me = s.me();
    let block = (0..6)
        .map(|_| s.certified_block())
        .find(|b| b.coinbase == me)
        .expect("the worker led a round");
    let after = s.w.tallies.built_totals();
    let body = s.w.core.body(block.number, block.hash()).unwrap();
    let ours: Vec<&[u8]> = body
        .transactions
        .iter()
        .map(AsRef::as_ref)
        .filter(|t| all.contains(t))
        .collect();
    let mut want: Vec<&[u8]> = paid.iter().map(Vec::as_slice).collect();
    want.push(&transfer);
    assert_eq!(
        ours.len(),
        3,
        "the two calls the capacity pays and the transfer"
    );
    assert!(want.iter().all(|t| ours.contains(t)));
    assert_eq!(after.blocks - before.blocks, 1);
    assert_eq!(
        after.refused - before.refused,
        0,
        "no execution refused a token call"
    );
    assert_eq!(after.skipped_invalid - before.skipped_invalid, 4);
}

#[cfg(feature = "pq-devnet")]
#[test]
fn v06_live_seal_assembles_extra_v3_and_queues_sidecar() {
    let mut s = Scripted::with_spec("v06-seal", |spec, _| {
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
    });
    let parent = s.w.core.hist.read().tip().header.clone();
    let round = 1;
    let mut h =
        s.w.v2_header(&parent, round, None, parent.timestamp + PERIOD)
            .unwrap();
    h.epoch_proof_hash = Some(B256::ZERO);
    let sealed = s.w.seal(h).expect("live v0.6 seal succeeds");
    let extra_v3 = sealed
        .extra_fields_v3()
        .expect("live v0.6 seal emits ExtraFieldsV3");
    assert_eq!(extra_v3.round, round);
    assert_eq!(sealed.validator.len(), 32);

    let queued = s.w.core.v06.drain_local_sidecars();
    assert_eq!(queued.len(), 1, "live v0.6 seal queues one local sidecar");
    let (epoch, sidecar) = &queued[0];
    assert_eq!(*epoch, sealed.number / s.w.spec.xdpos.epoch.max(1));
    assert_eq!(sidecar.block_hash, sealed.hash());
    assert_eq!(
        sealed.validator.as_ref(),
        xone_primitives::compute_validator_seal_hash(&sidecar.seal_sig).as_slice()
    );
    sidecar
        .verify_against_header(&sealed, &extra_v3)
        .expect("queued sidecar matches sealed ExtraFieldsV3 header");
}

#[cfg(feature = "pq-devnet")]
#[test]
fn v06_assembly_takes_108_backup_signatures_and_refuses_a_sidecar_over_the_cap() {
    use xone_consensus::v2::hybrid::{BACKUP_SIG, HYBRID_SIG};

    let s = Scripted::with_spec("v06-sidecar-cap", |spec, _| {
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
    });
    let parent = s.head_header();
    let info = BlockInfo {
        hash: parent.hash(),
        round: 0,
        number: parent.number,
    };
    let assemble = |n: usize, sig: usize| {
        let h =
            s.w.v2_header(&parent, 1, None, parent.timestamp + PERIOD)
                .unwrap();
        s.w.assemble_v06_extra_and_sidecar(
            h,
            1,
            info.clone(),
            0,
            &(0..n).collect::<Vec<_>>(),
            vec![Bytes::from(vec![0xaa; sig]); n],
            Bytes::from(vec![0xbb; HYBRID_SIG]),
        )
    };
    for n in [65, 66, 73, 108] {
        assert!(assemble(n, BACKUP_SIG).is_ok());
        assert_eq!(s.w.core.v06.drain_local_sidecars().len(), 1);
    }
    let err = assemble(108, 10_000).expect_err("a header without a sendable sidecar");
    assert!(err.contains("cannot be encoded"), "{err}");
    assert!(s.w.core.v06.drain_local_sidecars().is_empty());
}

#[cfg(feature = "pq-devnet")]
#[test]
fn v06_backup_qc_of_66_signatures_is_sealed_and_its_sidecar_queued() {
    use crate::services::rpc::builder_tests::captured_lines;
    use xone_consensus::v2::{
        cert::vote_payload,
        hybrid::{BackupKey, BACKUP_SIG},
    };
    use xone_primitives::pq_registry::{backup_commitment, BACKUP_ALG};

    const CHILD: &str = "XONE_TEST_BACKUP_QC_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::v06_backup_qc_of_66_signatures_is_sealed_and_its_sidecar_queued"
        );
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name.split_once("::").unwrap().1, "--exact", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    xone_primitives::pq_limits::activate_with(xone_primitives::pq_limits::BACKUP_SLH128S, 108);

    let voters: Vec<LocalSigner> = (0..65)
        .map(|i| LocalSigner::from_dev_seed(&format!("backup-voter-{i}")).unwrap())
        .chain([LocalSigner::from_dev_seed("scripted-producer").unwrap()])
        .collect();
    let addresses: Vec<Address> = voters.iter().map(|k| k.address()).collect();
    let (genesis, table) = crate::dev::chain_with_v2(
        &addresses,
        PERIOD,
        crate::dev::CHAIN_ID,
        crate::dev::Upgrades::Devnet,
    )
    .unwrap();
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    spec.set_pq_devnet(true);
    spec.pq_backup_switch_block = xone_chainspec::ForkBlock::At(0);
    spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
    let tmp = tempfile::tempdir().unwrap();
    let mut s = Scripted::start(tmp.path().join("node"), spec, genesis);

    let parent = s.head_header();
    let info = BlockInfo {
        hash: parent.hash(),
        round: 0,
        number: parent.number,
    };
    let backup = BackupKey::from_secret(&[0x42; 48]);
    let pk = backup.public_key();
    let entry = Bytes::from(
        [
            &BACKUP_ALG.to_be_bytes()[..],
            backup_commitment(BACKUP_ALG, &pk).as_slice(),
        ]
        .concat(),
    );
    s.w.core
        .hist
        .write()
        .pq
        .put(
            0,
            crate::services::hist::PqGap {
                member: None,
                hash: parent.hash(),
                seal: BTreeMap::new(),
                vote: addresses.iter().map(|a| (*a, entry.clone())).collect(),
                timeout: BTreeMap::new(),
            },
        )
        .unwrap();
    let msg = xone_evm::fees::hybrid_message_for(
        &s.w.spec,
        Domain::VoteV2,
        BACKUP_ALG,
        &vote_payload(&info, 0),
    );
    let pq = backup.sign(&msg).unwrap();
    let signatures: Vec<Bytes> = voters
        .iter()
        .map(|k| {
            let ec = xone_primitives::Signer::sign(
                k,
                Domain::VoteV2,
                &alloy_primitives::keccak256(&msg),
            )
            .unwrap()
            .bytes;
            Bytes::from([&ec[..], &pk[..], &pq[..]].concat())
        })
        .collect();
    assert!(signatures.iter().all(|sig| sig.len() == BACKUP_SIG));

    let header = |s: &Scripted, round: u64, n: usize| {
        let mut h =
            s.w.v2_header(&parent, round, None, parent.timestamp + PERIOD)
                .unwrap();
        let mut extra = h.extra_fields_v2().unwrap();
        extra.quorum_cert = QuorumCert {
            proposed_block_info: info.clone(),
            signatures: signatures[..n].to_vec(),
            gap_number: 0,
        };
        h.extra_data = Bytes::from(extra.encode_extra());
        h.epoch_proof_hash = Some(B256::ZERO);
        h
    };

    // 66 backup signatures did not fit in the 512 KiB sidecar; the round was not sealed
    let before = s.w.unit.record().clone();
    let h = header(&s, 1, 66);
    s.w.attempted = None;
    let mut sealed = None;
    let log = captured_lines(|| sealed = Some(s.w.seal(h)));
    let sealed = sealed.unwrap().expect("66 backup signatures fit");
    assert!(!log.iter().any(|l| l.starts_with("ERROR")), "{log:?}");
    let queued = s.w.core.v06.drain_local_sidecars();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].1.block_hash, sealed.hash());
    assert_eq!(queued[0].1.qc_sigs.len(), 66);
    assert_ne!(s.w.unit.record().signed, before.signed);
}

#[cfg(feature = "pq-devnet")]
#[test]
fn v06_live_seal_orders_out_of_order_qc_sigs_by_ascending_signer_slot() {
    use xone_consensus::v2::cert::vote_digest;

    let mut s = Scripted::with_spec("v06-qc-order", |spec, _| {
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
    });
    let parent = s.w.core.hist.read().tip().header.clone();
    let masternodes = {
        let hist = s.w.core.hist.read();
        hist.switch_masternodes(hist.switch_of(parent.number).unwrap())
    };
    assert_eq!(masternodes.len(), 2);

    let me_signer = LocalSigner::from_dev_seed("scripted-producer").unwrap();
    let other_signer = LocalSigner::from_dev_seed("scripted-other").unwrap();
    let slot0_signer = if masternodes[0] == me_signer.address() {
        &me_signer
    } else {
        &other_signer
    };
    let slot1_signer = if masternodes[1] == me_signer.address() {
        &me_signer
    } else {
        &other_signer
    };

    let info = BlockInfo {
        hash: parent.hash(),
        round: 0,
        number: parent.number,
    };
    let gap = 0u64;
    let digest = vote_digest(&info, gap);
    let sig0 = xone_primitives::Signer::sign(slot0_signer, Domain::VoteV2, &digest)
        .unwrap()
        .bytes;
    let sig1 = xone_primitives::Signer::sign(slot1_signer, Domain::VoteV2, &digest)
        .unwrap()
        .bytes;

    // Build header with QC signatures deliberately in descending slot order [slot 1, slot 0].
    let round = 1u64;
    let mut h =
        s.w.v2_header(&parent, round, None, parent.timestamp + PERIOD)
            .unwrap();
    let mut ev2 = h.extra_fields_v2().unwrap();
    ev2.quorum_cert = QuorumCert {
        proposed_block_info: info.clone(),
        signatures: vec![sig1.clone(), sig0.clone()],
        gap_number: gap,
    };
    h.extra_data = Bytes::from(ev2.encode_extra());
    h.epoch_proof_hash = Some(B256::ZERO);

    let sealed =
        s.w.seal(h)
            .expect("v0.6 seal with out-of-order QC succeeds");
    let extra_v3 = sealed.extra_fields_v3().expect("ExtraFieldsV3");
    let queued = s.w.core.v06.drain_local_sidecars();
    assert_eq!(queued.len(), 1);
    let (_, sidecar) = &queued[0];
    sidecar
        .verify_against_header(&sealed, &extra_v3)
        .expect("sidecar commitments match header");

    // Verify ascending signer_bitmap slot order matches sidecar.qc_sigs[i] 1:1.
    let bitmap = &extra_v3.quorum_cert.signer_bitmap;
    let slots: Vec<usize> = (0..xone_primitives::MAX_SIGNER_SLOTS)
        .filter(|&i| (bitmap[i / 8] >> (i % 8)) & 1 == 1)
        .collect();
    assert_eq!(slots, vec![0, 1]);
    assert_eq!(sidecar.qc_sigs, vec![sig0.clone(), sig1.clone()]);
    for (slot, sig) in slots.iter().zip(&sidecar.qc_sigs) {
        let who = xone_primitives::signer_cache::recover(&digest, sig).unwrap();
        assert_eq!(who, masternodes[*slot]);
    }

    // Verify proposer seal over rebuilt ExtraFieldsV2 matches xone_net::pq_sidecar::v06_proposer_seal_digest.
    let mut rebuilt = sealed.clone();
    rebuilt.extra_data = Bytes::from(
        xone_primitives::ExtraFieldsV2 {
            round: extra_v3.round,
            quorum_cert: QuorumCert {
                proposed_block_info: extra_v3.quorum_cert.proposed_block_info.clone(),
                signatures: sidecar.qc_sigs.clone(),
                gap_number: extra_v3.quorum_cert.gap_number,
            },
        }
        .encode_extra(),
    );
    let seal_digest = s.w.spec.v2_sig_hash(&rebuilt);
    let proposer = xone_primitives::signer_cache::recover(&seal_digest, &sidecar.seal_sig).unwrap();
    assert_eq!(proposer, sealed.coinbase);

    // assemble_v06_extra_and_sidecar also defensively reorders unsorted slots and rejects duplicates.
    let (_, reordered) =
        s.w.assemble_v06_extra_and_sidecar(
            sealed.clone(),
            round,
            info.clone(),
            gap,
            &[1, 0],
            vec![sig1.clone(), sig0.clone()],
            sidecar.seal_sig.clone(),
        )
        .expect("unsorted direct call reorders cleanly");
    assert_eq!(reordered.qc_sigs, vec![sig0.clone(), sig1.clone()]);
    assert!(s
        .w
        .assemble_v06_extra_and_sidecar(
            sealed.clone(),
            round,
            info,
            gap,
            &[0, 0],
            vec![sig0, sig1],
            sidecar.seal_sig.clone(),
        )
        .is_err());

    // The standalone Extra v3 verifier (light clients, bridges, subnets) accepts the genuine
    // header with only the masternode list and signature checks, and refuses each tampering.
    use xone_net::pq_sidecar::{
        verify_extra_v3_sidecar, ConsensusSidecarError as E, ConsensusSidecarPayload,
    };
    use xone_primitives::signer_cache::recover;
    let check = |h: &Header, e: &xone_primitives::ExtraFieldsV3, p: &ConsensusSidecarPayload| {
        verify_extra_v3_sidecar(
            &s.w.spec,
            h,
            e,
            p,
            &masternodes,
            |_, addr, sig, ec| ec.is_none() && recover(&digest, sig).is_ok_and(|a| a == addr),
            |msg, sig, ec| ec.is_none() && recover(msg, sig).is_ok_and(|a| a == h.coinbase),
        )
    };
    // Re-commit a forged bitmap, QC signatures or SigsRoot into a header and its sidecar, so
    // each refusal comes from the check under test and not from the block hash.
    let forge = |bitmap: [u8; xone_primitives::SIGNER_BITMAP_BYTES],
                 qc_sigs: Vec<Bytes>,
                 root: Option<B256>| {
        let mut e = extra_v3.clone();
        e.quorum_cert.signer_bitmap = bitmap;
        e.quorum_cert.sigs_root =
            root.unwrap_or_else(|| xone_primitives::compute_sigs_root(&qc_sigs, &sidecar.seal_sig));
        let mut h = sealed.clone();
        h.extra_data = e.encode_extra();
        let p = ConsensusSidecarPayload {
            block_hash: h.hash(),
            qc_sigs,
            seal_sig: sidecar.seal_sig.clone(),
            ecdsa: None,
        };
        (h, e, p)
    };
    assert_eq!(check(&sealed, &extra_v3, sidecar), Ok(()));
    // A header whose bitmap changed no longer matches its sidecar.
    let mut moved = extra_v3.clone();
    moved.quorum_cert.signer_bitmap = xone_primitives::encode_signer_bitmap(&[0, 2]).unwrap();
    let moved_header = Header {
        extra_data: moved.encode_extra(),
        ..sealed.clone()
    };
    assert_eq!(
        check(&moved_header, &moved, sidecar),
        Err(E::BlockHashMismatch)
    );
    // Passing an ExtraFieldsV3 that does not match header.extra_data (or a non-V3 header) is refused.
    assert_eq!(check(&sealed, &moved, sidecar), Err(E::ExtraMismatch));
    let non_v3_header = Header {
        extra_data: Bytes::new(),
        ..sealed.clone()
    };
    assert_eq!(
        check(&non_v3_header, &extra_v3, sidecar),
        Err(E::ExtraMismatch)
    );
    let sigs = sidecar.qc_sigs.clone();
    let bm = |slots: &[usize]| xone_primitives::encode_signer_bitmap(slots).unwrap();
    let (h, e, p) = forge(bm(&[0, 2]), sigs.clone(), None);
    assert_eq!(check(&h, &e, &p), Err(E::UnknownSignerSlot(2)));
    let dup_masternodes = vec![masternodes[0], masternodes[0]];
    assert_eq!(
        verify_extra_v3_sidecar(
            &s.w.spec,
            &sealed,
            &extra_v3,
            sidecar,
            &dup_masternodes,
            |_, addr, sig, ec| ec.is_none() && recover(&digest, sig).is_ok_and(|a| a == addr),
            |msg, sig, ec| ec.is_none() && recover(msg, sig).is_ok_and(|a| a == sealed.coinbase),
        ),
        Err(E::DuplicateSignerAddress(masternodes[0]))
    );
    let (h, e, p) = forge(bm(&[0]), sigs.clone(), None);
    assert_eq!(check(&h, &e, &p), Err(E::BitmapCountMismatch));
    let (h, e, p) = forge(bm(&[0]), sigs[..1].to_vec(), None);
    assert_eq!(
        check(&h, &e, &p),
        Err(E::InsufficientQuorum { got: 1, need: 2 })
    );
    // the QC of the first V2 block is for the switch block (round 0): it has no voters, and none are
    // needed; any other QC with no voters is below quorum
    let empty_qc = |number: u64, round: u64| {
        let mut e = extra_v3.clone();
        e.quorum_cert.proposed_block_info.number = number;
        e.quorum_cert.proposed_block_info.round = round;
        e.quorum_cert.signer_bitmap = bm(&[]);
        e.quorum_cert.sigs_root = xone_primitives::compute_sigs_root(&[], &sidecar.seal_sig);
        let mut h = sealed.clone();
        h.extra_data = e.encode_extra();
        let p = ConsensusSidecarPayload {
            block_hash: h.hash(),
            qc_sigs: vec![],
            seal_sig: sidecar.seal_sig.clone(),
            ecdsa: None,
        };
        (h, e, p)
    };
    let switch = s.w.spec.xdpos.v2.as_ref().unwrap().switch_block;
    let (h, e, p) = empty_qc(switch, 0);
    // past the quorum count: the seal, signed for another header, is what fails
    assert_eq!(check(&h, &e, &p), Err(E::SealSignatureInvalid));
    for (number, round) in [(switch + 1, 0), (switch, 1)] {
        let (h, e, p) = empty_qc(number, round);
        assert_eq!(
            check(&h, &e, &p),
            Err(E::InsufficientQuorum { got: 0, need: 2 })
        );
    }
    let (h, e, p) = forge(bm(&[0, 1]), sigs.clone(), Some(B256::repeat_byte(0xab)));
    assert_eq!(check(&h, &e, &p), Err(E::SigsRootMismatch));
    let (h, e, p) = forge(bm(&[0, 1]), vec![sigs[1].clone(), sigs[0].clone()], None);
    assert_eq!(check(&h, &e, &p), Err(E::QcSignatureInvalid(0)));
    // Replacing the seal without updating commitments fails at SigsRootMismatch; recommitting a
    // valid 65-byte signature from a non-proposer signer reaches SealSignatureInvalid.
    let mut bad_sidecar = sidecar.clone();
    bad_sidecar.seal_sig = Bytes::from(vec![0u8; 65]);
    assert_eq!(
        check(&sealed, &extra_v3, &bad_sidecar),
        Err(E::SigsRootMismatch)
    );
    let wrong_proposer = if slot0_signer.address() == sealed.coinbase {
        slot1_signer
    } else {
        slot0_signer
    };
    let wrong_seal = xone_primitives::Signer::sign(wrong_proposer, Domain::SealV2, &seal_digest)
        .unwrap()
        .bytes;
    let mut bad_seal_extra = extra_v3.clone();
    bad_seal_extra.quorum_cert.sigs_root = xone_primitives::compute_sigs_root(&sigs, &wrong_seal);
    let mut bad_seal_header = sealed.clone();
    bad_seal_header.extra_data = bad_seal_extra.encode_extra();
    bad_seal_header.validator = Bytes::copy_from_slice(
        xone_primitives::compute_validator_seal_hash(&wrong_seal).as_slice(),
    );
    let bad_seal_payload = ConsensusSidecarPayload {
        block_hash: bad_seal_header.hash(),
        qc_sigs: sigs.clone(),
        seal_sig: wrong_seal,
        ecdsa: None,
    };
    assert_eq!(
        check(&bad_seal_header, &bad_seal_extra, &bad_seal_payload),
        Err(E::SealSignatureInvalid)
    );

    // Stage P1 (hybrid) sidecar: passes when both PQ and ECDSA halves verify, and refuses when
    // the ECDSA seal half fails.
    let ecdsa_qc: Vec<[u8; xone_primitives::EXTRA_SEAL]> = sigs
        .iter()
        .map(|s| s.as_ref().try_into().expect("65-byte sig"))
        .collect();
    let ecdsa_seal: [u8; xone_primitives::EXTRA_SEAL] =
        sidecar.seal_sig.as_ref().try_into().expect("65-byte seal");
    let mut p1_extra = extra_v3.clone();
    p1_extra.quorum_cert.sigs_root =
        xone_primitives::compute_sigs_root_hybrid(&sigs, &sidecar.seal_sig, &ecdsa_qc, &ecdsa_seal);
    let mut p1_header = sealed.clone();
    p1_header.extra_data = p1_extra.encode_extra();
    p1_header.validator = Bytes::copy_from_slice(
        xone_primitives::compute_validator_seal_hash_hybrid(&sidecar.seal_sig, &ecdsa_seal)
            .as_slice(),
    );
    let p1_payload = ConsensusSidecarPayload {
        block_hash: p1_header.hash(),
        qc_sigs: sigs.clone(),
        seal_sig: sidecar.seal_sig.clone(),
        ecdsa: Some(xone_net::pq_sidecar::HybridEcdsaSigs {
            qc_sigs: ecdsa_qc,
            seal_sig: ecdsa_seal,
        }),
    };
    let p1_seal_digest = xone_net::pq_sidecar::v06_proposer_seal_digest(
        &s.w.spec,
        &p1_header,
        &p1_extra,
        &p1_payload,
    );
    let p1_proposer = if slot0_signer.address() == p1_header.coinbase {
        slot0_signer
    } else {
        slot1_signer
    };
    let p1_seal_sig: [u8; xone_primitives::EXTRA_SEAL] =
        xone_primitives::Signer::sign(p1_proposer, Domain::SealV2, &p1_seal_digest)
            .unwrap()
            .bytes
            .as_ref()
            .try_into()
            .expect("65-byte seal");
    // Re-commit the P1 seal signature over the P1 seal digest so recover() matches p1_header.coinbase.
    let p1_seal_bytes = Bytes::copy_from_slice(&p1_seal_sig);
    p1_extra.quorum_cert.sigs_root = xone_primitives::compute_sigs_root_hybrid(
        &sigs,
        &p1_seal_bytes,
        &p1_payload.ecdsa.as_ref().unwrap().qc_sigs,
        &p1_seal_sig,
    );
    p1_header.extra_data = p1_extra.encode_extra();
    p1_header.validator = Bytes::copy_from_slice(
        xone_primitives::compute_validator_seal_hash_hybrid(&p1_seal_bytes, &p1_seal_sig)
            .as_slice(),
    );
    let p1_payload = ConsensusSidecarPayload {
        block_hash: p1_header.hash(),
        qc_sigs: sigs,
        seal_sig: p1_seal_bytes,
        ecdsa: Some(xone_net::pq_sidecar::HybridEcdsaSigs {
            qc_sigs: p1_payload.ecdsa.unwrap().qc_sigs,
            seal_sig: p1_seal_sig,
        }),
    };
    assert_eq!(
        verify_extra_v3_sidecar(
            &s.w.spec,
            &p1_header,
            &p1_extra,
            &p1_payload,
            &masternodes,
            |_, addr, sig, ec| {
                ec.is_some_and(|e| recover(&digest, e).is_ok_and(|a| a == addr))
                    && recover(&digest, sig).is_ok_and(|a| a == addr)
            },
            |msg, sig, ec| {
                ec.is_some_and(|e| recover(msg, e).is_ok_and(|a| a == p1_header.coinbase))
                    && recover(msg, sig).is_ok_and(|a| a == p1_header.coinbase)
            },
        ),
        Ok(())
    );
    assert_eq!(
        verify_extra_v3_sidecar(
            &s.w.spec,
            &p1_header,
            &p1_extra,
            &p1_payload,
            &masternodes,
            |_, addr, sig, ec| {
                ec.is_some_and(|e| recover(&digest, e).is_ok_and(|a| a == addr))
                    && recover(&digest, sig).is_ok_and(|a| a == addr)
            },
            |_msg, _sig, ec| {
                assert!(ec.is_some());
                false
            },
        ),
        Err(E::SealSignatureInvalid)
    );
}

#[cfg(feature = "pq-devnet")]
#[test]
fn v06_extra_v3_headers_parse_in_producer_facts_and_side_facts() {
    let mut s = Scripted::with_spec("v06-extra-v3-parse", |spec, _| {
        spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
    });
    let parent = s.w.core.hist.read().tip().header.clone();
    let masternodes = {
        let hist = s.w.core.hist.read();
        hist.switch_masternodes(hist.switch_of(parent.number).unwrap())
    };
    let round = if masternodes[1 % masternodes.len()] == s.w.me {
        1u64
    } else {
        2u64
    };
    let h =
        s.w.v2_header(
            &parent,
            round,
            Some((masternodes, vec![])),
            parent.timestamp + PERIOD,
        )
        .unwrap();
    let (body, out) = s.w.fill(&parent, &h, s.w.me).expect("fill block 1");
    let mut h = assemble(h, &Roots::from(&out));
    h.epoch_proof_hash = Some(B256::ZERO);
    let sealed = s.w.seal(h).expect("v0.6 seal succeeds");
    let hash = sealed.hash();

    // Producer side_facts / behind_head must accept Extra v3 without error.
    let sf = side_facts(&sealed).expect("side_facts must accept Extra v3 header");
    assert_eq!(sf.round, round);
    assert_eq!(sf.hash, hash);
    assert!(sf.qc.is_some());
    assert!(behind_head(&sealed, round));
    assert!(!behind_head(&sealed, round + 1));

    // Import into core and verify facts(tip) + header v2_or_v3_round on Extra v3 head.
    s.w.core
        .import(sealed.clone(), body, sealed.timestamp + 1)
        .expect("import Extra v3 block");
    let hist = s.w.core.hist.read();
    let cf = facts(hist.tip());
    assert_eq!(cf.round, round);
    assert!(cf.qc.is_some());
    assert_eq!(hist.tip().header.v2_or_v3_round().unwrap(), round);
    drop(hist);
    let rpc = crate::services::rpc::RpcConsensus {
        core: s.w.core.clone(),
        bft_pool: BftPool::new(),
    };
    assert_eq!(
        xone_rpc::api::ConsensusApi::round(&rpc, hash).expect("RPC round on Extra v3"),
        round
    );
}

#[cfg(feature = "pq-devnet")]
fn own_signed(s: &mut Scripted, kind: Kind, round: u64, digest: B256) -> Bytes {
    s.w.unit.set_durability(Durability::Durable);
    s.w.unit
        .sign_with(
            xone_consensus::v2::safety::Intent::new(kind, round, digest),
            None,
        )
        .expect("the safety unit signs")
        .bytes
}

#[cfg(feature = "pq-devnet")]
fn own_timeout(s: &mut Scripted, round: u64, gap: u64) -> BftMessage {
    let signature = own_signed(s, Kind::Timeout, round, timeout_digest(round, gap));
    BftMessage::Timeout(xone_primitives::Timeout {
        round,
        signature,
        gap_number: gap,
    })
}

#[cfg(feature = "pq-devnet")]
fn vote_of(info: &BlockInfo, signature: Bytes) -> BftMessage {
    BftMessage::Vote(Vote {
        proposed_block_info: info.clone(),
        signature,
        gap_number: 0,
    })
}

/// The safety unit signs a second timeout of the round when the gap changes. The network
/// hands both back, in either order, and the validator keeps signing.
#[cfg(feature = "pq-devnet")]
#[test]
fn own_timeouts_of_two_gaps_relayed_back_do_not_stop_signing() {
    for first_returns_early in [false, true] {
        let mut s = Scripted::with_spec("two-gap-timeouts", |spec, _| spec.set_pq_devnet(true));
        let round = s.round();
        let t1 = own_timeout(&mut s, round, 0);
        if first_returns_early {
            s.w.pq_monitor_bft(&t1);
        }
        let t2 = own_timeout(&mut s, round, 450);
        s.w.pq_monitor_bft(&t1);
        s.w.pq_monitor_bft(&t2);
        assert!(!s.w.unit.equivocation_halted(), "{first_returns_early}");
        assert_eq!(s.w.pq_equivocation.alarms_emitted(), 0);
        own_signed(&mut s, Kind::Vote, round, B256::repeat_byte(0x77));
        own_timeout(&mut s, round + 1, 450);
    }
}

/// The negative of the test above: after the same two timeouts, a second vote of our key that the
/// safety unit did not sign stops it.
#[cfg(feature = "pq-devnet")]
#[test]
fn a_second_vote_of_our_key_still_stops_signing_after_two_gap_timeouts() {
    let mut s = Scripted::with_spec("double-vote", |spec, _| spec.set_pq_devnet(true));
    let round = s.round();
    for gap in [0, 450] {
        let t = own_timeout(&mut s, round, gap);
        s.w.pq_monitor_bft(&t);
    }
    let [ours, rogue] = [0x77, 0x88].map(|b| BlockInfo {
        hash: B256::repeat_byte(b),
        round,
        number: 1,
    });
    let sig = own_signed(&mut s, Kind::Vote, round, vote_digest(&ours, 0));
    s.w.pq_monitor_bft(&vote_of(&ours, sig));
    assert!(!s.w.unit.equivocation_halted());

    let key = LocalSigner::from_dev_seed("scripted-producer").unwrap();
    let sig = xone_primitives::Signer::sign(&key, Domain::VoteV2, &vote_digest(&rogue, 0))
        .unwrap()
        .bytes;
    s.w.pq_monitor_bft(&vote_of(&rogue, sig));
    assert!(s.w.unit.equivocation_halted());
    assert_eq!(s.w.pq_equivocation.self_alarms_emitted(), 1);
    let next = xone_consensus::v2::safety::Intent::new(
        Kind::Timeout,
        round + 1,
        timeout_digest(round + 1, 450),
    );
    assert!(matches!(
        s.w.unit.sign_with(next, None),
        Err(xone_consensus::unit::UnitError::EquivocationHalt)
    ));
}

/// A seal of our key that the safety unit did not sign stops signing when our own block of the same
/// round is the head. The PQ rows are set on the worker's spec only after the block is sealed.
#[cfg(feature = "pq-devnet")]
#[test]
fn a_second_seal_of_our_key_still_stops_signing() {
    let mut s = Scripted::new("double-seal");
    let me = s.me();
    while s.leader(s.round()) != me {
        s.certified_block();
    }
    let block = s.certified_block();
    let round = info_of(&block).round;
    s.w.spec.set_pq_devnet(true);
    let mut rogue = block.clone();
    rogue.timestamp += 1;
    let digest = s.w.spec.v2_sig_hash(&rogue);
    let first = s.w.pq_equivocation.observe_verified_at(
        xone_consensus::v2::safety::ObservedConsensusMsg {
            signer: me,
            round,
            kind: Kind::Propose,
            digest,
            payload: vec![],
        },
        None,
        Some(round),
    );
    assert!(first.is_none(), "one seal is no conflict");
    s.w.on_head(block.number, block.hash());
    assert!(s.w.unit.equivocation_halted());
}

/// A repeated own timeout of the current round after a gap change must not close the signing fence
/// (ADR-010 quiet window), while an unknown timeout digest of the same round or a conflicting vote
/// still closes it.
#[test]
fn repeated_own_timeout_after_gap_change_keeps_fence_open() {
    use xone_consensus::v2::safety::{Fence, Intent};

    let mut s = Scripted::new("own-timeout-gap-fence");
    const QUIET: u32 = 10;
    *s.w.unit.fence_mut() = Fence::start(QUIET);
    s.w.unit.fence_mut().set_handover(0);
    assert!(s.w.unit.fence_mut().open());

    let round = s.round();
    let d1 = timeout_digest(round, 1);
    let d2 = timeout_digest(round, 2);
    let sig1 =
        s.w.unit
            .sign(Intent::new(Kind::Timeout, round, d1))
            .expect("sign timeout T1 (gap 1)");
    let _sig2 =
        s.w.unit
            .sign(Intent::new(Kind::Timeout, round, d2))
            .expect("sign timeout T2 (gap 2)");
    assert_eq!(s.w.unit.record().signed[1].digest, d2);

    // Deliver our own earlier T1 back through the worker's BFT inbox.
    let t1 = xone_primitives::Timeout {
        round,
        signature: sig1.bytes,
        gap_number: 1,
    };
    s.bft_tx.send((peer(), BftMessage::Timeout(t1))).unwrap();
    s.w.inbound();

    assert!(
        s.w.unit.fence_mut().open(),
        "repeated own timeout T1 must not close the signing fence"
    );
    assert!(
        !s.w.doppelganger,
        "repeated own timeout T1 must not set doppelganger"
    );
    assert_eq!(
        s.w.unit.record().signed[1].digest,
        d2,
        "record must keep T2 after sighting our own T1"
    );

    // A timeout of the same round with a gap this process never signed must still close the fence.
    let rogue_key = LocalSigner::from_dev_seed("scripted-producer").unwrap();
    let d3 = timeout_digest(round, 3);
    let rogue_sig = xone_primitives::Signer::sign(&rogue_key, Domain::TimeoutV2, &d3).unwrap();
    let t3 = xone_primitives::Timeout {
        round,
        signature: rogue_sig.bytes,
        gap_number: 3,
    };
    s.bft_tx.send((peer(), BftMessage::Timeout(t3))).unwrap();
    s.w.inbound();

    assert!(
        !s.w.unit.fence_mut().open(),
        "unknown same-round timeout digest must close the signing fence"
    );
    assert_eq!(s.w.unit.fence_mut().left(), QUIET);
    assert!(s.w.doppelganger);
    assert_eq!(s.w.unit.record().signed[1].digest, d3);
}

/// Round `r` ends with a TC of both masternodes.
fn time_out(s: &mut Scripted) {
    let r = s.round();
    let gap = s.gap_of(s.highest_qc().hash);
    s.other_times_out(r, gap);
    s.expire_timer();
    assert!(
        s.tick_until(|s| s.round() == r + 1),
        "round {r} does not time out"
    );
}

/// The process stops and starts: a new machine from the durable safety record, then `recover`,
/// as `into_active` and the worker start do.
fn restart(s: &mut Scripted) {
    s.w.bft = Bft::new(
        BftConfig {
            v2: s.w.spec.xdpos.v2.clone().unwrap(),
            gap: s.w.spec.xdpos.gap,
            me: Some(s.w.me),
        },
        Secp,
        s.w.unit.record().clone(),
    )
    .unwrap();
    s.w.side.clear();
    s.w.fed.clear();
    s.w.attempted = None;
    s.w.timer = None;
    s.w.recover();
    s.w.tick();
    assert!(s.w.bft.initialized());
}

fn syncinfo(s: &Scripted) -> SyncInfo {
    let raw = std::fs::read(s.w.dir.join("syncinfo.rlp")).unwrap();
    SyncInfo::decode(&mut &raw[..]).unwrap()
}

mod sync_info_after_restart {
    use super::*;

    const WANTED: (u64, u64, u64, u64) = (7, 3, 3, 6);

    fn state(s: &Scripted) -> (u64, u64, u64, u64) {
        let d = syncinfo(s);
        (
            s.round(),
            s.highest_qc().round,
            d.highest_quorum_cert.proposed_block_info.round,
            d.highest_timeout_cert.round,
        )
    }

    fn hold_a_qc_on_an_unadopted_sibling(tag: &str, siblings: u64) -> (Scripted, Header) {
        use super::super::super::core::history_fault;
        let mut s = Scripted::with_genesis(
            tag,
            |_, g| g["alloc"][format!("{:040x}", 0x6760)] = serde_json::json!({ "balance": "0x1" }),
            |_, _| {},
        );
        s.certified_block();
        if s.leader(s.round()) != s.me() {
            s.certified_block();
        }
        let parent = s.head_header();
        let r = s.round();
        let parent_qc = s.w.bft.highest_qc().clone();
        let sibs: Vec<_> = (0..siblings)
            .map(|i| s.other_builds(&parent, r + 1 + 2 * i, &parent_qc))
            .collect();
        let held = s.certified_block();
        let gap = s.gap_of(parent.hash());
        let sib = sibs[0].0.clone();
        history_fault::AT.lock().unwrap().push(sib.hash());
        for (h, b) in &sibs {
            assert_eq!(format!("{:?}", s.deliver(h, b)), "Side");
        }
        s.tick();
        s.other_votes(&info_of(&sib), gap);
        assert!(s.tick_until(|s| s.highest_qc().hash == sib.hash()));
        for _ in 0..20 {
            s.tick();
        }
        assert_eq!(s.head().1, held.hash());
        for _ in 0..3 {
            time_out(&mut s);
        }
        assert_eq!(state(&s), WANTED);
        (s, sib)
    }

    fn signs_and_moves_on(s: &mut Scripted) {
        let round = s.round();
        let signed = s.w.unit.record().signed[1].round;
        time_out(s);
        assert_eq!(s.w.unit.record().signed[1].round, round);
        assert!(round > signed);
    }

    #[test]
    fn a_qc_on_an_unadopted_sibling_survives_a_restart() {
        for siblings in [1, 18] {
            let tag = format!("syncinfo-sibling-{siblings}");
            let (mut s, _) = hold_a_qc_on_an_unadopted_sibling(&tag, siblings);
            for _ in 0..2 {
                restart(&mut s);
                assert_eq!(state(&s), WANTED);
            }
            signs_and_moves_on(&mut s);
        }
    }

    #[test]
    fn a_stop_and_a_start_keep_the_highest_qc_and_tc() {
        let (s, _) = hold_a_qc_on_an_unadopted_sibling("syncinfo-reopen", 1);
        let (dir, spec, json) = (s.dir.clone(), s.w.core.spec.clone(), s.genesis_json.clone());
        s.stop();
        let mut s = Scripted::start(dir, spec, json);
        s.w.recover();
        assert_eq!(state(&s), WANTED);
        signs_and_moves_on(&mut s);
    }

    #[test]
    fn a_signer_swap_keeps_the_highest_qc_and_tc() {
        let (s, _) = hold_a_qc_on_an_unadopted_sibling("syncinfo-swap", 1);
        let (dir, spec, json) = (s.dir.clone(), s.w.core.spec.clone(), s.genesis_json.clone());
        s.stop();
        let (mut w, _dev, _bft_tx) = Scripted::open_worker(&dir, spec, &json, false);
        w.recover();
        let (tx, _) = w.mining.cmd_tx().unwrap();
        let mut runner = Runner::Active(w);
        for (seed, swaps) in [
            ("scripted-other", true),
            ("scripted-lost", false),
            ("scripted-producer", true),
        ] {
            let key = LocalSigner::from_dev_seed(seed).unwrap();
            if !swaps {
                xone_db::safety::record_signer_swap(
                    &super::super::super::safety_file::dir(&dir),
                    &xone_db::safety::SignerSwapEvent {
                        timestamp: 0,
                        from: None,
                        to: Some(key.address().into()),
                        reason: "test".into(),
                    },
                )
                .unwrap();
            }
            let (reply, rx) = std::sync::mpsc::sync_channel(1);
            tx.send(SignerCmd::Set {
                loaded: Box::new((ProdSigner::Local(key), None, true)),
                handover: None,
                reply,
                state: Arc::new(AtomicU8::new(QUEUED)),
            })
            .unwrap();
            runner = runner.process_cmds();
            assert_eq!(rx.try_recv().unwrap().is_ok(), swaps, "{seed}");
            let Runner::Active(w) = &runner else {
                panic!("{seed}: no signer");
            };
            assert_eq!(w.bft.round(), WANTED.0, "{seed}");
            assert_eq!(w.bft.highest_qc().proposed_block_info.round, WANTED.1);
            assert_eq!(w.bft.highest_tc().round, WANTED.3);
        }
        drop(runner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rewound_validator_uses_its_saved_tc_and_signs_only_above_the_old_rounds() {
        let mut s = Scripted::new("syncinfo-rewind");
        for _ in 0..8 {
            s.certified_block();
        }
        for _ in 0..2 {
            time_out(&mut s);
        }
        let saved = syncinfo(&s);
        let tc_round = saved.highest_timeout_cert.round;
        let (old_round, before) = (s.round(), s.w.unit.record().clone());
        assert_eq!(old_round, tc_round + 1);
        assert_eq!(before.signed[1].round, tc_round);
        let (dir, spec, json) = (s.dir.clone(), s.w.core.spec.clone(), s.genesis_json.clone());
        s.stop();
        let genesis = xone_chainspec::Genesis::from_json(&json).unwrap();
        let core = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
        assert_eq!(core.rewind_below_committed(4).unwrap().head.0, 4);
        let mut s = Scripted::start(dir, spec, json);
        s.w.recover();
        assert_eq!((s.head().0, s.round()), (4, old_round));
        assert_eq!(s.highest_qc().number, 3);
        assert_eq!(syncinfo(&s), saved);
        time_out(&mut s);
        let after = s.w.unit.record();
        assert!(after.dominates(&before));
        for (a, b) in after.signed.iter().zip(&before.signed) {
            assert!(a == b || a.round >= old_round, "{a:?} after {b:?}");
        }
    }

    #[test]
    fn a_saved_qc_of_a_missing_block_is_used_when_the_block_comes() {
        let mut s = Scripted::new("syncinfo-missing");
        s.certified_block();
        if s.leader(s.round()) != s.me() {
            s.certified_block();
        }
        let parent = s.head_header();
        let gap = s.gap_of(parent.hash());
        let parent_qc = s.w.bft.highest_qc().clone();
        let r = s.round();
        let (sib, body) = s.other_builds(&parent, r + 1, &parent_qc);
        s.certified_block();
        let sign = |domain, digest: B256| -> Vec<Bytes> {
            ["scripted-producer", "scripted-other"]
                .iter()
                .map(|k| {
                    let k = LocalSigner::from_dev_seed(k).unwrap();
                    xone_primitives::Signer::sign(&k, domain, &digest)
                        .unwrap()
                        .bytes
                })
                .collect()
        };
        let info = info_of(&sib);
        let tc_round = r + 4;
        let saved = SyncInfo {
            highest_quorum_cert: QuorumCert {
                signatures: sign(Domain::VoteV2, vote_digest(&info, gap)),
                proposed_block_info: info,
                gap_number: gap,
            },
            highest_timeout_cert: xone_primitives::TimeoutCert {
                round: tc_round,
                signatures: sign(Domain::TimeoutV2, timeout_digest(tc_round, gap)),
                gap_number: gap,
            },
        };
        std::fs::write(s.w.dir.join("syncinfo.rlp"), alloy_rlp::encode(&saved)).unwrap();
        restart(&mut s);
        assert_eq!(syncinfo(&s), saved);
        assert_eq!(s.round(), tc_round + 1);
        assert_ne!(s.highest_qc().hash, sib.hash());
        assert_eq!(format!("{:?}", s.deliver(&sib, &body)), "Side");
        assert!(s.tick_until(|s| s.highest_qc().hash == sib.hash()));
        assert_eq!(syncinfo(&s), saved);
        assert_eq!(s.round(), tc_round + 1);
    }

    #[test]
    fn a_saved_certificate_that_does_not_verify_is_not_used() {
        let (mut s, sib) = hold_a_qc_on_an_unadopted_sibling("syncinfo-forged", 1);
        let path = s.w.dir.join("syncinfo.rlp");
        let good = syncinfo(&s);
        let mut forged = good.clone();
        forged.highest_quorum_cert.signatures.truncate(1);
        std::fs::write(&path, alloy_rlp::encode(&forged)).unwrap();
        restart(&mut s);
        assert_ne!(s.highest_qc().hash, sib.hash());
        assert_eq!(s.round(), WANTED.0);
        let mut forged = good;
        forged.highest_timeout_cert.signatures.truncate(1);
        std::fs::write(&path, alloy_rlp::encode(&forged)).unwrap();
        restart(&mut s);
        assert_eq!(s.highest_qc().hash, sib.hash());
        assert_eq!(s.w.bft.highest_tc().round, 0);
        assert_eq!(s.round(), WANTED.1 + 1);
    }

    #[test]
    fn a_saved_certificate_is_tried_again_when_the_head_changes() {
        let mut s = Scripted::new("syncinfo-head");
        s.certified_block();
        if s.leader(s.round()) == s.me() {
            s.certified_block();
        }
        let parent = s.head_header();
        let (round, gap) = (s.round(), s.gap_of(parent.hash()));
        let qc = s.w.bft.highest_qc().clone();
        for _ in 0..3 {
            time_out(&mut s);
        }
        let good = syncinfo(&s);
        let tc_round = good.highest_timeout_cert.round;
        assert_eq!(
            (tc_round, good.highest_timeout_cert.gap_number),
            (round + 2, gap)
        );
        let mut forged = good.clone();
        forged.highest_timeout_cert.signatures.truncate(1);
        std::fs::write(s.w.dir.join("syncinfo.rlp"), alloy_rlp::encode(&forged)).unwrap();
        restart(&mut s);
        assert_eq!(s.w.saved.replace(good), Some(forged));
        for _ in 0..5 {
            s.tick();
        }
        assert_eq!((s.round(), s.w.bft.highest_tc().round), (round, 0));
        s.advance(PERIOD);
        let (h, body) = s.other_builds(&parent, round, &qc);
        assert_eq!(s.deliver(&h, &body), Outcome::Extended);
        assert!(s.tick_until(|s| s.w.bft.highest_tc().round == tc_round));
        assert_eq!(s.round(), tc_round + 1);
        assert!(s.w.saved.is_none());
    }

    #[test]
    fn a_lower_certificate_does_not_replace_the_saved_one() {
        let s = Scripted::new("syncinfo-lower");
        let path = s.w.dir.join("syncinfo.rlp");
        let certs = |qc_round, tc_round| SyncInfo {
            highest_quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::repeat_byte(7),
                    round: qc_round,
                    number: 8,
                },
                signatures: vec![Bytes::from(vec![1; 65])],
                gap_number: 0,
            },
            highest_timeout_cert: xone_primitives::TimeoutCert {
                round: tc_round,
                signatures: vec![Bytes::from(vec![2; 65])],
                gap_number: 0,
            },
        };
        for (qc, tc, kept) in [(9, 5, (9, 5)), (8, 6, (9, 6)), (10, 4, (10, 6))] {
            keep_sync_info(&path, &certs(qc, tc)).unwrap();
            assert_eq!(syncinfo(&s), certs(kept.0, kept.1));
        }
    }
}

/// A v0.6 validator that restarts on an uncertified head keeps the QC signatures.
#[cfg(feature = "pq-devnet")]
mod qc_after_restart {
    use super::*;

    /// Times rounds out until the worker leads.
    fn lead(s: &mut Scripted) {
        while s.leader(s.round()) != s.me() {
            time_out(s);
        }
    }

    /// Block A is certified, its child B is not, B's round times out, then (maybe) a restart. Returns the
    /// number of QC signers in the next block the worker seals on A.
    fn signers_in_next_block(v06: bool, stop: bool) -> usize {
        let tag = format!("qc-restart-{v06}-{stop}");
        let mut s = Scripted::with_spec(&tag, |spec, _| {
            if v06 {
                spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
            }
        });
        lead(&mut s);
        let n = s.head().0;
        s.turn();
        assert!(s.tick_until(|s| s.head().0 == n + 1), "no block A");
        let a = s.head_header();
        let gap = s.gap_of(a.hash());
        s.other_votes(&info_of(&a), gap);
        assert!(
            s.tick_until(|s| s.highest_qc().hash == a.hash()),
            "no QC for A"
        );
        assert_eq!(
            s.w.bft.highest_qc().signatures.len(),
            2,
            "setup: A has a full QC"
        );
        lead(&mut s);
        s.turn();
        assert!(s.tick_until(|s| s.head().0 == n + 2), "no block B");
        let b = s.head_header();
        time_out(&mut s);
        assert_eq!(s.highest_qc().hash, a.hash(), "setup: B is not certified");
        if stop {
            restart(&mut s);
            assert_eq!(
                s.highest_qc().hash,
                a.hash(),
                "setup: same highest QC block after the restart"
            );
        }
        lead(&mut s);
        let _ = s.w.core.v06.drain_local_sidecars();
        s.turn();
        let next = |s: &Scripted| {
            s.w.side
                .values()
                .find(|h| h.parent_hash == a.hash() && h.hash() != b.hash())
                .cloned()
        };
        assert!(
            s.tick_until(|s| next(s).is_some()),
            "the worker sealed no block on A"
        );
        let c = next(&s).unwrap();
        let signers = match c.extra_fields_v3() {
            Ok(e) => e
                .quorum_cert
                .signer_bitmap
                .iter()
                .map(|x| usize::try_from(x.count_ones()).unwrap())
                .sum(),
            Err(_) => c.extra_fields_v2().unwrap().quorum_cert.signatures.len(),
        };
        signers
    }

    #[test]
    fn control_v2_format_with_restart() {
        assert_eq!(signers_in_next_block(false, true), 2);
    }

    #[test]
    fn control_v06_without_restart() {
        assert_eq!(signers_in_next_block(true, false), 2);
    }

    #[test]
    fn v06_validator_seals_a_full_qc_after_a_restart() {
        assert_eq!(signers_in_next_block(true, true), 2);
    }

    /// The unsigned QC of a header does not replace the signed copy of the same QC on disk; the QC of
    /// another block does.
    #[test]
    fn the_signed_qc_on_disk_outlives_the_unsigned_one() {
        let s = Scripted::with_spec("qc-restart-disk", |_, _| {});
        let path = s.w.dir.join("syncinfo.rlp");
        let mut si = SyncInfo {
            highest_quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::repeat_byte(7),
                    round: 9,
                    number: 8,
                },
                signatures: vec![Bytes::from(vec![1; 65])],
                gap_number: 0,
            },
            highest_timeout_cert: xone_primitives::TimeoutCert {
                round: 0,
                signatures: vec![],
                gap_number: 0,
            },
        };
        let signed = si.highest_quorum_cert.clone();
        keep_sync_info(&path, &si).unwrap();
        si.highest_quorum_cert.signatures.clear();
        si.highest_timeout_cert.round = 10;
        keep_sync_info(&path, &si).unwrap();
        assert_eq!(syncinfo(&s).highest_quorum_cert, signed);
        assert_eq!(syncinfo(&s).highest_timeout_cert.round, 10);
        si.highest_quorum_cert.proposed_block_info.round = 11;
        keep_sync_info(&path, &si).unwrap();
        assert_eq!(syncinfo(&s).highest_quorum_cert, si.highest_quorum_cert);
    }

    /// With no signed copy anywhere the worker seals nothing on that QC.
    #[test]
    fn a_v06_block_is_not_sealed_on_a_qc_below_quorum() {
        let mut s = Scripted::with_spec("qc-restart-refuse", |spec, _| {
            spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
        });
        lead(&mut s);
        let n = s.head().0;
        s.turn();
        assert!(s.tick_until(|s| s.head().0 == n + 1), "no block A");
        let a = s.head_header();
        let gap = s.gap_of(a.hash());
        s.other_votes(&info_of(&a), gap);
        assert!(
            s.tick_until(|s| s.highest_qc().hash == a.hash()),
            "no QC for A"
        );
        let full = s.w.bft.highest_qc().clone();
        let round = s.round();
        for (signers, sealed) in [(0, false), (1, false), (2, true)] {
            let mut h =
                s.w.v2_header(&a, round, None, a.timestamp + PERIOD)
                    .unwrap();
            let mut extra = h.extra_fields_v2().unwrap();
            extra.quorum_cert = full.clone();
            extra.quorum_cert.signatures.truncate(signers);
            h.extra_data = Bytes::from(extra.encode_extra());
            h.epoch_proof_hash = Some(B256::ZERO);
            let r = s.w.seal(h);
            assert_eq!(r.is_ok(), sealed, "{signers} signers: {r:?}");
        }
    }

    #[test]
    fn a_rewound_v06_validator_ignores_the_stored_qc_of_a_removed_block() {
        rewind_v06(false);
    }

    #[test]
    fn a_rewound_v06_validator_with_a_qc_from_a_kept_sidecar_signs_no_round_twice() {
        rewind_v06(true);
    }

    fn rewind_v06(kept_sidecars: bool) {
        let mut s = Scripted::with_spec(&format!("rewind-v06-{kept_sidecars}"), |spec, _| {
            spec.eip1559 = xone_chainspec::ForkBlock::At(1);
            spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
        });
        for n in 1..=4 {
            lead(&mut s);
            s.turn();
            assert!(s.tick_until(|s| s.head().0 == n), "no block {n}");
            let h = s.head_header();
            s.other_votes(&info_of(&h), s.gap_of(h.hash()));
            assert!(s.tick_until(|s| s.highest_qc().hash == h.hash()));
        }
        if kept_sidecars {
            for (epoch, sc) in s.w.core.v06.drain_local_sidecars() {
                super::v06_qc_restart::persist_sidecar(&s.w.core.dir, epoch, &sc);
            }
        }
        let kept = syncinfo(&s).highest_quorum_cert;
        assert_eq!(
            (kept.proposed_block_info.number, kept.signatures.len()),
            (4, 2)
        );
        let (old_round, before) = (s.round(), s.w.unit.record().clone());
        let (dir, spec, json) = (s.dir.clone(), s.w.core.spec.clone(), s.genesis_json.clone());
        s.stop();

        let genesis = xone_chainspec::Genesis::from_json(&json).unwrap();
        let core = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
        let r = core.rewind_below_committed(2).unwrap();

        let mut s = Scripted::start(dir, spec, json);
        assert_eq!(s.head(), r.head);
        assert_eq!(s.highest_qc().number, 1);
        let qc = s.w.bft.highest_qc().clone();
        assert_eq!(qc.signatures.len(), if kept_sidecars { 2 } else { 0 });
        s.turn();
        s.expire_timer();
        for _ in 0..20 {
            s.tick();
        }
        assert_eq!(s.head(), r.head);
        assert_eq!(s.w.unit.record().signed, before.signed);
        if !kept_sidecars {
            return;
        }

        let round = (old_round + 1..).find(|r| s.leader(*r) == s.me()).unwrap();
        let gap = s.gap_of(r.head.1);
        let digest = timeout_digest(round - 1, gap);
        let signatures = ["scripted-producer", "scripted-other"]
            .iter()
            .map(|k| {
                let k = LocalSigner::from_dev_seed(k).unwrap();
                xone_primitives::Signer::sign(&k, Domain::TimeoutV2, &digest)
                    .unwrap()
                    .bytes
            })
            .collect();
        let si = SyncInfo {
            highest_quorum_cert: qc,
            highest_timeout_cert: xone_primitives::TimeoutCert {
                round: round - 1,
                signatures,
                gap_number: gap,
            },
        };
        s.bft_tx.send((peer(), BftMessage::SyncInfo(si))).unwrap();
        assert!(s.tick_until(|s| s.round() == round));
        s.turn();
        assert!(s.tick_until(|s| s.w.unit.record().signed != before.signed));
        for _ in 0..20 {
            s.tick();
        }
        let after = s.w.unit.record();
        assert!(after.signed.iter().any(|a| a.round == round));
        for (a, b) in after.signed.iter().zip(&before.signed) {
            assert!(a == b || a.round > old_round, "{a:?} after {b:?}");
        }
        assert!(after.dominates(&before));
    }
}

#[cfg(feature = "pq-devnet")]
mod v06_qc_restart {
    use super::*;

    fn info(h: &Header) -> BlockInfo {
        BlockInfo {
            hash: h.hash(),
            round: h.v2_or_v3_round().unwrap(),
            number: h.number,
        }
    }

    /// Round `r` ends with a TC of both masternodes.
    fn time_out(s: &mut Scripted) {
        let r = s.round();
        let gap = s.gap_of(s.highest_qc().hash);
        s.other_times_out(r, gap);
        s.expire_timer();
        assert!(
            s.tick_until(|s| s.round() == r + 1),
            "round {r} does not time out"
        );
    }

    /// Times rounds out until the worker leads.
    fn lead(s: &mut Scripted) {
        while s.leader(s.round()) != s.me() {
            time_out(s);
        }
    }

    /// Simulates a cold process stop and start: fresh BFT machine from the durable safety record,
    /// cleared in-memory side/feed/v06-sidecar caches, then `recover` and `tick`.
    fn restart(s: &mut Scripted) {
        s.w.core.v06.clear_qc_sigs_cache();
        s.w.bft = Bft::new(
            BftConfig {
                v2: s.w.spec.xdpos.v2.clone().unwrap(),
                gap: s.w.spec.xdpos.gap,
                me: Some(s.w.me),
            },
            Secp,
            s.w.unit.record().clone(),
        )
        .unwrap();
        s.w.side.clear();
        s.w.fed.clear();
        s.w.attempted = None;
        s.w.timer = None;
        s.w.recover();
        s.w.tick();
        assert!(s.w.bft.initialized());
    }

    /// Replaces `highest_quorum_cert` in `syncinfo.rlp` with the round-0 switch-block QC while
    /// preserving `highest_timeout_cert`, simulating a validator that never held A's signed QC in
    /// `syncinfo.rlp` and learned it only from block B's header/sidecar.
    fn drop_qc_from_syncinfo(s: &Scripted) {
        let path = s.w.dir.join("syncinfo.rlp");
        let raw = std::fs::read(&path).expect("syncinfo.rlp present");
        let mut si = SyncInfo::decode(&mut &raw[..]).expect("decode syncinfo.rlp");
        let switch = s.w.switch_block();
        let switch_hash = s.w.core.canonical_hash(switch).expect("switch block hash");
        let gap = switch.saturating_sub(s.w.spec.xdpos.gap);
        si.highest_quorum_cert = QuorumCert {
            proposed_block_info: BlockInfo {
                hash: switch_hash,
                round: 0,
                number: switch,
            },
            signatures: Vec::new(),
            gap_number: gap,
        };
        let mut out = Vec::new();
        si.encode(&mut out);
        std::fs::write(&path, out).expect("rewrite syncinfo.rlp");
    }

    /// Persist a settled sidecar payload under `<datadir>/pq-sidecars` the same way `SidecarStore`
    /// mirrors verified sidecars for non-archive and archive nodes.
    pub(super) fn persist_sidecar(
        datadir: &std::path::Path,
        epoch: u64,
        sidecar: &xone_net::pq_sidecar::ConsensusSidecarPayload,
    ) {
        let encoded = sidecar.encode().expect("encode sidecar");
        let chunk = xone_net::pq_sidecar::SidecarChunk {
            epoch,
            block_hash: sidecar.block_hash,
            scheme_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            payload: encoded,
        };
        let mut store = xone_net::pq_sidecar::SidecarStore::new(
            xone_net::pq_sidecar::DEFAULT_SIDECAR_RETENTION_EPOCHS,
            xone_net::pq_sidecar::MAX_SIDECAR_ENTRIES,
        )
        .with_archive_dir(datadir.join("pq-sidecars"));
        store.insert(chunk).expect("persist sidecar chunk");
    }

    /// Certifies block A, seals uncertified child B, times out B's round, and returns
    /// `(scripted, block_a, block_b, b_sidecar)`.
    fn setup_uncertified_head(
        tag: &str,
        v06: bool,
    ) -> (
        Scripted,
        Header,
        Header,
        Option<(u64, xone_net::pq_sidecar::ConsensusSidecarPayload)>,
    ) {
        let mut s = Scripted::with_spec(tag, |spec, _| {
            if v06 {
                spec.pq_v06_sidecar_block = xone_chainspec::ForkBlock::At(1);
            }
        });
        lead(&mut s);
        let n = s.head().0;
        s.turn();
        assert!(s.tick_until(|s| s.head().0 == n + 1), "no block A");
        let a = s.head_header();
        let gap = s.gap_of(a.hash());
        s.other_votes(&info(&a), gap);
        assert!(
            s.tick_until(|s| s.highest_qc().hash == a.hash()),
            "no QC for A"
        );
        assert_eq!(
            s.w.bft.highest_qc().signatures.len(),
            2,
            "setup: A has a full QC"
        );
        let _ = s.w.core.v06.drain_local_sidecars();
        lead(&mut s);
        s.turn();
        assert!(s.tick_until(|s| s.head().0 == n + 2), "no block B");
        let b = s.head_header();
        let b_sidecar =
            s.w.core
                .v06
                .drain_local_sidecars()
                .into_iter()
                .find(|(_, sc)| sc.block_hash == b.hash());
        time_out(&mut s);
        assert_eq!(s.highest_qc().hash, a.hash(), "setup: B is not certified");
        (s, a, b, b_sidecar)
    }

    fn seal_next_on_a(s: &mut Scripted, a: &Header, b: &Header) -> Option<Header> {
        lead(s);
        let _ = s.w.core.v06.drain_local_sidecars();
        s.turn();
        let next = |s: &Scripted| {
            s.w.side
                .values()
                .find(|h| h.parent_hash == a.hash() && h.hash() != b.hash())
                .cloned()
        };
        if s.tick_until(|s| next(s).is_some()) {
            next(s)
        } else {
            None
        }
    }

    fn qc_signer_count(c: &Header) -> usize {
        match c.extra_fields_v3() {
            Ok(e) => e
                .quorum_cert
                .signer_bitmap
                .iter()
                .map(|x| usize::try_from(x.count_ones()).unwrap())
                .sum(),
            Err(_) => c.extra_fields_v2().unwrap().quorum_cert.signatures.len(),
        }
    }

    #[test]
    fn v06_restart_rehydrates_qc_signatures_from_persisted_sidecar_without_syncinfo() {
        let (mut s, a, b, b_sidecar) = setup_uncertified_head("v06-qc-restart-sidecar", true);
        let (epoch, sidecar) = b_sidecar.expect("block B produced a v0.6 sidecar");
        persist_sidecar(&s.w.core.dir, epoch, &sidecar);
        // Simulate a validator that never held A's votes in syncinfo.rlp.
        drop_qc_from_syncinfo(&s);
        restart(&mut s);
        assert_eq!(s.highest_qc().hash, a.hash());
        assert_eq!(
            s.w.bft.highest_qc().signatures.len(),
            2,
            "restarted validator must rehydrate signed QC from head's persisted sidecar"
        );
        let c = seal_next_on_a(&mut s, &a, &b).expect("worker seals block C on A");
        assert_eq!(qc_signer_count(&c), 2);
    }
}

fn at_the_second_block(tag: &str) -> Scripted {
    let mut s = Scripted::new(tag);
    s.certified_block();
    s.certified_block();
    s.tick();
    s
}

/// The pool of a node without a producer takes a sign transaction of a candidate, and of nobody else,
/// from its first head on and after each reset.
#[test]
fn a_node_without_a_producer_admits_a_masternodes_sign_transaction() {
    let mut s = at_the_second_block("full-node-sign-tx");
    let good = [s.sign_tx(true)];
    let bad = [s.sign_tx(false)];
    let took = |p: &PoolShared, tx: &[Raw]| p.add_wire(&peer(), None, tx).1.len();
    assert_eq!(took(&s.w.pool, &good), 1, "control: the producer's pool");
    assert_eq!(took(&s.w.pool, &bad), 0);

    let started = PoolShared::new(s.w.core.clone()).unwrap();
    assert_eq!(took(&started, &bad), 0);
    assert_eq!(took(&started, &good), 1, "at the head the node starts on");

    let moved = PoolShared::new(s.w.core.clone()).unwrap();
    moved.set_authority(Authority::candidates([]));
    assert_eq!(took(&moved, &good), 0, "control: the set of an older head");
    moved.reset();
    assert_eq!(took(&moved, &bad), 0);
    assert_eq!(took(&moved, &good), 1, "at a head it follows");
}

/// While the node syncs, a candidate's special transaction is refused from a peer and from the RPC.
/// The producer's own is not, and the refusal ends with the sync.
#[test]
fn a_syncing_node_refuses_a_masternodes_sign_transaction() {
    let mut s = at_the_second_block("syncing-sign-tx");
    let good = s.sign_tx(true);
    let raw = crate::services::from_wire(&good);
    let pool = PoolShared::new(s.w.core.clone()).unwrap();
    pool.set_syncing(true);
    let (bad, took) = pool.add_wire(&peer(), None, std::slice::from_ref(&good));
    assert_eq!(
        (bad, took.len()),
        (0, 0),
        "refused, and the peer is not charged"
    );
    let e = xone_rpc::api::PoolApi::add_raw(&pool, &raw).unwrap_err();
    assert!(format!("{e:?}").contains("is not a signer"), "{e:?}");
    pool.reset();
    assert!(pool
        .add_wire(&peer(), None, std::slice::from_ref(&good))
        .1
        .is_empty());
    pool.set_syncing(false);
    assert_eq!(pool.add_wire(&peer(), None, &[good]).1.len(), 1);

    let own = PoolShared::new(s.w.core.clone()).unwrap();
    own.set_syncing(true);
    assert!(own.add_raws(&[&raw])[0].is_ok(), "the producer's own path");
}

/// Taking a run-time key and dropping it again both leave the pool with the candidates of the head.
#[test]
fn a_run_time_key_swap_keeps_the_candidates_of_the_head_in_the_pool() {
    let mut s = at_the_second_block("swap-sign-tx");
    let good = [s.sign_tx(true)];
    let bad = [s.sign_tx(false)];
    let pool = || Arc::new(PoolShared::new(s.w.core.clone()).unwrap());
    let swapped = |pool: &Arc<PoolShared>, name: &str| {
        let mut cfg = Config {
            datadir: s.dir.join(name),
            ..Config::default()
        };
        cfg.dev.enabled = true;
        let (_bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1);
        let mut svc = ProducerService::new_standby(
            &cfg,
            s.w.core.clone(),
            pool.clone(),
            s.w.peers.clone(),
            bft_rx,
            Arc::new(Progress::default()),
            GasTargets::new(30_000_000, None),
            MiningCtl::new(None, crate::diskguard::ImportGate::default()),
            BftPool::new(),
        )
        .unwrap();
        let Some(Runner::Standby(standby)) = svc.runner.take() else {
            panic!("a new producer is in standby")
        };
        let key = LocalSigner::from_dev_seed("scripted-stranger").unwrap();
        standby
            .into_active(ProdSigner::Local(key), None, true, 0, None, None)
            .map_err(|(_, e)| e)
            .unwrap()
    };
    let took = |p: &PoolShared, tx: &[Raw]| p.add_wire(&peer(), None, tx).1.len();

    let active = pool();
    let _worker = swapped(&active, "swap-active");
    assert_eq!(took(&active, &bad), 0, "an active key that is no candidate");
    assert_eq!(took(&active, &good), 1, "after the key is set");

    let cleared = pool();
    let _standby = swapped(&cleared, "swap-cleared").into_standby();
    assert_eq!(took(&cleared, &bad), 0);
    assert_eq!(took(&cleared, &good), 1, "after the key is cleared");
}

struct Spender {
    s: Scripted,
    key: secp256k1::SecretKey,
    address: Address,
    genesis: String,
}

impl Spender {
    fn new(tag: &str) -> Self {
        let key = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
        let public = key.public_key().serialize_uncompressed();
        let address = Address::from_slice(&alloy_primitives::keccak256(&public[1..])[12..]);
        let mut genesis = String::new();
        let mut s = Scripted::with_genesis(
            tag,
            |_, g| {
                g["alloc"][format!("{address:x}")] =
                    serde_json::json!({"balance": format!("0x{}", "f".repeat(64))});
            },
            |spec, g| {
                let parsed = xone_chainspec::Genesis::from_json(g).unwrap();
                spec.genesis_hash = parsed.hash(spec).unwrap();
                spec.genesis_state_root = parsed.state_root();
                genesis = g.to_string();
            },
        );
        for _ in 0..3 {
            s.certified_block();
        }
        while s.leader(s.round()) != s.me() {
            s.certified_block();
        }
        Self {
            s,
            key,
            address,
            genesis,
        }
    }

    fn price(&self) -> u128 {
        xone_builder::txpool::validate::min_gas_price(&self.s.w.spec, self.s.head().0)
    }

    fn spend(&self) -> Vec<u8> {
        legacy_tx(
            &self.key,
            0,
            self.price(),
            21_000,
            Address::repeat_byte(0x66),
            &[],
        )
    }

    fn include(&mut self, raw: &[u8]) -> Header {
        for r in self.s.w.pool.add_raws(&[raw]) {
            r.unwrap();
        }
        for _ in 0..8 {
            let block = self.s.certified_block();
            let body = self.s.w.core.body(block.number, block.hash()).unwrap();
            if !body.transactions.is_empty() {
                return block;
            }
        }
        panic!("no block took the transaction")
    }

    fn fund(&mut self) -> Header {
        let raw = super::v1_harness_tests::transfer_to(self.address, 0, self.price());
        self.include(&raw)
    }

    fn chain(&self) -> Vec<(Header, Body)> {
        (1..=self.s.head().0)
            .map(|n| {
                let h = self.s.w.core.hist.read().header_at(n).unwrap().into_owned();
                let body = self.s.w.core.body(n, h.hash()).unwrap();
                (h, body)
            })
            .collect()
    }

    fn open(&self, dir: &Path, disk: bool) -> Core {
        let genesis = xone_chainspec::Genesis::from_json(&self.genesis).unwrap();
        let spec = self.s.w.spec.clone();
        Core::open_full(spec, &genesis, &dir.join("xone"), 0, false, false, disk).unwrap()
    }
}

#[derive(Clone, Copy, Debug)]
enum Stop {
    Kill,
    Clean,
    CleanTwice,
    AfterEarlierCheckpoint,
}

fn import_all(core: &Core, blocks: &[(Header, Body)]) {
    for (h, body) in blocks {
        while crate::services::core::now() < h.timestamp {
            thread::sleep(Duration::from_millis(100));
        }
        core.import(h.clone(), body.clone(), crate::services::core::now())
            .unwrap();
    }
}

fn restored_after(f: &Spender, blocks: &[(Header, Body)], orphan: u64, disk: bool, stop: Stop) {
    let dir = tempfile::tempdir().unwrap();
    let mut core = f.open(dir.path(), disk);
    let at = blocks.iter().position(|(h, _)| h.number == orphan).unwrap();
    import_all(&core, &blocks[..at]);
    let before = core.hist.read().wide.clone();
    if matches!(stop, Stop::AfterEarlierCheckpoint) {
        import_all(&core, &blocks[at..=at]);
        core.checkpoint().unwrap();
        import_all(&core, &blocks[at + 1..]);
    } else {
        import_all(&core, &blocks[at..]);
    }
    assert_ne!(core.hist.read().wide, before);
    let head = core.head();
    let restarts = if matches!(stop, Stop::CleanTwice) {
        2
    } else {
        1
    };
    for _ in 0..restarts {
        if matches!(stop, Stop::Clean | Stop::CleanTwice) {
            core.checkpoint().unwrap();
        }
        drop(core);
        core = f.open(dir.path(), disk);
        assert_eq!(core.head(), head);
    }
    core.unwind_to(orphan - 1)
        .unwrap_or_else(|e| panic!("disk={disk} {stop:?}: {e}"));
    assert_eq!(core.hist.read().wide, before, "disk={disk} {stop:?}");
}

fn restored_in_every_case(f: &Spender, orphan: u64) {
    let blocks = f.chain();
    for disk in [false, true] {
        for stop in [
            Stop::Kill,
            Stop::Clean,
            Stop::CleanTwice,
            Stop::AfterEarlierCheckpoint,
        ] {
            restored_after(f, &blocks, orphan, disk, stop);
        }
    }
}

#[test]
fn an_account_that_became_wide_is_restored_after_a_reopen() {
    let mut f = Spender::new("becomes-wide");
    let orphan = f.fund().number;
    f.s.certified_block();
    restored_in_every_case(&f, orphan);
}

#[test]
fn an_account_that_stopped_being_wide_is_restored_after_a_reopen() {
    let mut f = Spender::new("stops-wide");
    f.fund();
    f.s.certified_block();
    let raw = f.spend();
    let orphan = f.include(&raw).number;
    restored_in_every_case(&f, orphan);
}

#[test]
fn a_sibling_spending_the_account_imports_after_a_reopen_and_unwind() {
    let mut f = Spender::new("sibling-spend");
    let parent = f.s.head_header();
    let round = f.s.round();
    let qc = f.s.w.bft.highest_qc().clone();
    f.s.advance(PERIOD);
    let body = Body {
        transactions: vec![f.spend().into()],
        ..Body::default()
    };
    let sibling =
        f.s.other_builds_with(&parent, round + 1, &qc, body)
            .unwrap();
    f.fund();
    let blocks = f.chain();
    for disk in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let core = f.open(dir.path(), disk);
        import_all(&core, &blocks);
        drop(core);
        let core = f.open(dir.path(), disk);
        core.unwind_to(parent.number).unwrap();
        while crate::services::core::now() < sibling.0.timestamp {
            thread::sleep(Duration::from_millis(100));
        }
        let got = core.import(
            sibling.0.clone(),
            sibling.1.clone(),
            crate::services::core::now(),
        );
        assert!(
            matches!(got, Ok(xone_sync::chain::insert::Outcome::Extended)),
            "disk={disk}: {got:?}"
        );
    }
}
