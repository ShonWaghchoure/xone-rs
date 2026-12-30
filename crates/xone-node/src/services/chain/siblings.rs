use super::*;
use xone_sync::chain::ChainRead;

const LEADER_RELAYS: usize = 4;
const LEADER_RELAY_WINDOW: Duration = Duration::from_secs(10);

const ASKS: usize = 64;
const ASKS_PER_VOTER: usize = 4;
const OTHER_PEERS_ASKED: usize = 3;
const ASK_KEPT: Duration = Duration::from_secs(20);

#[derive(Default)]
pub(super) struct SiblingRelays(Vec<(Address, Instant)>);

impl SiblingRelays {
    fn admit(&mut self, leader: Address, now: Instant) -> bool {
        self.0
            .retain(|(_, at)| now.saturating_duration_since(*at) < LEADER_RELAY_WINDOW);
        let room = self.0.iter().filter(|(l, _)| *l == leader).count() < LEADER_RELAYS;
        if room {
            self.0.push((leader, now));
        }
        room
    }
}

struct SiblingAsk {
    want: Want,
    since: Instant,
    asked: HashMap<PeerId, Instant>,
    others: usize,
}

#[derive(Default)]
pub(super) struct SiblingAsks(Vec<SiblingAsk>);

impl SiblingAsks {
    pub(super) fn admit(&mut self, w: &Want, now: Instant) -> bool {
        self.0
            .retain(|a| now.saturating_duration_since(a.since) < ASK_KEPT);
        if let Some(a) = self.0.iter_mut().find(|a| a.want.hash == w.hash) {
            let again = a
                .asked
                .get(&w.peer)
                .is_some_and(|at| now.saturating_duration_since(*at) < NOT_YET);
            if !again {
                a.asked.insert(w.peer, now);
            }
            return !again;
        }
        let own = self.0.iter().filter(|a| a.want.peer == w.peer).count();
        if own < ASKS_PER_VOTER && self.0.len() < ASKS {
            self.0.push(SiblingAsk {
                want: *w,
                since: now,
                asked: HashMap::from([(w.peer, now)]),
                others: 0,
            });
        }
        true
    }

    pub(super) fn holds(&self, hash: B256) -> bool {
        self.0.iter().any(|a| a.want.hash == hash)
    }

    fn next(&mut self, hash: B256, peers: &[PeerId], now: Instant) -> Option<Want> {
        let a = self.0.iter_mut().find(|a| a.want.hash == hash)?;
        if a.others >= OTHER_PEERS_ASKED {
            return None;
        }
        let peer = *peers.iter().find(|p| !a.asked.contains_key(*p))?;
        a.asked.insert(peer, now);
        a.others += 1;
        Some(Want { peer, ..a.want })
    }
}

fn side_body(core: &Core, hash: B256) -> Option<Body> {
    if core.spec.ethereum_rules {
        return None;
    }
    core.chain
        .with_store(|s| s.side_record(hash).map(|r| r.block.body.clone()))
}

fn side_receipts(core: &Core, hash: B256) -> Option<Vec<Bytes>> {
    if core.spec.ethereum_rules {
        return None;
    }
    core.chain
        .with_store(|s| s.side_record(hash).map(|r| r.receipts.clone()))
}

pub(super) fn body_by_hash(core: &Core, hash: B256) -> Option<Body> {
    core.number_of(hash)
        .and_then(|n| core.body(n, hash))
        .or_else(|| side_body(core, hash))
}

pub(super) fn receipts_by_hash(core: &Core, hash: B256) -> Option<Vec<Bytes>> {
    core.number_of(hash)
        .and_then(|n| core.receipts(n, hash))
        .or_else(|| side_receipts(core, hash))
}

pub(super) fn side_headers(core: &Core, origin: B256, query: &GetHeaders) -> Vec<Header> {
    if core.spec.ethereum_rules {
        return Vec::new();
    }
    let reader = core.chain.reader();
    let Some(first) = reader.header(origin) else {
        return Vec::new();
    };
    let top = first.number;
    if !query.reverse {
        return headers_answer(Some(top), query.amount.min(1), 0, false, |_| {
            Some(first.clone())
        });
    }
    let hist = core.hist.read();
    let joined = top
        .checked_sub(1)
        .is_some_and(|n| hist.hash_at(n) == Some(first.parent_hash));
    headers_answer(Some(top), query.amount, query.skip, true, |n| {
        if n == top {
            return Some(first.clone());
        }
        hist.header_at(n).filter(|_| joined).map(|h| h.into_owned())
    })
}

impl Follower {
    pub(super) fn holds_block(&self, hash: B256) -> bool {
        self.core.chain.reader().header(hash).is_some()
    }

    pub(super) fn relay_sibling(&mut self, from: &PeerId, hash: B256) {
        let Some(header) = self.core.chain.reader().header(hash) else {
            return;
        };
        if !self.core.hist.read().is_head_sibling(&header) {
            return;
        }
        #[cfg(feature = "pq-devnet")]
        if self.pq_lacks_sidecar(&header) {
            return;
        }
        let Some(body) = bodies_answer(&[hash], |h| side_body(&self.core, h)).pop() else {
            return;
        };
        let to = relay_targets(&self.known, from, hash);
        if to.is_empty() || !self.sibling_relays.admit(header.coinbase, Instant::now()) {
            return;
        }
        let td = self.core.hist.read().td;
        let msg = Message::NewBlock(Box::new(xone_net::eth::NewBlock {
            block: xone_net::eth::Block {
                header,
                transactions: body.transactions,
                uncles: body.uncles,
                withdrawals: body.withdrawals,
                epoch_proof: body.epoch_proof,
            },
            td,
        }));
        for p in to {
            let _ = self.peers.send(&p, msg.clone());
        }
    }

    pub(super) fn sibling_asked_of(&self, peer: &PeerId) -> Option<B256> {
        let hash = match &self.inflights.get(peer)?.stage {
            Stage::Headers(h) => *h,
            Stage::Sibling(h) => h.hash(),
            _ => return None,
        };
        self.sibling_asks.holds(hash).then_some(hash)
    }

    pub(super) fn ask_another_for_sibling(&mut self, hash: B256) {
        if self.holds_block(hash) {
            return;
        }
        let mut peers = self.idle_peers();
        peers.extend(self.inflights.keys().filter(|p| !self.is_aside(p)));
        let Some(w) = self.sibling_asks.next(hash, &peers, Instant::now()) else {
            return;
        };
        if !is_sibling_vote(self.core.head().0, w.number) {
            return;
        }
        if !self.inflights.contains_key(&w.peer) {
            self.ask(w.peer, Origin::Hash(hash), Stage::Headers(hash));
        } else if self.deferred.len() < DEFERRED_WANTS {
            self.deferred.push(w);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use alloy_primitives::U256;
    use std::io::Read as _;
    use xone_net::eth::{Block, NewBlock};

    pub(in super::super) fn fixture(dir: &std::path::Path) -> (Arc<Core>, Vec<Block>) {
        let fx =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sibling");
        let gunzip = |name: &str| {
            let mut out = String::new();
            flate2::read::GzDecoder::new(std::fs::File::open(fx.join(name)).unwrap())
                .read_to_string(&mut out)
                .unwrap();
            out
        };
        std::fs::write(dir.join("genesis.json"), gunzip("genesis.json.gz")).unwrap();
        let cfg = crate::Config {
            override_genesis: Some(dir.join("genesis.json")),
            datadir: dir.join("node"),
            ..crate::Config::default()
        };
        let (_, spec, genesis) = crate::datadir::prepare_chain(&cfg).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("node/xone"), 0).unwrap());
        let blocks: Vec<Block> = gunzip("blocks.jsonl.gz")
            .lines()
            .take(66)
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap()
            })
            .collect();
        for b in &blocks[1..=64] {
            let (header, body) = parts(b);
            core.import(header, body, now()).unwrap();
        }
        (core, blocks)
    }

    fn wire(b: &Block) -> BlockBody {
        BlockBody {
            transactions: b.transactions.clone(),
            uncles: b.uncles.clone(),
            withdrawals: b.withdrawals.clone(),
            epoch_proof: b.epoch_proof.clone(),
        }
    }

    fn parts(b: &Block) -> (Header, Body) {
        (b.header.clone(), to_body(wire(b)).0)
    }

    fn push(b: &Block) -> Box<NewBlock> {
        Box::new(NewBlock {
            block: b.clone(),
            td: U256::from(1),
        })
    }

    pub(in super::super) struct Mate {
        pub(in super::super) id: PeerId,
        pub(in super::super) _peers: Peers,
        pub(in super::super) events: mpsc::Receiver<Event>,
    }

    impl Mate {
        pub(in super::super) async fn next(
            &mut self,
            wanted: impl Fn(&Message) -> bool,
        ) -> Option<Message> {
            timeout(Duration::from_secs(2), async {
                loop {
                    match self.events.recv().await? {
                        Event::Message { msg, .. } if wanted(&msg) => return Some(msg),
                        _ => {}
                    }
                }
            })
            .await
            .ok()
            .flatten()
        }

        pub(in super::super) async fn pushed(&mut self, mark: u64) -> Vec<B256> {
            let mut got = Vec::new();
            loop {
                let msg = self
                    .next(|m| matches!(m, Message::NewBlock(_) | Message::NewBlockHashes(_)))
                    .await
                    .expect("the mark");
                match msg {
                    Message::NewBlock(nb) => got.push(nb.block.header.hash()),
                    Message::NewBlockHashes(l) if l.iter().any(|a| a.number == mark) => return got,
                    _ => {}
                }
            }
        }
    }

    pub(in super::super) async fn mark(node: &Follower, to: &Mate, number: u64) {
        let msg = Message::NewBlockHashes(vec![xone_net::eth::BlockAnnounce {
            hash: B256::repeat_byte(0xfe),
            number,
        }]);
        assert!(node.peers.send(&to.id, msg).is_ok());
    }

    pub(in super::super) async fn join(node: &mut Follower, key: u8) -> Mate {
        let cfg = xone_net::peers::Config::new("t", node.core.spec.chain_id, node.core.genesis);
        #[cfg(feature = "pq-devnet")]
        let cfg = xone_net::peers::Config {
            pq_v06_sidecar_from: node
                .core
                .spec
                .pq_v06_sidecar_block
                .is_active(1)
                .then_some(1),
            ..cfg
        };
        let (peers, events) = Peers::new(
            cfg,
            secp256k1::SecretKey::from_secret_bytes([key; 32]).unwrap(),
        );
        let (a, b) = tokio::io::duplex(1 << 22);
        let to = node.peers.id();
        let (id, other) = tokio::join!(node.peers.attach(a, None), peers.attach(b, Some(to)));
        other.unwrap();
        let id = id.unwrap();
        node.known.insert(
            id,
            Peer {
                version: node.peers.eth_version(&id).unwrap(),
                rank: 0,
                head: B256::ZERO,
                shown: B256::ZERO,
                cap: PeerCap::default(),
            },
        );
        Mate {
            id,
            _peers: peers,
            events,
        }
    }

    fn hub(core: &Arc<Core>) -> Follower {
        let mut f = Follower::for_test(core.clone());
        let c = xone_net::peers::Config::new("hub", core.spec.chain_id, core.genesis);
        f.peers = Peers::new(
            c,
            secp256k1::SecretKey::from_secret_bytes([0x41; 32]).unwrap(),
        )
        .0;
        f
    }

    fn server(node: &Follower) -> Server {
        Server {
            core: node.core.clone(),
            peers: node.peers.clone(),
            pool: node.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: None,
            serve_cells: false,
        }
    }

    async fn headers(s: &mut Server, m: &mut Mate, query: GetHeaders) -> Vec<Header> {
        s.serve(&m.id, &Message::GetBlockHeaders { id: Some(1), query });
        let Some(Message::BlockHeaders { headers, .. }) =
            m.next(|m| matches!(m, Message::BlockHeaders { .. })).await
        else {
            panic!("no headers answer")
        };
        headers
    }

    #[test]
    fn a_side_block_is_served_until_it_is_pruned() {
        use super::super::super::side_prune::tests::{extend, head, side, Net};
        use xone_sync::chain::side_prune::SIDE_SERVE_DEPTH;
        let net = Net::new(2);
        let core = net.open();
        let mut sides = Vec::new();
        for n in 1..=90 {
            let parent = head(&core);
            extend(&net, &core, n);
            sides.push(side(&net, &core, &parent, n + 1, 0));
        }
        let floor = core.chain.committed().unwrap().number - SIDE_SERVE_DEPTH;
        for h in &sides {
            let hash = h.hash();
            let query = GetHeaders {
                origin: Origin::Hash(hash),
                amount: 1,
                skip: 0,
                reverse: false,
            };
            let kept = h.number > floor;
            let served = side_headers(&core, hash, &query);
            assert_eq!(served.first().map(Header::hash), kept.then_some(hash));
            assert_eq!(body_by_hash(&core, hash).is_some(), kept);
            assert_eq!(receipts_by_hash(&core, hash).is_some(), kept);
        }
    }

    #[tokio::test]
    async fn a_sibling_goes_once_to_the_peers_that_did_not_send_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, blocks) = fixture(tmp.path());
        let sib = &blocks[65];
        let hash = sib.header.hash();
        let mut f = hub(&core);
        let mut source = join(&mut f, 0x51).await;
        let mut other = join(&mut f, 0x52).await;
        let mut announcer = join(&mut f, 0x53).await;
        let mut voter = join(&mut f, 0x54).await;
        f.on_event(Event::Message {
            peer: announcer.id,
            msg: Message::NewBlockHashes(vec![xone_net::eth::BlockAnnounce { hash, number: 64 }]),
            held: Default::default(),
        })
        .await;
        f.on_vote_block(Want {
            peer: voter.id,
            hash,
            number: 64,
        });

        f.on_new_block(source.id, push(sib)).await;
        assert!(f.holds_block(hash));
        f.on_new_block(source.id, push(sib)).await;
        f.on_new_block(other.id, push(sib)).await;
        for (m, want) in [
            (&mut source, vec![]),
            (&mut other, vec![hash]),
            (&mut announcer, vec![]),
            (&mut voter, vec![hash]),
        ] {
            mark(&f, m, 1).await;
            assert_eq!(m.pushed(1).await, want);
        }
        assert_eq!(core.head().1, blocks[64].header.hash());
    }

    #[tokio::test]
    async fn an_invalid_sibling_is_not_relayed() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, blocks) = fixture(tmp.path());
        let sib = &blocks[65];
        let mut root = sib.clone();
        root.header.state_root = B256::repeat_byte(1);
        let mut seal = sib.clone();
        let mut v = seal.header.validator.to_vec();
        v[10] ^= 1;
        seal.header.validator = v.into();
        let mut body = sib.clone();
        body.transactions.push(Raw(Bytes::from_static(&[0xc0])));
        let mut orphan = sib.clone();
        orphan.header.parent_hash = B256::repeat_byte(2);
        let old = &blocks[60];
        for (what, bad) in [
            ("state root", &root),
            ("seal", &seal),
            ("body", &body),
            ("parent", &orphan),
            ("old", old),
        ] {
            let mut f = hub(&core);
            let source = join(&mut f, 0x51).await;
            let mut other = join(&mut f, 0x52).await;
            f.on_new_block(source.id, push(bad)).await;
            mark(&f, &other, 1).await;
            assert!(other.pushed(1).await.is_empty(), "{what} was relayed");
        }
        assert!(core.chain.reader().header(sib.header.hash()).is_none());
    }

    #[tokio::test]
    async fn a_stored_sibling_is_served_by_hash_and_the_numbers_stay_canonical() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, blocks) = fixture(tmp.path());
        let mut f = hub(&core);
        let mut b = join(&mut f, 0x52).await;
        let mut s = server(&f);
        let h = |i: usize| blocks[i].header.clone();
        let sib = h(65).hash();
        let by_hash = |amount, skip, reverse| GetHeaders {
            origin: Origin::Hash(sib),
            amount,
            skip,
            reverse,
        };
        let by_number = |reverse| GetHeaders {
            origin: Origin::Number(64),
            amount: 3,
            skip: 0,
            reverse,
        };
        let bodies = |hashes: Vec<B256>| Message::GetBlockBodies {
            id: Some(1),
            hashes,
        };
        let down = headers(&mut s, &mut b, by_number(true)).await;
        assert_eq!(down, [h(64), h(63), h(62)]);
        assert!(headers(&mut s, &mut b, by_hash(1, 0, false))
            .await
            .is_empty());

        let (header, body) = parts(&blocks[65]);
        core.import(header, body, now()).unwrap();

        assert_eq!(headers(&mut s, &mut b, by_hash(1, 0, false)).await, [h(65)]);
        assert_eq!(headers(&mut s, &mut b, by_hash(9, 0, false)).await, [h(65)]);
        assert!(headers(&mut s, &mut b, by_hash(0, 0, false))
            .await
            .is_empty());
        assert_eq!(
            headers(&mut s, &mut b, by_hash(3, 0, true)).await,
            [h(65), h(63), h(62)]
        );
        assert_eq!(
            headers(&mut s, &mut b, by_hash(3, 1, true)).await,
            [h(65), h(62), h(60)]
        );
        assert_eq!(
            headers(&mut s, &mut b, by_hash(3, u64::MAX, true)).await,
            [h(65)]
        );
        assert_eq!(
            headers(&mut s, &mut b, by_hash(500, 0, true)).await.len(),
            65
        );
        assert_eq!(headers(&mut s, &mut b, by_number(true)).await, down);
        assert_eq!(headers(&mut s, &mut b, by_number(false)).await, [h(64)]);

        s.serve(&b.id, &bodies(vec![sib, h(64).hash(), h(63).hash()]));
        let Some(Message::BlockBodies { bodies: got, .. }) =
            b.next(|m| matches!(m, Message::BlockBodies { .. })).await
        else {
            panic!("no bodies answer")
        };
        assert_eq!(
            got,
            [wire(&blocks[65]), wire(&blocks[64]), wire(&blocks[63])]
        );
        s.serve(&b.id, &bodies(vec![B256::repeat_byte(9), sib]));
        let Some(Message::BlockBodies { bodies: got, .. }) =
            b.next(|m| matches!(m, Message::BlockBodies { .. })).await
        else {
            panic!("no bodies answer")
        };
        assert!(got.is_empty());

        let receipts = receipts_by_hash(&core, sib).unwrap();
        assert_eq!(receipts.len(), blocks[65].transactions.len());
        assert_eq!(
            alloy_trie::root::ordered_trie_root_encoded(&receipts),
            h(65).receipt_root
        );
        s.serve(
            &b.id,
            &Message::GetReceipts {
                id: Some(1),
                first_index: 0,
                hashes: vec![sib],
            },
        );
        let Some(Message::Receipts { per_block, .. }) =
            b.next(|m| matches!(m, Message::Receipts { .. })).await
        else {
            panic!("no receipts answer")
        };
        assert_eq!(per_block.len(), 1);
    }

    #[tokio::test]
    async fn a_sibling_the_voters_relay_lacks_is_fetched_from_another_peer_and_passed_on() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, blocks) = fixture(tmp.path());
        let sib = &blocks[65];
        let hash = sib.header.hash();
        let mut f = hub(&core);
        let mut relay = join(&mut f, 0x51).await;
        let mut holder = join(&mut f, 0x52).await;
        f.known.get_mut(&holder.id).unwrap().head = core.head().1;
        let by_hash = |m: &Message| {
            matches!(m, Message::GetBlockHeaders { query, .. }
                if query.origin == Origin::Hash(hash))
        };
        let want = Want {
            peer: relay.id,
            hash,
            number: 64,
        };
        f.on_vote_block(want);
        assert!(relay.next(by_hash).await.is_some());
        assert_eq!(f.sibling_asked_of(&relay.id), Some(hash));
        f.on_headers(relay.id, hash, Vec::new()).await;
        assert!(!f.is_aside(&relay.id));
        assert!(matches!(
            f.inflights[&holder.id].stage,
            Stage::Headers(h) if h == core.head().1
        ));
        f.on_headers(holder.id, core.head().1, vec![blocks[64].header.clone()])
            .await;
        f.kick();
        assert!(holder.next(by_hash).await.is_some());
        f.on_headers(holder.id, hash, vec![sib.header.clone()])
            .await;
        assert!(holder
            .next(|m| matches!(m, Message::GetBlockBodies { hashes, .. } if hashes == &[hash]))
            .await
            .is_some());
        f.on_bodies(holder.id, vec![wire(sib)]).await;
        assert!(f.holds_block(hash));
        mark(&f, &relay, 1).await;
        mark(&f, &holder, 1).await;
        assert_eq!(relay.pushed(1).await, [hash]);
        assert!(holder.pushed(1).await.is_empty());
    }

    #[test]
    fn sibling_relays_are_bounded_for_each_leader() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let t = Instant::now();
        let mut r = SiblingRelays::default();
        let admitted = (0..1000).filter(|_| r.admit(a, t)).count();
        assert_eq!(admitted, LEADER_RELAYS);
        assert!(r.admit(b, t));
        assert_eq!(r.0.len(), LEADER_RELAYS + 1);
        assert!(!r.admit(a, t + LEADER_RELAY_WINDOW - Duration::from_millis(1)));
        assert!(r.admit(a, t + LEADER_RELAY_WINDOW));
        assert_eq!(r.0.len(), 1);
    }

    #[test]
    fn sibling_asks_are_bounded_for_each_block_voter_and_node() {
        let t = Instant::now();
        let pid = PeerId::repeat_byte;
        let want = |peer: u8, hash: u64| Want {
            peer: pid(peer),
            hash: U256::from(hash).into(),
            number: 7,
        };
        let idle: Vec<PeerId> = (1..=20).map(pid).collect();
        let mut q = SiblingAsks::default();
        let first = want(1, 0);
        assert!(q.admit(&first, t));
        assert!(!q.admit(&first, t));
        let next: Vec<PeerId> = std::iter::from_fn(|| q.next(first.hash, &idle, t))
            .map(|w| w.peer)
            .collect();
        assert_eq!(next, [pid(2), pid(3), pid(4)]);
        assert!(q.admit(&first, t + NOT_YET));

        for i in 1..100 {
            assert!(q.admit(&want(1, i), t));
        }
        assert_eq!(q.0.len(), ASKS_PER_VOTER);
        for p in 2..=40 {
            for i in 0..100 {
                q.admit(&want(p, u64::from(p) * 1000 + i), t);
            }
        }
        assert_eq!(q.0.len(), ASKS);
        assert!(q.next(want(40, 40_000).hash, &idle, t).is_none());
        q.admit(&want(41, 1), t + ASK_KEPT + NOT_YET);
        assert_eq!(q.0.len(), 1);
    }
}

#[cfg(all(test, feature = "pq-devnet"))]
mod v06_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::super::pooled_answer_tests::v06_test_follower;
    use super::super::v06_branch_sibling_sig_tests::{child, store};
    use super::super::v06_peer_sidecar_tests::{fx, v06_session_peers, Fx};
    use super::tests::{join, mark};
    use super::*;
    use alloy_primitives::U256;

    const P: PeerId = PeerId::repeat_byte(0x79);

    fn body() -> Body {
        to_body(empty()).0
    }

    fn empty() -> BlockBody {
        BlockBody {
            transactions: Vec::new(),
            uncles: Vec::new(),
            withdrawals: None,
            epoch_proof: None,
        }
    }

    fn push(h: &Header) -> Box<xone_net::eth::NewBlock> {
        Box::new(xone_net::eth::NewBlock {
            block: xone_net::eth::Block {
                header: h.clone(),
                transactions: Vec::new(),
                uncles: Vec::new(),
                withdrawals: None,
                epoch_proof: None,
            },
            td: U256::from(3),
        })
    }

    fn with_head() -> (Fx, Header, Header) {
        let f = fx();
        let genesis = f.core.hist.read().tip().header.clone();
        let (head, _) = child(&f, &genesis, 2);
        f.core.import(head.clone(), body(), now()).unwrap();
        (f, genesis, head)
    }

    #[tokio::test]
    async fn a_flood_of_valid_siblings_of_one_leader_is_cut_and_another_leaders_goes_on() {
        let (f, genesis, _) = with_head();
        let mut node = v06_test_follower(f.core.clone());
        let mut mate = join(&mut node, 0x52).await;
        let mut hashes = Vec::new();
        for round in (3..27).step_by(2).chain([4]) {
            let (sib, sc) = child(&f, &genesis, round);
            store(&mut node, &sib, &sc);
            node.on_new_block(P, push(&sib)).await;
            assert!(node.holds_block(sib.hash()));
            hashes.push(sib.hash());
        }
        assert_eq!(hashes.len(), 13);
        mark(&node, &mate, 1).await;
        let mut want = hashes[..LEADER_RELAYS].to_vec();
        want.push(hashes[12]);
        assert_eq!(mate.pushed(1).await, want);
    }

    #[tokio::test]
    async fn a_sibling_without_its_sidecar_or_below_the_head_is_not_relayed() {
        let (f, genesis, head) = with_head();
        let mut node = v06_test_follower(f.core.clone());
        let mut mate = join(&mut node, 0x52).await;
        let (sib, sc) = child(&f, &genesis, 3);
        f.core.import(sib.clone(), body(), now()).unwrap();
        node.relay_sibling(&P, sib.hash());
        mark(&node, &mate, 1).await;
        assert!(mate.pushed(1).await.is_empty(), "no sidecar");

        store(&mut node, &sib, &sc);
        node.relay_sibling(&P, sib.hash());
        mark(&node, &mate, 2).await;
        assert_eq!(mate.pushed(2).await, [sib.hash()], "control");

        let (next, _) = child(&f, &head, 4);
        f.core.import(next, body(), now()).unwrap();
        assert_eq!(f.core.head().0, 2);
        node.relay_sibling(&P, sib.hash());
        mark(&node, &mate, 3).await;
        assert!(mate.pushed(3).await.is_empty(), "below the head");
    }

    #[tokio::test]
    async fn a_side_block_whose_parent_left_the_chain_is_served_alone() {
        let (f, genesis, head) = with_head();
        f.core.import(child(&f, &head, 4).0, body(), now()).unwrap();
        let side = child(&f, &head, 5).0;
        f.core.import(side.clone(), body(), now()).unwrap();
        let ask = |skip, reverse| {
            let query = GetHeaders {
                origin: Origin::Hash(side.hash()),
                amount: 9,
                skip,
                reverse,
            };
            side_headers(&f.core, side.hash(), &query)
        };
        assert_eq!(ask(0, true), [side.clone(), head.clone(), genesis.clone()]);
        assert_eq!(ask(1, true), [side.clone(), genesis.clone()]);

        let mut branch = vec![child(&f, &genesis, 3).0];
        for round in [5, 7] {
            let next = child(&f, branch.last().unwrap(), round).0;
            branch.push(next);
        }
        let top = branch[2].hash();
        let blocks = branch.into_iter().map(|h| (h, body())).collect();
        f.core.adopt(blocks, now()).unwrap();
        assert_eq!(f.core.head(), (3, top));
        for (skip, reverse) in [(0, true), (1, true), (0, false)] {
            assert_eq!(ask(skip, reverse), std::slice::from_ref(&side));
        }
        assert!(body_by_hash(&f.core, side.hash()).is_some());
    }

    #[tokio::test]
    async fn a_relayed_v06_sibling_reaches_a_peer_with_its_sidecar() {
        let (f, genesis, _) = with_head();
        let (g, _, _) = with_head();
        let mut hub = v06_test_follower(f.core.clone());
        let mut node = v06_test_follower(g.core.clone());
        let (theirs, mut hub_events) = v06_session_peers(&f, 5);
        let (ours, mut events) = v06_session_peers(&f, 4);
        hub.peers = theirs;
        node.peers = ours;
        let (a, b) = tokio::io::duplex(1 << 22);
        let to = hub.peers.id();
        let (x, y) = tokio::join!(hub.peers.attach(a, None), node.peers.attach(b, Some(to)));
        x.unwrap();
        y.unwrap();
        while hub.known.is_empty() {
            let ev = hub_events.recv().await.unwrap();
            hub.on_event(ev).await;
        }
        let (sib, sc) = child(&f, &genesis, 3);
        store(&mut hub, &sib, &sc);
        assert!(!hub.peers.pq_sidecar_cached(0, sib.hash()));
        hub.on_new_block(P, push(&sib)).await;
        timeout(Duration::from_secs(20), async {
            while !node.holds_block(sib.hash()) {
                tokio::select! {
                    ev = hub_events.recv() => hub.on_event(ev.unwrap()).await,
                    ev = events.recv() => node.on_event(ev.unwrap()).await,
                }
            }
        })
        .await
        .expect("the sibling and its sidecar reached the peer");
        assert!(!node.pq_lacks_sidecar(&sib));
        assert!(!node.is_aside(&to));
    }
}
