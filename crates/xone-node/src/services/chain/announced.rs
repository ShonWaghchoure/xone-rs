use super::*;
use std::collections::BTreeMap;

pub(super) const MAX_ANNOUNCED_PER_PEER: usize = 4096;
pub(super) const MAX_ANNOUNCE_REQUEST: usize = 256;
const TX_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Meta {
    pub(super) typ: u8,
    pub(super) size: u64,
    pub(super) origin: Option<(Address, u64)>,
}

#[derive(Debug)]
struct Entry {
    meta: Meta,
    seq: u64,
}

#[derive(Debug)]
struct Request {
    id: Option<u64>,
    at: Instant,
    hashes: Vec<B256>,
    open: bool,
}

#[derive(Debug, Default)]
struct Announcer {
    entries: HashMap<B256, Entry>,
    waiting: BTreeMap<u64, B256>,
    requests: VecDeque<Request>,
    silent: bool,
}

impl Announcer {
    fn idle(&self) -> bool {
        !self.requests.iter().any(|r| r.open)
    }

    fn drop_waiting(&mut self, h: &B256) {
        let Some(seq) = self.entries.get(h).map(|e| e.seq) else {
            return;
        };
        if self.waiting.remove(&seq).is_some() {
            self.entries.remove(h);
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Announced {
    peers: HashMap<PeerId, Announcer>,
    fetching: HashMap<B256, PeerId>,
    seq: u64,
    released: bool,
}

impl Announced {
    pub(super) fn meta_of(&self, peer: &PeerId, h: &B256) -> Option<Meta> {
        self.peers.get(peer)?.entries.get(h).map(|e| e.meta)
    }

    pub(super) fn asked_at(&self, peer: &PeerId, id: Option<u64>, index: usize) -> Option<&B256> {
        let a = self.peers.get(peer)?;
        a.requests.iter().find(|r| r.id == id)?.hashes.get(index)
    }

    pub(super) fn announce(
        &mut self,
        peer: PeerId,
        ann: &xone_net::eth::NewPooledHashes,
        held: impl Fn(&B256) -> bool,
    ) {
        let a = self.peers.entry(peer).or_default();
        for (i, h) in ann.hashes.iter().enumerate().take(MAX_ANNOUNCED_PER_PEER) {
            if a.entries.len() >= MAX_ANNOUNCED_PER_PEER {
                return;
            }
            if a.entries.contains_key(h) || held(h) {
                continue;
            }
            let origin = match (&ann.sources, &ann.nonces) {
                (Some(s), Some(n)) => s.get(i).copied().zip(n.get(i).copied()),
                _ => None,
            };
            let meta = Meta {
                typ: ann.types.get(i).copied().unwrap_or(0),
                size: ann.sizes.get(i).copied().unwrap_or(0),
                origin,
            };
            self.seq += 1;
            a.waiting.insert(self.seq, *h);
            a.entries.insert(
                *h,
                Entry {
                    meta,
                    seq: self.seq,
                },
            );
        }
    }

    pub(super) fn next(
        &mut self,
        peer: &PeerId,
        held: impl Fn(&B256) -> bool,
    ) -> Vec<(B256, Meta)> {
        let Some(a) = self.peers.get_mut(peer).filter(|a| a.idle()) else {
            return Vec::new();
        };
        let mut take = Vec::new();
        let mut gone = Vec::new();
        for h in a.waiting.values() {
            if take.len() >= MAX_ANNOUNCE_REQUEST {
                break;
            }
            if self.fetching.contains_key(h) {
                continue;
            }
            if held(h) {
                gone.push(*h);
            } else if let Some(e) = a.entries.get(h) {
                take.push((*h, e.meta));
            }
        }
        for h in &gone {
            a.drop_waiting(h);
        }
        take
    }

    pub(super) fn skip(&mut self, peer: &PeerId, h: &B256) {
        if let Some(a) = self.peers.get_mut(peer) {
            a.drop_waiting(h);
        }
    }

    pub(super) fn asked(&mut self, peer: PeerId, id: Option<u64>, hashes: Vec<B256>, now: Instant) {
        let a = self.peers.entry(peer).or_default();
        for h in &hashes {
            if let Some(e) = a.entries.get(h) {
                a.waiting.remove(&e.seq);
            }
            if !a.silent {
                self.fetching.insert(*h, peer);
            }
        }
        a.requests.push_back(Request {
            id,
            at: now,
            hashes,
            open: true,
        });
    }

    pub(super) fn answered(
        &mut self,
        peer: &PeerId,
        id: Option<u64>,
        delivered: &HashSet<B256>,
        settled: &HashSet<B256>,
    ) {
        self.settle(settled);
        let Some(r) = self.close(peer, id) else {
            return;
        };
        let Some(a) = self.peers.get_mut(peer) else {
            return;
        };
        a.silent = false;
        let cutoff = r
            .hashes
            .iter()
            .rposition(|h| delivered.contains(h))
            .unwrap_or(r.hashes.len());
        for (i, h) in r.hashes.iter().enumerate() {
            if i <= cutoff {
                a.entries.remove(h);
            } else if let Some(e) = a.entries.get(h) {
                a.waiting.insert(e.seq, *h);
            }
            self.released |= !settled.contains(h);
        }
    }

    pub(super) fn unsent(&mut self, peer: &PeerId, id: Option<u64>) {
        let Some(r) = self.close(peer, id) else {
            return;
        };
        if let Some(a) = self.peers.get_mut(peer) {
            for h in &r.hashes {
                if let Some(e) = a.entries.get(h) {
                    a.waiting.insert(e.seq, *h);
                }
            }
        }
    }

    fn close(&mut self, peer: &PeerId, id: Option<u64>) -> Option<Request> {
        let q = &mut self.peers.get_mut(peer)?.requests;
        let r = q.remove(q.iter().position(|r| r.id == id)?)?;
        self.unclaim(peer, &r.hashes);
        Some(r)
    }

    fn unclaim(&mut self, peer: &PeerId, hashes: &[B256]) {
        for h in hashes {
            if self.fetching.get(h) == Some(peer) {
                self.fetching.remove(h);
            }
        }
    }

    fn settle(&mut self, hashes: &HashSet<B256>) {
        for a in self.peers.values_mut() {
            for h in hashes {
                a.drop_waiting(h);
            }
        }
    }

    pub(super) fn expire(&mut self, now: Instant) {
        let mut late = Vec::new();
        for (p, a) in &mut self.peers {
            for r in &mut a.requests {
                if r.open && now.saturating_duration_since(r.at) >= TX_FETCH_TIMEOUT {
                    r.open = false;
                    a.silent = true;
                    late.push((*p, r.hashes.clone()));
                }
            }
            while a
                .requests
                .front()
                .is_some_and(|r| now.saturating_duration_since(r.at) >= TX_REQUEST_TIMEOUT)
            {
                for h in a.requests.pop_front().into_iter().flat_map(|r| r.hashes) {
                    a.entries.remove(&h);
                }
            }
        }
        for (p, hashes) in late {
            self.unclaim(&p, &hashes);
            self.released = true;
        }
    }

    pub(super) fn release(&mut self, peer: &PeerId) {
        let Some(a) = self.peers.get_mut(peer) else {
            return;
        };
        let mut hashes = Vec::new();
        for r in a.requests.iter_mut().filter(|r| r.open) {
            r.open = false;
            hashes.extend_from_slice(&r.hashes);
        }
        self.released |= !hashes.is_empty();
        self.unclaim(peer, &hashes);
    }

    pub(super) fn forget(&mut self, peer: &PeerId) {
        self.release(peer);
        self.peers.remove(peer);
    }

    pub(super) fn delay(&mut self, d: Duration) {
        for r in self.peers.values_mut().flat_map(|a| &mut a.requests) {
            r.at += d;
        }
    }

    pub(super) fn take_released(&mut self) -> bool {
        std::mem::take(&mut self.released)
    }

    pub(super) fn ready(&self) -> Vec<PeerId> {
        let mut v: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, a)| a.idle() && !a.waiting.is_empty())
            .map(|(p, a)| (a.silent, *p))
            .collect();
        v.sort_by_key(|(silent, _)| *silent);
        v.into_iter().map(|(_, p)| p).collect()
    }
}

impl Follower {
    pub(super) fn on_announce(&mut self, peer: PeerId, ann: &xone_net::eth::NewPooledHashes) {
        if ann.hashes.is_empty() || self.is_aside(&peer) {
            return;
        }
        self.pool.gossip_known(&peer, &ann.hashes, false);
        self.note_availability(peer, ann);
        let pool = self.pool.clone();
        self.ann.announce(peer, ann, |h| pool.holds(h));
        self.fetch_from(peer);
    }

    fn fetch_from(&mut self, peer: PeerId) {
        if self.is_aside(&peer) || !self.known.contains_key(&peer) {
            return;
        }
        let pool = self.pool.clone();
        let mut take = self.ann.next(&peer, |h| pool.holds(h));
        let window = self.announce_nonce_window(&take);
        take.retain(|(h, m)| {
            let wanted = Self::announce_wanted(&window, m);
            if !wanted {
                self.ann.skip(&peer, h);
            }
            wanted
        });
        if take.is_empty() {
            return;
        }
        let hashes: Vec<B256> = take.into_iter().map(|(h, _)| h).collect();
        let (_, id) = self.rid(&peer);
        let now = Instant::now();
        self.ann.asked(peer, id, hashes.clone(), now);
        self.tx_reqs.sent(peer, TxAsk::Pooled, id, now);
        let msg = Message::GetPooledTransactions { id, hashes };
        if self.peers.send(&peer, msg).is_err() {
            self.ann.unsent(&peer, id);
            self.tx_reqs.answer(&peer, TxAsk::Pooled, id, now);
        }
    }

    fn fetch_from_ready(&mut self) {
        self.ann.take_released();
        for p in self.ann.ready() {
            self.fetch_from(p);
        }
    }

    pub(super) fn fetch_released(&mut self) {
        if self.ann.take_released() {
            self.fetch_from_ready();
        }
    }

    pub(super) fn fetch_tick(&mut self, now: Instant) {
        self.ann.expire(now);
        self.fetch_from_ready();
    }

    pub(super) fn on_pooled_answer(&mut self, peer: PeerId, id: Option<u64>, raws: &[Raw]) {
        let read = !self.is_aside(&peer);
        self.on_pooled(peer, id, raws);
        if !self.known.contains_key(&peer) {
            return self.fetch_released();
        }
        let mut delivered = HashSet::new();
        let mut settled = HashSet::new();
        let taken = self.txs.open && self.ingress.takes(self.peers.is_trusted(&peer));
        for r in raws.iter().filter(|_| read) {
            let cons = from_wire(r);
            let plain = cons
                .first()
                .is_some_and(|t| *t >= 0xc0 || matches!(t, 1 | 2 | 4));
            for h in Self::tx_hash_candidates(&cons, &r.0) {
                delivered.insert(h);
                if (plain && taken) || self.pool.holds(&h) {
                    settled.insert(h);
                }
            }
        }
        self.ann.answered(&peer, id, &delivered, &settled);
        self.fetch_released();
        self.fetch_from(peer);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::super::siblings::tests::{fixture, Mate};
    use super::super::tests::signed_blobless_wrapper;
    use super::*;
    use xone_net::eth::NewPooledHashes;

    fn hash(i: usize) -> B256 {
        keccak256(i.to_be_bytes())
    }

    fn msg(from: usize, n: usize) -> NewPooledHashes {
        NewPooledHashes {
            types: vec![2u8; n].into(),
            sizes: vec![110; n],
            hashes: (from..from + n).map(hash).collect(),
            mask: None,
            sources: None,
            nonces: None,
        }
    }

    fn pid(b: u8) -> PeerId {
        PeerId::repeat_byte(b)
    }

    fn ask(a: &mut Announced, p: PeerId, id: u64, now: Instant) -> Vec<B256> {
        let hashes: Vec<B256> = a.next(&p, |_| false).into_iter().map(|(h, _)| h).collect();
        if !hashes.is_empty() {
            a.asked(p, Some(id), hashes.clone(), now);
        }
        hashes
    }

    fn answer(a: &mut Announced, p: PeerId, id: u64, got: HashSet<B256>) {
        a.answered(&p, Some(id), &got, &got);
    }

    /// Announcements over the per-peer cap keep the state and every request at or below the caps, and
    /// the first announced stay. Held, repeated and stale-nonce hashes are not asked; an answer, the
    /// timeouts and a disconnect remove entries.
    #[test]
    fn announcement_state_is_bounded() {
        let (p, t0) = (pid(3), Instant::now());
        let mut a = Announced::default();
        for from in (0..3 * MAX_ANNOUNCED_PER_PEER).step_by(1000) {
            a.announce(p, &msg(from, 1000), |_| false);
            assert!(a.peers[&p].entries.len() <= MAX_ANNOUNCED_PER_PEER);
        }
        a.announce(p, &msg(0, 1000), |_| false);
        assert_eq!(a.peers[&p].entries.len(), MAX_ANNOUNCED_PER_PEER);
        assert_eq!(a.peers[&p].waiting.len(), MAX_ANNOUNCED_PER_PEER);
        let mut asked = Vec::new();
        for id in 0.. {
            let got = ask(&mut a, p, id, t0);
            assert!(got.len() <= MAX_ANNOUNCE_REQUEST);
            assert!(ask(&mut a, p, id, t0).is_empty(), "one open request");
            assert_eq!(a.fetching.len(), got.len());
            if got.is_empty() {
                break;
            }
            answer(&mut a, p, id, got.iter().copied().collect());
            asked.extend(got);
        }
        assert_eq!(
            asked,
            (0..MAX_ANNOUNCED_PER_PEER).map(hash).collect::<Vec<_>>()
        );
        assert!(a.peers[&p].entries.is_empty() && a.fetching.is_empty());

        a.announce(p, &msg(0, 10), |h| *h == hash(0));
        a.announce(p, &msg(5, 10), |_| false);
        assert_eq!(a.peers[&p].entries.len(), 14);
        let take = a.next(&p, |h| *h == hash(1));
        assert_eq!(take.len(), 13);
        a.asked(p, Some(1), take.iter().map(|(h, _)| *h).collect(), t0);
        a.expire(t0 + TX_REQUEST_TIMEOUT);
        assert!(a.peers[&p].entries.is_empty() && a.peers[&p].requests.is_empty());

        a.announce(p, &msg(0, 10), |_| false);
        ask(&mut a, p, 2, t0);
        a.forget(&p);
        assert!(a.peers.is_empty() && a.fetching.is_empty());
    }

    /// A peer that lets one request time out is asked again, but no later request to it keeps a hash
    /// from another peer until it answers. Its late answer is still checked against what it announced.
    #[test]
    fn a_silent_peer_holds_no_hash_back_twice() {
        let (bad, good, t0) = (pid(1), pid(2), Instant::now());
        let mut a = Announced::default();
        a.announce(bad, &msg(0, 300), |_| false);
        a.announce(good, &msg(0, 300), |_| false);
        assert_eq!(ask(&mut a, bad, 1, t0).len(), 256);
        assert_eq!(
            ask(&mut a, good, 2, t0),
            (256..300).map(hash).collect::<Vec<_>>()
        );
        answer(&mut a, good, 2, (256..300).map(hash).collect());
        assert!(
            ask(&mut a, good, 3, t0).is_empty(),
            "the rest is asked of the other peer"
        );

        a.announce(bad, &msg(500, 1), |_| false);
        let t1 = t0 + TX_FETCH_TIMEOUT;
        a.expire(t1 - Duration::from_millis(1));
        assert!(!a.take_released());
        a.expire(t1);
        assert!(a.take_released());
        assert_eq!(a.ready(), vec![good, bad]);
        assert_eq!(ask(&mut a, good, 4, t1).len(), 256);
        assert!(a.meta_of(&bad, &hash(0)).is_some());
        answer(&mut a, good, 4, (0..256).map(hash).collect());
        a.settle(&HashSet::from([hash(500)]));

        a.announce(bad, &msg(1000, 5), |_| false);
        a.announce(good, &msg(1000, 5), |_| false);
        assert_eq!(ask(&mut a, bad, 5, t1).len(), 5);
        assert_eq!(ask(&mut a, good, 6, t1).len(), 5, "not kept back again");

        answer(&mut a, bad, 5, (1000..1005).map(hash).collect());
        a.announce(bad, &msg(2000, 5), |_| false);
        a.announce(good, &msg(2000, 5), |_| false);
        answer(&mut a, good, 6, (1000..1005).map(hash).collect());
        assert_eq!(ask(&mut a, bad, 7, t1).len(), 5);
        assert!(
            ask(&mut a, good, 8, t1).is_empty(),
            "it answered: one request again"
        );
    }

    /// What a partial answer leaves out before its last transaction is not asked of that peer again;
    /// what follows it (a full answer was cut) is. An answer with nothing drops the whole request.
    #[test]
    fn a_partial_answer_asks_the_cut_tail_again() {
        let (p, q, t0) = (pid(1), pid(2), Instant::now());
        let mut a = Announced::default();
        a.announce(p, &msg(0, 6), |_| false);
        a.announce(q, &msg(0, 2), |_| false);
        assert_eq!(ask(&mut a, p, 1, t0).len(), 6);
        answer(&mut a, p, 1, HashSet::from([hash(1), hash(3)]));
        assert!(a.take_released());
        assert_eq!(ask(&mut a, p, 2, t0), vec![hash(4), hash(5)]);
        a.settle(&HashSet::from([hash(1)]));
        assert_eq!(ask(&mut a, q, 3, t0), vec![hash(0)]);
        answer(&mut a, p, 2, HashSet::new());
        assert!(a.peers[&p].entries.is_empty());

        a.announce(p, &msg(10, 3), |_| false);
        let first = ask(&mut a, p, 4, t0);
        a.delay(Duration::from_secs(1));
        a.expire(t0 + TX_FETCH_TIMEOUT);
        assert!(!a.peers[&p].idle(), "an import held the answer back");
        a.unsent(&p, Some(4));
        assert_eq!(ask(&mut a, p, 5, t0), first, "a request that was not sent");
    }

    /// EIP-8077: a stale nonce is not wanted, except of a frame transaction or an unread source.
    #[test]
    fn a_stale_announced_nonce_is_not_wanted_but_never_judged_for_a_frame_transaction() {
        use xone_builder::txpool::announce::origin_mismatch;
        let src = Address::repeat_byte(0xaa);
        let ann = NewPooledHashes {
            types: vec![0x02u8, 0x06, 0x06, 0x02].into(),
            sources: Some(vec![src; 4]),
            nonces: Some(vec![5, 5, 5, 1_005]),
            ..msg(0, 4)
        };
        let mut a = Announced::default();
        a.announce(pid(5), &ann, |_| false);
        let window = HashMap::from([(src, (1_000, 1_000))]);
        let take = a.next(&pid(5), |_| false);
        let wanted = |w: &HashMap<_, _>| -> Vec<B256> {
            take.iter()
                .filter(|(_, m)| Follower::announce_wanted(w, m))
                .map(|(h, _)| *h)
                .collect()
        };
        assert_eq!(wanted(&window), vec![hash(1), hash(2), hash(3)]);
        assert_eq!(wanted(&HashMap::new()).len(), 4);
        let announced = a.meta_of(&pid(5), &hash(3)).unwrap().origin.unwrap();
        assert_eq!(announced, (src, 1_005));
        assert!(origin_mismatch(
            announced,
            (Address::repeat_byte(0xbb), 1_005)
        ));
        assert!(!origin_mismatch(announced, (src, 1_005)));
        let mut plain = Announced::default();
        plain.announce(pid(5), &msg(0, 4), |_| false);
        let plain = plain.next(&pid(5), |_| false);
        assert!(plain
            .iter()
            .all(|(_, m)| Follower::announce_wanted(&window, m)));
    }

    async fn public(core: &Arc<Core>, k: u8) -> (Follower, Receiver<Event>, Vec<Mate>) {
        let cfg = || {
            let mut c = xone_net::peers::Config::new("t", core.spec.chain_id, core.genesis);
            c.versions = xone_net::eth::PUBLIC_VERSIONS.to_vec();
            c
        };
        let sk = |b: u8| secp256k1::SecretKey::from_secret_bytes([b; 32]).unwrap();
        let mut f = Follower::for_test(core.clone());
        f.txs.open();
        let (peers, rx) = Peers::new(cfg(), sk(0x41));
        f.peers = peers;
        let mut mates = Vec::new();
        for i in 0..k {
            let (peers, events) = Peers::new(cfg(), sk(0x61 + i));
            let (a, b) = tokio::io::duplex(1 << 22);
            let to = f.peers.id();
            let (id, other) = tokio::join!(f.peers.attach(a, None), peers.attach(b, Some(to)));
            other.unwrap();
            let id = id.unwrap();
            f.known.insert(
                id,
                Peer {
                    version: f.peers.eth_version(&id).unwrap(),
                    rank: 0,
                    head: B256::ZERO,
                    shown: B256::ZERO,
                    cap: PeerCap::default(),
                },
            );
            mates.push(Mate {
                id,
                _peers: peers,
                events,
            });
        }
        (f, rx, mates)
    }

    async fn pump(f: &mut Follower, rx: &mut Receiver<Event>) {
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            f.on_event(ev).await;
        }
    }

    async fn requests(m: &mut Mate) -> Vec<(Option<u64>, Vec<B256>)> {
        let mut out = Vec::new();
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), m.events.recv()).await
        {
            if let Event::Message {
                msg: Message::GetPooledTransactions { id, hashes },
                ..
            } = ev
            {
                out.push((id, hashes));
            }
        }
        out
    }

    fn tell(f: &Follower, m: &Mate, msg: Message) {
        m._peers.send(&f.peers.id(), msg).unwrap();
    }

    fn sorted(mut v: Vec<B256>) -> Vec<B256> {
        v.sort_unstable();
        v
    }

    #[tokio::test]
    async fn every_hash_of_a_long_announcement_is_asked() {
        let n = xone_builder::txpool::propagate::MAX_ANNOUNCE_HASHES;
        let tmp = tempfile::tempdir().unwrap();
        let (core, _) = fixture(tmp.path());
        let (mut f, mut rx, mut mates) = public(&core, 1).await;
        let mut m = mates.remove(0);
        tell(&f, &m, Message::NewPooledHashes(msg(0, n)));
        let mut asked = Vec::new();
        loop {
            pump(&mut f, &mut rx).await;
            let got = requests(&mut m).await;
            assert!(got.len() <= 1, "one request at a time");
            let Some((id, h)) = got.into_iter().next() else {
                break;
            };
            assert!(h.len() <= MAX_ANNOUNCE_REQUEST);
            asked.extend(h);
            tell(&f, &m, Message::PooledTransactions { id, txs: vec![] });
        }
        assert_eq!(asked.len(), n);
        assert_eq!(sorted(asked), sorted((0..n).map(hash).collect()));
    }

    #[tokio::test]
    async fn an_announced_transaction_is_asked_of_one_peer_and_then_of_the_next() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, _) = fixture(tmp.path());
        let (mut f, mut rx, mut mates) = public(&core, 8).await;
        for m in &mates {
            tell(&f, m, Message::NewPooledHashes(msg(0, 200)));
        }
        pump(&mut f, &mut rx).await;
        let all = sorted((0..200).map(hash).collect());
        let mut turn = async |f: &mut Follower| {
            let mut got = Vec::new();
            for (i, m) in mates.iter_mut().enumerate() {
                got.extend(requests(m).await.into_iter().map(|(id, h)| (i, id, h)));
            }
            assert_eq!(got.len(), 1, "one peer is asked");
            let (i, id, h) = got.remove(0);
            assert_eq!(sorted(h), all);
            (i, id, mates[i].id, f.peers.id())
        };
        let (silent, ..) = turn(&mut f).await;
        f.fetch_tick(Instant::now() + TX_FETCH_TIMEOUT);
        let (second, _, peer, _) = turn(&mut f).await;
        assert_ne!(second, silent);
        f.on_event(Event::Disconnected {
            peer,
            reason: xone_net::rlpx::DisconnectReason::Requested,
        })
        .await;
        let (third, _, peer, _) = turn(&mut f).await;
        assert!(third != silent && third != second);
        f.set_aside(peer, "test", BAN);
        f.fetch_tick(Instant::now());
        let (fourth, id, peer, _) = turn(&mut f).await;
        assert!(![silent, second, third].contains(&fourth));
        f.on_pooled_answer(peer, id, &[]);
        let (fifth, ..) = turn(&mut f).await;
        assert!(![silent, second, third, fourth].contains(&fifth));
    }

    /// A plain transaction that was delivered and refused is not asked of the other announcers; a blob
    /// transaction, whose hash does not cover the proofs, is.
    #[tokio::test]
    async fn a_refused_delivery_ends_the_fetch_only_if_the_hash_covers_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, _) = fixture(tmp.path());
        let k = secp256k1::SecretKey::from_secret_bytes([9; 32]).unwrap();
        let blob = signed_blobless_wrapper(&k, core.spec.chain_id, 0, 1, 1, true);
        let plain = Raw(vec![0xc1, 0x07].into());
        for (raw, asked_again) in [(plain, false), (blob, true)] {
            let (mut f, _rx, mates) = public(&core, 2).await;
            let (p, q) = (mates[0].id, mates[1].id);
            let cons = from_wire(&raw);
            let h = Follower::tx_hash_candidates(&cons, &raw.0)[0];
            let ann = NewPooledHashes {
                types: vec![if asked_again { 3u8 } else { 0 }].into(),
                sizes: vec![Follower::geth_tx_size(&cons)],
                hashes: vec![h],
                ..msg(0, 1)
            };
            f.on_announce(p, &ann);
            f.on_announce(q, &ann);
            assert_eq!(f.ann.fetching.get(&h), Some(&p));
            let id = f.ann.peers[&p].requests[0].id;
            f.on_pooled_answer(p, id, &[raw]);
            assert!(f.known.contains_key(&p));
            assert!(!f.pool.holds(&h), "the pool refused it");
            let next = asked_again.then_some(&q);
            assert_eq!(f.ann.fetching.get(&h), next, "blob: {asked_again}");
        }
    }

    /// The chain service's own tick asks the next announcer of what a silent peer was asked.
    #[tokio::test]
    async fn a_silent_peer_is_given_up_by_the_running_service() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, _) = fixture(tmp.path());
        let (f, rx, mut mates) = public(&core, 2).await;
        for m in &mates {
            tell(&f, m, Message::NewPooledHashes(msg(0, 3)));
        }
        let (stop, stopped) = watch::channel(false);
        let service = tokio::spawn(f.run(rx, stopped));
        let is_ask = |m: &Message| matches!(m, Message::GetPooledTransactions { .. });
        let t0 = Instant::now();
        let mut asked = [false; 2];
        while asked != [true; 2] && t0.elapsed() < TX_FETCH_TIMEOUT * 4 {
            for (m, a) in mates.iter_mut().zip(&mut asked) {
                *a |= m.next(is_ask).await.is_some();
            }
        }
        assert_eq!(asked, [true; 2]);
        assert!(t0.elapsed() >= TX_FETCH_TIMEOUT - Duration::from_secs(1));
        stop.send(true).unwrap();
        service.await.unwrap();
    }

    #[tokio::test]
    async fn a_far_nonce_and_an_unreachable_peer_are_not_asked() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, _) = fixture(tmp.path());
        let (mut f, _rx, mates) = public(&core, 1).await;
        let p = mates[0].id;
        let ann = NewPooledHashes {
            sources: Some(vec![Address::repeat_byte(0xaa); 2]),
            nonces: Some(vec![0, u64::MAX - 1]),
            ..msg(0, 2)
        };
        f.on_announce(p, &ann);
        assert_eq!(f.ann.peers[&p].requests[0].hashes, vec![hash(0)]);
        assert_eq!(f.ann.meta_of(&p, &hash(1)), None);

        let gone = pid(9);
        let version = f.known[&p].version;
        let peer = Peer {
            version,
            rank: 0,
            head: B256::ZERO,
            shown: B256::ZERO,
            cap: PeerCap::default(),
        };
        f.known.insert(gone, peer);
        f.on_announce(gone, &msg(5, 2));
        assert_eq!(f.ann.peers[&gone].waiting.len(), 2, "kept for the next try");
        assert!(!f.ann.fetching.contains_key(&hash(5)));
    }

    /// A delivery that differs from what its sender announced ends the session, also when it is late
    /// or its hash was never announced; a late one that agrees does not. What a peer delivered before
    /// it was dropped was not read, so the next announcer is asked.
    #[tokio::test]
    async fn a_late_delivery_is_checked_against_the_announcement() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, _) = fixture(tmp.path());
        let raw = Raw(vec![0xc1, 0x07].into());
        let own = keccak256(&raw.0);
        for (h, size, kept) in [(own, 2, true), (own, 500, false), (hash(0), 500, false)] {
            let (mut f, _rx, mates) = public(&core, 3).await;
            let (p, q) = (mates[0].id, mates[1].id);
            let ann = NewPooledHashes {
                types: vec![0u8].into(),
                sizes: vec![size],
                hashes: vec![h],
                ..msg(0, 1)
            };
            f.on_announce(p, &ann);
            let id = f.ann.peers[&p].requests[0].id;
            f.fetch_tick(Instant::now() + TX_FETCH_TIMEOUT);
            f.on_pooled_answer(p, id, std::slice::from_ref(&raw));
            assert_eq!(f.known.contains_key(&p), kept, "{h} {size}");

            f.on_announce(q, &ann);
            let id = f.ann.peers[&q].requests[0].id;
            let honest = NewPooledHashes {
                sizes: vec![2],
                hashes: vec![own],
                ..ann
            };
            f.on_announce(mates[2].id, &honest);
            f.on_pooled_answer(q, id, std::slice::from_ref(&raw));
            let next = (!kept).then_some(&mates[2].id);
            assert_eq!(f.ann.fetching.get(&own), next, "{h} {size}");
        }
    }

    /// A full answer brings the next request at once. The answer of a peer that is set aside is not
    /// read, so it ends nothing: the other announcer is asked. An import does not use up the time to
    /// answer.
    #[tokio::test]
    async fn an_answer_that_is_not_read_does_not_end_the_fetch() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, _) = fixture(tmp.path());
        let raw = Raw(vec![0xc1, 0x07].into());
        let own = keccak256(&raw.0);
        let ann = NewPooledHashes {
            types: vec![0u8].into(),
            sizes: vec![2],
            hashes: vec![own],
            ..msg(0, 1)
        };
        for aside in [false, true] {
            let (mut f, _rx, mates) = public(&core, 2).await;
            let (p, q) = (mates[0].id, mates[1].id);
            f.on_announce(p, &ann);
            f.on_announce(p, &msg(5, 1));
            f.on_announce(q, &ann);
            f.extend_deadlines(Instant::now() - Duration::from_secs(60));
            f.fetch_tick(Instant::now() + TX_FETCH_TIMEOUT);
            assert_eq!(f.ann.fetching.get(&own), Some(&p));
            if aside {
                f.set_aside(p, "test", BAN);
            }
            let id = f.ann.peers[&p].requests[0].id;
            f.on_pooled_answer(p, id, std::slice::from_ref(&raw));
            assert_eq!(f.ann.fetching.get(&own), aside.then_some(&q));
            assert_eq!(f.ann.fetching.get(&hash(5)), (!aside).then_some(&p));
        }
    }
}
