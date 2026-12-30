#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Announce-and-fetch vote gossip (design paper v0.6, section 5.7) over real sessions: full votes
//! go to ceil(sqrt(N)) announce-and-fetch peers, announcements to the rest, sessions on other
//! versions keep the full vote, and 0xea requests are served from the body cache.

use std::time::Duration;

use alloy_primitives::{keccak256, Bytes, B256, U256};
use secp256k1::SecretKey;
use tokio::io::{duplex, DuplexStream};
use tokio::time::timeout;
use xone_net::eth::{self, codes, BftMessage, Message, Status62};
use xone_net::peers::{Config, Peers};
use xone_net::pq_vote_wire::VoteGossipMessage;
use xone_net::rlpx::{peer_id, Cap, Conn, LocalHello, PeerId};
use xone_net::NetError;
use xone_primitives::{BlockInfo, Vote};

const NET: u64 = 5551;
const T: Duration = Duration::from_secs(10);

fn genesis() -> B256 {
    B256::repeat_byte(0x42)
}

fn key(i: u8) -> SecretKey {
    SecretKey::from_secret_bytes([i; 32]).unwrap()
}

fn status(version: u64) -> Vec<u8> {
    alloy_rlp::encode(Status62 {
        version: u32::try_from(version).unwrap(),
        network_id: NET,
        td: U256::from(5),
        head: genesis(),
        genesis: genesis(),
    })
}

fn vote(round: u64) -> BftMessage {
    BftMessage::Vote(Vote {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(9),
            round,
            number: 10,
        },
        signature: vec![1; 65].into(),
        gap_number: 450,
    })
}

struct Fake {
    conn: Conn<DuplexStream>,
}

impl Fake {
    async fn recv(&mut self) -> (u64, Vec<u8>) {
        timeout(T, self.conn.recv()).await.unwrap().unwrap()
    }
    /// Next message, or `None` if nothing arrives within a short wait.
    async fn try_recv(&mut self) -> Option<(u64, Vec<u8>)> {
        timeout(Duration::from_millis(300), self.conn.recv())
            .await
            .ok()
            .and_then(Result::ok)
    }
    async fn send(&mut self, code: u64, body: &[u8]) {
        self.conn.send(code, body).await.unwrap();
    }
}

async fn join(node: &Peers, k: SecretKey, caps: Vec<Cap>) -> Fake {
    let (a, b) = duplex(64 * 1024);
    let (r, f) = tokio::join!(node.attach(a, None), async {
        let mut conn = Conn::connect(
            b,
            k,
            node.id(),
            &LocalHello {
                name: "fake".into(),
                caps,
            },
        )
        .await?;
        let v = conn.eth_version;
        conn.send(codes::STATUS, &status(v)).await?;
        let (code, _) = conn.recv().await?;
        assert_eq!(code, codes::STATUS);
        Ok::<_, NetError>(Fake { conn })
    });
    assert_eq!(r.unwrap(), peer_id(&k));
    f.unwrap()
}

fn pq_node() -> (Peers, tokio::sync::mpsc::Receiver<xone_net::peers::Event>) {
    let mut c = Config::new("xone-test", NET, genesis());
    c.versions = eth::with_pq_wire(c.versions);
    Peers::new(c, key(1))
}

#[tokio::test]
async fn votes_go_full_to_sqrt_n_af_peers_announced_to_the_rest_and_flooded_elsewhere() {
    let (node, _rx) = pq_node();
    let af = vec![Cap::eth(111), Cap::eth(110), Cap::eth(101)];
    let old = vec![Cap::eth(110), Cap::eth(101)];
    let mut afs = Vec::new();
    for i in 0..9u8 {
        afs.push(join(&node, key(10 + i), af.clone()).await);
    }
    let mut olds = Vec::new();
    for i in 0..2u8 {
        olds.push(join(&node, key(30 + i), old.clone()).await);
    }
    for i in 0..9u8 {
        assert_eq!(node.eth_version(&peer_id(&key(10 + i))), Some(111));
    }
    assert_eq!(node.eth_version(&peer_id(&key(30))), Some(110));

    let v = vote(1);
    // off: flooding to every peer
    assert!(!node.pq_announce_fetch());
    assert_eq!(node.broadcast_bft(&v), 11);
    for p in afs.iter_mut().chain(olds.iter_mut()) {
        assert_eq!(p.recv().await, (codes::VOTE, v.encode_body()));
    }

    node.set_pq_announce_fetch(true);
    let v = vote(2);
    let digest = keccak256(v.encode_body());
    assert_eq!(node.broadcast_bft(&v), 11);
    let mut full = 0;
    let mut announced = 0;
    for p in &mut afs {
        let (c, body) = p.recv().await;
        if c == codes::VOTE {
            assert_eq!(body, v.encode_body());
            full += 1;
        } else {
            assert_eq!(c, codes::VOTE_ANNOUNCE);
            match VoteGossipMessage::decode(c, &body).unwrap() {
                VoteGossipMessage::Announce {
                    code,
                    digest: d,
                    round,
                    ..
                } => {
                    assert_eq!((code, d, round), (codes::VOTE, digest, 2));
                }
                m => panic!("unexpected {m:?}"),
            }
            announced += 1;
        }
    }
    assert_eq!((full, announced), (3, 6), "ceil(sqrt(9)) = 3 full bodies");
    for p in &mut olds {
        assert_eq!(p.recv().await, (codes::VOTE, v.encode_body()));
    }
}

#[tokio::test]
async fn a_retry_goes_as_the_full_body_to_every_announce_and_fetch_peer() {
    // chain 5150, round 75870: a re-signed timeout has the bytes of the first send, so a peer that
    // got only the announcement once never fetched the same digest again
    let (node, _rx) = pq_node();
    let af = vec![Cap::eth(111), Cap::eth(110), Cap::eth(101)];
    let mut afs = Vec::new();
    for i in 0..9u8 {
        afs.push(join(&node, key(10 + i), af.clone()).await);
    }
    node.set_pq_announce_fetch(true);
    let v = vote(7);
    assert_eq!(node.broadcast_bft(&v), 9);
    for p in &mut afs {
        let _ = p.recv().await;
    }
    assert_eq!(node.resend_bft(&v), 9);
    for p in &mut afs {
        assert_eq!(
            p.recv().await,
            (codes::VOTE, v.encode_body()),
            "a retry is never an announcement"
        );
    }
}

#[tokio::test]
async fn vote_requests_are_served_from_the_cache_only_while_active() {
    let (node, _rx) = pq_node();
    let mut a = join(&node, key(10), vec![Cap::eth(111), Cap::eth(101)]).await;
    let v = vote(3);
    let digest = keccak256(v.encode_body());
    node.broadcast_bft(&v);
    assert_eq!(a.recv().await, (codes::VOTE, v.encode_body()));

    let get = VoteGossipMessage::Get { digest }.encode();
    a.send(codes::GET_VOTE, &get).await;
    assert!(a.try_recv().await.is_none(), "inactive: no answer");

    node.set_pq_announce_fetch(true);
    a.send(codes::GET_VOTE, &get).await;
    let (c, body) = a.recv().await;
    assert_eq!(c, codes::VOTE_BODY);
    assert_eq!(
        VoteGossipMessage::decode(c, &body).unwrap(),
        VoteGossipMessage::Body {
            code: codes::VOTE,
            digest,
            body: Some(Bytes::from(v.encode_body())),
        }
    );
    // unknown digest: empty answer
    let miss = keccak256(b"missing");
    a.send(
        codes::GET_VOTE,
        &VoteGossipMessage::Get { digest: miss }.encode(),
    )
    .await;
    let (c, body) = a.recv().await;
    assert_eq!(
        VoteGossipMessage::decode(c, &body).unwrap(),
        VoteGossipMessage::Body {
            code: codes::VOTE,
            digest: miss,
            body: None,
        }
    );
    // a fetched body is remembered: its later full copy is a duplicate, not relayed
    let w = vote(4);
    assert!(node.remember_bft_body(codes::VOTE, &w.encode_body()));
    assert!(!node.remember_bft_body(codes::VOTE, &w.encode_body()));
    let _: Option<PeerId> = None;
    let _: Option<Message> = None;
}

#[tokio::test]
async fn rejected_inbound_votes_are_not_cached() {
    let (node, _rx) = pq_node();
    let mut a = join(&node, key(10), vec![Cap::eth(111), Cap::eth(101)]).await;
    // a valid full vote is cached once gossip accepts it
    let v = vote(5);
    let good = v.encode_body();
    a.send(codes::VOTE, &good).await;
    // a malformed body and a body with trailing bytes are rejected and must not be cached
    let bad = vec![0xc1, 0x01];
    let mut trailing = good.clone();
    trailing.push(0x00);
    a.send(codes::VOTE, &bad).await;
    a.send(codes::TIMEOUT, &trailing).await;
    // round trip: the answer to a request is processed after the earlier messages
    node.set_pq_announce_fetch(true);
    let miss = keccak256(b"sync");
    a.send(
        codes::GET_VOTE,
        &VoteGossipMessage::Get { digest: miss }.encode(),
    )
    .await;
    let (c, _) = a.recv().await;
    assert_eq!(c, codes::VOTE_BODY);
    assert!(
        node.pq_vote_body_cached(&keccak256(&good)),
        "accepted body cached"
    );
    assert!(
        !node.pq_vote_body_cached(&keccak256(&bad)),
        "malformed body not cached"
    );
    assert!(
        !node.pq_vote_body_cached(&keccak256(&trailing)),
        "non-canonical body not cached"
    );
}

#[tokio::test]
async fn disconnect_prunes_the_vote_serving_budget() {
    let (node, _rx) = pq_node();
    let mut a = join(&node, key(10), vec![Cap::eth(111), Cap::eth(101)]).await;
    let mut b = join(&node, key(11), vec![Cap::eth(111), Cap::eth(101)]).await;
    node.set_pq_announce_fetch(true);
    let get = VoteGossipMessage::Get {
        digest: keccak256(b"x"),
    }
    .encode();
    for p in [&mut a, &mut b] {
        p.send(codes::GET_VOTE, &get).await;
        let (c, _) = p.recv().await;
        assert_eq!(c, codes::VOTE_BODY);
    }
    assert_eq!(node.pq_vote_served_peers(), 2);
    assert!(node.disconnect(
        &peer_id(&key(10)),
        xone_net::rlpx::DisconnectReason::Requested
    ));
    assert_eq!(node.pq_vote_served_peers(), 1, "disconnect prunes served");
    drop(b);
    let deadline = std::time::Instant::now() + T;
    while node.pq_vote_served_peers() != 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node.pq_vote_served_peers(), 0, "remote close prunes served");
}

#[tokio::test]
async fn a_peer_that_floods_vote_requests_gets_at_most_its_budget_and_is_dropped() {
    use xone_net::pq_vote_wire::MAX_SERVED_PER_PEER_PER_TICK;
    let (node, _rx) = pq_node();
    let mut a = join(&node, key(10), vec![Cap::eth(111), Cap::eth(101)]).await;
    node.set_pq_announce_fetch(true);
    let get = VoteGossipMessage::Get {
        digest: keccak256(b"flood"),
    }
    .encode();
    // one logical tick: the budget is answered, the rest scores until the session ends
    let mut sent = 0;
    for _ in 0..200 {
        if a.conn.send(codes::GET_VOTE, &get).await.is_err() {
            break;
        }
        sent += 1;
    }
    let mut answered = 0;
    while let Some((c, _)) = a.try_recv().await {
        assert_eq!(c, codes::VOTE_BODY);
        answered += 1;
    }
    assert!(sent > MAX_SERVED_PER_PEER_PER_TICK);
    assert_eq!(answered, MAX_SERVED_PER_PEER_PER_TICK);
    let deadline = std::time::Instant::now() + T;
    while node.eth_version(&peer_id(&key(10))).is_some() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        node.eth_version(&peer_id(&key(10))),
        None,
        "flooder dropped"
    );
}

fn announced_votes(node: &Peers, n: usize) -> Vec<B256> {
    (0..n)
        .map(|r| {
            let body = vote(u64::try_from(r).unwrap()).encode_body();
            assert!(node.remember_bft_body(codes::VOTE, &body));
            keccak256(body)
        })
        .collect()
}

async fn fetch_all(a: &mut Fake, digests: &[B256]) -> Vec<Option<Bytes>> {
    let mut bodies = Vec::new();
    for d in digests {
        a.send(
            codes::GET_VOTE,
            &VoteGossipMessage::Get { digest: *d }.encode(),
        )
        .await;
        let (c, raw) = a.recv().await;
        match VoteGossipMessage::decode(c, &raw).unwrap() {
            VoteGossipMessage::Body { digest, body, .. } => {
                assert_eq!(digest, *d);
                bodies.push(body);
            }
            m => panic!("unexpected {m:?}"),
        }
    }
    bodies
}

/// One vote and one timeout from each of 108 masternodes in one tick are all served.
/// More different votes get the empty answer, which sends the peer to another announcer without a
/// score for either side. The next tick serves them.
#[tokio::test]
async fn an_honest_peer_that_fetches_a_committee_burst_in_one_tick_stays_connected() {
    let (node, _rx) = pq_node();
    let mut a = join(&node, key(10), vec![Cap::eth(111), Cap::eth(101)]).await;
    node.set_pq_announce_fetch(true);
    let digests = announced_votes(&node, 400);
    let bodies = fetch_all(&mut a, &digests).await;
    for (d, b) in digests[..216].iter().zip(&bodies) {
        assert_eq!(b.as_ref().map(keccak256), Some(*d), "a committee burst");
    }
    assert!(bodies[216..].iter().all(Option::is_none), "served bytes");
    assert_eq!(node.eth_version(&peer_id(&key(10))), Some(111));
    node.pq_vote_tick();
    let later = fetch_all(&mut a, &digests[216..]).await;
    assert!(later.iter().all(Option::is_some));
    assert_eq!(node.eth_version(&peer_id(&key(10))), Some(111));
}

/// Different digests we never announced, and bodies already sent in an earlier tick, are both a
/// flood: each stays on the 32 allowance.
#[tokio::test]
async fn a_flood_of_unknown_or_repeated_digests_is_dropped() {
    for repeat in [false, true] {
        let (node, _rx) = pq_node();
        let mut a = join(&node, key(10), vec![Cap::eth(111), Cap::eth(101)]).await;
        node.set_pq_announce_fetch(true);
        let held = announced_votes(&node, 10);
        fetch_all(&mut a, &held).await;
        node.pq_vote_tick();
        for i in 0..200usize {
            let digest = if repeat {
                held[i % held.len()]
            } else {
                keccak256(i.to_be_bytes())
            };
            let get = VoteGossipMessage::Get { digest }.encode();
            if a.conn.send(codes::GET_VOTE, &get).await.is_err() {
                break;
            }
        }
        let mut answered = 0;
        while a.try_recv().await.is_some() {
            answered += 1;
        }
        assert_eq!(
            answered,
            xone_net::pq_vote_wire::MAX_SERVED_PER_PEER_PER_TICK
        );
        let deadline = std::time::Instant::now() + T;
        while node.eth_version(&peer_id(&key(10))).is_some() && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            node.eth_version(&peer_id(&key(10))),
            None,
            "repeat: {repeat}"
        );
    }
}

#[tokio::test]
async fn a_relayed_vote_never_goes_back_to_a_peer_that_announced_it() {
    let (node, _rx) = pq_node();
    let caps = vec![Cap::eth(111), Cap::eth(101)];
    let mut a = join(&node, key(10), caps.clone()).await;
    let mut b = join(&node, key(11), caps.clone()).await;
    let mut c = join(&node, key(12), caps).await;
    node.set_pq_announce_fetch(true);
    let v = vote(6);
    let body = v.encode_body();
    // a announces it; a request from a afterwards is a round trip that orders the two
    let ann = xone_net::pq_vote_wire::announcement_of(codes::VOTE, &body).unwrap();
    a.send(codes::VOTE_ANNOUNCE, &ann.encode()).await;
    a.send(
        codes::GET_VOTE,
        &VoteGossipMessage::Get {
            digest: keccak256(b"sync"),
        }
        .encode(),
    )
    .await;
    assert_eq!(a.recv().await.0, codes::VOTE_BODY);
    // fetched from b and verified: relayed to c only
    assert!(node.remember_bft_body(codes::VOTE, &body));
    assert_eq!(node.relay_bft(&v, &peer_id(&key(11))), 1);
    assert_eq!(c.recv().await, (codes::VOTE, body));
    assert!(a.try_recv().await.is_none(), "not back to the announcer");
    assert!(b.try_recv().await.is_none(), "not back to the sender");
}

#[test]
fn a_burst_from_one_announcer_is_fetched_whole() {
    use xone_net::pq_vote_fetch::{AnnounceOutcome, PayloadOutcome, VoteAnnouncement, VoteFetch};
    let bodies: Vec<Vec<u8>> = (0..108u64).map(|r| vote(r).encode_body()).collect();
    let mut g = VoteFetch::new();
    let mut open = Vec::new();
    for b in &bodies {
        let a = VoteAnnouncement {
            round: 1,
            block_hash: B256::ZERO,
            signer: alloy_primitives::Address::ZERO,
            scheme_id: 1,
            digest: keccak256(b),
        };
        if let AnnounceOutcome::Fetch(f) = g.on_announce(1, a, 0) {
            open.push(f.digest);
        }
    }
    let mut got = 0;
    for tick in 0..20 {
        assert!(open.len() <= 8 && g.inflight_len() <= 8);
        for d in std::mem::take(&mut open) {
            let b = bodies.iter().find(|b| keccak256(b) == d).unwrap();
            if let PayloadOutcome::Accepted { .. } = g.on_payload(1, d, b, tick) {
                got += 1;
            }
        }
        for (_, o) in g.on_tick(tick) {
            if let PayloadOutcome::Retry(f) = o {
                open.push(f.digest);
            }
        }
    }
    assert_eq!(got, bodies.len(), "votes fetched of those announced");
}

fn timeout_msg(round: u64) -> BftMessage {
    BftMessage::Timeout(xone_primitives::Timeout {
        round,
        signature: vec![1; 65].into(),
        gap_number: 450,
    })
}

#[tokio::test]
async fn a_burst_over_the_serving_budget_of_one_peer_is_fetched_whole_over_a_session() {
    use xone_net::peers::Event;
    use xone_net::pq_gossip::PqGossip;
    use xone_net::pq_vote_wire::{announcement_of, max_new_bodies_per_peer_per_tick};
    let (node, mut events) = pq_node();
    let mut c = Config::new("xone-server", NET, genesis());
    c.versions = eth::with_pq_wire(c.versions);
    let (server, _server_events) = Peers::new(c, key(2));
    let (x, y) = duplex(1 << 20);
    let (r, s) = tokio::join!(node.attach(x, None), server.attach(y, Some(node.id())));
    let (from, to) = (r.unwrap(), s.unwrap());
    node.set_pq_announce_fetch(true);
    server.set_pq_announce_fetch(true);
    let mut g = PqGossip::new();
    g.set_active(true);
    g.on_connected(from, node.eth_version(&from).unwrap());

    let burst: Vec<BftMessage> = (0..112)
        .map(vote)
        .chain((0..112).map(timeout_msg))
        .collect();
    let mut announced = Vec::new();
    for m in &burst {
        let body = m.encode_body();
        assert!(server.remember_bft_body(m.code(), &body));
        let msg = Message::Opaque {
            code: codes::VOTE_ANNOUNCE,
            item: eth::Raw(announcement_of(m.code(), &body).unwrap().encode().into()),
        };
        server.send(&to, msg).unwrap();
        loop {
            let ev = timeout(T, events.recv()).await.unwrap().unwrap();
            if let Event::Message {
                msg: Message::Opaque { code, item },
                ..
            } = ev
            {
                announced.push((code, item));
                break;
            }
        }
    }

    let send = |frames: Vec<(PeerId, u64, Vec<u8>)>| {
        for (p, code, body) in frames {
            let item = eth::Raw(body.into());
            node.send(&p, Message::Opaque { code, item }).unwrap();
        }
    };
    for (code, item) in announced {
        send(g.on_vote_gossip(&from, code, &item.0).0);
    }
    let mut got = std::collections::BTreeSet::new();
    let mut empty = 0;
    let mut ticks = 0;
    while g.votes().inflight_len() + g.votes().queued_len() > 0 {
        ticks += 1;
        assert!(ticks < 10, "the burst does not finish");
        while g.votes().inflight_len() > 0 {
            assert!(g.votes().inflight_len() <= 8);
            let ev = timeout(T, events.recv()).await.unwrap().unwrap();
            let Event::Message {
                msg: Message::Opaque { code, item },
                ..
            } = ev
            else {
                panic!("the session ended: {ev:?}");
            };
            let (frames, body, bad) = g.on_vote_gossip(&from, code, &item.0);
            assert_eq!(bad, None);
            send(frames);
            if let Some((code, body)) = body {
                assert!(node.remember_bft_body(code, &body));
                got.insert(body);
            } else {
                empty += 1;
            }
        }
        assert!(got.len() >= max_new_bodies_per_peer_per_tick());
        g.on_tick();
        let (frames, slow) = g.on_vote_tick();
        assert!(slow.is_empty());
        server.pq_vote_tick();
        send(frames);
    }
    let want: std::collections::BTreeSet<_> = burst.iter().map(BftMessage::encode_body).collect();
    assert_eq!((got.len(), empty), (224, 8));
    assert_eq!(got, want);
    assert_eq!(server.eth_version(&to), Some(111));
}
