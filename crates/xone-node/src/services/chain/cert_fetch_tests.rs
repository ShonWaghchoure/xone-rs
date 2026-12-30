#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::pooled_answer_tests::{v06_hybrid_sig, v06_test_follower};
use super::v06_peer_sidecar_tests::{fx, fx_of, Fx};
use super::*;
use alloy_primitives::{Bytes, U256};
use tokio::io::DuplexStream;
use xone_net::eth::codes;
use xone_net::pq_sidecar::{
    CertByHashMsg, CertKind, GetCertByHash, CERT_FETCH_TIMEOUT_TICKS, CERT_REQ_MAGIC,
    MAX_INFLIGHT_CERT_FETCHES,
};
use xone_primitives::{BlockInfo, Domain, QuorumCert, SyncInfo, SyncInfoRef, TimeoutCert};

type Raw = xone_net::rlpx::Conn<DuplexStream>;

fn secret(b: u8) -> secp256k1::SecretKey {
    secp256k1::SecretKey::from_secret_bytes([b; 32]).unwrap()
}

struct Net {
    f: Fx,
    node: Follower,
    events: Receiver<Event>,
    bft_rx: std::sync::mpsc::Receiver<(PeerId, BftMessage)>,
}

impl Net {
    fn peers(f: &Fx, name: &str, key: u8) -> (Peers, Receiver<Event>) {
        let mut c = xone_net::peers::Config::new(name, f.core.spec.chain_id, f.core.genesis);
        c.versions = xone_net::eth::with_pq_wire(c.versions);
        let (p, ev) = Peers::new(c, secret(key));
        p.set_pq_v06_sync_info(true);
        (p, ev)
    }

    fn new() -> Self {
        Self::on(fx())
    }

    fn on(f: Fx) -> Self {
        let mut node = v06_test_follower(f.core.clone());
        let (ours, events) = Self::peers(&f, "node", 0x41);
        node.peers = ours;
        let (bft_tx, bft_rx) = std::sync::mpsc::sync_channel(32);
        node.bft = Some(BftIntake::spawn(bft_tx));
        Self {
            f,
            node,
            events,
            bft_rx,
        }
    }

    async fn honest(&self, key: u8) -> (Peers, Receiver<Event>) {
        let (honest, ev) = Self::peers(&self.f, "honest", key);
        let (a, b) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(
            self.node.peers.attach(a, None),
            honest.attach(b, Some(self.node.peers.id()))
        );
        x.unwrap();
        y.unwrap();
        (honest, ev)
    }

    async fn raw(&self, key: u8) -> (Raw, PeerId) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (id, conn) = tokio::join!(self.node.peers.attach(a, None), async {
            let hello = xone_net::rlpx::LocalHello {
                name: "raw".into(),
                caps: vec![xone_net::rlpx::Cap::eth(111)],
            };
            let mut conn =
                xone_net::rlpx::Conn::connect(b, secret(key), self.node.peers.id(), &hello)
                    .await
                    .unwrap();
            let status = alloy_rlp::encode(xone_net::eth::Status62 {
                version: u32::try_from(conn.eth_version).unwrap(),
                network_id: self.f.core.spec.chain_id,
                td: U256::from(1),
                head: self.f.core.genesis,
                genesis: self.f.core.genesis,
            });
            conn.send(codes::STATUS, &status).await.unwrap();
            assert_eq!(conn.recv().await.unwrap().0, codes::STATUS);
            conn
        });
        (conn, id.unwrap())
    }

    async fn pump(&mut self) {
        let quiet = Duration::from_millis(250);
        while let Ok(Some(ev)) = tokio::time::timeout(quiet, self.events.recv()).await {
            if matches!(ev, Event::Message { .. } | Event::Disconnected { .. }) {
                self.node.on_event(ev).await;
            }
        }
    }

    fn tick(&mut self) {
        for (kind, hash) in self.node.peers.pq_cert_fetch_tick() {
            self.node.pq_sync_refs.retain(|(_, r)| match kind {
                CertKind::Qc => r.highest_qc_hash != hash,
                CertKind::Tc => r.highest_tc_hash != hash,
            });
        }
    }

    fn sync(&self, round: u64) -> BftMessage {
        let payload = xone_consensus::v2::cert::timeout_payload(round, 0);
        let signatures = [(&self.f.k0, &self.f.p0), (&self.f.k1, &self.f.p1)]
            .iter()
            .map(|(k, p)| {
                let (ec, pq) = v06_hybrid_sig(&self.f.core.spec, k, p, Domain::TimeoutV2, &payload);
                Bytes::from([ec.as_ref(), pq.as_ref()].concat())
            })
            .collect();
        BftMessage::SyncInfo(SyncInfo {
            highest_quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::ZERO,
                    round: 0,
                    number: 0,
                },
                signatures: Vec::new(),
                gap_number: 0,
            },
            highest_timeout_cert: TimeoutCert {
                round,
                signatures,
                gap_number: 0,
            },
        })
    }

    fn got(&self, round: u64) -> bool {
        for _ in 0..40 {
            while let Ok((_, m)) = self.bft_rx.try_recv() {
                if matches!(m, BftMessage::SyncInfo(ref s) if s.highest_timeout_cert.round == round)
                {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }
}

fn sync_ref(m: &BftMessage) -> SyncInfoRef {
    let BftMessage::SyncInfo(s) = m else {
        panic!("not a SyncInfo")
    };
    SyncInfoRef {
        highest_qc_round: s.highest_quorum_cert.proposed_block_info.round,
        highest_qc_hash: xone_primitives::quorum_cert_hash(&s.highest_quorum_cert),
        highest_tc_round: s.highest_timeout_cert.round,
        highest_tc_hash: xone_primitives::timeout_cert_hash(&s.highest_timeout_cert),
    }
}

fn made_up(peer: u8, i: u16) -> SyncInfoRef {
    let hash = |kind: u8| {
        let [a, b] = i.to_be_bytes();
        alloy_primitives::keccak256([kind, peer, a, b])
    };
    SyncInfoRef {
        highest_qc_round: 1_000 + u64::from(i),
        highest_qc_hash: hash(0),
        highest_tc_round: 1_000 + u64::from(i),
        highest_tc_hash: hash(1),
    }
}

async fn send_ref(conn: &mut Raw, r: SyncInfoRef) {
    conn.send(codes::SYNC_INFO, &alloy_rlp::encode(r))
        .await
        .unwrap();
}

async fn flood(conn: &mut Raw, peer: u8, from: u16, n: u16) {
    for i in from..from + n {
        send_ref(conn, made_up(peer, i)).await;
    }
}

const FILL: u16 = 16;

#[tokio::test]
async fn an_honest_sync_info_ref_is_fetched_while_another_peer_floods() {
    assert_eq!(usize::from(FILL) * 2, MAX_INFLIGHT_CERT_FETCHES);
    for attack in [false, true] {
        let mut n = Net::new();
        let (honest, _ev) = n.honest(0x42).await;
        let (mut attacker, _) = n.raw(0x43).await;
        if attack {
            flood(&mut attacker, 0x43, 0, FILL).await;
            n.pump().await;
        }
        assert_eq!(honest.resend_bft(&n.sync(5)), 1);
        n.pump().await;
        assert!(n.got(5), "the honest TC never arrived, attack={attack}");
    }
}

#[tokio::test]
async fn an_honest_sync_info_ref_is_fetched_after_the_flooder_refills_expired_slots() {
    let mut n = Net::new();
    let (honest, _ev) = n.honest(0x42).await;
    let (mut attacker, _) = n.raw(0x43).await;
    for turn in 0..3 {
        flood(&mut attacker, 0x43, turn * FILL, FILL).await;
        n.pump().await;
        for _ in 0..CERT_FETCH_TIMEOUT_TICKS {
            n.tick();
        }
    }
    flood(&mut attacker, 0x43, 3 * FILL, FILL).await;
    n.pump().await;
    assert_eq!(honest.resend_bft(&n.sync(5)), 1);
    n.pump().await;
    assert!(n.got(5), "the honest TC never arrived after the refill");
}

#[tokio::test]
async fn an_honest_sync_info_ref_is_fetched_while_eight_sessions_flood() {
    let mut n = Net::new();
    let (honest, _ev) = n.honest(0x42).await;
    let mut hostile = Vec::new();
    for key in 0x50..0x58 {
        hostile.push((key, n.raw(key).await.0));
    }
    for (key, conn) in &mut hostile {
        flood(conn, *key, 0, FILL).await;
    }
    n.pump().await;
    assert_eq!(honest.resend_bft(&n.sync(5)), 1);
    n.pump().await;
    let mut ticks = 0;
    while !n.got(5) {
        assert!(ticks < CERT_FETCH_TIMEOUT_TICKS, "honest peer starved");
        ticks += 1;
        for (key, conn) in &mut hostile {
            flood(conn, *key, u16::try_from(ticks).unwrap() * FILL, FILL).await;
        }
        n.pump().await;
        n.tick();
        n.pump().await;
        assert!(n.node.peers.pq_cert_inflight_len() <= MAX_INFLIGHT_CERT_FETCHES);
    }
}

#[tokio::test]
async fn a_second_peer_naming_the_same_certificate_is_asked_when_the_first_is_silent() {
    let mut n = Net::new();
    let (honest, _ev) = n.honest(0x42).await;
    let (mut attacker, _) = n.raw(0x43).await;
    let sync = n.sync(5);
    send_ref(&mut attacker, sync_ref(&sync)).await;
    n.pump().await;
    let before = n.node.peers.pq_cert_inflight_len();
    assert_eq!(honest.resend_bft(&sync), 1);
    n.pump().await;
    assert_eq!(n.node.peers.pq_cert_inflight_len(), before);
    assert!(!n.got(5));
    for _ in 0..CERT_FETCH_TIMEOUT_TICKS {
        n.tick();
    }
    n.pump().await;
    assert!(n.got(5), "the second peer was never asked");
}

#[tokio::test]
async fn a_second_peer_is_asked_when_the_first_named_a_certificate_it_does_not_hold() {
    let mut n = Net::new();
    let (honest, _ev) = n.honest(0x42).await;
    let (mut attacker, _) = n.raw(0x43).await;
    let sync = n.sync(5);
    send_ref(&mut attacker, sync_ref(&sync)).await;
    n.pump().await;
    while n.node.peers.pq_cert_inflight_len() > 0 {
        let (code, body) = attacker.recv().await.unwrap();
        if code == codes::GET_SIDECAR {
            let req = GetCertByHash::decode(&body).unwrap();
            let none = CertByHashMsg {
                request_id: req.request_id,
                kind: req.kind,
                cert_hash: req.cert_hash,
                payload: None,
            };
            let raw = none.encode().unwrap();
            attacker.send(codes::SIDECAR_RESERVED, &raw).await.unwrap();
            n.pump().await;
        }
    }
    assert_eq!(honest.resend_bft(&sync), 1);
    n.pump().await;
    assert!(n.got(5), "the copy of the second peer was dropped");
}

#[test]
fn pending_references_are_shared_between_peers() {
    let id = |i: u8| PeerId::repeat_byte(i);
    let mut refs = VecDeque::new();
    keep_sync_ref(&mut refs, id(200), made_up(200, 0));
    for i in 0..100 {
        for peer in 1..=20 {
            keep_sync_ref(&mut refs, id(peer), made_up(peer, i));
            assert!(refs.len() <= MAX_SYNC_REFS);
        }
    }
    assert!(refs.contains(&(id(200), made_up(200, 0))));
    for peer in 1..=20 {
        let held = refs.iter().filter(|(p, _)| *p == id(peer)).count();
        assert!((1..=MAX_SYNC_REFS_PER_PEER).contains(&held));
        assert!(refs.contains(&(id(peer), made_up(peer, 99))));
    }
    let before = refs.len();
    keep_sync_ref(&mut refs, id(200), made_up(200, 0));
    assert_eq!(refs.len(), before);

    let mut one = VecDeque::new();
    for i in 0..10 {
        keep_sync_ref(&mut one, id(1), made_up(1, i));
    }
    keep_sync_ref(&mut one, id(1), made_up(1, 9));
    assert_eq!(one, [6, 7, 8, 9].map(|i| (id(1), made_up(1, i))));
}

#[tokio::test]
async fn references_of_a_peer_that_left_go_unless_another_peer_is_asked() {
    let mut n = Net::new();
    let (first, first_id) = n.raw(0x43).await;
    let (mut second, _) = n.raw(0x44).await;
    let mut first = first;
    send_ref(&mut first, made_up(1, 0)).await;
    send_ref(&mut first, made_up(1, 1)).await;
    n.pump().await;
    send_ref(&mut second, made_up(1, 1)).await;
    n.pump().await;
    assert_eq!(n.node.pq_sync_refs.len(), 2);
    drop(first);
    n.pump().await;
    assert_eq!(n.node.pq_sync_refs, [(first_id, made_up(1, 1))]);
}

#[tokio::test]
async fn a_flood_of_references_does_not_remove_the_pending_one_of_another_peer() {
    let mut n = Net::new();
    let (mut slow, slow_id) = n.raw(0x42).await;
    let r = sync_ref(&n.sync(5));
    send_ref(&mut slow, r).await;
    n.pump().await;
    let mut hostile = Vec::new();
    for key in 0x50..0x54 {
        hostile.push((key, n.raw(key).await.0));
    }
    for (key, conn) in &mut hostile {
        flood(conn, *key, 0, 70).await;
    }
    n.pump().await;
    assert!(
        n.node.pq_sync_refs.contains(&(slow_id, r)),
        "the pending reference was removed by another peer's flood"
    );
    assert!(n.node.pq_sync_refs.len() <= 64);
    let (code, body) = slow.recv().await.unwrap();
    assert!(code == codes::GET_SIDECAR && body.starts_with(CERT_REQ_MAGIC));
    GetCertByHash::decode(&body).unwrap();
}

#[tokio::test]
async fn a_node_without_the_tc_push_gets_a_73_signature_tc_by_reference_and_leaves_the_round() {
    use crate::services::producer::HistChain;
    use xone_consensus::v2::bft::{Bft, Config as BftConfig, Event as BftEvent};
    use xone_consensus::v2::cert::{timeout_payload, vote_payload, Secp};
    use xone_consensus::v2::safety::SafetyRecord;

    let mut n = Net::on(fx_of(106, |_| {}));
    let round = 5;
    let genesis = BlockInfo {
        hash: n.f.core.genesis,
        round: 0,
        number: 0,
    };
    let sign = |domain, payload: Vec<u8>| -> Vec<Bytes> {
        n.f.more
            .iter()
            .take(73)
            .map(|(k, p)| {
                let (ec, pq) = v06_hybrid_sig(&n.f.core.spec, k, p, domain, &payload);
                Bytes::from([ec.as_ref(), pq.as_ref()].concat())
            })
            .collect()
    };
    let tc = TimeoutCert {
        round,
        signatures: sign(Domain::TimeoutV2, timeout_payload(round, 0)),
        gap_number: 0,
    };
    let qc = QuorumCert {
        signatures: sign(Domain::VoteV2, vote_payload(&genesis, 0)),
        proposed_block_info: genesis,
        gap_number: 0,
    };
    let sync = BftMessage::SyncInfo(SyncInfo {
        highest_quorum_cert: qc,
        highest_timeout_cert: tc.clone(),
    });

    let (honest, _ev) = n.honest(0x42).await;
    let pushed = {
        let h = n.f.core.hist.read();
        crate::services::pq_gossip::send_tc_sidecar_v111(&honest, &n.f.core.spec, &h, &tc)
    };
    assert_eq!(pushed, 0, "a TC over one frame is not pushed");
    assert_eq!(honest.resend_bft(&sync), 1);
    n.pump().await;
    let got = {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok((_, m)) = n.bft_rx.try_recv() {
                break m;
            }
            assert!(Instant::now() < until, "the TC never reached the engine");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    assert_eq!(got, sync);

    let h = n.f.core.hist.read();
    let side = HashMap::new();
    let chain = HistChain::with_v06(&h, &side, Some(&n.f.core.hist), &n.f.core);
    let cfg = BftConfig {
        v2: n.f.core.spec.xdpos.v2.clone().unwrap(),
        gap: n.f.core.spec.xdpos.gap,
        me: None,
    };
    let mut bft = Bft::new(cfg, Secp, SafetyRecord::new(Address::ZERO)).unwrap();
    let durable = xone_primitives::Durability::Durable;
    let _ = bft.step(&chain, durable, BftEvent::Synced);
    assert_eq!(bft.round(), 1);
    let BftMessage::SyncInfo(info) = got else {
        panic!("not a SyncInfo")
    };
    let _ = bft.step(&chain, durable, BftEvent::SyncInfo(info, Some(1)));
    assert_eq!(bft.round(), round + 1, "the node stays in the old round");
}

#[test]
fn fetched_certificates_are_bounded_in_bytes() {
    let mut node = v06_test_follower(fx().core);
    let one = Bytes::from(vec![1; 1024 * 1024]);
    for i in 1..=40 {
        node.pq_remember_fetched_cert((CertKind::Tc, B256::repeat_byte(i)), one.clone());
    }
    let held: usize = node.pq_fetched_certs.values().map(|b| b.len()).sum();
    assert_eq!(held, xone_net::pq_sidecar::MAX_CERT_CACHE_BYTES);
    assert_eq!(
        node.pq_fetched_cert_order.len(),
        node.pq_fetched_certs.len()
    );
    assert!(!node
        .pq_fetched_certs
        .contains_key(&(CertKind::Tc, B256::repeat_byte(1))));
}
