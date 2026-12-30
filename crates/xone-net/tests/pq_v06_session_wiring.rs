#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Live v111 peer-session integration tests for WP v0.6 work:
//! - 0xec sidecar availability request/response, timeout fallback, withhold, 8-offence DoS disconnect,
//!   and per-peer state cleanup on disconnect.
//! - Ephemeral TC sidecar (XONETC06) delivery without caching, and fail-closed rejection.
//! - Hash-referenced SyncInfoRef over 0xe2 with on-demand GetCertByHash (0xec) / CertByHashMsg (0xe5).
//! - Priority-separated outbound write queues so 512 KiB 0xe8 epoch proofs shed on overflow and never
//!   block BFT consensus frames.

use std::time::Duration;

use alloy_primitives::{Bytes, B256, U256};
use alloy_rlp::Decodable;
use secp256k1::SecretKey;
use tokio::io::{duplex, DuplexStream};
use tokio::time::timeout;
use xone_net::eth::{self, codes, BftMessage, Message, Status62};
use xone_net::peers::{Config, Event, Peers, HIGH_PRIORITY_BURST_LIMIT, LOW_QUEUE};
use xone_net::pq_epoch_proof::{EPOCH_PROOF, GET_EPOCH_PROOF, NEW_EPOCH_PROOF};
use xone_net::pq_sidecar::{
    CertByHashMsg, CertKind, GetCertByHash, SidecarChunk, TcSidecarPayload, CERT_CHUNK_MAGIC,
    CERT_REQ_MAGIC, CERT_RESP_MAGIC, MAX_CERT_CACHE_BYTES, TC_SIDECAR_MAGIC,
};
use xone_net::pq_sidecar_avail::{
    SidecarCheck, SidecarRequest, MAX_SIDECAR_AVAIL_OFFENCES, SIDECAR_AVAILABILITY_TIMEOUT_TICKS,
    SIDECAR_FETCH_TIMEOUT_TICKS,
};
use xone_net::rlpx::{peer_id, Cap, Conn, LocalHello};
use xone_net::NetError;
use xone_primitives::{
    compute_tc_sigs_root, encode_signer_bitmap, quorum_cert_hash, timeout_cert_hash, BlockInfo,
    QuorumCert, SyncInfo, SyncInfoRef, Timeout, TimeoutCert, Vote,
};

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

fn v111_caps() -> Vec<Cap> {
    vec![Cap::eth(111), Cap::eth(110), Cap::eth(101)]
}

struct Fake {
    conn: Conn<DuplexStream>,
}

impl Fake {
    async fn recv(&mut self) -> (u64, Vec<u8>) {
        timeout(T, self.conn.recv()).await.unwrap().unwrap()
    }
    async fn send(&mut self, code: u64, body: &[u8]) {
        self.conn.send(code, body).await.unwrap();
    }
}

async fn join(node: &Peers, k: SecretKey) -> Fake {
    let (a, b) = duplex(1024 * 1024);
    let (r, f) = tokio::join!(node.attach(a, None), async {
        let mut conn = Conn::connect(
            b,
            k,
            node.id(),
            &LocalHello {
                name: "fake".into(),
                caps: v111_caps(),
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

fn pq_node() -> (Peers, tokio::sync::mpsc::Receiver<Event>) {
    let mut c = Config::new("xone-test", NET, genesis());
    c.versions = eth::with_pq_wire(c.versions);
    Peers::new(c, key(1))
}

#[tokio::test]
async fn sidecar_0xec_request_fallback_withhold_dos_disconnect_and_cleanup() {
    let (node, mut ev_rx) = pq_node();
    let k1 = key(10);
    let k2 = key(11);
    let k3 = key(12);
    let p1 = peer_id(&k1);
    let p2 = peer_id(&k2);
    let mut f1 = join(&node, k1).await;
    let mut f2 = join(&node, k2).await;
    let _f3 = join(&node, k3).await;

    // 1. Serving cached sidecar over 0xec -> responds with 0xe5 chunk frames.
    let block_a = B256::repeat_byte(0xa1);
    let payload = Bytes::from(vec![0x5a; 4096]);
    node.cache_pq_sidecar(7, block_a, 6, payload.clone());
    assert!(node.pq_sidecar_cached(7, block_a));
    f1.send(
        codes::GET_SIDECAR,
        &SidecarRequest::new(7, block_a).encode(),
    )
    .await;
    let (code, frame) = f1.recv().await;
    assert_eq!(code, codes::SIDECAR_RESERVED);
    let chunk = SidecarChunk::decode(&frame).unwrap();
    assert_eq!(
        (chunk.epoch, chunk.block_hash, chunk.payload),
        (7, block_a, payload)
    );

    // 2. Missing sidecar triggers 0xec request to proposer, timeout fallback to next peer, and withhold.
    let block_b = B256::repeat_byte(0xb2);
    let out = node.on_pq_v06_block(7, block_b, &p1, true, None);
    assert_eq!(out.send.len(), 1);
    let (c, req_body) = f1.recv().await;
    assert_eq!(c, codes::GET_SIDECAR);
    assert_eq!(
        SidecarRequest::decode(&req_body).unwrap(),
        SidecarRequest::new(7, block_b)
    );

    // Advance SIDECAR_FETCH_TIMEOUT_TICKS -> fallback 0xec request goes to another peer.
    let mut fallback_sent = 0usize;
    let mut withheld_seen = false;
    for _ in 0..SIDECAR_AVAILABILITY_TIMEOUT_TICKS {
        let tick_out = node.pq_sidecar_tick();
        fallback_sent += tick_out.send.len();
        if tick_out.withheld.contains(&block_b) {
            withheld_seen = true;
        }
    }
    assert!(
        fallback_sent >= 1,
        "expected fallback 0xec request after {SIDECAR_FETCH_TIMEOUT_TICKS} ticks"
    );
    assert!(
        withheld_seen,
        "expected withheld report after {SIDECAR_AVAILABILITY_TIMEOUT_TICKS} ticks"
    );
    let complete = node.on_pq_sidecar_complete(block_b, SidecarCheck::Valid, Some(&p2));
    assert_eq!(complete.available, vec![block_b]);
    assert_eq!(node.pq_sidecar_pending_len(), 0);

    // 3. 8 malformed 0xec requests disconnect the offending peer and prune its per-peer state.
    for _ in 0..MAX_SIDECAR_AVAIL_OFFENCES {
        let _ = f2.conn.send(codes::GET_SIDECAR, &[0xc0]).await;
    }
    timeout(T, async {
        loop {
            if let Some(Event::Disconnected { peer, .. }) = ev_rx.recv().await {
                if peer == p2 {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    // Disconnect cleanup pruned p2 from offences/served/disconnected maps.
    drop(f1);
    drop(_f3);
    timeout(T, async {
        while !node.peer_ids().is_empty() {
            let _ = ev_rx.recv().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(node.pq_sidecar_avail_peers(), (0, 0, 0));
}

#[tokio::test]
async fn ephemeral_tc_sidecar_and_sync_info_ref_cert_fetch_over_v111_session() {
    let (node, mut ev_rx) = pq_node();
    let k1 = key(20);
    let p1 = peer_id(&k1);
    let mut f1 = join(&node, k1).await;

    // 1. Valid ephemeral TC sidecar (XONETC06) on 0xe5 is forwarded to app and never cached.
    let slots: Vec<usize> = (0..4).collect();
    let bitmap = encode_signer_bitmap(&slots).unwrap();
    let tc_sigs: Vec<Bytes> = (0..4u8).map(|i| Bytes::from(vec![i + 1; 64])).collect();
    let tc_hash = compute_tc_sigs_root(15, 450, &tc_sigs);
    let tc = TcSidecarPayload {
        round: 15,
        gap_number: 450,
        tc_hash,
        signer_bitmap: bitmap,
        tc_sigs,
    };
    let wire_tc = tc.encode().unwrap();
    assert!(wire_tc.starts_with(TC_SIDECAR_MAGIC));
    f1.send(codes::SIDECAR_RESERVED, &wire_tc).await;
    timeout(T, async {
        loop {
            if let Some(Event::Message {
                peer,
                msg: Message::Opaque { code, item },
                ..
            }) = ev_rx.recv().await
            {
                if peer == p1 && code == codes::SIDECAR_RESERVED {
                    assert_eq!(item.0.as_ref(), wire_tc.as_ref());
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    assert!(!node.pq_sidecar_cached(0, tc_hash));

    // 2. SyncInfoRef broadcast on 0xe2 is compact (~70 B) and round-trips over v111.
    let qc = QuorumCert {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(0x33),
            round: 22,
            number: 900,
        },
        signatures: vec![Bytes::from(vec![0x77; 65]); 4],
        gap_number: 450,
    };
    let qc_hash = quorum_cert_hash(&qc);
    let qc_bytes = Bytes::from(alloy_rlp::encode(&qc));
    let info = SyncInfoRef {
        highest_qc_round: 22,
        highest_qc_hash: qc_hash,
        highest_tc_round: 15,
        highest_tc_hash: tc_hash,
    };
    assert_eq!(node.broadcast_sync_info_ref(&info), 1);
    let (code, body) = f1.recv().await;
    assert_eq!(code, codes::SYNC_INFO);
    assert!(
        body.len() <= 80,
        "SyncInfoRef must stay compact, got {}",
        body.len()
    );
    assert_eq!(SyncInfoRef::decode(&mut body.as_slice()).unwrap(), info);

    // 3. On-demand GetCertByHash (0xec) -> CertByHashMsg (0xe5) verified by CertRefFetcher.
    assert!(node
        .request_missing_cert(&p1, CertKind::Qc, qc_hash)
        .unwrap());
    // Duplicate in-flight fetch is deduplicated.
    assert!(!node
        .request_missing_cert(&p1, CertKind::Qc, qc_hash)
        .unwrap());
    assert_eq!(node.pq_cert_inflight_len(), 1);

    let (req_code, req_body) = f1.recv().await;
    assert_eq!(req_code, codes::GET_SIDECAR);
    assert!(req_body.starts_with(CERT_REQ_MAGIC));
    let req = GetCertByHash::decode(&req_body).unwrap();
    assert_eq!((req.kind, req.cert_hash), (CertKind::Qc, qc_hash));

    let resp = CertByHashMsg {
        request_id: req.request_id,
        kind: CertKind::Qc,
        cert_hash: qc_hash,
        payload: Some(qc_bytes.clone()),
    };
    let resp_wire = resp.encode().unwrap();
    assert!(resp_wire.starts_with(CERT_RESP_MAGIC));
    f1.send(codes::SIDECAR_RESERVED, &resp_wire).await;
    timeout(T, async {
        loop {
            if let Some(Event::Message {
                peer,
                msg: Message::Opaque { code, item },
                ..
            }) = ev_rx.recv().await
            {
                if peer == p1
                    && code == codes::SIDECAR_RESERVED
                    && item.0.starts_with(CERT_RESP_MAGIC)
                {
                    let decoded = CertByHashMsg::decode(&item.0).unwrap();
                    assert_eq!(decoded.payload, Some(qc_bytes.clone()));
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(node.pq_cert_inflight_len(), 0);

    // 4. Serving a cached cert to a peer that sends GetCertByHash on 0xec.
    node.cache_cert_for_sync_info(CertKind::Qc, qc_hash, qc_bytes.clone());
    let peer_req = GetCertByHash {
        request_id: 99,
        kind: CertKind::Qc,
        cert_hash: qc_hash,
    };
    f1.send(codes::GET_SIDECAR, &peer_req.encode()).await;
    let (rc, rb) = f1.recv().await;
    assert_eq!(rc, codes::SIDECAR_RESERVED);
    let served = CertByHashMsg::decode(&rb).unwrap();
    assert_eq!(served.request_id, 99);
    assert_eq!(served.payload, Some(qc_bytes));
}

#[tokio::test]
async fn low_priority_epoch_proof_overflow_never_blocks_bft_frames() {
    check_proof_overflow(0).await;
}

#[tokio::test]
async fn new_proofs_do_not_inherit_a_burst_before_they_were_queued() {
    check_proof_overflow(HIGH_PRIORITY_BURST_LIMIT - 1).await;
}

async fn check_proof_overflow(prior_frames: usize) {
    let (node, _ev_rx) = pq_node();
    let k1 = key(30);
    let p1 = peer_id(&k1);
    let mut f1 = join(&node, k1).await;

    // Finish high-priority sends while no proof is waiting. Counting these
    // would give a new proof a turn between the vote and timeout below.
    let prior = BftMessage::Timeout(Timeout {
        round: 6,
        signature: vec![1; 65].into(),
        gap_number: 450,
    });
    for _ in 0..prior_frames {
        assert_eq!(node.resend_bft(&prior), 1);
        let (code, body) = f1.recv().await;
        assert_eq!(code, prior.code());
        assert_eq!(body, prior.encode_body());
    }

    // No await until the next receive. On the current-thread runtime the writer cannot
    // drain a slot between these sends. Distinct payloads let us check FIFO delivery.
    let proof = |i: usize| vec![u8::try_from(i).unwrap(); codes::MAX_EPOCH_PROOF_MESSAGE];
    for i in 0..LOW_QUEUE {
        node.send(
            &p1,
            Message::Opaque {
                code: EPOCH_PROOF,
                item: eth::Raw(proof(i).into()),
            },
        )
        .unwrap();
    }
    for code in [NEW_EPOCH_PROOF, GET_EPOCH_PROOF, EPOCH_PROOF] {
        let extra = Message::Opaque {
            code,
            item: eth::Raw(Bytes::from_static(&[0xc0])),
        };
        assert!(
            matches!(node.send(&p1, extra), Err(NetError::Busy)),
            "{code:#x}"
        );
    }

    // Exercise both the local BFT lane and the regular send path before yielding.
    let v = BftMessage::Vote(Vote {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(0x99),
            round: 7,
            number: 100,
        },
        signature: vec![1; 65].into(),
        gap_number: 450,
    });
    assert_eq!(node.broadcast_bft(&v), 1);

    let timeout_msg = BftMessage::Timeout(Timeout {
        round: 7,
        signature: vec![2; 65].into(),
        gap_number: 450,
    });
    node.send(&p1, Message::Bft(timeout_msg.clone())).unwrap();

    for msg in [v, timeout_msg] {
        let (code, body) = f1.recv().await;
        assert_eq!(code, msg.code());
        assert_eq!(body, msg.encode_body());
    }
    for i in 0..LOW_QUEUE {
        let (code, body) = f1.recv().await;
        assert_eq!(code, EPOCH_PROOF);
        assert!(body == proof(i), "wrong proof at position {i}");
    }
}

#[tokio::test]
async fn cert_serving_is_rate_limited_per_peer_per_tick_and_cache_evicts_oldest_first() {
    let (node, _ev_rx) = pq_node();
    let k1 = key(30);
    let mut f1 = join(&node, k1).await;

    // FIFO eviction: fill the 64-entry cert cache, then add one more. The oldest entry (a TC with
    // the highest hash, inserted first) must go, not the lowest key.
    let tc_first = B256::repeat_byte(0xff);
    node.cache_cert_for_sync_info(CertKind::Tc, tc_first, Bytes::from(vec![1; 8]));
    let mut qcs = Vec::new();
    for i in 0..63u8 {
        let h = B256::repeat_byte(i);
        qcs.push(h);
        node.cache_cert_for_sync_info(CertKind::Qc, h, Bytes::from(vec![2; 8]));
    }
    node.cache_cert_for_sync_info(
        CertKind::Qc,
        B256::repeat_byte(0xee),
        Bytes::from(vec![3; 8]),
    );
    assert!(
        node.pq_cached_cert(CertKind::Tc, tc_first).is_none(),
        "oldest inserted certificate is evicted first"
    );
    assert!(node.pq_cached_cert(CertKind::Qc, qcs[0]).is_some());

    // Per-peer per-tick request budget: the 9th request in one tick is not answered.
    let h = qcs[1];
    for i in 0..8u64 {
        let req = GetCertByHash {
            request_id: 100 + i,
            kind: CertKind::Qc,
            cert_hash: h,
        };
        f1.send(codes::GET_SIDECAR, &req.encode()).await;
        let (rc, rb) = f1.recv().await;
        assert_eq!(rc, codes::SIDECAR_RESERVED);
        assert_eq!(CertByHashMsg::decode(&rb).unwrap().request_id, 100 + i);
    }
    let over = GetCertByHash {
        request_id: 200,
        kind: CertKind::Qc,
        cert_hash: h,
    };
    f1.send(codes::GET_SIDECAR, &over.encode()).await;
    // the 9th request in the same tick is dropped: no answer arrives before the tick
    assert!(
        timeout(Duration::from_millis(500), f1.conn.recv())
            .await
            .is_err(),
        "over-budget GetCertByHash must not be answered"
    );
    // the next tick resets the budget
    node.pq_sidecar_tick();
    let again = GetCertByHash {
        request_id: 201,
        kind: CertKind::Qc,
        cert_hash: h,
    };
    f1.send(codes::GET_SIDECAR, &again.encode()).await;
    let (_, rb) = f1.recv().await;
    assert_eq!(CertByHashMsg::decode(&rb).unwrap().request_id, 201);
}

#[tokio::test]
async fn v06_sync_info_goes_to_v111_peers_as_sync_info_ref_and_caches_certificates() {
    let (node, _ev_rx) = pq_node();
    let k1 = key(31);
    let mut f1 = join(&node, k1).await;
    let qc = QuorumCert {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(0x44),
            round: 30,
            number: 950,
        },
        signatures: vec![Bytes::from(vec![0x55; 65]); 3],
        gap_number: 450,
    };
    let tc = xone_primitives::TimeoutCert {
        round: 29,
        signatures: vec![Bytes::from(vec![0x66; 65]); 3],
        gap_number: 450,
    };
    let sync = BftMessage::SyncInfo(xone_primitives::SyncInfo {
        highest_quorum_cert: qc.clone(),
        highest_timeout_cert: tc.clone(),
    });

    // before the fork: inline SyncInfo
    node.broadcast_bft(&sync);
    let (code, body) = f1.recv().await;
    assert_eq!(code, codes::SYNC_INFO);
    assert_eq!(body, sync.encode_body());

    // after the fork: compact SyncInfoRef, and both certificates cached for GetCertByHash
    node.set_pq_v06_sync_info(true);
    // a retry reaches peers that already hold the inline copy
    node.resend_bft(&sync);
    let (code, body) = f1.recv().await;
    assert_eq!(code, codes::SYNC_INFO);
    let r = SyncInfoRef::decode(&mut body.as_slice()).unwrap();
    assert_eq!(r.highest_qc_hash, quorum_cert_hash(&qc));
    assert_eq!(r.highest_tc_hash, xone_primitives::timeout_cert_hash(&tc));
    assert_eq!(
        node.pq_cached_cert(CertKind::Qc, r.highest_qc_hash),
        Some(Bytes::from(alloy_rlp::encode(&qc)))
    );
    assert_eq!(
        node.pq_cached_cert(CertKind::Tc, r.highest_tc_hash),
        Some(Bytes::from(alloy_rlp::encode(&tc)))
    );

    // an invalid TC sidecar payload reports an encoding error, not backpressure
    let bad = TcSidecarPayload {
        round: 1,
        gap_number: 1,
        tc_hash: B256::repeat_byte(1),
        signer_bitmap: [0xff; 14],
        tc_sigs: vec![],
    };
    let err = node.send_tc_sidecar(&peer_id(&key(31)), &bad).unwrap_err();
    assert!(matches!(err, NetError::Protocol(_)), "{err:?}");
}

#[tokio::test]
async fn v06_sync_info_ref_retry_is_accepted_after_repeat_window() {
    let (node, mut ev_rx) = pq_node();
    let k1 = key(32);
    let mut f1 = join(&node, k1).await;
    // drain the Connected event
    let _ = timeout(Duration::from_secs(2), ev_rx.recv()).await;

    let r = SyncInfoRef {
        highest_qc_round: 30,
        highest_qc_hash: B256::repeat_byte(0x41),
        highest_tc_round: 31,
        highest_tc_hash: B256::repeat_byte(0x42),
    };
    let body = alloy_rlp::encode(r);

    // first copy is delivered
    f1.send(codes::SYNC_INFO, &body).await;
    let first = timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .expect("first SyncInfoRef must be delivered");
    assert!(matches!(
        first,
        Some(Event::Message {
            msg: Message::Opaque {
                code: codes::SYNC_INFO,
                ..
            },
            ..
        })
    ));

    // duplicate within REPEAT_AFTER (5 s) is dropped
    f1.send(codes::SYNC_INFO, &body).await;
    assert!(
        timeout(Duration::from_millis(400), ev_rx.recv())
            .await
            .is_err(),
        "duplicate SyncInfoRef within REPEAT_AFTER must be suppressed"
    );

    // retry after REPEAT_AFTER (5 s) must be accepted again instead of being blackholed forever
    tokio::time::sleep(xone_net::bft_gossip::REPEAT_AFTER + Duration::from_millis(100)).await;
    f1.send(codes::SYNC_INFO, &body).await;
    let repeat = timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .expect("retried SyncInfoRef after REPEAT_AFTER must be delivered");
    assert!(matches!(
        repeat,
        Some(Event::Message {
            msg: Message::Opaque {
                code: codes::SYNC_INFO,
                ..
            },
            ..
        })
    ));
}

fn storm_qc(round: u64) -> QuorumCert {
    QuorumCert {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(0x48),
            round,
            number: 960,
        },
        signatures: vec![Bytes::from(vec![0x55; 65]); 3],
        gap_number: 450,
    }
}

fn storm_tc(round: u64) -> TimeoutCert {
    TimeoutCert {
        round,
        signatures: vec![Bytes::from(vec![0x67; 65]), Bytes::from(vec![0x66; 65])],
        gap_number: 450,
    }
}

fn sync_info(qc: &QuorumCert, tc: &TimeoutCert) -> BftMessage {
    BftMessage::SyncInfo(SyncInfo {
        highest_quorum_cert: qc.clone(),
        highest_timeout_cert: tc.clone(),
    })
}

fn cache_other_tcs(node: &Peers, rounds: std::ops::Range<u64>) {
    for round in rounds {
        let tc = storm_tc(round);
        node.cache_cert_for_sync_info(
            CertKind::Tc,
            timeout_cert_hash(&tc),
            alloy_rlp::encode(&tc).into(),
        );
    }
}

async fn fetch_cert(node: &Peers, f: &mut Fake, kind: CertKind, cert_hash: B256) -> Option<Bytes> {
    node.pq_sidecar_tick();
    let req = GetCertByHash {
        request_id: 7,
        kind,
        cert_hash,
    };
    f.send(codes::GET_SIDECAR, &req.encode()).await;
    loop {
        let (code, body) = f.recv().await;
        if code == codes::SIDECAR_RESERVED && body.starts_with(CERT_RESP_MAGIC) {
            let msg = CertByHashMsg::decode(&body).unwrap();
            assert_eq!(
                (msg.request_id, msg.kind, msg.cert_hash),
                (7, kind, cert_hash)
            );
            return msg.payload;
        }
    }
}

/// A certificate advertised again each round is never the oldest cache entry.
#[tokio::test]
async fn a_re_advertised_certificate_outlives_64_newer_ones_and_the_cache_stays_bounded() {
    let (node, _ev_rx) = pq_node();
    let mut f1 = join(&node, key(32)).await;
    let qc = storm_qc(30);
    let hash = quorum_cert_hash(&qc);
    let raw = Bytes::from(alloy_rlp::encode(&qc));
    for round in 1_000..1_100 {
        node.cache_cert_for_sync_info(CertKind::Qc, hash, raw.clone());
        cache_other_tcs(&node, round..round + 1);
    }
    assert_eq!(
        node.pq_cached_cert(CertKind::Qc, hash),
        Some(raw.clone()),
        "a certificate advertised every round was evicted"
    );
    let held = (1_000..1_100)
        .filter(|r| {
            node.pq_cached_cert(CertKind::Tc, timeout_cert_hash(&storm_tc(*r)))
                .is_some()
        })
        .count();
    assert_eq!(held, 63, "the cache holds 64 certificates in total");

    // a peer that asks for a certificate does not keep it in the cache
    for round in 1_100..1_163 {
        assert_eq!(
            fetch_cert(&node, &mut f1, CertKind::Qc, hash).await,
            Some(raw.clone())
        );
        cache_other_tcs(&node, round..round + 1);
    }
    assert_eq!(fetch_cert(&node, &mut f1, CertKind::Qc, hash).await, None);
}

/// The highest QC and TC of our last SyncInfo are served by hash whatever the cache
/// evicted since, in the encoding a returning validator accepts.
#[tokio::test]
async fn a_returning_validator_fetches_the_live_qc_and_tc_after_the_cache_evicted_them() {
    let (node, _ev_rx) = pq_node();
    let mut f1 = join(&node, key(33)).await;
    node.set_pq_v06_sync_info(true);
    let (qc, tc) = (storm_qc(30), storm_tc(90));
    assert_eq!(node.broadcast_bft(&sync_info(&qc, &tc)), 1);
    // a relayed SyncInfo with an older QC does not replace the live QC
    let old = storm_qc(29);
    node.relay_bft(&sync_info(&old, &storm_tc(89)), &peer_id(&key(34)));
    cache_other_tcs(&node, 1_000..1_100);

    let (qc_hash, tc_hash) = (quorum_cert_hash(&qc), timeout_cert_hash(&tc));
    let raw = fetch_cert(&node, &mut f1, CertKind::Qc, qc_hash)
        .await
        .expect("the live QC is served");
    assert_eq!(QuorumCert::decode(&mut raw.as_ref()).unwrap(), qc);
    let raw_tc = fetch_cert(&node, &mut f1, CertKind::Tc, tc_hash)
        .await
        .expect("the live TC is served");
    assert_eq!(TimeoutCert::decode(&mut raw_tc.as_ref()).unwrap(), tc);
    for (kind, hash) in [
        (CertKind::Qc, quorum_cert_hash(&old)),
        (CertKind::Qc, tc_hash),
        (CertKind::Tc, qc_hash),
    ] {
        assert_eq!(fetch_cert(&node, &mut f1, kind, hash).await, None);
    }

    // the requesting node checks the hash of the served payload before it takes it
    let (lagging, _rx) = pq_node();
    let mut server = join(&lagging, key(35)).await;
    let server_id = peer_id(&key(35));
    for (kind, cert_hash, payload) in [
        (CertKind::Qc, qc_hash, raw),
        (CertKind::Tc, tc_hash, raw_tc),
    ] {
        assert!(lagging
            .request_missing_cert(&server_id, kind, cert_hash)
            .unwrap());
        let req = GetCertByHash::decode(&server.recv().await.1).unwrap();
        let resp = CertByHashMsg {
            request_id: req.request_id,
            kind,
            cert_hash,
            payload: Some(payload),
        };
        server
            .send(codes::SIDECAR_RESERVED, &resp.encode().unwrap())
            .await;
        timeout(T, async {
            while lagging.pq_cert_inflight_len() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the served payload hashes to the requested hash");
    }
}

/// A SyncInfo or a certificate a peer sends is not advertised, kept or refreshed by
/// the session. That happens only when the verifier relays or stores it.
#[tokio::test]
async fn unverified_sync_infos_and_certificates_from_a_peer_change_no_served_certificate() {
    let (node, mut ev_rx) = pq_node();
    let mut f1 = join(&node, key(36)).await;
    node.set_pq_v06_sync_info(true);
    let (live_qc, live_tc) = (storm_qc(30), storm_tc(90));
    node.broadcast_bft(&sync_info(&live_qc, &live_tc));
    let cached = storm_qc(20);
    let (cached_hash, cached_raw) = (
        quorum_cert_hash(&cached),
        Bytes::from(alloy_rlp::encode(&cached)),
    );
    node.cache_cert_for_sync_info(CertKind::Qc, cached_hash, cached_raw.clone());

    cache_other_tcs(&node, 1_000..1_061);

    let (forged_qc, forged_tc) = (storm_qc(9_000), storm_tc(9_000));
    let unsolicited = CertByHashMsg {
        request_id: 1,
        kind: CertKind::Qc,
        cert_hash: cached_hash,
        payload: Some(cached_raw),
    };
    f1.send(codes::SIDECAR_RESERVED, &unsolicited.encode().unwrap())
        .await;
    for m in [
        sync_info(&forged_qc, &forged_tc),
        sync_info(&cached, &forged_tc),
    ] {
        f1.send(codes::SYNC_INFO, &m.encode_body()).await;
        timeout(T, async {
            while !matches!(ev_rx.recv().await.unwrap(), Event::Message { msg: Message::Bft(got), .. } if got == m) {}
        })
        .await
        .expect("the SyncInfo reaches the verifier");
    }
    assert_eq!(
        node.pq_cached_cert(CertKind::Qc, quorum_cert_hash(&forged_qc)),
        None
    );
    assert_eq!(
        node.pq_cached_cert(CertKind::Tc, timeout_cert_hash(&forged_tc)),
        None
    );

    // the cache is full and our next SyncInfo refreshes the live pair, so `cached` goes next
    node.broadcast_bft(&sync_info(&live_qc, &live_tc));
    cache_other_tcs(&node, 2_000..2_001);
    assert_eq!(node.pq_cached_cert(CertKind::Qc, cached_hash), None);
    assert!(node
        .pq_cached_cert(CertKind::Tc, timeout_cert_hash(&storm_tc(1_000)))
        .is_some());
    assert!(node
        .pq_cached_cert(CertKind::Qc, quorum_cert_hash(&live_qc))
        .is_some());
    assert!(node
        .pq_cached_cert(CertKind::Tc, timeout_cert_hash(&live_tc))
        .is_some());
}

/// One validator of the round-split test: its `Peers`, its event stream, and the part of the
/// node's `SyncInfoRef` handling (`xone-node` `chain.rs`) that decides whether it leaves its
/// round: a pending reference is applied once its QC and TC are held, fetched or local.
struct Validator {
    peers: Peers,
    ev: tokio::sync::mpsc::Receiver<Event>,
    round: u64,
    fetched: std::collections::BTreeMap<(CertKind, B256), Bytes>,
    pending: Vec<(xone_net::rlpx::PeerId, SyncInfoRef)>,
}

impl Validator {
    fn new(i: u8, round: u64) -> Self {
        let mut c = Config::new("xone-test", NET, genesis());
        c.versions = eth::with_pq_wire(c.versions);
        let (peers, ev) = Peers::new(c, key(i));
        peers.set_pq_v06_sync_info(true);
        Self {
            peers,
            ev,
            round,
            fetched: Default::default(),
            pending: Vec::new(),
        }
    }

    fn held(&self, kind: CertKind, hash: B256) -> Option<Bytes> {
        if hash.is_zero() {
            return Some(Bytes::new());
        }
        self.fetched
            .get(&(kind, hash))
            .cloned()
            .or_else(|| self.peers.pq_cached_cert(kind, hash))
    }

    fn apply(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        for (from, r) in pending {
            if self.held(CertKind::Qc, r.highest_qc_hash).is_some()
                && self.held(CertKind::Tc, r.highest_tc_hash).is_some()
            {
                self.round = self
                    .round
                    .max(r.highest_qc_round + 1)
                    .max(r.highest_tc_round + 1);
            } else {
                self.pending.push((from, r));
            }
        }
    }

    /// The certificate fetch tick of the node: a timed-out fetch drops the references naming it.
    fn cert_tick(&mut self) {
        for (kind, hash) in self.peers.pq_cert_fetch_tick() {
            self.pending.retain(|(_, r)| match kind {
                CertKind::Qc => r.highest_qc_hash != hash,
                CertKind::Tc => r.highest_tc_hash != hash,
            });
        }
    }

    /// Handle events for `d`; the number of `SyncInfoRef`s that reached the node.
    async fn pump(&mut self, d: Duration) -> usize {
        let mut refs = 0;
        let end = tokio::time::Instant::now() + d;
        while let Ok(Some(ev)) = tokio::time::timeout_at(end, self.ev.recv()).await {
            let Event::Message {
                peer,
                msg: Message::Opaque { code, item },
                ..
            } = ev
            else {
                continue;
            };
            if code == codes::SYNC_INFO {
                let r = SyncInfoRef::decode(&mut item.0.as_ref()).unwrap();
                refs += 1;
                self.pending.push((peer, r));
                for (kind, hash) in [
                    (CertKind::Qc, r.highest_qc_hash),
                    (CertKind::Tc, r.highest_tc_hash),
                ] {
                    if self.held(kind, hash).is_none() {
                        let _ = self.peers.request_missing_cert(&peer, kind, hash);
                    }
                }
            } else if code == codes::SIDECAR_RESERVED && item.0.starts_with(CERT_RESP_MAGIC) {
                let m = CertByHashMsg::decode(&item.0).unwrap();
                if let Some(p) = m.payload {
                    self.fetched.insert((m.kind, m.cert_hash), p);
                }
            }
            self.apply();
        }
        refs
    }
}

async fn connect(a: &Peers, b: &Peers) {
    let (x, y) = duplex(1 << 20);
    let (l, r) = tokio::join!(a.attach(x, None), b.attach(y, Some(a.id())));
    l.unwrap();
    r.unwrap();
}

/// The QNet 5051 halt at block 74,723: three validators under a 3/3 quorum, two at round R+1 and
/// one at round R. The lagging one's first `GetCertByHash` times out (the server's per-tick
/// budget is spent), so its `SyncInfoRef` is dropped. The leader's SyncInfo retry 5 s later must
/// reach it (resend, not the per-peer filtered broadcast), get past its session dedup (the 5 s
/// repeat window, not a one-shot hash), fetch the TC and move it to R+1: all three can vote and a
/// block of round R+1 can be sealed again. Its QC resolves from its own highest QC, no fetch.
#[tokio::test]
async fn a_round_split_heals_when_a_sync_info_ref_retry_follows_a_timed_out_cert_fetch() {
    const R: u64 = 40;
    let a = Validator::new(61, R + 1);
    let mut b = Validator::new(62, R + 1);
    let mut c = Validator::new(63, R);
    connect(&a.peers, &b.peers).await;
    connect(&a.peers, &c.peers).await;
    connect(&b.peers, &c.peers).await;
    let a_id = a.peers.id();

    let qc = storm_qc(R - 1);
    let tc = storm_tc(R);
    let sync = sync_info(&qc, &tc);
    // the lagging validator holds the QC already: its own highest QC
    c.peers.note_local_qc(&qc);
    // its fetches this tick spend the leader's serving budget for it
    for i in 0..xone_net::pq_sidecar_avail::MAX_SIDECAR_REQUESTS_SERVED_PER_PEER_PER_TICK {
        let bogus = B256::with_last_byte(u8::try_from(i).unwrap() + 1);
        assert!(c
            .peers
            .request_missing_cert(&a_id, CertKind::Tc, bogus)
            .unwrap());
    }
    timeout(T, async {
        while c.peers.pq_cert_inflight_len() > 0 {
            c.pump(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the leader answers the first fetches");

    // the TC of round R moves the leader on; its SyncInfo reaches both
    assert_eq!(a.peers.resend_bft(&sync), 2);
    let first = std::time::Instant::now();
    assert_eq!(c.pump(Duration::from_millis(300)).await, 1);
    b.pump(Duration::from_millis(50)).await;
    assert_eq!(c.round, R, "the TC is not held yet");
    assert_eq!(
        c.peers.pq_cert_inflight_len(),
        1,
        "only the TC is fetched, the QC is the node's own"
    );
    // the fetch is not answered and times out; the reference goes with it
    for _ in 0..xone_net::pq_sidecar::CERT_FETCH_TIMEOUT_TICKS {
        c.cert_tick();
    }
    assert_eq!(c.peers.pq_cert_inflight_len(), 0);
    assert!(c.pending.is_empty());

    // a retry inside the repeat window is a duplicate
    a.peers.pq_sidecar_tick();
    a.peers.resend_bft(&sync);
    assert_eq!(c.pump(Duration::from_millis(300)).await, 0);

    // the next timeout's retry, 5 s after the first copy, heals the split
    tokio::time::sleep(
        xone_net::bft_gossip::REPEAT_AFTER.saturating_sub(first.elapsed())
            + Duration::from_millis(200),
    )
    .await;
    assert_eq!(a.peers.resend_bft(&sync), 2, "a retry reaches every peer");
    timeout(T, async {
        while c.round == R {
            c.pump(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the lagging validator stays at round R: the split does not heal");
    // 3/3 at round R+1: every validator can vote for the block of R+1
    assert_eq!([a.round, b.round, c.round], [R + 1; 3]);
}

/// The answer to a certificate fetch that already timed out is late, not malformed: many of them
/// do not end the session (ten malformed messages ban the peer, a validator among them).
#[tokio::test]
async fn late_cert_answers_after_a_fetch_timeout_do_not_end_the_session() {
    let (node, _ev) = pq_node();
    let k = key(65);
    let mut f1 = join(&node, k).await;
    let tc = storm_tc(80);
    let hash = timeout_cert_hash(&tc);
    for _ in 0..12 {
        assert!(node
            .request_missing_cert(&peer_id(&k), CertKind::Tc, hash)
            .unwrap());
        let req = GetCertByHash::decode(&f1.recv().await.1).unwrap();
        for _ in 0..xone_net::pq_sidecar::CERT_FETCH_TIMEOUT_TICKS {
            node.pq_cert_fetch_tick();
        }
        let late = CertByHashMsg {
            request_id: req.request_id,
            kind: CertKind::Tc,
            cert_hash: hash,
            payload: Some(alloy_rlp::encode(&tc).into()),
        };
        f1.send(codes::SIDECAR_RESERVED, &late.encode().unwrap())
            .await;
    }
    // a round trip: the session has read every late answer
    node.pq_sidecar_tick();
    f1.send(
        codes::GET_SIDECAR,
        &GetCertByHash {
            request_id: 1,
            kind: CertKind::Tc,
            cert_hash: hash,
        }
        .encode(),
    )
    .await;
    loop {
        let (code, body) = f1.recv().await;
        if code == codes::SIDECAR_RESERVED && body.starts_with(CERT_RESP_MAGIC) {
            break;
        }
    }
    assert_eq!(node.peer_count(), 1, "late answers ended the session");
}

fn made_up_ref(i: u64) -> SyncInfoRef {
    let hash =
        |kind: u64| alloy_primitives::keccak256([kind.to_be_bytes(), i.to_be_bytes()].concat());
    SyncInfoRef {
        highest_qc_round: i,
        highest_qc_hash: hash(0),
        highest_tc_round: i,
        highest_tc_hash: hash(1),
    }
}

async fn name_and_request(
    node: &Peers,
    ev: &mut tokio::sync::mpsc::Receiver<Event>,
    f: &mut Fake,
    r: SyncInfoRef,
) {
    f.send(codes::SYNC_INFO, &alloy_rlp::encode(r)).await;
    timeout(T, async {
        loop {
            if let Some(Event::Message {
                peer,
                msg: Message::Opaque { code, .. },
                ..
            }) = ev.recv().await
            {
                if code == codes::SYNC_INFO {
                    for (kind, hash) in [
                        (CertKind::Qc, r.highest_qc_hash),
                        (CertKind::Tc, r.highest_tc_hash),
                    ] {
                        node.request_missing_cert(&peer, kind, hash).unwrap();
                    }
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_peer_that_never_answers_a_certificate_fetch_is_dropped_and_an_answering_one_is_not() {
    for answers in [false, true] {
        let (node, mut ev) = pq_node();
        let mut f1 = join(&node, key(70)).await;
        let mut turns = 0;
        while turns < 60 && node.peer_count() == 1 {
            name_and_request(&node, &mut ev, &mut f1, made_up_ref(turns)).await;
            for _ in 0..2 {
                let (code, body) = f1.recv().await;
                assert_eq!(code, codes::GET_SIDECAR);
                let req = GetCertByHash::decode(&body).unwrap();
                if answers {
                    let none = CertByHashMsg {
                        request_id: req.request_id,
                        kind: req.kind,
                        cert_hash: req.cert_hash,
                        payload: None,
                    };
                    f1.send(codes::SIDECAR_RESERVED, &none.encode().unwrap())
                        .await;
                }
            }
            if answers {
                timeout(T, async {
                    while node.pq_cert_inflight_len() > 0 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .unwrap();
            }
            for _ in 0..xone_net::pq_sidecar::CERT_FETCH_TIMEOUT_TICKS {
                node.pq_cert_fetch_tick();
            }
            turns += 1;
        }
        assert_eq!(node.peer_count(), usize::from(answers), "turn {turns}");
        assert!(answers || turns > 8);
    }
}

#[tokio::test]
async fn a_waiting_certificate_is_requested_as_soon_as_an_answer_frees_a_slot() {
    let (node, mut ev) = pq_node();
    let mut f1 = join(&node, key(71)).await;
    for i in 0..3 {
        name_and_request(&node, &mut ev, &mut f1, made_up_ref(i)).await;
    }
    assert_eq!(node.pq_cert_inflight_len(), 4);
    let mut asked = std::collections::BTreeSet::new();
    for _ in 0..6 {
        let req = GetCertByHash::decode(&f1.recv().await.1).unwrap();
        assert!(asked.insert(req.cert_hash));
        let none = CertByHashMsg {
            request_id: req.request_id,
            kind: req.kind,
            cert_hash: req.cert_hash,
            payload: None,
        };
        f1.send(codes::SIDECAR_RESERVED, &none.encode().unwrap())
            .await;
    }
}

#[tokio::test]
async fn a_trusted_peer_keeps_its_certificate_slots_and_a_flood_ends_no_session() {
    let (node, mut ev) = pq_node();
    let trusted = key(90);
    node.add_static(peer_id(&trusted));
    let mut hostile = Vec::new();
    for k in 80..88 {
        hostile.push(join(&node, key(k)).await);
    }
    let mut honest = join(&node, trusted).await;
    for (i, f) in hostile.iter_mut().enumerate() {
        for j in 0..4 {
            let n = u64::try_from(i).unwrap() * 100 + j;
            name_and_request(&node, &mut ev, f, made_up_ref(n)).await;
        }
    }
    assert_eq!(node.pq_cert_inflight_len(), 24);
    let r = made_up_ref(9_000);
    name_and_request(&node, &mut ev, &mut honest, r).await;
    assert_eq!(node.pq_cert_inflight_len(), 26);
    let req = GetCertByHash::decode(&honest.recv().await.1).unwrap();
    assert!([r.highest_qc_hash, r.highest_tc_hash].contains(&req.cert_hash));

    let burst = 100;
    for i in 0..burst {
        let body = alloy_rlp::encode(made_up_ref(10_000 + i));
        honest.send(codes::SYNC_INFO, &body).await;
    }
    let mut seen = 0;
    while let Ok(Some(e)) = timeout(Duration::from_millis(300), ev.recv()).await {
        seen += u32::from(matches!(
            e,
            Event::Message {
                msg: Message::Opaque {
                    code: codes::SYNC_INFO,
                    ..
                },
                ..
            }
        ));
    }
    assert_eq!(
        seen + 1,
        xone_net::pq_cert_fetch::MAX_SYNC_REFS_PER_PEER_PER_TICK
    );
    assert_eq!(node.peer_count(), 9);
    node.pq_cert_fetch_tick();
    let dropped = made_up_ref(10_000 + burst - 1);
    name_and_request(&node, &mut ev, &mut honest, dropped).await;
}

fn many(sig: usize, signers: usize) -> Vec<Bytes> {
    (0..signers)
        .map(|i| Bytes::from(vec![u8::try_from(i).unwrap(); sig]))
        .collect()
}

#[tokio::test]
async fn a_certificate_larger_than_one_frame_is_fetched_over_a_session() {
    let (server, _sev) = pq_node();
    let mut c = Config::new("xone-test", NET, genesis());
    c.versions = eth::with_pq_wire(c.versions);
    let (node, mut ev) = Peers::new(c, key(2));
    let (a, b) = duplex(64 * 1024);
    let (x, y) = tokio::join!(node.attach(a, None), server.attach(b, Some(node.id())));
    let from = x.unwrap();
    y.unwrap();
    for sig in [3_374, 4_692, 7_953, 2_329, 2_605] {
        for signers in [3, 73, 108] {
            let mut qc = storm_qc(30);
            qc.signatures = many(sig, signers);
            let mut tc = storm_tc(31);
            tc.signatures = many(sig, signers);
            for (kind, hash, raw) in [
                (CertKind::Qc, quorum_cert_hash(&qc), alloy_rlp::encode(&qc)),
                (CertKind::Tc, timeout_cert_hash(&tc), alloy_rlp::encode(&tc)),
            ] {
                server.pq_sidecar_tick();
                server.cache_cert_for_sync_info(kind, hash, raw.clone().into());
                assert!(node.request_missing_cert(&from, kind, hash).unwrap());
                let got = timeout(T, async {
                    loop {
                        if let Some(Event::Message {
                            msg: Message::Opaque { code, item },
                            ..
                        }) = ev.recv().await
                        {
                            assert_eq!(code, codes::SIDECAR_RESERVED);
                            break CertByHashMsg::decode(&item.0).unwrap();
                        }
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{signers} signatures of {sig} bytes never came"));
                assert_eq!((got.kind, got.cert_hash), (kind, hash));
                assert_eq!(got.payload, Some(raw.into()));
                assert_eq!(node.pq_cert_inflight_len(), 0);
            }
        }
    }
}

#[tokio::test]
async fn late_certificate_chunks_do_not_end_the_session_and_bad_ones_do() {
    let (node, _ev) = pq_node();
    let k = key(66);
    let mut f1 = join(&node, k).await;
    let mut tc = storm_tc(80);
    tc.signatures = many(3_374, 73);
    let hash = timeout_cert_hash(&tc);
    let mut frames = Vec::new();
    for _ in 0..12 {
        assert!(node
            .request_missing_cert(&peer_id(&k), CertKind::Tc, hash)
            .unwrap());
        let req = GetCertByHash::decode(&f1.recv().await.1).unwrap();
        for _ in 0..xone_net::pq_sidecar::CERT_FETCH_TIMEOUT_TICKS {
            node.pq_cert_fetch_tick();
        }
        let late = CertByHashMsg {
            request_id: req.request_id,
            kind: CertKind::Tc,
            cert_hash: hash,
            payload: Some(alloy_rlp::encode(&tc).into()),
        };
        frames = late.encode_frames().unwrap();
        assert!(frames.len() > 1);
        for frame in &frames {
            f1.send(codes::SIDECAR_RESERVED, frame).await;
        }
    }
    assert_eq!(fetch_cert(&node, &mut f1, CertKind::Tc, hash).await, None);
    assert_eq!(node.peer_count(), 1, "late chunks ended the session");
    let mut bad = CERT_CHUNK_MAGIC.to_vec();
    bad.extend_from_slice(&frames[0][9..]);
    for _ in 0..12 {
        let _ = f1.conn.send(codes::SIDECAR_RESERVED, &bad).await;
    }
    timeout(T, async {
        while node.peer_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("malformed chunks are scored");
}

#[tokio::test]
async fn the_certificate_cache_is_bounded_in_bytes() {
    let (node, _ev) = pq_node();
    let one = Bytes::from(vec![1; 1024 * 1024]);
    let hash = |i: u8| B256::repeat_byte(i);
    for i in 1..=40 {
        node.cache_cert_for_sync_info(CertKind::Qc, hash(i), one.clone());
    }
    let held: Vec<u8> = (1..=40)
        .filter(|i| node.pq_cached_cert(CertKind::Qc, hash(*i)).is_some())
        .collect();
    assert_eq!(held.len() * one.len(), MAX_CERT_CACHE_BYTES);
    assert_eq!(held.first(), Some(&25), "the oldest went first");
}
